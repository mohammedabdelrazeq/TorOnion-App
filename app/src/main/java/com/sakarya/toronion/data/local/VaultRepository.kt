package com.sakarya.toronion.data.local

import android.content.Context
import com.sakarya.toronion.tor.TorP2PTransport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Outcome of creating or unlocking the SQLCipher-encrypted vault.
 */
sealed interface VaultAuthResult {
    data class Success(val derivationTimeMs: Long) : VaultAuthResult
    data class InvalidPassphrase(val message: String, val derivationTimeMs: Long) : VaultAuthResult
    data class Error(val message: String, val cause: Throwable? = null) : VaultAuthResult
}

/**
 * Task 4.1: Encrypted Vault Repository.
 *
 * Owns the lifecycle of the SQLCipher-backed [AppDatabase] and the in-memory Argon2id-derived key:
 * - Tracks vault existence ([hasExistingVault]) and live lock state ([isUnlocked]).
 * - Supports [createVault], [unlockVault], and [lockVault] (which closes the DB and zeroes the key).
 * - Exposes clean helpers for persisting/reading the Tor v3 Onion identity, contacts, and test messages.
 */
class VaultRepository(
    context: Context,
    private val keyDerivationManager: KeyDerivationManager = KeyDerivationManager(context)
) : VaultStore {
    private val appContext = context.applicationContext
    private val mutex = Mutex()

    private var activeDatabase: AppDatabase? = null
    private var activeKey: ByteArray? = null
    private val lockListeners = mutableListOf<() -> Unit>()

    private val _isUnlocked = MutableStateFlow(false)
    override val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

    private val _lastDerivationTimeMs = MutableStateFlow<Long?>(null)
    val lastDerivationTimeMs: StateFlow<Long?> = _lastDerivationTimeMs.asStateFlow()

    /**
     * Returns true when both `onion_vault.db` and its Argon2id salt already exist on disk.
     */
    fun hasExistingVault(): Boolean {
        val dbFile = appContext.getDatabasePath(AppDatabase.DATABASE_NAME)
        return dbFile.exists() && keyDerivationManager.hasSalt()
    }

    /**
     * Creates a brand-new encrypted vault protected by [password].
     *
     * The caller's [password] array is wiped in memory before this function returns.
     */
    suspend fun createVault(password: CharArray): VaultAuthResult = withContext(Dispatchers.IO) {
        try {
            if (password.isEmpty()) {
                return@withContext VaultAuthResult.Error("Passphrase cannot be empty.")
            }

            mutex.withLock {
                if (hasExistingVault()) {
                    return@withLock VaultAuthResult.Error(
                        "An encrypted vault already exists. Unlock it instead."
                    )
                }

                // Clean up any stale partial files before creating a fresh vault.
                deleteDatabaseFiles()
                keyDerivationManager.clearSalt()

                val kdfResult = try {
                    withContext(Dispatchers.Default) {
                        keyDerivationManager.deriveNewVaultKey(password)
                    }
                } catch (t: Throwable) {
                    keyDerivationManager.clearSalt()
                    return@withLock VaultAuthResult.Error(
                        message = t.message ?: "Argon2id key derivation failed.",
                        cause = t
                    )
                }

                _lastDerivationTimeMs.value = kdfResult.durationMs

                when (val openResult = AppDatabase.open(appContext, kdfResult.derivedKey)) {
                    is DatabaseOpenResult.Success -> {
                        activeDatabase = openResult.database
                        activeKey = kdfResult.derivedKey
                        _isUnlocked.value = true
                        VaultAuthResult.Success(derivationTimeMs = kdfResult.durationMs)
                    }

                    is DatabaseOpenResult.InvalidPassphrase -> {
                        kdfResult.wipe()
                        deleteDatabaseFiles()
                        keyDerivationManager.clearSalt()
                        VaultAuthResult.InvalidPassphrase(
                            message = openResult.message,
                            derivationTimeMs = kdfResult.durationMs
                        )
                    }

                    is DatabaseOpenResult.Failure -> {
                        kdfResult.wipe()
                        deleteDatabaseFiles()
                        keyDerivationManager.clearSalt()
                        VaultAuthResult.Error(
                            message = openResult.message,
                            cause = openResult.cause
                        )
                    }
                }
            }
        } finally {
            KeyDerivationManager.wipe(password)
        }
    }

    /**
     * Unlocks an existing encrypted vault using [password].
     *
     * Returns [VaultAuthResult.InvalidPassphrase] without crashing if the passphrase is wrong.
     * The caller's [password] array is wiped in memory before this function returns.
     */
    suspend fun unlockVault(password: CharArray): VaultAuthResult = withContext(Dispatchers.IO) {
        try {
            if (password.isEmpty()) {
                return@withContext VaultAuthResult.InvalidPassphrase(
                    message = "Passphrase cannot be empty.",
                    derivationTimeMs = 0L
                )
            }

            mutex.withLock {
                if (!hasExistingVault()) {
                    return@withLock VaultAuthResult.Error(
                        "No existing encrypted vault found. Create a vault first."
                    )
                }

                // Ensure any previous session is closed and wiped before re-opening.
                closeAndWipeLocked()

                val kdfResult = try {
                    withContext(Dispatchers.Default) {
                        keyDerivationManager.deriveExistingVaultKey(password)
                    }
                } catch (t: Throwable) {
                    return@withLock VaultAuthResult.Error(
                        message = t.message ?: "Argon2id key derivation failed.",
                        cause = t
                    )
                }

                _lastDerivationTimeMs.value = kdfResult.durationMs

                when (val openResult = AppDatabase.open(appContext, kdfResult.derivedKey)) {
                    is DatabaseOpenResult.Success -> {
                        activeDatabase = openResult.database
                        activeKey = kdfResult.derivedKey
                        _isUnlocked.value = true
                        VaultAuthResult.Success(derivationTimeMs = kdfResult.durationMs)
                    }

                    is DatabaseOpenResult.InvalidPassphrase -> {
                        kdfResult.wipe()
                        _isUnlocked.value = false
                        VaultAuthResult.InvalidPassphrase(
                            message = openResult.message,
                            derivationTimeMs = kdfResult.durationMs
                        )
                    }

                    is DatabaseOpenResult.Failure -> {
                        kdfResult.wipe()
                        _isUnlocked.value = false
                        VaultAuthResult.Error(
                            message = openResult.message,
                            cause = openResult.cause
                        )
                    }
                }
            }
        } finally {
            KeyDerivationManager.wipe(password)
        }
    }

    /**
     * Locks the vault by closing the Room/SQLCipher database instance and zeroing out
     * the in-memory 256-bit key.
     */
    suspend fun lockVault() = withContext(Dispatchers.IO) {
        mutex.withLock {
            closeAndWipeLocked()
        }
    }

    // -------------------------------------------------------------------------
    // Identity helpers (Tor v3 Onion identity)
    // -------------------------------------------------------------------------

    suspend fun saveOnionIdentity(
        onionAddress: String,
        onionPrivateKey: String,
        createdAt: Long = System.currentTimeMillis()
    ) = withUnlockedDb { db ->
        require(com.sakarya.toronion.tor.TorControlClient.isValidOnionAddress(onionAddress)) {
            "Refusing to persist invalid Tor v3 onion address: $onionAddress"
        }
        require(com.sakarya.toronion.tor.TorControlClient.isValidOnionPrivateKey(onionPrivateKey)) {
            "Refusing to persist invalid ED25519-V3 onion private key."
        }
        val existingDisplayName = db.identityDao().getIdentity()?.displayName
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?: IdentityEntity.DEFAULT_DISPLAY_NAME

        db.identityDao().upsertIdentity(
            IdentityEntity(
                id = IdentityEntity.SINGLETON_ID,
                onionAddress = onionAddress,
                onionPrivateKey = onionPrivateKey,
                displayName = existingDisplayName,
                createdAt = createdAt
            )
        )
    }

    /**
     * Persists or updates the user's local encrypted display name inside SQLCipher `identities`,
     * strictly preserving any existing Tor v3 `.onion` address and private key.
     */
    suspend fun updateDisplayName(name: String): String = withUnlockedDb { db ->
        val normalized = normalizeDisplayName(name)
        val updatedRows = db.identityDao().updateDisplayName(normalized)
        if (updatedRows == 0) {
            db.identityDao().upsertIdentity(
                IdentityEntity(
                    id = IdentityEntity.SINGLETON_ID,
                    onionAddress = "",
                    onionPrivateKey = "",
                    displayName = normalized
                )
            )
        }
        normalized
    }

    override suspend fun getOnionIdentity(): IdentityEntity? = withUnlockedDb { db ->
        db.identityDao().getIdentity()
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeIdentity(): Flow<IdentityEntity?> = isUnlocked.flatMapLatest { unlocked ->
        val db = if (unlocked) activeDatabase else null
        db?.identityDao()?.observeIdentity() ?: flowOf(null)
    }

    // -------------------------------------------------------------------------
    // Contact helpers
    // -------------------------------------------------------------------------

    override suspend fun getContact(onionAddress: String): ContactEntity? = withUnlockedDb { db ->
        db.contactDao().getContact(onionAddress)
    }

    override suspend fun saveContact(
        onionAddress: String,
        alias: String,
        addedAt: Long
    ) = withUnlockedDb { db ->
        db.contactDao().upsertContact(
            ContactEntity(
                onionAddress = onionAddress,
                alias = alias,
                addedAt = addedAt
            )
        )
    }

    suspend fun getAllContacts(): List<ContactEntity> = withUnlockedDb { db ->
        db.contactDao().getAllContacts()
    }

    /**
     * Validates and normalizes [onionAddress] via [TorP2PTransport.normalizeOnionAddress],
     * rejecting clearnet/invalid addresses cleanly, and saves the contact in SQLCipher.
     */
    suspend fun addContact(onionAddress: String, alias: String): Result<ContactEntity> {
        val normalized = TorP2PTransport.normalizeOnionAddress(onionAddress)
            ?: return Result.failure(
                IllegalArgumentException("Please enter a valid Tor v3 .onion address.")
            )
        val cleanAlias = alias.trim().ifEmpty { normalized.take(12) }
        return try {
            val entity = ContactEntity(
                onionAddress = normalized,
                alias = cleanAlias,
                addedAt = System.currentTimeMillis()
            )
            withUnlockedDb { db ->
                db.contactDao().upsertContact(entity)
            }
            Result.success(entity)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    override suspend fun renameContact(onionAddress: String, newAlias: String): Result<Unit> {
        val cleanAlias = sanitizeContactAlias(newAlias)
            ?: return Result.failure(IllegalArgumentException("Contact name cannot be empty."))
        val normalizedOnion = TorP2PTransport.normalizeOnionAddress(onionAddress)
            ?: onionAddress.trim().lowercase()
        if (normalizedOnion.isEmpty()) {
            return Result.failure(IllegalArgumentException("Invalid contact .onion address."))
        }
        return try {
            withUnlockedDb { db ->
                db.contactDao().updateAlias(normalizedOnion, cleanAlias)
            }
            Result.success(Unit)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun deleteContact(onionAddress: String) = withUnlockedDb { db ->
        db.contactDao().deleteContact(onionAddress)
    }

    // -------------------------------------------------------------------------
    // Reactive Flows for Month 3 Messenger UI (safely reset on vault lock)
    // -------------------------------------------------------------------------

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeContacts(): Flow<List<ContactEntity>> = isUnlocked.flatMapLatest { unlocked ->
        val db = if (unlocked) activeDatabase else null
        db?.contactDao()?.observeAllContacts() ?: flowOf(emptyList())
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeMessagesForPeer(peerOnion: String): Flow<List<MessageEntity>> =
        isUnlocked.flatMapLatest { unlocked ->
            val db = if (unlocked) activeDatabase else null
            db?.messageDao()?.observeMessagesForPeer(peerOnion) ?: flowOf(emptyList())
        }

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeAllMessages(): Flow<List<MessageEntity>> = isUnlocked.flatMapLatest { unlocked ->
        val db = if (unlocked) activeDatabase else null
        db?.messageDao()?.observeAllMessages() ?: flowOf(emptyList())
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observePendingQueue(): Flow<List<PendingQueueEntity>> = isUnlocked.flatMapLatest { unlocked ->
        val db = if (unlocked) activeDatabase else null
        db?.pendingQueueDao()?.getAllPendingFlow() ?: flowOf(emptyList())
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeRatchetSession(peerOnion: String): Flow<RatchetSessionEntity?> =
        isUnlocked.flatMapLatest { unlocked ->
            val db = if (unlocked) activeDatabase else null
            db?.ratchetSessionDao()?.observeSession(peerOnion) ?: flowOf(null)
        }

    @OptIn(ExperimentalCoroutinesApi::class)
    fun observeAllRatchetSessions(): Flow<List<RatchetSessionEntity>> =
        isUnlocked.flatMapLatest { unlocked ->
            val db = if (unlocked) activeDatabase else null
            db?.ratchetSessionDao()?.observeAllSessions() ?: flowOf(emptyList())
        }

    // -------------------------------------------------------------------------
    // Message helpers (Month 2 + Month 3 encrypted storage)
    // -------------------------------------------------------------------------

    override suspend fun insertMessage(
        peerOnionAddress: String,
        content: String,
        isOutgoing: Boolean,
        status: String,
        timestamp: Long,
        messageUuid: String,
        ciphertextPreview: String?,
        ratchetNumber: Int?
    ): Long = withUnlockedDb { db ->
        db.messageDao().insertMessage(
            MessageEntity(
                peerOnionAddress = peerOnionAddress,
                content = content,
                timestamp = timestamp,
                isOutgoing = isOutgoing,
                status = status,
                messageUuid = messageUuid,
                ciphertextPreview = ciphertextPreview,
                ratchetNumber = ratchetNumber
            )
        )
    }

    override suspend fun findMessageByUuid(messageUuid: String): MessageEntity? = withUnlockedDb { db ->
        db.messageDao().findMessageByUuid(messageUuid)
    }

    override suspend fun markMessageStatusByUuid(messageUuid: String, status: String) =
        withUnlockedDb { db ->
            db.messageDao().markMessageStatusByUuid(messageUuid, status)
        }

    override suspend fun updateMessageCryptoMetadata(
        messageUuid: String,
        ciphertextPreview: String?,
        ratchetNumber: Int?
    ) = withUnlockedDb { db ->
        db.messageDao().updateCryptoMetadataByUuid(messageUuid, ciphertextPreview, ratchetNumber)
    }

    suspend fun getAllMessages(): List<MessageEntity> = withUnlockedDb { db ->
        db.messageDao().getAllMessages()
    }

    override suspend fun getMessagesForPeer(peerOnionAddress: String): List<MessageEntity> =
        withUnlockedDb { db ->
            db.messageDao().getMessagesForPeer(peerOnionAddress)
        }

    suspend fun getMessageCount(): Int = withUnlockedDb { db ->
        db.messageDao().getMessageCount()
    }

    // -------------------------------------------------------------------------
    // Month 3 (Task 5.1): E2EE Crypto Identity & Double Ratchet persistence
    // -------------------------------------------------------------------------

    override fun addOnLockListener(listener: () -> Unit) {
        synchronized(lockListeners) {
            lockListeners.add(listener)
        }
    }

    override suspend fun getCryptoIdentity(): CryptoIdentityEntity? = withUnlockedDb { db ->
        db.cryptoIdentityDao().getIdentity()
    }

    override suspend fun saveCryptoIdentity(identity: CryptoIdentityEntity) = withUnlockedDb { db ->
        db.cryptoIdentityDao().upsertIdentity(identity)
    }

    override suspend fun getRatchetSession(peerOnionAddress: String): RatchetSessionEntity? =
        withUnlockedDb { db ->
            db.ratchetSessionDao().getSession(peerOnionAddress)
        }

    override suspend fun getAllRatchetSessions(): List<RatchetSessionEntity> = withUnlockedDb { db ->
        db.ratchetSessionDao().getAllSessions()
    }

    override suspend fun getSkippedKeys(peerOnionAddress: String): List<SkippedKeyEntity> =
        withUnlockedDb { db ->
            db.skippedKeyDao().getForPeer(peerOnionAddress)
        }

    override suspend fun saveRatchetSessionWithSkippedKeys(
        session: RatchetSessionEntity,
        skippedKeys: List<SkippedKeyEntity>
    ) = withUnlockedDb { db ->
        db.ratchetSessionDao().upsertSession(session)
        db.skippedKeyDao().deleteForPeer(session.peerOnionAddress)
        if (skippedKeys.isNotEmpty()) {
            db.skippedKeyDao().upsertAll(skippedKeys)
        }
    }

    override suspend fun deleteRatchetSession(peerOnionAddress: String) = withUnlockedDb { db ->
        db.skippedKeyDao().deleteForPeer(peerOnionAddress)
        db.ratchetSessionDao().deleteSession(peerOnionAddress)
    }

    // -------------------------------------------------------------------------
    // Month 3 (Tasks 6.1 & 6.2): Store-and-Forward Pending Queue persistence
    // -------------------------------------------------------------------------

    override suspend fun insertPendingItem(item: PendingQueueEntity) = withUnlockedDb { db ->
        db.pendingQueueDao().insert(item)
    }

    override suspend fun getPendingItemByUuid(messageUuid: String): PendingQueueEntity? =
        withUnlockedDb { db ->
            db.pendingQueueDao().getByUuid(messageUuid)
        }

    override suspend fun getDuePendingItems(now: Long): List<PendingQueueEntity> =
        withUnlockedDb { db ->
            db.pendingQueueDao().getDueItems(now)
        }

    override suspend fun getAllPendingItems(): List<PendingQueueEntity> = withUnlockedDb { db ->
        db.pendingQueueDao().getAllPending()
    }

    override suspend fun getPendingCount(): Int = withUnlockedDb { db ->
        db.pendingQueueDao().getPendingCount()
    }

    override suspend fun getNextPendingRetryTime(): Long? = withUnlockedDb { db ->
        db.pendingQueueDao().getNextScheduledTime()
    }

    override suspend fun updatePendingRetry(
        messageUuid: String,
        retryCount: Int,
        nextRetryAt: Long,
        lastError: String?
    ) = withUnlockedDb { db ->
        db.pendingQueueDao().updateRetry(messageUuid, retryCount, nextRetryAt, lastError)
    }

    override suspend fun updatePendingEncryptedEnvelope(
        messageUuid: String,
        encryptedEnvelopeBase64: String
    ) = withUnlockedDb { db ->
        db.pendingQueueDao().updateEncryptedEnvelope(messageUuid, encryptedEnvelopeBase64)
    }

    override suspend fun deletePendingItem(messageUuid: String) = withUnlockedDb { db ->
        db.pendingQueueDao().deleteByUuid(messageUuid)
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    private suspend fun <T> withUnlockedDb(block: suspend (AppDatabase) -> T): T =
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val db = activeDatabase
                    ?: throw IllegalStateException("Vault is locked. Unlock the vault before accessing data.")
                block(db)
            }
        }

    private fun closeAndWipeLocked() {
        val listenersSnapshot = synchronized(lockListeners) { lockListeners.toList() }
        listenersSnapshot.forEach { listener -> runCatching { listener() } }
        runCatching { activeDatabase?.close() }
        activeDatabase = null
        KeyDerivationManager.wipe(activeKey)
        activeKey = null
        _isUnlocked.value = false
    }

    private fun deleteDatabaseFiles() {
        appContext.deleteDatabase(AppDatabase.DATABASE_NAME)
    }

    companion object {
        const val MAX_DISPLAY_NAME_LENGTH = 32
        const val MAX_CONTACT_ALIAS_LENGTH = 40

        /**
         * Normalizes a user-chosen local nickname: trims surrounding whitespace, collapses internal
         * line breaks/spaces, enforces [MAX_DISPLAY_NAME_LENGTH], and falls back to
         * [IdentityEntity.DEFAULT_DISPLAY_NAME] if blank.
         */
        fun normalizeDisplayName(raw: String): String {
            val cleaned = raw
                .replace(Regex("[\\r\\n\\t]+"), " ")
                .replace(Regex(" {2,}"), " ")
                .trim()
                .take(MAX_DISPLAY_NAME_LENGTH)
            return cleaned.ifEmpty { IdentityEntity.DEFAULT_DISPLAY_NAME }
        }

        /**
         * Sanitizes a contact alias for local storage: trims whitespace, collapses line breaks/spaces,
         * caps length at [MAX_CONTACT_ALIAS_LENGTH], and returns `null` if blank.
         */
        fun sanitizeContactAlias(raw: String): String? {
            val cleaned = raw
                .replace(Regex("[\\r\\n\\t]+"), " ")
                .replace(Regex(" {2,}"), " ")
                .trim()
                .take(MAX_CONTACT_ALIAS_LENGTH)
            return cleaned.takeIf { it.isNotEmpty() }
        }
    }
}
