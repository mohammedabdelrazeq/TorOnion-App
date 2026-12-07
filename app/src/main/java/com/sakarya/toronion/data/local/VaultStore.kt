package com.sakarya.toronion.data.local

import kotlinx.coroutines.flow.StateFlow

/**
 * Storage contract for encrypted vault operations shared by [com.sakarya.toronion.crypto.E2EESessionManager],
 * [com.sakarya.toronion.tor.TorP2PTransport], and [com.sakarya.toronion.queue.MessageQueueManager].
 *
 * Implemented in production by [VaultRepository] (SQLCipher Room DB) and mockable with an
 * in-memory store for pure-JVM loopback protocol integration tests.
 */
interface VaultStore {
    val isUnlocked: StateFlow<Boolean>

    fun addOnLockListener(listener: () -> Unit)

    // Tor v3 Onion identity
    suspend fun getOnionIdentity(): IdentityEntity?

    // Contacts
    suspend fun getContact(onionAddress: String): ContactEntity?
    suspend fun saveContact(
        onionAddress: String,
        alias: String,
        addedAt: Long = System.currentTimeMillis()
    )
    suspend fun renameContact(onionAddress: String, newAlias: String): Result<Unit>

    // Messages
    suspend fun insertMessage(
        peerOnionAddress: String,
        content: String,
        isOutgoing: Boolean,
        status: String = if (isOutgoing) MessageStatus.SENT else MessageStatus.RECEIVED,
        timestamp: Long = System.currentTimeMillis(),
        messageUuid: String = "",
        ciphertextPreview: String? = null,
        ratchetNumber: Int? = null
    ): Long

    suspend fun findMessageByUuid(messageUuid: String): MessageEntity?
    suspend fun markMessageStatusByUuid(messageUuid: String, status: String)
    suspend fun updateMessageCryptoMetadata(
        messageUuid: String,
        ciphertextPreview: String?,
        ratchetNumber: Int?
    )
    suspend fun getMessagesForPeer(peerOnionAddress: String): List<MessageEntity>

    // E2EE Crypto Identity & Double Ratchet sessions
    suspend fun getCryptoIdentity(): CryptoIdentityEntity?
    suspend fun saveCryptoIdentity(identity: CryptoIdentityEntity)
    suspend fun getRatchetSession(peerOnionAddress: String): RatchetSessionEntity?
    suspend fun getAllRatchetSessions(): List<RatchetSessionEntity>
    suspend fun getSkippedKeys(peerOnionAddress: String): List<SkippedKeyEntity>
    suspend fun saveRatchetSessionWithSkippedKeys(
        session: RatchetSessionEntity,
        skippedKeys: List<SkippedKeyEntity>
    )
    suspend fun deleteRatchetSession(peerOnionAddress: String)

    // Store-and-Forward Pending Queue
    suspend fun insertPendingItem(item: PendingQueueEntity)
    suspend fun getPendingItemByUuid(messageUuid: String): PendingQueueEntity?
    suspend fun getDuePendingItems(now: Long): List<PendingQueueEntity>
    suspend fun getAllPendingItems(): List<PendingQueueEntity>
    suspend fun getPendingCount(): Int
    suspend fun getNextPendingRetryTime(): Long?
    suspend fun updatePendingRetry(
        messageUuid: String,
        retryCount: Int,
        nextRetryAt: Long,
        lastError: String?
    )
    suspend fun updatePendingEncryptedEnvelope(
        messageUuid: String,
        encryptedEnvelopeBase64: String
    )
    suspend fun deletePendingItem(messageUuid: String)
}
