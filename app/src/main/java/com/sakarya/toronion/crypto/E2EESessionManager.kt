package com.sakarya.toronion.crypto

import com.sakarya.toronion.data.local.CryptoIdentityEntity
import com.sakarya.toronion.data.local.RatchetSessionEntity
import com.sakarya.toronion.data.local.SkippedKeyEntity
import com.sakarya.toronion.data.local.VaultStore
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Month 3 — Task 5.1: End-to-End Encryption Session Manager.
 *
 * Coordinates:
 * - Lazy creation and SQLCipher persistence of the device's static X25519 identity ([CryptoIdentityEntity]).
 * - Per-peer 3-message `Noise_XX_25519_ChaChaPoly_SHA256` handshakes.
 * - Per-peer [DoubleRatchetSession] encryption and atomic decryption, synchronized via a [Mutex].
 * - Immediate persistence of every updated ratchet state and skipped key into `onion_vault.db`,
 *   plus automatic in-memory key wiping when the vault is locked.
 */
class E2EESessionManager(
    private val vaultRepository: VaultStore
) {
    private data class CachedPeerSession(
        val peerOnionAddress: String,
        val peerStaticPublicKeyBase64: String,
        val safetyNumber: String,
        val session: DoubleRatchetSession
    )

    private val mutex = Mutex()
    private val pendingHandshakes = mutableMapOf<String, NoiseHandshake>()
    private val activeSessions = mutableMapOf<String, CachedPeerSession>()

    init {
        vaultRepository.addOnLockListener {
            clearInMemorySessionsBlocking()
        }
    }

    /**
     * Returns the device's static X25519 identity keypair, lazily generating and storing it
     * inside the unlocked SQLCipher vault on first access.
     */
    suspend fun getOrCreateLocalIdentity(): X25519KeyPair = mutex.withLock {
        loadOrCreateLocalIdentityLocked()
    }

    /** Returns true if an active or persisted E2EE session exists for [peerOnionAddress]. */
    suspend fun hasSession(peerOnionAddress: String): Boolean = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        if (activeSessions.containsKey(peer)) return@withLock true
        vaultRepository.getRatchetSession(peer) != null
    }

    /** Returns the persisted/cached safety number fingerprint for [peerOnionAddress], or null if none. */
    suspend fun getSafetyNumber(peerOnionAddress: String): String? = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        activeSessions[peer]?.safetyNumber
            ?: vaultRepository.getRatchetSession(peer)?.safetyNumber
    }

    /**
     * Initiator Step 1: Starts a `Noise_XX` handshake with [peerOnionAddress] and returns Message 1 (32 bytes).
     */
    suspend fun initiateHandshake(peerOnionAddress: String): ByteArray = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        val localIdentity = loadOrCreateLocalIdentityLocked()
        try {
            pendingHandshakes.remove(peer)?.wipe()
            val handshake = NoiseHandshake.createInitiator(localIdentity.copy())
            val msg1 = handshake.writeMessage1()
            pendingHandshakes[peer] = handshake
            msg1
        } finally {
            localIdentity.wipe()
        }
    }

    /**
     * Responder Step 1+2: Processes Message 1 from [peerOnionAddress] and returns Message 2 (128 bytes).
     */
    suspend fun respondToHandshakeMessage1(
        peerOnionAddress: String,
        message1: ByteArray
    ): ByteArray = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        val localIdentity = loadOrCreateLocalIdentityLocked()
        try {
            pendingHandshakes.remove(peer)?.wipe()
            val handshake = NoiseHandshake.createResponder(localIdentity.copy())
            try {
                handshake.readMessage1(message1)
                val msg2 = handshake.writeMessage2()
                pendingHandshakes[peer] = handshake
                msg2
            } catch (t: Throwable) {
                handshake.wipe()
                throw t
            }
        } finally {
            localIdentity.wipe()
        }
    }

    /**
     * Initiator Step 2+3: Authenticates Responder's Message 2, generates Message 3 (64 bytes),
     * initializes the Initiator [DoubleRatchetSession], and persists it into SQLCipher.
     *
     * Returns `(message3Bytes, safetyNumber)`.
     */
    suspend fun completeInitiatorHandshake(
        peerOnionAddress: String,
        message2: ByteArray
    ): Pair<ByteArray, String> = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        val handshake = pendingHandshakes[peer]
            ?: throw CryptoProtocolException("No pending Noise_XX initiator handshake for $peer.")

        val (msg3, result) = try {
            handshake.readMessage2(message2)
            handshake.writeMessage3()
        } catch (t: Throwable) {
            pendingHandshakes.remove(peer)?.wipe()
            throw t
        }
        pendingHandshakes.remove(peer)

        try {
            val remoteRatchetPub = result.remoteInitialRatchetPublicKey
                ?: throw CryptoProtocolException("Missing Responder initial Double Ratchet public key.")
            val session = DoubleRatchetSession.initInitiator(
                rootKey = result.rootKey,
                remoteRatchetPublicKey = remoteRatchetPub
            )
            val cached = CachedPeerSession(
                peerOnionAddress = peer,
                peerStaticPublicKeyBase64 = CryptoPrimitives.toBase64(result.remoteStaticPublicKey),
                safetyNumber = result.safetyNumber,
                session = session
            )
            activeSessions.remove(peer)?.session?.wipe()
            activeSessions[peer] = cached
            persistSessionLocked(cached)
            msg3 to result.safetyNumber
        } finally {
            result.wipeSecrets()
        }
    }

    /**
     * Responder Step 3: Authenticates Initiator's Message 3, initializes the Responder
     * [DoubleRatchetSession], persists it into SQLCipher, and returns the shared safety number.
     */
    suspend fun completeResponderHandshake(
        peerOnionAddress: String,
        message3: ByteArray
    ): String = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        val handshake = pendingHandshakes[peer]
            ?: throw CryptoProtocolException("No pending Noise_XX responder handshake for $peer.")

        val result = try {
            handshake.readMessage3(message3)
        } catch (t: Throwable) {
            pendingHandshakes.remove(peer)?.wipe()
            throw t
        }
        pendingHandshakes.remove(peer)

        try {
            val localRatchetKp = result.localInitialRatchetKeyPair
                ?: throw CryptoProtocolException("Missing Responder initial Double Ratchet keypair.")
            val session = DoubleRatchetSession.initResponder(
                rootKey = result.rootKey,
                localInitialRatchetKeyPair = localRatchetKp
            )
            val cached = CachedPeerSession(
                peerOnionAddress = peer,
                peerStaticPublicKeyBase64 = CryptoPrimitives.toBase64(result.remoteStaticPublicKey),
                safetyNumber = result.safetyNumber,
                session = session
            )
            activeSessions.remove(peer)?.session?.wipe()
            activeSessions[peer] = cached
            persistSessionLocked(cached)
            result.safetyNumber
        } finally {
            result.wipeSecrets()
        }
    }

    /**
     * Encrypts [plaintext] for [peerOnionAddress] using their persisted Double Ratchet session
     * and immediately saves the advanced ratchet state into SQLCipher.
     */
    suspend fun encryptForPeer(
        peerOnionAddress: String,
        plaintext: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): RatchetEnvelope = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        val cached = getOrLoadSessionLocked(peer)
        val envelope = cached.session.encrypt(plaintext, associatedData)
        persistSessionLocked(cached)
        envelope
    }

    /** Convenience alias for [encryptForPeer]. */
    suspend fun encryptMessage(
        peerOnionAddress: String,
        plaintext: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): RatchetEnvelope = encryptForPeer(peerOnionAddress, plaintext, associatedData)

    /**
     * Atomically decrypts [envelope] from [peerOnionAddress] and immediately persists the updated
     * ratchet state and skipped keys into SQLCipher.
     */
    suspend fun decryptFromPeer(
        peerOnionAddress: String,
        envelope: RatchetEnvelope,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        val cached = getOrLoadSessionLocked(peer)
        val plaintext = cached.session.decrypt(envelope, associatedData)
        persistSessionLocked(cached)
        plaintext
    }

    /** Convenience alias for [decryptFromPeer]. */
    suspend fun decryptMessage(
        peerOnionAddress: String,
        envelope: RatchetEnvelope,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray = decryptFromPeer(peerOnionAddress, envelope, associatedData)

    /** Deletes a peer's E2EE session both from memory and from SQLCipher. */
    suspend fun deleteSession(peerOnionAddress: String) = mutex.withLock {
        val peer = normalizePeerKey(peerOnionAddress)
        pendingHandshakes.remove(peer)?.wipe()
        activeSessions.remove(peer)?.session?.wipe()
        vaultRepository.deleteRatchetSession(peer)
    }

    /** Wipes all in-memory handshakes and Double Ratchet sessions (e.g., when locking the vault). */
    suspend fun clearInMemorySessions() = mutex.withLock {
        wipeInMemoryLocked()
    }

    private fun clearInMemorySessionsBlocking() {
        synchronized(this) {
            wipeInMemoryLocked()
        }
    }

    private fun wipeInMemoryLocked() {
        pendingHandshakes.values.forEach { it.wipe() }
        pendingHandshakes.clear()
        activeSessions.values.forEach { it.session.wipe() }
        activeSessions.clear()
    }

    private suspend fun loadOrCreateLocalIdentityLocked(): X25519KeyPair {
        val existing = vaultRepository.getCryptoIdentity()
        if (existing != null) {
            return X25519KeyPair(
                privateKey = CryptoPrimitives.fromBase64(existing.staticPrivateKeyBase64),
                publicKey = CryptoPrimitives.fromBase64(existing.staticPublicKeyBase64)
            )
        }
        val generated = CryptoPrimitives.generateX25519KeyPair()
        vaultRepository.saveCryptoIdentity(
            CryptoIdentityEntity(
                id = CryptoIdentityEntity.SINGLETON_ID,
                staticPrivateKeyBase64 = CryptoPrimitives.toBase64(generated.privateKey),
                staticPublicKeyBase64 = CryptoPrimitives.toBase64(generated.publicKey)
            )
        )
        return generated
    }

    private suspend fun getOrLoadSessionLocked(peer: String): CachedPeerSession {
        activeSessions[peer]?.let { return it }

        val entity = vaultRepository.getRatchetSession(peer)
            ?: throw CryptoProtocolException("No E2EE Double Ratchet session found for peer: $peer")
        val skippedEntities = vaultRepository.getSkippedKeys(peer)

        val skippedMap = LinkedHashMap<SkippedKeyId, ByteArray>(skippedEntities.size)
        for (item in skippedEntities) {
            skippedMap[SkippedKeyId(item.dhPublicKeyBase64, item.messageNumber)] =
                CryptoPrimitives.fromBase64(item.messageKeyBase64)
        }

        val state = DoubleRatchetState(
            dhSelfPrivate = CryptoPrimitives.fromBase64(entity.dhSelfPrivateBase64),
            dhSelfPublic = CryptoPrimitives.fromBase64(entity.dhSelfPublicBase64),
            dhRemotePublic = entity.dhRemotePublicBase64?.let { CryptoPrimitives.fromBase64(it) },
            rootKey = CryptoPrimitives.fromBase64(entity.rootKeyBase64),
            sendChainKey = entity.sendChainKeyBase64?.let { CryptoPrimitives.fromBase64(it) },
            recvChainKey = entity.recvChainKeyBase64?.let { CryptoPrimitives.fromBase64(it) },
            sendCount = entity.sendCount,
            recvCount = entity.recvCount,
            previousSendCount = entity.previousSendCount,
            skippedKeys = skippedMap
        )

        val session = try {
            DoubleRatchetSession.fromState(state)
        } finally {
            state.wipe()
        }

        val cached = CachedPeerSession(
            peerOnionAddress = peer,
            peerStaticPublicKeyBase64 = entity.peerStaticPublicKeyBase64,
            safetyNumber = entity.safetyNumber,
            session = session
        )
        activeSessions[peer] = cached
        return cached
    }

    private suspend fun persistSessionLocked(cached: CachedPeerSession) {
        val snapshot = cached.session.exportState()
        try {
            val now = System.currentTimeMillis()
            val entity = RatchetSessionEntity(
                peerOnionAddress = cached.peerOnionAddress,
                peerStaticPublicKeyBase64 = cached.peerStaticPublicKeyBase64,
                safetyNumber = cached.safetyNumber,
                dhSelfPrivateBase64 = CryptoPrimitives.toBase64(snapshot.dhSelfPrivate),
                dhSelfPublicBase64 = CryptoPrimitives.toBase64(snapshot.dhSelfPublic),
                dhRemotePublicBase64 = snapshot.dhRemotePublic?.let { CryptoPrimitives.toBase64(it) },
                rootKeyBase64 = CryptoPrimitives.toBase64(snapshot.rootKey),
                sendChainKeyBase64 = snapshot.sendChainKey?.let { CryptoPrimitives.toBase64(it) },
                recvChainKeyBase64 = snapshot.recvChainKey?.let { CryptoPrimitives.toBase64(it) },
                sendCount = snapshot.sendCount,
                recvCount = snapshot.recvCount,
                previousSendCount = snapshot.previousSendCount,
                updatedAt = now
            )
            val skippedEntities = snapshot.skippedKeys.map { (id, keyBytes) ->
                SkippedKeyEntity(
                    peerOnionAddress = cached.peerOnionAddress,
                    dhPublicKeyBase64 = id.dhPublicKeyBase64,
                    messageNumber = id.messageNumber,
                    messageKeyBase64 = CryptoPrimitives.toBase64(keyBytes),
                    createdAt = now
                )
            }
            vaultRepository.saveRatchetSessionWithSkippedKeys(entity, skippedEntities)
        } finally {
            snapshot.wipe()
        }
    }

    private fun normalizePeerKey(raw: String): String {
        val cleaned = raw.trim().lowercase()
        require(cleaned.isNotEmpty()) { "Peer onion address must not be empty." }
        return cleaned
    }
}
