package com.sakarya.toronion.crypto

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Lookup key for a skipped Double Ratchet message key (used for out-of-order Tor delivery).
 */
data class SkippedKeyId(
    val dhPublicKeyBase64: String,
    val messageNumber: Int
)

/**
 * Encrypted Double Ratchet message envelope containing the ratchet header, AEAD nonce,
 * and ChaCha20-Poly1305 ciphertext (including 16-byte authentication tag).
 */
class RatchetEnvelope(
    val dhPublicKey: ByteArray,
    val previousChainLength: Int,
    val messageNumber: Int,
    val nonce: ByteArray,
    val ciphertext: ByteArray
) {
    init {
        require(dhPublicKey.size == CryptoPrimitives.KEY_SIZE) {
            "Envelope DH public key must be ${CryptoPrimitives.KEY_SIZE} bytes."
        }
        require(previousChainLength >= 0) { "previousChainLength must be non-negative." }
        require(messageNumber >= 0) { "messageNumber must be non-negative." }
        require(nonce.size == CryptoPrimitives.NONCE_SIZE) {
            "Envelope nonce must be ${CryptoPrimitives.NONCE_SIZE} bytes."
        }
        require(ciphertext.size >= CryptoPrimitives.TAG_SIZE) {
            "Envelope ciphertext must be at least ${CryptoPrimitives.TAG_SIZE} bytes."
        }
    }

    /** Encodes the 40-byte Double Ratchet header (`dhPublicKey || PN || N`). */
    fun headerBytes(): ByteArray {
        val buf = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.BIG_ENDIAN)
        buf.put(dhPublicKey)
        buf.putInt(previousChainLength)
        buf.putInt(messageNumber)
        return buf.array()
    }

    /** Binds caller-provided [associatedData] (length-prefixed) and [headerBytes] for AEAD. */
    fun buildAssociatedData(associatedData: ByteArray): ByteArray {
        val header = headerBytes()
        val buf = ByteBuffer.allocate(4 + associatedData.size + header.size).order(ByteOrder.BIG_ENDIAN)
        buf.putInt(associatedData.size)
        buf.put(associatedData)
        buf.put(header)
        return buf.array()
    }

    /** Serializes the full envelope to a compact binary wire representation. */
    fun toBytes(): ByteArray {
        val buf = ByteBuffer.allocate(FIXED_OVERHEAD + ciphertext.size).order(ByteOrder.BIG_ENDIAN)
        buf.put(dhPublicKey)
        buf.putInt(previousChainLength)
        buf.putInt(messageNumber)
        buf.put(nonce)
        buf.put(ciphertext)
        return buf.array()
    }

    override fun toString(): String {
        return "RatchetEnvelope(dhPub=${CryptoPrimitives.toBase64(dhPublicKey)}, " +
            "PN=$previousChainLength, N=$messageNumber, ciphertextBytes=${ciphertext.size})"
    }

    companion object {
        const val HEADER_SIZE = CryptoPrimitives.KEY_SIZE + 4 + 4 // 40 bytes
        private const val FIXED_OVERHEAD = HEADER_SIZE + CryptoPrimitives.NONCE_SIZE // 52 bytes

        fun fromBytes(raw: ByteArray): RatchetEnvelope {
            if (raw.size < FIXED_OVERHEAD + CryptoPrimitives.TAG_SIZE) {
                throw CryptoProtocolException("RatchetEnvelope binary payload is too short (${raw.size} bytes).")
            }
            val buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
            val dhPub = ByteArray(CryptoPrimitives.KEY_SIZE)
            buf.get(dhPub)
            val pn = buf.int
            val n = buf.int
            val nonce = ByteArray(CryptoPrimitives.NONCE_SIZE)
            buf.get(nonce)
            val ciphertext = ByteArray(buf.remaining())
            buf.get(ciphertext)
            if (pn < 0 || n < 0) {
                throw CryptoProtocolException("RatchetEnvelope contains negative counters (PN=$pn, N=$n).")
            }
            return RatchetEnvelope(
                dhPublicKey = dhPub,
                previousChainLength = pn,
                messageNumber = n,
                nonce = nonce,
                ciphertext = ciphertext
            )
        }
    }
}

/**
 * Serializable snapshot of a [DoubleRatchetSession]'s full cryptographic state for SQLCipher persistence.
 *
 * [toString] redacts all private/symmetric keys.
 */
class DoubleRatchetState(
    var dhSelfPrivate: ByteArray,
    var dhSelfPublic: ByteArray,
    var dhRemotePublic: ByteArray?,
    var rootKey: ByteArray,
    var sendChainKey: ByteArray?,
    var recvChainKey: ByteArray?,
    var sendCount: Int,
    var recvCount: Int,
    var previousSendCount: Int,
    val skippedKeys: MutableMap<SkippedKeyId, ByteArray>
) {
    fun deepCopy(): DoubleRatchetState {
        val copiedSkipped = LinkedHashMap<SkippedKeyId, ByteArray>(skippedKeys.size)
        for ((id, keyBytes) in skippedKeys) {
            copiedSkipped[id] = keyBytes.copyOf()
        }
        return DoubleRatchetState(
            dhSelfPrivate = dhSelfPrivate.copyOf(),
            dhSelfPublic = dhSelfPublic.copyOf(),
            dhRemotePublic = dhRemotePublic?.copyOf(),
            rootKey = rootKey.copyOf(),
            sendChainKey = sendChainKey?.copyOf(),
            recvChainKey = recvChainKey?.copyOf(),
            sendCount = sendCount,
            recvCount = recvCount,
            previousSendCount = previousSendCount,
            skippedKeys = copiedSkipped
        )
    }

    fun wipe() {
        CryptoPrimitives.wipe(dhSelfPrivate, rootKey, sendChainKey, recvChainKey)
        for (k in skippedKeys.values) {
            CryptoPrimitives.wipe(k)
        }
        skippedKeys.clear()
    }

    override fun toString(): String {
        return "DoubleRatchetState(dhSelfPrivate=[REDACTED], rootKey=[REDACTED], " +
            "sendChainKey=[REDACTED], recvChainKey=[REDACTED], " +
            "Ns=$sendCount, Nr=$recvCount, PN=$previousSendCount, skippedKeys=${skippedKeys.size})"
    }
}

/**
 * Month 3 — Task 5.1: Signal Double Ratchet Session.
 *
 * Guarantees:
 * - **Forward Secrecy:** Symmetric chain ratcheting advances on every message and destroys old keys.
 * - **Post-Compromise Security:** DH Ratchet rotates X25519 keys on every reply turn.
 * - **Out-of-Order Delivery:** Caches skipped message keys up to [MAX_SKIP] (100) for delayed Tor packets.
 * - **Atomic Decryption:** All state transitions are staged on a deep copy and committed ONLY after
 *   ChaCha20-Poly1305 AEAD verification succeeds, preventing state corruption from tampered/replayed packets.
 */
class DoubleRatchetSession private constructor(
    private var state: DoubleRatchetState
) {
    val currentDhSelfPublicKey: ByteArray
        get() = state.dhSelfPublic.copyOf()

    val sendCount: Int
        get() = state.sendCount

    val recvCount: Int
        get() = state.recvCount

    val skippedKeyCount: Int
        get() = state.skippedKeys.size

    /**
     * Encrypts [plaintext] using the current sending chain and advances `sendChainKey` and `Ns`.
     *
     * Header bytes (`dhPublicKey || PN || N`) are authenticated alongside [associatedData].
     */
    fun encrypt(
        plaintext: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): RatchetEnvelope {
        val currentSendChain = state.sendChainKey
            ?: throw CryptoProtocolException(
                "Sending chain is not initialized. Responder must receive the initial message first."
            )

        val (messageKey, nextSendChainKey) = CryptoPrimitives.kdfChainKey(currentSendChain)
        val nonce = CryptoPrimitives.randomBytes(CryptoPrimitives.NONCE_SIZE)
        val headerPlaceholder = RatchetEnvelope(
            dhPublicKey = state.dhSelfPublic.copyOf(),
            previousChainLength = state.previousSendCount,
            messageNumber = state.sendCount,
            nonce = nonce,
            ciphertext = ByteArray(CryptoPrimitives.TAG_SIZE)
        )
        val fullAd = headerPlaceholder.buildAssociatedData(associatedData)

        val ciphertext = try {
            CryptoPrimitives.aeadEncrypt(
                key32 = messageKey,
                nonce12 = nonce,
                plaintext = plaintext,
                associatedData = fullAd
            )
        } finally {
            CryptoPrimitives.wipe(messageKey)
        }

        CryptoPrimitives.wipe(state.sendChainKey)
        state.sendChainKey = nextSendChainKey
        val msgNumber = state.sendCount
        state.sendCount += 1

        return RatchetEnvelope(
            dhPublicKey = state.dhSelfPublic.copyOf(),
            previousChainLength = state.previousSendCount,
            messageNumber = msgNumber,
            nonce = nonce,
            ciphertext = ciphertext
        )
    }

    /**
     * Decrypts [envelope] atomically.
     *
     * If authentication fails, or if the packet is a replay or violates [MAX_SKIP], an exception is
     * thrown and the live session state remains 100% unmodified.
     */
    fun decrypt(
        envelope: RatchetEnvelope,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray {
        val fullAd = envelope.buildAssociatedData(associatedData)
        val skippedId = SkippedKeyId(
            dhPublicKeyBase64 = CryptoPrimitives.toBase64(envelope.dhPublicKey),
            messageNumber = envelope.messageNumber
        )

        // 1. Check previously skipped keys first (out-of-order / delayed Tor message).
        val existingSkippedKey = state.skippedKeys[skippedId]
        if (existingSkippedKey != null) {
            val plaintext = CryptoPrimitives.aeadDecrypt(
                key32 = existingSkippedKey,
                nonce12 = envelope.nonce,
                ciphertext = envelope.ciphertext,
                associatedData = fullAd
            )
            // Commit only after AEAD verification succeeded.
            val removed = state.skippedKeys.remove(skippedId)
            CryptoPrimitives.wipe(removed)
            return plaintext
        }

        // 2. Stage all state transitions on an isolated copy so tampered packets never corrupt state.
        val staged = state.deepCopy()
        var committed = false
        try {
            val isNewRemoteDh = staged.dhRemotePublic == null ||
                !CryptoPrimitives.constantTimeEquals(envelope.dhPublicKey, staged.dhRemotePublic!!)

            if (isNewRemoteDh) {
                if (staged.recvChainKey != null) {
                    skipMessageKeys(staged, envelope.previousChainLength)
                }
                dhRatchetStep(staged, envelope.dhPublicKey)
            }

            if (envelope.messageNumber < staged.recvCount) {
                throw CryptoVerificationException(
                    "Replay or already-decrypted message rejected (N=${envelope.messageNumber}, Nr=${staged.recvCount})."
                )
            }

            skipMessageKeys(staged, envelope.messageNumber)

            val recvChain = staged.recvChainKey
                ?: throw CryptoProtocolException("Receiving chain key is not initialized.")

            val (messageKey, nextRecvChainKey) = CryptoPrimitives.kdfChainKey(recvChain)
            CryptoPrimitives.wipe(staged.recvChainKey)
            staged.recvChainKey = nextRecvChainKey
            staged.recvCount += 1

            val plaintext = try {
                CryptoPrimitives.aeadDecrypt(
                    key32 = messageKey,
                    nonce12 = envelope.nonce,
                    ciphertext = envelope.ciphertext,
                    associatedData = fullAd
                )
            } finally {
                CryptoPrimitives.wipe(messageKey)
            }

            // 3. AEAD verification succeeded -> atomically swap staged state into live session.
            val previousLiveState = state
            state = staged
            committed = true
            previousLiveState.wipe()

            return plaintext
        } finally {
            if (!committed) {
                staged.wipe()
            }
        }
    }

    /** Returns an independent deep copy of the current state for SQLCipher persistence. */
    fun exportState(): DoubleRatchetState = state.deepCopy()

    /** Wipes all live session secrets from memory. */
    fun wipe() {
        state.wipe()
    }

    private fun skipMessageKeys(target: DoubleRatchetState, until: Int) {
        if (until < target.recvCount) return
        val toSkip = until - target.recvCount
        if (toSkip > MAX_SKIP || target.skippedKeys.size + toSkip > MAX_SKIP) {
            throw CryptoProtocolException(
                "Skipped message keys limit exceeded (requested=$toSkip, stored=${target.skippedKeys.size}, MAX_SKIP=$MAX_SKIP)."
            )
        }

        val remoteDh = target.dhRemotePublic ?: return
        val remoteDhB64 = CryptoPrimitives.toBase64(remoteDh)
        var chainKey = target.recvChainKey ?: return

        while (target.recvCount < until) {
            val (mk, nextCk) = CryptoPrimitives.kdfChainKey(chainKey)
            CryptoPrimitives.wipe(chainKey)
            chainKey = nextCk
            target.skippedKeys[SkippedKeyId(remoteDhB64, target.recvCount)] = mk
            target.recvCount += 1
        }
        target.recvChainKey = chainKey
    }

    private fun dhRatchetStep(target: DoubleRatchetState, remoteDhPublicKey: ByteArray) {
        target.previousSendCount = target.sendCount
        target.sendCount = 0
        target.recvCount = 0
        target.dhRemotePublic = remoteDhPublicKey.copyOf()

        // Step A: Derive receiving chain from (dhSelfPrivate, new dhRemotePublic).
        val dhRecv = CryptoPrimitives.x25519Dh(target.dhSelfPrivate, remoteDhPublicKey)
        val (rootKey1, newRecvChainKey) = try {
            CryptoPrimitives.kdfRootKey(target.rootKey, dhRecv)
        } finally {
            CryptoPrimitives.wipe(dhRecv)
        }
        CryptoPrimitives.wipe(target.rootKey, target.recvChainKey)

        // Step B: Rotate our own X25519 keypair and derive a fresh sending chain.
        val newSelfKp = CryptoPrimitives.generateX25519KeyPair()
        val dhSend = CryptoPrimitives.x25519Dh(newSelfKp.privateKey, remoteDhPublicKey)
        val (rootKey2, newSendChainKey) = try {
            CryptoPrimitives.kdfRootKey(rootKey1, dhSend)
        } finally {
            CryptoPrimitives.wipe(dhSend, rootKey1)
        }

        CryptoPrimitives.wipe(target.dhSelfPrivate, target.sendChainKey)
        target.dhSelfPrivate = newSelfKp.privateKey
        target.dhSelfPublic = newSelfKp.publicKey
        target.rootKey = rootKey2
        target.recvChainKey = newRecvChainKey
        target.sendChainKey = newSendChainKey
    }

    companion object {
        /** Maximum number of skipped message keys allowed to prevent memory/CPU DoS. */
        const val MAX_SKIP = 100

        /**
         * Initializes the Initiator's Double Ratchet session right after `Noise_XX` completes.
         * Performs the first DH ratchet step against [remoteRatchetPublicKey] so Initiator can send immediately.
         */
        fun initInitiator(
            rootKey: ByteArray,
            remoteRatchetPublicKey: ByteArray
        ): DoubleRatchetSession {
            require(rootKey.size == CryptoPrimitives.KEY_SIZE) { "Root key must be 32 bytes." }
            require(remoteRatchetPublicKey.size == CryptoPrimitives.KEY_SIZE) {
                "Remote ratchet public key must be 32 bytes."
            }

            val dhSelf = CryptoPrimitives.generateX25519KeyPair()
            val dhOut = CryptoPrimitives.x25519Dh(dhSelf.privateKey, remoteRatchetPublicKey)
            val (newRootKey, sendChainKey) = try {
                CryptoPrimitives.kdfRootKey(rootKey, dhOut)
            } finally {
                CryptoPrimitives.wipe(dhOut)
            }

            return DoubleRatchetSession(
                DoubleRatchetState(
                    dhSelfPrivate = dhSelf.privateKey,
                    dhSelfPublic = dhSelf.publicKey,
                    dhRemotePublic = remoteRatchetPublicKey.copyOf(),
                    rootKey = newRootKey,
                    sendChainKey = sendChainKey,
                    recvChainKey = null,
                    sendCount = 0,
                    recvCount = 0,
                    previousSendCount = 0,
                    skippedKeys = LinkedHashMap()
                )
            )
        }

        /**
         * Initializes the Responder's Double Ratchet session right after `Noise_XX` completes,
         * using the initial X25519 ratchet keypair whose public key was sent in Noise Message 2.
         */
        fun initResponder(
            rootKey: ByteArray,
            localInitialRatchetKeyPair: X25519KeyPair
        ): DoubleRatchetSession {
            require(rootKey.size == CryptoPrimitives.KEY_SIZE) { "Root key must be 32 bytes." }
            val kp = localInitialRatchetKeyPair.copy()
            return DoubleRatchetSession(
                DoubleRatchetState(
                    dhSelfPrivate = kp.privateKey,
                    dhSelfPublic = kp.publicKey,
                    dhRemotePublic = null,
                    rootKey = rootKey.copyOf(),
                    sendChainKey = null,
                    recvChainKey = null,
                    sendCount = 0,
                    recvCount = 0,
                    previousSendCount = 0,
                    skippedKeys = LinkedHashMap()
                )
            )
        }

        /** Restores a [DoubleRatchetSession] from a persisted [DoubleRatchetState] snapshot. */
        fun fromState(state: DoubleRatchetState): DoubleRatchetSession {
            return DoubleRatchetSession(state.deepCopy())
        }
    }
}
