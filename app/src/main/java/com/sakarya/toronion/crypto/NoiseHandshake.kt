package com.sakarya.toronion.crypto

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Output of a completed 3-message `Noise_XX_25519_ChaChaPoly_SHA256` mutual-authentication handshake.
 *
 * - [rootKey]: 32-byte shared initial Double Ratchet root key (identical on both peers).
 * - [handshakeHash]: 32-byte Noise transcript hash `h` (identical on both peers).
 * - [remoteStaticPublicKey]: Authenticated 32-byte static X25519 public key of the remote peer.
 * - [remoteInitialRatchetPublicKey]: On Initiator, the Responder's 32-byte initial Double Ratchet public key.
 * - [localInitialRatchetKeyPair]: On Responder, the locally generated initial Double Ratchet keypair.
 * - [safetyNumber]: Human-readable fingerprint derived from [handshakeHash].
 */
class NoiseHandshakeResult(
    val rootKey: ByteArray,
    val handshakeHash: ByteArray,
    val remoteStaticPublicKey: ByteArray,
    val remoteInitialRatchetPublicKey: ByteArray?,
    val localInitialRatchetKeyPair: X25519KeyPair?
) {
    val safetyNumber: String = CryptoPrimitives.computeSafetyNumber(handshakeHash)

    fun wipeSecrets() {
        CryptoPrimitives.wipe(rootKey)
        localInitialRatchetKeyPair?.wipe()
    }

    override fun toString(): String {
        return "NoiseHandshakeResult(rootKey=[REDACTED], safetyNumber=$safetyNumber, " +
            "remoteStaticPublicKey=${CryptoPrimitives.toBase64(remoteStaticPublicKey)})"
    }
}

/**
 * Month 3 — Task 5.1: `Noise_XX_25519_ChaChaPoly_SHA256` Mutual-Authentication Handshake.
 *
 * Implements the 3-message Noise XX pattern:
 * - Message 1 (Initiator -> Responder): `-> e`
 * - Message 2 (Responder -> Initiator): `<- e, ee, s, es` + encrypted 32-byte initial DR public key
 * - Message 3 (Initiator -> Responder): `-> s, se`
 *
 * After Message 3 completes, both peers derive identical `(rootKey, handshakeHash, safetyNumber)`
 * and immediately bootstrap a Signal [DoubleRatchetSession].
 */
class NoiseHandshake private constructor(
    private val isInitiator: Boolean,
    private val localStaticKeyPair: X25519KeyPair,
    prologue: ByteArray
) {
    private enum class Step {
        INITIATOR_SEND_M1,
        INITIATOR_RECV_M2,
        INITIATOR_SEND_M3,
        RESPONDER_RECV_M1,
        RESPONDER_SEND_M2,
        RESPONDER_RECV_M3,
        COMPLETE
    }

    private var step: Step = if (isInitiator) Step.INITIATOR_SEND_M1 else Step.RESPONDER_RECV_M1
    private val symmetricState = SymmetricState(PROTOCOL_NAME, prologue)

    private var localEphemeral: X25519KeyPair? = null
    private var remoteEphemeralPublicKey: ByteArray? = null
    private var remoteStaticPublicKey: ByteArray? = null
    private var remoteInitialRatchetPublicKey: ByteArray? = null
    private var localInitialRatchetKeyPair: X25519KeyPair? = null

    /**
     * Initiator Step 1 (`-> e`): Generates ephemeral X25519 keypair and builds Message 1 (32 bytes).
     */
    fun writeMessage1(): ByteArray {
        ensureStep(Step.INITIATOR_SEND_M1)
        val e = CryptoPrimitives.generateX25519KeyPair()
        localEphemeral = e
        symmetricState.mixHash(e.publicKey)
        val payload = symmetricState.encryptAndHash(ByteArray(0))
        step = Step.INITIATOR_RECV_M2
        return e.publicKey + payload
    }

    /**
     * Responder Step 1 (`-> e`): Validates and processes Initiator's Message 1.
     */
    fun readMessage1(message1: ByteArray) {
        ensureStep(Step.RESPONDER_RECV_M1)
        if (message1.size != MESSAGE_1_SIZE) {
            throw CryptoProtocolException(
                "Invalid Noise XX Message 1 length: expected $MESSAGE_1_SIZE, got ${message1.size}."
            )
        }
        val re = message1.copyOfRange(0, CryptoPrimitives.KEY_SIZE)
        symmetricState.mixHash(re)
        symmetricState.decryptAndHash(ByteArray(0))
        remoteEphemeralPublicKey = re
        step = Step.RESPONDER_SEND_M2
    }

    /**
     * Responder Step 2 (`<- e, ee, s, es`): Authenticates Responder's static key and sends
     * Responder's encrypted 32-byte initial Double Ratchet public key (total 128 bytes).
     */
    fun writeMessage2(): ByteArray {
        ensureStep(Step.RESPONDER_SEND_M2)
        val re = remoteEphemeralPublicKey
            ?: throw CryptoProtocolException("Missing remote ephemeral key for Message 2.")

        val e = CryptoPrimitives.generateX25519KeyPair()
        localEphemeral = e
        symmetricState.mixHash(e.publicKey)

        // ee = DH(e, re)
        val ee = CryptoPrimitives.x25519Dh(e.privateKey, re)
        try {
            symmetricState.mixKey(ee)
        } finally {
            CryptoPrimitives.wipe(ee)
        }

        // s (encrypted with key derived from ee)
        val encryptedStatic = symmetricState.encryptAndHash(localStaticKeyPair.publicKey)

        // es = DH(s, re)
        val es = CryptoPrimitives.x25519Dh(localStaticKeyPair.privateKey, re)
        try {
            symmetricState.mixKey(es)
        } finally {
            CryptoPrimitives.wipe(es)
        }

        // Bootstrap Double Ratchet: encrypt Responder's initial ratchet public key as M2 payload.
        val initialRatchet = CryptoPrimitives.generateX25519KeyPair()
        localInitialRatchetKeyPair = initialRatchet
        val encryptedPayload = symmetricState.encryptAndHash(initialRatchet.publicKey)

        step = Step.RESPONDER_RECV_M3
        return e.publicKey + encryptedStatic + encryptedPayload
    }

    /**
     * Initiator Step 2 (`<- e, ee, s, es`): Verifies Responder's Message 2, authenticates
     * Responder's static public key, and extracts Responder's initial Double Ratchet public key.
     */
    fun readMessage2(message2: ByteArray) {
        ensureStep(Step.INITIATOR_RECV_M2)
        if (message2.size != MESSAGE_2_SIZE) {
            throw CryptoProtocolException(
                "Invalid Noise XX Message 2 length: expected $MESSAGE_2_SIZE, got ${message2.size}."
            )
        }
        val e = localEphemeral
            ?: throw CryptoProtocolException("Missing local ephemeral key for Message 2.")

        val re = message2.copyOfRange(0, CryptoPrimitives.KEY_SIZE)
        val encryptedStatic = message2.copyOfRange(
            CryptoPrimitives.KEY_SIZE,
            CryptoPrimitives.KEY_SIZE + ENCRYPTED_KEY_SIZE
        )
        val encryptedPayload = message2.copyOfRange(
            CryptoPrimitives.KEY_SIZE + ENCRYPTED_KEY_SIZE,
            MESSAGE_2_SIZE
        )

        symmetricState.mixHash(re)

        // ee = DH(e, re)
        val ee = CryptoPrimitives.x25519Dh(e.privateKey, re)
        try {
            symmetricState.mixKey(ee)
        } finally {
            CryptoPrimitives.wipe(ee)
        }

        val rs = symmetricState.decryptAndHash(encryptedStatic)
        if (rs.size != CryptoPrimitives.KEY_SIZE) {
            throw CryptoProtocolException("Invalid decrypted remote static key size: ${rs.size}.")
        }

        // es = DH(e, rs)
        val es = CryptoPrimitives.x25519Dh(e.privateKey, rs)
        try {
            symmetricState.mixKey(es)
        } finally {
            CryptoPrimitives.wipe(es)
        }

        val remoteRatchetPub = symmetricState.decryptAndHash(encryptedPayload)
        if (remoteRatchetPub.size != CryptoPrimitives.KEY_SIZE) {
            throw CryptoProtocolException("Invalid decrypted remote ratchet key size: ${remoteRatchetPub.size}.")
        }

        remoteEphemeralPublicKey = re
        remoteStaticPublicKey = rs
        remoteInitialRatchetPublicKey = remoteRatchetPub
        step = Step.INITIATOR_SEND_M3
    }

    /**
     * Initiator Step 3 (`-> s, se`): Sends Initiator's encrypted static key (total 64 bytes)
     * and splits the symmetric state into the final [NoiseHandshakeResult].
     */
    fun writeMessage3(): Pair<ByteArray, NoiseHandshakeResult> {
        ensureStep(Step.INITIATOR_SEND_M3)
        val re = remoteEphemeralPublicKey
            ?: throw CryptoProtocolException("Missing remote ephemeral key for Message 3.")
        val rs = remoteStaticPublicKey
            ?: throw CryptoProtocolException("Missing remote static key for Message 3.")
        val remoteRatchetPub = remoteInitialRatchetPublicKey
            ?: throw CryptoProtocolException("Missing remote initial ratchet key for Message 3.")

        val encryptedStatic = symmetricState.encryptAndHash(localStaticKeyPair.publicKey)

        // se = DH(s, re)
        val se = CryptoPrimitives.x25519Dh(localStaticKeyPair.privateKey, re)
        try {
            symmetricState.mixKey(se)
        } finally {
            CryptoPrimitives.wipe(se)
        }

        val encryptedPayload = symmetricState.encryptAndHash(ByteArray(0))
        val message3 = encryptedStatic + encryptedPayload

        val result = finalizeHandshake(
            remoteStaticPub = rs,
            remoteRatchetPub = remoteRatchetPub,
            localRatchetKp = null
        )
        return message3 to result
    }

    /**
     * Responder Step 3 (`-> s, se`): Authenticates Initiator's Message 3 and splits
     * the symmetric state into the final [NoiseHandshakeResult].
     */
    fun readMessage3(message3: ByteArray): NoiseHandshakeResult {
        ensureStep(Step.RESPONDER_RECV_M3)
        if (message3.size != MESSAGE_3_SIZE) {
            throw CryptoProtocolException(
                "Invalid Noise XX Message 3 length: expected $MESSAGE_3_SIZE, got ${message3.size}."
            )
        }
        val e = localEphemeral
            ?: throw CryptoProtocolException("Missing local ephemeral key for Message 3.")
        val localRatchetKp = localInitialRatchetKeyPair
            ?: throw CryptoProtocolException("Missing local initial ratchet keypair for Message 3.")

        val encryptedStatic = message3.copyOfRange(0, ENCRYPTED_KEY_SIZE)
        val encryptedPayload = message3.copyOfRange(ENCRYPTED_KEY_SIZE, MESSAGE_3_SIZE)

        val rs = symmetricState.decryptAndHash(encryptedStatic)
        if (rs.size != CryptoPrimitives.KEY_SIZE) {
            throw CryptoProtocolException("Invalid decrypted remote static key size: ${rs.size}.")
        }

        // se = DH(e, rs)
        val se = CryptoPrimitives.x25519Dh(e.privateKey, rs)
        try {
            symmetricState.mixKey(se)
        } finally {
            CryptoPrimitives.wipe(se)
        }

        val payload = symmetricState.decryptAndHash(encryptedPayload)
        if (payload.isNotEmpty()) {
            throw CryptoProtocolException("Unexpected non-empty payload in Noise XX Message 3.")
        }

        remoteStaticPublicKey = rs
        return finalizeHandshake(
            remoteStaticPub = rs,
            remoteRatchetPub = null,
            localRatchetKp = localRatchetKp.copy()
        )
    }

    /** Wipes all temporary handshake secrets (ephemeral keys and symmetric chaining state). */
    fun wipe() {
        localEphemeral?.wipe()
        localEphemeral = null
        localInitialRatchetKeyPair?.wipe()
        localInitialRatchetKeyPair = null
        symmetricState.wipe()
    }

    private fun finalizeHandshake(
        remoteStaticPub: ByteArray,
        remoteRatchetPub: ByteArray?,
        localRatchetKp: X25519KeyPair?
    ): NoiseHandshakeResult {
        val (k1, k2) = symmetricState.split()
        val handshakeHash = symmetricState.handshakeHashCopy()
        val rootKey = try {
            val combined = k1 + k2
            try {
                CryptoPrimitives.hkdfSha256(
                    ikm = combined,
                    salt = handshakeHash,
                    info = NOISE_ROOT_INFO,
                    outputLength = CryptoPrimitives.KEY_SIZE
                )
            } finally {
                CryptoPrimitives.wipe(combined)
            }
        } finally {
            CryptoPrimitives.wipe(k1, k2)
        }

        step = Step.COMPLETE
        wipe()

        return NoiseHandshakeResult(
            rootKey = rootKey,
            handshakeHash = handshakeHash,
            remoteStaticPublicKey = remoteStaticPub.copyOf(),
            remoteInitialRatchetPublicKey = remoteRatchetPub?.copyOf(),
            localInitialRatchetKeyPair = localRatchetKp
        )
    }

    private fun ensureStep(expected: Step) {
        if (step != expected) {
            throw CryptoProtocolException("NoiseHandshake invalid state: expected $expected, actual $step.")
        }
    }

    /** Noise Revision 34 CipherState (ChaChaPoly with 64-bit little-endian nonce counter). */
    private class CipherState {
        private var key: ByteArray? = null
        private var nonceCounter: Long = 0L

        fun initializeKey(newKey: ByteArray) {
            CryptoPrimitives.wipe(key)
            key = newKey.copyOf()
            nonceCounter = 0L
        }

        fun hasKey(): Boolean = key != null

        fun encryptWithAd(ad: ByteArray, plaintext: ByteArray): ByteArray {
            val k = key ?: return plaintext.copyOf()
            val nonce = encodeNoiseNonce(nonceCounter)
            val ct = CryptoPrimitives.aeadEncrypt(k, nonce, plaintext, ad)
            nonceCounter += 1L
            return ct
        }

        fun decryptWithAd(ad: ByteArray, ciphertext: ByteArray): ByteArray {
            val k = key ?: return ciphertext.copyOf()
            val nonce = encodeNoiseNonce(nonceCounter)
            val pt = CryptoPrimitives.aeadDecrypt(k, nonce, ciphertext, ad)
            nonceCounter += 1L
            return pt
        }

        fun wipe() {
            CryptoPrimitives.wipe(key)
            key = null
            nonceCounter = 0L
        }

        private fun encodeNoiseNonce(n: Long): ByteArray {
            if (n < 0L) throw CryptoProtocolException("Noise nonce counter overflow.")
            val nonce = ByteArray(CryptoPrimitives.NONCE_SIZE)
            ByteBuffer.wrap(nonce, 4, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(n)
            return nonce
        }
    }

    /** Noise Revision 34 SymmetricState (`h`, `ck`, and embedded `CipherState`). */
    private class SymmetricState(protocolName: String, prologue: ByteArray) {
        private var h: ByteArray
        private var ck: ByteArray
        private val cipherState = CipherState()

        init {
            val nameBytes = protocolName.toByteArray(Charsets.US_ASCII)
            h = if (nameBytes.size <= CryptoPrimitives.KEY_SIZE) {
                ByteArray(CryptoPrimitives.KEY_SIZE).also {
                    nameBytes.copyInto(it, destinationOffset = 0)
                }
            } else {
                CryptoPrimitives.sha256(nameBytes)
            }
            ck = h.copyOf()
            mixHash(prologue)
        }

        fun mixKey(ikm: ByteArray) {
            val (newCk, tempK) = CryptoPrimitives.noiseHkdf2(ck, ikm)
            CryptoPrimitives.wipe(ck)
            ck = newCk
            try {
                cipherState.initializeKey(tempK)
            } finally {
                CryptoPrimitives.wipe(tempK)
            }
        }

        fun mixHash(data: ByteArray) {
            h = CryptoPrimitives.sha256(h, data)
        }

        fun encryptAndHash(plaintext: ByteArray): ByteArray {
            val ciphertext = cipherState.encryptWithAd(h, plaintext)
            mixHash(ciphertext)
            return ciphertext
        }

        fun decryptAndHash(ciphertext: ByteArray): ByteArray {
            val plaintext = cipherState.decryptWithAd(h, ciphertext)
            mixHash(ciphertext)
            return plaintext
        }

        fun split(): Pair<ByteArray, ByteArray> {
            return CryptoPrimitives.noiseHkdf2(ck, ByteArray(0))
        }

        fun handshakeHashCopy(): ByteArray = h.copyOf()

        fun wipe() {
            CryptoPrimitives.wipe(ck)
            cipherState.wipe()
        }
    }

    companion object {
        const val PROTOCOL_NAME = "Noise_XX_25519_ChaChaPoly_SHA256"
        private val NOISE_ROOT_INFO = "TorOnion-NoiseXX-Root".toByteArray(Charsets.UTF_8)

        private const val ENCRYPTED_KEY_SIZE = CryptoPrimitives.KEY_SIZE + CryptoPrimitives.TAG_SIZE // 48
        const val MESSAGE_1_SIZE = CryptoPrimitives.KEY_SIZE // 32
        const val MESSAGE_2_SIZE = CryptoPrimitives.KEY_SIZE + ENCRYPTED_KEY_SIZE + ENCRYPTED_KEY_SIZE // 128
        const val MESSAGE_3_SIZE = ENCRYPTED_KEY_SIZE + CryptoPrimitives.TAG_SIZE // 64

        fun createInitiator(
            localStaticKeyPair: X25519KeyPair,
            prologue: ByteArray = ByteArray(0)
        ): NoiseHandshake = NoiseHandshake(
            isInitiator = true,
            localStaticKeyPair = localStaticKeyPair,
            prologue = prologue
        )

        fun createResponder(
            localStaticKeyPair: X25519KeyPair,
            prologue: ByteArray = ByteArray(0)
        ): NoiseHandshake = NoiseHandshake(
            isInitiator = false,
            localStaticKeyPair = localStaticKeyPair,
            prologue = prologue
        )
    }
}
