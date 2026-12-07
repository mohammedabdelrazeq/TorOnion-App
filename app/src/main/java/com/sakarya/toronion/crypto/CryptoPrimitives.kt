package com.sakarya.toronion.crypto

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** Thrown when AEAD authentication or replay verification fails. */
class CryptoVerificationException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/** Thrown when a protocol invariant is violated (invalid key size, all-zero DH, MAX_SKIP exceeded, etc.). */
class CryptoProtocolException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

/**
 * Raw 32-byte X25519 key pair.
 *
 * Security hygiene:
 * - [toString] redacts [privateKey] so secret bytes never leak into logs.
 * - Call [wipe] when the key pair is no longer needed.
 */
class X25519KeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray
) {
    init {
        require(privateKey.size == CryptoPrimitives.KEY_SIZE) {
            "X25519 private key must be ${CryptoPrimitives.KEY_SIZE} bytes."
        }
        require(publicKey.size == CryptoPrimitives.KEY_SIZE) {
            "X25519 public key must be ${CryptoPrimitives.KEY_SIZE} bytes."
        }
    }

    fun copy(): X25519KeyPair = X25519KeyPair(privateKey.copyOf(), publicKey.copyOf())

    fun wipe() {
        CryptoPrimitives.wipe(privateKey)
    }

    override fun toString(): String {
        return "X25519KeyPair(privateKey=[REDACTED], publicKey=${CryptoPrimitives.toBase64(publicKey)})"
    }
}

/**
 * Month 3 — Task 5.1: Pure-JVM Cryptographic Primitives backed by BouncyCastle 1.87.
 *
 * Provides X25519 DH, HKDF-SHA256, HMAC-SHA256, ChaCha20-Poly1305 AEAD, SHA-256,
 * constant-time comparison, memory wiping, and human-readable safety numbers.
 */
object CryptoPrimitives {
    const val KEY_SIZE = 32
    const val NONCE_SIZE = 12
    const val TAG_SIZE = 16
    private const val TAG_BITS = TAG_SIZE * 8

    private val DR_ROOT_INFO = "TorOnion-DR-Root".toByteArray(Charsets.UTF_8)
    private val MSG_KEY_CONSTANT = byteArrayOf(0x01)
    private val CHAIN_KEY_CONSTANT = byteArrayOf(0x02)

    private val defaultRandom = SecureRandom()

    /** Generates a fresh 32-byte X25519 key pair. */
    fun generateX25519KeyPair(secureRandom: SecureRandom = defaultRandom): X25519KeyPair {
        val privateKey = ByteArray(X25519.SCALAR_SIZE)
        val publicKey = ByteArray(X25519.POINT_SIZE)
        X25519.generatePrivateKey(secureRandom, privateKey)
        X25519.generatePublicKey(privateKey, 0, publicKey, 0)
        return X25519KeyPair(privateKey = privateKey, publicKey = publicKey)
    }

    /** Derives the 32-byte X25519 public key corresponding to [privateKey]. */
    fun deriveX25519PublicKey(privateKey: ByteArray): ByteArray {
        require(privateKey.size == KEY_SIZE) { "X25519 private key must be $KEY_SIZE bytes." }
        val publicKey = ByteArray(X25519.POINT_SIZE)
        X25519.generatePublicKey(privateKey, 0, publicKey, 0)
        return publicKey
    }

    /**
     * Computes X25519 Diffie-Hellman shared secret and rejects low-order / all-zero outputs.
     */
    fun x25519Dh(privateKey: ByteArray, remotePublicKey: ByteArray): ByteArray {
        require(privateKey.size == KEY_SIZE) { "X25519 private key must be $KEY_SIZE bytes." }
        require(remotePublicKey.size == KEY_SIZE) { "X25519 remote public key must be $KEY_SIZE bytes." }

        val sharedSecret = ByteArray(X25519.POINT_SIZE)
        val ok = X25519.calculateAgreement(privateKey, 0, remotePublicKey, 0, sharedSecret, 0)
        if (!ok || isAllZero(sharedSecret)) {
            wipe(sharedSecret)
            throw CryptoProtocolException("X25519 DH produced an invalid all-zero shared secret.")
        }
        return sharedSecret
    }

    /**
     * General HKDF-SHA256 key derivation (RFC 5869).
     */
    fun hkdfSha256(
        ikm: ByteArray,
        salt: ByteArray,
        info: ByteArray,
        outputLength: Int
    ): ByteArray {
        require(outputLength > 0) { "HKDF output length must be positive." }
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, salt, info))
        val out = ByteArray(outputLength)
        hkdf.generateBytes(out, 0, outputLength)
        return out
    }

    /**
     * Noise Protocol Revision 34 Section 4.3 `HKDF(chaining_key, input_key_material, 2)`.
     */
    fun noiseHkdf2(
        chainingKey: ByteArray,
        inputKeyMaterial: ByteArray
    ): Pair<ByteArray, ByteArray> {
        val tempKey = hmacSha256(chainingKey, inputKeyMaterial)
        return try {
            val output1 = hmacSha256(tempKey, byteArrayOf(0x01))
            val output2 = hmacSha256(tempKey, output1, byteArrayOf(0x02))
            output1 to output2
        } finally {
            wipe(tempKey)
        }
    }

    /**
     * Double Ratchet Root Key KDF using HKDF-SHA256 with domain-separated info `"TorOnion-DR-Root"`.
     *
     * Returns `(newRootKey, chainKey)`, 32 bytes each.
     */
    fun kdfRootKey(rootKey: ByteArray, dhOut: ByteArray): Pair<ByteArray, ByteArray> {
        require(rootKey.size == KEY_SIZE) { "Root key must be $KEY_SIZE bytes." }
        require(dhOut.size == KEY_SIZE) { "DH output must be $KEY_SIZE bytes." }

        val expanded = hkdfSha256(
            ikm = dhOut,
            salt = rootKey,
            info = DR_ROOT_INFO,
            outputLength = KEY_SIZE * 2
        )
        return try {
            val newRootKey = expanded.copyOfRange(0, KEY_SIZE)
            val chainKey = expanded.copyOfRange(KEY_SIZE, KEY_SIZE * 2)
            newRootKey to chainKey
        } finally {
            wipe(expanded)
        }
    }

    /**
     * Double Ratchet Symmetric Chain Key KDF (Signal standard):
     * - `messageKey = HMAC-SHA256(chainKey, 0x01)`
     * - `nextChainKey = HMAC-SHA256(chainKey, 0x02)`
     */
    fun kdfChainKey(chainKey: ByteArray): Pair<ByteArray, ByteArray> {
        require(chainKey.size == KEY_SIZE) { "Chain key must be $KEY_SIZE bytes." }
        val messageKey = hmacSha256(chainKey, MSG_KEY_CONSTANT)
        val nextChainKey = hmacSha256(chainKey, CHAIN_KEY_CONSTANT)
        return messageKey to nextChainKey
    }

    /** Computes HMAC-SHA256 over the concatenation of [inputs] using [key]. */
    fun hmacSha256(key: ByteArray, vararg inputs: ByteArray): ByteArray {
        val mac = HMac(SHA256Digest())
        mac.init(KeyParameter(key))
        for (chunk in inputs) {
            if (chunk.isNotEmpty()) {
                mac.update(chunk, 0, chunk.size)
            }
        }
        val out = ByteArray(mac.macSize)
        mac.doFinal(out, 0)
        return out
    }

    /** Computes SHA-256 over the concatenation of [inputs]. */
    fun sha256(vararg inputs: ByteArray): ByteArray {
        val digest = SHA256Digest()
        for (chunk in inputs) {
            if (chunk.isNotEmpty()) {
                digest.update(chunk, 0, chunk.size)
            }
        }
        val out = ByteArray(digest.digestSize)
        digest.doFinal(out, 0)
        return out
    }

    /**
     * Encrypts [plaintext] using RFC 8439 ChaCha20-Poly1305 AEAD.
     *
     * Output length is `plaintext.size + 16` (ciphertext || 16-byte Poly1305 tag).
     */
    fun aeadEncrypt(
        key32: ByteArray,
        nonce12: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray {
        require(key32.size == KEY_SIZE) { "AEAD key must be $KEY_SIZE bytes." }
        require(nonce12.size == NONCE_SIZE) { "AEAD nonce must be $NONCE_SIZE bytes." }

        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key32), TAG_BITS, nonce12, associatedData))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val written = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        val finalLen = cipher.doFinal(out, written)
        val total = written + finalLen
        return if (total == out.size) out else out.copyOf(total)
    }

    /**
     * Decrypts and authenticates [ciphertext] using RFC 8439 ChaCha20-Poly1305 AEAD.
     *
     * @throws CryptoVerificationException if the authentication tag or associated data fails verification.
     */
    fun aeadDecrypt(
        key32: ByteArray,
        nonce12: ByteArray,
        ciphertext: ByteArray,
        associatedData: ByteArray = ByteArray(0)
    ): ByteArray {
        require(key32.size == KEY_SIZE) { "AEAD key must be $KEY_SIZE bytes." }
        require(nonce12.size == NONCE_SIZE) { "AEAD nonce must be $NONCE_SIZE bytes." }
        if (ciphertext.size < TAG_SIZE) {
            throw CryptoVerificationException("Ciphertext is shorter than the $TAG_SIZE-byte Poly1305 tag.")
        }

        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(key32), TAG_BITS, nonce12, associatedData))
        val out = ByteArray(cipher.getOutputSize(ciphertext.size))
        return try {
            val written = cipher.processBytes(ciphertext, 0, ciphertext.size, out, 0)
            val finalLen = cipher.doFinal(out, written)
            val total = written + finalLen
            if (total == out.size) out else out.copyOf(total)
        } catch (e: InvalidCipherTextException) {
            wipe(out)
            throw CryptoVerificationException("ChaCha20-Poly1305 authentication failed.", e)
        }
    }

    /** Constant-time byte array equality comparison. */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    /** Overwrites every provided non-null [ByteArray] with zeros. */
    fun wipe(vararg arrays: ByteArray?) {
        for (array in arrays) {
            array?.fill(0)
        }
    }

    /** Generates [length] cryptographically secure random bytes. */
    fun randomBytes(length: Int, secureRandom: SecureRandom = defaultRandom): ByteArray {
        require(length > 0) { "Random length must be positive." }
        return ByteArray(length).also { secureRandom.nextBytes(it) }
    }

    /**
     * Formats a 32-byte handshake hash into a human-readable 8-group decimal fingerprint
     * (40 digits grouped as `XXXXX-XXXXX-...`) for out-of-band peer verification.
     */
    fun computeSafetyNumber(hash32: ByteArray): String {
        require(hash32.size == KEY_SIZE) { "Safety number input hash must be $KEY_SIZE bytes." }
        return (0 until 8).joinToString("-") { groupIdx ->
            val offset = groupIdx * 4
            val unsigned32 = ((hash32[offset].toLong() and 0xFFL) shl 24) or
                ((hash32[offset + 1].toLong() and 0xFFL) shl 16) or
                ((hash32[offset + 2].toLong() and 0xFFL) shl 8) or
                (hash32[offset + 3].toLong() and 0xFFL)
            (unsigned32 % 100_000L).toString().padStart(5, '0')
        }
    }

    fun toBase64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun fromBase64(encoded: String): ByteArray = Base64.getDecoder().decode(encoded)

    private fun isAllZero(bytes: ByteArray): Boolean {
        var acc = 0
        for (b in bytes) {
            acc = acc or (b.toInt() and 0xFF)
        }
        return acc == 0
    }
}
