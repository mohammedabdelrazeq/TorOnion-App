package com.sakarya.toronion.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class CryptoPrimitivesTest {

    @Test
    fun x25519Dh_isSymmetricAndRejectsAllZeroPublicKey() {
        val alice = CryptoPrimitives.generateX25519KeyPair()
        val bob = CryptoPrimitives.generateX25519KeyPair()

        val sharedAlice = CryptoPrimitives.x25519Dh(alice.privateKey, bob.publicKey)
        val sharedBob = CryptoPrimitives.x25519Dh(bob.privateKey, alice.publicKey)

        assertEquals(32, sharedAlice.size)
        assertArrayEquals(sharedAlice, sharedBob)
        assertTrue(CryptoPrimitives.constantTimeEquals(sharedAlice, sharedBob))

        // Low-order / all-zero remote public key must be rejected.
        try {
            CryptoPrimitives.x25519Dh(alice.privateKey, ByteArray(32))
            fail("Expected CryptoProtocolException for all-zero X25519 public key")
        } catch (_: CryptoProtocolException) {
            // Expected
        }

        // Keypair toString() must redact private key.
        assertTrue(alice.toString().contains("[REDACTED]"))
        assertFalse(alice.toString().contains(CryptoPrimitives.toBase64(alice.privateKey)))

        alice.wipe()
        bob.wipe()
        CryptoPrimitives.wipe(sharedAlice, sharedBob)
        assertTrue(alice.privateKey.all { it == 0.toByte() })
        assertTrue(sharedAlice.all { it == 0.toByte() })
    }

    @Test
    fun hkdfAndChainKdf_areDeterministicAndDomainSeparated() {
        val rootKey = ByteArray(32) { (it + 1).toByte() }
        val dhOut = ByteArray(32) { (it + 33).toByte() }

        val (rk1, ck1) = CryptoPrimitives.kdfRootKey(rootKey, dhOut)
        val (rk2, ck2) = CryptoPrimitives.kdfRootKey(rootKey, dhOut)

        assertArrayEquals(rk1, rk2)
        assertArrayEquals(ck1, ck2)
        assertFalse(rk1.contentEquals(ck1))

        // Domain separation: generic HKDF with different info must differ from kdfRootKey.
        val otherExpanded = CryptoPrimitives.hkdfSha256(
            ikm = dhOut,
            salt = rootKey,
            info = "Different-Domain".toByteArray(),
            outputLength = 64
        )
        assertFalse(rk1.contentEquals(otherExpanded.copyOfRange(0, 32)))

        // Chain key KDF: messageKey (0x01) != nextChainKey (0x02) != chainKey.
        val (mk, nextCk) = CryptoPrimitives.kdfChainKey(ck1)
        assertEquals(32, mk.size)
        assertEquals(32, nextCk.size)
        assertFalse(mk.contentEquals(nextCk))
        assertFalse(nextCk.contentEquals(ck1))
    }

    @Test
    fun chacha20Poly1305_encryptDecryptAndDetectTampering() {
        val key = CryptoPrimitives.randomBytes(32)
        val nonce = CryptoPrimitives.randomBytes(12)
        val ad = "peer-header-metadata".toByteArray(Charsets.UTF_8)
        val plaintext = "Zero-knowledge message over Tor v3".toByteArray(Charsets.UTF_8)

        val ciphertext = CryptoPrimitives.aeadEncrypt(key, nonce, plaintext, ad)
        assertEquals(plaintext.size + CryptoPrimitives.TAG_SIZE, ciphertext.size)

        val decrypted = CryptoPrimitives.aeadDecrypt(key, nonce, ciphertext, ad)
        assertArrayEquals(plaintext, decrypted)

        // Ciphertext tampering must throw CryptoVerificationException.
        val tamperedCt = ciphertext.copyOf()
        tamperedCt[0] = (tamperedCt[0].toInt() xor 0x01).toByte()
        try {
            CryptoPrimitives.aeadDecrypt(key, nonce, tamperedCt, ad)
            fail("Expected CryptoVerificationException for tampered ciphertext")
        } catch (_: CryptoVerificationException) {
            // Expected
        }

        // Associated data tampering must throw CryptoVerificationException.
        val tamperedAd = "peer-header-metadatX".toByteArray(Charsets.UTF_8)
        try {
            CryptoPrimitives.aeadDecrypt(key, nonce, ciphertext, tamperedAd)
            fail("Expected CryptoVerificationException for tampered AD")
        } catch (_: CryptoVerificationException) {
            // Expected
        }
    }

    @Test
    fun computeSafetyNumber_producesConsistentGroupedFingerprint() {
        val hash = CryptoPrimitives.sha256("TorOnion-Handshake-Transcript".toByteArray())
        val fp1 = CryptoPrimitives.computeSafetyNumber(hash)
        val fp2 = CryptoPrimitives.computeSafetyNumber(hash)

        assertEquals(fp1, fp2)
        val groups = fp1.split("-")
        assertEquals(8, groups.size)
        assertTrue(groups.all { it.length == 5 && it.all(Char::isDigit) })
    }
}
