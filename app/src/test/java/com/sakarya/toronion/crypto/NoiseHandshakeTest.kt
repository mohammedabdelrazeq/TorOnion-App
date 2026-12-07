package com.sakarya.toronion.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class NoiseHandshakeTest {

    @Test
    fun fullNoiseXXHandshake_derivesMatchingSecretsAndMutualAuth() {
        val aliceStatic = CryptoPrimitives.generateX25519KeyPair()
        val bobStatic = CryptoPrimitives.generateX25519KeyPair()

        val alice = NoiseHandshake.createInitiator(aliceStatic.copy())
        val bob = NoiseHandshake.createResponder(bobStatic.copy())

        // Message 1: Alice -> Bob (-> e)
        val m1 = alice.writeMessage1()
        assertEquals(NoiseHandshake.MESSAGE_1_SIZE, m1.size)
        bob.readMessage1(m1)

        // Message 2: Bob -> Alice (<- e, ee, s, es + encrypted initial DR pubkey)
        val m2 = bob.writeMessage2()
        assertEquals(NoiseHandshake.MESSAGE_2_SIZE, m2.size)
        alice.readMessage2(m2)

        // Message 3: Alice -> Bob (-> s, se)
        val (m3, aliceResult) = alice.writeMessage3()
        assertEquals(NoiseHandshake.MESSAGE_3_SIZE, m3.size)
        val bobResult = bob.readMessage3(m3)

        // Identical rootKey, handshakeHash, and safetyNumber on both sides.
        assertArrayEquals(aliceResult.rootKey, bobResult.rootKey)
        assertArrayEquals(aliceResult.handshakeHash, bobResult.handshakeHash)
        assertEquals(aliceResult.safetyNumber, bobResult.safetyNumber)

        // Mutual static public key authentication.
        assertArrayEquals(bobStatic.publicKey, aliceResult.remoteStaticPublicKey)
        assertArrayEquals(aliceStatic.publicKey, bobResult.remoteStaticPublicKey)

        // Double Ratchet bootstrap key transfer.
        assertNotNull(aliceResult.remoteInitialRatchetPublicKey)
        assertNotNull(bobResult.localInitialRatchetKeyPair)
        assertArrayEquals(
            bobResult.localInitialRatchetKeyPair!!.publicKey,
            aliceResult.remoteInitialRatchetPublicKey
        )

        // Redaction check.
        assertTrue(aliceResult.toString().contains("rootKey=[REDACTED]"))

        aliceResult.wipeSecrets()
        bobResult.wipeSecrets()
        aliceStatic.wipe()
        bobStatic.wipe()
    }

    @Test
    fun tamperedMessage2_failsAuthenticationCleanly() {
        val aliceStatic = CryptoPrimitives.generateX25519KeyPair()
        val bobStatic = CryptoPrimitives.generateX25519KeyPair()

        val alice = NoiseHandshake.createInitiator(aliceStatic.copy())
        val bob = NoiseHandshake.createResponder(bobStatic.copy())

        val m1 = alice.writeMessage1()
        bob.readMessage1(m1)
        val m2 = bob.writeMessage2()

        // Flip a bit in Message 2 encrypted static/payload region.
        val tamperedM2 = m2.copyOf()
        tamperedM2[40] = (tamperedM2[40].toInt() xor 0xFF).toByte()

        try {
            alice.readMessage2(tamperedM2)
            fail("Expected CryptoVerificationException for tampered Message 2")
        } catch (_: CryptoVerificationException) {
            // Expected
        } finally {
            alice.wipe()
            bob.wipe()
            aliceStatic.wipe()
            bobStatic.wipe()
        }
    }

    @Test
    fun tamperedMessage3_failsAuthenticationCleanly() {
        val aliceStatic = CryptoPrimitives.generateX25519KeyPair()
        val bobStatic = CryptoPrimitives.generateX25519KeyPair()

        val alice = NoiseHandshake.createInitiator(aliceStatic.copy())
        val bob = NoiseHandshake.createResponder(bobStatic.copy())

        val m1 = alice.writeMessage1()
        bob.readMessage1(m1)
        val m2 = bob.writeMessage2()
        alice.readMessage2(m2)
        val (m3, aliceResult) = alice.writeMessage3()

        val tamperedM3 = m3.copyOf()
        tamperedM3[m3.lastIndex] = (tamperedM3[m3.lastIndex].toInt() xor 0x01).toByte()

        try {
            bob.readMessage3(tamperedM3)
            fail("Expected CryptoVerificationException for tampered Message 3")
        } catch (_: CryptoVerificationException) {
            // Expected
        } finally {
            aliceResult.wipeSecrets()
            bob.wipe()
            aliceStatic.wipe()
            bobStatic.wipe()
        }
    }

    @Test
    fun invalidMessageLength_throwsCryptoProtocolException() {
        val bobStatic = CryptoPrimitives.generateX25519KeyPair()
        val bob = NoiseHandshake.createResponder(bobStatic.copy())

        try {
            bob.readMessage1(ByteArray(10))
            fail("Expected CryptoProtocolException for short Message 1")
        } catch (_: CryptoProtocolException) {
            // Expected
        } finally {
            bob.wipe()
            bobStatic.wipe()
        }
    }
}
