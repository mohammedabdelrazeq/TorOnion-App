package com.sakarya.toronion.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class DoubleRatchetTest {

    private fun establishSessions(): Pair<DoubleRatchetSession, DoubleRatchetSession> {
        val aliceStatic = CryptoPrimitives.generateX25519KeyPair()
        val bobStatic = CryptoPrimitives.generateX25519KeyPair()

        val aliceHs = NoiseHandshake.createInitiator(aliceStatic.copy())
        val bobHs = NoiseHandshake.createResponder(bobStatic.copy())

        val m1 = aliceHs.writeMessage1()
        bobHs.readMessage1(m1)
        val m2 = bobHs.writeMessage2()
        aliceHs.readMessage2(m2)
        val (m3, aliceRes) = aliceHs.writeMessage3()
        val bobRes = bobHs.readMessage3(m3)

        val aliceSession = DoubleRatchetSession.initInitiator(
            rootKey = aliceRes.rootKey,
            remoteRatchetPublicKey = aliceRes.remoteInitialRatchetPublicKey!!
        )
        val bobSession = DoubleRatchetSession.initResponder(
            rootKey = bobRes.rootKey,
            localInitialRatchetKeyPair = bobRes.localInitialRatchetKeyPair!!
        )

        aliceRes.wipeSecrets()
        bobRes.wipeSecrets()
        aliceStatic.wipe()
        bobStatic.wipe()
        return aliceSession to bobSession
    }

    @Test
    fun multiTurnPingPong_rotatesDhKeysOnEveryReply() {
        val (alice, bob) = establishSessions()
        val seenAliceDhKeys = mutableSetOf<String>()
        val seenBobDhKeys = mutableSetOf<String>()

        repeat(4) { turn ->
            val aText = "Alice turn #$turn"
            val aEnv = alice.encrypt(aText.toByteArray())
            seenAliceDhKeys.add(CryptoPrimitives.toBase64(aEnv.dhPublicKey))
            assertEquals(aText, String(bob.decrypt(aEnv)))

            val bText = "Bob reply #$turn"
            val bEnv = bob.encrypt(bText.toByteArray())
            seenBobDhKeys.add(CryptoPrimitives.toBase64(bEnv.dhPublicKey))
            assertEquals(bText, String(alice.decrypt(bEnv)))
        }

        // Every reply turn must trigger a DH ratchet rotation (4 unique DH keys per peer).
        assertEquals(4, seenAliceDhKeys.size)
        assertEquals(4, seenBobDhKeys.size)

        alice.wipe()
        bob.wipe()
    }

    @Test
    fun burstMessaging_fiveConsecutiveMessagesEachWay() {
        val (alice, bob) = establishSessions()

        val aliceBurst = (1..5).map { i ->
            val msg = "Alice burst message #$i"
            msg to alice.encrypt(msg.toByteArray())
        }
        aliceBurst.forEachIndexed { idx, (expected, env) ->
            assertEquals(idx, env.messageNumber)
            assertEquals(expected, String(bob.decrypt(env)))
        }

        val bobBurst = (1..5).map { i ->
            val msg = "Bob burst reply #$i"
            msg to bob.encrypt(msg.toByteArray())
        }
        bobBurst.forEachIndexed { idx, (expected, env) ->
            assertEquals(idx, env.messageNumber)
            assertEquals(expected, String(alice.decrypt(env)))
        }

        alice.wipe()
        bob.wipe()
    }

    @Test
    fun outOfOrderDelivery_decryptsDelayedMessagesAccurately() {
        val (alice, bob) = establishSessions()

        val env1 = alice.encrypt("Message 1".toByteArray())
        val env2 = alice.encrypt("Message 2".toByteArray())
        val env3 = alice.encrypt("Message 3".toByteArray())

        // Bob receives M3 first (skips M1 & M2), then M1, then M2.
        assertEquals("Message 3", String(bob.decrypt(env3)))
        assertEquals(2, bob.skippedKeyCount)

        assertEquals("Message 1", String(bob.decrypt(env1)))
        assertEquals(1, bob.skippedKeyCount)

        assertEquals("Message 2", String(bob.decrypt(env2)))
        assertEquals(0, bob.skippedKeyCount)

        // Also verify out-of-order across a DH ratchet epoch.
        val env4 = alice.encrypt("Delayed across epoch".toByteArray())
        val env5 = alice.encrypt("Delivered before reply".toByteArray())
        assertEquals("Delivered before reply", String(bob.decrypt(env5)))

        val bobReply = bob.encrypt("Bob rotates DH".toByteArray())
        assertEquals("Bob rotates DH", String(alice.decrypt(bobReply)))

        val env6 = alice.encrypt("Alice new DH epoch".toByteArray())
        assertEquals("Alice new DH epoch", String(bob.decrypt(env6)))
        assertEquals("Delayed across epoch", String(bob.decrypt(env4)))
        assertEquals(0, bob.skippedKeyCount)

        alice.wipe()
        bob.wipe()
    }

    @Test
    fun replayAttack_isRejectedForBothDirectAndSkippedMessages() {
        val (alice, bob) = establishSessions()

        val env1 = alice.encrypt("First".toByteArray())
        val env2 = alice.encrypt("Second".toByteArray())

        // Decrypt env2 first, then env1 (from skipped keys).
        assertEquals("Second", String(bob.decrypt(env2)))
        assertEquals("First", String(bob.decrypt(env1)))

        // Replaying env2 (current chain) must fail.
        try {
            bob.decrypt(env2)
            fail("Expected CryptoVerificationException on replay of env2")
        } catch (_: CryptoVerificationException) {
            // Expected
        }

        // Replaying env1 (already consumed skipped key) must fail.
        try {
            bob.decrypt(env1)
            fail("Expected CryptoVerificationException on replay of env1")
        } catch (_: CryptoVerificationException) {
            // Expected
        }

        alice.wipe()
        bob.wipe()
    }

    @Test
    fun tamperedCiphertext_isRejectedAtomicallyWithoutCorruptingSession() {
        val (alice, bob) = establishSessions()

        // Establish initial message so both chains exist.
        assertEquals("init", String(bob.decrypt(alice.encrypt("init".toByteArray()))))

        val validNext = alice.encrypt("Legitimate follow-up".toByteArray())

        // 1. Tamper ciphertext of validNext and send it to Bob.
        val tamperedCt = validNext.ciphertext.copyOf()
        tamperedCt[0] = (tamperedCt[0].toInt() xor 0x80).toByte()
        val tamperedEnv = RatchetEnvelope(
            dhPublicKey = validNext.dhPublicKey.copyOf(),
            previousChainLength = validNext.previousChainLength,
            messageNumber = validNext.messageNumber,
            nonce = validNext.nonce.copyOf(),
            ciphertext = tamperedCt
        )

        try {
            bob.decrypt(tamperedEnv)
            fail("Expected CryptoVerificationException for tampered envelope")
        } catch (_: CryptoVerificationException) {
            // Expected
        }

        // 2. Also send a forged packet with a fake new DH key and jump messageNumber=10.
        val fakeDh = CryptoPrimitives.generateX25519KeyPair()
        val forgedDhEnv = RatchetEnvelope(
            dhPublicKey = fakeDh.publicKey,
            previousChainLength = 5,
            messageNumber = 10,
            nonce = CryptoPrimitives.randomBytes(12),
            ciphertext = CryptoPrimitives.randomBytes(32)
        )
        try {
            bob.decrypt(forgedDhEnv)
            fail("Expected CryptoVerificationException for forged DH ratchet envelope")
        } catch (_: CryptoVerificationException) {
            // Expected
        }
        fakeDh.wipe()

        // 3. Because decryption is atomic, Bob's state is completely uncorrupted and decrypts validNext!
        assertEquals("Legitimate follow-up", String(bob.decrypt(validNext)))
        assertEquals(0, bob.skippedKeyCount)

        alice.wipe()
        bob.wipe()
    }

    @Test
    fun maxSkipDosProtection_rejectsJumpGreaterThan100WithoutCorruptingState() {
        val (alice, bob) = establishSessions()

        val firstValid = alice.encrypt("Valid #0".toByteArray())
        // Advance Alice's sending chain by 101 messages (N=1..101).
        lateinit var msg101: RatchetEnvelope
        repeat(101) { i ->
            msg101 = alice.encrypt("Skip #$i".toByteArray())
        }
        assertEquals(101, msg101.messageNumber)

        // Jumping from Nr=0 directly to N=101 (> MAX_SKIP=100) must fail cleanly.
        try {
            bob.decrypt(msg101)
            fail("Expected CryptoProtocolException when skipping > MAX_SKIP messages")
        } catch (_: CryptoProtocolException) {
            // Expected
        }

        // Bob's session must still be clean and able to decrypt message #0.
        assertEquals("Valid #0", String(bob.decrypt(firstValid)))

        alice.wipe()
        bob.wipe()
    }

    @Test
    fun stateExportRestoreAndWireSerialization_continueConversationSeamlessly() {
        val (alice, bob) = establishSessions()

        val m1 = alice.encrypt("Before restart #1".toByteArray())
        val m2 = alice.encrypt("Before restart #2".toByteArray())
        val m3 = alice.encrypt("Before restart #3".toByteArray())

        // Bob receives m3 first so skipped keys (m1, m2) are in state when exported!
        val m3Wire = m3.toBytes()
        assertEquals("Before restart #3", String(bob.decrypt(RatchetEnvelope.fromBytes(m3Wire))))
        assertEquals(2, bob.skippedKeyCount)

        // Export both states, wipe originals, and restore into fresh sessions.
        val aliceExported = alice.exportState()
        val bobExported = bob.exportState()
        assertTrue(aliceExported.toString().contains("rootKey=[REDACTED]"))

        alice.wipe()
        bob.wipe()

        val aliceRestored = DoubleRatchetSession.fromState(aliceExported)
        val bobRestored = DoubleRatchetSession.fromState(bobExported)
        aliceExported.wipe()
        bobExported.wipe()

        // Restored Bob can still decrypt delayed m1 & m2 from restored skipped keys!
        assertEquals("Before restart #1", String(bobRestored.decrypt(RatchetEnvelope.fromBytes(m1.toBytes()))))
        assertEquals("Before restart #2", String(bobRestored.decrypt(RatchetEnvelope.fromBytes(m2.toBytes()))))

        // And both peers continue ratcheting forward seamlessly.
        val bobReply = bobRestored.encrypt("Reply after restore".toByteArray())
        assertEquals("Reply after restore", String(aliceRestored.decrypt(RatchetEnvelope.fromBytes(bobReply.toBytes()))))

        val aliceNext = aliceRestored.encrypt("Alice post-restore".toByteArray())
        assertFalse(aliceNext.dhPublicKey.contentEquals(m1.dhPublicKey))
        assertArrayEquals(
            "Alice post-restore".toByteArray(),
            bobRestored.decrypt(RatchetEnvelope.fromBytes(aliceNext.toBytes()))
        )

        aliceRestored.wipe()
        bobRestored.wipe()
    }
}
