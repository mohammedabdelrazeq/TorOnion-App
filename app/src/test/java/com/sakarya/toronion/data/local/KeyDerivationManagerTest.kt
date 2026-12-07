package com.sakarya.toronion.data.local

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyDerivationManagerTest {

    @Test
    fun deriveKeyWithSalt_producesDeterministic256BitKey() {
        val salt = ByteArray(KeyDerivationManager.SALT_LENGTH_BYTES) { index -> (index + 1).toByte() }
        val pass1 = "ZeroKnowledgePassphrase!2026".toCharArray()
        val pass2 = "ZeroKnowledgePassphrase!2026".toCharArray()

        val result1 = KeyDerivationManager.deriveKeyWithSalt(pass1, salt)
        val result2 = KeyDerivationManager.deriveKeyWithSalt(pass2, salt)

        assertEquals(32, result1.derivedKey.size)
        assertArrayEquals(result1.derivedKey, result2.derivedKey)
        assertTrue(result1.durationMs >= 0L)
        assertEquals(KeyDerivationManager.MEMORY_KIB, result1.memoryKiB)
        assertEquals(KeyDerivationManager.ITERATIONS, result1.iterations)
        assertEquals(KeyDerivationManager.PARALLELISM, result1.parallelism)

        // Ensure raw key bytes are not exposed in toString()
        assertFalse(result1.toString().contains(result1.derivedKey[0].toString() + ","))

        result1.wipe()
        result2.wipe()
        KeyDerivationManager.wipe(pass1)
        KeyDerivationManager.wipe(pass2)

        assertTrue(result1.derivedKey.all { it == 0.toByte() })
        assertTrue(pass1.all { it == '\u0000' })
    }

    @Test
    fun deriveKeyWithSalt_differentSaltsProduceDifferentKeys() {
        val saltA = KeyDerivationManager.generateRandomSalt()
        val saltB = KeyDerivationManager.generateRandomSalt()
        val passphrase = "SamePassphraseDifferentSalt".toCharArray()

        val keyA = KeyDerivationManager.deriveKeyWithSalt(passphrase, saltA)
        val keyB = KeyDerivationManager.deriveKeyWithSalt(passphrase, saltB)

        assertFalse(keyA.derivedKey.contentEquals(keyB.derivedKey))

        keyA.wipe()
        keyB.wipe()
        KeyDerivationManager.wipe(passphrase)
    }
}
