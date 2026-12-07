package com.sakarya.toronion.data.local

import android.content.Context
import android.util.Base64
import android.util.Log
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.SecureRandom
import kotlin.system.measureTimeMillis

/**
 * Result of an Argon2id key derivation operation.
 *
 * Security notes:
 * - [toString] intentionally redacts [derivedKey] so raw key bytes are never accidentally logged.
 * - Call [wipe] once the key is no longer needed (e.g., on vault lock or failed unlock).
 */
class KeyDerivationResult(
    val derivedKey: ByteArray,
    val durationMs: Long,
    val memoryKiB: Int = KeyDerivationManager.MEMORY_KIB,
    val iterations: Int = KeyDerivationManager.ITERATIONS,
    val parallelism: Int = KeyDerivationManager.PARALLELISM
) {
    /** Overwrites the derived key bytes in memory with zeros. */
    fun wipe() {
        KeyDerivationManager.wipe(derivedKey)
    }

    override fun toString(): String {
        return "KeyDerivationResult(keyLengthBytes=${derivedKey.size}, durationMs=$durationMs, " +
            "memoryKiB=$memoryKiB, iterations=$iterations, parallelism=$parallelism)"
    }
}

/**
 * Task 4.1: Argon2id 256-bit Key Derivation Manager.
 *
 * Derives a 32-byte encryption key from a user-supplied [CharArray] passphrase and a 16-byte
 * cryptographically secure random salt using BouncyCastle's pure-JVM [Argon2BytesGenerator].
 *
 * Zero-Knowledge Storage Guarantees:
 * - ONLY the 16-byte random salt is persisted in app-private [android.content.SharedPreferences].
 * - Neither the passphrase nor the derived key is ever written to disk, preferences, or logs.
 */
class KeyDerivationManager(context: Context) {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Returns true if a vault salt has been generated and stored locally. */
    fun hasSalt(): Boolean {
        val encoded = prefs.getString(KEY_SALT_BASE64, null)
        return !encoded.isNullOrBlank()
    }

    /** Retrieves the persisted 16-byte salt, or null if no vault salt exists. */
    fun getSalt(): ByteArray? {
        val encoded = prefs.getString(KEY_SALT_BASE64, null) ?: return null
        return try {
            val decoded = Base64.decode(encoded, Base64.NO_WRAP)
            if (decoded.size == SALT_LENGTH_BYTES) decoded else null
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /**
     * Generates a fresh 16-byte cryptographically secure random salt and stores it synchronously
     * in private [android.content.SharedPreferences].
     */
    fun generateAndStoreSalt(): ByteArray {
        val salt = generateRandomSalt()
        val encoded = Base64.encodeToString(salt, Base64.NO_WRAP)
        val saved = prefs.edit().putString(KEY_SALT_BASE64, encoded).commit()
        check(saved) { "Failed to persist Argon2id salt to private preferences." }
        return salt
    }

    /** Removes the stored salt (used for rollback if initial vault creation fails). */
    fun clearSalt() {
        prefs.edit().remove(KEY_SALT_BASE64).commit()
    }

    /**
     * Generates and persists a new 16-byte salt, then derives a 32-byte (256-bit) Argon2id key
     * for creating a brand-new encrypted vault.
     */
    fun deriveNewVaultKey(passphrase: CharArray): KeyDerivationResult {
        val salt = generateAndStoreSalt()
        return deriveAndLog(passphrase, salt)
    }

    /**
     * Loads the stored 16-byte salt and derives the 32-byte (256-bit) Argon2id key
     * for unlocking an existing encrypted vault.
     *
     * @throws IllegalStateException if no vault salt is stored.
     */
    fun deriveExistingVaultKey(passphrase: CharArray): KeyDerivationResult {
        val salt = getSalt()
            ?: throw IllegalStateException("No Argon2id salt found. Create a vault first.")
        return deriveAndLog(passphrase, salt)
    }

    private fun deriveAndLog(passphrase: CharArray, salt: ByteArray): KeyDerivationResult {
        val result = deriveKeyWithSalt(passphrase, salt)
        runCatching {
            Log.i(
                TAG,
                "Argon2id key derivation complete in ${result.durationMs} ms " +
                    "(memory=${result.memoryKiB} KiB, iterations=${result.iterations}, " +
                    "parallelism=${result.parallelism}, keyBits=${result.derivedKey.size * 8})"
            )
        }
        return result
    }

    companion object {
        private const val TAG = "KeyDerivationManager"
        private const val PREFS_NAME = "toronion_kdf_prefs"
        private const val KEY_SALT_BASE64 = "argon2id_salt_b64"

        /** 32 MB (32768 KiB): safe for pure-JVM Argon2id on Android ART & emulators. */
        const val MEMORY_KIB = 32_768
        const val ITERATIONS = 3
        const val PARALLELISM = 1
        const val HASH_LENGTH_BYTES = 32
        const val SALT_LENGTH_BYTES = 16

        /** Generates a 16-byte cryptographically secure random salt. */
        fun generateRandomSalt(secureRandom: SecureRandom = SecureRandom()): ByteArray {
            return ByteArray(SALT_LENGTH_BYTES).also { secureRandom.nextBytes(it) }
        }

        /**
         * Pure Argon2id key derivation function using BouncyCastle [Argon2BytesGenerator].
         *
         * Does NOT mutate [passphrase]; callers are responsible for calling [wipe] on [passphrase]
         * and on [KeyDerivationResult.derivedKey] when finished.
         */
        fun deriveKeyWithSalt(
            passphrase: CharArray,
            salt: ByteArray,
            memoryKiB: Int = MEMORY_KIB,
            iterations: Int = ITERATIONS,
            parallelism: Int = PARALLELISM,
            hashLengthBytes: Int = HASH_LENGTH_BYTES
        ): KeyDerivationResult {
            require(passphrase.isNotEmpty()) { "Passphrase must not be empty." }
            require(salt.size == SALT_LENGTH_BYTES) {
                "Salt must be exactly $SALT_LENGTH_BYTES bytes (got ${salt.size})."
            }

            val derivedKey = ByteArray(hashLengthBytes)
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(memoryKiB)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .withSalt(salt)
                .build()

            val generator = Argon2BytesGenerator()
            val durationMs = measureTimeMillis {
                generator.init(params)
                generator.generateBytes(passphrase, derivedKey)
            }

            return KeyDerivationResult(
                derivedKey = derivedKey,
                durationMs = durationMs,
                memoryKiB = memoryKiB,
                iterations = iterations,
                parallelism = parallelism
            )
        }

        /** Zeroes out a sensitive [ByteArray] in memory. */
        fun wipe(buffer: ByteArray?) {
            buffer?.fill(0)
        }

        /** Zeroes out a sensitive [CharArray] in memory. */
        fun wipe(buffer: CharArray?) {
            buffer?.fill('\u0000')
        }
    }
}
