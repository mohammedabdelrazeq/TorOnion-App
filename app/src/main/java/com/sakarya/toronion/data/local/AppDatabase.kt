package com.sakarya.toronion.data.local

import android.content.Context
import android.database.SQLException
import android.database.sqlite.SQLiteException
import android.util.Log
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import net.zetetic.database.sqlcipher.SQLiteNotADatabaseException
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory

/**
 * Explicit outcome of attempting to open and verify the SQLCipher-encrypted [AppDatabase].
 */
sealed interface DatabaseOpenResult {
    data class Success(val database: AppDatabase) : DatabaseOpenResult
    data class InvalidPassphrase(val message: String, val cause: Throwable? = null) : DatabaseOpenResult
    data class Failure(val message: String, val cause: Throwable? = null) : DatabaseOpenResult
}

/**
 * Task 4.1: SQLCipher-encrypted Room Database (`onion_vault.db`).
 *
 * All tables (Tor v3 identity, contacts, messages) are encrypted at rest with AES-256 via
 * SQLCipher using the 256-bit key derived by [KeyDerivationManager].
 */
@Database(
    entities = [
        IdentityEntity::class,
        ContactEntity::class,
        MessageEntity::class,
        CryptoIdentityEntity::class,
        RatchetSessionEntity::class,
        SkippedKeyEntity::class,
        PendingQueueEntity::class
    ],
    version = 4,
    exportSchema = false
)
abstract class AppDatabase : RoomDatabase() {

    abstract fun identityDao(): IdentityDao
    abstract fun contactDao(): ContactDao
    abstract fun messageDao(): MessageDao
    abstract fun cryptoIdentityDao(): CryptoIdentityDao
    abstract fun ratchetSessionDao(): RatchetSessionDao
    abstract fun skippedKeyDao(): SkippedKeyDao
    abstract fun pendingQueueDao(): PendingQueueDao

    companion object {
        private const val TAG = "AppDatabase"
        const val DATABASE_NAME = "onion_vault.db"

        /**
         * Non-destructive migration from Month 2 schema (v1) to Month 3 E2EE schema (v2).
         * Preserves existing `identities`, `contacts`, and `messages` tables intact.
         */
        val MIGRATION_1_2: Migration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `crypto_identities` (
                        `id` INTEGER NOT NULL,
                        `staticPrivateKeyBase64` TEXT NOT NULL,
                        `staticPublicKeyBase64` TEXT NOT NULL,
                        `createdAt` INTEGER NOT NULL,
                        PRIMARY KEY(`id`)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `ratchet_sessions` (
                        `peerOnionAddress` TEXT NOT NULL,
                        `peerStaticPublicKeyBase64` TEXT NOT NULL,
                        `safetyNumber` TEXT NOT NULL,
                        `dhSelfPrivateBase64` TEXT NOT NULL,
                        `dhSelfPublicBase64` TEXT NOT NULL,
                        `dhRemotePublicBase64` TEXT,
                        `rootKeyBase64` TEXT NOT NULL,
                        `sendChainKeyBase64` TEXT,
                        `recvChainKeyBase64` TEXT,
                        `sendCount` INTEGER NOT NULL,
                        `recvCount` INTEGER NOT NULL,
                        `previousSendCount` INTEGER NOT NULL,
                        `updatedAt` INTEGER NOT NULL,
                        PRIMARY KEY(`peerOnionAddress`)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `skipped_keys` (
                        `peerOnionAddress` TEXT NOT NULL,
                        `dhPublicKeyBase64` TEXT NOT NULL,
                        `messageNumber` INTEGER NOT NULL,
                        `messageKeyBase64` TEXT NOT NULL,
                        `createdAt` INTEGER NOT NULL,
                        PRIMARY KEY(`peerOnionAddress`, `dhPublicKeyBase64`, `messageNumber`)
                    )
                    """.trimIndent()
                )
            }
        }

        /**
         * Non-destructive migration from Month 3 Batch 1 (v2) to Batch 2 Store-and-Forward (v3).
         * Adds E2EE inspection metadata columns to `messages` and creates `pending_queue`.
         */
        val MIGRATION_2_3: Migration = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE `messages` ADD COLUMN `messageUuid` TEXT NOT NULL DEFAULT ''")
                db.execSQL("ALTER TABLE `messages` ADD COLUMN `ciphertextPreview` TEXT")
                db.execSQL("ALTER TABLE `messages` ADD COLUMN `ratchetNumber` INTEGER")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `pending_queue` (
                        `messageUuid` TEXT NOT NULL,
                        `messageLocalId` INTEGER NOT NULL,
                        `peerOnionAddress` TEXT NOT NULL,
                        `plaintextContent` TEXT NOT NULL,
                        `encryptedEnvelopeBase64` TEXT,
                        `retryCount` INTEGER NOT NULL,
                        `nextRetryAt` INTEGER NOT NULL,
                        `lastError` TEXT,
                        `createdAt` INTEGER NOT NULL,
                        PRIMARY KEY(`messageUuid`)
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_pending_queue_nextRetryAt` ON `pending_queue` (`nextRetryAt`)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_pending_queue_peerOnionAddress` ON `pending_queue` (`peerOnionAddress`)"
                )
            }
        }

        /**
         * Non-destructive migration from v3 to v4: adds encrypted local `displayName` to
         * `identities`, preserving any existing Tor v3 `.onion` address and private key.
         */
        val MIGRATION_3_4: Migration = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE `identities` ADD COLUMN `displayName` TEXT NOT NULL DEFAULT 'Anonymous'"
                )
            }
        }

        @Volatile
        private var nativeLibraryLoaded = false
        private val loadLock = Any()

        /** Loads `libsqlcipher.so` exactly once per process. */
        fun ensureSqlCipherLoaded() {
            if (nativeLibraryLoaded) return
            synchronized(loadLock) {
                if (!nativeLibraryLoaded) {
                    System.loadLibrary("sqlcipher")
                    nativeLibraryLoaded = true
                }
            }
        }

        /**
         * Opens (or creates) `onion_vault.db` with [derivedKey] via SQLCipher's
         * [SupportOpenHelperFactory] and immediately verifies decryption with a lightweight query.
         *
         * Note: [SupportOpenHelperFactory] retains a reference to [derivedKey] for the lifetime of
         * the open database. The caller must keep [derivedKey] intact while the database is open
         * and wipe it only after calling [AppDatabase.close] (or immediately if opening fails).
         */
        fun open(context: Context, derivedKey: ByteArray): DatabaseOpenResult {
            require(derivedKey.size == KeyDerivationManager.HASH_LENGTH_BYTES) {
                "SQLCipher derived key must be ${KeyDerivationManager.HASH_LENGTH_BYTES} bytes."
            }

            return try {
                ensureSqlCipherLoaded()
                val factory = SupportOpenHelperFactory(derivedKey)
                val db = Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    DATABASE_NAME
                )
                    .openHelperFactory(factory)
                    .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                    .build()

                try {
                    // Force immediate open & HMAC/page-1 decryption check so an invalid passphrase
                    // fails deterministically here rather than crashing on the first DAO call.
                    db.openHelper.writableDatabase.query("SELECT count(*) FROM sqlite_master;").use { cursor ->
                        cursor.moveToFirst()
                    }
                    DatabaseOpenResult.Success(db)
                } catch (e: SQLiteNotADatabaseException) {
                    closeQuietly(db)
                    Log.w(TAG, "SQLCipher decryption failed: invalid passphrase.")
                    DatabaseOpenResult.InvalidPassphrase(
                        message = "Incorrect passphrase or unreadable encrypted vault.",
                        cause = e
                    )
                } catch (e: SQLiteException) {
                    closeQuietly(db)
                    if (isDecryptionError(e)) {
                        Log.w(TAG, "SQLCipher authentication failed: invalid passphrase.")
                        DatabaseOpenResult.InvalidPassphrase(
                            message = "Incorrect passphrase: vault decryption failed.",
                            cause = e
                        )
                    } else {
                        Log.e(TAG, "SQLite error while opening encrypted vault.", e)
                        DatabaseOpenResult.Failure(
                            message = e.message ?: "Failed to open encrypted database.",
                            cause = e
                        )
                    }
                } catch (e: SQLException) {
                    closeQuietly(db)
                    if (isDecryptionError(e)) {
                        Log.w(TAG, "SQLCipher SQLException indicates wrong passphrase.")
                        DatabaseOpenResult.InvalidPassphrase(
                            message = "Incorrect passphrase: vault decryption failed.",
                            cause = e
                        )
                    } else {
                        Log.e(TAG, "Database error while opening encrypted vault.", e)
                        DatabaseOpenResult.Failure(
                            message = e.message ?: "Database error while opening vault.",
                            cause = e
                        )
                    }
                } catch (t: Throwable) {
                    closeQuietly(db)
                    Log.e(TAG, "Unexpected error while opening encrypted vault.", t)
                    DatabaseOpenResult.Failure(
                        message = t.message ?: "Unexpected error while opening vault.",
                        cause = t
                    )
                }
            } catch (t: Throwable) {
                Log.e(TAG, "Failed to initialize SQLCipher or build Room database.", t)
                DatabaseOpenResult.Failure(
                    message = t.message ?: "Failed to initialize encrypted vault.",
                    cause = t
                )
            }
        }

        private fun isDecryptionError(error: Throwable): Boolean {
            val msg = error.message?.lowercase() ?: return false
            return msg.contains("file is not a database") ||
                msg.contains("not a database") ||
                msg.contains("hmac") ||
                msg.contains("code 26") ||
                msg.contains("decrypt") ||
                msg.contains("cipher")
        }

        private fun closeQuietly(db: AppDatabase) {
            runCatching { db.close() }
        }
    }
}
