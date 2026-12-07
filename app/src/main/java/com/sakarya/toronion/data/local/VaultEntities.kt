package com.sakarya.toronion.data.local

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Local Tor v3 Onion Service identity stored inside the SQLCipher-encrypted vault.
 *
 * [onionPrivateKey] holds the private key blob returned by Tor's `ADD_ONION` control command
 * (e.g., `ED25519-V3:...`). [toString] redacts [onionPrivateKey] to prevent accidental log leaks.
 */
@Entity(tableName = "identities")
data class IdentityEntity(
    @PrimaryKey
    val id: Int = SINGLETON_ID,
    val onionAddress: String,
    val onionPrivateKey: String,
    @ColumnInfo(defaultValue = "Anonymous")
    val displayName: String = DEFAULT_DISPLAY_NAME,
    val createdAt: Long = System.currentTimeMillis()
) {
    override fun toString(): String {
        return "IdentityEntity(id=$id, onionAddress=$onionAddress, displayName=$displayName, onionPrivateKey=[REDACTED], createdAt=$createdAt)"
    }

    companion object {
        const val SINGLETON_ID = 1
        const val DEFAULT_DISPLAY_NAME = "Anonymous"
    }
}

/**
 * A decentralized P2P contact identified solely by their Tor v3 `.onion` address.
 */
@Entity(tableName = "contacts")
data class ContactEntity(
    @PrimaryKey
    val onionAddress: String,
    val alias: String,
    val addedAt: Long = System.currentTimeMillis()
)

/**
 * Forward-compatible encrypted local message record.
 *
 * Note: Month 2 stores basic test/demo messages in the encrypted vault.
 * E2EE session state and Store-and-Forward delivery queues belong to Month 3.
 */
@Entity(
    tableName = "messages",
    indices = [Index(value = ["peerOnionAddress", "timestamp"])]
)
data class MessageEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0L,
    val peerOnionAddress: String,
    val content: String,
    val timestamp: Long = System.currentTimeMillis(),
    val isOutgoing: Boolean,
    val status: String = MessageStatus.SENT,
    @ColumnInfo(defaultValue = "")
    val messageUuid: String = "",
    val ciphertextPreview: String? = null,
    val ratchetNumber: Int? = null
)

/** Status constants for [MessageEntity.status]. */
object MessageStatus {
    const val PENDING = "PENDING"
    const val SENT = "SENT"
    const val RECEIVED = "RECEIVED"
    const val DELIVERED = "DELIVERED"
    const val FAILED = "FAILED"
}

/**
 * Month 3 — Tasks 6.1 & 6.2: Store-and-Forward outgoing queue persisted inside SQLCipher.
 *
 * [plaintextContent] is encrypted at rest inside `onion_vault.db` and used ONLY if no Double
 * Ratchet session exists yet when enqueued offline. Once encrypted, [encryptedEnvelopeBase64]
 * caches the exact `RatchetEnvelope` so retries never advance the ratchet twice.
 */
@Entity(
    tableName = "pending_queue",
    indices = [
        Index(value = ["nextRetryAt"]),
        Index(value = ["peerOnionAddress"])
    ]
)
data class PendingQueueEntity(
    @PrimaryKey
    val messageUuid: String,
    val messageLocalId: Long,
    val peerOnionAddress: String,
    val plaintextContent: String,
    val encryptedEnvelopeBase64: String? = null,
    val retryCount: Int = 0,
    val nextRetryAt: Long,
    val lastError: String? = null,
    val createdAt: Long = System.currentTimeMillis()
) {
    override fun toString(): String {
        return "PendingQueueEntity(messageUuid=$messageUuid, peerOnionAddress=$peerOnionAddress, " +
            "plaintextContent=[REDACTED], hasEnvelope=${encryptedEnvelopeBase64 != null}, " +
            "retryCount=$retryCount, nextRetryAt=$nextRetryAt, lastError=$lastError)"
    }
}

/**
 * Month 3 — Task 5.1: Local device static X25519 identity keypair for `Noise_XX` handshakes.
 *
 * Stored encrypted inside `onion_vault.db`. [toString] redacts [staticPrivateKeyBase64].
 */
@Entity(tableName = "crypto_identities")
data class CryptoIdentityEntity(
    @PrimaryKey
    val id: Int = SINGLETON_ID,
    val staticPrivateKeyBase64: String,
    val staticPublicKeyBase64: String,
    val createdAt: Long = System.currentTimeMillis()
) {
    override fun toString(): String {
        return "CryptoIdentityEntity(id=$id, staticPrivateKeyBase64=[REDACTED], " +
            "staticPublicKeyBase64=$staticPublicKeyBase64, createdAt=$createdAt)"
    }

    companion object {
        const val SINGLETON_ID = 1
    }
}

/**
 * Month 3 — Task 5.1: Persisted Signal Double Ratchet session state per peer `.onion` address.
 *
 * Stored encrypted inside `onion_vault.db`. [toString] redacts all private and symmetric keys.
 */
@Entity(tableName = "ratchet_sessions")
data class RatchetSessionEntity(
    @PrimaryKey
    val peerOnionAddress: String,
    val peerStaticPublicKeyBase64: String,
    val safetyNumber: String,
    val dhSelfPrivateBase64: String,
    val dhSelfPublicBase64: String,
    val dhRemotePublicBase64: String?,
    val rootKeyBase64: String,
    val sendChainKeyBase64: String?,
    val recvChainKeyBase64: String?,
    val sendCount: Int,
    val recvCount: Int,
    val previousSendCount: Int,
    val updatedAt: Long = System.currentTimeMillis()
) {
    override fun toString(): String {
        return "RatchetSessionEntity(peerOnionAddress=$peerOnionAddress, safetyNumber=$safetyNumber, " +
            "dhSelfPrivate=[REDACTED], rootKey=[REDACTED], sendChainKey=[REDACTED], " +
            "recvChainKey=[REDACTED], Ns=$sendCount, Nr=$recvCount, PN=$previousSendCount, " +
            "updatedAt=$updatedAt)"
    }
}

/**
 * Month 3 — Task 5.1: Persisted skipped Double Ratchet message keys for out-of-order Tor delivery.
 *
 * Stored encrypted inside `onion_vault.db`. [toString] redacts [messageKeyBase64].
 */
@Entity(
    tableName = "skipped_keys",
    primaryKeys = ["peerOnionAddress", "dhPublicKeyBase64", "messageNumber"]
)
data class SkippedKeyEntity(
    val peerOnionAddress: String,
    val dhPublicKeyBase64: String,
    val messageNumber: Int,
    val messageKeyBase64: String,
    val createdAt: Long = System.currentTimeMillis()
) {
    override fun toString(): String {
        return "SkippedKeyEntity(peerOnionAddress=$peerOnionAddress, dhPublicKeyBase64=$dhPublicKeyBase64, " +
            "messageNumber=$messageNumber, messageKeyBase64=[REDACTED], createdAt=$createdAt)"
    }
}
