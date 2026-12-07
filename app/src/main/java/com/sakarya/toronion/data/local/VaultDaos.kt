package com.sakarya.toronion.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface IdentityDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertIdentity(identity: IdentityEntity)

    @Query("SELECT * FROM identities WHERE id = :id LIMIT 1")
    suspend fun getIdentity(id: Int = IdentityEntity.SINGLETON_ID): IdentityEntity?

    @Query("SELECT * FROM identities WHERE id = :id LIMIT 1")
    fun observeIdentity(id: Int = IdentityEntity.SINGLETON_ID): Flow<IdentityEntity?>

    @Query("UPDATE identities SET displayName = :displayName WHERE id = :id")
    suspend fun updateDisplayName(displayName: String, id: Int = IdentityEntity.SINGLETON_ID): Int

    @Query("DELETE FROM identities")
    suspend fun deleteAll()
}

@Dao
interface ContactDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertContact(contact: ContactEntity)

    @Query("SELECT * FROM contacts WHERE onionAddress = :onionAddress LIMIT 1")
    suspend fun getContact(onionAddress: String): ContactEntity?

    @Query("SELECT * FROM contacts ORDER BY alias ASC, addedAt DESC")
    suspend fun getAllContacts(): List<ContactEntity>

    @Query("SELECT * FROM contacts ORDER BY alias ASC, addedAt DESC")
    fun observeAllContacts(): Flow<List<ContactEntity>>

    @Query("UPDATE contacts SET alias = :alias WHERE onionAddress = :onionAddress")
    suspend fun updateAlias(onionAddress: String, alias: String)

    @Query("DELETE FROM contacts WHERE onionAddress = :onionAddress")
    suspend fun deleteContact(onionAddress: String)
}

@Dao
interface MessageDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertMessage(message: MessageEntity): Long

    @Query("SELECT * FROM messages ORDER BY timestamp DESC, id DESC")
    suspend fun getAllMessages(): List<MessageEntity>

    @Query("SELECT * FROM messages ORDER BY timestamp DESC, id DESC")
    fun observeAllMessages(): Flow<List<MessageEntity>>

    @Query("SELECT * FROM messages WHERE peerOnionAddress = :peerOnionAddress ORDER BY timestamp ASC, id ASC")
    suspend fun getMessagesForPeer(peerOnionAddress: String): List<MessageEntity>

    @Query("SELECT * FROM messages WHERE peerOnionAddress = :peerOnionAddress ORDER BY timestamp ASC, id ASC")
    fun observeMessagesForPeer(peerOnionAddress: String): Flow<List<MessageEntity>>

    @Query("SELECT COUNT(*) FROM messages")
    suspend fun getMessageCount(): Int

    @Query("SELECT * FROM messages WHERE messageUuid = :messageUuid AND messageUuid != '' LIMIT 1")
    suspend fun findMessageByUuid(messageUuid: String): MessageEntity?

    @Query("UPDATE messages SET status = :status WHERE messageUuid = :messageUuid")
    suspend fun markMessageStatusByUuid(messageUuid: String, status: String)

    @Query(
        "UPDATE messages SET ciphertextPreview = :ciphertextPreview, ratchetNumber = :ratchetNumber " +
            "WHERE messageUuid = :messageUuid"
    )
    suspend fun updateCryptoMetadataByUuid(
        messageUuid: String,
        ciphertextPreview: String?,
        ratchetNumber: Int?
    )

    @Query("DELETE FROM messages")
    suspend fun deleteAllMessages()
}

@Dao
interface PendingQueueDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(item: PendingQueueEntity)

    @Query("SELECT * FROM pending_queue WHERE messageUuid = :messageUuid LIMIT 1")
    suspend fun getByUuid(messageUuid: String): PendingQueueEntity?

    @Query(
        "UPDATE pending_queue SET retryCount = :retryCount, nextRetryAt = :nextRetryAt, " +
            "lastError = :lastError WHERE messageUuid = :messageUuid"
    )
    suspend fun updateRetry(
        messageUuid: String,
        retryCount: Int,
        nextRetryAt: Long,
        lastError: String?
    )

    @Query(
        "UPDATE pending_queue SET encryptedEnvelopeBase64 = :encryptedEnvelopeBase64 " +
            "WHERE messageUuid = :messageUuid"
    )
    suspend fun updateEncryptedEnvelope(
        messageUuid: String,
        encryptedEnvelopeBase64: String
    )

    @Query("SELECT * FROM pending_queue WHERE nextRetryAt <= :now ORDER BY createdAt ASC, messageLocalId ASC")
    suspend fun getDueItems(now: Long): List<PendingQueueEntity>

    @Query("SELECT * FROM pending_queue ORDER BY createdAt ASC, messageLocalId ASC")
    suspend fun getAllPending(): List<PendingQueueEntity>

    @Query("SELECT * FROM pending_queue ORDER BY createdAt ASC, messageLocalId ASC")
    fun getAllPendingFlow(): Flow<List<PendingQueueEntity>>

    @Query("SELECT COUNT(*) FROM pending_queue")
    suspend fun getPendingCount(): Int

    @Query("SELECT MIN(nextRetryAt) FROM pending_queue")
    suspend fun getNextScheduledTime(): Long?

    @Query("DELETE FROM pending_queue WHERE messageUuid = :messageUuid")
    suspend fun deleteByUuid(messageUuid: String)
}

@Dao
interface CryptoIdentityDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertIdentity(identity: CryptoIdentityEntity)

    @Query("SELECT * FROM crypto_identities WHERE id = :id LIMIT 1")
    suspend fun getIdentity(id: Int = CryptoIdentityEntity.SINGLETON_ID): CryptoIdentityEntity?

    @Query("DELETE FROM crypto_identities")
    suspend fun deleteAll()
}

@Dao
interface RatchetSessionDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertSession(session: RatchetSessionEntity)

    @Query("SELECT * FROM ratchet_sessions WHERE peerOnionAddress = :peerOnionAddress LIMIT 1")
    suspend fun getSession(peerOnionAddress: String): RatchetSessionEntity?

    @Query("SELECT * FROM ratchet_sessions WHERE peerOnionAddress = :peerOnionAddress LIMIT 1")
    fun observeSession(peerOnionAddress: String): Flow<RatchetSessionEntity?>

    @Query("SELECT * FROM ratchet_sessions ORDER BY updatedAt DESC")
    suspend fun getAllSessions(): List<RatchetSessionEntity>

    @Query("SELECT * FROM ratchet_sessions ORDER BY updatedAt DESC")
    fun observeAllSessions(): Flow<List<RatchetSessionEntity>>

    @Query("DELETE FROM ratchet_sessions WHERE peerOnionAddress = :peerOnionAddress")
    suspend fun deleteSession(peerOnionAddress: String)
}

@Dao
interface SkippedKeyDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(keys: List<SkippedKeyEntity>)

    @Query("SELECT * FROM skipped_keys WHERE peerOnionAddress = :peerOnionAddress")
    suspend fun getForPeer(peerOnionAddress: String): List<SkippedKeyEntity>

    @Query("DELETE FROM skipped_keys WHERE peerOnionAddress = :peerOnionAddress")
    suspend fun deleteForPeer(peerOnionAddress: String)
}
