package com.sakarya.toronion.queue

import com.sakarya.toronion.crypto.CryptoPrimitives
import com.sakarya.toronion.crypto.E2EESessionManager
import com.sakarya.toronion.data.local.ContactEntity
import com.sakarya.toronion.data.local.CryptoIdentityEntity
import com.sakarya.toronion.data.local.IdentityEntity
import com.sakarya.toronion.data.local.MessageEntity
import com.sakarya.toronion.data.local.MessageStatus
import com.sakarya.toronion.data.local.PendingQueueEntity
import com.sakarya.toronion.data.local.RatchetSessionEntity
import com.sakarya.toronion.data.local.SkippedKeyEntity
import com.sakarya.toronion.data.local.VaultStore
import com.sakarya.toronion.tor.P2PSocketConnector
import com.sakarya.toronion.tor.TorP2PTransport
import com.sakarya.toronion.tor.TorState
import com.sakarya.toronion.tor.TorStateHolder
import com.sakarya.toronion.tor.WireFrame
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Pure-JVM real loopback TCP integration tests exercising:
 * - Production [TorP2PTransport] (`ServerSocket` + `Socket` over `127.0.0.1`)
 * - Production [E2EESessionManager] (`Noise_XX` + Signal `DoubleRatchetSession`)
 * - Production [MessageQueueManager] (Store-and-Forward `PENDING` queue + `BackoffCalculator`)
 */
class EndToEndP2PProtocolTest {

    private val aliceOnion = "a".repeat(56) + ".onion"
    private val bobOnion = "b".repeat(56) + ".onion"

    private class TestPeerNode(
        val onionAddress: String,
        val peerPortRegistry: ConcurrentHashMap<String, Int>,
        val clock: () -> Long
    ) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val vault = InMemoryVaultStore(onionAddress)
        val torStateHolder = TorStateHolder().apply {
            updateOnionAddress(this@TestPeerNode.onionAddress)
            updatePorts(socksPort = 19050, controlPort = 19051)
            updateTorState(TorState.Ready)
        }
        val e2ee = E2EESessionManager(vault)
        val connector = P2PSocketConnector { targetOnion, _, _ ->
            val port = peerPortRegistry[targetOnion]
                ?: throw IOException("Peer $targetOnion is currently offline.")
            val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            Socket().apply {
                soTimeout = 5_000
                connect(InetSocketAddress(loopback, port), 2_000)
            }
        }
        val transport = TorP2PTransport(
            vaultStore = vault,
            torStateHolder = torStateHolder,
            e2eeSessionManager = e2ee,
            socketConnector = connector
        )
        val queue = MessageQueueManager(
            vaultStore = vault,
            torStateHolder = torStateHolder,
            e2eeSessionManager = e2ee,
            torP2PTransport = transport,
            clock = clock,
            jitterProvider = { 0L }
        )

        fun startListening() {
            val port = transport.startServer(scope)
            peerPortRegistry[onionAddress] = port
        }

        fun stopListening() {
            peerPortRegistry.remove(onionAddress)
            transport.stopServer()
        }

        fun close() {
            stopListening()
            queue.stop()
            scope.cancel()
        }
    }

    @Test
    fun automaticNoiseHandshakeAndEncryptedDelivery_deliversWithMatchingSafetyNumbers() = runBlocking {
        val registry = ConcurrentHashMap<String, Int>()
        var now = 1_000_000L
        val alice = TestPeerNode(aliceOnion, registry) { now }
        val bob = TestPeerNode(bobOnion, registry) { now }

        try {
            alice.startListening()
            bob.startListening()

            val enqueueRes = alice.queue.enqueueMessage(bobOnion, "Hello Bob via Noise_XX + Double Ratchet!")
            assertTrue(enqueueRes.isSuccess)
            val uuid = enqueueRes.getOrThrow()

            // Process Alice's queue -> automatically runs HS1/HS2/HS3/HS_OK then MSG/ACK!
            val attempted = alice.queue.processDueItemsOnce()
            assertEquals(1, attempted)

            // Verify Alice's message is DELIVERED and removed from pending queue.
            val aliceMsg = alice.vault.findMessageByUuid(uuid)
            assertNotNull(aliceMsg)
            assertEquals(MessageStatus.DELIVERED, aliceMsg!!.status)
            assertNotNull(aliceMsg.ciphertextPreview)
            assertEquals(0, aliceMsg.ratchetNumber)
            assertEquals(0, alice.queue.pendingCount.value)

            // Verify Bob decrypted the exact plaintext and auto-created contact.
            val bobMsg = bob.vault.findMessageByUuid(uuid)
            assertNotNull(bobMsg)
            assertEquals("Hello Bob via Noise_XX + Double Ratchet!", bobMsg!!.content)
            assertEquals(MessageStatus.RECEIVED, bobMsg.status)
            assertEquals(aliceOnion, bobMsg.peerOnionAddress)
            val autoCreated = bob.vault.getContact(aliceOnion)
            assertNotNull(autoCreated)
            assertEquals(aliceOnion.take(12), autoCreated!!.alias)

            // Verify Bob can rename the auto-created contact locally and blank names are rejected.
            assertTrue(bob.vault.renameContact(aliceOnion, "   ").isFailure)
            assertEquals(aliceOnion.take(12), bob.vault.getContact(aliceOnion)!!.alias)
            assertTrue(bob.vault.renameContact(aliceOnion, "  Alice (Peer A)  ").isSuccess)
            assertEquals("Alice (Peer A)", bob.vault.getContact(aliceOnion)!!.alias)

            // Verify identical safety numbers on both peers.
            val aliceFp = alice.e2ee.getSafetyNumber(bobOnion)
            val bobFp = bob.e2ee.getSafetyNumber(aliceOnion)
            assertNotNull(aliceFp)
            assertEquals(aliceFp, bobFp)

            // Verify Bob can now reply back to Alice using the established Double Ratchet session!
            val replyUuid = bob.queue.enqueueMessage(aliceOnion, "Loud and clear Alice!").getOrThrow()
            bob.queue.processDueItemsOnce()
            assertEquals(MessageStatus.DELIVERED, bob.vault.findMessageByUuid(replyUuid)!!.status)
            assertEquals("Loud and clear Alice!", alice.vault.findMessageByUuid(replyUuid)!!.content)
        } finally {
            alice.close()
            bob.close()
        }
    }

    @Test
    fun offlineStoreAndForward_queuesRetriesWithBackoffAndDeliversWhenPeerReturns() = runBlocking {
        val registry = ConcurrentHashMap<String, Int>()
        var now = 2_000_000L
        val alice = TestPeerNode(aliceOnion, registry) { now }
        val bob = TestPeerNode(bobOnion, registry) { now }

        try {
            alice.startListening()
            // Bob is intentionally OFFLINE (not listening).

            val uuid1 = alice.queue.enqueueMessage(bobOnion, "Offline message #1").getOrThrow()
            val uuid2 = alice.queue.enqueueMessage(bobOnion, "Offline message #2").getOrThrow()
            assertEquals(2, alice.queue.pendingCount.value)

            // First delivery pass while Bob is offline -> fails and schedules exponential backoff.
            alice.queue.processDueItemsOnce()

            val pending1 = alice.vault.getPendingItemByUuid(uuid1)
            assertNotNull(pending1)
            assertEquals(1, pending1!!.retryCount)
            assertEquals(now + BackoffCalculator.BASE_DELAY_MS, pending1.nextRetryAt)
            assertNotNull(pending1.lastError)
            assertEquals(MessageStatus.PENDING, alice.vault.findMessageByUuid(uuid1)!!.status)
            assertEquals(MessageStatus.PENDING, alice.vault.findMessageByUuid(uuid2)!!.status)

            // Before backoff elapses, nothing is due for M1.
            now += 2_000L
            assertTrue(alice.vault.getDuePendingItems(now).none { it.messageUuid == uuid1 })

            // Now Bob comes ONLINE and clock advances past the 5s backoff window.
            bob.startListening()
            now += 5_000L

            // Alice retries automatically -> delivers BOTH M1 and M2 in FIFO order!
            alice.queue.processDueItemsOnce()

            assertEquals(0, alice.queue.pendingCount.value)
            assertEquals(MessageStatus.DELIVERED, alice.vault.findMessageByUuid(uuid1)!!.status)
            assertEquals(MessageStatus.DELIVERED, alice.vault.findMessageByUuid(uuid2)!!.status)

            val bobMessages = bob.vault.getMessagesForPeer(aliceOnion)
            assertEquals(2, bobMessages.size)
            assertEquals("Offline message #1", bobMessages[0].content)
            assertEquals("Offline message #2", bobMessages[1].content)
        } finally {
            alice.close()
            bob.close()
        }
    }

    @Test
    fun droppedAckIdempotency_duplicateMsgReAcksWithoutBreakingDoubleRatchet() = runBlocking {
        val registry = ConcurrentHashMap<String, Int>()
        var now = 3_000_000L
        val alice = TestPeerNode(aliceOnion, registry) { now }
        val bob = TestPeerNode(bobOnion, registry) { now }

        try {
            alice.startListening()
            bob.startListening()

            // Establish session first.
            val hsResult = alice.transport.performNoiseHandshake(bobOnion, socksPort = 19050)
            assertTrue(hsResult.isSuccess)

            // Encrypt message #1 once and build WireFrame.Msg.
            val uuid1 = UUID.randomUUID().toString()
            val env1 = alice.e2ee.encryptMessage(bobOnion, "Idempotent payload".toByteArray())
            val frame1 = WireFrame.Msg(
                messageUuid = uuid1,
                senderOnion = aliceOnion,
                timestampMs = now,
                envelopeBase64 = CryptoPrimitives.toBase64(env1.toBytes())
            )

            // First transmission succeeds and Bob stores it.
            assertTrue(alice.transport.sendEncryptedMessageFrame(bobOnion, frame1, socksPort = 19050).isSuccess)
            assertEquals(1, bob.vault.getMessagesForPeer(aliceOnion).size)

            // Simulate dropped ACK: Alice re-sends the EXACT same WireFrame.Msg (same UUID & ciphertext).
            val duplicateSend = alice.transport.sendEncryptedMessageFrame(bobOnion, frame1, socksPort = 19050)
            assertTrue("Duplicate MSG must return ACK idempotently", duplicateSend.isSuccess)

            // Bob must NOT duplicate the stored message and Double Ratchet state must stay intact!
            assertEquals(1, bob.vault.getMessagesForPeer(aliceOnion).size)

            // Next fresh message #2 from Alice decrypts normally on Bob!
            val uuid2 = alice.queue.enqueueMessage(bobOnion, "Fresh message after duplicate ACK").getOrThrow()
            alice.queue.processDueItemsOnce()
            assertEquals(MessageStatus.DELIVERED, alice.vault.findMessageByUuid(uuid2)!!.status)
            assertEquals("Fresh message after duplicate ACK", bob.vault.findMessageByUuid(uuid2)!!.content)

            // And Bob's reply back to Alice also decrypts cleanly!
            val replyUuid = bob.queue.enqueueMessage(aliceOnion, "Ratchet healthy!").getOrThrow()
            bob.queue.processDueItemsOnce()
            assertEquals("Ratchet healthy!", alice.vault.findMessageByUuid(replyUuid)!!.content)
        } finally {
            alice.close()
            bob.close()
        }
    }

    /** Thread-safe pure-JVM in-memory [VaultStore] backing the loopback integration tests. */
    private class InMemoryVaultStore(onionAddress: String) : VaultStore {
        private val _isUnlocked = MutableStateFlow(true)
        override val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

        private val idGen = AtomicLong(0L)
        private val onionIdentity = IdentityEntity(onionAddress = onionAddress, onionPrivateKey = "ED25519-V3:TEST")
        private var cryptoIdentity: CryptoIdentityEntity? = null
        private val contacts = ConcurrentHashMap<String, ContactEntity>()
        private val messages = mutableListOf<MessageEntity>()
        private val sessions = ConcurrentHashMap<String, RatchetSessionEntity>()
        private val skipped = ConcurrentHashMap<String, List<SkippedKeyEntity>>()
        private val pending = ConcurrentHashMap<String, PendingQueueEntity>()

        override fun addOnLockListener(listener: () -> Unit) = Unit
        override suspend fun getOnionIdentity(): IdentityEntity = onionIdentity

        override suspend fun getContact(onionAddress: String): ContactEntity? = contacts[onionAddress]
        override suspend fun saveContact(onionAddress: String, alias: String, addedAt: Long) {
            contacts[onionAddress] = ContactEntity(onionAddress, alias, addedAt)
        }
        override suspend fun renameContact(onionAddress: String, newAlias: String): Result<Unit> {
            val cleanAlias = com.sakarya.toronion.data.local.VaultRepository.sanitizeContactAlias(newAlias)
                ?: return Result.failure(IllegalArgumentException("Contact name cannot be empty."))
            contacts.computeIfPresent(onionAddress) { _, existing ->
                existing.copy(alias = cleanAlias)
            }
            return Result.success(Unit)
        }

        override suspend fun insertMessage(
            peerOnionAddress: String,
            content: String,
            isOutgoing: Boolean,
            status: String,
            timestamp: Long,
            messageUuid: String,
            ciphertextPreview: String?,
            ratchetNumber: Int?
        ): Long = synchronized(messages) {
            val id = idGen.incrementAndGet()
            messages.add(
                MessageEntity(
                    id = id,
                    peerOnionAddress = peerOnionAddress,
                    content = content,
                    timestamp = timestamp,
                    isOutgoing = isOutgoing,
                    status = status,
                    messageUuid = messageUuid,
                    ciphertextPreview = ciphertextPreview,
                    ratchetNumber = ratchetNumber
                )
            )
            id
        }

        override suspend fun findMessageByUuid(messageUuid: String): MessageEntity? = synchronized(messages) {
            messages.firstOrNull { it.messageUuid == messageUuid && messageUuid.isNotEmpty() }
        }

        override suspend fun markMessageStatusByUuid(messageUuid: String, status: String) = synchronized(messages) {
            val idx = messages.indexOfFirst { it.messageUuid == messageUuid }
            if (idx >= 0) {
                messages[idx] = messages[idx].copy(status = status)
            }
        }

        override suspend fun updateMessageCryptoMetadata(
            messageUuid: String,
            ciphertextPreview: String?,
            ratchetNumber: Int?
        ) = synchronized(messages) {
            val idx = messages.indexOfFirst { it.messageUuid == messageUuid }
            if (idx >= 0) {
                messages[idx] = messages[idx].copy(
                    ciphertextPreview = ciphertextPreview,
                    ratchetNumber = ratchetNumber
                )
            }
        }

        override suspend fun getMessagesForPeer(peerOnionAddress: String): List<MessageEntity> =
            synchronized(messages) {
                messages.filter { it.peerOnionAddress == peerOnionAddress }
                    .sortedWith(compareBy<MessageEntity> { it.timestamp }.thenBy { it.id })
            }

        override suspend fun getCryptoIdentity(): CryptoIdentityEntity? = cryptoIdentity
        override suspend fun saveCryptoIdentity(identity: CryptoIdentityEntity) {
            cryptoIdentity = identity
        }

        override suspend fun getRatchetSession(peerOnionAddress: String): RatchetSessionEntity? =
            sessions[peerOnionAddress]

        override suspend fun getAllRatchetSessions(): List<RatchetSessionEntity> = sessions.values.toList()
        override suspend fun getSkippedKeys(peerOnionAddress: String): List<SkippedKeyEntity> =
            skipped[peerOnionAddress].orEmpty()

        override suspend fun saveRatchetSessionWithSkippedKeys(
            session: RatchetSessionEntity,
            skippedKeys: List<SkippedKeyEntity>
        ) {
            sessions[session.peerOnionAddress] = session
            skipped[session.peerOnionAddress] = skippedKeys.toList()
        }

        override suspend fun deleteRatchetSession(peerOnionAddress: String) {
            sessions.remove(peerOnionAddress)
            skipped.remove(peerOnionAddress)
        }

        override suspend fun insertPendingItem(item: PendingQueueEntity) {
            pending[item.messageUuid] = item
        }

        override suspend fun getPendingItemByUuid(messageUuid: String): PendingQueueEntity? = pending[messageUuid]

        override suspend fun getDuePendingItems(now: Long): List<PendingQueueEntity> =
            pending.values
                .filter { it.nextRetryAt <= now }
                .sortedWith(compareBy<PendingQueueEntity> { it.createdAt }.thenBy { it.messageLocalId })

        override suspend fun getAllPendingItems(): List<PendingQueueEntity> =
            pending.values
                .sortedWith(compareBy<PendingQueueEntity> { it.createdAt }.thenBy { it.messageLocalId })

        override suspend fun getPendingCount(): Int = pending.size

        override suspend fun getNextPendingRetryTime(): Long? = pending.values.minOfOrNull { it.nextRetryAt }

        override suspend fun updatePendingRetry(
            messageUuid: String,
            retryCount: Int,
            nextRetryAt: Long,
            lastError: String?
        ) {
            pending.computeIfPresent(messageUuid) { _, existing ->
                existing.copy(retryCount = retryCount, nextRetryAt = nextRetryAt, lastError = lastError)
            }
        }

        override suspend fun updatePendingEncryptedEnvelope(
            messageUuid: String,
            encryptedEnvelopeBase64: String
        ) {
            pending.computeIfPresent(messageUuid) { _, existing ->
                existing.copy(encryptedEnvelopeBase64 = encryptedEnvelopeBase64)
            }
        }

        override suspend fun deletePendingItem(messageUuid: String) {
            pending.remove(messageUuid)
        }
    }
}
