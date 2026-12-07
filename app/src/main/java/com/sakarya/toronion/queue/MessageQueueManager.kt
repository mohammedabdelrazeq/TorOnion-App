package com.sakarya.toronion.queue

import com.sakarya.toronion.crypto.CryptoPrimitives
import com.sakarya.toronion.crypto.E2EESessionManager
import com.sakarya.toronion.data.local.MessageStatus
import com.sakarya.toronion.data.local.PendingQueueEntity
import com.sakarya.toronion.data.local.VaultStore
import com.sakarya.toronion.tor.TorCircuitRefresher
import com.sakarya.toronion.tor.TorControlClient
import com.sakarya.toronion.tor.TorP2PTransport
import com.sakarya.toronion.tor.TorSocks5Exception
import com.sakarya.toronion.tor.TorState
import com.sakarya.toronion.tor.TorStateHolder
import com.sakarya.toronion.tor.WireFrame
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.SocketTimeoutException
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/** Observable events emitted by [MessageQueueManager] for live UI status and logs. */
sealed interface QueueEvent {
    data class Enqueued(val messageUuid: String, val peerOnion: String) : QueueEvent
    data class Delivered(val messageUuid: String, val peerOnion: String) : QueueEvent
    data class RetryScheduled(
        val messageUuid: String,
        val peerOnion: String,
        val retryCount: Int,
        val nextRetryAt: Long,
        val reason: String
    ) : QueueEvent
    data class Failed(
        val messageUuid: String,
        val peerOnion: String,
        val reason: String
    ) : QueueEvent
}

/**
 * Month 3 — Tasks 6.1 & 6.2: Asynchronous Store-and-Forward Pending Queue & Exponential Backoff Engine.
 *
 * Design guarantees:
 * - Persists every outgoing message into `messages` (`PENDING`) and `pending_queue` inside SQLCipher.
 * - Pauses automatically when the vault is locked or Tor is not [TorState.Ready]; wakes immediately
 *   when Tor transitions to [TorState.Ready] or when [triggerFlushNow] is called.
 * - Serializes delivery per peer so FIFO message order is preserved.
 * - Caches `encryptedEnvelopeBase64` into SQLCipher BEFORE sending so retries re-transmit the
 *   exact same ciphertext and NEVER advance the Double Ratchet twice for the same message.
 */
class MessageQueueManager(
    private val vaultStore: VaultStore,
    private val torStateHolder: TorStateHolder,
    private val e2eeSessionManager: E2EESessionManager,
    private val torP2PTransport: TorP2PTransport,
    private val torCircuitRefresher: TorCircuitRefresher = TorCircuitRefresher { false },
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val jitterProvider: () -> Long = { BackoffCalculator.defaultJitterMs() }
) {
    private val wakeChannel = Channel<Unit>(Channel.CONFLATED)
    private val peerLocks = ConcurrentHashMap<String, Mutex>()

    private val _pendingCount = MutableStateFlow(0)
    val pendingCount: StateFlow<Int> = _pendingCount.asStateFlow()

    private val _inFlightMessageUuid = MutableStateFlow<String?>(null)
    val inFlightMessageUuid: StateFlow<String?> = _inFlightMessageUuid.asStateFlow()

    private val _queueEvents = MutableSharedFlow<QueueEvent>(
        replay = 0,
        extraBufferCapacity = 32
    )
    val queueEvents: SharedFlow<QueueEvent> = _queueEvents.asSharedFlow()

    private var observerJob: Job? = null
    private var workerJob: Job? = null

    /**
     * Enqueues a new E2EE outgoing message to [peerOnion] in SQLCipher (`PENDING`) and wakes
     * the delivery worker immediately.
     *
     * Returns the generated `messageUuid`.
     */
    suspend fun enqueueMessage(
        peerOnion: String,
        plaintext: String
    ): Result<String> = withContext(Dispatchers.IO) {
        if (!vaultStore.isUnlocked.value) {
            return@withContext Result.failure(IllegalStateException("Vault is locked."))
        }
        val normalizedPeer = TorP2PTransport.normalizeOnionAddress(peerOnion)
            ?: return@withContext Result.failure(IllegalArgumentException("Invalid peer .onion address."))
        val trimmedText = plaintext.trim()
        if (trimmedText.isEmpty()) {
            return@withContext Result.failure(IllegalArgumentException("Message cannot be empty."))
        }

        try {
            if (vaultStore.getContact(normalizedPeer) == null) {
                vaultStore.saveContact(
                    onionAddress = normalizedPeer,
                    alias = normalizedPeer.take(12)
                )
            }

            val now = clock()
            val uuid = UUID.randomUUID().toString()
            val localId = vaultStore.insertMessage(
                peerOnionAddress = normalizedPeer,
                content = trimmedText,
                isOutgoing = true,
                status = MessageStatus.PENDING,
                timestamp = now,
                messageUuid = uuid
            )
            vaultStore.insertPendingItem(
                PendingQueueEntity(
                    messageUuid = uuid,
                    messageLocalId = localId,
                    peerOnionAddress = normalizedPeer,
                    plaintextContent = trimmedText,
                    encryptedEnvelopeBase64 = null,
                    retryCount = 0,
                    nextRetryAt = now,
                    lastError = null,
                    createdAt = now
                )
            )
            refreshPendingCountLocked()
            _queueEvents.tryEmit(QueueEvent.Enqueued(uuid, normalizedPeer))
            wakeChannel.trySend(Unit)
            Result.success(uuid)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    /**
     * Manually retries a `FAILED` or backoff-delayed `PENDING` message immediately.
     */
    suspend fun retryMessage(messageUuid: String): Result<Unit> = withContext(Dispatchers.IO) {
        if (!vaultStore.isUnlocked.value) {
            return@withContext Result.failure(IllegalStateException("Vault is locked."))
        }

        val now = clock()
        val existingPending = vaultStore.getPendingItemByUuid(messageUuid)
        if (existingPending != null) {
            val hadPriorFailure = existingPending.retryCount > 0 || !existingPending.lastError.isNullOrBlank()
            vaultStore.updatePendingRetry(
                messageUuid = messageUuid,
                retryCount = 0,
                nextRetryAt = 0L,
                lastError = null
            )
            vaultStore.markMessageStatusByUuid(messageUuid, MessageStatus.PENDING)
            if (hadPriorFailure) {
                runCatching {
                    torCircuitRefresher.signalNewNymIfAllowed(TorControlClient.DEFAULT_NEWNYM_MIN_INTERVAL_MS)
                }
            }
            refreshPendingCountLocked()
            wakeChannel.trySend(Unit)
            return@withContext Result.success(Unit)
        }

        val message = vaultStore.findMessageByUuid(messageUuid)
            ?: return@withContext Result.failure(IllegalArgumentException("Message not found: $messageUuid"))

        vaultStore.markMessageStatusByUuid(messageUuid, MessageStatus.PENDING)
        vaultStore.insertPendingItem(
            PendingQueueEntity(
                messageUuid = messageUuid,
                messageLocalId = message.id,
                peerOnionAddress = message.peerOnionAddress,
                plaintextContent = message.content,
                encryptedEnvelopeBase64 = null,
                retryCount = 0,
                nextRetryAt = 0L,
                lastError = null,
                createdAt = message.timestamp
            )
        )
        runCatching {
            torCircuitRefresher.signalNewNymIfAllowed(TorControlClient.DEFAULT_NEWNYM_MIN_INTERVAL_MS)
        }
        refreshPendingCountLocked()
        wakeChannel.trySend(Unit)
        Result.success(Unit)
    }

    /**
     * Resets `nextRetryAt = 0L` for every queued item in SQLCipher, triggers a rate-limited
     * `SIGNAL NEWNYM` if any item previously failed, and wakes the delivery worker immediately.
     */
    suspend fun flushAllPendingNow() = withContext(Dispatchers.IO) {
        if (!vaultStore.isUnlocked.value) return@withContext
        val allPending = runCatching { vaultStore.getAllPendingItems() }.getOrDefault(emptyList())
        if (allPending.isEmpty()) {
            wakeChannel.trySend(Unit)
            return@withContext
        }

        val hadPriorFailure = allPending.any { it.retryCount > 0 || !it.lastError.isNullOrBlank() }
        for (item in allPending) {
            runCatching {
                vaultStore.updatePendingRetry(
                    messageUuid = item.messageUuid,
                    retryCount = item.retryCount,
                    nextRetryAt = 0L,
                    lastError = item.lastError
                )
            }
        }
        if (hadPriorFailure) {
            runCatching {
                torCircuitRefresher.signalNewNymIfAllowed(TorControlClient.DEFAULT_NEWNYM_MIN_INTERVAL_MS)
            }
        }
        wakeChannel.trySend(Unit)
    }

    /** Forces the background worker to wake up and check due items immediately. */
    fun triggerFlushNow() {
        wakeChannel.trySend(Unit)
    }

    /**
     * Starts observing vault unlock & Tor readiness and runs the background delivery loop on [scope].
     */
    fun start(scope: CoroutineScope) {
        if (workerJob?.isActive == true) return

        observerJob?.cancel()
        observerJob = scope.launch(Dispatchers.IO) {
            combine(vaultStore.isUnlocked, torStateHolder.torState) { unlocked, torState ->
                unlocked to torState
            }.collect { (unlocked, torState) ->
                if (!unlocked) {
                    _pendingCount.value = 0
                    _inFlightMessageUuid.value = null
                } else {
                    runCatching { refreshPendingCountLocked() }
                    if (torState is TorState.Ready) {
                        // Tor just became Ready -> wake worker immediately to flush offline queue.
                        wakeChannel.trySend(Unit)
                    }
                }
            }
        }

        workerJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                // Pause automatically whenever vault is locked or Tor is not Ready.
                if (!isReadyToDeliver()) {
                    combine(vaultStore.isUnlocked, torStateHolder.torState) { unlocked, torState ->
                        unlocked && torState is TorState.Ready
                    }.first { it }
                }

                runCatching { processDueItemsOnce() }

                if (!isReadyToDeliver()) continue

                val nextScheduled = runCatching { vaultStore.getNextPendingRetryTime() }.getOrNull()
                if (nextScheduled == null) {
                    wakeChannel.receive()
                } else {
                    val waitMs = nextScheduled - clock()
                    if (waitMs > 0L) {
                        withTimeoutOrNull(waitMs) {
                            wakeChannel.receive()
                        }
                    }
                }
            }
        }
    }

    /** Stops the background delivery loop cleanly. */
    fun stop() {
        observerJob?.cancel()
        observerJob = null
        workerJob?.cancel()
        workerJob = null
        _inFlightMessageUuid.value = null
    }

    /**
     * Processes all currently due items in `pending_queue` once (serialized per peer).
     *
     * Returns the number of items attempted in this pass.
     */
    suspend fun processDueItemsOnce(): Int = withContext(Dispatchers.IO) {
        if (!isReadyToDeliver()) return@withContext 0

        val now = clock()
        val dueItems = vaultStore.getDuePendingItems(now)
        if (dueItems.isEmpty()) {
            refreshPendingCountLocked()
            return@withContext 0
        }

        val itemsByPeer = dueItems.groupBy { it.peerOnionAddress }
        var attempted = 0

        for ((peerOnion, peerItems) in itemsByPeer) {
            val peerLock = peerLocks.computeIfAbsent(peerOnion) { Mutex() }
            peerLock.withLock {
                for (item in peerItems) {
                    if (!isReadyToDeliver()) break
                    attempted += 1
                    val delivered = attemptDeliverSingleItem(item)
                    if (!delivered) {
                        // Preserve per-peer FIFO order: stop delivering newer messages to this peer
                        // until this earlier message succeeds or fails permanently.
                        break
                    }
                }
            }
        }

        refreshPendingCountLocked()
        attempted
    }

    private suspend fun attemptDeliverSingleItem(item: PendingQueueEntity): Boolean {
        _inFlightMessageUuid.value = item.messageUuid
        try {
            val socksPort = torStateHolder.socksPort.value
            val localOnion = torStateHolder.onionAddress.value
                ?: vaultStore.getOnionIdentity()?.onionAddress
            if (socksPort == null || localOnion == null) {
                scheduleRetryOrFail(item, "Tor SOCKS5 port or local .onion identity unavailable.")
                return false
            }

            val attemptTag = "${item.peerOnionAddress.take(8)}-r${item.retryCount}-${clock()}"

            // Step 1: Ensure an E2EE Double Ratchet session exists (perform Noise_XX if needed).
            if (!e2eeSessionManager.hasSession(item.peerOnionAddress)) {
                val handshakeResult = torP2PTransport.performNoiseHandshake(
                    peerOnion = item.peerOnionAddress,
                    socksPort = socksPort,
                    localOnionAddress = localOnion,
                    attemptTag = "$attemptTag-hs"
                )
                if (handshakeResult.isFailure) {
                    val error = handshakeResult.exceptionOrNull()
                    maybeRefreshTorDescriptorCache(error)
                    val reason = error?.message ?: "Noise_XX handshake failed."
                    scheduleRetryOrFail(item, reason)
                    return false
                }
            }

            // Step 2: Encrypt ONCE and cache `encryptedEnvelopeBase64` BEFORE sending over Tor
            // so retries re-transmit identical ciphertext without advancing Double Ratchet twice.
            val cachedEnvelopeBase64 = item.encryptedEnvelopeBase64 ?: run {
                try {
                    val plaintextBytes = item.plaintextContent.toByteArray(Charsets.UTF_8)
                    val envelope = try {
                        e2eeSessionManager.encryptMessage(
                            peerOnionAddress = item.peerOnionAddress,
                            plaintext = plaintextBytes
                        )
                    } finally {
                        CryptoPrimitives.wipe(plaintextBytes)
                    }
                    val encoded = CryptoPrimitives.toBase64(envelope.toBytes())
                    vaultStore.updatePendingEncryptedEnvelope(item.messageUuid, encoded)
                    vaultStore.updateMessageCryptoMetadata(
                        messageUuid = item.messageUuid,
                        ciphertextPreview = TorP2PTransport.buildCiphertextPreview(encoded),
                        ratchetNumber = envelope.messageNumber
                    )
                    encoded
                } catch (t: Throwable) {
                    scheduleRetryOrFail(item, "Encryption failed: ${t.message}")
                    return false
                }
            }

            // Step 3: Transmit framed MSG over Tor SOCKS5 and await matching ACK.
            val msgFrame = WireFrame.Msg(
                messageUuid = item.messageUuid,
                senderOnion = localOnion,
                timestampMs = item.createdAt,
                envelopeBase64 = cachedEnvelopeBase64
            )
            val sendResult = torP2PTransport.sendEncryptedMessageFrame(
                peerOnion = item.peerOnionAddress,
                frame = msgFrame,
                socksPort = socksPort,
                attemptTag = "$attemptTag-msg"
            )

            return if (sendResult.isSuccess) {
                vaultStore.deletePendingItem(item.messageUuid)
                vaultStore.markMessageStatusByUuid(item.messageUuid, MessageStatus.DELIVERED)
                _queueEvents.tryEmit(QueueEvent.Delivered(item.messageUuid, item.peerOnionAddress))
                true
            } else {
                val error = sendResult.exceptionOrNull()
                maybeRefreshTorDescriptorCache(error)
                val reason = error?.message ?: "Delivery failed."
                scheduleRetryOrFail(item, reason)
                false
            }
        } finally {
            if (_inFlightMessageUuid.value == item.messageUuid) {
                _inFlightMessageUuid.value = null
            }
        }
    }

    private suspend fun maybeRefreshTorDescriptorCache(error: Throwable?) {
        if (shouldRefreshTorCircuits(error)) {
            runCatching {
                torCircuitRefresher.signalNewNymIfAllowed(TorControlClient.DEFAULT_NEWNYM_MIN_INTERVAL_MS)
            }
        }
    }

    private fun shouldRefreshTorCircuits(error: Throwable?): Boolean {
        var current: Throwable? = error
        while (current != null) {
            if (current is TorSocks5Exception && current.isStaleDescriptorLikely) return true
            if (current is SocketTimeoutException) return true
            current = current.cause
        }
        return false
    }

    private suspend fun scheduleRetryOrFail(item: PendingQueueEntity, reason: String) {
        val nextRetryCount = item.retryCount + 1
        if (BackoffCalculator.isExhausted(nextRetryCount)) {
            vaultStore.deletePendingItem(item.messageUuid)
            vaultStore.markMessageStatusByUuid(item.messageUuid, MessageStatus.FAILED)
            _queueEvents.tryEmit(QueueEvent.Failed(item.messageUuid, item.peerOnionAddress, reason))
        } else {
            val delayMs = BackoffCalculator.computeDelayMs(nextRetryCount, jitterProvider())
            val nextRetryAt = clock() + delayMs
            vaultStore.updatePendingRetry(
                messageUuid = item.messageUuid,
                retryCount = nextRetryCount,
                nextRetryAt = nextRetryAt,
                lastError = reason
            )
            _queueEvents.tryEmit(
                QueueEvent.RetryScheduled(
                    messageUuid = item.messageUuid,
                    peerOnion = item.peerOnionAddress,
                    retryCount = nextRetryCount,
                    nextRetryAt = nextRetryAt,
                    reason = reason
                )
            )
        }
    }

    private fun isReadyToDeliver(): Boolean {
        return vaultStore.isUnlocked.value && torStateHolder.torState.value is TorState.Ready
    }

    private suspend fun refreshPendingCountLocked() {
        _pendingCount.value = if (vaultStore.isUnlocked.value) {
            vaultStore.getPendingCount()
        } else {
            0
        }
    }
}
