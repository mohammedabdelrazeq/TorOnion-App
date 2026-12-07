package com.sakarya.toronion.tor

import android.util.Log
import com.sakarya.toronion.crypto.CryptoPrimitives
import com.sakarya.toronion.crypto.E2EESessionManager
import com.sakarya.toronion.crypto.RatchetEnvelope
import com.sakarya.toronion.data.local.MessageStatus
import com.sakarya.toronion.data.local.VaultStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.BufferedWriter
import java.io.IOException
import java.io.OutputStreamWriter
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/**
 * Pluggable outbound P2P socket connector.
 *
 * Production uses [TorSocks5Connector] (backed by [TorSocks5Client] with `ATYP=0x03` and
 * RFC 1929 `IsolateSOCKSAuth`) to guarantee zero DNS leaks and clean Tor v3 ExtendedErrors;
 * pure-JVM integration tests can inject a direct loopback connector.
 */
fun interface P2PSocketConnector {
    fun connect(targetOnion: String, targetPort: Int, socksPort: Int): Socket

    fun connectIsolated(
        targetOnion: String,
        targetPort: Int,
        socksPort: Int,
        attemptTag: String?
    ): Socket = connect(targetOnion, targetPort, socksPort)
}

/**
 * Default zero-DNS-leak SOCKS5 connector routing strictly through Tor's local `127.0.0.1:<socksPort>`
 * using our custom pure-Kotlin [TorSocks5Client].
 */
class TorSocks5Connector(
    private val localConnectTimeoutMs: Int = TorSocks5Client.DEFAULT_LOCAL_CONNECT_TIMEOUT_MS,
    private val handshakeTimeoutMs: Int = TorP2PTransport.SOCKS_CONNECT_TIMEOUT_MS,
    private val ioTimeoutMs: Int = TorP2PTransport.SOCKET_IO_TIMEOUT_MS
) : P2PSocketConnector {
    override fun connect(targetOnion: String, targetPort: Int, socksPort: Int): Socket {
        return connectIsolated(targetOnion, targetPort, socksPort, attemptTag = null)
    }

    override fun connectIsolated(
        targetOnion: String,
        targetPort: Int,
        socksPort: Int,
        attemptTag: String?
    ): Socket {
        return TorSocks5Client.connect(
            targetOnion = targetOnion,
            targetPort = targetPort,
            socksPort = socksPort,
            attemptTag = attemptTag,
            localConnectTimeoutMs = localConnectTimeoutMs,
            handshakeTimeoutMs = handshakeTimeoutMs,
            ioTimeoutMs = ioTimeoutMs
        )
    }
}

/**
 * Month 2 + Month 3 P2P-over-Tor Transport.
 *
 * - Hosts a loopback-only [ServerSocket] (`127.0.0.1:0`) mapped by Tor's `ADD_ONION` virtual port 80.
 * - Handles `TOV1|` E2EE wire frames:
 *   - Single-socket 3-message `Noise_XX` handshake (`HS1 -> HS2 -> HS3 -> HS_OK`)
 *   - Framed Double Ratchet encrypted messages (`MSG -> ACK`) with UUID-based idempotency
 * - Preserves full Month 2 backward compatibility for non-`TOV1|` plain UTF-8 Self-Ping messages.
 */
class TorP2PTransport(
    private val vaultStore: VaultStore,
    private val torStateHolder: TorStateHolder,
    private val e2eeSessionManager: E2EESessionManager? = null,
    private val socketConnector: P2PSocketConnector = TorSocks5Connector()
) {
    val incomingMessages: SharedFlow<IncomingP2PMessage> = torStateHolder.incomingMessages

    @Volatile
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null

    private val perPeerLocks = ConcurrentHashMap<String, Mutex>()

    val localPort: Int?
        get() = serverSocket?.takeIf { !it.isClosed }?.localPort

    /**
     * Binds an ephemeral loopback [ServerSocket] (`127.0.0.1:0`) and begins accepting
     * incoming P2P connections on [scope].
     */
    fun startServer(scope: CoroutineScope): Int {
        stopServer()

        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val socket = ServerSocket(0, SERVER_BACKLOG, loopback)
        serverSocket = socket
        val boundPort = socket.localPort
        torStateHolder.updateLocalP2PPort(boundPort)
        torStateHolder.appendLog("P2P ServerSocket listening on 127.0.0.1:$boundPort")

        acceptJob = scope.launch(Dispatchers.IO) {
            while (isActive && !socket.isClosed) {
                try {
                    val client = socket.accept()
                    launch(Dispatchers.IO) {
                        handleIncomingClient(client)
                    }
                } catch (e: IOException) {
                    if (!socket.isClosed) {
                        safeLogW("ServerSocket accept error: ${e.message}")
                        torStateHolder.appendLog("P2P accept error: ${e.message}")
                    }
                }
            }
        }

        return boundPort
    }

    /** Stops the local [ServerSocket] and cancels the accept loop. */
    fun stopServer() {
        acceptJob?.cancel()
        acceptJob = null
        val socket = serverSocket
        serverSocket = null
        if (socket != null) {
            runCatching { socket.close() }
        }
        torStateHolder.updateLocalP2PPort(null)
    }

    // -------------------------------------------------------------------------
    // Month 3 (Task 5.1 / 6.1): Single-socket Noise_XX handshake & Framed E2EE MSG
    // -------------------------------------------------------------------------

    /**
     * Runs a complete 3-message `Noise_XX` handshake with [peerOnion] over ONE socket
     * (`HS1 -> HS2 -> HS3 -> HS_OK`), commits the initiator [com.sakarya.toronion.crypto.DoubleRatchetSession]
     * into SQLCipher, and returns the peer's verified safety number.
     */
    suspend fun performNoiseHandshake(
        peerOnion: String,
        socksPort: Int? = torStateHolder.socksPort.value,
        targetPort: Int = TorControlClient.DEFAULT_ONION_VIRTUAL_PORT,
        localOnionAddress: String? = torStateHolder.onionAddress.value,
        attemptTag: String? = null
    ): Result<String> = withContext(Dispatchers.IO) {
        val manager = e2eeSessionManager
            ?: return@withContext Result.failure(IllegalStateException("E2EESessionManager is not configured."))
        if (!vaultStore.isUnlocked.value) {
            return@withContext Result.failure(IllegalStateException("Vault is locked."))
        }

        val normalizedTarget = normalizeOnionAddress(peerOnion)
            ?: return@withContext Result.failure(IllegalArgumentException("Invalid peer .onion address."))
        val resolvedSocksPort = socksPort
            ?: return@withContext Result.failure(IllegalStateException("Tor SOCKS5 proxy is not ready."))
        val senderOnion = (localOnionAddress ?: vaultStore.getOnionIdentity()?.onionAddress)
            ?.let(::normalizeOnionAddress)
            ?: return@withContext Result.failure(IllegalStateException("Local Tor v3 .onion identity is not ready."))

        var initiatorCommitted = false
        try {
            val msg1Bytes = manager.initiateHandshake(normalizedTarget)
            val hs1Frame = WireFrame.Hs1(
                senderOnion = senderOnion,
                msg1Base64 = CryptoPrimitives.toBase64(msg1Bytes)
            )

            torStateHolder.appendLog("Starting Noise_XX handshake with $normalizedTarget...")
            socketConnector.connectIsolated(normalizedTarget, targetPort, resolvedSocksPort, attemptTag).use { socket ->
                socket.soTimeout = SOCKET_IO_TIMEOUT_MS
                val input = socket.getInputStream()
                val writer = BufferedWriter(OutputStreamWriter(socket.getOutputStream(), Charsets.UTF_8))

                // 1. Send HS1
                writer.write(P2PWireProtocol.encodeLine(hs1Frame))
                writer.flush()

                // 2. Read HS2
                val hs2Line = P2PWireProtocol.readBoundedLine(input)
                    ?: throw IOException("Peer closed connection before sending HS2.")
                val hs2Frame = P2PWireProtocol.decode(hs2Line)
                    ?: throw WireProtocolException("Expected TOV1|HS2 frame from peer.")
                if (hs2Frame is WireFrame.Err) {
                    throw IOException("Peer rejected handshake (HS1): ${hs2Frame.errorCode}")
                }
                if (hs2Frame !is WireFrame.Hs2) {
                    throw WireProtocolException("Unexpected frame waiting for HS2: $hs2Frame")
                }

                // 3. Process HS2 & compute HS3 + commit initiator session
                val (msg3Bytes, safetyNumber) = manager.completeInitiatorHandshake(
                    peerOnionAddress = normalizedTarget,
                    message2 = CryptoPrimitives.fromBase64(hs2Frame.msg2Base64)
                )
                initiatorCommitted = true

                // 4. Send HS3
                val hs3Frame = WireFrame.Hs3(CryptoPrimitives.toBase64(msg3Bytes))
                writer.write(P2PWireProtocol.encodeLine(hs3Frame))
                writer.flush()

                // 5. Read HS_OK
                val okLine = P2PWireProtocol.readBoundedLine(input)
                    ?: throw IOException("Peer closed connection before sending HS_OK.")
                val okFrame = P2PWireProtocol.decode(okLine)
                    ?: throw WireProtocolException("Expected TOV1|HS_OK frame from peer.")
                if (okFrame is WireFrame.Err) {
                    throw IOException("Peer rejected handshake (HS3): ${okFrame.errorCode}")
                }
                if (okFrame !is WireFrame.HsOk) {
                    throw WireProtocolException("Unexpected frame waiting for HS_OK: $okFrame")
                }
                if (okFrame.safetyNumber != safetyNumber) {
                    throw IOException("Handshake safety number mismatch between peers.")
                }

                torStateHolder.appendLog("Noise_XX handshake complete with $normalizedTarget (Safety: ${safetyNumber.take(11)}...)")
                Result.success(safetyNumber)
            }
        } catch (t: Throwable) {
            if (initiatorCommitted) {
                // Roll back uncommitted initiator session if HS3/HS_OK failed in transit.
                runCatching { manager.deleteSession(normalizedTarget) }
            }
            safeLogW("Noise_XX handshake failed with $normalizedTarget: ${t.message}")
            torStateHolder.appendLog("Noise_XX handshake failed ($normalizedTarget): ${t.message}")
            Result.failure(t)
        }
    }

    /**
     * Sends a framed E2EE `TOV1|MSG|...` packet to [peerOnion] and waits for a matching
     * `TOV1|ACK|<messageUuid>` confirmation on the same socket.
     */
    suspend fun sendEncryptedMessageFrame(
        peerOnion: String,
        frame: WireFrame.Msg,
        socksPort: Int? = torStateHolder.socksPort.value,
        targetPort: Int = TorControlClient.DEFAULT_ONION_VIRTUAL_PORT,
        attemptTag: String? = null
    ): Result<Unit> = withContext(Dispatchers.IO) {
        val normalizedTarget = normalizeOnionAddress(peerOnion)
            ?: return@withContext Result.failure(IllegalArgumentException("Invalid peer .onion address."))
        val resolvedSocksPort = socksPort
            ?: return@withContext Result.failure(IllegalStateException("Tor SOCKS5 proxy is not ready."))

        try {
            val encodedLine = P2PWireProtocol.encodeLine(frame)
            socketConnector.connectIsolated(normalizedTarget, targetPort, resolvedSocksPort, attemptTag).use { socket ->
                socket.soTimeout = SOCKET_IO_TIMEOUT_MS
                val input = socket.getInputStream()
                val writer = BufferedWriter(OutputStreamWriter(socket.getOutputStream(), Charsets.UTF_8))

                writer.write(encodedLine)
                writer.flush()

                val replyLine = P2PWireProtocol.readBoundedLine(input)
                    ?: throw IOException("Peer closed connection before sending ACK.")
                val reply = P2PWireProtocol.decode(replyLine)
                    ?: throw WireProtocolException("Expected TOV1|ACK frame from peer.")

                when (reply) {
                    is WireFrame.Ack -> {
                        if (reply.messageUuid != frame.messageUuid) {
                            throw WireProtocolException(
                                "ACK UUID mismatch: expected ${frame.messageUuid}, got ${reply.messageUuid}"
                            )
                        }
                        torStateHolder.appendLog("E2EE MSG delivered & ACKed (${frame.messageUuid.take(8)}) -> $normalizedTarget")
                        Result.success(Unit)
                    }

                    is WireFrame.Err -> {
                        throw IOException("Peer returned error: ${reply.errorCode}")
                    }

                    else -> {
                        throw WireProtocolException("Unexpected reply to MSG: $reply")
                    }
                }
            }
        } catch (t: Throwable) {
            safeLogW("E2EE MSG send failed ($normalizedTarget): ${t.message}")
            torStateHolder.appendLog("E2EE MSG delivery failed ($normalizedTarget): ${t.message}")
            Result.failure(t)
        }
    }

    // -------------------------------------------------------------------------
    // Month 2 Legacy Plain UTF-8 Test Transport (preserved for backward compatibility)
    // -------------------------------------------------------------------------

    /**
     * Sends a legacy Month 2 plain UTF-8 newline-delimited test message directly to
     * [targetOnion]:[targetPort] strictly through Tor's local SOCKS5 proxy using
     * [InetSocketAddress.createUnresolved] to guarantee zero DNS leaks.
     */
    suspend fun sendTestMessage(
        targetOnion: String,
        text: String,
        socksPort: Int? = torStateHolder.socksPort.value,
        targetPort: Int = TorControlClient.DEFAULT_ONION_VIRTUAL_PORT,
        attemptTag: String? = null
    ): Result<Unit> = withContext(Dispatchers.IO) {
        val normalizedTarget = normalizeOnionAddress(targetOnion)
            ?: return@withContext Result.failure(
                IllegalArgumentException("Target address must be a valid .onion address.")
            )

        val resolvedSocksPort = socksPort
            ?: return@withContext Result.failure(
                IllegalStateException("Tor SOCKS5 proxy is not ready yet.")
            )

        val sanitizedPayload = text.replace("\r", " ").replace("\n", " ").trim()
        if (sanitizedPayload.isEmpty()) {
            return@withContext Result.failure(
                IllegalArgumentException("Message text cannot be empty.")
            )
        }

        try {
            torStateHolder.appendLog("Dialing $normalizedTarget:$targetPort via SOCKS5 127.0.0.1:$resolvedSocksPort...")
            val tag = attemptTag ?: "ping-${System.nanoTime()}"
            socketConnector.connectIsolated(normalizedTarget, targetPort, resolvedSocksPort, tag).use { socket ->
                socket.soTimeout = SOCKET_IO_TIMEOUT_MS
                BufferedWriter(OutputStreamWriter(socket.getOutputStream(), Charsets.UTF_8)).use { writer ->
                    writer.write(sanitizedPayload)
                    writer.write("\n")
                    writer.flush()
                }
            }

            if (vaultStore.isUnlocked.value) {
                runCatching {
                    vaultStore.insertMessage(
                        peerOnionAddress = normalizedTarget,
                        content = sanitizedPayload,
                        isOutgoing = true,
                        status = MessageStatus.SENT
                    )
                }
            }

            torStateHolder.appendLog("P2P test message delivered to $normalizedTarget")
            Result.success(Unit)
        } catch (t: Throwable) {
            safeLogW("Failed to send P2P test message to $normalizedTarget: ${t.message}")
            torStateHolder.appendLog("P2P send failed ($normalizedTarget): ${t.message}")
            Result.failure(t)
        }
    }

    // -------------------------------------------------------------------------
    // Incoming Socket Handler (TOV1| E2EE + Month 2 Plain UTF-8 Fallback)
    // -------------------------------------------------------------------------

    private suspend fun handleIncomingClient(client: Socket) {
        client.use { socket ->
            try {
                socket.soTimeout = SOCKET_IO_TIMEOUT_MS
                val input = socket.getInputStream()
                val writer = BufferedWriter(OutputStreamWriter(socket.getOutputStream(), Charsets.UTF_8))

                val firstLine = P2PWireProtocol.readBoundedLine(input) ?: return
                val decoded = try {
                    P2PWireProtocol.decode(firstLine)
                } catch (e: WireProtocolException) {
                    safeLogW("Rejected malformed TOV1 frame: ${e.message}")
                    writeFrameQuietly(writer, WireFrame.Err("MALFORMED_FRAME"))
                    return
                }

                when (decoded) {
                    is WireFrame.Hs1 -> handleIncomingHandshake(decoded, input, writer)
                    is WireFrame.Msg -> handleIncomingEncryptedMessage(decoded, writer)
                    null -> handleLegacyPlainLines(firstLine, input)
                    else -> writeFrameQuietly(writer, WireFrame.Err("UNEXPECTED_FRAME"))
                }
            } catch (e: WireProtocolException) {
                safeLogW("Rejected oversized/malformed incoming line: ${e.message}")
            } catch (e: IOException) {
                safeLogD("Incoming P2P client connection closed: ${e.message}")
            }
        }
    }

    private suspend fun handleIncomingHandshake(
        hs1: WireFrame.Hs1,
        input: java.io.InputStream,
        writer: BufferedWriter
    ) {
        val manager = e2eeSessionManager
        if (manager == null || !vaultStore.isUnlocked.value) {
            writeFrameQuietly(writer, WireFrame.Err("VAULT_LOCKED"))
            return
        }

        val peerLock = perPeerLocks.computeIfAbsent(hs1.senderOnion) { Mutex() }
        peerLock.withLock {
            try {
                val msg1Bytes = CryptoPrimitives.fromBase64(hs1.msg1Base64)
                val msg2Bytes = manager.respondToHandshakeMessage1(hs1.senderOnion, msg1Bytes)
                writer.write(P2PWireProtocol.encodeLine(WireFrame.Hs2(CryptoPrimitives.toBase64(msg2Bytes))))
                writer.flush()

                val hs3Line = P2PWireProtocol.readBoundedLine(input)
                    ?: throw IOException("Initiator closed connection before HS3.")
                val hs3Frame = P2PWireProtocol.decode(hs3Line)
                    ?: throw WireProtocolException("Expected TOV1|HS3 frame.")
                if (hs3Frame !is WireFrame.Hs3) {
                    throw WireProtocolException("Unexpected frame instead of HS3.")
                }

                val safetyNumber = manager.completeResponderHandshake(
                    peerOnionAddress = hs1.senderOnion,
                    message3 = CryptoPrimitives.fromBase64(hs3Frame.msg3Base64)
                )

                ensureContactExists(hs1.senderOnion)
                writer.write(P2PWireProtocol.encodeLine(WireFrame.HsOk(safetyNumber)))
                writer.flush()
                torStateHolder.appendLog(
                    "Noise_XX responder handshake complete for ${hs1.senderOnion} (Safety: ${safetyNumber.take(11)}...)"
                )
            } catch (t: Throwable) {
                safeLogW("Responder Noise_XX handshake failed (${hs1.senderOnion}): ${t.message}")
                writeFrameQuietly(writer, WireFrame.Err("HANDSHAKE_FAILED"))
            }
        }
    }

    private suspend fun handleIncomingEncryptedMessage(
        msgFrame: WireFrame.Msg,
        writer: BufferedWriter
    ) {
        val manager = e2eeSessionManager
        if (manager == null || !vaultStore.isUnlocked.value) {
            writeFrameQuietly(writer, WireFrame.Err("VAULT_LOCKED"))
            return
        }

        val peerLock = perPeerLocks.computeIfAbsent(msgFrame.senderOnion) { Mutex() }
        peerLock.withLock {
            try {
                // Idempotency check: if already decrypted & stored (previous ACK lost on Tor),
                // reply ACK immediately without touching Double Ratchet state.
                val existing = vaultStore.findMessageByUuid(msgFrame.messageUuid)
                if (existing != null) {
                    writer.write(P2PWireProtocol.encodeLine(WireFrame.Ack(msgFrame.messageUuid)))
                    writer.flush()
                    torStateHolder.appendLog(
                        "Duplicate E2EE MSG (${msgFrame.messageUuid.take(8)}) from ${msgFrame.senderOnion} -> re-ACKed idempotently."
                    )
                    return
                }

                val envelopeBytes = CryptoPrimitives.fromBase64(msgFrame.envelopeBase64)
                val envelope = RatchetEnvelope.fromBytes(envelopeBytes)
                val plaintextBytes = manager.decryptMessage(msgFrame.senderOnion, envelope)
                val plaintext = String(plaintextBytes, Charsets.UTF_8)
                CryptoPrimitives.wipe(plaintextBytes)

                ensureContactExists(msgFrame.senderOnion)
                val preview = buildCiphertextPreview(msgFrame.envelopeBase64)
                vaultStore.insertMessage(
                    peerOnionAddress = msgFrame.senderOnion,
                    content = plaintext,
                    isOutgoing = false,
                    status = MessageStatus.RECEIVED,
                    timestamp = msgFrame.timestampMs,
                    messageUuid = msgFrame.messageUuid,
                    ciphertextPreview = preview,
                    ratchetNumber = envelope.messageNumber
                )

                writer.write(P2PWireProtocol.encodeLine(WireFrame.Ack(msgFrame.messageUuid)))
                writer.flush()

                torStateHolder.emitIncomingMessage(
                    IncomingP2PMessage(
                        content = plaintext,
                        receivedAt = msgFrame.timestampMs,
                        peerHint = msgFrame.senderOnion
                    )
                )
                torStateHolder.appendLog(
                    "E2EE MSG decrypted (N=${envelope.messageNumber}, uuid=${msgFrame.messageUuid.take(8)}) from ${msgFrame.senderOnion}"
                )
            } catch (t: Throwable) {
                safeLogW("Failed to decrypt incoming E2EE MSG from ${msgFrame.senderOnion}: ${t.message}")
                writeFrameQuietly(writer, WireFrame.Err("DECRYPT_FAILED"))
            }
        }
    }

    private suspend fun handleLegacyPlainLines(firstLine: String, input: java.io.InputStream) {
        var currentLine: String? = firstLine
        while (currentLine != null) {
            val trimmed = currentLine.trim().take(MAX_MESSAGE_CHARS)
            if (trimmed.isNotEmpty()) {
                val incoming = IncomingP2PMessage(content = trimmed)
                torStateHolder.emitIncomingMessage(incoming)
                torStateHolder.appendLog("P2P received (${trimmed.length} chars) on local Onion listener.")

                if (vaultStore.isUnlocked.value) {
                    runCatching {
                        vaultStore.insertMessage(
                            peerOnionAddress = incoming.peerHint,
                            content = incoming.content,
                            isOutgoing = false,
                            status = MessageStatus.RECEIVED,
                            timestamp = incoming.receivedAt
                        )
                    }
                }
            }
            currentLine = P2PWireProtocol.readBoundedLine(input)
        }
    }

    private suspend fun ensureContactExists(peerOnion: String) {
        if (vaultStore.getContact(peerOnion) == null) {
            val shortAlias = peerOnion.take(12)
            vaultStore.saveContact(onionAddress = peerOnion, alias = shortAlias)
        }
    }

    private fun writeFrameQuietly(writer: BufferedWriter, frame: WireFrame) {
        runCatching {
            writer.write(P2PWireProtocol.encodeLine(frame))
            writer.flush()
        }
    }

    private fun safeLogW(message: String) {
        runCatching { Log.w(TAG, message) }
    }

    private fun safeLogD(message: String) {
        runCatching { Log.d(TAG, message) }
    }

    companion object {
        private const val TAG = "TorP2PTransport"
        private const val SERVER_BACKLOG = 50
        const val SOCKS_CONNECT_TIMEOUT_MS = TorSocks5Client.DEFAULT_HANDSHAKE_TIMEOUT_MS
        const val SOCKET_IO_TIMEOUT_MS = TorSocks5Client.DEFAULT_IO_TIMEOUT_MS
        private const val MAX_MESSAGE_CHARS = 16_384

        fun buildCiphertextPreview(envelopeBase64: String): String {
            return if (envelopeBase64.length <= 24) {
                envelopeBase64
            } else {
                "${envelopeBase64.take(24)}..."
            }
        }

        /**
         * Normalizes and validates a `.onion` target address, rejecting clearnet hosts
         * so accidental non-onion connections are blocked at the transport layer.
         */
        fun normalizeOnionAddress(raw: String): String? {
            val cleaned = raw.trim()
                .removePrefix("http://")
                .removePrefix("https://")
                .substringBefore("/")
                .substringBefore(":")
                .lowercase()

            if (!cleaned.endsWith(".onion")) return null
            val hostPart = cleaned.removeSuffix(".onion")
            if (hostPart.length < 16 || !hostPart.all { it in 'a'..'z' || it in '2'..'7' }) {
                return null
            }
            return cleaned
        }
    }
}
