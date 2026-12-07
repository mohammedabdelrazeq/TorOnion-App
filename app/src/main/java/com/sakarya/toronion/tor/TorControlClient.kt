package com.sakarya.toronion.tor

import android.util.Log
import com.sakarya.toronion.data.local.VaultRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.freehaven.tor.control.RawEventListener
import net.freehaven.tor.control.TorControlCommands
import net.freehaven.tor.control.TorControlConnection
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Thrown when a Tor Control Port response contains unexpected or mismatched reply lines
 * (e.g., a stale `GETINFO` reply leaking into an `ADD_ONION` read), signaling that the
 * control socket must be reconnected cleanly before retrying.
 */
class ControlProtocolDesyncException(message: String) : IOException(message)

/**
 * Lightweight callback used by [com.sakarya.toronion.queue.MessageQueueManager] to request a
 * rate-limited `SIGNAL NEWNYM` over Tor's Control Port so stale v3 HS descriptors are purged
 * automatically without requiring the user to toggle Tor offline/online.
 */
fun interface TorCircuitRefresher {
    suspend fun signalNewNymIfAllowed(minIntervalMs: Long): Boolean
}

/**
 * Task 3.1: Tor Control Port Client & Dynamic v3 `ADD_ONION` Manager.
 *
 * Connects to the embedded Tor daemon's Control Port over `127.0.0.1`, authenticates using
 * `CookieAuthentication`, executes initial synchronous setup commands (`GETINFO`, `ADD_ONION`)
 * over a strictly single-threaded raw Control Port reader/writer (preventing duplicate jtorctl
 * reader threads or reply-queue desyncs), and then hands the exact same authenticated stream to
 * [TorControlConnection] for live `STATUS_CLIENT` bootstrap event streaming.
 */
class TorControlClient(
    private val onBootstrapProgress: (progress: Int, summary: String) -> Unit,
    private val onLog: (String) -> Unit
) {
    private var controlSocket: Socket? = null
    private var controlReader: BufferedReader? = null
    private var controlWriter: BufferedWriter? = null
    private var connection: TorControlConnection? = null

    private var lastControlPort: Int? = null
    private var lastCookieFile: File? = null

    private val signalMutex = Mutex()
    @Volatile
    private var lastNewNymAtMs: Long = 0L

    private data class RawReplyLine(
        val status: String,
        val msg: String,
        val data: String? = null
    )

    /**
     * Connects to `127.0.0.1:<controlPort>` and authenticates synchronously with Tor's cookie file.
     *
     * Important: Initial setup commands (`GETINFO net/listeners/socks`, `ADD_ONION`, and the
     * initial `GETINFO status/bootstrap-phase` check) execute synchronously on [controlReader] /
     * [controlWriter] BEFORE [TorControlConnection] is created in [subscribeToEvents]. This
     * eliminates any race between background reader threads and guarantees that `TAKEOWNERSHIP`
     * is only claimed once setup succeeds, allowing clean socket reconnection on any transient
     * protocol error.
     */
    suspend fun connectAndAuthenticate(
        controlPort: Int,
        cookieFile: File
    ) = withContext(Dispatchers.IO) {
        require(cookieFile.exists() && cookieFile.length() > 0L) {
            "Tor control auth cookie file does not exist or is empty: ${cookieFile.absolutePath}"
        }

        lastControlPort = controlPort
        lastCookieFile = cookieFile

        closeQuietly()

        val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(loopback, controlPort), CONNECT_TIMEOUT_MS)
            socket.soTimeout = CONTROL_READ_TIMEOUT_MS

            val reader = BufferedReader(InputStreamReader(socket.getInputStream(), Charsets.ISO_8859_1))
            val writer = BufferedWriter(OutputStreamWriter(socket.getOutputStream(), Charsets.ISO_8859_1))

            val cookieBytes = cookieFile.readBytes()
            val cookieHex = try {
                bytesToHex(cookieBytes)
            } finally {
                cookieBytes.fill(0)
            }

            sendRawCommandLocked(reader, writer, "AUTHENTICATE $cookieHex")

            controlSocket = socket
            controlReader = reader
            controlWriter = writer
            connection = null
            onLog("ControlPort authenticated on 127.0.0.1:$controlPort (CookieAuthentication).")
        } catch (t: Throwable) {
            runCatching { socket.close() }
            throw t
        }
    }

    /**
     * Queries the current bootstrap phase synchronously, then hands the authenticated stream to
     * [TorControlConnection] (spawning exactly ONE daemon `ControlParseThread` via jtorctl's
     * internal `checkThread()`), claims daemon ownership (`TAKEOWNERSHIP`), and subscribes to
     * `STATUS_CLIENT` and diagnostic events.
     */
    suspend fun subscribeToEvents() = withContext(Dispatchers.IO) {
        val socket = controlSocket
            ?: throw IllegalStateException("Tor Control Port is not connected.")
        val reader = controlReader
            ?: throw IllegalStateException("Tor Control Port reader is not initialized.")
        val writer = controlWriter
            ?: throw IllegalStateException("Tor Control Port writer is not initialized.")

        // Query current bootstrap phase synchronously before enabling async 650 events.
        runCatching {
            val reply = sendRawCommandLocked(reader, writer, "GETINFO status/bootstrap-phase")
            parseGetInfoSingleValue(reply.map { it.msg }, "status/bootstrap-phase")
        }.getOrNull()
            ?.takeIf { it.isNotBlank() }
            ?.let { phase ->
                parseBootstrapStatus(phase)?.let { (progress, summary) ->
                    onBootstrapProgress(progress, summary)
                }
            }

        // Disable read timeout before jtorctl's event thread blocks indefinitely for 650 events.
        socket.soTimeout = 0

        // TorControlConnection(Reader, Writer) reuses our exact BufferedReader instance.
        // Do NOT call conn.launchThread(true) manually: jtorctl's first sendAndWaitForResponse()
        // calls checkThread() -> launchThread(true) exactly once. Calling launchThread() again
        // would spawn a duplicate ControlParseThread racing on the same BufferedReader.
        val conn = TorControlConnection(reader, writer)
        conn.addRawEventListener(RawEventListener { keyword, data ->
            handleRawEvent(keyword, data)
        })

        // Claim daemon ownership now that initial setup has succeeded and this socket is final.
        runCatching { conn.takeOwnership() }

        conn.setEvents(
            listOf(
                TorControlCommands.EVENT_STATUS_CLIENT,
                TorControlCommands.EVENT_NOTICE_MSG,
                TorControlCommands.EVENT_WARN_MSG,
                TorControlCommands.EVENT_ERR_MSG,
                TorControlCommands.EVENT_HS_DESC
            )
        )
        connection = conn
        onLog("Subscribed to STATUS_CLIENT & Tor diagnostic events.")
    }

    /**
     * Queries Tor's `GETINFO net/listeners/socks` to obtain the dynamically assigned local
     * SOCKS5 port. Strictly matches only `net/listeners/socks=` lines and reconnects cleanly
     * if a protocol desync ever occurs.
     */
    suspend fun querySocksPort(): Int? = withContext(Dispatchers.IO) {
        val reader = controlReader
            ?: throw IllegalStateException("Tor Control Port is not connected.")
        val writer = controlWriter
            ?: throw IllegalStateException("Tor Control Port is not connected.")

        try {
            val reply = sendRawCommandLocked(reader, writer, "GETINFO net/listeners/socks")
            val raw = parseGetInfoSingleValue(reply.map { it.msg }, "net/listeners/socks")
                ?: return@withContext null
            parseSocksListenerPort(raw)
        } catch (desync: ControlProtocolDesyncException) {
            onLog("ControlPort desync during GETINFO socks (${desync.message}); reconnecting cleanly...")
            reconnectAndAuthenticate()
            null
        } catch (t: Throwable) {
            if (isBenignAsyncEventReply(t)) {
                parseBootstrapStatus(t.message.orEmpty())?.let { (progress, summary) ->
                    onBootstrapProgress(progress, summary)
                }
                null
            } else {
                throw t
            }
        }
    }

    /**
     * Restores the saved Tor v3 Ed25519 Onion Service from the unlocked [vaultRepository], or
     * generates a brand-new v3 Onion Service (`ADD_ONION NEW:ED25519-V3`) and persists its key
     * into `onion_vault.db`.
     *
     * Any previously persisted `IdentityEntity` whose `onionAddress` or `onionPrivateKey` fails
     * strict Tor v3 validation is ignored and overwritten with a newly generated v3 identity.
     */
    suspend fun restoreOrGenerateOnionService(
        localPort: Int,
        vaultRepository: VaultRepository,
        virtualPort: Int = DEFAULT_ONION_VIRTUAL_PORT
    ): AddOnionResult = withContext(Dispatchers.IO) {
        if (controlReader == null || controlWriter == null) {
            throw IllegalStateException("Tor Control Port is not connected.")
        }

        val vaultUnlocked = vaultRepository.isUnlocked.value
        val existingIdentity = if (vaultUnlocked) {
            vaultRepository.getOnionIdentity()
        } else {
            null
        }

        val hasValidPersistedIdentity = existingIdentity != null &&
            isValidOnionAddress(existingIdentity.onionAddress) &&
            isValidOnionPrivateKey(existingIdentity.onionPrivateKey)

        if (existingIdentity != null &&
            !hasValidPersistedIdentity &&
            (existingIdentity.onionAddress.isNotBlank() || existingIdentity.onionPrivateKey.isNotBlank())
        ) {
            onLog(
                "Warning: Ignoring invalid persisted Onion identity (${existingIdentity.onionAddress}); " +
                    "generating a clean Ed25519-V3 Onion Service."
            )
        }

        val target = "127.0.0.1:$localPort"

        if (hasValidPersistedIdentity) {
            val savedIdentity = existingIdentity!!
            onLog("Restoring persisted v3 Onion Service from SQLCipher vault -> $target")
            val restored = executeAddOnionWithRetry(
                keySpec = savedIdentity.onionPrivateKey,
                virtualPort = virtualPort,
                target = target,
                requirePrivateKey = false
            )
            if (restored.onionAddress != savedIdentity.onionAddress && vaultUnlocked) {
                vaultRepository.saveOnionIdentity(
                    onionAddress = restored.onionAddress,
                    onionPrivateKey = savedIdentity.onionPrivateKey
                )
            }
            onLog("Onion Service restored: ${restored.onionAddress} (virtual port $virtualPort -> $target)")
            restored
        } else {
            onLog("Creating new Ed25519-V3 Onion Service via ADD_ONION -> $target")
            val created = executeAddOnionWithRetry(
                keySpec = KEY_SPEC_NEW_ED25519_V3,
                virtualPort = virtualPort,
                target = target,
                requirePrivateKey = true
            )

            val privateKey = created.privateKey
                ?.takeIf { isValidOnionPrivateKey(it) }
                ?: throw IOException("Tor ADD_ONION succeeded but did not return a valid ED25519-V3 PrivateKey.")

            if (vaultUnlocked) {
                vaultRepository.saveOnionIdentity(
                    onionAddress = created.onionAddress,
                    onionPrivateKey = privateKey
                )
                onLog("Saved new v3 Onion identity (${created.onionAddress}) into SQLCipher vault.")
            } else {
                onLog(
                    "Warning: Vault is locked; new Onion identity (${created.onionAddress}) " +
                        "is ephemeral until vault is unlocked."
                )
            }
            created
        }
    }

    /**
     * Thread-safe, rate-limited `SIGNAL NEWNYM` over the active [TorControlConnection].
     *
     * Purges Tor's client-side hidden service descriptor cache and requests clean circuits
     * when a peer has restarted and published new Introduction Points. Only runs once
     * [subscribeToEvents] has handed off the persistent connection so it can never collide
     * with initial raw startup commands.
     */
    suspend fun signalNewNymIfAllowed(
        minIntervalMs: Long = DEFAULT_NEWNYM_MIN_INTERVAL_MS
    ): Boolean = withContext(Dispatchers.IO) {
        signalMutex.withLock {
            val conn = connection ?: return@withContext false
            val now = System.currentTimeMillis()
            if (lastNewNymAtMs != 0L && now - lastNewNymAtMs < minIntervalMs) {
                return@withContext false
            }
            try {
                conn.signal(TorControlCommands.SIGNAL_NEWNYM)
                lastNewNymAtMs = now
                onLog("Sent SIGNAL NEWNYM to purge stale Tor v3 onion descriptors and rotate circuits.")
                true
            } catch (t: Throwable) {
                Log.w(TAG, "SIGNAL NEWNYM failed (non-fatal): ${t.message}")
                onLog("SIGNAL NEWNYM warning: ${t.message}")
                false
            }
        }
    }

    /** Sends `SIGNAL SHUTDOWN` to Tor and closes the control socket cleanly. */
    suspend fun shutdown() = withContext(Dispatchers.IO) {
        val conn = connection
        val writer = controlWriter
        val socket = controlSocket
        connection = null
        controlReader = null
        controlWriter = null
        controlSocket = null

        if (conn != null) {
            runCatching { conn.shutdownTor(TorControlCommands.SIGNAL_SHUTDOWN) }
        } else if (writer != null) {
            runCatching {
                writer.write("SIGNAL SHUTDOWN\r\n")
                writer.flush()
            }
        }
        if (socket != null) {
            runCatching { socket.close() }
        }
    }

    private suspend fun reconnectAndAuthenticate() {
        val port = lastControlPort
            ?: throw IllegalStateException("Cannot reconnect ControlPort: port unknown.")
        val cookie = lastCookieFile
            ?: throw IllegalStateException("Cannot reconnect ControlPort: cookie file unknown.")
        connectAndAuthenticate(controlPort = port, cookieFile = cookie)
    }

    private fun closeQuietly() {
        val socket = controlSocket
        connection = null
        controlReader = null
        controlWriter = null
        controlSocket = null
        if (socket != null) {
            runCatching { socket.close() }
        }
    }

    private fun handleRawEvent(keyword: String, data: String) {
        val trimmed = data.trim()
        when (keyword) {
            TorControlCommands.EVENT_STATUS_CLIENT -> {
                parseBootstrapStatus(trimmed)?.let { (progress, summary) ->
                    onBootstrapProgress(progress, summary)
                    onLog("Bootstrap $progress%: $summary")
                } ?: onLog("STATUS_CLIENT: $trimmed")
            }

            TorControlCommands.EVENT_HS_DESC -> {
                onLog("HS_DESC: $trimmed")
            }

            TorControlCommands.EVENT_WARN_MSG,
            TorControlCommands.EVENT_ERR_MSG -> {
                onLog("[$keyword] $trimmed")
            }

            TorControlCommands.EVENT_NOTICE_MSG -> {
                if (trimmed.contains("Bootstrapped", ignoreCase = true) ||
                    trimmed.contains("Opened", ignoreCase = true) ||
                    trimmed.contains("onion", ignoreCase = true)
                ) {
                    onLog("[NOTICE] $trimmed")
                }
            }
        }
    }

    /**
     * Executes raw `ADD_ONION <keySpec> Port=<virtualPort>,<target>` with strict line parsing
     * and clean socket reconnection if a Control Port desync or transient I/O glitch occurs.
     */
    private suspend fun executeAddOnionWithRetry(
        keySpec: String,
        virtualPort: Int,
        target: String,
        requirePrivateKey: Boolean
    ): AddOnionResult {
        var lastError: Throwable? = null
        repeat(ADD_ONION_MAX_ATTEMPTS) { attempt ->
            try {
                return executeAddOnionRaw(
                    keySpec = keySpec,
                    virtualPort = virtualPort,
                    target = target,
                    requirePrivateKey = requirePrivateKey
                )
            } catch (t: Throwable) {
                val shouldReconnectAndRetry = t is ControlProtocolDesyncException ||
                    isBenignAsyncEventReply(t)

                if (shouldReconnectAndRetry && attempt < ADD_ONION_MAX_ATTEMPTS - 1) {
                    lastError = t
                    onLog(
                        "ControlPort desync on ADD_ONION attempt ${attempt + 1}/$ADD_ONION_MAX_ATTEMPTS " +
                            "(${t.message}); reconnecting cleanly..."
                    )
                    if (isBenignAsyncEventReply(t)) {
                        parseBootstrapStatus(t.message.orEmpty())?.let { (progress, summary) ->
                            onBootstrapProgress(progress, summary)
                        }
                    }
                    reconnectAndAuthenticate()
                    delay(RETRY_DELAY_MS)
                } else {
                    throw t
                }
            }
        }
        throw lastError ?: IOException("ADD_ONION failed after $ADD_ONION_MAX_ATTEMPTS attempts.")
    }

    /**
     * Sends raw `ADD_ONION <keySpec> Port=<virtualPort>,<target>` over the synchronous Control Port
     * stream and parses ONLY strictly validated `ServiceID=` and `PrivateKey=` reply lines.
     */
    @Throws(IOException::class)
    private fun executeAddOnionRaw(
        keySpec: String,
        virtualPort: Int,
        target: String,
        requirePrivateKey: Boolean
    ): AddOnionResult {
        val reader = controlReader
            ?: throw IllegalStateException("Tor Control Port is not connected.")
        val writer = controlWriter
            ?: throw IllegalStateException("Tor Control Port is not connected.")

        val command = "ADD_ONION $keySpec Port=$virtualPort,$target"
        val replyLines = sendRawCommandLocked(reader, writer, command)
        val result = parseAddOnionReplyLines(
            replyLines = replyLines.map { it.msg },
            requirePrivateKey = requirePrivateKey
        )

        Log.d(TAG, "ADD_ONION created/restored serviceId=${result.serviceId}")
        return result
    }

    /**
     * Sends a single synchronous Control Port command and reads the complete Tor reply,
     * transparently consuming any interleaved `650` asynchronous event blocks so they can
     * never corrupt or desynchronize synchronous command replies.
     */
    @Throws(IOException::class)
    private fun sendRawCommandLocked(
        reader: BufferedReader,
        writer: BufferedWriter,
        command: String
    ): List<RawReplyLine> {
        writer.write(command)
        writer.write("\r\n")
        writer.flush()

        while (true) {
            val reply = readRawReplyBlock(reader)
            if (reply.isEmpty()) {
                throw IOException("Tor Control Port closed unexpectedly while waiting for reply.")
            }

            // Skip any asynchronous 6xx event blocks (e.g. 650 STATUS_CLIENT) while handling progress.
            if (reply.first().status.startsWith("6")) {
                for (eventLine in reply) {
                    parseBootstrapStatus(eventLine.msg)?.let { (progress, summary) ->
                        onBootstrapProgress(progress, summary)
                    }
                }
                continue
            }

            val errorLine = reply.firstOrNull { !it.status.startsWith("2") }
            if (errorLine != null) {
                throw IOException("Tor Control Port error ${errorLine.status}: ${errorLine.msg}")
            }

            return reply
        }
    }

    /** Reads one complete Tor Control Protocol v1 reply block (`-`, `+` data block, terminating ` `). */
    @Throws(IOException::class)
    private fun readRawReplyBlock(reader: BufferedReader): List<RawReplyLine> {
        val lines = mutableListOf<RawReplyLine>()
        while (true) {
            val line = reader.readLine()
                ?: if (lines.isEmpty()) {
                    return emptyList()
                } else {
                    throw IOException("Tor Control Port stream ended mid-reply.")
                }

            if (line.length < 4 || !line[0].isDigit() || !line[1].isDigit() || !line[2].isDigit()) {
                throw ControlProtocolDesyncException("Malformed Control Port reply line: $line")
            }

            val status = line.substring(0, 3)
            val divider = line[3]
            val msg = line.substring(4)

            when (divider) {
                ' ' -> {
                    lines.add(RawReplyLine(status = status, msg = msg))
                    return lines
                }

                '-' -> {
                    lines.add(RawReplyLine(status = status, msg = msg))
                }

                '+' -> {
                    val dataBuilder = StringBuilder()
                    while (true) {
                        val dataLine = reader.readLine()
                            ?: throw IOException("Tor Control Port stream ended mid-data-block.")
                        if (dataLine == ".") break
                        val unescaped = if (dataLine.startsWith("..")) {
                            dataLine.substring(1)
                        } else {
                            dataLine
                        }
                        if (dataBuilder.isNotEmpty()) dataBuilder.append('\n')
                        dataBuilder.append(unescaped)
                    }
                    lines.add(RawReplyLine(status = status, msg = msg, data = dataBuilder.toString()))
                }

                else -> {
                    throw ControlProtocolDesyncException("Unexpected Control Port divider '$divider' in line: $line")
                }
            }
        }
    }

    companion object {
        private const val TAG = "TorControlClient"
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val CONTROL_READ_TIMEOUT_MS = 15_000
        private const val ADD_ONION_MAX_ATTEMPTS = 5
        private const val RETRY_DELAY_MS = 200L
        const val DEFAULT_NEWNYM_MIN_INTERVAL_MS = 15_000L
        const val DEFAULT_ONION_VIRTUAL_PORT = 80
        const val KEY_SPEC_NEW_ED25519_V3 = "NEW:ED25519-V3"

        private val PROGRESS_REGEX = Regex("""PROGRESS=(\d+)""")
        private val SUMMARY_REGEX = Regex("""SUMMARY="([^"]*)"""")

        /** Strict Tor v3 ServiceID: exactly 56 lowercase RFC 4648 Base32 characters (`a-z`, `2-7`). */
        private val V3_SERVICE_ID_REGEX = Regex("""^[a-z2-7]{56}$""")

        /** Strict Tor v3 `.onion` hostname: `<56 lowercase base32>.onion`. */
        private val V3_ONION_ADDRESS_REGEX = Regex("""^[a-z2-7]{56}\.onion$""")

        /** Strict Tor `ADD_ONION` Ed25519-V3 key format (`ED25519-V3:<Base64KeyBlob>`). */
        private val ED25519_V3_PRIVATE_KEY_REGEX = Regex("""^ED25519-V3:[A-Za-z0-9+/=]{16,}$""")

        /** Returns true iff [serviceId] is a valid 56-character lowercase Base32 Tor v3 ServiceID. */
        fun isValidServiceId(serviceId: String?): Boolean {
            return serviceId != null && V3_SERVICE_ID_REGEX.matches(serviceId)
        }

        /** Returns true iff [onionAddress] is a valid Tor v3 `<56-base32>.onion` address. */
        fun isValidOnionAddress(onionAddress: String?): Boolean {
            return onionAddress != null && V3_ONION_ADDRESS_REGEX.matches(onionAddress)
        }

        /** Returns true iff [privateKey] is a valid `ED25519-V3:<base64>` Tor onion private key. */
        fun isValidOnionPrivateKey(privateKey: String?): Boolean {
            return privateKey != null && ED25519_V3_PRIVATE_KEY_REGEX.matches(privateKey)
        }

        /**
         * Parses a `GETINFO <expectedKey>` reply block strictly, returning the value only for
         * lines beginning with `<expectedKey>=`. Throws [ControlProtocolDesyncException] if an
         * unrelated key/value reply line is encountered.
         */
        @Throws(ControlProtocolDesyncException::class)
        fun parseGetInfoSingleValue(
            replyLines: List<String>,
            expectedKey: String
        ): String? {
            val prefix = "$expectedKey="
            var extracted: String? = null
            for (rawLine in replyLines) {
                val line = stripStatusPrefix(rawLine).trim()
                if (line.isEmpty() || line.equals("OK", ignoreCase = true)) continue
                if (line.startsWith(prefix)) {
                    extracted = line.removePrefix(prefix).trim()
                } else {
                    throw ControlProtocolDesyncException(
                        "Expected GETINFO '$expectedKey=' line but received: $line"
                    )
                }
            }
            return extracted
        }

        /**
         * Strictly parses an `ADD_ONION` reply block, accepting ONLY `ServiceID=`, `PrivateKey=`,
         * `ClientAuth=`, and `OK` lines.
         *
         * Rejects leaked/unrelated replies (e.g. `net/listeners/socks="127.0.0.1:39849"`),
         * non-Base32 ServiceIDs, and invalid/missing `ED25519-V3:` private keys by throwing
         * [ControlProtocolDesyncException] or [IOException].
         */
        @Throws(IOException::class)
        fun parseAddOnionReplyLines(
            replyLines: List<String>,
            requirePrivateKey: Boolean
        ): AddOnionResult {
            var serviceId: String? = null
            var privateKey: String? = null

            for (rawLine in replyLines) {
                val line = stripStatusPrefix(rawLine).trim()
                if (line.isEmpty() || line.equals("OK", ignoreCase = true)) continue

                when {
                    line.startsWith("ServiceID=") -> {
                        serviceId = line.removePrefix("ServiceID=").trim()
                    }

                    line.startsWith("PrivateKey=") -> {
                        privateKey = line.removePrefix("PrivateKey=").trim()
                    }

                    line.startsWith("ClientAuth=") -> {
                        // Valid optional ADD_ONION response line; not used here.
                    }

                    else -> {
                        throw ControlProtocolDesyncException(
                            "Unexpected line in ADD_ONION reply (possible Control Port desync): $line"
                        )
                    }
                }
            }

            if (serviceId == null) {
                throw ControlProtocolDesyncException(
                    "Tor ADD_ONION response did not contain a ServiceID= line."
                )
            }

            if (!isValidServiceId(serviceId)) {
                throw ControlProtocolDesyncException(
                    "Tor ADD_ONION returned invalid v3 ServiceID (expected 56 lowercase Base32 chars): $serviceId"
                )
            }

            if (requirePrivateKey && privateKey == null) {
                throw ControlProtocolDesyncException(
                    "Tor ADD_ONION NEW:ED25519-V3 response did not contain a PrivateKey= line."
                )
            }

            if (privateKey != null && !isValidOnionPrivateKey(privateKey)) {
                throw ControlProtocolDesyncException(
                    "Tor ADD_ONION returned invalid ED25519-V3 PrivateKey format."
                )
            }

            val onionAddress = "$serviceId.onion"
            if (!isValidOnionAddress(onionAddress)) {
                throw ControlProtocolDesyncException(
                    "Constructed onion address failed strict v3 validation: $onionAddress"
                )
            }

            return AddOnionResult(
                serviceId = serviceId,
                onionAddress = onionAddress,
                privateKey = privateKey
            )
        }

        private fun stripStatusPrefix(line: String): String {
            return if (
                line.length >= 4 &&
                line[0].isDigit() &&
                line[1].isDigit() &&
                line[2].isDigit() &&
                (line[3] == '-' || line[3] == ' ' || line[3] == '+')
            ) {
                line.substring(4)
            } else {
                line
            }
        }

        private fun bytesToHex(bytes: ByteArray): String {
            val hexChars = CharArray(bytes.size * 2)
            val digits = "0123456789ABCDEF"
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                hexChars[i * 2] = digits[v ushr 4]
                hexChars[i * 2 + 1] = digits[v and 0x0F]
            }
            return String(hexChars)
        }

        /**
         * Returns true when a jtorctl `ErrorReplyException` / `TorControlError` was actually
         * caused by an asynchronous `650` / `NOTICE Bootstrapped` event line colliding with a
         * synchronous command reply (an informational event, not a real Tor failure).
         */
        fun isBenignAsyncEventReply(error: Throwable): Boolean {
            return isBenignAsyncEventMessage(error.message)
        }

        fun isBenignAsyncEventMessage(message: String?): Boolean {
            if (message.isNullOrBlank()) return false
            val trimmed = message.trim()
            return trimmed.contains("NOTICE Bootstrapped", ignoreCase = true) ||
                trimmed.startsWith("650") ||
                trimmed.contains("Error reply: 650", ignoreCase = true)
        }

        /**
         * Parses Tor's `GETINFO net/listeners/socks` response, e.g.:
         * - `"127.0.0.1:41235"`
         * - `127.0.0.1:9050`
         * - `"127.0.0.1:41235" "[::1]:41236"`
         *
         * Prefers the IPv4 `127.0.0.1:<port>` listener when multiple endpoints are returned.
         */
        fun parseSocksListenerPort(raw: String): Int? {
            val tokens = raw.trim()
                .split(Regex("""\s+"""))
                .map { it.trim().trim('"') }
                .filter { it.isNotEmpty() }

            var fallbackPort: Int? = null
            for (token in tokens) {
                val portStr = token.substringAfterLast(":", "")
                val port = portStr.toIntOrNull()
                if (port != null && port in 1..65535) {
                    if (token.startsWith("127.0.0.1:")) {
                        return port
                    }
                    if (fallbackPort == null) {
                        fallbackPort = port
                    }
                }
            }
            return fallbackPort
        }

        /**
         * Parses a Tor `STATUS_CLIENT` bootstrap event payload such as:
         * `NOTICE BOOTSTRAP PROGRESS=50 TAG=loading_descriptors SUMMARY="Loading relay descriptors"`
         *
         * Returns `(progress, summary)` or `null` if the payload is not a bootstrap status event.
         */
        fun parseBootstrapStatus(eventData: String): Pair<Int, String>? {
            if (!eventData.contains("BOOTSTRAP")) return null
            val progress = PROGRESS_REGEX.find(eventData)
                ?.groupValues
                ?.getOrNull(1)
                ?.toIntOrNull()
                ?: return null
            val summary = SUMMARY_REGEX.find(eventData)
                ?.groupValues
                ?.getOrNull(1)
                ?.takeIf { it.isNotBlank() }
                ?: "Bootstrapping..."
            return progress.coerceIn(0, 100) to summary
        }
    }
}
