package com.sakarya.toronion.tor

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Binder
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.sakarya.toronion.MainActivity
import com.sakarya.toronion.R
import com.sakarya.toronion.TorOnionApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

/**
 * Task 3.1: Embedded Tor Daemon Android Foreground Service.
 *
 * Launches `libtor.so` directly from `applicationInfo.nativeLibraryDir` (W^X compliant on
 * Android 10+) with a private `torrc` in `filesDir/tor`, connects [TorControlClient] via
 * `CookieAuthentication`, tracks live bootstrap progress (0–100%), starts [TorP2PTransport]'s
 * loopback `ServerSocket`, and registers/restores a Tor v3 Onion Service via `ADD_ONION`.
 */
class TorManagerService : Service() {

    private val appContainer by lazy { (application as TorOnionApplication).appContainer }
    private val stateHolder: TorStateHolder by lazy { appContainer.torStateHolder }
    private val vaultRepository by lazy { appContainer.vaultRepository }
    private val p2pTransport: TorP2PTransport by lazy { appContainer.torP2PTransport }

    /** Reactive Tor lifecycle state (`Stopped`, `Starting`, `Bootstrapping`, `Ready`, `Error`). */
    val torState: StateFlow<TorState>
        get() = stateHolder.torState

    /** Active Tor v3 `.onion` address once `ADD_ONION` succeeds. */
    val onionAddress: StateFlow<String?>
        get() = stateHolder.onionAddress

    /** Rolling last 50 Tor daemon & Control Port log lines for live advisor demonstration. */
    val controlLogs: StateFlow<List<String>>
        get() = stateHolder.controlLogs

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val binder = LocalBinder()

    @Volatile
    private var torProcess: Process? = null
    private var controlClient: TorControlClient? = null
    private var startupJob: Job? = null
    private var stdoutJob: Job? = null

    @Volatile
    private var bootstrapComplete = false

    @Volatile
    private var onionServiceReady = false

    inner class LocalBinder : Binder() {
        fun getService(): TorManagerService = this@TorManagerService
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                serviceScope.launch {
                    stopTorInternal()
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
                return START_NOT_STICKY
            }

            ACTION_START, null -> {
                promoteToForeground("Starting embedded Tor daemon...")
                startTorIfNeeded()
                return START_STICKY
            }

            else -> return START_NOT_STICKY
        }
    }

    override fun onDestroy() {
        startupJob?.cancel()
        stdoutJob?.cancel()
        p2pTransport.stopServer()
        controlClient?.let { appContainer.detachControlClient(it) }
        controlClient = null
        destroyProcessSync()
        stateHolder.resetOnStop()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startTorIfNeeded() {
        val current = stateHolder.torState.value
        if (current is TorState.Starting || current is TorState.Bootstrapping || current is TorState.Ready) {
            return
        }

        startupJob?.cancel()
        startupJob = serviceScope.launch {
            runTorLifecycle()
        }
    }

    private suspend fun runTorLifecycle() {
        bootstrapComplete = false
        onionServiceReady = false
        stateHolder.updateTorState(TorState.Starting)
        stateHolder.updateOnionAddress(null)
        stateHolder.appendLog("Initializing embedded Tor daemon...")
        updateNotification("Starting Tor daemon...")

        try {
            val torBinary = File(applicationInfo.nativeLibraryDir, TOR_BINARY_NAME)
            if (!torBinary.exists()) {
                throw IllegalStateException(
                    "Embedded Tor binary not found at ${torBinary.absolutePath}. " +
                        "Verify jniLibs.useLegacyPackaging = true."
                )
            }

            val torDir = File(filesDir, "tor").apply { mkdirs() }
            val dataDir = File(torDir, "data").apply { mkdirs() }
            restrictDirectoryPermissions(torDir)
            restrictDirectoryPermissions(dataDir)

            val controlPortFile = File(torDir, "control.port")
            val cookieAuthFile = File(torDir, "control_auth_cookie")
            val torrcFile = File(torDir, "torrc")

            // Remove stale files from any previous run so we wait for fresh ControlPort & cookie.
            controlPortFile.delete()
            cookieAuthFile.delete()

            val torrcContent = buildTorrc(
                dataDir = dataDir,
                controlPortFile = controlPortFile,
                cookieAuthFile = cookieAuthFile
            )
            torrcFile.writeText(torrcContent)
            stateHolder.appendLog("Generated private torrc in ${torDir.absolutePath}")

            val processBuilder = ProcessBuilder(
                torBinary.absolutePath,
                "-f",
                torrcFile.absolutePath
            ).apply {
                directory(torDir)
                redirectErrorStream(true)
                val env = environment()
                val existingLdPath = env["LD_LIBRARY_PATH"]
                env["LD_LIBRARY_PATH"] = if (existingLdPath.isNullOrBlank()) {
                    applicationInfo.nativeLibraryDir
                } else {
                    "${applicationInfo.nativeLibraryDir}:$existingLdPath"
                }
                env["HOME"] = torDir.absolutePath
            }

            stateHolder.appendLog("Launching ${torBinary.absolutePath} ...")
            val process = processBuilder.start()
            torProcess = process

            // Stream Tor stdout/stderr into rolling controlLogs.
            stdoutJob?.cancel()
            stdoutJob = serviceScope.launch(Dispatchers.IO) {
                streamProcessOutput(process)
            }

            // Wait for Tor to write ControlPortWriteToFile and CookieAuthFile.
            val controlPort = waitForPortFile(controlPortFile, process, "ControlPort")
            waitForCookieFile(cookieAuthFile, process)

            stateHolder.updatePorts(socksPort = null, controlPort = controlPort)
            stateHolder.appendLog("Tor bound ControlPort=127.0.0.1:$controlPort")

            // Connect & authenticate TorControlClient.
            val client = TorControlClient(
                onBootstrapProgress = { progress, summary ->
                    handleBootstrapUpdate(progress, summary)
                },
                onLog = { line ->
                    stateHolder.appendLog(line)
                }
            )
            controlClient = client
            client.connectAndAuthenticate(
                controlPort = controlPort,
                cookieFile = cookieAuthFile
            )

            // Query GETINFO net/listeners/socks BEFORE subscribing to async 650 events so
            // jtorctl never mixes a 650 NOTICE Bootstrapped line into the 250- reply.
            val socksPort = querySocksPortWithRetry(client)
                ?: throw IllegalStateException("Tor did not report an active SOCKS5 listener via GETINFO net/listeners/socks.")
            stateHolder.updatePorts(socksPort = socksPort, controlPort = controlPort)
            stateHolder.appendLog("Tor SOCKS5 listener discovered via GETINFO: 127.0.0.1:$socksPort")

            // Start local loopback P2P ServerSocket and restore/generate Tor v3 Onion Service
            // before enabling async 650 event streaming so ADD_ONION never collides with 650 replies
            // and never blocks Tor's bootstrap progression.
            val localP2PPort = p2pTransport.startServer(serviceScope)
            val onionResult = client.restoreOrGenerateOnionService(
                localPort = localP2PPort,
                vaultRepository = vaultRepository
            )
            if (!TorControlClient.isValidOnionAddress(onionResult.onionAddress)) {
                throw IllegalStateException(
                    "Rejected invalid Tor v3 onion address: ${onionResult.onionAddress}"
                )
            }
            stateHolder.updateOnionAddress(onionResult.onionAddress)
            onionServiceReady = true

            // Now subscribe to STATUS_CLIENT & diagnostic events for live 0-100% bootstrap tracking.
            client.subscribeToEvents()
            appContainer.attachControlClient(client)

            checkAndMarkReady()
        } catch (t: Throwable) {
            if (!serviceScope.isActive) return
            if (TorControlClient.isBenignAsyncEventReply(t)) {
                Log.d(TAG, "Ignoring informational async bootstrap reply: ${t.message}")
                return
            }
            val errorMsg = t.message ?: "Failed to start embedded Tor daemon."
            Log.e(TAG, "Tor daemon startup error", t)
            stateHolder.appendLog("ERROR: $errorMsg")
            stateHolder.updateOnionAddress(null)
            stateHolder.updateTorState(TorState.Error(errorMsg))
            updateNotification("Tor error: $errorMsg")
            p2pTransport.stopServer()
            val failedClient = controlClient
            controlClient = null
            if (failedClient != null) {
                appContainer.detachControlClient(failedClient)
                runCatching { failedClient.shutdown() }
            }
            stopTorProcessOnly()
        }
    }

    private fun handleBootstrapUpdate(progress: Int, summary: String) {
        if (progress >= 100) {
            bootstrapComplete = true
            checkAndMarkReady()
        } else {
            stateHolder.updateTorState(TorState.Bootstrapping(progress = progress, summary = summary))
            updateNotification("Bootstrapping Tor: $progress% — $summary")
        }
    }

    private fun checkAndMarkReady() {
        if (bootstrapComplete && onionServiceReady) {
            stateHolder.updateTorState(TorState.Ready)
            appContainer.messageQueueManager.triggerFlushNow()
            val shortOnion = stateHolder.onionAddress.value?.take(16)?.let { "$it...onion" } ?: "Ready"
            updateNotification("Tor Ready • $shortOnion")
            stateHolder.appendLog("Tor daemon is 100% bootstrapped and Onion Service is active.")
        }
    }

    private suspend fun streamProcessOutput(process: Process) {
        try {
            BufferedReader(InputStreamReader(process.inputStream)).use { reader ->
                while (serviceScope.isActive) {
                    val line = reader.readLine() ?: break
                    val trimmed = line.trim()
                    if (trimmed.isNotEmpty()) {
                        stateHolder.appendLog("tor: $trimmed")
                    }
                }
            }
        } catch (e: Throwable) {
            Log.d(TAG, "Tor stdout stream closed: ${e.message}")
        }
    }

    private suspend fun waitForPortFile(file: File, process: Process, label: String): Int {
        val deadline = System.currentTimeMillis() + PORT_WAIT_TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            if (!process.isAlive) {
                throw IllegalStateException(
                    "Tor process exited prematurely (code=${process.exitValue()}) before writing $label."
                )
            }
            if (file.exists() && file.length() > 0L) {
                val parsed = parsePortFileContent(file.readText())
                if (parsed != null) return parsed
            }
            delay(PORT_POLL_INTERVAL_MS)
        }
        throw IllegalStateException("Timed out waiting for Tor $label file: ${file.name}")
    }

    private suspend fun querySocksPortWithRetry(client: TorControlClient): Int? {
        repeat(10) {
            try {
                val port = client.querySocksPort()
                if (port != null) return port
            } catch (t: Throwable) {
                if (!TorControlClient.isBenignAsyncEventReply(t)) {
                    Log.w(TAG, "Transient failure querying SOCKS5 port: ${t.message}")
                }
            }
            delay(PORT_POLL_INTERVAL_MS)
        }
        return null
    }

    private suspend fun waitForCookieFile(file: File, process: Process) {
        val deadline = System.currentTimeMillis() + PORT_WAIT_TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            if (!process.isAlive) {
                throw IllegalStateException(
                    "Tor process exited prematurely (code=${process.exitValue()}) before writing auth cookie."
                )
            }
            if (file.exists() && file.length() >= 32L) {
                return
            }
            delay(PORT_POLL_INTERVAL_MS)
        }
        throw IllegalStateException("Timed out waiting for Tor CookieAuthFile: ${file.name}")
    }

    private suspend fun stopTorInternal() = withContext(Dispatchers.IO) {
        stateHolder.appendLog("Stopping embedded Tor daemon...")
        startupJob?.cancel()
        startupJob = null
        p2pTransport.stopServer()

        val client = controlClient
        controlClient = null
        if (client != null) {
            appContainer.detachControlClient(client)
            runCatching { client.shutdown() }
        }

        stopTorProcessOnly()
        bootstrapComplete = false
        onionServiceReady = false
        stateHolder.resetOnStop()
        stateHolder.appendLog("Tor daemon stopped.")
    }

    private fun stopTorProcessOnly() {
        stdoutJob?.cancel()
        stdoutJob = null
        destroyProcessSync()
    }

    private fun destroyProcessSync() {
        val process = torProcess
        torProcess = null
        if (process != null) {
            runCatching {
                process.destroy()
                if (!process.waitFor(2, TimeUnit.SECONDS)) {
                    process.destroyForcibly()
                }
            }
        }
    }

    private fun restrictDirectoryPermissions(dir: File) {
        dir.setReadable(false, false)
        dir.setWritable(false, false)
        dir.setExecutable(false, false)
        dir.setReadable(true, true)
        dir.setWritable(true, true)
        dir.setExecutable(true, true)
    }

    private fun createNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            "Tor Onion Daemon",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Keeps the embedded Tor daemon and P2P Onion Service active."
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(statusText: String): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("TorOnion P2P Node")
            .setContentText(statusText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pendingIntent)
            .build()
    }

    private fun promoteToForeground(statusText: String) {
        val notification = buildNotification(statusText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(statusText: String) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        manager.notify(NOTIFICATION_ID, buildNotification(statusText))
    }

    companion object {
        private const val TAG = "TorManagerService"
        private const val TOR_BINARY_NAME = "libtor.so"
        private const val NOTIFICATION_CHANNEL_ID = "tor_daemon_channel"
        private const val NOTIFICATION_ID = 3101
        private const val PORT_WAIT_TIMEOUT_MS = 25_000L
        private const val PORT_POLL_INTERVAL_MS = 150L

        const val ACTION_START = "com.sakarya.toronion.action.START_TOR"
        const val ACTION_STOP = "com.sakarya.toronion.action.STOP_TOR"

        fun start(context: Context) {
            val intent = Intent(context, TorManagerService::class.java).apply {
                action = ACTION_START
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, TorManagerService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        /** Generates the private `torrc` configuration file contents for the embedded daemon. */
        internal fun buildTorrc(
            dataDir: File,
            controlPortFile: File,
            cookieAuthFile: File
        ): String {
            return buildString {
                appendLine("DataDirectory ${dataDir.absolutePath}")
                appendLine("SocksPort auto ExtendedErrors")
                appendLine("ControlPort auto")
                appendLine("ControlPortWriteToFile ${controlPortFile.absolutePath}")
                appendLine("CookieAuthentication 1")
                appendLine("CookieAuthFile ${cookieAuthFile.absolutePath}")
                appendLine("AvoidDiskWrites 1")
            }
        }

        /**
         * Parses Tor's `*PortWriteToFile` output (e.g. `PORT=127.0.0.1:41923` or `UNIX_PORT=...`)
         * and extracts the TCP port bound on IPv4 loopback.
         */
        fun parsePortFileContent(content: String): Int? {
            for (rawLine in content.lineSequence()) {
                val line = rawLine.trim()
                if (!line.startsWith("PORT=")) continue
                val endpoint = line.removePrefix("PORT=").trim()
                val portStr = endpoint.substringAfterLast(":", "")
                val port = portStr.toIntOrNull()
                if (port != null && port in 1..65535) {
                    return port
                }
            }
            return null
        }
    }
}
