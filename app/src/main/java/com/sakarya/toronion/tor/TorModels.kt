package com.sakarya.toronion.tor

import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Reactive lifecycle state of the embedded Tor daemon.
 */
sealed interface TorState {
    data object Stopped : TorState
    data object Starting : TorState
    data class Bootstrapping(val progress: Int, val summary: String) : TorState
    data object Ready : TorState
    data class Error(val message: String) : TorState
}

/**
 * Result returned by Tor's `ADD_ONION` Control Port command.
 *
 * [toString] redacts [privateKey] so the Ed25519 v3 secret key is never logged.
 */
data class AddOnionResult(
    val serviceId: String,
    val onionAddress: String,
    val privateKey: String?
) {
    override fun toString(): String {
        return "AddOnionResult(serviceId=$serviceId, onionAddress=$onionAddress, privateKey=[REDACTED])"
    }
}

/**
 * Incoming UTF-8 test message received over the local Tor Onion Service listener.
 */
data class IncomingP2PMessage(
    val content: String,
    val receivedAt: Long = System.currentTimeMillis(),
    val peerHint: String = "tor-peer"
)

/**
 * Process-wide reactive holder for Tor daemon state, active `.onion` address,
 * dynamically assigned ports, rolling control logs, and incoming P2P test messages.
 */
class TorStateHolder {
    private val _torState = MutableStateFlow<TorState>(TorState.Stopped)
    val torState: StateFlow<TorState> = _torState.asStateFlow()

    private val _onionAddress = MutableStateFlow<String?>(null)
    val onionAddress: StateFlow<String?> = _onionAddress.asStateFlow()

    private val _controlLogs = MutableStateFlow<List<String>>(emptyList())
    val controlLogs: StateFlow<List<String>> = _controlLogs.asStateFlow()

    private val _socksPort = MutableStateFlow<Int?>(null)
    val socksPort: StateFlow<Int?> = _socksPort.asStateFlow()

    private val _controlPort = MutableStateFlow<Int?>(null)
    val controlPort: StateFlow<Int?> = _controlPort.asStateFlow()

    private val _localP2PPort = MutableStateFlow<Int?>(null)
    val localP2PPort: StateFlow<Int?> = _localP2PPort.asStateFlow()

    private val _incomingMessages = MutableSharedFlow<IncomingP2PMessage>(
        replay = 20,
        extraBufferCapacity = 32
    )
    val incomingMessages: SharedFlow<IncomingP2PMessage> = _incomingMessages.asSharedFlow()

    internal fun updateTorState(state: TorState) {
        _torState.value = state
    }

    internal fun updateOnionAddress(address: String?) {
        _onionAddress.value = address
    }

    internal fun updatePorts(socksPort: Int?, controlPort: Int?, localP2PPort: Int? = _localP2PPort.value) {
        _socksPort.value = socksPort
        _controlPort.value = controlPort
        _localP2PPort.value = localP2PPort
    }

    internal fun updateLocalP2PPort(port: Int?) {
        _localP2PPort.value = port
    }

    internal fun appendLog(message: String) {
        val timestamp = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        val formatted = "[$timestamp] $message"
        _controlLogs.update { current ->
            (current + formatted).takeLast(MAX_LOG_LINES)
        }
    }

    internal fun clearLogs() {
        _controlLogs.value = emptyList()
    }

    internal fun emitIncomingMessage(message: IncomingP2PMessage) {
        _incomingMessages.tryEmit(message)
    }

    internal fun resetOnStop() {
        _torState.value = TorState.Stopped
        _onionAddress.value = null
        _socksPort.value = null
        _controlPort.value = null
        _localP2PPort.value = null
    }

    companion object {
        const val MAX_LOG_LINES = 50
    }
}
