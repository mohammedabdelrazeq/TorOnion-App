package com.sakarya.toronion.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.sakarya.toronion.TorOnionApplication
import com.sakarya.toronion.data.local.AppDatabase
import com.sakarya.toronion.data.local.MessageEntity
import com.sakarya.toronion.data.local.MessageStatus
import com.sakarya.toronion.data.local.VaultAuthResult
import com.sakarya.toronion.tor.TorManagerService
import com.sakarya.toronion.tor.TorState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class P2PDirection { OUTGOING, INCOMING }

enum class P2PStatus { DELIVERED, RECEIVED, ERROR }

data class P2PTestLogEntry(
    val id: Long,
    val timestamp: String,
    val direction: P2PDirection,
    val status: P2PStatus,
    val peer: String,
    val message: String
)

data class Month2UiState(
    // Task 4.1: Encrypted Vault state
    val hasExistingVault: Boolean = false,
    val isUnlocked: Boolean = false,
    val isAuthenticating: Boolean = false,
    val authError: String? = null,
    val lastDerivationTimeMs: Long? = null,
    val dbFileName: String = AppDatabase.DATABASE_NAME,
    val totalRecordCount: Int = 0,
    val recentRecords: List<MessageEntity> = emptyList(),
    val persistedOnionAddress: String? = null,

    // Task 3.1: Tor Daemon & Onion Service state
    val torState: TorState = TorState.Stopped,
    val onionAddress: String? = null,
    val socksPort: Int? = null,
    val controlPort: Int? = null,
    val localP2PPort: Int? = null,
    val controlLogs: List<String> = emptyList(),

    // Basic P2P Over Tor connectivity test state
    val isSendingP2P: Boolean = false,
    val p2pLogs: List<P2PTestLogEntry> = emptyList()
)

/**
 * Shared ViewModel for the Month 2 Engineering Demo UI (Tasks 3.1 & 4.1).
 *
 * Wired directly to [TorOnionApplication.appContainer] so the UI and [TorManagerService]
 * operate on the exact same unlocked [com.sakarya.toronion.data.local.VaultRepository]
 * and reactive [com.sakarya.toronion.tor.TorStateHolder].
 *
 * All Argon2id, Room/SQLCipher, and Tor SOCKS5 socket operations execute strictly off the main thread.
 */
class Month2ViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as TorOnionApplication
    private val container = app.appContainer
    private val vaultRepository = container.vaultRepository
    private val torStateHolder = container.torStateHolder
    private val torP2PTransport = container.torP2PTransport

    private var logSequence = 0L

    private val _uiState = MutableStateFlow(
        Month2UiState(
            hasExistingVault = vaultRepository.hasExistingVault(),
            isUnlocked = vaultRepository.isUnlocked.value,
            lastDerivationTimeMs = vaultRepository.lastDerivationTimeMs.value,
            torState = torStateHolder.torState.value,
            onionAddress = torStateHolder.onionAddress.value,
            socksPort = torStateHolder.socksPort.value,
            controlPort = torStateHolder.controlPort.value,
            localP2PPort = torStateHolder.localP2PPort.value,
            controlLogs = torStateHolder.controlLogs.value
        )
    )
    val uiState: StateFlow<Month2UiState> = _uiState.asStateFlow()

    init {
        observeAppContainerFlows()
        if (vaultRepository.isUnlocked.value) {
            refreshVaultSnapshot()
        }
    }

    private fun observeAppContainerFlows() {
        viewModelScope.launch {
            vaultRepository.isUnlocked.collect { unlocked ->
                _uiState.update { state ->
                    state.copy(
                        isUnlocked = unlocked,
                        hasExistingVault = vaultRepository.hasExistingVault()
                    )
                }
                if (unlocked) {
                    refreshVaultSnapshot()
                }
            }
        }

        viewModelScope.launch {
            vaultRepository.lastDerivationTimeMs.collect { ms ->
                _uiState.update { it.copy(lastDerivationTimeMs = ms) }
            }
        }

        viewModelScope.launch {
            torStateHolder.torState.collect { torState ->
                _uiState.update { it.copy(torState = torState) }
            }
        }

        viewModelScope.launch {
            torStateHolder.onionAddress.collect { onion ->
                _uiState.update { it.copy(onionAddress = onion) }
                if (onion != null && vaultRepository.isUnlocked.value) {
                    refreshVaultSnapshot()
                }
            }
        }

        viewModelScope.launch {
            torStateHolder.socksPort.collect { port ->
                _uiState.update { it.copy(socksPort = port) }
            }
        }

        viewModelScope.launch {
            torStateHolder.controlPort.collect { port ->
                _uiState.update { it.copy(controlPort = port) }
            }
        }

        viewModelScope.launch {
            torStateHolder.localP2PPort.collect { port ->
                _uiState.update { it.copy(localP2PPort = port) }
            }
        }

        viewModelScope.launch {
            torStateHolder.controlLogs.collect { logs ->
                _uiState.update { it.copy(controlLogs = logs) }
            }
        }

        viewModelScope.launch {
            torP2PTransport.incomingMessages.collect { incoming ->
                appendP2PLog(
                    direction = P2PDirection.INCOMING,
                    status = P2PStatus.RECEIVED,
                    peer = incoming.peerHint,
                    message = incoming.content
                )
                if (vaultRepository.isUnlocked.value) {
                    refreshVaultSnapshot()
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Task 4.1: Encrypted Vault actions
    // -------------------------------------------------------------------------

    fun clearAuthError() {
        _uiState.update { it.copy(authError = null) }
    }

    fun createVault(
        displayName: String,
        passphrase: String,
        confirmPassphrase: String
    ) {
        if (passphrase.isBlank()) {
            _uiState.update { it.copy(authError = "Passphrase cannot be empty.") }
            return
        }
        if (passphrase.length < 6) {
            _uiState.update { it.copy(authError = "Use at least 6 characters for the vault passphrase.") }
            return
        }
        if (passphrase != confirmPassphrase) {
            _uiState.update { it.copy(authError = "Passphrases do not match.") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isAuthenticating = true, authError = null) }
            val result = withContext(Dispatchers.IO) {
                val created = vaultRepository.createVault(passphrase.toCharArray())
                if (created is VaultAuthResult.Success) {
                    runCatching { vaultRepository.updateDisplayName(displayName) }
                }
                created
            }
            handleAuthResult(result)
        }
    }

    fun unlockVault(passphrase: String) {
        if (passphrase.isBlank()) {
            _uiState.update { it.copy(authError = "Enter your vault passphrase.") }
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isAuthenticating = true, authError = null) }
            val result = withContext(Dispatchers.IO) {
                vaultRepository.unlockVault(passphrase.toCharArray())
            }
            handleAuthResult(result)
        }
    }

    private fun handleAuthResult(result: VaultAuthResult) {
        when (result) {
            is VaultAuthResult.Success -> {
                _uiState.update {
                    it.copy(
                        isAuthenticating = false,
                        authError = null,
                        hasExistingVault = true,
                        lastDerivationTimeMs = result.derivationTimeMs
                    )
                }
                refreshVaultSnapshot()
            }

            is VaultAuthResult.InvalidPassphrase -> {
                _uiState.update {
                    it.copy(
                        isAuthenticating = false,
                        authError = "${result.message} (Argon2id took ${result.derivationTimeMs} ms)",
                        lastDerivationTimeMs = result.derivationTimeMs
                    )
                }
            }

            is VaultAuthResult.Error -> {
                _uiState.update {
                    it.copy(
                        isAuthenticating = false,
                        authError = result.message
                    )
                }
            }
        }
    }

    /**
     * Stops [TorManagerService] first (if active) before closing the SQLCipher DB and zeroing
     * the in-memory Argon2id key so no Tor session remains active while locked.
     */
    fun lockVault() {
        viewModelScope.launch {
            val currentTorState = torStateHolder.torState.value
            if (currentTorState !is TorState.Stopped) {
                TorManagerService.stop(app)
            }

            withContext(Dispatchers.IO) {
                vaultRepository.lockVault()
            }

            _uiState.update { state ->
                state.copy(
                    isUnlocked = false,
                    hasExistingVault = vaultRepository.hasExistingVault(),
                    authError = null,
                    totalRecordCount = 0,
                    recentRecords = emptyList(),
                    persistedOnionAddress = null,
                    p2pLogs = emptyList()
                )
            }
        }
    }

    fun writeTestRecord() {
        viewModelScope.launch(Dispatchers.IO) {
            if (!vaultRepository.isUnlocked.value) return@launch
            val nextIndex = vaultRepository.getMessageCount() + 1
            val timeLabel = formatTime(System.currentTimeMillis())
            vaultRepository.insertMessage(
                peerOnionAddress = "vault-local-test.onion",
                content = "Encrypted SQLCipher test record #$nextIndex @ $timeLabel",
                isOutgoing = true,
                status = MessageStatus.SENT
            )
            refreshVaultSnapshotInternal()
        }
    }

    fun refreshVaultSnapshot() {
        viewModelScope.launch(Dispatchers.IO) {
            refreshVaultSnapshotInternal()
        }
    }

    private suspend fun refreshVaultSnapshotInternal() {
        if (!vaultRepository.isUnlocked.value) return
        runCatching {
            val count = vaultRepository.getMessageCount()
            val latestFive = vaultRepository.getAllMessages().take(5)
            val savedIdentity = vaultRepository.getOnionIdentity()
            val validSavedOnion = savedIdentity?.onionAddress
                ?.takeIf { com.sakarya.toronion.tor.TorControlClient.isValidOnionAddress(it) }
            _uiState.update {
                it.copy(
                    totalRecordCount = count,
                    recentRecords = latestFive,
                    persistedOnionAddress = validSavedOnion
                )
            }
        }
    }

    // -------------------------------------------------------------------------
    // Task 3.1: Tor Daemon & Basic P2P Connectivity Test actions
    // -------------------------------------------------------------------------

    fun startTor() {
        TorManagerService.start(app)
    }

    fun stopTor() {
        TorManagerService.stop(app)
    }

    fun sendP2PTestMessage(targetOnion: String, text: String) {
        val trimmedTarget = targetOnion.trim()
        val trimmedText = text.trim()
        if (trimmedTarget.isEmpty() || trimmedText.isEmpty()) {
            appendP2PLog(
                direction = P2PDirection.OUTGOING,
                status = P2PStatus.ERROR,
                peer = trimmedTarget.ifEmpty { "(missing target)" },
                message = "Target .onion address and message text are required."
            )
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isSendingP2P = true) }
            try {
                val result = torP2PTransport.sendTestMessage(
                    targetOnion = trimmedTarget,
                    text = trimmedText
                )
                result.fold(
                    onSuccess = {
                        appendP2PLog(
                            direction = P2PDirection.OUTGOING,
                            status = P2PStatus.DELIVERED,
                            peer = trimmedTarget,
                            message = trimmedText
                        )
                        refreshVaultSnapshotInternal()
                    },
                    onFailure = { error ->
                        appendP2PLog(
                            direction = P2PDirection.OUTGOING,
                            status = P2PStatus.ERROR,
                            peer = trimmedTarget,
                            message = error.message ?: "Failed to deliver over Tor SOCKS5."
                        )
                    }
                )
            } finally {
                _uiState.update { it.copy(isSendingP2P = false) }
            }
        }
    }

    /**
     * Dials our own active Tor v3 `.onion` address out through the Tor SOCKS5 proxy and back
     * into our local `ADD_ONION` ServerSocket to prove end-to-end Tor routing on a single device.
     */
    fun sendSelfPing() {
        val ownOnion = _uiState.value.onionAddress ?: return
        val timestamp = formatTime(System.currentTimeMillis())
        sendP2PTestMessage(
            targetOnion = ownOnion,
            text = "SELF-PING over Tor v3 circuit @ $timestamp"
        )
    }

    private fun appendP2PLog(
        direction: P2PDirection,
        status: P2PStatus,
        peer: String,
        message: String
    ) {
        val entry = P2PTestLogEntry(
            id = ++logSequence,
            timestamp = formatTime(System.currentTimeMillis()),
            direction = direction,
            status = status,
            peer = peer,
            message = message
        )
        _uiState.update { state ->
            state.copy(p2pLogs = (listOf(entry) + state.p2pLogs).take(30))
        }
    }

    private fun formatTime(epochMs: Long): String {
        return SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(epochMs))
    }
}
