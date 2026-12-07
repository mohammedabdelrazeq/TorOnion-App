package com.sakarya.toronion.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.sakarya.toronion.TorOnionApplication
import com.sakarya.toronion.data.local.ContactEntity
import com.sakarya.toronion.data.local.IdentityEntity
import com.sakarya.toronion.data.local.MessageEntity
import com.sakarya.toronion.data.local.PendingQueueEntity
import com.sakarya.toronion.data.local.RatchetSessionEntity
import com.sakarya.toronion.tor.TorState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class MainTab { CHATS, QUEUE, NETWORK }

data class ContactChatSummary(
    val onionAddress: String,
    val alias: String,
    val lastMessagePreview: String?,
    val lastMessageTimestamp: Long?,
    val hasE2EESession: Boolean,
    val pendingCount: Int
)

data class MessengerUiState(
    val selectedTab: MainTab = MainTab.CHATS,
    val activePeerOnion: String? = null,
    val activePeerAlias: String? = null,
    val displayName: String = IdentityEntity.DEFAULT_DISPLAY_NAME,
    val ownOnionAddress: String? = null,
    val torState: TorState = TorState.Stopped,
    val contacts: List<ContactChatSummary> = emptyList(),
    val activeChatMessages: List<MessageEntity> = emptyList(),
    val activePeerSession: RatchetSessionEntity? = null,
    val activePeerPendingByUuid: Map<String, PendingQueueEntity> = emptyMap(),
    val pendingItems: List<PendingQueueEntity> = emptyList(),
    val pendingCount: Int = 0,
    val inFlightMessageUuid: String? = null,
    val cryptoInspectorEnabled: Boolean = false,
    val actionError: String? = null
)

/**
 * Month 3 — Batch 3 ViewModel driving the E2EE Messenger UI (Chats, 1-to-1 Chat, Crypto Inspector,
 * Safety Number dialog, and live Store-and-Forward Pending Queue monitor).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class MessengerViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as TorOnionApplication
    private val container = app.appContainer
    private val vaultRepository = container.vaultRepository
    private val torStateHolder = container.torStateHolder
    private val messageQueueManager = container.messageQueueManager

    private val selectedPeerFlow = MutableStateFlow<String?>(null)

    private val _uiState = MutableStateFlow(
        MessengerUiState(
            ownOnionAddress = torStateHolder.onionAddress.value,
            torState = torStateHolder.torState.value
        )
    )
    val uiState: StateFlow<MessengerUiState> = _uiState.asStateFlow()

    init {
        observeVaultAndTorState()
        observeContactsAndQueue()
        observeActiveChat()
    }

    private fun observeVaultAndTorState() {
        viewModelScope.launch {
            vaultRepository.isUnlocked.collect { unlocked ->
                if (!unlocked) {
                    selectedPeerFlow.value = null
                    _uiState.update {
                        it.copy(
                            activePeerOnion = null,
                            activePeerAlias = null,
                            displayName = IdentityEntity.DEFAULT_DISPLAY_NAME,
                            ownOnionAddress = null,
                            contacts = emptyList(),
                            activeChatMessages = emptyList(),
                            activePeerSession = null,
                            activePeerPendingByUuid = emptyMap(),
                            pendingItems = emptyList(),
                            pendingCount = 0,
                            actionError = null
                        )
                    }
                }
            }
        }

        viewModelScope.launch {
            vaultRepository.observeIdentity().collect { identity ->
                val liveOnion = torStateHolder.onionAddress.value
                    ?.takeIf { com.sakarya.toronion.tor.TorControlClient.isValidOnionAddress(it) }
                val persistedOnion = identity?.onionAddress
                    ?.takeIf { com.sakarya.toronion.tor.TorControlClient.isValidOnionAddress(it) }
                val cleanName = identity?.displayName
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() }
                    ?: IdentityEntity.DEFAULT_DISPLAY_NAME

                _uiState.update { state ->
                    state.copy(
                        displayName = cleanName,
                        ownOnionAddress = liveOnion ?: persistedOnion
                    )
                }
            }
        }

        viewModelScope.launch {
            torStateHolder.torState.collect { torState ->
                _uiState.update { it.copy(torState = torState) }
            }
        }

        viewModelScope.launch {
            messageQueueManager.inFlightMessageUuid.collect { inFlightUuid ->
                _uiState.update { it.copy(inFlightMessageUuid = inFlightUuid) }
            }
        }

        viewModelScope.launch {
            torStateHolder.onionAddress.collect { liveOnion ->
                if (liveOnion != null && com.sakarya.toronion.tor.TorControlClient.isValidOnionAddress(liveOnion)) {
                    _uiState.update { it.copy(ownOnionAddress = liveOnion) }
                } else if (vaultRepository.isUnlocked.value) {
                    val saved = runCatching {
                        vaultRepository.getOnionIdentity()?.onionAddress
                            ?.takeIf { com.sakarya.toronion.tor.TorControlClient.isValidOnionAddress(it) }
                    }.getOrNull()
                    _uiState.update { it.copy(ownOnionAddress = saved) }
                } else {
                    _uiState.update { it.copy(ownOnionAddress = null) }
                }
            }
        }
    }

    private fun observeContactsAndQueue() {
        viewModelScope.launch {
            combine(
                vaultRepository.observeContacts(),
                vaultRepository.observeAllMessages(),
                vaultRepository.observePendingQueue(),
                vaultRepository.observeAllRatchetSessions()
            ) { contacts, allMessages, pendingItems, sessions ->
                val sessionPeers = sessions.map { it.peerOnionAddress }.toSet()
                val latestByPeer = HashMap<String, MessageEntity>()
                for (msg in allMessages) {
                    // allMessages is already ordered by timestamp DESC, id DESC
                    if (!latestByPeer.containsKey(msg.peerOnionAddress)) {
                        latestByPeer[msg.peerOnionAddress] = msg
                    }
                }
                val pendingCountByPeer = pendingItems.groupingBy { it.peerOnionAddress }.eachCount()

                val summaries = contacts.map { contact ->
                    val latest = latestByPeer[contact.onionAddress]
                    ContactChatSummary(
                        onionAddress = contact.onionAddress,
                        alias = contact.alias,
                        lastMessagePreview = latest?.content,
                        lastMessageTimestamp = latest?.timestamp ?: contact.addedAt,
                        hasE2EESession = sessionPeers.contains(contact.onionAddress),
                        pendingCount = pendingCountByPeer[contact.onionAddress] ?: 0
                    )
                }.sortedByDescending { it.lastMessageTimestamp ?: 0L }

                Triple(summaries, pendingItems, contacts)
            }.collect { (summaries, pendingItems, rawContacts) ->
                val currentPeer = selectedPeerFlow.value
                val currentAlias = currentPeer?.let { peer ->
                    rawContacts.firstOrNull { it.onionAddress == peer }?.alias ?: peer.take(12)
                }
                val activePendingMap = if (currentPeer != null) {
                    pendingItems
                        .filter { it.peerOnionAddress == currentPeer }
                        .associateBy { it.messageUuid }
                } else {
                    emptyMap()
                }
                _uiState.update { state ->
                    state.copy(
                        contacts = summaries,
                        pendingItems = pendingItems,
                        pendingCount = pendingItems.size,
                        activePeerAlias = currentAlias,
                        activePeerPendingByUuid = activePendingMap
                    )
                }
            }
        }
    }

    private fun observeActiveChat() {
        viewModelScope.launch {
            selectedPeerFlow.flatMapLatest { peer ->
                if (peer == null) {
                    flowOf(Pair(emptyList<MessageEntity>(), null as RatchetSessionEntity?))
                } else {
                    combine(
                        vaultRepository.observeMessagesForPeer(peer),
                        vaultRepository.observeRatchetSession(peer)
                    ) { messages, session ->
                        messages to session
                    }
                }
            }.collect { (messages, session) ->
                _uiState.update { state ->
                    state.copy(
                        activeChatMessages = messages,
                        activePeerSession = session
                    )
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // UI Actions
    // -------------------------------------------------------------------------

    fun selectTab(tab: MainTab) {
        _uiState.update { it.copy(selectedTab = tab) }
    }

    fun openChat(peerOnion: String) {
        val alias = _uiState.value.contacts.firstOrNull { it.onionAddress == peerOnion }?.alias
            ?: peerOnion.take(12)
        val pendingForPeer = _uiState.value.pendingItems
            .filter { it.peerOnionAddress == peerOnion }
            .associateBy { it.messageUuid }
        selectedPeerFlow.value = peerOnion
        _uiState.update {
            it.copy(
                activePeerOnion = peerOnion,
                activePeerAlias = alias,
                activePeerPendingByUuid = pendingForPeer
            )
        }
    }

    fun closeChat() {
        selectedPeerFlow.value = null
        _uiState.update {
            it.copy(
                activePeerOnion = null,
                activePeerAlias = null,
                activeChatMessages = emptyList(),
                activePeerSession = null,
                activePeerPendingByUuid = emptyMap()
            )
        }
    }

    fun addContact(
        alias: String,
        onion: String,
        openImmediately: Boolean = true,
        onResult: (Result<ContactEntity>) -> Unit = {}
    ) {
        viewModelScope.launch(Dispatchers.IO) {
            val result = vaultRepository.addContact(onionAddress = onion, alias = alias)
            result.onSuccess { saved ->
                if (openImmediately) {
                    openChat(saved.onionAddress)
                }
            }.onFailure { err ->
                _uiState.update { it.copy(actionError = err.message) }
            }
            onResult(result)
        }
    }

    fun renameContact(peerOnion: String, newAlias: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = vaultRepository.renameContact(onionAddress = peerOnion, newAlias = newAlias)
            res.onFailure { err ->
                _uiState.update { it.copy(actionError = err.message ?: "Failed to rename contact.") }
            }
        }
    }

    fun deleteContact(peerOnion: String) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                vaultRepository.deleteContact(peerOnion)
            }
            if (selectedPeerFlow.value == peerOnion) {
                closeChat()
            }
        }
    }

    fun sendMessage(peerOnion: String, text: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = messageQueueManager.enqueueMessage(peerOnion = peerOnion, plaintext = text)
            res.onFailure { err ->
                _uiState.update { it.copy(actionError = err.message ?: "Failed to queue message.") }
            }
        }
    }

    fun retryMessage(messageUuid: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = messageQueueManager.retryMessage(messageUuid)
            res.onFailure { err ->
                _uiState.update { it.copy(actionError = err.message ?: "Failed to retry message.") }
            }
        }
    }

    fun flushQueueNow() {
        viewModelScope.launch(Dispatchers.IO) {
            messageQueueManager.flushAllPendingNow()
        }
    }

    fun toggleCryptoInspector() {
        _uiState.update { it.copy(cryptoInspectorEnabled = !it.cryptoInspectorEnabled) }
    }

    fun updateDisplayName(name: String) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                vaultRepository.updateDisplayName(name)
            }.onFailure { err ->
                _uiState.update { it.copy(actionError = err.message ?: "Failed to update display name.") }
            }
        }
    }

    fun clearActionError() {
        _uiState.update { it.copy(actionError = null) }
    }
}
