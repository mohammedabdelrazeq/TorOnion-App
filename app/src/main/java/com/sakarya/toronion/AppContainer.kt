package com.sakarya.toronion

import android.content.Context
import com.sakarya.toronion.crypto.E2EESessionManager
import com.sakarya.toronion.data.local.VaultRepository
import com.sakarya.toronion.queue.MessageQueueManager
import com.sakarya.toronion.tor.TorCircuitRefresher
import com.sakarya.toronion.tor.TorControlClient
import com.sakarya.toronion.tor.TorP2PTransport
import com.sakarya.toronion.tor.TorStateHolder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob

/**
 * Application-scoped dependency container shared across [com.sakarya.toronion.tor.TorManagerService]
 * and the Jetpack Compose UI/ViewModels.
 *
 * Ensures the embedded Tor service, E2EE session manager, Store-and-Forward queue worker, and UI
 * all operate on the exact same unlocked [VaultRepository] instance and reactive Tor state flows.
 */
class AppContainer(context: Context) {
    private val appContext = context.applicationContext
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var activeControlClient: TorControlClient? = null

    val vaultRepository: VaultRepository = VaultRepository(appContext)
    val e2eeSessionManager: E2EESessionManager = E2EESessionManager(vaultRepository)
    val torStateHolder: TorStateHolder = TorStateHolder()
    val torP2PTransport: TorP2PTransport = TorP2PTransport(
        vaultStore = vaultRepository,
        torStateHolder = torStateHolder,
        e2eeSessionManager = e2eeSessionManager
    )

    val torCircuitRefresher: TorCircuitRefresher = TorCircuitRefresher { minIntervalMs ->
        activeControlClient?.signalNewNymIfAllowed(minIntervalMs) ?: false
    }

    val messageQueueManager: MessageQueueManager = MessageQueueManager(
        vaultStore = vaultRepository,
        torStateHolder = torStateHolder,
        e2eeSessionManager = e2eeSessionManager,
        torP2PTransport = torP2PTransport,
        torCircuitRefresher = torCircuitRefresher
    ).also { it.start(appScope) }

    fun attachControlClient(client: TorControlClient) {
        activeControlClient = client
    }

    fun detachControlClient(client: TorControlClient) {
        if (activeControlClient === client) {
            activeControlClient = null
        }
    }
}
