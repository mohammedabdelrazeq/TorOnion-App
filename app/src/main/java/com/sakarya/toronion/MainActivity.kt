package com.sakarya.toronion

import android.graphics.Color
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.sakarya.toronion.ui.MainShellScreen
import com.sakarya.toronion.ui.MessengerViewModel
import com.sakarya.toronion.ui.Month2ViewModel
import com.sakarya.toronion.ui.VaultAuthScreen
import com.sakarya.toronion.ui.theme.ToronionTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
        )
        setContent {
            ToronionTheme {
                TorOnionApp()
            }
        }
    }
}

@Composable
private fun TorOnionApp(
    month2ViewModel: Month2ViewModel = viewModel(),
    messengerViewModel: MessengerViewModel = viewModel()
) {
    val month2State by month2ViewModel.uiState.collectAsStateWithLifecycle()
    val messengerState by messengerViewModel.uiState.collectAsStateWithLifecycle()

    if (!month2State.isUnlocked) {
        VaultAuthScreen(
            uiState = month2State,
            onCreateVault = month2ViewModel::createVault,
            onUnlockVault = month2ViewModel::unlockVault,
            onClearError = month2ViewModel::clearAuthError
        )
    } else {
        MainShellScreen(
            messengerState = messengerState,
            month2State = month2State,
            onSelectTab = messengerViewModel::selectTab,
            onOpenChat = messengerViewModel::openChat,
            onCloseChat = messengerViewModel::closeChat,
            onAddContact = { alias, onion, openNow ->
                messengerViewModel.addContact(alias, onion, openNow)
            },
            onRenameContact = messengerViewModel::renameContact,
            onDeleteContact = messengerViewModel::deleteContact,
            onUpdateDisplayName = messengerViewModel::updateDisplayName,
            onSendEncryptedMessage = messengerViewModel::sendMessage,
            onRetryMessage = messengerViewModel::retryMessage,
            onFlushQueueNow = messengerViewModel::flushQueueNow,
            onToggleCryptoInspector = messengerViewModel::toggleCryptoInspector,
            onWriteTestRecord = month2ViewModel::writeTestRecord,
            onLockVault = month2ViewModel::lockVault,
            onStartTor = month2ViewModel::startTor,
            onStopTor = month2ViewModel::stopTor,
            onSendLegacyP2P = month2ViewModel::sendP2PTestMessage,
            onSelfPing = month2ViewModel::sendSelfPing
        )
    }
}
