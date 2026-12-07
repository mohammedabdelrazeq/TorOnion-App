package com.sakarya.toronion.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.sakarya.toronion.data.local.VaultRepository
import com.sakarya.toronion.tor.TorState
import com.sakarya.toronion.ui.theme.InitialAvatar
import com.sakarya.toronion.ui.theme.PrivacyColors
import com.sakarya.toronion.ui.theme.TorOnionIcons

/**
 * Post-unlock Application Shell hosting the 3-tab E2EE Messenger (Chats, Queue, Network),
 * the Identity & Share ID bottom sheet, and the full-screen 1-to-1 [ChatScreen].
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainShellScreen(
    messengerState: MessengerUiState,
    month2State: Month2UiState,
    onSelectTab: (MainTab) -> Unit,
    onOpenChat: (peerOnion: String) -> Unit,
    onCloseChat: () -> Unit,
    onAddContact: (alias: String, onion: String, openImmediately: Boolean) -> Unit,
    onRenameContact: (peerOnion: String, newAlias: String) -> Unit,
    onDeleteContact: (peerOnion: String) -> Unit,
    onUpdateDisplayName: (String) -> Unit,
    onSendEncryptedMessage: (peerOnion: String, text: String) -> Unit,
    onRetryMessage: (messageUuid: String) -> Unit,
    onFlushQueueNow: () -> Unit,
    onToggleCryptoInspector: () -> Unit,
    onWriteTestRecord: () -> Unit,
    onLockVault: () -> Unit,
    onStartTor: () -> Unit,
    onStopTor: () -> Unit,
    onSendLegacyP2P: (targetOnion: String, text: String) -> Unit,
    onSelfPing: () -> Unit,
    modifier: Modifier = Modifier
) {
    val activePeer = messengerState.activePeerOnion
    if (activePeer != null) {
        ChatScreen(
            peerOnion = activePeer,
            peerAlias = messengerState.activePeerAlias ?: activePeer.take(12),
            torState = messengerState.torState,
            messages = messengerState.activeChatMessages,
            session = messengerState.activePeerSession,
            pendingByUuid = messengerState.activePeerPendingByUuid,
            cryptoInspectorEnabled = messengerState.cryptoInspectorEnabled,
            onBack = onCloseChat,
            onSendMessage = { text -> onSendEncryptedMessage(activePeer, text) },
            onRetryMessage = onRetryMessage,
            onToggleCryptoInspector = onToggleCryptoInspector,
            onRenameContact = { newAlias -> onRenameContact(activePeer, newAlias) },
            modifier = modifier
        )
        return
    }

    val context = LocalContext.current
    var showIdentitySheet by rememberSaveable { mutableStateOf(false) }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        onStartTor()
    }

    val startTorWithPermissionCheck = {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (granted) {
                onStartTor()
            } else {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        } else {
            onStartTor()
        }
    }

    val navItemColors = NavigationBarItemDefaults.colors(
        selectedIconColor = PrivacyColors.Teal,
        selectedTextColor = PrivacyColors.Teal,
        indicatorColor = PrivacyColors.TealContainer,
        unselectedIconColor = PrivacyColors.Slate500,
        unselectedTextColor = PrivacyColors.Slate500
    )

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = PrivacyColors.White,
        topBar = {
            MessengerTopBar(
                displayName = messengerState.displayName,
                ownOnionAddress = messengerState.ownOnionAddress,
                torState = messengerState.torState,
                onOpenIdentity = { showIdentitySheet = true },
                onStartTor = startTorWithPermissionCheck,
                onStopTor = onStopTor,
                onLockVault = onLockVault
            )
        },
        bottomBar = {
            Column {
                HorizontalDivider(thickness = 1.dp, color = PrivacyColors.Divider)
                NavigationBar(
                    containerColor = PrivacyColors.White,
                    tonalElevation = 0.dp
                ) {
                    NavigationBarItem(
                        selected = messengerState.selectedTab == MainTab.CHATS,
                        onClick = { onSelectTab(MainTab.CHATS) },
                        colors = navItemColors,
                        icon = {
                            Icon(
                                imageVector = TorOnionIcons.ChatBubble,
                                contentDescription = "Chats",
                                modifier = Modifier.size(22.dp)
                            )
                        },
                        label = {
                            Text(
                                text = "Chats",
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                    )

                    NavigationBarItem(
                        selected = messengerState.selectedTab == MainTab.QUEUE,
                        onClick = { onSelectTab(MainTab.QUEUE) },
                        colors = navItemColors,
                        icon = {
                            BadgedBox(
                                badge = {
                                    if (messengerState.pendingCount > 0) {
                                        Badge(
                                            containerColor = PrivacyColors.Amber,
                                            contentColor = PrivacyColors.White
                                        ) {
                                            Text("${messengerState.pendingCount}")
                                        }
                                    }
                                }
                            ) {
                                Icon(
                                    imageVector = TorOnionIcons.ClockQueue,
                                    contentDescription = "Queue",
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                        },
                        label = {
                            Text(
                                text = "Queue",
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                    )

                    NavigationBarItem(
                        selected = messengerState.selectedTab == MainTab.NETWORK,
                        onClick = { onSelectTab(MainTab.NETWORK) },
                        colors = navItemColors,
                        icon = {
                            Icon(
                                imageVector = TorOnionIcons.GlobeNetwork,
                                contentDescription = "Network",
                                modifier = Modifier.size(22.dp)
                            )
                        },
                        label = {
                            Text(
                                text = "Network",
                                style = MaterialTheme.typography.labelMedium
                            )
                        }
                    )
                }
            }
        }
    ) { innerPadding ->
        when (messengerState.selectedTab) {
            MainTab.CHATS -> ChatsScreen(
                uiState = messengerState,
                onOpenChat = onOpenChat,
                onAddContact = onAddContact,
                onRenameContact = onRenameContact,
                onDeleteContact = onDeleteContact,
                onOpenIdentity = { showIdentitySheet = true },
                modifier = Modifier.padding(innerPadding)
            )

            MainTab.QUEUE -> QueueScreen(
                pendingItems = messengerState.pendingItems,
                inFlightMessageUuid = messengerState.inFlightMessageUuid,
                onFlushQueueNow = onFlushQueueNow,
                onRetryMessage = onRetryMessage,
                modifier = Modifier.padding(innerPadding)
            )

            MainTab.NETWORK -> DashboardScreen(
                uiState = month2State,
                onWriteTestRecord = onWriteTestRecord,
                onLockVault = onLockVault,
                onStartTor = onStartTor,
                onStopTor = onStopTor,
                onSendP2PMessage = onSendLegacyP2P,
                onSelfPing = onSelfPing,
                showTopBar = false,
                modifier = Modifier.padding(innerPadding)
            )
        }
    }

    if (showIdentitySheet) {
        IdentityBottomSheet(
            displayName = messengerState.displayName,
            ownOnionAddress = messengerState.ownOnionAddress,
            torState = messengerState.torState,
            onSaveDisplayName = { updated ->
                onUpdateDisplayName(updated)
                showIdentitySheet = false
            },
            onCopyOnion = { address -> copyOnionToClipboard(context, address) },
            onStartTor = startTorWithPermissionCheck,
            onDismiss = { showIdentitySheet = false }
        )
    }
}

@Composable
private fun MessengerTopBar(
    displayName: String,
    ownOnionAddress: String?,
    torState: TorState,
    onOpenIdentity: () -> Unit,
    onStartTor: () -> Unit,
    onStopTor: () -> Unit,
    onLockVault: () -> Unit
) {
    val isRunning = torState !is TorState.Stopped && torState !is TorState.Error
    val (pillLabel, dotColor, pillBg, pillText) = when (torState) {
        is TorState.Ready -> TorPillStyle(
            label = "Online",
            dotColor = PrivacyColors.Emerald,
            bg = PrivacyColors.EmeraldSoft,
            text = PrivacyColors.EmeraldDark
        )
        is TorState.Bootstrapping -> TorPillStyle(
            label = "${torState.progress}%",
            dotColor = PrivacyColors.Amber,
            bg = PrivacyColors.AmberSoft,
            text = PrivacyColors.AmberDark
        )
        is TorState.Starting -> TorPillStyle(
            label = "Starting",
            dotColor = PrivacyColors.Amber,
            bg = PrivacyColors.AmberSoft,
            text = PrivacyColors.AmberDark
        )
        is TorState.Error -> TorPillStyle(
            label = "Error",
            dotColor = PrivacyColors.Crimson,
            bg = PrivacyColors.CrimsonSoft,
            text = PrivacyColors.CrimsonDark
        )
        is TorState.Stopped -> TorPillStyle(
            label = "Offline",
            dotColor = PrivacyColors.Slate400,
            bg = PrivacyColors.SoftSurface,
            text = PrivacyColors.Slate700
        )
    }

    Surface(
        color = PrivacyColors.White,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.statusBarsPadding()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 16.dp, end = 8.dp, top = 10.dp, bottom = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(onClick = onOpenIdentity)
                        .padding(vertical = 2.dp, horizontal = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    InitialAvatar(
                        name = displayName,
                        colorSeed = ownOnionAddress ?: displayName,
                        size = 36.dp
                    )
                    Column {
                        Text(
                            text = displayName.ifBlank { "TorOnion" },
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = PrivacyColors.Slate900,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "Tap for ID",
                            style = MaterialTheme.typography.labelSmall,
                            color = PrivacyColors.Slate500
                        )
                    }
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Surface(
                        color = pillBg,
                        shape = RoundedCornerShape(50),
                        border = BorderStroke(1.dp, dotColor.copy(alpha = 0.25f)),
                        modifier = Modifier
                            .clip(RoundedCornerShape(50))
                            .clickable(onClick = if (isRunning) onStopTor else onStartTor)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(dotColor)
                            )
                            Text(
                                text = pillLabel,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = pillText
                            )
                        }
                    }

                    IconButton(onClick = onLockVault) {
                        Icon(
                            imageVector = TorOnionIcons.Lock,
                            contentDescription = "Lock Vault",
                            tint = PrivacyColors.Slate500,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
            }
            HorizontalDivider(thickness = 1.dp, color = PrivacyColors.Divider)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun IdentityBottomSheet(
    displayName: String,
    ownOnionAddress: String?,
    torState: TorState,
    onSaveDisplayName: (String) -> Unit,
    onCopyOnion: (String) -> Unit,
    onStartTor: () -> Unit,
    onDismiss: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var editedName by rememberSaveable(displayName) { mutableStateOf(displayName) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = PrivacyColors.White,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                InitialAvatar(
                    name = editedName.ifBlank { displayName },
                    colorSeed = ownOnionAddress ?: displayName,
                    size = 48.dp
                )
                Column {
                    Text(
                        text = "My Identity & Share ID",
                        style = MaterialTheme.typography.titleLarge,
                        color = PrivacyColors.Slate900
                    )
                    Text(
                        text = "Tor v3 Onion Service • Local Encrypted Profile",
                        style = MaterialTheme.typography.bodySmall,
                        color = PrivacyColors.Slate500
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = editedName,
                    onValueChange = { input ->
                        if (input.length <= VaultRepository.MAX_DISPLAY_NAME_LENGTH) {
                            editedName = input
                        }
                    },
                    modifier = Modifier.weight(1f),
                    label = { Text("Display Name") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = PrivacyColors.Teal,
                        unfocusedBorderColor = PrivacyColors.Divider,
                        cursorColor = PrivacyColors.Teal,
                        focusedLabelColor = PrivacyColors.Teal
                    )
                )
                Button(
                    onClick = { onSaveDisplayName(editedName) },
                    modifier = Modifier.height(52.dp),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = PrivacyColors.Teal,
                        contentColor = PrivacyColors.White
                    )
                ) {
                    Text("Save")
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = PrivacyColors.SoftSurface,
                border = BorderStroke(1.dp, PrivacyColors.Divider)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "Your Tor v3 Address",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = PrivacyColors.Slate700
                    )

                    if (ownOnionAddress != null) {
                        SelectionContainer {
                            Text(
                                text = ownOnionAddress,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = PrivacyColors.Slate900
                            )
                        }
                        Button(
                            onClick = { onCopyOnion(ownOnionAddress) },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = PrivacyColors.Slate900,
                                contentColor = PrivacyColors.White
                            )
                        ) {
                            Icon(
                                imageVector = TorOnionIcons.Copy,
                                contentDescription = null,
                                modifier = Modifier.size(17.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Copy Address")
                        }
                    } else {
                        Text(
                            text = if (torState is TorState.Stopped || torState is TorState.Error) {
                                "Connect to Tor to generate or restore your permanent 56-character v3 address."
                            } else {
                                "Initializing Tor v3 Onion Service..."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = PrivacyColors.Slate500
                        )
                        if (torState is TorState.Stopped || torState is TorState.Error) {
                            OutlinedButton(
                                onClick = onStartTor,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, PrivacyColors.Teal)
                            ) {
                                Text("Connect to Tor", color = PrivacyColors.Teal)
                            }
                        }
                    }
                }
            }
        }
    }
}

private data class TorPillStyle(
    val label: String,
    val dotColor: Color,
    val bg: Color,
    val text: Color
)
