package com.sakarya.toronion.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.sakarya.toronion.data.local.MessageEntity
import com.sakarya.toronion.data.local.MessageStatus
import com.sakarya.toronion.data.local.PendingQueueEntity
import com.sakarya.toronion.data.local.RatchetSessionEntity
import com.sakarya.toronion.queue.BackoffCalculator
import com.sakarya.toronion.tor.TorState
import com.sakarya.toronion.ui.theme.InitialAvatar
import com.sakarya.toronion.ui.theme.PrivacyColors
import com.sakarya.toronion.ui.theme.TorOnionIcons
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 1-to-1 End-to-End Encrypted Chat Screen with Safety Number verification modal,
 * live Double Ratchet counters, optional Crypto Inspector overlay, and offline queuing.
 */
@Composable
fun ChatScreen(
    peerOnion: String,
    peerAlias: String,
    torState: TorState,
    messages: List<MessageEntity>,
    session: RatchetSessionEntity?,
    pendingByUuid: Map<String, PendingQueueEntity>,
    cryptoInspectorEnabled: Boolean,
    onBack: () -> Unit,
    onSendMessage: (text: String) -> Unit,
    onRetryMessage: (messageUuid: String) -> Unit,
    onToggleCryptoInspector: () -> Unit,
    onRenameContact: (newAlias: String) -> Unit = {},
    modifier: Modifier = Modifier
) {
    BackHandler(onBack = onBack)

    var draft by rememberSaveable(peerOnion) { mutableStateOf("") }
    var showSafetyDialog by rememberSaveable { mutableStateOf(false) }
    var showRenameDialog by rememberSaveable { mutableStateOf(false) }
    val listState = rememberLazyListState()

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.lastIndex)
        }
    }

    val isTorReady = torState is TorState.Ready

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = PrivacyColors.White,
        topBar = {
            ChatTopBar(
                peerAlias = peerAlias,
                peerOnion = peerOnion,
                isTorReady = isTorReady,
                hasSession = session != null,
                cryptoInspectorEnabled = cryptoInspectorEnabled,
                onBack = onBack,
                onRequestRename = { showRenameDialog = true },
                onOpenSafety = { showSafetyDialog = true },
                onToggleInspector = onToggleCryptoInspector
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .imePadding()
                .navigationBarsPadding()
        ) {
            if (messages.isEmpty()) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(horizontal = 32.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Surface(
                            shape = CircleShape,
                            color = PrivacyColors.TealContainer,
                            modifier = Modifier.size(52.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = TorOnionIcons.ShieldCheck,
                                    contentDescription = null,
                                    tint = PrivacyColors.Teal,
                                    modifier = Modifier.size(26.dp)
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "End-to-end encrypted",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = PrivacyColors.Slate900
                        )
                        Text(
                            text = "Messages are encrypted directly between you and $peerAlias over Tor v3 with no central servers.",
                            style = MaterialTheme.typography.bodySmall,
                            color = PrivacyColors.Slate500,
                            textAlign = TextAlign.Center
                        )
                    }
                }
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(
                        items = messages,
                        key = { it.id }
                    ) { msg ->
                        val pendingInfo = msg.messageUuid
                            .takeIf { it.isNotEmpty() }
                            ?.let { pendingByUuid[it] }
                        ChatMessageBubble(
                            message = msg,
                            pendingInfo = pendingInfo,
                            showCryptoInspector = cryptoInspectorEnabled,
                            onRetry = {
                                if (msg.messageUuid.isNotEmpty()) {
                                    onRetryMessage(msg.messageUuid)
                                }
                            }
                        )
                    }
                }
            }

            HorizontalDivider(thickness = 1.dp, color = PrivacyColors.Divider)

            ChatBottomComposer(
                draft = draft,
                onDraftChange = { draft = it },
                onSend = {
                    val trimmed = draft.trim()
                    if (trimmed.isNotEmpty()) {
                        onSendMessage(trimmed)
                        draft = ""
                    }
                }
            )
        }
    }

    if (showSafetyDialog) {
        SafetyNumberDialog(
            peerAlias = peerAlias,
            peerOnion = peerOnion,
            session = session,
            onEditName = {
                showSafetyDialog = false
                showRenameDialog = true
            },
            onDismiss = { showSafetyDialog = false }
        )
    }

    if (showRenameDialog) {
        RenameContactDialog(
            currentAlias = peerAlias,
            peerOnion = peerOnion,
            onDismiss = { showRenameDialog = false },
            onConfirm = { newAlias ->
                showRenameDialog = false
                onRenameContact(newAlias)
            }
        )
    }
}

@Composable
private fun ChatTopBar(
    peerAlias: String,
    peerOnion: String,
    isTorReady: Boolean,
    hasSession: Boolean,
    cryptoInspectorEnabled: Boolean,
    onBack: () -> Unit,
    onRequestRename: () -> Unit,
    onOpenSafety: () -> Unit,
    onToggleInspector: () -> Unit
) {
    Surface(
        color = PrivacyColors.White,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.statusBarsPadding()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 4.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = TorOnionIcons.ArrowBack,
                            contentDescription = "Back",
                            tint = PrivacyColors.Slate900,
                            modifier = Modifier.size(22.dp)
                        )
                    }

                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(10.dp))
                            .clickable(onClick = onRequestRename)
                            .padding(horizontal = 4.dp, vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        InitialAvatar(
                            name = peerAlias,
                            colorSeed = peerOnion,
                            size = 36.dp
                        )

                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = peerAlias,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = PrivacyColors.Slate900,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(5.dp)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(6.dp)
                                        .clip(CircleShape)
                                        .background(
                                            if (isTorReady) PrivacyColors.Emerald else PrivacyColors.Amber
                                        )
                                )
                                Text(
                                    text = if (isTorReady) {
                                        "Encrypted • Tor v3"
                                    } else {
                                        "Offline — messages will queue"
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (isTorReady) PrivacyColors.Slate500 else PrivacyColors.AmberDark,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    IconButton(onClick = onOpenSafety) {
                        Icon(
                            imageVector = TorOnionIcons.ShieldCheck,
                            contentDescription = "Encryption & Safety Number",
                            tint = if (hasSession) PrivacyColors.Emerald else PrivacyColors.Slate500,
                            modifier = Modifier.size(22.dp)
                        )
                    }

                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (cryptoInspectorEnabled) PrivacyColors.TealContainer else Color.Transparent
                    ) {
                        IconButton(
                            onClick = onToggleInspector,
                            modifier = Modifier.size(38.dp)
                        ) {
                            Icon(
                                imageVector = TorOnionIcons.Terminal,
                                contentDescription = if (cryptoInspectorEnabled) {
                                    "Disable Crypto Inspector"
                                } else {
                                    "Enable Crypto Inspector"
                                },
                                tint = if (cryptoInspectorEnabled) PrivacyColors.Teal else PrivacyColors.Slate500,
                                modifier = Modifier.size(20.dp)
                            )
                        }
                    }
                }
            }
            HorizontalDivider(thickness = 1.dp, color = PrivacyColors.Divider)
        }
    }
}

@Composable
private fun ChatBottomComposer(
    draft: String,
    onDraftChange: (String) -> Unit,
    onSend: () -> Unit
) {
    val canSend = draft.isNotBlank()

    Surface(
        color = PrivacyColors.White,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.Bottom,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Surface(
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(24.dp),
                color = PrivacyColors.SoftSurface,
                border = BorderStroke(1.dp, PrivacyColors.Divider)
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 11.dp),
                    contentAlignment = Alignment.CenterStart
                ) {
                    if (draft.isEmpty()) {
                        Text(
                            text = "Message",
                            style = MaterialTheme.typography.bodyLarge,
                            color = PrivacyColors.Slate400
                        )
                    }
                    BasicTextField(
                        value = draft,
                        onValueChange = onDraftChange,
                        modifier = Modifier.fillMaxWidth(),
                        textStyle = MaterialTheme.typography.bodyLarge.copy(
                            color = PrivacyColors.Slate900
                        ),
                        cursorBrush = SolidColor(PrivacyColors.Teal),
                        maxLines = 4
                    )
                }
            }

            Surface(
                shape = CircleShape,
                color = if (canSend) PrivacyColors.Teal else PrivacyColors.Divider,
                modifier = Modifier
                    .size(44.dp)
                    .clip(CircleShape)
                    .clickable(enabled = canSend, onClick = onSend)
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = TorOnionIcons.Send,
                        contentDescription = "Send",
                        tint = if (canSend) PrivacyColors.White else PrivacyColors.Slate400,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun ChatMessageBubble(
    message: MessageEntity,
    pendingInfo: PendingQueueEntity?,
    showCryptoInspector: Boolean,
    onRetry: () -> Unit
) {
    val alignment = if (message.isOutgoing) Alignment.End else Alignment.Start
    val bubbleColor = if (message.isOutgoing) {
        PrivacyColors.Teal
    } else {
        PrivacyColors.IncomingBubble
    }
    val textColor = if (message.isOutgoing) {
        PrivacyColors.White
    } else {
        PrivacyColors.Slate900
    }
    val metaColor = if (message.isOutgoing) {
        PrivacyColors.White.copy(alpha = 0.78f)
    } else {
        PrivacyColors.Slate500
    }
    val shape = if (message.isOutgoing) {
        RoundedCornerShape(18.dp, 18.dp, 4.dp, 18.dp)
    } else {
        RoundedCornerShape(18.dp, 18.dp, 18.dp, 4.dp)
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = alignment
    ) {
        Surface(
            color = bubbleColor,
            shape = shape,
            modifier = Modifier.widthIn(min = 76.dp, max = 304.dp)
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 9.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Text(
                    text = message.content,
                    style = MaterialTheme.typography.bodyLarge,
                    color = textColor
                )

                if (showCryptoInspector && (message.ratchetNumber != null || message.ciphertextPreview != null)) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = if (message.isOutgoing) {
                            Color.Black.copy(alpha = 0.22f)
                        } else {
                            PrivacyColors.ConsoleBackground
                        }
                    ) {
                        Text(
                            text = "DR #${message.ratchetNumber ?: "-"} • CT: ${message.ciphertextPreview ?: "n/a"}",
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            color = if (message.isOutgoing) {
                                Color(0xFFA7F3D0)
                            } else {
                                PrivacyColors.ConsoleGreen
                            }
                        )
                    }
                }

                Row(
                    modifier = Modifier.align(Alignment.End),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = formatBubbleTime(message.timestamp),
                        style = MaterialTheme.typography.labelSmall,
                        fontSize = 10.5.sp,
                        color = metaColor
                    )

                    if (message.isOutgoing) {
                        when (message.status) {
                            MessageStatus.PENDING -> {
                                val retryLabel = if (pendingInfo != null && pendingInfo.retryCount > 0) {
                                    "⏱ Retry ${pendingInfo.retryCount}/${BackoffCalculator.MAX_RETRIES}"
                                } else {
                                    "⏱ Pending"
                                }
                                Text(
                                    text = retryLabel,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontSize = 10.5.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = Color(0xFFFDE68A)
                                )
                            }

                            MessageStatus.DELIVERED -> {
                                Text(
                                    text = "✓✓",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = Color(0xFFA7F3D0)
                                )
                            }

                            MessageStatus.FAILED -> {
                                Surface(
                                    shape = RoundedCornerShape(6.dp),
                                    color = PrivacyColors.CrimsonSoft,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(6.dp))
                                        .clickable(onClick = onRetry)
                                ) {
                                    Text(
                                        text = "! Retry",
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                        style = MaterialTheme.typography.labelSmall,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = PrivacyColors.CrimsonDark
                                    )
                                }
                            }

                            else -> {
                                Text(
                                    text = "✓",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontSize = 10.5.sp,
                                    color = metaColor
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SafetyNumberDialog(
    peerAlias: String,
    peerOnion: String,
    session: RatchetSessionEntity?,
    onEditName: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = PrivacyColors.White,
        shape = RoundedCornerShape(18.dp),
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Surface(
                    shape = CircleShape,
                    color = if (session != null) PrivacyColors.EmeraldSoft else PrivacyColors.SoftSurface,
                    modifier = Modifier.size(36.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = TorOnionIcons.ShieldCheck,
                            contentDescription = null,
                            tint = if (session != null) PrivacyColors.Emerald else PrivacyColors.Slate500,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
                Column {
                    Text(
                        text = "Encryption & Safety Number",
                        style = MaterialTheme.typography.titleMedium,
                        color = PrivacyColors.Slate900
                    )
                    Text(
                        text = peerAlias,
                        style = MaterialTheme.typography.bodySmall,
                        color = PrivacyColors.Slate500
                    )
                }
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = truncateOnion(peerOnion),
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = PrivacyColors.Slate500
                )

                if (session == null) {
                    SmallPillBadge(
                        text = "Pending First Message",
                        containerColor = PrivacyColors.AmberSoft,
                        contentColor = PrivacyColors.AmberDark
                    )
                    Text(
                        text = "A Noise_XX handshake and mutual Safety Number will be derived automatically when the first message is exchanged.",
                        style = MaterialTheme.typography.bodySmall,
                        color = PrivacyColors.Slate700
                    )
                } else {
                    SmallPillBadge(
                        text = "Noise_XX Verified",
                        containerColor = PrivacyColors.EmeraldSoft,
                        contentColor = PrivacyColors.EmeraldDark
                    )

                    Text(
                        text = "Compare this Safety Number with $peerAlias out-of-band:",
                        style = MaterialTheme.typography.bodySmall,
                        color = PrivacyColors.Slate700
                    )

                    val groups = session.safetyNumber.split("-")
                    val formattedSafety = if (groups.size == 8) {
                        groups.take(4).joinToString("   ") + "\n" + groups.drop(4).joinToString("   ")
                    } else {
                        session.safetyNumber
                    }

                    SelectionContainer {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            color = PrivacyColors.SoftSurface,
                            border = BorderStroke(1.dp, PrivacyColors.Divider)
                        ) {
                            Text(
                                text = formattedSafety,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(14.dp),
                                style = MaterialTheme.typography.bodyMedium,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = PrivacyColors.Slate900,
                                textAlign = TextAlign.Center,
                                lineHeight = 24.sp
                            )
                        }
                    }

                    HorizontalDivider(thickness = 1.dp, color = PrivacyColors.Divider)

                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = "Double Ratchet Counters",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = PrivacyColors.Slate700
                        )
                        Text(
                            text = "Ns: ${session.sendCount}   •   Nr: ${session.recvCount}   •   PN: ${session.previousSendCount}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = PrivacyColors.Slate900
                        )
                        Text(
                            text = "Peer Key: ${session.peerStaticPublicKeyBase64.take(22)}...",
                            style = MaterialTheme.typography.labelSmall,
                            fontFamily = FontFamily.Monospace,
                            color = PrivacyColors.Slate500
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text("Done", color = PrivacyColors.Teal, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onEditName) {
                Text("Edit Name", color = PrivacyColors.Slate700, fontWeight = FontWeight.Medium)
            }
        }
    )
}

private fun formatBubbleTime(epochMs: Long): String {
    return SimpleDateFormat("HH:mm", Locale.US).format(Date(epochMs))
}
