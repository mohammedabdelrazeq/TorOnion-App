package com.sakarya.toronion.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sakarya.toronion.data.local.VaultRepository
import com.sakarya.toronion.tor.TorP2PTransport
import com.sakarya.toronion.ui.theme.InitialAvatar
import com.sakarya.toronion.ui.theme.PrivacyColors
import com.sakarya.toronion.ui.theme.TorOnionIcons
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Tab 1 — Clean Messenger Inbox (Signal / WhatsApp / Briar caliber).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatsScreen(
    uiState: MessengerUiState,
    onOpenChat: (peerOnion: String) -> Unit,
    onAddContact: (alias: String, onion: String, openImmediately: Boolean) -> Unit,
    onRenameContact: (peerOnion: String, newAlias: String) -> Unit,
    onDeleteContact: (peerOnion: String) -> Unit,
    onOpenIdentity: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var showAddDialog by rememberSaveable { mutableStateOf(false) }
    var contactForOptions by remember { mutableStateOf<ContactChatSummary?>(null) }
    var pendingRenamePeer by remember { mutableStateOf<ContactChatSummary?>(null) }
    var pendingDeletePeer by remember { mutableStateOf<ContactChatSummary?>(null) }

    Box(modifier = modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(bottom = 88.dp)
        ) {
            item(key = "quick_id_strip") {
                QuickShareIdStrip(
                    ownOnionAddress = uiState.ownOnionAddress,
                    onOpenIdentity = onOpenIdentity,
                    onCopy = { address -> copyOnionToClipboard(context, address) }
                )
            }

            if (uiState.contacts.isEmpty()) {
                item(key = "empty_inbox") {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 32.dp, vertical = 64.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Surface(
                            shape = CircleShape,
                            color = PrivacyColors.TealContainer,
                            modifier = Modifier.size(56.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = TorOnionIcons.ChatBubble,
                                    contentDescription = null,
                                    tint = PrivacyColors.Teal,
                                    modifier = Modifier.size(26.dp)
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "No conversations yet",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = PrivacyColors.Slate900
                        )
                        Text(
                            text = "Tap + to add a contact using their Tor address and start an encrypted chat.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = PrivacyColors.Slate500,
                            textAlign = TextAlign.Center
                        )
                    }
                }
            } else {
                itemsIndexed(
                    items = uiState.contacts,
                    key = { _, item -> item.onionAddress }
                ) { index, contact ->
                    ContactInboxRow(
                        contact = contact,
                        onClick = { onOpenChat(contact.onionAddress) },
                        onLongClick = { contactForOptions = contact }
                    )
                    if (index < uiState.contacts.lastIndex) {
                        HorizontalDivider(
                            modifier = Modifier.padding(start = 74.dp, end = 16.dp),
                            thickness = 1.dp,
                            color = PrivacyColors.Divider
                        )
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = { showAddDialog = true },
            shape = RoundedCornerShape(16.dp),
            containerColor = PrivacyColors.Teal,
            contentColor = PrivacyColors.White,
            elevation = FloatingActionButtonDefaults.elevation(
                defaultElevation = 3.dp,
                pressedElevation = 6.dp
            ),
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(18.dp)
        ) {
            Icon(
                imageVector = TorOnionIcons.Add,
                contentDescription = "New Contact",
                modifier = Modifier.size(24.dp)
            )
        }
    }

    if (showAddDialog) {
        AddContactDialog(
            onDismiss = { showAddDialog = false },
            onPasteFromClipboard = { readClipboardText(context) },
            onConfirm = { alias, normalizedOnion ->
                showAddDialog = false
                onAddContact(alias, normalizedOnion, true)
            }
        )
    }

    contactForOptions?.let { target ->
        ContactOptionsBottomSheet(
            contact = target,
            onDismiss = { contactForOptions = null },
            onRenameClick = {
                contactForOptions = null
                pendingRenamePeer = target
            },
            onDeleteClick = {
                contactForOptions = null
                pendingDeletePeer = target
            }
        )
    }

    pendingRenamePeer?.let { target ->
        RenameContactDialog(
            currentAlias = target.alias,
            peerOnion = target.onionAddress,
            onDismiss = { pendingRenamePeer = null },
            onConfirm = { newAlias ->
                pendingRenamePeer = null
                onRenameContact(target.onionAddress, newAlias)
            }
        )
    }

    pendingDeletePeer?.let { target ->
        AlertDialog(
            onDismissRequest = { pendingDeletePeer = null },
            containerColor = PrivacyColors.White,
            title = {
                Text(
                    text = "Remove contact?",
                    color = PrivacyColors.Slate900
                )
            },
            text = {
                Text(
                    text = "Remove ${target.alias} from your contact list? Encrypted message history stays in your local vault.",
                    color = PrivacyColors.Slate700
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingDeletePeer = null
                        onDeleteContact(target.onionAddress)
                    }
                ) {
                    Text("Remove", color = PrivacyColors.Crimson, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeletePeer = null }) {
                    Text("Cancel", color = PrivacyColors.Slate700)
                }
            }
        )
    }
}

@Composable
private fun QuickShareIdStrip(
    ownOnionAddress: String?,
    onOpenIdentity: () -> Unit,
    onCopy: (String) -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp)
            .clip(RoundedCornerShape(12.dp))
            .clickable(onClick = onOpenIdentity),
        shape = RoundedCornerShape(12.dp),
        color = PrivacyColors.SoftSurface,
        border = BorderStroke(1.dp, PrivacyColors.Divider)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 12.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(6.dp),
                    color = PrivacyColors.TealContainer
                ) {
                    Text(
                        text = "My ID",
                        modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = PrivacyColors.TealOnContainer
                    )
                }
                Text(
                    text = ownOnionAddress?.let { truncateOnion(it) } ?: "Go online to share your Tor ID",
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = if (ownOnionAddress != null) FontFamily.Monospace else FontFamily.SansSerif,
                    color = if (ownOnionAddress != null) PrivacyColors.Slate700 else PrivacyColors.Slate500,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            if (ownOnionAddress != null) {
                IconButton(
                    onClick = { onCopy(ownOnionAddress) },
                    modifier = Modifier.size(34.dp)
                ) {
                    Icon(
                        imageVector = TorOnionIcons.Copy,
                        contentDescription = "Copy My Tor ID",
                        tint = PrivacyColors.Teal,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ContactInboxRow(
    contact: ContactChatSummary,
    onClick: () -> Unit,
    onLongClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .combinedClickable(
                onClick = onClick,
                onLongClick = onLongClick
            )
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        InitialAvatar(
            name = contact.alias,
            colorSeed = contact.onionAddress,
            size = 46.dp
        )

        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(3.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = contact.alias,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = PrivacyColors.Slate900,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )

                Spacer(modifier = Modifier.width(8.dp))

                contact.lastMessageTimestamp?.let { ts ->
                    Text(
                        text = formatShortTime(ts),
                        style = MaterialTheme.typography.labelSmall,
                        color = PrivacyColors.Slate400
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = contact.lastMessagePreview ?: "Tap to start chatting",
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (contact.lastMessagePreview != null) {
                        PrivacyColors.Slate500
                    } else {
                        PrivacyColors.Slate400
                    },
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )

                Spacer(modifier = Modifier.width(8.dp))

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (contact.hasE2EESession) {
                        Icon(
                            imageVector = TorOnionIcons.Lock,
                            contentDescription = "End-to-end encrypted",
                            tint = PrivacyColors.Emerald,
                            modifier = Modifier.size(14.dp)
                        )
                    }
                    if (contact.pendingCount > 0) {
                        Surface(
                            shape = CircleShape,
                            color = PrivacyColors.AmberSoft,
                            border = BorderStroke(1.dp, PrivacyColors.Amber.copy(alpha = 0.3f))
                        ) {
                            Text(
                                text = "${contact.pendingCount}",
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = PrivacyColors.AmberDark
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AddContactDialog(
    onDismiss: () -> Unit,
    onPasteFromClipboard: () -> String?,
    onConfirm: (alias: String, normalizedOnion: String) -> Unit
) {
    var alias by rememberSaveable { mutableStateOf("") }
    var onionInput by rememberSaveable { mutableStateOf("") }
    var validationError by remember { mutableStateOf<String?>(null) }

    val normalizedPreview = remember(onionInput) {
        TorP2PTransport.normalizeOnionAddress(onionInput)
    }

    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedBorderColor = PrivacyColors.Teal,
        unfocusedBorderColor = PrivacyColors.Divider,
        cursorColor = PrivacyColors.Teal,
        focusedLabelColor = PrivacyColors.Teal
    )

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = PrivacyColors.White,
        shape = RoundedCornerShape(18.dp),
        title = {
            Text(
                text = "New Contact",
                style = MaterialTheme.typography.titleLarge,
                color = PrivacyColors.Slate900
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(
                    value = alias,
                    onValueChange = { alias = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Name") },
                    placeholder = { Text("e.g., Alice") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    colors = fieldColors
                )
                OutlinedTextField(
                    value = onionInput,
                    onValueChange = {
                        onionInput = it
                        validationError = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Tor v3 Address") },
                    placeholder = { Text("56-character .onion address") },
                    singleLine = true,
                    isError = validationError != null || (onionInput.isNotBlank() && normalizedPreview == null),
                    shape = RoundedCornerShape(12.dp),
                    colors = fieldColors,
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    trailingIcon = {
                        TextButton(
                            onClick = {
                                val pasted = onPasteFromClipboard()
                                if (!pasted.isNullOrBlank()) {
                                    onionInput = pasted.trim()
                                    validationError = null
                                }
                            }
                        ) {
                            Text("Paste", color = PrivacyColors.Teal, fontWeight = FontWeight.SemiBold)
                        }
                    }
                )
                val errorText = validationError ?: if (onionInput.isNotBlank() && normalizedPreview == null) {
                    "Enter a valid 56-character Base32 .onion address."
                } else {
                    null
                }
                if (errorText != null) {
                    Text(
                        text = errorText,
                        style = MaterialTheme.typography.labelSmall,
                        color = PrivacyColors.Crimson
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val valid = TorP2PTransport.normalizeOnionAddress(onionInput)
                    if (valid == null) {
                        validationError = "Enter a valid Tor v3 .onion address."
                    } else {
                        onConfirm(alias.trim().ifEmpty { valid.take(12) }, valid)
                    }
                },
                enabled = normalizedPreview != null,
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = PrivacyColors.Teal,
                    contentColor = PrivacyColors.White
                )
            ) {
                Text("Start Chat")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = PrivacyColors.Slate700)
            }
        }
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ContactOptionsBottomSheet(
    contact: ContactChatSummary,
    onDismiss: () -> Unit,
    onRenameClick: () -> Unit,
    onDeleteClick: () -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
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
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                InitialAvatar(
                    name = contact.alias,
                    colorSeed = contact.onionAddress,
                    size = 42.dp
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = contact.alias,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = PrivacyColors.Slate900,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = truncateOnion(contact.onionAddress),
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = PrivacyColors.Slate500
                    )
                }
            }

            HorizontalDivider(thickness = 1.dp, color = PrivacyColors.Divider)

            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(onClick = onRenameClick),
                shape = RoundedCornerShape(12.dp),
                color = PrivacyColors.SoftSurface
            ) {
                Text(
                    text = "Rename Contact",
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    color = PrivacyColors.Slate900
                )
            }

            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable(onClick = onDeleteClick),
                shape = RoundedCornerShape(12.dp),
                color = PrivacyColors.CrimsonSoft
            ) {
                Text(
                    text = "Delete Contact",
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = FontWeight.Medium,
                    color = PrivacyColors.CrimsonDark
                )
            }
        }
    }
}

@Composable
internal fun RenameContactDialog(
    currentAlias: String,
    peerOnion: String,
    onDismiss: () -> Unit,
    onConfirm: (newAlias: String) -> Unit
) {
    var aliasInput by rememberSaveable(peerOnion, currentAlias) { mutableStateOf(currentAlias) }
    val sanitized = remember(aliasInput) { VaultRepository.sanitizeContactAlias(aliasInput) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = PrivacyColors.White,
        shape = RoundedCornerShape(18.dp),
        title = {
            Text(
                text = "Rename Contact",
                style = MaterialTheme.typography.titleLarge,
                color = PrivacyColors.Slate900
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = truncateOnion(peerOnion),
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = PrivacyColors.Slate500
                )
                OutlinedTextField(
                    value = aliasInput,
                    onValueChange = { input ->
                        if (input.length <= VaultRepository.MAX_CONTACT_ALIAS_LENGTH) {
                            aliasInput = input
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Contact Name") },
                    placeholder = { Text("Enter a local name") },
                    singleLine = true,
                    isError = sanitized == null,
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = PrivacyColors.Teal,
                        unfocusedBorderColor = PrivacyColors.Divider,
                        cursorColor = PrivacyColors.Teal,
                        focusedLabelColor = PrivacyColors.Teal
                    )
                )
                if (sanitized == null) {
                    Text(
                        text = "Contact name cannot be empty.",
                        style = MaterialTheme.typography.labelSmall,
                        color = PrivacyColors.Crimson
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { sanitized?.let(onConfirm) },
                enabled = sanitized != null,
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = PrivacyColors.Teal,
                    contentColor = PrivacyColors.White
                )
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = PrivacyColors.Slate700)
            }
        }
    )
}

@Composable
internal fun SmallPillBadge(
    text: String,
    containerColor: Color,
    contentColor: Color
) {
    Surface(
        color = containerColor,
        shape = RoundedCornerShape(8.dp)
    ) {
        Text(
            text = text,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = contentColor
        )
    }
}

internal fun truncateOnion(onion: String): String {
    if (onion.length <= 24) return onion
    return "${onion.take(12)}...${onion.takeLast(12)}"
}

private fun formatShortTime(epochMs: Long): String {
    return SimpleDateFormat("HH:mm", Locale.US).format(Date(epochMs))
}

internal fun copyOnionToClipboard(context: Context, address: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    clipboard.setPrimaryClip(ClipData.newPlainText("Tor v3 Onion Address", address))
    Toast.makeText(context, "Copied .onion address", Toast.LENGTH_SHORT).show()
}

private fun readClipboardText(context: Context): String? {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return null
    val item = clipboard.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0) ?: return null
    return item.coerceToText(context)?.toString()
}
