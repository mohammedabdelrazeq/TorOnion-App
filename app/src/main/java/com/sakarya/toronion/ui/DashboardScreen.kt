package com.sakarya.toronion.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.sakarya.toronion.data.local.KeyDerivationManager
import com.sakarya.toronion.data.local.MessageEntity
import com.sakarya.toronion.tor.TorState
import com.sakarya.toronion.ui.theme.PrivacyColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Network & Diagnostics Dashboard (Tasks 3.1 & 4.1).
 *
 * Hosted inside the Network tab of [MainShellScreen] (or standalone with [showTopBar] = true),
 * exposing live Tor daemon controls, 50-line Control Port console, SQLCipher/Argon2id metrics,
 * encrypted write test, and legacy SOCKS5 Self-Ping circuit diagnostics.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    uiState: Month2UiState,
    onWriteTestRecord: () -> Unit,
    onLockVault: () -> Unit,
    onStartTor: () -> Unit,
    onStopTor: () -> Unit,
    onSendP2PMessage: (targetOnion: String, text: String) -> Unit,
    onSelfPing: () -> Unit,
    modifier: Modifier = Modifier,
    showTopBar: Boolean = true
) {
    val context = LocalContext.current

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

    val contentColumn: @Composable (Modifier) -> Unit = { contentModifier ->
        Column(
            modifier = contentModifier
                .fillMaxSize()
                .padding(horizontal = 16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Spacer(modifier = Modifier.height(6.dp))

            // Section 1 — Tor Daemon & Onion Service (Task 3.1)
            TorDaemonSection(
                uiState = uiState,
                onStartTor = startTorWithPermissionCheck,
                onStopTor = onStopTor,
                onCopyOnion = { address -> copyToClipboard(context, "Tor v3 Onion Address", address) }
            )

            // Section 2 — Local Database Security (Task 4.1)
            VaultSecuritySection(
                uiState = uiState,
                onWriteTestRecord = onWriteTestRecord,
                onLockVault = onLockVault
            )

            // Section 3 — Basic P2P Tor Connectivity Test
            P2PConnectivitySection(
                uiState = uiState,
                onSendMessage = onSendP2PMessage,
                onSelfPing = onSelfPing
            )

            Spacer(modifier = Modifier.height(24.dp))
        }
    }

    if (showTopBar) {
        Scaffold(
            modifier = modifier.fillMaxSize(),
            containerColor = PrivacyColors.White,
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = PrivacyColors.White,
                        titleContentColor = PrivacyColors.Slate900
                    ),
                    title = {
                        Column {
                            Text(
                                text = "TorOnion • Network & Diagnostics",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = "Tor v3 Onion Service & SQLCipher Vault",
                                style = MaterialTheme.typography.labelSmall,
                                color = PrivacyColors.Slate500
                            )
                        }
                    },
                    actions = {
                        TextButton(onClick = onLockVault) {
                            Text("Lock Vault", color = PrivacyColors.Crimson)
                        }
                    }
                )
            }
        ) { innerPadding ->
            contentColumn(Modifier.padding(innerPadding))
        }
    } else {
        contentColumn(modifier)
    }
}

@Composable
private fun DiagnosticCard(
    content: @Composable () -> Unit
) {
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
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            content()
        }
    }
}

@Composable
private fun VaultSecuritySection(
    uiState: Month2UiState,
    onWriteTestRecord: () -> Unit,
    onLockVault: () -> Unit
) {
    DiagnosticCard {
        Text(
            text = "Local Vault Security",
            style = MaterialTheme.typography.titleMedium,
            color = PrivacyColors.Slate900
        )

        StatusBadge(
            label = "SQLCipher AES-256 + Argon2id Active",
            dotColor = PrivacyColors.Emerald,
            containerColor = PrivacyColors.EmeraldSoft,
            contentColor = PrivacyColors.EmeraldDark
        )

        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            MetricRow(
                label = "Argon2id KDF",
                value = uiState.lastDerivationTimeMs?.let {
                    "Completed in $it ms"
                } ?: "Active (${KeyDerivationManager.MEMORY_KIB} KiB, t=${KeyDerivationManager.ITERATIONS})"
            )
            MetricRow(label = "Database File", value = uiState.dbFileName)
            MetricRow(
                label = "Parameters",
                value = "${KeyDerivationManager.MEMORY_KIB} KiB • iter=${KeyDerivationManager.ITERATIONS} • p=${KeyDerivationManager.PARALLELISM} • 256-bit"
            )
            MetricRow(label = "Stored Records", value = "${uiState.totalRecordCount} decrypted rows")
            uiState.persistedOnionAddress?.let { savedOnion ->
                MetricRow(label = "Saved v3 ID", value = truncateOnion(savedOnion))
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            OutlinedButton(
                onClick = onWriteTestRecord,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, PrivacyColors.Teal)
            ) {
                Text("Write Test Record", color = PrivacyColors.Teal)
            }
            OutlinedButton(
                onClick = onLockVault,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, PrivacyColors.Crimson.copy(alpha = 0.5f))
            ) {
                Text("Lock Vault", color = PrivacyColors.Crimson)
            }
        }

        HorizontalDivider(thickness = 1.dp, color = PrivacyColors.Divider)

        Text(
            text = "Recent Decrypted Records (${uiState.dbFileName})",
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = PrivacyColors.Slate700
        )

        if (uiState.recentRecords.isEmpty()) {
            Text(
                text = "No records yet. Tap \"Write Test Record\" to verify encrypted Room/SQLCipher read & write.",
                style = MaterialTheme.typography.bodySmall,
                color = PrivacyColors.Slate500
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                uiState.recentRecords.forEach { record ->
                    DecryptedRecordRow(record)
                }
            }
        }
    }
}

@Composable
private fun DecryptedRecordRow(record: MessageEntity) {
    val directionTag = if (record.isOutgoing) "OUT" else "IN"
    val timeText = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(record.timestamp))
    Surface(
        color = PrivacyColors.White,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, PrivacyColors.Divider),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "#${record.id} [$directionTag • ${record.status}]",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = PrivacyColors.Teal
                )
                Text(
                    text = timeText,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = PrivacyColors.Slate400
                )
            }
            Text(
                text = record.content,
                style = MaterialTheme.typography.bodySmall,
                color = PrivacyColors.Slate900,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = "peer: ${record.peerOnionAddress}",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = PrivacyColors.Slate500,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun TorDaemonSection(
    uiState: Month2UiState,
    onStartTor: () -> Unit,
    onStopTor: () -> Unit,
    onCopyOnion: (String) -> Unit
) {
    val isRunning = uiState.torState !is TorState.Stopped && uiState.torState !is TorState.Error
    val (statusLabel, dotColor, badgeBg, badgeText, progressFraction, detailText) = when (val state = uiState.torState) {
        is TorState.Stopped -> TorDisplayMeta(
            label = "OFFLINE",
            dotColor = PrivacyColors.Slate400,
            bg = PrivacyColors.White,
            text = PrivacyColors.Slate700,
            progress = 0f,
            detail = "Embedded Tor daemon is stopped."
        )
        is TorState.Starting -> TorDisplayMeta(
            label = "STARTING",
            dotColor = PrivacyColors.Amber,
            bg = PrivacyColors.AmberSoft,
            text = PrivacyColors.AmberDark,
            progress = 0.05f,
            detail = "Launching libtor.so and waiting for ControlPort..."
        )
        is TorState.Bootstrapping -> TorDisplayMeta(
            label = "CONNECTING ${state.progress}%",
            dotColor = PrivacyColors.Amber,
            bg = PrivacyColors.AmberSoft,
            text = PrivacyColors.AmberDark,
            progress = state.progress / 100f,
            detail = state.summary
        )
        is TorState.Ready -> TorDisplayMeta(
            label = "READY 100%",
            dotColor = PrivacyColors.Emerald,
            bg = PrivacyColors.EmeraldSoft,
            text = PrivacyColors.EmeraldDark,
            progress = 1f,
            detail = "Tor circuits built & v3 Onion Service active."
        )
        is TorState.Error -> TorDisplayMeta(
            label = "ERROR",
            dotColor = PrivacyColors.Crimson,
            bg = PrivacyColors.CrimsonSoft,
            text = PrivacyColors.CrimsonDark,
            progress = 0f,
            detail = state.message
        )
    }

    DiagnosticCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "Tor v3 Network Daemon",
                    style = MaterialTheme.typography.titleMedium,
                    color = PrivacyColors.Slate900
                )
                StatusBadge(
                    label = statusLabel,
                    dotColor = dotColor,
                    containerColor = badgeBg,
                    contentColor = badgeText
                )
            }

            Button(
                onClick = if (isRunning) onStopTor else onStartTor,
                shape = RoundedCornerShape(10.dp),
                colors = if (isRunning) {
                    ButtonDefaults.buttonColors(
                        containerColor = PrivacyColors.Crimson,
                        contentColor = PrivacyColors.White
                    )
                } else {
                    ButtonDefaults.buttonColors(
                        containerColor = PrivacyColors.Teal,
                        contentColor = PrivacyColors.White
                    )
                }
            ) {
                Text(if (isRunning) "Stop Tor" else "Start Tor")
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (uiState.torState is TorState.Starting) {
                LinearProgressIndicator(
                    modifier = Modifier.fillMaxWidth(),
                    color = PrivacyColors.Teal,
                    trackColor = PrivacyColors.Divider
                )
            } else {
                LinearProgressIndicator(
                    progress = { progressFraction },
                    modifier = Modifier.fillMaxWidth(),
                    color = if (uiState.torState is TorState.Ready) PrivacyColors.Emerald else PrivacyColors.Teal,
                    trackColor = PrivacyColors.Divider
                )
            }
            Text(
                text = detailText,
                style = MaterialTheme.typography.bodySmall,
                color = if (uiState.torState is TorState.Error) {
                    PrivacyColors.CrimsonDark
                } else {
                    PrivacyColors.Slate500
                }
            )
        }

        if (uiState.socksPort != null || uiState.controlPort != null || uiState.localP2PPort != null) {
            Text(
                text = "SOCKS5: 127.0.0.1:${uiState.socksPort ?: "-"}  •  " +
                    "Ctrl: ${uiState.controlPort ?: "-"}  •  " +
                    "P2P: ${uiState.localP2PPort ?: "-"}",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = PrivacyColors.Slate500
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = "Active Tor v3 Address",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = PrivacyColors.Slate700
            )
            val displayOnion = uiState.onionAddress
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = PrivacyColors.White,
                border = BorderStroke(1.dp, PrivacyColors.Divider),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    SelectionContainer(modifier = Modifier.weight(1f)) {
                        Text(
                            text = displayOnion ?: "Start Tor to generate or restore your .onion address",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = if (displayOnion != null) FontFamily.Monospace else FontFamily.SansSerif,
                            color = if (displayOnion != null) PrivacyColors.Slate900 else PrivacyColors.Slate500
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    OutlinedButton(
                        onClick = { displayOnion?.let(onCopyOnion) },
                        enabled = displayOnion != null,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, PrivacyColors.Divider)
                    ) {
                        Text("Copy", color = PrivacyColors.Teal)
                    }
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = "Control Port Console (${uiState.controlLogs.size}/50 lines)",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = PrivacyColors.Slate700
            )
            val logScrollState = rememberScrollState()
            LaunchedEffect(uiState.controlLogs.size) {
                logScrollState.animateScrollTo(logScrollState.maxValue)
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(175.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(PrivacyColors.ConsoleBackground)
                    .padding(10.dp)
                    .verticalScroll(logScrollState)
            ) {
                if (uiState.controlLogs.isEmpty()) {
                    Text(
                        text = "$ Waiting for embedded Tor daemon...",
                        color = PrivacyColors.ConsoleMuted,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        uiState.controlLogs.forEach { line ->
                            Text(
                                text = line,
                                color = when {
                                    line.contains("ERROR", ignoreCase = true) ||
                                        line.contains("[ERR]") -> PrivacyColors.ConsoleRed
                                    line.contains("Onion Service", ignoreCase = true) ||
                                        line.contains("100%", ignoreCase = true) -> PrivacyColors.ConsoleGreen
                                    line.contains("[WARN]") -> PrivacyColors.ConsoleAmber
                                    else -> PrivacyColors.ConsoleText
                                },
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                lineHeight = 15.sp
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun P2PConnectivitySection(
    uiState: Month2UiState,
    onSendMessage: (targetOnion: String, text: String) -> Unit,
    onSelfPing: () -> Unit
) {
    var targetOnion by rememberSaveable { mutableStateOf("") }
    var messageText by rememberSaveable { mutableStateOf("Hello over Tor v3 SOCKS5!") }

    val isTorReady = uiState.torState is TorState.Ready
    val canSend = isTorReady && !uiState.isSendingP2P

    val fieldColors = OutlinedTextFieldDefaults.colors(
        focusedContainerColor = PrivacyColors.White,
        unfocusedContainerColor = PrivacyColors.White,
        focusedBorderColor = PrivacyColors.Teal,
        unfocusedBorderColor = PrivacyColors.Divider,
        cursorColor = PrivacyColors.Teal,
        focusedLabelColor = PrivacyColors.Teal
    )

    DiagnosticCard {
        Text(
            text = "Tor SOCKS5 Circuit Diagnostics",
            style = MaterialTheme.typography.titleMedium,
            color = PrivacyColors.Slate900
        )

        Text(
            text = "Routes strictly through Tor SOCKS5 using createUnresolved(.onion, 80) — zero DNS leaks.",
            style = MaterialTheme.typography.bodySmall,
            color = PrivacyColors.Slate500
        )

        OutlinedTextField(
            value = targetOnion,
            onValueChange = { targetOnion = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Peer .onion Address") },
            placeholder = { Text("56-character .onion address") },
            singleLine = true,
            shape = RoundedCornerShape(10.dp),
            colors = fieldColors,
            textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
            trailingIcon = {
                val ownOnion = uiState.onionAddress
                if (ownOnion != null) {
                    TextButton(onClick = { targetOnion = ownOnion }) {
                        Text("Self", color = PrivacyColors.Teal, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        )

        OutlinedTextField(
            value = messageText,
            onValueChange = { messageText = it },
            modifier = Modifier.fillMaxWidth(),
            label = { Text("Test Payload (UTF-8)") },
            singleLine = true,
            shape = RoundedCornerShape(10.dp),
            colors = fieldColors
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = { onSendMessage(targetOnion, messageText) },
                enabled = canSend && targetOnion.isNotBlank() && messageText.isNotBlank(),
                modifier = Modifier.weight(1.3f),
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = PrivacyColors.Teal,
                    contentColor = PrivacyColors.White
                )
            ) {
                if (uiState.isSendingP2P) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = PrivacyColors.White
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Dialing...")
                } else {
                    Text("Send via Tor")
                }
            }

            OutlinedButton(
                onClick = onSelfPing,
                enabled = canSend && uiState.onionAddress != null,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, PrivacyColors.Teal)
            ) {
                Text("Self-Ping Test", color = PrivacyColors.Teal)
            }
        }

        if (!isTorReady) {
            Text(
                text = "Waiting for Tor to reach READY (100%) before enabling SOCKS5 transport.",
                style = MaterialTheme.typography.labelSmall,
                color = PrivacyColors.Slate500
            )
        }

        HorizontalDivider(thickness = 1.dp, color = PrivacyColors.Divider)

        Text(
            text = "Diagnostic Log",
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = PrivacyColors.Slate700
        )

        if (uiState.p2pLogs.isEmpty()) {
            Text(
                text = "Once Tor is READY, tap \"Self-Ping Test\" to verify an end-to-end Tor v3 circuit loop.",
                style = MaterialTheme.typography.bodySmall,
                color = PrivacyColors.Slate500
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                uiState.p2pLogs.take(10).forEach { entry ->
                    P2PLogRow(entry)
                }
            }
        }
    }
}

@Composable
private fun P2PLogRow(entry: P2PTestLogEntry) {
    val badgeColor = when (entry.status) {
        P2PStatus.DELIVERED -> PrivacyColors.Teal
        P2PStatus.RECEIVED -> PrivacyColors.EmeraldDark
        P2PStatus.ERROR -> PrivacyColors.CrimsonDark
    }
    Surface(
        color = PrivacyColors.White,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, PrivacyColors.Divider),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "${entry.direction.name} • ${entry.status.name}",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold,
                    color = badgeColor
                )
                Text(
                    text = entry.timestamp,
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace,
                    color = PrivacyColors.Slate400
                )
            }
            Text(
                text = entry.message,
                style = MaterialTheme.typography.bodySmall,
                color = PrivacyColors.Slate900
            )
            Text(
                text = "peer: ${entry.peer}",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = PrivacyColors.Slate500,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun StatusBadge(
    label: String,
    dotColor: Color,
    containerColor: Color,
    contentColor: Color
) {
    Surface(
        color = containerColor,
        shape = RoundedCornerShape(50),
        border = BorderStroke(1.dp, dotColor.copy(alpha = 0.25f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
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
                text = label,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = contentColor
            )
        }
    }
}

@Composable
private fun MetricRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = PrivacyColors.Slate500,
            modifier = Modifier.width(116.dp)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            color = PrivacyColors.Slate900,
            modifier = Modifier.weight(1f)
        )
    }
}

private data class TorDisplayMeta(
    val label: String,
    val dotColor: Color,
    val bg: Color,
    val text: Color,
    val progress: Float,
    val detail: String
)

private fun copyToClipboard(context: Context, label: String, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    clipboard.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "Copied .onion address to clipboard", Toast.LENGTH_SHORT).show()
}
