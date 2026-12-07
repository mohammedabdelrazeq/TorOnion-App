package com.sakarya.toronion.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sakarya.toronion.data.local.PendingQueueEntity
import com.sakarya.toronion.queue.BackoffCalculator
import com.sakarya.toronion.ui.theme.PrivacyColors
import com.sakarya.toronion.ui.theme.TorOnionIcons
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Tab 2 — Live Store-and-Forward Pending Queue Monitor (Tasks 6.1 & 6.2).
 */
@Composable
fun QueueScreen(
    pendingItems: List<PendingQueueEntity>,
    inFlightMessageUuid: String? = null,
    onFlushQueueNow: () -> Unit,
    onRetryMessage: (messageUuid: String) -> Unit,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Delivery Queue (${pendingItems.size})",
                    style = MaterialTheme.typography.titleLarge,
                    color = PrivacyColors.Slate900
                )
                Text(
                    text = "Store-and-Forward • Backoff 5s → 120s",
                    style = MaterialTheme.typography.bodySmall,
                    color = PrivacyColors.Slate500
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Button(
                onClick = onFlushQueueNow,
                enabled = pendingItems.isNotEmpty(),
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = PrivacyColors.Teal,
                    contentColor = PrivacyColors.White
                ),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
            ) {
                Icon(
                    imageVector = TorOnionIcons.Refresh,
                    contentDescription = null,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("Flush Now", style = MaterialTheme.typography.labelMedium)
            }
        }

        if (pendingItems.isEmpty()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = PrivacyColors.SoftSurface,
                border = BorderStroke(1.dp, PrivacyColors.Divider)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 24.dp, vertical = 32.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Surface(
                        shape = CircleShape,
                        color = PrivacyColors.EmeraldSoft,
                        modifier = Modifier.size(48.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = TorOnionIcons.ShieldCheck,
                                contentDescription = null,
                                tint = PrivacyColors.Emerald,
                                modifier = Modifier.size(24.dp)
                            )
                        }
                    }
                    Text(
                        text = "All messages delivered",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = PrivacyColors.Slate900
                    )
                    Text(
                        text = "Messages sent while Tor or a peer is offline queue here with encrypted retry envelopes and automatic backoff.",
                        style = MaterialTheme.typography.bodySmall,
                        color = PrivacyColors.Slate500,
                        textAlign = TextAlign.Center
                    )
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(
                    items = pendingItems,
                    key = { it.messageUuid }
                ) { item ->
                    PendingQueueItemCard(
                        item = item,
                        isInFlight = item.messageUuid == inFlightMessageUuid,
                        onRetryNow = { onRetryMessage(item.messageUuid) }
                    )
                }
            }
        }
    }
}

@Composable
private fun PendingQueueItemCard(
    item: PendingQueueEntity,
    isInFlight: Boolean,
    onRetryNow: () -> Unit
) {
    val now = System.currentTimeMillis()
    val nextRetryText = when {
        isInFlight -> "In progress"
        item.nextRetryAt <= now -> "Due now"
        else -> SimpleDateFormat("HH:mm:ss", Locale.US).format(Date(item.nextRetryAt))
    }
    val hasCachedEnvelope = item.encryptedEnvelopeBase64 != null

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = PrivacyColors.SoftSurface,
        border = BorderStroke(
            width = 1.dp,
            color = if (isInFlight) PrivacyColors.Teal.copy(alpha = 0.45f) else PrivacyColors.Divider
        )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = truncateOnion(item.peerOnionAddress),
                    style = MaterialTheme.typography.labelMedium,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = PrivacyColors.Slate900,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.width(8.dp))
                if (isInFlight) {
                    Surface(
                        color = PrivacyColors.TealContainer,
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(11.dp),
                                strokeWidth = 1.8.dp,
                                color = PrivacyColors.Teal
                            )
                            Text(
                                text = "Connecting over Tor...",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = PrivacyColors.TealOnContainer
                            )
                        }
                    }
                } else {
                    SmallPillBadge(
                        text = "Retry ${item.retryCount}/${BackoffCalculator.MAX_RETRIES}",
                        containerColor = PrivacyColors.AmberSoft,
                        contentColor = PrivacyColors.AmberDark
                    )
                }
            }

            Text(
                text = "ID ${item.messageUuid.take(12)}...  •  Next retry: $nextRetryText",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                color = PrivacyColors.Slate500
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                SmallPillBadge(
                    text = if (hasCachedEnvelope) "Envelope Cached: Yes" else "Envelope Cached: No",
                    containerColor = if (hasCachedEnvelope) {
                        PrivacyColors.EmeraldSoft
                    } else {
                        PrivacyColors.White
                    },
                    contentColor = if (hasCachedEnvelope) {
                        PrivacyColors.EmeraldDark
                    } else {
                        PrivacyColors.Slate700
                    }
                )

                OutlinedButton(
                    onClick = onRetryNow,
                    enabled = !isInFlight,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(
                        1.dp,
                        if (isInFlight) PrivacyColors.Divider else PrivacyColors.Teal
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                ) {
                    Text(
                        text = if (isInFlight) "Sending..." else "Retry Now",
                        style = MaterialTheme.typography.labelMedium,
                        color = if (isInFlight) PrivacyColors.Slate400 else PrivacyColors.Teal
                    )
                }
            }

            item.lastError?.takeIf { it.isNotBlank() }?.let { err ->
                Text(
                    text = "Last error: $err",
                    style = MaterialTheme.typography.labelSmall,
                    color = PrivacyColors.CrimsonDark,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}
