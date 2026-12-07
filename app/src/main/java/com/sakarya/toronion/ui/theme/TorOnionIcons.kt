package com.sakarya.toronion.ui.theme

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Custom crisp 24dp vector icon set built purely with Compose `ImageVector.Builder`
 * (zero extra Gradle dependencies).
 */
object TorOnionIcons {

    /** Clean rounded chat bubble for the Chats tab. */
    val ChatBubble: ImageVector by lazy {
        strokeIcon("ChatBubble") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(20f, 11.5f)
                curveTo(20f, 15.64f, 16.42f, 19f, 12f, 19f)
                curveTo(10.65f, 19f, 9.38f, 18.69f, 8.27f, 18.14f)
                lineTo(4f, 19.5f)
                lineTo(5.2f, 15.6f)
                curveTo(4.44f, 14.41f, 4f, 13.0f, 4f, 11.5f)
                curveTo(4f, 7.36f, 7.58f, 4f, 12f, 4f)
                curveTo(16.42f, 4f, 20f, 7.36f, 20f, 11.5f)
                close()
            }
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round
            ) {
                moveTo(8.5f, 11.5f)
                horizontalLineTo(8.51f)
                moveTo(12f, 11.5f)
                horizontalLineTo(12.01f)
                moveTo(15.5f, 11.5f)
                horizontalLineTo(15.51f)
            }
        }
    }

    /** Clock / store-and-forward queue icon for the Queue tab. */
    val ClockQueue: ImageVector by lazy {
        strokeIcon("ClockQueue") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                // Circle via two arcs
                moveTo(12f, 3.5f)
                arcTo(8.5f, 8.5f, 0f, true, true, 12f, 20.5f)
                arcTo(8.5f, 8.5f, 0f, true, true, 12f, 3.5f)
                close()
                // Clock hands
                moveTo(12f, 7.8f)
                lineTo(12f, 12f)
                lineTo(15.2f, 13.8f)
            }
        }
    }

    /** Globe / Onion network icon for the Network tab. */
    val GlobeNetwork: ImageVector by lazy {
        strokeIcon("GlobeNetwork") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.85f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                // Outer circle
                moveTo(12f, 3.5f)
                arcTo(8.5f, 8.5f, 0f, true, true, 12f, 20.5f)
                arcTo(8.5f, 8.5f, 0f, true, true, 12f, 3.5f)
                close()
                // Equator
                moveTo(3.8f, 12f)
                horizontalLineTo(20.2f)
                // Vertical meridian curves
                moveTo(12f, 3.5f)
                curveTo(14.5f, 6.0f, 15.8f, 8.9f, 15.8f, 12f)
                curveTo(15.8f, 15.1f, 14.5f, 18.0f, 12f, 20.5f)
                curveTo(9.5f, 18.0f, 8.2f, 15.1f, 8.2f, 12f)
                curveTo(8.2f, 8.9f, 9.5f, 6.0f, 12f, 3.5f)
                close()
            }
        }
    }

    /** Minimalist padlock for Lock Vault and E2EE indicators. */
    val Lock: ImageVector by lazy {
        strokeIcon("Lock") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                // Shackle
                moveTo(8f, 11f)
                verticalLineTo(7.8f)
                arcTo(4f, 4f, 0f, false, true, 16f, 7.8f)
                verticalLineTo(11f)
                // Body rounded rectangle
                moveTo(6.5f, 11f)
                horizontalLineTo(17.5f)
                curveTo(18.33f, 11f, 19f, 11.67f, 19f, 12.5f)
                verticalLineTo(18.5f)
                curveTo(19f, 19.33f, 18.33f, 20f, 17.5f, 20f)
                horizontalLineTo(6.5f)
                curveTo(5.67f, 20f, 5f, 19.33f, 5f, 18.5f)
                verticalLineTo(12.5f)
                curveTo(5f, 11.67f, 5.67f, 11f, 6.5f, 11f)
                close()
            }
        }
    }

    /** Shield with checkmark for Safety Number / E2EE verification. */
    val ShieldCheck: ImageVector by lazy {
        strokeIcon("ShieldCheck") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(12f, 3.2f)
                lineTo(19f, 6.2f)
                verticalLineTo(11.6f)
                curveTo(19f, 16.0f, 16.0f, 19.5f, 12f, 21f)
                curveTo(8.0f, 19.5f, 5f, 16.0f, 5f, 11.6f)
                verticalLineTo(6.2f)
                close()
                // Checkmark
                moveTo(9.2f, 12.2f)
                lineTo(11.1f, 14.1f)
                lineTo(15.2f, 9.9f)
            }
        }
    }

    /** Terminal / code inspector icon for toggling Crypto Inspector. */
    val Terminal: ImageVector by lazy {
        strokeIcon("Terminal") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                // Rounded frame
                moveTo(5.5f, 5f)
                horizontalLineTo(18.5f)
                curveTo(19.6f, 5f, 20.5f, 5.9f, 20.5f, 7f)
                verticalLineTo(17f)
                curveTo(20.5f, 18.1f, 19.6f, 19f, 18.5f, 19f)
                horizontalLineTo(5.5f)
                curveTo(4.4f, 19f, 3.5f, 18.1f, 3.5f, 17f)
                verticalLineTo(7f)
                curveTo(3.5f, 5.9f, 4.4f, 5f, 5.5f, 5f)
                close()
                // Prompt >
                moveTo(7.5f, 9.5f)
                lineTo(10.5f, 12f)
                lineTo(7.5f, 14.5f)
                // Underscore _
                moveTo(12.5f, 14.5f)
                horizontalLineTo(16.5f)
            }
        }
    }

    /** Back arrow icon. */
    val ArrowBack: ImageVector by lazy {
        strokeIcon("ArrowBack") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2.0f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(19f, 12f)
                horizontalLineTo(5.5f)
                moveTo(11.5f, 6f)
                lineTo(5.5f, 12f)
                lineTo(11.5f, 18f)
            }
        }
    }

    /** Filled crisp send paper-plane icon. */
    val Send: ImageVector by lazy {
        ImageVector.Builder(
            name = "Send",
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f
        ).apply {
            path(fill = SolidColor(Color.Black)) {
                moveTo(3.4f, 20.4f)
                lineTo(20.85f, 12.92f)
                curveTo(21.66f, 12.57f, 21.66f, 11.43f, 20.85f, 11.08f)
                lineTo(3.4f, 3.6f)
                curveTo(2.74f, 3.31f, 2.01f, 3.8f, 2.01f, 4.51f)
                lineTo(2f, 9.12f)
                curveTo(2f, 9.62f, 2.37f, 10.05f, 2.87f, 10.11f)
                lineTo(17f, 12f)
                lineTo(2.87f, 13.88f)
                curveTo(2.37f, 13.95f, 2f, 14.38f, 2f, 14.88f)
                lineTo(2.01f, 19.49f)
                curveTo(2.01f, 20.2f, 2.74f, 20.69f, 3.4f, 20.4f)
                close()
            }
        }.build()
    }

    /** Crisp plus icon for FAB. */
    val Add: ImageVector by lazy {
        strokeIcon("Add") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 2.2f,
                strokeLineCap = StrokeCap.Round
            ) {
                moveTo(12f, 5f)
                verticalLineTo(19f)
                moveTo(5f, 12f)
                horizontalLineTo(19f)
            }
        }
    }

    /** Copy icon (overlapping documents). */
    val Copy: ImageVector by lazy {
        strokeIcon("Copy") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.85f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                // Front rect
                moveTo(10f, 8.5f)
                horizontalLineTo(18f)
                curveTo(18.83f, 8.5f, 19.5f, 9.17f, 19.5f, 10f)
                verticalLineTo(18.5f)
                curveTo(19.5f, 19.33f, 18.83f, 20f, 18f, 20f)
                horizontalLineTo(10f)
                curveTo(9.17f, 20f, 8.5f, 19.33f, 8.5f, 18.5f)
                verticalLineTo(10f)
                curveTo(8.5f, 9.17f, 9.17f, 8.5f, 10f, 8.5f)
                close()
                // Back corner
                moveTo(15.5f, 8.5f)
                verticalLineTo(5.8f)
                curveTo(15.5f, 5.0f, 14.83f, 4.3f, 14f, 4.3f)
                horizontalLineTo(6f)
                curveTo(5.17f, 4.3f, 4.5f, 5.0f, 4.5f, 5.8f)
                verticalLineTo(14.3f)
                curveTo(4.5f, 15.13f, 5.17f, 15.8f, 6f, 15.8f)
                horizontalLineTo(8.5f)
            }
        }
    }

    /** Eye icon (show passphrase). */
    val Visibility: ImageVector by lazy {
        strokeIcon("Visibility") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.85f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(2.5f, 12f)
                curveTo(4.5f, 7.8f, 8f, 6f, 12f, 6f)
                curveTo(16f, 6f, 19.5f, 7.8f, 21.5f, 12f)
                curveTo(19.5f, 16.2f, 16f, 18f, 12f, 18f)
                curveTo(8f, 18f, 4.5f, 16.2f, 2.5f, 12f)
                close()
                moveTo(12f, 9.2f)
                arcTo(2.8f, 2.8f, 0f, true, true, 12f, 14.8f)
                arcTo(2.8f, 2.8f, 0f, true, true, 12f, 9.2f)
                close()
            }
        }
    }

    /** Eye-off icon (hide passphrase). */
    val VisibilityOff: ImageVector by lazy {
        strokeIcon("VisibilityOff") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.85f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(3.5f, 3.5f)
                lineTo(20.5f, 20.5f)
                moveTo(10.2f, 6.2f)
                curveTo(10.78f, 6.07f, 11.38f, 6f, 12f, 6f)
                curveTo(16f, 6f, 19.5f, 7.8f, 21.5f, 12f)
                curveTo(20.7f, 13.7f, 19.5f, 15.1f, 18.1f, 16.1f)
                moveTo(6.3f, 8.0f)
                curveTo(4.7f, 9.1f, 3.4f, 10.4f, 2.5f, 12f)
                curveTo(4.5f, 16.2f, 8f, 18f, 12f, 18f)
                curveTo(13.3f, 18f, 14.6f, 17.75f, 15.7f, 17.3f)
            }
        }
    }

    /** Subtle close/remove icon. */
    val Close: ImageVector by lazy {
        strokeIcon("Close") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round
            ) {
                moveTo(6.5f, 6.5f)
                lineTo(17.5f, 17.5f)
                moveTo(17.5f, 6.5f)
                lineTo(6.5f, 17.5f)
            }
        }
    }

    /** Refresh / flush retry icon. */
    val Refresh: ImageVector by lazy {
        strokeIcon("Refresh") {
            path(
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.9f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round
            ) {
                moveTo(19.5f, 12f)
                arcTo(7.5f, 7.5f, 0f, true, true, 17.3f, 6.7f)
                moveTo(19.5f, 4.5f)
                verticalLineTo(8.5f)
                horizontalLineTo(15.5f)
            }
        }
    }

    private fun strokeIcon(
        name: String,
        block: ImageVector.Builder.() -> Unit
    ): ImageVector {
        return ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f
        ).apply(block).build()
    }
}

/**
 * Minimalist geometric Shield + concentric Onion rings emblem drawn on Canvas in Deep Teal & Slate.
 */
@Composable
fun TorOnionEmblem(
    modifier: Modifier = Modifier.size(64.dp)
) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val cx = w / 2f

        // Outer soft teal badge background
        val shieldPath = Path().apply {
            moveTo(cx, h * 0.06f)
            lineTo(w * 0.88f, h * 0.21f)
            lineTo(w * 0.88f, h * 0.50f)
            cubicTo(
                w * 0.88f, h * 0.74f,
                w * 0.68f, h * 0.88f,
                cx, h * 0.95f
            )
            cubicTo(
                w * 0.32f, h * 0.88f,
                w * 0.12f, h * 0.74f,
                w * 0.12f, h * 0.50f
            )
            lineTo(w * 0.12f, h * 0.21f)
            close()
        }

        drawPath(
            path = shieldPath,
            color = PrivacyColors.TealContainer
        )
        drawPath(
            path = shieldPath,
            color = PrivacyColors.Teal,
            style = Stroke(width = w * 0.045f, join = StrokeJoin.Round)
        )

        // Concentric onion rings inside shield
        val ringCenter = Offset(cx, h * 0.51f)
        drawCircle(
            color = PrivacyColors.Slate900,
            radius = w * 0.23f,
            center = ringCenter,
            style = Stroke(width = w * 0.036f)
        )
        drawCircle(
            color = PrivacyColors.Teal,
            radius = w * 0.145f,
            center = ringCenter,
            style = Stroke(width = w * 0.036f)
        )
        drawCircle(
            color = PrivacyColors.Teal,
            radius = w * 0.06f,
            center = ringCenter
        )
    }
}

/**
 * Reusable circular initial avatar with deterministic muted color based on [colorSeed].
 */
@Composable
fun InitialAvatar(
    name: String,
    colorSeed: String,
    size: Dp = 44.dp,
    modifier: Modifier = Modifier
) {
    val bgColor = PrivacyColors.avatarColorFor(colorSeed)
    val initial = name.trim()
        .firstOrNull { it.isLetterOrDigit() }
        ?.uppercaseChar()
        ?.toString()
        ?: "?"

    val fontSize = when {
        size >= 44.dp -> 17.sp
        size >= 34.dp -> 14.sp
        else -> 12.sp
    }

    Box(
        modifier = modifier
            .size(size)
            .clip(CircleShape)
            .background(bgColor),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = initial,
            color = PrivacyColors.White,
            fontSize = fontSize,
            fontWeight = FontWeight.SemiBold
        )
    }
}
