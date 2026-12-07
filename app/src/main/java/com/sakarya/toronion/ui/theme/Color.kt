package com.sakarya.toronion.ui.theme

import androidx.compose.ui.graphics.Color
import kotlin.math.abs

/**
 * Minimalist Privacy Light Palette for TorOnion (Signal / Briar inspired).
 * Strictly zero Material 3 default purple/lavender tokens.
 */
object PrivacyColors {
    // Core Surfaces
    val White = Color(0xFFFFFFFF)
    val SoftSurface = Color(0xFFF4F6F8)
    val ElevatedSurface = Color(0xFFFAFBFC)
    val IncomingBubble = Color(0xFFF1F5F9)
    val Divider = Color(0xFFE2E8F0)
    val BorderStrong = Color(0xFFCBD5E1)

    // Ink / Typography
    val Slate900 = Color(0xFF0F172A)
    val Slate700 = Color(0xFF334155)
    val Slate500 = Color(0xFF64748B)
    val Slate400 = Color(0xFF94A3B8)

    // Primary Privacy Accent (Deep Privacy Teal)
    val Teal = Color(0xFF0F766E)
    val TealDark = Color(0xFF115E59)
    val TealContainer = Color(0xFFE6F4F1)
    val TealOnContainer = Color(0xFF0D4A45)

    // Semantic Status Accents
    val Emerald = Color(0xFF10B981)
    val EmeraldDark = Color(0xFF047857)
    val EmeraldSoft = Color(0xFFECFDF5)

    val Amber = Color(0xFFD97706)
    val AmberDark = Color(0xFFB45309)
    val AmberSoft = Color(0xFFFFFBEB)

    val Crimson = Color(0xFFDC2626)
    val CrimsonDark = Color(0xFFB91C1C)
    val CrimsonSoft = Color(0xFFFEF2F2)

    // Dark Terminal / Crypto Inspector Surface
    val ConsoleBackground = Color(0xFF0F172A)
    val ConsoleText = Color(0xFFE2E8F0)
    val ConsoleMuted = Color(0xFF94A3B8)
    val ConsoleGreen = Color(0xFF34D399)
    val ConsoleAmber = Color(0xFFFBBF24)
    val ConsoleRed = Color(0xFFF87171)

    // Deterministic muted avatar tones (crisp white initials on muted deep colors)
    val AvatarPalette = listOf(
        Color(0xFF0F766E), // Deep Teal
        Color(0xFF1E3A5F), // Slate Navy
        Color(0xFF047857), // Forest Emerald
        Color(0xFF475569), // Steel Slate
        Color(0xFF0E7490), // Deep Cyan
        Color(0xFF9A3412), // Warm Terracotta
        Color(0xFF3F6212), // Deep Olive
        Color(0xFF334155)  // Charcoal Slate
    )

    fun avatarColorFor(seed: String): Color {
        if (seed.isBlank()) return Teal
        val idx = abs(seed.hashCode()) % AvatarPalette.size
        return AvatarPalette[idx]
    }
}
