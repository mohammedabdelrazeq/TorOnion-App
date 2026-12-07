package com.sakarya.toronion.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable

private val PrivacyLightColorScheme = lightColorScheme(
    primary = PrivacyColors.Teal,
    onPrimary = PrivacyColors.White,
    primaryContainer = PrivacyColors.TealContainer,
    onPrimaryContainer = PrivacyColors.TealOnContainer,

    secondary = PrivacyColors.Slate700,
    onSecondary = PrivacyColors.White,
    secondaryContainer = PrivacyColors.SoftSurface,
    onSecondaryContainer = PrivacyColors.Slate900,

    tertiary = PrivacyColors.Emerald,
    onTertiary = PrivacyColors.White,
    tertiaryContainer = PrivacyColors.EmeraldSoft,
    onTertiaryContainer = PrivacyColors.EmeraldDark,

    background = PrivacyColors.White,
    onBackground = PrivacyColors.Slate900,

    surface = PrivacyColors.White,
    onSurface = PrivacyColors.Slate900,
    surfaceVariant = PrivacyColors.SoftSurface,
    onSurfaceVariant = PrivacyColors.Slate500,

    surfaceContainerLowest = PrivacyColors.White,
    surfaceContainerLow = PrivacyColors.ElevatedSurface,
    surfaceContainer = PrivacyColors.SoftSurface,
    surfaceContainerHigh = PrivacyColors.IncomingBubble,
    surfaceContainerHighest = PrivacyColors.IncomingBubble,

    outline = PrivacyColors.BorderStrong,
    outlineVariant = PrivacyColors.Divider,

    error = PrivacyColors.Crimson,
    onError = PrivacyColors.White,
    errorContainer = PrivacyColors.CrimsonSoft,
    onErrorContainer = PrivacyColors.CrimsonDark
)

@Composable
fun ToronionTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = PrivacyLightColorScheme,
        typography = Typography,
        content = content
    )
}
