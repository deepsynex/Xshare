package com.xshare.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color

val XShareBg = Color(0xFF0A0D16)
val XShareSurface = Color(0xFF131826)
val XShareSurfaceAlt = Color(0xFF1C2338)
val XShareBlue = Color(0xFF3B82F6)
val XSharePurple = Color(0xFF8B5CF6)
val XShareCyan = Color(0xFF22D3EE)
val XShareGreen = Color(0xFF10B981)
val XShareRed = Color(0xFFEF4444)
val XShareTextPrimary = Color(0xFFF8FAFC)
val XShareTextMuted = Color(0xFF94A3B8)

val XShareAccentGradient = Brush.linearGradient(listOf(XShareBlue, XSharePurple))

private val DarkScheme = darkColorScheme(
    primary = XShareBlue,
    secondary = XSharePurple,
    tertiary = XShareCyan,
    background = XShareBg,
    surface = XShareSurface,
    surfaceVariant = XShareSurfaceAlt,
    onBackground = XShareTextPrimary,
    onSurface = XShareTextPrimary,
    onSurfaceVariant = XShareTextMuted,
)

@Composable
fun XShareTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DarkScheme,
        content = content
    )
}
