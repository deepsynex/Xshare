package com.xshare.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color

val XShareBg = Color(0xFF060D21)
val XShareBgDeep = Color(0xFF040814)
val XShareBgGlow = Color(0xFF0E2356)
val XShareSurface = Color(0xFF0E1730)
val XShareSurfaceAlt = Color(0xFF152040)
val XShareBorder = Color(0xFF1F305C)
val XShareBlue = Color(0xFF1AA7FF)
val XShareBlueDeep = Color(0xFF0062FF)
val XSharePurple = Color(0xFFA05AFF)
val XSharePurpleDeep = Color(0xFF5D46F6)
val XShareCyan = Color(0xFF38BDF8)
val XShareGreen = Color(0xFF22C55E)
val XShareRed = Color(0xFFEF4444)
val XShareOrange = Color(0xFFF59E0B)
val XShareTextPrimary = Color(0xFFF8FAFC)
val XShareTextMuted = Color(0xFF8EA3CF)

val XShareAccentGradient = Brush.linearGradient(listOf(XShareBlue, XShareBlueDeep))
val XShareReceiveGradient = Brush.linearGradient(listOf(XSharePurple, XSharePurpleDeep))
val XShareScreenBgGradient = Brush.verticalGradient(listOf(XShareBgGlow, XShareBg, XShareBgDeep))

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
