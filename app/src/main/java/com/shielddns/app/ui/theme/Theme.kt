package com.shielddns.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val BgDeep = Color(0xFF0B1120)
val SurfaceCard = Color(0xFF131C31)
val SurfaceElevated = Color(0xFF1C2742)
val Emerald = Color(0xFF10B981)
val EmeraldDark = Color(0xFF065F46)
val Amber = Color(0xFFF59E0B)
val Crimson = Color(0xFFEF4444)
val SkyBlue = Color(0xFF38BDF8)
val TextPrimary = Color(0xFFF1F5F9)
val TextSecondary = Color(0xFF94A3B8)

private val ShieldColorScheme = darkColorScheme(
    primary = Emerald,
    onPrimary = Color(0xFF042F2E),
    primaryContainer = EmeraldDark,
    onPrimaryContainer = TextPrimary,
    secondary = SkyBlue,
    background = BgDeep,
    onBackground = TextPrimary,
    surface = SurfaceCard,
    onSurface = TextPrimary,
    surfaceVariant = SurfaceElevated,
    onSurfaceVariant = TextSecondary,
    error = Crimson
)

@Composable
fun ShieldDnsTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = ShieldColorScheme,
        content = content
    )
}
