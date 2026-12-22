package dev.lgwacker.colabtunnel.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import dev.lgwacker.colabtunnel.model.TunnelState

/** AMOLED-friendly palette (deep charcoal/black with emerald, amber, cyan and slate accents). */
object TunnelColors {
    val Background = Color(0xFF040607)
    val Card = Color(0xFF0A0F13)
    val CardElevated = Color(0xFF11181E)
    val Border = Color(0xFF1C2830)

    val Emerald = Color(0xFF34D399)
    val EmeraldDim = Color(0xFF064E3B)
    val Amber = Color(0xFFFBBF24)
    val AmberDim = Color(0xFF3B2A06)
    val Cyan = Color(0xFF22D3EE)
    val Slate = Color(0xFF94A3B8)

    val Red = Color(0xFFF87171)
    val RedDim = Color(0xFF450A0A)
}

private val AmoledDarkColorScheme = darkColorScheme(
    primary = TunnelColors.Emerald,
    onPrimary = Color(0xFF03140E),
    primaryContainer = TunnelColors.EmeraldDim,
    onPrimaryContainer = Color(0xFFD1FAE5),
    secondary = TunnelColors.Amber,
    onSecondary = Color(0xFF1F1300),
    secondaryContainer = TunnelColors.AmberDim,
    onSecondaryContainer = Color(0xFFFEF3C7),
    tertiary = TunnelColors.Cyan,
    onTertiary = Color(0xFF04222B),
    tertiaryContainer = Color(0xFF0E3A46),
    onTertiaryContainer = Color(0xFFCFFAFE),
    background = TunnelColors.Background,
    onBackground = Color(0xFFE6EDF3),
    surface = TunnelColors.Card,
    onSurface = Color(0xFFE6EDF3),
    surfaceVariant = TunnelColors.CardElevated,
    onSurfaceVariant = TunnelColors.Slate,
    outline = Color(0xFF33414D),
    outlineVariant = TunnelColors.Border,
    error = TunnelColors.Red,
    onError = Color(0xFF2B0606),
    errorContainer = TunnelColors.RedDim,
    onErrorContainer = Color(0xFFFECACA),
    scrim = Color(0xFF000000),
)

@Composable
fun ColabTunnelTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = AmoledDarkColorScheme,
        content = content,
    )
}

fun tunnelStateColor(state: TunnelState): Color = when (state) {
    TunnelState.CONNECTED -> TunnelColors.Emerald
    TunnelState.STANDBY -> TunnelColors.Amber
    TunnelState.CONNECTING -> TunnelColors.Cyan
    TunnelState.VM_RECYCLING -> TunnelColors.Cyan
    TunnelState.VM_STOPPED -> TunnelColors.Slate
    TunnelState.ERROR -> TunnelColors.Red
    TunnelState.STOPPED -> TunnelColors.Slate
}
