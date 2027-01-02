package dev.lgwacker.colabtunnel.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import dev.lgwacker.colabtunnel.model.QuotaStatus
import dev.lgwacker.colabtunnel.model.TunnelState

/** Nocturne Titanium (A3): pitch-black OLED base, machined titanium surfaces, monochrome text. */
object TunnelColors {
    val Background = Color(0xFF000000)       // true OLED pitch black
    val SurfaceCard = Color(0xFF111113)      // machined dark titanium
    val SurfaceControl = Color(0xFF1B1B1F)   // monochrome pill/button fill
    val BorderSubtle = Color(0xFF242428)     // 1dp hairline card border
    val BorderControl = Color(0xFF2D2D33)    // 1dp pill/button border

    val TextPrimary = Color(0xFFF4F4F5)      // crisp bone-white
    val TextSecondary = Color(0xFFA1A1AA)    // secondary gray
    val TextMuted = Color(0xFF8E8E98)        // muted zinc

    val LiveEmerald = Color(0xFF22C55E)      // ONLY tiny live status dots
    val QuotaBarHealthy = Color(0xFFE4E4E7)  // solid current fill (healthy)
    val QuotaBarProjected = Color(0xFF3F3F46)// translucent projected extension (healthy)
    val QuotaTrack = Color(0xFF222226)       // bar track

    val StatusAmber = Color(0xFFF59E0B)      // ONLY warn quota (80-94%), connecting/recycling, restricted battery
    val StatusAmberDim = Color(0xFF2A210B)   // subtle dark tint for amber surface
    val StatusCoral = Color(0xFFEF4444)      // ONLY crit quota (>=95%), error/stopped dot, destructive text
    val StatusCoralDim = Color(0xFF2A1215)   // subtle dark tint for error banner
}

private val NocturneTitaniumDarkColorScheme = darkColorScheme(
    primary = TunnelColors.TextPrimary,
    onPrimary = TunnelColors.Background,
    primaryContainer = TunnelColors.SurfaceControl,
    onPrimaryContainer = TunnelColors.TextPrimary,
    secondary = TunnelColors.TextSecondary,
    onSecondary = TunnelColors.Background,
    secondaryContainer = TunnelColors.SurfaceControl,
    onSecondaryContainer = TunnelColors.TextPrimary,
    tertiary = TunnelColors.TextSecondary,
    onTertiary = TunnelColors.Background,
    background = TunnelColors.Background,
    onBackground = TunnelColors.TextPrimary,
    surface = TunnelColors.SurfaceCard,
    onSurface = TunnelColors.TextPrimary,
    surfaceVariant = TunnelColors.SurfaceControl,
    onSurfaceVariant = TunnelColors.TextSecondary,
    surfaceContainerLowest = Color(0xFF000000),
    surfaceContainerLow = Color(0xFF0A0A0C),
    surfaceContainer = Color(0xFF111113),
    surfaceContainerHigh = Color(0xFF161619),
    surfaceContainerHighest = Color(0xFF1B1B1F),
    outline = TunnelColors.BorderControl,
    outlineVariant = TunnelColors.BorderSubtle,
    error = TunnelColors.StatusCoral,
    onError = TunnelColors.TextPrimary,
    errorContainer = TunnelColors.StatusCoralDim,
    onErrorContainer = Color(0xFFFCA5A5),
    scrim = Color(0xFF000000),
)

@Composable
fun ColabTunnelTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = NocturneTitaniumDarkColorScheme,
        content = content,
    )
}

fun tunnelStateColor(state: TunnelState): Color = when (state) {
    TunnelState.CONNECTED -> TunnelColors.LiveEmerald
    TunnelState.STANDBY, TunnelState.STOPPED -> TunnelColors.TextMuted
    TunnelState.CONNECTING, TunnelState.RECONNECTING, TunnelState.VM_RECYCLING -> TunnelColors.StatusAmber
    TunnelState.ERROR, TunnelState.VM_STOPPED -> TunnelColors.StatusCoral
}

fun quotaStatusColor(status: QuotaStatus): Color = when (status) {
    QuotaStatus.OK -> TunnelColors.QuotaBarHealthy
    QuotaStatus.WARN -> TunnelColors.StatusAmber
    QuotaStatus.CRIT -> TunnelColors.StatusCoral
}

fun quotaProjectedBarColor(status: QuotaStatus): Color = when (status) {
    QuotaStatus.OK -> TunnelColors.QuotaBarProjected
    QuotaStatus.WARN -> TunnelColors.StatusAmber.copy(alpha = 0.28f)
    QuotaStatus.CRIT -> TunnelColors.StatusCoral.copy(alpha = 0.28f)
}
