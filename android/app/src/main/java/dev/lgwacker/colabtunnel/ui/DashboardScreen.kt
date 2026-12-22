package dev.lgwacker.colabtunnel.ui

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.rounded.BatteryAlert
import androidx.compose.material.icons.rounded.Bedtime
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.compose.LocalLifecycleOwner
import dev.lgwacker.colabtunnel.model.ChannelStatus
import dev.lgwacker.colabtunnel.model.OAuthTokenResponse
import dev.lgwacker.colabtunnel.model.TunnelPorts
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.model.displayLabel
import dev.lgwacker.colabtunnel.model.formatBytes
import dev.lgwacker.colabtunnel.model.formatIdleCountdown
import dev.lgwacker.colabtunnel.model.shortDescription
import dev.lgwacker.colabtunnel.mobile.Mobile
import dev.lgwacker.colabtunnel.security.OAuthCredentials
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.service.TunnelForegroundService
import dev.lgwacker.colabtunnel.ui.theme.TunnelColors
import dev.lgwacker.colabtunnel.ui.theme.tunnelStateColor
import dev.lgwacker.colabtunnel.updater.ReleaseInfo
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    vault: Vault,
    status: TunnelStatus,
    isServiceRunning: Boolean,
    showOAuthDialog: Boolean,
    onShowOAuthDialogChange: (Boolean) -> Unit,
    showSettings: Boolean,
    onShowSettingsChange: (Boolean) -> Unit,
    onReimportBundle: () -> Unit,
    onVaultWiped: () -> Unit,
    updateState: UpdateUiState,
    onCheckUpdates: () -> Unit,
    onStartUpdate: (ReleaseInfo) -> Unit,
    onInstallReadyApk: (ReleaseInfo, File) -> Unit,
    onRefreshUpdatePermission: () -> Unit,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    val currentOnRefreshUpdatePermission by rememberUpdatedState(onRefreshUpdatePermission)

    DisposableEffect(lifecycleOwner) {
        val observer = object : LifecycleEventObserver {
            override fun onStateChanged(source: LifecycleOwner, event: Lifecycle.Event) {
                if (event == Lifecycle.Event.ON_RESUME) {
                    currentOnRefreshUpdatePermission()
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    Scaffold(
        modifier = Modifier
            .fillMaxSize()
            .background(TunnelColors.Background),
        containerColor = TunnelColors.Background,
        contentColor = MaterialTheme.colorScheme.onBackground,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "Colab Tunnel",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = "sessão ${status.sessionName.ifBlank { "—" }}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = TunnelColors.Background,
                    titleContentColor = MaterialTheme.colorScheme.onBackground,
                    actionIconContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                ),
                actions = {
                    IconButton(onClick = { onShowOAuthDialogChange(true) }) {
                        Icon(
                            imageVector = Icons.Rounded.Key,
                            contentDescription = "Reautenticar OAuth",
                        )
                    }
                    IconButton(onClick = { onShowSettingsChange(true) }) {
                        Icon(
                            imageVector = Icons.Filled.Settings,
                            contentDescription = "Configurações",
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(top = 4.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (
                updateState is UpdateUiState.Available ||
                updateState is UpdateUiState.Downloading ||
                updateState is UpdateUiState.ReadyToInstall
            ) {
                UpdateBannerCard(
                    updateState = updateState,
                    onStartUpdate = onStartUpdate,
                    onInstallReadyApk = onInstallReadyApk,
                )
            }
            StatusHeroCard(status = status)
            ActionButtons(status = status, isServiceRunning = isServiceRunning)
            SectionTitle("Canais")
            ChannelCountersRow(status = status)
            BatteryOptimizationCard()
            AdbUsbCard()
        }
    }

    if (showSettings) {
        SettingsSheet(
            vault = vault,
            updateState = updateState,
            onCheckUpdates = onCheckUpdates,
            onStartUpdate = onStartUpdate,
            onInstallReadyApk = onInstallReadyApk,
            onDismiss = { onShowSettingsChange(false) },
            onReimportBundle = {
                onShowSettingsChange(false)
                onReimportBundle()
            },
            onVaultWiped = {
                onShowSettingsChange(false)
                onVaultWiped()
            },
        )
    }

    if (showOAuthDialog) {
        OAuthReauthDialog(
            vault = vault,
            onDismiss = { onShowOAuthDialogChange(false) },
            onSuccess = { onShowOAuthDialogChange(false) },
        )
    }
}

@Composable
private fun UpdateBannerCard(
    updateState: UpdateUiState,
    onStartUpdate: (ReleaseInfo) -> Unit,
    onInstallReadyApk: (ReleaseInfo, File) -> Unit,
) {
    when (updateState) {
        is UpdateUiState.Available -> {
            val release = updateState.release
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = TunnelColors.Card,
                border = BorderStroke(1.dp, TunnelColors.Cyan.copy(alpha = 0.45f)),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Nova versão ${release.tagName} disponível",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = "APK assinado • verificação SHA-256",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Button(
                            onClick = { onStartUpdate(release) },
                            shape = RoundedCornerShape(12.dp),
                            contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TunnelColors.Cyan,
                                contentColor = Color(0xFF04222B),
                            ),
                        ) {
                            Text("Atualizar", fontWeight = FontWeight.SemiBold, maxLines = 1)
                        }
                    }
                    updateState.errorMessage?.let { message ->
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            color = TunnelColors.RedDim.copy(alpha = 0.5f),
                            shape = RoundedCornerShape(10.dp),
                        ) {
                            Row(
                                modifier = Modifier.padding(10.dp),
                                verticalAlignment = Alignment.Top,
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Warning,
                                    contentDescription = null,
                                    tint = TunnelColors.Red,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = message,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color(0xFFFECACA),
                                )
                            }
                        }
                    }
                }
            }
        }

        is UpdateUiState.Downloading -> {
            val release = updateState.release
            val fraction = updateState.progress ?: if (updateState.totalBytes > 0L) {
                (updateState.bytesRead.toFloat() / updateState.totalBytes.toFloat()).coerceIn(0f, 1f)
            } else {
                null
            }
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = TunnelColors.Card,
                border = BorderStroke(1.dp, TunnelColors.Cyan.copy(alpha = 0.45f)),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Baixando ${release.tagName}...",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    if (fraction != null) {
                        LinearProgressIndicator(
                            progress = { fraction.coerceIn(0f, 1f) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp),
                            color = TunnelColors.Cyan,
                            trackColor = TunnelColors.Border,
                        )
                    } else {
                        LinearProgressIndicator(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp),
                            color = TunnelColors.Cyan,
                            trackColor = TunnelColors.Border,
                        )
                    }
                    val progressLabel = if (updateState.totalBytes > 0L) {
                        "${formatBytes(updateState.bytesRead)} / ${formatBytes(updateState.totalBytes)}"
                    } else {
                        "${formatBytes(updateState.bytesRead)} baixados"
                    }
                    Text(
                        text = progressLabel,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        is UpdateUiState.ReadyToInstall -> {
            val release = updateState.release
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = TunnelColors.Card,
                border = BorderStroke(1.dp, TunnelColors.Cyan.copy(alpha = 0.45f)),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "${release.tagName} verificado (SHA-256 OK)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    updateState.infoMessage?.let { message ->
                        Text(
                            text = message,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Button(
                        onClick = { onInstallReadyApk(release, updateState.apkFile) },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = TunnelColors.Cyan,
                            contentColor = Color(0xFF04222B),
                        ),
                    ) {
                        Text(
                            text = if (updateState.needsPermission) "Permitir e instalar" else "Instalar",
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        else -> Unit
    }
}

@Composable
private fun StatusHeroCard(status: TunnelStatus) {
    val accent = tunnelStateColor(status.state)
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        color = TunnelColors.Card,
        border = BorderStroke(1.dp, accent.copy(alpha = 0.30f)),
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                StatusPill(state = status.state, accent = accent)
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = TunnelColors.CardElevated,
                    border = BorderStroke(1.dp, TunnelColors.Border),
                ) {
                    Text(
                        text = "sessão ${status.sessionName.ifBlank { "—" }}",
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = status.state.shortDescription,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                if (status.detail.isNotBlank()) {
                    Text(
                        text = status.detail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (status.lastError.isNotBlank()) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    color = TunnelColors.RedDim.copy(alpha = 0.5f),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Warning,
                            contentDescription = null,
                            tint = TunnelColors.Red,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = status.lastError,
                            style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFFFECACA),
                        )
                    }
                }
            }

            HorizontalDivider(color = TunnelColors.Border)

            Row(modifier = Modifier.fillMaxWidth()) {
                InfoStat(
                    label = "Conexões ativas",
                    value = status.activeConnections.toString(),
                    modifier = Modifier.weight(1f),
                )
                InfoStat(
                    label = if (status.idleTimeoutSeconds == 0) "Timeout" else "Ocioso em",
                    value = formatIdleCountdown(
                        status.idleTimeoutSeconds,
                        status.idleRemainingSeconds,
                    ),
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun StatusPill(state: TunnelState, accent: Color) {
    val transition = rememberInfiniteTransition(label = "statusPill")
    val dotAlpha by transition.animateFloat(
        initialValue = 1f,
        targetValue = if (state == TunnelState.CONNECTING) 0.25f else 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 700, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "statusDotAlpha",
    )
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = accent.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, accent.copy(alpha = 0.35f)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .alpha(dotAlpha)
                    .background(accent, CircleShape),
            )
            Spacer(Modifier.width(7.dp))
            Text(
                text = state.displayLabel,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = accent,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun InfoStat(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
        )
    }
}

@Composable
private fun ActionButtons(status: TunnelStatus, isServiceRunning: Boolean) {
    val context = LocalContext.current
    val state = status.state
    val canConnect = state != TunnelState.CONNECTING && state != TunnelState.CONNECTED
    val canSleep = state != TunnelState.STOPPED
    val canStop = isServiceRunning || state != TunnelState.STOPPED

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(
                onClick = { TunnelForegroundService.wake(context) },
                enabled = canConnect,
                modifier = Modifier
                    .weight(1f)
                    .height(52.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TunnelColors.Emerald,
                    contentColor = Color(0xFF03140E),
                    disabledContainerColor = TunnelColors.EmeraldDim.copy(alpha = 0.35f),
                    disabledContentColor = TunnelColors.Slate,
                ),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Bolt,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text("Conectar", fontWeight = FontWeight.SemiBold, maxLines = 1)
            }
            Button(
                onClick = { TunnelForegroundService.sleep(context) },
                enabled = canSleep,
                modifier = Modifier
                    .weight(1f)
                    .height(52.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TunnelColors.AmberDim,
                    contentColor = TunnelColors.Amber,
                    disabledContainerColor = TunnelColors.CardElevated,
                    disabledContentColor = TunnelColors.Slate.copy(alpha = 0.5f),
                ),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Bedtime,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text("Dormir", fontWeight = FontWeight.SemiBold, maxLines = 1)
            }
        }
        OutlinedButton(
            onClick = { TunnelForegroundService.stop(context) },
            enabled = canStop,
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(
                1.dp,
                TunnelColors.Red.copy(alpha = if (canStop) 0.45f else 0.15f),
            ),
            colors = ButtonDefaults.outlinedButtonColors(
                contentColor = TunnelColors.Red,
                disabledContentColor = TunnelColors.Slate.copy(alpha = 0.45f),
            ),
        ) {
            Icon(
                imageVector = Icons.Rounded.PowerSettingsNew,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text("Parar serviço", fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text = text,
        modifier = Modifier.padding(top = 2.dp, start = 2.dp),
        style = MaterialTheme.typography.titleSmall,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun ChannelCountersRow(status: TunnelStatus) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        ChannelCounterCard(
            title = "T3",
            channel = status.t3,
            accent = TunnelColors.Emerald,
            modifier = Modifier.weight(1f),
        )
        ChannelCounterCard(
            title = "OpenCode",
            channel = status.opencode,
            accent = TunnelColors.Cyan,
            modifier = Modifier.weight(1f),
        )
        ChannelCounterCard(
            title = "SOCKS5",
            channel = status.socks5,
            accent = TunnelColors.Amber,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun ChannelCounterCard(
    title: String,
    channel: ChannelStatus,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    val enabled = channel.enabled
    val activeLabel = when {
        !enabled -> "desativado"
        channel.active == 1 -> "1 ativa"
        else -> "${channel.active} ativas"
    }
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(18.dp),
        color = TunnelColors.Card,
        border = BorderStroke(1.dp, TunnelColors.Border),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .background(
                            color = if (enabled) accent else TunnelColors.Slate.copy(alpha = 0.5f),
                            shape = CircleShape,
                        ),
                )
                Spacer(Modifier.width(5.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = ":${channel.port}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
            )
            Text(
                text = activeLabel,
                style = MaterialTheme.typography.labelSmall,
                color = if (enabled) accent else TunnelColors.Slate,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
            )
            Text(
                text = "TX ${formatBytes(channel.txBytes)}",
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                color = TunnelColors.Slate,
                maxLines = 1,
            )
            Text(
                text = "RX ${formatBytes(channel.rxBytes)}",
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                color = TunnelColors.Slate,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun BatteryOptimizationCard() {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var ignoring by remember { mutableStateOf(isIgnoringBatteryOptimizations(context)) }

    DisposableEffect(lifecycleOwner) {
        val observer = object : LifecycleEventObserver {
            override fun onStateChanged(source: LifecycleOwner, event: Lifecycle.Event) {
                if (event == Lifecycle.Event.ON_RESUME) {
                    ignoring = isIgnoringBatteryOptimizations(context)
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val statusColor = if (ignoring) TunnelColors.Emerald else TunnelColors.Amber
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = TunnelColors.Card,
        border = BorderStroke(1.dp, if (ignoring) TunnelColors.Emerald.copy(alpha = 0.3f) else TunnelColors.Border),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.BatteryAlert,
                    contentDescription = null,
                    tint = statusColor,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "Bateria (Galaxy S23)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = statusColor.copy(alpha = 0.14f),
                ) {
                    Text(
                        text = if (ignoring) "Sem restrições" else "Otimizada",
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        style = MaterialTheme.typography.labelSmall,
                        color = statusColor,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
            Text(
                text = if (ignoring) {
                    "O Android não vai colocar o túnel para dormir. O serviço já está liberado para rodar em segundo plano."
                } else {
                    "Para o túnel continuar em segundo plano, abra as configurações do app e escolha Bateria → Sem restrições."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (!ignoring) {
                OutlinedButton(
                    onClick = { openAppDetailsSettings(context) },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, TunnelColors.Amber.copy(alpha = 0.4f)),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = TunnelColors.Amber),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Abrir configurações do app", fontWeight = FontWeight.Medium)
                }
            }
        }
    }
}

@Composable
private fun AdbUsbCard() {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var expanded by rememberSaveable { mutableStateOf(false) }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = TunnelColors.Card,
        border = BorderStroke(1.dp, TunnelColors.Border),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded }
                    .padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Terminal,
                    contentDescription = null,
                    tint = TunnelColors.Cyan,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(Modifier.width(8.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "PC via USB (ADB)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Encaminhar portas sem Wi-Fi",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Icon(
                    imageVector = if (expanded) Icons.Filled.KeyboardArrowUp else Icons.Filled.KeyboardArrowDown,
                    contentDescription = if (expanded) "Recolher" else "Expandir",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (expanded) {
                HorizontalDivider(color = TunnelColors.Border)
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Conecte o celular ao PC por USB, ative a depuração USB e rode os comandos abaixo no terminal do PC:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    val t3Command = TunnelPorts.adbForwardCommands[0]
                    val opencodeCommand = TunnelPorts.adbForwardCommands[1]
                    AdbCommandRow(
                        command = t3Command,
                        onCopy = {
                            clipboard.setText(AnnotatedString(t3Command))
                            Toast.makeText(context, "Comando copiado", Toast.LENGTH_SHORT).show()
                        },
                    )
                    AdbCommandRow(
                        command = opencodeCommand,
                        onCopy = {
                            clipboard.setText(AnnotatedString(opencodeCommand))
                            Toast.makeText(context, "Comando copiado", Toast.LENGTH_SHORT).show()
                        },
                    )
                    Text(
                        text = "Com o túnel conectado, abra http://127.0.0.1:49378 no navegador do PC.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun AdbCommandRow(command: String, onCopy: () -> Unit) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = Color(0xFF05080B),
        border = BorderStroke(1.dp, TunnelColors.Border),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 12.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = command,
                modifier = Modifier
                    .weight(1f)
                    .padding(vertical = 10.dp),
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = TunnelColors.Cyan,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            IconButton(onClick = onCopy) {
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "Copiar comando",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

@Composable
private fun OAuthReauthDialog(
    vault: Vault,
    onDismiss: () -> Unit,
    onSuccess: () -> Unit,
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var credentials by remember { mutableStateOf<OAuthCredentials?>(null) }
    var loadingCredentials by remember { mutableStateOf(true) }
    var code by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) {
            runCatching { vault.loadOAuthCredentials() }
        }
        credentials = loaded.getOrNull()
        loadingCredentials = false
        if (loaded.isFailure) {
            errorMessage = "Não foi possível ler as credenciais OAuth do cofre: ${
                loaded.exceptionOrNull()?.message ?: "erro desconhecido"
            }"
        } else if (credentials == null) {
            errorMessage = "Credenciais OAuth (client_id/client_secret) não encontradas no cofre."
        }
    }

    fun openGoogleLogin() {
        val creds = credentials ?: return
        try {
            val url = Mobile.buildOAuthURL(creds.clientId)
            openOAuthUrl(context, url)
        } catch (e: Exception) {
            errorMessage = "Falha ao abrir o login Google: ${e.message ?: "erro desconhecido"}"
        }
    }

    fun submitCode() {
        if (busy || loadingCredentials) return
        val creds = credentials ?: return
        val trimmed = code.trim()
        if (trimmed.isEmpty()) {
            errorMessage = "Cole o código de autorização gerado pelo Google."
            return
        }
        busy = true
        errorMessage = null
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val tokenJson = Mobile.exchangeOAuthCode(creds.clientId, creds.clientSecret, trimmed)
                    val token = OAuthTokenResponse.fromJson(tokenJson)
                    if (token.refreshToken.isBlank()) {
                        throw IllegalStateException(
                            "O Google não retornou refresh_token. Tente novamente com prompt=consent.",
                        )
                    }
                    vault.updateOAuthRefreshToken(token.refreshToken)
                }
            }
            busy = false
            if (result.isSuccess) {
                TunnelForegroundService.startOrReload(context.applicationContext)
                onSuccess()
            } else {
                errorMessage = "Falha ao trocar o código OAuth: ${
                    result.exceptionOrNull()?.message ?: "erro desconhecido"
                }"
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = TunnelColors.Card,
        titleContentColor = MaterialTheme.colorScheme.onSurface,
        textContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
        title = { Text("Reautenticar Google OAuth") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "1. Abra o login do Google no Chrome e autorize sua conta.",
                    style = MaterialTheme.typography.bodySmall,
                )
                Button(
                    onClick = { openGoogleLogin() },
                    enabled = !loadingCredentials && credentials != null && !busy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TunnelColors.Emerald,
                        contentColor = Color(0xFF03140E),
                        disabledContainerColor = TunnelColors.EmeraldDim.copy(alpha = 0.35f),
                        disabledContentColor = TunnelColors.Slate,
                    ),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Abrir login Google", fontWeight = FontWeight.SemiBold)
                }
                Text(
                    text = "2. Copie o código exibido pelo Google e cole abaixo.",
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = code,
                    onValueChange = {
                        code = it
                        if (errorMessage != null) errorMessage = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !busy,
                    singleLine = true,
                    label = { Text("Código de autorização") },
                    trailingIcon = {
                        TextButton(
                            onClick = {
                                val pasted = clipboard.getText()?.text
                                if (!pasted.isNullOrBlank()) {
                                    code = pasted.trim()
                                }
                            },
                        ) {
                            Text("Colar", color = TunnelColors.Emerald)
                        }
                    },
                    shape = RoundedCornerShape(12.dp),
                )
                Text(
                    text = "O refresh token é salvo cifrado no cofre e o túnel é recarregado automaticamente.",
                    style = MaterialTheme.typography.labelSmall,
                )
                if (loadingCredentials) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = TunnelColors.Emerald,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Lendo credenciais do cofre...",
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                }
                errorMessage?.let { message ->
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        color = TunnelColors.RedDim.copy(alpha = 0.5f),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text(
                            text = message,
                            modifier = Modifier.padding(10.dp),
                            style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFFFECACA),
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { submitCode() },
                enabled = !busy && !loadingCredentials && credentials != null && code.isNotBlank(),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TunnelColors.Emerald,
                    contentColor = Color(0xFF03140E),
                    disabledContainerColor = TunnelColors.EmeraldDim.copy(alpha = 0.35f),
                    disabledContentColor = TunnelColors.Slate,
                ),
            ) {
                if (busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = Color(0xFF03140E),
                    )
                    Spacer(Modifier.width(8.dp))
                }
                Text(
                    text = if (busy) "Validando..." else "Salvar token",
                    fontWeight = FontWeight.SemiBold,
                )
            }
        },
        dismissButton = {
            TextButton(onClick = { onDismiss() }, enabled = !busy) {
                Text("Cancelar", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
    )
}

private fun isIgnoringBatteryOptimizations(context: Context): Boolean {
    val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
    return powerManager.isIgnoringBatteryOptimizations(context.packageName)
}

private fun openAppDetailsSettings(context: Context) {
    try {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    } catch (_: Exception) {
        Toast.makeText(
            context,
            "Não foi possível abrir as configurações do app.",
            Toast.LENGTH_SHORT,
        ).show()
    }
}

private fun openOAuthUrl(context: Context, url: String) {
    val uri = Uri.parse(url)
    try {
        val customTabsIntent = CustomTabsIntent.Builder()
            .setShowTitle(true)
            .build()
        customTabsIntent.launchUrl(context, uri)
    } catch (_: ActivityNotFoundException) {
        try {
            val fallback = Intent(Intent.ACTION_VIEW, uri).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(fallback)
        } catch (_: ActivityNotFoundException) {
            throw IllegalStateException("Nenhum navegador encontrado neste dispositivo")
        }
    }
}
