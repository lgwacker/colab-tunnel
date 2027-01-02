package dev.lgwacker.colabtunnel.ui

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.os.SystemClock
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
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.rounded.BatteryAlert
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.Bedtime
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.lgwacker.colabtunnel.devicecontrol.ArmSessionActivity
import dev.lgwacker.colabtunnel.model.ChannelStatus
import dev.lgwacker.colabtunnel.model.DeviceControlUiState
import dev.lgwacker.colabtunnel.model.OAuthTokenResponse
import dev.lgwacker.colabtunnel.model.QuotaStatus
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.ServiceQuota
import dev.lgwacker.colabtunnel.model.TunnelPorts
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.model.displayLabel
import dev.lgwacker.colabtunnel.model.formatBytes
import dev.lgwacker.colabtunnel.model.formatDownloadCounter
import dev.lgwacker.colabtunnel.model.formatElapsedShort
import dev.lgwacker.colabtunnel.model.formatIdleCountdown
import dev.lgwacker.colabtunnel.model.formatLocalTimeHHMM
import dev.lgwacker.colabtunnel.model.formatQuotaNumber
import dev.lgwacker.colabtunnel.model.formatQuotaProjectionLabel
import dev.lgwacker.colabtunnel.model.formatReconnectCountdown
import dev.lgwacker.colabtunnel.model.formatRelativeTimestamp
import dev.lgwacker.colabtunnel.model.formatUploadCounter
import dev.lgwacker.colabtunnel.model.shortDescription
import dev.lgwacker.colabtunnel.mobile.Mobile
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.BiometricAuthHelper
import dev.lgwacker.colabtunnel.security.OAuthCredentials
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.service.TunnelServiceClient
import dev.lgwacker.colabtunnel.ui.theme.TunnelColors
import dev.lgwacker.colabtunnel.ui.theme.quotaProjectedBarColor
import dev.lgwacker.colabtunnel.ui.theme.quotaStatusColor
import dev.lgwacker.colabtunnel.ui.theme.tunnelStateColor
import dev.lgwacker.colabtunnel.updater.ReleaseInfo
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/** Números tabulares em fonte monoespaçada para leituras que mudam sem "pular" de largura. */
private val TabularMonoStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontFeatureSettings = "tnum",
)

/** Números tabulares em fonte proporcional para linhas de status sem desperdício de largura. */
private val TabularSansStyle = TextStyle(
    fontFeatureSettings = "tnum",
)

/**
 * Escopo durável fora do ciclo de vida da composição/Activity para persistência em disco e
 * sincronização IPC: fechar uma sheet ou girar a tela no meio de um salvamento nunca cancela a escrita.
 */
internal val DurablePersistenceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

@Composable
fun DashboardScreen(
    vault: Vault,
    appPrefs: AppPrefs,
    serviceClient: TunnelServiceClient,
    status: TunnelStatus,
    isServiceRunning: Boolean,
    quotasState: QuotasUiState,
    deviceControlState: DeviceControlUiState,
    onAuthenticate: DeviceControlAuthenticator,
    onRefreshQuotas: () -> Unit,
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
    persistenceScope: CoroutineScope = DurablePersistenceScope,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val resumeScope = rememberCoroutineScope()
    val currentOnRefreshUpdatePermission by rememberUpdatedState(onRefreshUpdatePermission)
    val currentIsServiceRunning by rememberUpdatedState(isServiceRunning)

    var accessibilityEnabled by remember { mutableStateOf(false) }
    var deviceControlEnabled by remember { mutableStateOf(false) }
    var autoDisableAccessibility by remember { mutableStateOf(true) }
    var pendingArmUntilElapsedMs by rememberSaveable { mutableLongStateOf(0L) }
    var showDeviceControlSheet by rememberSaveable { mutableStateOf(false) }

    val currentOnAuthenticate by rememberUpdatedState(onAuthenticate)
    val currentDeviceControlArmed by rememberUpdatedState(deviceControlState.armed)
    val currentAutoDisableAccessibility by rememberUpdatedState(autoDisableAccessibility)
    val currentDeviceControlEnabled by rememberUpdatedState(deviceControlEnabled)

    LaunchedEffect(Unit) {
        accessibilityEnabled = withContext(Dispatchers.IO) {
            runCatching { BiometricAuthHelper.isAccessibilityServiceEnabled(context) }.getOrDefault(false)
        }
        val snapshot = withContext(Dispatchers.IO) {
            runCatching { appPrefs.read() }.getOrNull()
        }
        deviceControlEnabled = snapshot?.deviceControlEnabled ?: false
        autoDisableAccessibility = snapshot?.autoDisableAccessibilityOnDisarm ?: true
    }

    LaunchedEffect(deviceControlState.armed, deviceControlState.accessibilityConnected) {
        accessibilityEnabled = withContext(Dispatchers.IO) {
            runCatching { BiometricAuthHelper.isAccessibilityServiceEnabled(context) }.getOrDefault(false)
        }
    }

    fun launchAccessibilityShortcutForArm() {
        val deadline = SystemClock.elapsedRealtime() + AppPrefs.PENDING_ARM_WINDOW_MS
        pendingArmUntilElapsedMs = deadline
        runCatching {
            appPrefs.setPendingArmReturnAsync(AppPrefs.PENDING_ARM_TARGET_DASHBOARD, deadline)
        }
        Toast.makeText(
            context,
            ArmSessionActivity.ACCESSIBILITY_GUIDANCE_TOAST,
            Toast.LENGTH_LONG,
        ).show()
        if (!BiometricAuthHelper.openAccessibilitySettings(context)) {
            pendingArmUntilElapsedMs = 0L
            runCatching { appPrefs.clearPendingArmReturnAsync() }
            Toast.makeText(
                context,
                "Não foi possível abrir as configurações de acessibilidade.",
                Toast.LENGTH_SHORT,
            ).show()
        }
    }

    DisposableEffect(lifecycleOwner) {
        val observer = object : LifecycleEventObserver {
            override fun onStateChanged(source: LifecycleOwner, event: Lifecycle.Event) {
                if (event == Lifecycle.Event.ON_RESUME) {
                    currentOnRefreshUpdatePermission()
                    val deadline = pendingArmUntilElapsedMs
                    if (deadline > 0L) {
                        pendingArmUntilElapsedMs = 0L
                    }
                    resumeScope.launch {
                        val (latestA11y, latestPrefs) = withContext(Dispatchers.IO) {
                            val a11y = runCatching {
                                BiometricAuthHelper.isAccessibilityServiceEnabled(context)
                            }.getOrDefault(false)
                            val prefs = runCatching { appPrefs.read() }.getOrNull()
                            if (!a11y || deadline > 0L) {
                                runCatching { appPrefs.clearPendingArmReturn() }
                            }
                            a11y to prefs
                        }
                        accessibilityEnabled = latestA11y
                        if (latestPrefs != null) {
                            deviceControlEnabled = latestPrefs.deviceControlEnabled
                            autoDisableAccessibility = latestPrefs.autoDisableAccessibilityOnDisarm
                        }
                        if (deadline > 0L) {
                            val now = SystemClock.elapsedRealtime()
                            val latestControlEnabled =
                                latestPrefs?.deviceControlEnabled ?: currentDeviceControlEnabled
                            val latestAutoDisable =
                                latestPrefs?.autoDisableAccessibilityOnDisarm
                                    ?: currentAutoDisableAccessibility
                            if (
                                now <= deadline &&
                                latestA11y &&
                                latestControlEnabled &&
                                !currentDeviceControlArmed
                            ) {
                                currentOnAuthenticate(
                                    "Armar Controle IA",
                                    "Confirme para liberar o controle remoto pelo tempo configurado (TTL).",
                                    { serviceClient.armDeviceControl() },
                                    { message ->
                                        if (latestAutoDisable) {
                                            serviceClient.disableAccessibility()
                                            accessibilityEnabled = false
                                        }
                                        Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
                                    },
                                )
                            }
                        }
                        if (currentIsServiceRunning) {
                            // Garante que o estado da tela esteja sincronizado com o engine ao voltar ao app.
                            serviceClient.syncScreenState()
                        }
                    }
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
        contentColor = TunnelColors.TextPrimary,
        topBar = {
            DashboardTopBar(
                sessionName = status.sessionName,
                onOpenSettings = { onShowSettingsChange(true) },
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
                updateState is UpdateUiState.ReadyToInstall ||
                updateState is UpdateUiState.Installing
            ) {
                UpdateBannerCard(
                    updateState = updateState,
                    onStartUpdate = onStartUpdate,
                    onInstallReadyApk = onInstallReadyApk,
                )
            }
            StatusHeroCard(
                serviceClient = serviceClient,
                status = status,
                isServiceRunning = isServiceRunning,
            )
            if (deviceControlEnabled) {
                DeviceControlCard(
                    state = deviceControlState,
                    accessibilityEnabled = accessibilityEnabled,
                    autoDisableAccessibility = autoDisableAccessibility,
                    onArm = {
                        if (!accessibilityEnabled) {
                            launchAccessibilityShortcutForArm()
                        } else {
                            onAuthenticate(
                                "Armar Controle IA",
                                "Confirme para liberar o controle remoto pelo tempo configurado (TTL).",
                                { serviceClient.armDeviceControl() },
                                { message ->
                                    Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
                                },
                            )
                        }
                    },
                    onDisarm = { serviceClient.disarmDeviceControl() },
                    onOpenSheet = { showDeviceControlSheet = true },
                )
            }
            ChannelsCard(status = status)
            QuotasCard(quotasState = quotasState, onRefreshQuotas = onRefreshQuotas)
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                BatteryStatusPill()
                AdbUsbSection()
            }
        }
    }

    if (showSettings) {
        SettingsSheet(
            vault = vault,
            appPrefs = appPrefs,
            serviceClient = serviceClient,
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
            onOpenOAuthReauth = {
                onShowSettingsChange(false)
                onShowOAuthDialogChange(true)
            },
            onOpenDeviceControl = {
                onShowSettingsChange(false)
                showDeviceControlSheet = true
            },
            onDeviceControlEnabledChange = { enabled -> deviceControlEnabled = enabled },
            persistenceScope = persistenceScope,
        )
    }

    if (showDeviceControlSheet) {
        DeviceControlSheet(
            appPrefs = appPrefs,
            serviceClient = serviceClient,
            deviceControlState = deviceControlState,
            accessibilityEnabled = accessibilityEnabled,
            onAuthenticate = onAuthenticate,
            onDeviceControlEnabledChange = { enabled -> deviceControlEnabled = enabled },
            onAutoDisableAccessibilityChange = { enabled -> autoDisableAccessibility = enabled },
            onAccessibilityEnabledRefresh = {
                accessibilityEnabled = runCatching {
                    BiometricAuthHelper.isAccessibilityServiceEnabled(context)
                }.getOrDefault(false)
            },
            onRequestDirectArmShortcut = {
                showDeviceControlSheet = false
                launchAccessibilityShortcutForArm()
            },
            onDismiss = { showDeviceControlSheet = false },
            persistenceScope = persistenceScope,
        )
    }

    if (showOAuthDialog) {
        OAuthReauthDialog(
            vault = vault,
            serviceClient = serviceClient,
            onDismiss = { onShowOAuthDialogChange(false) },
            onSuccess = { onShowOAuthDialogChange(false) },
        )
    }
}

// ---------------------------------------------------------------------
// Top bar + tunnel emblem
// ---------------------------------------------------------------------

@Composable
private fun DashboardTopBar(
    sessionName: String,
    onOpenSettings: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(TunnelColors.Background)
            .statusBarsPadding()
            .padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TunnelMark(
            modifier = Modifier.size(30.dp),
            color = TunnelColors.TextPrimary,
        )
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = "Colab Tunnel",
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = TunnelColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = "sessão ${sessionName.ifBlank { "—" }}",
                fontSize = 13.sp,
                color = TunnelColors.TextMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        IconButton(onClick = onOpenSettings) {
            Icon(
                imageVector = Icons.Outlined.Settings,
                contentDescription = "Configurações",
                tint = TunnelColors.TextSecondary,
                modifier = Modifier.size(24.dp),
            )
        }
    }
}

/**
 * Marca do túnel: dois arcos concêntricos (~215°, abertos embaixo) em traço monoespaçado.
 */
@Composable
internal fun TunnelMark(
    modifier: Modifier = Modifier,
    color: Color = TunnelColors.TextPrimary,
    outerStrokeWidth: Dp = 2.6.dp,
    innerStrokeWidth: Dp = 2.4.dp,
) {
    Canvas(modifier = modifier) {
        val side = size.minDimension
        val outerStroke = outerStrokeWidth.toPx()
        val innerStroke = innerStrokeWidth.toPx()
        val outerInset = outerStroke / 2f
        drawArc(
            color = color,
            startAngle = 162.5f,
            sweepAngle = 215f,
            useCenter = false,
            topLeft = Offset(outerInset, outerInset),
            size = Size(side - outerInset * 2f, side - outerInset * 2f),
            style = Stroke(width = outerStroke, cap = StrokeCap.Round),
        )
        val innerInset = side * (6.8f / 30f)
        drawArc(
            color = color,
            startAngle = 162.5f,
            sweepAngle = 215f,
            useCenter = false,
            topLeft = Offset(innerInset, innerInset),
            size = Size(side - innerInset * 2f, side - innerInset * 2f),
            style = Stroke(width = innerStroke, cap = StrokeCap.Round),
        )
    }
}

// ---------------------------------------------------------------------
// Update banner (only renders while an update is actionable)
// ---------------------------------------------------------------------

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
                shape = RoundedCornerShape(16.dp),
                color = TunnelColors.SurfaceCard,
                border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Nova versão ${release.tagName} disponível",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = TunnelColors.TextPrimary,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "APK assinado • verificação SHA-256",
                                fontSize = 12.sp,
                                color = TunnelColors.TextSecondary,
                            )
                        }
                        Spacer(Modifier.width(10.dp))
                        Button(
                            onClick = { onStartUpdate(release) },
                            shape = RoundedCornerShape(50),
                            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TunnelColors.TextPrimary,
                                contentColor = TunnelColors.Background,
                            ),
                        ) {
                            Text(
                                text = "Atualizar",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                            )
                        }
                    }
                    updateState.errorMessage?.let { message ->
                        CoralNotice(message = message)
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
                shape = RoundedCornerShape(16.dp),
                color = TunnelColors.SurfaceCard,
                border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Baixando ${release.tagName}...",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TunnelColors.TextPrimary,
                    )
                    if (fraction != null) {
                        LinearProgressIndicator(
                            progress = { fraction.coerceIn(0f, 1f) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp),
                            color = TunnelColors.TextPrimary,
                            trackColor = TunnelColors.QuotaTrack,
                            strokeCap = StrokeCap.Round,
                            gapSize = 0.dp,
                            drawStopIndicator = {},
                        )
                    } else {
                        LinearProgressIndicator(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(4.dp),
                            color = TunnelColors.TextPrimary,
                            trackColor = TunnelColors.QuotaTrack,
                            strokeCap = StrokeCap.Round,
                            gapSize = 0.dp,
                        )
                    }
                    val progressLabel = if (updateState.totalBytes > 0L) {
                        "${formatBytes(updateState.bytesRead)} / ${formatBytes(updateState.totalBytes)}"
                    } else {
                        "${formatBytes(updateState.bytesRead)} baixados"
                    }
                    Text(
                        text = progressLabel,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TunnelColors.TextSecondary,
                    )
                }
            }
        }

        is UpdateUiState.Installing -> {
            val release = updateState.release
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = TunnelColors.SurfaceCard,
                border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Instalando ${release.tagName}...",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TunnelColors.TextPrimary,
                    )
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(4.dp),
                        color = TunnelColors.TextPrimary,
                        trackColor = TunnelColors.QuotaTrack,
                        strokeCap = StrokeCap.Round,
                        gapSize = 0.dp,
                    )
                    Text(
                        text = updateState.message,
                        fontSize = 12.sp,
                        color = TunnelColors.TextSecondary,
                    )
                }
            }
        }

        is UpdateUiState.ReadyToInstall -> {
            val release = updateState.release
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = TunnelColors.SurfaceCard,
                border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "${release.tagName} verificado (SHA-256 OK)",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = TunnelColors.TextPrimary,
                    )
                    updateState.infoMessage?.let { message ->
                        Text(
                            text = message,
                            fontSize = 12.sp,
                            color = TunnelColors.TextSecondary,
                        )
                    }
                    Button(
                        onClick = { onInstallReadyApk(release, updateState.apkFile) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(40.dp),
                        shape = RoundedCornerShape(50),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = TunnelColors.TextPrimary,
                            contentColor = TunnelColors.Background,
                        ),
                    ) {
                        Text(
                            text = if (updateState.needsPermission) "Permitir e instalar" else "Instalar",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        else -> Unit
    }
}

// ---------------------------------------------------------------------
// Hero status card
// ---------------------------------------------------------------------

@Composable
private fun StatusHeroCard(
    serviceClient: TunnelServiceClient,
    status: TunnelStatus,
    isServiceRunning: Boolean,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    val accent = tunnelStateColor(status.state)
    val showingActiveState = status.state == TunnelState.CONNECTED ||
        status.state == TunnelState.CONNECTING ||
        status.state == TunnelState.RECONNECTING
    val runningOrActive = isServiceRunning || status.isRunning

    // Ticker leve apenas em primeiro plano: repeatOnLifecycle(STARTED) cancela o loop ao ir para
    // segundo plano ou apagar a tela, garantindo zero wakeups fora de uso.
    var nowUnix by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(lifecycleOwner, status.state, status.connectedSinceUnix) {
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            nowUnix = System.currentTimeMillis() / 1000L
            while (status.state == TunnelState.CONNECTED) {
                delay(15_000L)
                nowUnix = System.currentTimeMillis() / 1000L
            }
        }
    }

    // Contagem regressiva local da janela de reconexão: só roda em primeiro plano enquanto
    // RECONNECTING está ativo e decrementa até zero, sem wakeups em segundo plano.
    var reconnectRemaining by remember { mutableIntStateOf(0) }
    LaunchedEffect(lifecycleOwner, status.state, status.reconnectRemainingSeconds) {
        if (status.state != TunnelState.RECONNECTING) {
            reconnectRemaining = 0
            return@LaunchedEffect
        }
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            reconnectRemaining = status.reconnectRemainingSeconds.coerceAtLeast(0)
            while (reconnectRemaining > 0) {
                delay(1_000L)
                reconnectRemaining -= 1
            }
        }
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = TunnelColors.SurfaceCard,
        border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                StatusDot(state = status.state, color = accent)
                Spacer(Modifier.width(10.dp))
                Text(
                    text = status.state.displayLabel,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(Modifier.height(8.dp))
            val lastSleepHHMM = if (status.lastSleepUnix > 0L) {
                formatLocalTimeHHMM(status.lastSleepUnix)
            } else {
                ""
            }
            val subtitle: String
            val secondaryLine: String?
            when (status.state) {
                TunnelState.CONNECTED -> {
                    val connectionsLabel = if (status.activeConnections == 1) {
                        "1 ativa"
                    } else {
                        "${status.activeConnections} ativas"
                    }
                    val elapsed = formatElapsedShort(status.connectedSinceUnix, nowUnix)
                    subtitle = when {
                        elapsed == "agora" -> "Conectado agora • $connectionsLabel"
                        elapsed.isNotEmpty() -> "Conectado há $elapsed • $connectionsLabel"
                        else -> "Ocioso em ${
                            formatIdleCountdown(status.idleTimeoutSeconds, status.idleRemainingSeconds)
                        } • $connectionsLabel"
                    }
                    val idlePolicy = if (status.idleTimeoutSeconds > 0) {
                        val timeoutLabel = if (
                            status.idleTimeoutSeconds % 60 == 0 && status.idleTimeoutSeconds >= 60
                        ) {
                            "${status.idleTimeoutSeconds / 60}m"
                        } else {
                            formatIdleCountdown(status.idleTimeoutSeconds, status.idleTimeoutSeconds)
                        }
                        "Ocioso $timeoutLabel"
                    } else {
                        "Sono automático desativado"
                    }
                    secondaryLine = if (lastSleepHHMM.isNotEmpty()) {
                        "$idlePolicy · último sono $lastSleepHHMM"
                    } else {
                        idlePolicy
                    }
                }
                TunnelState.RECONNECTING -> {
                    subtitle = status.detail.ifBlank { status.state.shortDescription }
                    secondaryLine = if (status.reconnectGraceSeconds > 0 && reconnectRemaining > 0) {
                        "Tentando manter túnel · ${formatReconnectCountdown(reconnectRemaining)} restantes"
                    } else if (status.reconnectGraceSeconds > 0) {
                        "Janela de reconexão ativa"
                    } else {
                        null
                    }
                }
                TunnelState.STANDBY -> {
                    subtitle = if (lastSleepHHMM.isNotEmpty()) {
                        "Dormiu às $lastSleepHHMM • acorda ao abrir o T3"
                    } else {
                        "Acorda automaticamente ao abrir o T3"
                    }
                    secondaryLine = status.detail.takeIf { it.contains("sem rede", ignoreCase = true) }
                }
                else -> {
                    subtitle = status.detail.ifBlank { status.state.shortDescription }
                    secondaryLine = null
                }
            }
            Text(
                text = subtitle,
                style = TabularSansStyle,
                fontSize = 13.sp,
                color = TunnelColors.TextSecondary,
            )
            if (secondaryLine != null) {
                Spacer(Modifier.height(3.dp))
                Text(
                    text = secondaryLine,
                    style = TabularSansStyle,
                    fontSize = 12.sp,
                    color = TunnelColors.TextMuted,
                    maxLines = 2,
                )
            }

            if (status.lastError.isNotBlank()) {
                Spacer(Modifier.height(12.dp))
                CoralNotice(message = status.lastError)
            }

            Spacer(Modifier.height(16.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                HeroPillButton(
                    icon = if (showingActiveState) Icons.Rounded.Bedtime else Icons.Rounded.Bolt,
                    label = if (showingActiveState) "Dormir" else "Conectar",
                    onClick = {
                        if (showingActiveState) {
                            serviceClient.sleep()
                        } else {
                            serviceClient.wake()
                        }
                    },
                )
                Spacer(Modifier.width(10.dp))
                HeroPillButton(
                    icon = Icons.Rounded.Refresh,
                    label = "Reconectar",
                    enabled = isServiceRunning || status.state != TunnelState.STOPPED,
                    onClick = { serviceClient.reconnect() },
                )
                Spacer(Modifier.weight(1f))
                PowerCircleButton(
                    active = runningOrActive,
                    onClick = {
                        if (isServiceRunning || status.isRunning) {
                            serviceClient.stop()
                        } else {
                            serviceClient.startStandby()
                        }
                    },
                )
            }
        }
    }
}

@Composable
private fun StatusDot(state: TunnelState, color: Color) {
    val dotAlpha: State<Float>? =
        if (state == TunnelState.CONNECTING || state == TunnelState.RECONNECTING) {
            val transition = rememberInfiniteTransition(label = "statusDot")
            transition.animateFloat(
                initialValue = 1f,
                targetValue = 0.25f,
                animationSpec = infiniteRepeatable(
                    animation = tween(durationMillis = 700, easing = LinearEasing),
                    repeatMode = RepeatMode.Reverse,
                ),
                label = "statusDotAlpha",
            )
        } else {
            null
        }
    Box(
        modifier = Modifier
            .size(8.dp)
            .graphicsLayer { alpha = dotAlpha?.value ?: 1f }
            .background(color, CircleShape),
    )
}

@Composable
private fun HeroPillButton(
    icon: ImageVector,
    label: String,
    onClick: () -> Unit,
    enabled: Boolean = true,
) {
    val contentColor = if (enabled) TunnelColors.TextPrimary else TunnelColors.TextMuted
    Surface(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier.height(40.dp),
        shape = RoundedCornerShape(50),
        color = TunnelColors.SurfaceControl,
        border = BorderStroke(1.dp, TunnelColors.BorderControl),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = contentColor,
                modifier = Modifier.size(17.dp),
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = label,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                color = contentColor,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun PowerCircleButton(
    active: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        modifier = Modifier.size(40.dp),
        shape = CircleShape,
        color = TunnelColors.SurfaceControl,
        border = BorderStroke(1.dp, TunnelColors.BorderControl),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = Icons.Rounded.PowerSettingsNew,
                contentDescription = if (active) "Parar serviço" else "Iniciar em espera",
                tint = if (active) TunnelColors.TextPrimary else TunnelColors.TextMuted,
                modifier = Modifier.size(19.dp),
            )
        }
    }
}

/** Caixa inline de aviso/erro: fundo coral escuro, borda coral sutil e texto claro. */
@Composable
private fun CoralNotice(message: String) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = TunnelColors.StatusCoralDim,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, TunnelColors.StatusCoral.copy(alpha = 0.35f)),
    ) {
        Row(
            modifier = Modifier.padding(10.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = Icons.Filled.Warning,
                contentDescription = null,
                tint = TunnelColors.StatusCoral,
                modifier = Modifier.size(16.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text(
                text = message,
                fontSize = 12.sp,
                color = TunnelColors.TextPrimary,
            )
        }
    }
}

// ---------------------------------------------------------------------
// Unified 3-column channels card
// ---------------------------------------------------------------------

@Composable
private fun ChannelsCard(status: TunnelStatus) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = TunnelColors.SurfaceCard,
        border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(IntrinsicSize.Min)
                .padding(vertical = 14.dp, horizontal = 4.dp),
        ) {
            ChannelColumn(
                title = "T3",
                channel = status.t3,
                idleLabel = "espera",
                modifier = Modifier.weight(1f),
            )
            ChannelDivider()
            ChannelColumn(
                title = "OpenCode",
                channel = status.opencode,
                idleLabel = "espera",
                modifier = Modifier.weight(1f),
            )
            ChannelDivider()
            ChannelColumn(
                title = "SOCKS5",
                channel = status.socks5,
                idleLabel = "LAN bloq.",
                modifier = Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun ChannelDivider() {
    Box(
        modifier = Modifier
            .width(1.dp)
            .fillMaxHeight()
            .padding(vertical = 4.dp)
            .background(TunnelColors.BorderSubtle),
    )
}

@Composable
private fun ChannelColumn(
    title: String,
    channel: ChannelStatus,
    idleLabel: String,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier.padding(horizontal = 10.dp)) {
        Text(
            text = title,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            color = TunnelColors.TextPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(3.dp))
        Text(
            text = ":${channel.port}",
            fontSize = 12.sp,
            fontFamily = FontFamily.Monospace,
            color = TunnelColors.TextSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(7.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            when {
                !channel.enabled -> {
                    Text(
                        text = "desativ.",
                        fontSize = 12.sp,
                        color = TunnelColors.TextMuted,
                        maxLines = 1,
                    )
                }
                channel.active > 0 -> {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .background(TunnelColors.LiveEmerald, CircleShape),
                    )
                    Spacer(Modifier.width(5.dp))
                    Text(
                        text = "ativa",
                        fontSize = 12.sp,
                        color = TunnelColors.TextSecondary,
                        maxLines = 1,
                    )
                }
                else -> {
                    Text(
                        text = idleLabel,
                        fontSize = 12.sp,
                        color = TunnelColors.TextMuted,
                        maxLines = 1,
                    )
                }
            }
        }
        Spacer(Modifier.height(5.dp))
        Text(
            text = formatDownloadCounter(channel.rxBytes),
            style = TabularMonoStyle,
            fontSize = 11.sp,
            color = TunnelColors.TextSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = formatUploadCounter(channel.txBytes),
            style = TabularMonoStyle,
            fontSize = 11.sp,
            color = TunnelColors.TextMuted,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

// ---------------------------------------------------------------------
// Monthly quotas card
// ---------------------------------------------------------------------

@Composable
private fun QuotasCard(
    quotasState: QuotasUiState,
    onRefreshQuotas: () -> Unit,
) {
    val snapshot = quotasState.snapshot
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = TunnelColors.SurfaceCard,
        border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
    ) {
        Column(modifier = Modifier.padding(18.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Cotas do mês",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = formatRelativeTimestamp(snapshot?.updatedAt),
                        fontSize = 12.sp,
                        color = TunnelColors.TextMuted,
                        maxLines = 1,
                    )
                    Spacer(Modifier.width(4.dp))
                    QuotaRefreshButton(
                        isLoading = quotasState.isLoading,
                        onClick = onRefreshQuotas,
                    )
                }
            }

            if (snapshot != null && snapshot.services.isNotEmpty()) {
                Spacer(Modifier.height(14.dp))
                Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    snapshot.services.forEach { quota ->
                        ServiceQuotaItem(quota = quota)
                    }
                }
            } else {
                Spacer(Modifier.height(8.dp))
                QuotasEmptyState(
                    isLoading = quotasState.isLoading,
                    errorMessage = quotasState.errorMessage,
                    onRefreshQuotas = onRefreshQuotas,
                )
            }
        }
    }
}

@Composable
private fun QuotaRefreshButton(
    isLoading: Boolean,
    onClick: () -> Unit,
) {
    Box(
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .size(28.dp)
            .clip(CircleShape)
            .clickable(
                enabled = !isLoading,
                role = Role.Button,
                onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        if (isLoading) {
            CircularProgressIndicator(
                modifier = Modifier.size(16.dp),
                strokeWidth = 1.5.dp,
                color = TunnelColors.TextSecondary,
            )
        } else {
            Icon(
                imageVector = Icons.Rounded.Refresh,
                contentDescription = "Atualizar cotas",
                tint = TunnelColors.TextMuted,
                modifier = Modifier.size(16.dp),
            )
        }
    }
}

@Composable
private fun ServiceQuotaItem(quota: ServiceQuota) {
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = quota.label,
                fontSize = 14.sp,
                color = TunnelColors.TextPrimary,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.width(8.dp))
            Row(verticalAlignment = Alignment.Bottom) {
                Text(
                    text = formatQuotaNumber(quota.used, quota.unit),
                    style = TabularMonoStyle,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = TunnelColors.TextPrimary,
                    maxLines = 1,
                )
                Text(
                    text = " / ${formatQuotaNumber(quota.limit, quota.unit)} ${quota.unit}",
                    style = TabularMonoStyle,
                    fontSize = 13.sp,
                    color = TunnelColors.TextSecondary,
                    maxLines = 1,
                )
            }
        }
        Spacer(Modifier.height(7.dp))
        QuotaBar(quota = quota)
        Spacer(Modifier.height(5.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (!quota.detail.isNullOrBlank()) {
                Text(
                    text = quota.detail,
                    fontSize = 11.sp,
                    color = TunnelColors.TextMuted,
                    modifier = Modifier.weight(1f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                Spacer(Modifier.weight(1f))
            }
            Spacer(Modifier.width(8.dp))
            Text(
                text = formatQuotaProjectionLabel(quota),
                fontSize = 12.sp,
                color = if (quota.status == QuotaStatus.OK) {
                    TunnelColors.TextSecondary
                } else {
                    quotaStatusColor(quota.status)
                },
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun QuotaBar(quota: ServiceQuota) {
    val projectedColor = quotaProjectedBarColor(quota.status)
    val usedColor = quotaStatusColor(quota.status)
    Canvas(
        modifier = Modifier
            .fillMaxWidth()
            .height(6.dp),
    ) {
        val width = size.width
        val height = size.height
        val radius = CornerRadius(height / 2f, height / 2f)
        drawRoundRect(
            color = TunnelColors.QuotaTrack,
            topLeft = Offset.Zero,
            size = Size(width, height),
            cornerRadius = radius,
        )
        val projectedWidth = width * (quota.projectedPct / 100.0).toFloat().coerceIn(0f, 1f)
        if (projectedWidth > 0f) {
            drawRoundRect(
                color = projectedColor,
                topLeft = Offset.Zero,
                size = Size(projectedWidth, height),
                cornerRadius = radius,
            )
        }
        val usedWidth = width * (quota.usedPct / 100.0).toFloat().coerceIn(0f, 1f)
        if (usedWidth > 0f) {
            drawRoundRect(
                color = usedColor,
                topLeft = Offset.Zero,
                size = Size(usedWidth, height),
                cornerRadius = radius,
            )
        }
    }
}

@Composable
private fun QuotasEmptyState(
    isLoading: Boolean,
    errorMessage: String?,
    onRefreshQuotas: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = "Aguardando coleta no GitHub Actions",
            fontSize = 13.sp,
            color = TunnelColors.TextMuted,
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(
                onClick = onRefreshQuotas,
                enabled = !isLoading,
                contentPadding = PaddingValues(horizontal = 0.dp, vertical = 4.dp),
            ) {
                Text(
                    text = if (isLoading) "Atualizando..." else "Atualizar",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = if (isLoading) TunnelColors.TextMuted else TunnelColors.TextPrimary,
                )
            }
        }
        if (!errorMessage.isNullOrBlank()) {
            Text(
                text = errorMessage,
                fontSize = 12.sp,
                color = TunnelColors.TextMuted,
            )
        }
    }
}

// ---------------------------------------------------------------------
// Minimal footer: battery pill + collapsible USB/ADB instructions
// ---------------------------------------------------------------------

@Composable
private fun BatteryStatusPill() {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    var ignoring by remember { mutableStateOf(false) }

    LaunchedEffect(lifecycleOwner) {
        ignoring = withContext(Dispatchers.IO) {
            runCatching { isIgnoringBatteryOptimizations(context) }.getOrDefault(false)
        }
    }

    DisposableEffect(lifecycleOwner) {
        val observer = object : LifecycleEventObserver {
            override fun onStateChanged(source: LifecycleOwner, event: Lifecycle.Event) {
                if (event == Lifecycle.Event.ON_RESUME) {
                    scope.launch {
                        ignoring = withContext(Dispatchers.IO) {
                            runCatching { isIgnoringBatteryOptimizations(context) }
                                .getOrDefault(false)
                        }
                    }
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val borderColor = if (ignoring) {
        TunnelColors.BorderSubtle
    } else {
        TunnelColors.StatusAmber.copy(alpha = 0.5f)
    }
    val textColor = if (ignoring) TunnelColors.TextPrimary.copy(alpha = 0.85f) else TunnelColors.StatusAmber

    Surface(
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .clip(RoundedCornerShape(10.dp))
            .clickable(
                enabled = !ignoring,
                role = Role.Button,
                onClick = { openAppDetailsSettings(context) },
            ),
        shape = RoundedCornerShape(10.dp),
        color = TunnelColors.SurfaceCard,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = if (ignoring) {
                    Icons.Rounded.BatteryChargingFull
                } else {
                    Icons.Rounded.BatteryAlert
                },
                contentDescription = null,
                tint = if (ignoring) TunnelColors.TextSecondary else TunnelColors.StatusAmber,
                modifier = Modifier.size(15.dp),
            )
            Spacer(Modifier.width(6.dp))
            Text(
                text = if (ignoring) "Bateria sem restrições" else "Bateria otimizada · liberar",
                fontSize = 13.sp,
                color = textColor,
                maxLines = 1,
            )
        }
    }
}

@Composable
private fun AdbUsbSection() {
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val clipboardScope = rememberCoroutineScope()
    var expanded by rememberSaveable { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .minimumInteractiveComponentSize()
                .clip(RoundedCornerShape(10.dp))
                .clickable { expanded = !expanded }
                .padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "PC via USB (adb forward)",
                fontSize = 14.sp,
                color = TunnelColors.TextSecondary,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Icon(
                imageVector = if (expanded) {
                    Icons.Filled.KeyboardArrowDown
                } else {
                    Icons.AutoMirrored.Rounded.KeyboardArrowRight
                },
                contentDescription = if (expanded) "Recolher" else "Expandir",
                tint = TunnelColors.TextSecondary,
                modifier = Modifier.size(20.dp),
            )
        }
        if (expanded) {
            Spacer(Modifier.height(4.dp))
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = TunnelColors.SurfaceCard,
                border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Conecte o celular ao PC por USB, ative a depuração USB e rode os comandos abaixo no terminal do PC:",
                        fontSize = 12.sp,
                        color = TunnelColors.TextSecondary,
                    )
                    TunnelPorts.adbForwardCommands.forEach { command ->
                        AdbCommandRow(
                            command = command,
                            onCopy = {
                                clipboardScope.launch {
                                    clipboard.setClipEntry(
                                        ClipEntry(ClipData.newPlainText("adb_command", command)),
                                    )
                                    Toast.makeText(
                                        context,
                                        "Comando copiado",
                                        Toast.LENGTH_SHORT,
                                    ).show()
                                }
                            },
                        )
                    }
                    Text(
                        text = "Com o túnel conectado, abra http://127.0.0.1:49378 no navegador do PC.",
                        fontSize = 12.sp,
                        color = TunnelColors.TextMuted,
                    )
                }
            }
        }
    }
}

@Composable
private fun AdbCommandRow(
    command: String,
    onCopy: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(10.dp),
        color = TunnelColors.Background,
        border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 12.dp, end = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = command,
                modifier = Modifier
                    .weight(1f)
                    .padding(vertical = 9.dp),
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                color = TunnelColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Box(
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .size(34.dp)
                    .clip(CircleShape)
                    .clickable(
                        role = Role.Button,
                        onClick = onCopy,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "Copiar comando",
                    tint = TunnelColors.TextSecondary,
                    modifier = Modifier.size(16.dp),
                )
            }
        }
    }
}

// ---------------------------------------------------------------------
// OAuth re-authentication dialog (opened from Settings)
// ---------------------------------------------------------------------

@Composable
private fun OAuthReauthDialog(
    vault: Vault,
    serviceClient: TunnelServiceClient,
    onDismiss: () -> Unit,
    onSuccess: () -> Unit,
) {
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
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
                serviceClient.startOrReload()
                onSuccess()
            } else {
                errorMessage = "Falha ao trocar o código OAuth: ${
                    result.exceptionOrNull()?.message ?: "erro desconhecido"
                }"
            }
        }
    }

    val textFieldColors = OutlinedTextFieldDefaults.colors(
        focusedTextColor = TunnelColors.TextPrimary,
        unfocusedTextColor = TunnelColors.TextPrimary,
        disabledTextColor = TunnelColors.TextMuted,
        focusedContainerColor = TunnelColors.Background,
        unfocusedContainerColor = TunnelColors.Background,
        disabledContainerColor = TunnelColors.Background,
        cursorColor = TunnelColors.TextPrimary,
        focusedBorderColor = TunnelColors.TextPrimary,
        unfocusedBorderColor = TunnelColors.BorderControl,
        disabledBorderColor = TunnelColors.BorderSubtle,
        focusedLabelColor = TunnelColors.TextSecondary,
        unfocusedLabelColor = TunnelColors.TextMuted,
        disabledLabelColor = TunnelColors.TextMuted,
    )

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        shape = RoundedCornerShape(20.dp),
        containerColor = TunnelColors.SurfaceCard,
        tonalElevation = 0.dp,
        titleContentColor = TunnelColors.TextPrimary,
        textContentColor = TunnelColors.TextSecondary,
        title = {
            Text(
                text = "Reautenticar Google OAuth",
                fontSize = 18.sp,
                fontWeight = FontWeight.SemiBold,
                color = TunnelColors.TextPrimary,
            )
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "1. Abra o login do Google no Chrome e autorize sua conta.",
                    fontSize = 12.sp,
                    color = TunnelColors.TextSecondary,
                )
                Button(
                    onClick = { openGoogleLogin() },
                    enabled = !loadingCredentials && credentials != null && !busy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(50),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TunnelColors.TextPrimary,
                        contentColor = TunnelColors.Background,
                        disabledContainerColor = TunnelColors.SurfaceControl,
                        disabledContentColor = TunnelColors.TextMuted,
                    ),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.OpenInNew,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Abrir login Google",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                Text(
                    text = "2. Copie o código exibido pelo Google e cole abaixo.",
                    fontSize = 12.sp,
                    color = TunnelColors.TextSecondary,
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
                                scope.launch {
                                    val clipData = clipboard.getClipEntry()?.clipData
                                    val pasted = if (clipData != null && clipData.itemCount > 0) {
                                        clipData.getItemAt(0)?.coerceToText(context)?.toString()
                                    } else {
                                        null
                                    }
                                    if (!pasted.isNullOrBlank()) {
                                        code = pasted.trim()
                                    }
                                }
                            },
                        ) {
                            Text(
                                text = "Colar",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                color = TunnelColors.TextPrimary,
                            )
                        }
                    },
                    shape = RoundedCornerShape(12.dp),
                    colors = textFieldColors,
                )
                Text(
                    text = "O refresh token é salvo cifrado no cofre e o túnel é recarregado automaticamente.",
                    fontSize = 11.sp,
                    color = TunnelColors.TextMuted,
                )
                if (loadingCredentials) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = TunnelColors.TextSecondary,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Lendo credenciais do cofre...",
                            fontSize = 12.sp,
                            color = TunnelColors.TextMuted,
                        )
                    }
                }
                errorMessage?.let { message ->
                    CoralNotice(message = message)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { submitCode() },
                enabled = !busy && !loadingCredentials && credentials != null && code.isNotBlank(),
                shape = RoundedCornerShape(50),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TunnelColors.TextPrimary,
                    contentColor = TunnelColors.Background,
                    disabledContainerColor = TunnelColors.SurfaceControl,
                    disabledContentColor = TunnelColors.TextMuted,
                ),
            ) {
                if (busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = TunnelColors.TextSecondary,
                    )
                    Spacer(Modifier.width(8.dp))
                }
                Text(
                    text = if (busy) "Validando..." else "Salvar token",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        },
        dismissButton = {
            Button(
                onClick = { onDismiss() },
                enabled = !busy,
                shape = RoundedCornerShape(50),
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                border = BorderStroke(1.dp, TunnelColors.BorderControl),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TunnelColors.SurfaceControl,
                    contentColor = TunnelColors.TextPrimary,
                    disabledContainerColor = TunnelColors.SurfaceControl,
                    disabledContentColor = TunnelColors.TextMuted,
                ),
            ) {
                Text(
                    text = "Cancelar",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
            }
        },
    )
}

// ---------------------------------------------------------------------
// Platform helpers
// ---------------------------------------------------------------------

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
