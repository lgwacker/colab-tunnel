package dev.lgwacker.colabtunnel.ui

import android.app.StatusBarManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Accessibility
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import dev.lgwacker.colabtunnel.R
import dev.lgwacker.colabtunnel.devicecontrol.AuditEntry
import dev.lgwacker.colabtunnel.devicecontrol.AuditLogStore
import dev.lgwacker.colabtunnel.devicecontrol.AuditOutcome
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlGate
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlTileService
import dev.lgwacker.colabtunnel.model.DeviceControlUiState
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.BiometricAuthHelper
import dev.lgwacker.colabtunnel.service.TunnelServiceClient
import dev.lgwacker.colabtunnel.ui.theme.TunnelColors
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

/** Assinatura compartilhada de autenticação forte (biometria/PIN) exposta pela MainActivity. */
typealias DeviceControlAuthenticator = (String, String, () -> Unit, (String) -> Unit) -> Unit

private const val AUDIT_DISPLAY_LIMIT = 200
private val PACKAGE_NAME_PATTERN = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+$")
private val AUDIT_TIME_FORMATTER: DateTimeFormatter = DateTimeFormatter.ofPattern("dd/MM HH:mm:ss", Locale.US)

internal fun formatDeviceControlRemaining(seconds: Int): String {
    val safe = seconds.coerceAtLeast(0)
    val minutes = safe / 60
    val secs = safe % 60
    return if (minutes > 0) "${minutes}m ${secs.toString().padStart(2, '0')}s" else "${secs}s"
}

/**
 * Contagem regressiva isolada: o estado interno só invalida este pequeno `Text`, então o tique de
 * 1s nunca recompõe o Dashboard, o card inteiro ou a sheet.
 */
@Composable
internal fun DeviceControlCountdownText(
    armed: Boolean,
    remainingSeconds: Int,
    expiresElapsedMs: Long,
    prefix: String,
    color: Color = TunnelColors.TextSecondary,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var displaySeconds by remember(armed, expiresElapsedMs, remainingSeconds) {
        val initial = when {
            !armed -> 0
            expiresElapsedMs > 0L -> {
                val remainingMs = expiresElapsedMs - SystemClock.elapsedRealtime()
                if (remainingMs <= 0L) {
                    0
                } else {
                    ((remainingMs + 999L) / 1000L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                }
            }
            else -> remainingSeconds.coerceAtLeast(0)
        }
        mutableIntStateOf(initial)
    }
    LaunchedEffect(lifecycleOwner, armed, expiresElapsedMs, remainingSeconds) {
        if (!armed) {
            displaySeconds = 0
            return@LaunchedEffect
        }
        val anchorElapsedMs = if (expiresElapsedMs > 0L) {
            expiresElapsedMs
        } else {
            SystemClock.elapsedRealtime() + remainingSeconds.coerceAtLeast(0) * 1000L
        }
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                val remainingMs = anchorElapsedMs - SystemClock.elapsedRealtime()
                val seconds = if (remainingMs <= 0L) {
                    0
                } else {
                    ((remainingMs + 999L) / 1000L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                }
                displaySeconds = seconds
                if (seconds <= 0) break
                val delayMs = ((remainingMs - 1L) % 1000L + 1L).coerceIn(50L, 1_000L)
                delay(delayMs)
            }
        }
    }
    Text(
        text = "$prefix${formatDeviceControlRemaining(displaySeconds)}",
        fontSize = 12.sp,
        fontFamily = FontFamily.Monospace,
        color = color,
        maxLines = 1,
    )
}

/**
 * Cache em memória com escopo de processo para os rótulos de apps instalados: evita repetir
 * `queryIntentActivities` a cada abertura da sheet; expira após [TTL_MS].
 */
private object InstalledAppLabelsCache {
    private const val TTL_MS = 5L * 60L * 1000L

    @Volatile
    private var cachedLabels: Map<String, String>? = null

    @Volatile
    private var cachedAtElapsedMs: Long = 0L

    @Volatile
    private var cachedPackageName: String = ""

    @Synchronized
    fun get(context: Context): Map<String, String> {
        val appContext = context.applicationContext ?: context
        val nowElapsedMs = SystemClock.elapsedRealtime()
        val current = cachedLabels
        if (
            current != null &&
            cachedPackageName == appContext.packageName &&
            nowElapsedMs >= cachedAtElapsedMs &&
            nowElapsedMs - cachedAtElapsedMs < TTL_MS
        ) {
            return current
        }
        val loaded = runCatching { resolve(appContext) }.getOrDefault(emptyMap())
        cachedLabels = loaded
        cachedAtElapsedMs = nowElapsedMs
        cachedPackageName = appContext.packageName
        return loaded
    }

    private fun resolve(context: Context): Map<String, String> {
        val packageManager = context.packageManager
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.queryIntentActivities(
                launcherIntent,
                PackageManager.ResolveInfoFlags.of(0L),
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.queryIntentActivities(launcherIntent, 0)
        }
        val map = LinkedHashMap<String, String>()
        for (info in resolved) {
            val packageName = info.activityInfo?.packageName ?: continue
            val label = info.loadLabel(packageManager)?.toString()?.trim().orEmpty()
            if (label.isNotEmpty() && !map.containsKey(packageName)) {
                map[packageName] = label
            }
        }
        return map
    }
}

// ---------------------------------------------------------------------
// Dashboard card (Nocturne Titanium A3)
// ---------------------------------------------------------------------

@Composable
fun DeviceControlCard(
    state: DeviceControlUiState,
    accessibilityEnabled: Boolean,
    autoDisableAccessibility: Boolean = true,
    onArm: () -> Unit,
    onDisarm: () -> Unit,
    onOpenSheet: () -> Unit,
) {
    val armed = state.armed
    val statusColor = if (armed) TunnelColors.LiveEmerald else TunnelColors.TextMuted
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = TunnelColors.SurfaceCard,
        border = BorderStroke(1.dp, if (armed) TunnelColors.BorderControl else TunnelColors.BorderSubtle),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(
                            role = Role.Button,
                            onClick = onOpenSheet,
                        ),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Security,
                        contentDescription = null,
                        tint = if (armed) TunnelColors.LiveEmerald else TunnelColors.TextSecondary,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Controle Remoto (IA)",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = TunnelColors.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(6.dp)
                                    .background(statusColor, CircleShape),
                            )
                            Spacer(Modifier.width(5.dp))
                            when {
                                armed -> {
                                    Text(
                                        text = "Armado",
                                        fontSize = 12.sp,
                                        color = TunnelColors.LiveEmerald,
                                        maxLines = 1,
                                    )
                                    Spacer(Modifier.width(6.dp))
                                    DeviceControlCountdownText(
                                        armed = armed,
                                        remainingSeconds = state.remainingSeconds,
                                        expiresElapsedMs = state.expiresElapsedMs,
                                        prefix = "· restam ",
                                    )
                                }
                                !accessibilityEnabled && autoDisableAccessibility -> {
                                    Text(
                                        text = "Desarmado · Sob demanda",
                                        fontSize = 12.sp,
                                        color = TunnelColors.TextMuted,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                else -> {
                                    Text(
                                        text = "Desarmado",
                                        fontSize = 12.sp,
                                        color = TunnelColors.TextMuted,
                                        maxLines = 1,
                                    )
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.width(8.dp))
                ControlActionPill(
                    label = if (armed) "Parar" else "Armar",
                    primary = armed,
                    onClick = if (armed) onDisarm else onArm,
                )
            }
            if (!accessibilityEnabled && !autoDisableAccessibility) {
                Surface(
                    onClick = onOpenSheet,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    color = TunnelColors.Background,
                    border = BorderStroke(1.dp, TunnelColors.StatusAmber.copy(alpha = 0.5f)),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = TunnelColors.StatusAmber,
                            modifier = Modifier.size(15.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "Acessibilidade inativa · toque para configurar",
                            fontSize = 12.sp,
                            color = TunnelColors.StatusAmber,
                            modifier = Modifier.weight(1f),
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                            contentDescription = null,
                            tint = TunnelColors.StatusAmber,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ControlActionPill(
    label: String,
    primary: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        onClick = onClick,
        modifier = Modifier.minimumInteractiveComponentSize(),
        shape = RoundedCornerShape(50),
        color = if (primary) TunnelColors.TextPrimary else TunnelColors.SurfaceControl,
        border = BorderStroke(
            1.dp,
            if (primary) TunnelColors.TextPrimary else TunnelColors.BorderControl,
        ),
    ) {
        Row(
            modifier = Modifier
                .height(36.dp)
                .padding(horizontal = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (primary) TunnelColors.Background else TunnelColors.TextPrimary,
                maxLines = 1,
            )
        }
    }
}

// ---------------------------------------------------------------------
// Full control sheet
// ---------------------------------------------------------------------

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceControlSheet(
    appPrefs: AppPrefs,
    serviceClient: TunnelServiceClient,
    deviceControlState: DeviceControlUiState,
    accessibilityEnabled: Boolean,
    onAuthenticate: DeviceControlAuthenticator,
    onDeviceControlEnabledChange: (Boolean) -> Unit,
    onAutoDisableAccessibilityChange: (Boolean) -> Unit = {},
    onAccessibilityEnabledRefresh: () -> Unit = {},
    onRequestDirectArmShortcut: (() -> Unit)? = null,
    onDismiss: () -> Unit,
    persistenceScope: CoroutineScope = DurablePersistenceScope,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var prefsLoading by remember { mutableStateOf(true) }
    var pendingSavesCount by remember { mutableIntStateOf(0) }
    val saving = pendingSavesCount > 0
    var selectedTab by remember { mutableIntStateOf(0) }
    var deviceControlEnabled by remember { mutableStateOf(true) }
    var ttlMinutes by remember {
        mutableIntStateOf(
            deviceControlState.ttlMinutes
                .takeIf { it in AppPrefs.ALLOWED_DEVICE_CONTROL_TTL_MINUTES } ?: 15,
        )
    }
    var requireConfirmTier2 by remember { mutableStateOf(deviceControlState.tier2RequireConfirm) }
    var disarmOnLock by remember { mutableStateOf(deviceControlState.disarmOnLock) }
    var autoDisableAccessibility by remember { mutableStateOf(true) }
    var launchInPopup by remember { mutableStateOf(true) }
    var customPackages by remember { mutableStateOf<List<String>>(emptyList()) }
    var packageInput by remember { mutableStateOf("") }
    var appLabels by remember { mutableStateOf<Map<String, String>>(emptyMap()) }

    var auditEntries by remember { mutableStateOf<List<AuditEntry>>(emptyList()) }
    var auditLoading by remember { mutableStateOf(false) }
    var auditErrorMessage by remember { mutableStateOf<String?>(null) }
    var auditRefreshKey by remember { mutableIntStateOf(0) }

    val packageTextFieldColors = OutlinedTextFieldDefaults.colors(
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

    LaunchedEffect(Unit) {
        val snapshot = withContext(Dispatchers.IO) {
            runCatching { appPrefs.read() }.getOrNull()
        }
        if (snapshot != null) {
            deviceControlEnabled = snapshot.deviceControlEnabled
            ttlMinutes = snapshot.deviceControlTtlMinutes
                .takeIf { it in AppPrefs.ALLOWED_DEVICE_CONTROL_TTL_MINUTES } ?: 15
            requireConfirmTier2 = snapshot.deviceControlRequireConfirmTier2
            disarmOnLock = snapshot.deviceControlDisarmOnLock
            autoDisableAccessibility = snapshot.autoDisableAccessibilityOnDisarm
            launchInPopup = snapshot.deviceControlLaunchInPopup
            customPackages = snapshot.deviceControlCustomBlockedPackages
        }
        prefsLoading = false
    }

    LaunchedEffect(Unit) {
        appLabels = withContext(Dispatchers.IO) {
            InstalledAppLabelsCache.get(context)
        }
    }

    LaunchedEffect(selectedTab, auditRefreshKey) {
        if (selectedTab != 1) return@LaunchedEffect
        auditLoading = true
        auditErrorMessage = null
        val result = withContext(Dispatchers.IO) {
            runCatching { AuditLogStore(context).readRecent(AUDIT_DISPLAY_LIMIT) }
        }
        auditEntries = result.getOrNull().orEmpty()
        auditErrorMessage = result.exceptionOrNull()?.let {
            "Falha ao ler a auditoria: ${it.message ?: "erro desconhecido"}"
        }
        auditLoading = false
    }

    fun launchPersist(
        update: (AppPrefs) -> Unit,
        onSuccess: (() -> Unit)?,
        onFailure: (() -> Unit)?,
    ) {
        val appContext = context.applicationContext
        pendingSavesCount += 1
        persistenceScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { update(appPrefs) }
            }
            withContext(Dispatchers.Main.immediate) {
                try {
                    if (result.isSuccess) {
                        serviceClient.syncDeviceControlPrefs()
                        onSuccess?.invoke()
                    } else {
                        onFailure?.invoke()
                        Toast.makeText(
                            appContext,
                            "Falha ao salvar preferência: ${
                                result.exceptionOrNull()?.message ?: "erro desconhecido"
                            }",
                            Toast.LENGTH_SHORT,
                        ).show()
                    }
                } finally {
                    pendingSavesCount = (pendingSavesCount - 1).coerceAtLeast(0)
                }
            }
        }
    }

    fun updateDeviceControlEnabled(enabled: Boolean) {
        if (deviceControlEnabled == enabled) return
        val previous = deviceControlEnabled
        deviceControlEnabled = enabled
        onDeviceControlEnabledChange(enabled)
        launchPersist(
            update = { it.setDeviceControlEnabled(enabled) },
            onSuccess = { if (!enabled) serviceClient.disarmDeviceControl() },
            onFailure = {
                deviceControlEnabled = previous
                onDeviceControlEnabledChange(previous)
            },
        )
    }

    fun selectTtl(minutes: Int) {
        if (ttlMinutes == minutes) return
        val previous = ttlMinutes
        ttlMinutes = minutes
        launchPersist(
            update = { it.setDeviceControlTtlMinutes(minutes) },
            onSuccess = null,
            onFailure = { ttlMinutes = previous },
        )
    }

    fun updateRequireConfirm(checked: Boolean) {
        if (requireConfirmTier2 == checked) return
        if (checked) {
            val previous = requireConfirmTier2
            requireConfirmTier2 = true
            launchPersist(
                update = { it.setDeviceControlRequireConfirmTier2(true) },
                onSuccess = null,
                onFailure = { requireConfirmTier2 = previous },
            )
        } else {
            onAuthenticate(
                "Desativar confirmação",
                "Escritas e clipboard passarão sem aprovação interativa. Confirme sua identidade.",
                {
                    val previous = requireConfirmTier2
                    requireConfirmTier2 = false
                    launchPersist(
                        update = { it.setDeviceControlRequireConfirmTier2(false) },
                        onSuccess = null,
                        onFailure = { requireConfirmTier2 = previous },
                    )
                },
                { message ->
                    Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
                },
            )
        }
    }

    fun updateDisarmOnLock(checked: Boolean) {
        if (disarmOnLock == checked) return
        if (checked) {
            val previous = disarmOnLock
            disarmOnLock = true
            launchPersist(
                update = { it.setDeviceControlDisarmOnLock(true) },
                onSuccess = null,
                onFailure = { disarmOnLock = previous },
            )
        } else {
            onAuthenticate(
                "Desativar desarme ao bloquear",
                "O controle permanecerá armado com a tela bloqueada. Confirme sua identidade.",
                {
                    val previous = disarmOnLock
                    disarmOnLock = false
                    launchPersist(
                        update = { it.setDeviceControlDisarmOnLock(false) },
                        onSuccess = null,
                        onFailure = { disarmOnLock = previous },
                    )
                },
                { message ->
                    Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
                },
            )
        }
    }

    fun updateLaunchInPopup(checked: Boolean) {
        if (launchInPopup == checked) return
        val previous = launchInPopup
        launchInPopup = checked
        launchPersist(
            update = { it.setDeviceControlLaunchInPopup(checked) },
            onSuccess = null,
            onFailure = { launchInPopup = previous },
        )
    }

    fun updateAutoDisableAccessibility(checked: Boolean) {
        if (autoDisableAccessibility == checked) return
        val previous = autoDisableAccessibility
        autoDisableAccessibility = checked
        onAutoDisableAccessibilityChange(checked)
        launchPersist(
            update = { it.setAutoDisableAccessibilityOnDisarm(checked) },
            onSuccess = null,
            onFailure = {
                autoDisableAccessibility = previous
                onAutoDisableAccessibilityChange(previous)
            },
        )
    }

    fun disableAccessibilityNow() {
        serviceClient.disableAccessibility()
        if (deviceControlState.accessibilityConnected) {
            Toast.makeText(context, "Desativando acessibilidade…", Toast.LENGTH_SHORT).show()
        }
        scope.launch {
            delay(400L)
            val stillEnabled = withContext(Dispatchers.IO) {
                runCatching { BiometricAuthHelper.isAccessibilityServiceEnabled(context) }
                    .getOrDefault(false)
            }
            onAccessibilityEnabledRefresh()
            if (stillEnabled) {
                Toast.makeText(
                    context,
                    "Desative \"Controle Remoto Colab Tunnel\" nas configurações.",
                    Toast.LENGTH_LONG,
                ).show()
                openAccessibilitySettings(context)
            }
        }
    }

    fun requestArm() {
        if (!deviceControlEnabled) {
            Toast.makeText(
                context,
                "Ative o Controle Remoto (IA) para armar.",
                Toast.LENGTH_SHORT,
            ).show()
            return
        }
        if (!accessibilityEnabled) {
            Toast.makeText(
                context,
                "Ative o serviço de acessibilidade primeiro.",
                Toast.LENGTH_SHORT,
            ).show()
            return
        }
        onAuthenticate(
            "Armar Controle IA",
            "Confirme para liberar o controle remoto por $ttlMinutes min.",
            {
                serviceClient.armDeviceControl(ttlMinutes)
            },
            { message ->
                Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
            },
        )
    }

    fun addCustomPackage() {
        val pkg = packageInput.trim()
        if (pkg.isEmpty()) return
        if (!PACKAGE_NAME_PATTERN.matches(pkg)) {
            Toast.makeText(
                context,
                "Pacote inválido. Exemplo: com.banco.app",
                Toast.LENGTH_SHORT,
            ).show()
            return
        }
        if (DeviceControlGate.CORE_BLOCKED_PACKAGES.any { it.equals(pkg, ignoreCase = true) }) {
            Toast.makeText(
                context,
                "Este pacote já faz parte do bloqueio nativo.",
                Toast.LENGTH_SHORT,
            ).show()
            return
        }
        if (customPackages.any { it.equals(pkg, ignoreCase = true) }) {
            Toast.makeText(
                context,
                "Pacote já está na lista personalizada.",
                Toast.LENGTH_SHORT,
            ).show()
            return
        }
        onAuthenticate(
            "Bloquear pacote",
            "Confirme para adicionar $pkg ao bloqueio Tier 3.",
            {
                val previous = customPackages
                val updated = (previous + pkg).distinct().sorted()
                customPackages = updated
                packageInput = ""
                launchPersist(
                    update = { it.setDeviceControlCustomBlockedPackages(updated) },
                    onSuccess = null,
                    onFailure = { customPackages = previous },
                )
            },
            { message ->
                Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
            },
        )
    }

    fun removeCustomPackage(pkg: String) {
        onAuthenticate(
            "Remover bloqueio",
            "Confirme para desbloquear $pkg (Tier 3).",
            {
                val previous = customPackages
                val updated = previous.filterNot { it == pkg }
                customPackages = updated
                launchPersist(
                    update = { it.setDeviceControlCustomBlockedPackages(updated) },
                    onSuccess = null,
                    onFailure = { customPackages = previous },
                )
            },
            { message ->
                Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
            },
        )
    }

    ModalBottomSheet(
        onDismissRequest = { if (!saving) onDismiss() },
        sheetState = sheetState,
        containerColor = TunnelColors.SurfaceCard,
        contentColor = TunnelColors.TextPrimary,
        tonalElevation = 0.dp,
        dragHandle = { BottomSheetDefaults.DragHandle(color = TunnelColors.BorderSubtle) },
    ) {
        if (selectedTab == 1 && !prefsLoading) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("device_control_audit_list"),
                contentPadding = PaddingValues(start = 20.dp, end = 20.dp, bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                item(key = "sheet_header", contentType = "sheet_header") {
                    DeviceControlSheetHeader(saving = saving, onDismiss = onDismiss)
                }
                item(key = "status_card", contentType = "status_card") {
                    ControlStatusCard(
                        state = deviceControlState,
                        accessibilityEnabled = accessibilityEnabled,
                        controlEnabled = deviceControlEnabled,
                        ttlMinutes = ttlMinutes,
                        onArm = {
                            if (!accessibilityEnabled) {
                                onRequestDirectArmShortcut?.invoke()
                                    ?: openAccessibilitySettings(context)
                            } else {
                                requestArm()
                            }
                        },
                        onDisarm = { serviceClient.disarmDeviceControl() },
                        onDisableAccessibility = { disableAccessibilityNow() },
                    )
                }
                item(key = "sheet_tabs", contentType = "sheet_tabs") {
                    DeviceControlSheetTabs(
                        selectedTab = selectedTab,
                        onSelectSettings = { selectedTab = 0 },
                        onSelectAudit = {
                            if (selectedTab == 1) {
                                auditRefreshKey += 1
                            } else {
                                selectedTab = 1
                            }
                        },
                    )
                }
                item(key = "audit_header", contentType = "audit_header") {
                    AuditSectionHeader(
                        loading = auditLoading,
                        onRefresh = { auditRefreshKey += 1 },
                    )
                }
                when {
                    auditLoading && auditEntries.isEmpty() -> {
                        item(key = "audit_loading", contentType = "audit_status") {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 12.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(22.dp),
                                    strokeWidth = 2.dp,
                                    color = TunnelColors.TextSecondary,
                                )
                            }
                        }
                    }
                    auditErrorMessage != null -> {
                        item(key = "audit_error", contentType = "audit_status") {
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                color = TunnelColors.StatusCoralDim,
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(
                                    1.dp,
                                    TunnelColors.StatusCoral.copy(alpha = 0.35f),
                                ),
                            ) {
                                Text(
                                    text = auditErrorMessage.orEmpty(),
                                    modifier = Modifier.padding(10.dp),
                                    fontSize = 12.sp,
                                    color = TunnelColors.TextPrimary,
                                )
                            }
                        }
                    }
                    auditEntries.isEmpty() -> {
                        item(key = "audit_empty", contentType = "audit_status") {
                            Text(
                                text = "Nenhuma ação remota registrada ainda. O histórico não pode ser lido nem apagado pela VM.",
                                fontSize = 12.sp,
                                color = TunnelColors.TextMuted,
                            )
                        }
                    }
                    else -> {
                        itemsIndexed(
                            items = auditEntries,
                            key = { index, entry ->
                                "audit_${entry.timestampUnix}_${entry.method}_${entry.path}_$index"
                            },
                            contentType = { _, _ -> "audit_entry" },
                        ) { _, entry ->
                            AuditEntryRow(entry = entry)
                        }
                    }
                }
            }
        } else {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                DeviceControlSheetHeader(saving = saving, onDismiss = onDismiss)

                if (prefsLoading) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(24.dp),
                            strokeWidth = 2.dp,
                            color = TunnelColors.TextSecondary,
                        )
                    }
                } else {
                    ControlStatusCard(
                        state = deviceControlState,
                        accessibilityEnabled = accessibilityEnabled,
                        controlEnabled = deviceControlEnabled,
                        ttlMinutes = ttlMinutes,
                        onArm = {
                            if (!accessibilityEnabled) {
                                onRequestDirectArmShortcut?.invoke()
                                    ?: openAccessibilitySettings(context)
                            } else {
                                requestArm()
                            }
                        },
                        onDisarm = { serviceClient.disarmDeviceControl() },
                        onDisableAccessibility = { disableAccessibilityNow() },
                    )

                    DeviceControlSheetTabs(
                        selectedTab = selectedTab,
                        onSelectSettings = { selectedTab = 0 },
                        onSelectAudit = {
                            if (selectedTab == 1) {
                                auditRefreshKey += 1
                            } else {
                                selectedTab = 1
                            }
                        },
                    )

                    if (selectedTab == 0) {
                        ControlOnboardingCard(
                            accessibilityEnabled = accessibilityEnabled,
                            accessibilityConnected = deviceControlState.accessibilityConnected,
                            onOpenAppDetails = { openAppDetailsSettings(context) },
                            onOpenAccessibility = { openAccessibilitySettings(context) },
                            onRequestTile = { requestAddQuickSettingsTile(context) },
                        )

                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            color = TunnelColors.Background,
                            border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(
                                        text = "Segurança",
                                        fontSize = 14.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = TunnelColors.TextPrimary,
                                    )
                                    Text(
                                        text = "TTL curto, confirmação de escrita e auto-desarme ao bloquear.",
                                        fontSize = 12.sp,
                                        color = TunnelColors.TextSecondary,
                                    )
                                }
                                ControlToggleRow(
                                    title = "Controle Remoto (IA)",
                                    subtitle = "Opt-in. Desligar desarma na hora.",
                                    checked = deviceControlEnabled,
                                    enabled = true,
                                    onCheckedChange = { updateDeviceControlEnabled(it) },
                                )
                                HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(
                                        text = "Duração do armamento (TTL)",
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Medium,
                                        color = TunnelColors.TextPrimary,
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        AppPrefs.ALLOWED_DEVICE_CONTROL_TTL_MINUTES.forEach { minutes ->
                                            TtlChip(
                                                label = "${minutes}m",
                                                selected = ttlMinutes == minutes,
                                                enabled = true,
                                                onClick = { selectTtl(minutes) },
                                            )
                                        }
                                    }
                                    Text(
                                        text = "Ao expirar, o controle desarma sozinho. O TTL vale para cada novo armamento.",
                                        fontSize = 12.sp,
                                        color = TunnelColors.TextMuted,
                                    )
                                }
                                HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)
                                ControlToggleRow(
                                    title = "Confirmar escrita/clipboard",
                                    subtitle = "Tier 2: digitar/colar exige aprovação interativa no aparelho. Desativar pede biometria/PIN.",
                                    checked = requireConfirmTier2,
                                    enabled = true,
                                    onCheckedChange = { updateRequireConfirm(it) },
                                )
                                ControlToggleRow(
                                    title = "Desarmar ao bloquear tela",
                                    subtitle = "Revoga o controle quando a tela bloqueia. Desativar pede biometria/PIN.",
                                    checked = disarmOnLock,
                                    enabled = true,
                                    onCheckedChange = { updateDisarmOnLock(it) },
                                )
                                ControlToggleRow(
                                    title = "Desativar acessibilidade ao desarmar",
                                    subtitle = "Desliga o serviço ao desarmar para evitar alertas de apps de banco.",
                                    checked = autoDisableAccessibility,
                                    enabled = true,
                                    onCheckedChange = { updateAutoDisableAccessibility(it) },
                                )
                                ControlToggleRow(
                                    title = "Abrir apps em Pop-up View",
                                    subtitle = "Inicia apps em janela flutuante para manter o T3 visível.",
                                    checked = launchInPopup,
                                    enabled = true,
                                    onCheckedChange = { updateLaunchInPopup(it) },
                                )
                            }
                        }

                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(16.dp),
                            color = TunnelColors.Background,
                            border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
                        ) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(
                                            imageVector = Icons.Rounded.Block,
                                            contentDescription = null,
                                            tint = TunnelColors.TextSecondary,
                                            modifier = Modifier.size(16.dp),
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Text(
                                            text = "Apps Bloqueados (Tier 3)",
                                            fontSize = 14.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = TunnelColors.TextPrimary,
                                        )
                                    }
                                    Text(
                                        text = "Hard-deny inviolável: ${DeviceControlGate.CORE_BLOCKED_PACKAGES.size} pacotes do núcleo + prefixos Knox + personalizados. Nenhum tier sobrepõe o bloqueio.",
                                        fontSize = 12.sp,
                                        color = TunnelColors.TextSecondary,
                                    )
                                }
                                Text(
                                    text = "Núcleo fixo (não removível)",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = TunnelColors.TextMuted,
                                )
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    DeviceControlGate.CORE_BLOCKED_PACKAGES.forEach { packageName ->
                                        BlockedPackageRow(
                                            packageName = packageName,
                                            appLabel = appLabels[packageName],
                                            locked = true,
                                            onRemove = null,
                                        )
                                    }
                                }
                                HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)
                                Text(
                                    text = "Personalizados (${customPackages.size})",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = TunnelColors.TextMuted,
                                )
                                if (customPackages.isEmpty()) {
                                    Text(
                                        text = "Nenhum pacote personalizado bloqueado.",
                                        fontSize = 12.sp,
                                        color = TunnelColors.TextMuted,
                                    )
                                } else {
                                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        customPackages.forEach { packageName ->
                                            BlockedPackageRow(
                                                packageName = packageName,
                                                appLabel = appLabels[packageName],
                                                locked = false,
                                                onRemove = { removeCustomPackage(packageName) },
                                            )
                                        }
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    OutlinedTextField(
                                        value = packageInput,
                                        onValueChange = { packageInput = it },
                                        modifier = Modifier.weight(1f),
                                        singleLine = true,
                                        label = { Text("Pacote (ex.: com.banco.app)", fontSize = 12.sp) },
                                        textStyle = TextStyle(fontSize = 13.sp, fontFamily = FontFamily.Monospace),
                                        keyboardOptions = KeyboardOptions(
                                            autoCorrectEnabled = false,
                                            imeAction = ImeAction.Done,
                                        ),
                                        keyboardActions = KeyboardActions(onDone = { addCustomPackage() }),
                                        colors = packageTextFieldColors,
                                    )
                                    Button(
                                        onClick = { addCustomPackage() },
                                        enabled = packageInput.isNotBlank(),
                                        modifier = Modifier.height(48.dp),
                                        shape = RoundedCornerShape(50),
                                        contentPadding = PaddingValues(horizontal = 14.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = TunnelColors.TextPrimary,
                                            contentColor = TunnelColors.Background,
                                            disabledContainerColor = TunnelColors.SurfaceControl,
                                            disabledContentColor = TunnelColors.TextMuted,
                                        ),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Add,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp),
                                        )
                                        Spacer(Modifier.width(4.dp))
                                        Text("Adicionar", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                }
                                Text(
                                    text = "Adicionar ou remover pacotes exige biometria ou PIN.",
                                    fontSize = 11.sp,
                                    color = TunnelColors.TextMuted,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------
// Sheet subcomponents
// ---------------------------------------------------------------------

@Composable
private fun DeviceControlSheetHeader(
    saving: Boolean,
    onDismiss: () -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Rounded.Security,
            contentDescription = null,
            tint = TunnelColors.TextSecondary,
            modifier = Modifier.size(22.dp),
        )
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = "Controle Remoto (IA)",
                fontSize = 20.sp,
                fontWeight = FontWeight.SemiBold,
                color = TunnelColors.TextPrimary,
            )
            Text(
                text = "Zero-trust no aparelho · TTL curto · auditoria local",
                fontSize = 12.sp,
                color = TunnelColors.TextMuted,
            )
        }
        IconButton(
            enabled = !saving,
            onClick = { if (!saving) onDismiss() },
        ) {
            Icon(
                imageVector = Icons.Rounded.Close,
                contentDescription = "Fechar",
                tint = if (saving) TunnelColors.TextMuted else TunnelColors.TextSecondary,
            )
        }
    }
}

@Composable
private fun DeviceControlSheetTabs(
    selectedTab: Int,
    onSelectSettings: () -> Unit,
    onSelectAudit: () -> Unit,
) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        SheetTab(
            label = "Ajustes",
            selected = selectedTab == 0,
            onClick = onSelectSettings,
        )
        SheetTab(
            label = "Auditoria",
            selected = selectedTab == 1,
            onClick = onSelectAudit,
        )
    }
}

@Composable
private fun ControlStatusCard(
    state: DeviceControlUiState,
    accessibilityEnabled: Boolean,
    controlEnabled: Boolean,
    ttlMinutes: Int,
    onArm: () -> Unit,
    onDisarm: () -> Unit,
    onDisableAccessibility: () -> Unit = {},
) {
    val armed = state.armed
    val healthColor = when {
        !accessibilityEnabled -> TunnelColors.TextMuted
        state.accessibilityConnected -> TunnelColors.LiveEmerald
        else -> TunnelColors.StatusAmber
    }
    val healthText = when {
        !accessibilityEnabled -> "Acessibilidade do sistema inativa"
        state.accessibilityConnected -> "Serviço de acessibilidade conectado"
        else -> "Acessibilidade ativa · aguardando conexão do serviço"
    }
    val healthTextColor = when {
        !accessibilityEnabled -> TunnelColors.TextMuted
        state.accessibilityConnected -> TunnelColors.TextSecondary
        else -> TunnelColors.StatusAmber
    }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = TunnelColors.Background,
        border = BorderStroke(1.dp, if (armed) TunnelColors.BorderControl else TunnelColors.BorderSubtle),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .background(if (armed) TunnelColors.LiveEmerald else TunnelColors.TextMuted, CircleShape),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = if (armed) "Armado" else "Desarmado",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                )
                Spacer(Modifier.weight(1f))
                if (armed) {
                    DeviceControlCountdownText(
                        armed = armed,
                        remainingSeconds = state.remainingSeconds,
                        expiresElapsedMs = state.expiresElapsedMs,
                        prefix = "restam ",
                    )
                } else {
                    Text(
                        text = "TTL ${ttlMinutes}m",
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TunnelColors.TextMuted,
                        maxLines = 1,
                    )
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .background(healthColor, CircleShape),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = healthText,
                    fontSize = 12.sp,
                    color = healthTextColor,
                )
            }
            Text(
                text = when {
                    armed -> "Kill switch: parar desarma na hora, sem biometria."
                    !controlEnabled -> "Ative o Controle Remoto (IA) acima para liberar o armamento."
                    else -> "Armar libera o controle remoto por até $ttlMinutes min e exige biometria ou PIN."
                },
                fontSize = 12.sp,
                color = TunnelColors.TextSecondary,
            )
            if (armed) {
                Button(
                    onClick = onDisarm,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(42.dp),
                    shape = RoundedCornerShape(50),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TunnelColors.TextPrimary,
                        contentColor = TunnelColors.Background,
                    ),
                ) {
                    Text("Parar agora", fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                }
            } else {
                Button(
                    onClick = onArm,
                    enabled = controlEnabled,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(42.dp),
                    shape = RoundedCornerShape(50),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TunnelColors.TextPrimary,
                        contentColor = TunnelColors.Background,
                        disabledContainerColor = TunnelColors.SurfaceControl,
                        disabledContentColor = TunnelColors.TextMuted,
                    ),
                ) {
                    Text(
                        text = when {
                            !controlEnabled -> "Controle desativado"
                            !accessibilityEnabled -> "Ativar acessibilidade e armar"
                            else -> "Armar com biometria/PIN"
                        },
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
                if (accessibilityEnabled) {
                    OutlinedButton(
                        onClick = onDisableAccessibility,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(40.dp),
                        shape = RoundedCornerShape(50),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = TunnelColors.TextPrimary,
                        ),
                        border = BorderStroke(1.dp, TunnelColors.BorderControl),
                    ) {
                        Text(
                            text = "Desligar acessibilidade agora",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ControlOnboardingCard(
    accessibilityEnabled: Boolean,
    accessibilityConnected: Boolean,
    onOpenAppDetails: () -> Unit,
    onOpenAccessibility: () -> Unit,
    onRequestTile: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = TunnelColors.Background,
        border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Rounded.Accessibility,
                    contentDescription = null,
                    tint = TunnelColors.TextSecondary,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = "Ativação em 3 passos",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                )
            }
            OnboardingStep(
                number = 1,
                title = "Permitir configurações restritas",
                description = "Android 13+ (apps fora da Play Store): em Detalhes do app, toque em ⋮ → Permitir configurações restritas.",
                done = accessibilityEnabled,
                actionLabel = "Abrir detalhes do app",
                onAction = onOpenAppDetails,
            )
            OnboardingStep(
                number = 2,
                title = "Ativar Serviço de Acessibilidade",
                description = if (accessibilityEnabled) {
                    if (accessibilityConnected) {
                        "Serviço de acessibilidade ativo e conectado."
                    } else {
                        "Acessibilidade ativa; conectando o serviço…"
                    }
                } else {
                    "Ative \"Controle Remoto Colab Tunnel\" nas configurações de acessibilidade."
                },
                done = accessibilityEnabled,
                actionLabel = if (accessibilityEnabled) null else "Abrir Acessibilidade",
                onAction = if (accessibilityEnabled) null else onOpenAccessibility,
            )
            OnboardingStep(
                number = 3,
                title = "Adicionar bloco nas Configurações rápidas",
                description = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    "Adicione o bloco \"Controle IA\": com o controle armado, 1 toque desarma na hora."
                } else {
                    "Abra a bandeja de Configurações rápidas → editar blocos → adicione \"Controle IA\" manualmente. (Adição automática disponível no Android 13+.)"
                },
                done = false,
                actionLabel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) "Adicionar bloco" else null,
                onAction = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) onRequestTile else null,
            )
        }
    }
}

@Composable
private fun OnboardingStep(
    number: Int,
    title: String,
    description: String,
    done: Boolean,
    actionLabel: String?,
    onAction: (() -> Unit)?,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
    ) {
        Box(
            modifier = Modifier
                .size(22.dp)
                .background(
                    if (done) TunnelColors.LiveEmerald.copy(alpha = 0.14f) else TunnelColors.SurfaceControl,
                    CircleShape,
                ),
            contentAlignment = Alignment.Center,
        ) {
            if (done) {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = "Concluído",
                    tint = TunnelColors.LiveEmerald,
                    modifier = Modifier.size(14.dp),
                )
            } else {
                Text(
                    text = number.toString(),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextSecondary,
                )
            }
        }
        Spacer(Modifier.width(10.dp))
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = title,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = TunnelColors.TextPrimary,
            )
            Text(
                text = description,
                fontSize = 12.sp,
                color = TunnelColors.TextSecondary,
            )
            if (actionLabel != null && onAction != null) {
                TextButton(
                    onClick = onAction,
                    contentPadding = PaddingValues(horizontal = 0.dp, vertical = 2.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = actionLabel,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = TunnelColors.TextPrimary,
                        )
                        Spacer(Modifier.width(2.dp))
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                            contentDescription = null,
                            tint = TunnelColors.TextPrimary,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SheetTab(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .minimumInteractiveComponentSize()
            .clip(RoundedCornerShape(50))
            .selectable(
                selected = selected,
                onClick = onClick,
                role = Role.Tab,
            ),
        shape = RoundedCornerShape(50),
        color = if (selected) TunnelColors.SurfaceControl else TunnelColors.Background,
        border = BorderStroke(
            1.dp,
            if (selected) TunnelColors.TextPrimary else TunnelColors.BorderSubtle,
        ),
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
            fontSize = 13.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
            color = if (selected) TunnelColors.TextPrimary else TunnelColors.TextSecondary,
            maxLines = 1,
        )
    }
}

@Composable
private fun TtlChip(
    label: String,
    selected: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = {
            Text(
                text = label,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
            )
        },
        enabled = enabled,
        shape = RoundedCornerShape(50),
        colors = FilterChipDefaults.filterChipColors(
            containerColor = TunnelColors.SurfaceCard,
            labelColor = TunnelColors.TextSecondary,
            selectedContainerColor = TunnelColors.SurfaceControl,
            selectedLabelColor = TunnelColors.TextPrimary,
            disabledContainerColor = TunnelColors.SurfaceCard,
            disabledLabelColor = TunnelColors.TextMuted,
            disabledSelectedContainerColor = TunnelColors.SurfaceControl,
        ),
        elevation = null,
        border = FilterChipDefaults.filterChipBorder(
            enabled = enabled,
            selected = selected,
            borderColor = TunnelColors.BorderSubtle,
            selectedBorderColor = TunnelColors.TextPrimary,
            disabledBorderColor = TunnelColors.BorderSubtle,
            disabledSelectedBorderColor = TunnelColors.BorderControl,
            borderWidth = 1.dp,
            selectedBorderWidth = 1.dp,
        ),
    )
}

@Composable
private fun ControlToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = title,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                color = TunnelColors.TextPrimary,
            )
            Text(
                text = subtitle,
                fontSize = 12.sp,
                color = TunnelColors.TextSecondary,
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled,
            modifier = Modifier.semantics { contentDescription = title },
            colors = SwitchDefaults.colors(
                checkedThumbColor = TunnelColors.Background,
                checkedTrackColor = TunnelColors.TextPrimary,
                checkedBorderColor = TunnelColors.TextPrimary,
                uncheckedThumbColor = TunnelColors.TextSecondary,
                uncheckedTrackColor = TunnelColors.SurfaceControl,
                uncheckedBorderColor = TunnelColors.BorderControl,
                disabledCheckedThumbColor = TunnelColors.Background,
                disabledCheckedTrackColor = TunnelColors.TextMuted,
                disabledCheckedBorderColor = TunnelColors.TextMuted,
                disabledUncheckedThumbColor = TunnelColors.TextMuted,
                disabledUncheckedTrackColor = TunnelColors.SurfaceControl,
                disabledUncheckedBorderColor = TunnelColors.BorderSubtle,
            ),
        )
    }
}

@Composable
private fun BlockedPackageRow(
    packageName: String,
    appLabel: String?,
    locked: Boolean,
    onRemove: (() -> Unit)?,
) {
    val showLabel = !appLabel.isNullOrBlank() && appLabel != packageName
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = if (locked) Icons.Rounded.Lock else Icons.Rounded.Block,
            contentDescription = null,
            tint = if (locked) TunnelColors.TextMuted else TunnelColors.StatusCoral,
            modifier = Modifier.size(16.dp),
        )
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            if (showLabel) {
                Text(
                    text = appLabel.orEmpty(),
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = TunnelColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = packageName,
                fontSize = if (showLabel) 11.sp else 13.sp,
                fontFamily = FontFamily.Monospace,
                color = if (showLabel) TunnelColors.TextMuted else TunnelColors.TextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (locked) {
            Spacer(Modifier.width(8.dp))
            Text(
                text = "fixo",
                fontSize = 11.sp,
                color = TunnelColors.TextMuted,
            )
        } else if (onRemove != null) {
            IconButton(
                onClick = onRemove,
                modifier = Modifier.minimumInteractiveComponentSize(),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Delete,
                    contentDescription = "Remover $packageName do bloqueio",
                    tint = TunnelColors.TextSecondary,
                    modifier = Modifier.size(16.dp),
                )
            }
        }
    }
}

@Composable
private fun AuditSectionHeader(
    loading: Boolean,
    onRefresh: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = TunnelColors.Background,
        border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = Icons.Rounded.History,
                contentDescription = null,
                tint = TunnelColors.TextSecondary,
                modifier = Modifier.size(16.dp),
            )
            Spacer(Modifier.width(6.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "Auditoria local",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                )
                Text(
                    text = "Últimas $AUDIT_DISPLAY_LIMIT entradas · append-only no aparelho",
                    fontSize = 12.sp,
                    color = TunnelColors.TextMuted,
                )
            }
            IconButton(onClick = onRefresh, enabled = !loading) {
                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 1.5.dp,
                        color = TunnelColors.TextSecondary,
                    )
                } else {
                    Icon(
                        imageVector = Icons.Rounded.Refresh,
                        contentDescription = "Atualizar auditoria",
                        tint = TunnelColors.TextSecondary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun AuditEntryRow(entry: AuditEntry) {
    val outcomeColor = auditOutcomeColor(entry.outcome)
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = TunnelColors.SurfaceCard,
        border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .background(outcomeColor, CircleShape),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    text = "${entry.method.ifBlank { "?" }} ${entry.path}".trim(),
                    modifier = Modifier.weight(1f),
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = TunnelColors.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = auditOutcomeLabel(entry.outcome),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Medium,
                    color = outcomeColor,
                    maxLines = 1,
                )
            }
            if (entry.summary.isNotBlank()) {
                Text(
                    text = entry.summary,
                    fontSize = 12.sp,
                    color = TunnelColors.TextSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (entry.targetPackage.isNotBlank()) {
                    Text(
                        text = entry.targetPackage,
                        modifier = Modifier.weight(1f),
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = TunnelColors.TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                } else {
                    Spacer(Modifier.weight(1f))
                }
                Spacer(Modifier.width(8.dp))
                Text(
                    text = formatAuditTimestamp(entry.timestampUnix),
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = TunnelColors.TextMuted,
                    maxLines = 1,
                )
            }
        }
    }
}

private fun auditOutcomeLabel(outcome: AuditOutcome): String = when (outcome) {
    AuditOutcome.OK -> "OK"
    AuditOutcome.BLOCKED_TIER3 -> "Bloqueado Tier 3"
    AuditOutcome.DENIED -> "Negado"
    AuditOutcome.TIMEOUT -> "Expirado"
    AuditOutcome.DISARMED -> "Desarmado"
    AuditOutcome.ERROR -> "Erro"
}

private fun auditOutcomeColor(outcome: AuditOutcome): Color = when (outcome) {
    AuditOutcome.OK -> TunnelColors.LiveEmerald
    AuditOutcome.BLOCKED_TIER3, AuditOutcome.DENIED, AuditOutcome.ERROR -> TunnelColors.StatusCoral
    AuditOutcome.TIMEOUT -> TunnelColors.StatusAmber
    AuditOutcome.DISARMED -> TunnelColors.TextSecondary
}

private fun formatAuditTimestamp(timestampUnix: Long): String {
    if (timestampUnix <= 0L) return "—"
    return runCatching {
        Instant.ofEpochSecond(timestampUnix)
            .atZone(ZoneId.systemDefault())
            .format(AUDIT_TIME_FORMATTER)
    }.getOrDefault("—")
}

// ---------------------------------------------------------------------
// System settings / Quick Settings helpers
// ---------------------------------------------------------------------

private fun openAppDetailsSettings(context: Context) {
    val intent = Intent(
        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
        Uri.fromParts("package", context.packageName, null),
    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    launchSettingsIntent(context, intent, "Não foi possível abrir os detalhes do app.")
}

private fun openAccessibilitySettings(context: Context) {
    if (!BiometricAuthHelper.openAccessibilitySettings(context)) {
        Toast.makeText(
            context,
            "Não foi possível abrir as configurações de acessibilidade.",
            Toast.LENGTH_SHORT,
        ).show()
    }
}

private fun launchSettingsIntent(context: Context, intent: Intent, errorMessage: String) {
    try {
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(context, errorMessage, Toast.LENGTH_SHORT).show()
    } catch (_: SecurityException) {
        Toast.makeText(context, errorMessage, Toast.LENGTH_SHORT).show()
    }
}

private fun requestAddQuickSettingsTile(context: Context) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
        Toast.makeText(
            context,
            "Adicione o bloco \"Controle IA\" manualmente nas Configurações rápidas.",
            Toast.LENGTH_LONG,
        ).show()
        return
    }
    val statusBarManager = context.getSystemService(StatusBarManager::class.java)
    if (statusBarManager == null) {
        Toast.makeText(
            context,
            "Gerenciador de Configurações rápidas indisponível.",
            Toast.LENGTH_SHORT,
        ).show()
        return
    }
    val componentName = ComponentName(context, DeviceControlTileService::class.java)
    try {
        statusBarManager.requestAddTileService(
            componentName,
            context.getString(R.string.tile_device_control_label),
            Icon.createWithResource(context, R.drawable.ic_tunnel_notification),
            ContextCompat.getMainExecutor(context),
        ) { result ->
            val message = when (result) {
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED ->
                    "Bloco \"Controle IA\" adicionado às Configurações rápidas."
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED ->
                    "Bloco \"Controle IA\" já está nas Configurações rápidas."
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED ->
                    "Bloco não adicionado pelo sistema. Adicione manualmente nas Configurações rápidas."
                else -> "Não foi possível adicionar o bloco automaticamente."
            }
            Toast.makeText(context, message, Toast.LENGTH_SHORT).show()
        }
    } catch (_: Exception) {
        Toast.makeText(
            context,
            "Adicione o bloco \"Controle IA\" manualmente nas Configurações rápidas.",
            Toast.LENGTH_LONG,
        ).show()
    }
}
