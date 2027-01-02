package dev.lgwacker.colabtunnel

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.lgwacker.colabtunnel.model.QuotasSnapshot
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.mobile.Mobile
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.BiometricAuthHelper
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.service.TunnelForegroundService
import dev.lgwacker.colabtunnel.service.TunnelServiceClient
import dev.lgwacker.colabtunnel.ui.DashboardScreen
import dev.lgwacker.colabtunnel.ui.DeviceControlAuthenticator
import dev.lgwacker.colabtunnel.ui.OnboardingScreen
import dev.lgwacker.colabtunnel.ui.theme.ColabTunnelTheme
import dev.lgwacker.colabtunnel.ui.theme.TunnelColors
import dev.lgwacker.colabtunnel.updater.AppUpdater
import dev.lgwacker.colabtunnel.updater.DownloadAndVerifyResult
import dev.lgwacker.colabtunnel.updater.InstallLaunchResult
import dev.lgwacker.colabtunnel.updater.ReleaseInfo
import dev.lgwacker.colabtunnel.updater.UpdateCheckResult
import dev.lgwacker.colabtunnel.updater.UpdateInstallState
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

/**
 * Escopo durável fora do ciclo de vida da Activity e das sheets: girar a tela ou fechar uma sheet
 * no meio de um salvamento nunca cancela a persistência em disco nem a sincronização IPC.
 */
private val DurablePersistenceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

class MainActivity : FragmentActivity() {

    private lateinit var vault: Vault
    private lateinit var appPrefs: AppPrefs
    private lateinit var serviceClient: TunnelServiceClient

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ ->
        // O serviço em primeiro plano continua funcionando mesmo sem a permissão de notificação.
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )
        vault = Vault(applicationContext)
        appPrefs = AppPrefs(applicationContext)
        serviceClient = TunnelServiceClient(applicationContext)
        requestNotificationPermissionIfNeeded()
        val onAuthenticate: DeviceControlAuthenticator = { title, subtitle, onSuccess, onError ->
            BiometricAuthHelper.authenticate(
                activity = this@MainActivity,
                title = title,
                subtitle = subtitle,
                onSuccess = onSuccess,
                onError = onError,
            )
        }
        setContent {
            ColabTunnelTheme {
                ColabTunnelApp(
                    vault = vault,
                    appPrefs = appPrefs,
                    serviceClient = serviceClient,
                    onAuthenticate = onAuthenticate,
                    onSecureFlagChange = { enabled -> setSecureWindow(enabled) },
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        serviceClient.bind()
    }

    override fun onStop() {
        serviceClient.unbind()
        super.onStop()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun setSecureWindow(enabled: Boolean) {
        if (enabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}

private enum class AppDestination { LOADING, ONBOARDING, DASHBOARD }

@Composable
private fun ColabTunnelApp(
    vault: Vault,
    appPrefs: AppPrefs,
    serviceClient: TunnelServiceClient,
    onAuthenticate: DeviceControlAuthenticator,
    onSecureFlagChange: (Boolean) -> Unit,
) {
    val status by serviceClient.statusFlow.collectAsStateWithLifecycle()
    val isServiceRunning by serviceClient.isRunningFlow.collectAsStateWithLifecycle()
    val quotasState by serviceClient.quotasFlow.collectAsStateWithLifecycle()
    val deviceControlState by serviceClient.deviceControlFlow.collectAsStateWithLifecycle()
    val installState by AppUpdater.installStateFlow.collectAsStateWithLifecycle()

    var destination by remember { mutableStateOf(AppDestination.LOADING) }
    var onboardingError by remember { mutableStateOf<String?>(null) }
    var showOAuthDialog by rememberSaveable { mutableStateOf(false) }
    var showSettings by rememberSaveable { mutableStateOf(false) }

    val appContext = LocalContext.current.applicationContext
    var updateState by remember { mutableStateOf<UpdateUiState>(UpdateUiState.Idle) }
    val updaterScope = rememberCoroutineScope()
    val updateCheckToken = remember { intArrayOf(0) }

    val quotasScope = rememberCoroutineScope()
    val quotasRefreshToken = remember { intArrayOf(0) }

    fun refreshQuotas() {
        if (serviceClient.refreshQuotas()) return
        quotasRefreshToken[0] += 1
        val token = quotasRefreshToken[0]
        serviceClient.updateOfflineQuotas { current ->
            current.copy(
                isLoading = true,
                errorMessage = null,
            )
        }
        quotasScope.launch {
            try {
                // Serviço parado: engine temporário sem listeners nem SSH, só para buscar cotas no R2.
                val snapshot = withContext(Dispatchers.IO) {
                    val config = vault.loadConfigJson()
                        ?: throw IllegalStateException("Configuração não encontrada no cofre seguro")
                    val stateDir = File(appContext.filesDir, "engine-state").apply {
                        if (!exists()) mkdirs()
                    }
                    val engine = Mobile.newEngine(config, stateDir.absolutePath, null)
                    try {
                        val raw = engine.fetchQuotasJSON()
                        if (raw.isBlank()) {
                            null
                        } else {
                            QuotasSnapshot.fromJson(raw)
                                ?: throw IllegalStateException("Resposta de cotas inválida.")
                        }
                    } finally {
                        try {
                            engine.stop()
                        } catch (_: Throwable) {
                            // O engine temporário é descartado de qualquer forma.
                        }
                    }
                }
                if (quotasRefreshToken[0] != token) return@launch
                serviceClient.updateOfflineQuotas { current ->
                    if (snapshot != null) {
                        QuotasUiState(snapshot = snapshot, isLoading = false, errorMessage = null)
                    } else {
                        current.copy(
                            isLoading = false,
                            errorMessage = null,
                        )
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (quotasRefreshToken[0] != token) return@launch
                serviceClient.updateOfflineQuotas { current ->
                    current.copy(
                        isLoading = false,
                        errorMessage = e.message?.trim()?.takeIf { it.isNotEmpty() }
                            ?: "Não foi possível atualizar as cotas.",
                    )
                }
            }
        }
    }

    fun launchInstall(release: ReleaseInfo, apkFile: File) {
        if (updateState is UpdateUiState.Installing) return
        AppUpdater.resetInstallState()
        updateState = UpdateUiState.Installing(release, "Instalando atualização...")
        updaterScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    AppUpdater.installVerifiedApk(appContext, apkFile)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    InstallLaunchResult.Error(e.message ?: "Falha ao abrir o instalador do Android")
                }
            }
            when (result) {
                is InstallLaunchResult.LaunchedInstaller -> {
                    when (AppUpdater.installStateFlow.value) {
                        UpdateInstallState.Idle -> {
                            updateState = UpdateUiState.ReadyToInstall(
                                release = release,
                                apkFile = apkFile,
                                needsPermission = false,
                                infoMessage = "Instalador do Android aberto.",
                            )
                        }
                        is UpdateInstallState.Installing -> {
                            updateState = UpdateUiState.Installing(release, "Instalando atualização...")
                        }
                        // PendingUserAction, Succeeded, Failed: receiver/LaunchedEffect já assumiu o estado.
                        else -> Unit
                    }
                }
                is InstallLaunchResult.NeedsUnknownSourcesPermission -> {
                    updateState = UpdateUiState.ReadyToInstall(
                        release = release,
                        apkFile = apkFile,
                        needsPermission = true,
                        infoMessage = "Ative 'Permitir desta fonte' para o Colab Tunnel e volte para concluir a instalação.",
                    )
                }
                is InstallLaunchResult.Error -> {
                    updateState = UpdateUiState.Available(release, errorMessage = result.message)
                }
            }
        }
    }

    fun checkUpdates(force: Boolean) {
        val current = updateState
        if (
            current is UpdateUiState.Checking ||
            current is UpdateUiState.Downloading ||
            current is UpdateUiState.Installing
        ) {
            return
        }
        // Silent background check only runs from a clean Idle state so it never clobbers
        // an already-shown result (Available, UpToDate, ReadyToInstall, Error).
        if (!force && current !is UpdateUiState.Idle) return
        updateCheckToken[0] += 1
        val token = updateCheckToken[0]
        if (force) {
            AppUpdater.resetInstallState()
            updateState = UpdateUiState.Checking
        }
        updaterScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    AppUpdater.checkForUpdate(appContext, force = force)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    UpdateCheckResult.Error(e.message ?: "Falha ao verificar atualizações")
                }
            }
            if (updateCheckToken[0] != token) return@launch
            when (result) {
                is UpdateCheckResult.UpdateAvailable -> {
                    updateState = UpdateUiState.Available(result.release)
                }
                is UpdateCheckResult.UpToDate -> {
                    if (force) updateState = UpdateUiState.UpToDate(result.latestTag)
                }
                is UpdateCheckResult.Error -> {
                    // Fail quietly for silent checks (e.g. offline); never disturb the user.
                    if (force) updateState = UpdateUiState.Error(result.message)
                }
            }
        }
    }

    fun startDownloadAndInstall(release: ReleaseInfo) {
        if (
            updateState is UpdateUiState.Checking ||
            updateState is UpdateUiState.Downloading ||
            updateState is UpdateUiState.Installing
        ) {
            return
        }
        AppUpdater.resetInstallState()
        updateState = UpdateUiState.Downloading(
            release = release,
            progress = null,
            bytesRead = 0L,
            totalBytes = release.apkSizeBytes,
        )
        updaterScope.launch {
            val result = withContext(Dispatchers.IO) {
                try {
                    AppUpdater.downloadAndVerifyApk(appContext, release) { bytesRead, totalBytes ->
                        val fraction = if (totalBytes > 0L) {
                            (bytesRead.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
                        } else {
                            null
                        }
                        updaterScope.launch(Dispatchers.Main.immediate) {
                            val current = updateState
                            if (current is UpdateUiState.Downloading && current.release == release) {
                                updateState = UpdateUiState.Downloading(
                                    release = release,
                                    progress = fraction,
                                    bytesRead = bytesRead,
                                    totalBytes = totalBytes,
                                )
                            }
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    DownloadAndVerifyResult.Error(e.message ?: "Falha ao baixar a atualização")
                }
            }
            when (result) {
                is DownloadAndVerifyResult.ReadyToInstall -> launchInstall(release, result.apkFile)
                is DownloadAndVerifyResult.Error -> {
                    updateState = UpdateUiState.Available(release, errorMessage = result.message)
                }
            }
        }
    }

    fun refreshInstallPermissionIfNeeded() {
        val current = updateState
        if (current !is UpdateUiState.ReadyToInstall || !current.needsPermission) return
        val canInstall = runCatching { AppUpdater.canInstallPackages(appContext) }.getOrDefault(false)
        if (canInstall) {
            updateState = UpdateUiState.ReadyToInstall(
                release = current.release,
                apkFile = current.apkFile,
                needsPermission = false,
                infoMessage = "Permissão concedida. Toque em Instalar para concluir.",
            )
        }
    }

    LaunchedEffect(installState) {
        val release = when (val current = updateState) {
            is UpdateUiState.Available -> current.release
            is UpdateUiState.Downloading -> current.release
            is UpdateUiState.ReadyToInstall -> current.release
            is UpdateUiState.Installing -> current.release
            else -> null
        }
        when (val state = installState) {
            is UpdateInstallState.Installing -> {
                if (release != null) {
                    updateState = UpdateUiState.Installing(release, "Instalando atualização...")
                }
            }
            UpdateInstallState.PendingUserAction -> {
                if (release != null) {
                    updateState = UpdateUiState.Installing(
                        release,
                        "Confirme a atualização na janela do Android...",
                    )
                }
            }
            UpdateInstallState.Succeeded -> {
                updateState = UpdateUiState.UpToDate(latestTag = release?.tagName)
            }
            is UpdateInstallState.Failed -> {
                if (release != null) {
                    updateState = UpdateUiState.Available(release, errorMessage = state.message)
                } else {
                    updateState = UpdateUiState.Error(state.message)
                }
            }
            UpdateInstallState.Idle -> Unit
        }
    }

    LaunchedEffect(destination) {
        if (destination == AppDestination.DASHBOARD) {
            checkUpdates(force = false)
            // 1) Cache em disco aparece instantaneamente; 2) uma única busca sob demanda (sem polling).
            val cached = withContext(Dispatchers.IO) {
                TunnelForegroundService.loadCachedQuotasFromDisk(appContext)
            }
            if (cached != null) {
                serviceClient.updateOfflineQuotas { current ->
                    if (current.snapshot == null) current.copy(snapshot = cached) else current
                }
            }
            refreshQuotas()
        }
    }

    LaunchedEffect(Unit) {
        val loadResult = withContext(Dispatchers.IO) {
            runCatching {
                if (vault.hasConfig()) {
                    vault.loadConfigJson() ?: throw IllegalStateException("Cofre seguro vazio")
                } else {
                    null
                }
            }
        }
        val config = loadResult.getOrNull()
        if (config != null) {
            if (!serviceClient.isRunningFlow.value) {
                // Exibe o nome real da sessão mesmo com o serviço parado (antes do primeiro Conectar).
                runCatching {
                    val parsed = JSONObject(config)
                    val timeout = parsed.optInt("idle_timeout_seconds", 300).coerceAtLeast(0)
                    val reconnectGraceSeconds = if (
                        parsed.has("reconnect_grace_seconds") &&
                        !parsed.isNull("reconnect_grace_seconds")
                    ) {
                        parsed.optInt(
                            "reconnect_grace_seconds",
                            TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS,
                        ).coerceAtLeast(0)
                    } else {
                        TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS
                    }
                    serviceClient.setOfflineStatus(
                        TunnelStatus(
                            state = TunnelState.STOPPED,
                            sessionName = parsed.optString("session_name", "work"),
                            idleTimeoutSeconds = timeout,
                            idleRemainingSeconds = timeout,
                            reconnectGraceSeconds = reconnectGraceSeconds,
                        )
                    )
                }
            }
            destination = AppDestination.DASHBOARD
        } else {
            loadResult.exceptionOrNull()?.let { error ->
                onboardingError = "Não foi possível abrir o cofre seguro: ${
                    error.message ?: "erro desconhecido"
                }"
            }
            destination = AppDestination.ONBOARDING
        }
    }

    val secure = destination == AppDestination.ONBOARDING || showOAuthDialog
    DisposableEffect(secure) {
        onSecureFlagChange(secure)
        onDispose { onSecureFlagChange(false) }
    }

    when (destination) {
        AppDestination.LOADING -> LoadingScreen()
        AppDestination.ONBOARDING -> OnboardingScreen(
            vault = vault,
            initialError = onboardingError,
            onStartOrReloadTunnel = { serviceClient.startOrReload() },
            onImported = {
                onboardingError = null
                showOAuthDialog = false
                showSettings = false
                destination = AppDestination.DASHBOARD
            },
        )
        AppDestination.DASHBOARD -> DashboardScreen(
            vault = vault,
            appPrefs = appPrefs,
            serviceClient = serviceClient,
            status = status,
            isServiceRunning = isServiceRunning,
            quotasState = quotasState,
            deviceControlState = deviceControlState,
            onAuthenticate = onAuthenticate,
            onRefreshQuotas = { refreshQuotas() },
            showOAuthDialog = showOAuthDialog,
            onShowOAuthDialogChange = { showOAuthDialog = it },
            showSettings = showSettings,
            onShowSettingsChange = { showSettings = it },
            onReimportBundle = {
                onboardingError = null
                showOAuthDialog = false
                destination = AppDestination.ONBOARDING
            },
            onVaultWiped = {
                onboardingError = null
                showOAuthDialog = false
                showSettings = false
                serviceClient.resetOnVaultWiped()
                destination = AppDestination.ONBOARDING
            },
            updateState = updateState,
            onCheckUpdates = { checkUpdates(force = true) },
            onStartUpdate = { release -> startDownloadAndInstall(release) },
            onInstallReadyApk = { release, apkFile -> launchInstall(release, apkFile) },
            onRefreshUpdatePermission = { refreshInstallPermissionIfNeeded() },
            persistenceScope = DurablePersistenceScope,
        )
    }
}

@Composable
private fun LoadingScreen() {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(TunnelColors.Background)
            .systemBarsPadding(),
        contentAlignment = Alignment.Center,
    ) {
        CircularProgressIndicator(color = TunnelColors.TextPrimary)
    }
}
