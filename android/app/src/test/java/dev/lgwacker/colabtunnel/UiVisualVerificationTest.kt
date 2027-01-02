package dev.lgwacker.colabtunnel

import android.app.Application
import android.graphics.Bitmap
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.ViewTreeObserver
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import dev.lgwacker.colabtunnel.devicecontrol.AuditEntry
import dev.lgwacker.colabtunnel.devicecontrol.AuditLogStore
import dev.lgwacker.colabtunnel.devicecontrol.AuditOutcome
import dev.lgwacker.colabtunnel.model.ChannelStatus
import dev.lgwacker.colabtunnel.model.DeviceControlUiState
import dev.lgwacker.colabtunnel.model.QuotaStatus
import dev.lgwacker.colabtunnel.model.QuotasSnapshot
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.ServiceQuota
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.service.TunnelForegroundService
import dev.lgwacker.colabtunnel.service.TunnelServiceClient
import dev.lgwacker.colabtunnel.ui.DashboardScreen
import dev.lgwacker.colabtunnel.ui.DeviceControlCard
import dev.lgwacker.colabtunnel.ui.DeviceControlSheet
import dev.lgwacker.colabtunnel.ui.OnboardingScreen
import dev.lgwacker.colabtunnel.ui.theme.ColabTunnelTheme
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.shadow.api.Shadow
import org.robolectric.util.ReflectionHelpers
import java.io.File
import java.io.FileOutputStream
import java.time.Duration
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime

@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [37],
    qualifiers = "w360dp-h780dp-480dpi",
    // Isolate into a dedicated Robolectric Sandbox so static framework Handler instances
    // created by other API 37 tests (without CaptureHandlerShadow) never leak NO_SHADOW
    // (java.lang.Object) into CaptureHandlerShadow dispatch.
    instrumentedPackages = ["dev.lgwacker.colabtunnel.visual_sandbox"],
    shadows = [CaptureHandlerShadow::class, CaptureViewTreeObserverShadow::class],
)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class UiVisualVerificationTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    private val snapshotDir: File
        get() = File(
            System.getProperty("visualSnapshotDir") ?: "build/outputs/visual-snapshots",
        ).apply { mkdirs() }

    private fun savePng(bitmap: Bitmap, fileName: String) {
        assertTrue(
            "Expected $fileName to have positive dimensions, got ${bitmap.width}x${bitmap.height}",
            bitmap.width > 0 && bitmap.height > 0,
        )
        val file = File(snapshotDir, fileName)
        FileOutputStream(file).use { output ->
            val compressed = bitmap.compress(Bitmap.CompressFormat.PNG, 100, output)
            assertTrue("Failed to encode $fileName as PNG", compressed)
        }
        assertTrue("Expected snapshot $fileName to exist", file.exists())
        assertTrue(
            "Expected snapshot $fileName to be a non-empty PNG, got ${file.length()} bytes",
            file.length() > 1_000L,
        )
    }

    /**
     * Compose 1.7.5 captures the window via WindowCapture.forceRedraw, which waits for a
     * ViewTreeObserver frame-commit callback posted to the main looper. Robolectric keeps the
     * main looper paused while that wait blocks the test thread, so the shadows below reproduce the
     * frame commit only during this narrow capture block.
     */
    private fun <T> withRobolectricFrameCommit(block: () -> T): T {
        CaptureFrameBridge.active = true
        return try {
            block()
        } finally {
            CaptureFrameBridge.active = false
        }
    }

    private fun epochForLocalTime(hour: Int, minute: Int): Long =
        ZonedDateTime.of(2026, 4, 10, hour, minute, 0, 0, ZoneId.systemDefault()).toEpochSecond()

    private fun waitForUiCondition(
        description: String,
        timeoutMillis: Long = 30_000L,
        condition: () -> Boolean,
    ) {
        try {
            composeTestRule.waitUntil(timeoutMillis = timeoutMillis) {
                Shadows.shadowOf(Looper.getMainLooper()).idle()
                if (condition()) {
                    true
                } else {
                    Thread.sleep(15L)
                    Shadows.shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(16))
                    composeTestRule.mainClock.advanceTimeByFrame()
                    false
                }
            }
        } catch (e: ComposeTimeoutException) {
            throw AssertionError("Timed out waiting for: $description", e)
        }
    }

    private fun connectedStatus(): TunnelStatus {
        val nowUnix = System.currentTimeMillis() / 1000L
        return TunnelStatus(
            state = TunnelState.CONNECTED,
            detail = "",
            sessionName = "work",
            screenOn = true,
            idleTimeoutSeconds = 300,
            idleRemainingSeconds = 240,
            activeConnections = 3,
            connectedSinceUnix = nowUnix - 42L * 60L,
            lastActivityUnix = nowUnix - 15L,
            lastSleepUnix = epochForLocalTime(19, 52),
            channels = linkedMapOf(
                TunnelStatus.KEY_T3 to ChannelStatus(
                    port = 49378,
                    enabled = true,
                    active = 2,
                    txBytes = 2_450_000L,
                    rxBytes = 14_800_000L,
                ),
                TunnelStatus.KEY_OPENCODE to ChannelStatus(
                    port = 49377,
                    enabled = true,
                    active = 1,
                    txBytes = 640_000L,
                    rxBytes = 3_120_000L,
                ),
                TunnelStatus.KEY_SOCKS5 to ChannelStatus(
                    port = 49379,
                    enabled = true,
                    active = 0,
                    txBytes = 180_000L,
                    rxBytes = 920_000L,
                ),
            ),
        )
    }

    private fun standbyStatus(): TunnelStatus = TunnelStatus(
        state = TunnelState.STANDBY,
        detail = "",
        sessionName = "work",
        screenOn = false,
        idleTimeoutSeconds = 300,
        idleRemainingSeconds = 300,
        activeConnections = 0,
        connectedSinceUnix = 0L,
        lastActivityUnix = 0L,
        lastSleepUnix = epochForLocalTime(19, 52),
        channels = linkedMapOf(
            TunnelStatus.KEY_T3 to ChannelStatus(
                port = 49378,
                enabled = true,
                active = 0,
                txBytes = 2_450_000L,
                rxBytes = 14_800_000L,
            ),
            TunnelStatus.KEY_OPENCODE to ChannelStatus(
                port = 49377,
                enabled = true,
                active = 0,
                txBytes = 640_000L,
                rxBytes = 3_120_000L,
            ),
            TunnelStatus.KEY_SOCKS5 to ChannelStatus(
                port = 49379,
                enabled = true,
                active = 0,
                txBytes = 180_000L,
                rxBytes = 920_000L,
            ),
        ),
    )

    private fun quotasUiState(): QuotasUiState {
        val updatedAt = Instant.now().minusSeconds(480L).toString()
        return QuotasUiState(
            snapshot = QuotasSnapshot(
                version = 1,
                updatedAt = updatedAt,
                month = "2026-04",
                services = listOf(
                    ServiceQuota(
                        key = "colab_cu",
                        label = "Colab Compute",
                        used = 42.5,
                        limit = 100.0,
                        unit = "CU",
                        usedPct = 42.5,
                        projectedPct = 47.0,
                        status = QuotaStatus.OK,
                        detail = "VM Colab ativa",
                        updatedAt = updatedAt,
                    ),
                    ServiceQuota(
                        key = "cloudflare_r2",
                        label = "Cloudflare R2",
                        used = 8.2,
                        limit = 10.0,
                        unit = "GB",
                        usedPct = 82.0,
                        projectedPct = 88.0,
                        status = QuotaStatus.WARN,
                        detail = "Backups restic no R2",
                        updatedAt = updatedAt,
                    ),
                    ServiceQuota(
                        key = "github_actions",
                        label = "GitHub Actions",
                        used = 1240.0,
                        limit = 2000.0,
                        unit = "min",
                        usedPct = 62.0,
                        projectedPct = 70.0,
                        status = QuotaStatus.OK,
                        detail = "Minutos de CI no mês",
                        updatedAt = updatedAt,
                    ),
                ),
            ),
            isLoading = false,
            errorMessage = null,
        )
    }

    @Test
    fun onboardingScreen_rendersInitialStateAndPasswordToggle() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val vault = Vault(application)

        composeTestRule.setContent {
            ColabTunnelTheme {
                OnboardingScreen(
                    vault = vault,
                    initialError = null,
                    onStartOrReloadTunnel = {},
                    onImported = {},
                )
            }
        }

        composeTestRule.onNodeWithText("Colab Tunnel").assertIsDisplayed()
        composeTestRule.onNodeWithText("1. Arquivo de configuração").assertIsDisplayed()
        composeTestRule.onNodeWithText("Selecionar .ctbundle").assertIsDisplayed()
        composeTestRule.onNodeWithText("2. Senha do bundle").assertIsDisplayed()
        composeTestRule.onNodeWithText("Importar e ativar túnel").assertIsDisplayed()
        composeTestRule.onNodeWithText("Importar e ativar túnel").assertIsNotEnabled()

        val onboardingBitmap = withRobolectricFrameCommit {
            composeTestRule.onRoot().captureToImage().asAndroidBitmap()
        }
        savePng(onboardingBitmap, "01-onboarding.png")

        composeTestRule.onNodeWithText("Senha").performTextInput("s3cr3t")
        composeTestRule.onNodeWithContentDescription("Mostrar senha").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithContentDescription("Ocultar senha").assertExists()
        composeTestRule.onNodeWithText("Importar e ativar túnel").assertIsNotEnabled()
    }

    @Test
    fun dashboardScreen_connectedState_rendersChannelsQuotasAndLastSleep() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val vault = Vault(application)
        val appPrefs = AppPrefs(application)
        val serviceClient = TunnelServiceClient(application)
        val status = connectedStatus()
        val quotasState = quotasUiState()

        composeTestRule.setContent {
            ColabTunnelTheme {
                DashboardScreen(
                    vault = vault,
                    appPrefs = appPrefs,
                    serviceClient = serviceClient,
                    status = status,
                    isServiceRunning = true,
                    quotasState = quotasState,
                    deviceControlState = DeviceControlUiState(),
                    onAuthenticate = { _, _, onSuccess, _ -> onSuccess() },
                    onRefreshQuotas = {},
                    showOAuthDialog = false,
                    onShowOAuthDialogChange = {},
                    showSettings = false,
                    onShowSettingsChange = {},
                    onReimportBundle = {},
                    onVaultWiped = {},
                    updateState = UpdateUiState.Idle,
                    onCheckUpdates = {},
                    onStartUpdate = {},
                    onInstallReadyApk = { _, _ -> },
                    onRefreshUpdatePermission = {},
                )
            }
        }

        composeTestRule.onNodeWithText("Colab Tunnel").assertIsDisplayed()
        composeTestRule.onNodeWithText("sessão work").assertIsDisplayed()
        composeTestRule.onNodeWithText("Conectado").assertIsDisplayed()
        composeTestRule.onNodeWithText("Conectado há 42m • 3 ativas").assertIsDisplayed()
        composeTestRule.onNodeWithText("Ocioso 5m · último sono 19:52").assertIsDisplayed()
        composeTestRule.onNodeWithText("19:52", substring = true).assertIsDisplayed()
        composeTestRule.onNodeWithText("Dormir").assertIsDisplayed()
        composeTestRule.onNodeWithText("Reconectar").assertIsDisplayed()
        composeTestRule.onNodeWithText("T3").assertIsDisplayed()
        composeTestRule.onNodeWithText("OpenCode").assertIsDisplayed()
        composeTestRule.onNodeWithText("SOCKS5").assertIsDisplayed()
        composeTestRule.onNodeWithText("Cotas do mês").assertIsDisplayed()
        composeTestRule.onNodeWithText("Colab Compute").assertIsDisplayed()
        composeTestRule.onNodeWithText("Cloudflare R2").assertIsDisplayed()
        composeTestRule.onNodeWithText("GitHub Actions").assertIsDisplayed()

        val dashboardBitmap = withRobolectricFrameCommit {
            composeTestRule.onRoot().captureToImage().asAndroidBitmap()
        }
        savePng(dashboardBitmap, "02-dashboard-connected.png")
    }

    @Test
    fun dashboardScreen_standbyState_rendersLastSleepAndWakeInteraction() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val vault = Vault(application)
        val appPrefs = AppPrefs(application)
        val serviceClient = TunnelServiceClient(application)
        val status = standbyStatus()
        val quotasState = quotasUiState()

        appPrefs.setExplicitlyStopped(true)

        composeTestRule.setContent {
            ColabTunnelTheme {
                DashboardScreen(
                    vault = vault,
                    appPrefs = appPrefs,
                    serviceClient = serviceClient,
                    status = status,
                    isServiceRunning = true,
                    quotasState = quotasState,
                    deviceControlState = DeviceControlUiState(),
                    onAuthenticate = { _, _, onSuccess, _ -> onSuccess() },
                    onRefreshQuotas = {},
                    showOAuthDialog = false,
                    onShowOAuthDialogChange = {},
                    showSettings = false,
                    onShowSettingsChange = {},
                    onReimportBundle = {},
                    onVaultWiped = {},
                    updateState = UpdateUiState.Idle,
                    onCheckUpdates = {},
                    onStartUpdate = {},
                    onInstallReadyApk = { _, _ -> },
                    onRefreshUpdatePermission = {},
                )
            }
        }

        composeTestRule.onNodeWithText("Em espera").assertIsDisplayed()
        composeTestRule.onNodeWithText("Dormiu às 19:52 • acorda ao abrir o T3").assertIsDisplayed()
        composeTestRule.onNodeWithText("Conectar").assertIsDisplayed()

        val standbyBitmap = withRobolectricFrameCommit {
            composeTestRule.onRoot().captureToImage().asAndroidBitmap()
        }
        savePng(standbyBitmap, "03-dashboard-standby.png")

        composeTestRule.onNodeWithText("Conectar").performClick()
        composeTestRule.waitForIdle()

        val startedService = Shadows.shadowOf(application).nextStartedService
        assertNotNull("Expected wake() to start TunnelForegroundService", startedService)
        assertEquals(
            TunnelForegroundService::class.java.name,
            startedService.component?.className,
        )
        assertEquals(TunnelForegroundService.ACTION_WAKE, startedService.action)
        assertFalse(
            "Expected wake() to clear the explicitly stopped preference",
            appPrefs.isExplicitlyStopped(),
        )
    }

    @Test
    fun settingsSheet_opensFromDashboardAndVerifiesControls() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val vault = Vault(application)
        val appPrefs = AppPrefs(application)
        val serviceClient = TunnelServiceClient(application)
        val status = connectedStatus()
        val quotasState = quotasUiState()
        var showSettings by mutableStateOf(false)
        var checkUpdatesClicks = 0

        composeTestRule.setContent {
            ColabTunnelTheme {
                DashboardScreen(
                    vault = vault,
                    appPrefs = appPrefs,
                    serviceClient = serviceClient,
                    status = status,
                    isServiceRunning = true,
                    quotasState = quotasState,
                    deviceControlState = DeviceControlUiState(),
                    onAuthenticate = { _, _, onSuccess, _ -> onSuccess() },
                    onRefreshQuotas = {},
                    showOAuthDialog = false,
                    onShowOAuthDialogChange = {},
                    showSettings = showSettings,
                    onShowSettingsChange = { showSettings = it },
                    onReimportBundle = {},
                    onVaultWiped = {},
                    updateState = UpdateUiState.Idle,
                    onCheckUpdates = { checkUpdatesClicks += 1 },
                    onStartUpdate = {},
                    onInstallReadyApk = { _, _ -> },
                    onRefreshUpdatePermission = {},
                )
            }
        }

        composeTestRule.onNodeWithContentDescription("Configurações").performClick()
        composeTestRule.waitForIdle()
        waitForUiCondition("settings sheet open") {
            composeTestRule.onAllNodesWithText("Timeout de ociosidade")
                .fetchSemanticsNodes()
                .isNotEmpty()
        }

        composeTestRule.onNodeWithText("Configurações").assertIsDisplayed()
        composeTestRule.onNodeWithText("Timeout de ociosidade").assertIsDisplayed()
        composeTestRule.onNodeWithText("10 min").assertIsDisplayed()
        composeTestRule.onNodeWithText("Janela de reconexão").assertIsDisplayed()
        composeTestRule.onNodeWithText("2 min (padrão)").assertIsDisplayed()
        composeTestRule.onNodeWithText("Desligado").assertIsDisplayed()

        // Wait for the sheet's initial vault/prefs load to settle so the captured frame is deterministic.
        waitForUiCondition("settings sheet initial load") {
            composeTestRule.onAllNodes(hasText("Salvar e aplicar") and isEnabled())
                .fetchSemanticsNodes()
                .isNotEmpty()
        }
        composeTestRule.waitForIdle()

        val sheetBitmap = withRobolectricFrameCommit {
            composeTestRule.onNode(isDialog()).captureToImage().asAndroidBitmap()
        }
        savePng(sheetBitmap, "04-settings-sheet.png")

        composeTestRule.onNodeWithText("Iniciar em espera ao reiniciar")
            .performScrollTo()
            .assertIsDisplayed()

        val versionText = "Versão atual: v${BuildConfig.VERSION_NAME}"
        composeTestRule.onNodeWithText(versionText).performScrollTo()
        composeTestRule.onNodeWithText("Verificar atualizações").performScrollTo()
        composeTestRule.onNodeWithText(versionText).assertIsDisplayed()
        composeTestRule.onNodeWithText("Verificar atualizações").assertIsDisplayed()

        composeTestRule.onNodeWithText("Verificar atualizações").performClick()
        composeTestRule.waitForIdle()
        assertEquals(1, checkUpdatesClicks)
    }

    @Test
    fun dashboardScreen_deviceControlArmed_rendersCardCountdownAndKillSwitch() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val vault = Vault(application)
        val appPrefs = AppPrefs(application)
        val serviceClient = TunnelServiceClient(application)
        val status = connectedStatus()
        val quotasState = quotasUiState()
        val armedState = DeviceControlUiState(
            armed = true,
            remainingSeconds = 14 * 60,
            accessibilityConnected = true,
            tier2RequireConfirm = true,
            disarmOnLock = true,
            ttlMinutes = 15,
        )
        var showCardOnly by mutableStateOf(false)
        var authCalled = false
        var armClicks = 0
        var disarmClicks = 0
        var sheetClicks = 0

        appPrefs.setDeviceControlEnabled(true)
        Settings.Secure.putInt(
            application.contentResolver,
            Settings.Secure.ACCESSIBILITY_ENABLED,
            1,
        )
        Settings.Secure.putString(
            application.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            "${application.packageName}/dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService",
        )

        composeTestRule.setContent {
            ColabTunnelTheme {
                if (!showCardOnly) {
                    DashboardScreen(
                        vault = vault,
                        appPrefs = appPrefs,
                        serviceClient = serviceClient,
                        status = status,
                        isServiceRunning = true,
                        quotasState = quotasState,
                        deviceControlState = armedState,
                        onAuthenticate = { _, _, _, _ -> authCalled = true },
                        onRefreshQuotas = {},
                        showOAuthDialog = false,
                        onShowOAuthDialogChange = {},
                        showSettings = false,
                        onShowSettingsChange = {},
                        onReimportBundle = {},
                        onVaultWiped = {},
                        updateState = UpdateUiState.Idle,
                        onCheckUpdates = {},
                        onStartUpdate = {},
                        onInstallReadyApk = { _, _ -> },
                        onRefreshUpdatePermission = {},
                    )
                } else {
                    DeviceControlCard(
                        state = armedState,
                        accessibilityEnabled = true,
                        onArm = { armClicks += 1 },
                        onDisarm = { disarmClicks += 1 },
                        onOpenSheet = { sheetClicks += 1 },
                    )
                }
            }
        }

        waitForUiCondition("device control card armed") {
            composeTestRule.onAllNodesWithText("Controle Remoto (IA)")
                .fetchSemanticsNodes()
                .isNotEmpty() &&
                composeTestRule.onAllNodesWithText("Parar")
                    .fetchSemanticsNodes()
                    .isNotEmpty()
        }

        composeTestRule.onNodeWithText("Controle Remoto (IA)").assertIsDisplayed()
        composeTestRule.onNodeWithText("Armado").assertIsDisplayed()
        composeTestRule.onNodeWithText("14m", substring = true).assertIsDisplayed()
        composeTestRule.onNodeWithText("Parar").assertIsDisplayed()
        composeTestRule.onNodeWithText("Acessibilidade inativa", substring = true).assertDoesNotExist()

        val armedBitmap = withRobolectricFrameCommit {
            composeTestRule.onRoot().captureToImage().asAndroidBitmap()
        }
        savePng(armedBitmap, "05-dashboard-device-control-armed.png")

        // 1-tap Kill Switch: "Parar" must disarm directly, without biometric authentication.
        showCardOnly = true
        composeTestRule.waitForIdle()
        composeTestRule.onNodeWithText("Parar").performClick()
        composeTestRule.waitForIdle()
        assertEquals(1, disarmClicks)
        assertEquals(0, armClicks)
        assertEquals(0, sheetClicks)
        assertFalse("1-tap kill switch must not trigger biometric authentication", authCalled)
    }

    @Test
    fun dashboardScreen_deviceControlDisarmedOnDemand_rendersCalmCardWithoutAmberBanner() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val vault = Vault(application)
        val appPrefs = AppPrefs(application)
        val serviceClient = TunnelServiceClient(application)
        val status = connectedStatus()
        val quotasState = quotasUiState()
        val disarmedOnDemandState = DeviceControlUiState(
            armed = false,
            remainingSeconds = 0,
            accessibilityConnected = false,
            tier2RequireConfirm = true,
            disarmOnLock = true,
            ttlMinutes = 15,
        )

        appPrefs.setDeviceControlEnabled(true)
        appPrefs.setAutoDisableAccessibilityOnDisarm(true)
        Settings.Secure.putInt(
            application.contentResolver,
            Settings.Secure.ACCESSIBILITY_ENABLED,
            0,
        )
        Settings.Secure.putString(
            application.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
            "",
        )

        composeTestRule.setContent {
            ColabTunnelTheme {
                DashboardScreen(
                    vault = vault,
                    appPrefs = appPrefs,
                    serviceClient = serviceClient,
                    status = status,
                    isServiceRunning = true,
                    quotasState = quotasState,
                    deviceControlState = disarmedOnDemandState,
                    onAuthenticate = { _, _, onSuccess, _ -> onSuccess() },
                    onRefreshQuotas = {},
                    showOAuthDialog = false,
                    onShowOAuthDialogChange = {},
                    showSettings = false,
                    onShowSettingsChange = {},
                    onReimportBundle = {},
                    onVaultWiped = {},
                    updateState = UpdateUiState.Idle,
                    onCheckUpdates = {},
                    onStartUpdate = {},
                    onInstallReadyApk = { _, _ -> },
                    onRefreshUpdatePermission = {},
                )
            }
        }

        waitForUiCondition("device control disarmed on-demand calm card") {
            composeTestRule.onAllNodesWithText("Controle Remoto (IA)")
                .fetchSemanticsNodes()
                .isNotEmpty() &&
                composeTestRule.onAllNodesWithText("Desarmado · Sob demanda")
                    .fetchSemanticsNodes()
                    .isNotEmpty() &&
                composeTestRule.onAllNodesWithText("Armar")
                    .fetchSemanticsNodes()
                    .isNotEmpty()
        }

        composeTestRule.onNodeWithText("Controle Remoto (IA)").assertIsDisplayed()
        composeTestRule.onNodeWithText("Desarmado · Sob demanda").assertIsDisplayed()
        composeTestRule.onNodeWithText("Armar").assertIsDisplayed()
        composeTestRule.onNodeWithText("Acessibilidade inativa", substring = true).assertDoesNotExist()

        val calmCardBitmap = withRobolectricFrameCommit {
            composeTestRule.onRoot().captureToImage().asAndroidBitmap()
        }
        savePng(calmCardBitmap, "09-dashboard-device-control-disarmed-on-demand.png")
    }

    @Test
    fun deviceControlSheet_guidedOnboarding_rendersStepsAndActions() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val appPrefs = AppPrefs(application)
        val serviceClient = TunnelServiceClient(application)

        appPrefs.setDeviceControlEnabled(true)

        composeTestRule.setContent {
            ColabTunnelTheme {
                DeviceControlSheet(
                    appPrefs = appPrefs,
                    serviceClient = serviceClient,
                    deviceControlState = DeviceControlUiState(
                        armed = false,
                        remainingSeconds = 0,
                        accessibilityConnected = false,
                        ttlMinutes = 15,
                    ),
                    accessibilityEnabled = false,
                    onAuthenticate = { _, _, onSuccess, _ -> onSuccess() },
                    onDeviceControlEnabledChange = {},
                    onDismiss = {},
                )
            }
        }

        waitForUiCondition("device control onboarding steps visible") {
            composeTestRule.onAllNodesWithText("Ativação em 3 passos")
                .fetchSemanticsNodes()
                .isNotEmpty()
        }
        composeTestRule.waitForIdle()

        // "Controle Remoto (IA)" appears in the sheet header and in the opt-in toggle row.
        composeTestRule.onAllNodesWithText("Controle Remoto (IA)")[0]
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Ativação em 3 passos").assertIsDisplayed()

        composeTestRule.onNodeWithText("Permitir configurações restritas")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Abrir detalhes do app")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Ativar Serviço de Acessibilidade")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Abrir Acessibilidade")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Adicionar bloco nas Configurações rápidas")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Adicionar bloco")
            .performScrollTo()
            .assertIsDisplayed()

        // Keep the 3-step onboarding card in frame (header stays visible when already at scroll top).
        composeTestRule.onNodeWithText("Ativação em 3 passos").performScrollTo()
        composeTestRule.waitForIdle()

        val onboardingBitmap = withRobolectricFrameCommit {
            composeTestRule.onNode(isDialog()).captureToImage().asAndroidBitmap()
        }
        savePng(onboardingBitmap, "06-device-control-onboarding.png")

        composeTestRule.onNodeWithText("Abrir detalhes do app")
            .performScrollTo()
            .performClick()
        composeTestRule.waitForIdle()
        assertEquals(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Shadows.shadowOf(application).nextStartedActivity?.action,
        )

        composeTestRule.onNodeWithText("Abrir Acessibilidade")
            .performScrollTo()
            .performClick()
        composeTestRule.waitForIdle()
        assertEquals(
            Settings.ACTION_ACCESSIBILITY_SETTINGS,
            Shadows.shadowOf(application).nextStartedActivity?.action,
        )
    }

    @Test
    fun deviceControlSheet_securityControlsAndAuditLog_renderCleanly() {
        val application = ApplicationProvider.getApplicationContext<Application>()
        val appPrefs = AppPrefs(application)
        val serviceClient = TunnelServiceClient(application)
        val auditStore = AuditLogStore(application)
        val baseTs = 1_796_500_000L

        appPrefs.setDeviceControlEnabled(true)
        appPrefs.setDeviceControlTtlMinutes(15)
        appPrefs.setDeviceControlRequireConfirmTier2(true)
        appPrefs.setDeviceControlDisarmOnLock(true)
        auditStore.append(
            AuditEntry(
                timestampUnix = baseTs - 120,
                method = "GET",
                path = "/v1/ui-tree",
                targetPackage = "com.android.chrome",
                summary = "ui-tree 24 nós truncado=false",
                outcome = AuditOutcome.OK,
            ),
        )
        auditStore.append(
            AuditEntry(
                timestampUnix = baseTs - 60,
                method = "GET",
                path = "/v1/screenshot",
                targetPackage = "com.nu.production",
                summary = "screenshot bloqueado (BLOCKED_SENSITIVE_APP)",
                outcome = AuditOutcome.BLOCKED_TIER3,
            ),
        )
        auditStore.append(
            AuditEntry(
                timestampUnix = baseTs - 15,
                method = "POST",
                path = "/v1/type",
                targetPackage = "com.whatsapp",
                summary = "aprovação negada",
                outcome = AuditOutcome.DENIED,
            ),
        )

        composeTestRule.setContent {
            ColabTunnelTheme {
                DeviceControlSheet(
                    appPrefs = appPrefs,
                    serviceClient = serviceClient,
                    deviceControlState = DeviceControlUiState(
                        armed = false,
                        remainingSeconds = 0,
                        accessibilityConnected = true,
                        tier2RequireConfirm = true,
                        disarmOnLock = true,
                        ttlMinutes = 15,
                    ),
                    accessibilityEnabled = true,
                    onAuthenticate = { _, _, onSuccess, _ -> onSuccess() },
                    onDeviceControlEnabledChange = {},
                    onDismiss = {},
                )
            }
        }

        waitForUiCondition("device control security section visible") {
            composeTestRule.onAllNodesWithText("Segurança")
                .fetchSemanticsNodes()
                .isNotEmpty()
        }

        composeTestRule.onNodeWithText("Segurança").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithText("5m").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithText("15m").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithText("30m").performScrollTo().assertIsDisplayed()
        composeTestRule.onNodeWithText("Confirmar escrita/clipboard")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Desarmar ao bloquear tela")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Desativar acessibilidade ao desarmar")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Abrir apps em Pop-up View")
            .performScrollTo()
            .assertIsDisplayed()

        composeTestRule.onNodeWithText("Apps Bloqueados (Tier 3)")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Núcleo fixo (não removível)")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("dev.lgwacker.colabtunnel")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("com.nu.production")
            .performScrollTo()
            .assertIsDisplayed()

        // Frame the Security controls card (TTL chips + toggles) with the Tier 3 list starting below.
        composeTestRule.onNodeWithText("Segurança").performScrollTo()
        composeTestRule.waitForIdle()

        val securityBitmap = withRobolectricFrameCommit {
            composeTestRule.onNode(isDialog()).captureToImage().asAndroidBitmap()
        }
        savePng(securityBitmap, "08-device-control-security-controls.png")

        composeTestRule.onNodeWithText("30m").performScrollTo().performClick()
        waitForUiCondition("device control TTL preference updated to 30m") {
            appPrefs.read().deviceControlTtlMinutes == 30
        }
        assertEquals(30, appPrefs.read().deviceControlTtlMinutes)

        composeTestRule.onNodeWithText("Auditoria").performScrollTo().performClick()
        waitForUiCondition("device control audit log visible") {
            composeTestRule.onAllNodesWithText("Auditoria local")
                .fetchSemanticsNodes()
                .isNotEmpty() &&
                composeTestRule.onAllNodesWithText("Bloqueado Tier 3")
                    .fetchSemanticsNodes()
                    .isNotEmpty()
        }

        val auditList = composeTestRule.onNodeWithTag("device_control_audit_list")
        auditList.performScrollToNode(hasText("Auditoria local"))
        composeTestRule.onNodeWithText("Auditoria local").assertIsDisplayed()
        auditList.performScrollToNode(hasText("OK"))
        composeTestRule.onNodeWithText("OK").assertIsDisplayed()
        auditList.performScrollToNode(hasText("Bloqueado Tier 3"))
        composeTestRule.onNodeWithText("Bloqueado Tier 3").assertIsDisplayed()
        auditList.performScrollToNode(hasText("Negado"))
        composeTestRule.onNodeWithText("Negado").assertIsDisplayed()
        auditList.performScrollToNode(hasText("com.android.chrome"))
        composeTestRule.onNodeWithText("com.android.chrome").assertIsDisplayed()
        auditList.performScrollToNode(hasText("com.nu.production"))
        composeTestRule.onNodeWithText("com.nu.production").assertIsDisplayed()
        auditList.performScrollToNode(hasText("com.whatsapp"))
        composeTestRule.onNodeWithText("com.whatsapp").assertIsDisplayed()
        auditList.performScrollToNode(hasText("Auditoria local"))
        composeTestRule.waitForIdle()

        val auditBitmap = withRobolectricFrameCommit {
            composeTestRule.onNode(isDialog()).captureToImage().asAndroidBitmap()
        }
        savePng(auditBitmap, "07-device-control-security-audit.png")
    }
}

/**
 * Robolectric does not dispatch ViewTreeObserver frame-commit callbacks or drain main-looper
 * posts while Compose 1.7.5's WindowCapture.forceRedraw blocks the test thread. The bridge is only
 * enabled around captureToImage(), where the shadows reproduce the frame commit of a real device.
 */
private object CaptureFrameBridge {
    @Volatile
    var active: Boolean = false
}

@Implements(Handler::class)
class CaptureHandlerShadow {
    @RealObject
    private lateinit var realHandler: Handler

    @Implementation
    protected fun post(runnable: Runnable): Boolean {
        if (CaptureFrameBridge.active) {
            runnable.run()
            return true
        }
        return Shadow.directlyOn<Boolean, Handler>(
            realHandler,
            Handler::class.java,
            "post",
            ReflectionHelpers.ClassParameter.from(Runnable::class.java, runnable),
        )
    }
}

@Implements(ViewTreeObserver::class)
class CaptureViewTreeObserverShadow {
    @RealObject
    private lateinit var realObserver: ViewTreeObserver

    @Implementation
    protected fun registerFrameCommitCallback(runnable: Runnable) {
        if (CaptureFrameBridge.active) {
            runnable.run()
            return
        }
        Shadow.directlyOn<Any?, ViewTreeObserver>(
            realObserver,
            ViewTreeObserver::class.java,
            "registerFrameCommitCallback",
            ReflectionHelpers.ClassParameter.from(Runnable::class.java, runnable),
        )
    }
}
