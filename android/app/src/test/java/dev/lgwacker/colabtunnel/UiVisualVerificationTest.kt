package dev.lgwacker.colabtunnel

import android.app.Application
import android.graphics.Bitmap
import android.os.Handler
import android.os.Looper
import android.view.ViewTreeObserver
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import dev.lgwacker.colabtunnel.model.ChannelStatus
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
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime

@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [34],
    qualifiers = "w360dp-h780dp-480dpi",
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
     * ViewTreeObserver frame-commit callback posted to the main looper. Robolectric 4.13 keeps the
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
        composeTestRule.waitUntil(timeoutMillis = 10_000L) {
            Shadows.shadowOf(Looper.getMainLooper()).idle()
            composeTestRule.onAllNodesWithText("Timeout de ociosidade")
                .fetchSemanticsNodes()
                .isNotEmpty()
        }

        composeTestRule.onNodeWithText("Configurações").assertIsDisplayed()
        composeTestRule.onNodeWithText("Timeout de ociosidade").assertIsDisplayed()
        composeTestRule.onNodeWithText("10 min").assertIsDisplayed()
        composeTestRule.onNodeWithText("Iniciar em espera ao reiniciar").assertIsDisplayed()

        // Wait for the sheet's initial vault/prefs load to settle so the captured frame is deterministic.
        composeTestRule.waitUntil(timeoutMillis = 10_000L) {
            Shadows.shadowOf(Looper.getMainLooper()).idle()
            composeTestRule.onAllNodes(hasText("Salvar e aplicar") and isEnabled())
                .fetchSemanticsNodes()
                .isNotEmpty()
        }
        composeTestRule.waitForIdle()

        val sheetBitmap = withRobolectricFrameCommit {
            composeTestRule.onNode(isDialog()).captureToImage().asAndroidBitmap()
        }
        savePng(sheetBitmap, "04-settings-sheet.png")

        val versionText = "Versão atual: v${BuildConfig.VERSION_NAME}"
        composeTestRule.onNodeWithText(versionText).performScrollTo()
        composeTestRule.onNodeWithText("Verificar atualizações").performScrollTo()
        composeTestRule.onNodeWithText(versionText).assertIsDisplayed()
        composeTestRule.onNodeWithText("Verificar atualizações").assertIsDisplayed()

        composeTestRule.onNodeWithText("Verificar atualizações").performClick()
        composeTestRule.waitForIdle()
        assertEquals(1, checkUpdatesClicks)
    }
}

/**
 * Robolectric 4.13 does not dispatch ViewTreeObserver frame-commit callbacks or drain main-looper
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
