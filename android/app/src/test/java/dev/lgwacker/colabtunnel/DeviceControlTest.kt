package dev.lgwacker.colabtunnel

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Rect
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ApplicationProvider
import dev.lgwacker.colabtunnel.devicecontrol.ActiveWindowSnapshot
import dev.lgwacker.colabtunnel.devicecontrol.AuditEntry
import dev.lgwacker.colabtunnel.devicecontrol.AuditLogStore
import dev.lgwacker.colabtunnel.devicecontrol.AuditOutcome
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlApprovalHost
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlBridge
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlGate
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlRouter
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlRuntimeMarker
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlTier
import dev.lgwacker.colabtunnel.devicecontrol.PrunedUiNode
import dev.lgwacker.colabtunnel.devicecontrol.PrunedUiTree
import dev.lgwacker.colabtunnel.devicecontrol.RawUiNode
import dev.lgwacker.colabtunnel.devicecontrol.RouterHttpResponse
import dev.lgwacker.colabtunnel.devicecontrol.RuntimeArmedMarker
import dev.lgwacker.colabtunnel.devicecontrol.UiTreeSerializer
import dev.lgwacker.colabtunnel.devicecontrol.VisibleWindowSummary
import dev.lgwacker.colabtunnel.model.ChannelStatus
import dev.lgwacker.colabtunnel.model.DeviceControlUiState
import dev.lgwacker.colabtunnel.model.TunnelPorts
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.AppPrefsSnapshot
import dev.lgwacker.colabtunnel.service.TunnelIpc
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import java.io.File
import java.io.RandomAccessFile
import java.util.Collections
import java.util.concurrent.Callable
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class DeviceControlTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class FakeClock(var nowMs: Long = 1_000_000L) {
        fun now(): Long = nowMs
    }

    // --- DeviceControlGate: arming / TTL / policy ---------------------------

    @Test
    fun `gate starts disarmed with safe defaults`() {
        val gate = DeviceControlGate { 1_000L }

        assertFalse(gate.isArmed())
        assertEquals(0, gate.remainingSeconds())
        assertTrue(gate.shouldDisarmOnLock())
        assertTrue(gate.requiresTier2Confirmation())
        val snapshot = gate.snapshot()
        assertFalse(snapshot.armed)
        assertEquals(0, snapshot.remainingSeconds)
        assertEquals(0, snapshot.ttlSeconds)
        assertEquals(0L, snapshot.expiresElapsedMs)
        assertTrue(snapshot.requireConfirmTier2)
        assertTrue(snapshot.disarmOnLock)
    }

    @Test
    fun `gate arm disarm and expiry follow the injected monotonic clock`() {
        val clock = FakeClock(1_000_000L)
        val gate = DeviceControlGate(clock::now)

        val armed = gate.arm(ttlSeconds = 900, requireConfirmTier2 = true, disarmOnLock = true)
        assertTrue(armed.armed)
        assertEquals(900, armed.remainingSeconds)
        assertEquals(900, armed.ttlSeconds)
        assertEquals(1_000_000L + 900_000L, armed.expiresElapsedMs)
        assertTrue(gate.isArmed())
        assertEquals(900, gate.remainingSeconds())

        // Ceiling seconds while armed: 899.5s elapsed leaves 0.5s -> 1s.
        clock.nowMs += 899_500L
        assertTrue(gate.isArmed())
        assertEquals(1, gate.remainingSeconds())
        assertEquals(1, gate.snapshot().remainingSeconds)

        // At the exact expiry instant the session auto-disarms.
        clock.nowMs += 500L
        assertFalse(gate.isArmed())
        assertEquals(0, gate.remainingSeconds())
        val expired = gate.snapshot()
        assertFalse(expired.armed)
        assertEquals(0, expired.remainingSeconds)
        assertEquals(0, expired.ttlSeconds)
        assertEquals(0L, expired.expiresElapsedMs)

        // Advancing further stays disarmed.
        clock.nowMs += 60_000L
        assertFalse(gate.isArmed())
        assertEquals(0, gate.remainingSeconds())
    }

    @Test
    fun `gate arm clamps ttl into 1 to 7200 seconds and disarm clears state`() {
        val clock = FakeClock(5_000L)
        val gate = DeviceControlGate(clock::now)

        val low = gate.arm(ttlSeconds = 0, requireConfirmTier2 = true, disarmOnLock = true)
        assertEquals(1, low.ttlSeconds)
        assertEquals(1, low.remainingSeconds)

        val negative = gate.arm(ttlSeconds = -120, requireConfirmTier2 = true, disarmOnLock = true)
        assertEquals(1, negative.ttlSeconds)

        val high = gate.arm(ttlSeconds = 999_999, requireConfirmTier2 = true, disarmOnLock = true)
        assertEquals(7200, high.ttlSeconds)
        assertEquals(7200, high.remainingSeconds)

        val disarmed = gate.disarm()
        assertFalse(disarmed.armed)
        assertEquals(0, disarmed.remainingSeconds)
        assertEquals(0, disarmed.ttlSeconds)
        assertEquals(0L, disarmed.expiresElapsedMs)
        assertFalse(gate.isArmed())
    }

    @Test
    fun `gate policy flags update via arm and updatePolicy`() {
        val clock = FakeClock(10_000L)
        val gate = DeviceControlGate(clock::now)

        val armed = gate.arm(ttlSeconds = 300, requireConfirmTier2 = false, disarmOnLock = false)
        assertFalse(armed.requireConfirmTier2)
        assertFalse(armed.disarmOnLock)
        assertFalse(gate.requiresTier2Confirmation())
        assertFalse(gate.shouldDisarmOnLock())

        gate.updatePolicy(requireConfirmTier2 = true, disarmOnLock = true)
        assertTrue(gate.requiresTier2Confirmation())
        assertTrue(gate.shouldDisarmOnLock())
        val updated = gate.snapshot()
        assertTrue(updated.armed)
        assertTrue(updated.requireConfirmTier2)
        assertTrue(updated.disarmOnLock)

        // Disarming keeps policy flags but clears the session.
        val disarmed = gate.disarm()
        assertFalse(disarmed.armed)
        assertTrue(disarmed.requireConfirmTier2)
        assertTrue(disarmed.disarmOnLock)
    }

    // --- DeviceControlGate: endpoint classification -------------------------

    @Test
    fun `classifyEndpoint maps all 14 endpoints to the expected tiers`() {
        val gate = DeviceControlGate { 0L }

        val tier0 = listOf(
            "/v1/status",
            "/v1/ui-tree",
            "/v1/screenshot",
            "/v1/apps",
            "/v1/clipboard",
        )
        for (path in tier0) {
            assertEquals("GET $path must be Tier 0", DeviceControlTier.TIER_0_READ, gate.classifyEndpoint("GET", path))
        }

        val tier1 = listOf(
            "/v1/click",
            "/v1/swipe",
            "/v1/key",
            "/v1/open-app",
            "/v1/media",
            "/v1/done",
            "/v1/batch",
        )
        for (path in tier1) {
            assertEquals("POST $path must be Tier 1", DeviceControlTier.TIER_1_ACTION, gate.classifyEndpoint("POST", path))
        }

        val tier2 = listOf("/v1/type", "/v1/clipboard")
        for (path in tier2) {
            assertEquals("POST $path must be Tier 2", DeviceControlTier.TIER_2_SENSITIVE, gate.classifyEndpoint("POST", path))
        }

        assertEquals(14, tier0.size + tier1.size + tier2.size)
        assertEquals(DeviceControlTier.TIER_1_ACTION, gate.classifyEndpoint("POST", "/v1/done"))
        assertEquals(DeviceControlTier.TIER_1_ACTION, gate.classifyEndpoint("POST", "/v1/batch"))
        assertNull(gate.classifyEndpoint("GET", "/v1/batch"))
    }

    @Test
    fun `classifyEndpoint strips query strings normalizes method and rejects unknown pairs`() {
        val gate = DeviceControlGate { 0L }

        assertEquals(DeviceControlTier.TIER_0_READ, gate.classifyEndpoint(" get ", "/v1/status?verbose=1"))
        assertEquals(DeviceControlTier.TIER_0_READ, gate.classifyEndpoint("GET", "/v1/ui-tree?max_nodes=250"))
        assertEquals(DeviceControlTier.TIER_1_ACTION, gate.classifyEndpoint("post", "/v1/click?x=10&y=20"))
        assertEquals(DeviceControlTier.TIER_1_ACTION, gate.classifyEndpoint(" post ", "/v1/done?notify=1"))
        assertEquals(DeviceControlTier.TIER_2_SENSITIVE, gate.classifyEndpoint("Post", "/v1/type?text=abc"))

        assertNull(gate.classifyEndpoint("GET", "/v1/click"))
        assertNull(gate.classifyEndpoint("POST", "/v1/status"))
        assertNull(gate.classifyEndpoint("DELETE", "/v1/status"))
        assertNull(gate.classifyEndpoint("PUT", "/v1/click"))
        assertNull(gate.classifyEndpoint("GET", "/v1/unknown"))
        assertNull(gate.classifyEndpoint("POST", ""))
    }

    // --- DeviceControlGate: Tier 3 blocklists -------------------------------

    @Test
    fun `core blocklist contains exactly the 23 protected packages and blocks each one`() {
        val gate = DeviceControlGate { 0L }
        assertEquals(23, DeviceControlGate.CORE_BLOCKED_PACKAGES.size)
        assertEquals(23, DeviceControlGate.CORE_BLOCKED_PACKAGES.toSet().size)
        assertEquals(listOf("com.samsung.knox."), DeviceControlGate.CORE_BLOCKED_PREFIXES)

        for (packageName in DeviceControlGate.CORE_BLOCKED_PACKAGES) {
            val result = gate.checkPackageBlocked(packageName, emptyList())
            assertTrue("Expected $packageName to be blocked", result.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, result.code)
            assertTrue("Reason must be non-blank for $packageName", result.reason.isNotBlank())

            val upper = gate.checkPackageBlocked("  ${packageName.uppercase()}  ", emptyList())
            assertTrue("Case-insensitive block failed for $packageName", upper.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, upper.code)
        }
    }

    @Test
    fun `knox prefix and custom blocked packages are rejected case-insensitively`() {
        val gate = DeviceControlGate { 0L }

        assertTrue(gate.checkPackageBlocked("com.samsung.knox.vpnclient", emptyList()).blocked)
        assertTrue(gate.checkPackageBlocked("com.samsung.knox.securefolder", emptyList()).blocked)
        assertTrue(gate.checkPackageBlocked("COM.SAMSUNG.KNOX.CONTAINER", emptyList()).blocked)
        assertEquals(
            DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
            gate.checkPackageBlocked("com.samsung.knox.vpnclient", emptyList()).code,
        )

        val custom = listOf(" com.example.bank ", "com.example.wallet", "", "  ")
        assertTrue(gate.checkPackageBlocked("com.example.bank", custom).blocked)
        assertTrue(gate.checkPackageBlocked("COM.EXAMPLE.WALLET", custom).blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, gate.checkPackageBlocked("com.example.bank", custom).code)
        assertTrue(gate.checkPackageBlocked("com.example.bank", custom).reason.isNotBlank())

        val allowed = gate.checkPackageBlocked("com.whatsapp", custom)
        assertFalse(allowed.blocked)
        assertEquals("", allowed.code)
        assertEquals("", allowed.reason)
        assertFalse(gate.checkPackageBlocked("com.android.settings", custom).blocked)
        assertFalse(gate.checkPackageBlocked("com.android.systemui", custom).blocked)
        assertFalse(gate.checkPackageBlocked("org.mozilla.firefox", custom).blocked)
        assertFalse(gate.checkPackageBlocked(null, custom).blocked)
        assertFalse(gate.checkPackageBlocked("   ", custom).blocked)
    }

    // --- DeviceControlGate: sensitive Settings screens ----------------------

    @Test
    fun `sensitive settings sub-screens are blocked`() {
        val gate = DeviceControlGate { 0L }
        val settings = DeviceControlGate.SETTINGS_PACKAGE

        val cases = listOf(
            Triple("Biometria e desbloqueio", emptyList<String>(), emptyList<String>()),
            Triple("Segurança e privacidade", emptyList<String>(), emptyList<String>()),
            Triple("Acessibilidade", emptyList<String>(), emptyList<String>()),
            Triple("Senhas e contas", emptyList<String>(), emptyList<String>()),
            Triple("Bloqueio de tela", emptyList<String>(), emptyList<String>()),
            Triple("Preenchimento automático", emptyList<String>(), emptyList<String>()),
            Triple("Configurações restritas", emptyList<String>(), emptyList<String>()),
            Triple("Privacidade", emptyList<String>(), emptyList<String>()),
            Triple("Apps de administrador do dispositivo", emptyList<String>(), emptyList<String>()),
            Triple("Chaves de acesso", emptyList<String>(), emptyList<String>()),
            Triple("", listOf("Biometria", "Impressão digital"), emptyList<String>()),
            Triple("", listOf("PIN da tela de bloqueio"), emptyList<String>()),
            Triple("", emptyList<String>(), listOf("com.android.settings:id/biometric_settings")),
            Triple("", emptyList<String>(), listOf("com.android.settings:id/security_dashboard")),
            Triple("", emptyList<String>(), listOf("com.android.settings:id/accessibility_settings")),
        )

        for ((title, texts, viewIds) in cases) {
            val result = gate.checkSensitiveSettingsScreen(settings, title, texts, viewIds)
            assertTrue(
                "Expected sensitive Settings screen to be blocked: title=$title texts=$texts viewIds=$viewIds",
                result.blocked,
            )
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, result.code)
            assertTrue(result.reason.isNotBlank())
        }
    }

    @Test
    fun `benign settings sub-screens and pin word boundary do not false-positive`() {
        val gate = DeviceControlGate { 0L }
        val settings = DeviceControlGate.SETTINGS_PACKAGE

        val allowed = listOf(
            Triple("Wi-Fi", listOf("Wi-Fi", "Redes disponíveis", "Adicionar rede", "Usar Wi-Fi"), emptyList<String>()),
            Triple("Tela", listOf("Brilho", "Tema escuro", "Tempo limite da tela"), emptyList<String>()),
            Triple("Display", listOf("Display", "Dark theme", "Shipping address", "Shopping"), emptyList<String>()),
            Triple(
                "",
                listOf("Wi-Fi"),
                listOf("com.android.settings:id/wifi_settings", "com.android.settings:id/shipping_options"),
            ),
        )

        for ((title, texts, viewIds) in allowed) {
            val result = gate.checkSensitiveSettingsScreen(settings, title, texts, viewIds)
            assertFalse(
                "Expected benign Settings screen to be allowed: title=$title texts=$texts",
                result.blocked,
            )
            assertEquals("", result.code)
            assertEquals("", result.reason)
        }

        // Sensitive words in other packages are not treated as Settings screens.
        val otherPackage = gate.checkSensitiveSettingsScreen(
            packageName = "com.whatsapp",
            windowTitle = "Senha e PIN",
            nodeTexts = listOf("Biometria", "Acessibilidade"),
            viewIds = listOf("com.whatsapp:id/biometric_settings"),
        )
        assertFalse(otherPackage.blocked)
    }

    @Test
    fun `settings home screen with sensitive body rows is allowed when header is not sensitive`() {
        val gate = DeviceControlGate { 0L }
        val settings = DeviceControlGate.SETTINGS_PACKAGE
        val homeRows = listOf(
            "Connections",
            "Sounds and vibration",
            "Security and privacy",
            "Accessibility",
            "Lock screen",
            "Biometrics",
        )
        val homeViewIds = listOf(
            "com.android.settings:id/recycler_view",
            "com.android.settings:id/dashboard_tile",
        )
        val homeTitles = listOf(
            Triple("Settings", listOf("Settings"), emptyList<String>()),
            Triple("", listOf("Settings"), emptyList<String>()),
            Triple("Configurações", listOf("Configurações"), emptyList<String>()),
            Triple("", listOf("Configurações"), emptyList<String>()),
        )

        for ((windowTitle, headerTexts, headerViewIds) in homeTitles) {
            val direct = gate.checkSensitiveSettingsScreen(
                packageName = settings,
                windowTitle = windowTitle,
                nodeTexts = homeRows,
                viewIds = homeViewIds,
                headerTexts = headerTexts,
                headerViewIds = headerViewIds,
            )
            assertFalse(
                "Settings home must be allowed: windowTitle=$windowTitle header=$headerTexts",
                direct.blocked,
            )
            assertEquals("", direct.code)
            assertEquals("", direct.reason)

            val evaluated = gate.evaluateWindowAccess(
                packageName = settings,
                windowTitle = windowTitle,
                nodeTexts = homeRows,
                viewIds = homeViewIds,
                customBlocked = emptyList(),
                hasPendingApproval = false,
                isAction = true,
                headerTexts = headerTexts,
                headerViewIds = headerViewIds,
            )
            assertFalse(
                "Settings home must be allowed by evaluateWindowAccess: windowTitle=$windowTitle header=$headerTexts",
                evaluated.blocked,
            )
            assertEquals("", evaluated.code)
        }
    }

    @Test
    fun `sensitive settings sub-screens are blocked when their title is in header metadata`() {
        val gate = DeviceControlGate { 0L }
        val sensitiveHeaders = listOf(
            "Security and privacy",
            "Biometrics",
            "Accessibility",
            "Lock screen",
            "Passwords",
            "Device admin",
            "Install unknown apps",
        )

        for (header in sensitiveHeaders) {
            for (windowTitle in listOf("Settings", "")) {
                val direct = gate.checkSensitiveSettingsScreen(
                    packageName = DeviceControlGate.SETTINGS_PACKAGE,
                    windowTitle = windowTitle,
                    nodeTexts = listOf("Settings", "Connections", "Wi-Fi"),
                    viewIds = listOf("com.android.settings:id/recycler_view"),
                    headerTexts = listOf(header),
                    headerViewIds = emptyList(),
                )
                assertTrue(
                    "Sensitive Settings header '$header' must be blocked (windowTitle='$windowTitle')",
                    direct.blocked,
                )
                assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, direct.code)
                assertTrue(direct.reason.isNotBlank())

                val evaluated = gate.evaluateWindowAccess(
                    packageName = DeviceControlGate.SETTINGS_PACKAGE,
                    windowTitle = windowTitle,
                    nodeTexts = listOf("Settings", "Connections", "Wi-Fi"),
                    viewIds = emptyList(),
                    customBlocked = emptyList(),
                    hasPendingApproval = false,
                    isAction = false,
                    headerTexts = listOf(header),
                    headerViewIds = emptyList(),
                )
                assertTrue(
                    "evaluateWindowAccess must block sensitive Settings header '$header'",
                    evaluated.blocked,
                )
                assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluated.code)
            }
        }
    }

    @Test
    fun `ColabTunnel app info screen in settings is always blocked`() {
        val gate = DeviceControlGate { 0L }
        val headers = listOf("App info", "Informações do app")
        val identities = listOf("Colab Tunnel", "dev.lgwacker.colabtunnel")

        for (header in headers) {
            for (identity in identities) {
                for (windowTitle in listOf(header, "")) {
                    val nodeTexts = listOf(identity, "Permissions", "Storage and cache")
                    val direct = gate.checkSensitiveSettingsScreen(
                        packageName = DeviceControlGate.SETTINGS_PACKAGE,
                        windowTitle = windowTitle,
                        nodeTexts = nodeTexts,
                        viewIds = listOf("com.android.settings:id/entity_header_title"),
                        headerTexts = listOf(header),
                        headerViewIds = emptyList(),
                    )
                    assertTrue(
                        "ColabTunnel App info must be blocked: header='$header' identity='$identity' windowTitle='$windowTitle'",
                        direct.blocked,
                    )
                    assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, direct.code)
                    assertTrue(direct.reason.isNotBlank())

                    val evaluated = gate.evaluateWindowAccess(
                        packageName = DeviceControlGate.SETTINGS_PACKAGE,
                        windowTitle = windowTitle,
                        nodeTexts = nodeTexts,
                        viewIds = emptyList(),
                        customBlocked = emptyList(),
                        hasPendingApproval = false,
                        isAction = true,
                        headerTexts = listOf(header),
                        headerViewIds = emptyList(),
                    )
                    assertTrue(
                        "evaluateWindowAccess must block ColabTunnel App info: header='$header' identity='$identity'",
                        evaluated.blocked,
                    )
                    assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluated.code)
                }
            }
        }
    }

    // --- DeviceControlGate: anti-self-approval ------------------------------

    @Test
    fun `self approval always blocks actions in ColabTunnel package`() {
        val gate = DeviceControlGate { 0L }

        val direct = gate.checkSelfApprovalBlocked(
            targetPackage = DeviceControlGate.SELF_PACKAGE,
            windowTitle = "ColabTunnel",
            nodeTexts = emptyList(),
            viewIds = emptyList(),
            hasPendingApproval = false,
        )
        assertTrue(direct.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, direct.code)
        assertTrue(direct.reason.isNotBlank())

        val upper = gate.checkSelfApprovalBlocked(
            targetPackage = "  DEV.LGWACKER.COLABTUNNEL ",
            windowTitle = "",
            nodeTexts = emptyList(),
            viewIds = emptyList(),
            hasPendingApproval = false,
        )
        assertTrue(upper.blocked)

        val evaluated = gate.evaluateWindowAccess(
            packageName = DeviceControlGate.SELF_PACKAGE,
            windowTitle = "",
            nodeTexts = listOf("Controle remoto"),
            viewIds = emptyList(),
            customBlocked = emptyList(),
            hasPendingApproval = false,
            isAction = true,
        )
        assertTrue(evaluated.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluated.code)
    }

    @Test
    fun `systemui approval prompts are blocked while pending and by approval markers`() {
        val gate = DeviceControlGate { 0L }
        val systemUi = DeviceControlGate.SYSTEM_UI_PACKAGE

        // Has pending approval -> always blocked, even with innocuous content.
        val pending = gate.checkSelfApprovalBlocked(
            targetPackage = systemUi,
            windowTitle = "Notificação",
            nodeTexts = listOf("Nova mensagem"),
            viewIds = emptyList(),
            hasPendingApproval = true,
        )
        assertTrue(pending.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, pending.code)

        // View ID marker blocks even without pending flag.
        val markerViewId = gate.checkSelfApprovalBlocked(
            targetPackage = systemUi,
            windowTitle = "",
            nodeTexts = emptyList(),
            viewIds = listOf("com.android.systemui:id/colab_tunnel_approvals"),
            hasPendingApproval = false,
        )
        assertTrue(markerViewId.blocked)

        // Brand + Portuguese action labels block.
        val brandAndActions = listOf(
            Triple("ColabTunnel", listOf("Permitir", "Negar"), emptyList<String>()),
            Triple("Colab Tunnel", listOf("Parar controle"), emptyList<String>()),
            Triple("", listOf("ColabTunnel", "Aprovar"), emptyList<String>()),
            Triple("ColabTunnel", emptyList<String>(), listOf("com.android.systemui:id/colab_tunnel_approvals")),
        )
        for ((title, texts, viewIds) in brandAndActions) {
            val result = gate.checkSelfApprovalBlocked(
                targetPackage = systemUi,
                windowTitle = title,
                nodeTexts = texts,
                viewIds = viewIds,
                hasPendingApproval = false,
            )
            assertTrue(
                "Expected systemui approval UI to be blocked: title=$title texts=$texts viewIds=$viewIds",
                result.blocked,
            )
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, result.code)
        }

        // Normal systemui notifications without ColabTunnel markers are allowed.
        val normal = gate.checkSelfApprovalBlocked(
            targetPackage = systemUi,
            windowTitle = "WhatsApp",
            nodeTexts = listOf("Nova mensagem", "Responder"),
            viewIds = listOf("com.android.systemui:id/notification_row"),
            hasPendingApproval = false,
        )
        assertFalse(normal.blocked)

        // Brand alone without approval actions is not flagged.
        val brandOnly = gate.checkSelfApprovalBlocked(
            targetPackage = systemUi,
            windowTitle = "ColabTunnel",
            nodeTexts = listOf("Conectado"),
            viewIds = emptyList(),
            hasPendingApproval = false,
        )
        assertFalse(brandOnly.blocked)
    }

    @Test
    fun `evaluateWindowAccess chains package settings and self-approval checks`() {
        val gate = DeviceControlGate { 0L }

        // Tier 3 package wins.
        val blockedPkg = gate.evaluateWindowAccess(
            packageName = "com.x8bit.bitwarden",
            windowTitle = "Bitwarden",
            nodeTexts = emptyList(),
            viewIds = emptyList(),
            customBlocked = emptyList(),
            hasPendingApproval = false,
            isAction = false,
        )
        assertTrue(blockedPkg.blocked)

        // Custom blocked package.
        val customBlocked = gate.evaluateWindowAccess(
            packageName = "com.example.custom",
            windowTitle = "",
            nodeTexts = emptyList(),
            viewIds = emptyList(),
            customBlocked = listOf("com.example.custom"),
            hasPendingApproval = false,
            isAction = true,
        )
        assertTrue(customBlocked.blocked)

        // Sensitive Settings screen blocked for reads too.
        val sensitiveSettings = gate.evaluateWindowAccess(
            packageName = DeviceControlGate.SETTINGS_PACKAGE,
            windowTitle = "Biometria e desbloqueio",
            nodeTexts = emptyList(),
            viewIds = emptyList(),
            customBlocked = emptyList(),
            hasPendingApproval = false,
            isAction = false,
        )
        assertTrue(sensitiveSettings.blocked)

        // SystemUI approval prompt only blocked for actions.
        val readSystemUi = gate.evaluateWindowAccess(
            packageName = DeviceControlGate.SYSTEM_UI_PACKAGE,
            windowTitle = "ColabTunnel",
            nodeTexts = listOf("Permitir"),
            viewIds = emptyList(),
            customBlocked = emptyList(),
            hasPendingApproval = true,
            isAction = false,
        )
        assertFalse(readSystemUi.blocked)

        val actionSystemUi = gate.evaluateWindowAccess(
            packageName = DeviceControlGate.SYSTEM_UI_PACKAGE,
            windowTitle = "ColabTunnel",
            nodeTexts = listOf("Permitir"),
            viewIds = emptyList(),
            customBlocked = emptyList(),
            hasPendingApproval = true,
            isAction = true,
        )
        assertTrue(actionSystemUi.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, actionSystemUi.code)

        // Benign app allowed.
        val allowed = gate.evaluateWindowAccess(
            packageName = "com.whatsapp",
            windowTitle = "Chat",
            nodeTexts = listOf("Olá", "Enviar"),
            viewIds = listOf("com.whatsapp:id/send"),
            customBlocked = listOf("com.example.custom"),
            hasPendingApproval = false,
            isAction = true,
        )
        assertFalse(allowed.blocked)
        assertEquals("", allowed.code)
        assertEquals("", allowed.reason)
    }

    // --- UiTreeSerializer: pruning / redaction / JSON -----------------------

    @Test
    fun `prune drops decorative wrappers and invisible subtrees and skips offscreen or degenerate nodes`() {
        val root = RawUiNode(
            bounds = intArrayOf(0, 0, 1080, 1920),
            className = "android.widget.FrameLayout",
            children = listOf(
                RawUiNode(
                    text = "Olá",
                    bounds = intArrayOf(10, 20, 300, 80),
                    className = "android.widget.TextView",
                ),
                RawUiNode(
                    contentDesc = "Abrir",
                    bounds = intArrayOf(10, 100, 200, 200),
                    className = "android.widget.ImageButton",
                    clickable = true,
                ),
                RawUiNode(
                    bounds = intArrayOf(0, 220, 1080, 320),
                    className = "android.widget.LinearLayout",
                    children = listOf(
                        RawUiNode(
                            text = "Ativo",
                            bounds = intArrayOf(10, 230, 300, 300),
                            className = "android.widget.Switch",
                            checked = true,
                        ),
                    ),
                ),
                RawUiNode(
                    text = "Oculto",
                    bounds = intArrayOf(10, 340, 300, 400),
                    visibleToUser = false,
                    children = listOf(
                        RawUiNode(
                            text = "Neto",
                            bounds = intArrayOf(10, 350, 300, 390),
                        ),
                    ),
                ),
                RawUiNode(
                    text = "Fora",
                    bounds = intArrayOf(2000, 0, 2200, 100),
                    children = listOf(
                        RawUiNode(
                            text = "Dentro",
                            bounds = intArrayOf(10, 420, 300, 480),
                        ),
                    ),
                ),
                RawUiNode(
                    text = "Zero",
                    bounds = intArrayOf(100, 100, 100, 100),
                    children = listOf(
                        RawUiNode(
                            text = "Filho",
                            bounds = intArrayOf(10, 500, 300, 560),
                        ),
                    ),
                ),
                RawUiNode(
                    text = "Borda",
                    bounds = intArrayOf(-50, 600, 50, 650),
                ),
                RawUiNode(
                    bounds = intArrayOf(10, 660, 300, 760),
                    editable = true,
                    text = "Campo",
                ),
            ),
        )

        val tree = UiTreeSerializer.prune(
            root = root,
            packageName = "com.example.app",
            windowTitle = "Principal",
            screenWidth = 1080,
            screenHeight = 1920,
        )

        assertEquals("com.example.app", tree.packageName)
        assertEquals("Principal", tree.windowTitle)
        assertFalse(tree.truncated)
        assertEquals(listOf("#1", "#2", "#3", "#4", "#5", "#6", "#7"), tree.nodes.map { it.id })
        assertEquals(
            listOf("Olá", "Abrir", "Ativo", "Dentro", "Filho", "Borda", "Campo"),
            tree.nodes.map { it.text }.mapIndexed { index, text ->
                if (index == 1) tree.nodes[index].contentDesc else text
            },
        )
        assertEquals("", tree.nodes[0].contentDesc)
        assertEquals("Abrir", tree.nodes[1].contentDesc)
        assertTrue(tree.nodes[1].clickable)
        assertTrue(tree.nodes[2].checked)
        assertEquals("android.widget.TextView", tree.nodes[0].className)
        assertEquals(listOf(-50, 600, 50, 650), tree.nodes[5].bounds)
        assertTrue(tree.nodes[6].editable)
        assertTrue(tree.nodes.none { it.text == "Oculto" || it.text == "Neto" })
        assertTrue(tree.nodes.none { it.text == "Fora" || it.text == "Zero" })
    }

    @Test
    fun `prune assigns sequential ids and caps at 250 nodes marking truncated`() {
        val children = (0 until 260).map { index ->
            RawUiNode(
                text = "Item $index",
                bounds = intArrayOf(10, 10, 200, 60),
                className = "android.widget.TextView",
            )
        }
        val root = RawUiNode(
            bounds = intArrayOf(0, 0, 1080, 1920),
            children = children,
        )

        val capped = UiTreeSerializer.prune(
            root = root,
            packageName = "com.example.app",
            windowTitle = "Lista",
            screenWidth = 1080,
            screenHeight = 1920,
        )
        assertEquals(250, capped.nodes.size)
        assertTrue(capped.truncated)
        assertEquals("#1", capped.nodes.first().id)
        assertEquals("Item 0", capped.nodes.first().text)
        assertEquals("#250", capped.nodes.last().id)
        assertEquals("Item 249", capped.nodes.last().text)

        // Exactly maxNodes qualifying nodes is not truncated.
        val exactRoot = RawUiNode(
            bounds = intArrayOf(0, 0, 1080, 1920),
            children = children.take(250),
        )
        val exact = UiTreeSerializer.prune(exactRoot, "com.example.app", "Lista", 1080, 1920)
        assertEquals(250, exact.nodes.size)
        assertFalse(exact.truncated)

        // Custom cap below the number of qualifying nodes.
        val small = UiTreeSerializer.prune(
            root = root,
            packageName = "com.example.app",
            windowTitle = "Lista",
            screenWidth = 1080,
            screenHeight = 1920,
            maxNodes = 3,
        )
        assertEquals(3, small.nodes.size)
        assertTrue(small.truncated)
        assertEquals(listOf("#1", "#2", "#3"), small.nodes.map { it.id })
        assertEquals(listOf("Item 0", "Item 1", "Item 2"), small.nodes.map { it.text })

        // More room than needed is never truncated.
        val underCap = UiTreeSerializer.prune(root, "com.example.app", "Lista", 1080, 1920, maxNodes = 500)
        assertEquals(260, underCap.nodes.size)
        assertFalse(underCap.truncated)
    }

    @Test
    fun `prune strictly redacts password text and never leaks characters or bullet counts`() {
        val root = RawUiNode(
            bounds = intArrayOf(0, 0, 1080, 1920),
            children = listOf(
                RawUiNode(
                    text = "hunter2",
                    viewId = "com.example:id/password",
                    className = "android.widget.EditText",
                    bounds = intArrayOf(10, 10, 500, 100),
                    isPassword = true,
                    editable = true,
                ),
                RawUiNode(
                    text = "••••••••",
                    viewId = "com.example:id/passcode",
                    className = "android.widget.EditText",
                    bounds = intArrayOf(10, 120, 500, 200),
                    isPassword = true,
                    editable = true,
                ),
                RawUiNode(
                    text = "",
                    bounds = intArrayOf(10, 220, 500, 300),
                    isPassword = true,
                ),
            ),
        )

        val tree = UiTreeSerializer.prune(root, "com.example.app", "Login", 1080, 1920)
        assertEquals(3, tree.nodes.size)
        for (node in tree.nodes) {
            assertEquals(UiTreeSerializer.REDACTED_TEXT, node.text)
        }
        val json = tree.toJson()
        assertFalse(json.contains("hunter2"))
        assertFalse(json.contains("••••"))
        assertTrue(json.contains("\"<redacted>\""))
    }

    @Test
    fun `PrunedUiTree serializes valid json with expected schema and escaping`() {
        val tree = PrunedUiTree(
            packageName = "com.example.app",
            windowTitle = "Tela \"principal\"",
            nodes = listOf(
                PrunedUiNode(
                    id = "#1",
                    text = "Linha 1\nLinha 2",
                    contentDesc = "Descrição",
                    viewId = "com.example.app:id/title",
                    className = "android.widget.TextView",
                    bounds = listOf(0, 10, 300, 80),
                    clickable = true,
                    editable = false,
                    scrollable = true,
                    checked = true,
                    focused = true,
                    nodeKey = "internal-key",
                ),
            ),
            truncated = true,
            windows = listOf(
                VisibleWindowSummary(
                    packageName = "com.example.app",
                    bounds = listOf(0, 0, 1080, 800),
                    focused = true,
                    active = true,
                    title = "Principal",
                ),
                VisibleWindowSummary(
                    packageName = "com.t3tools.t3code",
                    bounds = listOf(0, 0, 1080, 2400),
                    focused = false,
                    active = false,
                    title = "T3",
                ),
            ),
            headerTexts = listOf("Principal"),
            headerViewIds = listOf("com.example.app:id/toolbar"),
        )

        val json = JSONObject(tree.toJson())
        assertEquals("com.example.app", json.getString("package"))
        assertEquals("Tela \"principal\"", json.getString("window_title"))
        assertEquals(1, json.getInt("node_count"))
        assertTrue(json.getBoolean("truncated"))
        val windows = json.getJSONArray("windows")
        assertEquals(2, windows.length())
        val firstWindow = windows.getJSONObject(0)
        assertEquals(4, firstWindow.length())
        assertEquals("com.example.app", firstWindow.getString("package"))
        assertTrue(firstWindow.getBoolean("focused"))
        assertTrue(firstWindow.getBoolean("active"))
        val firstWindowBounds = firstWindow.getJSONArray("bounds")
        assertEquals(
            listOf(0, 0, 1080, 800),
            (0 until firstWindowBounds.length()).map { firstWindowBounds.getInt(it) },
        )
        val secondWindow = windows.getJSONObject(1)
        assertEquals("com.t3tools.t3code", secondWindow.getString("package"))
        assertFalse(secondWindow.getBoolean("focused"))
        assertFalse(secondWindow.getBoolean("active"))
        val nodes = json.getJSONArray("nodes")
        assertEquals(1, nodes.length())
        val node = nodes.getJSONObject(0)
        assertEquals(11, node.length())
        assertEquals("#1", node.getString("id"))
        assertEquals("Linha 1\nLinha 2", node.getString("text"))
        assertEquals("Descrição", node.getString("content_desc"))
        assertEquals("com.example.app:id/title", node.getString("view_id"))
        assertEquals("android.widget.TextView", node.getString("class_name"))
        val bounds = node.getJSONArray("bounds")
        assertEquals(listOf(0, 10, 300, 80), (0 until bounds.length()).map { bounds.getInt(it) })
        assertTrue(node.getBoolean("clickable"))
        assertFalse(node.getBoolean("editable"))
        assertTrue(node.getBoolean("scrollable"))
        assertTrue(node.getBoolean("checked"))
        assertTrue(node.getBoolean("focused"))

        // Defaults still emit an empty windows array for schema stability.
        val defaultJson = JSONObject(
            PrunedUiTree(
                packageName = "com.example.app",
                windowTitle = "Principal",
                nodes = emptyList(),
            ).toJson(),
        )
        assertTrue(defaultJson.has("windows"))
        assertEquals(0, defaultJson.getJSONArray("windows").length())
    }

    @Test
    fun `extractHeaderMetadata reads AppBar and Toolbar titles without pulling list rows`() {
        val homeRoot = RawUiNode(
            className = "android.widget.FrameLayout",
            bounds = intArrayOf(0, 0, 1080, 2400),
            children = listOf(
                RawUiNode(
                    className = "com.google.android.material.appbar.AppBarLayout",
                    bounds = intArrayOf(0, 0, 1080, 180),
                    children = listOf(
                        RawUiNode(
                            className = "com.google.android.material.appbar.CollapsingToolbarLayout",
                            bounds = intArrayOf(0, 0, 1080, 180),
                            children = listOf(
                                RawUiNode(
                                    text = "Settings",
                                    viewId = "com.android.settings:id/collapsing_toolbar_title",
                                    className = "android.widget.TextView",
                                    bounds = intArrayOf(40, 72, 360, 132),
                                    isHeading = true,
                                ),
                            ),
                        ),
                    ),
                ),
                RawUiNode(
                    className = "androidx.recyclerview.widget.RecyclerView",
                    bounds = intArrayOf(0, 180, 1080, 2400),
                    children = listOf(
                        RawUiNode(
                            text = "Security and privacy",
                            viewId = "com.android.settings:id/dashboard_tile",
                            className = "android.widget.TextView",
                            bounds = intArrayOf(40, 288, 620, 350),
                        ),
                        RawUiNode(
                            text = "Accessibility",
                            viewId = "com.android.settings:id/dashboard_tile",
                            className = "android.widget.TextView",
                            bounds = intArrayOf(40, 420, 620, 482),
                        ),
                    ),
                ),
            ),
        )
        val homeHeader = UiTreeSerializer.extractHeaderMetadata(
            root = homeRoot,
            windowBounds = intArrayOf(0, 0, 1080, 2400),
        )
        assertEquals(listOf("Settings"), homeHeader.texts)
        assertFalse(homeHeader.texts.contains("Security and privacy"))
        assertFalse(homeHeader.texts.contains("Accessibility"))

        val subScreenRoot = RawUiNode(
            className = "android.widget.FrameLayout",
            bounds = intArrayOf(0, 0, 1080, 2400),
            children = listOf(
                RawUiNode(
                    className = "androidx.appcompat.widget.Toolbar",
                    bounds = intArrayOf(0, 0, 1080, 180),
                    children = listOf(
                        RawUiNode(
                            text = "Security and privacy",
                            viewId = "com.android.settings:id/action_bar_title",
                            className = "android.widget.TextView",
                            bounds = intArrayOf(40, 72, 680, 132),
                            isHeading = true,
                        ),
                    ),
                ),
                RawUiNode(
                    className = "androidx.core.widget.NestedScrollView",
                    bounds = intArrayOf(0, 180, 1080, 2400),
                    children = listOf(
                        RawUiNode(
                            text = "Biometrics",
                            className = "android.widget.TextView",
                            bounds = intArrayOf(40, 288, 400, 350),
                        ),
                    ),
                ),
            ),
        )
        val subHeader = UiTreeSerializer.extractHeaderMetadata(
            root = subScreenRoot,
            windowBounds = intArrayOf(0, 0, 1080, 2400),
        )
        assertEquals(listOf("Security and privacy"), subHeader.texts)
        assertFalse(subHeader.texts.contains("Biometrics"))
    }

    @Test
    fun `selectPreferredWindowIndex prefers floating non-T3 window and honors requested package`() {
        fun window(
            packageName: String,
            bounds: List<Int>,
            focused: Boolean = false,
            active: Boolean = false,
            title: String = "",
        ): VisibleWindowSummary = VisibleWindowSummary(
            packageName = packageName,
            bounds = bounds,
            focused = focused,
            active = active,
            title = title,
        )

        val t3Fullscreen = window(
            packageName = "com.t3tools.t3code",
            bounds = listOf(0, 0, 1080, 2400),
            active = true,
            title = "T3",
        )
        val floatingChrome = window(
            packageName = "com.android.chrome",
            bounds = listOf(60, 220, 1020, 1500),
            focused = true,
            active = true,
            title = "Chrome",
        )
        val overlapping = listOf(t3Fullscreen, floatingChrome)

        assertEquals(
            "Floating active non-T3 window must win over fullscreen T3",
            1,
            UiTreeSerializer.selectPreferredWindowIndex(
                windows = overlapping,
                requestedPackage = null,
                screenWidth = 1080,
                screenHeight = 2400,
            ),
        )

        // Explicit requestedPackage wins over focus/floating heuristics.
        assertEquals(
            1,
            UiTreeSerializer.selectPreferredWindowIndex(
                windows = overlapping,
                requestedPackage = "com.android.chrome",
                screenWidth = 1080,
                screenHeight = 2400,
            ),
        )
        assertEquals(
            0,
            UiTreeSerializer.selectPreferredWindowIndex(
                windows = overlapping,
                requestedPackage = "com.t3tools.t3code",
                screenWidth = 1080,
                screenHeight = 2400,
            ),
        )
        assertEquals(
            -1,
            UiTreeSerializer.selectPreferredWindowIndex(
                windows = overlapping,
                requestedPackage = "com.example.missing",
                screenWidth = 1080,
                screenHeight = 2400,
            ),
        )

        // A blocked Tier 3 foreground window must never be skipped.
        val blockedForeground = listOf(
            window(
                packageName = "com.nu.production",
                bounds = listOf(0, 0, 1080, 2400),
                focused = true,
                active = true,
                title = "Nubank",
            ),
            t3Fullscreen,
            floatingChrome,
        )
        assertEquals(
            "Blocked Tier 3 foreground window must be returned, not skipped",
            0,
            UiTreeSerializer.selectPreferredWindowIndex(
                windows = blockedForeground,
                requestedPackage = null,
                screenWidth = 1080,
                screenHeight = 2400,
                isPackageBlocked = { pkg -> pkg == "com.nu.production" },
            ),
        )

        val blockedFloatingPopup = listOf(
            t3Fullscreen,
            window(
                packageName = "com.nu.production",
                bounds = listOf(60, 220, 1020, 1500),
                focused = true,
                active = true,
                title = "Nubank",
            ),
        )
        assertEquals(
            "Blocked Tier 3 floating popup must be returned, not skipped to T3",
            1,
            UiTreeSerializer.selectPreferredWindowIndex(
                windows = blockedFloatingPopup,
                requestedPackage = null,
                screenWidth = 1080,
                screenHeight = 2400,
                isPackageBlocked = { pkg -> pkg == "com.nu.production" },
            ),
        )
    }

    // --- DeviceControlRouter pure-JVM helpers ------------------------------

    @Test
    fun `DeviceControlRouter formatOneUiVersion maps semPlatformInt values`() {
        assertEquals("8.0", DeviceControlRouter.formatOneUiVersion(170000))
        assertEquals("7.0", DeviceControlRouter.formatOneUiVersion(160000))
        assertEquals("6.1", DeviceControlRouter.formatOneUiVersion(150100))
        assertEquals("", DeviceControlRouter.formatOneUiVersion(0))
        assertEquals("", DeviceControlRouter.formatOneUiVersion(80000))
    }

    // --- AuditLogStore ------------------------------------------------------

    @Test
    fun `AuditLogStore ring buffer keeps the newest 200 entries and reads recent newest first`() {
        val file = File(tempFolder.root, AuditLogStore.AUDIT_FILE_NAME)
        val store = AuditLogStore(file)

        for (index in 0 until 230) {
            store.append(
                AuditEntry(
                    timestampUnix = 1_000L + index,
                    method = "GET",
                    path = "/v1/status",
                    targetPackage = "com.example.pkg$index",
                    summary = "entry $index",
                    outcome = AuditOutcome.OK,
                ),
            )
        }

        val all = store.readAll()
        assertEquals(AuditLogStore.DEFAULT_MAX_ENTRIES, all.size)
        assertEquals(200, all.size)
        assertEquals(1_000L + 30L, all.first().timestampUnix)
        assertEquals("com.example.pkg30", all.first().targetPackage)
        assertEquals(1_000L + 229L, all.last().timestampUnix)
        assertEquals("com.example.pkg229", all.last().targetPackage)
        // Oldest-to-newest ordering.
        assertEquals(all.map { it.timestampUnix }.sorted(), all.map { it.timestampUnix })

        val recent = store.readRecent()
        assertEquals(200, recent.size)
        assertEquals("com.example.pkg229", recent.first().targetPackage)
        assertEquals("com.example.pkg30", recent.last().targetPackage)

        val recentFive = store.readRecent(5)
        assertEquals(
            listOf("pkg229", "pkg228", "pkg227", "pkg226", "pkg225"),
            recentFive.map { it.targetPackage.removePrefix("com.example.") },
        )
        assertTrue(store.readRecent(0).isEmpty())

        // Fresh instance sees the exact same persisted ring buffer.
        assertEquals(all, AuditLogStore(file).readAll())

        // No temp file left behind; lock file is released.
        assertFalse(File(tempFolder.root, "${AuditLogStore.AUDIT_FILE_NAME}.tmp").exists())
        val lockFile = File(tempFolder.root, "${AuditLogStore.AUDIT_FILE_NAME}.lock")
        assertTrue(lockFile.exists())
        RandomAccessFile(lockFile, "rw").use { raf ->
            raf.channel.lock().use { }
        }
    }

    @Test
    fun `AuditLogStore respects custom maxEntries and recovers from corrupt files`() {
        val file = File(tempFolder.root, "custom_audit.json")
        val store = AuditLogStore(file, maxEntries = 3)
        for (index in 1..5) {
            store.append(entry(index))
        }
        val all = store.readAll()
        assertEquals(3, all.size)
        assertEquals(listOf(3L, 4L, 5L), all.map { it.timestampUnix })
        assertEquals(listOf(5L, 4L, 3L), store.readRecent(10).map { it.timestampUnix })

        val corruptPayloads = listOf(
            "",
            "   \n\t ",
            "{not valid json",
            "[]",
            "null",
            "42",
            "\"just a string\"",
            """{"entries": "oops"}""",
            """{"entries": 42}""",
        )
        for (payload in corruptPayloads) {
            file.writeText(payload, Charsets.UTF_8)
            assertTrue("Expected empty list for payload: $payload", store.readAll().isEmpty())
            assertTrue("Expected empty recent for payload: $payload", store.readRecent().isEmpty())
        }

        // Append after corruption recovers the store with valid JSON.
        store.append(entry(99))
        assertEquals(listOf(99L), AuditLogStore(file, maxEntries = 3).readAll().map { it.timestampUnix })
        assertFalse(File(tempFolder.root, "custom_audit.json.tmp").exists())

        // Malformed individual entries are skipped while valid ones are kept.
        file.writeText(
            """
            {"version":1,"entries":[
              {"timestamp_unix":10,"method":"POST","path":"/v1/click","target_package":"pkg","summary":"ok","outcome":"DENIED"},
              "not-an-object",
              42,
              {"timestamp_unix":11,"method":"GET","path":"/v1/status","outcome":"SOMETHING_NEW"}
            ]}
            """.trimIndent(),
            Charsets.UTF_8,
        )
        val parsed = store.readAll()
        assertEquals(2, parsed.size)
        assertEquals(AuditOutcome.DENIED, parsed[0].outcome)
        assertEquals(10L, parsed[0].timestampUnix)
        assertEquals(AuditOutcome.ERROR, parsed[1].outcome)
        assertEquals("", parsed[1].targetPackage)
    }

    @Test
    fun `AuditOutcome maps every wire value and falls back to ERROR`() {
        for (outcome in AuditOutcome.entries) {
            assertEquals(outcome, AuditOutcome.fromWire(outcome.wireValue))
            assertEquals(outcome, AuditOutcome.fromWire("  ${outcome.wireValue.lowercase()}  "))
        }
        assertEquals(AuditOutcome.BLOCKED_TIER3, AuditOutcome.fromWire("blocked_tier3"))
        assertEquals(AuditOutcome.ERROR, AuditOutcome.fromWire(null))
        assertEquals(AuditOutcome.ERROR, AuditOutcome.fromWire(""))
        assertEquals(AuditOutcome.ERROR, AuditOutcome.fromWire("unknown"))
    }

    @Test
    fun `AuditLogStore concurrent appends from independent instances lose no entry`() {
        val file = File(tempFolder.root, "concurrent_audit.json")
        val threadCount = 6
        val iterations = 20
        val startGate = CountDownLatch(1)
        val failures = Collections.synchronizedList(mutableListOf<Throwable>())
        val pool = Executors.newFixedThreadPool(threadCount)
        try {
            val futures = (0 until threadCount).map { threadIndex ->
                pool.submit(
                    Runnable {
                        try {
                            startGate.await(10, TimeUnit.SECONDS)
                            val localStore = AuditLogStore(file)
                            repeat(iterations) { iteration ->
                                val index = threadIndex * iterations + iteration
                                localStore.append(
                                    AuditEntry(
                                        timestampUnix = 1_000L + index,
                                        method = "POST",
                                        path = "/v1/click",
                                        targetPackage = "com.example.app",
                                        summary = "thread $threadIndex iter $iteration",
                                        outcome = AuditOutcome.OK,
                                    ),
                                )
                            }
                        } catch (t: Throwable) {
                            failures.add(t)
                        }
                    },
                )
            }
            startGate.countDown()
            futures.forEach { it.get(60, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }

        assertTrue("Concurrent AuditLogStore appends threw: $failures", failures.isEmpty())
        val entries = AuditLogStore(file).readAll()
        assertEquals(threadCount * iterations, entries.size)
        val expectedTimestamps = (0 until threadCount * iterations).map { 1_000L + it }.toSet()
        assertEquals(expectedTimestamps, entries.map { it.timestampUnix }.toSet())
        assertFalse(File(tempFolder.root, "concurrent_audit.json.tmp").exists())
    }

    @Test
    fun `AuditLogStore returns empty list when directory or file is missing`() {
        val missingDir = File(tempFolder.root, "does-not-exist")
        val store = AuditLogStore(File(missingDir, "audit.json"))
        assertTrue(store.readAll().isEmpty())
        assertTrue(store.readRecent().isEmpty())
        assertFalse(missingDir.exists())
    }

    // --- DeviceControlRuntimeMarker ----------------------------------------

    @Test
    fun `runtime marker fails closed on missing file and reports default state`() {
        val dir = File(tempFolder.root, "runtime_missing")
        val marker = DeviceControlRuntimeMarker(dir)

        assertEquals(RuntimeArmedMarker(armed = false, expiresElapsedMs = 0L, bootCount = -1), marker.read())
        assertFalse(marker.isCurrentlyArmed(nowElapsedMs = 1_000L, currentBootCount = 1))
    }

    @Test
    fun `runtime marker persists state and enforces expiry and boot count matching`() {
        val marker = DeviceControlRuntimeMarker(tempFolder.root)

        marker.write(armed = true, expiresElapsedMs = 5_000L, bootCount = 3)
        assertFalse(File(tempFolder.root, "${DeviceControlRuntimeMarker.RUNTIME_FILE_NAME}.tmp").exists())
        val stored = DeviceControlRuntimeMarker(tempFolder.root).read()
        assertEquals(RuntimeArmedMarker(armed = true, expiresElapsedMs = 5_000L, bootCount = 3), stored)

        // Still armed before expiry on the same boot.
        assertTrue(marker.isCurrentlyArmed(nowElapsedMs = 4_999L, currentBootCount = 3))
        // Expiry is strictly `expiresElapsedMs > nowElapsedMs`.
        assertFalse(marker.isCurrentlyArmed(nowElapsedMs = 5_000L, currentBootCount = 3))
        assertFalse(marker.isCurrentlyArmed(nowElapsedMs = 6_000L, currentBootCount = 3))
        // Boot count mismatch fails closed.
        assertFalse(marker.isCurrentlyArmed(nowElapsedMs = 1_000L, currentBootCount = 4))
        // Unknown boot counts (-1) do not reject the marker.
        assertTrue(marker.isCurrentlyArmed(nowElapsedMs = 1_000L, currentBootCount = -1))

        // Disarmed marker is never armed regardless of expiry/boot.
        marker.write(armed = false, expiresElapsedMs = 5_000L, bootCount = 3)
        assertFalse(marker.isCurrentlyArmed(nowElapsedMs = 1_000L, currentBootCount = 3))

        // Marker written on a different boot count matches when current boot is unknown.
        marker.write(armed = true, expiresElapsedMs = 5_000L, bootCount = 7)
        assertTrue(marker.isCurrentlyArmed(nowElapsedMs = 1_000L, currentBootCount = 7))
        assertFalse(marker.isCurrentlyArmed(nowElapsedMs = 1_000L, currentBootCount = 8))

        // Marker with unknown boot count matches any current boot.
        marker.write(armed = true, expiresElapsedMs = 5_000L, bootCount = -1)
        assertTrue(marker.isCurrentlyArmed(nowElapsedMs = 1_000L, currentBootCount = 8))
        assertTrue(marker.isCurrentlyArmed(nowElapsedMs = 1_000L, currentBootCount = -1))
    }

    @Test
    fun `runtime marker fails closed on corrupt json`() {
        val file = File(tempFolder.root, DeviceControlRuntimeMarker.RUNTIME_FILE_NAME)
        val payloads = listOf(
            "",
            "   ",
            "{not valid json",
            "[]",
            "null",
            "42",
            """{"armed": true, "expires_elapsed_ms": "oops", "boot_count": 1}""",
        )
        val marker = DeviceControlRuntimeMarker(tempFolder.root)
        for (payload in payloads) {
            file.writeText(payload, Charsets.UTF_8)
            val read = marker.read()
            assertFalse("Corrupt marker must fail closed for payload: $payload", read.armed)
            assertFalse("Corrupt marker must be unarmed for payload: $payload", marker.isCurrentlyArmed(1L, 1))
        }
    }

    // --- AppPrefs device control fields -------------------------------------

    @Test
    fun `AppPrefs reads legacy json without device control fields using safe defaults`() {
        val dataFile = File(tempFolder.root, "app_prefs.json")
        dataFile.writeText(
            """{"auto_start_on_boot":false,"explicitly_stopped":true}""",
            Charsets.UTF_8,
        )

        val prefs = AppPrefs(tempFolder.root)
        val snapshot = prefs.read()
        assertEquals(
            AppPrefsSnapshot(
                autoStartOnBoot = false,
                explicitlyStopped = true,
                deviceControlEnabled = false,
                deviceControlTtlMinutes = 15,
                deviceControlRequireConfirmTier2 = true,
                deviceControlDisarmOnLock = true,
                deviceControlCustomBlockedPackages = emptyList(),
                deviceControlLaunchInPopup = true,
                autoDisableAccessibilityOnDisarm = true,
            ),
            snapshot,
        )
        assertFalse(prefs.isDeviceControlEnabled())
        assertEquals(15, snapshot.deviceControlTtlMinutes)
        assertTrue(snapshot.deviceControlRequireConfirmTier2)
        assertTrue(snapshot.deviceControlDisarmOnLock)
        assertTrue(snapshot.deviceControlCustomBlockedPackages.isEmpty())
        assertTrue(snapshot.deviceControlLaunchInPopup)
        assertTrue(prefs.isDeviceControlLaunchInPopup())
        assertTrue(snapshot.autoDisableAccessibilityOnDisarm)
        assertTrue(prefs.isAutoDisableAccessibilityOnDisarm())
    }

    @Test
    fun `AppPrefs persists all device control fields including popup launch and normalizes custom blocklist`() {
        val prefs = AppPrefs(tempFolder.root)
        prefs.setAutoStartOnBoot(false)
        prefs.setDeviceControlEnabled(true)
        prefs.setDeviceControlTtlMinutes(30)
        prefs.setDeviceControlRequireConfirmTier2(false)
        prefs.setDeviceControlDisarmOnLock(false)
        prefs.setDeviceControlCustomBlockedPackages(
            listOf(" com.bank.b ", "com.a", "", "   ", "com.a", "com.c"),
        )
        prefs.setDeviceControlLaunchInPopup(false)

        val fresh = AppPrefs(tempFolder.root)
        val snapshot = fresh.read()
        assertEquals(
            AppPrefsSnapshot(
                autoStartOnBoot = false,
                explicitlyStopped = false,
                deviceControlEnabled = true,
                deviceControlTtlMinutes = 30,
                deviceControlRequireConfirmTier2 = false,
                deviceControlDisarmOnLock = false,
                deviceControlCustomBlockedPackages = listOf("com.a", "com.bank.b", "com.c"),
                deviceControlLaunchInPopup = false,
            ),
            snapshot,
        )
        assertTrue(fresh.isDeviceControlEnabled())
        assertFalse(fresh.isAutoStartOnBoot())
        assertFalse(fresh.isDeviceControlLaunchInPopup())

        val json = JSONObject(File(tempFolder.root, "app_prefs.json").readText(Charsets.UTF_8))
        assertTrue(json.getBoolean("device_control_enabled"))
        assertEquals(30, json.getInt("device_control_ttl_minutes"))
        assertFalse(json.getBoolean("device_control_require_confirm_tier2"))
        assertFalse(json.getBoolean("device_control_disarm_on_lock"))
        assertFalse(json.getBoolean("device_control_launch_in_popup"))
        val blocked = json.getJSONArray("device_control_custom_blocked_packages")
        assertEquals(3, blocked.length())
        assertEquals(
            listOf("com.a", "com.bank.b", "com.c"),
            (0 until blocked.length()).map { blocked.getString(it) },
        )
        assertFalse(json.getBoolean("auto_start_on_boot"))
        assertFalse(File(tempFolder.root, "app_prefs.json.tmp").exists())

        // Toggling one field must not clobber the others.
        fresh.setDeviceControlEnabled(false)
        val afterToggle = AppPrefs(tempFolder.root).read()
        assertFalse(afterToggle.deviceControlEnabled)
        assertEquals(30, afterToggle.deviceControlTtlMinutes)
        assertFalse(afterToggle.deviceControlRequireConfirmTier2)
        assertFalse(afterToggle.deviceControlDisarmOnLock)
        assertFalse(afterToggle.deviceControlLaunchInPopup)
        assertEquals(listOf("com.a", "com.bank.b", "com.c"), afterToggle.deviceControlCustomBlockedPackages)
    }

    @Test
    fun `AppPrefs deviceControlLaunchInPopup defaults true and persists false and true under json key`() {
        val prefs = AppPrefs(tempFolder.root)
        assertTrue(prefs.isDeviceControlLaunchInPopup())
        assertTrue(prefs.read().deviceControlLaunchInPopup)

        prefs.setDeviceControlLaunchInPopup(false)
        val freshAfterFalse = AppPrefs(tempFolder.root)
        assertFalse(freshAfterFalse.isDeviceControlLaunchInPopup())
        assertFalse(freshAfterFalse.read().deviceControlLaunchInPopup)
        var json = JSONObject(File(tempFolder.root, "app_prefs.json").readText(Charsets.UTF_8))
        assertTrue(json.has("device_control_launch_in_popup"))
        assertFalse(json.getBoolean("device_control_launch_in_popup"))

        freshAfterFalse.setDeviceControlLaunchInPopup(true)
        val freshAfterTrue = AppPrefs(tempFolder.root)
        assertTrue(freshAfterTrue.isDeviceControlLaunchInPopup())
        assertTrue(freshAfterTrue.read().deviceControlLaunchInPopup)
        json = JSONObject(File(tempFolder.root, "app_prefs.json").readText(Charsets.UTF_8))
        assertTrue(json.has("device_control_launch_in_popup"))
        assertTrue(json.getBoolean("device_control_launch_in_popup"))
    }

    @Test
    fun `AppPrefs autoDisableAccessibilityOnDisarm defaults true and persists across instances and stat cache`() {
        val prefs = AppPrefs(tempFolder.root)
        assertTrue(prefs.isAutoDisableAccessibilityOnDisarm())
        assertTrue(prefs.read().autoDisableAccessibilityOnDisarm)

        prefs.setDeviceControlEnabled(true)
        prefs.setDeviceControlTtlMinutes(30)
        prefs.setAutoStartOnBoot(false)

        prefs.setAutoDisableAccessibilityOnDisarm(false)
        val freshAfterFalse = AppPrefs(tempFolder.root)
        assertFalse(freshAfterFalse.isAutoDisableAccessibilityOnDisarm())
        assertFalse(freshAfterFalse.read().autoDisableAccessibilityOnDisarm)
        var json = JSONObject(File(tempFolder.root, "app_prefs.json").readText(Charsets.UTF_8))
        assertTrue(json.has("auto_disable_accessibility_on_disarm"))
        assertFalse(json.getBoolean("auto_disable_accessibility_on_disarm"))

        // Toggling auto-disable must not clobber the other persisted fields.
        assertTrue(freshAfterFalse.read().deviceControlEnabled)
        assertEquals(30, freshAfterFalse.read().deviceControlTtlMinutes)
        assertFalse(freshAfterFalse.read().autoStartOnBoot)

        freshAfterFalse.setAutoDisableAccessibilityOnDisarm(true)
        val freshAfterTrue = AppPrefs(tempFolder.root)
        assertTrue(freshAfterTrue.isAutoDisableAccessibilityOnDisarm())
        assertTrue(freshAfterTrue.read().autoDisableAccessibilityOnDisarm)
        json = JSONObject(File(tempFolder.root, "app_prefs.json").readText(Charsets.UTF_8))
        assertTrue(json.has("auto_disable_accessibility_on_disarm"))
        assertTrue(json.getBoolean("auto_disable_accessibility_on_disarm"))
        assertTrue(freshAfterTrue.read().deviceControlEnabled)
        assertEquals(30, freshAfterTrue.read().deviceControlTtlMinutes)
        assertFalse(freshAfterTrue.read().autoStartOnBoot)

        // A read-cached instance must observe writes made by another instance via stat refresh.
        val cachedReader = AppPrefs(tempFolder.root)
        assertTrue(cachedReader.read().autoDisableAccessibilityOnDisarm)
        val writer = AppPrefs(tempFolder.root)
        writer.setAutoDisableAccessibilityOnDisarm(false)
        assertFalse(cachedReader.read().autoDisableAccessibilityOnDisarm)
        assertFalse(cachedReader.isAutoDisableAccessibilityOnDisarm())
        writer.setAutoDisableAccessibilityOnDisarm(true)
        assertTrue(cachedReader.read().autoDisableAccessibilityOnDisarm)
        assertTrue(cachedReader.isAutoDisableAccessibilityOnDisarm())
    }

    @Test
    fun `AppPrefs sanitizes device control ttl to allowed values`() {
        assertEquals(listOf(5, 15, 30), AppPrefs.ALLOWED_DEVICE_CONTROL_TTL_MINUTES)
        assertEquals(15, AppPrefs.DEFAULT_DEVICE_CONTROL_TTL_MINUTES)

        val prefs = AppPrefs(tempFolder.root)
        for (allowed in listOf(5, 15, 30)) {
            prefs.setDeviceControlTtlMinutes(allowed)
            assertEquals(allowed, AppPrefs(tempFolder.root).read().deviceControlTtlMinutes)
        }
        for (invalid in listOf(-10, 0, 1, 10, 14, 16, 29, 31, 60, 9_999)) {
            prefs.setDeviceControlTtlMinutes(invalid)
            assertEquals(
                "TTL $invalid must sanitize to 15",
                AppPrefs.DEFAULT_DEVICE_CONTROL_TTL_MINUTES,
                AppPrefs(tempFolder.root).read().deviceControlTtlMinutes,
            )
        }

        // Out-of-range values already persisted are sanitized on read.
        File(tempFolder.root, "app_prefs.json").writeText(
            """{"device_control_ttl_minutes":12}""",
            Charsets.UTF_8,
        )
        assertEquals(15, AppPrefs(tempFolder.root).read().deviceControlTtlMinutes)
    }

    // --- TunnelIpc & TunnelStatus device control hooks ----------------------

    @Test
    fun `new ipc constants are distinct non-zero and preserve legacy values`() {
        val codes = listOf(
            "MSG_REGISTER_CLIENT" to TunnelIpc.MSG_REGISTER_CLIENT,
            "MSG_UNREGISTER_CLIENT" to TunnelIpc.MSG_UNREGISTER_CLIENT,
            "MSG_REQUEST_REFRESH_QUOTAS" to TunnelIpc.MSG_REQUEST_REFRESH_QUOTAS,
            "MSG_SYNC_SCREEN_STATE" to TunnelIpc.MSG_SYNC_SCREEN_STATE,
            "MSG_STOP_SERVICE" to TunnelIpc.MSG_STOP_SERVICE,
            "MSG_ARM_DEVICE_CONTROL" to TunnelIpc.MSG_ARM_DEVICE_CONTROL,
            "MSG_DISARM_DEVICE_CONTROL" to TunnelIpc.MSG_DISARM_DEVICE_CONTROL,
            "MSG_APPROVE_TIER2" to TunnelIpc.MSG_APPROVE_TIER2,
            "MSG_DENY_TIER2" to TunnelIpc.MSG_DENY_TIER2,
            "MSG_SYNC_DEVICE_CONTROL_PREFS" to TunnelIpc.MSG_SYNC_DEVICE_CONTROL_PREFS,
            "MSG_DISABLE_ACCESSIBILITY" to TunnelIpc.MSG_DISABLE_ACCESSIBILITY,
            "MSG_STATUS_UPDATE" to TunnelIpc.MSG_STATUS_UPDATE,
            "MSG_QUOTAS_UPDATE" to TunnelIpc.MSG_QUOTAS_UPDATE,
            "MSG_RUNNING_UPDATE" to TunnelIpc.MSG_RUNNING_UPDATE,
            "MSG_DEVICE_CONTROL_UPDATE" to TunnelIpc.MSG_DEVICE_CONTROL_UPDATE,
        )
        assertEquals(15, codes.size)
        for ((name, code) in codes) {
            assertTrue("$name must be non-zero", code != 0)
        }
        assertEquals("Every IPC message code must be distinct", codes.size, codes.map { it.second }.toSet().size)

        // Legacy constants unchanged.
        assertEquals(1, TunnelIpc.MSG_REGISTER_CLIENT)
        assertEquals(2, TunnelIpc.MSG_UNREGISTER_CLIENT)
        assertEquals(3, TunnelIpc.MSG_REQUEST_REFRESH_QUOTAS)
        assertEquals(4, TunnelIpc.MSG_SYNC_SCREEN_STATE)
        assertEquals(5, TunnelIpc.MSG_STOP_SERVICE)
        assertEquals(101, TunnelIpc.MSG_STATUS_UPDATE)
        assertEquals(102, TunnelIpc.MSG_QUOTAS_UPDATE)
        assertEquals(103, TunnelIpc.MSG_RUNNING_UPDATE)

        // New constants match the wire contract.
        assertEquals(6, TunnelIpc.MSG_ARM_DEVICE_CONTROL)
        assertEquals(7, TunnelIpc.MSG_DISARM_DEVICE_CONTROL)
        assertEquals(8, TunnelIpc.MSG_APPROVE_TIER2)
        assertEquals(9, TunnelIpc.MSG_DENY_TIER2)
        assertEquals(10, TunnelIpc.MSG_SYNC_DEVICE_CONTROL_PREFS)
        assertEquals(11, TunnelIpc.MSG_DISABLE_ACCESSIBILITY)
        assertEquals(104, TunnelIpc.MSG_DEVICE_CONTROL_UPDATE)

        assertEquals("device_control_json", TunnelIpc.KEY_DEVICE_CONTROL_JSON)
        assertEquals("approval_request_id", TunnelIpc.KEY_APPROVAL_REQUEST_ID)
        assertEquals("arm_ttl_minutes", TunnelIpc.KEY_ARM_TTL_MINUTES)
    }

    @Test
    fun `TunnelStatus parses device_control_armed and device_control channel`() {
        assertEquals(49380, TunnelPorts.DEVICE_CONTROL)
        assertEquals(49380, ChannelStatus.defaultPortFor("device_control"))
        assertEquals(49380, ChannelStatus.defaultPortFor("DEVICE_CONTROL"))
        assertEquals(0, ChannelStatus.defaultPortFor("unknown"))
        assertEquals("device_control", TunnelStatus.KEY_DEVICE_CONTROL)

        val defaults = TunnelStatus.fromJson("""{"state":"STANDBY"}""")
        assertFalse(defaults.deviceControlArmed)
        assertEquals(TunnelStatus.KEY_DEVICE_CONTROL, "device_control")
        assertEquals(ChannelStatus(49380, false, 0, 0L, 0L), defaults.deviceControl)
        // Adding the getter must not pollute channels.keys when absent from input JSON.
        assertEquals(listOf("t3", "opencode", "socks5"), defaults.channels.keys.toList())

        val armed = TunnelStatus.fromJson(
            """
            {
              "state": "CONNECTED",
              "device_control_armed": true,
              "channels": {
                "t3": {"port": 49378, "enabled": true, "active": 1, "tx_bytes": 1, "rx_bytes": 2},
                "opencode": {"port": 49377, "enabled": true, "active": 0, "tx_bytes": 0, "rx_bytes": 0},
                "socks5": {"port": 49379, "enabled": true, "active": 0, "tx_bytes": 0, "rx_bytes": 0},
                "device_control": {
                  "port": 49380,
                  "enabled": true,
                  "active": 2,
                  "tx_bytes": 10,
                  "rx_bytes": 20
                }
              }
            }
            """.trimIndent(),
        )
        assertTrue(armed.deviceControlArmed)
        assertEquals(
            listOf("t3", "opencode", "socks5", "device_control"),
            armed.channels.keys.toList(),
        )
        assertEquals(ChannelStatus(49380, true, 2, 10L, 20L), armed.deviceControl)
        assertEquals(ChannelStatus(49380, true, 2, 10L, 20L), armed.channels.getValue("device_control"))

        val explicitFalse = TunnelStatus.fromJson(
            """{"state":"STANDBY","device_control_armed":false,"channels":{"device_control":{"port":49380,"enabled":false,"active":0,"tx_bytes":0,"rx_bytes":0}}}""",
        )
        assertFalse(explicitFalse.deviceControlArmed)
        assertEquals(49380, explicitFalse.deviceControl.port)
        assertEquals(listOf("t3", "opencode", "socks5", "device_control"), explicitFalse.channels.keys.toList())
    }

    @Test
    fun `notification text stays identical when disarmed and appends armed suffix when armed`() {
        val expectedDisarmed = mapOf(
            TunnelState.STOPPED to "Parado",
            TunnelState.STANDBY to "Em espera (toque ou abra o T3)",
            TunnelState.CONNECTING to "Conectando à VM Colab...",
            TunnelState.RECONNECTING to "Reconectando à VM Colab...",
            TunnelState.CONNECTED to "Conectado · T3 :49378",
            TunnelState.VM_RECYCLING to "VM reciclando (GitHub Actions)",
            TunnelState.VM_STOPPED to "VM parada",
            TunnelState.ERROR to "Erro: desconhecido",
        )
        for (state in TunnelState.entries) {
            val disarmed = TunnelStatus(state = state)
            val disarmedText = TunnelIpc.computeNotificationText(disarmed)
            assertEquals("Disarmed text changed for $state", expectedDisarmed.getValue(state), disarmedText)

            val armed = disarmed.copy(deviceControlArmed = true)
            val armedText = TunnelIpc.computeNotificationText(armed)
            assertEquals("$disarmedText · Controle armado", armedText)

            val disarmedKey = TunnelIpc.computeNotificationKey("ColabTunnel", disarmed)
            val armedKey = TunnelIpc.computeNotificationKey("ColabTunnel", armed)
            assertNotEquals("Arming must change the notification key for $state", disarmedKey, armedKey)
            assertTrue("Disarmed key must end with |false", disarmedKey.endsWith("|false"))
            assertTrue("Armed key must end with |true", armedKey.endsWith("|true"))
        }

        // Detail/lastError still flow into the base text while armed.
        val connectingArmed = TunnelStatus(
            state = TunnelState.CONNECTING,
            detail = "Limpando sessão antiga (1/4)...",
            deviceControlArmed = true,
        )
        assertEquals(
            "Limpando sessão antiga (1/4)... · Controle armado",
            TunnelIpc.computeNotificationText(connectingArmed),
        )
        val errorArmed = TunnelStatus(
            state = TunnelState.ERROR,
            lastError = "ssh handshake timeout",
            deviceControlArmed = true,
        )
        assertEquals("Erro: ssh handshake timeout · Controle armado", TunnelIpc.computeNotificationText(errorArmed))
    }

    @Test
    fun `DeviceControlUiState json roundtrips and tolerates invalid input`() {
        val defaults = DeviceControlUiState()
        assertFalse(defaults.armed)
        assertEquals(0, defaults.remainingSeconds)
        assertFalse(defaults.accessibilityConnected)
        assertTrue(defaults.tier2RequireConfirm)
        assertTrue(defaults.disarmOnLock)
        assertEquals(15, defaults.ttlMinutes)
        assertEquals(defaults, DeviceControlUiState.fromJson(defaults.toJson()))
        assertEquals(defaults, DeviceControlUiState.fromJson(null))
        assertEquals(defaults, DeviceControlUiState.fromJson(""))
        assertEquals(defaults, DeviceControlUiState.fromJson("   "))
        assertEquals(defaults, DeviceControlUiState.fromJson("{not json"))
        assertEquals(defaults, DeviceControlUiState.fromJson("[]"))

        val state = DeviceControlUiState(
            armed = true,
            remainingSeconds = 42,
            accessibilityConnected = true,
            tier2RequireConfirm = false,
            disarmOnLock = false,
            ttlMinutes = 30,
        )
        val json = JSONObject(state.toJson())
        assertTrue(json.getBoolean("armed"))
        assertEquals(42, json.getInt("remaining_seconds"))
        assertTrue(json.getBoolean("accessibility_connected"))
        assertFalse(json.getBoolean("tier2_require_confirm"))
        assertFalse(json.getBoolean("disarm_on_lock"))
        assertEquals(30, json.getInt("ttl_minutes"))
        assertEquals(state, DeviceControlUiState.fromJson(state.toJson()))

        val partial = DeviceControlUiState.fromJson("""{"armed":true,"remaining_seconds":-5}""")
        assertTrue(partial.armed)
        assertEquals(0, partial.remainingSeconds)
        assertFalse(partial.accessibilityConnected)
        assertTrue(partial.tier2RequireConfirm)
        assertTrue(partial.disarmOnLock)
        assertEquals(15, partial.ttlMinutes)
    }

    @Test
    fun `DeviceControlUiState roundtrips expiresElapsedMs`() {
        val defaults = DeviceControlUiState()
        assertEquals(0L, defaults.expiresElapsedMs)

        val withExpiry = DeviceControlUiState(
            armed = true,
            remainingSeconds = 42,
            accessibilityConnected = true,
            tier2RequireConfirm = false,
            disarmOnLock = false,
            ttlMinutes = 30,
            expiresElapsedMs = 123_456_789L,
        )
        val json = JSONObject(withExpiry.toJson())
        assertEquals(123_456_789L, json.getLong("expires_elapsed_ms"))
        assertEquals(withExpiry, DeviceControlUiState.fromJson(withExpiry.toJson()))

        val legacy = DeviceControlUiState.fromJson("""{"armed":true,"remaining_seconds":5}""")
        assertTrue(legacy.armed)
        assertEquals(0L, legacy.expiresElapsedMs)

        val negative = DeviceControlUiState.fromJson("""{"armed":true,"expires_elapsed_ms":-10}""")
        assertEquals(0L, negative.expiresElapsedMs)
    }

    @Test
    fun `permission controller sensitive grant and security screens are blocked for google and aosp packages`() {
        val gate = DeviceControlGate { 0L }
        assertEquals(
            "com.google.android.permissioncontroller",
            DeviceControlGate.GOOGLE_PERMISSION_CONTROLLER_PACKAGE,
        )
        assertEquals(
            "com.android.permissioncontroller",
            DeviceControlGate.AOSP_PERMISSION_CONTROLLER_PACKAGE,
        )
        val packages = listOf(
            DeviceControlGate.GOOGLE_PERMISSION_CONTROLLER_PACKAGE,
            DeviceControlGate.AOSP_PERMISSION_CONTROLLER_PACKAGE,
            "COM.GOOGLE.ANDROID.PERMISSIONCONTROLLER",
            " com.android.permissioncontroller ",
        )
        val cases = listOf(
            Triple(
                "Allow ColabTunnel to access location?",
                listOf("While using the app", "Only this time", "Don't allow"),
                listOf("com.android.permissioncontroller:id/permission_allow_foreground_only_button"),
            ),
            Triple(
                "Permissão de segurança: permitir acesso?",
                listOf("Permitir", "Negar", "Somente desta vez"),
                listOf("com.google.android.permissioncontroller:id/permission_allow_button"),
            ),
            Triple(
                "Install unknown apps",
                listOf("Allow from this source"),
                listOf("com.android.permissioncontroller:id/allow_button"),
            ),
            Triple(
                "Security and privacy",
                listOf("Camera access", "Microphone access", "Accessibility"),
                emptyList(),
            ),
        )
        for (packageName in packages) {
            for ((title, texts, viewIds) in cases) {
                val direct = gate.checkSensitiveSettingsScreen(
                    packageName = packageName,
                    windowTitle = title,
                    nodeTexts = texts,
                    viewIds = viewIds,
                )
                assertTrue(
                    "Expected permission controller screen blocked: package=$packageName title=$title",
                    direct.blocked,
                )
                assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, direct.code)
                assertTrue(direct.reason.isNotBlank())

                val evaluatedRead = gate.evaluateWindowAccess(
                    packageName = packageName,
                    windowTitle = title,
                    nodeTexts = texts,
                    viewIds = viewIds,
                    customBlocked = emptyList(),
                    hasPendingApproval = false,
                    isAction = false,
                )
                assertTrue(
                    "Expected permission controller read blocked: package=$packageName title=$title",
                    evaluatedRead.blocked,
                )
                assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluatedRead.code)

                val evaluatedAction = gate.evaluateWindowAccess(
                    packageName = packageName,
                    windowTitle = title,
                    nodeTexts = texts,
                    viewIds = viewIds,
                    customBlocked = emptyList(),
                    hasPendingApproval = false,
                    isAction = true,
                )
                assertTrue(
                    "Expected permission controller action blocked: package=$packageName title=$title",
                    evaluatedAction.blocked,
                )
                assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluatedAction.code)
            }
        }
        for (packageName in listOf(
            DeviceControlGate.GOOGLE_PERMISSION_CONTROLLER_PACKAGE,
            DeviceControlGate.AOSP_PERMISSION_CONTROLLER_PACKAGE,
            "COM.GOOGLE.ANDROID.PERMISSIONCONTROLLER",
            "  com.android.permissioncontroller  ",
        )) {
            assertTrue(
                "requiresContentInspection($packageName) must be true",
                DeviceControlGate.requiresContentInspection(packageName),
            )
        }
        assertFalse(DeviceControlGate.requiresContentInspection("com.whatsapp"))
        assertFalse(DeviceControlGate.requiresContentInspection(null))
    }

    private fun entry(index: Int): AuditEntry = AuditEntry(
        timestampUnix = index.toLong(),
        method = "GET",
        path = "/v1/status",
        targetPackage = "com.example.app",
        summary = "entry $index",
        outcome = AuditOutcome.OK,
    )
}

/**
 * Geometry helper test runs under Robolectric because plain local unit tests with
 * `isReturnDefaultValues = true` replace `android.graphics.Rect`'s constructor with a no-op,
 * leaving its public fields zeroed. Robolectric's shadowed Rect preserves real bounds math.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37])
class DeviceControlRouterGeometryTest {

    @Test
    fun `DeviceControlRouter computePopupLaunchBounds returns a portrait floating rect below status bar`() {
        val screenWidth = 1080
        val screenHeight = 2400
        val bounds = DeviceControlRouter.computePopupLaunchBounds(screenWidth, screenHeight)

        val left = bounds.left
        val top = bounds.top
        val right = bounds.right
        val bottom = bounds.bottom
        val width = right - left
        val height = bottom - top

        assertTrue("Popup bounds must have positive width and height: $bounds", width > 0 && height > 0)
        assertTrue("Popup left must be >= 0 and right <= $screenWidth: $bounds", left >= 0 && right <= screenWidth)
        assertTrue("Popup top must be >= 0 and bottom <= $screenHeight: $bounds", top >= 0 && bottom <= screenHeight)
        assertTrue("Popup must start below the status bar (top >= 48px, got $top)", top >= 48)
        assertTrue(
            "Popup width must be approximately 78% of $screenWidth (got $width)",
            width in 756..918,
        )
        assertTrue(
            "Popup height must be approximately 52% of $screenHeight (got $height)",
            height in 1123..1363,
        )
        assertTrue("Popup must be portrait (width < height), got ${width}x${height}", width < height)
    }
}

/**
 * Robolectric coverage for `GET /v1/clipboard`: Android 10+ hides the clipboard
 * from background apps (returning a null primaryClip), which must surface as an
 * honest HTTP 403 CLIPBOARD_UNAVAILABLE instead of an empty 200 response.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37])
class DeviceControlRouterClipboardTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var auditLog: AuditLogStore
    private lateinit var clipboard: ClipboardManager

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        DeviceControlBridge.cancelAllPendingApprovals()
        DeviceControlBridge.gate.disarm()
        DeviceControlBridge.accessibilityService =
            Robolectric.setupService(DeviceControlAccessibilityService::class.java)
        clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.clearPrimaryClip()
        auditLog = AuditLogStore(File(tempFolder.root, AuditLogStore.AUDIT_FILE_NAME))
        DeviceControlBridge.gate.arm(
            ttlSeconds = 300,
            requireConfirmTier2 = false,
            disarmOnLock = true,
        )
    }

    @After
    fun tearDown() {
        try {
            auditLog.flush(5_000L)
        } finally {
            DeviceControlBridge.gate.disarm()
            DeviceControlBridge.cancelAllPendingApprovals()
            DeviceControlBridge.accessibilityService = null
        }
    }

    private fun buildRouter(): DeviceControlRouter = DeviceControlRouter(
        context = context,
        approvalHost = object : DeviceControlApprovalHost {
            override fun showTier2Approval(requestId: String, summary: String) = Unit

            override fun cancelTier2Approval(requestId: String) = Unit
        },
        appPrefs = AppPrefs(File(tempFolder.root, "prefs")),
        auditLog = auditLog,
        windowInspector = { _ ->
            ActiveWindowSnapshot(
                packageName = "com.example.chat",
                windowTitle = "Chat",
                nodeTexts = listOf("Olá"),
                viewIds = emptyList(),
            )
        },
    )

    private fun responseJson(response: RouterHttpResponse): JSONObject {
        assertNotNull("RouterHttpResponse body must not be null", response.body)
        return JSONObject(String(response.body, Charsets.UTF_8))
    }

    @Test
    fun `GET clipboard returns 403 clipboard unavailable when primaryClip is null in background`() {
        val router = buildRouter()
        clipboard.clearPrimaryClip()

        val response = router.handleRequest("GET", "/v1/clipboard", null)

        assertEquals(403, response.statusCode)
        val json = responseJson(response)
        assertFalse("403 clipboard response must have ok=false: $json", json.optBoolean("ok", true))
        assertEquals(
            "CLIPBOARD_UNAVAILABLE",
            DeviceControlRouter.CODE_CLIPBOARD_UNAVAILABLE,
        )
        assertEquals(DeviceControlRouter.CODE_CLIPBOARD_UNAVAILABLE, json.optString("code"))
        assertEquals(
            "Clipboard indisponível em segundo plano no Android 10+ (requer foco de janela).",
            json.optString("error"),
        )
        val audit = auditLog.readRecent(5).firstOrNull {
            it.method == "GET" && it.path == "/v1/clipboard"
        }
        assertNotNull("clipboard GET must be audited", audit)
        assertEquals(AuditOutcome.ERROR, audit!!.outcome)
        assertEquals("com.example.chat", audit.targetPackage)
        assertEquals("clipboard indisponível em segundo plano", audit.summary)
    }

    @Test
    fun `GET clipboard returns 200 with text when primaryClip is present`() {
        val router = buildRouter()
        clipboard.setPrimaryClip(ClipData.newPlainText("test", "copiado"))

        val response = router.handleRequest("GET", "/v1/clipboard", null)

        assertEquals(200, response.statusCode)
        val json = responseJson(response)
        assertTrue("200 clipboard response must have ok=true: $json", json.optBoolean("ok", false))
        assertEquals("clipboard_read", json.optString("action"))
        assertEquals("copiado", json.optString("text"))
    }
}

/**
 * Robolectric coverage for device-control concurrency safety and Tier 2 target
 * revalidation across interactive approval windows.
 */
@Suppress("DEPRECATION")
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37])
class DeviceControlConcurrencyAndStaleTargetTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var service: DeviceControlAccessibilityService
    private lateinit var prefs: AppPrefs
    private lateinit var auditLog: AuditLogStore
    private lateinit var approvalHost: DeviceControlApprovalHost
    private var approvalBehavior: (String) -> Unit = {}
    private val promptCount = AtomicInteger(0)
    private val promptRequestIds = CopyOnWriteArrayList<String>()
    private val feedbackMessages = CopyOnWriteArrayList<String>()
    private val typeActionCount = AtomicInteger(0)
    private val clickActionCount = AtomicInteger(0)

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        DeviceControlBridge.cancelAllPendingApprovals()
        DeviceControlBridge.gate.disarm()
        service = Robolectric.setupService(DeviceControlAccessibilityService::class.java)
        DeviceControlBridge.accessibilityService = service
        val prefsDir = File(tempFolder.root, "prefs").apply {
            assertTrue(mkdirs() || isDirectory)
        }
        prefs = AppPrefs(prefsDir)
        auditLog = AuditLogStore(File(tempFolder.root, AuditLogStore.AUDIT_FILE_NAME))
        promptCount.set(0)
        promptRequestIds.clear()
        feedbackMessages.clear()
        typeActionCount.set(0)
        clickActionCount.set(0)
        approvalBehavior = { requestId ->
            DeviceControlBridge.resolveApproval(requestId, approved = true, grantSession = false)
        }
        approvalHost = object : DeviceControlApprovalHost {
            override fun showTier2Approval(requestId: String, summary: String) {
                promptCount.incrementAndGet()
                promptRequestIds.add(requestId)
                approvalBehavior.invoke(requestId)
            }

            override fun cancelTier2Approval(requestId: String) = Unit

            override fun showFeedbackNotification(
                title: String,
                message: String,
                returnToPackage: String,
                notificationId: Int,
            ) {
                feedbackMessages.add("$title|$message|$returnToPackage|$notificationId")
            }
        }
        DeviceControlBridge.gate.arm(
            ttlSeconds = 300,
            requireConfirmTier2 = true,
            disarmOnLock = true,
        )
    }

    @After
    fun tearDown() {
        try {
            if (::auditLog.isInitialized) {
                runCatching { auditLog.flush(5_000L) }
            }
        } finally {
            if (::service.isInitialized) {
                runCatching { service.clearNodeCache() }
            }
            DeviceControlBridge.gate.disarm()
            DeviceControlBridge.cancelAllPendingApprovals()
            DeviceControlBridge.accessibilityService = null
        }
    }

    @Suppress("DEPRECATION")
    private fun buildRoot(
        packageName: String,
        includeTarget: Boolean = true,
        includeButton: Boolean = true,
        targetViewId: String = "$packageName:id/message",
        targetBounds: Rect = Rect(10, 200, 300, 260),
    ): AccessibilityNodeInfo {
        val root = AccessibilityNodeInfo.obtain()
        root.packageName = packageName
        root.className = "android.widget.FrameLayout"
        root.setBoundsInScreen(Rect(0, 0, 320, 470))
        root.isVisibleToUser = true
        root.isEnabled = true
        val rootShadow = Shadows.shadowOf(root)
        if (includeTarget) {
            val edit = AccessibilityNodeInfo.obtain()
            edit.packageName = packageName
            edit.className = "android.widget.EditText"
            edit.viewIdResourceName = targetViewId
            edit.text = "Campo"
            edit.isEditable = true
            edit.isClickable = true
            edit.isEnabled = true
            edit.isVisibleToUser = true
            edit.addAction(AccessibilityNodeInfo.ACTION_SET_TEXT)
            edit.addAction(AccessibilityNodeInfo.ACTION_FOCUS)
            edit.setBoundsInScreen(Rect(targetBounds))
            Shadows.shadowOf(edit).setOnPerformActionListener { action, _ ->
                if (action == AccessibilityNodeInfo.ACTION_SET_TEXT) {
                    typeActionCount.incrementAndGet()
                    true
                } else {
                    action == AccessibilityNodeInfo.ACTION_FOCUS
                }
            }
            rootShadow.addChild(edit)
        }
        if (includeButton) {
            val button = AccessibilityNodeInfo.obtain()
            button.packageName = packageName
            button.className = "android.widget.Button"
            button.viewIdResourceName = "$packageName:id/send"
            button.text = "Enviar"
            button.isClickable = true
            button.isEnabled = true
            button.isVisibleToUser = true
            button.addAction(AccessibilityNodeInfo.ACTION_CLICK)
            button.setBoundsInScreen(Rect(10, 100, 300, 160))
            Shadows.shadowOf(button).setOnPerformActionListener { action, _ ->
                if (action == AccessibilityNodeInfo.ACTION_CLICK) {
                    clickActionCount.incrementAndGet()
                    true
                } else {
                    false
                }
            }
            rootShadow.addChild(button)
        }
        return root
    }

    private fun installRoot(root: AccessibilityNodeInfo) {
        Shadows.shadowOf(service).setRootInActiveWindow(root)
    }

    private fun buildRouter(): DeviceControlRouter = DeviceControlRouter(
        context = context,
        approvalHost = approvalHost,
        appPrefs = prefs,
        auditLog = auditLog,
    )

    private fun responseJson(response: RouterHttpResponse): JSONObject {
        assertNotNull("RouterHttpResponse body must not be null", response.body)
        return JSONObject(String(response.body, Charsets.UTF_8))
    }

    @Test
    fun `concurrent ui-tree click and type requests do not corrupt or race on nodeCache`() {
        val packageName = "com.example.chat"
        DeviceControlBridge.gate.arm(
            ttlSeconds = 300,
            requireConfirmTier2 = false,
            disarmOnLock = true,
        )
        installRoot(buildRoot(packageName))
        val router = buildRouter()
        val threadCount = 6
        val iterations = 6
        val startGate = CountDownLatch(1)
        val failures = CopyOnWriteArrayList<Throwable>()
        val unexpectedResponses = CopyOnWriteArrayList<String>()
        val pool = Executors.newFixedThreadPool(threadCount)
        try {
            val futures = (0 until threadCount).map { threadIndex ->
                pool.submit(
                    Runnable {
                        try {
                            startGate.await(10, TimeUnit.SECONDS)
                            repeat(iterations) { iteration ->
                                val requestKind = (threadIndex + iteration) % 4
                                val response = when (requestKind) {
                                    0, 3 -> router.handleRequest("GET", "/v1/ui-tree", null)
                                    1 -> router.handleRequest(
                                        "POST",
                                        "/v1/click",
                                        """{"view_id":":id/send"}""".toByteArray(Charsets.UTF_8),
                                    )
                                    else -> router.handleRequest(
                                        "POST",
                                        "/v1/type",
                                        """{"text":"ola $threadIndex-$iteration","view_id":":id/message"}"""
                                            .toByteArray(Charsets.UTF_8),
                                    )
                                }
                                if (response.statusCode != 200) {
                                    unexpectedResponses.add(
                                        "thread=$threadIndex iter=$iteration kind=$requestKind " +
                                            "status=${response.statusCode} " +
                                            "body=${String(response.body, Charsets.UTF_8)}",
                                    )
                                }
                            }
                        } catch (t: Throwable) {
                            failures.add(t)
                        }
                    },
                )
            }
            startGate.countDown()
            futures.forEach { it.get(60, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }

        assertTrue("Concurrent requests threw: $failures", failures.isEmpty())
        assertTrue(
            "Concurrent requests returned non-200: $unexpectedResponses",
            unexpectedResponses.isEmpty(),
        )
        assertEquals("No Tier 2 prompt should fire when confirmation is off", 0, promptCount.get())
        assertTrue("Concurrent workload must execute click actions", clickActionCount.get() > 0)
        assertTrue("Concurrent workload must execute type actions", typeActionCount.get() > 0)

        val treeResponse = router.handleRequest("GET", "/v1/ui-tree", null)
        assertEquals(200, treeResponse.statusCode)
        val treeJson = responseJson(treeResponse)
        val nodes = treeJson.getJSONArray("nodes")
        assertTrue("Expected at least two pruned nodes, got $nodes", nodes.length() >= 2)
        val generation = service.currentTreeGeneration()
        assertTrue("Tree generation must advance after captures", generation > 0L)
        for (index in 0 until nodes.length()) {
            val nodeId = nodes.getJSONObject(index).getString("id")
            val identity = service.cachedNodeIdentity(nodeId)
            assertNotNull("Node $nodeId must be cached after capture", identity)
            assertEquals(packageName, identity!!.packageName)
            assertEquals(generation, identity.treeGeneration)
            assertEquals(packageName, service.cachedNodePackage(nodeId))
            assertNotNull(service.cachedNodeBounds(nodeId))
        }
    }

    @Test
    fun `tier2 semantic type fails closed when target disappears during approval in same package`() {
        val packageName = "com.example.chat"
        installRoot(buildRoot(packageName, includeTarget = true, includeButton = false))
        val router = buildRouter()
        approvalBehavior = { requestId ->
            // Same package, but the authorized edit target disappeared during approval.
            installRoot(buildRoot(packageName, includeTarget = false, includeButton = true))
            DeviceControlBridge.resolveApproval(requestId, approved = true, grantSession = false)
        }

        val response = router.handleRequest(
            "POST",
            "/v1/type",
            """{"text":"segredo","view_id":":id/message"}""".toByteArray(Charsets.UTF_8),
        )

        assertEquals(409, response.statusCode)
        val json = responseJson(response)
        assertFalse("Stale target must return ok=false: $json", json.optBoolean("ok", true))
        assertEquals(DeviceControlRouter.CODE_STALE_TARGET, json.optString("code"))
        assertEquals(
            "O alvo mudou durante a aprovação; capture a tela novamente",
            json.optString("error"),
        )
        assertEquals(1, promptCount.get())
        assertEquals(1, promptRequestIds.size)
        assertEquals("Stale target must never deliver ACTION_SET_TEXT", 0, typeActionCount.get())
        assertNull("Stale target must clear node cache", service.cachedNodePackage("#1"))
        assertTrue("Stale target must not emit done feedback", feedbackMessages.isEmpty())
        val audit = auditLog.readRecent(5).firstOrNull {
            it.method == "POST" && it.path == "/v1/type"
        }
        assertNotNull("Stale target must be audited", audit)
        assertEquals(AuditOutcome.ERROR, audit!!.outcome)
        assertEquals(packageName, audit.targetPackage)
    }

    @Test
    fun `tier2 semantic type fails closed when target view id and bounds change during approval in same package`() {
        val packageName = "com.example.chat"
        installRoot(buildRoot(packageName, includeTarget = true, includeButton = false))
        val router = buildRouter()
        approvalBehavior = { requestId ->
            // Same package and still matches the ":id/message" selector suffix, but its
            // identity (view id + bounds) changed during the approval window.
            installRoot(
                buildRoot(
                    packageName = packageName,
                    includeTarget = true,
                    includeButton = false,
                    targetViewId = "com.other.pkg:id/message",
                    targetBounds = Rect(20, 240, 280, 300),
                ),
            )
            DeviceControlBridge.resolveApproval(requestId, approved = true, grantSession = false)
        }

        val response = router.handleRequest(
            "POST",
            "/v1/type",
            """{"text":"segredo","view_id":":id/message"}""".toByteArray(Charsets.UTF_8),
        )

        assertEquals(409, response.statusCode)
        val json = responseJson(response)
        assertFalse("Changed target must return ok=false: $json", json.optBoolean("ok", true))
        assertEquals(DeviceControlRouter.CODE_STALE_TARGET, json.optString("code"))
        assertEquals(
            "O alvo mudou durante a aprovação; capture a tela novamente",
            json.optString("error"),
        )
        assertEquals(1, promptCount.get())
        assertEquals("Changed target must never deliver ACTION_SET_TEXT", 0, typeActionCount.get())
        assertNull("Stale target must clear node cache", service.cachedNodePackage("#1"))
        val audit = auditLog.readRecent(5).firstOrNull {
            it.method == "POST" && it.path == "/v1/type"
        }
        assertNotNull("Stale target must be audited", audit)
        assertEquals(AuditOutcome.ERROR, audit!!.outcome)
        assertEquals(packageName, audit.targetPackage)
    }

    @Test
    fun `tier2 semantic type succeeds when target stays identical during approval`() {
        val packageName = "com.example.chat"
        installRoot(buildRoot(packageName, includeTarget = true, includeButton = false))
        val router = buildRouter()
        approvalBehavior = { requestId ->
            // Screen stays untouched during approval; the same target must be re-verified.
            DeviceControlBridge.resolveApproval(requestId, approved = true, grantSession = false)
        }

        val response = router.handleRequest(
            "POST",
            "/v1/type",
            """{"text":"ola","view_id":":id/message"}""".toByteArray(Charsets.UTF_8),
        )

        assertEquals(200, response.statusCode)
        val json = responseJson(response)
        assertTrue("Identical target must succeed: $json", json.optBoolean("ok", false))
        assertEquals("type", json.optString("action"))
        assertEquals(3, json.optInt("typed_chars"))
        val typedNodeId = json.optString("node_id")
        assertTrue("Response must include typed node id: $json", typedNodeId.isNotBlank())
        assertNotNull("Typed node must remain cached", service.cachedNodeIdentity(typedNodeId))
        assertEquals(1, promptCount.get())
        assertEquals("Identical target must deliver ACTION_SET_TEXT once", 1, typeActionCount.get())
        val audit = auditLog.readRecent(5).firstOrNull {
            it.method == "POST" && it.path == "/v1/type"
        }
        assertNotNull("Successful type must be audited", audit)
        assertEquals(AuditOutcome.OK, audit!!.outcome)
        assertEquals(packageName, audit.targetPackage)
    }

    @Test
    fun `tier2 explicit node id type fails closed when target identity changes during approval`() {
        val packageName = "com.example.chat"
        installRoot(buildRoot(packageName, includeTarget = true, includeButton = false))
        val router = buildRouter()

        val treeResponse = router.handleRequest("GET", "/v1/ui-tree", null)
        assertEquals(200, treeResponse.statusCode)
        val nodeId = responseJson(treeResponse)
            .getJSONArray("nodes")
            .getJSONObject(0)
            .getString("id")
        assertNotNull(service.cachedNodeIdentity(nodeId))

        approvalBehavior = { requestId ->
            installRoot(
                buildRoot(
                    packageName = packageName,
                    includeTarget = true,
                    includeButton = false,
                    targetViewId = "com.example.chat:id/renamed",
                    targetBounds = Rect(30, 260, 270, 320),
                ),
            )
            DeviceControlBridge.resolveApproval(requestId, approved = true, grantSession = false)
        }

        val response = router.handleRequest(
            "POST",
            "/v1/type",
            """{"node_id":"$nodeId","text":"ola"}""".toByteArray(Charsets.UTF_8),
        )

        assertEquals(409, response.statusCode)
        val json = responseJson(response)
        assertFalse("Changed explicit target must fail closed: $json", json.optBoolean("ok", true))
        assertEquals(DeviceControlRouter.CODE_STALE_TARGET, json.optString("code"))
        assertEquals(
            "O alvo mudou durante a aprovação; capture a tela novamente",
            json.optString("error"),
        )
        assertEquals(1, promptCount.get())
        assertEquals("Changed explicit target must never deliver ACTION_SET_TEXT", 0, typeActionCount.get())
        assertNull("Stale target must clear node cache", service.cachedNodePackage(nodeId))
    }

    @Test
    fun `status request does not deadlock while tier2 type awaits user approval`() {
        val packageName = "com.example.chat"
        installRoot(buildRoot(packageName, includeTarget = true, includeButton = false))
        val router = buildRouter()
        val promptShown = CountDownLatch(1)
        val releaseApproval = CountDownLatch(1)
        approvalBehavior = { requestId ->
            promptShown.countDown()
            Executors.newSingleThreadExecutor().apply {
                execute {
                    try {
                        releaseApproval.await(10, TimeUnit.SECONDS)
                        DeviceControlBridge.resolveApproval(requestId, approved = true, grantSession = false)
                    } finally {
                        shutdown()
                    }
                }
            }
        }
        val pool = Executors.newSingleThreadExecutor()
        try {
            val typeFuture = pool.submit(
                Callable {
                    router.handleRequest(
                        "POST",
                        "/v1/type",
                        """{"text":"ola","view_id":":id/message"}""".toByteArray(Charsets.UTF_8),
                    )
                },
            )
            assertTrue("Tier 2 approval prompt must appear", promptShown.await(10, TimeUnit.SECONDS))
            val statusResponse = router.handleRequest("GET", "/v1/status", null)
            assertEquals(200, statusResponse.statusCode)
            assertTrue(responseJson(statusResponse).optBoolean("pending_approval", false))

            releaseApproval.countDown()
            val typeResponse = typeFuture.get(10, TimeUnit.SECONDS)
            assertEquals(200, typeResponse.statusCode)
            assertEquals(1, typeActionCount.get())
        } finally {
            releaseApproval.countDown()
            pool.shutdownNow()
        }
    }
}
