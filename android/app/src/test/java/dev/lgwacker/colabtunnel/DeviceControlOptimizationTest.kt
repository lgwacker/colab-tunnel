package dev.lgwacker.colabtunnel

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
import dev.lgwacker.colabtunnel.devicecontrol.PrunedUiNode
import dev.lgwacker.colabtunnel.devicecontrol.PrunedUiTree
import dev.lgwacker.colabtunnel.devicecontrol.RouterHttpResponse
import dev.lgwacker.colabtunnel.devicecontrol.VisibleWindowSummary
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.AppPrefsSnapshot
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Pure-JVM coverage for the device-control optimization primitives:
 * inspection-scope predicates, precomputed Settings keyword boundaries,
 * AppPrefs stat-based caching, async AuditLogStore + flush guarantees and
 * PrunedUiTree.toJsonObject parity.
 */
class DeviceControlOptimizationTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // --- DeviceControlGate: inspection scope predicates ---------------------

    @Test
    fun `requiresContentInspection and requiresHeaderInspection match only settings and systemui`() {
        val contentInspected = listOf(
            "com.android.settings",
            "COM.ANDROID.SETTINGS",
            "  com.android.settings  ",
            "com.android.systemui",
            "COM.ANDROID.SYSTEMUI",
        )
        for (pkg in contentInspected) {
            assertTrue(
                "requiresContentInspection($pkg) must be true",
                DeviceControlGate.requiresContentInspection(pkg),
            )
        }
        for (pkg in listOf("com.whatsapp", "com.t3tools.t3code", "com.nu.production", null, "", "   ")) {
            assertFalse(
                "requiresContentInspection($pkg) must be false",
                DeviceControlGate.requiresContentInspection(pkg),
            )
        }

        val headerInspected = listOf(
            "com.android.settings",
            "COM.ANDROID.SETTINGS",
            "  com.android.settings  ",
        )
        for (pkg in headerInspected) {
            assertTrue(
                "requiresHeaderInspection($pkg) must be true",
                DeviceControlGate.requiresHeaderInspection(pkg),
            )
        }
        for (pkg in listOf(
            "com.android.systemui",
            "COM.ANDROID.SYSTEMUI",
            "com.whatsapp",
            "com.t3tools.t3code",
            "com.nu.production",
            null,
            "",
            "   ",
        )) {
            assertFalse(
                "requiresHeaderInspection($pkg) must be false",
                DeviceControlGate.requiresHeaderInspection(pkg),
            )
        }
    }

    // --- DeviceControlGate: precomputed keywords & word boundaries ----------

    @Test
    fun `all precomputed sensitive settings keywords are blocked in titles and headers`() {
        val gate = DeviceControlGate { 0L }
        val settings = DeviceControlGate.SETTINGS_PACKAGE
        val sensitiveKeywords = listOf(
            "biometric",
            "biometria",
            "fingerprint",
            "impressão digital",
            "face unlock",
            "reconhecimento facial",
            "iris",
            "accessibility",
            "acessibilidade",
            "device admin",
            "administrador do dispositivo",
            "device administrator",
            "password",
            "senha",
            "passcode",
            "passkey",
            "chave de acesso",
            "screen lock",
            "bloqueio de tela",
            "lock screen",
            "tela de bloqueio",
            "pattern lock",
            "padrão de desbloqueio",
            "autofill",
            "preenchimento automático",
            "privacy",
            "privacidade",
            "restricted settings",
            "configurações restritas",
            "security",
            "segurança",
            "encryption",
            "criptografia",
            "credential",
            "credencial",
            "smart lock",
            "trust agents",
            "find my device",
            "localizar meu dispositivo",
            "unknown sources",
            "fontes desconhecidas",
            "install unknown apps",
            "instalar apps desconhecidos",
            "usage access",
            "acesso a uso",
            "two-factor",
            "2fa",
            "verificação em duas etapas",
            "sim lock",
            "bloqueio de sim",
            "pin",
            "puk",
            "otp",
        )

        for (keyword in sensitiveKeywords) {
            val titleResult = gate.checkSensitiveSettingsScreen(
                packageName = settings,
                windowTitle = keyword,
            )
            assertTrue("sensitive title '$keyword' must be blocked", titleResult.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, titleResult.code)

            val headerResult = gate.checkSensitiveSettingsScreen(
                packageName = settings,
                windowTitle = "Settings",
                headerTexts = listOf(keyword),
                headerViewIds = emptyList(),
            )
            assertTrue("sensitive header '$keyword' must be blocked", headerResult.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, headerResult.code)
        }
    }

    @Test
    fun `short keywords match standalone words and do not false positive inside longer words`() {
        val gate = DeviceControlGate { 0L }
        val settings = DeviceControlGate.SETTINGS_PACKAGE

        val standaloneMatches = listOf(
            "PIN",
            "pin",
            "Digite o PIN:",
            "OTP: 123456",
            "Código OTP.",
            "2FA",
            "Ativar 2FA,",
            "(PUK)",
            "Código PUK",
            "Iris",
            "Íris",
            "iris!",
        )
        for (text in standaloneMatches) {
            val header = gate.checkSensitiveSettingsScreen(
                packageName = settings,
                windowTitle = "Settings",
                headerTexts = listOf(text),
                headerViewIds = emptyList(),
            )
            assertTrue("standalone short keyword '$text' must be blocked in header", header.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, header.code)

            val title = gate.checkSensitiveSettingsScreen(
                packageName = settings,
                windowTitle = text,
                headerTexts = emptyList(),
                headerViewIds = emptyList(),
            )
            assertTrue("standalone short keyword '$text' must be blocked in title", title.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, title.code)
        }

        val benignTexts = listOf(
            "Spinning",
            "Pinning",
            "Setup",
            "Optics",
            "Fiber optics",
            "Shipping",
            "Shopping",
            "Display",
            "Dark theme",
            "Wi-Fi",
        )
        for (text in benignTexts) {
            val header = gate.checkSensitiveSettingsScreen(
                packageName = settings,
                windowTitle = "Settings",
                headerTexts = listOf(text),
                headerViewIds = emptyList(),
            )
            assertFalse("benign text '$text' must not be blocked in header", header.blocked)
            assertEquals("", header.code)

            val title = gate.checkSensitiveSettingsScreen(
                packageName = settings,
                windowTitle = text,
                headerTexts = emptyList(),
                headerViewIds = emptyList(),
            )
            assertFalse("benign title '$text' must not be blocked", title.blocked)
            assertEquals("", title.code)
        }

        val blockedViewId = gate.checkSensitiveSettingsScreen(
            packageName = settings,
            windowTitle = "Settings",
            headerTexts = emptyList(),
            headerViewIds = listOf("com.android.settings:id/pin_settings"),
        )
        assertTrue("standalone 'pin' token in view id must be blocked", blockedViewId.blocked)

        val benignViewId = gate.checkSensitiveSettingsScreen(
            packageName = settings,
            windowTitle = "Settings",
            headerTexts = emptyList(),
            headerViewIds = listOf("com.android.settings:id/spinning_progress"),
        )
        assertFalse("'spinning' in view id must not trigger the short 'pin' keyword", benignViewId.blocked)
    }

    // --- AppPrefs: stat-based cache -----------------------------------------

    private fun writeWithFixedStat(file: File, content: String, lastModifiedMs: Long) {
        file.writeText(content, Charsets.UTF_8)
        assertTrue(
            "Could not set fixed lastModified on ${file.absolutePath}",
            file.setLastModified(lastModifiedMs),
        )
        assertEquals(content.toByteArray(Charsets.UTF_8).size.toLong(), file.length())
    }

    @Test
    fun `AppPrefs cache serves repeated reads refreshes on update and observes external writes`() {
        val dir = File(tempFolder.root, "prefs-cache").apply {
            assertTrue(mkdirs() || isDirectory)
        }
        val dataFile = File(dir, "app_prefs.json")
        val fixedMtimeMs = 1_700_000_000_000L
        val initialJson = JSONObject().apply {
            put("auto_start_on_boot", true)
            put("explicitly_stopped", false)
            put("device_control_enabled", true)
            put("device_control_ttl_minutes", 15)
            put("device_control_require_confirm_tier2", true)
            put("device_control_disarm_on_lock", true)
            put("device_control_launch_in_popup", true)
            put("device_control_custom_blocked_packages", JSONArray().put("com.bank"))
        }.toString()
        writeWithFixedStat(dataFile, initialJson, fixedMtimeMs)

        val prefs = AppPrefs(dir)
        val first = prefs.read()
        assertTrue(first.deviceControlEnabled)
        assertEquals(15, first.deviceControlTtlMinutes)
        assertEquals(listOf("com.bank"), first.deviceControlCustomBlockedPackages)

        // Same byte length and identical stat attributes: the cached snapshot is served.
        val sameSizeDifferent = initialJson.replace(
            "\"device_control_ttl_minutes\":15",
            "\"device_control_ttl_minutes\":30",
        )
        assertEquals(initialJson.toByteArray(Charsets.UTF_8).size, sameSizeDifferent.toByteArray(Charsets.UTF_8).size)
        assertTrue(sameSizeDifferent != initialJson)
        writeWithFixedStat(dataFile, sameSizeDifferent, fixedMtimeMs)
        assertEquals(
            "same-stat external rewrite must be served from the AppPrefs cache",
            15,
            prefs.read().deviceControlTtlMinutes,
        )

        // invalidateCache() forces the next read to observe the same-stat rewrite.
        prefs.invalidateCache()
        assertEquals(30, prefs.read().deviceControlTtlMinutes)

        // update() flows through the cache and refreshes it immediately.
        val updated = prefs.update {
            it.copy(deviceControlEnabled = false, deviceControlTtlMinutes = 5)
        }
        assertFalse(updated.deviceControlEnabled)
        assertEquals(5, updated.deviceControlTtlMinutes)
        val afterUpdate = prefs.read()
        assertFalse(afterUpdate.deviceControlEnabled)
        assertEquals(5, afterUpdate.deviceControlTtlMinutes)
        assertEquals(listOf("com.bank"), afterUpdate.deviceControlCustomBlockedPackages)

        // External write from a second AppPrefs(dir) instance with different size/content.
        val second = AppPrefs(dir)
        second.setDeviceControlTtlMinutes(30)
        second.setDeviceControlCustomBlockedPackages(listOf("com.bank", "com.other.wallet"))
        val afterExternal = prefs.read()
        assertEquals(30, afterExternal.deviceControlTtlMinutes)
        assertEquals(listOf("com.bank", "com.other.wallet"), afterExternal.deviceControlCustomBlockedPackages)
    }

    @Test
    fun `AppPrefs corrupt json returns defaults and is never cached`() {
        val dir = File(tempFolder.root, "prefs-corrupt").apply {
            assertTrue(mkdirs() || isDirectory)
        }
        val dataFile = File(dir, "app_prefs.json")
        val fixedMtimeMs = 1_700_000_000_000L
        val prefs = AppPrefs(dir)

        // Prime the cache with a valid non-default snapshot so stale-cache bugs are observable.
        prefs.setDeviceControlEnabled(true)
        prefs.setDeviceControlTtlMinutes(30)
        prefs.setDeviceControlCustomBlockedPackages(listOf("com.bank"))
        assertTrue(prefs.read().deviceControlEnabled)

        // Corrupt and valid payloads share both byte length and stat metadata.
        val corruptPayload = """{"device_control_enabled"::::}}}"""
        val validPayload = """{"device_control_enabled":true }"""
        assertEquals(corruptPayload.length, validPayload.length)
        writeWithFixedStat(dataFile, corruptPayload, fixedMtimeMs)

        val corruptRead = prefs.read()
        assertEquals("corrupt JSON must fail closed to defaults", AppPrefsSnapshot(), corruptRead)
        assertFalse(corruptRead.deviceControlEnabled)
        assertEquals(15, corruptRead.deviceControlTtlMinutes)
        assertTrue(corruptRead.deviceControlCustomBlockedPackages.isEmpty())

        // Same size + same mtime as the corrupt payload: if corrupt defaults had been
        // cached, this read would still return defaults. Valid JSON must be parsed instead.
        writeWithFixedStat(dataFile, validPayload, fixedMtimeMs)
        assertTrue(
            "valid JSON restored with the same stat as the corrupt file must not be masked by a cached default",
            prefs.read().deviceControlEnabled,
        )

        // The restored valid snapshot is now cached normally.
        val sameSizeFalse = validPayload.replace("true ", "false")
        assertEquals(validPayload.length, sameSizeFalse.length)
        writeWithFixedStat(dataFile, sameSizeFalse, fixedMtimeMs)
        assertTrue(
            "valid snapshot restored above must be served from cache for a same-stat rewrite",
            prefs.read().deviceControlEnabled,
        )
        prefs.invalidateCache()
        assertFalse(prefs.read().deviceControlEnabled)
    }

    // --- AuditLogStore: async append + flush --------------------------------

    private fun burstEntry(index: Int): AuditEntry = AuditEntry(
        timestampUnix = 2_000L + index,
        method = "POST",
        path = "/v1/click",
        targetPackage = "com.example.pkg$index",
        summary = "burst $index",
        outcome = AuditOutcome.OK,
    )

    @Test
    fun `AuditLogStore async append burst persists all 50 entries in exact order and flush leaves no tmp`() {
        val dir = File(tempFolder.root, "audit-async").apply {
            assertTrue(mkdirs() || isDirectory)
        }
        val fileName = "async_audit.json"
        val file = File(dir, fileName)
        val store = AuditLogStore(file)
        try {
            val expected = (0 until 50).map { index -> burstEntry(index) }
            expected.forEach { entry -> store.append(entry) }

            assertTrue("flush(5_000L) must persist the async burst", store.flush(5_000L))
            assertFalse("flush must leave no .tmp file", File(dir, "$fileName.tmp").exists())

            // Prove flush wrote to disk before any readAll() call.
            val raw = JSONObject(file.readText(Charsets.UTF_8))
            assertEquals(1, raw.getInt("version"))
            assertEquals(50, raw.getJSONArray("entries").length())

            assertEquals(expected, store.readAll())
            assertEquals(expected.asReversed().take(5), store.readRecent(5))
            assertEquals(expected, AuditLogStore(file).readAll())
            assertFalse("reads must leave no .tmp file", File(dir, "$fileName.tmp").exists())
        } finally {
            store.flush(5_000L)
        }
    }

    @Test
    fun `AuditLogStore readAll and readRecent flush pending async appends`() {
        val dir = File(tempFolder.root, "audit-read-flush").apply {
            assertTrue(mkdirs() || isDirectory)
        }
        val fileName = "read_flush_audit.json"
        val file = File(dir, fileName)
        val store = AuditLogStore(file)
        try {
            val firstThree = (1..3).map { index ->
                AuditEntry(
                    timestampUnix = 3_000L + index,
                    method = "GET",
                    path = "/v1/status",
                    targetPackage = "",
                    summary = "entry $index",
                    outcome = AuditOutcome.OK,
                )
            }
            firstThree.forEach { entry -> store.append(entry) }
            assertEquals(firstThree, store.readAll())

            val nextThree = (4..6).map { index ->
                AuditEntry(
                    timestampUnix = 3_000L + index,
                    method = "GET",
                    path = "/v1/status",
                    targetPackage = "",
                    summary = "entry $index",
                    outcome = AuditOutcome.OK,
                )
            }
            nextThree.forEach { entry -> store.append(entry) }
            assertEquals(
                listOf("entry 6", "entry 5"),
                store.readRecent(2).map { it.summary },
            )
            assertEquals(firstThree + nextThree, AuditLogStore(file).readAll())
            assertFalse(File(dir, "$fileName.tmp").exists())
            assertTrue(store.flush())
        } finally {
            store.flush(5_000L)
        }
    }

    // --- PrunedUiTree.toJsonObject parity -----------------------------------

    @Test
    fun `PrunedUiTree toJsonObject equals JSONObject parsed from toJson`() {
        val trees = listOf(
            PrunedUiTree(
                packageName = "com.example.app",
                windowTitle = "Tela \"principal\"\nlinha",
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
                    PrunedUiNode(
                        id = "#2",
                        text = "<redacted>",
                        bounds = listOf(10, 100, 200, 200),
                        editable = true,
                    ),
                ),
                truncated = true,
                windows = listOf(
                    VisibleWindowSummary(
                        packageName = "com.example.app",
                        bounds = listOf(0, 0, 1080, 2400),
                        focused = true,
                        active = true,
                        title = "Principal",
                    ),
                ),
                headerTexts = listOf("Principal"),
                headerViewIds = listOf("com.example.app:id/toolbar"),
            ),
            PrunedUiTree(
                packageName = "com.example.empty",
                windowTitle = "",
                nodes = emptyList(),
            ),
        )

        for (tree in trees) {
            val fromString = JSONObject(tree.toJson())
            val fromObject = tree.toJsonObject()
            assertEquals("toJsonObject must match JSONObject(toJson())", fromString.toString(), fromObject.toString())
            assertEquals(tree.packageName, fromObject.getString("package"))
            assertEquals(tree.windowTitle, fromObject.getString("window_title"))
            assertEquals(tree.nodes.size, fromObject.getInt("node_count"))
            assertEquals(tree.truncated, fromObject.getBoolean("truncated"))
            assertEquals(tree.nodes.size, fromObject.getJSONArray("nodes").length())
            assertEquals(tree.windows.size, fromObject.getJSONArray("windows").length())
        }
    }
}

/**
 * Robolectric router coverage for the optimization contract: wait_ms validation,
 * scroll_until batch validation/Tier 3 enforcement, sleep(0)+done batch output
 * and cached-prefs/async-audit GET /v1/status.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37])
class DeviceControlOptimizationRouterTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private data class FeedbackNotificationCall(
        val title: String,
        val message: String,
        val returnToPackage: String,
        val notificationId: Int,
    )

    private lateinit var context: Context
    private lateinit var accessibilityService: DeviceControlAccessibilityService
    private lateinit var prefs: AppPrefs
    private lateinit var auditLog: AuditLogStore
    private lateinit var approvalHost: DeviceControlApprovalHost
    private val feedbackCalls = CopyOnWriteArrayList<FeedbackNotificationCall>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        DeviceControlBridge.cancelAllPendingApprovals()
        DeviceControlBridge.gate.disarm()
        accessibilityService = Robolectric.setupService(DeviceControlAccessibilityService::class.java)
        DeviceControlBridge.accessibilityService = accessibilityService
        val prefsDir = File(tempFolder.root, "prefs").apply {
            assertTrue(mkdirs() || isDirectory)
        }
        prefs = AppPrefs(prefsDir)
        val auditDir = File(tempFolder.root, "audit").apply {
            assertTrue(mkdirs() || isDirectory)
        }
        auditLog = AuditLogStore(File(auditDir, AuditLogStore.AUDIT_FILE_NAME))
        feedbackCalls.clear()
        approvalHost = object : DeviceControlApprovalHost {
            override fun showTier2Approval(requestId: String, summary: String) = Unit

            override fun cancelTier2Approval(requestId: String) = Unit

            override fun showFeedbackNotification(
                title: String,
                message: String,
                returnToPackage: String,
                notificationId: Int,
            ) {
                feedbackCalls.add(
                    FeedbackNotificationCall(
                        title = title,
                        message = message,
                        returnToPackage = returnToPackage,
                        notificationId = notificationId,
                    ),
                )
            }
        }
        DeviceControlBridge.gate.arm(
            ttlSeconds = 300,
            requireConfirmTier2 = false,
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
            DeviceControlBridge.gate.disarm()
            DeviceControlBridge.cancelAllPendingApprovals()
            DeviceControlBridge.accessibilityService = null
        }
    }

    @Suppress("DEPRECATION")
    private fun installRootInActiveWindow(packageName: String) {
        val root = AccessibilityNodeInfo.obtain()
        root.packageName = packageName
        root.className = "android.widget.FrameLayout"
        root.setBoundsInScreen(Rect(0, 0, 1080, 2400))
        Shadows.shadowOf(accessibilityService).setRootInActiveWindow(root)
    }

    private fun buildRouter(windowPackage: String = "com.example.chat"): DeviceControlRouter =
        DeviceControlRouter(
            context = context,
            approvalHost = approvalHost,
            appPrefs = prefs,
            auditLog = auditLog,
            windowInspector = { _ ->
                ActiveWindowSnapshot(
                    packageName = windowPackage,
                    windowTitle = "Tela de teste",
                    nodeTexts = listOf("Olá"),
                    viewIds = emptyList(),
                )
            },
        )

    private fun responseJson(response: RouterHttpResponse): JSONObject {
        assertNotNull("RouterHttpResponse body must not be null", response.body)
        return JSONObject(String(response.body, Charsets.UTF_8))
    }

    private fun assertBadRequest(response: RouterHttpResponse) {
        assertEquals(400, response.statusCode)
        val json = responseJson(response)
        assertFalse("400 response must have ok=false: $json", json.optBoolean("ok", true))
        assertEquals(DeviceControlRouter.CODE_BAD_REQUEST, json.optString("code"))
        assertTrue("400 response must include an error message: $json", json.optString("error").isNotBlank())
    }

    private fun assertScrollUntilBadRequest(response: RouterHttpResponse) {
        assertBadRequest(response)
        val json = responseJson(response)
        val results = json.optJSONArray("results") ?: return
        assertEquals(1, results.length())
        val step = results.getJSONObject(0)
        assertEquals(0, step.optInt("index", -1))
        assertEquals("scroll_until", step.optString("action"))
        assertFalse("rejected scroll_until step must have ok=false: $step", step.optBoolean("ok", true))
        assertEquals(400, step.optInt("status", -1))
        val stepResult = step.getJSONObject("result")
        assertFalse(stepResult.optBoolean("ok", true))
        assertEquals(DeviceControlRouter.CODE_BAD_REQUEST, stepResult.optString("code"))
        assertEquals(0, json.optInt("failed_step", -1))
        assertEquals(0, json.optInt("completed_steps", -1))
        assertEquals(1, json.optInt("total_steps", -1))
    }

    @Test
    fun `click rejects negative wait_ms with bad request`() {
        val router = buildRouter()
        val response = router.handleRequest(
            "POST",
            "/v1/click",
            """{"x":120,"y":240,"wait_ms":-1}""".toByteArray(Charsets.UTF_8),
        )
        assertBadRequest(response)
        assertTrue("rejected click must not emit feedback notifications", feedbackCalls.isEmpty())
        val audit = auditLog.readRecent(5).firstOrNull { it.method == "POST" && it.path == "/v1/click" }
        assertNotNull("rejected click must still be audited", audit)
        assertEquals(AuditOutcome.ERROR, audit!!.outcome)
    }

    @Test
    fun `type rejects negative wait_ms with bad request`() {
        val router = buildRouter()
        val response = router.handleRequest(
            "POST",
            "/v1/type",
            """{"text":"hello","wait_ms":-25}""".toByteArray(Charsets.UTF_8),
        )
        assertBadRequest(response)
        val audit = auditLog.readRecent(5).firstOrNull { it.method == "POST" && it.path == "/v1/type" }
        assertNotNull("rejected type must still be audited", audit)
        assertEquals(AuditOutcome.ERROR, audit!!.outcome)
    }

    @Test
    fun `batch scroll_until rejects missing semantic selector with bad request`() {
        val router = buildRouter()
        val payload = JSONObject().apply {
            put(
                "steps",
                JSONArray().apply {
                    put(
                        JSONObject().apply {
                            put("action", "scroll_until")
                            put("direction", "down")
                            put("max_scrolls", 5)
                            put("settle_ms", 100)
                            put("click_when_found", false)
                        },
                    )
                },
            )
            put("return_ui_tree", false)
        }
        val response = router.handleRequest(
            "POST",
            "/v1/batch",
            payload.toString().toByteArray(Charsets.UTF_8),
        )
        assertScrollUntilBadRequest(response)
    }

    @Test
    fun `batch scroll_until rejects invalid direction with bad request`() {
        val router = buildRouter()
        val payload = JSONObject().apply {
            put(
                "steps",
                JSONArray().apply {
                    put(
                        JSONObject().apply {
                            put("action", "scroll_until")
                            put("view_id", "com.example.app:id/list")
                            put("direction", "diagonal")
                            put("max_scrolls", 4)
                            put("settle_ms", 50)
                        },
                    )
                },
            )
            put("return_ui_tree", false)
        }
        val response = router.handleRequest(
            "POST",
            "/v1/batch",
            payload.toString().toByteArray(Charsets.UTF_8),
        )
        assertScrollUntilBadRequest(response)
    }

    @Test
    fun `batch scroll_until in blocked Tier 3 window returns 403 and audits BLOCKED_TIER3`() {
        val router = buildRouter(windowPackage = "com.nu.production")
        // Cover both window authorization paths (injected inspector and Robolectric root node).
        installRootInActiveWindow("com.nu.production")
        val payload = JSONObject().apply {
            put(
                "steps",
                JSONArray().apply {
                    put(
                        JSONObject().apply {
                            put("action", "scroll_until")
                            put("text", "Saldo disponível")
                            put("direction", "down")
                            put("max_scrolls", 3)
                            put("settle_ms", 50)
                            put("click_when_found", true)
                        },
                    )
                },
            )
            put("return_ui_tree", false)
        }
        val response = router.handleRequest(
            "POST",
            "/v1/batch",
            payload.toString().toByteArray(Charsets.UTF_8),
        )
        assertEquals(403, response.statusCode)
        val json = responseJson(response)
        assertFalse("blocked batch must return ok=false: $json", json.optBoolean("ok", true))
        val code = json.optString("code")
        assertTrue(
            "blocked Tier 3 batch must surface BLOCKED_SENSITIVE_APP or BLOCKED_TIER3, got '$code'",
            code == DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP || code == "BLOCKED_TIER3",
        )
        assertEquals(0, json.optInt("failed_step", -1))
        assertEquals(0, json.optInt("completed_steps", -1))
        assertEquals(1, json.optInt("total_steps", -1))
        val step = json.getJSONArray("results").getJSONObject(0)
        assertEquals("scroll_until", step.optString("action"))
        assertFalse("blocked scroll_until step must have ok=false: $step", step.optBoolean("ok", true))
        assertEquals(403, step.optInt("status", -1))

        val audit = auditLog.readRecent(5).firstOrNull { it.method == "POST" && it.path == "/v1/batch" }
        assertNotNull("blocked scroll_until batch must be audited", audit)
        assertEquals(AuditOutcome.BLOCKED_TIER3, audit!!.outcome)
        assertEquals("com.nu.production", audit.targetPackage)
        assertTrue(
            "blocked Tier 3 batch must emit a Tier 3 feedback notification",
            feedbackCalls.any { it.title.contains("Tier 3") },
        )
    }

    @Test
    fun `batch runs sleep zero and done steps with structured results and no ui tree`() {
        val router = buildRouter()
        val payload = JSONObject().apply {
            put(
                "steps",
                JSONArray().apply {
                    put(
                        JSONObject().apply {
                            put("action", "sleep")
                            put("ms", 0)
                        },
                    )
                    put(
                        JSONObject().apply {
                            put("action", "done")
                            put("message", "perf check done")
                            put("return_to_package", "com.t3tools.t3code")
                        },
                    )
                },
            )
            put("return_ui_tree", false)
        }
        val response = router.handleRequest(
            "POST",
            "/v1/batch",
            payload.toString().toByteArray(Charsets.UTF_8),
        )
        assertEquals(200, response.statusCode)
        val json = responseJson(response)
        assertTrue("valid batch must return ok=true: $json", json.optBoolean("ok", false))
        assertEquals(2, json.getInt("completed_steps"))
        assertEquals(2, json.getInt("total_steps"))
        assertFalse("successful batch must not report failed_step: $json", json.has("failed_step"))
        val results = json.getJSONArray("results")
        assertEquals(2, results.length())

        val sleepStep = results.getJSONObject(0)
        assertEquals(0, sleepStep.getInt("index"))
        assertEquals("sleep", sleepStep.getString("action"))
        assertTrue(sleepStep.getBoolean("ok"))
        assertEquals(200, sleepStep.getInt("status"))
        val sleepResult = sleepStep.getJSONObject("result")
        assertTrue(sleepResult.getBoolean("ok"))
        assertEquals("sleep", sleepResult.getString("action"))
        assertEquals(0, sleepResult.getInt("ms"))

        val doneStep = results.getJSONObject(1)
        assertEquals(1, doneStep.getInt("index"))
        assertEquals("done", doneStep.getString("action"))
        assertTrue(doneStep.getBoolean("ok"))
        assertEquals(200, doneStep.getInt("status"))
        val doneResult = doneStep.getJSONObject("result")
        assertTrue(doneResult.getBoolean("ok"))
        assertEquals("done", doneResult.getString("action"))
        assertEquals("perf check done", doneResult.getString("message"))
        assertEquals("com.t3tools.t3code", doneResult.getString("return_to_package"))

        assertFalse("return_ui_tree=false must omit ui_tree: $json", json.has("ui_tree"))
        assertEquals(1, feedbackCalls.size)
        assertEquals("perf check done", feedbackCalls.single().message)
        assertEquals("com.t3tools.t3code", feedbackCalls.single().returnToPackage)
        assertEquals(
            DeviceControlRouter.FEEDBACK_DONE_NOTIFICATION_ID,
            feedbackCalls.single().notificationId,
        )

        val audit = auditLog.readRecent(5).firstOrNull { it.method == "POST" && it.path == "/v1/batch" }
        assertNotNull("batch request must be audited", audit)
        assertEquals(AuditOutcome.OK, audit!!.outcome)
    }

    @Test
    fun `status returns expected fields with cached AppPrefs and async audit log`() {
        val router = buildRouter(windowPackage = "com.whatsapp")
        // Warm and populate the cached AppPrefs snapshot consumed by GET /v1/status.
        prefs.update {
            it.copy(
                deviceControlEnabled = true,
                deviceControlTtlMinutes = 30,
                deviceControlLaunchInPopup = false,
            )
        }
        val warm = prefs.read()
        assertTrue(warm.deviceControlEnabled)
        assertEquals(30, warm.deviceControlTtlMinutes)
        assertFalse(warm.deviceControlLaunchInPopup)

        val response = router.handleRequest("GET", "/v1/status", null)
        assertEquals(200, response.statusCode)
        val json = responseJson(response)
        assertTrue("GET /v1/status must return ok=true: $json", json.optBoolean("ok", false))
        assertTrue(json.getBoolean("armed"))
        assertTrue("remaining_seconds must be positive", json.getInt("remaining_seconds") > 0)
        assertEquals(300, json.getInt("ttl_seconds"))
        assertEquals(5, json.getInt("ttl_minutes"))
        assertFalse(json.getBoolean("require_confirm_tier2"))
        assertFalse(json.getBoolean("tier2_require_confirm"))
        assertTrue(json.getBoolean("disarm_on_lock"))
        assertTrue(json.getBoolean("accessibility_connected"))
        assertFalse(json.getBoolean("pending_approval"))
        val grants = json.getJSONArray("tier2_session_grants")
        assertEquals(0, grants.length())
        assertEquals("com.whatsapp", json.getString("foreground_package"))
        assertFalse(json.getBoolean("foreground_blocked"))
        assertEquals(android.os.Build.VERSION.SDK_INT, json.getInt("api_level"))
        assertEquals(android.os.Build.VERSION.SDK_INT, json.getInt("android_api_level"))
        assertTrue(json.has("android_release"))
        assertTrue(json.has("device_model"))
        assertTrue(json.has("manufacturer"))
        assertTrue(json.has("one_ui_version"))
        assertTrue("windows must be a JSONArray", json.opt("windows") is JSONArray)

        val audit = auditLog.readRecent(5).firstOrNull { it.method == "GET" && it.path == "/v1/status" }
        assertNotNull("GET /v1/status must be audited asynchronously", audit)
        assertEquals(AuditOutcome.OK, audit!!.outcome)
        assertEquals("com.whatsapp", audit.targetPackage)
    }
}
