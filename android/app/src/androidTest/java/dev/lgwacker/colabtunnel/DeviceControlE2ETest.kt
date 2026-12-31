package dev.lgwacker.colabtunnel

import android.Manifest
import android.app.UiAutomation
import android.content.ComponentName
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.Settings
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import dev.lgwacker.colabtunnel.devicecontrol.ActiveWindowSnapshot
import dev.lgwacker.colabtunnel.devicecontrol.AuditEntry
import dev.lgwacker.colabtunnel.devicecontrol.AuditLogStore
import dev.lgwacker.colabtunnel.devicecontrol.AuditOutcome
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlApprovalHost
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlBridge
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlGate
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlRouter
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlRuntimeMarker
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlTileService
import dev.lgwacker.colabtunnel.model.ChannelStatus
import dev.lgwacker.colabtunnel.model.DeviceControlUiState
import dev.lgwacker.colabtunnel.model.QuotaStatus
import dev.lgwacker.colabtunnel.model.QuotasSnapshot
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.ServiceQuota
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.mobile.DeviceControlHandler
import dev.lgwacker.colabtunnel.mobile.DeviceControlResponse
import dev.lgwacker.colabtunnel.mobile.Mobile
import dev.lgwacker.colabtunnel.mobile.StatusListener
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.BiometricAuthHelper
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.service.TunnelForegroundService
import dev.lgwacker.colabtunnel.service.TunnelServiceClient
import dev.lgwacker.colabtunnel.ui.DashboardScreen
import dev.lgwacker.colabtunnel.ui.theme.ColabTunnelTheme
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.net.ServerSocket
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList

private const val SCREENSHOT_DIR = "e2e-screenshots"
private const val PERSISTENT_SCREENSHOT_DIR = "/data/local/tmp/colabtunnel-e2e"
private const val MIN_SCREENSHOT_BYTES = 5_000L
private const val SCREENSHOT_SETTLE_MS = 400L
private const val SAMPLE_GRID_SIZE = 24
private const val BLACK_CHANNEL_THRESHOLD = 8

private const val ACCESSIBILITY_SERVICE_COMPONENT_FLAT =
    "dev.lgwacker.colabtunnel/dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService"
private const val ACCESSIBILITY_SERVICE_PACKAGE = "dev.lgwacker.colabtunnel"
private const val ACCESSIBILITY_SERVICE_CLASS_SUFFIX = "devicecontrol.DeviceControlAccessibilityService"

private data class FeedbackNotificationCall(
    val title: String,
    val message: String,
    val returnToPackage: String,
    val notificationId: Int,
)

@RunWith(AndroidJUnit4::class)
class DeviceControlE2ETest {

    @get:Rule(order = 0)
    val permissionRule: GrantPermissionRule =
        GrantPermissionRule.grant(Manifest.permission.POST_NOTIFICATIONS)

    @get:Rule(order = 1)
    val composeRule = createComposeRule()

    // ---------------------------------------------------------------------
    // 1) gomobile Phase 2A JNI: engine arming, status and device control handler
    // ---------------------------------------------------------------------

    @Test
    fun gomobilePhase2ADeviceControlJniWorksNatively() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext

        val expectedBody = """{"ok":true}""".toByteArray(Charsets.UTF_8)
        val response = DeviceControlResponse().apply {
            setStatusCode(200)
            setContentType("application/json")
            setBody(expectedBody)
        }
        assertEquals(200, response.getStatusCode())
        assertEquals("application/json", response.getContentType())
        assertArrayEquals(expectedBody, response.getBody())

        val forwardLocalPort = ServerSocket(0).use { it.localPort }
        val configJson = buildE2ePayloadJson(forwardLocalPort)
        val stateDir = File(context.cacheDir, "e2e-dc-state-${System.nanoTime()}")
        assertTrue(
            "Could not create engine state directory ${stateDir.absolutePath}",
            stateDir.mkdirs() || stateDir.isDirectory,
        )

        val observedStatuses = CopyOnWriteArrayList<String>()
        val listener = object : StatusListener {
            override fun onStatusChanged(statusJSON: String) {
                observedStatuses.add(statusJSON)
            }
        }
        val handler = object : DeviceControlHandler {
            override fun handleDeviceControl(
                method: String,
                path: String,
                body: ByteArray?,
            ): DeviceControlResponse = DeviceControlResponse().apply {
                setStatusCode(200)
                setContentType("application/json")
                setBody("""{"handler":true}""".toByteArray(Charsets.UTF_8))
            }
        }

        try {
            val engine = Mobile.newEngine(configJson, stateDir.absolutePath, listener)
            try {
                engine.setDeviceControlHandler(handler)

                val initialStatusJson = engine.getStatusJSON()
                val initialStatus = JSONObject(initialStatusJson)
                assertTrue(
                    "Initial status JSON must contain device_control_armed, got: $initialStatusJson",
                    initialStatus.has("device_control_armed"),
                )
                assertFalse(
                    "Engine must start disarmed, got: $initialStatusJson",
                    initialStatus.optBoolean("device_control_armed", true),
                )

                engine.setDeviceControlArmed(true)
                val armedStatusJson = engine.getStatusJSON()
                assertTrue(
                    "device_control_armed must be true after arming, got: $armedStatusJson",
                    JSONObject(armedStatusJson).optBoolean("device_control_armed", false),
                )

                val listenerDeadline = SystemClock.elapsedRealtime() + 3_000L
                var listenerSawArmed = false
                while (SystemClock.elapsedRealtime() < listenerDeadline) {
                    listenerSawArmed = observedStatuses.any { raw ->
                        runCatching {
                            JSONObject(raw).optBoolean("device_control_armed", false)
                        }.getOrDefault(false)
                    }
                    if (listenerSawArmed) break
                    Thread.sleep(50L)
                }
                assertTrue(
                    "StatusListener never observed device_control_armed=true within 3s; " +
                        "observed=${observedStatuses.toList()}",
                    listenerSawArmed,
                )

                engine.setDeviceControlArmed(false)
                engine.setDeviceControlHandler(null)
                val disarmedStatusJson = engine.getStatusJSON()
                assertFalse(
                    "device_control_armed must be false after disarming, got: $disarmedStatusJson",
                    JSONObject(disarmedStatusJson).optBoolean("device_control_armed", true),
                )
            } finally {
                engine.setDeviceControlArmed(false)
                engine.setDeviceControlHandler(null)
                engine.stop()
            }
        } finally {
            stateDir.deleteRecursively()
        }
    }

    private fun buildE2ePayloadJson(forwardLocalPort: Int): String =
        JSONObject().apply {
            put("version", 1)
            put("session_name", "e2e-dc")
            put(
                "ssh_private_key_pem",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nE2E-DUMMY-KEY\n-----END OPENSSH PRIVATE KEY-----",
            )
            put("ssh_public_key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE2EDUMMY e2e@colab-tunnel")
            put(
                "oauth",
                JSONObject().apply {
                    put("client_id", "e2e-client-id")
                    put("client_secret", "e2e-client-secret")
                    put("refresh_token", "e2e-refresh-token")
                },
            )
            put(
                "r2crypt",
                JSONObject().apply {
                    put("endpoint", "https://r2.e2e.invalid")
                    put("bucket", "e2e-bucket")
                    put("prefix", "e2e/prefix")
                    put("access_key_id", "e2e-access-key-id")
                    put("secret_access_key", "e2e-secret-access-key")
                    put("crypt_password", "e2e-crypt-password")
                    put("password_is_obscured", false)
                    put("filename_encryption", "standard")
                },
            )
            put(
                "forwards",
                JSONArray().apply {
                    put(
                        JSONObject().apply {
                            put("name", "t3")
                            put("enabled", true)
                            put("local_port", forwardLocalPort)
                            put("remote_host", "127.0.0.1")
                            put("remote_port", 49378)
                        },
                    )
                },
            )
            put("reverse_socks_port", 0)
            put("idle_timeout_seconds", 300)
        }.toString()

    // ---------------------------------------------------------------------
    // 2) Accessibility bind on Android 14 + zero-trust runtime enforcement
    // ---------------------------------------------------------------------

    @Test
    fun accessibilityServiceBindsAndDeviceControlRuntimeEnforcesZeroTrust() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        // Never call UiDevice.getInstance() here: it acquires UiAutomation with flags=0, which
        // suppresses (unbinds) all normal AccessibilityServices in Android 14.
        val uiAutomation = instrumentation.getUiAutomation(
            UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES,
        )
        val appPrefs = AppPrefs(context)
        val tempRoot = File(context.cacheDir, "e2e-dc-zero-trust-${System.nanoTime()}")
        val gate = DeviceControlBridge.gate

        try {
            val serviceLabel = context.getString(R.string.accessibility_service_label)
            var lastDumpsys = executeShell(uiAutomation, "dumpsys accessibility")
            if (!isDeviceControlServiceBound(lastDumpsys, serviceLabel)) {
                // am instrument force-stops :tunnel, so a service bound before the run is marked
                // as crashed by AccessibilityManagerService. Android 14 will not rebind it until
                // enabled_accessibility_services is toggled off and back on.
                executeShell(
                    uiAutomation,
                    "settings put secure enabled_accessibility_services \"\"",
                )
                Thread.sleep(300L)
                executeShell(
                    uiAutomation,
                    "settings put secure enabled_accessibility_services " +
                        ACCESSIBILITY_SERVICE_COMPONENT_FLAT,
                )
                executeShell(uiAutomation, "settings put secure accessibility_enabled 1")
            }

            val enableDeadline = SystemClock.elapsedRealtime() + 5_000L
            while (!BiometricAuthHelper.isAccessibilityServiceEnabled(context) &&
                SystemClock.elapsedRealtime() < enableDeadline
            ) {
                Thread.sleep(100L)
            }
            assertTrue(
                "DeviceControlAccessibilityService must be enabled in Android secure settings",
                BiometricAuthHelper.isAccessibilityServiceEnabled(context),
            )

            var bound = false
            val bindDeadline = SystemClock.elapsedRealtime() + 15_000L
            while (SystemClock.elapsedRealtime() < bindDeadline) {
                lastDumpsys = executeShell(uiAutomation, "dumpsys accessibility")
                if (isDeviceControlServiceBound(lastDumpsys, serviceLabel)) {
                    bound = true
                    break
                }
                Thread.sleep(250L)
            }
            assertTrue(
                "DeviceControlAccessibilityService was not observed as bound in dumpsys accessibility " +
                    "within 15s. Excerpt:\n${accessibilityDumpExcerpt(lastDumpsys)}",
                bound,
            )

            val tileInfo = context.packageManager.getServiceInfo(
                ComponentName(context, DeviceControlTileService::class.java),
                0,
            )
            assertEquals(
                "DeviceControlTileService must require BIND_QUICK_SETTINGS_TILE",
                Manifest.permission.BIND_QUICK_SETTINGS_TILE,
                tileInfo.permission,
            )

            appPrefs.setDeviceControlEnabled(true)
            appPrefs.setDeviceControlTtlMinutes(30)
            appPrefs.setDeviceControlCustomBlockedPackages(listOf("com.example.bank"))
            val freshPrefs = AppPrefs(context).read()
            assertTrue("deviceControlEnabled must persist across AppPrefs instances", freshPrefs.deviceControlEnabled)
            assertEquals(30, freshPrefs.deviceControlTtlMinutes)
            assertEquals(
                listOf("com.example.bank"),
                freshPrefs.deviceControlCustomBlockedPackages,
            )

            assertTrue(
                "Could not create temp root ${tempRoot.absolutePath}",
                tempRoot.mkdirs() || tempRoot.isDirectory,
            )
            val prefsDir = File(tempRoot, "prefs").apply {
                assertTrue(mkdirs() || isDirectory)
            }
            val auditDir = File(tempRoot, "audit").apply {
                assertTrue(mkdirs() || isDirectory)
            }
            val isolatedPrefs = AppPrefs(prefsDir)
            val auditLog = AuditLogStore(File(auditDir, AuditLogStore.AUDIT_FILE_NAME))
            val feedbackCalls = CopyOnWriteArrayList<FeedbackNotificationCall>()
            val approvalHost = object : DeviceControlApprovalHost {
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
            val router = DeviceControlRouter(
                context = context,
                approvalHost = approvalHost,
                appPrefs = isolatedPrefs,
                auditLog = auditLog,
            )

            gate.disarm()
            val disarmedResponse = router.handleDeviceControl("GET", "/v1/status", null)
            assertEquals(403, disarmedResponse.getStatusCode())
            assertEquals(DeviceControlGate.CODE_DISARMED, responseJson(disarmedResponse).optString("code"))
            assertEquals(
                "Disarmed request must be recorded as DISARMED",
                AuditOutcome.DISARMED,
                auditLog.readRecent(1).first().outcome,
            )

            val armedSnapshot = gate.arm(
                ttlSeconds = 60,
                requireConfirmTier2 = true,
                disarmOnLock = true,
            )
            assertTrue("DeviceControlBridge.gate must be armed", armedSnapshot.armed)

            val statusResponse = router.handleDeviceControl("GET", "/v1/status", null)
            assertEquals(200, statusResponse.getStatusCode())
            val statusJson = responseJson(statusResponse)
            assertTrue("GET /v1/status must report armed=true", statusJson.optBoolean("armed", false))
            assertEquals(
                "GET /v1/status must report the real Android API level",
                Build.VERSION.SDK_INT,
                statusJson.optInt("android_api_level", -1),
            )
            assertTrue(
                "Emulator API level must be >= 36 for the API 37 E2E lane, got ${Build.VERSION.SDK_INT}",
                Build.VERSION.SDK_INT >= 36,
            )
            assertTrue(
                "GET /v1/status must return a non-blank android_release, got: $statusJson",
                statusJson.optString("android_release").isNotBlank(),
            )
            assertTrue(
                "GET /v1/status must return a non-blank device_model, got: $statusJson",
                statusJson.optString("device_model").isNotBlank(),
            )
            assertTrue(
                "GET /v1/status must return a non-blank manufacturer, got: $statusJson",
                statusJson.optString("manufacturer").isNotBlank(),
            )
            assertTrue(
                "GET /v1/status must include one_ui_version, got: $statusJson",
                statusJson.has("one_ui_version"),
            )
            assertTrue(
                "GET /v1/status must include windows as a JSONArray, got: $statusJson",
                statusJson.opt("windows") is JSONArray,
            )
            assertEquals(
                AuditOutcome.OK,
                auditLog.readRecent(1).first().outcome,
            )

            val doneResponse = router.handleDeviceControl(
                "POST",
                "/v1/done",
                """{"message":"E2E check done","return_to_package":"com.t3tools.t3code"}"""
                    .toByteArray(Charsets.UTF_8),
            )
            assertEquals(200, doneResponse.getStatusCode())
            val doneJson = responseJson(doneResponse)
            assertTrue("POST /v1/done must return ok=true, got: $doneJson", doneJson.optBoolean("ok", false))
            assertEquals("done", doneJson.optString("action"))
            assertEquals("E2E check done", doneJson.optString("message"))
            assertEquals("com.t3tools.t3code", doneJson.optString("return_to_package"))
            val doneFeedback = feedbackCalls.lastOrNull {
                it.message == "E2E check done" && it.returnToPackage == "com.t3tools.t3code"
            }
            assertNotNull(
                "POST /v1/done must invoke showFeedbackNotification with the done message and return package; " +
                    "calls=${feedbackCalls.toList()}",
                doneFeedback,
            )
            assertTrue("Done feedback notification title must be non-blank", doneFeedback!!.title.isNotBlank())
            val doneAudit = auditLog.readRecent(20).firstOrNull {
                it.method == "POST" && it.path == "/v1/done"
            }
            assertNotNull(
                "POST /v1/done must be recorded in AuditLogStore; recent=${auditLog.readRecent(20)}",
                doneAudit,
            )
            assertEquals(AuditOutcome.OK, doneAudit!!.outcome)

            val appsResponse = router.handleDeviceControl("GET", "/v1/apps", null)
            assertEquals(200, appsResponse.getStatusCode())
            val appsArray = responseJson(appsResponse).getJSONArray("apps")
            var selfFound = false
            var selfBlocked = false
            for (index in 0 until appsArray.length()) {
                val app = appsArray.optJSONObject(index) ?: continue
                if (app.optString("package") == DeviceControlGate.SELF_PACKAGE) {
                    selfFound = true
                    selfBlocked = app.optBoolean("blocked", false)
                    break
                }
            }
            assertTrue("/v1/apps must list dev.lgwacker.colabtunnel", selfFound)
            assertTrue("/v1/apps must mark dev.lgwacker.colabtunnel blocked=true", selfBlocked)

            assertNull(
                "In the main test process DeviceControlBridge.accessibilityService must be null " +
                    "(DeviceControlAccessibilityService runs in :tunnel)",
                DeviceControlBridge.accessibilityService,
            )
            val uiTreeResponse = router.handleDeviceControl("GET", "/v1/ui-tree", null)
            assertEquals(503, uiTreeResponse.getStatusCode())
            assertEquals(
                DeviceControlRouter.CODE_ACCESSIBILITY_UNAVAILABLE,
                responseJson(uiTreeResponse).optString("code"),
            )

            val selfPackageCheck = gate.checkPackageBlocked(
                DeviceControlGate.SELF_PACKAGE,
                emptyList(),
            )
            assertTrue(selfPackageCheck.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, selfPackageCheck.code)

            val bankCheck = gate.checkPackageBlocked("com.nu.production", emptyList())
            assertTrue(bankCheck.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, bankCheck.code)

            val knoxCheck = gate.checkPackageBlocked("com.samsung.knox.containercore", emptyList())
            assertTrue(knoxCheck.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, knoxCheck.code)

            val settingsCheck = gate.checkSensitiveSettingsScreen(
                packageName = "com.android.settings",
                windowTitle = "Accessibility",
                nodeTexts = listOf("Restricted settings"),
                viewIds = emptyList(),
            )
            assertTrue(settingsCheck.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, settingsCheck.code)

            val settingsHomeCheck = gate.checkSensitiveSettingsScreen(
                packageName = "com.android.settings",
                windowTitle = "Settings",
                nodeTexts = listOf("Security and privacy", "Accessibility"),
                viewIds = listOf("com.android.settings:id/recycler_view"),
                headerTexts = listOf("Settings"),
                headerViewIds = emptyList(),
            )
            assertFalse(
                "Settings home screen must allow sensitive-looking list rows when headerTexts=[\"Settings\"]",
                settingsHomeCheck.blocked,
            )
            assertEquals("", settingsHomeCheck.code)

            val settingsSubScreenCheck = gate.checkSensitiveSettingsScreen(
                packageName = "com.android.settings",
                windowTitle = "Settings",
                nodeTexts = emptyList(),
                viewIds = emptyList(),
                headerTexts = listOf("Security and privacy"),
                headerViewIds = emptyList(),
            )
            assertTrue(
                "Sensitive Settings sub-screen must be blocked when headerTexts=[\"Security and privacy\"]",
                settingsSubScreenCheck.blocked,
            )
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, settingsSubScreenCheck.code)

            val selfApprovalCheck = gate.checkSelfApprovalBlocked(
                targetPackage = "com.android.systemui",
                windowTitle = "Notification",
                nodeTexts = listOf("Colab Tunnel", "Permitir"),
                viewIds = emptyList(),
                hasPendingApproval = false,
            )
            assertTrue(selfApprovalCheck.blocked)
            assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, selfApprovalCheck.code)

            val popupPrefsDir = File(tempRoot, "prefs-popup").apply {
                assertTrue(mkdirs() || isDirectory)
            }
            val popupAuditDir = File(tempRoot, "audit-popup").apply {
                assertTrue(mkdirs() || isDirectory)
            }
            val popupRouter = DeviceControlRouter(
                context = context,
                approvalHost = approvalHost,
                appPrefs = AppPrefs(popupPrefsDir),
                auditLog = AuditLogStore(File(popupAuditDir, AuditLogStore.AUDIT_FILE_NAME)),
                windowInspector = { _ ->
                    ActiveWindowSnapshot(
                        packageName = "com.android.launcher3",
                        windowTitle = "Home",
                        nodeTexts = emptyList(),
                        viewIds = emptyList(),
                    )
                },
            )

            val popupOpenResponse = popupRouter.handleDeviceControl(
                "POST",
                "/v1/open-app",
                """{"package":"com.android.settings","mode":"popup"}""".toByteArray(Charsets.UTF_8),
            )
            val popupOpenJson = responseJson(popupOpenResponse)
            assertEquals(
                "POST /v1/open-app popup must return 200, body=$popupOpenJson",
                200,
                popupOpenResponse.getStatusCode(),
            )
            assertTrue(
                "POST /v1/open-app popup must return ok=true, body=$popupOpenJson",
                popupOpenJson.optBoolean("ok", false),
            )
            val launchedMode = popupOpenJson.optString("launched_mode")
            assertTrue(
                "POST /v1/open-app popup launched_mode must be popup_requested or fullscreen, " +
                    "got '$launchedMode' (body=$popupOpenJson)",
                launchedMode in setOf("popup_requested", "fullscreen"),
            )

            feedbackCalls.clear()
            val tier3OpenResponse = popupRouter.handleDeviceControl(
                "POST",
                "/v1/open-app",
                """{"package":"com.nu.production"}""".toByteArray(Charsets.UTF_8),
            )
            val tier3OpenJson = responseJson(tier3OpenResponse)
            assertEquals(
                "POST /v1/open-app targeting com.nu.production must return 403, body=$tier3OpenJson",
                403,
                tier3OpenResponse.getStatusCode(),
            )
            assertEquals(
                DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                tier3OpenJson.optString("code"),
            )
            val tier3Feedback = feedbackCalls.lastOrNull { it.title.contains("Tier 3") }
            assertNotNull(
                "Blocked Tier 3 open-app must invoke showFeedbackNotification with 'Tier 3' in title; " +
                    "calls=${feedbackCalls.toList()}",
                tier3Feedback,
            )

            val markerDir = File(tempRoot, "runtime-marker").apply {
                assertTrue(mkdirs() || isDirectory)
            }
            val marker = DeviceControlRuntimeMarker(markerDir)
            val nowElapsed = SystemClock.elapsedRealtime()
            val bootCount = Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.BOOT_COUNT,
                0,
            )
            marker.write(
                armed = true,
                expiresElapsedMs = nowElapsed + 60_000L,
                bootCount = bootCount,
            )
            val armedMarker = DeviceControlRuntimeMarker(markerDir)
            assertTrue(
                "Armed DeviceControlRuntimeMarker must report isCurrentlyArmed=true",
                armedMarker.isCurrentlyArmed(SystemClock.elapsedRealtime(), bootCount),
            )
            marker.write(
                armed = false,
                expiresElapsedMs = nowElapsed + 60_000L,
                bootCount = bootCount,
            )
            val disarmedMarker = DeviceControlRuntimeMarker(markerDir)
            assertFalse(
                "Disarmed DeviceControlRuntimeMarker must report isCurrentlyArmed=false",
                disarmedMarker.isCurrentlyArmed(SystemClock.elapsedRealtime(), bootCount),
            )
        } finally {
            try {
                gate.disarm()
            } finally {
                try {
                    appPrefs.setDeviceControlEnabled(false)
                    appPrefs.setDeviceControlTtlMinutes(15)
                    appPrefs.setDeviceControlCustomBlockedPackages(emptyList())
                } finally {
                    tempRoot.deleteRecursively()
                }
            }
        }
    }

    // ---------------------------------------------------------------------
    // 4) On-demand accessibility: ACTION_DISABLE_ACCESSIBILITY -> disableSelf()
    // ---------------------------------------------------------------------

    @Test
    fun disableAccessibilityActionDisablesServiceOnRealAndroid() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        // Never call UiDevice.getInstance() here: it acquires UiAutomation with flags=0, which
        // suppresses (unbinds) all normal AccessibilityServices in Android 14.
        val uiAutomation = instrumentation.getUiAutomation(
            UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES,
        )
        try {
            ensureAccessibilityServiceEnabledAndBound(uiAutomation, context)
            assertTrue(
                "Precondition failed: DeviceControlAccessibilityService must be enabled before disableSelf()",
                BiometricAuthHelper.isAccessibilityServiceEnabled(context),
            )

            TunnelForegroundService.disableAccessibility(context)

            val deadline = SystemClock.elapsedRealtime() + 10_000L
            while (BiometricAuthHelper.isAccessibilityServiceEnabled(context) &&
                SystemClock.elapsedRealtime() < deadline
            ) {
                Thread.sleep(100L)
            }
            assertFalse(
                "disableSelf() must disable DeviceControlAccessibilityService in Android secure settings",
                BiometricAuthHelper.isAccessibilityServiceEnabled(context),
            )
        } finally {
            // Restore Accessibility so subsequent E2E tests (including DeviceControlPerfBenchmarkTest)
            // always find the service enabled and bindable.
            executeShell(
                uiAutomation,
                "settings put secure enabled_accessibility_services $ACCESSIBILITY_SERVICE_COMPONENT_FLAT",
            )
            executeShell(uiAutomation, "settings put secure accessibility_enabled 1")
        }
    }

    private fun ensureAccessibilityServiceEnabledAndBound(
        uiAutomation: UiAutomation,
        context: Context,
    ) {
        val serviceLabel = context.getString(R.string.accessibility_service_label)
        var lastDumpsys = executeShell(uiAutomation, "dumpsys accessibility")
        if (!isDeviceControlServiceBound(lastDumpsys, serviceLabel)) {
            // am instrument force-stops :tunnel, so a service bound before the run is marked
            // as crashed by AccessibilityManagerService. Android 14 will not rebind it until
            // enabled_accessibility_services is toggled off and back on.
            executeShell(
                uiAutomation,
                "settings put secure enabled_accessibility_services \"\"",
            )
            Thread.sleep(300L)
            executeShell(
                uiAutomation,
                "settings put secure enabled_accessibility_services " +
                    ACCESSIBILITY_SERVICE_COMPONENT_FLAT,
            )
            executeShell(uiAutomation, "settings put secure accessibility_enabled 1")
        }

        val enableDeadline = SystemClock.elapsedRealtime() + 5_000L
        while (!BiometricAuthHelper.isAccessibilityServiceEnabled(context) &&
            SystemClock.elapsedRealtime() < enableDeadline
        ) {
            Thread.sleep(100L)
        }
        assertTrue(
            "DeviceControlAccessibilityService must be enabled in Android secure settings",
            BiometricAuthHelper.isAccessibilityServiceEnabled(context),
        )

        var bound = false
        val bindDeadline = SystemClock.elapsedRealtime() + 15_000L
        while (SystemClock.elapsedRealtime() < bindDeadline) {
            lastDumpsys = executeShell(uiAutomation, "dumpsys accessibility")
            if (isDeviceControlServiceBound(lastDumpsys, serviceLabel)) {
                bound = true
                break
            }
            Thread.sleep(250L)
        }
        assertTrue(
            "DeviceControlAccessibilityService was not observed as bound in dumpsys accessibility " +
                "within 15s. Excerpt:\n${accessibilityDumpExcerpt(lastDumpsys)}",
            bound,
        )
    }

    private fun responseJson(response: DeviceControlResponse): JSONObject {
        val body = response.getBody()
        assertNotNull("DeviceControlResponse body must not be null", body)
        return JSONObject(String(body, Charsets.UTF_8))
    }

    private fun executeShell(uiAutomation: UiAutomation, command: String): String {
        val pfd = uiAutomation.executeShellCommand(command)
        return ParcelFileDescriptor.AutoCloseInputStream(pfd).bufferedReader().use { it.readText() }
    }

    private fun ensureAccessibilityServiceEnabled(uiDevice: UiDevice, context: Context) {
        if (!BiometricAuthHelper.isAccessibilityServiceEnabled(context)) {
            uiDevice.executeShellCommand(
                "settings put secure enabled_accessibility_services " +
                    ACCESSIBILITY_SERVICE_COMPONENT_FLAT,
            )
            uiDevice.executeShellCommand("settings put secure accessibility_enabled 1")
        }
        val enableDeadline = SystemClock.elapsedRealtime() + 5_000L
        while (!BiometricAuthHelper.isAccessibilityServiceEnabled(context) &&
            SystemClock.elapsedRealtime() < enableDeadline
        ) {
            Thread.sleep(100L)
        }
        assertTrue(
            "DeviceControlAccessibilityService must be enabled in Android secure settings",
            BiometricAuthHelper.isAccessibilityServiceEnabled(context),
        )
    }

    /**
     * Confirms `DeviceControlAccessibilityService` is bound (not merely listed in secure settings).
     *
     * Android 14 AOSP prints bound accessibility connections via
     * `AccessibilityServiceConnection.dump` as `Service[label=<service label>, feedbackType=...]`
     * without the component name, while the enabled component appears in the `Enabled services:{...}`
     * section. We require a matching entry inside the `Bound services` block (component name or the
     * manifest service label inside `Service[...]`) AND the component id present in `dumpsys`
     * outside any raw `enabled_accessibility_services` settings line.
     */
    private fun isDeviceControlServiceBound(dumpsys: String, serviceLabel: String): Boolean {
        val componentFlat =
            "$ACCESSIBILITY_SERVICE_PACKAGE/$ACCESSIBILITY_SERVICE_PACKAGE.$ACCESSIBILITY_SERVICE_CLASS_SUFFIX"
        val componentShort =
            "$ACCESSIBILITY_SERVICE_PACKAGE/.$ACCESSIBILITY_SERVICE_CLASS_SUFFIX"

        var inBoundServices = false
        var boundEntryFound = false
        for (rawLine in dumpsys.lines()) {
            val trimmed = rawLine.trim()
            if (trimmed.startsWith("Bound services")) {
                inBoundServices = true
                val remainder = trimmed.substringAfter("Bound services", "")
                if (isBoundServiceEntry(remainder, componentFlat, componentShort, serviceLabel)) {
                    boundEntryFound = true
                }
                continue
            }
            if (inBoundServices) {
                val sectionEnded = trimmed == "}" ||
                    trimmed.startsWith("Enabled services") ||
                    trimmed.startsWith("Binding services") ||
                    trimmed.startsWith("Crashed services") ||
                    trimmed.startsWith("Client list info") ||
                    trimmed.startsWith("User state")
                if (sectionEnded) {
                    inBoundServices = false
                } else if (isBoundServiceEntry(rawLine, componentFlat, componentShort, serviceLabel)) {
                    boundEntryFound = true
                }
            }
        }
        if (!boundEntryFound) return false
        return dumpsys.lines().any { line ->
            (line.contains(componentFlat) || line.contains(componentShort)) &&
                !line.contains("enabled_accessibility_services", ignoreCase = true)
        }
    }

    private fun isBoundServiceEntry(
        line: String,
        componentFlat: String,
        componentShort: String,
        serviceLabel: String,
    ): Boolean {
        if (line.contains(componentFlat) || line.contains(componentShort)) return true
        return line.contains("Service[") && line.contains("label=$serviceLabel")
    }

    private fun accessibilityDumpExcerpt(dumpsys: String): String {
        val relevant = dumpsys.lines().filter { line ->
            line.contains("Bound services") ||
                line.contains("Service[") ||
                line.contains("Enabled services") ||
                line.contains("Binding services") ||
                line.contains("Crashed services") ||
                line.contains("UiAutomation", ignoreCase = true) ||
                line.contains("DeviceControlAccessibilityService")
        }
        if (relevant.isEmpty()) {
            return dumpsys.take(1_500).ifBlank { "<empty dumpsys output>" }
        }
        return relevant.joinToString("\n").take(2_000)
    }

    // ---------------------------------------------------------------------
    // 3) Dashboard + DeviceControlSheet + Audit UI with emulator screenshots
    // ---------------------------------------------------------------------

    @Test
    fun deviceControlUiScreensRenderAndCaptureVerifiedScreenshotsOnEmulator() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val uiDevice = UiDevice.getInstance(instrumentation)
        dismissSystemAnrDialogs(uiDevice)

        val appPrefs = AppPrefs(context)
        try {
            appPrefs.setDeviceControlEnabled(true)
            ensureAccessibilityServiceEnabled(uiDevice, context)
            seedAuditEntries(context)

            val vault = Vault(context)
            val serviceClient = TunnelServiceClient(context)
            val status = buildE2eTunnelStatus()
            val quotasState = buildE2eQuotasUiState()
            val deviceControlState = DeviceControlUiState(
                armed = true,
                remainingSeconds = 14 * 60,
                accessibilityConnected = true,
                tier2RequireConfirm = true,
                disarmOnLock = true,
                ttlMinutes = 15,
            )

            composeRule.setContent {
                ColabTunnelTheme {
                    DashboardScreen(
                        vault = vault,
                        appPrefs = appPrefs,
                        serviceClient = serviceClient,
                        status = status,
                        isServiceRunning = true,
                        quotasState = quotasState,
                        deviceControlState = deviceControlState,
                        onAuthenticate = { _, _, _, _ -> },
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

            composeRule.waitUntil(10_000) {
                composeRule.onAllNodesWithText("Controle Remoto (IA)")
                    .fetchSemanticsNodes().isNotEmpty() &&
                    composeRule.onAllNodesWithText("Armado")
                        .fetchSemanticsNodes().isNotEmpty() &&
                    composeRule.onAllNodesWithText("Parar")
                        .fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.waitForIdle()
            composeRule.onNodeWithText("Controle Remoto (IA)").assertIsDisplayed()
            composeRule.onNodeWithText("Armado").assertIsDisplayed()
            composeRule.onNodeWithText("Parar").assertIsDisplayed()

            captureVerifiedScreenshot("03-emulator-dashboard-device-control.png")

            composeRule.onNodeWithText("Controle Remoto (IA)").performClick()
            composeRule.waitUntil(10_000) {
                composeRule.onAllNodesWithText("Ativação em 3 passos")
                    .fetchSemanticsNodes().isNotEmpty() &&
                    composeRule.onAllNodesWithText("Ajustes")
                        .fetchSemanticsNodes().isNotEmpty() &&
                    composeRule.onAllNodesWithText("Auditoria")
                        .fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.waitForIdle()
            composeRule.onNodeWithText("Ativação em 3 passos").assertIsDisplayed()
            composeRule.onNodeWithText("Ajustes").assertIsDisplayed()
            composeRule.onNodeWithText("Auditoria").assertIsDisplayed()

            captureVerifiedScreenshot("04-emulator-device-control-sheet.png")

            composeRule.onNodeWithText("Auditoria").performClick()
            composeRule.waitUntil(10_000) {
                composeRule.onAllNodesWithText("Auditoria local")
                    .fetchSemanticsNodes().isNotEmpty() &&
                    composeRule.onAllNodesWithText("Bloqueado Tier 3")
                        .fetchSemanticsNodes().isNotEmpty() &&
                    composeRule.onAllNodesWithText("OK")
                        .fetchSemanticsNodes().isNotEmpty() &&
                    composeRule.onAllNodesWithText("Negado")
                        .fetchSemanticsNodes().isNotEmpty()
            }
            composeRule.waitForIdle()
            composeRule.onNodeWithText("Auditoria local").assertIsDisplayed()
            composeRule.onAllNodesWithText("OK")[0].assertIsDisplayed()
            composeRule.onAllNodesWithText("Bloqueado Tier 3")[0].assertIsDisplayed()
            composeRule.onAllNodesWithText("Negado")[0]
                .performScrollTo()
                .assertIsDisplayed()

            captureVerifiedScreenshot("05-emulator-device-control-audit.png")
        } finally {
            appPrefs.setDeviceControlEnabled(false)
        }
    }

    private fun seedAuditEntries(context: Context) {
        val auditStore = AuditLogStore(context)
        val nowUnix = System.currentTimeMillis() / 1000L
        auditStore.append(
            AuditEntry(
                timestampUnix = nowUnix - 150L,
                method = "GET",
                path = "/v1/status",
                targetPackage = "",
                summary = "status consultado",
                outcome = AuditOutcome.OK,
            ),
        )
        auditStore.append(
            AuditEntry(
                timestampUnix = nowUnix - 90L,
                method = "GET",
                path = "/v1/ui-tree",
                targetPackage = "com.nu.production",
                summary = "bloqueado por política Tier 3",
                outcome = AuditOutcome.BLOCKED_TIER3,
            ),
        )
        auditStore.append(
            AuditEntry(
                timestampUnix = nowUnix - 30L,
                method = "POST",
                path = "/v1/type",
                targetPackage = "com.android.chrome",
                summary = "aprovação Tier 2 negada",
                outcome = AuditOutcome.DENIED,
            ),
        )
    }

    private fun buildE2eTunnelStatus(): TunnelStatus {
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
            lastSleepUnix = 0L,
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

    private fun buildE2eQuotasUiState(): QuotasUiState {
        val updatedAt = Instant.now().minusSeconds(480L).toString()
        return QuotasUiState(
            snapshot = QuotasSnapshot(
                version = 1,
                updatedAt = updatedAt,
                month = "2026-12",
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

    private fun dismissSystemAnrDialogs(uiDevice: UiDevice) {
        val anrDialogShowing = uiDevice.findObject(By.textContains("isn't responding")) != null ||
            uiDevice.findObject(By.text("Close app")) != null
        if (anrDialogShowing) {
            val dismissButton = uiDevice.findObject(By.text("Close app"))
                ?: uiDevice.findObject(By.text("Wait"))
            dismissButton?.click()
            uiDevice.waitForIdle()
            Thread.sleep(300L)
        }
    }

    private fun captureVerifiedScreenshot(fileName: String) {
        composeRule.waitForIdle()
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val uiDevice = UiDevice.getInstance(instrumentation)
        dismissSystemAnrDialogs(uiDevice)
        Thread.sleep(SCREENSHOT_SETTLE_MS)

        val screenshotDir = instrumentation.targetContext.getExternalFilesDir(SCREENSHOT_DIR)
            ?: throw AssertionError("External files directory '$SCREENSHOT_DIR' is unavailable")
        if (!screenshotDir.exists()) {
            assertTrue(
                "Could not create screenshot directory ${screenshotDir.absolutePath}",
                screenshotDir.mkdirs(),
            )
        }
        assertTrue(
            "Screenshot output path is not a directory: ${screenshotDir.absolutePath}",
            screenshotDir.isDirectory,
        )

        val screenshotFile = File(screenshotDir, fileName)
        if (screenshotFile.exists()) {
            assertTrue(
                "Could not remove stale screenshot ${screenshotFile.absolutePath}",
                screenshotFile.delete(),
            )
        }

        val captured = uiDevice.takeScreenshot(screenshotFile)
        assertTrue("UiDevice.takeScreenshot returned false for $fileName", captured)
        assertTrue("Screenshot $fileName was not written", screenshotFile.exists())
        val fileLength = screenshotFile.length()
        assertTrue(
            "Screenshot $fileName is too small ($fileLength bytes, expected > $MIN_SCREENSHOT_BYTES)",
            fileLength > MIN_SCREENSHOT_BYTES,
        )

        val bitmap = BitmapFactory.decodeFile(screenshotFile.absolutePath)
            ?: throw AssertionError("Could not decode screenshot $fileName")
        try {
            assertTrue(
                "Decoded screenshot $fileName has empty dimensions (${bitmap.width}x${bitmap.height})",
                bitmap.width > 0 && bitmap.height > 0,
            )
            val nonBlackPixels = countNonBlackGridPixels(bitmap)
            assertTrue(
                "Screenshot $fileName is entirely black (non-black samples=$nonBlackPixels)",
                nonBlackPixels > 0,
            )
        } finally {
            bitmap.recycle()
        }

        val destPath = "$PERSISTENT_SCREENSHOT_DIR/$fileName"
        uiDevice.executeShellCommand("mkdir -p $PERSISTENT_SCREENSHOT_DIR")
        val cpOut = uiDevice.executeShellCommand("cp ${screenshotFile.absolutePath} $destPath")
        val sizeOut = uiDevice.executeShellCommand("stat -c %s $destPath").trim()
        val copiedBytes = sizeOut.toLongOrNull() ?: 0L
        assertTrue(
            "Expected screenshot copied to $destPath (> $MIN_SCREENSHOT_BYTES bytes), " +
                "got sizeOut='$sizeOut', cpOut='$cpOut'",
            copiedBytes > MIN_SCREENSHOT_BYTES,
        )
    }

    private fun countNonBlackGridPixels(bitmap: Bitmap): Int {
        var nonBlack = 0
        for (row in 0 until SAMPLE_GRID_SIZE) {
            val y = (((row + 0.5) * bitmap.height) / SAMPLE_GRID_SIZE).toInt()
                .coerceIn(0, bitmap.height - 1)
            for (column in 0 until SAMPLE_GRID_SIZE) {
                val x = (((column + 0.5) * bitmap.width) / SAMPLE_GRID_SIZE).toInt()
                    .coerceIn(0, bitmap.width - 1)
                val pixel = bitmap.getPixel(x, y)
                if (Color.red(pixel) > BLACK_CHANNEL_THRESHOLD ||
                    Color.green(pixel) > BLACK_CHANNEL_THRESHOLD ||
                    Color.blue(pixel) > BLACK_CHANNEL_THRESHOLD
                ) {
                    nonBlack++
                }
            }
        }
        return nonBlack
    }
}
