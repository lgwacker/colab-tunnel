package dev.lgwacker.colabtunnel

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.os.Looper
import android.provider.Settings
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.test.core.app.ApplicationProvider
import dev.lgwacker.colabtunnel.devicecontrol.ArmSessionActivity
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlBridge
import dev.lgwacker.colabtunnel.model.DeviceControlUiState
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.AppPrefsSnapshot
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.service.TunnelForegroundService
import dev.lgwacker.colabtunnel.service.TunnelServiceClient
import dev.lgwacker.colabtunnel.ui.DashboardScreen
import dev.lgwacker.colabtunnel.ui.DeviceControlCard
import dev.lgwacker.colabtunnel.ui.DeviceControlSheet
import dev.lgwacker.colabtunnel.ui.theme.ColabTunnelTheme
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.android.controller.ActivityController
import org.robolectric.android.controller.ServiceController
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowSystemClock
import org.robolectric.shadows.ShadowToast
import java.time.Duration

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37])
class DeviceControlAutoDisableServiceTest {

    private lateinit var application: Application
    private val accessibilityServiceControllers =
        mutableListOf<ServiceController<DeviceControlAccessibilityService>>()
    private val foregroundServiceControllers = mutableListOf<ServiceController<TunnelForegroundService>>()
    private val activityControllers = mutableListOf<ActivityController<ArmSessionActivity>>()

    private var testNowMs: Long = 1_000_000L
    private var testAccessibilityEnabled: Boolean = false
    private var testAutoDisable: Boolean = true
    private var testAuthCalls: Int = 0
    private var testArmCalls: Int = 0
    private var testDisableCalls: Int = 0
    private var testOnSuccess: (() -> Unit)? = null
    private var testOnError: ((String) -> Unit)? = null

    @Before
    fun setUp() {
        application = ApplicationProvider.getApplicationContext()
        DeviceControlBridge.onDisableAccessibilityOverride = null
        DeviceControlBridge.accessibilityService = null
        DeviceControlBridge.onAccessibilityConnectionChanged = null
        DeviceControlBridge.gate.disarm()
        DeviceControlBridge.cancelAllPendingApprovals()
        ArmSessionActivity.resetTestHooks()
        DeviceControlAccessibilityService.disableSelfForTest = null
        AppPrefs(application).setAutoDisableAccessibilityOnDisarm(true)
    }

    @After
    fun tearDown() {
        DeviceControlAccessibilityService.disableSelfForTest = null
        DeviceControlBridge.gate.disarm()
        DeviceControlBridge.onDisableAccessibilityOverride = null
        DeviceControlBridge.accessibilityService = null
        try {
            foregroundServiceControllers.reversed().forEach { controller -> controller.destroy() }
            foregroundServiceControllers.clear()
            accessibilityServiceControllers.reversed().forEach { controller -> controller.destroy() }
            accessibilityServiceControllers.clear()
        } finally {
            try {
                activityControllers.reversed().forEach { controller -> controller.destroy() }
                activityControllers.clear()
            } finally {
                DeviceControlBridge.onDisableAccessibilityOverride = null
                DeviceControlBridge.accessibilityService = null
                DeviceControlBridge.onAccessibilityConnectionChanged = null
                DeviceControlBridge.gate.disarm()
                DeviceControlBridge.cancelAllPendingApprovals()
                ArmSessionActivity.resetTestHooks()
                DeviceControlAccessibilityService.disableSelfForTest = null
            }
        }
    }

    // --- Accessibility service lifecycle ------------------------------------

    @Test
    fun `onServiceConnected when unarmed does not call disableSelf`() {
        assertFalse("Device control gate must start disarmed", DeviceControlBridge.isArmed())
        val controller = Robolectric.buildService(DeviceControlAccessibilityService::class.java).create()
        accessibilityServiceControllers.add(controller)
        val service = controller.get()
        val disableSelfCalls = mutableListOf<DeviceControlAccessibilityService>()
        DeviceControlAccessibilityService.disableSelfForTest = { disableSelfCalls.add(it) }

        // AccessibilityService.onServiceConnected is protected; invoke the override reflectively.
        val onServiceConnected = DeviceControlAccessibilityService::class.java
            .getDeclaredMethod("onServiceConnected")
        assertTrue(
            "Could not access DeviceControlAccessibilityService.onServiceConnected",
            onServiceConnected.trySetAccessible(),
        )
        onServiceConnected.invoke(service)

        assertSame(
            "onServiceConnected must register the accessibility service on the bridge",
            service,
            DeviceControlBridge.accessibilityService,
        )
        assertTrue(
            "onServiceConnected must not call disableSelf() while device control is unarmed",
            disableSelfCalls.isEmpty(),
        )

        // Sanity check: disableSelfSafely() must forward to the framework disableSelf() hook.
        service.disableSelfSafely()
        Shadows.shadowOf(Looper.getMainLooper()).idle()
        assertEquals(
            "disableSelfSafely() must forward to AccessibilityService.disableSelf()",
            1,
            disableSelfCalls.size,
        )
        assertSame(service, disableSelfCalls.single())

        // Clearing the hook must fall back to framework disableSelf() without throwing on SDK 37.
        DeviceControlAccessibilityService.disableSelfForTest = null
        service.disableSelfSafely()
        Shadows.shadowOf(Looper.getMainLooper()).idle()
        assertEquals(
            "Cleared test hook must not intercept the framework disableSelf() fallback",
            1,
            disableSelfCalls.size,
        )
    }

    // --- TunnelForegroundService disarm triggers ----------------------------

    @Test
    fun `manual disarm calls disableSelf when autoDisable is true and skips when false`() {
        var disableCalls = 0
        DeviceControlBridge.onDisableAccessibilityOverride = {
            disableCalls += 1
            true
        }

        val controllerWithAutoDisable = buildForegroundService(autoDisable = true)
        armGateForDisarmTests()
        sendServiceAction(
            controllerWithAutoDisable.get(),
            TunnelForegroundService.ACTION_DISARM_DEVICE_CONTROL,
        )
        assertEquals("Manual disarm with autoDisable=true must call disableSelf once", 1, disableCalls)
        assertFalse("Manual disarm must leave the gate disarmed", DeviceControlBridge.gate.isArmed())
        destroyForegroundService(controllerWithAutoDisable)

        disableCalls = 0
        val controllerWithoutAutoDisable = buildForegroundService(autoDisable = false)
        armGateForDisarmTests()
        sendServiceAction(
            controllerWithoutAutoDisable.get(),
            TunnelForegroundService.ACTION_DISARM_DEVICE_CONTROL,
        )
        assertEquals("Manual disarm with autoDisable=false must not call disableSelf", 0, disableCalls)
        assertFalse("Manual disarm must leave the gate disarmed", DeviceControlBridge.gate.isArmed())
    }

    @Test
    fun `stop while armed calls disableSelf when autoDisable is true and skips when false`() {
        var disableCalls = 0
        DeviceControlBridge.onDisableAccessibilityOverride = {
            disableCalls += 1
            true
        }

        val controllerWithAutoDisable = buildForegroundService(autoDisable = true)
        armGateForDisarmTests()
        sendServiceAction(
            controllerWithAutoDisable.get(),
            TunnelForegroundService.ACTION_STOP,
        )
        assertEquals("Stop while armed with autoDisable=true must call disableSelf once", 1, disableCalls)
        assertFalse("Stop while armed must leave the gate disarmed", DeviceControlBridge.gate.isArmed())
        destroyForegroundService(controllerWithAutoDisable)

        disableCalls = 0
        val controllerWithoutAutoDisable = buildForegroundService(autoDisable = false)
        armGateForDisarmTests()
        sendServiceAction(
            controllerWithoutAutoDisable.get(),
            TunnelForegroundService.ACTION_STOP,
        )
        assertEquals("Stop while armed with autoDisable=false must not call disableSelf", 0, disableCalls)
        assertFalse("Stop while armed must leave the gate disarmed", DeviceControlBridge.gate.isArmed())
    }

    @Test
    fun `TTL expiry disarm calls disableSelf when autoDisable is true and skips when false`() {
        var disableCalls = 0
        DeviceControlBridge.onDisableAccessibilityOverride = {
            disableCalls += 1
            true
        }

        val controllerWithAutoDisable = buildForegroundService(autoDisable = true)
        val serviceWithAutoDisable = controllerWithAutoDisable.get()
        DeviceControlBridge.gate.arm(
            ttlSeconds = 1,
            requireConfirmTier2 = true,
            disarmOnLock = true,
        )
        serviceWithAutoDisable.armSessionForExpiryTest(1)
        ShadowSystemClock.advanceBy(Duration.ofSeconds(2))
        Shadows.shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
        assertEquals("TTL expiry with autoDisable=true must call disableSelf once", 1, disableCalls)
        assertFalse("TTL expiry must leave the gate disarmed", DeviceControlBridge.gate.isArmed())
        destroyForegroundService(controllerWithAutoDisable)

        disableCalls = 0
        val controllerWithoutAutoDisable = buildForegroundService(autoDisable = false)
        val serviceWithoutAutoDisable = controllerWithoutAutoDisable.get()
        DeviceControlBridge.gate.arm(
            ttlSeconds = 1,
            requireConfirmTier2 = true,
            disarmOnLock = true,
        )
        serviceWithoutAutoDisable.armSessionForExpiryTest(1)
        ShadowSystemClock.advanceBy(Duration.ofSeconds(2))
        Shadows.shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
        assertEquals("TTL expiry with autoDisable=false must not call disableSelf", 0, disableCalls)
        assertFalse("TTL expiry must leave the gate disarmed", DeviceControlBridge.gate.isArmed())
    }

    @Test
    fun `screen off disarm calls disableSelf when autoDisable is true and skips when false`() {
        var disableCalls = 0
        DeviceControlBridge.onDisableAccessibilityOverride = {
            disableCalls += 1
            true
        }

        val controllerWithAutoDisable = buildForegroundService(autoDisable = true)
        armGateForDisarmTests()
        application.sendBroadcast(Intent(Intent.ACTION_SCREEN_OFF))
        Shadows.shadowOf(Looper.getMainLooper()).idle()
        assertEquals("Screen-off disarm with autoDisable=true must call disableSelf once", 1, disableCalls)
        assertFalse("Screen-off disarm must leave the gate disarmed", DeviceControlBridge.gate.isArmed())
        destroyForegroundService(controllerWithAutoDisable)

        disableCalls = 0
        val controllerWithoutAutoDisable = buildForegroundService(autoDisable = false)
        armGateForDisarmTests()
        application.sendBroadcast(Intent(Intent.ACTION_SCREEN_OFF))
        Shadows.shadowOf(Looper.getMainLooper()).idle()
        assertEquals("Screen-off disarm with autoDisable=false must not call disableSelf", 0, disableCalls)
        assertFalse("Screen-off disarm must leave the gate disarmed", DeviceControlBridge.gate.isArmed())
    }

    @Test
    fun `disarm when already disarmed does not call disableSelf`() {
        var disableCalls = 0
        DeviceControlBridge.onDisableAccessibilityOverride = {
            disableCalls += 1
            true
        }

        val controller = buildForegroundService(autoDisable = true)
        assertFalse("Gate must be disarmed before the test action", DeviceControlBridge.gate.isArmed())
        sendServiceAction(controller.get(), TunnelForegroundService.ACTION_DISARM_DEVICE_CONTROL)
        assertEquals("Disarming an already disarmed session must not call disableSelf", 0, disableCalls)
        assertFalse("Gate must remain disarmed", DeviceControlBridge.gate.isArmed())
    }

    @Test
    fun `ACTION_DISABLE_ACCESSIBILITY calls disableAccessibilityIfConnected even when disarmed`() {
        var disableCalls = 0
        DeviceControlBridge.onDisableAccessibilityOverride = {
            disableCalls += 1
            true
        }

        val controller = buildForegroundService(autoDisable = true)
        assertFalse("Gate must be disarmed before the test action", DeviceControlBridge.gate.isArmed())
        sendServiceAction(controller.get(), TunnelForegroundService.ACTION_DISABLE_ACCESSIBILITY)
        assertEquals(
            "ACTION_DISABLE_ACCESSIBILITY must call disableAccessibilityIfConnected once while disarmed",
            1,
            disableCalls,
        )
    }

    // --- ArmSessionActivity pending-arm flow --------------------------------

    @Test
    fun `ArmSessionActivity when disarmed and accessibility disabled launches settings then arms on resume`() {
        installArmSessionHooks(autoDisableAccessibility = true)
        testAccessibilityEnabled = false

        val controller = launchArmSession()
        val activity = controller.get()

        val startedActivity = consumeStartedActivity(activity)
        assertNotNull(
            "Launching ArmSessionActivity without accessibility must open Android Accessibility settings",
            startedActivity,
        )
        assertEquals(Settings.ACTION_ACCESSIBILITY_SETTINGS, startedActivity!!.action)
        assertEquals(ArmSessionActivity.ACCESSIBILITY_GUIDANCE_TOAST, ShadowToast.getTextOfLatestToast())
        assertFalse(
            "Initial resume right after launching settings must not finish the activity",
            activity.isFinishing,
        )
        assertEquals(
            "Initial resume must not trigger biometrics before accessibility is enabled",
            0,
            testAuthCalls,
        )

        controller.pause()
        testAccessibilityEnabled = true
        controller.resume()

        assertEquals(
            "Returning with accessibility enabled must trigger biometrics automatically",
            1,
            testAuthCalls,
        )
        val onSuccess = testOnSuccess
        assertNotNull("Authenticator must expose an onSuccess callback", onSuccess)
        onSuccess!!.invoke()
        assertEquals("Biometric success must arm device control", 1, testArmCalls)
        assertEquals("Biometric success must not disable accessibility", 0, testDisableCalls)
        assertTrue("ArmSessionActivity must finish after arming", activity.isFinishing)
    }

    @Test
    fun `ArmSessionActivity cancels biometric after enabling accessibility calls disableAccessibility when autoDisable true and skips when false`() {
        installArmSessionHooks(autoDisableAccessibility = true)
        testAccessibilityEnabled = false
        val controllerTrue = launchArmSession()
        val activityTrue = controllerTrue.get()
        assertNotNull(consumeStartedActivity(activityTrue))
        assertFalse(activityTrue.isFinishing)

        controllerTrue.pause()
        testAccessibilityEnabled = true
        controllerTrue.resume()
        assertEquals(1, testAuthCalls)
        val onErrorTrue = testOnError
        assertNotNull("Authenticator must expose an onError callback", onErrorTrue)
        onErrorTrue!!.invoke("Cancelado")
        assertEquals(
            "Cancelling biometrics with autoDisable=true must disable accessibility once",
            1,
            testDisableCalls,
        )
        assertTrue("ArmSessionActivity must finish after cancel", activityTrue.isFinishing)
        assertEquals(0, testArmCalls)

        ArmSessionActivity.resetTestHooks()
        resetArmSessionCounters()
        testNowMs = 3_000_000L
        testAccessibilityEnabled = false
        installArmSessionHooks(autoDisableAccessibility = false)
        val controllerFalse = launchArmSession()
        val activityFalse = controllerFalse.get()
        assertNotNull(consumeStartedActivity(activityFalse))
        assertFalse(activityFalse.isFinishing)

        controllerFalse.pause()
        testAccessibilityEnabled = true
        controllerFalse.resume()
        assertEquals(1, testAuthCalls)
        val onErrorFalse = testOnError
        assertNotNull("Authenticator must expose an onError callback", onErrorFalse)
        onErrorFalse!!.invoke("Cancelado")
        assertEquals(
            "Cancelling biometrics with autoDisable=false must keep accessibility enabled",
            0,
            testDisableCalls,
        )
        assertTrue("ArmSessionActivity must finish after cancel", activityFalse.isFinishing)
        assertEquals(0, testArmCalls)
    }

    @Test
    fun `ArmSessionActivity when returning without enabling accessibility or after expiry finishes without biometric`() {
        installArmSessionHooks(autoDisableAccessibility = true)
        testAccessibilityEnabled = false
        val controller = launchArmSession()
        val activity = controller.get()
        assertEquals(Settings.ACTION_ACCESSIBILITY_SETTINGS, consumeStartedActivity(activity)?.action)
        assertFalse(activity.isFinishing)

        controller.pause()
        controller.resume()
        assertEquals("Returning with accessibility still disabled must not trigger biometrics", 0, testAuthCalls)
        assertTrue("Returning without enabling accessibility must finish", activity.isFinishing)

        ArmSessionActivity.resetTestHooks()
        resetArmSessionCounters()
        testNowMs = 5_000_000L
        testAccessibilityEnabled = false
        installArmSessionHooks(autoDisableAccessibility = true)
        val expiryController = launchArmSession()
        val expiryActivity = expiryController.get()
        assertEquals(Settings.ACTION_ACCESSIBILITY_SETTINGS, consumeStartedActivity(expiryActivity)?.action)
        assertFalse(expiryActivity.isFinishing)

        expiryController.pause()
        testAccessibilityEnabled = true
        testNowMs += ArmSessionActivity.PENDING_ARM_EXPIRY_MS + 1_000L
        expiryController.resume()
        assertEquals("Expired pending-arm must not trigger biometrics", 0, testAuthCalls)
        assertTrue("Expired pending-arm must finish without arming", expiryActivity.isFinishing)
        assertEquals(0, testArmCalls)
        assertEquals(0, testDisableCalls)
    }

    @Test
    fun `ArmSessionActivity when accessibility already enabled keeps 1-tap biometric flow`() {
        installArmSessionHooks(autoDisableAccessibility = true)
        testAccessibilityEnabled = true
        val controller = launchArmSession()
        val activity = controller.get()

        assertEquals("Accessibility already enabled must trigger biometrics directly", 1, testAuthCalls)
        assertNull(
            "One-tap flow with accessibility enabled must not launch Accessibility settings",
            consumeStartedActivity(activity),
        )
        assertFalse("Activity must stay open while biometrics is pending", activity.isFinishing)

        val onSuccess = testOnSuccess
        assertNotNull("Authenticator must expose an onSuccess callback", onSuccess)
        onSuccess!!.invoke()
        assertEquals("Biometric success must arm device control", 1, testArmCalls)
        assertTrue("ArmSessionActivity must finish after arming", activity.isFinishing)
    }

    // --- Helpers ------------------------------------------------------------

    private fun buildForegroundService(autoDisable: Boolean): ServiceController<TunnelForegroundService> {
        AppPrefs(application).setAutoDisableAccessibilityOnDisarm(autoDisable)
        val controller = Robolectric.buildService(TunnelForegroundService::class.java).create()
        foregroundServiceControllers.add(controller)
        return controller
    }

    private fun destroyForegroundService(controller: ServiceController<TunnelForegroundService>) {
        foregroundServiceControllers.remove(controller)
        controller.destroy()
    }

    private fun armGateForDisarmTests() {
        DeviceControlBridge.gate.arm(
            ttlSeconds = 60,
            requireConfirmTier2 = true,
            disarmOnLock = true,
        )
        assertTrue("Gate must be armed before testing disarm", DeviceControlBridge.gate.isArmed())
    }

    private fun sendServiceAction(service: TunnelForegroundService, action: String) {
        val intent = Intent(application, TunnelForegroundService::class.java).setAction(action)
        service.onStartCommand(intent, 0, 1)
        Shadows.shadowOf(Looper.getMainLooper()).idle()
    }

    private fun installArmSessionHooks(autoDisableAccessibility: Boolean) {
        testAutoDisable = autoDisableAccessibility
        ArmSessionActivity.accessibilityEnabledChecker = { _ -> testAccessibilityEnabled }
        ArmSessionActivity.prefsReader = { _ ->
            AppPrefsSnapshot(
                deviceControlEnabled = true,
                autoDisableAccessibilityOnDisarm = testAutoDisable,
            )
        }
        ArmSessionActivity.authenticator = { _, _, _, onSuccess, onError ->
            testAuthCalls += 1
            testOnSuccess = onSuccess
            testOnError = onError
        }
        ArmSessionActivity.onArmCommand = { _ -> testArmCalls += 1 }
        ArmSessionActivity.onDisableAccessibilityCommand = { _ -> testDisableCalls += 1 }
        ArmSessionActivity.elapsedRealtimeProvider = { testNowMs }
    }

    private fun resetArmSessionCounters() {
        testAuthCalls = 0
        testArmCalls = 0
        testDisableCalls = 0
        testOnSuccess = null
        testOnError = null
    }

    private fun launchArmSession(): ActivityController<ArmSessionActivity> {
        val controller = Robolectric.buildActivity(ArmSessionActivity::class.java)
            .create()
            .start()
            .resume()
        activityControllers.add(controller)
        return controller
    }

    private fun consumeStartedActivity(activity: Activity? = null): Intent? {
        val fromApplication = Shadows.shadowOf(application).nextStartedActivity
        if (fromApplication != null) return fromApplication
        return activity?.let { Shadows.shadowOf(it).nextStartedActivity }
    }
}

private class TestLifecycleOwner : LifecycleOwner {
    private val registry = LifecycleRegistry(this)
    override val lifecycle: Lifecycle get() = registry

    init {
        registry.currentState = Lifecycle.State.RESUMED
    }

    fun moveToPaused() {
        registry.currentState = Lifecycle.State.STARTED
    }

    fun moveToResumed() {
        registry.currentState = Lifecycle.State.RESUMED
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37], qualifiers = "w360dp-h780dp-480dpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class DeviceControlAutoDisableUiTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    private lateinit var application: Application
    private lateinit var appPrefs: AppPrefs
    private lateinit var testLifecycleOwner: TestLifecycleOwner

    @Before
    fun setUp() {
        application = ApplicationProvider.getApplicationContext()
        appPrefs = AppPrefs(application)
        DeviceControlBridge.onDisableAccessibilityOverride = null
        DeviceControlBridge.accessibilityService = null
        DeviceControlBridge.onAccessibilityConnectionChanged = null
        DeviceControlBridge.gate.disarm()
        DeviceControlBridge.cancelAllPendingApprovals()
        ArmSessionActivity.resetTestHooks()
        DeviceControlAccessibilityService.disableSelfForTest = null
        Settings.Secure.putInt(application.contentResolver, Settings.Secure.ACCESSIBILITY_ENABLED, 0)
        Settings.Secure.putString(application.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, "")
    }

    @After
    fun tearDown() {
        DeviceControlBridge.onDisableAccessibilityOverride = null
        DeviceControlBridge.accessibilityService = null
        DeviceControlBridge.onAccessibilityConnectionChanged = null
        DeviceControlBridge.gate.disarm()
        DeviceControlBridge.cancelAllPendingApprovals()
        ArmSessionActivity.resetTestHooks()
        DeviceControlAccessibilityService.disableSelfForTest = null
    }

    @Test
    fun `DeviceControlCard calm state when autoDisable true vs amber banner when false`() {
        var autoDisable by mutableStateOf(true)
        var armCalls = 0
        var disarmCalls = 0
        var sheetCalls = 0

        composeTestRule.setContent {
            ColabTunnelTheme {
                DeviceControlCard(
                    state = DeviceControlUiState(
                        armed = false,
                        remainingSeconds = 0,
                        accessibilityConnected = false,
                        ttlMinutes = 15,
                    ),
                    accessibilityEnabled = false,
                    autoDisableAccessibility = autoDisable,
                    onArm = { armCalls += 1 },
                    onDisarm = { disarmCalls += 1 },
                    onOpenSheet = { sheetCalls += 1 },
                )
            }
        }
        composeTestRule.waitForIdle()

        composeTestRule.onNodeWithText("Desarmado · Sob demanda").assertIsDisplayed()
        composeTestRule.onNodeWithText("Armar").assertIsDisplayed()
        composeTestRule.onNodeWithText("Acessibilidade inativa", substring = true).assertDoesNotExist()

        composeTestRule.onNodeWithText("Armar").performClick()
        composeTestRule.waitForIdle()
        assertEquals("Armar must invoke onArm", 1, armCalls)
        assertEquals(0, disarmCalls)
        assertEquals("Armar must not open DeviceControlSheet", 0, sheetCalls)

        autoDisable = false
        composeTestRule.waitForIdle()

        composeTestRule.onNodeWithText("Desarmado").assertIsDisplayed()
        composeTestRule.onNodeWithText("Desarmado · Sob demanda").assertDoesNotExist()
        composeTestRule.onNodeWithText("Acessibilidade inativa · toque para configurar").assertIsDisplayed()
        composeTestRule.onNodeWithText("Armar").assertIsDisplayed()
    }

    @Test
    fun `DashboardScreen Armar shortcut launches Accessibility Settings directly and resume triggers biometric or disables on cancel`() {
        val vault = Vault(application)
        val serviceClient = TunnelServiceClient(application)
        val nowUnix = System.currentTimeMillis() / 1000L
        val status = TunnelStatus(
            state = TunnelState.CONNECTED,
            detail = "",
            sessionName = "work",
            screenOn = true,
            idleTimeoutSeconds = 300,
            idleRemainingSeconds = 240,
            activeConnections = 1,
            connectedSinceUnix = nowUnix - 60L,
            lastActivityUnix = nowUnix - 10L,
            lastSleepUnix = 0L,
        )
        val quotasState = QuotasUiState()
        val disarmedState = DeviceControlUiState(
            armed = false,
            remainingSeconds = 0,
            accessibilityConnected = false,
            ttlMinutes = 15,
        )
        appPrefs.setDeviceControlEnabled(true)
        appPrefs.setAutoDisableAccessibilityOnDisarm(true)

        var authCalls = 0
        var capturedOnError: ((String) -> Unit)? = null

        testLifecycleOwner = TestLifecycleOwner()
        composeTestRule.setContent {
            ColabTunnelTheme {
                CompositionLocalProvider(LocalLifecycleOwner provides testLifecycleOwner) {
                    DashboardScreen(
                        vault = vault,
                        appPrefs = appPrefs,
                        serviceClient = serviceClient,
                        status = status,
                        isServiceRunning = false,
                        quotasState = quotasState,
                        deviceControlState = disarmedState,
                        onAuthenticate = { _, _, _, onError ->
                            authCalls += 1
                            capturedOnError = onError
                        },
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
        }

        waitForUiCondition("device control card armed shortcut visible") {
            composeTestRule.onAllNodesWithText("Controle Remoto (IA)")
                .fetchSemanticsNodes()
                .isNotEmpty() &&
                composeTestRule.onAllNodesWithText("Armar")
                    .fetchSemanticsNodes()
                    .isNotEmpty()
        }

        composeTestRule.onNodeWithText("Desarmado · Sob demanda").assertIsDisplayed()
        composeTestRule.onNodeWithText("Armar").performClick()
        composeTestRule.waitForIdle()

        val startedActivity = Shadows.shadowOf(application).nextStartedActivity
        assertNotNull(
            "Tapping Armar without accessibility must launch Android Accessibility settings",
            startedActivity,
        )
        assertEquals(Settings.ACTION_ACCESSIBILITY_SETTINGS, startedActivity!!.action)
        composeTestRule.onNodeWithText("Ativação em 3 passos").assertDoesNotExist()
        assertEquals("Opening settings must not trigger biometrics yet", 0, authCalls)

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
        testLifecycleOwner.moveToPaused()
        testLifecycleOwner.moveToResumed()
        waitForUiCondition("biometric prompt triggered on resume after enabling accessibility") {
            authCalls == 1
        }
        assertEquals(
            "Returning with accessibility enabled must trigger biometrics automatically",
            1,
            authCalls,
        )
        val onError = capturedOnError
        assertNotNull("onAuthenticate must receive an onError callback", onError)

        onError!!.invoke("Cancelado")
        composeTestRule.waitForIdle()
        Shadows.shadowOf(Looper.getMainLooper()).idle()

        val startedService = Shadows.shadowOf(application).nextStartedService
        assertNotNull(
            "Cancelling biometrics with autoDisable=true must start the disable-accessibility service action",
            startedService,
        )
        assertEquals(TunnelForegroundService.ACTION_DISABLE_ACCESSIBILITY, startedService!!.action)
        assertEquals(
            TunnelForegroundService::class.java.name,
            startedService.component?.className,
        )
    }

    @Test
    fun `DeviceControlSheet shows auto-disable toggle and 1-tap disable button when disarmed with accessibility enabled`() {
        val serviceClient = TunnelServiceClient(application)
        appPrefs.setDeviceControlEnabled(true)
        appPrefs.setDeviceControlTtlMinutes(30)
        appPrefs.setAutoDisableAccessibilityOnDisarm(true)
        val deviceControlState = DeviceControlUiState(
            armed = false,
            remainingSeconds = 0,
            accessibilityConnected = true,
            tier2RequireConfirm = true,
            disarmOnLock = true,
            ttlMinutes = 15,
        )

        composeTestRule.setContent {
            ColabTunnelTheme {
                DeviceControlSheet(
                    appPrefs = appPrefs,
                    serviceClient = serviceClient,
                    deviceControlState = deviceControlState,
                    accessibilityEnabled = true,
                    onAuthenticate = { _, _, onSuccess, _ -> onSuccess() },
                    onDeviceControlEnabledChange = {},
                    onDismiss = {},
                )
            }
        }

        waitForUiCondition("device control sheet security section visible") {
            composeTestRule.onAllNodesWithText("Segurança")
                .fetchSemanticsNodes()
                .isNotEmpty()
        }
        // The sheet initial state has TTL 15m; "TTL 30m" proves the AppPrefs snapshot load settled.
        waitForUiCondition("device control sheet prefs loaded") {
            composeTestRule.onAllNodesWithText("TTL 30m")
                .fetchSemanticsNodes()
                .isNotEmpty()
        }

        composeTestRule.onNodeWithText("Desativar acessibilidade ao desarmar")
            .performScrollTo()
            .assertIsDisplayed()
        composeTestRule.onNodeWithText("Desligar acessibilidade agora")
            .performScrollTo()
            .assertIsDisplayed()

        composeTestRule.onNodeWithText("Desligar acessibilidade agora").performClick()
        composeTestRule.waitForIdle()
        Shadows.shadowOf(Looper.getMainLooper()).idle()

        val startedService = Shadows.shadowOf(application).nextStartedService
        assertNotNull(
            "Tapping 'Desligar acessibilidade agora' must dispatch the disable-accessibility action",
            startedService,
        )
        assertEquals(TunnelForegroundService.ACTION_DISABLE_ACCESSIBILITY, startedService!!.action)
        assertEquals(
            TunnelForegroundService::class.java.name,
            startedService.component?.className,
        )

        assertTrue(
            "autoDisableAccessibilityOnDisarm must default to true before toggling",
            appPrefs.read().autoDisableAccessibilityOnDisarm,
        )
        composeTestRule.onNodeWithContentDescription("Desativar acessibilidade ao desarmar")
            .performScrollTo()
            .performClick()
        composeTestRule.waitForIdle()
        waitForUiCondition("autoDisableAccessibilityOnDisarm persisted as false") {
            !appPrefs.read().autoDisableAccessibilityOnDisarm
        }
        assertFalse(appPrefs.read().autoDisableAccessibilityOnDisarm)
    }

    // --- Helpers ------------------------------------------------------------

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
        } catch (e: androidx.compose.ui.test.ComposeTimeoutException) {
            throw AssertionError("Timed out waiting for: $description", e)
        }
    }
}
