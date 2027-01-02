package dev.lgwacker.colabtunnel

import android.app.Application
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlBridge
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.service.TunnelForegroundService
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.android.controller.ServiceController
import org.robolectric.annotation.Config

/**
 * Lightweight compatibility smoke tests exercising app startup paths on the
 * minimum supported SDK (API 29 / Android 10 / Q).
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [29])
class MinSdk29CompatSmokeTest {

    private lateinit var application: Application
    private val serviceControllers = mutableListOf<ServiceController<out Service>>()

    @Before
    fun setUp() {
        application = ApplicationProvider.getApplicationContext()
        // On API 26-32, ContextCompat.registerReceiver(..., RECEIVER_NOT_EXPORTED) checks the
        // signature permission merged from androidx.core; Robolectric does not auto-grant it.
        Shadows.shadowOf(application).grantPermissions(
            "${application.packageName}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION",
        )
        DeviceControlBridge.gate.disarm()
        DeviceControlBridge.accessibilityService = null
        DeviceControlBridge.onDisableAccessibilityOverride = null
        DeviceControlBridge.onAccessibilityConnectionChanged = null
        DeviceControlBridge.cancelAllPendingApprovals()
        DeviceControlAccessibilityService.disableSelfForTest = null
        DeviceControlAccessibilityService.resetReturnTestHooks()
    }

    @After
    fun tearDown() {
        try {
            serviceControllers.reversed().forEach { controller -> controller.destroy() }
            serviceControllers.clear()
        } finally {
            DeviceControlBridge.gate.disarm()
            DeviceControlBridge.accessibilityService = null
            DeviceControlBridge.onDisableAccessibilityOverride = null
            DeviceControlBridge.onAccessibilityConnectionChanged = null
            DeviceControlBridge.cancelAllPendingApprovals()
            DeviceControlAccessibilityService.disableSelfForTest = null
            DeviceControlAccessibilityService.resetReturnTestHooks()
        }
    }

    @Test
    fun appPrefs_readsAndPersistsDefaultsOnApi29() {
        assertEquals(Build.VERSION_CODES.Q, Build.VERSION.SDK_INT)

        val prefs = AppPrefs(application)
        val defaults = prefs.read()
        assertTrue(defaults.autoStartOnBoot)
        assertFalse(defaults.explicitlyStopped)
        assertEquals(
            AppPrefs.DEFAULT_DEVICE_CONTROL_TTL_MINUTES,
            defaults.deviceControlTtlMinutes,
        )

        prefs.setAutoStartOnBoot(false)
        val reloaded = AppPrefs(application).read()
        assertFalse(reloaded.autoStartOnBoot)
        assertFalse(AppPrefs(application).isAutoStartOnBoot())
    }

    @Test
    fun tunnelForegroundService_createsHandlesDisarmAndDestroysOnApi29() {
        assertEquals(Build.VERSION_CODES.Q, Build.VERSION.SDK_INT)

        val controller = Robolectric.buildService(TunnelForegroundService::class.java).create()
        serviceControllers.add(controller)
        val service = controller.get()

        DeviceControlBridge.gate.arm(
            ttlSeconds = 60,
            requireConfirmTier2 = true,
            disarmOnLock = true,
        )
        assertTrue(DeviceControlBridge.isArmed())

        val intent = Intent(application, TunnelForegroundService::class.java)
            .setAction(TunnelForegroundService.ACTION_DISARM_DEVICE_CONTROL)
        service.onStartCommand(intent, 0, 1)
        Shadows.shadowOf(Looper.getMainLooper()).idle()

        assertFalse(DeviceControlBridge.isArmed())

        serviceControllers.remove(controller)
        controller.destroy()
    }

    @Test
    fun accessibilityService_createsAndDisablesSafelyOnApi29() {
        assertEquals(Build.VERSION_CODES.Q, Build.VERSION.SDK_INT)

        val controller =
            Robolectric.buildService(DeviceControlAccessibilityService::class.java).create()
        serviceControllers.add(controller)
        val service = controller.get()

        val disableSelfCalls = mutableListOf<DeviceControlAccessibilityService>()
        DeviceControlAccessibilityService.disableSelfForTest = { disabled ->
            disableSelfCalls.add(disabled)
        }

        service.disableSelfSafely()
        Shadows.shadowOf(Looper.getMainLooper()).idle()

        assertEquals(1, disableSelfCalls.size)
        assertSame(service, disableSelfCalls.single())

        serviceControllers.remove(controller)
        controller.destroy()
    }
}
