package dev.lgwacker.colabtunnel.devicecontrol

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.Settings
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import dev.lgwacker.colabtunnel.R
import dev.lgwacker.colabtunnel.service.TunnelForegroundService
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Bloco nas Configurações Rápidas: com o controle armado, um toque desarma na hora
 * (kill switch sem biometria); desarmado, abre [ArmSessionActivity] para armar com biometria/PIN.
 *
 * Leituras do marcador de runtime acontecem fora da main thread, em um executor dedicado; o
 * [onClick] decide pelo cache em memória (com fallback de leitura única no cold start) para
 * manter o kill switch de 1 toque sem I/O de disco na main thread.
 */
class DeviceControlTileService : TileService() {

    @Volatile
    private var cachedMarker: RuntimeArmedMarker? = null

    @Volatile
    private var cachedBootCount: Int = BOOT_COUNT_UNREAD

    @Volatile
    private var tileDestroyed: Boolean = false

    private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }

    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "DeviceControlTile-io").apply { isDaemon = true }
    }

    override fun onTileAdded() {
        super.onTileAdded()
        refreshArmedState()
    }

    override fun onStartListening() {
        super.onStartListening()
        refreshArmedState()
    }

    override fun onDestroy() {
        tileDestroyed = true
        ioExecutor.shutdown()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (isCurrentlyArmedImmediate()) {
            // Kill switch de 1 toque: revoga imediatamente, sem biometria.
            TunnelForegroundService.disarmDeviceControl(applicationContext)
            cachedMarker = null
            applyArmedState(armed = false)
            return
        }
        val intent = Intent(applicationContext, ArmSessionActivity::class.java).apply {
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_SINGLE_TOP,
            )
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pendingIntent = PendingIntent.getActivity(
                applicationContext,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pendingIntent)
        } else {
            launchActivityAndCollapseLegacy(intent)
        }
    }

    @Suppress("DEPRECATION")
    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun launchActivityAndCollapseLegacy(intent: Intent) {
        startActivityAndCollapse(intent)
    }

    private fun refreshArmedState() {
        if (tileDestroyed) return
        try {
            ioExecutor.execute {
                if (tileDestroyed) return@execute
                val bootCount = currentBootCount()
                val marker = readMarkerLockFree()
                cachedBootCount = bootCount
                cachedMarker = marker
                val armed = isMarkerArmed(marker, SystemClock.elapsedRealtime(), bootCount)
                if (tileDestroyed) return@execute
                mainHandler.post {
                    if (!tileDestroyed) {
                        applyArmedState(armed)
                    }
                }
            }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "Executor de I/O do tile já encerrado", e)
        }
    }

    private fun isCurrentlyArmedImmediate(): Boolean {
        val nowElapsedMs = SystemClock.elapsedRealtime()
        val bootCount = cachedBootCount.takeIf { it != BOOT_COUNT_UNREAD }
            ?: currentBootCount().also { cachedBootCount = it }
        val marker = cachedMarker ?: readMarkerLockFree().also { cachedMarker = it }
        return isMarkerArmed(marker, nowElapsedMs, bootCount)
    }

    private fun isMarkerArmed(
        marker: RuntimeArmedMarker,
        nowElapsedMs: Long,
        bootCount: Int,
    ): Boolean {
        if (!marker.armed) return false
        if (marker.expiresElapsedMs <= nowElapsedMs) return false
        if (bootCount >= 0 && marker.bootCount >= 0 && marker.bootCount != bootCount) {
            return false
        }
        return true
    }

    private fun readMarkerLockFree(): RuntimeArmedMarker = try {
        DeviceControlRuntimeMarker(applicationContext).read()
    } catch (_: Throwable) {
        RuntimeArmedMarker()
    }

    private fun currentBootCount(): Int = runCatching {
        Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, 0)
    }.getOrDefault(0)

    private fun applyArmedState(armed: Boolean) {
        val tile: Tile = qsTile ?: return
        tile.state = if (armed) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.tile_device_control_label)
        tile.subtitle = if (armed) "Armado" else "Desarmado"
        tile.updateTile()
    }

    companion object {
        private const val TAG = "DeviceControlTile"
        private const val BOOT_COUNT_UNREAD = Int.MIN_VALUE
    }
}
