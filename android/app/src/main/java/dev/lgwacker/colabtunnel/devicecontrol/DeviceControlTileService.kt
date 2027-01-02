package dev.lgwacker.colabtunnel.devicecontrol

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.lgwacker.colabtunnel.R
import dev.lgwacker.colabtunnel.service.TunnelForegroundService

/**
 * Bloco nas Configurações Rápidas: com o controle armado, um toque desarma na hora
 * (kill switch sem biometria); desarmado, abre [ArmSessionActivity] para armar com biometria/PIN.
 */
class DeviceControlTileService : TileService() {

    override fun onTileAdded() {
        super.onTileAdded()
        applyArmedState(isCurrentlyArmed())
    }

    override fun onStartListening() {
        super.onStartListening()
        applyArmedState(isCurrentlyArmed())
    }

    override fun onClick() {
        super.onClick()
        if (isCurrentlyArmed()) {
            // Kill switch de 1 toque: revoga imediatamente, sem biometria.
            TunnelForegroundService.disarmDeviceControl(applicationContext)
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

    private fun isCurrentlyArmed(): Boolean = DeviceControlRuntimeMarker(applicationContext)
        .isCurrentlyArmed(SystemClock.elapsedRealtime(), currentBootCount())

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
}
