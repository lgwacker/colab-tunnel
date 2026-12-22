package dev.lgwacker.colabtunnel.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.lgwacker.colabtunnel.security.Vault

/**
 * Restarts the tunnel in standby after a device reboot when a vault was previously imported.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val appContext = context.applicationContext
        val vault = Vault(appContext)
        if (!vault.hasConfig()) return
        TunnelForegroundService.startStandby(appContext)
    }
}
