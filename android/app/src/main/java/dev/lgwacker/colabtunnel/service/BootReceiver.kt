package dev.lgwacker.colabtunnel.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.updater.AppUpdater
import java.io.File

/**
 * Restarts the tunnel in standby after boot / quickboot / package update when
 * auto-start is enabled and a vault config exists. Runs in the `:tunnel` process.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action !in HANDLED_ACTIONS) return
        val appContext = context.applicationContext
        if (action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            cleanupCachedUpdateApks(appContext.cacheDir)
        }
        val prefs = AppPrefs(appContext)
        if (!prefs.isAutoStartOnBoot()) return
        val vault = Vault(appContext)
        if (!vault.hasConfig()) return
        when (action) {
            Intent.ACTION_BOOT_COMPLETED,
            ACTION_QUICKBOOT_POWERON,
            ACTION_HTC_QUICKBOOT_POWERON,
            -> {
                // Boot novo: com auto-start ligado, honra o início mesmo após uma parada anterior.
                prefs.setExplicitlyStopped(false)
            }
            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                // Em atualização do APK, respeita uma parada explícita do usuário.
                if (prefs.isExplicitlyStopped()) return
            }
            else -> return
        }
        try {
            TunnelForegroundService.startStandby(appContext)
        } catch (t: Throwable) {
            Log.w(TAG, "Não foi possível iniciar o túnel em espera ($action)", t)
        }
    }

    companion object {
        private const val TAG = "BootReceiver"
        const val ACTION_QUICKBOOT_POWERON = "android.intent.action.QUICKBOOT_POWERON"
        const val ACTION_HTC_QUICKBOOT_POWERON = "com.htc.intent.action.QUICKBOOT_POWERON"

        private val HANDLED_ACTIONS = setOf(
            Intent.ACTION_BOOT_COMPLETED,
            ACTION_QUICKBOOT_POWERON,
            ACTION_HTC_QUICKBOOT_POWERON,
            Intent.ACTION_MY_PACKAGE_REPLACED,
        )

        internal fun cleanupCachedUpdateApks(cacheDir: File?) {
            if (cacheDir == null) return
            val updatesDir = File(cacheDir, AppUpdater.UPDATES_CACHE_SUBDIR)
            if (!updatesDir.exists()) return
            try {
                if (!updatesDir.deleteRecursively()) {
                    Log.w(TAG, "Não foi possível limpar completamente o cache de atualizações")
                }
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao limpar o cache de atualizações", t)
            }
        }
    }
}
