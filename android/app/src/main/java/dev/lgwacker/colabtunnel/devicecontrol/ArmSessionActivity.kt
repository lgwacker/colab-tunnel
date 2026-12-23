package dev.lgwacker.colabtunnel.devicecontrol

import android.os.Bundle
import android.widget.Toast
import androidx.fragment.app.FragmentActivity
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.BiometricAuthHelper
import dev.lgwacker.colabtunnel.service.TunnelForegroundService

/**
 * Atividade translúcida aberta pelo Quick Settings Tile quando o controle está desarmado.
 * Exige biometria forte ou PIN do aparelho antes de armar via [TunnelForegroundService.armDeviceControl].
 */
class ArmSessionActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            finish()
            return
        }
        val enabled = runCatching {
            AppPrefs(applicationContext).isDeviceControlEnabled()
        }.getOrDefault(false)
        if (!enabled) {
            Toast.makeText(
                applicationContext,
                "Ative o Controle Remoto (IA) nas configurações do app.",
                Toast.LENGTH_SHORT,
            ).show()
            finish()
            return
        }
        BiometricAuthHelper.authenticate(
            activity = this,
            title = "Armar Controle IA",
            subtitle = "Confirme sua identidade para liberar o controle remoto",
            onSuccess = {
                TunnelForegroundService.armDeviceControl(applicationContext)
                finish()
            },
            onError = { message ->
                Toast.makeText(applicationContext, message, Toast.LENGTH_SHORT).show()
                finish()
            },
        )
    }
}
