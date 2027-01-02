package dev.lgwacker.colabtunnel.devicecontrol

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import android.widget.Toast
import androidx.fragment.app.FragmentActivity
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.AppPrefsSnapshot
import dev.lgwacker.colabtunnel.security.BiometricAuthHelper
import dev.lgwacker.colabtunnel.service.TunnelForegroundService

/**
 * Atividade translúcida aberta pelo Quick Settings Tile quando o controle está desarmado.
 *
 * Fluxo:
 * - Se o serviço de acessibilidade já está habilitado: exige biometria forte ou PIN do aparelho
 *   e arma via [TunnelForegroundService.armDeviceControl].
 * - Se ainda não está habilitado: mostra orientação, abre as configurações de acessibilidade
 *   (na mesma task, para que o botão Voltar retorne a esta atividade) e, ao voltar com o serviço
 *   ativo dentro do prazo [PENDING_ARM_EXPIRY_MS], exige biometria e arma.
 * - Se a autenticação falhar depois de o usuário ter habilitado a acessibilidade durante o fluxo
 *   e `autoDisableAccessibilityOnDisarm` estiver ativo, desabilita o serviço novamente.
 */
class ArmSessionActivity : FragmentActivity() {

    private var waitingForAccessibility: Boolean = false
    private var hasPausedForSettings: Boolean = false
    private var waitingDeadlineElapsedMs: Long = 0L
    private var biometricLaunched: Boolean = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            waitingForAccessibility = savedInstanceState.getBoolean(KEY_WAITING_FOR_ACCESSIBILITY)
            hasPausedForSettings = savedInstanceState.getBoolean(KEY_HAS_PAUSED_FOR_SETTINGS)
            waitingDeadlineElapsedMs = savedInstanceState.getLong(KEY_WAITING_DEADLINE_ELAPSED_MS)
            biometricLaunched = savedInstanceState.getBoolean(KEY_BIOMETRIC_LAUNCHED)
            if (!waitingForAccessibility) {
                finish()
            }
            return
        }
        startFlow()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_WAITING_FOR_ACCESSIBILITY, waitingForAccessibility)
        outState.putBoolean(KEY_HAS_PAUSED_FOR_SETTINGS, hasPausedForSettings)
        outState.putLong(KEY_WAITING_DEADLINE_ELAPSED_MS, waitingDeadlineElapsedMs)
        outState.putBoolean(KEY_BIOMETRIC_LAUNCHED, biometricLaunched)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (!waitingForAccessibility && !biometricLaunched) {
            startFlow()
        }
    }

    override fun onPause() {
        super.onPause()
        if (waitingForAccessibility) {
            hasPausedForSettings = true
        }
    }

    override fun onResume() {
        super.onResume()
        // O Android entrega onStart/onResume iniciais antes de onPause quando onCreate abre
        // as configurações de acessibilidade; só processa o retorno após um onPause real.
        if (!waitingForAccessibility || !hasPausedForSettings || biometricLaunched) return
        runCatching { AppPrefs(applicationContext).clearPendingArmReturnAsync() }
        waitingForAccessibility = false
        hasPausedForSettings = false
        val deadlineElapsedMs = waitingDeadlineElapsedMs
        val expired = deadlineElapsedMs > 0L && elapsedRealtimeProvider() > deadlineElapsedMs
        waitingDeadlineElapsedMs = 0L
        if (expired || !accessibilityEnabledChecker(applicationContext)) {
            finish()
            return
        }
        launchBiometricAuth(enabledDuringFlow = true)
    }

    override fun onDestroy() {
        if (!isChangingConfigurations && (isFinishing || !waitingForAccessibility)) {
            runCatching { AppPrefs(applicationContext).clearPendingArmReturnAsync() }
        }
        super.onDestroy()
    }

    private fun startFlow() {
        val prefs = runCatching { prefsReader(applicationContext) }.getOrNull()
        if (prefs?.deviceControlEnabled != true) {
            Toast.makeText(
                applicationContext,
                "Ative o Controle Remoto (IA) nas configurações do app.",
                Toast.LENGTH_SHORT,
            ).show()
            finish()
            return
        }
        if (accessibilityEnabledChecker(applicationContext)) {
            launchBiometricAuth(enabledDuringFlow = false)
            return
        }
        waitingForAccessibility = true
        hasPausedForSettings = false
        val deadline = elapsedRealtimeProvider() + PENDING_ARM_EXPIRY_MS
        waitingDeadlineElapsedMs = deadline
        runCatching {
            AppPrefs(applicationContext).setPendingArmReturnAsync(
                AppPrefs.PENDING_ARM_TARGET_TILE,
                deadline,
            )
        }
        Toast.makeText(applicationContext, ACCESSIBILITY_GUIDANCE_TOAST, Toast.LENGTH_LONG).show()
        if (!BiometricAuthHelper.openAccessibilitySettings(this)) {
            handleAccessibilitySettingsLaunchFailure()
        }
    }

    private fun handleAccessibilitySettingsLaunchFailure() {
        waitingForAccessibility = false
        hasPausedForSettings = false
        waitingDeadlineElapsedMs = 0L
        runCatching { AppPrefs(applicationContext).clearPendingArmReturnAsync() }
        Toast.makeText(
            applicationContext,
            "Não foi possível abrir as configurações de acessibilidade.",
            Toast.LENGTH_SHORT,
        ).show()
        finish()
    }

    private fun launchBiometricAuth(enabledDuringFlow: Boolean) {
        biometricLaunched = true
        authenticator(
            this,
            "Armar Controle IA",
            "Confirme sua identidade para liberar o controle remoto",
            {
                onArmCommand(applicationContext)
                finish()
            },
            { message ->
                if (enabledDuringFlow) {
                    val autoDisable = runCatching {
                        prefsReader(applicationContext).autoDisableAccessibilityOnDisarm
                    }.getOrDefault(true)
                    if (autoDisable) {
                        onDisableAccessibilityCommand(applicationContext)
                    }
                }
                Toast.makeText(applicationContext, message, Toast.LENGTH_SHORT).show()
                finish()
            },
        )
    }

    companion object {
        const val PENDING_ARM_EXPIRY_MS: Long = AppPrefs.PENDING_ARM_WINDOW_MS
        const val ACCESSIBILITY_GUIDANCE_TOAST = "Ative \"Controle Remoto Colab Tunnel\" e volte para armar."

        private const val KEY_WAITING_FOR_ACCESSIBILITY = "arm_waiting_for_accessibility"
        private const val KEY_HAS_PAUSED_FOR_SETTINGS = "arm_has_paused_for_settings"
        private const val KEY_WAITING_DEADLINE_ELAPSED_MS = "arm_waiting_deadline_elapsed_ms"
        private const val KEY_BIOMETRIC_LAUNCHED = "arm_biometric_launched"

        private val defaultAccessibilityEnabledChecker: (Context) -> Boolean = {
            BiometricAuthHelper.isAccessibilityServiceEnabled(it)
        }
        private val defaultPrefsReader: (Context) -> AppPrefsSnapshot = { AppPrefs(it).read() }
        private val defaultAuthenticator: (FragmentActivity, String, String, () -> Unit, (String) -> Unit) -> Unit =
            { activity, title, subtitle, onSuccess, onError ->
                BiometricAuthHelper.authenticate(activity, title, subtitle, onSuccess, onError)
            }
        private val defaultOnArmCommand: (Context) -> Unit = {
            TunnelForegroundService.armDeviceControl(it)
        }
        private val defaultOnDisableAccessibilityCommand: (Context) -> Unit = {
            TunnelForegroundService.disableAccessibility(it)
        }
        private val defaultElapsedRealtimeProvider: () -> Long = { SystemClock.elapsedRealtime() }

        internal var accessibilityEnabledChecker: (Context) -> Boolean =
            defaultAccessibilityEnabledChecker
        internal var prefsReader: (Context) -> AppPrefsSnapshot = defaultPrefsReader
        internal var authenticator: (FragmentActivity, String, String, () -> Unit, (String) -> Unit) -> Unit =
            defaultAuthenticator
        internal var onArmCommand: (Context) -> Unit = defaultOnArmCommand
        internal var onDisableAccessibilityCommand: (Context) -> Unit =
            defaultOnDisableAccessibilityCommand
        internal var elapsedRealtimeProvider: () -> Long = defaultElapsedRealtimeProvider

        internal fun resetTestHooks() {
            accessibilityEnabledChecker = defaultAccessibilityEnabledChecker
            prefsReader = defaultPrefsReader
            authenticator = defaultAuthenticator
            onArmCommand = defaultOnArmCommand
            onDisableAccessibilityCommand = defaultOnDisableAccessibilityCommand
            elapsedRealtimeProvider = defaultElapsedRealtimeProvider
        }
    }
}
