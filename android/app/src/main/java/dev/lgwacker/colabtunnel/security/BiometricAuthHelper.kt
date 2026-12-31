package dev.lgwacker.colabtunnel.security

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.TextUtils
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService

/**
 * Autenticação local forte (biometria ou credencial do aparelho) e checagem do
 * serviço de acessibilidade do Controle Remoto.
 */
object BiometricAuthHelper {
    private const val ACCESSIBILITY_SERVICE_CLASS =
        "dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService"

    const val EXTRA_SETTINGS_FRAGMENT_ARG_KEY = ":settings:fragment_args_key"
    const val EXTRA_SETTINGS_SHOW_FRAGMENT_ARGS = ":settings:show_fragment_args"

    /**
     * Abre o BiometricPrompt com biometria forte + PIN/padrão/senha.
     *
     * API 30+: `BIOMETRIC_STRONG or DEVICE_CREDENTIAL`, sem botão negativo.
     * API 29: `setDeviceCredentialAllowed(true)` para compatibilidade.
     */
    fun authenticate(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val manager = BiometricManager.from(activity)
        val authenticators = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_WEAK or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }
        val status = try {
            manager.canAuthenticate(authenticators)
        } catch (_: Exception) {
            BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED
        }
        if (status != BiometricManager.BIOMETRIC_SUCCESS) {
            onError(describeUnavailable(status))
            return
        }

        // Nunca define setNegativeButtonText: é incompatível com DEVICE_CREDENTIAL.
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title.ifBlank { "Confirme sua identidade" })
            .setSubtitle(subtitle.ifBlank { "Use biometria ou PIN do aparelho" })
            .apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    setAllowedAuthenticators(authenticators)
                } else {
                    @Suppress("DEPRECATION")
                    setDeviceCredentialAllowed(true)
                }
            }
            .build()

        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onSuccess()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                val fallback = if (errorCode == BiometricPrompt.ERROR_USER_CANCELED) {
                    "Autenticação cancelada."
                } else {
                    "Falha na autenticação (código $errorCode)."
                }
                onError(errString.toString().trim().ifBlank { fallback })
            }

            override fun onAuthenticationFailed() {
                // Mantém o prompt aberto para uma nova tentativa do usuário.
            }
        }

        try {
            BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                callback,
            ).authenticate(promptInfo)
        } catch (e: Exception) {
            onError(
                e.message?.trim()?.takeIf { it.isNotEmpty() }
                    ?: "Não foi possível iniciar a autenticação.",
            )
        }
    }

    /**
     * `true` somente quando `Settings.Secure.ACCESSIBILITY_ENABLED == 1` e o nosso
     * serviço (`dev.lgwacker.colabtunnel/.devicecontrol.DeviceControlAccessibilityService`)
     * está listado em `ENABLED_ACCESSIBILITY_SERVICES`.
     */
    fun isAccessibilityServiceEnabled(context: Context): Boolean {
        val appContext = context.applicationContext ?: context
        val resolver = appContext.contentResolver
        val enabled = runCatching {
            Settings.Secure.getInt(resolver, Settings.Secure.ACCESSIBILITY_ENABLED, 0)
        }.getOrDefault(0) == 1
        if (!enabled) return false
        val enabledServices = runCatching {
            Settings.Secure.getString(resolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
        }.getOrNull() ?: return false
        val expected = ComponentName(appContext.packageName, ACCESSIBILITY_SERVICE_CLASS)
        val splitter = TextUtils.SimpleStringSplitter(':')
        splitter.setString(enabledServices)
        while (splitter.hasNext()) {
            val flat = splitter.next().trim()
            if (flat.isEmpty()) continue
            val component = ComponentName.unflattenFromString(flat) ?: continue
            if (component == expected) return true
        }
        return false
    }

    fun buildAccessibilitySettingsIntent(context: Context): Intent {
        val appContext = context.applicationContext ?: context
        val componentFlat = ComponentName(appContext, DeviceControlAccessibilityService::class.java)
            .flattenToString()
        val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
            putExtra(EXTRA_SETTINGS_FRAGMENT_ARG_KEY, componentFlat)
            putExtra(
                EXTRA_SETTINGS_SHOW_FRAGMENT_ARGS,
                Bundle().apply { putString(EXTRA_SETTINGS_FRAGMENT_ARG_KEY, componentFlat) },
            )
        }
        if (context !is Activity) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        return intent
    }

    fun openAccessibilitySettings(context: Context): Boolean {
        return try {
            context.startActivity(buildAccessibilitySettingsIntent(context))
            true
        } catch (_: Exception) {
            val fallbackIntent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
                if (context !is Activity) {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            }
            try {
                context.startActivity(fallbackIntent)
                true
            } catch (_: Exception) {
                false
            }
        }
    }

    private fun describeUnavailable(status: Int): String = when (status) {
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
            "Cadastre uma biometria ou bloqueio de tela (PIN/padrão/senha) para continuar."
        BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
            "Este aparelho não tem hardware de biometria; use o bloqueio de tela."
        BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
            "Autenticação indisponível no momento. Tente novamente."
        BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
            "Atualize a segurança do sistema para usar a biometria."
        else ->
            "Não foi possível validar sua identidade neste aparelho (código $status)."
    }
}
