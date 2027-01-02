package dev.lgwacker.colabtunnel.updater

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import androidx.core.content.IntentCompat

class UpdateInstallReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent == null) return
        if (intent.action != null && intent.action != ACTION_INSTALL_STATUS) return
        if (!intent.hasExtra(PackageInstaller.EXTRA_STATUS)) return
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        val statusMessage = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmIntent = IntentCompat.getParcelableExtra(
                    intent,
                    Intent.EXTRA_INTENT,
                    Intent::class.java,
                )
                if (confirmIntent == null) {
                    AppUpdater.updateInstallState(
                        UpdateInstallState.Failed(
                            status,
                            "Confirmação de instalação indisponível.",
                        ),
                    )
                    return
                }
                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                AppUpdater.updateInstallState(UpdateInstallState.PendingUserAction)
                try {
                    context.startActivity(confirmIntent)
                } catch (e: Exception) {
                    AppUpdater.updateInstallState(
                        UpdateInstallState.Failed(
                            status,
                            "Não foi possível abrir a confirmação de instalação: ${
                                e.message?.takeIf { it.isNotBlank() } ?: "erro desconhecido"
                            }",
                        ),
                    )
                }
            }

            PackageInstaller.STATUS_SUCCESS -> {
                AppUpdater.updateInstallState(UpdateInstallState.Succeeded)
            }

            PackageInstaller.STATUS_FAILURE_ABORTED -> {
                AppUpdater.updateInstallState(
                    UpdateInstallState.Failed(status, "Atualização cancelada.", isAborted = true),
                )
            }

            PackageInstaller.STATUS_FAILURE_BLOCKED -> {
                AppUpdater.updateInstallState(
                    UpdateInstallState.Failed(status, "Instalação bloqueada pelo sistema."),
                )
            }

            PackageInstaller.STATUS_FAILURE_CONFLICT -> {
                AppUpdater.updateInstallState(
                    UpdateInstallState.Failed(
                        status,
                        "Conflito com a versão instalada (verifique a assinatura do APK).",
                    ),
                )
            }

            PackageInstaller.STATUS_FAILURE_INCOMPATIBLE -> {
                AppUpdater.updateInstallState(
                    UpdateInstallState.Failed(status, "APK incompatível com este dispositivo."),
                )
            }

            PackageInstaller.STATUS_FAILURE_INVALID -> {
                AppUpdater.updateInstallState(
                    UpdateInstallState.Failed(status, "Arquivo APK inválido ou corrompido."),
                )
            }

            PackageInstaller.STATUS_FAILURE_STORAGE -> {
                AppUpdater.updateInstallState(
                    UpdateInstallState.Failed(status, "Espaço insuficiente para instalar a atualização."),
                )
            }

            else -> {
                val message = statusMessage?.trim()?.takeIf { it.isNotEmpty() }
                    ?: "Falha ao instalar a atualização (código $status)."
                AppUpdater.updateInstallState(UpdateInstallState.Failed(status, message))
            }
        }
    }

    companion object {
        const val ACTION_INSTALL_STATUS = "dev.lgwacker.colabtunnel.updater.ACTION_INSTALL_STATUS"
        const val EXTRA_SESSION_ID = "dev.lgwacker.colabtunnel.updater.EXTRA_SESSION_ID"
    }
}
