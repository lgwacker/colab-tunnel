package dev.lgwacker.colabtunnel.service

import dev.lgwacker.colabtunnel.model.TunnelPorts
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.model.formatReconnectCountdown

/**
 * Wire protocol shared between the UI process and `:tunnel` service process,
 * plus pure helpers for notification text/deduplication and wake-lock policy.
 *
 * Only primitives and strings cross the Messenger boundary (R8-safe, no AIDL).
 */
object TunnelIpc {
    // Client -> service
    const val MSG_REGISTER_CLIENT = 1
    const val MSG_UNREGISTER_CLIENT = 2
    const val MSG_REQUEST_REFRESH_QUOTAS = 3
    const val MSG_SYNC_SCREEN_STATE = 4
    const val MSG_STOP_SERVICE = 5
    const val MSG_ARM_DEVICE_CONTROL = 6
    const val MSG_DISARM_DEVICE_CONTROL = 7
    const val MSG_APPROVE_TIER2 = 8
    const val MSG_DENY_TIER2 = 9
    const val MSG_SYNC_DEVICE_CONTROL_PREFS = 10
    const val MSG_DISABLE_ACCESSIBILITY = 11

    // Service -> client
    const val MSG_STATUS_UPDATE = 101
    const val MSG_QUOTAS_UPDATE = 102
    const val MSG_RUNNING_UPDATE = 103
    const val MSG_DEVICE_CONTROL_UPDATE = 104

    const val KEY_STATUS_JSON = "status_json"
    const val KEY_QUOTAS_JSON = "quotas_json"
    const val KEY_QUOTAS_LOADING = "quotas_loading"
    const val KEY_QUOTAS_ERROR = "quotas_error"
    const val KEY_IS_RUNNING = "is_running"
    const val KEY_DEVICE_CONTROL_JSON = "device_control_json"
    const val KEY_APPROVAL_REQUEST_ID = "approval_request_id"
    const val KEY_ARM_TTL_MINUTES = "arm_ttl_minutes"

    fun computeNotificationText(status: TunnelStatus): String {
        val base = when (status.state) {
            TunnelState.STOPPED -> "Parado"
            TunnelState.STANDBY -> "Em espera (toque ou abra o T3)"
            TunnelState.CONNECTING -> status.detail.ifBlank { "Conectando à VM Colab..." }
            TunnelState.RECONNECTING -> {
                val baseDetail = status.detail.ifBlank { "Reconectando à VM Colab..." }
                if (status.reconnectRemainingSeconds > 0) {
                    "$baseDetail · ${formatReconnectCountdown(status.reconnectRemainingSeconds)}"
                } else {
                    baseDetail
                }
            }
            TunnelState.CONNECTED -> "Conectado · T3 :${TunnelPorts.T3}"
            TunnelState.VM_RECYCLING -> "VM reciclando (GitHub Actions)"
            TunnelState.VM_STOPPED -> "VM parada"
            TunnelState.ERROR -> {
                val reason = status.lastError.ifBlank { status.detail }.ifBlank { "desconhecido" }
                "Erro: $reason"
            }
        }
        return if (status.deviceControlArmed) "$base · Controle armado" else base
    }

    fun computeNotificationKey(title: String, status: TunnelStatus, ongoing: Boolean = true): String =
        "${status.state.wireValue}|$title|${computeNotificationText(status)}|$ongoing|${status.deviceControlArmed}"

    fun shouldHoldWakeLock(status: TunnelStatus): Boolean =
        status.state == TunnelState.CONNECTING ||
            status.state == TunnelState.RECONNECTING ||
            (status.state == TunnelState.CONNECTED && !status.screenOn)
}
