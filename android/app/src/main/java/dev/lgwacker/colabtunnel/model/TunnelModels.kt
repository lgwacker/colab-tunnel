package dev.lgwacker.colabtunnel.model

import org.json.JSONObject
import java.util.Locale

/** Tunnel lifecycle states emitted by the Go engine. */
enum class TunnelState(val wireValue: String) {
    STOPPED("STOPPED"),
    STANDBY("STANDBY"),
    CONNECTING("CONNECTING"),
    CONNECTED("CONNECTED"),
    VM_RECYCLING("VM_RECYCLING"),
    VM_STOPPED("VM_STOPPED"),
    ERROR("ERROR");

    companion object {
        fun fromWire(value: String?): TunnelState {
            val normalized = value?.trim()?.uppercase(Locale.US).orEmpty()
            return entries.firstOrNull { it.wireValue == normalized } ?: STOPPED
        }
    }
}

val TunnelState.displayLabel: String
    get() = when (this) {
        TunnelState.STOPPED -> "Parado"
        TunnelState.STANDBY -> "Em espera"
        TunnelState.CONNECTING -> "Conectando..."
        TunnelState.CONNECTED -> "Conectado"
        TunnelState.VM_RECYCLING -> "VM reciclando"
        TunnelState.VM_STOPPED -> "VM parada"
        TunnelState.ERROR -> "Erro"
    }

val TunnelState.shortDescription: String
    get() = when (this) {
        TunnelState.STOPPED -> "Serviço parado. Toque em Conectar para iniciar o túnel."
        TunnelState.STANDBY -> "Aguardando atividade do T3 ou um toque em Conectar."
        TunnelState.CONNECTING -> "Estabelecendo túnel SSH com a VM Colab..."
        TunnelState.CONNECTED -> "Túnel ativo — conexões abertas sob demanda."
        TunnelState.VM_RECYCLING -> "A VM está sendo reciclada pelo GitHub Actions."
        TunnelState.VM_STOPPED -> "A VM Colab está desligada no momento."
        TunnelState.ERROR -> "O túnel encontrou um erro."
    }

/** Fixed local ports exposed by the on-demand tunnel. */
object TunnelPorts {
    const val T3 = 49378
    const val OPENCODE = 49377
    const val SOCKS5 = 49379

    val adbForwardCommands: List<String> = listOf(
        "adb forward tcp:$T3 tcp:$T3",
        "adb forward tcp:$OPENCODE tcp:$OPENCODE",
    )
}

/** Per-channel counters reported by the Go engine. */
data class ChannelStatus(
    val port: Int,
    val enabled: Boolean,
    val active: Int,
    val txBytes: Long,
    val rxBytes: Long,
) {
    companion object {
        fun fromJson(name: String, json: JSONObject?): ChannelStatus {
            val defaultPort = defaultPortFor(name)
            if (json == null) {
                return ChannelStatus(
                    port = defaultPort,
                    enabled = false,
                    active = 0,
                    txBytes = 0L,
                    rxBytes = 0L,
                )
            }
            return ChannelStatus(
                port = json.optInt("port", defaultPort),
                enabled = json.optBoolean("enabled", false),
                active = json.optInt("active", 0).coerceAtLeast(0),
                txBytes = json.optLong("tx_bytes", 0L).coerceAtLeast(0L),
                rxBytes = json.optLong("rx_bytes", 0L).coerceAtLeast(0L),
            )
        }

        fun defaultPortFor(name: String): Int = when (name.lowercase(Locale.US)) {
            "t3" -> TunnelPorts.T3
            "opencode" -> TunnelPorts.OPENCODE
            "socks5" -> TunnelPorts.SOCKS5
            else -> 0
        }
    }
}

/** Immutable snapshot of the JSON status payload emitted by the Go engine. */
data class TunnelStatus(
    val state: TunnelState = TunnelState.STOPPED,
    val detail: String = "",
    val sessionName: String = "work",
    val screenOn: Boolean = true,
    val idleTimeoutSeconds: Int = 300,
    val idleRemainingSeconds: Int = 300,
    val activeConnections: Int = 0,
    val connectedSinceUnix: Long = 0L,
    val lastActivityUnix: Long = 0L,
    val channels: Map<String, ChannelStatus> = emptyMap(),
    val lastError: String = "",
) {
    val t3: ChannelStatus get() = channels[KEY_T3] ?: DEFAULT_T3
    val opencode: ChannelStatus get() = channels[KEY_OPENCODE] ?: DEFAULT_OPENCODE
    val socks5: ChannelStatus get() = channels[KEY_SOCKS5] ?: DEFAULT_SOCKS5

    /** True only while the tunnel holds a wake lock for an active/connecting SSH session. */
    val isActive: Boolean
        get() = state == TunnelState.CONNECTING || state == TunnelState.CONNECTED

    val isRunning: Boolean
        get() = state != TunnelState.STOPPED

    companion object {
        const val KEY_T3 = "t3"
        const val KEY_OPENCODE = "opencode"
        const val KEY_SOCKS5 = "socks5"

        private val DEFAULT_T3 = ChannelStatus(TunnelPorts.T3, false, 0, 0L, 0L)
        private val DEFAULT_OPENCODE = ChannelStatus(TunnelPorts.OPENCODE, false, 0, 0L, 0L)
        private val DEFAULT_SOCKS5 = ChannelStatus(TunnelPorts.SOCKS5, false, 0, 0L, 0L)

        fun fromJson(raw: String): TunnelStatus {
            if (raw.isBlank()) return TunnelStatus()
            val root = try {
                JSONObject(raw)
            } catch (_: Exception) {
                return TunnelStatus(lastError = "Status JSON inválido")
            }

            val channelsJson = root.optJSONObject("channels")
            val channels = LinkedHashMap<String, ChannelStatus>()
            for (name in listOf(KEY_T3, KEY_OPENCODE, KEY_SOCKS5)) {
                channels[name] = ChannelStatus.fromJson(name, channelsJson?.optJSONObject(name))
            }
            if (channelsJson != null) {
                val keys = channelsJson.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    if (!channels.containsKey(key)) {
                        channels[key] = ChannelStatus.fromJson(key, channelsJson.optJSONObject(key))
                    }
                }
            }

            return TunnelStatus(
                state = TunnelState.fromWire(root.optString("state", "")),
                detail = root.optString("detail", ""),
                sessionName = root.optString("session_name", "work"),
                screenOn = root.optBoolean("screen_on", true),
                idleTimeoutSeconds = root.optInt("idle_timeout_seconds", 300).coerceAtLeast(0),
                idleRemainingSeconds = root.optInt("idle_remaining_seconds", 300).coerceAtLeast(0),
                activeConnections = root.optInt("active_connections", 0).coerceAtLeast(0),
                connectedSinceUnix = root.optLong("connected_since_unix", 0L).coerceAtLeast(0L),
                lastActivityUnix = root.optLong("last_activity_unix", 0L).coerceAtLeast(0L),
                channels = channels,
                lastError = root.optString("last_error", ""),
            )
        }
    }
}

/** Parsed response of [dev.lgwacker.colabtunnel.mobile.Mobile.exchangeOAuthCode]. */
data class OAuthTokenResponse(
    val accessToken: String,
    val refreshToken: String,
    val expiresIn: Long,
) {
    companion object {
        fun fromJson(raw: String): OAuthTokenResponse {
            val obj = JSONObject(raw)
            return OAuthTokenResponse(
                accessToken = obj.optString("access_token", ""),
                refreshToken = obj.optString("refresh_token", ""),
                expiresIn = obj.optLong("expires_in", 0L).coerceAtLeast(0L),
            )
        }
    }
}

/** Human-readable byte counter (binary units, matching Android/network conventions). */
fun formatBytes(bytes: Long): String {
    val value = bytes.coerceAtLeast(0L)
    val kb = 1024.0
    val mb = kb * 1024.0
    val gb = mb * 1024.0
    return when {
        value < 1024L -> "$value B"
        value < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", value / kb)
        value < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1f MB", value / mb)
        else -> String.format(Locale.US, "%.2f GB", value / gb)
    }
}

/** Formats the idle countdown shown on the dashboard. */
fun formatIdleCountdown(idleTimeoutSeconds: Int, idleRemainingSeconds: Int): String {
    if (idleTimeoutSeconds <= 0) return "Sem timeout"
    val remaining = idleRemainingSeconds.coerceAtLeast(0)
    val minutes = remaining / 60
    val seconds = remaining % 60
    return if (minutes > 0) {
        "${minutes}m ${seconds.toString().padStart(2, '0')}s"
    } else {
        "${seconds}s"
    }
}
