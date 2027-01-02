package dev.lgwacker.colabtunnel.model

import androidx.compose.runtime.Immutable
import org.json.JSONObject
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlin.math.abs
import kotlin.math.floor
import kotlin.math.round
import kotlin.math.roundToInt
import kotlin.math.roundToLong

/** Tunnel lifecycle states emitted by the Go engine. */
enum class TunnelState(val wireValue: String) {
    STOPPED("STOPPED"),
    STANDBY("STANDBY"),
    CONNECTING("CONNECTING"),
    RECONNECTING("RECONNECTING"),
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
        TunnelState.RECONNECTING -> "Reconectando..."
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
        TunnelState.RECONNECTING -> "Sustentando túnel — reconectando automaticamente..."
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
    const val DEVICE_CONTROL = 49380

    val adbForwardCommands: List<String> = listOf(
        "adb forward tcp:$T3 tcp:$T3",
        "adb forward tcp:$OPENCODE tcp:$OPENCODE",
    )
}

/** Per-channel counters reported by the Go engine. */
@Immutable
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
            "device_control" -> TunnelPorts.DEVICE_CONTROL
            else -> 0
        }
    }
}

/** Immutable snapshot of the JSON status payload emitted by the Go engine. */
@Immutable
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
    val lastSleepUnix: Long = 0L,
    val channels: Map<String, ChannelStatus> = emptyMap(),
    val lastError: String = "",
    val deviceControlArmed: Boolean = false,
    val reconnectGraceSeconds: Int = TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS,
    val reconnectRemainingSeconds: Int = 0,
) {
    val t3: ChannelStatus get() = channels[KEY_T3] ?: DEFAULT_T3
    val opencode: ChannelStatus get() = channels[KEY_OPENCODE] ?: DEFAULT_OPENCODE
    val socks5: ChannelStatus get() = channels[KEY_SOCKS5] ?: DEFAULT_SOCKS5
    val deviceControl: ChannelStatus get() = channels[KEY_DEVICE_CONTROL] ?: DEFAULT_DEVICE_CONTROL

    /** True only while the tunnel holds a wake lock for an active/connecting/reconnecting SSH session. */
    val isActive: Boolean
        get() = state == TunnelState.CONNECTING ||
            state == TunnelState.RECONNECTING ||
            state == TunnelState.CONNECTED

    val isRunning: Boolean
        get() = state != TunnelState.STOPPED

    companion object {
        const val KEY_T3 = "t3"
        const val KEY_OPENCODE = "opencode"
        const val KEY_SOCKS5 = "socks5"
        const val KEY_DEVICE_CONTROL = "device_control"
        const val DEFAULT_RECONNECT_GRACE_SECONDS = 120

        private val DEFAULT_T3 = ChannelStatus(TunnelPorts.T3, false, 0, 0L, 0L)
        private val DEFAULT_OPENCODE = ChannelStatus(TunnelPorts.OPENCODE, false, 0, 0L, 0L)
        private val DEFAULT_SOCKS5 = ChannelStatus(TunnelPorts.SOCKS5, false, 0, 0L, 0L)
        private val DEFAULT_DEVICE_CONTROL = ChannelStatus(TunnelPorts.DEVICE_CONTROL, false, 0, 0L, 0L)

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

            val reconnectGraceSeconds = if (
                root.has("reconnect_grace_seconds") && !root.isNull("reconnect_grace_seconds")
            ) {
                root.optInt("reconnect_grace_seconds", DEFAULT_RECONNECT_GRACE_SECONDS).coerceAtLeast(0)
            } else {
                DEFAULT_RECONNECT_GRACE_SECONDS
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
                lastSleepUnix = root.optLong("last_sleep_unix", 0L).coerceAtLeast(0L),
                channels = channels,
                lastError = root.optString("last_error", ""),
                deviceControlArmed = root.optBoolean("device_control_armed", false),
                reconnectGraceSeconds = reconnectGraceSeconds,
                reconnectRemainingSeconds = root.optInt("reconnect_remaining_seconds", 0).coerceAtLeast(0),
            )
        }
    }
}

/** UI snapshot of the device-control runtime state carried over IPC. */
@Immutable
data class DeviceControlUiState(
    val armed: Boolean = false,
    val remainingSeconds: Int = 0,
    val accessibilityConnected: Boolean = false,
    val tier2RequireConfirm: Boolean = true,
    val disarmOnLock: Boolean = true,
    val ttlMinutes: Int = 15,
    val expiresElapsedMs: Long = 0L,
) {
    fun toJson(): String = JSONObject().apply {
        put("armed", armed)
        put("remaining_seconds", remainingSeconds.coerceAtLeast(0))
        put("accessibility_connected", accessibilityConnected)
        put("tier2_require_confirm", tier2RequireConfirm)
        put("disarm_on_lock", disarmOnLock)
        put("ttl_minutes", ttlMinutes)
        put("expires_elapsed_ms", expiresElapsedMs.coerceAtLeast(0L))
    }.toString()

    companion object {
        fun fromJson(raw: String?): DeviceControlUiState {
            if (raw.isNullOrBlank()) return DeviceControlUiState()
            return try {
                val obj = JSONObject(raw)
                DeviceControlUiState(
                    armed = obj.optBoolean("armed", false),
                    remainingSeconds = obj.optInt("remaining_seconds", 0).coerceAtLeast(0),
                    accessibilityConnected = obj.optBoolean("accessibility_connected", false),
                    tier2RequireConfirm = obj.optBoolean("tier2_require_confirm", true),
                    disarmOnLock = obj.optBoolean("disarm_on_lock", true),
                    ttlMinutes = obj.optInt("ttl_minutes", 15).coerceAtLeast(1),
                    expiresElapsedMs = obj.optLong("expires_elapsed_ms", 0L).coerceAtLeast(0L),
                )
            } catch (_: Exception) {
                DeviceControlUiState()
            }
        }
    }
}

/** Parsed response of [dev.lgwacker.colabtunnel.mobile.Mobile.exchangeOAuthCode]. */
@Immutable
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

/** Formats the reconnect grace countdown shown while the tunnel is reconnecting. */
fun formatReconnectCountdown(remainingSeconds: Int): String {
    val remaining = remainingSeconds.coerceAtLeast(0)
    val minutes = remaining / 60
    val seconds = remaining % 60
    return if (minutes > 0) {
        "${minutes}m ${seconds.toString().padStart(2, '0')}s"
    } else {
        "${seconds}s"
    }
}

/** Short elapsed duration since an epoch-second timestamp (e.g. `agora`, `4m`, `1h 12m`, `2d 3h`). */
fun formatElapsedShort(sinceUnix: Long, nowUnix: Long = Instant.now().epochSecond): String {
    if (sinceUnix <= 0L) return ""
    val diffSeconds = (nowUnix - sinceUnix).coerceAtLeast(0L)
    return when {
        diffSeconds < 60L -> "agora"
        diffSeconds < 3600L -> "${diffSeconds / 60L}m"
        diffSeconds < 86400L -> {
            val hours = diffSeconds / 3600L
            val minutes = (diffSeconds % 3600L) / 60L
            if (minutes > 0L) "${hours}h ${minutes}m" else "${hours}h"
        }
        else -> {
            val days = diffSeconds / 86400L
            val hours = (diffSeconds % 86400L) / 3600L
            if (hours > 0L) "${days}d ${hours}h" else "${days}d"
        }
    }
}

private val LOCAL_TIME_FORMATTER: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm", Locale.US)

/** Formats an epoch-second timestamp as local 24-hour `HH:mm`, or blank when unset. */
fun formatLocalTimeHHMM(epochSeconds: Long, zoneId: ZoneId = ZoneId.systemDefault()): String {
    if (epochSeconds <= 0L) return ""
    return Instant.ofEpochSecond(epochSeconds).atZone(zoneId).format(LOCAL_TIME_FORMATTER)
}

/** Quota severity buckets shared with the Go quota reporter (`ok` / `warn` / `crit`). */
enum class QuotaStatus(val wireValue: String) {
    OK("ok"),
    WARN("warn"),
    CRIT("crit");

    companion object {
        fun fromWire(value: String?): QuotaStatus {
            val normalized = value?.trim()?.lowercase(Locale.US).orEmpty()
            return entries.firstOrNull { it.wireValue == normalized } ?: OK
        }
    }
}

/** Single quota entry reported for a metered service. */
@Immutable
data class ServiceQuota(
    val key: String,
    val label: String,
    val used: Double,
    val limit: Double,
    val unit: String,
    val usedPct: Double,
    val projectedPct: Double,
    val status: QuotaStatus,
    val detail: String = "",
    val updatedAt: String = "",
)

/** Parsed `quotas.json` v1 snapshot emitted by the Go engine. */
@Immutable
data class QuotasSnapshot(
    val version: Int = 1,
    val updatedAt: String = "",
    val month: String = "",
    val services: List<ServiceQuota> = emptyList(),
) {
    companion object {
        val CANONICAL_SERVICE_ORDER: List<String> = listOf("colab_cu", "cloudflare_r2", "github_actions")

        fun fromJson(raw: String?): QuotasSnapshot? {
            if (raw.isNullOrBlank()) return null
            val root = try {
                JSONObject(raw)
            } catch (_: Exception) {
                return null
            }
            val servicesJson = root.optJSONObject("services") ?: return null

            val knownKeys = CANONICAL_SERVICE_ORDER.filter { servicesJson.optJSONObject(it) != null }
            val extraKeys = servicesJson.keys().asSequence()
                .filter { it !in CANONICAL_SERVICE_ORDER && servicesJson.optJSONObject(it) != null }
                .sorted()
                .toList()
            val services = (knownKeys + extraKeys).map { key ->
                parseService(key, servicesJson.getJSONObject(key))
            }

            return QuotasSnapshot(
                version = root.optInt("version", 1),
                updatedAt = root.optString("updated_at", ""),
                month = root.optString("month", ""),
                services = services,
            )
        }

        private fun parseService(key: String, obj: JSONObject): ServiceQuota {
            val used = obj.nonNegativeDoubleOrNull("used") ?: 0.0
            val limit = obj.nonNegativeDoubleOrNull("limit") ?: 0.0
            val usedPct = obj.nonNegativeDoubleOrNull("used_pct")
                ?: if (limit > 0.0) {
                    val computed = (used / limit) * 100.0
                    if (computed.isFinite()) computed.coerceAtLeast(0.0) else 0.0
                } else {
                    0.0
                }
            val projectedPct = obj.nonNegativeDoubleOrNull("projected_pct") ?: 0.0

            return ServiceQuota(
                key = key,
                label = obj.optString("label", "").ifBlank { key },
                used = used,
                limit = limit,
                unit = obj.optString("unit", ""),
                usedPct = usedPct,
                projectedPct = projectedPct,
                status = QuotaStatus.fromWire(obj.optString("status", "")),
                detail = obj.optString("detail", ""),
                updatedAt = obj.optString("updated_at", ""),
            )
        }

        private fun JSONObject.nonNegativeDoubleOrNull(key: String): Double? {
            if (!has(key) || isNull(key)) return null
            val raw = opt(key) ?: return null
            val parsed = when (raw) {
                is Number -> raw.toDouble()
                is String -> raw.trim().toDoubleOrNull()
                else -> null
            } ?: return null
            return if (parsed.isFinite()) parsed.coerceAtLeast(0.0) else 0.0
        }
    }
}

/** UI state for the quota panel; [snapshot] stays null until the first valid payload arrives. */
@Immutable
data class QuotasUiState(
    val snapshot: QuotasSnapshot? = null,
    val isLoading: Boolean = false,
    val errorMessage: String? = null,
)

/** Formats a quota number using locale-independent separators (`.` thousands, `.` decimals). */
fun formatQuotaNumber(value: Double, unit: String): String {
    val clamped = if (value.isFinite()) value.coerceAtLeast(0.0) else 0.0
    val safe = if (clamped == 0.0) 0.0 else clamped
    if (unit.equals("GB", ignoreCase = true)) {
        return when {
            safe < 10.0 && safe != floor(safe) -> String.format(Locale.US, "%.1f", safe)
            safe == floor(safe) -> formatIntegerWithDots(safe.roundToLong())
            else -> String.format(Locale.US, "%.1f", safe)
        }
    }
    return if (abs(safe - round(safe)) < 0.05) {
        formatIntegerWithDots(safe.roundToLong())
    } else {
        String.format(Locale.US, "%.1f", safe)
    }
}

private fun formatIntegerWithDots(value: Long): String {
    val digits = value.coerceAtLeast(0L).toString()
    if (digits.length <= 3) return digits
    val out = StringBuilder(digits.length + digits.length / 3)
    val firstGroup = digits.length % 3
    var index = 0
    if (firstGroup > 0) {
        out.append(digits, 0, firstGroup)
        index = firstGroup
    }
    while (index < digits.length) {
        if (out.isNotEmpty()) out.append('.')
        out.append(digits, index, index + 3)
        index += 3
    }
    return out.toString()
}

/** Short projection label rendered beside a quota bar. */
fun formatQuotaProjectionLabel(quota: ServiceQuota): String {
    val projected = if (quota.projectedPct.isFinite()) quota.projectedPct.coerceAtLeast(0.0) else 0.0
    val pct = projected.roundToInt().coerceAtLeast(0)
    return when (quota.status) {
        QuotaStatus.OK -> "proj. ${pct}%"
        QuotaStatus.WARN -> "proj. ${pct}% atenção"
        QuotaStatus.CRIT -> "proj. ${pct}% crítico"
    }
}

/** Portuguese relative timestamp for an ISO-8601 UTC instant (`agora`, `há 12m`, `há 3h`, `há 2d`). */
fun formatRelativeTimestamp(isoUtc: String?, nowEpochMillis: Long = System.currentTimeMillis()): String {
    val trimmed = isoUtc?.trim().orEmpty()
    if (trimmed.isEmpty()) return ""
    val instant = try {
        Instant.parse(trimmed)
    } catch (_: Exception) {
        return ""
    }
    val diffSeconds = ((nowEpochMillis - instant.toEpochMilli()) / 1000L).coerceAtLeast(0L)
    return when {
        diffSeconds < 60L -> "agora"
        diffSeconds < 3600L -> "há ${diffSeconds / 60L}m"
        diffSeconds < 86400L -> "há ${diffSeconds / 3600L}h"
        else -> "há ${diffSeconds / 86400L}d"
    }
}

/** Download counter shown on channel rows. */
fun formatDownloadCounter(rxBytes: Long): String = "↓ ${formatBytes(rxBytes)}"

/** Upload counter shown on channel rows. */
fun formatUploadCounter(txBytes: Long): String = "↑ ${formatBytes(txBytes)}"
