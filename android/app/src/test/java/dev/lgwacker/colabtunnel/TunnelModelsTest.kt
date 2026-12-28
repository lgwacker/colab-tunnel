package dev.lgwacker.colabtunnel

import dev.lgwacker.colabtunnel.model.ChannelStatus
import dev.lgwacker.colabtunnel.model.OAuthTokenResponse
import dev.lgwacker.colabtunnel.model.QuotaStatus
import dev.lgwacker.colabtunnel.model.QuotasSnapshot
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.ServiceQuota
import dev.lgwacker.colabtunnel.model.TunnelPorts
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.model.displayLabel
import dev.lgwacker.colabtunnel.model.formatBytes
import dev.lgwacker.colabtunnel.model.formatDownloadCounter
import dev.lgwacker.colabtunnel.model.formatElapsedShort
import dev.lgwacker.colabtunnel.model.formatIdleCountdown
import dev.lgwacker.colabtunnel.model.formatLocalTimeHHMM
import dev.lgwacker.colabtunnel.model.formatQuotaNumber
import dev.lgwacker.colabtunnel.model.formatQuotaProjectionLabel
import dev.lgwacker.colabtunnel.model.formatReconnectCountdown
import dev.lgwacker.colabtunnel.model.formatRelativeTimestamp
import dev.lgwacker.colabtunnel.model.formatUploadCounter
import dev.lgwacker.colabtunnel.model.shortDescription
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId
import java.util.Locale

class TunnelModelsTest {

    @Test
    fun `state parser handles every wire value and fallbacks`() {
        for (state in TunnelState.entries) {
            assertEquals(state, TunnelState.fromWire(state.wireValue))
        }
        assertEquals(TunnelState.CONNECTED, TunnelState.fromWire("  connected "))
        assertEquals(TunnelState.VM_RECYCLING, TunnelState.fromWire("vm_recycling"))
        assertEquals(TunnelState.STOPPED, TunnelState.fromWire(null))
        assertEquals(TunnelState.STOPPED, TunnelState.fromWire(""))
        assertEquals(TunnelState.STOPPED, TunnelState.fromWire("SLEEPING"))
    }

    @Test
    fun `state labels and descriptions are populated`() {
        assertEquals("Em espera", TunnelState.STANDBY.displayLabel)
        assertEquals("Conectando...", TunnelState.CONNECTING.displayLabel)
        assertEquals("Reconectando...", TunnelState.RECONNECTING.displayLabel)
        assertEquals("Conectado", TunnelState.CONNECTED.displayLabel)
        assertEquals("VM reciclando", TunnelState.VM_RECYCLING.displayLabel)
        assertEquals("VM parada", TunnelState.VM_STOPPED.displayLabel)
        assertEquals("Erro", TunnelState.ERROR.displayLabel)
        assertEquals("Parado", TunnelState.STOPPED.displayLabel)
        assertEquals(
            "Sustentando túnel — reconectando automaticamente...",
            TunnelState.RECONNECTING.shortDescription,
        )
        for (state in TunnelState.entries) {
            assertTrue(state.shortDescription.isNotBlank())
        }
    }

    @Test
    fun `reconnecting state parses wire value and is active and running`() {
        assertEquals("RECONNECTING", TunnelState.RECONNECTING.wireValue)
        assertEquals(TunnelState.RECONNECTING, TunnelState.fromWire("RECONNECTING"))
        assertEquals(TunnelState.RECONNECTING, TunnelState.fromWire("  reconnecting "))

        val status = TunnelStatus.fromJson("""{"state":"RECONNECTING"}""")
        assertEquals(TunnelState.RECONNECTING, status.state)
        assertTrue(status.isActive)
        assertTrue(status.isRunning)
    }

    @Test
    fun `reconnect grace seconds defaults to 120 and clamps negative values`() {
        assertEquals(120, TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS)

        val omitted = TunnelStatus.fromJson("""{"state":"STANDBY"}""")
        assertEquals(120, omitted.reconnectGraceSeconds)

        val disabled = TunnelStatus.fromJson("""{"state":"STANDBY","reconnect_grace_seconds":0}""")
        assertEquals(0, disabled.reconnectGraceSeconds)

        val fiveMinutes = TunnelStatus.fromJson("""{"state":"STANDBY","reconnect_grace_seconds":300}""")
        assertEquals(300, fiveMinutes.reconnectGraceSeconds)

        val negative = TunnelStatus.fromJson("""{"state":"STANDBY","reconnect_grace_seconds":-30}""")
        assertEquals(0, negative.reconnectGraceSeconds)
    }

    @Test
    fun `reconnect remaining seconds defaults to zero preserves positive and clamps negative`() {
        val omitted = TunnelStatus.fromJson("""{"state":"RECONNECTING"}""")
        assertEquals(0, omitted.reconnectRemainingSeconds)

        val positive = TunnelStatus.fromJson(
            """{"state":"RECONNECTING","reconnect_remaining_seconds":47}""",
        )
        assertEquals(47, positive.reconnectRemainingSeconds)

        val negative = TunnelStatus.fromJson(
            """{"state":"RECONNECTING","reconnect_remaining_seconds":-5}""",
        )
        assertEquals(0, negative.reconnectRemainingSeconds)
    }

    @Test
    fun `parses full status json from the go engine`() {
        val raw = """
            {
              "state": "CONNECTED",
              "detail": "2 forwards ativos",
              "session_name": "pesquisa",
              "screen_on": false,
              "idle_timeout_seconds": 600,
              "idle_remaining_seconds": 127,
              "active_connections": 3,
              "connected_since_unix": 1766400000,
              "last_activity_unix": 1766400123,
              "last_sleep_unix": 1766400456,
              "channels": {
                "t3": {"port": 49378, "enabled": true, "active": 2, "tx_bytes": 2048, "rx_bytes": 4096},
                "opencode": {"port": 49377, "enabled": true, "active": 1, "tx_bytes": 1023, "rx_bytes": 0},
                "socks5": {"port": 49379, "enabled": false, "active": 0, "tx_bytes": 0, "rx_bytes": 1048576}
              },
              "last_error": ""
            }
        """.trimIndent()

        val status = TunnelStatus.fromJson(raw)
        assertEquals(TunnelState.CONNECTED, status.state)
        assertEquals("2 forwards ativos", status.detail)
        assertEquals("pesquisa", status.sessionName)
        assertFalse(status.screenOn)
        assertEquals(600, status.idleTimeoutSeconds)
        assertEquals(127, status.idleRemainingSeconds)
        assertEquals(3, status.activeConnections)
        assertEquals(1766400000L, status.connectedSinceUnix)
        assertEquals(1766400123L, status.lastActivityUnix)
        assertEquals(1766400456L, status.lastSleepUnix)
        assertEquals("", status.lastError)
        assertTrue(status.isActive)
        assertTrue(status.isRunning)

        assertEquals(listOf("t3", "opencode", "socks5"), status.channels.keys.toList())
        assertEquals(ChannelStatus(49378, true, 2, 2048L, 4096L), status.t3)
        assertEquals(ChannelStatus(49377, true, 1, 1023L, 0L), status.opencode)
        assertEquals(ChannelStatus(49379, false, 0, 0L, 1048576L), status.socks5)
    }

    @Test
    fun `parses minimal status json with safe defaults`() {
        val status = TunnelStatus.fromJson("""{"state":"STANDBY"}""")
        assertEquals(TunnelState.STANDBY, status.state)
        assertEquals("work", status.sessionName)
        assertTrue(status.screenOn)
        assertEquals(300, status.idleTimeoutSeconds)
        assertEquals(0, status.activeConnections)
        assertEquals(0L, status.lastSleepUnix)
        assertTrue(status.isRunning)
        assertFalse(status.isActive)

        // Known channels exist with default ports, disabled until the engine reports otherwise.
        assertEquals(TunnelPorts.T3, status.t3.port)
        assertEquals(TunnelPorts.OPENCODE, status.opencode.port)
        assertEquals(TunnelPorts.SOCKS5, status.socks5.port)
        assertFalse(status.t3.enabled)
        assertFalse(status.opencode.enabled)
        assertFalse(status.socks5.enabled)
    }

    @Test
    fun `last sleep timestamp defaults to zero and clamps negative values`() {
        val omitted = TunnelStatus.fromJson("""{"state":"STANDBY"}""")
        assertEquals(0L, omitted.lastSleepUnix)

        val negative = TunnelStatus.fromJson("""{"state":"STANDBY","last_sleep_unix":-123}""")
        assertEquals(0L, negative.lastSleepUnix)

        val valid = TunnelStatus.fromJson("""{"state":"STANDBY","last_sleep_unix":1766400456}""")
        assertEquals(1766400456L, valid.lastSleepUnix)
    }

    @Test
    fun `handles malformed or blank status json without throwing`() {
        val blank = TunnelStatus.fromJson("   ")
        assertEquals(TunnelState.STOPPED, blank.state)
        assertEquals("", blank.lastError)

        val malformed = TunnelStatus.fromJson("{not valid json")
        assertEquals(TunnelState.STOPPED, malformed.state)
        assertTrue(malformed.lastError.isNotBlank())
        assertFalse(malformed.isRunning)
    }

    @Test
    fun `unknown state and extra channels are handled`() {
        val status = TunnelStatus.fromJson(
            """
            {
              "state": "FUTURE_STATE",
              "channels": {
                "t3": {"port": 50000, "enabled": true, "active": -2, "tx_bytes": -10, "rx_bytes": 5},
                "custom": {"port": 6000, "enabled": true, "active": 1, "tx_bytes": 7, "rx_bytes": 9}
              },
              "last_error": "falha simulada"
            }
            """.trimIndent(),
        )
        assertEquals(TunnelState.STOPPED, status.state)
        assertEquals("falha simulada", status.lastError)
        assertEquals(50000, status.t3.port)
        assertTrue(status.t3.enabled)
        assertEquals(0, status.t3.active)
        assertEquals(0L, status.t3.txBytes)
        assertEquals(5L, status.t3.rxBytes)
        assertEquals(6000, status.channels.getValue("custom").port)
        assertEquals(TunnelPorts.OPENCODE, status.opencode.port)
        assertFalse(status.opencode.enabled)
        assertNotNull(status.channels["custom"])
    }

    @Test
    fun `format bytes uses binary units`() {
        assertEquals("0 B", formatBytes(0L))
        assertEquals("0 B", formatBytes(-42L))
        assertEquals("1023 B", formatBytes(1023L))
        assertEquals("1.0 KB", formatBytes(1024L))
        assertEquals("1.5 KB", formatBytes(1536L))
        assertEquals("1.0 MB", formatBytes(1024L * 1024L))
        assertEquals("2.5 MB", formatBytes(2_621_440L))
        assertEquals("1.00 GB", formatBytes(1024L * 1024L * 1024L))
        assertEquals("1.50 GB", formatBytes(1024L * 1024L * 1024L * 3L / 2L))
    }

    @Test
    fun `format elapsed short covers invalid future and unit buckets`() {
        val now = Instant.parse("2026-12-22T12:00:00Z").epochSecond

        assertEquals("", formatElapsedShort(0L, now))
        assertEquals("", formatElapsedShort(-10L, now))

        // Future timestamps clamp to zero elapsed seconds.
        assertEquals("agora", formatElapsedShort(now + 120L, now))
        assertEquals("agora", formatElapsedShort(now, now))
        assertEquals("agora", formatElapsedShort(now - 59L, now))

        assertEquals("1m", formatElapsedShort(now - 60L, now))
        assertEquals("4m", formatElapsedShort(now - 240L, now))
        assertEquals("59m", formatElapsedShort(now - 3599L, now))
        assertEquals("1h", formatElapsedShort(now - 3600L, now))
        assertEquals("1h 12m", formatElapsedShort(now - (3600L + 12L * 60L), now))
        assertEquals("2h", formatElapsedShort(now - 7200L, now))
        assertEquals("23h 59m", formatElapsedShort(now - 86399L, now))
        assertEquals("1d", formatElapsedShort(now - 86400L, now))
        assertEquals("2d 3h", formatElapsedShort(now - (2L * 86400L + 3L * 3600L), now))
        assertEquals("3d", formatElapsedShort(now - 3L * 86400L, now))
    }

    @Test
    fun `format local time hhmm handles invalid utc sao paulo zeros and midnight`() {
        val utc = ZoneId.of("UTC")
        val saoPaulo = ZoneId.of("America/Sao_Paulo")

        assertEquals("", formatLocalTimeHHMM(0L, utc))
        assertEquals("", formatLocalTimeHHMM(-1L, saoPaulo))

        val eveningUtc = Instant.parse("2026-07-15T19:52:00Z").epochSecond
        assertEquals("19:52", formatLocalTimeHHMM(eveningUtc, utc))
        assertEquals("16:52", formatLocalTimeHHMM(eveningUtc, saoPaulo))

        val eveningInSaoPaulo = Instant.parse("2026-07-15T22:52:00Z").epochSecond
        assertEquals("19:52", formatLocalTimeHHMM(eveningInSaoPaulo, saoPaulo))

        val morningUtc = Instant.parse("2026-07-15T08:05:00Z").epochSecond
        assertEquals("08:05", formatLocalTimeHHMM(morningUtc, utc))
        assertEquals("05:05", formatLocalTimeHHMM(morningUtc, saoPaulo))

        val morningInSaoPaulo = Instant.parse("2026-07-15T11:05:00Z").epochSecond
        assertEquals("08:05", formatLocalTimeHHMM(morningInSaoPaulo, saoPaulo))

        val midnightInSaoPaulo = Instant.parse("2026-07-16T03:00:00Z").epochSecond
        assertEquals("00:00", formatLocalTimeHHMM(midnightInSaoPaulo, saoPaulo))
        assertEquals("03:00", formatLocalTimeHHMM(midnightInSaoPaulo, utc))
    }

    @Test
    fun `format local time hhmm is locale independent`() {
        val previous = Locale.getDefault()
        val utc = ZoneId.of("UTC")
        val saoPaulo = ZoneId.of("America/Sao_Paulo")
        val morning = Instant.parse("2026-07-15T08:05:00Z").epochSecond
        val eveningInSaoPaulo = Instant.parse("2026-07-15T22:52:00Z").epochSecond
        try {
            Locale.setDefault(Locale.GERMANY)
            assertEquals("08:05", formatLocalTimeHHMM(morning, utc))
            Locale.setDefault(Locale.forLanguageTag("ar-EG"))
            assertEquals("08:05", formatLocalTimeHHMM(morning, utc))
            assertEquals("05:05", formatLocalTimeHHMM(morning, saoPaulo))
            assertEquals("19:52", formatLocalTimeHHMM(eveningInSaoPaulo, saoPaulo))
        } finally {
            Locale.setDefault(previous)
        }
    }

    @Test
    fun `format idle countdown handles timeout disabled and clamping`() {
        assertEquals("Sem timeout", formatIdleCountdown(0, 0))
        assertEquals("Sem timeout", formatIdleCountdown(0, 120))
        assertEquals("5m 00s", formatIdleCountdown(300, 300))
        assertEquals("4m 59s", formatIdleCountdown(300, 299))
        assertEquals("1m 05s", formatIdleCountdown(600, 65))
        assertEquals("9s", formatIdleCountdown(60, 9))
        assertEquals("0s", formatIdleCountdown(60, 0))
        assertEquals("0s", formatIdleCountdown(60, -5))
    }

    @Test
    fun `format reconnect countdown handles zero seconds minutes and negative input`() {
        assertEquals("0s", formatReconnectCountdown(0))
        assertEquals("9s", formatReconnectCountdown(9))
        assertEquals("1m 05s", formatReconnectCountdown(65))
        assertEquals("2m 00s", formatReconnectCountdown(120))
        assertEquals("0s", formatReconnectCountdown(-5))
    }

    @Test
    fun `parses oauth token response`() {
        val token = OAuthTokenResponse.fromJson(
            """{"access_token":"ya29.abc","refresh_token":"1//refresh","expires_in":3600}""",
        )
        assertEquals("ya29.abc", token.accessToken)
        assertEquals("1//refresh", token.refreshToken)
        assertEquals(3600L, token.expiresIn)

        val minimal = OAuthTokenResponse.fromJson("""{"access_token":"only"}""")
        assertEquals("only", minimal.accessToken)
        assertEquals("", minimal.refreshToken)
        assertEquals(0L, minimal.expiresIn)
    }

    @Test
    fun `adb forward commands reference t3 and opencode ports`() {
        assertEquals(
            listOf(
                "adb forward tcp:49378 tcp:49378",
                "adb forward tcp:49377 tcp:49377",
            ),
            TunnelPorts.adbForwardCommands,
        )
    }

    @Test
    fun `status json output uses expected channel keys`() {
        val obj = JSONObject()
        obj.put("state", "VM_STOPPED")
        obj.put("last_error", "VM desligada")
        val status = TunnelStatus.fromJson(obj.toString())
        assertEquals(TunnelState.VM_STOPPED, status.state)
        assertEquals("VM desligada", status.lastError)
        assertFalse(status.isActive)
        assertTrue(status.isRunning)
    }

    // --- Quota status -------------------------------------------------------

    @Test
    fun `quota status parser handles every wire value case whitespace and fallbacks`() {
        for (status in QuotaStatus.entries) {
            assertEquals(status, QuotaStatus.fromWire(status.wireValue))
        }
        assertEquals(QuotaStatus.OK, QuotaStatus.fromWire("  ok "))
        assertEquals(QuotaStatus.WARN, QuotaStatus.fromWire("  warn "))
        assertEquals(QuotaStatus.CRIT, QuotaStatus.fromWire("CRIT"))
        assertEquals(QuotaStatus.WARN, QuotaStatus.fromWire("WaRn"))
        assertEquals(QuotaStatus.OK, QuotaStatus.fromWire(null))
        assertEquals(QuotaStatus.OK, QuotaStatus.fromWire(""))
        assertEquals(QuotaStatus.OK, QuotaStatus.fromWire("   "))
        assertEquals(QuotaStatus.OK, QuotaStatus.fromWire("unknown"))
        assertEquals(QuotaStatus.OK, QuotaStatus.fromWire("danger"))
    }

    // --- QuotasSnapshot.fromJson --------------------------------------------

    @Test
    fun `parses full v1 quotas snapshot with canonical service order`() {
        val raw = """
            {
              "version": 1,
              "updated_at": "2026-12-22T12:00:00Z",
              "month": "2026-12",
              "services": {
                "github_actions": {
                  "label": "GitHub Actions",
                  "used": 1420,
                  "limit": 2000,
                  "unit": "min",
                  "used_pct": 71.0,
                  "projected_pct": 84.5,
                  "status": "ok",
                  "detail": "minutos do mês",
                  "updated_at": "2026-12-22T11:55:00Z"
                },
                "colab_cu": {
                  "label": "Colab Compute Units",
                  "used": 62,
                  "limit": 200,
                  "unit": "CU",
                  "used_pct": 31.0,
                  "projected_pct": 41.2,
                  "status": "ok",
                  "detail": "CUs consumidas",
                  "updated_at": "2026-12-22T12:00:00Z"
                },
                "cloudflare_r2": {
                  "label": "Cloudflare R2",
                  "used": 2.1,
                  "limit": 10,
                  "unit": "GB",
                  "used_pct": 21.0,
                  "projected_pct": 63.4,
                  "status": "warn",
                  "detail": "armazenamento",
                  "updated_at": "2026-12-22T11:50:00Z"
                }
              }
            }
        """.trimIndent()

        val snapshot = QuotasSnapshot.fromJson(raw)
        assertNotNull(snapshot)
        snapshot!!
        assertEquals(1, snapshot.version)
        assertEquals("2026-12-22T12:00:00Z", snapshot.updatedAt)
        assertEquals("2026-12", snapshot.month)
        assertEquals(
            listOf("colab_cu", "cloudflare_r2", "github_actions"),
            snapshot.services.map { it.key },
        )
        assertEquals(QuotasSnapshot.CANONICAL_SERVICE_ORDER, snapshot.services.map { it.key })

        val colab = snapshot.services[0]
        assertEquals("Colab Compute Units", colab.label)
        assertEquals(62.0, colab.used, 1e-9)
        assertEquals(200.0, colab.limit, 1e-9)
        assertEquals("CU", colab.unit)
        assertEquals(31.0, colab.usedPct, 1e-9)
        assertEquals(41.2, colab.projectedPct, 1e-9)
        assertEquals(QuotaStatus.OK, colab.status)
        assertEquals("CUs consumidas", colab.detail)
        assertEquals("2026-12-22T12:00:00Z", colab.updatedAt)

        val r2 = snapshot.services[1]
        assertEquals("Cloudflare R2", r2.label)
        assertEquals(2.1, r2.used, 1e-9)
        assertEquals(10.0, r2.limit, 1e-9)
        assertEquals("GB", r2.unit)
        assertEquals(21.0, r2.usedPct, 1e-9)
        assertEquals(63.4, r2.projectedPct, 1e-9)
        assertEquals(QuotaStatus.WARN, r2.status)
        assertEquals("armazenamento", r2.detail)
        assertEquals("2026-12-22T11:50:00Z", r2.updatedAt)

        val actions = snapshot.services[2]
        assertEquals("GitHub Actions", actions.label)
        assertEquals(1420.0, actions.used, 1e-9)
        assertEquals(2000.0, actions.limit, 1e-9)
        assertEquals("min", actions.unit)
        assertEquals(71.0, actions.usedPct, 1e-9)
        assertEquals(84.5, actions.projectedPct, 1e-9)
        assertEquals(QuotaStatus.OK, actions.status)
        assertEquals("minutos do mês", actions.detail)
        assertEquals("2026-12-22T11:55:00Z", actions.updatedAt)
    }

    @Test
    fun `orders canonical services first then extra keys alphabetically`() {
        val raw = """
            {
              "services": {
                "zeta": {"label": "Zeta", "used": 1, "limit": 2, "unit": "x", "used_pct": 50, "projected_pct": 60, "status": "crit"},
                "github_actions": {"label": "GH", "used": 1, "limit": 2, "unit": "min", "used_pct": 50, "projected_pct": 60, "status": "ok"},
                "alpha": {"label": "Alpha", "used": 1, "limit": 2, "unit": "x", "used_pct": 50, "projected_pct": 60, "status": "warn"},
                "cloudflare_r2": {"label": "R2", "used": 1, "limit": 2, "unit": "GB", "used_pct": 50, "projected_pct": 60, "status": "ok"},
                "colab_cu": {"label": "CU", "used": 1, "limit": 2, "unit": "CU", "used_pct": 50, "projected_pct": 60, "status": "ok"},
                "ignored_scalar": 42,
                "ignored_null": null
              }
            }
        """.trimIndent()

        val snapshot = QuotasSnapshot.fromJson(raw)
        assertNotNull(snapshot)
        assertEquals(
            listOf("colab_cu", "cloudflare_r2", "github_actions", "alpha", "zeta"),
            snapshot!!.services.map { it.key },
        )
        assertEquals(QuotaStatus.WARN, snapshot.services.first { it.key == "alpha" }.status)
        assertEquals(QuotaStatus.CRIT, snapshot.services.first { it.key == "zeta" }.status)
    }

    @Test
    fun `parses partial services with defaults and computed used_pct`() {
        val raw = """
            {
              "services": {
                "colab_cu": {"used": 25, "limit": 200, "unit": "CU"},
                "cloudflare_r2": {"used": 5, "limit": 0, "unit": "GB", "projected_pct": 40},
                "github_actions": {"used": 100, "limit": 200, "used_pct": 55.5, "status": "WARN", "detail": "quase lá"}
              }
            }
        """.trimIndent()

        val snapshot = QuotasSnapshot.fromJson(raw)
        assertNotNull(snapshot)
        snapshot!!
        assertEquals(1, snapshot.version)
        assertEquals("", snapshot.updatedAt)
        assertEquals("", snapshot.month)
        assertEquals(listOf("colab_cu", "cloudflare_r2", "github_actions"), snapshot.services.map { it.key })

        val colab = snapshot.services[0]
        assertEquals("colab_cu", colab.label)
        assertEquals(25.0, colab.used, 1e-9)
        assertEquals(200.0, colab.limit, 1e-9)
        assertEquals(12.5, colab.usedPct, 1e-9)
        assertEquals(0.0, colab.projectedPct, 1e-9)
        assertEquals(QuotaStatus.OK, colab.status)
        assertEquals("", colab.detail)
        assertEquals("", colab.updatedAt)

        val r2 = snapshot.services[1]
        assertEquals("cloudflare_r2", r2.label)
        assertEquals(0.0, r2.usedPct, 1e-9)
        assertEquals(40.0, r2.projectedPct, 1e-9)
        assertEquals(QuotaStatus.OK, r2.status)

        val actions = snapshot.services[2]
        assertEquals("github_actions", actions.label)
        assertEquals(55.5, actions.usedPct, 1e-9)
        assertEquals(0.0, actions.projectedPct, 1e-9)
        assertEquals(QuotaStatus.WARN, actions.status)
        assertEquals("quase lá", actions.detail)
        assertEquals("", actions.unit)
    }

    @Test
    fun `computes fractional used_pct when missing`() {
        val snapshot = QuotasSnapshot.fromJson(
            """{"services": {"colab_cu": {"used": 1, "limit": 3, "unit": "CU"}}}""",
        )
        assertNotNull(snapshot)
        assertEquals(100.0 / 3.0, snapshot!!.services.single().usedPct, 1e-9)
    }

    @Test
    fun `accepts empty services object`() {
        val snapshot = QuotasSnapshot.fromJson("""{"version": 2, "month": "2027-01", "services": {}}""")
        assertNotNull(snapshot)
        assertEquals(2, snapshot!!.version)
        assertEquals("2027-01", snapshot.month)
        assertTrue(snapshot.services.isEmpty())
    }

    @Test
    fun `rejects blank malformed or missing services json`() {
        val invalidPayloads = listOf(
            null,
            "",
            "   ",
            "{not valid json",
            "[]",
            "\"just a string\"",
            "42",
            "{}",
            """{"version": 1}""",
            """{"services": null}""",
            """{"services": []}""",
            """{"services": "oops"}""",
            """{"services": 42}""",
        )
        for (payload in invalidPayloads) {
            assertNull("Expected null for payload: $payload", QuotasSnapshot.fromJson(payload))
        }
    }

    @Test
    fun `clamps negative and non-finite quota values to zero`() {
        val raw = """
            {
              "services": {
                "colab_cu": {
                  "label": "Colab",
                  "used": -15,
                  "limit": -200,
                  "unit": "CU",
                  "used_pct": -20,
                  "projected_pct": -5,
                  "status": "weird"
                },
                "cloudflare_r2": {
                  "label": "R2",
                  "used": "NaN",
                  "limit": "Infinity",
                  "unit": "GB",
                  "used_pct": "NaN",
                  "projected_pct": "-Infinity",
                  "status": " WARN "
                },
                "github_actions": {
                  "label": "GH",
                  "used": 50,
                  "limit": 0,
                  "unit": "min",
                  "used_pct": -1,
                  "projected_pct": 1e999,
                  "status": "CRIT"
                }
              }
            }
        """.trimIndent()

        val snapshot = QuotasSnapshot.fromJson(raw)
        assertNotNull(snapshot)
        snapshot!!
        assertEquals(3, snapshot.services.size)

        val colab = snapshot.services[0]
        assertEquals(0.0, colab.used, 0.0)
        assertEquals(0.0, colab.limit, 0.0)
        assertEquals(0.0, colab.usedPct, 0.0)
        assertEquals(0.0, colab.projectedPct, 0.0)
        assertEquals(QuotaStatus.OK, colab.status)

        val r2 = snapshot.services[1]
        assertEquals(0.0, r2.used, 0.0)
        assertEquals(0.0, r2.limit, 0.0)
        assertEquals(0.0, r2.usedPct, 0.0)
        assertEquals(0.0, r2.projectedPct, 0.0)
        assertEquals(QuotaStatus.WARN, r2.status)

        val actions = snapshot.services[2]
        assertEquals(50.0, actions.used, 0.0)
        assertEquals(0.0, actions.limit, 0.0)
        assertEquals(0.0, actions.usedPct, 0.0)
        assertEquals(0.0, actions.projectedPct, 0.0)
        assertEquals(QuotaStatus.CRIT, actions.status)
    }

    // --- Formatting helpers --------------------------------------------------

    @Test
    fun `format quota number handles units decimals and thousands separators`() {
        assertEquals("62", formatQuotaNumber(62.0, "min"))
        assertEquals("200", formatQuotaNumber(200.0, "CU"))
        assertEquals("2.1", formatQuotaNumber(2.1, "GB"))
        assertEquals("2.1", formatQuotaNumber(2.1, "gb"))
        assertEquals("10", formatQuotaNumber(10.0, "GB"))
        assertEquals("1.420", formatQuotaNumber(1420.0, "CU"))
        assertEquals("2.000", formatQuotaNumber(2000.0, "min"))
        assertEquals("1.000", formatQuotaNumber(1000.0, "GB"))
        assertEquals("0", formatQuotaNumber(0.0, "GB"))
        assertEquals("0", formatQuotaNumber(0.0, "CU"))
        assertEquals("0", formatQuotaNumber(-3.0, "CU"))
        assertEquals("0", formatQuotaNumber(-2.1, "GB"))
        assertEquals("0", formatQuotaNumber(Double.NaN, "GB"))
        assertEquals("0", formatQuotaNumber(Double.POSITIVE_INFINITY, "CU"))
        assertEquals("0", formatQuotaNumber(Double.NEGATIVE_INFINITY, "GB"))
        assertEquals("12.5", formatQuotaNumber(12.5, "GB"))
        assertEquals("12.5", formatQuotaNumber(12.5, "CU"))
        assertEquals("62.5", formatQuotaNumber(62.5, "min"))
        assertEquals("63", formatQuotaNumber(62.97, "min"))
        assertEquals("1234.6", formatQuotaNumber(1234.6, "CU"))
        assertEquals("1.235", formatQuotaNumber(1235.0, "CU"))
    }

    @Test
    fun `format quota number is locale independent`() {
        val previous = Locale.getDefault()
        try {
            Locale.setDefault(Locale.GERMANY)
            assertEquals("62.5", formatQuotaNumber(62.5, "min"))
            assertEquals("1.420", formatQuotaNumber(1420.0, "CU"))
            assertEquals("2.1", formatQuotaNumber(2.1, "GB"))
            assertEquals("1.5 KB", formatBytes(1536L))
        } finally {
            Locale.setDefault(previous)
        }
    }

    @Test
    fun `format quota projection label covers ok warn crit`() {
        assertEquals("proj. 41%", formatQuotaProjectionLabel(quota(QuotaStatus.OK, 41.2)))
        assertEquals("proj. 85% atenção", formatQuotaProjectionLabel(quota(QuotaStatus.WARN, 84.6)))
        assertEquals("proj. 96% crítico", formatQuotaProjectionLabel(quota(QuotaStatus.CRIT, 96.2)))
        assertEquals("proj. 0%", formatQuotaProjectionLabel(quota(QuotaStatus.OK, -5.0)))
        assertEquals("proj. 0% crítico", formatQuotaProjectionLabel(quota(QuotaStatus.CRIT, Double.NaN)))
        assertEquals("proj. 100% atenção", formatQuotaProjectionLabel(quota(QuotaStatus.WARN, 99.6)))
    }

    @Test
    fun `format relative timestamp covers buckets future clamp and invalid input`() {
        val now = Instant.parse("2026-12-22T12:00:00Z").toEpochMilli()
        fun at(offsetSeconds: Long): String =
            Instant.ofEpochMilli(now - offsetSeconds * 1000L).toString()

        assertEquals("agora", formatRelativeTimestamp("2026-12-22T12:00:00Z", now))
        assertEquals("agora", formatRelativeTimestamp(at(59L), now))
        assertEquals("há 1m", formatRelativeTimestamp(at(60L), now))
        assertEquals("há 12m", formatRelativeTimestamp(at(12L * 60L), now))
        assertEquals("há 59m", formatRelativeTimestamp(at(3599L), now))
        assertEquals("há 1h", formatRelativeTimestamp(at(3600L), now))
        assertEquals("há 3h", formatRelativeTimestamp(at(3L * 3600L), now))
        assertEquals("há 23h", formatRelativeTimestamp(at(86399L), now))
        assertEquals("há 1d", formatRelativeTimestamp(at(86400L), now))
        assertEquals("há 2d", formatRelativeTimestamp(at(2L * 86400L), now))
        assertEquals("agora", formatRelativeTimestamp(at(-60L), now))
        assertEquals("há 12m", formatRelativeTimestamp("  2026-12-22T11:48:00Z  ", now))

        assertEquals("", formatRelativeTimestamp(null, now))
        assertEquals("", formatRelativeTimestamp("", now))
        assertEquals("", formatRelativeTimestamp("   ", now))
        assertEquals("", formatRelativeTimestamp("not-a-timestamp", now))
        assertEquals("", formatRelativeTimestamp("2026-12-22", now))
    }

    @Test
    fun `format download and upload counters`() {
        assertEquals("↓ 0 B", formatDownloadCounter(0L))
        assertEquals("↑ 0 B", formatUploadCounter(0L))
        assertEquals("↓ 0 B", formatDownloadCounter(-10L))
        assertEquals("↑ 0 B", formatUploadCounter(-10L))
        assertEquals("↓ 1.2 MB", formatDownloadCounter(1_258_291L))
        assertEquals("↑ 340.0 KB", formatUploadCounter(348_160L))
        assertEquals("↓ 4.0 KB", formatDownloadCounter(4096L))
        assertEquals("↑ 1.00 GB", formatUploadCounter(1024L * 1024L * 1024L))
    }

    @Test
    fun `quotas ui state has safe defaults`() {
        val initial = QuotasUiState()
        assertNull(initial.snapshot)
        assertFalse(initial.isLoading)
        assertNull(initial.errorMessage)

        val loading = QuotasUiState(isLoading = true)
        assertNull(loading.snapshot)
        assertTrue(loading.isLoading)
        assertNull(loading.errorMessage)

        val snapshot = QuotasSnapshot(month = "2026-12")
        val loaded = QuotasUiState(snapshot = snapshot, isLoading = false, errorMessage = null)
        assertEquals(snapshot, loaded.snapshot)

        val failed = QuotasUiState(errorMessage = "falha ao ler cotas")
        assertEquals("falha ao ler cotas", failed.errorMessage)
    }

    private fun quota(status: QuotaStatus, projectedPct: Double): ServiceQuota = ServiceQuota(
        key = "colab_cu",
        label = "Colab CU",
        used = 62.0,
        limit = 200.0,
        unit = "CU",
        usedPct = 31.0,
        projectedPct = projectedPct,
        status = status,
    )
}
