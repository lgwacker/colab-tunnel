package dev.lgwacker.colabtunnel

import dev.lgwacker.colabtunnel.model.ChannelStatus
import dev.lgwacker.colabtunnel.model.OAuthTokenResponse
import dev.lgwacker.colabtunnel.model.TunnelPorts
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.model.displayLabel
import dev.lgwacker.colabtunnel.model.formatBytes
import dev.lgwacker.colabtunnel.model.formatIdleCountdown
import dev.lgwacker.colabtunnel.model.shortDescription
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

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
        assertEquals("Conectado", TunnelState.CONNECTED.displayLabel)
        assertEquals("VM reciclando", TunnelState.VM_RECYCLING.displayLabel)
        assertEquals("VM parada", TunnelState.VM_STOPPED.displayLabel)
        assertEquals("Erro", TunnelState.ERROR.displayLabel)
        assertEquals("Parado", TunnelState.STOPPED.displayLabel)
        for (state in TunnelState.entries) {
            assertTrue(state.shortDescription.isNotBlank())
        }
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
}
