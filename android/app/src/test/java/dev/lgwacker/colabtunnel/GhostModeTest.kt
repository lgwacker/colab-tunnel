package dev.lgwacker.colabtunnel

import dev.lgwacker.colabtunnel.model.ChannelStatus
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.AppPrefsSnapshot
import dev.lgwacker.colabtunnel.service.TunnelIpc
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private const val APP_PREFS_FILE = "app_prefs.json"
private const val APP_PREFS_TMP_FILE = "app_prefs.json.tmp"
private const val NOTIFICATION_TITLE = "ColabTunnel"

class GhostModeTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    // --- AppPrefs -----------------------------------------------------------

    @Test
    fun `AppPrefsSnapshot defaults enable autoStartOnBoot and clear explicitlyStopped`() {
        val defaults = AppPrefsSnapshot()
        assertTrue(defaults.autoStartOnBoot)
        assertFalse(defaults.explicitlyStopped)
        assertEquals(AppPrefsSnapshot(autoStartOnBoot = true, explicitlyStopped = false), defaults)
    }

    @Test
    fun `AppPrefs returns defaults when the store file does not exist`() {
        val prefs = AppPrefs(tempFolder.root)

        val snapshot = prefs.read()
        assertEquals(AppPrefsSnapshot(autoStartOnBoot = true, explicitlyStopped = false), snapshot)
        assertTrue(snapshot.autoStartOnBoot)
        assertFalse(snapshot.explicitlyStopped)
        assertTrue(prefs.isAutoStartOnBoot())
        assertFalse(prefs.isExplicitlyStopped())
    }

    @Test
    fun `AppPrefs persists autoStartOnBoot independently across fresh instances`() {
        AppPrefs(tempFolder.root).setAutoStartOnBoot(false)
        assertNoPrefsTempFile()

        val fresh = AppPrefs(tempFolder.root)
        assertFalse(fresh.isAutoStartOnBoot())
        assertFalse(fresh.isExplicitlyStopped())
        val snapshot = fresh.read()
        assertEquals(AppPrefsSnapshot(autoStartOnBoot = false, explicitlyStopped = false), snapshot)
        assertFalse(snapshot.autoStartOnBoot)
        assertFalse(snapshot.explicitlyStopped)
    }

    @Test
    fun `AppPrefs persists explicitlyStopped independently across fresh instances`() {
        val writer = AppPrefs(tempFolder.root)
        writer.setAutoStartOnBoot(false)
        writer.setExplicitlyStopped(true)
        assertNoPrefsTempFile()

        val fresh = AppPrefs(tempFolder.root)
        assertFalse("setExplicitlyStopped must not clobber autoStartOnBoot", fresh.isAutoStartOnBoot())
        assertTrue(fresh.isExplicitlyStopped())
        val snapshot = fresh.read()
        assertEquals(AppPrefsSnapshot(autoStartOnBoot = false, explicitlyStopped = true), snapshot)

        // Setting autoStartOnBoot afterwards must preserve explicitlyStopped.
        AppPrefs(tempFolder.root).setAutoStartOnBoot(true)
        assertNoPrefsTempFile()

        val afterAutoStart = AppPrefs(tempFolder.root)
        assertTrue(afterAutoStart.isAutoStartOnBoot())
        assertTrue("setAutoStartOnBoot must not clobber explicitlyStopped", afterAutoStart.isExplicitlyStopped())
        assertEquals(
            AppPrefsSnapshot(autoStartOnBoot = true, explicitlyStopped = true),
            afterAutoStart.read(),
        )
    }

    @Test
    fun `AppPrefs update applies transform to persisted state and returns the new snapshot`() {
        val prefs = AppPrefs(tempFolder.root)
        prefs.setAutoStartOnBoot(false)

        var seen: AppPrefsSnapshot? = null
        val updated = prefs.update { current ->
            seen = current
            current.copy(explicitlyStopped = true)
        }
        assertEquals(AppPrefsSnapshot(autoStartOnBoot = false, explicitlyStopped = false), seen)
        assertEquals(AppPrefsSnapshot(autoStartOnBoot = false, explicitlyStopped = true), updated)
        assertNoPrefsTempFile()

        val fresh = AppPrefs(tempFolder.root)
        assertEquals(updated, fresh.read())
        assertFalse(fresh.isAutoStartOnBoot())
        assertTrue(fresh.isExplicitlyStopped())

        val toggled = fresh.update { it.copy(explicitlyStopped = false) }
        assertEquals(AppPrefsSnapshot(autoStartOnBoot = false, explicitlyStopped = false), toggled)
        assertEquals(toggled, AppPrefs(tempFolder.root).read())
        assertNoPrefsTempFile()
    }

    @Test
    fun `AppPrefs writes atomically and leaves no temp file behind`() {
        val prefs = AppPrefs(tempFolder.root)
        prefs.setAutoStartOnBoot(false)
        assertNoPrefsTempFile()
        prefs.setExplicitlyStopped(true)
        assertNoPrefsTempFile()
        prefs.update { it.copy(autoStartOnBoot = true) }
        assertNoPrefsTempFile()

        val dataFile = File(tempFolder.root, APP_PREFS_FILE)
        assertTrue("Expected $APP_PREFS_FILE to exist after writes", dataFile.exists())
        val json = JSONObject(dataFile.readText(Charsets.UTF_8))
        assertTrue("Persisted prefs JSON must not be empty", json.length() > 0)
    }

    @Test
    fun `AppPrefs falls back to defaults for empty or malformed json and recovers on next write`() {
        val dataFile = File(tempFolder.root, APP_PREFS_FILE)
        val invalidPayloads = listOf(
            "",
            "   \n\t ",
            "{not valid json",
            "[]",
            "null",
            "42",
        )

        for (payload in invalidPayloads) {
            dataFile.writeText(payload, Charsets.UTF_8)
            val prefs = AppPrefs(tempFolder.root)
            assertEquals("Expected defaults for payload: $payload", AppPrefsSnapshot(), prefs.read())
            assertTrue("Expected autoStartOnBoot=true for payload: $payload", prefs.isAutoStartOnBoot())
            assertFalse("Expected explicitlyStopped=false for payload: $payload", prefs.isExplicitlyStopped())
        }

        // A subsequent update must recover the store with valid JSON.
        val recovered = AppPrefs(tempFolder.root).update {
            it.copy(autoStartOnBoot = false, explicitlyStopped = true)
        }
        assertEquals(AppPrefsSnapshot(autoStartOnBoot = false, explicitlyStopped = true), recovered)
        assertEquals(recovered, AppPrefs(tempFolder.root).read())
        assertNoPrefsTempFile()
        val repairedJson = JSONObject(dataFile.readText(Charsets.UTF_8))
        assertTrue("Repaired prefs JSON must not be empty", repairedJson.length() > 0)
    }

    @Test
    fun `AppPrefs concurrent updates from multiple threads keep json valid and lose no field`() {
        val dataFile = File(tempFolder.root, APP_PREFS_FILE)
        // Start with autoStartOnBoot=false so the even threads have a real transition to persist.
        AppPrefs(tempFolder.root).setAutoStartOnBoot(false)
        assertNoPrefsTempFile()

        val threadCount = 6
        val iterations = 40
        val startGate = CountDownLatch(1)
        val failures = Collections.synchronizedList(mutableListOf<Throwable>())
        val pool = Executors.newFixedThreadPool(threadCount)
        try {
            val futures = (0 until threadCount).map { index ->
                pool.submit(
                    Runnable {
                        try {
                            startGate.await(10, TimeUnit.SECONDS)
                            // A distinct instance per thread simulates the separate :tunnel and UI processes.
                            val prefs = AppPrefs(tempFolder.root)
                            repeat(iterations) {
                                if (index % 2 == 0) {
                                    prefs.update { it.copy(autoStartOnBoot = true) }
                                } else {
                                    prefs.update { it.copy(explicitlyStopped = true) }
                                }
                            }
                        } catch (t: Throwable) {
                            failures.add(t)
                        }
                    },
                )
            }
            startGate.countDown()
            futures.forEach { it.get(60, TimeUnit.SECONDS) }
        } finally {
            pool.shutdownNow()
        }

        assertTrue("Concurrent AppPrefs updates threw: $failures", failures.isEmpty())

        val fresh = AppPrefs(tempFolder.root)
        val snapshot = fresh.read()
        assertTrue("autoStartOnBoot=true update was lost", snapshot.autoStartOnBoot)
        assertTrue("explicitlyStopped=true update was lost", snapshot.explicitlyStopped)
        assertTrue(fresh.isAutoStartOnBoot())
        assertTrue(fresh.isExplicitlyStopped())

        assertTrue("Expected $APP_PREFS_FILE to exist after concurrent writes", dataFile.exists())
        assertNoPrefsTempFile()
        val json = JSONObject(dataFile.readText(Charsets.UTF_8))
        assertTrue("Persisted prefs JSON must not be empty", json.length() > 0)
    }

    // --- Notification deduplication key -------------------------------------

    @Test
    fun `notification key ignores volatile counters timers screen state and activity timestamps`() {
        val baselineChannels = mapOf(
            "t3" to ChannelStatus(49378, true, 1, 100L, 200L),
            "opencode" to ChannelStatus(49377, true, 1, 300L, 400L),
            "socks5" to ChannelStatus(49379, false, 0, 0L, 0L),
        )
        val changedChannels = mapOf(
            "t3" to ChannelStatus(49378, true, 1, 9_876_543L, 1_234_567L),
            "opencode" to ChannelStatus(49377, true, 1, 555L, 999_999L),
            "socks5" to ChannelStatus(49379, false, 0, 123L, 456L),
        )

        for (state in TunnelState.entries) {
            val detail = if (state == TunnelState.CONNECTING) {
                "Limpando sessão antiga (1/4)..."
            } else {
                "detalhe estável"
            }
            val lastError = if (state == TunnelState.ERROR) "ssh handshake timeout" else ""
            val baseline = TunnelStatus(
                state = state,
                detail = detail,
                screenOn = true,
                idleRemainingSeconds = 300,
                activeConnections = 0,
                lastActivityUnix = 1_700_000_000L,
                channels = baselineChannels,
                lastError = lastError,
            )
            val changed = baseline.copy(
                screenOn = false,
                idleRemainingSeconds = 7,
                activeConnections = 9,
                lastActivityUnix = 1_700_009_999L,
                channels = changedChannels,
            )

            assertEquals(
                "Volatile fields must not change the notification key for $state",
                TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, baseline),
                TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, changed),
            )
            assertEquals(
                "Explicit ongoing=true must match the default for $state",
                TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, baseline, ongoing = true),
                TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, baseline),
            )
        }
    }

    @Test
    fun `notification key is distinct for every pair of tunnel states`() {
        val keys = TunnelState.entries.associateWith { state ->
            TunnelIpc.computeNotificationKey(
                NOTIFICATION_TITLE,
                TunnelStatus(state = state, detail = "detalhe", lastError = "erro"),
            )
        }
        assertEquals("Expected one key per state", TunnelState.entries.size, keys.size)
        assertEquals(
            "Every state must have a distinct notification key: $keys",
            TunnelState.entries.size,
            keys.values.toSet().size,
        )
        for (a in TunnelState.entries) {
            for (b in TunnelState.entries) {
                if (a == b) continue
                assertNotEquals(
                    "States $a and $b must not share a notification key",
                    keys.getValue(a),
                    keys.getValue(b),
                )
            }
        }
    }

    @Test
    fun `notification key changes when CONNECTING detail changes`() {
        val first = TunnelStatus(
            state = TunnelState.CONNECTING,
            detail = "Limpando sessão antiga (1/4)...",
        )
        val second = first.copy(detail = "Limpando sessão antiga (2/4)...")
        val third = first.copy(detail = "Limpando sessão antiga (4/4)...")

        val firstKey = TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, first)
        val secondKey = TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, second)
        val thirdKey = TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, third)

        assertNotEquals(firstKey, secondKey)
        assertNotEquals(secondKey, thirdKey)
        assertNotEquals(firstKey, thirdKey)
    }

    @Test
    fun `notification key changes when RECONNECTING detail or remaining countdown changes`() {
        val base = TunnelStatus(
            state = TunnelState.RECONNECTING,
            detail = "Sinal perdido — aguardando Wi-Fi",
            reconnectGraceSeconds = 120,
            reconnectRemainingSeconds = 120,
        )
        val detailChanged = base.copy(detail = "Troca de rede em andamento")
        val countdownChanged = base.copy(reconnectRemainingSeconds = 65)

        val baseKey = TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, base)
        assertNotEquals(
            "Changing RECONNECTING detail must change the notification key",
            baseKey,
            TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, detailChanged),
        )
        assertNotEquals(
            "Changing RECONNECTING remaining countdown must change the notification key",
            baseKey,
            TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, countdownChanged),
        )
    }

    @Test
    fun `notification key changes when ERROR lastError changes`() {
        val base = TunnelStatus(
            state = TunnelState.ERROR,
            detail = "Falha ao conectar",
            lastError = "ssh handshake timeout",
        )
        val other = base.copy(lastError = "VM desligada")

        val baseKey = TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, base)
        val otherKey = TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, other)
        assertNotEquals(baseKey, otherKey)

        val cleared = base.copy(lastError = "")
        assertNotEquals(
            "Clearing lastError in ERROR must change the notification key",
            baseKey,
            TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, cleared),
        )
    }

    @Test
    fun `notification key changes when title or ongoing flag changes`() {
        val connected = TunnelStatus(state = TunnelState.CONNECTED)
        val baseKey = TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, connected)
        assertTrue("Notification key must not be blank", baseKey.isNotBlank())

        val otherTitleKey = TunnelIpc.computeNotificationKey("$NOTIFICATION_TITLE · T3", connected)
        assertNotEquals("Changing the title must change the notification key", baseKey, otherTitleKey)

        val notOngoingKey = TunnelIpc.computeNotificationKey(
            NOTIFICATION_TITLE,
            connected,
            ongoing = false,
        )
        assertNotEquals(
            "Changing ongoing must change the notification key",
            baseKey,
            notOngoingKey,
        )
        assertNotEquals(
            "Changing ongoing must also change the key for a custom title",
            otherTitleKey,
            TunnelIpc.computeNotificationKey("$NOTIFICATION_TITLE · T3", connected, ongoing = false),
        )

        assertEquals(
            "Identical inputs must produce identical keys",
            baseKey,
            TunnelIpc.computeNotificationKey(NOTIFICATION_TITLE, connected, ongoing = true),
        )
    }

    @Test
    fun `notification text is non-blank deterministic and reflects detail and last error`() {
        for (state in TunnelState.entries) {
            val status = TunnelStatus(state = state)
            val text = TunnelIpc.computeNotificationText(status)
            assertTrue("Notification text for $state must not be blank", text.isNotBlank())
            assertEquals(
                "Notification text for $state must be deterministic",
                text,
                TunnelIpc.computeNotificationText(status),
            )
        }

        val connectingFirst = TunnelStatus(
            state = TunnelState.CONNECTING,
            detail = "Limpando sessão antiga (1/4)...",
        )
        val connectingSecond = connectingFirst.copy(detail = "Limpando sessão antiga (2/4)...")
        val connectingFirstText = TunnelIpc.computeNotificationText(connectingFirst)
        val connectingSecondText = TunnelIpc.computeNotificationText(connectingSecond)
        assertTrue(connectingFirstText.contains(connectingFirst.detail))
        assertTrue(connectingSecondText.contains(connectingSecond.detail))
        assertNotEquals(connectingFirstText, connectingSecondText)

        val errorFirst = TunnelStatus(
            state = TunnelState.ERROR,
            detail = "Falha ao conectar",
            lastError = "ssh handshake timeout",
        )
        val errorSecond = errorFirst.copy(lastError = "VM desligada")
        val errorFirstText = TunnelIpc.computeNotificationText(errorFirst)
        val errorSecondText = TunnelIpc.computeNotificationText(errorSecond)
        assertTrue(errorFirstText.contains(errorFirst.lastError))
        assertTrue(errorSecondText.contains(errorSecond.lastError))
        assertNotEquals(errorFirstText, errorSecondText)
    }

    @Test
    fun `notification text for RECONNECTING includes remaining countdown when positive`() {
        val withCountdown = TunnelStatus(
            state = TunnelState.RECONNECTING,
            detail = "Sustentando túnel",
            reconnectRemainingSeconds = 65,
        )
        val text = TunnelIpc.computeNotificationText(withCountdown)
        assertTrue(text.contains("Sustentando túnel"))
        assertTrue("Expected countdown in notification text: $text", text.contains("· 1m 05s"))

        val withoutCountdown = withCountdown.copy(reconnectRemainingSeconds = 0)
        assertEquals("Sustentando túnel", TunnelIpc.computeNotificationText(withoutCountdown))

        val blankDetail = TunnelStatus(
            state = TunnelState.RECONNECTING,
            detail = "",
            reconnectRemainingSeconds = 0,
        )
        assertEquals("Reconectando à VM Colab...", TunnelIpc.computeNotificationText(blankDetail))
    }

    // --- Smart WakeLock policy ----------------------------------------------

    @Test
    fun `shouldHoldWakeLock holds while CONNECTING regardless of screen state`() {
        assertTrue(
            "CONNECTING with screenOn=true must hold the wake lock",
            TunnelIpc.shouldHoldWakeLock(
                TunnelStatus(state = TunnelState.CONNECTING, screenOn = true),
            ),
        )
        assertTrue(
            "CONNECTING with screenOn=false must hold the wake lock",
            TunnelIpc.shouldHoldWakeLock(
                TunnelStatus(state = TunnelState.CONNECTING, screenOn = false),
            ),
        )
    }

    @Test
    fun `shouldHoldWakeLock holds while RECONNECTING regardless of screen state`() {
        assertTrue(
            "RECONNECTING with screenOn=true must hold the wake lock",
            TunnelIpc.shouldHoldWakeLock(
                TunnelStatus(state = TunnelState.RECONNECTING, screenOn = true),
            ),
        )
        assertTrue(
            "RECONNECTING with screenOn=false must hold the wake lock",
            TunnelIpc.shouldHoldWakeLock(
                TunnelStatus(state = TunnelState.RECONNECTING, screenOn = false),
            ),
        )
    }

    @Test
    fun `shouldHoldWakeLock holds while CONNECTED only when screen is off`() {
        assertFalse(
            "CONNECTED with screenOn=true must not hold the wake lock",
            TunnelIpc.shouldHoldWakeLock(
                TunnelStatus(state = TunnelState.CONNECTED, screenOn = true),
            ),
        )
        assertTrue(
            "CONNECTED with screenOn=false must hold the wake lock",
            TunnelIpc.shouldHoldWakeLock(
                TunnelStatus(state = TunnelState.CONNECTED, screenOn = false),
            ),
        )
    }

    @Test
    fun `shouldHoldWakeLock never holds in idle or failure states regardless of screen state`() {
        val neverHeldStates = listOf(
            TunnelState.STANDBY,
            TunnelState.STOPPED,
            TunnelState.VM_RECYCLING,
            TunnelState.VM_STOPPED,
            TunnelState.ERROR,
        )
        for (state in neverHeldStates) {
            for (screenOn in listOf(true, false)) {
                assertFalse(
                    "State $state with screenOn=$screenOn must not hold the wake lock",
                    TunnelIpc.shouldHoldWakeLock(
                        TunnelStatus(state = state, screenOn = screenOn),
                    ),
                )
            }
        }
    }

    // --- IPC message codes --------------------------------------------------

    @Test
    fun `ipc message constants are distinct and non-zero`() {
        val codes = listOf(
            "MSG_REGISTER_CLIENT" to TunnelIpc.MSG_REGISTER_CLIENT,
            "MSG_UNREGISTER_CLIENT" to TunnelIpc.MSG_UNREGISTER_CLIENT,
            "MSG_REQUEST_REFRESH_QUOTAS" to TunnelIpc.MSG_REQUEST_REFRESH_QUOTAS,
            "MSG_SYNC_SCREEN_STATE" to TunnelIpc.MSG_SYNC_SCREEN_STATE,
            "MSG_STOP_SERVICE" to TunnelIpc.MSG_STOP_SERVICE,
            "MSG_STATUS_UPDATE" to TunnelIpc.MSG_STATUS_UPDATE,
            "MSG_QUOTAS_UPDATE" to TunnelIpc.MSG_QUOTAS_UPDATE,
            "MSG_RUNNING_UPDATE" to TunnelIpc.MSG_RUNNING_UPDATE,
        )
        assertEquals("Expected all 8 IPC message constants to be covered", 8, codes.size)
        for ((name, code) in codes) {
            assertTrue("$name must be non-zero", code != 0)
        }
        val duplicates = codes.groupBy({ it.second }, { it.first }).filterValues { it.size > 1 }
        assertTrue("Duplicate IPC message codes: $duplicates", duplicates.isEmpty())
        assertEquals(
            "Every IPC message code must be distinct",
            codes.size,
            codes.map { it.second }.toSet().size,
        )
    }

    private fun assertNoPrefsTempFile() {
        assertFalse(
            "$APP_PREFS_TMP_FILE must not be left behind",
            File(tempFolder.root, APP_PREFS_TMP_FILE).exists(),
        )
    }
}
