package dev.lgwacker.colabtunnel

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import dev.lgwacker.colabtunnel.devicecontrol.ActiveWindowSnapshot
import dev.lgwacker.colabtunnel.devicecontrol.AuditLogStore
import dev.lgwacker.colabtunnel.devicecontrol.AuditOutcome
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlApprovalHost
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlBridge
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlGate
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlRouter
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlSelectors
import dev.lgwacker.colabtunnel.devicecontrol.NodeSelector
import dev.lgwacker.colabtunnel.devicecontrol.PrunedUiNode
import dev.lgwacker.colabtunnel.mobile.DeviceControlResponse
import dev.lgwacker.colabtunnel.security.AppPrefs
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Pure-JVM coverage for v0.3.2 device-control primitives: Tier 2 session grants,
 * PendingApproval session-grant resolution and semantic node selectors.
 */
class DeviceControlV032Test {

    private class FakeClock(var nowMs: Long = 1_000_000L) {
        fun now(): Long = nowMs
    }

    @After
    fun tearDownBridge() {
        DeviceControlBridge.cancelAllPendingApprovals()
    }

    // --- DeviceControlGate: Tier 2 session grants --------------------------

    @Test
    fun `gate tier2 session grants normalize dedupe sort and isolate package and action`() {
        val gate = DeviceControlGate(FakeClock()::now)
        gate.arm(ttlSeconds = 300, requireConfirmTier2 = true, disarmOnLock = true)

        gate.grantTier2ForSession("  COM.WhatsApp  ", "  TYPE  ")
        assertTrue(gate.isTier2GrantedForSession("com.whatsapp", "type"))
        assertTrue(gate.isTier2GrantedForSession(" COM.WHATSAPP ", " Type "))
        assertEquals(listOf("com.whatsapp:type"), gate.listTier2SessionGrants())

        // Duplicate grants normalize to the same key and are not duplicated.
        gate.grantTier2ForSession("com.whatsapp", "type")
        assertEquals(listOf("com.whatsapp:type"), gate.listTier2SessionGrants())

        // Package + action isolation: one grant never covers another action or package.
        assertFalse(gate.isTier2GrantedForSession("com.whatsapp", "clipboard_set"))
        assertFalse(gate.isTier2GrantedForSession("com.other", "type"))

        // Empty / blank package or action are ignored.
        gate.grantTier2ForSession("", "type")
        gate.grantTier2ForSession("   ", "type")
        gate.grantTier2ForSession("com.whatsapp", "")
        gate.grantTier2ForSession("com.whatsapp", "   ")
        assertFalse(gate.isTier2GrantedForSession("", "type"))
        assertFalse(gate.isTier2GrantedForSession("com.whatsapp", ""))
        assertEquals(listOf("com.whatsapp:type"), gate.listTier2SessionGrants())

        // Multiple grants are listed sorted as "<package>:<action>".
        gate.grantTier2ForSession("com.whatsapp", "clipboard_set")
        gate.grantTier2ForSession("com.alpha", "type")
        gate.grantTier2ForSession("COM.WHATSAPP", "TYPE")
        assertEquals(
            listOf(
                "com.alpha:type",
                "com.whatsapp:clipboard_set",
                "com.whatsapp:type",
            ),
            gate.listTier2SessionGrants(),
        )
    }

    @Test
    fun `gate tier2 session grants clear on disarm rearm and monotonic ttl expiry`() {
        val clock = FakeClock(2_000_000L)
        val gate = DeviceControlGate(clock::now)

        // Disarmed sessions reject grants.
        gate.grantTier2ForSession("com.whatsapp", "type")
        assertTrue(gate.listTier2SessionGrants().isEmpty())
        assertFalse(gate.isTier2GrantedForSession("com.whatsapp", "type"))

        gate.arm(ttlSeconds = 90, requireConfirmTier2 = true, disarmOnLock = true)
        gate.grantTier2ForSession("com.whatsapp", "type")
        assertTrue(gate.isTier2GrantedForSession("com.whatsapp", "type"))

        // disarm() clears all session grants.
        gate.disarm()
        assertTrue(gate.listTier2SessionGrants().isEmpty())
        assertFalse(gate.isTier2GrantedForSession("com.whatsapp", "type"))

        // Re-arm clears grants from the previous armed session.
        gate.arm(ttlSeconds = 90, requireConfirmTier2 = true, disarmOnLock = true)
        gate.grantTier2ForSession("com.whatsapp", "type")
        assertTrue(gate.isTier2GrantedForSession("com.whatsapp", "type"))
        gate.arm(ttlSeconds = 90, requireConfirmTier2 = true, disarmOnLock = true)
        assertTrue(gate.listTier2SessionGrants().isEmpty())
        assertFalse(gate.isTier2GrantedForSession("com.whatsapp", "type"))

        // Grants survive until the exact monotonic TTL expiry instant, then auto-clear.
        gate.grantTier2ForSession("com.whatsapp", "clipboard_set")
        clock.nowMs += 89_000L
        assertTrue(gate.isTier2GrantedForSession("com.whatsapp", "clipboard_set"))
        assertEquals(listOf("com.whatsapp:clipboard_set"), gate.listTier2SessionGrants())
        clock.nowMs += 1_000L
        assertFalse(gate.isArmed())
        assertFalse(gate.isTier2GrantedForSession("com.whatsapp", "clipboard_set"))
        assertTrue(gate.listTier2SessionGrants().isEmpty())

        // A re-armed session after expiry starts with no stale grants.
        gate.arm(ttlSeconds = 30, requireConfirmTier2 = true, disarmOnLock = true)
        assertFalse(gate.isTier2GrantedForSession("com.whatsapp", "clipboard_set"))
        gate.grantTier2ForSession("com.whatsapp", "type")
        clock.nowMs += 30_000L
        assertTrue(gate.listTier2SessionGrants().isEmpty())
    }

    @Test
    fun `gate tier2 session grants never bypass tier3 blocklist or sensitive settings`() {
        val gate = DeviceControlGate(FakeClock()::now)
        gate.arm(ttlSeconds = 300, requireConfirmTier2 = true, disarmOnLock = true)

        gate.grantTier2ForSession("com.nu.production", "type")
        gate.grantTier2ForSession("com.example.customblocked", "type")
        gate.grantTier2ForSession("com.android.settings", "click")
        gate.grantTier2ForSession(DeviceControlGate.SELF_PACKAGE, "type")
        assertTrue(gate.isTier2GrantedForSession("com.nu.production", "type"))
        assertTrue(gate.isTier2GrantedForSession("com.example.customblocked", "type"))

        val coreBlocked = gate.checkPackageBlocked("com.nu.production", emptyList())
        assertTrue(coreBlocked.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, coreBlocked.code)

        val evaluatedCore = gate.evaluateWindowAccess(
            packageName = "com.nu.production",
            windowTitle = "Nubank",
            nodeTexts = listOf("Saldo disponível"),
            viewIds = emptyList(),
            customBlocked = listOf("com.example.customblocked"),
            hasPendingApproval = false,
            isAction = true,
        )
        assertTrue(evaluatedCore.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluatedCore.code)

        val evaluatedCustom = gate.evaluateWindowAccess(
            packageName = "com.example.customblocked",
            windowTitle = "App",
            nodeTexts = emptyList(),
            viewIds = emptyList(),
            customBlocked = listOf("com.example.customblocked"),
            hasPendingApproval = false,
            isAction = true,
        )
        assertTrue(evaluatedCustom.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluatedCustom.code)

        val evaluatedSettings = gate.evaluateWindowAccess(
            packageName = DeviceControlGate.SETTINGS_PACKAGE,
            windowTitle = "Biometria e desbloqueio",
            nodeTexts = emptyList(),
            viewIds = emptyList(),
            customBlocked = emptyList(),
            hasPendingApproval = false,
            isAction = true,
        )
        assertTrue(evaluatedSettings.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluatedSettings.code)

        val evaluatedSelf = gate.evaluateWindowAccess(
            packageName = DeviceControlGate.SELF_PACKAGE,
            windowTitle = "ColabTunnel",
            nodeTexts = listOf("Controle remoto"),
            viewIds = emptyList(),
            customBlocked = emptyList(),
            hasPendingApproval = false,
            isAction = true,
        )
        assertTrue(evaluatedSelf.blocked)
        assertEquals(DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP, evaluatedSelf.code)
    }

    // --- DeviceControlBridge: PendingApproval & resolveApproval ------------

    @Test
    fun `bridge pending approval defaults grantSession false and resolveApproval honors grantSession`() {
        val defaultPending = DeviceControlBridge.registerPendingApproval("v032-default")
        assertFalse(defaultPending.approved)
        assertFalse(defaultPending.cancelled)
        assertFalse("PendingApproval must default grantSession to false", defaultPending.grantSession)
        assertEquals(1L, defaultPending.latch.count)

        // Default resolveApproval does not grant the session.
        assertTrue(DeviceControlBridge.resolveApproval("v032-default", approved = true))
        assertTrue(defaultPending.approved)
        assertFalse(defaultPending.cancelled)
        assertFalse("resolveApproval without grantSession must keep grantSession false", defaultPending.grantSession)
        assertEquals(0L, defaultPending.latch.count)

        // Unknown request ids are rejected.
        assertFalse(DeviceControlBridge.resolveApproval("v032-unknown", approved = true, grantSession = true))

        // Explicit grantSession = true is honored only when approved.
        val granted = DeviceControlBridge.registerPendingApproval("v032-grant")
        assertTrue(DeviceControlBridge.resolveApproval("v032-grant", approved = true, grantSession = true))
        assertTrue(granted.approved)
        assertTrue(granted.grantSession)
        assertEquals(0L, granted.latch.count)
    }

    @Test
    fun `bridge denied approval forces grantSession false and cancel resets it`() {
        val denied = DeviceControlBridge.registerPendingApproval("v032-deny")
        assertTrue(DeviceControlBridge.resolveApproval("v032-deny", approved = false, grantSession = true))
        assertFalse(denied.approved)
        assertFalse("Denied approval must force grantSession=false", denied.grantSession)
        assertEquals(0L, denied.latch.count)

        val resolved = DeviceControlBridge.registerPendingApproval("v032-cancel-resolved")
        assertTrue(DeviceControlBridge.resolveApproval("v032-cancel-resolved", approved = true, grantSession = true))
        assertTrue(resolved.grantSession)

        val waiting = DeviceControlBridge.registerPendingApproval("v032-cancel-waiting")
        assertTrue(DeviceControlBridge.hasPendingApprovals())

        DeviceControlBridge.cancelAllPendingApprovals()
        assertFalse(DeviceControlBridge.hasPendingApprovals())
        assertEquals(0L, waiting.latch.count)
        assertTrue(waiting.cancelled)
        assertFalse(waiting.approved)
        assertFalse(waiting.grantSession)

        assertTrue(resolved.cancelled)
        assertFalse(resolved.approved)
        assertFalse("cancelAllPendingApprovals must reset grantSession=false", resolved.grantSession)

        assertFalse(DeviceControlBridge.resolveApproval("v032-cancel-waiting", approved = true, grantSession = true))
    }

    // --- DeviceControlSelectors -------------------------------------------

    @Test
    fun `selector parseSelector reads top-level and nested criteria and respects text flag`() {
        val topLevel = DeviceControlSelectors.parseSelector(
            JSONObject(
                """
                {
                  "id": "#12",
                  "view_id": "com.example.app:id/send",
                  "text": "Enviar",
                  "text_contains": "viar",
                  "content_desc": "Botão de envio",
                  "index": 2
                }
                """.trimIndent(),
            ),
        )
        assertEquals(
            NodeSelector(
                id = "#12",
                viewId = "com.example.app:id/send",
                text = "Enviar",
                textContains = "viar",
                contentDesc = "Botão de envio",
                index = 2,
            ),
            topLevel,
        )

        val nestedOnly = DeviceControlSelectors.parseSelector(
            JSONObject(
                """
                {
                  "selector": {
                    "id": "#7",
                    "view_id": "com.example.app:id/field",
                    "text": "Campo",
                    "text_contains": "amp",
                    "content_desc": "Campo de busca",
                    "index": 1
                  }
                }
                """.trimIndent(),
            ),
        )
        assertEquals(
            NodeSelector(
                id = "#7",
                viewId = "com.example.app:id/field",
                text = "Campo",
                textContains = "amp",
                contentDesc = "Campo de busca",
                index = 1,
            ),
            nestedOnly,
        )

        val combined = DeviceControlSelectors.parseSelector(
            JSONObject(
                """
                {
                  "id": "#3",
                  "target_text": "Campo",
                  "selector": {"view_id": "com.example.app:id/field", "index": 2}
                }
                """.trimIndent(),
            ),
        )
        assertEquals(
            NodeSelector(
                id = "#3",
                viewId = "com.example.app:id/field",
                text = "Campo",
                index = 2,
            ),
            combined,
        )

        // allowTextAsSelector = true (click-style) uses top-level text.
        assertEquals(
            "Enviar",
            DeviceControlSelectors.parseSelector(JSONObject("""{"text":"Enviar"}"""))!!.text,
        )

        // allowTextAsSelector = false (type-style) ignores top-level text (typed payload)
        // but honors target_text, view_id, text_contains, content_desc and nested selector.text.
        val typeStyle = DeviceControlSelectors.parseSelector(
            JSONObject(
                """
                {
                  "text": "segredo digitado",
                  "target_text": "Campo de busca",
                  "view_id": "com.example.app:id/search",
                  "text_contains": "busca",
                  "content_desc": "Campo"
                }
                """.trimIndent(),
            ),
            allowTextAsSelector = false,
        )
        assertNotNull(typeStyle)
        assertEquals(
            "Top-level text must not be used as selector when allowTextAsSelector=false",
            "Campo de busca",
            typeStyle!!.text,
        )
        assertEquals("com.example.app:id/search", typeStyle.viewId)
        assertEquals("busca", typeStyle.textContains)
        assertEquals("Campo", typeStyle.contentDesc)

        assertNull(
            "Payload-only text must not create a selector when allowTextAsSelector=false",
            DeviceControlSelectors.parseSelector(
                JSONObject("""{"text":"segredo digitado"}"""),
                allowTextAsSelector = false,
            ),
        )

        val nestedTextWhenFalse = DeviceControlSelectors.parseSelector(
            JSONObject("""{"text":"payload","selector":{"text":"Rótulo"}}"""),
            allowTextAsSelector = false,
        )
        assertEquals("Rótulo", nestedTextWhenFalse!!.text)

        val noCriteria = DeviceControlSelectors.parseSelector(
            JSONObject("""{"view_id":"   ","text":"","index":4}"""),
        )
        assertNull(noCriteria)
        assertNull(DeviceControlSelectors.parseSelector(JSONObject()))
    }

    @Test
    fun `selector parseSelector rejects negative fractional and non-numeric index`() {
        val invalidPayloads = listOf(
            """{"view_id":"com.example.app:id/x","index":-1}""",
            """{"view_id":"com.example.app:id/x","index":"abc"}""",
            """{"view_id":"com.example.app:id/x","index":1.5}""",
            """{"view_id":"com.example.app:id/x","index":true}""",
            """{"view_id":"com.example.app:id/x","index":2147483648}""",
            """{"selector":{"view_id":"com.example.app:id/x","index":-2}}""",
        )
        for (payload in invalidPayloads) {
            assertThrows(
                "Expected IllegalArgumentException for payload: $payload",
                IllegalArgumentException::class.java,
            ) {
                DeviceControlSelectors.parseSelector(JSONObject(payload))
            }
        }
    }

    @Test
    fun `selector matchesNode applies view id suffix case-insensitive fields and AND semantics`() {
        val send = PrunedUiNode(
            id = "#1",
            text = "Enviar mensagem",
            contentDesc = "Botão de envio",
            viewId = "com.example.app:id/send_button",
        )
        val cancel = PrunedUiNode(
            id = "#2",
            text = "Cancelar",
            contentDesc = "Botão de cancelar",
            viewId = "com.example.app:id/cancel_button",
        )

        // View id: exact match, ":id/" suffix, short resource name and case-insensitivity.
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(viewId = "com.example.app:id/send_button")))
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(viewId = ":id/send_button")))
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(viewId = "send_button")))
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(viewId = "COM.EXAMPLE.APP:ID/SEND_BUTTON")))
        assertFalse(DeviceControlSelectors.matchesNode(send, NodeSelector(viewId = "com.other.app:id/send_button")))
        assertFalse(DeviceControlSelectors.matchesNode(send, NodeSelector(viewId = ":id/button")))
        assertFalse(DeviceControlSelectors.matchesNode(send, NodeSelector(viewId = ":id/cancel_button")))

        // id exact.
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(id = "#1")))
        assertFalse(DeviceControlSelectors.matchesNode(send, NodeSelector(id = "#2")))

        // text is a case-insensitive exact match.
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(text = "ENVIAR MENSAGEM")))
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(text = "  enviar mensagem  ")))
        assertFalse(DeviceControlSelectors.matchesNode(send, NodeSelector(text = "Enviar")))

        // textContains is a case-insensitive substring match against node text.
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(textContains = "MENSAGEM")))
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(textContains = "viar men")))
        assertFalse(DeviceControlSelectors.matchesNode(send, NodeSelector(textContains = "cancelar")))

        // contentDesc matches case-insensitively.
        assertTrue(DeviceControlSelectors.matchesNode(send, NodeSelector(contentDesc = "BOTÃO DE ENVIO")))
        assertFalse(DeviceControlSelectors.matchesNode(send, NodeSelector(contentDesc = "Botão de cancelar")))

        // Multiple criteria are combined with logical AND.
        val allCriteria = NodeSelector(
            id = "#1",
            viewId = ":id/send_button",
            text = "enviar mensagem",
            textContains = "mensagem",
            contentDesc = "botão de envio",
        )
        assertTrue(DeviceControlSelectors.matchesNode(send, allCriteria))
        assertFalse(DeviceControlSelectors.matchesNode(cancel, allCriteria))
        assertFalse(DeviceControlSelectors.matchesNode(send, allCriteria.copy(text = "Cancelar")))
        assertFalse(DeviceControlSelectors.matchesNode(send, allCriteria.copy(viewId = ":id/cancel_button")))
        assertFalse(DeviceControlSelectors.matchesNode(send, allCriteria.copy(contentDesc = "Botão de cancelar")))
        assertFalse(DeviceControlSelectors.matchesNode(send, allCriteria.copy(id = "#2")))
        assertFalse(DeviceControlSelectors.matchesNode(send, allCriteria.copy(textContains = "cancelar")))

        // An empty selector and empty nodes never match.
        assertFalse(DeviceControlSelectors.matchesNode(send, NodeSelector()))
        assertFalse(DeviceControlSelectors.matchesNode(PrunedUiNode(id = "#9"), NodeSelector(viewId = "send_button")))
    }

    @Test
    fun `selector findMatchingNodes and selectNode return ordered matches by index`() {
        val cancel = PrunedUiNode(
            id = "#1",
            text = "Cancelar",
            contentDesc = "Botão de cancelar",
            viewId = "com.example.app:id/cancel_button",
        )
        val send = PrunedUiNode(
            id = "#2",
            text = "Enviar mensagem",
            contentDesc = "Botão de envio",
            viewId = "com.example.app:id/send_button",
        )
        val sendNow = PrunedUiNode(
            id = "#3",
            text = "Enviar agora",
            contentDesc = "Botão de envio",
            viewId = "com.example.app:id/send_now",
        )
        val nodes = listOf(cancel, send, sendNow)

        val byContains = NodeSelector(textContains = "enviar")
        assertEquals(listOf(send, sendNow), DeviceControlSelectors.findMatchingNodes(nodes, byContains))
        assertEquals(listOf(send, sendNow), DeviceControlSelectors.findMatchingNodes(nodes, byContains.copy(index = 1)))
        assertTrue(DeviceControlSelectors.findMatchingNodes(nodes, NodeSelector()).isEmpty())
        assertTrue(DeviceControlSelectors.findMatchingNodes(nodes, NodeSelector(text = "Inexistente")).isEmpty())

        // index 0 (default), index 1 and out-of-bounds / negative / no nodes.
        assertEquals(send, DeviceControlSelectors.selectNode(nodes, byContains))
        assertEquals(send, DeviceControlSelectors.selectNode(nodes, byContains.copy(index = 0)))
        assertEquals(sendNow, DeviceControlSelectors.selectNode(nodes, byContains.copy(index = 1)))
        assertNull(DeviceControlSelectors.selectNode(nodes, byContains.copy(index = 2)))
        assertNull(DeviceControlSelectors.selectNode(nodes, byContains.copy(index = 99)))
        assertNull(DeviceControlSelectors.selectNode(nodes, byContains.copy(index = -1)))
        assertNull(DeviceControlSelectors.selectNode(emptyList(), NodeSelector(text = "Enviar mensagem")))
        assertNull(DeviceControlSelectors.selectNode(nodes, NodeSelector()))

        // Criteria helpers and human-readable description.
        val empty = NodeSelector()
        assertFalse(empty.hasAnyCriteria())
        assertFalse(empty.hasSemanticCriteria())
        assertTrue(empty.describe().isNotBlank())

        val idOnly = NodeSelector(id = "#2")
        assertTrue(idOnly.hasAnyCriteria())
        assertFalse("id-only selector has no semantic criteria", idOnly.hasSemanticCriteria())
        assertTrue(idOnly.describe().contains("#2"))

        val semantic = NodeSelector(
            viewId = "com.example.app:id/send_button",
            text = "Enviar mensagem",
            textContains = "mensagem",
            contentDesc = "Botão de envio",
        )
        assertTrue(semantic.hasAnyCriteria())
        assertTrue(semantic.hasSemanticCriteria())
        assertTrue(NodeSelector(viewId = "com.example.app:id/send_button").hasSemanticCriteria())
        assertTrue(NodeSelector(text = "Enviar mensagem").hasSemanticCriteria())
        assertTrue(NodeSelector(textContains = "mensagem").hasSemanticCriteria())
        assertTrue(NodeSelector(contentDesc = "Botão de envio").hasSemanticCriteria())
        val description = semantic.describe()
        assertTrue(description.contains("com.example.app:id/send_button"))
        assertTrue(description.contains("Enviar mensagem"))
        assertTrue(description.contains("Botão de envio"))
    }
}

/**
 * Robolectric end-to-end router coverage for v0.3.2: Tier 2 clipboard session
 * grants through `POST /v1/clipboard` + `GET /v1/status`, and the multi-step
 * `POST /v1/batch` endpoint.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37])
class DeviceControlV032RouterTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private data class FeedbackNotificationCall(
        val title: String,
        val message: String,
        val returnToPackage: String,
        val notificationId: Int,
    )

    private lateinit var context: Context
    private lateinit var accessibilityService: DeviceControlAccessibilityService
    private lateinit var auditLog: AuditLogStore
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()
    private lateinit var approvalHost: DeviceControlApprovalHost
    private val approvalFutures = CopyOnWriteArrayList<Future<*>>()
    private val feedbackCalls = CopyOnWriteArrayList<FeedbackNotificationCall>()
    private val promptSummaries = CopyOnWriteArrayList<String>()
    private val promptCount = AtomicInteger(0)

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        DeviceControlBridge.cancelAllPendingApprovals()
        DeviceControlBridge.gate.disarm()
        accessibilityService = Robolectric.setupService(DeviceControlAccessibilityService::class.java)
        DeviceControlBridge.accessibilityService = accessibilityService
        auditLog = AuditLogStore(File(tempFolder.root, AuditLogStore.AUDIT_FILE_NAME))
        approvalHost = object : DeviceControlApprovalHost {
            override fun showTier2Approval(requestId: String, summary: String) {
                promptCount.incrementAndGet()
                promptSummaries.add(summary)
                scheduleApproval(requestId, approved = true, grantSession = true)
            }

            override fun cancelTier2Approval(requestId: String) = Unit

            override fun showFeedbackNotification(
                title: String,
                message: String,
                returnToPackage: String,
                notificationId: Int,
            ) {
                feedbackCalls.add(
                    FeedbackNotificationCall(
                        title = title,
                        message = message,
                        returnToPackage = returnToPackage,
                        notificationId = notificationId,
                    ),
                )
            }
        }
        DeviceControlBridge.gate.arm(
            ttlSeconds = 60,
            requireConfirmTier2 = true,
            disarmOnLock = true,
        )
    }

    @After
    fun tearDown() {
        try {
            approvalFutures.forEach { future ->
                if (!future.isDone) {
                    runCatching { future.get(5, TimeUnit.SECONDS) }
                }
            }
            approvalFutures.clear()
        } finally {
            DeviceControlBridge.gate.disarm()
            DeviceControlBridge.cancelAllPendingApprovals()
            DeviceControlBridge.accessibilityService = null
            executor.shutdownNow()
            executor.awaitTermination(5, TimeUnit.SECONDS)
        }
    }

    private fun scheduleApproval(requestId: String, approved: Boolean, grantSession: Boolean) {
        val future = executor.submit {
            DeviceControlBridge.resolveApproval(
                requestId,
                approved = approved,
                grantSession = grantSession,
            )
        }
        approvalFutures.add(future)
    }

    private fun awaitScheduledApprovals() {
        val pending = approvalFutures.toList()
        approvalFutures.clear()
        for (future in pending) {
            future.get(5, TimeUnit.SECONDS)
        }
    }

    private fun buildRouter(currentPackage: () -> String): DeviceControlRouter = DeviceControlRouter(
        context = context,
        approvalHost = approvalHost,
        appPrefs = AppPrefs(tempFolder.root),
        auditLog = auditLog,
        windowInspector = { _ ->
            ActiveWindowSnapshot(
                packageName = currentPackage(),
                windowTitle = "Tela de teste",
                nodeTexts = listOf("Olá"),
                viewIds = emptyList(),
            )
        },
    )

    private fun responseJson(response: DeviceControlResponse): JSONObject {
        val body = response.getBody()
        assertNotNull("DeviceControlResponse body must not be null", body)
        return JSONObject(String(body, Charsets.UTF_8))
    }

    @Test
    fun `tier2 clipboard session grant skips second prompt for same package only`() {
        var currentPackage = "com.example.chat"
        val router = buildRouter { currentPackage }

        val first = router.handleDeviceControl(
            "POST",
            "/v1/clipboard",
            """{"text":"primeiro segredo"}""".toByteArray(Charsets.UTF_8),
        )
        awaitScheduledApprovals()
        assertEquals(200, first.getStatusCode())
        val firstJson = responseJson(first)
        assertTrue("first clipboard write must succeed: $firstJson", firstJson.optBoolean("ok", false))
        assertEquals("clipboard_write", firstJson.optString("action"))
        assertEquals("First clipboard write must show exactly one Tier 2 prompt", 1, promptCount.get())
        assertEquals(1, promptSummaries.size)
        assertTrue(
            "Approval prompt summary must describe the clipboard write: ${promptSummaries[0]}",
            promptSummaries[0].contains("clipboard", ignoreCase = true),
        )

        val status = router.handleDeviceControl("GET", "/v1/status", null)
        assertEquals(200, status.getStatusCode())
        val grants = responseJson(status).getJSONArray("tier2_session_grants")
        assertEquals(1, grants.length())
        assertEquals("com.example.chat:clipboard_set", grants.getString(0))

        val firstAudit = auditLog.readRecent(10).firstOrNull {
            it.method == "POST" && it.path == "/v1/clipboard"
        }
        assertNotNull("First clipboard write must be audited", firstAudit)
        assertEquals(AuditOutcome.OK, firstAudit!!.outcome)
        assertFalse(
            "Interactive approval must not log session approval: ${firstAudit.summary}",
            firstAudit.summary.contains("aprovado na sessão"),
        )

        val second = router.handleDeviceControl(
            "POST",
            "/v1/clipboard",
            """{"text":"segundo segredo"}""".toByteArray(Charsets.UTF_8),
        )
        assertEquals(200, second.getStatusCode())
        val secondJson = responseJson(second)
        assertTrue("second clipboard write must succeed: $secondJson", secondJson.optBoolean("ok", false))
        assertEquals("clipboard_write", secondJson.optString("action"))
        assertEquals("Second clipboard write for same package must skip the prompt", 1, promptCount.get())
        assertTrue("No background approval must be scheduled on session grant", approvalFutures.isEmpty())

        val secondAudit = auditLog.readRecent(10).firstOrNull {
            it.method == "POST" && it.path == "/v1/clipboard"
        }
        assertNotNull("Second clipboard write must be audited", secondAudit)
        assertEquals(AuditOutcome.OK, secondAudit!!.outcome)
        assertTrue(
            "Second clipboard write must log session approval: ${secondAudit.summary}",
            secondAudit.summary.contains("aprovado na sessão"),
        )

        // Switching the inspected window to a different package must prompt again.
        currentPackage = "com.example.other"
        val other = router.handleDeviceControl(
            "POST",
            "/v1/clipboard",
            """{"text":"outro segredo"}""".toByteArray(Charsets.UTF_8),
        )
        awaitScheduledApprovals()
        assertEquals(200, other.getStatusCode())
        assertTrue(responseJson(other).optBoolean("ok", false))
        assertEquals("Different package must trigger a new Tier 2 prompt", 2, promptCount.get())
        assertEquals(2, promptSummaries.size)

        val statusAfter = router.handleDeviceControl("GET", "/v1/status", null)
        assertEquals(200, statusAfter.getStatusCode())
        val grantsAfter = responseJson(statusAfter).getJSONArray("tier2_session_grants")
        assertEquals(2, grantsAfter.length())
        assertEquals("com.example.chat:clipboard_set", grantsAfter.getString(0))
        assertEquals("com.example.other:clipboard_set", grantsAfter.getString(1))
    }

    @Test
    fun `batch rejects missing empty and oversized steps with bad request`() {
        val router = buildRouter { "com.example.chat" }

        val missingSteps = router.handleDeviceControl(
            "POST",
            "/v1/batch",
            """{}""".toByteArray(Charsets.UTF_8),
        )
        assertBatchBadRequest(missingSteps)

        val emptyBody = router.handleDeviceControl("POST", "/v1/batch", null)
        assertBatchBadRequest(emptyBody)

        val emptySteps = router.handleDeviceControl(
            "POST",
            "/v1/batch",
            """{"steps":[]}""".toByteArray(Charsets.UTF_8),
        )
        assertBatchBadRequest(emptySteps)

        val tooManySteps = JSONArray()
        repeat(26) {
            tooManySteps.put(JSONObject().apply {
                put("action", "sleep")
                put("ms", 0)
            })
        }
        val oversized = router.handleDeviceControl(
            "POST",
            "/v1/batch",
            JSONObject().put("steps", tooManySteps).toString().toByteArray(Charsets.UTF_8),
        )
        assertBatchBadRequest(oversized)

        assertEquals(0, promptCount.get())
        assertTrue("Rejected batches must not show feedback notifications", feedbackCalls.isEmpty())
    }

    private fun assertBatchBadRequest(response: DeviceControlResponse) {
        assertEquals(400, response.getStatusCode())
        val json = responseJson(response)
        assertFalse("Rejected batch must return ok=false: $json", json.optBoolean("ok", true))
        assertEquals(DeviceControlRouter.CODE_BAD_REQUEST, json.optString("code"))
    }

    @Test
    fun `batch runs sleep and done steps and honors return_ui_tree false`() {
        val router = buildRouter { "com.example.chat" }
        val payload = JSONObject().apply {
            put(
                "steps",
                JSONArray().apply {
                    put(JSONObject().apply {
                        put("action", "sleep")
                        put("ms", 1)
                    })
                    put(JSONObject().apply {
                        put("action", "done")
                        put("message", "lote concluído")
                        put("return_to_package", "com.t3tools.t3code")
                    })
                },
            )
            put("return_ui_tree", false)
        }

        val response = router.handleDeviceControl(
            "POST",
            "/v1/batch",
            payload.toString().toByteArray(Charsets.UTF_8),
        )
        assertEquals(200, response.getStatusCode())
        val json = responseJson(response)
        assertTrue("valid batch must return ok=true: $json", json.optBoolean("ok", false))
        assertEquals(2, json.getInt("completed_steps"))
        assertEquals(2, json.getInt("total_steps"))
        val results = json.getJSONArray("results")
        assertEquals(2, results.length())
        assertEquals("sleep", results.getJSONObject(0).optString("action"))
        assertTrue(results.getJSONObject(0).optBoolean("ok", false))
        assertEquals("done", results.getJSONObject(1).optString("action"))
        assertTrue(results.getJSONObject(1).optBoolean("ok", false))
        assertFalse("return_ui_tree=false must omit ui_tree", json.has("ui_tree"))

        assertEquals(1, feedbackCalls.size)
        val feedback = feedbackCalls.single()
        assertEquals("lote concluído", feedback.message)
        assertEquals("com.t3tools.t3code", feedback.returnToPackage)
        assertEquals(DeviceControlRouter.FEEDBACK_DONE_NOTIFICATION_ID, feedback.notificationId)

        assertEquals(0, promptCount.get())
        assertTrue(approvalFutures.isEmpty())
        val audit = auditLog.readRecent(5).firstOrNull {
            it.method == "POST" && it.path == "/v1/batch"
        }
        assertNotNull("batch request must be audited", audit)
        assertEquals(AuditOutcome.OK, audit!!.outcome)
    }

    @Test
    fun `batch stops on unknown action and returns failed step with completed count`() {
        val router = buildRouter { "com.example.chat" }
        val payload = JSONObject().apply {
            put(
                "steps",
                JSONArray().apply {
                    put(JSONObject().apply {
                        put("action", "sleep")
                        put("ms", 1)
                    })
                    put(JSONObject().apply {
                        put("action", "not_a_real_action")
                    })
                    put(JSONObject().apply {
                        put("action", "done")
                        put("message", "não deve executar")
                    })
                },
            )
            put("return_ui_tree", false)
        }

        val response = router.handleDeviceControl(
            "POST",
            "/v1/batch",
            payload.toString().toByteArray(Charsets.UTF_8),
        )
        assertEquals(400, response.getStatusCode())
        val json = responseJson(response)
        assertFalse("failed batch must return ok=false: $json", json.optBoolean("ok", true))
        assertEquals(1, json.getInt("failed_step"))
        assertEquals(1, json.getInt("completed_steps"))
        assertEquals(3, json.getInt("total_steps"))
        assertEquals(DeviceControlRouter.CODE_BAD_REQUEST, json.optString("code"))

        val results = json.getJSONArray("results")
        assertEquals(2, results.length())
        assertTrue(results.getJSONObject(0).optBoolean("ok", false))
        assertFalse(results.getJSONObject(1).optBoolean("ok", true))
        assertEquals("not_a_real_action", results.getJSONObject(1).optString("action"))

        assertTrue("Trailing steps after the failure must not execute", feedbackCalls.isEmpty())
        val audit = auditLog.readRecent(5).firstOrNull {
            it.method == "POST" && it.path == "/v1/batch"
        }
        assertNotNull("failed batch must be audited", audit)
        assertEquals(AuditOutcome.ERROR, audit!!.outcome)
    }
}
