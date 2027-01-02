package dev.lgwacker.colabtunnel.devicecontrol

import android.app.ActivityOptions
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ResolveInfo
import android.graphics.Rect
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import dev.lgwacker.colabtunnel.mobile.DeviceControlHandler
import dev.lgwacker.colabtunnel.mobile.DeviceControlResponse
import dev.lgwacker.colabtunnel.security.AppPrefs
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock

/** Host used by [DeviceControlRouter] to show/cancel approval and feedback notifications. */
interface DeviceControlApprovalHost {
    fun showTier2Approval(requestId: String, summary: String)
    fun cancelTier2Approval(requestId: String)
    fun showFeedbackNotification(
        title: String,
        message: String,
        returnToPackage: String,
        notificationId: Int,
    ) {}
}

/**
 * Pure-Kotlin HTTP response produced by [DeviceControlRouter.handleRequest].
 * Kept separate from gomobile's `DeviceControlResponse` so JVM/Robolectric
 * tests can exercise the router without loading the `gojni` native library.
 */
data class RouterHttpResponse(
    val statusCode: Int,
    val contentType: String,
    val body: ByteArray,
)

/**
 * HTTP-level router for device control, implementing the gomobile
 * `DeviceControlHandler` interface. Every request goes through the armed gate,
 * tier classification, sensitive-window / anti-self-approval checks, optional
 * interactive Tier 2 confirmation and append-only audit logging.
 */
class DeviceControlRouter(
    context: Context,
    private val approvalHost: DeviceControlApprovalHost,
    private val appPrefs: AppPrefs = AppPrefs(context),
    private val auditLog: AuditLogStore = AuditLogStore(context),
    private val windowInspector: ((String?) -> ActiveWindowSnapshot?)? = null,
    private val elapsedRealtimeMs: () -> Long = { System.nanoTime() / 1_000_000L },
) : DeviceControlHandler {

    private val appContext: Context = context.applicationContext ?: context
    private val mainHandler = Handler(Looper.getMainLooper())
    private val gate: DeviceControlGate get() = DeviceControlBridge.gate
    private val lastTier3FeedbackElapsedMs = AtomicLong(Long.MIN_VALUE)
    private val requestLock = ReentrantLock()

    @Volatile
    private var lastSourcePackage: String = ""

    private fun <T> withRequestLock(block: () -> T): T {
        requestLock.lock()
        try {
            return block()
        } finally {
            requestLock.unlock()
        }
    }

    /**
     * Releases every [requestLock] hold owned by the current thread before running
     * [block] and restores the exact hold count afterwards. Used around blocking
     * Tier 2 approval waits so parallel HTTP requests (including `GET /v1/status`)
     * are never blocked while the user decides.
     */
    private fun <T> releaseRequestLockFor(block: () -> T): T {
        val held = if (requestLock.isHeldByCurrentThread) requestLock.holdCount else 0
        repeat(held) { requestLock.unlock() }
        try {
            return block()
        } finally {
            repeat(held) { requestLock.lock() }
        }
    }

    internal fun handleRequest(
        method: String,
        path: String,
        body: ByteArray?,
    ): RouterHttpResponse {
        val upperMethod = method.trim().uppercase(Locale.US)
        val queryParams = parseQueryParams(path)
        val cleanPath = normalizePath(path)
        val result = try {
            route(upperMethod, cleanPath, queryParams, body)
        } catch (t: Throwable) {
            Log.e(TAG, "Erro não tratado em device control", t)
            errorResult(
                statusCode = 500,
                code = CODE_INTERNAL_ERROR,
                message = "Erro interno ao processar a requisição",
                outcome = AuditOutcome.ERROR,
                summary = "exceção: ${t.javaClass.simpleName}",
            )
        }
        if (result.statusCode == 403 && result.outcome == AuditOutcome.BLOCKED_TIER3) {
            try {
                notifyTier3BlockedIfAllowed(result.targetPackage, result.errorMessage)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao notificar bloqueio Tier 3", t)
            }
        }
        try {
            auditLog.append(
                AuditEntry(
                    timestampUnix = System.currentTimeMillis() / 1000L,
                    method = upperMethod,
                    path = cleanPath,
                    targetPackage = result.targetPackage.take(MAX_AUDIT_FIELD_CHARS),
                    summary = result.summary.take(MAX_AUDIT_FIELD_CHARS),
                    outcome = result.outcome,
                ),
            )
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao gravar log de auditoria", t)
        }
        return RouterHttpResponse(
            statusCode = result.statusCode,
            contentType = result.contentType,
            body = result.body,
        )
    }

    override fun handleDeviceControl(
        method: String,
        path: String,
        body: ByteArray?,
    ): DeviceControlResponse {
        val response = handleRequest(method, path, body)
        return DeviceControlResponse().apply {
            setStatusCode(response.statusCode)
            setContentType(response.contentType)
            setBody(response.body)
        }
    }

    // ---------------------------------------------------------------------
    // Dispatch and policy
    // ---------------------------------------------------------------------

    private fun route(
        method: String,
        path: String,
        queryParams: Map<String, String>,
        body: ByteArray?,
    ): RouteResult {
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("requisição com controle desarmado")
        }
        val tier = gate.classifyEndpoint(method, path)
        if (tier == null) {
            return if (KNOWN_PATHS.contains(path)) {
                errorResult(
                    statusCode = 405,
                    code = CODE_METHOD_NOT_ALLOWED,
                    message = "Método não permitido para $path",
                    outcome = AuditOutcome.ERROR,
                    targetPackage = "",
                    summary = "método inválido",
                )
            } else {
                errorResult(
                    statusCode = 404,
                    code = CODE_NOT_FOUND,
                    message = "Endpoint desconhecido",
                    outcome = AuditOutcome.ERROR,
                    targetPackage = "",
                    summary = "endpoint desconhecido",
                )
            }
        }
        if (method == "GET" && path == "/v1/status") {
            return handleStatus()
        }
        if (method == "POST" && path == "/v1/done") {
            return handleDone(body)
        }
        val prefs = try {
            appPrefs.read()
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao ler preferências de controle", t)
            return errorResult(
                statusCode = 500,
                code = CODE_INTERNAL_ERROR,
                message = "Preferências indisponíveis",
                outcome = AuditOutcome.ERROR,
                summary = "prefs indisponíveis",
            )
        }
        val customBlocked = prefs.deviceControlCustomBlockedPackages
        if (method == "GET" && path == "/v1/apps") {
            return handleApps(customBlocked)
        }
        val windowPackage = queryParams["window_package"]?.trim()?.takeIf { it.isNotEmpty() }
        val service = DeviceControlBridge.accessibilityService
        if (method == "POST" && path == "/v1/open-app") {
            if (service == null && windowInspector == null) {
                return errorResult(
                    statusCode = 503,
                    code = CODE_ACCESSIBILITY_UNAVAILABLE,
                    message = "Serviço de acessibilidade desconectado",
                    outcome = AuditOutcome.ERROR,
                    summary = "acessibilidade indisponível",
                )
            }
            return handleOpenApp(
                service = service,
                windowPackage = windowPackage,
                body = body,
                customBlocked = customBlocked,
                defaultLaunchInPopup = prefs.deviceControlLaunchInPopup,
            )
        }
        val accessibility = service
            ?: return errorResult(
                statusCode = 503,
                code = CODE_ACCESSIBILITY_UNAVAILABLE,
                message = "Serviço de acessibilidade desconectado",
                outcome = AuditOutcome.ERROR,
                summary = "acessibilidade indisponível",
            )
        return when {
            method == "GET" && path == "/v1/ui-tree" -> handleUiTree(accessibility, customBlocked, windowPackage)
            method == "GET" && path == "/v1/screenshot" -> handleScreenshot(accessibility, customBlocked)
            method == "POST" && path == "/v1/click" -> handleClick(accessibility, body, customBlocked)
            method == "POST" && path == "/v1/type" -> handleType(accessibility, body, customBlocked, tier)
            method == "POST" && path == "/v1/swipe" -> handleSwipe(accessibility, body, customBlocked)
            method == "POST" && path == "/v1/key" -> handleKey(accessibility, body, customBlocked)
            method == "POST" && path == "/v1/media" -> handleMedia(accessibility, body, customBlocked)
            method == "GET" && path == "/v1/clipboard" -> handleClipboardGet(accessibility, customBlocked)
            method == "POST" && path == "/v1/clipboard" -> handleClipboardSet(accessibility, body, customBlocked, tier)
            method == "POST" && path == "/v1/batch" -> handleBatch(
                accessibility,
                body,
                customBlocked,
                prefs.deviceControlLaunchInPopup,
            )
            else -> errorResult(
                statusCode = 404,
                code = CODE_NOT_FOUND,
                message = "Endpoint desconhecido",
                outcome = AuditOutcome.ERROR,
                summary = "endpoint desconhecido",
            )
        }
    }

    private fun handleDone(body: ByteArray?): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "done corpo inválido")
        return handleDone(json)
    }

    private fun handleDone(json: JSONObject): RouteResult {
        val message = json.optString("message").trim().ifEmpty { "Tarefa concluída" }.take(500)
        val returnToPackage = json.optString("return_to_package").trim()
            .ifEmpty { defaultReturnToPackage() }
            .take(MAX_PACKAGE_CHARS)
        try {
            DeviceControlBridge.accessibilityService?.restoreSoftKeyboard()
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao restaurar teclado virtual", t)
        }
        try {
            approvalHost.showFeedbackNotification(
                title = "Agente concluiu",
                message = message,
                returnToPackage = returnToPackage,
                notificationId = FEEDBACK_DONE_NOTIFICATION_ID,
            )
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao exibir notificação de conclusão", t)
        }
        return okResult(targetPackage = returnToPackage, summary = "done: $message") {
            put("action", "done")
            put("message", message)
            put("return_to_package", returnToPackage)
        }
    }

    private fun handleStatus(): RouteResult {
        val snapshot = gate.snapshot()
        if (!snapshot.armed) {
            return disarmedResult("status com controle desarmado")
        }
        val prefs = try {
            appPrefs.read()
        } catch (_: Throwable) {
            null
        }
        val ttlMinutes = if (snapshot.ttlSeconds > 0) {
            (snapshot.ttlSeconds / 60).coerceAtLeast(1)
        } else {
            (prefs?.deviceControlTtlMinutes ?: 15).coerceAtLeast(1)
        }
        val customBlocked = prefs?.deviceControlCustomBlockedPackages.orEmpty()
        val service = DeviceControlBridge.accessibilityService
        val active: ActiveWindowSnapshot?
        val visibleWindows: List<VisibleWindowSummary>
        if (windowInspector == null) {
            val status = if (service == null) {
                null
            } else {
                try {
                    service.inspectStatusWindows(customBlocked)
                } catch (_: Throwable) {
                    null
                }
            }
            active = status?.active
            visibleWindows = status?.windows.orEmpty()
        } else {
            active = inspectWindowForRouter(service, null, customBlocked)
            visibleWindows = try {
                service?.listVisibleAppWindows().orEmpty()
            } catch (_: Throwable) {
                emptyList()
            }
        }
        val foregroundPackage = active?.packageName.orEmpty()
        val foregroundBlocked = if (active != null) {
            gate.evaluateWindowAccess(
                packageName = active.packageName,
                windowTitle = active.windowTitle,
                nodeTexts = active.nodeTexts,
                viewIds = active.viewIds,
                customBlocked = customBlocked,
                hasPendingApproval = DeviceControlBridge.hasPendingApprovals(),
                isAction = false,
                headerTexts = active.headerTexts,
                headerViewIds = active.headerViewIds,
            ).blocked
        } else {
            false
        }
        return okResult(targetPackage = foregroundPackage, summary = "status") {
            put("armed", snapshot.armed)
            put("remaining_seconds", snapshot.remainingSeconds)
            put("ttl_seconds", snapshot.ttlSeconds)
            put("ttl_minutes", ttlMinutes)
            put("accessibility_connected", service != null)
            put("require_confirm_tier2", snapshot.requireConfirmTier2)
            put("tier2_require_confirm", snapshot.requireConfirmTier2)
            put("disarm_on_lock", snapshot.disarmOnLock)
            put("pending_approval", DeviceControlBridge.hasPendingApprovals())
            put(
                "tier2_session_grants",
                JSONArray().apply {
                    gate.listTier2SessionGrants().forEach { put(it) }
                },
            )
            put("foreground_package", foregroundPackage)
            put("foreground_blocked", foregroundBlocked)
            put("api_level", Build.VERSION.SDK_INT)
            put("android_api_level", Build.VERSION.SDK_INT)
            put("android_release", Build.VERSION.RELEASE ?: "")
            put("device_model", Build.MODEL ?: "")
            put("manufacturer", Build.MANUFACTURER ?: "")
            put("one_ui_version", readOneUiVersion())
            put(
                "windows",
                JSONArray().apply {
                    visibleWindows.forEach { put(it.toJsonObject()) }
                },
            )
        }
    }

    private fun inspectWindowForRouter(
        service: DeviceControlAccessibilityService?,
        windowPackage: String?,
        customBlocked: Collection<String>,
    ): ActiveWindowSnapshot? {
        if (windowInspector != null) {
            return try {
                windowInspector.invoke(windowPackage)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha no inspetor de janelas injetado", t)
                null
            }
        }
        return try {
            service?.inspectActiveWindow(windowPackage, customBlocked)
        } catch (_: Throwable) {
            null
        }
    }

    private fun recordSourcePackage(packageName: String?) {
        val trimmed = packageName?.trim().orEmpty()
        if (trimmed.isEmpty()) return
        if (trimmed.equals(DeviceControlGate.SELF_PACKAGE, ignoreCase = true)) return
        lastSourcePackage = trimmed
    }

    private fun defaultReturnToPackage(): String =
        lastSourcePackage.ifBlank { DEFAULT_RETURN_PACKAGE }

    private fun readOneUiVersion(): String = try {
        val semPlatformInt = Build.VERSION::class.java
            .getField("SEM_PLATFORM_INT")
            .getInt(null)
        formatOneUiVersion(semPlatformInt)
    } catch (_: Throwable) {
        ""
    }

    private fun notifyTier3BlockedIfAllowed(targetPackage: String, errorMessage: String) {
        val now = elapsedRealtimeMs()
        while (true) {
            val previous = lastTier3FeedbackElapsedMs.get()
            if (previous != Long.MIN_VALUE && now - previous < TIER3_FEEDBACK_THROTTLE_MS) return
            if (lastTier3FeedbackElapsedMs.compareAndSet(previous, now)) break
        }
        val pkg = targetPackage.trim()
        val detail = errorMessage.trim()
        val message = when {
            detail.isNotEmpty() && pkg.isNotEmpty() && !detail.contains(pkg) -> "$detail ($pkg)"
            detail.isNotEmpty() -> detail
            pkg.isNotEmpty() -> "Ação bloqueada em $pkg"
            else -> "Ação bloqueada pela política de segurança"
        }
        try {
            approvalHost.showFeedbackNotification(
                title = "⛔ Ação bloqueada (Tier 3)",
                message = message,
                returnToPackage = defaultReturnToPackage(),
                notificationId = FEEDBACK_TIER3_NOTIFICATION_ID,
            )
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao exibir notificação de bloqueio Tier 3", t)
        }
    }

    private sealed class WindowAuthorization {
        data class Allowed(val window: ActiveWindowSnapshot) : WindowAuthorization()
        data class Denied(val result: RouteResult) : WindowAuthorization()
    }

    private fun authorizeWindow(
        service: DeviceControlAccessibilityService?,
        customBlocked: Collection<String>,
        isAction: Boolean,
        actionName: String,
        windowPackage: String? = null,
    ): WindowAuthorization {
        val requested = windowPackage?.trim()?.takeIf { it.isNotEmpty() }
        val active = if (windowInspector != null) {
            try {
                windowInspector.invoke(requested)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha no inspetor de janelas injetado", t)
                null
            }
        } else {
            service?.inspectActiveWindow(requested, customBlocked)
        } ?: run {
            if (requested != null) {
                return WindowAuthorization.Denied(
                    errorResult(
                        statusCode = 404,
                        code = CODE_WINDOW_NOT_FOUND,
                        message = "Janela não encontrada para o pacote: $requested",
                        outcome = AuditOutcome.ERROR,
                        targetPackage = requested,
                        summary = "$actionName janela não encontrada",
                    ),
                )
            }
            return WindowAuthorization.Denied(
                errorResult(
                    statusCode = 503,
                    code = CODE_ACCESSIBILITY_UNAVAILABLE,
                    message = "Nenhuma janela ativa acessível",
                    outcome = AuditOutcome.ERROR,
                    summary = "$actionName sem janela ativa",
                ),
            )
        }
        val check = gate.evaluateWindowAccess(
            packageName = active.packageName,
            windowTitle = active.windowTitle,
            nodeTexts = active.nodeTexts,
            viewIds = active.viewIds,
            customBlocked = customBlocked,
            hasPendingApproval = DeviceControlBridge.hasPendingApprovals(),
            isAction = isAction,
            headerTexts = active.headerTexts,
            headerViewIds = active.headerViewIds,
        )
        if (check.blocked) {
            service?.clearNodeCache()
            return WindowAuthorization.Denied(
                errorResult(
                    statusCode = 403,
                    code = check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                    message = check.reason.ifBlank { "Janela bloqueada pela política" },
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = active.packageName,
                    summary = "$actionName bloqueado (${check.code.ifBlank { "BLOCKED" }})",
                ),
            )
        }
        return WindowAuthorization.Allowed(active)
    }

    private sealed class UiTreeAuthorization {
        data class Allowed(val tree: PrunedUiTree) : UiTreeAuthorization()
        data class Denied(val result: RouteResult) : UiTreeAuthorization()
    }

    private fun captureAuthorizedUiTree(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
        windowPackage: String?,
        isAction: Boolean,
        actionName: String,
    ): UiTreeAuthorization {
        val requested = windowPackage?.trim()?.takeIf { it.isNotEmpty() }
        val tree = service.capturePrunedUiTree(requested, customBlocked)
            ?: return if (requested != null) {
                UiTreeAuthorization.Denied(
                    errorResult(
                        statusCode = 404,
                        code = CODE_WINDOW_NOT_FOUND,
                        message = "Janela não encontrada para o pacote: $requested",
                        outcome = AuditOutcome.ERROR,
                        targetPackage = requested,
                        summary = "$actionName janela não encontrada",
                    ),
                )
            } else {
                UiTreeAuthorization.Denied(
                    errorResult(
                        statusCode = 503,
                        code = CODE_ACCESSIBILITY_UNAVAILABLE,
                        message = "Nenhuma janela ativa acessível",
                        outcome = AuditOutcome.ERROR,
                        summary = "$actionName sem janela ativa",
                    ),
                )
            }
        val requiresContent = DeviceControlGate.requiresContentInspection(tree.packageName)
        val texts: List<String>
        val viewIds: List<String>
        if (requiresContent) {
            val textList = ArrayList<String>(tree.nodes.size)
            val viewIdList = ArrayList<String>(tree.nodes.size)
            for (node in tree.nodes) {
                if (node.text.isNotBlank()) textList.add(node.text)
                if (node.contentDesc.isNotBlank()) textList.add(node.contentDesc)
                if (node.viewId.isNotBlank()) viewIdList.add(node.viewId)
            }
            texts = textList
            viewIds = viewIdList
        } else {
            texts = emptyList()
            viewIds = emptyList()
        }
        val requiresHeader = DeviceControlGate.requiresHeaderInspection(tree.packageName)
        val check = gate.evaluateWindowAccess(
            packageName = tree.packageName,
            windowTitle = tree.windowTitle,
            nodeTexts = texts,
            viewIds = viewIds,
            customBlocked = customBlocked,
            hasPendingApproval = DeviceControlBridge.hasPendingApprovals(),
            isAction = isAction,
            headerTexts = if (requiresHeader) tree.headerTexts else null,
            headerViewIds = if (requiresHeader) tree.headerViewIds else null,
        )
        if (check.blocked) {
            service.clearNodeCache()
            return UiTreeAuthorization.Denied(
                errorResult(
                    statusCode = 403,
                    code = check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                    message = check.reason.ifBlank { "Janela bloqueada pela política" },
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = tree.packageName,
                    summary = "$actionName bloqueado (${check.code.ifBlank { "BLOCKED" }})",
                ),
            )
        }
        return UiTreeAuthorization.Allowed(tree)
    }

    private sealed class ApprovalOutcome {
        data class Allowed(val sessionGranted: Boolean) : ApprovalOutcome()
        data class Denied(val result: RouteResult) : ApprovalOutcome()
    }

    /**
     * Requests interactive Tier 2 confirmation when the gate requires it.
     * Returns [ApprovalOutcome.Allowed] when execution may proceed (with
     * `sessionGranted = true` when a previously granted scoped session approval
     * skipped the notification), or [ApprovalOutcome.Denied] on timeout, denial,
     * cancellation, disarm or notification failure.
     */
    private fun requireApprovalIfNeeded(
        tier: DeviceControlTier,
        targetPackage: String,
        actionName: String,
        summary: String,
    ): ApprovalOutcome {
        if (tier != DeviceControlTier.TIER_2_SENSITIVE) {
            return ApprovalOutcome.Allowed(sessionGranted = false)
        }
        if (!gate.requiresTier2Confirmation()) {
            return ApprovalOutcome.Allowed(sessionGranted = false)
        }
        if (gate.isTier2GrantedForSession(targetPackage, actionName)) {
            return ApprovalOutcome.Allowed(sessionGranted = true)
        }
        val requestId = UUID.randomUUID().toString()
        val pending = DeviceControlBridge.registerPendingApproval(requestId)
        try {
            try {
                approvalHost.showTier2Approval(requestId, summary)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao exibir aprovação Tier 2", t)
                return ApprovalOutcome.Denied(
                    errorResult(
                        statusCode = 500,
                        code = CODE_INTERNAL_ERROR,
                        message = "Não foi possível solicitar aprovação",
                        outcome = AuditOutcome.ERROR,
                        summary = "falha ao solicitar aprovação",
                    ),
                )
            }
            val completed = try {
                pending.latch.await(APPROVAL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
            if (!DeviceControlBridge.isArmed()) {
                return ApprovalOutcome.Denied(
                    errorResult(
                        statusCode = 403,
                        code = DeviceControlGate.CODE_DISARMED,
                        message = "Controle remoto desarmado durante a aprovação",
                        outcome = AuditOutcome.DISARMED,
                        summary = "desarmado durante aprovação",
                    ),
                )
            }
            if (!completed) {
                return ApprovalOutcome.Denied(
                    errorResult(
                        statusCode = 408,
                        code = DeviceControlGate.CODE_APPROVAL_TIMEOUT,
                        message = "Aprovação Tier 2 expirou",
                        outcome = AuditOutcome.TIMEOUT,
                        summary = "aprovação expirou",
                    ),
                )
            }
            if (pending.cancelled) {
                return ApprovalOutcome.Denied(
                    errorResult(
                        statusCode = 403,
                        code = DeviceControlGate.CODE_USER_DENIED,
                        message = "Aprovação Tier 2 cancelada",
                        outcome = AuditOutcome.DENIED,
                        summary = "aprovação cancelada",
                    ),
                )
            }
            if (!pending.approved) {
                return ApprovalOutcome.Denied(
                    errorResult(
                        statusCode = 403,
                        code = DeviceControlGate.CODE_USER_DENIED,
                        message = "Aprovação Tier 2 negada pelo usuário",
                        outcome = AuditOutcome.DENIED,
                        summary = "aprovação negada",
                    ),
                )
            }
            if (pending.grantSession) {
                gate.grantTier2ForSession(targetPackage, actionName)
            }
            return ApprovalOutcome.Allowed(sessionGranted = false)
        } finally {
            try {
                approvalHost.cancelTier2Approval(requestId)
            } catch (_: Throwable) {
                // Best-effort dismissal.
            }
            DeviceControlBridge.removePendingApproval(requestId)
        }
    }

    // ---------------------------------------------------------------------
    // Endpoints
    // ---------------------------------------------------------------------

    private fun handleUiTree(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
        windowPackage: String? = null,
    ): RouteResult = withRequestLock {
        handleUiTreeLocked(service, customBlocked, windowPackage)
    }

    private fun handleUiTreeLocked(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
        windowPackage: String?,
    ): RouteResult {
        val requested = windowPackage?.trim()?.takeIf { it.isNotEmpty() }
        val tree = service.capturePrunedUiTree(requested, customBlocked)
            ?: return if (requested != null) {
                errorResult(
                    statusCode = 404,
                    code = CODE_WINDOW_NOT_FOUND,
                    message = "Janela não encontrada para o pacote: $requested",
                    outcome = AuditOutcome.ERROR,
                    targetPackage = requested,
                    summary = "ui-tree janela não encontrada",
                )
            } else {
                errorResult(
                    statusCode = 503,
                    code = CODE_ACCESSIBILITY_UNAVAILABLE,
                    message = "Nenhuma janela ativa acessível",
                    outcome = AuditOutcome.ERROR,
                    summary = "ui-tree sem janela ativa",
                )
            }
        val requiresContent = DeviceControlGate.requiresContentInspection(tree.packageName)
        val texts: List<String>
        val viewIds: List<String>
        if (requiresContent) {
            val textList = ArrayList<String>(tree.nodes.size)
            val viewIdList = ArrayList<String>(tree.nodes.size)
            for (node in tree.nodes) {
                if (node.text.isNotBlank()) textList.add(node.text)
                if (node.contentDesc.isNotBlank()) textList.add(node.contentDesc)
                if (node.viewId.isNotBlank()) viewIdList.add(node.viewId)
            }
            texts = textList
            viewIds = viewIdList
        } else {
            texts = emptyList()
            viewIds = emptyList()
        }
        val requiresHeader = DeviceControlGate.requiresHeaderInspection(tree.packageName)
        val check = gate.evaluateWindowAccess(
            packageName = tree.packageName,
            windowTitle = tree.windowTitle,
            nodeTexts = texts,
            viewIds = viewIds,
            customBlocked = customBlocked,
            hasPendingApproval = DeviceControlBridge.hasPendingApprovals(),
            isAction = false,
            headerTexts = if (requiresHeader) tree.headerTexts else null,
            headerViewIds = if (requiresHeader) tree.headerViewIds else null,
        )
        if (check.blocked) {
            service.clearNodeCache()
            return errorResult(
                statusCode = 403,
                code = check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                message = check.reason.ifBlank { "Janela bloqueada pela política" },
                outcome = AuditOutcome.BLOCKED_TIER3,
                targetPackage = tree.packageName,
                summary = "ui-tree bloqueado (${check.code.ifBlank { "BLOCKED" }})",
            )
        }
        if (requested == null) {
            recordSourcePackage(tree.packageName)
        }
        return RouteResult(
            statusCode = 200,
            contentType = CONTENT_TYPE_JSON,
            body = tree.toJson().toByteArray(StandardCharsets.UTF_8),
            outcome = AuditOutcome.OK,
            targetPackage = tree.packageName,
            summary = "ui-tree ${tree.nodes.size} nós truncado=${tree.truncated}",
            jsonBody = null,
        )
    }

    private data class BlockedWindowMatch(
        val window: ActiveWindowSnapshot,
        val check: BlockCheckResult,
    )

    private fun findBlockedInWindows(
        windows: List<ActiveWindowSnapshot>,
        customBlocked: Collection<String>,
        isAction: Boolean,
    ): BlockedWindowMatch? {
        for (window in windows) {
            val check = gate.evaluateWindowAccess(
                packageName = window.packageName,
                windowTitle = window.windowTitle,
                nodeTexts = window.nodeTexts,
                viewIds = window.viewIds,
                customBlocked = customBlocked,
                hasPendingApproval = DeviceControlBridge.hasPendingApprovals(),
                isAction = isAction,
                headerTexts = window.headerTexts,
                headerViewIds = window.headerViewIds,
            )
            if (check.blocked) return BlockedWindowMatch(window, check)
        }
        return null
    }

    private fun findBlockedVisibleWindow(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
        isAction: Boolean,
    ): BlockedWindowMatch? = findBlockedInWindows(
        windows = service.inspectAllVisibleAppWindows(),
        customBlocked = customBlocked,
        isAction = isAction,
    )

    private fun findBlockedWindowCovering(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
        points: List<Pair<Double, Double>>,
        isAction: Boolean,
        segment: Pair<Pair<Double, Double>, Pair<Double, Double>>? = null,
    ): BlockedWindowMatch? = findBlockedInWindows(
        windows = service.inspectVisibleWindowsIntersecting(points, segment),
        customBlocked = customBlocked,
        isAction = isAction,
    )

    private fun coordinateFallbackAllowed(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
        nodeId: String,
        actionName: String,
    ): Boolean {
        val bounds = service.cachedNodeBounds(nodeId) ?: return true
        if (bounds.width() <= 0 || bounds.height() <= 0) return true
        val centerX = bounds.exactCenterX().toDouble()
        val centerY = bounds.exactCenterY().toDouble()
        return try {
            findBlockedWindowCovering(
                service = service,
                customBlocked = customBlocked,
                points = listOf(centerX to centerY),
                isAction = true,
            ) == null
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao verificar sobreposição do nó no $actionName", t)
            false
        }
    }

    private fun blockedOverlayResult(actionName: String, match: BlockedWindowMatch): RouteResult =
        errorResult(
            statusCode = 403,
            code = match.check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
            message = match.check.reason.ifBlank { "Janela bloqueada cobre o ponto de toque" },
            outcome = AuditOutcome.BLOCKED_TIER3,
            targetPackage = match.window.packageName,
            summary = "$actionName bloqueado por janela visível (${match.check.code.ifBlank { "BLOCKED" }})",
        )

    private fun postCaptureFailedResult(targetPackage: String): RouteResult = errorResult(
        statusCode = 403,
        code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
        message = "Não foi possível verificar janelas visíveis após a captura",
        outcome = AuditOutcome.BLOCKED_TIER3,
        targetPackage = targetPackage,
        summary = "screenshot bloqueado: pós-checagem falhou",
    )

    private fun handleScreenshot(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
    ): RouteResult = withRequestLock {
        handleScreenshotLocked(service, customBlocked)
    }

    private fun handleScreenshotLocked(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
    ): RouteResult {
        val active: ActiveWindowSnapshot
        if (windowInspector == null) {
            val prePass = try {
                service.inspectVisibleWindowsSnapshot(customBlocked)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao verificar janelas visíveis para screenshot", t)
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Não foi possível verificar janelas visíveis",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = "",
                    summary = "screenshot bloqueado: janelas não verificadas",
                )
            }
            val preActive = prePass.active
                ?: return errorResult(
                    statusCode = 503,
                    code = CODE_ACCESSIBILITY_UNAVAILABLE,
                    message = "Nenhuma janela ativa acessível",
                    outcome = AuditOutcome.ERROR,
                    summary = "screenshot sem janela ativa",
                )
            val activeCheck = gate.evaluateWindowAccess(
                packageName = preActive.packageName,
                windowTitle = preActive.windowTitle,
                nodeTexts = preActive.nodeTexts,
                viewIds = preActive.viewIds,
                customBlocked = customBlocked,
                hasPendingApproval = DeviceControlBridge.hasPendingApprovals(),
                isAction = false,
                headerTexts = preActive.headerTexts,
                headerViewIds = preActive.headerViewIds,
            )
            if (activeCheck.blocked) {
                service.clearNodeCache()
                return errorResult(
                    statusCode = 403,
                    code = activeCheck.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                    message = activeCheck.reason.ifBlank { "Janela bloqueada pela política" },
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = preActive.packageName,
                    summary = "screenshot bloqueado (${activeCheck.code.ifBlank { "BLOCKED" }})",
                )
            }
            val visibleBlocked = try {
                findBlockedInWindows(prePass.windows, customBlocked, isAction = false)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao verificar janelas visíveis para screenshot", t)
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Não foi possível verificar janelas visíveis",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = preActive.packageName,
                    summary = "screenshot bloqueado: janelas não verificadas",
                )
            }
            if (visibleBlocked != null) {
                return errorResult(
                    statusCode = 403,
                    code = visibleBlocked.check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                    message = visibleBlocked.check.reason.ifBlank { "Janela visível bloqueada pela política" },
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = visibleBlocked.window.packageName,
                    summary = "screenshot bloqueado (${visibleBlocked.check.code.ifBlank { "BLOCKED" }} janela visível)",
                )
            }
            active = preActive
        } else {
            val authorized = when (
                val auth = authorizeWindow(service, customBlocked, isAction = false, actionName = "screenshot")
            ) {
                is WindowAuthorization.Allowed -> auth.window
                is WindowAuthorization.Denied -> return auth.result
            }
            // Fail-closed multi-window pre-check: never expose pixels while a Tier 3 window is visible.
            val visibleBlocked = try {
                findBlockedVisibleWindow(service, customBlocked, isAction = false)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao verificar janelas visíveis para screenshot", t)
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Não foi possível verificar janelas visíveis",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = authorized.packageName,
                    summary = "screenshot bloqueado: janelas não verificadas",
                )
            }
            if (visibleBlocked != null) {
                return errorResult(
                    statusCode = 403,
                    code = visibleBlocked.check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                    message = visibleBlocked.check.reason.ifBlank { "Janela visível bloqueada pela política" },
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = visibleBlocked.window.packageName,
                    summary = "screenshot bloqueado (${visibleBlocked.check.code.ifBlank { "BLOCKED" }} janela visível)",
                )
            }
            active = authorized
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return errorResult(
                statusCode = 501,
                code = CODE_UNSUPPORTED,
                message = "Captura de tela requer Android 11+",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "screenshot não suportado",
            )
        }
        val capture = service.captureScreenshotResult()
        if (capture.secureWindow) {
            return errorResult(
                statusCode = 403,
                code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                message = "Janela protegida (FLAG_SECURE) bloqueada para captura de tela",
                outcome = AuditOutcome.BLOCKED_TIER3,
                targetPackage = active.packageName,
                summary = "screenshot bloqueado (FLAG_SECURE)",
            )
        }
        if (capture.intervalTooShort) {
            return errorResult(
                statusCode = 429,
                code = CODE_SCREENSHOT_FAILED,
                message = "Captura de tela solicitada rápido demais; aguarde um instante e tente novamente",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "screenshot intervalo mínimo entre capturas",
            )
        }
        val bytes = capture.jpegBytes
            ?: return errorResult(
                statusCode = 500,
                code = CODE_SCREENSHOT_FAILED,
                message = "Não foi possível capturar a tela",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "screenshot falhou",
            )
        // Fail-closed post-check: never return pixels from a different or blocked window.
        try {
            if (windowInspector == null) {
                val postPass = service.inspectVisibleWindowsSnapshot(customBlocked)
                val after = postPass.active
                if (after == null || after.packageName != active.packageName) {
                    return errorResult(
                        statusCode = 403,
                        code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                        message = "Janela ativa mudou durante a captura",
                        outcome = AuditOutcome.BLOCKED_TIER3,
                        targetPackage = active.packageName,
                        summary = "screenshot abortado: janela mudou",
                    )
                }
                val recheck = gate.evaluateWindowAccess(
                    packageName = after.packageName,
                    windowTitle = after.windowTitle,
                    nodeTexts = after.nodeTexts,
                    viewIds = after.viewIds,
                    customBlocked = customBlocked,
                    hasPendingApproval = DeviceControlBridge.hasPendingApprovals(),
                    isAction = false,
                    headerTexts = after.headerTexts,
                    headerViewIds = after.headerViewIds,
                )
                if (recheck.blocked) {
                    return errorResult(
                        statusCode = 403,
                        code = recheck.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                        message = recheck.reason.ifBlank { "Janela bloqueada pela política" },
                        outcome = AuditOutcome.BLOCKED_TIER3,
                        targetPackage = after.packageName,
                        summary = "screenshot bloqueado após captura",
                    )
                }
                val postVisibleBlocked = findBlockedInWindows(
                    postPass.windows,
                    customBlocked,
                    isAction = false,
                )
                if (postVisibleBlocked != null) {
                    return errorResult(
                        statusCode = 403,
                        code = postVisibleBlocked.check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                        message = postVisibleBlocked.check.reason.ifBlank { "Janela sensível visível durante a captura" },
                        outcome = AuditOutcome.BLOCKED_TIER3,
                        targetPackage = postVisibleBlocked.window.packageName,
                        summary = "screenshot bloqueado após captura: janela visível",
                    )
                }
            } else {
                val visibleAfter = service.inspectAllVisibleAppWindows()
                val after = windowInspector?.invoke(null)
                if (after == null || after.packageName != active.packageName) {
                    return errorResult(
                        statusCode = 403,
                        code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                        message = "Janela ativa mudou durante a captura",
                        outcome = AuditOutcome.BLOCKED_TIER3,
                        targetPackage = active.packageName,
                        summary = "screenshot abortado: janela mudou",
                    )
                }
                val recheck = gate.evaluateWindowAccess(
                    packageName = after.packageName,
                    windowTitle = after.windowTitle,
                    nodeTexts = after.nodeTexts,
                    viewIds = after.viewIds,
                    customBlocked = customBlocked,
                    hasPendingApproval = DeviceControlBridge.hasPendingApprovals(),
                    isAction = false,
                    headerTexts = after.headerTexts,
                    headerViewIds = after.headerViewIds,
                )
                if (recheck.blocked) {
                    return errorResult(
                        statusCode = 403,
                        code = recheck.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                        message = recheck.reason.ifBlank { "Janela bloqueada pela política" },
                        outcome = AuditOutcome.BLOCKED_TIER3,
                        targetPackage = after.packageName,
                        summary = "screenshot bloqueado após captura",
                    )
                }
                val postVisibleBlocked = findBlockedInWindows(
                    visibleAfter,
                    customBlocked,
                    isAction = false,
                )
                if (postVisibleBlocked != null) {
                    return errorResult(
                        statusCode = 403,
                        code = postVisibleBlocked.check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                        message = postVisibleBlocked.check.reason.ifBlank { "Janela sensível visível durante a captura" },
                        outcome = AuditOutcome.BLOCKED_TIER3,
                        targetPackage = postVisibleBlocked.window.packageName,
                        summary = "screenshot bloqueado após captura: janela visível",
                    )
                }
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao reverificar janelas visíveis após screenshot", t)
            return postCaptureFailedResult(active.packageName)
        }
        return RouteResult(
            statusCode = 200,
            contentType = CONTENT_TYPE_JPEG,
            body = bytes,
            outcome = AuditOutcome.OK,
            targetPackage = active.packageName,
            summary = "screenshot ${bytes.size} bytes",
        )
    }

    private data class WaitMsParse(val valueMs: Long, val invalid: Boolean)

    private fun parseWaitMs(json: JSONObject): WaitMsParse {
        if (!json.has("wait_ms") || json.isNull("wait_ms")) return WaitMsParse(0L, false)
        val raw = json.opt("wait_ms")
        val value: Double = when (raw) {
            is Boolean -> return WaitMsParse(0L, true)
            is Number -> raw.toDouble()
            is String -> raw.trim().toDoubleOrNull() ?: return WaitMsParse(0L, true)
            else -> return WaitMsParse(0L, true)
        }
        if (!value.isFinite() || value < 0.0) return WaitMsParse(0L, true)
        return WaitMsParse(value.toLong().coerceIn(0L, MAX_WAIT_MS), false)
    }

    private sealed class SemanticNodeAcquisition {
        data class Matched(val tree: PrunedUiTree, val node: PrunedUiNode) : SemanticNodeAcquisition()
        data class Failed(val result: RouteResult) : SemanticNodeAcquisition()
    }

    private fun acquireSemanticNode(
        service: DeviceControlAccessibilityService,
        selector: NodeSelector,
        customBlocked: Collection<String>,
        windowPackage: String?,
        isAction: Boolean,
        actionName: String,
        waitMs: Long,
    ): SemanticNodeAcquisition {
        if (waitMs > 0L) {
            var matchedTree: PrunedUiTree? = null
            var matchedNode: PrunedUiNode? = null
            var blockedResult: RouteResult? = null
            fun evaluateSemanticWait(): Boolean {
                when (
                    val auth = captureAuthorizedUiTree(
                        service = service,
                        customBlocked = customBlocked,
                        windowPackage = windowPackage,
                        isAction = isAction,
                        actionName = actionName,
                    )
                ) {
                    is UiTreeAuthorization.Denied -> {
                        if (auth.result.outcome == AuditOutcome.BLOCKED_TIER3) {
                            blockedResult = auth.result
                            return true
                        }
                        return false
                    }
                    is UiTreeAuthorization.Allowed -> {
                        val candidate = DeviceControlSelectors.selectNode(auth.tree.nodes, selector)
                        if (candidate != null) {
                            matchedTree = auth.tree
                            matchedNode = candidate
                            return true
                        }
                        return false
                    }
                }
            }
            val found = releaseRequestLockFor {
                service.waitForCondition(waitMs) {
                    withRequestLock { evaluateSemanticWait() }
                }
            }
            val blocked = blockedResult
            if (blocked != null) {
                return SemanticNodeAcquisition.Failed(blocked)
            }
            if (!DeviceControlBridge.isArmed()) {
                return SemanticNodeAcquisition.Failed(disarmedResult("$actionName desarmado"))
            }
            val tree = matchedTree
            val node = matchedNode
            if (!found || tree == null || node == null) {
                return SemanticNodeAcquisition.Failed(
                    errorResult(
                        statusCode = 404,
                        code = CODE_NODE_NOT_FOUND,
                        message = "Nenhum nó encontrado para seletor: ${selector.describe()}",
                        outcome = AuditOutcome.ERROR,
                        targetPackage = windowPackage.orEmpty(),
                        summary = "$actionName nó não encontrado após ${waitMs}ms",
                    ) {
                        put("waited_ms", waitMs)
                    },
                )
            }
            return SemanticNodeAcquisition.Matched(tree, node)
        }
        val tree = when (
            val auth = captureAuthorizedUiTree(
                service = service,
                customBlocked = customBlocked,
                windowPackage = windowPackage,
                isAction = isAction,
                actionName = actionName,
            )
        ) {
            is UiTreeAuthorization.Allowed -> auth.tree
            is UiTreeAuthorization.Denied -> return SemanticNodeAcquisition.Failed(auth.result)
        }
        val matched = DeviceControlSelectors.selectNode(tree.nodes, selector)
            ?: return SemanticNodeAcquisition.Failed(
                errorResult(
                    statusCode = 404,
                    code = CODE_NODE_NOT_FOUND,
                    message = "Nenhum nó encontrado para seletor: ${selector.describe()}",
                    outcome = AuditOutcome.ERROR,
                    targetPackage = tree.packageName,
                    summary = "$actionName nó não encontrado",
                ),
            )
        return SemanticNodeAcquisition.Matched(tree, matched)
    }

    private fun clickMatchedNode(
        service: DeviceControlAccessibilityService,
        tree: PrunedUiTree,
        matched: PrunedUiNode,
        longClick: Boolean,
        customBlocked: Collection<String>,
        actionName: String,
    ): RouteResult {
        val nodePackage = service.cachedNodePackage(matched.id)
        if (nodePackage == null || nodePackage != tree.packageName) {
            service.clearNodeCache()
            return errorResult(
                statusCode = 403,
                code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                message = "Nó não pertence à janela ativa",
                outcome = AuditOutcome.BLOCKED_TIER3,
                targetPackage = tree.packageName,
                summary = "$actionName nó inválido",
            )
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("$actionName desarmado")
        }
        val allowCoordinateFallback = coordinateFallbackAllowed(
            service = service,
            customBlocked = customBlocked,
            nodeId = matched.id,
            actionName = actionName,
        )
        val ok = service.clickNodeOrPoint(
            nodeId = matched.id,
            x = null,
            y = null,
            longClick = longClick,
            allowCoordinateFallback = allowCoordinateFallback,
        )
        if (!ok) {
            return errorResult(
                statusCode = 500,
                code = CODE_ACTION_FAILED,
                message = "Não foi possível executar o clique",
                outcome = AuditOutcome.ERROR,
                targetPackage = tree.packageName,
                summary = "$actionName falhou",
            )
        }
        return okResult(targetPackage = tree.packageName, summary = "$actionName ${matched.id}") {
            put("action", actionName)
            put("node_id", matched.id)
            put("long_click", longClick)
            put("matched_text", matched.text)
            put("matched_view_id", matched.viewId)
        }
    }

    private fun handleClick(
        service: DeviceControlAccessibilityService,
        body: ByteArray?,
        customBlocked: Collection<String>,
    ): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "click corpo inválido")
        return handleClick(service, json, customBlocked)
    }

    private fun handleClick(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult = withRequestLock {
        handleClickLocked(service, json, customBlocked)
    }

    private fun handleClickLocked(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult {
        val longClick = json.optBoolean("long_click", false) ||
            json.optBoolean("long", false) ||
            json.optBoolean("longClick", false)
        val windowPackage = json.optString("window_package").trim().takeIf { it.isNotEmpty() }
        val actionName = if (longClick) "long_click" else "click"
        val waitParse = parseWaitMs(json)
        if (waitParse.invalid) {
            return badRequest("wait_ms inválido", "$actionName wait_ms inválido")
        }
        val selector = try {
            DeviceControlSelectors.parseSelector(json, allowTextAsSelector = true)
        } catch (e: IllegalArgumentException) {
            return badRequest(e.message ?: "Seletor inválido", "click seletor inválido")
        }
        if (selector != null && selector.hasSemanticCriteria()) {
            return when (
                val acquired = acquireSemanticNode(
                    service = service,
                    selector = selector,
                    customBlocked = customBlocked,
                    windowPackage = windowPackage,
                    isAction = true,
                    actionName = actionName,
                    waitMs = waitParse.valueMs,
                )
            ) {
                is SemanticNodeAcquisition.Matched -> clickMatchedNode(
                    service = service,
                    tree = acquired.tree,
                    matched = acquired.node,
                    longClick = longClick,
                    customBlocked = customBlocked,
                    actionName = actionName,
                )
                is SemanticNodeAcquisition.Failed -> acquired.result
            }
        }
        val rawNodeId = json.optString("node_id").trim().ifBlank { json.optString("id").trim() }
        val nodeId = if (rawNodeId.isEmpty()) null else rawNodeId
        val hasX = json.has("x") && !json.isNull("x")
        val hasY = json.has("y") && !json.isNull("y")
        var x: Float? = null
        var y: Float? = null
        if (hasX || hasY) {
            if (!hasX || !hasY) {
                return badRequest("Coordenadas x e y são obrigatórias", "click coordenadas incompletas")
            }
            val dx = json.finiteDouble("x")
            val dy = json.finiteDouble("y")
            if (dx == null || dy == null) {
                return badRequest("Coordenadas inválidas", "click coordenadas inválidas")
            }
            x = dx.toFloat()
            y = dy.toFloat()
        }
        if (nodeId == null && (x == null || y == null)) {
            return badRequest("Informe node_id ou x/y", "click sem alvo")
        }
        val active = when (
            val auth = authorizeWindow(
                service = service,
                customBlocked = customBlocked,
                isAction = true,
                actionName = actionName,
                windowPackage = windowPackage,
            )
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        var allowCoordinateFallback = true
        if (nodeId != null) {
            val nodePackage = service.cachedNodePackage(nodeId)
            if (nodePackage == null || nodePackage != active.packageName) {
                service.clearNodeCache()
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Nó não pertence à janela ativa",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = active.packageName,
                    summary = "$actionName nó inválido",
                )
            }
            allowCoordinateFallback = coordinateFallbackAllowed(
                service = service,
                customBlocked = customBlocked,
                nodeId = nodeId,
                actionName = actionName,
            )
        } else if (x != null && y != null) {
            val bounds = active.bounds
            if (bounds != null && bounds.width() > 0 && bounds.height() > 0 &&
                !bounds.contains(x.toInt(), y.toInt())
            ) {
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Ponto fora da janela ativa",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = active.packageName,
                    summary = "$actionName ponto fora da janela",
                )
            }
            val blockedOverlay = try {
                findBlockedWindowCovering(
                    service = service,
                    customBlocked = customBlocked,
                    points = listOf(x.toDouble() to y.toDouble()),
                    isAction = true,
                )
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao verificar janelas visíveis no $actionName", t)
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Não foi possível verificar janelas visíveis",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = active.packageName,
                    summary = "$actionName bloqueado: janelas não verificadas",
                )
            }
            if (blockedOverlay != null) {
                return blockedOverlayResult(actionName, blockedOverlay)
            }
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("$actionName desarmado")
        }
        val ok = service.clickNodeOrPoint(
            nodeId = nodeId,
            x = x,
            y = y,
            longClick = longClick,
            allowCoordinateFallback = allowCoordinateFallback,
        )
        if (!ok) {
            return errorResult(
                statusCode = 500,
                code = CODE_ACTION_FAILED,
                message = "Não foi possível executar o clique",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "$actionName falhou",
            )
        }
        val summary = if (nodeId != null) {
            "$actionName $nodeId"
        } else {
            "$actionName (${x?.toInt()},${y?.toInt()})"
        }
        return okResult(targetPackage = active.packageName, summary = summary) {
            put("action", actionName)
            if (nodeId != null) {
                put("node_id", nodeId)
            } else {
                put("x", x?.toDouble() ?: 0.0)
                put("y", y?.toDouble() ?: 0.0)
            }
            put("long_click", longClick)
        }
    }

    private fun reauthorizeAfterPromptIfNeeded(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
        windowPackage: String?,
        expectedPackage: String,
        actionName: String,
        sessionGranted: Boolean,
    ): RouteResult? {
        if (sessionGranted || !gate.requiresTier2Confirmation()) return null
        if (!DeviceControlBridge.isArmed()) return disarmedResult("$actionName desarmado")
        val rechecked = when (
            val auth = authorizeWindow(
                service = service,
                customBlocked = customBlocked,
                isAction = true,
                actionName = actionName,
                windowPackage = windowPackage,
            )
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        if (rechecked.packageName != expectedPackage) {
            service.clearNodeCache()
            return errorResult(
                statusCode = 403,
                code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                message = "Janela ativa mudou durante a aprovação",
                outcome = AuditOutcome.BLOCKED_TIER3,
                targetPackage = expectedPackage,
                summary = "$actionName janela mudou após aprovação",
            )
        }
        if (!DeviceControlBridge.isArmed()) return disarmedResult("$actionName desarmado")
        return null
    }

    private fun staleTargetResult(
        service: DeviceControlAccessibilityService,
        targetPackage: String,
        summary: String,
    ): RouteResult {
        service.clearNodeCache()
        return errorResult(
            statusCode = 409,
            code = CODE_STALE_TARGET,
            message = "O alvo mudou durante a aprovação; capture a tela novamente",
            outcome = AuditOutcome.ERROR,
            targetPackage = targetPackage,
            summary = summary,
        )
    }

    private fun matchesCapturedTarget(
        identity: CachedNodeIdentity,
        packageName: String,
        node: PrunedUiNode,
    ): Boolean {
        if (packageName != identity.packageName) return false
        if (node.className != identity.className) return false
        if (node.viewId != identity.viewId) return false
        return boundsMatch(identity.bounds, node.bounds)
    }

    private fun boundsMatch(rect: Rect, bounds: List<Int>): Boolean =
        bounds.size >= 4 &&
            rect.left == bounds[0] &&
            rect.top == bounds[1] &&
            rect.right == bounds[2] &&
            rect.bottom == bounds[3]

    private fun findNodeMatchingTargetIdentity(
        nodes: List<PrunedUiNode>,
        identity: CachedNodeIdentity,
        packageName: String,
        preferredId: String?,
    ): PrunedUiNode? {
        if (packageName != identity.packageName) return null
        val matches = nodes.filter { node -> matchesCapturedTarget(identity, packageName, node) }
        if (matches.isEmpty()) return null
        return matches.firstOrNull { preferredId != null && it.id == preferredId } ?: matches.first()
    }

    private fun handleType(
        service: DeviceControlAccessibilityService,
        body: ByteArray?,
        customBlocked: Collection<String>,
        tier: DeviceControlTier,
    ): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "type corpo inválido")
        return handleType(service, json, customBlocked, tier)
    }

    private fun handleType(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
        tier: DeviceControlTier,
    ): RouteResult = withRequestLock {
        handleTypeLocked(service, json, customBlocked, tier)
    }

    private fun handleTypeLocked(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
        tier: DeviceControlTier,
    ): RouteResult {
        if (!json.has("text") || json.isNull("text")) {
            return badRequest("Campo text é obrigatório", "type sem texto")
        }
        val textValue = json.opt("text")
        if (textValue !is String) {
            return badRequest("Campo text deve ser string", "type texto inválido")
        }
        if (textValue.length > MAX_TYPE_CHARS) {
            return badRequest("Texto excede ${MAX_TYPE_CHARS} caracteres", "type texto longo")
        }
        val rawNodeId = json.optString("node_id").trim().ifBlank { json.optString("id").trim() }
        val nodeId = if (rawNodeId.isEmpty()) null else rawNodeId
        val clear = json.optBoolean("clear", false) || json.optBoolean("clear_first", false)
        val submit = json.optBoolean("submit", false)
        val windowPackage = json.optString("window_package").trim().takeIf { it.isNotEmpty() }
        val waitParse = parseWaitMs(json)
        if (waitParse.invalid) {
            return badRequest("wait_ms inválido", "type wait_ms inválido")
        }
        val selector = try {
            DeviceControlSelectors.parseSelector(json, allowTextAsSelector = false)
        } catch (e: IllegalArgumentException) {
            return badRequest(e.message ?: "Seletor inválido", "type seletor inválido")
        }
        val preview = formatApprovalPreview(textValue)
        if (selector != null && selector.hasSemanticCriteria()) {
            val (tree, matched) = when (
                val acquired = acquireSemanticNode(
                    service = service,
                    selector = selector,
                    customBlocked = customBlocked,
                    windowPackage = windowPackage,
                    isAction = true,
                    actionName = "type",
                    waitMs = waitParse.valueMs,
                )
            ) {
                is SemanticNodeAcquisition.Matched -> acquired.tree to acquired.node
                is SemanticNodeAcquisition.Failed -> return acquired.result
            }
            val nodePackage = service.cachedNodePackage(matched.id)
            if (nodePackage == null || nodePackage != tree.packageName) {
                service.clearNodeCache()
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Nó não pertence à janela ativa",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = tree.packageName,
                    summary = "type nó inválido",
                )
            }
            val targetIdentity = service.cachedNodeIdentity(matched.id)
            if (targetIdentity == null || targetIdentity.packageName != tree.packageName) {
                service.clearNodeCache()
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Nó não pertence à janela ativa",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = tree.packageName,
                    summary = "type nó inválido",
                )
            }
            val approval = releaseRequestLockFor {
                requireApprovalIfNeeded(
                    tier = tier,
                    targetPackage = tree.packageName,
                    actionName = "type",
                    summary = "Digitar em ${tree.packageName}: \"$preview\"",
                )
            }
            val sessionGranted = when (approval) {
                is ApprovalOutcome.Allowed -> approval.sessionGranted
                is ApprovalOutcome.Denied -> return approval.result
            }
            if (!DeviceControlBridge.isArmed()) {
                return disarmedResult("type desarmado")
            }
            val reauthFailure = reauthorizeAfterPromptIfNeeded(
                service = service,
                customBlocked = customBlocked,
                windowPackage = windowPackage,
                expectedPackage = tree.packageName,
                actionName = "type",
                sessionGranted = sessionGranted,
            )
            if (reauthFailure != null) return reauthFailure
            val prompted = !sessionGranted && gate.requiresTier2Confirmation()
            val generationChanged = service.currentTreeGeneration() != targetIdentity.treeGeneration
            var typeNodeId = matched.id
            var typePackage = tree.packageName
            var expectedGeneration = targetIdentity.treeGeneration
            if (prompted || generationChanged) {
                val freshTree = when (
                    val auth = captureAuthorizedUiTree(
                        service = service,
                        customBlocked = customBlocked,
                        windowPackage = windowPackage,
                        isAction = true,
                        actionName = "type",
                    )
                ) {
                    is UiTreeAuthorization.Allowed -> auth.tree
                    is UiTreeAuthorization.Denied -> {
                        if (auth.result.outcome == AuditOutcome.BLOCKED_TIER3) {
                            return auth.result
                        }
                        return staleTargetResult(
                            service = service,
                            targetPackage = targetIdentity.packageName,
                            summary = "type árvore indisponível após aprovação",
                        )
                    }
                }
                val freshMatch = DeviceControlSelectors.selectNode(freshTree.nodes, selector)
                if (freshMatch == null ||
                    !matchesCapturedTarget(targetIdentity, freshTree.packageName, freshMatch)
                ) {
                    return staleTargetResult(
                        service = service,
                        targetPackage = targetIdentity.packageName,
                        summary = "type alvo mudou após aprovação",
                    )
                }
                val freshIdentity = service.cachedNodeIdentity(freshMatch.id)
                if (freshIdentity == null ||
                    freshIdentity.packageName != freshTree.packageName ||
                    !matchesCapturedTarget(freshIdentity, freshTree.packageName, freshMatch)
                ) {
                    return staleTargetResult(
                        service = service,
                        targetPackage = freshTree.packageName,
                        summary = "type alvo inválido após aprovação",
                    )
                }
                typeNodeId = freshMatch.id
                typePackage = freshTree.packageName
                expectedGeneration = freshIdentity.treeGeneration
            }
            val ok = service.typeText(
                typeNodeId,
                textValue,
                clear,
                windowPackage,
                expectedGeneration = expectedGeneration,
            )
            if (!ok) {
                return errorResult(
                    statusCode = 500,
                    code = CODE_ACTION_FAILED,
                    message = "Não foi possível digitar no campo selecionado",
                    outcome = AuditOutcome.ERROR,
                    targetPackage = typePackage,
                    summary = "type falhou (${textValue.length} chars)",
                )
            }
            var submitted = false
            if (submit) {
                submitted = service.performKey("enter")
            }
            val summary = buildString {
                append("type ${textValue.length} chars clear=$clear submit=$submit")
                if (sessionGranted) append(" (aprovado na sessão)")
            }
            return okResult(targetPackage = typePackage, summary = summary) {
                put("action", "type")
                put("typed_chars", textValue.length)
                put("clear", clear)
                put("submit", submit)
                put("submitted", submitted)
                put("node_id", typeNodeId)
            }
        }
        val active = when (
            val auth = authorizeWindow(
                service = service,
                customBlocked = customBlocked,
                isAction = true,
                actionName = "type",
                windowPackage = windowPackage,
            )
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        val targetIdentity: CachedNodeIdentity? = if (nodeId != null) {
            val nodePackage = service.cachedNodePackage(nodeId)
            if (nodePackage == null || nodePackage != active.packageName) {
                service.clearNodeCache()
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Nó não pertence à janela ativa",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = active.packageName,
                    summary = "type nó inválido",
                )
            }
            val identity = service.cachedNodeIdentity(nodeId)
            if (identity == null || identity.packageName != active.packageName) {
                service.clearNodeCache()
                return errorResult(
                    statusCode = 403,
                    code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                    message = "Nó não pertence à janela ativa",
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = active.packageName,
                    summary = "type nó inválido",
                )
            }
            identity
        } else {
            null
        }
        val approval = releaseRequestLockFor {
            requireApprovalIfNeeded(
                tier = tier,
                targetPackage = active.packageName,
                actionName = "type",
                summary = "Digitar em ${active.packageName}: \"$preview\"",
            )
        }
        val sessionGranted = when (approval) {
            is ApprovalOutcome.Allowed -> approval.sessionGranted
            is ApprovalOutcome.Denied -> return approval.result
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("type desarmado")
        }
        val reauthFailure = reauthorizeAfterPromptIfNeeded(
            service = service,
            customBlocked = customBlocked,
            windowPackage = windowPackage,
            expectedPackage = active.packageName,
            actionName = "type",
            sessionGranted = sessionGranted,
        )
        if (reauthFailure != null) return reauthFailure
        val prompted = !sessionGranted && gate.requiresTier2Confirmation()
        var effectiveNodeId = nodeId
        var typePackage = active.packageName
        var expectedGeneration: Long? = null
        if (nodeId != null && targetIdentity != null) {
            if (service.currentTreeGeneration() != targetIdentity.treeGeneration ||
                service.cachedNodeIdentity(nodeId) != targetIdentity
            ) {
                return staleTargetResult(
                    service = service,
                    targetPackage = targetIdentity.packageName,
                    summary = "type alvo mudou após aprovação",
                )
            }
            expectedGeneration = targetIdentity.treeGeneration
            if (prompted) {
                val freshTree = when (
                    val auth = captureAuthorizedUiTree(
                        service = service,
                        customBlocked = customBlocked,
                        windowPackage = windowPackage,
                        isAction = true,
                        actionName = "type",
                    )
                ) {
                    is UiTreeAuthorization.Allowed -> auth.tree
                    is UiTreeAuthorization.Denied -> {
                        if (auth.result.outcome == AuditOutcome.BLOCKED_TIER3) {
                            return auth.result
                        }
                        return staleTargetResult(
                            service = service,
                            targetPackage = targetIdentity.packageName,
                            summary = "type árvore indisponível após aprovação",
                        )
                    }
                }
                val freshMatch = findNodeMatchingTargetIdentity(
                    nodes = freshTree.nodes,
                    identity = targetIdentity,
                    packageName = freshTree.packageName,
                    preferredId = nodeId,
                )
                if (freshMatch == null) {
                    return staleTargetResult(
                        service = service,
                        targetPackage = targetIdentity.packageName,
                        summary = "type alvo sumiu após aprovação",
                    )
                }
                val freshIdentity = service.cachedNodeIdentity(freshMatch.id)
                if (freshIdentity == null ||
                    freshIdentity.packageName != freshTree.packageName ||
                    !matchesCapturedTarget(targetIdentity, freshTree.packageName, freshMatch)
                ) {
                    return staleTargetResult(
                        service = service,
                        targetPackage = freshTree.packageName,
                        summary = "type alvo inválido após aprovação",
                    )
                }
                effectiveNodeId = freshMatch.id
                typePackage = freshTree.packageName
                expectedGeneration = freshIdentity.treeGeneration
            }
        }
        val ok = service.typeText(
            effectiveNodeId,
            textValue,
            clear,
            windowPackage,
            expectedGeneration = expectedGeneration,
        )
        if (!ok) {
            return errorResult(
                statusCode = 500,
                code = CODE_ACTION_FAILED,
                message = "Não foi possível digitar no campo focado",
                outcome = AuditOutcome.ERROR,
                targetPackage = typePackage,
                summary = "type falhou (${textValue.length} chars)",
            )
        }
        var submitted = false
        if (submit) {
            submitted = service.performKey("enter")
        }
        val summary = buildString {
            append("type ${textValue.length} chars clear=$clear submit=$submit")
            if (sessionGranted) append(" (aprovado na sessão)")
        }
        val finalNodeId = effectiveNodeId
        return okResult(targetPackage = typePackage, summary = summary) {
            put("action", "type")
            put("typed_chars", textValue.length)
            put("clear", clear)
            put("submit", submit)
            put("submitted", submitted)
            finalNodeId?.let { put("node_id", it) }
        }
    }

    private fun handleSwipe(
        service: DeviceControlAccessibilityService,
        body: ByteArray?,
        customBlocked: Collection<String>,
    ): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "swipe corpo inválido")
        return handleSwipe(service, json, customBlocked)
    }

    private fun handleSwipe(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult = withRequestLock {
        handleSwipeLocked(service, json, customBlocked)
    }

    private fun handleSwipeLocked(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult {
        val durationMs = if (json.has("duration_ms") && !json.isNull("duration_ms")) {
            val parsed = json.optDouble("duration_ms", Double.NaN)
            if (!parsed.isFinite() || parsed <= 0.0) {
                return badRequest("duration_ms inválido", "swipe duração inválida")
            }
            parsed.toLong()
        } else if (json.has("duration") && !json.isNull("duration")) {
            val parsed = json.optDouble("duration", Double.NaN)
            if (!parsed.isFinite() || parsed <= 0.0) {
                return badRequest("duration inválido", "swipe duração inválida")
            }
            parsed.toLong()
        } else {
            DEFAULT_SWIPE_DURATION_MS
        }
        val hasPointCoords = json.has("x1") || json.has("y1") || json.has("x2") || json.has("y2")
        val rawX1 = json.finiteDouble("x1")
        val rawY1 = json.finiteDouble("y1")
        val rawX2 = json.finiteDouble("x2")
        val rawY2 = json.finiteDouble("y2")
        val rawNodeId = json.optString("id").trim().ifBlank { json.optString("node_id").trim() }
        val nodeId = if (rawNodeId.isEmpty()) null else rawNodeId
        val rawDirection = json.optString("direction").trim()
            .lowercase(Locale.US)
            .removePrefix("swipe_")
        val windowPackage = json.optString("window_package").trim().takeIf { it.isNotEmpty() }
        val preferA11yScroll = json.optBoolean("prefer_accessibility_scroll", true)
        if (hasPointCoords) {
            if (rawX1 == null || rawY1 == null || rawX2 == null || rawY2 == null) {
                return badRequest("Coordenadas x1/y1/x2/y2 são obrigatórias", "swipe coordenadas inválidas")
            }
        } else if (nodeId == null && rawDirection.isEmpty()) {
            return badRequest("Informe direction, id ou x1/y1/x2/y2", "swipe sem alvo")
        }
        val active = when (
            val auth = authorizeWindow(
                service = service,
                customBlocked = customBlocked,
                isAction = true,
                actionName = "swipe",
                windowPackage = windowPackage,
            )
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        var x1: Double
        var y1: Double
        var x2: Double
        var y2: Double
        var directionLabel: String? = null
        if (hasPointCoords) {
            x1 = rawX1 ?: 0.0
            y1 = rawY1 ?: 0.0
            x2 = rawX2 ?: 0.0
            y2 = rawY2 ?: 0.0
        } else {
            val direction = rawDirection.ifEmpty { "up" }
            if (direction != "up" && direction != "down" && direction != "left" && direction != "right") {
                return badRequest("Direction inválida", "swipe direção inválida")
            }
            if (nodeId != null) {
                val nodePackage = service.cachedNodePackage(nodeId)
                if (nodePackage == null || nodePackage != active.packageName) {
                    service.clearNodeCache()
                    return errorResult(
                        statusCode = 403,
                        code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                        message = "Nó não pertence à janela ativa",
                        outcome = AuditOutcome.BLOCKED_TIER3,
                        targetPackage = active.packageName,
                        summary = "swipe nó inválido",
                    )
                }
            }
            if (preferA11yScroll) {
                if (!DeviceControlBridge.isArmed()) {
                    return disarmedResult("swipe desarmado")
                }
                if (service.performAccessibilityScroll(
                        direction = direction,
                        nodeId = nodeId,
                        windowPackage = windowPackage,
                        customBlocked = customBlocked,
                    )
                ) {
                    return okResult(
                        targetPackage = active.packageName,
                        summary = "swipe $direction accessibility_scroll",
                    ) {
                        put("action", "swipe")
                        put("direction", direction)
                        put("method", "accessibility_scroll")
                        if (nodeId != null) put("id", nodeId)
                    }
                }
            }
            val targetBounds: Rect = if (nodeId != null) {
                val nodeBounds = service.cachedNodeBounds(nodeId)
                if (nodeBounds == null || nodeBounds.width() <= 0 || nodeBounds.height() <= 0) {
                    return errorResult(
                        statusCode = 403,
                        code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                        message = "Nó sem área válida para swipe",
                        outcome = AuditOutcome.BLOCKED_TIER3,
                        targetPackage = active.packageName,
                        summary = "swipe nó sem área",
                    )
                }
                nodeBounds
            } else {
                val activeBounds = active.bounds
                if (activeBounds != null && activeBounds.width() > 0 && activeBounds.height() > 0) {
                    activeBounds
                } else {
                    val metrics = appContext.resources.displayMetrics
                    Rect(0, 0, metrics.widthPixels.coerceAtLeast(1), metrics.heightPixels.coerceAtLeast(1))
                }
            }
            directionLabel = direction
            val left = targetBounds.left.toFloat()
            val top = targetBounds.top.toFloat()
            val right = targetBounds.right.toFloat()
            val bottom = targetBounds.bottom.toFloat()
            val centerX = (left + right) / 2f
            val centerY = (top + bottom) / 2f
            val spanX = (right - left).coerceAtLeast(1f)
            val spanY = (bottom - top).coerceAtLeast(1f)
            when (direction) {
                "up" -> {
                    x1 = centerX.toDouble()
                    y1 = (top + spanY * 0.75f).toDouble()
                    x2 = centerX.toDouble()
                    y2 = (top + spanY * 0.25f).toDouble()
                }
                "down" -> {
                    x1 = centerX.toDouble()
                    y1 = (top + spanY * 0.25f).toDouble()
                    x2 = centerX.toDouble()
                    y2 = (top + spanY * 0.75f).toDouble()
                }
                "left" -> {
                    x1 = (left + spanX * 0.8f).toDouble()
                    y1 = centerY.toDouble()
                    x2 = (left + spanX * 0.2f).toDouble()
                    y2 = centerY.toDouble()
                }
                else -> {
                    x1 = (left + spanX * 0.2f).toDouble()
                    y1 = centerY.toDouble()
                    x2 = (left + spanX * 0.8f).toDouble()
                    y2 = centerY.toDouble()
                }
            }
        }
        val bounds = active.bounds
        if (bounds != null && bounds.width() > 0 && bounds.height() > 0 &&
            !bounds.contains(x1.toInt(), y1.toInt())
        ) {
            return errorResult(
                statusCode = 403,
                code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                message = "Ponto inicial fora da janela ativa",
                outcome = AuditOutcome.BLOCKED_TIER3,
                targetPackage = active.packageName,
                summary = "swipe fora da janela",
            )
        }
        val blockedOverlay = try {
            findBlockedWindowCovering(
                service = service,
                customBlocked = customBlocked,
                points = listOf(
                    x1 to y1,
                    ((x1 + x2) / 2.0) to ((y1 + y2) / 2.0),
                    x2 to y2,
                ),
                isAction = true,
                segment = (x1 to y1) to (x2 to y2),
            )
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao verificar janelas visíveis no swipe", t)
            return errorResult(
                statusCode = 403,
                code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                message = "Não foi possível verificar janelas visíveis",
                outcome = AuditOutcome.BLOCKED_TIER3,
                targetPackage = active.packageName,
                summary = "swipe bloqueado: janelas não verificadas",
            )
        }
        if (blockedOverlay != null) {
            return blockedOverlayResult("swipe", blockedOverlay)
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("swipe desarmado")
        }
        val ok = service.swipe(
            x1.toFloat(),
            y1.toFloat(),
            x2.toFloat(),
            y2.toFloat(),
            durationMs,
        )
        if (!ok) {
            return errorResult(
                statusCode = 500,
                code = CODE_ACTION_FAILED,
                message = "Não foi possível executar o swipe",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "swipe falhou",
            )
        }
        val directionText = if (directionLabel != null) " $directionLabel" else ""
        return okResult(
            targetPackage = active.packageName,
            summary = "swipe${directionText} (${x1.toInt()},${y1.toInt()})->(${x2.toInt()},${y2.toInt()}) ${durationMs}ms",
        ) {
            put("action", "swipe")
            put("x1", x1)
            put("y1", y1)
            put("x2", x2)
            put("y2", y2)
            put("duration_ms", durationMs)
            if (directionLabel != null) put("direction", directionLabel)
            if (nodeId != null) put("id", nodeId)
        }
    }

    private fun handleKey(
        service: DeviceControlAccessibilityService,
        body: ByteArray?,
        customBlocked: Collection<String>,
    ): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "key corpo inválido")
        return handleKey(service, json, customBlocked)
    }

    private fun handleKey(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult = withRequestLock {
        handleKeyLocked(service, json, customBlocked)
    }

    private fun handleKeyLocked(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult {
        val key = json.optString("key").trim().ifBlank { json.optString("name").trim() }
        if (key.isEmpty()) {
            return badRequest("Campo key é obrigatório", "key sem tecla")
        }
        if (key.length > MAX_KEY_CHARS) {
            return badRequest("Tecla inválida", "key inválida")
        }
        val active = when (
            val auth = authorizeWindow(service, customBlocked, isAction = true, actionName = "key")
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("key desarmado")
        }
        val ok = service.performKey(key)
        if (!ok) {
            return errorResult(
                statusCode = 500,
                code = CODE_ACTION_FAILED,
                message = "Tecla não suportada ou falhou",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "key falhou",
            )
        }
        return okResult(
            targetPackage = active.packageName,
            summary = "key ${key.lowercase(Locale.US).take(32)}",
        ) {
            put("action", "key")
            put("key", key)
        }
    }

    private fun handleOpenApp(
        service: DeviceControlAccessibilityService?,
        windowPackage: String?,
        body: ByteArray?,
        customBlocked: Collection<String>,
        defaultLaunchInPopup: Boolean,
    ): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "open-app corpo inválido")
        return handleOpenApp(service, windowPackage, json, customBlocked, defaultLaunchInPopup)
    }

    private fun handleOpenApp(
        service: DeviceControlAccessibilityService?,
        windowPackage: String?,
        json: JSONObject,
        customBlocked: Collection<String>,
        defaultLaunchInPopup: Boolean,
    ): RouteResult = withRequestLock {
        handleOpenAppLocked(service, windowPackage, json, customBlocked, defaultLaunchInPopup)
    }

    private fun handleOpenAppLocked(
        service: DeviceControlAccessibilityService?,
        windowPackage: String?,
        json: JSONObject,
        customBlocked: Collection<String>,
        defaultLaunchInPopup: Boolean,
    ): RouteResult {
        val url = json.optString("url").trim().takeIf { it.isNotEmpty() }
        val packageName = json.optString("package").trim()
            .ifBlank { json.optString("package_name").trim() }
            .takeIf { it.isNotEmpty() }
        val query = json.optString("query").trim().takeIf { it.isNotEmpty() }
        if (url == null && packageName == null && query == null) {
            return badRequest("Informe package, query ou url", "open-app sem alvo")
        }
        val rawMode = json.optString("mode").trim().lowercase(Locale.US)
        val mode = when {
            rawMode.isEmpty() -> if (defaultLaunchInPopup) MODE_POPUP else MODE_FULLSCREEN
            rawMode == MODE_POPUP || rawMode == MODE_FULLSCREEN -> rawMode
            else -> return badRequest("Mode inválido (use popup ou fullscreen)", "open-app mode inválido")
        }
        val active = when (
            val auth = authorizeWindow(
                service = service,
                customBlocked = customBlocked,
                isAction = true,
                actionName = "open-app",
                windowPackage = windowPackage,
            )
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        recordSourcePackage(active.packageName)
        return when {
            url != null -> openUrl(url, active, customBlocked, mode)
            packageName != null -> openPackage(packageName, active, customBlocked, mode)
            else -> openQuery(query!!, active, customBlocked, mode)
        }
    }

    private fun openPackage(
        packageName: String,
        active: ActiveWindowSnapshot,
        customBlocked: Collection<String>,
        mode: String = MODE_FULLSCREEN,
    ): RouteResult {
        if (packageName.length > MAX_PACKAGE_CHARS) {
            return badRequest("Pacote inválido", "open-app pacote inválido")
        }
        val check = gate.checkPackageBlocked(packageName, customBlocked)
        if (check.blocked) {
            return errorResult(
                statusCode = 403,
                code = check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                message = check.reason.ifBlank { "Pacote bloqueado pela política" },
                outcome = AuditOutcome.BLOCKED_TIER3,
                targetPackage = packageName,
                summary = "open-app pacote bloqueado",
            )
        }
        val launchIntent = try {
            appContext.packageManager.getLaunchIntentForPackage(packageName)
        } catch (_: Throwable) {
            null
        } ?: return errorResult(
            statusCode = 404,
            code = CODE_NOT_FOUND,
            message = "App não encontrado ou sem activity de launcher",
            outcome = AuditOutcome.ERROR,
            targetPackage = packageName,
            summary = "open-app app não encontrado",
        )
        launchIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return try {
            val launchedMode = startActivityWithMode(launchIntent, mode)
            okResult(targetPackage = packageName, summary = "open-app package=$packageName") {
                put("action", "open-app")
                put("target_package", packageName)
                put("source_package", active.packageName)
                put("launched_mode", launchedMode)
            }
        } catch (_: ActivityNotFoundException) {
            errorResult(
                statusCode = 404,
                code = CODE_NOT_FOUND,
                message = "App não encontrado",
                outcome = AuditOutcome.ERROR,
                targetPackage = packageName,
                summary = "open-app app não encontrado",
            )
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao abrir pacote $packageName", t)
            errorResult(
                statusCode = 500,
                code = CODE_ACTION_FAILED,
                message = "Falha ao abrir o app",
                outcome = AuditOutcome.ERROR,
                targetPackage = packageName,
                summary = "open-app falhou",
            )
        }
    }

    private fun openUrl(
        rawUrl: String,
        active: ActiveWindowSnapshot,
        customBlocked: Collection<String>,
        mode: String = MODE_FULLSCREEN,
    ): RouteResult {
        if (rawUrl.length > MAX_URL_CHARS) {
            return badRequest("URL longa demais", "open-app url longa")
        }
        val uri = try {
            Uri.parse(rawUrl)
        } catch (_: Throwable) {
            return badRequest("URL inválida", "open-app url inválida")
        }
        val scheme = uri.scheme?.lowercase(Locale.US)
        if (scheme != "http" && scheme != "https") {
            return badRequest("Somente URLs http(s) são permitidas", "open-app url esquema bloqueado")
        }
        val host = uri.host?.trim().orEmpty()
        if (host.isEmpty()) {
            return badRequest("URL sem host", "open-app url sem host")
        }
        val intent = Intent(Intent.ACTION_VIEW, uri).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val resolvedPackage = try {
            intent.resolveActivity(appContext.packageManager)?.packageName
        } catch (_: Throwable) {
            null
        }
        if (resolvedPackage != null) {
            val check = gate.checkPackageBlocked(resolvedPackage, customBlocked)
            if (check.blocked) {
                return errorResult(
                    statusCode = 403,
                    code = check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                    message = check.reason.ifBlank { "App de destino bloqueado pela política" },
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = resolvedPackage,
                    summary = "open-app url handler bloqueado",
                )
            }
        }
        return try {
            val launchedMode = startActivityWithMode(intent, mode)
            okResult(
                targetPackage = resolvedPackage ?: "browser",
                summary = "open-app url host=$host",
            ) {
                put("action", "open-app")
                put("target_package", resolvedPackage ?: "")
                put("url_host", host)
                put("source_package", active.packageName)
                put("launched_mode", launchedMode)
            }
        } catch (_: ActivityNotFoundException) {
            errorResult(
                statusCode = 404,
                code = CODE_NOT_FOUND,
                message = "Nenhum app pode abrir a URL",
                outcome = AuditOutcome.ERROR,
                targetPackage = resolvedPackage ?: "browser",
                summary = "open-app url sem handler",
            )
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao abrir URL", t)
            errorResult(
                statusCode = 500,
                code = CODE_ACTION_FAILED,
                message = "Falha ao abrir a URL",
                outcome = AuditOutcome.ERROR,
                targetPackage = resolvedPackage ?: "browser",
                summary = "open-app url falhou",
            )
        }
    }

    private fun startActivityWithMode(intent: Intent, mode: String): String {
        if (mode == MODE_POPUP) {
            val popupIntent = Intent(intent).addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_MULTIPLE_TASK,
            )
            val popupBundle: Bundle? = try {
                val metrics = appContext.resources.displayMetrics
                val rect = computePopupLaunchBounds(metrics.widthPixels, metrics.heightPixels)
                val options = ActivityOptions.makeBasic()
                options.setLaunchBounds(rect)
                try {
                    val primitiveInt = Int::class.javaPrimitiveType ?: Int::class.javaObjectType
                    ActivityOptions::class.java
                        .getMethod("setLaunchWindowingMode", primitiveInt)
                        .invoke(options, WINDOWING_MODE_FREEFORM)
                } catch (_: Throwable) {
                    // Best-effort: launch bounds still request a floating window on most OEMs.
                }
                (options.toBundle() ?: Bundle()).apply {
                    putInt("android.activity.windowingMode", WINDOWING_MODE_FREEFORM)
                }
            } catch (t: Throwable) {
                Log.w(TAG, "ActivityOptions Popup View indisponível", t)
                null
            }
            if (popupBundle != null) {
                try {
                    appContext.startActivity(popupIntent, popupBundle)
                    return LAUNCHED_MODE_POPUP_REQUESTED
                } catch (e: ActivityNotFoundException) {
                    throw e
                } catch (t: Throwable) {
                    Log.w(TAG, "Popup View indisponível; abrindo em tela cheia", t)
                }
            }
            appContext.startActivity(Intent(intent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            return LAUNCHED_MODE_FULLSCREEN
        }
        appContext.startActivity(Intent(intent).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        return LAUNCHED_MODE_FULLSCREEN
    }

    private fun openQuery(
        query: String,
        active: ActiveWindowSnapshot,
        customBlocked: Collection<String>,
        mode: String = MODE_FULLSCREEN,
    ): RouteResult {
        if (query.length > MAX_QUERY_CHARS) {
            return badRequest("Consulta longa demais", "open-app query longa")
        }
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = try {
            queryLauncherActivities(launcherIntent)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao consultar apps para query", t)
            return errorResult(
                statusCode = 500,
                code = CODE_INTERNAL_ERROR,
                message = "Não foi possível consultar aplicativos instalados",
                outcome = AuditOutcome.ERROR,
                summary = "open-app query falhou",
            )
        }
        val needle = query.trim().lowercase(Locale.US)
        data class AppCandidate(val pkg: String, val label: String, val score: Int)
        val seen = HashSet<String>()
        var best: AppCandidate? = null
        for (info in resolved) {
            val pkg = info.activityInfo?.packageName ?: continue
            if (!seen.add(pkg)) continue
            val label = try {
                info.loadLabel(appContext.packageManager)?.toString()?.trim().orEmpty()
            } catch (_: Throwable) {
                ""
            }.ifEmpty { pkg }
            val labelLower = label.lowercase(Locale.US)
            val pkgLower = pkg.lowercase(Locale.US)
            val score = when {
                labelLower == needle || pkgLower == needle -> 0
                labelLower.startsWith(needle) -> 1
                pkgLower.startsWith(needle) -> 2
                labelLower.contains(needle) -> 3
                pkgLower.contains(needle) -> 4
                else -> Int.MAX_VALUE
            }
            if (score == Int.MAX_VALUE) continue
            if (best == null || score < best.score || (score == best.score && label.length < best.label.length)) {
                best = AppCandidate(pkg, label, score)
            }
        }
        val match = best ?: return errorResult(
            statusCode = 404,
            code = CODE_NOT_FOUND,
            message = "Nenhum aplicativo encontrado para \"$query\"",
            outcome = AuditOutcome.ERROR,
            summary = "open-app query sem resultado",
        )
        return openPackage(match.pkg, active, customBlocked, mode)
    }

    private fun queryLauncherActivities(intent: Intent): List<ResolveInfo> {
        val packageManager = appContext.packageManager
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.queryIntentActivities(
                intent,
                PackageManager.ResolveInfoFlags.of(0L),
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.queryIntentActivities(intent, 0)
        }
    }

    private fun handleApps(customBlocked: Collection<String>): RouteResult {
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = try {
            queryLauncherActivities(launcherIntent)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao listar apps", t)
            return errorResult(
                statusCode = 500,
                code = CODE_INTERNAL_ERROR,
                message = "Não foi possível listar os aplicativos",
                outcome = AuditOutcome.ERROR,
                summary = "apps falhou",
            )
        }
        val labels = HashMap<String, String>()
        for (info in resolved) {
            val pkg = info.activityInfo?.packageName ?: continue
            if (labels.containsKey(pkg)) continue
            val label = try {
                info.loadLabel(appContext.packageManager)?.toString()?.trim().orEmpty()
            } catch (_: Throwable) {
                ""
            }
            labels[pkg] = label.ifEmpty { pkg }
        }
        val entries = labels.entries.sortedWith(
            compareBy({ it.value.lowercase(Locale.US) }, { it.key }),
        )
        return okResult(targetPackage = "", summary = "apps ${entries.size}") {
            put("count", entries.size)
            put(
                "apps",
                org.json.JSONArray().apply {
                    for ((pkg, label) in entries) {
                        put(
                            JSONObject().apply {
                                put("package", pkg)
                                put("name", label)
                                put("blocked", gate.checkPackageBlocked(pkg, customBlocked).blocked)
                            },
                        )
                    }
                },
            )
        }
    }

    private fun handleMedia(
        service: DeviceControlAccessibilityService,
        body: ByteArray?,
        customBlocked: Collection<String>,
    ): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "media corpo inválido")
        return handleMedia(service, json, customBlocked)
    }

    private fun handleMedia(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult = withRequestLock {
        handleMediaLocked(service, json, customBlocked)
    }

    private fun handleMediaLocked(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult {
        val rawAction = json.optString("action").trim()
            .ifBlank { json.optString("command").trim() }
            .lowercase(Locale.US)
            .replace('-', '_')
            .replace(' ', '_')
        val isVolumeSet = rawAction == "volume_set" || rawAction == "set_volume"
        var volumeLevel: Int? = null
        val mappedKey: String? = if (isVolumeSet) {
            val levelValue = json.opt("level")
            val numericLevel = (levelValue as? Number)?.toDouble()
            if (numericLevel == null || !numericLevel.isFinite()) {
                return badRequest("volume_set exige level inteiro entre 0 e 100", "media level inválido")
            }
            val intLevel = numericLevel.toInt()
            if (intLevel < 0 || intLevel > 100 || numericLevel != intLevel.toDouble()) {
                return badRequest("volume_set exige level inteiro entre 0 e 100", "media level inválido")
            }
            volumeLevel = intLevel
            null
        } else {
            when (rawAction) {
                "play_pause", "media_play_pause", "playpause" -> "media_play_pause"
                "play", "media_play" -> "media_play"
                "pause", "media_pause" -> "media_pause"
                "next", "media_next" -> "media_next"
                "previous", "prev", "media_previous" -> "media_previous"
                "stop", "media_stop" -> "media_stop"
                "volume_up" -> "volume_up"
                "volume_down" -> "volume_down"
                "mute", "volume_mute" -> "volume_mute"
                "unmute", "volume_unmute" -> "volume_unmute"
                else -> return badRequest("Ação de mídia inválida", "media ação inválida")
            }
        }
        val active = when (
            val auth = authorizeWindow(service, customBlocked, isAction = true, actionName = "media")
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("media desarmado")
        }
        if (isVolumeSet) {
            val level = volumeLevel ?: 0
            val ok = service.setMediaVolumePercent(level)
            if (!ok) {
                return errorResult(
                    statusCode = 500,
                    code = CODE_ACTION_FAILED,
                    message = "Não foi possível ajustar o volume",
                    outcome = AuditOutcome.ERROR,
                    targetPackage = active.packageName,
                    summary = "media volume_set falhou",
                )
            }
            return okResult(
                targetPackage = active.packageName,
                summary = "media volume_set $level",
            ) {
                put("action", "media")
                put("media_action", "volume_set")
                put("level", level)
            }
        }
        val key = mappedKey ?: return badRequest("Ação de mídia inválida", "media ação inválida")
        val ok = service.performKey(key)
        if (!ok) {
            return errorResult(
                statusCode = 500,
                code = CODE_ACTION_FAILED,
                message = "Não foi possível executar a ação de mídia",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "media $key falhou",
            )
        }
        return okResult(targetPackage = active.packageName, summary = "media $key") {
            put("action", "media")
            put("media_action", key)
        }
    }

    private sealed class ClipboardReadResult {
        data class Success(val text: String) : ClipboardReadResult()
        data object Unavailable : ClipboardReadResult()
        data object Failed : ClipboardReadResult()
    }

    private fun handleClipboardGet(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
    ): RouteResult = withRequestLock {
        handleClipboardGetLocked(service, customBlocked)
    }

    private fun handleClipboardGetLocked(
        service: DeviceControlAccessibilityService,
        customBlocked: Collection<String>,
    ): RouteResult {
        val active = when (
            val auth = authorizeWindow(service, customBlocked, isAction = false, actionName = "clipboard")
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        val read = runOnMain<ClipboardReadResult>(CLIPBOARD_TIMEOUT_MS) {
            val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                ?: return@runOnMain ClipboardReadResult.Failed
            val clip = clipboard.primaryClip ?: return@runOnMain ClipboardReadResult.Unavailable
            if (clip.itemCount <= 0) return@runOnMain ClipboardReadResult.Success("")
            val item = clip.getItemAt(0)
            val text = try {
                item.coerceToText(appContext)?.toString() ?: item.text?.toString().orEmpty()
            } catch (_: Throwable) {
                item.text?.toString().orEmpty()
            }
            ClipboardReadResult.Success(text)
        }
        val value = read.value
        if (!read.completed || value == null || value is ClipboardReadResult.Failed) {
            return errorResult(
                statusCode = 500,
                code = CODE_CLIPBOARD_FAILED,
                message = "Não foi possível ler a área de transferência",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "clipboard leitura falhou",
            )
        }
        if (value is ClipboardReadResult.Unavailable) {
            return errorResult(
                statusCode = 403,
                code = CODE_CLIPBOARD_UNAVAILABLE,
                message = "Clipboard indisponível em segundo plano no Android 10+ (requer foco de janela).",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "clipboard indisponível em segundo plano",
            )
        }
        val text = (value as ClipboardReadResult.Success).text
        return okResult(
            targetPackage = active.packageName,
            summary = "clipboard read ${text.length} chars",
        ) {
            put("action", "clipboard_read")
            put("text", text)
        }
    }

    private fun handleClipboardSet(
        service: DeviceControlAccessibilityService,
        body: ByteArray?,
        customBlocked: Collection<String>,
        tier: DeviceControlTier,
    ): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "clipboard corpo inválido")
        return handleClipboardSet(service, json, customBlocked, tier)
    }

    private fun handleClipboardSet(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
        tier: DeviceControlTier,
    ): RouteResult = withRequestLock {
        handleClipboardSetLocked(service, json, customBlocked, tier)
    }

    private fun handleClipboardSetLocked(
        service: DeviceControlAccessibilityService,
        json: JSONObject,
        customBlocked: Collection<String>,
        tier: DeviceControlTier,
    ): RouteResult {
        if (!json.has("text") || json.isNull("text")) {
            return badRequest("Campo text é obrigatório", "clipboard sem texto")
        }
        val textValue = json.opt("text")
        if (textValue !is String) {
            return badRequest("Campo text deve ser string", "clipboard texto inválido")
        }
        if (textValue.length > MAX_CLIPBOARD_CHARS) {
            return badRequest("Texto excede ${MAX_CLIPBOARD_CHARS} caracteres", "clipboard texto longo")
        }
        val active = when (
            val auth = authorizeWindow(service, customBlocked, isAction = true, actionName = "clipboard")
        ) {
            is WindowAuthorization.Allowed -> auth.window
            is WindowAuthorization.Denied -> return auth.result
        }
        val preview = formatApprovalPreview(textValue)
        val approval = releaseRequestLockFor {
            requireApprovalIfNeeded(
                tier = tier,
                targetPackage = active.packageName,
                actionName = "clipboard_set",
                summary = "Escrever no clipboard: \"$preview\"",
            )
        }
        val sessionGranted = when (approval) {
            is ApprovalOutcome.Allowed -> approval.sessionGranted
            is ApprovalOutcome.Denied -> return approval.result
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("clipboard desarmado")
        }
        val written = runOnMain<Boolean>(CLIPBOARD_TIMEOUT_MS) {
            val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                ?: return@runOnMain false
            try {
                clipboard.setPrimaryClip(ClipData.newPlainText("colab_tunnel", textValue))
                true
            } catch (_: Throwable) {
                false
            }
        }
        if (!written.completed || written.value != true) {
            return errorResult(
                statusCode = 500,
                code = CODE_CLIPBOARD_FAILED,
                message = "Não foi possível gravar na área de transferência",
                outcome = AuditOutcome.ERROR,
                targetPackage = active.packageName,
                summary = "clipboard escrita falhou",
            )
        }
        val summary = buildString {
            append("clipboard write ${textValue.length} chars")
            if (sessionGranted) append(" (aprovado na sessão)")
        }
        return okResult(
            targetPackage = active.packageName,
            summary = summary,
        ) {
            put("action", "clipboard_write")
            put("chars", textValue.length)
        }
    }

    private fun handleWaitFor(
        service: DeviceControlAccessibilityService,
        stepJson: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult = withRequestLock {
        handleWaitForLocked(service, stepJson, customBlocked)
    }

    private fun handleWaitForLocked(
        service: DeviceControlAccessibilityService,
        stepJson: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult {
        val timeoutMs = if (stepJson.has("timeout_ms") && !stepJson.isNull("timeout_ms")) {
            val raw = stepJson.optDouble("timeout_ms", Double.NaN)
            if (raw.isFinite()) {
                raw.toLong().coerceIn(MIN_WAIT_TIMEOUT_MS, MAX_WAIT_TIMEOUT_MS)
            } else {
                DEFAULT_WAIT_TIMEOUT_MS
            }
        } else {
            DEFAULT_WAIT_TIMEOUT_MS
        }
        val targetPackage = stepJson.optString("window_package").trim().takeIf { it.isNotEmpty() }
        val selector = try {
            DeviceControlSelectors.parseSelector(stepJson, allowTextAsSelector = true)
        } catch (e: IllegalArgumentException) {
            return badRequest(e.message ?: "Seletor inválido", "wait_for seletor inválido")
        }
        if (targetPackage == null && (selector == null || !selector.hasAnyCriteria())) {
            return badRequest("Informe window_package ou seletor", "wait_for sem alvo")
        }
        if (targetPackage != null) {
            val check = gate.checkPackageBlocked(targetPackage, customBlocked)
            if (check.blocked) {
                return errorResult(
                    statusCode = 403,
                    code = check.code.ifBlank { DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP },
                    message = check.reason.ifBlank { "Pacote bloqueado pela política" },
                    outcome = AuditOutcome.BLOCKED_TIER3,
                    targetPackage = targetPackage,
                    summary = "wait_for pacote bloqueado",
                )
            }
        }
        val startedMs = elapsedRealtimeMs()
        var blockedResult: RouteResult? = null
        var matchedNode: PrunedUiNode? = null
        var matchedPackage = ""
        fun evaluateWaitCondition(): Boolean {
            val activeSelector = selector
            if (activeSelector != null && activeSelector.hasAnyCriteria()) {
                when (
                    val auth = captureAuthorizedUiTree(
                        service = service,
                        customBlocked = customBlocked,
                        windowPackage = targetPackage,
                        isAction = false,
                        actionName = "wait_for",
                    )
                ) {
                    is UiTreeAuthorization.Denied -> {
                        if (auth.result.outcome == AuditOutcome.BLOCKED_TIER3) {
                            blockedResult = auth.result
                            return true
                        }
                        return false
                    }
                    is UiTreeAuthorization.Allowed -> {
                        val candidate = DeviceControlSelectors.selectNode(auth.tree.nodes, activeSelector)
                        if (candidate != null) {
                            matchedNode = candidate
                            matchedPackage = auth.tree.packageName
                            return true
                        }
                        return false
                    }
                }
            }
            val pkg = targetPackage ?: return false
            if (!service.hasVisibleWindowPackage(pkg)) {
                return false
            }
            when (
                val auth = authorizeWindow(
                    service = service,
                    customBlocked = customBlocked,
                    isAction = false,
                    actionName = "wait_for",
                    windowPackage = pkg,
                )
            ) {
                is WindowAuthorization.Denied -> {
                    if (auth.result.outcome == AuditOutcome.BLOCKED_TIER3) {
                        blockedResult = auth.result
                        return true
                    }
                    return false
                }
                is WindowAuthorization.Allowed -> {
                    matchedPackage = auth.window.packageName
                    return true
                }
            }
        }
        val found = releaseRequestLockFor {
            service.waitForCondition(timeoutMs) {
                withRequestLock { evaluateWaitCondition() }
            }
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("wait_for desarmado")
        }
        val blocked = blockedResult
        if (blocked != null) {
            return blocked
        }
        val elapsed = (elapsedRealtimeMs() - startedMs).coerceAtLeast(0L)
        if (found) {
            val node = matchedNode
            return okResult(
                targetPackage = matchedPackage,
                summary = "wait_for ok ${matchedPackage} ${elapsed}ms",
            ) {
                put("action", "wait_for")
                put("matched", true)
                put("elapsed_ms", elapsed)
                put("package", matchedPackage)
                if (node != null) {
                    put("node_id", node.id)
                    put("matched_text", node.text)
                    put("matched_view_id", node.viewId)
                }
            }
        }
        return errorResult(
            statusCode = 408,
            code = CODE_WAIT_TIMEOUT,
            message = "Timeout aguardando condição após ${timeoutMs}ms",
            outcome = AuditOutcome.TIMEOUT,
            targetPackage = targetPackage.orEmpty(),
            summary = "wait_for timeout ${timeoutMs}ms",
        )
    }

    private fun handleSleep(stepJson: JSONObject): RouteResult {
        val ms = stepJson.optLong("ms", 0L).coerceIn(0L, MAX_SLEEP_MS)
        var remaining = ms
        while (remaining > 0L) {
            if (!DeviceControlBridge.isArmed()) {
                return disarmedResult("sleep desarmado")
            }
            val chunk = remaining.coerceAtMost(100L)
            try {
                Thread.sleep(chunk)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                break
            }
            remaining -= chunk
        }
        if (!DeviceControlBridge.isArmed()) {
            return disarmedResult("sleep desarmado")
        }
        return okResult(targetPackage = "", summary = "sleep ${ms}ms") {
            put("action", "sleep")
            put("ms", ms)
        }
    }

    private data class BoundedIntParse(val value: Int, val invalid: Boolean)

    private fun parseBoundedInt(
        json: JSONObject,
        key: String,
        default: Int,
        min: Int,
        max: Int,
    ): BoundedIntParse {
        if (!json.has(key) || json.isNull(key)) return BoundedIntParse(default, false)
        val raw = json.opt(key)
        val numeric: Double = when (raw) {
            is Boolean -> return BoundedIntParse(default, true)
            is Number -> raw.toDouble()
            is String -> raw.trim().toDoubleOrNull() ?: return BoundedIntParse(default, true)
            else -> return BoundedIntParse(default, true)
        }
        if (!numeric.isFinite()) return BoundedIntParse(default, true)
        val coerced = numeric.coerceIn(min.toDouble(), max.toDouble()).toInt()
        return BoundedIntParse(coerced, false)
    }

    private fun handleScrollUntil(
        service: DeviceControlAccessibilityService,
        stepJson: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult = withRequestLock {
        handleScrollUntilLocked(service, stepJson, customBlocked)
    }

    private fun handleScrollUntilLocked(
        service: DeviceControlAccessibilityService,
        stepJson: JSONObject,
        customBlocked: Collection<String>,
    ): RouteResult {
        val selector = try {
            DeviceControlSelectors.parseSelector(stepJson, allowTextAsSelector = true)
        } catch (e: IllegalArgumentException) {
            return badRequest(e.message ?: "Seletor inválido", "scroll_until seletor inválido")
        }
        if (selector == null || !selector.hasSemanticCriteria()) {
            return badRequest("scroll_until exige seletor semântico", "scroll_until sem seletor")
        }
        val windowPackage = stepJson.optString("window_package").trim().takeIf { it.isNotEmpty() }
        val direction = stepJson.optString("direction").trim().lowercase(Locale.US)
            .ifEmpty { "forward" }
        if (direction != "forward" && direction != "backward" &&
            direction != "up" && direction != "down"
        ) {
            return badRequest("Direction inválida", "scroll_until direção inválida")
        }
        val maxScrollsParse = parseBoundedInt(
            json = stepJson,
            key = "max_scrolls",
            default = DEFAULT_SCROLL_UNTIL_MAX_SCROLLS,
            min = MIN_SCROLL_UNTIL_MAX_SCROLLS,
            max = MAX_SCROLL_UNTIL_MAX_SCROLLS,
        )
        if (maxScrollsParse.invalid) {
            return badRequest("max_scrolls inválido", "scroll_until max_scrolls inválido")
        }
        val settleParse = parseBoundedInt(
            json = stepJson,
            key = "settle_ms",
            default = DEFAULT_SCROLL_SETTLE_MS,
            min = MIN_SCROLL_SETTLE_MS,
            max = MAX_SCROLL_SETTLE_MS,
        )
        if (settleParse.invalid) {
            return badRequest("settle_ms inválido", "scroll_until settle_ms inválido")
        }
        val maxScrolls = maxScrollsParse.value
        val settleMs = settleParse.value
        val clickWhenFound = stepJson.optBoolean("click_when_found", false)
        for (scroll in 0..maxScrolls) {
            if (!DeviceControlBridge.isArmed()) {
                return disarmedResult("scroll_until desarmado")
            }
            val tree = when (
                val auth = captureAuthorizedUiTree(
                    service = service,
                    customBlocked = customBlocked,
                    windowPackage = windowPackage,
                    isAction = true,
                    actionName = "scroll_until",
                )
            ) {
                is UiTreeAuthorization.Allowed -> auth.tree
                is UiTreeAuthorization.Denied -> return auth.result
            }
            val matched = DeviceControlSelectors.selectNode(tree.nodes, selector)
            if (matched != null) {
                var clicked = false
                if (clickWhenFound) {
                    val nodePackage = service.cachedNodePackage(matched.id)
                    if (nodePackage == null || nodePackage != tree.packageName) {
                        service.clearNodeCache()
                        return errorResult(
                            statusCode = 403,
                            code = DeviceControlGate.CODE_BLOCKED_SENSITIVE_APP,
                            message = "Nó não pertence à janela ativa",
                            outcome = AuditOutcome.BLOCKED_TIER3,
                            targetPackage = tree.packageName,
                            summary = "scroll_until nó inválido",
                        )
                    }
                    if (!DeviceControlBridge.isArmed()) {
                        return disarmedResult("scroll_until desarmado")
                    }
                    val allowCoordinateFallback = coordinateFallbackAllowed(
                        service = service,
                        customBlocked = customBlocked,
                        nodeId = matched.id,
                        actionName = "scroll_until",
                    )
                    clicked = service.clickNodeOrPoint(
                        nodeId = matched.id,
                        x = null,
                        y = null,
                        longClick = false,
                        allowCoordinateFallback = allowCoordinateFallback,
                    )
                }
                return okResult(
                    targetPackage = tree.packageName,
                    summary = "scroll_until encontrado em $scroll rolagens",
                ) {
                    put("action", "scroll_until")
                    put("found", true)
                    put("scrolls_performed", scroll)
                    put("node_id", matched.id)
                    put("matched_text", matched.text)
                    put("matched_view_id", matched.viewId)
                    put("clicked", clicked)
                }
            }
            if (scroll == maxScrolls) {
                break
            }
            val scrolled = service.performAccessibilityScroll(
                direction = direction,
                nodeId = null,
                windowPackage = windowPackage,
                customBlocked = customBlocked,
            )
            if (!scrolled) {
                return errorResult(
                    statusCode = 404,
                    code = CODE_NODE_NOT_FOUND,
                    message = "Nenhum nó encontrado para seletor: ${selector.describe()}",
                    outcome = AuditOutcome.ERROR,
                    targetPackage = tree.packageName,
                    summary = "scroll_until rolagem esgotada em $scroll rolagens",
                ) {
                    put("scrolls_performed", scroll)
                    put("scroll_exhausted", true)
                }
            }
            releaseRequestLockFor {
                service.awaitAccessibilityEvent(settleMs.toLong())
            }
        }
        return errorResult(
            statusCode = 404,
            code = CODE_NODE_NOT_FOUND,
            message = "Nenhum nó encontrado para seletor: ${selector.describe()}",
            outcome = AuditOutcome.ERROR,
            targetPackage = windowPackage.orEmpty(),
            summary = "scroll_until nó não encontrado após $maxScrolls rolagens",
        ) {
            put("scrolls_performed", maxScrolls)
            put("scroll_exhausted", false)
        }
    }

    private fun handleBatch(
        service: DeviceControlAccessibilityService,
        body: ByteArray?,
        customBlocked: Collection<String>,
        defaultLaunchInPopup: Boolean,
    ): RouteResult {
        val json = parseJsonBody(body)
            ?: return badRequest("Corpo JSON inválido", "batch corpo inválido")
        val steps = json.optJSONArray("steps")
            ?: return badRequest("Campo steps é obrigatório", "batch sem steps")
        if (steps.length() < 1 || steps.length() > MAX_BATCH_STEPS) {
            return badRequest(
                "Batch exige entre 1 e $MAX_BATCH_STEPS passos",
                "batch passos inválidos",
            )
        }
        val defaultWindowPackage = json.optString("window_package").trim().takeIf { it.isNotEmpty() }
        val returnUiTree = json.optBoolean("return_ui_tree", true)
        val stopOnError = json.optBoolean("stop_on_error", true)
        val resultsArray = JSONArray()
        var completedSteps = 0
        var failedStepIndex = -1
        var firstFailure: RouteResult? = null
        var lastTargetPackage = ""
        var lastExecutedAction = ""
        var lastExecutedWindowPackage: String? = null
        var lastExecutedResult: RouteResult? = null
        for (index in 0 until steps.length()) {
            if (!DeviceControlBridge.isArmed()) {
                val actionName = steps.optJSONObject(index)?.optString("action").orEmpty()
                    .trim()
                    .lowercase(Locale.US)
                val stepResult = disarmedResult("batch desarmado passo $index")
                resultsArray.put(batchStepEntry(index, actionName, stepResult))
                failedStepIndex = index
                firstFailure = stepResult
                break
            }
            val stepObj = steps.optJSONObject(index)
                ?: return badRequest("Passo $index deve ser um objeto JSON", "batch passo inválido")
            if (defaultWindowPackage != null && stepObj.optString("window_package").trim().isEmpty()) {
                stepObj.put("window_package", defaultWindowPackage)
            }
            val action = stepObj.optString("action").trim().lowercase(Locale.US)
            val stepWindowPackage = stepObj.optString("window_package").trim().takeIf { it.isNotEmpty() }
            val stepResult = when (action) {
                "open_app", "open-app" -> handleOpenApp(
                    service = service,
                    windowPackage = stepWindowPackage,
                    json = stepObj,
                    customBlocked = customBlocked,
                    defaultLaunchInPopup = defaultLaunchInPopup,
                )
                "wait_for" -> handleWaitFor(service, stepObj, customBlocked)
                "click" -> handleClick(service, stepObj, customBlocked)
                "type" -> handleType(service, stepObj, customBlocked, DeviceControlTier.TIER_2_SENSITIVE)
                "swipe" -> handleSwipe(service, stepObj, customBlocked)
                "key" -> handleKey(service, stepObj, customBlocked)
                "media" -> handleMedia(service, stepObj, customBlocked)
                "clipboard_set" -> handleClipboardSet(
                    service,
                    stepObj,
                    customBlocked,
                    DeviceControlTier.TIER_2_SENSITIVE,
                )
                "done" -> handleDone(stepObj)
                "ui_tree", "ui-tree" -> handleUiTree(service, customBlocked, stepWindowPackage)
                "sleep" -> handleSleep(stepObj)
                "scroll_until" -> handleScrollUntil(service, stepObj, customBlocked)
                else -> badRequest("Ação de batch não suportada: $action", "batch ação inválida")
            }
            lastExecutedAction = action
            lastExecutedWindowPackage = stepWindowPackage
            lastExecutedResult = stepResult
            val stepOk = stepResult.statusCode in 200..299
            resultsArray.put(batchStepEntry(index, action, stepResult))
            if (stepResult.targetPackage.isNotEmpty()) {
                lastTargetPackage = stepResult.targetPackage
            }
            if (stepOk) {
                completedSteps++
            } else {
                if (firstFailure == null) {
                    failedStepIndex = index
                    firstFailure = stepResult
                }
                if (stepResult.outcome == AuditOutcome.DISARMED || stopOnError) {
                    break
                }
            }
        }
        val payload = JSONObject().apply {
            put("ok", firstFailure == null)
            put("completed_steps", completedSteps)
            put("total_steps", steps.length())
            put("results", resultsArray)
        }
        if (returnUiTree && DeviceControlBridge.isArmed()) {
            val reusableUiTree = lastExecutedResult?.let { result ->
                if (result.statusCode == 200 &&
                    (lastExecutedAction == "ui_tree" || lastExecutedAction == "ui-tree") &&
                    lastExecutedWindowPackage == defaultWindowPackage
                ) {
                    result.jsonBody ?: parseResultBody(result)
                } else {
                    null
                }
            }
            if (reusableUiTree != null) {
                payload.put("ui_tree", reusableUiTree)
            } else {
                try {
                    val treeRes = handleUiTree(service, customBlocked, defaultWindowPackage)
                    if (treeRes.statusCode == 200) {
                        val treeJson = treeRes.jsonBody ?: parseResultBody(treeRes)
                        payload.put("ui_tree", treeJson)
                    }
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao anexar ui_tree ao batch", t)
                }
            }
        }
        val failure = firstFailure
        if (failure != null) {
            val failureBody = failure.jsonBody ?: parseResultBody(failure)
            val failedCode = failureBody.optString("code").trim()
                .ifEmpty { CODE_ACTION_FAILED }
            payload.put("failed_step", failedStepIndex)
            payload.put("code", failedCode)
            payload.put(
                "error",
                failure.errorMessage.ifBlank { "Falha no passo $failedStepIndex" },
            )
            return jsonResult(
                statusCode = failure.statusCode,
                json = payload,
                outcome = failure.outcome,
                targetPackage = failure.targetPackage.ifBlank { lastTargetPackage },
                summary = "batch falhou passo $failedStepIndex/${steps.length()} ($failedCode)",
                errorMessage = failure.errorMessage,
            )
        }
        return jsonResult(
            statusCode = 200,
            json = payload,
            outcome = AuditOutcome.OK,
            targetPackage = lastTargetPackage,
            summary = "batch $completedSteps/${steps.length()} passos",
        )
    }

    private fun batchStepEntry(index: Int, action: String, result: RouteResult): JSONObject =
        JSONObject().apply {
            put("index", index)
            put("action", action)
            put("ok", result.statusCode in 200..299)
            put("status", result.statusCode)
            put("result", result.jsonBody ?: parseResultBody(result))
        }

    private fun parseResultBody(result: RouteResult): JSONObject = try {
        JSONObject(String(result.body, StandardCharsets.UTF_8))
    } catch (_: Throwable) {
        JSONObject().apply {
            put("ok", result.statusCode in 200..299)
            put("status", result.statusCode)
        }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    private fun formatApprovalPreview(raw: String, maxChars: Int = 60): String {
        val singleLine = raw
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .trim()
        return if (singleLine.length <= maxChars) {
            singleLine
        } else {
            singleLine.take(maxChars - 1) + "…"
        }
    }

    private data class MainThreadResult<T>(
        val completed: Boolean,
        val value: T?,
    )

    private fun <T> runOnMain(timeoutMs: Long, block: () -> T): MainThreadResult<T> {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return try {
                MainThreadResult(true, block())
            } catch (_: Throwable) {
                MainThreadResult(false, null)
            }
        }
        val latch = CountDownLatch(1)
        val ref = AtomicReference<T?>(null)
        val posted = mainHandler.post {
            try {
                ref.set(block())
            } catch (_: Throwable) {
                ref.set(null)
            } finally {
                latch.countDown()
            }
        }
        if (!posted) return MainThreadResult(false, null)
        return try {
            if (latch.await(timeoutMs, TimeUnit.MILLISECONDS)) {
                MainThreadResult(true, ref.get())
            } else {
                MainThreadResult(false, null)
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            MainThreadResult(false, null)
        }
    }

    private data class RouteResult(
        val statusCode: Int,
        val contentType: String,
        val body: ByteArray,
        val outcome: AuditOutcome,
        val targetPackage: String = "",
        val summary: String = "",
        val errorMessage: String = "",
        val jsonBody: JSONObject? = null,
    )

    private fun okResult(
        targetPackage: String,
        summary: String,
        build: JSONObject.() -> Unit,
    ): RouteResult {
        val json = JSONObject()
        json.put("ok", true)
        json.build()
        return jsonResult(200, json, AuditOutcome.OK, targetPackage, summary)
    }

    private fun errorResult(
        statusCode: Int,
        code: String,
        message: String,
        outcome: AuditOutcome,
        targetPackage: String = "",
        summary: String = "",
        build: JSONObject.() -> Unit = {},
    ): RouteResult {
        val json = JSONObject().apply {
            put("ok", false)
            put("code", code)
            put("error", message)
            build()
        }
        return jsonResult(
            statusCode = statusCode,
            json = json,
            outcome = outcome,
            targetPackage = targetPackage,
            summary = summary,
            errorMessage = message,
        )
    }

    private fun jsonResult(
        statusCode: Int,
        json: JSONObject,
        outcome: AuditOutcome,
        targetPackage: String,
        summary: String,
        errorMessage: String = "",
    ): RouteResult = RouteResult(
        statusCode = statusCode,
        contentType = CONTENT_TYPE_JSON,
        body = json.toString().toByteArray(StandardCharsets.UTF_8),
        outcome = outcome,
        targetPackage = targetPackage,
        summary = summary,
        errorMessage = errorMessage,
        jsonBody = json,
    )

    private fun badRequest(message: String, summary: String): RouteResult = errorResult(
        statusCode = 400,
        code = CODE_BAD_REQUEST,
        message = message,
        outcome = AuditOutcome.ERROR,
        summary = summary,
    )

    private fun disarmedResult(summary: String): RouteResult = errorResult(
        statusCode = 403,
        code = DeviceControlGate.CODE_DISARMED,
        message = "Controle remoto desarmado no dispositivo",
        outcome = AuditOutcome.DISARMED,
        summary = summary,
    )

    private fun parseJsonBody(body: ByteArray?): JSONObject? {
        if (body == null || body.isEmpty()) return JSONObject()
        if (body.size > MAX_BODY_BYTES) return null
        return try {
            JSONObject(String(body, StandardCharsets.UTF_8))
        } catch (_: Throwable) {
            null
        }
    }

    private fun JSONObject.finiteDouble(name: String): Double? {
        if (!has(name) || isNull(name)) return null
        val value = optDouble(name, Double.NaN)
        return if (value.isFinite()) value else null
    }

    private fun parseQueryParams(rawPath: String): Map<String, String> {
        val queryStart = rawPath.indexOf('?')
        if (queryStart < 0) return emptyMap()
        val rawQuery = rawPath.substring(queryStart + 1).substringBefore('#')
        if (rawQuery.isEmpty()) return emptyMap()
        val params = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val rawKey = if (eq >= 0) pair.substring(0, eq) else pair
            val rawValue = if (eq >= 0) pair.substring(eq + 1) else ""
            val key = try {
                URLDecoder.decode(rawKey, StandardCharsets.UTF_8.name())
            } catch (_: IllegalArgumentException) {
                continue
            }
            val value = try {
                URLDecoder.decode(rawValue, StandardCharsets.UTF_8.name())
            } catch (_: IllegalArgumentException) {
                ""
            }
            if (key.isNotEmpty() && !params.containsKey(key)) {
                params[key] = value
            }
        }
        return params
    }

    private fun normalizePath(path: String): String {
        val trimmed = path.trim()
        if (trimmed.isEmpty()) return "/"
        val clean = trimmed.substringBefore('?').substringBefore('#').trim()
        if (clean.isEmpty()) return "/"
        val withSlash = if (clean.startsWith("/")) clean else "/$clean"
        return if (withSlash.length > 1 && withSlash.endsWith("/")) {
            withSlash.dropLast(1)
        } else {
            withSlash
        }
    }

    companion object {
        private const val TAG = "DeviceControlRouter"

        const val CONTENT_TYPE_JSON = "application/json; charset=utf-8"
        const val CONTENT_TYPE_JPEG = "image/jpeg"
        const val APPROVAL_TIMEOUT_MS = 30_000L
        const val CLIPBOARD_TIMEOUT_MS = 3_000L

        const val MAX_BATCH_STEPS = 25
        const val MIN_WAIT_TIMEOUT_MS = 100L
        const val MAX_WAIT_TIMEOUT_MS = 10_000L
        const val DEFAULT_WAIT_TIMEOUT_MS = 3_000L
        const val MAX_WAIT_MS = 10_000L
        const val MAX_SLEEP_MS = 3_000L
        private const val DEFAULT_SCROLL_UNTIL_MAX_SCROLLS = 6
        private const val MIN_SCROLL_UNTIL_MAX_SCROLLS = 1
        private const val MAX_SCROLL_UNTIL_MAX_SCROLLS = 15
        private const val DEFAULT_SCROLL_SETTLE_MS = 250
        private const val MIN_SCROLL_SETTLE_MS = 50
        private const val MAX_SCROLL_SETTLE_MS = 1_000

        const val DEFAULT_RETURN_PACKAGE = "com.t3tools.t3code"
        const val FEEDBACK_DONE_NOTIFICATION_ID = 3001
        const val FEEDBACK_TIER3_NOTIFICATION_ID = 3002
        const val TIER3_FEEDBACK_THROTTLE_MS = 5_000L

        const val CODE_ACCESSIBILITY_UNAVAILABLE = "ACCESSIBILITY_UNAVAILABLE"
        const val CODE_BAD_REQUEST = "BAD_REQUEST"
        const val CODE_NOT_FOUND = "NOT_FOUND"
        const val CODE_METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
        const val CODE_UNSUPPORTED = "UNSUPPORTED"
        const val CODE_ACTION_FAILED = "ACTION_FAILED"
        const val CODE_SCREENSHOT_FAILED = "SCREENSHOT_FAILED"
        const val CODE_CLIPBOARD_FAILED = "CLIPBOARD_FAILED"
        const val CODE_CLIPBOARD_UNAVAILABLE = "CLIPBOARD_UNAVAILABLE"
        const val CODE_INTERNAL_ERROR = "INTERNAL_ERROR"
        const val CODE_WINDOW_NOT_FOUND = "WINDOW_NOT_FOUND"
        const val CODE_NODE_NOT_FOUND = "NODE_NOT_FOUND"
        const val CODE_WAIT_TIMEOUT = "WAIT_TIMEOUT"
        const val CODE_STALE_TARGET = "STALE_TARGET"

        private const val MODE_POPUP = "popup"
        private const val MODE_FULLSCREEN = "fullscreen"
        private const val LAUNCHED_MODE_POPUP_REQUESTED = "popup_requested"
        private const val LAUNCHED_MODE_FULLSCREEN = "fullscreen"
        // Hidden framework constant (WindowConfiguration.WINDOWING_MODE_FREEFORM).
        private const val WINDOWING_MODE_FREEFORM = 5

        private const val MAX_BODY_BYTES = 64 * 1024
        private const val MAX_TYPE_CHARS = 10_000
        private const val MAX_CLIPBOARD_CHARS = 10_000
        private const val MAX_QUERY_CHARS = 512
        private const val MAX_URL_CHARS = 2_048
        private const val MAX_PACKAGE_CHARS = 256
        private const val MAX_KEY_CHARS = 64
        private const val MAX_AUDIT_FIELD_CHARS = 240
        private const val DEFAULT_SWIPE_DURATION_MS = 300L

        fun formatOneUiVersion(semPlatformInt: Int): String {
            if (semPlatformInt < 90_000) return ""
            val major = (semPlatformInt - 90_000) / 10_000
            val minor = (semPlatformInt % 10_000) / 100
            return "$major.$minor"
        }

        fun computePopupLaunchBounds(screenWidth: Int, screenHeight: Int): Rect {
            val w = screenWidth.coerceAtLeast(360)
            val h = screenHeight.coerceAtLeast(640)
            val popupW = (w * 0.78f).toInt().coerceAtLeast(240)
            val popupH = (h * 0.52f).toInt().coerceAtLeast(320)
            val left = ((w - popupW) * 0.65f).toInt()
                .coerceIn(0, (w - popupW).coerceAtLeast(0))
            val top = (h * 0.08f).toInt()
                .coerceIn(0, (h - popupH).coerceAtLeast(0))
            return Rect(left, top, left + popupW, top + popupH)
        }

        private val KNOWN_PATHS = setOf(
            "/v1/status",
            "/v1/ui-tree",
            "/v1/screenshot",
            "/v1/click",
            "/v1/type",
            "/v1/swipe",
            "/v1/key",
            "/v1/open-app",
            "/v1/apps",
            "/v1/media",
            "/v1/clipboard",
            "/v1/batch",
            "/v1/done",
        )
    }
}
