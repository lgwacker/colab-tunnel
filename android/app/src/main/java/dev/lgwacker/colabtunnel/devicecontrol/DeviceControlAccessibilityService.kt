package dev.lgwacker.colabtunnel.devicecontrol

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Path
import android.graphics.Rect
import android.media.AudioManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.view.Display
import android.view.KeyEvent
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityWindowInfo
import androidx.annotation.RequiresApi
import dev.lgwacker.colabtunnel.MainActivity
import dev.lgwacker.colabtunnel.security.AppPrefs
import java.io.ByteArrayOutputStream
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.math.roundToInt

/** Snapshot of the active window used by the gate to classify sensitive screens. */
data class ActiveWindowSnapshot(
    val packageName: String,
    val windowTitle: String,
    val nodeTexts: List<String>,
    val viewIds: List<String>,
    val bounds: Rect? = null,
    val headerTexts: List<String> = emptyList(),
    val headerViewIds: List<String> = emptyList(),
)

/**
 * Ephemeral node reference for a `#N` UI-tree id emitted in the latest pruned tree.
 * Valid only until [DeviceControlAccessibilityService.clearNodeCache] runs (new
 * snapshot, disconnect, or disarm).
 */
data class CachedNodeRef(
    val id: String,
    val node: AccessibilityNodeInfo,
    val packageName: String,
    val bounds: Rect,
    val clickable: Boolean,
    val longClickable: Boolean,
    val editable: Boolean,
    val capturedAtElapsedMs: Long,
    val treeGeneration: Long = 0L,
    val className: String = "",
    val viewId: String = "",
    val text: String = "",
    val contentDesc: String = "",
)

/**
 * Immutable copy of a cached node's identity captured in a specific UI-tree
 * generation. Used to revalidate Tier 2 targets after interactive approval.
 */
data class CachedNodeIdentity(
    val treeGeneration: Long,
    val nodeId: String,
    val packageName: String,
    val className: String,
    val viewId: String,
    val bounds: Rect,
    val text: String,
    val contentDesc: String,
)

/** Single-pass active window + visible window summaries used by `GET /v1/status`. */
data class WindowStatusSnapshot(
    val active: ActiveWindowSnapshot?,
    val windows: List<VisibleWindowSummary>,
)

/** Single-pass active window + all visible window snapshots used by screenshot checks. */
data class WindowInspectionSnapshot(
    val active: ActiveWindowSnapshot?,
    val windows: List<ActiveWindowSnapshot>,
)

/**
 * Accessibility service running in the `:tunnel` process.
 *
 * Every entry point fails closed when device control is disarmed and
 * [onAccessibilityEvent] returns on its very first line when disarmed so there is
 * zero work while control is off.
 */
class DeviceControlAccessibilityService : AccessibilityService() {

    private val nodeCacheLock = ReentrantReadWriteLock()
    private var nodeCache: Map<String, CachedNodeRef> = HashMap()
    private val treeGeneration = AtomicLong(0L)
    private val captureLock = Any()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val screenshotExecutor: ExecutorService = Executors.newSingleThreadExecutor { r ->
        Thread(r, "dc-screenshot").apply { isDaemon = true }
    }
    private val imeSuppressed = AtomicBoolean(false)
    private val restoreImeRunnable = Runnable { restoreSoftKeyboard() }
    private val eventWaiters = CopyOnWriteArrayList<CountDownLatch>()
    private var pendingReturnRunnable: Runnable? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        clearNodeCache()
        DeviceControlBridge.accessibilityService = this
        DeviceControlBridge.onAccessibilityConnectionChanged?.invoke(true)
        maybeReturnToAppForPendingArm()
    }

    /**
     * Returns to the app after the user enables accessibility from a pending arm flow,
     * consuming the short-lived return target persisted by [ArmSessionActivity] or the dashboard.
     */
    private fun maybeReturnToAppForPendingArm() {
        val appCtx = applicationContext ?: this
        val target = runCatching {
            AppPrefs(appCtx).consumePendingArmReturnIfValid(elapsedRealtimeProviderForTest())
        }.getOrNull() ?: return
        val returnIntent = when (target) {
            AppPrefs.PENDING_ARM_TARGET_DASHBOARD -> Intent(this, MainActivity::class.java).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        Intent.FLAG_ACTIVITY_REORDER_TO_FRONT,
                )
            }
            AppPrefs.PENDING_ARM_TARGET_TILE -> Intent(this, ArmSessionActivity::class.java).apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_REORDER_TO_FRONT,
                )
            }
            else -> return
        }
        val delayMs = returnToAppDelayMsForTest.coerceAtLeast(0L)
        pendingReturnRunnable?.let { mainHandler.removeCallbacks(it) }
        val runnable = Runnable {
            pendingReturnRunnable = null
            runCatching {
                returnToAppLauncherForTest?.invoke(returnIntent) ?: startActivity(returnIntent)
            }.onFailure { error ->
                Log.w(TAG, "Falha ao retornar ao app após ativar acessibilidade", error)
            }
        }
        pendingReturnRunnable = runnable
        if (delayMs == 0L) {
            mainHandler.post(runnable)
        } else {
            mainHandler.postDelayed(runnable, delayMs)
        }
    }

    override fun onUnbind(intent: Intent?): Boolean {
        unregisterFromBridge()
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        unregisterFromBridge()
        screenshotExecutor.shutdownNow()
        super.onDestroy()
    }

    override fun onInterrupt() {
        // Gestures are short lived; nothing to cancel beyond Android's own handling.
        restoreSoftKeyboard()
    }

    /**
     * Disables this accessibility service safely on the main looper.
     *
     * Runs cleanup (node cache, soft keyboard, waiters) before calling [disableSelf].
     * Never called automatically from [onServiceConnected] so the system cannot enter
     * a disable/rebind loop while device control is unarmed.
     */
    fun disableSelfSafely() {
        val run = Runnable {
            clearNodeCache()
            restoreSoftKeyboard()
            signalWaiters()
            try {
                disableSelfForTest?.invoke(this) ?: disableSelf()
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao desativar o serviço de acessibilidade", t)
            }
        }
        if (Looper.myLooper() == Looper.getMainLooper()) {
            run.run()
        } else {
            mainHandler.post(run)
        }
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (!DeviceControlBridge.isArmed()) return
        if (eventWaiters.isEmpty()) return
        // O(1) wake-up for wait_for: node cache is still cleared on new snapshots,
        // accessibility disconnect and disarm. Waiters only exist during active waits.
        for (latch in eventWaiters) {
            latch.countDown()
        }
    }

    private fun unregisterFromBridge() {
        pendingReturnRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingReturnRunnable = null
        clearNodeCache()
        restoreSoftKeyboard()
        signalWaiters()
        if (DeviceControlBridge.accessibilityService === this) {
            DeviceControlBridge.accessibilityService = null
            DeviceControlBridge.onAccessibilityConnectionChanged?.invoke(false)
        }
    }

    // ---------------------------------------------------------------------
    // IME suppression & event-driven waits
    // ---------------------------------------------------------------------

    /** Restores the user's soft keyboard and cancels any pending restore. */
    fun restoreSoftKeyboard() {
        mainHandler.removeCallbacks(restoreImeRunnable)
        if (imeSuppressed.getAndSet(false) && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                softKeyboardController.showMode = SHOW_MODE_AUTO
            } catch (_: Throwable) {
                // Controller unavailable; keyboard state remains untouched.
            }
        }
    }

    /** Hides the soft keyboard for the duration of an agent-driven typing action. */
    private fun suppressSoftKeyboard() {
        mainHandler.removeCallbacks(restoreImeRunnable)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                softKeyboardController.showMode = SHOW_MODE_HIDDEN
                imeSuppressed.set(true)
            } catch (_: Throwable) {
                // Controller unavailable; proceed without IME suppression.
            }
        }
    }

    /** Wakes every in-flight [awaitAccessibilityEvent] waiter immediately. */
    fun signalWaiters() {
        for (latch in eventWaiters) {
            latch.countDown()
        }
    }

    /**
     * Blocks until the next armed accessibility event or [timeoutMs] elapses
     * (clamped to 1..1000 ms). Returns whether an event woke the waiter.
     */
    fun awaitAccessibilityEvent(timeoutMs: Long): Boolean {
        val latch = CountDownLatch(1)
        eventWaiters.add(latch)
        return try {
            latch.await(timeoutMs.coerceIn(1L, 1_000L), TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        } finally {
            eventWaiters.remove(latch)
        }
    }

    /**
     * Polls [predicate] while waiting on accessibility events until it becomes true,
     * device control disarms, or [timeoutMs] elapses (clamped to 100..10_000 ms).
     *
     * Accessibility event bursts are coalesced with a tiny [MIN_WAIT_RECHECK_INTERVAL_MS]
     * floor between re-evaluations so rapid event storms cannot trigger back-to-back
     * full tree captures while real UI transitions still wake within that floor.
     */
    fun waitForCondition(timeoutMs: Long, predicate: () -> Boolean): Boolean {
        val clamped = timeoutMs.coerceIn(MIN_WAIT_TIMEOUT_MS, MAX_WAIT_TIMEOUT_MS)
        val deadline = SystemClock.elapsedRealtime() + clamped
        var evaluated = false
        var lastEvaluatedAtMs = 0L
        while (true) {
            if (!DeviceControlBridge.isArmed()) return false
            val now = SystemClock.elapsedRealtime()
            if (evaluated) {
                val sinceEvaluation = now - lastEvaluatedAtMs
                if (sinceEvaluation < MIN_WAIT_RECHECK_INTERVAL_MS) {
                    val remaining = deadline - now
                    if (remaining <= 0L) return false
                    try {
                        Thread.sleep(minOf(MIN_WAIT_RECHECK_INTERVAL_MS - sinceEvaluation, remaining))
                    } catch (_: InterruptedException) {
                        Thread.currentThread().interrupt()
                        return false
                    }
                    continue
                }
            }
            if (predicate()) return true
            lastEvaluatedAtMs = SystemClock.elapsedRealtime()
            evaluated = true
            val remaining = deadline - SystemClock.elapsedRealtime()
            if (remaining <= 0L) return false
            awaitAccessibilityEvent(minOf(remaining, WAIT_POLL_FALLBACK_MS))
        }
    }

    /** True when any visible application window belongs to [packageName]. */
    fun hasVisibleWindowPackage(packageName: String): Boolean {
        val trimmed = packageName.trim()
        if (trimmed.isEmpty()) return false
        val candidates = collectVisibleAppWindows()
        return try {
            candidates.any {
                it.summary.packageName.equals(trimmed, ignoreCase = true)
            }
        } finally {
            recycleCandidates(candidates)
        }
    }

    /** Monotonic generation of the current `#N` node cache; bumped on swap or clear. */
    fun currentTreeGeneration(): Long = treeGeneration.get()

    /** Drops every `#N` node reference; called on disarm, new snapshot and disconnect. */
    fun clearNodeCache() {
        nodeCacheLock.writeLock().lock()
        try {
            treeGeneration.incrementAndGet()
            val evicted = nodeCache.values.toList()
            nodeCache = emptyMap()
            recycleEvictedCachedNodes(evicted)
        } finally {
            nodeCacheLock.writeLock().unlock()
        }
    }

    fun cachedNodePackage(nodeId: String): String? {
        nodeCacheLock.readLock().lock()
        try {
            return nodeCache[nodeId]?.packageName
        } finally {
            nodeCacheLock.readLock().unlock()
        }
    }

    fun cachedNodeBounds(nodeId: String): Rect? {
        nodeCacheLock.readLock().lock()
        try {
            return nodeCache[nodeId]?.bounds?.let { Rect(it) }
        } finally {
            nodeCacheLock.readLock().unlock()
        }
    }

    fun cachedNodeIdentity(nodeId: String): CachedNodeIdentity? {
        nodeCacheLock.readLock().lock()
        try {
            val ref = nodeCache[nodeId] ?: return null
            return CachedNodeIdentity(
                treeGeneration = ref.treeGeneration,
                nodeId = ref.id,
                packageName = ref.packageName,
                className = ref.className,
                viewId = ref.viewId,
                bounds = Rect(ref.bounds),
                text = ref.text,
                contentDesc = ref.contentDesc,
            )
        } finally {
            nodeCacheLock.readLock().unlock()
        }
    }

    /**
     * Recycles evicted cached nodes only while the write lock is held (no reader can
     * still be using them). On API 33+ `AccessibilityNodeInfo.recycle()` is a no-op.
     */
    private fun recycleEvictedCachedNodes(refs: Collection<CachedNodeRef>) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) return
        for (ref in refs) {
            recycleQuietly(ref.node)
        }
    }

    // ---------------------------------------------------------------------
    // Read endpoints
    // ---------------------------------------------------------------------

    @JvmOverloads
    fun inspectActiveWindow(
        windowPackage: String? = null,
        customBlocked: Collection<String> = emptyList(),
    ): ActiveWindowSnapshot? {
        val active = resolveTargetWindow(windowPackage, customBlocked)
        val root = active.root ?: return null
        return try {
            buildWindowSnapshot(
                root = root,
                fallbackPackage = "",
                windowTitle = active.windowTitle,
                bounds = active.bounds,
            )
        } finally {
            recycleQuietly(root)
        }
    }

    /** Every visible application window, ordered front-to-back (highest layer first). */
    fun listVisibleAppWindows(): List<VisibleWindowSummary> {
        val candidates = collectVisibleAppWindows()
        return try {
            candidates.map { it.summary }
        } finally {
            recycleCandidates(candidates)
        }
    }

    /**
     * Single-pass status inspection: collects visible application windows once,
     * derives the visible window summaries and the preferred active window snapshot
     * (walking texts only for Settings/SystemUI packages).
     */
    fun inspectStatusWindows(
        customBlocked: Collection<String> = emptyList(),
    ): WindowStatusSnapshot {
        val candidates = collectVisibleAppWindows()
        if (candidates.isEmpty()) {
            val activeCtx = resolveActiveWindow()
            val root = activeCtx.root ?: return WindowStatusSnapshot(null, emptyList())
            val active = try {
                buildWindowSnapshot(
                    root = root,
                    fallbackPackage = "",
                    windowTitle = activeCtx.windowTitle,
                    bounds = activeCtx.bounds,
                )
            } finally {
                recycleQuietly(root)
            }
            return WindowStatusSnapshot(active = active, windows = emptyList())
        }
        return try {
            val summaries = candidates.map { it.summary }
            val metrics = resources.displayMetrics
            val selectedIndex = UiTreeSerializer.selectPreferredWindowIndex(
                windows = summaries,
                requestedPackage = null,
                screenWidth = metrics.widthPixels,
                screenHeight = metrics.heightPixels,
                isPackageBlocked = { pkg ->
                    DeviceControlBridge.gate.checkPackageBlocked(pkg, customBlocked).blocked
                },
            )
            val chosen = candidates.getOrNull(selectedIndex)
            val active = chosen?.let { candidate ->
                buildWindowSnapshot(
                    root = candidate.root,
                    fallbackPackage = candidate.summary.packageName,
                    windowTitle = candidate.summary.title,
                    bounds = boundsFromList(candidate.summary.bounds),
                )
            }
            WindowStatusSnapshot(active = active, windows = summaries)
        } finally {
            recycleCandidates(candidates)
        }
    }

    /** Snapshots of every visible application window for cross-window Tier 3 checks. */
    fun inspectAllVisibleAppWindows(): List<ActiveWindowSnapshot> {
        val candidates = collectVisibleAppWindows()
        if (candidates.isEmpty()) {
            val activeCtx = resolveActiveWindow()
            val root = activeCtx.root ?: return emptyList()
            val snapshot = try {
                buildWindowSnapshot(
                    root = root,
                    fallbackPackage = "",
                    windowTitle = activeCtx.windowTitle,
                    bounds = activeCtx.bounds,
                )
            } finally {
                recycleQuietly(root)
            }
            return listOfNotNull(snapshot)
        }
        val snapshots = ArrayList<ActiveWindowSnapshot>(candidates.size)
        try {
            for (candidate in candidates) {
                val summary = candidate.summary
                val bounds = boundsFromList(summary.bounds)
                val snapshot = buildWindowSnapshot(
                    root = candidate.root,
                    fallbackPackage = summary.packageName,
                    windowTitle = summary.title,
                    bounds = bounds,
                ) ?: ActiveWindowSnapshot(
                    packageName = summary.packageName,
                    windowTitle = summary.title,
                    nodeTexts = emptyList(),
                    viewIds = emptyList(),
                    bounds = bounds,
                    headerTexts = emptyList(),
                    headerViewIds = emptyList(),
                )
                snapshots.add(snapshot)
            }
        } finally {
            recycleCandidates(candidates)
        }
        return snapshots
    }

    /**
     * Single-pass snapshot of the preferred active window plus every visible
     * application window snapshot (used by screenshot pre/post checks).
     */
    fun inspectVisibleWindowsSnapshot(
        customBlocked: Collection<String> = emptyList(),
    ): WindowInspectionSnapshot {
        val candidates = collectVisibleAppWindows()
        if (candidates.isEmpty()) {
            val activeCtx = resolveActiveWindow()
            val root = activeCtx.root ?: return WindowInspectionSnapshot(null, emptyList())
            val snapshot = try {
                buildWindowSnapshot(
                    root = root,
                    fallbackPackage = "",
                    windowTitle = activeCtx.windowTitle,
                    bounds = activeCtx.bounds,
                )
            } finally {
                recycleQuietly(root)
            }
            return WindowInspectionSnapshot(
                active = snapshot,
                windows = listOfNotNull(snapshot),
            )
        }
        return try {
            val summaries = candidates.map { it.summary }
            val metrics = resources.displayMetrics
            val selectedIndex = UiTreeSerializer.selectPreferredWindowIndex(
                windows = summaries,
                requestedPackage = null,
                screenWidth = metrics.widthPixels,
                screenHeight = metrics.heightPixels,
                isPackageBlocked = { pkg ->
                    DeviceControlBridge.gate.checkPackageBlocked(pkg, customBlocked).blocked
                },
            )
            val snapshots = ArrayList<ActiveWindowSnapshot>(candidates.size)
            for (candidate in candidates) {
                val summary = candidate.summary
                val bounds = boundsFromList(summary.bounds)
                val snapshot = buildWindowSnapshot(
                    root = candidate.root,
                    fallbackPackage = summary.packageName,
                    windowTitle = summary.title,
                    bounds = bounds,
                ) ?: ActiveWindowSnapshot(
                    packageName = summary.packageName,
                    windowTitle = summary.title,
                    nodeTexts = emptyList(),
                    viewIds = emptyList(),
                    bounds = bounds,
                    headerTexts = emptyList(),
                    headerViewIds = emptyList(),
                )
                snapshots.add(snapshot)
            }
            WindowInspectionSnapshot(
                active = snapshots.getOrNull(selectedIndex),
                windows = snapshots,
            )
        } finally {
            recycleCandidates(candidates)
        }
    }

    /**
     * Bounds-first inspection: visible windows are filtered by window bounds
     * before fetching `window.root`; non-intersecting windows never touch Binder
     * children and only Settings/SystemUI windows run [collectWindowTexts].
     */
    fun inspectVisibleWindowsIntersecting(
        points: List<Pair<Double, Double>>,
        segment: Pair<Pair<Double, Double>, Pair<Double, Double>>? = null,
    ): List<ActiveWindowSnapshot> {
        if (points.isEmpty() && segment == null) return emptyList()
        val candidates = collectVisibleWindowBounds()
        val snapshots = ArrayList<ActiveWindowSnapshot>()
        for (candidate in candidates) {
            if (!windowIntersectsQuery(candidate.bounds, points, segment)) continue
            val root = try {
                candidate.window.root
            } catch (_: Throwable) {
                null
            } ?: continue
            try {
                val packageName = try {
                    root.packageName?.toString()?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                if (packageName.isEmpty()) continue
                val title = try {
                    candidate.window.title?.toString().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                val snapshot = buildWindowSnapshot(
                    root = root,
                    fallbackPackage = packageName,
                    windowTitle = title,
                    bounds = candidate.bounds,
                ) ?: continue
                snapshots.add(snapshot)
            } finally {
                recycleQuietly(root)
            }
        }
        return snapshots
    }

    @JvmOverloads
    fun capturePrunedUiTree(
        windowPackage: String? = null,
        customBlocked: Collection<String> = emptyList(),
    ): PrunedUiTree? = synchronized(captureLock) {
        capturePrunedUiTreeLocked(windowPackage, customBlocked)
    }

    private fun capturePrunedUiTreeLocked(
        windowPackage: String?,
        customBlocked: Collection<String>,
    ): PrunedUiTree? {
        val active = resolveTargetWindow(windowPackage, customBlocked)
        val root = active.root ?: return null
        val packageName = try {
            root.packageName?.toString()?.trim().orEmpty()
        } catch (_: Throwable) {
            ""
        }
        if (packageName.isEmpty()) {
            recycleQuietly(root)
            return null
        }

        val nodeInfoByKey = HashMap<String, AccessibilityNodeInfo>()
        val scratchBounds = Rect()
        var visited = 0

        fun build(node: AccessibilityNodeInfo, key: String, depth: Int): RawUiNode {
            visited++
            nodeInfoByKey[key] = node
            val visible = safeFlag { node.isVisibleToUser }
            if (!visible) {
                return RawUiNode(
                    visibleToUser = false,
                    nodeKey = key,
                )
            }
            scratchBounds.setEmpty()
            try {
                node.getBoundsInScreen(scratchBounds)
            } catch (_: Throwable) {
                // Keep empty bounds; prune will drop degenerate nodes.
            }
            val boundsArray = intArrayOf(
                scratchBounds.left,
                scratchBounds.top,
                scratchBounds.right,
                scratchBounds.bottom,
            )
            val children: List<RawUiNode> = if (depth < MAX_TREE_DEPTH) {
                val childCount = try {
                    node.childCount
                } catch (_: Throwable) {
                    0
                }
                if (childCount > 0) {
                    val list = ArrayList<RawUiNode>(childCount)
                    for (index in 0 until childCount) {
                        if (visited >= MAX_RAW_NODES) break
                        val child = try {
                            node.getChild(index)
                        } catch (_: Throwable) {
                            null
                        } ?: continue
                        list.add(build(child, "$key.$index", depth + 1))
                    }
                    list
                } else {
                    emptyList()
                }
            } else {
                emptyList()
            }
            return RawUiNode(
                text = safeText { node.text?.toString() },
                contentDesc = safeText { node.contentDescription?.toString() },
                viewId = safeText { node.viewIdResourceName },
                className = safeText { node.className?.toString() },
                bounds = boundsArray,
                visibleToUser = true,
                isPassword = safeFlag { node.isPassword },
                clickable = safeFlag { node.isClickable },
                longClickable = safeFlag { node.isLongClickable },
                editable = safeFlag { node.isEditable },
                scrollable = safeFlag { node.isScrollable },
                checked = safeFlag { node.isChecked },
                focused = safeFlag { node.isFocused },
                enabled = safeFlag { node.isEnabled },
                isHeading = safeFlag { node.isHeading },
                nodeKey = key,
                children = children,
            )
        }

        val rawRoot = try {
            build(root, ROOT_NODE_KEY, 0)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao construir árvore de UI", t)
            clearNodeCache()
            for (info in nodeInfoByKey.values) {
                recycleQuietly(info)
            }
            nodeInfoByKey.clear()
            recycleQuietly(root)
            return null
        }

        val windowBoundsArray = active.bounds?.let { rect ->
            intArrayOf(rect.left, rect.top, rect.right, rect.bottom)
        }
        val headerMeta = if (DeviceControlGate.requiresHeaderInspection(packageName)) {
            UiTreeSerializer.extractHeaderMetadata(rawRoot, windowBoundsArray)
        } else {
            HeaderMetadata(texts = emptyList(), viewIds = emptyList())
        }
        val metrics = resources.displayMetrics
        val tree = UiTreeSerializer.prune(
            root = rawRoot,
            packageName = packageName,
            windowTitle = active.windowTitle,
            screenWidth = metrics.widthPixels,
            screenHeight = metrics.heightPixels,
            maxNodes = UiTreeSerializer.DEFAULT_MAX_NODES,
        ).copy(
            windows = active.windows,
            headerTexts = headerMeta.texts,
            headerViewIds = headerMeta.viewIds,
        )

        val retainedKeys = HashSet<String>()
        val nowElapsed = SystemClock.elapsedRealtime()
        val predictedGeneration = treeGeneration.get() + 1L
        val newCache = HashMap<String, CachedNodeRef>()
        for (pruned in tree.nodes) {
            val info = nodeInfoByKey[pruned.nodeKey] ?: continue
            if (!retainedKeys.add(pruned.nodeKey)) continue
            val b = pruned.bounds
            val rect = if (b.size >= 4) {
                Rect(b[0], b[1], b[2], b[3])
            } else {
                Rect()
            }
            newCache[pruned.id] = CachedNodeRef(
                id = pruned.id,
                node = info,
                packageName = packageName,
                bounds = rect,
                clickable = pruned.clickable,
                longClickable = safeFlag { info.isLongClickable },
                editable = pruned.editable,
                capturedAtElapsedMs = nowElapsed,
                treeGeneration = predictedGeneration,
                className = pruned.className,
                viewId = pruned.viewId,
                text = pruned.text,
                contentDesc = pruned.contentDesc,
            )
        }
        for ((key, info) in nodeInfoByKey) {
            if (!retainedKeys.contains(key)) {
                recycleQuietly(info)
            }
        }

        nodeCacheLock.writeLock().lock()
        try {
            val generation = treeGeneration.incrementAndGet()
            val published = if (generation == predictedGeneration) {
                newCache
            } else {
                HashMap<String, CachedNodeRef>(newCache.size).also { stamped ->
                    for ((key, ref) in newCache) {
                        stamped[key] = ref.copy(treeGeneration = generation)
                    }
                }
            }
            val evicted = nodeCache.values.toList()
            nodeCache = published
            recycleEvictedCachedNodes(evicted)
        } finally {
            nodeCacheLock.writeLock().unlock()
        }
        return tree
    }

    data class ScreenshotCaptureResult(
        val jpegBytes: ByteArray? = null,
        val secureWindow: Boolean = false,
        val intervalTooShort: Boolean = false,
    )

    fun captureScreenshotJpeg(): ByteArray? = captureScreenshotResult().jpegBytes

    fun captureScreenshotResult(): ScreenshotCaptureResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return ScreenshotCaptureResult()
        return captureScreenshotJpegApi30()
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun captureScreenshotJpegApi30(): ScreenshotCaptureResult {
        val latch = CountDownLatch(1)
        val encoded = java.util.concurrent.atomic.AtomicReference<ByteArray?>(null)
        val secureRejected = java.util.concurrent.atomic.AtomicBoolean(false)
        val intervalTooShort = java.util.concurrent.atomic.AtomicBoolean(false)
        return try {
            takeScreenshot(
                Display.DEFAULT_DISPLAY,
                screenshotExecutor,
                object : AccessibilityService.TakeScreenshotCallback {
                    override fun onSuccess(screenshot: AccessibilityService.ScreenshotResult) {
                        var buffer: android.hardware.HardwareBuffer? = null
                        try {
                            buffer = screenshot.hardwareBuffer
                            val colorSpace = screenshot.colorSpace
                            val hardwareBitmap = buffer?.let { Bitmap.wrapHardwareBuffer(it, colorSpace) }
                            if (hardwareBitmap != null) {
                                try {
                                    val softwareBitmap = hardwareBitmap.copy(Bitmap.Config.ARGB_8888, false)
                                    if (softwareBitmap != null) {
                                        try {
                                            encoded.set(encodeScreenshotJpeg(softwareBitmap))
                                        } finally {
                                            softwareBitmap.recycle()
                                        }
                                    }
                                } finally {
                                    hardwareBitmap.recycle()
                                }
                            }
                        } catch (t: Throwable) {
                            Log.w(TAG, "Falha ao processar screenshot", t)
                        } finally {
                            try {
                                buffer?.close()
                            } catch (_: Throwable) {
                                // HardwareBuffer already closed.
                            }
                            latch.countDown()
                        }
                    }

                    override fun onFailure(errorCode: Int) {
                        Log.w(TAG, "takeScreenshot falhou (código $errorCode)")
                        val secureWindowErrorCode =
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                                AccessibilityService.ERROR_TAKE_SCREENSHOT_SECURE_WINDOW
                            } else {
                                ERROR_TAKE_SCREENSHOT_SECURE_WINDOW_CODE
                            }
                        if (errorCode == secureWindowErrorCode) {
                            secureRejected.set(true)
                        } else if (errorCode == ERROR_TAKE_SCREENSHOT_INTERVAL_TIME_SHORT) {
                            Log.w(TAG, "takeScreenshot rejeitado: intervalo mínimo entre capturas")
                            intervalTooShort.set(true)
                        }
                        latch.countDown()
                    }
                },
            )
            val completed = try {
                latch.await(SCREENSHOT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
            if (completed) {
                ScreenshotCaptureResult(
                    jpegBytes = encoded.get(),
                    secureWindow = secureRejected.get(),
                    intervalTooShort = intervalTooShort.get(),
                )
            } else {
                ScreenshotCaptureResult()
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao solicitar screenshot", t)
            ScreenshotCaptureResult()
        }
    }

    private fun encodeScreenshotJpeg(source: Bitmap): ByteArray? {
        val scaled = if (source.width > SCREENSHOT_MAX_WIDTH) {
            val ratio = SCREENSHOT_MAX_WIDTH.toFloat() / source.width.toFloat()
            val targetHeight = (source.height * ratio).roundToInt().coerceAtLeast(1)
            Bitmap.createScaledBitmap(source, SCREENSHOT_MAX_WIDTH, targetHeight, true)
        } else {
            source
        }
        try {
            val out = ByteArrayOutputStream(SCREENSHOT_OUTPUT_BUFFER_BYTES)
            if (!scaled.compress(Bitmap.CompressFormat.JPEG, SCREENSHOT_JPEG_QUALITY, out)) {
                return null
            }
            return out.toByteArray()
        } finally {
            if (scaled !== source) {
                scaled.recycle()
            }
        }
    }

    // ---------------------------------------------------------------------
    // Action endpoints
    // ---------------------------------------------------------------------

    @JvmOverloads
    fun clickNodeOrPoint(
        nodeId: String?,
        x: Float?,
        y: Float?,
        longClick: Boolean = false,
        allowCoordinateFallback: Boolean = true,
        expectedGeneration: Long? = null,
    ): Boolean {
        if (nodeId != null) {
            var fallbackBounds: Rect? = null
            var actionSucceeded = false
            nodeCacheLock.readLock().lock()
            try {
                val ref = nodeCache[nodeId] ?: return false
                if (expectedGeneration != null && ref.treeGeneration != expectedGeneration) {
                    return false
                }
                if (ref.editable) {
                    suppressSoftKeyboard()
                }
                try {
                    actionSucceeded = performClickOnCachedNode(ref, longClick)
                    if (!actionSucceeded &&
                        allowCoordinateFallback &&
                        ref.bounds.width() > 0 &&
                        ref.bounds.height() > 0
                    ) {
                        fallbackBounds = Rect(ref.bounds)
                    }
                } finally {
                    if (ref.editable) {
                        mainHandler.postDelayed(restoreImeRunnable, IME_RESTORE_AFTER_EDITABLE_CLICK_MS)
                    }
                }
            } finally {
                nodeCacheLock.readLock().unlock()
            }
            if (actionSucceeded) return true
            val bounds = fallbackBounds ?: return false
            return dispatchTap(bounds.exactCenterX(), bounds.exactCenterY(), longClick)
        }
        if (x == null || y == null) return false
        if (!allowCoordinateFallback) return false
        return dispatchTap(x, y, longClick)
    }

    /**
     * Walks from the cached node up to [MAX_CLICK_ANCESTOR_DEPTH] ancestors performing
     * the click action. Must be called while holding `nodeCacheLock`'s read lock so the
     * cached node cannot be recycled mid-action.
     */
    private fun performClickOnCachedNode(
        ref: CachedNodeRef,
        longClick: Boolean,
    ): Boolean {
        val primary = if (longClick) {
            AccessibilityNodeInfo.ACTION_LONG_CLICK
        } else {
            AccessibilityNodeInfo.ACTION_CLICK
        }
        var current: AccessibilityNodeInfo? = ref.node
        var depth = 0
        try {
            while (current != null && depth < MAX_CLICK_ANCESTOR_DEPTH) {
                val node = current
                val acted = try {
                    node.isEnabled && node.performAction(primary)
                } catch (_: Throwable) {
                    false
                }
                if (acted) return true
                val parent = try {
                    node.parent
                } catch (_: Throwable) {
                    null
                }
                if (node !== ref.node) {
                    recycleQuietly(node)
                }
                current = parent
                depth++
            }
        } finally {
            val leftover = current
            if (leftover != null && leftover !== ref.node) {
                recycleQuietly(leftover)
            }
        }
        return false
    }

    /**
     * Performs an accessibility scroll action (zero focus steal, zero touch injection).
     *
     * When [nodeId] is provided walks from the cached node up to
     * [MAX_CLICK_ANCESTOR_DEPTH] ancestors; otherwise BFS-walks the target window
     * root up to [MAX_INSPECT_NODES] nodes and scrolls the largest visible enabled
     * scrollable node. Every fetched [AccessibilityNodeInfo] is recycled; cached
     * nodes are never recycled.
     */
    fun performAccessibilityScroll(
        direction: String,
        nodeId: String? = null,
        windowPackage: String? = null,
        customBlocked: Collection<String> = emptyList(),
    ): Boolean {
        val scrollAction = when (direction.trim().lowercase(Locale.US)) {
            "forward", "up", "left" -> AccessibilityNodeInfo.ACTION_SCROLL_FORWARD
            "backward", "down", "right" -> AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD
            else -> return false
        }
        if (nodeId != null) {
            nodeCacheLock.readLock().lock()
            try {
                val ref = nodeCache[nodeId] ?: return false
                var current: AccessibilityNodeInfo? = ref.node
                var depth = 0
                try {
                    while (current != null && depth < MAX_CLICK_ANCESTOR_DEPTH) {
                        val node = current
                        if (supportsAccessibilityScroll(node, scrollAction)) {
                            val performed = try {
                                node.performAction(scrollAction)
                            } catch (_: Throwable) {
                                false
                            }
                            if (performed) return true
                        }
                        val parent = try {
                            node.parent
                        } catch (_: Throwable) {
                            null
                        }
                        if (node !== ref.node) {
                            recycleQuietly(node)
                        }
                        current = parent
                        depth++
                    }
                    return false
                } finally {
                    val leftover = current
                    if (leftover != null && leftover !== ref.node) {
                        recycleQuietly(leftover)
                    }
                }
            } finally {
                nodeCacheLock.readLock().unlock()
            }
        }
        val active = resolveTargetWindow(windowPackage, customBlocked)
        val root = active.root ?: return false
        val fetched = ArrayList<AccessibilityNodeInfo>()
        return try {
            fetched.add(root)
            val queue = ArrayDeque<AccessibilityNodeInfo>()
            queue.add(root)
            var visited = 0
            var bestNode: AccessibilityNodeInfo? = null
            var bestArea = -1L
            while (queue.isNotEmpty() && visited < MAX_INSPECT_NODES) {
                val node = queue.removeFirst()
                visited++
                val visible = safeFlag { node.isVisibleToUser }
                if (visible && supportsAccessibilityScroll(node, scrollAction)) {
                    val rect = Rect()
                    try {
                        node.getBoundsInScreen(rect)
                    } catch (_: Throwable) {
                        rect.setEmpty()
                    }
                    val width = rect.width().coerceAtLeast(0).toLong()
                    val height = rect.height().coerceAtLeast(0).toLong()
                    val area = width * height
                    if (bestNode == null || area > bestArea) {
                        bestNode = node
                        bestArea = area
                    }
                }
                if (visited < MAX_INSPECT_NODES) {
                    val childCount = try {
                        node.childCount
                    } catch (_: Throwable) {
                        0
                    }
                    for (index in 0 until childCount) {
                        if (queue.size + visited >= MAX_INSPECT_NODES) break
                        val child = try {
                            node.getChild(index)
                        } catch (_: Throwable) {
                            null
                        } ?: continue
                        fetched.add(child)
                        queue.add(child)
                    }
                }
            }
            val target = bestNode ?: return false
            try {
                target.performAction(scrollAction)
            } catch (_: Throwable) {
                false
            }
        } finally {
            for (node in fetched) {
                recycleQuietly(node)
            }
        }
    }

    private fun supportsAccessibilityScroll(
        node: AccessibilityNodeInfo,
        scrollAction: Int,
    ): Boolean {
        val enabled = safeFlag { node.isEnabled }
        if (!enabled) return false
        if (safeFlag { node.isScrollable }) return true
        return try {
            node.actionList.any { it.id == scrollAction }
        } catch (_: Throwable) {
            false
        }
    }

    private fun dispatchTap(x: Float, y: Float, longClick: Boolean): Boolean {
        val path = Path().apply { moveTo(x, y) }
        val duration = if (longClick) LONG_PRESS_DURATION_MS else TAP_DURATION_MS
        val gesture = GestureDescription.Builder()
            .addStroke(GestureDescription.StrokeDescription(path, 0L, duration))
            .build()
        return dispatchGestureSync(gesture)
    }

    @JvmOverloads
    fun typeText(
        nodeId: String?,
        text: String,
        clear: Boolean = false,
        windowPackage: String? = null,
        expectedGeneration: Long? = null,
    ): Boolean {
        if (nodeId != null) {
            nodeCacheLock.readLock().lock()
            try {
                val ref = nodeCache[nodeId] ?: return false
                if (expectedGeneration != null && ref.treeGeneration != expectedGeneration) {
                    return false
                }
                val target = findEditableNode(ref.node, recycleStartIfSkipped = false) ?: return false
                return applyTypeText(
                    target = target,
                    cachedNode = ref.node,
                    text = text,
                    clear = clear,
                )
            } finally {
                nodeCacheLock.readLock().unlock()
            }
        }
        if (expectedGeneration != null && treeGeneration.get() != expectedGeneration) {
            return false
        }
        val target = findFocusedEditableNode(windowPackage) ?: return false
        return applyTypeText(
            target = target,
            cachedNode = null,
            text = text,
            clear = clear,
        )
    }

    private fun applyTypeText(
        target: AccessibilityNodeInfo,
        cachedNode: AccessibilityNodeInfo?,
        text: String,
        clear: Boolean,
    ): Boolean {
        val ownsTarget = target !== cachedNode
        suppressSoftKeyboard()
        try {
            val existing = if (clear) {
                ""
            } else if (isShowingHintTextCompat(target)) {
                // Placeholder text is not user content; never concatenate it onto typed text.
                ""
            } else {
                try {
                    target.text?.toString().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
            }
            val payload = existing + text
            val args = Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, payload)
            }
            var applied = try {
                target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
            } catch (_: Throwable) {
                false
            }
            if (!applied) {
                try {
                    if (!target.isFocused) {
                        target.performAction(AccessibilityNodeInfo.ACTION_FOCUS)
                    }
                } catch (_: Throwable) {
                    // Focus is best-effort; ACTION_SET_TEXT may still succeed.
                }
                applied = try {
                    target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
                } catch (_: Throwable) {
                    false
                }
            }
            return applied
        } finally {
            restoreSoftKeyboard()
            if (ownsTarget) {
                recycleQuietly(target)
            }
        }
    }

    private fun isShowingHintTextCompat(node: AccessibilityNodeInfo): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return false
        return try {
            node.isShowingHintText
        } catch (_: Throwable) {
            false
        }
    }

    fun swipe(x1: Float, y1: Float, x2: Float, y2: Float, durationMs: Long): Boolean {
        val safeDuration = durationMs.coerceIn(MIN_SWIPE_DURATION_MS, MAX_SWIPE_DURATION_MS)
        val path = Path().apply {
            moveTo(x1, y1)
            lineTo(x2, y2)
        }
        val gesture = GestureDescription.Builder()
            .addStroke(GestureDescription.StrokeDescription(path, 0L, safeDuration))
            .build()
        return dispatchGestureSync(gesture)
    }

    fun performKey(key: String): Boolean {
        val normalized = key.trim().lowercase(Locale.US)
            .replace('-', '_')
            .replace(' ', '_')
        return when (normalized) {
            "back" -> performGlobalActionSync(GLOBAL_ACTION_BACK)
            "home" -> performGlobalActionSync(GLOBAL_ACTION_HOME)
            "recents", "recent", "overview", "app_switcher" ->
                performGlobalActionSync(GLOBAL_ACTION_RECENTS)
            "notifications", "notification_shade", "shade" ->
                performGlobalActionSync(GLOBAL_ACTION_NOTIFICATIONS)
            "quick_settings", "quicksettings", "qs" ->
                performGlobalActionSync(GLOBAL_ACTION_QUICK_SETTINGS)
            "power", "power_menu", "power_dialog" ->
                performGlobalActionSync(GLOBAL_ACTION_POWER_DIALOG)
            "lock", "lock_screen" -> performGlobalActionSync(GLOBAL_ACTION_LOCK_SCREEN)
            "screenshot" -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                performGlobalActionSync(GLOBAL_ACTION_TAKE_SCREENSHOT)
            } else {
                false
            }
            "enter", "ime_enter", "return" -> performEnterKey()
            "delete", "del", "backspace" -> performBackspaceKey()
            "volume_up" -> adjustVolume(AudioManager.ADJUST_RAISE)
            "volume_down" -> adjustVolume(AudioManager.ADJUST_LOWER)
            "volume_mute", "mute" -> adjustVolume(AudioManager.ADJUST_MUTE)
            "volume_unmute", "unmute" -> adjustVolume(AudioManager.ADJUST_UNMUTE)
            "media_play_pause", "play_pause", "playpause" ->
                dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE)
            "media_play", "play" -> dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PLAY)
            "media_pause", "pause" -> dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PAUSE)
            "media_next", "next" -> dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_NEXT)
            "media_previous", "previous", "prev" -> dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_PREVIOUS)
            "media_stop", "stop" -> dispatchMediaKey(KeyEvent.KEYCODE_MEDIA_STOP)
            else -> false
        }
    }

    private fun performEnterKey(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return false
        val target = findFocusedEditableNode() ?: return false
        return try {
            target.performAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_IME_ENTER.id)
        } catch (_: Throwable) {
            false
        } finally {
            recycleQuietly(target)
        }
    }

    private fun performBackspaceKey(): Boolean {
        val target = findFocusedEditableNode() ?: return false
        try {
            if (isShowingHintTextCompat(target)) return true
            val current = try {
                target.text?.toString().orEmpty()
            } catch (_: Throwable) {
                ""
            }
            if (current.isEmpty()) return false
            val updated = try {
                val cutIndex = current.offsetByCodePoints(current.length, -1)
                current.substring(0, cutIndex)
            } catch (_: Throwable) {
                current.dropLast(1)
            }
            val args = Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, updated)
            }
            return try {
                target.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
            } catch (_: Throwable) {
                false
            }
        } finally {
            recycleQuietly(target)
        }
    }

    private fun adjustVolume(adjustment: Int): Boolean {
        val audioManager = getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return false
        return try {
            audioManager.adjustStreamVolume(AudioManager.STREAM_MUSIC, adjustment, AudioManager.FLAG_SHOW_UI)
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun setMediaVolumePercent(level: Int): Boolean {
        val audioManager = getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return false
        return try {
            val max = audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
            if (max <= 0) return false
            val clamped = level.coerceIn(0, 100)
            val target = ((max * clamped) / 100.0).roundToInt().coerceIn(0, max)
            audioManager.setStreamVolume(AudioManager.STREAM_MUSIC, target, AudioManager.FLAG_SHOW_UI)
            true
        } catch (_: Throwable) {
            false
        }
    }

    private fun dispatchMediaKey(keyCode: Int): Boolean {
        val audioManager = getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return false
        return try {
            audioManager.dispatchMediaKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, keyCode))
            audioManager.dispatchMediaKeyEvent(KeyEvent(KeyEvent.ACTION_UP, keyCode))
            true
        } catch (_: Throwable) {
            false
        }
    }

    // ---------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------

    private data class WindowCandidate(
        val window: AccessibilityWindowInfo,
        val root: AccessibilityNodeInfo,
        val layer: Int,
        val order: Int,
        val summary: VisibleWindowSummary,
    )

    private data class WindowBoundsCandidate(
        val window: AccessibilityWindowInfo,
        val bounds: Rect,
        val layer: Int,
        val order: Int,
    )

    private data class InspectEntry(
        val node: AccessibilityNodeInfo,
        val inHeaderContainer: Boolean,
        val inScrollableList: Boolean,
    )

    private data class ActiveWindowContext(
        val root: AccessibilityNodeInfo?,
        val windowTitle: String,
        val bounds: Rect? = null,
        val windows: List<VisibleWindowSummary> = emptyList(),
        val requestedWindowMissing: Boolean = false,
    )

    private fun recycleCandidates(
        candidates: List<WindowCandidate>,
        except: WindowCandidate? = null,
    ) {
        for (candidate in candidates) {
            if (candidate !== except) {
                recycleQuietly(candidate.root)
            }
        }
    }

    private fun collectVisibleWindowBounds(): List<WindowBoundsCandidate> {
        val rawWindows = try {
            this.windows
        } catch (_: Throwable) {
            null
        } ?: return emptyList()
        val candidates = ArrayList<WindowBoundsCandidate>(rawWindows.size)
        for (window in rawWindows) {
            if (window == null) continue
            val type = try {
                window.type
            } catch (_: Throwable) {
                -1
            }
            if (type != AccessibilityWindowInfo.TYPE_APPLICATION) continue
            val rect = Rect()
            try {
                window.getBoundsInScreen(rect)
            } catch (_: Throwable) {
                continue
            }
            if (rect.width() <= 0 || rect.height() <= 0) continue
            val layer = try {
                window.layer
            } catch (_: Throwable) {
                0
            }
            candidates.add(
                WindowBoundsCandidate(
                    window = window,
                    bounds = rect,
                    layer = layer,
                    order = candidates.size,
                ),
            )
        }
        candidates.sortWith(
            compareByDescending<WindowBoundsCandidate> { it.layer }.thenBy { it.order },
        )
        return candidates
    }

    private fun collectVisibleAppWindows(): List<WindowCandidate> {
        val rawWindows = try {
            this.windows
        } catch (_: Throwable) {
            null
        } ?: return emptyList()
        val candidates = ArrayList<WindowCandidate>(rawWindows.size)
        try {
            for (window in rawWindows) {
                if (window == null) continue
                val type = try {
                    window.type
                } catch (_: Throwable) {
                    -1
                }
                if (type != AccessibilityWindowInfo.TYPE_APPLICATION) continue
                val rect = Rect()
                try {
                    window.getBoundsInScreen(rect)
                } catch (_: Throwable) {
                    continue
                }
                if (rect.width() <= 0 || rect.height() <= 0) continue
                val root = try {
                    window.root
                } catch (_: Throwable) {
                    null
                } ?: continue
                val packageName = try {
                    root.packageName?.toString()?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                if (packageName.isEmpty()) {
                    recycleQuietly(root)
                    continue
                }
                val title = try {
                    window.title?.toString().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                val focused = safeFlag { window.isFocused }
                val active = safeFlag { window.isActive }
                val layer = try {
                    window.layer
                } catch (_: Throwable) {
                    0
                }
                candidates.add(
                    WindowCandidate(
                        window = window,
                        root = root,
                        layer = layer,
                        order = candidates.size,
                        summary = VisibleWindowSummary(
                            packageName = packageName,
                            bounds = listOf(rect.left, rect.top, rect.right, rect.bottom),
                            focused = focused,
                            active = active,
                            title = title,
                        ),
                    ),
                )
            }
            candidates.sortWith(
                compareByDescending<WindowCandidate> { it.layer }.thenBy { it.order },
            )
        } catch (t: Throwable) {
            recycleCandidates(candidates)
            throw t
        }
        return candidates
    }

    private fun resolveTargetWindow(
        windowPackage: String? = null,
        customBlocked: Collection<String> = emptyList(),
    ): ActiveWindowContext {
        val requested = windowPackage?.trim().orEmpty()
        val candidates = collectVisibleAppWindows()
        var transferred: WindowCandidate? = null
        try {
            val summaries = candidates.map { it.summary }
            if (summaries.isNotEmpty()) {
                val metrics = resources.displayMetrics
                val selectedIndex = UiTreeSerializer.selectPreferredWindowIndex(
                    windows = summaries,
                    requestedPackage = requested.takeIf { it.isNotEmpty() },
                    screenWidth = metrics.widthPixels,
                    screenHeight = metrics.heightPixels,
                    isPackageBlocked = { pkg ->
                        DeviceControlBridge.gate.checkPackageBlocked(pkg, customBlocked).blocked
                    },
                )
                if (selectedIndex >= 0) {
                    val chosen = candidates.getOrNull(selectedIndex)
                    if (chosen != null) {
                        transferred = chosen
                        return ActiveWindowContext(
                            root = chosen.root,
                            windowTitle = chosen.summary.title,
                            bounds = boundsFromList(chosen.summary.bounds),
                            windows = summaries,
                        )
                    }
                }
                if (requested.isNotEmpty()) {
                    return ActiveWindowContext(
                        root = null,
                        windowTitle = "",
                        bounds = null,
                        windows = summaries,
                        requestedWindowMissing = true,
                    )
                }
            } else if (requested.isNotEmpty()) {
                return ActiveWindowContext(
                    root = null,
                    windowTitle = "",
                    bounds = null,
                    windows = summaries,
                    requestedWindowMissing = true,
                )
            }
            val active = resolveActiveWindow()
            return ActiveWindowContext(
                root = active.root,
                windowTitle = active.windowTitle,
                bounds = active.bounds,
                windows = summaries,
            )
        } finally {
            recycleCandidates(candidates, except = transferred)
        }
    }

    private fun buildWindowSnapshot(
        root: AccessibilityNodeInfo,
        fallbackPackage: String,
        windowTitle: String,
        bounds: Rect?,
    ): ActiveWindowSnapshot? {
        val packageName = try {
            root.packageName?.toString()?.trim().orEmpty()
        } catch (_: Throwable) {
            ""
        }.ifEmpty { fallbackPackage.trim() }
        if (packageName.isEmpty()) return null
        val snapshotBounds = bounds?.let { Rect(it) } ?: Rect().also { rect ->
            try {
                root.getBoundsInScreen(rect)
            } catch (_: Throwable) {
                // Bounds remain the degenerate empty rect.
            }
        }
        val texts: List<String>
        val viewIds: List<String>
        val headerTexts: List<String>
        val headerViewIds: List<String>
        if (DeviceControlGate.requiresContentInspection(packageName)) {
            val textList = ArrayList<String>()
            val viewIdList = ArrayList<String>()
            val headerTextList = ArrayList<String>()
            val headerViewIdList = ArrayList<String>()
            collectWindowTexts(root, textList, viewIdList, headerTextList, headerViewIdList)
            texts = textList
            viewIds = viewIdList
            headerTexts = headerTextList
            headerViewIds = headerViewIdList
        } else {
            texts = emptyList()
            viewIds = emptyList()
            headerTexts = emptyList()
            headerViewIds = emptyList()
        }
        return ActiveWindowSnapshot(
            packageName = packageName,
            windowTitle = windowTitle,
            nodeTexts = texts,
            viewIds = viewIds,
            bounds = snapshotBounds,
            headerTexts = headerTexts,
            headerViewIds = headerViewIds,
        )
    }

    private fun windowIntersectsQuery(
        bounds: Rect,
        points: List<Pair<Double, Double>>,
        segment: Pair<Pair<Double, Double>, Pair<Double, Double>>?,
    ): Boolean {
        for ((x, y) in points) {
            if (!x.isFinite() || !y.isFinite()) continue
            if (bounds.contains(x.toInt(), y.toInt())) return true
        }
        if (segment != null) {
            val (start, end) = segment
            if (segmentIntersectsRect(
                    start.first,
                    start.second,
                    end.first,
                    end.second,
                    bounds,
                )
            ) {
                return true
            }
        }
        return false
    }

    private fun segmentIntersectsRect(
        x1: Double,
        y1: Double,
        x2: Double,
        y2: Double,
        rect: Rect,
    ): Boolean {
        if (!x1.isFinite() || !y1.isFinite() || !x2.isFinite() || !y2.isFinite()) return false
        val minX = rect.left.toDouble()
        val maxX = rect.right.toDouble()
        val minY = rect.top.toDouble()
        val maxY = rect.bottom.toDouble()
        if (maxX < minX || maxY < minY) return false
        if (maxOf(x1, x2) < minX || minOf(x1, x2) > maxX) return false
        if (maxOf(y1, y2) < minY || minOf(y1, y2) > maxY) return false
        val dx = x2 - x1
        val dy = y2 - y1
        if (dx == 0.0 && dy == 0.0) {
            return x1 >= minX && x1 <= maxX && y1 >= minY && y1 <= maxY
        }
        var t0 = 0.0
        var t1 = 1.0
        fun clip(p: Double, q: Double): Boolean {
            if (p == 0.0) return q >= 0.0
            val r = q / p
            if (p < 0.0) {
                if (r > t1) return false
                if (r > t0) t0 = r
            } else {
                if (r < t0) return false
                if (r < t1) t1 = r
            }
            return true
        }
        return clip(-dx, x1 - minX) &&
            clip(dx, maxX - x1) &&
            clip(-dy, y1 - minY) &&
            clip(dy, maxY - y1)
    }

    private fun boundsFromList(bounds: List<Int>): Rect? {
        if (bounds.size < 4) return null
        return Rect(bounds[0], bounds[1], bounds[2], bounds[3])
    }

    private fun resolveActiveWindow(): ActiveWindowContext {
        var root: AccessibilityNodeInfo? = null
        var title = ""
        var bounds: Rect? = null
        try {
            val windowList = windows
            val activeWindow = windowList?.firstOrNull { it.isActive }
                ?: windowList?.firstOrNull { it.isFocused }
            title = activeWindow?.title?.toString().orEmpty()
            if (activeWindow != null) {
                val rect = Rect()
                try {
                    activeWindow.getBoundsInScreen(rect)
                    if (rect.width() > 0 && rect.height() > 0) bounds = rect
                } catch (_: Throwable) {
                    // Window bounds unavailable.
                }
            }
            root = rootInActiveWindow
            if (root == null && activeWindow != null) {
                root = try {
                    activeWindow.root
                } catch (_: Throwable) {
                    null
                }
            }
        } catch (_: Throwable) {
            root = null
        }
        return ActiveWindowContext(root = root, windowTitle = title, bounds = bounds)
    }

    private fun collectWindowTexts(
        root: AccessibilityNodeInfo,
        outTexts: MutableList<String>,
        outViewIds: MutableList<String>,
        outHeaderTexts: MutableList<String>,
        outHeaderViewIds: MutableList<String>,
    ) {
        val windowRect = Rect()
        try {
            root.getBoundsInScreen(windowRect)
        } catch (_: Throwable) {
            windowRect.setEmpty()
        }
        val metrics = resources.displayMetrics
        val hasWindowBounds = windowRect.width() > 0 && windowRect.height() > 0
        val windowTop = if (hasWindowBounds) windowRect.top else 0
        val headerLimitY = if (hasWindowBounds) {
            windowTop +
                (windowRect.height() * DeviceControlGate.HEADER_REGION_MAX_RATIO).toInt()
        } else {
            (metrics.heightPixels.coerceAtLeast(1) * DeviceControlGate.HEADER_REGION_MAX_RATIO).toInt()
        }
        val queue = ArrayDeque<InspectEntry>()
        queue.add(InspectEntry(root, inHeaderContainer = false, inScrollableList = false))
        var visited = 0
        while (queue.isNotEmpty() && visited < MAX_INSPECT_NODES) {
            val entry = queue.removeFirst()
            val node = entry.node
            visited++
            try {
                val text = try {
                    node.text?.toString()?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                val desc = try {
                    node.contentDescription?.toString()?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                if (text.isNotEmpty() && outTexts.size < MAX_INSPECT_STRINGS) outTexts.add(text)
                if (desc.isNotEmpty() && outTexts.size < MAX_INSPECT_STRINGS) outTexts.add(desc)
                val viewId = try {
                    node.viewIdResourceName?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }
                if (viewId.isNotEmpty() && outViewIds.size < MAX_INSPECT_STRINGS) outViewIds.add(viewId)
                val className = try {
                    node.className?.toString()
                } catch (_: Throwable) {
                    null
                }
                val nextInHeaderContainer =
                    entry.inHeaderContainer || DeviceControlGate.isHeaderContainerClass(className)
                val nextInScrollableList = if (nextInHeaderContainer) {
                    false
                } else {
                    entry.inScrollableList || DeviceControlGate.isScrollableListClass(className)
                }
                val viewIdIsHeader = viewId.isNotEmpty() && DeviceControlGate.isHeaderViewId(viewId)
                val rect = Rect()
                try {
                    node.getBoundsInScreen(rect)
                } catch (_: Throwable) {
                    rect.setEmpty()
                }
                val inTopRegion = rect.width() > 0 && rect.height() > 0 &&
                    rect.top >= windowTop &&
                    rect.bottom <= headerLimitY
                val heading = safeFlag { node.isHeading }
                val visible = safeFlag { node.isVisibleToUser }
                val isHeaderNode = visible && (
                    nextInHeaderContainer ||
                        viewIdIsHeader ||
                        (
                            !nextInScrollableList && inTopRegion &&
                                (heading || text.isNotEmpty() || desc.isNotEmpty())
                            )
                    )
                if (isHeaderNode) {
                    if (text.isNotEmpty() && outHeaderTexts.size < MAX_INSPECT_STRINGS) {
                        outHeaderTexts.add(text)
                    }
                    if (desc.isNotEmpty() && outHeaderTexts.size < MAX_INSPECT_STRINGS) {
                        outHeaderTexts.add(desc)
                    }
                    if (viewId.isNotEmpty() && outHeaderViewIds.size < MAX_INSPECT_STRINGS) {
                        outHeaderViewIds.add(viewId)
                    }
                }
                if (visited < MAX_INSPECT_NODES) {
                    val childCount = try {
                        node.childCount
                    } catch (_: Throwable) {
                        0
                    }
                    for (index in 0 until childCount) {
                        if (queue.size + visited >= MAX_INSPECT_NODES) break
                        val child = try {
                            node.getChild(index)
                        } catch (_: Throwable) {
                            null
                        }
                        if (child != null) {
                            queue.add(
                                InspectEntry(
                                    node = child,
                                    inHeaderContainer = nextInHeaderContainer,
                                    inScrollableList = nextInScrollableList,
                                ),
                            )
                        }
                    }
                }
            } catch (_: Throwable) {
                // Stale node: skip it.
            } finally {
                if (node !== root) recycleQuietly(node)
            }
        }
        while (queue.isNotEmpty()) {
            val pending = queue.removeFirst()
            if (pending.node !== root) recycleQuietly(pending.node)
        }
    }

    private fun findFocusedEditableNode(windowPackage: String? = null): AccessibilityNodeInfo? {
        val requested = windowPackage?.trim().orEmpty()
        val active = resolveTargetWindow(requested.takeIf { it.isNotEmpty() })
        val root = active.root
        if (root != null) {
            val focused = try {
                root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                    ?: root.findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY)
            } catch (_: Throwable) {
                null
            }
            val start = focused ?: root
            val target = try {
                findEditableNode(start, recycleStartIfSkipped = false)
            } catch (_: Throwable) {
                null
            }
            if (target != null) {
                if (target !== start) recycleQuietly(start)
                if (target !== root && start !== root) recycleQuietly(root)
                return target
            }
            recycleQuietly(start)
            if (start !== root) recycleQuietly(root)
            if (requested.isNotEmpty()) return null
        } else if (requested.isNotEmpty()) {
            return null
        }
        val fallbackRoot = try {
            rootInActiveWindow
        } catch (_: Throwable) {
            null
        } ?: return null
        val focused = try {
            fallbackRoot.findFocus(AccessibilityNodeInfo.FOCUS_INPUT)
                ?: fallbackRoot.findFocus(AccessibilityNodeInfo.FOCUS_ACCESSIBILITY)
        } catch (_: Throwable) {
            null
        }
        val start = focused ?: fallbackRoot
        val target = try {
            findEditableNode(start, recycleStartIfSkipped = false)
        } catch (_: Throwable) {
            null
        }
        if (target != null) {
            if (target !== start) recycleQuietly(start)
            if (target !== fallbackRoot && start !== fallbackRoot) recycleQuietly(fallbackRoot)
            return target
        }
        recycleQuietly(start)
        if (start !== fallbackRoot) recycleQuietly(fallbackRoot)
        return null
    }

    /**
     * Walks from [start] up to [MAX_EDITABLE_ANCESTOR_DEPTH] ancestors looking for
     * an editable node. Returns a node whose ownership transfers to the caller;
     * every skipped node fetched while walking is recycled, except [start] itself
     * when [recycleStartIfSkipped] is false (cached nodes are never recycled).
     */
    private fun findEditableNode(
        start: AccessibilityNodeInfo,
        recycleStartIfSkipped: Boolean,
    ): AccessibilityNodeInfo? {
        var current: AccessibilityNodeInfo? = start
        var depth = 0
        try {
            while (current != null && depth < MAX_EDITABLE_ANCESTOR_DEPTH) {
                val node = current
                val supportsText = try {
                    node.isEditable ||
                        node.actionList.any { it.id == AccessibilityNodeInfo.ACTION_SET_TEXT }
                } catch (_: Throwable) {
                    false
                }
                if (supportsText) {
                    current = null
                    return node
                }
                val parent = try {
                    node.parent
                } catch (_: Throwable) {
                    null
                }
                if (node !== start || recycleStartIfSkipped) {
                    recycleQuietly(node)
                }
                current = parent
                depth++
            }
            return null
        } finally {
            val leftover = current
            if (leftover != null && (leftover !== start || recycleStartIfSkipped)) {
                recycleQuietly(leftover)
            }
        }
    }

    private fun dispatchGestureSync(
        gesture: GestureDescription,
        timeoutMs: Long = GESTURE_TIMEOUT_MS,
    ): Boolean {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return try {
                dispatchGesture(gesture, null, null)
            } catch (_: Throwable) {
                false
            }
        }
        val latch = CountDownLatch(1)
        val success = AtomicBoolean(false)
        val callback = object : AccessibilityService.GestureResultCallback() {
            override fun onCompleted(gestureDescription: GestureDescription?) {
                success.set(true)
                latch.countDown()
            }

            override fun onCancelled(gestureDescription: GestureDescription?) {
                success.set(false)
                latch.countDown()
            }
        }
        val posted = mainHandler.post {
            try {
                if (!dispatchGesture(gesture, callback, null)) {
                    latch.countDown()
                }
            } catch (_: Throwable) {
                latch.countDown()
            }
        }
        if (!posted) return false
        return try {
            latch.await(timeoutMs, TimeUnit.MILLISECONDS) && success.get()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }

    private fun performGlobalActionSync(action: Int): Boolean {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            return try {
                performGlobalAction(action)
            } catch (_: Throwable) {
                false
            }
        }
        val latch = CountDownLatch(1)
        val success = AtomicBoolean(false)
        val posted = mainHandler.post {
            try {
                success.set(performGlobalAction(action))
            } catch (_: Throwable) {
                success.set(false)
            } finally {
                latch.countDown()
            }
        }
        if (!posted) return false
        return try {
            latch.await(GLOBAL_ACTION_TIMEOUT_MS, TimeUnit.MILLISECONDS) && success.get()
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }

    private inline fun safeFlag(block: () -> Boolean): Boolean = try {
        block()
    } catch (_: Throwable) {
        false
    }

    private inline fun safeText(block: () -> String?): String? = try {
        block()
    } catch (_: Throwable) {
        null
    }

    private fun recycleQuietly(node: AccessibilityNodeInfo?) {
        if (node == null || Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) return
        try {
            @Suppress("DEPRECATION")
            node.recycle()
        } catch (_: Throwable) {
            // Already recycled or no-op on newer Android versions.
        }
    }

    companion object {
        @Volatile
        internal var disableSelfForTest: ((DeviceControlAccessibilityService) -> Unit)? = null

        internal const val RETURN_TO_APP_DELAY_MS: Long = 200L

        @Volatile
        internal var returnToAppDelayMsForTest: Long = RETURN_TO_APP_DELAY_MS

        @Volatile
        internal var returnToAppLauncherForTest: ((Intent) -> Unit)? = null

        @Volatile
        internal var elapsedRealtimeProviderForTest: () -> Long = { SystemClock.elapsedRealtime() }

        internal fun resetReturnTestHooks() {
            returnToAppDelayMsForTest = RETURN_TO_APP_DELAY_MS
            returnToAppLauncherForTest = null
            elapsedRealtimeProviderForTest = { SystemClock.elapsedRealtime() }
        }

        private const val TAG = "DeviceControlA11y"
        private const val ROOT_NODE_KEY = "0"
        private const val MAX_RAW_NODES = 1500
        private const val MAX_TREE_DEPTH = 80
        private const val MAX_INSPECT_NODES = 1500
        private const val MAX_INSPECT_STRINGS = 400
        private const val MAX_CLICK_ANCESTOR_DEPTH = 8
        private const val MAX_EDITABLE_ANCESTOR_DEPTH = 8
        private const val TAP_DURATION_MS = 20L
        private const val LONG_PRESS_DURATION_MS = 650L
        private const val MIN_SWIPE_DURATION_MS = 20L
        private const val MAX_SWIPE_DURATION_MS = 5000L
        private const val GESTURE_TIMEOUT_MS = 4000L
        private const val GLOBAL_ACTION_TIMEOUT_MS = 3000L
        private const val SCREENSHOT_TIMEOUT_MS = 5000L
        private const val SCREENSHOT_MAX_WIDTH = 720
        private const val SCREENSHOT_JPEG_QUALITY = 70
        private const val SCREENSHOT_OUTPUT_BUFFER_BYTES = 128 * 1024
        private const val ERROR_TAKE_SCREENSHOT_SECURE_WINDOW_CODE = 6
        private const val IME_RESTORE_AFTER_EDITABLE_CLICK_MS = 400L
        private const val MIN_WAIT_TIMEOUT_MS = 100L
        private const val MAX_WAIT_TIMEOUT_MS = 10_000L
        private const val WAIT_POLL_FALLBACK_MS = 250L
        private const val MIN_WAIT_RECHECK_INTERVAL_MS = 30L
    }
}
