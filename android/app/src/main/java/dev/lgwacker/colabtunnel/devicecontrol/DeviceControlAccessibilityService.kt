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
import java.io.ByteArrayOutputStream
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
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
)

/**
 * Accessibility service running in the `:tunnel` process.
 *
 * Every entry point fails closed when device control is disarmed and
 * [onAccessibilityEvent] returns on its very first line when disarmed so there is
 * zero work while control is off.
 */
class DeviceControlAccessibilityService : AccessibilityService() {

    private val nodeCache = ConcurrentHashMap<String, CachedNodeRef>()
    private val mainHandler = Handler(Looper.getMainLooper())
    private val imeSuppressed = AtomicBoolean(false)
    private val restoreImeRunnable = Runnable { restoreSoftKeyboard() }
    private val eventWaiters = CopyOnWriteArrayList<CountDownLatch>()

    override fun onServiceConnected() {
        super.onServiceConnected()
        clearNodeCache()
        DeviceControlBridge.accessibilityService = this
        DeviceControlBridge.onAccessibilityConnectionChanged?.invoke(true)
    }

    override fun onUnbind(intent: Intent?): Boolean {
        unregisterFromBridge()
        return super.onUnbind(intent)
    }

    override fun onDestroy() {
        unregisterFromBridge()
        super.onDestroy()
    }

    override fun onInterrupt() {
        // Gestures are short lived; nothing to cancel beyond Android's own handling.
        restoreSoftKeyboard()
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
                softKeyboardController.showMode =
                    AccessibilityService.SoftKeyboardController.SHOW_MODE_AUTO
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
                softKeyboardController.showMode =
                    AccessibilityService.SoftKeyboardController.SHOW_MODE_HIDDEN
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
     */
    fun waitForCondition(timeoutMs: Long, predicate: () -> Boolean): Boolean {
        val clamped = timeoutMs.coerceIn(MIN_WAIT_TIMEOUT_MS, MAX_WAIT_TIMEOUT_MS)
        val deadline = SystemClock.elapsedRealtime() + clamped
        while (true) {
            if (!DeviceControlBridge.isArmed()) return false
            if (predicate()) return true
            val remaining = deadline - SystemClock.elapsedRealtime()
            if (remaining <= 0L) return false
            awaitAccessibilityEvent(minOf(remaining, WAIT_POLL_FALLBACK_MS))
        }
    }

    /** True when any visible application window belongs to [packageName]. */
    fun hasVisibleWindowPackage(packageName: String): Boolean {
        val trimmed = packageName.trim()
        if (trimmed.isEmpty()) return false
        return collectVisibleAppWindows().any {
            it.summary.packageName.equals(trimmed, ignoreCase = true)
        }
    }

    /** Drops every `#N` node reference; called on disarm, new snapshot and disconnect. */
    fun clearNodeCache() {
        val refs = nodeCache.values.toList()
        nodeCache.clear()
        for (ref in refs) {
            recycleQuietly(ref.node)
        }
    }

    fun cachedNodePackage(nodeId: String): String? = nodeCache[nodeId]?.packageName

    fun cachedNodeBounds(nodeId: String): Rect? = nodeCache[nodeId]?.bounds?.let { Rect(it) }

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
        try {
            val packageName = try {
                root.packageName?.toString()?.trim().orEmpty()
            } catch (_: Throwable) {
                ""
            }
            if (packageName.isEmpty()) return null
            val bounds = active.bounds?.let { Rect(it) } ?: Rect().also { rect ->
                try {
                    root.getBoundsInScreen(rect)
                } catch (_: Throwable) {
                    // Bounds remain the degenerate empty rect.
                }
            }
            val texts = ArrayList<String>()
            val viewIds = ArrayList<String>()
            val headerTexts = ArrayList<String>()
            val headerViewIds = ArrayList<String>()
            collectWindowTexts(root, texts, viewIds, headerTexts, headerViewIds)
            return ActiveWindowSnapshot(
                packageName = packageName,
                windowTitle = active.windowTitle,
                nodeTexts = texts,
                viewIds = viewIds,
                bounds = bounds,
                headerTexts = headerTexts,
                headerViewIds = headerViewIds,
            )
        } finally {
            recycleQuietly(root)
        }
    }

    /** Every visible application window, ordered front-to-back (highest layer first). */
    fun listVisibleAppWindows(): List<VisibleWindowSummary> =
        collectVisibleAppWindows().map { it.summary }

    /** Snapshots of every visible application window for cross-window Tier 3 checks. */
    fun inspectAllVisibleAppWindows(): List<ActiveWindowSnapshot> {
        val candidates = collectVisibleAppWindows()
        if (candidates.isEmpty()) {
            return listOfNotNull(inspectActiveWindow())
        }
        val snapshots = ArrayList<ActiveWindowSnapshot>(candidates.size)
        for (candidate in candidates) {
            val summary = candidate.summary
            val bounds = boundsFromList(summary.bounds)
            val root = try {
                candidate.window.root
            } catch (_: Throwable) {
                null
            }
            if (root == null) {
                snapshots.add(
                    ActiveWindowSnapshot(
                        packageName = summary.packageName,
                        windowTitle = summary.title,
                        nodeTexts = emptyList(),
                        viewIds = emptyList(),
                        bounds = bounds,
                        headerTexts = emptyList(),
                        headerViewIds = emptyList(),
                    ),
                )
                continue
            }
            try {
                val packageName = try {
                    root.packageName?.toString()?.trim().orEmpty()
                } catch (_: Throwable) {
                    ""
                }.ifEmpty { summary.packageName }
                if (packageName.isEmpty()) continue
                val texts = ArrayList<String>()
                val viewIds = ArrayList<String>()
                val headerTexts = ArrayList<String>()
                val headerViewIds = ArrayList<String>()
                collectWindowTexts(root, texts, viewIds, headerTexts, headerViewIds)
                snapshots.add(
                    ActiveWindowSnapshot(
                        packageName = packageName,
                        windowTitle = summary.title,
                        nodeTexts = texts,
                        viewIds = viewIds,
                        bounds = bounds,
                        headerTexts = headerTexts,
                        headerViewIds = headerViewIds,
                    ),
                )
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

        clearNodeCache()
        val nodeInfoByKey = HashMap<String, AccessibilityNodeInfo>()
        var visited = 0

        fun build(node: AccessibilityNodeInfo, key: String, depth: Int): RawUiNode {
            visited++
            nodeInfoByKey[key] = node
            val bounds = Rect()
            try {
                node.getBoundsInScreen(bounds)
            } catch (_: Throwable) {
                // Keep empty bounds; prune will drop degenerate nodes.
            }
            val children = ArrayList<RawUiNode>()
            if (depth < MAX_TREE_DEPTH) {
                val childCount = try {
                    node.childCount
                } catch (_: Throwable) {
                    0
                }
                for (index in 0 until childCount) {
                    if (visited >= MAX_RAW_NODES) break
                    val child = try {
                        node.getChild(index)
                    } catch (_: Throwable) {
                        null
                    } ?: continue
                    children.add(build(child, "$key.$index", depth + 1))
                }
            }
            return RawUiNode(
                text = safeText { node.text?.toString() },
                contentDesc = safeText { node.contentDescription?.toString() },
                viewId = safeText { node.viewIdResourceName },
                className = safeText { node.className?.toString() },
                bounds = intArrayOf(bounds.left, bounds.top, bounds.right, bounds.bottom),
                visibleToUser = safeFlag { node.isVisibleToUser },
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
            recycleQuietly(root)
            return null
        }

        val windowBoundsArray = active.bounds?.let { rect ->
            intArrayOf(rect.left, rect.top, rect.right, rect.bottom)
        }
        val headerMeta = UiTreeSerializer.extractHeaderMetadata(rawRoot, windowBoundsArray)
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
        for (pruned in tree.nodes) {
            val info = nodeInfoByKey[pruned.nodeKey] ?: continue
            if (!retainedKeys.add(pruned.nodeKey)) continue
            val b = pruned.bounds
            val rect = if (b.size >= 4) {
                Rect(b[0], b[1], b[2], b[3])
            } else {
                Rect()
            }
            nodeCache[pruned.id] = CachedNodeRef(
                id = pruned.id,
                node = info,
                packageName = packageName,
                bounds = rect,
                clickable = pruned.clickable,
                longClickable = safeFlag { info.isLongClickable },
                editable = pruned.editable,
                capturedAtElapsedMs = nowElapsed,
            )
        }
        for ((key, info) in nodeInfoByKey) {
            if (!retainedKeys.contains(key)) {
                recycleQuietly(info)
            }
        }
        return tree
    }

    data class ScreenshotCaptureResult(
        val jpegBytes: ByteArray? = null,
        val secureWindow: Boolean = false,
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
        val executor = Executor { command -> command.run() }
        return try {
            takeScreenshot(
                Display.DEFAULT_DISPLAY,
                executor,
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
                        if (errorCode == ERROR_TAKE_SCREENSHOT_SECURE_WINDOW_CODE) {
                            secureRejected.set(true)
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
            val out = ByteArrayOutputStream()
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

    fun clickNodeOrPoint(
        nodeId: String?,
        x: Float?,
        y: Float?,
        longClick: Boolean = false,
    ): Boolean {
        if (nodeId != null) {
            val ref = nodeCache[nodeId] ?: return false
            return clickCachedNode(ref, longClick)
        }
        if (x == null || y == null) return false
        return dispatchTap(x, y, longClick)
    }

    private fun clickCachedNode(ref: CachedNodeRef, longClick: Boolean): Boolean {
        if (ref.editable) {
            suppressSoftKeyboard()
        }
        try {
            val primary = if (longClick) {
                AccessibilityNodeInfo.ACTION_LONG_CLICK
            } else {
                AccessibilityNodeInfo.ACTION_CLICK
            }
            var current: AccessibilityNodeInfo? = ref.node
            var depth = 0
            while (current != null && depth < MAX_CLICK_ANCESTOR_DEPTH) {
                try {
                    if (current.isEnabled && current.performAction(primary)) return true
                } catch (_: Throwable) {
                    // Stale node; try parent or fall back to coordinate tap.
                }
                current = try {
                    current.parent
                } catch (_: Throwable) {
                    null
                }
                depth++
            }
            if (ref.bounds.width() > 0 && ref.bounds.height() > 0) {
                return dispatchTap(ref.bounds.exactCenterX(), ref.bounds.exactCenterY(), longClick)
            }
            return false
        } finally {
            if (ref.editable) {
                mainHandler.postDelayed(restoreImeRunnable, IME_RESTORE_AFTER_EDITABLE_CLICK_MS)
            }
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
    ): Boolean {
        val target: AccessibilityNodeInfo? = if (nodeId != null) {
            val ref = nodeCache[nodeId] ?: return false
            findEditableNode(ref.node)
        } else {
            findFocusedEditableNode(windowPackage)
        }
        if (target == null) return false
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
        }
    }

    private fun performBackspaceKey(): Boolean {
        val target = findFocusedEditableNode() ?: return false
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
        val layer: Int,
        val order: Int,
        val summary: VisibleWindowSummary,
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

    private fun collectVisibleAppWindows(): List<WindowCandidate> {
        val rawWindows = try {
            this.windows
        } catch (_: Throwable) {
            null
        } ?: return emptyList()
        val candidates = ArrayList<WindowCandidate>(rawWindows.size)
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
            } finally {
                recycleQuietly(root)
            }
            if (packageName.isEmpty()) continue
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
        candidates.sortWith(compareByDescending<WindowCandidate> { it.layer }.thenBy { it.order })
        return candidates
    }

    private fun resolveTargetWindow(
        windowPackage: String? = null,
        customBlocked: Collection<String> = emptyList(),
    ): ActiveWindowContext {
        val requested = windowPackage?.trim().orEmpty()
        val candidates = collectVisibleAppWindows()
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
                    val root = try {
                        chosen.window.root
                    } catch (_: Throwable) {
                        null
                    }
                    if (root != null) {
                        return ActiveWindowContext(
                            root = root,
                            windowTitle = chosen.summary.title,
                            bounds = boundsFromList(chosen.summary.bounds),
                            windows = summaries,
                        )
                    }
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
            val target = findEditableNode(focused ?: root)
            if (target != null) {
                if (target !== root) recycleQuietly(root)
                return target
            }
            recycleQuietly(root)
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
        val target = findEditableNode(focused ?: fallbackRoot)
        if (target == null) {
            recycleQuietly(fallbackRoot)
            return null
        }
        if (target !== fallbackRoot) recycleQuietly(fallbackRoot)
        return target
    }

    private fun findEditableNode(start: AccessibilityNodeInfo?): AccessibilityNodeInfo? {
        var current = start
        var depth = 0
        while (current != null && depth < MAX_EDITABLE_ANCESTOR_DEPTH) {
            val supportsText = try {
                current.isEditable ||
                    current.actionList.any { it.id == AccessibilityNodeInfo.ACTION_SET_TEXT }
            } catch (_: Throwable) {
                false
            }
            if (supportsText) return current
            current = try {
                current.parent
            } catch (_: Throwable) {
                null
            }
            depth++
        }
        return null
    }

    private fun dispatchGestureSync(
        gesture: GestureDescription,
        timeoutMs: Long = GESTURE_TIMEOUT_MS,
    ): Boolean {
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
        if (node == null) return
        try {
            @Suppress("DEPRECATION")
            node.recycle()
        } catch (_: Throwable) {
            // Already recycled or no-op on newer Android versions.
        }
    }

    companion object {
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
        private const val ERROR_TAKE_SCREENSHOT_SECURE_WINDOW_CODE = 6
        private const val IME_RESTORE_AFTER_EDITABLE_CLICK_MS = 400L
        private const val MIN_WAIT_TIMEOUT_MS = 100L
        private const val MAX_WAIT_TIMEOUT_MS = 10_000L
        private const val WAIT_POLL_FALLBACK_MS = 250L
    }
}
