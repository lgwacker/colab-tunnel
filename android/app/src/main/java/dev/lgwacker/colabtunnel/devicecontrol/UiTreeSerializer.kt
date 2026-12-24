package dev.lgwacker.colabtunnel.devicecontrol

import org.json.JSONArray
import org.json.JSONObject

/** Raw accessibility tree node captured by the service before pruning/redaction. */
data class RawUiNode(
    val text: String? = null,
    val contentDesc: String? = null,
    val viewId: String? = null,
    val className: String? = null,
    val bounds: IntArray = IntArray(0),
    val visibleToUser: Boolean = true,
    val isPassword: Boolean = false,
    val clickable: Boolean = false,
    val longClickable: Boolean = false,
    val editable: Boolean = false,
    val scrollable: Boolean = false,
    val checked: Boolean = false,
    val focused: Boolean = false,
    val enabled: Boolean = true,
    val nodeKey: String? = null,
    val children: List<RawUiNode> = emptyList(),
    val isHeading: Boolean = false,
)

/**
 * Lightweight summary of a visible window candidate used to pick which window
 * should be inspected when multiple windows overlap.
 */
data class VisibleWindowSummary(
    val packageName: String,
    val bounds: List<Int>,
    val focused: Boolean,
    val active: Boolean,
    val title: String = "",
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("package", packageName)
        put(
            "bounds",
            JSONArray().apply {
                bounds.forEach { put(it) }
            },
        )
        put("focused", focused)
        put("active", active)
    }
}

/** Header-region text and view-id metadata extracted from a UI tree. */
data class HeaderMetadata(
    val texts: List<String>,
    val viewIds: List<String>,
)

/** Compact UI node emitted to remote clients with ephemeral `#N` IDs. */
data class PrunedUiNode(
    val id: String,
    val text: String = "",
    val contentDesc: String = "",
    val viewId: String = "",
    val className: String = "",
    val bounds: List<Int> = listOf(0, 0, 0, 0),
    val clickable: Boolean = false,
    val editable: Boolean = false,
    val scrollable: Boolean = false,
    val checked: Boolean = false,
    val focused: Boolean = false,
    val nodeKey: String = "",
)

/** Pruned, redacted UI tree ready for JSON transport. */
data class PrunedUiTree(
    val packageName: String,
    val windowTitle: String,
    val nodes: List<PrunedUiNode>,
    val truncated: Boolean = false,
    val windows: List<VisibleWindowSummary> = emptyList(),
    val headerTexts: List<String> = emptyList(),
    val headerViewIds: List<String> = emptyList(),
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("package", packageName)
        put("window_title", windowTitle)
        put("node_count", nodes.size)
        put("truncated", truncated)
        put(
            "windows",
            JSONArray().apply {
                windows.forEach { put(it.toJsonObject()) }
            },
        )
        put(
            "nodes",
            JSONArray().apply {
                nodes.forEach { node ->
                    put(
                        JSONObject().apply {
                            put("id", node.id)
                            put("text", node.text)
                            put("content_desc", node.contentDesc)
                            put("view_id", node.viewId)
                            put("class_name", node.className)
                            put(
                                "bounds",
                                JSONArray().apply {
                                    node.bounds.forEach { put(it) }
                                },
                            )
                            put("clickable", node.clickable)
                            put("editable", node.editable)
                            put("scrollable", node.scrollable)
                            put("checked", node.checked)
                            put("focused", node.focused)
                        },
                    )
                }
            },
        )
    }

    fun toJson(): String {
        val sb = StringBuilder(nodes.size * 180 + windows.size * 96 + 160)
        sb.append("{\"package\":").append(JSONObject.quote(packageName))
        sb.append(",\"window_title\":").append(JSONObject.quote(windowTitle))
        sb.append(",\"node_count\":").append(nodes.size)
        sb.append(",\"truncated\":").append(truncated)
        sb.append(",\"windows\":[")
        for (i in windows.indices) {
            if (i > 0) sb.append(',')
            val w = windows[i]
            sb.append("{\"package\":").append(JSONObject.quote(w.packageName))
            sb.append(",\"bounds\":[")
            for (bi in w.bounds.indices) {
                if (bi > 0) sb.append(',')
                sb.append(w.bounds[bi])
            }
            sb.append("],\"focused\":").append(w.focused)
            sb.append(",\"active\":").append(w.active)
            sb.append('}')
        }
        sb.append("],\"nodes\":[")
        for (i in nodes.indices) {
            if (i > 0) sb.append(',')
            val n = nodes[i]
            sb.append("{\"id\":").append(JSONObject.quote(n.id))
            sb.append(",\"text\":").append(JSONObject.quote(n.text))
            sb.append(",\"content_desc\":").append(JSONObject.quote(n.contentDesc))
            sb.append(",\"view_id\":").append(JSONObject.quote(n.viewId))
            sb.append(",\"class_name\":").append(JSONObject.quote(n.className))
            sb.append(",\"bounds\":[")
            for (bi in n.bounds.indices) {
                if (bi > 0) sb.append(',')
                sb.append(n.bounds[bi])
            }
            sb.append("],\"clickable\":").append(n.clickable)
            sb.append(",\"editable\":").append(n.editable)
            sb.append(",\"scrollable\":").append(n.scrollable)
            sb.append(",\"checked\":").append(n.checked)
            sb.append(",\"focused\":").append(n.focused)
            sb.append('}')
        }
        sb.append("]}")
        return sb.toString()
    }
}

/**
 * Pure-JVM UI tree pruner, password redactor and JSON serializer.
 *
 * Invisible subtrees are dropped, off-screen/degenerate nodes are skipped (children
 * of visible containers are still visited), decorative wrappers are pruned, and
 * every password node has its text strictly replaced with `<redacted>`.
 */
object UiTreeSerializer {
    const val DEFAULT_MAX_NODES = 250
    const val REDACTED_TEXT = "<redacted>"
    const val T3_PACKAGE = "com.t3tools.t3code"
    const val MAX_HEADER_ENTRIES = 64

    @JvmOverloads
    fun prune(
        root: RawUiNode,
        packageName: String,
        windowTitle: String,
        screenWidth: Int = 0,
        screenHeight: Int = 0,
        maxNodes: Int = DEFAULT_MAX_NODES,
    ): PrunedUiTree = prune(
        roots = listOf(root),
        packageName = packageName,
        windowTitle = windowTitle,
        screenWidth = screenWidth,
        screenHeight = screenHeight,
        maxNodes = maxNodes,
    )

    @JvmOverloads
    fun prune(
        roots: List<RawUiNode>,
        packageName: String,
        windowTitle: String,
        screenWidth: Int = 0,
        screenHeight: Int = 0,
        maxNodes: Int = DEFAULT_MAX_NODES,
    ): PrunedUiTree {
        val limit = maxNodes.coerceAtLeast(0)
        val emitted = ArrayList<PrunedUiNode>()
        var truncated = false

        fun visit(node: RawUiNode) {
            if (truncated) return
            if (!node.visibleToUser) return
            val normalizedBounds = normalizeBounds(node.bounds)
            if (normalizedBounds == null || !isOnScreen(normalizedBounds, screenWidth, screenHeight)) {
                for (child in node.children) {
                    visit(child)
                }
                return
            }
            val text = if (node.isPassword) REDACTED_TEXT else node.text.orEmpty()
            val contentDesc = node.contentDesc.orEmpty()
            if (qualifies(node, text, contentDesc)) {
                if (emitted.size >= limit) {
                    truncated = true
                    return
                }
                emitted.add(
                    PrunedUiNode(
                        id = "#${emitted.size + 1}",
                        text = text,
                        contentDesc = contentDesc,
                        viewId = node.viewId.orEmpty(),
                        className = node.className.orEmpty(),
                        bounds = normalizedBounds.toList(),
                        clickable = node.clickable,
                        editable = node.editable,
                        scrollable = node.scrollable,
                        checked = node.checked,
                        focused = node.focused,
                        nodeKey = node.nodeKey.orEmpty(),
                    ),
                )
            }
            for (child in node.children) {
                visit(child)
            }
        }

        for (root in roots) {
            visit(root)
        }
        return PrunedUiTree(
            packageName = packageName,
            windowTitle = windowTitle,
            nodes = emitted,
            truncated = truncated,
        )
    }

    /**
     * Extracts text and view-id metadata from the top header region of [root].
     *
     * Header containers (toolbars/app bars), header view ids and nodes inside the
     * top [DeviceControlGate.HEADER_REGION_MAX_RATIO] slice of the window qualify.
     * Nodes inside scrollable lists are never collected as header metadata unless
     * they live inside a header container.
     */
    fun extractHeaderMetadata(root: RawUiNode, windowBounds: IntArray? = null): HeaderMetadata {
        val texts = ArrayList<String>()
        val viewIds = ArrayList<String>()

        val effectiveBounds = windowVerticalBounds(windowBounds)
            ?: windowVerticalBounds(root.bounds)
        val winTop = effectiveBounds?.get(1) ?: 0
        val winHeight = if (effectiveBounds != null) effectiveBounds[3] - effectiveBounds[1] else 0
        val headerBottom = winTop + (winHeight * DeviceControlGate.HEADER_REGION_MAX_RATIO).toInt()

        fun addUnique(target: MutableList<String>, raw: String?) {
            val trimmed = raw?.trim().orEmpty()
            if (trimmed.isEmpty() || target.size >= MAX_HEADER_ENTRIES) return
            if (trimmed !in target) target.add(trimmed)
        }

        fun visit(node: RawUiNode, inHeaderContainer: Boolean, inScrollableList: Boolean) {
            if (!node.visibleToUser) return
            val nextInHeader = inHeaderContainer ||
                DeviceControlGate.isHeaderContainerClass(node.className)
            val nextInList = if (nextInHeader) {
                false
            } else {
                inScrollableList || DeviceControlGate.isScrollableListClass(node.className)
            }
            val inHeaderRegion = !nextInList &&
                winHeight > 0 &&
                hasValidNodeBounds(node.bounds) &&
                node.bounds[1] >= winTop &&
                node.bounds[3] <= headerBottom &&
                (node.isHeading || !node.text.isNullOrBlank() || !node.contentDesc.isNullOrBlank())
            if (nextInHeader || DeviceControlGate.isHeaderViewId(node.viewId) || inHeaderRegion) {
                addUnique(texts, node.text)
                addUnique(texts, node.contentDesc)
                addUnique(viewIds, node.viewId)
            }
            for (child in node.children) {
                visit(child, inHeaderContainer = nextInHeader, inScrollableList = nextInList)
            }
        }

        visit(root, inHeaderContainer = false, inScrollableList = false)
        return HeaderMetadata(texts = texts, viewIds = viewIds)
    }

    /**
     * Picks which visible window should be inspected when several windows overlap.
     *
     * An explicit [requestedPackage] wins (active > focused > first match, or -1 when
     * absent). Otherwise a blocked top active/focused window is returned immediately
     * so Tier 3 protection can never be bypassed by skipping it, and remaining
     * selections avoid [T3_PACKAGE] and prefer floating foreground windows.
     */
    fun selectPreferredWindowIndex(
        windows: List<VisibleWindowSummary>,
        requestedPackage: String?,
        screenWidth: Int,
        screenHeight: Int,
        isPackageBlocked: (String) -> Boolean = { false },
    ): Int {
        if (!requestedPackage.isNullOrBlank()) {
            val requested = requestedPackage.trim()
            val matches = windows.indices.filter { index ->
                windows[index].packageName.trim().equals(requested, ignoreCase = true)
            }
            if (matches.isEmpty()) return -1
            return matches.firstOrNull { windows[it].active }
                ?: matches.firstOrNull { windows[it].focused }
                ?: matches.first()
        }
        if (windows.isEmpty()) return -1
        if (windows.size == 1) return 0

        var topIndex = windows.indexOfFirst { it.active }
        if (topIndex < 0) topIndex = windows.indexOfFirst { it.focused }
        if (topIndex >= 0 && isPackageBlocked(windows[topIndex].packageName)) {
            return topIndex
        }

        val floatingThreshold = screenWidth.toLong() * screenHeight.toLong() * 85L / 100L

        fun isFloating(window: VisibleWindowSummary): Boolean {
            if (screenWidth <= 0 || screenHeight <= 0 || window.bounds.size < 4) return false
            val width = (window.bounds[2] - window.bounds[0]).toLong()
            val height = (window.bounds[3] - window.bounds[1]).toLong()
            return width * height < floatingThreshold
        }

        fun isT3(window: VisibleWindowSummary): Boolean =
            window.packageName.trim().equals(T3_PACKAGE, ignoreCase = true)

        val candidates = windows.indices.filter { !isT3(windows[it]) }

        candidates.firstOrNull { isFloating(windows[it]) && (windows[it].active || windows[it].focused) }
            ?.let { return it }
        candidates.firstOrNull { windows[it].active || windows[it].focused }
            ?.let { return it }
        candidates.firstOrNull { isFloating(windows[it]) }
            ?.let { return it }
        candidates.firstOrNull()
            ?.let { return it }

        val firstActive = windows.indexOfFirst { it.active }
        if (firstActive >= 0) return firstActive
        val firstFocused = windows.indexOfFirst { it.focused }
        if (firstFocused >= 0) return firstFocused
        return 0
    }

    private fun windowVerticalBounds(bounds: IntArray?): IntArray? {
        if (bounds == null || bounds.size < 4) return null
        return if (bounds[3] > bounds[1]) bounds else null
    }

    private fun hasValidNodeBounds(bounds: IntArray?): Boolean {
        if (bounds == null || bounds.size < 4) return false
        return bounds[2] > bounds[0] && bounds[3] > bounds[1]
    }

    private fun normalizeBounds(bounds: IntArray): IntArray? {
        if (bounds.size < 4) return null
        val left = bounds[0]
        val top = bounds[1]
        val right = bounds[2]
        val bottom = bounds[3]
        if (right <= left || bottom <= top) return null
        return intArrayOf(left, top, right, bottom)
    }

    private fun isOnScreen(bounds: IntArray, screenWidth: Int, screenHeight: Int): Boolean {
        if (screenWidth <= 0 || screenHeight <= 0) return true
        val left = bounds[0]
        val top = bounds[1]
        val right = bounds[2]
        val bottom = bounds[3]
        return right > 0 && left < screenWidth && bottom > 0 && top < screenHeight
    }

    private fun qualifies(node: RawUiNode, text: String, contentDesc: String): Boolean =
        node.clickable ||
            node.longClickable ||
            node.editable ||
            node.scrollable ||
            node.focused ||
            node.checked ||
            node.isPassword ||
            text.isNotBlank() ||
            contentDesc.isNotBlank()
}
