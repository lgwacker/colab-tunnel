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
) {
    fun toJson(): String = JSONObject().apply {
        put("package", packageName)
        put("window_title", windowTitle)
        put("node_count", nodes.size)
        put("truncated", truncated)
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
    }.toString()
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
