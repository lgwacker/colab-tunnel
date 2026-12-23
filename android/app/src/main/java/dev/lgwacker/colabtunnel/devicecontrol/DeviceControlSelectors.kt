package dev.lgwacker.colabtunnel.devicecontrol

import org.json.JSONObject
import java.util.Locale

/**
 * Pure-JVM selector describing how to locate a node in a pruned UI tree.
 *
 * All non-null criteria are combined with logical AND. `index` picks the
 * zero-based occurrence among matching nodes.
 */
data class NodeSelector(
    val id: String? = null,
    val viewId: String? = null,
    val text: String? = null,
    val textContains: String? = null,
    val contentDesc: String? = null,
    val index: Int = 0,
) {
    fun hasAnyCriteria(): Boolean =
        id != null || viewId != null || text != null || textContains != null || contentDesc != null

    fun hasSemanticCriteria(): Boolean =
        viewId != null || text != null || textContains != null || contentDesc != null

    fun describe(): String {
        val parts = ArrayList<String>()
        id?.let { parts.add("id=$it") }
        viewId?.let { parts.add("view_id=$it") }
        text?.let { parts.add("text=$it") }
        textContains?.let { parts.add("text_contains=$it") }
        contentDesc?.let { parts.add("content_desc=$it") }
        if (index != 0) parts.add("index=$index")
        return if (parts.isEmpty()) "empty" else parts.joinToString(", ")
    }
}

/** Pure-JVM parser and matcher for [NodeSelector] values. */
object DeviceControlSelectors {

    @JvmStatic
    fun parseSelector(json: JSONObject, allowTextAsSelector: Boolean = true): NodeSelector? {
        val nested = json.optJSONObject("selector")
        val id = trimmedString(nested, "id")
            ?: trimmedString(nested, "node_id")
            ?: trimmedString(json, "id")
            ?: trimmedString(json, "node_id")
        val viewId = trimmedString(nested, "view_id")
            ?: trimmedString(json, "view_id")
        val text = trimmedString(nested, "target_text")
            ?: trimmedString(nested, "text")
            ?: trimmedString(json, "target_text")
            ?: if (allowTextAsSelector) trimmedString(json, "text") else null
        val textContains = trimmedString(nested, "text_contains")
            ?: trimmedString(json, "text_contains")
        val contentDesc = trimmedString(nested, "content_desc")
            ?: trimmedString(json, "content_desc")
        val index = parseIndex(nested) ?: parseIndex(json) ?: 0
        val selector = NodeSelector(
            id = id,
            viewId = viewId,
            text = text,
            textContains = textContains,
            contentDesc = contentDesc,
            index = index,
        )
        return selector.takeIf { it.hasAnyCriteria() }
    }

    @JvmStatic
    fun matchesNode(node: PrunedUiNode, selector: NodeSelector): Boolean {
        if (!selector.hasAnyCriteria()) return false
        selector.id?.let { wanted ->
            if (node.id != wanted) return false
        }
        selector.viewId?.let { wanted ->
            if (!viewIdMatches(node.viewId, wanted)) return false
        }
        selector.text?.let { wanted ->
            if (!node.text.trim().equals(wanted.trim(), ignoreCase = true)) return false
        }
        selector.textContains?.let { wanted ->
            if (!node.text.contains(wanted.trim(), ignoreCase = true)) return false
        }
        selector.contentDesc?.let { wanted ->
            if (!node.contentDesc.contains(wanted.trim(), ignoreCase = true)) return false
        }
        return true
    }

    @JvmStatic
    fun findMatchingNodes(nodes: List<PrunedUiNode>, selector: NodeSelector): List<PrunedUiNode> {
        if (!selector.hasAnyCriteria()) return emptyList()
        return nodes.filter { matchesNode(it, selector) }
    }

    @JvmStatic
    fun selectNode(nodes: List<PrunedUiNode>, selector: NodeSelector): PrunedUiNode? {
        if (selector.index < 0) return null
        return findMatchingNodes(nodes, selector).getOrNull(selector.index)
    }

    private fun trimmedString(obj: JSONObject?, key: String): String? {
        if (obj == null || !obj.has(key) || obj.isNull(key)) return null
        val raw = obj.opt(key) as? String ?: return null
        return raw.trim().takeIf { it.isNotEmpty() }
    }

    private fun parseIndex(obj: JSONObject?): Int? {
        if (obj == null || !obj.has("index") || obj.isNull("index")) return null
        val raw = obj.opt("index")
        val value: Long = when (raw) {
            is Boolean -> throw invalidIndex()
            is Int -> raw.toLong()
            is Long -> raw
            is Number -> {
                val doubleValue = raw.toDouble()
                if (doubleValue.isNaN() ||
                    doubleValue.isInfinite() ||
                    doubleValue < 0.0 ||
                    doubleValue > Int.MAX_VALUE.toDouble() ||
                    doubleValue != Math.floor(doubleValue)
                ) {
                    throw invalidIndex()
                }
                doubleValue.toLong()
            }
            is String -> raw.trim().toIntOrNull()?.toLong() ?: throw invalidIndex()
            else -> throw invalidIndex()
        }
        if (value < 0L || value > Int.MAX_VALUE.toLong()) throw invalidIndex()
        return value.toInt()
    }

    private fun invalidIndex(): IllegalArgumentException =
        IllegalArgumentException("index inválido")

    private fun viewIdMatches(nodeViewIdRaw: String, wantedRaw: String): Boolean {
        val nodeViewId = nodeViewIdRaw.trim()
        val wanted = wantedRaw.trim()
        if (nodeViewId.isEmpty() || wanted.isEmpty()) return false
        if (nodeViewId.equals(wanted, ignoreCase = true)) return true
        val wantedLower = wanted.lowercase(Locale.US)
        val suffix = if (wantedLower.startsWith(":id/")) wantedLower else ":id/$wantedLower"
        return nodeViewId.lowercase(Locale.US).endsWith(suffix)
    }
}
