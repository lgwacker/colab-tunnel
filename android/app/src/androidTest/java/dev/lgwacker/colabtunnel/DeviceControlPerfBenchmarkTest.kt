package dev.lgwacker.colabtunnel

import android.Manifest
import android.annotation.SuppressLint
import android.app.UiAutomation
import android.graphics.Rect
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import dev.lgwacker.colabtunnel.devicecontrol.ActiveWindowSnapshot
import dev.lgwacker.colabtunnel.devicecontrol.AuditEntry
import dev.lgwacker.colabtunnel.devicecontrol.AuditLogStore
import dev.lgwacker.colabtunnel.devicecontrol.AuditOutcome
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlApprovalHost
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlBridge
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlRouter
import dev.lgwacker.colabtunnel.devicecontrol.PrunedUiTree
import dev.lgwacker.colabtunnel.devicecontrol.RawUiNode
import dev.lgwacker.colabtunnel.devicecontrol.RouterHttpResponse
import dev.lgwacker.colabtunnel.devicecontrol.UiTreeSerializer
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.AppPrefsSnapshot
import dev.lgwacker.colabtunnel.security.BiometricAuthHelper
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.GZIPOutputStream
import kotlin.math.ceil
import kotlin.math.round

private const val PERF_WARMUP_ITERATIONS = 3
private const val PERF_MEASURED_ITERATIONS = 20
private const val PERF_MIN_NODE_COUNT = 10
private const val PERF_MAX_TUNNEL_PSS_MIB = 120.0
private const val PERF_PERSISTENT_DIR = "/data/local/tmp/colabtunnel-e2e"
private const val PERF_METRICS_FILE_NAME = "perf-metrics.json"
private const val PERF_MIN_METRICS_BYTES = 100L
private const val PERF_AUDIT_BENCH_PATH = "/v1/bench-append"
private const val PERF_COMPOSE_ROWS = 26

private const val BENCH_ACCESSIBILITY_SERVICE_COMPONENT_FLAT =
    "dev.lgwacker.colabtunnel/dev.lgwacker.colabtunnel.devicecontrol.DeviceControlAccessibilityService"
private const val BENCH_ACCESSIBILITY_SERVICE_PACKAGE = "dev.lgwacker.colabtunnel"
private const val BENCH_ACCESSIBILITY_SERVICE_CLASS_SUFFIX = "devicecontrol.DeviceControlAccessibilityService"

private data class PerfLatencyStats(
    val p50Ms: Double,
    val p95Ms: Double,
    val maxMs: Double,
    val meanMs: Double,
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("p50_ms", p50Ms)
        put("p95_ms", p95Ms)
        put("max_ms", maxMs)
        put("mean_ms", meanMs)
    }
}

private data class PerfPayloadMetrics(
    val nodeCount: Int,
    val rawJsonBytes: Int,
    val gzipBytes: Int,
    val compactJsonBytes: Int,
    val compactGzipBytes: Int,
    val compactReductionPct: Double,
    val gzipReductionPct: Double,
)

private fun roundPerf(value: Double): Double = round(value * 1000.0) / 1000.0

private fun percentilePerf(sortedSamplesMs: List<Double>, percentile: Double): Double {
    require(sortedSamplesMs.isNotEmpty()) { "sortedSamplesMs must not be empty" }
    val rank = ceil(percentile * sortedSamplesMs.size).toInt()
        .coerceIn(1, sortedSamplesMs.size)
    return sortedSamplesMs[rank - 1]
}

private fun computePerfLatencyStats(samplesMs: List<Double>): PerfLatencyStats {
    require(samplesMs.isNotEmpty()) { "samplesMs must not be empty" }
    val sorted = samplesMs.sorted()
    return PerfLatencyStats(
        p50Ms = roundPerf(percentilePerf(sorted, 0.50)),
        p95Ms = roundPerf(percentilePerf(sorted, 0.95)),
        maxMs = roundPerf(sorted.last()),
        meanMs = roundPerf(samplesMs.sum() / samplesMs.size.toDouble()),
    )
}

private fun measurePerfLatency(block: () -> Unit): PerfLatencyStats {
    repeat(PERF_WARMUP_ITERATIONS) { block() }
    val samplesMs = ArrayList<Double>(PERF_MEASURED_ITERATIONS)
    repeat(PERF_MEASURED_ITERATIONS) {
        val startedNs = System.nanoTime()
        block()
        val elapsedNs = System.nanoTime() - startedNs
        samplesMs.add(elapsedNs / 1_000_000.0)
    }
    return computePerfLatencyStats(samplesMs)
}

private fun gzipPerfBytes(input: ByteArray): ByteArray {
    val output = ByteArrayOutputStream()
    GZIPOutputStream(output).use { gzip ->
        gzip.write(input)
    }
    return output.toByteArray()
}

private val PERF_COMPACT_CLASS_PREFIXES = listOf(
    "androidx.appcompat.widget.",
    "androidx.recyclerview.widget.",
    "android.widget.",
    "android.view.",
)

private fun compactPerfClassName(className: String): String {
    for (prefix in PERF_COMPACT_CLASS_PREFIXES) {
        if (className.startsWith(prefix)) {
            return className.removePrefix(prefix)
        }
    }
    return className
}

private fun compactPerfViewId(viewId: String, packageName: String): String {
    if (packageName.isNotEmpty()) {
        val prefix = "$packageName:id/"
        if (viewId.startsWith(prefix)) {
            return ":id/" + viewId.removePrefix(prefix)
        }
    }
    return viewId
}

private fun compactPerfWindow(window: JSONObject): JSONObject {
    val out = JSONObject()
    val keys = window.keys()
    while (keys.hasNext()) {
        val key = keys.next()
        val value = window.opt(key)
        when (key) {
            "focused", "active" -> if (value == true) out.put(key, true)
            "title" -> if (value is String && value.isNotEmpty()) out.put(key, value)
            else -> if (value != null && value != JSONObject.NULL) out.put(key, value)
        }
    }
    return out
}

private fun compactPerfNode(node: JSONObject, packageName: String): JSONObject {
    val out = JSONObject()
    out.put("id", node.optString("id"))
    val text = node.optString("text")
    if (text.isNotEmpty()) out.put("text", text)
    val contentDesc = node.optString("content_desc")
    if (contentDesc.isNotEmpty()) out.put("content_desc", contentDesc)
    val viewId = compactPerfViewId(node.optString("view_id"), packageName)
    if (viewId.isNotEmpty()) out.put("view_id", viewId)
    val className = compactPerfClassName(node.optString("class_name"))
    if (className.isNotEmpty()) out.put("class_name", className)
    val bounds = node.optJSONArray("bounds")
    if (bounds != null && bounds.length() > 0) out.put("bounds", bounds)
    val flags = JSONArray()
    if (node.optBoolean("clickable", false)) flags.put("click")
    if (node.optBoolean("editable", false)) flags.put("edit")
    if (node.optBoolean("scrollable", false)) flags.put("scroll")
    if (node.optBoolean("checked", false)) flags.put("check")
    if (node.optBoolean("focused", false)) flags.put("focus")
    if (flags.length() > 0) out.put("flags", flags)
    return out
}

/**
 * Mirrors `compact_ui_tree` in `mcp/colab_phone_mcp.py` (short view-id/class
 * names, single-letter-ish flags array, omitting empty strings and false flags).
 */
private fun compactPerfUiTree(tree: PrunedUiTree): JSONObject {
    val source = tree.toJsonObject()
    val packageName = source.optString("package")
    val compact = JSONObject()
    compact.put("package", packageName)
    val windowTitle = source.optString("window_title")
    if (windowTitle.isNotEmpty()) compact.put("window_title", windowTitle)
    val rawNodes = source.optJSONArray("nodes") ?: JSONArray()
    compact.put("node_count", source.optInt("node_count", rawNodes.length()))
    if (source.optBoolean("truncated", false)) compact.put("truncated", true)
    val rawWindows = source.optJSONArray("windows")
    if (rawWindows != null && rawWindows.length() > 0) {
        val compactWindows = JSONArray()
        for (index in 0 until rawWindows.length()) {
            val window = rawWindows.optJSONObject(index) ?: continue
            compactWindows.put(compactPerfWindow(window))
        }
        if (compactWindows.length() > 0) compact.put("windows", compactWindows)
    }
    val compactNodes = JSONArray()
    for (index in 0 until rawNodes.length()) {
        val node = rawNodes.optJSONObject(index) ?: continue
        compactNodes.put(compactPerfNode(node, packageName))
    }
    compact.put("nodes", compactNodes)
    return compact
}

private fun compactPerfUiTreeJson(tree: PrunedUiTree): String =
    compactPerfUiTree(tree).toString()

@Suppress("DEPRECATION")
private fun recyclePerfNode(node: AccessibilityNodeInfo) {
    node.recycle()
}

private fun safePerfText(block: () -> String?): String? = try {
    block()
} catch (_: Throwable) {
    null
}

private fun safePerfFlag(block: () -> Boolean): Boolean = try {
    block()
} catch (_: Throwable) {
    false
}

/**
 * Walks the live Android AccessibilityNodeInfo tree into an immutable [RawUiNode]
 * tree, recycling every fetched node (children before their parent) cleanly.
 */
private fun capturePerfAccessibilityTree(
    root: AccessibilityNodeInfo,
    maxNodes: Int = 1500,
): RawUiNode {
    var visited = 0
    val scratchBounds = Rect()
    fun capture(node: AccessibilityNodeInfo): RawUiNode {
        visited++
        val visible = safePerfFlag { node.isVisibleToUser }
        if (!visible) {
            return RawUiNode(visibleToUser = false)
        }
        scratchBounds.setEmpty()
        try {
            node.getBoundsInScreen(scratchBounds)
        } catch (_: Throwable) {
            // Keep zero bounds; prune drops degenerate nodes.
        }
        val boundsArray = intArrayOf(
            scratchBounds.left,
            scratchBounds.top,
            scratchBounds.right,
            scratchBounds.bottom,
        )
        val childCount = try {
            node.childCount
        } catch (_: Throwable) {
            0
        }
        val children: List<RawUiNode> = if (childCount > 0) {
            val list = ArrayList<RawUiNode>(childCount)
            for (index in 0 until childCount) {
                if (visited >= maxNodes) break
                val child = try {
                    node.getChild(index)
                } catch (_: Throwable) {
                    null
                } ?: continue
                try {
                    list.add(capture(child))
                } finally {
                    recyclePerfNode(child)
                }
            }
            list
        } else {
            emptyList()
        }
        return RawUiNode(
            text = safePerfText { node.text?.toString() },
            contentDesc = safePerfText { node.contentDescription?.toString() },
            viewId = safePerfText { node.viewIdResourceName },
            className = safePerfText { node.className?.toString() },
            bounds = boundsArray,
            visibleToUser = true,
            isPassword = safePerfFlag { node.isPassword },
            clickable = safePerfFlag { node.isClickable },
            longClickable = safePerfFlag { node.isLongClickable },
            editable = safePerfFlag { node.isEditable },
            scrollable = safePerfFlag { node.isScrollable },
            checked = safePerfFlag { node.isChecked },
            focused = safePerfFlag { node.isFocused },
            enabled = safePerfFlag { node.isEnabled },
            children = children,
            isHeading = safePerfFlag { node.isHeading },
        )
    }
    return capture(root)
}

private fun parsePerfTotalPssKib(meminfo: String): Long {
    val lines = meminfo.lines()
    for (line in lines) {
        val trimmed = line.trim()
        if (trimmed.startsWith("TOTAL PSS:")) {
            val number = Regex("\\d+").find(trimmed.substringAfter("TOTAL PSS:"))?.value?.toLongOrNull()
            if (number != null) return number
        }
    }
    for (line in lines) {
        val trimmed = line.trim()
        if (trimmed.startsWith("TOTAL")) {
            val tokens = trimmed.split(Regex("\\s+"))
            val number = tokens.getOrNull(1)?.toLongOrNull()
            if (number != null) return number
        }
    }
    return 0L
}

private fun executePerfShell(uiAutomation: UiAutomation, command: String): String {
    val pfd = uiAutomation.executeShellCommand(command)
    return ParcelFileDescriptor.AutoCloseInputStream(pfd).bufferedReader().use { it.readText() }
}

/**
 * Copies [source] to [destPath] through the shell process without needing shell
 * meta-characters in the command line: `sh -c cat>dest` reads the JSON payload
 * from the stdin pipe exposed by [UiAutomation.executeShellCommandRw].
 */
@SuppressLint("NewApi")
private fun copyPerfMetricsViaShell(uiAutomation: UiAutomation, source: File, destPath: String) {
    executePerfShell(uiAutomation, "mkdir -p $PERF_PERSISTENT_DIR")
    val fds = uiAutomation.executeShellCommandRw("/system/bin/sh -c cat>$destPath")
    try {
        ParcelFileDescriptor.AutoCloseOutputStream(fds[1]).use { stdin ->
            stdin.write(source.readBytes())
            stdin.flush()
        }
        ParcelFileDescriptor.AutoCloseInputStream(fds[0]).use { stdout ->
            stdout.readBytes()
        }
    } finally {
        for (fd in fds) {
            runCatching { fd.close() }
        }
    }
}

private fun isBenchAccessibilityServiceBound(dumpsys: String, serviceLabel: String): Boolean {
    val componentFlat =
        "$BENCH_ACCESSIBILITY_SERVICE_PACKAGE/$BENCH_ACCESSIBILITY_SERVICE_PACKAGE." +
            BENCH_ACCESSIBILITY_SERVICE_CLASS_SUFFIX
    val componentShort =
        "$BENCH_ACCESSIBILITY_SERVICE_PACKAGE/.$BENCH_ACCESSIBILITY_SERVICE_CLASS_SUFFIX"

    var inBoundServices = false
    var boundEntryFound = false
    for (rawLine in dumpsys.lines()) {
        val trimmed = rawLine.trim()
        if (trimmed.startsWith("Bound services")) {
            inBoundServices = true
            val remainder = trimmed.substringAfter("Bound services", "")
            if (isBenchBoundServiceEntry(remainder, componentFlat, componentShort, serviceLabel)) {
                boundEntryFound = true
            }
            continue
        }
        if (inBoundServices) {
            val sectionEnded = trimmed == "}" ||
                trimmed.startsWith("Enabled services") ||
                trimmed.startsWith("Binding services") ||
                trimmed.startsWith("Crashed services") ||
                trimmed.startsWith("Client list info") ||
                trimmed.startsWith("User state")
            if (sectionEnded) {
                inBoundServices = false
            } else if (isBenchBoundServiceEntry(rawLine, componentFlat, componentShort, serviceLabel)) {
                boundEntryFound = true
            }
        }
    }
    if (!boundEntryFound) return false
    return dumpsys.lines().any { line ->
        (line.contains(componentFlat) || line.contains(componentShort)) &&
            !line.contains("enabled_accessibility_services", ignoreCase = true)
    }
}

private fun isBenchBoundServiceEntry(
    line: String,
    componentFlat: String,
    componentShort: String,
    serviceLabel: String,
): Boolean {
    if (line.contains(componentFlat) || line.contains(componentShort)) return true
    return line.contains("Service[") && line.contains("label=$serviceLabel")
}

private fun benchAccessibilityDumpExcerpt(dumpsys: String): String {
    val relevant = dumpsys.lines().filter { line ->
        line.contains("Bound services") ||
            line.contains("Service[") ||
            line.contains("Enabled services") ||
            line.contains("Binding services") ||
            line.contains("Crashed services") ||
            line.contains("UiAutomation", ignoreCase = true) ||
            line.contains("DeviceControlAccessibilityService")
    }
    if (relevant.isEmpty()) {
        return dumpsys.take(1_500).ifBlank { "<empty dumpsys output>" }
    }
    return relevant.joinToString("\n").take(2_000)
}

/**
 * Layer 2 Android 17 emulator closed-loop benchmark covering the hot paths
 * optimized for device control: status, live UI-tree capture, multi-step batch,
 * cached AppPrefs reads, async audit appends and real `:tunnel` process memory.
 *
 * Fail-closed regression budgets are asserted in-test and `perf-metrics.json`
 * is persisted both in the app cache dir and in `/data/local/tmp/colabtunnel-e2e`
 * for CI artifact collection.
 */
@RunWith(AndroidJUnit4::class)
class DeviceControlPerfBenchmarkTest {

    @get:Rule(order = 0)
    val permissionRule: GrantPermissionRule =
        GrantPermissionRule.grant(Manifest.permission.POST_NOTIFICATIONS)

    @get:Rule(order = 1)
    val composeRule = createComposeRule()

    @Test
    fun benchmarkHotPathUiTreeBatchAndTunnelMemory() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        // Never call UiDevice.getInstance() here: it acquires UiAutomation with flags=0, which
        // suppresses (unbinds) all normal AccessibilityServices, including :tunnel's service.
        val uiAutomation = instrumentation.getUiAutomation(
            UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES,
        )
        val gate = DeviceControlBridge.gate
        val previousService = DeviceControlBridge.accessibilityService
        val tempRoot = File(context.cacheDir, "perf-bench-${System.nanoTime()}")
        val prefsDir = File(tempRoot, "prefs")
        val auditDir = File(tempRoot, "audit")
        var auditLog: AuditLogStore? = null

        try {
            gate.disarm()
            DeviceControlBridge.cancelAllPendingApprovals()

            // -----------------------------------------------------------------
            // 1) Ensure DeviceControlAccessibilityService is enabled & bound in
            //    :tunnel so dumpsys meminfo measures the real tunnel process.
            // -----------------------------------------------------------------
            val serviceLabel = context.getString(R.string.accessibility_service_label)
            var lastDumpsys = executePerfShell(uiAutomation, "dumpsys accessibility")
            if (!isBenchAccessibilityServiceBound(lastDumpsys, serviceLabel)) {
                // am instrument force-stops :tunnel, so a service bound before the run is marked
                // as crashed by AccessibilityManagerService. Toggle enabled_accessibility_services
                // off and back on so Android 14+ rebinds it (same recovery as DeviceControlE2ETest).
                executePerfShell(uiAutomation, "settings put secure enabled_accessibility_services \"\"")
                Thread.sleep(300L)
                executePerfShell(
                    uiAutomation,
                    "settings put secure enabled_accessibility_services " +
                        BENCH_ACCESSIBILITY_SERVICE_COMPONENT_FLAT,
                )
                executePerfShell(uiAutomation, "settings put secure accessibility_enabled 1")
            }
            val enableDeadline = SystemClock.elapsedRealtime() + 5_000L
            while (!BiometricAuthHelper.isAccessibilityServiceEnabled(context) &&
                SystemClock.elapsedRealtime() < enableDeadline
            ) {
                Thread.sleep(100L)
            }
            assertTrue(
                "DeviceControlAccessibilityService must be enabled in Android secure settings",
                BiometricAuthHelper.isAccessibilityServiceEnabled(context),
            )
            var bound = false
            val bindDeadline = SystemClock.elapsedRealtime() + 15_000L
            while (SystemClock.elapsedRealtime() < bindDeadline) {
                lastDumpsys = executePerfShell(uiAutomation, "dumpsys accessibility")
                if (isBenchAccessibilityServiceBound(lastDumpsys, serviceLabel)) {
                    bound = true
                    break
                }
                Thread.sleep(250L)
            }
            assertTrue(
                "DeviceControlAccessibilityService was not observed as bound in dumpsys accessibility " +
                    "within 15s; :tunnel must be alive for dumpsys meminfo. Excerpt:\n" +
                    benchAccessibilityDumpExcerpt(lastDumpsys),
                bound,
            )

            // -----------------------------------------------------------------
            // 2) Isolated fixture: cached AppPrefs, async audit log, armed gate
            //    and a realistic non-Settings windowInspector.
            // -----------------------------------------------------------------
            assertTrue(
                "Could not create perf benchmark temp root ${tempRoot.absolutePath}",
                tempRoot.mkdirs() || tempRoot.isDirectory,
            )
            assertTrue(
                "Could not create prefs dir ${prefsDir.absolutePath}",
                prefsDir.mkdirs() || prefsDir.isDirectory,
            )
            assertTrue(
                "Could not create audit dir ${auditDir.absolutePath}",
                auditDir.mkdirs() || auditDir.isDirectory,
            )
            val isolatedPrefs = AppPrefs(prefsDir)
            isolatedPrefs.update {
                it.copy(
                    deviceControlEnabled = true,
                    deviceControlTtlMinutes = 30,
                    deviceControlLaunchInPopup = false,
                )
            }
            // Warm the stat-based AppPrefs cache before benchmarking cached reads.
            val warmPrefs = isolatedPrefs.read()
            assertTrue("isolated prefs must be enabled", warmPrefs.deviceControlEnabled)
            assertEquals(30, warmPrefs.deviceControlTtlMinutes)

            val isolatedAudit = AuditLogStore(File(auditDir, AuditLogStore.AUDIT_FILE_NAME))
            auditLog = isolatedAudit
            val approvalHost = object : DeviceControlApprovalHost {
                override fun showTier2Approval(requestId: String, summary: String) = Unit

                override fun cancelTier2Approval(requestId: String) = Unit

                override fun showFeedbackNotification(
                    title: String,
                    message: String,
                    returnToPackage: String,
                    notificationId: Int,
                ) = Unit
            }
            val router = DeviceControlRouter(
                context = context,
                approvalHost = approvalHost,
                appPrefs = isolatedPrefs,
                auditLog = isolatedAudit,
                windowInspector = { _ ->
                    ActiveWindowSnapshot(
                        packageName = "com.example.benchmark",
                        windowTitle = "Perf Benchmark",
                        nodeTexts = listOf("Linha 1", "Abrir 1", "Nota 1"),
                        viewIds = listOf("com.example.benchmark:id/row_1"),
                    )
                },
            )

            gate.arm(
                ttlSeconds = 600,
                requireConfirmTier2 = false,
                disarmOnLock = true,
            )
            assertTrue("DeviceControlBridge.gate must be armed", gate.isArmed())

            // -----------------------------------------------------------------
            // 3) Rich Compose screen: header + 26 interactive rows (labels,
            //    buttons, text fields) for a realistic API 37 accessibility tree.
            // -----------------------------------------------------------------
            composeRule.setContent {
                MaterialTheme {
                    Column(modifier = Modifier.fillMaxSize()) {
                        Text(
                            text = "ColabTunnel Perf Benchmark",
                            style = MaterialTheme.typography.titleLarge,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                        )
                        LazyColumn(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            items(count = PERF_COMPOSE_ROWS, key = { index -> index }) { index ->
                                var note by remember { mutableStateOf("") }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Text(
                                        text = "Item ${index + 1}",
                                        modifier = Modifier.weight(0.35f),
                                        maxLines = 1,
                                    )
                                    Button(
                                        onClick = {},
                                        modifier = Modifier.weight(0.35f),
                                    ) {
                                        Text(text = "Abrir ${index + 1}", maxLines = 1)
                                    }
                                    OutlinedTextField(
                                        value = note,
                                        onValueChange = { note = it },
                                        label = { Text(text = "Nota ${index + 1}") },
                                        singleLine = true,
                                        modifier = Modifier.weight(0.30f),
                                    )
                                }
                            }
                        }
                    }
                }
            }
            composeRule.waitForIdle()

            // Wait briefly for the Compose activity window to become the active accessibility root.
            var rootReady = false
            val rootDeadline = SystemClock.elapsedRealtime() + 5_000L
            while (SystemClock.elapsedRealtime() < rootDeadline) {
                val probe = uiAutomation.rootInActiveWindow
                if (probe != null) {
                    val childCount = probe.childCount
                    recyclePerfNode(probe)
                    if (childCount > 0) {
                        rootReady = true
                        break
                    }
                }
                Thread.sleep(100L)
            }
            assertTrue(
                "Compose benchmark window was not exposed via uiAutomation.rootInActiveWindow within 5s",
                rootReady,
            )

            // -----------------------------------------------------------------
            // 4) Warmup x3 + measured x20 for each hot path.
            // -----------------------------------------------------------------

            // 4.1) status_hot_path: armed gate, cached AppPrefs, async audit log.
            var statusProbe: RouterHttpResponse? = null
            val statusStats = measurePerfLatency {
                val response = router.handleRequest("GET", "/v1/status", null)
                statusProbe = response
            }
            val finalStatus = statusProbe ?: throw AssertionError("status_hot_path did not execute")
            assertEquals(200, finalStatus.statusCode)
            val finalStatusJson = JSONObject(String(finalStatus.body, Charsets.UTF_8))
            assertTrue(
                "status_hot_path must return ok=true: $finalStatusJson",
                finalStatusJson.optBoolean("ok", false),
            )
            assertEquals("com.example.benchmark", finalStatusJson.optString("foreground_package"))

            // 4.2) ui_tree_live_capture: live Binder IPC walk + prune + JSON/gzip/compact size.
            var latestPayloadMetrics: PerfPayloadMetrics? = null
            val uiTreeStats = measurePerfLatency {
                val rootNode = uiAutomation.rootInActiveWindow
                    ?: error("uiAutomation.rootInActiveWindow returned null during ui_tree_live_capture")
                val rootPackage: String
                val rawTree: RawUiNode
                try {
                    rootPackage = try {
                        rootNode.packageName?.toString().orEmpty()
                    } catch (_: Throwable) {
                        ""
                    }
                    rawTree = capturePerfAccessibilityTree(rootNode)
                } finally {
                    recyclePerfNode(rootNode)
                }
                val tree = UiTreeSerializer.prune(
                    root = rawTree,
                    packageName = rootPackage,
                    windowTitle = "ColabTunnel Perf Benchmark",
                )
                val rawJsonBytes = tree.toJson().toByteArray(Charsets.UTF_8)
                val compactJsonBytes = compactPerfUiTreeJson(tree).toByteArray(Charsets.UTF_8)
                val gzipBytes = gzipPerfBytes(rawJsonBytes).size
                val compactGzipBytes = gzipPerfBytes(compactJsonBytes).size
                val rawSize = rawJsonBytes.size.toDouble()
                latestPayloadMetrics = PerfPayloadMetrics(
                    nodeCount = tree.nodes.size,
                    rawJsonBytes = rawJsonBytes.size,
                    gzipBytes = gzipBytes,
                    compactJsonBytes = compactJsonBytes.size,
                    compactGzipBytes = compactGzipBytes,
                    compactReductionPct = (rawJsonBytes.size - compactJsonBytes.size).toDouble() * 100.0 / rawSize,
                    gzipReductionPct = (rawJsonBytes.size - gzipBytes).toDouble() * 100.0 / rawSize,
                )
            }
            val payload = latestPayloadMetrics
                ?: throw AssertionError("ui_tree_live_capture did not record payload metrics")

            // 4.3) batch_multi_step: sleep(0) + done + sleep(0), return_ui_tree=false.
            val batchBody = JSONObject().apply {
                put(
                    "steps",
                    JSONArray().apply {
                        put(
                            JSONObject().apply {
                                put("action", "sleep")
                                put("ms", 0)
                            },
                        )
                        put(
                            JSONObject().apply {
                                put("action", "done")
                                put("message", "perf benchmark done")
                                put("return_to_package", "com.t3tools.t3code")
                            },
                        )
                        put(
                            JSONObject().apply {
                                put("action", "sleep")
                                put("ms", 0)
                            },
                        )
                    },
                )
                put("return_ui_tree", false)
            }.toString().toByteArray(Charsets.UTF_8)

            // In this main instrumentation process DeviceControlBridge has no bound service
            // (the real one lives in :tunnel). Register a local, never-attached service handle
            // so route() passes its non-null service gate while handleBatch executes the
            // sleep/done/sleep steps (which never dereference the service). Restore right after.
            DeviceControlBridge.accessibilityService = DeviceControlAccessibilityService()
            var batchProbe: RouterHttpResponse? = null
            val batchStats = try {
                measurePerfLatency {
                    val response = router.handleRequest("POST", "/v1/batch", batchBody)
                    batchProbe = response
                }
            } finally {
                DeviceControlBridge.accessibilityService = previousService
            }
            val finalBatch = batchProbe ?: throw AssertionError("batch_multi_step did not execute")
            assertEquals(200, finalBatch.statusCode)
            val finalBatchJson = JSONObject(String(finalBatch.body, Charsets.UTF_8))
            assertTrue(
                "batch_multi_step must return ok=true: $finalBatchJson",
                finalBatchJson.optBoolean("ok", false),
            )
            assertEquals(3, finalBatchJson.optInt("completed_steps", -1))
            assertEquals(3, finalBatchJson.optInt("total_steps", -1))
            assertEquals(3, finalBatchJson.getJSONArray("results").length())
            assertFalse("batch_multi_step must omit ui_tree: $finalBatchJson", finalBatchJson.has("ui_tree"))

            // 4.4) prefs_cached_read: warm stat-cached read.
            var prefsProbe: AppPrefsSnapshot? = null
            val prefsStats = measurePerfLatency {
                prefsProbe = isolatedPrefs.read()
            }
            val finalPrefs = prefsProbe ?: throw AssertionError("prefs_cached_read did not execute")
            assertTrue("prefs_cached_read must observe cached enabled=true", finalPrefs.deviceControlEnabled)
            assertEquals(30, finalPrefs.deviceControlTtlMinutes)

            // 4.5) audit_async_append: non-blocking enqueue path.
            var auditSequence = 0
            val auditStats = measurePerfLatency {
                val sequence = auditSequence++
                isolatedAudit.append(
                    AuditEntry(
                        timestampUnix = 1_700_000_000L + sequence,
                        method = "GET",
                        path = PERF_AUDIT_BENCH_PATH,
                        targetPackage = "com.example.benchmark",
                        summary = "perf-bench-append $sequence",
                        outcome = AuditOutcome.OK,
                    ),
                )
            }

            // Every router request and synthetic append from the warmup + measured loops
            // must be durably persisted once flushed.
            assertTrue(
                "auditLog.flush(5_000L) must persist all queued audit entries",
                isolatedAudit.flush(5_000L),
            )
            val persistedAudit = isolatedAudit.readAll()
            val expectedRouterAuditEntries = PERF_WARMUP_ITERATIONS + PERF_MEASURED_ITERATIONS
            val expectedAuditEntries = expectedRouterAuditEntries * 3
            assertEquals(
                "expected $expectedAuditEntries persisted audit entries (status + batch + synthetic appends)",
                expectedAuditEntries,
                persistedAudit.size,
            )
            assertEquals(
                expectedRouterAuditEntries,
                persistedAudit.count { it.method == "GET" && it.path == "/v1/status" },
            )
            assertEquals(
                expectedRouterAuditEntries,
                persistedAudit.count { it.method == "POST" && it.path == "/v1/batch" },
            )
            assertEquals(
                expectedRouterAuditEntries,
                persistedAudit.count { it.path == PERF_AUDIT_BENCH_PATH },
            )
            assertTrue(
                "all persisted audit entries must have outcome OK",
                persistedAudit.all { it.outcome == AuditOutcome.OK },
            )
            assertFalse(
                "flush must leave no audit .tmp file",
                File(auditDir, "${AuditLogStore.AUDIT_FILE_NAME}.tmp").exists(),
            )

            // -----------------------------------------------------------------
            // 5) Real :tunnel and main process memory from dumpsys meminfo.
            // -----------------------------------------------------------------
            val tunnelMemInfo = executePerfShell(
                uiAutomation,
                "dumpsys meminfo ${context.packageName}:tunnel",
            )
            val mainMemInfo = executePerfShell(
                uiAutomation,
                "dumpsys meminfo ${context.packageName}",
            )
            val tunnelPssKib = parsePerfTotalPssKib(tunnelMemInfo)
            val mainPssKib = parsePerfTotalPssKib(mainMemInfo)
            val tunnelPssMib = tunnelPssKib / 1024.0
            val mainPssMib = mainPssKib / 1024.0
            val tunnelRunning = tunnelPssKib > 0L
            assertTrue(
                "${context.packageName}:tunnel must be alive for real memory measurement; " +
                    "dumpsys meminfo output:\n$tunnelMemInfo",
                tunnelRunning,
            )
            assertTrue(
                "main process PSS must be measurable from dumpsys meminfo; output:\n$mainMemInfo",
                mainPssKib > 0L,
            )

            // -----------------------------------------------------------------
            // 6) Build and persist perf-metrics.json (cacheDir + /data/local/tmp).
            // -----------------------------------------------------------------
            val metricsJson = JSONObject().apply {
                put("schema_version", 1)
                put("api_level", Build.VERSION.SDK_INT)
                put("iterations", PERF_MEASURED_ITERATIONS)
                put(
                    "metrics",
                    JSONObject().apply {
                        put("status_hot_path", statusStats.toJsonObject())
                        put("ui_tree_live_capture", uiTreeStats.toJsonObject())
                        put("batch_multi_step", batchStats.toJsonObject())
                        put("prefs_cached_read", prefsStats.toJsonObject())
                        put("audit_async_append", auditStats.toJsonObject())
                    },
                )
                put(
                    "payload",
                    JSONObject().apply {
                        put("node_count", payload.nodeCount)
                        put("raw_json_bytes", payload.rawJsonBytes)
                        put("gzip_bytes", payload.gzipBytes)
                        put("compact_json_bytes", payload.compactJsonBytes)
                        put("compact_gzip_bytes", payload.compactGzipBytes)
                        put("compact_reduction_pct", roundPerf(payload.compactReductionPct))
                        put("gzip_reduction_pct", roundPerf(payload.gzipReductionPct))
                    },
                )
                put(
                    "memory",
                    JSONObject().apply {
                        put("tunnel_process_running", tunnelRunning)
                        put("tunnel_pss_kib", tunnelPssKib)
                        put("tunnel_pss_mib", roundPerf(tunnelPssMib))
                        put("main_pss_kib", mainPssKib)
                        put("main_pss_mib", roundPerf(mainPssMib))
                    },
                )
            }
            val metricsText = metricsJson.toString(2)

            val cacheFile = File(context.cacheDir, PERF_METRICS_FILE_NAME)
            cacheFile.writeText(metricsText, Charsets.UTF_8)
            assertTrue(
                "perf-metrics.json must be written to ${cacheFile.absolutePath} (> $PERF_MIN_METRICS_BYTES bytes)",
                cacheFile.isFile && cacheFile.length() > PERF_MIN_METRICS_BYTES,
            )
            val persistentPath = "$PERF_PERSISTENT_DIR/$PERF_METRICS_FILE_NAME"
            copyPerfMetricsViaShell(uiAutomation, cacheFile, persistentPath)
            val copiedSizeOut = executePerfShell(uiAutomation, "stat -c %s $persistentPath").trim()
            val copiedBytes = copiedSizeOut.toLongOrNull() ?: 0L
            assertTrue(
                "perf-metrics.json must be copied to $persistentPath (> $PERF_MIN_METRICS_BYTES bytes); " +
                    "stat output='$copiedSizeOut'",
                copiedBytes > PERF_MIN_METRICS_BYTES,
            )

            // -----------------------------------------------------------------
            // 7) Fail-closed regression budgets.
            // -----------------------------------------------------------------
            assertTrue(
                "status_hot_path p95_ms=${statusStats.p95Ms} exceeds 50.0ms budget",
                statusStats.p95Ms <= 50.0,
            )
            assertTrue(
                "ui_tree_live_capture p95_ms=${uiTreeStats.p95Ms} exceeds 250.0ms budget",
                uiTreeStats.p95Ms <= 250.0,
            )
            assertTrue(
                "batch_multi_step p95_ms=${batchStats.p95Ms} exceeds 50.0ms budget",
                batchStats.p95Ms <= 50.0,
            )
            assertTrue(
                "prefs_cached_read p95_ms=${prefsStats.p95Ms} exceeds 5.0ms budget",
                prefsStats.p95Ms <= 5.0,
            )
            assertTrue(
                "audit_async_append p95_ms=${auditStats.p95Ms} exceeds 5.0ms budget",
                auditStats.p95Ms <= 5.0,
            )
            assertTrue(
                "payload.node_count=${payload.nodeCount} must be >= $PERF_MIN_NODE_COUNT",
                payload.nodeCount >= PERF_MIN_NODE_COUNT,
            )
            assertTrue(
                "payload.compact_json_bytes=${payload.compactJsonBytes} must be smaller than " +
                    "raw_json_bytes=${payload.rawJsonBytes}",
                payload.compactJsonBytes < payload.rawJsonBytes,
            )
            if (tunnelPssKib > 0L) {
                assertTrue(
                    "tunnel_pss_mib=${roundPerf(tunnelPssMib)} exceeds $PERF_MAX_TUNNEL_PSS_MIB MiB budget",
                    tunnelPssMib <= PERF_MAX_TUNNEL_PSS_MIB,
                )
            }
        } finally {
            gate.disarm()
            DeviceControlBridge.cancelAllPendingApprovals()
            DeviceControlBridge.accessibilityService = previousService
            runCatching { auditLog?.flush(2_000L) }
            tempRoot.deleteRecursively()
        }
    }
}
