package dev.lgwacker.colabtunnel.devicecontrol

import android.content.Context
import androidx.compose.runtime.Immutable
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.ArrayDeque
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

/** Outcome recorded for every device-control request in the append-only audit log. */
enum class AuditOutcome(val wireValue: String) {
    OK("OK"),
    BLOCKED_TIER3("BLOCKED_TIER3"),
    DENIED("DENIED"),
    TIMEOUT("TIMEOUT"),
    DISARMED("DISARMED"),
    ERROR("ERROR");

    companion object {
        fun fromWire(value: String?): AuditOutcome {
            val normalized = value?.trim()?.uppercase(Locale.US).orEmpty()
            return entries.firstOrNull { it.wireValue == normalized } ?: ERROR
        }
    }
}

/** Single append-only audit log record. */
@Immutable
data class AuditEntry(
    val timestampUnix: Long,
    val method: String,
    val path: String,
    val targetPackage: String,
    val summary: String,
    val outcome: AuditOutcome,
)

/**
 * Append-only, ring-buffered audit log persisted to a JSON file.
 *
 * `append` is non-blocking: entries are queued in memory and coalesced onto a single
 * shared daemon writer thread. Each flush drains the queue, then writes atomically
 * (`.tmp` + `fd.sync()` + rename) serialized across threads (in-process monitor) and
 * processes (advisory file lock on `<file>.lock`). [readAll] drains pending entries
 * before reading lock-free from the atomically replaced file; [flush] bounds waiting on
 * an in-flight write. No delete/clear/edit API is exposed by design.
 */
class AuditLogStore(
    private val file: File,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
) {
    constructor(context: Context) : this(
        File((context.applicationContext ?: context).filesDir, AUDIT_FILE_NAME),
    )

    private val capacity: Int = maxEntries.coerceAtLeast(1)
    private val queue: PendingQueue = pendingQueueFor(file)

    fun append(entry: AuditEntry) {
        val target = queue
        val pending = PendingEntry(entry, capacity)
        var shouldSchedule = false
        synchronized(target.stateLock) {
            target.entries.addLast(pending)
            if (!target.scheduled) {
                target.scheduled = true
                shouldSchedule = true
            }
        }
        if (shouldSchedule) {
            try {
                WRITER_EXECUTOR.execute { runScheduledFlush(target) }
            } catch (_: RejectedExecutionException) {
                synchronized(target.stateLock) {
                    target.scheduled = false
                }
            }
        }
    }

    fun flush(timeoutMs: Long = DEFAULT_FLUSH_TIMEOUT_MS): Boolean {
        val target = queue
        val deadlineNanos = System.nanoTime() +
            TimeUnit.MILLISECONDS.toNanos(timeoutMs.coerceAtLeast(0L))
        while (true) {
            synchronized(target.stateLock) {
                if (target.entries.isEmpty() && !target.flushMutex.isLocked) {
                    return true
                }
            }
            if (!acquireFlushMutex(target, deadlineNanos)) return false
            try {
                val batch = synchronized(target.stateLock) {
                    if (target.entries.isEmpty()) {
                        return true
                    }
                    ArrayList(target.entries).also { target.entries.clear() }
                }
                if (!persistBatch(target, batch)) return false
            } finally {
                target.flushMutex.unlock()
            }
        }
    }

    fun flushAsync(timeoutMs: Long = DEFAULT_FLUSH_TIMEOUT_MS) {
        try {
            WRITER_EXECUTOR.execute { flush(timeoutMs) }
        } catch (_: RejectedExecutionException) {
            // Executor is process-lifetime; rejection can only mean shutdown during teardown.
        }
    }

    fun readAll(): List<AuditEntry> {
        flushIfPending()
        val entries = readAllUnlocked(file)
        return if (entries.size > capacity) entries.takeLast(capacity) else entries
    }

    fun readRecent(limit: Int = capacity): List<AuditEntry> {
        val safeLimit = limit.coerceAtLeast(0)
        if (safeLimit == 0) return emptyList()
        return readAll().asReversed().take(safeLimit)
    }

    private fun flushIfPending() {
        val target = queue
        val hasPending = synchronized(target.stateLock) {
            target.entries.isNotEmpty() || target.flushMutex.isLocked
        }
        if (!hasPending) return
        flush()
    }

    private fun acquireFlushMutex(target: PendingQueue, deadlineNanos: Long): Boolean {
        val remainingNanos = deadlineNanos - System.nanoTime()
        return try {
            if (remainingNanos <= 0L) {
                target.flushMutex.tryLock()
            } else {
                target.flushMutex.tryLock(remainingNanos, TimeUnit.NANOSECONDS)
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }

    private fun runScheduledFlush(target: PendingQueue) {
        while (true) {
            target.flushMutex.lock()
            try {
                val batch = synchronized(target.stateLock) {
                    if (target.entries.isEmpty()) {
                        target.scheduled = false
                        return
                    }
                    ArrayList(target.entries).also { target.entries.clear() }
                }
                if (!persistBatch(target, batch)) {
                    synchronized(target.stateLock) {
                        target.scheduled = false
                    }
                    return
                }
            } finally {
                target.flushMutex.unlock()
            }
        }
    }

    private fun persistBatch(target: PendingQueue, batch: List<PendingEntry>): Boolean {
        if (batch.isEmpty()) return true
        val effectiveCapacity = batch.minOf { it.capacity }
        val persisted = try {
            withFileLock(target.file, createDir = true) {
                val existing = readAllUnlocked(target.file)
                val updated = ArrayList<AuditEntry>(existing.size + batch.size)
                updated.addAll(existing)
                for (pending in batch) {
                    updated.add(pending.entry)
                }
                val trimmed = if (updated.size > effectiveCapacity) {
                    updated.subList(updated.size - effectiveCapacity, updated.size).toList()
                } else {
                    updated
                }
                writeUnlocked(target.file, trimmed)
            }
            true
        } catch (_: Exception) {
            false
        }
        if (!persisted) {
            synchronized(target.stateLock) {
                val merged = ArrayDeque<PendingEntry>(target.entries.size + batch.size)
                merged.addAll(batch)
                merged.addAll(target.entries)
                target.entries.clear()
                target.entries.addAll(merged)
            }
        }
        return persisted
    }

    private fun <T> withFileLock(target: File, createDir: Boolean, block: () -> T): T =
        synchronized(PROCESS_LOCK) {
            val parent = target.absoluteFile.parentFile
            if (createDir && parent != null) {
                ensureDirectory(parent)
            }
            if (parent == null || !parent.isDirectory) {
                return@synchronized block()
            }
            val lockFile = File(parent, target.name + LOCK_SUFFIX)
            RandomAccessFile(lockFile, "rw").use { raf ->
                raf.channel.lock().use {
                    block()
                }
            }
        }

    private fun readAllUnlocked(target: File): List<AuditEntry> {
        if (!target.isFile) return emptyList()
        val raw = try {
            target.readText(Charsets.UTF_8)
        } catch (_: IOException) {
            return emptyList()
        }
        if (raw.isBlank()) return emptyList()
        return try {
            parseEntries(raw)
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun parseEntries(raw: String): List<AuditEntry> {
        val trimmed = raw.trim()
        val array = if (trimmed.startsWith("[")) {
            JSONArray(trimmed)
        } else {
            JSONObject(trimmed).optJSONArray(KEY_ENTRIES) ?: return emptyList()
        }
        val entries = ArrayList<AuditEntry>(array.length())
        for (index in 0 until array.length()) {
            val obj = array.optJSONObject(index) ?: continue
            entries.add(
                AuditEntry(
                    timestampUnix = obj.optLong(KEY_TIMESTAMP_UNIX, 0L),
                    method = obj.optString(KEY_METHOD, ""),
                    path = obj.optString(KEY_PATH, ""),
                    targetPackage = obj.optString(KEY_TARGET_PACKAGE, ""),
                    summary = obj.optString(KEY_SUMMARY, ""),
                    outcome = AuditOutcome.fromWire(obj.optString(KEY_OUTCOME, "")),
                ),
            )
        }
        return entries
    }

    private fun writeUnlocked(target: File, entries: List<AuditEntry>) {
        val parent = target.absoluteFile.parentFile
            ?: throw IOException("Diretório inválido para o log de auditoria")
        ensureDirectory(parent)
        val tmp = File(parent, target.name + TMP_SUFFIX)
        val payload = JSONObject().apply {
            put(KEY_VERSION, FORMAT_VERSION)
            put(
                KEY_ENTRIES,
                JSONArray().apply {
                    entries.forEach { entry ->
                        put(
                            JSONObject().apply {
                                put(KEY_TIMESTAMP_UNIX, entry.timestampUnix)
                                put(KEY_METHOD, entry.method)
                                put(KEY_PATH, entry.path)
                                put(KEY_TARGET_PACKAGE, entry.targetPackage)
                                put(KEY_SUMMARY, entry.summary)
                                put(KEY_OUTCOME, entry.outcome.wireValue)
                            },
                        )
                    }
                },
            )
        }.toString().toByteArray(Charsets.UTF_8)
        writeAtomically(target, tmp, payload)
    }

    private data class PendingEntry(
        val entry: AuditEntry,
        val capacity: Int,
    )

    private class PendingQueue(val file: File) {
        val stateLock = Any()
        val entries = ArrayDeque<PendingEntry>()
        var scheduled = false
        val flushMutex = ReentrantLock()
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES = 200
        const val AUDIT_FILE_NAME = "device_control_audit.json"
        const val DEFAULT_FLUSH_TIMEOUT_MS = 5_000L

        private const val LOCK_SUFFIX = ".lock"
        private const val TMP_SUFFIX = ".tmp"
        private const val KEY_VERSION = "version"
        private const val FORMAT_VERSION = 1
        private const val KEY_ENTRIES = "entries"
        private const val KEY_TIMESTAMP_UNIX = "timestamp_unix"
        private const val KEY_METHOD = "method"
        private const val KEY_PATH = "path"
        private const val KEY_TARGET_PACKAGE = "target_package"
        private const val KEY_SUMMARY = "summary"
        private const val KEY_OUTCOME = "outcome"

        /** Serializes read-modify-write across threads within the process. */
        private val PROCESS_LOCK = Any()

        /** Shared per-file pending queues so independent stores in one process coalesce writes. */
        private val PENDING_QUEUES = ConcurrentHashMap<String, PendingQueue>()

        /** Single daemon writer thread; append only schedules coalesced flushes here. */
        private val WRITER_EXECUTOR: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "AuditLogStore-writer").apply { isDaemon = true }
        }

        init {
            // Warm the daemon thread so the first append never pays thread creation cost.
            WRITER_EXECUTOR.execute {}
        }

        private fun pendingQueueFor(target: File): PendingQueue {
            val key = try {
                target.canonicalPath
            } catch (_: IOException) {
                target.absolutePath
            } catch (_: SecurityException) {
                target.absolutePath
            }
            return PENDING_QUEUES.computeIfAbsent(key) { canonical ->
                PendingQueue(File(canonical))
            }
        }
    }
}

/** Cross-process runtime marker describing whether device control is currently armed. */
@Immutable
data class RuntimeArmedMarker(
    val armed: Boolean = false,
    val expiresElapsedMs: Long = 0L,
    val bootCount: Int = -1,
)

/**
 * Persists the armed state across the `:tunnel` and UI processes using an atomic
 * JSON marker file. Fails closed on missing/corrupt data or boot-count mismatch.
 */
class DeviceControlRuntimeMarker(private val dir: File) {
    constructor(context: Context) : this((context.applicationContext ?: context).filesDir)

    fun write(armed: Boolean, expiresElapsedMs: Long, bootCount: Int) {
        withLock(createDir = true) {
            val payload = JSONObject().apply {
                put(KEY_ARMED, armed)
                put(KEY_EXPIRES_ELAPSED_MS, expiresElapsedMs)
                put(KEY_BOOT_COUNT, bootCount)
            }.toString().toByteArray(Charsets.UTF_8)
            writeAtomically(
                File(dir, RUNTIME_FILE_NAME),
                File(dir, RUNTIME_TMP_FILE_NAME),
                payload,
            )
        }
    }

    fun read(): RuntimeArmedMarker = readUnlocked()

    fun isCurrentlyArmed(nowElapsedMs: Long, currentBootCount: Int): Boolean {
        val marker = read()
        if (!marker.armed) return false
        if (marker.expiresElapsedMs <= nowElapsedMs) return false
        if (currentBootCount >= 0 && marker.bootCount >= 0 && marker.bootCount != currentBootCount) {
            return false
        }
        return true
    }

    private fun readUnlocked(): RuntimeArmedMarker {
        val file = File(dir, RUNTIME_FILE_NAME)
        if (!file.isFile) return RuntimeArmedMarker()
        val raw = try {
            file.readText(Charsets.UTF_8)
        } catch (_: IOException) {
            return RuntimeArmedMarker()
        }
        if (raw.isBlank()) return RuntimeArmedMarker()
        return try {
            val obj = JSONObject(raw)
            val armedValue = obj.opt(KEY_ARMED)
            val expiresValue = obj.opt(KEY_EXPIRES_ELAPSED_MS)
            val bootValue = obj.opt(KEY_BOOT_COUNT)
            if (armedValue !is Boolean || expiresValue !is Number || bootValue !is Number) {
                return RuntimeArmedMarker()
            }
            RuntimeArmedMarker(
                armed = armedValue,
                expiresElapsedMs = expiresValue.toLong(),
                bootCount = bootValue.toInt(),
            )
        } catch (_: Exception) {
            RuntimeArmedMarker()
        }
    }

    private fun <T> withLock(createDir: Boolean, block: () -> T): T = synchronized(PROCESS_LOCK) {
        if (createDir) {
            ensureDirectory(dir)
        }
        if (!dir.isDirectory) {
            return@synchronized block()
        }
        val lockFile = File(dir, RUNTIME_LOCK_FILE_NAME)
        RandomAccessFile(lockFile, "rw").use { raf ->
            raf.channel.lock().use {
                block()
            }
        }
    }

    companion object {
        const val RUNTIME_FILE_NAME = "device_control_runtime.json"
        const val RUNTIME_TMP_FILE_NAME = "device_control_runtime.json.tmp"
        private const val RUNTIME_LOCK_FILE_NAME = "device_control_runtime.json.lock"
        private const val KEY_ARMED = "armed"
        private const val KEY_EXPIRES_ELAPSED_MS = "expires_elapsed_ms"
        private const val KEY_BOOT_COUNT = "boot_count"

        /** Serializes read-modify-write across threads within the process. */
        private val PROCESS_LOCK = Any()
    }
}

private fun ensureDirectory(dir: File) {
    if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) {
        throw IOException("Não foi possível criar o diretório $dir")
    }
}

private fun writeAtomically(target: File, tmp: File, payload: ByteArray) {
    val parent = target.absoluteFile.parentFile
    if (parent != null) {
        ensureDirectory(parent)
    }
    try {
        FileOutputStream(tmp).use { out ->
            out.write(payload)
            out.flush()
            out.fd.sync()
        }
        try {
            Files.move(
                tmp.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    } finally {
        if (tmp.exists()) {
            tmp.delete()
        }
    }
}
