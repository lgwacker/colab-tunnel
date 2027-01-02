package dev.lgwacker.colabtunnel.security

import android.content.Context
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.time.Instant
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock

/** App-level preferences persisted outside SharedPreferences so they can be shared across processes. */
data class AppPrefsSnapshot(
    val autoStartOnBoot: Boolean = true,
    val explicitlyStopped: Boolean = false,
    val deviceControlEnabled: Boolean = false,
    val deviceControlTtlMinutes: Int = 15,
    val deviceControlRequireConfirmTier2: Boolean = true,
    val deviceControlDisarmOnLock: Boolean = true,
    val deviceControlCustomBlockedPackages: List<String> = emptyList(),
    val deviceControlLaunchInPopup: Boolean = true,
    val autoDisableAccessibilityOnDisarm: Boolean = true,
    val pendingArmReturnTarget: String = "",
    val pendingArmReturnUntilElapsedMs: Long = 0L,
)

/**
 * Cross-process preferences backed by `filesDir/app_prefs.json`.
 *
 * Writes are atomic (`.tmp` + `fd.sync()` + rename), serialized across threads (in-process
 * monitor) and cooperative processes (advisory file lock on write paths). Reads are
 * lock-free with respect to the lock file and rely on stat-based caching plus atomic rename.
 * Async mutations are queued per canonical directory and overlaid in memory immediately so
 * readers observe FIFO-ordered pending transforms before the single I/O thread persists them.
 * The [AppPrefs] constructor taking a [File] is pure JVM so unit tests never touch Android
 * framework APIs.
 */
class AppPrefs(dir: File) {
    constructor(context: Context) : this((context.applicationContext ?: context).filesDir)

    private val state: PendingDirState = pendingDirStateFor(dir)

    fun read(): AppPrefsSnapshot {
        val targetState = state
        return synchronized(targetState.stateLock) {
            val base = readBaseSnapshotLocked(targetState)
            applyPendingLocked(targetState, base)
        }
    }

    fun invalidateCache() {
        val targetState = state
        synchronized(targetState.stateLock) {
            targetState.cachedSnapshot = null
        }
    }

    fun isAutoStartOnBoot(): Boolean = read().autoStartOnBoot

    fun isExplicitlyStopped(): Boolean = read().explicitlyStopped

    fun setAutoStartOnBoot(enabled: Boolean) {
        update { it.copy(autoStartOnBoot = enabled) }
    }

    fun setExplicitlyStopped(stopped: Boolean) {
        update { it.copy(explicitlyStopped = stopped) }
    }

    fun setExplicitlyStoppedAsync(stopped: Boolean) {
        enqueueTransform { it.copy(explicitlyStopped = stopped) }
    }

    fun isDeviceControlEnabled(): Boolean = read().deviceControlEnabled

    fun setDeviceControlEnabled(enabled: Boolean) {
        update { it.copy(deviceControlEnabled = enabled) }
    }

    fun setDeviceControlTtlMinutes(minutes: Int) {
        val sanitized = sanitizeDeviceControlTtlMinutes(minutes)
        update { it.copy(deviceControlTtlMinutes = sanitized) }
    }

    fun setDeviceControlRequireConfirmTier2(requireConfirm: Boolean) {
        update { it.copy(deviceControlRequireConfirmTier2 = requireConfirm) }
    }

    fun setDeviceControlDisarmOnLock(disarmOnLock: Boolean) {
        update { it.copy(deviceControlDisarmOnLock = disarmOnLock) }
    }

    fun setDeviceControlCustomBlockedPackages(packages: List<String>) {
        val normalized = normalizePackages(packages)
        update { it.copy(deviceControlCustomBlockedPackages = normalized) }
    }

    fun isDeviceControlLaunchInPopup(): Boolean = read().deviceControlLaunchInPopup

    fun setDeviceControlLaunchInPopup(enabled: Boolean) {
        update { it.copy(deviceControlLaunchInPopup = enabled) }
    }

    fun isAutoDisableAccessibilityOnDisarm(): Boolean = read().autoDisableAccessibilityOnDisarm

    fun setAutoDisableAccessibilityOnDisarm(enabled: Boolean) {
        update { it.copy(autoDisableAccessibilityOnDisarm = enabled) }
    }

    fun setPendingArmReturn(target: String, untilElapsedMs: Long) {
        val (sanitizedTarget, sanitizedUntil) = sanitizePendingArmReturn(target, untilElapsedMs)
        update {
            it.copy(
                pendingArmReturnTarget = sanitizedTarget,
                pendingArmReturnUntilElapsedMs = sanitizedUntil,
            )
        }
    }

    fun setPendingArmReturnAsync(target: String, untilElapsedMs: Long) {
        val (sanitizedTarget, sanitizedUntil) = sanitizePendingArmReturn(target, untilElapsedMs)
        enqueueTransform {
            it.copy(
                pendingArmReturnTarget = sanitizedTarget,
                pendingArmReturnUntilElapsedMs = sanitizedUntil,
            )
        }
    }

    fun clearPendingArmReturn() {
        val targetState = state
        withWriteIo(targetState, createDir = false) {
            val (current, valid) = readUnlockedWithValidity(targetState)
            val batch = snapshotPending(targetState)
            if (!valid && batch.isEmpty()) return@withWriteIo
            val working = applyTransforms(current, batch)
            if (working.pendingArmReturnTarget.isEmpty() &&
                working.pendingArmReturnUntilElapsedMs == 0L
            ) {
                if (batch.isNotEmpty()) {
                    writeUnlocked(working, targetState, pendingToRemove = batch.size)
                }
                return@withWriteIo
            }
            val cleared = working.copy(
                pendingArmReturnTarget = "",
                pendingArmReturnUntilElapsedMs = 0L,
            )
            writeUnlocked(cleared, targetState, pendingToRemove = batch.size)
        }
    }

    fun clearPendingArmReturnAsync() {
        enqueueTransform { current ->
            if (current.pendingArmReturnTarget.isEmpty() &&
                current.pendingArmReturnUntilElapsedMs == 0L
            ) {
                current
            } else {
                current.copy(
                    pendingArmReturnTarget = "",
                    pendingArmReturnUntilElapsedMs = 0L,
                )
            }
        }
    }

    fun consumePendingArmReturnIfValid(
        nowElapsedMs: Long = SystemClock.elapsedRealtime(),
    ): String? {
        val targetState = state
        return withWriteIo(targetState, createDir = false) {
            val (current, valid) = readUnlockedWithValidity(targetState)
            val batch = snapshotPending(targetState)
            if (!valid && batch.isEmpty()) return@withWriteIo null
            val working = applyTransforms(current, batch)
            if (working.pendingArmReturnTarget.isEmpty() &&
                working.pendingArmReturnUntilElapsedMs == 0L
            ) {
                if (batch.isNotEmpty()) {
                    writeUnlocked(working, targetState, pendingToRemove = batch.size)
                }
                return@withWriteIo null
            }
            val cleared = working.copy(
                pendingArmReturnTarget = "",
                pendingArmReturnUntilElapsedMs = 0L,
            )
            writeUnlocked(cleared, targetState, pendingToRemove = batch.size)
            val target = working.pendingArmReturnTarget
            val until = working.pendingArmReturnUntilElapsedMs
            val remainingMs = until - nowElapsedMs
            if (target.isNotEmpty() &&
                until > nowElapsedMs &&
                remainingMs > 0L &&
                remainingMs <= PENDING_ARM_MAX_CLOCK_SKEW_MS
            ) {
                target
            } else {
                null
            }
        }
    }

    fun update(transform: (AppPrefsSnapshot) -> AppPrefsSnapshot): AppPrefsSnapshot {
        val targetState = state
        return withWriteIo(targetState, createDir = true) {
            val (current, _) = readUnlockedWithValidity(targetState)
            val batch = snapshotPending(targetState)
            val drained = applyTransforms(current, batch)
            val next = transform(drained)
            writeUnlocked(next, targetState, pendingToRemove = batch.size)
            next
        }
    }

    fun updateAsync(transform: (AppPrefsSnapshot) -> AppPrefsSnapshot) {
        enqueueTransform(transform)
    }

    fun flush(timeoutMs: Long = DEFAULT_FLUSH_TIMEOUT_MS): Boolean {
        val targetState = state
        val timeout = timeoutMs.coerceAtLeast(0L)
        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout)
        while (true) {
            val hasPending = synchronized(targetState.stateLock) {
                targetState.pending.isNotEmpty()
            }
            if (!hasPending) return true
            if (!acquireIoMutex(targetState, deadlineNanos)) return false
            try {
                val batch = snapshotPending(targetState)
                if (batch.isNotEmpty()) {
                    val persisted = try {
                        persistPendingBatch(targetState, batch)
                        true
                    } catch (_: Exception) {
                        false
                    }
                    if (!persisted) return false
                }
            } finally {
                targetState.ioMutex.unlock()
            }
            val stillPending = synchronized(targetState.stateLock) {
                targetState.pending.isNotEmpty()
            }
            if (!stillPending) return true
            if (deadlineNanos - System.nanoTime() <= 0L) return false
        }
    }

    private fun enqueueTransform(transform: (AppPrefsSnapshot) -> AppPrefsSnapshot) {
        val targetState = state
        var shouldSchedule = false
        synchronized(targetState.stateLock) {
            targetState.pending.addLast(transform)
            if (!targetState.scheduled) {
                targetState.scheduled = true
                shouldSchedule = true
            }
        }
        if (shouldSchedule) {
            try {
                IO_EXECUTOR.execute { runScheduledFlush(targetState) }
            } catch (_: RejectedExecutionException) {
                synchronized(targetState.stateLock) {
                    targetState.scheduled = false
                }
            }
        }
    }

    private fun runScheduledFlush(targetState: PendingDirState) {
        while (true) {
            val hasPending = synchronized(targetState.stateLock) {
                if (targetState.pending.isEmpty()) {
                    targetState.scheduled = false
                    false
                } else {
                    true
                }
            }
            if (!hasPending) return
            targetState.ioMutex.lock()
            try {
                val batch = snapshotPending(targetState)
                if (batch.isNotEmpty()) {
                    val persisted = try {
                        persistPendingBatch(targetState, batch)
                        true
                    } catch (_: Exception) {
                        false
                    }
                    if (!persisted) {
                        synchronized(targetState.stateLock) {
                            targetState.scheduled = false
                        }
                        return
                    }
                }
            } finally {
                targetState.ioMutex.unlock()
            }
        }
    }

    private fun persistPendingBatch(
        targetState: PendingDirState,
        batch: List<(AppPrefsSnapshot) -> AppPrefsSnapshot>,
    ) {
        withLock(targetState, createDir = true) {
            val (current, _) = readUnlockedWithValidity(targetState)
            val next = applyTransforms(current, batch)
            writeUnlocked(next, targetState, pendingToRemove = batch.size)
        }
    }

    private fun acquireIoMutex(targetState: PendingDirState, deadlineNanos: Long): Boolean {
        val remainingNanos = deadlineNanos - System.nanoTime()
        return try {
            if (remainingNanos <= 0L) {
                targetState.ioMutex.tryLock()
            } else {
                targetState.ioMutex.tryLock(remainingNanos, TimeUnit.NANOSECONDS)
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
    }

    private fun <T> withWriteIo(
        targetState: PendingDirState,
        createDir: Boolean,
        block: () -> T,
    ): T {
        targetState.ioMutex.lock()
        try {
            return withLock(targetState, createDir, block)
        } finally {
            targetState.ioMutex.unlock()
        }
    }

    private fun <T> withLock(
        targetState: PendingDirState,
        createDir: Boolean,
        block: () -> T,
    ): T = synchronized(PROCESS_LOCK) {
        if (createDir) {
            ensureDirectory(targetState)
        }
        if (!targetState.rootDir.isDirectory) {
            // Nothing was ever persisted here; read() safely falls back to defaults.
            return@synchronized block()
        }
        RandomAccessFile(targetState.lockFile, "rw").use { raf ->
            raf.channel.lock().use {
                block()
            }
        }
    }

    private fun ensureDirectory(targetState: PendingDirState) {
        val rootDir = targetState.rootDir
        if (!rootDir.exists() && !rootDir.mkdirs() && !rootDir.isDirectory) {
            throw IOException("Não foi possível criar o diretório de preferências")
        }
    }

    private fun readBaseSnapshotLocked(targetState: PendingDirState): AppPrefsSnapshot {
        val target = targetState.prefsFile
        var stat = readFileStat(target)
        if (stat == null) {
            targetState.cachedSnapshot = null
            return AppPrefsSnapshot()
        }
        val cached = targetState.cachedSnapshot
        if (cached != null && cached.stat == stat) {
            return cached.snapshot
        }
        var attempts = 0
        while (true) {
            val (snapshot, valid) = readUnlockedWithValidity(targetState)
            val afterStat = readFileStat(target)
            if (!valid) {
                // Corrupt or vanished payloads fail closed and are never cached.
                targetState.cachedSnapshot = null
                return snapshot
            }
            if (afterStat == null) {
                targetState.cachedSnapshot = null
                return AppPrefsSnapshot()
            }
            if (afterStat == stat) {
                targetState.cachedSnapshot = CachedSnapshot(afterStat, snapshot)
                return snapshot
            }
            targetState.cachedSnapshot = null
            attempts++
            if (attempts >= READ_STAT_RETRY_LIMIT) {
                return snapshot
            }
            stat = afterStat
        }
    }

    private fun applyPendingLocked(
        targetState: PendingDirState,
        base: AppPrefsSnapshot,
    ): AppPrefsSnapshot {
        if (targetState.pending.isEmpty()) return base
        var current = base
        val iterator = targetState.pending.iterator()
        while (iterator.hasNext()) {
            current = iterator.next().invoke(current)
        }
        return current
    }

    private fun snapshotPending(
        targetState: PendingDirState,
    ): List<(AppPrefsSnapshot) -> AppPrefsSnapshot> =
        synchronized(targetState.stateLock) {
            if (targetState.pending.isEmpty()) {
                emptyList()
            } else {
                ArrayList(targetState.pending)
            }
        }

    private fun applyTransforms(
        base: AppPrefsSnapshot,
        transforms: List<(AppPrefsSnapshot) -> AppPrefsSnapshot>,
    ): AppPrefsSnapshot {
        var current = base
        for (transform in transforms) {
            current = transform(current)
        }
        return current
    }

    private fun readFileStat(target: File): FileStat? {
        if (!target.isFile) return null
        return try {
            val attrs = Files.readAttributes(target.toPath(), BasicFileAttributes::class.java)
            FileStat(
                fileKey = attrs.fileKey(),
                size = attrs.size(),
                modifiedInstant = attrs.lastModifiedTime().toInstant(),
            )
        } catch (_: NoSuchFileException) {
            null
        } catch (_: IOException) {
            null
        } catch (_: SecurityException) {
            null
        }
    }

    private fun refreshCacheAfterWrite(targetState: PendingDirState, snapshot: AppPrefsSnapshot) {
        val stat = readFileStat(targetState.prefsFile)
        targetState.cachedSnapshot = if (stat != null) CachedSnapshot(stat, snapshot) else null
    }

    private fun readUnlockedWithValidity(
        targetState: PendingDirState,
    ): Pair<AppPrefsSnapshot, Boolean> {
        val file = targetState.prefsFile
        if (!file.isFile) return AppPrefsSnapshot() to false
        val raw = try {
            file.readText(Charsets.UTF_8)
        } catch (_: IOException) {
            return AppPrefsSnapshot() to false
        }
        if (raw.isBlank()) return AppPrefsSnapshot() to false
        return try {
            val root = JSONObject(raw)
            val snapshot = AppPrefsSnapshot(
                autoStartOnBoot = root.optBoolean(KEY_AUTO_START_ON_BOOT, true),
                explicitlyStopped = root.optBoolean(KEY_EXPLICITLY_STOPPED, false),
                deviceControlEnabled = root.optBoolean(KEY_DEVICE_CONTROL_ENABLED, false),
                deviceControlTtlMinutes = sanitizeDeviceControlTtlMinutes(
                    root.optInt(KEY_DEVICE_CONTROL_TTL_MINUTES, DEFAULT_DEVICE_CONTROL_TTL_MINUTES),
                ),
                deviceControlRequireConfirmTier2 = root.optBoolean(
                    KEY_DEVICE_CONTROL_REQUIRE_CONFIRM_TIER2,
                    true,
                ),
                deviceControlDisarmOnLock = root.optBoolean(KEY_DEVICE_CONTROL_DISARM_ON_LOCK, true),
                deviceControlCustomBlockedPackages = readBlockedPackages(root),
                deviceControlLaunchInPopup = root.optBoolean(
                    KEY_DEVICE_CONTROL_LAUNCH_IN_POPUP,
                    true,
                ),
                autoDisableAccessibilityOnDisarm = root.optBoolean(
                    KEY_AUTO_DISABLE_ACCESSIBILITY_ON_DISARM,
                    true,
                ),
                pendingArmReturnTarget = root.optString(KEY_PENDING_ARM_RETURN_TARGET, ""),
                pendingArmReturnUntilElapsedMs = root.optLong(
                    KEY_PENDING_ARM_RETURN_UNTIL_ELAPSED_MS,
                    0L,
                ),
            )
            snapshot to true
        } catch (_: Exception) {
            AppPrefsSnapshot() to false
        }
    }

    private fun readBlockedPackages(root: JSONObject): List<String> {
        val array = root.optJSONArray(KEY_DEVICE_CONTROL_CUSTOM_BLOCKED_PACKAGES) ?: return emptyList()
        val packages = ArrayList<String>(array.length())
        for (index in 0 until array.length()) {
            val raw = array.optString(index, "")
            if (raw.isNotBlank()) {
                packages.add(raw)
            }
        }
        return normalizePackages(packages)
    }

    private fun serializeSnapshot(snapshot: AppPrefsSnapshot): ByteArray =
        JSONObject().apply {
            put(KEY_AUTO_START_ON_BOOT, snapshot.autoStartOnBoot)
            put(KEY_EXPLICITLY_STOPPED, snapshot.explicitlyStopped)
            put(KEY_DEVICE_CONTROL_ENABLED, snapshot.deviceControlEnabled)
            put(KEY_DEVICE_CONTROL_TTL_MINUTES, sanitizeDeviceControlTtlMinutes(snapshot.deviceControlTtlMinutes))
            put(KEY_DEVICE_CONTROL_REQUIRE_CONFIRM_TIER2, snapshot.deviceControlRequireConfirmTier2)
            put(KEY_DEVICE_CONTROL_DISARM_ON_LOCK, snapshot.deviceControlDisarmOnLock)
            put(KEY_DEVICE_CONTROL_LAUNCH_IN_POPUP, snapshot.deviceControlLaunchInPopup)
            put(
                KEY_AUTO_DISABLE_ACCESSIBILITY_ON_DISARM,
                snapshot.autoDisableAccessibilityOnDisarm,
            )
            put(
                KEY_DEVICE_CONTROL_CUSTOM_BLOCKED_PACKAGES,
                JSONArray().apply {
                    snapshot.deviceControlCustomBlockedPackages.forEach { put(it) }
                },
            )
            put(KEY_PENDING_ARM_RETURN_TARGET, snapshot.pendingArmReturnTarget)
            put(
                KEY_PENDING_ARM_RETURN_UNTIL_ELAPSED_MS,
                snapshot.pendingArmReturnUntilElapsedMs,
            )
        }.toString().toByteArray(Charsets.UTF_8)

    private fun writeUnlocked(
        snapshot: AppPrefsSnapshot,
        targetState: PendingDirState,
        pendingToRemove: Int = 0,
    ) {
        ensureDirectory(targetState)
        val target = targetState.prefsFile
        val tmp = targetState.tmpPrefsFile
        val payload = serializeSnapshot(snapshot)
        try {
            FileOutputStream(tmp).use { out ->
                out.write(payload)
                out.flush()
                out.fd.sync()
            }
            synchronized(targetState.stateLock) {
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
                val removeCount = minOf(pendingToRemove, targetState.pending.size)
                repeat(removeCount) {
                    targetState.pending.removeFirst()
                }
                refreshCacheAfterWrite(targetState, snapshot)
            }
        } finally {
            if (tmp.exists()) {
                tmp.delete()
            }
        }
    }

    private fun sanitizePendingArmReturn(target: String, untilElapsedMs: Long): Pair<String, Long> {
        val allowedTarget = target == PENDING_ARM_TARGET_DASHBOARD ||
            target == PENDING_ARM_TARGET_TILE
        val sanitizedTarget = if (allowedTarget && untilElapsedMs > 0L) target else ""
        val sanitizedUntil = if (sanitizedTarget.isEmpty()) 0L else untilElapsedMs
        return sanitizedTarget to sanitizedUntil
    }

    companion object {
        const val DEFAULT_FLUSH_TIMEOUT_MS: Long = 5_000L

        private const val PREFS_FILE_NAME = "app_prefs.json"
        private const val TMP_PREFS_FILE_NAME = "app_prefs.json.tmp"
        private const val LOCK_FILE_NAME = "app_prefs.lock"
        private const val KEY_AUTO_START_ON_BOOT = "auto_start_on_boot"
        private const val KEY_EXPLICITLY_STOPPED = "explicitly_stopped"
        private const val KEY_DEVICE_CONTROL_ENABLED = "device_control_enabled"
        private const val KEY_DEVICE_CONTROL_TTL_MINUTES = "device_control_ttl_minutes"
        private const val KEY_DEVICE_CONTROL_REQUIRE_CONFIRM_TIER2 = "device_control_require_confirm_tier2"
        private const val KEY_DEVICE_CONTROL_DISARM_ON_LOCK = "device_control_disarm_on_lock"
        private const val KEY_DEVICE_CONTROL_CUSTOM_BLOCKED_PACKAGES =
            "device_control_custom_blocked_packages"
        private const val KEY_DEVICE_CONTROL_LAUNCH_IN_POPUP = "device_control_launch_in_popup"
        private const val KEY_AUTO_DISABLE_ACCESSIBILITY_ON_DISARM =
            "auto_disable_accessibility_on_disarm"
        private const val KEY_PENDING_ARM_RETURN_TARGET = "pending_arm_return_target"
        private const val KEY_PENDING_ARM_RETURN_UNTIL_ELAPSED_MS =
            "pending_arm_return_until_elapsed_ms"

        const val PENDING_ARM_TARGET_DASHBOARD = "dashboard"
        const val PENDING_ARM_TARGET_TILE = "tile"
        const val PENDING_ARM_WINDOW_MS: Long = 2 * 60 * 1000L
        const val PENDING_ARM_MAX_CLOCK_SKEW_MS: Long = 300_000L

        val ALLOWED_DEVICE_CONTROL_TTL_MINUTES: List<Int> = listOf(5, 15, 30)
        const val DEFAULT_DEVICE_CONTROL_TTL_MINUTES = 15
        private const val READ_STAT_RETRY_LIMIT = 4

        fun sanitizeDeviceControlTtlMinutes(minutes: Int): Int =
            if (minutes in ALLOWED_DEVICE_CONTROL_TTL_MINUTES) {
                minutes
            } else {
                DEFAULT_DEVICE_CONTROL_TTL_MINUTES
            }

        private fun normalizePackages(packages: List<String>): List<String> =
            packages.map { it.trim() }.filter { it.isNotEmpty() }.distinct().sorted()

        private data class FileStat(
            val fileKey: Any?,
            val size: Long,
            val modifiedInstant: Instant,
        )

        private data class CachedSnapshot(
            val stat: FileStat,
            val snapshot: AppPrefsSnapshot,
        )

        private class PendingDirState(val rootDir: File) {
            val stateLock = Any()
            val pending = ArrayDeque<(AppPrefsSnapshot) -> AppPrefsSnapshot>()
            var scheduled = false
            var cachedSnapshot: CachedSnapshot? = null
            val ioMutex = ReentrantLock()
            val prefsFile = File(rootDir, PREFS_FILE_NAME)
            val tmpPrefsFile = File(rootDir, TMP_PREFS_FILE_NAME)
            val lockFile = File(rootDir, LOCK_FILE_NAME)
        }

        /** Serializes read-modify-write across threads within the process. */
        private val PROCESS_LOCK = Any()

        /** Shared per-directory pending transforms and cache for every AppPrefs instance in-process. */
        private val PENDING_STATES = ConcurrentHashMap<String, PendingDirState>()

        /** Single daemon I/O thread for async preference persistence. */
        private val IO_EXECUTOR: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "AppPrefs-io").apply { isDaemon = true }
        }

        init {
            // Warm the daemon thread so the first async update never pays thread creation cost.
            IO_EXECUTOR.execute {}
        }

        private fun pendingDirStateFor(dir: File): PendingDirState {
            val key = try {
                dir.canonicalPath
            } catch (_: IOException) {
                dir.absolutePath
            } catch (_: SecurityException) {
                dir.absolutePath
            }
            return PENDING_STATES.computeIfAbsent(key) { canonical ->
                PendingDirState(File(canonical))
            }
        }
    }
}
