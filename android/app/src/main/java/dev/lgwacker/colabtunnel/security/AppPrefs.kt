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
 * Writes are atomic (`.tmp` + `fd.sync()` + rename) and read-modify-write cycles are
 * serialized across threads (in-process monitor) and processes (advisory file lock).
 * The [AppPrefs] constructor taking a [File] is pure JVM so unit tests never touch
 * Android framework APIs.
 */
class AppPrefs(private val dir: File) {
    constructor(context: Context) : this((context.applicationContext ?: context).filesDir)

    @Volatile
    private var cachedSnapshot: CachedSnapshot? = null

    fun read(): AppPrefsSnapshot {
        val target = prefsFile()
        val stat = readFileStat(target)
        if (stat == null) {
            invalidateCache()
            return AppPrefsSnapshot()
        }
        val cached = cachedSnapshot
        if (cached != null && cached.stat == stat) {
            return cached.snapshot
        }
        val (snapshot, valid) = withLock(createDir = false) {
            readUnlockedWithValidity()
        }
        if (valid) {
            cachedSnapshot = CachedSnapshot(stat, snapshot)
        } else {
            cachedSnapshot = null
        }
        return snapshot
    }

    fun invalidateCache() {
        cachedSnapshot = null
    }

    fun isAutoStartOnBoot(): Boolean = read().autoStartOnBoot

    fun isExplicitlyStopped(): Boolean = read().explicitlyStopped

    fun setAutoStartOnBoot(enabled: Boolean) {
        update { it.copy(autoStartOnBoot = enabled) }
    }

    fun setExplicitlyStopped(stopped: Boolean) {
        update { it.copy(explicitlyStopped = stopped) }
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
        val allowedTarget = target == PENDING_ARM_TARGET_DASHBOARD ||
            target == PENDING_ARM_TARGET_TILE
        val sanitizedTarget = if (allowedTarget && untilElapsedMs > 0L) target else ""
        val sanitizedUntil = if (sanitizedTarget.isEmpty()) 0L else untilElapsedMs
        update {
            it.copy(
                pendingArmReturnTarget = sanitizedTarget,
                pendingArmReturnUntilElapsedMs = sanitizedUntil,
            )
        }
    }

    fun clearPendingArmReturn() {
        withLock(createDir = false) {
            val (current, valid) = readUnlockedWithValidity()
            if (!valid) return@withLock
            if (current.pendingArmReturnTarget.isEmpty() &&
                current.pendingArmReturnUntilElapsedMs == 0L
            ) {
                return@withLock
            }
            val cleared = current.copy(
                pendingArmReturnTarget = "",
                pendingArmReturnUntilElapsedMs = 0L,
            )
            writeUnlocked(cleared)
            refreshCacheAfterWrite(cleared)
        }
    }

    fun consumePendingArmReturnIfValid(
        nowElapsedMs: Long = SystemClock.elapsedRealtime(),
    ): String? = withLock(createDir = false) {
        val (current, valid) = readUnlockedWithValidity()
        if (!valid) return@withLock null
        if (current.pendingArmReturnTarget.isEmpty() &&
            current.pendingArmReturnUntilElapsedMs == 0L
        ) {
            return@withLock null
        }
        val cleared = current.copy(
            pendingArmReturnTarget = "",
            pendingArmReturnUntilElapsedMs = 0L,
        )
        writeUnlocked(cleared)
        refreshCacheAfterWrite(cleared)
        val target = current.pendingArmReturnTarget
        val until = current.pendingArmReturnUntilElapsedMs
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

    fun update(transform: (AppPrefsSnapshot) -> AppPrefsSnapshot): AppPrefsSnapshot =
        withLock(createDir = true) {
            val next = transform(readUnlockedWithValidity().first)
            writeUnlocked(next)
            refreshCacheAfterWrite(next)
            next
        }

    private fun <T> withLock(createDir: Boolean, block: () -> T): T = synchronized(PROCESS_LOCK) {
        if (createDir) {
            ensureDirectory()
        }
        if (!dir.isDirectory) {
            // Nothing was ever persisted here; read() safely falls back to defaults.
            return@synchronized block()
        }
        val lockFile = File(dir, LOCK_FILE_NAME)
        RandomAccessFile(lockFile, "rw").use { raf ->
            raf.channel.lock().use {
                block()
            }
        }
    }

    private fun ensureDirectory() {
        if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory) {
            throw IOException("Não foi possível criar o diretório de preferências")
        }
    }

    private fun prefsFile(): File = File(dir, PREFS_FILE_NAME)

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

    private fun refreshCacheAfterWrite(snapshot: AppPrefsSnapshot) {
        val stat = readFileStat(prefsFile())
        cachedSnapshot = if (stat != null) CachedSnapshot(stat, snapshot) else null
    }

    private fun readUnlockedWithValidity(): Pair<AppPrefsSnapshot, Boolean> {
        val file = prefsFile()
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

    private fun writeUnlocked(snapshot: AppPrefsSnapshot) {
        ensureDirectory()
        val target = File(dir, PREFS_FILE_NAME)
        val tmp = File(dir, TMP_PREFS_FILE_NAME)
        val payload = JSONObject().apply {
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

    companion object {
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

        /** Serializes read-modify-write across threads within the process. */
        private val PROCESS_LOCK = Any()
    }
}
