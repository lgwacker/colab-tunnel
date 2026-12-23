package dev.lgwacker.colabtunnel.security

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/** App-level preferences persisted outside SharedPreferences so they can be shared across processes. */
data class AppPrefsSnapshot(
    val autoStartOnBoot: Boolean = true,
    val explicitlyStopped: Boolean = false,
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

    fun read(): AppPrefsSnapshot = withLock(createDir = false) { readUnlocked() }

    fun isAutoStartOnBoot(): Boolean = read().autoStartOnBoot

    fun isExplicitlyStopped(): Boolean = read().explicitlyStopped

    fun setAutoStartOnBoot(enabled: Boolean) {
        update { it.copy(autoStartOnBoot = enabled) }
    }

    fun setExplicitlyStopped(stopped: Boolean) {
        update { it.copy(explicitlyStopped = stopped) }
    }

    fun update(transform: (AppPrefsSnapshot) -> AppPrefsSnapshot): AppPrefsSnapshot =
        withLock(createDir = true) {
            val next = transform(readUnlocked())
            writeUnlocked(next)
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

    private fun readUnlocked(): AppPrefsSnapshot {
        val file = File(dir, PREFS_FILE_NAME)
        if (!file.isFile) return AppPrefsSnapshot()
        val raw = try {
            file.readText(Charsets.UTF_8)
        } catch (_: IOException) {
            return AppPrefsSnapshot()
        }
        if (raw.isBlank()) return AppPrefsSnapshot()
        return try {
            val root = JSONObject(raw)
            AppPrefsSnapshot(
                autoStartOnBoot = root.optBoolean(KEY_AUTO_START_ON_BOOT, true),
                explicitlyStopped = root.optBoolean(KEY_EXPLICITLY_STOPPED, false),
            )
        } catch (_: Exception) {
            AppPrefsSnapshot()
        }
    }

    private fun writeUnlocked(snapshot: AppPrefsSnapshot) {
        ensureDirectory()
        val target = File(dir, PREFS_FILE_NAME)
        val tmp = File(dir, TMP_PREFS_FILE_NAME)
        val payload = JSONObject().apply {
            put(KEY_AUTO_START_ON_BOOT, snapshot.autoStartOnBoot)
            put(KEY_EXPLICITLY_STOPPED, snapshot.explicitlyStopped)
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

        /** Serializes read-modify-write across threads within the process. */
        private val PROCESS_LOCK = Any()
    }
}
