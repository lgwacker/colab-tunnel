package dev.lgwacker.colabtunnel.updater

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import dev.lgwacker.colabtunnel.BuildConfig
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

data class SemVer(
    val major: Int,
    val minor: Int,
    val patch: Int,
) : Comparable<SemVer> {
    override fun compareTo(other: SemVer): Int {
        val majorComparison = major.compareTo(other.major)
        if (majorComparison != 0) return majorComparison
        val minorComparison = minor.compareTo(other.minor)
        if (minorComparison != 0) return minorComparison
        return patch.compareTo(other.patch)
    }

    override fun toString(): String = "$major.$minor.$patch"

    companion object {
        private val STRICT_SEMVER_REGEX = Regex("^([0-9]+)\\.([0-9]+)\\.([0-9]+)$")

        fun parse(raw: String?): SemVer? {
            if (raw == null) return null
            var normalized = raw.trim()
            if (normalized.isEmpty()) return null
            if (normalized.startsWith("v") || normalized.startsWith("V")) {
                normalized = normalized.substring(1)
            }
            val match = STRICT_SEMVER_REGEX.matchEntire(normalized) ?: return null
            val major = match.groupValues[1].toIntOrNull() ?: return null
            val minor = match.groupValues[2].toIntOrNull() ?: return null
            val patch = match.groupValues[3].toIntOrNull() ?: return null
            return SemVer(major, minor, patch)
        }
    }
}

data class ReleaseInfo(
    val tagName: String,
    val version: SemVer,
    val apkName: String,
    val apkDownloadUrl: String,
    val apkSizeBytes: Long,
    val sha256SumsUrl: String,
    val releaseNotes: String = "",
    val htmlUrl: String = "",
)

sealed class UpdateCheckResult {
    data class UpdateAvailable(val release: ReleaseInfo) : UpdateCheckResult()
    data class UpToDate(val currentVersion: String, val latestTag: String? = null) : UpdateCheckResult()
    data class Error(val message: String) : UpdateCheckResult()
}

sealed class DownloadAndVerifyResult {
    data class ReadyToInstall(val apkFile: File, val sha256Hex: String) : DownloadAndVerifyResult()
    data class Error(val message: String) : DownloadAndVerifyResult()
}

sealed class InstallLaunchResult {
    data object LaunchedInstaller : InstallLaunchResult()
    data object NeedsUnknownSourcesPermission : InstallLaunchResult()
    data class Error(val message: String) : InstallLaunchResult()
}

sealed class UpdateUiState {
    data object Idle : UpdateUiState()
    data object Checking : UpdateUiState()
    data class UpToDate(val latestTag: String? = null) : UpdateUiState()
    data class Available(val release: ReleaseInfo, val errorMessage: String? = null) : UpdateUiState()
    data class Downloading(
        val release: ReleaseInfo,
        val progress: Float?,
        val bytesRead: Long,
        val totalBytes: Long,
    ) : UpdateUiState()
    data class ReadyToInstall(
        val release: ReleaseInfo,
        val apkFile: File,
        val needsPermission: Boolean = false,
        val infoMessage: String? = null,
    ) : UpdateUiState()
    data class Installing(
        val release: ReleaseInfo,
        val message: String = "Instalando atualização...",
    ) : UpdateUiState()
    data class Error(val message: String) : UpdateUiState()
}

sealed class UpdateInstallState {
    data object Idle : UpdateInstallState()
    data class Installing(val sessionId: Int = -1) : UpdateInstallState()
    data object PendingUserAction : UpdateInstallState()
    data object Succeeded : UpdateInstallState()
    data class Failed(
        val statusCode: Int,
        val message: String,
        val isAborted: Boolean = false,
    ) : UpdateInstallState()
}

private class UpdateException(message: String) : IOException(message)

object AppUpdater {
    const val LATEST_RELEASE_API_URL = "https://api.github.com/repos/lgwacker/colab-tunnel/releases/latest"
    const val AUTO_CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L
    const val MAX_APK_SIZE_BYTES = 100L * 1024L * 1024L
    const val MAX_SHA256SUMS_SIZE_BYTES = 256L * 1024L
    const val UPDATES_CACHE_SUBDIR = "updates"

    private const val UPDATER_PREFS_NAME = "colab_tunnel_updater"
    private const val KEY_LAST_CHECK_MS = "last_check_ms"
    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_STANDARD_MS = 15_000
    private const val READ_TIMEOUT_DOWNLOAD_MS = 30_000
    private const val MAX_REDIRECTS = 5
    private const val MAX_API_RESPONSE_BYTES = 1024L * 1024L
    private const val STREAM_BUFFER_BYTES = 8 * 1024
    private const val PROGRESS_STEP_BYTES = 64L * 1024L
    private const val PROGRESS_THROTTLE_NS = 100_000_000L
    private const val FILE_PROVIDER_SUFFIX = ".fileprovider"
    private const val MIME_TYPE_APK = "application/vnd.android.package-archive"

    private val RELEASE_APK_REGEX = Regex("^colabtunnel-v[0-9]+\\.[0-9]+\\.[0-9]+-release\\.apk$")
    private val SHA256_SUMS_LINE_REGEX = Regex("^([0-9a-fA-F]{64})\\s+\\*?(.+)$")
    private val REDIRECT_HTTP_CODES = setOf(301, 302, 303, 307, 308)
    private val HEX_CHARS = "0123456789abcdef".toCharArray()

    private val _installState = MutableStateFlow<UpdateInstallState>(UpdateInstallState.Idle)
    val installStateFlow: StateFlow<UpdateInstallState> = _installState.asStateFlow()

    internal var canInstallPackagesOverride: ((Context) -> Boolean)? = null
    internal var packageInstallerSessionInstallerOverride: ((Context, File) -> Unit)? = null
    internal var actionViewFallbackOverride: ((Context, File) -> InstallLaunchResult)? = null

    fun resetInstallState() {
        _installState.value = UpdateInstallState.Idle
    }

    internal fun updateInstallState(state: UpdateInstallState) {
        _installState.value = state
    }

    internal fun resetTestHooks() {
        canInstallPackagesOverride = null
        packageInstallerSessionInstallerOverride = null
        actionViewFallbackOverride = null
        resetInstallState()
    }

    fun parseSemVer(raw: String?): SemVer? = SemVer.parse(raw)

    fun isNewerVersion(currentVersion: String, candidateTag: String): Boolean {
        val current = SemVer.parse(currentVersion) ?: return false
        val candidate = SemVer.parse(candidateTag) ?: return false
        return candidate > current
    }

    fun isTrustedApiUrl(url: String?): Boolean = trustedHttpsHost(url) == "api.github.com"

    fun isTrustedDownloadUrl(url: String?): Boolean {
        val host = trustedHttpsHost(url) ?: return false
        return host == "github.com" ||
            host == "objects.githubusercontent.com" ||
            host == "release-assets.githubusercontent.com" ||
            host.endsWith(".githubusercontent.com")
    }

    fun parseLatestReleaseJson(jsonRaw: String): ReleaseInfo? {
        if (jsonRaw.isBlank()) return null
        val root = try {
            JSONObject(jsonRaw)
        } catch (_: Exception) {
            return null
        }
        if (root.optBooleanOrFalse("draft") || root.optBooleanOrFalse("prerelease")) return null

        val tagName = root.optStringOrEmpty("tag_name").trim()
        val version = SemVer.parse(tagName) ?: return null
        val assets = root.optJSONArray("assets") ?: return null

        val expectedApkName = "colabtunnel-v$version-release.apk"
        var exactApkAsset: JSONObject? = null
        var fallbackApkAsset: JSONObject? = null
        var checksumAsset: JSONObject? = null

        for (index in 0 until assets.length()) {
            val asset = assets.optJSONObject(index) ?: continue
            val name = asset.optStringOrEmpty("name")
            val url = asset.optStringOrEmpty("browser_download_url")
            if (name == "SHA256SUMS.txt") {
                if (checksumAsset == null && isTrustedDownloadUrl(url)) {
                    checksumAsset = asset
                }
                continue
            }
            if (!RELEASE_APK_REGEX.matches(name)) continue
            if (!isTrustedDownloadUrl(url)) continue
            if (name == expectedApkName) {
                if (exactApkAsset == null) exactApkAsset = asset
            } else if (fallbackApkAsset == null) {
                fallbackApkAsset = asset
            }
        }

        val apkAsset = exactApkAsset ?: fallbackApkAsset ?: return null
        val sumsAsset = checksumAsset ?: return null

        return ReleaseInfo(
            tagName = tagName,
            version = version,
            apkName = apkAsset.optStringOrEmpty("name"),
            apkDownloadUrl = apkAsset.optStringOrEmpty("browser_download_url"),
            apkSizeBytes = apkAsset.optLongOrZero("size"),
            sha256SumsUrl = sumsAsset.optStringOrEmpty("browser_download_url"),
            releaseNotes = root.optStringOrEmpty("body"),
            htmlUrl = root.optStringOrEmpty("html_url"),
        )
    }

    fun parseSha256Sums(content: String, expectedFileName: String): String? {
        if (expectedFileName.isBlank() || expectedFileName.contains('/') || expectedFileName.contains('\\')) {
            return null
        }
        val matchedHashes = mutableSetOf<String>()
        for (rawLine in content.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val match = SHA256_SUMS_LINE_REGEX.matchEntire(line) ?: continue
            val hash = match.groupValues[1].lowercase(Locale.ROOT)
            var fileName = match.groupValues[2]
            if (fileName.startsWith("./")) {
                fileName = fileName.removePrefix("./")
            }
            if (fileName == expectedFileName) {
                matchedHashes.add(hash)
            }
        }
        return if (matchedHashes.size == 1) matchedHashes.single() else null
    }

    fun sha256Hex(file: File): String = digestFile(file)?.toHex() ?: ""

    fun verifyFileSha256(file: File, expectedHex: String): Boolean {
        val expectedBytes = decodeSha256Hex(expectedHex) ?: return false
        val actualBytes = digestFile(file) ?: return false
        return MessageDigest.isEqual(expectedBytes, actualBytes)
    }

    fun shouldAutoCheck(
        lastCheckEpochMs: Long,
        nowEpochMs: Long,
        intervalMs: Long = AUTO_CHECK_INTERVAL_MS,
    ): Boolean {
        if (lastCheckEpochMs <= 0L) return true
        if (nowEpochMs < lastCheckEpochMs) return true
        return (nowEpochMs - lastCheckEpochMs) >= intervalMs
    }

    fun checkForUpdate(
        context: Context,
        currentVersion: String = BuildConfig.VERSION_NAME,
        force: Boolean = false,
        apiUrl: String = LATEST_RELEASE_API_URL,
    ): UpdateCheckResult {
        var connection: HttpsURLConnection? = null
        return try {
            val preferences: SharedPreferences? = context.getSharedPreferences(
                UPDATER_PREFS_NAME,
                Context.MODE_PRIVATE,
            )
            if (!force) {
                val lastCheckMs = preferences?.getLong(KEY_LAST_CHECK_MS, 0L) ?: 0L
                if (!shouldAutoCheck(lastCheckMs, System.currentTimeMillis())) {
                    return UpdateCheckResult.UpToDate(currentVersion)
                }
            }
            if (!isTrustedApiUrl(apiUrl)) {
                return UpdateCheckResult.Error("URL da API de atualizações não confiável.")
            }

            val activeConnection = openGetWithRedirects(
                initialUrl = apiUrl,
                validateUrl = ::isTrustedApiUrl,
                readTimeoutMs = READ_TIMEOUT_STANDARD_MS,
                headers = mapOf(
                    "Accept" to "application/vnd.github+json",
                    "X-GitHub-Api-Version" to "2022-11-28",
                    "User-Agent" to "ColabTunnel/$currentVersion",
                ),
            )
            connection = activeConnection
            when (val statusCode = activeConnection.responseCode) {
                HttpURLConnection.HTTP_NOT_FOUND -> {
                    recordLastCheck(preferences)
                    UpdateCheckResult.UpToDate(currentVersion)
                }

                HttpURLConnection.HTTP_OK -> {
                    val body = readBodyCapped(
                        connection = activeConnection,
                        maxBytes = MAX_API_RESPONSE_BYTES,
                        label = "Resposta da API do GitHub",
                    )
                    recordLastCheck(preferences)
                    val release = parseLatestReleaseJson(body)
                    when {
                        release == null -> UpdateCheckResult.Error(
                            "Resposta de atualização inválida ou sem APK/SHA256SUMS.txt confiáveis.",
                        )

                        isNewerVersion(currentVersion, release.tagName) ->
                            UpdateCheckResult.UpdateAvailable(release)

                        else -> UpdateCheckResult.UpToDate(currentVersion, release.tagName)
                    }
                }

                else -> UpdateCheckResult.Error(
                    "GitHub respondeu HTTP $statusCode ao verificar atualizações.",
                )
            }
        } catch (e: Exception) {
            UpdateCheckResult.Error(
                "Não foi possível verificar atualizações: ${
                    e.message?.takeIf { it.isNotBlank() } ?: "erro de rede"
                }",
            )
        } finally {
            connection?.disconnect()
        }
    }

    fun downloadAndVerifyApk(
        context: Context,
        release: ReleaseInfo,
        onProgress: (bytesRead: Long, totalBytes: Long) -> Unit = { _, _ -> },
    ): DownloadAndVerifyResult {
        if (!isTrustedDownloadUrl(release.sha256SumsUrl)) {
            return DownloadAndVerifyResult.Error("URL do SHA256SUMS.txt não confiável.")
        }
        if (!isTrustedDownloadUrl(release.apkDownloadUrl)) {
            return DownloadAndVerifyResult.Error("URL de download do APK não confiável.")
        }
        if (!RELEASE_APK_REGEX.matches(release.apkName)) {
            return DownloadAndVerifyResult.Error("Nome de APK inválido: ${release.apkName}")
        }

        var checksumConnection: HttpsURLConnection? = null
        val expectedSha256 = try {
            val activeConnection = openGetWithRedirects(
                initialUrl = release.sha256SumsUrl,
                validateUrl = ::isTrustedDownloadUrl,
                readTimeoutMs = READ_TIMEOUT_STANDARD_MS,
                headers = mapOf(
                    "User-Agent" to "ColabTunnel",
                    "Accept-Encoding" to "identity",
                ),
            )
            checksumConnection = activeConnection
            val statusCode = activeConnection.responseCode
            if (statusCode != HttpURLConnection.HTTP_OK) {
                return DownloadAndVerifyResult.Error(
                    "Download do SHA256SUMS.txt falhou com HTTP $statusCode.",
                )
            }
            val sumsContent = readBodyCapped(
                connection = activeConnection,
                maxBytes = MAX_SHA256SUMS_SIZE_BYTES,
                label = "SHA256SUMS.txt",
            )
            parseSha256Sums(sumsContent, release.apkName)
                ?: return DownloadAndVerifyResult.Error(
                    "SHA-256 ausente ou inválido em SHA256SUMS.txt para ${release.apkName}.",
                )
        } catch (e: Exception) {
            return DownloadAndVerifyResult.Error(
                "Não foi possível baixar SHA256SUMS.txt: ${
                    e.message?.takeIf { it.isNotBlank() } ?: "erro de rede"
                }",
            )
        } finally {
            checksumConnection?.disconnect()
        }

        val updatesDir = try {
            prepareUpdatesDirectory(context)
        } catch (e: Exception) {
            return DownloadAndVerifyResult.Error(
                "Não foi possível preparar o cache de atualizações: ${
                    e.message?.takeIf { it.isNotBlank() } ?: "erro de armazenamento"
                }",
            )
        }

        val tempFile = File(updatesDir, "${release.apkName}.download.tmp")
        val targetFile = File(updatesDir, release.apkName)
        var apkConnection: HttpsURLConnection? = null
        var finalized = false
        return try {
            val activeConnection = openGetWithRedirects(
                initialUrl = release.apkDownloadUrl,
                validateUrl = ::isTrustedDownloadUrl,
                readTimeoutMs = READ_TIMEOUT_DOWNLOAD_MS,
                headers = mapOf(
                    "User-Agent" to "ColabTunnel",
                    "Accept-Encoding" to "identity",
                ),
            )
            apkConnection = activeConnection
            val statusCode = activeConnection.responseCode
            if (statusCode != HttpURLConnection.HTTP_OK) {
                throw UpdateException("O servidor do APK respondeu HTTP $statusCode.")
            }
            val contentLength = activeConnection.contentLengthLong
            if (contentLength > MAX_APK_SIZE_BYTES) {
                throw UpdateException("O APK excede o limite máximo de 100 MiB.")
            }
            val totalBytes = when {
                contentLength > 0L -> contentLength
                release.apkSizeBytes > 0L -> release.apkSizeBytes
                else -> 0L
            }
            val expectedDigest = decodeSha256Hex(expectedSha256)
                ?: throw UpdateException("SHA-256 esperado inválido.")

            val digest = MessageDigest.getInstance("SHA-256")
            var bytesRead = 0L
            var lastProgressBytes = 0L
            var lastProgressNs = System.nanoTime()
            onProgress(0L, totalBytes)

            activeConnection.inputStream.use { input ->
                FileOutputStream(tempFile).use { output ->
                    val buffer = ByteArray(STREAM_BUFFER_BYTES)
                    while (true) {
                        val read = input.read(buffer)
                        if (read == -1) break
                        if (read == 0) continue
                        bytesRead += read
                        if (bytesRead > MAX_APK_SIZE_BYTES) {
                            throw UpdateException("O APK excede o limite máximo de 100 MiB.")
                        }
                        digest.update(buffer, 0, read)
                        output.write(buffer, 0, read)
                        val nowNs = System.nanoTime()
                        if (bytesRead - lastProgressBytes >= PROGRESS_STEP_BYTES &&
                            nowNs - lastProgressNs >= PROGRESS_THROTTLE_NS
                        ) {
                            onProgress(bytesRead, totalBytes)
                            lastProgressBytes = bytesRead
                            lastProgressNs = nowNs
                        }
                    }
                    output.flush()
                }
            }
            onProgress(bytesRead, totalBytes)

            val actualDigest = digest.digest()
            if (!MessageDigest.isEqual(expectedDigest, actualDigest)) {
                throw UpdateException("O SHA-256 do APK baixado não confere com SHA256SUMS.txt.")
            }
            val actualSha256 = actualDigest.toHex()

            if (targetFile.exists() && !targetFile.delete()) {
                throw UpdateException("Não foi possível remover o APK anterior do cache.")
            }
            if (!tempFile.renameTo(targetFile)) {
                throw UpdateException("Não foi possível finalizar o arquivo do APK.")
            }
            finalized = true
            DownloadAndVerifyResult.ReadyToInstall(targetFile, actualSha256)
        } catch (e: Exception) {
            DownloadAndVerifyResult.Error(
                "Falha ao baixar o APK: ${
                    e.message?.takeIf { it.isNotBlank() } ?: "erro de rede"
                }",
            )
        } finally {
            apkConnection?.disconnect()
            if (!finalized) {
                tempFile.delete()
            }
        }
    }

    internal fun buildSessionParams(
        context: Context,
        apkSizeBytes: Long,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): PackageInstaller.SessionParams {
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(context.packageName)
        params.setSize(apkSizeBytes)
        if (sdkInt >= Build.VERSION_CODES.S && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        return params
    }

    internal fun createInstallStatusPendingIntent(
        context: Context,
        sessionId: Int,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): PendingIntent {
        val statusIntent = Intent(context, UpdateInstallReceiver::class.java).apply {
            action = UpdateInstallReceiver.ACTION_INSTALL_STATUS
            putExtra(UpdateInstallReceiver.EXTRA_SESSION_ID, sessionId)
        }
        var flags = PendingIntent.FLAG_UPDATE_CURRENT
        if (sdkInt >= Build.VERSION_CODES.S && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            flags = flags or PendingIntent.FLAG_MUTABLE
        }
        return PendingIntent.getBroadcast(context, sessionId, statusIntent, flags)
    }

    fun canInstallPackages(context: Context): Boolean {
        return try {
            val override = canInstallPackagesOverride
            if (override != null) override(context) else context.packageManager.canRequestPackageInstalls()
        } catch (_: Exception) {
            false
        }
    }

    fun openUnknownAppSourcesSettings(context: Context): Boolean {
        return try {
            val intent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}"),
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            context.startActivity(intent)
            true
        } catch (_: Exception) {
            false
        }
    }

    fun installVerifiedApk(context: Context, apkFile: File): InstallLaunchResult {
        if (!apkFile.exists() || !apkFile.isFile) {
            return InstallLaunchResult.Error("Arquivo APK não encontrado.")
        }
        val cacheDir = context.cacheDir
            ?: return InstallLaunchResult.Error("Diretório de cache indisponível.")
        val updatesDir = File(cacheDir, UPDATES_CACHE_SUBDIR)
        val canonicalApk = try {
            apkFile.canonicalFile
        } catch (_: Exception) {
            return InstallLaunchResult.Error("Não foi possível validar o caminho do APK.")
        }
        val canonicalUpdatesDir = try {
            updatesDir.canonicalFile
        } catch (_: Exception) {
            return InstallLaunchResult.Error("Não foi possível validar o diretório de atualizações.")
        }
        val insideUpdatesDir = canonicalApk.path.startsWith(canonicalUpdatesDir.path + File.separator)
        if (!insideUpdatesDir) {
            return InstallLaunchResult.Error("APK fora do diretório de atualizações do app.")
        }
        if (!canInstallPackages(context)) {
            return if (openUnknownAppSourcesSettings(context)) {
                InstallLaunchResult.NeedsUnknownSourcesPermission
            } else {
                InstallLaunchResult.Error(
                    "Não foi possível abrir as configurações de permissão de instalação.",
                )
            }
        }
        return try {
            installViaPackageInstallerSession(context, apkFile)
            InstallLaunchResult.LaunchedInstaller
        } catch (_: Exception) {
            resetInstallState()
            installViaActionViewFallback(context, apkFile)
        }
    }

    private fun installViaPackageInstallerSession(context: Context, apkFile: File) {
        val override = packageInstallerSessionInstallerOverride
        if (override != null) {
            override(context, apkFile)
            return
        }
        val packageInstaller = context.packageManager.packageInstaller
        val apkLength = apkFile.length()
        val params = buildSessionParams(context, apkLength)
        var sessionId = -1
        var session: PackageInstaller.Session? = null
        var committed = false
        try {
            sessionId = packageInstaller.createSession(params)
            val activeSession = packageInstaller.openSession(sessionId)
            session = activeSession
            FileInputStream(apkFile).use { input ->
                activeSession.openWrite("colabtunnel-update.apk", 0L, apkLength).use { output ->
                    val buffer = ByteArray(STREAM_BUFFER_BYTES)
                    while (true) {
                        val read = input.read(buffer)
                        if (read == -1) break
                        if (read == 0) continue
                        output.write(buffer, 0, read)
                    }
                    output.flush()
                    activeSession.fsync(output)
                }
            }
            val statusPendingIntent = createInstallStatusPendingIntent(context, sessionId)
            updateInstallState(UpdateInstallState.Installing(sessionId))
            activeSession.commit(statusPendingIntent.intentSender)
            committed = true
            runCatching { activeSession.close() }
            runCatching { apkFile.delete() }
        } catch (e: Exception) {
            if (!committed) {
                runCatching { session?.close() }
                if (sessionId != -1) {
                    runCatching { packageInstaller.abandonSession(sessionId) }
                }
                resetInstallState()
            }
            throw e
        } finally {
            runCatching { session?.close() }
        }
    }

    private fun installViaActionViewFallback(context: Context, apkFile: File): InstallLaunchResult {
        val override = actionViewFallbackOverride
        if (override != null) {
            return try {
                override(context, apkFile)
            } catch (e: Exception) {
                InstallLaunchResult.Error(
                    "Não foi possível iniciar o instalador: ${
                        e.message?.takeIf { it.isNotBlank() } ?: "erro desconhecido"
                    }",
                )
            }
        }
        return try {
            val contentUri = FileProvider.getUriForFile(
                context,
                "${context.packageName}$FILE_PROVIDER_SUFFIX",
                apkFile,
            )
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(contentUri, MIME_TYPE_APK)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(installIntent)
            InstallLaunchResult.LaunchedInstaller
        } catch (e: Exception) {
            InstallLaunchResult.Error(
                "Não foi possível iniciar o instalador: ${
                    e.message?.takeIf { it.isNotBlank() } ?: "erro desconhecido"
                }",
            )
        }
    }

    private fun trustedHttpsHost(url: String?): String? {
        if (url == null || url.isBlank()) return null
        if (url.any { it.isWhitespace() }) return null
        val uri = try {
            URI(url)
        } catch (_: Exception) {
            return null
        }
        if (!"https".equals(uri.scheme, ignoreCase = true)) return null
        if (uri.isOpaque) return null
        if (uri.userInfo != null) return null
        if (uri.port != -1 && uri.port != 443) return null
        val rawHost = uri.host ?: return null
        return normalizeHost(rawHost)
    }

    private fun normalizeHost(rawHost: String): String? {
        if (rawHost.isEmpty() || rawHost.any { it.isWhitespace() }) return null
        var host = rawHost.lowercase(Locale.ROOT)
        if (host.endsWith(".")) {
            host = host.dropLast(1)
        }
        if (host.isEmpty() || host.length > 253) return null
        val labels = host.split('.')
        if (labels.any { !isValidDnsLabel(it) }) return null
        return host
    }

    private fun isValidDnsLabel(label: String): Boolean {
        if (label.isEmpty() || label.length > 63) return false
        if (label.first() == '-' || label.last() == '-') return false
        return label.all { character ->
            (character in 'a'..'z') || (character in '0'..'9') || character == '-'
        }
    }

    private fun JSONObject.optStringOrEmpty(key: String): String {
        if (!has(key) || isNull(key)) return ""
        val value = opt(key) ?: return ""
        return if (value is String) value else value.toString()
    }

    private fun JSONObject.optBooleanOrFalse(key: String): Boolean {
        if (!has(key) || isNull(key)) return false
        return optBoolean(key, false)
    }

    private fun JSONObject.optLongOrZero(key: String): Long {
        if (!has(key) || isNull(key)) return 0L
        return optLong(key, 0L).coerceAtLeast(0L)
    }

    private fun digestFile(file: File): ByteArray? {
        if (!file.exists() || !file.isFile) return null
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { input ->
                val buffer = ByteArray(STREAM_BUFFER_BYTES)
                while (true) {
                    val read = input.read(buffer)
                    if (read == -1) break
                    if (read > 0) digest.update(buffer, 0, read)
                }
            }
            digest.digest()
        } catch (_: Exception) {
            null
        }
    }

    private fun decodeSha256Hex(raw: String?): ByteArray? {
        if (raw == null) return null
        val normalized = raw.trim().lowercase(Locale.ROOT)
        if (normalized.length != 64) return null
        val bytes = ByteArray(32)
        for (index in 0 until 32) {
            val high = hexNibble(normalized[index * 2])
            val low = hexNibble(normalized[index * 2 + 1])
            if (high < 0 || low < 0) return null
            bytes[index] = ((high shl 4) or low).toByte()
        }
        return bytes
    }

    private fun hexNibble(character: Char): Int = when (character) {
        in '0'..'9' -> character - '0'
        in 'a'..'f' -> character - 'a' + 10
        in 'A'..'F' -> character - 'A' + 10
        else -> -1
    }

    private fun ByteArray.toHex(): String {
        val chars = CharArray(size * 2)
        for (index in indices) {
            val value = this[index].toInt() and 0xFF
            chars[index * 2] = HEX_CHARS[value ushr 4]
            chars[index * 2 + 1] = HEX_CHARS[value and 0x0F]
        }
        return String(chars)
    }

    private fun recordLastCheck(preferences: SharedPreferences?) {
        preferences?.edit()?.putLong(KEY_LAST_CHECK_MS, System.currentTimeMillis())?.apply()
    }

    private fun openGetWithRedirects(
        initialUrl: String,
        validateUrl: (String?) -> Boolean,
        readTimeoutMs: Int,
        headers: Map<String, String>,
    ): HttpsURLConnection {
        if (!validateUrl(initialUrl)) {
            throw UpdateException("URL não confiável.")
        }
        var currentUrl = initialUrl
        var redirectsFollowed = 0
        while (true) {
            val connection = openSingleHop(currentUrl, readTimeoutMs, headers)
            val statusCode = try {
                connection.responseCode
            } catch (e: Exception) {
                connection.disconnect()
                throw e
            }
            if (statusCode in REDIRECT_HTTP_CODES) {
                val location = connection.getHeaderField("Location")
                connection.disconnect()
                if (location.isNullOrBlank()) {
                    throw UpdateException("Redirecionamento HTTP $statusCode sem destino.")
                }
                if (redirectsFollowed >= MAX_REDIRECTS) {
                    throw UpdateException("Excesso de redirecionamentos (máximo de $MAX_REDIRECTS).")
                }
                val targetUrl = resolveRedirectUrl(currentUrl, location)
                    ?: throw UpdateException("Redirecionamento para URL inválida.")
                if (!validateUrl(targetUrl)) {
                    throw UpdateException("Redirecionamento para URL não confiável bloqueado.")
                }
                currentUrl = targetUrl
                redirectsFollowed++
                continue
            }
            return connection
        }
    }

    private fun openSingleHop(
        url: String,
        readTimeoutMs: Int,
        headers: Map<String, String>,
    ): HttpsURLConnection {
        val uri = try {
            URI(url)
        } catch (_: Exception) {
            throw UpdateException("URL inválida.")
        }
        if (!"https".equals(uri.scheme, ignoreCase = true)) {
            throw UpdateException("Apenas conexões HTTPS são permitidas.")
        }
        val rawConnection = try {
            uri.toURL().openConnection()
        } catch (e: Exception) {
            throw UpdateException("Não foi possível abrir a conexão: ${e.message ?: "erro de rede"}")
        }
        if (rawConnection !is HttpsURLConnection) {
            throw UpdateException("A conexão não usa HTTPS.")
        }
        val connection = rawConnection
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = readTimeoutMs
        connection.requestMethod = "GET"
        for ((name, value) in headers) {
            connection.setRequestProperty(name, value)
        }
        return connection
    }

    private fun resolveRedirectUrl(currentUrl: String, location: String): String? {
        return try {
            val base = URI(currentUrl)
            val target = base.resolve(location.trim())
            if (!target.isAbsolute) return null
            target.toString()
        } catch (_: Exception) {
            null
        }
    }

    private fun readBodyCapped(
        connection: HttpURLConnection,
        maxBytes: Long,
        label: String,
    ): String {
        val contentLength = connection.contentLengthLong
        if (contentLength > maxBytes) {
            throw UpdateException("$label excede o limite de $maxBytes bytes.")
        }
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(STREAM_BUFFER_BYTES)
        connection.inputStream.use { input ->
            var totalBytes = 0L
            while (true) {
                val read = input.read(buffer)
                if (read == -1) break
                if (read == 0) continue
                totalBytes += read
                if (totalBytes > maxBytes) {
                    throw UpdateException("$label excede o limite de $maxBytes bytes.")
                }
                output.write(buffer, 0, read)
            }
        }
        return String(output.toByteArray(), Charsets.UTF_8)
    }

    private fun prepareUpdatesDirectory(context: Context): File {
        val cacheDir = context.cacheDir
            ?: throw UpdateException("Diretório de cache indisponível.")
        val updatesDir = File(cacheDir, UPDATES_CACHE_SUBDIR)
        if (updatesDir.exists()) {
            if (!updatesDir.isDirectory) {
                if (!updatesDir.delete()) {
                    throw UpdateException("Não foi possível substituir o caminho de cache de atualizações.")
                }
                if (!updatesDir.mkdirs() && !updatesDir.isDirectory) {
                    throw UpdateException("Não foi possível criar o diretório de atualizações.")
                }
            }
        } else if (!updatesDir.mkdirs() && !updatesDir.isDirectory) {
            throw UpdateException("Não foi possível criar o diretório de atualizações.")
        }
        val existingEntries = updatesDir.listFiles()
            ?: throw UpdateException("Não foi possível listar o diretório de atualizações.")
        for (entry in existingEntries) {
            if (!deleteRecursively(entry)) {
                throw UpdateException("Não foi possível limpar o cache de atualizações.")
            }
        }
        return updatesDir
    }

    private fun deleteRecursively(file: File): Boolean {
        if (file.isDirectory) {
            val children = file.listFiles()
            if (children != null) {
                for (child in children) {
                    if (!deleteRecursively(child)) return false
                }
            }
        }
        return !file.exists() || file.delete()
    }
}
