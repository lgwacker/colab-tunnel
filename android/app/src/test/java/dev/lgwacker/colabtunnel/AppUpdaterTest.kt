package dev.lgwacker.colabtunnel

import android.app.Application
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import android.provider.Settings
import androidx.test.core.app.ApplicationProvider
import dev.lgwacker.colabtunnel.updater.AppUpdater
import dev.lgwacker.colabtunnel.updater.DownloadAndVerifyResult
import dev.lgwacker.colabtunnel.updater.InstallLaunchResult
import dev.lgwacker.colabtunnel.updater.ReleaseInfo
import dev.lgwacker.colabtunnel.updater.SemVer
import dev.lgwacker.colabtunnel.updater.UpdateCheckResult
import dev.lgwacker.colabtunnel.updater.UpdateInstallReceiver
import dev.lgwacker.colabtunnel.updater.UpdateInstallState
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.util.ReflectionHelpers
import java.io.File
import java.io.IOException
import java.security.MessageDigest

private const val SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
private const val SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
private const val RELEASE_APK_NAME = "colabtunnel-v1.2.3-release.apk"

class AppUpdaterTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `SemVer parse accepts valid versions and normalizes prefix and whitespace`() {
        assertEquals(SemVer(0, 1, 0), SemVer.parse("0.1.0"))
        assertEquals(SemVer(0, 2, 0), SemVer.parse("0.2.0"))
        assertEquals(SemVer(1, 2, 3), SemVer.parse("v1.2.3"))
        assertEquals(SemVer(1, 2, 3), SemVer.parse("V1.2.3"))
        assertEquals(SemVer(0, 10, 0), SemVer.parse("  v0.10.0 \n"))
        assertEquals(SemVer(1, 2, 3), AppUpdater.parseSemVer("1.2.3"))
        assertEquals("1.2.3", SemVer(1, 2, 3).toString())
        assertEquals("0.10.0", SemVer(0, 10, 0).toString())
        assertEquals(SemVer(Int.MAX_VALUE, 0, 0), SemVer.parse("2147483647.0.0"))
    }

    @Test
    fun `SemVer parse rejects invalid inputs`() {
        val invalid = listOf(
            null,
            "",
            "   ",
            "v",
            "V",
            "vv1.2.3",
            "v1.0",
            "1.2",
            "1",
            "1.2.3-beta.1",
            "1.2.3+build.5",
            "abc",
            "v1.-2.3",
            "v1.2.3.4",
            "1.2.x",
            "1..2",
            "1.2.3beta",
            "2147483648.0.0",
            "1.2147483648.0",
            "1.2.2147483648",
        )
        for (raw in invalid) {
            assertNull("Expected null for: $raw", SemVer.parse(raw))
        }
    }

    @Test
    fun `isNewerVersion compares numerically and rejects equal or downgrade`() {
        assertTrue(AppUpdater.isNewerVersion("0.1.0", "v0.2.0"))
        assertTrue(AppUpdater.isNewerVersion("0.2.0", "v0.10.0"))
        assertTrue(AppUpdater.isNewerVersion("0.9.9", "v1.0.0"))
        assertTrue(AppUpdater.isNewerVersion("v1.2.3", "V1.2.4"))
        assertTrue(AppUpdater.isNewerVersion("1.2.3", "1.2.4"))
        assertTrue(AppUpdater.isNewerVersion("1.2.3", "1.3.0"))
        assertTrue(AppUpdater.isNewerVersion("1.2.3", "2.0.0"))
        assertFalse(AppUpdater.isNewerVersion("1.2.3", "v1.2.3"))
        assertFalse(AppUpdater.isNewerVersion("0.2.0", "v0.1.0"))
        assertFalse(AppUpdater.isNewerVersion("1.0.0", "v0.9.9"))
        assertFalse(AppUpdater.isNewerVersion("", "v1.0.0"))
        assertFalse(AppUpdater.isNewerVersion("1.0.0", ""))
        assertFalse(AppUpdater.isNewerVersion("1.0", "v2.0.0"))
        assertFalse(AppUpdater.isNewerVersion("1.0.0", "not-a-version"))
    }

    @Test
    fun `parseLatestReleaseJson parses valid release with apk and checksum`() {
        val release = AppUpdater.parseLatestReleaseJson(releaseJson())
        assertNotNull(release)
        val parsed = requireNotNull(release)
        assertEquals("v1.2.3", parsed.tagName)
        assertEquals(SemVer(1, 2, 3), parsed.version)
        assertEquals(RELEASE_APK_NAME, parsed.apkName)
        assertEquals(apkUrl(), parsed.apkDownloadUrl)
        assertEquals(4_500_000L, parsed.apkSizeBytes)
        assertEquals(sumsUrl(), parsed.sha256SumsUrl)
        assertEquals("Notas da versão", parsed.releaseNotes)
        assertEquals(
            "https://github.com/lgwacker/colab-tunnel/releases/tag/v1.2.3",
            parsed.htmlUrl,
        )
    }

    @Test
    fun `parseLatestReleaseJson prefers exact tag-matched apk among multiple assets`() {
        val assets = listOf(
            asset(
                "app-debug.apk",
                "https://github.com/lgwacker/colab-tunnel/releases/download/v1.2.3/app-debug.apk",
            ),
            asset("colabtunnel-v1.2.2-release.apk", apkUrl("1.2.2"), 100L),
            asset("SHA256SUMS.txt", sumsUrl(), 50L),
            asset(RELEASE_APK_NAME, apkUrl("1.2.3"), 200L),
        )
        val release = requireNotNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = assets)))
        assertEquals(RELEASE_APK_NAME, release.apkName)
        assertEquals(apkUrl("1.2.3"), release.apkDownloadUrl)
        assertEquals(200L, release.apkSizeBytes)
    }

    @Test
    fun `parseLatestReleaseJson accepts matching release apk when exact name is absent`() {
        val assets = listOf(
            asset("colabtunnel-v1.2.2-release.apk", apkUrl("1.2.2"), 100L),
            asset("SHA256SUMS.txt", sumsUrl(), 50L),
        )
        val release = requireNotNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = assets)))
        assertEquals("colabtunnel-v1.2.2-release.apk", release.apkName)
        assertEquals(apkUrl("1.2.2"), release.apkDownloadUrl)
    }

    @Test
    fun `parseLatestReleaseJson rejects draft and prerelease`() {
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(draft = true)))
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(prerelease = true)))
    }

    @Test
    fun `parseLatestReleaseJson rejects missing checksum or release apk`() {
        val withoutSums = listOf(asset(RELEASE_APK_NAME, apkUrl(), 100L))
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = withoutSums)))

        val debugOnly = listOf(
            asset(
                "app-debug.apk",
                "https://github.com/lgwacker/colab-tunnel/releases/download/v1.2.3/app-debug.apk",
            ),
            asset("SHA256SUMS.txt", sumsUrl(), 50L),
        )
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = debugOnly)))

        val wrongApkName = listOf(
            asset("colabtunnel-1.2.3-release.apk", apkUrl(), 100L),
            asset("SHA256SUMS.txt", sumsUrl(), 50L),
        )
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = wrongApkName)))

        val untrustedOnlyChecksum = listOf(
            asset(RELEASE_APK_NAME, apkUrl(), 100L),
            asset("SHA256SUMS.txt", "http://github.com/lgwacker/colab-tunnel/SHA256SUMS.txt"),
        )
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = untrustedOnlyChecksum)))
    }

    @Test
    fun `parseLatestReleaseJson rejects untrusted asset urls`() {
        val httpApk = listOf(
            asset(
                RELEASE_APK_NAME,
                "http://github.com/lgwacker/colab-tunnel/releases/download/v1.2.3/$RELEASE_APK_NAME",
            ),
            asset("SHA256SUMS.txt", sumsUrl(), 50L),
        )
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = httpApk)))

        val evilApk = listOf(
            asset(RELEASE_APK_NAME, "https://evil.example.com/$RELEASE_APK_NAME"),
            asset("SHA256SUMS.txt", sumsUrl(), 50L),
        )
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = evilApk)))

        val evilSums = listOf(
            asset(RELEASE_APK_NAME, apkUrl(), 100L),
            asset("SHA256SUMS.txt", "https://evil.example.com/SHA256SUMS.txt"),
        )
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = evilSums)))

        val userInfoApk = listOf(
            asset(RELEASE_APK_NAME, "https://github.com@evil.com/$RELEASE_APK_NAME"),
            asset("SHA256SUMS.txt", sumsUrl(), 50L),
        )
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = userInfoApk)))

        val userInfoSums = listOf(
            asset(RELEASE_APK_NAME, apkUrl(), 100L),
            asset("SHA256SUMS.txt", "https://github.com@evil.com/SHA256SUMS.txt"),
        )
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(assets = userInfoSums)))
    }

    @Test
    fun `parseLatestReleaseJson rejects invalid json and invalid tag`() {
        assertNull(AppUpdater.parseLatestReleaseJson(""))
        assertNull(AppUpdater.parseLatestReleaseJson("   "))
        assertNull(AppUpdater.parseLatestReleaseJson("{not valid json"))
        assertNull(AppUpdater.parseLatestReleaseJson("[]"))
        assertNull(AppUpdater.parseLatestReleaseJson("""{"tag_name":"v1.2.3"}"""))
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(tagName = "v1.2")))
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(tagName = "1.2.3-beta.1")))
        assertNull(AppUpdater.parseLatestReleaseJson(releaseJson(tagName = "abc")))
    }

    @Test
    fun `parseLatestReleaseJson handles null and missing optional fields`() {
        val json = JSONObject()
        json.put("tag_name", " v2.0.0 ")
        val assets = JSONArray()
        assets.put(
            JSONObject()
                .put("name", "colabtunnel-v2.0.0-release.apk")
                .put("browser_download_url", apkUrl("2.0.0")),
        )
        assets.put(asset("SHA256SUMS.txt", sumsUrl("2.0.0")))
        json.put("assets", assets)
        json.put("body", JSONObject.NULL)
        json.put("html_url", JSONObject.NULL)

        val release = requireNotNull(AppUpdater.parseLatestReleaseJson(json.toString()))
        assertEquals("v2.0.0", release.tagName)
        assertEquals(SemVer(2, 0, 0), release.version)
        assertEquals("colabtunnel-v2.0.0-release.apk", release.apkName)
        assertEquals(0L, release.apkSizeBytes)
        assertEquals("", release.releaseNotes)
        assertEquals("", release.htmlUrl)
    }

    @Test
    fun `parseSha256Sums parses standard binary and dot-slash formats`() {
        assertEquals(
            SHA256_ABC,
            AppUpdater.parseSha256Sums("$SHA256_ABC  $RELEASE_APK_NAME\n", RELEASE_APK_NAME),
        )
        assertEquals(
            SHA256_ABC,
            AppUpdater.parseSha256Sums("$SHA256_ABC *$RELEASE_APK_NAME\n", RELEASE_APK_NAME),
        )
        assertEquals(
            SHA256_ABC,
            AppUpdater.parseSha256Sums("$SHA256_ABC  *$RELEASE_APK_NAME\n", RELEASE_APK_NAME),
        )
        assertEquals(
            SHA256_ABC,
            AppUpdater.parseSha256Sums("$SHA256_ABC  ./$RELEASE_APK_NAME\n", RELEASE_APK_NAME),
        )
        assertEquals(
            SHA256_ABC,
            AppUpdater.parseSha256Sums("$SHA256_ABC *./$RELEASE_APK_NAME\n", RELEASE_APK_NAME),
        )
        assertEquals(
            SHA256_ABC,
            AppUpdater.parseSha256Sums("$SHA256_ABC\t$RELEASE_APK_NAME\r\n", RELEASE_APK_NAME),
        )
    }

    @Test
    fun `parseSha256Sums ignores comments and blank lines and normalizes hex case`() {
        val content = """
            # SHA-256 checksums for ColabTunnel release

               # indented comment
            $SHA256_EMPTY  SHA256SUMS.txt
            ${SHA256_ABC.uppercase()}  $RELEASE_APK_NAME

        """.trimIndent()
        assertEquals(SHA256_ABC, AppUpdater.parseSha256Sums(content, RELEASE_APK_NAME))
        assertEquals(SHA256_EMPTY, AppUpdater.parseSha256Sums(content, "SHA256SUMS.txt"))
    }

    @Test
    fun `parseSha256Sums rejects missing invalid conflicting and unsafe filenames`() {
        assertNull(AppUpdater.parseSha256Sums("", RELEASE_APK_NAME))
        assertNull(AppUpdater.parseSha256Sums("$SHA256_ABC  other.apk\n", RELEASE_APK_NAME))
        assertNull(
            AppUpdater.parseSha256Sums(
                "${SHA256_ABC.dropLast(1)}  $RELEASE_APK_NAME\n",
                RELEASE_APK_NAME,
            ),
        )
        assertNull(
            AppUpdater.parseSha256Sums("${SHA256_ABC}0  $RELEASE_APK_NAME\n", RELEASE_APK_NAME),
        )
        assertNull(
            AppUpdater.parseSha256Sums("${"z".repeat(64)}  $RELEASE_APK_NAME\n", RELEASE_APK_NAME),
        )
        assertNull(
            AppUpdater.parseSha256Sums(
                "$SHA256_ABC  $RELEASE_APK_NAME\n$SHA256_EMPTY  $RELEASE_APK_NAME\n",
                RELEASE_APK_NAME,
            ),
        )
        assertEquals(
            SHA256_ABC,
            AppUpdater.parseSha256Sums(
                "${SHA256_ABC.uppercase()}  $RELEASE_APK_NAME\n$SHA256_ABC  $RELEASE_APK_NAME\n",
                RELEASE_APK_NAME,
            ),
        )
        assertNull(
            AppUpdater.parseSha256Sums(
                "$SHA256_ABC  dir/$RELEASE_APK_NAME\n",
                "dir/$RELEASE_APK_NAME",
            ),
        )
        assertNull(
            AppUpdater.parseSha256Sums(
                "$SHA256_ABC  dir\\$RELEASE_APK_NAME\n",
                "dir\\$RELEASE_APK_NAME",
            ),
        )
        assertNull(AppUpdater.parseSha256Sums("$SHA256_ABC  $RELEASE_APK_NAME\n", ""))
        assertNull(AppUpdater.parseSha256Sums("$SHA256_ABC  $RELEASE_APK_NAME\n", "   "))
    }

    @Test
    fun `sha256Hex and verifyFileSha256 verify real files and detect tampering`() {
        val file = tempFolder.newFile("payload.bin")
        file.writeBytes("abc".toByteArray(Charsets.UTF_8))

        assertEquals(SHA256_ABC, AppUpdater.sha256Hex(file))
        assertTrue(AppUpdater.verifyFileSha256(file, SHA256_ABC))
        assertTrue(AppUpdater.verifyFileSha256(file, SHA256_ABC.uppercase()))
        assertTrue(AppUpdater.verifyFileSha256(file, "  $SHA256_ABC  "))
        assertFalse(AppUpdater.verifyFileSha256(file, SHA256_EMPTY))

        val bytes = file.readBytes()
        bytes[2] = 'd'.code.toByte()
        file.writeBytes(bytes)

        assertEquals("abd", String(file.readBytes(), Charsets.UTF_8))
        assertFalse(AppUpdater.verifyFileSha256(file, SHA256_ABC))
    }

    @Test
    fun `sha256Hex handles empty and multi-chunk files`() {
        val empty = tempFolder.newFile("empty.bin")
        assertEquals(SHA256_EMPTY, AppUpdater.sha256Hex(empty))
        assertTrue(AppUpdater.verifyFileSha256(empty, SHA256_EMPTY))

        val large = tempFolder.newFile("large.bin")
        val data = ByteArray(20_000) { index -> (index % 251).toByte() }
        large.writeBytes(data)
        val expected = MessageDigest.getInstance("SHA-256").digest(data).toHexForTest()
        assertEquals(expected, AppUpdater.sha256Hex(large))
        assertTrue(AppUpdater.verifyFileSha256(large, expected))
    }

    @Test
    fun `verifyFileSha256 returns false for missing files and invalid hashes`() {
        val missing = File(tempFolder.root, "missing.bin")
        assertFalse(AppUpdater.verifyFileSha256(missing, SHA256_ABC))
        assertTrue(AppUpdater.sha256Hex(missing).isEmpty())

        val file = tempFolder.newFile("abc.bin")
        file.writeText("abc")
        assertFalse(AppUpdater.verifyFileSha256(file, ""))
        assertFalse(AppUpdater.verifyFileSha256(file, "   "))
        assertFalse(AppUpdater.verifyFileSha256(file, "abc"))
        assertFalse(AppUpdater.verifyFileSha256(file, SHA256_ABC.dropLast(1)))
        assertFalse(AppUpdater.verifyFileSha256(file, "${SHA256_ABC}0"))
        assertFalse(AppUpdater.verifyFileSha256(file, "g".repeat(64)))
        assertFalse(AppUpdater.verifyFileSha256(tempFolder.root, SHA256_ABC))
    }

    @Test
    fun `isTrustedDownloadUrl accepts github release and githubusercontent hosts`() {
        val accepted = listOf(
            "https://github.com/lgwacker/colab-tunnel/releases/download/v1.2.3/$RELEASE_APK_NAME",
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/123/456?X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "https://release-assets.githubusercontent.com/github-production-release-asset/123/456",
            "https://codeload.githubusercontent.com/lgwacker/colab-tunnel/zip/refs/tags/v1.2.3",
            "https://github.com:443/lgwacker/colab-tunnel/releases/latest",
            "https://GITHUB.COM/lgwacker/colab-tunnel/releases/latest",
            "https://github.com./lgwacker/colab-tunnel/releases/latest",
            "https://foo.bar.githubusercontent.com/asset",
        )
        for (url in accepted) {
            assertTrue("Expected trusted download URL: $url", AppUpdater.isTrustedDownloadUrl(url))
        }
    }

    @Test
    fun `isTrustedDownloadUrl rejects insecure lookalike and malformed urls`() {
        val rejected = listOf(
            null,
            "",
            "   ",
            "http://github.com/lgwacker/colab-tunnel/releases/latest",
            "http://objects.githubusercontent.com/asset",
            "https://evilgithub.com/asset",
            "https://github.com.evil.com/asset",
            "https://github.com@evil.com/asset",
            "https://github.com:443@evil.com/asset",
            "https://objects.githubusercontent.com:8443/asset",
            "https://github.com:80/asset",
            "javascript:alert(1)",
            "ftp://github.com/asset",
            "not a url",
            "https://",
            "//github.com/asset",
            "https:github.com/asset",
            "https://githubusercontent.com/asset",
            "https://.githubusercontent.com/asset",
            "https://foo..githubusercontent.com/asset",
            "https://foo_bar.githubusercontent.com/asset",
            "https://-bad.githubusercontent.com/asset",
            "https://bad-.githubusercontent.com/asset",
            "https://github.com\\@evil.com/asset",
            "https://github.com/foo bar",
            "https://api.github.com/repos/lgwacker/colab-tunnel/releases/latest",
            "https://127.0.0.1/asset",
            "https://[::1]/asset",
        )
        for (url in rejected) {
            assertFalse("Expected rejected download URL: $url", AppUpdater.isTrustedDownloadUrl(url))
        }
    }

    @Test
    fun `isTrustedApiUrl only accepts https api github com`() {
        assertTrue(
            AppUpdater.isTrustedApiUrl(
                "https://api.github.com/repos/lgwacker/colab-tunnel/releases/latest",
            ),
        )
        assertTrue(
            AppUpdater.isTrustedApiUrl(
                "https://api.github.com:443/repos/lgwacker/colab-tunnel/releases/latest",
            ),
        )
        assertTrue(
            AppUpdater.isTrustedApiUrl(
                "https://API.GITHUB.COM/repos/lgwacker/colab-tunnel/releases/latest",
            ),
        )

        val rejected = listOf(
            null,
            "",
            "   ",
            "http://api.github.com/repos/lgwacker/colab-tunnel/releases/latest",
            "https://api.github.com.evil.com/repos/lgwacker/colab-tunnel/releases/latest",
            "https://sub.api.github.com/repos/lgwacker/colab-tunnel/releases/latest",
            "https://api.github.com@evil.com/repos/lgwacker/colab-tunnel/releases/latest",
            "https://api.github.com:8443/repos/lgwacker/colab-tunnel/releases/latest",
            "https://github.com/repos/lgwacker/colab-tunnel/releases/latest",
            "https://objects.githubusercontent.com/repos/lgwacker/colab-tunnel/releases/latest",
            "https://evilgithub.com/repos/lgwacker/colab-tunnel/releases/latest",
            "javascript:alert(1)",
            "not a url",
            "//api.github.com/repos/lgwacker/colab-tunnel/releases/latest",
            "https://api.github.com/repos/lgwacker/colab-tunnel/releases/latest extra",
        )
        for (url in rejected) {
            assertFalse("Expected rejected API URL: $url", AppUpdater.isTrustedApiUrl(url))
        }
    }

    @Test
    fun `shouldAutoCheck enforces six hour throttle and handles clock rollback`() {
        val interval = AppUpdater.AUTO_CHECK_INTERVAL_MS
        assertEquals(6L * 60L * 60L * 1000L, interval)
        assertTrue(AppUpdater.shouldAutoCheck(0L, 0L))
        assertTrue(AppUpdater.shouldAutoCheck(0L, 1_700_000_000_000L))
        assertTrue(AppUpdater.shouldAutoCheck(-10L, 1_700_000_000_000L))

        val last = 1_700_000_000_000L
        assertFalse(AppUpdater.shouldAutoCheck(last, last))
        assertFalse(AppUpdater.shouldAutoCheck(last, last + interval - 1L))
        assertTrue(AppUpdater.shouldAutoCheck(last, last + interval))
        assertTrue(AppUpdater.shouldAutoCheck(last, last + interval + 1L))
        assertTrue(AppUpdater.shouldAutoCheck(last, last - 1L))

        assertFalse(AppUpdater.shouldAutoCheck(1_000L, 1_499L, intervalMs = 500L))
        assertTrue(AppUpdater.shouldAutoCheck(1_000L, 1_500L, intervalMs = 500L))
        assertTrue(AppUpdater.shouldAutoCheck(1_000L, 2_000L, intervalMs = 500L))
    }

    @Test
    fun `updater constants and models match the public contract`() {
        assertEquals(
            "https://api.github.com/repos/lgwacker/colab-tunnel/releases/latest",
            AppUpdater.LATEST_RELEASE_API_URL,
        )
        assertEquals(6L * 60L * 60L * 1000L, AppUpdater.AUTO_CHECK_INTERVAL_MS)
        assertEquals(100L * 1024L * 1024L, AppUpdater.MAX_APK_SIZE_BYTES)
        assertEquals(256L * 1024L, AppUpdater.MAX_SHA256SUMS_SIZE_BYTES)
        assertEquals("updates", AppUpdater.UPDATES_CACHE_SUBDIR)

        val release = ReleaseInfo(
            tagName = "v1.2.3",
            version = SemVer(1, 2, 3),
            apkName = RELEASE_APK_NAME,
            apkDownloadUrl = apkUrl(),
            apkSizeBytes = 1234L,
            sha256SumsUrl = sumsUrl(),
        )
        assertEquals("", release.releaseNotes)
        assertEquals("", release.htmlUrl)

        assertEquals("1.0.0", UpdateCheckResult.UpToDate("1.0.0").currentVersion)
        assertNull(UpdateCheckResult.UpToDate("1.0.0").latestTag)
        assertEquals("v1.2.3", UpdateCheckResult.UpToDate("1.0.0", "v1.2.3").latestTag)
        assertEquals("erro", UpdateCheckResult.Error("erro").message)
        assertEquals("erro", DownloadAndVerifyResult.Error("erro").message)
        assertEquals("erro", InstallLaunchResult.Error("erro").message)

        val states: List<UpdateUiState> = listOf(
            UpdateUiState.Idle,
            UpdateUiState.Checking,
            UpdateUiState.UpToDate(),
            UpdateUiState.UpToDate("v1.2.3"),
            UpdateUiState.Available(release),
            UpdateUiState.Available(release, errorMessage = "erro"),
            UpdateUiState.Downloading(release, progress = null, bytesRead = 0L, totalBytes = 0L),
            UpdateUiState.Downloading(release, progress = 0.5f, bytesRead = 50L, totalBytes = 100L),
            UpdateUiState.ReadyToInstall(release, File("apk")),
            UpdateUiState.ReadyToInstall(
                release,
                File("apk"),
                needsPermission = true,
                infoMessage = "info",
            ),
            UpdateUiState.Error("erro"),
        )
        assertEquals(11, states.size)
        assertNull(UpdateUiState.UpToDate().latestTag)
        assertNull(UpdateUiState.Available(release).errorMessage)
        assertFalse(UpdateUiState.ReadyToInstall(release, File("apk")).needsPermission)
        assertNull(UpdateUiState.ReadyToInstall(release, File("apk")).infoMessage)

        val installing = UpdateUiState.Installing(release)
        assertEquals(release, installing.release)
        assertEquals("Instalando atualização...", installing.message)
        assertEquals(
            "Confirmando no Android...",
            UpdateUiState.Installing(release, "Confirmando no Android...").message,
        )
    }

    @Test
    fun `update install state models match the public contract`() {
        assertEquals(-1, UpdateInstallState.Installing().sessionId)
        assertEquals(7, UpdateInstallState.Installing(7).sessionId)
        assertTrue(UpdateInstallState.Idle is UpdateInstallState)
        assertTrue(UpdateInstallState.PendingUserAction is UpdateInstallState)
        assertTrue(UpdateInstallState.Succeeded is UpdateInstallState)

        val failed = UpdateInstallState.Failed(statusCode = 3, message = "cancelada")
        assertEquals(3, failed.statusCode)
        assertEquals("cancelada", failed.message)
        assertFalse(failed.isAborted)
        assertTrue(UpdateInstallState.Failed(3, "cancelada", isAborted = true).isAborted)
    }

    private fun asset(name: String, url: String, size: Long = 1024L): JSONObject =
        JSONObject()
            .put("name", name)
            .put("browser_download_url", url)
            .put("size", size)

    private fun apkUrl(version: String = "1.2.3"): String =
        "https://github.com/lgwacker/colab-tunnel/releases/download/v$version/colabtunnel-v$version-release.apk"

    private fun sumsUrl(version: String = "1.2.3"): String =
        "https://github.com/lgwacker/colab-tunnel/releases/download/v$version/SHA256SUMS.txt"

    private fun defaultAssets(tagName: String = "v1.2.3"): List<JSONObject> {
        val version = tagName.removePrefix("v").removePrefix("V")
        return listOf(
            asset("colabtunnel-v$version-release.apk", apkUrl(version), 4_500_000L),
            asset("SHA256SUMS.txt", sumsUrl(version), 96L),
        )
    }

    private fun releaseJson(
        tagName: String = "v1.2.3",
        draft: Boolean = false,
        prerelease: Boolean = false,
        assets: List<JSONObject> = defaultAssets(tagName),
        body: Any = "Notas da versão",
        htmlUrl: String = "https://github.com/lgwacker/colab-tunnel/releases/tag/$tagName",
    ): String {
        val json = JSONObject()
        json.put("tag_name", tagName)
        json.put("draft", draft)
        json.put("prerelease", prerelease)
        json.put("body", body)
        json.put("html_url", htmlUrl)
        val array = JSONArray()
        assets.forEach { array.put(it) }
        json.put("assets", array)
        return json.toString()
    }

    private fun ByteArray.toHexForTest(): String = joinToString("") { byte ->
        (byte.toInt() and 0xFF).toString(16).padStart(2, '0')
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [37])
class AppUpdaterInstallSessionTest {

    private lateinit var application: Application

    @Before
    fun setUp() {
        application = ApplicationProvider.getApplicationContext()
        AppUpdater.resetTestHooks()
    }

    @After
    fun tearDown() {
        AppUpdater.resetTestHooks()
    }

    @Test
    fun `installVerifiedApk streams APK into PackageInstaller Session, sets USER_ACTION_NOT_REQUIRED, deletes cached APK, and updates installStateFlow to Installing`() {
        val apkFile = createCachedApk()
        AppUpdater.canInstallPackagesOverride = { true }

        val result = AppUpdater.installVerifiedApk(application, apkFile)

        assertEquals(InstallLaunchResult.LaunchedInstaller, result)
        assertFalse(
            "Cached APK must be deleted immediately after session.commit()",
            apkFile.exists(),
        )
        assertTrue(AppUpdater.installStateFlow.value is UpdateInstallState.Installing)

        val sessions = application.packageManager.packageInstaller.mySessions
        assertEquals(1, sessions.size)
        assertEquals(application.packageName, sessions.single().appPackageName)

        val params = AppUpdater.buildSessionParams(
            application,
            apkSizeBytes = 4096L,
            sdkInt = Build.VERSION_CODES.UPSIDE_DOWN_CAKE,
        )
        assertEquals(
            PackageInstaller.SessionParams.MODE_FULL_INSTALL,
            ReflectionHelpers.getField<Int>(params, "mode"),
        )
        assertEquals(
            application.packageName,
            ReflectionHelpers.getField<String>(params, "appPackageName"),
        )
        assertEquals(4096L, ReflectionHelpers.getField<Long>(params, "sizeBytes").toLong())
        assertEquals(
            PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED,
            ReflectionHelpers.getField<Int>(params, "requireUserAction"),
        )
    }

    @Test
    fun `createInstallStatusPendingIntent uses explicit UpdateInstallReceiver component and FLAG_MUTABLE on API 31+`() {
        val pendingIntent = AppUpdater.createInstallStatusPendingIntent(
            application,
            sessionId = 42,
            sdkInt = Build.VERSION_CODES.UPSIDE_DOWN_CAKE,
        )

        val shadow = Shadows.shadowOf(pendingIntent)
        assertTrue(shadow.isBroadcastIntent)
        val savedIntent = shadow.savedIntent
        assertEquals(
            UpdateInstallReceiver::class.java.name,
            savedIntent.component?.className,
        )
        assertEquals(UpdateInstallReceiver.ACTION_INSTALL_STATUS, savedIntent.action)
        assertEquals(42, savedIntent.getIntExtra(UpdateInstallReceiver.EXTRA_SESSION_ID, -1))
        val flags = shadow.flags
        assertTrue(
            "Expected FLAG_UPDATE_CURRENT",
            (flags and PendingIntent.FLAG_UPDATE_CURRENT) != 0,
        )
        assertTrue(
            "Expected FLAG_MUTABLE on API 31+",
            (flags and PendingIntent.FLAG_MUTABLE) != 0,
        )
    }

    @Test
    fun `installVerifiedApk falls back to ACTION_VIEW when PackageInstaller session fails before commit`() {
        val apkFile = createCachedApk()
        AppUpdater.canInstallPackagesOverride = { true }
        AppUpdater.packageInstallerSessionInstallerOverride = { _, _ ->
            throw IOException("simulated session failure")
        }

        val result = AppUpdater.installVerifiedApk(application, apkFile)

        assertEquals(InstallLaunchResult.LaunchedInstaller, result)
        assertEquals(UpdateInstallState.Idle, AppUpdater.installStateFlow.value)
        assertTrue(
            "Cached APK must remain available for the FileProvider fallback",
            apkFile.exists(),
        )
        val startedIntent = Shadows.shadowOf(application).nextStartedActivity
        assertNotNull("Expected ACTION_VIEW fallback to start an Activity", startedIntent)
        assertEquals(Intent.ACTION_VIEW, startedIntent.action)
        assertEquals("application/vnd.android.package-archive", startedIntent.type)
        assertTrue(
            "Expected temporary read permission grant for FileProvider URI",
            (startedIntent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0,
        )
        val contentUri = startedIntent.data
        assertNotNull("Expected FileProvider content URI", contentUri)
        assertEquals("content", contentUri?.scheme)
        assertEquals("${application.packageName}.fileprovider", contentUri?.authority)
    }

    @Test
    fun `installVerifiedApk rejects APK outside updates cache dir and requests unknown sources permission when denied`() {
        val outsideApk = File(application.cacheDir, "outside-update.apk").apply {
            writeText("outside-apk")
        }

        val outsideResult = AppUpdater.installVerifiedApk(application, outsideApk)

        assertTrue(outsideResult is InstallLaunchResult.Error)

        val cachedApk = createCachedApk()
        AppUpdater.canInstallPackagesOverride = { false }

        val deniedResult = AppUpdater.installVerifiedApk(application, cachedApk)

        assertEquals(InstallLaunchResult.NeedsUnknownSourcesPermission, deniedResult)
        val settingsIntent = Shadows.shadowOf(application).nextStartedActivity
        assertNotNull("Expected unknown app sources settings screen", settingsIntent)
        assertEquals(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, settingsIntent.action)
    }

    @Test
    fun `UpdateInstallReceiver handles STATUS_PENDING_USER_ACTION by launching confirmation intent with FLAG_ACTIVITY_NEW_TASK`() {
        val receiver = UpdateInstallReceiver()
        val broadcast = Intent(UpdateInstallReceiver.ACTION_INSTALL_STATUS).apply {
            putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_PENDING_USER_ACTION)
            putExtra(Intent.EXTRA_INTENT, Intent("com.example.CONFIRM_INSTALL"))
        }

        receiver.onReceive(application, broadcast)

        assertEquals(UpdateInstallState.PendingUserAction, AppUpdater.installStateFlow.value)
        val startedIntent = Shadows.shadowOf(application).nextStartedActivity
        assertNotNull("Expected installation confirmation intent to start", startedIntent)
        assertEquals("com.example.CONFIRM_INSTALL", startedIntent.action)
        assertTrue(
            "Expected FLAG_ACTIVITY_NEW_TASK on confirmation intent",
            (startedIntent.flags and Intent.FLAG_ACTIVITY_NEW_TASK) != 0,
        )
    }

    @Test
    fun `UpdateInstallReceiver handles STATUS_SUCCESS and STATUS_FAILURE_* codes`() {
        val receiver = UpdateInstallReceiver()
        fun sendStatus(status: Int) {
            receiver.onReceive(
                application,
                Intent(UpdateInstallReceiver.ACTION_INSTALL_STATUS)
                    .putExtra(PackageInstaller.EXTRA_STATUS, status),
            )
        }

        sendStatus(PackageInstaller.STATUS_SUCCESS)
        assertEquals(UpdateInstallState.Succeeded, AppUpdater.installStateFlow.value)

        sendStatus(PackageInstaller.STATUS_FAILURE_ABORTED)
        val aborted = AppUpdater.installStateFlow.value
        assertTrue("Expected Failed for aborted install", aborted is UpdateInstallState.Failed)
        aborted as UpdateInstallState.Failed
        assertEquals(PackageInstaller.STATUS_FAILURE_ABORTED, aborted.statusCode)
        assertTrue(aborted.isAborted)
        assertTrue(
            "Expected Portuguese cancellation message: ${aborted.message}",
            aborted.message.contains("cancelad", ignoreCase = true),
        )

        sendStatus(PackageInstaller.STATUS_FAILURE_STORAGE)
        val storage = AppUpdater.installStateFlow.value
        assertTrue("Expected Failed for storage failure", storage is UpdateInstallState.Failed)
        storage as UpdateInstallState.Failed
        assertEquals(PackageInstaller.STATUS_FAILURE_STORAGE, storage.statusCode)
        assertFalse(storage.isAborted)
        assertTrue(
            "Expected insufficient storage message: ${storage.message}",
            storage.message.contains("espaço insuficiente", ignoreCase = true),
        )

        sendStatus(PackageInstaller.STATUS_FAILURE_INCOMPATIBLE)
        val incompatible = AppUpdater.installStateFlow.value
        assertTrue(
            "Expected Failed for incompatible install",
            incompatible is UpdateInstallState.Failed,
        )
        incompatible as UpdateInstallState.Failed
        assertEquals(PackageInstaller.STATUS_FAILURE_INCOMPATIBLE, incompatible.statusCode)
        assertFalse(incompatible.isAborted)
        assertTrue(
            "Expected incompatible message: ${incompatible.message}",
            incompatible.message.contains("incompatível", ignoreCase = true),
        )

        for (status in listOf(
            PackageInstaller.STATUS_FAILURE_CONFLICT,
            PackageInstaller.STATUS_FAILURE_BLOCKED,
            PackageInstaller.STATUS_FAILURE_INVALID,
            PackageInstaller.STATUS_FAILURE,
        )) {
            sendStatus(status)
            val failed = AppUpdater.installStateFlow.value
            assertTrue("Expected Failed for status $status", failed is UpdateInstallState.Failed)
            failed as UpdateInstallState.Failed
            assertEquals(status, failed.statusCode)
            assertFalse(failed.isAborted)
            assertTrue("Expected non-blank message for status $status", failed.message.isNotBlank())
        }

        receiver.onReceive(
            application,
            Intent(UpdateInstallReceiver.ACTION_INSTALL_STATUS)
                .putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
                .putExtra(
                    PackageInstaller.EXTRA_STATUS_MESSAGE,
                    "erro detalhado do sistema",
                ),
        )
        val genericWithMessage = AppUpdater.installStateFlow.value
        assertTrue(genericWithMessage is UpdateInstallState.Failed)
        genericWithMessage as UpdateInstallState.Failed
        assertEquals(PackageInstaller.STATUS_FAILURE, genericWithMessage.statusCode)
        assertEquals("erro detalhado do sistema", genericWithMessage.message)

        sendStatus(PackageInstaller.STATUS_SUCCESS)
        assertEquals(UpdateInstallState.Succeeded, AppUpdater.installStateFlow.value)
        receiver.onReceive(
            application,
            Intent("com.example.UNRELATED_ACTION")
                .putExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE),
        )
        assertEquals(UpdateInstallState.Succeeded, AppUpdater.installStateFlow.value)
        receiver.onReceive(application, Intent(UpdateInstallReceiver.ACTION_INSTALL_STATUS))
        assertEquals(UpdateInstallState.Succeeded, AppUpdater.installStateFlow.value)
    }

    private fun createCachedApk(name: String = RELEASE_APK_NAME): File {
        val updatesDir = File(application.cacheDir, AppUpdater.UPDATES_CACHE_SUBDIR)
        assertTrue("Expected updates cache dir to exist", updatesDir.exists() || updatesDir.mkdirs())
        return File(updatesDir, name).apply {
            writeBytes("fake-apk-bytes".toByteArray(Charsets.UTF_8))
        }
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [29])
class AppUpdaterApi29InstallSessionTest {

    private lateinit var application: Application

    @Before
    fun setUp() {
        application = ApplicationProvider.getApplicationContext()
        AppUpdater.resetTestHooks()
    }

    @After
    fun tearDown() {
        AppUpdater.resetTestHooks()
    }

    @Test
    fun `createInstallStatusPendingIntent omits FLAG_MUTABLE on API 29 and targets UpdateInstallReceiver`() {
        assertEquals(Build.VERSION_CODES.Q, Build.VERSION.SDK_INT)

        val pendingIntent = AppUpdater.createInstallStatusPendingIntent(
            application,
            sessionId = 42,
        )

        val shadow = Shadows.shadowOf(pendingIntent)
        assertTrue(shadow.isBroadcastIntent)
        val savedIntent = shadow.savedIntent
        assertEquals(
            UpdateInstallReceiver::class.java.name,
            savedIntent.component?.className,
        )
        assertEquals(UpdateInstallReceiver.ACTION_INSTALL_STATUS, savedIntent.action)
        assertEquals(42, savedIntent.getIntExtra(UpdateInstallReceiver.EXTRA_SESSION_ID, -1))
        val flags = shadow.flags
        assertTrue(
            "Expected FLAG_UPDATE_CURRENT",
            (flags and PendingIntent.FLAG_UPDATE_CURRENT) != 0,
        )
        // PendingIntent.FLAG_MUTABLE (0x02000000) does not exist on API 29; assert it is unset.
        assertEquals(0, flags and 0x02000000)
    }

    @Test
    fun `installVerifiedApk installs via PackageInstaller Session and deletes cached APK on API 29`() {
        assertEquals(Build.VERSION_CODES.Q, Build.VERSION.SDK_INT)
        val updatesDir = File(application.cacheDir, AppUpdater.UPDATES_CACHE_SUBDIR)
        assertTrue("Expected updates cache dir to exist", updatesDir.exists() || updatesDir.mkdirs())
        val apkFile = File(updatesDir, RELEASE_APK_NAME).apply {
            writeBytes("fake-apk-bytes".toByteArray(Charsets.UTF_8))
        }
        AppUpdater.canInstallPackagesOverride = { true }

        val result = AppUpdater.installVerifiedApk(application, apkFile)

        assertEquals(InstallLaunchResult.LaunchedInstaller, result)
        assertFalse("Cached APK must be deleted after commit on API 29", apkFile.exists())
        assertTrue(AppUpdater.installStateFlow.value is UpdateInstallState.Installing)
        val sessions = application.packageManager.packageInstaller.mySessions
        assertEquals(1, sessions.size)
        assertEquals(application.packageName, sessions.single().appPackageName)
    }
}
