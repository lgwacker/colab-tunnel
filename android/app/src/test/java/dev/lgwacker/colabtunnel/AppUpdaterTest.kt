package dev.lgwacker.colabtunnel

import dev.lgwacker.colabtunnel.updater.AppUpdater
import dev.lgwacker.colabtunnel.updater.DownloadAndVerifyResult
import dev.lgwacker.colabtunnel.updater.InstallLaunchResult
import dev.lgwacker.colabtunnel.updater.ReleaseInfo
import dev.lgwacker.colabtunnel.updater.SemVer
import dev.lgwacker.colabtunnel.updater.UpdateCheckResult
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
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
