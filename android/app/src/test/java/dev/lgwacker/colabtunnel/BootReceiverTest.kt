package dev.lgwacker.colabtunnel

import android.content.Intent
import dev.lgwacker.colabtunnel.service.BootReceiver
import dev.lgwacker.colabtunnel.updater.AppUpdater
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class BootReceiverTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun `cleanupCachedUpdateApks removes updates directory and cached apks but keeps siblings`() {
        val cacheDir = tempFolder.root
        val updatesDir = File(cacheDir, AppUpdater.UPDATES_CACHE_SUBDIR)
        assertTrue("Expected updates dir to be created", updatesDir.mkdirs())
        val nestedDir = File(updatesDir, "nested")
        assertTrue("Expected nested dir to be created", nestedDir.mkdirs())

        val apk = File(updatesDir, "colabtunnel-v1.2.3-release.apk")
        apk.writeText("apk-bytes")
        val tmp = File(updatesDir, "colabtunnel-v1.2.3-release.apk.download.tmp")
        tmp.writeText("tmp-bytes")
        val nestedFile = File(nestedDir, "nested.tmp")
        nestedFile.writeText("nested-bytes")

        val siblingFile = File(cacheDir, "unrelated-file.txt")
        siblingFile.writeText("keep-me")
        val siblingDir = File(cacheDir, "unrelated-dir")
        assertTrue("Expected sibling dir to be created", siblingDir.mkdirs())
        val siblingDirFile = File(siblingDir, "keep.txt")
        siblingDirFile.writeText("keep-dir-file")

        BootReceiver.cleanupCachedUpdateApks(cacheDir)

        assertFalse("Expected updates dir to be deleted", updatesDir.exists())
        assertFalse("Expected cached APK to be deleted", apk.exists())
        assertFalse("Expected temp download file to be deleted", tmp.exists())
        assertFalse("Expected nested dir to be deleted", nestedDir.exists())
        assertFalse("Expected nested file to be deleted", nestedFile.exists())

        assertTrue("Expected unrelated sibling file to remain", siblingFile.exists())
        assertEquals("keep-me", siblingFile.readText())
        assertTrue("Expected unrelated sibling dir to remain", siblingDir.exists())
        assertTrue("Expected unrelated file in sibling dir to remain", siblingDirFile.exists())
        assertEquals("keep-dir-file", siblingDirFile.readText())
    }

    @Test
    fun `cleanupCachedUpdateApks is a safe no-op for null cacheDir and missing updates dir`() {
        BootReceiver.cleanupCachedUpdateApks(null)

        val cacheDir = tempFolder.root
        val updatesDir = File(cacheDir, AppUpdater.UPDATES_CACHE_SUBDIR)
        assertFalse("Expected updates dir to be absent", updatesDir.exists())
        val siblingFile = File(cacheDir, "unrelated.txt")
        siblingFile.writeText("keep")

        BootReceiver.cleanupCachedUpdateApks(cacheDir)

        assertFalse("Expected updates dir to remain absent", updatesDir.exists())
        assertTrue("Expected unrelated sibling file to remain", siblingFile.exists())
        assertEquals("keep", siblingFile.readText())
    }

    @Test
    fun `isHandledAction accepts only boot completed and package replaced`() {
        assertTrue(BootReceiver.isHandledAction(Intent.ACTION_BOOT_COMPLETED))
        assertTrue(BootReceiver.isHandledAction(Intent.ACTION_MY_PACKAGE_REPLACED))

        assertFalse(BootReceiver.isHandledAction("android.intent.action.QUICKBOOT_POWERON"))
        assertFalse(BootReceiver.isHandledAction("com.htc.intent.action.QUICKBOOT_POWERON"))
        assertFalse(BootReceiver.isHandledAction(null))
        assertFalse(BootReceiver.isHandledAction(""))
        assertFalse(BootReceiver.isHandledAction("android.intent.action.ACTION_POWER_CONNECTED"))
    }
}
