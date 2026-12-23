package dev.lgwacker.colabtunnel

import android.Manifest
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.view.WindowManager
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import dev.lgwacker.colabtunnel.mobile.Mobile
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

private const val SCREENSHOT_DIR = "e2e-screenshots"
private const val PERSISTENT_SCREENSHOT_DIR = "/data/local/tmp/colabtunnel-e2e"
private const val MIN_SCREENSHOT_BYTES = 5_000L
private const val SCREENSHOT_SETTLE_MS = 350L
private const val SAMPLE_GRID_SIZE = 24
private const val BLACK_CHANNEL_THRESHOLD = 8

@RunWith(AndroidJUnit4::class)
class AppSmokeE2ETest {

    @get:Rule(order = 0)
    val permissionRule: GrantPermissionRule =
        GrantPermissionRule.grant(Manifest.permission.POST_NOTIFICATIONS)

    @get:Rule(order = 1)
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun goNativeLibraryLoadsAndExecutesOnEmulator() {
        val oauthUrl = Mobile.buildOAuthURL("e2e-smoke-client")
        assertTrue(
            "OAuth URL must target Google accounts, got: $oauthUrl",
            oauthUrl.startsWith("https://accounts.google.com/"),
        )
        assertTrue(
            "OAuth URL must include the provided client id, got: $oauthUrl",
            oauthUrl.contains("e2e-smoke-client"),
        )

        val emptyConfigError: Exception? = try {
            Mobile.newEngine("", "", null)
            null
        } catch (e: Exception) {
            e
        }
        assertNotNull("Mobile.newEngine with empty config must throw", emptyConfigError)
        val emptyConfigMessage = emptyConfigError?.message.orEmpty()
        assertTrue(
            "Expected 'configuração vazia' in native error, got: $emptyConfigMessage",
            emptyConfigMessage.contains("configuração vazia"),
        )

        val decryptError: Exception? = try {
            Mobile.decryptBundle(byteArrayOf(0x01, 0x02, 0x03, 0x04), "wrong-pass")
            null
        } catch (e: Exception) {
            e
        }
        assertNotNull("Mobile.decryptBundle with invalid bundle bytes must throw", decryptError)
        val decryptMessage = decryptError?.message.orEmpty()
        assertTrue("Expected non-blank decrypt error, got: '$decryptMessage'", decryptMessage.isNotBlank())
    }

    @Test
    fun mainActivityBootsToOnboardingAndExercisesInteractiveControls() {
        dismissSystemAnrDialogs(UiDevice.getInstance(InstrumentationRegistry.getInstrumentation()))
        composeRule.waitUntil(10_000) {
            composeRule.onAllNodesWithText("Colab Tunnel").fetchSemanticsNodes().isNotEmpty() &&
                composeRule.onAllNodesWithText("Selecionar .ctbundle").fetchSemanticsNodes().isNotEmpty()
        }

        composeRule.onNodeWithText("Colab Tunnel").assertIsDisplayed()
        composeRule.onNodeWithText("1. Arquivo de configuração").assertIsDisplayed()
        composeRule.onNodeWithText("Selecionar .ctbundle").assertIsDisplayed()
        composeRule.onNodeWithText("2. Senha do bundle").assertIsDisplayed()
        composeRule.onNodeWithText("Importar e ativar túnel").assertIsDisplayed().assertIsNotEnabled()

        captureVerifiedScreenshot("01-emulator-onboarding.png")

        composeRule.onNodeWithText("Senha").performTextInput("emulator-smoke-pass")
        composeRule.onNodeWithContentDescription("Mostrar senha").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithContentDescription("Ocultar senha").assertIsDisplayed()
        composeRule.onNodeWithText("emulator-smoke-pass").assertIsDisplayed()

        captureVerifiedScreenshot("02-emulator-onboarding-interactive.png")
    }

    private fun dismissSystemAnrDialogs(uiDevice: UiDevice) {
        val anrDialogShowing = uiDevice.findObject(By.textContains("isn't responding")) != null ||
            uiDevice.findObject(By.text("Close app")) != null
        if (anrDialogShowing) {
            val dismissButton = uiDevice.findObject(By.text("Close app"))
                ?: uiDevice.findObject(By.text("Wait"))
            dismissButton?.click()
            uiDevice.waitForIdle()
            Thread.sleep(300L)
        }
    }

    private fun captureVerifiedScreenshot(fileName: String) {
        composeRule.waitForIdle()
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val uiDevice = UiDevice.getInstance(instrumentation)
        dismissSystemAnrDialogs(uiDevice)
        // Production MainActivity enforces FLAG_SECURE on onboarding; Android 14 emulator
        // screenshots would be pitch-black unless the flag is cleared right before capture.
        composeRule.runOnUiThread {
            composeRule.activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        Thread.sleep(SCREENSHOT_SETTLE_MS)

        val screenshotDir = instrumentation.targetContext.getExternalFilesDir(SCREENSHOT_DIR)
            ?: throw AssertionError("External files directory '$SCREENSHOT_DIR' is unavailable")
        if (!screenshotDir.exists()) {
            assertTrue(
                "Could not create screenshot directory ${screenshotDir.absolutePath}",
                screenshotDir.mkdirs(),
            )
        }
        assertTrue(
            "Screenshot output path is not a directory: ${screenshotDir.absolutePath}",
            screenshotDir.isDirectory,
        )

        val screenshotFile = File(screenshotDir, fileName)
        if (screenshotFile.exists()) {
            assertTrue(
                "Could not remove stale screenshot ${screenshotFile.absolutePath}",
                screenshotFile.delete(),
            )
        }

        val captured = uiDevice.takeScreenshot(screenshotFile)
        assertTrue("UiDevice.takeScreenshot returned false for $fileName", captured)
        assertTrue("Screenshot $fileName was not written", screenshotFile.exists())
        val fileLength = screenshotFile.length()
        assertTrue(
            "Screenshot $fileName is too small ($fileLength bytes, expected > $MIN_SCREENSHOT_BYTES)",
            fileLength > MIN_SCREENSHOT_BYTES,
        )

        val bitmap = BitmapFactory.decodeFile(screenshotFile.absolutePath)
            ?: throw AssertionError("Could not decode screenshot $fileName")
        try {
            assertTrue(
                "Decoded screenshot $fileName has empty dimensions (${bitmap.width}x${bitmap.height})",
                bitmap.width > 0 && bitmap.height > 0,
            )
            val nonBlackPixels = countNonBlackGridPixels(bitmap)
            assertTrue(
                "Screenshot $fileName is entirely black (non-black samples=$nonBlackPixels); " +
                    "FLAG_SECURE may have blocked capture",
                nonBlackPixels > 0,
            )
        } finally {
            bitmap.recycle()
        }

        val destPath = "$PERSISTENT_SCREENSHOT_DIR/$fileName"
        uiDevice.executeShellCommand("mkdir -p $PERSISTENT_SCREENSHOT_DIR")
        val cpOut = uiDevice.executeShellCommand("cp ${screenshotFile.absolutePath} $destPath")
        val sizeOut = uiDevice.executeShellCommand("stat -c %s $destPath").trim()
        val copiedBytes = sizeOut.toLongOrNull() ?: 0L
        assertTrue(
            "Expected screenshot copied to $destPath (> $MIN_SCREENSHOT_BYTES bytes), " +
                "got sizeOut='$sizeOut', cpOut='$cpOut'",
            copiedBytes > MIN_SCREENSHOT_BYTES,
        )
    }

    private fun countNonBlackGridPixels(bitmap: Bitmap): Int {
        var nonBlack = 0
        for (row in 0 until SAMPLE_GRID_SIZE) {
            val y = (((row + 0.5) * bitmap.height) / SAMPLE_GRID_SIZE).toInt()
                .coerceIn(0, bitmap.height - 1)
            for (column in 0 until SAMPLE_GRID_SIZE) {
                val x = (((column + 0.5) * bitmap.width) / SAMPLE_GRID_SIZE).toInt()
                    .coerceIn(0, bitmap.width - 1)
                val pixel = bitmap.getPixel(x, y)
                if (Color.red(pixel) > BLACK_CHANNEL_THRESHOLD ||
                    Color.green(pixel) > BLACK_CHANNEL_THRESHOLD ||
                    Color.blue(pixel) > BLACK_CHANNEL_THRESHOLD
                ) {
                    nonBlack++
                }
            }
        }
        return nonBlack
    }
}
