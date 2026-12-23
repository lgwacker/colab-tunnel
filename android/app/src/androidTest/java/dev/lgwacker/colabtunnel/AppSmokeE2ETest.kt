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
private const val SAMPLE_GRID_SIZE = 24
private const val BLACK_CHANNEL_THRESHOLD = 8
private const val MIN_CONTENT_NON_BLACK_PIXELS = 8
private const val SCREENSHOT_CAPTURE_ATTEMPTS = 4
private const val SCREENSHOT_RETRY_DELAY_MS = 400L
private const val CONTENT_REGION_START_FRACTION = 0.15
private const val CONTENT_REGION_END_FRACTION = 0.85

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
        var lastFailure = "no capture attempt was made"
        for (attempt in 1..SCREENSHOT_CAPTURE_ATTEMPTS) {
            // Production MainActivity enforces FLAG_SECURE on onboarding; Android 14 emulator
            // screenshots would be pitch-black unless the flag is cleared and the surface is
            // forced to redraw right before capture.
            composeRule.runOnUiThread {
                val window = composeRule.activity.window
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                window.decorView.postInvalidate()
                window.decorView.requestLayout()
            }
            composeRule.waitForIdle()
            Thread.sleep(SCREENSHOT_RETRY_DELAY_MS)
            dismissSystemAnrDialogs(uiDevice)

            if (screenshotFile.exists()) {
                assertTrue(
                    "Could not remove stale screenshot ${screenshotFile.absolutePath}",
                    screenshotFile.delete(),
                )
            }

            val captured = uiDevice.takeScreenshot(screenshotFile)
            assertTrue(
                "UiDevice.takeScreenshot returned false for $fileName (attempt $attempt)",
                captured,
            )
            assertTrue(
                "Screenshot $fileName was not written (attempt $attempt)",
                screenshotFile.exists(),
            )
            val fileLength = screenshotFile.length()
            if (fileLength <= MIN_SCREENSHOT_BYTES) {
                lastFailure = "attempt $attempt wrote only $fileLength bytes " +
                    "(expected > $MIN_SCREENSHOT_BYTES)"
                continue
            }

            val bitmap = BitmapFactory.decodeFile(screenshotFile.absolutePath)
            if (bitmap == null) {
                lastFailure = "attempt $attempt could not be decoded from ${screenshotFile.absolutePath}"
                continue
            }
            val validDimensions: Boolean
            val nonBlackPixels: Int
            try {
                validDimensions = bitmap.width > 0 && bitmap.height > 0
                nonBlackPixels = if (validDimensions) countNonBlackGridPixels(bitmap) else 0
            } finally {
                bitmap.recycle()
            }
            if (!validDimensions) {
                lastFailure = "attempt $attempt decoded to empty dimensions"
                continue
            }
            if (nonBlackPixels < MIN_CONTENT_NON_BLACK_PIXELS) {
                lastFailure = "attempt $attempt had only $nonBlackPixels non-black content samples " +
                    "(expected >= $MIN_CONTENT_NON_BLACK_PIXELS); FLAG_SECURE may still have blocked capture"
                continue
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
            return
        }

        throw AssertionError(
            "Screenshot $fileName remained unusable after $SCREENSHOT_CAPTURE_ATTEMPTS attempts: " +
                "$lastFailure",
        )
    }

    private fun countNonBlackGridPixels(bitmap: Bitmap): Int {
        val contentTop = (bitmap.height * CONTENT_REGION_START_FRACTION).toInt()
        val contentBottom = (bitmap.height * CONTENT_REGION_END_FRACTION).toInt()
        val contentHeight = (contentBottom - contentTop).coerceAtLeast(1)
        var nonBlack = 0
        for (row in 0 until SAMPLE_GRID_SIZE) {
            val y = (contentTop + (((row + 0.5) * contentHeight) / SAMPLE_GRID_SIZE).toInt())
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
