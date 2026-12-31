package dev.lgwacker.colabtunnel.devicecontrol

import android.os.SystemClock
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch

/**
 * Process-local device-control coordinator that lives inside the `:tunnel` process.
 *
 * It connects the foreground service, the [DeviceControlRouter] (running on the engine
 * executor) and the [DeviceControlAccessibilityService] without any static cross-process
 * state. All fields are safe to read from any thread.
 */
object DeviceControlBridge {

    /** Monotonic arming gate; the single source of truth for whether control is armed. */
    val gate = DeviceControlGate { SystemClock.elapsedRealtime() }

    @Volatile
    var accessibilityService: DeviceControlAccessibilityService? = null

    @Volatile
    var onAccessibilityConnectionChanged: ((Boolean) -> Unit)? = null

    @Volatile
    var onDisableAccessibilityOverride: (() -> Boolean)? = null

    /** One in-flight Tier 2 confirmation request waiting on the interactive notification. */
    class PendingApproval {
        val latch = CountDownLatch(1)

        @Volatile
        var approved: Boolean = false

        @Volatile
        var cancelled: Boolean = false

        @Volatile
        var grantSession: Boolean = false
    }

    private val pendingApprovals = ConcurrentHashMap<String, PendingApproval>()

    fun isArmed(): Boolean = gate.isArmed()

    fun disableAccessibilityIfConnected(): Boolean {
        onDisableAccessibilityOverride?.let { return it() }
        val service = accessibilityService ?: return false
        service.disableSelfSafely()
        return true
    }

    fun registerPendingApproval(requestId: String): PendingApproval {
        val pending = PendingApproval()
        pendingApprovals[requestId] = pending
        return pending
    }

    /**
     * Resolves a waiting approval request. Returns `false` when the request is unknown
     * (for example after the request already timed out or was cancelled on disarm).
     */
    @JvmOverloads
    fun resolveApproval(requestId: String, approved: Boolean, grantSession: Boolean = false): Boolean {
        val pending = pendingApprovals[requestId] ?: return false
        pending.approved = approved
        pending.grantSession = approved && grantSession
        pending.latch.countDown()
        return true
    }

    fun removePendingApproval(requestId: String) {
        pendingApprovals.remove(requestId)
    }

    fun cancelAllPendingApprovals() {
        val snapshot = pendingApprovals.values.toList()
        pendingApprovals.clear()
        for (pending in snapshot) {
            pending.cancelled = true
            pending.approved = false
            pending.grantSession = false
            pending.latch.countDown()
        }
    }

    fun hasPendingApprovals(): Boolean = pendingApprovals.isNotEmpty()
}
