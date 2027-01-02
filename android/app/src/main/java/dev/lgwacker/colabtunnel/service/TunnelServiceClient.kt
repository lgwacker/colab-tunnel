package dev.lgwacker.colabtunnel.service

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.RemoteException
import android.util.Log
import dev.lgwacker.colabtunnel.model.DeviceControlUiState
import dev.lgwacker.colabtunnel.model.QuotasSnapshot
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.security.AppPrefs
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * UI-process client for [TunnelForegroundService] (`:tunnel` process).
 *
 * Communication uses [Messenger] + [Bundle] primitives/strings only (R8-safe,
 * no AIDL). Binding uses flag `0` (never `BIND_AUTO_CREATE`) so opening the UI
 * while the service is stopped never spawns the `:tunnel` process.
 */
class TunnelServiceClient(context: Context) {

    private val appContext: Context = context.applicationContext ?: context
    private val appPrefs = AppPrefs(appContext)
    private val bindGuard = Any()
    private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }

    private val _statusFlow = MutableStateFlow(TunnelStatus())
    val statusFlow: StateFlow<TunnelStatus> = _statusFlow.asStateFlow()

    private val _isRunningFlow = MutableStateFlow(false)
    val isRunningFlow: StateFlow<Boolean> = _isRunningFlow.asStateFlow()

    private val _quotasFlow = MutableStateFlow(QuotasUiState())
    val quotasFlow: StateFlow<QuotasUiState> = _quotasFlow.asStateFlow()

    private val _deviceControlFlow = MutableStateFlow(DeviceControlUiState())
    val deviceControlFlow: StateFlow<DeviceControlUiState> = _deviceControlFlow.asStateFlow()

    @Volatile
    private var serviceMessenger: Messenger? = null

    @Volatile
    private var bound: Boolean = false

    private var bindDesired: Boolean = false
    private var retryRunnable: Runnable? = null
    private var retryAttempt: Int = 0

    private val clientMessenger: Messenger by lazy { Messenger(IncomingHandler()) }

    private inner class IncomingHandler : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            when (msg.what) {
                TunnelIpc.MSG_STATUS_UPDATE -> {
                    val raw = msg.data?.getString(TunnelIpc.KEY_STATUS_JSON) ?: return
                    _statusFlow.value = TunnelStatus.fromJson(raw)
                }
                TunnelIpc.MSG_QUOTAS_UPDATE -> {
                    val data = msg.data ?: return
                    applyQuotasUpdate(data)
                }
                TunnelIpc.MSG_DEVICE_CONTROL_UPDATE -> {
                    val raw = msg.data?.getString(TunnelIpc.KEY_DEVICE_CONTROL_JSON)
                    _deviceControlFlow.value = DeviceControlUiState.fromJson(raw)
                }
                TunnelIpc.MSG_RUNNING_UPDATE -> {
                    val data = msg.data ?: return
                    val running = data.getBoolean(TunnelIpc.KEY_IS_RUNNING, false)
                    _isRunningFlow.value = running
                    if (!running) {
                        _deviceControlFlow.update {
                            it.copy(
                                armed = false,
                                remainingSeconds = 0,
                                expiresElapsedMs = 0L,
                                accessibilityConnected = false,
                            )
                        }
                        synchronized(bindGuard) {
                            if (!bindDesired) {
                                releaseBindingLocked()
                            }
                        }
                    }
                }
                else -> super.handleMessage(msg)
            }
        }
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            synchronized(bindGuard) {
                retryAttempt = 0
                if (!bindDesired) {
                    releaseBindingLocked()
                    return
                }
                val messenger = service?.let { Messenger(it) }
                if (messenger == null) {
                    serviceMessenger = null
                    _isRunningFlow.value = false
                    return
                }
                serviceMessenger = messenger
                cancelRetryLocked()
                sendRegisterLocked(messenger)
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            synchronized(bindGuard) {
                serviceMessenger = null
                _isRunningFlow.value = false
            }
        }

        override fun onBindingDied(name: ComponentName?) {
            synchronized(bindGuard) {
                serviceMessenger = null
                _isRunningFlow.value = false
                releaseBindingLocked()
                retryAttempt = 0
                if (bindDesired) {
                    bindInternalLocked()
                    scheduleRetryLocked()
                }
            }
        }

        override fun onNullBinding(name: ComponentName?) {
            synchronized(bindGuard) {
                serviceMessenger = null
                _isRunningFlow.value = false
                releaseBindingLocked()
            }
        }
    }

    fun bind() {
        synchronized(bindGuard) {
            bindDesired = true
            retryAttempt = 0
            if (serviceMessenger != null || bound) return
            cancelRetryLocked()
            bindInternalLocked()
        }
    }

    fun unbind() {
        synchronized(bindGuard) {
            bindDesired = false
            retryAttempt = 0
            cancelRetryLocked()
            releaseBindingLocked()
        }
        _isRunningFlow.value = false
        _deviceControlFlow.update {
            it.copy(
                armed = false,
                remainingSeconds = 0,
                expiresElapsedMs = 0L,
                accessibilityConnected = false,
            )
        }
    }

    fun startStandby() {
        appPrefs.setExplicitlyStoppedAsync(false)
        TunnelForegroundService.startStandby(appContext)
        rebindIfStarted()
    }

    fun wake() {
        appPrefs.setExplicitlyStoppedAsync(false)
        TunnelForegroundService.wake(appContext)
        rebindIfStarted()
    }

    fun sleep() {
        TunnelForegroundService.sleep(appContext)
    }

    fun reconnect() {
        appPrefs.setExplicitlyStoppedAsync(false)
        TunnelForegroundService.reconnect(appContext)
        rebindIfStarted()
    }

    fun startOrReload() {
        appPrefs.setExplicitlyStoppedAsync(false)
        TunnelForegroundService.startOrReload(appContext)
        rebindIfStarted()
    }

    fun stop() {
        appPrefs.setExplicitlyStoppedAsync(true)
        synchronized(bindGuard) {
            bindDesired = false
            cancelRetryLocked()
        }
        val messenger = serviceMessenger
        if (messenger != null) {
            try {
                messenger.send(Message.obtain(null, TunnelIpc.MSG_STOP_SERVICE))
            } catch (_: RemoteException) {
                TunnelForegroundService.stop(appContext, isKnownRunning = true)
            }
        } else {
            TunnelForegroundService.stop(appContext, isKnownRunning = false)
        }
    }

    fun refreshQuotas(): Boolean {
        val messenger = serviceMessenger ?: return false
        if (!_isRunningFlow.value) return false
        return try {
            messenger.send(Message.obtain(null, TunnelIpc.MSG_REQUEST_REFRESH_QUOTAS))
            true
        } catch (_: RemoteException) {
            serviceMessenger = null
            _isRunningFlow.value = false
            false
        }
    }

    fun syncScreenState() {
        val messenger = serviceMessenger ?: return
        if (!_isRunningFlow.value) return
        try {
            messenger.send(Message.obtain(null, TunnelIpc.MSG_SYNC_SCREEN_STATE))
        } catch (_: RemoteException) {
            serviceMessenger = null
            _isRunningFlow.value = false
        }
    }

    fun armDeviceControl(ttlMinutes: Int? = null) {
        appPrefs.setExplicitlyStoppedAsync(false)
        val messenger = serviceMessenger
        val sentViaIpc = if (messenger != null && _isRunningFlow.value) {
            try {
                val data = Bundle().apply {
                    if (ttlMinutes != null) {
                        putInt(TunnelIpc.KEY_ARM_TTL_MINUTES, ttlMinutes)
                    }
                }
                messenger.send(
                    Message.obtain(null, TunnelIpc.MSG_ARM_DEVICE_CONTROL).apply {
                        this.data = data
                    },
                )
                true
            } catch (_: RemoteException) {
                serviceMessenger = null
                _isRunningFlow.value = false
                false
            }
        } else {
            false
        }
        if (!sentViaIpc) {
            TunnelForegroundService.armDeviceControl(appContext, ttlMinutes)
        }
        rebindIfStarted()
    }

    fun disarmDeviceControl() {
        val wasRunning = _isRunningFlow.value
        val messenger = serviceMessenger
        val sentViaIpc = if (messenger != null && wasRunning) {
            try {
                messenger.send(Message.obtain(null, TunnelIpc.MSG_DISARM_DEVICE_CONTROL))
                true
            } catch (_: RemoteException) {
                serviceMessenger = null
                _isRunningFlow.value = false
                false
            }
        } else {
            false
        }
        if (!sentViaIpc && wasRunning) {
            TunnelForegroundService.disarmDeviceControl(appContext)
        }
    }

    fun disableAccessibility() {
        val wasRunning = _isRunningFlow.value
        val messenger = serviceMessenger
        val sentViaIpc = if (messenger != null && wasRunning) {
            try {
                messenger.send(Message.obtain(null, TunnelIpc.MSG_DISABLE_ACCESSIBILITY))
                true
            } catch (_: RemoteException) {
                serviceMessenger = null
                _isRunningFlow.value = false
                false
            }
        } else {
            false
        }
        if (!sentViaIpc) {
            TunnelForegroundService.disableAccessibility(appContext)
        }
    }

    fun syncDeviceControlPrefs() {
        val wasRunning = _isRunningFlow.value
        val messenger = serviceMessenger
        val sentViaIpc = if (messenger != null && wasRunning) {
            try {
                messenger.send(Message.obtain(null, TunnelIpc.MSG_SYNC_DEVICE_CONTROL_PREFS))
                true
            } catch (_: RemoteException) {
                serviceMessenger = null
                _isRunningFlow.value = false
                false
            }
        } else {
            false
        }
        if (!sentViaIpc && wasRunning) {
            TunnelForegroundService.syncDeviceControlPrefs(appContext)
        }
    }

    fun setOfflineStatus(status: TunnelStatus) {
        if (!_isRunningFlow.value) {
            _statusFlow.value = status
        }
    }

    fun updateOfflineQuotas(transform: (QuotasUiState) -> QuotasUiState) {
        _quotasFlow.update(transform)
    }

    fun resetOnVaultWiped() {
        _statusFlow.value = TunnelStatus()
        _quotasFlow.value = QuotasUiState()
        _deviceControlFlow.value = DeviceControlUiState()
    }

    // ---------------------------------------------------------------------
    // Internal binding helpers
    // ---------------------------------------------------------------------

    private fun applyQuotasUpdate(data: Bundle) {
        val raw = data.getString(TunnelIpc.KEY_QUOTAS_JSON)
        val loading = data.getBoolean(TunnelIpc.KEY_QUOTAS_LOADING, false)
        val error = data.getString(TunnelIpc.KEY_QUOTAS_ERROR)
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        val snapshot = QuotasSnapshot.fromJson(raw)
        _quotasFlow.update { current ->
            QuotasUiState(
                snapshot = snapshot ?: current.snapshot,
                isLoading = loading,
                errorMessage = error,
            )
        }
    }

    private fun rebindIfStarted() {
        synchronized(bindGuard) {
            bindDesired = true
            retryAttempt = 0
            if (serviceMessenger != null) return
            cancelRetryLocked()
            if (bound) releaseBindingLocked()
            bindInternalLocked()
            scheduleRetryLocked()
        }
    }

    private fun bindInternalLocked(): Boolean {
        if (bound) return true
        val intent = Intent(appContext, TunnelForegroundService::class.java)
        val result = try {
            // Flag 0 (never BIND_AUTO_CREATE): only connect to an already-running service.
            appContext.bindService(intent, connection, 0)
        } catch (e: SecurityException) {
            Log.w(TAG, "Sem permissão para vincular ao serviço do túnel", e)
            false
        } catch (e: IllegalArgumentException) {
            Log.w(TAG, "Vínculo inválido com o serviço do túnel", e)
            false
        }
        bound = result
        return result
    }

    private fun releaseBindingLocked() {
        val messenger = serviceMessenger
        serviceMessenger = null
        if (messenger != null) {
            try {
                val msg = Message.obtain(null, TunnelIpc.MSG_UNREGISTER_CLIENT).apply {
                    replyTo = clientMessenger
                }
                messenger.send(msg)
            } catch (_: RemoteException) {
                // Serviço já encerrado.
            }
        }
        if (bound) {
            bound = false
            try {
                appContext.unbindService(connection)
            } catch (e: IllegalArgumentException) {
                Log.w(TAG, "unbindService: vínculo já não existia", e)
            }
        }
    }

    private fun sendRegisterLocked(messenger: Messenger) {
        val msg = Message.obtain(null, TunnelIpc.MSG_REGISTER_CLIENT).apply {
            replyTo = clientMessenger
        }
        try {
            messenger.send(msg)
        } catch (e: RemoteException) {
            Log.w(TAG, "Falha ao registrar cliente no serviço do túnel", e)
            serviceMessenger = null
            _isRunningFlow.value = false
        }
    }

    private fun cancelRetryLocked() {
        val pending = retryRunnable ?: return
        retryRunnable = null
        mainHandler.removeCallbacks(pending)
    }

    private fun scheduleRetryLocked() {
        cancelRetryLocked()
        if (retryAttempt >= REBIND_BACKOFF_DELAYS_MS.size) return
        val delayMs = REBIND_BACKOFF_DELAYS_MS[retryAttempt]
        retryAttempt += 1
        val retry = object : Runnable {
            override fun run() {
                synchronized(bindGuard) {
                    if (retryRunnable !== this) return
                    retryRunnable = null
                    if (!bindDesired || serviceMessenger != null) return
                    if (bound) releaseBindingLocked()
                    bindInternalLocked()
                    if (bindDesired && serviceMessenger == null) {
                        scheduleRetryLocked()
                    }
                }
            }
        }
        retryRunnable = retry
        mainHandler.postDelayed(retry, delayMs)
    }

    companion object {
        private const val TAG = "TunnelServiceClient"
        private val REBIND_BACKOFF_DELAYS_MS = longArrayOf(250L, 500L, 1_000L, 2_000L, 2_000L)
    }
}
