package dev.lgwacker.colabtunnel.service

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.PowerManager
import android.os.RemoteException
import android.os.SystemClock
import android.provider.Settings
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import dev.lgwacker.colabtunnel.MainActivity
import dev.lgwacker.colabtunnel.R
import dev.lgwacker.colabtunnel.devicecontrol.AuditLogStore
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlApprovalHost
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlBridge
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlRouter
import dev.lgwacker.colabtunnel.devicecontrol.DeviceControlRuntimeMarker
import dev.lgwacker.colabtunnel.model.DeviceControlUiState
import dev.lgwacker.colabtunnel.model.QuotasSnapshot
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.mobile.Engine
import dev.lgwacker.colabtunnel.mobile.Mobile
import dev.lgwacker.colabtunnel.mobile.StatusListener
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.AppPrefsSnapshot
import dev.lgwacker.colabtunnel.security.Vault
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONObject
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicInteger

/**
 * Foreground service hosting the Go tunnel [Engine] in the `:tunnel` process.
 *
 * All blocking gomobile calls run on a dedicated single-threaded executor, never on
 * the main thread. The UI process observes state exclusively through [Messenger]
 * IPC ([TunnelIpc]); all state is instance-local to this service.
 *
 * The wake lock is held only while [TunnelIpc.shouldHoldWakeLock] is true
 * (CONNECTING, RECONNECTING, or CONNECTED with the screen off) with a re-armed
 * 30-minute timeout, and released immediately otherwise.
 */
class TunnelForegroundService : Service(), DeviceControlApprovalHost {

    private lateinit var vault: Vault
    private lateinit var appPrefs: AppPrefs
    private lateinit var deviceControlRuntimeMarker: DeviceControlRuntimeMarker
    private lateinit var auditLogStore: AuditLogStore
    private lateinit var deviceControlRouter: DeviceControlRouter

    private val engineExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "colab-tunnel-engine").apply { isDaemon = false }
    }
    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "colab-tunnel-io").apply { isDaemon = false }
    }
    private val mainHandler = Handler(Looper.getMainLooper())
    private val stopGeneration = AtomicInteger(0)
    private val wakeLockGuard = Any()
    private val networkStateGuard = Any()
    private val notifGuard = Any()

    // Instance-local state (never shared statically across processes).
    private val statusFlow: MutableStateFlow<TunnelStatus> = MutableStateFlow(TunnelStatus())
    private val quotasFlow: MutableStateFlow<QuotasUiState> = MutableStateFlow(QuotasUiState())
    private val isRunningFlow: MutableStateFlow<Boolean> = MutableStateFlow(false)

    @Volatile
    private var lastStatusJson: String = ""

    @Volatile
    private var quotasJson: String = ""

    @Volatile
    private var lastNotifKey: String? = null

    @Volatile
    private var uiObserverAttached: Boolean = false

    // Main-thread confined set of registered UI clients.
    private val clients = LinkedHashSet<Messenger>()

    private var hasObservedInitialNetwork: Boolean = false
    private var activeNetworkHandle: Long = NO_NETWORK_HANDLE
    private var activeTransportSignature: Int = NO_TRANSPORT_SIGNATURE
    private var activeNetworkValidated: Boolean = false
    private var pendingNetworkNotifyRunnable: Runnable? = null

    private val powerManager: PowerManager by lazy {
        getSystemService(Context.POWER_SERVICE) as PowerManager
    }
    private val notificationManager: NotificationManager by lazy {
        getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    }
    private val connectivityManager: ConnectivityManager by lazy {
        getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    }

    @Volatile
    private var engine: Engine? = null

    @Volatile
    private var destroyed = false

    @Volatile
    private var stopping = false

    private var wakeLock: PowerManager.WakeLock? = null
    private var wakeLockAcquiredAtElapsedMs: Long = 0L
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var screenReceiverRegistered = false

    @Volatile
    private var cachedBootCount: Int? = null

    @Volatile
    private var foregroundStarted = false

    @Volatile
    private var engineRequested = false

    @Volatile
    private var deviceControlPrefsCache: AppPrefsSnapshot = AppPrefsSnapshot()

    @Volatile
    private var sessionArmedInService: Boolean = false

    private val approvalNotificationIds = ConcurrentHashMap<String, Int>()
    private val nextApprovalNotificationId = AtomicInteger(APPROVAL_NOTIFICATION_ID_BASE)

    private val deviceControlExpiryRunnable = object : Runnable {
        override fun run() {
            if (destroyed) return
            if (!DeviceControlBridge.isArmed()) {
                disarmDeviceControlInternal("expired")
                return
            }
            val remaining = DeviceControlBridge.gate.remainingSeconds()
            if (remaining <= 0) {
                disarmDeviceControlInternal("expired")
            } else {
                scheduleDeviceControlExpiry(remaining)
            }
        }
    }

    private val serviceMessenger: Messenger by lazy { Messenger(ServiceMessageHandler()) }

    private inner class ServiceMessageHandler : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            if (destroyed) return
            when (msg.what) {
                TunnelIpc.MSG_REGISTER_CLIENT -> handleRegisterClient(msg.replyTo)
                TunnelIpc.MSG_UNREGISTER_CLIENT -> handleUnregisterClient(msg.replyTo)
                TunnelIpc.MSG_REQUEST_REFRESH_QUOTAS -> submitRefreshQuotas()
                TunnelIpc.MSG_SYNC_SCREEN_STATE -> submitSyncScreenState()
                TunnelIpc.MSG_STOP_SERVICE -> {
                    appPrefs.setExplicitlyStoppedAsync(true)
                    submitStop()
                }
                TunnelIpc.MSG_ARM_DEVICE_CONTROL -> {
                    val ttl = msg.data?.getInt(TunnelIpc.KEY_ARM_TTL_MINUTES, -1) ?: -1
                    handleArmDeviceControl(if (ttl > 0) ttl else null)
                }
                TunnelIpc.MSG_DISARM_DEVICE_CONTROL -> disarmDeviceControlInternal("ipc_disarm")
                TunnelIpc.MSG_APPROVE_TIER2 -> {
                    val requestId = msg.data?.getString(TunnelIpc.KEY_APPROVAL_REQUEST_ID).orEmpty()
                    val grantSession = msg.data?.getBoolean(EXTRA_APPROVAL_GRANT_SESSION, false) ?: false
                    handleApprovalAction(requestId, approved = true, grantSession = grantSession)
                }
                TunnelIpc.MSG_DENY_TIER2 -> {
                    val requestId = msg.data?.getString(TunnelIpc.KEY_APPROVAL_REQUEST_ID).orEmpty()
                    handleApprovalAction(requestId, approved = false)
                }
                TunnelIpc.MSG_SYNC_DEVICE_CONTROL_PREFS -> handleSyncDeviceControlPrefs()
                TunnelIpc.MSG_DISABLE_ACCESSIBILITY -> {
                    DeviceControlBridge.disableAccessibilityIfConnected()
                    pushDeviceControlStateToClients()
                }
                else -> super.handleMessage(msg)
            }
        }
    }

    private val statusListener = object : StatusListener {
        override fun onStatusChanged(statusJSON: String) {
            if (destroyed) return
            applyStatus(TunnelStatus.fromJson(statusJSON), statusJSON)
        }
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_ON -> submitScreenState(true)
                Intent.ACTION_SCREEN_OFF -> {
                    if (DeviceControlBridge.isArmed() && DeviceControlBridge.gate.shouldDisarmOnLock()) {
                        disarmDeviceControlInternal("screen_off")
                    }
                    submitScreenState(false)
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        vault = Vault(applicationContext)
        appPrefs = AppPrefs(applicationContext)
        deviceControlRuntimeMarker = DeviceControlRuntimeMarker(applicationContext)
        auditLogStore = AuditLogStore(applicationContext)
        deviceControlRouter = DeviceControlRouter(
            applicationContext,
            this,
            appPrefs = appPrefs,
            auditLog = auditLogStore,
        )
        deviceControlPrefsCache = try {
            appPrefs.read()
        } catch (_: Throwable) {
            AppPrefsSnapshot()
        }
        // A fresh service process always starts disarmed; clear any stale marker from a prior kill.
        writeRuntimeMarker(armed = false, expiresElapsedMs = 0L)
        requestTileListeningState()
        createNotificationChannel()

        val lock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKE_LOCK_TAG)
        lock.setReferenceCounted(false)
        wakeLock = lock

        val initial = TunnelStatus(state = TunnelState.STANDBY, detail = "Iniciando serviço...")
        statusFlow.value = initial
        lastStatusJson = statusToJson(initial)
        isRunningFlow.value = true

        DeviceControlBridge.onAccessibilityConnectionChanged = { _ ->
            runOnMain { pushDeviceControlStateToClients() }
        }

        registerNetworkCallback()
        registerScreenReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (destroyed) return START_NOT_STICKY
        if (intent == null) {
            // Reinício automático pelo sistema após kill (START_STICKY sem intent).
            if (!vault.hasConfig() || appPrefs.isExplicitlyStopped()) {
                stopSelf()
                return START_NOT_STICKY
            }
            if (!ensureForeground(statusFlow.value)) return START_NOT_STICKY
            submitStartStandby()
            return START_STICKY
        }
        if (!ensureForeground(statusFlow.value)) return START_NOT_STICKY
        return when (val action = intent.action) {
            ACTION_STOP -> {
                appPrefs.setExplicitlyStoppedAsync(true)
                submitStop()
                START_NOT_STICKY
            }
            ACTION_SLEEP, ACTION_REFRESH_QUOTAS, ACTION_SYNC_SCREEN_STATE -> {
                when (action) {
                    ACTION_SLEEP -> submitSleep()
                    ACTION_REFRESH_QUOTAS -> submitRefreshQuotas()
                    else -> submitSyncScreenState()
                }
                if (appPrefs.isExplicitlyStopped()) START_NOT_STICKY else START_STICKY
            }
            ACTION_START_STANDBY, ACTION_WAKE, ACTION_RECONNECT, ACTION_RELOAD_CONFIG, "" -> {
                appPrefs.setExplicitlyStoppedAsync(false)
                // Uma nova solicitação explícita do usuário cancela um agendamento de parada ainda pendente.
                if (stopping) {
                    stopping = false
                    stopGeneration.incrementAndGet()
                }
                when (action) {
                    ACTION_WAKE -> submitWake()
                    ACTION_RECONNECT -> submitReconnect()
                    ACTION_RELOAD_CONFIG -> submitReloadConfig()
                    else -> submitStartStandby()
                }
                START_STICKY
            }
            ACTION_ARM_DEVICE_CONTROL -> {
                appPrefs.setExplicitlyStoppedAsync(false)
                if (stopping) {
                    stopping = false
                    stopGeneration.incrementAndGet()
                }
                val ttl = intent.getIntExtra(EXTRA_ARM_TTL_MINUTES, -1)
                handleArmDeviceControl(if (ttl > 0) ttl else null)
                stopServiceIfFresh()
                if (engineRequested && !appPrefs.isExplicitlyStopped()) START_STICKY else START_NOT_STICKY
            }
            ACTION_DISARM_DEVICE_CONTROL -> {
                disarmDeviceControlInternal("user_action")
                stopServiceIfFresh()
                if (engineRequested && !appPrefs.isExplicitlyStopped()) START_STICKY else START_NOT_STICKY
            }
            ACTION_APPROVE_TIER2, ACTION_APPROVE_TIER2_SESSION, ACTION_DENY_TIER2 -> {
                val requestId = intent.getStringExtra(EXTRA_APPROVAL_REQUEST_ID).orEmpty()
                val approved = action == ACTION_APPROVE_TIER2 || action == ACTION_APPROVE_TIER2_SESSION
                val grantSession = action == ACTION_APPROVE_TIER2_SESSION
                handleApprovalAction(requestId, approved = approved, grantSession = grantSession)
                stopServiceIfFresh()
                if (engineRequested && !appPrefs.isExplicitlyStopped()) START_STICKY else START_NOT_STICKY
            }
            ACTION_SYNC_DEVICE_CONTROL_PREFS -> {
                handleSyncDeviceControlPrefs()
                stopServiceIfFresh()
                if (engineRequested && !appPrefs.isExplicitlyStopped()) START_STICKY else START_NOT_STICKY
            }
            ACTION_DISABLE_ACCESSIBILITY -> {
                DeviceControlBridge.disableAccessibilityIfConnected()
                pushDeviceControlStateToClients()
                stopServiceIfFresh()
                if (engineRequested && !appPrefs.isExplicitlyStopped()) START_STICKY else START_NOT_STICKY
            }
            else -> {
                Log.w(TAG, "Ação desconhecida: $action")
                if (appPrefs.isExplicitlyStopped()) START_NOT_STICKY else START_STICKY
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder = serviceMessenger.binder

    override fun onUnbind(intent: Intent?): Boolean {
        clients.clear()
        setUiObserverAttached(false)
        return false
    }

    override fun onDestroy() {
        destroyed = true
        stopping = true
        DeviceControlBridge.onAccessibilityConnectionChanged = null
        disarmDeviceControlInternal(
            reason = "service_destroy",
            updateEngine = false,
            broadcastState = false,
            writeMarker = true,
            notifyTile = false,
        )
        flushAuditLogOnIo()
        mainHandler.removeCallbacks(deviceControlExpiryRunnable)
        unregisterNetworkCallback()
        unregisterScreenReceiver()
        updateWakeLock(shouldHold = false)

        uiObserverAttached = false
        val currentEngine = engine
        engine = null
        engineExecutor.execute {
            if (currentEngine != null) {
                try {
                    currentEngine.setUIObserverAttached(false)
                    currentEngine.stop()
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao parar engine em onDestroy", t)
                }
            }
        }
        engineExecutor.shutdown()

        isRunningFlow.value = false
        quotasFlow.update { it.copy(isLoading = false) }
        if (statusFlow.value.state != TunnelState.STOPPED) {
            statusFlow.value = TunnelStatus(state = TunnelState.STOPPED)
        }
        lastStatusJson = statusToJson(statusFlow.value)
        // Avisa clientes ainda vinculados antes de encerrar o processo do serviço.
        broadcast(
            TunnelIpc.MSG_RUNNING_UPDATE,
            Bundle().apply { putBoolean(TunnelIpc.KEY_IS_RUNNING, false) },
        )
        broadcast(
            TunnelIpc.MSG_STATUS_UPDATE,
            Bundle().apply { putString(TunnelIpc.KEY_STATUS_JSON, lastStatusJson) },
        )
        broadcast(TunnelIpc.MSG_QUOTAS_UPDATE, buildQuotasBundle())
        clients.clear()
        // Nunca shutdownNow(): tarefas de I/O já enfileiradas (marcador/auditoria) terminam em ordem.
        ioExecutor.shutdown()
        super.onDestroy()
    }

    // ---------------------------------------------------------------------
    // Engine operations (always on the single-threaded executor)
    // ---------------------------------------------------------------------

    private fun ensureEngineStarted(): Engine {
        engine?.let { return it }
        val config = vault.loadConfigJson()
            ?: throw IllegalStateException("Configuração não encontrada no cofre seguro")
        val stateDir = File(filesDir, ENGINE_STATE_DIR_NAME).apply {
            if (!exists()) mkdirs()
        }
        val created = Mobile.newEngine(config, stateDir.absolutePath, statusListener)
        engine = created
        engineRequested = true
        try {
            created.setDeviceControlHandler(deviceControlRouter)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao registrar handler de controle remoto no engine", t)
        }
        try {
            created.setDeviceControlArmed(DeviceControlBridge.isArmed())
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao propagar estado de controle remoto ao engine", t)
        }
        // O cache de cotas vive no stateDir e é lido sem rede; mostra dados instantâneos ao reabrir.
        val cachedQuotas = try {
            created.getCachedQuotasJSON()
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao ler cotas em cache do engine", t)
            ""
        }
        if (cachedQuotas.isNotBlank()) {
            applyCachedQuotas(cachedQuotas)
        }
        try {
            created.setUIObserverAttached(uiObserverAttached)
            created.notifyScreenState(powerManager.isInteractive)
            created.startStandby()
            return created
        } catch (t: Throwable) {
            if (engine === created) {
                engine = null
            }
            try {
                created.stop()
            } catch (stopError: Throwable) {
                Log.w(TAG, "Falha ao liberar engine após erro de inicialização", stopError)
            }
            throw t
        }
    }

    private fun syncScreenState(eng: Engine) {
        try {
            eng.notifyScreenState(powerManager.isInteractive)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao sincronizar estado da tela", t)
        }
    }

    private fun submitSyncScreenState() {
        engineExecutor.execute {
            if (destroyed || stopping) return@execute
            // Sem engine ativo (ex.: serviço em espera/parada), não cria engine nem acorda o túnel.
            val eng = engine ?: return@execute
            syncScreenState(eng)
            syncStatusFromEngine(eng)
        }
    }

    private fun syncStatusFromEngine(eng: Engine) {
        try {
            val raw = eng.getStatusJSON()
            if (raw.isNotBlank()) {
                applyStatus(TunnelStatus.fromJson(raw), raw)
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao consultar status do engine", t)
        }
    }

    private fun submitStartStandby() {
        engineRequested = true
        engineExecutor.execute {
            if (destroyed || stopping) return@execute
            try {
                val eng = ensureEngineStarted()
                syncScreenState(eng)
                syncStatusFromEngine(eng)
            } catch (t: Throwable) {
                handleEngineError("Falha ao iniciar em espera", t)
            }
        }
    }

    private fun submitWake() {
        engineRequested = true
        engineExecutor.execute {
            if (destroyed || stopping) return@execute
            try {
                val eng = ensureEngineStarted()
                syncScreenState(eng)
                eng.wakeNow()
                syncStatusFromEngine(eng)
            } catch (t: Throwable) {
                handleEngineError("Falha ao conectar", t)
            }
        }
    }

    private fun submitSleep() {
        engineRequested = true
        engineExecutor.execute {
            if (destroyed || stopping) return@execute
            try {
                val eng = ensureEngineStarted()
                eng.sleepNow()
                syncStatusFromEngine(eng)
            } catch (t: Throwable) {
                handleEngineError("Falha ao colocar em espera", t)
            }
        }
    }

    private fun submitReconnect() {
        engineRequested = true
        engineExecutor.execute {
            if (destroyed || stopping) return@execute
            try {
                val eng = ensureEngineStarted()
                syncScreenState(eng)
                eng.sleepNow()
                eng.wakeNow()
                syncStatusFromEngine(eng)
            } catch (t: Throwable) {
                handleEngineError("Falha ao reconectar", t)
            }
        }
    }

    private fun applyCachedQuotas(raw: String) {
        if (raw.isBlank()) return
        val snapshot = QuotasSnapshot.fromJson(raw) ?: return
        var adopted = false
        quotasFlow.update { current ->
            if (current.snapshot == null) {
                adopted = true
                current.copy(snapshot = snapshot)
            } else {
                current
            }
        }
        if (adopted) {
            quotasJson = raw
            pushQuotasToClients()
        }
    }

    private fun submitRefreshQuotas() {
        engineRequested = true
        quotasFlow.update { it.copy(isLoading = true, errorMessage = null) }
        pushQuotasToClients()
        engineExecutor.execute {
            if (destroyed || stopping) {
                quotasFlow.update { it.copy(isLoading = false) }
                pushQuotasToClients()
                return@execute
            }
            try {
                val eng = ensureEngineStarted()
                syncScreenState(eng)
                val raw = eng.fetchQuotasJSON()
                if (raw.isBlank()) {
                    quotasFlow.update { it.copy(isLoading = false, errorMessage = null) }
                    pushQuotasToClients()
                    return@execute
                }
                val snapshot = QuotasSnapshot.fromJson(raw)
                if (snapshot == null) {
                    quotasFlow.update {
                        it.copy(
                            isLoading = false,
                            errorMessage = "Não foi possível interpretar as cotas recebidas.",
                        )
                    }
                } else {
                    quotasJson = raw
                    quotasFlow.value = QuotasUiState(
                        snapshot = snapshot,
                        isLoading = false,
                        errorMessage = null,
                    )
                }
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao buscar cotas atualizadas", t)
                quotasFlow.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = t.message?.trim()?.takeIf { message -> message.isNotEmpty() }
                            ?: "Não foi possível atualizar as cotas.",
                    )
                }
            }
            pushQuotasToClients()
        }
    }

    private fun submitReloadConfig() {
        engineRequested = true
        engineExecutor.execute {
            if (destroyed || stopping) return@execute
            val previous = engine
            engine = null
            if (previous != null) {
                try {
                    previous.stop()
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao parar engine anterior durante recarga", t)
                }
            }
            try {
                val eng = ensureEngineStarted()
                syncStatusFromEngine(eng)
            } catch (t: Throwable) {
                handleEngineError("Falha ao recarregar configuração", t)
            }
        }
    }

    private fun submitStop() {
        disarmDeviceControlInternal("stop")
        stopping = true
        val token = stopGeneration.incrementAndGet()
        quotasFlow.update { it.copy(isLoading = false) }
        pushQuotasToClients()
        engineExecutor.execute {
            val eng = engine
            engine = null
            if (eng != null) {
                try {
                    eng.stop()
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao parar engine", t)
                }
            }
            mainHandler.post {
                if (!destroyed && stopGeneration.get() == token) {
                    shutdownService()
                }
            }
        }
    }

    private fun submitScreenState(screenOn: Boolean) {
        engineExecutor.execute {
            if (destroyed || stopping) return@execute
            val eng = engine ?: return@execute
            try {
                eng.notifyScreenState(screenOn)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao notificar estado da tela", t)
            }
        }
    }

    // ---------------------------------------------------------------------
    // IPC with the UI process
    // ---------------------------------------------------------------------

    private fun handleRegisterClient(replyTo: Messenger?) {
        if (replyTo == null) return
        clients.add(replyTo)
        setUiObserverAttached(true)
        val runningData = Bundle().apply {
            putBoolean(TunnelIpc.KEY_IS_RUNNING, isRunningFlow.value)
        }
        if (!sendToClient(replyTo, TunnelIpc.MSG_RUNNING_UPDATE, runningData)) return
        sendToClient(
            replyTo,
            TunnelIpc.MSG_STATUS_UPDATE,
            Bundle().apply { putString(TunnelIpc.KEY_STATUS_JSON, lastStatusJson) },
        )
        sendToClient(replyTo, TunnelIpc.MSG_QUOTAS_UPDATE, buildQuotasBundle())
        sendToClient(
            replyTo,
            TunnelIpc.MSG_DEVICE_CONTROL_UPDATE,
            Bundle().apply {
                putString(TunnelIpc.KEY_DEVICE_CONTROL_JSON, buildDeviceControlUiState().toJson())
            },
        )
    }

    private fun handleUnregisterClient(replyTo: Messenger?) {
        if (replyTo == null) return
        val removed = clients.remove(replyTo)
        if (removed && clients.isEmpty()) {
            setUiObserverAttached(false)
        }
    }

    private fun sendToClient(client: Messenger, what: Int, data: Bundle): Boolean {
        return try {
            client.send(Message.obtain(null, what).apply { this.data = data })
            true
        } catch (e: RemoteException) {
            Log.w(TAG, "Falha ao enviar mensagem IPC ao cliente; removendo", e)
            clients.remove(client)
            if (clients.isEmpty()) {
                setUiObserverAttached(false)
            }
            false
        }
    }

    private fun broadcast(what: Int, data: Bundle) {
        if (clients.isEmpty()) return
        var removedAny = false
        val iterator = clients.iterator()
        while (iterator.hasNext()) {
            val client = iterator.next()
            try {
                client.send(Message.obtain(null, what).apply { this.data = data })
            } catch (e: RemoteException) {
                Log.w(TAG, "Falha ao enviar atualização IPC; removendo cliente", e)
                iterator.remove()
                removedAny = true
            }
        }
        if (removedAny && clients.isEmpty()) {
            setUiObserverAttached(false)
        }
    }

    private fun setUiObserverAttached(attached: Boolean) {
        uiObserverAttached = attached
        try {
            engineExecutor.execute {
                try {
                    engine?.setUIObserverAttached(attached)
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao propagar observer de UI ao engine", t)
                }
            }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "Executor do engine já encerrado ao propagar observer de UI", e)
        }
    }

    private fun buildQuotasBundle(): Bundle {
        val state = quotasFlow.value
        return Bundle().apply {
            putString(TunnelIpc.KEY_QUOTAS_JSON, quotasJson)
            putBoolean(TunnelIpc.KEY_QUOTAS_LOADING, state.isLoading)
            putString(TunnelIpc.KEY_QUOTAS_ERROR, state.errorMessage ?: "")
        }
    }

    private fun pushStatusToClients(rawJson: String) {
        if (!uiObserverAttached) return
        val data = Bundle().apply { putString(TunnelIpc.KEY_STATUS_JSON, rawJson) }
        runOnMain { broadcast(TunnelIpc.MSG_STATUS_UPDATE, data) }
    }

    private fun pushQuotasToClients() {
        runOnMain { broadcast(TunnelIpc.MSG_QUOTAS_UPDATE, buildQuotasBundle()) }
    }

    private fun runOnMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            block()
        } else {
            mainHandler.post(block)
        }
    }

    // ---------------------------------------------------------------------
    // Status, notification, wake lock, lifecycle
    // ---------------------------------------------------------------------

    private fun applyStatus(status: TunnelStatus, rawJson: String) {
        if (destroyed) return
        val bridgeArmed = DeviceControlBridge.isArmed()
        if (sessionArmedInService && !bridgeArmed) {
            runOnMain {
                if (sessionArmedInService && !DeviceControlBridge.isArmed()) {
                    disarmDeviceControlInternal("expired")
                }
            }
        }
        val synced = if (status.deviceControlArmed == bridgeArmed) {
            status
        } else {
            status.copy(deviceControlArmed = bridgeArmed)
        }
        val effectiveJson = if (synced === status) rawJson else statusToJson(synced)
        if (effectiveJson == lastStatusJson && statusFlow.value == synced) {
            return
        }
        statusFlow.value = synced
        lastStatusJson = effectiveJson
        updateWakeLock(shouldHold = TunnelIpc.shouldHoldWakeLock(synced))
        notifyStatusIfChanged(synced)
        pushStatusToClients(effectiveJson)
    }

    private fun notifyStatusIfChanged(status: TunnelStatus) {
        if (!foregroundStarted || !canPostNotifications()) return
        val title = getString(R.string.app_name)
        val key = TunnelIpc.computeNotificationKey(title, status, ongoing = true)
        synchronized(notifGuard) {
            if (key == lastNotifKey) return
            lastNotifKey = key
        }
        try {
            notificationManager.notify(NOTIFICATION_ID, buildNotification(status, title))
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao atualizar notificação do túnel", t)
            synchronized(notifGuard) {
                if (lastNotifKey == key) {
                    lastNotifKey = null
                }
            }
        }
    }

    private fun canPostNotifications(): Boolean =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED

    private fun handleEngineError(detail: String, error: Throwable) {
        Log.e(TAG, detail, error)
        val message = error.message?.takeIf { it.isNotBlank() } ?: error.javaClass.simpleName
        val failed = statusFlow.value.copy(
            state = TunnelState.ERROR,
            detail = detail,
            lastError = message,
        )
        applyStatus(failed, statusToJson(failed))
    }

    private fun ensureForeground(status: TunnelStatus): Boolean {
        return try {
            val title = getString(R.string.app_name)
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildNotification(status, title),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
            foregroundStarted = true
            val key = TunnelIpc.computeNotificationKey(title, status, ongoing = true)
            synchronized(notifGuard) {
                lastNotifKey = key
            }
            val latest = statusFlow.value
            if (latest != status) {
                notifyStatusIfChanged(latest)
            }
            true
        } catch (t: Throwable) {
            Log.e(TAG, "Falha ao entrar em primeiro plano", t)
            stopSelf()
            false
        }
    }

    private fun shutdownService() {
        if (destroyed) return
        stopping = true
        updateWakeLock(shouldHold = false)
        val stopped = TunnelStatus(state = TunnelState.STOPPED)
        statusFlow.value = stopped
        lastStatusJson = statusToJson(stopped)
        isRunningFlow.value = false
        quotasFlow.update { it.copy(isLoading = false) }
        // Garante que clientes vinculados recebam o estado final antes do stopSelf().
        broadcast(
            TunnelIpc.MSG_RUNNING_UPDATE,
            Bundle().apply { putBoolean(TunnelIpc.KEY_IS_RUNNING, false) },
        )
        broadcast(
            TunnelIpc.MSG_STATUS_UPDATE,
            Bundle().apply { putString(TunnelIpc.KEY_STATUS_JSON, lastStatusJson) },
        )
        broadcast(TunnelIpc.MSG_QUOTAS_UPDATE, buildQuotasBundle())
        if (foregroundStarted) {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            foregroundStarted = false
        }
        stopSelf()
    }

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            NOTIFICATION_CHANNEL_ID,
            getString(R.string.notification_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = getString(R.string.notification_channel_description)
            setSound(null, null)
            enableVibration(false)
            enableLights(false)
            setShowBadge(false)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        notificationManager.createNotificationChannel(channel)

        val approvalChannel = NotificationChannel(
            APPROVAL_NOTIFICATION_CHANNEL_ID,
            getString(R.string.approval_notification_channel_name),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = getString(R.string.approval_notification_channel_description)
            setShowBadge(true)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        notificationManager.createNotificationChannel(approvalChannel)

        val feedbackChannel = NotificationChannel(
            FEEDBACK_NOTIFICATION_CHANNEL_ID,
            getString(R.string.feedback_notification_channel_name),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = getString(R.string.feedback_notification_channel_description)
            enableVibration(true)
            vibrationPattern = longArrayOf(0L, 120L)
            setShowBadge(true)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        notificationManager.createNotificationChannel(feedbackChannel)
    }

    private fun buildNotification(
        status: TunnelStatus,
        title: String = getString(R.string.app_name),
    ): Notification {
        val text = TunnelIpc.computeNotificationText(status)
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tunnel_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(contentIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        if (status.deviceControlArmed) {
            val disarmIntent = Intent(this, TunnelForegroundService::class.java)
                .setAction(ACTION_DISARM_DEVICE_CONTROL)
            val disarmPendingIntent = PendingIntent.getForegroundService(
                this,
                REQUEST_CODE_DISARM_ACTION,
                disarmIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(0, "Parar controle", disarmPendingIntent)
        }
        return builder.build()
    }

    private fun updateWakeLock(shouldHold: Boolean) {
        val lock = wakeLock ?: return
        synchronized(wakeLockGuard) {
            try {
                val nowElapsedMs = SystemClock.elapsedRealtime()
                if (shouldHold) {
                    // Re-arma o timeout de 30 min no máximo a cada 15 min enquanto CONNECTING ou
                    // CONNECTED com tela apagada, evitando acquires redundantes a cada status.
                    val needsRenew = !lock.isHeld ||
                        nowElapsedMs - wakeLockAcquiredAtElapsedMs >= WAKE_LOCK_REARM_INTERVAL_MS
                    if (needsRenew) {
                        lock.acquire(WAKE_LOCK_TIMEOUT_MS)
                        wakeLockAcquiredAtElapsedMs = nowElapsedMs
                    }
                } else {
                    if (lock.isHeld) {
                        lock.release()
                    }
                    wakeLockAcquiredAtElapsedMs = 0L
                }
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao atualizar WakeLock", t)
            }
        }
    }

    private fun statusToJson(status: TunnelStatus): String {
        return try {
            val root = JSONObject()
            root.put("state", status.state.wireValue)
            root.put("detail", status.detail)
            root.put("session_name", status.sessionName)
            root.put("screen_on", status.screenOn)
            root.put("idle_timeout_seconds", status.idleTimeoutSeconds)
            root.put("idle_remaining_seconds", status.idleRemainingSeconds)
            root.put("reconnect_grace_seconds", status.reconnectGraceSeconds)
            root.put("reconnect_remaining_seconds", status.reconnectRemainingSeconds)
            root.put("active_connections", status.activeConnections)
            root.put("connected_since_unix", status.connectedSinceUnix)
            root.put("last_activity_unix", status.lastActivityUnix)
            root.put("last_sleep_unix", status.lastSleepUnix)
            val channels = JSONObject()
            for ((name, channel) in status.channels) {
                val item = JSONObject()
                item.put("port", channel.port)
                item.put("enabled", channel.enabled)
                item.put("active", channel.active)
                item.put("tx_bytes", channel.txBytes)
                item.put("rx_bytes", channel.rxBytes)
                channels.put(name, item)
            }
            root.put("channels", channels)
            root.put("last_error", status.lastError)
            root.put("device_control_armed", status.deviceControlArmed)
            root.toString()
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao serializar status sintético", t)
            "{\"state\":\"${status.state.wireValue}\",\"detail\":${JSONObject.quote(status.detail)},\"last_error\":${JSONObject.quote(status.lastError)}}"
        }
    }

    // ---------------------------------------------------------------------
    // Network and screen listeners
    // ---------------------------------------------------------------------

    private fun transportSignature(caps: NetworkCapabilities): Int {
        var signature = 0
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
            signature = signature or TRANSPORT_WIFI_BIT
        }
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
            signature = signature or TRANSPORT_CELLULAR_BIT
        }
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
            signature = signature or TRANSPORT_VPN_BIT
        }
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) {
            signature = signature or TRANSPORT_ETHERNET_BIT
        }
        return signature
    }

    private fun isNetworkValidated(caps: NetworkCapabilities?): Boolean =
        caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true

    private fun scheduleNetworkChangedNotify(delayMs: Long = NETWORK_STABILIZE_DELAY_MS) {
        synchronized(networkStateGuard) {
            pendingNetworkNotifyRunnable?.let { mainHandler.removeCallbacks(it) }
            val runnable = object : Runnable {
                override fun run() {
                    synchronized(networkStateGuard) {
                        if (pendingNetworkNotifyRunnable === this) {
                            pendingNetworkNotifyRunnable = null
                        }
                    }
                    if (destroyed || stopping) return
                    try {
                        engineExecutor.execute {
                            if (destroyed || stopping) return@execute
                            val eng = engine ?: return@execute
                            try {
                                eng.notifyNetworkChanged()
                            } catch (t: Throwable) {
                                Log.w(TAG, "Falha ao notificar mudança de rede", t)
                            }
                        }
                    } catch (e: RejectedExecutionException) {
                        Log.w(TAG, "Executor do engine já encerrado ao notificar mudança de rede", e)
                    }
                }
            }
            pendingNetworkNotifyRunnable = runnable
            mainHandler.postDelayed(runnable, delayMs)
        }
    }

    private fun submitNetworkLost() {
        synchronized(networkStateGuard) {
            pendingNetworkNotifyRunnable?.let { mainHandler.removeCallbacks(it) }
            pendingNetworkNotifyRunnable = null
        }
        if (destroyed || stopping) return
        try {
            engineExecutor.execute {
                if (destroyed || stopping) return@execute
                val eng = engine ?: return@execute
                try {
                    eng.notifyNetworkLost()
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao notificar perda de rede", t)
                }
            }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "Executor do engine já encerrado ao notificar perda de rede", e)
        }
    }

    private fun registerNetworkCallback() {
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                val caps = try {
                    connectivityManager.getNetworkCapabilities(network)
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao ler capacidades de rede em onAvailable", t)
                    null
                }
                val sig = caps?.let(::transportSignature) ?: NO_TRANSPORT_SIGNATURE
                val validated = isNetworkValidated(caps)
                var notifyDelayMs: Long? = null
                synchronized(networkStateGuard) {
                    if (!hasObservedInitialNetwork) {
                        hasObservedInitialNetwork = true
                        activeNetworkHandle = handle
                        activeTransportSignature = sig
                        activeNetworkValidated = validated
                    } else if (handle != activeNetworkHandle) {
                        activeNetworkHandle = handle
                        activeTransportSignature = sig
                        activeNetworkValidated = validated
                        notifyDelayMs = if (validated) {
                            NETWORK_VALIDATED_NOTIFY_DELAY_MS
                        } else {
                            NETWORK_STABILIZE_DELAY_MS
                        }
                    } else {
                        val becameValidated = !activeNetworkValidated && validated
                        if (sig != NO_TRANSPORT_SIGNATURE) {
                            activeTransportSignature = sig
                        }
                        activeNetworkValidated = validated
                        if (becameValidated) {
                            notifyDelayMs = NETWORK_VALIDATED_NOTIFY_DELAY_MS
                        }
                    }
                }
                notifyDelayMs?.let { scheduleNetworkChangedNotify(it) }
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                val handle = network.networkHandle
                val sig = transportSignature(networkCapabilities)
                val validated = isNetworkValidated(networkCapabilities)
                val notifyDelayMs: Long? = synchronized(networkStateGuard) {
                    when {
                        !hasObservedInitialNetwork -> {
                            hasObservedInitialNetwork = true
                            activeNetworkHandle = handle
                            activeTransportSignature = sig
                            activeNetworkValidated = validated
                            null
                        }
                        handle != activeNetworkHandle -> {
                            activeNetworkHandle = handle
                            activeTransportSignature = sig
                            activeNetworkValidated = validated
                            if (validated) {
                                NETWORK_VALIDATED_NOTIFY_DELAY_MS
                            } else {
                                NETWORK_STABILIZE_DELAY_MS
                            }
                        }
                        !activeNetworkValidated && validated -> {
                            activeTransportSignature = sig
                            activeNetworkValidated = true
                            NETWORK_VALIDATED_NOTIFY_DELAY_MS
                        }
                        activeTransportSignature != NO_TRANSPORT_SIGNATURE &&
                            sig != activeTransportSignature -> {
                            activeTransportSignature = sig
                            activeNetworkValidated = validated
                            if (validated) {
                                NETWORK_VALIDATED_NOTIFY_DELAY_MS
                            } else {
                                NETWORK_STABILIZE_DELAY_MS
                            }
                        }
                        else -> {
                            activeNetworkValidated = validated
                            if (activeTransportSignature == NO_TRANSPORT_SIGNATURE) {
                                activeTransportSignature = sig
                            }
                            null
                        }
                    }
                }
                notifyDelayMs?.let { scheduleNetworkChangedNotify(it) }
            }

            override fun onLost(network: Network) {
                val handle = network.networkHandle
                val lostActiveNetwork = synchronized(networkStateGuard) {
                    if (hasObservedInitialNetwork && handle == activeNetworkHandle) {
                        activeNetworkHandle = NO_NETWORK_HANDLE
                        activeTransportSignature = NO_TRANSPORT_SIGNATURE
                        activeNetworkValidated = false
                        true
                    } else {
                        false
                    }
                }
                if (lostActiveNetwork) {
                    submitNetworkLost()
                }
            }
        }
        try {
            connectivityManager.registerDefaultNetworkCallback(callback)
            networkCallback = callback
        } catch (t: Throwable) {
            Log.w(TAG, "Não foi possível registrar callback de rede", t)
        }
    }

    private fun unregisterNetworkCallback() {
        val pending = synchronized(networkStateGuard) {
            val pendingRunnable = pendingNetworkNotifyRunnable
            pendingNetworkNotifyRunnable = null
            hasObservedInitialNetwork = false
            activeNetworkHandle = NO_NETWORK_HANDLE
            activeTransportSignature = NO_TRANSPORT_SIGNATURE
            activeNetworkValidated = false
            pendingRunnable
        }
        if (pending != null) {
            mainHandler.removeCallbacks(pending)
        }
        val callback = networkCallback ?: return
        networkCallback = null
        try {
            connectivityManager.unregisterNetworkCallback(callback)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao remover callback de rede", t)
        }
    }

    private fun registerScreenReceiver() {
        if (screenReceiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        // ACTION_SCREEN_ON/OFF são protected broadcasts do sistema: no Android 14–16 eles são
        // entregues a receivers registrados com RECEIVER_NOT_EXPORTED, que ao mesmo tempo impedem
        // que apps de terceiros forjem esses broadcasts.
        ContextCompat.registerReceiver(
            this,
            screenReceiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        screenReceiverRegistered = true
    }

    private fun unregisterScreenReceiver() {
        if (!screenReceiverRegistered) return
        screenReceiverRegistered = false
        try {
            unregisterReceiver(screenReceiver)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao remover receiver de tela", t)
        }
    }

    // ---------------------------------------------------------------------
    // Device control (armed session, Tier 2 approvals, notifications)
    // ---------------------------------------------------------------------

    override fun showTier2Approval(requestId: String, summary: String) {
        runOnMain { showTier2ApprovalOnMain(requestId, summary) }
    }

    override fun cancelTier2Approval(requestId: String) {
        runOnMain { cancelTier2ApprovalOnMain(requestId) }
    }

    override fun showFeedbackNotification(
        title: String,
        message: String,
        returnToPackage: String,
        notificationId: Int,
    ) {
        runOnMain {
            showFeedbackNotificationOnMain(title, message, returnToPackage, notificationId)
        }
    }

    private fun showFeedbackNotificationOnMain(
        title: String,
        message: String,
        returnToPackage: String,
        notificationId: Int,
    ) {
        if (destroyed || !canPostNotifications()) return
        val returnIntent = if (returnToPackage.isNotBlank()) {
            packageManager.getLaunchIntentForPackage(returnToPackage)?.apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED,
                )
            }
        } else {
            null
        } ?: Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val returnPendingIntent = PendingIntent.getActivity(
            this,
            notificationId,
            returnIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(this, FEEDBACK_NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tunnel_notification)
            .setContentTitle(title.ifBlank { "Controle Remoto" })
            .setContentText(message)
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setContentIntent(returnPendingIntent)
            .addAction(0, "Voltar ao T3", returnPendingIntent)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setOnlyAlertOnce(false)
            .setVibrate(longArrayOf(0L, 120L))
            .build()
        try {
            notificationManager.notify(notificationId, notification)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao publicar notificação de feedback do controle", t)
        }
    }

    private fun showTier2ApprovalOnMain(requestId: String, summary: String) {
        if (destroyed || !DeviceControlBridge.isArmed()) return
        if (!canPostNotifications()) {
            Log.w(TAG, "Aprovação Tier 2 sem permissão de notificação")
            return
        }
        val notificationId = approvalNotificationIds.getOrPut(requestId) {
            nextApprovalNotificationId.incrementAndGet()
        }
        try {
            notificationManager.notify(
                notificationId,
                buildApprovalNotification(requestId, notificationId, summary),
            )
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao publicar notificação de aprovação Tier 2", t)
        }
    }

    private fun cancelTier2ApprovalOnMain(requestId: String) {
        val notificationId = approvalNotificationIds.remove(requestId) ?: return
        try {
            notificationManager.cancel(notificationId)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao cancelar notificação de aprovação Tier 2", t)
        }
    }

    private fun cancelAllApprovalNotificationsOnMain() {
        if (approvalNotificationIds.isEmpty()) return
        val ids = approvalNotificationIds.values.toList()
        approvalNotificationIds.clear()
        for (id in ids) {
            try {
                notificationManager.cancel(id)
            } catch (_: Throwable) {
                // Best-effort dismissal.
            }
        }
    }

    private fun buildApprovalNotification(
        requestId: String,
        notificationId: Int,
        summary: String,
    ): Notification {
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        val approveIntent = Intent(this, TunnelForegroundService::class.java).apply {
            action = ACTION_APPROVE_TIER2
            putExtra(EXTRA_APPROVAL_REQUEST_ID, requestId)
        }
        val approveSessionIntent = Intent(this, TunnelForegroundService::class.java).apply {
            action = ACTION_APPROVE_TIER2_SESSION
            putExtra(EXTRA_APPROVAL_REQUEST_ID, requestId)
        }
        val denyIntent = Intent(this, TunnelForegroundService::class.java).apply {
            action = ACTION_DENY_TIER2
            putExtra(EXTRA_APPROVAL_REQUEST_ID, requestId)
        }
        val approvePendingIntent = PendingIntent.getForegroundService(
            this,
            notificationId * 3,
            approveIntent,
            pendingFlags,
        )
        val approveSessionPendingIntent = PendingIntent.getForegroundService(
            this,
            notificationId * 3 + 1,
            approveSessionIntent,
            pendingFlags,
        )
        val denyPendingIntent = PendingIntent.getForegroundService(
            this,
            notificationId * 3 + 2,
            denyIntent,
            pendingFlags,
        )
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            pendingFlags,
        )
        val text = "$summary · Confirmação expira em ${APPROVAL_TIMEOUT_MS / 1000L} s"
        return NotificationCompat.Builder(this, APPROVAL_NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tunnel_notification)
            .setContentTitle("Permitir ação de controle remoto?")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(contentIntent)
            .addAction(0, "Permitir", approvePendingIntent)
            .addAction(0, "Nesta sessão", approveSessionPendingIntent)
            .addAction(0, "Negar", denyPendingIntent)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_REMINDER)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .setOnlyAlertOnce(false)
            .setTimeoutAfter(APPROVAL_NOTIFICATION_TIMEOUT_MS)
            .build()
    }

    private fun handleApprovalAction(
        requestId: String,
        approved: Boolean,
        grantSession: Boolean = false,
    ) {
        if (requestId.isBlank()) return
        val allow = approved && DeviceControlBridge.isArmed()
        DeviceControlBridge.resolveApproval(requestId, allow, grantSession = allow && grantSession)
        cancelTier2ApprovalOnMain(requestId)
    }

    private fun handleArmDeviceControl(ttlMinutes: Int?) {
        if (destroyed) return
        if (!vault.hasConfig()) {
            Log.w(TAG, "Armamento recusado: cofre sem configuração")
            pushDeviceControlStateToClients()
            return
        }
        val prefs = try {
            appPrefs.read()
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao ler preferências para armar controle", t)
            return
        }
        deviceControlPrefsCache = prefs
        if (!prefs.deviceControlEnabled) {
            Log.w(TAG, "Armamento recusado: controle remoto desabilitado nas preferências")
            pushDeviceControlStateToClients()
            return
        }
        val requestedMinutes = ttlMinutes?.takeIf { it > 0 } ?: prefs.deviceControlTtlMinutes
        val safeMinutes = requestedMinutes.coerceIn(1, MAX_ARM_TTL_MINUTES)
        DeviceControlBridge.cancelAllPendingApprovals()
        cancelAllApprovalNotificationsOnMain()
        DeviceControlBridge.accessibilityService?.clearNodeCache()
        val snapshot = DeviceControlBridge.gate.arm(
            ttlSeconds = safeMinutes * 60,
            requireConfirmTier2 = prefs.deviceControlRequireConfirmTier2,
            disarmOnLock = prefs.deviceControlDisarmOnLock,
        )
        sessionArmedInService = true
        engineRequested = true
        writeRuntimeMarker(armed = true, expiresElapsedMs = snapshot.expiresElapsedMs)
        updateEngineDeviceControlArmed(true)
        applyDeviceControlArmedToStatus(true)
        scheduleDeviceControlExpiry(snapshot.remainingSeconds)
        requestTileListeningState()
        engineExecutor.execute {
            if (destroyed || stopping) return@execute
            try {
                val eng = ensureEngineStarted()
                syncScreenState(eng)
                if (statusFlow.value.state == TunnelState.STANDBY) {
                    eng.wakeNow()
                }
                syncStatusFromEngine(eng)
            } catch (t: Throwable) {
                handleEngineError("Falha ao ativar controle remoto", t)
                runOnMain {
                    if (DeviceControlBridge.isArmed()) {
                        disarmDeviceControlInternal("wake_failed")
                    }
                }
            }
        }
    }

    private fun handleSyncDeviceControlPrefs() {
        val prefs = try {
            appPrefs.read()
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao sincronizar preferências de controle", t)
            return
        }
        deviceControlPrefsCache = prefs
        if (!prefs.deviceControlEnabled) {
            if (DeviceControlBridge.isArmed() || DeviceControlBridge.hasPendingApprovals()) {
                disarmDeviceControlInternal("prefs_disabled")
            } else {
                DeviceControlBridge.gate.updatePolicy(
                    prefs.deviceControlRequireConfirmTier2,
                    prefs.deviceControlDisarmOnLock,
                )
                pushDeviceControlStateToClients()
            }
            return
        }
        DeviceControlBridge.gate.updatePolicy(
            prefs.deviceControlRequireConfirmTier2,
            prefs.deviceControlDisarmOnLock,
        )
        if (DeviceControlBridge.isArmed() && prefs.deviceControlDisarmOnLock && !powerManager.isInteractive) {
            disarmDeviceControlInternal("locked_after_prefs_sync")
            return
        }
        pushDeviceControlStateToClients()
    }

    private fun disarmDeviceControlInternal(
        reason: String,
        updateEngine: Boolean = true,
        broadcastState: Boolean = true,
        writeMarker: Boolean = true,
        notifyTile: Boolean = true,
    ) {
        val wasArmed = sessionArmedInService ||
            DeviceControlBridge.gate.snapshot().armed ||
            statusFlow.value.deviceControlArmed
        sessionArmedInService = false
        mainHandler.removeCallbacks(deviceControlExpiryRunnable)
        DeviceControlBridge.gate.disarm()
        DeviceControlBridge.cancelAllPendingApprovals()
        DeviceControlBridge.accessibilityService?.clearNodeCache()
        DeviceControlBridge.accessibilityService?.restoreSoftKeyboard()
        DeviceControlBridge.accessibilityService?.signalWaiters()
        if (wasArmed) {
            val autoDisable = runCatching {
                if (::appPrefs.isInitialized) {
                    appPrefs.read().autoDisableAccessibilityOnDisarm
                } else {
                    deviceControlPrefsCache.autoDisableAccessibilityOnDisarm
                }
            }.getOrElse { deviceControlPrefsCache.autoDisableAccessibilityOnDisarm }
            if (autoDisable) {
                DeviceControlBridge.disableAccessibilityIfConnected()
            }
        }
        if (writeMarker) {
            writeRuntimeMarker(armed = false, expiresElapsedMs = 0L)
        }
        if (updateEngine) {
            updateEngineDeviceControlArmed(false)
        }
        if (broadcastState) {
            applyDeviceControlArmedToStatus(false)
        } else {
            val current = statusFlow.value
            if (current.deviceControlArmed) {
                val updated = current.copy(deviceControlArmed = false)
                statusFlow.value = updated
                lastStatusJson = statusToJson(updated)
            }
        }
        runOnMain {
            cancelAllApprovalNotificationsOnMain()
        }
        if (notifyTile && !destroyed) {
            requestTileListeningState()
        }
        flushAuditLogOnIo()
        if (wasArmed) {
            Log.i(TAG, "Controle remoto desarmado ($reason)")
        }
    }

    private fun applyDeviceControlArmedToStatus(armed: Boolean) {
        if (destroyed) return
        val updated = statusFlow.value.copy(deviceControlArmed = armed)
        statusFlow.value = updated
        lastStatusJson = statusToJson(updated)
        notifyStatusIfChanged(updated)
        pushStatusToClients(lastStatusJson)
        pushDeviceControlStateToClients()
    }

    private fun buildDeviceControlUiState(): DeviceControlUiState {
        val snapshot = DeviceControlBridge.gate.snapshot()
        val cached = deviceControlPrefsCache
        val armed = snapshot.armed
        val ttlMinutes = if (armed && snapshot.ttlSeconds > 0) {
            (snapshot.ttlSeconds / 60).coerceAtLeast(1)
        } else {
            cached.deviceControlTtlMinutes.coerceAtLeast(1)
        }
        return DeviceControlUiState(
            armed = armed,
            remainingSeconds = if (armed) snapshot.remainingSeconds else 0,
            accessibilityConnected = DeviceControlBridge.accessibilityService != null,
            tier2RequireConfirm = if (armed) {
                snapshot.requireConfirmTier2
            } else {
                cached.deviceControlRequireConfirmTier2
            },
            disarmOnLock = if (armed) snapshot.disarmOnLock else cached.deviceControlDisarmOnLock,
            ttlMinutes = ttlMinutes,
            expiresElapsedMs = if (armed) snapshot.expiresElapsedMs else 0L,
        )
    }

    private fun pushDeviceControlStateToClients() {
        if (destroyed) return
        val data = Bundle().apply {
            putString(TunnelIpc.KEY_DEVICE_CONTROL_JSON, buildDeviceControlUiState().toJson())
        }
        runOnMain { broadcast(TunnelIpc.MSG_DEVICE_CONTROL_UPDATE, data) }
    }

    private fun scheduleDeviceControlExpiry(remainingSeconds: Int) {
        mainHandler.removeCallbacks(deviceControlExpiryRunnable)
        if (!DeviceControlBridge.isArmed()) return
        val delayMs = remainingSeconds.coerceAtLeast(0).toLong() * 1000L + EXPIRY_GRACE_MS
        mainHandler.postDelayed(deviceControlExpiryRunnable, delayMs)
    }

    internal fun armSessionForExpiryTest(remainingSeconds: Int) {
        sessionArmedInService = true
        scheduleDeviceControlExpiry(remainingSeconds)
    }

    private fun updateEngineDeviceControlArmed(armed: Boolean) {
        try {
            engineExecutor.execute {
                val eng = engine ?: return@execute
                try {
                    eng.setDeviceControlArmed(armed)
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao propagar estado armado ao engine", t)
                }
            }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "Executor encerrado ao propagar controle armado", e)
        }
    }

    private fun writeRuntimeMarker(armed: Boolean, expiresElapsedMs: Long) {
        if (!::deviceControlRuntimeMarker.isInitialized) return
        try {
            ioExecutor.execute {
                try {
                    deviceControlRuntimeMarker.write(armed, expiresElapsedMs, currentBootCount())
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao gravar marcador de runtime de controle", t)
                }
            }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "Executor de I/O já encerrado ao gravar marcador de runtime", e)
        }
    }

    private fun flushAuditLogOnIo() {
        if (!::auditLogStore.isInitialized) return
        try {
            ioExecutor.execute {
                try {
                    auditLogStore.flush(2_000L)
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao gravar log de auditoria do controle", t)
                }
            }
        } catch (e: RejectedExecutionException) {
            Log.w(TAG, "Executor de I/O já encerrado ao gravar log de auditoria", e)
        }
    }

    private fun currentBootCount(): Int {
        cachedBootCount?.let { return it }
        val count = try {
            Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, 0)
        } catch (_: Throwable) {
            0
        }
        cachedBootCount = count
        return count
    }

    private fun requestTileListeningState() {
        try {
            val component = ComponentName(
                packageName,
                "$packageName.devicecontrol.DeviceControlTileService",
            )
            TileService.requestListeningState(applicationContext, component)
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao solicitar atualização do tile de controle", t)
        }
    }

    private fun stopServiceIfFresh() {
        if (engineRequested) return
        if (foregroundStarted) {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            foregroundStarted = false
        }
        stopSelf()
    }

    companion object {
        private const val TAG = "TunnelForegroundService"
        private const val NOTIFICATION_CHANNEL_ID = "colab_tunnel_status"
        private const val NOTIFICATION_ID = 1001
        private const val WAKE_LOCK_TAG = "ColabTunnel:ActiveSSH"
        private const val WAKE_LOCK_TIMEOUT_MS = 30L * 60L * 1000L
        private const val WAKE_LOCK_REARM_INTERVAL_MS = 15L * 60L * 1000L
        private const val NETWORK_STABILIZE_DELAY_MS = 1_000L
        private const val NETWORK_VALIDATED_NOTIFY_DELAY_MS = 150L
        private const val NO_NETWORK_HANDLE = -1L
        private const val NO_TRANSPORT_SIGNATURE = -1
        private const val TRANSPORT_WIFI_BIT = 1 shl 0
        private const val TRANSPORT_CELLULAR_BIT = 1 shl 1
        private const val TRANSPORT_VPN_BIT = 1 shl 2
        private const val TRANSPORT_ETHERNET_BIT = 1 shl 3

        const val ACTION_START_STANDBY = "dev.lgwacker.colabtunnel.action.START_STANDBY"
        const val ACTION_STOP = "dev.lgwacker.colabtunnel.action.STOP"
        const val ACTION_WAKE = "dev.lgwacker.colabtunnel.action.WAKE"
        const val ACTION_SLEEP = "dev.lgwacker.colabtunnel.action.SLEEP"
        const val ACTION_RECONNECT = "dev.lgwacker.colabtunnel.action.RECONNECT"
        const val ACTION_RELOAD_CONFIG = "dev.lgwacker.colabtunnel.action.RELOAD_CONFIG"
        const val ACTION_REFRESH_QUOTAS = "dev.lgwacker.colabtunnel.action.REFRESH_QUOTAS"
        const val ACTION_SYNC_SCREEN_STATE = "dev.lgwacker.colabtunnel.action.SYNC_SCREEN_STATE"

        const val ACTION_ARM_DEVICE_CONTROL = "dev.lgwacker.colabtunnel.action.ARM_DEVICE_CONTROL"
        const val ACTION_DISARM_DEVICE_CONTROL = "dev.lgwacker.colabtunnel.action.DISARM_DEVICE_CONTROL"
        const val ACTION_APPROVE_TIER2 = "dev.lgwacker.colabtunnel.action.APPROVE_TIER2"
        const val ACTION_APPROVE_TIER2_SESSION =
            "dev.lgwacker.colabtunnel.action.APPROVE_TIER2_SESSION"
        const val ACTION_DENY_TIER2 = "dev.lgwacker.colabtunnel.action.DENY_TIER2"
        const val ACTION_SYNC_DEVICE_CONTROL_PREFS =
            "dev.lgwacker.colabtunnel.action.SYNC_DEVICE_CONTROL_PREFS"
        const val ACTION_DISABLE_ACCESSIBILITY =
            "dev.lgwacker.colabtunnel.action.DISABLE_ACCESSIBILITY"
        const val EXTRA_APPROVAL_REQUEST_ID = "approval_request_id"
        const val EXTRA_APPROVAL_GRANT_SESSION = "approval_grant_session"
        const val EXTRA_ARM_TTL_MINUTES = "arm_ttl_minutes"
        const val APPROVAL_NOTIFICATION_CHANNEL_ID = "colab_tunnel_approvals"
        const val FEEDBACK_NOTIFICATION_CHANNEL_ID = "colab_tunnel_feedback"

        private const val APPROVAL_TIMEOUT_MS = 30_000L
        private const val APPROVAL_NOTIFICATION_TIMEOUT_MS = APPROVAL_TIMEOUT_MS + 1_000L
        private const val APPROVAL_NOTIFICATION_ID_BASE = 2000
        private const val REQUEST_CODE_DISARM_ACTION = 2001
        private const val EXPIRY_GRACE_MS = 250L
        private const val MAX_ARM_TTL_MINUTES = 120

        private const val ENGINE_STATE_DIR_NAME = "engine-state"
        private const val QUOTAS_CACHE_FILE_NAME = "quotas_cache.json"
        private const val MAX_QUOTAS_CACHE_BYTES = 1024L * 1024L

        private fun startForegroundServiceSafely(context: Context, intent: Intent): Boolean {
            return try {
                ContextCompat.startForegroundService(context, intent)
                true
            } catch (e: SecurityException) {
                Log.w(TAG, "Sem permissão para iniciar o serviço do túnel em primeiro plano", e)
                false
            } catch (e: IllegalStateException) {
                var blockedByBackgroundPolicy = false
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    blockedByBackgroundPolicy =
                        e is android.app.ForegroundServiceStartNotAllowedException
                }
                if (blockedByBackgroundPolicy) {
                    Log.w(TAG, "Serviço em primeiro plano bloqueado pelo sistema (segundo plano)", e)
                } else {
                    Log.w(TAG, "Falha ao iniciar o serviço do túnel em primeiro plano", e)
                }
                false
            }
        }

        private fun sendAction(context: Context, action: String) {
            val appContext = context.applicationContext ?: context
            val intent = Intent(appContext, TunnelForegroundService::class.java).setAction(action)
            startForegroundServiceSafely(appContext, intent)
        }

        /**
         * Lê o cache de cotas persistido pelo engine no disco, sem tocar na rede nem
         * iniciar o serviço. Seguro para chamar de IO antes de [startStandby].
         */
        fun loadCachedQuotasFromDisk(context: Context): QuotasSnapshot? {
            return try {
                val cacheFile = File(
                    File(context.applicationContext.filesDir, ENGINE_STATE_DIR_NAME),
                    QUOTAS_CACHE_FILE_NAME,
                )
                if (!cacheFile.isFile || cacheFile.length() > MAX_QUOTAS_CACHE_BYTES) {
                    return null
                }
                val raw = cacheFile.readText()
                if (raw.isBlank()) null else QuotasSnapshot.fromJson(raw)
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao ler cache de cotas do disco", t)
                null
            }
        }

        fun startStandby(context: Context) {
            sendAction(context.applicationContext, ACTION_START_STANDBY)
        }

        fun reloadConfig(context: Context) {
            sendAction(context.applicationContext, ACTION_RELOAD_CONFIG)
        }

        fun wake(context: Context) {
            sendAction(context.applicationContext, ACTION_WAKE)
        }

        fun sleep(context: Context) {
            sendAction(context.applicationContext, ACTION_SLEEP)
        }

        fun reconnect(context: Context) {
            sendAction(context.applicationContext, ACTION_RECONNECT)
        }

        fun stop(context: Context, isKnownRunning: Boolean = false) {
            val appContext = context.applicationContext
            if (isKnownRunning) {
                sendAction(appContext, ACTION_STOP)
            } else {
                appContext.stopService(Intent(appContext, TunnelForegroundService::class.java))
            }
        }

        fun startOrReload(context: Context) {
            sendAction(context.applicationContext, ACTION_RELOAD_CONFIG)
        }

        fun armDeviceControl(context: Context, ttlMinutes: Int? = null) {
            val appContext = context.applicationContext ?: context
            val intent = Intent(appContext, TunnelForegroundService::class.java)
                .setAction(ACTION_ARM_DEVICE_CONTROL)
            if (ttlMinutes != null) {
                intent.putExtra(EXTRA_ARM_TTL_MINUTES, ttlMinutes)
            }
            startForegroundServiceSafely(appContext, intent)
        }

        fun disarmDeviceControl(context: Context) {
            sendAction(context.applicationContext ?: context, ACTION_DISARM_DEVICE_CONTROL)
        }

        fun syncDeviceControlPrefs(context: Context) {
            sendAction(context.applicationContext ?: context, ACTION_SYNC_DEVICE_CONTROL_PREFS)
        }

        fun disableAccessibility(context: Context) {
            sendAction(context.applicationContext ?: context, ACTION_DISABLE_ACCESSIBILITY)
        }
    }
}
