package dev.lgwacker.colabtunnel.service

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import dev.lgwacker.colabtunnel.MainActivity
import dev.lgwacker.colabtunnel.R
import dev.lgwacker.colabtunnel.model.QuotasSnapshot
import dev.lgwacker.colabtunnel.model.QuotasUiState
import dev.lgwacker.colabtunnel.model.TunnelPorts
import dev.lgwacker.colabtunnel.model.TunnelState
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.mobile.Engine
import dev.lgwacker.colabtunnel.mobile.Mobile
import dev.lgwacker.colabtunnel.mobile.StatusListener
import dev.lgwacker.colabtunnel.security.Vault
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.File
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/**
 * Foreground service hosting the Go tunnel [Engine].
 *
 * All blocking gomobile calls run on a dedicated single-threaded executor, never on
 * the main thread. The wake lock is acquired only while CONNECTING/CONNECTED and
 * released immediately otherwise.
 */
class TunnelForegroundService : Service() {

    private lateinit var vault: Vault

    private val engineExecutor: ExecutorService = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "colab-tunnel-engine").apply { isDaemon = false }
    }
    private val mainHandler = Handler(Looper.getMainLooper())
    private val stopGeneration = AtomicInteger(0)
    private val wakeLockGuard = Any()
    private val networkStateGuard = Any()

    private var hasObservedInitialNetwork: Boolean = false
    private var activeNetworkHandle: Long = NO_NETWORK_HANDLE
    private var activeTransportSignature: Int = NO_TRANSPORT_SIGNATURE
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
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var screenReceiverRegistered = false

    @Volatile
    private var foregroundStarted = false

    private val statusListener = object : StatusListener {
        override fun onStatusChanged(statusJSON: String) {
            if (destroyed) return
            applyStatus(TunnelStatus.fromJson(statusJSON))
        }
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_ON -> submitScreenState(true)
                Intent.ACTION_SCREEN_OFF -> submitScreenState(false)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        vault = Vault(applicationContext)
        createNotificationChannel()

        val lock = powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKE_LOCK_TAG)
        lock.setReferenceCounted(false)
        wakeLock = lock

        statusFlow.value = TunnelStatus(state = TunnelState.STANDBY, detail = "Iniciando serviço...")
        _isRunningFlow.value = true

        registerNetworkCallback()
        registerScreenReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (destroyed) return START_NOT_STICKY
        if (!ensureForeground(statusFlow.value)) return START_NOT_STICKY
        when (val action = intent?.action) {
            ACTION_STOP -> submitStop()
            ACTION_REFRESH_QUOTAS -> submitRefreshQuotas()
            ACTION_SYNC_SCREEN_STATE -> submitSyncScreenState()
            ACTION_START_STANDBY, ACTION_WAKE, ACTION_SLEEP, ACTION_RECONNECT, ACTION_RELOAD_CONFIG, null, "" -> {
                // Uma nova solicitação explícita do usuário cancela um agendamento de parada ainda pendente.
                if (stopping) {
                    stopping = false
                    stopGeneration.incrementAndGet()
                }
                when (action) {
                    ACTION_WAKE -> submitWake()
                    ACTION_SLEEP -> submitSleep()
                    ACTION_RECONNECT -> submitReconnect()
                    ACTION_RELOAD_CONFIG -> submitReloadConfig()
                    else -> submitStartStandby()
                }
            }
            else -> Log.w(TAG, "Ação desconhecida: $action")
        }
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        destroyed = true
        stopping = true
        unregisterNetworkCallback()
        unregisterScreenReceiver()
        updateWakeLock(shouldHold = false)

        val currentEngine = engine
        engine = null
        engineExecutor.execute {
            if (currentEngine != null) {
                try {
                    currentEngine.stop()
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao parar engine em onDestroy", t)
                }
            }
        }
        engineExecutor.shutdown()

        _isRunningFlow.value = false
        quotasFlow.update { it.copy(isLoading = false) }
        if (statusFlow.value.state != TunnelState.STOPPED) {
            statusFlow.value = TunnelStatus(state = TunnelState.STOPPED)
        }
        super.onDestroy()
    }

    // ---------------------------------------------------------------------
    // Engine operations (always on the single-threaded executor)
    // ---------------------------------------------------------------------

    private fun ensureEngineStarted(): Engine {
        engine?.let { return it }
        val config = vault.loadConfigJson()
            ?: throw IllegalStateException("Configuração não encontrada no cofre seguro")
        val stateDir = File(filesDir, "engine-state").apply {
            if (!exists()) mkdirs()
        }
        val created = Mobile.newEngine(config, stateDir.absolutePath, statusListener)
        engine = created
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
                applyStatus(TunnelStatus.fromJson(raw))
            }
        } catch (t: Throwable) {
            Log.w(TAG, "Falha ao consultar status do engine", t)
        }
    }

    private fun submitStartStandby() {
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
        quotasFlow.update { current ->
            if (current.snapshot == null) current.copy(snapshot = snapshot) else current
        }
    }

    private fun submitRefreshQuotas() {
        quotasFlow.update { it.copy(isLoading = true, errorMessage = null) }
        engineExecutor.execute {
            if (destroyed || stopping) {
                quotasFlow.update { it.copy(isLoading = false) }
                return@execute
            }
            try {
                val eng = ensureEngineStarted()
                syncScreenState(eng)
                val raw = eng.fetchQuotasJSON()
                if (raw.isBlank()) {
                    quotasFlow.update { it.copy(isLoading = false, errorMessage = null) }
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
        }
    }

    private fun submitReloadConfig() {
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
        stopping = true
        val token = stopGeneration.incrementAndGet()
        quotasFlow.update { it.copy(isLoading = false) }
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
    // Status, notification, wake lock, lifecycle
    // ---------------------------------------------------------------------

    private fun applyStatus(status: TunnelStatus) {
        if (destroyed) return
        statusFlow.value = status
        updateWakeLock(shouldHold = status.isActive)
        if (foregroundStarted && canPostNotifications()) {
            try {
                notificationManager.notify(NOTIFICATION_ID, buildNotification(status))
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao atualizar notificação do túnel", t)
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
        applyStatus(failed)
    }

    private fun ensureForeground(status: TunnelStatus): Boolean {
        return try {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildNotification(status),
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
            foregroundStarted = true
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
        statusFlow.value = TunnelStatus(state = TunnelState.STOPPED)
        _isRunningFlow.value = false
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
    }

    private fun buildNotification(status: TunnelStatus): Notification {
        val text = notificationText(status)
        val contentIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_tunnel_notification)
            .setContentTitle(getString(R.string.app_name))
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
            .build()
    }

    private fun notificationText(status: TunnelStatus): String = when (status.state) {
        TunnelState.STOPPED -> "Parado"
        TunnelState.STANDBY -> "Em espera (toque ou abra o T3)"
        TunnelState.CONNECTING -> status.detail.ifBlank { "Conectando à VM Colab..." }
        TunnelState.CONNECTED -> "Conectado · T3 :${TunnelPorts.T3}"
        TunnelState.VM_RECYCLING -> "VM reciclando (GitHub Actions)"
        TunnelState.VM_STOPPED -> "VM parada"
        TunnelState.ERROR -> {
            val reason = status.lastError.ifBlank { status.detail }.ifBlank { "desconhecido" }
            "Erro: $reason"
        }
    }

    @SuppressLint("WakelockTimeout")
    private fun updateWakeLock(shouldHold: Boolean) {
        val lock = wakeLock ?: return
        synchronized(wakeLockGuard) {
            try {
                if (shouldHold) {
                    if (!lock.isHeld) {
                        // Held only while CONNECTING/CONNECTED; always released on other states and onDestroy.
                        lock.acquire()
                    }
                } else if (lock.isHeld) {
                    lock.release()
                }
            } catch (t: Throwable) {
                Log.w(TAG, "Falha ao atualizar WakeLock", t)
            }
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

    private fun scheduleNetworkChangedNotify() {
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
                    engineExecutor.execute {
                        if (destroyed || stopping) return@execute
                        val eng = engine ?: return@execute
                        try {
                            eng.notifyNetworkChanged()
                        } catch (t: Throwable) {
                            Log.w(TAG, "Falha ao notificar mudança de rede", t)
                        }
                    }
                }
            }
            pendingNetworkNotifyRunnable = runnable
            mainHandler.postDelayed(runnable, NETWORK_STABILIZE_DELAY_MS)
        }
    }

    private fun registerNetworkCallback() {
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                val sig = try {
                    connectivityManager.getNetworkCapabilities(network)
                        ?.let(::transportSignature)
                        ?: NO_TRANSPORT_SIGNATURE
                } catch (t: Throwable) {
                    Log.w(TAG, "Falha ao ler capacidades de rede em onAvailable", t)
                    NO_TRANSPORT_SIGNATURE
                }
                val shouldNotify = synchronized(networkStateGuard) {
                    if (!hasObservedInitialNetwork) {
                        hasObservedInitialNetwork = true
                        activeNetworkHandle = handle
                        activeTransportSignature = sig
                        false
                    } else if (handle != activeNetworkHandle) {
                        activeNetworkHandle = handle
                        activeTransportSignature = sig
                        true
                    } else {
                        if (sig != NO_TRANSPORT_SIGNATURE) {
                            activeTransportSignature = sig
                        }
                        false
                    }
                }
                if (shouldNotify) {
                    scheduleNetworkChangedNotify()
                }
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities,
            ) {
                val handle = network.networkHandle
                val sig = transportSignature(networkCapabilities)
                val shouldNotify = synchronized(networkStateGuard) {
                    if (!hasObservedInitialNetwork) {
                        hasObservedInitialNetwork = true
                        activeNetworkHandle = handle
                        activeTransportSignature = sig
                        false
                    } else if (handle != activeNetworkHandle) {
                        activeNetworkHandle = handle
                        activeTransportSignature = sig
                        true
                    } else if (activeTransportSignature == NO_TRANSPORT_SIGNATURE) {
                        activeTransportSignature = sig
                        false
                    } else if (sig != activeTransportSignature) {
                        activeTransportSignature = sig
                        true
                    } else {
                        false
                    }
                }
                if (shouldNotify) {
                    scheduleNetworkChangedNotify()
                }
            }

            override fun onLost(network: Network) {
                val handle = network.networkHandle
                synchronized(networkStateGuard) {
                    if (hasObservedInitialNetwork && handle == activeNetworkHandle) {
                        activeNetworkHandle = NO_NETWORK_HANDLE
                        activeTransportSignature = NO_TRANSPORT_SIGNATURE
                    }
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

    companion object {
        private const val TAG = "TunnelForegroundService"
        private const val NOTIFICATION_CHANNEL_ID = "colab_tunnel_status"
        private const val NOTIFICATION_ID = 1001
        private const val WAKE_LOCK_TAG = "ColabTunnel:ActiveSSH"
        private const val NETWORK_STABILIZE_DELAY_MS = 1_000L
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

        private const val ENGINE_STATE_DIR_NAME = "engine-state"
        private const val QUOTAS_CACHE_FILE_NAME = "quotas_cache.json"
        private const val MAX_QUOTAS_CACHE_BYTES = 1024L * 1024L

        val statusFlow: MutableStateFlow<TunnelStatus> = MutableStateFlow(TunnelStatus())
        val quotasFlow: MutableStateFlow<QuotasUiState> = MutableStateFlow(QuotasUiState())

        private val _isRunningFlow = MutableStateFlow(false)
        val isRunningFlow: StateFlow<Boolean> = _isRunningFlow.asStateFlow()

        private fun sendAction(context: Context, action: String) {
            val intent = Intent(context, TunnelForegroundService::class.java).setAction(action)
            ContextCompat.startForegroundService(context, intent)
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

        /**
         * Pede ao serviço em execução uma atualização de cotas (na thread do engine).
         * Com o serviço parado, o chamador deve usar o caminho sob demanda da Activity.
         */
        fun refreshQuotas(context: Context) {
            if (_isRunningFlow.value) {
                sendAction(context.applicationContext, ACTION_REFRESH_QUOTAS)
            }
        }

        /**
         * Sincroniza o estado de tela com o engine já em execução (chamado ao voltar ao app).
         * Não inicia o serviço nem cria engine quando o serviço está parado.
         */
        fun syncScreenState(context: Context) {
            if (_isRunningFlow.value) {
                sendAction(context.applicationContext, ACTION_SYNC_SCREEN_STATE)
            }
        }

        fun stop(context: Context) {
            val appContext = context.applicationContext
            if (_isRunningFlow.value) {
                sendAction(appContext, ACTION_STOP)
            } else {
                appContext.stopService(Intent(appContext, TunnelForegroundService::class.java))
            }
        }

        fun startOrReload(context: Context) {
            if (_isRunningFlow.value) {
                reloadConfig(context)
            } else {
                startStandby(context)
            }
        }
    }
}
