package dev.lgwacker.colabtunnel.ui

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.lgwacker.colabtunnel.BuildConfig
import dev.lgwacker.colabtunnel.model.TunnelStatus
import dev.lgwacker.colabtunnel.model.formatBytes
import dev.lgwacker.colabtunnel.security.AppPrefs
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.service.TunnelServiceClient
import dev.lgwacker.colabtunnel.ui.theme.TunnelColors
import dev.lgwacker.colabtunnel.updater.ReleaseInfo
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsSheet(
    vault: Vault,
    appPrefs: AppPrefs,
    serviceClient: TunnelServiceClient,
    updateState: UpdateUiState,
    onCheckUpdates: () -> Unit,
    onStartUpdate: (ReleaseInfo) -> Unit,
    onInstallReadyApk: (ReleaseInfo, File) -> Unit,
    onDismiss: () -> Unit,
    onReimportBundle: () -> Unit,
    onVaultWiped: () -> Unit,
    onOpenOAuthReauth: () -> Unit,
    onOpenDeviceControl: () -> Unit,
    onDeviceControlEnabledChange: (Boolean) -> Unit,
    persistenceScope: CoroutineScope = DurablePersistenceScope,
) {
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var idleTimeout by remember { mutableIntStateOf(300) }
    var reconnectGrace by remember {
        mutableIntStateOf(TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS)
    }
    var opencodeEnabled by remember { mutableStateOf(true) }
    var socksEnabled by remember { mutableStateOf(true) }
    var autoStartOnBoot by remember { mutableStateOf(true) }
    var deviceControlEnabled by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(true) }
    var saving by remember { mutableStateOf(false) }
    var pendingPrefWrites by remember { mutableIntStateOf(0) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var confirmWipe by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) {
            val settingsResult = runCatching { vault.loadTunnelSettings() }
            val prefs = runCatching { appPrefs.read() }.getOrNull()
            Triple(
                settingsResult,
                prefs?.autoStartOnBoot ?: true,
                prefs?.deviceControlEnabled ?: false,
            )
        }
        val result = loaded.first
        val settings = result.getOrNull()
        if (settings != null) {
            idleTimeout = settings.idleTimeoutSeconds
            reconnectGrace = settings.reconnectGraceSeconds
            opencodeEnabled = settings.opencodeEnabled
            socksEnabled = settings.socksEnabled
        } else {
            errorMessage = "Não foi possível ler as configurações do cofre: ${
                result.exceptionOrNull()?.message ?: "erro desconhecido"
            }"
        }
        autoStartOnBoot = loaded.second
        deviceControlEnabled = loaded.third
        loading = false
    }

    fun updateDeviceControlEnabled(enabled: Boolean) {
        if (deviceControlEnabled == enabled || saving) return
        val previous = deviceControlEnabled
        deviceControlEnabled = enabled
        onDeviceControlEnabledChange(enabled)
        pendingPrefWrites += 1
        persistenceScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { appPrefs.setDeviceControlEnabled(enabled) }
            }
            withContext(Dispatchers.Main.immediate) {
                try {
                    if (result.isSuccess) {
                        if (!enabled) {
                            serviceClient.disarmDeviceControl()
                        }
                        serviceClient.syncDeviceControlPrefs()
                    } else {
                        deviceControlEnabled = previous
                        onDeviceControlEnabledChange(previous)
                        errorMessage = "Falha ao salvar Controle Remoto (IA): ${
                            result.exceptionOrNull()?.message ?: "erro desconhecido"
                        }"
                    }
                } finally {
                    pendingPrefWrites = (pendingPrefWrites - 1).coerceAtLeast(0)
                }
            }
        }
    }

    fun save() {
        if (saving || loading) return
        saving = true
        errorMessage = null
        val pendingIdleTimeout = idleTimeout
        val pendingReconnectGrace = reconnectGrace
        val pendingOpencodeEnabled = opencodeEnabled
        val pendingSocksEnabled = socksEnabled
        val pendingAutoStartOnBoot = autoStartOnBoot
        val appContext = context.applicationContext
        persistenceScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    vault.updateTunnelSettings(
                        idleTimeoutSeconds = pendingIdleTimeout,
                        reconnectGraceSeconds = pendingReconnectGrace,
                        opencodeEnabled = pendingOpencodeEnabled,
                        socksEnabled = pendingSocksEnabled,
                    )
                    appPrefs.setAutoStartOnBoot(pendingAutoStartOnBoot)
                }
            }
            withContext(Dispatchers.Main.immediate) {
                saving = false
                if (result.isSuccess) {
                    serviceClient.startOrReload()
                    Toast.makeText(
                        appContext,
                        "Configurações aplicadas",
                        Toast.LENGTH_SHORT,
                    ).show()
                    onDismiss()
                } else {
                    errorMessage = "Falha ao salvar: ${
                        result.exceptionOrNull()?.message ?: "erro desconhecido"
                    }"
                }
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = {
            if (!saving && pendingPrefWrites == 0) onDismiss()
        },
        sheetState = sheetState,
        containerColor = TunnelColors.SurfaceCard,
        contentColor = TunnelColors.TextPrimary,
        tonalElevation = 0.dp,
        dragHandle = { BottomSheetDefaults.DragHandle(color = TunnelColors.BorderSubtle) },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Outlined.Settings,
                    contentDescription = null,
                    tint = TunnelColors.TextSecondary,
                    modifier = Modifier.size(22.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = "Configurações",
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Timeout de ociosidade",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                )
                Text(
                    text = "Tempo sem atividade antes de dormir o túnel. 0 = nunca dormir.",
                    fontSize = 12.sp,
                    color = TunnelColors.TextSecondary,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DurationOptionChip(60, "1 min", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                    DurationOptionChip(300, "5 min", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                    DurationOptionChip(600, "10 min", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                    DurationOptionChip(900, "15 min", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                    DurationOptionChip(0, "Nunca", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                }
            }

            HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Janela de reconexão",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                )
                Text(
                    text = "Tempo tentando reconectar ao trocar de Wi-Fi/dados ou perder sinal.",
                    fontSize = 12.sp,
                    color = TunnelColors.TextSecondary,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    DurationOptionChip(0, "Desligado", reconnectGrace, enabled = !loading && !saving) {
                        reconnectGrace = it
                    }
                    DurationOptionChip(120, "2 min (padrão)", reconnectGrace, enabled = !loading && !saving) {
                        reconnectGrace = it
                    }
                    DurationOptionChip(300, "5 min", reconnectGrace, enabled = !loading && !saving) {
                        reconnectGrace = it
                    }
                    DurationOptionChip(900, "15 min", reconnectGrace, enabled = !loading && !saving) {
                        reconnectGrace = it
                    }
                }
            }

            HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)

            SettingsToggleRow(
                title = "Encaminhar OpenCode (:49377)",
                subtitle = "Encaminha a porta local 49377 para o OpenCode na VM.",
                checked = opencodeEnabled,
                enabled = !loading && !saving,
                onCheckedChange = { opencodeEnabled = it },
            )

            HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)

            SettingsToggleRow(
                title = "Proxy reverso SOCKS5 (:49379)",
                subtitle = "Expõe a internet do celular para a VM em 127.0.0.1:49379 (LAN privada bloqueada).",
                checked = socksEnabled,
                enabled = !loading && !saving,
                onCheckedChange = { socksEnabled = it },
            )

            HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)

            SettingsToggleRow(
                title = "Iniciar em espera ao reiniciar",
                subtitle = "Sobe automaticamente após reiniciar ou atualizar o app",
                checked = autoStartOnBoot,
                enabled = !loading && !saving,
                onCheckedChange = { autoStartOnBoot = it },
            )

            HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)

            SettingsToggleRow(
                title = "Controle Remoto (IA)",
                subtitle = "Opt-in: permite que a IA controle o aparelho quando você armar (biometria/PIN, TTL curto e bloqueio de apps sensíveis).",
                checked = deviceControlEnabled,
                enabled = !loading && !saving && pendingPrefWrites == 0,
                onCheckedChange = { updateDeviceControlEnabled(it) },
            )

            OutlinedButton(
                onClick = {
                    serviceClient.syncDeviceControlPrefs()
                    onOpenDeviceControl()
                },
                enabled = deviceControlEnabled && !saving && pendingPrefWrites == 0,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, TunnelColors.BorderControl),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = TunnelColors.TextPrimary,
                    disabledContentColor = TunnelColors.TextMuted,
                ),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Security,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    text = "Abrir Controle Remoto (IA)",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Medium,
                )
            }

            errorMessage?.let { message ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    color = TunnelColors.StatusCoralDim,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, TunnelColors.StatusCoral.copy(alpha = 0.35f)),
                ) {
                    Text(
                        text = message,
                        modifier = Modifier.padding(12.dp),
                        fontSize = 12.sp,
                        color = TunnelColors.TextPrimary,
                    )
                }
            }

            Button(
                onClick = { save() },
                enabled = !loading && !saving,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(46.dp),
                shape = RoundedCornerShape(50),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TunnelColors.TextPrimary,
                    contentColor = TunnelColors.Background,
                    disabledContainerColor = TunnelColors.SurfaceControl,
                    disabledContentColor = TunnelColors.TextMuted,
                ),
            ) {
                if (saving) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = TunnelColors.TextSecondary,
                    )
                    Spacer(Modifier.width(8.dp))
                }
                Text(
                    text = if (saving) "Salvando..." else "Salvar e aplicar",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }

            HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)

            OutlinedButton(
                onClick = onOpenOAuthReauth,
                enabled = !saving,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, TunnelColors.BorderControl),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = TunnelColors.TextPrimary,
                    disabledContentColor = TunnelColors.TextMuted,
                ),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Key,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text("Reautenticar Google OAuth", fontSize = 14.sp, fontWeight = FontWeight.Medium)
            }

            OutlinedButton(
                onClick = onReimportBundle,
                enabled = !saving,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, TunnelColors.BorderControl),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = TunnelColors.TextPrimary,
                    disabledContentColor = TunnelColors.TextMuted,
                ),
            ) {
                Icon(
                    imageVector = Icons.Filled.Refresh,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text("Reimportar bundle (.ctbundle)", fontSize = 14.sp, fontWeight = FontWeight.Medium)
            }

            OutlinedButton(
                onClick = { confirmWipe = true },
                enabled = !saving,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, TunnelColors.StatusCoral.copy(alpha = 0.45f)),
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = TunnelColors.StatusCoral,
                    disabledContentColor = TunnelColors.TextMuted,
                ),
            ) {
                Icon(
                    imageVector = Icons.Filled.Delete,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text("Apagar cofre e parar túnel", fontSize = 14.sp, fontWeight = FontWeight.Medium)
            }

            HorizontalDivider(color = TunnelColors.BorderSubtle, thickness = 1.dp)

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Atualizações",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                )
                Text(
                    text = "Versão atual: v${BuildConfig.VERSION_NAME}",
                    fontSize = 12.sp,
                    color = TunnelColors.TextMuted,
                )
                UpdateStatusLine(updateState = updateState)
                UpdateStatusDetail(updateState = updateState)

                val updateBusy = updateState is UpdateUiState.Checking ||
                    updateState is UpdateUiState.Downloading ||
                    updateState is UpdateUiState.Installing
                OutlinedButton(
                    onClick = onCheckUpdates,
                    enabled = !updateBusy && !saving,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, TunnelColors.BorderControl),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = TunnelColors.TextPrimary,
                        disabledContentColor = TunnelColors.TextMuted,
                    ),
                ) {
                    Icon(
                        imageVector = Icons.Filled.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Verificar atualizações", fontSize = 14.sp, fontWeight = FontWeight.Medium)
                }

                when (updateState) {
                    is UpdateUiState.Available -> {
                        val release = updateState.release
                        Button(
                            onClick = {
                                onStartUpdate(release)
                                onDismiss()
                            },
                            enabled = !saving,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(44.dp),
                            shape = RoundedCornerShape(50),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TunnelColors.TextPrimary,
                                contentColor = TunnelColors.Background,
                                disabledContainerColor = TunnelColors.SurfaceControl,
                                disabledContentColor = TunnelColors.TextMuted,
                            ),
                        ) {
                            Text(
                                text = "Atualizar para ${release.tagName}",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                    is UpdateUiState.ReadyToInstall -> {
                        val release = updateState.release
                        val apkFile = updateState.apkFile
                        Button(
                            onClick = {
                                onInstallReadyApk(release, apkFile)
                                onDismiss()
                            },
                            enabled = !saving,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(44.dp),
                            shape = RoundedCornerShape(50),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TunnelColors.TextPrimary,
                                contentColor = TunnelColors.Background,
                                disabledContainerColor = TunnelColors.SurfaceControl,
                                disabledContentColor = TunnelColors.TextMuted,
                            ),
                        ) {
                            Text(
                                text = "Instalar ${release.tagName}",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                    else -> Unit
                }
            }
        }
    }

    if (confirmWipe) {
        AlertDialog(
            onDismissRequest = {
                if (!saving && pendingPrefWrites == 0) confirmWipe = false
            },
            shape = RoundedCornerShape(20.dp),
            containerColor = TunnelColors.SurfaceCard,
            tonalElevation = 0.dp,
            titleContentColor = TunnelColors.TextPrimary,
            textContentColor = TunnelColors.TextSecondary,
            title = {
                Text(
                    text = "Apagar cofre seguro?",
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = TunnelColors.TextPrimary,
                )
            },
            text = {
                Text(
                    text = "Isso remove a configuração cifrada, a chave do Android Keystore e para o túnel. Você precisará importar o arquivo .ctbundle novamente.",
                    fontSize = 13.sp,
                    color = TunnelColors.TextSecondary,
                )
            },
            confirmButton = {
                OutlinedButton(
                    onClick = {
                        confirmWipe = false
                        saving = true
                        errorMessage = null
                        serviceClient.stop()
                        persistenceScope.launch {
                            val result = withContext(Dispatchers.IO) {
                                runCatching { vault.clear() }
                            }
                            withContext(Dispatchers.Main.immediate) {
                                saving = false
                                if (result.isSuccess) {
                                    onVaultWiped()
                                } else {
                                    errorMessage = "Falha ao apagar o cofre: ${
                                        result.exceptionOrNull()?.message ?: "erro desconhecido"
                                    }"
                                }
                            }
                        }
                    },
                    shape = RoundedCornerShape(50),
                    border = BorderStroke(1.dp, TunnelColors.StatusCoral.copy(alpha = 0.5f)),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = TunnelColors.StatusCoral,
                    ),
                ) {
                    Text("Apagar", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { confirmWipe = false },
                    enabled = !saving,
                ) {
                    Text(
                        text = "Cancelar",
                        color = TunnelColors.TextSecondary,
                    )
                }
            },
        )
    }
}

@Composable
private fun DurationOptionChip(
    seconds: Int,
    label: String,
    selectedSeconds: Int,
    enabled: Boolean,
    onSelect: (Int) -> Unit,
) {
    val selected = seconds == selectedSeconds
    FilterChip(
        selected = selected,
        onClick = { onSelect(seconds) },
        label = {
            Text(
                text = label,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
            )
        },
        enabled = enabled,
        shape = RoundedCornerShape(50),
        colors = FilterChipDefaults.filterChipColors(
            containerColor = TunnelColors.SurfaceCard,
            labelColor = TunnelColors.TextSecondary,
            selectedContainerColor = TunnelColors.SurfaceControl,
            selectedLabelColor = TunnelColors.TextPrimary,
            disabledContainerColor = TunnelColors.SurfaceCard,
            disabledLabelColor = TunnelColors.TextMuted,
            disabledSelectedContainerColor = TunnelColors.SurfaceControl,
        ),
        elevation = null,
        border = FilterChipDefaults.filterChipBorder(
            enabled = enabled,
            selected = selected,
            borderColor = TunnelColors.BorderSubtle,
            selectedBorderColor = TunnelColors.TextPrimary,
            disabledBorderColor = TunnelColors.BorderSubtle,
            disabledSelectedBorderColor = TunnelColors.BorderControl,
            borderWidth = 1.dp,
            selectedBorderWidth = 1.dp,
        ),
    )
}

@Composable
private fun UpdateStatusLine(updateState: UpdateUiState) {
    val text: String
    val color: Color
    when (updateState) {
        is UpdateUiState.Idle -> {
            text = "Verificação sob demanda via GitHub Releases (SHA-256)."
            color = TunnelColors.TextSecondary
        }
        is UpdateUiState.Checking -> {
            text = "Verificando atualizações..."
            color = TunnelColors.TextSecondary
        }
        is UpdateUiState.UpToDate -> {
            text = "Atualizado (v${BuildConfig.VERSION_NAME})"
            color = TunnelColors.TextPrimary
        }
        is UpdateUiState.Available -> {
            text = "Nova versão ${updateState.release.tagName} disponível"
            color = TunnelColors.TextPrimary
        }
        is UpdateUiState.Downloading -> {
            text = "Baixando ${updateState.release.tagName}..."
            color = TunnelColors.TextSecondary
        }
        is UpdateUiState.Installing -> {
            text = "Instalando ${updateState.release.tagName}..."
            color = TunnelColors.TextSecondary
        }
        is UpdateUiState.ReadyToInstall -> {
            text = "${updateState.release.tagName} pronto para instalar (SHA-256 verificado)"
            color = TunnelColors.TextPrimary
        }
        is UpdateUiState.Error -> {
            text = updateState.message
            color = TunnelColors.StatusCoral
        }
    }
    Text(
        text = text,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium,
        color = color,
    )
}

@Composable
private fun UpdateStatusDetail(updateState: UpdateUiState) {
    when (updateState) {
        is UpdateUiState.Available -> {
            updateState.errorMessage?.let { message ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    color = TunnelColors.StatusCoralDim,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, TunnelColors.StatusCoral.copy(alpha = 0.35f)),
                ) {
                    Text(
                        text = message,
                        modifier = Modifier.padding(10.dp),
                        fontSize = 12.sp,
                        color = TunnelColors.TextPrimary,
                    )
                }
            }
        }
        is UpdateUiState.Downloading -> {
            val fraction = updateState.progress ?: if (updateState.totalBytes > 0L) {
                (updateState.bytesRead.toFloat() / updateState.totalBytes.toFloat()).coerceIn(0f, 1f)
            } else {
                null
            }
            if (fraction != null) {
                LinearProgressIndicator(
                    progress = { fraction.coerceIn(0f, 1f) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp),
                    color = TunnelColors.TextPrimary,
                    trackColor = TunnelColors.QuotaTrack,
                    strokeCap = StrokeCap.Round,
                    gapSize = 0.dp,
                    drawStopIndicator = {},
                )
            } else {
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp),
                    color = TunnelColors.TextPrimary,
                    trackColor = TunnelColors.QuotaTrack,
                    strokeCap = StrokeCap.Round,
                    gapSize = 0.dp,
                )
            }
            val progressLabel = if (updateState.totalBytes > 0L) {
                "${formatBytes(updateState.bytesRead)} / ${formatBytes(updateState.totalBytes)}"
            } else {
                "${formatBytes(updateState.bytesRead)} baixados"
            }
            Text(
                text = progressLabel,
                fontSize = 11.sp,
                color = TunnelColors.TextMuted,
            )
        }
        is UpdateUiState.Installing -> {
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(4.dp),
                color = TunnelColors.TextPrimary,
                trackColor = TunnelColors.QuotaTrack,
                strokeCap = StrokeCap.Round,
                gapSize = 0.dp,
            )
            Text(
                text = updateState.message,
                fontSize = 12.sp,
                color = TunnelColors.TextSecondary,
            )
        }
        is UpdateUiState.ReadyToInstall -> {
            updateState.infoMessage?.let { message ->
                Text(
                    text = message,
                    fontSize = 12.sp,
                    color = TunnelColors.TextSecondary,
                )
            }
        }
        else -> Unit
    }
}

@Composable
private fun SettingsToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .toggleable(
                value = checked,
                enabled = enabled,
                role = Role.Switch,
                onValueChange = onCheckedChange,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = title,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                color = TunnelColors.TextPrimary,
            )
            Text(
                text = subtitle,
                fontSize = 12.sp,
                color = TunnelColors.TextSecondary,
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = null,
            enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = TunnelColors.Background,
                checkedTrackColor = TunnelColors.TextPrimary,
                checkedBorderColor = TunnelColors.TextPrimary,
                uncheckedThumbColor = TunnelColors.TextSecondary,
                uncheckedTrackColor = TunnelColors.SurfaceControl,
                uncheckedBorderColor = TunnelColors.BorderControl,
                disabledCheckedThumbColor = TunnelColors.Background,
                disabledCheckedTrackColor = TunnelColors.TextMuted,
                disabledCheckedBorderColor = TunnelColors.TextMuted,
                disabledUncheckedThumbColor = TunnelColors.TextMuted,
                disabledUncheckedTrackColor = TunnelColors.SurfaceControl,
                disabledUncheckedBorderColor = TunnelColors.BorderSubtle,
            ),
        )
    }
}
