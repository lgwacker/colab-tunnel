package dev.lgwacker.colabtunnel.ui

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.lgwacker.colabtunnel.BuildConfig
import dev.lgwacker.colabtunnel.model.formatBytes
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.service.TunnelForegroundService
import dev.lgwacker.colabtunnel.ui.theme.TunnelColors
import dev.lgwacker.colabtunnel.updater.ReleaseInfo
import dev.lgwacker.colabtunnel.updater.UpdateUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsSheet(
    vault: Vault,
    updateState: UpdateUiState,
    onCheckUpdates: () -> Unit,
    onStartUpdate: (ReleaseInfo) -> Unit,
    onInstallReadyApk: (ReleaseInfo, File) -> Unit,
    onDismiss: () -> Unit,
    onReimportBundle: () -> Unit,
    onVaultWiped: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var idleTimeout by remember { mutableStateOf(300) }
    var opencodeEnabled by remember { mutableStateOf(true) }
    var socksEnabled by remember { mutableStateOf(true) }
    var loading by remember { mutableStateOf(true) }
    var saving by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var confirmWipe by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        val result = withContext(Dispatchers.IO) {
            runCatching { vault.loadTunnelSettings() }
        }
        val settings = result.getOrNull()
        if (settings != null) {
            idleTimeout = settings.idleTimeoutSeconds
            opencodeEnabled = settings.opencodeEnabled
            socksEnabled = settings.socksEnabled
        } else {
            errorMessage = "Não foi possível ler as configurações do cofre: ${
                result.exceptionOrNull()?.message ?: "erro desconhecido"
            }"
        }
        loading = false
    }

    fun save() {
        if (saving || loading) return
        saving = true
        errorMessage = null
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    vault.updateTunnelSettings(
                        idleTimeoutSeconds = idleTimeout,
                        opencodeEnabled = opencodeEnabled,
                        socksEnabled = socksEnabled,
                    )
                }
            }
            saving = false
            if (result.isSuccess) {
                TunnelForegroundService.startOrReload(context.applicationContext)
                Toast.makeText(context, "Configurações aplicadas", Toast.LENGTH_SHORT).show()
                onDismiss()
            } else {
                errorMessage = "Falha ao salvar: ${
                    result.exceptionOrNull()?.message ?: "erro desconhecido"
                }"
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = { if (!saving) onDismiss() },
        sheetState = sheetState,
        containerColor = TunnelColors.Card,
        contentColor = MaterialTheme.colorScheme.onSurface,
        dragHandle = { BottomSheetDefaults.DragHandle(color = TunnelColors.Border) },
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
                    imageVector = Icons.Filled.Settings,
                    contentDescription = null,
                    tint = TunnelColors.Emerald,
                    modifier = Modifier.size(22.dp),
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = "Configurações",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Timeout de ociosidade",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = "Tempo sem atividade antes de dormir o túnel. 0 = nunca dormir.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IdleTimeoutChip(60, "1 min", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                    IdleTimeoutChip(300, "5 min", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                    IdleTimeoutChip(600, "10 min", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    IdleTimeoutChip(900, "15 min", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                    IdleTimeoutChip(0, "Nunca", idleTimeout, enabled = !loading && !saving) { idleTimeout = it }
                }
            }

            HorizontalDivider(color = TunnelColors.Border)

            SettingsToggleRow(
                title = "Encaminhar OpenCode (:49377)",
                subtitle = "Encaminha a porta local 49377 para o OpenCode na VM.",
                checked = opencodeEnabled,
                enabled = !loading && !saving,
                onCheckedChange = { opencodeEnabled = it },
            )

            HorizontalDivider(color = TunnelColors.Border)

            SettingsToggleRow(
                title = "Proxy reverso SOCKS5 (:49379)",
                subtitle = "Expõe a internet do celular para a VM em 127.0.0.1:49379 (LAN privada bloqueada).",
                checked = socksEnabled,
                enabled = !loading && !saving,
                onCheckedChange = { socksEnabled = it },
            )

            errorMessage?.let { message ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    color = TunnelColors.RedDim.copy(alpha = 0.55f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, TunnelColors.Red.copy(alpha = 0.4f)),
                ) {
                    Text(
                        text = message,
                        modifier = Modifier.padding(12.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFECACA),
                    )
                }
            }

            Button(
                onClick = { save() },
                enabled = !loading && !saving,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TunnelColors.Emerald,
                    contentColor = Color(0xFF03140E),
                    disabledContainerColor = TunnelColors.EmeraldDim.copy(alpha = 0.4f),
                    disabledContentColor = TunnelColors.Slate,
                ),
            ) {
                if (saving) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = Color(0xFF03140E),
                    )
                    Spacer(Modifier.width(8.dp))
                }
                Text(
                    text = if (saving) "Salvando..." else "Salvar e aplicar",
                    fontWeight = FontWeight.SemiBold,
                )
            }

            HorizontalDivider(color = TunnelColors.Border)

            OutlinedButton(
                onClick = onReimportBundle,
                enabled = !saving,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, TunnelColors.Border),
            ) {
                Icon(
                    imageVector = Icons.Filled.Refresh,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text("Reimportar bundle (.ctbundle)", fontWeight = FontWeight.Medium)
            }

            OutlinedButton(
                onClick = { confirmWipe = true },
                enabled = !saving,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, TunnelColors.Red.copy(alpha = 0.45f)),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = TunnelColors.Red),
            ) {
                Icon(
                    imageVector = Icons.Filled.Delete,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp),
                )
                Spacer(Modifier.width(8.dp))
                Text("Apagar cofre e parar túnel", fontWeight = FontWeight.Medium)
            }

            HorizontalDivider(color = TunnelColors.Border)

            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Atualizações",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = "Versão atual: v${BuildConfig.VERSION_NAME}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                UpdateStatusLine(updateState = updateState)
                UpdateStatusDetail(updateState = updateState)

                val updateBusy = updateState is UpdateUiState.Checking ||
                    updateState is UpdateUiState.Downloading
                OutlinedButton(
                    onClick = onCheckUpdates,
                    enabled = !updateBusy && !saving,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, TunnelColors.Border),
                ) {
                    Icon(
                        imageVector = Icons.Filled.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Verificar atualizações", fontWeight = FontWeight.Medium)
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
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TunnelColors.Cyan,
                                contentColor = Color(0xFF04222B),
                            ),
                        ) {
                            Text(
                                text = "Atualizar para ${release.tagName}",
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
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = TunnelColors.Cyan,
                                contentColor = Color(0xFF04222B),
                            ),
                        ) {
                            Text(
                                text = "Instalar ${release.tagName}",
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
            onDismissRequest = { if (!saving) confirmWipe = false },
            containerColor = TunnelColors.Card,
            titleContentColor = MaterialTheme.colorScheme.onSurface,
            textContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
            title = { Text("Apagar cofre seguro?") },
            text = {
                Text("Isso remove a configuração cifrada, a chave do Android Keystore e para o túnel. Você precisará importar o arquivo .ctbundle novamente.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmWipe = false
                        saving = true
                        errorMessage = null
                        TunnelForegroundService.stop(context.applicationContext)
                        scope.launch {
                            val result = withContext(Dispatchers.IO) {
                                runCatching { vault.clear() }
                            }
                            saving = false
                            if (result.isSuccess) {
                                onVaultWiped()
                            } else {
                                errorMessage = "Falha ao apagar o cofre: ${
                                    result.exceptionOrNull()?.message ?: "erro desconhecido"
                                }"
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = TunnelColors.Red,
                        contentColor = Color(0xFF2B0606),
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
                    Text("Cancelar", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            },
        )
    }
}

@Composable
private fun IdleTimeoutChip(
    seconds: Int,
    label: String,
    selectedSeconds: Int,
    enabled: Boolean,
    onSelect: (Int) -> Unit,
) {
    FilterChip(
        selected = seconds == selectedSeconds,
        onClick = { onSelect(seconds) },
        label = { Text(label) },
        enabled = enabled,
    )
}

@Composable
private fun UpdateStatusLine(updateState: UpdateUiState) {
    val text: String
    val color: Color
    when (updateState) {
        is UpdateUiState.Idle -> {
            text = "Verificação sob demanda via GitHub Releases (SHA-256)."
            color = MaterialTheme.colorScheme.onSurfaceVariant
        }
        is UpdateUiState.Checking -> {
            text = "Verificando atualizações..."
            color = TunnelColors.Cyan
        }
        is UpdateUiState.UpToDate -> {
            text = "Atualizado (v${BuildConfig.VERSION_NAME})"
            color = TunnelColors.Emerald
        }
        is UpdateUiState.Available -> {
            text = "Nova versão ${updateState.release.tagName} disponível"
            color = TunnelColors.Cyan
        }
        is UpdateUiState.Downloading -> {
            text = "Baixando ${updateState.release.tagName}..."
            color = TunnelColors.Cyan
        }
        is UpdateUiState.ReadyToInstall -> {
            text = "${updateState.release.tagName} pronto para instalar (SHA-256 verificado)"
            color = TunnelColors.Emerald
        }
        is UpdateUiState.Error -> {
            text = updateState.message
            color = TunnelColors.Red
        }
    }
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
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
                    color = TunnelColors.RedDim.copy(alpha = 0.55f),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, TunnelColors.Red.copy(alpha = 0.4f)),
                ) {
                    Text(
                        text = message,
                        modifier = Modifier.padding(10.dp),
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFECACA),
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
                    color = TunnelColors.Cyan,
                    trackColor = TunnelColors.Border,
                )
            } else {
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(4.dp),
                    color = TunnelColors.Cyan,
                    trackColor = TunnelColors.Border,
                )
            }
            val progressLabel = if (updateState.totalBytes > 0L) {
                "${formatBytes(updateState.bytesRead)} / ${formatBytes(updateState.totalBytes)}"
            } else {
                "${formatBytes(updateState.bytesRead)} baixados"
            }
            Text(
                text = progressLabel,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        is UpdateUiState.ReadyToInstall -> {
            updateState.infoMessage?.let { message ->
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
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
        modifier = Modifier.fillMaxWidth(),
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
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color(0xFF03140E),
                checkedTrackColor = TunnelColors.Emerald,
                uncheckedThumbColor = TunnelColors.Slate,
                uncheckedTrackColor = TunnelColors.CardElevated,
                uncheckedBorderColor = TunnelColors.Border,
            ),
        )
    }
}
