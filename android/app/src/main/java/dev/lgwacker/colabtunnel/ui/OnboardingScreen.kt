package dev.lgwacker.colabtunnel.ui

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.lgwacker.colabtunnel.mobile.Mobile
import dev.lgwacker.colabtunnel.security.Vault
import dev.lgwacker.colabtunnel.ui.theme.TunnelColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream

private const val MAX_BUNDLE_BYTES = 8 * 1024 * 1024

@Composable
fun OnboardingScreen(
    vault: Vault,
    initialError: String?,
    onStartOrReloadTunnel: () -> Unit,
    onImported: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedUri by remember { mutableStateOf<Uri?>(null) }
    var selectedName by remember { mutableStateOf<String?>(null) }
    var passphrase by remember { mutableStateOf("") }
    var showPassphrase by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf(initialError) }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            selectedUri = uri
            selectedName = queryDisplayName(context, uri)
            errorMessage = null
        }
    }

    fun submit() {
        if (busy) return
        val uri = selectedUri
        if (uri == null) {
            errorMessage = "Selecione um arquivo .ctbundle primeiro."
            return
        }
        if (passphrase.isEmpty()) {
            errorMessage = "Digite a senha do bundle."
            return
        }
        busy = true
        errorMessage = null
        val secret = passphrase
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val bytes = readBundleBytes(context, uri)
                    val configJson = Mobile.decryptBundle(bytes, secret)
                    // Ensure the decrypted payload is valid JSON and encrypt it into the vault.
                    JSONObject(configJson)
                    vault.saveConfigJson(configJson)
                }
            }
            busy = false
            if (result.isSuccess) {
                passphrase = ""
                onStartOrReloadTunnel()
                onImported()
            } else {
                errorMessage = buildOnboardingError(result.exceptionOrNull())
            }
        }
    }

    val textFieldColors = remember {
        OutlinedTextFieldDefaults.colors(
            focusedTextColor = TunnelColors.TextPrimary,
            unfocusedTextColor = TunnelColors.TextPrimary,
            disabledTextColor = TunnelColors.TextMuted,
            focusedContainerColor = TunnelColors.Background,
            unfocusedContainerColor = TunnelColors.Background,
            disabledContainerColor = TunnelColors.Background,
            cursorColor = TunnelColors.TextPrimary,
            focusedBorderColor = TunnelColors.TextPrimary,
            unfocusedBorderColor = TunnelColors.BorderControl,
            disabledBorderColor = TunnelColors.BorderSubtle,
            focusedLabelColor = TunnelColors.TextSecondary,
            unfocusedLabelColor = TunnelColors.TextMuted,
            disabledLabelColor = TunnelColors.TextMuted,
        )
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(TunnelColors.Background),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Surface(
                modifier = Modifier.size(72.dp),
                shape = RoundedCornerShape(20.dp),
                color = TunnelColors.SurfaceCard,
                border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    TunnelMark(
                        modifier = Modifier.size(40.dp),
                        color = TunnelColors.TextPrimary,
                    )
                }
            }
            Spacer(Modifier.height(18.dp))
            Text(
                text = "Colab Tunnel",
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.SemiBold,
                color = TunnelColors.TextPrimary,
            )
            Spacer(Modifier.height(8.dp))
            Text(
                text = "Seu túnel SSH sob demanda para a VM Colab, com o mínimo de bateria.",
                style = MaterialTheme.typography.bodyMedium,
                color = TunnelColors.TextSecondary,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(24.dp))

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = TunnelColors.SurfaceCard,
                border = BorderStroke(1.dp, TunnelColors.BorderSubtle),
            ) {
                Column(modifier = Modifier.padding(20.dp)) {
                    Text(
                        text = "1. Arquivo de configuração",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = TunnelColors.TextPrimary,
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = "Selecione o arquivo .ctbundle gerado para este dispositivo.",
                        style = MaterialTheme.typography.bodySmall,
                        color = TunnelColors.TextSecondary,
                    )
                    Spacer(Modifier.height(12.dp))
                    Button(
                        onClick = { filePicker.launch(arrayOf("*/*")) },
                        enabled = !busy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(44.dp),
                        shape = RoundedCornerShape(50),
                        border = BorderStroke(
                            1.dp,
                            if (busy) TunnelColors.BorderSubtle else TunnelColors.BorderControl,
                        ),
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = TunnelColors.SurfaceControl,
                            contentColor = TunnelColors.TextPrimary,
                            disabledContainerColor = TunnelColors.SurfaceControl,
                            disabledContentColor = TunnelColors.TextMuted,
                        ),
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Lock,
                            contentDescription = null,
                            modifier = Modifier.size(17.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = if (selectedUri == null) "Selecionar .ctbundle" else "Trocar arquivo",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Medium,
                            maxLines = 1,
                        )
                    }
                    selectedName?.let { name ->
                        Spacer(Modifier.height(10.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Filled.CheckCircle,
                                contentDescription = null,
                                tint = TunnelColors.TextPrimary,
                                modifier = Modifier.size(15.dp),
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = name,
                                style = MaterialTheme.typography.bodySmall,
                                color = TunnelColors.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }

                    Spacer(Modifier.height(20.dp))
                    Text(
                        text = "2. Senha do bundle",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = TunnelColors.TextPrimary,
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = {
                            passphrase = it
                            if (errorMessage != null) errorMessage = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                        singleLine = true,
                        label = { Text("Senha") },
                        placeholder = { Text("Digite a senha secreta") },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Filled.Lock,
                                contentDescription = null,
                                tint = TunnelColors.TextSecondary,
                            )
                        },
                        trailingIcon = {
                            IconButton(onClick = { showPassphrase = !showPassphrase }) {
                                Icon(
                                    imageVector = if (showPassphrase) {
                                        Icons.Rounded.VisibilityOff
                                    } else {
                                        Icons.Rounded.Visibility
                                    },
                                    contentDescription = if (showPassphrase) {
                                        "Ocultar senha"
                                    } else {
                                        "Mostrar senha"
                                    },
                                    tint = TunnelColors.TextSecondary,
                                )
                            }
                        },
                        visualTransformation = if (showPassphrase) {
                            VisualTransformation.None
                        } else {
                            PasswordVisualTransformation()
                        },
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            imeAction = ImeAction.Done,
                        ),
                        keyboardActions = KeyboardActions(onDone = { submit() }),
                        shape = RoundedCornerShape(12.dp),
                        colors = textFieldColors,
                    )
                }
            }

            errorMessage?.let { message ->
                Spacer(Modifier.height(16.dp))
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    color = TunnelColors.StatusCoralDim,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, TunnelColors.StatusCoral.copy(alpha = 0.35f)),
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Warning,
                            contentDescription = null,
                            tint = TunnelColors.StatusCoral,
                            modifier = Modifier.size(17.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Text(
                            text = message,
                            style = MaterialTheme.typography.bodySmall,
                            color = TunnelColors.TextPrimary,
                        )
                    }
                }
            }

            Spacer(Modifier.height(20.dp))
            Button(
                onClick = { submit() },
                enabled = !busy && selectedUri != null && passphrase.isNotEmpty(),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape = RoundedCornerShape(50),
                colors = ButtonDefaults.buttonColors(
                    containerColor = TunnelColors.TextPrimary,
                    contentColor = TunnelColors.Background,
                    disabledContainerColor = TunnelColors.SurfaceControl,
                    disabledContentColor = TunnelColors.TextMuted,
                ),
            ) {
                if (busy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = TunnelColors.TextSecondary,
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(
                        text = "Descriptografando...",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                } else {
                    Icon(
                        imageVector = Icons.Rounded.Bolt,
                        contentDescription = null,
                        modifier = Modifier.size(19.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "Importar e ativar túnel",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
            Spacer(Modifier.height(16.dp))
            Text(
                text = "O bundle é descriptografado localmente (PBKDF2 + ChaCha20-Poly1305) e guardado cifrado com AES-256-GCM no Android Keystore. Nada é enviado para servidores.",
                style = MaterialTheme.typography.bodySmall,
                color = TunnelColors.TextMuted,
                textAlign = TextAlign.Center,
            )
        }
    }
}

private fun readBundleBytes(context: Context, uri: Uri): ByteArray {
    val output = ByteArrayOutputStream()
    val input = context.contentResolver.openInputStream(uri)
        ?: throw IllegalStateException("Não foi possível abrir o arquivo selecionado")
    input.use { stream ->
        val buffer = ByteArray(16 * 1024)
        var total = 0
        while (true) {
            val read = stream.read(buffer)
            if (read < 0) break
            total += read
            if (total > MAX_BUNDLE_BYTES) {
                throw IllegalArgumentException("Arquivo .ctbundle muito grande (máximo 8 MB)")
            }
            output.write(buffer, 0, read)
        }
    }
    val bytes = output.toByteArray()
    if (bytes.isEmpty()) {
        throw IllegalArgumentException("Arquivo .ctbundle vazio")
    }
    return bytes
}

private fun queryDisplayName(context: Context, uri: Uri): String {
    return try {
        context.contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME),
            null,
            null,
            null,
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (index >= 0) cursor.getString(index) else null
            } else {
                null
            }
        } ?: uri.lastPathSegment ?: "arquivo.ctbundle"
    } catch (_: Exception) {
        uri.lastPathSegment ?: "arquivo.ctbundle"
    }
}

private fun buildOnboardingError(error: Throwable?): String {
    val detail = error?.message?.trim().orEmpty()
    val base = when {
        error is JSONException ->
            "O arquivo foi descriptografado, mas não contém uma configuração JSON válida."
        detail.contains("passphrase", ignoreCase = true) ||
            detail.contains("decrypt", ignoreCase = true) ||
            detail.contains("authentication", ignoreCase = true) ||
            detail.contains("cipher", ignoreCase = true) ||
            detail.contains("envelope", ignoreCase = true) ->
            "Não foi possível abrir o bundle. Verifique a senha e o arquivo .ctbundle."
        else -> "Falha ao importar o bundle."
    }
    return if (detail.isNotEmpty()) "$base\nDetalhe: $detail" else base
}
