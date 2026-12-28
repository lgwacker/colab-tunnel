package dev.lgwacker.colabtunnel.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import dev.lgwacker.colabtunnel.model.TunnelPorts
import dev.lgwacker.colabtunnel.model.TunnelStatus
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** OAuth client credentials extracted from the encrypted config. */
data class OAuthCredentials(
    val clientId: String,
    val clientSecret: String,
)

/** User-tunable tunnel settings backed by the encrypted config. */
data class TunnelSettings(
    val idleTimeoutSeconds: Int = 300,
    val reconnectGraceSeconds: Int = TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS,
    val opencodeEnabled: Boolean = true,
    val socksEnabled: Boolean = true,
)

/**
 * Hardware-backed vault for the decrypted bundle configuration.
 *
 * The AES-256-GCM key lives in Android Keystore (StrongBox when available,
 * falling back to the TEE). Ciphertext is stored as `12-byte IV || ciphertext + 16-byte tag`
 * in `filesDir/vault.enc` using an atomic `.tmp` + rename replacement.
 */
class Vault(context: Context) {

    private val appContext = context.applicationContext

    fun hasConfig(): Boolean = synchronized(LOCK) {
        val file = vaultFile()
        file.isFile && file.length() > 0L
    }

    fun saveConfigJson(json: String) {
        val normalized = json.trim()
        if (normalized.isEmpty()) {
            throw IllegalArgumentException("Configuração JSON vazia")
        }
        // Validate before encrypting so a malformed payload can never brick the vault.
        JSONObject(normalized)
        synchronized(LOCK) {
            writeAtomic(encrypt(normalized))
        }
    }

    fun loadConfigJson(): String? = synchronized(LOCK) {
        val file = vaultFile()
        if (!file.exists()) {
            null
        } else {
            val payload = file.readBytes()
            if (payload.isEmpty()) {
                throw IOException("Cofre seguro vazio")
            }
            decrypt(payload)
        }
    }

    fun clear() {
        synchronized(LOCK) {
            val target = vaultFile()
            val tmp = tmpFile()
            if (tmp.exists() && !tmp.delete()) {
                throw IOException("Não foi possível remover o arquivo temporário do cofre")
            }
            if (target.exists() && !target.delete()) {
                throw IOException("Não foi possível remover o cofre seguro")
            }
            try {
                val keyStore = loadKeyStore()
                if (keyStore.containsAlias(KEY_ALIAS)) {
                    keyStore.deleteEntry(KEY_ALIAS)
                }
            } catch (e: Exception) {
                Log.w(TAG, "Não foi possível remover a chave do AndroidKeyStore", e)
            }
        }
    }

    fun updateOAuthRefreshToken(refreshToken: String) {
        if (refreshToken.isBlank()) {
            throw IllegalArgumentException("refresh_token não pode ser vazio")
        }
        synchronized(LOCK) {
            val current = loadConfigJson()
                ?: throw IllegalStateException("Configuração não encontrada no cofre seguro")
            val root = JSONObject(current)
            val oauth = root.optJSONObject("oauth") ?: JSONObject().also { root.put("oauth", it) }
            oauth.put("refresh_token", refreshToken.trim())
            saveConfigJson(root.toString())
        }
    }

    fun loadOAuthCredentials(): OAuthCredentials? {
        val raw = loadConfigJson() ?: return null
        val oauth = JSONObject(raw).optJSONObject("oauth") ?: return null
        val clientId = oauth.optString("client_id", "").trim()
        val clientSecret = oauth.optString("client_secret", "").trim()
        if (clientId.isEmpty() || clientSecret.isEmpty()) return null
        return OAuthCredentials(clientId = clientId, clientSecret = clientSecret)
    }

    fun loadTunnelSettings(): TunnelSettings {
        val raw = loadConfigJson()
            ?: throw IllegalStateException("Configuração não encontrada no cofre seguro")
        val root = JSONObject(raw)
        val forwards = root.optJSONArray("forwards")
        val reconnectGraceSeconds = if (
            root.has("reconnect_grace_seconds") && !root.isNull("reconnect_grace_seconds")
        ) {
            root.optInt(
                "reconnect_grace_seconds",
                TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS,
            ).coerceAtLeast(0)
        } else {
            TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS
        }
        return TunnelSettings(
            idleTimeoutSeconds = root.optInt("idle_timeout_seconds", 300).coerceAtLeast(0),
            reconnectGraceSeconds = reconnectGraceSeconds,
            opencodeEnabled = resolveOpencodeEnabled(forwards),
            socksEnabled = root.optInt("reverse_socks_port", 0) > 0,
        )
    }

    fun updateTunnelSettings(
        idleTimeoutSeconds: Int,
        reconnectGraceSeconds: Int = TunnelStatus.DEFAULT_RECONNECT_GRACE_SECONDS,
        opencodeEnabled: Boolean,
        socksEnabled: Boolean,
    ) {
        synchronized(LOCK) {
            val current = loadConfigJson()
                ?: throw IllegalStateException("Configuração não encontrada no cofre seguro")
            val root = JSONObject(current)

            // Matches bundle.Payload.idle_timeout_seconds in the Go core.
            root.put("idle_timeout_seconds", idleTimeoutSeconds.coerceAtLeast(0))

            // Matches bundle.Payload.reconnect_grace_seconds in the Go core.
            root.put("reconnect_grace_seconds", reconnectGraceSeconds.coerceAtLeast(0))

            // Matches bundle.Payload.forwards[] (ForwardRule.name == "opencode").
            val forwards = root.optJSONArray("forwards")
            if (forwards != null) {
                var matchedByName = false
                for (i in 0 until forwards.length()) {
                    val rule = forwards.optJSONObject(i) ?: continue
                    if (isNamedOpencode(rule)) {
                        rule.put("enabled", opencodeEnabled)
                        matchedByName = true
                    }
                }
                if (!matchedByName) {
                    for (i in 0 until forwards.length()) {
                        val rule = forwards.optJSONObject(i) ?: continue
                        if (isFallbackOpencode(rule)) {
                            rule.put("enabled", opencodeEnabled)
                        }
                    }
                }
            }

            // Matches bundle.Payload.reverse_socks_port: 0 disables the reverse SOCKS proxy.
            val currentSocksPort = root.optInt("reverse_socks_port", 0)
            val nextSocksPort = if (socksEnabled) {
                if (currentSocksPort > 0) currentSocksPort else TunnelPorts.SOCKS5
            } else {
                0
            }
            root.put("reverse_socks_port", nextSocksPort)

            saveConfigJson(root.toString())
        }
    }

    private fun resolveOpencodeEnabled(forwards: JSONArray?): Boolean {
        if (forwards == null) return false
        var matchedByName = false
        var enabled = false
        for (i in 0 until forwards.length()) {
            val rule = forwards.optJSONObject(i) ?: continue
            if (isNamedOpencode(rule)) {
                matchedByName = true
                if (rule.optBoolean("enabled", false)) enabled = true
            }
        }
        if (matchedByName) return enabled
        for (i in 0 until forwards.length()) {
            val rule = forwards.optJSONObject(i) ?: continue
            if (isFallbackOpencode(rule) && rule.optBoolean("enabled", false)) return true
        }
        return false
    }

    private fun isNamedOpencode(rule: JSONObject): Boolean =
        rule.optString("name", "").trim().equals("opencode", ignoreCase = true)

    private fun isFallbackOpencode(rule: JSONObject): Boolean {
        val name = rule.optString("name", "").trim()
        if (name.equals("t3", ignoreCase = true)) return false
        return rule.optInt("local_port", -1) == TunnelPorts.OPENCODE
    }

    private fun encrypt(plaintext: String): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv ?: throw IllegalStateException("Android Keystore não forneceu IV AES-GCM")
        if (iv.size != GCM_IV_LENGTH_BYTES) {
            throw IllegalStateException("IV AES-GCM inesperado (${iv.size} bytes)")
        }
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        return ByteArray(GCM_IV_LENGTH_BYTES + ciphertext.size).also { out ->
            System.arraycopy(iv, 0, out, 0, GCM_IV_LENGTH_BYTES)
            System.arraycopy(ciphertext, 0, out, GCM_IV_LENGTH_BYTES, ciphertext.size)
        }
    }

    private fun decrypt(payload: ByteArray): String {
        if (payload.size <= GCM_IV_LENGTH_BYTES + GCM_TAG_LENGTH_BYTES) {
            throw SecurityException("Cofre seguro truncado ou inválido")
        }
        val iv = payload.copyOfRange(0, GCM_IV_LENGTH_BYTES)
        val ciphertext = payload.copyOfRange(GCM_IV_LENGTH_BYTES, payload.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
    }

    private fun writeAtomic(payload: ByteArray) {
        val dir = appContext.filesDir
        if (!dir.exists() && !dir.mkdirs()) {
            throw IOException("Não foi possível criar o diretório do cofre")
        }
        val target = vaultFile()
        val tmp = tmpFile()
        try {
            FileOutputStream(tmp).use { out ->
                out.write(payload)
                out.flush()
                out.fd.sync()
            }
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } finally {
            if (tmp.exists()) {
                tmp.delete()
            }
        }
    }

    private fun vaultFile(): File = File(appContext.filesDir, VAULT_FILE_NAME)

    private fun tmpFile(): File = File(appContext.filesDir, TMP_VAULT_FILE_NAME)

    private fun loadKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply { load(null) }

    private fun getOrCreateKey(): SecretKey {
        val keyStore = loadKeyStore()
        val existing = keyStore.getKey(KEY_ALIAS, null)
        if (existing != null) {
            return existing as? SecretKey
                ?: throw IllegalStateException("Chave existente no AndroidKeyStore não é AES")
        }

        return try {
            generateAesKey(useStrongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            Log.w(TAG, "StrongBox indisponível; usando TEE padrão", e)
            deleteKeyIfPresent(keyStore)
            generateAesKey(useStrongBox = false)
        } catch (e: ProviderException) {
            Log.w(TAG, "Falha ao gerar chave StrongBox; usando TEE padrão", e)
            deleteKeyIfPresent(keyStore)
            generateAesKey(useStrongBox = false)
        }
    }

    private fun generateAesKey(useStrongBox: Boolean): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE_PROVIDER)
        val specBuilder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(AES_KEY_SIZE_BITS)
            .setUserAuthenticationRequired(false)
            .setRandomizedEncryptionRequired(true)
        if (useStrongBox) {
            specBuilder.setIsStrongBoxBacked(true)
        }
        generator.init(specBuilder.build())
        return generator.generateKey()
    }

    private fun deleteKeyIfPresent(keyStore: KeyStore) {
        try {
            if (keyStore.containsAlias(KEY_ALIAS)) {
                keyStore.deleteEntry(KEY_ALIAS)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Não foi possível remover alias parcial do StrongBox", e)
        }
    }

    companion object {
        private const val TAG = "Vault"
        private const val ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "colab_tunnel_vault_aes256_gcm_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AES_KEY_SIZE_BITS = 256
        private const val GCM_IV_LENGTH_BYTES = 12
        private const val GCM_TAG_BITS = 128
        private const val GCM_TAG_LENGTH_BYTES = 16
        private const val VAULT_FILE_NAME = "vault.enc"
        private const val TMP_VAULT_FILE_NAME = "vault.enc.tmp"
        private val LOCK = Any()
    }
}
