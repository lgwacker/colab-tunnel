package dev.lgwacker.colabtunnel.devicecontrol

import java.text.Normalizer
import java.util.Locale

/** Endpoint sensitivity tiers enforced by the zero-trust device-control gate. */
enum class DeviceControlTier {
    TIER_0_READ,
    TIER_1_ACTION,
    TIER_2_SENSITIVE,
}

/** Snapshot of an armed device-control session. */
data class ArmedSessionState(
    val armed: Boolean,
    val remainingSeconds: Int,
    val requireConfirmTier2: Boolean,
    val disarmOnLock: Boolean,
    val ttlSeconds: Int,
    val expiresElapsedMs: Long,
)

/** Result of a Tier 3 / sensitive-window policy check. */
data class BlockCheckResult(
    val blocked: Boolean,
    val code: String = "",
    val reason: String = "",
)

/**
 * Pure-JVM zero-trust policy gate for device control: TTL-bounded arming on a
 * monotonic clock, tier classification, immutable Tier 3 blocklists, sensitive
 * Settings screen detection and anti-self-approval protections.
 */
class DeviceControlGate(
    private val elapsedRealtimeMs: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    private val lock = Any()

    private var armed: Boolean = false
    private var armedUntilElapsedMs: Long = 0L
    private var ttlSeconds: Int = 0
    private var requireConfirmTier2: Boolean = true
    private var disarmOnLock: Boolean = true
    private val tier2SessionGrants = HashSet<String>()

    fun arm(ttlSeconds: Int, requireConfirmTier2: Boolean, disarmOnLock: Boolean): ArmedSessionState =
        synchronized(lock) {
            val clampedTtl = ttlSeconds.coerceIn(MIN_TTL_SECONDS, MAX_TTL_SECONDS)
            val now = elapsedRealtimeMs()
            tier2SessionGrants.clear()
            armed = true
            this.ttlSeconds = clampedTtl
            armedUntilElapsedMs = now + clampedTtl * 1000L
            this.requireConfirmTier2 = requireConfirmTier2
            this.disarmOnLock = disarmOnLock
            snapshotLocked(now)
        }

    fun disarm(): ArmedSessionState = synchronized(lock) {
        armed = false
        armedUntilElapsedMs = 0L
        ttlSeconds = 0
        tier2SessionGrants.clear()
        snapshotLocked(elapsedRealtimeMs())
    }

    fun grantTier2ForSession(packageName: String, action: String) {
        val normalizedPackage = packageName.trim().lowercase(Locale.US)
        val normalizedAction = action.trim().lowercase(Locale.US)
        if (normalizedPackage.isEmpty() || normalizedAction.isEmpty()) return
        synchronized(lock) {
            expireIfNeededLocked(elapsedRealtimeMs())
            if (!armed) return
            tier2SessionGrants.add("$normalizedPackage:$normalizedAction")
        }
    }

    fun isTier2GrantedForSession(packageName: String, action: String): Boolean {
        val normalizedPackage = packageName.trim().lowercase(Locale.US)
        val normalizedAction = action.trim().lowercase(Locale.US)
        if (normalizedPackage.isEmpty() || normalizedAction.isEmpty()) return false
        return synchronized(lock) {
            expireIfNeededLocked(elapsedRealtimeMs())
            if (!armed) {
                false
            } else {
                "$normalizedPackage:$normalizedAction" in tier2SessionGrants
            }
        }
    }

    fun listTier2SessionGrants(): List<String> = synchronized(lock) {
        expireIfNeededLocked(elapsedRealtimeMs())
        if (!armed) {
            emptyList()
        } else {
            tier2SessionGrants.sorted()
        }
    }

    fun isArmed(): Boolean = synchronized(lock) {
        expireIfNeededLocked(elapsedRealtimeMs())
        armed
    }

    fun remainingSeconds(): Int = synchronized(lock) {
        val now = elapsedRealtimeMs()
        expireIfNeededLocked(now)
        if (!armed) {
            0
        } else {
            val remainingMs = armedUntilElapsedMs - now
            if (remainingMs <= 0L) {
                0
            } else {
                ((remainingMs + 999L) / 1000L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            }
        }
    }

    fun snapshot(): ArmedSessionState = synchronized(lock) {
        snapshotLocked(elapsedRealtimeMs())
    }

    fun updatePolicy(requireConfirmTier2: Boolean, disarmOnLock: Boolean) {
        synchronized(lock) {
            this.requireConfirmTier2 = requireConfirmTier2
            this.disarmOnLock = disarmOnLock
        }
    }

    fun shouldDisarmOnLock(): Boolean = synchronized(lock) { disarmOnLock }

    fun requiresTier2Confirmation(): Boolean = synchronized(lock) { requireConfirmTier2 }

    fun classifyEndpoint(method: String, path: String): DeviceControlTier? {
        val normalizedMethod = method.trim().uppercase(Locale.US)
        val normalizedPath = path.substringBefore('?').substringBefore('#').trim()
        return when (normalizedMethod) {
            "GET" -> when (normalizedPath) {
                "/v1/status",
                "/v1/ui-tree",
                "/v1/screenshot",
                "/v1/apps",
                "/v1/clipboard" -> DeviceControlTier.TIER_0_READ
                else -> null
            }
            "POST" -> when (normalizedPath) {
                "/v1/click",
                "/v1/swipe",
                "/v1/key",
                "/v1/open-app",
                "/v1/media",
                "/v1/done",
                "/v1/batch" -> DeviceControlTier.TIER_1_ACTION
                "/v1/type",
                "/v1/clipboard" -> DeviceControlTier.TIER_2_SENSITIVE
                else -> null
            }
            else -> null
        }
    }

    fun checkPackageBlocked(packageName: String?, customBlocked: Collection<String>): BlockCheckResult {
        val trimmed = packageName?.trim().orEmpty()
        if (trimmed.isEmpty()) return BlockCheckResult(false)
        val normalized = trimmed.lowercase(Locale.US)
        if (normalized in CORE_BLOCKED_PACKAGES_LOWER) {
            return BlockCheckResult(true, CODE_BLOCKED_SENSITIVE_APP, "Pacote protegido: $trimmed")
        }
        if (CORE_BLOCKED_PREFIXES_LOWER.any { normalized.startsWith(it) }) {
            return BlockCheckResult(true, CODE_BLOCKED_SENSITIVE_APP, "Pacote protegido: $trimmed")
        }
        if (customBlocked.isNotEmpty() &&
            customBlocked.any { it.trim().lowercase(Locale.US) == normalized }
        ) {
            return BlockCheckResult(true, CODE_BLOCKED_SENSITIVE_APP, "Pacote bloqueado pelo usuário: $trimmed")
        }
        return BlockCheckResult(false)
    }

    fun checkSensitiveSettingsScreen(
        packageName: String?,
        windowTitle: String?,
        nodeTexts: Collection<String> = emptyList(),
        viewIds: Collection<String> = emptyList(),
        headerTexts: Collection<String>? = null,
        headerViewIds: Collection<String>? = null,
    ): BlockCheckResult {
        val normalizedPackage = packageName?.trim()?.lowercase(Locale.US).orEmpty()
        if (isPermissionControllerPackage(normalizedPackage)) {
            // Permission controller dialogs render grant text/buttons in the window body and
            // view ids rather than a Settings Toolbar, so always inspect the entire window even
            // when header metadata is supplied.
            val permissionTexts = ArrayList<String>(
                nodeTexts.size + viewIds.size +
                    (headerTexts?.size ?: 0) + (headerViewIds?.size ?: 0),
            )
            permissionTexts.addAll(nodeTexts)
            permissionTexts.addAll(viewIds)
            if (headerTexts != null) permissionTexts.addAll(headerTexts)
            if (headerViewIds != null) permissionTexts.addAll(headerViewIds)
            val permissionCombined = combineWindowText(windowTitle, permissionTexts, emptyList())
            if (isColabTunnelAppInfo(permissionCombined)) {
                return BlockCheckResult(
                    true,
                    CODE_BLOCKED_SENSITIVE_APP,
                    "Tela de informações do ColabTunnel bloqueada em $normalizedPackage",
                )
            }
            if (containsSensitiveSettingsKeyword(permissionCombined) ||
                containsPermissionControllerSensitiveKeyword(permissionCombined)
            ) {
                return BlockCheckResult(
                    true,
                    CODE_BLOCKED_SENSITIVE_APP,
                    "Tela sensível do controlador de permissões bloqueada em $normalizedPackage",
                )
            }
            return BlockCheckResult(false)
        }
        if (normalizedPackage != SETTINGS_PACKAGE) return BlockCheckResult(false)

        // App info for ColabTunnel is always blocked, even when structured header metadata is used.
        val allTexts = ArrayList<String>(
            nodeTexts.size + viewIds.size +
                (headerTexts?.size ?: 0) + (headerViewIds?.size ?: 0),
        )
        allTexts.addAll(nodeTexts)
        allTexts.addAll(viewIds)
        if (headerTexts != null) allTexts.addAll(headerTexts)
        if (headerViewIds != null) allTexts.addAll(headerViewIds)
        val allCombined = combineWindowText(windowTitle, allTexts, emptyList())
        if (isColabTunnelAppInfo(allCombined)) {
            return BlockCheckResult(
                true,
                CODE_BLOCKED_SENSITIVE_APP,
                "Tela de informações do ColabTunnel bloqueada em $SETTINGS_PACKAGE",
            )
        }

        // The window title always participates in sensitive-keyword detection.
        if (containsSensitiveSettingsKeyword(windowTitle.orEmpty())) {
            return BlockCheckResult(
                true,
                CODE_BLOCKED_SENSITIVE_APP,
                "Tela sensível de configurações bloqueada em $SETTINGS_PACKAGE",
            )
        }

        if (headerTexts != null || headerViewIds != null) {
            // Structured header metadata: only the title/header region is inspected, never body rows.
            val headerCombined = combineWindowText(
                windowTitle,
                headerTexts.orEmpty(),
                headerViewIds.orEmpty(),
            )
            if (containsSensitiveSettingsKeyword(headerCombined)) {
                return BlockCheckResult(
                    true,
                    CODE_BLOCKED_SENSITIVE_APP,
                    "Cabeçalho sensível de configurações bloqueado em $SETTINGS_PACKAGE",
                )
            }
            return BlockCheckResult(false)
        }

        // Legacy callers without header metadata: Settings home titles are allowed,
        // otherwise fail closed by scanning the whole visible window.
        if (isSettingsHomeTitle(windowTitle)) return BlockCheckResult(false)
        val legacyCombined = combineWindowText(windowTitle, nodeTexts, viewIds)
        if (containsSensitiveSettingsKeyword(legacyCombined)) {
            return BlockCheckResult(
                true,
                CODE_BLOCKED_SENSITIVE_APP,
                "Tela sensível de configurações bloqueada em $SETTINGS_PACKAGE",
            )
        }
        return BlockCheckResult(false)
    }

    fun checkSelfApprovalBlocked(
        targetPackage: String?,
        windowTitle: String?,
        nodeTexts: Collection<String>,
        viewIds: Collection<String>,
        hasPendingApproval: Boolean,
    ): BlockCheckResult {
        val normalizedPackage = targetPackage?.trim()?.lowercase(Locale.US).orEmpty()
        if (normalizedPackage == SELF_PACKAGE) {
            return BlockCheckResult(
                true,
                CODE_BLOCKED_SENSITIVE_APP,
                "Ação bloqueada no próprio aplicativo: $SELF_PACKAGE",
            )
        }
        if (normalizedPackage != SYSTEM_UI_PACKAGE) return BlockCheckResult(false)
        if (hasPendingApproval) {
            return BlockCheckResult(
                true,
                CODE_BLOCKED_SENSITIVE_APP,
                "Autoaprovação bloqueada durante aprovação pendente",
            )
        }
        val combined = combineWindowText(windowTitle, nodeTexts, viewIds)
        if (combined.isBlank()) return BlockCheckResult(false)
        val rawLower = combined.lowercase(Locale.US)
        val normalized = normalizeMatchText(combined)
        val hasApprovalMarker = rawLower.contains(APPROVAL_VIEW_MARKER) ||
            normalized.contains(APPROVAL_VIEW_MARKER_NORMALIZED)
        val hasBrand = normalized.contains("colab tunnel") ||
            normalized.contains("colabtunnel") ||
            rawLower.contains("colab_tunnel") ||
            rawLower.contains("colabtunnel")
        val hasAction = SELF_APPROVAL_ACTION_MATCHERS.any { it.matches(normalized) }
        return if (hasApprovalMarker || (hasBrand && hasAction)) {
            BlockCheckResult(
                true,
                CODE_BLOCKED_SENSITIVE_APP,
                "Autoaprovação bloqueada em $SYSTEM_UI_PACKAGE",
            )
        } else {
            BlockCheckResult(false)
        }
    }

    fun evaluateWindowAccess(
        packageName: String?,
        windowTitle: String?,
        nodeTexts: Collection<String>,
        viewIds: Collection<String>,
        customBlocked: Collection<String>,
        hasPendingApproval: Boolean,
        isAction: Boolean,
        headerTexts: Collection<String>? = null,
        headerViewIds: Collection<String>? = null,
    ): BlockCheckResult {
        val packageCheck = checkPackageBlocked(packageName, customBlocked)
        if (packageCheck.blocked) return packageCheck
        val settingsCheck = checkSensitiveSettingsScreen(
            packageName = packageName,
            windowTitle = windowTitle,
            nodeTexts = nodeTexts,
            viewIds = viewIds,
            headerTexts = headerTexts,
            headerViewIds = headerViewIds,
        )
        if (settingsCheck.blocked) return settingsCheck
        if (isAction) {
            val selfApprovalCheck = checkSelfApprovalBlocked(
                targetPackage = packageName,
                windowTitle = windowTitle,
                nodeTexts = nodeTexts,
                viewIds = viewIds,
                hasPendingApproval = hasPendingApproval,
            )
            if (selfApprovalCheck.blocked) return selfApprovalCheck
        }
        return BlockCheckResult(false)
    }

    private fun expireIfNeededLocked(now: Long) {
        if (armed && now >= armedUntilElapsedMs) {
            armed = false
            armedUntilElapsedMs = 0L
            ttlSeconds = 0
            tier2SessionGrants.clear()
        }
    }

    private fun snapshotLocked(now: Long): ArmedSessionState {
        expireIfNeededLocked(now)
        val remaining = if (armed) {
            val remainingMs = armedUntilElapsedMs - now
            if (remainingMs <= 0L) {
                0
            } else {
                ((remainingMs + 999L) / 1000L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
            }
        } else {
            0
        }
        return ArmedSessionState(
            armed = armed,
            remainingSeconds = remaining,
            requireConfirmTier2 = requireConfirmTier2,
            disarmOnLock = disarmOnLock,
            ttlSeconds = ttlSeconds,
            expiresElapsedMs = armedUntilElapsedMs,
        )
    }

    companion object {
        const val SELF_PACKAGE = "dev.lgwacker.colabtunnel"
        const val SYSTEM_UI_PACKAGE = "com.android.systemui"
        const val SETTINGS_PACKAGE = "com.android.settings"
        const val GOOGLE_PERMISSION_CONTROLLER_PACKAGE =
            "com.google.android.permissioncontroller"
        const val AOSP_PERMISSION_CONTROLLER_PACKAGE =
            "com.android.permissioncontroller"
        const val HEADER_REGION_MAX_RATIO = 0.24f

        const val CODE_DISARMED = "DISARMED"
        const val CODE_BLOCKED_SENSITIVE_APP = "BLOCKED_SENSITIVE_APP"
        const val CODE_USER_DENIED = "USER_DENIED"
        const val CODE_APPROVAL_TIMEOUT = "APPROVAL_TIMEOUT"

        private const val MIN_TTL_SECONDS = 1
        private const val MAX_TTL_SECONDS = 7200
        private const val APPROVAL_VIEW_MARKER = "colab_tunnel_approvals"

        // Compiled once; declared before any precomputed keyword matcher initializes.
        private val DIACRITICS_REGEX = Regex("\\p{M}+")
        private val NON_ALPHANUMERIC_REGEX = Regex("[^a-z0-9]+")
        private val MULTI_SPACE_REGEX = Regex(" +")

        /** Immutable Tier 3 core blocklist (23 sensitive packages). */
        val CORE_BLOCKED_PACKAGES: List<String> = listOf(
            "dev.lgwacker.colabtunnel",
            "com.android.vending",
            "com.google.android.apps.walletnfcrel",
            "com.samsung.android.spay",
            "com.samsung.android.samsungpass",
            "com.nu.production",
            "com.itau",
            "br.com.intermedium",
            "com.bradesco",
            "com.bb.android",
            "com.santander.app",
            "br.com.gabba.Caixa",
            "com.btg.pactual.digital.mobile",
            "com.mercadopago.wallet",
            "com.picpay",
            "com.google.android.apps.authenticator2",
            "com.beemdevelopment.aegis",
            "com.authy.authy",
            "io.ente.auth",
            "com.x8bit.bitwarden",
            "com.onepassword.android",
            "com.kunzisoft.keepass.free",
            "proton.android.pass",
        )

        /** Immutable Tier 3 core blocked package prefixes. */
        val CORE_BLOCKED_PREFIXES: List<String> = listOf(
            "com.samsung.knox.",
        )

        private val CORE_BLOCKED_PACKAGES_LOWER: Set<String> =
            CORE_BLOCKED_PACKAGES.map { it.lowercase(Locale.US) }.toSet()

        private val CORE_BLOCKED_PREFIXES_LOWER: List<String> =
            CORE_BLOCKED_PREFIXES.map { it.lowercase(Locale.US) }

        private val SHORT_MATCH_KEYWORDS: Set<String> = setOf("pin", "puk", "otp", "2fa", "iris")

        private val SENSITIVE_SETTINGS_KEYWORDS: List<String> = listOf(
            "biometric",
            "biometria",
            "fingerprint",
            "impressao digital",
            "face unlock",
            "reconhecimento facial",
            "iris",
            "accessibility",
            "acessibilidade",
            "device admin",
            "administrador do dispositivo",
            "administradores do dispositivo",
            "device administrator",
            "password",
            "senha",
            "passcode",
            "passkey",
            "chave de acesso",
            "chaves de acesso",
            "screen lock",
            "bloqueio de tela",
            "lock screen",
            "tela de bloqueio",
            "pattern lock",
            "padrao de desbloqueio",
            "autofill",
            "preenchimento automatico",
            "privacy",
            "privacidade",
            "restricted settings",
            "configuracoes restritas",
            "security",
            "seguranca",
            "encryption",
            "criptografia",
            "credential",
            "credencial",
            "smart lock",
            "trust agents",
            "find my device",
            "localizar meu dispositivo",
            "unknown sources",
            "fontes desconhecidas",
            "install unknown apps",
            "instalar apps desconhecidos",
            "instalar aplicativos desconhecidos",
            "usage access",
            "acesso a uso",
            "two-factor",
            "2fa",
            "verificacao em duas etapas",
            "sim lock",
            "bloqueio de sim",
            "pin",
            "puk",
            "otp",
        )

        private val PERMISSION_CONTROLLER_SENSITIVE_KEYWORDS: List<String> = listOf(
            "permission",
            "permissions",
            "permissao",
            "permissoes",
            "allow",
            "permitir",
            "while using the app",
            "durante o uso do app",
            "only this time",
            "apenas desta vez",
            "dont allow",
            "nao permitir",
            "grant",
            "grant_dialog",
            "permission_allow",
            "permission_deny",
            "permission_message",
            "permission_grant",
            "special access",
            "acesso especial",
            "privacy dashboard",
            "painel de privacidade",
            "default apps",
            "apps padrao",
            "safety center",
            "central de seguranca",
        )

        private val COLAB_TUNNEL_BRAND_KEYWORDS: List<String> = listOf(
            "colab tunnel",
            "colabtunnel",
            "dev.lgwacker.colabtunnel",
        )

        private val APP_INFO_KEYWORDS: List<String> = listOf(
            "app info",
            "informacoes do app",
            "detalhes do app",
            "application info",
            "forcar parada",
            "force stop",
            "desinstalar",
            "uninstall",
            "permissoes",
            "permissions",
            "configuracoes restritas",
            "restricted settings",
            "app_info",
            "installed_app_details",
        )

        private val HEADER_CONTAINER_CLASS_TOKENS: List<String> = listOf(
            "toolbar",
            "actionbar",
            "appbar",
        )

        private val HEADER_VIEW_ID_TOKENS: List<String> = listOf(
            "action_bar",
            "toolbar",
            "collapsing_toolbar",
            "collapsing_appbar",
            "alerttitle",
            "alert_title",
            "title_template",
            "header_title",
            "sub_header_title",
            "app_bar",
        )

        private val SCROLLABLE_LIST_CLASS_TOKENS: List<String> = listOf(
            "recyclerview",
            "listview",
            "gridview",
            "abslistview",
            "scrollview",
        )

        private val SETTINGS_HOME_TITLES: Set<String> = setOf(
            "settings",
            "configuracoes",
            "definicoes",
            "ajustes",
        )

        private val SELF_APPROVAL_ACTION_KEYWORDS: List<String> = listOf(
            "permitir",
            "negar",
            "aprovar",
            "parar controle",
            "allow",
            "deny",
            "approve",
        )

        private class KeywordMatcher(
            val normalizedKeyword: String,
            private val boundaryRegex: Regex?,
        ) {
            fun matches(normalizedText: String): Boolean {
                if (normalizedKeyword.isEmpty()) return false
                val regex = boundaryRegex
                return if (regex != null) {
                    regex.containsMatchIn(normalizedText)
                } else {
                    normalizedText.contains(normalizedKeyword)
                }
            }
        }

        private fun buildKeywordMatchers(keywords: List<String>): List<KeywordMatcher> =
            keywords.map { keyword ->
                val normalized = normalizeMatchText(keyword)
                val boundaryRegex = if (normalized.isNotEmpty() && normalized in SHORT_MATCH_KEYWORDS) {
                    Regex("(^| )${Regex.escape(normalized)}( |$)")
                } else {
                    null
                }
                KeywordMatcher(normalized, boundaryRegex)
            }

        private val SENSITIVE_SETTINGS_MATCHERS: List<KeywordMatcher> =
            buildKeywordMatchers(SENSITIVE_SETTINGS_KEYWORDS)

        private val PERMISSION_CONTROLLER_SENSITIVE_MATCHERS: List<KeywordMatcher> =
            buildKeywordMatchers(PERMISSION_CONTROLLER_SENSITIVE_KEYWORDS)

        private val COLAB_TUNNEL_BRAND_NORMALIZED: List<String> =
            COLAB_TUNNEL_BRAND_KEYWORDS
                .map { normalizeMatchText(it) }
                .filter { it.isNotEmpty() }

        private val APP_INFO_MATCHERS: List<KeywordMatcher> =
            buildKeywordMatchers(APP_INFO_KEYWORDS)

        private val SELF_APPROVAL_ACTION_MATCHERS: List<KeywordMatcher> =
            buildKeywordMatchers(SELF_APPROVAL_ACTION_KEYWORDS)

        private val APPROVAL_VIEW_MARKER_NORMALIZED: String =
            normalizeMatchText(APPROVAL_VIEW_MARKER)

        fun requiresContentInspection(packageName: String?): Boolean {
            val normalized = packageName?.trim()?.lowercase(Locale.US).orEmpty()
            return normalized == SETTINGS_PACKAGE ||
                normalized == SYSTEM_UI_PACKAGE ||
                isPermissionControllerPackage(normalized)
        }

        fun requiresHeaderInspection(packageName: String?): Boolean =
            packageName?.trim()?.lowercase(Locale.US).orEmpty() == SETTINGS_PACKAGE

        private fun isPermissionControllerPackage(normalizedPackage: String): Boolean =
            normalizedPackage == GOOGLE_PERMISSION_CONTROLLER_PACKAGE ||
                normalizedPackage == AOSP_PERMISSION_CONTROLLER_PACKAGE

        fun isHeaderContainerClass(className: String?): Boolean =
            containsAnyToken(className, HEADER_CONTAINER_CLASS_TOKENS)

        fun isHeaderViewId(viewId: String?): Boolean =
            containsAnyToken(viewId, HEADER_VIEW_ID_TOKENS)

        fun isScrollableListClass(className: String?): Boolean =
            containsAnyToken(className, SCROLLABLE_LIST_CLASS_TOKENS)

        fun isSettingsHomeTitle(title: String?): Boolean =
            normalizeMatchText(title.orEmpty()) in SETTINGS_HOME_TITLES

        private fun containsAnyToken(value: String?, tokens: List<String>): Boolean {
            val normalized = value?.trim()?.lowercase(Locale.US).orEmpty()
            if (normalized.isEmpty()) return false
            return tokens.any { normalized.contains(it) }
        }

        private fun containsSensitiveSettingsKeyword(raw: String): Boolean {
            if (raw.isBlank()) return false
            val normalized = normalizeMatchText(raw)
            if (normalized.isEmpty()) return false
            return SENSITIVE_SETTINGS_MATCHERS.any { it.matches(normalized) }
        }

        private fun containsPermissionControllerSensitiveKeyword(raw: String): Boolean {
            if (raw.isBlank()) return false
            val normalized = normalizeMatchText(raw)
            if (normalized.isEmpty()) return false
            return PERMISSION_CONTROLLER_SENSITIVE_MATCHERS.any { it.matches(normalized) }
        }

        private fun isColabTunnelAppInfo(raw: String): Boolean {
            if (raw.isBlank()) return false
            val normalized = normalizeMatchText(raw)
            if (normalized.isEmpty()) return false
            val hasBrand = COLAB_TUNNEL_BRAND_NORMALIZED.any { brand ->
                normalized.contains(brand)
            }
            if (!hasBrand) return false
            return APP_INFO_MATCHERS.any { it.matches(normalized) }
        }

        private fun combineWindowText(
            windowTitle: String?,
            nodeTexts: Collection<String>,
            viewIds: Collection<String>,
        ): String = buildString {
            if (!windowTitle.isNullOrBlank()) {
                append(windowTitle).append(' ')
            }
            for (text in nodeTexts) {
                if (text.isNotBlank()) append(text).append(' ')
            }
            for (viewId in viewIds) {
                if (viewId.isNotBlank()) append(viewId).append(' ')
            }
        }

        private fun normalizeMatchText(raw: String): String {
            val decomposed = Normalizer.normalize(raw, Normalizer.Form.NFD)
            val withoutAccents = decomposed.replace(DIACRITICS_REGEX, "")
            return withoutAccents
                .lowercase(Locale.US)
                .replace(NON_ALPHANUMERIC_REGEX, " ")
                .trim()
                .replace(MULTI_SPACE_REGEX, " ")
        }

    }
}
