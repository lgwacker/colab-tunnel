# Segurança

Modelo de ameaças e mitigações do Colab Tunnel. O desenho assume o **telefone como confiável**, a **VM Colab como semi-confiável** (executa seus workloads, mas compartilha o túnel reverso e não deve alcançar a LAN do telefone), o **R2 como armazenamento não confiável para confidencialidade** (conteúdo cifrado pelo `r2crypt`) e a **rede como hostil**.

Ativos protegidos: chave privada SSH, `client_secret` e `refresh_token` OAuth, credenciais do remote `r2crypt`/R2, conteúdo de `sessions.json`/`control.json`/`lease.json`, a LAN/loopback do telefone e a própria sessão SSH.

## Resumo das mitigações

| Ameaça | Mitigação | Onde |
| --- | --- | --- |
| Furto do aparelho / extração de dados do app | Cofre AES-256-GCM com chave não exportável no AndroidKeyStore (StrongBox preferido, fallback TEE) | `Vault.kt`, `vault.enc` |
| Backup/transferência do cofre ou de arquivos do app | `allowBackup="false"` + `fullBackupContent` e `dataExtractionRules` excluindo todos os domínios | `AndroidManifest.xml`, `res/xml/` |
| Captura de tela na importação/OAuth | `FLAG_SECURE` enquanto onboarding ou diálogo OAuth estão visíveis | `MainActivity.kt` |
| `.ctbundle` em trânsito/repouso ou adulterado | PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 com AAD fixo e validação estrita | `internal/bundle`, `colabctl` |
| Senha do bundle vazando por linha de comando/histórico | Sem flag `--passphrase`; prompt `getpass` ou `--passphrase-file` (caminho apenas) | `colabctl export-android-bundle` |
| MITM / troca de VM / DNS rebinding no SSH | TOFU de host key por sessão + fingerprint estável de `sessions.json` | `internal/sshclient` |
| Exposição do túnel para a rede local | Listeners exclusivamente em `127.0.0.1` (`49378`, `49377`) | `internal/tunnel` |
| VM usando o telefone como pivô para LAN/metadata | SOCKS5 somente `CONNECT`, blocklist de CIDRs privados/especiais + `Unmap()` + dial por IP resolvido uma vez | `internal/socks5` |
| Alocação indevida de GPU/TPU ou mutação de runtimes | Política CPU-only (`variant == 0`, `accelerator == "NONE"`) e API somente leitura; nunca chama `/tun/m/assign` | `internal/colab`, `internal/tunnel` |
| Segredos de assinatura no CI | Secrets só no passo de release, keystore decodificado com `umask 077`/`chmod 600` e removido em `if: always()` | `.github/workflows/build-apk.yml` |
| Atualização do APK adulterada ou Release comprometida | Atualizador sob demanda (≤ 1x/6h no Dashboard ou manual), HTTPS + allowlist de hosts em cada redirect, SHA-256 obrigatório contra `SHA256SUMS.txt` (fail-closed, teto 100 MiB), instalação primária via `PackageInstaller.Session` (`USER_ACTION_NOT_REQUIRED` em API 31+) com `UpdateInstallReceiver` não exportado e remoção imediata do APK do cache; fallback `FileProvider` restrito a `cache/updates/` + `ACTION_VIEW` só se a sessão falhar antes do commit; assinatura Android imposta pelo SO na instalação | `AppUpdater.kt`, `UpdateInstallReceiver.kt`, `AndroidManifest.xml`, `res/xml/` |
| Acesso remoto ao dispositivo sem autorização | Gate Go fail-closed (`403 DISARMED` sem JNI/Kotlin/Accessibility) + arming biométrico/PIN com TTL, auto-disarm no bloqueio de tela e kill switch de 1 toque | `internal/tunnel`, `DeviceControl*` |
| Escrita sensível silenciosa (`type`, `clipboard`) | Tier 2 exige notificação heads-up interativa `[Permitir]`/`[Negar]` (timeout 30 s, fail-closed, padrão ligado) | `DeviceControl*` |
| Ação em apps sensíveis ou autoaprovação | Tier 3 hard-deny (23 pacotes + `com.samsung.knox.*` + telas críticas de `com.android.settings` + pacotes do usuário) + anti-self-approval em `dev.lgwacker.colabtunnel` e `com.android.systemui` | `DeviceControl*` |
| Vazamento de senhas ou captura de tela pelo controle remoto | `ui-tree` podada (≤ 250 nós) com senhas redigidas para `<redacted>`, `screenshot` API 30+ reduzido para JPEG de 720px em memória e corpo HTTP máximo de `256 KiB` (`413`) | `DeviceControl*` |
| Rastro de ações remotas ou adulteração do log | Log de auditoria local append-only (ring buffer de 200 entradas com lock cross-process), sem endpoint remoto de leitura/edição/limpeza | `DeviceControlAuditLog` |
| Exposição ociosa do `AccessibilityService` / alertas de apps bancários | Acessibilidade sob demanda: `disableSelf()` automático ao desarmar (padrão ligado) e retorno automático ao app ao ativar durante o fluxo de armamento (flag one-shot de 2 min), sem permissões novas | `DeviceControlAccessibilityService`, `DeviceControlSheet`, `ArmSessionActivity` |

## 1. Cofre no dispositivo (StrongBox Vault)

- **Chave** — AES-256-GCM gerada no `AndroidKeyStore` com alias `colab_tunnel_vault_aes256_gcm_v1`, `setIsStrongBoxBacked(true)` solicitado primeiro; se o aparelho não tiver StrongBox (`StrongBoxUnavailableException`/`ProviderException`), a chave é gerada no TEE padrão. A chave é marcada como não exportável pelo Keystore e `setRandomizedEncryptionRequired(true)`. `setUserAuthenticationRequired(false)` é intencional: o serviço em primeiro plano precisa abrir o cofre para operar em standby/rede sem intervenção do usuário.
- **Arquivo** — o JSON de configuração (contendo chave SSH, tokens OAuth e credenciais `r2crypt`) é cifrado em `filesDir/vault.enc` no formato `12-byte IV || ciphertext || 16-byte GCM tag`; a escrita é atômica (`vault.enc.tmp` + `fsync` + `ATOMIC_MOVE`/rename). IV ausente/inesperado, payload truncado ou tag inválida lançam exceção — nunca há fallback para texto claro. `Vault.clear()` remove o arquivo e a entrada do Keystore.
- **Backup** — `android:allowBackup="false"` no `AndroidManifest.xml`, com `res/xml/backup_rules.xml` (`full-backup-content`) e `res/xml/data_extraction_rules.xml` (`cloud-backup` e `device-transfer`) excluindo `root`, `file`, `database`, `sharedpref` e `external` (`.`). O cofre não sai do aparelho por backup nem por transferência direta.
- **`FLAG_SECURE`** — `MainActivity` ativa `WindowManager.LayoutParams.FLAG_SECURE` quando a destino é `ONBOARDING` ou o diálogo de reautenticação OAuth está aberto, bloqueando screenshots, gravação de tela e miniatura em recentes. O flag é limpo ao sair dessas telas/atividade.
- **Importação** — `OnboardingScreen` lê o `.ctbundle` via Storage Access Framework com limite de 8 MB, descriptografa em thread de I/O e limpa o campo de senha após sucesso. O campo tem toggle mostrar/ocultar e a mensagem de erro de importação é genérica (não distingue senha errada de arquivo adulterado).

## 2. Formato `.ctbundle` v1

Gerado por `colabctl export-android-bundle` e aberto no app por `Mobile.decryptBundle` → pacote Go `internal/bundle`:

- **KDF** — `PBKDF2-HMAC-SHA256`, `600.000` iterações por padrão, salt aleatório de 16 bytes, chave derivada de 32 bytes. Na decriptação o mínimo aceito é `100.000` iterações (`minIterations`), rejeitando envelopes downgraded.
- **Cifra** — `ChaCha20-Poly1305` IETF/RFC 8439 (`golang.org/x/crypto/chacha20poly1305`) com nonce aleatório de 12 bytes.
- **AAD** — `colab-tunnel-bundle-v1` (`BundleAAD`) é passado ao AEAD e também conferido no envelope; alterar AAD, cifra, KDF, versão ou qualquer byte do ciphertext falha na autenticação.
- **Envelope** — JSON com `version`, `kdf`, `iterations`, `cipher`, `aad`, `salt_b64`, `nonce_b64`, `ciphertext_b64`. O decrypt valida versão (`1`), `kdf == "pbkdf2-hmac-sha256"`, `cipher == "chacha20-poly1305"`, `aad == "colab-tunnel-bundle-v1"`, tamanho de salt (16 B) e nonce (12 B) antes de abrir.
- **Validação do payload** — após abrir, `Payload.Validate()` exige `version == 1`, `session_name`, `ssh_private_key_pem`, `ssh_public_key`, `oauth.client_id`, `oauth.refresh_token`, `r2crypt.endpoint`, `bucket`, `access_key_id`, `secret_access_key`, `crypt_password`; aceita apenas `filename_encryption` vazio/`standard`/`off`; portas de forwards em `1..65535`; portas locais duplicadas entre forwards habilitados são rejeitadas; `reverse_socks_port` em `0..65535`; `idle_timeout_seconds >= 0`.
- **Sem senha em `argv`** — o CLI do `colabctl` não expõe flag de senha: `_resolve_bundle_passphrase` usa `getpass.getpass` duas vezes (sem eco) ou lê a primeira linha de `--passphrase-file <caminho>`. O caminho do arquivo aparece em `argv`, a senha não.
- **Escrita e erros** — o `.ctbundle` é gravado atomicamente com permissão `0600` (`os.replace`); senha errada ou adulteração produzem o mesmo erro genérico (`bundle: decryption failed (wrong passphrase or tampered bundle)`), sem oráculo de decriptação.

> A força da senha do bundle é responsabilidade do usuário: o PBKDF2 com 600k iterações encarece força bruta offline, mas o formato não usa KDF memory-hard. Use uma senha longa e proteja o arquivo usado em `--passphrase-file`.

## 3. SSH: TOFU e fingerprint de sessão

- **Pinning** — `TOFUStore.HostKeyCallback` fixa a primeira host key em `known_hosts.<session>` (modo `0600`, escrita atômica com `fsync` + `rename`). Chave diferente depois disso retorna `*HostKeyMismatchError` e derruba a conexão; a chave armazenada não é sobrescrita automaticamente. O nome da sessão é validado por `^[a-z0-9][a-z0-9_-]{0,63}$` antes de compor o caminho.
- **Identidade da VM** — o sidecar `known_hosts.<session>.fp` guarda o `SessionEntryFingerprint` da entrada de `sessions.json`: SHA-256 do JSON da sessão **sem** os campos voláteis reescritos a cada sync (`token`, `token_expires_at`, `expires_at`, `kernel_id`, `session_id`, `last_execution`, `running`). Isso evita que um simples refresh de token invalide a chave fixada, mas permite novo TOFU quando a VM é realmente reciclada (mudança de `url`/`endpoint`/`machine_shape` etc.).
- **Reset conservador** — `SyncFingerprint` só apaga a chave fixada quando o fingerprint armazenado difere do atual (ou, uma única vez na migração, quando existe `known_hosts` mas falta o sidecar). Se o fingerprint não puder ser calculado (entrada ausente/nula), nenhum reset ocorre e um mismatch continua sendo erro. No `colabctl`, resets repetidos são limitados (`max_host_key_resets: 2`).
- **Janela TOFU** — na primeira conexão de uma sessão/VM nova não há verificação out-of-band da host key; o modelo confia no canal HTTPS até o runtime e no primeiro uso. Em contrapartida, uma VM reciclada com os mesmos campos estáveis mas host key diferente é rejeitada (fail-closed) até intervenção explícita.

## 4. Listeners locais e superfície Android

- **Somente loopback** — os forwards locais escutam exclusivamente em `127.0.0.1:49378` (T3) e `127.0.0.1:49377` (OpenCode, quando habilitado). Não há bind em `0.0.0.0`/IPv6 público/LAN. O acesso remoto é sempre via `adb forward` explícito no PC ou pelo próprio WebView/app no telefone.
- **Serviços não exportados** — `TunnelForegroundService`, `BootReceiver` e `UpdateInstallReceiver` são `exported="false"` (o SO continua entregando `BOOT_COMPLETED` e `MY_PACKAGE_REPLACED` ao `BootReceiver`, bloqueando broadcasts forjados por apps de terceiros), e o `BootReceiver` só inicia o serviço em standby se `Vault.hasConfig()` for verdadeiro. O app não usa `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`; o usuário concede "Sem restrições" manualmente nas configurações do Android.
- **Plataforma e Predictive Back** — `compileSdk`/`targetSdk` 36 (Android 16) com `android:enableOnBackInvokedCallback="true"` no `<application>`, adotando o fluxo nativo de voltar preditivo; dependências centralizadas no Gradle Version Catalog (`android/gradle/libs.versions.toml`).
- **Sem autenticação local** — qualquer processo no próprio telefone que alcance `127.0.0.1:49378/49377` usa o túnel; isso é equivalente ao loopback do Termux e não cruza a fronteira do aparelho. No PC, a exposição depende do `adb forward` (USB/autorização de depuração do usuário).

## 5. Reverse SOCKS5 (`-R 127.0.0.1:49379`): SSRF e pivot para LAN

O listener reverso é criado pelo `sshd` da VM em **`127.0.0.1:49379`** (não em `0.0.0.0`): apenas processos locais da VM (o T3 Browser Preview, via `--proxy-server=socks5://127.0.0.1:49379`) conseguem usá-lo. Cada conexão aceita é tunelada pelo SSH até o telefone, onde o `socks5.Server` valida o destino antes de discar pela rede móvel/Wi-Fi do aparelho:

- **Protocolo mínimo** — somente `NO AUTHENTICATION` e `CONNECT`; métodos/`ATYP` não suportados e comandos `BIND`/`UDP ASSOCIATE` são recusados (`0xFF`/`0x08`/`0x07`). Não há autenticação SOCKS5 porque o listener já está confinado ao loopback da VM e a única política relevante é a de destino.
- **Blocklist de IPs** — `IsBlockedIP` bloqueia todas as faixas:
  - IPv4: `0.0.0.0/8` (unspecified/"this" network), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local, inclui metadata `169.254.169.254`), `100.64.0.0/10` (CGNAT/Tailscale), `224.0.0.0/4` (multicast), `240.0.0.0/4` (reservado/broadcast).
  - IPv6: `::/128`, `::1/128`, `fc00::/7` (ULA), `fe80::/10` (link-local), `ff00::/8` (multicast).
  - IP inválido é tratado como bloqueado; endereços IPv4-mapeados em IPv6 (`::ffff:a.b.c.d`) são normalizados com `netip.Addr.Unmap()` antes da checagem, impedindo bypass pela forma mapeada.
- **Anti-DNS-rebinding** — para `ATYP=DOMAIN`, o host é resolvido **uma única vez** (`LookupIP`); se qualquer IP retornado estiver bloqueado (ex.: resposta mista `1.2.3.4` + `127.0.0.1`), a conexão é recusada com `0x02` (`NotAllowed`). O dial usa o IP numérico canônico (não o hostname), então o resolver não é consultado novamente entre a validação e o connect.
- **Timeouts** — handshake + resolução + dial limitados a 15 s por padrão (`ConnectTimeout`); o relay propaga half-close e encerra quando o contexto é cancelado.

**Riscos residuais aceitos:** o proxy permite egress à internet pública através do telefone (objetivo do T3 Browser Preview); a blocklist cobre as faixas privadas/especiais implementadas em `blockedPrefixes`, mas prefixos de transição IPv6 não enumerados (ex.: NAT64 `64:ff9b::/96`, 6to4 `2002::/16`) ou faixas de documentação/teste não são bloqueados explicitamente; um processo já comprometido na VM pode consumir dados da rede do celular dentro dessa política. O túnel não deve ser considerado isolamento strong de rede contra a VM.

## 6. Política CPU-only e tunnel-only

- **Sem alocação/mutação** — o cliente `internal/colab` só faz `GET /tun/m/assignments?authuser=0`; não há chamada a `/tun/m/assign`, criação/parada/recycle de runtime nem a endpoints de execução arbitrária fora do script fixo de limpeza de `sshd`. O app não altera o estado da VM no `colabctl`.
- **CPU-only obrigatório** — `ValidateCPUOnly` recusa qualquer assignment que não tenha `variant == 0` **e** `accelerator == "NONE"` (comparação case-insensitive após `TrimSpace`), retornando `ErrKindPolicy` (`cpu_policy_violation`). `FindCPUAssignment` só retorna assignment validado; se o único assignment disponível for GPU/TPU, a conexão falha em vez de usar hardware pago.
- **Limpeza de `sshd` órfão** — `CleanupStaleSSHD` executa somente o script constante `StaleSSHDCleanupCode` em um kernel Jupyter já existente (ou cria um kernel novo apenas se não houver nenhum; nunca apaga kernels): envia `SIGTERM` a processos cujos `args` começam com `sshd: ` e não contêm `[listener]`, ignorando `ProcessLookupError`/`PermissionError`/`ValueError`.
- **Escopos OAuth** — o fluxo remote copy-paste solicita `openid`, `userinfo.profile`, `userinfo.email`, `cloud-platform`, `colaboratory` e `drive.file`. `cloud-platform` é mais amplo do que o estritamente necessário para o túnel; o `refresh_token` fica protegido pelo cofre StrongBox e pelo `.ctbundle` cifrado. Não há armazenamento de access token em disco.

## 7. Plano de controle no R2 e cadeia de suprimentos

- **R2 não confiável** — o `r2crypt` autentica cada bloco (XSalsa20-Poly1305/`secretbox`) e cifra nomes no modo `standard` (AES-EME + base32). Adulteração de ciphertext/nome falha na autenticação/decodificação. O cliente do app é somente leitura (`GET`); credenciais R2 com permissão de escrita no remote devem ficar restritas ao `colabctl`, e o operador pode usar um token R2 somente leitura no `rclone.conf` usado para exportar o bundle. Com `filename_encryption: "off"`, os nomes dos arquivos (`sessions.json`, etc.) ficam visíveis no bucket, mas o conteúdo continua autenticado/cifrado.
- **CI / assinatura** — o workflow [`.github/workflows/build-apk.yml`](../.github/workflows/build-apk.yml) declara `permissions: contents: write` no topo (necessário para publicar a GitHub Release em tags `v*`) e reduz `test-go` para `contents: read`. Os secrets de assinatura (`ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASS`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASS`) são expostos somente ao passo `Assemble signed release APK`; o keystore é decodificado para `${{ runner.temp }}/release.keystore` com `umask 077`/`chmod 600`, nunca é publicado como artifact e é removido por um passo `if: always()`. Em tags `v*`, a Release só é publicada com `colabtunnel-vX.Y.Z-release.apk` assinado e `SHA256SUMS.txt` (verificado com `sha256sum -c`); se os secrets não estiverem configurados, o passo `Verify signed release assets` falha antes de anexar qualquer asset (ver seção 8). Arquivos `*.keystore`, `*.jks`, `*.apk`, `*.aar` e `*.ctbundle` estão no `.gitignore`.

## 8. Atualizador no app (In-App Self-Updater)

O app verifica e baixa atualizações diretamente da API pública de Releases do GitHub (`https://api.github.com/repos/lgwacker/colab-tunnel/releases/latest`), sem backend próprio e sem credenciais do usuário.

- **Zero polling em segundo plano / zero telemetria oculta** — não há serviço, alarme ou rotina periódica consultando atualizações em background. A checagem é estritamente sob demanda: no máximo **1 vez a cada 6 horas** ao abrir o Dashboard (throttle local) ou manualmente pelo botão **Verificar atualizações** em Configurações. A API de Releases é pública e não autenticada — nenhum token, cookie ou identificador do usuário é enviado.
- **HTTPS estrito + allowlist de hosts** — somente `https://` e hosts confiáveis (`api.github.com`, `github.com` e `*.githubusercontent.com`) são aceitos; redirecionamentos são seguidos manualmente (`instanceFollowRedirects = false`) e a allowlist é reaplicada **em cada salto**, impedindo que uma resposta desvie o download para um host arbitrário.
- **Verificação SHA-256 obrigatória (fail-closed)** — antes de instalar, o APK baixado precisa ter SHA-256 idêntico ao registrado em `SHA256SUMS.txt` (asset da mesma Release, com o nome base `colabtunnel-vX.Y.Z-release.apk`). `SHA256SUMS.txt` ausente, malformado ou divergente recusa a instalação; o download tem teto de **100 MiB** e qualquer arquivo não verificado ou com hash divergente é removido imediatamente de `cache/updates/`.
- **Instalação primária via `PackageInstaller.Session`** — após a verificação SHA-256, o APK é transmitido para uma sessão `MODE_FULL_INSTALL` do `PackageInstaller` (`setAppPackageName`, tamanho do arquivo) e confirmado com `session.commit()`. Em Android 12+ (API 31+) a sessão usa `SessionParams.USER_ACTION_NOT_REQUIRED`, apoiada pela permissão `UPDATE_PACKAGES_WITHOUT_USER_ACTION`, evitando a confirmação manual a cada atualização. O callback de status é um `PendingIntent` com componente explícito para o `UpdateInstallReceiver` (`exported="false"`, ação `ACTION_INSTALL_STATUS`), `FLAG_UPDATE_CURRENT` e `FLAG_MUTABLE` apenas em API 31+ (necessário para o sistema preencher `EXTRA_STATUS`/`EXTRA_INTENT` sem permitir redirecionamento de componente). O receptor trata `STATUS_PENDING_USER_ACTION` (relança a confirmação do sistema com `FLAG_ACTIVITY_NEW_TASK`), `STATUS_SUCCESS`, `STATUS_FAILURE_ABORTED` e demais `STATUS_FAILURE_*`, refletindo o andamento em `installStateFlow`. **O APK em cache é apagado imediatamente após o `session.commit()`**, reduzindo a janela de exposição do arquivo instalável.
- **Fallback automático para `FileProvider` + `ACTION_VIEW`** — somente se a preparação da sessão do `PackageInstaller` falhar antes do commit, o `AppUpdater` mantém o APK verificado em `cache/updates/` e aciona o instalador do sistema via `Intent.ACTION_VIEW` com URI temporária de leitura concedida pelo `FileProvider`. O caminho primário não depende desse fallback.
- **`FileProvider` com escopo mínimo** — o único diretório exposto é `cache/updates/` (`exported="false"`, `grantUriPermissions="true"`), concedendo apenas URI temporária de leitura para o APK baixado; `vault.enc`, estado do engine e demais arquivos internos não são compartilháveis.
- **Permissão de instalação checada explicitamente** — o app declara `REQUEST_INSTALL_PACKAGES` (exigida pelo Android para instalar APK fora da Play Store), mas só inicia o fluxo de instalação após `packageManager.canRequestPackageInstalls()`; se a permissão não estiver concedida, o usuário é direcionado à tela de configuração correspondente e a permissão só é solicitada no momento da instalação.
- **Assinatura criptográfica imposta pelo Android** — o SO recusa atualizar um app instalado se o novo APK não for assinado com a **mesma chave do keystore de release** (mesmo `applicationId`/assinatura). Assim, mesmo uma Release adulterada ou publicada por uma conta do GitHub comprometida que não tenha sido assinada com a chave de release é rejeitada na instalação; o `SHA256SUMS.txt` protege a integridade do download e a assinatura Android protege a autenticidade do upgrade.
- **Cadeia de publicação** — em tags `v*`, o CI só publica a Release com `colabtunnel-vX.Y.Z-release.apk` assinado e `SHA256SUMS.txt`; sem os secrets de assinatura, o workflow falha antes de anexar qualquer asset.

## 9. Controle Remoto do Dispositivo (Zero-Trust)

O controle remoto do dispositivo (Fase 2A, v0.3.0) é **opt-in e desarmado por padrão**: a VM só alcança o servidor HTTP do telefone depois que o dono arma o controle no aparelho.

- **Transporte sem porta local** — segundo listener SSH reverso `-R 127.0.0.1:49380` (somente loopback da VM), na **mesma sessão SSH** do SOCKS5 (`49379`). O `.ctbundle` v1 aceita `device_control_port` opcional (padrão `49380`, 100% retrocompatível). Um `net/http.Server` da stdlib Go atende diretamente sobre o listener SSH — **zero porta TCP local no Android**, sem Termux e sem ADB.
- **Ghost Mode** — o `DeviceControlAccessibilityService` roda no processo `:tunnel` (nunca acorda o processo de UI) e retorna imediatamente quando desarmado. O idle sleep do túnel só é pausado enquanto o controle está explicitamente armado, retomando imediatamente ao desarmar.
- **Acessibilidade sob demanda** — ao desarmar por qualquer gatilho, o serviço chama `AccessibilityService.disableSelf()` (API 24+, nativo, sem `WRITE_SECURE_SETTINGS` e sem nenhuma permissão adicional) e fica completamente desligado, evitando alertas de apps bancários (ex.: Nubank). Preferência `autoDisableAccessibilityOnDisarm` (padrão `true`, exposta em `DeviceControlSheet` como *"Desativar acessibilidade ao desarmar"*). `onServiceConnected()` nunca chama `disableSelf()` ao conectar desarmado, permitindo o fluxo de ativação antes do armamento. O atalho para as Configurações de Acessibilidade usa destaque direto best-effort via extras (`:settings:fragment_args_key` / `:settings:show_fragment_args`), com fallback automático para a tela simples de Acessibilidade quando o OEM não os suporta.
- **Onboarding guiado em 3 passos** — (1) permitir configurações restritas (Android 13+), (2) ativar o Serviço de Acessibilidade, (3) adicionar o Quick Settings Tile (1 toque no Android 13+).

### 9.1 Camada 1 — Gate Go fail-closed (custo zero)

Desarmado (padrão), o handler Go rejeita toda requisição com `403 DISARMED` **sem invocar JNI/Kotlin**, sem acordar o Serviço de Acessibilidade e sem tocar na UI. O corpo máximo aceito é de `256 KiB` (`413`). O estado de armado vive no núcleo Go do telefone, não no processo da VM.

### 9.2 Camada 2 — Arming forte, TTL, auto-disarm e kill switch

- **Arming** — exige `BiometricPrompt` com biometria forte ou credencial do dispositivo (PIN/padrão/senha).
- **TTL** — selecionável entre `5m`, `15m` (padrão) e `30m`; ao expirar, o controle desarma sozinho.
- **Auto-disarm** — bloqueio da tela desarma automaticamente (padrão ligado).
- **Desarmar desliga a acessibilidade** — ao desarmar (botão Parar no Dashboard/Sheet, Quick Settings Tile, ação `[Parar controle]` na notificação, expiração de TTL, auto-disarm ao bloquear a tela ou parada do serviço), o serviço chama `AccessibilityService.disableSelf()` (API 24+, nativo, sem `WRITE_SECURE_SETTINGS` nem permissões extras), desligando o `AccessibilityService` por completo; com `autoDisableAccessibilityOnDisarm` ligado (padrão `true`), a exposição ociosa e os alertas de apps bancários deixam de existir.
- **Armar com 1 toque e retorno biométrico** — com a acessibilidade desligada, tocar em **Armar** no Dashboard ou no bloco **Controle IA** (Quick Settings Tile) abre diretamente as configurações de Acessibilidade do Android (destaque best-effort do serviço via extras `:settings:fragment_args_key` / `:settings:show_fragment_args`, com fallback automático para a tela simples); ao ativar *"Controle Remoto Colab Tunnel"* e voltar, o `BiometricPrompt` (biometria forte/PIN) abre automaticamente para armar a sessão. Durante um fluxo de armamento ativo, quando `DeviceControlAccessibilityService.onServiceConnected()` dispara, um flag one-shot cross-process em `AppPrefs` (janela de 2 minutos, limpo se o usuário voltar sem ativar ou ao expirar) retorna automaticamente ao ColabTunnel (Dashboard ou Quick Settings Tile `ArmSessionActivity`), sem sequestrar toggles manuais feitos nas Configurações e sem nenhuma permissão Android nova. Se o usuário cancelar a biometria com a opção ligada, `disableSelf()` desliga a acessibilidade novamente.
- **Kill switch de 1 toque** — Quick Settings Tile ou ação `[Parar controle]` na notificação persistente desarmam imediatamente, **sem biometria**, permitindo revogação rápida pelo dono e também chamando `disableSelf()` na mesma hora.
- **Atualização a partir de versões anteriores** — para quem já tinha a acessibilidade ligada desarmado, `DeviceControlSheet` oferece o botão *"Desligar acessibilidade agora"*.

### 9.3 Camada 3 — Política Tier 0–3 e anti-self-approval

| Tier | Ferramentas | Política |
| --- | --- | --- |
| **0 — Leitura** | `status`, `ui-tree`, `screenshot`, `apps`, `clipboard` (leitura) | Permitido enquanto armado, sujeito ao Tier 3. `ui-tree` é podada em até **250 nós** e redige senhas para `<redacted>`; `screenshot` exige API 30+ e retorna JPEG reduzido para **720px** gerado em memória. |
| **1 — Ação** | `click`, `swipe`, `key`, `open-app`, `media` | Permitido enquanto armado, sujeito ao Tier 3. |
| **2 — Escrita sensível** | `type`, `clipboard` (escrita) | Exige notificação heads-up interativa `[Permitir]`/`[Negar]`, com timeout de **30 s**, **fail-closed** e **padrão ligado**. |
| **3 — Hard-deny inviolável** | — | **23 pacotes centrais** (bancos, carteiras, autenticadores, gerenciadores de senha, Play Store e o próprio `dev.lgwacker.colabtunnel`) + `com.samsung.knox.*` + telas sensíveis de `com.android.settings` (segurança/biometria/acessibilidade/senhas) + pacotes personalizados do usuário. Nenhum tier acima sobrepõe o bloqueio. |

- **Anti-self-approval** — qualquer ação sobre `dev.lgwacker.colabtunnel` ou sobre os prompts de aprovação do `com.android.systemui` é bloqueada, impedindo que a VM clique em `[Permitir]`, desarme o controle ou manipule o próprio app.
- **Redação de senhas** — campos de senha da árvore de UI são substituídos por `<redacted>` antes de sair do telefone; a árvore é limitada a 250 nós e o corpo HTTP a 256 KiB.

### 9.4 Camada 4 — Log de auditoria local append-only

As ações do controle são registradas em um ring buffer local com **lock cross-process** (últimas **200 entradas**), visível somente dentro do app. Não existe endpoint remoto para ler, editar ou limpar o log — a VM não consegue apagar rastros via HTTP/MCP.

**Riscos residuais aceitos:**

- **Janela armada** — com o controle armado e a tela desbloqueada, uma VM comprometida pode executar Tier 0/1 (ler árvore de UI, screenshot, clipboard, clicar/navegar) até o TTL, o bloqueio da tela ou o kill switch. O arming é uma janela de confiança explícita, não um sandbox por requisição.
- **Dados fora da redação** — a redação cobre campos de senha reconhecidos na `ui-tree`; texto sensível visível em tela ou no clipboard pode ser lido no Tier 0, e screenshots não passam por OCR/redação. `FLAG_SECURE` pode ainda limitar ou esvaziar capturas.
- **Cobertura do AccessibilityService** — depende das APIs de acessibilidade do Android/WebView, podendo ter cobertura parcial em apps com controles customizados ou telas protegidas.
- **Responsabilidade do dono** — a concessão do Serviço de Acessibilidade, a lista de pacotes personalizados do Tier 3 e a disciplina de armar/desarmar são do usuário.
- **Telefone confiável** — o modelo continua assumindo o aparelho não comprometido: root/SO comprometido pode contornar gate Go, biometria e blocklist. O canal VM↔telefone herda a confiança TOFU/fingerprint da seção 3; a VM não autentica o operador além do arming local.

## Fora de escopo / premissas

- **Dispositivo comprometido** — root, depuração USB maliciosa, malware com acesso ao processo do app ou Android desatualizado podem usar a chave do Keystore enquanto o cofre está acessível; o modelo não resiste a um SO comprometido.
- **VM comprometida** — a VM vê em claro as conexões SOCKS5 locais (ex.: T3 Browser Preview) antes de entregá-las ao canal SSH; a criptografia SSH protege o trecho telefone↔VM, não o conteúdo originado dentro da própria VM.
- **Memória do processo** — chaves PEM, refresh token e senha do bundle existem transitoriamente em memória durante o uso (strings Go/Kotlin); não há proteção contra dump de memória do processo.
- **Usuário** — senha fraca do `.ctbundle`, arquivo de senha com permissões frouxas, ou reimportação de bundle adulterado/antigo ficam sob responsabilidade do operador; reexporte o bundle ao rotacionar chaves ou ao trocar de dispositivo.
