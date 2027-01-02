# Arquitetura

O Colab Tunnel tem duas metades: um núcleo Go portátil (`core/`) compilado como AAR via `gomobile bind`, e um app Android Kotlin/Compose (`android/`). O `colabctl` continua sendo o dono do ciclo de vida da VM (up, recycle, sync de sessões e backups); o app apenas lê o plano de controle criptografado no R2, exporta/importa o bundle e conecta na VM CPU-only já existente.

## Visão geral

```mermaid
flowchart LR
  subgraph Phone["Telefone Android — dev.lgwacker.colabtunnel"]
    UI["Compose UI<br/>Onboarding · Dashboard · Settings"]
    Vault["StrongBox Vault<br/>AES-256-GCM"]
    Svc["TunnelForegroundService<br/>notificação + WakeLock"]
    subgraph GoCore["Go core (AAR gomobile)"]
      Mobile["mobile<br/>Mobile · Engine · StatusListener"]
      Tunnel["tunnel<br/>Engine · Socket Activation · Idle"]
      Colab["colab<br/>OAuth · assignments · SSH WebSocket"]
      SSH["sshclient<br/>Transport · keepalive · TOFU"]
      Socks["socks5<br/>CONNECT + blocklist SSRF"]
      R2["r2crypt<br/>S3 SigV4 + rclone crypt"]
      Bundle["bundle<br/>PBKDF2 + ChaCha20-Poly1305"]
    end
    L1["Listener 127.0.0.1:49378<br/>T3"]
    L2["Listener 127.0.0.1:49377<br/>OpenCode"]
    L3["SOCKS5 de saída<br/>127.0.0.1:49379"]
  end

  PC["PC via USB<br/>adb forward 49378 / 49377"]

  subgraph ColabVM["VM Colab CPU-only"]
    SSHD["sshd"]
    T3["T3 :3773<br/>127.0.0.1"]
    OC["OpenCode :4096<br/>127.0.0.1"]
    RS["Listener reverso sshd<br/>127.0.0.1:49379"]
    Browser["T3 Browser Preview"]
  end

  subgraph Google["Google APIs"]
    OA["OAuth2 token"]
    API["GET /tun/m/assignments"]
    WS["SSH WebSocket /colab/ssh"]
  end

  subgraph Control["Plano de controle criptografado no R2"]
    F1["sessions.json"]
    F2["control.json"]
    F3["lease.json"]
  end

  Colabctl["colabctl<br/>lifecycle · sync · bundle"]
  Internet["Internet pública<br/>LAN bloqueada"]

  UI --> Vault
  UI --> Svc
  Svc --> Mobile
  Mobile --> Tunnel
  Mobile --> Bundle
  Mobile --> Colab
  Tunnel --> Colab
  Tunnel --> SSH
  Tunnel --> R2
  Tunnel --> Socks
  PC --> L1
  PC --> L2
  L1 --> Tunnel
  L2 --> Tunnel
  Tunnel --> SSHD
  SSHD --> T3
  SSHD --> OC
  Browser --> RS
  RS -->|"canal SSH reverso"| L3
  L3 --> Socks
  Socks -->|"egress permitido"| Internet
  Colab --> OA
  Colab --> API
  Colab --> WS
  WS --> SSHD
  Colabctl -->|"exporta .ctbundle"| UI
  Colabctl -->|"rclone + r2crypt"| Control
  R2 -->|"GET SigV4 + decrypt"| Control
```

## Componentes do núcleo Go

| Pacote | Arquivos | Responsabilidade |
| --- | --- | --- |
| `internal/bundle` | [bundle.go](../core/internal/bundle/bundle.go) | Formato `.ctbundle` v1: valida o payload, cifra com PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 e abre envelopes com AAD fixo. Também descriptografa o bundle no onboarding via `mobile`. |
| `internal/r2crypt` | [r2crypt.go](../core/internal/r2crypt/r2crypt.go) | Cliente somente leitura S3/R2 (AWS SigV4, região `auto`, serviço `s3`) e implementação compatível com `rclone crypt` para `sessions.json`, `control.json` e `lease.json`. |
| `internal/colab` | [client.go](../core/internal/colab/client.go), [oauth.go](../core/internal/colab/oauth.go), [wsconn.go](../core/internal/colab/wsconn.go), [cleanup.go](../core/internal/colab/cleanup.go) | Fluxo OAuth remote copy-paste, `GET /tun/m/assignments?authuser=0`, validação CPU-only, WebSocket SSH `/colab/ssh` e limpeza de `sshd` órfão via kernel Jupyter. |
| `internal/socks5` | [socks5.go](../core/internal/socks5/socks5.go) | Servidor SOCKS5 mínimo (NO AUTH, somente CONNECT) com blocklist de redes privadas/loopback/link-local/CGNAT/multicast/reservadas, usada pelo proxy reverso do telefone. |
| `internal/sshclient` | [sshclient.go](../core/internal/sshclient/sshclient.go), [tofu.go](../core/internal/sshclient/tofu.go) | Handshake SSH sobre um `Transport` plugável, keepalive (`keepalive@openssh.com`), e pinagem TOFU de host key por sessão. |
| `internal/tunnel` | `core/internal/tunnel/` | Orquestração do engine: máquina de estados, listeners locais com Socket Activation, idle sleep inteligente, forwards, listener reverso `-R 127.0.0.1:49379`, watcher de `sessions.json`/`control.json`/`lease.json`, backoff e política de reconexão, túnel sustentado (`reconnect_grace_seconds`), fast-path resume (cache em RAM) com R2 paralelo, retenção de conexões locais e pacing anti-HoL de assets no forward T3 (`t3_http.go`). |
| `mobile` | `core/mobile/` | Única fronteira exportada para o `gomobile` (`Mobile`, `Engine`, `StatusListener`). Não faz parte de `internal/`. |

### `bundle`: payload do `.ctbundle`

O envelope JSON (`version`, `kdf`, `iterations`, `cipher`, `aad`, `salt_b64`, `nonce_b64`, `ciphertext_b64`) carrega um `Payload` validado:

| Campo | Conteúdo |
| --- | --- |
| `version` | `1` |
| `session_name` | Nome da sessão do `colabctl` (`colab.session`, ex.: `work`). |
| `ssh_private_key_pem` / `ssh_public_key` | Chave SSH usada para autenticar `root@localhost` na VM. |
| `oauth` | `client_id`, `client_secret`, `refresh_token`, `token_uri` para renovar o access token no dispositivo. |
| `r2crypt` | `endpoint`, `bucket`, `bucket_prefix`, `prefix`, `access_key_id`, `secret_access_key`, `crypt_password`, `crypt_password2`, `password_is_obscured`, `filename_encryption` (`standard`/`off`). |
| `forwards` | Regras `name`, `enabled`, `local_port`, `remote_host`, `remote_port` (ex.: `t3` `49378 → 127.0.0.1:3773`, `opencode` `49377 → 127.0.0.1:4096`). |
| `reverse_socks_port` | Porta do listener reverso (`49379`; `0` desabilita). |
| `idle_timeout_seconds` | Janela de ociosidade (padrão `300`; `0` nunca dorme). |
| `reconnect_grace_seconds` | Janela de reconexão sustentada em segundos (opcional no `.ctbundle` v1; omitido = `120` s retrocompatível; `0` desativa). Ver “Túnel sustentado e retomada rápida”. |

O `colabctl export-android-bundle` monta esse payload a partir do `config.json` + segredos do cofre (`rclone.conf`, chave SSH, token OAuth) e grava o envelope com permissão `0600`. O app importa o arquivo (máx. 8 MB), chama `Mobile.decryptBundle(bytes, passphrase)`, valida que o resultado é JSON e regrava no cofre StrongBox.

### `r2crypt`: plano de controle no R2

O `r2crypt` replica o suficiente do `rclone crypt` + backend S3 para o app ler os mesmos objetos que o `colabctl` sincroniza:

- **Senhas** — `rclone obscure` (AES-256-CTR com chave fixa) quando `password_is_obscured=true`; derivação `scrypt(password, salt, N=16384, r=8, p=1)` gerando 80 bytes: `dataKey` (32 B), `nameKey` (32 B) e `nameTweak` (16 B). Salt padrão do rclone ou `crypt_password2`.
- **Nomes de arquivo** — modo `standard`: AES-EME por segmento de caminho + base32 hex sem padding; modo `off`: nomes em claro. O cliente suporta ambos (o bundle carrega `filename_encryption`).
- **Conteúdo** — formato de arquivo rclone crypt: magic `RCLONE\0\0`, nonce inicial de 24 B, blocos de 64 KiB selados com `secretbox` (XSalsa20-Poly1305) incrementando o nonce por bloco.
- **Transporte** — `GET` de objeto via SigV4 (`X-Amz-Content-Sha256` do payload vazio, `X-Amz-Date`, `Authorization`), endpoint sem esquema recebe `https://`. O cliente do app **só lê** (`GetFile`); não escreve nem apaga objetos. `404` → `ErrNotFound`.

Arquivos do plano de controle (todos no mesmo remote/bucket do `colab.sessions_sync_remote`):

| Arquivo | Esquema | Papel |
| --- | --- | --- |
| `sessions.json` | Objeto `sessão → SessionEntry` com `name`, `token`, `url`, `endpoint`, `variant`, `accelerator`, `machine_shape`, `kernel_id`, `session_id` (campos extras preservados em `Raw`). | Identidade e endpoint da VM/sessão. O app usa a entrada bruta para o fingerprint TOFU (ver abaixo). |
| `control.json` | Objeto `sessão → { "status": "running" \| "stopped", "ts": <unix> }` (`ControlState`). | Pulso de ciclo de vida publicado pelo `colabctl` (`running` após subir a VM, `stopped` após parar). O app usa `status: "stopped"` para exibir `VM_STOPPED` e evitar tentar acordar uma VM parada. |
| `lease.json` | Objeto `sessão → { "owner", "run_id", "op", "expires_ts" }` (`LeaseState`). | Lease com TTL para operações exclusivas de ciclo de vida (`up`, `recycle`, etc.) entre executores do `colabctl`. O app observa lease ativo/reciclagem para exibir `VM_RECYCLING` e não competir com a operação. |

Qualquer um dos arquivos ausente (`ErrNotFound`) é tratado como estado desconhecido, não como falha fatal: o app segue com a última informação conhecida ou tenta conectar.

### `colab`: API, OAuth e política CPU-only

- **OAuth remote copy-paste** — `BuildOAuthURL(clientID)` monta `https://accounts.google.com/o/oauth2/auth` com `redirect_uri=https://sdk.cloud.google.com/applicationdefaultauthcode.html`, `response_type=code`, `access_type=offline`, `prompt=consent`, `token_usage=remote` e os escopos `openid`, `userinfo.profile`, `userinfo.email`, `cloud-platform`, `colaboratory`, `drive.file`. `ExchangeAuthCode` troca o código colado por access/refresh token; `RefreshAccessToken` renova o access token no engine usando o `refresh_token` do cofre.
- **Assignments somente leitura** — `ListAssignments` faz apenas `GET /tun/m/assignments?authuser=0` com `Authorization: Bearer` e `X-Colab-Client-Agent: colab-cli`; nunca chama `/tun/m/assign`, não cria, não para e não recicla runtimes. Erros HTTP são classificados em `ColabError` (`conflict_429`, `auth_error`, `not_found`, `bad_gateway`, `cpu_policy_violation`, `network_error`), incluindo o caso `429 already-active-session` com `limit`.
- **CPU-only** — `ValidateCPUOnly` rejeita qualquer assignment com `variant != 0` ou `accelerator != "NONE"` (case-insensitive). `FindCPUAssignment` seleciona o endpoint preferido ou o primeiro assignment válido; se só houver GPU/TPU, retorna `ErrKindPolicy`.
- **SSH WebSocket** — `DialSSHWebSocket` abre `wss://<runtime>/colab/ssh?colab-runtime-proxy-token=...&colab-client-agent=colab-cli&colab-client-agent=ssh-mode-proxy` com o header `X-Colab-Ssh-Pubkey`, e adapta os frames de texto/binário para um `net.Conn` concorrente (`wsConn`). Em `http://` (testes locais), usa `ws://`.
- **Limpeza de `sshd` órfão** — `CleanupStaleSSHD` executa o script Python `StaleSSHDCleanupCode` no kernel Jupyter via canais WebSocket (`/api/kernels/<id>/channels`), enviando `SIGTERM` somente a processos cujo `args` começa com `sshd: ` e não contém `[listener]`; reutiliza um kernel existente ou cria um apenas se não houver nenhum, e nunca apaga kernels.

### `sshclient`: `Transport` plugável e TOFU

O handshake SSH não conhece o Colab: ele recebe um `Transport`:

```go
type Transport interface {
    Dial(ctx context.Context) (net.Conn, error)
    Label() string
}
```

- **Colab (atual)** — o engine usa um `TransportFunc` que chama `colab.DialSSHWebSocket` (WebSocket HTTPS até o runtime).
- **Home server (futuro)** — `DirectSSHTransport{Addr, Timeout}` já implementa `Transport` com TCP direto, permitindo trocar o alvo sem mexer em keepalive, forwards ou TOFU.
- `Connect` valida `HostKeyCallback` e a chave PEM, aplica deadline de handshake (20 s padrão, limitado pelo deadline do contexto), limpa o deadline após o handshake e inicia o loop de keepalive (`keepalive@openssh.com` a cada 20 s; 2 falhas consecutivas fecham o cliente; intervalo negativo desativa).

**TOFU (Trust On First Use)** — `TOFUStore` grava `known_hosts.<session>` e o sidecar `known_hosts.<session>.fp` no diretório de estado do app (arquivos `0600`, escrita atômica com `fsync` + `rename`):

1. A primeira conexão fixa a host key apresentada pelo servidor.
2. Conexões seguintes comparam a chave; divergência retorna `HostKeyMismatchError` (`IsHostKeyMismatch`) e a sessão é rejeitada — a chave nunca é sobrescrita silenciosamente.
3. O sidecar guarda `SessionEntryFingerprint(raw)`: SHA-256 do JSON da entrada em `sessions.json` **sem** os campos voláteis reescritos a cada sync (`token`, `token_expires_at`, `expires_at`, `kernel_id`, `session_id`, `last_execution`, `running`). Quando o fingerprint muda (VM reciclada de fato), `SyncFingerprint` apaga a chave fixada para permitir novo TOFU; se a entrada é a mesma, mismatch continua sendo erro. Fingerprint vazio (entrada indisponível) nunca dispara reset.

### `socks5`: proxy reverso com bloqueio SSRF

O proxy reverso existe para o T3 Browser Preview (e qualquer cliente na VM que use `socks5://127.0.0.1:49379`) sair pela rede do telefone. Fluxo: `sshd` na VM escuta em `127.0.0.1:49379` (via `-R 127.0.0.1:49379`), aceita conexões locais da VM e as entrega pelo canal SSH ao telefone, onde o `socks5.Server` atende a sessão SOCKS5 e disca para a internet saindo pelo rádio do celular.

Regras do servidor ([socks5.go](../core/internal/socks5/socks5.go)):

- Apenas método `NO AUTHENTICATION (0x00)`; cliente que não o oferece recebe `0xFF`.
- Apenas `CONNECT (0x01)`; `BIND`/`UDP ASSOCIATE` recebem `0x07`; `ATYP` desconhecido recebe `0x08`.
- `IsBlockedIP` bloqueia: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (metadata de cloud), `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`; IP inválido também é bloqueado. Endereços IPv4-mapeados em IPv6 passam por `netip.Addr.Unmap()` antes da checagem.
- Para domínios, `LookupIP` resolve **uma vez**; **todos** os IPs retornados são validados (resposta mista público/privado é rejeitada com `0x02`) e o servidor disca para o IP numérico canônico (não para o hostname), impedindo DNS rebinding entre a checagem e o dial.
- Timeout padrão de conexão/handshake de 15 s; relay bidirecional com half-close (`CloseWrite`).

### Portas e encaminhamentos

| Porto no telefone (loopback) | Destino | Observação |
| --- | --- | --- |
| `127.0.0.1:49378` | `127.0.0.1:3773` na VM (T3) | Sempre habilitado. Também acessível pelo PC via `adb forward tcp:49378 tcp:49378`. |
| `127.0.0.1:49377` | `127.0.0.1:4096` na VM (OpenCode) | Opcional; alternável em Configurações (`services.opencode` no bundle). `adb forward tcp:49377 tcp:49377` no PC. |
| `127.0.0.1:49379` no telefone (SOCKS5) | Egress via rede do celular | O listener reverso equivalente fica em `127.0.0.1:49379` **na VM**; `reverse_socks_port=0` desativa ambos. |

Os listeners locais são exclusivamente `127.0.0.1`; não há bind em `0.0.0.0` nem exposição na LAN.

### Proteção contra Head-of-Line (HoL) blocking no forward T3

O Colab impõe um único WebSocket `/colab/ssh` por VM e o `golang.org/x/crypto/ssh` abre cada canal `direct-tcpip` com janela de 2 MiB; downloads paralelos de `GET /api/assets/*` (ex.: várias imagens de uma thread ao mesmo tempo) saturam o pipe SSH/WebSocket único e atrasam probes de `/ws` e RPCs interativos em links móveis lentos. No forward `t3` (`127.0.0.1:49378`), [t3_http.go](../core/internal/tunnel/t3_http.go) + [engine.go](../core/internal/tunnel/engine.go) inspecionam requisições HTTP/1.1 e enfileiram apenas os downloads de bulk `GET /api/assets/*` em um gate FIFO cancel-aware (`MaxConcurrentBulkAssets`, padrão `1`, configurável em `tunnel.Options`; negativo desativa).

- **Bypass interativo imediato** — upgrades WebSocket (`Upgrade: websocket`, `/ws`), `/.well-known/*`, `/api/auth/*`, `POST`/`PUT`/`DELETE` (incluindo `/api/attachments/upload/*`), `HEAD`, SSE (`text/event-stream` / streaming chunked com repasse de chunks sem buffer), fallback TCP não-HTTP/binário e forwards não-`t3` (`opencode`) não passam pelo gate.
- **Keep-alive por requisição** — o slot de bulk é liberado assim que cada resposta de asset termina (nunca atravessa o keep-alive ocioso); sockets keep-alive reutilizados são reclassificados a cada requisição, e clientes que abortam enquanto aguardam na fila são removidos antes de discar o SSH.
- **Transparência e custo zero** — `Range`/`206 Partial Content`, `304 Not Modified`, `ETag` e `Content-Encoding` passam intactos; nenhuma goroutine em segundo plano nem custo de bateria em `STANDBY` ou `CONNECTED` ocioso; sem quebra de API `gomobile` ou do esquema `.ctbundle` v1.

## Estado, Socket Activation e Smart Idle Sleep

O engine expõe o estado via JSON (`getStatusJSON`) e o serviço Android traduz para `TunnelStatus`/`TunnelState`:

```mermaid
stateDiagram-v2
  [*] --> STOPPED
  STOPPED --> STANDBY: Conectar / boot com cofre
  STANDBY --> CONNECTING: conexão local 49378/49377 ou Wake
  CONNECTING --> CONNECTED: SSH + TOFU + forwards + SOCKS reverso prontos
  CONNECTING --> VM_STOPPED: control.json status=stopped / assignment ausente ou vazio no Colab
  CONNECTING --> VM_RECYCLING: lease ativo / VM em reciclagem
  CONNECTING --> ERROR: falha terminal / OAuth / política CPU-only
  CONNECTED --> STANDBY: Smart Idle Sleep / Sleep manual
  CONNECTED --> VM_STOPPED: VM parada
  CONNECTED --> VM_RECYCLING: VM reciclada
  CONNECTED --> RECONNECTING: quedas de SSH/rede (grace > 0)
  CONNECTING --> RECONNECTING: quedas de SSH/rede (grace > 0)
  RECONNECTING --> CONNECTED: retorno validado / fast-path resume
  RECONNECTING --> STANDBY: janela expirada / Sleep manual
  RECONNECTING --> VM_STOPPED: control.json status=stopped / assignment ausente ou vazio no Colab
  RECONNECTING --> VM_RECYCLING: lease ativo / reciclagem
  RECONNECTING --> ERROR: condição terminal (política CPU-only, host key/OAuth)
  CONNECTED --> ERROR: erro terminal (grace = 0)
  VM_STOPPED --> STANDBY: Wake / nova conexão
  VM_RECYCLING --> STANDBY: Wake / nova conexão
  ERROR --> STANDBY: Wake / nova conexão
  STANDBY --> STOPPED: Stop
  CONNECTING --> STOPPED: Stop
  CONNECTED --> STOPPED: Stop
  RECONNECTING --> STOPPED: Stop
  VM_STOPPED --> STOPPED: Stop
  VM_RECYCLING --> STOPPED: Stop
  ERROR --> STOPPED: Stop
```

| Estado | SSH | Listeners locais | Wake lock | Notificação |
| --- | --- | --- | --- | --- |
| `STOPPED` | — | fechados | não | serviço encerrado |
| `STANDBY` | fechado | `127.0.0.1:49378` (+ `49377` se habilitado) ligados | não | "Em espera (toque ou abra o T3)" |
| `CONNECTING` | discando | ligados (conexões aguardam) | sim | "Conectando à VM Colab..." |
| `RECONNECTING` | rediscando | ligados (conexões aguardam até ~25 s ou o fim da janela) | sim | "Reconectando..." |
| `CONNECTED` | ativo | ativos + `-R 127.0.0.1:49379` | sim | "Conectado · T3 :49378" |
| `VM_RECYCLING` | — | ligados | não | "VM reciclando (GitHub Actions)" |
| `VM_STOPPED` | — | ligados | não | "VM parada" |
| `ERROR` | — | ligados | não | "Erro: <motivo>" |

- **Socket Activation** — em `STANDBY` os listeners TCP de loopback permanecem abertos, mas não existe sessão SSH nem wake lock. Quando um cliente local conecta em `127.0.0.1:49378`/`49377` (ex.: navegador do PC via `adb forward`, ou WebView do T3), o engine transita para `CONNECTING`, estabelece SSH + forwards e só então conclui o relay da conexão aceita. O botão **Wake** e o início pelo dashboard disparam o mesmo caminho sem esperar conexão.
- **Retenção de conexões locais (Local Connection Hold)** — conexões aceitas em `127.0.0.1:49378`/`49377` durante `CONNECTING` ou `RECONNECTING` aguardam o retorno do SSH (até ~25 s ou o término da janela de reconexão) antes de serem encaminhadas, reduzindo erros visíveis em trocas de rede.
- **Smart Idle Sleep** — em `CONNECTED`, o engine monitora `active_connections` (canais T3/OpenCode/SOCKS) e `last_activity_unix`; atividade/conexões renovam a janela de `idle_timeout_seconds` (padrão 300 s; `0` desativa). O estado de tela do Android (`ACTION_SCREEN_ON`/`ACTION_SCREEN_OFF` → `engine.notifyScreenState` → `screen_on` no status) e mudanças de rede (`ConnectivityManager` com debounce de 750 ms → `engine.notifyNetworkChanged`) realimentam a decisão de ociosidade/reconexão. Ao expirar a janela (ou em **Sleep** manual), o engine fecha o SSH, limpa o cache de fast-path e volta a `STANDBY`, **mantendo a VM viva** e os listeners abertos para a próxima ativação; o contador restante aparece no dashboard (`idle_remaining_seconds`).
- **Wake lock** — o `TunnelForegroundService` mantém `PARTIAL_WAKE_LOCK` enquanto o estado é `CONNECTING`, `RECONNECTING` ou `CONNECTED` (`TunnelStatus.isActive`), inclusive com a tela apagada (timeout máximo de 30 min), e libera imediatamente ao sair desses estados e em `onDestroy`.

### Túnel sustentado e retomada rápida

- **Túnel sustentado (`reconnect_grace_seconds`)** — ao perder a rede ou cair o SSH estando em `CONNECTED`/`CONNECTING`, o engine mantém a intenção ativa por até `reconnect_grace_seconds` (padrão `120` s; `0` desativa) no estado `RECONNECTING` ("Reconectando..."). O status JSON expõe `reconnect_grace_seconds` e `reconnect_remaining_seconds`. Enquanto offline, aguarda o retorno de rede validada (`NET_CAPABILITY_VALIDATED` via `ConnectivityManager.NetworkCallback` → `notifyNetworkChanged()` / `notifyNetworkLost()`) sem polling agressivo; com rede disponível, usa backoff curto (`1s → 2s → 4s → 8s → 15s`). Para imediatamente em condições terminais (`VM_STOPPED`, `VM_RECYCLING`, violação CPU-only `ErrKindPolicy`, `HostKeyMismatchError` sem reciclagem, falha OAuth permanente, `SleepNow`/`Stop`) e nunca é iniciado a partir de `STANDBY`/`STOPPED`/`VM_STOPPED`/`VM_RECYCLING`. Se a janela expirar sem recuperação, libera wake lock/recursos e volta a `STANDBY` ("Em espera (sem rede após 2 min)"), mantendo o Socket Activation pronto.
- **Fast-path resume + R2 paralelo** — após `ValidateCPUOnly` e TOFU, o engine mantém em RAM o cache da última sessão verificada (`runtimeURL`, `proxyToken`, `kernelID`, `sessionFingerprint`, `verifiedAt`, TTL de 15 min). Numa reconexão dentro do TTL, disca direto para `wss://<runtime>/colab/ssh` com o TOFU existente, pulando R2, OAuth e `ListAssignments`; em falha não-429, invalida o cache e faz fallback transparente para o caminho frio na mesma tentativa. No caminho frio, `control.json`, `lease.json` e `sessions.json` são buscados em paralelo no R2. O cache é limpo em `SleepNow`, sono por ociosidade, `Stop`, `VM_STOPPED`, `VM_RECYCLING`, erros de autenticação OAuth e recarga de configuração.
- **Recuperação 429** — a progressão padrão de backoff é `1s → 2s → 4s → 8s → 12s`, executando `CleanupStaleSSHD` nas tentativas 1 e 3.
- **Ciclo de vida Android** — `TunnelForegroundService` roda em primeiro plano (`foregroundServiceType="specialUse"`, notificação silenciosa de baixa prioridade), executa todas as chamadas bloqueantes do `Engine` em um `ExecutorService` de thread única e delega ao `BootReceiver` o retorno a `STANDBY` após `BOOT_COMPLETED` quando há cofre importado.

## Fronteira `gomobile`

Somente `core/mobile` é compilado pelo `gomobile bind`:

```bash
gomobile bind -javapkg=dev.lgwacker.colabtunnel \
  -target=android/arm64 \
  -androidapi 29 \
  -ldflags="-s -w" \
  -o android/app/libs/colabtunnel.aar \
  ./mobile
```

Isso gera a API Java/Kotlin em `dev.lgwacker.colabtunnel.mobile` consumida pelo app (`android/app/build.gradle.kts` usa `implementation(files("libs/colabtunnel.aar"))`; o AAR é gerado no CI e ignorado pelo Git). Superfície chamada pelo Kotlin:

| Símbolo | Uso no app |
| --- | --- |
| `Mobile.decryptBundle(bytes, passphrase): String` | Onboarding: abre o `.ctbundle` e devolve o JSON de configuração. |
| `Mobile.buildOAuthURL(clientId): String` | Diálogo de reautenticação: abre o consentimento Google no Chrome. |
| `Mobile.exchangeOAuthCode(clientId, clientSecret, code): String` | Troca o código colado por tokens e devolve JSON (`access_token`, `refresh_token`, `expires_in`). |
| `Mobile.newEngine(configJson, stateDir, statusListener): Engine` | Serviço: cria o engine com o JSON do cofre e um diretório de estado privado (`filesDir/engine-state`). |
| `Engine.startStandby()`, `wakeNow()`, `sleepNow()`, `stop()` | Controle transacional do ciclo de vida/estado. |
| `Engine.getStatusJSON()` | Snapshot síncrono do status (além do push via `StatusListener.onStatusChanged`). |
| `Engine.notifyScreenState(on)`, `notifyNetworkChanged()`, `notifyNetworkLost()` | Eventos do Android para a política de ociosidade e reconexão: tela, retorno de rede validada (`NET_CAPABILITY_VALIDATED` via `ConnectivityManager.NetworkCallback` → `notifyNetworkChanged()`) e perda de rede (`notifyNetworkLost()`). |
| `Engine.updateReconnectGraceSeconds(seconds)` | Configurações: atualiza `reconnect_grace_seconds` em runtime (`0` desativa). |

O JSON de status consumido por `TunnelModels.kt` contém: `state` (`STOPPED`, `STANDBY`, `CONNECTING`, `RECONNECTING`, `CONNECTED`, `VM_RECYCLING`, `VM_STOPPED`, `ERROR`), `detail`, `session_name`, `screen_on`, `idle_timeout_seconds`, `idle_remaining_seconds`, `reconnect_grace_seconds`, `reconnect_remaining_seconds`, `active_connections`, `connected_since_unix`, `last_activity_unix`, `last_error` e `channels` (`t3`, `opencode`, `socks5` → `port`, `enabled`, `active`, `tx_bytes`, `rx_bytes`).

## Camada Android (Kotlin/Compose)

- **Build e plataforma** — `compileSdk 36` e `targetSdk 36` (Android 16), versões de plugins/dependências centralizadas no Gradle Version Catalog (`android/gradle/libs.versions.toml`), e Predictive Back nativo habilitado com `android:enableOnBackInvokedCallback="true"` no `<application>`.
- **`MainActivity`** — edge-to-edge, pede `POST_NOTIFICATIONS` no Android 13+, aplica `FLAG_SECURE` enquanto a tela de onboarding ou o diálogo de OAuth estão visíveis, e alterna entre `OnboardingScreen` e `DashboardScreen` conforme `Vault.hasConfig()`.
- **`OnboardingScreen`** — seleciona `.ctbundle` via Storage Access Framework (`OpenDocument`), limita a 8 MB, chama `Mobile.decryptBundle` em `Dispatchers.IO`, valida JSON, grava no `Vault` e inicia o serviço (`startOrReload`).
- **`DashboardScreen`** — cartão de status e ações (Wake/Sleep/Conectar/Parar), contadores por canal, contagem regressiva de ociosidade, reautenticação OAuth, cartão de bateria (checa `PowerManager.isIgnoringBatteryOptimizations` e abre os detalhes do app) e cartão ADB com os comandos copiáveis.
- **`SettingsSheet`** — ajusta `idle_timeout_seconds` (60/300/600/900/0) e `reconnect_grace_seconds` (Desligado `0`, 2 min padrão, 5 min, 15 min), habilita/desabilita o forward do OpenCode e o proxy reverso SOCKS5; regrava o JSON no `Vault` e recarrega o engine.
- **`Vault`** — `filesDir/vault.enc` (`12-byte IV || ciphertext + 16-byte GCM tag`), chave AES-256-GCM no AndroidKeyStore (alias `colab_tunnel_vault_aes256_gcm_v1`, StrongBox preferido, fallback TEE). Ver [security.md](security.md).
- **`AppUpdater` / `UpdateInstallReceiver`** — auto-atualização sob demanda a partir das Releases do GitHub: verifica e baixa o APK com SHA-256 obrigatório; instala primariamente via `PackageInstaller.Session` com `UPDATE_PACKAGES_WITHOUT_USER_ACTION` (`SessionParams.USER_ACTION_NOT_REQUIRED` em API 31+), usando `PendingIntent` explícito para o `UpdateInstallReceiver` não exportado e apagando o APK de `cache/updates/` após o `commit()`. Se a sessão falhar antes do commit, faz fallback para `FileProvider` + `Intent.ACTION_VIEW`. O andamento é observável via `installStateFlow` (`Idle`, `Installing`, `PendingUserAction`, `Succeeded`, `Failed`) e refletido na UI (`UpdateUiState.Installing`).
- **`TunnelForegroundService` / `BootReceiver`** — hospedam o engine, notificação, wake lock, listeners de tela/rede e auto-start em standby no boot.
- **`DeviceControlAccessibilityService` (acessibilidade sob demanda)** — roda no processo `:tunnel` e, ao desarmar (Dashboard/`DeviceControlSheet`, Tile, notificação, TTL, auto-disarm ao bloquear a tela ou parada do serviço), chama `disableSelf()` nativo (API 24+, sem `WRITE_SECURE_SETTINGS` nem permissões extras). O desligamento cruza processos via `ACTION_DISABLE_ACCESSIBILITY` / `MSG_DISABLE_ACCESSIBILITY` até `:tunnel`; `onServiceConnected()` nunca chama `disableSelf()` desarmado. Preferência `autoDisableAccessibilityOnDisarm` (padrão `true`). Com a acessibilidade desligada, **Armar** no Dashboard ou no bloco **Controle IA** (Quick Settings Tile) abre as configurações de Acessibilidade com pending-arm em `ArmSessionActivity`: ao ativar *"Controle Remoto Colab Tunnel"* e voltar, o `BiometricPrompt` abre automaticamente (cancelar com a opção ligada chama `disableSelf()` de novo); `DeviceControlSheet` também oferece **Desligar acessibilidade agora**.

## Interação com o `colabctl`

1. O `colabctl` provisiona a VM CPU-only, mantém o `sshd` e publica `sessions.json`/`control.json`/`lease.json` no R2 via rclone/r2crypt (contrato compartilhado com o app; nomes de arquivo e campos idênticos aos definidos em `r2crypt.go`/`tofu.go`).
2. `colabctl export-android-bundle` gera o `.ctbundle` a partir do `config.json` e dos segredos do cofre; o app só precisa desse arquivo + senha para operar.
3. Em runtime o app fala diretamente com Google OAuth, API de assignments do Colab (somente leitura) e o WebSocket SSH do runtime; não há daemon `colabctl` no caminho.
4. O app nunca cria, para ou recicla a VM: quando o `colabctl` está reciclando (`lease.json` ativo / `VM_RECYCLING`) ou a VM está parada — `control.json` `status: "stopped"`, lista de assignments vazia em `GET /tun/m/assignments` (`Nenhuma VM Colab ativa no momento`) ou sessão ausente nessa lista (`Sessão <session> não encontrada no Colab (VM parada)`) — o app apenas informa `VM_STOPPED` e tenta de novo no próximo Wake/conexão. Vindo de `CONNECTING` ou `RECONNECTING`, essas condições de assignment levam a `VM_STOPPED` na hora, e em `RECONNECTING` também limpam o cache de fast-path sem esperar o grace expirar; assignments somente GPU/TPU (`ErrKindPolicy`) continuam falhando fechado como `ERROR`.
