# Colab Tunnel

App Android nativo (núcleo Go + Kotlin/Compose) que substitui o túnel SSH do Termux por um túnel SSH sob demanda para a VM CPU-only do Colab: mínimo de bateria, cofre respaldado por hardware e encaminhamento estrito de loopback.

- Arquitetura: [docs/architecture.md](docs/architecture.md)
- Modelo de segurança: [docs/security.md](docs/security.md)
- CI / release: [.github/workflows/build-apk.yml](.github/workflows/build-apk.yml)

## Recursos

- **Socket Activation** — listeners locais em `127.0.0.1:49378` (T3) e `127.0.0.1:49377` (OpenCode, opcional) ficam ligados em standby; a primeira conexão (ou o toque em Conectar/Wake) acorda a sessão SSH. Ao dormir, o SSH é fechado sem desligar a VM.
- **Smart Idle Sleep** — sem conexões ativas/atividade por `idle_timeout_seconds` (padrão `300` s; `0` desliga), o engine fecha o SSH e libera o wake lock, voltando ao standby. Ajustável em Configurações: 1, 5, 10, 15 min ou Nunca.
- **Túnel sustentado (reconnect grace)** — quedas de rede/SSH em `CONNECTED`/`CONNECTING` mantêm o túnel ativo por `reconnect_grace_seconds` (padrão `120` s / 2 min; `0` desliga) no estado `RECONNECTING` ("Reconectando..."), aguardando rede validada sem polling agressivo quando offline e com backoff curto (`1s → 2s → 4s → 8s → 15s`) quando há rede. Para imediatamente em condições terminais (VM parada/reciclando, violação CPU-only, host key divergente, falha OAuth permanente, Sleep/Stop) e, ao expirar a janela, volta ao standby mantendo o Socket Activation pronto. Ajustável em Configurações: Desligado, 2 min (padrão), 5 min ou 15 min. Conexões locais aceitas em `49378`/`49377` durante `CONNECTING`/`RECONNECTING` aguardam o retorno do SSH (até ~25 s ou o fim da janela).
- **Retomada rápida (fast-path resume) e R2 paralelo** — a última sessão verificada (após `ValidateCPUOnly` e TOFU) fica em cache na RAM por 15 min; dentro desse TTL a reconexão disca direto para `wss://<runtime>/colab/ssh` pulando R2, OAuth e `ListAssignments`, com fallback transparente para o caminho frio na mesma tentativa em falha não-429. No caminho frio, `control.json`, `lease.json` e `sessions.json` são buscados em paralelo no R2; a recuperação de `429` usa backoff `1s → 2s → 4s → 8s → 12s` com `CleanupStaleSSHD` nas tentativas 1 e 3.
- **Anti-HoL no forward T3 (pacing de assets)** — como o Colab só permite um WebSocket `/colab/ssh` por VM e cada canal `direct-tcpip` tem janela de 2 MiB, downloads paralelos de `GET /api/assets/*` (ex.: várias imagens de uma thread) saturariam o pipe e atrasariam `/ws` e RPCs interativos em links móveis lentos; o forward `t3` (`127.0.0.1:49378`) enfileira esses assets em um gate FIFO cancel-aware (`MaxConcurrentBulkAssets`, padrão `1`; negativo desativa), liberando o slot ao fim de cada resposta sem segurar keep-alive ocioso. WebSocket (`/ws`), `/.well-known/*`, `/api/auth/*`, `POST`/`PUT`/`DELETE` (incluindo uploads), `HEAD`, SSE, TCP não-HTTP e o forward `opencode` passam direto; `Range`/`206`, `304`, `ETag` e `Content-Encoding` são preservados, sem goroutines extras em standby.
- **StrongBox Vault** — o `.ctbundle` é descriptografado pelo núcleo Go e regravado com AES-256-GCM em chave não exportável do Android Keystore (StrongBox quando disponível; fallback TEE). `allowBackup=false`, regras de extração bloqueando backup/transferência e `FLAG_SECURE` em onboarding/OAuth.
- **SSRF-blocked Reverse SOCKS5** — `-R 127.0.0.1:49379` expõe na VM (somente no loopback dela) um SOCKS5 servido pelo telefone. O servidor só aceita `CONNECT`, sem autenticação, e bloqueia loopback, RFC 1918, link-local/metadata, CGNAT, multicast, reservado e ULA IPv6, com `Unmap()` de IPv4-mapeado e resolução única + dial por IP numérico (anti-DNS-rebinding).
- **Controle Remoto do Dispositivo (Fase 2A, v0.3.0)** — segundo listener SSH reverso `-R 127.0.0.1:49380` na mesma sessão SSH, com gate fail-closed, arming biométrico/PIN, política Tier 0–3 e log de auditoria local; desarmado por padrão (ver seção abaixo).
- **CPU-only enforcement** — o app só conecta a assignments `variant == 0` e `accelerator == "NONE"`; a API do Colab é usada apenas em leitura (`GET /tun/m/assignments`) e nunca chama `/tun/m/assign`.
- **Atualizador no app (on-demand)** — consulta a API pública de Releases do GitHub (`https://api.github.com/repos/lgwacker/colab-tunnel/releases/latest`) somente sob demanda, sem polling em segundo plano e sem telemetria: no máximo 1 verificação a cada 6 horas ao abrir o Dashboard, além do botão **Verificar atualizações** em Configurações. Antes de instalar, exige HTTPS com allowlist de hosts, SHA-256 idêntico ao de `SHA256SUMS.txt` (fail-closed) e conta com a assinatura Android imposta pelo SO; a permissão `REQUEST_INSTALL_PACKAGES` só é solicitada no momento da instalação.

## Quick Start

Pré-requisitos: `colabctl` configurado (sessão, chave SSH, OAuth do Colab e remote `r2crypt` em `colab.sessions_sync_remote`). Gere o bundle criptografado no host do `colabctl`:

```bash
colabctl export-android-bundle -o work.ctbundle
```

O comando pede a senha do bundle duas vezes (sem eco). Para automação, use `--passphrase-file <arquivo>` (a senha é a primeira linha do arquivo e nunca vai em `argv`). Opções úteis: `--idle-timeout 300` (padrão), `--rclone-conf`, `--ssh-key`, `--oauth-token-file`. O arquivo é escrito atomicamente com permissão `0600`.

1. Transfira `work.ctbundle` para o telefone (ex.: `adb push work.ctbundle /sdcard/Download/`).
2. Abra o Colab Tunnel → **Selecionar .ctbundle** → digite a senha → **Importar e ativar túnel**.
3. Toque em **Conectar**: o app fica em standby e o Socket Activation acorda o SSH na primeira conexão. No telefone, o T3 responde em `http://127.0.0.1:49378` e o OpenCode em `http://127.0.0.1:49377` (quando habilitado).
4. Se o OAuth expirar, use o botão de reautenticar no dashboard (login Google no Chrome + código copiado/colado); o novo `refresh_token` é gravado no cofre criptografado.

> Reexportar e reimportar o `.ctbundle` é necessário após trocar chaves/configurações no `colabctl`. Senha errada ou bundle adulterado falha com mensagem genérica (ChaCha20-Poly1305 autenticado).

## Bateria no Galaxy S23 (One UI)

Para o serviço em primeiro plano não ser colocado para dormir pelo Android:

- **Configurações → Aplicativos → ColabTunnel → Bateria → Sem restrições** (na One UI o rótulo aparece como "Colab Tunnel"; pacote `dev.lgwacker.colabtunnel`).
- O dashboard mostra o cartão **Bateria (Galaxy S23)** com o estado *Otimizada* / *Sem restrições* (via `PowerManager.isIgnoringBatteryOptimizations`) e um atalho para as configurações do app.
- O serviço mantém uma notificação persistente de status e segura `PARTIAL_WAKE_LOCK` em `CONNECTING`, `RECONNECTING` e `CONNECTED` (inclusive com a tela apagada, com timeout de 30 min), liberando imediatamente ao sair desses estados e em standby; o túnel sustentado aguarda o retorno de rede validada em vez de ficar rediscando sem rede.
- No boot, se houver cofre importado, o app volta em standby (sem abrir SSH sozinho).

## Uso no PC via USB (ADB)

Com o celular conectado por USB e a depuração USB ativa, no PC:

```bash
adb forward tcp:49378 tcp:49378   # T3
adb forward tcp:49377 tcp:49377   # OpenCode (se habilitado)
```

Depois abra `http://127.0.0.1:49378` (T3) ou `http://127.0.0.1:49377` (OpenCode) no navegador do PC. O acesso é ao loopback do telefone encaminhado pelo `adb`; em standby a primeira requisição acorda o túnel. O cartão **PC via USB (ADB)** do dashboard traz os comandos prontos para copiar. Se o `idle_timeout_seconds` expirar sem atividade, o túnel dorme e a próxima requisição acorda de novo — ajuste ou desligue o timeout em Configurações.

## Controle Remoto do Dispositivo (Fase 2A — v0.3.0)

Controle nativo do telefone a partir da VM, **desarmado por padrão** e sem Termux, ADB ou porta TCP local no Android:

- **Transporte** — segundo listener SSH reverso `-R 127.0.0.1:49380` na **mesma sessão SSH** do SOCKS5 (`49379`). O `.ctbundle` v1 aceita `device_control_port` opcional (padrão `49380`, 100% retrocompatível). No telefone, um `net/http.Server` da stdlib Go atende diretamente sobre o listener SSH, sem abrir porta local.
- **Zero-Trust em 4 camadas** — (1) gate Go fail-closed: desarmado responde `403 DISARMED` sem tocar JNI/Kotlin/Accessibility, com corpo máximo de `256 KiB` (`413`); (2) arming por `BiometricPrompt` forte ou PIN/padrão/senha do dispositivo, TTL de `5m`/`15m`/`30m` (padrão `15m`), auto-disarm ao bloquear a tela (padrão ligado) e kill switch de 1 toque; (3) política Tier 0–3 com aprovação interativa para escritas sensíveis e blocklist inviolável; (4) log de auditoria local append-only.
- **Tiers** — **Tier 0 (leitura):** `status`, `ui-tree` (podada em até 250 nós, senhas como `<redacted>`), `screenshot` (API 30+, JPEG reduzido para 720px em memória), `apps`, leitura de `clipboard`; **Tier 1 (ação):** `click`, `swipe`, `key`, `open-app`, `media`; **Tier 2 (escrita sensível):** `type` e escrita de `clipboard`, sempre precedidos de notificação heads-up `[Permitir]`/`[Negar]` (timeout de 30 s, fail-closed, padrão ligado); **Tier 3 (hard-deny):** 23 pacotes sensíveis (bancos, carteiras, autenticadores, gerenciadores de senha, Play Store, o próprio ColabTunnel), `com.samsung.knox.*`, telas críticas de `com.android.settings` (segurança/biometria/acessibilidade/senhas) e pacotes extras definidos pelo usuário. O anti-autoaprovação bloqueia qualquer ação em `dev.lgwacker.colabtunnel` ou em prompts de aprovação do `com.android.systemui`.
- **Ghost Mode** — o `DeviceControlAccessibilityService` roda no processo `:tunnel` (nunca acorda a UI), retorna imediatamente quando desarmado e o idle sleep só é pausado enquanto o controle está explicitamente armado, retomando na hora ao desarmar.
- **Acessibilidade sob demanda** — ao desarmar por qualquer gatilho (Parar no Dashboard/Sheet, Quick Settings Tile, `[Parar controle]` na notificação, TTL, bloqueio da tela ou parada do serviço), o serviço chama `disableSelf()` (API 24+, nativo, sem `WRITE_SECURE_SETTINGS` e zero permissões extras) e fica completamente desligado, evitando alertas de apps bancários (ex.: Nubank). Preferência **Desativar acessibilidade ao desarmar** (`autoDisableAccessibilityOnDisarm`, padrão `true`, no `DeviceControlSheet`, que também oferece **Desligar acessibilidade agora** para atualizações). Com a acessibilidade desligada, tocar em **Armar** no Dashboard ou no bloco **Controle IA** (Quick Settings Tile) abre direto as configurações de Acessibilidade — com destaque direto best-effort do serviço via extras (`:settings:fragment_args_key` / `:settings:show_fragment_args`) e fallback automático para a tela simples. Ao ativar *"Controle Remoto Colab Tunnel"*, `DeviceControlAccessibilityService.onServiceConnected()` detecta o fluxo de armamento ativo (flag one-shot cross-process em `AppPrefs`, janela de 2 min, limpo ao voltar sem ativar ou ao expirar) e retorna automaticamente ao ColabTunnel (Dashboard ou `ArmSessionActivity` do Quick Settings Tile), sem sequestrar toggles manuais nas Configurações e sem novas permissões; o `BiometricPrompt` abre automaticamente para armar (cancelar a biometria com a opção ligada chama `disableSelf()` novamente).
- **Kill switch de 1 toque** — Quick Settings Tile ou ação `[Parar controle]` na notificação persistente, sem biometria.
- **Onboarding guiado em 3 passos** — (1) Permitir configurações restritas (Android 13+), (2) Ativar o Serviço de Acessibilidade, (3) Adicionar o Quick Settings Tile (1 toque no Android 13+).

### Servidor MCP na VM (somente stdlib)

[`mcp/colab_phone_mcp.py`](mcp/colab_phone_mcp.py) é um servidor MCP JSON-RPC 2.0 sobre stdio, em Python 3.11+ puro (sem dependências externas), que fala com `http://127.0.0.1:49380` e expõe as 11 ferramentas:

| Ferramenta | Tier |
| --- | --- |
| `phone_status`, `phone_ui_tree`, `phone_screenshot`, `phone_list_apps`, `phone_clipboard` (leitura) | 0 |
| `phone_click`, `phone_swipe`, `phone_key`, `phone_open_app`, `phone_media` | 1 |
| `phone_type`, `phone_clipboard` (escrita; leitura no Tier 0) | 2 |

```bash
python3 mcp/colab_phone_mcp.py        # MCP stdio (para o cliente MCP)
python3 mcp/colab_phone_mcp.py --cli  # depuração direta no terminal
```

No modo `--cli` as ferramentas podem ser chamadas diretamente no terminal, sem cliente MCP; qualquer chamada com o controle desarmado retorna `403 DISARMED`. O servidor não lê, edita nem limpa o log de auditoria (não há endpoint remoto para isso).

## Build e Release (GitHub Actions)

O workflow [`.github/workflows/build-apk.yml`](.github/workflows/build-apk.yml) roda em `push` para `main` e tags `v*`, em `pull_request` e em `workflow_dispatch` (com input opcional `version`, ex.: `v0.1.0` ou `0.1.0`, para builds de release):

1. **`test-go`** — `go vet ./...` e `go test -race -v ./...` em `core/` (Go da versão declarada em `core/go.mod`, com cache de `core/go.sum`).
2. **`build-android`** — o passo `Resolve version metadata` (`id: version`) deriva `VERSION_NAME` e `VERSION_CODE`; o job instala Java 21 (Temurin), Go (quando não há cache do AAR), SDK/NDK Android (`platforms;android-35`, `build-tools;35.0.0`, `ndk;27.2.12479018`), compila o AAR `arm64`-only com `gomobile bind` (`-javapkg=dev.lgwacker.colabtunnel -target=android/arm64 -androidapi 29 -ldflags="-s -w" -o android/app/libs/colabtunnel.aar ./mobile`), roda `gradle -p android testDebugUnitTest assembleDebug` e publica o APK debug como artifact `colabtunnel-debug-apk`.
3. **Release assinada** — com secrets de assinatura presentes, roda `gradle -p android -PversionName="$VERSION_NAME" -PversionCode="$VERSION_CODE" assembleRelease` e publica o artifact `colabtunnel-release-apk` com `colabtunnel-v${VERSION_NAME}-release.apk` + `SHA256SUMS.txt`.
4. **GitHub Release** — em tags `v*`, exige os secrets de assinatura (se ausentes, o passo `Verify signed release assets` falha explicitamente para não publicar uma Release sem APK assinado/verificável) e anexa `colabtunnel-vX.Y.Z-release.apk` e `SHA256SUMS.txt` via `softprops/action-gh-release@v2` (`generate_release_notes: true`, `contents: write`).

O repositório não versiona o wrapper Gradle (`gradlew`/JAR); o CI usa Gradle `8.10.2` via `gradle/actions/setup-gradle@v4`, a mesma versão de `android/gradle/wrapper/gradle-wrapper.properties`. O AAR gerado (`android/app/libs/colabtunnel.aar`) é artefato de build e está no `.gitignore`.

### Publicando uma nova Release

```bash
git tag v0.1.0
git push --tags
```

- **`VERSION_CODE` monotônico** — derivado de `vMAJOR.MINOR.PATCH` (ou `MAJOR.MINOR.PATCH` no input `version` do `workflow_dispatch`) como `MAJOR * 10000 + MINOR * 100 + PATCH`: `v0.1.0` → `100`, `v0.1.1` → `101`, `v0.2.0` → `200`, `v1.0.0` → `10000`. `MINOR` e `PATCH` precisam ser `< 100`; tags fora do formato `vMAJOR.MINOR.PATCH` (ou com `MINOR`/`PATCH >= 100`) falham no passo de versão. Sem tag `v*` e sem `version` no `workflow_dispatch`, o build usa `VERSION_NAME=0.1.0` e `VERSION_CODE=1`.
- **Assets publicados na Release** — `colabtunnel-vX.Y.Z-release.apk` (minificado com R8 + assinado com o keystore de release) e `SHA256SUMS.txt` (saída de `sha256sum` com o nome base `colabtunnel-vX.Y.Z-release.apk`, conferida com `sha256sum -c` no CI). São exatamente os dois assets consumidos pelo atualizador no app.
- **`workflow_dispatch`** — o input opcional `version` (ex.: `v0.2.0` ou `0.2.0`) gera o APK release assinado com essa versão (quando há secrets); não cria GitHub Release (Releases são publicadas apenas por tag `v*`).
- **Sem secrets de assinatura** — `push` para `main` e `pull_request` continuam verdes e publicam apenas o artifact `colabtunnel-debug-apk`; nenhum segredo é obrigatório para PRs.

### Secrets de assinatura (opcionais em PRs/`main`; obrigatórios em tags `v*`)

| Secret | Descrição |
| --- | --- |
| `ANDROID_KEYSTORE_B64` | Keystore de release (PKCS12/JKS) em base64. O CI decodifica para `${{ runner.temp }}/release.keystore` com `chmod 600`/`umask 077`, exporta `ANDROID_KEYSTORE_PATH` e remove o arquivo em um passo `if: always()`. |
| `ANDROID_KEYSTORE_PASS` | Senha do keystore (`storePassword`). |
| `ANDROID_KEY_ALIAS` | Alias da chave de assinatura (`keyAlias`). |
| `ANDROID_KEY_PASS` | Senha da chave (`keyPassword`). |

Sem `ANDROID_KEYSTORE_B64`, `push` para `main` e `pull_request` continuam verdes e publicam apenas o APK debug; nenhum segredo de assinatura é obrigatório para PRs. Em tag `v*`, a ausência dos secrets faz o passo `Verify signed release assets` falhar explicitamente — uma Release pública sem APK assinado + `SHA256SUMS.txt` quebraria o atualizador (fail-closed).

## Estrutura do repositório

- `core/` — núcleo Go: `internal/r2crypt`, `internal/bundle`, `internal/colab`, `internal/socks5`, `internal/sshclient`, `internal/tunnel` e o pacote `mobile/` ligado via `gomobile`.
- `android/` — app Android Kotlin/Compose (`minSdk 29`, `compileSdk`/`targetSdk 35`, Java 17, AGP 8.7.3, Kotlin 2.0.21).
- `docs/` — [arquitetura](docs/architecture.md) e [segurança](docs/security.md).
- `mcp/` — servidor MCP stdio em Python 3.11+ (somente stdlib) para o controle remoto do dispositivo (`colab_phone_mcp.py`, com modo `--cli`).
- `.github/workflows/build-apk.yml` — CI, artifacts e GitHub Release.
