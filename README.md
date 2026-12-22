# Colab Tunnel

App Android nativo (núcleo Go + Kotlin/Compose) que substitui o túnel SSH do Termux por um túnel SSH sob demanda para a VM CPU-only do Colab: mínimo de bateria, cofre respaldado por hardware e encaminhamento estrito de loopback.

- Arquitetura: [docs/architecture.md](docs/architecture.md)
- Modelo de segurança: [docs/security.md](docs/security.md)
- CI / release: [.github/workflows/build-apk.yml](.github/workflows/build-apk.yml)

## Recursos

- **Socket Activation** — listeners locais em `127.0.0.1:49378` (T3) e `127.0.0.1:49377` (OpenCode, opcional) ficam ligados em standby; a primeira conexão (ou o toque em Conectar/Wake) acorda a sessão SSH. Ao dormir, o SSH é fechado sem desligar a VM.
- **Smart Idle Sleep** — sem conexões ativas/atividade por `idle_timeout_seconds` (padrão `300` s; `0` desliga), o engine fecha o SSH e libera o wake lock, voltando ao standby. Ajustável em Configurações: 1, 5, 10, 15 min ou Nunca.
- **StrongBox Vault** — o `.ctbundle` é descriptografado pelo núcleo Go e regravado com AES-256-GCM em chave não exportável do Android Keystore (StrongBox quando disponível; fallback TEE). `allowBackup=false`, regras de extração bloqueando backup/transferência e `FLAG_SECURE` em onboarding/OAuth.
- **SSRF-blocked Reverse SOCKS5** — `-R 127.0.0.1:49379` expõe na VM (somente no loopback dela) um SOCKS5 servido pelo telefone. O servidor só aceita `CONNECT`, sem autenticação, e bloqueia loopback, RFC 1918, link-local/metadata, CGNAT, multicast, reservado e ULA IPv6, com `Unmap()` de IPv4-mapeado e resolução única + dial por IP numérico (anti-DNS-rebinding).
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
- O serviço mantém uma notificação persistente de status e segura `PARTIAL_WAKE_LOCK` somente enquanto está em `CONNECTING` ou `CONNECTED`; em standby o wake lock é liberado.
- No boot, se houver cofre importado, o app volta em standby (sem abrir SSH sozinho).

## Uso no PC via USB (ADB)

Com o celular conectado por USB e a depuração USB ativa, no PC:

```bash
adb forward tcp:49378 tcp:49378   # T3
adb forward tcp:49377 tcp:49377   # OpenCode (se habilitado)
```

Depois abra `http://127.0.0.1:49378` (T3) ou `http://127.0.0.1:49377` (OpenCode) no navegador do PC. O acesso é ao loopback do telefone encaminhado pelo `adb`; em standby a primeira requisição acorda o túnel. O cartão **PC via USB (ADB)** do dashboard traz os comandos prontos para copiar. Se o `idle_timeout_seconds` expirar sem atividade, o túnel dorme e a próxima requisição acorda de novo — ajuste ou desligue o timeout em Configurações.

## Build e Release (GitHub Actions)

O workflow [`.github/workflows/build-apk.yml`](.github/workflows/build-apk.yml) roda em `push` para `main` e tags `v*`, em `pull_request` e em `workflow_dispatch` (com input opcional `version`, ex.: `v0.1.0` ou `0.1.0`, para builds de release):

1. **`test-go`** — `go vet ./...` e `go test -race -v ./...` em `core/` (Go da versão declarada em `core/go.mod`, com cache de `core/go.sum`).
2. **`build-android`** — o passo `Resolve version metadata` (`id: version`) deriva `VERSION_NAME` e `VERSION_CODE`; o job instala Java 17 (Temurin), Go, SDK/NDK Android (`platforms;android-35`, `build-tools;35.0.0`, `ndk;27.2.12479018`), compila o AAR com `gomobile bind` (`-javapkg=dev.lgwacker.colabtunnel -target=android/arm64,android/arm -androidapi 29 -o android/app/libs/colabtunnel.aar ./mobile`), roda `gradle -p android testDebugUnitTest assembleDebug` e publica o APK debug como artifact `colabtunnel-debug-apk`.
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
- `.github/workflows/build-apk.yml` — CI, artifacts e GitHub Release.
