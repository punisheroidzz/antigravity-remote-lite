# Antigravity Remote Lite v1.0.8

**[English](#english) · [Русский](#русский)**

---

<a id="english"></a>

## English

Lightweight, end-to-end encrypted Android remote client and local Windows Bridge for **Antigravity** (`agy acp` & live Desktop sessions) with a real-time per-session **Swarm Hive** visualizer.

### 2-Step Quickstart

#### Prerequisites on Windows PC
- **Windows 10 / 11** with **Node.js 22.12+** (Node.js 24 LTS recommended — or use the standalone Windows PC `.zip` from Releases with Node.js and `cloudflared` bundled).
- Installed and signed-in **Antigravity** / **Antigravity CLI** (`%LOCALAPPDATA%\agy\bin\agy.exe`).
- **Zero-Config Cross-Reboot Sync Built In:** No `gh` CLI, GitHub account, or personal tokens required! After pairing once (by QR or password), your phone automatically rediscovers rotated remote tunnel endpoints across PC reboots over end-to-end encrypted & signed public discovery relays (`ARL Relay Discovery v1`). *(Optional: authenticated `gh` CLI Gist sync and optional Cloudflare Named Tunnel `tunnelToken` + `tunnelHostname` are also supported.)*

#### Step 1 — Run the 1-Click Wizard on Windows PC
Clone or download this repository (or unzip the standalone release archive) and **double-click `Start-Remote-Lite.cmd`** in the folder root.

The launcher automatically:
1. Checks Node.js `>= 22.12.0`, installs Bridge dependencies, and compiles TypeScript if needed.
2. Creates a safe local `bridge/bridge.config.local.json` from `bridge/bridge.config.example.json` (git-ignored) and heals truncated/corrupted configs automatically.
3. Syncs and starts the hidden `AntigravityRemoteLiteBridge` background service from the current folder.
4. Opens the interactive terminal Setup Wizard with a crisp QR code, Antigravity & relay sync status, and single-key actions:
   - `[C]` Copy pairing link (`ag2://…`) directly to clipboard via stdin pipe (never written to disk)
   - `[R]` Refresh QR, re-sync encrypted discovery relays, and extend the 15-minute enrollment window
   - `[D]` Unpair all paired devices (requires a 2-press confirmation within 3 seconds to prevent accidental wipes)
   - `[P]` Set or update an optional personal access password (PBKDF2-SHA256 600,000 iterations + Windows DPAPI)
   - `[L]` Copy encrypted discovery locator (`arl-loc://…`) for password login — works out of the box even without `gh` CLI
   - `[U]` Check and install PC Bridge updates directly from GitHub Releases
   - `[Q]` Close the wizard window (Bridge keeps running silently in the background; double-click `Stop-Remote-Lite.cmd` anytime to cleanly stop the background service and tunnel)

#### Step 2 — Install the APK & Scan QR on Android
1. Download `Antigravity Remote Lite v1.0.8` APK from **GitHub Releases** (or build your own via the repository's **GitHub Actions** workflow).
2. Open the app on your Android phone and tap **Scan QR from PC** (or **Paste key from clipboard**).
3. Your phone pairs over an ephemeral X25519 + ECDSA P-256 handshake and connects immediately — and stays paired across PC reboots without ever re-scanning QR.

---

### What's Included in v1.0.8

- **Zero-Config Eternal Cross-Reboot Relay Discovery (`ARL Relay Discovery v1`):** Pair once (QR or password) and never re-scan QR after any PC reboot, even on clean Windows PCs without `gh.exe`, accounts, or tokens. Deterministic HKDF-SHA256 slot keys + AES-256-GCM encrypted endpoint payloads + ECDSA P-256 server signature + BIP-340 Schnorr NIP-33 events across 6 redundant public WSS relays with monotonic anti-rollback protection (set `"discoveryRelays": []` in `bridge.config.local.json` if you prefer to disable public relay sync). Works transparently for paired devices, `[P]`/`[L]` password login (`arl-loc://`), and QR bootstrap, alongside optional `gh` Gist sync and optional Named Cloudflare Tunnels (`tunnelToken` + `tunnelHostname`).
- **Hardened Bridge & Windows 11 Compatibility:** Eliminated quadratic ReDoS in string redaction, added atomic writes & `.bak` fail-closed recovery for `master-key.dpapi`, automatic regeneration of corrupted `lan-tls.crt`/`lan-tls.key`, quarantine recovery for corrupted `bridge.db`/`bridge.config.local.json`, pre-journal `220 KiB` WebSocket frame capping (preventing oversize disconnect loops), Windows 11 OneDrive Known Folder Move support (`Documents`), `agy.exe 1.5.17` relative `--app-data-dir` sandbox probe fix, multi-directory Antigravity Desktop `language_server.exe` discovery, `[bracket]`-safe `stop-bridge.ps1` with strict process scoping, stale-folder self-healing in `Start-Remote-Lite.cmd`, log size capping (`bridge-daemon.log`), and 2-step 3-second `[D]` unpair confirmation.
- **DPI-Safe Quick Tunnel & Rock-Solid Reliability:** Direct HTTPS `/api/health` override on stale DoH negative cache (`W2`), strict alphabetic/punycode TLD validation rejecting hex/octal IPv4 literals (`W3`), 15-second idempotency cache for `/api/auth/login/finish`, and clean `EADDRINUSE` recovery.

- **End-to-End Encryption (E2EE):** Every WebSocket session establishes forward-secret ephemeral X25519 keys authenticated by ECDSA P-256 device and server identities (`ARL2`), deriving directional AES-256-GCM frame keys via HKDF-SHA256 with strict monotonic frame counters. Direct local Wi-Fi traffic additionally uses TLS with SPKI pinning.
- **Automatic LAN & Remote Failover:** Seamless Happy-Eyeballs switching between direct local Wi-Fi (assisted by keyed UDP LAN rendezvous) and an encrypted Cloudflare Quick Tunnel relay — zero manual route toggles.
- **Flexible Sign-In & Biometric Unlock:** Pair instantly with 1-scan QR (`ag2://`), or enable personal password + Android biometric unlock using either an imported `arl-loc://` locator code (works with public Release APKs) or an optional `AG_DISCOVERY_BUNDLE` repository secret in GitHub Actions.
- **Strict Per-Session Swarm Hive ("Living Hive"):** Live visualization of multi-agent `/swarm` sessions bound strictly to each session's opaque `windowId` (internal desktop conversation UUIDs never leave the Bridge). Plain non-swarm chats stay clean without swarm tabs.
- **Editorial Chat & Sandboxed Artifact Previews:** Rich Markdown typography, image attachments, interactive permission approval cards, model/reasoning controls, and sandboxed HTML, Markdown, and image artifact previews.
- **Security by Default:**
  - Safe permission presets (`Review` and `Default`) enabled out of the box; `Auto` and `Turbo` remain locked off (`allowRemoteAuto: false`, `allowRemoteTurbo: false`) unless explicitly enabled on your PC.
  - Strict `fs.realpathSync.native()` workspace path jail and automatic `mcpServers: []` isolation.
  - Deterministic redaction of private keys, tokens, setup/locator URIs, emails, IP addresses, ports, and local home paths.
  - Strict HTTP `Origin` (`403`) and `Host` (`421`) enforcement, rate limiting, and instant WebSocket revocation (`--revoke` / `--revoke-all`).

### Building the Android APK in GitHub Actions

No local Android Studio setup is required — `.github/workflows/build-apk.yml` builds and tests the APK in the cloud:
- **Zero-config:** Push to `main` or trigger **Run workflow** in the **Actions** tab to get an installable APK artifact.
- **Optional Release Signing:** Add `SIGNING_KEY_BASE64`, `SIGNING_STORE_PASSWORD`, `SIGNING_KEY_ALIAS`, and `SIGNING_KEY_PASSWORD` under **Settings -> Secrets and variables -> Actions**.
- **Optional Pre-Configured Locator:** Add `AG_DISCOVERY_BUNDLE` (JSON v3 locator) if you want your private CI build to open directly to personal password login.

### Bridge CLI Commands & Tests

```powershell
cd bridge
npm run setup          # Open the interactive terminal QR & password wizard
npm run set-password   # Set, change, or --clear access password directly
npm run typecheck      # TypeScript check
npm test               # Build & run full Bridge unit/integration test suite
node dist/src/index.js --list-devices
node dist/src/index.js --revoke <deviceId>
node dist/src/index.js --revoke-all
```

### License

Released under the **MIT License** — see [LICENSE](./LICENSE).

---

<a id="русский"></a>

## Русский

Лёгкий Android-клиент со сквозным шифрованием и локальный Windows-мост для **Antigravity** (`agy acp` и живые сессии Desktop) с визуализацией роя агентов **«Живой улей»** строго по сессиям.

### Быстрый старт за 2 шага

#### Требования на Windows ПК
- **Windows 10 / 11** и **Node.js 22.12+** (рекомендуется Node.js 24 LTS — либо используйте готовый автономный `.zip` из Releases со встроенными Node.js и `cloudflared`).
- Установленный и авторизованный **Antigravity** / **Antigravity CLI** (`%LOCALAPPDATA%\agy\bin\agy.exe`).
- **Автовосстановление после перезагрузки ПК «из коробки»:** больше не требуются `gh` CLI, аккаунт GitHub или токены! Достаточно один раз привязать телефон (по QR или паролю) — после любой перезагрузки ПК телефон автоматически найдёт обновлённый адрес туннеля через встроенную зашифрованную и подписанную синхронизацию (`ARL Relay Discovery v1`). *(Опционально также поддерживаются `gh` Gist и статический Cloudflare Named Tunnel через `tunnelToken` + `tunnelHostname`.)*

#### Шаг 1 — Запустите мастер в 1 клик на Windows ПК
Скачайте архив релиза (или клонируйте репозиторий) и **дважды нажмите на `Start-Remote-Lite.cmd`** в корне папки.

Лаунчер автоматически выполнит всё необходимое:
1. Проверит Node.js `>= 22.12.0`, установит зависимости и соберёт Bridge при необходимости.
2. Создаст безопасный локальный `bridge/bridge.config.local.json` из `bridge/bridge.config.example.json` (файл исключён из Git) и автоматически восстановит повреждённый конфиг.
3. Синхронизирует и запустит скрытую фоновую службу `AntigravityRemoteLiteBridge` строго из текущей папки.
4. Откроет интерактивный консольный мастер с QR-кодом, статусом Antigravity / синхронизации и горячими клавишами:
   - `[C]` Скопировать ссылку привязки (`ag2://…`) в буфер обмена через stdin-канал (без записи на диск)
   - `[R]` Обновить QR-код, пересинхронизировать реле и продлить окно подключения на 15 минут
   - `[D]` Отвязать все устройства (требует подтверждения повторным нажатием `[D]` в течение 3 секунд для защиты от случайного нажатия)
   - `[P]` Задать или изменить личный пароль доступа (PBKDF2-SHA256 600 000 итераций + Windows DPAPI)
   - `[L]` Скопировать код-локатор (`arl-loc://…`) для входа по паролю — работает «из коробки» даже без `gh` CLI
   - `[U]` Проверить и установить обновление моста ПК с GitHub Releases
   - `[Q]` Закрыть окно мастера (мост продолжит незаметно работать в фоне; чтобы полностью остановить службу и туннель, запустите `Stop-Remote-Lite.cmd`)

#### Шаг 2 — Установите APK и отсканируйте QR на Android
1. Скачайте `Antigravity Remote Lite v1.0.8` APK из **GitHub Releases** (или соберите свой APK в облаке через **GitHub Actions**).
2. Откройте приложение на смартфоне и нажмите **«Сканировать QR с экрана ПК»** (или **«Вставить ключ из буфера»**).
3. Телефон выполнит защищённую привязку (X25519 + ECDSA P-256), сразу подключится к ноутбуку и больше не попросит пересканировать QR после перезагрузок ПК.

---

### Основные возможности v1.0.8

- **Вечное автовосстановление после перезагрузки ПК без настройки (`ARL Relay Discovery v1`):** один раз привяжите телефон (QR или пароль) — после перезагрузки ПК или смены адреса туннеля телефон сам найдёт новый маршрут без `gh.exe`, аккаунтов и токенов. Детерминированные ключи HKDF-SHA256, сквозное шифрование адреса туннеля AES-256-GCM, подпись ECDSA P-256 сервера и BIP-340 Schnorr NIP-33 через 6 публичных WSS-реле с защитой от отката (при желании отключается через `"discoveryRelays": []` в `bridge.config.local.json`). Работает для уже привязанных устройств, входа по паролю (`[P]` + `[L]` `arl-loc://`) и первичной привязки.
- **Укрепление надёжности моста и совместимость с Windows 11:** устранена квадратичная ReDoS-уязвимость в редакторе секретов, добавлена атомарная запись и резервное восстановление `master-key.dpapi` (`.bak`, без молчаливой перезаписи), автопересоздание повреждённого `lan-tls.crt`/`lan-tls.key`, карантин повреждённых `bridge.db` и `bridge.config.local.json`, обрезка живых WebSocket-кадров до `220 KiB` до записи в журнал, поддержка Windows 11 OneDrive (`Documents`), исправление песочницы `agy.exe 1.5.17` (`--gemini-dir` + относительный `--app-data-dir`), поиск `language_server.exe` в `Program Files`, защита путей со скобками `[...]` в `stop-bridge.ps1`, автоисправление перенесённой папки в `Start-Remote-Lite.cmd`, ограничение размера `bridge-daemon.log` и 2-шаговое подтверждение `[D]`.
- **Устойчивый Quick Tunnel:** приоритет живого HTTPS `/api/health` над устаревшим негативным кэшем DoH, строгая проверка TLD (отсечение hex/octal IPv4-литералов), 15-секундный кэш идемпотентности `/api/auth/login/finish` и корректный fallback при занятом локальном порту.

- **Сквозное шифрование (E2EE):** каждая WebSocket-сессия согласует одноразовые ключи X25519 с взаимной проверкой ECDSA P-256 (`ARL2`), выводит направленные ключи AES-256-GCM через HKDF-SHA256 и проверяет строгий счётчик кадров. В локальной Wi-Fi сети дополнительно применяется TLS со SPKI-пиннингом.
- **Автоматическое переключение LAN / удалённый канал:** приложение само выбирает самый быстрый доступный маршрут (прямой локальный Wi-Fi с keyed UDP LAN rendezvous или зашифрованный Cloudflare Quick Tunnel) без ручных переключателей.
- **Гибкий вход и биометрия:** мгновенное подключение по QR (`ag2://`), либо вход по личному паролю и отпечатку пальца через зашифрованный локатор `arl-loc://` (работает даже в публичном APK) или секрет `AG_DISCOVERY_BUNDLE` в GitHub Actions.
- **Строгая привязка роя к сессии («Живой улей»):** вкладка «Рой» и значок `🐝` отображаются только в сессиях с активным `/swarm`, привязываясь строго по непрозрачному `windowId` (внутренние UUID никогда не покидают мост).
- **Удобный чат и песочница артефактов:** улучшенная типографика Markdown, отправка скриншотов, карточки подтверждения команд, переключение моделей и уровня размышлений, а также изолированный просмотр HTML-, Markdown- и графических артефактов.
- **Безопасность по умолчанию:**
  - По умолчанию разрешены безопасные режимы **`Review`** и **`Default`**; режимы **`Auto`** и **`Turbo`** заблокированы (`allowRemoteAuto: false`, `allowRemoteTurbo: false`) до явного включения на ПК.
  - Жёсткое ограничение рабочих папок через `fs.realpathSync.native()` и принудительное отключение сторонних `mcpServers` (`[]`).
  - Детерминированное скрытие приватных ключей, токенов, `ag2://` / `arl-loc://` ссылок, IP-адресов, портов и локальных путей пользователя.
  - Проверка заголовков `Origin` (`403`) и `Host` (`421`), защита от перебора и мгновенный отзыв устройств (`--revoke` / `--revoke-all`).

### Облачная сборка Android APK в GitHub Actions

Локальная установка Android Studio не требуется — workflow `.github/workflows/build-apk.yml` собирает и тестирует APK автоматически:
- **Без настройки секретов:** при пуше в `main` или ручном запуске **Run workflow** во вкладке **Actions** сразу собирается готовый APK-артефакт.
- **Постоянная релизная подпись (опционально):** добавьте секреты `SIGNING_KEY_BASE64`, `SIGNING_STORE_PASSWORD`, `SIGNING_KEY_ALIAS`, `SIGNING_KEY_PASSWORD` в **Settings -> Secrets and variables -> Actions**.
- **Преднастроенный локатор (опционально):** добавьте секрет `AG_DISCOVERY_BUNDLE`, чтобы личная сборка открывалась сразу на экране входа по паролю.

### Команды Bridge и запуск тестов

```powershell
cd bridge
npm run setup          # Интерактивный консольный мастер QR и пароля
npm run set-password   # Задать, изменить или очистить (--clear) пароль доступа
npm run typecheck      # Проверка типов TypeScript
npm test               # Сборка и полный прогон unit/integration тестов моста
node dist/src/index.js --list-devices
node dist/src/index.js --revoke <deviceId>
node dist/src/index.js --revoke-all
```

### Лицензия

Проект распространяется по лицензии **MIT** — подробнее в файле [LICENSE](./LICENSE).
