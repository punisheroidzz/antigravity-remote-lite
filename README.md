# Antigravity Remote Lite v1.0.10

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
4. Opens a single-screen interactive terminal Setup Wizard with a crisp QR code, Antigravity & relay sync status, and single-key actions:
   - `[C]` Copy pairing link (`ag2://…`) directly to clipboard via stdin pipe (never written to disk)
   - `[R]` Refresh QR, re-sync encrypted discovery relays, and extend the 15-minute enrollment window
   - `[F]` Enable LocalSubnet Windows Defender Firewall rules (TCP LAN TLS + UDP LAN discovery) via UAC prompt for fast local Wi-Fi pairing
   - `[D]` Unpair all paired devices (requires a 2-press confirmation within 3 seconds to prevent accidental wipes)
   - `[P]` Set, change, or clear an optional personal access password (PBKDF2-SHA256 600,000 iterations + Windows DPAPI; changing or clearing an existing password automatically rotates `kLoc` to invalidate old `arl-loc://` codes)
   - `[T]` Toggle Remote `Auto` / `Turbo` permissions ON/OFF (auto-initializes baseline deny rules if needed and persists to `bridge.config.local.json`)
   - `[L]` Copy encrypted discovery locator (`arl-loc://…`) for password login — works out of the box even without `gh` CLI
   - `[U]` Check and install PC Bridge updates directly from GitHub Releases
   - `[Q]` Close the wizard window (Bridge keeps running silently in the background; double-click `Stop-Remote-Lite.cmd` anytime to cleanly stop the background service and tunnel)

#### Step 2 — Install the APK & Scan QR on Android
1. Download `Antigravity Remote Lite v1.0.10` APK from **GitHub Releases** (or build your own via the repository's **GitHub Actions** workflow).
2. Open the app on your Android phone and tap **Scan QR from PC** (or **Paste key from clipboard**).
3. Your phone pairs over an ephemeral X25519 + ECDSA P-256 handshake and connects immediately — and stays paired across PC reboots without ever re-scanning QR.

---

### What's Included in v1.0.10

- **1:1 Antigravity Desktop Prompt Revert (Undo):** Tap Undo on any user prompt right from your Android phone to inspect the exact file-diff preview (`GetRevertPreview`, redacted and protected by `PathJail` with `.git` internal protection) and roll back both conversation and workspace files (or conversation only) cleanly via `RevertToCascadeStep`, with safe cancellation of active turns and concurrent-prompt lock (`409 REVERT_IN_PROGRESS`).
- **Clean Single-Screen First-Run QR Wizard & Resilient Pairing:** Fixes stacked QR redraws in Windows Terminal / `conhost.exe`, adds a bounded startup wait with clean LAN fallback when Quick Tunnel is slow or blocked, introduces the 1-key `[F]` Windows Firewall helper (`enable-lan-firewall.ps1`), and upgrades Android `enrollV2` with 4-pass retry + LAN fallback so fresh devices pair reliably on the first scan.
- **Ghost-Session Pruning & Stable Drawer Scroll:** Eliminates stale empty placeholder sessions from the chat drawer using authoritative Desktop LS verification (while preserving legitimate older chats), and pins the Android chat drawer scroll cleanly when live sessions are working.
- **Clickable Previews in General Chats & Copyable Responses:** Enables sandboxed `.png`, `.html`, and `.md` artifact previews across general scratch/browser folders (with strict symlink/path-jail enforcement) plus selectable/copyable completed agent replies on Android.
- **Out-of-the-Box `Antigravity Desktop` `Turbo / Auto` Support (No `agy.exe` Required):** Clean Windows PCs running `Antigravity Desktop` automatically initialize baseline `~/.gemini/antigravity-cli/settings.json` deny rules (`.ssh`, `.env`, `.aws`, pure UTF-8 without BOM) when missing, enable `allowRemoteAuto` / `allowRemoteTurbo` out of the box with a 1-key `[T]` toggle in `Start-Remote-Lite.cmd`, tolerate UTF-8 BOM files written by Windows PowerShell 5.1, inherit Desktop `Turbo / Auto` for newly created laptop chats, select available models from the live `GetAvailableModels()` catalog, and surface localized EN/RU errors on Android (`289/289` string parity).
- **Security Hardening (`RT-01`, `RT-05`, `L1`, `L2`, `L5`):** Per-device `ARL2` verification rate-limit buckets (isolating unknown internet noise from paired phones), automatic `kLoc` rotation on both password change and password clear, future-timestamp rejection (`> +10 min`) on relay events, Windows DPAPI sealing for `tunnelToken`, and fast O(1)-memory `.NET` `FileStream` log trimming in `install-autostart.ps1`.
- **Zero-Config Eternal Cross-Reboot Relay Discovery (`ARL Relay Discovery v1`):** Pair once (QR or password) and never re-scan QR after any PC reboot, even on clean Windows PCs without `gh.exe`, accounts, or tokens. Deterministic HKDF-SHA256 slot keys + AES-256-GCM encrypted endpoint payloads + ECDSA P-256 server signature + BIP-340 Schnorr NIP-33 events across 6 redundant public WSS relays with monotonic anti-rollback protection (set `"discoveryRelays": []` in `bridge.config.local.json` if you prefer to disable public relay sync). Works transparently for paired devices, `[P]`/`[L]` password login (`arl-loc://`), and QR bootstrap, alongside optional `gh` Gist sync and optional Named Cloudflare Tunnels (`tunnelToken` + `tunnelHostname`).
- **Hardened Bridge & Windows 11 Compatibility:** Eliminated quadratic ReDoS in string redaction, added atomic writes & `.bak` fail-closed recovery for `master-key.dpapi`, automatic regeneration of corrupted `lan-tls.crt`/`lan-tls.key`, quarantine recovery for corrupted `bridge.db`/`bridge.config.local.json`, pre-journal `220 KiB` WebSocket frame capping, Windows 11 OneDrive Known Folder Move support (`Documents`), `agy.exe 1.5.17` relative `--app-data-dir` sandbox probe fix, multi-directory Antigravity Desktop `language_server.exe` discovery, `[bracket]`-safe `stop-bridge.ps1` with strict process scoping, stale-folder self-healing in `Start-Remote-Lite.cmd`, DPI-safe Quick Tunnel probing, and 2-step 3-second `[D]` unpair confirmation.
- **End-to-End Encryption (E2EE):** Every WebSocket session establishes forward-secret ephemeral X25519 keys authenticated by ECDSA P-256 device and server identities (`ARL2`), deriving directional AES-256-GCM frame keys via HKDF-SHA256 with strict monotonic frame counters. Direct local Wi-Fi traffic additionally uses TLS with SPKI pinning.
- **Automatic LAN & Remote Failover:** Seamless Happy-Eyeballs switching between direct local Wi-Fi (assisted by keyed UDP LAN rendezvous) and an encrypted Cloudflare Quick Tunnel relay — zero manual route toggles.
- **Flexible Sign-In & Biometric Unlock:** Pair instantly with 1-scan QR (`ag2://`), or enable personal password + Android biometric unlock using either an imported `arl-loc://` locator code (works with public Release APKs) or an optional `AG_DISCOVERY_BUNDLE` repository secret in GitHub Actions.
- **Strict Per-Session Swarm Hive ("Living Hive"):** Live visualization of multi-agent `/swarm` sessions bound strictly to each session's opaque `windowId` (internal desktop conversation UUIDs never leave the Bridge). Plain non-swarm chats stay clean without swarm tabs.
- **Security by Default:**
  - Mandatory baseline deny rules (`.ssh`, `.env`, `.aws`) are enforced automatically; Remote `Auto` / `Turbo` can be locked or unlocked anytime with `[T]` in `Start-Remote-Lite.cmd` (or `"allowRemoteAuto": false`, `"allowRemoteTurbo": false` in `bridge.config.local.json`).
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
4. Откроет одноэкранный интерактивный консольный мастер с чётким QR-кодом, статусом Antigravity / синхронизации и горячими клавишами:
   - `[C]` Скопировать ссылку привязки (`ag2://…`) в буфер обмена через stdin-канал (без записи на диск)
   - `[R]` Обновить QR-код, пересинхронизировать реле и продлить окно подключения на 15 минут
   - `[F]` Открыть правила Брандмауэра Windows для локальной сети Wi-Fi (TCP LAN TLS + UDP LAN discovery) через запрос UAC
   - `[D]` Отвязать все устройства (требует подтверждения повторным нажатием `[D]` в течение 3 секунд для защиты от случайного нажатия)
   - `[P]` Задать, изменить или очистить личный пароль доступа (PBKDF2-SHA256 600 000 итераций + Windows DPAPI; смена и очистка пароля автоматически перевыпускают ключ локатора `kLoc`)
   - `[T]` Включить или заблокировать удалённые режимы `Auto` / `Turbo` на лету (при отсутствии файла создаёт базовый защитный список `.ssh`/`.env`/`.aws` и сохраняет выбор в `bridge.config.local.json`)
   - `[L]` Скопировать код-локатор (`arl-loc://…`) для входа по паролю — работает «из коробки» даже без `gh` CLI
   - `[U]` Проверить и установить обновление моста ПК с GitHub Releases
   - `[Q]` Закрыть окно мастера (мост продолжит незаметно работать в фоне; чтобы полностью остановить службу и туннель, запустите `Stop-Remote-Lite.cmd`)

#### Шаг 2 — Установите APK и отсканируйте QR на Android
1. Скачайте `Antigravity Remote Lite v1.0.10` APK из **GitHub Releases** (или соберите свой APK в облаке через **GitHub Actions**).
2. Откройте приложение на смартфоне и нажмите **«Сканировать QR с экрана ПК»** (или **«Вставить ключ из буфера»**).
3. Телефон выполнит защищённую привязку (X25519 + ECDSA P-256), сразу подключится к ноутбуку и больше не попросит пересканировать QR после перезагрузок ПК.

---

### Основные возможности v1.0.10

- **Откат промпта 1:1 с Antigravity Desktop:** кнопка отката прямо на сообщении пользователя в Android-приложении — с предпросмотром затронутых файлов и диффа (`GetRevertPreview`, фильтрация секретов и защита `.git` через `PathJail`), выбором отката «чат + файлы» или «только чат» через `RevertToCascadeStep`, безопасной остановкой активного хода и защитой от гонки (`409 REVERT_IN_PROGRESS`).
- **Чистый одноэкранный мастер QR и надёжное первое подключение:** исправлены «размножающиеся» QR-коды в Windows Terminal / `conhost.exe`, добавлен ограниченный таймаут ожидания Quick Tunnel с аккуратным переходом на LAN, добавлена клавиша `[F]` для быстрой настройки Брандмауэра Windows (`enable-lan-firewall.ps1`), а Android `enrollV2` получил 4-проходный повтор и LAN-фоллбэк.
- **Устранение пустых «призрачных» сессий и стабильная прокрутка списка чатов:** пустые заглушки и завершённые CLI-надгробия автоматически убираются через проверку на Desktop LS (без потери старых реальных диалогов), а список чатов в Android больше не дёргается при активных чатах «В работе».
- **Кликабельные превью в обычных чатах и копирование ответов:** просмотр `.png`, `.html` и `.md` артефактов работает и в обычных чатах (`scratch` / `browser_sandbox` с жёсткой защитой путей и симлинков), а в готовых ответах агента на Android доступны выделение текста и кнопка копирования.
- **Работа с `Antigravity Desktop` в режиме `Turbo / Auto` «из коробки» (без установки `agy.exe`):** на чистых ПК Windows мост автоматически создаёт базовый защитный список `~/.gemini/antigravity-cli/settings.json` (`.ssh`, `.env`, `.aws`, чистый UTF-8 без BOM), включает удалённые `Auto`/`Turbo` с клавишей `[T]` в `Start-Remote-Lite.cmd`, корректно читает файлы с `UTF-8 BOM` от PowerShell 5.1, наследует `Turbo/Auto` для новых чатов с ПК, выбирает доступные модели из живого списка `GetAvailableModels()` и показывает понятные двуязычные сообщения на Android (`289/289` ключей RU/EN).
- **Усиление безопасности (`RT-01`, `RT-05`, `L1`, `L2`, `L5`):** раздельные лимиты проверки `ARL2` по `deviceId` (внешний шум не блокирует ваш телефон), автоматическая ротация `kLoc` при смене и очистке пароля, отбрасывание событий релея с датой далеко в будущем (`> +10 мин`), запечатывание `tunnelToken` через Windows DPAPI и быстрая обрезка `bridge-daemon.log` в `install-autostart.ps1`.
- **Вечное автовосстановление после перезагрузки ПК без настройки (`ARL Relay Discovery v1`):** один раз привяжите телефон (QR или пароль) — после перезагрузки ПК или смены адреса туннеля телефон сам найдёт новый маршрут без `gh.exe`, аккаунтов и токенов. Детерминированные ключи HKDF-SHA256, сквозное шифрование адреса туннеля AES-256-GCM, подпись ECDSA P-256 сервера и BIP-340 Schnorr NIP-33 через 6 публичных WSS-реле с защитой от отката (при желании отключается через `"discoveryRelays": []` в `bridge.config.local.json`).
- **Надёжность моста и совместимость с Windows 11:** линейный редактор секретов без ReDoS, атомарная запись и `.bak`-восстановление `master-key.dpapi`, автопересоздание битого `lan-tls.crt`, карантин повреждённых `bridge.db` и `bridge.config.local.json`, обрезка живых кадров `> 220 KiB`, поддержка `OneDrive\Documents`, `Program Files`, `agy.exe 1.5.17`, путей со скобками `[...]` в `stop-bridge.ps1`, самовосстановление перенесённой папки в `Start-Remote-Lite.cmd`, устойчивый Quick Tunnel и 2-шаговое подтверждение `[D]`.
- **Сквозное шифрование (E2EE):** каждая WebSocket-сессия согласует одноразовые ключи X25519 с взаимной проверкой ECDSA P-256 (`ARL2`), выводит направленные ключи AES-256-GCM через HKDF-SHA256 и проверяет строгий счётчик кадров. В локальной Wi-Fi сети дополнительно применяется TLS со SPKI-пиннингом.
- **Автоматическое переключение LAN / удалённый канал:** приложение само выбирает самый быстрый доступный маршрут (прямой локальный Wi-Fi с keyed UDP LAN rendezvous или зашифрованный Cloudflare Quick Tunnel) без ручных переключателей.
- **Гибкий вход и биометрия:** мгновенное подключение по QR (`ag2://`), либо вход по личному паролю и отпечатку пальца через зашифрованный локатор `arl-loc://` (работает даже в публичном APK) или секрет `AG_DISCOVERY_BUNDLE` в GitHub Actions.
- **Строгая привязка роя к сессии («Живой улей»):** вкладка «Рой» и значок `🐝` отображаются только в сессиях с активным `/swarm`, привязываясь строго по непрозрачному `windowId` (внутренние UUID никогда не покидают мост).
- **Безопасность по умолчанию:**
  - Базовый защитный список (`.ssh`, `.env`, `.aws`) проверяется и применяется автоматически; удалённые режимы **`Auto`** и **`Turbo`** можно в любой момент заблокировать или разрешить клавишей **`[T]`** в `Start-Remote-Lite.cmd` (или вручную через `allowRemoteAuto` / `allowRemoteTurbo` в `bridge.config.local.json`).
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
