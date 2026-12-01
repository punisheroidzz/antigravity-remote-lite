# Antigravity Remote Lite v1.0.7

**[English](#english) · [Русский](#русский)**

---

<a id="english"></a>

## English

Lightweight, end-to-end encrypted Android remote client and local Windows Bridge for **Antigravity** (`agy acp` & live Desktop sessions) with a real-time per-session **Swarm Hive** visualizer.

### 2-Step Quickstart

#### Prerequisites on Windows PC
- **Windows 10 / 11** with **Node.js 22.12+** (Node.js 24 LTS recommended).
- Installed and signed-in **Antigravity** / **Antigravity CLI** (`%LOCALAPPDATA%\agy\bin\agy.exe`).
- *(Optional, for remote access outside local Wi-Fi)* **`cloudflared`** in `PATH` and authenticated **`gh`** CLI (for automatic encrypted GitHub Gist endpoint sync).

#### Step 1 — Run the 1-Click Wizard on Windows PC
Clone or download this repository and **double-click `Start-Remote-Lite.cmd`** in the repository root.

The launcher automatically:
1. Checks Node.js `>= 22.12.0`, installs Bridge dependencies, and compiles TypeScript if needed.
2. Creates a safe local `bridge/bridge.config.local.json` from `bridge/bridge.config.example.json` (git-ignored).
3. Installs and starts the hidden `AntigravityRemoteLiteBridge` background service.
4. Opens the interactive terminal Setup Wizard with a crisp QR code and single-key actions:
   - `[C]` Copy pairing link (`ag2://…`) directly to clipboard via stdin pipe (never written to disk)
   - `[R]` Refresh QR and extend the 15-minute enrollment window
   - `[D]` Unpair all paired devices immediately (revokes all devices, closes active sessions, and refreshes the QR card)
   - `[P]` Set or update an optional personal access password (PBKDF2-SHA256 600,000 iterations + Windows DPAPI)
   - `[L]` Copy encrypted discovery locator (`arl-loc://…`) for public APK password login
   - `[U]` Check and install PC Bridge updates directly from GitHub Releases
   - `[Q]` Close the wizard window (Bridge keeps running silently in the background; double-click `Stop-Remote-Lite.cmd` anytime to cleanly stop the background service and tunnel)

#### Step 2 — Install the APK & Scan QR on Android
1. Download `Antigravity Remote Lite v1.0.7` APK from **GitHub Releases** (or build your own via the repository's **GitHub Actions** workflow).
2. Open the app on your Android phone and tap **Scan QR from PC** (or **Paste key from clipboard**).
3. Your phone pairs over an ephemeral X25519 + ECDSA P-256 handshake and connects immediately.

---

### What's Included in v1.0.7

- **DPI-Safe Quick Tunnel & Rock-Solid QR Pairing:** Positive-evidence-only tunnel health probing (never kills a live `cloudflared` process on PC-side DPI/DoH timeouts or transient `502`/`503`/`504`), silent 2.5s Setup Wizard polling with zero tunnel churn or audit-log spam, fast Android `enroll/init` & `enroll/finish` retries with 15-second server-side finish idempotency, atomic post-auth LRU device eviction at `3/3` paired devices, and 1-key `[D] Unpair devices` in the Setup Wizard.
- **Antigravity 2.36+ & High-Volume Chat Sync:** Dual-mode `JetboxSubscribeToSummaries` streaming + paginated `ListConversations` (`500+` chats across projects), on-demand lazy trajectory streams (`window.select`), virtualized Android drawer `LazyColumn`, and clean 1-click `Stop-Remote-Lite.cmd` daemon shutdown.
- **Seamless PC + Phone Self-Updates & Android 12–15 Stability:** Coupled 1-tap Phone + PC auto-updates with SHA-256 verification and atomic rollback, Android 12–15 foreground service crash fix, and resilient Quick Tunnel HTTP 403 reconnect handling.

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
- **Windows 10 / 11** и **Node.js 22.12+** (рекомендуется Node.js 24 LTS).
- Установленный и авторизованный **Antigravity** / **Antigravity CLI** (`%LOCALAPPDATA%\agy\bin\agy.exe`).
- *(По желанию, для удалённого доступа вне домашнего Wi-Fi)* **`cloudflared`** в `PATH` и авторизованный **`gh`** CLI (для зашифрованной синхронизации адреса через скрытый GitHub Gist).

#### Шаг 1 — Запустите мастер в 1 клик на Windows ПК
Скачайте или клонируйте репозиторий и **дважды нажмите на `Start-Remote-Lite.cmd`** в корне проекта.

Лаунчер автоматически выполнит всё необходимое:
1. Проверит Node.js `>= 22.12.0`, установит зависимости и соберёт Bridge при необходимости.
2. Создаст безопасный локальный `bridge/bridge.config.local.json` из `bridge/bridge.config.example.json` (файл исключён из Git).
3. Установит и запустит скрытую фоновую службу `AntigravityRemoteLiteBridge`.
4. Откроет интерактивный консольный мастер с QR-кодом и горячими клавишами:
   - `[C]` Скопировать ссылку привязки (`ag2://…`) в буфер обмена через stdin-канал (без записи на диск)
   - `[R]` Обновить QR-код и продлить окно подключения на 15 минут
   - `[D]` Отвязать все устройства (мгновенно отзывает старые устройства, закрывает активные сессии и обновляет карточку QR)
   - `[P]` Задать или изменить личный пароль доступа (PBKDF2-SHA256 600 000 итераций + Windows DPAPI)
   - `[L]` Скопировать код-локатор (`arl-loc://…`) для входа по паролю в публичном APK
   - `[U]` Проверить и установить обновление моста ПК с GitHub Releases
   - `[Q]` Закрыть окно мастера (мост продолжит незаметно работать в фоне; чтобы полностью остановить службу и туннель, запустите `Stop-Remote-Lite.cmd`)

#### Шаг 2 — Установите APK и отсканируйте QR на Android
1. Скачайте `Antigravity Remote Lite v1.0.7` APK из **GitHub Releases** (или соберите свой APK в облаке через **GitHub Actions**).
2. Откройте приложение на смартфоне и нажмите **«Сканировать QR с экрана ПК»** (или **«Вставить ключ из буфера»**).
3. Телефон выполнит защищённую привязку (X25519 + ECDSA P-256) и сразу подключится к ноутбуку.

---

### Основные возможности v1.0.7

- **Устойчивый Quick Tunnel и надёжная QR-привязка:** проверка живости туннеля только по положительным признакам отказа (живой `cloudflared` больше не перезапускается из-за таймаутов DoH/DPI или временных `502`/`503`/`504`), тихий 2,5-секундный опрос мастера без лишнего спама в аудит-лог и без срыва QR, быстрые повторы `enroll/init` и `enroll/finish` на Android с 15-секундной идемпотентностью на стороне моста, автоматическое атомарное замещение самого старого устройства при заполнении `3/3` после криптопроверки и клавиша `[D]` для мгновенной отвязки всех устройств.
- **Поддержка Antigravity 2.36+ и сотен чатов:** потоковая синхронизация `JetboxSubscribeToSummaries` и пагинация `ListConversations` (`500+` диалогов по проектам), ленивая подгрузка выбранных чатов (`window.select`), виртуализированный список в Android-шторке и скрипт чистой остановки `Stop-Remote-Lite.cmd`.
- **Автообновление ПК + телефона и стабильность Android 12–15:** совместное обновление телефона и ПК с проверкой SHA-256 и атомарным откатом, защита от краша фоновой службы на Android 12–15 и устойчивое переподключение при смене Quick Tunnel.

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
