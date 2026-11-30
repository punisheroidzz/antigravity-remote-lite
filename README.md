# Antigravity Remote Lite v1.0.2

[![Build Android APK](https://github.com/punisheroidzz/antigravity-remote-lite/actions/workflows/build-apk.yml/badge.svg)](https://github.com/punisheroidzz/antigravity-remote-lite/actions/workflows/build-apk.yml)
[![Latest Release](https://img.shields.io/github/v/release/punisheroidzz/antigravity-remote-lite?label=release&color=e07a5f)](https://github.com/punisheroidzz/antigravity-remote-lite/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981)](./LICENSE)

**[English](#english) · [Русский](#русский)**

---

<a id="english"></a>

## English

Lightweight, end-to-end encrypted Android remote client and local Windows Bridge for **Antigravity** (`agy acp` & live Desktop sessions) with a real-time per-session **Living Swarm Hive** (`🐝`) visualizer.

![Antigravity Remote Lite v1.0.2 Showcase](./docs/screenshots/hero-en.png)

### Direct Downloads (v1.0.2)

| Platform | Ready-to-Run Package | What It Does |
| :--- | :--- | :--- |
| **1. Windows 10 / 11 PC** | [**`antigravity-remote-lite-windows-pc-v1.0.2.zip`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.2/antigravity-remote-lite-windows-pc-v1.0.2.zip) | Pre-built Windows Bridge + 1-click QR & password wizard (`Start-Remote-Lite.cmd`) |
| **2. Android 8.0+ Phone** | [**`antigravity-remote-lite-v1.0.2.apk`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.2/antigravity-remote-lite-v1.0.2.apk) | Signed Android client with E2EE chat, biometric login & Living Swarm Hive |

---

### 2-Step Quickstart

#### Prerequisites on Windows PC
- **Windows 10 / 11** with **Node.js 22.12+** ([Node.js 24 LTS](https://nodejs.org/) recommended).
- Installed and signed-in **Antigravity** / **Antigravity CLI** (`%LOCALAPPDATA%\agy\bin\agy.exe`).
- *(Optional, for remote access outside home Wi-Fi)* **`cloudflared`** in `PATH` and authenticated **`gh`** CLI (for automatic encrypted GitHub Gist endpoint sync).

#### Step 1 — Start the Bridge on Your Windows PC
1. Download [**`antigravity-remote-lite-windows-pc-v1.0.2.zip`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.2/antigravity-remote-lite-windows-pc-v1.0.2.zip) from **Releases** and extract it to any folder (for example, `C:\Tools\Antigravity-Remote-Lite-PC`). *(Developers can also `git clone` this repository directly).*
2. Double-click **`Start-Remote-Lite.cmd`**.

The launcher automatically:
1. Creates a safe local `bridge/bridge.config.local.json` from `bridge/bridge.config.example.json`.
2. Installs and starts the silent `AntigravityRemoteLiteBridge` background task at Windows logon.
3. Opens the interactive terminal Setup Wizard with a crisp QR code and single-key actions:
   - `[C]` Copy pairing key (`ag2://…`) directly to clipboard via stdin pipe (never written to disk)
   - `[P]` Set or update an optional personal access password (PBKDF2-SHA256 600,000 iterations + Windows DPAPI)
   - `[L]` Copy encrypted discovery locator (`arl-loc://…`) for password & biometric login
   - `[R]` Refresh QR and extend the 15-minute enrollment window
   - `[Q]` Close the wizard (Bridge keeps running silently in the background)

#### Step 2 — Install the APK & Scan QR on Android
1. Download and install [**`antigravity-remote-lite-v1.0.2.apk`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.2/antigravity-remote-lite-v1.0.2.apk) on your Android phone.
2. Open the app and tap **Scan QR from PC** (or **Paste key from clipboard**).
3. Your phone pairs over an ephemeral X25519 + ECDSA P-256 handshake and connects immediately.

---

### What's Included in v1.0.2

- **End-to-End Encryption (E2EE):** Every WebSocket session establishes forward-secret ephemeral X25519 keys authenticated by ECDSA P-256 device and server identities (`ARL2`), deriving directional AES-256-GCM frame keys via HKDF-SHA256 with strict monotonic frame counters. Direct local Wi-Fi traffic additionally uses TLS with SPKI pinning.
- **Automatic LAN & Remote Failover:** Seamless Happy-Eyeballs switching between direct local Wi-Fi (assisted by keyed UDP LAN rendezvous) and an encrypted Cloudflare Quick Tunnel relay — zero manual route toggles.
- **Flexible Sign-In & Biometric Unlock:** Pair instantly with 1-scan QR (`ag2://`), or enable personal password + Android biometric unlock using an imported `arl-loc://` locator code (or an optional `AG_DISCOVERY_BUNDLE` repository secret in private CI builds).
- **Strict Per-Session Swarm Hive ("Living Hive"):** Live visualization of multi-agent `/swarm` sessions bound strictly to each session's opaque `windowId` (internal desktop conversation UUIDs never leave the Bridge). Plain non-swarm chats stay clean without swarm tabs.
- **Editorial Chat & Sandboxed Artifact Previews:** Rich Markdown typography, image attachments, interactive permission approval cards, model/reasoning controls, and sandboxed HTML, Markdown, and image artifact previews.
- **Security by Default:**
  - Safe permission presets (`Review` and `Default`) enabled out of the box; `Auto` and `Turbo` remain locked off (`allowRemoteAuto: false`, `allowRemoteTurbo: false`) unless explicitly enabled on your PC.
  - Strict `fs.realpathSync.native()` workspace path jail and automatic `mcpServers: []` isolation.
  - Deterministic redaction of private keys, tokens, setup/locator URIs, emails, IP addresses, ports, and local home paths.
  - Strict HTTP `Origin` (`403`) and `Host` (`421`) enforcement, rate limiting, and instant WebSocket revocation (`--revoke` / `--revoke-all`).

### Building from Source in GitHub Actions

No local Android Studio setup is required — `.github/workflows/build-apk.yml` builds and tests both the Windows PC `.zip` bundle and the Android `.apk` in the cloud:
- **Zero-config:** Push to `main` or trigger **Run workflow** in the **Actions** tab to get installable artifacts.
- **Optional Release Signing:** Add `SIGNING_KEY_BASE64`, `SIGNING_STORE_PASSWORD`, `SIGNING_KEY_ALIAS`, and `SIGNING_KEY_PASSWORD` under **Settings -> Secrets and variables -> Actions**.
- **Optional Pre-Configured Locator:** Add `AG_DISCOVERY_BUNDLE` (JSON v3 locator) if you want your own private CI build to open directly to personal password login.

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

Лёгкий Android-клиент со сквозным шифрованием и локальный Windows-мост для **Antigravity** (`agy acp` и живые сессии Desktop) с визуализацией роя агентов **«Живой улей»** (`🐝`) строго по сессиям.

![Витрина Antigravity Remote Lite v1.0.2](./docs/screenshots/hero-ru.png)

### Скачать готовые файлы (v1.0.2)

| Устройство | Готовый файл | Назначение |
| :--- | :--- | :--- |
| **1. Компьютер (Windows 10 / 11)** | [**`antigravity-remote-lite-windows-pc-v1.0.2.zip`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.2/antigravity-remote-lite-windows-pc-v1.0.2.zip) | Предсобранный мост для ПК + мастер QR и пароля в 1 клик (`Start-Remote-Lite.cmd`) |
| **2. Телефон (Android 8.0+)** | [**`antigravity-remote-lite-v1.0.2.apk`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.2/antigravity-remote-lite-v1.0.2.apk) | Подписанный Android-клиент с E2EE-чатом, входом по отпечатку и «Живым ульем» |

---

### Быстрый старт за 2 шага

#### Требования на Windows ПК
- **Windows 10 / 11** и **Node.js 22.12+** (рекомендуется [Node.js 24 LTS](https://nodejs.org/)).
- Установленный и авторизованный **Antigravity** / **Antigravity CLI** (`%LOCALAPPDATA%\agy\bin\agy.exe`).
- *(По желанию, для доступа вне домашнего Wi-Fi)* **`cloudflared`** в `PATH` и авторизованный **`gh`** CLI (для автоматической зашифрованной синхронизации адреса через скрытый GitHub Gist).

#### Шаг 1 — Запустите мост на компьютере Windows
1. Скачайте архив [**`antigravity-remote-lite-windows-pc-v1.0.2.zip`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.2/antigravity-remote-lite-windows-pc-v1.0.2.zip) из раздела **Releases** и распакуйте его в любую удобную папку (например, `C:\Tools\Antigravity-Remote-Lite-PC`). *(Разработчики также могут клонировать репозиторий через `git clone`).*
2. Дважды нажмите на **`Start-Remote-Lite.cmd`**.

Лаунчер автоматически выполнит всё необходимое:
1. Создаст безопасный локальный `bridge/bridge.config.local.json` из `bridge/bridge.config.example.json`.
2. Установит и запустит тихую фоновую службу `AntigravityRemoteLiteBridge` с автозапуском при входе в систему.
3. Откроет интерактивный консольный мастер с QR-кодом и горячими клавишами:
   - `[C]` Скопировать ключ привязки (`ag2://…`) в буфер обмена через stdin-канал (без записи на диск)
   - `[P]` Задать или изменить личный пароль доступа (PBKDF2-SHA256 600 000 итераций + Windows DPAPI)
   - `[L]` Скопировать код-локатор (`arl-loc://…`) для входа по паролю и отпечатку пальца
   - `[R]` Обновить QR-код и продлить окно подключения на 15 минут
   - `[Q]` Закрыть окно мастера (мост продолжит незаметно работать в фоне)

#### Шаг 2 — Установите APK и отсканируйте QR на Android
1. Скачайте и установите [**`antigravity-remote-lite-v1.0.2.apk`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.2/antigravity-remote-lite-v1.0.2.apk) на смартфон.
2. Откройте приложение и нажмите **«Сканировать QR с экрана ПК»** (или **«Вставить ключ из буфера»**).
3. Телефон выполнит защищённую привязку (X25519 + ECDSA P-256) и сразу подключится к компьютеру.

---

### Основные возможности v1.0.2

- **Сквозное шифрование (E2EE):** каждая WebSocket-сессия согласует одноразовые ключи X25519 с взаимной проверкой ECDSA P-256 (`ARL2`), выводит направленные ключи AES-256-GCM через HKDF-SHA256 и проверяет строгий счётчик кадров. В локальной Wi-Fi сети дополнительно применяется TLS со SPKI-пиннингом.
- **Автоматическое переключение LAN / удалённый канал:** приложение само выбирает самый быстрый доступный маршрут (прямой домашний Wi-Fi с keyed UDP LAN rendezvous или зашифрованный Cloudflare Quick Tunnel) без ручных переключателей.
- **Гибкий вход и биометрия:** мгновенное подключение по QR (`ag2://`), либо вход по личному паролю и отпечатку пальца через зашифрованный локатор `arl-loc://` (или секрет `AG_DISCOVERY_BUNDLE` в личной сборке GitHub Actions).
- **Строгая привязка роя к сессии («Живой улей»):** вкладка «Рой» и значок `🐝` отображаются только в сессиях с активным `/swarm`, привязываясь строго по непрозрачному `windowId` (внутренние UUID никогда не покидают мост).
- **Удобный чат и песочница артефактов:** журнальная типографика Markdown, отправка изображений, карточки подтверждения команд, выбор моделей и уровня размышлений, а также изолированный просмотр HTML-, Markdown- и графических артефактов.
- **Безопасность по умолчанию:**
  - По умолчанию разрешены безопасные режимы **`Review`** и **`Default`**; режимы **`Auto`** и **`Turbo`** заблокированы (`allowRemoteAuto: false`, `allowRemoteTurbo: false`) до явного включения на ПК.
  - Жёсткое ограничение рабочих папок через `fs.realpathSync.native()` и принудительное отключение сторонних `mcpServers` (`[]`).
  - Детерминированное скрытие приватных ключей, токенов, `ag2://` / `arl-loc://` ссылок, IP-адресов, портов и локальных путей пользователя.
  - Проверка заголовков `Origin` (`403`) и `Host` (`421`), защита от перебора и мгновенный отзыв устройств (`--revoke` / `--revoke-all`).

### Облачная сборка из исходников в GitHub Actions

Локальная установка Android Studio не требуется — workflow `.github/workflows/build-apk.yml` автоматически собирает и тестирует как `.zip`-пакет для Windows ПК, так и `.apk` для Android:
- **Без настройки секретов:** при пуше в `main` или ручном запуске **Run workflow** во вкладке **Actions** сразу собираются готовые артефакты.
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
