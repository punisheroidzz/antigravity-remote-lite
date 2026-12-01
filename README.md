# Antigravity Remote Lite v1.0.5

[![Build Android APK](https://github.com/punisheroidzz/antigravity-remote-lite/actions/workflows/build-apk.yml/badge.svg)](https://github.com/punisheroidzz/antigravity-remote-lite/actions/workflows/build-apk.yml)
[![Latest Release](https://img.shields.io/github/v/release/punisheroidzz/antigravity-remote-lite?label=release&color=e07a5f)](https://github.com/punisheroidzz/antigravity-remote-lite/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981)](./LICENSE)

**[English](#english) · [Русский](#русский)**

---

<a id="english"></a>

## English

Lightweight, end-to-end encrypted Android remote client and local Windows Bridge for **Antigravity** (`agy acp` & live Desktop sessions) with a real-time per-session **Living Swarm Hive** (`🐝`) visualizer.

![Antigravity Remote Lite Showcase](./docs/screenshots/hero-en.png)

### Direct Downloads (v1.0.5 — Zero Extra Programs Needed)

| Platform | Ready-to-Run Package | What It Does |
| :--- | :--- | :--- |
| **1. Windows 10 / 11 PC** | [**`antigravity-remote-lite-windows-pc-v1.0.5.zip`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-windows-pc-v1.0.5.zip) | Self-contained Windows Bridge (**portable `node.exe` + `cloudflared.exe` included**) + 1-click QR wizard (`Start-Remote-Lite.cmd`) & seamless auto-updates |
| **2. Android 8.0+ Phone** | [**`antigravity-remote-lite-v1.0.5.apk`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-v1.0.5.apk) | Signed Android client with 1-tap coupled Phone + PC auto-update, Antigravity Projects sync, reply notifications, swipe photo gallery & Living Swarm Hive |

---

### 2-Step Quickstart

#### Prerequisites on Windows PC
- **Windows 10 / 11** with installed and signed-in **Antigravity** (`%LOCALAPPDATA%\agy\bin\agy.exe`).
- **No external runtimes to install:** portable `node.exe` and `cloudflared.exe` are bundled inside `bridge/bin/` in the Windows PC `.zip`.

#### Step 1 — Start the Bridge on Your Windows PC
1. Download [**`antigravity-remote-lite-windows-pc-v1.0.5.zip`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-windows-pc-v1.0.5.zip) from **Releases** and extract it to any folder (for example, `C:\Tools\Antigravity-Remote-Lite-PC`).
2. Double-click **`Start-Remote-Lite.cmd`**.

The launcher automatically:
1. Creates a safe local `bridge/bridge.config.local.json` from `bridge/bridge.config.example.json`.
2. Installs and starts the silent `AntigravityRemoteLiteBridge` background task (with both Direct LAN TLS and Cloudflare Quick Tunnel relay).
3. Opens the live-updating terminal Setup Wizard (`Remote relay : ● Ready` refreshes the QR code automatically within ~5 seconds):
   - `[C]` Copy pairing key (`ag2://…`) directly to clipboard via stdin pipe (never written to disk)
   - `[P]` Set or update an optional personal access password (PBKDF2-SHA256 600,000 iterations + Windows DPAPI)
   - `[L]` Copy encrypted discovery locator (`arl-loc://…`) for password & biometric login
   - `[R]` Refresh QR and extend the 15-minute enrollment window
   - `[U]` Check and install PC Bridge updates directly from GitHub Releases
   - `[Q]` Close the wizard (Bridge keeps running silently in the background)

#### Step 2 — Install the APK & Scan QR on Android
1. Download and install [**`antigravity-remote-lite-v1.0.5.apk`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-v1.0.5.apk) on your Android phone.
2. Open the app and tap **Scan QR from PC** (or **Paste key from clipboard**).
3. Your phone pairs over an ephemeral X25519 + ECDSA P-256 handshake and connects immediately (across local Wi-Fi, different router subnets, VPNs, or mobile data).

---

### What's Included in v1.0.5

- **Seamless 1-Tap Phone + PC Bridge Auto-Update:** Tapping **Update** on your phone automatically updates both Android and your standalone Windows PC Bridge in sync — SHA-256 verified directly from GitHub Releases, preserving your local config, paired devices, and portable runtimes with zero manual `.zip` downloads (plus silent idle background updates while no turns or swarms are running).

- **Antigravity Projects Sync & Picker:** Automatically syncs conversations across all Desktop Antigravity Projects (`📁`) alongside General chats, with compact project filter pills and project selection when creating a new session.
- **Messenger-Style Agent Reply Notifications:** Expandable Android notifications with conversation title, project header, and scrubbed reply preview when a turn completes in the background — configurable under **Settings -> Notifications**.
- **Swipeable Multi-Photo Gallery & Live Markdown Images:** Smooth `HorizontalPager` swiping across multi-photo messages (with zoom-aware gesture lock and thumbnail strip) plus live inline image rendering inside `.md` artifact previews.
- **Self-Contained Zero-Dependency PC Bundle:** Release `.zip` includes portable `node.exe` + `cloudflared.exe`, live QR auto-refresh as soon as Quick Tunnel comes online, physical Wi-Fi/Ethernet prioritization, and automatic Private LAN Firewall setup when run as Administrator.
- **Antigravity-Style Queued Message Box & Sticky Scroll:** Hold mid-turn messages above the input bar with **Send now ↑** (immediate mid-turn steer), **Edit**, or automatic dispatch when the active turn completes — configurable via a toggle in **Settings -> Chat & sending**. Reading earlier messages never snaps back while thoughts stream.
- **End-to-End Encryption (E2EE):** Every WebSocket session establishes forward-secret ephemeral X25519 keys authenticated by ECDSA P-256 device and server identities (`ARL2`), deriving directional AES-256-GCM frame keys via HKDF-SHA256 with strict monotonic frame counters. Direct local Wi-Fi traffic additionally uses TLS with SPKI pinning.
- **Strict Per-Session Swarm Hive ("Living Hive"):** Live visualization of multi-agent `/swarm` sessions bound strictly to each session's opaque `windowId` (internal desktop conversation UUIDs never leave the Bridge). Plain non-swarm chats stay clean without swarm tabs.
- **Editorial Chat & Sandboxed Artifact Previews:** Rich Markdown typography, image attachments, interactive permission approval cards, model/reasoning controls, and sandboxed HTML, Markdown, and image artifact previews.
- **Security by Default:**
  - Safe permission presets (`Review` and `Default`) enabled out of the box; `Auto` and `Turbo` remain locked off (`allowRemoteAuto: false`, `allowRemoteTurbo: false`) unless explicitly enabled on your PC.
  - Strict `fs.realpathSync.native()` workspace path jail and automatic `mcpServers: []` isolation.
  - Deterministic redaction of private keys, tokens, setup/locator URIs, emails, IP addresses, ports, and local home paths.
  - Strict HTTP `Origin` (`403`) and `Host` (`421`) enforcement, rate limiting, and instant WebSocket revocation (`--revoke` / `--revoke-all`).

### Building from Source in GitHub Actions

No local Android Studio setup is required — `.github/workflows/build-apk.yml` builds and tests both the standalone Windows PC `.zip` bundle and the Android `.apk` in the cloud:
- **Zero-config:** Push to `main` or trigger **Run workflow** in the **Actions** tab to get installable artifacts.
- **Optional Release Signing:** Add `SIGNING_KEY_BASE64`, `SIGNING_STORE_PASSWORD`, `SIGNING_KEY_ALIAS`, and `SIGNING_KEY_PASSWORD` under **Settings -> Secrets and variables -> Actions**.
- **Optional Pre-Configured Locator:** Add `AG_DISCOVERY_BUNDLE` (JSON v3 locator) if you want your own private CI build to open directly to personal password login.

### License

Released under the **MIT License** — see [LICENSE](./LICENSE).

---

<a id="русский"></a>

## Русский

Лёгкий Android-клиент со сквозным шифрованием и локальный Windows-мост для **Antigravity** (`agy acp` и живые сессии Desktop) с визуализацией роя агентов **«Живой улей»** (`🐝`) строго по сессиям.

![Витрина Antigravity Remote Lite](./docs/screenshots/hero-ru.png)

### Скачать готовые файлы (v1.0.5 — без установки лишних программ)

| Устройство | Готовый файл | Назначение |
| :--- | :--- | :--- |
| **1. Компьютер (Windows 10 / 11)** | [**`antigravity-remote-lite-windows-pc-v1.0.5.zip`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-windows-pc-v1.0.5.zip) | Полностью автономный мост для ПК (**портативные `node.exe` и `cloudflared.exe` уже внутри**) + мастер QR в 1 клик (`Start-Remote-Lite.cmd`) и тихие автообновления |
| **2. Телефон (Android 8.0+)** | [**`antigravity-remote-lite-v1.0.5.apk`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-v1.0.5.apk) | Подписанный Android-клиент с общим автообновлением телефона и ПК в 1 нажатие, проектами Antigravity, шторкой ответов, свайп-галереей и «Живым ульем» |

---

### Быстрый старт за 2 шага

#### Требования на Windows ПК
- **Windows 10 / 11** и установленный **Antigravity** (`%LOCALAPPDATA%\agy\bin\agy.exe`).
- **Никаких дополнительных программ ставить не нужно:** портативные `node.exe` и `cloudflared.exe` уже упакованы внутри `bridge/bin/` в архиве для ПК.

#### Шаг 1 — Запустите мост на компьютере Windows
1. Скачайте архив [**`antigravity-remote-lite-windows-pc-v1.0.5.zip`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-windows-pc-v1.0.5.zip) из раздела **Releases** и распакуйте его в любую удобную папку (например, `C:\Tools\Antigravity-Remote-Lite-PC`).
2. Дважды нажмите на **`Start-Remote-Lite.cmd`**.

Лаунчер автоматически выполнит всё необходимое:
1. Создаст безопасный локальный `bridge/bridge.config.local.json` из `bridge/bridge.config.example.json`.
2. Установит и запустит тихую фоновую службу `AntigravityRemoteLiteBridge` (одновременно поднимаются и прямой локальный канал Wi-Fi, и внешний Cloudflare Quick Tunnel).
3. Откроет консольный мастер с живым автообновлением (через ~5 секунд `Remote relay : ● Ready` загорится сам и обновит QR-код на экране):
   - `[C]` Скопировать ключ привязки (`ag2://…`) в буфер обмена через stdin-канал (без записи на диск)
   - `[P]` Задать или изменить личный пароль доступа (PBKDF2-SHA256 600 000 итераций + Windows DPAPI)
   - `[L]` Скопировать код-локатор (`arl-loc://…`) для входа по паролю и отпечатку пальца
   - `[R]` Обновить QR-код и продлить окно подключения на 15 минут
   - `[U]` Проверить и установить обновление моста ПК с GitHub Releases
   - `[Q]` Закрыть окно мастера (мост продолжит незаметно работать в фоне)

#### Шаг 2 — Установите APK и отсканируйте QR на Android
1. Скачайте и установите [**`antigravity-remote-lite-v1.0.5.apk`**](https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-v1.0.5.apk) на смартфон.
2. Откройте приложение и нажмите **«Сканировать QR с экрана ПК»** (или **«Вставить ключ из буфера»**).
3. Телефон выполнит защищённую привязку (X25519 + ECDSA P-256) и сразу подключится к компьютеру — по домашнему Wi-Fi, из другой подсети роутера, при включённом VPN или через мобильный интернет.

---

### Основные возможности v1.0.5

- **Бесшовное автообновление телефона и ПК в 1 нажатие:** кнопка **«Обновить»** на телефоне синхронно обновляет и Android-приложение, и автономный Windows-мост на ПК (с проверкой SHA-256 напрямую с GitHub Releases, сохранением конфига, привязанных устройств и встроенных утилит — больше не нужно вручную скачивать `.zip`), плюс тихое фоновое автообновление в простое без активных ходов и роёв.

- **Проекты Antigravity и выбор папки сессии:** синхронизация всех чатов внутри проектов Antigravity (`📁`) наравне с общими диалогами, полоска фильтрации в меню «Чаты» и выбор проекта при нажатии «+ Новая сессия».
- **Уведомления с ответом агента как в мессенджере:** раскрываемые пуш-уведомления в шторке Android с названием чата, проектом и первыми строками ответа при работе в фоне (с переходом сразу в нужный чат и тумблерами в **Настройках -> Уведомления**).
- **Свайп-галерея фото и живые картинки в `.md`-превью:** плавное перелистывание нескольких фото свайпом (`HorizontalPager` с защитой при зуме и лентой миниатюр) и живая отрисовка встроенных картинок внутри Markdown-документов.
- **Автономный пакет для ПК без сторонних установок:** архив для Windows уже включает портативные `node.exe` и `cloudflared.exe`, живое автообновление QR при старте туннеля, приоритет физических адаптеров `Wi-Fi`/`Ethernet` и автонастройку правила Windows Firewall при запуске от администратора.
- **Окошко очереди сообщений (как в Antigravity) и свободная прокрутка:** сообщения, отправленные во время ответа агента, ждут в окошке над вводом с выбором **«Отправить сейчас ↑»**, **«Изменить»** или автоотправкой после завершения шага (управляется тумблером в **Настройках -> Чат и отправка**). Чтение истории вверх во время размышлений агента больше не сбрасывает прокрутку.
- **Сквозное шифрование (E2EE):** каждая WebSocket-сессия согласует одноразовые ключи X25519 с взаимной проверкой ECDSA P-256 (`ARL2`), выводит направленные ключи AES-256-GCM через HKDF-SHA256 и проверяет строгий счётчик кадров. В локальной Wi-Fi сети дополнительно применяется TLS со SPKI-пиннингом.
- **Строгая привязка роя к сессии («Живой улей»):** вкладка «Рой» и значок `🐝` отображаются только в сессиях с активным `/swarm`, привязываясь строго по непрозрачному `windowId` (внутренние UUID никогда не покидают мост).
- **Удобный чат и песочница артефактов:** журнальная типографика Markdown, отправка изображений, карточки подтверждения команд, выбор моделей и уровня размышлений, а также изолированный просмотр HTML-, Markdown- и графических артефактов.
- **Безопасность по умолчанию:**
  - По умолчанию разрешены безопасные режимы **`Review`** и **`Default`**; режимы **`Auto`** и **`Turbo`** заблокированы (`allowRemoteAuto: false`, `allowRemoteTurbo: false`) до явного включения на ПК.
  - Жёсткое ограничение рабочих папок через `fs.realpathSync.native()` и принудительное отключение сторонних `mcpServers` (`[]`).
  - Детерминированное скрытие приватных ключей, токенов, `ag2://` / `arl-loc://` ссылок, IP-адресов, портов и локальных путей пользователя.
  - Проверка заголовков `Origin` (`403`) и `Host` (`421`), защита от перебора и мгновенный отзыв устройств (`--revoke` / `--revoke-all`).

### Лицензия

Проект распространяется по лицензии **MIT** — подробнее в файле [LICENSE](./LICENSE).
