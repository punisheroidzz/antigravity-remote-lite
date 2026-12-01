package app.antigravity.remote.network

import android.content.Context
import android.net.Network
import android.net.Uri
import app.antigravity.remote.BuildConfig
import app.antigravity.remote.data.AppUpdateInfoDto
import app.antigravity.remote.data.ArtifactPreviewDto
import app.antigravity.remote.data.AttachmentUploadResponseDto
import app.antigravity.remote.data.BridgeConnectionConfig
import app.antigravity.remote.data.ChatCancelFrame
import app.antigravity.remote.data.ChatPromptFrame
import app.antigravity.remote.data.ChatSetConfigFrame
import app.antigravity.remote.data.ChatSetPolicyFrame
import app.antigravity.remote.data.ClientResumeFrame
import app.antigravity.remote.data.CreateWindowRequestDto
import app.antigravity.remote.data.CreateWindowResponseDto
import app.antigravity.remote.data.DesktopReloadResponseDto
import app.antigravity.remote.data.DiscoveryBundleParser
import app.antigravity.remote.data.DiscoveryBundleV3Dto
import app.antigravity.remote.data.EnrollFinishEncryptedResponseDto
import app.antigravity.remote.data.EnrollFinishPlainRequestDto
import app.antigravity.remote.data.EnrollFinishPlainResponseDto
import app.antigravity.remote.data.EnrollFinishRequestDto
import app.antigravity.remote.data.EnrollInitRequestDto
import app.antigravity.remote.data.EnrollInitResponseDto
import app.antigravity.remote.data.HealthResponseDto
import app.antigravity.remote.data.HeartbeatFrame
import app.antigravity.remote.data.LoginV3ErrorDto
import app.antigravity.remote.data.LoginV3FinishEncryptedResponseDto
import app.antigravity.remote.data.LoginV3FinishPlainRequestDto
import app.antigravity.remote.data.LoginV3FinishRequestDto
import app.antigravity.remote.data.LoginV3InitRequestDto
import app.antigravity.remote.data.LoginV3InitResponseDto
import app.antigravity.remote.data.PairRequestDto
import app.antigravity.remote.data.PairResponseDto
import app.antigravity.remote.data.PermRespondFrame
import app.antigravity.remote.data.SetupUriV2Payload
import app.antigravity.remote.data.WindowCloseFrame
import app.antigravity.remote.data.WindowSelectFrame
import app.antigravity.remote.data.WireJson
import app.antigravity.remote.data.WorkspacesResponseDto
import app.antigravity.remote.data.WsE2eeClientHelloFrame
import app.antigravity.remote.data.WsE2eeFrameDto
import app.antigravity.remote.data.WsE2eeServerHelloFrame
import app.antigravity.remote.data.WsServerEnvelope
import app.antigravity.remote.i18n.LanguagePreference
import app.antigravity.remote.security.E2eeCrypto
import app.antigravity.remote.security.SecuritySanitizer
import app.antigravity.remote.security.TunnelDiscovery
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.Buffer
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.ConnectException
import java.net.InetAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.URI
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SSLException
import kotlin.math.abs
import kotlin.math.min

enum class ConnectionPhase { DISCONNECTED, CONNECTING, ONLINE, RECONNECTING }

data class ConnectionUiState(
    val phase: ConnectionPhase = ConnectionPhase.DISCONNECTED,
    val isDirectLan: Boolean = false,
    val rttMs: Long? = null,
    val lastError: String? = null
)

data class PublicGitHubApkRelease(
    val versionName: String,
    val sizeBytes: Long,
    val sha256: String,
    val downloadUrl: String
)

sealed class LoginV3Exception(message: String) : IOException(message) {
    class PasswordNotConfigured(isRussian: Boolean = true) : LoginV3Exception(
        if (isRussian) {
            "Пароль доступа ещё не задан на ПК. Задайте его в мастере Start-Remote-Lite.cmd и повторите вход."
        } else {
            "Access password is not set on your PC yet. Set it in Start-Remote-Lite.cmd and try again."
        }
    )
    class InvalidPassword(val attemptsRemaining: Int?, isRussian: Boolean = true) : LoginV3Exception(
        if (isRussian) {
            if (attemptsRemaining != null && attemptsRemaining > 0) {
                "Неверный пароль доступа (осталось попыток: $attemptsRemaining)."
            } else {
                "Неверный пароль доступа."
            }
        } else {
            if (attemptsRemaining != null && attemptsRemaining > 0) {
                "Incorrect access password ($attemptsRemaining attempts left)."
            } else {
                "Incorrect access password."
            }
        }
    )
    class RateLimited(val retryAfterSec: Int, val unlockAt: Long?, isRussian: Boolean = true) : LoginV3Exception(
        if (isRussian) {
            "Слишком много неверных попыток. Повторите через ${formatLocalizedDuration(retryAfterSec, true)}."
        } else {
            "Too many failed attempts. Try again in ${formatLocalizedDuration(retryAfterSec, false)}."
        }
    )
    class Locked(val retryAfterSec: Int, val unlockAt: Long?, isRussian: Boolean = true) : LoginV3Exception(
        if (isRussian) {
            "Вход по паролю временно заблокирован (до 24 ч). Сбросьте пароль на ПК или дождитесь разблокировки."
        } else {
            "Password sign-in is temporarily locked (up to 24h). Reset the password on your PC or wait until it unlocks."
        }
    )
    class DeviceLimit(val maxDevices: Int, val oldestDeviceName: String, isRussian: Boolean = true) : LoginV3Exception(
        if (isRussian) {
            "Достигнут лимит подключённых устройств ($maxDevices). Заменить старую запись «${oldestDeviceName.ifBlank { "Устройство" }}»?"
        } else {
            "Connected device limit reached ($maxDevices). Replace the oldest entry “${oldestDeviceName.ifBlank { "Device" }}”?"
        }
    )
    class ServerSignatureMismatch(isRussian: Boolean = true) : LoginV3Exception(
        if (isRussian) {
            "Подпись ПК не совпала с ключом приложения. Вход прерван ради безопасности."
        } else {
            "PC signature did not match the pinned key. Sign-in aborted for security."
        }
    )
    class LaptopUnreachable(
        detail: String? = null,
        isRussian: Boolean = true
    ) : LoginV3Exception(
        detail ?: if (isRussian) {
            "ПК спит или недоступен. Повторите попытку, когда он выйдет в сеть."
        } else {
            "PC is asleep or unreachable. Try again once it is back online."
        }
    )
    class AppGateRejected(isRussian: Boolean = true) : LoginV3Exception(
        if (isRussian) {
            "Приложение не распознано ПК (404). Убедитесь, что используется актуальная сборка."
        } else {
            "App was not recognized by PC (404). Make sure you are running the latest build."
        }
    )
}

private fun formatLocalizedDuration(totalSec: Int, isRussian: Boolean): String {
    val safe = totalSec.coerceAtLeast(1)
    val mins = safe / 60
    val secs = safe % 60
    return if (isRussian) {
        if (mins > 0) {
            if (secs > 0) "$mins мин $secs сек" else "$mins мин"
        } else {
            "$secs сек"
        }
    } else {
        if (mins > 0) {
            if (secs > 0) "${mins}m ${secs}s" else "${mins}m"
        } else {
            "${secs}s"
        }
    }
}

class BridgeClient(
    private val keySigner: E2eeCrypto.DeviceKeySigner = E2eeCrypto.AndroidKeyStoreSigner
) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _connectionState = MutableStateFlow(ConnectionUiState())
    val connectionState: StateFlow<ConnectionUiState> = _connectionState.asStateFlow()

    private val _incomingFrames = MutableSharedFlow<WsServerEnvelope>(extraBufferCapacity = 512)
    val incomingFrames: SharedFlow<WsServerEnvelope> = _incomingFrames.asSharedFlow()

    private val _discoveredConfigUpdates = MutableSharedFlow<BridgeConnectionConfig>(extraBufferCapacity = 8)
    val discoveredConfigUpdates: SharedFlow<BridgeConnectionConfig> = _discoveredConfigUpdates.asSharedFlow()

    @Volatile
    private var activeConfig: BridgeConnectionConfig? = null

    @Volatile
    private var activeBaseUrl: String? = null

    @Volatile
    private var webSocket: WebSocket? = null

    @Volatile
    private var shouldStayConnected: Boolean = false

    private class PendingWsE2eeHandshake(
        val wsCPriv: ByteArray,
        val cPubB64Url: String,
        val cNonceB64Url: String,
        val upgradeNonce: String
    ) {
        fun zeroize() = wsCPriv.fill(0)
    }

    @Volatile
    private var activeE2eeSession: E2eeCrypto.WsE2eeSession? = null

    @Volatile
    private var pendingWsHandshake: PendingWsE2eeHandshake? = null

    private val lastReceivedSeq = AtomicLong(0L)
    private val lastHbSentAt = AtomicLong(0L)
    private val lastHbAckAt = AtomicLong(0L)
    private val clockOffsetMs = AtomicLong(0L)
    private val wsRetriedSkewForAttempt = AtomicBoolean(false)
    private val connectAttemptGen = AtomicLong(0L)
    private val consecutiveDisconnects = AtomicInteger(0)
    private val isSystemVpnActive = AtomicBoolean(false)
    private val bypassDiscoveryEtagOnce = AtomicBoolean(false)

    @Volatile
    private var wifiNetwork: Network? = null

    @Volatile
    private var wifiBroadcastTargets: List<InetAddress> = emptyList()

    // Discovery rate-limit & backoff state (#14 §1: 0ms on first unexpected drop, 5s..300s on consecutive failures)
    private val lastDiscoveryProbeAt = AtomicLong(0L)
    private val nextDiscoveryAllowedAt = AtomicLong(0L)
    private val discoveryBackoffMs = AtomicLong(DISCOVERY_MIN_BACKOFF_MS)
    private val githubApiBlockedUntilEpochSec = AtomicLong(0L)

    @Volatile
    private var languagePreference: LanguagePreference = LanguagePreference.defaultFromLocale()

    @Volatile
    private var dynamicDiscoveryBundle: DiscoveryBundleV3Dto? = null

    private val isRu: Boolean
        get() = languagePreference.isRussian

    private fun tr(ru: String, en: String): String = if (isRu) ru else en

    private val bundledDiscoveryFallback: DiscoveryBundleV3Dto? by lazy {
        DiscoveryBundleParser.parse(BuildConfig.DISCOVERY_BUNDLE)
    }

    fun setLanguagePreference(language: LanguagePreference) {
        languagePreference = language
    }

    fun setDiscoveryBundleFallback(bundle: DiscoveryBundleV3Dto?) {
        dynamicDiscoveryBundle = bundle
    }

    private var connectRaceJob: Job? = null
    private var reconnectJob: Job? = null
    private var heartbeatJob: Job? = null
    private var e2eeHandshakeJob: Job? = null
    private var backoffMs: Long = 1_000L

    private val remoteClient: OkHttpClient = SecuritySanitizer.createRemoteOkHttpClient()
    private val lanClientLock = Any()
    private var cachedLanPin: String? = null
    private var cachedLanNetworkHandle: Long? = null
    private var cachedLanClient: OkHttpClient = remoteClient

    private fun clientForUrl(baseUrl: String, config: BridgeConnectionConfig?): OkHttpClient {
        val isLanTarget = config != null &&
            !config.lanUrl.isNullOrBlank() &&
            baseUrl.trimEnd('/') == config.lanUrl.trimEnd('/')

        if (!isLanTarget) return remoteClient

        val pin = config?.lanSpkiSha256
        val useWifiSocketFactory = !isLoopbackBaseUrl(baseUrl)
        val curWifi = if (useWifiSocketFactory) wifiNetwork else null
        val curHandle = runCatching { curWifi?.networkHandle }.getOrNull()

        if (pin.isNullOrBlank() && curWifi == null) return remoteClient

        synchronized(lanClientLock) {
            if (pin != cachedLanPin || curHandle != cachedLanNetworkHandle || cachedLanClient === remoteClient) {
                val sf = runCatching { curWifi?.socketFactory }.getOrNull()
                cachedLanClient = runCatching {
                    SecuritySanitizer.createLanOkHttpClient(pin, socketFactory = sf)
                }.getOrElse {
                    SecuritySanitizer.createLanOkHttpClient(pin, socketFactory = null)
                }
                cachedLanPin = pin
                cachedLanNetworkHandle = if (sf != null) curHandle else null
            }
            return cachedLanClient
        }
    }

    private fun restClientForUrl(
        baseUrl: String,
        config: BridgeConnectionConfig?,
        readTimeoutSec: Long = 30L
    ): OkHttpClient = clientForUrl(baseUrl, config)
        .newBuilder()
        .pingInterval(0, TimeUnit.SECONDS)
        .readTimeout(readTimeoutSec, TimeUnit.SECONDS)
        .callTimeout(readTimeoutSec + 10L, TimeUnit.SECONDS)
        .build()

    private fun currentAdjustedTimeMs(): Long = System.currentTimeMillis() + clockOffsetMs.get()

    fun updateLastSeq(seq: Long) {
        var current = lastReceivedSeq.get()
        while (seq > current && !lastReceivedSeq.compareAndSet(current, seq)) {
            current = lastReceivedSeq.get()
        }
    }

    fun setLastSeq(seq: Long) {
        lastReceivedSeq.set(seq.coerceAtLeast(0L))
    }

    fun resetSeq() {
        lastReceivedSeq.set(0L)
    }

    fun connect(config: BridgeConnectionConfig) {
        activeConfig = config
        shouldStayConnected = true
        backoffMs = 1_000L
        consecutiveDisconnects.set(0)
        wsRetriedSkewForAttempt.set(false)
        reconnectJob?.cancel()
        startHappyEyeballsConnect(runUdpProbe = true)
    }

    fun updateConfigMetadata(config: BridgeConnectionConfig) {
        activeConfig = config
    }

    fun setSystemVpnActive(active: Boolean) {
        isSystemVpnActive.set(active)
    }

    fun setWifiNetwork(network: Network?, broadcastTargets: List<InetAddress> = emptyList()) {
        wifiNetwork = network
        wifiBroadcastTargets = broadcastTargets
    }

    fun reconnectNow() {
        val cur = activeConfig ?: return
        shouldStayConnected = true
        backoffMs = 1_000L
        consecutiveDisconnects.set(0)
        wsRetriedSkewForAttempt.set(false)
        bypassDiscoveryEtagOnce.set(true)
        if (cur.discoveryEtag != null) {
            activeConfig = cur.copy(discoveryEtag = null)
        }
        resetDiscoveryBackoffFloor()
        reconnectJob?.cancel()
        connectRaceJob?.cancel()
        clearWsE2eeState()
        webSocket?.cancel()
        webSocket = null
        startHappyEyeballsConnect(runUdpProbe = true)
    }

    fun onNetworkChangedReconnect() {
        consecutiveDisconnects.set(0)
        resetDiscoveryBackoffFloor()
        reconnectNow()
    }

    private fun resetDiscoveryBackoffFloor() {
        discoveryBackoffMs.set(DISCOVERY_MIN_BACKOFF_MS)
        nextDiscoveryAllowedAt.set(0L)
    }

    fun disconnect() {
        shouldStayConnected = false
        connectAttemptGen.incrementAndGet()
        connectRaceJob?.cancel()
        reconnectJob?.cancel()
        heartbeatJob?.cancel()
        clearWsE2eeState()
        webSocket?.close(1000, "User disconnect")
        webSocket = null
        _connectionState.value = ConnectionUiState(phase = ConnectionPhase.DISCONNECTED)
    }

    private fun clearWsE2eeState() {
        e2eeHandshakeJob?.cancel()
        e2eeHandshakeJob = null
        pendingWsHandshake?.zeroize()
        pendingWsHandshake = null
        activeE2eeSession?.destroy()
        activeE2eeSession = null
    }

    // =========================================================================
    // ARL2 Request Signing & 401 Skew-Clamp Helper (Section E & #14 §2)
    // =========================================================================

    private fun buildSignedRequest(
        method: String,
        fullHttpUrl: String,
        cfg: BridgeConnectionConfig,
        bodyBytes: ByteArray? = null,
        bodyContentType: okhttp3.MediaType? = null,
        extraHeaders: Map<String, String> = emptyMap()
    ): Pair<Request, String> {
        val parsedUrl = fullHttpUrl.toHttpUrl()
        val methodUpper = method.uppercase()
        val contentSha256 = if (bodyBytes != null && bodyBytes.isNotEmpty()) {
            E2eeCrypto.sha256Hex(bodyBytes)
        } else {
            E2eeCrypto.EMPTY_BODY_SHA256
        }

        val reqBuilder = Request.Builder()
            .url(parsedUrl)
            .header("X-Client-Version", BuildConfig.VERSION_NAME)

        for ((k, v) in extraHeaders) {
            reqBuilder.header(k, v)
        }

        val nonceB64Url: String
        if (cfg.isV2) {
            val tsMs = currentAdjustedTimeMs()
            nonceB64Url = E2eeCrypto.b64UrlEncode(E2eeCrypto.randomBytes(16))
            val canonical = E2eeCrypto.buildArl2Canonical(
                method = methodUpper,
                pathname = parsedUrl.encodedPath,
                rawQuery = parsedUrl.encodedQuery.orEmpty(),
                normalizedHost = normalizedHost(parsedUrl),
                tsMs = tsMs,
                nonceB64Url = nonceB64Url,
                contentSha256Hex = contentSha256
            )
            val sigBytes = keySigner.signEcdsaDer(cfg.keyAlias, E2eeCrypto.utf8(canonical))
            reqBuilder.header(
                "Authorization",
                E2eeCrypto.buildArl2Header(cfg.deviceId, tsMs, nonceB64Url, sigBytes)
            )
            if (methodUpper == "POST" || bodyBytes != null) {
                reqBuilder.header("X-Content-SHA256", contentSha256)
            }
        } else {
            nonceB64Url = ""
            reqBuilder.header("Authorization", "Bearer ${cfg.bearerToken}")
        }

        when (methodUpper) {
            "GET" -> reqBuilder.get()
            "HEAD" -> reqBuilder.head()
            else -> {
                val bytes = bodyBytes ?: ByteArray(0)
                reqBuilder.method(methodUpper, bytes.toRequestBody(bodyContentType ?: JSON_MEDIA_TYPE))
            }
        }
        return reqBuilder.build() to nonceB64Url
    }

    /**
     * Parses RFC 7231 `Date` header on HTTP 401 and clamps unauthenticated clock offset
     * strictly to [-120_000 ms, +120_000 ms] to block MITM future-signing oracles (#14 §2).
     * Returns `true` if delta is within the safe ±120s clamp window for 1 immediate retry.
     */
    private fun applyClampedDateSkewFrom401(resp: Response): Boolean {
        val serverDateMs = resp.headers.getDate("Date")?.time ?: return true
        val rawDelta = serverDateMs - System.currentTimeMillis()
        val clamped = rawDelta.coerceIn(-MAX_UNAUTH_SKEW_CLAMP_MS, MAX_UNAUTH_SKEW_CLAMP_MS)
        clockOffsetMs.set(clamped)
        return abs(rawDelta) <= MAX_UNAUTH_SKEW_CLAMP_MS
    }

    private fun executeAuthenticatedRest(
        baseUrl: String,
        cfg: BridgeConnectionConfig,
        method: String,
        path: String,
        bodyBytes: ByteArray? = null,
        bodyContentType: okhttp3.MediaType? = null,
        readTimeoutSec: Long = 30L
    ): Pair<Int, String> {
        val primaryClean = baseUrl.trim().trimEnd('/')
        val altUrl = listOfNotNull(cfg.lanUrl, cfg.remoteUrl)
            .map { it.trim().trimEnd('/') }
            .firstOrNull { it.isNotBlank() && it != primaryClean && SecuritySanitizer.isSafeBridgeUrl(it) }
        val endpoints = if (altUrl != null) listOf(primaryClean, altUrl) else listOf(primaryClean)

        var lastIoErr: IOException? = null
        for ((epIdx, epBase) in endpoints.withIndex()) {
            try {
                val res = executeAuthenticatedRestSingleEndpoint(
                    baseUrl = epBase,
                    cfg = cfg,
                    method = method,
                    path = path,
                    bodyBytes = bodyBytes,
                    bodyContentType = bodyContentType,
                    readTimeoutSec = readTimeoutSec
                )
                if (epIdx > 0 && res.first in 200..499) {
                    activeBaseUrl = epBase
                }
                return res
            } catch (err: IOException) {
                lastIoErr = err
                val msg = err.message.orEmpty()
                val terminal = msg.contains("отозван", ignoreCase = true) ||
                    msg.contains("синхронизацию времени", ignoreCase = true)
                if (terminal || epIdx == endpoints.lastIndex) {
                    throw err
                }
            }
        }
        throw lastIoErr ?: IOException("Не удалось выполнить запрос к ноутбуку")
    }

    private fun executeAuthenticatedRestSingleEndpoint(
        baseUrl: String,
        cfg: BridgeConnectionConfig,
        method: String,
        path: String,
        bodyBytes: ByteArray? = null,
        bodyContentType: okhttp3.MediaType? = null,
        readTimeoutSec: Long = 30L
    ): Pair<Int, String> {
        val fullUrl = "${baseUrl.trimEnd('/')}$path"
        val isLanTarget = !cfg.lanUrl.isNullOrBlank() && baseUrl.trimEnd('/') == cfg.lanUrl.trimEnd('/')
        val client = restClientForUrl(baseUrl, cfg, readTimeoutSec = readTimeoutSec).let { base ->
            if (isLanTarget) base.newBuilder().connectTimeout(LAN_RACE_CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS).build()
            else base
        }

        for (attempt in 0..1) {
            val (req, _) = buildSignedRequest(
                method = method,
                fullHttpUrl = fullUrl,
                cfg = cfg,
                bodyBytes = bodyBytes,
                bodyContentType = bodyContentType
            )
            val result: Pair<Int, String>? = client.newCall(req).execute().use { resp ->
                val bodyStr = resp.body?.string().orEmpty()
                val authErr = resp.header("X-ARL-Auth-Error")?.trim()?.lowercase()

                if (cfg.isV2 && resp.code == 401 && attempt == 0) {
                    val transientSkew = authErr == null ||
                        authErr == "epoch_reset" ||
                        authErr == "timestamp_skew" ||
                        authErr == "nonce_replay"
                    val withinClamp = applyClampedDateSkewFrom401(resp)
                    if (!withinClamp) {
                        throw IOException("Проверьте синхронизацию времени на телефоне и ноутбуке")
                    }
                    if (transientSkew) {
                        return@use null
                    }
                }
                if (cfg.isV2 && resp.code == 403 && authErr == "revoked") {
                    shouldStayConnected = false
                    _connectionState.value = _connectionState.value.copy(
                        phase = ConnectionPhase.DISCONNECTED,
                        lastError = "Доступ устройства отозван на ноутбуке. Выполните привязку заново."
                    )
                    throw IOException("Доступ устройства отозван на ноутбуке")
                }
                resp.code to bodyStr
            }
            if (result != null) return result
        }
        throw IOException("Не удалось выполнить запрос после повторной подписи")
    }

    // =========================================================================
    // Persistent WebSocket + RustDesk LAN Rendezvous + Happy-Eyeballs Race + E2EE
    // =========================================================================

    private fun startHappyEyeballsConnect(runUdpProbe: Boolean) {
        val initialCfg = activeConfig ?: return
        val gen = connectAttemptGen.incrementAndGet()
        connectRaceJob?.cancel()
        clearWsE2eeState()
        webSocket?.cancel()
        webSocket = null

        _connectionState.value = _connectionState.value.copy(
            phase = if (_connectionState.value.phase == ConnectionPhase.DISCONNECTED) {
                ConnectionPhase.CONNECTING
            } else {
                ConnectionPhase.RECONNECTING
            },
            lastError = null
        )

        connectRaceJob = scope.launch {
            var cfg = activeConfig ?: initialCfg
            var udpHitRttMs: Long? = null
            val currentWifi = wifiNetwork
            val currentWifiBroadcasts = wifiBroadcastTargets

            val shouldRunFreshDiscovery = bypassDiscoveryEtagOnce.get() &&
                cfg.isPaired &&
                !cfg.discoveryUrl.isNullOrBlank() &&
                (cfg.deviceDiscKey.isNotBlank() || cfg.bearerToken.isNotBlank())

            // Step 1: Run 350ms physical Wi-Fi UDP LAN probe and (on manual/foreground reconnect)
            // ETag-bypassed Gist discovery CONCURRENTLY before dialing any stale remoteUrl:
            // - At home on Wi-Fi (even with VPN ON): UDP answers in ~5ms -> dial LAN at 0ms immediately!
            // - Away from home: UDP misses in 350ms -> await fresh Gist URL (<= 3.5s) -> dial fresh remoteUrl on tap #1!
            val udpDeferred = async {
                if (runUdpProbe && cfg.isV2 && cfg.deviceDiscKey.isNotBlank() && cfg.serverIdPub.isNotBlank()) {
                    LanRendezvous.probe(
                        cfg = cfg,
                        adjustedNowMs = currentAdjustedTimeMs(),
                        timeoutMs = LanRendezvous.DEFAULT_TIMEOUT_MS,
                        wifiNetwork = currentWifi,
                        preferredBroadcastTargets = currentWifiBroadcasts
                    )
                } else {
                    null
                }
            }

            val discDeferred = if (shouldRunFreshDiscovery) {
                async {
                    val now = System.currentTimeMillis()
                    lastDiscoveryProbeAt.set(now)
                    withTimeoutOrNull(FRESH_DISCOVERY_RECONNECT_TIMEOUT_MS) {
                        runDiscoveryProbe(cfg, now, fastReconnectMode = true)
                    }
                }
            } else {
                null
            }

            val hit = udpDeferred.await()
            if (hit != null) {
                udpHitRttMs = hit.rttMs
                bypassDiscoveryEtagOnce.set(false)
                discDeferred?.cancel()
                if (hit.lanUrl != cfg.lanUrl || hit.lanSpkiSha256 != cfg.lanSpkiSha256) {
                    cfg = cfg.copy(lanUrl = hit.lanUrl, lanSpkiSha256 = hit.lanSpkiSha256)
                    activeConfig = cfg
                    _discoveredConfigUpdates.tryEmit(cfg)
                }
            } else if (discDeferred != null) {
                val discovered = discDeferred.await()
                val doneNow = System.currentTimeMillis()
                if (discovered != null && discovered != cfg) {
                    val remoteChanged = discovered.remoteUrl?.trimEnd('/') != cfg.remoteUrl?.trimEnd('/')
                    val endpointChanged = remoteChanged ||
                        discovered.lanUrl?.trimEnd('/') != cfg.lanUrl?.trimEnd('/')
                    cfg = discovered
                    activeConfig = discovered
                    if (remoteChanged || endpointChanged) {
                        SecuritySanitizer.clearDohCache()
                        discoveryBackoffMs.set(DISCOVERY_MIN_BACKOFF_MS)
                    }
                    _discoveredConfigUpdates.tryEmit(discovered)
                }
                nextDiscoveryAllowedAt.set(doneNow + DISCOVERY_MIN_BACKOFF_MS)
            }

            if (!isActive || gen != connectAttemptGen.get() || !shouldStayConnected) return@launch

            val lanUrl = cfg.lanUrl?.trim()?.trimEnd('/')
                ?.takeIf { it.isNotBlank() && SecuritySanitizer.isSafeBridgeUrl(it) }
            val hasLanPin = !cfg.lanSpkiSha256.isNullOrBlank()
            val remoteUrl = cfg.remoteUrl?.trim()?.trimEnd('/')
                ?.takeIf { it.isNotBlank() && SecuritySanitizer.isSafeBridgeUrl(it) }

            val candidates = buildHappyEyeballsCandidates(
                lanUrl = lanUrl,
                remoteUrl = remoteUrl,
                hasLanPin = hasLanPin,
                isV2 = cfg.isV2,
                preferRemote = cfg.preferRemote,
                isSystemVpnActive = isSystemVpnActive.get(),
                udpHitRttMs = udpHitRttMs
            )

            if (candidates.isEmpty()) {
                shouldStayConnected = false
                _connectionState.value = ConnectionUiState(
                    phase = ConnectionPhase.DISCONNECTED,
                    lastError = "Небезопасный или пустой адрес сервера: требуется HTTPS"
                )
                return@launch
            }

            val hasRemoteTarget = remoteUrl != null
            val winnerClaimed = AtomicBoolean(false)
            val remainingCandidates = AtomicInteger(candidates.size)
            val firstCandidateFailed = CompletableDeferred<Unit>()
            val raceSockets = CopyOnWriteArrayList<WebSocket>()
            val primaryFailureMsg = java.util.concurrent.atomic.AtomicReference<String?>(null)
            val secondaryFailureMsg = java.util.concurrent.atomic.AtomicReference<String?>(null)

            fun cancelLosingSockets(winner: WebSocket?) {
                for (sock in raceSockets) {
                    if (sock !== winner) {
                        runCatching { sock.cancel() }
                    }
                }
                raceSockets.clear()
            }

            for ((candIdx, cand) in candidates.withIndex()) {
                launch {
                    if (cand.staggerMs > 0L) {
                        withTimeoutOrNull(cand.staggerMs) { firstCandidateFailed.await() }
                    }
                    if (!isActive || gen != connectAttemptGen.get() || winnerClaimed.get() || !shouldStayConnected) {
                        return@launch
                    }

                    val isDirectLanCandidate = !cand.isRemote
                    val wsHttpUrl = "${cand.baseUrl}/ws"
                    val wsUrl = toWsUrl(cand.baseUrl)

                    val upgradeNonce: String
                    val request: Request
                    try {
                        val extra = if (cfg.isV2) mapOf("X-ARL-Protocol" to "e2ee-v2") else emptyMap()
                        val (signedHttpReq, nonce) = buildSignedRequest(
                            method = "GET",
                            fullHttpUrl = wsHttpUrl,
                            cfg = cfg,
                            extraHeaders = extra
                        )
                        upgradeNonce = nonce
                        request = signedHttpReq.newBuilder().url(wsUrl).build()
                    } catch (err: Exception) {
                        if (winnerClaimed.compareAndSet(false, true)) {
                            cancelLosingSockets(null)
                            _connectionState.value = _connectionState.value.copy(
                                phase = ConnectionPhase.DISCONNECTED,
                                lastError = "Ошибка ключа устройства: ${err.message?.take(64) ?: "перепривяжите телефон"}"
                            )
                            shouldStayConnected = false
                        }
                        return@launch
                    }

                    val baseClient = clientForUrl(cand.baseUrl, cfg)
                    val client = if (!cand.isRemote) {
                        baseClient.newBuilder()
                            .connectTimeout(LAN_RACE_CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                            .build()
                    } else {
                        baseClient
                    }

                    var candidateHandshake: PendingWsE2eeHandshake? = null
                    var candidateHandshakeJob: Job? = null

                    val listener = object : WebSocketListener() {
                        override fun onOpen(ws: WebSocket, response: Response) {
                            if (gen != connectAttemptGen.get() || winnerClaimed.get() || !shouldStayConnected) {
                                ws.close(1000, "Superseded")
                                return
                            }
                            if (!cfg.isV2) {
                                if (!winnerClaimed.compareAndSet(false, true)) {
                                    ws.close(1000, "Lost race")
                                    return
                                }
                                webSocket = ws
                                activeBaseUrl = cand.baseUrl
                                cancelLosingSockets(ws)
                                backoffMs = 1_000L
                                consecutiveDisconnects.set(0)
                                _connectionState.value = ConnectionUiState(
                                    phase = ConnectionPhase.ONLINE,
                                    isDirectLan = isDirectLanCandidate,
                                    rttMs = _connectionState.value.rttMs,
                                    lastError = null
                                )
                                sendJson(
                                    WireJson.encodeToString(
                                        ClientResumeFrame.serializer(),
                                        ClientResumeFrame(lastSeq = lastReceivedSeq.get())
                                    )
                                )
                                startHeartbeatLoop()
                                return
                            }

                            // Mandatory Phase-1 WS E2EE handshake (Section F) per race candidate
                            runCatching {
                                val wsCPriv = E2eeCrypto.generateX25519PrivateKey()
                                val cPubB64 = E2eeCrypto.b64UrlEncode(E2eeCrypto.x25519PublicFromPrivate(wsCPriv))
                                val cNonceB64 = E2eeCrypto.b64UrlEncode(E2eeCrypto.randomBytes(16))
                                val signInput = E2eeCrypto.buildWsClientHelloSignInput(
                                    deviceId = cfg.deviceId,
                                    cPubB64Url = cPubB64,
                                    cNonceB64Url = cNonceB64,
                                    upgradeNonce = upgradeNonce
                                )
                                val sigB64 = E2eeCrypto.b64UrlEncode(keySigner.signEcdsaDer(cfg.keyAlias, signInput))

                                candidateHandshake?.zeroize()
                                candidateHandshake = PendingWsE2eeHandshake(
                                    wsCPriv = wsCPriv,
                                    cPubB64Url = cPubB64,
                                    cNonceB64Url = cNonceB64,
                                    upgradeNonce = upgradeNonce
                                )

                                val helloJson = WireJson.encodeToString(
                                    WsE2eeClientHelloFrame.serializer(),
                                    WsE2eeClientHelloFrame(
                                        cPub = cPubB64,
                                        cNonce = cNonceB64,
                                        sig = sigB64
                                    )
                                )
                                ws.send(helloJson)

                                candidateHandshakeJob?.cancel()
                                candidateHandshakeJob = scope.launch {
                                    delay(E2EE_HANDSHAKE_TIMEOUT_MS)
                                    if (!winnerClaimed.get() && candidateHandshake != null) {
                                        ws.close(WS_CLOSE_E2EE_TIMEOUT, "E2EE handshake timeout")
                                    }
                                }
                            }.onFailure {
                                candidateHandshake?.zeroize()
                                candidateHandshake = null
                                ws.close(WS_CLOSE_E2EE_ERROR, "E2EE init error")
                            }
                        }

                        override fun onMessage(ws: WebSocket, text: String) {
                            if (gen != connectAttemptGen.get()) {
                                ws.close(1000, "Stale generation")
                                return
                            }
                            val wireBytes = text.toByteArray(StandardCharsets.UTF_8).size
                            if (wireBytes > MAX_WS_TEXT_BYTES) {
                                ws.close(1009, "Message too big")
                                return
                            }

                            if (!cfg.isV2) {
                                if (ws !== webSocket) return
                                if (wireBytes > MAX_WS_PLAINTEXT_BYTES) {
                                    ws.close(1009, "Message too big")
                                    return
                                }
                                handleDecryptedEnvelopeText(text, isAuthenticatedE2ee = false)
                                return
                            }

                            // Pre-win: verify candidate's e2ee.server_hello and claim race victory
                            val localHs = candidateHandshake
                            if (localHs != null) {
                                candidateHandshake = null
                                candidateHandshakeJob?.cancel()
                                candidateHandshakeJob = null

                                val verifiedSession = verifyWsServerHello(cfg, localHs, text)
                                localHs.zeroize()

                                if (verifiedSession == null) {
                                    ws.close(WS_CLOSE_E2EE_ERROR, "E2EE handshake verification failed")
                                    return
                                }

                                if (gen != connectAttemptGen.get() || !shouldStayConnected || !winnerClaimed.compareAndSet(false, true)) {
                                    verifiedSession.destroy()
                                    ws.close(1000, "Lost race")
                                    return
                                }

                                webSocket = ws
                                activeBaseUrl = cand.baseUrl
                                activeE2eeSession = verifiedSession
                                cancelLosingSockets(ws)
                                backoffMs = 1_000L
                                consecutiveDisconnects.set(0)
                                wsRetriedSkewForAttempt.set(false)
                                _connectionState.value = ConnectionUiState(
                                    phase = ConnectionPhase.ONLINE,
                                    isDirectLan = isDirectLanCandidate,
                                    rttMs = if (!cand.isRemote && udpHitRttMs != null) udpHitRttMs else _connectionState.value.rttMs,
                                    lastError = null
                                )
                                sendJson(
                                    WireJson.encodeToString(
                                        ClientResumeFrame.serializer(),
                                        ClientResumeFrame(lastSeq = lastReceivedSeq.get())
                                    )
                                )
                                startHeartbeatLoop()
                                return
                            }

                            if (ws !== webSocket) return
                            val session = activeE2eeSession ?: return

                            val outerType = runCatching {
                                WireJson.parseToJsonElement(text).jsonObject["type"]?.jsonPrimitive?.content
                            }.getOrNull()

                            if (outerType != "e2ee.frame") {
                                clearWsE2eeState()
                                ws.close(WS_CLOSE_E2EE_ERROR, "E2EE required")
                                return
                            }

                            val decryptedText = runCatching {
                                val frame = WireJson.decodeFromString(WsE2eeFrameDto.serializer(), text)
                                session.decryptServerFrame(frame.n, frame.ct)
                            }.getOrElse {
                                clearWsE2eeState()
                                ws.close(WS_CLOSE_E2EE_ERROR, "E2EE integrity error")
                                return
                            }

                            handleDecryptedEnvelopeText(decryptedText, isAuthenticatedE2ee = true)

                            if (session.needsRekey()) {
                                reconnectNow()
                            }
                        }

                        override fun onClosing(ws: WebSocket, code: Int, reason: String) {
                            if (ws !== webSocket) return
                            if (code == WS_CLOSE_REVOKED) {
                                shouldStayConnected = false
                                heartbeatJob?.cancel()
                                clearWsE2eeState()
                                ws.close(WS_CLOSE_REVOKED, "Revoked")
                                _connectionState.value = _connectionState.value.copy(
                                    phase = ConnectionPhase.DISCONNECTED,
                                    lastError = "Доступ устройства отозван на ноутбуке (4001). Выполните привязку заново."
                                )
                            }
                        }

                        override fun onFailure(ws: WebSocket, t: Throwable, response: Response?) {
                            candidateHandshakeJob?.cancel()
                            candidateHandshakeJob = null
                            candidateHandshake?.zeroize()
                            candidateHandshake = null

                            val code = response?.code
                            val authErr = response?.header("X-ARL-Auth-Error")?.trim()?.lowercase()

                            // Active winning socket dropped after being online
                            if (ws === webSocket) {
                                heartbeatJob?.cancel()
                                clearWsE2eeState()
                                webSocket = null
                                handleTerminalOrReconnectFailure(cfg, code, authErr, response, t)
                                return
                            }

                            // Candidate failed during Happy-Eyeballs race
                            if (gen != connectAttemptGen.get() || winnerClaimed.get()) return
                            if (candIdx == 0) {
                                firstCandidateFailed.complete(Unit)
                            }

                            if (isTerminalWsDeviceRevoked(cfg.isV2, code, authErr)) {
                                if (winnerClaimed.compareAndSet(false, true)) {
                                    cancelLosingSockets(null)
                                    shouldStayConnected = false
                                    _connectionState.value = _connectionState.value.copy(
                                        phase = ConnectionPhase.DISCONNECTED,
                                        lastError = "Доступ устройства отозван на ноутбуке (403). Выполните привязку заново."
                                    )
                                }
                                return
                            }
                            if (!cfg.isV2 && (code == 401 || code == 403)) {
                                if (winnerClaimed.compareAndSet(false, true)) {
                                    cancelLosingSockets(null)
                                    shouldStayConnected = false
                                    _connectionState.value = _connectionState.value.copy(
                                        phase = ConnectionPhase.DISCONNECTED,
                                        lastError = tr(
                                            "Токен отклонён сервером ($code). Выполните привязку заново.",
                                            "Token rejected by server ($code). Please pair again."
                                        )
                                    )
                                }
                                return
                            }
                            if (cfg.isV2 && code == 401) {
                                val withinClamp = applyClampedDateSkewFrom401(response)
                                val transientSkew = authErr == null ||
                                    authErr == "epoch_reset" ||
                                    authErr == "timestamp_skew" ||
                                    authErr == "nonce_replay"
                                if (transientSkew && withinClamp && wsRetriedSkewForAttempt.compareAndSet(false, true)) {
                                    if (winnerClaimed.compareAndSet(false, true)) {
                                        cancelLosingSockets(null)
                                        _connectionState.value = _connectionState.value.copy(
                                            phase = ConnectionPhase.RECONNECTING,
                                            lastError = tr("Синхронизация сессии…", "Syncing session…")
                                        )
                                        startHappyEyeballsConnect(runUdpProbe = false)
                                    }
                                    return
                                }
                                val failureText = tr(
                                    "Проверьте синхронизацию времени на телефоне и ПК",
                                    "Check clock sync on your phone and PC"
                                )
                                if (candIdx == 0) {
                                    primaryFailureMsg.set(failureText)
                                } else {
                                    secondaryFailureMsg.compareAndSet(null, failureText)
                                }
                            } else {
                                val failureText = formatFriendlyDisconnectError(t, hasRemoteUrl = hasRemoteTarget, isRussian = isRu)
                                if (candIdx == 0) {
                                    primaryFailureMsg.set(failureText)
                                } else {
                                    secondaryFailureMsg.compareAndSet(null, failureText)
                                }
                            }

                            if (remainingCandidates.decrementAndGet() <= 0 && winnerClaimed.compareAndSet(false, true)) {
                                val finalError = primaryFailureMsg.get()
                                    ?: secondaryFailureMsg.get()
                                    ?: if (hasRemoteTarget) tr("Переподключение…", "Reconnecting…") else tr("Нет связи", "Disconnected")
                                _connectionState.value = _connectionState.value.copy(
                                    phase = if (shouldStayConnected) ConnectionPhase.RECONNECTING else ConnectionPhase.DISCONNECTED,
                                    lastError = finalError
                                )
                                scheduleReconnect()
                            }
                        }

                        override fun onClosed(ws: WebSocket, code: Int, reason: String) {
                            candidateHandshakeJob?.cancel()
                            candidateHandshakeJob = null
                            candidateHandshake?.zeroize()
                            candidateHandshake = null

                            if (ws !== webSocket) {
                                if (gen == connectAttemptGen.get() && !winnerClaimed.get()) {
                                    if (candIdx == 0) firstCandidateFailed.complete(Unit)
                                    if (remainingCandidates.decrementAndGet() <= 0 && winnerClaimed.compareAndSet(false, true)) {
                                        if (shouldStayConnected) {
                                            _connectionState.value = _connectionState.value.copy(phase = ConnectionPhase.RECONNECTING)
                                            scheduleReconnect()
                                        }
                                    }
                                }
                                return
                            }

                            heartbeatJob?.cancel()
                            clearWsE2eeState()
                            webSocket = null
                            if (code == WS_CLOSE_REVOKED) {
                                shouldStayConnected = false
                                _connectionState.value = _connectionState.value.copy(
                                    phase = ConnectionPhase.DISCONNECTED,
                                    lastError = tr(
                                        "Доступ устройства отозван на ПК (4001). Выполните привязку заново.",
                                        "Device access was revoked on your PC (4001). Please pair again."
                                    )
                                )
                                return
                            }
                            if (shouldStayConnected && code != 1000) {
                                _connectionState.value = _connectionState.value.copy(phase = ConnectionPhase.RECONNECTING)
                                scheduleReconnect()
                            } else {
                                _connectionState.value = _connectionState.value.copy(phase = ConnectionPhase.DISCONNECTED)
                            }
                        }
                    }

                    val ws = client.newWebSocket(request, listener)
                    raceSockets.add(ws)
                    if (gen != connectAttemptGen.get() || winnerClaimed.get() || !shouldStayConnected) {
                        ws.cancel()
                    }
                }
            }
        }
    }

    private fun handleTerminalOrReconnectFailure(
        cfg: BridgeConnectionConfig,
        code: Int?,
        authErr: String?,
        response: Response?,
        t: Throwable
    ) {
        if (cfg.isV2) {
            if (isTerminalWsDeviceRevoked(cfg.isV2, code, authErr)) {
                shouldStayConnected = false
                _connectionState.value = _connectionState.value.copy(
                    phase = ConnectionPhase.DISCONNECTED,
                    lastError = tr(
                        "Доступ устройства отозван на ПК (403). Выполните привязку заново.",
                        "Device access was revoked on your PC (403). Please pair again."
                    )
                )
                return
            }
            if (code == 401) {
                val withinClamp = if (response != null) applyClampedDateSkewFrom401(response) else true
                val transientSkew = authErr == null ||
                    authErr == "epoch_reset" ||
                    authErr == "timestamp_skew" ||
                    authErr == "nonce_replay"
                if (transientSkew && withinClamp && wsRetriedSkewForAttempt.compareAndSet(false, true)) {
                    _connectionState.value = _connectionState.value.copy(
                        phase = ConnectionPhase.RECONNECTING,
                        lastError = tr("Синхронизация сессии…", "Syncing session…")
                    )
                    startHappyEyeballsConnect(runUdpProbe = false)
                    return
                }
                _connectionState.value = _connectionState.value.copy(
                    phase = if (shouldStayConnected) ConnectionPhase.RECONNECTING else ConnectionPhase.DISCONNECTED,
                    lastError = tr(
                        "Проверьте синхронизацию времени на телефоне и ПК",
                        "Check clock sync on your phone and PC"
                    )
                )
                scheduleReconnect()
                return
            }
        } else if (code == 401 || code == 403) {
            shouldStayConnected = false
            _connectionState.value = _connectionState.value.copy(
                phase = ConnectionPhase.DISCONNECTED,
                lastError = tr(
                    "Токен отклонён сервером ($code). Выполните привязку заново.",
                    "Token rejected by server ($code). Please pair again."
                )
            )
            return
        }

        val errMsg = formatFriendlyDisconnectError(t, hasRemoteUrl = !cfg.remoteUrl.isNullOrBlank(), isRussian = isRu)
        _connectionState.value = _connectionState.value.copy(
            phase = if (shouldStayConnected) ConnectionPhase.RECONNECTING else ConnectionPhase.DISCONNECTED,
            lastError = errMsg
        )
        scheduleReconnect()
    }

    private fun verifyWsServerHello(
        cfg: BridgeConnectionConfig,
        hs: PendingWsE2eeHandshake,
        rawText: String
    ): E2eeCrypto.WsE2eeSession? = runCatching {
        val parsed = WireJson.decodeFromString(WsE2eeServerHelloFrame.serializer(), rawText)
        require(parsed.type == "e2ee.server_hello" && parsed.v == 2) { "Expected e2ee.server_hello" }
        require(parsed.sPub.isNotBlank() && parsed.sNonce.isNotBlank() && parsed.sig.isNotBlank()) {
            "Malformed server_hello"
        }
        val transcript = E2eeCrypto.buildWsTranscript(
            deviceId = cfg.deviceId,
            upgradeNonce = hs.upgradeNonce,
            cPubB64Url = hs.cPubB64Url,
            sPubB64Url = parsed.sPub,
            cNonceB64Url = hs.cNonceB64Url,
            sNonceB64Url = parsed.sNonce
        )
        val serverIdSpki = E2eeCrypto.b64StdDecode(cfg.serverIdPub)
        val serverSig = E2eeCrypto.b64UrlDecode(parsed.sig)
        val verified = E2eeCrypto.verifyEcdsaDer(
            spkiDerBytes = serverIdSpki,
            data = E2eeCrypto.buildWsServerHelloSignInput(transcript),
            derSig = serverSig
        )
        require(verified) { "Invalid server E2EE signature" }

        val sPubBytes = E2eeCrypto.b64UrlDecode(parsed.sPub)
        val wsDh = E2eeCrypto.x25519SharedSecret(hs.wsCPriv, sPubBytes)
        try {
            val keys = E2eeCrypto.deriveWsKeys(wsDh, transcript)
            E2eeCrypto.WsE2eeSession(keys)
        } finally {
            wsDh.fill(0)
        }
    }.getOrNull()

    private fun handleDecryptedEnvelopeText(plainText: String, isAuthenticatedE2ee: Boolean) {
        runCatching {
            WireJson.decodeFromString(WsServerEnvelope.serializer(), plainText)
        }.onSuccess { env ->
            if (env.type == "hb.ack") {
                val now = System.currentTimeMillis()
                lastHbAckAt.set(now)
                val sent = lastHbSentAt.get()
                if (sent > 0L) {
                    val rtt = (now - sent).coerceIn(1L, 9_999L)
                    _connectionState.value = _connectionState.value.copy(rttMs = rtt)
                }
                return
            }
            if (env.type == "hello") {
                val headSeq = (env.payload["headSeq"] as? JsonPrimitive)?.longOrNull ?: env.seq
                setLastSeq(headSeq)
                // #14 §2 step 4: refine clockOffsetMs solely from authenticated E2EE hello.ts
                if (isAuthenticatedE2ee && env.ts > 1_700_000_000_000L) {
                    clockOffsetMs.set(env.ts - System.currentTimeMillis())
                }
            } else if (env.seq > 0L) {
                updateLastSeq(env.seq)
            }
            _incomingFrames.tryEmit(env)
        }
    }

    private fun startHeartbeatLoop() {
        heartbeatJob?.cancel()
        lastHbAckAt.set(System.currentTimeMillis())
        heartbeatJob = scope.launch {
            while (isActive && shouldStayConnected) {
                val sentAt = System.currentTimeMillis()
                lastHbSentAt.set(sentAt)
                sendJson(WireJson.encodeToString(HeartbeatFrame.serializer(), HeartbeatFrame()))
                delay(10_000L)
                if (isActive && shouldStayConnected && lastHbAckAt.get() < sentAt) {
                    SecuritySanitizer.clearDohCache()
                    reconnectNow()
                    return@launch
                }
                delay(15_000L)
            }
        }
    }

    private fun scheduleReconnect() {
        if (!shouldStayConnected) return
        reconnectJob?.cancel()
        val dropCount = consecutiveDisconnects.incrementAndGet()
        val isFirstDrop = dropCount == 1
        val waitMs = if (isFirstDrop) 0L else backoffMs
        if (!isFirstDrop) {
            backoffMs = min(15_000L, backoffMs * 2L)
        }

        reconnectJob = scope.launch {
            val curCfg = activeConfig
            val now = System.currentTimeMillis()
            val justProbedDiscovery = (now - lastDiscoveryProbeAt.get()) < DISCOVERY_MIN_BACKOFF_MS
            // v0.4.0+: On FIRST unexpected disconnect (unless fresh reconnect discovery just ran),
            // immediately refresh Gist + UDP (0ms delay), then enforce 5s..300s exponential discovery backoff.
            val canProbeDiscovery = curCfg != null &&
                curCfg.isPaired &&
                !curCfg.discoveryUrl.isNullOrBlank() &&
                (curCfg.deviceDiscKey.isNotBlank() || curCfg.bearerToken.isNotBlank()) &&
                ((isFirstDrop && !justProbedDiscovery) || now >= nextDiscoveryAllowedAt.get())

            if (canProbeDiscovery) {
                lastDiscoveryProbeAt.set(now)
                val updated = runDiscoveryProbe(curCfg, now)
                if (updated != null) {
                    val endpointChanged = updated.remoteUrl?.trimEnd('/') != curCfg.remoteUrl?.trimEnd('/') ||
                        updated.lanUrl?.trimEnd('/') != curCfg.lanUrl?.trimEnd('/')
                    if (endpointChanged) {
                        activeConfig = updated
                        backoffMs = 1_000L
                        discoveryBackoffMs.set(DISCOVERY_MIN_BACKOFF_MS)
                        nextDiscoveryAllowedAt.set(now + DISCOVERY_MIN_BACKOFF_MS)
                        SecuritySanitizer.clearDohCache()
                        _discoveredConfigUpdates.tryEmit(updated)
                        if (shouldStayConnected) {
                            startHappyEyeballsConnect(runUdpProbe = true)
                        }
                        return@launch
                    } else if (updated != curCfg) {
                        activeConfig = updated
                        _discoveredConfigUpdates.tryEmit(updated)
                    }
                }
                val curBackoff = discoveryBackoffMs.get()
                nextDiscoveryAllowedAt.set(now + curBackoff)
                discoveryBackoffMs.set(min(DISCOVERY_MAX_BACKOFF_MS, curBackoff * 2L))
            }

            if (waitMs > 0L) {
                delay(waitMs)
            }
            if (shouldStayConnected) {
                startHappyEyeballsConnect(runUdpProbe = true)
            }
        }
    }

    private fun runDiscoveryProbe(
        curCfg: BridgeConnectionConfig,
        nowMs: Long,
        fastReconnectMode: Boolean = false
    ): BridgeConnectionConfig? {
        val discUrl = curCfg.discoveryUrl ?: return null
        val discClient = if (fastReconnectMode) {
            clientForUrl(discUrl, null)
                .newBuilder()
                .pingInterval(0, TimeUnit.SECONDS)
                .connectTimeout(1_600L, TimeUnit.MILLISECONDS)
                .readTimeout(1_600L, TimeUnit.MILLISECONDS)
                .callTimeout(1_700L, TimeUnit.MILLISECONDS)
                .build()
        } else {
            clientForUrl(discUrl, null)
                .newBuilder()
                .pingInterval(0, TimeUnit.SECONDS)
                .connectTimeout(4L, TimeUnit.SECONDS)
                .readTimeout(5L, TimeUnit.SECONDS)
                .callTimeout(6L, TimeUnit.SECONDS)
                .build()
        }

        if (curCfg.isV2 && curCfg.deviceDiscKey.isNotBlank()) {
            val gistId = TunnelDiscovery.extractGistId(discUrl) ?: return null
            val discKeyRaw = runCatching { E2eeCrypto.b64UrlDecode(curCfg.deviceDiscKey) }.getOrNull() ?: return null
            if (discKeyRaw.size != 32) {
                discKeyRaw.fill(0)
                return null
            }
            val slotId = E2eeCrypto.deriveDevSlotId(gistId, curCfg.deviceId)
            val devAesKey = E2eeCrypto.deriveDevDiscKey(discKeyRaw, gistId, curCfg.deviceId)
            val effectiveEtag = if (bypassDiscoveryEtagOnce.getAndSet(false)) null else curCfg.discoveryEtag
            val fallbackBundle = dynamicDiscoveryBundle ?: bundledDiscoveryFallback
            val effectiveRawFallback = curCfg.discoveryRawFallbackUrl?.takeIf { it.isNotBlank() }
                ?: fallbackBundle
                    ?.takeIf { it.gistId.equals(gistId, ignoreCase = true) }
                    ?.coldStartRawFallbackUrl
            try {
                val res = TunnelDiscovery.fetchV2TunnelPointer(
                    client = discClient,
                    discoveryUrl = discUrl,
                    gistId = gistId,
                    slotId = slotId,
                    aesKey = devAesKey,
                    minSeq = curCfg.lastSeenDiscoverySeq,
                    pinnedCustomHost = curCfg.pinnedCustomHost,
                    cachedEtag = effectiveEtag,
                    rawFallbackUrl = effectiveRawFallback,
                    apiBlockedUntilEpochSec = githubApiBlockedUntilEpochSec.get()
                )
                if (
                    res.httpStatus == 403 ||
                    res.httpStatus == 429 ||
                    (res.rateLimitRemaining != null && res.rateLimitRemaining <= 5)
                ) {
                    val resetEpoch = res.rateLimitResetEpochSec ?: ((nowMs / 1000L) + 300L)
                    githubApiBlockedUntilEpochSec.set(resetEpoch)
                }

                val nextEtag = res.etag ?: curCfg.discoveryEtag
                val nextRawFallback = res.rawFallbackUrl ?: curCfg.discoveryRawFallbackUrl
                val pointer = res.pointer
                return if (pointer != null) {
                    curCfg.copy(
                        remoteUrl = pointer.remoteUrl,
                        lanUrl = pointer.lanUrl ?: curCfg.lanUrl,
                        lanSpkiSha256 = pointer.lanSpkiSha256 ?: curCfg.lanSpkiSha256,
                        serverName = pointer.serverName.ifBlank { curCfg.serverName },
                        preferRemote = true,
                        discoveryEtag = nextEtag,
                        discoveryRawFallbackUrl = nextRawFallback,
                        lastSeenDiscoverySeq = maxOf(curCfg.lastSeenDiscoverySeq, pointer.seq)
                    )
                } else if (nextEtag != curCfg.discoveryEtag || nextRawFallback != curCfg.discoveryRawFallbackUrl) {
                    curCfg.copy(
                        discoveryEtag = nextEtag,
                        discoveryRawFallbackUrl = nextRawFallback
                    )
                } else {
                    null
                }
            } finally {
                discKeyRaw.fill(0)
                devAesKey.fill(0)
            }
        }

        // Legacy v1 fallback
        val pointer = TunnelDiscovery.fetchLatestTunnelUrl(
            client = discClient,
            discoveryUrl = discUrl,
            deviceId = curCfg.deviceId,
            bearerToken = curCfg.bearerToken
        ) ?: return null
        return curCfg.copy(
            remoteUrl = pointer.remoteUrl,
            preferRemote = true
        )
    }

    // =========================================================================
    // WebSocket Send Helpers (Auto-Encrypted via e2ee.frame for v2)
    // =========================================================================

    private fun sendJson(rawJson: String): Boolean {
        val ws = webSocket ?: return false
        val cfg = activeConfig
        if (cfg != null && cfg.isV2) {
            val session = activeE2eeSession ?: return false
            val frame = runCatching { session.encryptClientFrame(rawJson) }.getOrNull() ?: return false
            val wire = WireJson.encodeToString(WsE2eeFrameDto.serializer(), frame)
            val sent = ws.send(wire)
            if (session.needsRekey()) {
                reconnectNow()
            }
            return sent
        }
        return ws.send(rawJson)
    }

    fun sendPrompt(
        windowId: String,
        text: String,
        attachmentIds: List<String> = emptyList(),
        sendImmediate: Boolean = false
    ): Boolean =
        sendJson(
            WireJson.encodeToString(
                ChatPromptFrame.serializer(),
                ChatPromptFrame(
                    windowId = windowId,
                    text = text,
                    attachmentIds = attachmentIds,
                    sendImmediate = sendImmediate
                )
            )
        )

    fun sendCancel(windowId: String): Boolean =
        sendJson(WireJson.encodeToString(ChatCancelFrame.serializer(), ChatCancelFrame(windowId = windowId)))

    fun sendSetConfig(windowId: String, configId: String, value: String): Boolean =
        sendJson(
            WireJson.encodeToString(
                ChatSetConfigFrame.serializer(),
                ChatSetConfigFrame(windowId = windowId, configId = configId, value = value)
            )
        )

    fun sendSetPolicy(windowId: String, policy: String): Boolean =
        sendJson(
            WireJson.encodeToString(
                ChatSetPolicyFrame.serializer(),
                ChatSetPolicyFrame(windowId = windowId, policy = policy)
            )
        )

    fun sendPermissionResponse(permId: String, optionId: String): Boolean =
        sendJson(
            WireJson.encodeToString(
                PermRespondFrame.serializer(),
                PermRespondFrame(permId = permId, optionId = optionId)
            )
        )

    fun sendCloseWindow(windowId: String): Boolean =
        sendJson(WireJson.encodeToString(WindowCloseFrame.serializer(), WindowCloseFrame(windowId = windowId)))

    fun sendSelectWindow(windowId: String): Boolean =
        sendJson(WireJson.encodeToString(WindowSelectFrame.serializer(), WindowSelectFrame(windowId = windowId)))

    // =========================================================================
    // v2 Zero-Timer Cryptographic Enrollment (Section D)
    // =========================================================================

    suspend fun enrollV2(
        setup: SetupUriV2Payload,
        deviceName: String,
        onProgress: (String) -> Unit = {}
    ): Result<BridgeConnectionConfig> = withContext(Dispatchers.IO) {
        val mkCopy = setup.mkBytes.copyOf()
        val keyId = E2eeCrypto.deriveKeyId(mkCopy)
        val kAuth = E2eeCrypto.deriveAuthKey(mkCopy, keyId)
        val kDisc = E2eeCrypto.deriveBootDiscKey(mkCopy, setup.gistId)
        val bootSlotId = E2eeCrypto.deriveBootSlotId(setup.gistId, keyId)

        var generatedKeyAlias: String? = null
        try {
            val candidates = LinkedHashMap<String, Pair<String?, Boolean>>() // url -> (spkiPin, isRemote)
            setup.lanHint?.let { candidates[it] = (setup.lanSpkiSha256 to false) }
            setup.remoteHint?.let { candidates[it] = (null to true) }

            var discoveredRawFallback: String? = null
            var discoveredEtag: String? = null
            var discoveredSeq = 0L
            var discoveredLanUrl: String? = setup.lanHint
            var discoveredLanPin: String? = setup.lanSpkiSha256

            // Resolve fresh tunnel URL via encrypted Gist bootstrap slot if hints absent or later unreachable
            fun fetchBootstrapCandidates() {
                onProgress(tr("Ищем ПК…", "Finding your PC…"))
                val discClient = restClientForUrl(setup.discoveryUrl, null, readTimeoutSec = 10L)
                val res = TunnelDiscovery.fetchV2TunnelPointer(
                    client = discClient,
                    discoveryUrl = setup.discoveryUrl,
                    gistId = setup.gistId,
                    slotId = bootSlotId,
                    aesKey = kDisc,
                    minSeq = 0L,
                    pinnedCustomHost = setup.pinnedCustomHost
                )
                discoveredRawFallback = res.rawFallbackUrl ?: discoveredRawFallback
                discoveredEtag = res.etag ?: discoveredEtag
                val ptr = res.pointer
                if (ptr != null) {
                    discoveredSeq = maxOf(discoveredSeq, ptr.seq)
                    if (!ptr.lanUrl.isNullOrBlank()) {
                        discoveredLanUrl = ptr.lanUrl
                        discoveredLanPin = ptr.lanSpkiSha256 ?: discoveredLanPin
                        candidates.putIfAbsent(ptr.lanUrl, (discoveredLanPin to false))
                    }
                    candidates.putIfAbsent(ptr.remoteUrl, (null to true))
                }
            }

            var triedBootstrap = false
            if (candidates.isEmpty()) {
                triedBootstrap = true
                fetchBootstrapCandidates()
            }

            var lastErr: Throwable? = null

            var phase = 0
            while (phase < 2) {
                val snapshot = candidates.entries.toList()
                for ((baseUrl, meta) in snapshot) {
                    val (lanPin, isRemote) = meta
                    onProgress(tr("Защищённый обмен ключами…", "Encrypted key exchange…"))
                    val enrollAttempt = runCatching {
                        performEnrollHandshakeOnEndpoint(
                            baseUrl = baseUrl,
                            lanPin = lanPin,
                            isRemote = isRemote,
                            setup = setup,
                            mk = mkCopy,
                            keyId = keyId,
                            kAuth = kAuth,
                            deviceName = deviceName,
                            onKeyAliasGenerated = { generatedKeyAlias = it },
                            discoveredRawFallback = discoveredRawFallback,
                            discoveredEtag = discoveredEtag,
                            discoveredSeq = discoveredSeq,
                            fallbackLanUrl = discoveredLanUrl,
                            fallbackLanPin = discoveredLanPin
                        )
                    }
                    if (enrollAttempt.isSuccess) {
                        return@withContext enrollAttempt
                    }
                    // Clean up orphaned Keystore key if this endpoint failed after generating one
                    generatedKeyAlias?.let {
                        E2eeCrypto.AndroidKeyStoreSigner.deleteKeyEntry(it)
                        generatedKeyAlias = null
                    }
                    lastErr = enrollAttempt.exceptionOrNull()
                    if (lastErr is CancellationException) throw lastErr
                    // Stop trying alternate URLs on explicit server policy rejections (403 locked / 409 cap / 429)
                    if (lastErr is EnrollmentTerminalException) {
                        return@withContext Result.failure(lastErr)
                    }
                }

                if (!triedBootstrap) {
                    triedBootstrap = true
                    val prevSize = candidates.size
                    fetchBootstrapCandidates()
                    if (candidates.size > prevSize) {
                        phase++
                        continue
                    }
                }
                break
            }

            Result.failure(
                lastErr ?: IOException("Не удалось найти ноутбук. Убедитесь, что мост запущен и есть интернет.")
            )
        } finally {
            E2eeCrypto.zeroize(mkCopy, kAuth, kDisc)
        }
    }

    private class EnrollmentTerminalException(message: String) : IOException(message)

    private suspend fun performEnrollHandshakeOnEndpoint(
        baseUrl: String,
        lanPin: String?,
        isRemote: Boolean,
        setup: SetupUriV2Payload,
        mk: ByteArray,
        keyId: String,
        kAuth: ByteArray,
        deviceName: String,
        onKeyAliasGenerated: (String) -> Unit,
        discoveredRawFallback: String?,
        discoveredEtag: String?,
        discoveredSeq: Long,
        fallbackLanUrl: String?,
        fallbackLanPin: String?
    ): BridgeConnectionConfig {
        require(SecuritySanitizer.isSafeBridgeUrl(baseUrl)) { "Небезопасный адрес сервера" }
        val tempCfg = BridgeConnectionConfig(lanUrl = if (!isRemote) baseUrl else null, lanSpkiSha256 = lanPin)
        val client = restClientForUrl(baseUrl, tempCfg, readTimeoutSec = 20L)

        val cPriv = E2eeCrypto.generateX25519PrivateKey()
        var dh: ByteArray? = null
        var enrollKeys: E2eeCrypto.EnrollKeys? = null

        try {
            val cPubB64 = E2eeCrypto.b64UrlEncode(E2eeCrypto.x25519PublicFromPrivate(cPriv))

            // Round 1: POST /api/auth/enroll/init
            // - Up to 2 fast retries (1200ms delay) on transient Cloudflare/proxy HTTP 502/503/504/530
            //   using a fresh clientNonce per attempt (prevents false 401 NONCE_REPLAY if edge dropped response).
            // - Independent 1 bounded clock-skew retry on 401 + Date header.
            var initResp: EnrollInitResponseDto? = null
            var winningClientNonce = ""
            var initTransientRetries = 0
            var initSkewRetried = false
            while (initResp == null) {
                val clientNonce = E2eeCrypto.b64UrlEncode(E2eeCrypto.randomBytes(16))
                val tsMs = currentAdjustedTimeMs()
                val initTag = E2eeCrypto.computeEnrollInitTag(kAuth, keyId, cPubB64, clientNonce, tsMs)
                val initBodyStr = WireJson.encodeToString(
                    EnrollInitRequestDto.serializer(),
                    EnrollInitRequestDto(
                        v = 2,
                        keyId = keyId,
                        cPub = cPubB64,
                        clientNonce = clientNonce,
                        ts = tsMs,
                        initTag = initTag
                    )
                )
                val initBodyBytes = E2eeCrypto.utf8(initBodyStr)
                val initReq = Request.Builder()
                    .url("${baseUrl.trimEnd('/')}/api/auth/enroll/init")
                    .header("X-Client-Version", BuildConfig.VERSION_NAME)
                    .header("X-Content-SHA256", E2eeCrypto.sha256Hex(initBodyBytes))
                    .post(initBodyBytes.toRequestBody(JSON_MEDIA_TYPE))
                    .build()

                var shouldDelayRetry = false
                client.newCall(initReq).execute().use { resp ->
                    val bodyStr = resp.body?.string().orEmpty()
                    if (resp.isSuccessful) {
                        winningClientNonce = clientNonce
                        initResp = WireJson.decodeFromString(EnrollInitResponseDto.serializer(), bodyStr)
                    } else if (resp.code == 401 && !initSkewRetried && applyClampedDateSkewFrom401(resp)) {
                        // Retry once with clamped clock offset
                        initSkewRetried = true
                    } else if (
                        isTransientEnrollHttpStatus(resp.code) &&
                        initTransientRetries < ENROLL_TRANSIENT_MAX_RETRIES
                    ) {
                        initTransientRetries++
                        shouldDelayRetry = true
                    } else {
                        throw mapEnrollmentHttpError(resp.code, bodyStr)
                    }
                }
                if (shouldDelayRetry) {
                    delay(ENROLL_TRANSIENT_RETRY_DELAY_MS)
                }
            }

            val r1 = initResp ?: throw IOException("Сервер не ответил на шаг инициализации")
            val sPubBytes = E2eeCrypto.b64UrlDecode(r1.sPub)
            dh = E2eeCrypto.x25519SharedSecret(cPriv, sPubBytes)

            val transcript = E2eeCrypto.buildEnrollTranscript(
                keyId = keyId,
                cPubB64Url = cPubB64,
                sPubB64Url = r1.sPub,
                clientNonceB64Url = winningClientNonce,
                serverNonceB64Url = r1.serverNonce
            )
            enrollKeys = E2eeCrypto.deriveEnrollKeys(dh, mk, transcript)

            // Mandatory mutual server verification BEFORE generating Keystore key or calling /finish!
            if (!E2eeCrypto.verifyServerProof(enrollKeys.kS2c, transcript, r1.serverProof)) {
                throw EnrollmentTerminalException("Подлинность ноутбука не подтверждена (serverProof mismatch).")
            }

            // Generate non-exportable hardware ECDSA P-256 keypair inside AndroidKeyStore
            val alias = "arl_dev_key_${UUID.randomUUID().toString().replace("-", "").take(16)}"
            val pubSpkiDer = E2eeCrypto.AndroidKeyStoreSigner.generateDeviceKeyPair(alias)
            onKeyAliasGenerated(alias)

            val plainReqJson = WireJson.encodeToString(
                EnrollFinishPlainRequestDto.serializer(),
                EnrollFinishPlainRequestDto(
                    deviceName = deviceName,
                    devicePubKey = E2eeCrypto.b64StdEncode(pubSpkiDer),
                    authScheme = E2eeCrypto.AUTH_SCHEME_V2
                )
            )
            val (reqIvB64u, reqCtB64u) = E2eeCrypto.encryptEnrollRequest(
                kWrap = enrollKeys.kWrap,
                challengeId = r1.challengeId,
                plaintextJson = plainReqJson
            )
            val clientProof = E2eeCrypto.computeClientProof(
                kC2s = enrollKeys.kC2s,
                transcript = transcript,
                ivB64Url = reqIvB64u,
                ctB64Url = reqCtB64u
            )

            // Round 2: POST /api/auth/enroll/finish (with up to 2 fast 1200ms retries on transient 502/503/504/530;
            // pairs with Bridge's 15s finish idempotency cache so edge-dropped 200 responses still succeed cleanly)
            val finishBodyStr = WireJson.encodeToString(
                EnrollFinishRequestDto.serializer(),
                EnrollFinishRequestDto(
                    challengeId = r1.challengeId,
                    iv = reqIvB64u,
                    ct = reqCtB64u,
                    clientProof = clientProof
                )
            )
            val finishBodyBytes = E2eeCrypto.utf8(finishBodyStr)
            val finishReq = Request.Builder()
                .url("${baseUrl.trimEnd('/')}/api/auth/enroll/finish")
                .header("X-Client-Version", BuildConfig.VERSION_NAME)
                .header("X-Content-SHA256", E2eeCrypto.sha256Hex(finishBodyBytes))
                .post(finishBodyBytes.toRequestBody(JSON_MEDIA_TYPE))
                .build()

            var encryptedResp: EnrollFinishEncryptedResponseDto? = null
            var finishTransientRetries = 0
            while (encryptedResp == null) {
                var shouldDelayRetry = false
                client.newCall(finishReq).execute().use { resp ->
                    val bodyStr = resp.body?.string().orEmpty()
                    if (resp.isSuccessful) {
                        encryptedResp = WireJson.decodeFromString(
                            EnrollFinishEncryptedResponseDto.serializer(),
                            bodyStr
                        )
                    } else if (
                        isTransientEnrollHttpStatus(resp.code) &&
                        finishTransientRetries < ENROLL_TRANSIENT_MAX_RETRIES
                    ) {
                        finishTransientRetries++
                        shouldDelayRetry = true
                    } else {
                        throw mapEnrollmentHttpError(resp.code, bodyStr)
                    }
                }
                if (shouldDelayRetry) {
                    delay(ENROLL_TRANSIENT_RETRY_DELAY_MS)
                }
            }
            val finalEncryptedResp = encryptedResp
                ?: throw IOException("Сервер не ответил на шаг завершения регистрации")

            val decryptedJson = E2eeCrypto.decryptEnrollResponse(
                kWrap = enrollKeys.kWrap,
                challengeId = r1.challengeId,
                ivB64Url = finalEncryptedResp.iv,
                ctB64Url = finalEncryptedResp.ct
            )
            val finishData = WireJson.decodeFromString(EnrollFinishPlainResponseDto.serializer(), decryptedJson)
            require(finishData.deviceId.isNotBlank() && finishData.serverIdPub.isNotBlank()) {
                "Неполный ответ сервера при регистрации устройства"
            }

            val finalLanUrl = finishData.lanUrl?.takeIf { SecuritySanitizer.isSafeBridgeUrl(it) } ?: fallbackLanUrl
            val finalLanPin = SecuritySanitizer.normalizeSpkiPin(finishData.lanSpkiSha256) ?: fallbackLanPin
            val finalRemoteUrl = if (isRemote) baseUrl else setup.remoteHint
            val finalDiscoveryUrl = finishData.discoveryUrl?.takeIf { it.isNotBlank() } ?: setup.discoveryUrl

            return BridgeConnectionConfig(
                lanUrl = finalLanUrl,
                remoteUrl = finalRemoteUrl,
                lanSpkiSha256 = finalLanPin,
                deviceId = finishData.deviceId,
                bearerToken = "",
                serverName = SecuritySanitizer.sanitizeSingleLine(
                    finishData.serverName.ifBlank { "Ноутбук" },
                    48
                ),
                preferRemote = isRemote || finalLanUrl.isNullOrBlank(),
                discoveryUrl = finalDiscoveryUrl,
                authScheme = E2eeCrypto.AUTH_SCHEME_V2,
                keyAlias = alias,
                deviceDiscKey = finishData.deviceDiscKey,
                serverIdPub = finishData.serverIdPub,
                pinnedCustomHost = setup.pinnedCustomHost,
                discoveryRawFallbackUrl = discoveredRawFallback,
                discoveryEtag = discoveredEtag,
                lastSeenDiscoverySeq = maxOf(discoveredSeq, finishData.discoverySeq)
            )
        } finally {
            cPriv.fill(0)
            dh?.fill(0)
            enrollKeys?.zeroize()
        }
    }

    private fun mapEnrollmentHttpError(code: Int, body: String): IOException {
        val lower = body.lowercase()
        return when {
            code == 403 && (lower.contains("enrollment_locked") || lower.contains("enrollment_disabled")) ->
                EnrollmentTerminalException(
                    tr(
                        "Подключение новых телефонов сейчас заблокировано. Откройте карточку на ноутбуке.",
                        "Connecting new phones is currently locked. Open the setup window on your PC."
                    )
                )
            code == 409 || lower.contains("max_devices") || lower.contains("device_limit") ->
                EnrollmentTerminalException(
                    tr(
                        "Достигнут лимит устройств на ноутбуке (3/3). Отвяжите старое устройство командой --revoke на ПК или войдите по паролю.",
                        "Device limit reached on PC (3/3). Revoke an old device on your PC (--revoke) or sign in with password."
                    )
                )
            code == 429 ->
                EnrollmentTerminalException("Слишком много попыток входа. Повторите через минуту.")
            code == 401 ->
                EnrollmentTerminalException("Ключ настройки не принят сервером. Откройте актуальную карточку на ноутбуке.")
            code == 403 ->
                EnrollmentTerminalException("Доступ отклонён ноутбуком (403). Откройте карточку подключения.")
            else ->
                IOException("Ошибка подключения HTTP $code")
        }
    }

    // =========================================================================
    // Legacy v1 Pairing & Authenticated HTTP REST API Helpers
    // =========================================================================

    suspend fun pair(
        baseUrl: String,
        lanSpkiSha256: String?,
        pairCode: String,
        deviceName: String
    ): Result<PairResponseDto> = withContext(Dispatchers.IO) {
        runCatching {
            require(SecuritySanitizer.isSafeBridgeUrl(baseUrl)) {
                "Небезопасный адрес сервера: используйте HTTPS"
            }
            val tempCfg = BridgeConnectionConfig(lanUrl = baseUrl, lanSpkiSha256 = lanSpkiSha256)
            val client = restClientForUrl(baseUrl, tempCfg, readTimeoutSec = PAIR_READ_TIMEOUT_SEC)
            val bodyJson = WireJson.encodeToString(
                PairRequestDto.serializer(),
                PairRequestDto(pairCode = pairCode, deviceName = deviceName)
            )
            val req = Request.Builder()
                .url("${baseUrl.trimEnd('/')}/api/pair")
                .header("X-Client-Version", BuildConfig.VERSION_NAME)
                .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
                .build()

            client.newCall(req).execute().use { resp ->
                val bodyStr = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    throw IOException(
                        when (resp.code) {
                            404 -> "Окно привязки на ноутбуке не запущено. Откройте карточку подключения (v2)."
                            401, 403 -> "Неверный или истёкший код привязки (${resp.code})."
                            else -> "Ошибка привязки HTTP ${resp.code}: ${bodyStr.take(120)}"
                        }
                    )
                }
                WireJson.decodeFromString(PairResponseDto.serializer(), bodyStr)
            }
        }
    }

    suspend fun fetchHealth(): Result<HealthResponseDto> = withContext(Dispatchers.IO) {
        runCatching {
            val (baseUrl, cfg) = requireActiveEndpoint()
            val (code, bodyStr) = executeAuthenticatedRest(baseUrl, cfg, "GET", "/api/health")
            if (code !in 200..299) throw IOException("Health HTTP $code")
            WireJson.decodeFromString(HealthResponseDto.serializer(), bodyStr)
        }
    }

    suspend fun fetchWorkspaces(): Result<WorkspacesResponseDto> = withContext(Dispatchers.IO) {
        runCatching {
            val (baseUrl, cfg) = requireActiveEndpoint()
            val (code, bodyStr) = executeAuthenticatedRest(baseUrl, cfg, "GET", "/api/workspaces")
            if (code !in 200..299) throw IOException("Workspaces HTTP $code")
            WireJson.decodeFromString(WorkspacesResponseDto.serializer(), bodyStr)
        }
    }

    suspend fun createWindow(
        cwd: String = "",
        title: String? = null,
        projectKey: String? = null
    ): Result<CreateWindowResponseDto> =
        withContext(Dispatchers.IO) {
            runCatching {
                val (baseUrl, cfg) = requireActiveEndpoint()
                val json = WireJson.encodeToString(
                    CreateWindowRequestDto.serializer(),
                    CreateWindowRequestDto(
                        cwd = cwd,
                        title = title,
                        projectKey = projectKey?.trim()?.takeIf { it.isNotEmpty() }
                    )
                )
                val (code, bodyStr) = executeAuthenticatedRest(
                    baseUrl = baseUrl,
                    cfg = cfg,
                    method = "POST",
                    path = "/api/windows",
                    bodyBytes = E2eeCrypto.utf8(json),
                    bodyContentType = JSON_MEDIA_TYPE
                )
                if (code !in 200..299) throw IOException("Create window HTTP $code: ${bodyStr.take(120)}")
                WireJson.decodeFromString(CreateWindowResponseDto.serializer(), bodyStr)
            }
        }

    suspend fun triggerDesktopReload(): Result<DesktopReloadResponseDto> =
        withContext(Dispatchers.IO) {
            runCatching {
                val (baseUrl, cfg) = requireActiveEndpoint()
                val (code, bodyStr) = executeAuthenticatedRest(
                    baseUrl = baseUrl,
                    cfg = cfg,
                    method = "POST",
                    path = "/api/desktop/reload",
                    bodyBytes = E2eeCrypto.utf8("{}"),
                    bodyContentType = JSON_MEDIA_TYPE,
                    readTimeoutSec = 20L
                )
                if (code !in 200..299) throw IOException("Reload HTTP $code: ${bodyStr.take(120)}")
                WireJson.decodeFromString(DesktopReloadResponseDto.serializer(), bodyStr)
            }
        }

    suspend fun uploadImageUri(context: Context, uri: Uri): Result<AttachmentUploadResponseDto> =
        withContext(Dispatchers.IO) {
            runCatching {
                val compressed = ImageCompressor.compress(context, uri)
                uploadCompressedImage(compressed).getOrThrow()
            }
        }

    /**
     * Uploads an already compressed screenshot to `POST /api/attachments` with pre-hashed
     * `X-Content-SHA256` bound into `ARL2` so Bridge verifies auth before reading byte 0 (#12 §3.3).
     */
    suspend fun uploadCompressedImage(image: CompressedImage): Result<AttachmentUploadResponseDto> =
        withContext(Dispatchers.IO) {
            runCatching {
                val (baseUrl, cfg) = requireActiveEndpoint()
                require(image.bytes.size <= ImageCompressor.MAX_UPLOAD_BYTES) {
                    "Изображение превышает лимит 5 МБ даже после сжатия"
                }

                val multipart = MultipartBody.Builder()
                    .setType(MultipartBody.FORM)
                    .addFormDataPart(
                        "file",
                        image.displayName.ifBlank { "screenshot.jpg" },
                        image.bytes.toRequestBody("image/jpeg".toMediaType())
                    )
                    .build()

                val sink = Buffer()
                multipart.writeTo(sink)
                val exactMultipartBytes = sink.readByteArray()

                val (code, bodyStr) = executeAuthenticatedRest(
                    baseUrl = baseUrl,
                    cfg = cfg,
                    method = "POST",
                    path = "/api/attachments",
                    bodyBytes = exactMultipartBytes,
                    bodyContentType = multipart.contentType()
                )
                if (code !in 200..299) throw IOException("Upload HTTP $code: ${bodyStr.take(120)}")
                WireJson.decodeFromString(AttachmentUploadResponseDto.serializer(), bodyStr)
            }
        }

    /**
     * Downloads raw validated image bytes from ARL2-authenticated `GET /api/attachments/:id`
     * with LAN/remote failover and bounded 401 clock-skew retry.
     */
    suspend fun downloadAttachment(attachmentId: String): Result<ByteArray> =
        withContext(Dispatchers.IO) {
            runCatching {
                val cleanId = attachmentId.trim().lowercase()
                require(ATTACHMENT_ID_REGEX.matches(cleanId)) { "Некорректный идентификатор вложения" }
                val (baseUrl, cfg) = requireActiveEndpoint()
                val primaryClean = baseUrl.trim().trimEnd('/')
                val altUrl = listOfNotNull(cfg.lanUrl, cfg.remoteUrl)
                    .map { it.trim().trimEnd('/') }
                    .firstOrNull { it.isNotBlank() && it != primaryClean && SecuritySanitizer.isSafeBridgeUrl(it) }
                val endpoints = if (altUrl != null) listOf(primaryClean, altUrl) else listOf(primaryClean)

                var lastErr: IOException? = null
                for ((epIdx, epBase) in endpoints.withIndex()) {
                    try {
                        val bytes = downloadAttachmentFromSingleEndpoint(epBase, cfg, cleanId)
                        if (epIdx > 0) {
                            activeBaseUrl = epBase
                        }
                        return@runCatching bytes
                    } catch (err: IOException) {
                        lastErr = err
                        val msg = err.message.orEmpty()
                        val terminal = msg.contains("отозван", ignoreCase = true) ||
                            msg.contains("синхронизацию времени", ignoreCase = true) ||
                            msg.contains("HTTP 404", ignoreCase = true)
                        if (terminal || epIdx == endpoints.lastIndex) {
                            throw err
                        }
                    }
                }
                throw lastErr ?: IOException("Не удалось загрузить фото с ноутбука")
            }
        }

    private fun downloadAttachmentFromSingleEndpoint(
        baseUrl: String,
        cfg: BridgeConnectionConfig,
        attachmentId: String
    ): ByteArray {
        val fullUrl = "${baseUrl.trimEnd('/')}/api/attachments/$attachmentId"
        val isLanTarget = !cfg.lanUrl.isNullOrBlank() && baseUrl.trimEnd('/') == cfg.lanUrl.trimEnd('/')
        val client = restClientForUrl(baseUrl, cfg, readTimeoutSec = 25L).let { base ->
            if (isLanTarget) base.newBuilder().connectTimeout(LAN_RACE_CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS).build()
            else base
        }

        for (attempt in 0..1) {
            val (req, _) = buildSignedRequest(method = "GET", fullHttpUrl = fullUrl, cfg = cfg)
            val bytes: ByteArray? = client.newCall(req).execute().use { resp ->
                val authErr = resp.header("X-ARL-Auth-Error")?.trim()?.lowercase()
                if (cfg.isV2 && resp.code == 401 && attempt == 0) {
                    val transientSkew = authErr == null ||
                        authErr == "epoch_reset" ||
                        authErr == "timestamp_skew" ||
                        authErr == "nonce_replay"
                    val withinClamp = applyClampedDateSkewFrom401(resp)
                    if (!withinClamp) {
                        throw IOException("Проверьте синхронизацию времени на телефоне и ноутбуке")
                    }
                    if (transientSkew) return@use null
                }
                if (cfg.isV2 && resp.code == 403 && authErr == "revoked") {
                    shouldStayConnected = false
                    _connectionState.value = _connectionState.value.copy(
                        phase = ConnectionPhase.DISCONNECTED,
                        lastError = "Доступ устройства отозван на ноутбуке. Выполните привязку заново."
                    )
                    throw IOException("Доступ устройства отозван на ноутбуке")
                }
                if (!resp.isSuccessful) {
                    throw IOException("Attachment HTTP ${resp.code}")
                }
                val ct = resp.header("Content-Type")?.trim()?.lowercase().orEmpty()
                if (!ct.startsWith("image/")) {
                    throw IOException("Неожиданный тип файла вложения")
                }
                val body = resp.body ?: throw IOException("Пустой ответ при загрузке фото")
                val out = java.io.ByteArrayOutputStream()
                body.byteStream().use { input ->
                    val buf = ByteArray(16_384)
                    var total = 0
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > ImageCompressor.MAX_UPLOAD_BYTES) {
                            throw IOException("Размер фото превышает лимит 5 МБ")
                        }
                        out.write(buf, 0, n)
                    }
                }
                out.toByteArray()
            }
            if (bytes != null) return bytes
        }
        throw IOException("Не удалось загрузить фото после повторной подписи")
    }

    /**
     * Fetches a read-only Artifact Preview payload (`GET /api/artifacts/:id`) over ARL2-authenticated
     * HTTPS with LAN/remote failover, bounded 401 clock-skew retry, and strict 8 MiB streaming cap.
     */
    suspend fun fetchArtifactPreview(artifactId: String): Result<ArtifactPreviewDto> =
        withContext(Dispatchers.IO) {
            runCatching {
                val cleanId = artifactId.trim().lowercase()
                require(ARTIFACT_ID_REGEX.matches(cleanId)) {
                    "Некорректный идентификатор файла предпросмотра"
                }
                val (baseUrl, cfg) = requireActiveEndpoint()
                val primaryClean = baseUrl.trim().trimEnd('/')
                val altUrl = listOfNotNull(cfg.lanUrl, cfg.remoteUrl)
                    .map { it.trim().trimEnd('/') }
                    .firstOrNull { it.isNotBlank() && it != primaryClean && SecuritySanitizer.isSafeBridgeUrl(it) }
                val endpoints = if (altUrl != null) listOf(primaryClean, altUrl) else listOf(primaryClean)

                var lastErr: IOException? = null
                for ((epIdx, epBase) in endpoints.withIndex()) {
                    try {
                        val dto = fetchArtifactPreviewFromSingleEndpoint(epBase, cfg, cleanId)
                        if (epIdx > 0) {
                            activeBaseUrl = epBase
                        }
                        return@runCatching dto
                    } catch (err: IOException) {
                        lastErr = err
                        val msg = err.message.orEmpty()
                        val terminal = msg.contains("отозван", ignoreCase = true) ||
                            msg.contains("синхронизацию времени", ignoreCase = true) ||
                            msg.contains("не найден", ignoreCase = true) ||
                            msg.contains("слишком большой", ignoreCase = true) ||
                            msg.contains("превышает лимит", ignoreCase = true) ||
                            msg.contains("Неподдерживаемый формат", ignoreCase = true) ||
                            msg.contains("Некорректный запрос", ignoreCase = true)
                        if (terminal || epIdx == endpoints.lastIndex) {
                            throw err
                        }
                    }
                }
                throw lastErr ?: IOException("Не удалось загрузить файл предпросмотра с ноутбука")
            }
        }

    private fun fetchArtifactPreviewFromSingleEndpoint(
        baseUrl: String,
        cfg: BridgeConnectionConfig,
        artifactId: String
    ): ArtifactPreviewDto {
        val fullUrl = "${baseUrl.trimEnd('/')}/api/artifacts/$artifactId"
        val isLanTarget = !cfg.lanUrl.isNullOrBlank() && baseUrl.trimEnd('/') == cfg.lanUrl.trimEnd('/')
        val client = restClientForUrl(baseUrl, cfg, readTimeoutSec = 25L).let { base ->
            if (isLanTarget) base.newBuilder().connectTimeout(LAN_RACE_CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS).build()
            else base
        }

        for (attempt in 0..1) {
            val (req, _) = buildSignedRequest(method = "GET", fullHttpUrl = fullUrl, cfg = cfg)
            val dto: ArtifactPreviewDto? = client.newCall(req).execute().use { resp ->
                val authErr = resp.header("X-ARL-Auth-Error")?.trim()?.lowercase()
                if (cfg.isV2 && resp.code == 401 && attempt == 0) {
                    val transientSkew = authErr == null ||
                        authErr == "epoch_reset" ||
                        authErr == "timestamp_skew" ||
                        authErr == "nonce_replay"
                    val withinClamp = applyClampedDateSkewFrom401(resp)
                    if (!withinClamp) {
                        throw IOException("Проверьте синхронизацию времени на телефоне и ноутбуке")
                    }
                    if (transientSkew) return@use null
                }
                if (cfg.isV2 && resp.code == 403 && authErr == "revoked") {
                    shouldStayConnected = false
                    _connectionState.value = _connectionState.value.copy(
                        phase = ConnectionPhase.DISCONNECTED,
                        lastError = "Доступ устройства отозван на ноутбуке. Выполните привязку заново."
                    )
                    throw IOException("Доступ устройства отозван на ноутбуке")
                }
                if (!resp.isSuccessful) {
                    throw IOException(mapArtifactHttpError(resp.code))
                }
                val body = resp.body ?: throw IOException("Пустой ответ при загрузке предпросмотра")
                val rawBytes = body.byteStream().use { input ->
                    readBoundedStreamBytes(
                        input = input,
                        maxBytes = MAX_ARTIFACT_RESPONSE_BYTES,
                        limitErrorMsg = "Ответ предпросмотра превышает лимит 8 МБ"
                    )
                }
                val decoded = WireJson.decodeFromString(
                    ArtifactPreviewDto.serializer(),
                    String(rawBytes, StandardCharsets.UTF_8)
                )
                val respId = decoded.artifactId.trim().lowercase()
                if (respId.isNotEmpty() && respId != artifactId) {
                    throw IOException("Идентификатор файла предпросмотра не совпал с запрошенным")
                }
                decoded.copy(artifactId = artifactId)
            }
            if (dto != null) return dto
        }
        throw IOException("Не удалось загрузить файл предпросмотра после повторной подписи")
    }

    // =========================================================================
    // v3 Zero-QR Locator Probe & 2-RTT Authenticated Password Login (#48)
    // =========================================================================

    data class V3LocatorProbeResult(
        val remoteUrl: String,
        val seq: Long,
        val etag: String?,
        val rawFallbackUrl: String?
    )

    suspend fun probeV3Locator(bundle: DiscoveryBundleV3Dto): Result<V3LocatorProbeResult> =
        withContext(Dispatchers.IO) {
            runCatching {
                val now = System.currentTimeMillis()
                val discClient = restClientForUrl(bundle.discoveryUrl, null, readTimeoutSec = 10L)
                val res = TunnelDiscovery.fetchV3LocatorPointer(
                    client = discClient,
                    bundle = bundle,
                    minSeq = 0L,
                    apiBlockedUntilEpochSec = githubApiBlockedUntilEpochSec.get()
                )
                if (
                    res.httpStatus == 403 ||
                    res.httpStatus == 429 ||
                    (res.rateLimitRemaining != null && res.rateLimitRemaining <= 5)
                ) {
                    val resetEpoch = res.rateLimitResetEpochSec ?: ((now / 1000L) + 300L)
                    githubApiBlockedUntilEpochSec.set(resetEpoch)
                }
                val ptr = res.pointer
                    ?: throw LoginV3Exception.LaptopUnreachable(
                        detail = tr(
                            "Не удалось найти адрес ПК. Проверьте интернет и повторите.",
                            "Could not locate your PC. Check your internet and retry."
                        ),
                        isRussian = isRu
                    )
                V3LocatorProbeResult(
                    remoteUrl = ptr.remoteUrl,
                    seq = ptr.seq,
                    etag = res.etag,
                    rawFallbackUrl = res.rawFallbackUrl ?: bundle.coldStartRawFallbackUrl
                )
            }
        }

    /**
     * 2-RTT Zero-QR Server-Pinned E2EE Password Login (`auth_v3`, #48 §3):
     * 1. Verifies `serverSig` against pinned `bundle.serverIdPub` BEFORE running PBKDF2 (`QA-V3-01`).
     * 2. Runs `PBKDF2WithHmacSHA256` strictly on `Dispatchers.Default` (`QA-V3-02`), capping `[300_000, 1_500_000]`.
     * 3. Uses hybrid `K_resp_wrap = HKDF(DH || pwdKey, ...)` (`RT-V3-02`) and zeroizes all secrets in `finally`.
     */
    suspend fun loginV3(
        bundle: DiscoveryBundleV3Dto,
        passwordChars: CharArray,
        deviceName: String,
        replaceOldestIfFull: Boolean = false,
        cachedRemoteUrl: String? = null,
        cachedSeq: Long = 0L,
        onProgress: (String) -> Unit = {}
    ): Result<BridgeConnectionConfig> = withContext(Dispatchers.IO) {
        val pwdCopy = passwordChars.copyOf()
        val kLocRaw = runCatching { E2eeCrypto.b64UrlDecode(bundle.kLoc) }.getOrNull()
        val serverIdPubDer = runCatching { E2eeCrypto.b64StdDecode(bundle.serverIdPub) }.getOrNull()

        if (kLocRaw == null || kLocRaw.size != 32 || serverIdPubDer == null || serverIdPubDer.size < 64) {
            pwdCopy.fill('\u0000')
            kLocRaw?.fill(0)
            return@withContext Result.failure(LoginV3Exception.AppGateRejected(isRu))
        }

        val cleanGist = bundle.gistId.trim().lowercase()
        val kGate = E2eeCrypto.deriveV3GateKey(kLocRaw, cleanGist)
        val cPriv = E2eeCrypto.generateX25519PrivateKey()
        var dh: ByteArray? = null
        var pwdKey: ByteArray? = null
        var kReqWrap: ByteArray? = null
        var kRespWrap: ByteArray? = null
        var generatedKeyAlias: String? = null

        try {
            var activeUrl = cachedRemoteUrl?.trim()?.trimEnd('/')
                ?.takeIf { SecuritySanitizer.isSafeDiscoveryRemoteUrl(it) }
            var discoveredSeq = cachedSeq
            var discoveredEtag: String? = null
            var discoveredRawFallback: String? = bundle.coldStartRawFallbackUrl

            if (activeUrl == null) {
                onProgress(tr("Поиск ПК…", "Finding your PC…"))
                val probe = probeV3Locator(bundle).getOrThrow()
                activeUrl = probe.remoteUrl
                discoveredSeq = maxOf(discoveredSeq, probe.seq)
                discoveredEtag = probe.etag
                discoveredRawFallback = probe.rawFallbackUrl ?: discoveredRawFallback
            }

            val cPubB64 = E2eeCrypto.b64UrlEncode(E2eeCrypto.x25519PublicFromPrivate(cPriv))
            val clientNonce = E2eeCrypto.b64UrlEncode(E2eeCrypto.randomBytes(16))

            // RTT 1: POST /api/auth/login/init (with 1 Gist-refresh retry on 530/502/network + 1 clock-skew retry on 401)
            onProgress(tr("Проверка подписи ПК и вход E2EE…", "Verifying PC signature & E2EE sign-in…"))
            var initResp: LoginV3InitResponseDto? = null
            var loginTsOffsetMs = 0L
            var refreshedLocator = cachedRemoteUrl == null
            var retriedSkew = false

            var attempt = 0
            while (attempt < 3 && initResp == null) {
                attempt++
                val targetUrl = activeUrl ?: throw LoginV3Exception.LaptopUnreachable(isRussian = isRu)
                val client = restClientForUrl(targetUrl, null, readTimeoutSec = 15L)
                val tsMs = System.currentTimeMillis() + loginTsOffsetMs
                val appGate = E2eeCrypto.computeLoginV3AppGate(kGate, cPubB64, clientNonce, tsMs)
                val initBodyStr = WireJson.encodeToString(
                    LoginV3InitRequestDto.serializer(),
                    LoginV3InitRequestDto(
                        v = 3,
                        cPub = cPubB64,
                        clientNonce = clientNonce,
                        ts = tsMs,
                        appGate = appGate
                    )
                )
                val initBodyBytes = E2eeCrypto.utf8(initBodyStr)
                val initReq = Request.Builder()
                    .url("${targetUrl.trimEnd('/')}/api/auth/login/init")
                    .header("X-Client-Version", BuildConfig.VERSION_NAME)
                    .header("X-Content-SHA256", E2eeCrypto.sha256Hex(initBodyBytes))
                    .post(initBodyBytes.toRequestBody(JSON_MEDIA_TYPE))
                    .build()

                val stepResult: Triple<Int, String, Pair<Long?, String?>>? = try {
                    client.newCall(initReq).execute().use { resp ->
                        val bodyStr = resp.body?.string().orEmpty()
                        val serverDateMs = resp.headers.getDate("Date")?.time
                        val authErr = resp.header("X-ARL-Auth-Error")?.trim()
                        Triple(resp.code, bodyStr, serverDateMs to authErr)
                    }
                } catch (_: IOException) {
                    null
                }

                if (stepResult == null || stepResult.first in listOf(502, 504, 530)) {
                    if (!refreshedLocator) {
                        refreshedLocator = true
                        onProgress(tr("Обновляем адрес ПК…", "Refreshing PC address…"))
                        val probe = probeV3Locator(bundle).getOrNull()
                        if (probe != null && probe.remoteUrl != activeUrl) {
                            activeUrl = probe.remoteUrl
                            discoveredSeq = maxOf(discoveredSeq, probe.seq)
                            discoveredEtag = probe.etag
                            discoveredRawFallback = probe.rawFallbackUrl ?: discoveredRawFallback
                            continue
                        }
                    }
                    throw LoginV3Exception.LaptopUnreachable(isRussian = isRu)
                }

                val (code, bodyStr, meta) = stepResult
                val (serverDateMs, authErr) = meta
                val isSkewError = authErr.equals("timestamp_skew", ignoreCase = true) ||
                    bodyStr.contains("TIMESTAMP_SKEW", ignoreCase = true)
                if (code == 200) {
                    initResp = WireJson.decodeFromString(LoginV3InitResponseDto.serializer(), bodyStr)
                } else if (code == 401 && !retriedSkew && serverDateMs != null && isSkewError) {
                    retriedSkew = true
                    val rawOffset = serverDateMs - System.currentTimeMillis()
                    loginTsOffsetMs = rawOffset.coerceIn(-86_400_000L, 86_400_000L)
                    continue
                } else {
                    throw mapLoginV3HttpError(code, bodyStr, isInitRoute = true)
                }
            }

            val r1 = initResp ?: throw LoginV3Exception.LaptopUnreachable(isRussian = isRu)

            // STRICT ORDER (#48 §3): Verify serverSig against pinned serverIdPub BEFORE running PBKDF2!
            val loginTranscript = E2eeCrypto.buildLoginV3Transcript(
                challengeId = r1.challengeId,
                cPubB64Url = cPubB64,
                sPubB64Url = r1.sPub,
                clientNonceB64Url = clientNonce,
                serverNonceB64Url = r1.serverNonce,
                kdfSaltB64Url = r1.kdfSalt,
                kdfIter = r1.kdfIter
            )
            if (!E2eeCrypto.verifyLoginV3ServerSig(serverIdPubDer, loginTranscript, r1.serverSig)) {
                throw LoginV3Exception.ServerSignatureMismatch(isRu)
            }

            // Validate KDF bounds BEFORE running PBKDF2 (anti-DoS cap)
            require(r1.kdfIter in E2eeCrypto.LOGIN_V3_MIN_KDF_ITER..E2eeCrypto.LOGIN_V3_MAX_KDF_ITER) {
                tr("Недопустимые параметры шифрования сервера", "Invalid server encryption parameters")
            }
            val kdfSaltBytes = E2eeCrypto.b64UrlDecode(r1.kdfSalt)
            require(kdfSaltBytes.size in 16..64) { tr("Недопустимая соль KDF сервера", "Invalid server KDF salt") }

            dh = E2eeCrypto.x25519SharedSecret(cPriv, E2eeCrypto.b64UrlDecode(r1.sPub))

            // QA-V3-02: Compute PBKDF2WithHmacSHA256 strictly on Dispatchers.Default
            onProgress(tr("Защищённый вход E2EE…", "Encrypted E2EE sign-in…"))
            pwdKey = withContext(Dispatchers.Default) {
                E2eeCrypto.derivePbkdf2Sha256(pwdCopy, kdfSaltBytes, r1.kdfIter, 32)
            }
            pwdCopy.fill('\u0000')

            kReqWrap = E2eeCrypto.deriveLoginV3ReqWrapKey(dh, loginTranscript)
            val pwdProof = E2eeCrypto.computeLoginV3PwdProof(pwdKey, loginTranscript, dh)
            kRespWrap = E2eeCrypto.deriveLoginV3RespWrapKey(dh, pwdKey, loginTranscript)

            // Generate hardware ECDSA P-256 device keypair (background-usable per RT-V3-04)
            val alias = "arl_dev_key_${UUID.randomUUID().toString().replace("-", "").take(16)}"
            val pubSpkiDer = E2eeCrypto.AndroidKeyStoreSigner.generateDeviceKeyPair(alias)
            generatedKeyAlias = alias

            val plainReqJson = WireJson.encodeToString(
                LoginV3FinishPlainRequestDto.serializer(),
                LoginV3FinishPlainRequestDto(
                    pwdProof = pwdProof,
                    deviceName = deviceName,
                    devicePubKey = E2eeCrypto.b64StdEncode(pubSpkiDer),
                    authScheme = E2eeCrypto.AUTH_SCHEME_V2,
                    replaceOldestIfFull = replaceOldestIfFull
                )
            )
            val (reqIvB64u, reqCtB64u) = E2eeCrypto.encryptLoginV3Request(
                kReqWrap = kReqWrap,
                challengeId = r1.challengeId,
                plaintextJson = plainReqJson
            )

            // RTT 2: POST /api/auth/login/finish
            val finishBodyStr = WireJson.encodeToString(
                LoginV3FinishRequestDto.serializer(),
                LoginV3FinishRequestDto(
                    challengeId = r1.challengeId,
                    iv = reqIvB64u,
                    ct = reqCtB64u
                )
            )
            val finishBodyBytes = E2eeCrypto.utf8(finishBodyStr)
            val targetUrl = activeUrl ?: throw LoginV3Exception.LaptopUnreachable(isRussian = isRu)
            val finishClient = restClientForUrl(targetUrl, null, readTimeoutSec = 20L)
            val finishReq = Request.Builder()
                .url("${targetUrl.trimEnd('/')}/api/auth/login/finish")
                .header("X-Client-Version", BuildConfig.VERSION_NAME)
                .header("X-Content-SHA256", E2eeCrypto.sha256Hex(finishBodyBytes))
                .post(finishBodyBytes.toRequestBody(JSON_MEDIA_TYPE))
                .build()

            val encryptedResp = finishClient.newCall(finishReq).execute().use { resp ->
                val bodyStr = resp.body?.string().orEmpty()
                if (!resp.isSuccessful) {
                    throw mapLoginV3HttpError(resp.code, bodyStr, isInitRoute = false)
                }
                WireJson.decodeFromString(LoginV3FinishEncryptedResponseDto.serializer(), bodyStr)
            }

            val decryptedJson = E2eeCrypto.decryptLoginV3Response(
                kRespWrap = kRespWrap,
                challengeId = r1.challengeId,
                ivB64Url = encryptedResp.iv,
                ctB64Url = encryptedResp.ct
            )
            val finishData = WireJson.decodeFromString(EnrollFinishPlainResponseDto.serializer(), decryptedJson)
            require(finishData.deviceId.isNotBlank() && finishData.serverIdPub.isNotBlank()) {
                "Неполный ответ сервера при входе"
            }

            // Pinning invariant: serverIdPub in decrypted payload MUST match pinned bundle key
            if (finishData.serverIdPub.trim() != bundle.serverIdPub.trim()) {
                throw LoginV3Exception.ServerSignatureMismatch(isRu)
            }

            val finalLanUrl = finishData.lanUrl?.takeIf { SecuritySanitizer.isSafeBridgeUrl(it) }
            val finalLanPin = SecuritySanitizer.normalizeSpkiPin(finishData.lanSpkiSha256)
            val finalDiscoveryUrl = finishData.discoveryUrl?.takeIf { it.isNotBlank() } ?: bundle.discoveryUrl

            // Success — keep hardware key alias
            val confirmedAlias = alias
            generatedKeyAlias = null

            Result.success(
                BridgeConnectionConfig(
                    lanUrl = finalLanUrl,
                    remoteUrl = targetUrl,
                    lanSpkiSha256 = finalLanPin,
                    deviceId = finishData.deviceId,
                    bearerToken = "",
                    serverName = SecuritySanitizer.sanitizeSingleLine(
                        finishData.serverName.ifBlank { "Ноутбук" },
                        48
                    ),
                    preferRemote = true,
                    discoveryUrl = finalDiscoveryUrl,
                    authScheme = E2eeCrypto.AUTH_SCHEME_V2,
                    keyAlias = confirmedAlias,
                    deviceDiscKey = finishData.deviceDiscKey,
                    serverIdPub = bundle.serverIdPub,
                    pinnedCustomHost = null,
                    discoveryRawFallbackUrl = discoveredRawFallback,
                    discoveryEtag = discoveredEtag,
                    lastSeenDiscoverySeq = maxOf(discoveredSeq, finishData.discoverySeq)
                )
            )
        } catch (err: Throwable) {
            generatedKeyAlias?.let { E2eeCrypto.AndroidKeyStoreSigner.deleteKeyEntry(it) }
            Result.failure(
                if (err is LoginV3Exception) err
                else if (err is IOException) LoginV3Exception.LaptopUnreachable(isRussian = isRu)
                else err
            )
        } finally {
            pwdCopy.fill('\u0000')
            E2eeCrypto.zeroize(kLocRaw, kGate, cPriv, dh, pwdKey, kReqWrap, kRespWrap)
        }
    }

    private fun mapLoginV3HttpError(code: Int, body: String, isInitRoute: Boolean): LoginV3Exception {
        if (code == 404 && isInitRoute && body.isBlank()) {
            return LoginV3Exception.AppGateRejected(isRu)
        }
        val parsed = runCatching { WireJson.decodeFromString(LoginV3ErrorDto.serializer(), body) }.getOrNull()
        val errCode = parsed?.code?.uppercase().orEmpty()
        return when {
            code == 503 && errCode == "PASSWORD_NOT_CONFIGURED" -> LoginV3Exception.PasswordNotConfigured(isRu)
            code == 401 && errCode == "INVALID_PASSWORD" -> LoginV3Exception.InvalidPassword(parsed?.attemptsRemaining, isRu)
            code == 429 || errCode == "RATE_LIMITED" ->
                LoginV3Exception.RateLimited(parsed?.retryAfterSec ?: 30, parsed?.unlockAt, isRu)
            code == 403 && errCode == "PASSWORD_LOGIN_LOCKED" ->
                LoginV3Exception.Locked(parsed?.retryAfterSec ?: 86_400, parsed?.unlockAt, isRu)
            code == 403 && errCode == "DEVICE_LIMIT" ->
                LoginV3Exception.DeviceLimit(parsed?.maxDevices ?: 3, parsed?.oldestDeviceName.orEmpty(), isRu)
            code in listOf(502, 503, 504, 530) -> LoginV3Exception.LaptopUnreachable(isRussian = isRu)
            else -> LoginV3Exception.LaptopUnreachable(
                detail = parsed?.message?.takeIf { it.isNotBlank() } ?: tr("Ошибка входа (HTTP $code)", "Sign-in error (HTTP $code)"),
                isRussian = isRu
            )
        }
    }

    // =========================================================================
    // ARL2-Authenticated In-App Self-Updater & Lock Reset (#48 §4)
    // =========================================================================

    suspend fun fetchAppUpdateInfo(): Result<AppUpdateInfoDto> = withContext(Dispatchers.IO) {
        runCatching {
            val (baseUrl, cfg) = requireActiveEndpoint()
            val (code, bodyStr) = executeAuthenticatedRest(baseUrl, cfg, "GET", "/api/app/update-info")
            if (code !in 200..299) throw IOException("Update info HTTP $code")
            WireJson.decodeFromString(AppUpdateInfoDto.serializer(), bodyStr)
        }
    }

    suspend fun fetchPublicGitHubApkRelease(): Result<PublicGitHubApkRelease> = withContext(Dispatchers.IO) {
        runCatching {
            val client = remoteClient.newBuilder()
                .connectTimeout(8L, TimeUnit.SECONDS)
                .readTimeout(12L, TimeUnit.SECONDS)
                .build()
            val req = Request.Builder()
                .url(PUBLIC_GITHUB_RELEASES_API_URL)
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", "AntigravityRemoteLiteAndroid")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) {
                    throw IOException("GitHub Releases HTTP ${resp.code}")
                }
                val raw = resp.body?.string().orEmpty()
                parsePublicGitHubReleaseApk(raw)
                    ?: throw IOException("Public APK asset not found in latest release")
            }
        }
    }

    suspend fun downloadPublicGitHubApk(
        downloadUrl: String,
        targetFile: File,
        expectedSha256: String
    ): Result<File> = withContext(Dispatchers.IO) {
        runCatching {
            val expectedNorm = normalizeRequiredApkSha256(expectedSha256)
                ?: throw IOException("Missing valid SHA-256 digest for release APK")
            if (!downloadUrl.startsWith(ALLOWED_PUBLIC_GITHUB_DOWNLOAD_PREFIX)) {
                throw IOException("Rejected untrusted APK download URL")
            }
            val dlClient = remoteClient.newBuilder()
                .connectTimeout(12L, TimeUnit.SECONDS)
                .readTimeout(90L, TimeUnit.SECONDS)
                .followRedirects(true)
                .followSslRedirects(true)
                .build()
            targetFile.parentFile?.mkdirs()
            val tmpFile = File(targetFile.parentFile, "${targetFile.name}.part")
            try {
                val req = Request.Builder()
                    .url(downloadUrl)
                    .header("User-Agent", "AntigravityRemoteLiteAndroid")
                    .get()
                    .build()
                dlClient.newCall(req).execute().use { resp ->
                    if (!resp.isSuccessful) {
                        throw IOException("HTTP ${resp.code}")
                    }
                    val body = resp.body ?: throw IOException("Empty APK response")
                    val digest = MessageDigest.getInstance("SHA-256")
                    body.byteStream().use { input ->
                        FileOutputStream(tmpFile).use { output ->
                            val buf = ByteArray(16_384)
                            var totalBytes = 0L
                            while (true) {
                                val read = input.read(buf)
                                if (read <= 0) break
                                totalBytes += read
                                if (totalBytes > MAX_APK_UPDATE_BYTES) {
                                    throw IOException("APK update exceeds 50 MB limit")
                                }
                                digest.update(buf, 0, read)
                                output.write(buf, 0, read)
                            }
                        }
                    }
                    val actualSha = E2eeCrypto.toLowerHex(digest.digest())
                    if (actualSha != expectedNorm) {
                        tmpFile.delete()
                        throw IOException("APK SHA-256 checksum mismatch")
                    }
                    if (targetFile.exists()) targetFile.delete()
                    if (!tmpFile.renameTo(targetFile)) {
                        tmpFile.copyTo(targetFile, overwrite = true)
                        tmpFile.delete()
                    }
                }
                targetFile
            } catch (err: Throwable) {
                runCatching { tmpFile.delete() }
                throw err
            }
        }
    }

    suspend fun downloadAppUpdateApk(targetFile: File, expectedSha256: String?): Result<File> =
        withContext(Dispatchers.IO) {
            runCatching {
                // RT-V4-04: Fail closed before hitting the network if a valid 64-hex SHA-256 digest is absent
                val expectedNorm = normalizeRequiredApkSha256(expectedSha256)
                    ?: throw IOException("Отсутствует корректная контрольная сумма SHA-256 обновления — загрузка отменена")

                val (baseUrl, cfg) = requireActiveEndpoint()
                val fullUrl = "${baseUrl.trimEnd('/')}/api/app/update-apk"
                val client = restClientForUrl(baseUrl, cfg, readTimeoutSec = 90L)
                targetFile.parentFile?.mkdirs()
                val tmpFile = File(targetFile.parentFile, "${targetFile.name}.part")

                try {
                    for (attempt in 0..1) {
                        val (req, _) = buildSignedRequest("GET", fullUrl, cfg)
                        val downloaded: Boolean = client.newCall(req).execute().use { resp ->
                            val authErr = resp.header("X-ARL-Auth-Error")?.trim()?.lowercase()
                            if (cfg.isV2 && resp.code == 401 && attempt == 0) {
                                val withinClamp = applyClampedDateSkewFrom401(resp)
                                if (!withinClamp) {
                                    throw IOException("Проверьте синхронизацию времени на телефоне и ноутбуке")
                                }
                                if (authErr == null || authErr == "epoch_reset" || authErr == "timestamp_skew" || authErr == "nonce_replay") {
                                    return@use false
                                }
                            }
                            if (!resp.isSuccessful) {
                                throw IOException("Не удалось скачать обновление (HTTP ${resp.code})")
                            }
                            val rawHeaderSha = resp.header("X-APK-SHA256")?.trim()
                            val headerSha = if (!rawHeaderSha.isNullOrEmpty()) {
                                normalizeRequiredApkSha256(rawHeaderSha)
                                    ?: throw IOException("Некорректный заголовок контрольной суммы APK — загрузка отменена")
                            } else {
                                null
                            }
                            if (headerSha != null && headerSha != expectedNorm) {
                                throw IOException("Контрольная сумма APK не совпала с ожидаемой — загрузка отменена")
                            }
                            val body = resp.body ?: throw IOException("Пустой ответ при загрузке APK")
                            val digest = MessageDigest.getInstance("SHA-256")
                            body.byteStream().use { input ->
                                FileOutputStream(tmpFile).use { output ->
                                    val buf = ByteArray(16_384)
                                    var totalBytes = 0L
                                    while (true) {
                                        val read = input.read(buf)
                                        if (read <= 0) break
                                        totalBytes += read
                                        if (totalBytes > MAX_APK_UPDATE_BYTES) {
                                            throw IOException("Размер файла обновления превышает лимит 50 МБ")
                                        }
                                        digest.update(buf, 0, read)
                                        output.write(buf, 0, read)
                                    }
                                }
                            }
                            val actualSha = E2eeCrypto.toLowerHex(digest.digest())
                            if (actualSha != expectedNorm) {
                                tmpFile.delete()
                                throw IOException("Контрольная сумма APK не совпала с ожидаемой — загрузка отменена")
                            }
                            if (headerSha != null && actualSha != headerSha) {
                                tmpFile.delete()
                                throw IOException("Контрольная сумма APK не совпала — загрузка отменена")
                            }
                            if (targetFile.exists()) targetFile.delete()
                            if (!tmpFile.renameTo(targetFile)) {
                                tmpFile.copyTo(targetFile, overwrite = true)
                                tmpFile.delete()
                            }
                            true
                        }
                        if (downloaded) return@runCatching targetFile
                    }
                    throw IOException("Не удалось загрузить обновление после повторной подписи")
                } catch (err: Throwable) {
                    runCatching { tmpFile.delete() }
                    throw err
                }
            }
        }

    suspend fun unlockPasswordLoginOnLaptop(): Result<Boolean> = withContext(Dispatchers.IO) {
        runCatching {
            val (baseUrl, cfg) = requireActiveEndpoint()
            val (code, _) = executeAuthenticatedRest(
                baseUrl = baseUrl,
                cfg = cfg,
                method = "POST",
                path = "/api/auth/unlock-password-login",
                bodyBytes = E2eeCrypto.utf8("{}"),
                bodyContentType = JSON_MEDIA_TYPE
            )
            code in 200..299
        }
    }

    private fun requireActiveEndpoint(): Pair<String, BridgeConnectionConfig> {
        val cfg = activeConfig ?: throw IllegalStateException("Приложение не подключено к ноутбуку")
        val url = activeBaseUrl ?: cfg.primaryUrl() ?: throw IllegalStateException("Нет адреса сервера")
        return url to cfg
    }

    companion object {
        internal data class WsRaceCandidate(
            val baseUrl: String,
            val isRemote: Boolean,
            val staggerMs: Long
        )

        private const val MAX_WS_TEXT_BYTES = 393_216       // 384 KiB outer wire frame cap (#14 §3)
        private const val MAX_WS_PLAINTEXT_BYTES = 262_144  // 256 KiB decrypted envelope cap
        private const val MAX_APK_UPDATE_BYTES = 50L * 1024L * 1024L // 50 MiB RT-V3-P4-01 cap
        internal const val ENROLL_TRANSIENT_MAX_RETRIES = 2
        internal const val ENROLL_TRANSIENT_RETRY_DELAY_MS = 1_200L
        internal const val PUBLIC_GITHUB_RELEASES_API_URL =
            "https://api.github.com/repos/punisheroidzz/antigravity-remote-lite/releases/latest"
        internal const val ALLOWED_PUBLIC_GITHUB_DOWNLOAD_PREFIX =
            "https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/"

        internal fun isTransientEnrollHttpStatus(code: Int): Boolean =
            code == 502 || code == 503 || code == 504 || code == 530

        internal fun compareSemverVersions(remote: String, local: String): Int {
            fun parseParts(raw: String): List<Int>? {
                val clean = raw.trim().removePrefix("v").removePrefix("V").substringBefore('-').trim()
                if (!clean.matches(Regex("^\\d+(?:\\.\\d+){1,3}$"))) return null
                return clean.split('.').map { it.toIntOrNull() ?: return null }
            }
            val pa = parseParts(remote) ?: return 0
            val pb = parseParts(local) ?: return 0
            val len = maxOf(pa.size, pb.size)
            for (i in 0 until len) {
                val va = pa.getOrElse(i) { 0 }
                val vb = pb.getOrElse(i) { 0 }
                if (va != vb) return if (va > vb) 1 else -1
            }
            return 0
        }

        internal fun parsePublicGitHubReleaseApk(rawJson: String): PublicGitHubApkRelease? {
            if (rawJson.isBlank()) return null
            val root = runCatching { WireJson.parseToJsonElement(rawJson).jsonObject }.getOrNull() ?: return null
            if (root["draft"]?.jsonPrimitive?.booleanOrNull == true) return null
            if (root["prerelease"]?.jsonPrimitive?.booleanOrNull == true) return null
            val rawTag = root["tag_name"]?.jsonPrimitive?.content?.trim().orEmpty()
            val versionName = rawTag.removePrefix("v").removePrefix("V").trim()
            if (!versionName.matches(Regex("^\\d+(?:\\.\\d+){1,3}$"))) return null

            val assets = root["assets"]?.jsonArray ?: return null
            for (el in assets) {
                val obj = runCatching { el.jsonObject }.getOrNull() ?: continue
                val name = obj["name"]?.jsonPrimitive?.content?.trim().orEmpty()
                if (!name.endsWith(".apk", ignoreCase = true)) continue
                val dlUrl = obj["browser_download_url"]?.jsonPrimitive?.content?.trim().orEmpty()
                if (!dlUrl.startsWith(ALLOWED_PUBLIC_GITHUB_DOWNLOAD_PREFIX)) continue
                val size = obj["size"]?.jsonPrimitive?.longOrNull ?: 0L
                if (size !in 1L..MAX_APK_UPDATE_BYTES) continue
                val rawDigest = obj["digest"]?.jsonPrimitive?.content?.trim().orEmpty()
                val shaCandidate = if (rawDigest.startsWith("sha256:", ignoreCase = true)) {
                    rawDigest.substring(7)
                } else {
                    ""
                }
                val validSha = normalizeRequiredApkSha256(shaCandidate) ?: continue
                return PublicGitHubApkRelease(
                    versionName = versionName,
                    sizeBytes = size,
                    sha256 = validSha,
                    downloadUrl = dlUrl
                )
            }
            return null
        }
        internal const val MAX_ARTIFACT_RESPONSE_BYTES = 8 * 1024 * 1024 // 8 MiB Artifact Preview streaming cap
        private const val LAN_RACE_CONNECT_TIMEOUT_MS = 2_200L
        private const val HAPPY_EYEBALLS_STAGGER_MS = 450L
        internal const val REMOTE_FIRST_LAN_STAGGER_MS = 150L
        private const val FRESH_DISCOVERY_RECONNECT_TIMEOUT_MS = 3_500L
        private const val WS_CLOSE_REVOKED = 4001
        private const val WS_CLOSE_E2EE_TIMEOUT = 4002
        private const val WS_CLOSE_E2EE_ERROR = 4003
        private const val E2EE_HANDSHAKE_TIMEOUT_MS = 10_000L
        private const val PAIR_READ_TIMEOUT_SEC = 100L
        private const val MAX_UNAUTH_SKEW_CLAMP_MS = 120_000L
        internal const val DISCOVERY_MIN_BACKOFF_MS = 5_000L
        private const val DISCOVERY_MAX_BACKOFF_MS = 300_000L
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
        private val ATTACHMENT_ID_REGEX = Regex("^[0-9a-f]{32}$")
        private val ARTIFACT_ID_REGEX = Regex("^[0-9a-f]{32}$")
        private val SHA256_HEX_REGEX = Regex("^[0-9a-f]{64}$")
        private val RAW_SOCKET_ADDR_REGEX = Regex("(/\\d{1,3}(?:\\.\\d{1,3}){3}(?::\\d+)?|\\b\\d{1,3}(?:\\.\\d{1,3}){3}:\\d+\\b)")

        internal fun mapArtifactHttpError(code: Int): String = when (code) {
            400 -> "Некорректный запрос предпросмотра"
            404 -> "Файл предпросмотра не найден на ноутбуке"
            413 -> "Файл слишком большой для предпросмотра"
            415 -> "Неподдерживаемый формат файла"
            else -> "Ошибка загрузки предпросмотра (HTTP $code)"
        }

        internal fun readBoundedStreamBytes(
            input: InputStream,
            maxBytes: Int,
            limitErrorMsg: String
        ): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(16_384)
            var total = 0
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) {
                    throw IOException(limitErrorMsg)
                }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }

        internal fun isLoopbackBaseUrl(baseUrl: String): Boolean = runCatching {
            val host = URI(baseUrl.trim()).host?.lowercase().orEmpty()
            host == "127.0.0.1" || host == "localhost" || host == "::1"
        }.getOrDefault(false)

        /**
         * Pure Happy-Eyeballs candidate ordering helper:
         * - When `udpHitRttMs != null` (physical Wi-Fi UDP pong verified!), ALWAYS prioritizes
         *   the verified LAN candidate at 0ms ahead of remote even if Android VpnService is active.
         * - Otherwise, when `preferRemote || isSystemVpnActive`, tries remote at 0ms and staggers LAN by 150ms.
         */
        internal fun buildHappyEyeballsCandidates(
            lanUrl: String?,
            remoteUrl: String?,
            hasLanPin: Boolean,
            isV2: Boolean,
            preferRemote: Boolean,
            isSystemVpnActive: Boolean,
            udpHitRttMs: Long?
        ): List<WsRaceCandidate> {
            val preferRemoteOrder = (preferRemote || isSystemVpnActive) && udpHitRttMs == null
            return buildList {
                if (lanUrl != null && remoteUrl != null && lanUrl != remoteUrl) {
                    if (preferRemoteOrder) {
                        add(WsRaceCandidate(remoteUrl, isRemote = true, staggerMs = 0L))
                        if (hasLanPin || !isV2) {
                            add(WsRaceCandidate(lanUrl, isRemote = false, staggerMs = REMOTE_FIRST_LAN_STAGGER_MS))
                        }
                    } else {
                        add(WsRaceCandidate(lanUrl, isRemote = false, staggerMs = 0L))
                        add(WsRaceCandidate(remoteUrl, isRemote = true, staggerMs = HAPPY_EYEBALLS_STAGGER_MS))
                    }
                } else if (lanUrl != null) {
                    add(WsRaceCandidate(lanUrl, isRemote = false, staggerMs = 0L))
                } else if (remoteUrl != null) {
                    add(WsRaceCandidate(remoteUrl, isRemote = true, staggerMs = 0L))
                }
            }
        }

        /**
         * Formats raw OkHttp / socket exceptions into clean localized status copy,
         * never exposing raw private IP/port socket strings, route labels, or stack messages.
         */
        internal fun formatFriendlyDisconnectError(
            t: Throwable,
            hasRemoteUrl: Boolean,
            isRussian: Boolean = true
        ): String {
            val raw = t.message?.trim().orEmpty()
            val lower = raw.lowercase()
            val isSocketOrNetworkError = t is ConnectException ||
                t is SocketTimeoutException ||
                t is UnknownHostException ||
                t is SocketException ||
                lower.contains("failed to connect to") ||
                lower.contains("unable to resolve host") ||
                lower.contains("timed out") ||
                lower.contains("timeout") ||
                lower.contains("connection refused") ||
                lower.contains("connection reset") ||
                lower.contains("network is unreachable") ||
                lower.contains("software caused connection abort") ||
                lower.contains("expected http 101") ||
                RAW_SOCKET_ADDR_REGEX.containsMatchIn(raw)

            if (isSocketOrNetworkError) {
                return if (hasRemoteUrl) {
                    if (isRussian) "Переподключение…" else "Reconnecting…"
                } else {
                    if (isRussian) "Нет связи. Переподключение…" else "Disconnected. Reconnecting…"
                }
            }

            if (t is SSLException || lower.contains("certificate") || lower.contains("ssl") || lower.contains("tls")) {
                return if (isRussian) "Переподключение…" else "Reconnecting…"
            }

            return if (hasRemoteUrl) {
                if (isRussian) "Переподключение…" else "Reconnecting…"
            } else {
                if (isRussian) "Нет связи" else "Disconnected"
            }
        }

        /**
         * RT-V4-04: Validates and normalizes a mandatory 64-character lowercase SHA-256 hex digest.
         */
        internal fun normalizeRequiredApkSha256(raw: String?): String? {
            val norm = raw?.trim()?.lowercase().orEmpty()
            return norm.takeIf { SHA256_HEX_REGEX.matches(it) }
        }

        internal fun normalizedHost(httpUrl: HttpUrl): String {
            val host = httpUrl.host.lowercase()
            val isDefault = (httpUrl.scheme == "https" && httpUrl.port == 443) ||
                (httpUrl.scheme == "http" && httpUrl.port == 80)
            val hostPart = if (host.contains(':') && !host.startsWith('[')) "[$host]" else host
            return if (isDefault) hostPart else "$hostPart:${httpUrl.port}"
        }

        fun toWsUrl(httpBaseUrl: String): String {
            val trimmed = httpBaseUrl.trim().trimEnd('/')
            val wsBase = when {
                trimmed.startsWith("https://", ignoreCase = true) -> "wss://" + trimmed.substring(8)
                trimmed.startsWith("http://", ignoreCase = true) -> "ws://" + trimmed.substring(7)
                trimmed.startsWith("wss://", ignoreCase = true) || trimmed.startsWith("ws://", ignoreCase = true) -> trimmed
                else -> "wss://$trimmed"
            }
            return if (wsBase.endsWith("/ws")) wsBase else "$wsBase/ws"
        }
    }
}

internal fun isTerminalWsDeviceRevoked(isV2: Boolean, code: Int?, authErr: String?): Boolean =
    isV2 && code == 403 && authErr.equals("revoked", ignoreCase = true)
