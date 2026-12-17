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
import app.antigravity.remote.data.RevertExecuteRequestDto
import app.antigravity.remote.data.RevertExecuteResponseDto
import app.antigravity.remote.data.RevertPreviewRequestDto
import app.antigravity.remote.data.RevertPreviewResponseDto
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
import app.antigravity.remote.security.RelayDiscoveryClient
import app.antigravity.remote.security.SecuritySanitizer
import app.antigravity.remote.security.TunnelDiscovery
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.Call
import okhttp3.Callback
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
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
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
    private var livenessCheckJob: Job? = null
    private var e2eeHandshakeJob: Job? = null
    private var backoffMs: Long = 1_000L

    private fun monotonicNowMs(): Long = TimeUnit.NANOSECONDS.toMillis(System.nanoTime())

    private fun canRunRemoteDiscovery(cfg: BridgeConnectionConfig): Boolean {
        if (!cfg.isPaired) return false
        val hasRealGist = TunnelDiscovery.extractGistId(cfg.discoveryUrl) != null
        val hasRelayCreds = cfg.isV2 && cfg.deviceDiscKey.isNotBlank() && cfg.serverIdPub.isNotBlank()
        return hasRelayCreds || (hasRealGist && (cfg.deviceDiscKey.isNotBlank() || cfg.bearerToken.isNotBlank()))
    }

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
        livenessCheckJob?.cancel()
        livenessCheckJob = null
        clearWsE2eeState()
        webSocket?.cancel()
        webSocket = null
        startHappyEyeballsConnect(runUdpProbe = true)
    }

    /**
     * Active foreground / network-drop liveness probe (`NET-01`):
     * Detects half-open WebSockets after Doze / subway / elevator wake in `<= 2.5s` instead of
     * hanging on a stale green "Connected" pill for 25s.
     */
    fun verifyAliveOrReconnect(ackTimeoutMs: Long = 2_500L) {
        if (!shouldStayConnected) return
        if (_connectionState.value.phase != ConnectionPhase.ONLINE) return
        val now = monotonicNowMs()
        if (now - lastHbAckAt.get() < 4_000L) return

        livenessCheckJob?.cancel()
        livenessCheckJob = scope.launch {
            val sentAt = monotonicNowMs()
            lastHbSentAt.set(sentAt)
            val sentOk = sendJson(WireJson.encodeToString(HeartbeatFrame.serializer(), HeartbeatFrame()))
            if (!sentOk) {
                SecuritySanitizer.clearDohCache()
                reconnectNow()
                return@launch
            }
            delay(ackTimeoutMs)
            if (isActive &&
                shouldStayConnected &&
                _connectionState.value.phase == ConnectionPhase.ONLINE &&
                lastHbAckAt.get() < sentAt
            ) {
                SecuritySanitizer.clearDohCache()
                reconnectNow()
            }
        }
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
        livenessCheckJob?.cancel()
        livenessCheckJob = null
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
                if (err is TerminalEndpointException || epIdx == endpoints.lastIndex) {
                    throw err
                }
            }
        }
        throw lastIoErr ?: IOException(tr("Не удалось выполнить запрос к ПК", "Request to PC failed"))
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
        // RT-V1010-06: Disable OkHttp automatic transport retries on single-endpoint mutating requests
        // (e.g., POST /revert) so a transient post-processing socket drop can never replay the mutation.
        val client = restClientForUrl(baseUrl, cfg, readTimeoutSec = readTimeoutSec)
            .newBuilder()
            .retryOnConnectionFailure(false)
            .apply {
                if (isLanTarget) {
                    connectTimeout(LAN_RACE_CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                }
            }
            .build()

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
                    // RT-V1010-06: Only re-sign on pre-execution clock/epoch errors; NEVER auto-resign
                    // on `nonce_replay` (which could indicate an earlier attempt already reached the server).
                    val preExecutionSkew =
                        authErr == "epoch_reset" ||
                        authErr == "timestamp_skew"
                    val withinClamp = applyClampedDateSkewFrom401(resp)
                    if (!withinClamp) {
                        throw TerminalEndpointException(
                            tr(
                                "Проверьте синхронизацию времени на телефоне и ПК",
                                "Check clock synchronization on your phone and PC"
                            )
                        )
                    }
                    if (preExecutionSkew) {
                        return@use null
                    }
                }
                if (cfg.isV2 && resp.code == 403 && authErr == "revoked") {
                    shouldStayConnected = false
                    _connectionState.value = _connectionState.value.copy(
                        phase = ConnectionPhase.DISCONNECTED,
                        lastError = tr(
                            "Доступ устройства отозван на ПК. Выполните привязку заново.",
                            "Device access was revoked on your PC. Please pair again."
                        )
                    )
                    throw TerminalEndpointException(
                        tr("Доступ устройства отозван на ПК", "Device access was revoked on your PC")
                    )
                }
                resp.code to bodyStr
            }
            if (result != null) return result
        }
        throw IOException(
            tr(
                "Не удалось выполнить запрос после повторной подписи",
                "Request failed after re-signing"
            )
        )
    }

    // =========================================================================
    // Persistent WebSocket + RustDesk LAN Rendezvous + Happy-Eyeballs Race + E2EE
    // =========================================================================

    private fun startHappyEyeballsConnect(runUdpProbe: Boolean) {
        val initialCfg = activeConfig ?: return
        val gen = connectAttemptGen.incrementAndGet()
        connectRaceJob?.cancel()
        livenessCheckJob?.cancel()
        livenessCheckJob = null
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
            val hasWifiTransport = currentWifi != null

            val shouldRunFreshDiscovery = bypassDiscoveryEtagOnce.get() && canRunRemoteDiscovery(cfg)

            // Step 1: Run 350ms physical Wi-Fi UDP LAN probe (skipped on pure cellular per NET-03) and
            // (on manual/foreground reconnect) ETag-bypassed Gist + Eternal Relay discovery CONCURRENTLY:
            // - At home on Wi-Fi (even with VPN ON): UDP answers in ~5ms -> dial LAN at 0ms immediately!
            // - Away from home: UDP misses in 350ms (or 0ms on LTE) -> await fresh Gist/Relay URL (<= 3.5s) -> dial fresh remoteUrl!
            val udpDeferred = async {
                if (runUdpProbe &&
                    hasWifiTransport &&
                    cfg.isV2 &&
                    cfg.deviceDiscKey.isNotBlank() &&
                    cfg.serverIdPub.isNotBlank()
                ) {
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
                udpHitRttMs = udpHitRttMs,
                hasWifiTransport = hasWifiTransport
            )

            if (candidates.isEmpty()) {
                shouldStayConnected = false
                _connectionState.value = ConnectionUiState(
                    phase = ConnectionPhase.DISCONNECTED,
                    lastError = tr(
                        "Небезопасный или пустой адрес сервера: требуется HTTPS",
                        "Unsafe or empty server address: HTTPS is required"
                    )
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
                                lastError = tr(
                                    "Ошибка ключа устройства: ${err.message?.take(64) ?: "перепривяжите телефон"}",
                                    "Device key error: ${err.message?.take(64) ?: "please pair your phone again"}"
                                )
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
                                    lastError = tr(
                                        "Доступ устройства отозван на ПК (4001). Выполните привязку заново.",
                                        "Device access was revoked on your PC (4001). Please pair again."
                                    )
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
                                        lastError = tr(
                                            "Доступ устройства отозван на ПК (403). Выполните привязку заново.",
                                            "Device access was revoked on your PC (403). Please pair again."
                                        )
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
                val now = monotonicNowMs()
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
        lastHbAckAt.set(monotonicNowMs())
        heartbeatJob = scope.launch {
            while (isActive && shouldStayConnected) {
                val sentAt = monotonicNowMs()
                lastHbSentAt.set(sentAt)
                val sentOk = sendJson(WireJson.encodeToString(HeartbeatFrame.serializer(), HeartbeatFrame()))
                if (!sentOk) {
                    SecuritySanitizer.clearDohCache()
                    reconnectNow()
                    return@launch
                }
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
            // v1.0.8+: On FIRST unexpected disconnect (unless fresh reconnect discovery just ran),
            // immediately refresh Gist + Eternal Relay + UDP (0ms delay), then enforce 5s..300s backoff.
            val canProbeDiscovery = curCfg != null &&
                canRunRemoteDiscovery(curCfg) &&
                ((isFirstDrop && !justProbedDiscovery) || now >= nextDiscoveryAllowedAt.get())

            if (canProbeDiscovery && curCfg != null) {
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

    private suspend fun runDiscoveryProbe(
        curCfg: BridgeConnectionConfig,
        nowMs: Long,
        fastReconnectMode: Boolean = false
    ): BridgeConnectionConfig? = coroutineScope {
        val realGistId = TunnelDiscovery.extractGistId(curCfg.discoveryUrl)
        val cleanDiscUrl = curCfg.discoveryUrl?.takeIf { realGistId != null }
        val bypassEtag = bypassDiscoveryEtagOnce.getAndSet(false)

        if (curCfg.isV2 && curCfg.deviceDiscKey.isNotBlank()) {
            val gistDeferred = if (realGistId != null && cleanDiscUrl != null) {
                async {
                    val discClient = if (fastReconnectMode) {
                        clientForUrl(cleanDiscUrl, null)
                            .newBuilder()
                            .pingInterval(0, TimeUnit.SECONDS)
                            .connectTimeout(1_600L, TimeUnit.MILLISECONDS)
                            .readTimeout(1_600L, TimeUnit.MILLISECONDS)
                            .callTimeout(1_700L, TimeUnit.MILLISECONDS)
                            .build()
                    } else {
                        clientForUrl(cleanDiscUrl, null)
                            .newBuilder()
                            .pingInterval(0, TimeUnit.SECONDS)
                            .connectTimeout(4L, TimeUnit.SECONDS)
                            .readTimeout(5L, TimeUnit.SECONDS)
                            .callTimeout(6L, TimeUnit.SECONDS)
                            .build()
                    }
                    val discKeyRaw = runCatching { E2eeCrypto.b64UrlDecode(curCfg.deviceDiscKey) }.getOrNull()
                        ?: return@async null
                    if (discKeyRaw.size != 32) {
                        discKeyRaw.fill(0)
                        return@async null
                    }
                    val slotId = E2eeCrypto.deriveDevSlotId(realGistId, curCfg.deviceId)
                    val devAesKey = E2eeCrypto.deriveDevDiscKey(discKeyRaw, realGistId, curCfg.deviceId)
                    val effectiveEtag = if (bypassEtag) null else curCfg.discoveryEtag
                    val fallbackBundle = dynamicDiscoveryBundle ?: bundledDiscoveryFallback
                    val effectiveRawFallback = curCfg.discoveryRawFallbackUrl?.takeIf { it.isNotBlank() }
                        ?: fallbackBundle
                            ?.takeIf { it.gistId.equals(realGistId, ignoreCase = true) }
                            ?.coldStartRawFallbackUrl
                    try {
                        TunnelDiscovery.fetchV2TunnelPointer(
                            client = discClient,
                            discoveryUrl = cleanDiscUrl,
                            gistId = realGistId,
                            slotId = slotId,
                            aesKey = devAesKey,
                            minSeq = curCfg.lastSeenDiscoverySeq,
                            pinnedCustomHost = curCfg.pinnedCustomHost,
                            cachedEtag = effectiveEtag,
                            rawFallbackUrl = effectiveRawFallback,
                            apiBlockedUntilEpochSec = githubApiBlockedUntilEpochSec.get()
                        )
                    } finally {
                        discKeyRaw.fill(0)
                        devAesKey.fill(0)
                    }
                }
            } else {
                null
            }

            val relayDeferred = if (curCfg.serverIdPub.isNotBlank()) {
                async {
                    val slot = RelayDiscoveryClient.deriveDevSlot(
                        deviceDiscKeyB64Url = curCfg.deviceDiscKey,
                        serverIdPubSpkiB64 = curCfg.serverIdPub,
                        deviceId = curCfg.deviceId
                    ) ?: return@async null
                    try {
                        RelayDiscoveryClient.fetchPointer(
                            client = remoteClient,
                            slot = slot,
                            lastSeenSeq = curCfg.lastSeenDiscoverySeq,
                            currentRemoteUrl = curCfg.remoteUrl,
                            pinnedCustomHost = curCfg.pinnedCustomHost,
                            stripLanHints = false,
                            timeoutMs = if (fastReconnectMode) {
                                FRESH_DISCOVERY_RECONNECT_TIMEOUT_MS
                            } else {
                                RelayDiscoveryClient.DEFAULT_TIMEOUT_MS
                            }
                        )
                    } finally {
                        slot.zeroize()
                    }
                }
            } else {
                null
            }

            val gistRes = gistDeferred?.await()
            val relayPtr = relayDeferred?.await()

            if (gistRes != null && (
                gistRes.httpStatus == 403 ||
                gistRes.httpStatus == 429 ||
                (gistRes.rateLimitRemaining != null && gistRes.rateLimitRemaining <= 5)
            )) {
                val resetEpoch = gistRes.rateLimitResetEpochSec ?: ((nowMs / 1000L) + 300L)
                githubApiBlockedUntilEpochSec.set(resetEpoch)
            }

            val nextEtag = gistRes?.etag ?: curCfg.discoveryEtag
            val nextRawFallback = gistRes?.rawFallbackUrl ?: curCfg.discoveryRawFallbackUrl
            val gistPtr = gistRes?.pointer
            val winningPtr = pickFresherPointer(gistPtr, relayPtr)

            return@coroutineScope if (winningPtr != null) {
                val nextRemote = winningPtr.remoteUrl.takeIf { it.isNotBlank() } ?: curCfg.remoteUrl
                curCfg.copy(
                    remoteUrl = nextRemote,
                    lanUrl = winningPtr.lanUrl ?: curCfg.lanUrl,
                    lanSpkiSha256 = winningPtr.lanSpkiSha256 ?: curCfg.lanSpkiSha256,
                    serverName = winningPtr.serverName.ifBlank { curCfg.serverName },
                    preferRemote = !nextRemote.isNullOrBlank() || curCfg.preferRemote,
                    discoveryUrl = cleanDiscUrl,
                    discoveryEtag = nextEtag,
                    discoveryRawFallbackUrl = nextRawFallback,
                    lastSeenDiscoverySeq = maxOf(curCfg.lastSeenDiscoverySeq, winningPtr.seq)
                )
            } else if (
                cleanDiscUrl != curCfg.discoveryUrl ||
                nextEtag != curCfg.discoveryEtag ||
                nextRawFallback != curCfg.discoveryRawFallbackUrl
            ) {
                curCfg.copy(
                    discoveryUrl = cleanDiscUrl,
                    discoveryEtag = nextEtag,
                    discoveryRawFallbackUrl = nextRawFallback
                )
            } else {
                null
            }
        }

        // Legacy v1 fallback (real non-zero Gist only)
        if (cleanDiscUrl == null) return@coroutineScope null
        val discClient = clientForUrl(cleanDiscUrl, null)
            .newBuilder()
            .pingInterval(0, TimeUnit.SECONDS)
            .connectTimeout(4L, TimeUnit.SECONDS)
            .readTimeout(5L, TimeUnit.SECONDS)
            .callTimeout(6L, TimeUnit.SECONDS)
            .build()
        val pointer = TunnelDiscovery.fetchLatestTunnelUrl(
            client = discClient,
            discoveryUrl = cleanDiscUrl,
            deviceId = curCfg.deviceId,
            bearerToken = curCfg.bearerToken
        ) ?: return@coroutineScope null
        curCfg.copy(
            remoteUrl = pointer.remoteUrl,
            preferRemote = true
        )
    }

    private fun pickFresherPointer(
        a: app.antigravity.remote.security.DecryptedTunnelPointerDto?,
        b: app.antigravity.remote.security.DecryptedTunnelPointerDto?
    ): app.antigravity.remote.security.DecryptedTunnelPointerDto? = when {
        a == null -> b
        b == null -> a
        b.seq > a.seq -> b
        a.seq > b.seq -> a
        b.ts > a.ts -> b
        else -> a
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

    private suspend fun Call.executeCancellable(): Response = suspendCancellableCoroutine { cont ->
        cont.invokeOnCancellation { runCatching { cancel() } }
        enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) {
                if (cont.isActive) cont.resumeWithException(e)
            }

            override fun onResponse(call: Call, response: Response) {
                if (cont.isActive) cont.resume(response) else response.close()
            }
        })
    }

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
            val hasWifi = wifiNetwork != null
            val candidates = LinkedHashMap<String, Pair<String?, Boolean>>() // url -> (spkiPin, isRemote)
            val lanHint = setup.lanHint
            // A6: On pure cellular without remoteHint, defer RFC1918 lanHint until after bootstrap passes
            val deferLanHint = lanHint != null && !hasWifi && !isLoopbackBaseUrl(lanHint) && setup.remoteHint == null
            if (lanHint != null && !deferLanHint) {
                candidates[lanHint] = (setup.lanSpkiSha256 to false)
            }
            setup.remoteHint?.let { candidates[it] = (null to true) }

            var discoveredRawFallback: String? = null
            var discoveredEtag: String? = null
            var discoveredSeq = 0L
            var discoveredLanUrl: String? = setup.lanHint
            var discoveredLanPin: String? = setup.lanSpkiSha256

            // Resolve fresh tunnel URL via encrypted Gist bootstrap slot (only if real non-zero Gist)
            // AND Eternal Relay Discovery `boot` slot concurrently if hints are absent or unreachable.
            suspend fun fetchBootstrapCandidates() = coroutineScope {
                onProgress(tr("Ищем ПК…", "Finding your PC…"))
                val gistDeferred = if (setup.hasRealGist) {
                    async {
                        val discClient = restClientForUrl(setup.discoveryUrl, null, readTimeoutSec = 10L)
                        TunnelDiscovery.fetchV2TunnelPointer(
                            client = discClient,
                            discoveryUrl = setup.discoveryUrl,
                            gistId = setup.gistId,
                            slotId = bootSlotId,
                            aesKey = kDisc,
                            minSeq = 0L,
                            pinnedCustomHost = setup.pinnedCustomHost
                        )
                    }
                } else {
                    null
                }
                val relayDeferred = async {
                    val slot = RelayDiscoveryClient.deriveBootSlot(mkCopy, keyId) ?: return@async null
                    try {
                        RelayDiscoveryClient.fetchPointer(
                            client = remoteClient,
                            slot = slot,
                            lastSeenSeq = 0L,
                            currentRemoteUrl = null,
                            pinnedCustomHost = setup.pinnedCustomHost,
                            stripLanHints = false
                        )
                    } finally {
                        slot.zeroize()
                    }
                }

                val gistRes = gistDeferred?.await()
                val relayPtr = relayDeferred.await()
                if (gistRes != null) {
                    discoveredRawFallback = gistRes.rawFallbackUrl ?: discoveredRawFallback
                    discoveredEtag = gistRes.etag ?: discoveredEtag
                }
                val ptr = pickFresherPointer(gistRes?.pointer, relayPtr)
                if (ptr != null) {
                    discoveredSeq = maxOf(discoveredSeq, ptr.seq)
                    val ptrLan = ptr.lanUrl?.takeIf { it.isNotBlank() }
                    val ptrRemote = ptr.remoteUrl.takeIf { it.isNotBlank() }
                    if (ptrLan != null) {
                        discoveredLanUrl = ptrLan
                        discoveredLanPin = ptr.lanSpkiSha256 ?: discoveredLanPin
                        if (wifiNetwork != null || isLoopbackBaseUrl(ptrLan)) {
                            candidates.putIfAbsent(ptrLan, (discoveredLanPin to false))
                        }
                    }
                    if (ptrRemote != null) {
                        candidates.putIfAbsent(ptrRemote, (null to true))
                    }
                }
            }

            var lastErr: Throwable? = null
            val triedUrls = HashSet<String>()
            val bootstrapRetryDelaysMs = longArrayOf(0L, 2_000L, 2_500L, 3_000L)
            var bootstrapAttempt = 0

            while (true) {
                currentCoroutineContext().ensureActive()
                val untried = candidates.entries.filter { (url, _) -> url !in triedUrls }
                for ((baseUrl, meta) in untried) {
                    currentCoroutineContext().ensureActive()
                    triedUrls.add(baseUrl)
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

                if (bootstrapAttempt >= bootstrapRetryDelaysMs.size) {
                    if (deferLanHint && lanHint != null && lanHint !in triedUrls) {
                        candidates[lanHint] = (setup.lanSpkiSha256 to false)
                        continue
                    }
                    break
                }

                val waitMs = bootstrapRetryDelaysMs[bootstrapAttempt]
                if (waitMs > 0L) {
                    onProgress(
                        tr(
                            "Ожидаем запуск туннеля ПК ($bootstrapAttempt/3)…",
                            "Waiting for PC tunnel ($bootstrapAttempt/3)…"
                        )
                    )
                    delay(waitMs)
                }
                bootstrapAttempt++
                val beforeCount = candidates.size
                fetchBootstrapCandidates()
                val hasNewUntried = candidates.keys.any { it !in triedUrls }
                if (!hasNewUntried && candidates.size == beforeCount && bootstrapAttempt >= bootstrapRetryDelaysMs.size) {
                    if (deferLanHint && lanHint != null && lanHint !in triedUrls) {
                        candidates[lanHint] = (setup.lanSpkiSha256 to false)
                        continue
                    }
                    break
                }
            }

            Result.failure(formatFriendlyEnrollError(lastErr, isRussian = isRu))
        } finally {
            E2eeCrypto.zeroize(mkCopy, kAuth, kDisc)
        }
    }

    private class EnrollmentTerminalException(message: String) : IOException(message)

    private class TerminalEndpointException(message: String) : IOException(message)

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
        require(SecuritySanitizer.isSafeBridgeUrl(baseUrl)) {
            tr("Небезопасный адрес сервера", "Unsafe server address")
        }
        val tempCfg = BridgeConnectionConfig(lanUrl = if (!isRemote) baseUrl else null, lanSpkiSha256 = lanPin)
        val baseClient = restClientForUrl(baseUrl, tempCfg, readTimeoutSec = 20L)
        val client = if (!isRemote) {
            baseClient.newBuilder()
                .connectTimeout(LAN_RACE_CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                .build()
        } else {
            baseClient
        }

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
                client.newCall(initReq).executeCancellable().use { resp ->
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

            val r1 = initResp ?: throw IOException(
                tr("Сервер не ответил на шаг инициализации", "Server did not respond to enrollment init")
            )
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
                throw EnrollmentTerminalException(
                    tr(
                        "Подлинность ПК не подтверждена (serverProof mismatch).",
                        "PC authenticity verification failed (serverProof mismatch)."
                    )
                )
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
                client.newCall(finishReq).executeCancellable().use { resp ->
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
                ?: throw IOException(
                    tr(
                        "Сервер не ответил на шаг завершения регистрации",
                        "Server did not respond to enrollment finish"
                    )
                )

            val decryptedJson = E2eeCrypto.decryptEnrollResponse(
                kWrap = enrollKeys.kWrap,
                challengeId = r1.challengeId,
                ivB64Url = finalEncryptedResp.iv,
                ctB64Url = finalEncryptedResp.ct
            )
            val finishData = WireJson.decodeFromString(EnrollFinishPlainResponseDto.serializer(), decryptedJson)
            require(finishData.deviceId.isNotBlank() && finishData.serverIdPub.isNotBlank()) {
                tr(
                    "Неполный ответ сервера при регистрации устройства",
                    "Incomplete server response during device enrollment"
                )
            }

            val finalLanUrl = finishData.lanUrl?.takeIf { SecuritySanitizer.isSafeBridgeUrl(it) } ?: fallbackLanUrl
            val finalLanPin = SecuritySanitizer.normalizeSpkiPin(finishData.lanSpkiSha256) ?: fallbackLanPin
            val finalRemoteUrl = if (isRemote) baseUrl else setup.remoteHint
            // ONB-02 Part A: NEVER persist synthetic all-zero placeholder Gist URL!
            val validFinishDisc = finishData.discoveryUrl?.takeIf { TunnelDiscovery.extractGistId(it) != null }
            val finalDiscoveryUrl = validFinishDisc ?: setup.discoveryUrl.takeIf { setup.hasRealGist }

            return BridgeConnectionConfig(
                lanUrl = finalLanUrl,
                remoteUrl = finalRemoteUrl,
                lanSpkiSha256 = finalLanPin,
                deviceId = finishData.deviceId,
                bearerToken = "",
                serverName = SecuritySanitizer.sanitizeSingleLine(
                    finishData.serverName.ifBlank { tr("Ноутбук", "PC") },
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
                        "Подключение новых телефонов сейчас заблокировано. Откройте карточку на ПК.",
                        "Connecting new phones is currently locked. Open the setup window on your PC."
                    )
                )
            code == 409 || lower.contains("max_devices") || lower.contains("device_limit") ->
                EnrollmentTerminalException(
                    tr(
                        "Достигнут лимит устройств на ПК (3/3). Отвяжите старое устройство командой --revoke на ПК или войдите по паролю.",
                        "Device limit reached on PC (3/3). Revoke an old device on your PC (--revoke) or sign in with password."
                    )
                )
            code == 429 ->
                EnrollmentTerminalException(
                    tr(
                        "Слишком много попыток входа. Повторите через минуту.",
                        "Too many sign-in attempts. Please wait a minute and try again."
                    )
                )
            code == 401 ->
                EnrollmentTerminalException(
                    tr(
                        "Ключ настройки не принят сервером. Проверьте синхронизацию времени и актуальность QR-кода на ПК.",
                        "Setup key rejected by server. Check clock sync and make sure the QR code on your PC is current."
                    )
                )
            code == 403 ->
                EnrollmentTerminalException(
                    tr(
                        "Доступ отклонён ПК (403). Откройте карточку подключения.",
                        "Access denied by PC (403). Open the pairing window on your PC."
                    )
                )
            else ->
                IOException(
                    tr("Ошибка подключения (HTTP $code)", "Connection error (HTTP $code)")
                )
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
                tr("Небезопасный адрес сервера: используйте HTTPS", "Unsafe server address: HTTPS is required")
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
                            404 -> tr(
                                "Окно привязки на ПК не запущено. Откройте карточку подключения (v2).",
                                "Pairing window is not open on your PC. Open the setup wizard (v2)."
                            )
                            401, 403 -> tr(
                                "Неверный или истёкший код привязки (${resp.code}).",
                                "Invalid or expired pairing code (${resp.code})."
                            )
                            else -> {
                                val parsedErr = extractServerErrorMessage(bodyStr, isRu)
                                parsedErr ?: tr(
                                    "Ошибка привязки HTTP ${resp.code}: ${bodyStr.take(120)}",
                                    "Pairing error HTTP ${resp.code}: ${bodyStr.take(120)}"
                                )
                            }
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
                if (code !in 200..299) {
                    val serverMsg = extractServerErrorMessage(bodyStr, isRu)
                    throw IOException(
                        serverMsg ?: tr(
                            "Не удалось создать сессию (HTTP $code)",
                            "Create window failed (HTTP $code)"
                        )
                    )
                }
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
                if (code !in 200..299) {
                    val serverMsg = extractServerErrorMessage(bodyStr, isRu)
                    throw IOException(
                        serverMsg ?: tr(
                            "Не удалось обновить Desktop (HTTP $code)",
                            "Desktop reload failed (HTTP $code)"
                        )
                    )
                }
                WireJson.decodeFromString(DesktopReloadResponseDto.serializer(), bodyStr)
            }
        }

    private fun requireSafeWindowId(windowId: String): String {
        val clean = windowId.trim()
        require(WINDOW_ID_REGEX.matches(clean) && !clean.contains("..")) {
            tr("Некорректный идентификатор сессии", "Invalid session ID")
        }
        return clean
    }

    /**
     * Fetches the read-only Prompt Revert file-change preview (`POST /api/windows/:id/revert/preview`).
     * Read-only endpoint: safe to use standard LAN/remote failover via `executeAuthenticatedRest`.
     */
    suspend fun fetchRevertPreview(windowId: String, messageId: String): Result<RevertPreviewResponseDto> =
        withContext(Dispatchers.IO) {
            runCatching {
                val cleanWin = requireSafeWindowId(windowId)
                val cleanMsgId = messageId.trim()
                require(cleanMsgId.isNotEmpty() && cleanMsgId.length <= 256) {
                    tr("Некорректный идентификатор сообщения", "Invalid message ID")
                }
                val (baseUrl, cfg) = requireActiveEndpoint()
                val body = WireJson.encodeToString(
                    RevertPreviewRequestDto.serializer(),
                    RevertPreviewRequestDto(messageId = cleanMsgId)
                )
                val (code, respBody) = executeAuthenticatedRest(
                    baseUrl = baseUrl,
                    cfg = cfg,
                    method = "POST",
                    path = "/api/windows/$cleanWin/revert/preview",
                    bodyBytes = E2eeCrypto.utf8(body),
                    bodyContentType = JSON_MEDIA_TYPE,
                    readTimeoutSec = 20L
                )
                if (code !in 200..299) {
                    throw IOException(extractServerErrorMessage(respBody, isRu) ?: "HTTP $code")
                }
                WireJson.decodeFromString(RevertPreviewResponseDto.serializer(), respBody)
            }
        }

    /**
     * Executes Prompt Revert (`POST /api/windows/:id/revert`).
     * Mutating POST: strictly single-endpoint (`executeAuthenticatedRestSingleEndpoint`, no dual-endpoint replay).
     */
    suspend fun revertToPrompt(
        windowId: String,
        messageId: String,
        conversationOnly: Boolean
    ): Result<RevertExecuteResponseDto> = withContext(Dispatchers.IO) {
        runCatching {
            val cleanWin = requireSafeWindowId(windowId)
            val cleanMsgId = messageId.trim()
            require(cleanMsgId.isNotEmpty() && cleanMsgId.length <= 256) {
                tr("Некорректный идентификатор сообщения", "Invalid message ID")
            }
            val (baseUrl, cfg) = requireActiveEndpoint()
            val body = WireJson.encodeToString(
                RevertExecuteRequestDto.serializer(),
                RevertExecuteRequestDto(messageId = cleanMsgId, conversationOnly = conversationOnly)
            )
            val (code, respBody) = executeAuthenticatedRestSingleEndpoint(
                baseUrl = baseUrl,
                cfg = cfg,
                method = "POST",
                path = "/api/windows/$cleanWin/revert",
                bodyBytes = E2eeCrypto.utf8(body),
                bodyContentType = JSON_MEDIA_TYPE,
                readTimeoutSec = 30L
            )
            if (code !in 200..299) {
                throw IOException(extractServerErrorMessage(respBody, isRu) ?: "HTTP $code")
            }
            WireJson.decodeFromString(RevertExecuteResponseDto.serializer(), respBody)
        }
    }

    suspend fun uploadImageUri(context: Context, uri: Uri): Result<AttachmentUploadResponseDto> =
        withContext(Dispatchers.IO) {
            runCatching {
                val compressed = ImageCompressor.compress(context, uri, isRussian = isRu)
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
                    tr(
                        "Изображение превышает лимит 5 МБ даже после сжатия",
                        "Image exceeds the 5 MB limit even after compression"
                    )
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
                if (code !in 200..299) {
                    val serverMsg = extractServerErrorMessage(bodyStr, isRu)
                    throw IOException(
                        serverMsg ?: tr(
                            "Ошибка загрузки изображения (HTTP $code)",
                            "Image upload failed (HTTP $code)"
                        )
                    )
                }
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
                require(ATTACHMENT_ID_REGEX.matches(cleanId)) {
                    tr("Некорректный идентификатор вложения", "Invalid attachment ID")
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
                        val bytes = downloadAttachmentFromSingleEndpoint(epBase, cfg, cleanId)
                        if (epIdx > 0) {
                            activeBaseUrl = epBase
                        }
                        return@runCatching bytes
                    } catch (err: IOException) {
                        lastErr = err
                        if (err is TerminalEndpointException || epIdx == endpoints.lastIndex) {
                            throw err
                        }
                    }
                }
                throw lastErr ?: IOException(
                    tr("Не удалось загрузить фото с ПК", "Could not download photo from PC")
                )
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
                        throw TerminalEndpointException(
                            tr(
                                "Проверьте синхронизацию времени на телефоне и ПК",
                                "Check clock synchronization on your phone and PC"
                            )
                        )
                    }
                    if (transientSkew) return@use null
                }
                if (cfg.isV2 && resp.code == 403 && authErr == "revoked") {
                    shouldStayConnected = false
                    _connectionState.value = _connectionState.value.copy(
                        phase = ConnectionPhase.DISCONNECTED,
                        lastError = tr(
                            "Доступ устройства отозван на ПК. Выполните привязку заново.",
                            "Device access was revoked on your PC. Please pair again."
                        )
                    )
                    throw TerminalEndpointException(
                        tr("Доступ устройства отозван на ПК", "Device access was revoked on your PC")
                    )
                }
                if (resp.code == 404) {
                    throw TerminalEndpointException(
                        tr("Фото не найдено на ПК (HTTP 404)", "Photo not found on PC (HTTP 404)")
                    )
                }
                if (!resp.isSuccessful) {
                    throw IOException("Attachment HTTP ${resp.code}")
                }
                val ct = resp.header("Content-Type")?.trim()?.lowercase().orEmpty()
                if (!ct.startsWith("image/")) {
                    throw TerminalEndpointException(
                        tr("Неожиданный тип файла вложения", "Unexpected attachment content type")
                    )
                }
                val body = resp.body ?: throw IOException(
                    tr("Пустой ответ при загрузке фото", "Empty response while downloading photo")
                )
                val out = java.io.ByteArrayOutputStream()
                body.byteStream().use { input ->
                    val buf = ByteArray(16_384)
                    var total = 0
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > ImageCompressor.MAX_UPLOAD_BYTES) {
                            throw TerminalEndpointException(
                                tr("Размер фото превышает лимит 5 МБ", "Photo size exceeds the 5 MB limit")
                            )
                        }
                        out.write(buf, 0, n)
                    }
                }
                out.toByteArray()
            }
            if (bytes != null) return bytes
        }
        throw IOException(
            tr(
                "Не удалось загрузить фото после повторной подписи",
                "Could not download photo after re-signing"
            )
        )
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
                    tr("Некорректный идентификатор файла предпросмотра", "Invalid preview artifact ID")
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
                        if (err is TerminalEndpointException || epIdx == endpoints.lastIndex) {
                            throw err
                        }
                    }
                }
                throw lastErr ?: IOException(
                    tr("Не удалось загрузить файл предпросмотра с ПК", "Could not load preview file from PC")
                )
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
                        throw TerminalEndpointException(
                            tr(
                                "Проверьте синхронизацию времени на телефоне и ПК",
                                "Check clock synchronization on your phone and PC"
                            )
                        )
                    }
                    if (transientSkew) return@use null
                }
                if (cfg.isV2 && resp.code == 403 && authErr == "revoked") {
                    shouldStayConnected = false
                    _connectionState.value = _connectionState.value.copy(
                        phase = ConnectionPhase.DISCONNECTED,
                        lastError = tr(
                            "Доступ устройства отозван на ПК. Выполните привязку заново.",
                            "Device access was revoked on your PC. Please pair again."
                        )
                    )
                    throw TerminalEndpointException(
                        tr("Доступ устройства отозван на ПК", "Device access was revoked on your PC")
                    )
                }
                if (!resp.isSuccessful) {
                    val mapped = mapArtifactHttpError(resp.code, isRussian = isRu)
                    if (resp.code in listOf(400, 404, 413, 415)) {
                        throw TerminalEndpointException(mapped)
                    }
                    throw IOException(mapped)
                }
                val body = resp.body ?: throw IOException(
                    tr("Пустой ответ при загрузке предпросмотра", "Empty response while loading preview")
                )
                val rawBytes = body.byteStream().use { input ->
                    try {
                        readBoundedStreamBytes(
                            input = input,
                            maxBytes = MAX_ARTIFACT_RESPONSE_BYTES,
                            limitErrorMsg = tr(
                                "Ответ предпросмотра превышает лимит 8 МБ",
                                "Preview payload exceeds the 8 MB limit"
                            )
                        )
                    } catch (limitErr: IOException) {
                        throw TerminalEndpointException(limitErr.message ?: tr("Файл слишком большой", "File is too large"))
                    }
                }
                val decoded = WireJson.decodeFromString(
                    ArtifactPreviewDto.serializer(),
                    String(rawBytes, StandardCharsets.UTF_8)
                )
                val respId = decoded.artifactId.trim().lowercase()
                if (respId.isNotEmpty() && respId != artifactId) {
                    throw TerminalEndpointException(
                        tr(
                            "Идентификатор файла предпросмотра не совпал с запрошенным",
                            "Preview artifact ID did not match the requested ID"
                        )
                    )
                }
                decoded.copy(artifactId = artifactId)
            }
            if (dto != null) return dto
        }
        throw IOException(
            tr(
                "Не удалось загрузить файл предпросмотра после повторной подписи",
                "Could not load preview file after re-signing"
            )
        )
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
                val (gistRes, relayPtr) = coroutineScope {
                    val gistDeferred = if (bundle.hasRealGist) {
                        async {
                            val discClient = restClientForUrl(bundle.discoveryUrl, null, readTimeoutSec = 10L)
                            TunnelDiscovery.fetchV3LocatorPointer(
                                client = discClient,
                                bundle = bundle,
                                minSeq = 0L,
                                apiBlockedUntilEpochSec = githubApiBlockedUntilEpochSec.get()
                            )
                        }
                    } else {
                        null
                    }
                    val relayDeferred = async {
                        val slot = RelayDiscoveryClient.deriveLocSlot(
                            kLocB64Url = bundle.kLoc,
                            serverIdPubSpkiB64 = bundle.serverIdPub
                        ) ?: return@async null
                        try {
                            RelayDiscoveryClient.fetchPointer(
                                client = remoteClient,
                                slot = slot,
                                lastSeenSeq = 0L,
                                currentRemoteUrl = null,
                                pinnedCustomHost = null,
                                stripLanHints = true
                            )
                        } finally {
                            slot.zeroize()
                        }
                    }
                    gistDeferred?.await() to relayDeferred.await()
                }

                if (gistRes != null && (
                    gistRes.httpStatus == 403 ||
                    gistRes.httpStatus == 429 ||
                    (gistRes.rateLimitRemaining != null && gistRes.rateLimitRemaining <= 5)
                )) {
                    val resetEpoch = gistRes.rateLimitResetEpochSec ?: ((now / 1000L) + 300L)
                    githubApiBlockedUntilEpochSec.set(resetEpoch)
                }

                val ptr = pickFresherPointer(gistRes?.pointer, relayPtr)
                if (ptr != null && ptr.remoteUrl.isNotBlank()) {
                    V3LocatorProbeResult(
                        remoteUrl = ptr.remoteUrl,
                        seq = ptr.seq,
                        etag = gistRes?.etag,
                        rawFallbackUrl = gistRes?.rawFallbackUrl ?: bundle.coldStartRawFallbackUrl
                    )
                } else if (!bundle.remoteHint.isNullOrBlank()) {
                    V3LocatorProbeResult(
                        remoteUrl = bundle.remoteHint!!,
                        seq = 0L,
                        etag = gistRes?.etag,
                        rawFallbackUrl = gistRes?.rawFallbackUrl ?: bundle.coldStartRawFallbackUrl
                    )
                } else {
                    throw LoginV3Exception.LaptopUnreachable(
                        detail = tr(
                            "Не удалось найти адрес ПК. Проверьте интернет и повторите.",
                            "Could not locate your PC. Check your internet and retry."
                        ),
                        isRussian = isRu
                    )
                }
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
                ?.takeIf { SecuritySanitizer.isSafeRelayRemoteUrl(it) }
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

            // RTT 1: POST /api/auth/login/init
            // - Fresh `clientNonce` per attempt inside loop (`ONB-06`: prevents 401 NONCE_REPLAY on dropped 200)
            // - Refreshes locator via Gist + Eternal Relay once on 502/503(transient)/504/530/network
            // - Keeps 503 + PASSWORD_NOT_CONFIGURED strictly terminal
            // - 1 bounded clock-skew retry on 401 TIMESTAMP_SKEW
            onProgress(tr("Проверка подписи ПК и вход E2EE…", "Verifying PC signature & E2EE sign-in…"))
            var initResp: LoginV3InitResponseDto? = null
            var winningClientNonce = ""
            var loginTsOffsetMs = 0L
            var refreshedLocator = cachedRemoteUrl == null
            var retriedSkew = false

            var attempt = 0
            while (attempt < 3 && initResp == null) {
                attempt++
                val clientNonce = E2eeCrypto.b64UrlEncode(E2eeCrypto.randomBytes(16))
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

                val isPasswordNotConfigured = stepResult?.first == 503 &&
                    stepResult.second.contains("PASSWORD_NOT_CONFIGURED", ignoreCase = true)
                val isTransientEdge = stepResult == null ||
                    stepResult.first in listOf(502, 504, 530) ||
                    (stepResult.first == 503 && !isPasswordNotConfigured)

                if (isTransientEdge) {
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
                    if (attempt < 3) {
                        delay(ENROLL_TRANSIENT_RETRY_DELAY_MS)
                        continue
                    }
                    throw LoginV3Exception.LaptopUnreachable(isRussian = isRu)
                }

                val (code, bodyStr, meta) = stepResult!!
                val (serverDateMs, authErr) = meta
                val isSkewError = authErr.equals("timestamp_skew", ignoreCase = true) ||
                    bodyStr.contains("TIMESTAMP_SKEW", ignoreCase = true)
                if (code == 200) {
                    winningClientNonce = clientNonce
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
                clientNonceB64Url = winningClientNonce,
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

            // RTT 2: POST /api/auth/login/finish (with bounded retries on transient 502/503/504/530,
            // matching Bridge's 15s finish idempotency cache per ONB-06)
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

            var encryptedResp: LoginV3FinishEncryptedResponseDto? = null
            var finishTransientRetries = 0
            while (encryptedResp == null) {
                var shouldDelayRetry = false
                finishClient.newCall(finishReq).execute().use { resp ->
                    val bodyStr = resp.body?.string().orEmpty()
                    val isFinishPwdMissing = resp.code == 503 &&
                        bodyStr.contains("PASSWORD_NOT_CONFIGURED", ignoreCase = true)
                    if (resp.isSuccessful) {
                        encryptedResp = WireJson.decodeFromString(
                            LoginV3FinishEncryptedResponseDto.serializer(),
                            bodyStr
                        )
                    } else if (
                        isTransientEnrollHttpStatus(resp.code) &&
                        !isFinishPwdMissing &&
                        finishTransientRetries < ENROLL_TRANSIENT_MAX_RETRIES
                    ) {
                        finishTransientRetries++
                        shouldDelayRetry = true
                    } else {
                        throw mapLoginV3HttpError(resp.code, bodyStr, isInitRoute = false)
                    }
                }
                if (shouldDelayRetry) {
                    delay(ENROLL_TRANSIENT_RETRY_DELAY_MS)
                }
            }
            val finalEncryptedResp = encryptedResp
                ?: throw LoginV3Exception.LaptopUnreachable(isRussian = isRu)

            val decryptedJson = E2eeCrypto.decryptLoginV3Response(
                kRespWrap = kRespWrap,
                challengeId = r1.challengeId,
                ivB64Url = finalEncryptedResp.iv,
                ctB64Url = finalEncryptedResp.ct
            )
            val finishData = WireJson.decodeFromString(EnrollFinishPlainResponseDto.serializer(), decryptedJson)
            require(finishData.deviceId.isNotBlank() && finishData.serverIdPub.isNotBlank()) {
                tr("Неполный ответ сервера при входе", "Incomplete server response during sign-in")
            }

            // Pinning invariant: serverIdPub in decrypted payload MUST match pinned bundle key
            if (finishData.serverIdPub.trim() != bundle.serverIdPub.trim()) {
                throw LoginV3Exception.ServerSignatureMismatch(isRu)
            }

            val finalLanUrl = finishData.lanUrl?.takeIf { SecuritySanitizer.isSafeBridgeUrl(it) }
            val finalLanPin = SecuritySanitizer.normalizeSpkiPin(finishData.lanSpkiSha256)
            // ONB-02 Part A: NEVER persist synthetic all-zero placeholder Gist URL!
            val validFinishDisc = finishData.discoveryUrl?.takeIf { TunnelDiscovery.extractGistId(it) != null }
            val finalDiscoveryUrl = validFinishDisc ?: bundle.discoveryUrl.takeIf { bundle.hasRealGist }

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
                        finishData.serverName.ifBlank { tr("Ноутбук", "PC") },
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
                    throw IOException(
                        tr(
                            "Не удалось получить список релизов GitHub (HTTP ${resp.code})",
                            "GitHub Releases error (HTTP ${resp.code})"
                        )
                    )
                }
                val raw = resp.body?.string().orEmpty()
                parsePublicGitHubReleaseApk(raw)
                    ?: throw IOException(
                        tr(
                            "Файл APK не найден в последнем релизе GitHub",
                            "Public APK asset not found in latest release"
                        )
                    )
            }
        }
    }

    suspend fun downloadPublicGitHubApk(
        downloadUrl: String,
        targetFile: File,
        expectedSha256: String,
        onProgress: (Int) -> Unit = {}
    ): Result<File> = withContext(Dispatchers.IO) {
        runCatching {
            val expectedNorm = normalizeRequiredApkSha256(expectedSha256)
                ?: throw IOException(
                    tr(
                        "Отсутствует корректная контрольная сумма SHA-256 релиза APK",
                        "Missing valid SHA-256 digest for release APK"
                    )
                )
            if (!downloadUrl.startsWith(ALLOWED_PUBLIC_GITHUB_DOWNLOAD_PREFIX)) {
                throw IOException(
                    tr("Отклонён недоверенный адрес загрузки APK", "Rejected untrusted APK download URL")
                )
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
                        throw IOException(
                            tr(
                                "Не удалось скачать обновление (HTTP ${resp.code})",
                                "Could not download update (HTTP ${resp.code})"
                            )
                        )
                    }
                    val body = resp.body ?: throw IOException(
                        tr("Пустой ответ при загрузке APK", "Empty APK response")
                    )
                    val contentLength = body.contentLength()
                    val digest = MessageDigest.getInstance("SHA-256")
                    var lastReportedPct = -1
                    var lastReportMs = 0L
                    body.byteStream().use { input ->
                        FileOutputStream(tmpFile).use { output ->
                            val buf = ByteArray(16_384)
                            var totalBytes = 0L
                            while (true) {
                                val read = input.read(buf)
                                if (read <= 0) break
                                totalBytes += read
                                if (totalBytes > MAX_APK_UPDATE_BYTES) {
                                    throw IOException(
                                        tr(
                                            "Размер файла обновления превышает лимит 50 МБ",
                                            "APK update exceeds 50 MB limit"
                                        )
                                    )
                                }
                                digest.update(buf, 0, read)
                                output.write(buf, 0, read)
                                if (contentLength > 0L) {
                                    val pct = ((totalBytes * 100L) / contentLength).toInt().coerceIn(0, 100)
                                    val nowMs = monotonicNowMs()
                                    if (pct != lastReportedPct &&
                                        (pct == 100 || pct - lastReportedPct >= 5 || nowMs - lastReportMs >= 250L)
                                    ) {
                                        lastReportedPct = pct
                                        lastReportMs = nowMs
                                        onProgress(pct)
                                    }
                                }
                            }
                        }
                    }
                    val actualSha = E2eeCrypto.toLowerHex(digest.digest())
                    if (actualSha != expectedNorm) {
                        tmpFile.delete()
                        throw IOException(
                            tr(
                                "Контрольная сумма APK не совпала с ожидаемой — загрузка отменена",
                                "APK SHA-256 checksum mismatch — download aborted"
                            )
                        )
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

    suspend fun downloadAppUpdateApk(
        targetFile: File,
        expectedSha256: String?,
        onProgress: (Int) -> Unit = {}
    ): Result<File> =
        withContext(Dispatchers.IO) {
            runCatching {
                // RT-V4-04: Fail closed before hitting the network if a valid 64-hex SHA-256 digest is absent
                val expectedNorm = normalizeRequiredApkSha256(expectedSha256)
                    ?: throw TerminalEndpointException(
                        tr(
                            "Отсутствует корректная контрольная сумма SHA-256 обновления — загрузка отменена",
                            "Missing valid update SHA-256 checksum — download aborted"
                        )
                    )

                val (baseUrl, cfg) = requireActiveEndpoint()
                val primaryClean = baseUrl.trim().trimEnd('/')
                val altUrl = listOfNotNull(cfg.lanUrl, cfg.remoteUrl)
                    .map { it.trim().trimEnd('/') }
                    .firstOrNull { it.isNotBlank() && it != primaryClean && SecuritySanitizer.isSafeBridgeUrl(it) }
                val endpoints = if (altUrl != null) listOf(primaryClean, altUrl) else listOf(primaryClean)

                var lastErr: IOException? = null
                for ((epIdx, epBase) in endpoints.withIndex()) {
                    try {
                        val file = downloadAppUpdateApkFromSingleEndpoint(
                            baseUrl = epBase,
                            cfg = cfg,
                            targetFile = targetFile,
                            expectedNorm = expectedNorm,
                            onProgress = onProgress
                        )
                        if (epIdx > 0) {
                            activeBaseUrl = epBase
                        }
                        return@runCatching file
                    } catch (err: IOException) {
                        lastErr = err
                        if (err is TerminalEndpointException || epIdx == endpoints.lastIndex) {
                            throw err
                        }
                    }
                }
                throw lastErr ?: IOException(
                    tr("Не удалось скачать обновление APK", "Could not download APK update")
                )
            }
        }

    private fun downloadAppUpdateApkFromSingleEndpoint(
        baseUrl: String,
        cfg: BridgeConnectionConfig,
        targetFile: File,
        expectedNorm: String,
        onProgress: (Int) -> Unit
    ): File {
        val fullUrl = "${baseUrl.trimEnd('/')}/api/app/update-apk"
        val isLanTarget = !cfg.lanUrl.isNullOrBlank() && baseUrl.trimEnd('/') == cfg.lanUrl.trimEnd('/')
        val client = restClientForUrl(baseUrl, cfg, readTimeoutSec = 90L).let { base ->
            if (isLanTarget) base.newBuilder().connectTimeout(LAN_RACE_CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS).build()
            else base
        }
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
                            throw TerminalEndpointException(
                                tr(
                                    "Проверьте синхронизацию времени на телефоне и ПК",
                                    "Check clock synchronization on your phone and PC"
                                )
                            )
                        }
                        if (authErr == null || authErr == "epoch_reset" || authErr == "timestamp_skew" || authErr == "nonce_replay") {
                            return@use false
                        }
                    }
                    if (cfg.isV2 && resp.code == 403 && authErr == "revoked") {
                        shouldStayConnected = false
                        _connectionState.value = _connectionState.value.copy(
                            phase = ConnectionPhase.DISCONNECTED,
                            lastError = tr(
                                "Доступ устройства отозван на ПК. Выполните привязку заново.",
                                "Device access was revoked on your PC. Please pair again."
                            )
                        )
                        throw TerminalEndpointException(
                            tr("Доступ устройства отозван на ПК", "Device access was revoked on your PC")
                        )
                    }
                    if (resp.code == 404) {
                        throw TerminalEndpointException(
                            tr(
                                "Файл обновления не найден на ПК (HTTP 404)",
                                "Update APK not found on PC (HTTP 404)"
                            )
                        )
                    }
                    if (!resp.isSuccessful) {
                        throw IOException(
                            tr(
                                "Не удалось скачать обновление (HTTP ${resp.code})",
                                "Could not download update (HTTP ${resp.code})"
                            )
                        )
                    }
                    val rawHeaderSha = resp.header("X-APK-SHA256")?.trim()
                    val headerSha = if (!rawHeaderSha.isNullOrEmpty()) {
                        normalizeRequiredApkSha256(rawHeaderSha)
                            ?: throw TerminalEndpointException(
                                tr(
                                    "Некорректный заголовок контрольной суммы APK — загрузка отменена",
                                    "Invalid APK checksum header — download aborted"
                                )
                            )
                    } else {
                        null
                    }
                    if (headerSha != null && headerSha != expectedNorm) {
                        throw TerminalEndpointException(
                            tr(
                                "Контрольная сумма APK не совпала с ожидаемой — загрузка отменена",
                                "APK checksum mismatch — download aborted"
                            )
                        )
                    }
                    val body = resp.body ?: throw IOException(
                        tr("Пустой ответ при загрузке APK", "Empty APK response")
                    )
                    val contentLength = body.contentLength()
                    val digest = MessageDigest.getInstance("SHA-256")
                    var lastReportedPct = -1
                    var lastReportMs = 0L
                    body.byteStream().use { input ->
                        FileOutputStream(tmpFile).use { output ->
                            val buf = ByteArray(16_384)
                            var totalBytes = 0L
                            while (true) {
                                val read = input.read(buf)
                                if (read <= 0) break
                                totalBytes += read
                                if (totalBytes > MAX_APK_UPDATE_BYTES) {
                                    throw TerminalEndpointException(
                                        tr(
                                            "Размер файла обновления превышает лимит 50 МБ",
                                            "APK update exceeds 50 MB limit"
                                        )
                                    )
                                }
                                digest.update(buf, 0, read)
                                output.write(buf, 0, read)
                                if (contentLength > 0L) {
                                    val pct = ((totalBytes * 100L) / contentLength).toInt().coerceIn(0, 100)
                                    val nowMs = monotonicNowMs()
                                    if (pct != lastReportedPct &&
                                        (pct == 100 || pct - lastReportedPct >= 5 || nowMs - lastReportMs >= 250L)
                                    ) {
                                        lastReportedPct = pct
                                        lastReportMs = nowMs
                                        onProgress(pct)
                                    }
                                }
                            }
                        }
                    }
                    val actualSha = E2eeCrypto.toLowerHex(digest.digest())
                    if (actualSha != expectedNorm || (headerSha != null && actualSha != headerSha)) {
                        tmpFile.delete()
                        throw TerminalEndpointException(
                            tr(
                                "Контрольная сумма APK не совпала с ожидаемой — загрузка отменена",
                                "APK SHA-256 checksum mismatch — download aborted"
                            )
                        )
                    }
                    if (targetFile.exists()) targetFile.delete()
                    if (!tmpFile.renameTo(targetFile)) {
                        tmpFile.copyTo(targetFile, overwrite = true)
                        tmpFile.delete()
                    }
                    true
                }
                if (downloaded) return targetFile
            }
            throw IOException(
                tr(
                    "Не удалось загрузить обновление после повторной подписи",
                    "Could not download update after re-signing"
                )
            )
        } catch (err: Throwable) {
            runCatching { tmpFile.delete() }
            throw err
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
        val cfg = activeConfig ?: throw IllegalStateException(
            tr("Приложение не подключено к ПК", "App is not connected to your PC")
        )
        val url = activeBaseUrl ?: cfg.primaryUrl() ?: throw IllegalStateException(
            tr("Нет адреса сервера", "Server address is missing")
        )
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
        private val WINDOW_ID_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
        private val SHA256_HEX_REGEX = Regex("^[0-9a-f]{64}$")
        private val RAW_SOCKET_ADDR_REGEX = Regex("(/\\d{1,3}(?:\\.\\d{1,3}){3}(?::\\d+)?|\\b\\d{1,3}(?:\\.\\d{1,3}){3}:\\d+\\b)")

        internal fun mapArtifactHttpError(code: Int, isRussian: Boolean = true): String = when (code) {
            400 -> if (isRussian) "Некорректный запрос предпросмотра" else "Invalid preview request"
            404 -> if (isRussian) "Файл предпросмотра не найден на ПК" else "Preview file not found on PC"
            413 -> if (isRussian) "Файл слишком большой для предпросмотра" else "File is too large to preview"
            415 -> if (isRussian) "Неподдерживаемый формат файла" else "Unsupported file format"
            else -> if (isRussian) "Ошибка загрузки предпросмотра (HTTP $code)" else "Preview load error (HTTP $code)"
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
         * - On pure cellular (`!hasWifiTransport`), skips unreachable non-loopback LAN candidates when `remoteUrl` exists (`NET-03`).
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
            udpHitRttMs: Long?,
            hasWifiTransport: Boolean = true
        ): List<WsRaceCandidate> {
            val effectiveLanUrl = if (
                !hasWifiTransport &&
                remoteUrl != null &&
                lanUrl != null &&
                !isLoopbackBaseUrl(lanUrl)
            ) {
                null
            } else {
                lanUrl
            }
            val preferRemoteOrder = (preferRemote || isSystemVpnActive) && udpHitRttMs == null
            return buildList {
                if (effectiveLanUrl != null && remoteUrl != null && effectiveLanUrl != remoteUrl) {
                    if (preferRemoteOrder) {
                        add(WsRaceCandidate(remoteUrl, isRemote = true, staggerMs = 0L))
                        if (hasLanPin || !isV2) {
                            add(WsRaceCandidate(effectiveLanUrl, isRemote = false, staggerMs = REMOTE_FIRST_LAN_STAGGER_MS))
                        }
                    } else {
                        add(WsRaceCandidate(effectiveLanUrl, isRemote = false, staggerMs = 0L))
                        add(WsRaceCandidate(remoteUrl, isRemote = true, staggerMs = HAPPY_EYEBALLS_STAGGER_MS))
                    }
                } else if (effectiveLanUrl != null) {
                    add(WsRaceCandidate(effectiveLanUrl, isRemote = false, staggerMs = 0L))
                } else if (remoteUrl != null) {
                    add(WsRaceCandidate(remoteUrl, isRemote = true, staggerMs = 0L))
                }
            }
        }

        /**
         * Sanitizes non-terminal `enrollV2` failures (`ONB-04`), stripping raw private IP/port
         * socket addresses and returning localized RU/EN troubleshooting copy.
         */
        internal fun formatFriendlyEnrollError(
            err: Throwable?,
            isRussian: Boolean = true
        ): IOException {
            if (err is EnrollmentTerminalException) return err
            val raw = err?.message.orEmpty()
            val lower = raw.lowercase()
            return when {
                err is UnknownHostException || lower.contains("unable to resolve host") -> IOException(
                    if (isRussian) {
                        "Не удалось найти адрес ПК. Проверьте интернет на телефоне и ПК."
                    } else {
                        "Could not resolve your PC address. Check internet access on both devices."
                    }
                )
                err is SSLException || lower.contains("ssl") || lower.contains("tls") || lower.contains("certificate") -> IOException(
                    if (isRussian) {
                        "Ошибка защищённого соединения. Если включён VPN или сеть блокирует туннель, попробуйте переключить сеть."
                    } else {
                        "Secure connection failed. If a VPN or network filter is active, try switching networks."
                    }
                )
                err is SocketTimeoutException || lower.contains("timed out") || lower.contains("timeout") -> IOException(
                    if (isRussian) {
                        "ПК не ответил вовремя. Убедитесь, что мост запущен и QR-код на экране актуален."
                    } else {
                        "PC did not respond in time. Make sure the bridge is running and the QR code is current."
                    }
                )
                RAW_SOCKET_ADDR_REGEX.containsMatchIn(raw) || err is ConnectException || err is SocketException -> IOException(
                    if (isRussian) {
                        "Не удалось подключиться к ПК. Убедитесь, что мост запущен и есть интернет."
                    } else {
                        "Could not reach your PC. Make sure the bridge is running and online."
                    }
                )
                else -> IOException(
                    if (isRussian) {
                        "Не удалось подключиться к ПК. Убедитесь, что мост запущен и есть интернет."
                    } else {
                        "Could not reach your PC. Make sure the bridge is running and online."
                    }
                )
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
         * v1.0.9: Extracts a human-readable error message (`messageRu` / `message` / `error`)
         * from Bridge HTTP error JSON instead of surfacing raw JSON strings in mobile UI banners.
         */
        internal fun extractServerErrorMessage(bodyStr: String, isRussian: Boolean = true): String? {
            val trimmed = bodyStr.trim()
            if (trimmed.isEmpty()) return null
            val extracted = runCatching {
                val obj = WireJson.parseToJsonElement(trimmed).jsonObject
                fun readStringField(key: String): String? =
                    (obj[key] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.takeIf { it.isNotEmpty() }

                val localized = if (isRussian) readStringField("messageRu") else null
                localized ?: readStringField("message") ?: readStringField("error")
            }.getOrNull()
            return extracted
                ?.replace(Regex("[\\r\\n\\t]+"), " ")
                ?.replace(Regex(" {2,}"), " ")
                ?.trim()
                ?.take(280)
                ?.takeIf { it.isNotEmpty() }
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
