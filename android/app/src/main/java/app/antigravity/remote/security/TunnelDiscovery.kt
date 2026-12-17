package app.antigravity.remote.security

import app.antigravity.remote.data.DiscoveryBundleV3Dto
import app.antigravity.remote.data.WireJson
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

@Serializable
data class RelayDiscoveryInnerPayloadDto(
    val v: Int = 0,
    val seq: Long = 0L,
    val ts: Long = 0L,
    val remoteUrl: String? = null,
    val lanUrl: String? = null,
    val lanSpkiSha256: String? = null,
    val sig: String? = null
)

@Serializable
data class EncryptedDiscoverySlotDto(
    val s: String = "",
    val iv: String = "",
    val ct: String = ""
)

@Serializable
data class EncryptedDiscoveryDocumentDto(
    val v: Int = 1,
    val updatedAt: Long = 0L,
    val slots: List<EncryptedDiscoverySlotDto> = emptyList()
)

@Serializable
data class DecryptedTunnelPointerDto(
    val remoteUrl: String = "",
    val lanUrl: String? = null,
    val lanSpkiSha256: String? = null,
    val serverName: String = "",
    val seq: Long = 0L,
    val ts: Long = 0L
)

data class DiscoveryFetchResult(
    val pointer: DecryptedTunnelPointerDto? = null,
    val notModified: Boolean = false,
    val etag: String? = null,
    val rawFallbackUrl: String? = null,
    val rateLimitRemaining: Int? = null,
    val rateLimitResetEpochSec: Long? = null,
    val httpStatus: Int = 0
)

/**
 * Resolves rotated Quick Tunnel (`*.trycloudflare.com`) URLs automatically without QR re-scanning.
 * Supports:
 * - v2 AAD-authenticated slots (`arl-disc-v2|<gistId>|<slotId>|2`) with monotonic `seq`, strict
 *   remoteUrl allowlist, ETag conditional GET, and X-RateLimit-Aware commitless raw fallback (`#14`).
 * - Legacy v1 slots for pre-upgrade compatibility.
 */
object TunnelDiscovery {

    const val SYNTHETIC_PLACEHOLDER_GIST_ID = "00000000000000000000000000000000"

    val DEFAULT_DISCOVERY_RELAYS: List<String> = listOf(
        "wss://nos.lol",
        "wss://relay.primal.net",
        "wss://nostr.mom",
        "wss://nostr.oxtr.dev",
        "wss://relay.snort.social",
        "wss://offchain.pub"
    )

    private val GIST_API_ID_REGEX = Regex("/gists/([0-9a-fA-F]{16,64})(?:$|[/?#])")
    private val RAW_COMMIT_URL_REGEX = Regex("^(https://gist\\.githubusercontent\\.com/[^/]+/[0-9a-fA-F]{16,64}/raw)/[0-9a-fA-F]{7,64}/(.+)$")

    fun isSyntheticPlaceholderGistId(gistId: String?): Boolean {
        val clean = gistId?.trim().orEmpty()
        return clean.isEmpty() || clean.all { it == '0' }
    }

    fun extractGistId(discoveryUrl: String?): String? {
        if (discoveryUrl.isNullOrBlank()) return null
        val id = GIST_API_ID_REGEX.find(discoveryUrl.trim())?.groupValues?.getOrNull(1)?.lowercase()
        return id?.takeUnless { isSyntheticPlaceholderGistId(it) }
    }

    /**
     * Derives the commitless raw fallback URL (`gist.githubusercontent.com/<owner>/<gistId>/raw/<file>`)
     * by stripping `/<commit-sha>/` from GitHub API `files["antigravity-sync.json"].raw_url`.
     */
    fun extractCommitlessRawUrl(rawApiBody: String): String? = runCatching {
        val root = WireJson.parseToJsonElement(rawApiBody).jsonObject
        val filesObj = root["files"] as? JsonObject ?: return null
        val fileObj = (filesObj["antigravity-sync.json"] as? JsonObject)
            ?: (filesObj.values.firstOrNull() as? JsonObject)
            ?: return null
        val rawUrl = fileObj["raw_url"]?.jsonPrimitive?.content?.trim() ?: return null
        val match = RAW_COMMIT_URL_REGEX.matchEntire(rawUrl)
        if (match != null) {
            "${match.groupValues[1]}/${match.groupValues[2]}"
        } else if (rawUrl.startsWith("https://gist.githubusercontent.com/", ignoreCase = true)) {
            rawUrl
        } else {
            null
        }
    }.getOrNull()

    // =========================================================================
    // v3 Zero-QR Locator Slot Decryption (`RT-V3-01`, `QA-V3-05`, #48 §2)
    // =========================================================================

    fun decryptDiscoveryJsonV3Locator(
        rawDocumentJson: String,
        gistId: String,
        locSlotId: String,
        kLocDisc: ByteArray,
        minSeq: Long = 0L,
        pinnedCustomHost: String? = null
    ): DecryptedTunnelPointerDto? = runCatching {
        val doc = WireJson.decodeFromString(EncryptedDiscoveryDocumentDto.serializer(), rawDocumentJson)
        if (doc.v != 2 || doc.slots.isEmpty()) return null

        val cleanGistId = gistId.trim().lowercase()
        val cleanSlotId = locSlotId.trim().lowercase()
        val matched = doc.slots.firstOrNull { it.s.equals(cleanSlotId, ignoreCase = true) } ?: return null
        if (matched.iv.isBlank() || matched.ct.isBlank()) return null

        val iv = E2eeCrypto.b64StdDecode(matched.iv)
        val combined = E2eeCrypto.b64StdDecode(matched.ct)
        if (iv.size != 12 || combined.size <= 16) return null

        val aad = E2eeCrypto.utf8("arl-disc-v3|$cleanGistId|$cleanSlotId|3")
        val plainBytes = E2eeCrypto.aesGcmDecrypt(kLocDisc, iv, combined, aad)
        val pointer = WireJson.decodeFromString(
            DecryptedTunnelPointerDto.serializer(),
            String(plainBytes, StandardCharsets.UTF_8)
        )
        val cleanRemote = pointer.remoteUrl.trim().trimEnd('/')
        if (!SecuritySanitizer.isSafeDiscoveryRemoteUrl(cleanRemote, pinnedCustomHost)) return null
        if (pointer.seq < minSeq) return null

        // RT-V3-01: locator slot strictly returns remoteUrl, seq, ts (never trusting LAN hints from unauthenticated locator)
        DecryptedTunnelPointerDto(
            remoteUrl = cleanRemote,
            lanUrl = null,
            lanSpkiSha256 = null,
            serverName = "",
            seq = pointer.seq,
            ts = pointer.ts
        )
    }.getOrNull()

    fun fetchV3LocatorPointer(
        client: OkHttpClient,
        bundle: DiscoveryBundleV3Dto,
        minSeq: Long = 0L,
        pinnedCustomHost: String? = null,
        cachedEtag: String? = null,
        apiBlockedUntilEpochSec: Long = 0L
    ): DiscoveryFetchResult {
        val cleanGist = bundle.gistId.trim().lowercase()
        if (isSyntheticPlaceholderGistId(cleanGist)) return DiscoveryFetchResult()
        val kLocRaw = runCatching { E2eeCrypto.b64UrlDecode(bundle.kLoc) }.getOrNull() ?: return DiscoveryFetchResult()
        if (kLocRaw.size != 32) {
            kLocRaw.fill(0)
            return DiscoveryFetchResult()
        }
        val locSlotId = E2eeCrypto.deriveV3LocSlotId(cleanGist)
        val kLocDisc = E2eeCrypto.deriveV3LocDiscKey(kLocRaw, cleanGist)
        val coldStartRaw = bundle.coldStartRawFallbackUrl

        return try {
            val nowSec = System.currentTimeMillis() / 1000L
            val useApiFirst = nowSec >= apiBlockedUntilEpochSec
            val decryptFn: (String) -> DecryptedTunnelPointerDto? = { syncJson ->
                decryptDiscoveryJsonV3Locator(syncJson, cleanGist, locSlotId, kLocDisc, minSeq, pinnedCustomHost)
            }

            if (useApiFirst) {
                val apiOutcome = executeDiscoveryRequest(
                    client = client,
                    url = bundle.discoveryUrl,
                    isGitHubApi = true,
                    etag = cachedEtag,
                    decrypt = decryptFn
                )
                if (apiOutcome.notModified || apiOutcome.pointer != null) {
                    return apiOutcome.copy(rawFallbackUrl = apiOutcome.rawFallbackUrl ?: coldStartRaw)
                }
                val shouldFallback = apiOutcome.httpStatus == 403 ||
                    apiOutcome.httpStatus == 429 ||
                    apiOutcome.httpStatus == 0 ||
                    apiOutcome.httpStatus >= 500 ||
                    (apiOutcome.rateLimitRemaining != null && apiOutcome.rateLimitRemaining <= 5)
                val fallbackTarget = apiOutcome.rawFallbackUrl ?: coldStartRaw
                if (shouldFallback && !fallbackTarget.isNullOrBlank()) {
                    val rawOutcome = executeDiscoveryRequest(
                        client = client,
                        url = fallbackTarget,
                        isGitHubApi = false,
                        etag = null,
                        decrypt = decryptFn
                    )
                    return rawOutcome.copy(
                        etag = apiOutcome.etag ?: cachedEtag,
                        rawFallbackUrl = fallbackTarget,
                        rateLimitRemaining = apiOutcome.rateLimitRemaining,
                        rateLimitResetEpochSec = apiOutcome.rateLimitResetEpochSec
                    )
                }
                return apiOutcome.copy(rawFallbackUrl = apiOutcome.rawFallbackUrl ?: coldStartRaw)
            }

            if (!coldStartRaw.isNullOrBlank()) {
                val rawOutcome = executeDiscoveryRequest(
                    client = client,
                    url = coldStartRaw,
                    isGitHubApi = false,
                    etag = null,
                    decrypt = decryptFn
                )
                return rawOutcome.copy(
                    etag = cachedEtag,
                    rawFallbackUrl = coldStartRaw,
                    rateLimitResetEpochSec = apiBlockedUntilEpochSec
                )
            }
            DiscoveryFetchResult(rateLimitResetEpochSec = apiBlockedUntilEpochSec)
        } finally {
            kLocRaw.fill(0)
            kLocDisc.fill(0)
        }
    }

    // =========================================================================
    // v2 AAD-Authenticated Slot Decryption (Section C)
    // =========================================================================

    fun decryptDiscoveryJsonV2(
        rawDocumentJson: String,
        gistId: String,
        slotId: String,
        aesKey: ByteArray,
        minSeq: Long = 0L,
        pinnedCustomHost: String? = null
    ): DecryptedTunnelPointerDto? = runCatching {
        val doc = WireJson.decodeFromString(EncryptedDiscoveryDocumentDto.serializer(), rawDocumentJson)
        if (doc.v != 2 || doc.slots.isEmpty()) return null

        val cleanGistId = gistId.trim().lowercase()
        val cleanSlotId = slotId.trim().lowercase()
        val matched = doc.slots.firstOrNull { it.s.equals(cleanSlotId, ignoreCase = true) } ?: return null
        if (matched.iv.isBlank() || matched.ct.isBlank()) return null

        val iv = E2eeCrypto.b64StdDecode(matched.iv)
        val combined = E2eeCrypto.b64StdDecode(matched.ct)
        if (iv.size != 12 || combined.size <= 16) return null

        val aad = E2eeCrypto.utf8("arl-disc-v2|$cleanGistId|$cleanSlotId|2")
        val plainBytes = E2eeCrypto.aesGcmDecrypt(aesKey, iv, combined, aad)
        val pointer = WireJson.decodeFromString(
            DecryptedTunnelPointerDto.serializer(),
            String(plainBytes, StandardCharsets.UTF_8)
        )
        val cleanRemote = pointer.remoteUrl.trim().trimEnd('/')
        if (!SecuritySanitizer.isSafeDiscoveryRemoteUrl(cleanRemote, pinnedCustomHost)) return null
        if (pointer.seq < minSeq) return null

        val safeLan = pointer.lanUrl?.trim()?.trimEnd('/')?.takeIf { SecuritySanitizer.isSafeBridgeUrl(it) }
        val safePin = SecuritySanitizer.normalizeSpkiPin(pointer.lanSpkiSha256)
        pointer.copy(
            remoteUrl = cleanRemote,
            lanUrl = safeLan,
            lanSpkiSha256 = safePin
        )
    }.getOrNull()

    fun fetchV2TunnelPointer(
        client: OkHttpClient,
        discoveryUrl: String,
        gistId: String,
        slotId: String,
        aesKey: ByteArray,
        minSeq: Long = 0L,
        pinnedCustomHost: String? = null,
        cachedEtag: String? = null,
        rawFallbackUrl: String? = null,
        apiBlockedUntilEpochSec: Long = 0L
    ): DiscoveryFetchResult {
        if (isSyntheticPlaceholderGistId(gistId) || extractGistId(discoveryUrl) == null) {
            return DiscoveryFetchResult()
        }
        val nowSec = System.currentTimeMillis() / 1000L
        val useApiFirst = nowSec >= apiBlockedUntilEpochSec

        if (useApiFirst) {
            val apiOutcome = executeDiscoveryRequest(
                client = client,
                url = discoveryUrl,
                isGitHubApi = true,
                etag = cachedEtag,
                decrypt = { syncJson ->
                    decryptDiscoveryJsonV2(syncJson, gistId, slotId, aesKey, minSeq, pinnedCustomHost)
                }
            )
            if (apiOutcome.notModified || apiOutcome.pointer != null) {
                return apiOutcome
            }
            val shouldFallback = apiOutcome.httpStatus == 403 ||
                apiOutcome.httpStatus == 429 ||
                apiOutcome.httpStatus == 0 ||
                apiOutcome.httpStatus >= 500 ||
                (apiOutcome.rateLimitRemaining != null && apiOutcome.rateLimitRemaining <= 5)
            val fallbackTarget = apiOutcome.rawFallbackUrl ?: rawFallbackUrl
            if (shouldFallback && !fallbackTarget.isNullOrBlank()) {
                val rawOutcome = executeDiscoveryRequest(
                    client = client,
                    url = fallbackTarget,
                    isGitHubApi = false,
                    etag = null,
                    decrypt = { syncJson ->
                        decryptDiscoveryJsonV2(syncJson, gistId, slotId, aesKey, minSeq, pinnedCustomHost)
                    }
                )
                return rawOutcome.copy(
                    etag = apiOutcome.etag ?: cachedEtag,
                    rawFallbackUrl = fallbackTarget,
                    rateLimitRemaining = apiOutcome.rateLimitRemaining,
                    rateLimitResetEpochSec = apiOutcome.rateLimitResetEpochSec
                )
            }
            return apiOutcome
        }

        if (!rawFallbackUrl.isNullOrBlank()) {
            val rawOutcome = executeDiscoveryRequest(
                client = client,
                url = rawFallbackUrl,
                isGitHubApi = false,
                etag = null,
                decrypt = { syncJson ->
                    decryptDiscoveryJsonV2(syncJson, gistId, slotId, aesKey, minSeq, pinnedCustomHost)
                }
            )
            return rawOutcome.copy(
                etag = cachedEtag,
                rawFallbackUrl = rawFallbackUrl,
                rateLimitResetEpochSec = apiBlockedUntilEpochSec
            )
        }

        return DiscoveryFetchResult(rateLimitResetEpochSec = apiBlockedUntilEpochSec)
    }

    private fun executeDiscoveryRequest(
        client: OkHttpClient,
        url: String,
        isGitHubApi: Boolean,
        etag: String?,
        decrypt: (String) -> DecryptedTunnelPointerDto?
    ): DiscoveryFetchResult {
        val cleanUrl = url.trim()
        if (!cleanUrl.startsWith("https://", ignoreCase = true)) return DiscoveryFetchResult()

        return runCatching {
            val reqBuilder = Request.Builder()
                .url(cleanUrl)
                .header("Cache-Control", "no-cache")
                .get()
            if (isGitHubApi) {
                reqBuilder.header("Accept", "application/vnd.github+json")
                if (!etag.isNullOrBlank()) {
                    reqBuilder.header("If-None-Match", etag)
                }
            }

            client.newCall(reqBuilder.build()).execute().use { resp ->
                val remaining = resp.header("X-RateLimit-Remaining")?.trim()?.toIntOrNull()
                val resetSec = resp.header("X-RateLimit-Reset")?.trim()?.toLongOrNull()
                val respEtag = resp.header("ETag")?.trim()?.takeIf { it.isNotEmpty() }

                if (resp.code == 304) {
                    return@use DiscoveryFetchResult(
                        notModified = true,
                        etag = respEtag ?: etag,
                        rateLimitRemaining = remaining,
                        rateLimitResetEpochSec = resetSec,
                        httpStatus = 304
                    )
                }
                if (!resp.isSuccessful) {
                    return@use DiscoveryFetchResult(
                        etag = respEtag ?: etag,
                        rateLimitRemaining = remaining,
                        rateLimitResetEpochSec = resetSec,
                        httpStatus = resp.code
                    )
                }

                val body = resp.body?.string().orEmpty()
                if (body.isBlank() || body.length > 512_000) {
                    return@use DiscoveryFetchResult(
                        etag = respEtag ?: etag,
                        rateLimitRemaining = remaining,
                        rateLimitResetEpochSec = resetSec,
                        httpStatus = resp.code
                    )
                }

                val derivedRaw = if (isGitHubApi) extractCommitlessRawUrl(body) else null
                val syncJson = extractInnerSyncJson(body)
                val pointer = syncJson?.let(decrypt)
                DiscoveryFetchResult(
                    pointer = pointer,
                    etag = respEtag ?: etag,
                    rawFallbackUrl = derivedRaw,
                    rateLimitRemaining = remaining,
                    rateLimitResetEpochSec = resetSec,
                    httpStatus = resp.code
                )
            }
        }.getOrDefault(DiscoveryFetchResult())
    }

    // =========================================================================
    // Legacy v1 Discovery Support (Pre-Upgrade Compatibility)
    // =========================================================================

    fun computeSlotId(deviceId: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("arl-slot-v1|${deviceId.trim()}".toByteArray(StandardCharsets.UTF_8))
        return E2eeCrypto.toLowerHex(digest).substring(0, 16)
    }

    fun deriveAesKey(bearerToken: String): ByteArray {
        val tokenHashHex = E2eeCrypto.toLowerHex(
            MessageDigest.getInstance("SHA-256")
                .digest(bearerToken.trim().toByteArray(StandardCharsets.UTF_8))
        )
        return MessageDigest.getInstance("SHA-256")
            .digest("arl-disc-key-v1|$tokenHashHex".toByteArray(StandardCharsets.UTF_8))
    }

    fun decryptDiscoveryJson(
        rawDocumentJson: String,
        deviceId: String,
        bearerToken: String
    ): DecryptedTunnelPointerDto? = runCatching {
        val doc = WireJson.decodeFromString(EncryptedDiscoveryDocumentDto.serializer(), rawDocumentJson)
        if (doc.v != 1 || doc.slots.isEmpty()) return null

        val targetSlot = computeSlotId(deviceId)
        val matched = doc.slots.firstOrNull { it.s == targetSlot } ?: return null
        if (matched.iv.isBlank() || matched.ct.isBlank()) return null

        val iv = Base64.getDecoder().decode(matched.iv)
        val combined = Base64.getDecoder().decode(matched.ct)
        if (iv.size != 12 || combined.size <= 16) return null

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(deriveAesKey(bearerToken), "AES")
        cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, iv))
        val plainBytes = cipher.doFinal(combined)
        val pointer = WireJson.decodeFromString(
            DecryptedTunnelPointerDto.serializer(),
            String(plainBytes, StandardCharsets.UTF_8)
        )
        val cleanUrl = pointer.remoteUrl.trim().trimEnd('/')
        if (!SecuritySanitizer.isSafeDiscoveryRemoteUrl(cleanUrl)) return null
        pointer.copy(remoteUrl = cleanUrl)
    }.getOrNull()

    fun fetchLatestTunnelUrl(
        client: OkHttpClient,
        discoveryUrl: String,
        deviceId: String,
        bearerToken: String
    ): DecryptedTunnelPointerDto? = executeDiscoveryRequest(
        client = client,
        url = discoveryUrl,
        isGitHubApi = true,
        etag = null,
        decrypt = { syncJson -> decryptDiscoveryJson(syncJson, deviceId, bearerToken) }
    ).pointer

    internal fun extractInnerSyncJson(rawBody: String): String? = runCatching {
        val root = WireJson.parseToJsonElement(rawBody).jsonObject
        val filesObj = root["files"] as? JsonObject
        if (filesObj != null) {
            val fileObj = (filesObj["antigravity-sync.json"] as? JsonObject)
                ?: (filesObj.values.firstOrNull() as? JsonObject)
            fileObj?.get("content")?.jsonPrimitive?.content
        } else {
            rawBody
        }
    }.getOrNull()
}

/**
 * Zero-Config Eternal Cross-Reboot Relay Discovery (`ARL Relay Discovery v1`):
 * Queries public NIP-33 (`kind: 30078`) WSS relays in parallel for encrypted, ECDSA-signed
 * endpoint pointers using deterministic HKDF-SHA256 + pure-JVM `BigInteger` secp256k1 slots
 * (zero external crypto dependencies, zero metadata leakage).
 */
object RelayDiscoveryClient {

    const val DEFAULT_TIMEOUT_MS: Long = 3_500L
    private const val HIGHER_SEQ_GRACE_MS: Long = 600L
    private const val NIP33_KIND_APP_DATA: Int = 30078
    internal const val MAX_RAW_WS_FRAME_CHARS: Int = 16_384
    internal const val MAX_RX_FRAMES_PER_SOCKET: Int = 16
    // v1.0.9 (Opus L1): Reject relay events stamped too far in the future to mitigate slot-squatting DoS
    internal const val MAX_FUTURE_CREATED_AT_SKEW_SEC: Long = 600L
    private const val MAX_EVENT_CONTENT_CHARS: Int = 16_384
    private const val CONTENT_PREFIX: String = "arl1:"
    private const val LOC_SLOT_DOMAIN: String = "arl-relay-v1|loc"

    private val SECP256K1_P = BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
    private val SECP256K1_N = BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
    private val SECP256K1_GX = BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
    private val SECP256K1_GY = BigInteger("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
    private val TWO = BigInteger.valueOf(2L)
    private val THREE = BigInteger.valueOf(3L)

    private data class SecpPoint(val x: BigInteger, val y: BigInteger)

    class RelaySlotSpec(
        val domain: String,
        val pubKeyHex: String,
        val dTagHex: String,
        val aesKey: ByteArray,
        val serverIdPubDer: ByteArray? = null
    ) {
        fun zeroize() {
            aesKey.fill(0)
        }
    }

    private fun pointAdd(p1: SecpPoint?, p2: SecpPoint?): SecpPoint? {
        if (p1 == null) return p2
        if (p2 == null) return p1
        val lambda = if (p1.x == p2.x) {
            if (p1.y != p2.y || p1.y.signum() == 0) return null
            val num = THREE.multiply(p1.x).multiply(p1.x).mod(SECP256K1_P)
            val den = TWO.multiply(p1.y).mod(SECP256K1_P)
            num.multiply(den.modInverse(SECP256K1_P)).mod(SECP256K1_P)
        } else {
            val num = p2.y.subtract(p1.y).mod(SECP256K1_P)
            val den = p2.x.subtract(p1.x).mod(SECP256K1_P)
            num.multiply(den.modInverse(SECP256K1_P)).mod(SECP256K1_P)
        }
        val rx = lambda.multiply(lambda).subtract(p1.x).subtract(p2.x).mod(SECP256K1_P)
        val ry = lambda.multiply(p1.x.subtract(rx)).subtract(p1.y).mod(SECP256K1_P)
        return SecpPoint(rx, ry)
    }

    internal fun secp256k1PublicKeyXHex(scalar: BigInteger): String {
        require(scalar.signum() > 0 && scalar < SECP256K1_N) { "secp256k1 scalar out of range" }
        var result: SecpPoint? = null
        var addend: SecpPoint? = SecpPoint(SECP256K1_GX, SECP256K1_GY)
        var k = scalar
        while (k.signum() > 0) {
            if (k.testBit(0)) {
                result = pointAdd(result, addend)
            }
            addend = pointAdd(addend, addend)
            k = k.shiftRight(1)
        }
        val pt = result ?: throw IllegalStateException("secp256k1 scalar multiplication yielded infinity")
        return pt.x.toString(16).lowercase().padStart(64, '0')
    }

    fun deriveSlot(
        ikm: ByteArray,
        salt: ByteArray,
        domain: String,
        serverIdPubDer: ByteArray? = null
    ): RelaySlotSpec {
        require(ikm.size == 32) { "Relay slot ikm must be 32 bytes" }
        val rawScalar = E2eeCrypto.hkdfSha256(ikm, salt, E2eeCrypto.utf8("$domain|secp256k1"), 32)
        val d0 = try {
            BigInteger(1, rawScalar).mod(SECP256K1_N.subtract(BigInteger.ONE)).add(BigInteger.ONE)
        } finally {
            rawScalar.fill(0)
        }
        val pubKeyHex = secp256k1PublicKeyXHex(d0)
        val dTagHex = E2eeCrypto.toLowerHex(
            E2eeCrypto.hkdfSha256(ikm, salt, E2eeCrypto.utf8("$domain|d-tag"), 16)
        )
        val aesKey = E2eeCrypto.hkdfSha256(ikm, salt, E2eeCrypto.utf8("$domain|aes-gcm"), 32)
        return RelaySlotSpec(
            domain = domain,
            pubKeyHex = pubKeyHex,
            dTagHex = dTagHex,
            aesKey = aesKey,
            serverIdPubDer = serverIdPubDer
        )
    }

    fun deriveDevSlot(
        deviceDiscKeyB64Url: String,
        serverIdPubSpkiB64: String,
        deviceId: String
    ): RelaySlotSpec? = runCatching {
        val cleanId = deviceId.trim()
        if (cleanId.isEmpty()) return null
        val ikm = E2eeCrypto.b64UrlDecode(deviceDiscKeyB64Url)
        val spkiDer = E2eeCrypto.b64StdDecode(serverIdPubSpkiB64)
        try {
            if (ikm.size != 32 || spkiDer.size < 64) return null
            val salt = E2eeCrypto.sha256(spkiDer)
            deriveSlot(
                ikm = ikm,
                salt = salt,
                domain = "arl-relay-v1|dev|$cleanId",
                serverIdPubDer = spkiDer
            )
        } finally {
            ikm.fill(0)
        }
    }.getOrNull()

    fun deriveLocSlot(
        kLocB64Url: String,
        serverIdPubSpkiB64: String
    ): RelaySlotSpec? = runCatching {
        val ikm = E2eeCrypto.b64UrlDecode(kLocB64Url)
        val spkiDer = E2eeCrypto.b64StdDecode(serverIdPubSpkiB64)
        try {
            if (ikm.size != 32 || spkiDer.size < 64) return null
            val salt = E2eeCrypto.sha256(spkiDer)
            deriveSlot(
                ikm = ikm,
                salt = salt,
                domain = "arl-relay-v1|loc",
                serverIdPubDer = spkiDer
            )
        } finally {
            ikm.fill(0)
        }
    }.getOrNull()

    fun deriveBootSlot(
        mkBytes: ByteArray,
        keyId: String
    ): RelaySlotSpec? = runCatching {
        val cleanKeyId = keyId.trim().lowercase()
        if (mkBytes.size != 32 || cleanKeyId.isEmpty()) return null
        deriveSlot(
            ikm = mkBytes,
            salt = E2eeCrypto.utf8("arl-v2-relay-boot-salt"),
            domain = "arl-relay-v1|boot|$cleanKeyId",
            serverIdPubDer = null
        )
    }.getOrNull()

    fun buildReqFrame(slot: RelaySlotSpec, subId: String = "r1"): String =
        """["REQ","$subId",{"kinds":[$NIP33_KIND_APP_DATA],"authors":["${slot.pubKeyHex}"],"#d":["${slot.dTagHex}"],"limit":1}]"""

    fun buildCanonicalSigInput(
        domain: String,
        seq: Long,
        ts: Long,
        remoteUrl: String?,
        lanUrl: String?,
        lanSpkiSha256: String?
    ): String = "arl-relay-sig-v1|$domain|$seq|$ts|${remoteUrl.orEmpty()}|${lanUrl.orEmpty()}|${lanSpkiSha256.orEmpty()}"

    internal fun decryptAndVerifyRelayEvent(
        eventObj: JsonObject,
        slot: RelaySlotSpec,
        lastSeenSeq: Long = 0L,
        currentRemoteUrl: String? = null,
        pinnedCustomHost: String? = null,
        stripLanHints: Boolean = false,
        allowLoopbackHttpForTest: Boolean = false,
        nowSec: Long = System.currentTimeMillis() / 1000L
    ): DecryptedTunnelPointerDto? = runCatching {
        // RT-R1-07: Require explicit non-null integer kind == 30078
        val kindPrim = eventObj["kind"]?.jsonPrimitive
        if (kindPrim == null || kindPrim.isString || kindPrim.intOrNull != NIP33_KIND_APP_DATA) return null

        // v1.0.10 (Opus L1 / QA-F3): Require explicit non-null integer created_at > 0 and within future skew bound
        val createdAtPrim = eventObj["created_at"]?.jsonPrimitive
        val createdAtSec = if (createdAtPrim == null || createdAtPrim.isString) null else createdAtPrim.longOrNull
        if (createdAtSec == null || createdAtSec <= 0L || createdAtSec > nowSec + MAX_FUTURE_CREATED_AT_SKEW_SEC) {
            return null
        }

        val eventPubkey = eventObj["pubkey"]?.jsonPrimitive?.content?.trim()?.lowercase().orEmpty()
        if (eventPubkey != slot.pubKeyHex) return null

        val content = eventObj["content"]?.jsonPrimitive?.content.orEmpty()
        if (!content.startsWith(CONTENT_PREFIX) || content.length > MAX_EVENT_CONTENT_CHARS) return null

        val body = content.substring(CONTENT_PREFIX.length)
        val dotIdx = body.indexOf('.')
        if (dotIdx <= 0 || dotIdx != body.lastIndexOf('.') || dotIdx >= body.length - 1) return null

        val iv = E2eeCrypto.b64UrlDecode(body.substring(0, dotIdx))
        val ctAndTag = E2eeCrypto.b64UrlDecode(body.substring(dotIdx + 1))
        if (iv.size != 12 || ctAndTag.size <= 16) return null

        val aad = E2eeCrypto.utf8("arl-relay-gcm-v1|${slot.pubKeyHex}|${slot.dTagHex}")
        val plainBytes = E2eeCrypto.aesGcmDecrypt(slot.aesKey, iv, ctAndTag, aad)
        val inner = WireJson.decodeFromString(
            RelayDiscoveryInnerPayloadDto.serializer(),
            String(plainBytes, StandardCharsets.UTF_8)
        )
        if (inner.v != 1 || inner.seq < 0L || inner.ts < 0L) return null
        if (inner.ts > 0L && inner.ts > (nowSec + MAX_FUTURE_CREATED_AT_SKEW_SEC) * 1000L) return null

        // Mandatory ECDSA P-256 verification against pinned serverIdPub for dev and loc slots
        val pinnedPub = slot.serverIdPubDer
        if (pinnedPub != null) {
            val sigB64Url = inner.sig?.trim().orEmpty()
            if (sigB64Url.isEmpty()) return null
            val sigBytes = E2eeCrypto.b64UrlDecode(sigB64Url)
            val canonical = buildCanonicalSigInput(
                domain = slot.domain,
                seq = inner.seq,
                ts = inner.ts,
                remoteUrl = inner.remoteUrl,
                lanUrl = inner.lanUrl,
                lanSpkiSha256 = inner.lanSpkiSha256
            )
            if (!E2eeCrypto.verifyEcdsaDer(pinnedPub, E2eeCrypto.utf8(canonical), sigBytes)) {
                return null
            }
        }

        // RT-R1-03 & RT-R1-07: Strict remoteUrl allowlist, strict private LAN HTTPS origin validator,
        // and unconditional LAN stripping on `loc` slots (RT-V3-01).
        val effectiveStripLan = stripLanHints || slot.domain == LOC_SLOT_DOMAIN
        val cleanRemote = inner.remoteUrl?.trim()?.trimEnd('/')
            ?.takeIf {
                it.isNotEmpty() &&
                    SecuritySanitizer.isSafeRelayRemoteUrl(
                        rawUrl = it,
                        pinnedCustomHost = pinnedCustomHost,
                        allowLoopbackHttpForTest = allowLoopbackHttpForTest
                    )
            }
        val cleanLan = if (effectiveStripLan) {
            null
        } else {
            inner.lanUrl?.trim()?.trimEnd('/')
                ?.takeIf { it.isNotEmpty() && SecuritySanitizer.isSafeLanOriginUrl(it) }
        }
        val cleanPin = if (effectiveStripLan || cleanLan == null) {
            null
        } else {
            SecuritySanitizer.normalizeSpkiPin(inner.lanSpkiSha256)
        }

        if (effectiveStripLan) {
            if (cleanRemote == null) return null
        } else if (cleanRemote == null && cleanLan == null) {
            return null
        }

        // Replay protection: accept seq > lastSeenSeq, or seq == lastSeenSeq when currentRemoteUrl is
        // blank or differs from discovered remoteUrl (or initial lastSeenSeq == 0L).
        if (inner.seq < lastSeenSeq) return null
        if (inner.seq == lastSeenSeq && lastSeenSeq > 0L) {
            val curClean = currentRemoteUrl?.trim()?.trimEnd('/').orEmpty()
            val remoteDiffers = curClean.isEmpty() ||
                (cleanRemote != null && !cleanRemote.equals(curClean, ignoreCase = true))
            if (!remoteDiffers) return null
        }

        DecryptedTunnelPointerDto(
            remoteUrl = cleanRemote.orEmpty(),
            lanUrl = cleanLan,
            lanSpkiSha256 = cleanPin,
            serverName = "",
            seq = inner.seq,
            ts = inner.ts
        )
    }.getOrNull()

    internal fun parseRelayEventMessage(
        rawFrameText: String,
        slot: RelaySlotSpec,
        lastSeenSeq: Long = 0L,
        currentRemoteUrl: String? = null,
        pinnedCustomHost: String? = null,
        stripLanHints: Boolean = false,
        allowLoopbackHttpForTest: Boolean = false,
        nowSec: Long = System.currentTimeMillis() / 1000L
    ): DecryptedTunnelPointerDto? = runCatching {
        if (rawFrameText.length > MAX_RAW_WS_FRAME_CHARS) return null
        val arr = WireJson.parseToJsonElement(rawFrameText) as? JsonArray ?: return null
        if (arr.size < 3) return null
        if (arr[0].jsonPrimitive.content != "EVENT") return null
        val eventObj = arr[2] as? JsonObject ?: return null
        decryptAndVerifyRelayEvent(
            eventObj = eventObj,
            slot = slot,
            lastSeenSeq = lastSeenSeq,
            currentRemoteUrl = currentRemoteUrl,
            pinnedCustomHost = pinnedCustomHost,
            stripLanHints = stripLanHints,
            allowLoopbackHttpForTest = allowLoopbackHttpForTest,
            nowSec = nowSec
        )
    }.getOrNull()

    /**
     * Strict WebSocket relay URL allowlist (`RT-R1-08`):
     * - Requires `wss://` on default port (`-1` or `443`) with a public multi-label DNS hostname
     *   (alphabetic or punycode TLD; rejects `localhost`, `.local`, `.internal`, and all IP literals).
     * - Permits `ws://127.0.0.1:<port>` / `ws://localhost:<port>` ONLY when `allowLoopbackWsForTest == true`.
     */
    internal fun isValidRelayWsUrl(
        rawUrl: String,
        allowLoopbackWsForTest: Boolean = false
    ): Boolean {
        val clean = rawUrl.trim()
        if (clean.isEmpty() || clean.contains('@') || clean.contains('\\')) return false
        if (clean.any { it.isWhitespace() || it.code < 0x20 }) return false
        return runCatching {
            val uri = java.net.URI(clean)
            val scheme = uri.scheme?.lowercase() ?: return@runCatching false
            if (uri.rawUserInfo != null || !uri.rawFragment.isNullOrEmpty()) return@runCatching false
            val host = uri.host?.lowercase() ?: return@runCatching false
            when (scheme) {
                "wss" -> {
                    (uri.port == -1 || uri.port == 443) &&
                        SecuritySanitizer.isSafePublicDnsHostname(host)
                }
                "ws" -> {
                    allowLoopbackWsForTest &&
                        (host == "127.0.0.1" || host == "localhost") &&
                        uri.port in 1..65535 &&
                        uri.rawQuery.isNullOrEmpty()
                }
                else -> false
            }
        }.getOrDefault(false)
    }

    internal fun isSafeRelayUrl(
        rawUrl: String,
        allowLoopbackWsForTest: Boolean = false
    ): Boolean = isValidRelayWsUrl(rawUrl, allowLoopbackWsForTest = allowLoopbackWsForTest)

    suspend fun fetchPointer(
        client: OkHttpClient,
        slot: RelaySlotSpec,
        relays: List<String> = TunnelDiscovery.DEFAULT_DISCOVERY_RELAYS,
        lastSeenSeq: Long = 0L,
        currentRemoteUrl: String? = null,
        pinnedCustomHost: String? = null,
        stripLanHints: Boolean = false,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        allowLoopbackWsForTest: Boolean = false,
        allowLoopbackHttpForTest: Boolean = false
    ): DecryptedTunnelPointerDto? {
        val safeRelays = relays
            .map { it.trim() }
            .filter { isValidRelayWsUrl(it, allowLoopbackWsForTest = allowLoopbackWsForTest) }
            .distinct()
        if (safeRelays.isEmpty()) return null

        val relayClient = client.newBuilder()
            .pingInterval(0L, TimeUnit.SECONDS)
            .connectTimeout(minOf(2_500L, timeoutMs.coerceAtLeast(500L)), TimeUnit.MILLISECONDS)
            .readTimeout(0L, TimeUnit.MILLISECONDS)
            .writeTimeout(2_000L, TimeUnit.MILLISECONDS)
            .retryOnConnectionFailure(false)
            .build()

        val reqFrame = buildReqFrame(slot, subId = "r1")
        val bestPointer = AtomicReference<DecryptedTunnelPointerDto?>(null)
        val remaining = AtomicInteger(safeRelays.size)
        val firstHit = CompletableDeferred<Unit>()
        val allDone = CompletableDeferred<Unit>()
        val openSockets = CopyOnWriteArrayList<WebSocket>()
        val deadlineMs = System.currentTimeMillis() + timeoutMs

        fun updateBest(candidate: DecryptedTunnelPointerDto) {
            while (true) {
                val cur = bestPointer.get()
                if (cur != null && (candidate.seq < cur.seq || (candidate.seq == cur.seq && candidate.ts <= cur.ts))) {
                    return
                }
                if (bestPointer.compareAndSet(cur, candidate)) {
                    firstHit.complete(Unit)
                    return
                }
            }
        }

        try {
            for (relayUrl in safeRelays) {
                val finished = AtomicBoolean(false)
                val rxFrames = AtomicInteger(0)
                fun markDone(ws: WebSocket?) {
                    if (finished.compareAndSet(false, true)) {
                        runCatching { ws?.close(1000, "done") }
                        if (remaining.decrementAndGet() <= 0) {
                            allDone.complete(Unit)
                            firstHit.complete(Unit)
                        }
                    }
                }
                fun abortMisbehavingSocket(ws: WebSocket) {
                    markDone(ws)
                    runCatching { ws.cancel() }
                }

                val req = runCatching { Request.Builder().url(relayUrl).build() }.getOrNull()
                if (req == null) {
                    markDone(null)
                    continue
                }

                val ws = relayClient.newWebSocket(req, object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        if (!webSocket.send(reqFrame)) {
                            markDone(webSocket)
                        }
                    }

                    override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                        // RT-R1-03: Reject unexpected binary relay frames immediately
                        abortMisbehavingSocket(webSocket)
                    }

                    override fun onMessage(webSocket: WebSocket, text: String) {
                        // RT-R1-03: Strict per-socket frame count & byte cap — cancel immediately on violation
                        if (rxFrames.incrementAndGet() > MAX_RX_FRAMES_PER_SOCKET ||
                            text.length > MAX_RAW_WS_FRAME_CHARS
                        ) {
                            abortMisbehavingSocket(webSocket)
                            return
                        }
                        val arr = runCatching { WireJson.parseToJsonElement(text) as? JsonArray }.getOrNull() ?: return
                        if (arr.size < 2) return
                        val msgType = runCatching { arr[0].jsonPrimitive.content }.getOrNull() ?: return
                        when (msgType) {
                            "EVENT" -> {
                                if (arr.size >= 3) {
                                    val eventObj = arr[2] as? JsonObject ?: return
                                    val ptr = decryptAndVerifyRelayEvent(
                                        eventObj = eventObj,
                                        slot = slot,
                                        lastSeenSeq = lastSeenSeq,
                                        currentRemoteUrl = currentRemoteUrl,
                                        pinnedCustomHost = pinnedCustomHost,
                                        stripLanHints = stripLanHints,
                                        allowLoopbackHttpForTest = allowLoopbackHttpForTest
                                    )
                                    if (ptr != null) {
                                        updateBest(ptr)
                                    }
                                }
                            }
                            "EOSE", "CLOSED" -> {
                                markDone(webSocket)
                            }
                        }
                    }

                    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                        markDone(webSocket)
                    }

                    override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                        markDone(webSocket)
                    }

                    override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                        markDone(webSocket)
                    }
                })
                openSockets.add(ws)
            }

            withTimeoutOrNull(timeoutMs) {
                firstHit.await()
                if (!allDone.isCompleted && bestPointer.get() != null) {
                    val leftMs = (deadlineMs - System.currentTimeMillis()).coerceAtLeast(0L)
                    val graceMs = minOf(HIGHER_SEQ_GRACE_MS, leftMs)
                    if (graceMs > 0L) {
                        withTimeoutOrNull(graceMs) { allDone.await() }
                    }
                }
            }
            return bestPointer.get()
        } finally {
            for (ws in openSockets) {
                runCatching { ws.close(1000, "done") }
                runCatching { ws.cancel() }
            }
            openSockets.clear()
        }
    }
}
