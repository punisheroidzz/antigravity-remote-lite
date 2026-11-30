package app.antigravity.remote.security

import app.antigravity.remote.data.DiscoveryBundleV3Dto
import app.antigravity.remote.data.WireJson
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.Request
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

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

    private val GIST_API_ID_REGEX = Regex("/gists/([0-9a-fA-F]{16,64})(?:$|[/?#])")
    private val RAW_COMMIT_URL_REGEX = Regex("^(https://gist\\.githubusercontent\\.com/[^/]+/[0-9a-fA-F]{16,64}/raw)/[0-9a-fA-F]{7,64}/(.+)$")

    fun extractGistId(discoveryUrl: String?): String? {
        if (discoveryUrl.isNullOrBlank()) return null
        return GIST_API_ID_REGEX.find(discoveryUrl.trim())?.groupValues?.getOrNull(1)?.lowercase()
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
        val kLocRaw = runCatching { E2eeCrypto.b64UrlDecode(bundle.kLoc) }.getOrNull() ?: return DiscoveryFetchResult()
        if (kLocRaw.size != 32) {
            kLocRaw.fill(0)
            return DiscoveryFetchResult()
        }
        val cleanGist = bundle.gistId.trim().lowercase()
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
