package app.antigravity.remote.data

import app.antigravity.remote.security.E2eeCrypto
import app.antigravity.remote.security.SecuritySanitizer
import app.antigravity.remote.security.TunnelDiscovery
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import java.math.BigInteger
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECPoint
import java.security.spec.X509EncodedKeySpec
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime

fun stripLegacyLaptopPrefix(raw: String): String {
    val trimmed = raw.trim()
    return if (trimmed.startsWith("Ноутбук · ", ignoreCase = true)) {
        trimmed.substring("Ноутбук · ".length).trim()
    } else {
        trimmed
    }
}

@OptIn(ExperimentalSerializationApi::class)
val WireJson: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
    coerceInputValues = true
    encodeDefaults = true
}

// =========================================================================
// HTTP API DTOs (Canonical Wire Protocol v1 + v2 Auth/Enrollment)
// =========================================================================

@Serializable
data class HealthResponseDto(
    val ok: Boolean = false,
    val version: String = "",
    val sandboxHealthy: Boolean = false,
    val allowRemoteAuto: Boolean = false,
    val allowRemoteTurbo: Boolean = false
)

@Serializable
data class PairRequestDto(
    val pairCode: String,
    val deviceName: String
)

@Serializable
data class PairResponseDto(
    val deviceId: String,
    val token: String,
    val sasCode: String = "",
    val serverName: String = "Antigravity Bridge",
    val discoveryUrl: String? = null
)

// v2 Enrollment DTOs (Section D)
@Serializable
data class EnrollInitRequestDto(
    val v: Int = 2,
    val keyId: String,
    val cPub: String,
    val clientNonce: String,
    val ts: Long,
    val initTag: String
)

@Serializable
data class EnrollInitResponseDto(
    val challengeId: String,
    val sPub: String,
    val serverNonce: String,
    val serverProof: String
)

@Serializable
data class EnrollFinishPlainRequestDto(
    val deviceName: String,
    val devicePubKey: String,
    val authScheme: String = E2eeCrypto.AUTH_SCHEME_V2
)

@Serializable
data class EnrollFinishRequestDto(
    val challengeId: String,
    val iv: String,
    val ct: String,
    val clientProof: String
)

@Serializable
data class EnrollFinishEncryptedResponseDto(
    val iv: String,
    val ct: String
)

@Serializable
data class EnrollFinishPlainResponseDto(
    val deviceId: String,
    val serverName: String = "Antigravity Bridge",
    val serverIdPub: String = "",
    val discoveryUrl: String? = null,
    val deviceDiscKey: String = "",
    val lanUrl: String? = null,
    val lanSpkiSha256: String? = null,
    val discoverySeq: Long = 0L
)

// v3 Zero-QR Discovery Bundle & Authenticated Password Login DTOs (#48)
@Serializable
data class DiscoveryBundleV3Dto(
    val v: Int = 3,
    val gistId: String = "",
    val gistOwner: String = "",
    val kLoc: String = "",
    val serverIdPub: String = "",
    val u: String? = null
) {
    val hasRealGist: Boolean
        get() = !TunnelDiscovery.isSyntheticPlaceholderGistId(gistId)

    val discoveryUrl: String
        get() = if (hasRealGist) "https://api.github.com/gists/${gistId.trim().lowercase()}" else ""

    val remoteHint: String?
        get() = u?.trim()?.trimEnd('/')?.takeIf {
            it.isNotEmpty() && SecuritySanitizer.isSafeDiscoveryRemoteUrl(it, pinnedCustomHost = null)
        }

    val coldStartRawFallbackUrl: String?
        get() {
            val owner = gistOwner.trim()
            val id = gistId.trim().lowercase()
            return if (
                owner.isNotEmpty() &&
                DiscoveryBundleParser.isValidGistOwner(owner) &&
                DiscoveryBundleParser.isValidGistId(id)
            ) {
                "https://gist.githubusercontent.com/$owner/$id/raw/antigravity-sync.json"
            } else {
                null
            }
        }
}

sealed class ClipboardPayloadKind {
    data class SetupUri(val rawUri: String) : ClipboardPayloadKind()
    data class LocatorUri(val bundle: DiscoveryBundleV3Dto, val canonicalJson: String) : ClipboardPayloadKind()
    data class InvalidKey(val isSetupUri: Boolean) : ClipboardPayloadKind()
    data object Unknown : ClipboardPayloadKind()
}

object DiscoveryBundleParser {
    const val LOCATOR_URI_PREFIX = "arl-loc://"
    private const val MAX_LOCATOR_RAW_CHARS = 4_096
    private const val MIN_SPKI_DER_BYTES = 64
    private const val MAX_SPKI_DER_BYTES = 160
    private val GIST_ID_REGEX = Regex("^[0-9a-f]{16,64}$")
    private val GIST_OWNER_REGEX = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
    private val WHITESPACE_REGEX = Regex("\\s+")

    // Exact FIPS 186-4 / SEC 2 NIST P-256 (secp256r1) domain parameters (RT-V1-03)
    private val P256_PRIME = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
    private val P256_A = BigInteger("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16)
    private val P256_B = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
    private val P256_ORDER = BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)

    internal fun normalizePastedUri(raw: String?): String {
        val trimmed = raw?.trim().orEmpty()
        if (trimmed.startsWith("ag2://", ignoreCase = true) ||
            trimmed.startsWith(LOCATOR_URI_PREFIX, ignoreCase = true)
        ) {
            return trimmed.replace(WHITESPACE_REGEX, "")
        }
        return trimmed
    }

    internal fun isValidGistId(cleanLowerId: String): Boolean =
        GIST_ID_REGEX.matches(cleanLowerId) && !cleanLowerId.all { it == '0' }

    internal fun isValidGistIdOrPlaceholder(cleanLowerId: String): Boolean =
        isValidGistId(cleanLowerId) || cleanLowerId == TunnelDiscovery.SYNTHETIC_PLACEHOLDER_GIST_ID

    internal fun isValidGistOwner(cleanOwner: String): Boolean =
        cleanOwner.isEmpty() || GIST_OWNER_REGEX.matches(cleanOwner)

    internal fun isStrictNistP256Spki(spkiDer: ByteArray): Boolean {
        if (spkiDer.size !in MIN_SPKI_DER_BYTES..MAX_SPKI_DER_BYTES) return false
        return runCatching {
            val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spkiDer)) as? ECPublicKey
                ?: return false
            val params = pub.params ?: return false
            val curve = params.curve ?: return false
            val field = curve.field as? ECFieldFp ?: return false
            val w = pub.w ?: return false
            field.fieldSize == 256 &&
                field.p == P256_PRIME &&
                curve.a == P256_A &&
                curve.b == P256_B &&
                params.order == P256_ORDER &&
                params.cofactor == 1 &&
                w != ECPoint.POINT_INFINITY &&
                w.affineX != null &&
                w.affineY != null
        }.getOrDefault(false)
    }

    fun parse(rawJson: String?): DiscoveryBundleV3Dto? {
        val trimmed = rawJson?.trim().orEmpty()
        if (trimmed.isEmpty() || trimmed.length > MAX_LOCATOR_RAW_CHARS) return null
        return runCatching {
            val dto = WireJson.decodeFromString(DiscoveryBundleV3Dto.serializer(), trimmed)
            val cleanGist = dto.gistId.trim().lowercase()
            val cleanOwner = dto.gistOwner.trim()
            if (dto.v != 3 || !isValidGistIdOrPlaceholder(cleanGist) || !isValidGistOwner(cleanOwner)) return null
            val kLocBytes = E2eeCrypto.b64UrlDecode(dto.kLoc.trim())
            val serverPubBytes = E2eeCrypto.b64StdDecode(dto.serverIdPub.trim())
            val validKLoc = kLocBytes.size == 32
            kLocBytes.fill(0)
            if (!validKLoc || !isStrictNistP256Spki(serverPubBytes)) {
                return null
            }
            val safeHint = dto.u?.trim()?.trimEnd('/')?.takeIf {
                it.isNotEmpty() && SecuritySanitizer.isSafeDiscoveryRemoteUrl(it, pinnedCustomHost = null)
            }
            dto.copy(
                gistId = cleanGist,
                gistOwner = cleanOwner,
                kLoc = dto.kLoc.trim(),
                serverIdPub = dto.serverIdPub.trim(),
                u = safeHint
            )
        }.getOrNull()
    }

    /**
     * Parses:
     * - `arl-loc://<base64url-json>[?u=<remoteUrl>]` (v3 JSON with real or 32-zero placeholder gistId)
     * - `arl-loc://<gistId>/<kLoc>?pub=<serverIdPub>[&owner=<gistOwner>][&u=<remoteUrl>]`
     * - Raw DiscoveryBundle v3 JSON.
     * Strips internal line-wraps/whitespace from terminal copy-paste and validates 32B `kLoc` + NIST P-256 SPKI.
     */
    fun parseLocatorUri(raw: String?): DiscoveryBundleV3Dto? {
        val normalized = normalizePastedUri(raw)
        if (normalized.isEmpty() || normalized.length > MAX_LOCATOR_RAW_CHARS) return null
        if (normalized.startsWith("{")) {
            return parse(normalized)
        }
        if (!normalized.startsWith(LOCATOR_URI_PREFIX, ignoreCase = true)) {
            return null
        }
        val body = normalized.substring(LOCATOR_URI_PREFIX.length)
        if (body.isEmpty()) return null

        val pathPart = body.substringBefore('?')
        val queryPart = body.substringAfter('?', "")
        val queryParams = parseQueryParamsInternal(queryPart)

        // Path-style form: arl-loc://<gistId>/<kLoc>?pub=<serverIdPub>[&owner=<gistOwner>][&u=<remoteUrl>]
        if (pathPart.contains('/')) {
            return runCatching {
                val uri = URI(normalized)
                val gistId = (uri.host ?: uri.authority ?: "").trim().lowercase()
                val kLoc = (uri.rawPath ?: "").trim('/')
                if (!isValidGistIdOrPlaceholder(gistId) || kLoc.isEmpty() || kLoc.contains('/')) return@runCatching null
                val pubRaw = queryParams["pub"]?.trim().orEmpty()
                if (pubRaw.isEmpty()) return@runCatching null
                val ownerRaw = queryParams["owner"]?.trim().orEmpty()
                if (!isValidGistOwner(ownerRaw)) return@runCatching null
                val kLocBytes = E2eeCrypto.b64UrlDecode(kLoc)
                val validKLoc = kLocBytes.size == 32
                kLocBytes.fill(0)
                val spkiBytes = runCatching { E2eeCrypto.b64StdDecode(pubRaw) }
                    .getOrElse { E2eeCrypto.b64UrlDecode(pubRaw) }
                if (!validKLoc || !isStrictNistP256Spki(spkiBytes)) return@runCatching null
                val canonicalPub = E2eeCrypto.b64StdEncode(spkiBytes)
                val safeHint = queryParams["u"]?.trim()?.trimEnd('/')?.takeIf {
                    it.isNotEmpty() && SecuritySanitizer.isSafeDiscoveryRemoteUrl(it, pinnedCustomHost = null)
                }
                DiscoveryBundleV3Dto(
                    v = 3,
                    gistId = gistId,
                    gistOwner = ownerRaw,
                    kLoc = kLoc,
                    serverIdPub = canonicalPub,
                    u = safeHint
                )
            }.getOrNull()
        }

        // Base64url-JSON form: arl-loc://<base64url-json>[?u=<remoteUrl>]
        if (pathPart.isEmpty()) return null
        return runCatching {
            val decodedBytes = E2eeCrypto.b64UrlDecode(pathPart)
            val decodedJson = String(decodedBytes, StandardCharsets.UTF_8)
            val parsed = parse(decodedJson) ?: return@runCatching null
            val queryHint = queryParams["u"]?.trim()?.trimEnd('/')?.takeIf {
                it.isNotEmpty() && SecuritySanitizer.isSafeDiscoveryRemoteUrl(it, pinnedCustomHost = null)
            }
            if (parsed.u == null && queryHint != null) parsed.copy(u = queryHint) else parsed
        }.getOrNull()
    }

    private fun parseQueryParamsInternal(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isBlank()) continue
            val eq = pair.indexOf('=')
            val k = if (eq >= 0) pair.substring(0, eq) else pair
            val v = if (eq >= 0) pair.substring(eq + 1) else ""
            val decodedKey = runCatching { URLDecoder.decode(k, StandardCharsets.UTF_8.name()) }.getOrDefault(k)
            val decodedVal = runCatching { URLDecoder.decode(v, StandardCharsets.UTF_8.name()) }.getOrDefault(v)
            if (decodedKey.isNotEmpty()) {
                out[decodedKey] = decodedVal
            }
        }
        return out
    }

    fun toCanonicalJson(bundle: DiscoveryBundleV3Dto): String =
        WireJson.encodeToString(DiscoveryBundleV3Dto.serializer(), bundle)

    /**
     * Classifies a user-pasted clipboard payload into `SetupUri` (`ag2://`),
     * `LocatorUri` (`arl-loc://` or v3 JSON), `InvalidKey` (truncated/corrupted key), or `Unknown`.
     */
    fun classifyClipboardPayload(raw: String?): ClipboardPayloadKind {
        val normalized = normalizePastedUri(raw)
        if (normalized.isEmpty()) return ClipboardPayloadKind.Unknown
        if (normalized.startsWith("ag2://", ignoreCase = true)) {
            val parsed = SetupUriV2Parser.parse(normalized)
            val payload = parsed.getOrNull()
            if (payload != null) {
                payload.zeroize()
                return ClipboardPayloadKind.SetupUri(normalized)
            }
            return ClipboardPayloadKind.InvalidKey(isSetupUri = true)
        }
        if (normalized.startsWith(LOCATOR_URI_PREFIX, ignoreCase = true)) {
            val locator = parseLocatorUri(normalized)
            if (locator != null) {
                return ClipboardPayloadKind.LocatorUri(locator, toCanonicalJson(locator))
            }
            return ClipboardPayloadKind.InvalidKey(isSetupUri = false)
        }
        val locator = parseLocatorUri(normalized)
        if (locator != null) {
            return ClipboardPayloadKind.LocatorUri(locator, toCanonicalJson(locator))
        }
        return ClipboardPayloadKind.Unknown
    }
}

@Serializable
data class LoginV3InitRequestDto(
    val v: Int = 3,
    val cPub: String,
    val clientNonce: String,
    val ts: Long,
    val appGate: String
)

@Serializable
data class LoginV3InitResponseDto(
    val challengeId: String,
    val sPub: String,
    val serverNonce: String,
    val kdfSalt: String,
    val kdfIter: Int,
    val serverSig: String
)

@Serializable
data class LoginV3FinishPlainRequestDto(
    val pwdProof: String,
    val deviceName: String,
    val devicePubKey: String,
    val authScheme: String = E2eeCrypto.AUTH_SCHEME_V2,
    val replaceOldestIfFull: Boolean = false
)

@Serializable
data class LoginV3FinishRequestDto(
    val challengeId: String,
    val iv: String,
    val ct: String
)

@Serializable
data class LoginV3FinishEncryptedResponseDto(
    val iv: String,
    val ct: String
)

@Serializable
data class LoginV3ErrorDto(
    val code: String = "",
    val message: String = "",
    val attemptsRemaining: Int? = null,
    val retryAfterSec: Int? = null,
    val unlockAt: Long? = null,
    val maxDevices: Int? = null,
    val oldestDeviceId: String? = null,
    val oldestDeviceName: String? = null
)

@Serializable
data class AppUpdateInfoDto(
    val available: Boolean = false,
    val versionName: String = "",
    val versionCode: Int = 0,
    val sizeBytes: Long = 0L,
    val sha256: String = "",
    val updatedAt: Long = 0L,
    val downloadPath: String = "/api/app/update-apk",
    val pcUpdateScheduled: Boolean = false
)

// Phase-1 Mandatory WS E2EE Frames (Section F)
@Serializable
data class WsE2eeClientHelloFrame(
    val type: String = "e2ee.client_hello",
    val v: Int = 2,
    val cPub: String,
    val cNonce: String,
    val sig: String
)

@Serializable
data class WsE2eeServerHelloFrame(
    val type: String = "e2ee.server_hello",
    val v: Int = 2,
    val sPub: String = "",
    val sNonce: String = "",
    val sig: String = ""
)

@Serializable
data class WsE2eeFrameDto(
    val type: String = "e2ee.frame",
    val n: Long = 0L,
    val ct: String = ""
)

@Serializable
data class ProjectSummaryDto(
    val projectKey: String = "",
    val name: String = "",
    val chatCount: Int = 0
)

@Serializable
data class WorkspaceRootDto(
    val id: String,
    val label: String,
    val path: String
)

@Serializable
data class WorkspacesResponseDto(
    val roots: List<WorkspaceRootDto> = emptyList(),
    val projects: List<ProjectSummaryDto> = emptyList(),
    val windows: List<WindowSummaryDto> = emptyList(),
    val capabilities: CapabilitiesDto? = null
)

@Serializable
data class CreateWindowRequestDto(
    val cwd: String = "",
    val title: String? = null,
    val projectKey: String? = null
)

@Serializable
data class CreateWindowResponseDto(
    val window: WindowSummaryDto
)

@Serializable
data class DesktopReloadResponseDto(
    val ok: Boolean = false,
    val deferred: Boolean = false,
    val message: String = ""
)

@Serializable
data class AttachmentUploadResponseDto(
    val attachmentId: String,
    val mimeType: String,
    val sizeBytes: Long
)

@Serializable
data class ArtifactPreviewDto(
    val artifactId: String = "",
    val kind: String = "html", // "html" | "markdown" | "image"
    val title: String = "",
    val fileName: String = "",
    val mimeType: String = "",
    val sizeBytes: Long = 0L,
    val textContent: String? = null,
    val base64Data: String? = null
) {
    val isHtml: Boolean get() = kind.equals("html", ignoreCase = true)
    val isMarkdown: Boolean get() = kind.equals("markdown", ignoreCase = true)
    val isImage: Boolean get() = kind.equals("image", ignoreCase = true)
}

// =========================================================================
// Setup URI v2 (`ag2://`), Legacy QR Payload & Stored Connection Config
// =========================================================================

class SetupUriV2Payload(
    val gistId: String,
    val mkBytes: ByteArray,
    val remoteHint: String? = null,
    val lanHint: String? = null,
    val lanSpkiSha256: String? = null,
    val pinnedCustomHost: String? = null
) {
    val hasRealGist: Boolean
        get() = !TunnelDiscovery.isSyntheticPlaceholderGistId(gistId)

    val discoveryUrl: String
        get() = if (hasRealGist) "https://api.github.com/gists/$gistId" else ""

    fun zeroize() {
        mkBytes.fill(0)
    }

    override fun toString(): String = "SetupUriV2Payload(gistId=${gistId.take(6)}..., hasHints=${remoteHint != null || lanHint != null})"
}

object SetupUriV2Parser {
    private val GIST_ID_REGEX = Regex("^[0-9a-f]{16,64}$")

    fun parse(rawInput: String, isRussian: Boolean = true): Result<SetupUriV2Payload> {
        val trimmed = DiscoveryBundleParser.normalizePastedUri(rawInput)
        if (!trimmed.startsWith("ag2://", ignoreCase = true)) {
            return Result.failure(
                IllegalArgumentException(
                    if (isRussian) "Ожидается ключ настройки формата ag2://..."
                    else "Expected a setup key in ag2://... format"
                )
            )
        }
        return runCatching {
            val uri = URI(trimmed)
            val gistId = (uri.host ?: uri.authority ?: "").trim().lowercase()
            require(GIST_ID_REGEX.matches(gistId)) {
                if (isRussian) "Некорректный идентификатор в ключе настройки"
                else "Invalid identifier in setup key"
            }
            val rawPath = (uri.rawPath ?: "").trim('/')
            require(rawPath.isNotEmpty() && !rawPath.contains('/')) {
                if (isRussian) "Отсутствует мастер-ключ в строке настройки"
                else "Missing master key in setup URI"
            }
            val mk = E2eeCrypto.b64UrlDecode(rawPath)
            require(mk.size == 32) {
                if (isRussian) "Неверная длина мастер-ключа (ожидается 32 байта)"
                else "Invalid master key length (expected 32 bytes)"
            }

            val queryParams = parseQueryParams(uri.rawQuery)
            val pinnedHost = queryParams["host"]?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            val remoteHint = queryParams["u"]?.trim()?.trimEnd('/')?.takeIf {
                it.isNotEmpty() && SecuritySanitizer.isSafeRelayRemoteUrl(it, pinnedHost)
            }
            val lanHint = queryParams["lan"]?.trim()?.trimEnd('/')?.takeIf {
                it.isNotEmpty() && SecuritySanitizer.isSafeBridgeUrl(it)
            }
            val lanSpki = SecuritySanitizer.normalizeSpkiPin(queryParams["spki"])

            SetupUriV2Payload(
                gistId = gistId,
                mkBytes = mk,
                remoteHint = remoteHint,
                lanHint = lanHint,
                lanSpkiSha256 = lanSpki,
                pinnedCustomHost = pinnedHost
            )
        }
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isBlank()) continue
            val eq = pair.indexOf('=')
            val k = if (eq >= 0) pair.substring(0, eq) else pair
            val v = if (eq >= 0) pair.substring(eq + 1) else ""
            val decodedKey = runCatching { URLDecoder.decode(k, StandardCharsets.UTF_8.name()) }.getOrDefault(k)
            val decodedVal = runCatching { URLDecoder.decode(v, StandardCharsets.UTF_8.name()) }.getOrDefault(v)
            if (decodedKey.isNotEmpty()) {
                out[decodedKey] = decodedVal
            }
        }
        return out
    }
}

@Serializable
data class QrPairingPayload(
    val v: Int = 1,
    val lan: String? = null,
    val remote: String? = null,
    val pairCode: String = "",
    val lanSpkiSha256: String? = null,
    val serverName: String? = null
)

@Serializable
data class BridgeConnectionConfig(
    val lanUrl: String? = null,
    val remoteUrl: String? = null,
    val lanSpkiSha256: String? = null,
    val deviceId: String = "",
    val bearerToken: String = "",
    val serverName: String = "Ноутбук",
    val preferRemote: Boolean = false,
    val discoveryUrl: String? = null,
    val authScheme: String = "bearer_v1",
    val keyAlias: String = "",
    val deviceDiscKey: String = "",
    val serverIdPub: String = "",
    val pinnedCustomHost: String? = null,
    val discoveryRawFallbackUrl: String? = null,
    val discoveryEtag: String? = null,
    val lastSeenDiscoverySeq: Long = 0L
) {
    val isV2: Boolean
        get() = authScheme == E2eeCrypto.AUTH_SCHEME_V2

    val isPaired: Boolean
        get() {
            val hasEndpoint = !lanUrl.isNullOrBlank() || !remoteUrl.isNullOrBlank()
            if (!hasEndpoint) return false
            return if (isV2) {
                deviceId.isNotBlank() && keyAlias.isNotBlank() && serverIdPub.isNotBlank()
            } else {
                bearerToken.isNotBlank()
            }
        }

    fun primaryUrl(): String? = if (preferRemote) {
        remoteUrl?.takeIf { it.isNotBlank() } ?: lanUrl?.takeIf { it.isNotBlank() }
    } else {
        lanUrl?.takeIf { it.isNotBlank() } ?: remoteUrl?.takeIf { it.isNotBlank() }
    }

    fun fallbackUrl(): String? = if (preferRemote) {
        lanUrl?.takeIf { it.isNotBlank() && it != primaryUrl() }
    } else {
        remoteUrl?.takeIf { it.isNotBlank() && it != primaryUrl() }
    }
}

// =========================================================================
// Unified WebSocket Server -> Client Envelope
// =========================================================================

@Serializable
data class WsServerEnvelope(
    val v: Int = 1,
    val seq: Long = 0L,
    val ts: Long = 0L,
    val sessionId: String? = null,
    val type: String,
    val payload: JsonObject = JsonObject(emptyMap())
)

// =========================================================================
// Client -> Server WebSocket Frames
// =========================================================================

@Serializable
data class ClientResumeFrame(
    val type: String = "client.resume",
    val lastSeq: Long
)

@Serializable
data class ChatPromptFrame(
    val type: String = "chat.prompt",
    val windowId: String,
    val text: String,
    val attachmentIds: List<String> = emptyList(),
    val sendImmediate: Boolean = false
)

@Serializable
data class ChatCancelFrame(
    val type: String = "chat.cancel",
    val windowId: String
)

@Serializable
data class ChatSetConfigFrame(
    val type: String = "chat.set_config",
    val windowId: String,
    val configId: String, // "model" | "thought_level"
    val value: String
)

@Serializable
data class ChatSetPolicyFrame(
    val type: String = "chat.set_policy",
    val windowId: String,
    val policy: String // "review" | "default" | "auto" | "turbo"
)

@Serializable
data class PermRespondFrame(
    val type: String = "perm.respond",
    val permId: String,
    val optionId: String // "allow" | "deny" (or server optionId)
)

@Serializable
data class WindowCloseFrame(
    val type: String = "window.close",
    val windowId: String
)

@Serializable
data class WindowSelectFrame(
    val type: String = "window.select",
    val windowId: String
)

@Serializable
data class HeartbeatFrame(
    val type: String = "hb"
)

// =========================================================================
// Server -> Client WebSocket Payload DTOs
// =========================================================================

@Serializable
data class SlashCommandDto(
    val command: String = "",
    val title: String = "",
    val description: String = "",
    val source: String = "builtin"
)

@Serializable
data class CapabilitiesDto(
    val allowRemoteAuto: Boolean = false,
    val allowRemoteTurbo: Boolean = false,
    val sandboxHealthy: Boolean = false,
    val slashCommands: List<SlashCommandDto> = emptyList()
)

@Serializable
data class HelloPayloadDto(
    val headSeq: Long = 0L,
    val windows: List<WindowSummaryDto> = emptyList(),
    val projects: List<ProjectSummaryDto> = emptyList(),
    val pendingPermissions: List<PermissionRequestDto> = emptyList(),
    val activeSwarm: SwarmStateWireDto? = null,
    val swarmsByWindow: Map<String, SwarmStateWireDto> = emptyMap(),
    val capabilities: CapabilitiesDto = CapabilitiesDto(),
    val discoveryUrl: String? = null,
    val lanUrl: String? = null,
    val lanSpkiSha256: String? = null,
    val remoteUrl: String? = null
)

@Serializable
data class ConfigOptionDto(
    val id: String,
    val name: String
)

@Serializable
data class WindowSummaryDto(
    val windowId: String,
    val title: String,
    val cwdDisplay: String = "",
    val projectKey: String? = null,
    val projectName: String? = null,
    val model: String = "",
    val availableModels: List<ConfigOptionDto> = emptyList(),
    val thoughtLevel: String = "",
    val availableThoughtLevels: List<ConfigOptionDto> = emptyList(),
    val policy: String = "default", // "review" | "default" | "auto" | "turbo"
    val runState: String = "idle",  // "idle" | "running"
    val unreadCount: Int = 0,
    val updatedAt: Long = 0L,
    val lastActivityAt: Long = 0L,
    val needsDesktopReload: Boolean = false,
    val syncMode: String? = null,
    val queuedCount: Int = 0,
    val hasSwarm: Boolean = false,
    val swarmWorkingCount: Int = 0,
    val swarmTotalCount: Int = 0,
    val canRevertPrompt: Boolean = false
) {
    val effectiveLastActivityAt: Long
        get() = if (lastActivityAt > 0L) maxOf(lastActivityAt, updatedAt) else updatedAt
}

@Serializable
data class WindowUpdatedPayloadDto(
    val window: WindowSummaryDto
)

@Serializable
data class WindowClosedPayloadDto(
    val windowId: String
)

@Serializable
data class CachedAppSnapshot(
    val windows: List<WindowSummaryDto> = emptyList(),
    val projects: List<ProjectSummaryDto> = emptyList(),
    val messagesByWindow: Map<String, List<ChatMessageDto>> = emptyMap(),
    val activeSwarm: SwarmStateWireDto? = null,
    val swarmsByWindow: Map<String, SwarmStateWireDto> = emptyMap(),
    val capabilities: CapabilitiesDto = CapabilitiesDto(),
    val savedAt: Long = 0L
)

@Serializable
data class DiffPayloadDto(
    val path: String = "",
    val oldText: String = "",
    val newText: String = ""
)

@Serializable
data class ChatMessageDto(
    val messageId: String,
    val role: String, // "user" | "agent" | "thought" | "tool" | "system"
    val text: String = "",
    val isStreaming: Boolean = false,
    val toolName: String? = null,
    val toolStatus: String? = null,
    val diff: DiffPayloadDto? = null,
    val hasImage: Boolean = false,
    val attachmentIds: List<String> = emptyList(),
    val queued: Boolean = false,
    val thoughtSummary: String? = null,
    val thoughtStepCount: Int = 0,
    val thoughtSteps: List<String> = emptyList(),
    val createdAt: Long = 0L,
    val updatedAt: Long = 0L,
    val lsStepIndex: Int? = null,
    val revertDisabledReason: String? = null
) {
    val effectiveUpdatedAt: Long
        get() = if (updatedAt > 0L) maxOf(updatedAt, createdAt) else createdAt
}

@Serializable
data class ChatSnapshotPayloadDto(
    val windowId: String,
    val messages: List<ChatMessageDto> = emptyList()
)

@Serializable
data class ChatMessagePayloadDto(
    val windowId: String,
    val message: ChatMessageDto
)

@Serializable
data class ChatDeltaPayloadDto(
    val windowId: String,
    val messageId: String,
    val role: String = "agent", // "agent" | "thought"
    val delta: String = ""
)

@Serializable
data class ChatTurnEndPayloadDto(
    val windowId: String,
    val stopReason: String = "end_turn",
    val error: String? = null
)

@Serializable
data class PermissionOptionDto(
    val optionId: String,
    val name: String,
    val kind: String = ""
)

@Serializable
data class PermissionRequestDto(
    val permId: String,
    val windowId: String,
    val workerName: String? = null,
    val toolName: String = "",
    val kind: String = "",
    val title: String = "",
    val commandOrPath: String = "",
    val diff: DiffPayloadDto? = null,
    val cwdDisplay: String = "",
    val options: List<PermissionOptionDto> = emptyList(),
    val createdAt: Long = 0L
)

@Serializable
data class PermRequestPayloadDto(
    val permission: PermissionRequestDto
)

@Serializable
data class PermResolvedPayloadDto(
    val permId: String,
    val optionId: String
)

@Serializable
data class ErrorPayloadDto(
    val code: String = "error",
    val message: String = "",
    val messageRu: String? = null,
    val windowId: String? = null
)

// =========================================================================
// Prompt Revert (1:1 Desktop Confirm Undo) DTOs (kept by ProGuard in .data)
// =========================================================================

@Serializable
data class RevertPreviewRequestDto(
    val messageId: String
)

@Serializable
data class RevertFilePreviewDto(
    val basename: String = "",
    val relativePath: String = "",
    val action: String = "modify", // "modify" | "create" | "delete"
    val addedLines: Int? = null,
    val removedLines: Int? = null,
    val unifiedDiffPreview: String? = null
)

@Serializable
data class RevertPreviewResponseDto(
    val files: List<RevertFilePreviewDto> = emptyList(),
    val filesTruncated: Boolean = false,
    val error: String? = null,
    val errorRu: String? = null
)

@Serializable
data class RevertExecuteRequestDto(
    val messageId: String,
    val conversationOnly: Boolean = false
)

@Serializable
data class RevertExecuteResponseDto(
    val ok: Boolean = false,
    val revertedFromMessageId: String = "",
    val restoredPromptText: String = "",
    val conversationOnly: Boolean = false,
    val revertedFilesCount: Int = 0
)

@Serializable
data class ChatRevertedPayloadDto(
    val windowId: String,
    val revertedFromMessageId: String,
    val restoredPromptText: String = "",
    val conversationOnly: Boolean = false,
    val revertedFilesCount: Int = 0
)

// =========================================================================
// Canonical Swarm DTOs (Aligned 1-to-1 with Bridge & bees-ui-spec.md)
// =========================================================================

@Serializable
data class SwarmStateWireDto(
    val swarm: SwarmDto,
    val boardDelta: List<BoardDeltaDto> = emptyList(),
    val windowId: String? = null
)

@Serializable
data class SwarmDto(
    val aliasId: String = "",
    val title: String = "",
    val goalTitle: String = "",
    val goalLine: String = "",
    val stageBadge: String = "",
    val liveStatusBanner: String = "",
    val status: String = "live", // "live" | "completed" | "stalled"
    val isApproved: Boolean = false,
    val boardHeadSeq: Int = 0,
    val agents: List<AgentDto> = emptyList(),
    val hexCells: List<HexCellDto> = emptyList()
)

@Serializable
data class AgentDto(
    val id: String,
    val displayName: String = "",
    val role: String = "",
    val beeArchetype: String = "worker", // "queen"|"worker"|"qa"|"redteam"|"validator"|"monitor"
    val model: String = "",
    val state: String = "waiting",       // "working"|"waiting"|"done"|"stopped"|"killed"
    val hexId: String = "hub",
    val assignedTask: String = "",
    val liveMicroAction: String = "",
    val lastPostSeq: Int? = null
)

@Serializable
data class HexCellDto(
    val id: String,
    val label: String = "",
    val goal: String = "",
    val assignees: List<String> = emptyList(),
    val primaryBeeId: String = "",
    val angleDegrees: Float? = null,
    val progressPct: Int = 0,
    val status: String = "waiting"
)

@Serializable
data class BoardDeltaDto(
    val seq: Int,
    val from: String,
    val mentions: List<String> = emptyList(),
    val isDone: Boolean = false,
    val kind: String = "post",
    val time: String = "",
    val preview: String = "",
    val hasMore: Boolean = false
)

object PairingPayloadParser {
    /**
     * Parses either a JSON QR code payload or a plain `url|pairCode` string (legacy v1 fallback).
     * Enforces HTTPS (or loopback HTTP for adb diagnostics) via SecuritySanitizer.
     */
    fun parse(rawInput: String, isRussian: Boolean = true): Result<QrPairingPayload> {
        val trimmed = rawInput.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(
                IllegalArgumentException(
                    if (isRussian) "Пустые данные для подключения" else "Empty connection data"
                )
            )
        }
        return runCatching {
            val payload = if (trimmed.startsWith("{")) {
                val parsed = WireJson.decodeFromString(QrPairingPayload.serializer(), trimmed)
                require(!parsed.lan.isNullOrBlank() || !parsed.remote.isNullOrBlank()) {
                    if (isRussian) "В QR-коде отсутствует адрес сервера (lan или remote)"
                    else "QR code is missing a server address (lan or remote)"
                }
                require(parsed.pairCode.isNotBlank()) {
                    if (isRussian) "В QR-коде отсутствует одноразовый код пары (pairCode)"
                    else "QR code is missing a one-time pairing code (pairCode)"
                }
                parsed
            } else {
                val parts = trimmed.split("|", limit = 2)
                require(parts.size == 2 && parts[0].isNotBlank() && parts[1].isNotBlank()) {
                    if (isRussian) "Вставьте ключ настройки ag2://... или строку формата https://адрес|код"
                    else "Paste an ag2://... setup key or an https://address|code string"
                }
                val url = parts[0].trim()
                val isLocal = url.contains("127.0.0.1") ||
                    url.contains("localhost") ||
                    url.contains("192.168.") ||
                    url.contains("10.")
                QrPairingPayload(
                    v = 1,
                    lan = if (isLocal) url else null,
                    remote = if (!isLocal) url else null,
                    pairCode = parts[1].trim()
                )
            }

            payload.lan?.takeIf { it.isNotBlank() }?.let { lanUrl ->
                require(SecuritySanitizer.isSafeBridgeUrl(lanUrl)) {
                    if (isRussian) "Небезопасный адрес локальной сети: требуется HTTPS (или localhost)"
                    else "Unsafe LAN address: HTTPS (or localhost) is required"
                }
            }
            payload.remote?.takeIf { it.isNotBlank() }?.let { remoteUrl ->
                require(SecuritySanitizer.isSafeBridgeUrl(remoteUrl)) {
                    if (isRussian) "Небезопасный адрес туннеля: требуется защищённый HTTPS"
                    else "Unsafe tunnel address: secure HTTPS is required"
                }
            }
            payload
        }
    }
}

// =========================================================================
// Feature 3: Pure Thought Flood Coalescing & Summary Display Grouper
// =========================================================================

sealed class ChatDisplayItem {
    abstract val stableKey: String

    data class MessageItem(
        val message: ChatMessageDto
    ) : ChatDisplayItem() {
        override val stableKey: String = message.messageId
    }

    data class ThoughtClusterItem(
        override val stableKey: String,
        val stepCount: Int,
        val headline: String,
        val summary: String,
        val bullets: List<String>,
        val isStreaming: Boolean,
        val rawFullText: String,
        val createdAt: Long,
        val updatedAt: Long = 0L
    ) : ChatDisplayItem()
}

object ThoughtDisplayGrouper {
    private const val MAX_BULLETS = 12
    private const val MAX_BULLET_CHARS = 110
    private const val MAX_SUMMARY_CHARS = 120
    private const val MAX_RAW_FULL_CHARS = 24_000
    private val HEADING_LINE_REGEX = Regex("^#{1,4}\\s+([^\\n]{4,140})", RegexOption.MULTILINE)
    private val LEADING_BOLD_REGEX = Regex("^\\s*\\*\\*([^*\\n]{4,100})\\*\\*", RegexOption.MULTILINE)
    private val CODE_BLOCK_REGEX = Regex("```[\\s\\S]*?```")
    private val LINE_LEADING_QUOTE_REGEX = Regex("^(?:\\s*>)+\\s*", RegexOption.MULTILINE)
    private val MARKDOWN_NOISE_REGEX = Regex("[*_`#]+")
    private val MULTISPACE_REGEX = Regex("\\s+")
    private val SENTENCE_SPLIT_REGEX = Regex("(?<=[.!?])\\s+")

    fun formatRussianSteps(count: Int): String {
        val n = count.coerceAtLeast(1)
        val mod100 = n % 100
        val mod10 = n % 10
        val word = when {
            mod100 in 11..14 -> "шагов"
            mod10 == 1 -> "шаг"
            mod10 in 2..4 -> "шага"
            else -> "шагов"
        }
        return "$n $word"
    }

    fun formatEnglishSteps(count: Int): String {
        val n = count.coerceAtLeast(1)
        return if (n == 1) "1 step" else "$n steps"
    }

    fun extractBulletFromText(rawText: String): String {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return ""

        HEADING_LINE_REGEX.find(trimmed)?.groupValues?.getOrNull(1)?.let { rawHeading ->
            val cleaned = SecuritySanitizer.sanitizeSingleLine(
                rawHeading
                    .replace(LINE_LEADING_QUOTE_REGEX, "")
                    .replace(MARKDOWN_NOISE_REGEX, "")
                    .replace(MULTISPACE_REGEX, " "),
                MAX_BULLET_CHARS
            )
            if (cleaned.length >= 4) return cleaned
        }

        LEADING_BOLD_REGEX.find(trimmed)?.groupValues?.getOrNull(1)?.let { rawBold ->
            val cleaned = SecuritySanitizer.sanitizeSingleLine(
                rawBold
                    .replace(LINE_LEADING_QUOTE_REGEX, "")
                    .replace(MARKDOWN_NOISE_REGEX, "")
                    .replace(MULTISPACE_REGEX, " "),
                MAX_BULLET_CHARS
            )
            if (cleaned.length >= 4) return cleaned
        }

        val plain = SecuritySanitizer.sanitizeSingleLine(
            trimmed
                .replace(CODE_BLOCK_REGEX, " ")
                .replace(LINE_LEADING_QUOTE_REGEX, "")
                .replace(MARKDOWN_NOISE_REGEX, "")
                .replace(MULTISPACE_REGEX, " "),
            MAX_BULLET_CHARS * 3
        )
        if (plain.isEmpty()) return ""
        val firstSentence = plain.split(SENTENCE_SPLIT_REGEX)
            .firstOrNull { it.trim().length >= 6 }
            ?.trim()
            ?: plain
        if (firstSentence.length <= MAX_BULLET_CHARS) return firstSentence
        val cut = firstSentence.take(MAX_BULLET_CHARS)
        val sp = cut.lastIndexOf(' ')
        return "${(if (sp > 40) cut.substring(0, sp) else cut).trim()}…"
    }

    internal fun buildGroupSummary(bullets: List<String>): String {
        val unique = mutableListOf<String>()
        for (raw in bullets) {
            val clean = SecuritySanitizer.sanitizeSingleLine(raw, MAX_SUMMARY_CHARS)
            if (clean.isNotEmpty() && unique.lastOrNull() != clean) {
                unique += clean
            }
        }
        if (unique.isEmpty()) return ""
        if (unique.size == 1) return unique[0].take(MAX_SUMMARY_CHARS)
        val latest = unique.last()
        if (latest.length >= 48) return latest.take(MAX_SUMMARY_CHARS)
        val first = unique.first()
        val combined = "$first; $latest"
        return if (combined.length <= MAX_SUMMARY_CHARS) combined else latest.take(MAX_SUMMARY_CHARS)
    }

    fun groupForDisplay(
        messages: List<ChatMessageDto>,
        isRussian: Boolean = true
    ): List<ChatDisplayItem> {
        if (messages.isEmpty()) return emptyList()
        val out = ArrayList<ChatDisplayItem>(messages.size)
        var i = 0
        while (i < messages.size) {
            val cur = messages[i]
            if (cur.role != "thought") {
                out += ChatDisplayItem.MessageItem(cur)
                i++
                continue
            }

            // Collect all consecutive role == "thought" messages into one cluster
            val run = mutableListOf<ChatMessageDto>()
            while (i < messages.size && messages[i].role == "thought") {
                run += messages[i]
                i++
            }

            val stepCount = run.sumOf { maxOf(1, it.thoughtStepCount) }
            val allBullets = mutableListOf<String>()
            for (msg in run) {
                val srcBullets = if (msg.thoughtSteps.isNotEmpty()) {
                    msg.thoughtSteps
                } else {
                    listOfNotNull(extractBulletFromText(msg.text).takeIf { it.isNotBlank() })
                }
                for (b in srcBullets) {
                    val cleanB = SecuritySanitizer.sanitizeSingleLine(b, MAX_BULLET_CHARS)
                    if (cleanB.isNotBlank() && allBullets.lastOrNull() != cleanB) {
                        allBullets += cleanB
                    }
                }
            }

            val bullets = allBullets.take(MAX_BULLETS)
            val summary = run.lastOrNull { !it.thoughtSummary.isNullOrBlank() }
                ?.thoughtSummary
                ?.let { SecuritySanitizer.sanitizeSingleLine(it, MAX_SUMMARY_CHARS) }
                ?.takeIf { it.isNotBlank() }
                ?: buildGroupSummary(allBullets)

            val streaming = run.any { it.isStreaming }
            val headline = if (streaming) {
                val stepPart = if (stepCount > 1) {
                    if (isRussian) " · шаг $stepCount" else " · step $stepCount"
                } else {
                    ""
                }
                val sumPart = if (summary.isNotBlank()) " · $summary" else "…"
                if (isRussian) "Думает$stepPart$sumPart" else "Thinking$stepPart$sumPart"
            } else {
                val sumPart = if (summary.isNotBlank()) " · $summary" else ""
                if (isRussian) {
                    "Продумано за ${formatRussianSteps(stepCount)}$sumPart"
                } else {
                    "Thought for ${formatEnglishSteps(stepCount)}$sumPart"
                }
            }

            val rawFull = run.mapNotNull { it.text.trim().takeIf { t -> t.isNotEmpty() } }
                .joinToString("\n\n")
                .take(MAX_RAW_FULL_CHARS)
            val first = run.first()
            val clusterCreatedAt = run.filter { it.createdAt > 0L }.minOfOrNull { it.createdAt } ?: first.createdAt
            val clusterUpdatedAt = (run.maxOfOrNull { it.effectiveUpdatedAt } ?: clusterCreatedAt)
                .coerceAtLeast(clusterCreatedAt)
            out += ChatDisplayItem.ThoughtClusterItem(
                stableKey = "thought_${first.messageId}",
                stepCount = stepCount,
                headline = headline,
                summary = summary,
                bullets = bullets,
                isStreaming = streaming,
                rawFullText = rawFull,
                createdAt = clusterCreatedAt,
                updatedAt = clusterUpdatedAt
            )
        }
        return out
    }
}

// =========================================================================
// Feature 4: Built-In Fallback `/` Slash Commands Catalog & Filter Helper
// =========================================================================

object SlashCommandsCatalog {
    private val CMD_REGEX = Regex("^/[a-z0-9][a-z0-9_-]{0,31}$")
    private const val MAX_COMMANDS = 24
    private const val MAX_FILTER_RESULTS = 12

    // Internal-only agent/system skills that must NEVER be surfaced in the user `/` popover
    private val INTERNAL_ONLY_SLUGS = setOf(
        "swarm_monitor",
        "swarm-monitor",
        "swarm_narrator",
        "swarm-narrator",
        "swarm_pane",
        "swarm-pane",
        "ui-plugin-navigation",
        "ui_plugin_navigation",
        "permissioned-github",
        "permissioned_github"
    )

    val DEFAULT_COMMANDS: List<SlashCommandDto> = listOf(
        SlashCommandDto("/swarm", "Рой агентов", "Запустить автономный рой с QA и Red Team", "builtin"),
        SlashCommandDto("/plan", "План задачи", "Составить пошаговый план перед правками", "builtin"),
        SlashCommandDto("/goal", "Автономная цель", "Вести задачу до полного достижения цели", "builtin"),
        SlashCommandDto("/compact", "Сжать контекст", "Сократить историю чата и освободить память", "builtin"),
        SlashCommandDto("/boost", "Усиленный режим", "Глубокий анализ и тщательная проверка ответа", "builtin"),
        SlashCommandDto("/grill-me", "Интервью по плану", "Уточнить требования через короткие вопросы", "builtin"),
        SlashCommandDto("/schedule", "Расписание", "Поставить таймер или регулярную задачу", "builtin"),
        SlashCommandDto("/browser", "Браузер-агент", "Открыть и проверить сайт через браузер", "builtin"),
        SlashCommandDto("/teamwork", "Командная работа", "Разделить сложную задачу между ролями", "builtin"),
        SlashCommandDto("/learn", "Запомнить правило", "Сохранить решение или правило на будущее", "builtin"),
        SlashCommandDto("/automation", "Автоматизация", "Настроить фоновую автоматическую задачу", "builtin"),
        SlashCommandDto("/plugin", "Плагины", "Управление плагинами и навыками Antigravity", "builtin")
    )

    val DEFAULT_COMMANDS_EN: List<SlashCommandDto> = listOf(
        SlashCommandDto("/swarm", "Agent swarm", "Launch an autonomous swarm with QA and Red Team", "builtin"),
        SlashCommandDto("/plan", "Task plan", "Draft a step-by-step plan before editing", "builtin"),
        SlashCommandDto("/goal", "Autonomous goal", "Drive the task until the goal is fully achieved", "builtin"),
        SlashCommandDto("/compact", "Compact context", "Summarize chat history to free context window", "builtin"),
        SlashCommandDto("/boost", "Boosted mode", "Deep analysis and thorough verification", "builtin"),
        SlashCommandDto("/grill-me", "Plan interview", "Clarify requirements with short questions", "builtin"),
        SlashCommandDto("/schedule", "Schedule", "Set a one-shot timer or recurring task", "builtin"),
        SlashCommandDto("/browser", "Browser agent", "Open and inspect a site via browser", "builtin"),
        SlashCommandDto("/teamwork", "Teamwork", "Split a complex task across specialist roles", "builtin"),
        SlashCommandDto("/learn", "Remember rule", "Persist a solution or rule for future tasks", "builtin"),
        SlashCommandDto("/automation", "Automation", "Set up a background scheduled automation", "builtin"),
        SlashCommandDto("/plugin", "Plugins", "Manage Antigravity plugins and skills", "builtin")
    )

    fun sanitizeAndMerge(
        serverCommands: List<SlashCommandDto>,
        isRussian: Boolean = true
    ): List<SlashCommandDto> {
        val merged = LinkedHashMap<String, SlashCommandDto>()
        for (raw in serverCommands) {
            val trimmedCmd = raw.command.trim().lowercase()
            if (trimmedCmd.isEmpty()) continue
            val cmd = if (trimmedCmd.startsWith("/")) trimmedCmd else "/$trimmedCmd"
            if (!CMD_REGEX.matches(cmd)) continue
            val slug = cmd.removePrefix("/")
            if (slug in INTERNAL_ONLY_SLUGS) continue
            val title = SecuritySanitizer.sanitizeSingleLine(raw.title.ifBlank { slug }, 40)
            val desc = SecuritySanitizer.sanitizeSingleLine(raw.description, 100)
            val src = SecuritySanitizer.sanitizeSingleLine(raw.source.ifBlank { "skill" }, 16).ifBlank { "skill" }
            merged.putIfAbsent(cmd, SlashCommandDto(cmd, title, desc, src))
            if (merged.size >= MAX_COMMANDS) break
        }
        val defaults = if (isRussian) DEFAULT_COMMANDS else DEFAULT_COMMANDS_EN
        for (def in defaults) {
            if (merged.size >= MAX_COMMANDS) break
            merged.putIfAbsent(def.command, def)
        }
        return merged.values.toList()
    }

    /**
     * Returns matching slash commands ONLY while the user is typing a leading `/token`
     * with no whitespace yet (so `/swarm hello` immediately closes the popover).
     */
    fun filterForDraft(draftText: String, commands: List<SlashCommandDto>): List<SlashCommandDto> {
        if (!draftText.startsWith("/")) return emptyList()
        if (draftText.any { it.isWhitespace() }) return emptyList()
        val query = draftText.lowercase()
        if (query == "/") return commands.take(MAX_FILTER_RESULTS)
        val needle = query.removePrefix("/")
        val prefixHits = commands.filter { it.command.removePrefix("/").startsWith(needle) }
        val otherHits = commands.filter { cmd ->
            cmd !in prefixHits && (
                cmd.command.contains(needle) ||
                    cmd.title.lowercase().contains(needle) ||
                    cmd.description.lowercase().contains(needle)
                )
        }
        return (prefixHits + otherHits).take(MAX_FILTER_RESULTS)
    }

    fun applyCommand(selected: SlashCommandDto): String = "${selected.command} "
}

/**
 * Convenience helper for Phase 2 UI: merges server-advertised slash commands with the clean
 * Russian fallback catalog (filtering out internal-only skills) and filters against [input].
 */
fun filterSlashCommands(
    input: String,
    capabilities: CapabilitiesDto = CapabilitiesDto(),
    isRussian: Boolean = true
): List<SlashCommandDto> = SlashCommandsCatalog.filterForDraft(
    draftText = input,
    commands = SlashCommandsCatalog.sanitizeAndMerge(capabilities.slashCommands, isRussian = isRussian)
)

// =========================================================================
// Feature 6: Strict O(N) Inline Markdown Link Tokenizer (`arl-artifact://` & `https://`)
// =========================================================================

sealed class InlineMarkdownToken {
    data class PlainText(val text: String) : InlineMarkdownToken()
    data class ArtifactLink(val label: String, val artifactId: String) : InlineMarkdownToken()
    data class ExternalHttpsLink(val label: String, val url: String) : InlineMarkdownToken()
    data class FileChip(val displayName: String) : InlineMarkdownToken()
}

object InlineMarkdownLinkTokenizer {
    private const val ANCHOR = "]("
    private const val ARTIFACT_SCHEME = "arl-artifact://"
    private const val FILE_SCHEME = "file://"
    private const val MAX_LINKS_PER_TEXT = 64
    private const val MAX_FILE_CHIP_LEN = 48

    private fun isLowerHex32(s: String): Boolean {
        if (s.length != 32) return false
        for (i in 0 until 32) {
            val c = s[i]
            if (c !in '0'..'9' && c !in 'a'..'f') return false
        }
        return true
    }

    private val ENCODED_SLASH_REGEX = Regex("%(?:2f|5c)", RegexOption.IGNORE_CASE)

    private fun extractCleanBasename(raw: String): String {
        val noQuery = raw.substringBefore('?').substringBefore('#').trim()
        val decoded = if (noQuery.indexOf('%') >= 0) {
            runCatching { URLDecoder.decode(noQuery, StandardCharsets.UTF_8.name()) }
                .getOrDefault(noQuery)
                .replace(ENCODED_SLASH_REGEX, "/")
        } else {
            noQuery
        }
        var base = decoded.trim().trim('"', '\'', '`')
        val lastSlash = maxOf(base.lastIndexOf('/'), base.lastIndexOf('\\'))
        if (lastSlash >= 0) {
            base = base.substring(lastSlash + 1)
        }
        if (base.length >= 2 && base[0].isLetter() && base[1] == ':') {
            base = base.substring(2)
        }
        val cleaned = SecuritySanitizer.sanitizeSingleLine(
            base.replace('/', ' ')
                .replace('\\', ' ')
                .replace(':', ' ')
                .replace("..", ""),
            MAX_FILE_CHIP_LEN
        )
        return if (cleaned == "." || cleaned == "..") "" else cleaned
    }

    /**
     * Extracts a clean non-sensitive file basename for non-clickable `file://` chips,
     * stripping drive letters, host directories, query/fragment, and BiDi/control chars.
     */
    internal fun sanitizeFileChipLabel(rawLabel: String, rawUrl: String): String {
        val labelBase = extractCleanBasename(rawLabel)
        val urlWithoutScheme = if (rawUrl.length > FILE_SCHEME.length) rawUrl.substring(FILE_SCHEME.length) else ""
        val urlBase = extractCleanBasename(urlWithoutScheme)
        val chosen = when {
            labelBase.contains('.') && labelBase.length >= 3 -> labelBase
            urlBase.isNotEmpty() -> urlBase
            labelBase.isNotEmpty() -> labelBase
            else -> "file"
        }
        return chosen.take(MAX_FILE_CHIP_LEN).ifBlank { "file" }
    }

    /**
     * Tokenizes inline Markdown into [PlainText], [ArtifactLink] (`arl-artifact://<32-hex>`),
     * and allowlisted [ExternalHttpsLink] (`https://...`) tokens in strict mathematical O(N) time
     * (zero regex backtracking; immune to `RT-P1-02` & `RT-P1-10`).
     */
    fun tokenize(src: String): List<InlineMarkdownToken> {
        if (src.isEmpty()) return emptyList()
        if (src.indexOf('[') < 0) return listOf(InlineMarkdownToken.PlainText(src))
        val firstAnchor = src.indexOf(ANCHOR)
        if (firstAnchor < 0) return listOf(InlineMarkdownToken.PlainText(src))

        val n = src.length
        val tokens = ArrayList<InlineMarkdownToken>()
        var emittedUpTo = 0
        var searchPos = firstAnchor
        var linkCount = 0

        fun appendPlain(text: String) {
            if (text.isEmpty()) return
            val prev = tokens.lastOrNull()
            if (prev is InlineMarkdownToken.PlainText) {
                tokens[tokens.lastIndex] = InlineMarkdownToken.PlainText(prev.text + text)
            } else {
                tokens += InlineMarkdownToken.PlainText(text)
            }
        }

        while (searchPos < n && linkCount < MAX_LINKS_PER_TEXT) {
            val anchor = if (searchPos == firstAnchor && emittedUpTo == 0) firstAnchor else src.indexOf(ANCHOR, searchPos)
            if (anchor < 0) break

            val urlStart = anchor + ANCHOR.length
            var urlEnd = urlStart
            while (urlEnd < n) {
                val c = src[urlEnd]
                if (c == ')' || c == '[' || c == ']' || c == '(' || c <= ' ' || (c >= '\u0080' && c.isWhitespace())) {
                    break
                }
                urlEnd++
            }
            if (urlEnd >= n) break
            if (urlEnd <= urlStart || src[urlEnd] != ')') {
                searchPos = if (src[urlEnd] == ']') urlEnd else urlEnd + 1
                continue
            }

            val closeParen = urlEnd

            // RT-P15-04: Perform fast backward `[` + non-empty label check BEFORE any java.net.URI allocation
            var openBracket = -1
            var hasNonWsInLabel = false
            var back = anchor - 1
            while (back >= emittedUpTo) {
                val ch = src[back]
                if (ch == '[') {
                    openBracket = back
                    break
                }
                if (ch == ']' || ch == '\n' || ch == '\r') {
                    break
                }
                if (!hasNonWsInLabel && ch > ' ' && (ch < '\u0080' || !ch.isWhitespace())) {
                    hasNonWsInLabel = true
                }
                back--
            }

            if (openBracket < 0 || !hasNonWsInLabel) {
                searchPos = closeParen + 1
                continue
            }

            val rawLabel = src.substring(openBracket + 1, anchor)

            val rawUrl = src.substring(urlStart, closeParen)
            val artifactId: String? = if (rawUrl.startsWith(ARTIFACT_SCHEME)) {
                val candidateId = rawUrl.substring(ARTIFACT_SCHEME.length)
                if (isLowerHex32(candidateId)) candidateId else null
            } else {
                null
            }
            val externalUrl: String? = if (artifactId == null && SecuritySanitizer.isSafeExternalHttpsUrl(rawUrl)) {
                rawUrl
            } else {
                null
            }
            val fileChipName: String? = if (
                artifactId == null &&
                externalUrl == null &&
                rawUrl.startsWith(FILE_SCHEME, ignoreCase = true)
            ) {
                sanitizeFileChipLabel(rawLabel, rawUrl)
            } else {
                null
            }

            if (artifactId == null && externalUrl == null && fileChipName == null) {
                searchPos = closeParen + 1
                continue
            }

            val label = SecuritySanitizer.sanitizeSingleLine(rawLabel, 140)
            if (label.isEmpty() && fileChipName == null) {
                searchPos = closeParen + 1
                continue
            }

            if (openBracket > emittedUpTo) {
                appendPlain(src.substring(emittedUpTo, openBracket))
            }
            when {
                artifactId != null -> {
                    tokens += InlineMarkdownToken.ArtifactLink(label = label, artifactId = artifactId)
                }
                externalUrl != null -> {
                    tokens += InlineMarkdownToken.ExternalHttpsLink(label = label, url = externalUrl)
                }
                fileChipName != null -> {
                    tokens += InlineMarkdownToken.FileChip(displayName = fileChipName)
                }
            }
            linkCount++
            emittedUpTo = closeParen + 1
            searchPos = closeParen + 1
        }

        if (emittedUpTo < n) {
            appendPlain(src.substring(emittedUpTo, n))
        }
        return tokens
    }

    /**
     * Extracts deduplicated `arl-artifact://<32-hex>` links outside fenced code blocks
     * (both backtick and tilde fences) in strict O(N) time for Phase-2 preview cards.
     */
    fun extractArtifactLinks(markdown: String): List<InlineMarkdownToken.ArtifactLink> {
        if (!markdown.contains(ARTIFACT_SCHEME)) return emptyList()
        val seen = LinkedHashSet<String>()
        val out = ArrayList<InlineMarkdownToken.ArtifactLink>()
        var activeFenceChar = '\u0000'
        var activeFenceLen = 0
        for (line in markdown.lines()) {
            val trimmed = line.trimStart()
            val first = trimmed.firstOrNull()
            if (first == '`' || first == '~') {
                var count = 0
                while (count < trimmed.length && trimmed[count] == first) count++
                if (count >= 3) {
                    if (activeFenceLen == 0) {
                        activeFenceChar = first
                        activeFenceLen = count
                        continue
                    } else if (
                        first == activeFenceChar &&
                        count >= activeFenceLen &&
                        trimmed.substring(count).isBlank()
                    ) {
                        activeFenceLen = 0
                        activeFenceChar = '\u0000'
                        continue
                    }
                }
            }
            if (activeFenceLen > 0) continue
            for (tok in tokenize(line)) {
                if (tok is InlineMarkdownToken.ArtifactLink && seen.add(tok.artifactId)) {
                    out += tok
                    if (out.size >= MAX_LINKS_PER_TEXT) return out
                }
            }
        }
        return out
    }
}

// =========================================================================
// Feature 7: Message Timestamps & Session Stall-Tracking Formatter
// =========================================================================

enum class SessionPulseStatus {
    IDLE,
    ACTIVE,
    STALLED
}

data class SessionPulseInfo(
    val status: SessionPulseStatus,
    val elapsedSec: Long,
    val lastTimeLabel: String,
    val badgeText: String,
    val drawerRowSubtitle: String
)

object SessionTimeFormatter {
    const val DEFAULT_STALL_THRESHOLD_MS: Long = 90_000L

    // Upper epoch bound (Jan 1 of next century UTC) so absurd/overflowing timestamps fail closed instead of throwing DateTimeException.
    const val MAX_SAFE_EPOCH_MS: Long = 4_102_444_800_000L

    private val RU_SHORT_MONTHS = arrayOf(
        "янв", "фев", "мар", "апр", "май", "июн",
        "июл", "авг", "сен", "окт", "ноя", "дек"
    )

    private val EN_SHORT_MONTHS = arrayOf(
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    )

    fun isSafeEpochMs(epochMs: Long): Boolean = epochMs in 1L..MAX_SAFE_EPOCH_MS

    private fun toZonedDateTimeOrNull(epochMs: Long, zoneId: ZoneId): ZonedDateTime? {
        if (!isSafeEpochMs(epochMs)) return null
        return runCatching { Instant.ofEpochMilli(epochMs).atZone(zoneId) }.getOrNull()
    }

    private fun twoDigits(n: Int): String = if (n < 10) "0$n" else n.toString()

    private fun formatClockHm(zdt: ZonedDateTime): String =
        "${twoDigits(zdt.hour)}:${twoDigits(zdt.minute)}"

    private fun formatClockHms(zdt: ZonedDateTime): String =
        "${twoDigits(zdt.hour)}:${twoDigits(zdt.minute)}:${twoDigits(zdt.second)}"

    private fun formatDayMonth(zdt: ZonedDateTime, isRussian: Boolean = true): String {
        val monthIdx = (zdt.monthValue - 1).coerceIn(0, 11)
        val months = if (isRussian) RU_SHORT_MONTHS else EN_SHORT_MONTHS
        return "${zdt.dayOfMonth} ${months[monthIdx]}"
    }

    fun formatMessageTimestamp(
        epochMs: Long,
        nowMs: Long = System.currentTimeMillis(),
        zoneId: ZoneId = ZoneId.systemDefault(),
        isRussian: Boolean = true
    ): String {
        val msgZdt = toZonedDateTimeOrNull(epochMs, zoneId) ?: return ""
        val nowZdt = toZonedDateTimeOrNull(nowMs, zoneId)
        val hm = formatClockHm(msgZdt)
        if (nowZdt == null) return hm
        val nowDate = nowZdt.toLocalDate()
        val msgDate = msgZdt.toLocalDate()
        return when {
            msgDate == nowDate -> hm
            msgDate == nowDate.minusDays(1L) -> if (isRussian) "вчера, $hm" else "yesterday, $hm"
            else -> "${formatDayMonth(msgZdt, isRussian)}, $hm"
        }
    }

    fun formatDrawerActivityTimestamp(
        epochMs: Long,
        nowMs: Long = System.currentTimeMillis(),
        zoneId: ZoneId = ZoneId.systemDefault(),
        isRussian: Boolean = true
    ): String {
        val msgZdt = toZonedDateTimeOrNull(epochMs, zoneId) ?: return ""
        val nowZdt = toZonedDateTimeOrNull(nowMs, zoneId)
        if (nowZdt == null) return formatClockHm(msgZdt)
        val nowDate = nowZdt.toLocalDate()
        val msgDate = msgZdt.toLocalDate()
        return when {
            msgDate == nowDate -> formatClockHm(msgZdt)
            msgDate == nowDate.minusDays(1L) -> if (isRussian) "вчера" else "yesterday"
            else -> formatDayMonth(msgZdt, isRussian)
        }
    }

    fun formatThoughtTimestampRange(
        createdAtMs: Long,
        updatedAtMs: Long,
        nowMs: Long = System.currentTimeMillis(),
        zoneId: ZoneId = ZoneId.systemDefault(),
        isRussian: Boolean = true
    ): String {
        val startMs = if (isSafeEpochMs(createdAtMs)) createdAtMs else updatedAtMs
        val startZdt = toZonedDateTimeOrNull(startMs, zoneId) ?: return ""
        val endMs = if (isSafeEpochMs(updatedAtMs) && updatedAtMs > startMs) updatedAtMs else startMs
        val endZdt = toZonedDateTimeOrNull(endMs, zoneId) ?: startZdt
        val startHm = formatClockHm(startZdt)
        val endHm = formatClockHm(endZdt)
        val nowZdt = toZonedDateTimeOrNull(nowMs, zoneId)
        val base = if (nowZdt == null) {
            startHm
        } else {
            val nowDate = nowZdt.toLocalDate()
            val startDate = startZdt.toLocalDate()
            when {
                startDate == nowDate -> startHm
                startDate == nowDate.minusDays(1L) -> if (isRussian) "вчера, $startHm" else "yesterday, $startHm"
                else -> "${formatDayMonth(startZdt, isRussian)}, $startHm"
            }
        }
        return if (endHm != startHm) "$base–$endHm" else base
    }

    internal fun formatRussianShortDuration(elapsedSec: Long): String {
        val sec = elapsedSec.coerceAtLeast(0L)
        return when {
            sec < 60L -> "$sec сек"
            sec < 3_600L -> "${sec / 60L} мин"
            sec < 86_400L -> {
                val h = sec / 3_600L
                val m = (sec % 3_600L) / 60L
                if (m > 0L) "$h ч $m мин" else "$h ч"
            }
            else -> "более 24 ч"
        }
    }

    internal fun formatEnglishShortDuration(elapsedSec: Long): String {
        val sec = elapsedSec.coerceAtLeast(0L)
        return when {
            sec < 60L -> "${sec}s"
            sec < 3_600L -> "${sec / 60L}m"
            sec < 86_400L -> {
                val h = sec / 3_600L
                val m = (sec % 3_600L) / 60L
                if (m > 0L) "${h}h ${m}m" else "${h}h"
            }
            else -> "over 24h"
        }
    }

    internal fun formatRussianRelativeElapsed(elapsedSec: Long): String {
        val sec = elapsedSec.coerceAtLeast(0L)
        return when {
            sec < 5L -> "только что"
            sec < 60L -> "$sec сек назад"
            sec < 3_600L -> "${sec / 60L} мин назад"
            sec < 86_400L -> {
                val h = sec / 3_600L
                val m = (sec % 3_600L) / 60L
                if (m > 0L) "$h ч $m мин назад" else "$h ч назад"
            }
            else -> "более 24 ч назад"
        }
    }

    internal fun formatEnglishRelativeElapsed(elapsedSec: Long): String {
        val sec = elapsedSec.coerceAtLeast(0L)
        return when {
            sec < 5L -> "just now"
            sec < 60L -> "${sec}s ago"
            sec < 3_600L -> "${sec / 60L}m ago"
            sec < 86_400L -> {
                val h = sec / 3_600L
                val m = (sec % 3_600L) / 60L
                if (m > 0L) "${h}h ${m}m ago" else "${h}h ago"
            }
            else -> "over 24h ago"
        }
    }

    fun computeSessionPulse(
        isRunning: Boolean,
        lastActivityAtMs: Long,
        nowMs: Long = System.currentTimeMillis(),
        stallThresholdMs: Long = DEFAULT_STALL_THRESHOLD_MS,
        zoneId: ZoneId = ZoneId.systemDefault(),
        isRussian: Boolean = true
    ): SessionPulseInfo {
        val safeThreshold = stallThresholdMs.coerceAtLeast(1_000L)
        if (!isRunning) {
            val label = formatDrawerActivityTimestamp(lastActivityAtMs, nowMs, zoneId, isRussian)
            return SessionPulseInfo(
                status = SessionPulseStatus.IDLE,
                elapsedSec = 0L,
                lastTimeLabel = label,
                badgeText = "",
                drawerRowSubtitle = label
            )
        }

        val zdt = toZonedDateTimeOrNull(lastActivityAtMs, zoneId)
        if (zdt == null) {
            val workingLabel = if (isRussian) "В работе" else "Working"
            return SessionPulseInfo(
                status = SessionPulseStatus.ACTIVE,
                elapsedSec = 0L,
                lastTimeLabel = "",
                badgeText = workingLabel,
                drawerRowSubtitle = workingLabel
            )
        }

        // Guard signed 64-bit Long subtraction against hostile/negative nowMs (RT-F7-02)
        val elapsedMs = if (!isSafeEpochMs(nowMs) || nowMs <= lastActivityAtMs) 0L else nowMs - lastActivityAtMs
        val elapsedSec = elapsedMs / 1_000L
        val hm = formatClockHm(zdt)
        val hms = formatClockHms(zdt)
        val isStalled = elapsedMs >= safeThreshold

        return if (isStalled) {
            val dur = if (isRussian) formatRussianShortDuration(elapsedSec) else formatEnglishShortDuration(elapsedSec)
            SessionPulseInfo(
                status = SessionPulseStatus.STALLED,
                elapsedSec = elapsedSec,
                lastTimeLabel = hms,
                badgeText = if (isRussian) {
                    "Нет новых шагов $dur · посл. в $hms"
                } else {
                    "No new steps for $dur · last at $hms"
                },
                drawerRowSubtitle = if (isRussian) {
                    "Без отклика $dur · $hm"
                } else {
                    "Unresponsive $dur · $hm"
                }
            )
        } else {
            val rel = if (isRussian) formatRussianRelativeElapsed(elapsedSec) else formatEnglishRelativeElapsed(elapsedSec)
            SessionPulseInfo(
                status = SessionPulseStatus.ACTIVE,
                elapsedSec = elapsedSec,
                lastTimeLabel = hms,
                badgeText = if (isRussian) {
                    "Отклик $hms · $rel"
                } else {
                    "Active $hms · $rel"
                },
                drawerRowSubtitle = if (isRussian) {
                    "В работе · $hm ($rel)"
                } else {
                    "Working · $hm ($rel)"
                }
            )
        }
    }
}
