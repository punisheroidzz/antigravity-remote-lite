package app.antigravity.remote.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import app.antigravity.remote.data.WsE2eeFrameDto
import com.google.crypto.tink.subtle.X25519
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cryptographic primitives for Antigravity Remote Lite v2 & v3 (`auth_v3`):
 * - v3 Zero-QR locator (`locSlotId`, `K_loc_disc`, `K_gate`) & 2-RTT server-pinned password login
 *   (`PBKDF2WithHmacSHA256`, ECDSA P-256 `serverSig`, hybrid `DH || pwdKey` response wrapping)
 * - v2 Setup key derivations (`keyId`, `K_disc`, `K_auth`, `bootSlotId`, `devSlotId`, `K_dev_disc`)
 * - Hardware-backed AndroidKeyStore ECDSA P-256 (`SHA256withECDSA` DER) for `ARL2` & WS E2EE
 * - Mandatory Phase-1 WebSocket E2EE (`e2ee_v2`) with deterministic IVs and strict monotonic counters
 */
object E2eeCrypto {

    const val AUTH_SCHEME_V2 = "ecdsa_p256_v2"
    const val EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    const val WS_E2EE_MAX_PLAINTEXT_BYTES = 262_144 // 256 KiB decrypted UTF-8 limit
    const val WS_E2EE_REKEY_COUNTER_LIMIT = 1L shl 31
    const val LOGIN_V3_MIN_KDF_ITER = 300_000
    const val LOGIN_V3_MAX_KDF_ITER = 1_500_000

    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val HEX_CHARS = "0123456789abcdef"
    private val secureRandom = SecureRandom()

    interface DeviceKeySigner {
        fun signEcdsaDer(keyAlias: String, data: ByteArray): ByteArray
    }

    object AndroidKeyStoreSigner : DeviceKeySigner {

        /**
         * Generates a non-exportable ECDSA P-256 keypair inside AndroidKeyStore
         * (kept background-usable per RT-V3-04 so FGS WebSocket reconnects work while locked)
         * and returns the X.509 SPKI DER-encoded public key bytes.
         */
        fun generateDeviceKeyPair(keyAlias: String): ByteArray {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_SIGN
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            kpg.initialize(spec)
            val pair = kpg.generateKeyPair()
            return pair.public.encoded
        }

        override fun signEcdsaDer(keyAlias: String, data: ByteArray): ByteArray {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            val entry = ks.getEntry(keyAlias, null) as? KeyStore.PrivateKeyEntry
                ?: throw IllegalStateException("Hardware signing key not found for alias")
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initSign(entry.privateKey)
            sig.update(data)
            return sig.sign()
        }

        fun deleteKeyEntry(keyAlias: String) {
            if (keyAlias.isBlank()) return
            runCatching {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                if (ks.containsAlias(keyAlias)) {
                    ks.deleteEntry(keyAlias)
                }
            }
        }
    }

    // =========================================================================
    // Encoding & Low-Level Primitives
    // =========================================================================

    fun b64UrlEncode(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun b64UrlDecode(raw: String): ByteArray =
        Base64.getUrlDecoder().decode(raw.trim())

    fun b64StdEncode(bytes: ByteArray): String =
        Base64.getEncoder().encodeToString(bytes)

    fun b64StdDecode(raw: String): ByteArray =
        Base64.getDecoder().decode(raw.trim())

    fun toLowerHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    fun fromHex(hex: String): ByteArray {
        val clean = hex.trim()
        require(clean.length % 2 == 0) { "Invalid hex length" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            val hi = Character.digit(clean[i * 2], 16)
            val lo = Character.digit(clean[i * 2 + 1], 16)
            require(hi >= 0 && lo >= 0) { "Invalid hex character" }
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun utf8(text: String): ByteArray = text.toByteArray(StandardCharsets.UTF_8)

    fun concat(vararg chunks: ByteArray): ByteArray {
        val total = chunks.sumOf { it.size }
        val out = ByteArray(total)
        var offset = 0
        for (c in chunks) {
            System.arraycopy(c, 0, out, offset, c.size)
            offset += c.size
        }
        return out
    }

    fun randomBytes(size: Int): ByteArray = ByteArray(size).also { secureRandom.nextBytes(it) }

    fun zeroize(vararg arrays: ByteArray?) {
        for (arr in arrays) {
            arr?.fill(0)
        }
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun sha256Hex(data: ByteArray): String = toLowerHex(sha256(data))

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /**
     * Pure RFC 5869 HKDF-SHA256 matching Node.js `crypto.hkdfSync('sha256', ikm, salt, info, len)`.
     */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..(255 * 32)) { "Invalid HKDF output length: $length" }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(effectiveSalt, ikm)
        val result = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        try {
            while (offset < length) {
                val mac = Mac.getInstance("HmacSHA256")
                mac.init(SecretKeySpec(prk, "HmacSHA256"))
                mac.update(t)
                mac.update(info)
                mac.update(counter.toByte())
                t = mac.doFinal()
                val copyLen = minOf(t.size, length - offset)
                System.arraycopy(t, 0, result, offset, copyLen)
                offset += copyLen
                counter++
            }
            return result
        } finally {
            prk.fill(0)
            t.fill(0)
        }
    }

    /**
     * PBKDF2-HMAC-SHA256 matching Node.js `crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iter, 32, 'sha256')`.
     * Caller MUST execute on Dispatchers.Default and zeroize both `passwordChars` and the returned key.
     */
    fun derivePbkdf2Sha256(
        passwordChars: CharArray,
        salt: ByteArray,
        iterations: Int,
        keyLenBytes: Int = 32
    ): ByteArray {
        require(iterations in LOGIN_V3_MIN_KDF_ITER..LOGIN_V3_MAX_KDF_ITER) {
            "PBKDF2 iterations out of safe bounds: $iterations"
        }
        require(salt.size in 16..64) { "Invalid PBKDF2 salt length: ${salt.size}" }
        val spec = PBEKeySpec(passwordChars, salt, iterations, keyLenBytes * 8)
        return try {
            val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            skf.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    fun aesGcmEncrypt(key: ByteArray, iv: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 32) { "AES-256 key must be 32 bytes" }
        require(iv.size == 12) { "AES-GCM IV must be 12 bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun aesGcmDecrypt(key: ByteArray, iv: ByteArray, ctWithTag: ByteArray, aad: ByteArray): ByteArray {
        require(key.size == 32) { "AES-256 key must be 32 bytes" }
        require(iv.size == 12) { "AES-GCM IV must be 12 bytes" }
        require(ctWithTag.size >= 16) { "Ciphertext shorter than GCM tag" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(ctWithTag)
    }

    fun generateX25519PrivateKey(): ByteArray = X25519.generatePrivateKey()

    fun x25519PublicFromPrivate(privateKey: ByteArray): ByteArray {
        require(privateKey.size == 32) { "X25519 private key must be 32 bytes" }
        return X25519.publicFromPrivate(privateKey)
    }

    fun x25519SharedSecret(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        require(privateKey.size == 32 && peerPublicKey.size == 32) { "X25519 keys must be 32 bytes" }
        val shared = X25519.computeSharedSecret(privateKey, peerPublicKey)
        var nonZero = 0
        for (b in shared) nonZero = nonZero or (b.toInt() and 0xFF)
        if (nonZero == 0) {
            shared.fill(0)
            throw SecurityException("Rejected low-order X25519 all-zero shared secret")
        }
        return shared
    }

    fun verifyEcdsaDer(spkiDerBytes: ByteArray, data: ByteArray, derSig: ByteArray): Boolean {
        return runCatching {
            val kf = KeyFactory.getInstance("EC")
            val pubKey = kf.generatePublic(X509EncodedKeySpec(spkiDerBytes))
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initVerify(pubKey)
            sig.update(data)
            sig.verify(derSig)
        }.getOrDefault(false)
    }

    // =========================================================================
    // v3 Zero-QR Locator & Authenticated Password Login (`auth_v3` — #48)
    // =========================================================================

    fun deriveV3LocSlotId(gistId: String): String =
        sha256Hex(utf8("arl-v3-loc-slot|${gistId.trim().lowercase()}")).substring(0, 16)

    fun deriveV3LocDiscKey(kLoc: ByteArray, gistId: String): ByteArray {
        require(kLoc.size == 32) { "kLoc must be 32 bytes" }
        return hkdfSha256(kLoc, utf8("arl-v3-loc"), utf8("loc|${gistId.trim().lowercase()}"), 32)
    }

    fun deriveV3GateKey(kLoc: ByteArray, gistId: String): ByteArray {
        require(kLoc.size == 32) { "kLoc must be 32 bytes" }
        return hkdfSha256(kLoc, utf8("arl-v3-gate"), utf8("login-init|${gistId.trim().lowercase()}"), 32)
    }

    fun computeLoginV3AppGate(
        kGate: ByteArray,
        cPubB64Url: String,
        clientNonceB64Url: String,
        tsMs: Long
    ): String {
        val msg = utf8("arl-login-v3-init|$cPubB64Url|$clientNonceB64Url|$tsMs")
        return b64UrlEncode(hmacSha256(kGate, msg))
    }

    fun buildLoginV3Transcript(
        challengeId: String,
        cPubB64Url: String,
        sPubB64Url: String,
        clientNonceB64Url: String,
        serverNonceB64Url: String,
        kdfSaltB64Url: String,
        kdfIter: Int
    ): String =
        "arl-login-v3|$challengeId|$cPubB64Url|$sPubB64Url|$clientNonceB64Url|$serverNonceB64Url|$kdfSaltB64Url|$kdfIter"

    fun verifyLoginV3ServerSig(
        serverIdPubSpkiDer: ByteArray,
        loginTranscript: String,
        serverSigB64Url: String
    ): Boolean {
        val sigBytes = runCatching { b64UrlDecode(serverSigB64Url) }.getOrNull() ?: return false
        return verifyEcdsaDer(serverIdPubSpkiDer, utf8("arl-login-v3-srv|$loginTranscript"), sigBytes)
    }

    fun deriveLoginV3ReqWrapKey(dh: ByteArray, loginTranscript: String): ByteArray {
        require(dh.size == 32) { "DH must be 32 bytes" }
        val transcriptHash = sha256(utf8(loginTranscript))
        return hkdfSha256(dh, transcriptHash, utf8("login-req-aes256gcm"), 32)
    }

    fun computeLoginV3PwdProof(
        pwdKey: ByteArray,
        loginTranscript: String,
        dh: ByteArray
    ): String {
        require(pwdKey.size == 32 && dh.size == 32) { "pwdKey and DH must be 32 bytes" }
        val msg = utf8("arl-login-v3-pwd|$loginTranscript|${b64UrlEncode(dh)}")
        return b64UrlEncode(hmacSha256(pwdKey, msg))
    }

    /**
     * Hybrid response-wrapping key (`RT-V3-02`): binds BOTH ephemeral X25519 DH and PBKDF2 `pwdKey`.
     */
    fun deriveLoginV3RespWrapKey(
        dh: ByteArray,
        pwdKey: ByteArray,
        loginTranscript: String
    ): ByteArray {
        require(dh.size == 32 && pwdKey.size == 32) { "DH and pwdKey must be 32 bytes" }
        val ikm = concat(dh, pwdKey)
        val transcriptHash = sha256(utf8(loginTranscript))
        return try {
            hkdfSha256(ikm, transcriptHash, utf8("login-resp-aes256gcm"), 32)
        } finally {
            ikm.fill(0)
        }
    }

    fun encryptLoginV3Request(
        kReqWrap: ByteArray,
        challengeId: String,
        plaintextJson: String,
        iv: ByteArray = randomBytes(12)
    ): Pair<String, String> {
        val ct = aesGcmEncrypt(kReqWrap, iv, utf8(plaintextJson), utf8("arl-login-req-v3|$challengeId"))
        return b64UrlEncode(iv) to b64UrlEncode(ct)
    }

    fun decryptLoginV3Response(
        kRespWrap: ByteArray,
        challengeId: String,
        ivB64Url: String,
        ctB64Url: String
    ): String {
        val iv = b64UrlDecode(ivB64Url)
        val ct = b64UrlDecode(ctB64Url)
        val plain = aesGcmDecrypt(kRespWrap, iv, ct, utf8("arl-login-resp-v3|$challengeId"))
        return String(plain, StandardCharsets.UTF_8)
    }

    // =========================================================================
    // v4 RustDesk-Style Zero-Amplification UDP LAN Rendezvous (`arl-lan-v1`, #59)
    // =========================================================================

    fun deriveLanProbeKey(deviceDiscKey: ByteArray, deviceId: String): ByteArray {
        require(deviceDiscKey.size == 32) { "deviceDiscKey must be 32 bytes" }
        return hkdfSha256(deviceDiscKey, utf8("arl-lan-v1"), utf8("probe|${deviceId.trim()}"), 32)
    }

    fun computeLanProbeMac(
        kLanProbe: ByteArray,
        deviceId: String,
        nonceB64Url: String,
        tsMs: Long
    ): String {
        require(kLanProbe.size == 32) { "kLanProbe must be 32 bytes" }
        val msg = utf8("arl-lan-v1-probe|${deviceId.trim()}|$nonceB64Url|$tsMs")
        return b64UrlEncode(hmacSha256(kLanProbe, msg))
    }

    fun buildLanPongSignInput(
        deviceId: String,
        nonceB64Url: String,
        ip: String,
        port: Int,
        spki: String,
        tsMs: Long
    ): ByteArray = utf8("arl-lan-v1-pong|${deviceId.trim()}|$nonceB64Url|${ip.trim()}|$port|${spki.trim()}|$tsMs")

    fun verifyLanPongSig(
        serverIdPubSpkiDer: ByteArray,
        deviceId: String,
        nonceB64Url: String,
        ip: String,
        port: Int,
        spki: String,
        tsMs: Long,
        sigB64Url: String
    ): Boolean {
        val sigBytes = runCatching { b64UrlDecode(sigB64Url) }.getOrNull() ?: return false
        val signInput = buildLanPongSignInput(deviceId, nonceB64Url, ip, port, spki, tsMs)
        return verifyEcdsaDer(serverIdPubSpkiDer, signInput, sigBytes)
    }

    // =========================================================================
    // Section B: v2 Master & Discovery Key Derivations
    // =========================================================================

    fun deriveKeyId(mk: ByteArray): String {
        require(mk.size == 32) { "MK must be 32 bytes" }
        return sha256Hex(concat(utf8("arl-v2-keyid|"), mk)).substring(0, 16)
    }

    fun deriveBootDiscKey(mk: ByteArray, gistId: String): ByteArray {
        require(mk.size == 32) { "MK must be 32 bytes" }
        return hkdfSha256(mk, utf8("arl-v2-disc"), utf8("boot|${gistId.lowercase()}"), 32)
    }

    fun deriveAuthKey(mk: ByteArray, keyId: String): ByteArray {
        require(mk.size == 32) { "MK must be 32 bytes" }
        return hkdfSha256(mk, utf8("arl-v2-auth"), utf8("enroll|$keyId"), 32)
    }

    fun deriveBootSlotId(gistId: String, keyId: String): String =
        sha256Hex(utf8("arl-v2-boot-slot|${gistId.lowercase()}|$keyId")).substring(0, 16)

    fun deriveDevSlotId(gistId: String, deviceId: String): String =
        sha256Hex(utf8("arl-v2-dev-slot|${gistId.lowercase()}|${deviceId.trim()}")).substring(0, 16)

    fun deriveDevDiscKey(deviceDiscKey: ByteArray, gistId: String, deviceId: String): ByteArray {
        require(deviceDiscKey.size == 32) { "deviceDiscKey must be 32 bytes" }
        return hkdfSha256(
            deviceDiscKey,
            utf8("arl-v2-dev-disc"),
            utf8("${gistId.lowercase()}|${deviceId.trim()}"),
            32
        )
    }

    // =========================================================================
    // Section D: v2 2-RTT Enrollment Helpers (Retained Fallback)
    // =========================================================================

    class EnrollKeys(
        val kS2c: ByteArray,
        val kC2s: ByteArray,
        val kWrap: ByteArray
    ) {
        fun zeroize() = zeroize(kS2c, kC2s, kWrap)
    }

    fun computeEnrollInitTag(
        kAuth: ByteArray,
        keyId: String,
        cPubB64Url: String,
        clientNonceB64Url: String,
        tsMs: Long
    ): String {
        val msg = utf8("init|$keyId|$cPubB64Url|$clientNonceB64Url|$tsMs")
        return b64UrlEncode(hmacSha256(kAuth, msg))
    }

    fun buildEnrollTranscript(
        keyId: String,
        cPubB64Url: String,
        sPubB64Url: String,
        clientNonceB64Url: String,
        serverNonceB64Url: String
    ): String = "arl-enroll-v2|$keyId|$cPubB64Url|$sPubB64Url|$clientNonceB64Url|$serverNonceB64Url"

    fun deriveEnrollKeys(dh: ByteArray, mk: ByteArray, transcript: String): EnrollKeys {
        require(dh.size == 32 && mk.size == 32) { "DH and MK must be 32 bytes" }
        val ikm = concat(dh, mk)
        val salt = sha256(utf8(transcript))
        return try {
            EnrollKeys(
                kS2c = hkdfSha256(ikm, salt, utf8("srv-proof"), 32),
                kC2s = hkdfSha256(ikm, salt, utf8("cli-proof"), 32),
                kWrap = hkdfSha256(ikm, salt, utf8("wrap-aes256gcm"), 32)
            )
        } finally {
            ikm.fill(0)
        }
    }

    fun computeServerProof(kS2c: ByteArray, transcript: String): String =
        b64UrlEncode(hmacSha256(kS2c, utf8("srv|$transcript")))

    fun verifyServerProof(kS2c: ByteArray, transcript: String, providedB64Url: String): Boolean {
        val expected = hmacSha256(kS2c, utf8("srv|$transcript"))
        val actual = runCatching { b64UrlDecode(providedB64Url) }.getOrNull() ?: return false
        return constantTimeEquals(expected, actual)
    }

    fun computeClientProof(
        kC2s: ByteArray,
        transcript: String,
        ivB64Url: String,
        ctB64Url: String
    ): String = b64UrlEncode(hmacSha256(kC2s, utf8("cli|$transcript|$ivB64Url|$ctB64Url")))

    fun encryptEnrollRequest(
        kWrap: ByteArray,
        challengeId: String,
        plaintextJson: String,
        iv: ByteArray = randomBytes(12)
    ): Pair<String, String> {
        val ct = aesGcmEncrypt(kWrap, iv, utf8(plaintextJson), utf8("arl-enroll-req-v2|$challengeId"))
        return b64UrlEncode(iv) to b64UrlEncode(ct)
    }

    fun decryptEnrollResponse(
        kWrap: ByteArray,
        challengeId: String,
        ivB64Url: String,
        ctB64Url: String
    ): String {
        val iv = b64UrlDecode(ivB64Url)
        val ct = b64UrlDecode(ctB64Url)
        val plain = aesGcmDecrypt(kWrap, iv, ct, utf8("arl-enroll-resp-v2|$challengeId"))
        return String(plain, StandardCharsets.UTF_8)
    }

    // =========================================================================
    // Section E: Per-Request ARL2 Authorization Header
    // =========================================================================

    fun buildArl2Canonical(
        method: String,
        pathname: String,
        rawQuery: String,
        normalizedHost: String,
        tsMs: Long,
        nonceB64Url: String,
        contentSha256Hex: String
    ): String = "ARL2|${method.uppercase()}|$pathname|$rawQuery|${normalizedHost.lowercase()}|$tsMs|$nonceB64Url|${contentSha256Hex.lowercase()}"

    fun buildArl2Header(
        deviceId: String,
        tsMs: Long,
        nonceB64Url: String,
        ecdsaDerSig: ByteArray
    ): String = "ARL2 $deviceId.$tsMs.$nonceB64Url.${b64UrlEncode(ecdsaDerSig)}"

    // =========================================================================
    // Section F: Phase-1 Mandatory WebSocket E2EE (e2ee_v2)
    // =========================================================================

    class WsE2eeKeys(
        val sessionHash: ByteArray,
        val kC2s: ByteArray,
        val ivPrefixC2s: ByteArray,
        val kS2c: ByteArray,
        val ivPrefixS2c: ByteArray
    ) {
        fun zeroize() = zeroize(sessionHash, kC2s, ivPrefixC2s, kS2c, ivPrefixS2c)
    }

    fun buildWsClientHelloSignInput(
        deviceId: String,
        cPubB64Url: String,
        cNonceB64Url: String,
        upgradeNonce: String
    ): ByteArray = utf8("arl-ws-e2ee-v2-cli|$deviceId|$cPubB64Url|$cNonceB64Url|$upgradeNonce")

    fun buildWsTranscript(
        deviceId: String,
        upgradeNonce: String,
        cPubB64Url: String,
        sPubB64Url: String,
        cNonceB64Url: String,
        sNonceB64Url: String
    ): String = "arl-ws-e2ee-v2|$deviceId|$upgradeNonce|$cPubB64Url|$sPubB64Url|$cNonceB64Url|$sNonceB64Url"

    fun buildWsServerHelloSignInput(wsTranscript: String): ByteArray =
        utf8("arl-ws-e2ee-v2-srv|$wsTranscript")

    fun deriveWsKeys(wsDH: ByteArray, wsTranscript: String): WsE2eeKeys {
        require(wsDH.size == 32) { "wsDH must be 32 bytes" }
        val sessionHash = sha256(utf8(wsTranscript))
        return WsE2eeKeys(
            sessionHash = sessionHash,
            kC2s = hkdfSha256(wsDH, sessionHash, utf8("c2s-aes256gcm"), 32),
            ivPrefixC2s = hkdfSha256(wsDH, sessionHash, utf8("c2s-iv-prefix"), 4),
            kS2c = hkdfSha256(wsDH, sessionHash, utf8("s2c-aes256gcm"), 32),
            ivPrefixS2c = hkdfSha256(wsDH, sessionHash, utf8("s2c-iv-prefix"), 4)
        )
    }

    fun buildWsFrameIv(ivPrefix4: ByteArray, counter: Long): ByteArray {
        require(ivPrefix4.size == 4) { "IV prefix must be 4 bytes" }
        require(counter >= 0L) { "Frame counter must be non-negative" }
        val buf = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
        buf.put(ivPrefix4)
        buf.putLong(counter)
        return buf.array()
    }

    fun buildWsFrameAad(dir: String, counter: Long, sessionHash32: ByteArray): ByteArray {
        require(sessionHash32.size == 32) { "sessionHash must be 32 bytes" }
        return concat(utf8("arl-ws-frame-v2|$dir|$counter|"), sessionHash32)
    }

    class WsE2eeSession(private val keys: WsE2eeKeys) {
        private var txCounter: Long = 0L
        private var rxCounter: Long = 0L
        @Volatile
        private var destroyed: Boolean = false

        @Synchronized
        fun encryptClientFrame(plaintextUtf8: String): WsE2eeFrameDto {
            check(!destroyed) { "E2EE session destroyed" }
            check(txCounter < WS_E2EE_REKEY_COUNTER_LIMIT) { "E2EE tx counter limit reached" }
            val plainBytes = utf8(plaintextUtf8)
            require(plainBytes.size <= WS_E2EE_MAX_PLAINTEXT_BYTES) { "Plaintext frame exceeds 256 KiB cap" }
            val n = txCounter
            val iv = buildWsFrameIv(keys.ivPrefixC2s, n)
            val aad = buildWsFrameAad("c2s", n, keys.sessionHash)
            val ct = aesGcmEncrypt(keys.kC2s, iv, plainBytes, aad)
            txCounter = n + 1L
            return WsE2eeFrameDto(n = n, ct = b64UrlEncode(ct))
        }

        @Synchronized
        fun decryptServerFrame(frameN: Long, ctB64Url: String): String {
            check(!destroyed) { "E2EE session destroyed" }
            if (frameN != rxCounter) {
                throw SecurityException("E2EE counter mismatch: expected=$rxCounter actual=$frameN")
            }
            check(rxCounter < WS_E2EE_REKEY_COUNTER_LIMIT) { "E2EE rx counter limit reached" }
            val iv = buildWsFrameIv(keys.ivPrefixS2c, frameN)
            val aad = buildWsFrameAad("s2c", frameN, keys.sessionHash)
            val ctBytes = b64UrlDecode(ctB64Url)
            val plainBytes = aesGcmDecrypt(keys.kS2c, iv, ctBytes, aad)
            if (plainBytes.size > WS_E2EE_MAX_PLAINTEXT_BYTES) {
                throw SecurityException("Decrypted WS frame exceeds 256 KiB cap")
            }
            rxCounter = frameN + 1L
            return String(plainBytes, StandardCharsets.UTF_8)
        }

        @Synchronized
        fun needsRekey(): Boolean =
            txCounter >= WS_E2EE_REKEY_COUNTER_LIMIT || rxCounter >= WS_E2EE_REKEY_COUNTER_LIMIT

        @Synchronized
        fun destroy() {
            if (!destroyed) {
                destroyed = true
                keys.zeroize()
            }
        }
    }
}
