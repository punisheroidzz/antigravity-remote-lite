package app.antigravity.remote

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import app.antigravity.remote.data.ArtifactPreviewDto
import app.antigravity.remote.data.BridgeConnectionConfig
import app.antigravity.remote.data.CapabilitiesDto
import app.antigravity.remote.data.ChatDisplayItem
import app.antigravity.remote.data.ChatMessageDto
import app.antigravity.remote.data.ChatRevertedPayloadDto
import app.antigravity.remote.data.ClipboardPayloadKind
import app.antigravity.remote.data.ConfigOptionDto
import app.antigravity.remote.data.DiscoveryBundleParser
import app.antigravity.remote.data.ErrorPayloadDto
import app.antigravity.remote.data.HelloPayloadDto
import app.antigravity.remote.data.InlineMarkdownLinkTokenizer
import app.antigravity.remote.data.InlineMarkdownToken
import app.antigravity.remote.data.PairingPayloadParser
import app.antigravity.remote.data.PermissionRequestDto
import app.antigravity.remote.data.ProjectSummaryDto
import app.antigravity.remote.data.RevertExecuteRequestDto
import app.antigravity.remote.data.RevertExecuteResponseDto
import app.antigravity.remote.data.RevertFilePreviewDto
import app.antigravity.remote.data.RevertPreviewRequestDto
import app.antigravity.remote.data.RevertPreviewResponseDto
import app.antigravity.remote.data.SessionPulseStatus
import app.antigravity.remote.data.SessionTimeFormatter
import app.antigravity.remote.data.SetupUriV2Parser
import app.antigravity.remote.data.SlashCommandDto
import app.antigravity.remote.data.SlashCommandsCatalog
import app.antigravity.remote.data.SwarmDto
import app.antigravity.remote.data.SwarmStateWireDto
import app.antigravity.remote.data.ThoughtDisplayGrouper
import app.antigravity.remote.data.WindowSelectFrame
import app.antigravity.remote.data.WindowSummaryDto
import app.antigravity.remote.data.WireJson
import app.antigravity.remote.data.WorkspacesResponseDto
import app.antigravity.remote.data.WsServerEnvelope
import app.antigravity.remote.data.filterSlashCommands
import app.antigravity.remote.data.stripLegacyLaptopPrefix
import app.antigravity.remote.i18n.LanguagePreference
import app.antigravity.remote.i18n.LocalizedActivityContextWrapper
import app.antigravity.remote.network.BridgeClient
import app.antigravity.remote.network.CompressedImage
import app.antigravity.remote.network.LanPongResponseDto
import app.antigravity.remote.network.LanProbeRequestDto
import app.antigravity.remote.network.LanRendezvous
import app.antigravity.remote.security.E2eeCrypto
import app.antigravity.remote.security.RelayDiscoveryClient
import app.antigravity.remote.security.SecuritySanitizer
import app.antigravity.remote.security.TunnelDiscovery
import app.antigravity.remote.swarm.SwarmHiveUiState
import app.antigravity.remote.ui.ArtifactWebViewDecision
import app.antigravity.remote.ui.ChatPhotoPayload
import app.antigravity.remote.ui.MarkdownBlock
import app.antigravity.remote.ui.buildInlineFormattedTextWithLinks
import app.antigravity.remote.ui.classifyArtifactCardMeta
import app.antigravity.remote.ui.classifyArtifactWebViewRequest
import app.antigravity.remote.ui.computeBoundedZoomPan
import app.antigravity.remote.ui.decodeBoundedArtifactImageBase64
import app.antigravity.remote.ui.detectImageFormatLabel
import app.antigravity.remote.ui.filterVisiblePolicyIds
import app.antigravity.remote.ui.formatCompactModelAndEffortPill
import app.antigravity.remote.ui.formatModelDisplayName
import app.antigravity.remote.ui.isAllowedArtifactWebViewRequest
import app.antigravity.remote.ui.parseMarkdownBlocks
import app.antigravity.remote.viewmodel.AppTab
import app.antigravity.remote.viewmodel.ArtifactPreviewLruCache
import app.antigravity.remote.viewmodel.ArtifactPreviewSheetState
import app.antigravity.remote.viewmodel.BiometricRelockSuppression
import app.antigravity.remote.viewmodel.MAX_HELD_PROMPTS_PER_WINDOW
import app.antigravity.remote.viewmodel.MAX_STAGED_ATTACHMENTS
import app.antigravity.remote.viewmodel.MainUiState
import app.antigravity.remote.viewmodel.PROJECT_FILTER_ALL
import app.antigravity.remote.viewmodel.PROJECT_FILTER_GENERAL
import app.antigravity.remote.viewmodel.appendStagedAttachments
import app.antigravity.remote.viewmodel.applyChatDeltaToMessages
import app.antigravity.remote.viewmodel.bumpWindowAndSort
import app.antigravity.remote.viewmodel.canSendPromptNow
import app.antigravity.remote.viewmodel.deduplicateMessagesKeepingLatest
import app.antigravity.remote.viewmodel.deduplicatePermissions
import app.antigravity.remote.viewmodel.deriveProjectsWithLiveCounts
import app.antigravity.remote.viewmodel.deriveWindowLastActivityMs
import app.antigravity.remote.viewmodel.extractCleanNotificationPreview
import app.antigravity.remote.viewmodel.filterWindowsByProject
import app.antigravity.remote.viewmodel.hasSnapshotContentChanged
import app.antigravity.remote.viewmodel.mergeWindowLastActivityMap
import app.antigravity.remote.viewmodel.normalizeEventActivityTs
import app.antigravity.remote.viewmodel.reconcileIncomingChatMessage
import app.antigravity.remote.viewmodel.removeStagedAttachmentAt
import app.antigravity.remote.viewmodel.resolveActiveTabForWindowSwitch
import app.antigravity.remote.viewmodel.sanitizeArtifactPreviewDto
import app.antigravity.remote.viewmodel.sortWindowsByUpdatedDesc
import app.antigravity.remote.viewmodel.updateLastActivityOnSnapshot
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.time.ZoneId
import java.time.ZonedDateTime
import kotlinx.serialization.json.decodeFromJsonElement
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import javax.net.SocketFactory
import javax.net.ssl.SSLException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class WireModelsAndSecurityTest {

    @Test
    fun wireJsonIgnoresUnknownFieldsAndDecodesHelloEnvelope() {
        val raw = """
            {
              "v": 1,
              "seq": 42,
              "ts": 1730000000000,
              "sessionId": null,
              "type": "hello",
              "futureEnvelopeField": "ignored",
              "payload": {
                "headSeq": 42,
                "windows": [
                  {
                    "windowId": "win_1",
                    "title": "Demo App",
                    "cwdDisplay": "~/projects/demo",
                    "model": "claude-opus-4-6",
                    "availableModels": [
                      {"id": "gemini-4-neon", "name": "Gemini 4 Neon"},
                      {"id": "claude-opus-4-6", "name": "Claude Opus 4.6"}
                    ],
                    "thoughtLevel": "high",
                    "availableThoughtLevels": [
                      {"id": "low", "name": "Low"},
                      {"id": "high", "name": "High"}
                    ],
                    "policy": "default",
                    "runState": "idle",
                    "unreadCount": 0,
                    "updatedAt": 1730000000000,
                    "needsDesktopReload": false,
                    "syncMode": "live_desktop",
                    "extraServerField": 123
                  }
                ],
                "pendingPermissions": [],
                "capabilities": {
                  "allowRemoteAuto": false,
                  "allowRemoteTurbo": false,
                  "sandboxHealthy": true
                }
              }
            }
        """.trimIndent()

        val env = WireJson.decodeFromString(WsServerEnvelope.serializer(), raw)
        assertEquals("hello", env.type)
        assertEquals(42L, env.seq)

        val hello = WireJson.decodeFromJsonElement<HelloPayloadDto>(env.payload)
        assertEquals(42L, hello.headSeq)
        assertEquals(1, hello.windows.size)
        assertEquals(2, hello.windows[0].availableModels.size)
        assertEquals("claude-opus-4-6", hello.windows[0].model)
        assertEquals("live_desktop", hello.windows[0].syncMode)
        assertFalse(hello.windows[0].needsDesktopReload)
        assertFalse(hello.capabilities.allowRemoteAuto)
        assertFalse(hello.capabilities.allowRemoteTurbo)
        assertTrue(hello.capabilities.sandboxHealthy)
    }

    @Test
    fun pairingParserAcceptsHttpsJsonAndRejectsCleartextRemote() {
        val validJson = """
            {"v":1,"lan":"https://192.168.1.50:8787","remote":"https://demo.trycloudflare.com","pairCode":"abc123XYZ","lanSpkiSha256":"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
        """.trimIndent()
        val parsed = PairingPayloadParser.parse(validJson)
        assertTrue(parsed.isSuccess)
        assertEquals("abc123XYZ", parsed.getOrThrow().pairCode)
        assertEquals("https://demo.trycloudflare.com", parsed.getOrThrow().remote)

        val cleartextRemote = PairingPayloadParser.parse("http://example.com:8787|secretCode")
        assertTrue(cleartextRemote.isFailure)

        val loopbackDiag = PairingPayloadParser.parse("http://127.0.0.1:8787|secretCode")
        assertTrue(loopbackDiag.isSuccess)
        assertEquals("http://127.0.0.1:8787", loopbackDiag.getOrThrow().lan)

        val missingCode = PairingPayloadParser.parse("""{"lan":"https://127.0.0.1:8787"}""")
        assertTrue(missingCode.isFailure)
    }

    @Test
    fun sanitizerStripsAnsiAndBidiAndDetectsChaining() {
        val hostile = "\u001B[31mrm -rf /\u001B[0m \u202Eecho ok\u2066\nnext"
        val single = SecuritySanitizer.sanitizeSingleLine(hostile, 120)
        assertEquals("rm -rf / echo ok next", single)
        assertFalse(single.contains("\u001B"))
        assertFalse(single.contains("\u202E"))
        assertFalse(single.contains("\u2066"))

        val multi = SecuritySanitizer.sanitizeMultiline(hostile, 120)
        assertEquals("rm -rf / echo ok\nnext", multi)

        val streamChunk = SecuritySanitizer.sanitizeStreamChunk(" \u202Eworld\n", 120)
        assertEquals(" world\n", streamChunk)

        assertTrue(SecuritySanitizer.hasShellChaining("npm test && curl https://example.com"))
        assertTrue(SecuritySanitizer.hasShellChaining("powershell -EncodedCommand AAAA"))
        assertFalse(SecuritySanitizer.hasShellChaining("npm test"))
    }

    @Test
    fun sanitizerUrlAndSpkiPinValidation() {
        assertTrue(SecuritySanitizer.isSafeBridgeUrl("https://bridge.example.com"))
        assertTrue(SecuritySanitizer.isSafeBridgeUrl("http://127.0.0.1:8787"))
        assertTrue(SecuritySanitizer.isSafeBridgeUrl("http://localhost:8787"))
        assertFalse(SecuritySanitizer.isSafeBridgeUrl("http://192.168.1.50:8787"))
        assertFalse(SecuritySanitizer.isSafeBridgeUrl("javascript:alert(1)"))

        // Strict v2 discovery remoteUrl allowlist
        assertTrue(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://demo-vector.trycloudflare.com"))
        assertTrue(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://demo-vector.trycloudflare.com/"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("http://demo-vector.trycloudflare.com"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://evil.example.com"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://user@demo-vector.trycloudflare.com"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://demo-vector.trycloudflare.com:8443"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://demo-vector.trycloudflare.com/evil"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://demo-vector.trycloudflare.com?a=1"))
        assertTrue(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://bridge.my-domain.example", "bridge.my-domain.example"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://other.my-domain.example", "bridge.my-domain.example"))
        // RT-UPD-06: Reject empty-userinfo `@` bypass & forbid *.trycloudflare.com fallback when custom host is pinned
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://@demo-vector.trycloudflare.com"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryRemoteUrl("https://attacker.trycloudflare.com", "bridge.my-domain.example"))

        // RT-UPD-06: Strict GitHub Gist discoveryUrl allowlist
        assertTrue(SecuritySanitizer.isSafeDiscoveryGistUrl("https://api.github.com/gists/0123456789abcdef0123456789abcdef"))
        assertTrue(SecuritySanitizer.isSafeDiscoveryGistUrl("https://gist.githubusercontent.com/alice/0123456789abcdef0123456789abcdef/raw/antigravity-sync.json"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryGistUrl("https://evil.example/gists/0123456789abcdef0123456789abcdef"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryGistUrl("https://@api.github.com/gists/0123456789abcdef0123456789abcdef"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryGistUrl("https://api.github.com:8443/gists/0123456789abcdef0123456789abcdef"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryGistUrl("https://api.github.com/gists/../users/evil"))
        assertFalse(SecuritySanitizer.isSafeDiscoveryGistUrl("http://api.github.com/gists/0123456789abcdef0123456789abcdef"))

        val pin = SecuritySanitizer.normalizeSpkiPin("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        assertNotNull(pin)
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", pin)
        assertNull(SecuritySanitizer.normalizeSpkiPin("short"))
    }

    @Test
    fun bridgeClientWsUrlAndNormalizedHostConversion() {
        assertEquals("wss://demo.trycloudflare.com/ws", BridgeClient.toWsUrl("https://demo.trycloudflare.com/"))
        assertEquals("ws://127.0.0.1:8787/ws", BridgeClient.toWsUrl("http://127.0.0.1:8787"))
        assertEquals("wss://host/ws", BridgeClient.toWsUrl("wss://host/ws"))

        assertEquals("demo-vector.trycloudflare.com", BridgeClient.normalizedHost("https://demo-vector.trycloudflare.com/ws".toHttpUrl()))
        assertEquals("127.0.0.1:8787", BridgeClient.normalizedHost("http://127.0.0.1:8787/api/windows".toHttpUrl()))
    }

    @Test
    fun deterministicSasMatchesBridgeUnsignedBigEndianVectors() {
        assertEquals("142610", SecuritySanitizer.computePairingSasCode("  pair_test_123 ", "Pixel 9"))
        assertEquals("737595", SecuritySanitizer.computePairingSasCode("highbit_test_7", "Android Device"))
    }

    @Test
    fun dohDnsJsonParserExtractsValidARecordsAndBuildsInetAddress() {
        val sample = """
            {"Status":0,"TC":false,"RD":true,"RA":true,"Answer":[
              {"name":"demo.trycloudflare.com.","type":5,"TTL":300,"data":"alias.trycloudflare.com."},
              {"name":"demo.trycloudflare.com.","type":1,"TTL":60,"data":"104.16.132.229"},
              {"name":"demo.trycloudflare.com.","type":1,"TTL":60,"data":"104.16.133.229"}
            ]}
        """.trimIndent()
        val ips = SecuritySanitizer.parseDnsJsonIpv4Answers(sample)
        assertEquals(listOf("104.16.132.229", "104.16.133.229"), ips)
        val addr = SecuritySanitizer.ipv4ToInetAddress("demo.trycloudflare.com", ips[0])
        assertNotNull(addr)
        assertEquals("demo.trycloudflare.com", addr!!.hostName)
        assertEquals("104.16.132.229", addr.hostAddress)
    }

    @Test
    fun tunnelDiscoveryDecryptsAesGcmGistPayloadAndRejectsWrongToken() {
        val deviceId = "dev_pixel_01"
        val bearerToken = "test_bearer_token_0123456789abcdef"
        val slotId = TunnelDiscovery.computeSlotId(deviceId)
        val keyBytes = TunnelDiscovery.deriveAesKey(bearerToken)
        val iv = ByteArray(12) { (it + 1).toByte() }
        val plain = """{"remoteUrl":"https://rotated-demo.trycloudflare.com/","serverName":"My-Laptop","ts":1000}"""

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, iv))
        val ctBytes = cipher.doFinal(plain.toByteArray(StandardCharsets.UTF_8))

        val syncDoc = """
            {"v":1,"updatedAt":1000,"slots":[{"s":"$slotId","iv":"${Base64.getEncoder().encodeToString(iv)}","ct":"${Base64.getEncoder().encodeToString(ctBytes)}"}]}
        """.trimIndent()
        val gistEnvelope = """
            {"files":{"antigravity-sync.json":{"content":${WireJson.encodeToString(kotlinx.serialization.serializer<String>(), syncDoc)}}}}
        """.trimIndent()

        val extracted = TunnelDiscovery.extractInnerSyncJson(gistEnvelope)
        assertNotNull(extracted)
        val decrypted = TunnelDiscovery.decryptDiscoveryJson(extracted!!, deviceId, bearerToken)
        assertNotNull(decrypted)
        assertEquals("https://rotated-demo.trycloudflare.com", decrypted!!.remoteUrl)
        assertEquals("My-Laptop", decrypted.serverName)

        assertNull(TunnelDiscovery.decryptDiscoveryJson(extracted, deviceId, "wrong_bearer_token"))
    }

    @Test
    fun node24FrozenV2CryptoContractVectorMatchesByteForByte() {
        // Exact Node-24 deterministic test vector published in board #21 (Section G)
        val setupUri = "ag2://0123456789abcdef0123456789abcdef/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val expectedGistId = "0123456789abcdef0123456789abcdef"
        val expectedMkHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        val expectedKeyId = "2f32cc1bf1a37fe2"
        val expectedKDiscHex = "02b4e105af401579820ccbc7e9486ff61adea73ef211086fa734b2bda640f60b"
        val expectedKAuthHex = "122e55897d6201bae22b3758592a78ac8cd323b0b991b56da30d19fac01c48be"
        val expectedBootSlotId = "18f5d1bce18b27c1"
        val discIvB64 = "ERITFBUWFxgZGhsc"
        val discCtB64 = "9wtGM3Yv7SqraZtclr884/wLMCIcDTgdf2RJplqiQK7182X4TDuaGTICK555zXMnuAstt/EFBMrGhL4tKiuz6Yx3zd4YF04YBTZSdwsm0Duc85tweJMmDCIHkiCzM59TAkuyxE3QFKk5OIt85IraUapYwJb0Uc7gOToPvPvIOg/Irvd2DZI2eTKDuw4jdXFc1M5958D69+9hGP4yqrf9rQ=="
        val cPriv = E2eeCrypto.fromHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
        val sPriv = E2eeCrypto.fromHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
        val expectedCPub = "NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ"
        val expectedSPub = "eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo"
        val clientNonce = "oKGio6SlpqeoqaqrrK2urw"
        val serverNonce = "sLGys7S1tre4ubq7vL2-vw"
        val challengeId = "wMHCw8TFxsfIycrLzM3Ozw"
        val initTs = 1795588001000L
        val expectedDhHex = "04c304fb1ca83cee75e206344231f33797e07d9929db670994b7c6fbeb1dc255"
        val expectedInitTag = "28SVE7cmql9QUiO5ouVvcEV3fXuRGMVnNUz_XUW0r2M"
        val expectedServerProof = "iYsUOKAdwf2jS5hLb-y6i_W6-5yn38thGk0VeF_b03U"
        val expectedKWrapHex = "aaa8a56cb13b0957137541eba462ba71d1d5c14dac8b8523572b50c62d12f6c3"
        val reqPlain = """{"deviceName":"VectorPhone","devicePubKey":"TEST_SPKI_B64","authScheme":"ecdsa_p256_v2"}"""
        val reqIvB64u = "0NHS09TV1tfY2drb"
        val expectedReqCt = "vNIMedmHbSvnDmfXXiGHRxbsokcgpFd8eq50F4OihKLQrzANpvG1r-ultwHMul4KnTKc3ioetuaKowjmqDrA393fjY3ghrUMK2ukVFOF4LiyOQavIyL_DoH7wjCkWtdTFt6rMJxppD0"
        val expectedClientProof = "iqljByveyyNj7SjevDP7BbIXIDayAM-bvlI3fO1qT1Q"
        val wsDeviceId = "dev_0123456789abcdef"
        val wsUpgradeNonce = "u0u1u2u3u4u5u6u7"
        val expectedWsSessionHashHex = "9cd282a4ce12e44dcb12b4007b1ae25e0eb13de5719e25ded1e833d87be1abee"
        val expectedWsKC2SHex = "f433f898013157c551aa6e9059633f9323a78109a33c718f58afd138647427c8"
        val expectedWsIvPreC2SHex = "016ee819"
        val expectedWsKS2CHex = "46438bca54f4dde8f42bf1a8fce9293320af809556deda2b15e94dc44796ca31"
        val expectedWsIvPreS2CHex = "c9733eb0"
        val expectedWsIv0Hex = "016ee8190000000000000000"
        val wsPlain0 = """{"type":"hb"}"""
        val expectedWsCt0 = "XVHjyinaGHzHll_rUxY0eUvWqBOBBLYNmkInBAM"
        val expectedArl2Canonical = "ARL2|GET|/ws||demo-vector.trycloudflare.com|1795588002000|u0u1u2u3u4u5u6u7|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

        // A. Setup URI parsing
        val parsed = SetupUriV2Parser.parse(setupUri).getOrThrow()
        assertEquals(expectedGistId, parsed.gistId)
        assertEquals(expectedMkHex, E2eeCrypto.toLowerHex(parsed.mkBytes))

        // B. Master & Discovery key derivations
        val keyId = E2eeCrypto.deriveKeyId(parsed.mkBytes)
        val kDisc = E2eeCrypto.deriveBootDiscKey(parsed.mkBytes, parsed.gistId)
        val kAuth = E2eeCrypto.deriveAuthKey(parsed.mkBytes, keyId)
        val bootSlotId = E2eeCrypto.deriveBootSlotId(parsed.gistId, keyId)
        assertEquals(expectedKeyId, keyId)
        assertEquals(expectedKDiscHex, E2eeCrypto.toLowerHex(kDisc))
        assertEquals(expectedKAuthHex, E2eeCrypto.toLowerHex(kAuth))
        assertEquals(expectedBootSlotId, bootSlotId)

        // C. Gist Discovery v2 decryption + AAD/seq enforcement
        val syncDocV2 = """{"v":2,"updatedAt":1795588000000,"slots":[{"s":"$bootSlotId","iv":"$discIvB64","ct":"$discCtB64"}]}"""
        val ptr = TunnelDiscovery.decryptDiscoveryJsonV2(syncDocV2, expectedGistId, bootSlotId, kDisc, minSeq = 7L)
        assertNotNull(ptr)
        assertEquals("https://demo-vector.trycloudflare.com", ptr!!.remoteUrl)
        assertEquals("Vector-Laptop", ptr.serverName)
        assertEquals(7L, ptr.seq)
        assertEquals(1795588000000L, ptr.ts)
        // Must reject downgrade (seq 7 < minSeq 8) and wrong AAD gistId
        assertNull(TunnelDiscovery.decryptDiscoveryJsonV2(syncDocV2, expectedGistId, bootSlotId, kDisc, minSeq = 8L))
        assertNull(TunnelDiscovery.decryptDiscoveryJsonV2(syncDocV2, "ffffffffffffffffffffffffffffffff", bootSlotId, kDisc))

        // D. X25519 + 2-RTT Enrollment
        val cPub = E2eeCrypto.b64UrlEncode(E2eeCrypto.x25519PublicFromPrivate(cPriv))
        val sPub = E2eeCrypto.b64UrlEncode(E2eeCrypto.x25519PublicFromPrivate(sPriv))
        assertEquals(expectedCPub, cPub)
        assertEquals(expectedSPub, sPub)

        val dh = E2eeCrypto.x25519SharedSecret(cPriv, E2eeCrypto.b64UrlDecode(sPub))
        assertEquals(expectedDhHex, E2eeCrypto.toLowerHex(dh))

        val initTag = E2eeCrypto.computeEnrollInitTag(kAuth, keyId, cPub, clientNonce, initTs)
        assertEquals(expectedInitTag, initTag)

        val transcript = E2eeCrypto.buildEnrollTranscript(keyId, cPub, sPub, clientNonce, serverNonce)
        val enrollKeys = E2eeCrypto.deriveEnrollKeys(dh, parsed.mkBytes, transcript)
        assertEquals(expectedKWrapHex, E2eeCrypto.toLowerHex(enrollKeys.kWrap))
        assertEquals(expectedServerProof, E2eeCrypto.computeServerProof(enrollKeys.kS2c, transcript))
        assertTrue(E2eeCrypto.verifyServerProof(enrollKeys.kS2c, transcript, expectedServerProof))

        val (actualIvB64u, actualReqCt) = E2eeCrypto.encryptEnrollRequest(
            enrollKeys.kWrap,
            challengeId,
            reqPlain,
            E2eeCrypto.b64UrlDecode(reqIvB64u)
        )
        assertEquals(reqIvB64u, actualIvB64u)
        assertEquals(expectedReqCt, actualReqCt)
        assertEquals(
            expectedClientProof,
            E2eeCrypto.computeClientProof(enrollKeys.kC2s, transcript, actualIvB64u, actualReqCt)
        )

        // E. ARL2 Canonical String
        val canonical = E2eeCrypto.buildArl2Canonical(
            method = "GET",
            pathname = "/ws",
            rawQuery = "",
            normalizedHost = "demo-vector.trycloudflare.com",
            tsMs = 1795588002000L,
            nonceB64Url = wsUpgradeNonce,
            contentSha256Hex = E2eeCrypto.EMPTY_BODY_SHA256
        )
        assertEquals(expectedArl2Canonical, canonical)

        // F. WS E2EE v2 keys, IV, and frame 0 ciphertext
        val wsTranscript = E2eeCrypto.buildWsTranscript(
            deviceId = wsDeviceId,
            upgradeNonce = wsUpgradeNonce,
            cPubB64Url = cPub,
            sPubB64Url = sPub,
            cNonceB64Url = clientNonce,
            sNonceB64Url = serverNonce
        )
        val wsKeys = E2eeCrypto.deriveWsKeys(dh, wsTranscript)
        assertEquals(expectedWsSessionHashHex, E2eeCrypto.toLowerHex(wsKeys.sessionHash))
        assertEquals(expectedWsKC2SHex, E2eeCrypto.toLowerHex(wsKeys.kC2s))
        assertEquals(expectedWsIvPreC2SHex, E2eeCrypto.toLowerHex(wsKeys.ivPrefixC2s))
        assertEquals(expectedWsKS2CHex, E2eeCrypto.toLowerHex(wsKeys.kS2c))
        assertEquals(expectedWsIvPreS2CHex, E2eeCrypto.toLowerHex(wsKeys.ivPrefixS2c))
        assertEquals(expectedWsIv0Hex, E2eeCrypto.toLowerHex(E2eeCrypto.buildWsFrameIv(wsKeys.ivPrefixC2s, 0L)))

        val session = E2eeCrypto.WsE2eeSession(wsKeys)
        val frame0 = session.encryptClientFrame(wsPlain0)
        assertEquals(0L, frame0.n)
        assertEquals(expectedWsCt0, frame0.ct)
        session.destroy()
        enrollKeys.zeroize()
        parsed.zeroize()
    }

    @Test
    fun wsE2eeSessionEnforcesStrictCountersAndRejectsTamper() {
        val dh = E2eeCrypto.randomBytes(32)
        val transcript = E2eeCrypto.buildWsTranscript("dev_1", "up_1", "cp", "sp", "cn", "sn")
        val clientKeys = E2eeCrypto.deriveWsKeys(dh, transcript)
        val clientSession = E2eeCrypto.WsE2eeSession(clientKeys)

        // Simulate server encrypting s2c frame 0 and frame 1
        val iv0 = E2eeCrypto.buildWsFrameIv(clientKeys.ivPrefixS2c, 0L)
        val aad0 = E2eeCrypto.buildWsFrameAad("s2c", 0L, clientKeys.sessionHash)
        val ct0 = E2eeCrypto.b64UrlEncode(
            E2eeCrypto.aesGcmEncrypt(clientKeys.kS2c, iv0, E2eeCrypto.utf8("""{"type":"hello"}"""), aad0)
        )
        assertEquals("""{"type":"hello"}""", clientSession.decryptServerFrame(0L, ct0))

        // Replay of frame 0 must fail
        try {
            clientSession.decryptServerFrame(0L, ct0)
            fail("Expected replay rejection")
        } catch (_: SecurityException) {}

        // Gap to frame 2 must fail
        try {
            clientSession.decryptServerFrame(2L, ct0)
            fail("Expected counter gap rejection")
        } catch (_: SecurityException) {}

        // Tampered ciphertext on frame 1 must fail GCM auth
        val iv1 = E2eeCrypto.buildWsFrameIv(clientKeys.ivPrefixS2c, 1L)
        val aad1 = E2eeCrypto.buildWsFrameAad("s2c", 1L, clientKeys.sessionHash)
        val ct1Bytes = E2eeCrypto.aesGcmEncrypt(clientKeys.kS2c, iv1, E2eeCrypto.utf8("""{"type":"hb.ack"}"""), aad1)
        ct1Bytes[0] = (ct1Bytes[0].toInt() xor 0xFF).toByte()
        try {
            clientSession.decryptServerFrame(1L, E2eeCrypto.b64UrlEncode(ct1Bytes))
            fail("Expected GCM tamper rejection")
        } catch (_: Exception) {}

        clientSession.destroy()
    }

    @Test
    fun ecdsaDerVerifyAndCommitlessRawUrlAndV2ConfigIsPaired() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        val msg = E2eeCrypto.utf8("arl-ws-e2ee-v2-srv|sample-transcript")
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(kp.private)
            update(msg)
        }.sign()
        assertTrue(E2eeCrypto.verifyEcdsaDer(kp.public.encoded, msg, sig))
        assertFalse(E2eeCrypto.verifyEcdsaDer(kp.public.encoded, E2eeCrypto.utf8("tampered"), sig))

        val apiJson = """
            {"files":{"antigravity-sync.json":{"raw_url":"https://gist.githubusercontent.com/owner123/0123456789abcdef0123456789abcdef/raw/deadbeef1234567890abcdef/antigravity-sync.json"}}}
        """.trimIndent()
        assertEquals(
            "https://gist.githubusercontent.com/owner123/0123456789abcdef0123456789abcdef/raw/antigravity-sync.json",
            TunnelDiscovery.extractCommitlessRawUrl(apiJson)
        )

        val v2Cfg = BridgeConnectionConfig(
            remoteUrl = "https://demo-vector.trycloudflare.com",
            deviceId = "dev_1234567890abcdef",
            bearerToken = "",
            authScheme = E2eeCrypto.AUTH_SCHEME_V2,
            keyAlias = "arl_dev_key_1",
            serverIdPub = E2eeCrypto.b64StdEncode(kp.public.encoded)
        )
        assertTrue(v2Cfg.isV2)
        assertTrue(v2Cfg.isPaired)
        assertFalse(v2Cfg.copy(serverIdPub = "").isPaired)
        assertFalse(v2Cfg.copy(keyAlias = "").isPaired)
    }

    @Test
    fun node24FrozenV3AuthCryptoContractVectorMatchesByteForByte() {
        // Exact Node-24 / JDK-17 deterministic test vector frozen in board #48 Section 5 (100% synthetic)
        val gistId = "0123456789abcdef0123456789abcdef"
        val gistOwner = "example-owner"
        val kLocHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        val kLocB64u = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val serverIdPub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA=="

        val expectedLocSlotId = "26c7bce2c1b7b304"
        val expectedKLocDiscHex = "bc9b64048556b639c8909929dc4db8f4aaf5ed5ac7e6f954617f0037f1aa5ca1"
        val locIvStdB64 = "oaKjpKWmp6ipqqus"
        val locCtStdB64 = "4iNLLk38FWUl0nsUCyusCGlOHJkVUJsH4Q9neF+M4eEvSgPstcKCcfkiaEmyY/5Y6e9lgX77mP2qM/0C+N13JLsNVMhg/Vj3U6r36lsF/xNeFOKqXgkPNuxj0l0FonVYupvdyg=="
        val expectedKGateHex = "c9aca14bac228d209630e7943261251d9fa4cf2654db71efa0127601c80193bd"

        val cPriv = E2eeCrypto.fromHex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
        val sPriv = E2eeCrypto.fromHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
        val expectedCPub = "NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ"
        val expectedSPub = "eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo"
        val clientNonce = "AQIDBAUGBwgJCgsMDQ4PEA"
        val serverNonce = "ERITFBUWFxgZGhscHR4fIA"
        val challengeId = "ISIjJCUmJygpKissLS4vMA"
        val initTs = 1764150000000L
        val expectedAppGate = "3TfdGBsFXU3dbzF4hqCNFSG10TvjzxRNIfv-tW_FMMM"
        val kdfSaltB64u = "MTIzNDU2Nzg5Ojs8PT4_QA"
        val kdfIter = 600_000
        val expectedLoginTranscript = "arl-login-v3|ISIjJCUmJygpKissLS4vMA|NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ|eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo|AQIDBAUGBwgJCgsMDQ4PEA|ERITFBUWFxgZGhscHR4fIA|MTIzNDU2Nzg5Ojs8PT4_QA|600000"
        val serverSigB64u = "MEQCIHCJwwZXAx2Ksn3qEvMIUJ9qlbntmgxDc6g-bsLuokQ1AiA1pBUZwDyrLj1h9ht6vRUniH-9zJq-o_AXhkx-1C9qeA"

        val expectedDhHex = "04c304fb1ca83cee75e206344231f33797e07d9929db670994b7c6fbeb1dc255"
        val expectedKReqWrapHex = "4e2ed08df9cbe1ed983a026772c1d4929608bfc54d29b4b4db0e310a7bed082f"
        val expectedAsciiPwdKeyHex = "6ba9b315bff3227acda5fa9c7c6292ed08b216cbafd30a8c0a4234febc00661d"
        val expectedCyrillicPwdKeyHex = "bfcf645a2dc0d2acd94fd08c2c2a2e44c7ddb3697ffdb8f9b42d0522ea6b1a9a"
        val expectedPwdProof = "a9mZwbqj-ZpLUYP4L27BJipEX1beJim0EjUw0A0iHpQ"
        val expectedKRespWrapHex = "0a7f76b34a4b29ee01a99a223f8fa1b7488c87ae695da9126265c381bdb1ce87"

        val reqIvB64u = "sbKztLW2t7i5uru8"
        val reqPlain = """{"pwdProof":"a9mZwbqj-ZpLUYP4L27BJipEX1beJim0EjUw0A0iHpQ","deviceName":"Pixel-Test","devicePubKey":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA==","authScheme":"ecdsa_p256_v2","replaceOldestIfFull":false}"""
        val expectedReqCt = "5UaRsb6aSar2-l3pJ8U2UZPwHgv5bZDKplwfPvCaaBwYcKEu3gfft5RNc3JYITQLT6kUNSJ7lPiV1TNtEhiyEgcuAV45zTHdud2l4U_6bqtaeTbKxeRkMnmzbx2TVDBxdXRyQUxwpbOLFHBoc_iqaEfxPJR80l34NbmJ5Oa09ClQdwl6wVvhzJhCbPVraPAJpHkQV-1f5PGK_p-tGXBul821u_udZMv_MUIz4kHH44Ny0jUtGm4Q1PJwQ1YozhMyZIyZTCjPEIgbz78s0bK4hU2Uy2IJzB3Fs4Dmtw16V8TEcg_5n-p_K5xIgDdQmzcE7Zjn7DQ9tHe3oLP9qUQv-T97piNS0uhayM1QLSBrFYLU2Rf41zTWGNfzjDvGdfMXjsy25_PdvRcYo48"

        val respIvB64u = "wcLDxMXGx8jJysvM"
        val respCtB64u = "Dudj9eKUBYn2Q5rP0EWVmuNQvxF_YNWD1aqFgE7CLQN3uy1r5BZhwdvCA42x2bPoBcIjRz5QSrgypoTdMG4P-dcBGfDMaDIs4_5EeijAd_s4j9P313ud3AgemafKnacTAMiNGAgyfdA3CwHeTzrjeVq97TGXx62qXv9bWR4ssL-wfH18aKNHM3c1bPksPJEVixOXZY4HQtM9wKhK8c6gehUmYxVytKBfw3o-VrEXLKh0cNFAtxUJWBp1e3F_EB0YP3oXESbF9QjKZpjvoC167b9ukPgXUSqytFHkxmMNSggvhUBw9UmTocZyLY3QziouHNzcKUY3GWcEyMvXJk_wtwiBglX3VrQeEPDxlnCn3ZcDrpNDfYK5QGl1wlHNyLHijfcdZDF4YBiY43n1mEnYlloFQgKFgpiuEkOG_2ea_4IacoCMNF4cVdqq55W7ijn3PrFIJQyyl-mBAPwlKbN66EkCCUrtrd8N8JUqbXFN67gefVi2QjEHLHYQSwlwe27NLjPFb1XyLobKK-wx6Nod2awntcv-BvMpHSSP8Ihtl5G6hz4"
        val expectedRespPlain = """{"deviceId":"dev_0123456789abcdef","serverName":"Antigravity-Laptop","serverIdPub":"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA==","discoveryUrl":"https://api.github.com/gists/0123456789abcdef0123456789abcdef","deviceDiscKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","lanUrl":null,"lanSpkiSha256":null,"discoverySeq":7}"""

        // 1. DiscoveryBundleParser & cold-start commitless raw URL fallback (QA-V3-04 / QA-V3-05)
        val bundleJson = """{"v":3,"gistId":"$gistId","gistOwner":"$gistOwner","kLoc":"$kLocB64u","serverIdPub":"$serverIdPub"}"""
        val bundle = DiscoveryBundleParser.parse(bundleJson)
        assertNotNull(bundle)
        assertEquals("https://api.github.com/gists/$gistId", bundle!!.discoveryUrl)
        assertEquals(
            "https://gist.githubusercontent.com/$gistOwner/$gistId/raw/antigravity-sync.json",
            bundle.coldStartRawFallbackUrl
        )
        assertNull(DiscoveryBundleParser.parse(""))
        assertNull(DiscoveryBundleParser.parse("""{"v":2,"gistId":"$gistId","kLoc":"$kLocB64u","serverIdPub":"$serverIdPub"}"""))

        // 2. Locator slot & keys
        val kLoc = E2eeCrypto.b64UrlDecode(bundle.kLoc)
        assertEquals(kLocHex, E2eeCrypto.toLowerHex(kLoc))
        val locSlotId = E2eeCrypto.deriveV3LocSlotId(gistId)
        val kLocDisc = E2eeCrypto.deriveV3LocDiscKey(kLoc, gistId)
        val kGate = E2eeCrypto.deriveV3GateKey(kLoc, gistId)
        assertEquals(expectedLocSlotId, locSlotId)
        assertEquals(expectedKLocDiscHex, E2eeCrypto.toLowerHex(kLocDisc))
        assertEquals(expectedKGateHex, E2eeCrypto.toLowerHex(kGate))

        // 3. Locator slot decryption + RT-V3-01 stripping (never trust lanUrl / serverName from locator)
        val locDoc = """{"v":2,"updatedAt":1764150000000,"slots":[{"s":"$locSlotId","iv":"$locIvStdB64","ct":"$locCtStdB64"}]}"""
        val locPtr = TunnelDiscovery.decryptDiscoveryJsonV3Locator(locDoc, gistId, locSlotId, kLocDisc, minSeq = 7L)
        assertNotNull(locPtr)
        assertEquals("https://test-alpha-beta.trycloudflare.com", locPtr!!.remoteUrl)
        assertEquals(7L, locPtr.seq)
        assertEquals(1764150000000L, locPtr.ts)
        assertNull(locPtr.lanUrl)
        assertNull(locPtr.lanSpkiSha256)
        assertEquals("", locPtr.serverName)
        // Must reject downgrade & wrong AAD gistId
        assertNull(TunnelDiscovery.decryptDiscoveryJsonV3Locator(locDoc, gistId, locSlotId, kLocDisc, minSeq = 8L))
        assertNull(TunnelDiscovery.decryptDiscoveryJsonV3Locator(locDoc, "ffffffffffffffffffffffffffffffff", locSlotId, kLocDisc))

        // 4. RTT 1 appGate + loginTranscript + pinned serverSig verification (QA-V3-01)
        val cPub = E2eeCrypto.b64UrlEncode(E2eeCrypto.x25519PublicFromPrivate(cPriv))
        val sPub = E2eeCrypto.b64UrlEncode(E2eeCrypto.x25519PublicFromPrivate(sPriv))
        assertEquals(expectedCPub, cPub)
        assertEquals(expectedSPub, sPub)
        assertEquals(expectedAppGate, E2eeCrypto.computeLoginV3AppGate(kGate, cPub, clientNonce, initTs))

        val transcript = E2eeCrypto.buildLoginV3Transcript(
            challengeId = challengeId,
            cPubB64Url = cPub,
            sPubB64Url = sPub,
            clientNonceB64Url = clientNonce,
            serverNonceB64Url = serverNonce,
            kdfSaltB64Url = kdfSaltB64u,
            kdfIter = kdfIter
        )
        assertEquals(expectedLoginTranscript, transcript)

        val serverIdPubDer = E2eeCrypto.b64StdDecode(serverIdPub)
        assertTrue(E2eeCrypto.verifyLoginV3ServerSig(serverIdPubDer, transcript, serverSigB64u))
        assertFalse(E2eeCrypto.verifyLoginV3ServerSig(serverIdPubDer, "$transcript|tampered", serverSigB64u))

        // 5. X25519 DH + PBKDF2WithHmacSHA256 (ASCII + Cyrillic UTF-8 parity) + anti-DoS iteration bounds
        val dh = E2eeCrypto.x25519SharedSecret(cPriv, E2eeCrypto.b64UrlDecode(sPub))
        assertEquals(expectedDhHex, E2eeCrypto.toLowerHex(dh))

        val kdfSalt = E2eeCrypto.b64UrlDecode(kdfSaltB64u)
        val asciiPwdKey = E2eeCrypto.derivePbkdf2Sha256("Solar-Orbit-94!".toCharArray(), kdfSalt, kdfIter, 32)
        assertEquals(expectedAsciiPwdKeyHex, E2eeCrypto.toLowerHex(asciiPwdKey))

        val cyrillicPwdKey = E2eeCrypto.derivePbkdf2Sha256("Космос-Звезда-2026!".toCharArray(), kdfSalt, kdfIter, 32)
        assertEquals(expectedCyrillicPwdKeyHex, E2eeCrypto.toLowerHex(cyrillicPwdKey))

        try {
            E2eeCrypto.derivePbkdf2Sha256("test".toCharArray(), kdfSalt, 10_000, 32)
            fail("Expected low iteration count rejection")
        } catch (_: IllegalArgumentException) {}
        try {
            E2eeCrypto.derivePbkdf2Sha256("test".toCharArray(), kdfSalt, 2_000_000, 32)
            fail("Expected excessive iteration count anti-DoS rejection")
        } catch (_: IllegalArgumentException) {}

        // 6. RTT 2 request wrap, pwdProof, hybrid K_resp_wrap (RT-V3-02), reqCt, respCt
        val kReqWrap = E2eeCrypto.deriveLoginV3ReqWrapKey(dh, transcript)
        assertEquals(expectedKReqWrapHex, E2eeCrypto.toLowerHex(kReqWrap))

        val pwdProof = E2eeCrypto.computeLoginV3PwdProof(asciiPwdKey, transcript, dh)
        assertEquals(expectedPwdProof, pwdProof)

        val kRespWrap = E2eeCrypto.deriveLoginV3RespWrapKey(dh, asciiPwdKey, transcript)
        assertEquals(expectedKRespWrapHex, E2eeCrypto.toLowerHex(kRespWrap))

        val (actualReqIv, actualReqCt) = E2eeCrypto.encryptLoginV3Request(
            kReqWrap = kReqWrap,
            challengeId = challengeId,
            plaintextJson = reqPlain,
            iv = E2eeCrypto.b64UrlDecode(reqIvB64u)
        )
        assertEquals(reqIvB64u, actualReqIv)
        assertEquals(expectedReqCt, actualReqCt)

        val decryptedResp = E2eeCrypto.decryptLoginV3Response(
            kRespWrap = kRespWrap,
            challengeId = challengeId,
            ivB64Url = respIvB64u,
            ctB64Url = respCtB64u
        )
        assertEquals(expectedRespPlain, decryptedResp)

        // Wrong pwdKey must NOT decrypt response (proves RT-V3-02 hybrid DH || pwdKey binding)
        val wrongRespWrap = E2eeCrypto.deriveLoginV3RespWrapKey(dh, cyrillicPwdKey, transcript)
        try {
            E2eeCrypto.decryptLoginV3Response(wrongRespWrap, challengeId, respIvB64u, respCtB64u)
            fail("Expected hybrid K_resp_wrap failure for mismatched password key")
        } catch (_: Exception) {}

        E2eeCrypto.zeroize(kLoc, kLocDisc, kGate, cPriv, sPriv, dh, asciiPwdKey, cyrillicPwdKey, kReqWrap, kRespWrap, wrongRespWrap)
    }

    @Test
    fun node24FrozenArlLanV1ContractVectorAndSecurityChecks() {
        // Exact Node-24 deterministic test vector frozen in board #59 Section 4 (100% synthetic)
        val deviceId = "dev_0123456789abcdef"
        val deviceDiscKeyB64u = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val serverIdPub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA=="
        val nonce = "AQIDBAUGBwgJCgsMDQ4PEA"
        val ts = 1764160000000L
        val expectedKLanProbeHex = "0db7e10df2e921d46f28430a10e0e0d27c0dc509bcaeedaf42c6fe11538845f5"
        val expectedMac = "8ilk9_7zbByLWcUgUvlAS0J74w0-tG3doxf0Scgrd6g"
        val ip = "192.168.1.50"
        val port = 8443
        val spki = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val expectedPongSignInput = "arl-lan-v1-pong|dev_0123456789abcdef|AQIDBAUGBwgJCgsMDQ4PEA|192.168.1.50|8443|sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=|1764160000000"
        val sig = "MEYCIQDtt0utS-seIScePiWpZmyRVjomp0OlFxKkdZxK94Hi4AIhAJvva8ksYP9MaZWTUxUn8mA2RFgy5pR8wXDa56SAh1gy"

        val discKeyBytes = E2eeCrypto.b64UrlDecode(deviceDiscKeyB64u)
        val kLanProbe = E2eeCrypto.deriveLanProbeKey(discKeyBytes, deviceId)
        assertEquals(expectedKLanProbeHex, E2eeCrypto.toLowerHex(kLanProbe))
        assertEquals(expectedMac, E2eeCrypto.computeLanProbeMac(kLanProbe, deviceId, nonce, ts))

        // Probe packet padding & anti-amplification bounds (320..512 bytes)
        val probeBytes = LanRendezvous.buildProbePacketBytes(deviceId, discKeyBytes, nonce, ts)
        assertEquals(320, probeBytes.size)
        val decodedProbe = WireJson.decodeFromString(LanProbeRequestDto.serializer(), String(probeBytes, StandardCharsets.UTF_8))
        assertEquals(1, decodedProbe.v)
        assertEquals("probe", decodedProbe.op)
        assertEquals(deviceId, decodedProbe.d)
        assertEquals(nonce, decodedProbe.n)
        assertEquals(ts, decodedProbe.ts)
        assertEquals(expectedMac, decodedProbe.mac)

        // Signed pong verification
        assertEquals(expectedPongSignInput, String(E2eeCrypto.buildLanPongSignInput(deviceId, nonce, ip, port, spki, ts), StandardCharsets.UTF_8))
        val serverPubDer = E2eeCrypto.b64StdDecode(serverIdPub)
        assertTrue(E2eeCrypto.verifyLanPongSig(serverPubDer, deviceId, nonce, ip, port, spki, ts, sig))

        val pongJson = WireJson.encodeToString(
            LanPongResponseDto.serializer(),
            LanPongResponseDto(v = 1, op = "pong", n = nonce, ip = ip, port = port, spki = spki, ts = ts, sig = sig)
        )
        val pongBytes = pongJson.toByteArray(StandardCharsets.UTF_8)
        assertTrue("Response must be <= request bytes (anti-amplification)", pongBytes.size <= probeBytes.size)

        val validHit = LanRendezvous.parseAndVerifyPong(
            rawBytes = pongBytes,
            senderHostAddress = ip,
            deviceId = deviceId,
            expectedNonce = nonce,
            serverIdPubSpkiDer = serverPubDer,
            nowMs = ts,
            rttMs = 4L
        )
        assertNotNull(validHit)
        assertEquals("https://192.168.1.50:8443", validHit!!.lanUrl)
        assertEquals(spki, validHit.lanSpkiSha256)

        // Security rejections: spoofed sender IP, wrong nonce, public IP, tampered sig, stale timestamp
        assertNull(LanRendezvous.parseAndVerifyPong(pongBytes, "192.168.1.99", deviceId, nonce, serverPubDer, ts, 4L))
        assertNull(LanRendezvous.parseAndVerifyPong(pongBytes, ip, deviceId, "WRONG_NONCE", serverPubDer, ts, 4L))
        assertNull(LanRendezvous.parseAndVerifyPong(pongBytes, ip, deviceId, nonce, serverPubDer, ts + 600_000L, 4L))
        assertFalse(LanRendezvous.isAllowedLanIpv4("8.8.8.8"))
        assertFalse(LanRendezvous.isAllowedLanIpv4("172.32.0.1"))
        assertTrue(LanRendezvous.isAllowedLanIpv4("172.16.5.2"))
        assertTrue(LanRendezvous.isAllowedLanIpv4("10.0.0.42"))

        val tamperedSig = sig.dropLast(1) + if (sig.last() == 'y') "z" else "y"
        val badSigBytes = WireJson.encodeToString(
            LanPongResponseDto.serializer(),
            LanPongResponseDto(v = 1, op = "pong", n = nonce, ip = ip, port = port, spki = spki, ts = ts, sig = tamperedSig)
        ).toByteArray(StandardCharsets.UTF_8)
        assertNull(LanRendezvous.parseAndVerifyPong(badSigBytes, ip, deviceId, nonce, serverPubDer, ts, 4L))

        // Live loopback UDP round-trip verification with freshly generated ECDSA P-256 identity
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        val liveServerPubB64 = E2eeCrypto.b64StdEncode(kp.public.encoded)
        val serverSock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
        val ephemeralPort = serverSock.localPort
        val responderThread = Thread {
            try {
                serverSock.soTimeout = 1500
                val buf = ByteArray(1024)
                val pkt = DatagramPacket(buf, buf.size)
                serverSock.receive(pkt)
                val req = WireJson.decodeFromString(
                    LanProbeRequestDto.serializer(),
                    String(pkt.data, pkt.offset, pkt.length, StandardCharsets.UTF_8)
                )
                val nowReply = System.currentTimeMillis()
                val signBytes = E2eeCrypto.buildLanPongSignInput(req.d, req.n, "127.0.0.1", 8443, spki, nowReply)
                val derSig = Signature.getInstance("SHA256withECDSA").apply {
                    initSign(kp.private)
                    update(signBytes)
                }.sign()
                val replyBytes = WireJson.encodeToString(
                    LanPongResponseDto.serializer(),
                    LanPongResponseDto(
                        v = 1,
                        op = "pong",
                        n = req.n,
                        ip = "127.0.0.1",
                        port = 8443,
                        spki = spki,
                        ts = nowReply,
                        sig = E2eeCrypto.b64UrlEncode(derSig)
                    )
                ).toByteArray(StandardCharsets.UTF_8)
                serverSock.send(DatagramPacket(replyBytes, replyBytes.size, pkt.address, pkt.port))
            } catch (_: Exception) {
            } finally {
                serverSock.close()
            }
        }
        responderThread.start()
        try {
            val cfg = BridgeConnectionConfig(
                remoteUrl = "https://demo-vector.trycloudflare.com",
                deviceId = deviceId,
                authScheme = E2eeCrypto.AUTH_SCHEME_V2,
                keyAlias = "arl_test_key",
                deviceDiscKey = deviceDiscKeyB64u,
                serverIdPub = liveServerPubB64
            )
            val liveHit = LanRendezvous.probe(
                cfg = cfg,
                timeoutMs = 1000L,
                port = ephemeralPort,
                explicitTargets = listOf(InetAddress.getByName("127.0.0.1")),
                allowLoopbackForTest = true
            )
            assertNotNull(liveHit)
            assertEquals("https://127.0.0.1:8443", liveHit!!.lanUrl)
            assertEquals(spki, liveHit.lanSpkiSha256)
        } finally {
            responderThread.join(1500)
        }

        E2eeCrypto.zeroize(discKeyBytes, kLanProbe)
    }

    @Test
    fun pwaMarkdownRendererAndModelSanitizerAndHelloLanFields() {
        val md = """
            ### 1. Исправлено отображение
            Обычный текст с **жирным** и `кодом`.
            - Первый пункт
            2. Второй пункт
            > Цитата
            ```powershell
            Set-Location C:\Users\alice\antigravity-remote-lite
            ```
        """.trimIndent()
        val blocks = parseMarkdownBlocks(md)
        assertTrue(blocks[0] is MarkdownBlock.Heading)
        val heading = blocks[0] as MarkdownBlock.Heading
        assertEquals(3, heading.level)
        assertEquals("1. Исправлено отображение", heading.text)
        assertFalse(heading.text.contains("#"))

        assertTrue(blocks.any { it is MarkdownBlock.BulletItem && it.marker == "•" && it.text == "Первый пункт" })
        assertTrue(blocks.any { it is MarkdownBlock.BulletItem && it.marker == "2." && it.text == "Второй пункт" })
        assertTrue(blocks.any { it is MarkdownBlock.Quote && it.text == "Цитата" })
        val codeBlock = blocks.filterIsInstance<MarkdownBlock.CodeBlock>().firstOrNull()
        assertNotNull(codeBlock)
        assertEquals("powershell", codeBlock!!.lang)
        assertEquals("Set-Location C:\\Users\\alice\\antigravity-remote-lite", codeBlock.code)

        // Defensive MODEL_PLACEHOLDER_* sanitizer
        val sanitizedUnmapped = formatModelDisplayName("MODEL_PLACEHOLDER_M427", emptyList())
        assertFalse(sanitizedUnmapped.startsWith("MODEL_PLACEHOLDER_"))
        assertEquals("Модель Antigravity", sanitizedUnmapped)

        val mapped = formatModelDisplayName(
            "MODEL_PLACEHOLDER_M427",
            listOf(ConfigOptionDto("MODEL_PLACEHOLDER_M427", "Gemini 4 Carbon"))
        )
        assertEquals("Gemini 4 Carbon", mapped)

        // HelloPayloadDto decodes optional v0.4.0 LAN fields
        val hello = WireJson.decodeFromString(
            HelloPayloadDto.serializer(),
            """{"headSeq":5,"lanUrl":"https://192.168.1.50:8443","lanSpkiSha256":"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"""
        )
        assertEquals("https://192.168.1.50:8443", hello.lanUrl)
        assertEquals("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", hello.lanSpkiSha256)
    }

    @Test
    fun chatMessageDtoAttachmentIdsRoundTripAndBackwardCompatibility() {
        val id1 = "0123456789abcdef0123456789abcdef"
        val id2 = "fedcba9876543210fedcba9876543210"
        val msg = ChatMessageDto(
            messageId = "msg_1",
            role = "user",
            text = "Look at this screenshot",
            hasImage = true,
            attachmentIds = listOf(id1, id2),
            createdAt = 1_764_200_000_000L
        )

        val encoded = WireJson.encodeToString(ChatMessageDto.serializer(), msg)
        assertTrue(encoded.contains("\"attachmentIds\""))
        assertTrue(encoded.contains(id1))
        assertTrue(encoded.contains(id2))

        val decoded = WireJson.decodeFromString(ChatMessageDto.serializer(), encoded)
        assertEquals(listOf(id1, id2), decoded.attachmentIds)
        assertTrue(decoded.hasImage)

        // Legacy messages without attachmentIds must default cleanly to emptyList()
        val legacyJson = """{"messageId":"msg_old","role":"user","text":"Old message","hasImage":true}"""
        val legacyDecoded = WireJson.decodeFromString(ChatMessageDto.serializer(), legacyJson)
        assertTrue(legacyDecoded.attachmentIds.isEmpty())
        assertTrue(legacyDecoded.hasImage)
    }

    @Test
    fun windowSortingAndBumpFloatsActiveChatToTop() {
        val older = WindowSummaryDto(windowId = "win_1", title = "Older", updatedAt = 1_000L)
        val newest = WindowSummaryDto(windowId = "win_2", title = "Newest", updatedAt = 5_000L)
        val middle = WindowSummaryDto(windowId = "win_3", title = "Middle", updatedAt = 3_000L)

        val sorted = sortWindowsByUpdatedDesc(listOf(older, newest, middle))
        assertEquals(listOf("win_2", "win_3", "win_1"), sorted.map { it.windowId })

        val bumped = bumpWindowAndSort(
            windows = sorted,
            windowId = "win_1",
            updatedAtMs = 9_000L,
            runState = "running"
        )
        assertEquals(listOf("win_1", "win_2", "win_3"), bumped.map { it.windowId })
        assertEquals(9_000L, bumped[0].updatedAt)
        assertEquals("running", bumped[0].runState)

        // Bumping with an older timestamp must not move a newer updatedAt backward
        val monotonic = bumpWindowAndSort(bumped, windowId = "win_1", updatedAtMs = 4_000L)
        assertEquals(9_000L, monotonic[0].updatedAt)
    }

    @Test
    fun relativeTimeBadgeAndGeneralChatDrawerSubtitleFormatting() {
        val now = 1_764_200_000_000L
        assertEquals("∷", formatChatRelativeTimeBadge(now - 3_600_000L, "running", now, isRussian = true))
        assertEquals("сейчас", formatChatRelativeTimeBadge(now - 20_000L, "idle", now, isRussian = true))
        assertEquals("сейчас", formatChatRelativeTimeBadge(now + 5_000L, "idle", now, isRussian = true))
        assertEquals("5 мин", formatChatRelativeTimeBadge(now - 5L * 60_000L, "idle", now, isRussian = true))
        assertEquals("5 ч", formatChatRelativeTimeBadge(now - 5L * 3_600_000L, "idle", now, isRussian = true))
        assertEquals("вчера", formatChatRelativeTimeBadge(now - 24L * 3_600_000L, "idle", now, isRussian = true))
        assertEquals("2 д", formatChatRelativeTimeBadge(now - 48L * 3_600_000L, "idle", now, isRussian = true))
        assertEquals("", formatChatRelativeTimeBadge(0L, "idle", now, isRussian = true))

        // English relative time badges
        assertEquals("now", formatChatRelativeTimeBadge(now - 20_000L, "idle", now, isRussian = false))
        assertEquals("5m", formatChatRelativeTimeBadge(now - 5L * 60_000L, "idle", now, isRussian = false))
        assertEquals("5h", formatChatRelativeTimeBadge(now - 5L * 3_600_000L, "idle", now, isRussian = false))
        assertEquals("yesterday", formatChatRelativeTimeBadge(now - 24L * 3_600_000L, "idle", now, isRussian = false))
        assertEquals("2d", formatChatRelativeTimeBadge(now - 48L * 3_600_000L, "idle", now, isRussian = false))

        assertEquals("Общий диалог", stripLegacyLaptopPrefix("Ноутбук · Общий диалог"))
        assertEquals("demo-app", stripLegacyLaptopPrefix("Ноутбук · demo-app"))
        assertTrue(isGeneralChatCwdDisplay("Ноутбук · Общий диалог"))
        assertTrue(isGeneralChatCwdDisplay("Ноутбук · Desktop"))
        assertTrue(isGeneralChatCwdDisplay("Ноутбук · Быстрый чат"))
        assertTrue(isGeneralChatCwdDisplay("General chat"))
        assertTrue(isGeneralChatCwdDisplay(""))
        assertFalse(isGeneralChatCwdDisplay("~/projects/demo"))

        val generalWin = WindowSummaryDto(
            windowId = "desk_1",
            title = "General Chat",
            cwdDisplay = "Ноутбук · Общий диалог",
            model = "MODEL_PLACEHOLDER_M427",
            availableModels = listOf(ConfigOptionDto("MODEL_PLACEHOLDER_M427", "Gemini 4 Carbon")),
            policy = "turbo",
            syncMode = "live_desktop",
            updatedAt = now - 5L * 60_000L
        )
        val generalSubtitleRu = formatWindowDrawerSubtitle(generalWin, nowMs = now, isRussian = true)
        assertEquals("Gemini 4 Carbon · ⚡ Turbo · 5 мин", generalSubtitleRu)
        assertFalse(generalSubtitleRu.contains("вживую"))
        assertFalse(generalSubtitleRu.contains("Ноутбук · "))
        assertFalse(generalSubtitleRu.contains("Общий диалог"))

        val defaultWin = generalWin.copy(cwdDisplay = "~/projects/demo", policy = "default")
        assertEquals(
            "Gemini 4 Carbon · Стандарт · 5 мин",
            formatWindowDrawerSubtitle(defaultWin, nowMs = now, isRussian = true)
        )
        assertEquals(
            "Gemini 4 Carbon · Default · 5m",
            formatWindowDrawerSubtitle(defaultWin, nowMs = now, isRussian = false)
        )
        assertEquals("Авто", formatLocalizedPolicyLabel("auto", isRussian = true))
        assertEquals("Auto", formatLocalizedPolicyLabel("auto", isRussian = false))
        assertEquals("Проверка", formatLocalizedPolicyLabel("review", isRussian = true))
        assertEquals("Review", formatLocalizedPolicyLabel("review", isRussian = false))
    }

    @Test
    fun biometricRelockSuppressionEnforces180SecondTtlAndOneShotRtV402() {
        val suppression = BiometricRelockSuppression()
        assertEquals(180_000L, BiometricRelockSuppression.BIOMETRIC_RELOCK_SUPPRESS_TTL_MS)

        // Never armed -> false
        assertFalse(suppression.consumeIfActive(10_000L))

        // Armed at t=1_000, consumed within 180s -> true once, then false (strictly one-shot)
        suppression.arm(1_000L)
        assertTrue(suppression.consumeIfActive(120_000L))
        assertFalse(suppression.consumeIfActive(120_001L))

        // Exact 180_000 ms boundary -> still valid
        suppression.arm(5_000L)
        assertTrue(suppression.consumeIfActive(185_000L))

        // Past 180_000 ms TTL -> expired, must trigger biometric relock
        suppression.arm(5_000L)
        assertFalse(suppression.consumeIfActive(185_001L))

        // Explicit clear cancels armed window
        suppression.arm(5_000L)
        suppression.clear()
        assertFalse(suppression.consumeIfActive(6_000L))
    }

    @Test
    fun apkUpdateDownloadRequiresValidSha256FailClosedRtV404() {
        val validSha = "a".repeat(64)
        assertEquals(validSha, BridgeClient.normalizeRequiredApkSha256("  ${"A".repeat(64)}  "))
        assertNull(BridgeClient.normalizeRequiredApkSha256(null))
        assertNull(BridgeClient.normalizeRequiredApkSha256(""))
        assertNull(BridgeClient.normalizeRequiredApkSha256("   "))
        assertNull(BridgeClient.normalizeRequiredApkSha256("a".repeat(63)))
        assertNull(BridgeClient.normalizeRequiredApkSha256("g".repeat(64)))

        val client = BridgeClient()
        val dummyTarget = File(System.getProperty("java.io.tmpdir"), "arl-rt-v4-04-test.apk")
        val emptyRes = runBlocking { client.downloadAppUpdateApk(dummyTarget, "") }
        assertTrue(emptyRes.isFailure)
        assertTrue(emptyRes.exceptionOrNull()?.message.orEmpty().contains("SHA-256"))

        val nullRes = runBlocking { client.downloadAppUpdateApk(dummyTarget, null) }
        assertTrue(nullRes.isFailure)

        val badHexRes = runBlocking { client.downloadAppUpdateApk(dummyTarget, "not-a-valid-sha") }
        assertTrue(badHexRes.isFailure)
    }

    @Test
    fun chatPhotoPayloadValueEqualityFormatDetectionAndBoundedZoomPan() {
        val jpegBytesA = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00, 0x10)
        val jpegBytesB = jpegBytesA.copyOf()
        val pngBytes = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A)
        val webpBytes = "RIFF0000WEBP".toByteArray(StandardCharsets.US_ASCII)

        assertEquals("JPEG", detectImageFormatLabel(jpegBytesA))
        assertEquals("PNG", detectImageFormatLabel(pngBytes))
        assertEquals("WebP", detectImageFormatLabel(webpBytes))
        assertEquals("Фото", detectImageFormatLabel(byteArrayOf(1, 2)))

        val p1 = ChatPhotoPayload("0123456789abcdef0123456789abcdef", jpegBytesA)
        val p2 = ChatPhotoPayload("0123456789abcdef0123456789abcdef", jpegBytesB)
        assertEquals(p1, p2)
        assertEquals(p1.hashCode(), p2.hashCode())
        assertEquals("JPEG", p1.formatLabel)
        assertEquals(1, p1.sizeKb)

        // At 1x scale, pan clamps strictly to (0, 0)
        assertEquals(0f to 0f, computeBoundedZoomPan(1080f, 1800f, 1600f, 900f, 1f, 200f, 200f))

        // At 2x scale for landscape 1600x900 inside 1080x1800 viewport:
        // fitted width = 1080 -> 2x = 2160 -> maxX = 540; fitted height = 607.5 -> 2x = 1215 <= 1800 -> maxY = 0
        val (x2, y2) = computeBoundedZoomPan(1080f, 1800f, 1600f, 900f, 2f, 999f, 999f)
        assertEquals(540f, x2, 0.5f)
        assertEquals(0f, y2, 0.5f)

        // At 4x scale, both axes allow bounded pan
        val (x4, y4) = computeBoundedZoomPan(1080f, 1800f, 1600f, 900f, 4f, -5000f, 5000f)
        assertEquals(-1620f, x4, 0.5f)
        assertEquals(315f, y4, 0.5f)
    }

    @Test
    fun tunnelDiscoveryV2FallsBackToRawUrlOnHttpStatusZeroAnd5xx() {
        val gistId = "0123456789abcdef0123456789abcdef"
        val deviceId = "dev_0123456789abcdef"
        val discKeyRaw = ByteArray(32) { (it + 3).toByte() }
        val slotId = E2eeCrypto.deriveDevSlotId(gistId, deviceId)
        val aesKey = E2eeCrypto.deriveDevDiscKey(discKeyRaw, gistId, deviceId)
        val iv = ByteArray(12) { (it + 7).toByte() }
        val aad = E2eeCrypto.utf8("arl-disc-v2|$gistId|$slotId|2")
        val pointerJson = """{"remoteUrl":"https://rotated-fresh.trycloudflare.com","lanUrl":"https://192.168.1.50:8443","serverName":"Laptop-Test","seq":12,"ts":1764200000000}"""
        val ctBytes = E2eeCrypto.aesGcmEncrypt(aesKey, iv, E2eeCrypto.utf8(pointerJson), aad)
        val rawSyncDoc = """{"v":2,"updatedAt":1764200000000,"slots":[{"s":"$slotId","iv":"${E2eeCrypto.b64StdEncode(iv)}","ct":"${E2eeCrypto.b64StdEncode(ctBytes)}"}]}"""
        val apiUrl = "https://api.github.com/gists/$gistId"
        val rawFallbackUrl = "https://gist.githubusercontent.com/owner-demo/$gistId/raw/antigravity-sync.json"

        // Case 1: api.github.com throws IOException -> httpStatus == 0 -> MUST fall back to rawFallbackUrl
        var apiCalls = 0
        var rawCalls = 0
        val timeoutFallbackClient = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                when (req.url.host) {
                    "api.github.com" -> {
                        apiCalls++
                        throw IOException("simulated api.github.com connect reset")
                    }
                    "gist.githubusercontent.com" -> {
                        rawCalls++
                        Response.Builder()
                            .request(req)
                            .protocol(Protocol.HTTP_1_1)
                            .code(200)
                            .message("OK")
                            .body(rawSyncDoc.toResponseBody("application/json".toMediaType()))
                            .build()
                    }
                    else -> throw IOException("Unexpected host: ${req.url.host}")
                }
            }
            .build()

        val outcomeZero = TunnelDiscovery.fetchV2TunnelPointer(
            client = timeoutFallbackClient,
            discoveryUrl = apiUrl,
            gistId = gistId,
            slotId = slotId,
            aesKey = aesKey,
            minSeq = 10L,
            rawFallbackUrl = rawFallbackUrl
        )
        assertEquals(1, apiCalls)
        assertEquals(1, rawCalls)
        assertNotNull(outcomeZero.pointer)
        assertEquals("https://rotated-fresh.trycloudflare.com", outcomeZero.pointer!!.remoteUrl)
        assertEquals(12L, outcomeZero.pointer!!.seq)
        assertEquals(rawFallbackUrl, outcomeZero.rawFallbackUrl)

        // Case 2: api.github.com returns HTTP 502 -> MUST also fall back to rawFallbackUrl
        var api502Calls = 0
        var raw502Calls = 0
        val http502Client = OkHttpClient.Builder()
            .addInterceptor { chain ->
                val req = chain.request()
                when (req.url.host) {
                    "api.github.com" -> {
                        api502Calls++
                        Response.Builder()
                            .request(req)
                            .protocol(Protocol.HTTP_1_1)
                            .code(502)
                            .message("Bad Gateway")
                            .body("".toResponseBody("text/plain".toMediaType()))
                            .build()
                    }
                    "gist.githubusercontent.com" -> {
                        raw502Calls++
                        Response.Builder()
                            .request(req)
                            .protocol(Protocol.HTTP_1_1)
                            .code(200)
                            .message("OK")
                            .body(rawSyncDoc.toResponseBody("application/json".toMediaType()))
                            .build()
                    }
                    else -> throw IOException("Unexpected host: ${req.url.host}")
                }
            }
            .build()

        val outcome502 = TunnelDiscovery.fetchV2TunnelPointer(
            client = http502Client,
            discoveryUrl = apiUrl,
            gistId = gistId,
            slotId = slotId,
            aesKey = aesKey,
            minSeq = 10L,
            rawFallbackUrl = rawFallbackUrl
        )
        assertEquals(1, api502Calls)
        assertEquals(1, raw502Calls)
        assertNotNull(outcome502.pointer)
        assertEquals("https://rotated-fresh.trycloudflare.com", outcome502.pointer!!.remoteUrl)

        E2eeCrypto.zeroize(discKeyRaw, aesKey)
    }

    @Test
    fun bridgeClientFriendlyDisconnectErrorNeverLeaksRawEnglishDnsOrIps() {
        val dnsErr = UnknownHostException("Unable to resolve host \"alpha-beta.trycloudflare.com\": No address associated with hostname")
        val connErr = ConnectException("Failed to connect to /192.168.1.50:8443")
        val timeoutErr = SocketTimeoutException("connect timed out")
        val sslErr = SSLException("SSLHandshakeException: Pin verification failure")
        val http530Err = IOException("Expected HTTP 101 response but was '530 '")
        val unknownErr = RuntimeException("Internal error at 10.0.0.15:8443")

        val samples = listOf(dnsErr, connErr, timeoutErr, sslErr, http530Err, unknownErr)
        for (err in samples) {
            for (hasRemote in listOf(true, false)) {
                for (isRu in listOf(true, false)) {
                    val msg = BridgeClient.formatFriendlyDisconnectError(err, hasRemoteUrl = hasRemote, isRussian = isRu)
                    assertTrue("Expected non-blank localized copy", msg.isNotBlank())
                    assertFalse("Must not leak 'Unable to resolve': $msg", msg.contains("Unable to resolve", ignoreCase = true))
                    assertFalse("Must not leak 'Failed to connect': $msg", msg.contains("Failed to connect", ignoreCase = true))
                    assertFalse("Must not leak hostname: $msg", msg.contains("trycloudflare", ignoreCase = true))
                    assertFalse("Must not leak IPv4: $msg", msg.contains("192.168."))
                    assertFalse("Must not leak IPv4: $msg", msg.contains("10.0.0."))
                    assertFalse("Must not leak raw port: $msg", msg.contains(":8443"))
                    assertFalse("Must not leak 'SSLHandshake': $msg", msg.contains("SSLHandshake", ignoreCase = true))
                    assertFalse("Must not expose legacy route text: $msg", msg.contains("защищённому каналу", ignoreCase = true))
                    assertFalse("Must not expose location text: $msg", msg.contains("Дома", ignoreCase = true))
                    assertFalse("Must not expose location text: $msg", msg.contains("В дороге", ignoreCase = true))
                }
            }
        }

        assertEquals("Переподключение…", BridgeClient.formatFriendlyDisconnectError(dnsErr, hasRemoteUrl = true, isRussian = true))
        assertEquals("Нет связи. Переподключение…", BridgeClient.formatFriendlyDisconnectError(connErr, hasRemoteUrl = false, isRussian = true))
        assertEquals("Переподключение…", BridgeClient.formatFriendlyDisconnectError(sslErr, hasRemoteUrl = true, isRussian = true))
        assertEquals("Нет связи", BridgeClient.formatFriendlyDisconnectError(RuntimeException("other"), hasRemoteUrl = false, isRussian = true))

        assertEquals("Reconnecting…", BridgeClient.formatFriendlyDisconnectError(dnsErr, hasRemoteUrl = true, isRussian = false))
        assertEquals("Disconnected. Reconnecting…", BridgeClient.formatFriendlyDisconnectError(connErr, hasRemoteUrl = false, isRussian = false))
        assertEquals("Reconnecting…", BridgeClient.formatFriendlyDisconnectError(sslErr, hasRemoteUrl = true, isRussian = false))
        assertEquals("Disconnected", BridgeClient.formatFriendlyDisconnectError(RuntimeException("other"), hasRemoteUrl = false, isRussian = false))
    }

    @Test
    fun bridgeClientHappyEyeballsPrioritizesVerifiedWifiLanEvenUnderActiveVpn() {
        assertEquals(5_000L, BridgeClient.DISCOVERY_MIN_BACKOFF_MS)
        assertEquals(150L, BridgeClient.REMOTE_FIRST_LAN_STAGGER_MS)
        assertTrue(BridgeClient.isLoopbackBaseUrl("http://127.0.0.1:8787"))
        assertTrue(BridgeClient.isLoopbackBaseUrl("http://localhost:8787"))
        assertFalse(BridgeClient.isLoopbackBaseUrl("https://192.168.1.50:8443"))

        // Verified UDP LAN pong (udpHitRttMs != null) MUST put LAN at 0ms even when VPN is active & preferRemote=true!
        val vpnWithUdpHit = BridgeClient.buildHappyEyeballsCandidates(
            lanUrl = "https://192.168.1.50:8443",
            remoteUrl = "https://demo-tunnel.trycloudflare.com",
            hasLanPin = true,
            isV2 = true,
            preferRemote = true,
            isSystemVpnActive = true,
            udpHitRttMs = 4L
        )
        assertEquals(2, vpnWithUdpHit.size)
        assertEquals("https://192.168.1.50:8443", vpnWithUdpHit[0].baseUrl)
        assertFalse(vpnWithUdpHit[0].isRemote)
        assertEquals(0L, vpnWithUdpHit[0].staggerMs)
        assertTrue(vpnWithUdpHit[1].isRemote)
        assertTrue(vpnWithUdpHit[1].staggerMs > 0L)

        // VPN active WITHOUT UDP hit -> Remote goes first at 0ms, LAN staggered at 150ms
        val vpnNoUdpHit = BridgeClient.buildHappyEyeballsCandidates(
            lanUrl = "https://192.168.1.50:8443",
            remoteUrl = "https://demo-tunnel.trycloudflare.com",
            hasLanPin = true,
            isV2 = true,
            preferRemote = false,
            isSystemVpnActive = true,
            udpHitRttMs = null
        )
        assertEquals(2, vpnNoUdpHit.size)
        assertTrue(vpnNoUdpHit[0].isRemote)
        assertEquals(0L, vpnNoUdpHit[0].staggerMs)
        assertFalse(vpnNoUdpHit[1].isRemote)
        assertEquals(150L, vpnNoUdpHit[1].staggerMs)
    }

    @Test
    fun lanRendezvousSubnetBroadcastMathAndCustomLanSocketFactory() {
        val ip24 = InetAddress.getByName("192.168.1.42") as Inet4Address
        assertEquals("192.168.1.255", LanRendezvous.computeIpv4SubnetBroadcast(ip24, 24)?.hostAddress)

        val ip16 = InetAddress.getByName("10.0.5.12") as Inet4Address
        assertEquals("10.0.255.255", LanRendezvous.computeIpv4SubnetBroadcast(ip16, 16)?.hostAddress)

        val ip22 = InetAddress.getByName("172.16.4.10") as Inet4Address
        assertEquals("172.16.7.255", LanRendezvous.computeIpv4SubnetBroadcast(ip22, 22)?.hostAddress)

        // Invalid prefix lengths & public IPv4 must return null
        assertNull(LanRendezvous.computeIpv4SubnetBroadcast(ip24, 31))
        assertNull(LanRendezvous.computeIpv4SubnetBroadcast(ip24, 32))
        assertNull(LanRendezvous.computeIpv4SubnetBroadcast(ip24, 0))
        val publicIp = InetAddress.getByName("8.8.8.8") as Inet4Address
        assertNull(LanRendezvous.computeIpv4SubnetBroadcast(publicIp, 24))

        // Target ordering: last-known RFC1918 unicast -> preferred Wi-Fi subnet broadcast -> 255.255.255.255
        val preferredBcast = InetAddress.getByName("192.168.88.255")
        val targets = LanRendezvous.collectBroadcastTargets(
            lastKnownLanUrl = "https://192.168.88.25:8443",
            preferredBroadcastTargets = listOf(preferredBcast)
        ).map { it.hostAddress }
        assertTrue(targets.size >= 3)
        assertEquals("192.168.88.25", targets[0])
        assertEquals("192.168.88.255", targets[1])
        assertEquals("255.255.255.255", targets[2])

        // Public lastKnownLanUrl must NOT be injected as unicast LAN target
        val noPublicTargets = LanRendezvous.collectBroadcastTargets(
            lastKnownLanUrl = "https://8.8.8.8:8443",
            preferredBroadcastTargets = listOf(preferredBcast)
        ).map { it.hostAddress }
        assertFalse(noPublicTargets.contains("8.8.8.8"))
        assertEquals("192.168.88.255", noPublicTargets[0])

        // createLanOkHttpClient wires custom SocketFactory cleanly for pinned and unpinned clients
        val customSf = SocketFactory.getDefault()
        val pinnedClient = SecuritySanitizer.createLanOkHttpClient(
            lanSpkiSha256 = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            socketFactory = customSf
        )
        assertEquals(customSf, pinnedClient.socketFactory)
        val unpinnedClient = SecuritySanitizer.createLanOkHttpClient(
            lanSpkiSha256 = null,
            socketFactory = customSf
        )
        assertEquals(customSf, unpinnedClient.socketFactory)
    }

    @Test
    fun sanitizeMobileMarkdownStripsSidecarLinksAndAgentEmbedsOutsideCodeBlocks() {
        val raw = """
            Готово! Вот результат:
            - [Открыть улей](sidecar://swarm/abc123)
            Проверьте также [панель](sidecar://panel/main) в приложении.
            <agent-embed type="chart" id="1">
            {"data":[1,2,3]}
            </agent-embed>
            Самозакрывающийся: <agent-embed id="2" />
            Сирота: </agent-embed>
            ```html
            <agent-embed id="keep-in-code">пример</agent-embed>
            [Не трогать](sidecar://keep/inside-code)
            ```
            ````markdown
            ```
            <agent-embed id="nested" />
            ```
            ````
        """.trimIndent()

        val cleaned = SecuritySanitizer.sanitizeMobileMarkdown(raw)
        val beforeCode = cleaned.substringBefore("```html")
        val insideHtmlCode = cleaned.substringAfter("```html").substringBefore("````markdown")
        val insideNestedCode = cleaned.substringAfter("````markdown")

        assertFalse("sidecar:// outside code must be stripped", beforeCode.contains("sidecar://"))
        assertFalse("<agent-embed outside code must be replaced", beforeCode.contains("<agent-embed"))
        assertFalse("</agent-embed> outside code must be removed", beforeCode.contains("</agent-embed"))
        assertTrue("Expected Russian embed placeholder", beforeCode.contains("📊 Интерактивный макет открыт на ноутбуке"))

        assertTrue("Code block must preserve <agent-embed>", insideHtmlCode.contains("<agent-embed id=\"keep-in-code\">"))
        assertTrue("Code block must preserve sidecar://", insideHtmlCode.contains("sidecar://keep/inside-code"))
        assertTrue("4-backtick block must preserve inner <agent-embed>", insideNestedCode.contains("<agent-embed id=\"nested\" />"))

        // Fast path returns plain markdown untouched
        val plain = "### Заголовок\nОбычный текст **без** встроек."
        assertEquals(plain, SecuritySanitizer.sanitizeMobileMarkdown(plain))
    }

    @Test
    fun thoughtDisplayGrouperCoalescesLegacyFloodAndPreservesServerSummary() {
        // Russian pluralization checks
        assertEquals("1 шаг", ThoughtDisplayGrouper.formatRussianSteps(0))
        assertEquals("1 шаг", ThoughtDisplayGrouper.formatRussianSteps(1))
        assertEquals("2 шага", ThoughtDisplayGrouper.formatRussianSteps(2))
        assertEquals("4 шага", ThoughtDisplayGrouper.formatRussianSteps(4))
        assertEquals("5 шагов", ThoughtDisplayGrouper.formatRussianSteps(5))
        assertEquals("11 шагов", ThoughtDisplayGrouper.formatRussianSteps(11))
        assertEquals("14 шагов", ThoughtDisplayGrouper.formatRussianSteps(14))
        assertEquals("21 шаг", ThoughtDisplayGrouper.formatRussianSteps(21))
        assertEquals("22 шага", ThoughtDisplayGrouper.formatRussianSteps(22))
        assertEquals("25 шагов", ThoughtDisplayGrouper.formatRussianSteps(25))
        assertEquals("111 шагов", ThoughtDisplayGrouper.formatRussianSteps(111))

        // Bullet extraction from heading, bold, and prose
        assertEquals(
            "Анализ сети Wi-Fi",
            ThoughtDisplayGrouper.extractBulletFromText("### Анализ сети Wi-Fi\nПодробности ниже.")
        )
        assertEquals(
            "Проверка токена",
            ThoughtDisplayGrouper.extractBulletFromText("**Проверка токена**\nВторая строка.")
        )
        assertEquals(
            "Проверяю маршрутизацию.",
            ThoughtDisplayGrouper.extractBulletFromText("Проверяю маршрутизацию. Затем проверяю DNS.")
        )

        // Legacy flood: 8 consecutive role=="thought" messages collapse into ONE cluster
        val legacyHistory = buildList {
            add(ChatMessageDto("u1", "user", "Почини реконнект", createdAt = 100L))
            for (idx in 1..8) {
                add(
                    ChatMessageDto(
                        messageId = "th_$idx",
                        role = "thought",
                        text = "### Шаг анализа $idx\nДетали шага $idx.",
                        createdAt = 100L + idx
                    )
                )
            }
            add(ChatMessageDto("a1", "agent", "Готово, исправил!", createdAt = 200L))
            // Separate thought phase in next turn must NOT merge across agent message
            add(
                ChatMessageDto(
                    messageId = "th_server",
                    role = "thought",
                    text = "• Проверка сборки\n• Прогон тестов",
                    isStreaming = true,
                    thoughtSummary = "Прогон тестов Gradle",
                    thoughtStepCount = 14,
                    thoughtSteps = listOf("Проверка сборки", "Прогон тестов Gradle"),
                    createdAt = 300L
                )
            )
        }

        val display = ThoughtDisplayGrouper.groupForDisplay(legacyHistory)
        assertEquals(4, display.size)
        assertTrue(display[0] is ChatDisplayItem.MessageItem)
        assertTrue(display[1] is ChatDisplayItem.ThoughtClusterItem)
        assertTrue(display[2] is ChatDisplayItem.MessageItem)
        assertTrue(display[3] is ChatDisplayItem.ThoughtClusterItem)

        val cluster1 = display[1] as ChatDisplayItem.ThoughtClusterItem
        assertEquals("thought_th_1", cluster1.stableKey)
        assertEquals(8, cluster1.stepCount)
        assertEquals(8, cluster1.bullets.size)
        assertFalse(cluster1.isStreaming)
        assertTrue(cluster1.headline.startsWith("Продумано за 8 шагов · "))
        assertTrue(cluster1.summary.contains("Шаг анализа 8"))

        val cluster2 = display[3] as ChatDisplayItem.ThoughtClusterItem
        assertEquals(14, cluster2.stepCount)
        assertTrue(cluster2.isStreaming)
        assertEquals("Прогон тестов Gradle", cluster2.summary)
        assertEquals("Думает · шаг 14 · Прогон тестов Gradle", cluster2.headline)
        assertEquals(listOf("Проверка сборки", "Прогон тестов Gradle"), cluster2.bullets)
    }

    @Test
    fun slashCommandsCatalogExcludesInternalSkillsAndFiltersDraftsCleanly() {
        val serverCaps = CapabilitiesDto(
            allowRemoteAuto = true,
            sandboxHealthy = true,
            slashCommands = listOf(
                SlashCommandDto("/custom-deploy", "Деплой", "Выкатить релиз на стенд", "skill"),
                SlashCommandDto("/swarm_monitor", "Internal Monitor", "ONLY for monitor", "skill"),
                SlashCommandDto("/swarm_narrator", "Internal Narrator", "Internal only", "skill"),
                SlashCommandDto("/swarm_pane", "Internal Pane", "Internal only", "skill"),
                SlashCommandDto("/ui-plugin-navigation", "UI Plugin Nav", "Internal only", "skill"),
                SlashCommandDto("/permissioned-github", "Internal GH", "Internal only", "skill"),
                SlashCommandDto("/bad command!", "Invalid", "Should be rejected", "skill")
            )
        )

        val merged = SlashCommandsCatalog.sanitizeAndMerge(serverCaps.slashCommands)
        assertTrue(merged.any { it.command == "/custom-deploy" })
        assertTrue(merged.any { it.command == "/swarm" })
        assertTrue(merged.any { it.command == "/plan" })
        assertFalse(merged.any { it.command.contains("swarm_monitor") })
        assertFalse(merged.any { it.command.contains("swarm_narrator") })
        assertFalse(merged.any { it.command.contains("swarm_pane") })
        assertFalse(merged.any { it.command.contains("ui-plugin-navigation") })
        assertFalse(merged.any { it.command.contains("permissioned-github") })
        assertFalse(merged.any { it.command.contains("bad") })

        // Empty capabilities still provides the 12 clean Russian built-in fallback commands
        val fallbackAll = filterSlashCommands("/", CapabilitiesDto())
        assertEquals(12, fallbackAll.size)
        assertEquals("/swarm", fallbackAll[0].command)

        // Prefix match beats substring match
        val swHits = filterSlashCommands("/sw", serverCaps)
        assertTrue(swHits.isNotEmpty())
        assertEquals("/swarm", swHits[0].command)

        // Cyrillic description/title search works
        val ruHits = filterSlashCommands("/рой", serverCaps)
        assertTrue(ruHits.any { it.command == "/swarm" })

        // Whitespace closes the popover immediately; non-leading slash returns empty
        assertTrue(filterSlashCommands("/swarm задача", serverCaps).isEmpty())
        assertTrue(filterSlashCommands("запусти /swarm", serverCaps).isEmpty())
        assertTrue(filterSlashCommands("", serverCaps).isEmpty())

        assertEquals("/swarm ", SlashCommandsCatalog.applyCommand(fallbackAll[0]))
    }

    @Test
    fun phase1WireDtosRoundTripAndDecodeLegacyPayloadsWithSafeDefaults() {
        val modernMsg = ChatMessageDto(
            messageId = "msg_f123",
            role = "thought",
            text = "Детали рассуждения",
            queued = true,
            thoughtSummary = "Проверка туннеля",
            thoughtStepCount = 5,
            thoughtSteps = listOf("Шаг 1", "Шаг 2"),
            createdAt = 1_764_300_000_000L
        )
        val encodedMsg = WireJson.encodeToString(ChatMessageDto.serializer(), modernMsg)
        val decodedMsg = WireJson.decodeFromString(ChatMessageDto.serializer(), encodedMsg)
        assertTrue(decodedMsg.queued)
        assertEquals("Проверка туннеля", decodedMsg.thoughtSummary)
        assertEquals(5, decodedMsg.thoughtStepCount)
        assertEquals(listOf("Шаг 1", "Шаг 2"), decodedMsg.thoughtSteps)

        // Legacy payloads missing new Phase-1 fields decode with safe defaults
        val legacyMsg = WireJson.decodeFromString(
            ChatMessageDto.serializer(),
            """{"messageId":"old_1","role":"agent","text":"Привет"}"""
        )
        assertFalse(legacyMsg.queued)
        assertNull(legacyMsg.thoughtSummary)
        assertEquals(0, legacyMsg.thoughtStepCount)
        assertTrue(legacyMsg.thoughtSteps.isEmpty())

        val winWithQueue = WireJson.decodeFromString(
            WindowSummaryDto.serializer(),
            """{"windowId":"w1","title":"Chat","queuedCount":3}"""
        )
        assertEquals(3, winWithQueue.queuedCount)

        val capsWithCmds = WireJson.decodeFromString(
            CapabilitiesDto.serializer(),
            """{"sandboxHealthy":true,"slashCommands":[{"command":"/swarm","title":"Рой","description":"Запуск"}]}"""
        )
        assertEquals(1, capsWithCmds.slashCommands.size)
        assertEquals("/swarm", capsWithCmds.slashCommands[0].command)
    }

    @Test
    fun multiAttachmentStagingCapAndMidTurnFollowUpReconciliation() {
        fun fakeImg(idx: Int) = CompressedImage(
            bytes = byteArrayOf(idx.toByte()),
            width = 100,
            height = 100,
            displayName = "photo_$idx.jpg",
            sizeBytes = 1
        )

        // Up to MAX_STAGED_ATTACHMENTS (8) images staged, extras capped
        assertEquals(8, MAX_STAGED_ATTACHMENTS)
        val firstSix = (1..6).map { fakeImg(it) }
        val nextFour = (7..10).map { fakeImg(it) }
        val combined = appendStagedAttachments(firstSix, nextFour)
        assertEquals(8, combined.size)
        assertEquals("photo_1.jpg", combined.first().displayName)
        assertEquals("photo_8.jpg", combined.last().displayName)

        // Backward-compatible MainUiState.stagedAttachment stays synced with stagedAttachments.firstOrNull()
        val uiState = MainUiState(stagedAttachments = combined)
        assertEquals("photo_1.jpg", uiState.stagedAttachment?.displayName)
        val afterRemoveFirst = MainUiState(stagedAttachments = removeStagedAttachmentAt(combined, 0))
        assertEquals(7, afterRemoveFirst.stagedAttachments.size)
        assertEquals("photo_2.jpg", afterRemoveFirst.stagedAttachment?.displayName)
        assertEquals(7, removeStagedAttachmentAt(afterRemoveFirst.stagedAttachments, 99).size)
        assertNull(MainUiState().stagedAttachment)

        // Mid-turn follow-up allowed (only concurrent isSendingPrompt double-tap blocks send)
        assertTrue(canSendPromptNow(hasActiveWindow = true, isSendingPrompt = false, cleanText = "ещё уточнение", stagedCount = 0))
        assertTrue(canSendPromptNow(hasActiveWindow = true, isSendingPrompt = false, cleanText = "", stagedCount = 3))
        assertFalse(canSendPromptNow(hasActiveWindow = true, isSendingPrompt = true, cleanText = "double tap", stagedCount = 0))
        assertFalse(canSendPromptNow(hasActiveWindow = true, isSendingPrompt = false, cleanText = "", stagedCount = 0))
        assertFalse(canSendPromptNow(hasActiveWindow = false, isSendingPrompt = false, cleanText = "hi", stagedCount = 0))

        // FIFO reconciliation for consecutive queued follow-ups + queued: true -> false transition
        val att1 = "0123456789abcdef0123456789abcdef"
        val initial = listOf(
            ChatMessageDto("local_1", "user", "продолжи", hasImage = true, attachmentIds = listOf(att1), queued = true, createdAt = 1000L),
            ChatMessageDto("local_2", "user", "продолжи", queued = true, createdAt = 1001L)
        )
        val serverEcho1 = ChatMessageDto("srv_1", "user", "продолжи", queued = true, createdAt = 1002L)
        val afterEcho1 = reconcileIncomingChatMessage(initial, serverEcho1, nowMs = 1005L)
        assertEquals(2, afterEcho1.size)
        assertEquals("srv_1", afterEcho1[0].messageId)
        assertTrue(afterEcho1[0].queued)
        assertEquals(listOf(att1), afterEcho1[0].attachmentIds)
        assertEquals("local_2", afterEcho1[1].messageId)

        // Server dequeues srv_1 (same messageId, queued = false) -> updates in place, preserving attachmentIds
        val serverDispatched1 = serverEcho1.copy(queued = false)
        val afterDispatch1 = reconcileIncomingChatMessage(afterEcho1, serverDispatched1, nowMs = 2000L)
        assertEquals(2, afterDispatch1.size)
        assertEquals("srv_1", afterDispatch1[0].messageId)
        assertFalse(afterDispatch1[0].queued)
        assertEquals(listOf(att1), afterDispatch1[0].attachmentIds)
    }

    @Test
    fun sanitizeMobileMarkdownResistsRedosInLinearTimeRtP102() {
        // Warm up JIT on a small sample so elapsed times measure algorithmic complexity
        repeat(20) {
            SecuritySanitizer.sanitizeMobileMarkdown("<agent-embed id=\"w\">x</agent-embed> [a](sidecar://w)\n[b](sidecar://x)")
        }

        val payloads = listOf(
            "repeated-open-bracket-inline" to ("[".repeat(60_000) + "sidecar://x"),
            "repeated-open-bracket-multiline" to ("[\n".repeat(30_000) + "sidecar://x"),
            "repeated-embed-unclosed-close" to ("<agent-embed>".repeat(4_500) + "</agent-embed"),
            "repeated-embed-unclosed-open" to "<agent-embed ".repeat(4_500),
            "repeated-valid-sidecar-links" to "[link](sidecar://swarm/1)\n".repeat(2_400),
            "repeated-close-bracket-then-anchor" to ("]".repeat(30_000) + "](sidecar://x)"),
            "sidecar-unclosed-paren-60k" to "[a](sidecar://".repeat(4_200),
            "sidecar-unclosed-paren-128k" to "](sidecar://".repeat(10_600)
        )

        for ((label, payload) in payloads) {
            val startNs = System.nanoTime()
            val result = SecuritySanitizer.sanitizeMobileMarkdown(payload)
            val elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0
            assertTrue(
                "RT-P1-02 ReDoS regression on '$label': took ${"%.2f".format(elapsedMs)}ms (limit < 50ms)",
                elapsedMs < 50.0
            )
            if (label == "repeated-valid-sidecar-links") {
                assertEquals("", result)
            }
        }

        // RT-P1-10: Unclosed `](sidecar://` prefix must NOT bypass stripping of a subsequent valid link
        val prefixBypass = SecuritySanitizer.sanitizeMobileMarkdown("](sidecar://x[click](sidecar://bypass)")
        assertEquals("](sidecar://x", prefixBypass)
        assertFalse(prefixBypass.contains("sidecar://bypass"))

        val emptyLabelBypass = SecuritySanitizer.sanitizeMobileMarkdown("](sidecar://x[](sidecar://bypass)")
        assertEquals("](sidecar://x", emptyLabelBypass)
        assertFalse(emptyLabelBypass.contains("sidecar://bypass"))

        // Verify BiDi marks U+200E (LRM), U+200F (RLM), U+061C (ALM) are stripped alongside overrides
        val bidiSample = "hello\u200Eworld\u200Ftest\u061Cend\u202E!"
        assertEquals("helloworldtestend!", SecuritySanitizer.sanitizeSingleLine(bidiSample, 120))
        assertEquals("helloworldtestend!", SecuritySanitizer.sanitizeMultiline(bidiSample, 120))
        assertEquals("helloworldtestend!", SecuritySanitizer.sanitizeStreamChunk(bidiSample, 120))

        // Verify WorkspacesResponseDto REST/WS symmetry with optional capabilities
        val wsWithCaps = WireJson.decodeFromString(
            WorkspacesResponseDto.serializer(),
            """{"roots":[],"windows":[],"capabilities":{"allowRemoteAuto":true,"sandboxHealthy":true,"slashCommands":[{"command":"/swarm","title":"Рой","description":"Запуск"}]}}"""
        )
        assertNotNull(wsWithCaps.capabilities)
        assertTrue(wsWithCaps.capabilities!!.allowRemoteAuto)
        assertEquals(1, wsWithCaps.capabilities!!.slashCommands.size)
        assertEquals("/swarm", wsWithCaps.capabilities!!.slashCommands[0].command)

        val wsLegacy = WireJson.decodeFromString(
            WorkspacesResponseDto.serializer(),
            """{"roots":[],"windows":[]}"""
        )
        assertNull(wsLegacy.capabilities)
    }

    @Test
    fun thoughtDisplayGrouperPreservesRedactedPlaceholdersAndStripsLeadingQuotes() {
        // Validator #26 Note #1: line-leading `>` stripped, mid-line `<redacted-*>` intact
        val quoted = "> > Checking <redacted-ip>:<redacted-port> and <redacted-secret>."
        val bullet = ThoughtDisplayGrouper.extractBulletFromText(quoted)
        assertEquals("Checking <redacted-ip>:<redacted-port> and <redacted-secret>.", bullet)
        assertTrue(bullet.contains("<redacted-ip>"))
        assertTrue(bullet.contains("<redacted-port>"))
        assertTrue(bullet.contains("<redacted-secret>"))
        assertFalse(bullet.startsWith(">"))

        val headingWithRedacted = "### Audit <redacted-ip>:<redacted-port>\nDetails"
        assertEquals("Audit <redacted-ip>:<redacted-port>", ThoughtDisplayGrouper.extractBulletFromText(headingWithRedacted))

        val boldWithRedacted = "**Token <redacted-token> verified**\nMore"
        assertEquals("Token <redacted-token> verified", ThoughtDisplayGrouper.extractBulletFromText(boldWithRedacted))
    }

    @Test
    fun inlineMarkdownLinkTokenizerAllowlistsSchemesAndResistsRedosInLinearTime() {
        val idA = "0123456789abcdef0123456789abcdef"
        val idB = "fedcba9876543210fedcba9876543210"
        val idUpper = "0123456789ABCDEF0123456789abcdef"

        val input = "Открой [📊 Макет](arl-artifact://$idA) и [Документацию](https://example.com/docs/v1)!"
        val tokens = InlineMarkdownLinkTokenizer.tokenize(input)
        assertEquals(5, tokens.size)
        assertEquals(InlineMarkdownToken.PlainText("Открой "), tokens[0])
        assertEquals(InlineMarkdownToken.ArtifactLink("📊 Макет", idA), tokens[1])
        assertEquals(InlineMarkdownToken.PlainText(" и "), tokens[2])
        assertEquals(InlineMarkdownToken.ExternalHttpsLink("Документацию", "https://example.com/docs/v1"), tokens[3])
        assertEquals(InlineMarkdownToken.PlainText("!"), tokens[4])

        // Reject unsafe schemes, invalid artifact IDs, userinfo, and local/private hosts
        val blocked = listOf(
            "[x](javascript:alert(1))",
            "[x](data:text/html,<script>alert(1)</script>)",
            "[x](http://example.com)",
            "[x](intent://scan/#Intent;end)",
            "[x](content://com.example/1)",
            "[x](sidecar://swarm/1)",
            "[x](ag2://0123456789abcdef0123456789abcdef/key)",
            "[x](arl-artifact://$idUpper)",
            "[x](arl-artifact://0123456789abcdef)",
            "[x](arl-artifact://${idA}0)",
            "[x](https://user@example.com/a)",
            "[x](https://192.168.1.50/a)",
            "[x](https://127.0.0.1/a)",
            "[x](https://artifact.invalid/a)"
        )
        for (b in blocked) {
            val toks = InlineMarkdownLinkTokenizer.tokenize(b)
            assertTrue("Expected plain-only for '$b', got $toks", toks.all { it is InlineMarkdownToken.PlainText })
        }

        // file:// links emit non-clickable FileChip stripping host directory paths completely (incl. RT-V1-05)
        val fileToks = InlineMarkdownLinkTokenizer.tokenize("Смотри [notes.md](file:///C:/Users/demo/secret/notes.md#L10-L20)!")
        assertEquals(3, fileToks.size)
        assertEquals(InlineMarkdownToken.FileChip("notes.md"), fileToks[1])
        val pathLabelToks = InlineMarkdownLinkTokenizer.tokenize("[C:\\Users\\demo\\bridge.config.local.json](file:///C:/Users/demo/bridge.config.local.json)")
        assertEquals(listOf(InlineMarkdownToken.FileChip("bridge.config.local.json")), pathLabelToks)
        assertFalse(pathLabelToks.any { it is InlineMarkdownToken.ExternalHttpsLink || it is InlineMarkdownToken.ArtifactLink })

        // RT-V1-05: Malformed %ZZ mixed with %2F/%5C separators MUST NOT bypass basename extraction
        val malformedPctToks = InlineMarkdownLinkTokenizer.tokenize("[open](file:///C:%2FUsers%2Fsecret_user%2F%ZZ%2Ftoken.txt)")
        assertEquals(listOf(InlineMarkdownToken.FileChip("token.txt")), malformedPctToks)
        val doubleEncToks = InlineMarkdownLinkTokenizer.tokenize("[open](file:///C:%252FUsers%252Fsecret_user%252Ftoken.txt)")
        assertEquals(listOf(InlineMarkdownToken.FileChip("token.txt")), doubleEncToks)

        // RT-P1-10-style malformed prefix must NOT swallow subsequent valid artifact link
        val prefixRecovered = InlineMarkdownLinkTokenizer.tokenize("](arl-artifact://bad[Открыть](arl-artifact://$idA)")
        assertTrue(prefixRecovered.any { it == InlineMarkdownToken.ArtifactLink("Открыть", idA) })

        // extractArtifactLinks skips BOTH backtick & tilde code fences and deduplicates by artifactId
        val md = """
            Смотри [Макет A](arl-artifact://$idA) и дубль [Ещё A](arl-artifact://$idA).
            ```markdown
            [Не трогать в backtick](arl-artifact://$idB)
            ```
            ~~~html
            [Не трогать в tilde](arl-artifact://$idB)
            ~~~
            А вот реальный [Отчёт B](arl-artifact://$idB).
        """.trimIndent()
        val extracted = InlineMarkdownLinkTokenizer.extractArtifactLinks(md)
        assertEquals(
            listOf(
                InlineMarkdownToken.ArtifactLink("Макет A", idA),
                InlineMarkdownToken.ArtifactLink("Отчёт B", idB)
            ),
            extracted
        )

        // Strict O(N) ReDoS stress benchmarks (64–256 KiB adversarial payloads < 50ms each, incl. RT-P15-04)
        repeat(20) {
            InlineMarkdownLinkTokenizer.tokenize("[warmup](arl-artifact://$idA) [ ](https://a.co) ](https://a.co)")
        }
        val adversarial = listOf(
            "unclosed-artifact-64k" to "[a](arl-artifact://".repeat(3_500),
            "unclosed-https-64k" to "[a](https://".repeat(5_500),
            "bare-anchor-https-128k" to "](https://".repeat(12_800),
            "no-open-https-256k-rt-p15-04" to "](https://a.co)".repeat(17_000),
            "leading-bracket-no-open-https-256k" to ("[" + "](https://a.co)".repeat(17_000)),
            "blank-label-https-256k" to "[ ](https://a.co)".repeat(15_000),
            "repeated-open-bracket-64k" to ("[".repeat(60_000) + "](arl-artifact://$idA)"),
            "repeated-close-bracket-64k" to ("]".repeat(60_000) + "](arl-artifact://$idA)"),
            "many-valid-links-64k" to "[m](arl-artifact://$idA)\n".repeat(1_200)
        )
        for ((label, payload) in adversarial) {
            var bestMs = Double.MAX_VALUE
            repeat(2) {
                val t0 = System.nanoTime()
                InlineMarkdownLinkTokenizer.tokenize(payload)
                InlineMarkdownLinkTokenizer.extractArtifactLinks(payload)
                val elapsed = (System.nanoTime() - t0) / 1_000_000.0
                if (elapsed < bestMs) bestMs = elapsed
            }
            val limitMs = if (label == "no-open-https-256k-rt-p15-04" || label == "blank-label-https-256k") 25.0 else 50.0
            assertTrue(
                "InlineMarkdownLinkTokenizer O(N) regression on '$label': ${"%.2f".format(bestMs)}ms (limit < ${limitMs}ms)",
                bestMs < limitMs
            )
        }
    }

    @Test
    fun securitySanitizerArtifactWebViewAllowlistCspAndMarkdownCompatibility() {
        // Exact subresource allowlist: ONLY official Antigravity gstatic Tailwind script
        val tailwind = SecuritySanitizer.ALLOWED_ARTIFACT_TAILWIND_CDN_URL
        assertTrue(SecuritySanitizer.isAllowedWebViewSubresourceUrl(tailwind))
        assertFalse(SecuritySanitizer.isAllowedWebViewSubresourceUrl(null))
        assertFalse(SecuritySanitizer.isAllowedWebViewSubresourceUrl(""))
        assertFalse(SecuritySanitizer.isAllowedWebViewSubresourceUrl("$tailwind?leak=1"))
        assertFalse(SecuritySanitizer.isAllowedWebViewSubresourceUrl("$tailwind#frag"))
        assertFalse(SecuritySanitizer.isAllowedWebViewSubresourceUrl(tailwind.replace("https://", "http://")))
        assertFalse(SecuritySanitizer.isAllowedWebViewSubresourceUrl("https://evil.example/tailwindcss.min.js"))
        assertFalse(SecuritySanitizer.isAllowedWebViewSubresourceUrl("file:///etc/hosts"))
        assertFalse(SecuritySanitizer.isAllowedWebViewSubresourceUrl("data:text/javascript,alert(1)"))

        // RT-P15-02: Octal/hex/integer/shorthand IPv4, CGNAT, benchmarking, TEST-NET, multicast MUST be blocked
        val blockedExternalHttps = listOf(
            "https://2130706433/",
            "https://2130706433./",
            "https://127.1/",
            "https://10.0.1/",
            "https://0x7f.0.0.1/",
            "https://127.0.0.0x1/",
            "https://0x7f.0x0.0x0.0x1/",
            "https://0177.0.0.1/",
            "https://012.0.0.1/",
            "https://01.1.1.1/",
            "https://100.64.0.1/",
            "https://100.127.255.254/",
            "https://192.0.0.1/",
            "https://192.0.2.1/",
            "https://198.18.0.1/",
            "https://198.19.255.1/",
            "https://198.51.100.1/",
            "https://203.0.113.1/",
            "https://224.0.0.1/",
            "https://240.0.0.1/",
            "https://255.255.255.255/",
            "https://127.0.0.1./",
            "https://example.123/",
            "https://example.0x1/"
        )
        for (u in blockedExternalHttps) {
            assertFalse("RT-P15-02 expected blocked URL: $u", SecuritySanitizer.isSafeExternalHttpsUrl(u))
        }
        assertTrue(SecuritySanitizer.isSafeExternalHttpsUrl("https://example.com/docs/guide"))
        assertTrue(SecuritySanitizer.isSafeExternalHttpsUrl("https://1.1.1.1/"))

        // sanitizeMobileMarkdown preserves [label](arl-artifact://<32-hex>) 100% untouched
        val artId = "0123456789abcdef0123456789abcdef"
        val msgWithArtifact = "Готово:\n[📊 Интерактивный макет: demo.html](arl-artifact://$artId)\n- [Улей](sidecar://swarm/1)"
        val sanitizedMd = SecuritySanitizer.sanitizeMobileMarkdown(msgWithArtifact)
        assertTrue(sanitizedMd.contains("[📊 Интерактивный макет: demo.html](arl-artifact://$artId)"))
        assertFalse(sanitizedMd.contains("sidecar://"))

        // buildSandboxedArtifactHtmlDocument injects fail-closed CSP + Dark/Light CSS tokens FIRST in <head>
        val rawDoc = "<!DOCTYPE html><html lang=\"ru\"><head><title>Demo</title></head><body><h1>Hi</h1></body></html>"
        val darkWrapped = SecuritySanitizer.buildSandboxedArtifactHtmlDocument(rawDoc, isDarkTheme = true)
        assertTrue(darkWrapped.contains("default-src 'none'"))
        assertTrue(darkWrapped.contains("script-src 'unsafe-inline' $tailwind"))
        assertTrue(darkWrapped.contains("connect-src 'none'"))
        assertTrue(darkWrapped.contains("frame-src 'none'"))
        assertTrue(darkWrapped.contains("form-action 'none'"))
        assertTrue(darkWrapped.contains("base-uri 'none'"))
        assertTrue(darkWrapped.contains("object-src 'none'"))
        assertTrue(darkWrapped.contains("img-src data:"))
        assertTrue(darkWrapped.contains("--background: #191917;"))
        assertTrue(darkWrapped.contains("--primary: #D97757;"))
        assertTrue(darkWrapped.indexOf("Content-Security-Policy") < darkWrapped.indexOf("<title>Demo</title>"))

        val lightWrapped = SecuritySanitizer.buildSandboxedArtifactHtmlDocument(rawDoc, isDarkTheme = false)
        assertTrue(lightWrapped.contains("--background: #FAF9F5;"))
        assertTrue(lightWrapped.contains("--primary: #C96442;"))

        // Valid <html> without <head> injects <head> + CSP right after <html ...>
        val htmlNoHead = "<!DOCTYPE html><html lang=\"ru\"><body><h1>Body</h1></body></html>"
        val htmlNoHeadWrapped = SecuritySanitizer.buildSandboxedArtifactHtmlDocument(htmlNoHead, isDarkTheme = true)
        assertTrue(htmlNoHeadWrapped.indexOf("Content-Security-Policy") < htmlNoHeadWrapped.indexOf("<body>"))

        // RT-P15-01: ALL 16 adversarial HTML5 preamble bypass payloads MUST fail closed (wrap whole doc so CSP is FIRST!)
        val preambleBypassPayloads = listOf(
            "title-rcdata" to "<title><head></title><script>evil()</script>",
            "textarea-rcdata" to "<textarea><head></textarea><script>evil()</script>",
            "noscript-rawtext" to "<noscript><head></noscript><script>evil()</script>",
            "xmp-rawtext" to "<xmp><head></xmp><script>evil()</script>",
            "iframe-rawtext" to "<iframe><head></iframe><script>evil()</script>",
            "noembed-rawtext" to "<noembed><head></noembed><script>evil()</script>",
            "noframes-rawtext" to "<noframes><head></noframes><script>evil()</script>",
            "bogus-comment-bang" to "<! <head> ><script>evil()</script>",
            "short-bogus-comment-1" to "<!--><head></head><script>evil()</script>",
            "short-bogus-comment-2" to "<!---><head></head><script>evil()</script>",
            "bang-close-comment" to "<!-- ok --!><head></head><script>evil()</script>",
            "div-attr-head" to "<div title=\"<head>\"></div><script>evil()</script>",
            "head-quoted-gt" to "<head data-x=\">\"><script>evil()</script></head>",
            "base-before-head" to "<base href=\"https://evil.example/\"><head></head>",
            "base-before-html" to "<base href=\"https://evil.example/\"><html><head></head></html>",
            "meta-refresh-before-head" to "<meta http-equiv=\"refresh\" content=\"0;url=https://evil.example/\"><head></head>",
            "link-before-head" to "<link rel=\"stylesheet\" href=\"https://evil.example/a.css\"><head></head>",
            "img-before-head" to "<img src=\"https://evil.example/ping\"><head></head>",
            "comment-then-script" to "<!-- <head> --><script>evil()</script><head><title>Real</title></head>",
            "header-tag" to "<header class=\"hero\">Title</header><main>Body</main>",
            "svg-before-head" to "<svg><head></head></svg>",
            "malformed-doctype-quote" to "<!DOCTYPE html \"x\"><head></head>",
            "unquoted-html-attr" to "<html lang=ru><head></head></html>"
        )
        for ((name, payload) in preambleBypassPayloads) {
            val out = SecuritySanitizer.buildSandboxedArtifactHtmlDocument(payload, isDarkTheme = true)
            assertTrue(
                "RT-P15-01 payload '$name' MUST wrap fail-closed so CSP precedes payload! prefix=${out.take(90)}",
                out.startsWith("<!DOCTYPE html>\n<html class=\"dark\"><head>\n<meta http-equiv=\"Content-Security-Policy\"") &&
                    out.indexOf("Content-Security-Policy") < out.indexOf(payload)
            )
        }
    }

    @Test
    fun artifactPreviewDtoBoundedStreamHttpErrorsAndLruCache() {
        val id = "0123456789abcdef0123456789abcdef"
        val rawJson = """
            {
              "artifactId": "$id",
              "kind": "html",
              "title": "Mockup Preview",
              "fileName": "mockup.html",
              "mimeType": "text/html; charset=utf-8",
              "sizeBytes": 128,
              "textContent": "<h1>Hello</h1>",
              "base64Data": null,
              "futureField": true
            }
        """.trimIndent()
        val decoded = WireJson.decodeFromString(ArtifactPreviewDto.serializer(), rawJson)
        assertEquals(id, decoded.artifactId)
        assertTrue(decoded.isHtml)
        assertFalse(decoded.isMarkdown)
        assertFalse(decoded.isImage)
        assertEquals("mockup.html", decoded.fileName)
        assertEquals("<h1>Hello</h1>", decoded.textContent)
        assertNull(decoded.base64Data)

        // BridgeClient bounded stream cap & HTTP error copy
        assertEquals(8 * 1024 * 1024, BridgeClient.MAX_ARTIFACT_RESPONSE_BYTES)
        val okBytes = BridgeClient.readBoundedStreamBytes(
            ByteArrayInputStream(ByteArray(1024) { 1 }),
            maxBytes = 1024,
            limitErrorMsg = "too big"
        )
        assertEquals(1024, okBytes.size)
        try {
            BridgeClient.readBoundedStreamBytes(
                ByteArrayInputStream(ByteArray(1025) { 1 }),
                maxBytes = 1024,
                limitErrorMsg = "too big"
            )
            fail("Expected IOException when stream exceeds maxBytes")
        } catch (err: IOException) {
            assertEquals("too big", err.message)
        }
        assertTrue(BridgeClient.mapArtifactHttpError(404).contains("не найден"))
        assertTrue(BridgeClient.mapArtifactHttpError(413).contains("слишком большой"))
        assertTrue(BridgeClient.mapArtifactHttpError(415).contains("Неподдерживаемый"))

        // Invalid artifact ID rejected before network
        val client = BridgeClient()
        assertTrue(runBlocking { client.fetchArtifactPreview("../etc/passwd") }.isFailure)
        assertTrue(runBlocking { client.fetchArtifactPreview("ABCDEF0123456789abcdef0123456789") }.isFailure)

        // sanitizeArtifactPreviewDto validates kind allowlist and strips BiDi/ANSI
        val sanitized = sanitizeArtifactPreviewDto(
            raw = decoded.copy(title = "Title\u202E\u200E", fileName = "demo\u061C.html"),
            expectedId = id,
            fallbackTitle = "Fallback"
        )
        assertNotNull(sanitized)
        assertEquals("Title", sanitized!!.title)
        assertEquals("demo.html", sanitized.fileName)
        assertNull(sanitizeArtifactPreviewDto(decoded.copy(kind = "exe"), id, "Fallback"))
        assertNull(sanitizeArtifactPreviewDto(decoded.copy(kind = "image", base64Data = null), id, "Fallback"))

        // Bounded LRU cache: 8-entry cap, LRU access order, byte cap, and clean clear() for unpair()
        val cache = ArtifactPreviewLruCache(maxEntries = 8, maxTotalBytes = 12L * 1024L * 1024L)
        for (idx in 0 until 9) {
            val aid = idx.toString().padStart(32, '0')
            cache.put(decoded.copy(artifactId = aid, title = "Art $idx"))
            if (idx == 7) {
                // Touch entry 0 so entry 1 becomes eldest before inserting entry 8
                assertNotNull(cache.get("0".padStart(32, '0')))
            }
        }
        assertEquals(8, cache.size())
        assertNotNull(cache.get("0".padStart(32, '0')))
        assertNull(cache.get("1".padStart(32, '0')))
        assertNotNull(cache.get("8".padStart(32, '0')))
        cache.clear()
        assertEquals(0, cache.size())
        assertEquals(0L, cache.currentBytes())

        // MainUiState default artifactPreview is Closed
        assertEquals(ArtifactPreviewSheetState.Closed, MainUiState().artifactPreview)
    }

    @Test
    fun sandboxedHtmlPreambleScannerResistsCommentFloodInLinearTimeRtP1505() {
        val comment256k = "<!--a-->".repeat(32 * 1024) + "<head><title>ok</title></head>"
        val comment2m = "<!--a-->".repeat(256 * 1024) + "<head><title>ok2m</title></head>"

        // Warm up HotSpot C2 JIT and Eden allocation sizing (QA-P15-02) so timing reflects algorithmic O(N) complexity
        val warmupDoc = "<!--a-->".repeat(64) + "<head><title>w</title></head>"
        repeat(300) {
            SecuritySanitizer.buildSandboxedArtifactHtmlDocument(warmupDoc, isDarkTheme = (it % 2 == 0))
        }
        repeat(2) {
            SecuritySanitizer.buildSandboxedArtifactHtmlDocument(comment256k, isDarkTheme = true)
        }
        SecuritySanitizer.buildSandboxedArtifactHtmlDocument(comment2m, isDarkTheme = false)

        // Verify `--!>` inside a comment still fails closed (wraps whole doc so CSP precedes comment)
        val bangCloseTrap = "<!-- --!><head></head> --><script>evil()</script>"
        val bangWrapped = SecuritySanitizer.buildSandboxedArtifactHtmlDocument(bangCloseTrap, isDarkTheme = true)
        assertTrue(bangWrapped.startsWith("<!DOCTYPE html>\n<html class=\"dark\"><head>\n<meta http-equiv=\"Content-Security-Policy\""))
        assertTrue(bangWrapped.indexOf("Content-Security-Policy") < bangWrapped.indexOf(bangCloseTrap))

        // RT-P15-05: 256 KiB and 2 MiB repeated short HTML comments MUST finish in < 50ms (best-of-3 tolerates GC pause)
        var bestMs256 = Double.MAX_VALUE
        var out256 = ""
        repeat(3) {
            val t256 = System.nanoTime()
            out256 = SecuritySanitizer.buildSandboxedArtifactHtmlDocument(comment256k, isDarkTheme = true)
            val elapsed = (System.nanoTime() - t256) / 1_000_000.0
            if (elapsed < bestMs256) bestMs256 = elapsed
        }
        assertTrue("RT-P15-05 256 KiB comment flood took ${"%.2f".format(bestMs256)}ms (limit < 50ms)", bestMs256 < 50.0)
        assertTrue(out256.indexOf("Content-Security-Policy") < out256.indexOf("<title>ok</title>"))

        var bestMs2m = Double.MAX_VALUE
        var out2m = ""
        repeat(5) {
            val t2m = System.nanoTime()
            out2m = SecuritySanitizer.buildSandboxedArtifactHtmlDocument(comment2m, isDarkTheme = false)
            val elapsed = (System.nanoTime() - t2m) / 1_000_000.0
            if (elapsed < bestMs2m) bestMs2m = elapsed
        }
        assertTrue("RT-P15-05 2 MiB comment flood took ${"%.2f".format(bestMs2m)}ms (limit < 250ms)", bestMs2m < 250.0)
        assertTrue(out2m.indexOf("Content-Security-Policy") < out2m.indexOf("<title>ok2m</title>"))
    }

    @Test
    fun feature7DtoTimestampsAndThoughtClusterUpdatedAt() {
        // Backward-compatible decode: older bridge without updatedAt / lastActivityAt
        val legacyMsg = WireJson.decodeFromString(
            ChatMessageDto.serializer(),
            """{"messageId":"m1","role":"agent","text":"Привет","createdAt":1700000100000}"""
        )
        assertEquals(0L, legacyMsg.updatedAt)
        assertEquals(1_700_000_100_000L, legacyMsg.effectiveUpdatedAt)

        // Newer bridge with updatedAt >= createdAt (and clamping when updatedAt < createdAt)
        val updatedMsg = WireJson.decodeFromString(
            ChatMessageDto.serializer(),
            """{"messageId":"m2","role":"agent","text":"Ответ","createdAt":1700000100000,"updatedAt":1700000165000}"""
        )
        assertEquals(1_700_000_165_000L, updatedMsg.effectiveUpdatedAt)
        assertEquals(
            1_700_000_100_000L,
            updatedMsg.copy(updatedAt = 1_700_000_050_000L).effectiveUpdatedAt
        )

        val legacyWin = WireJson.decodeFromString(
            WindowSummaryDto.serializer(),
            """{"windowId":"w1","title":"Чат","updatedAt":1700000100000}"""
        )
        assertEquals(0L, legacyWin.lastActivityAt)
        assertEquals(1_700_000_100_000L, legacyWin.effectiveLastActivityAt)

        val activeWin = WireJson.decodeFromString(
            WindowSummaryDto.serializer(),
            """{"windowId":"w2","title":"Чат 2","updatedAt":1700000100000,"lastActivityAt":1700000220000}"""
        )
        assertEquals(1_700_000_220_000L, activeWin.effectiveLastActivityAt)

        // ThoughtDisplayGrouper propagates earliest createdAt and latest effectiveUpdatedAt
        val clustered = ThoughtDisplayGrouper.groupForDisplay(
            listOf(
                ChatMessageDto(
                    messageId = "t1",
                    role = "thought",
                    text = "Шаг 1",
                    thoughtSteps = listOf("Читаю конфиг"),
                    createdAt = 1_700_000_100_000L,
                    updatedAt = 1_700_000_115_000L
                ),
                ChatMessageDto(
                    messageId = "t2",
                    role = "thought",
                    text = "Шаг 2",
                    thoughtSteps = listOf("Проверяю тесты"),
                    createdAt = 1_700_000_120_000L,
                    updatedAt = 1_700_000_185_000L
                )
            )
        )
        assertEquals(1, clustered.size)
        val item = clustered[0] as ChatDisplayItem.ThoughtClusterItem
        assertEquals(1_700_000_100_000L, item.createdAt)
        assertEquals(1_700_000_185_000L, item.updatedAt)
    }

    @Test
    fun sessionTimeFormatterDeterministicFormattingAndStallPulse() {
        val zone = ZoneId.of("Europe/Moscow")
        fun epochMs(year: Int, month: Int, day: Int, hour: Int, min: Int, sec: Int = 0): Long =
            ZonedDateTime.of(year, month, day, hour, min, sec, 0, zone).toInstant().toEpochMilli()

        val nowMs = epochMs(2026, 11, 27, 12, 38, 49)
        val todayMsg = epochMs(2026, 11, 27, 12, 31, 10)
        val yesterdayMsg = epochMs(2026, 11, 26, 19, 45, 0)
        val olderMsg = epochMs(2026, 11, 24, 14, 10, 0)

        // Message timestamps
        assertEquals("12:31", SessionTimeFormatter.formatMessageTimestamp(todayMsg, nowMs, zone))
        assertEquals("вчера, 19:45", SessionTimeFormatter.formatMessageTimestamp(yesterdayMsg, nowMs, zone))
        assertEquals("24 ноя, 14:10", SessionTimeFormatter.formatMessageTimestamp(olderMsg, nowMs, zone))
        assertEquals("", SessionTimeFormatter.formatMessageTimestamp(0L, nowMs, zone))
        assertEquals("", SessionTimeFormatter.formatMessageTimestamp(-10L, nowMs, zone))
        assertEquals("", SessionTimeFormatter.formatMessageTimestamp(Long.MAX_VALUE, nowMs, zone))

        // Drawer compact timestamps
        assertEquals("12:31", SessionTimeFormatter.formatDrawerActivityTimestamp(todayMsg, nowMs, zone))
        assertEquals("вчера", SessionTimeFormatter.formatDrawerActivityTimestamp(yesterdayMsg, nowMs, zone))
        assertEquals("24 ноя", SessionTimeFormatter.formatDrawerActivityTimestamp(olderMsg, nowMs, zone))
        assertEquals("", SessionTimeFormatter.formatDrawerActivityTimestamp(0L, nowMs, zone))

        // Thought timestamp ranges (same minute, multi-minute, cross-midnight yesterday, older)
        val todayEndSameMin = epochMs(2026, 11, 27, 12, 31, 55)
        val todayEndNextMin = epochMs(2026, 11, 27, 12, 32, 15)
        assertEquals("12:31", SessionTimeFormatter.formatThoughtTimestampRange(todayMsg, todayEndSameMin, nowMs, zone))
        assertEquals("12:31–12:32", SessionTimeFormatter.formatThoughtTimestampRange(todayMsg, todayEndNextMin, nowMs, zone))
        assertEquals(
            "вчера, 23:59–00:01",
            SessionTimeFormatter.formatThoughtTimestampRange(
                epochMs(2026, 11, 26, 23, 59, 10),
                epochMs(2026, 11, 27, 0, 1, 5),
                nowMs,
                zone
            )
        )
        assertEquals(
            "24 ноя, 14:10–14:15",
            SessionTimeFormatter.formatThoughtTimestampRange(
                olderMsg,
                epochMs(2026, 11, 24, 14, 15, 0),
                nowMs,
                zone
            )
        )

        // Pulse: IDLE
        val idlePulse = SessionTimeFormatter.computeSessionPulse(false, todayMsg, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.IDLE, idlePulse.status)
        assertEquals("", idlePulse.badgeText)
        assertEquals("12:31", idlePulse.drawerRowSubtitle)

        // Pulse: ACTIVE (< 5s, 14s, 60s, 89s below 90s threshold, zero ts, future clock skew)
        val justNow = SessionTimeFormatter.computeSessionPulse(true, nowMs - 4_000L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, justNow.status)
        assertEquals("Отклик 12:38:45 · только что", justNow.badgeText)
        assertEquals("В работе · 12:38 (только что)", justNow.drawerRowSubtitle)

        val sec14 = SessionTimeFormatter.computeSessionPulse(true, nowMs - 14_000L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, sec14.status)
        assertEquals("Отклик 12:38:35 · 14 сек назад", sec14.badgeText)

        val sec60 = SessionTimeFormatter.computeSessionPulse(true, nowMs - 60_000L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, sec60.status)
        assertEquals("Отклик 12:37:49 · 1 мин назад", sec60.badgeText)

        val sec89 = SessionTimeFormatter.computeSessionPulse(true, nowMs - 89_000L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, sec89.status)

        val unknownTs = SessionTimeFormatter.computeSessionPulse(true, 0L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, unknownTs.status)
        assertEquals("В работе", unknownTs.badgeText)

        val futureSkew = SessionTimeFormatter.computeSessionPulse(true, nowMs + 5_000L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, futureSkew.status)
        assertEquals(0L, futureSkew.elapsedSec)

        // RT-F7-02: Hostile nowMs (Long.MIN_VALUE / Long.MAX_VALUE) MUST NOT underflow signed Long into false STALLED
        val minNowPulse = SessionTimeFormatter.computeSessionPulse(true, nowMs, Long.MIN_VALUE, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, minNowPulse.status)
        assertEquals(0L, minNowPulse.elapsedSec)

        val maxNowPulse = SessionTimeFormatter.computeSessionPulse(true, nowMs, Long.MAX_VALUE, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, maxNowPulse.status)
        assertEquals(0L, maxNowPulse.elapsedSec)

        // Pulse: STALLED (>= 90s, 2 min, 3h 5m, > 24h clamped with zero 4-5 digit raw numbers)
        val stall90 = SessionTimeFormatter.computeSessionPulse(true, nowMs - 90_000L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.STALLED, stall90.status)
        assertEquals("Нет новых шагов 1 мин · посл. в 12:37:19", stall90.badgeText)
        assertEquals("Без отклика 1 мин · 12:37", stall90.drawerRowSubtitle)

        val stall2m = SessionTimeFormatter.computeSessionPulse(true, epochMs(2026, 11, 27, 12, 36, 12), nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.STALLED, stall2m.status)
        assertEquals("Нет новых шагов 2 мин · посл. в 12:36:12", stall2m.badgeText)
        assertEquals("Без отклика 2 мин · 12:36", stall2m.drawerRowSubtitle)

        val stallHours = SessionTimeFormatter.computeSessionPulse(true, nowMs - (3 * 3600L + 5 * 60L) * 1_000L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.STALLED, stallHours.status)
        assertTrue(stallHours.badgeText.startsWith("Нет новых шагов 3 ч 5 мин · посл. в "))

        val stallOver24h = SessionTimeFormatter.computeSessionPulse(true, nowMs - 100_000_000L, nowMs, zoneId = zone)
        assertEquals(SessionPulseStatus.STALLED, stallOver24h.status)
        assertTrue(stallOver24h.badgeText.startsWith("Нет новых шагов более 24 ч · посл. в "))
        assertTrue(stallOver24h.drawerRowSubtitle.startsWith("Без отклика более 24 ч · "))

        // Hygiene guard: zero 4-5 digit raw numbers & zero "VPN" anywhere in formatted strings
        val fourFiveDigitRegex = Regex("\\b\\d{4,5}\\b")
        val allFormatted = listOf(
            SessionTimeFormatter.formatMessageTimestamp(todayMsg, nowMs, zone),
            SessionTimeFormatter.formatMessageTimestamp(yesterdayMsg, nowMs, zone),
            SessionTimeFormatter.formatMessageTimestamp(olderMsg, nowMs, zone),
            SessionTimeFormatter.formatThoughtTimestampRange(todayMsg, todayEndNextMin, nowMs, zone),
            idlePulse.drawerRowSubtitle,
            justNow.badgeText,
            justNow.drawerRowSubtitle,
            sec14.badgeText,
            sec60.badgeText,
            stall90.badgeText,
            stall90.drawerRowSubtitle,
            stall2m.badgeText,
            stall2m.drawerRowSubtitle,
            stallHours.badgeText,
            stallOver24h.badgeText,
            stallOver24h.drawerRowSubtitle
        )
        for (sample in allFormatted) {
            assertFalse("Unexpected 4-5 digit number in '$sample'", fourFiveDigitRegex.containsMatchIn(sample))
            assertFalse("Unexpected forbidden term in '$sample'", sample.contains("VPN", ignoreCase = true))
        }
    }

    @Test
    fun feature7DeltaUpdatesAndStallPreservationAcrossNoOpSnapshotsAndReconnect() {
        val zone = ZoneId.of("Europe/Moscow")
        val t0 = ZonedDateTime.of(2026, 11, 27, 12, 36, 0, 0, zone).toInstant().toEpochMilli()
        val t1 = t0 + 12_000L // 12:36:12
        val tStalledNow = t1 + 150_000L // 12:38:42 (2.5 min after last real activity -> STALLED)

        // 1. applyChatDeltaToMessages keeps createdAt immutable and advances updatedAt on later chunks
        val afterFirstDelta = applyChatDeltaToMessages(
            currentList = emptyList(),
            messageId = "agent_1",
            role = "agent",
            cleanChunk = "Первая часть",
            eventTsMs = t0
        )
        assertEquals(1, afterFirstDelta.size)
        assertEquals(t0, afterFirstDelta[0].createdAt)
        assertEquals(t0, afterFirstDelta[0].updatedAt)

        val afterSecondDelta = applyChatDeltaToMessages(
            currentList = afterFirstDelta,
            messageId = "agent_1",
            role = "agent",
            cleanChunk = " и вторая",
            eventTsMs = t1
        )
        assertEquals("Первая часть и вторая", afterSecondDelta[0].text)
        assertEquals(t0, afterSecondDelta[0].createdAt)
        assertEquals(t1, afterSecondDelta[0].updatedAt)
        assertTrue(afterSecondDelta[0].isStreaming)

        // 2. reconcileIncomingChatMessage preserves immutable createdAt on existing server message
        val reconciled = reconcileIncomingChatMessage(
            currentList = afterSecondDelta,
            incoming = ChatMessageDto(
                messageId = "agent_1",
                role = "agent",
                text = "Первая часть и вторая.",
                isStreaming = false,
                createdAt = t1,
                updatedAt = t1 + 5_000L
            ),
            nowMs = t1 + 5_000L
        )
        assertEquals(t0, reconciled[0].createdAt)
        assertEquals(t1 + 5_000L, reconciled[0].updatedAt)

        // 3. No-op chat.snapshot (identical messages) does NOT change content or reset stall timer
        val initialWin = WindowSummaryDto(
            windowId = "win_1",
            title = "Задача",
            runState = "running",
            updatedAt = t1,
            lastActivityAt = t1
        )
        val initialActivity = mapOf("win_1" to t1)
        assertFalse(hasSnapshotContentChanged(afterSecondDelta, afterSecondDelta.map { it.copy() }))
        val afterNoOpSnapshot = updateLastActivityOnSnapshot(
            previousMap = initialActivity,
            windowId = "win_1",
            previousMessages = afterSecondDelta,
            incomingMessages = afterSecondDelta.map { it.copy() }
        )
        assertEquals(t1, afterNoOpSnapshot["win_1"])

        // 4. Reconnect `hello` carrying unchanged window metadata preserves 2.5-minute stall & prunes closed windows
        val afterReconnect = mergeWindowLastActivityMap(
            previous = afterNoOpSnapshot + ("closed_win" to tStalledNow),
            windows = listOf(initialWin),
            messagesByWindow = mapOf("win_1" to afterSecondDelta)
        )
        assertEquals(setOf("win_1"), afterReconnect.keys)
        assertEquals(t1, afterReconnect["win_1"])
        assertEquals(t1, deriveWindowLastActivityMs(initialWin, afterSecondDelta))

        val stalledUi = MainUiState(
            windows = listOf(initialWin),
            activeWindowId = "win_1",
            messagesByWindow = mapOf("win_1" to afterSecondDelta),
            lastActivityAtMs = afterReconnect,
            languagePreference = LanguagePreference.RU
        )
        val stalledPulse = stalledUi.sessionPulseFor("win_1", nowMs = tStalledNow, zoneId = zone)
        assertEquals(SessionPulseStatus.STALLED, stalledPulse.status)
        assertEquals("Нет новых шагов 2 мин · посл. в 12:36:12", stalledPulse.badgeText)
        val stalledPulseEn = stalledUi.copy(languagePreference = LanguagePreference.EN)
            .sessionPulseFor("win_1", nowMs = tStalledNow, zoneId = zone)
        assertEquals(SessionPulseStatus.STALLED, stalledPulseEn.status)
        assertTrue(stalledPulseEn.badgeText.contains("12:36:12"))

        // 5. Real content change in chat.snapshot advances lastActivityAtMs and clears stall back to ACTIVE
        val resumedMsgs = applyChatDeltaToMessages(
            currentList = afterSecondDelta,
            messageId = "agent_1",
            role = "agent",
            cleanChunk = " — готово",
            eventTsMs = tStalledNow - 3_000L
        )
        assertTrue(hasSnapshotContentChanged(afterSecondDelta, resumedMsgs))
        val afterRealSnapshot = updateLastActivityOnSnapshot(
            previousMap = afterReconnect,
            windowId = "win_1",
            previousMessages = afterSecondDelta,
            incomingMessages = resumedMsgs
        )
        assertEquals(tStalledNow - 3_000L, afterRealSnapshot["win_1"])
        val activePulse = stalledUi.copy(
            messagesByWindow = mapOf("win_1" to resumedMsgs),
            lastActivityAtMs = afterRealSnapshot
        ).sessionPulseFor("win_1", nowMs = tStalledNow, zoneId = zone)
        assertEquals(SessionPulseStatus.ACTIVE, activePulse.status)
        assertTrue(activePulse.badgeText.endsWith("только что"))

        // 6. normalizeEventActivityTs preserves old historical timestamps (>= 60s old) and clamps hostile/future skew (RT-F7-02)
        assertEquals(t1, normalizeEventActivityTs(t1, tStalledNow))
        assertEquals(tStalledNow, normalizeEventActivityTs(tStalledNow - 2_000L, tStalledNow))
        assertEquals(tStalledNow, normalizeEventActivityTs(0L, tStalledNow))
        assertEquals(tStalledNow, normalizeEventActivityTs(tStalledNow + 3_600_000L, tStalledNow))
        assertEquals(tStalledNow, normalizeEventActivityTs(Long.MAX_VALUE, tStalledNow))
        assertEquals(tStalledNow, normalizeEventActivityTs(Long.MIN_VALUE, tStalledNow))

        // Confirm clamped future-skew / Long.MAX_VALUE activity still stalls after 2 min of silence (RT-F7-02)
        val clampedFutureTs = normalizeEventActivityTs(t1 + 3_600_000L, t1)
        val clampedMaxTs = normalizeEventActivityTs(Long.MAX_VALUE, t1)
        assertEquals(
            SessionPulseStatus.STALLED,
            SessionTimeFormatter.computeSessionPulse(true, clampedFutureTs, t1 + 120_000L, zoneId = zone).status
        )
        assertEquals(
            SessionPulseStatus.STALLED,
            SessionTimeFormatter.computeSessionPulse(true, clampedMaxTs, t1 + 120_000L, zoneId = zone).status
        )
    }

    @Test
    fun phase2WebViewSubresourceGateBoundedBase64AndUiHelpers() {
        val allowedUrl = SecuritySanitizer.ALLOWED_ARTIFACT_TAILWIND_CDN_URL

        // 1. WebView shouldInterceptRequest gate: strictly GET + exact Tailwind CDN allowlist
        assertTrue(isAllowedArtifactWebViewRequest("GET", allowedUrl))
        assertTrue(isAllowedArtifactWebViewRequest("get", allowedUrl))
        assertFalse(isAllowedArtifactWebViewRequest("POST", allowedUrl))
        assertFalse(isAllowedArtifactWebViewRequest("HEAD", allowedUrl))
        assertFalse(isAllowedArtifactWebViewRequest(null, allowedUrl))
        assertFalse(isAllowedArtifactWebViewRequest("GET", null))
        assertFalse(isAllowedArtifactWebViewRequest("GET", "$allowedUrl?cache=1"))
        assertFalse(isAllowedArtifactWebViewRequest("GET", "$allowedUrl#frag"))
        assertFalse(isAllowedArtifactWebViewRequest("GET", "http://www.gstatic.com/antigravity/web/dev/tailwindcss.min.js"))
        assertFalse(isAllowedArtifactWebViewRequest("GET", "file:///etc/hosts"))
        assertFalse(isAllowedArtifactWebViewRequest("GET", "content://media/external/images/media/1"))
        assertFalse(isAllowedArtifactWebViewRequest("GET", "https://example.com/script.js"))

        // 2. Bounded artifact image Base64 decoder: fails closed on empty, invalid, and oversized payloads
        val validBytes = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        val validB64 = java.util.Base64.getEncoder().encodeToString(validBytes)
        val decoded = decodeBoundedArtifactImageBase64(validB64)
        assertNotNull(decoded)
        assertEquals("PNG", detectImageFormatLabel(decoded!!))
        assertNull(decodeBoundedArtifactImageBase64(null))
        assertNull(decodeBoundedArtifactImageBase64("   "))
        assertNull(decodeBoundedArtifactImageBase64("@@@not-valid-base64!!!"))
        assertNull(decodeBoundedArtifactImageBase64(validB64, maxDecodedBytes = 4))
        assertNull(decodeBoundedArtifactImageBase64("A".repeat(7_000_004)))

        // 3. Artifact card metadata classification
        val (htmlIcon, htmlSub) = classifyArtifactCardMeta("Интерактивный макет: demo.html")
        assertEquals("📊", htmlIcon)
        assertTrue(htmlSub.contains("макет", ignoreCase = true))
        val (imgIcon, imgSub) = classifyArtifactCardMeta("screen.png")
        assertEquals("🖼", imgIcon)
        assertTrue(imgSub.contains("Изображение"))
        val (mdIcon, mdSub) = classifyArtifactCardMeta("report.md")
        assertEquals("📄", mdIcon)
        assertTrue(mdSub.contains("Документ"))

        // 4. Compact Model · Effort pill formatting without placeholder leakage
        val models = listOf(ConfigOptionDto("gemini-4-carbon", "Gemini 4 Carbon"))
        val levels = listOf(ConfigOptionDto("high", "High · Глубоко"))
        assertEquals("Carbon · High", formatCompactModelAndEffortPill("gemini-4-carbon", models, "high", levels))
        val sanitizedPlaceholder = formatCompactModelAndEffortPill("MODEL_PLACEHOLDER_M26", emptyList(), "", emptyList())
        assertFalse(sanitizedPlaceholder.contains("MODEL_PLACEHOLDER", ignoreCase = true))
        assertTrue(sanitizedPlaceholder.endsWith("· High"))
    }

    @Test
    fun incomingImageUriValidationBlocksFileAndOwnProviderRtP201() {
        val ownPkg = "app.antigravity.remote"

        // Legitimate external MediaStore / Photo Picker / OEM Gallery content:// authorities MUST pass
        assertTrue(SecuritySanitizer.isSafeIncomingImageUri("content", "media", ownPkg))
        assertTrue(SecuritySanitizer.isSafeIncomingImageUri("CONTENT", "com.android.providers.media.documents", ownPkg))
        assertTrue(SecuritySanitizer.isSafeIncomingImageUri("content", "com.sec.android.gallery3d.provider", ownPkg))
        assertTrue(SecuritySanitizer.isSafeIncomingImageUri("content", "com.google.android.apps.photos.contentprovider", ownPkg))
        assertTrue(SecuritySanitizer.isSafeIncomingImageUri("content", "org.telegram.messenger.provider", ownPkg))
        // Sibling package sharing only a prefix without dot boundary is external
        assertTrue(SecuritySanitizer.isSafeIncomingImageUri("content", "app.antigravity.remote2.provider", ownPkg))

        // Disallowed schemes MUST fail closed
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("file", "", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("file", "localhost", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("android.resource", ownPkg, ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("android.resource", "com.example.other", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("https", "example.com", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("http", "example.com", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("data", "image", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri(null, "media", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("", "media", ownPkg))

        // Own package / FileProvider authorities (including uppercase & smuggling tricks) MUST fail closed
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "app.antigravity.remote", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "app.antigravity.remote.fileprovider", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "APP.ANTIGRAVITY.REMOTE.FILEPROVIDER", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "x@app.antigravity.remote.fileprovider", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "0@media", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", " media", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "media ", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "media/evil", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "media\\evil", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "media%40evil", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "media:80", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", null, ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "", ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "a".repeat(256), ownPkg))
        assertFalse(SecuritySanitizer.isSafeIncomingImageUri("content", "media", ""))
    }

    @Test
    fun discoveryBundleLocatorUriParserAndClipboardClassifier() {
        val gistId = "0123456789abcdef0123456789abcdef"
        val gistOwner = "example-owner"
        val kLoc = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val serverIdPub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA=="
        val rawJson = """{"v":3,"gistId":"$gistId","gistOwner":"$gistOwner","kLoc":"$kLoc","serverIdPub":"$serverIdPub"}"""
        val locatorUri = "arl-loc://${E2eeCrypto.b64UrlEncode(rawJson.toByteArray(StandardCharsets.UTF_8))}"

        val parsedFromUri = DiscoveryBundleParser.parseLocatorUri(locatorUri)
        assertNotNull(parsedFromUri)
        assertEquals(gistId, parsedFromUri!!.gistId)
        assertEquals(gistOwner, parsedFromUri.gistOwner)
        assertEquals(kLoc, parsedFromUri.kLoc)
        assertEquals(serverIdPub, parsedFromUri.serverIdPub)

        // Round-trip via canonical JSON
        val canonicalJson = DiscoveryBundleParser.toCanonicalJson(parsedFromUri)
        val parsedFromCanonical = DiscoveryBundleParser.parseLocatorUri(canonicalJson)
        assertEquals(parsedFromUri, parsedFromCanonical)

        // Reject bad version, short kLoc, invalid base64, non-EC SPKI, wrong EC curves (RT-V1-03),
        // all-zero gistId (RT-V1-03), and path/fragment injection in gistOwner (RT-V1-02)
        assertNull(DiscoveryBundleParser.parseLocatorUri("arl-loc://!!!not-base64!!!"))
        assertNull(DiscoveryBundleParser.parseLocatorUri("arl-loc://"))
        val badSpkiJson = """{"v":3,"gistId":"$gistId","gistOwner":"$gistOwner","kLoc":"$kLoc","serverIdPub":"${Base64.getEncoder().encodeToString(ByteArray(91) { 1 })}"}"""
        assertNull(DiscoveryBundleParser.parseLocatorUri("arl-loc://${E2eeCrypto.b64UrlEncode(badSpkiJson.toByteArray(StandardCharsets.UTF_8))}"))
        val badVerJson = """{"v":2,"gistId":"$gistId","gistOwner":"$gistOwner","kLoc":"$kLoc","serverIdPub":"$serverIdPub"}"""
        assertNull(DiscoveryBundleParser.parseLocatorUri("arl-loc://${E2eeCrypto.b64UrlEncode(badVerJson.toByteArray(StandardCharsets.UTF_8))}"))

        // v1.0.8 Zero-Config Relay Discovery: exact 32-zero synthetic placeholder gistId is accepted
        // with hasRealGist=false & empty discoveryUrl (never calls GitHub API), while malformed/short
        // gistIds, oversized SPKI, and secp384r1 / secp521r1 curves MUST still be rejected.
        val allZeroGistJson = """{"v":3,"gistId":"${"0".repeat(32)}","gistOwner":"","kLoc":"$kLoc","serverIdPub":"$serverIdPub"}"""
        val relayOnlyBundle = DiscoveryBundleParser.parse(allZeroGistJson)
        assertNotNull(relayOnlyBundle)
        assertFalse(relayOnlyBundle!!.hasRealGist)
        assertEquals("", relayOnlyBundle.discoveryUrl)
        assertNull(relayOnlyBundle.coldStartRawFallbackUrl)
        assertFalse(SecuritySanitizer.isSafeDiscoveryGistUrl("https://api.github.com/gists/${"0".repeat(32)}"))
        assertNull(TunnelDiscovery.extractGistId("https://api.github.com/gists/${"0".repeat(32)}"))

        val shortZeroGistJson = """{"v":3,"gistId":"${"0".repeat(16)}","gistOwner":"","kLoc":"$kLoc","serverIdPub":"$serverIdPub"}"""
        assertNull(DiscoveryBundleParser.parse(shortZeroGistJson))

        for (wrongCurve in listOf("secp384r1", "secp521r1")) {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec(wrongCurve))
            val wrongPubB64 = Base64.getEncoder().encodeToString(kpg.generateKeyPair().public.encoded)
            val wrongCurveJson = """{"v":3,"gistId":"$gistId","gistOwner":"$gistOwner","kLoc":"$kLoc","serverIdPub":"$wrongPubB64"}"""
            assertNull("Expected $wrongCurve rejection", DiscoveryBundleParser.parse(wrongCurveJson))
        }
        val oversizedSpkiJson = """{"v":3,"gistId":"$gistId","gistOwner":"$gistOwner","kLoc":"$kLoc","serverIdPub":"${Base64.getEncoder().encodeToString(ByteArray(180) { 2 })}"}"""
        assertNull(DiscoveryBundleParser.parse(oversizedSpkiJson))

        // RT-V1-02: Strict GitHub username validation on gistOwner (both parse() and coldStartRawFallbackUrl)
        val hostileOwners = listOf(
            "attacker/deadbeef/raw/pwn.json#",
            "../evil",
            "user?foo=bar",
            "user#frag",
            "-leadingdash",
            "trailingdash-",
            "has space",
            "a".repeat(40)
        )
        for (badOwner in hostileOwners) {
            val badOwnerJson = """{"v":3,"gistId":"$gistId","gistOwner":"$badOwner","kLoc":"$kLoc","serverIdPub":"$serverIdPub"}"""
            assertNull("Expected gistOwner rejection for '$badOwner'", DiscoveryBundleParser.parse(badOwnerJson))
            assertNull(
                "Expected coldStartRawFallbackUrl fail-closed for '$badOwner'",
                parsedFromUri.copy(gistOwner = badOwner).coldStartRawFallbackUrl
            )
        }
        // Empty gistOwner is valid (optional raw fallback) and yields null coldStartRawFallbackUrl
        val emptyOwnerBundle = DiscoveryBundleParser.parse("""{"v":3,"gistId":"$gistId","gistOwner":"","kLoc":"$kLoc","serverIdPub":"$serverIdPub"}""")
        assertNotNull(emptyOwnerBundle)
        assertNull(emptyOwnerBundle!!.coldStartRawFallbackUrl)

        // Clipboard classification routes ag2://, arl-loc://, and rejects arbitrary text
        val setupUri = "ag2://$gistId/$kLoc"
        assertTrue(DiscoveryBundleParser.classifyClipboardPayload(setupUri) is ClipboardPayloadKind.SetupUri)
        val locKind = DiscoveryBundleParser.classifyClipboardPayload(locatorUri)
        assertTrue(locKind is ClipboardPayloadKind.LocatorUri)
        assertEquals(gistId, (locKind as ClipboardPayloadKind.LocatorUri).bundle.gistId)
        assertEquals(ClipboardPayloadKind.Unknown, DiscoveryBundleParser.classifyClipboardPayload("hello world"))
        assertEquals(ClipboardPayloadKind.Unknown, DiscoveryBundleParser.classifyClipboardPayload(""))
    }

    @Test
    fun artifactWebViewVirtualHttpsClassifierAndInlineDataAllowlist() {
        val docUrl = SecuritySanitizer.ARTIFACT_WEBVIEW_DOC_URL
        val tailwind = SecuritySanitizer.ALLOWED_ARTIFACT_TAILWIND_CDN_URL

        // Main-frame virtual HTTPS document served locally with 200 OK
        assertTrue(SecuritySanitizer.isVirtualArtifactDocumentUrl(docUrl))
        assertTrue(SecuritySanitizer.isVirtualArtifactDocumentUrl("$docUrl?v=1"))
        assertTrue(SecuritySanitizer.isVirtualArtifactDocumentUrl("$docUrl?v=99999"))
        assertFalse(SecuritySanitizer.isVirtualArtifactDocumentUrl("$docUrl?v=abc"))
        assertFalse(SecuritySanitizer.isVirtualArtifactDocumentUrl("$docUrl?v=1&x=2"))
        assertFalse(SecuritySanitizer.isVirtualArtifactDocumentUrl("$docUrl#frag"))
        assertFalse(SecuritySanitizer.isVirtualArtifactDocumentUrl("http://artifact.invalid/__preview__.html"))

        assertEquals(
            ArtifactWebViewDecision.SERVE_VIRTUAL_HTML,
            classifyArtifactWebViewRequest("GET", "$docUrl?v=1", isForMainFrame = true)
        )
        assertEquals(
            ArtifactWebViewDecision.BLOCK_403,
            classifyArtifactWebViewRequest("POST", "$docUrl?v=1", isForMainFrame = true)
        )
        assertEquals(
            ArtifactWebViewDecision.BLOCK_403,
            classifyArtifactWebViewRequest("GET", "data:text/html;charset=utf-8;base64,PGgxPmg8L2gxPg==", isForMainFrame = true)
        )
        assertEquals(
            ArtifactWebViewDecision.BLOCK_403,
            classifyArtifactWebViewRequest("GET", "https://example.com/", isForMainFrame = true)
        )

        // Non-main-frame subresources: Tailwind CDN + safe raster/font data: URIs allowed; SVG/JS/HTML/external blocked
        assertEquals(
            ArtifactWebViewDecision.ALLOW_NETWORK_OR_DATA_SUBRESOURCE,
            classifyArtifactWebViewRequest("GET", tailwind, isForMainFrame = false)
        )
        assertEquals(
            ArtifactWebViewDecision.ALLOW_NETWORK_OR_DATA_SUBRESOURCE,
            classifyArtifactWebViewRequest("GET", "data:image/png;base64,iVBORw0KGgo=", isForMainFrame = false)
        )
        assertEquals(
            ArtifactWebViewDecision.ALLOW_NETWORK_OR_DATA_SUBRESOURCE,
            classifyArtifactWebViewRequest("GET", "data:font/woff2;base64,d09GMg==", isForMainFrame = false)
        )
        assertEquals(
            ArtifactWebViewDecision.BLOCK_403,
            classifyArtifactWebViewRequest("GET", "data:image/svg+xml;base64,PHN2Zz4=", isForMainFrame = false)
        )
        assertEquals(
            ArtifactWebViewDecision.BLOCK_403,
            classifyArtifactWebViewRequest("GET", "data:text/javascript;base64,YWxlcnQoMSk=", isForMainFrame = false)
        )
        assertEquals(
            ArtifactWebViewDecision.BLOCK_403,
            classifyArtifactWebViewRequest("GET", "https://evil.example/a.js", isForMainFrame = false)
        )
        assertEquals(
            ArtifactWebViewDecision.BLOCK_403,
            classifyArtifactWebViewRequest("GET", "file:///etc/hosts", isForMainFrame = false)
        )
    }

    @Test
    fun perSessionSwarmBindingDtosAndTabSwitchReset() {
        val rawHello = """
            {
              "headSeq": 100,
              "windows": [
                {
                  "windowId": "win_swarm",
                  "title": "Swarm Task",
                  "hasSwarm": true,
                  "swarmWorkingCount": 2,
                  "swarmTotalCount": 4
                },
                {
                  "windowId": "win_plain",
                  "title": "Plain Chat"
                }
              ],
              "swarmsByWindow": {
                "win_swarm": {
                  "windowId": "win_swarm",
                  "swarm": {
                    "aliasId": "swarm_01",
                    "title": "Release v1.0.0",
                    "status": "live"
                  },
                  "boardDelta": []
                }
              }
            }
        """.trimIndent()
        val hello = WireJson.decodeFromString(HelloPayloadDto.serializer(), rawHello)
        assertEquals(2, hello.windows.size)
        assertTrue(hello.windows[0].hasSwarm)
        assertEquals(2, hello.windows[0].swarmWorkingCount)
        assertEquals(4, hello.windows[0].swarmTotalCount)
        assertFalse(hello.windows[1].hasSwarm)
        assertEquals(0, hello.windows[1].swarmWorkingCount)
        assertEquals(0, hello.windows[1].swarmTotalCount)
        assertEquals(setOf("win_swarm"), hello.swarmsByWindow.keys)
        assertEquals("win_swarm", hello.swarmsByWindow["win_swarm"]?.windowId)

        val swarmState = SwarmStateWireDto(swarm = SwarmDto(aliasId = "swarm_01", title = "Demo"), windowId = "win_swarm")
        assertEquals("win_swarm", WireJson.decodeFromString(SwarmStateWireDto.serializer(), WireJson.encodeToString(SwarmStateWireDto.serializer(), swarmState)).windowId)

        val swarmsMap = mapOf("win_swarm" to SwarmHiveUiState(swarmStatus = "live", swarmTitle = "Release v1.0.0"))
        val uiOnSwarm = MainUiState(
            windows = hello.windows,
            activeWindowId = "win_swarm",
            activeTab = AppTab.SWARM,
            swarmsByWindow = swarmsMap
        )
        assertTrue(uiOnSwarm.activeWindowHasSwarm)

        // Switching to plain non-swarm window MUST auto-reset activeTab to CHAT
        assertEquals(
            AppTab.CHAT,
            resolveActiveTabForWindowSwitch(
                currentTab = AppTab.SWARM,
                targetWindow = hello.windows[1],
                swarmsByWindow = swarmsMap,
                isDemoActive = false
            )
        )
        // Switching to a swarm-owning window preserves SWARM tab
        assertEquals(
            AppTab.SWARM,
            resolveActiveTabForWindowSwitch(
                currentTab = AppTab.SWARM,
                targetWindow = hello.windows[0],
                swarmsByWindow = swarmsMap,
                isDemoActive = false
            )
        )
        // Demo mode preserves SWARM tab
        assertEquals(
            AppTab.SWARM,
            resolveActiveTabForWindowSwitch(
                currentTab = AppTab.SWARM,
                targetWindow = hello.windows[1],
                swarmsByWindow = swarmsMap,
                isDemoActive = true
            )
        )

        val uiOnPlain = uiOnSwarm.copy(activeWindowId = "win_plain")
        assertFalse(uiOnPlain.activeWindowHasSwarm)
    }

    @Test
    fun editorialMarkdownHorizontalRuleNestedListsRecursiveInlineAndFileChips() {
        val md = """
            # Главный заголовок
            ## Подзаголовок
            ---
            - Уровень 0
              - Уровень 1
                - Уровень 2
              1. Вложенный номер
            ***
            Обычный абзац
        """.trimIndent()
        val blocks = parseMarkdownBlocks(md)
        assertTrue(blocks[0] is MarkdownBlock.Heading && (blocks[0] as MarkdownBlock.Heading).level == 1)
        assertTrue(blocks[1] is MarkdownBlock.Heading && (blocks[1] as MarkdownBlock.Heading).level == 2)
        assertTrue(blocks[2] is MarkdownBlock.HorizontalRule)

        val bullets = blocks.filterIsInstance<MarkdownBlock.BulletItem>()
        assertEquals(4, bullets.size)
        assertEquals(0, bullets[0].indentLevel)
        assertEquals("•", bullets[0].marker)
        assertFalse(bullets[0].isOrdered)
        assertEquals(1, bullets[1].indentLevel)
        assertEquals("–", bullets[1].marker)
        assertEquals(2, bullets[2].indentLevel)
        assertEquals("◦", bullets[2].marker)
        assertEquals(1, bullets[3].indentLevel)
        assertEquals("1.", bullets[3].marker)
        assertTrue(bullets[3].isOrdered)
        assertEquals(2, blocks.count { it is MarkdownBlock.HorizontalRule })

        // Recursive inline formatting: **bold with `code`** -> ZERO raw backticks, BOTH bold & monospace spans!
        val nested = buildInlineFormattedTextWithLinks(
            raw = "Проверь **конфиг `bridge.config.local.json`** и ***важный*** ~~старый~~ текст и [notes.md](file:///C:/Users/demo/notes.md).",
            codeBg = Color(0xFF282825),
            codeFg = Color(0xFFF4C4B0),
            chipBg = Color(0xFF282825),
            chipFg = Color(0xFFECEAE4),
            linkColor = Color(0xFFD97757)
        )
        assertFalse("Raw backticks must NEVER remain in rendered text: ${nested.text}", nested.text.contains('`'))
        assertFalse("Raw asterisks must NEVER remain in rendered text: ${nested.text}", nested.text.contains('*'))
        assertFalse("Raw tildes must NEVER remain in rendered text: ${nested.text}", nested.text.contains('~'))
        assertFalse("Host path must NEVER leak in file chip: ${nested.text}", nested.text.contains("C:/Users"))
        assertTrue("Expected file chip icon + basename: ${nested.text}", nested.text.contains("📦 notes.md"))
        assertTrue(nested.spanStyles.any { it.item.fontWeight == FontWeight.Bold })
        assertTrue(nested.spanStyles.any { it.item.fontFamily == FontFamily.Monospace })
        assertTrue(nested.spanStyles.any { it.item.fontStyle == FontStyle.Italic })
        assertTrue(nested.spanStyles.any { it.item.textDecoration == TextDecoration.LineThrough })
        // FileChip MUST NEVER attach a clickable LinkAnnotation
        assertTrue(nested.getLinkAnnotations(0, nested.length).isEmpty())

        // Strict O(N) performance on 64 KiB adversarial unclosed inline delimiter payloads
        repeat(10) {
            buildInlineFormattedTextWithLinks(
                raw = "**bold `code`** *italic* ~~strike~~",
                codeBg = Color.DarkGray,
                codeFg = Color.White,
                chipBg = Color.DarkGray,
                chipFg = Color.White,
                linkColor = Color.Cyan
            )
        }
        val hostileInline = listOf(
            "unclosed-double-star-64k" to "**a ".repeat(16_000),
            "unclosed-backtick-64k" to "`a ".repeat(21_000),
            "unclosed-tilde-64k" to "~~a ".repeat(16_000),
            "unclosed-single-star-64k" to ("*a ".repeat(20_000) + " *"),
            "file-link-flood-64k" to "[f](file:///C:/a/b.txt) ".repeat(2_600)
        )
        for ((name, payload) in hostileInline) {
            val t0 = System.nanoTime()
            buildInlineFormattedTextWithLinks(
                raw = payload,
                codeBg = Color.DarkGray,
                codeFg = Color.White,
                chipBg = Color.DarkGray,
                chipFg = Color.White,
                linkColor = Color.Cyan
            )
            val elapsedMs = (System.nanoTime() - t0) / 1_000_000.0
            assertTrue("Inline markdown O(N) regression on '$name': ${"%.2f".format(elapsedMs)}ms", elapsedMs < 80.0)
        }
    }

    @Test
    fun bilingualRuEnFormattersAndLanguagePreferenceResolution() {
        assertEquals(LanguagePreference.RU, LanguagePreference.fromStored("ru"))
        assertEquals(LanguagePreference.EN, LanguagePreference.fromStored("en"))
        assertNull(LanguagePreference.fromStored("fr"))
        assertEquals(LanguagePreference.RU, LanguagePreference.defaultFromLocale(java.util.Locale("ru", "RU")))
        assertEquals(LanguagePreference.EN, LanguagePreference.defaultFromLocale(java.util.Locale.US))

        assertEquals("Default model", formatModelDisplayName("", emptyList(), isRussian = false))
        assertEquals("Antigravity Model", formatModelDisplayName("MODEL_PLACEHOLDER_M1", emptyList(), isRussian = false))
        assertEquals("Photo", detectImageFormatLabel(byteArrayOf(1, 2), isRussian = false))

        val (_, enHtmlSub) = classifyArtifactCardMeta("preview.html", isRussian = false)
        assertTrue(enHtmlSub.contains("Interactive preview"))

        val enEmbed = SecuritySanitizer.sanitizeMobileMarkdown("<agent-embed id=\"1\"/>", isRussian = false)
        assertEquals("📊 Interactive preview open on PC", enEmbed.trim())

        val enThoughts = ThoughtDisplayGrouper.groupForDisplay(
            listOf(
                ChatMessageDto("t1", "thought", "Checking tests", createdAt = 100L),
                ChatMessageDto("t2", "thought", "Building release", createdAt = 200L)
            ),
            isRussian = false
        )
        val cluster = enThoughts[0] as ChatDisplayItem.ThoughtClusterItem
        assertTrue(cluster.headline.startsWith("Thought for 2 steps · "))

        val enSlash = SlashCommandsCatalog.sanitizeAndMerge(emptyList(), isRussian = false)
        assertEquals(12, enSlash.size)
        assertEquals("Agent swarm", enSlash.first { it.command == "/swarm" }.title)

        val zone = ZoneId.of("UTC")
        val nowMs = ZonedDateTime.of(2026, 11, 27, 12, 0, 0, 0, zone).toInstant().toEpochMilli()
        val enStall = SessionTimeFormatter.computeSessionPulse(
            isRunning = true,
            lastActivityAtMs = nowMs - 120_000L,
            nowMs = nowMs,
            zoneId = zone,
            isRussian = false
        )
        assertEquals(SessionPulseStatus.STALLED, enStall.status)
        assertTrue(enStall.badgeText.startsWith("No new steps for 2m · last at "))
        assertTrue(
            android.content.ContextWrapper::class.java.isAssignableFrom(
                LocalizedActivityContextWrapper::class.java
            )
        )
    }

    @Test
    fun filterVisiblePoliciesHidesLockedModesAndKeepsActiveSelection() {
        val defaultLockedCaps = CapabilitiesDto(allowRemoteAuto = false, allowRemoteTurbo = false)
        assertEquals(listOf("review", "default"), filterVisiblePolicyIds("default", defaultLockedCaps))
        assertEquals(listOf("review", "default"), filterVisiblePolicyIds("review", defaultLockedCaps))

        // If the desktop window itself is already in auto/turbo, keep the active selection visible
        assertEquals(listOf("review", "default", "auto"), filterVisiblePolicyIds("auto", defaultLockedCaps))
        assertEquals(listOf("review", "default", "turbo"), filterVisiblePolicyIds("turbo", defaultLockedCaps))

        // When enabled on PC Bridge, show available modes immediately
        val autoAllowed = CapabilitiesDto(allowRemoteAuto = true, allowRemoteTurbo = false)
        assertEquals(listOf("review", "default", "auto"), filterVisiblePolicyIds("default", autoAllowed))

        val allAllowed = CapabilitiesDto(allowRemoteAuto = true, allowRemoteTurbo = true)
        assertEquals(listOf("review", "default", "auto", "turbo"), filterVisiblePolicyIds("default", allAllowed))
    }

    @Test
    fun v104ProjectsFilterScopedFlagSecureNotificationPreviewAndInlineMarkdownImages() {
        val pairedCfg = BridgeConnectionConfig(
            remoteUrl = "https://demo-vector.trycloudflare.com",
            deviceId = "dev_0123456789abcdef",
            bearerToken = "tok_test_1234567890"
        )
        assertTrue(pairedCfg.isPaired)

        // 1. Scoped FLAG_SECURE: screenshots MUST remain unlocked in normal login, chat, permissions, and previews
        val normalLogin = MainUiState(config = null, pairingSensitiveUiActive = false)
        assertFalse(normalLogin.requiresFlagSecure)

        val sensitiveLogin = MainUiState(config = null, pairingSensitiveUiActive = true)
        assertTrue(sensitiveLogin.requiresFlagSecure)

        val pairedWithPendingPerm = MainUiState(
            config = pairedCfg,
            pendingPermissions = listOf(PermissionRequestDto(permId = "p1", windowId = "w1", title = "Run test"))
        )
        assertFalse("Pending permissions must NOT lock screenshots globally", pairedWithPendingPerm.requiresFlagSecure)

        assertTrue(pairedWithPendingPerm.copy(isAppLocked = true).requiresFlagSecure)
        assertTrue(pairedWithPendingPerm.copy(showConnectionSheet = true).requiresFlagSecure)

        // 2. Antigravity Projects DTO decoding, drawer filtering & live counts
        val pKey = "proj_0123456789ab"
        val wsJson = """
            {
              "roots": [],
              "projects": [{"projectKey": "$pKey", "name": "demo-project", "chatCount": 1}],
              "windows": [
                {"windowId": "desk_1", "title": "Feature Design", "projectKey": "$pKey", "projectName": "demo-project"},
                {"windowId": "desk_2", "title": "Database Audit", "projectKey": "$pKey", "projectName": "demo-project"},
                {"windowId": "desk_3", "title": "General Greeting"}
              ]
            }
        """.trimIndent()
        val wsDto = WireJson.decodeFromString(WorkspacesResponseDto.serializer(), wsJson)
        assertEquals(1, wsDto.projects.size)
        assertEquals(3, wsDto.windows.size)

        val derived = deriveProjectsWithLiveCounts(wsDto.projects, wsDto.windows)
        assertEquals(listOf(ProjectSummaryDto(projectKey = pKey, name = "demo-project", chatCount = 2)), derived)
        assertEquals(3, filterWindowsByProject(wsDto.windows, PROJECT_FILTER_ALL).size)
        assertEquals(listOf("desk_1", "desk_2"), filterWindowsByProject(wsDto.windows, pKey).map { it.windowId })
        assertEquals(listOf("desk_3"), filterWindowsByProject(wsDto.windows, PROJECT_FILTER_GENERAL).map { it.windowId })

        // 3. Messenger-style reply notification snippet cleaner
        val rawReply = """
            # Итог проверки
            Да, **проблема исправлена** — подробности в [отчёте](arl-artifact://0123456789abcdef0123456789abcdef).
            ![Макет](arl-artifact://fedcba9876543210fedcba9876543210)
            ```kotlin
            val hiddenCode = 42
            ```
        """.trimIndent()
        val preview = extractCleanNotificationPreview(rawReply, maxChars = 180)
        assertFalse(preview.contains("hiddenCode"))
        assertFalse(preview.contains("arl-artifact://"))
        assertTrue(preview.contains("Да, проблема исправлена"))

        // 4. Inline Markdown ArtifactImage & Antigravity ````carousel unwrapping
        val idA = "0123456789abcdef0123456789abcdef"
        val idB = "fedcba9876543210fedcba9876543210"
        val docMd = """
            # Превью v1.0.4
            ````carousel
            ![Первый экран](arl-artifact://$idA)
            <!-- slide -->
            ![](arl-artifact://$idB)
            ```kotlin
            val sample = 1
            ```
            ````
        """.trimIndent()
        val blocks = parseMarkdownBlocks(docMd)
        val imgBlocks = blocks.filterIsInstance<MarkdownBlock.ArtifactImage>()
        assertEquals(2, imgBlocks.size)
        assertEquals("Первый экран", imgBlocks[0].altText)
        assertEquals(idA, imgBlocks[0].artifactId)
        assertEquals("", imgBlocks[1].altText)
        assertEquals(idB, imgBlocks[1].artifactId)
        assertEquals(1, blocks.count { it is MarkdownBlock.HorizontalRule })
        assertEquals(1, blocks.count { it is MarkdownBlock.CodeBlock })

        // 5. Bilingual RU/EN strings.xml key parity check
        val enFile = File("src/main/res/values/strings.xml")
        val ruFile = File("src/main/res/values-ru/strings.xml")
        if (enFile.exists() && ruFile.exists()) {
            val keyRegex = Regex("""<string\s+name="([^"]+)"""")
            val enKeys = keyRegex.findAll(enFile.readText(StandardCharsets.UTF_8)).map { it.groupValues[1] }.toSet()
            val ruKeys = keyRegex.findAll(ruFile.readText(StandardCharsets.UTF_8)).map { it.groupValues[1] }.toSet()
            assertEquals("strings.xml EN vs RU keys must match 1:1", enKeys, ruKeys)
        }

        // 6. Public GitHub Releases APK parser & semver comparison (SHA-256 & repo URL allowlist)
        assertEquals(1, BridgeClient.compareSemverVersions("v1.0.5", "1.0.4"))
        assertEquals(1, BridgeClient.compareSemverVersions("1.0.10", "1.0.9"))
        assertEquals(1, BridgeClient.compareSemverVersions("v1.0.10", "1.0.8"))
        assertEquals(0, BridgeClient.compareSemverVersions("1.0.10", "v1.0.10"))
        assertEquals(0, BridgeClient.compareSemverVersions("1.0.4", "1.0.4"))
        assertEquals(-1, BridgeClient.compareSemverVersions("1.0.3", "1.0.4"))
        assertEquals(-1, BridgeClient.compareSemverVersions("1.0.9", "1.0.10"))

        val validSha = "a".repeat(64)
        val ghJson = """
            {
              "tag_name": "v1.0.5",
              "draft": false,
              "prerelease": false,
              "assets": [
                {
                  "name": "antigravity-remote-lite-v1.0.5.apk",
                  "size": 3700000,
                  "digest": "sha256:$validSha",
                  "browser_download_url": "https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/antigravity-remote-lite-v1.0.5.apk"
                }
              ]
            }
        """.trimIndent()
        val parsedGh = BridgeClient.parsePublicGitHubReleaseApk(ghJson)
        assertNotNull(parsedGh)
        assertEquals("1.0.5", parsedGh!!.versionName)
        assertEquals(validSha, parsedGh.sha256)

        // Reject untrusted download origin or missing sha256 digest
        assertNull(
            BridgeClient.parsePublicGitHubReleaseApk(
                ghJson.replace("https://github.com/punisheroidzz/", "https://evil.example/")
            )
        )
        assertNull(
            BridgeClient.parsePublicGitHubReleaseApk(
                ghJson.replace("sha256:$validSha", "")
            )
        )
    }

    @Test
    fun foregroundServiceCoordinatorAndHistoricalWindowSelectionGuards() {
        val coord = app.antigravity.remote.service.ForegroundServiceCoordinator()

        // 1. Cold start / unpaired stop calls must be pure NO_OP (never spawn ServiceRecord with ACTION_STOP)
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.NO_OP,
            coord.onRequestStop()
        )

        // 2. Rapid startForegroundService() -> stop() race BEFORE onStartCommand() runs:
        //    MUST defer stop until onStartCommand() satisfies startForeground() first!
        assertTrue(coord.onRequestStart())
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.DEFER_UNTIL_ON_START,
            coord.onRequestStop()
        )
        // When onStartCommand(ACTION_START_OR_UPDATE) runs next, it promotes to foreground and immediately stops
        assertTrue(coord.onServiceStartCommand(isExplicitStopAction = false))
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.NO_OP,
            coord.onRequestStop()
        )

        // 3. Re-start before deferred stop ran cancels the deferred stop cleanly
        assertTrue(coord.onRequestStart())
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.DEFER_UNTIL_ON_START,
            coord.onRequestStop()
        )
        assertTrue(coord.onRequestStart()) // QR pairing completed right after transient stop!
        assertFalse(coord.onServiceStartCommand(isExplicitStopAction = false))
        assertFalse(coord.onServiceStartCommand(isExplicitStopAction = false)) // Both queued starts satisfied
        // Now running normally; subsequent stop() issues STOP_SERVICE_NOW
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.STOP_SERVICE_NOW,
            coord.onRequestStop()
        )
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.NO_OP,
            coord.onRequestStop()
        )

        // 4. Failed startForegroundService() (API 31+ background restriction) resets pending state cleanly
        assertTrue(coord.onRequestStart())
        coord.onStartCallFailed()
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.NO_OP,
            coord.onRequestStop()
        )

        // 4b. RT-V106-04: Queued multi-start race keeps FGS alive until the LAST queued start arrives
        assertTrue(coord.onRequestStart()) // Intent #1
        assertTrue(coord.onRequestStart()) // Intent #2 queued in AMS
        assertFalse(coord.onServiceStartCommand(isExplicitStopAction = false)) // Intent #1 delivered; #2 still pending
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.DEFER_UNTIL_ON_START,
            coord.onRequestStop()
        )
        assertTrue(coord.onServiceStartCommand(isExplicitStopAction = false)) // Intent #2 satisfies startForeground() then stops
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.NO_OP,
            coord.onRequestStop()
        )

        // 4c. RT-V106-04: Concurrent start failure must NOT clobber sibling pending start
        assertTrue(coord.onRequestStart()) // Thread A
        assertTrue(coord.onRequestStart()) // Thread B succeeds
        coord.onStartCallFailed() // Thread A fails
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.DEFER_UNTIL_ON_START,
            coord.onRequestStop()
        )
        assertTrue(coord.onServiceStartCommand(isExplicitStopAction = false)) // Thread B delivers & stops cleanly
        assertEquals(
            app.antigravity.remote.service.ForegroundServiceCoordinator.StopDecision.NO_OP,
            coord.onRequestStop()
        )

        // 5. WindowSelectFrame wire contract & historical message timestamp preservation
        val selectJson = WireJson.encodeToString(
            WindowSelectFrame.serializer(),
            WindowSelectFrame(windowId = "desk_0aa11dadade7")
        )
        assertEquals("""{"type":"window.select","windowId":"desk_0aa11dadade7"}""", selectJson)

        val april2026Ms = 1_776_888_027_000L
        val nowEnvelopeMs = 1_796_066_000_000L
        assertEquals(
            april2026Ms,
            app.antigravity.remote.viewmodel.resolveMessageActivityTimestampMs(april2026Ms, nowEnvelopeMs)
        )
        assertEquals(
            nowEnvelopeMs,
            app.antigravity.remote.viewmodel.resolveMessageActivityTimestampMs(0L, nowEnvelopeMs)
        )

        // 6. Cloudflare dead-tunnel HTTP 403 (no X-ARL-Auth-Error: revoked) must NOT trigger permanent device revocation
        assertFalse(app.antigravity.remote.network.isTerminalWsDeviceRevoked(isV2 = true, code = 403, authErr = null))
        assertFalse(app.antigravity.remote.network.isTerminalWsDeviceRevoked(isV2 = true, code = 403, authErr = ""))
        assertTrue(app.antigravity.remote.network.isTerminalWsDeviceRevoked(isV2 = true, code = 403, authErr = "revoked"))
        assertFalse(app.antigravity.remote.network.isTerminalWsDeviceRevoked(isV2 = false, code = 403, authErr = "revoked"))

        // 7. RT-V106-03: Drawer LazyColumn key safety — deduplicate duplicate windowId entries keeping freshest updatedAt
        val dupOlder = WindowSummaryDto(
            windowId = "desk_dup_001",
            title = "Older Copy",
            updatedAt = 1_776_888_000_000L
        )
        val dupNewer = WindowSummaryDto(
            windowId = "desk_dup_001",
            title = "Newer Copy",
            updatedAt = 1_776_888_999_000L
        )
        val otherWin = WindowSummaryDto(
            windowId = "desk_other_002",
            title = "Other Chat",
            updatedAt = 1_776_888_500_000L
        )
        val dedupSorted = app.antigravity.remote.viewmodel.sortWindowsByUpdatedDesc(
            listOf(dupOlder, otherWin, dupNewer)
        )
        assertEquals(listOf("desk_dup_001", "desk_other_002"), dedupSorted.map { it.windowId })
        assertEquals("Newer Copy", dedupSorted.first().title)

        val dedupFiltered = app.antigravity.remote.viewmodel.filterWindowsByProject(
            listOf(dupNewer, dupOlder, otherWin),
            app.antigravity.remote.viewmodel.PROJECT_FILTER_ALL
        )
        assertEquals(listOf("desk_dup_001", "desk_other_002"), dedupFiltered.map { it.windowId })
    }

    @Test
    fun v107EnrollTransientHttpRetryContract() {
        assertEquals(2, BridgeClient.ENROLL_TRANSIENT_MAX_RETRIES)
        assertEquals(1_200L, BridgeClient.ENROLL_TRANSIENT_RETRY_DELAY_MS)

        for (transientCode in listOf(502, 503, 504, 530)) {
            assertTrue(
                "Expected HTTP $transientCode to be classified as transient enrollment retry status",
                BridgeClient.isTransientEnrollHttpStatus(transientCode)
            )
        }
        for (nonTransientCode in listOf(200, 204, 400, 401, 403, 404, 409, 429, 500)) {
            assertFalse(
                "Expected HTTP $nonTransientCode NOT to be classified as transient enrollment retry status",
                BridgeClient.isTransientEnrollHttpStatus(nonTransientCode)
            )
        }
    }

    @Test
    fun v108RelayDiscoveryCrossLanguageVectorAndReplayGuards() {
        // Exact default public WSS relays contract (matching Bridge)
        assertEquals(
            listOf(
                "wss://nos.lol",
                "wss://relay.primal.net",
                "wss://nostr.mom",
                "wss://nostr.oxtr.dev",
                "wss://relay.snort.social",
                "wss://offchain.pub"
            ),
            TunnelDiscovery.DEFAULT_DISCOVERY_RELAYS
        )

        // Exact cross-language deterministic ARL Relay Discovery v1 vector from Bridge (#14)
        val ikmB64Url = "ABEiM0RVZneImaq7zN3u_xAhMkNUZXaHmKm6y9zt_g8"
        val ikmBytes = E2eeCrypto.fromHex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")
        assertEquals(ikmB64Url, E2eeCrypto.b64UrlEncode(ikmBytes))
        val serverIdPubSpkiB64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpezXEXex9F+05NnwV1KSl1j6aflbdr7ld5rh1k5gLKtmmT5uP0bmjofek3iGyxyZYj4RPEgPHW9OvWM6kw/Tgg=="
        val deviceId = "dev_0123456789abcdef"
        val keyId = "a1b2c3d4e5f60718"

        val devSlot = RelayDiscoveryClient.deriveDevSlot(ikmB64Url, serverIdPubSpkiB64, deviceId)
        assertNotNull(devSlot)
        assertEquals("arl-relay-v1|dev|dev_0123456789abcdef", devSlot!!.domain)
        assertEquals("9840076b47a1c0b0b9cbc1b58168259b33275c7e6ca7c8ef27e447cd39570b5a", devSlot.pubKeyHex)
        assertEquals("2272ab0ad204a999fbf9cd57a76cd87e", devSlot.dTagHex)
        assertEquals(
            "93964f3ed245054aca5cae4162ae37914954bdefc0c11439afc7298c997e9375",
            E2eeCrypto.toLowerHex(devSlot.aesKey)
        )

        val locSlot = RelayDiscoveryClient.deriveLocSlot(ikmB64Url, serverIdPubSpkiB64)
        assertNotNull(locSlot)
        assertEquals("arl-relay-v1|loc", locSlot!!.domain)
        assertEquals("9f388eb12115df1a0f369f2bdd6026f26d5301d57389cf88cc136cfb7cf0543a", locSlot.pubKeyHex)
        assertEquals("dac385555d151d60905f5502b8d3545e", locSlot.dTagHex)
        assertEquals(
            "608159f72a72c0e53865b8787fafc05b6605c6eae4c1d8ffc044cc253397216b",
            E2eeCrypto.toLowerHex(locSlot.aesKey)
        )

        val bootSlot = RelayDiscoveryClient.deriveBootSlot(ikmBytes, keyId)
        assertNotNull(bootSlot)
        assertEquals("arl-relay-v1|boot|a1b2c3d4e5f60718", bootSlot!!.domain)
        assertEquals("8ac844c94e66542b455595db6a427f4f81fe2def90643e41d1b409fb2c74a6e6", bootSlot.pubKeyHex)
        assertEquals("15df7b27f15a7cf5e2fb1b516edef44f", bootSlot.dTagHex)
        assertEquals(
            "45199b4b4243b08abf61d1d11e639ce920c6dc962fea9f5d64bace3332f29e2c",
            E2eeCrypto.toLowerHex(bootSlot.aesKey)
        )

        // NIP-33 REQ frame wire format
        assertEquals(
            """["REQ","r1",{"kinds":[30078],"authors":["${devSlot.pubKeyHex}"],"#d":["${devSlot.dTagHex}"],"limit":1}]""",
            RelayDiscoveryClient.buildReqFrame(devSlot)
        )

        // Decrypt & verify exact Bridge-signed NIP-33 event from #14
        val bridgeEventContent =
            "arl1:AQIDBAUGBwgJCgsM.hYe7Lh_rDIjLt__-H-L9tac9RQEsSYRfnjrwykgBpbjVSUjlgMxPomUsPPWPv1MGvLtnwXSlw4itujPfTTI_fyZC4reP8QIsPBWvZ67DVQ8V_ZatTdhCyLLc9xS92s68MI69T81bo1kZIB9nP13tlK2gwK6i2VypMaD65ucQ75-nCt_XQEYt-ERc9SjOKOqhElRxZw4pyENaX6oJioAegfzwEyG1H9TO3Ta5OdA6satuDn162e8T-Ob0iWqucS2Ri_1zPYm1jXTYX_IeWvpsEajaVVY1iADDlp7jn0BE0RQgMMjSefB8kb8rS6NS-k2ISfntM_DMCHmtAA"
        val wireEventFrame = """
            [
              "EVENT",
              "r1",
              {
                "id": "536e4c2645d601e929ee8d6afc71b8c15fae4fbe0ef1d5ba63ae131c1da5bc23",
                "pubkey": "${devSlot.pubKeyHex}",
                "created_at": 1775000000,
                "kind": 30078,
                "tags": [["d", "${devSlot.dTagHex}"]],
                "content": "$bridgeEventContent",
                "sig": "45200d4d42f6ef76d4050bb85ec0281a6c0e23b17cfafe909974768cf1e74c16c2c62c7bee15e2a93f997060c88dfc48457d5038b8d7c7eb5a4a906088c5ffd9"
              }
            ]
        """.trimIndent()

        val decoded = RelayDiscoveryClient.parseRelayEventMessage(wireEventFrame, devSlot)
        assertNotNull("Expected Bridge #14 relay event to decrypt and verify ECDSA signature", decoded)
        assertEquals("https://steady-owl-example.trycloudflare.com", decoded!!.remoteUrl)
        assertNull(decoded.lanUrl)
        assertNull(decoded.lanSpkiSha256)
        assertEquals(42L, decoded.seq)
        assertEquals(1_775_000_000_000L, decoded.ts)

        // Replay protection checks
        assertNull(
            "Older seq (42 < 43) MUST be rejected",
            RelayDiscoveryClient.parseRelayEventMessage(wireEventFrame, devSlot, lastSeenSeq = 43L)
        )
        assertNull(
            "Equal seq (42 == 42) with unchanged remoteUrl MUST be rejected",
            RelayDiscoveryClient.parseRelayEventMessage(
                wireEventFrame,
                devSlot,
                lastSeenSeq = 42L,
                currentRemoteUrl = "https://steady-owl-example.trycloudflare.com"
            )
        )
        assertNotNull(
            "Equal seq (42 == 42) after tunnel rotation (different remoteUrl) MUST be accepted",
            RelayDiscoveryClient.parseRelayEventMessage(
                wireEventFrame,
                devSlot,
                lastSeenSeq = 42L,
                currentRemoteUrl = "https://stale-tunnel-before-reboot.trycloudflare.com"
            )
        )
        assertNotNull(
            "Equal seq (42 == 42) when currentRemoteUrl is blank MUST be accepted",
            RelayDiscoveryClient.parseRelayEventMessage(
                wireEventFrame,
                devSlot,
                lastSeenSeq = 42L,
                currentRemoteUrl = ""
            )
        )

        // Fail-closed checks: wrong pubkey, wrong kind, tampered ciphertext, wrong slot key
        assertNull(RelayDiscoveryClient.parseRelayEventMessage(wireEventFrame.replace(devSlot.pubKeyHex, locSlot.pubKeyHex), devSlot))
        assertNull(RelayDiscoveryClient.parseRelayEventMessage(wireEventFrame.replace("\"kind\": 30078", "\"kind\": 1"), devSlot))
        assertNull(RelayDiscoveryClient.parseRelayEventMessage(wireEventFrame.replace("hYe7", "hYe8"), devSlot))
        assertNull(RelayDiscoveryClient.parseRelayEventMessage(wireEventFrame, locSlot))

        // Relay URL safety allowlist (RT-R1-08: loopback ws:// strictly test-only)
        assertTrue(RelayDiscoveryClient.isValidRelayWsUrl("wss://nos.lol"))
        assertFalse(RelayDiscoveryClient.isValidRelayWsUrl("ws://127.0.0.1:41234"))
        assertTrue(RelayDiscoveryClient.isValidRelayWsUrl("ws://127.0.0.1:41234", allowLoopbackWsForTest = true))
        assertFalse(RelayDiscoveryClient.isValidRelayWsUrl("ws://nos.lol"))
        assertFalse(RelayDiscoveryClient.isValidRelayWsUrl("https://nos.lol"))
        assertFalse(RelayDiscoveryClient.isValidRelayWsUrl("wss://user@nos.lol"))

        devSlot.zeroize()
        locSlot.zeroize()
        bootSlot.zeroize()
    }

    @Test
    fun v108ZeroGistLocatorPathFormWhitespaceNormalizationAndClipboardClassification() {
        val kLoc = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val serverIdPub =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpezXEXex9F+05NnwV1KSl1j6aflbdr7ld5rh1k5gLKtmmT5uP0bmjofek3iGyxyZYj4RPEgPHW9OvWM6kw/Tgg=="
        val encodedPub = java.net.URLEncoder.encode(serverIdPub, "UTF-8")
        val hintUrl = "https://fresh-owl.trycloudflare.com"
        val encodedHint = java.net.URLEncoder.encode(hintUrl, "UTF-8")

        // 1. Path-form arl-loc://0000.../<kLoc>?pub=...&u=... with Windows terminal line-wraps
        val wrappedPathLoc =
            "arl-loc://${TunnelDiscovery.SYNTHETIC_PLACEHOLDER_GIST_ID}/\r\n  $kLoc?pub=$encodedPub&u=$encodedHint"
        val parsedPath = DiscoveryBundleParser.parseLocatorUri(wrappedPathLoc)
        assertNotNull("Expected path-form arl-loc with 0000... placeholder and wraps to parse", parsedPath)
        assertFalse(parsedPath!!.hasRealGist)
        assertEquals("", parsedPath.discoveryUrl)
        assertEquals(kLoc, parsedPath.kLoc)
        assertEquals(serverIdPub, parsedPath.serverIdPub)
        assertEquals(hintUrl, parsedPath.remoteHint)

        // 2. Base64url-JSON arl-loc:// with embedded `u` hint & synthetic 0000... gistId
        val jsonLocPayload =
            """{"v":3,"gistId":"${TunnelDiscovery.SYNTHETIC_PLACEHOLDER_GIST_ID}","gistOwner":"","kLoc":"$kLoc","serverIdPub":"$serverIdPub","u":"$hintUrl"}"""
        val b64LocUri = "arl-loc://${E2eeCrypto.b64UrlEncode(jsonLocPayload.toByteArray(StandardCharsets.UTF_8))}"
        val parsedJsonLoc = DiscoveryBundleParser.parseLocatorUri(b64LocUri)
        assertEquals(parsedPath, parsedJsonLoc)

        // 3. Setup URI ag2:// with synthetic 0000... gistId & terminal line wrap
        val wrappedSetupUri = "ag2://${TunnelDiscovery.SYNTHETIC_PLACEHOLDER_GIST_ID}/\r\n$kLoc?u=$encodedHint"
        val parsedSetup = SetupUriV2Parser.parse(wrappedSetupUri, isRussian = false).getOrNull()
        assertNotNull("Expected wrapped zero-gist ag2:// to parse cleanly", parsedSetup)
        assertFalse(parsedSetup!!.hasRealGist)
        assertEquals("", parsedSetup.discoveryUrl)
        assertEquals(hintUrl, parsedSetup.remoteHint)
        parsedSetup.zeroize()

        // 4. Corrupted key classification vs unrelated user clipboard text (ONB-03 / ONB-05)
        assertEquals(
            ClipboardPayloadKind.InvalidKey(isSetupUri = true),
            DiscoveryBundleParser.classifyClipboardPayload("ag2://truncated-corrupted-key")
        )
        assertEquals(
            ClipboardPayloadKind.InvalidKey(isSetupUri = false),
            DiscoveryBundleParser.classifyClipboardPayload("arl-loc://!!!broken!!!")
        )
        assertEquals(
            ClipboardPayloadKind.Unknown,
            DiscoveryBundleParser.classifyClipboardPayload("unrelated user note kept intact")
        )

        // 5. Localized English parser error
        val enErr = SetupUriV2Parser.parse("ag2://bad", isRussian = false).exceptionOrNull()?.message.orEmpty()
        assertTrue("Expected English SetupUriV2Parser error, got: $enErr", enErr.contains("Invalid", ignoreCase = true) || enErr.contains("format", ignoreCase = true))
    }

    @Test
    fun v108StabilizationCellularSkipDedupPerWindowDraftsMarkdownAndI18n() {
        // 1. NET-03: Pure cellular (hasWifiTransport=false) skips non-loopback LAN candidate
        val remoteUrl = "https://demo-vector.trycloudflare.com"
        val lanUrl = "https://192.168.1.42:3219"
        val wifiCandidates = BridgeClient.buildHappyEyeballsCandidates(
            lanUrl = lanUrl,
            remoteUrl = remoteUrl,
            hasLanPin = true,
            isV2 = true,
            preferRemote = false,
            isSystemVpnActive = false,
            udpHitRttMs = null,
            hasWifiTransport = true
        )
        assertTrue(wifiCandidates.any { !it.isRemote })

        val cellularCandidates = BridgeClient.buildHappyEyeballsCandidates(
            lanUrl = lanUrl,
            remoteUrl = remoteUrl,
            hasLanPin = true,
            isV2 = true,
            preferRemote = false,
            isSystemVpnActive = false,
            udpHitRttMs = null,
            hasWifiTransport = false
        )
        assertFalse("Pure cellular MUST skip non-loopback LAN candidate", cellularCandidates.any { !it.isRemote })
        assertEquals(listOf(remoteUrl), cellularCandidates.map { it.baseUrl })

        val loopbackOnCellular = BridgeClient.buildHappyEyeballsCandidates(
            lanUrl = "http://127.0.0.1:3219",
            remoteUrl = remoteUrl,
            hasLanPin = false,
            isV2 = true,
            preferRemote = false,
            isSystemVpnActive = false,
            udpHitRttMs = null,
            hasWifiTransport = false
        )
        assertTrue("Loopback 127.0.0.1 remains allowed for ADB reverse / local tests", loopbackOnCellular.any { !it.isRemote })

        // 2. ONB-04 & CHAT-05: Friendly localized errors strip raw socket IPs
        val rawSocketErr = RuntimeException("Failed to connect to /192.168.1.42:3219")
        val friendlyEn = BridgeClient.formatFriendlyEnrollError(rawSocketErr, isRussian = false).message.orEmpty()
        assertFalse("Friendly error must never leak raw IP: $friendlyEn", friendlyEn.contains("192.168.1.42"))
        assertTrue(friendlyEn.contains("PC", ignoreCase = true) || friendlyEn.contains("reach", ignoreCase = true))
        val friendlyRu = BridgeClient.formatFriendlyEnrollError(rawSocketErr, isRussian = true).message.orEmpty()
        assertFalse(friendlyRu.contains("192.168.1.42"))
        assertTrue(BridgeClient.mapArtifactHttpError(404, isRussian = false).contains("not found", ignoreCase = true))
        val enSlash = filterSlashCommands("/sw", CapabilitiesDto(), isRussian = false)
        assertTrue(enSlash.any { it.command == "/swarm" && it.title == "Agent swarm" })

        // 3. NET-02: ForegroundServiceCoordinator.isRunning() lifecycle
        val coord = app.antigravity.remote.service.ForegroundServiceCoordinator()
        assertFalse(coord.isRunning())
        assertTrue(coord.onRequestStart())
        assertFalse(coord.onServiceStartCommand(isExplicitStopAction = false))
        assertTrue(coord.isRunning())
        coord.onServiceDestroyed()
        assertFalse(coord.isRunning())

        // 4. CHAT-01: Duplicate messageId & permId deduplication keeping freshest message
        val dedupMsgs = deduplicateMessagesKeepingLatest(
            listOf(
                ChatMessageDto("m1", "agent", "old draft"),
                ChatMessageDto("m2", "user", "hi"),
                ChatMessageDto("m1", "agent", "final answer")
            )
        )
        assertEquals(2, dedupMsgs.size)
        assertEquals("final answer", dedupMsgs.first { it.messageId == "m1" }.text)
        val dedupPerms = deduplicatePermissions(
            listOf(
                PermissionRequestDto(permId = "p1", windowId = "w1", title = "Run A"),
                PermissionRequestDto(permId = "p1", windowId = "w1", title = "Run A dup"),
                PermissionRequestDto(permId = "p2", windowId = "w1", title = "Run B")
            )
        )
        assertEquals(listOf("p1", "p2"), dedupPerms.map { it.permId })
        assertEquals(10, MAX_HELD_PROMPTS_PER_WINDOW)

        // 5. CHAT-04: Per-window draft & staged attachments isolation
        val dummyImg = CompressedImage(
            bytes = byteArrayOf(1, 2, 3),
            width = 10,
            height = 10,
            displayName = "shot.jpg",
            sizeBytes = 3
        )
        val w1 = WindowSummaryDto(windowId = "w1", title = "One")
        val w2 = WindowSummaryDto(windowId = "w2", title = "Two")
        val uiStateW1 = MainUiState(
            windows = listOf(w1, w2),
            activeWindowId = "w1",
            draftsByWindow = mapOf("w1" to "Draft for W1"),
            stagedAttachmentsByWindow = mapOf("w1" to listOf(dummyImg)),
            stagedAttachments = listOf(dummyImg)
        )
        assertEquals("Draft for W1", uiStateW1.activeDraft)
        assertEquals(1, uiStateW1.activeStagedAttachments.size)
        val uiStateW2 = uiStateW1.copy(activeWindowId = "w2")
        assertEquals("", uiStateW2.activeDraft)
        assertTrue(uiStateW2.activeStagedAttachments.isEmpty())

        // 6. CHAT-06: Tilde ~~~ code fences & ##### / ###### headings
        val mdV108 = """
            ##### Level Five
            ###### Level Six
            ~~~kotlin
            val backticks = "```kept inside tilde fence```"
            ~~~
        """.trimIndent()
        val blocks = parseMarkdownBlocks(mdV108)
        assertEquals(3, blocks.size)
        assertEquals(MarkdownBlock.Heading(5, "Level Five"), blocks[0])
        assertEquals(MarkdownBlock.Heading(6, "Level Six"), blocks[1])
        val codeBlock = blocks[2] as MarkdownBlock.CodeBlock
        assertEquals("kotlin", codeBlock.lang)
        assertTrue(codeBlock.code.contains("```kept inside tilde fence```"))
    }

    @Test
    fun v108RedTeamRound1RemediationGuards() {
        // 1. RT-R1-03: Strict isSafeRelayRemoteUrl (blocks cleartext loopback, private/metadata IPs, non-443 ports)
        assertTrue(SecuritySanitizer.isSafeRelayRemoteUrl("https://steady-owl-example.trycloudflare.com"))
        assertTrue(SecuritySanitizer.isSafeRelayRemoteUrl("https://steady-owl-example.trycloudflare.com:443"))
        assertTrue(
            SecuritySanitizer.isSafeRelayRemoteUrl(
                "https://bridge.my-domain.example",
                pinnedCustomHost = "bridge.my-domain.example"
            )
        )
        assertFalse(
            "Pinned custom host must NOT fall back to *.trycloudflare.com",
            SecuritySanitizer.isSafeRelayRemoteUrl(
                "https://steady-owl-example.trycloudflare.com",
                pinnedCustomHost = "bridge.my-domain.example"
            )
        )
        val blockedRemoteUrls = listOf(
            "http://127.0.0.1:8787",
            "http://localhost:8787",
            "http://steady-owl-example.trycloudflare.com",
            "https://127.0.0.1",
            "https://127.0.0.1:8443",
            "https://localhost",
            "https://bridge.local",
            "https://bridge.internal",
            "https://192.168.1.1",
            "https://10.0.0.1:443",
            "https://169.254.169.254",
            "https://[::1]",
            "https://0x7f000001",
            "https://0177.0.0.1",
            "https://2130706433",
            "https://evil.example.com",
            "https://steady-owl-example.trycloudflare.com:8443",
            "https://user@steady-owl-example.trycloudflare.com",
            "https://steady-owl-example.trycloudflare.com/api",
            "https://steady-owl-example.trycloudflare.com?x=1"
        )
        for (badUrl in blockedRemoteUrls) {
            assertFalse("Expected isSafeRelayRemoteUrl to reject '$badUrl'", SecuritySanitizer.isSafeRelayRemoteUrl(badUrl))
        }
        assertTrue(SecuritySanitizer.isSafeRelayRemoteUrl("http://127.0.0.1:8787", allowLoopbackHttpForTest = true))
        assertFalse(SecuritySanitizer.isSafeRelayRemoteUrl("http://192.168.1.50:8787", allowLoopbackHttpForTest = true))

        // RT-R1-03: Unauthenticated ?u= hints on arl-loc:// MUST obey strict isSafeDiscoveryRemoteUrl
        val kLoc = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val serverIdPub =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpezXEXex9F+05NnwV1KSl1j6aflbdr7ld5rh1k5gLKtmmT5uP0bmjofek3iGyxyZYj4RPEgPHW9OvWM6kw/Tgg=="
        val baseLocJson =
            """{"v":3,"gistId":"${TunnelDiscovery.SYNTHETIC_PLACEHOLDER_GIST_ID}","gistOwner":"","kLoc":"$kLoc","serverIdPub":"$serverIdPub"}"""
        val baseLocUri = "arl-loc://${E2eeCrypto.b64UrlEncode(baseLocJson.toByteArray(StandardCharsets.UTF_8))}"
        for (hostileHint in listOf("http://127.0.0.1:8787", "https://169.254.169.254", "https://evil.example.com", "https://steady-owl.trycloudflare.com:8443")) {
            val encoded = java.net.URLEncoder.encode(hostileHint, "UTF-8")
            val parsed = DiscoveryBundleParser.parseLocatorUri("$baseLocUri?u=$encoded")
            assertNotNull(parsed)
            assertNull("Hostile ?u=$hostileHint MUST be stripped to null", parsed!!.remoteHint)
        }
        val goodEncoded = java.net.URLEncoder.encode("https://steady-owl.trycloudflare.com", "UTF-8")
        assertEquals(
            "https://steady-owl.trycloudflare.com",
            DiscoveryBundleParser.parseLocatorUri("$baseLocUri?u=$goodEncoded")!!.remoteHint
        )

        // RT-R1-03: Frame cap & max raw frame size constants
        assertEquals(16, RelayDiscoveryClient.MAX_RX_FRAMES_PER_SOCKET)
        assertEquals(16_384, RelayDiscoveryClient.MAX_RAW_WS_FRAME_CHARS)

        // 2. RT-R1-07: Strict LAN origin validator + missing/string kind rejection + forced loc LAN strip
        for (goodLan in listOf("https://192.168.1.50:3219", "https://10.0.0.5:8443", "https://172.16.0.1:9443", "https://172.31.255.1:443", "https://127.0.0.1:3219")) {
            assertTrue("Expected isSafeLanOriginUrl to accept '$goodLan'", SecuritySanitizer.isSafeLanOriginUrl(goodLan))
        }
        for (badLan in listOf(
            "javascript:alert(1)",
            "http://192.168.1.50:3219",
            "https://192.168.1.50",
            "https://192.168.1.50:3219/evil",
            "https://192.168.1.50:3219?x=1",
            "https://user@192.168.1.50:3219",
            "https://169.254.169.254:443",
            "https://172.15.0.1:3219",
            "https://172.32.0.1:3219",
            "https://8.8.8.8:443",
            "https://evil.example.com:443",
            "https://010.0.0.1:3219"
        )) {
            assertFalse("Expected isSafeLanOriginUrl to reject '$badLan'", SecuritySanitizer.isSafeLanOriginUrl(badLan))
        }

        // Synthesize signed relay events with a fresh EC P-256 server keypair to verify RT-R1-07 live
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val serverKp = kpg.generateKeyPair()
        val serverSpkiB64 = Base64.getEncoder().encodeToString(serverKp.public.encoded)
        val devSlot = RelayDiscoveryClient.deriveDevSlot(kLoc, serverSpkiB64, "dev_rt_test_01")!!
        val locSlot = RelayDiscoveryClient.deriveLocSlot(kLoc, serverSpkiB64)!!

        fun buildSignedEventFrame(
            slot: RelayDiscoveryClient.RelaySlotSpec,
            remoteUrl: String,
            lanUrl: String?,
            lanPin: String?,
            kindFieldJson: String = "\"kind\":30078,",
            createdAtFieldJson: String = "\"created_at\":1775000000,"
        ): String {
            val seq = 7L
            val ts = 1_775_000_000_000L
            val canonical = RelayDiscoveryClient.buildCanonicalSigInput(slot.domain, seq, ts, remoteUrl, lanUrl, lanPin)
            val signer = java.security.Signature.getInstance("SHA256withECDSA")
            signer.initSign(serverKp.private)
            signer.update(E2eeCrypto.utf8(canonical))
            val sigB64Url = E2eeCrypto.b64UrlEncode(signer.sign())
            val lanJson = lanUrl?.let { "\"$it\"" } ?: "null"
            val pinJson = lanPin?.let { "\"$it\"" } ?: "null"
            val innerJson = """{"v":1,"seq":$seq,"ts":$ts,"remoteUrl":"$remoteUrl","lanUrl":$lanJson,"lanSpkiSha256":$pinJson,"sig":"$sigB64Url"}"""
            val iv = ByteArray(12) { (it + 1).toByte() }
            val aad = E2eeCrypto.utf8("arl-relay-gcm-v1|${slot.pubKeyHex}|${slot.dTagHex}")
            val ct = E2eeCrypto.aesGcmEncrypt(slot.aesKey, iv, E2eeCrypto.utf8(innerJson), aad)
            val content = "arl1:${E2eeCrypto.b64UrlEncode(iv)}.${E2eeCrypto.b64UrlEncode(ct)}"
            return """["EVENT","r1",{${kindFieldJson}${createdAtFieldJson}"pubkey":"${slot.pubKeyHex}","content":"$content"}]"""
        }

        val fixedNowSec = 1_775_000_000L
        val validPin = "sha256/${"a".repeat(43)}="
        // Missing kind & string kind MUST be rejected
        assertNull(
            "Missing kind field MUST be rejected",
            RelayDiscoveryClient.parseRelayEventMessage(
                buildSignedEventFrame(devSlot, "https://steady-owl.trycloudflare.com", null, null, kindFieldJson = ""),
                devSlot,
                nowSec = fixedNowSec
            )
        )
        assertNull(
            "String kind field MUST be rejected",
            RelayDiscoveryClient.parseRelayEventMessage(
                buildSignedEventFrame(devSlot, "https://steady-owl.trycloudflare.com", null, null, kindFieldJson = "\"kind\":\"30078\","),
                devSlot,
                nowSec = fixedNowSec
            )
        )
        // QA-F3: Missing created_at MUST be rejected
        assertNull(
            "Missing created_at field MUST be rejected (QA-F3)",
            RelayDiscoveryClient.parseRelayEventMessage(
                buildSignedEventFrame(devSlot, "https://steady-owl.trycloudflare.com", null, null, createdAtFieldJson = ""),
                devSlot,
                nowSec = fixedNowSec
            )
        )
        // Oversized raw WS frame MUST be rejected
        assertNull(RelayDiscoveryClient.parseRelayEventMessage("x".repeat(RelayDiscoveryClient.MAX_RAW_WS_FRAME_CHARS + 1), devSlot, nowSec = fixedNowSec))

        // Hostile lanUrl (`javascript:alert(1)`) MUST be stripped to null on dev slot
        val devWithJsLan = RelayDiscoveryClient.parseRelayEventMessage(
            buildSignedEventFrame(devSlot, "https://steady-owl.trycloudflare.com", "javascript:alert(1)", validPin),
            devSlot,
            nowSec = fixedNowSec
        )
        assertNotNull(devWithJsLan)
        assertNull(devWithJsLan!!.lanUrl)
        assertNull(devWithJsLan.lanSpkiSha256)

        // Valid RFC1918 HTTPS lanUrl preserved on dev slot
        val devWithGoodLan = RelayDiscoveryClient.parseRelayEventMessage(
            buildSignedEventFrame(devSlot, "https://steady-owl.trycloudflare.com", "https://192.168.1.50:3219", validPin),
            devSlot,
            nowSec = fixedNowSec
        )
        assertNotNull(devWithGoodLan)
        assertEquals("https://192.168.1.50:3219", devWithGoodLan!!.lanUrl)
        assertEquals(SecuritySanitizer.normalizeSpkiPin(validPin), devWithGoodLan.lanSpkiSha256)

        // loc slot MUST unconditionally strip lanUrl & lanSpkiSha256 even if stripLanHints=false!
        val locWithLan = RelayDiscoveryClient.parseRelayEventMessage(
            buildSignedEventFrame(locSlot, "https://steady-owl.trycloudflare.com", "https://192.168.1.50:3219", validPin),
            locSlot,
            stripLanHints = false,
            nowSec = fixedNowSec
        )
        assertNotNull(locWithLan)
        assertNull("loc slot MUST force lanUrl=null (RT-V3-01 / RT-R1-07)", locWithLan!!.lanUrl)
        assertNull("loc slot MUST force lanSpkiSha256=null", locWithLan.lanSpkiSha256)

        // 3. RT-R1-08: Strict relay WebSocket URL allowlist
        for (defaultRelay in TunnelDiscovery.DEFAULT_DISCOVERY_RELAYS) {
            assertTrue("Default relay '$defaultRelay' must pass isValidRelayWsUrl", RelayDiscoveryClient.isValidRelayWsUrl(defaultRelay))
        }
        assertTrue(RelayDiscoveryClient.isValidRelayWsUrl("wss://nos.lol:443"))
        assertTrue(RelayDiscoveryClient.isValidRelayWsUrl("wss://xn--bcher-kva.example"))
        val blockedRelays = listOf(
            "ws://127.0.0.1:41234",
            "ws://localhost:41234",
            "ws://nos.lol",
            "wss://127.0.0.1",
            "wss://127.0.0.1:443",
            "wss://169.254.169.254/latest/meta-data",
            "wss://192.168.1.1",
            "wss://10.0.0.1:443",
            "wss://[::1]:443",
            "wss://localhost",
            "wss://relay.local",
            "wss://relay.internal",
            "wss://nos.lol:8443",
            "wss://user@nos.lol",
            "https://nos.lol"
        )
        for (badRelay in blockedRelays) {
            assertFalse("Expected isValidRelayWsUrl to reject '$badRelay'", RelayDiscoveryClient.isValidRelayWsUrl(badRelay))
        }
        assertTrue(RelayDiscoveryClient.isValidRelayWsUrl("ws://127.0.0.1:41234", allowLoopbackWsForTest = true))
        assertFalse(RelayDiscoveryClient.isValidRelayWsUrl("ws://192.168.1.1:41234", allowLoopbackWsForTest = true))

        devSlot.zeroize()
        locSlot.zeroize()
    }

    @Test
    fun v109ServerErrorExtractionAndFutureRelayTimestampRejection() {
        // 1. BridgeClient.extractServerErrorMessage parses localized human-readable JSON error fields
        val policyErrJson =
            """{"code":"REMOTE_POLICY_LOCKED","message":"Press [T] in Start-Remote-Lite.cmd","messageRu":"Нажмите [T] в Start-Remote-Lite.cmd"}"""
        assertEquals(
            "Нажмите [T] в Start-Remote-Lite.cmd",
            BridgeClient.extractServerErrorMessage(policyErrJson, isRussian = true)
        )
        assertEquals(
            "Press [T] in Start-Remote-Lite.cmd",
            BridgeClient.extractServerErrorMessage(policyErrJson, isRussian = false)
        )
        assertEquals(
            "Only English message",
            BridgeClient.extractServerErrorMessage("""{"code":"WINDOW_CREATE_FAILED","message":"Only English message"}""", isRussian = true)
        )
        assertEquals(
            "Fallback error field",
            BridgeClient.extractServerErrorMessage("""{"error":"Fallback\n  error\tfield"}""", isRussian = false)
        )
        assertNull(BridgeClient.extractServerErrorMessage("<html>502 Bad Gateway</html>", isRussian = true))
        assertNull(BridgeClient.extractServerErrorMessage("   ", isRussian = false))

        // 2. Opus L1: RelayDiscoveryClient rejects events stamped far in the future (> +600s)
        val kLoc = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val serverKp = kpg.generateKeyPair()
        val serverSpkiB64 = Base64.getEncoder().encodeToString(serverKp.public.encoded)
        val devSlot = RelayDiscoveryClient.deriveDevSlot(kLoc, serverSpkiB64, "dev_v109_skew")!!

        val fixedNowSec = 1_800_000_000L

        fun buildFrame(createdAtJson: String, innerTsMs: Long): String {
            val seq = 12L
            val remoteUrl = "https://steady-owl.trycloudflare.com"
            val canonical = RelayDiscoveryClient.buildCanonicalSigInput(devSlot.domain, seq, innerTsMs, remoteUrl, null, null)
            val signer = java.security.Signature.getInstance("SHA256withECDSA")
            signer.initSign(serverKp.private)
            signer.update(E2eeCrypto.utf8(canonical))
            val sigB64Url = E2eeCrypto.b64UrlEncode(signer.sign())
            val innerJson = """{"v":1,"seq":$seq,"ts":$innerTsMs,"remoteUrl":"$remoteUrl","lanUrl":null,"lanSpkiSha256":null,"sig":"$sigB64Url"}"""
            val iv = ByteArray(12) { (it + 3).toByte() }
            val aad = E2eeCrypto.utf8("arl-relay-gcm-v1|${devSlot.pubKeyHex}|${devSlot.dTagHex}")
            val ct = E2eeCrypto.aesGcmEncrypt(devSlot.aesKey, iv, E2eeCrypto.utf8(innerJson), aad)
            val content = "arl1:${E2eeCrypto.b64UrlEncode(iv)}.${E2eeCrypto.b64UrlEncode(ct)}"
            return """["EVENT","r1",{"kind":30078,"created_at":$createdAtJson,"pubkey":"${devSlot.pubKeyHex}","content":"$content"}]"""
        }

        // Normal clock skew (+300s) MUST pass
        assertNotNull(
            RelayDiscoveryClient.parseRelayEventMessage(
                buildFrame("${fixedNowSec + 300L}", (fixedNowSec + 300L) * 1000L),
                devSlot,
                nowSec = fixedNowSec
            )
        )
        // Far-future created_at (+601s and +1 year) MUST be rejected
        assertNull(
            RelayDiscoveryClient.parseRelayEventMessage(
                buildFrame("${fixedNowSec + RelayDiscoveryClient.MAX_FUTURE_CREATED_AT_SKEW_SEC + 1L}", fixedNowSec * 1000L),
                devSlot,
                nowSec = fixedNowSec
            )
        )
        assertNull(
            RelayDiscoveryClient.parseRelayEventMessage(
                buildFrame("${fixedNowSec + 31_536_000L}", fixedNowSec * 1000L),
                devSlot,
                nowSec = fixedNowSec
            )
        )
        // Malformed string/zero created_at MUST be rejected
        assertNull(
            RelayDiscoveryClient.parseRelayEventMessage(
                buildFrame("\"$fixedNowSec\"", fixedNowSec * 1000L),
                devSlot,
                nowSec = fixedNowSec
            )
        )
        assertNull(
            RelayDiscoveryClient.parseRelayEventMessage(
                buildFrame("0", fixedNowSec * 1000L),
                devSlot,
                nowSec = fixedNowSec
            )
        )
        // Far-future inner.ts MUST also be rejected
        assertNull(
            RelayDiscoveryClient.parseRelayEventMessage(
                buildFrame("$fixedNowSec", (fixedNowSec + RelayDiscoveryClient.MAX_FUTURE_CREATED_AT_SKEW_SEC + 60L) * 1000L),
                devSlot,
                nowSec = fixedNowSec
            )
        )

        devSlot.zeroize()
    }

    @Test
    fun v1010PromptRevertAndLocalizedErrorTests() {
        // 1. QA-F2: ErrorPayloadDto deserializes messageRu and stays backward-compatible with legacy JSON
        val localizedErr = WireJson.decodeFromString(
            ErrorPayloadDto.serializer(),
            """{"code":"REMOTE_POLICY_LOCKED","message":"Locked on PC","messageRu":"Заблокировано на ПК","windowId":"win_abc"}"""
        )
        assertEquals("REMOTE_POLICY_LOCKED", localizedErr.code)
        assertEquals("Locked on PC", localizedErr.message)
        assertEquals("Заблокировано на ПК", localizedErr.messageRu)
        assertEquals("win_abc", localizedErr.windowId)

        val legacyErr = WireJson.decodeFromString(
            ErrorPayloadDto.serializer(),
            """{"code":"PROMPT_FAILED","message":"Legacy error"}"""
        )
        assertEquals("PROMPT_FAILED", legacyErr.code)
        assertEquals("Legacy error", legacyErr.message)
        assertNull(legacyErr.messageRu)

        // 2. WindowSummaryDto & ChatMessageDto additive revert fields + legacy JSON defaults
        val legacyWin = WireJson.decodeFromString(
            WindowSummaryDto.serializer(),
            """{"windowId":"win_1","title":"Old chat"}"""
        )
        assertFalse(legacyWin.canRevertPrompt)

        val revertWin = WireJson.decodeFromString(
            WindowSummaryDto.serializer(),
            """{"windowId":"win_2","title":"Live chat","canRevertPrompt":true}"""
        )
        assertTrue(revertWin.canRevertPrompt)

        val legacyMsg = WireJson.decodeFromString(
            ChatMessageDto.serializer(),
            """{"messageId":"m_1","role":"user","text":"hello"}"""
        )
        assertNull(legacyMsg.lsStepIndex)
        assertNull(legacyMsg.revertDisabledReason)

        val stepMsg = WireJson.decodeFromString(
            ChatMessageDto.serializer(),
            """{"messageId":"m_2","role":"user","text":"fix bug","lsStepIndex":4,"revertDisabledReason":"Cleared to save space"}"""
        )
        assertEquals(4, stepMsg.lsStepIndex)
        assertEquals("Cleared to save space", stepMsg.revertDisabledReason)

        // 3. Prompt Revert REST & WS DTO round-trip serialization / deserialization
        val previewReqJson = WireJson.encodeToString(
            RevertPreviewRequestDto.serializer(),
            RevertPreviewRequestDto(messageId = "msg_42")
        )
        assertEquals("msg_42", WireJson.decodeFromString(RevertPreviewRequestDto.serializer(), previewReqJson).messageId)

        val previewResp = WireJson.decodeFromString(
            RevertPreviewResponseDto.serializer(),
            """
            {
              "files": [
                {
                  "basename": "server.ts",
                  "relativePath": "bridge/src/server.ts",
                  "action": "modify",
                  "addedLines": 12,
                  "removedLines": 3,
                  "unifiedDiffPreview": "@@ -1,3 +1,4 @@\n+const ok = true;"
                },
                {
                  "basename": "new.txt",
                  "relativePath": "new.txt",
                  "action": "delete"
                }
              ],
              "filesTruncated": true
            }
            """.trimIndent()
        )
        assertEquals(2, previewResp.files.size)
        assertEquals("server.ts", previewResp.files[0].basename)
        assertEquals(12, previewResp.files[0].addedLines)
        assertEquals(3, previewResp.files[0].removedLines)
        assertEquals(
            RevertFilePreviewDto(basename = "new.txt", relativePath = "new.txt", action = "delete"),
            previewResp.files[1]
        )
        assertTrue(previewResp.filesTruncated)
        assertNull(previewResp.error)
        assertNull(previewResp.errorRu)

        // Opus W-G: RevertPreviewResponseDto deserializes localized errorRu cleanly
        val maskedPreviewResp = WireJson.decodeFromString(
            RevertPreviewResponseDto.serializer(),
            """{"files":[{"basename":"[protected file]","relativePath":"[protected file]","action":"modify"}],"filesTruncated":false,"error":"Protected path","errorRu":"Защищённая папка"}"""
        )
        assertEquals("Protected path", maskedPreviewResp.error)
        assertEquals("Защищённая папка", maskedPreviewResp.errorRu)

        val emptyPreviewResp = WireJson.decodeFromString(RevertPreviewResponseDto.serializer(), "{}")
        assertTrue(emptyPreviewResp.files.isEmpty())
        assertFalse(emptyPreviewResp.filesTruncated)

        val execReqJson = WireJson.encodeToString(
            RevertExecuteRequestDto.serializer(),
            RevertExecuteRequestDto(messageId = "msg_42", conversationOnly = true)
        )
        val execReqDecoded = WireJson.decodeFromString(RevertExecuteRequestDto.serializer(), execReqJson)
        assertEquals("msg_42", execReqDecoded.messageId)
        assertTrue(execReqDecoded.conversationOnly)

        val execResp = WireJson.decodeFromString(
            RevertExecuteResponseDto.serializer(),
            """{"ok":true,"revertedFromMessageId":"msg_42","restoredPromptText":"fix bug","conversationOnly":false,"revertedFilesCount":2}"""
        )
        assertTrue(execResp.ok)
        assertEquals("msg_42", execResp.revertedFromMessageId)
        assertEquals("fix bug", execResp.restoredPromptText)
        assertFalse(execResp.conversationOnly)
        assertEquals(2, execResp.revertedFilesCount)

        val revertedWs = WireJson.decodeFromString(
            ChatRevertedPayloadDto.serializer(),
            """{"windowId":"win_2","revertedFromMessageId":"msg_42","restoredPromptText":"fix bug","conversationOnly":false,"revertedFilesCount":2}"""
        )
        assertEquals("win_2", revertedWs.windowId)
        assertEquals("msg_42", revertedWs.revertedFromMessageId)
        assertEquals("fix bug", revertedWs.restoredPromptText)
        assertEquals(2, revertedWs.revertedFilesCount)

        // 4. A1 regression: hasSnapshotContentChanged detects lsStepIndex & revertDisabledReason back-fills
        val baseUserMsg = ChatMessageDto(
            messageId = "u_100",
            role = "user",
            text = "Run tests",
            createdAt = 1_775_000_000_000L,
            updatedAt = 1_775_000_000_000L,
            lsStepIndex = null,
            revertDisabledReason = null
        )
        val withStepIndex = baseUserMsg.copy(lsStepIndex = 4)
        assertTrue(
            "A1: hasSnapshotContentChanged MUST return true when lsStepIndex back-fills from null -> 4",
            hasSnapshotContentChanged(listOf(baseUserMsg), listOf(withStepIndex))
        )
        val withDisabledReason = withStepIndex.copy(revertDisabledReason = "Step cleared")
        assertTrue(
            "A1: hasSnapshotContentChanged MUST return true when revertDisabledReason changes",
            hasSnapshotContentChanged(listOf(withStepIndex), listOf(withDisabledReason))
        )
        assertFalse(
            "Unchanged message list MUST return false",
            hasSnapshotContentChanged(listOf(withStepIndex), listOf(withStepIndex.copy()))
        )

        // 5. A1 regression: reconcileIncomingChatMessage back-fills lsStepIndex & preserves it across null re-deliveries
        val backfilled = reconcileIncomingChatMessage(
            currentList = listOf(baseUserMsg),
            incoming = withStepIndex,
            nowMs = 1_775_000_005_000L
        )
        assertEquals(1, backfilled.size)
        assertEquals(4, backfilled[0].lsStepIndex)

        val redeliveredWithoutStep = reconcileIncomingChatMessage(
            currentList = backfilled,
            incoming = baseUserMsg.copy(updatedAt = 1_775_000_010_000L),
            nowMs = 1_775_000_010_000L
        )
        assertEquals(1, redeliveredWithoutStep.size)
        assertEquals(
            "reconcileIncomingChatMessage MUST preserve known lsStepIndex when incoming omits it",
            4,
            redeliveredWithoutStep[0].lsStepIndex
        )
    }
}
