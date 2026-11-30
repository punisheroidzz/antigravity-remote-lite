package app.antigravity.remote.network

import android.net.Network
import app.antigravity.remote.data.BridgeConnectionConfig
import app.antigravity.remote.data.WireJson
import app.antigravity.remote.security.E2eeCrypto
import app.antigravity.remote.security.SecuritySanitizer
import kotlinx.serialization.Serializable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.net.URI
import java.nio.charset.StandardCharsets
import kotlin.math.abs

@Serializable
internal data class LanProbeRequestDto(
    val v: Int = 1,
    val op: String = "probe",
    val d: String,
    val n: String,
    val ts: Long,
    val mac: String,
    val p: String = ""
)

@Serializable
internal data class LanPongResponseDto(
    val v: Int = 0,
    val op: String = "",
    val n: String = "",
    val ip: String = "",
    val port: Int = 0,
    val spki: String = "",
    val ts: Long = 0L,
    val sig: String = ""
)

data class LanRendezvousHit(
    val lanUrl: String,
    val lanSpkiSha256: String,
    val rttMs: Long
)

/**
 * RustDesk-inspired zero-amplification UDP LAN Rendezvous client (`arl-lan-v1`, #59).
 * - Sends a 320..512 byte padded HMAC-authenticated UDP probe on port 41927.
 * - Verifies ECDSA P-256 `serverIdPub` signature, echoed nonce, RFC1918 IP match against UDP source,
 *   SPKI pin format, and bounded timestamp before trusting any LAN endpoint.
 */
object LanRendezvous {

    const val UDP_PORT = 41927
    const val MIN_PROBE_BYTES = 320
    const val MAX_PROBE_BYTES = 512
    const val DEFAULT_TIMEOUT_MS = 350L
    private const val MAX_PONG_SKEW_MS = 180_000L

    internal fun buildProbePacketBytes(
        deviceId: String,
        deviceDiscKeyBytes: ByteArray,
        nonceB64Url: String,
        tsMs: Long
    ): ByteArray {
        val cleanDev = deviceId.trim()
        val kLanProbe = E2eeCrypto.deriveLanProbeKey(deviceDiscKeyBytes, cleanDev)
        try {
            val mac = E2eeCrypto.computeLanProbeMac(kLanProbe, cleanDev, nonceB64Url, tsMs)
            val baseJson = WireJson.encodeToString(
                LanProbeRequestDto.serializer(),
                LanProbeRequestDto(
                    v = 1,
                    op = "probe",
                    d = cleanDev,
                    n = nonceB64Url,
                    ts = tsMs,
                    mac = mac,
                    p = ""
                )
            )
            val baseLen = baseJson.toByteArray(StandardCharsets.UTF_8).size
            val padNeeded = (MIN_PROBE_BYTES - baseLen).coerceAtLeast(0)
            val paddedJson = if (padNeeded > 0) {
                WireJson.encodeToString(
                    LanProbeRequestDto.serializer(),
                    LanProbeRequestDto(
                        v = 1,
                        op = "probe",
                        d = cleanDev,
                        n = nonceB64Url,
                        ts = tsMs,
                        mac = mac,
                        p = "0".repeat(padNeeded)
                    )
                )
            } else {
                baseJson
            }
            val bytes = paddedJson.toByteArray(StandardCharsets.UTF_8)
            require(bytes.size in MIN_PROBE_BYTES..MAX_PROBE_BYTES) {
                "Probe packet size ${bytes.size} out of bounds [$MIN_PROBE_BYTES, $MAX_PROBE_BYTES]"
            }
            return bytes
        } finally {
            kLanProbe.fill(0)
        }
    }

    internal fun isAllowedLanIpv4(ip: String, allowLoopbackForTest: Boolean = false): Boolean {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return false
        val octets = IntArray(4)
        for (i in 0..3) {
            val n = parts[i].toIntOrNull() ?: return false
            if (n !in 0..255) return false
            octets[i] = n
        }
        val a = octets[0]
        val b = octets[1]
        if (allowLoopbackForTest && a == 127 && b == 0 && octets[2] == 0 && octets[3] == 1) {
            return true
        }
        return when {
            a == 10 -> true
            a == 172 && b in 16..31 -> true
            a == 192 && b == 168 -> true
            else -> false
        }
    }

    internal fun parseAndVerifyPong(
        rawBytes: ByteArray,
        senderHostAddress: String,
        deviceId: String,
        expectedNonce: String,
        serverIdPubSpkiDer: ByteArray,
        nowMs: Long,
        rttMs: Long,
        allowLoopbackForTest: Boolean = false
    ): LanRendezvousHit? = runCatching {
        if (rawBytes.isEmpty() || rawBytes.size > MAX_PROBE_BYTES) return null
        val jsonText = String(rawBytes, StandardCharsets.UTF_8)
        val resp = WireJson.decodeFromString(LanPongResponseDto.serializer(), jsonText)

        if (resp.v != 1 || resp.op != "pong") return null
        if (resp.n != expectedNonce) return null
        if (resp.port !in 1..65535) return null

        val cleanIp = resp.ip.trim()
        val cleanSender = senderHostAddress.trim()
        if (cleanIp != cleanSender) return null
        if (!isAllowedLanIpv4(cleanIp, allowLoopbackForTest)) return null

        val normalizedPin = SecuritySanitizer.normalizeSpkiPin(resp.spki) ?: return null
        if (abs(nowMs - resp.ts) > MAX_PONG_SKEW_MS) return null

        val sigOk = E2eeCrypto.verifyLanPongSig(
            serverIdPubSpkiDer = serverIdPubSpkiDer,
            deviceId = deviceId,
            nonceB64Url = resp.n,
            ip = cleanIp,
            port = resp.port,
            spki = resp.spki.trim(),
            tsMs = resp.ts,
            sigB64Url = resp.sig
        )
        if (!sigOk) return null

        LanRendezvousHit(
            lanUrl = "https://$cleanIp:${resp.port}",
            lanSpkiSha256 = "sha256/$normalizedPin",
            rttMs = rttMs.coerceAtLeast(1L)
        )
    }.getOrNull()

    /**
     * Computes the IPv4 directed subnet broadcast address from a physical Wi-Fi `LinkAddress`
     * (e.g. `192.168.1.42/24` -> `192.168.1.255`), returning null for invalid or point-to-point prefixes.
     */
    internal fun computeIpv4SubnetBroadcast(ipv4: Inet4Address, prefixLength: Int): InetAddress? {
        if (prefixLength !in 1..30) return null
        val raw = ipv4.address
        if (raw.size != 4) return null
        val hostStr = ipv4.hostAddress ?: return null
        if (!isAllowedLanIpv4(hostStr, allowLoopbackForTest = false)) return null
        val addrInt =
            ((raw[0].toInt() and 0xFF) shl 24) or
            ((raw[1].toInt() and 0xFF) shl 16) or
            ((raw[2].toInt() and 0xFF) shl 8) or
            (raw[3].toInt() and 0xFF)
        val mask = -1 shl (32 - prefixLength)
        val bcastInt = addrInt or mask.inv()
        val bcastBytes = byteArrayOf(
            ((bcastInt ushr 24) and 0xFF).toByte(),
            ((bcastInt ushr 16) and 0xFF).toByte(),
            ((bcastInt ushr 8) and 0xFF).toByte(),
            (bcastInt and 0xFF).toByte()
        )
        return runCatching { InetAddress.getByAddress(bcastBytes) }.getOrNull()
    }

    fun collectBroadcastTargets(
        lastKnownLanUrl: String? = null,
        preferredBroadcastTargets: List<InetAddress> = emptyList()
    ): List<InetAddress> {
        val targets = LinkedHashMap<String, InetAddress>()

        // 1. Direct RFC1918 unicast hint from last-known LAN URL (works even if AP filters UDP broadcast)
        lastKnownLanUrl?.trim()?.takeIf { it.isNotEmpty() }?.let { rawUrl ->
            runCatching {
                val host = URI(rawUrl).host?.trim().orEmpty()
                if (isAllowedLanIpv4(host, allowLoopbackForTest = false)) {
                    val addr = InetAddress.getByName(host)
                    if (addr is Inet4Address) {
                        targets.putIfAbsent(host, addr)
                    }
                }
            }
        }

        // 2. Physical Wi-Fi LinkProperties IPv4 subnet broadcasts first (VPN-bypass preferred targets)
        for (preferred in preferredBroadcastTargets) {
            if (preferred is Inet4Address) {
                val host = preferred.hostAddress
                if (!host.isNullOrBlank()) {
                    targets.putIfAbsent(host, preferred)
                }
            }
        }

        // 3. Limited broadcast 255.255.255.255 directly alongside Wi-Fi subnet broadcast
        runCatching {
            val global = InetAddress.getByName("255.255.255.255")
            targets.putIfAbsent("255.255.255.255", global)
        }

        // 4. Additional non-VPN local interface IPv4 broadcasts (skip loopback, virtual, point-to-point TUN)
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces != null && ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp || iface.isLoopback || iface.isVirtual || iface.isPointToPoint) continue
                for (ifAddr in iface.interfaceAddresses) {
                    val bcast = ifAddr.broadcast
                    if (bcast is Inet4Address) {
                        val host = bcast.hostAddress
                        if (!host.isNullOrBlank()) {
                            targets.putIfAbsent(host, bcast)
                        }
                    }
                }
            }
        }

        return targets.values.toList()
    }

    /**
     * Performs a non-blocking 350 ms UDP LAN discovery probe against the local Wi-Fi subnet.
     * When [wifiNetwork] is provided, binds the DatagramSocket directly to physical Wi-Fi so
     * probes bypass an active Android VpnService (`tun0`), falling back cleanly only if binding fails.
     * Returns null cleanly whenever off-LAN, offline, or firewall blocks UDP.
     */
    fun probe(
        cfg: BridgeConnectionConfig,
        adjustedNowMs: Long = System.currentTimeMillis(),
        timeoutMs: Long = DEFAULT_TIMEOUT_MS,
        port: Int = UDP_PORT,
        explicitTargets: List<InetAddress>? = null,
        allowLoopbackForTest: Boolean = false,
        wifiNetwork: Network? = null,
        preferredBroadcastTargets: List<InetAddress> = emptyList()
    ): LanRendezvousHit? {
        if (!cfg.isV2 || cfg.deviceId.isBlank() || cfg.deviceDiscKey.isBlank() || cfg.serverIdPub.isBlank()) {
            return null
        }
        val discKeyRaw = runCatching { E2eeCrypto.b64UrlDecode(cfg.deviceDiscKey) }.getOrNull() ?: return null
        val serverPubDer = runCatching { E2eeCrypto.b64StdDecode(cfg.serverIdPub) }.getOrNull()
        if (discKeyRaw.size != 32 || serverPubDer == null || serverPubDer.size < 64) {
            discKeyRaw.fill(0)
            return null
        }

        val nonce = E2eeCrypto.b64UrlEncode(E2eeCrypto.randomBytes(16))
        val probeBytes = try {
            buildProbePacketBytes(cfg.deviceId, discKeyRaw, nonce, adjustedNowMs)
        } catch (_: Throwable) {
            return null
        } finally {
            discKeyRaw.fill(0)
        }

        val targets = explicitTargets ?: collectBroadcastTargets(
            lastKnownLanUrl = cfg.lanUrl,
            preferredBroadcastTargets = preferredBroadcastTargets
        )
        if (targets.isEmpty()) return null

        val boundedTimeoutMs = timeoutMs.coerceIn(50L, 2_000L)

        fun sendAndReceive(socket: DatagramSocket): Pair<Int, LanRendezvousHit?> {
            socket.broadcast = true
            var sentCount = 0
            for (target in targets) {
                val sentOk = runCatching {
                    socket.send(DatagramPacket(probeBytes, probeBytes.size, target, port))
                }.isSuccess
                if (sentOk) sentCount++
            }
            if (sentCount == 0) return 0 to null

            val startNanos = System.nanoTime()
            val deadlineMs = System.currentTimeMillis() + boundedTimeoutMs
            val recvBuf = ByteArray(1024)
            var hit: LanRendezvousHit? = null
            while (hit == null) {
                val remaining = deadlineMs - System.currentTimeMillis()
                if (remaining <= 0L) break
                socket.soTimeout = remaining.toInt().coerceAtLeast(1)
                val packet = DatagramPacket(recvBuf, recvBuf.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    break
                }
                val elapsedMs = ((System.nanoTime() - startNanos) / 1_000_000L).coerceAtLeast(1L)
                val payload = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                val senderIp = packet.address?.hostAddress.orEmpty()
                val parsed = parseAndVerifyPong(
                    rawBytes = payload,
                    senderHostAddress = senderIp,
                    deviceId = cfg.deviceId,
                    expectedNonce = nonce,
                    serverIdPubSpkiDer = serverPubDer,
                    nowMs = adjustedNowMs,
                    rttMs = elapsedMs,
                    allowLoopbackForTest = allowLoopbackForTest
                )
                if (parsed != null) {
                    hit = parsed
                }
            }
            return sentCount to hit
        }

        if (wifiNetwork != null) {
            var shouldFallbackToDefault = false
            val wifiHit = runCatching {
                DatagramSocket().use { socket ->
                    val bindOk = runCatching { wifiNetwork.bindSocket(socket) }.isSuccess
                    if (!bindOk) {
                        shouldFallbackToDefault = true
                        return@use null
                    }
                    val (sentCount, hit) = sendAndReceive(socket)
                    if (sentCount == 0) {
                        shouldFallbackToDefault = true
                    }
                    hit
                }
            }.getOrElse {
                shouldFallbackToDefault = true
                null
            }
            if (wifiHit != null || !shouldFallbackToDefault) {
                return wifiHit
            }
        }

        return runCatching {
            DatagramSocket().use { socket ->
                sendAndReceive(socket).second
            }
        }.getOrNull()
    }
}
