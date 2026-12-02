package app.antigravity.remote.security

import app.antigravity.remote.data.WireJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.ConnectionSpec
import okhttp3.Dns
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.TlsVersion
import java.net.InetAddress
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

object SecuritySanitizer {

    // Strips ANSI escape sequences (CSI/OSC) before rendering terminal output or commands
    private val ANSI_ESCAPE_REGEX = Regex("\\u001B\\[[0-9;?]*[ -/]*[@-~]|\\u001B\\][^\\u0007\\u001B]*(?:\\u0007|\\u001B\\\\)")

    // Strips Unicode BiDi marks/overrides (U+061C, U+200E, U+200F, U+202A..U+202E, U+2066..U+2069) and non-newline control chars (RT-09)
    private val UNSAFE_BIDI_AND_CTRL_REGEX = Regex("[\\u0000-\\u0008\\u000B-\\u001F\\u007F\\u061C\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069]")

    private val SHELL_CHAINING_TOKENS = listOf("&&", "||", ";", "|", "$(", "`", ">", "<", "-enc", "-encodedcommand")

    private const val AGENT_EMBED_PLACEHOLDER_RU = "📊 Интерактивный макет открыт на ноутбуке"
    private const val AGENT_EMBED_PLACEHOLDER_EN = "📊 Interactive preview open on PC"
    private const val AGENT_EMBED_OPEN = "<agent-embed"
    private const val AGENT_EMBED_CLOSE = "</agent-embed"
    private const val SIDECAR_LINK_ANCHOR = "](sidecar://"

    private fun isAsciiWordChar(ch: Char): Boolean =
        ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '_'

    private fun startsWithAsciiIgnoreCase(src: String, offset: Int, needleLower: String): Boolean {
        val len = needleLower.length
        if (offset < 0 || offset + len > src.length) return false
        for (k in 0 until len) {
            val c = src[offset + k]
            val lowerC = if (c in 'A'..'Z') (c.code + 32).toChar() else c
            if (lowerC != needleLower[k]) return false
        }
        return true
    }

    private fun indexOfAsciiIgnoreCase(src: String, needleLower: String, startIndex: Int): Int {
        val len = needleLower.length
        if (len == 0) return startIndex.coerceIn(0, src.length)
        val firstLower = needleLower[0]
        val firstUpper = if (firstLower in 'a'..'z') (firstLower.code - 32).toChar() else firstLower
        val limit = src.length - len
        var i = startIndex.coerceAtLeast(0)
        while (i <= limit) {
            val c = src[i]
            if ((c == firstLower || c == firstUpper) && startsWithAsciiIgnoreCase(src, i, needleLower)) {
                return i
            }
            i++
        }
        return -1
    }

    /**
     * Strict O(N) linear single-pass scanner replacing `<agent-embed ...>...</agent-embed>`,
     * self-closing/unclosed `<agent-embed ...>`, and orphan `</agent-embed>` tags (RT-P1-02).
     * Never backtracks on malformed 64 KiB inputs.
     */
    private fun stripAgentEmbedsLinear(
        src: String,
        placeholder: String = AGENT_EMBED_PLACEHOLDER_RU
    ): String {
        if (
            indexOfAsciiIgnoreCase(src, AGENT_EMBED_OPEN, 0) < 0 &&
            indexOfAsciiIgnoreCase(src, AGENT_EMBED_CLOSE, 0) < 0
        ) {
            return src
        }

        val n = src.length
        val out = StringBuilder(n)

        // Monotonic forward cache for the next valid `</agent-embed\s*>` so repeated unclosed
        // `<agent-embed>` tags never rescan the tail of the string (guarantees strict O(N)).
        var closeSearchCursor = 0
        var cachedCloseStart = -1
        var cachedCloseEnd = -1
        var closeExhausted = false

        fun findNextValidCloseTag(minPos: Int): Pair<Int, Int>? {
            if (closeExhausted) return null
            if (cachedCloseStart >= minPos) {
                return cachedCloseStart to cachedCloseEnd
            }
            var scan = maxOf(minPos, closeSearchCursor)
            while (scan < n) {
                val found = indexOfAsciiIgnoreCase(src, AGENT_EMBED_CLOSE, scan)
                if (found < 0) {
                    closeSearchCursor = n
                    cachedCloseStart = -1
                    cachedCloseEnd = -1
                    closeExhausted = true
                    return null
                }
                var p = found + AGENT_EMBED_CLOSE.length
                while (p < n && src[p].isWhitespace()) p++
                if (p < n && src[p] == '>') {
                    cachedCloseStart = found
                    cachedCloseEnd = p + 1
                    closeSearchCursor = p + 1
                    return cachedCloseStart to cachedCloseEnd
                }
                scan = p
                closeSearchCursor = p
            }
            closeExhausted = true
            cachedCloseStart = -1
            cachedCloseEnd = -1
            return null
        }

        var i = 0
        while (i < n) {
            val lt = src.indexOf('<', i)
            if (lt < 0) {
                out.append(src, i, n)
                break
            }
            if (lt > i) {
                out.append(src, i, lt)
            }

            val afterOpen = lt + AGENT_EMBED_OPEN.length
            if (
                startsWithAsciiIgnoreCase(src, lt, AGENT_EMBED_OPEN) &&
                (afterOpen >= n || !isAsciiWordChar(src[afterOpen]))
            ) {
                // Scan forward to `>` of this opening tag, aborting immediately on a nested `<`
                var p = afterOpen
                while (p < n && src[p] != '>' && src[p] != '<') {
                    p++
                }
                if (p < n && src[p] == '>') {
                    val selfClosing = p > afterOpen && src[p - 1] == '/'
                    if (!selfClosing) {
                        val closePair = findNextValidCloseTag(p + 1)
                        out.append('\n').append(placeholder).append('\n')
                        i = closePair?.second ?: (p + 1)
                    } else {
                        out.append('\n').append(placeholder).append('\n')
                        i = p + 1
                    }
                } else {
                    // Unclosed `<agent-embed ...` with no `>`: keep verbatim and advance past scanned chunk
                    out.append(src, lt, p)
                    i = p
                }
                continue
            }

            if (startsWithAsciiIgnoreCase(src, lt, AGENT_EMBED_CLOSE)) {
                var p = lt + AGENT_EMBED_CLOSE.length
                while (p < n && src[p].isWhitespace()) p++
                if (p < n && src[p] == '>') {
                    // Valid orphan `</agent-embed>` -> strip cleanly
                    i = p + 1
                } else {
                    out.append(src, lt, p)
                    i = p
                }
                continue
            }

            out.append('<')
            i = lt + 1
        }
        return out.toString()
    }

    /**
     * Strict O(N) linear scanner stripping Desktop IDE-only `[label](sidecar://...)` links
     * (and removing standalone/bullet lines containing only a sidecar link) with zero regex
     * backtracking (RT-P1-02).
     */
    private fun stripSidecarLinksLinear(src: String): String {
        if (indexOfAsciiIgnoreCase(src, SIDECAR_LINK_ANCHOR, 0) < 0) {
            return src
        }

        val n = src.length
        val out = StringBuilder(n)
        var emittedUpTo = 0
        var searchPos = 0

        fun isOnlyBulletOrSpaces(start: Int, end: Int): Boolean {
            var p = start
            while (p < end && (src[p] == ' ' || src[p] == '\t')) p++
            if (p == end) return true
            val ch = src[p]
            if (ch == '-' || ch == '*' || ch == '•') {
                p++
                val bulletSpaceStart = p
                while (p < end && (src[p] == ' ' || src[p] == '\t')) p++
                return p == end && p > bulletSpaceStart
            }
            return false
        }

        while (searchPos < n) {
            val anchor = indexOfAsciiIgnoreCase(src, SIDECAR_LINK_ANCHOR, searchPos)
            if (anchor < 0) break

            // Forward scan URL until ')' or Markdown/URI delimiters/whitespace (RT-P1-02 & RT-P1-10)
            var urlEnd = anchor + SIDECAR_LINK_ANCHOR.length
            while (
                urlEnd < n &&
                src[urlEnd] != ')' &&
                src[urlEnd] != '[' &&
                src[urlEnd] != ']' &&
                src[urlEnd] != '(' &&
                !src[urlEnd].isWhitespace()
            ) {
                urlEnd++
            }
            if (urlEnd >= n) break
            if (urlEnd <= anchor + SIDECAR_LINK_ANCHOR.length || src[urlEnd] != ')') {
                searchPos = if (src[urlEnd] == ']') urlEnd else urlEnd + 1
                continue
            }
            val closeParen = urlEnd

            // Backward scan from `anchor - 1` to matching `[` on the same line, bounded by `emittedUpTo`
            // and stopping immediately at `]` or newline -> guarantees every char scanned at most once.
            var openBracket = -1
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
                back--
            }

            if (openBracket < 0) {
                searchPos = closeParen + 1
                continue
            }

            var removeStart = openBracket
            var removeEnd = closeParen + 1

            // Check if this link is the sole content (with optional bullet) on its line
            var lineStart = openBracket
            while (lineStart > emittedUpTo && src[lineStart - 1] != '\n' && src[lineStart - 1] != '\r') {
                lineStart--
            }
            val atActualLineStart = lineStart == 0 || src[lineStart - 1] == '\n' || src[lineStart - 1] == '\r'
            if (atActualLineStart && isOnlyBulletOrSpaces(lineStart, openBracket)) {
                var afterPos = closeParen + 1
                while (afterPos < n && (src[afterPos] == ' ' || src[afterPos] == '\t')) {
                    afterPos++
                }
                if (afterPos == n) {
                    removeStart = lineStart
                    removeEnd = n
                } else if (src[afterPos] == '\r') {
                    removeStart = lineStart
                    removeEnd = if (afterPos + 1 < n && src[afterPos + 1] == '\n') afterPos + 2 else afterPos + 1
                } else if (src[afterPos] == '\n') {
                    removeStart = lineStart
                    removeEnd = afterPos + 1
                }
            }

            if (removeStart > emittedUpTo) {
                out.append(src, emittedUpTo, removeStart)
            }
            emittedUpTo = removeEnd
            searchPos = removeEnd
        }

        if (emittedUpTo == 0) return src
        if (emittedUpTo < n) {
            out.append(src, emittedUpTo, n)
        }
        return out.toString()
    }

    private fun sanitizeNonCodeMarkdownChunk(chunk: String, isRussian: Boolean = true): String {
        val placeholder = if (isRussian) AGENT_EMBED_PLACEHOLDER_RU else AGENT_EMBED_PLACEHOLDER_EN
        val afterEmbeds = stripAgentEmbedsLinear(chunk, placeholder)
        return stripSidecarLinksLinear(afterEmbeds)
    }

    /**
     * Pure mobile markdown sanitizer: strips Desktop IDE-only `sidecar://` links (mobile has its
     * own native Swarm tab) and replaces `<agent-embed ...>` interactive artifact tags with a
     * compact localized caption while leaving fenced code blocks untouched.
     * Strictly O(N) linear time (zero regex backtracking, RT-P1-02).
     */
    fun sanitizeMobileMarkdown(raw: String, isRussian: Boolean = true): String {
        if (raw.isBlank()) return raw
        if (
            indexOfAsciiIgnoreCase(raw, SIDECAR_LINK_ANCHOR, 0) < 0 &&
            indexOfAsciiIgnoreCase(raw, AGENT_EMBED_OPEN, 0) < 0 &&
            indexOfAsciiIgnoreCase(raw, AGENT_EMBED_CLOSE, 0) < 0
        ) {
            return raw
        }

        val result = StringBuilder(raw.length)
        val nonCodeBuf = StringBuilder()
        var activeFenceChar = '\u0000'
        var activeFenceLen = 0

        fun flushNonCode() {
            if (nonCodeBuf.isNotEmpty()) {
                result.append(sanitizeNonCodeMarkdownChunk(nonCodeBuf.toString(), isRussian))
                nonCodeBuf.setLength(0)
            }
        }

        val lines = raw.lines()
        for (idx in lines.indices) {
            val line = lines[idx]
            val isLast = idx == lines.lastIndex
            val trimmed = line.trimStart()
            val firstCh = trimmed.firstOrNull()
            if (firstCh == '`' || firstCh == '~') {
                var fenceCount = 0
                while (fenceCount < trimmed.length && trimmed[fenceCount] == firstCh) {
                    fenceCount++
                }
                if (fenceCount >= 3) {
                    if (activeFenceLen == 0) {
                        flushNonCode()
                        activeFenceChar = firstCh
                        activeFenceLen = fenceCount
                        result.append(line)
                        if (!isLast) result.append('\n')
                        continue
                    } else if (
                        firstCh == activeFenceChar &&
                        fenceCount >= activeFenceLen &&
                        trimmed.substring(fenceCount).isBlank()
                    ) {
                        activeFenceChar = '\u0000'
                        activeFenceLen = 0
                        result.append(line)
                        if (!isLast) result.append('\n')
                        continue
                    }
                }
            }

            if (activeFenceLen > 0) {
                result.append(line)
                if (!isLast) result.append('\n')
            } else {
                nonCodeBuf.append(line)
                if (!isLast) nonCodeBuf.append('\n')
            }
        }
        flushNonCode()
        return result.toString()
    }

    // =========================================================================
    // Feature 6: Sandboxed Artifact Preview WebView Allowlist, HTTPS Check & CSP Builder
    // =========================================================================

    const val ALLOWED_ARTIFACT_TAILWIND_CDN_URL =
        "https://www.gstatic.com/antigravity/web/dev/tailwindcss.min.js"

    const val ARTIFACT_WEBVIEW_BASE_URL = "https://artifact.invalid/"

    const val ARTIFACT_WEBVIEW_DOC_URL = "https://artifact.invalid/__preview__.html"

    const val ARTIFACT_CSP_HEADER_VALUE =
        "default-src 'none'; script-src 'unsafe-inline' $ALLOWED_ARTIFACT_TAILWIND_CDN_URL; style-src 'unsafe-inline'; img-src data:; font-src data:; connect-src 'none'; frame-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none';"

    private const val MAX_EXTERNAL_HTTPS_URL_LEN = 2_048
    private const val MAX_INLINE_DATA_URI_LEN = 4 * 1024 * 1024

    private val SAFE_INLINE_DATA_URI_PREFIXES = listOf(
        "data:image/png;base64,",
        "data:image/jpeg;base64,",
        "data:image/jpg;base64,",
        "data:image/gif;base64,",
        "data:image/webp;base64,",
        "data:font/woff2;base64,",
        "data:font/woff;base64,",
        "data:font/ttf;base64,"
    )

    /**
     * Strict exact allowlist for Phase-2 sandboxed WebView `shouldInterceptRequest`:
     * permits ONLY Antigravity's official Tailwind CDN script and blocks every other external origin,
     * scheme, query-string/fragment smuggling attempt, or local URI.
     */
    fun isAllowedWebViewSubresourceUrl(rawUrl: String?): Boolean {
        if (rawUrl == null) return false
        return rawUrl == ALLOWED_ARTIFACT_TAILWIND_CDN_URL
    }

    /**
     * Matches ONLY our virtual in-memory HTML artifact document endpoint:
     * exact `https://artifact.invalid/__preview__.html` or with `?v=<1..12 ASCII digits>`.
     * Rejects any extra query params, fragments, paths, or alternate origins fail-closed.
     */
    fun isVirtualArtifactDocumentUrl(rawUrl: String?): Boolean {
        if (rawUrl == null) return false
        if (rawUrl == ARTIFACT_WEBVIEW_DOC_URL) return true
        val prefix = "$ARTIFACT_WEBVIEW_DOC_URL?v="
        if (!rawUrl.startsWith(prefix)) return false
        val versionPart = rawUrl.substring(prefix.length)
        if (versionPart.isEmpty() || versionPart.length > 12) return false
        for (ch in versionPart) {
            if (ch !in '0'..'9') return false
        }
        return true
    }

    /**
     * Permits ONLY non-executable raster image and font `data:<mime>;base64,...` URIs for
     * non-main-frame subresources inside the sandboxed HTML preview.
     * Explicitly rejects `data:text/html`, `data:image/svg+xml`, `data:application/javascript`, etc.
     */
    fun isSafeInlineDataSubresourceUrl(rawUrl: String?): Boolean {
        if (rawUrl == null || rawUrl.isEmpty() || rawUrl.length > MAX_INLINE_DATA_URI_LEN) return false
        for (prefix in SAFE_INLINE_DATA_URI_PREFIXES) {
            if (startsWithAsciiIgnoreCase(rawUrl, 0, prefix)) {
                return rawUrl.length > prefix.length
            }
        }
        return false
    }

    /**
     * Validates clickable external `https://` links inside assistant markdown:
     * strictly `https` scheme, valid public domain host, no userinfo (`@`), no whitespace/BiDi/control
     * chars or backslashes, bounded <= 2048 chars.
     */
    fun isSafeExternalHttpsUrl(rawUrl: String?): Boolean {
        val s = rawUrl?.trim().orEmpty()
        if (s.length < 10 || s.length > MAX_EXTERNAL_HTTPS_URL_LEN) return false
        if (!s.startsWith("https://", ignoreCase = true)) return false
        if (s.contains('\\')) return false
        if (s.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }) return false
        if (UNSAFE_BIDI_AND_CTRL_REGEX.containsMatchIn(s)) return false
        return runCatching {
            val uri = java.net.URI(s)
            val scheme = uri.scheme?.lowercase() ?: return@runCatching false
            val host = uri.host?.lowercase() ?: return@runCatching false
            if (scheme != "https") return@runCatching false
            if (host.isBlank() || !host.contains('.') || host.startsWith('.') || host.endsWith('.')) {
                return@runCatching false
            }
            if (!uri.rawUserInfo.isNullOrEmpty()) return@runCatching false
            if (host == "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".invalid")) {
                return@runCatching false
            }
            if (host.contains(':') || isBlockedNumericOrReservedHost(host)) return@runCatching false
            true
        }.getOrDefault(false)
    }

    /**
     * Strict fail-closed validator for incoming image URIs from Share Sheet (`ACTION_SEND` /
     * `ACTION_SEND_MULTIPLE`) and Photo Picker (`RT-P2-01`):
     * - Permits ONLY `content` scheme (rejects `file://`, `android.resource://`, `http://`, `https://`, `data:`, etc.).
     * - Validates the raw/encoded authority without trimming: length `1..255`, ASCII `[a-zA-Z0-9._-]` only
     *   (blocks `@` userinfo smuggling such as `x@app.antigravity.remote.fileprovider`, `:`, `/`, `\`, `%`, whitespace, controls).
     * - Rejects own-package authorities (`ownPkg` or `ownPkg.*`, case-insensitive) to block confused-deputy
     *   reads of our own `FileProvider` or app-private storage.
     */
    fun isSafeIncomingImageUri(
        scheme: String?,
        rawAuthority: String?,
        ownPackageName: String
    ): Boolean {
        if (scheme == null || !scheme.equals("content", ignoreCase = true)) return false
        if (rawAuthority == null || rawAuthority.isEmpty() || rawAuthority.length > 255) return false
        for (ch in rawAuthority) {
            val allowed = ch in 'a'..'z' ||
                ch in 'A'..'Z' ||
                ch in '0'..'9' ||
                ch == '.' ||
                ch == '_' ||
                ch == '-'
            if (!allowed) return false
        }
        val ownPkg = ownPackageName.trim()
        if (ownPkg.isEmpty()) return false
        if (rawAuthority.equals(ownPkg, ignoreCase = true)) return false
        if (rawAuthority.startsWith("$ownPkg.", ignoreCase = true)) return false
        return true
    }

    /**
     * Blocks all non-canonical numeric/octal/hex/shorthand IPv4 host forms (e.g. `2130706433`,
     * `127.1`, `0x7f.0.0.1`, `0177.0.0.1`, `012.0.0.1`) as well as private, loopback, link-local,
     * CGNAT (`100.64.0.0/10`), documentation/benchmarking, and multicast/reserved IPv4 ranges (RT-P15-02).
     */
    private fun isBlockedNumericOrReservedHost(host: String): Boolean {
        val labels = host.split('.')
        if (labels.any { it.isEmpty() }) return true
        val lastLabel = labels.last()
        val looksNumericTld = lastLabel.all { it.isDigit() } ||
            lastLabel.startsWith("0x", ignoreCase = true)
        if (!looksNumericTld) {
            return false
        }
        // Per RFC 3696 §2, no valid DNS TLD is all-numeric or 0x*; any such host MUST be
        // a strict 4-octet base-10 IPv4 with zero leading zeros and a public non-reserved IP.
        if (labels.size != 4) return true
        val octets = IntArray(4)
        for (i in 0..3) {
            val part = labels[i]
            if (part.isEmpty() || part.length > 3) return true
            if (!part.all { it.isDigit() }) return true
            if (part.length > 1 && part[0] == '0') return true
            val n = part.toIntOrNull() ?: return true
            if (n !in 0..255) return true
            octets[i] = n
        }
        val a = octets[0]
        val b = octets[1]
        val c = octets[2]
        return a == 0 ||                               // 0.0.0.0/8
            a == 10 ||                                 // 10.0.0.0/8 (RFC 1918)
            (a == 100 && b in 64..127) ||              // 100.64.0.0/10 (CGNAT / Tailscale)
            a == 127 ||                                // 127.0.0.0/8 (Loopback)
            (a == 169 && b == 254) ||                  // 169.254.0.0/16 (Link-local / metadata)
            (a == 172 && b in 16..31) ||               // 172.16.0.0/12 (RFC 1918)
            (a == 192 && b == 0 && c == 0) ||          // 192.0.0.0/24 (IETF protocol)
            (a == 192 && b == 0 && c == 2) ||          // 192.0.2.0/24 (TEST-NET-1)
            (a == 192 && b == 168) ||                  // 192.168.0.0/16 (RFC 1918)
            (a == 198 && (b == 18 || b == 19)) ||      // 198.18.0.0/15 (Benchmarking)
            (a == 198 && b == 51 && c == 100) ||       // 198.51.100.0/24 (TEST-NET-2)
            (a == 203 && b == 0 && c == 113) ||        // 203.0.113.0/24 (TEST-NET-3)
            a >= 224                                   // 224.0.0.0/4 Multicast & 240.0.0.0/4 Reserved
    }

    private enum class PreambleMatchKind { NONE, HEAD_OPEN, HTML_OPEN }

    private data class PreambleInjectionPoint(
        val kind: PreambleMatchKind,
        val tagCloseIndex: Int
    )

    private fun isHtmlAsciiWhitespace(ch: Char): Boolean =
        ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\u000C'

    private fun isSafeAttrNameStart(ch: Char): Boolean =
        ch in 'a'..'z' || ch in 'A'..'Z' || ch == '_' || ch == ':'

    private fun isSafeAttrNameChar(ch: Char): Boolean =
        isSafeAttrNameStart(ch) || ch in '0'..'9' || ch == '.' || ch == '-'

    /**
     * Skips HTML5 ASCII whitespace and strictly well-formed `<!-- ... -->` comments only.
     * Rejects short bogus comments (`<!-->`, `<!--->`), `--!>` terminators, and unclosed comments
     * by returning `-1` (fail closed, RT-P15-01).
     */
    private fun skipHtmlAsciiWhitespaceAndStrictComments(html: String, start: Int): Int {
        val n = html.length
        var i = start
        while (i < n) {
            while (i < n && isHtmlAsciiWhitespace(html[i])) i++
            if (i >= n) return i
            if (i + 3 < n && html[i] == '<' && html[i + 1] == '!' && html[i + 2] == '-' && html[i + 3] == '-') {
                val bodyStart = i + 4
                if (bodyStart >= n) return -1
                // Reject HTML5 abrupt-closing bogus comments `<!-->` and `<!--->`
                if (html[bodyStart] == '>') return -1
                if (bodyStart + 1 < n && html[bodyStart] == '-' && html[bodyStart + 1] == '>') return -1

                // Single-pass bounded O(N) scan (RT-P15-05): inspects every char at most once across 2 MiB HTML
                var scan = bodyStart
                var closedAt = -1
                while (scan + 2 < n) {
                    if (html[scan] == '-' && html[scan + 1] == '-') {
                        val third = html[scan + 2]
                        if (third == '>') {
                            closedAt = scan + 3
                            break
                        }
                        if (third == '!' && scan + 3 < n && html[scan + 3] == '>') {
                            return -1
                        }
                    }
                    scan++
                }
                if (closedAt < 0) return -1
                i = closedAt
                continue
            }
            break
        }
        return i
    }

    /**
     * Matches ONLY strict `<!DOCTYPE html>` (case-insensitive, ASCII whitespace only, zero quotes/subsets/`<`).
     * Returns index immediately after `>`, or `-1` on mismatch.
     */
    private fun parseStrictDoctypeHtml(html: String, start: Int): Int {
        val n = html.length
        if (!startsWithAsciiIgnoreCase(html, start, "<!doctype")) return -1
        var p = start + 9
        if (p >= n || !isHtmlAsciiWhitespace(html[p])) return -1
        while (p < n && isHtmlAsciiWhitespace(html[p])) p++
        if (!startsWithAsciiIgnoreCase(html, p, "html")) return -1
        p += 4
        while (p < n && isHtmlAsciiWhitespace(html[p])) p++
        return if (p < n && html[p] == '>') p + 1 else -1
    }

    /**
     * Strict quote-aware opening tag parser for `<html ...>` / `<head ...>` (RT-P15-01):
     * permits ONLY safe `[a-zA-Z_:][a-zA-Z0-9_.:-]*` attribute names with optional `="[^"<>]*"`
     * or `='[^'<>]*'` quoted values, rejecting `<`/`>` inside quotes, unquoted values, self-closing `/`,
     * or malformed attributes. Returns index of closing `'>'`, or `-1`.
     */
    private fun parseStrictOpeningTag(html: String, start: Int, tagNameLower: String): Int {
        val n = html.length
        if (start >= n || html[start] != '<') return -1
        if (!startsWithAsciiIgnoreCase(html, start + 1, tagNameLower)) return -1
        var p = start + 1 + tagNameLower.length
        if (p >= n) return -1
        if (html[p] == '>') return p
        if (!isHtmlAsciiWhitespace(html[p])) return -1

        while (p < n) {
            while (p < n && isHtmlAsciiWhitespace(html[p])) p++
            if (p >= n) return -1
            if (html[p] == '>') return p
            if (!isSafeAttrNameStart(html[p])) return -1
            p++
            while (p < n && isSafeAttrNameChar(html[p])) p++

            val afterName = p
            while (p < n && isHtmlAsciiWhitespace(html[p])) p++
            if (p >= n) return -1

            if (html[p] == '=') {
                p++
                while (p < n && isHtmlAsciiWhitespace(html[p])) p++
                if (p >= n) return -1
                val quote = html[p]
                if (quote != '"' && quote != '\'') return -1
                p++
                while (p < n && html[p] != quote) {
                    val ch = html[p]
                    if (ch == '<' || ch == '>') return -1
                    p++
                }
                if (p >= n || html[p] != quote) return -1
                p++
                if (p < n && html[p] != '>' && !isHtmlAsciiWhitespace(html[p])) return -1
            } else {
                // Boolean attribute: must be followed by whitespace or `>`
                if (html[p] != '>' && p == afterName) return -1
            }
        }
        return -1
    }

    /**
     * Strict fail-closed allowlist HTML5 preamble parser anchored at offset `0` (RT-P15-01).
     * Permits ONLY ASCII whitespace, strict `<!-- ... -->` comments, at most one strict
     * `<!DOCTYPE html>`, at most one strict `<html ...>`, and an immediate strict `<head ...>`.
     * On ANY other leading character/text/tag/bogus-comment/RCDATA/RAWTEXT/malformed attribute,
     * returns `NONE` so the caller wraps the entire document with `<head>` + CSP FIRST.
     */
    private fun findStrictPreambleInjectionPoint(html: String): PreambleInjectionPoint {
        val n = html.length
        var pos = skipHtmlAsciiWhitespaceAndStrictComments(html, 0)
        if (pos < 0 || pos >= n) return PreambleInjectionPoint(PreambleMatchKind.NONE, -1)

        if (startsWithAsciiIgnoreCase(html, pos, "<!doctype")) {
            val afterDoctype = parseStrictDoctypeHtml(html, pos)
            if (afterDoctype < 0) return PreambleInjectionPoint(PreambleMatchKind.NONE, -1)
            pos = skipHtmlAsciiWhitespaceAndStrictComments(html, afterDoctype)
            if (pos < 0 || pos >= n) return PreambleInjectionPoint(PreambleMatchKind.NONE, -1)
        }

        var htmlCloseIdx = -1
        if (startsWithAsciiIgnoreCase(html, pos, "<html")) {
            htmlCloseIdx = parseStrictOpeningTag(html, pos, "html")
            if (htmlCloseIdx < 0) return PreambleInjectionPoint(PreambleMatchKind.NONE, -1)
            pos = skipHtmlAsciiWhitespaceAndStrictComments(html, htmlCloseIdx + 1)
            if (pos < 0) return PreambleInjectionPoint(PreambleMatchKind.NONE, -1)
        }

        if (pos < n && startsWithAsciiIgnoreCase(html, pos, "<head")) {
            val headCloseIdx = parseStrictOpeningTag(html, pos, "head")
            return if (headCloseIdx >= 0) {
                PreambleInjectionPoint(PreambleMatchKind.HEAD_OPEN, headCloseIdx)
            } else {
                PreambleInjectionPoint(PreambleMatchKind.NONE, -1)
            }
        }

        if (htmlCloseIdx >= 0) {
            return PreambleInjectionPoint(PreambleMatchKind.HTML_OPEN, htmlCloseIdx)
        }

        return PreambleInjectionPoint(PreambleMatchKind.NONE, -1)
    }

    private val DARK_ARTIFACT_PREAMBLE: String = buildArtifactPreamble(isDarkTheme = true)
    private val LIGHT_ARTIFACT_PREAMBLE: String = buildArtifactPreamble(isDarkTheme = false)

    private fun buildArtifactPreamble(isDarkTheme: Boolean): String {
        val cspMeta =
            """<meta http-equiv="Content-Security-Policy" content="$ARTIFACT_CSP_HEADER_VALUE">"""
        val viewportMeta = """<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=3.0">"""
        val themeClass = if (isDarkTheme) "dark" else "light"
        val themeCss = if (isDarkTheme) {
            """
            :root, html.dark {
              color-scheme: dark;
              --background: #191917;
              --content: #191917;
              --card: #23221F;
              --sidebar: #1F1E1B;
              --card-border: #33312C;
              --border: #33312C;
              --foreground: #EFECE6;
              --muted-foreground: #A6A298;
              --placeholder: #7D7A72;
              --code-foreground: #F4C4B0;
              --primary: #D97757;
              --primary-foreground: #FFFFFF;
              --secondary: #2B2A26;
              --secondary-foreground: #EFECE6;
              --accent: #E5A93C;
              --link: #E38B6D;
              --success: #58B884;
              --warning: #E5A93C;
              --error: #E56B6F;
              --chart-1: #D97757;
              --chart-2: #E5A93C;
              --chart-3: #58B884;
              --chart-4: #6BA3D6;
              --chart-5: #B589D6;
              --chart-6: #D99B78;
            }
            """.trimIndent()
        } else {
            """
            :root, html.light {
              color-scheme: light;
              --background: #FAF9F5;
              --content: #FAF9F5;
              --card: #FFFFFF;
              --sidebar: #F2F0E8;
              --card-border: #E5E2D9;
              --border: #E5E2D9;
              --foreground: #1F1E1C;
              --muted-foreground: #6B6860;
              --placeholder: #8E8B82;
              --code-foreground: #9A3F23;
              --primary: #C96442;
              --primary-foreground: #FFFFFF;
              --secondary: #EEECE4;
              --secondary-foreground: #1F1E1C;
              --accent: #C98A1F;
              --link: #B55434;
              --success: #2E8B57;
              --warning: #C98A1F;
              --error: #C8464B;
              --chart-1: #C96442;
              --chart-2: #C98A1F;
              --chart-3: #2E8B57;
              --chart-4: #3B73A8;
              --chart-5: #7E57A8;
              --chart-6: #A86B4C;
            }
            """.trimIndent()
        }
        return buildString {
            append(cspMeta)
            append('\n')
            append(viewportMeta)
            append("\n<style id=\"arl-host-theme\">\n")
            append(themeCss)
            append("\nbody { margin: 0; background: var(--background); color: var(--foreground); font-family: system-ui, -apple-system, sans-serif; font-size: 14px; }\n</style>\n")
            append("<script>document.documentElement.classList.remove('dark','light');document.documentElement.classList.add('$themeClass');</script>\n")
        }
    }

    /**
     * Wraps an `.html` artifact in a fail-closed CSP + Antigravity host theme CSS variables preamble
     * (`generative_ui` tokens harmonized with Dark Graphite `#191917` / Light Parchment `#FAF9F5`).
     * Uses strict allowlist preamble parsing anchored at offset `0` (RT-P15-01) so
     * `<meta http-equiv="Content-Security-Policy">` is guaranteed to be parsed FIRST in `<head>` by Blink.
     */
    fun buildSandboxedArtifactHtmlDocument(rawHtml: String, isDarkTheme: Boolean): String {
        val noBom = if (rawHtml.isNotEmpty() && rawHtml[0] == '\uFEFF') rawHtml.substring(1) else rawHtml
        val cleanHtml = if (noBom.indexOf('\u0000') >= 0) noBom.replace("\u0000", "") else noBom
        val themeClass = if (isDarkTheme) "dark" else "light"
        val preamble = if (isDarkTheme) DARK_ARTIFACT_PREAMBLE else LIGHT_ARTIFACT_PREAMBLE

        val injection = findStrictPreambleInjectionPoint(cleanHtml)
        val out = StringBuilder(cleanHtml.length + preamble.length + 96)
        when (injection.kind) {
            PreambleMatchKind.HEAD_OPEN -> {
                val splitAt = injection.tagCloseIndex + 1
                out.append(cleanHtml, 0, splitAt)
                out.append('\n')
                out.append(preamble)
                out.append(cleanHtml, splitAt, cleanHtml.length)
            }
            PreambleMatchKind.HTML_OPEN -> {
                val splitAt = injection.tagCloseIndex + 1
                out.append(cleanHtml, 0, splitAt)
                out.append("\n<head>\n")
                out.append(preamble)
                out.append("</head>\n")
                out.append(cleanHtml, splitAt, cleanHtml.length)
            }
            PreambleMatchKind.NONE -> {
                out.append("<!DOCTYPE html>\n<html class=\"")
                out.append(themeClass)
                out.append("\"><head>\n")
                out.append(preamble)
                out.append("</head><body>\n")
                out.append(cleanHtml)
                out.append("\n</body></html>")
            }
        }
        return out.toString()
    }

    fun sanitizeSingleLine(raw: String, maxLen: Int): String {
        val noAnsi = raw.replace(ANSI_ESCAPE_REGEX, "")
        val cleaned = noAnsi.replace(UNSAFE_BIDI_AND_CTRL_REGEX, "")
            .replace('\n', ' ')
            .replace('\r', ' ')
            .trim()
        return if (cleaned.length > maxLen) cleaned.take(maxLen) else cleaned
    }

    fun sanitizeMultiline(raw: String, maxLen: Int): String {
        val noAnsi = raw.replace(ANSI_ESCAPE_REGEX, "")
        val cleaned = noAnsi.replace("\r\n", "\n")
            .replace('\r', '\n')
            .replace(UNSAFE_BIDI_AND_CTRL_REGEX, "")
            .trim()
        return if (cleaned.length > maxLen) cleaned.take(maxLen) else cleaned
    }

    /**
     * Sanitizes a streaming delta chunk WITHOUT trimming leading/trailing spaces or newlines
     * so incremental LLM token boundaries remain intact.
     */
    fun sanitizeStreamChunk(raw: String, maxLen: Int): String {
        val noAnsi = raw.replace(ANSI_ESCAPE_REGEX, "")
        val cleaned = noAnsi.replace("\r\n", "\n")
            .replace('\r', '\n')
            .replace(UNSAFE_BIDI_AND_CTRL_REGEX, "")
        return if (cleaned.length > maxLen) cleaned.take(maxLen) else cleaned
    }

    fun hasShellChaining(command: String): Boolean {
        val lower = command.lowercase()
        return SHELL_CHAINING_TOKENS.any { token -> lower.contains(token) }
    }

    private val TRYCLOUDFLARE_HOST_REGEX = Regex("^[a-z0-9][a-z0-9-]{1,62}\\.trycloudflare\\.com$")

    /**
     * Allows only HTTPS endpoints globally, or HTTP strictly on loopback (127.0.0.1 / localhost)
     * for local adb-reverse diagnostics — matching network_security_config.xml.
     */
    fun isSafeBridgeUrl(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return false
        return runCatching {
            val uri = java.net.URI(trimmed)
            val scheme = uri.scheme?.lowercase() ?: return@runCatching false
            val host = uri.host?.lowercase() ?: return@runCatching false
            when (scheme) {
                "https" -> host.isNotBlank()
                "http" -> host == "127.0.0.1" || host == "localhost"
                else -> false
            }
        }.getOrDefault(false)
    }

    private val SAFE_GIST_ID_REGEX = Regex("^[a-f0-9]{16,64}$")
    private val SAFE_GIST_OWNER_REGEX = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
    private val PUBLIC_DNS_LABEL_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    private val PUBLIC_DNS_TLD_REGEX = Regex("^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$")
    private val STRICT_DECIMAL_OCTET_REGEX = Regex("^(?:0|[1-9][0-9]{0,2})$")

    /**
     * Strict public multi-label DNS hostname check (`RT-R1-03` / `RT-R1-08`):
     * - Rejects `localhost`, `.localhost`, `.local`, `.internal`, `.home.arpa`, `.lan`, `.invalid`.
     * - Rejects all IPv4, IPv6, hex, octal, and decimal-integer IP literals via alphabetic/punycode TLD enforcement.
     */
    internal fun isSafePublicDnsHostname(rawHost: String?): Boolean {
        val host = rawHost?.trim()?.lowercase().orEmpty()
        if (host.isEmpty() || host.length > 253) return false
        if (host.startsWith('.') || host.endsWith('.')) return false
        if (host.contains(':') || host.contains('[') || host.contains(']') || host.contains("..")) return false
        if (
            host == "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host.endsWith(".internal") ||
            host.endsWith(".home.arpa") ||
            host.endsWith(".lan") ||
            host.endsWith(".invalid")
        ) {
            return false
        }
        val labels = host.split('.')
        if (labels.size < 2) return false
        if (!labels.all { PUBLIC_DNS_LABEL_REGEX.matches(it) }) return false
        return PUBLIC_DNS_TLD_REGEX.matches(labels.last())
    }

    /**
     * Strict RFC1918 private or IPv4 loopback literal check (`RT-R1-07`):
     * Accepts ONLY canonical 4-octet decimal IPv4 in `10.0.0.0/8`, `172.16.0.0/12`,
     * `192.168.0.0/16`, or `127.0.0.0/8` (rejects `169.254.0.0/16` metadata, public IPs,
     * hostnames, and octal/leading-zero encodings).
     */
    internal fun isRfc1918OrLoopbackIpv4(rawHost: String?): Boolean {
        val host = rawHost?.trim().orEmpty()
        val parts = host.split('.')
        if (parts.size != 4) return false
        val octets = IntArray(4)
        for (i in 0 until 4) {
            val part = parts[i]
            if (!STRICT_DECIMAL_OCTET_REGEX.matches(part)) return false
            val v = part.toIntOrNull() ?: return false
            if (v !in 0..255) return false
            octets[i] = v
        }
        val a = octets[0]
        val b = octets[1]
        return a == 10 ||
            (a == 172 && b in 16..31) ||
            (a == 192 && b == 168) ||
            a == 127
    }

    /**
     * Strict LAN origin URL validator (`RT-R1-07`):
     * Accepts ONLY `https://<rfc1918-or-loopback-ipv4>:<1..65535>` with empty/`/` path,
     * empty query/fragment, and no userinfo/`@`.
     */
    fun isSafeLanOriginUrl(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.contains('@') || trimmed.contains('\\')) return false
        return runCatching {
            val uri = java.net.URI(trimmed)
            if (uri.scheme?.lowercase() != "https") return@runCatching false
            if (uri.rawUserInfo != null) return@runCatching false
            if (uri.port !in 1..65535) return@runCatching false
            val path = uri.rawPath.orEmpty()
            if (path.isNotEmpty() && path != "/") return@runCatching false
            if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) return@runCatching false
            isRfc1918OrLoopbackIpv4(uri.host)
        }.getOrDefault(false)
    }

    /**
     * Strict Discovery remoteUrl host allowlist (RT-AUTH-03 / Medium Gap iii / RT-UPD-06):
     * - Strictly https:// with default port only (-1 or 443), no userinfo or `@`, no non-root path, no query/fragment.
     * - When `pinnedCustomHost` is non-blank, allows ONLY exact `host == pinned` (public DNS hostname, no fallback to `*.trycloudflare.com`).
     * - Otherwise requires `^[a-z0-9][a-z0-9-]{1,62}\.trycloudflare\.com$`.
     */
    fun isSafeDiscoveryRemoteUrl(rawUrl: String, pinnedCustomHost: String? = null): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.contains('@') || trimmed.contains('\\')) return false
        return runCatching {
            val uri = java.net.URI(trimmed)
            val scheme = uri.scheme?.lowercase() ?: return@runCatching false
            if (scheme != "https") return@runCatching false
            if (uri.rawUserInfo != null) return@runCatching false
            if (uri.port != -1 && uri.port != 443) return@runCatching false
            val path = uri.rawPath.orEmpty()
            if (path.isNotEmpty() && path != "/") return@runCatching false
            if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) return@runCatching false
            val host = uri.host?.lowercase() ?: return@runCatching false
            if (!isSafePublicDnsHostname(host)) return@runCatching false
            val pinned = pinnedCustomHost?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            if (pinned != null) {
                return@runCatching host == pinned
            }
            TRYCLOUDFLARE_HOST_REGEX.matches(host)
        }.getOrDefault(false)
    }

    /**
     * Strict GitHub Gist discovery URL allowlist (RT-UPD-06):
     * Allows ONLY `https://api.github.com/gists/<hexId>` or
     * `https://gist.githubusercontent.com/<owner>/<hexId>/raw/...`
     * with default HTTPS port, no userinfo/`@`, no query/fragment, and no path traversal.
     */
    fun isSafeDiscoveryGistUrl(rawUrl: String): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.contains('@') || trimmed.contains('\\')) return false
        return runCatching {
            val uri = java.net.URI(trimmed)
            val scheme = uri.scheme?.lowercase() ?: return@runCatching false
            if (scheme != "https") return@runCatching false
            if (uri.rawUserInfo != null) return@runCatching false
            if (uri.port != -1 && uri.port != 443) return@runCatching false
            if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) return@runCatching false
            val host = uri.host?.lowercase() ?: return@runCatching false
            val rawPath = uri.rawPath.orEmpty()
            if (
                rawPath.contains("..") ||
                rawPath.contains("%2e", ignoreCase = true) ||
                rawPath.contains("%2f", ignoreCase = true)
            ) {
                return@runCatching false
            }
            val segments = rawPath.split('/').filter { it.isNotEmpty() }
            when (host) {
                "api.github.com" -> {
                    segments.size == 2 &&
                        segments[0] == "gists" &&
                        SAFE_GIST_ID_REGEX.matches(segments[1].lowercase()) &&
                        !segments[1].all { it == '0' }
                }
                "gist.githubusercontent.com" -> {
                    segments.size >= 4 &&
                        SAFE_GIST_OWNER_REGEX.matches(segments[0]) &&
                        SAFE_GIST_ID_REGEX.matches(segments[1].lowercase()) &&
                        !segments[1].all { it == '0' } &&
                        segments[2] == "raw" &&
                        segments.drop(3).all { seg ->
                            seg.isNotEmpty() && seg != "." && seg != ".." && !seg.contains(':')
                        }
                }
                else -> false
            }
        }.getOrDefault(false)
    }

    /**
     * Strict validation for remote endpoint URLs discovered via signed `ARL Relay Discovery v1`
     * events or `ag2://` hints (`RT-R1-03`):
     * - Rejects cleartext `http://` unless `allowLoopbackHttpForTest == true` AND host is loopback (`127.0.0.1` / `localhost`).
     * - Enforces default HTTPS port (`-1` or `443`), empty userinfo, empty query/fragment, empty/`/` path,
     *   and public multi-label DNS hostname (rejects `localhost`, `.local`, `.internal`, and all IPv4/IPv6/hex/octal IP literals).
     * - When `pinnedCustomHost` is non-blank, requires exact `host == pinnedCustomHost`; otherwise requires `*.trycloudflare.com`.
     */
    fun isSafeRelayRemoteUrl(
        rawUrl: String,
        pinnedCustomHost: String? = null,
        allowLoopbackHttpForTest: Boolean = false
    ): Boolean {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty() || trimmed.contains('@') || trimmed.contains('\\')) return false
        return runCatching {
            val uri = java.net.URI(trimmed)
            val scheme = uri.scheme?.lowercase() ?: return@runCatching false
            if (uri.rawUserInfo != null) return@runCatching false
            val path = uri.rawPath.orEmpty()
            if (path.isNotEmpty() && path != "/") return@runCatching false
            if (!uri.rawQuery.isNullOrEmpty() || !uri.rawFragment.isNullOrEmpty()) return@runCatching false
            val host = uri.host?.lowercase() ?: return@runCatching false
            if (scheme == "http") {
                return@runCatching allowLoopbackHttpForTest &&
                    (host == "127.0.0.1" || host == "localhost") &&
                    (uri.port == -1 || uri.port in 1..65535)
            }
            if (scheme != "https") return@runCatching false
            if (uri.port != -1 && uri.port != 443) return@runCatching false
            if (!isSafePublicDnsHostname(host)) return@runCatching false
            val pinned = pinnedCustomHost?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
            if (pinned != null) {
                return@runCatching host == pinned
            }
            TRYCLOUDFLARE_HOST_REGEX.matches(host)
        }.getOrDefault(false)
    }

    /**
     * Derives the deterministic 6-digit SAS verification code shared by phone and laptop
     * BEFORE the operator confirms pairing on the laptop (RT-CODE-2 / QA-B1).
     * Canonical cross-stack formula: SHA-256("${pairCode.trim()}|${deviceName}") -> unsigned BE uint32 % 1_000_000.
     */
    fun computePairingSasCode(pairCode: String, deviceName: String): String {
        val input = "${pairCode.trim()}|$deviceName"
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(StandardCharsets.UTF_8))
        val uint32Be: Long =
            ((digest[0].toLong() and 0xFFL) shl 24) or
            ((digest[1].toLong() and 0xFFL) shl 16) or
            ((digest[2].toLong() and 0xFFL) shl 8) or
            (digest[3].toLong() and 0xFFL)
        return (uint32Be % 1_000_000L).toString().padStart(6, '0')
    }

    private val IPV4_LITERAL_REGEX = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    private data class CachedDnsEntry(
        val addresses: List<InetAddress>,
        val expiresAtMs: Long
    )

    private val dohCache = ConcurrentHashMap<String, CachedDnsEntry>()

    fun clearDohCache() {
        dohCache.clear()
    }

    // Bootstrap HTTPS client using raw IPv4 DoH endpoints (8.8.8.8 & 1.1.1.1) — zero DNS dependency!
    private val dohBootstrapClient: OkHttpClient by lazy {
        val tlsSpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
            .build()
        OkHttpClient.Builder()
            .connectionSpecs(listOf(tlsSpec))
            .dns(Dns.SYSTEM)
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .callTimeout(5, TimeUnit.SECONDS)
            .build()
    }

    internal fun parseDnsJsonIpv4Answers(rawJson: String): List<String> {
        return runCatching {
            val root = WireJson.parseToJsonElement(rawJson).jsonObject
            val status = root["Status"]?.jsonPrimitive?.intOrNull ?: -1
            if (status != 0) return emptyList()
            val answers = root["Answer"] as? JsonArray ?: return emptyList()
            answers.mapNotNull { elem ->
                val obj = elem as? JsonObject ?: return@mapNotNull null
                val type = obj["type"]?.jsonPrimitive?.intOrNull
                val data = obj["data"]?.jsonPrimitive?.content?.trim()
                if (type == 1 && !data.isNullOrEmpty() && IPV4_LITERAL_REGEX.matches(data)) {
                    data
                } else {
                    null
                }
            }.distinct()
        }.getOrDefault(emptyList())
    }

    internal fun ipv4ToInetAddress(hostname: String, ipv4: String): InetAddress? {
        val parts = ipv4.split('.')
        if (parts.size != 4) return null
        val bytes = ByteArray(4)
        for (i in 0..3) {
            val n = parts[i].toIntOrNull() ?: return null
            if (n !in 0..255) return null
            bytes[i] = n.toByte()
        }
        return runCatching { InetAddress.getByAddress(hostname, bytes) }.getOrNull()
    }

    private fun queryDohIpv4(hostname: String): List<InetAddress> {
        val endpoints = listOf(
            "https://8.8.8.8/resolve".toHttpUrl().newBuilder()
                .addQueryParameter("name", hostname)
                .addQueryParameter("type", "A")
                .build(),
            "https://1.1.1.1/dns-query".toHttpUrl().newBuilder()
                .addQueryParameter("name", hostname)
                .addQueryParameter("type", "A")
                .build()
        )
        for (attempt in 1..2) {
            for (url in endpoints) {
                val resolved = runCatching {
                    val req = Request.Builder()
                        .url(url)
                        .header("Accept", "application/dns-json")
                        .get()
                        .build()
                    dohBootstrapClient.newCall(req).execute().use { resp ->
                        if (!resp.isSuccessful) return@use emptyList()
                        val body = resp.body?.string().orEmpty()
                        parseDnsJsonIpv4Answers(body).mapNotNull { ip ->
                            ipv4ToInetAddress(hostname, ip)
                        }
                    }
                }.getOrDefault(emptyList())

                if (resolved.isNotEmpty()) {
                    return resolved
                }
            }
            if (attempt == 1) {
                try {
                    Thread.sleep(1_200L)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    break
                }
            }
        }
        return emptyList()
    }

    /**
     * Resilient DNS resolver that bypasses ISP/router NXDOMAIN blocks on `*.trycloudflare.com`
     * via direct IP-based DNS-over-HTTPS (`8.8.8.8` & `1.1.1.1`), with automatic fallback.
     */
    private val resilientDohDns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val cleanHost = hostname.trim().lowercase()
            if (
                cleanHost.isEmpty() ||
                cleanHost == "localhost" ||
                cleanHost.endsWith(".local") ||
                IPV4_LITERAL_REGEX.matches(cleanHost) ||
                cleanHost.contains(':')
            ) {
                return Dns.SYSTEM.lookup(hostname)
            }

            val now = System.currentTimeMillis()
            dohCache[cleanHost]?.let { cached ->
                if (now < cached.expiresAtMs && cached.addresses.isNotEmpty()) {
                    return cached.addresses
                }
            }

            val preferDohFirst = cleanHost.endsWith(".trycloudflare.com")
            if (preferDohFirst) {
                val dohAddrs = queryDohIpv4(cleanHost)
                if (dohAddrs.isNotEmpty()) {
                    dohCache[cleanHost] = CachedDnsEntry(dohAddrs, now + 120_000L)
                    return dohAddrs
                }
                return Dns.SYSTEM.lookup(hostname)
            }

            return try {
                val sysAddrs = Dns.SYSTEM.lookup(hostname)
                if (sysAddrs.isNotEmpty()) sysAddrs else throw UnknownHostException(hostname)
            } catch (sysErr: UnknownHostException) {
                val dohAddrs = queryDohIpv4(cleanHost)
                if (dohAddrs.isNotEmpty()) {
                    dohCache[cleanHost] = CachedDnsEntry(dohAddrs, now + 120_000L)
                    dohAddrs
                } else {
                    throw sysErr
                }
            }
        }
    }

    /**
     * Split TLS client factory (RT-05):
     * - Remote tunnels (Cloudflare Universal SSL / Tailscale Serve) use Android system CAs + TLS 1.3/1.2
     *   with ZERO leaf certificate pinning + built-in DoH DNS fallback so ISP DNS blocks never break pairing.
     */
    fun createRemoteOkHttpClient(): OkHttpClient {
        val tlsSpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
            .build()

        return OkHttpClient.Builder()
            .connectionSpecs(listOf(tlsSpec, ConnectionSpec.CLEARTEXT))
            .dns(resilientDohDns)
            .pingInterval(25, TimeUnit.SECONDS)
            .connectTimeout(12, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS) // Required for persistent WebSockets
            .writeTimeout(15, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()
    }

    /**
     * Split TLS client factory for LAN (RT-05):
     * - When `lanSpkiSha256` is provided from the QR pairing code, enforces a strict single-SPKI
     *   X509TrustManager matching ONLY the exact pinned self-signed Bridge public key (NEVER trust-all!).
     * - When `lanSpkiSha256` is absent, falls back to standard system CA validation.
     * - When `socketFactory` (e.g. physical Wi-Fi `Network.socketFactory`) is supplied, binds LAN TCP
     *   sockets directly to Wi-Fi so home LAN connects even while Android VpnService (`tun0`) is active.
     */
    fun createLanOkHttpClient(
        lanSpkiSha256: String?,
        socketFactory: SocketFactory? = null
    ): OkHttpClient {
        val normalizedPin = normalizeSpkiPin(lanSpkiSha256)
        if (normalizedPin == null) {
            val base = createRemoteOkHttpClient()
            return if (socketFactory != null) {
                base.newBuilder().socketFactory(socketFactory).build()
            } else {
                base
            }
        }

        val trustManager = SingleSpkiTrustManager(normalizedPin)
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(null, arrayOf(trustManager), SecureRandom())

        // Hostname verifier accepts direct LAN IP only when leaf SPKI matches in constant time
        val pinnedHostVerifier = HostnameVerifier { _, session ->
            val peer = session.peerCertificates.firstOrNull() as? X509Certificate ?: return@HostnameVerifier false
            val actualBytes = computeSpkiSha256(peer).toByteArray(StandardCharsets.UTF_8)
            val expectedBytes = normalizedPin.toByteArray(StandardCharsets.UTF_8)
            MessageDigest.isEqual(actualBytes, expectedBytes)
        }

        val builder = OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .hostnameVerifier(pinnedHostVerifier)
            .pingInterval(25, TimeUnit.SECONDS)
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)

        if (socketFactory != null) {
            builder.socketFactory(socketFactory)
        }
        return builder.build()
    }

    fun normalizeSpkiPin(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val stripped = raw.trim().removePrefix("sha256/").trim()
        return stripped.takeIf { it.length in 40..64 }
    }

    fun computeSpkiSha256(cert: X509Certificate): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        return Base64.getEncoder().encodeToString(digest)
    }

    private class SingleSpkiTrustManager(
        private val expectedSpkiBase64: String
    ) : X509TrustManager {

        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            throw CertificateException("Client certificates are not accepted")
        }

        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
            if (chain.isNullOrEmpty()) {
                throw CertificateException("Empty server certificate chain")
            }
            val leaf = chain[0]
            leaf.checkValidity()
            val actualPin = computeSpkiSha256(leaf)
            if (!MessageDigest.isEqual(actualPin.toByteArray(), expectedSpkiBase64.toByteArray())) {
                throw CertificateException("LAN server SPKI pin mismatch")
            }
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}
