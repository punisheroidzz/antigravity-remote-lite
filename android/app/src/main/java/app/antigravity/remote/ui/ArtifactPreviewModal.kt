package app.antigravity.remote.ui

import android.annotation.SuppressLint
import android.net.Uri
import android.net.http.SslError
import android.os.Message
import android.view.View
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.GeolocationPermissions
import android.webkit.JsPromptResult
import android.webkit.JsResult
import android.webkit.PermissionRequest
import android.webkit.RenderProcessGoneDetail
import android.webkit.SslErrorHandler
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.animate
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import app.antigravity.remote.R
import app.antigravity.remote.data.ArtifactPreviewDto
import app.antigravity.remote.network.ImageCompressor
import app.antigravity.remote.security.SecuritySanitizer
import app.antigravity.remote.ui.theme.LocalEditorialPalette
import app.antigravity.remote.viewmodel.ArtifactPreviewSheetState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.abs
import kotlin.math.roundToInt

internal const val MAX_ARTIFACT_IMAGE_BASE64_CHARS = 7_000_000
internal const val MAX_ARTIFACT_IMAGE_DECODED_BYTES = 5 * 1024 * 1024

internal enum class ArtifactWebViewDecision {
    SERVE_VIRTUAL_HTML,
    ALLOW_NETWORK_OR_DATA_SUBRESOURCE,
    BLOCK_403
}

/**
 * Pure JVM-testable WebView request classifier invoked by `HardenedArtifactWebView.shouldInterceptRequest`.
 * - `SERVE_VIRTUAL_HTML`: strictly `GET` main-frame requests to `https://artifact.invalid/__preview__.html(?v=<digits>)`.
 * - `ALLOW_NETWORK_OR_DATA_SUBRESOURCE`: strictly `GET` non-main-frame requests to the allowlisted Tailwind CDN
 *   or safe non-executable raster image / font `data:` URIs.
 * - `BLOCK_403`: every other request (including main-frame `data:text/html`, external origins, `file://`,
 *   `content://`, `POST`, etc.) is denied fail-closed with HTTP 403.
 */
internal fun classifyArtifactWebViewRequest(
    method: String?,
    url: String?,
    isForMainFrame: Boolean
): ArtifactWebViewDecision {
    if (method == null || !method.equals("GET", ignoreCase = true)) {
        return ArtifactWebViewDecision.BLOCK_403
    }
    if (isForMainFrame) {
        return if (SecuritySanitizer.isVirtualArtifactDocumentUrl(url)) {
            ArtifactWebViewDecision.SERVE_VIRTUAL_HTML
        } else {
            ArtifactWebViewDecision.BLOCK_403
        }
    }
    return if (
        SecuritySanitizer.isAllowedWebViewSubresourceUrl(url) ||
        SecuritySanitizer.isSafeInlineDataSubresourceUrl(url)
    ) {
        ArtifactWebViewDecision.ALLOW_NETWORK_OR_DATA_SUBRESOURCE
    } else {
        ArtifactWebViewDecision.BLOCK_403
    }
}

/**
 * Pure JVM-testable subresource allowlist gate preserved for compatibility.
 * Permits ONLY `GET` requests to the exact allowlisted Tailwind CDN script.
 */
internal fun isAllowedArtifactWebViewRequest(method: String?, url: String?): Boolean {
    if (method == null || !method.equals("GET", ignoreCase = true)) return false
    return SecuritySanitizer.isAllowedWebViewSubresourceUrl(url)
}

/**
 * Pure JVM-testable bounded Base64 decoder for `kind == "image"` artifact previews.
 * Enforces strict pre-decode length and post-decode byte caps (`<= 5 MiB`) so malformed
 * or oversized payloads fail closed cleanly without crashing or OOMing the UI.
 */
internal fun decodeBoundedArtifactImageBase64(
    base64Data: String?,
    maxDecodedBytes: Int = MAX_ARTIFACT_IMAGE_DECODED_BYTES
): ByteArray? {
    val clean = base64Data?.trim().orEmpty()
    if (clean.isEmpty() || clean.length > MAX_ARTIFACT_IMAGE_BASE64_CHARS) return null
    val compact = if (clean.indexOf('\n') >= 0 || clean.indexOf('\r') >= 0) {
        buildString(clean.length) {
            for (ch in clean) {
                if (ch != '\n' && ch != '\r') append(ch)
            }
        }
    } else {
        clean
    }
    if (compact.isEmpty()) return null
    val decoded = runCatching { Base64.getDecoder().decode(compact) }.getOrNull() ?: return null
    if (decoded.isEmpty() || decoded.size > maxDecodedBytes) return null
    return decoded
}

/**
 * Full-screen sandboxed Artifact & Mockup Preview Modal (Feature 6).
 * - `html`: renders inside `HardenedArtifactWebView` with fail-closed CSP, 403 default-deny
 *   network gate, zero JS bridge, live Dark/Light preview toggle, and full `destroy()` teardown.
 * - `markdown`: renders via native `MarkdownMessageBody` (read-only).
 * - `image`: decodes bounded `<= 5 MiB` Base64 off the main thread into a pinch-zoom `1×/2×` viewer.
 */
@Composable
fun ArtifactPreviewModal(
    state: ArtifactPreviewSheetState,
    appIsDarkTheme: Boolean,
    onRetry: (artifactId: String, fallbackTitle: String) -> Unit,
    onOpenNestedArtifact: (artifactId: String, fallbackTitle: String) -> Unit,
    onLoadArtifactImageBytes: (suspend (String) -> ByteArray?)? = null,
    onDismiss: () -> Unit
) {
    if (state is ArtifactPreviewSheetState.Closed) return

    val editorial = LocalEditorialPalette.current
    val activeArtifactId = when (state) {
        is ArtifactPreviewSheetState.Loading -> state.artifactId
        is ArtifactPreviewSheetState.Ready -> state.preview.artifactId
        is ArtifactPreviewSheetState.Error -> state.artifactId
        ArtifactPreviewSheetState.Closed -> ""
    }
    var previewDark by rememberSaveable(activeArtifactId) { mutableStateOf(appIsDarkTheme) }
    var webViewCrashCount by remember(activeArtifactId) { mutableIntStateOf(0) }
    var webViewCrashed by remember(activeArtifactId) { mutableStateOf(false) }
    var webViewUnavailable by remember(activeArtifactId) { mutableStateOf(false) }

    val readyPreview = (state as? ArtifactPreviewSheetState.Ready)?.preview
    val fallbackTitleStr = stringResource(R.string.artifact_preview_fallback_title)
    val headerIcon = when {
        readyPreview?.isHtml == true -> "📊"
        readyPreview?.isImage == true -> "🖼"
        else -> "📄"
    }
    val headerTitle = when (state) {
        is ArtifactPreviewSheetState.Ready -> state.preview.title.ifBlank { state.preview.fileName.ifBlank { fallbackTitleStr } }
        is ArtifactPreviewSheetState.Loading -> state.fallbackTitle.ifBlank { fallbackTitleStr }
        is ArtifactPreviewSheetState.Error -> state.fallbackTitle.ifBlank { fallbackTitleStr }
        ArtifactPreviewSheetState.Closed -> ""
    }
    val headerSubtitle = when {
        readyPreview?.isHtml == true -> stringResource(R.string.artifact_sub_html)
        readyPreview?.isImage == true -> stringResource(R.string.artifact_sub_image)
        readyPreview?.isMarkdown == true -> stringResource(R.string.artifact_sub_markdown)
        state is ArtifactPreviewSheetState.Loading -> stringResource(R.string.artifact_sub_loading)
        else -> stringResource(R.string.artifact_sub_generic)
    }
    val footerBadge = when {
        readyPreview?.isHtml == true -> "HTML ✓"
        readyPreview?.isImage == true -> "IMG ✓"
        readyPreview?.isMarkdown == true -> "MD ✓"
        else -> "SANDBOX"
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
            dismissOnBackPress = true,
            dismissOnClickOutside = false
        )
    ) {
        BackHandler(onBack = onDismiss)

        Surface(
            color = editorial.bg,
            modifier = Modifier.fillMaxSize()
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                // Top Header Bar
                Surface(
                    color = editorial.surface,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.statusBarsPadding()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = editorial.accentSoft,
                                modifier = Modifier.size(34.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Text(text = headerIcon, fontSize = 16.sp)
                                }
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = headerTitle,
                                    style = MaterialTheme.typography.titleSmall.copy(fontSize = 13.5.sp),
                                    color = editorial.text,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = headerSubtitle,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = editorial.textMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            if (readyPreview?.isHtml == true) {
                                Surface(
                                    onClick = { previewDark = !previewDark },
                                    shape = RoundedCornerShape(10.dp),
                                    color = editorial.surface2,
                                    border = BorderStroke(1.dp, editorial.borderStrong)
                                ) {
                                    Text(
                                        text = if (previewDark) {
                                            stringResource(R.string.theme_light)
                                        } else {
                                            stringResource(R.string.theme_dark)
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = editorial.text,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)
                                    )
                                }
                            }
                            Surface(
                                onClick = onDismiss,
                                shape = RoundedCornerShape(10.dp),
                                color = editorial.accent
                            ) {
                                Text(
                                    text = stringResource(R.string.artifact_close_btn),
                                    style = MaterialTheme.typography.labelMedium,
                                    color = editorial.accentFg,
                                    modifier = Modifier.padding(horizontal = 11.dp, vertical = 7.dp)
                                )
                            }
                        }
                        HorizontalDivider(color = editorial.border)
                    }
                }

                // Preview Body
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .background(editorial.bg)
                ) {
                    when (state) {
                        is ArtifactPreviewSheetState.Loading -> {
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(24.dp),
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.Center
                            ) {
                                CircularProgressIndicator(
                                    color = editorial.accent,
                                    strokeWidth = 2.5.dp,
                                    modifier = Modifier.size(32.dp)
                                )
                                Spacer(modifier = Modifier.height(12.dp))
                                Text(
                                    text = stringResource(R.string.artifact_loading_body),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = editorial.textMuted
                                )
                            }
                        }

                        is ArtifactPreviewSheetState.Error -> {
                            Box(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(24.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(18.dp),
                                    color = editorial.surface,
                                    border = BorderStroke(1.dp, editorial.borderStrong),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(
                                        modifier = Modifier.padding(20.dp),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                        verticalArrangement = Arrangement.spacedBy(12.dp)
                                    ) {
                                        Text(
                                            text = stringResource(R.string.artifact_error_title),
                                            style = MaterialTheme.typography.titleSmall,
                                            color = editorial.text,
                                            textAlign = TextAlign.Center
                                        )
                                        Text(
                                            text = state.message,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = editorial.textMuted,
                                            textAlign = TextAlign.Center
                                        )
                                        Row(
                                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                                        ) {
                                            OutlinedButton(
                                                onClick = onDismiss,
                                                shape = RoundedCornerShape(12.dp)
                                            ) {
                                                Text(stringResource(R.string.action_close))
                                            }
                                            Button(
                                                onClick = { onRetry(state.artifactId, state.fallbackTitle) },
                                                shape = RoundedCornerShape(12.dp),
                                                colors = ButtonDefaults.buttonColors(
                                                    containerColor = editorial.accent,
                                                    contentColor = editorial.accentFg
                                                )
                                            ) {
                                                Text(stringResource(R.string.action_retry))
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        is ArtifactPreviewSheetState.Ready -> {
                            val preview = state.preview
                            when {
                                preview.isHtml -> {
                                    if (webViewCrashed || webViewUnavailable) {
                                        val titleRes = if (webViewUnavailable) {
                                            R.string.artifact_webview_unavailable_title
                                        } else {
                                            R.string.artifact_crash_title
                                        }
                                        val bodyRes = if (webViewUnavailable) {
                                            R.string.artifact_webview_unavailable_body
                                        } else {
                                            R.string.artifact_crash_body
                                        }
                                        Box(
                                            modifier = Modifier
                                                .fillMaxSize()
                                                .padding(24.dp),
                                            contentAlignment = Alignment.Center
                                        ) {
                                            Surface(
                                                shape = RoundedCornerShape(18.dp),
                                                color = editorial.surface,
                                                border = BorderStroke(1.dp, editorial.honeyBorder),
                                                modifier = Modifier.fillMaxWidth()
                                            ) {
                                                Column(
                                                    modifier = Modifier.padding(20.dp),
                                                    horizontalAlignment = Alignment.CenterHorizontally,
                                                    verticalArrangement = Arrangement.spacedBy(12.dp)
                                                ) {
                                                    Text(
                                                        text = stringResource(titleRes),
                                                        style = MaterialTheme.typography.titleSmall,
                                                        color = editorial.text,
                                                        textAlign = TextAlign.Center
                                                    )
                                                    Text(
                                                        text = stringResource(bodyRes),
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = editorial.textMuted,
                                                        textAlign = TextAlign.Center
                                                    )
                                                    Button(
                                                        onClick = {
                                                            webViewCrashed = false
                                                            webViewUnavailable = false
                                                            webViewCrashCount++
                                                        },
                                                        shape = RoundedCornerShape(12.dp),
                                                        colors = ButtonDefaults.buttonColors(
                                                            containerColor = editorial.accent,
                                                            contentColor = editorial.accentFg
                                                        )
                                                    ) {
                                                        Text(stringResource(R.string.artifact_crash_reload))
                                                    }
                                                }
                                            }
                                        }
                                    } else {
                                        HardenedArtifactWebView(
                                            artifactId = "${preview.artifactId}_$webViewCrashCount",
                                            rawHtml = preview.textContent.orEmpty(),
                                            isDarkTheme = previewDark,
                                            onRenderCrash = { webViewCrashed = true },
                                            onWebViewUnavailable = { webViewUnavailable = true },
                                            modifier = Modifier.fillMaxSize()
                                        )
                                    }
                                }

                                preview.isImage -> {
                                    ArtifactImageZoomBody(
                                        preview = preview,
                                        modifier = Modifier.fillMaxSize()
                                    )
                                }

                                else -> {
                                    // CHAT-06: Key scroll state per artifact so switching/nesting resets to top
                                    key(preview.artifactId) {
                                        val mdScrollState = rememberScrollState()
                                        Column(
                                            modifier = Modifier
                                                .fillMaxSize()
                                                .verticalScroll(mdScrollState)
                                                .padding(horizontal = 16.dp, vertical = 14.dp)
                                        ) {
                                            MarkdownMessageBody(
                                                text = preview.textContent.orEmpty(),
                                                onOpenArtifactPreview = onOpenNestedArtifact,
                                                onLoadArtifactImageBytes = onLoadArtifactImageBytes
                                            )
                                            Spacer(modifier = Modifier.height(24.dp))
                                        }
                                    }
                                }
                            }
                        }

                        ArtifactPreviewSheetState.Closed -> Unit
                    }
                }

                // Security Footer Strip
                Surface(
                    color = editorial.surface,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.navigationBarsPadding()) {
                        HorizontalDivider(color = editorial.border)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 9.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = stringResource(R.string.artifact_footer_sandbox),
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                                color = editorial.textMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = footerBadge,
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 11.sp
                                ),
                                color = editorial.green
                            )
                        }
                    }
                }
            }
        }
    }
}

/**
 * Fail-closed sandboxed Android `WebView` for interactive `.html` mockup previews (Feature 6).
 * Enforces:
 * - Zero JS-to-Kotlin bridge bindings exposed to page scripts.
 * - File/content/storage/database/geolocation/cookie/multi-window/mixed-content lock-down.
 * - `shouldOverrideUrlLoading = true` (blocks all top-level navigations/redirects).
 * - `shouldInterceptRequest`: permits ONLY `GET` + `SecuritySanitizer.isAllowedWebViewSubresourceUrl`,
 *   returning empty HTTP 403 for every other origin/scheme/URI.
 * - `onReceivedSslError` -> `handler?.cancel()`.
 * - `WebChromeClient` denying JS dialogs, permissions, geolocation, file chooser, and popups.
 * - `lastLoadedKey` guard preventing reload churn on 1-second session pulse recompositions.
 * - Complete `DisposableEffect` teardown (`stopLoading`, `about:blank`, `clearHistory`, `clearCache`, `destroy`).
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
internal fun HardenedArtifactWebView(
    artifactId: String,
    rawHtml: String,
    isDarkTheme: Boolean,
    onRenderCrash: () -> Unit,
    onWebViewUnavailable: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val webViewRef = remember { mutableStateOf<WebView?>(null) }
    val lastLoadedKey = remember { mutableStateOf<Pair<String, Boolean>?>(null) }
    val docBytesRef = remember { AtomicReference<ByteArray>(ByteArray(0)) }
    val seqCounter = remember { AtomicLong(0L) }
    val hostViewContext = LocalView.current.context
    val latestOnRenderCrash by rememberUpdatedState(onRenderCrash)
    val latestOnWebViewUnavailable by rememberUpdatedState(onWebViewUnavailable)

    DisposableEffect(Unit) {
        onDispose {
            docBytesRef.set(ByteArray(0))
            webViewRef.value?.let { wv ->
                runCatching {
                    wv.stopLoading()
                    wv.loadUrl("about:blank")
                    wv.clearHistory()
                    wv.clearCache(true)
                    wv.clearFormData()
                    wv.webChromeClient = null
                    (wv.parent as? ViewGroup)?.removeView(wv)
                    wv.destroy()
                }
            }
            webViewRef.value = null
            lastLoadedKey.value = null
        }
    }

    AndroidView<View>(
        modifier = modifier.fillMaxSize(),
        factory = {
            runCatching { WebView.setWebContentsDebuggingEnabled(false) }
            // CHAT-06: Guard WebView constructor in case Android System WebView is mid-update or disabled
            runCatching {
                WebView(hostViewContext).apply {
                    setBackgroundColor(if (isDarkTheme) 0xFF191917.toInt() else 0xFFFAF9F5.toInt())
                    // Strict cookie denial
                    runCatching {
                        val cm = CookieManager.getInstance()
                        cm.setAcceptCookie(false)
                        cm.setAcceptThirdPartyCookies(this, false)
                    }
                    settings.apply {
                        javaScriptEnabled = true // Interactive HTML mockups only; strictly CSP-sandboxed
                        allowFileAccess = false
                        allowContentAccess = false
                        @Suppress("DEPRECATION")
                        allowFileAccessFromFileURLs = false
                        @Suppress("DEPRECATION")
                        allowUniversalAccessFromFileURLs = false
                        domStorageEnabled = false
                        @Suppress("DEPRECATION")
                        databaseEnabled = false
                        cacheMode = WebSettings.LOAD_NO_CACHE
                        mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                        safeBrowsingEnabled = true // minSdk is 26
                        setSupportMultipleWindows(false)
                        javaScriptCanOpenWindowsAutomatically = false
                        setGeolocationEnabled(false)
                        mediaPlaybackRequiresUserGesture = true
                        builtInZoomControls = true
                        displayZoomControls = false
                        useWideViewPort = true
                        loadWithOverviewMode = true
                    }
                    setDownloadListener { _, _, _, _, _ -> /* Downloads disabled inside read-only sandbox */ }
                    // Zero JS-to-Kotlin bridge bindings exposed!
                    webChromeClient = object : WebChromeClient() {
                        override fun onJsAlert(view: WebView?, url: String?, message: String?, result: JsResult?): Boolean {
                            result?.cancel()
                            return true
                        }

                        override fun onJsConfirm(view: WebView?, url: String?, message: String?, result: JsResult?): Boolean {
                            result?.cancel()
                            return true
                        }

                        override fun onJsPrompt(
                            view: WebView?,
                            url: String?,
                            message: String?,
                            defaultValue: String?,
                            result: JsPromptResult?
                        ): Boolean {
                            result?.cancel()
                            return true
                        }

                        override fun onJsBeforeUnload(view: WebView?, url: String?, message: String?, result: JsResult?): Boolean {
                            result?.cancel()
                            return true
                        }

                        override fun onPermissionRequest(request: PermissionRequest?) {
                            request?.deny()
                        }

                        override fun onGeolocationPermissionsShowPrompt(
                            origin: String?,
                            callback: GeolocationPermissions.Callback?
                        ) {
                            callback?.invoke(origin, false, false)
                        }

                        override fun onShowFileChooser(
                            webView: WebView?,
                            filePathCallback: ValueCallback<Array<Uri>>?,
                            fileChooserParams: FileChooserParams?
                        ): Boolean = false

                        override fun onCreateWindow(
                            view: WebView?,
                            isDialog: Boolean,
                            isUserGesture: Boolean,
                            resultMsg: Message?
                        ): Boolean = false
                    }
                    webViewClient = object : WebViewClient() {
                        override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                            // Strict read-only sandbox: block ALL top-level navigations/redirects
                            return true
                        }

                        override fun shouldInterceptRequest(
                            view: WebView?,
                            request: WebResourceRequest?
                        ): WebResourceResponse? {
                            val decision = classifyArtifactWebViewRequest(
                                method = request?.method,
                                url = request?.url?.toString(),
                                isForMainFrame = request?.isForMainFrame == true
                            )
                            return when (decision) {
                                ArtifactWebViewDecision.SERVE_VIRTUAL_HTML -> WebResourceResponse(
                                    "text/html",
                                    "utf-8",
                                    200,
                                    "OK",
                                    mapOf(
                                        "Cache-Control" to "no-store",
                                        "Content-Security-Policy" to SecuritySanitizer.ARTIFACT_CSP_HEADER_VALUE,
                                        "X-Content-Type-Options" to "nosniff"
                                    ),
                                    ByteArrayInputStream(docBytesRef.get())
                                )

                                ArtifactWebViewDecision.ALLOW_NETWORK_OR_DATA_SUBRESOURCE -> null

                                ArtifactWebViewDecision.BLOCK_403 -> WebResourceResponse(
                                    "text/plain",
                                    "utf-8",
                                    403,
                                    "Forbidden",
                                    mapOf("Cache-Control" to "no-store"),
                                    ByteArrayInputStream("Blocked".toByteArray(Charsets.UTF_8))
                                )
                            }
                        }

                        override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
                            handler?.cancel()
                        }

                        override fun onRenderProcessGone(view: WebView?, detail: RenderProcessGoneDetail?): Boolean {
                            latestOnRenderCrash()
                            return true
                        }
                    }
                    webViewRef.value = this
                }
            }.getOrElse {
                View(hostViewContext).apply {
                    post { latestOnWebViewUnavailable() }
                }
            }
        },
        update = { view ->
            val wv = view as? WebView ?: return@AndroidView
            val key = artifactId to isDarkTheme
            if (lastLoadedKey.value != key) {
                lastLoadedKey.value = key
                wv.setBackgroundColor(if (isDarkTheme) 0xFF191917.toInt() else 0xFFFAF9F5.toInt())
                val wrappedDoc = SecuritySanitizer.buildSandboxedArtifactHtmlDocument(
                    rawHtml = rawHtml,
                    isDarkTheme = isDarkTheme
                )
                docBytesRef.set(wrappedDoc.toByteArray(Charsets.UTF_8))
                val loadSeq = seqCounter.incrementAndGet()
                wv.loadUrl("${SecuritySanitizer.ARTIFACT_WEBVIEW_DOC_URL}?v=$loadSeq")
            }
        }
    )
}

private sealed class ArtifactImageState {
    data object Decoding : ArtifactImageState()
    data class Ready(val bitmap: ImageBitmap, val formatLabel: String, val sizeKb: Int) : ArtifactImageState()
    data object Failed : ArtifactImageState()
}

@Composable
private fun ArtifactImageZoomBody(
    preview: ArtifactPreviewDto,
    modifier: Modifier = Modifier
) {
    val editorial = LocalEditorialPalette.current
    val locales = LocalConfiguration.current.locales
    val isRussian = !locales.isEmpty && locales[0]?.language.equals("ru", ignoreCase = true)
    val decodeState by produceState<ArtifactImageState>(
        initialValue = ArtifactImageState.Decoding,
        key1 = preview.artifactId,
        key2 = preview.base64Data,
        key3 = isRussian
    ) {
        value = withContext(Dispatchers.Default) {
            val bytes = decodeBoundedArtifactImageBase64(preview.base64Data)
                ?: return@withContext ArtifactImageState.Failed
            val bmp = ImageCompressor.decodeDisplayBitmap(bytes, ImageCompressor.MAX_EDGE_PX)?.asImageBitmap()
                ?: return@withContext ArtifactImageState.Failed
            ArtifactImageState.Ready(
                bitmap = bmp,
                formatLabel = detectImageFormatLabel(bytes, isRussian = isRussian),
                sizeKb = (bytes.size / 1024).coerceAtLeast(1)
            )
        }
    }

    val ready = decodeState as? ArtifactImageState.Ready
    val latestBitmap by rememberUpdatedState(ready?.bitmap)
    var scale by remember(preview.artifactId) { mutableFloatStateOf(1f) }
    var offset by remember(preview.artifactId) { mutableStateOf(Offset.Zero) }
    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    var zoomAnimJob by remember(preview.artifactId) { mutableStateOf<Job?>(null) }
    val coroutineScope = rememberCoroutineScope()

    fun animateZoomTo(targetScale: Float, targetOffset: Offset) {
        zoomAnimJob?.cancel()
        val startScale = scale
        val startOffset = offset
        zoomAnimJob = coroutineScope.launch {
            animate(
                initialValue = 0f,
                targetValue = 1f,
                animationSpec = tween(durationMillis = 180)
            ) { fraction, _ ->
                scale = startScale + (targetScale - startScale) * fraction
                offset = Offset(
                    x = startOffset.x + (targetOffset.x - startOffset.x) * fraction,
                    y = startOffset.y + (targetOffset.y - startOffset.y) * fraction
                )
            }
        }
    }

    val toggleZoom: (Offset?) -> Unit = { tapPoint ->
        if (scale > 1.08f) {
            animateZoomTo(1f, Offset.Zero)
        } else {
            val targetScale = 2f
            val bmp = latestBitmap
            val targetOffset = if (tapPoint != null && viewportSize.width > 0 && viewportSize.height > 0) {
                val rawX = (viewportSize.width * 0.5f - tapPoint.x) * (targetScale - 1f)
                val rawY = (viewportSize.height * 0.5f - tapPoint.y) * (targetScale - 1f)
                val (cx, cy) = computeBoundedZoomPan(
                    viewportWidth = viewportSize.width.toFloat(),
                    viewportHeight = viewportSize.height.toFloat(),
                    imageWidth = (bmp?.width ?: 0).toFloat(),
                    imageHeight = (bmp?.height ?: 0).toFloat(),
                    scale = targetScale,
                    targetOffsetX = rawX,
                    targetOffsetY = rawY
                )
                Offset(cx, cy)
            } else {
                Offset.Zero
            }
            animateZoomTo(targetScale, targetOffset)
        }
    }

    val zoomBadgeText = when {
        scale <= 1.05f -> "1×"
        abs(scale - 2f) <= 0.15f -> "2×"
        else -> "${(scale * 10f).roundToInt() / 10f}×"
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(Color(0xFF0E0E0D))
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (ready != null) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = stringResource(
                        R.string.artifact_image_meta,
                        ready.formatLabel,
                        ready.bitmap.width,
                        ready.bitmap.height,
                        ready.sizeKb
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = Color.White.copy(alpha = 0.78f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Surface(
                    onClick = { toggleZoom(null) },
                    shape = RoundedCornerShape(10.dp),
                    color = Color.White.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, Color.White.copy(alpha = 0.22f))
                ) {
                    Text(
                        text = zoomBadgeText,
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace,
                        color = Color.White,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                    )
                }
            }
        }

        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(Color.Black)
                .onSizeChanged { viewportSize = it }
                .pointerInput(preview.artifactId) {
                    detectTapGestures(onDoubleTap = { tapOffset -> toggleZoom(tapOffset) })
                }
                .pointerInput(preview.artifactId) {
                    detectTransformGestures { centroid, pan, zoom, _ ->
                        zoomAnimJob?.cancel()
                        val prevScale = scale
                        val nextScale = (prevScale * zoom).coerceIn(1f, 4f)
                        if (nextScale <= 1.02f) {
                            scale = 1f
                            offset = Offset.Zero
                        } else {
                            val centerX = viewportSize.width * 0.5f
                            val centerY = viewportSize.height * 0.5f
                            val zoomRatio = nextScale / prevScale
                            val rawX = (offset.x - (centroid.x - centerX)) * zoomRatio + (centroid.x - centerX) + pan.x
                            val rawY = (offset.y - (centroid.y - centerY)) * zoomRatio + (centroid.y - centerY) + pan.y
                            val bmp = latestBitmap
                            val (clampedX, clampedY) = computeBoundedZoomPan(
                                viewportWidth = viewportSize.width.toFloat(),
                                viewportHeight = viewportSize.height.toFloat(),
                                imageWidth = (bmp?.width ?: 0).toFloat(),
                                imageHeight = (bmp?.height ?: 0).toFloat(),
                                scale = nextScale,
                                targetOffsetX = rawX,
                                targetOffsetY = rawY
                            )
                            scale = nextScale
                            offset = Offset(clampedX, clampedY)
                        }
                    }
                },
            contentAlignment = Alignment.Center
        ) {
            when (val st = decodeState) {
                is ArtifactImageState.Ready -> {
                    Image(
                        bitmap = st.bitmap,
                        contentDescription = preview.title.ifBlank { stringResource(R.string.artifact_image_cd) },
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxSize()
                            .graphicsLayer(
                                scaleX = scale,
                                scaleY = scale,
                                translationX = offset.x,
                                translationY = offset.y
                            )
                    )
                }

                is ArtifactImageState.Decoding -> {
                    CircularProgressIndicator(
                        color = editorial.accent,
                        strokeWidth = 2.5.dp,
                        modifier = Modifier.size(32.dp)
                    )
                }

                is ArtifactImageState.Failed -> {
                    Text(
                        text = stringResource(R.string.artifact_image_decode_failed),
                        style = MaterialTheme.typography.bodyMedium,
                        color = Color.White.copy(alpha = 0.8f),
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            }
        }
    }
}
