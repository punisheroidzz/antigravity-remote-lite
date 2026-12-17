package app.antigravity.remote.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animate
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.calculateCentroid
import androidx.compose.foundation.gestures.calculatePan
import androidx.compose.foundation.gestures.calculateZoom
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.DisableSelection
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronLeft
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChanged
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withLink
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import app.antigravity.remote.R
import app.antigravity.remote.data.CapabilitiesDto
import app.antigravity.remote.data.ChatDisplayItem
import app.antigravity.remote.data.ChatMessageDto
import app.antigravity.remote.data.ConfigOptionDto
import app.antigravity.remote.data.DiffPayloadDto
import app.antigravity.remote.data.InlineMarkdownLinkTokenizer
import app.antigravity.remote.data.InlineMarkdownToken
import app.antigravity.remote.data.PermissionRequestDto
import app.antigravity.remote.data.RevertFilePreviewDto
import app.antigravity.remote.data.SessionPulseStatus
import app.antigravity.remote.data.SessionTimeFormatter
import app.antigravity.remote.data.SlashCommandDto
import app.antigravity.remote.data.SlashCommandsCatalog
import app.antigravity.remote.data.WindowSummaryDto
import app.antigravity.remote.network.CompressedImage
import app.antigravity.remote.network.ImageCompressor
import app.antigravity.remote.security.SecuritySanitizer
import app.antigravity.remote.ui.theme.LocalEditorialPalette
import app.antigravity.remote.viewmodel.HeldQueuedPromptUi
import app.antigravity.remote.viewmodel.MAX_STAGED_ATTACHMENTS
import app.antigravity.remote.viewmodel.RevertConfirmModalState
import app.antigravity.remote.viewmodel.canSendPromptNow
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.abs
import kotlin.math.min
import kotlin.math.roundToInt

private enum class ComposerSheetKind { MODEL_AND_EFFORT, POLICY }

/**
 * Verbatim Desktop Material Symbols UndoIcon (16x16, viewBox="0 -960 960 960").
 * Uses `addGroup(translationY = 960f)` to map SVG minY=-960 coordinates cleanly into Compose's 0..960 viewport.
 */
private val DesktopUndoIcon: ImageVector by lazy {
    val pathNodes = PathParser().parsePathString(
        "M 288.08 -220 v -60 H 575.15 q 62.62 0 107.77 -41.35 t 45.15 -102.12 " +
            "T 682.92 -525.39 T 575.15 -566.54 H 294.31 L 405.61 -455.23 l -42.15 42.15 " +
            "L 180 -596.54 L 363.46 -780 l 42.15 42.15 L 294.31 -626.54 H 575.15 " +
            "q 87.77 0 150.34 58.58 t 62.58 144.5 T 725.5 -278.77 T 575.15 -220 H 288.08 Z"
    ).toNodes()
    ImageVector.Builder(
        name = "DesktopUndoIcon",
        defaultWidth = 16.dp,
        defaultHeight = 16.dp,
        viewportWidth = 960f,
        viewportHeight = 960f,
        autoMirror = true
    ).apply {
        addGroup(translationY = 960f)
        addPath(
            pathData = pathNodes,
            fill = SolidColor(Color.Black)
        )
        clearGroup()
    }.build()
}

private data class PolicyOptionMeta(
    val id: String,
    val labelRes: Int,
    val shortLabelRes: Int,
    val descriptionRes: Int,
    val emoji: String
)

private val POLICY_OPTIONS = listOf(
    PolicyOptionMeta(
        id = "review",
        labelRes = R.string.policy_review_label,
        shortLabelRes = R.string.policy_review_short,
        descriptionRes = R.string.policy_review_desc,
        emoji = "🛡"
    ),
    PolicyOptionMeta(
        id = "default",
        labelRes = R.string.policy_default_label,
        shortLabelRes = R.string.policy_default_short,
        descriptionRes = R.string.policy_default_desc,
        emoji = "🔒"
    ),
    PolicyOptionMeta(
        id = "auto",
        labelRes = R.string.policy_auto_label,
        shortLabelRes = R.string.policy_auto_short,
        descriptionRes = R.string.policy_auto_desc,
        emoji = "✨"
    ),
    PolicyOptionMeta(
        id = "turbo",
        labelRes = R.string.policy_turbo_label,
        shortLabelRes = R.string.policy_turbo_short,
        descriptionRes = R.string.policy_turbo_desc,
        emoji = "⚡"
    )
)

@Composable
private fun isRussianLocale(): Boolean {
    val locales = LocalConfiguration.current.locales
    val lang = if (!locales.isEmpty) locales[0]?.language else null
    return lang.equals("ru", ignoreCase = true)
}

private val FALLBACK_THOUGHT_LEVELS = listOf(
    ConfigOptionDto("low", "Low"),
    ConfigOptionDto("medium", "Medium"),
    ConfigOptionDto("high", "High"),
    ConfigOptionDto("xhigh", "XHigh")
)

private val MODEL_PLACEHOLDER_PREFIX = Regex("^MODEL_PLACEHOLDER_", RegexOption.IGNORE_CASE)

/**
 * Defensive UI sanitizer: ensures raw internal `MODEL_PLACEHOLDER_*` identifiers
 * never appear on screen even if an unmapped code arrives from an older Bridge.
 */
internal fun formatModelDisplayName(
    rawModel: String,
    availableModels: List<ConfigOptionDto>,
    isRussian: Boolean = true
): String {
    val cleanRaw = rawModel.trim()
    val matched = availableModels.firstOrNull { it.id.equals(cleanRaw, ignoreCase = true) }
    val matchedName = matched?.name?.trim().orEmpty()
    if (matchedName.isNotEmpty() && !MODEL_PLACEHOLDER_PREFIX.containsMatchIn(matchedName)) {
        return matchedName
    }
    if (cleanRaw.isEmpty()) return if (isRussian) "Модель по умолчанию" else "Default model"
    if (MODEL_PLACEHOLDER_PREFIX.containsMatchIn(cleanRaw)) {
        return if (isRussian) "Модель Antigravity" else "Antigravity Model"
    }
    return cleanRaw
}

/**
 * Compact composer pill label combining short model name + thinking effort (e.g. `"Carbon · High"`).
 */
internal fun formatCompactModelAndEffortPill(
    rawModel: String,
    availableModels: List<ConfigOptionDto>,
    rawThoughtLevel: String,
    availableThoughtLevels: List<ConfigOptionDto>,
    isRussian: Boolean = true
): String {
    val fullModel = formatModelDisplayName(rawModel, availableModels, isRussian = isRussian)
    val shortModel = fullModel
        .removePrefix("Gemini 4 ")
        .removePrefix("Gemini 3 ")
        .removePrefix("Claude ")
        .trim()
        .ifBlank { fullModel }
        .take(18)
    val rawEffort = availableThoughtLevels
        .firstOrNull { it.id.equals(rawThoughtLevel, ignoreCase = true) }
        ?.name
        ?: rawThoughtLevel.ifBlank { "High" }
    val shortEffort = rawEffort
        .substringBefore(" ·")
        .trim()
        .replaceFirstChar { it.uppercase() }
        .ifBlank { "High" }
    return "$shortModel · $shortEffort"
}

/**
 * Classifies an artifact preview card icon + localized subtitle from its sanitized display label.
 */
internal fun classifyArtifactCardMeta(
    label: String,
    isRussian: Boolean = true
): Pair<String, String> {
    val lower = label.trim().lowercase()
    return when {
        lower.contains(".html") ||
            lower.contains(".htm") ||
            lower.contains("макет") ||
            lower.contains("превью") ||
            lower.contains("mockup") ||
            lower.contains("preview") ->
            "📊" to if (isRussian) "Интерактивный макет · Открыть превью ▸" else "Interactive preview · Open ▸"
        lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg") || lower.endsWith(".webp") ->
            "🖼" to if (isRussian) "Изображение · Открыть ▸" else "Image · Open ▸"
        else ->
            "📄" to if (isRussian) "Документ · Открыть превью ▸" else "Document · Open preview ▸"
    }
}

/**
 * Safely opens an allowlisted external `https://` URL in the user's browser, enforcing
 * `SecuritySanitizer.isSafeExternalHttpsUrl` and `CATEGORY_BROWSABLE` fail-closed.
 */
internal fun openSafeExternalHttpsUrl(context: Context, rawUrl: String): Boolean {
    if (!SecuritySanitizer.isSafeExternalHttpsUrl(rawUrl)) return false
    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(rawUrl)).apply {
        addCategory(Intent.CATEGORY_BROWSABLE)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    return runCatching {
        context.startActivity(intent)
        true
    }.getOrDefault(false)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(
    window: WindowSummaryDto?,
    displayItems: List<ChatDisplayItem>,
    pendingPermissions: List<PermissionRequestDto>,
    inFlightPermissionIds: Set<String>,
    capabilities: CapabilitiesDto,
    availableSlashCommands: List<SlashCommandDto>,
    stagedAttachments: List<CompressedImage>,
    heldQueuedPrompts: List<HeldQueuedPromptUi> = emptyList(),
    draftText: String = "",
    onDraftTextChange: (String) -> Unit = {},
    isCompressingImage: Boolean,
    isSendingPrompt: Boolean,
    isCreatingWindow: Boolean = false,
    isOffline: Boolean,
    isReverting: Boolean = false,
    lastActivityAtMs: Long,
    onSendPrompt: (text: String, onRestoreDraft: () -> Unit) -> Unit,
    onSendHeldPromptNow: (String) -> Unit = {},
    onEditHeldPrompt: (String) -> String? = { null },
    onRemoveHeldPrompt: (String) -> Unit = {},
    onCancelTurn: () -> Unit,
    onPickImage: () -> Unit,
    onRemoveStagedAttachment: (Int) -> Unit,
    onClearStagedAttachments: () -> Unit,
    onLoadChatPhotoBytes: suspend (String) -> ByteArray?,
    onLoadArtifactImageBytes: (suspend (String) -> ByteArray?)? = null,
    onOpenArtifactPreview: (artifactId: String, fallbackTitle: String) -> Unit,
    onRequestRevert: (ChatMessageDto) -> Unit = {},
    onShowSnackbar: (String) -> Unit = {},
    onSelectModel: (String) -> Unit,
    onSelectThoughtLevel: (String) -> Unit,
    onSelectPolicy: (String) -> Unit,
    onRespondPermission: (permId: String, optionId: String) -> Unit,
    onCreateWindow: () -> Unit,
    modifier: Modifier = Modifier
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    var draftValue by remember(window?.windowId) {
        mutableStateOf(TextFieldValue(text = draftText, selection = TextRange(draftText.length)))
    }
    LaunchedEffect(window?.windowId, draftText) {
        if (draftValue.text != draftText) {
            draftValue = TextFieldValue(text = draftText, selection = TextRange(draftText.length))
        }
    }
    var activeSheet by remember { mutableStateOf<ComposerSheetKind?>(null) }
    var lightboxGallery by remember { mutableStateOf<LightboxGalleryState?>(null) }
    val photoUiCache = remember { ChatPhotoUiCache() }
    val listState = rememberLazyListState()
    val scrollScope = rememberCoroutineScope()
    var isPinnedToBottom by remember(window?.windowId) { mutableStateOf(true) }
    var userSentScrollTick by remember { mutableLongStateOf(0L) }

    val isRunning = window?.runState == "running"
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    // CHAT-04: Bucket message bubble relative timestamps to 1-minute boundaries so 1-second
    // session pulse ticks recompose ONLY the pulse bar rather than every visible markdown bubble.
    val nowMinuteMs = remember(nowMs / 60_000L) { (nowMs / 60_000L) * 60_000L }

    // 1-second session pulse clock runs STRICTLY while active window is streaming/running
    LaunchedEffect(isRunning, window?.windowId) {
        nowMs = System.currentTimeMillis()
        if (!isRunning) return@LaunchedEffect
        while (true) {
            delay(1_000L)
            nowMs = System.currentTimeMillis()
        }
    }

    val totalItems = displayItems.size + pendingPermissions.size
    val lastContentSig = remember(displayItems) {
        when (val last = displayItems.lastOrNull()) {
            is ChatDisplayItem.MessageItem -> "${last.stableKey}_${last.message.text.length}_${last.message.effectiveUpdatedAt}"
            is ChatDisplayItem.ThoughtClusterItem -> "${last.stableKey}_${last.stepCount}_${last.updatedAt}"
            null -> ""
        }
    }

    // Track manual user scroll: unpin immediately when user drags up away from bottom;
    // re-pin automatically when scrolled back to the bottom edge.
    LaunchedEffect(listState, window?.windowId) {
        snapshotFlow {
            listState.isScrollInProgress to listState.canScrollForward
        }.collect { (scrolling, canForward) ->
            if (!canForward) {
                isPinnedToBottom = true
            } else if (scrolling) {
                isPinnedToBottom = false
            }
        }
    }

    // Scroll to bottom edge on session switch or explicit user send
    LaunchedEffect(window?.windowId, userSentScrollTick) {
        isPinnedToBottom = true
        if (totalItems > 0) {
            listState.scrollToItem(totalItems - 1, scrollOffset = 1_000_000)
        }
    }

    // During streaming thoughts/answers, ONLY follow bottom edge if pinned and user is NOT touching the list!
    LaunchedEffect(totalItems, lastContentSig) {
        if (totalItems > 0 && isPinnedToBottom && !listState.isScrollInProgress && listState.canScrollForward) {
            listState.scrollToItem(totalItems - 1, scrollOffset = 1_000_000)
        }
    }

    if (window == null) {
        Box(
            modifier = modifier
                .fillMaxSize()
                .background(editorial.bg)
                .navigationBarsPadding()
                .padding(24.dp),
            contentAlignment = Alignment.Center
        ) {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = editorial.surface,
                border = BorderStroke(1.dp, editorial.borderStrong),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = editorial.accentSoft,
                        modifier = Modifier.size(44.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Text("✦", fontSize = 22.sp, color = editorial.accent)
                        }
                    }
                    Text(
                        text = stringResource(R.string.chat_no_sessions_title),
                        style = MaterialTheme.typography.titleMedium,
                        color = editorial.text
                    )
                    Text(
                        text = stringResource(R.string.chat_no_sessions_body),
                        style = MaterialTheme.typography.bodySmall,
                        color = editorial.textMuted
                    )
                    Button(
                        onClick = onCreateWindow,
                        enabled = !isCreatingWindow && !isOffline,
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = editorial.accent,
                            contentColor = editorial.accentFg
                        )
                    ) {
                        if (isCreatingWindow) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = editorial.accentFg
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(stringResource(R.string.chat_creating_short))
                        } else {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(stringResource(R.string.drawer_new_session), fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }
        return
    }

    val currentPolicyMeta = remember(window.policy) {
        POLICY_OPTIONS.firstOrNull { it.id.equals(window.policy, ignoreCase = true) }
            ?: POLICY_OPTIONS[1]
    }
    val currentPolicyShortLabel = stringResource(currentPolicyMeta.shortLabelRes)
    val modelEffortPillText = remember(
        window.model,
        window.availableModels,
        window.thoughtLevel,
        window.availableThoughtLevels,
        isRussian
    ) {
        formatCompactModelAndEffortPill(
            rawModel = window.model,
            availableModels = window.availableModels,
            rawThoughtLevel = window.thoughtLevel,
            availableThoughtLevels = window.availableThoughtLevels,
            isRussian = isRussian
        )
    }
    val isTurbo = currentPolicyMeta.id == "turbo"
    val slashSuggestions = remember(draftValue.text, availableSlashCommands) {
        SlashCommandsCatalog.filterForDraft(draftValue.text, availableSlashCommands)
    }
    val pulse = SessionTimeFormatter.computeSessionPulse(
        isRunning = isRunning,
        lastActivityAtMs = lastActivityAtMs,
        nowMs = nowMs,
        isRussian = isRussian
    )
    val canSend = !isOffline &&
        !isCompressingImage &&
        canSendPromptNow(
            hasActiveWindow = true,
            isSendingPrompt = isSendingPrompt,
            cleanText = draftValue.text.trim(),
            stagedCount = stagedAttachments.size
        )

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(editorial.bg)
            .navigationBarsPadding()
            .imePadding()
    ) {
        // Editorial Chat Feed (Borderless Assistant Answers + Warm User Bubbles + Single-Line Thoughts)
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
        ) {
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .background(editorial.bg),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 14.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                if (displayItems.isEmpty() && pendingPermissions.isEmpty()) {
                    item(key = "empty_hint") {
                        Surface(
                            shape = RoundedCornerShape(20.dp),
                            color = editorial.surface,
                            border = BorderStroke(1.dp, editorial.border),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(18.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text("✦", color = editorial.accent, fontSize = 15.sp)
                                    Text(
                                        text = stringResource(R.string.chat_session_ready, currentPolicyShortLabel),
                                        style = MaterialTheme.typography.titleSmall,
                                        color = editorial.text
                                    )
                                }
                                Text(
                                    text = stringResource(R.string.chat_empty_hint, MAX_STAGED_ATTACHMENTS),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = editorial.textMuted
                                )
                            }
                        }
                    }
                }

                items(items = displayItems, key = { it.stableKey }) { item ->
                    when (item) {
                        is ChatDisplayItem.ThoughtClusterItem -> {
                            EditorialThoughtClusterRow(
                                cluster = item,
                                nowMs = nowMinuteMs
                            )
                        }

                        is ChatDisplayItem.MessageItem -> {
                            val msg = item.message
                            when (msg.role) {
                                "user" -> EditorialUserMessageBubble(
                                    message = msg,
                                    nowMs = nowMinuteMs,
                                    isOnline = !isOffline,
                                    canRevertPrompt = window.canRevertPrompt,
                                    isReverting = isReverting,
                                    photoUiCache = photoUiCache,
                                    onLoadAttachmentBytes = onLoadChatPhotoBytes,
                                    onOpenGallery = { ids, idx ->
                                        lightboxGallery = LightboxGalleryState(
                                            attachmentIds = ids,
                                            initialIndex = idx
                                        )
                                    },
                                    onRequestRevert = onRequestRevert,
                                    onShowSnackbar = onShowSnackbar
                                )

                                "tool" -> EditorialToolExecutionRow(
                                    message = msg,
                                    nowMs = nowMinuteMs
                                )

                                "system" -> SystemMessagePill(msg)

                                else -> EditorialAssistantMessage(
                                    message = msg,
                                    nowMs = nowMinuteMs,
                                    onOpenArtifactPreview = onOpenArtifactPreview,
                                    onLoadArtifactImageBytes = onLoadArtifactImageBytes
                                )
                            }
                        }
                    }
                }

                items(items = pendingPermissions, key = { "perm_${it.permId}" }) { perm ->
                    PermissionApprovalCard(
                        permission = perm,
                        policyLabel = currentPolicyShortLabel,
                        nowMs = nowMinuteMs,
                        isInFlight = perm.permId in inFlightPermissionIds,
                        onRespond = { optionId -> onRespondPermission(perm.permId, optionId) }
                    )
                }
            }

            if (!isPinnedToBottom && totalItems > 0) {
                Surface(
                    onClick = {
                        isPinnedToBottom = true
                        scrollScope.launch {
                            if (totalItems > 0) {
                                listState.animateScrollToItem(totalItems - 1, scrollOffset = 1_000_000)
                            }
                        }
                    },
                    shape = RoundedCornerShape(999.dp),
                    color = editorial.surface2,
                    border = BorderStroke(1.dp, editorial.borderStrong),
                    shadowElevation = 6.dp,
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(end = 14.dp, bottom = 10.dp)
                ) {
                    Text(
                        text = stringResource(R.string.chat_jump_to_bottom),
                        style = MaterialTheme.typography.labelSmall.copy(
                            fontSize = 11.5.sp,
                            fontWeight = FontWeight.SemiBold
                        ),
                        color = editorial.text,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }
            }
        }

        // Bottom Dock: Slash Popover + Live Session Pulse / Stop Strip + Floating 24.dp Composer Card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            // Feature 4: `/` Slash Command Popover
            AnimatedVisibility(visible = slashSuggestions.isNotEmpty()) {
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = editorial.surface,
                    border = BorderStroke(1.dp, editorial.borderStrong),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 224.dp)
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 7.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = stringResource(R.string.chat_slash_header),
                                style = MaterialTheme.typography.labelSmall.copy(
                                    fontSize = 10.5.sp,
                                    letterSpacing = 0.6.sp
                                ),
                                color = editorial.textFaint
                            )
                            Text(
                                text = "${slashSuggestions.size}",
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace,
                                color = editorial.textFaint
                            )
                        }
                        HorizontalDivider(color = editorial.border)
                        LazyColumn(
                            modifier = Modifier.fillMaxWidth(),
                            contentPadding = PaddingValues(vertical = 4.dp)
                        ) {
                            items(items = slashSuggestions, key = { it.command }) { cmd ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            val applied = SlashCommandsCatalog.applyCommand(cmd)
                                            draftValue = TextFieldValue(
                                                text = applied,
                                                selection = TextRange(applied.length)
                                            )
                                            onDraftTextChange(applied)
                                        }
                                        .padding(horizontal = 14.dp, vertical = 9.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Text(
                                        text = cmd.command,
                                        style = MaterialTheme.typography.labelMedium.copy(
                                            fontFamily = FontFamily.Monospace,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 12.5.sp
                                        ),
                                        color = editorial.accent,
                                        modifier = Modifier.widthIn(min = 84.dp)
                                    )
                                    Text(
                                        text = cmd.description.ifBlank { cmd.title },
                                        style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp),
                                        color = editorial.textMuted,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Antigravity IDE Style Held Queued Messages Box (Send Now / Auto-Send on Turn End / Edit / Remove)
            AnimatedVisibility(visible = heldQueuedPrompts.isNotEmpty()) {
                val topHeld = heldQueuedPrompts.firstOrNull()
                if (topHeld != null) {
                    Surface(
                        shape = RoundedCornerShape(18.dp),
                        color = editorial.surface,
                        border = BorderStroke(1.2.dp, editorial.accent.copy(alpha = 0.52f)),
                        shadowElevation = 4.dp,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(7.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    modifier = Modifier.weight(1f)
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(7.dp)
                                            .clip(CircleShape)
                                            .background(editorial.accent)
                                    )
                                    Text(
                                        text = stringResource(R.string.chat_queued_header, heldQueuedPrompts.size),
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            fontSize = 11.5.sp,
                                            fontWeight = FontWeight.SemiBold
                                        ),
                                        color = editorial.accent,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                                ) {
                                    Surface(
                                        onClick = {
                                            val existingDraft = draftValue.text
                                            val edited = onEditHeldPrompt(topHeld.id)
                                            if (!edited.isNullOrBlank()) {
                                                val merged = if (existingDraft.isBlank()) {
                                                    edited
                                                } else {
                                                    "${existingDraft.trimEnd()}\n$edited"
                                                }
                                                draftValue = TextFieldValue(
                                                    text = merged,
                                                    selection = TextRange(merged.length)
                                                )
                                                onDraftTextChange(merged)
                                            }
                                        },
                                        shape = RoundedCornerShape(8.dp),
                                        color = editorial.surface2,
                                        border = BorderStroke(1.dp, editorial.border)
                                    ) {
                                        Text(
                                            text = stringResource(R.string.chat_queued_edit),
                                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                                            color = editorial.textMuted,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                        )
                                    }
                                    Surface(
                                        onClick = { onRemoveHeldPrompt(topHeld.id) },
                                        shape = RoundedCornerShape(8.dp),
                                        color = editorial.surface2,
                                        border = BorderStroke(1.dp, editorial.border)
                                    ) {
                                        Text(
                                            text = "✕",
                                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                                            color = editorial.textMuted,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                                        )
                                    }
                                }
                            }

                            Surface(
                                shape = RoundedCornerShape(11.dp),
                                color = editorial.bg,
                                border = BorderStroke(1.dp, editorial.border),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = topHeld.displayText,
                                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp),
                                    color = editorial.text,
                                    maxLines = 4,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)
                                )
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                Text(
                                    text = stringResource(R.string.chat_queued_auto_hint),
                                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                                    color = editorial.textMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f)
                                )
                                Surface(
                                    onClick = {
                                        userSentScrollTick += 1L
                                        onSendHeldPromptNow(topHeld.id)
                                    },
                                    enabled = !isOffline && !isSendingPrompt,
                                    shape = RoundedCornerShape(9.dp),
                                    color = if (!isOffline && !isSendingPrompt) editorial.accent else editorial.surface2
                                ) {
                                    Text(
                                        text = stringResource(R.string.chat_queued_send_now),
                                        style = MaterialTheme.typography.labelSmall.copy(
                                            fontSize = 11.5.sp,
                                            fontWeight = FontWeight.Bold
                                        ),
                                        color = if (!isOffline && !isSendingPrompt) editorial.accentFg else editorial.textFaint,
                                        modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Features 2 & 7: Live Session Pulse + Independent `■ Остановить` Bar (Composer stays 100% enabled!)
            AnimatedVisibility(visible = isRunning) {
                val isStalled = pulse.status == SessionPulseStatus.STALLED
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = if (isStalled) editorial.honeySoft else editorial.surface,
                    border = BorderStroke(
                        1.dp,
                        if (isStalled) editorial.honeyBorder else editorial.border
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (!isStalled) {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(editorial.green)
                            )
                        }
                        Text(
                            text = if (isStalled) {
                                "⚠ ${pulse.badgeText}"
                            } else {
                                pulse.badgeText.ifBlank { stringResource(R.string.chat_working_ellipsis) }
                            },
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontSize = 12.sp,
                                fontWeight = if (isStalled) FontWeight.Medium else FontWeight.Normal
                            ),
                            color = if (isStalled) editorial.honey else editorial.textMuted,
                            maxLines = if (isStalled) 2 else 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        StopGenerationPill(onClick = onCancelTurn)
                    }
                }
            }

            // Floating 24.dp Composer Card (Always Enabled Mid-Turn for Follow-Ups!)
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = editorial.surface,
                border = BorderStroke(1.dp, editorial.borderStrong),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    // Feature 1: Multi-Photo Staged Strip (up to 8)
                    AnimatedVisibility(visible = stagedAttachments.isNotEmpty() || isCompressingImage) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        text = stringResource(R.string.chat_photos_count, stagedAttachments.size, MAX_STAGED_ATTACHMENTS),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = editorial.textMuted
                                    )
                                    if (isCompressingImage) {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(13.dp),
                                            strokeWidth = 1.8.dp,
                                            color = editorial.accent
                                        )
                                        Text(
                                            text = stringResource(R.string.chat_compressing_photo),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = editorial.textFaint
                                        )
                                    }
                                }
                                if (stagedAttachments.isNotEmpty()) {
                                    Text(
                                        text = stringResource(R.string.chat_clear_photos),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = editorial.danger,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(6.dp))
                                            .clickable(onClick = onClearStagedAttachments)
                                            .padding(horizontal = 6.dp, vertical = 2.dp)
                                    )
                                }
                            }

                            if (stagedAttachments.isNotEmpty()) {
                                LazyRow(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    itemsIndexed(
                                        items = stagedAttachments,
                                        key = { idx, item -> "${idx}_${item.displayName}_${item.sizeBytes}" }
                                    ) { index, img ->
                                        StagedPhotoTile(
                                            image = img,
                                            index = index,
                                            onRemove = { onRemoveStagedAttachment(index) }
                                        )
                                    }
                                    if (stagedAttachments.size < MAX_STAGED_ATTACHMENTS) {
                                        item(key = "add_more_tile") {
                                            Surface(
                                                onClick = onPickImage,
                                                shape = RoundedCornerShape(14.dp),
                                                color = editorial.surface2,
                                                border = BorderStroke(1.dp, editorial.borderStrong),
                                                modifier = Modifier.size(62.dp)
                                            ) {
                                                Column(
                                                    modifier = Modifier.fillMaxSize(),
                                                    horizontalAlignment = Alignment.CenterHorizontally,
                                                    verticalArrangement = Arrangement.Center
                                                ) {
                                                    Icon(
                                                        imageVector = Icons.Rounded.Add,
                                                        contentDescription = stringResource(R.string.chat_cd_add_more_photo),
                                                        tint = editorial.textMuted,
                                                        modifier = Modifier.size(20.dp)
                                                    )
                                                    Text(
                                                        text = stringResource(R.string.chat_add_more_photo),
                                                        style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                                                        color = editorial.textMuted
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Clean Borderless Editorial Input (up to 5 lines)
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 4.dp, vertical = 2.dp)
                    ) {
                        if (draftValue.text.isEmpty()) {
                            Text(
                                text = when {
                                    isOffline -> stringResource(R.string.chat_input_offline)
                                    heldQueuedPrompts.isNotEmpty() -> stringResource(R.string.chat_input_add_more_queued)
                                    isRunning -> stringResource(R.string.chat_input_running)
                                    else -> stringResource(R.string.chat_input_idle)
                                },
                                style = MaterialTheme.typography.bodyLarge,
                                color = editorial.textFaint
                            )
                        }
                        BasicTextField(
                            value = draftValue,
                            onValueChange = { next ->
                                draftValue = next
                                onDraftTextChange(next.text)
                            },
                            textStyle = MaterialTheme.typography.bodyLarge.copy(color = editorial.text),
                            cursorBrush = SolidColor(editorial.accent),
                            maxLines = 5,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 26.dp)
                        )
                    }

                    // Single Compact Bottom Action Row: [+] | [Model · Effort ▾] | [Policy] ... [↑]
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        val canAttachMore = stagedAttachments.size < MAX_STAGED_ATTACHMENTS
                        Surface(
                            onClick = onPickImage,
                            enabled = canAttachMore,
                            shape = CircleShape,
                            color = editorial.surface2,
                            border = BorderStroke(1.dp, editorial.border),
                            modifier = Modifier.size(34.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                Icon(
                                    imageVector = Icons.Rounded.Add,
                                    contentDescription = stringResource(R.string.chat_cd_attach_photo),
                                    tint = if (canAttachMore) editorial.text else editorial.textFaint,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }

                        // Combined Model · Effort Pill
                        Surface(
                            onClick = { activeSheet = ComposerSheetKind.MODEL_AND_EFFORT },
                            shape = RoundedCornerShape(50),
                            color = editorial.surface2,
                            border = BorderStroke(1.dp, editorial.border),
                            modifier = Modifier.weight(1f, fill = false)
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(
                                    text = modelEffortPillText,
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Medium
                                    ),
                                    color = editorial.text,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false)
                                )
                                Icon(
                                    imageVector = Icons.Rounded.KeyboardArrowDown,
                                    contentDescription = stringResource(R.string.chat_cd_model_effort),
                                    tint = editorial.textMuted,
                                    modifier = Modifier.size(15.dp)
                                )
                            }
                        }

                        // Compact Policy Pill
                        Surface(
                            onClick = { activeSheet = ComposerSheetKind.POLICY },
                            shape = RoundedCornerShape(50),
                            color = if (isTurbo) editorial.honeySoft else editorial.surface2,
                            border = BorderStroke(
                                1.dp,
                                if (isTurbo) editorial.honeyBorder else editorial.border
                            )
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 7.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text(text = currentPolicyMeta.emoji, fontSize = 11.sp)
                                Text(
                                    text = currentPolicyShortLabel,
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontSize = 12.sp,
                                        fontWeight = if (isTurbo) FontWeight.SemiBold else FontWeight.Medium
                                    ),
                                    color = if (isTurbo) editorial.honey else editorial.text,
                                    maxLines = 1
                                )
                            }
                        }

                        Spacer(modifier = Modifier.weight(1f))

                        // Circular Terracotta [↑] Send Button (ALWAYS Send — never morphs into Stop!)
                        Surface(
                            onClick = {
                                if (canSend) {
                                    val textToSend = draftValue.text
                                    draftValue = TextFieldValue("")
                                    onDraftTextChange("")
                                    if (!isRunning) {
                                        userSentScrollTick += 1L
                                    }
                                    onSendPrompt(textToSend) {
                                        if (draftValue.text.isEmpty() && textToSend.isNotBlank()) {
                                            draftValue = TextFieldValue(
                                                text = textToSend,
                                                selection = TextRange(textToSend.length)
                                            )
                                        }
                                    }
                                }
                            },
                            enabled = canSend,
                            shape = CircleShape,
                            color = if (canSend) editorial.accent else editorial.surface2,
                            modifier = Modifier.size(38.dp)
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                if (isSendingPrompt) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(18.dp),
                                        strokeWidth = 2.dp,
                                        color = editorial.accentFg
                                    )
                                } else {
                                    Icon(
                                        imageVector = Icons.Rounded.ArrowUpward,
                                        contentDescription = stringResource(
                                            if (isRunning) R.string.chat_cd_send_queued else R.string.chat_cd_send
                                        ),
                                        tint = if (canSend) editorial.accentFg else editorial.textFaint,
                                        modifier = Modifier.size(20.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Compact Bottom Sheets ONLY for Composer Model+Effort and Policy Pills
    if (activeSheet != null) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { activeSheet = null },
            sheetState = sheetState,
            containerColor = editorial.surface
        ) {
            when (activeSheet) {
                ComposerSheetKind.MODEL_AND_EFFORT -> ModelAndEffortSheetContent(
                    currentModel = window.model,
                    availableModels = window.availableModels,
                    currentLevel = window.thoughtLevel,
                    availableLevels = window.availableThoughtLevels.ifEmpty { FALLBACK_THOUGHT_LEVELS },
                    onSelectModel = { id -> onSelectModel(id) },
                    onSelectLevel = { id -> onSelectThoughtLevel(id) },
                    onClose = { activeSheet = null }
                )

                ComposerSheetKind.POLICY -> PolicyPickerSheetContent(
                    currentPolicy = currentPolicyMeta.id,
                    capabilities = capabilities,
                    onSelect = { id ->
                        activeSheet = null
                        onSelectPolicy(id)
                    },
                    onClose = { activeSheet = null }
                )

                null -> Unit
            }
        }
    }

    // Fullscreen Swipeable & Zoomable Photo Lightbox (1×/2× pinch-to-zoom + HorizontalPager)
    val activeGallery = lightboxGallery
    if (activeGallery != null) {
        PhotoLightboxDialog(
            gallery = activeGallery,
            photoUiCache = photoUiCache,
            onLoadAttachmentBytes = onLoadChatPhotoBytes,
            onDismiss = { lightboxGallery = null }
        )
    }
}

@Composable
private fun StopGenerationPill(onClick: () -> Unit) {
    val editorial = LocalEditorialPalette.current
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(10.dp),
        color = editorial.dangerSoft,
        border = BorderStroke(1.dp, editorial.danger.copy(alpha = 0.55f))
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Stop,
                contentDescription = stringResource(R.string.chat_cd_stop_generation),
                tint = editorial.danger,
                modifier = Modifier.size(14.dp)
            )
            Text(
                text = stringResource(R.string.chat_stop_generation),
                style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                color = editorial.danger
            )
        }
    }
}

@Composable
private fun StagedPhotoTile(
    image: CompressedImage,
    index: Int,
    onRemove: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val thumbBitmap = remember(image.bytes) {
        ImageCompressor.decodeThumbnailBitmap(image.bytes, 160)?.asImageBitmap()
    }
    Box(modifier = Modifier.size(62.dp)) {
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = editorial.surface2,
            border = BorderStroke(1.dp, editorial.borderStrong),
            modifier = Modifier.fillMaxSize()
        ) {
            if (thumbBitmap != null) {
                Image(
                    bitmap = thumbBitmap,
                    contentDescription = stringResource(R.string.chat_cd_photo_thumb, index + 1),
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxSize()
                )
            } else {
                Box(contentAlignment = Alignment.Center) {
                    Text(
                        text = detectImageFormatLabel(image.bytes, isRussian = isRussian),
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = editorial.textMuted
                    )
                }
            }
        }
        Surface(
            onClick = onRemove,
            shape = CircleShape,
            color = Color(0xCC141412),
            modifier = Modifier
                .align(Alignment.TopEnd)
                .padding(3.dp)
                .size(20.dp)
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = Icons.Rounded.Close,
                    contentDescription = stringResource(R.string.chat_cd_photo_remove, index + 1),
                    tint = Color.White,
                    modifier = Modifier.size(13.dp)
                )
            }
        }
        Surface(
            shape = RoundedCornerShape(6.dp),
            color = Color(0xB8141412),
            modifier = Modifier
                .align(Alignment.BottomStart)
                .padding(4.dp)
        ) {
            Text(
                text = "#${index + 1}",
                style = MaterialTheme.typography.labelSmall.copy(
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace
                ),
                color = Color.White,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp)
            )
        }
    }
}

// =========================================================================
// Message Cards, Multi-Photo Collages & Zoomable Lightbox
// =========================================================================

internal fun detectImageFormatLabel(bytes: ByteArray, isRussian: Boolean = true): String = when {
    bytes.size >= 3 &&
        bytes[0] == 0xFF.toByte() &&
        bytes[1] == 0xD8.toByte() &&
        bytes[2] == 0xFF.toByte() -> "JPEG"
    bytes.size >= 4 &&
        bytes[0] == 0x89.toByte() &&
        bytes[1] == 0x50.toByte() &&
        bytes[2] == 0x4E.toByte() &&
        bytes[3] == 0x47.toByte() -> "PNG"
    bytes.size >= 12 &&
        bytes[0] == 'R'.code.toByte() &&
        bytes[1] == 'I'.code.toByte() &&
        bytes[2] == 'F'.code.toByte() &&
        bytes[3] == 'F'.code.toByte() &&
        bytes[8] == 'W'.code.toByte() &&
        bytes[9] == 'E'.code.toByte() &&
        bytes[10] == 'B'.code.toByte() &&
        bytes[11] == 'P'.code.toByte() -> "WebP"
    bytes.size >= 4 &&
        bytes[0] == 'G'.code.toByte() &&
        bytes[1] == 'I'.code.toByte() &&
        bytes[2] == 'F'.code.toByte() &&
        bytes[3] == '8'.code.toByte() -> "GIF"
    else -> if (isRussian) "Фото" else "Photo"
}

/**
 * Pure JVM-testable zoom/pan boundary clamp accounting for the fitted image aspect ratio
 * inside the viewport so panning never exposes empty off-screen drift.
 */
internal fun computeBoundedZoomPan(
    viewportWidth: Float,
    viewportHeight: Float,
    imageWidth: Float,
    imageHeight: Float,
    scale: Float,
    targetOffsetX: Float,
    targetOffsetY: Float
): Pair<Float, Float> {
    if (scale <= 1.02f || viewportWidth <= 0f || viewportHeight <= 0f) {
        return 0f to 0f
    }
    val maxX: Float
    val maxY: Float
    if (imageWidth > 0f && imageHeight > 0f) {
        val fittedScale = min(viewportWidth / imageWidth, viewportHeight / imageHeight)
        val displayedW = imageWidth * fittedScale
        val displayedH = imageHeight * fittedScale
        maxX = ((displayedW * scale - viewportWidth) * 0.5f).coerceAtLeast(0f)
        maxY = ((displayedH * scale - viewportHeight) * 0.5f).coerceAtLeast(0f)
    } else {
        maxX = ((viewportWidth * (scale - 1f)) * 0.5f).coerceAtLeast(0f)
        maxY = ((viewportHeight * (scale - 1f)) * 0.5f).coerceAtLeast(0f)
    }
    return targetOffsetX.coerceIn(-maxX, maxX) to targetOffsetY.coerceIn(-maxY, maxY)
}

@Immutable
internal class ChatPhotoPayload(
    val attachmentId: String,
    val bytes: ByteArray
) {
    val sizeKb: Int
        get() = (bytes.size / 1024).coerceAtLeast(1)

    val formatLabel: String
        get() = detectImageFormatLabel(bytes)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ChatPhotoPayload) return false
        return attachmentId == other.attachmentId && bytes.contentEquals(other.bytes)
    }

    override fun hashCode(): Int = 31 * attachmentId.hashCode() + bytes.contentHashCode()
}

private class ChatPhotoUiCache(private val maxEntries: Int = 32) {
    private val payloads = LinkedHashMap<String, ChatPhotoPayload>(maxEntries, 0.75f, true)
    private val thumbnails = LinkedHashMap<String, ImageBitmap>(maxEntries, 0.75f, true)

    fun getPayload(id: String): ChatPhotoPayload? = synchronized(this) { payloads[id] }

    fun putPayload(payload: ChatPhotoPayload) = synchronized(this) {
        payloads[payload.attachmentId] = payload
        val iter = payloads.entries.iterator()
        while (payloads.size > maxEntries && iter.hasNext()) {
            iter.next()
            iter.remove()
        }
    }

    fun getThumb(id: String): ImageBitmap? = synchronized(this) { thumbnails[id] }

    fun putThumb(id: String, bitmap: ImageBitmap) = synchronized(this) {
        thumbnails[id] = bitmap
        val iter = thumbnails.entries.iterator()
        while (thumbnails.size > maxEntries && iter.hasNext()) {
            iter.next()
            iter.remove()
        }
    }
}

@Immutable
private data class LightboxGalleryState(
    val attachmentIds: List<String>,
    val initialIndex: Int
)

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun EditorialUserMessageBubble(
    message: ChatMessageDto,
    nowMs: Long,
    isOnline: Boolean,
    canRevertPrompt: Boolean,
    isReverting: Boolean,
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onOpenGallery: (attachmentIds: List<String>, index: Int) -> Unit,
    onRequestRevert: (ChatMessageDto) -> Unit,
    onShowSnackbar: (String) -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val clipboard = LocalClipboardManager.current
    val isRussian = isRussianLocale()
    val timeLabel = SessionTimeFormatter.formatMessageTimestamp(message.createdAt, nowMs, isRussian = isRussian)
    var copied by remember(message.messageId) { mutableStateOf(false) }
    var showContextMenu by remember(message.messageId) { mutableStateOf(false) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(2_000L)
            copied = false
        }
    }

    val showUndoAction = canRevertPrompt &&
        !message.queued &&
        !message.messageId.startsWith("local_") &&
        message.lsStepIndex != null
    val undoDisabled = message.revertDisabledReason != null || !isOnline || isReverting
    val showCopyAction = message.text.isNotBlank()
    val bubbleShape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp, bottomStart = 20.dp, bottomEnd = 6.dp)

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.End,
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Box {
            Surface(
                shape = bubbleShape,
                color = editorial.surface2,
                border = BorderStroke(1.dp, if (message.queued) editorial.honeyBorder else editorial.border),
                modifier = Modifier
                    .widthIn(max = 310.dp)
                    .clip(bubbleShape)
                    .combinedClickable(
                        onClick = {},
                        onLongClick = { showContextMenu = true }
                    )
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 13.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(7.dp)
                ) {
                    if (message.attachmentIds.isNotEmpty()) {
                        MultiPhotoCollage(
                            attachmentIds = message.attachmentIds,
                            isOnline = isOnline,
                            photoUiCache = photoUiCache,
                            onLoadAttachmentBytes = onLoadAttachmentBytes,
                            onOpenGallery = onOpenGallery
                        )
                    } else if (message.hasImage) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = editorial.surface3
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Image,
                                    contentDescription = null,
                                    tint = editorial.textMuted,
                                    modifier = Modifier.size(15.dp)
                                )
                                Text(
                                    text = stringResource(R.string.chat_photo_delivered_pc),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = editorial.textMuted
                                )
                            }
                        }
                    }

                    if (message.text.isNotBlank()) {
                        Text(
                            text = message.text,
                            style = MaterialTheme.typography.bodyLarge.copy(fontSize = 15.sp, lineHeight = 22.sp),
                            color = editorial.text
                        )
                    }

                    if (message.queued) {
                        Row(
                            modifier = Modifier.align(Alignment.End),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = editorial.honeySoft,
                                border = BorderStroke(1.dp, editorial.honeyBorder)
                            ) {
                                Text(
                                    text = if (timeLabel.isNotEmpty()) {
                                        stringResource(R.string.chat_queued_badge_with_time, timeLabel)
                                    } else {
                                        stringResource(R.string.chat_queued_badge)
                                    },
                                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                                    color = editorial.honey,
                                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }
                }
            }

            // 1:1 Desktop long-press context menu (Copy Message / Undo to Here)
            DropdownMenu(
                expanded = showContextMenu,
                onDismissRequest = { showContextMenu = false },
                containerColor = editorial.surface2
            ) {
                if (showCopyAction) {
                    DropdownMenuItem(
                        text = {
                            Text(
                                text = stringResource(R.string.chat_menu_copy_message),
                                style = MaterialTheme.typography.bodyMedium,
                                color = editorial.text
                            )
                        },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Rounded.ContentCopy,
                                contentDescription = null,
                                tint = editorial.textMuted,
                                modifier = Modifier.size(16.dp)
                            )
                        },
                        onClick = {
                            clipboard.setText(AnnotatedString(message.text))
                            copied = true
                            showContextMenu = false
                        }
                    )
                }
                if (showUndoAction) {
                    val disabledReason = message.revertDisabledReason?.takeIf { it.isNotBlank() }
                    DropdownMenuItem(
                        text = {
                            Text(
                                text = stringResource(R.string.chat_menu_undo_to_here),
                                style = MaterialTheme.typography.bodyMedium,
                                color = if (undoDisabled) editorial.textFaint else editorial.text
                            )
                        },
                        leadingIcon = {
                            Icon(
                                imageVector = DesktopUndoIcon,
                                contentDescription = null,
                                tint = if (undoDisabled) editorial.textFaint else editorial.textMuted,
                                modifier = Modifier.size(16.dp)
                            )
                        },
                        enabled = !undoDisabled || disabledReason != null,
                        onClick = {
                            showContextMenu = false
                            if (disabledReason != null) {
                                onShowSnackbar(disabledReason)
                            } else if (!undoDisabled) {
                                onRequestRevert(message)
                            }
                        }
                    )
                }
                if (timeLabel.isNotEmpty()) {
                    HorizontalDivider(color = editorial.border)
                    Text(
                        text = timeLabel,
                        style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                        color = editorial.textFaint,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                    )
                }
            }
        }

        // 1:1 Desktop user-message-actions strip underneath the user bubble: timestamp + Copy + Undo
        val showStripTime = !message.queued && timeLabel.isNotEmpty()
        if (showStripTime || showCopyAction || showUndoAction) {
            Row(
                modifier = Modifier.padding(end = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                if (showStripTime) {
                    Text(
                        text = timeLabel,
                        style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                        color = editorial.textFaint,
                        modifier = Modifier.padding(end = 4.dp)
                    )
                }
                if (showCopyAction) {
                    Box(
                        modifier = Modifier
                            .size(30.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .clickable(role = Role.Button) {
                                clipboard.setText(AnnotatedString(message.text))
                                copied = true
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                            contentDescription = stringResource(
                                if (copied) R.string.chat_cd_copied else R.string.chat_cd_copy_message
                            ),
                            tint = if (copied) editorial.green else editorial.textMuted,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
                if (showUndoAction) {
                    val disabledReason = message.revertDisabledReason?.takeIf { it.isNotBlank() }
                    Box(
                        modifier = Modifier
                            .size(30.dp)
                            .graphicsLayer { alpha = if (undoDisabled) 0.45f else 1f }
                            .clip(RoundedCornerShape(6.dp))
                            .clickable(
                                enabled = !undoDisabled || disabledReason != null,
                                role = Role.Button
                            ) {
                                if (disabledReason != null) {
                                    onShowSnackbar(disabledReason)
                                } else if (!undoDisabled) {
                                    onRequestRevert(message)
                                }
                            },
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = DesktopUndoIcon,
                            contentDescription = stringResource(R.string.chat_undo_to_point),
                            tint = editorial.textMuted,
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }
        }
    }
}

/**
 * 1:1 Desktop Confirm Undo dialog (TWc/RWc/SWc parity, strictly themed via LocalEditorialPalette).
 */
@Composable
fun ConfirmUndoDialog(
    state: RevertConfirmModalState,
    conversationOnly: Boolean,
    onSetConversationOnly: (Boolean) -> Unit,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    var expandedFileIdx by remember(state.windowId, state.messageId) { mutableStateOf<Int?>(null) }

    LaunchedEffect(conversationOnly) {
        if (conversationOnly) {
            expandedFileIdx = null
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = editorial.surface,
            border = BorderStroke(1.dp, editorial.borderStrong),
            shadowElevation = 12.dp,
            modifier = Modifier
                .padding(horizontal = 16.dp)
                .widthIn(max = 360.dp)
                .fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                // 1. Header: Title + Close X
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = stringResource(R.string.revert_modal_title),
                        style = MaterialTheme.typography.titleMedium.copy(
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold
                        ),
                        color = editorial.text,
                        modifier = Modifier.weight(1f)
                    )
                    Box(
                        modifier = Modifier
                            .size(32.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(role = Role.Button, onClick = onDismiss),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = stringResource(R.string.action_cancel),
                            tint = editorial.textMuted,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }

                // 2. Five mutually exclusive contextual subtitle states
                when {
                    state.isLoadingPreview -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(14.dp),
                                strokeWidth = 2.dp,
                                color = editorial.accent
                            )
                            Text(
                                text = stringResource(R.string.revert_loading_preview),
                                style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp, lineHeight = 18.sp),
                                color = editorial.textMuted
                            )
                        }
                    }

                    conversationOnly -> {
                        Text(
                            text = stringResource(R.string.revert_sub_conv_only),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp, lineHeight = 18.sp),
                            color = editorial.textMuted
                        )
                    }

                    state.previewError != null -> {
                        Text(
                            text = stringResource(R.string.revert_sub_preview_error, state.previewError),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp, lineHeight = 18.sp),
                            color = editorial.textMuted
                        )
                    }

                    state.files.isNotEmpty() -> {
                        Text(
                            text = stringResource(R.string.revert_sub_with_files),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp, lineHeight = 18.sp),
                            color = editorial.textMuted
                        )
                    }

                    else -> {
                        Text(
                            text = stringResource(R.string.revert_sub_no_files),
                            style = MaterialTheme.typography.bodySmall.copy(fontSize = 13.sp, lineHeight = 18.sp),
                            color = editorial.textMuted
                        )
                    }
                }

                // 3. Single Checkbox: Revert file changes (checked = !conversationOnly)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(role = Role.Checkbox) {
                            val nextConvOnly = !conversationOnly
                            if (nextConvOnly) expandedFileIdx = null
                            onSetConversationOnly(nextConvOnly)
                        }
                        .padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Checkbox(
                        checked = !conversationOnly,
                        onCheckedChange = { checked ->
                            val nextConvOnly = !checked
                            if (nextConvOnly) expandedFileIdx = null
                            onSetConversationOnly(nextConvOnly)
                        },
                        colors = CheckboxDefaults.colors(
                            checkedColor = editorial.accent,
                            uncheckedColor = editorial.textMuted,
                            checkmarkColor = editorial.accentFg
                        ),
                        modifier = Modifier.size(22.dp)
                    )
                    Text(
                        text = stringResource(R.string.revert_checkbox_files),
                        style = MaterialTheme.typography.bodyMedium.copy(fontSize = 13.5.sp),
                        color = editorial.text
                    )
                }

                // 4. Scrollable affected-files list (Column + verticalScroll, never nested LazyColumn)
                if (!state.isLoadingPreview && state.files.isNotEmpty()) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 220.dp)
                            .verticalScroll(rememberScrollState())
                            .graphicsLayer { alpha = if (conversationOnly) 0.4f else 1f },
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        state.files.forEachIndexed { idx, file ->
                            val hasDiff = !file.unifiedDiffPreview.isNullOrBlank()
                            val isExpanded = !conversationOnly && expandedFileIdx == idx && hasDiff
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = editorial.bg,
                                border = BorderStroke(1.dp, editorial.border),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(horizontal = 9.dp, vertical = 7.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.Description,
                                            contentDescription = null,
                                            tint = editorial.textFaint,
                                            modifier = Modifier.size(14.dp)
                                        )
                                        Text(
                                            text = file.basename.ifBlank { file.relativePath },
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 11.5.sp,
                                            color = editorial.text,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f)
                                        )
                                        RevertFileActionStat(file = file)
                                        if (hasDiff) {
                                            Text(
                                                text = stringResource(
                                                    if (isExpanded) R.string.revert_hide_diff else R.string.revert_view_diff
                                                ),
                                                style = MaterialTheme.typography.labelSmall.copy(
                                                    fontSize = 10.5.sp,
                                                    fontWeight = FontWeight.SemiBold
                                                ),
                                                color = editorial.textMuted,
                                                maxLines = 1,
                                                softWrap = false,
                                                modifier = Modifier
                                                    .clip(RoundedCornerShape(6.dp))
                                                    .clickable(
                                                        enabled = !conversationOnly,
                                                        role = Role.Button
                                                    ) {
                                                        expandedFileIdx = if (isExpanded) null else idx
                                                    }
                                                    .padding(horizontal = 6.dp, vertical = 3.dp)
                                            )
                                        }
                                    }

                                    if (isExpanded) {
                                        HorizontalDivider(color = editorial.border)
                                        RevertInlineDiffPreview(
                                            diffText = file.unifiedDiffPreview.orEmpty()
                                        )
                                    }
                                }
                            }
                        }

                        if (state.filesTruncated) {
                            Text(
                                text = stringResource(R.string.revert_files_truncated),
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                                color = editorial.textMuted,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                        }
                    }
                }

                // 5. Right-aligned footer: Cancel + constant Confirm ↵
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.End),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) {
                        Text(
                            text = stringResource(R.string.action_cancel),
                            color = editorial.textMuted
                        )
                    }
                    Button(
                        onClick = onConfirm,
                        enabled = !state.isLoadingPreview,
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = editorial.accent,
                            contentColor = editorial.accentFg
                        )
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = stringResource(R.string.revert_confirm_btn),
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "↵",
                                fontSize = 13.sp,
                                color = editorial.accentFg.copy(alpha = 0.65f)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RevertFileActionStat(file: RevertFilePreviewDto) {
    val editorial = LocalEditorialPalette.current
    when (file.action.lowercase()) {
        "create" -> {
            Text(
                text = stringResource(R.string.revert_action_create),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = editorial.green,
                maxLines = 1,
                softWrap = false
            )
        }

        "delete" -> {
            Text(
                text = stringResource(R.string.revert_action_delete),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = editorial.danger,
                maxLines = 1,
                softWrap = false
            )
        }

        else -> {
            if (file.addedLines != null || file.removedLines != null) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "+${file.addedLines ?: 0}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = editorial.green,
                        maxLines = 1,
                        softWrap = false
                    )
                    Text(
                        text = "-${file.removedLines ?: 0}",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 10.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = editorial.danger,
                        maxLines = 1,
                        softWrap = false
                    )
                }
            } else {
                Text(
                    text = stringResource(R.string.revert_action_modified),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = editorial.honey,
                    maxLines = 1,
                    softWrap = false
                )
            }
        }
    }
}

@Composable
private fun RevertInlineDiffPreview(diffText: String) {
    val editorial = LocalEditorialPalette.current
    val lines = remember(diffText) { diffText.lines().take(400) }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(editorial.codeBg)
            .heightIn(max = 180.dp)
            .verticalScroll(rememberScrollState())
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 9.dp, vertical = 7.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
            lines.forEach { line ->
                val lineColor = when {
                    line.startsWith("+") && !line.startsWith("+++") -> editorial.green
                    line.startsWith("-") && !line.startsWith("---") -> editorial.danger
                    line.startsWith("@@") -> editorial.accent
                    else -> editorial.textFaint
                }
                Text(
                    text = line,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.5.sp,
                    lineHeight = 14.5.sp,
                    color = lineColor,
                    softWrap = false
                )
            }
        }
    }
}

@Composable
private fun MultiPhotoCollage(
    attachmentIds: List<String>,
    isOnline: Boolean,
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onOpenGallery: (attachmentIds: List<String>, index: Int) -> Unit
) {
    val ids = attachmentIds.take(MAX_STAGED_ATTACHMENTS)
    when (ids.size) {
        1 -> {
            ChatPhotoThumbnailCard(
                attachmentId = ids[0],
                tileHeight = 176.dp,
                showFooterMeta = true,
                isOnline = isOnline,
                photoUiCache = photoUiCache,
                onLoadAttachmentBytes = onLoadAttachmentBytes,
                onOpenPhoto = { onOpenGallery(ids, 0) },
                modifier = Modifier.fillMaxWidth()
            )
        }

        2 -> {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ids.forEachIndexed { idx, attId ->
                    ChatPhotoThumbnailCard(
                        attachmentId = attId,
                        tileHeight = 118.dp,
                        showFooterMeta = false,
                        isOnline = isOnline,
                        photoUiCache = photoUiCache,
                        onLoadAttachmentBytes = onLoadAttachmentBytes,
                        onOpenPhoto = { onOpenGallery(ids, idx) },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        3 -> {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                ChatPhotoThumbnailCard(
                    attachmentId = ids[0],
                    tileHeight = 128.dp,
                    showFooterMeta = false,
                    isOnline = isOnline,
                    photoUiCache = photoUiCache,
                    onLoadAttachmentBytes = onLoadAttachmentBytes,
                    onOpenPhoto = { onOpenGallery(ids, 0) },
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ids.drop(1).forEachIndexed { idx, attId ->
                        ChatPhotoThumbnailCard(
                            attachmentId = attId,
                            tileHeight = 92.dp,
                            showFooterMeta = false,
                            isOnline = isOnline,
                            photoUiCache = photoUiCache,
                            onLoadAttachmentBytes = onLoadAttachmentBytes,
                            onOpenPhoto = { onOpenGallery(ids, idx + 1) },
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        else -> {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                ids.chunked(2).forEachIndexed { rowIdx, pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        pair.forEachIndexed { colIdx, attId ->
                            val itemIdx = rowIdx * 2 + colIdx
                            ChatPhotoThumbnailCard(
                                attachmentId = attId,
                                tileHeight = 92.dp,
                                showFooterMeta = false,
                                isOnline = isOnline,
                                photoUiCache = photoUiCache,
                                onLoadAttachmentBytes = onLoadAttachmentBytes,
                                onOpenPhoto = { onOpenGallery(ids, itemIdx) },
                                modifier = Modifier.weight(1f)
                            )
                        }
                        if (pair.size == 1) {
                            Spacer(modifier = Modifier.weight(1f))
                        }
                    }
                }
            }
        }
    }
}

private sealed class PhotoLoadState {
    data object Loading : PhotoLoadState()
    data class Loaded(
        val payload: ChatPhotoPayload,
        val thumbnail: ImageBitmap?
    ) : PhotoLoadState()
    data object Unavailable : PhotoLoadState()
}

@Composable
private fun ChatPhotoThumbnailCard(
    attachmentId: String,
    tileHeight: Dp,
    showFooterMeta: Boolean,
    isOnline: Boolean,
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onOpenPhoto: () -> Unit,
    modifier: Modifier = Modifier
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    var retryEpoch by remember(attachmentId) { mutableIntStateOf(0) }
    val cachedInitial = remember(attachmentId) {
        photoUiCache.getPayload(attachmentId)?.let { payload ->
            PhotoLoadState.Loaded(payload, photoUiCache.getThumb(attachmentId))
        }
    }
    // CHAT-06: Key on (attachmentId, retryEpoch, isOnline) so photos cached while offline
    // auto-retry immediately on reconnect or user tap.
    val loadState by produceState<PhotoLoadState>(
        initialValue = cachedInitial ?: PhotoLoadState.Loading,
        key1 = attachmentId,
        key2 = retryEpoch,
        key3 = isOnline
    ) {
        val existingPayload = photoUiCache.getPayload(attachmentId)
        val existingThumb = photoUiCache.getThumb(attachmentId)
        if (existingPayload != null && existingThumb != null) {
            value = PhotoLoadState.Loaded(existingPayload, existingThumb)
            return@produceState
        }

        value = PhotoLoadState.Loading
        val payload = existingPayload ?: run {
            val loaded = runCatching { onLoadAttachmentBytes(attachmentId) }.getOrNull()
            if (loaded != null && loaded.isNotEmpty()) {
                ChatPhotoPayload(attachmentId, loaded).also { photoUiCache.putPayload(it) }
            } else {
                null
            }
        }
        if (payload == null) {
            value = PhotoLoadState.Unavailable
            return@produceState
        }

        val thumb = existingThumb ?: withContext(Dispatchers.Default) {
            ImageCompressor.decodeThumbnailBitmap(payload.bytes, 512)?.asImageBitmap()
        }?.also { photoUiCache.putThumb(attachmentId, it) }

        value = PhotoLoadState.Loaded(payload, thumb)
    }

    when (val state = loadState) {
        is PhotoLoadState.Loaded -> {
            Surface(
                onClick = onOpenPhoto,
                shape = RoundedCornerShape(12.dp),
                color = editorial.surface3,
                border = BorderStroke(1.dp, editorial.borderStrong),
                modifier = modifier
            ) {
                Column {
                    if (state.thumbnail != null) {
                        Image(
                            bitmap = state.thumbnail,
                            contentDescription = stringResource(R.string.chat_photo_sent_label),
                            contentScale = ContentScale.Crop,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(tileHeight)
                        )
                    } else {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(tileHeight)
                                .background(editorial.surface3),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Image,
                                contentDescription = stringResource(R.string.chat_photo_sent_label),
                                tint = editorial.textMuted,
                                modifier = Modifier.size(26.dp)
                            )
                        }
                    }
                    if (showFooterMeta) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 9.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = stringResource(
                                    R.string.chat_photo_kb,
                                    detectImageFormatLabel(state.payload.bytes, isRussian = isRussian),
                                    state.payload.sizeKb
                                ),
                                style = MaterialTheme.typography.labelSmall,
                                color = editorial.textMuted
                            )
                            Text(
                                text = stringResource(R.string.chat_photo_open),
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = editorial.accent
                            )
                        }
                    }
                }
            }
        }

        is PhotoLoadState.Loading -> {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = editorial.surface3,
                modifier = modifier.height(tileHeight.coerceAtMost(92.dp))
            ) {
                Box(contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = editorial.accent
                    )
                }
            }
        }

        is PhotoLoadState.Unavailable -> {
            Surface(
                onClick = { retryEpoch++ },
                shape = RoundedCornerShape(10.dp),
                color = editorial.surface3,
                modifier = modifier
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Image,
                        contentDescription = null,
                        tint = editorial.textMuted,
                        modifier = Modifier.size(14.dp)
                    )
                    Text(
                        text = stringResource(R.string.chat_photo_tap_retry),
                        style = MaterialTheme.typography.labelSmall,
                        color = editorial.textMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}

private sealed class LightboxDecodeState {
    data object Decoding : LightboxDecodeState()
    data class Ready(val payload: ChatPhotoPayload, val bitmap: ImageBitmap) : LightboxDecodeState()
    data object Failed : LightboxDecodeState()
}

@Composable
private fun PhotoLightboxDialog(
    gallery: LightboxGalleryState,
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onDismiss: () -> Unit
) {
    val ids = gallery.attachmentIds
    if (ids.isEmpty()) return

    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val coroutineScope = rememberCoroutineScope()
    val safeInitial = gallery.initialIndex.coerceIn(0, ids.lastIndex)
    val pagerState = rememberPagerState(
        initialPage = safeInitial,
        pageCount = { ids.size }
    )

    var activeScale by remember { mutableFloatStateOf(1f) }
    var activeMetaSubtitle by remember { mutableStateOf("") }
    var toggleZoomTrigger by remember { mutableIntStateOf(0) }
    val isCurrentPageZoomed = activeScale > 1.04f

    LaunchedEffect(pagerState.currentPage) {
        activeScale = 1f
    }

    val zoomBadgeText = when {
        activeScale <= 1.05f -> "1×"
        abs(activeScale - 2f) <= 0.15f -> "2×"
        else -> "${(activeScale * 10f).roundToInt() / 10f}×"
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
            dismissOnBackPress = true,
            dismissOnClickOutside = true
        )
    ) {
        Surface(
            color = Color(0xF5121210),
            modifier = Modifier.fillMaxSize()
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .statusBarsPadding()
                    .navigationBarsPadding()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        if (ids.size > 1) {
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = Color.White.copy(alpha = 0.14f),
                                border = BorderStroke(1.dp, Color.White.copy(alpha = 0.22f))
                            ) {
                                Text(
                                    text = stringResource(
                                        R.string.chat_lightbox_counter,
                                        pagerState.currentPage + 1,
                                        ids.size
                                    ),
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.SemiBold,
                                    color = Color.White,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                                )
                            }
                        }
                        Column(modifier = Modifier.weight(1f, fill = false)) {
                            if (ids.size == 1) {
                                Text(
                                    text = stringResource(R.string.chat_photo_sent_label),
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.SemiBold,
                                    color = Color.White,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                            if (activeMetaSubtitle.isNotEmpty()) {
                                Text(
                                    text = activeMetaSubtitle,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = Color.White.copy(alpha = 0.72f),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Surface(
                            onClick = { toggleZoomTrigger++ },
                            shape = RoundedCornerShape(10.dp),
                            color = Color.White.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, Color.White.copy(alpha = 0.22f))
                        ) {
                            Text(
                                text = zoomBadgeText,
                                style = MaterialTheme.typography.labelMedium,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                color = Color.White,
                                modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp)
                            )
                        }
                        Surface(
                            onClick = onDismiss,
                            shape = RoundedCornerShape(10.dp),
                            color = editorial.accent
                        ) {
                            Text(
                                text = stringResource(R.string.artifact_close_btn),
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = editorial.accentFg,
                                modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp)
                            )
                        }
                    }
                }

                HorizontalDivider(color = Color.White.copy(alpha = 0.14f))

                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(Color.Black),
                    contentAlignment = Alignment.Center
                ) {
                    HorizontalPager(
                        state = pagerState,
                        userScrollEnabled = !isCurrentPageZoomed,
                        beyondViewportPageCount = 1,
                        key = { page -> "${page}_${ids[page]}" },
                        modifier = Modifier.fillMaxSize()
                    ) { page ->
                        val attId = ids[page]
                        val isActivePage = pagerState.currentPage == page
                        LightboxPhotoPage(
                            attachmentId = attId,
                            isActivePage = isActivePage,
                            isRussian = isRussian,
                            toggleZoomTrigger = if (isActivePage) toggleZoomTrigger else 0,
                            photoUiCache = photoUiCache,
                            onLoadAttachmentBytes = onLoadAttachmentBytes,
                            onActiveScaleChanged = { sc ->
                                if (isActivePage) activeScale = sc
                            },
                            onActiveMetaChanged = { meta ->
                                if (isActivePage) activeMetaSubtitle = meta
                            }
                        )
                    }

                    if (ids.size > 1 && !isCurrentPageZoomed) {
                        if (pagerState.currentPage > 0) {
                            Surface(
                                onClick = {
                                    val prev = (pagerState.currentPage - 1).coerceAtLeast(0)
                                    coroutineScope.launch { pagerState.animateScrollToPage(prev) }
                                },
                                shape = CircleShape,
                                color = Color(0xB3191917),
                                border = BorderStroke(1.dp, Color.White.copy(alpha = 0.22f)),
                                modifier = Modifier
                                    .align(Alignment.CenterStart)
                                    .padding(start = 10.dp)
                                    .size(38.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        imageVector = Icons.Rounded.ChevronLeft,
                                        contentDescription = stringResource(R.string.chat_cd_prev_photo),
                                        tint = Color.White,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                        }
                        if (pagerState.currentPage < ids.lastIndex) {
                            Surface(
                                onClick = {
                                    val next = (pagerState.currentPage + 1).coerceAtMost(ids.lastIndex)
                                    coroutineScope.launch { pagerState.animateScrollToPage(next) }
                                },
                                shape = CircleShape,
                                color = Color(0xB3191917),
                                border = BorderStroke(1.dp, Color.White.copy(alpha = 0.22f)),
                                modifier = Modifier
                                    .align(Alignment.CenterEnd)
                                    .padding(end = 10.dp)
                                    .size(38.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Icon(
                                        imageVector = Icons.Rounded.ChevronRight,
                                        contentDescription = stringResource(R.string.chat_cd_next_photo),
                                        tint = Color.White,
                                        modifier = Modifier.size(22.dp)
                                    )
                                }
                            }
                        }
                    }
                }

                if (ids.size > 1) {
                    LazyRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                        contentPadding = PaddingValues(horizontal = 4.dp)
                    ) {
                        itemsIndexed(items = ids, key = { idx, id -> "${idx}_$id" }) { idx, attId ->
                            val selected = idx == pagerState.currentPage
                            LightboxThumbStripTile(
                                attachmentId = attId,
                                selected = selected,
                                photoUiCache = photoUiCache,
                                onLoadAttachmentBytes = onLoadAttachmentBytes,
                                onClick = {
                                    coroutineScope.launch { pagerState.animateScrollToPage(idx) }
                                }
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LightboxPhotoPage(
    attachmentId: String,
    isActivePage: Boolean,
    isRussian: Boolean,
    toggleZoomTrigger: Int,
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onActiveScaleChanged: (Float) -> Unit,
    onActiveMetaChanged: (String) -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val decodeState by produceState<LightboxDecodeState>(
        initialValue = LightboxDecodeState.Decoding,
        key1 = attachmentId
    ) {
        val payload = photoUiCache.getPayload(attachmentId) ?: run {
            val loaded = runCatching { onLoadAttachmentBytes(attachmentId) }.getOrNull()
            if (loaded != null && loaded.isNotEmpty()) {
                ChatPhotoPayload(attachmentId, loaded).also { photoUiCache.putPayload(it) }
            } else {
                null
            }
        }
        if (payload == null) {
            value = LightboxDecodeState.Failed
            return@produceState
        }
        val bmp = withContext(Dispatchers.Default) {
            ImageCompressor.decodeDisplayBitmap(payload.bytes, ImageCompressor.MAX_EDGE_PX)?.asImageBitmap()
        }
        value = if (bmp != null) LightboxDecodeState.Ready(payload, bmp) else LightboxDecodeState.Failed
    }

    val readyState = decodeState as? LightboxDecodeState.Ready
    val fullBitmap = readyState?.bitmap
    val latestBitmap by rememberUpdatedState(fullBitmap)
    val metaString = if (readyState != null) {
        stringResource(
            R.string.chat_lightbox_meta,
            detectImageFormatLabel(readyState.payload.bytes, isRussian = isRussian),
            " · ${readyState.bitmap.width}×${readyState.bitmap.height}",
            readyState.payload.sizeKb
        )
    } else {
        ""
    }

    var scale by remember(attachmentId) { mutableFloatStateOf(1f) }
    var offset by remember(attachmentId) { mutableStateOf(Offset.Zero) }
    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    var zoomAnimJob by remember(attachmentId) { mutableStateOf<Job?>(null) }
    var lastHandledTrigger by remember(attachmentId) { mutableIntStateOf(toggleZoomTrigger) }
    val coroutineScope = rememberCoroutineScope()

    LaunchedEffect(isActivePage) {
        if (!isActivePage && scale != 1f) {
            zoomAnimJob?.cancel()
            scale = 1f
            offset = Offset.Zero
        }
        if (isActivePage) {
            onActiveScaleChanged(scale)
        }
    }

    LaunchedEffect(isActivePage, metaString) {
        if (isActivePage) {
            onActiveMetaChanged(metaString)
        }
    }

    LaunchedEffect(isActivePage, scale) {
        if (isActivePage) {
            onActiveScaleChanged(scale)
        }
    }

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

    LaunchedEffect(toggleZoomTrigger, isActivePage) {
        if (isActivePage && toggleZoomTrigger != lastHandledTrigger) {
            lastHandledTrigger = toggleZoomTrigger
            if (toggleZoomTrigger > 0) {
                toggleZoom(null)
            }
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .onSizeChanged { viewportSize = it }
            .pointerInput(attachmentId) {
                detectTapGestures(onDoubleTap = { tapOffset -> toggleZoom(tapOffset) })
            }
            .pointerInput(attachmentId) {
                // Only intercept & consume multi-finger pinch OR single-finger pan when zoomed (> 1.04x),
                // so 1-finger horizontal swipes at 1x flow seamlessly into HorizontalPager!
                awaitEachGesture {
                    awaitFirstDown(requireUnconsumed = false)
                    do {
                        val event = awaitPointerEvent()
                        val pressedCount = event.changes.count { it.pressed }
                        if (pressedCount >= 2 || scale > 1.04f) {
                            val zoom = event.calculateZoom()
                            val pan = event.calculatePan()
                            val centroid = event.calculateCentroid(useCurrent = false)
                            if (zoom != 1f || pan != Offset.Zero) {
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
                                    val cx = if (centroid == Offset.Unspecified) centerX else centroid.x
                                    val cy = if (centroid == Offset.Unspecified) centerY else centroid.y
                                    val rawX = (offset.x - (cx - centerX)) * zoomRatio + (cx - centerX) + pan.x
                                    val rawY = (offset.y - (cy - centerY)) * zoomRatio + (cy - centerY) + pan.y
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
                                event.changes.forEach { ch ->
                                    if (ch.positionChanged()) ch.consume()
                                }
                            }
                        }
                    } while (event.changes.any { it.pressed })
                }
            },
        contentAlignment = Alignment.Center
    ) {
        when (val st = decodeState) {
            is LightboxDecodeState.Ready -> {
                Image(
                    bitmap = st.bitmap,
                    contentDescription = stringResource(R.string.chat_cd_lightbox_photo),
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

            is LightboxDecodeState.Decoding -> {
                CircularProgressIndicator(
                    color = editorial.accent,
                    modifier = Modifier.size(32.dp),
                    strokeWidth = 2.5.dp
                )
            }

            is LightboxDecodeState.Failed -> {
                Text(
                    text = stringResource(R.string.chat_lightbox_failed),
                    style = MaterialTheme.typography.bodyMedium,
                    color = Color.White.copy(alpha = 0.8f)
                )
            }
        }
    }
}

@Composable
private fun LightboxThumbStripTile(
    attachmentId: String,
    selected: Boolean,
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onClick: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val thumb by produceState<ImageBitmap?>(
        initialValue = photoUiCache.getThumb(attachmentId),
        key1 = attachmentId
    ) {
        photoUiCache.getThumb(attachmentId)?.let {
            value = it
            return@produceState
        }
        val payload = photoUiCache.getPayload(attachmentId) ?: run {
            val loaded = runCatching { onLoadAttachmentBytes(attachmentId) }.getOrNull()
            if (loaded != null && loaded.isNotEmpty()) {
                ChatPhotoPayload(attachmentId, loaded).also { photoUiCache.putPayload(it) }
            } else {
                null
            }
        } ?: return@produceState
        value = withContext(Dispatchers.Default) {
            ImageCompressor.decodeThumbnailBitmap(payload.bytes, 256)?.asImageBitmap()
        }?.also { photoUiCache.putThumb(attachmentId, it) }
    }

    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(10.dp),
        color = Color(0xFF1F1F1C),
        border = BorderStroke(
            width = if (selected) 2.dp else 1.dp,
            color = if (selected) editorial.accent else Color.White.copy(alpha = 0.22f)
        ),
        modifier = Modifier.size(48.dp)
    ) {
        val bmp = thumb
        if (bmp != null) {
            Image(
                bitmap = bmp,
                contentDescription = null,
                contentScale = ContentScale.Crop,
                alpha = if (selected) 1f else 0.62f,
                modifier = Modifier.fillMaxSize()
            )
        } else {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = Icons.Rounded.Image,
                    contentDescription = null,
                    tint = Color.White.copy(alpha = 0.55f),
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

// =========================================================================
// Feature 3: Single-Line Expandable Thought Cluster Row (Zero Flood!)
// =========================================================================

@Composable
private fun EditorialThoughtClusterRow(
    cluster: ChatDisplayItem.ThoughtClusterItem,
    nowMs: Long
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    var expanded by remember(cluster.stableKey) { mutableStateOf(false) }
    var showRawTrace by remember(cluster.stableKey) { mutableStateOf(false) }

    val rangeLabel = SessionTimeFormatter.formatThoughtTimestampRange(
        createdAtMs = cluster.createdAt,
        updatedAtMs = cluster.updatedAt,
        nowMs = nowMs,
        isRussian = isRussian
    )
    val rowLabel = if (rangeLabel.isNotEmpty()) {
        "${cluster.headline} · $rangeLabel"
    } else {
        cluster.headline
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 2.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Surface(
            onClick = { expanded = !expanded },
            shape = RoundedCornerShape(12.dp),
            color = if (expanded) editorial.surface else Color.Transparent,
            border = if (expanded) BorderStroke(1.dp, editorial.border) else null,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = if (expanded) 10.dp else 4.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp)
            ) {
                if (cluster.isStreaming) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(editorial.accent)
                    )
                } else {
                    Text(
                        text = "✦",
                        fontSize = 12.sp,
                        color = editorial.accent
                    )
                }
                Text(
                    text = rowLabel,
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium
                    ),
                    color = editorial.textMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = if (expanded) "▾" else "▸",
                    fontSize = 12.sp,
                    color = editorial.textFaint
                )
            }
        }

        AnimatedVisibility(visible = expanded) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 10.dp, end = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Box(
                    modifier = Modifier
                        .width(2.dp)
                        .heightIn(min = 24.dp)
                        .background(editorial.borderStrong, RoundedCornerShape(2.dp))
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    if (cluster.bullets.isNotEmpty()) {
                        cluster.bullets.forEach { bullet ->
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.Top
                            ) {
                                Text(
                                    text = "•",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = editorial.accent
                                )
                                Text(
                                    text = bullet,
                                    style = MaterialTheme.typography.bodySmall.copy(
                                        fontSize = 12.5.sp,
                                        lineHeight = 18.sp
                                    ),
                                    color = editorial.textMuted,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    } else if (cluster.summary.isNotBlank()) {
                        Text(
                            text = cluster.summary,
                            style = MaterialTheme.typography.bodySmall,
                            color = editorial.textMuted
                        )
                    }

                    if (cluster.rawFullText.isNotBlank()) {
                        Text(
                            text = stringResource(
                                if (showRawTrace) R.string.chat_thought_hide_raw else R.string.chat_thought_show_raw
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            color = editorial.accent,
                            modifier = Modifier
                                .padding(top = 2.dp)
                                .clickable { showRawTrace = !showRawTrace }
                        )
                        AnimatedVisibility(visible = showRawTrace) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = editorial.codeBg,
                                border = BorderStroke(1.dp, editorial.border),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 4.dp)
                            ) {
                                Text(
                                    text = cluster.rawFullText,
                                    style = MaterialTheme.typography.bodySmall.copy(fontSize = 12.sp, lineHeight = 17.sp),
                                    color = editorial.textMuted,
                                    modifier = Modifier.padding(10.dp)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

// =========================================================================
// Editorial Borderless Assistant Response + Clickable Artifact Cards (Feature 6)
// =========================================================================

@Composable
private fun EditorialAssistantMessage(
    message: ChatMessageDto,
    nowMs: Long,
    onOpenArtifactPreview: (artifactId: String, fallbackTitle: String) -> Unit,
    onLoadArtifactImageBytes: (suspend (String) -> ByteArray?)? = null
) {
    val editorial = LocalEditorialPalette.current
    val clipboard = LocalClipboardManager.current
    val isRussian = isRussianLocale()
    val sanitizedText = remember(message.text, isRussian) {
        SecuritySanitizer.sanitizeMobileMarkdown(message.text, isRussian = isRussian)
    }
    var copiedReply by remember(message.messageId) { mutableStateOf(false) }

    LaunchedEffect(copiedReply) {
        if (copiedReply) {
            delay(2_000L)
            copiedReply = false
        }
    }

    val artifactLinks = remember(sanitizedText) {
        InlineMarkdownLinkTokenizer.extractArtifactLinks(sanitizedText)
            .distinctBy { it.artifactId }
            .take(6)
    }
    val timeLabel = SessionTimeFormatter.formatMessageTimestamp(
        message.effectiveUpdatedAt,
        nowMs,
        isRussian = isRussian
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        // Subtle Editorial Attribution + Timestamp
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = "✦ Antigravity",
                style = MaterialTheme.typography.labelSmall.copy(
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.SemiBold
                ),
                color = editorial.accent
            )
            if (timeLabel.isNotEmpty()) {
                Text(
                    text = "· $timeLabel",
                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                    color = editorial.textFaint
                )
            }
            if (message.isStreaming) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(editorial.green)
                )
                Text(
                    text = stringResource(R.string.chat_typing),
                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                    color = editorial.textMuted
                )
            }
        }

        // Borderless Editorial Markdown Body (A10: SelectionContainer strictly on completed replies only!)
        if (sanitizedText.isNotBlank()) {
            if (!message.isStreaming) {
                SelectionContainer {
                    MarkdownMessageBody(
                        text = sanitizedText,
                        onOpenArtifactPreview = onOpenArtifactPreview,
                        onLoadArtifactImageBytes = onLoadArtifactImageBytes
                    )
                }
            } else {
                MarkdownMessageBody(
                    text = sanitizedText,
                    onOpenArtifactPreview = onOpenArtifactPreview,
                    onLoadArtifactImageBytes = onLoadArtifactImageBytes
                )
            }
        }

        // A10: Subtle bottom-left Copy icon button OUTSIDE SelectionContainer on completed replies
        if (!message.isStreaming && sanitizedText.isNotBlank()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Start,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(30.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .clickable(role = Role.Button) {
                            clipboard.setText(AnnotatedString(sanitizedText))
                            copiedReply = true
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = if (copiedReply) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                        contentDescription = stringResource(
                            if (copiedReply) R.string.chat_cd_copied else R.string.chat_cd_copy_reply
                        ),
                        tint = if (copiedReply) editorial.green else editorial.textMuted,
                        modifier = Modifier.size(16.dp)
                    )
                }
            }
        }

        // Feature 6: Prominent Clickable Artifact Preview Cards
        if (artifactLinks.isNotEmpty()) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                artifactLinks.forEach { link ->
                    val (iconEmoji, subtitle) = remember(link.label, isRussian) {
                        classifyArtifactCardMeta(link.label, isRussian = isRussian)
                    }
                    Surface(
                        onClick = { onOpenArtifactPreview(link.artifactId, link.label) },
                        shape = RoundedCornerShape(16.dp),
                        color = editorial.surface,
                        border = BorderStroke(1.dp, editorial.borderStrong),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 11.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Surface(
                                shape = RoundedCornerShape(11.dp),
                                color = editorial.accentSoft,
                                modifier = Modifier.size(36.dp)
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    Text(text = iconEmoji, fontSize = 17.sp)
                                }
                            }
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    text = link.label,
                                    style = MaterialTheme.typography.titleSmall.copy(fontSize = 13.5.sp),
                                    color = editorial.text,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = subtitle,
                                    style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.5.sp),
                                    color = editorial.accent,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun EditorialToolExecutionRow(
    message: ChatMessageDto,
    nowMs: Long
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    var showDiff by remember(message.messageId) { mutableStateOf(false) }
    val timeLabel = SessionTimeFormatter.formatMessageTimestamp(
        message.effectiveUpdatedAt,
        nowMs,
        isRussian = isRussian
    )

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = editorial.surface,
        border = BorderStroke(1.dp, editorial.border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Build,
                        contentDescription = null,
                        tint = editorial.honey,
                        modifier = Modifier.size(14.dp)
                    )
                    Text(
                        text = message.toolName ?: stringResource(R.string.chat_tool_default),
                        style = MaterialTheme.typography.labelMedium,
                        color = editorial.text,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (!message.toolStatus.isNullOrBlank()) {
                        Text(
                            text = message.toolStatus,
                            style = MaterialTheme.typography.labelSmall,
                            color = editorial.textMuted
                        )
                    }
                    if (timeLabel.isNotEmpty()) {
                        Text(
                            text = timeLabel,
                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                            color = editorial.textFaint
                        )
                    }
                }
            }
            if (message.text.isNotBlank()) {
                Text(
                    text = message.text,
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    color = editorial.textMuted,
                    maxLines = 6,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (message.diff != null) {
                Text(
                    text = if (showDiff) {
                        stringResource(R.string.chat_diff_hide, message.diff.path)
                    } else {
                        stringResource(R.string.chat_diff_show, message.diff.path)
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = editorial.accent,
                    modifier = Modifier.clickable { showDiff = !showDiff }
                )
                AnimatedVisibility(visible = showDiff) {
                    DiffPreviewBox(diff = message.diff)
                }
            }
        }
    }
}

@Composable
private fun SystemMessagePill(message: ChatMessageDto) {
    val editorial = LocalEditorialPalette.current
    Box(
        modifier = Modifier.fillMaxWidth(),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = editorial.surface2,
            border = BorderStroke(1.dp, editorial.border)
        ) {
            Text(
                text = message.text,
                style = MaterialTheme.typography.bodySmall,
                color = editorial.textMuted,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
            )
        }
    }
}

/**
 * High-trust Allow / Deny Permission Card (RT-02 / RT-09):
 * - Activity enforces FLAG_SECURE while any card is visible.
 * - Full wrapped monospace command box (never single-line ellipsized) with BiDi/ANSI already stripped.
 * - Highlights Swarm `@workerName` bee badge, timestamp, and shell-chaining warnings.
 */
@Composable
private fun PermissionApprovalCard(
    permission: PermissionRequestDto,
    policyLabel: String,
    nowMs: Long,
    isInFlight: Boolean,
    onRespond: (optionId: String) -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val timeLabel = SessionTimeFormatter.formatMessageTimestamp(
        permission.createdAt,
        nowMs,
        isRussian = isRussian
    )
    val hasChaining = remember(permission.commandOrPath) {
        SecuritySanitizer.hasShellChaining(permission.commandOrPath)
    }
    val allowOptionId = remember(permission.options) {
        permission.options.firstOrNull {
            it.optionId.equals("allow", ignoreCase = true) ||
                it.kind.contains("allow", ignoreCase = true)
        }?.optionId ?: "allow"
    }
    val denyOptionId = remember(permission.options) {
        permission.options.firstOrNull {
            it.optionId.equals("deny", ignoreCase = true) ||
                it.kind.contains("reject", ignoreCase = true) ||
                it.kind.contains("deny", ignoreCase = true)
        }?.optionId ?: "deny"
    }

    Surface(
        shape = RoundedCornerShape(18.dp),
        color = editorial.surface,
        border = BorderStroke(1.5.dp, editorial.honeyBorder),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = editorial.honey,
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = stringResource(R.string.chat_perm_title),
                        style = MaterialTheme.typography.titleSmall,
                        color = editorial.honey
                    )
                }
                Text(
                    text = if (timeLabel.isNotEmpty()) "$policyLabel · $timeLabel" else policyLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = editorial.textMuted
                )
            }

            if (!permission.workerName.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = editorial.honeySoft,
                    border = BorderStroke(1.dp, editorial.honeyBorder)
                ) {
                    Text(
                        text = stringResource(R.string.chat_perm_bee_badge, permission.workerName),
                        style = MaterialTheme.typography.labelMedium,
                        color = editorial.honey,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }
            }

            Text(
                text = permission.title.ifBlank {
                    permission.toolName.ifBlank { stringResource(R.string.chat_perm_default_action) }
                },
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
                color = editorial.text
            )

            if (permission.cwdDisplay.isNotBlank()) {
                Text(
                    text = stringResource(R.string.chat_perm_folder, permission.cwdDisplay),
                    style = MaterialTheme.typography.bodySmall,
                    color = editorial.textMuted
                )
            }

            if (hasChaining) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = editorial.dangerSoft,
                    border = BorderStroke(1.dp, editorial.danger.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = editorial.danger,
                            modifier = Modifier.size(15.dp)
                        )
                        Text(
                            text = stringResource(R.string.chat_perm_chaining_warn),
                            style = MaterialTheme.typography.labelSmall,
                            color = editorial.danger
                        )
                    }
                }
            }

            // Full wrapped monospace command display (NEVER truncated horizontally)
            if (permission.commandOrPath.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = editorial.codeBg,
                    border = BorderStroke(1.dp, editorial.border),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = permission.commandOrPath,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        lineHeight = 17.sp,
                        softWrap = true,
                        color = editorial.text,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }

            if (permission.diff != null) {
                DiffPreviewBox(diff = permission.diff)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = { onRespond(denyOptionId) },
                    enabled = !isInFlight,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Text(stringResource(R.string.chat_perm_deny), fontWeight = FontWeight.SemiBold)
                }
                Button(
                    onClick = { onRespond(allowOptionId) },
                    enabled = !isInFlight,
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = editorial.accent,
                        contentColor = editorial.accentFg
                    ),
                    modifier = Modifier.weight(1f)
                ) {
                    if (isInFlight) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = editorial.accentFg
                        )
                    } else {
                        Text(stringResource(R.string.chat_perm_allow), fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@Composable
private fun DiffPreviewBox(diff: DiffPayloadDto) {
    val editorial = LocalEditorialPalette.current
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = editorial.codeBg,
        border = BorderStroke(1.dp, editorial.border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .padding(8.dp)
                .horizontalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            if (diff.path.isNotBlank()) {
                Text(
                    text = diff.path,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = editorial.accent
                )
            }
            if (diff.oldText.isNotBlank()) {
                diff.oldText.lines().take(6).forEach { line ->
                    Text(
                        text = "- $line",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = editorial.danger
                    )
                }
            }
            if (diff.newText.isNotBlank()) {
                diff.newText.lines().take(6).forEach { line ->
                    Text(
                        text = "+ $line",
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        color = editorial.green
                    )
                }
            }
        }
    }
}

// =========================================================================
// Safe Editorial Markdown, Inline Clickable Links & Code Block Renderer
// =========================================================================

internal sealed class MarkdownBlock {
    data class Heading(val level: Int, val text: String) : MarkdownBlock()
    data class BulletItem(
        val marker: String,
        val text: String,
        val indentLevel: Int = 0,
        val isOrdered: Boolean = false
    ) : MarkdownBlock()
    data class Quote(val text: String) : MarkdownBlock()
    data object HorizontalRule : MarkdownBlock()
    data class Paragraph(val text: String) : MarkdownBlock()
    data class ArtifactImage(val altText: String, val artifactId: String) : MarkdownBlock()
    data class CodeBlock(val lang: String, val code: String) : MarkdownBlock()
}

private const val MAX_INLINE_MD_DEPTH = 4
private const val MD_IMAGE_SCHEME_ANCHOR = "](arl-artifact://"

private fun isLowerHex32Id(s: String): Boolean {
    if (s.length != 32) return false
    for (ch in s) {
        if (ch !in '0'..'9' && ch !in 'a'..'f') return false
    }
    return true
}

/**
 * Strict O(N) linear splitter extracting `![alt](arl-artifact://<32-hex>)` embeds
 * (including empty `alt` `![](arl-artifact://...)`) into [MarkdownBlock.ArtifactImage] blocks.
 */
private fun splitParagraphOnArtifactImages(rawParagraph: String): List<MarkdownBlock> {
    val trimmedAll = rawParagraph.trim()
    if (trimmedAll.isEmpty()) return emptyList()
    if (!trimmedAll.contains("![") || !trimmedAll.contains(MD_IMAGE_SCHEME_ANCHOR)) {
        return listOf(MarkdownBlock.Paragraph(trimmedAll))
    }

    val out = ArrayList<MarkdownBlock>()
    val n = trimmedAll.length
    var emittedUpTo = 0
    var searchPos = 0

    while (searchPos < n) {
        val bang = trimmedAll.indexOf("![", searchPos)
        if (bang < 0) break
        val anchor = trimmedAll.indexOf(MD_IMAGE_SCHEME_ANCHOR, bang + 2)
        if (anchor < 0) break
        val altSlice = trimmedAll.substring(bang + 2, anchor)
        if (altSlice.indexOf('\n') >= 0 || altSlice.indexOf('\r') >= 0 || altSlice.indexOf('[') >= 0) {
            searchPos = bang + 2
            continue
        }
        val idStart = anchor + MD_IMAGE_SCHEME_ANCHOR.length
        val idEnd = idStart + 32
        if (idEnd < n && trimmedAll[idEnd] == ')' && isLowerHex32Id(trimmedAll.substring(idStart, idEnd))) {
            val before = trimmedAll.substring(emittedUpTo, bang).trim()
            if (before.isNotEmpty()) {
                out += MarkdownBlock.Paragraph(before)
            }
            val cleanAlt = SecuritySanitizer.sanitizeSingleLine(altSlice.trim(), 140)
            out += MarkdownBlock.ArtifactImage(
                altText = cleanAlt,
                artifactId = trimmedAll.substring(idStart, idEnd)
            )
            emittedUpTo = idEnd + 1
            searchPos = idEnd + 1
        } else {
            searchPos = anchor + 2
        }
    }

    if (emittedUpTo == 0) {
        return listOf(MarkdownBlock.Paragraph(trimmedAll))
    }
    if (emittedUpTo < n) {
        val tail = trimmedAll.substring(emittedUpTo).trim()
        if (tail.isNotEmpty()) {
            out += MarkdownBlock.Paragraph(tail)
        }
    }
    return out
}

private fun countLeadingIndentColumns(line: String): Int {
    var cols = 0
    for (ch in line) {
        when (ch) {
            ' ' -> cols += 1
            '\t' -> cols += 2
            else -> break
        }
    }
    return cols
}

private fun isHorizontalRuleLine(line: String): Boolean {
    var marker = '\u0000'
    var count = 0
    for (ch in line) {
        if (ch == ' ' || ch == '\t') continue
        if (ch == '-' || ch == '*' || ch == '_') {
            if (marker == '\u0000') {
                marker = ch
            } else if (marker != ch) {
                return false
            }
            count++
        } else {
            return false
        }
    }
    return count >= 3
}

/**
 * Strict O(N) block markdown parser (zero backtracking regexes):
 * - Preserves `---` / `***` / `___` as [MarkdownBlock.HorizontalRule].
 * - Preserves nested list indentation (`indentLevel` 0..3) with distinct unordered markers (`•`, `–`, `◦`).
 */
internal fun parseMarkdownBlocks(raw: String): List<MarkdownBlock> {
    if (raw.isBlank()) return emptyList()
    val result = mutableListOf<MarkdownBlock>()
    val lines = raw.lines()
    val paragraphBuf = StringBuilder()
    val codeBuf = StringBuilder()
    var inCode = false
    var codeFenceChar = '\u0000'
    var codeFenceLen = 0
    var carouselFenceChar = '\u0000'
    var carouselFenceLen = 0
    var codeLang = ""

    fun flushParagraph() {
        val text = paragraphBuf.toString().trim()
        if (text.isNotEmpty()) {
            result.addAll(splitParagraphOnArtifactImages(text))
        }
        paragraphBuf.setLength(0)
    }

    fun flushCode() {
        val content = codeBuf.toString().trimEnd('\n')
        result += MarkdownBlock.CodeBlock(codeLang, content)
        codeBuf.setLength(0)
    }

    for (line in lines) {
        val indentCols = countLeadingIndentColumns(line)
        val trimmed = line.trimStart()
        // CHAT-06: Support both backtick (```) and tilde (~~~) fenced code blocks
        if (trimmed.startsWith("```") || trimmed.startsWith("~~~")) {
            val fenceChar = trimmed[0]
            var fenceLen = 0
            while (fenceLen < trimmed.length && trimmed[fenceLen] == fenceChar) fenceLen++
            val fenceRest = trimmed.substring(fenceLen).trim()
            val validBacktickInfo = fenceChar != '`' || !fenceRest.contains('`')
            if (!inCode) {
                if (carouselFenceLen == 0 && fenceRest.equals("carousel", ignoreCase = true)) {
                    flushParagraph()
                    carouselFenceChar = fenceChar
                    carouselFenceLen = fenceLen
                    continue
                }
                if (carouselFenceLen > 0 && fenceChar == carouselFenceChar && fenceLen >= carouselFenceLen && fenceRest.isEmpty()) {
                    flushParagraph()
                    carouselFenceChar = '\u0000'
                    carouselFenceLen = 0
                    continue
                }
                if (validBacktickInfo) {
                    flushParagraph()
                    inCode = true
                    codeFenceChar = fenceChar
                    codeFenceLen = fenceLen
                    codeLang = fenceRest.take(20)
                    continue
                }
            } else if (fenceChar == codeFenceChar && fenceLen >= codeFenceLen && fenceRest.isEmpty()) {
                flushCode()
                inCode = false
                codeFenceChar = '\u0000'
                codeFenceLen = 0
                codeLang = ""
                continue
            }
        }

        if (inCode) {
            if (codeBuf.isNotEmpty()) codeBuf.append('\n')
            codeBuf.append(line)
            continue
        }

        if (trimmed == "<!-- slide -->") {
            flushParagraph()
            result += MarkdownBlock.HorizontalRule
            continue
        }

        if (line.isBlank()) {
            flushParagraph()
            continue
        }

        if (isHorizontalRuleLine(line)) {
            flushParagraph()
            result += MarkdownBlock.HorizontalRule
            continue
        }

        // Heading: 0..3 leading spaces, 1..6 `#`, whitespace, title (strips optional trailing ` #...`) (CHAT-06)
        if (indentCols <= 3 && trimmed.startsWith("#")) {
            var hashes = 0
            while (hashes < trimmed.length && hashes < 7 && trimmed[hashes] == '#') hashes++
            if (hashes in 1..6 && hashes < trimmed.length && (trimmed[hashes] == ' ' || trimmed[hashes] == '\t')) {
                var endIdx = trimmed.length
                while (endIdx > hashes && trimmed[endIdx - 1].isWhitespace()) endIdx--
                var hashTrim = endIdx
                while (hashTrim > hashes && trimmed[hashTrim - 1] == '#') hashTrim--
                if (hashTrim > hashes && (trimmed[hashTrim - 1] == ' ' || trimmed[hashTrim - 1] == '\t')) {
                    endIdx = hashTrim
                }
                val title = trimmed.substring(hashes, endIdx).trim()
                if (title.isNotEmpty()) {
                    flushParagraph()
                    result += MarkdownBlock.Heading(hashes, title)
                    continue
                }
            }
        }

        val indentLevel = (indentCols / 2).coerceIn(0, 3)

        // Unordered list item (- / * / • followed by space/tab)
        if (trimmed.length >= 2 &&
            (trimmed[0] == '-' || trimmed[0] == '*' || trimmed[0] == '•') &&
            (trimmed[1] == ' ' || trimmed[1] == '\t')
        ) {
            val itemText = trimmed.substring(2).trim()
            if (itemText.isNotEmpty()) {
                flushParagraph()
                val bulletGlyph = when (indentLevel) {
                    0 -> "•"
                    1 -> "–"
                    else -> "◦"
                }
                result += MarkdownBlock.BulletItem(
                    marker = bulletGlyph,
                    text = itemText,
                    indentLevel = indentLevel,
                    isOrdered = false
                )
                continue
            }
        }

        // Ordered list item (1..4 digits + '.' + space/tab)
        if (trimmed.isNotEmpty() && trimmed[0].isDigit()) {
            var d = 0
            while (d < trimmed.length && d < 5 && trimmed[d].isDigit()) d++
            if (d in 1..4 &&
                d + 1 < trimmed.length &&
                trimmed[d] == '.' &&
                (trimmed[d + 1] == ' ' || trimmed[d + 1] == '\t')
            ) {
                val itemText = trimmed.substring(d + 2).trim()
                if (itemText.isNotEmpty()) {
                    flushParagraph()
                    result += MarkdownBlock.BulletItem(
                        marker = trimmed.substring(0, d + 1),
                        text = itemText,
                        indentLevel = indentLevel,
                        isOrdered = true
                    )
                    continue
                }
            }
        }

        // Blockquote
        if (trimmed.startsWith(">")) {
            flushParagraph()
            val q = trimmed.removePrefix(">").trim()
            if (q.isNotEmpty()) {
                result += MarkdownBlock.Quote(q)
            }
            continue
        }

        if (paragraphBuf.isNotEmpty()) paragraphBuf.append('\n')
        paragraphBuf.append(line)
    }

    if (inCode) {
        flushCode()
    } else {
        flushParagraph()
    }
    return result
}

private fun isStandaloneSingleStar(raw: String, pos: Int, start: Int, limit: Int): Boolean =
    raw[pos] == '*' &&
        (pos == start || raw[pos - 1] != '*') &&
        (pos + 1 == limit || raw[pos + 1] != '*')

private fun indexOfDelimBounded(raw: String, delim: String, from: Int, limit: Int): Int {
    val idx = raw.indexOf(delim, from)
    return if (idx in from..(limit - delim.length)) idx else -1
}

private fun indexOfCharBounded(raw: String, ch: Char, from: Int, limit: Int): Int {
    val idx = raw.indexOf(ch, from)
    return if (idx in from until limit) idx else -1
}

/**
 * Depth-bounded (`maxDepth = 4`) strict O(N) linear recursive inline markdown parser:
 * - Handles nested inline code inside bold/italic/strikethrough (e.g. `` **bold with `code`** ``)
 *   with ZERO raw backticks left visible.
 * - Exhausted-delimiter guards & lazy rightmost-valid-star scan prevent quadratic rescanning on
 *   64+ KiB adversarial unclosed delimiter streams.
 */
private fun AnnotatedString.Builder.appendPlainInlineMarkdown(
    raw: String,
    start: Int,
    limit: Int,
    codeBg: Color,
    codeFg: Color,
    depth: Int
) {
    if (start >= limit) return
    if (depth >= MAX_INLINE_MD_DEPTH) {
        append(raw, start, limit)
        return
    }

    var noBacktick = false
    var noTripleStar = false
    var noDoubleStar = false
    var noTilde = false
    var lastValidSingleStar = -2 // -2 = not yet scanned; -1 = none exists

    var i = start
    while (i < limit) {
        val ch = raw[i]

        // 1. Inline code leaf: `code` (does NOT recurse into inner markdown)
        if (ch == '`' && !noBacktick) {
            val end = indexOfCharBounded(raw, '`', i + 1, limit)
            if (end < 0) {
                noBacktick = true
                append(ch)
                i++
                continue
            }
            if (end > i + 1) {
                withStyle(
                    SpanStyle(
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.Medium,
                        color = codeFg,
                        background = codeBg
                    )
                ) {
                    append('\u2009')
                    append(raw, i + 1, end)
                    append('\u2009')
                }
                i = end + 1
                continue
            }
            // Empty `` -> emit literally and advance O(1)
            append(ch)
            i++
            continue
        }

        // 2. Bold + Italic: ***text***
        if (ch == '*' && !noTripleStar && i + 3 <= limit && raw.startsWith("***", i)) {
            val end = indexOfDelimBounded(raw, "***", i + 3, limit)
            if (end < 0) {
                noTripleStar = true
            } else if (end > i + 3) {
                withStyle(SpanStyle(fontWeight = FontWeight.Bold, fontStyle = FontStyle.Italic)) {
                    appendPlainInlineMarkdown(raw, i + 3, end, codeBg, codeFg, depth + 1)
                }
                i = end + 3
                continue
            }
        }

        // 3. Bold: **text** (supports nested `code`, *italic*, ~~strike~~)
        if (ch == '*' && !noDoubleStar && i + 2 <= limit && raw.startsWith("**", i)) {
            var end = indexOfDelimBounded(raw, "**", i + 2, limit)
            if (end < 0) {
                noDoubleStar = true
            } else if (end > i + 2) {
                // Handle `**bold and *italic***` cleanly by closing on the trailing pair of stars
                while (end + 2 < limit && raw[end + 2] == '*') {
                    end++
                }
                withStyle(SpanStyle(fontWeight = FontWeight.Bold)) {
                    appendPlainInlineMarkdown(raw, i + 2, end, codeBg, codeFg, depth + 1)
                }
                i = end + 2
                continue
            } else {
                append(ch)
                i++
                continue
            }
        }

        // 4. Strikethrough: ~~text~~
        if (ch == '~' && !noTilde && i + 2 <= limit && raw.startsWith("~~", i)) {
            val end = indexOfDelimBounded(raw, "~~", i + 2, limit)
            if (end < 0) {
                noTilde = true
            } else if (end > i + 2) {
                withStyle(SpanStyle(textDecoration = TextDecoration.LineThrough)) {
                    appendPlainInlineMarkdown(raw, i + 2, end, codeBg, codeFg, depth + 1)
                }
                i = end + 2
                continue
            } else {
                append(ch)
                i++
                continue
            }
        }

        // 5. Italic: *text* (strict O(N) via lazy rightmost valid standalone closing star)
        if (ch == '*' &&
            isStandaloneSingleStar(raw, i, start, limit) &&
            i + 1 < limit &&
            !raw[i + 1].isWhitespace()
        ) {
            if (lastValidSingleStar == -2) {
                var found = -1
                var p = limit - 1
                while (p > start) {
                    if (isStandaloneSingleStar(raw, p, start, limit) && !raw[p - 1].isWhitespace()) {
                        found = p
                        break
                    }
                    p--
                }
                lastValidSingleStar = found
            }
            if (i + 1 < lastValidSingleStar) {
                var end = -1
                var scan = i + 2
                while (scan <= lastValidSingleStar) {
                    if (isStandaloneSingleStar(raw, scan, start, limit) && !raw[scan - 1].isWhitespace()) {
                        end = scan
                        break
                    }
                    scan++
                }
                if (end > i + 1) {
                    withStyle(SpanStyle(fontStyle = FontStyle.Italic)) {
                        appendPlainInlineMarkdown(raw, i + 1, end, codeBg, codeFg, depth + 1)
                    }
                    i = end + 1
                    continue
                }
            }
        }

        append(ch)
        i++
    }
}

internal fun buildInlineFormattedTextWithLinks(
    raw: String,
    codeBg: Color,
    codeFg: Color,
    chipBg: Color,
    chipFg: Color,
    linkColor: Color,
    onArtifactClick: (artifactId: String, label: String) -> Unit = { _, _ -> },
    onExternalHttpsClick: (url: String) -> Unit = {}
): AnnotatedString = buildAnnotatedString {
    val tokens = InlineMarkdownLinkTokenizer.tokenize(raw)
    val linkStyles = TextLinkStyles(
        style = SpanStyle(
            color = linkColor,
            fontWeight = FontWeight.Medium,
            textDecoration = TextDecoration.Underline
        )
    )
    for (tok in tokens) {
        when (tok) {
            is InlineMarkdownToken.PlainText -> appendPlainInlineMarkdown(
                raw = tok.text,
                start = 0,
                limit = tok.text.length,
                codeBg = codeBg,
                codeFg = codeFg,
                depth = 0
            )
            is InlineMarkdownToken.FileChip -> {
                // Non-clickable inline file chip: strips host path and NEVER emits LinkAnnotation / Intent
                withStyle(
                    SpanStyle(
                        fontFamily = FontFamily.SansSerif,
                        fontSize = 12.5.sp,
                        fontWeight = FontWeight.Medium,
                        color = chipFg,
                        background = chipBg
                    )
                ) {
                    append("\u2009📦 ")
                    append(tok.displayName)
                    append('\u2009')
                }
            }
            is InlineMarkdownToken.ArtifactLink -> {
                withLink(
                    LinkAnnotation.Clickable(
                        tag = "artifact_${tok.artifactId}",
                        styles = linkStyles
                    ) {
                        onArtifactClick(tok.artifactId, tok.label)
                    }
                ) {
                    append(tok.label)
                }
            }
            is InlineMarkdownToken.ExternalHttpsLink -> {
                withLink(
                    LinkAnnotation.Clickable(
                        tag = "https_link",
                        styles = linkStyles
                    ) {
                        onExternalHttpsClick(tok.url)
                    }
                ) {
                    append(tok.label)
                }
            }
        }
    }
}

@Composable
internal fun MarkdownMessageBody(
    text: String,
    onOpenArtifactPreview: (artifactId: String, fallbackTitle: String) -> Unit = { _, _ -> },
    onLoadArtifactImageBytes: (suspend (String) -> ByteArray?)? = null
) {
    val context = LocalContext.current
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val sanitized = remember(text, isRussian) {
        SecuritySanitizer.sanitizeMobileMarkdown(text, isRussian = isRussian)
    }
    val blocks = remember(sanitized) { parseMarkdownBlocks(sanitized) }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        blocks.forEach { block ->
            when (block) {
                is MarkdownBlock.HorizontalRule -> {
                    HorizontalDivider(
                        thickness = 1.dp,
                        color = editorial.borderStrong,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp)
                    )
                }

                is MarkdownBlock.Heading -> {
                    val styled = remember(
                        block.text,
                        editorial.surface2,
                        editorial.codeFg,
                        editorial.text,
                        editorial.accent
                    ) {
                        buildInlineFormattedTextWithLinks(
                            raw = block.text,
                            codeBg = editorial.surface2,
                            codeFg = editorial.codeFg,
                            chipBg = editorial.surface2,
                            chipFg = editorial.text,
                            linkColor = editorial.accent,
                            onArtifactClick = onOpenArtifactPreview,
                            onExternalHttpsClick = { url -> openSafeExternalHttpsUrl(context, url) }
                        )
                    }
                    val fontSize = when (block.level) {
                        1 -> 20.sp
                        2 -> 17.5.sp
                        3 -> 15.5.sp
                        4 -> 14.5.sp
                        else -> 13.5.sp
                    }
                    val lineHeight = when (block.level) {
                        1 -> 26.sp
                        2 -> 23.sp
                        3 -> 21.sp
                        4 -> 20.sp
                        else -> 19.sp
                    }
                    val topPad = when (block.level) {
                        1 -> 10.dp
                        2 -> 8.dp
                        3 -> 6.dp
                        else -> 4.dp
                    }
                    val bottomPad = when (block.level) {
                        1 -> 4.dp
                        2 -> 2.dp
                        else -> 1.dp
                    }
                    Text(
                        text = styled,
                        style = MaterialTheme.typography.titleSmall.copy(
                            fontSize = fontSize,
                            fontWeight = if (block.level <= 2) FontWeight.Bold else FontWeight.SemiBold,
                            lineHeight = lineHeight
                        ),
                        color = if (block.level >= 5) editorial.textMuted else editorial.text,
                        modifier = Modifier.padding(top = topPad, bottom = bottomPad)
                    )
                }

                is MarkdownBlock.BulletItem -> {
                    val styled = remember(
                        block.text,
                        editorial.surface2,
                        editorial.codeFg,
                        editorial.text,
                        editorial.accent
                    ) {
                        buildInlineFormattedTextWithLinks(
                            raw = block.text,
                            codeBg = editorial.surface2,
                            codeFg = editorial.codeFg,
                            chipBg = editorial.surface2,
                            chipFg = editorial.text,
                            linkColor = editorial.accent,
                            onArtifactClick = onOpenArtifactPreview,
                            onExternalHttpsClick = { url -> openSafeExternalHttpsUrl(context, url) }
                        )
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = (block.indentLevel * 16).dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Box(
                            modifier = Modifier.widthIn(min = if (block.isOrdered) 22.dp else 16.dp),
                            contentAlignment = Alignment.TopStart
                        ) {
                            Text(
                                text = block.marker,
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = editorial.accent
                            )
                        }
                        Text(
                            text = styled,
                            style = MaterialTheme.typography.bodyLarge,
                            color = editorial.text,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }

                is MarkdownBlock.Quote -> {
                    val styled = remember(
                        block.text,
                        editorial.surface2,
                        editorial.codeFg,
                        editorial.text,
                        editorial.accent
                    ) {
                        buildInlineFormattedTextWithLinks(
                            raw = block.text,
                            codeBg = editorial.surface2,
                            codeFg = editorial.codeFg,
                            chipBg = editorial.surface2,
                            chipFg = editorial.text,
                            linkColor = editorial.accent,
                            onArtifactClick = onOpenArtifactPreview,
                            onExternalHttpsClick = { url -> openSafeExternalHttpsUrl(context, url) }
                        )
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(editorial.surface)
                            .padding(horizontal = 10.dp, vertical = 7.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Box(
                            modifier = Modifier
                                .width(3.dp)
                                .height(18.dp)
                                .background(editorial.accent, RoundedCornerShape(2.dp))
                        )
                        Text(
                            text = styled,
                            style = MaterialTheme.typography.bodyMedium,
                            color = editorial.textMuted,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }

                is MarkdownBlock.Paragraph -> {
                    val styled = remember(
                        block.text,
                        editorial.surface2,
                        editorial.codeFg,
                        editorial.text,
                        editorial.accent
                    ) {
                        buildInlineFormattedTextWithLinks(
                            raw = block.text,
                            codeBg = editorial.surface2,
                            codeFg = editorial.codeFg,
                            chipBg = editorial.surface2,
                            chipFg = editorial.text,
                            linkColor = editorial.accent,
                            onArtifactClick = onOpenArtifactPreview,
                            onExternalHttpsClick = { url -> openSafeExternalHttpsUrl(context, url) }
                        )
                    }
                    Text(
                        text = styled,
                        style = MaterialTheme.typography.bodyLarge,
                        color = editorial.text
                    )
                }

                is MarkdownBlock.ArtifactImage -> {
                    MarkdownInlineArtifactImage(
                        altText = block.altText,
                        artifactId = block.artifactId,
                        onLoadArtifactImageBytes = onLoadArtifactImageBytes,
                        onOpenArtifactPreview = onOpenArtifactPreview
                    )
                }

                is MarkdownBlock.CodeBlock -> {
                    CopyableCodeBlockCard(lang = block.lang, code = block.code)
                }
            }
        }
    }
}

private sealed class InlineArtifactImgState {
    data object Loading : InlineArtifactImgState()
    data class Ready(val bitmap: ImageBitmap) : InlineArtifactImgState()
    data object FallbackCard : InlineArtifactImgState()
}

@Composable
private fun MarkdownInlineArtifactImage(
    altText: String,
    artifactId: String,
    onLoadArtifactImageBytes: (suspend (String) -> ByteArray?)?,
    onOpenArtifactPreview: (artifactId: String, fallbackTitle: String) -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val fallbackTitle = altText.ifBlank { stringResource(R.string.artifact_image_cd) }

    val imgState by produceState<InlineArtifactImgState>(
        initialValue = if (onLoadArtifactImageBytes != null) {
            InlineArtifactImgState.Loading
        } else {
            InlineArtifactImgState.FallbackCard
        },
        key1 = artifactId,
        key2 = onLoadArtifactImageBytes != null
    ) {
        val loader = onLoadArtifactImageBytes
        if (loader == null) {
            value = InlineArtifactImgState.FallbackCard
            return@produceState
        }
        val bytes = runCatching { loader(artifactId) }.getOrNull()
        if (bytes == null || bytes.isEmpty()) {
            value = InlineArtifactImgState.FallbackCard
            return@produceState
        }
        val decoded = withContext(Dispatchers.Default) {
            ImageCompressor.decodeDisplayBitmap(bytes, 1600)?.asImageBitmap()
        }
        value = if (decoded != null) {
            InlineArtifactImgState.Ready(decoded)
        } else {
            InlineArtifactImgState.FallbackCard
        }
    }

    DisableSelection {
        when (val st = imgState) {
            is InlineArtifactImgState.Ready -> {
                Surface(
                    onClick = { onOpenArtifactPreview(artifactId, fallbackTitle) },
                    shape = RoundedCornerShape(14.dp),
                    color = editorial.surface,
                    border = BorderStroke(1.dp, editorial.borderStrong),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Image(
                            bitmap = st.bitmap,
                            contentDescription = fallbackTitle,
                            contentScale = ContentScale.FillWidth,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 96.dp, max = 440.dp)
                        )
                        if (altText.isNotBlank()) {
                            Text(
                                text = altText,
                                style = MaterialTheme.typography.labelSmall,
                                color = editorial.textMuted,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                            )
                        }
                    }
                }
            }

            is InlineArtifactImgState.Loading -> {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = editorial.surface,
                    border = BorderStroke(1.dp, editorial.border),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(148.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(
                            color = editorial.accent,
                            strokeWidth = 2.dp,
                            modifier = Modifier.size(24.dp)
                        )
                    }
                }
            }

            is InlineArtifactImgState.FallbackCard -> {
                Surface(
                    onClick = { onOpenArtifactPreview(artifactId, fallbackTitle) },
                    shape = RoundedCornerShape(12.dp),
                    color = editorial.surface2,
                    border = BorderStroke(1.dp, editorial.borderStrong),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Image,
                            contentDescription = null,
                            tint = editorial.accent,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = fallbackTitle,
                            style = MaterialTheme.typography.labelMedium,
                            color = editorial.text,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        Text(
                            text = stringResource(R.string.chat_photo_open),
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = editorial.accent
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CopyableCodeBlockCard(
    lang: String,
    code: String
) {
    val editorial = LocalEditorialPalette.current
    val clipboard = LocalClipboardManager.current
    var copied by remember(code) { mutableStateOf(false) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(1_800L)
            copied = false
        }
    }

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = editorial.codeBg,
        border = BorderStroke(1.dp, editorial.border),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(horizontal = 11.dp, vertical = 9.dp)) {
            DisableSelection {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = lang.ifBlank { stringResource(R.string.chat_code_fallback_lang) },
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = editorial.accent
                    )
                    Surface(
                        onClick = {
                            clipboard.setText(AnnotatedString(code))
                            copied = true
                        },
                        shape = RoundedCornerShape(8.dp),
                        color = editorial.surface2,
                        border = BorderStroke(1.dp, editorial.border)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Icon(
                                imageVector = if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                contentDescription = stringResource(R.string.chat_cd_copy_code),
                                tint = if (copied) editorial.green else editorial.textMuted,
                                modifier = Modifier.size(12.dp)
                            )
                            Text(
                                text = if (copied) "✓" else stringResource(R.string.chat_code_copy),
                                style = MaterialTheme.typography.labelSmall,
                                color = if (copied) editorial.green else editorial.textMuted
                            )
                        }
                    }
                }
            }
            Text(
                text = code,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                lineHeight = 17.sp,
                color = editorial.text,
                modifier = Modifier.horizontalScroll(rememberScrollState())
            )
        }
    }
}

// =========================================================================
// Compact Composer Bottom Sheets (ONLY Model+Effort & Policy)
// =========================================================================

@Composable
private fun ModelAndEffortSheetContent(
    currentModel: String,
    availableModels: List<ConfigOptionDto>,
    currentLevel: String,
    availableLevels: List<ConfigOptionDto>,
    onSelectModel: (String) -> Unit,
    onSelectLevel: (String) -> Unit,
    onClose: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val cleanCurrent = remember(currentModel, availableModels, isRussian) {
        formatModelDisplayName(currentModel, availableModels, isRussian = isRussian)
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = stringResource(R.string.chat_sheet_model_title),
                style = MaterialTheme.typography.titleMedium,
                color = editorial.text
            )
            TextButton(onClick = onClose) {
                Text(stringResource(R.string.action_done), color = editorial.accent)
            }
        }

        if (availableModels.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = editorial.surface2,
                border = BorderStroke(1.dp, editorial.border),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = stringResource(R.string.chat_sheet_model_empty, cleanCurrent),
                    style = MaterialTheme.typography.bodySmall,
                    color = editorial.textMuted,
                    modifier = Modifier.padding(12.dp)
                )
            }
        } else {
            availableModels.forEach { opt ->
                val selected = opt.id.equals(currentModel, ignoreCase = true)
                val cleanTitle = opt.name.trim()
                    .takeIf { it.isNotEmpty() && !MODEL_PLACEHOLDER_PREFIX.containsMatchIn(it) }
                    ?: formatModelDisplayName(opt.id, availableModels, isRussian = isRussian)
                val showSubtitleId = opt.id.isNotBlank() &&
                    !opt.id.equals(cleanTitle, ignoreCase = true) &&
                    !MODEL_PLACEHOLDER_PREFIX.containsMatchIn(opt.id)

                Surface(
                    onClick = { onSelectModel(opt.id) },
                    shape = RoundedCornerShape(14.dp),
                    color = if (selected) editorial.accentSoft else editorial.bg,
                    border = BorderStroke(1.dp, if (selected) editorial.accent else editorial.border),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(cleanTitle, style = MaterialTheme.typography.titleSmall, color = editorial.text)
                            if (showSubtitleId) {
                                Text(
                                    text = opt.id,
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = editorial.textMuted
                                )
                            }
                        }
                        if (selected) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = stringResource(R.string.chat_cd_selected),
                                tint = editorial.accent
                            )
                        }
                    }
                }
            }
        }

        HorizontalDivider(color = editorial.border, modifier = Modifier.padding(vertical = 2.dp))

        Text(
            text = stringResource(R.string.chat_sheet_effort_header),
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp, letterSpacing = 0.6.sp),
            color = editorial.textFaint
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            availableLevels.take(4).forEach { lv ->
                val selected = lv.id.equals(currentLevel, ignoreCase = true)
                val label = lv.name.substringBefore(" ·").trim().ifBlank { lv.id }
                Surface(
                    onClick = { onSelectLevel(lv.id) },
                    shape = RoundedCornerShape(12.dp),
                    color = if (selected) editorial.accent else editorial.surface2,
                    border = BorderStroke(1.dp, if (selected) editorial.accent else editorial.border),
                    modifier = Modifier
                        .weight(1f)
                        .height(38.dp)
                ) {
                    Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = label,
                            style = MaterialTheme.typography.labelMedium,
                            color = if (selected) editorial.accentFg else editorial.text,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
    }
}

/**
 * Pure JVM-testable filter returning only access policy IDs currently allowed by the PC Bridge
 * (plus `currentPolicy` if the PC window itself is already in `auto`/`turbo`), so dead greyed-out
 * locked cards never clutter the mobile Access Policy sheet.
 */
internal fun filterVisiblePolicyIds(
    currentPolicy: String,
    capabilities: CapabilitiesDto
): List<String> = POLICY_OPTIONS.mapNotNull { opt ->
    val isCurrent = opt.id.equals(currentPolicy.trim(), ignoreCase = true)
    val allowed = when (opt.id) {
        "auto" -> capabilities.allowRemoteAuto
        "turbo" -> capabilities.allowRemoteTurbo
        else -> true
    }
    if (allowed || isCurrent) opt.id else null
}

@Composable
private fun PolicyPickerSheetContent(
    currentPolicy: String,
    capabilities: CapabilitiesDto,
    onSelect: (String) -> Unit,
    onClose: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val visibleIds = remember(currentPolicy, capabilities.allowRemoteAuto, capabilities.allowRemoteTurbo) {
        filterVisiblePolicyIds(currentPolicy, capabilities).toSet()
    }
    val visibleOptions = remember(visibleIds) {
        POLICY_OPTIONS.filter { it.id in visibleIds }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = stringResource(R.string.chat_sheet_policy_title),
                style = MaterialTheme.typography.titleMedium,
                color = editorial.text
            )
            TextButton(onClick = onClose) {
                Text(stringResource(R.string.action_close), color = editorial.accent)
            }
        }

        visibleOptions.forEach { opt ->
            val selected = opt.id.equals(currentPolicy, ignoreCase = true)
            val selectable = when (opt.id) {
                "auto" -> capabilities.allowRemoteAuto
                "turbo" -> capabilities.allowRemoteTurbo
                else -> true
            }

            Surface(
                onClick = { if (selectable) onSelect(opt.id) else onClose() },
                shape = RoundedCornerShape(14.dp),
                color = when {
                    selected && opt.id == "turbo" -> editorial.honeySoft
                    selected -> editorial.accentSoft
                    else -> editorial.bg
                },
                border = BorderStroke(
                    1.dp,
                    when {
                        selected && opt.id == "turbo" -> editorial.honeyBorder
                        selected -> editorial.accent
                        else -> editorial.border
                    }
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(text = opt.emoji, fontSize = 18.sp)
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(
                            text = stringResource(opt.labelRes),
                            style = MaterialTheme.typography.titleSmall,
                            color = editorial.text
                        )
                        Text(
                            text = stringResource(opt.descriptionRes),
                            style = MaterialTheme.typography.bodySmall,
                            color = editorial.textMuted
                        )
                    }
                    if (selected) {
                        Icon(
                            imageVector = Icons.Rounded.Check,
                            contentDescription = stringResource(R.string.chat_cd_selected),
                            tint = if (opt.id == "turbo") editorial.honey else editorial.accent
                        )
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
    }
}
