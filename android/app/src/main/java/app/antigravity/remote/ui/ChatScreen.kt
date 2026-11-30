package app.antigravity.remote.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animate
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.gestures.detectTransformGestures
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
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
    isCompressingImage: Boolean,
    isSendingPrompt: Boolean,
    isCreatingWindow: Boolean = false,
    isOffline: Boolean,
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
    onOpenArtifactPreview: (artifactId: String, fallbackTitle: String) -> Unit,
    onSelectModel: (String) -> Unit,
    onSelectThoughtLevel: (String) -> Unit,
    onSelectPolicy: (String) -> Unit,
    onRespondPermission: (permId: String, optionId: String) -> Unit,
    onCreateWindow: () -> Unit,
    modifier: Modifier = Modifier
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    var draftValue by remember { mutableStateOf(TextFieldValue("")) }
    var activeSheet by remember { mutableStateOf<ComposerSheetKind?>(null) }
    var lightboxPhoto by remember { mutableStateOf<ChatPhotoPayload?>(null) }
    val photoUiCache = remember { ChatPhotoUiCache() }
    val listState = rememberLazyListState()
    val scrollScope = rememberCoroutineScope()
    var isPinnedToBottom by remember(window?.windowId) { mutableStateOf(true) }
    var userSentScrollTick by remember { mutableLongStateOf(0L) }

    val isRunning = window?.runState == "running"
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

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
                                nowMs = nowMs
                            )
                        }

                        is ChatDisplayItem.MessageItem -> {
                            val msg = item.message
                            when (msg.role) {
                                "user" -> EditorialUserMessageBubble(
                                    message = msg,
                                    nowMs = nowMs,
                                    photoUiCache = photoUiCache,
                                    onLoadAttachmentBytes = onLoadChatPhotoBytes,
                                    onOpenPhoto = { payload -> lightboxPhoto = payload }
                                )

                                "tool" -> EditorialToolExecutionRow(
                                    message = msg,
                                    nowMs = nowMs
                                )

                                "system" -> SystemMessagePill(msg)

                                else -> EditorialAssistantMessage(
                                    message = msg,
                                    nowMs = nowMs,
                                    onOpenArtifactPreview = onOpenArtifactPreview
                                )
                            }
                        }
                    }
                }

                items(items = pendingPermissions, key = { "perm_${it.permId}" }) { perm ->
                    PermissionApprovalCard(
                        permission = perm,
                        policyLabel = currentPolicyShortLabel,
                        nowMs = nowMs,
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
                                            val edited = onEditHeldPrompt(topHeld.id)
                                            if (!edited.isNullOrBlank()) {
                                                val merged = if (draftValue.text.isBlank()) {
                                                    edited
                                                } else {
                                                    "${draftValue.text.trimEnd()}\n$edited"
                                                }
                                                draftValue = TextFieldValue(
                                                    text = merged,
                                                    selection = TextRange(merged.length)
                                                )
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
                            onValueChange = { draftValue = it },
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

    // Fullscreen Zoomable Photo Lightbox (1×/2× pinch-to-zoom)
    val activeLightboxPhoto = lightboxPhoto
    if (activeLightboxPhoto != null) {
        PhotoLightboxDialog(
            payload = activeLightboxPhoto,
            onDismiss = { lightboxPhoto = null }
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

@Composable
private fun EditorialUserMessageBubble(
    message: ChatMessageDto,
    nowMs: Long,
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onOpenPhoto: (ChatPhotoPayload) -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val timeLabel = SessionTimeFormatter.formatMessageTimestamp(message.createdAt, nowMs, isRussian = isRussian)

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.End
    ) {
        Surface(
            shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp, bottomStart = 20.dp, bottomEnd = 6.dp),
            color = editorial.surface2,
            border = BorderStroke(1.dp, if (message.queued) editorial.honeyBorder else editorial.border),
            modifier = Modifier.widthIn(max = 310.dp)
        ) {
            Column(
                modifier = Modifier.padding(horizontal = 13.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(7.dp)
            ) {
                if (message.attachmentIds.isNotEmpty()) {
                    MultiPhotoCollage(
                        attachmentIds = message.attachmentIds,
                        photoUiCache = photoUiCache,
                        onLoadAttachmentBytes = onLoadAttachmentBytes,
                        onOpenPhoto = onOpenPhoto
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

                if (timeLabel.isNotEmpty() || message.queued) {
                    Row(
                        modifier = Modifier.align(Alignment.End),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (message.queued) {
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
                        } else {
                            Text(
                                text = timeLabel,
                                style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                                color = editorial.textFaint
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MultiPhotoCollage(
    attachmentIds: List<String>,
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onOpenPhoto: (ChatPhotoPayload) -> Unit
) {
    val ids = attachmentIds.take(MAX_STAGED_ATTACHMENTS)
    when (ids.size) {
        1 -> {
            ChatPhotoThumbnailCard(
                attachmentId = ids[0],
                tileHeight = 176.dp,
                showFooterMeta = true,
                photoUiCache = photoUiCache,
                onLoadAttachmentBytes = onLoadAttachmentBytes,
                onOpenPhoto = onOpenPhoto,
                modifier = Modifier.fillMaxWidth()
            )
        }

        2 -> {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ids.forEach { attId ->
                    ChatPhotoThumbnailCard(
                        attachmentId = attId,
                        tileHeight = 118.dp,
                        showFooterMeta = false,
                        photoUiCache = photoUiCache,
                        onLoadAttachmentBytes = onLoadAttachmentBytes,
                        onOpenPhoto = onOpenPhoto,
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
                    photoUiCache = photoUiCache,
                    onLoadAttachmentBytes = onLoadAttachmentBytes,
                    onOpenPhoto = onOpenPhoto,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ids.drop(1).forEach { attId ->
                        ChatPhotoThumbnailCard(
                            attachmentId = attId,
                            tileHeight = 92.dp,
                            showFooterMeta = false,
                            photoUiCache = photoUiCache,
                            onLoadAttachmentBytes = onLoadAttachmentBytes,
                            onOpenPhoto = onOpenPhoto,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }
        }

        else -> {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                ids.chunked(2).forEach { pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        pair.forEach { attId ->
                            ChatPhotoThumbnailCard(
                                attachmentId = attId,
                                tileHeight = 92.dp,
                                showFooterMeta = false,
                                photoUiCache = photoUiCache,
                                onLoadAttachmentBytes = onLoadAttachmentBytes,
                                onOpenPhoto = onOpenPhoto,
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
    photoUiCache: ChatPhotoUiCache,
    onLoadAttachmentBytes: suspend (String) -> ByteArray?,
    onOpenPhoto: (ChatPhotoPayload) -> Unit,
    modifier: Modifier = Modifier
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val cachedInitial = remember(attachmentId) {
        photoUiCache.getPayload(attachmentId)?.let { payload ->
            PhotoLoadState.Loaded(payload, photoUiCache.getThumb(attachmentId))
        }
    }
    val loadState by produceState<PhotoLoadState>(
        initialValue = cachedInitial ?: PhotoLoadState.Loading,
        key1 = attachmentId
    ) {
        val existingPayload = photoUiCache.getPayload(attachmentId)
        val existingThumb = photoUiCache.getThumb(attachmentId)
        if (existingPayload != null && existingThumb != null) {
            value = PhotoLoadState.Loaded(existingPayload, existingThumb)
            return@produceState
        }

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
                onClick = { onOpenPhoto(state.payload) },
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
                        text = stringResource(R.string.chat_photo_on_pc),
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
    data class Ready(val bitmap: ImageBitmap) : LightboxDecodeState()
    data object Failed : LightboxDecodeState()
}

@Composable
private fun PhotoLightboxDialog(
    payload: ChatPhotoPayload,
    onDismiss: () -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val decodeState by produceState<LightboxDecodeState>(
        initialValue = LightboxDecodeState.Decoding,
        key1 = payload
    ) {
        val bmp = withContext(Dispatchers.Default) {
            ImageCompressor.decodeDisplayBitmap(payload.bytes, ImageCompressor.MAX_EDGE_PX)?.asImageBitmap()
        }
        value = if (bmp != null) LightboxDecodeState.Ready(bmp) else LightboxDecodeState.Failed
    }
    val fullBitmap = (decodeState as? LightboxDecodeState.Ready)?.bitmap
    val latestBitmap by rememberUpdatedState(fullBitmap)

    var scale by remember(payload) { mutableFloatStateOf(1f) }
    var offset by remember(payload) { mutableStateOf(Offset.Zero) }
    var viewportSize by remember { mutableStateOf(IntSize.Zero) }
    var zoomAnimJob by remember(payload) { mutableStateOf<Job?>(null) }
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
    val dimSuffix = fullBitmap?.let { " · ${it.width}×${it.height}" }.orEmpty()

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
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 8.dp)
                    ) {
                        Text(
                            text = stringResource(R.string.chat_photo_sent_label),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = Color.White,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = stringResource(
                                R.string.chat_lightbox_meta,
                                detectImageFormatLabel(payload.bytes, isRussian = isRussian),
                                dimSuffix,
                                payload.sizeKb
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            color = Color.White.copy(alpha = 0.72f),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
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
                        .background(Color.Black)
                        .onSizeChanged { viewportSize = it }
                        .pointerInput(payload) {
                            detectTapGestures(onDoubleTap = { tapOffset -> toggleZoom(tapOffset) })
                        }
                        .pointerInput(payload) {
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
    onOpenArtifactPreview: (artifactId: String, fallbackTitle: String) -> Unit
) {
    val editorial = LocalEditorialPalette.current
    val isRussian = isRussianLocale()
    val sanitizedText = remember(message.text, isRussian) {
        SecuritySanitizer.sanitizeMobileMarkdown(message.text, isRussian = isRussian)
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

        // Borderless Editorial Markdown Body
        if (sanitizedText.isNotBlank()) {
            MarkdownMessageBody(
                text = sanitizedText,
                onOpenArtifactPreview = onOpenArtifactPreview
            )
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
    data class CodeBlock(val lang: String, val code: String) : MarkdownBlock()
}

private const val MAX_INLINE_MD_DEPTH = 4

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
    var codeLang = ""

    fun flushParagraph() {
        val text = paragraphBuf.toString().trim()
        if (text.isNotEmpty()) {
            result += MarkdownBlock.Paragraph(text)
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
        if (trimmed.startsWith("```")) {
            if (!inCode) {
                flushParagraph()
                inCode = true
                codeLang = trimmed.removePrefix("```").trim().take(20)
            } else {
                flushCode()
                inCode = false
                codeLang = ""
            }
            continue
        }

        if (inCode) {
            if (codeBuf.isNotEmpty()) codeBuf.append('\n')
            codeBuf.append(line)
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

        // Heading: 0..3 leading spaces, 1..4 `#`, whitespace, title (strips optional trailing ` #...`)
        if (indentCols <= 3 && trimmed.startsWith("#")) {
            var hashes = 0
            while (hashes < trimmed.length && hashes < 5 && trimmed[hashes] == '#') hashes++
            if (hashes in 1..4 && hashes < trimmed.length && (trimmed[hashes] == ' ' || trimmed[hashes] == '\t')) {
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
    onOpenArtifactPreview: (artifactId: String, fallbackTitle: String) -> Unit = { _, _ -> }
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
                        else -> 15.5.sp
                    }
                    val lineHeight = when (block.level) {
                        1 -> 26.sp
                        2 -> 23.sp
                        else -> 21.sp
                    }
                    val topPad = when (block.level) {
                        1 -> 10.dp
                        2 -> 8.dp
                        else -> 6.dp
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
                        color = editorial.text,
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

                is MarkdownBlock.CodeBlock -> {
                    CopyableCodeBlockCard(lang = block.lang, code = block.code)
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
