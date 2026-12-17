package app.antigravity.remote.viewmodel

import android.app.Application
import android.content.Context
import android.graphics.BitmapFactory
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import androidx.compose.runtime.Immutable
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.antigravity.remote.BuildConfig
import app.antigravity.remote.R
import app.antigravity.remote.data.AgentDto
import app.antigravity.remote.data.ArtifactPreviewDto
import app.antigravity.remote.data.BoardDeltaDto
import app.antigravity.remote.data.BridgeConnectionConfig
import app.antigravity.remote.data.CachedAppSnapshot
import app.antigravity.remote.data.CapabilitiesDto
import app.antigravity.remote.data.ChatDeltaPayloadDto
import app.antigravity.remote.data.ChatDisplayItem
import app.antigravity.remote.data.ChatMessageDto
import app.antigravity.remote.data.ChatMessagePayloadDto
import app.antigravity.remote.data.ChatRevertedPayloadDto
import app.antigravity.remote.data.ChatSnapshotPayloadDto
import app.antigravity.remote.data.ChatTurnEndPayloadDto
import app.antigravity.remote.data.DiscoveryBundleParser
import app.antigravity.remote.data.DiscoveryBundleV3Dto
import app.antigravity.remote.data.ErrorPayloadDto
import app.antigravity.remote.data.HelloPayloadDto
import app.antigravity.remote.data.HexCellDto
import app.antigravity.remote.data.PairingPayloadParser
import app.antigravity.remote.data.PermRequestPayloadDto
import app.antigravity.remote.data.PermResolvedPayloadDto
import app.antigravity.remote.data.PermissionRequestDto
import app.antigravity.remote.data.ProjectSummaryDto
import app.antigravity.remote.data.QrPairingPayload
import app.antigravity.remote.data.RevertFilePreviewDto
import app.antigravity.remote.data.SessionPulseInfo
import app.antigravity.remote.data.SessionTimeFormatter
import app.antigravity.remote.data.SetupUriV2Parser
import app.antigravity.remote.data.SetupUriV2Payload
import app.antigravity.remote.data.SlashCommandDto
import app.antigravity.remote.data.SlashCommandsCatalog
import app.antigravity.remote.data.SwarmDto
import app.antigravity.remote.data.SwarmStateWireDto
import app.antigravity.remote.data.ThoughtDisplayGrouper
import app.antigravity.remote.data.WindowClosedPayloadDto
import app.antigravity.remote.data.WindowSummaryDto
import app.antigravity.remote.data.WindowUpdatedPayloadDto
import app.antigravity.remote.data.WireJson
import app.antigravity.remote.data.WorkspaceRootDto
import app.antigravity.remote.data.WsServerEnvelope
import app.antigravity.remote.data.filterSlashCommands
import app.antigravity.remote.data.stripLegacyLaptopPrefix
import app.antigravity.remote.i18n.LanguagePreference
import app.antigravity.remote.i18n.forLocale
import app.antigravity.remote.network.BridgeClient
import app.antigravity.remote.network.CompressedImage
import app.antigravity.remote.network.ConnectionPhase
import app.antigravity.remote.network.ConnectionUiState
import app.antigravity.remote.network.ImageCompressor
import app.antigravity.remote.network.LanRendezvous
import app.antigravity.remote.network.LoginV3Exception
import app.antigravity.remote.security.E2eeCrypto
import app.antigravity.remote.security.SecureVault
import app.antigravity.remote.security.SecuritySanitizer
import app.antigravity.remote.security.TunnelDiscovery
import app.antigravity.remote.service.RemoteBridgeService
import app.antigravity.remote.swarm.HiveViewMode
import app.antigravity.remote.swarm.PollenPacketEvent
import app.antigravity.remote.swarm.SwarmHiveUiState
import app.antigravity.remote.swarm.SwarmStateMapper
import app.antigravity.remote.ui.decodeBoundedArtifactImageBase64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.decodeFromJsonElement
import java.io.File
import java.io.FileInputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.security.MessageDigest
import java.time.ZoneId
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

enum class AppTab { CHAT, SWARM }
enum class DiscoveryProbeState { IDLE, SEARCHING, READY, OFFLINE }

internal const val MAX_STAGED_ATTACHMENTS = 8
internal const val MAX_HELD_PROMPTS_PER_WINDOW = 10
const val PROJECT_FILTER_ALL = "__all__"
const val PROJECT_FILTER_GENERAL = "__general__"

internal fun deduplicateMessagesKeepingLatest(
    messages: List<ChatMessageDto>
): List<ChatMessageDto> {
    if (messages.size <= 1) return messages
    val map = LinkedHashMap<String, ChatMessageDto>(messages.size)
    for (msg in messages) {
        map[msg.messageId] = msg
    }
    return map.values.toList()
}

internal fun deduplicatePermissions(
    perms: List<PermissionRequestDto>
): List<PermissionRequestDto> =
    if (perms.size <= 1) perms else perms.distinctBy { it.permId }

internal fun filterWindowsByProject(
    windows: List<WindowSummaryDto>,
    filterKey: String
): List<WindowSummaryDto> = when {
    filterKey.isBlank() || filterKey == PROJECT_FILTER_ALL -> windows
    filterKey == PROJECT_FILTER_GENERAL -> windows.filter { it.projectKey.isNullOrBlank() }
    else -> windows.filter { it.projectKey == filterKey }
}.distinctBy { it.windowId }

internal fun deriveProjectsWithLiveCounts(
    serverProjects: List<ProjectSummaryDto>,
    windows: List<WindowSummaryDto>
): List<ProjectSummaryDto> {
    val countMap = LinkedHashMap<String, Int>()
    val fallbackNameMap = LinkedHashMap<String, String>()
    for (w in windows) {
        val pk = w.projectKey?.trim().orEmpty()
        if (pk.isNotEmpty()) {
            countMap[pk] = (countMap[pk] ?: 0) + 1
            if (!w.projectName.isNullOrBlank() && !fallbackNameMap.containsKey(pk)) {
                fallbackNameMap[pk] = w.projectName.trim()
            }
        }
    }
    val out = ArrayList<ProjectSummaryDto>()
    val seen = HashSet<String>()
    for (p in serverProjects) {
        val pk = p.projectKey.trim()
        if (pk.isEmpty() || !seen.add(pk)) continue
        out += p.copy(chatCount = countMap[pk] ?: p.chatCount.coerceAtLeast(0))
    }
    for ((pk, cnt) in countMap) {
        if (seen.add(pk)) {
            out += ProjectSummaryDto(
                projectKey = pk,
                name = fallbackNameMap[pk] ?: "Project",
                chatCount = cnt
            )
        }
    }
    return out
}

internal fun extractCleanNotificationPreview(
    rawMarkdown: String,
    maxChars: Int = 360
): String {
    if (rawMarkdown.isBlank()) return ""
    val withoutFences = rawMarkdown.replace(Regex("```[\\s\\S]*?```"), " ")
    val withoutImages = withoutFences.replace(Regex("!\\[([^\\]]*)]\\([^)]*\\)"), "$1")
    val withoutLinks = withoutImages.replace(Regex("\\[([^\\]]+)]\\([^)]*\\)"), "$1")
    val cleaned = withoutLinks
        .lineSequence()
        .map { line ->
            line.trim()
                .replace(Regex("^#{1,6}\\s+"), "")
                .replace(Regex("^>+\\s*"), "")
                .replace(Regex("^[•\\-*+]\\s+"), "")
        }
        .filter { it.isNotEmpty() }
        .joinToString(" ")
        .replace(Regex("[*_`~]+"), "")
        .replace(Regex("\\s+"), " ")
        .trim()
    if (cleaned.length <= maxChars) return cleaned
    val cut = cleaned.take(maxChars)
    val lastSpace = cut.lastIndexOf(' ')
    return "${(if (lastSpace > maxChars / 2) cut.substring(0, lastSpace) else cut).trimEnd()}…"
}

internal fun appendStagedAttachments(
    current: List<CompressedImage>,
    incoming: List<CompressedImage>,
    maxCount: Int = MAX_STAGED_ATTACHMENTS
): List<CompressedImage> {
    if (incoming.isEmpty() || current.size >= maxCount) return current.take(maxCount)
    val room = (maxCount - current.size).coerceAtLeast(0)
    return current + incoming.take(room)
}

internal fun removeStagedAttachmentAt(
    current: List<CompressedImage>,
    index: Int
): List<CompressedImage> = if (index !in current.indices) {
    current
} else {
    current.filterIndexed { i, _ -> i != index }
}

/**
 * Allows sending prompts both while idle AND mid-turn (`runState == "running"`) as queued follow-ups,
 * guarding strictly against concurrent double-tap uploads/sends (`isSendingPrompt`).
 */
internal fun canSendPromptNow(
    hasActiveWindow: Boolean,
    isSendingPrompt: Boolean,
    cleanText: String,
    stagedCount: Int
): Boolean = hasActiveWindow && !isSendingPrompt && (cleanText.isNotEmpty() || stagedCount > 0)

/**
 * FIFO reconciliation of incoming `chat.message` frames against optimistic `local_*` user bubbles,
 * supporting sequential mid-turn queued follow-ups (`queued: true -> false` in-place replacement).
 */
internal fun reconcileIncomingChatMessage(
    currentList: List<ChatMessageDto>,
    incoming: ChatMessageDto,
    nowMs: Long,
    maxMessages: Int = 300
): List<ChatMessageDto> {
    val existingIdx = currentList.indexOfFirst { it.messageId == incoming.messageId }
    if (existingIdx >= 0) {
        val prev = currentList[existingIdx]
        val keptCreatedAt = when {
            prev.messageId.startsWith("local_") -> if (incoming.createdAt > 0L) incoming.createdAt else prev.createdAt
            prev.createdAt > 0L && incoming.createdAt > 0L -> minOf(prev.createdAt, incoming.createdAt)
            prev.createdAt > 0L -> prev.createdAt
            else -> incoming.createdAt
        }
        val mergedUpdatedAt = maxOf(keptCreatedAt, prev.effectiveUpdatedAt, incoming.effectiveUpdatedAt)
        val preservedLsStepIndex = incoming.lsStepIndex ?: prev.lsStepIndex
        val merged = if (incoming.attachmentIds.isEmpty() && prev.attachmentIds.isNotEmpty()) {
            incoming.copy(
                hasImage = true,
                attachmentIds = prev.attachmentIds,
                lsStepIndex = preservedLsStepIndex,
                createdAt = keptCreatedAt,
                updatedAt = mergedUpdatedAt
            )
        } else {
            incoming.copy(
                lsStepIndex = preservedLsStepIndex,
                createdAt = keptCreatedAt,
                updatedAt = mergedUpdatedAt
            )
        }
        return currentList.toMutableList().apply { set(existingIdx, merged) }
    }
    if (incoming.role == "user") {
        val exactIdx = currentList.indexOfFirst {
            it.messageId.startsWith("local_") &&
                it.role == "user" &&
                it.text.trim() == incoming.text.trim()
        }
        val matchIdx = if (exactIdx >= 0) exactIdx else currentList.indexOfFirst {
            it.messageId.startsWith("local_") &&
                it.role == "user" &&
                (nowMs - it.createdAt) in 0L..30_000L
        }
        if (matchIdx >= 0) {
            val localExisting = currentList[matchIdx]
            val mergedUpdatedAt = maxOf(incoming.createdAt, incoming.effectiveUpdatedAt)
            val merged = if (incoming.attachmentIds.isEmpty() && localExisting.attachmentIds.isNotEmpty()) {
                incoming.copy(hasImage = true, attachmentIds = localExisting.attachmentIds, updatedAt = mergedUpdatedAt)
            } else {
                incoming.copy(updatedAt = mergedUpdatedAt)
            }
            return currentList.toMutableList().apply { set(matchIdx, merged) }
        }
    }
    return (currentList + incoming).takeLast(maxMessages)
}

internal fun applyChatDeltaToMessages(
    currentList: List<ChatMessageDto>,
    messageId: String,
    role: String,
    cleanChunk: String,
    eventTsMs: Long,
    maxMsgLen: Int = 64_000,
    maxMessages: Int = 300
): List<ChatMessageDto> {
    val idx = currentList.indexOfFirst { it.messageId == messageId }
    return if (idx >= 0) {
        val prev = currentList[idx]
        val mergedText = (prev.text + cleanChunk).take(maxMsgLen)
        val keptCreatedAt = if (prev.createdAt > 0L) prev.createdAt else eventTsMs
        val nextUpdatedAt = maxOf(keptCreatedAt, prev.effectiveUpdatedAt, eventTsMs)
        currentList.toMutableList().apply {
            set(
                idx,
                prev.copy(
                    text = mergedText,
                    isStreaming = true,
                    createdAt = keptCreatedAt,
                    updatedAt = nextUpdatedAt
                )
            )
        }
    } else {
        val created = ChatMessageDto(
            messageId = messageId,
            role = role.ifBlank { "agent" },
            text = cleanChunk,
            isStreaming = true,
            createdAt = eventTsMs,
            updatedAt = eventTsMs
        )
        (currentList + created).takeLast(maxMessages)
    }
}

internal fun hasSnapshotContentChanged(
    previous: List<ChatMessageDto>,
    incoming: List<ChatMessageDto>
): Boolean {
    if (previous.size != incoming.size) return true
    for (i in previous.indices) {
        val a = previous[i]
        val b = incoming[i]
        if (
            a.messageId != b.messageId ||
            a.role != b.role ||
            a.text != b.text ||
            a.isStreaming != b.isStreaming ||
            a.toolName != b.toolName ||
            a.toolStatus != b.toolStatus ||
            a.queued != b.queued ||
            a.thoughtStepCount != b.thoughtStepCount ||
            a.thoughtSummary != b.thoughtSummary ||
            a.thoughtSteps != b.thoughtSteps ||
            a.attachmentIds != b.attachmentIds ||
            a.lsStepIndex != b.lsStepIndex ||
            a.revertDisabledReason != b.revertDisabledReason ||
            a.effectiveUpdatedAt != b.effectiveUpdatedAt
        ) {
            return true
        }
    }
    return false
}

internal fun deriveWindowLastActivityMs(
    window: WindowSummaryDto?,
    messages: List<ChatMessageDto>
): Long {
    val fromWin = window?.effectiveLastActivityAt ?: 0L
    val fromMsgs = messages.maxOfOrNull { it.effectiveUpdatedAt } ?: 0L
    return maxOf(fromWin, fromMsgs)
}

internal fun mergeWindowLastActivityMap(
    previous: Map<String, Long>,
    windows: List<WindowSummaryDto>,
    messagesByWindow: Map<String, List<ChatMessageDto>>
): Map<String, Long> {
    if (windows.isEmpty()) return emptyMap()
    val merged = LinkedHashMap<String, Long>(windows.size)
    for (win in windows) {
        val prevTs = previous[win.windowId] ?: 0L
        val derived = deriveWindowLastActivityMs(win, messagesByWindow[win.windowId].orEmpty())
        val kept = maxOf(prevTs, derived)
        if (kept > 0L) {
            merged[win.windowId] = kept
        }
    }
    return merged
}

internal fun updateLastActivityOnSnapshot(
    previousMap: Map<String, Long>,
    windowId: String,
    previousMessages: List<ChatMessageDto>,
    incomingMessages: List<ChatMessageDto>
): Map<String, Long> {
    if (!hasSnapshotContentChanged(previousMessages, incomingMessages)) return previousMap
    val snapMaxTs = incomingMessages.maxOfOrNull { it.effectiveUpdatedAt } ?: 0L
    val prevTs = previousMap[windowId] ?: 0L
    return if (snapMaxTs > prevTs) {
        previousMap + (windowId to snapMaxTs)
    } else {
        previousMap
    }
}

internal fun normalizeEventActivityTs(serverTs: Long, nowMs: Long): Long {
    val safeNow = if (SessionTimeFormatter.isSafeEpochMs(nowMs)) nowMs else System.currentTimeMillis()
    if (!SessionTimeFormatter.isSafeEpochMs(serverTs)) return safeNow
    // Clamp future-skewed timestamps (> safeNow) so stall timers cannot be masked (RT-F7-02)
    if (serverTs > safeNow) return safeNow
    return if (safeNow - serverTs < 60_000L) safeNow else serverTs
}

/**
 * Prefers the message's own `effectiveUpdatedAt` over the outer WebSocket envelope `ts`
 * so historical steps hydrated from older conversations never overwrite a chat's `updatedAt`
 * with `Date.now()` or float an old conversation to the top of the drawer.
 */
internal fun resolveMessageActivityTimestampMs(
    messageUpdatedAtMs: Long,
    envelopeTsMs: Long
): Long = if (SessionTimeFormatter.isSafeEpochMs(messageUpdatedAtMs)) {
    messageUpdatedAtMs
} else {
    envelopeTsMs
}

/**
 * Pure helper keeping the general chat column strictly ordered by most recent activity descending,
 * matching Laptop's Antigravity general conversation column 1:1.
 */
internal fun sortWindowsByUpdatedDesc(windows: List<WindowSummaryDto>): List<WindowSummaryDto> =
    windows.sortedByDescending { it.updatedAt }.distinctBy { it.windowId }

/**
 * Bumps [windowId]'s `updatedAt` / `lastActivityAt` (and optional `runState`) and floats it to the top of the list.
 */
internal fun bumpWindowAndSort(
    windows: List<WindowSummaryDto>,
    windowId: String,
    updatedAtMs: Long,
    runState: String? = null
): List<WindowSummaryDto> = sortWindowsByUpdatedDesc(
    windows.map { w ->
        if (w.windowId == windowId) {
            w.copy(
                updatedAt = maxOf(w.updatedAt, updatedAtMs),
                lastActivityAt = maxOf(w.lastActivityAt, updatedAtMs),
                runState = runState ?: w.runState
            )
        } else {
            w
        }
    }
)

/**
 * Pure per-session swarm tab rule: switching to a non-swarm window MUST reset
 * `activeTab` to `AppTab.CHAT` unless the interactive hive demo is active.
 */
internal fun resolveActiveTabForWindowSwitch(
    currentTab: AppTab,
    targetWindow: WindowSummaryDto?,
    swarmsByWindow: Map<String, SwarmHiveUiState>,
    isDemoActive: Boolean
): AppTab {
    if (isDemoActive) return currentTab
    val hasSwarm = targetWindow != null &&
        (targetWindow.hasSwarm || swarmsByWindow.containsKey(targetWindow.windowId))
    return if (hasSwarm) currentTab else AppTab.CHAT
}

/**
 * RT-V4-02: Time-bounded one-shot suppression for system Photo Picker / APK installer returns.
 * Expires strictly after [ttlMs] (180_000 ms) so an abandoned background session cannot
 * bypass biometric app-lock indefinitely.
 */
internal class BiometricRelockSuppression(
    private val ttlMs: Long = BIOMETRIC_RELOCK_SUPPRESS_TTL_MS
) {
    private val deadlineElapsedMs = AtomicLong(0L)

    fun arm(nowElapsedMs: Long) {
        deadlineElapsedMs.set(nowElapsedMs + ttlMs)
    }

    fun consumeIfActive(nowElapsedMs: Long): Boolean {
        val deadline = deadlineElapsedMs.getAndSet(0L)
        return deadline > 0L && nowElapsedMs <= deadline
    }

    fun clear() {
        deadlineElapsedMs.set(0L)
    }

    companion object {
        const val BIOMETRIC_RELOCK_SUPPRESS_TTL_MS = 180_000L
    }
}

@Immutable
data class DeviceLimitPromptUi(
    val maxDevices: Int,
    val oldestDeviceName: String
)

@Immutable
sealed class ArtifactPreviewSheetState {
    data object Closed : ArtifactPreviewSheetState()
    data class Loading(val artifactId: String, val fallbackTitle: String) : ArtifactPreviewSheetState()
    data class Ready(val preview: ArtifactPreviewDto) : ArtifactPreviewSheetState()
    data class Error(
        val artifactId: String,
        val fallbackTitle: String,
        val message: String
    ) : ArtifactPreviewSheetState()
}

/**
 * Bounded access-order LRU cache for in-app Artifact Previews (`8` entries / `12 MiB` max).
 * Cleared unconditionally on `unpair()` and `onCleared()` (RT-V5-03).
 */
internal class ArtifactPreviewLruCache(
    private val maxEntries: Int = MAX_MEM_CACHED_ARTIFACTS,
    private val maxTotalBytes: Long = MAX_MEM_CACHED_ARTIFACT_BYTES
) {
    private val lock = Any()
    private val map = LinkedHashMap<String, Pair<ArtifactPreviewDto, Long>>(maxEntries + 1, 0.75f, true)
    private var totalBytes: Long = 0L

    fun get(artifactId: String): ArtifactPreviewDto? = synchronized(lock) {
        map[artifactId]?.first
    }

    fun put(dto: ArtifactPreviewDto) {
        val id = dto.artifactId.trim().lowercase()
        if (id.isEmpty()) return
        val footprint = estimateBytes(dto)
        if (footprint > maxTotalBytes) return
        synchronized(lock) {
            map.remove(id)?.let { (_, oldSize) ->
                totalBytes = (totalBytes - oldSize).coerceAtLeast(0L)
            }
            map[id] = dto to footprint
            totalBytes += footprint
            val iter = map.entries.iterator()
            while (iter.hasNext() && (map.size > maxEntries || totalBytes > maxTotalBytes)) {
                val eldest = iter.next()
                totalBytes = (totalBytes - eldest.value.second).coerceAtLeast(0L)
                iter.remove()
            }
        }
    }

    fun clear() = synchronized(lock) {
        map.clear()
        totalBytes = 0L
    }

    fun size(): Int = synchronized(lock) { map.size }

    fun currentBytes(): Long = synchronized(lock) { totalBytes }

    companion object {
        const val MAX_MEM_CACHED_ARTIFACTS = 8
        const val MAX_MEM_CACHED_ARTIFACT_BYTES = 12L * 1024L * 1024L

        internal fun estimateBytes(dto: ArtifactPreviewDto): Long {
            val textBytes = (dto.textContent?.length?.toLong() ?: 0L) * 2L
            val b64Bytes = (dto.base64Data?.length?.toLong() ?: 0L) * 2L
            return maxOf(dto.sizeBytes.coerceAtLeast(0L), textBytes + b64Bytes) + 1_024L
        }
    }
}

internal fun sanitizeArtifactPreviewDto(
    raw: ArtifactPreviewDto,
    expectedId: String,
    fallbackTitle: String
): ArtifactPreviewDto? {
    val cleanKind = raw.kind.trim().lowercase()
    if (cleanKind !in setOf("html", "markdown", "image")) return null
    val safeFallback = SecuritySanitizer.sanitizeSingleLine(fallbackTitle.ifBlank { "Предпросмотр" }, 96)
        .ifBlank { "Предпросмотр" }
    val safeFileName = SecuritySanitizer.sanitizeSingleLine(raw.fileName.ifBlank { safeFallback }, 120)
        .ifBlank { safeFallback }
    val safeTitle = SecuritySanitizer.sanitizeSingleLine(raw.title.ifBlank { safeFileName }, 96)
        .ifBlank { safeFileName }
    val safeMime = SecuritySanitizer.sanitizeSingleLine(raw.mimeType, 64)
    val safeText = when (cleanKind) {
        "markdown" -> raw.textContent?.let { SecuritySanitizer.sanitizeMultiline(it, 2 * 1024 * 1024) }
        "html" -> raw.textContent?.replace("\u0000", "")
        else -> null
    }
    val safeBase64 = if (cleanKind == "image") raw.base64Data?.trim()?.takeIf { it.isNotEmpty() } else null
    if (cleanKind == "image" && safeBase64 == null) return null
    return ArtifactPreviewDto(
        artifactId = expectedId,
        kind = cleanKind,
        title = safeTitle,
        fileName = safeFileName,
        mimeType = safeMime,
        sizeBytes = raw.sizeBytes.coerceAtLeast(0L),
        textContent = safeText,
        base64Data = safeBase64
    )
}

@Immutable
data class HeldQueuedPromptUi(
    val id: String,
    val windowId: String,
    val rawText: String,
    val displayText: String,
    val stagedAttachments: List<CompressedImage> = emptyList(),
    val createdAtMs: Long = System.currentTimeMillis()
)

@Immutable
data class RevertConfirmModalState(
    val windowId: String,
    val messageId: String,
    val promptText: String,
    val attachmentIds: List<String>,
    val isLoadingPreview: Boolean = true,
    val files: List<RevertFilePreviewDto> = emptyList(),
    val filesTruncated: Boolean = false,
    val previewError: String? = null
)

@Immutable
data class MainUiState(
    val isInitialized: Boolean = false,
    val config: BridgeConnectionConfig? = null,
    val connection: ConnectionUiState = ConnectionUiState(),
    val activeTab: AppTab = AppTab.CHAT,
    val themeMode: String = "system",
    val languagePreference: LanguagePreference = LanguagePreference.defaultFromLocale(),
    val capabilities: CapabilitiesDto = CapabilitiesDto(),
    val workspaceRoots: List<WorkspaceRootDto> = emptyList(),
    val projects: List<ProjectSummaryDto> = emptyList(),
    val selectedProjectFilter: String = PROJECT_FILTER_ALL,
    val windows: List<WindowSummaryDto> = emptyList(),
    val activeWindowId: String? = null,
    val messagesByWindow: Map<String, List<ChatMessageDto>> = emptyMap(),
    val pendingPermissions: List<PermissionRequestDto> = emptyList(),
    val inFlightPermissionIds: Set<String> = emptySet(),
    val swarmsByWindow: Map<String, SwarmHiveUiState> = emptyMap(),
    val swarm: SwarmHiveUiState = SwarmHiveUiState(),
    val stagedAttachments: List<CompressedImage> = emptyList(),
    val stagedAttachmentsByWindow: Map<String, List<CompressedImage>> = emptyMap(),
    val draftsByWindow: Map<String, String> = emptyMap(),
    val isCompressingImage: Boolean = false,
    val isSendingPrompt: Boolean = false,
    val isCreatingWindow: Boolean = false,
    val isPairing: Boolean = false,
    val pairingStatus: String? = null,
    val pairingError: String? = null,
    val hasDiscoveryBundle: Boolean = false,
    val forceQrMode: Boolean = false,
    val discoveryProbeState: DiscoveryProbeState = DiscoveryProbeState.IDLE,
    val loginRateLimitRemainingSec: Int = 0,
    val deviceLimitPrompt: DeviceLimitPromptUi? = null,
    val biometricLockEnabled: Boolean = false,
    val holdQueuedMessagesEnabled: Boolean = true,
    val agentReplyNotificationsEnabled: Boolean = true,
    val notificationTextPreviewEnabled: Boolean = true,
    val pairingSensitiveUiActive: Boolean = false,
    val heldQueuedByWindow: Map<String, List<HeldQueuedPromptUi>> = emptyMap(),
    val isAppLocked: Boolean = false,
    val isCheckingUpdate: Boolean = false,
    val updateStatusText: String? = null,
    val lastPairedServerName: String? = null,
    val showConnectionSheet: Boolean = false,
    val isOfflineCachedView: Boolean = false,
    val demoStepIndex: Int = 0,
    val artifactPreview: ArtifactPreviewSheetState = ArtifactPreviewSheetState.Closed,
    val revertConfirmModal: RevertConfirmModalState? = null,
    val revertModalConversationOnly: Boolean = false,
    val revertingWindowIds: Set<String> = emptySet(),
    val lastActivityAtMs: Map<String, Long> = emptyMap()
) {
    val isPaired: Boolean
        get() = config?.isPaired == true

    val activeWindow: WindowSummaryDto?
        get() = windows.firstOrNull { it.windowId == activeWindowId } ?: windows.firstOrNull()

    val isSwarmDemoActive: Boolean
        get() = swarm.isDemo

    val activeWindowHasSwarm: Boolean
        get() = isSwarmDemoActive || activeWindow?.let {
            it.hasSwarm || swarmsByWindow.containsKey(it.windowId)
        } == true

    val activeMessages: List<ChatMessageDto>
        get() = activeWindow?.let { messagesByWindow[it.windowId] } ?: emptyList()

    val activeHeldQueuedPrompts: List<HeldQueuedPromptUi>
        get() = activeWindow?.let { heldQueuedByWindow[it.windowId] } ?: emptyList()

    val effectiveProjects: List<ProjectSummaryDto>
        get() = deriveProjectsWithLiveCounts(projects, windows)

    val filteredDrawerWindows: List<WindowSummaryDto>
        get() = filterWindowsByProject(windows, selectedProjectFilter)

    val generalChatCount: Int
        get() = windows.count { it.projectKey.isNullOrBlank() }

    val activeDraft: String
        get() = activeWindow?.let { draftsByWindow[it.windowId] } ?: ""

    val activeStagedAttachments: List<CompressedImage>
        get() {
            val winId = activeWindow?.windowId
            return when {
                winId != null && stagedAttachmentsByWindow.containsKey(winId) ->
                    stagedAttachmentsByWindow[winId].orEmpty()
                winId != null && stagedAttachmentsByWindow.isNotEmpty() ->
                    emptyList()
                else -> stagedAttachments
            }
        }

    val stagedAttachment: CompressedImage?
        get() = activeStagedAttachments.firstOrNull()

    val activeDisplayItems: List<ChatDisplayItem>
        get() = ThoughtDisplayGrouper.groupForDisplay(
            activeMessages,
            isRussian = languagePreference.isRussian
        ).distinctBy { it.stableKey }

    val availableSlashCommands: List<SlashCommandDto>
        get() = SlashCommandsCatalog.sanitizeAndMerge(capabilities.slashCommands, isRussian = languagePreference.isRussian)

    fun sessionPulseFor(
        windowId: String,
        nowMs: Long = System.currentTimeMillis(),
        stallThresholdMs: Long = SessionTimeFormatter.DEFAULT_STALL_THRESHOLD_MS,
        zoneId: ZoneId = ZoneId.systemDefault()
    ): SessionPulseInfo {
        val win = windows.firstOrNull { it.windowId == windowId }
        val isRunning = win?.runState == "running"
        val lastTs = lastActivityAtMs[windowId] ?: win?.effectiveLastActivityAt ?: 0L
        return SessionTimeFormatter.computeSessionPulse(
            isRunning = isRunning,
            lastActivityAtMs = lastTs,
            nowMs = nowMs,
            stallThresholdMs = stallThresholdMs,
            zoneId = zoneId,
            isRussian = languagePreference.isRussian
        )
    }

    val activeWindowPermissions: List<PermissionRequestDto>
        get() {
            val winId = activeWindow?.windowId
            return if (winId == null) pendingPermissions else pendingPermissions.filter { it.windowId == winId }
        }

    val otherWindowsPermissionCount: Int
        get() {
            val winId = activeWindow?.windowId ?: return 0
            return pendingPermissions.count { it.windowId != winId }
        }

    val requiresFlagSecure: Boolean
        get() = isAppLocked ||
            showConnectionSheet ||
            (!isPaired && pairingSensitiveUiActive)
}

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val appContext = application.applicationContext
    private val vault = SecureVault(appContext)
    private val bridgeClient = BridgeClient()
    private val buildConfigDiscoveryBundle: DiscoveryBundleV3Dto? = DiscoveryBundleParser.parse(BuildConfig.DISCOVERY_BUNDLE)

    @Volatile
    private var savedDiscoveryBundle: DiscoveryBundleV3Dto? = null

    private val effectiveDiscoveryBundle: DiscoveryBundleV3Dto?
        get() = savedDiscoveryBundle ?: buildConfigDiscoveryBundle

    private val _uiState = MutableStateFlow(MainUiState(hasDiscoveryBundle = buildConfigDiscoveryBundle != null))
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    private fun locCtx(): Context = appContext.forLocale(_uiState.value.languagePreference)

    private fun str(resId: Int, vararg args: Any): String =
        if (args.isEmpty()) locCtx().getString(resId) else locCtx().getString(resId, *args)

    private val _pollenEvents = MutableSharedFlow<PollenPacketEvent>(extraBufferCapacity = 64)
    val pollenEvents: SharedFlow<PollenPacketEvent> = _pollenEvents.asSharedFlow()

    private val _snackbarMessages = MutableSharedFlow<String>(extraBufferCapacity = 16)
    val snackbarMessages: SharedFlow<String> = _snackbarMessages.asSharedFlow()

    private val _apkReadyToInstall = MutableSharedFlow<File>(extraBufferCapacity = 4)
    val apkReadyToInstall: SharedFlow<File> = _apkReadyToInstall.asSharedFlow()

    @Volatile
    private var isAppInForeground: Boolean = false

    @Volatile
    private var lastBackgroundedElapsedMs: Long = 0L

    private val biometricRelockSuppression = BiometricRelockSuppression()

    private val chatPhotoMemLock = Any()
    private val chatPhotoMemCache = LinkedHashMap<String, ByteArray>(16, 0.75f, true)
    private var chatPhotoMemBytes: Long = 0L

    private val artifactPreviewCache = ArtifactPreviewLruCache()
    private var artifactFetchJob: Job? = null
    private var revertPreviewJob: Job? = null
    private val lastLocalRevertAnchorByWindow = HashMap<String, String>()

    @Volatile
    private var cachedDiscoveredRemoteUrl: String? = null

    @Volatile
    private var cachedDiscoveredSeq: Long = 0L

    private var pendingReplacePasswordChars: CharArray? = null
    private var pendingReplaceEnableBiometrics: Boolean = false

    private val latestWireSwarmsByWindow = LinkedHashMap<String, SwarmStateWireDto>()
    private var cachePersistJob: Job? = null
    private var rateLimitCountdownJob: Job? = null
    private var pairingJob: Job? = null
    private var probeJob: Job? = null
    private var networkReconnectJob: Job? = null
    private var lastObservedVpnActive: Boolean? = null
    private var alertCounter: Int = 1
    private val lastNotifiedReplyMsgByWindow = LinkedHashMap<String, String>()
    @Volatile
    private var pendingNotificationWindowId: String? = null
    @Volatile
    private var pendingSharedUris: Pair<Long, List<Uri>>? = null
    private val lastDefaultNetworkHandle = AtomicLong(-1L)
    private val activeCompressionOps = AtomicInteger(0)
    private val localOptimisticSeq = AtomicLong(0L)

    private val wifiNetworksLock = Any()
    private val activeWifiNetworks = LinkedHashSet<Network>()

    @Volatile
    private var lastBoundWifiHandle: Long? = null

    private val connectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    private fun isActiveNetworkVpn(): Boolean = runCatching {
        val cm = connectivityManager ?: return@runCatching false
        val active = cm.activeNetwork ?: return@runCatching false
        cm.getNetworkCapabilities(active)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }.getOrDefault(false)

    private fun isDirectWifiCapabilities(caps: NetworkCapabilities?): Boolean =
        caps != null &&
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

    private fun resolveActiveWifiNetwork(): Network? {
        val cm = connectivityManager ?: return null
        synchronized(wifiNetworksLock) {
            val live = activeWifiNetworks.firstOrNull { net ->
                runCatching { isDirectWifiCapabilities(cm.getNetworkCapabilities(net)) }.getOrDefault(false)
            }
            if (live != null) return live
        }
        @Suppress("DEPRECATION")
        return runCatching {
            cm.allNetworks.firstOrNull { net ->
                isDirectWifiCapabilities(cm.getNetworkCapabilities(net))
            }
        }.getOrNull()
    }

    private fun extractWifiBroadcastTargets(network: Network?): List<InetAddress> {
        val cm = connectivityManager ?: return emptyList()
        val net = network ?: return emptyList()
        return runCatching {
            val lp = cm.getLinkProperties(net) ?: return@runCatching emptyList()
            lp.linkAddresses.mapNotNull { linkAddr ->
                val addr = linkAddr.address as? Inet4Address ?: return@mapNotNull null
                LanRendezvous.computeIpv4SubnetBroadcast(addr, linkAddr.prefixLength)
            }
        }.getOrDefault(emptyList())
    }

    private fun syncWifiNetworkToBridge(triggerReconnectIfChanged: Boolean = false) {
        val wifiNet = resolveActiveWifiNetwork()
        val broadcasts = extractWifiBroadcastTargets(wifiNet)
        bridgeClient.setWifiNetwork(wifiNet, broadcasts)
        val newHandle = runCatching { wifiNet?.networkHandle }.getOrNull()
        val prevHandle = lastBoundWifiHandle
        lastBoundWifiHandle = newHandle
        if (triggerReconnectIfChanged && newHandle != null && newHandle != prevHandle) {
            val conn = _uiState.value.connection
            if (lastObservedVpnActive == true && (conn.phase != ConnectionPhase.ONLINE || !conn.isDirectLan)) {
                triggerVpnAwareReconnect()
            }
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val vpnNow = runCatching {
                connectivityManager?.getNetworkCapabilities(network)
                    ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }.getOrElse { isActiveNetworkVpn() }
            lastObservedVpnActive = vpnNow
            bridgeClient.setSystemVpnActive(vpnNow)
            syncWifiNetworkToBridge(triggerReconnectIfChanged = false)
            // NET-03: Avoid cold-start double-connect race when registerDefaultNetworkCallback fires
            // immediately while bootstrapFromVault() already started handshake #1.
            val newHandle = runCatching { network.networkHandle }.getOrDefault(-1L)
            val prevHandle = lastDefaultNetworkHandle.getAndSet(newHandle)
            val isInitialCallback = prevHandle == -1L
            val phase = _uiState.value.connection.phase
            if (!isInitialCallback) {
                if (newHandle != prevHandle || phase != ConnectionPhase.ONLINE) {
                    triggerVpnAwareReconnect()
                }
            } else if (phase != ConnectionPhase.ONLINE && phase != ConnectionPhase.CONNECTING) {
                triggerVpnAwareReconnect()
            }
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val vpnNow = networkCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            val prev = lastObservedVpnActive
            lastObservedVpnActive = vpnNow
            bridgeClient.setSystemVpnActive(vpnNow)
            syncWifiNetworkToBridge(triggerReconnectIfChanged = false)
            if (prev != null && prev != vpnNow) {
                triggerVpnAwareReconnect()
            }
        }

        override fun onLost(network: Network) {
            val vpnNow = isActiveNetworkVpn()
            lastObservedVpnActive = vpnNow
            bridgeClient.setSystemVpnActive(vpnNow)
            syncWifiNetworkToBridge(triggerReconnectIfChanged = false)
            // NET-01 / NET-03: Verify live socket immediately when default route drops
            if (_uiState.value.connection.phase == ConnectionPhase.ONLINE) {
                bridgeClient.verifyAliveOrReconnect(ackTimeoutMs = 1_500L)
            }
        }
    }

    private val wifiNetworkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(wifiNetworksLock) { activeWifiNetworks.add(network) }
            syncWifiNetworkToBridge(triggerReconnectIfChanged = true)
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            val isDirectWifi = isDirectWifiCapabilities(networkCapabilities)
            synchronized(wifiNetworksLock) {
                if (isDirectWifi) activeWifiNetworks.add(network) else activeWifiNetworks.remove(network)
            }
            syncWifiNetworkToBridge(triggerReconnectIfChanged = isDirectWifi)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val isDirectWifi = runCatching {
                isDirectWifiCapabilities(connectivityManager?.getNetworkCapabilities(network))
            }.getOrDefault(false)
            if (isDirectWifi) {
                synchronized(wifiNetworksLock) { activeWifiNetworks.add(network) }
                val broadcasts = linkProperties.linkAddresses.mapNotNull { linkAddr ->
                    val addr = linkAddr.address as? Inet4Address ?: return@mapNotNull null
                    LanRendezvous.computeIpv4SubnetBroadcast(addr, linkAddr.prefixLength)
                }
                bridgeClient.setWifiNetwork(network, broadcasts)
            }
        }

        override fun onLost(network: Network) {
            synchronized(wifiNetworksLock) { activeWifiNetworks.remove(network) }
            syncWifiNetworkToBridge(triggerReconnectIfChanged = false)
        }
    }

    init {
        val initialVpn = isActiveNetworkVpn()
        lastObservedVpnActive = initialVpn
        bridgeClient.setSystemVpnActive(initialVpn)
        syncWifiNetworkToBridge(triggerReconnectIfChanged = false)
        observeThemeMode()
        observeLanguagePreference()
        observeBiometricLock()
        observeHoldQueuedMessages()
        observeReplyNotificationPrefs()
        observeRevertModalPreference()
        observeConnectionState()
        observeIncomingFrames()
        observeDiscoveredConfigUpdates()
        cleanupStaleApkUpdates()
        bootstrapFromVault()
        runCatching { connectivityManager?.registerDefaultNetworkCallback(networkCallback) }
        runCatching {
            val wifiReq = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            connectivityManager?.registerNetworkCallback(wifiReq, wifiNetworkCallback)
        }
    }

    private fun observeBiometricLock() {
        viewModelScope.launch {
            vault.biometricLockFlow.collect { enabled ->
                _uiState.update { it.copy(biometricLockEnabled = enabled) }
            }
        }
    }

    private fun observeHoldQueuedMessages() {
        viewModelScope.launch {
            vault.holdQueuedMessagesFlow.collect { enabled ->
                _uiState.update { it.copy(holdQueuedMessagesEnabled = enabled) }
            }
        }
    }

    fun setHoldQueuedMessagesEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            vault.saveHoldQueuedMessagesEnabled(enabled)
        }
        _uiState.update { it.copy(holdQueuedMessagesEnabled = enabled) }
    }

    private fun observeReplyNotificationPrefs() {
        viewModelScope.launch {
            vault.agentReplyNotificationsFlow.collect { enabled ->
                _uiState.update { it.copy(agentReplyNotificationsEnabled = enabled) }
            }
        }
        viewModelScope.launch {
            vault.notificationTextPreviewFlow.collect { enabled ->
                _uiState.update { it.copy(notificationTextPreviewEnabled = enabled) }
            }
        }
    }

    fun setAgentReplyNotificationsEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            vault.saveAgentReplyNotificationsEnabled(enabled)
        }
        _uiState.update { it.copy(agentReplyNotificationsEnabled = enabled) }
    }

    fun setNotificationTextPreviewEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            vault.saveNotificationTextPreviewEnabled(enabled)
        }
        _uiState.update { it.copy(notificationTextPreviewEnabled = enabled) }
    }

    private fun observeRevertModalPreference() {
        viewModelScope.launch {
            vault.revertModalConversationOnlyFlow.collect { convOnly ->
                _uiState.update { it.copy(revertModalConversationOnly = convOnly) }
            }
        }
    }

    fun setRevertModalConversationOnly(value: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            vault.saveRevertModalConversationOnly(value)
        }
        _uiState.update { it.copy(revertModalConversationOnly = value) }
    }

    fun showSnackbarMessage(message: String) {
        val clean = SecuritySanitizer.sanitizeSingleLine(message, 220)
        if (clean.isNotBlank()) {
            _snackbarMessages.tryEmit(clean)
        }
    }

    // =========================================================================
    // WS3: 1:1 Desktop Prompt Revert (Preview, Confirm, Optimistic Rollback)
    // =========================================================================

    fun openRevertConfirm(windowId: String, message: ChatMessageDto) {
        val cleanWinId = windowId.trim()
        if (cleanWinId.isEmpty()) return
        val curState = _uiState.value
        if (cleanWinId in curState.revertingWindowIds) return
        if (message.queued || message.messageId.startsWith("local_") || message.lsStepIndex == null) return

        val disabledReason = message.revertDisabledReason?.takeIf { it.isNotBlank() }
        if (disabledReason != null) {
            _snackbarMessages.tryEmit(disabledReason)
            return
        }

        revertPreviewJob?.cancel()
        revertPreviewJob = null

        val initialModal = RevertConfirmModalState(
            windowId = cleanWinId,
            messageId = message.messageId,
            promptText = message.text,
            attachmentIds = message.attachmentIds,
            isLoadingPreview = true
        )
        _uiState.update { it.copy(revertConfirmModal = initialModal) }

        revertPreviewJob = viewModelScope.launch {
            val res = bridgeClient.fetchRevertPreview(cleanWinId, message.messageId)
            ensureActive()
            res.onSuccess { dto ->
                val cleanFiles = dto.files.take(100).map { f ->
                    val cleanAction = when (f.action.trim().lowercase()) {
                        "create" -> "create"
                        "delete" -> "delete"
                        else -> "modify"
                    }
                    RevertFilePreviewDto(
                        basename = SecuritySanitizer.sanitizeSingleLine(f.basename, 128),
                        relativePath = SecuritySanitizer.sanitizeSingleLine(f.relativePath, 260),
                        action = cleanAction,
                        addedLines = f.addedLines?.coerceAtLeast(0),
                        removedLines = f.removedLines?.coerceAtLeast(0),
                        unifiedDiffPreview = f.unifiedDiffPreview
                            ?.let { SecuritySanitizer.sanitizeMultiline(it, 32_000) }
                            ?.takeIf { it.isNotBlank() }
                    )
                }
                val localizedRespErr = if (
                    _uiState.value.languagePreference.isRussian &&
                    !dto.errorRu.isNullOrBlank()
                ) {
                    dto.errorRu
                } else {
                    dto.error
                }
                val cleanRespErr = localizedRespErr
                    ?.let { SecuritySanitizer.sanitizeSingleLine(it, 280) }
                    ?.takeIf { it.isNotBlank() }
                _uiState.update { cur ->
                    val open = cur.revertConfirmModal
                    if (open == null || open.windowId != cleanWinId || open.messageId != message.messageId) {
                        return@update cur
                    }
                    cur.copy(
                        revertConfirmModal = open.copy(
                            isLoadingPreview = false,
                            files = cleanFiles,
                            filesTruncated = dto.filesTruncated,
                            previewError = cleanRespErr
                        )
                    )
                }
            }.onFailure { err ->
                val cleanErr = SecuritySanitizer.sanitizeSingleLine(
                    err.message.orEmpty().ifBlank { "HTTP error" },
                    240
                ).ifBlank { "HTTP error" }
                _uiState.update { cur ->
                    val open = cur.revertConfirmModal
                    if (open == null || open.windowId != cleanWinId || open.messageId != message.messageId) {
                        return@update cur
                    }
                    cur.copy(
                        revertConfirmModal = open.copy(
                            isLoadingPreview = false,
                            files = emptyList(),
                            filesTruncated = false,
                            previewError = cleanErr
                        )
                    )
                }
            }
        }
    }

    fun dismissRevertConfirm() {
        revertPreviewJob?.cancel()
        revertPreviewJob = null
        _uiState.update { it.copy(revertConfirmModal = null) }
    }

    fun confirmRevert() {
        val stateBefore = _uiState.value
        val modal = stateBefore.revertConfirmModal ?: return
        if (modal.isLoadingPreview) return
        val winId = modal.windowId
        if (winId in stateBefore.revertingWindowIds) return
        val messageId = modal.messageId
        val conversationOnly = stateBefore.revertModalConversationOnly
        val restoredText = modal.promptText.take(MAX_CHAT_MSG_LEN)
        val restoreAttachmentIds = modal.attachmentIds

        revertPreviewJob?.cancel()
        revertPreviewJob = null

        // Snapshot previous state for exact Desktop Qac failure rollback
        val prevMessages = stateBefore.messagesByWindow[winId].orEmpty()
        val prevDraft = stateBefore.draftsByWindow[winId]
        val prevStaged = stateBefore.stagedAttachmentsByWindow[winId]
        val prevHeld = stateBefore.heldQueuedByWindow[winId]
        val prevPerms = stateBefore.pendingPermissions.filter { it.windowId == winId }
        val prevRunState = stateBefore.windows.firstOrNull { it.windowId == winId }?.runState ?: "idle"

        val anchorIdx = prevMessages.indexOfFirst { it.messageId == messageId }
        val truncatedMessages = if (anchorIdx >= 0) prevMessages.take(anchorIdx) else prevMessages

        lastLocalRevertAnchorByWindow[winId] = messageId

        // Close modal immediately + optimistic truncation + composer restore + A3 held-queue/permission cleanup
        _uiState.update { cur ->
            val removedPermIds = cur.pendingPermissions
                .filter { it.windowId == winId }
                .mapTo(HashSet()) { it.permId }
            val nextDrafts = if (restoredText.isEmpty()) {
                cur.draftsByWindow - winId
            } else {
                cur.draftsByWindow + (winId to restoredText)
            }
            val nextStagedMap = cur.stagedAttachmentsByWindow - winId
            val nextWindows = cur.windows.map { w ->
                if (w.windowId == winId) w.copy(runState = "idle") else w
            }
            cur.copy(
                revertConfirmModal = null,
                revertingWindowIds = cur.revertingWindowIds + winId,
                windows = nextWindows,
                messagesByWindow = cur.messagesByWindow + (winId to truncatedMessages),
                draftsByWindow = nextDrafts,
                stagedAttachmentsByWindow = nextStagedMap,
                stagedAttachments = if (cur.activeWindow?.windowId == winId) emptyList() else cur.stagedAttachments,
                heldQueuedByWindow = cur.heldQueuedByWindow - winId,
                pendingPermissions = cur.pendingPermissions.filterNot { it.windowId == winId },
                inFlightPermissionIds = cur.inFlightPermissionIds - removedPermIds
            )
        }

        // Best-effort async restoration of phone-sent attachmentIds (Desktop-origin hasImage stays text-only — A8)
        val restoreAttachmentsJob: Job? = if (restoreAttachmentIds.isNotEmpty()) {
            viewModelScope.launch(Dispatchers.IO) {
                val restoredImages = mutableListOf<CompressedImage>()
                restoreAttachmentIds.take(MAX_STAGED_ATTACHMENTS).forEachIndexed { idx, attId ->
                    ensureActive()
                    val bytes = loadChatPhotoBytes(attId) ?: return@forEachIndexed
                    if (bytes.isEmpty() || bytes.size > ImageCompressor.MAX_UPLOAD_BYTES) return@forEachIndexed
                    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
                    runCatching { BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds) }
                    val width = bounds.outWidth.coerceAtLeast(1)
                    val height = bounds.outHeight.coerceAtLeast(1)
                    restoredImages += CompressedImage(
                        bytes = bytes,
                        width = width,
                        height = height,
                        displayName = "restored_${idx + 1}.jpg",
                        sizeBytes = bytes.size
                    )
                }
                if (restoredImages.isNotEmpty()) {
                    _uiState.update { cur ->
                        // Abort if rollback already restored the anchor message to chat history
                        if (cur.messagesByWindow[winId]?.any { it.messageId == messageId } == true) return@update cur
                        val currentForWin = cur.stagedAttachmentsByWindow[winId].orEmpty()
                        if (currentForWin.isNotEmpty()) return@update cur
                        val currentDraftNow = cur.draftsByWindow[winId] ?: ""
                        if (restoredText.isNotEmpty() && currentDraftNow.isEmpty()) return@update cur
                        val nextMap = cur.stagedAttachmentsByWindow + (winId to restoredImages)
                        cur.copy(
                            stagedAttachmentsByWindow = nextMap,
                            stagedAttachments = if (cur.activeWindow?.windowId == winId) restoredImages else cur.stagedAttachments
                        )
                    }
                }
            }
        } else {
            null
        }

        viewModelScope.launch {
            val res = bridgeClient.revertToPrompt(
                windowId = winId,
                messageId = messageId,
                conversationOnly = conversationOnly
            )
            res.onSuccess {
                _uiState.update { cur ->
                    cur.copy(revertingWindowIds = cur.revertingWindowIds - winId)
                }
                syncForegroundServiceNotification()
                scheduleOfflineCacheSave()
            }.onFailure { err ->
                restoreAttachmentsJob?.cancel()
                if (lastLocalRevertAnchorByWindow[winId] == messageId) {
                    lastLocalRevertAnchorByWindow.remove(winId)
                }
                _uiState.update { cur ->
                    val nextWindows = cur.windows.map { w ->
                        if (w.windowId == winId) w.copy(runState = prevRunState) else w
                    }
                    val nextHeld = if (!prevHeld.isNullOrEmpty()) {
                        cur.heldQueuedByWindow + (winId to prevHeld)
                    } else {
                        cur.heldQueuedByWindow
                    }
                    val mergedPerms = deduplicatePermissions(cur.pendingPermissions + prevPerms)
                    // A4: Restore prevDraft and prevStaged ONLY IF user has not edited restoredText during RPC flight
                    val currentDraft = cur.draftsByWindow[winId] ?: ""
                    val draftUnmodified = currentDraft == restoredText
                    val nextDrafts = if (draftUnmodified) {
                        if (prevDraft.isNullOrEmpty()) {
                            cur.draftsByWindow - winId
                        } else {
                            cur.draftsByWindow + (winId to prevDraft)
                        }
                    } else {
                        cur.draftsByWindow
                    }
                    val nextStagedMap = if (draftUnmodified) {
                        if (prevStaged.isNullOrEmpty()) {
                            cur.stagedAttachmentsByWindow - winId
                        } else {
                            cur.stagedAttachmentsByWindow + (winId to prevStaged)
                        }
                    } else {
                        cur.stagedAttachmentsByWindow
                    }
                    val nextActiveStaged = if (draftUnmodified && cur.activeWindow?.windowId == winId) {
                        prevStaged.orEmpty()
                    } else {
                        cur.stagedAttachments
                    }
                    cur.copy(
                        revertingWindowIds = cur.revertingWindowIds - winId,
                        windows = nextWindows,
                        messagesByWindow = cur.messagesByWindow + (winId to prevMessages),
                        heldQueuedByWindow = nextHeld,
                        pendingPermissions = mergedPerms,
                        draftsByWindow = nextDrafts,
                        stagedAttachmentsByWindow = nextStagedMap,
                        stagedAttachments = nextActiveStaged
                    )
                }
                val reason = err.message
                    ?.let { SecuritySanitizer.sanitizeSingleLine(it, 200) }
                    ?.takeIf { it.isNotBlank() }
                val snack = if (reason != null) {
                    str(R.string.revert_failed_with_reason, reason)
                } else {
                    str(R.string.revert_failed_title)
                }
                _snackbarMessages.tryEmit(snack)
            }
        }
    }

    fun setPairingSensitiveUiActive(active: Boolean) {
        _uiState.update {
            if (it.pairingSensitiveUiActive == active) it else it.copy(pairingSensitiveUiActive = active)
        }
    }

    fun selectProjectFilter(filterKey: String) {
        val clean = filterKey.trim().ifEmpty { PROJECT_FILTER_ALL }
        _uiState.update { it.copy(selectedProjectFilter = clean) }
    }

    fun openWindowFromNotification(windowId: String) {
        val cleanId = windowId.trim()
        if (cleanId.isEmpty()) return
        RemoteBridgeService.cancelWindowReplyNotification(appContext, cleanId)
        val cur = _uiState.value
        if (cur.windows.any { it.windowId == cleanId }) {
            selectWindow(cleanId)
            selectTab(AppTab.CHAT)
        } else {
            pendingNotificationWindowId = cleanId
        }
    }

    private fun observeDiscoveredConfigUpdates() {
        viewModelScope.launch {
            bridgeClient.discoveredConfigUpdates.collect { updatedCfg ->
                _uiState.update { it.copy(config = updatedCfg) }
                withContext(Dispatchers.IO) {
                    vault.saveConfig(updatedCfg)
                }
            }
        }
    }

    private fun triggerVpnAwareReconnect() {
        val state = _uiState.value
        if (!state.isPaired) return
        networkReconnectJob?.cancel()
        networkReconnectJob = viewModelScope.launch {
            // Brief settle delay so Android finishes routing table / TUN switch before reconnecting
            delay(350L)
            SecuritySanitizer.clearDohCache()
            bridgeClient.onNetworkChangedReconnect()
        }
    }

    private fun observeThemeMode() {
        viewModelScope.launch {
            vault.themeModeFlow.collect { mode ->
                _uiState.update { it.copy(themeMode = mode) }
            }
        }
    }

    private fun observeLanguagePreference() {
        viewModelScope.launch {
            vault.languageFlow.collect { stored ->
                val resolved = LanguagePreference.resolve(stored)
                bridgeClient.setLanguagePreference(resolved)
                _uiState.update { it.copy(languagePreference = resolved) }
                syncForegroundServiceNotification()
            }
        }
    }

    private fun observeConnectionState() {
        viewModelScope.launch {
            bridgeClient.connectionState.collect { conn ->
                val online = conn.phase == ConnectionPhase.ONLINE
                _uiState.update { state ->
                    val updatedSwarms = state.swarmsByWindow.mapValues { (_, s) -> s.copy(isOnline = online) }
                    state.copy(
                        connection = conn,
                        isOfflineCachedView = !online && state.windows.isNotEmpty(),
                        swarmsByWindow = updatedSwarms,
                        swarm = state.swarm.copy(isOnline = online)
                    )
                }
                syncForegroundServiceNotification()
            }
        }
    }

    private fun observeIncomingFrames() {
        viewModelScope.launch {
            bridgeClient.incomingFrames.collect { env ->
                handleEnvelope(env)
            }
        }
    }

    private fun bootstrapFromVault() {
        viewModelScope.launch(Dispatchers.IO) {
            val storedLang = vault.languageFlow.first()
            val resolvedLang = LanguagePreference.resolve(storedLang)
            bridgeClient.setLanguagePreference(resolvedLang)

            savedDiscoveryBundle = vault.loadDiscoveryBundle()
            val activeBundle = effectiveDiscoveryBundle
            bridgeClient.setDiscoveryBundleFallback(activeBundle)

            val rawCfg = vault.loadConfig()
            // ONB-02 Part A: Clean up any legacy persisted all-zero placeholder Gist URL on upgrade
            val cfg = if (
                rawCfg != null &&
                !rawCfg.discoveryUrl.isNullOrBlank() &&
                TunnelDiscovery.extractGistId(rawCfg.discoveryUrl) == null
            ) {
                rawCfg.copy(discoveryUrl = null).also { cleaned ->
                    runCatching { vault.saveConfig(cleaned) }
                }
            } else {
                rawCfg
            }
            val bioEnabled = vault.biometricLockFlow.first()
            val cachedJson = if (cfg?.isPaired == true) vault.loadOfflineCache() else null
            val cached = cachedJson?.let { raw ->
                runCatching { WireJson.decodeFromString(CachedAppSnapshot.serializer(), raw) }.getOrNull()
            }

            _uiState.update { state ->
                val sortedCachedWindows = sortWindowsByUpdatedDesc(cached?.windows.orEmpty())
                val cachedProjects = cached?.projects?.map { sanitizeProject(it) }.orEmpty()
                val cachedMsgs = cached?.messagesByWindow
                    ?.mapValues { (_, list) -> deduplicateMessagesKeepingLatest(list) }
                    ?: emptyMap()
                // Seed notification dedupe map from cached latest agent messages so cold start never re-notifies old turns
                cachedMsgs.forEach { (wId, msgs) ->
                    msgs.lastOrNull { it.role == "agent" && !it.isStreaming && it.text.isNotBlank() }?.let { lastAg ->
                        lastNotifiedReplyMsgByWindow[wId] = lastAg.messageId
                    }
                }
                val cachedWinIds = sortedCachedWindows.mapTo(HashSet()) { it.windowId }
                val mappedSwarms = LinkedHashMap<String, SwarmHiveUiState>()
                latestWireSwarmsByWindow.clear()
                cached?.swarmsByWindow?.forEach { (winId, wireDto) ->
                    if (winId in cachedWinIds) {
                        latestWireSwarmsByWindow[winId] = wireDto
                        val (mapped, _) = SwarmStateMapper.mapDelta(SwarmHiveUiState(isOnline = false), wireDto)
                        mappedSwarms[winId] = mapped.copy(isOnline = false)
                    }
                }
                val initialActiveWin = sortedCachedWindows.firstOrNull()
                val initialActiveSwarm = initialActiveWin?.windowId?.let { mappedSwarms[it] }
                    ?: SwarmHiveUiState(isOnline = false)
                val cachedCaps = (cached?.capabilities ?: CapabilitiesDto()).let { caps ->
                    caps.copy(slashCommands = SlashCommandsCatalog.sanitizeAndMerge(caps.slashCommands, isRussian = resolvedLang.isRussian))
                }
                val seededActivity = mergeWindowLastActivityMap(
                    previous = emptyMap(),
                    windows = sortedCachedWindows,
                    messagesByWindow = cachedMsgs
                )
                state.copy(
                    isInitialized = true,
                    languagePreference = resolvedLang,
                    hasDiscoveryBundle = activeBundle != null,
                    config = cfg,
                    biometricLockEnabled = bioEnabled,
                    isAppLocked = cfg?.isPaired == true && bioEnabled,
                    projects = cachedProjects,
                    windows = sortedCachedWindows,
                    activeWindowId = pendingNotificationWindowId?.takeIf { p ->
                        sortedCachedWindows.any { it.windowId == p }
                    } ?: initialActiveWin?.windowId,
                    activeTab = AppTab.CHAT,
                    messagesByWindow = cachedMsgs,
                    lastActivityAtMs = seededActivity,
                    capabilities = cachedCaps,
                    swarmsByWindow = mappedSwarms,
                    swarm = initialActiveSwarm,
                    isOfflineCachedView = cached != null && sortedCachedWindows.isNotEmpty()
                )
            }

            if (cfg != null && cfg.isPaired) {
                bridgeClient.connect(cfg)
            } else if (activeBundle != null) {
                probeLaptopForLogin()
            }
            flushPendingSharedUrisIfReady()
        }
    }

    // =========================================================================
    // Activity Foreground Lifecycle, Biometric App-Lock & Safe FGS Management
    // =========================================================================

    fun suppressNextBiometricRelock() {
        biometricRelockSuppression.arm(SystemClock.elapsedRealtime())
    }

    fun onAppForegrounded() {
        isAppInForeground = true
        val nowElapsed = SystemClock.elapsedRealtime()
        val suppressed = biometricRelockSuppression.consumeIfActive(nowElapsed)
        val state = _uiState.value
        if (state.isPaired) {
            // RT-V3-04 & RT-V4-02: Relock UI gate after 60s in background while keeping FGS ARL2 key unlocked
            // (suppressed for up to 180s for system Photo Picker / APK installer returns)
            if (
                !suppressed &&
                state.biometricLockEnabled &&
                lastBackgroundedElapsedMs > 0L &&
                (nowElapsed - lastBackgroundedElapsedMs) >= BIOMETRIC_LOCK_TIMEOUT_MS
            ) {
                _uiState.update { it.copy(isAppLocked = true) }
            }
            syncForegroundServiceNotification()
            state.activeWindow?.windowId?.let { activeId ->
                RemoteBridgeService.cancelWindowReplyNotification(appContext, activeId)
            }
            if (state.connection.phase == ConnectionPhase.ONLINE) {
                bridgeClient.verifyAliveOrReconnect()
            } else if (state.connection.phase == ConnectionPhase.DISCONNECTED ||
                state.connection.phase == ConnectionPhase.RECONNECTING
            ) {
                bridgeClient.reconnectNow()
            }
        } else if (effectiveDiscoveryBundle != null && state.discoveryProbeState != DiscoveryProbeState.READY) {
            probeLaptopForLogin()
        }
    }

    fun onAppBackgrounded() {
        isAppInForeground = false
        lastBackgroundedElapsedMs = SystemClock.elapsedRealtime()
    }

    fun unlockAppFromBiometrics() {
        lastBackgroundedElapsedMs = 0L
        biometricRelockSuppression.clear()
        _uiState.update { it.copy(isAppLocked = false) }
        flushPendingSharedUrisIfReady()
    }

    fun setBiometricLockEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            vault.saveBiometricLockEnabled(enabled)
        }
        _uiState.update {
            it.copy(
                biometricLockEnabled = enabled,
                isAppLocked = if (!enabled) false else it.isAppLocked
            )
        }
    }

    // =========================================================================
    // Zero-QR Out-of-the-Box Login (`auth_v3`) & In-App Self-Updater (#48)
    // =========================================================================

    fun probeLaptopForLogin() {
        val bundle = effectiveDiscoveryBundle ?: return
        probeJob?.cancel()
        probeJob = viewModelScope.launch {
            _uiState.update { it.copy(discoveryProbeState = DiscoveryProbeState.SEARCHING) }
            val res = bridgeClient.probeV3Locator(bundle)
            res.onSuccess { found ->
                cachedDiscoveredRemoteUrl = found.remoteUrl
                cachedDiscoveredSeq = maxOf(cachedDiscoveredSeq, found.seq)
                _uiState.update { it.copy(discoveryProbeState = DiscoveryProbeState.READY) }
            }.onFailure {
                _uiState.update { it.copy(discoveryProbeState = DiscoveryProbeState.OFFLINE) }
            }
        }
    }

    fun setForceQrMode(force: Boolean) {
        _uiState.update { it.copy(forceQrMode = force, pairingError = null) }
        if (!force && effectiveDiscoveryBundle != null && _uiState.value.discoveryProbeState != DiscoveryProbeState.READY) {
            probeLaptopForLogin()
        }
    }

    fun importLocatorUri(raw: String): Boolean {
        val bundle = DiscoveryBundleParser.parseLocatorUri(raw)
        if (bundle == null) {
            _uiState.update { it.copy(pairingError = str(R.string.pairing_locator_invalid)) }
            return false
        }
        savedDiscoveryBundle = bundle
        val activeBundle = effectiveDiscoveryBundle
        bridgeClient.setDiscoveryBundleFallback(activeBundle)
        viewModelScope.launch(Dispatchers.IO) {
            vault.saveDiscoveryBundle(DiscoveryBundleParser.toCanonicalJson(bundle))
        }
        _uiState.update {
            it.copy(
                hasDiscoveryBundle = true,
                forceQrMode = false,
                pairingError = null,
                discoveryProbeState = DiscoveryProbeState.SEARCHING
            )
        }
        _snackbarMessages.tryEmit(str(R.string.pairing_locator_saved))
        probeLaptopForLogin()
        return true
    }

    fun loginV3WithPassword(
        rawPasswordChars: CharArray,
        enableBiometricsOnSuccess: Boolean,
        replaceOldestIfFull: Boolean = false
    ) {
        val bundle = effectiveDiscoveryBundle
        if (bundle == null) {
            rawPasswordChars.fill('\u0000')
            _uiState.update { it.copy(pairingError = str(R.string.vm_err_no_bundle)) }
            return
        }
        if (_uiState.value.isPairing) {
            rawPasswordChars.fill('\u0000')
            return
        }
        if (rawPasswordChars.isEmpty()) {
            _uiState.update { it.copy(pairingError = str(R.string.vm_err_enter_password)) }
            return
        }

        clearPendingReplaceSecret()
        pairingJob?.cancel()
        val passwordWorkCopy = rawPasswordChars.copyOf()
        rawPasswordChars.fill('\u0000')

        pairingJob = viewModelScope.launch {
            var keepForDeviceLimitConfirm: CharArray? = null
            try {
                val deviceName = SecuritySanitizer.sanitizeSingleLine(
                    "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifBlank { "Android Device" },
                    48
                ).ifBlank { "Android Device" }

                _uiState.update {
                    it.copy(
                        isPairing = true,
                        pairingStatus = str(R.string.pairing_verifying_e2ee),
                        pairingError = null,
                        deviceLimitPrompt = null
                    )
                }

                // Keep a short-lived copy ONLY if server returns DEVICE_LIMIT so user can 1-tap confirm replacement
                val confirmBackup = passwordWorkCopy.copyOf()
                val res = bridgeClient.loginV3(
                    bundle = bundle,
                    passwordChars = passwordWorkCopy,
                    deviceName = deviceName,
                    replaceOldestIfFull = replaceOldestIfFull,
                    cachedRemoteUrl = cachedDiscoveredRemoteUrl,
                    cachedSeq = cachedDiscoveredSeq,
                    onProgress = { status ->
                        _uiState.update { it.copy(pairingStatus = status) }
                    }
                )
                ensureActive()

                val newConfig = res.getOrElse { err ->
                    when (err) {
                        is LoginV3Exception.DeviceLimit -> {
                            keepForDeviceLimitConfirm = confirmBackup
                            pendingReplacePasswordChars = confirmBackup
                            pendingReplaceEnableBiometrics = enableBiometricsOnSuccess
                            _uiState.update {
                                it.copy(
                                    isPairing = false,
                                    pairingStatus = null,
                                    pairingError = err.message,
                                    deviceLimitPrompt = DeviceLimitPromptUi(
                                        maxDevices = err.maxDevices,
                                        oldestDeviceName = err.oldestDeviceName
                                    )
                                )
                            }
                        }
                        is LoginV3Exception.RateLimited -> {
                            startLoginRateLimitCountdown(err.retryAfterSec)
                            _uiState.update {
                                it.copy(
                                    isPairing = false,
                                    pairingStatus = null,
                                    pairingError = err.message
                                )
                            }
                        }
                        is LoginV3Exception.Locked -> {
                            startLoginRateLimitCountdown(err.retryAfterSec)
                            _uiState.update {
                                it.copy(
                                    isPairing = false,
                                    pairingStatus = null,
                                    pairingError = err.message
                                )
                            }
                        }
                        is LoginV3Exception.LaptopUnreachable -> {
                            _uiState.update {
                                it.copy(
                                    isPairing = false,
                                    pairingStatus = null,
                                    discoveryProbeState = DiscoveryProbeState.OFFLINE,
                                    pairingError = err.message
                                )
                            }
                        }
                        else -> {
                            _uiState.update {
                                it.copy(
                                    isPairing = false,
                                    pairingStatus = null,
                                    pairingError = err.message ?: str(R.string.vm_err_login_failed)
                                )
                            }
                        }
                    }
                    if (keepForDeviceLimitConfirm == null) {
                        confirmBackup.fill('\u0000')
                    }
                    return@launch
                }

                confirmBackup.fill('\u0000')
                cancelLoginRateLimitCountdown()

                withContext(Dispatchers.IO) {
                    vault.saveConfig(newConfig)
                    vault.saveBiometricLockEnabled(enableBiometricsOnSuccess)
                }

                // Update paired state BEFORE connecting so observeConnectionState() never sees !isPaired
                // and never races RemoteBridgeService.stop() against startForegroundService().
                _uiState.update {
                    it.copy(
                        config = newConfig,
                        biometricLockEnabled = enableBiometricsOnSuccess,
                        isAppLocked = false,
                        isPairing = false,
                        pairingStatus = null,
                        pairingError = null,
                        deviceLimitPrompt = null,
                        lastPairedServerName = newConfig.serverName,
                        showConnectionSheet = false
                    )
                }

                bridgeClient.resetSeq()
                bridgeClient.connect(newConfig)
                syncForegroundServiceNotification()
                refreshWorkspaces()
            } finally {
                passwordWorkCopy.fill('\u0000')
            }
        }
    }

    fun confirmReplaceOldestDeviceLogin() {
        val secret = pendingReplacePasswordChars ?: return
        val bio = pendingReplaceEnableBiometrics
        pendingReplacePasswordChars = null
        loginV3WithPassword(secret, enableBiometricsOnSuccess = bio, replaceOldestIfFull = true)
    }

    fun dismissDeviceLimitPrompt() {
        clearPendingReplaceSecret()
        _uiState.update { it.copy(deviceLimitPrompt = null) }
    }

    private fun clearPendingReplaceSecret() {
        pendingReplacePasswordChars?.fill('\u0000')
        pendingReplacePasswordChars = null
    }

    private fun startLoginRateLimitCountdown(seconds: Int) {
        rateLimitCountdownJob?.cancel()
        val clamped = seconds.coerceIn(1, 86_400)
        rateLimitCountdownJob = viewModelScope.launch {
            var remaining = clamped
            while (isActive && remaining > 0) {
                _uiState.update { it.copy(loginRateLimitRemainingSec = remaining) }
                delay(1_000L)
                remaining -= 1
            }
            _uiState.update { it.copy(loginRateLimitRemainingSec = 0) }
        }
    }

    private fun cancelLoginRateLimitCountdown() {
        rateLimitCountdownJob?.cancel()
        rateLimitCountdownJob = null
        _uiState.update { it.copy(loginRateLimitRemainingSec = 0) }
    }

    private fun cleanupStaleApkUpdates() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching {
                val dir = File(appContext.cacheDir, "apk-updates")
                if (!dir.exists() || !dir.isDirectory) return@runCatching
                val cutoffMs = System.currentTimeMillis() - APK_CACHE_TTL_MS
                dir.listFiles()?.forEach { f ->
                    if (!f.isFile) return@forEach
                    val isTemp = f.name.endsWith(".tmp") || f.name.endsWith(".part")
                    val isExpired = f.lastModified() in 1L until cutoffMs
                    if (isTemp || isExpired) {
                        runCatching { f.delete() }
                    }
                }
            }
        }
    }

    private fun sha256HexFile(file: File): String? = runCatching {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(16 * 1024)
        FileInputStream(file).use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    private fun isValidCachedApk(file: File, expectedSha256: String): Boolean {
        val cleanExpected = expectedSha256.trim().lowercase()
        if (cleanExpected.length != 64 || !file.isFile || file.length() <= 0L) return false
        return sha256HexFile(file) == cleanExpected
    }

    fun checkAndDownloadAppUpdate() {
        val state = _uiState.value
        if (state.isCheckingUpdate) return
        val isOnline = state.connection.phase == ConnectionPhase.ONLINE
        val isPublicOpenSourceBuild = buildConfigDiscoveryBundle == null
        if (!isOnline && !isPublicOpenSourceBuild) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_offline_update))
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(isCheckingUpdate = true, updateStatusText = str(R.string.vm_update_checking)) }
            try {
                val targetFile = File(File(appContext.cacheDir, "apk-updates"), "antigravity-remote-lite-update.apk")

                // 1. Check paired PC Bridge first when online (owner's local dist-apk always takes priority)
                var pcBridgeChecked = false
                var pcUpdateScheduled = false
                if (isOnline) {
                    val infoRes = bridgeClient.fetchAppUpdateInfo()
                    val info = infoRes.getOrNull()
                    if (info != null) {
                        pcBridgeChecked = true
                        pcUpdateScheduled = info.pcUpdateScheduled
                        val isNewerOnBridge = info.available && (
                            info.versionCode > BuildConfig.VERSION_CODE ||
                                BridgeClient.compareSemverVersions(info.versionName, BuildConfig.VERSION_NAME) > 0
                            )
                        if (isNewerOnBridge) {
                            val expectedSha = info.sha256.trim()
                            if (expectedSha.isEmpty()) {
                                _snackbarMessages.tryEmit(str(R.string.vm_update_no_sha))
                                return@launch
                            }
                            // CHAT-03: Skip redundant re-download if cached APK already matches expected SHA-256
                            if (withContext(Dispatchers.IO) { isValidCachedApk(targetFile, expectedSha) }) {
                                _apkReadyToInstall.tryEmit(targetFile)
                                return@launch
                            }
                            _uiState.update { it.copy(updateStatusText = str(R.string.vm_update_downloading, info.versionName)) }
                            val dlRes = bridgeClient.downloadAppUpdateApk(
                                targetFile = targetFile,
                                expectedSha256 = expectedSha,
                                onProgress = { pct ->
                                    _uiState.update {
                                        it.copy(updateStatusText = str(R.string.vm_update_downloading_pct, info.versionName, pct))
                                    }
                                }
                            )
                            dlRes.onSuccess { file ->
                                _apkReadyToInstall.tryEmit(file)
                            }.onFailure { err ->
                                _snackbarMessages.tryEmit(err.message ?: str(R.string.vm_update_download_failed))
                            }
                            return@launch
                        }
                    } else if (!isPublicOpenSourceBuild) {
                        _snackbarMessages.tryEmit(
                            infoRes.exceptionOrNull()?.message ?: str(R.string.vm_update_check_failed)
                        )
                        return@launch
                    }
                }

                val upToDateMessage = if (pcUpdateScheduled) {
                    str(R.string.settings_apk_up_to_date_pc_updating, BuildConfig.VERSION_NAME)
                } else {
                    str(R.string.vm_update_latest, BuildConfig.VERSION_NAME)
                }

                // 2. Public Open-Source builds fall back to official GitHub Releases (with SHA-256 verification)
                if (isPublicOpenSourceBuild) {
                    val ghRes = bridgeClient.fetchPublicGitHubApkRelease()
                    val ghInfo = ghRes.getOrElse { err ->
                        if (pcBridgeChecked) {
                            _snackbarMessages.tryEmit(upToDateMessage)
                        } else if (!isOnline) {
                            _snackbarMessages.tryEmit(str(R.string.vm_err_offline_update))
                        } else {
                            _snackbarMessages.tryEmit(err.message ?: str(R.string.vm_update_check_failed))
                        }
                        return@launch
                    }
                    if (BridgeClient.compareSemverVersions(ghInfo.versionName, BuildConfig.VERSION_NAME) <= 0) {
                        _snackbarMessages.tryEmit(upToDateMessage)
                        return@launch
                    }
                    // CHAT-03: Skip redundant re-download if cached APK already matches GitHub SHA-256
                    if (withContext(Dispatchers.IO) { isValidCachedApk(targetFile, ghInfo.sha256) }) {
                        _apkReadyToInstall.tryEmit(targetFile)
                        return@launch
                    }
                    _uiState.update { it.copy(updateStatusText = str(R.string.vm_update_downloading, ghInfo.versionName)) }
                    val dlRes = bridgeClient.downloadPublicGitHubApk(
                        downloadUrl = ghInfo.downloadUrl,
                        targetFile = targetFile,
                        expectedSha256 = ghInfo.sha256,
                        onProgress = { pct ->
                            _uiState.update {
                                it.copy(updateStatusText = str(R.string.vm_update_downloading_pct, ghInfo.versionName, pct))
                            }
                        }
                    )
                    dlRes.onSuccess { file ->
                        _apkReadyToInstall.tryEmit(file)
                    }.onFailure { err ->
                        _snackbarMessages.tryEmit(err.message ?: str(R.string.vm_update_download_failed))
                    }
                    return@launch
                }

                _snackbarMessages.tryEmit(upToDateMessage)
            } finally {
                _uiState.update { it.copy(isCheckingUpdate = false, updateStatusText = null) }
            }
        }
    }

    private fun syncForegroundServiceNotification() {
        val state = _uiState.value
        if (!state.isPaired) {
            RemoteBridgeService.stop(appContext)
            return
        }

        val localized = locCtx()
        val runningWindows = state.windows.count { it.runState == "running" }
        val pendingCount = state.pendingPermissions.size
        val totalSwarmWorking = state.swarmsByWindow.values.sumOf { it.activeWorkingCount }
        val statusText = when {
            pendingCount > 0 -> localized.getString(R.string.notif_status_approval_needed, pendingCount)
            state.connection.phase == ConnectionPhase.ONLINE && runningWindows > 0 ->
                localized.getString(R.string.notif_status_connected_tasks, runningWindows)
            state.connection.phase == ConnectionPhase.ONLINE && totalSwarmWorking > 0 ->
                localized.getString(R.string.notif_status_connected_swarm, totalSwarmWorking)
            state.connection.phase == ConnectionPhase.ONLINE ->
                localized.getString(R.string.status_connected)
            state.connection.phase == ConnectionPhase.RECONNECTING ->
                localized.getString(R.string.status_reconnecting)
            state.connection.phase == ConnectionPhase.CONNECTING ->
                localized.getString(R.string.status_connecting)
            else -> localized.getString(R.string.status_disconnected)
        }
        // NET-02: Update already-running FGS notification directly via NotificationManager while backgrounded
        // without ever invoking startForegroundService() from background (Android 12–15 safe).
        if (isAppInForeground) {
            RemoteBridgeService.startOrUpdateForeground(localized, statusText, state.languagePreference.code)
        } else {
            RemoteBridgeService.updateNotificationIfRunning(localized, statusText, state.languagePreference.code)
        }
    }

    // =========================================================================
    // Pairing & Connection Controls
    // =========================================================================

    fun pairWithRawPayload(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.startsWith(DiscoveryBundleParser.LOCATOR_URI_PREFIX, ignoreCase = true) ||
            DiscoveryBundleParser.parseLocatorUri(trimmed) != null
        ) {
            importLocatorUri(trimmed)
            return
        }
        if (trimmed.startsWith("ag2://", ignoreCase = true)) {
            val parsedV2 = SetupUriV2Parser.parse(trimmed, isRussian = _uiState.value.languagePreference.isRussian)
            parsedV2.onFailure { err ->
                _uiState.update { it.copy(pairingError = err.message ?: str(R.string.vm_err_parse_setup)) }
            }.onSuccess { setup ->
                enrollWithSetupUriV2(setup)
            }
            return
        }

        _uiState.update { it.copy(pairingError = str(R.string.vm_err_parse_qr)) }
    }

    fun enrollWithSetupUriV2(setup: SetupUriV2Payload) {
        if (_uiState.value.isPairing) {
            setup.zeroize()
            return
        }
        pairingJob?.cancel()
        pairingJob = viewModelScope.launch {
            try {
                val deviceName = SecuritySanitizer.sanitizeSingleLine(
                    "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifBlank { "Android Device" },
                    48
                ).ifBlank { "Android Device" }

                _uiState.update {
                    it.copy(
                        isPairing = true,
                        pairingStatus = str(R.string.vm_pairing_searching),
                        pairingError = null
                    )
                }

                val res = bridgeClient.enrollV2(
                    setup = setup,
                    deviceName = deviceName,
                    onProgress = { statusText ->
                        _uiState.update { it.copy(pairingStatus = statusText) }
                    }
                )
                ensureActive()

                val newConfig = res.getOrElse { err ->
                    _uiState.update {
                        it.copy(
                            isPairing = false,
                            pairingStatus = null,
                            pairingError = err.message ?: str(R.string.vm_pairing_connect_failed)
                        )
                    }
                    return@launch
                }

                withContext(Dispatchers.IO) {
                    vault.saveConfig(newConfig)
                }

                // Update paired state BEFORE connecting so observeConnectionState() never sees !isPaired
                // and never races RemoteBridgeService.stop() against startForegroundService().
                _uiState.update {
                    it.copy(
                        config = newConfig,
                        isPairing = false,
                        forceQrMode = false,
                        pairingStatus = null,
                        pairingError = null,
                        lastPairedServerName = newConfig.serverName,
                        showConnectionSheet = false
                    )
                }

                bridgeClient.resetSeq()
                bridgeClient.connect(newConfig)
                syncForegroundServiceNotification()
                refreshWorkspaces()
            } finally {
                setup.zeroize()
            }
        }
    }

    fun cancelPairing() {
        clearPendingReplaceSecret()
        pairingJob?.cancel()
        pairingJob = null
        _uiState.update {
            it.copy(
                isPairing = false,
                pairingStatus = null,
                deviceLimitPrompt = null,
                pairingError = str(R.string.vm_pairing_canceled)
            )
        }
    }

    fun clearPairingError() {
        _uiState.update { it.copy(pairingError = null) }
    }

    fun openConnectionSheet(show: Boolean) {
        _uiState.update { it.copy(showConnectionSheet = show, pairingError = null) }
    }

    fun reconnectNow() {
        bridgeClient.reconnectNow()
    }

    fun unpair() {
        val oldKeyAlias = _uiState.value.config?.keyAlias.orEmpty()
        pendingSharedUris = null
        biometricRelockSuppression.clear()
        clearMemCachedPhotos()
        artifactFetchJob?.cancel()
        artifactFetchJob = null
        artifactPreviewCache.clear()
        revertPreviewJob?.cancel()
        revertPreviewJob = null
        lastLocalRevertAnchorByWindow.clear()
        clearPendingReplaceSecret()
        pairingJob?.cancel()
        pairingJob = null
        rateLimitCountdownJob?.cancel()
        cachePersistJob?.cancel()
        bridgeClient.disconnect()
        bridgeClient.resetSeq()
        RemoteBridgeService.stop(appContext)
        latestWireSwarmsByWindow.clear()
        viewModelScope.launch(Dispatchers.IO) {
            // #14 §3: Explicitly delete AndroidKeyStore hardware key entry on unpair
            E2eeCrypto.AndroidKeyStoreSigner.deleteKeyEntry(oldKeyAlias)
            // RT-V5-03: Wipe cached chat photos from disk on explicit unpair
            runCatching { chatPhotoCacheDir().deleteRecursively() }
            vault.clearConfig()
        }
        val activeBundle = effectiveDiscoveryBundle
        _uiState.update {
            MainUiState(
                isInitialized = true,
                themeMode = it.themeMode,
                languagePreference = it.languagePreference,
                revertModalConversationOnly = it.revertModalConversationOnly,
                hasDiscoveryBundle = activeBundle != null,
                forceQrMode = false
            )
        }
        if (activeBundle != null) {
            probeLaptopForLogin()
        }
    }

    // =========================================================================
    // Navigation, Theme & Language
    // =========================================================================

    fun selectTab(tab: AppTab) {
        _uiState.update { state ->
            val effective = if (tab == AppTab.SWARM && !state.activeWindowHasSwarm) AppTab.CHAT else tab
            state.copy(activeTab = effective)
        }
    }

    fun setThemeMode(mode: String) {
        viewModelScope.launch(Dispatchers.IO) {
            vault.saveThemeMode(mode)
        }
    }

    fun setLanguagePreference(language: LanguagePreference) {
        bridgeClient.setLanguagePreference(language)
        _uiState.update { it.copy(languagePreference = language) }
        syncForegroundServiceNotification()
        viewModelScope.launch(Dispatchers.IO) {
            vault.saveLanguage(language.code)
        }
    }

    // =========================================================================
    // Multi-Window & Workspace Management
    // =========================================================================

    fun refreshWorkspaces() {
        viewModelScope.launch {
            bridgeClient.fetchWorkspaces().onSuccess { ws ->
                val cleanRoots = ws.roots.map {
                    it.copy(
                        label = SecuritySanitizer.sanitizeSingleLine(it.label, 48),
                        path = SecuritySanitizer.sanitizeSingleLine(it.path, 220)
                    )
                }
                val cleanProjects = ws.projects.map { sanitizeProject(it) }
                _uiState.update { state ->
                    val mergedWindows = if (ws.windows.isNotEmpty()) {
                        sortWindowsByUpdatedDesc(ws.windows.map { sanitizeWindow(it) })
                    } else {
                        sortWindowsByUpdatedDesc(state.windows)
                    }
                    val mergedProjects = if (cleanProjects.isNotEmpty() || ws.projects.isEmpty()) {
                        cleanProjects
                    } else {
                        state.projects
                    }
                    val validFilter = when {
                        state.selectedProjectFilter == PROJECT_FILTER_ALL ||
                            state.selectedProjectFilter == PROJECT_FILTER_GENERAL -> state.selectedProjectFilter
                        mergedProjects.any { it.projectKey == state.selectedProjectFilter } ||
                            mergedWindows.any { it.projectKey == state.selectedProjectFilter } -> state.selectedProjectFilter
                        else -> PROJECT_FILTER_ALL
                    }
                    val mergedCaps = ws.capabilities?.let { caps ->
                        caps.copy(slashCommands = SlashCommandsCatalog.sanitizeAndMerge(caps.slashCommands, isRussian = state.languagePreference.isRussian))
                    } ?: state.capabilities
                    val pendingNotifWin = pendingNotificationWindowId
                    val nextActiveId = pendingNotifWin?.takeIf { id ->
                        mergedWindows.any { it.windowId == id }
                    }?.also { pendingNotificationWindowId = null }
                        ?: state.activeWindowId?.takeIf { id ->
                            mergedWindows.any { it.windowId == id }
                        }
                        ?: mergedWindows.firstOrNull()?.windowId
                    val nextActiveWin = mergedWindows.firstOrNull { it.windowId == nextActiveId }
                    val nextTab = resolveActiveTabForWindowSwitch(
                        currentTab = state.activeTab,
                        targetWindow = nextActiveWin,
                        swarmsByWindow = state.swarmsByWindow,
                        isDemoActive = state.isSwarmDemoActive
                    )
                    val nextSwarm = if (state.isSwarmDemoActive) {
                        state.swarm
                    } else {
                        nextActiveId?.let { state.swarmsByWindow[it] }
                            ?: SwarmHiveUiState(isOnline = state.connection.phase == ConnectionPhase.ONLINE)
                    }
                    state.copy(
                        workspaceRoots = cleanRoots,
                        projects = mergedProjects,
                        selectedProjectFilter = validFilter,
                        windows = mergedWindows,
                        lastActivityAtMs = mergeWindowLastActivityMap(
                            previous = state.lastActivityAtMs,
                            windows = mergedWindows,
                            messagesByWindow = state.messagesByWindow
                        ),
                        capabilities = mergedCaps,
                        activeWindowId = nextActiveId,
                        stagedAttachments = nextActiveId?.let { state.stagedAttachmentsByWindow[it] }
                            ?: if (state.stagedAttachmentsByWindow.isEmpty()) state.stagedAttachments else emptyList(),
                        activeTab = nextTab,
                        swarm = nextSwarm
                    )
                }
                val activeAfterRefresh = _uiState.value.activeWindow?.windowId
                if (activeAfterRefresh != null && _uiState.value.messagesByWindow[activeAfterRefresh].isNullOrEmpty()) {
                    bridgeClient.sendSelectWindow(activeAfterRefresh)
                }
            }
        }
    }

    fun selectWindow(windowId: String) {
        RemoteBridgeService.cancelWindowReplyNotification(appContext, windowId)
        _uiState.update { state ->
            val updatedWindows = state.windows.map { w ->
                if (w.windowId == windowId) w.copy(unreadCount = 0) else w
            }
            val targetWindow = updatedWindows.firstOrNull { it.windowId == windowId }
            val nextTab = resolveActiveTabForWindowSwitch(
                currentTab = state.activeTab,
                targetWindow = targetWindow,
                swarmsByWindow = state.swarmsByWindow,
                isDemoActive = state.isSwarmDemoActive
            )
            val nextSwarm = if (state.isSwarmDemoActive) {
                state.swarm
            } else {
                state.swarmsByWindow[windowId]
                    ?: SwarmHiveUiState(isOnline = state.connection.phase == ConnectionPhase.ONLINE)
            }
            val nextStaged = state.stagedAttachmentsByWindow[windowId].orEmpty()
            state.copy(
                windows = updatedWindows,
                activeWindowId = windowId,
                stagedAttachments = nextStaged,
                activeTab = nextTab,
                swarm = nextSwarm
            )
        }
        bridgeClient.sendSelectWindow(windowId)
    }

    fun createNewWindow(cwd: String = "", title: String? = null, projectKey: String? = null) {
        val state = _uiState.value
        // #9 §5.1: Double-tap guard while session creation (~2s) is in flight
        if (state.isCreatingWindow) return
        // Fast-fail cleanly when offline instead of hanging until OkHttp timeout
        if (state.connection.phase != ConnectionPhase.ONLINE) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_offline_create))
            return
        }

        viewModelScope.launch {
            _uiState.update { it.copy(isCreatingWindow = true) }
            try {
                val res = bridgeClient.createWindow(cwd = cwd, title = title, projectKey = projectKey)
                res.onSuccess { created ->
                    val rawWin = sanitizeWindow(created.window)
                    val cleanWin = if (rawWin.updatedAt > 0L) rawWin else rawWin.copy(updatedAt = System.currentTimeMillis())
                    _uiState.update { cur ->
                        val filtered = cur.windows.filterNot { it.windowId == cleanWin.windowId }
                        val winActivity = maxOf(
                            cur.lastActivityAtMs[cleanWin.windowId] ?: 0L,
                            cleanWin.effectiveLastActivityAt
                        )
                        val nextActivityMap = if (winActivity > 0L) {
                            cur.lastActivityAtMs + (cleanWin.windowId to winActivity)
                        } else {
                            cur.lastActivityAtMs
                        }
                        val nextSwarm = if (cur.isSwarmDemoActive) {
                            cur.swarm
                        } else {
                            cur.swarmsByWindow[cleanWin.windowId]
                                ?: SwarmHiveUiState(isOnline = cur.connection.phase == ConnectionPhase.ONLINE)
                        }
                        cur.copy(
                            windows = sortWindowsByUpdatedDesc(listOf(cleanWin) + filtered),
                            lastActivityAtMs = nextActivityMap,
                            activeWindowId = cleanWin.windowId,
                            stagedAttachments = cur.stagedAttachmentsByWindow[cleanWin.windowId].orEmpty(),
                            activeTab = AppTab.CHAT,
                            swarm = nextSwarm
                        )
                    }
                    scheduleOfflineCacheSave()
                }.onFailure { err ->
                    _snackbarMessages.tryEmit(err.message ?: str(R.string.vm_err_create_window))
                }
            } finally {
                _uiState.update { it.copy(isCreatingWindow = false) }
            }
        }
    }

    fun closeWindow(windowId: String) {
        bridgeClient.sendCloseWindow(windowId)
        latestWireSwarmsByWindow.remove(windowId)
        _uiState.update { state ->
            val remaining = state.windows.filterNot { it.windowId == windowId }
            val nextActive = if (state.activeWindowId == windowId) {
                remaining.firstOrNull()?.windowId
            } else {
                state.activeWindowId
            }
            val nextSwarms = state.swarmsByWindow - windowId
            val nextActiveWin = remaining.firstOrNull { it.windowId == nextActive }
            val nextTab = resolveActiveTabForWindowSwitch(
                currentTab = state.activeTab,
                targetWindow = nextActiveWin,
                swarmsByWindow = nextSwarms,
                isDemoActive = state.isSwarmDemoActive
            )
            val nextSwarm = if (state.isSwarmDemoActive) {
                state.swarm
            } else {
                nextActive?.let { nextSwarms[it] }
                    ?: SwarmHiveUiState(isOnline = state.connection.phase == ConnectionPhase.ONLINE)
            }
            val removedPermIds = state.pendingPermissions
                .filter { it.windowId == windowId }
                .mapTo(HashSet()) { it.permId }
            val nextStagedMap = state.stagedAttachmentsByWindow - windowId
            state.copy(
                windows = remaining,
                activeWindowId = nextActive,
                heldQueuedByWindow = state.heldQueuedByWindow - windowId,
                draftsByWindow = state.draftsByWindow - windowId,
                stagedAttachmentsByWindow = nextStagedMap,
                stagedAttachments = nextActive?.let { nextStagedMap[it] }.orEmpty(),
                activeTab = nextTab,
                swarmsByWindow = nextSwarms,
                swarm = nextSwarm,
                messagesByWindow = state.messagesByWindow - windowId,
                lastActivityAtMs = state.lastActivityAtMs - windowId,
                pendingPermissions = state.pendingPermissions.filterNot { it.windowId == windowId },
                inFlightPermissionIds = state.inFlightPermissionIds - removedPermIds
            )
        }
        syncForegroundServiceNotification()
        scheduleOfflineCacheSave()
    }

    // =========================================================================
    // Image Attachment Pipeline (Photo Picker + Android Share Sheet, up to 8)
    // =========================================================================

    /**
     * CHAT-02: Buffers incoming Android Share Sheet image URIs when the app is still
     * initializing from encrypted vault (cold start) or gated behind biometric lock,
     * and drains them automatically once ready & unlocked.
     */
    fun queueSharedImagesFromIntent(uris: List<Uri>) {
        val bounded = uris.take(MAX_STAGED_ATTACHMENTS)
        if (bounded.isEmpty()) return
        val state = _uiState.value
        if (!state.isInitialized) {
            pendingSharedUris = SystemClock.elapsedRealtime() to bounded
            return
        }
        if (!state.isPaired) {
            pendingSharedUris = null
            _snackbarMessages.tryEmit(str(R.string.share_err_not_paired))
            return
        }
        if (state.isAppLocked) {
            pendingSharedUris = SystemClock.elapsedRealtime() to bounded
            return
        }
        stageImageUris(bounded)
    }

    private fun flushPendingSharedUrisIfReady() {
        val pending = pendingSharedUris ?: return
        val state = _uiState.value
        if (!state.isInitialized) return
        val ageMs = SystemClock.elapsedRealtime() - pending.first
        if (ageMs < 0L || ageMs > SHARED_URI_BUFFER_TTL_MS) {
            pendingSharedUris = null
            return
        }
        if (!state.isPaired) {
            pendingSharedUris = null
            _snackbarMessages.tryEmit(str(R.string.share_err_not_paired))
            return
        }
        if (state.isAppLocked) return
        pendingSharedUris = null
        stageImageUris(pending.second)
    }

    fun updateDraftForWindow(windowId: String, text: String) {
        val cleanWinId = windowId.trim()
        if (cleanWinId.isEmpty()) return
        val bounded = text.take(MAX_CHAT_MSG_LEN)
        _uiState.update { cur ->
            val prev = cur.draftsByWindow[cleanWinId] ?: ""
            if (prev == bounded) return@update cur
            val nextDrafts = if (bounded.isEmpty()) {
                cur.draftsByWindow - cleanWinId
            } else {
                cur.draftsByWindow + (cleanWinId to bounded)
            }
            cur.copy(draftsByWindow = nextDrafts)
        }
    }

    private fun restoreDraftIfBlank(windowId: String, text: String) {
        if (windowId.isBlank() || text.isBlank()) return
        val bounded = text.take(MAX_CHAT_MSG_LEN)
        _uiState.update { cur ->
            if (!cur.draftsByWindow[windowId].isNullOrBlank()) return@update cur
            cur.copy(draftsByWindow = cur.draftsByWindow + (windowId to bounded))
        }
    }

    fun stageImageUris(uris: List<Uri>) {
        if (uris.isEmpty()) return
        val initialState = _uiState.value
        val targetWinId = initialState.activeWindow?.windowId
        val currentCount = initialState.activeStagedAttachments.size
        val room = (MAX_STAGED_ATTACHMENTS - currentCount).coerceAtLeast(0)
        if (room <= 0) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_max_photos, MAX_STAGED_ATTACHMENTS))
            return
        }
        val toCompress = uris.take(room)
        if (uris.size > room) {
            _snackbarMessages.tryEmit(str(R.string.vm_warn_partial_photos, room, MAX_STAGED_ATTACHMENTS))
        }

        viewModelScope.launch {
            activeCompressionOps.incrementAndGet()
            _uiState.update { it.copy(isCompressingImage = true, activeTab = AppTab.CHAT) }
            try {
                val isRu = _uiState.value.languagePreference.isRussian
                val compressedList = mutableListOf<CompressedImage>()
                var lastErrMsg: String? = null
                for (uri in toCompress) {
                    val res = withContext(Dispatchers.IO) {
                        runCatching { ImageCompressor.compress(appContext, uri, isRussian = isRu) }
                    }
                    res.onSuccess { compressedList += it }
                        .onFailure { err -> lastErrMsg = err.message ?: str(R.string.vm_err_compress_photo) }
                }
                if (compressedList.isNotEmpty()) {
                    _uiState.update { cur ->
                        val resolvedWinId = targetWinId ?: cur.activeWindow?.windowId
                        if (resolvedWinId != null) {
                            val existingForWin = cur.stagedAttachmentsByWindow[resolvedWinId]
                                ?: if (cur.stagedAttachmentsByWindow.isEmpty()) cur.stagedAttachments else emptyList()
                            val updatedForWin = appendStagedAttachments(
                                current = existingForWin,
                                incoming = compressedList,
                                maxCount = MAX_STAGED_ATTACHMENTS
                            )
                            val nextMap = cur.stagedAttachmentsByWindow + (resolvedWinId to updatedForWin)
                            cur.copy(
                                stagedAttachmentsByWindow = nextMap,
                                stagedAttachments = if (cur.activeWindow?.windowId == resolvedWinId) updatedForWin else cur.stagedAttachments
                            )
                        } else {
                            cur.copy(
                                stagedAttachments = appendStagedAttachments(
                                    current = cur.stagedAttachments,
                                    incoming = compressedList,
                                    maxCount = MAX_STAGED_ATTACHMENTS
                                )
                            )
                        }
                    }
                }
                if (lastErrMsg != null) {
                    _snackbarMessages.tryEmit(lastErrMsg!!)
                }
            } finally {
                val remainingOps = activeCompressionOps.decrementAndGet().coerceAtLeast(0)
                _uiState.update { it.copy(isCompressingImage = remainingOps > 0) }
            }
        }
    }

    fun stageImageUri(uri: Uri) {
        stageImageUris(listOf(uri))
    }

    fun removeStagedAttachment(index: Int) {
        _uiState.update { cur ->
            val winId = cur.activeWindow?.windowId
            val updated = removeStagedAttachmentAt(cur.activeStagedAttachments, index)
            if (winId != null) {
                val nextMap = if (updated.isEmpty()) {
                    cur.stagedAttachmentsByWindow - winId
                } else {
                    cur.stagedAttachmentsByWindow + (winId to updated)
                }
                cur.copy(stagedAttachmentsByWindow = nextMap, stagedAttachments = updated)
            } else {
                cur.copy(stagedAttachments = updated)
            }
        }
    }

    fun clearStagedAttachment() {
        _uiState.update { cur ->
            val winId = cur.activeWindow?.windowId
            if (winId != null) {
                cur.copy(
                    stagedAttachmentsByWindow = cur.stagedAttachmentsByWindow - winId,
                    stagedAttachments = emptyList()
                )
            } else {
                cur.copy(stagedAttachments = emptyList())
            }
        }
    }

    fun filterSlashCommands(draftText: String): List<SlashCommandDto> =
        app.antigravity.remote.data.filterSlashCommands(
            input = draftText,
            capabilities = _uiState.value.capabilities,
            isRussian = _uiState.value.languagePreference.isRussian
        )

    // =========================================================================
    // Feature 6: In-App Read-Only Mockup & Artifact Preview
    // =========================================================================

    fun openArtifactPreview(artifactId: String, fallbackTitle: String = "") {
        val cleanId = artifactId.trim().lowercase()
        if (!ATTACHMENT_ID_REGEX.matches(cleanId)) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_invalid_artifact_link))
            return
        }
        val defaultTitle = str(R.string.artifact_preview_fallback_title)
        val safeFallback = SecuritySanitizer.sanitizeSingleLine(
            fallbackTitle.ifBlank { defaultTitle },
            96
        ).ifBlank { defaultTitle }

        artifactFetchJob?.cancel()
        artifactFetchJob = null

        artifactPreviewCache.get(cleanId)?.let { cached ->
            _uiState.update { it.copy(artifactPreview = ArtifactPreviewSheetState.Ready(cached)) }
            return
        }

        _uiState.update {
            it.copy(artifactPreview = ArtifactPreviewSheetState.Loading(cleanId, safeFallback))
        }
        artifactFetchJob = viewModelScope.launch {
            val res = bridgeClient.fetchArtifactPreview(cleanId)
            ensureActive()
            res.onSuccess { rawDto ->
                val sanitized = sanitizeArtifactPreviewDto(rawDto, cleanId, safeFallback)
                if (sanitized == null) {
                    _uiState.update {
                        it.copy(
                            artifactPreview = ArtifactPreviewSheetState.Error(
                                artifactId = cleanId,
                                fallbackTitle = safeFallback,
                                message = str(R.string.vm_err_unsupported_artifact)
                            )
                        )
                    }
                    return@launch
                }
                artifactPreviewCache.put(sanitized)
                _uiState.update {
                    it.copy(artifactPreview = ArtifactPreviewSheetState.Ready(sanitized))
                }
            }.onFailure { err ->
                val fallbackErr = str(R.string.vm_err_artifact_load)
                val msg = SecuritySanitizer.sanitizeSingleLine(
                    err.message.orEmpty().ifBlank { fallbackErr },
                    180
                ).ifBlank { fallbackErr }
                _uiState.update {
                    it.copy(
                        artifactPreview = ArtifactPreviewSheetState.Error(
                            artifactId = cleanId,
                            fallbackTitle = safeFallback,
                            message = msg
                        )
                    )
                }
            }
        }
    }

    fun closeArtifactPreview() {
        artifactFetchJob?.cancel()
        artifactFetchJob = null
        _uiState.update { it.copy(artifactPreview = ArtifactPreviewSheetState.Closed) }
    }

    /**
     * Loads and decodes bounded image bytes for inline `![alt](arl-artifact://<32-hex>)`
     * embeds inside Markdown previews (`v1.0.4`), reusing the bounded LRU `artifactPreviewCache`.
     */
    suspend fun loadArtifactImageBytes(artifactId: String): ByteArray? = withContext(Dispatchers.IO) {
        val cleanId = artifactId.trim().lowercase()
        if (!ATTACHMENT_ID_REGEX.matches(cleanId)) return@withContext null
        artifactPreviewCache.get(cleanId)?.let { cached ->
            if (cached.isImage) {
                return@withContext decodeBoundedArtifactImageBase64(cached.base64Data)
            }
            return@withContext null
        }
        val rawDto = bridgeClient.fetchArtifactPreview(cleanId).getOrNull() ?: return@withContext null
        val sanitized = sanitizeArtifactPreviewDto(rawDto, cleanId, "") ?: return@withContext null
        if (!sanitized.isImage) return@withContext null
        artifactPreviewCache.put(sanitized)
        decodeBoundedArtifactImageBase64(sanitized.base64Data)
    }

    private fun chatPhotoCacheDir(): File = File(appContext.cacheDir, "chat_photos")

    private fun chatPhotoCacheFile(attachmentId: String): File? {
        val cleanId = attachmentId.trim().lowercase()
        if (!ATTACHMENT_ID_REGEX.matches(cleanId)) return null
        return File(chatPhotoCacheDir(), "$cleanId.jpg")
    }

    private fun getMemCachedPhoto(cleanId: String): ByteArray? = synchronized(chatPhotoMemLock) {
        chatPhotoMemCache[cleanId]
    }

    private fun putMemCachedPhoto(cleanId: String, bytes: ByteArray) {
        if (bytes.isEmpty() || bytes.size > ImageCompressor.MAX_UPLOAD_BYTES) return
        synchronized(chatPhotoMemLock) {
            chatPhotoMemCache.remove(cleanId)?.let { old ->
                chatPhotoMemBytes = (chatPhotoMemBytes - old.size).coerceAtLeast(0L)
            }
            chatPhotoMemCache[cleanId] = bytes
            chatPhotoMemBytes += bytes.size
            val iter = chatPhotoMemCache.entries.iterator()
            while (iter.hasNext() && (chatPhotoMemCache.size > MAX_MEM_CACHED_CHAT_PHOTOS || chatPhotoMemBytes > MAX_MEM_CACHED_CHAT_PHOTO_BYTES)) {
                val eldest = iter.next()
                chatPhotoMemBytes = (chatPhotoMemBytes - eldest.value.size).coerceAtLeast(0L)
                iter.remove()
            }
        }
    }

    private fun clearMemCachedPhotos() = synchronized(chatPhotoMemLock) {
        chatPhotoMemCache.clear()
        chatPhotoMemBytes = 0L
    }

    private fun saveChatPhotoToCache(attachmentId: String, bytes: ByteArray) {
        val cleanId = attachmentId.trim().lowercase()
        if (!ATTACHMENT_ID_REGEX.matches(cleanId)) return
        putMemCachedPhoto(cleanId, bytes)
        val target = chatPhotoCacheFile(cleanId) ?: return
        runCatching {
            val dir = target.parentFile ?: return@runCatching
            dir.mkdirs()
            val tmp = File(dir, "${target.name}.tmp")
            tmp.writeBytes(bytes)
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".jpg") }
            if (files != null && files.size > MAX_CACHED_CHAT_PHOTOS) {
                files.sortedBy { it.lastModified() }
                    .take(files.size - MAX_CACHED_CHAT_PHOTOS)
                    .forEach { runCatching { it.delete() } }
            }
        }
    }

    suspend fun loadChatPhotoBytes(attachmentId: String): ByteArray? = withContext(Dispatchers.IO) {
        val cleanId = attachmentId.trim().lowercase()
        if (!ATTACHMENT_ID_REGEX.matches(cleanId)) return@withContext null
        getMemCachedPhoto(cleanId)?.let { return@withContext it }
        val cachedFile = chatPhotoCacheFile(cleanId) ?: return@withContext null
        if (cachedFile.exists() && cachedFile.length() in 1L..ImageCompressor.MAX_UPLOAD_BYTES.toLong()) {
            val localBytes = runCatching { cachedFile.readBytes() }.getOrNull()
            if (localBytes != null && localBytes.isNotEmpty()) {
                putMemCachedPhoto(cleanId, localBytes)
                return@withContext localBytes
            }
        }
        val downloaded = bridgeClient.downloadAttachment(cleanId).getOrNull() ?: return@withContext null
        if (downloaded.isEmpty() || downloaded.size > ImageCompressor.MAX_UPLOAD_BYTES) {
            return@withContext null
        }
        saveChatPhotoToCache(cleanId, downloaded)
        downloaded
    }

    // =========================================================================
    // Chat Controls (Prompt, Cancel, Model, Thinking Level, Policy, Permissions)
    // =========================================================================

    fun sendPrompt(rawText: String, onRestoreDraft: () -> Unit = {}) {
        val state = _uiState.value
        val win = state.activeWindow
        if (win == null) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_no_active_window))
            onRestoreDraft()
            return
        }
        val cleanText = rawText.trim()
        val stagedList = state.activeStagedAttachments.take(MAX_STAGED_ATTACHMENTS)
        // Guard strictly against concurrent double-tap upload/send — explicitly ALLOW mid-turn follow-ups
        // while `win.runState == "running"` without ever calling `cancelActiveTurn()`.
        if (!canSendPromptNow(hasActiveWindow = true, isSendingPrompt = state.isSendingPrompt, cleanText = cleanText, stagedCount = stagedList.size)) {
            return
        }

        val promptText = cleanText.ifEmpty {
            if (stagedList.size > 1) {
                str(R.string.vm_prompt_multi_screenshots, stagedList.size)
            } else {
                str(R.string.vm_prompt_single_screenshot)
            }
        }

        val isWindowRunningNow = state.windows
            .firstOrNull { it.windowId == win.windowId }
            ?.runState == "running"

        // Antigravity IDE style hold-above-input queue when agent is actively working and toggle is ON
        if (isWindowRunningNow && state.holdQueuedMessagesEnabled) {
            val heldItem = HeldQueuedPromptUi(
                id = "held_${System.currentTimeMillis()}_${localOptimisticSeq.incrementAndGet()}",
                windowId = win.windowId,
                rawText = cleanText,
                displayText = SecuritySanitizer.sanitizeMultiline(promptText, MAX_CHAT_MSG_LEN),
                stagedAttachments = stagedList
            )
            var enqueued = false
            _uiState.update { cur ->
                enqueued = false
                val curQueue = cur.heldQueuedByWindow[win.windowId].orEmpty()
                if (curQueue.size >= MAX_HELD_PROMPTS_PER_WINDOW) {
                    return@update cur
                }
                enqueued = true
                val curForWin = cur.stagedAttachmentsByWindow[win.windowId]
                    ?: if (cur.stagedAttachmentsByWindow.isEmpty()) cur.stagedAttachments else emptyList()
                val remainingStaged = curForWin.drop(stagedList.size)
                val nextStagedMap = if (remainingStaged.isEmpty()) {
                    cur.stagedAttachmentsByWindow - win.windowId
                } else {
                    cur.stagedAttachmentsByWindow + (win.windowId to remainingStaged)
                }
                cur.copy(
                    heldQueuedByWindow = cur.heldQueuedByWindow + (win.windowId to (curQueue + heldItem)),
                    stagedAttachmentsByWindow = nextStagedMap,
                    stagedAttachments = if (cur.activeWindow?.windowId == win.windowId) remainingStaged else cur.stagedAttachments,
                    draftsByWindow = cur.draftsByWindow - win.windowId
                )
            }
            if (!enqueued) {
                // NET-04: Never silently drop the 11th held prompt — restore draft and notify user
                restoreDraftIfBlank(win.windowId, rawText)
                onRestoreDraft()
                _snackbarMessages.tryEmit(str(R.string.vm_err_held_queue_full, MAX_HELD_PROMPTS_PER_WINDOW))
                return
            }
            maybeAutoFlushHeldQueue(win.windowId)
            return
        }

        var acquired = false
        _uiState.update { cur ->
            acquired = false
            if (cur.isSendingPrompt) return@update cur
            acquired = true
            cur.copy(
                isSendingPrompt = true,
                draftsByWindow = cur.draftsByWindow - win.windowId
            )
        }
        if (!acquired) return

        dispatchPromptInternal(
            windowId = win.windowId,
            promptText = promptText,
            stagedList = stagedList,
            consumeComposerAttachments = true,
            sendImmediate = false,
            onFailureRestore = {
                restoreDraftIfBlank(win.windowId, rawText)
                onRestoreDraft()
            }
        )
    }

    fun sendHeldPromptNow(heldId: String) {
        var popped: HeldQueuedPromptUi? = null
        _uiState.update { cur ->
            popped = null
            // NET-04: Guard isSendingPrompt atomically BEFORE popping so double-tap never drops queued item
            if (cur.isSendingPrompt) return@update cur
            val nextMap = LinkedHashMap<String, List<HeldQueuedPromptUi>>()
            for ((wId, list) in cur.heldQueuedByWindow) {
                val match = list.firstOrNull { it.id == heldId }
                if (match != null && popped == null) {
                    popped = match
                    val rest = list.filterNot { it.id == heldId }
                    if (rest.isNotEmpty()) nextMap[wId] = rest
                } else if (list.isNotEmpty()) {
                    nextMap[wId] = list
                }
            }
            if (popped == null) return@update cur
            cur.copy(heldQueuedByWindow = nextMap, isSendingPrompt = true)
        }
        val item = popped ?: return
        dispatchPromptInternal(
            windowId = item.windowId,
            promptText = item.displayText,
            stagedList = item.stagedAttachments,
            consumeComposerAttachments = false,
            sendImmediate = true,
            onFailureRestore = {
                _uiState.update { cur ->
                    val existing = cur.heldQueuedByWindow[item.windowId].orEmpty()
                    cur.copy(heldQueuedByWindow = cur.heldQueuedByWindow + (item.windowId to (listOf(item) + existing)))
                }
            }
        )
    }

    fun removeHeldPrompt(heldId: String) {
        _uiState.update { cur ->
            val nextMap = LinkedHashMap<String, List<HeldQueuedPromptUi>>()
            for ((wId, list) in cur.heldQueuedByWindow) {
                val rest = list.filterNot { it.id == heldId }
                if (rest.isNotEmpty()) nextMap[wId] = rest
            }
            cur.copy(heldQueuedByWindow = nextMap)
        }
    }

    fun editHeldPrompt(heldId: String): String? {
        var popped: HeldQueuedPromptUi? = null
        _uiState.update { cur ->
            popped = null
            val nextMap = LinkedHashMap<String, List<HeldQueuedPromptUi>>()
            for ((wId, list) in cur.heldQueuedByWindow) {
                val match = list.firstOrNull { it.id == heldId }
                if (match != null && popped == null) {
                    popped = match
                    val rest = list.filterNot { it.id == heldId }
                    if (rest.isNotEmpty()) nextMap[wId] = rest
                } else if (list.isNotEmpty()) {
                    nextMap[wId] = list
                }
            }
            val item = popped ?: return@update cur
            val targetWinId = item.windowId
            val existingForWin = cur.stagedAttachmentsByWindow[targetWinId]
                ?: if (cur.stagedAttachmentsByWindow.isEmpty() && cur.activeWindow?.windowId == targetWinId) {
                    cur.stagedAttachments
                } else {
                    emptyList()
                }
            val restoredForWin = if (item.stagedAttachments.isNotEmpty()) {
                (existingForWin + item.stagedAttachments).take(MAX_STAGED_ATTACHMENTS)
            } else {
                existingForWin
            }
            val nextStagedMap = if (restoredForWin.isEmpty()) {
                cur.stagedAttachmentsByWindow - targetWinId
            } else {
                cur.stagedAttachmentsByWindow + (targetWinId to restoredForWin)
            }
            val nextDrafts = if (item.rawText.isNotEmpty()) {
                cur.draftsByWindow + (targetWinId to item.rawText.take(MAX_CHAT_MSG_LEN))
            } else {
                cur.draftsByWindow
            }
            cur.copy(
                heldQueuedByWindow = nextMap,
                stagedAttachmentsByWindow = nextStagedMap,
                stagedAttachments = if (cur.activeWindow?.windowId == targetWinId) restoredForWin else cur.stagedAttachments,
                draftsByWindow = nextDrafts
            )
        }
        return popped?.rawText
    }

    private fun maybeAutoFlushHeldQueue(windowId: String) {
        var nextToSend: HeldQueuedPromptUi? = null
        _uiState.update { cur ->
            nextToSend = null
            if (cur.connection.phase != ConnectionPhase.ONLINE) return@update cur
            val win = cur.windows.firstOrNull { it.windowId == windowId } ?: return@update cur
            if (win.runState == "running" || cur.isSendingPrompt || windowId in cur.revertingWindowIds) return@update cur
            val list = cur.heldQueuedByWindow[windowId].orEmpty()
            if (list.isEmpty()) return@update cur
            nextToSend = list.first()
            val rest = list.drop(1)
            val nextMap = if (rest.isEmpty()) {
                cur.heldQueuedByWindow - windowId
            } else {
                cur.heldQueuedByWindow + (windowId to rest)
            }
            cur.copy(heldQueuedByWindow = nextMap, isSendingPrompt = true)
        }
        val item = nextToSend ?: return
        dispatchPromptInternal(
            windowId = item.windowId,
            promptText = item.displayText,
            stagedList = item.stagedAttachments,
            consumeComposerAttachments = false,
            sendImmediate = false,
            onFailureRestore = {
                _uiState.update { cur ->
                    val existing = cur.heldQueuedByWindow[item.windowId].orEmpty()
                    cur.copy(heldQueuedByWindow = cur.heldQueuedByWindow + (item.windowId to (listOf(item) + existing)))
                }
            }
        )
    }

    /**
     * NET-04: Sequentially drains the next idle window that still has held-queued prompts
     * (e.g. after reconnect `hello` when multiple idle windows had queued prompts).
     */
    private fun flushNextIdleHeldWindow() {
        val state = _uiState.value
        if (state.connection.phase != ConnectionPhase.ONLINE || state.isSendingPrompt) return
        val nextWindowId = state.windows.firstOrNull { w ->
            w.runState != "running" && state.heldQueuedByWindow[w.windowId].orEmpty().isNotEmpty()
        }?.windowId ?: return
        maybeAutoFlushHeldQueue(nextWindowId)
    }

    private fun dispatchPromptInternal(
        windowId: String,
        promptText: String,
        stagedList: List<CompressedImage>,
        consumeComposerAttachments: Boolean,
        sendImmediate: Boolean,
        onFailureRestore: () -> Unit
    ) {
        viewModelScope.launch {
            var shouldFlushNext = false
            _uiState.update { it.copy(isSendingPrompt = true) }
            try {
                val attachmentIds = mutableListOf<String>()
                for (staged in stagedList) {
                    var uploadRes = bridgeClient.uploadCompressedImage(staged)
                    if (uploadRes.isFailure) {
                        // Retry once after brief settle in case LAN/tunnel route just switched
                        delay(450L)
                        uploadRes = bridgeClient.uploadCompressedImage(staged)
                    }
                    if (uploadRes.isFailure) {
                        onFailureRestore()
                        _snackbarMessages.tryEmit(
                            uploadRes.exceptionOrNull()?.message ?: str(R.string.vm_err_upload_photo)
                        )
                        return@launch
                    }
                    val uploadedId = uploadRes.getOrThrow().attachmentId
                    attachmentIds += uploadedId
                    withContext(Dispatchers.IO) {
                        saveChatPhotoToCache(uploadedId, staged.bytes)
                    }
                }

                val isFollowUp = !sendImmediate && _uiState.value.windows
                    .firstOrNull { it.windowId == windowId }
                    ?.runState == "running"

                val sent = bridgeClient.sendPrompt(
                    windowId = windowId,
                    text = promptText,
                    attachmentIds = attachmentIds,
                    sendImmediate = sendImmediate
                )
                if (!sent) {
                    onFailureRestore()
                    _snackbarMessages.tryEmit(str(R.string.vm_err_send_offline))
                    return@launch
                }

                val sentAtMs = System.currentTimeMillis()
                val optimistic = ChatMessageDto(
                    messageId = "local_${sentAtMs}_${localOptimisticSeq.incrementAndGet()}",
                    role = "user",
                    text = SecuritySanitizer.sanitizeMultiline(promptText, MAX_CHAT_MSG_LEN),
                    isStreaming = false,
                    hasImage = attachmentIds.isNotEmpty(),
                    attachmentIds = attachmentIds.toList(),
                    queued = isFollowUp,
                    createdAt = sentAtMs,
                    updatedAt = sentAtMs
                )
                _uiState.update { cur ->
                    val list = (cur.messagesByWindow[windowId].orEmpty() + optimistic)
                        .takeLast(MAX_MESSAGES_PER_WINDOW)
                    val updatedWins = bumpWindowAndSort(
                        windows = cur.windows,
                        windowId = windowId,
                        updatedAtMs = sentAtMs,
                        runState = "running"
                    )
                    val nextActivity = maxOf(cur.lastActivityAtMs[windowId] ?: 0L, sentAtMs)
                    val nextStagedMap = if (consumeComposerAttachments) {
                        val curForWin = cur.stagedAttachmentsByWindow[windowId]
                            ?: if (cur.stagedAttachmentsByWindow.isEmpty()) cur.stagedAttachments else emptyList()
                        val remaining = curForWin.drop(stagedList.size)
                        if (remaining.isEmpty()) {
                            cur.stagedAttachmentsByWindow - windowId
                        } else {
                            cur.stagedAttachmentsByWindow + (windowId to remaining)
                        }
                    } else {
                        cur.stagedAttachmentsByWindow
                    }
                    val nextActiveStaged = if (cur.activeWindow?.windowId == windowId) {
                        nextStagedMap[windowId].orEmpty()
                    } else {
                        cur.stagedAttachments
                    }
                    cur.copy(
                        windows = updatedWins,
                        messagesByWindow = cur.messagesByWindow + (windowId to list),
                        lastActivityAtMs = cur.lastActivityAtMs + (windowId to nextActivity),
                        stagedAttachmentsByWindow = nextStagedMap,
                        stagedAttachments = nextActiveStaged
                    )
                }
                shouldFlushNext = true
                scheduleOfflineCacheSave()
            } finally {
                _uiState.update { it.copy(isSendingPrompt = false) }
                if (shouldFlushNext) {
                    flushNextIdleHeldWindow()
                }
            }
        }
    }

    fun cancelActiveTurn() {
        val win = _uiState.value.activeWindow ?: return
        bridgeClient.sendCancel(win.windowId)
    }

    fun selectModel(modelId: String) {
        val win = _uiState.value.activeWindow ?: return
        if (bridgeClient.sendSetConfig(win.windowId, "model", modelId)) {
            _uiState.update { state ->
                state.copy(
                    windows = state.windows.map { w ->
                        if (w.windowId == win.windowId) w.copy(model = modelId) else w
                    }
                )
            }
        }
    }

    fun selectThoughtLevel(levelId: String) {
        val win = _uiState.value.activeWindow ?: return
        if (bridgeClient.sendSetConfig(win.windowId, "thought_level", levelId)) {
            _uiState.update { state ->
                state.copy(
                    windows = state.windows.map { w ->
                        if (w.windowId == win.windowId) w.copy(thoughtLevel = levelId) else w
                    }
                )
            }
        }
    }

    fun requestPolicyChange(policy: String) {
        val state = _uiState.value
        val win = state.activeWindow ?: return
        val normalized = policy.lowercase()

        // Enforce Bridge remote capability ceiling (W3)
        if (normalized == "auto" && !state.capabilities.allowRemoteAuto) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_auto_blocked))
            return
        }
        if (normalized == "turbo" && !state.capabilities.allowRemoteTurbo) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_turbo_blocked))
            return
        }

        // v0.4.0: Permanent 1-tap Turbo without confirmation dialog or 15-min auto-revert
        applyPolicy(win.windowId, normalized)
    }

    private fun applyPolicy(windowId: String, policy: String) {
        if (!bridgeClient.sendSetPolicy(windowId, policy)) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_policy_send))
            return
        }
        _uiState.update { state ->
            state.copy(
                windows = state.windows.map { w ->
                    if (w.windowId == windowId) w.copy(policy = policy) else w
                }
            )
        }
    }

    fun respondToPermission(permId: String, optionId: String) {
        val cur = _uiState.value
        if (permId in cur.inFlightPermissionIds) return

        val sent = bridgeClient.sendPermissionResponse(permId, optionId)
        if (!sent) {
            _snackbarMessages.tryEmit(str(R.string.vm_err_perm_offline))
            return
        }
        _uiState.update { it.copy(inFlightPermissionIds = it.inFlightPermissionIds + permId) }
    }

    // =========================================================================
    // Living Bees Hive Controls & Interactive Preview Demo
    // =========================================================================

    private fun updateActiveSwarmState(transform: (SwarmHiveUiState) -> SwarmHiveUiState) {
        _uiState.update { state ->
            val updated = transform(state.swarm)
            val winId = state.activeWindow?.windowId
            val updatedMap = if (!state.isSwarmDemoActive && winId != null && state.swarmsByWindow.containsKey(winId)) {
                state.swarmsByWindow + (winId to updated)
            } else {
                state.swarmsByWindow
            }
            state.copy(swarm = updated, swarmsByWindow = updatedMap)
        }
    }

    fun selectBee(beeId: String?) {
        updateActiveSwarmState { cur ->
            val toggled = if (cur.selectedBeeId == beeId) null else beeId
            cur.copy(selectedBeeId = toggled)
        }
    }

    fun toggleHiveViewMode() {
        updateActiveSwarmState { cur ->
            val nextMode = if (cur.viewMode == HiveViewMode.SPLIT_HIVE_AND_BOARD) {
                HiveViewMode.FULL_HIVE
            } else {
                HiveViewMode.SPLIT_HIVE_AND_BOARD
            }
            cur.copy(viewMode = nextMode)
        }
    }

    fun toggleFilterBySelectedBee() {
        updateActiveSwarmState { cur ->
            val sel = cur.selectedBeeId ?: return@updateActiveSwarmState cur
            val nextFilter = if (cur.filterAgentId == sel) null else sel
            val nextMode = if (nextFilter != null && cur.viewMode == HiveViewMode.FULL_HIVE) {
                HiveViewMode.SPLIT_HIVE_AND_BOARD
            } else {
                cur.viewMode
            }
            cur.copy(filterAgentId = nextFilter, viewMode = nextMode)
        }
    }

    fun clearBoardFilter() {
        updateActiveSwarmState { cur -> cur.copy(filterAgentId = null) }
    }

    fun focusBeeFromBoard(agentId: String) {
        updateActiveSwarmState { cur -> cur.copy(selectedBeeId = agentId) }
    }

    fun startDemoHive() {
        val step0 = buildDemoSwarmDto(0)
        val (mapped, packets) = SwarmStateMapper.mapDelta(
            previous = SwarmHiveUiState(isOnline = true, viewMode = _uiState.value.swarm.viewMode),
            dto = step0
        )
        _uiState.update {
            it.copy(
                swarm = mapped.copy(isDemo = true, isOnline = true),
                demoStepIndex = 0
            )
        }
        packets.forEach { _pollenEvents.tryEmit(it) }
    }

    fun advanceDemoStep() {
        val nextStep = (_uiState.value.demoStepIndex + 1) % 5
        if (nextStep == 0) {
            startDemoHive()
            return
        }
        val dto = buildDemoSwarmDto(nextStep)
        val (mapped, packets) = SwarmStateMapper.mapDelta(_uiState.value.swarm, dto)
        _uiState.update {
            it.copy(
                swarm = mapped.copy(isDemo = true, isOnline = true),
                demoStepIndex = nextStep
            )
        }
        packets.forEach { _pollenEvents.tryEmit(it) }
    }

    fun exitDemoHive() {
        _uiState.update { state ->
            val online = state.connection.phase == ConnectionPhase.ONLINE
            val activeWin = state.activeWindow
            val activeSwarm = activeWin?.windowId?.let { state.swarmsByWindow[it] }
                ?: SwarmHiveUiState(isOnline = online)
            val nextTab = resolveActiveTabForWindowSwitch(
                currentTab = state.activeTab,
                targetWindow = activeWin,
                swarmsByWindow = state.swarmsByWindow,
                isDemoActive = false
            )
            state.copy(
                swarm = activeSwarm.copy(isDemo = false, isOnline = online),
                activeTab = nextTab,
                demoStepIndex = 0
            )
        }
    }

    // =========================================================================
    // WebSocket Envelope Handler (Canonical Wire Protocol v1)
    // =========================================================================

    private fun handleEnvelope(env: WsServerEnvelope) {
        when (env.type) {
            "hello" -> {
                runCatching { WireJson.decodeFromJsonElement<HelloPayloadDto>(env.payload) }
                    .onSuccess { hello ->
                        // Unconditional cursor reset so Bridge restarts never leave stale monotonic seq (QA-B3 / V-B3)
                        bridgeClient.setLastSeq(hello.headSeq)
                        val cleanWindows = sortWindowsByUpdatedDesc(hello.windows.map { sanitizeWindow(it) })
                        val cleanProjects = hello.projects.map { sanitizeProject(it) }
                        val cleanPerms = deduplicatePermissions(hello.pendingPermissions.map { sanitizePermission(it) })

                        var emittedPackets: List<PollenPacketEvent> = emptyList()
                        var upgradedConfig: BridgeConnectionConfig? = null
                        _uiState.update { state ->
                            val pendingNotifWin = pendingNotificationWindowId
                            val nextActiveId = pendingNotifWin?.takeIf { id ->
                                cleanWindows.any { it.windowId == id }
                            }?.also { pendingNotificationWindowId = null }
                                ?: state.activeWindowId?.takeIf { id ->
                                    cleanWindows.any { it.windowId == id }
                                }
                                ?: cleanWindows.firstOrNull()?.windowId

                            val validWindowIds = cleanWindows.mapTo(HashSet()) { it.windowId }
                            val nextSwarmsByWindow = LinkedHashMap<String, SwarmHiveUiState>()
                            latestWireSwarmsByWindow.clear()
                            hello.swarmsByWindow.forEach { (winId, wireDto) ->
                                if (winId in validWindowIds) {
                                    latestWireSwarmsByWindow[winId] = wireDto.copy(windowId = winId)
                                    val prev = state.swarmsByWindow[winId] ?: SwarmHiveUiState(isOnline = true)
                                    val (mapped, pkts) = SwarmStateMapper.mapDelta(prev, wireDto)
                                    nextSwarmsByWindow[winId] = mapped.copy(isOnline = true)
                                    if (winId == nextActiveId) {
                                        emittedPackets = pkts
                                    }
                                }
                            }

                            val nextActiveWin = cleanWindows.firstOrNull { it.windowId == nextActiveId }
                            val nextSwarm = if (state.isSwarmDemoActive) {
                                state.swarm.copy(isOnline = true)
                            } else {
                                nextActiveId?.let { nextSwarmsByWindow[it] } ?: SwarmHiveUiState(isOnline = true)
                            }
                            val nextTab = resolveActiveTabForWindowSwitch(
                                currentTab = state.activeTab,
                                targetWindow = nextActiveWin,
                                swarmsByWindow = nextSwarmsByWindow,
                                isDemoActive = state.isSwarmDemoActive
                            )
                            val safeHelloLanUrl = hello.lanUrl?.trim()?.trimEnd('/')
                                ?.takeIf { SecuritySanitizer.isSafeBridgeUrl(it) }
                            val safeHelloLanPin = SecuritySanitizer.normalizeSpkiPin(hello.lanSpkiSha256)
                            val nextCfg = if (state.config != null) {
                                val safeHelloRemoteUrl = hello.remoteUrl?.trim()?.trimEnd('/')
                                    ?.takeIf {
                                        it.isNotEmpty() &&
                                            SecuritySanitizer.isSafeDiscoveryRemoteUrl(
                                                it,
                                                state.config.pinnedCustomHost
                                            )
                                    }
                                val safeHelloDiscUrl = hello.discoveryUrl?.trim()?.trimEnd('/')
                                    ?.takeIf { it.isNotEmpty() && SecuritySanitizer.isSafeDiscoveryGistUrl(it) }
                                val nextDisc = safeHelloDiscUrl ?: state.config.discoveryUrl
                                val nextLan = safeHelloLanUrl ?: state.config.lanUrl
                                val nextPin = safeHelloLanPin ?: state.config.lanSpkiSha256
                                val nextRemote = safeHelloRemoteUrl ?: state.config.remoteUrl
                                if (
                                    nextDisc != state.config.discoveryUrl ||
                                    nextLan != state.config.lanUrl ||
                                    nextPin != state.config.lanSpkiSha256 ||
                                    nextRemote != state.config.remoteUrl
                                ) {
                                    state.config.copy(
                                        discoveryUrl = nextDisc,
                                        lanUrl = nextLan,
                                        lanSpkiSha256 = nextPin,
                                        remoteUrl = nextRemote
                                    ).also { upgradedConfig = it }
                                } else {
                                    state.config
                                }
                            } else {
                                null
                            }
                            val sanitizedCaps = hello.capabilities.copy(
                                slashCommands = SlashCommandsCatalog.sanitizeAndMerge(
                                    hello.capabilities.slashCommands,
                                    isRussian = state.languagePreference.isRussian
                                )
                            )
                            state.copy(
                                config = nextCfg,
                                capabilities = sanitizedCaps,
                                projects = if (cleanProjects.isNotEmpty()) cleanProjects else state.projects,
                                windows = cleanWindows,
                                lastActivityAtMs = mergeWindowLastActivityMap(
                                    previous = state.lastActivityAtMs,
                                    windows = cleanWindows,
                                    messagesByWindow = state.messagesByWindow
                                ),
                                activeWindowId = nextActiveId,
                                stagedAttachments = nextActiveId?.let { state.stagedAttachmentsByWindow[it] }
                                    ?: if (state.stagedAttachmentsByWindow.isEmpty()) state.stagedAttachments else emptyList(),
                                activeTab = nextTab,
                                pendingPermissions = cleanPerms,
                                inFlightPermissionIds = emptySet(),
                                swarmsByWindow = nextSwarmsByWindow,
                                swarm = nextSwarm,
                                isOfflineCachedView = false
                            )
                        }
                        upgradedConfig?.let { cfg ->
                            bridgeClient.updateConfigMetadata(cfg)
                            viewModelScope.launch(Dispatchers.IO) { vault.saveConfig(cfg) }
                        }
                        emittedPackets.forEach { _pollenEvents.tryEmit(it) }
                        flushNextIdleHeldWindow()
                        _uiState.value.activeWindow?.windowId?.let { activeId ->
                            bridgeClient.sendSelectWindow(activeId)
                        }
                        refreshWorkspaces()
                        syncForegroundServiceNotification()
                        scheduleOfflineCacheSave()
                    }
            }

            "window.updated" -> {
                runCatching { WireJson.decodeFromJsonElement<WindowUpdatedPayloadDto>(env.payload) }
                    .onSuccess { upd ->
                        val cleanWin = sanitizeWindow(upd.window)
                        var transitionedFromRunningToIdle = false
                        _uiState.update { state ->
                            val existing = state.windows.firstOrNull { it.windowId == cleanWin.windowId }
                            if (existing?.runState == "running" && cleanWin.runState != "running") {
                                transitionedFromRunningToIdle = true
                            }
                            val preservedUpdatedAt = if (cleanWin.updatedAt > 0L) {
                                cleanWin.updatedAt
                            } else {
                                existing?.updatedAt ?: 0L
                            }
                            val preservedLastActivity = if (cleanWin.lastActivityAt > 0L) {
                                cleanWin.lastActivityAt
                            } else {
                                existing?.lastActivityAt ?: 0L
                            }
                            val effectiveWin = cleanWin.copy(
                                updatedAt = preservedUpdatedAt,
                                lastActivityAt = preservedLastActivity
                            )
                            val nextList = sortWindowsByUpdatedDesc(
                                if (existing != null) {
                                    state.windows.map { if (it.windowId == effectiveWin.windowId) effectiveWin else it }
                                } else {
                                    listOf(effectiveWin) + state.windows
                                }
                            )
                            val prevActivity = state.lastActivityAtMs[effectiveWin.windowId] ?: 0L
                            val candidateActivity = effectiveWin.effectiveLastActivityAt
                            val nextActivityMap = if (candidateActivity > prevActivity) {
                                state.lastActivityAtMs + (effectiveWin.windowId to candidateActivity)
                            } else {
                                state.lastActivityAtMs
                            }
                            state.copy(
                                windows = nextList,
                                lastActivityAtMs = nextActivityMap,
                                activeWindowId = state.activeWindowId ?: effectiveWin.windowId
                            )
                        }
                        if (cleanWin.runState != "running") {
                            maybeAutoFlushHeldQueue(cleanWin.windowId)
                            if (transitionedFromRunningToIdle) {
                                maybeNotifyAgentReplyCompleted(cleanWin.windowId)
                            }
                        }
                        syncForegroundServiceNotification()
                        scheduleOfflineCacheSave()
                    }
            }

            "window.closed" -> {
                runCatching { WireJson.decodeFromJsonElement<WindowClosedPayloadDto>(env.payload) }
                    .onSuccess { closed ->
                        latestWireSwarmsByWindow.remove(closed.windowId)
                        lastLocalRevertAnchorByWindow.remove(closed.windowId)
                        _uiState.update { state ->
                            val remaining = state.windows.filterNot { it.windowId == closed.windowId }
                            val nextActive = if (state.activeWindowId == closed.windowId) {
                                remaining.firstOrNull()?.windowId
                            } else {
                                state.activeWindowId
                            }
                            val nextSwarms = state.swarmsByWindow - closed.windowId
                            val nextActiveWin = remaining.firstOrNull { it.windowId == nextActive }
                            val nextTab = resolveActiveTabForWindowSwitch(
                                currentTab = state.activeTab,
                                targetWindow = nextActiveWin,
                                swarmsByWindow = nextSwarms,
                                isDemoActive = state.isSwarmDemoActive
                            )
                            val nextSwarm = if (state.isSwarmDemoActive) {
                                state.swarm
                            } else {
                                nextActive?.let { nextSwarms[it] }
                                    ?: SwarmHiveUiState(isOnline = state.connection.phase == ConnectionPhase.ONLINE)
                            }
                            val removedPermIds = state.pendingPermissions
                                .filter { it.windowId == closed.windowId }
                                .mapTo(HashSet()) { it.permId }
                            val nextStagedMap = state.stagedAttachmentsByWindow - closed.windowId
                            val nextRevertModal = if (state.revertConfirmModal?.windowId == closed.windowId) {
                                null
                            } else {
                                state.revertConfirmModal
                            }
                            state.copy(
                                windows = remaining,
                                activeWindowId = nextActive,
                                heldQueuedByWindow = state.heldQueuedByWindow - closed.windowId,
                                draftsByWindow = state.draftsByWindow - closed.windowId,
                                stagedAttachmentsByWindow = nextStagedMap,
                                stagedAttachments = nextActive?.let { nextStagedMap[it] }.orEmpty(),
                                activeTab = nextTab,
                                swarmsByWindow = nextSwarms,
                                swarm = nextSwarm,
                                messagesByWindow = state.messagesByWindow - closed.windowId,
                                lastActivityAtMs = state.lastActivityAtMs - closed.windowId,
                                pendingPermissions = state.pendingPermissions.filterNot { it.windowId == closed.windowId },
                                inFlightPermissionIds = state.inFlightPermissionIds - removedPermIds,
                                revertConfirmModal = nextRevertModal,
                                revertingWindowIds = state.revertingWindowIds - closed.windowId
                            )
                        }
                        syncForegroundServiceNotification()
                        scheduleOfflineCacheSave()
                    }
            }

            "chat.snapshot" -> {
                runCatching { WireJson.decodeFromJsonElement<ChatSnapshotPayloadDto>(env.payload) }
                    .onSuccess { snap ->
                        val cleanMsgs = deduplicateMessagesKeepingLatest(
                            snap.messages
                                .takeLast(MAX_MESSAGES_PER_WINDOW)
                                .map { sanitizeChatMessage(it) }
                        )
                        cleanMsgs.lastOrNull { it.role == "agent" && !it.isStreaming && it.text.isNotBlank() }?.let { lastAg ->
                            lastNotifiedReplyMsgByWindow.putIfAbsent(snap.windowId, lastAg.messageId)
                        }
                        _uiState.update { state ->
                            val prevMsgs = state.messagesByWindow[snap.windowId].orEmpty()
                            val nextActivityMap = updateLastActivityOnSnapshot(
                                previousMap = state.lastActivityAtMs,
                                windowId = snap.windowId,
                                previousMessages = prevMsgs,
                                incomingMessages = cleanMsgs
                            )
                            state.copy(
                                messagesByWindow = state.messagesByWindow + (snap.windowId to cleanMsgs),
                                lastActivityAtMs = nextActivityMap
                            )
                        }
                        scheduleOfflineCacheSave()
                    }
            }

            "chat.message" -> {
                runCatching { WireJson.decodeFromJsonElement<ChatMessagePayloadDto>(env.payload) }
                    .onSuccess { msgPayload ->
                        val clean = sanitizeChatMessage(msgPayload.message)
                        _uiState.update { state ->
                            val currentList = state.messagesByWindow[msgPayload.windowId].orEmpty()
                            val nowMs = System.currentTimeMillis()
                            val updatedList = reconcileIncomingChatMessage(
                                currentList = currentList,
                                incoming = clean,
                                nowMs = nowMs,
                                maxMessages = MAX_MESSAGES_PER_WINDOW
                            )
                            val changed = hasSnapshotContentChanged(currentList, updatedList)
                            if (!changed) {
                                return@update state
                            }
                            // A1: Do not bump window sort order when only revert metadata (lsStepIndex/revertDisabledReason) back-filled
                            val prevExisting = currentList.firstOrNull { it.messageId == clean.messageId }
                            val isMetadataOnlyUpdate = prevExisting != null &&
                                currentList.size == updatedList.size &&
                                prevExisting.text == clean.text &&
                                prevExisting.queued == clean.queued &&
                                prevExisting.isStreaming == clean.isStreaming &&
                                prevExisting.toolStatus == clean.toolStatus
                            if (isMetadataOnlyUpdate) {
                                return@update state.copy(
                                    messagesByWindow = state.messagesByWindow + (msgPayload.windowId to updatedList)
                                )
                            }
                            val serverMsgTs = resolveMessageActivityTimestampMs(clean.effectiveUpdatedAt, env.ts)
                            val bumpTs = normalizeEventActivityTs(serverMsgTs, nowMs)
                            val bumpedWindows = bumpWindowAndSort(
                                windows = state.windows,
                                windowId = msgPayload.windowId,
                                updatedAtMs = bumpTs
                            )
                            val nextActivity = maxOf(state.lastActivityAtMs[msgPayload.windowId] ?: 0L, bumpTs)
                            state.copy(
                                windows = bumpedWindows,
                                messagesByWindow = state.messagesByWindow + (msgPayload.windowId to updatedList),
                                lastActivityAtMs = state.lastActivityAtMs + (msgPayload.windowId to nextActivity)
                            )
                        }
                        scheduleOfflineCacheSave()
                    }
            }

            "chat.reverted" -> {
                runCatching { WireJson.decodeFromJsonElement<ChatRevertedPayloadDto>(env.payload) }
                    .onSuccess { rev ->
                        val winId = rev.windowId
                        val anchorId = rev.revertedFromMessageId
                        val wasLocalEcho = lastLocalRevertAnchorByWindow[winId] == anchorId
                        if (wasLocalEcho) {
                            lastLocalRevertAnchorByWindow.remove(winId)
                        }
                        val cleanRestoredText = SecuritySanitizer.sanitizeMultiline(rev.restoredPromptText, MAX_CHAT_MSG_LEN)
                        _uiState.update { state ->
                            val currentMsgs = state.messagesByWindow[winId].orEmpty()
                            val anchorIdx = currentMsgs.indexOfFirst { it.messageId == anchorId }
                            val nextMsgs = if (anchorIdx >= 0) currentMsgs.take(anchorIdx) else currentMsgs
                            val removedPermIds = state.pendingPermissions
                                .filter { it.windowId == winId }
                                .mapTo(HashSet()) { it.permId }
                            val nextWindows = state.windows.map { w ->
                                if (w.windowId == winId) w.copy(runState = "idle") else w
                            }
                            // A4: Never overwrite local draft edits on own echo; for remote reverts, restore only if draft is blank
                            val nextDrafts = if (
                                !wasLocalEcho &&
                                cleanRestoredText.isNotBlank() &&
                                state.draftsByWindow[winId].isNullOrBlank()
                            ) {
                                state.draftsByWindow + (winId to cleanRestoredText)
                            } else {
                                state.draftsByWindow
                            }
                            val nextModal = if (state.revertConfirmModal?.windowId == winId) {
                                null
                            } else {
                                state.revertConfirmModal
                            }
                            state.copy(
                                windows = nextWindows,
                                messagesByWindow = state.messagesByWindow + (winId to nextMsgs),
                                heldQueuedByWindow = state.heldQueuedByWindow - winId,
                                pendingPermissions = state.pendingPermissions.filterNot { it.windowId == winId },
                                inFlightPermissionIds = state.inFlightPermissionIds - removedPermIds,
                                draftsByWindow = nextDrafts,
                                revertConfirmModal = nextModal
                            )
                        }
                        syncForegroundServiceNotification()
                        scheduleOfflineCacheSave()
                    }
            }

            "chat.delta" -> {
                runCatching { WireJson.decodeFromJsonElement<ChatDeltaPayloadDto>(env.payload) }
                    .onSuccess { delta ->
                        val cleanChunk = SecuritySanitizer.sanitizeStreamChunk(delta.delta, 8_192)
                        if (cleanChunk.isEmpty()) return@onSuccess
                        _uiState.update { state ->
                            val nowMs = System.currentTimeMillis()
                            val deltaTs = normalizeEventActivityTs(env.ts, nowMs)
                            val currentList = state.messagesByWindow[delta.windowId].orEmpty()
                            val updatedList = applyChatDeltaToMessages(
                                currentList = currentList,
                                messageId = delta.messageId,
                                role = delta.role,
                                cleanChunk = cleanChunk,
                                eventTsMs = deltaTs,
                                maxMsgLen = MAX_CHAT_MSG_LEN,
                                maxMessages = MAX_MESSAGES_PER_WINDOW
                            )
                            val nextActivity = maxOf(state.lastActivityAtMs[delta.windowId] ?: 0L, deltaTs)
                            state.copy(
                                messagesByWindow = state.messagesByWindow + (delta.windowId to updatedList),
                                lastActivityAtMs = state.lastActivityAtMs + (delta.windowId to nextActivity)
                            )
                        }
                    }
            }

            "chat.turn_end" -> {
                runCatching { WireJson.decodeFromJsonElement<ChatTurnEndPayloadDto>(env.payload) }
                    .onSuccess { end ->
                        _uiState.update { state ->
                            val currentList = state.messagesByWindow[end.windowId].orEmpty()
                            val finalized = currentList.map { msg ->
                                if (msg.isStreaming) {
                                    val nextUpd = if (env.ts > 0L) {
                                        maxOf(msg.effectiveUpdatedAt, env.ts)
                                    } else {
                                        msg.effectiveUpdatedAt
                                    }
                                    msg.copy(isStreaming = false, updatedAt = nextUpd)
                                } else {
                                    msg
                                }
                            }.let { list ->
                                val err = end.error?.let { SecuritySanitizer.sanitizeSingleLine(it, 240) }
                                if (!err.isNullOrBlank()) {
                                    (list + ChatMessageDto(
                                        messageId = "err_${env.seq}_${env.ts}",
                                        role = "system",
                                        text = str(R.string.vm_turn_ended_error, err),
                                        isStreaming = false,
                                        createdAt = env.ts,
                                        updatedAt = env.ts
                                    )).takeLast(MAX_MESSAGES_PER_WINDOW)
                                } else {
                                    list
                                }
                            }
                            val updatedWindows = state.windows.map { w ->
                                if (w.windowId == end.windowId) w.copy(runState = "idle") else w
                            }
                            state.copy(
                                windows = updatedWindows,
                                messagesByWindow = state.messagesByWindow + (end.windowId to finalized)
                            )
                        }
                        if (end.stopReason != "cancelled" && end.error.isNullOrBlank()) {
                            maybeAutoFlushHeldQueue(end.windowId)
                            maybeNotifyAgentReplyCompleted(end.windowId)
                        }
                        syncForegroundServiceNotification()
                        scheduleOfflineCacheSave()
                    }
            }

            "perm.request" -> {
                runCatching { WireJson.decodeFromJsonElement<PermRequestPayloadDto>(env.payload) }
                    .onSuccess { req ->
                        val cleanPerm = sanitizePermission(req.permission)
                        var added = false
                        _uiState.update { state ->
                            if (state.pendingPermissions.any { it.permId == cleanPerm.permId }) {
                                state
                            } else {
                                added = true
                                val permTs = normalizeEventActivityTs(
                                    serverTs = maxOf(cleanPerm.createdAt, env.ts),
                                    nowMs = System.currentTimeMillis()
                                )
                                val nextActivity = maxOf(state.lastActivityAtMs[cleanPerm.windowId] ?: 0L, permTs)
                                state.copy(
                                    pendingPermissions = state.pendingPermissions + cleanPerm,
                                    lastActivityAtMs = state.lastActivityAtMs + (cleanPerm.windowId to nextActivity)
                                )
                            }
                        }
                        if (added && !isAppInForeground) {
                            val localized = locCtx()
                            val who = cleanPerm.workerName?.let { "@$it" }
                                ?: localized.getString(R.string.notif_agent_default)
                            RemoteBridgeService.postPrivateAlert(
                                context = localized,
                                title = localized.getString(R.string.notif_perm_title),
                                publicSummary = localized.getString(R.string.notif_perm_summary, who),
                                alertId = alertCounter++
                            )
                        }
                        syncForegroundServiceNotification()
                    }
            }

            "perm.resolved" -> {
                runCatching { WireJson.decodeFromJsonElement<PermResolvedPayloadDto>(env.payload) }
                    .onSuccess { resolved ->
                        _uiState.update { state ->
                            state.copy(
                                pendingPermissions = state.pendingPermissions.filterNot { it.permId == resolved.permId },
                                inFlightPermissionIds = state.inFlightPermissionIds - resolved.permId
                            )
                        }
                        syncForegroundServiceNotification()
                    }
            }

            "swarm.state" -> {
                runCatching { WireJson.decodeFromJsonElement<SwarmStateWireDto>(env.payload) }
                    .onSuccess { dto ->
                        val curState = _uiState.value
                        val candidateWinId = dto.windowId?.takeIf { it.isNotBlank() }
                            ?: env.sessionId?.takeIf { sid -> curState.windows.any { it.windowId == sid } }
                        if (candidateWinId == null || curState.windows.none { it.windowId == candidateWinId }) {
                            // Strictly refuse to attach unbound/stale swarm state to an unrelated session
                            return@onSuccess
                        }
                        latestWireSwarmsByWindow[candidateWinId] = dto.copy(windowId = candidateWinId)
                        var emittedPackets: List<PollenPacketEvent> = emptyList()
                        var newlyApprovedTitle: String? = null
                        _uiState.update { state ->
                            val online = state.connection.phase == ConnectionPhase.ONLINE
                            val prevForWin = state.swarmsByWindow[candidateWinId] ?: SwarmHiveUiState(isOnline = online)
                            val (mapped, packets) = SwarmStateMapper.mapDelta(prevForWin, dto)
                            val mappedOnline = mapped.copy(isOnline = online)
                            if (!prevForWin.isApproved && mappedOnline.isApproved) {
                                newlyApprovedTitle = mappedOnline.swarmTitle
                            }
                            val nextMap = state.swarmsByWindow + (candidateWinId to mappedOnline)
                            val nextWindows = state.windows.map { w ->
                                if (w.windowId == candidateWinId) {
                                    w.copy(
                                        hasSwarm = true,
                                        swarmWorkingCount = mappedOnline.activeWorkingCount,
                                        swarmTotalCount = mappedOnline.visibleAgentCount
                                    )
                                } else {
                                    w
                                }
                            }
                            val isForActive = state.activeWindow?.windowId == candidateWinId && !state.isSwarmDemoActive
                            if (isForActive) {
                                emittedPackets = packets
                            }
                            state.copy(
                                windows = nextWindows,
                                swarmsByWindow = nextMap,
                                swarm = if (isForActive) mappedOnline else state.swarm
                            )
                        }
                        emittedPackets.forEach { _pollenEvents.tryEmit(it) }

                        if (newlyApprovedTitle != null && !isAppInForeground) {
                            val localized = locCtx()
                            RemoteBridgeService.postPrivateAlert(
                                context = localized,
                                title = localized.getString(R.string.notif_swarm_approved_title),
                                publicSummary = localized.getString(R.string.notif_swarm_approved_summary, newlyApprovedTitle),
                                alertId = alertCounter++
                            )
                        }
                        syncForegroundServiceNotification()
                        scheduleOfflineCacheSave()
                    }
            }

            "error" -> {
                runCatching { WireJson.decodeFromJsonElement<ErrorPayloadDto>(env.payload) }
                    .onSuccess { err ->
                        val localizedRaw = if (
                            _uiState.value.languagePreference.isRussian &&
                            !err.messageRu.isNullOrBlank()
                        ) {
                            err.messageRu
                        } else {
                            err.message
                        }
                        val msg = SecuritySanitizer.sanitizeSingleLine(localizedRaw, 280)
                        if (msg.isNotBlank()) {
                            _snackbarMessages.tryEmit(msg)
                        }
                        _uiState.update { it.copy(isSendingPrompt = false) }
                    }
            }
        }
    }

    // =========================================================================
    // Encrypted Offline Snapshot Persistence (Debounced)
    // =========================================================================

    private fun scheduleOfflineCacheSave() {
        cachePersistJob?.cancel()
        cachePersistJob = viewModelScope.launch(Dispatchers.IO) {
            delay(800L)
            val st = _uiState.value
            if (!st.isPaired) return@launch
            val cachedWindows = st.windows.take(200).mapIndexed { idx, w ->
                if (idx == 0 || w.windowId == st.activeWindowId) {
                    w
                } else {
                    w.copy(availableModels = emptyList(), availableThoughtLevels = emptyList())
                }
            }
            val recentMsgWindowIds = buildSet {
                st.activeWindowId?.let { add(it) }
                st.windows.take(24).forEach { add(it.windowId) }
            }
            val trimmedMessages = st.messagesByWindow
                .filterKeys { it in recentMsgWindowIds }
                .mapValues { (_, list) -> list.takeLast(60) }
            val snap = CachedAppSnapshot(
                windows = cachedWindows,
                projects = st.projects.take(100),
                messagesByWindow = trimmedMessages,
                activeSwarm = null,
                swarmsByWindow = latestWireSwarmsByWindow.toMap(),
                capabilities = st.capabilities,
                savedAt = System.currentTimeMillis()
            )
            val encoded = WireJson.encodeToString(CachedAppSnapshot.serializer(), snap)
            vault.saveOfflineCache(encoded)
        }
    }

    private fun maybeNotifyAgentReplyCompleted(windowId: String) {
        val st = _uiState.value
        if (!st.agentReplyNotificationsEnabled) return
        val viewingThisWindowLive = isAppInForeground &&
            !st.isAppLocked &&
            st.activeWindow?.windowId == windowId
        val msgs = st.messagesByWindow[windowId].orEmpty()
        val latestAgent = msgs.lastOrNull { it.role == "agent" && it.text.isNotBlank() }
        if (viewingThisWindowLive) {
            if (latestAgent != null) {
                lastNotifiedReplyMsgByWindow[windowId] = latestAgent.messageId
            }
            return
        }
        if (latestAgent != null && lastNotifiedReplyMsgByWindow[windowId] == latestAgent.messageId) {
            return
        }
        if (latestAgent != null) {
            lastNotifiedReplyMsgByWindow[windowId] = latestAgent.messageId
        }

        val win = st.windows.firstOrNull { it.windowId == windowId }
        val localized = locCtx()
        val chatTitle = win?.title?.takeIf { it.isNotBlank() }
            ?: localized.getString(R.string.default_chat_title)
        val subHeader = win?.projectName?.takeIf { it.isNotBlank() }
            ?: st.config?.serverName?.takeIf { it.isNotBlank() }
            ?: ""
        val snippet = latestAgent?.text?.let { extractCleanNotificationPreview(it, 360) }.orEmpty()

        RemoteBridgeService.postAgentReplyNotification(
            context = localized,
            windowId = windowId,
            chatTitle = chatTitle,
            subHeader = subHeader,
            replySnippet = snippet,
            showTextPreview = st.notificationTextPreviewEnabled
        )
    }

    // =========================================================================
    // Sanitization & Demo Helpers
    // =========================================================================

    private fun sanitizeProject(p: ProjectSummaryDto): ProjectSummaryDto {
        val cleanKey = p.projectKey.trim().lowercase()
        val safeKey = if (PROJECT_KEY_REGEX.matches(cleanKey)) cleanKey else ""
        val safeName = SecuritySanitizer.sanitizeSingleLine(p.name.ifBlank { "Project" }, 64).ifBlank { "Project" }
        return ProjectSummaryDto(
            projectKey = safeKey,
            name = safeName,
            chatCount = p.chatCount.coerceAtLeast(0)
        )
    }

    private fun sanitizeWindow(w: WindowSummaryDto): WindowSummaryDto {
        val cleanProjKey = w.projectKey?.trim()?.lowercase()?.takeIf { PROJECT_KEY_REGEX.matches(it) }
        val cleanProjName = w.projectName
            ?.let { SecuritySanitizer.sanitizeSingleLine(it, 64) }
            ?.takeIf { it.isNotBlank() }
        return w.copy(
            title = SecuritySanitizer.sanitizeSingleLine(w.title.ifBlank { str(R.string.default_chat_title) }, 64),
            cwdDisplay = stripLegacyLaptopPrefix(SecuritySanitizer.sanitizeSingleLine(w.cwdDisplay, 140)),
            projectKey = cleanProjKey,
            projectName = if (cleanProjKey != null) cleanProjName else null,
            model = SecuritySanitizer.sanitizeSingleLine(w.model, 64),
            thoughtLevel = SecuritySanitizer.sanitizeSingleLine(w.thoughtLevel, 32),
            policy = SecuritySanitizer.sanitizeSingleLine(w.policy.ifBlank { "default" }, 16).lowercase(),
            runState = SecuritySanitizer.sanitizeSingleLine(w.runState.ifBlank { "idle" }, 16).lowercase(),
            updatedAt = if (SessionTimeFormatter.isSafeEpochMs(w.updatedAt)) w.updatedAt else 0L,
            lastActivityAt = if (SessionTimeFormatter.isSafeEpochMs(w.lastActivityAt)) w.lastActivityAt else 0L,
            queuedCount = w.queuedCount.coerceAtLeast(0),
            swarmWorkingCount = w.swarmWorkingCount.coerceAtLeast(0),
            swarmTotalCount = w.swarmTotalCount.coerceAtLeast(0)
        )
    }

    private fun sanitizeChatMessage(m: ChatMessageDto): ChatMessageDto {
        val safeCreatedAt = if (SessionTimeFormatter.isSafeEpochMs(m.createdAt)) m.createdAt else 0L
        val rawSafeUpdated = if (SessionTimeFormatter.isSafeEpochMs(m.updatedAt)) m.updatedAt else 0L
        val safeUpdatedAt = if (rawSafeUpdated > 0L) maxOf(rawSafeUpdated, safeCreatedAt) else safeCreatedAt
        return m.copy(
            text = SecuritySanitizer.sanitizeMultiline(m.text, MAX_CHAT_MSG_LEN),
            toolName = m.toolName?.let { SecuritySanitizer.sanitizeSingleLine(it, 64) },
            toolStatus = m.toolStatus?.let { SecuritySanitizer.sanitizeSingleLine(it, 32) },
            attachmentIds = m.attachmentIds
                .map { it.trim().lowercase() }
                .filter { ATTACHMENT_ID_REGEX.matches(it) }
                .take(MAX_STAGED_ATTACHMENTS),
            thoughtSummary = m.thoughtSummary
                ?.let { SecuritySanitizer.sanitizeSingleLine(it, 160) }
                ?.takeIf { it.isNotEmpty() },
            thoughtStepCount = m.thoughtStepCount.coerceAtLeast(0),
            thoughtSteps = m.thoughtSteps
                .map { SecuritySanitizer.sanitizeSingleLine(it, 140) }
                .filter { it.isNotEmpty() }
                .take(16),
            createdAt = safeCreatedAt,
            updatedAt = safeUpdatedAt,
            lsStepIndex = m.lsStepIndex?.takeIf { it >= 0 },
            revertDisabledReason = m.revertDisabledReason
                ?.let { SecuritySanitizer.sanitizeSingleLine(it, 180) }
                ?.takeIf { it.isNotEmpty() },
            diff = m.diff?.copy(
                path = SecuritySanitizer.sanitizeSingleLine(m.diff.path, 160),
                oldText = SecuritySanitizer.sanitizeMultiline(m.diff.oldText, 4_000),
                newText = SecuritySanitizer.sanitizeMultiline(m.diff.newText, 4_000)
            )
        )
    }

    private fun sanitizePermission(p: PermissionRequestDto): PermissionRequestDto = p.copy(
        workerName = p.workerName?.let { SecuritySanitizer.sanitizeSingleLine(it, 32) },
        toolName = SecuritySanitizer.sanitizeSingleLine(p.toolName, 64),
        kind = SecuritySanitizer.sanitizeSingleLine(p.kind, 32),
        title = SecuritySanitizer.sanitizeSingleLine(p.title.ifBlank { str(R.string.vm_perm_default_title) }, 96),
        commandOrPath = SecuritySanitizer.sanitizeMultiline(p.commandOrPath, 2_000),
        cwdDisplay = stripLegacyLaptopPrefix(SecuritySanitizer.sanitizeSingleLine(p.cwdDisplay, 140)),
        diff = p.diff?.copy(
            path = SecuritySanitizer.sanitizeSingleLine(p.diff.path, 160),
            oldText = SecuritySanitizer.sanitizeMultiline(p.diff.oldText, 4_000),
            newText = SecuritySanitizer.sanitizeMultiline(p.diff.newText, 4_000)
        )
    )

    private fun buildDemoSwarmDto(step: Int): SwarmStateWireDto {
        val dev2Done = step >= 1
        val qaDone = step >= 2
        val redDone = step >= 3
        val approved = step >= 4

        val agents = listOf(
            AgentDto(
                id = "coordinator",
                displayName = "Королева",
                role = "coordinator",
                beeArchetype = "queen",
                model = "Gemini 4 Carbon",
                state = if (approved) "waiting" else "working",
                hexId = "hub",
                assignedTask = "Координирует ветки Remote App и следит за сроками.",
                liveMicroAction = if (approved) "Ожидает ваше решение" else "Диспетчеризация роя",
                lastPostSeq = 11
            ),
            AgentDto(
                id = "dev-1",
                displayName = "Архитектор",
                role = "worker",
                beeArchetype = "worker",
                model = "Gemini 4 Neon XHigh",
                state = "done",
                hexId = "core",
                assignedTask = "Мост ACP, шифрование токенов и WebSocket протокол.",
                liveMicroAction = "Готово",
                lastPostSeq = 10
            ),
            AgentDto(
                id = "dev-2",
                displayName = "Пчёлка UI",
                role = "worker",
                beeArchetype = "worker",
                model = "Gemini 4 Neon XHigh",
                state = if (dev2Done) "done" else "working",
                hexId = "ui",
                assignedTask = "Живой улей Compose Canvas и экран чата.",
                liveMicroAction = if (dev2Done) "Готово" else "Отрисовка сот и пчёл",
                lastPostSeq = if (dev2Done) 12 else 9
            ),
            AgentDto(
                id = "qa",
                displayName = "QA Разведчик",
                role = "qa",
                beeArchetype = "qa",
                model = "Gemini 4 Neon XHigh",
                state = when {
                    qaDone -> "done"
                    dev2Done -> "working"
                    else -> "waiting"
                },
                hexId = "qa",
                assignedTask = "Живой прогон чата, реконнекта и сот.",
                liveMicroAction = if (qaDone) "Прогон зелёный" else if (dev2Done) "Тестирование API" else "Ждёт UI",
                lastPostSeq = if (qaDone) 13 else null
            ),
            AgentDto(
                id = "red-team",
                displayName = "Страж",
                role = "redteam",
                beeArchetype = "redteam",
                model = "Gemini 4 Neon XHigh",
                state = when {
                    redDone -> "done"
                    qaDone -> "working"
                    else -> "working"
                },
                hexId = "guard",
                assignedTask = "Периметр безопасности, SPKI-пин и изоляция токенов.",
                liveMicroAction = if (redDone) "Периметр чист" else "Скан авторизации",
                lastPostSeq = if (redDone) 14 else null
            ),
            AgentDto(
                id = "validator",
                displayName = "Валидатор",
                role = "validator",
                beeArchetype = "validator",
                model = "Claude Opus 5.5",
                state = when {
                    approved -> "done"
                    redDone -> "working"
                    else -> "waiting"
                },
                hexId = "verdict",
                assignedTask = "Финальная приёмка и сургучная печать APPROVED.",
                liveMicroAction = if (approved) "VERDICT: APPROVED" else if (redDone) "Проверка отчётов" else "Ждёт QA и Стража",
                lastPostSeq = if (approved) 15 else null
            ),
            AgentDto(
                id = "monitor",
                displayName = "Монитор",
                role = "monitor",
                beeArchetype = "monitor",
                model = "Gemini 4 Neon",
                state = if (approved) "done" else "working",
                hexId = "build",
                assignedTask = "Контроль простоев и готовности релиза APK.",
                liveMicroAction = if (approved) "100% без простоев" else "Мониторинг сборки",
                lastPostSeq = null
            )
        )

        val hexes = listOf(
            HexCellDto("hub", "Штаб", "Общий прогресс роя", listOf("coordinator"), "coordinator", null,
                progressPct = listOf(58, 74, 84, 92, 100)[step], status = if (approved) "done" else "working"),
            HexCellDto("core", "Ядро", "Мост и протокол", listOf("dev-1"), "dev-1", 240f, 100, "done"),
            HexCellDto("ui", "Экран", "Чат и Живой улей", listOf("dev-2"), "dev-2", 300f,
                progressPct = if (dev2Done) 100 else 68, status = if (dev2Done) "done" else "working"),
            HexCellDto("qa", "QA", "Живой прогон", listOf("qa"), "qa", 0f,
                progressPct = listOf(42, 86, 100, 100, 100)[step], status = if (qaDone) "done" else "working"),
            HexCellDto("guard", "Страж", "Аудит защиты", listOf("red-team"), "red-team", 60f,
                progressPct = listOf(54, 72, 90, 100, 100)[step], status = if (redDone) "done" else "working"),
            HexCellDto("verdict", "Вердикт", "Печать APPROVED", listOf("validator"), "validator", 120f,
                progressPct = listOf(18, 28, 42, 68, 100)[step], status = if (approved) "done" else if (redDone) "working" else "waiting"),
            HexCellDto("build", "Сборка", "Готовность APK", listOf("monitor"), "monitor", 180f,
                progressPct = listOf(64, 78, 88, 94, 100)[step], status = if (approved) "done" else "working")
        )

        val delta = when (step) {
            0 -> listOf(
                BoardDeltaDto(10, "dev-1", listOf("coordinator", "qa"), true, "post", "14:22",
                    "[done] Ядро моста и протокол v1 готовы. Передаю эстафету @qa и @coordinator."),
                BoardDeltaDto(11, "coordinator", listOf("dev-2", "red-team"), false, "post", "14:24",
                    "@dev-2 завершает соту «Экран», @red-team патрулирует периметр авторизации.")
            )
            1 -> listOf(
                BoardDeltaDto(12, "dev-2", listOf("qa", "coordinator"), true, "post", "14:30",
                    "[done] Сота «Экран» заполнена на 100%! Передаю @qa на живую проверку.")
            )
            2 -> listOf(
                BoardDeltaDto(13, "qa", listOf("red-team", "coordinator"), true, "post", "14:31",
                    "[done] Прогон чата и улья зелёный, потерь пакетов нет. @red-team, жду финальный скан.")
            )
            3 -> listOf(
                BoardDeltaDto(14, "red-team", listOf("validator"), true, "post", "14:32",
                    "[done] Периметр чист: критических замечаний нет. Передаю эстафету @validator.")
            )
            else -> listOf(
                BoardDeltaDto(15, "validator", listOf("coordinator"), true, "post", "14:33",
                    "VERDICT: APPROVED. Все соты проверены. @coordinator, сборка одобрена!")
            )
        }

        val stageLabels = listOf("Этап 2 / 4", "Этап 3 / 4", "Этап 3 / 4", "Этап 4 / 4", "Готово ✓")
        val banners = listOf(
            "Активная работа в улье · нажмите на пчёлку или соту",
            "Экран готов · QA и Страж завершают проверку",
            "QA зелёный · Страж закрывает периметр",
            "Валидатор проверяет финальный вердикт",
            "Печать APPROVED поставлена · Улей ждёт вас"
        )

        return SwarmStateWireDto(
            swarm = SwarmDto(
                aliasId = "demo_hive",
                title = "Демо-улей · Remote App",
                goalTitle = "Демо-улей",
                goalLine = "Интерактивный предпросмотр до запуска реального роя на ПК",
                stageBadge = stageLabels[step],
                liveStatusBanner = banners[step],
                status = if (approved) "completed" else "live",
                isApproved = approved,
                boardHeadSeq = 11 + step,
                agents = agents,
                hexCells = hexes
            ),
            boardDelta = delta
        )
    }

    override fun onCleared() {
        super.onCleared()
        clearPendingReplaceSecret()
        runCatching { connectivityManager?.unregisterNetworkCallback(networkCallback) }
        runCatching { connectivityManager?.unregisterNetworkCallback(wifiNetworkCallback) }
        synchronized(wifiNetworksLock) { activeWifiNetworks.clear() }
        bridgeClient.setWifiNetwork(null, emptyList())
        networkReconnectJob?.cancel()
        artifactFetchJob?.cancel()
        artifactFetchJob = null
        artifactPreviewCache.clear()
        pairingJob?.cancel()
        probeJob?.cancel()
        rateLimitCountdownJob?.cancel()
        cachePersistJob?.cancel()
        bridgeClient.disconnect()
    }

    companion object {
        private const val MAX_MESSAGES_PER_WINDOW = 300
        private const val MAX_CHAT_MSG_LEN = 64_000
        private const val BIOMETRIC_LOCK_TIMEOUT_MS = 60_000L
        private const val APK_CACHE_TTL_MS = 24L * 60L * 60L * 1000L
        private const val SHARED_URI_BUFFER_TTL_MS = 5L * 60L * 1000L
        private const val MAX_CACHED_CHAT_PHOTOS = 60
        private const val MAX_MEM_CACHED_CHAT_PHOTOS = 16
        private const val MAX_MEM_CACHED_CHAT_PHOTO_BYTES = 12L * 1024L * 1024L
        private val ATTACHMENT_ID_REGEX = Regex("^[0-9a-f]{32}$")
        private val PROJECT_KEY_REGEX = Regex("^proj_[0-9a-f]{12}$")
    }
}
