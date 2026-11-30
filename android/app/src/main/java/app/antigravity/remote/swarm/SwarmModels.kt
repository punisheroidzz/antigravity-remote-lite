package app.antigravity.remote.swarm

import androidx.compose.runtime.Immutable
import app.antigravity.remote.data.SwarmStateWireDto
import app.antigravity.remote.security.SecuritySanitizer

enum class BeeRole(val wireKey: String) {
    QUEEN("queen"),
    WORKER("worker"),
    QA_SCOUT("qa"),
    RED_TEAM_GUARD("redteam"),
    ROYAL_VALIDATOR("validator"),
    MONITOR_SCOUT("monitor");

    companion object {
        fun fromWire(value: String): BeeRole =
            entries.firstOrNull { it.wireKey.equals(value.trim(), ignoreCase = true) } ?: WORKER
    }
}

enum class BeeStatus(val wireKey: String) {
    WORKING("working"),
    WAITING("waiting"),
    DONE("done"),
    STOPPED("stopped"),
    KILLED("killed");

    companion object {
        fun fromWire(value: String): BeeStatus =
            entries.firstOrNull { it.wireKey.equals(value.trim(), ignoreCase = true) } ?: WAITING
    }
}

enum class HiveViewMode { SPLIT_HIVE_AND_BOARD, FULL_HIVE }

@Immutable
data class BeeAgentUi(
    val id: String,
    val displayName: String,
    val roleLabel: String,
    val role: BeeRole,
    val modelLabel: String,
    val state: BeeStatus,
    val hexId: String,
    val assignedTask: String,
    val liveMicroAction: String,
    val lastPostSeq: Int?
)

@Immutable
data class HexCellUi(
    val id: String,
    val label: String,
    val goal: String,
    val assignees: List<String>,
    val primaryBeeId: String,
    val angleDegrees: Float?,
    val progress: Float, // 0f..1f converted from progressPct / 100f
    val status: BeeStatus
)

@Immutable
data class BoardMessageUi(
    val seq: Int,
    val from: String,
    val mentions: List<String>,
    val isDone: Boolean,
    val kind: String,
    val time: String,
    val preview: String,
    val hasMore: Boolean
)

@Immutable
data class PollenPacketEvent(
    val eventId: Long,
    val fromAgentId: String,
    val toAgentId: String,
    val isDoneCelebration: Boolean = false
)

@Immutable
data class SwarmHiveUiState(
    val aliasId: String = "",
    val swarmTitle: String = "Улей роя",
    val goalTitle: String = "",
    val goalLine: String = "",
    val stageBadge: String = "",
    val liveStatusBanner: String = "Ожидание активного роя",
    val swarmStatus: String = "idle", // "live" | "completed" | "stalled" | "idle"
    val isApproved: Boolean = false,
    val boardHeadSeq: Int = 0,
    val viewMode: HiveViewMode = HiveViewMode.SPLIT_HIVE_AND_BOARD,
    val hexes: List<HexCellUi> = emptyList(),
    val agents: List<BeeAgentUi> = emptyList(),
    val messages: List<BoardMessageUi> = emptyList(),
    val selectedBeeId: String? = null,
    val filterAgentId: String? = null,
    val isOnline: Boolean = true,
    val isDemo: Boolean = false
) {
    val activeWorkingCount: Int
        get() = agents.count { it.state == BeeStatus.WORKING }

    val visibleAgentCount: Int
        get() = agents.count { it.state != BeeStatus.KILLED }

    val overallProgressPct: Int
        get() {
            val outer = hexes.filter { it.angleDegrees != null }
            val source = outer.ifEmpty { hexes }
            if (source.isEmpty()) return 0
            return ((source.sumOf { it.progress.toDouble() } / source.size) * 100.0).toInt().coerceIn(0, 100)
        }
}

/**
 * Single-source-of-truth DTO -> UI state mapper.
 * - Consumes Bridge-classified `beeArchetype`, `state`, `progressPct`, `isApproved`, and `boardDelta[].mentions`.
 * - Enforces hard collection bounds and BiDi/ANSI sanitization (RT-08, RT-09, QA-I1).
 */
object SwarmStateMapper {
    const val MAX_AGENTS = 24
    const val MAX_HEXES = 24
    const val MAX_BOARD_MESSAGES = 200
    const val MAX_MENTIONS_PER_POST = 8

    private const val MAX_ID_LEN = 32
    private const val MAX_TITLE_LEN = 80
    private const val MAX_LABEL_LEN = 24
    private const val MAX_MODEL_LEN = 48
    private const val MAX_TIME_LEN = 24 // QA-I1: accommodates full 19-char ISO timestamps
    private const val MAX_ACTION_LEN = 160
    private const val MAX_PREVIEW_LEN = 400

    fun mapDelta(
        previous: SwarmHiveUiState,
        dto: SwarmStateWireDto
    ): Pair<SwarmHiveUiState, List<PollenPacketEvent>> {
        val sw = dto.swarm
        val isSameSwarm = previous.aliasId.isNotBlank() && previous.aliasId == sw.aliasId

        val mappedAgents = sw.agents.take(MAX_AGENTS).map { a ->
            val id = SecuritySanitizer.sanitizeSingleLine(a.id, MAX_ID_LEN)
            BeeAgentUi(
                id = id,
                displayName = SecuritySanitizer.sanitizeSingleLine(a.displayName.ifBlank { id }, 48),
                roleLabel = SecuritySanitizer.sanitizeSingleLine(a.role, MAX_ID_LEN),
                role = BeeRole.fromWire(a.beeArchetype),
                modelLabel = SecuritySanitizer.sanitizeSingleLine(a.model, MAX_MODEL_LEN),
                state = BeeStatus.fromWire(a.state),
                hexId = SecuritySanitizer.sanitizeSingleLine(a.hexId.ifBlank { "hub" }, MAX_ID_LEN),
                assignedTask = SecuritySanitizer.sanitizeSingleLine(a.assignedTask, MAX_ACTION_LEN),
                liveMicroAction = SecuritySanitizer.sanitizeSingleLine(a.liveMicroAction, MAX_ACTION_LEN),
                lastPostSeq = a.lastPostSeq
            )
        }

        val mappedHexes = sw.hexCells.take(MAX_HEXES).map { h ->
            HexCellUi(
                id = SecuritySanitizer.sanitizeSingleLine(h.id, MAX_ID_LEN),
                label = SecuritySanitizer.sanitizeSingleLine(h.label.ifBlank { h.id }, MAX_LABEL_LEN),
                goal = SecuritySanitizer.sanitizeSingleLine(h.goal, MAX_ACTION_LEN),
                assignees = h.assignees.take(8).map { SecuritySanitizer.sanitizeSingleLine(it, MAX_ID_LEN) },
                primaryBeeId = SecuritySanitizer.sanitizeSingleLine(h.primaryBeeId, MAX_ID_LEN),
                angleDegrees = h.angleDegrees,
                progress = h.progressPct.coerceIn(0, 100) / 100f,
                status = BeeStatus.fromWire(h.status)
            )
        }

        val baseMessages = if (isSameSwarm) previous.messages else emptyList()
        val existingSeqs = baseMessages.mapTo(HashSet()) { it.seq }
        val newPackets = mutableListOf<PollenPacketEvent>()

        val freshMessages = dto.boardDelta.mapNotNull { m ->
            if (m.seq in existingSeqs) return@mapNotNull null
            val senderId = SecuritySanitizer.sanitizeSingleLine(m.from, MAX_ID_LEN)
            val mentions = m.mentions.take(MAX_MENTIONS_PER_POST)
                .map { SecuritySanitizer.sanitizeSingleLine(it, MAX_ID_LEN) }
                .filter { it.isNotEmpty() }

            mentions.take(4).forEachIndexed { idx, targetId ->
                newPackets += PollenPacketEvent(
                    eventId = (m.seq.toLong() shl 4) + idx,
                    fromAgentId = senderId,
                    toAgentId = targetId,
                    isDoneCelebration = m.isDone && idx == 0
                )
            }
            if (mentions.isEmpty() && m.isDone) {
                newPackets += PollenPacketEvent(
                    eventId = (m.seq.toLong() shl 4) + 15L,
                    fromAgentId = senderId,
                    toAgentId = "coordinator",
                    isDoneCelebration = true
                )
            }

            BoardMessageUi(
                seq = m.seq,
                from = senderId,
                mentions = mentions,
                isDone = m.isDone,
                kind = SecuritySanitizer.sanitizeSingleLine(m.kind, 24),
                time = SecuritySanitizer.sanitizeSingleLine(m.time, MAX_TIME_LEN),
                preview = SecuritySanitizer.sanitizeMultiline(m.preview, MAX_PREVIEW_LEN),
                hasMore = m.hasMore
            )
        }

        val mergedMessages = (baseMessages + freshMessages)
            .sortedBy { it.seq }
            .takeLast(MAX_BOARD_MESSAGES)

        val nextState = previous.copy(
            aliasId = SecuritySanitizer.sanitizeSingleLine(sw.aliasId, MAX_ID_LEN),
            swarmTitle = SecuritySanitizer.sanitizeSingleLine(sw.title.ifBlank { "Улей роя" }, MAX_TITLE_LEN),
            goalTitle = SecuritySanitizer.sanitizeSingleLine(sw.goalTitle, MAX_TITLE_LEN),
            goalLine = SecuritySanitizer.sanitizeSingleLine(sw.goalLine, MAX_ACTION_LEN),
            stageBadge = SecuritySanitizer.sanitizeSingleLine(sw.stageBadge, 24),
            liveStatusBanner = SecuritySanitizer.sanitizeSingleLine(sw.liveStatusBanner, 80),
            swarmStatus = SecuritySanitizer.sanitizeSingleLine(sw.status, 16),
            isApproved = sw.isApproved,
            boardHeadSeq = sw.boardHeadSeq,
            agents = mappedAgents,
            hexes = mappedHexes,
            messages = mergedMessages,
            selectedBeeId = previous.selectedBeeId?.takeIf { sel ->
                mappedAgents.any { it.id == sel && it.state != BeeStatus.KILLED }
            },
            isDemo = false
        )
        return nextState to newPackets
    }
}
