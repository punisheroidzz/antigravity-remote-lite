package app.antigravity.remote.ui

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import app.antigravity.remote.swarm.BeeAgentUi
import app.antigravity.remote.swarm.BeeRole
import app.antigravity.remote.swarm.BeeStatus
import app.antigravity.remote.swarm.BoardMessageUi
import app.antigravity.remote.swarm.HiveSimulationEngine
import app.antigravity.remote.swarm.HiveViewMode
import app.antigravity.remote.swarm.PollenPacketEvent
import app.antigravity.remote.swarm.SwarmHiveUiState
import app.antigravity.remote.ui.theme.HiveThemePalette
import app.antigravity.remote.ui.theme.LocalHivePalette
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.isActive
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.math.sin

// =========================================================================
// Lifecycle-Scoped System Motion & Accessibility Observers (Zero Draw-Loop IPC)
// =========================================================================

private fun readPowerSave(context: Context): Boolean {
    val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
    return pm.isPowerSaveMode
}

private fun readReducedMotion(context: Context): Boolean = runCatching {
    Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
}.getOrDefault(false)

@Composable
fun rememberSystemMotionSettings(): Pair<Boolean, Boolean> {
    val context = LocalContext.current.applicationContext
    var isPowerSave by remember { mutableStateOf(readPowerSave(context)) }
    var isReducedMotion by remember { mutableStateOf(readReducedMotion(context)) }

    DisposableEffect(context) {
        val powerReceiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context, intent: Intent?) {
                isPowerSave = readPowerSave(ctx)
            }
        }
        ContextCompat.registerReceiver(
            context,
            powerReceiver,
            IntentFilter(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        val motionUri = Settings.Global.getUriFor(Settings.Global.ANIMATOR_DURATION_SCALE)
        val motionObserver = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                isReducedMotion = readReducedMotion(context)
            }
        }
        runCatching {
            context.contentResolver.registerContentObserver(motionUri, false, motionObserver)
        }

        onDispose {
            runCatching { context.unregisterReceiver(powerReceiver) }
            runCatching { context.contentResolver.unregisterContentObserver(motionObserver) }
        }
    }
    return isPowerSave to isReducedMotion
}

// =========================================================================
// Living Hive Screen (Header + Compact Bee Roster + Single-Canvas Hive + Detailed Inspector + Board)
// =========================================================================

@Composable
fun LivingHiveScreen(
    uiState: SwarmHiveUiState,
    pollenEvents: Flow<PollenPacketEvent>,
    demoStepIndex: Int,
    onSelectBee: (String?) -> Unit,
    onToggleViewMode: () -> Unit,
    onToggleFilterSelectedBee: () -> Unit,
    onClearFilter: () -> Unit,
    onFocusBeeFromBoard: (String) -> Unit,
    onStartDemo: () -> Unit,
    onAdvanceDemoStep: () -> Unit,
    onExitDemo: () -> Unit,
    modifier: Modifier = Modifier
) {
    val palette = LocalHivePalette.current

    // Empty State when no Swarm is currently running on the laptop
    if (uiState.hexes.isEmpty() && uiState.agents.isEmpty()) {
        Box(
            modifier = modifier
                .fillMaxSize()
                .padding(24.dp),
            contentAlignment = Alignment.Center
        ) {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    MiniBeeAvatar(role = BeeRole.QUEEN, modifier = Modifier.size(48.dp))
                    Text(
                        text = "Живой улей ждёт запуска роя",
                        style = MaterialTheme.typography.titleMedium
                    )
                    Text(
                        text = "Как только на ноутбуке запустится рой агентов (/swarm), здесь в реальном времени появятся пчёлки, наполнение медовых сот, перелёты пыльцы и печать APPROVED.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedButton(
                        onClick = onStartDemo,
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Посмотреть демо улья")
                    }
                }
            }
        }
        return
    }

    val visibleAgents = remember(uiState.agents) {
        uiState.agents.filter { it.state != BeeStatus.KILLED }
    }
    val selectedBee = remember(uiState.selectedBeeId, uiState.agents) {
        uiState.selectedBeeId?.let { id -> uiState.agents.firstOrNull { it.id == id } }
    }
    val selectedBeePosts = remember(uiState.messages, selectedBee?.id) {
        val beeId = selectedBee?.id ?: return@remember emptyList()
        uiState.messages.filter { it.from == beeId }.takeLast(4).reversed()
    }
    val filteredMessages = remember(uiState.messages, uiState.filterAgentId) {
        val fid = uiState.filterAgentId
        if (fid.isNullOrBlank()) uiState.messages
        else uiState.messages.filter { it.from == fid || fid in it.mentions }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        // 1. Unobstructed Top Swarm Summary Bar (strictly OUTSIDE Canvas per QA-L1)
        Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLow,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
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
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(
                                    if (uiState.isApproved || uiState.swarmStatus == "completed") {
                                        palette.successAccent
                                    } else {
                                        palette.warningAccent
                                    }
                                )
                        )
                        Text(
                            text = uiState.swarmTitle,
                            style = MaterialTheme.typography.titleSmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (uiState.stageBadge.isNotBlank()) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = (if (uiState.isApproved) palette.successAccent else palette.warningAccent)
                                .copy(alpha = 0.16f)
                        ) {
                            Text(
                                text = uiState.stageBadge,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (uiState.isApproved) palette.successAccent else palette.warningAccent,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        }
                    }
                }

                Text(
                    text = uiState.liveStatusBanner.ifBlank { "Нажмите на пчёлку в списке или в улье для подробностей" },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val pct = uiState.overallProgressPct
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .height(7.dp)
                            .clip(RoundedCornerShape(999.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainerHighest)
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxWidth(fraction = (pct / 100f).coerceIn(0f, 1f))
                                .height(7.dp)
                                .clip(RoundedCornerShape(999.dp))
                                .background(if (pct >= 100) palette.successAccent else palette.warningAccent)
                        )
                    }
                    Text(
                        text = "$pct%",
                        style = MaterialTheme.typography.labelMedium,
                        fontFamily = FontFamily.Monospace
                    )
                    Surface(
                        onClick = onToggleViewMode,
                        shape = RoundedCornerShape(8.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                    ) {
                        Text(
                            text = if (uiState.viewMode == HiveViewMode.FULL_HIVE) "Улей + Доска" else "Только Улей",
                            style = MaterialTheme.typography.labelSmall,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        // 1b. Always-Visible Compact Bee Roster ("Все пчёлы · N") — 1-tap direct selection for all users
        if (visibleAgents.isNotEmpty()) {
            Surface(
                color = MaterialTheme.colorScheme.surface,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 5.dp, bottom = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = "Все пчёлы · ${visibleAgents.size}",
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "Нажмите на пчёлку для отчётов",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(horizontal = 10.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        visibleAgents.forEach { agent ->
                            val hex = uiState.hexes.firstOrNull { it.id == agent.hexId }
                            val pct = ((hex?.progress ?: 0f) * 100f).roundToInt()
                            val selected = uiState.selectedBeeId == agent.id
                            val dotColor = when (agent.state) {
                                BeeStatus.WORKING -> palette.warningAccent
                                BeeStatus.DONE -> palette.successAccent
                                else -> MaterialTheme.colorScheme.onSurfaceVariant
                            }
                            Surface(
                                onClick = { onFocusBeeFromBoard(agent.id) },
                                shape = RoundedCornerShape(999.dp),
                                color = if (selected) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.surfaceContainerLow
                                },
                                border = BorderStroke(
                                    1.dp,
                                    if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant
                                ),
                                modifier = Modifier.semantics {
                                    contentDescription = "${agent.displayName} (@${agent.id}): ${statusRuLabel(agent.state)}, $pct%"
                                }
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                                ) {
                                    Text(
                                        text = roleEmoji(agent.role, agent.id),
                                        fontSize = 11.sp
                                    )
                                    Box(
                                        modifier = Modifier
                                            .size(6.dp)
                                            .clip(CircleShape)
                                            .background(if (selected) MaterialTheme.colorScheme.onPrimary else dotColor)
                                    )
                                    Text(
                                        text = "@${agent.id}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold,
                                        color = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                                        maxLines = 1
                                    )
                                    Text(
                                        text = "· ${statusRuLabel(agent.state)} · $pct%",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = if (selected) {
                                            MaterialTheme.colorScheme.onPrimary.copy(alpha = 0.88f)
                                        } else {
                                            MaterialTheme.colorScheme.onSurfaceVariant
                                        },
                                        maxLines = 1
                                    )
                                }
                            }
                        }
                    }
                }
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        }

        // 2 + 2b + 3. Responsive Viewport: guarantees Canvas, BeeInspectorCard, and Board all stay comfortable on compact phones
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
        ) {
            val isSplit = uiState.viewMode == HiveViewMode.SPLIT_HIVE_AND_BOARD
            val availH = maxHeight
            val splitCanvasHeight: Dp = if (selectedBee != null) {
                if (availH < 340.dp) {
                    (availH * 0.36f).coerceAtLeast(108.dp)
                } else {
                    (availH * 0.36f).coerceIn(134.dp, 192.dp)
                }
            } else {
                (availH * 0.48f).coerceIn(160.dp, 252.dp)
            }
            val inspectorMaxHeight: Dp = if (isSplit) {
                if (availH < 340.dp) {
                    (availH * 0.34f).coerceAtLeast(98.dp)
                } else {
                    (availH * 0.33f).coerceIn(112.dp, 188.dp)
                }
            } else {
                (availH * 0.44f).coerceIn(136.dp, 260.dp)
            }

            Column(modifier = Modifier.fillMaxSize()) {
                val canvasModifier = if (!isSplit) {
                    Modifier
                        .fillMaxWidth()
                        .weight(1f)
                } else {
                    Modifier
                        .fillMaxWidth()
                        .height(splitCanvasHeight)
                }

                Box(modifier = canvasModifier) {
                    LivingHiveCanvas(
                        uiState = uiState,
                        pollenEvents = pollenEvents,
                        palette = palette,
                        onSelectBee = onSelectBee,
                        modifier = Modifier.fillMaxSize()
                    )
                }

                // 2b. Detailed Bee Inspector Card (visible cleanly in BOTH FULL_HIVE and SPLIT_HIVE_AND_BOARD)
                if (selectedBee != null) {
                    val beeHex = uiState.hexes.firstOrNull { it.id == selectedBee.hexId }
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    BeeInspectorCard(
                        agent = selectedBee,
                        hexLabel = beeHex?.label ?: "Улей",
                        hexPct = ((beeHex?.progress ?: 0f) * 100f).roundToInt(),
                        recentPosts = selectedBeePosts,
                        isFiltered = uiState.filterAgentId == selectedBee.id,
                        isCompact = isSplit,
                        maxCardHeight = inspectorMaxHeight,
                        onToggleFilter = onToggleFilterSelectedBee,
                        onClose = { onSelectBee(null) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 5.dp)
                    )
                }

                // 3. Swarm Board Feed (visible in SPLIT_HIVE_AND_BOARD mode — guaranteed >= 30% height)
                if (isSplit) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    SwarmBoardFeed(
                        messages = filteredMessages,
                        agents = uiState.agents,
                        selectedBeeId = uiState.selectedBeeId,
                        filterAgentId = uiState.filterAgentId,
                        onClearFilter = onClearFilter,
                        onFocusBee = onFocusBeeFromBoard,
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                    )
                }
            }
        }

        // 4. Optional Demo Step Controls (ONLY visible when user opened offline Demo Preview)
        if (uiState.isDemo) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Surface(
                color = MaterialTheme.colorScheme.surface,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Button(
                        onClick = onAdvanceDemoStep,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = if (demoStepIndex >= 4) Icons.Rounded.Refresh else Icons.Rounded.PlayArrow,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (demoStepIndex >= 4) "Повторить цикл демо" else "Следующий шаг демо")
                    }
                    OutlinedButton(
                        onClick = onExitDemo,
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        Text("Закрыть демо")
                    }
                }
            }
        }
    }
}

// =========================================================================
// Single-Canvas LivingHiveCanvas (Zero Per-Frame Allocations / Draw-Phase Only)
// =========================================================================

private val SIDES = intArrayOf(-1, 1)
private val EYE_OFFSETS = floatArrayOf(-2.1f, 2.1f)

private class HiveStaticCache(
    val outerLatticePath: Path,
    val waxSealPath: Path,
    val ambientGlowBrush: Brush,
    val waxSealBrush: Brush,
    val waxSealGlowBrush: Brush,
    val queenHaloBrush: Brush,
    val qaScanConeBrush: Brush,
    val redTeamRadarBrush: Brush,
    val workerDoneGlowBrush: Brush,
    val validatorHaloBrush: Brush,
    val labelStyle: TextStyle,
    val pctStyle: TextStyle,
    val pctDoneStyle: TextStyle,
    val waxShadowStyle: TextStyle,
    val waxFrontStyle: TextStyle,
    val tagStyle: TextStyle,
    val hexPath: Path = Path(),
    val innerHexPath: Path = Path(),
    val meniscusPath: Path = Path(),
    val meniscusLinePath: Path = Path(),
    val wavePath: Path = Path(),
    val stingerPath: Path = Path(),
    val abdomenPath: Path = Path(),
    val antennaPath: Path = Path(),
    val crownPath: Path = Path(),
    val shieldPath: Path = Path(),
    val starPath: Path = Path(),
    val dropPath: Path = Path(),
    val checkPath: Path = Path(),
    val shimmerPath: Path = Path(),
    val textCache: HashMap<String, TextLayoutResult> = HashMap(48)
)

@Composable
fun LivingHiveCanvas(
    uiState: SwarmHiveUiState,
    pollenEvents: Flow<PollenPacketEvent>,
    palette: HiveThemePalette,
    onSelectBee: (String?) -> Unit,
    modifier: Modifier = Modifier
) {
    val engine = remember { HiveSimulationEngine() }
    val textMeasurer = rememberTextMeasurer()
    val lifecycleOwner = LocalLifecycleOwner.current
    val (isPowerSave, isReducedMotion) = rememberSystemMotionSettings()

    // Draw-phase-only invalidation counter — NEVER read during Composition!
    var drawTick by remember { mutableLongStateOf(0L) }
    val wakeChannel = remember { Channel<Unit>(capacity = Channel.CONFLATED) }

    // 1. Sync incoming Swarm state and force an immediate repaint even when paused/reduced-motion
    LaunchedEffect(uiState.agents, uiState.hexes, uiState.isApproved, uiState.isOnline, isReducedMotion) {
        engine.syncTargetState(uiState, snapImmediately = isReducedMotion)
        drawTick++
        if (!isReducedMotion) wakeChannel.trySend(Unit)
    }

    // Pulse bee ring when selection changes from Board tap or Inspector
    LaunchedEffect(uiState.selectedBeeId) {
        uiState.selectedBeeId?.let { id ->
            engine.pulseBee(id)
            drawTick++
            if (!isReducedMotion) wakeChannel.trySend(Unit)
        }
    }

    // 2. Collect one-shot curved @mention pollen packet flights
    LaunchedEffect(pollenEvents, isReducedMotion) {
        pollenEvents.collect { evt ->
            if (!isReducedMotion) {
                engine.spawnPollenPacket(evt.fromAgentId, evt.toAgentId, evt.isDoneCelebration)
                wakeChannel.trySend(Unit)
            }
        }
    }

    // 3. Lifecycle-aware, zero-IPC, self-suspending frame loop
    LaunchedEffect(lifecycleOwner, isPowerSave, isReducedMotion) {
        if (isReducedMotion) return@LaunchedEffect

        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (isActive) {
                val targetFps = engine.recommendedFps(isPowerSave = isPowerSave)
                if (targetFps == 0) {
                    wakeChannel.receive()
                    continue
                }

                var lastNanos = 0L
                var accumulatorSec = 0f
                while (isActive) {
                    val fps = engine.recommendedFps(isPowerSave = isPowerSave)
                    if (fps == 0) break

                    withFrameNanos { nowNanos ->
                        if (lastNanos == 0L) {
                            lastNanos = nowNanos
                            return@withFrameNanos
                        }
                        val rawDt = ((nowNanos - lastNanos) / 1_000_000_000f).coerceIn(0.001f, 0.05f)
                        lastNanos = nowNanos
                        accumulatorSec += rawDt
                        val frameBudget = 1f / fps
                        if (accumulatorSec >= frameBudget) {
                            val stepDt = accumulatorSec.coerceAtMost(0.05f)
                            accumulatorSec = 0f
                            engine.step(stepDt, powerSave = isPowerSave)
                            drawTick++
                        }
                    }
                }
            }
        }
    }

    val accessibilitySummary = remember(uiState.swarmTitle, uiState.overallProgressPct, uiState.activeWorkingCount, uiState.isApproved) {
        if (uiState.isApproved) {
            "Живой улей ${uiState.swarmTitle}, прогресс 100 процентов, одобрено валидатором"
        } else {
            "Живой улей ${uiState.swarmTitle}, прогресс ${uiState.overallProgressPct} процентов, активных пчёл ${uiState.activeWorkingCount}"
        }
    }

    Box(
        modifier = modifier
            .semantics { contentDescription = accessibilitySummary }
            .pointerInput(Unit) {
                detectTapGestures { tapPx ->
                    // Convert physical tap pixels -> engine dp coordinate space
                    val tapDp = Offset(tapPx.x / density, tapPx.y / density)
                    val hitBeeId = engine.hitTest(tapDp, minTouchRadiusPx = 28f)
                    if (hitBeeId != null) {
                        engine.pulseBee(hitBeeId)
                        drawTick++
                        wakeChannel.trySend(Unit)
                    }
                    onSelectBee(hitBeeId)
                }
            }
            .drawWithCache {
                @Suppress("UNUSED_VARIABLE")
                val hexCountKey = uiState.hexes.size
                val wDp = size.width / density
                val hDp = size.height / density
                engine.updateLayout(wDp, hDp)
                val cache = buildHiveStaticCache(engine, palette)

                onDrawBehind {
                    @Suppress("UNUSED_VARIABLE")
                    val invalidate = drawTick // Subscribes strictly the Draw phase
                    val drawDensity = this.density

                    // Geometry layers L0..L4 drawn in crisp dp-scaled vector space
                    withTransform({ scale(drawDensity, drawDensity, pivot = Offset.Zero) }) {
                        drawStaticBackdrop(engine, cache, palette)
                        drawHoneyHexGeometry(engine, cache, palette, uiState.selectedBeeId, isPowerSave)
                        if (engine.waxSealActive) {
                            drawWaxSealGeometry(engine, cache)
                        }
                        drawDispatchWavesPollenAndSparkles(engine, cache)
                        drawAllBeesGeometry(engine, cache, palette, uiState.selectedBeeId)
                    }

                    // Typography layer L5 drawn in native physical pixel space (razor sharp, zero double-scaling)
                    drawHexTypography(engine, cache, palette, textMeasurer, density)
                    if (engine.waxSealActive) {
                        drawWaxSealTypography(engine, cache, textMeasurer, density)
                    }
                    drawBeeHandleTags(engine, cache, palette, uiState.viewMode, uiState.selectedBeeId, textMeasurer, density)
                }
            }
    )
}

private fun buildHiveStaticCache(
    engine: HiveSimulationEngine,
    palette: HiveThemePalette
): HiveStaticCache {
    val hubHex = engine.hexes.firstOrNull { it.angleDegrees == null }
    val cx = hubHex?.x ?: engine.cx
    val cy = hubHex?.y ?: engine.cy
    val r = engine.hexRadius

    // L0: Decorative 12-hex outer honeycomb lattice
    val lattice = Path()
    val outerDist = r * 3.16f
    for (i in 0 until 12) {
        val deg = i * 30f + 15f
        val rad = deg * (PI.toFloat() / 180f)
        val lx = cx + cos(rad) * outerDist
        val ly = cy + sin(rad) * outerDist
        appendHexToPath(lattice, lx, ly, r * 0.88f)
    }

    // L2: Pre-computed 14-petal scalloped wax seal path centered at (0,0)
    val sealR = max(36f, r * 0.82f)
    val sealPath = Path()
    val petals = 14
    val steps = petals * 4
    for (i in 0..steps) {
        val a = (i.toFloat() / steps.toFloat()) * (2f * PI.toFloat())
        val rad = sealR * (0.94f + 0.08f * sin(a * petals))
        val px = cos(a) * rad
        val py = sin(a) * rad
        if (i == 0) sealPath.moveTo(px, py) else sealPath.lineTo(px, py)
    }
    sealPath.close()

    val glowRadius = max(r * 3.6f, 90f)
    val ambientGlow = Brush.radialGradient(
        colors = listOf(palette.hiveGlowInner, Color.Transparent),
        center = Offset(cx, cy),
        radius = glowRadius
    )

    val waxBrush = Brush.radialGradient(
        colorStops = arrayOf(
            0.0f to Color(0xFFFEF08A),
            0.45f to Color(0xFFF59E0B),
            0.85f to Color(0xFFB45309),
            1.0f to Color(0xFF78350F)
        ),
        center = Offset(-sealR * 0.25f, -sealR * 0.25f),
        radius = sealR * 1.12f
    )

    // Pre-build static bee role emblems (crown, kite shield, 4-point star)
    val crown = Path().apply {
        moveTo(-4.2f, 2.2f)
        lineTo(-4.6f, -2.5f)
        lineTo(-1.8f, -0.3f)
        lineTo(0f, -3.6f)
        lineTo(1.8f, -0.3f)
        lineTo(4.6f, -2.5f)
        lineTo(4.2f, 2.2f)
        close()
    }

    val shield = Path().apply {
        moveTo(3.2f, -2.8f)
        lineTo(3.2f, 2.8f)
        lineTo(0.2f, 3.3f)
        lineTo(-2.8f, 0f)
        lineTo(0.2f, -3.3f)
        close()
    }

    val star = Path().apply {
        for (i in 0 until 8) {
            val rad = if (i % 2 == 0) 3.5f else 1.4f
            val a = (i * PI.toFloat()) / 4f
            val px = cos(a) * rad
            val py = sin(a) * rad
            if (i == 0) moveTo(px, py) else lineTo(px, py)
        }
        close()
    }

    val waxGlowBrush = Brush.radialGradient(
        colors = listOf(Color(0x66B45309), Color.Transparent),
        center = Offset.Zero,
        radius = sealR * 1.45f
    )
    // Pre-cached origin-centered bee aura brushes (zero per-frame Brush allocation — QA-B7)
    val queenHaloBrush = Brush.radialGradient(
        colors = listOf(Color(0x5CFBBF24), Color.Transparent),
        center = Offset.Zero,
        radius = 30f
    )
    val qaScanConeBrush = Brush.radialGradient(
        colors = listOf(Color(0x5C14B8A6), Color.Transparent),
        center = Offset(8f, 0f),
        radius = 44f
    )
    val redTeamRadarBrush = Brush.radialGradient(
        colors = listOf(Color(0x57EF4444), Color.Transparent),
        center = Offset.Zero,
        radius = 34f
    )
    val workerDoneGlowBrush = Brush.radialGradient(
        colors = listOf(Color(0x6B10B981), Color.Transparent),
        center = Offset.Zero,
        radius = 24f
    )
    val validatorHaloBrush = Brush.radialGradient(
        colorStops = arrayOf(
            0f to Color(0x6B8B5CF6),
            0.6f to Color(0x38FBBF24),
            1f to Color.Transparent
        ),
        center = Offset.Zero,
        radius = 30f
    )

    val labelStyle = TextStyle(
        color = palette.labelText,
        fontSize = 10.5.sp,
        lineHeight = 12.sp,
        fontWeight = FontWeight.SemiBold,
        textAlign = TextAlign.Center
    )
    val pctStyle = TextStyle(
        color = palette.pctText,
        fontSize = 12.sp,
        fontWeight = FontWeight.Bold,
        fontFamily = FontFamily.Monospace
    )
    val pctDoneStyle = pctStyle.copy(color = palette.pctDoneText)
    val waxShadowStyle = TextStyle(
        color = Color(0xFF451A03),
        fontSize = 12.sp,
        fontWeight = FontWeight.ExtraBold,
        letterSpacing = 0.6.sp
    )
    val waxFrontStyle = waxShadowStyle.copy(color = Color(0xFFFFFBEB))
    val tagStyle = TextStyle(
        color = palette.tagPillText,
        fontSize = 12.sp,
        fontWeight = FontWeight.SemiBold
    )

    return HiveStaticCache(
        outerLatticePath = lattice,
        waxSealPath = sealPath,
        ambientGlowBrush = ambientGlow,
        waxSealBrush = waxBrush,
        waxSealGlowBrush = waxGlowBrush,
        queenHaloBrush = queenHaloBrush,
        qaScanConeBrush = qaScanConeBrush,
        redTeamRadarBrush = redTeamRadarBrush,
        workerDoneGlowBrush = workerDoneGlowBrush,
        validatorHaloBrush = validatorHaloBrush,
        labelStyle = labelStyle,
        pctStyle = pctStyle,
        pctDoneStyle = pctDoneStyle,
        waxShadowStyle = waxShadowStyle,
        waxFrontStyle = waxFrontStyle,
        tagStyle = tagStyle,
        crownPath = crown,
        shieldPath = shield,
        starPath = star
    )
}

private fun traceHex(path: Path, cx: Float, cy: Float, radius: Float) {
    path.reset()
    appendHexToPath(path, cx, cy, radius)
}

private fun appendHexToPath(path: Path, cx: Float, cy: Float, radius: Float) {
    for (i in 0 until 6) {
        val a = (60f * i - 30f) * (PI.toFloat() / 180f)
        val px = cx + cos(a) * radius
        val py = cy + sin(a) * radius
        if (i == 0) path.moveTo(px, py) else path.lineTo(px, py)
    }
    path.close()
}

private fun DrawScope.drawStaticBackdrop(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache,
    palette: HiveThemePalette
) {
    drawCircle(
        brush = cache.ambientGlowBrush,
        radius = max(engine.hexRadius * 3.6f, 90f),
        center = Offset(engine.cx, engine.cy)
    )
    drawPath(
        path = cache.outerLatticePath,
        color = palette.latticeStroke,
        style = Stroke(width = 1f)
    )
}

private fun DrawScope.drawHoneyHexGeometry(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache,
    palette: HiveThemePalette,
    selectedBeeId: String?,
    isPowerSave: Boolean
) {
    val r = engine.hexRadius
    val innerR = r - 2.4f
    val t = engine.timeSec

    for (hx in engine.hexes) {
        val x = hx.x
        val y = hx.y
        val isHub = hx.angleDegrees == null && hx.id == "hub"
        val isDone = hx.fill >= 0.985f && !isHub
        val primaryBee = engine.bees[hx.primaryBeeId]
        val accent = Color(HiveSimulationEngine.accentForRole(primaryBee?.role ?: BeeRole.WORKER))
        val isSelected = selectedBeeId != null && selectedBeeId == hx.primaryBeeId

        // Base hex background
        traceHex(cache.hexPath, x, y, r)
        drawPath(
            path = cache.hexPath,
            color = if (isHub) palette.hexHubFill else palette.hexCellFill
        )

        // Clipped liquid amber honey fill with 2-octave sine meniscus + rising bubbles
        if (hx.fill > 0.01f) {
            traceHex(cache.innerHexPath, x, y, innerR)
            clipPath(cache.innerHexPath) {
                val fillClamped = hx.fill.coerceIn(0f, 1f)
                val surfaceY = (y + innerR) - (innerR * 2f) * fillClamped
                val waveAmp = when {
                    isPowerSave -> 0f
                    fillClamped > 0.97f -> 0.8f
                    hx.status == BeeStatus.WORKING -> 2.4f
                    else -> 1.2f
                }

                cache.meniscusPath.reset()
                cache.meniscusLinePath.reset()
                cache.meniscusPath.moveTo(x - r, y + r + 4f)

                var firstWave = true
                var sx = -r
                while (sx <= r + 1f) {
                    val wy = if (waveAmp == 0f) {
                        surfaceY
                    } else {
                        surfaceY +
                            sin((x + sx) * 0.085f + t * 2.9f) * waveAmp +
                            cos((x + sx) * 0.05f - t * 2.1f) * (waveAmp * 0.45f)
                    }
                    cache.meniscusPath.lineTo(x + sx, wy)
                    if (firstWave) {
                        cache.meniscusLinePath.moveTo(x + sx, wy)
                        firstWave = false
                    } else {
                        cache.meniscusLinePath.lineTo(x + sx, wy)
                    }
                    sx += 4f
                }
                cache.meniscusPath.lineTo(x + r, y + r + 4f)
                cache.meniscusPath.close()

                val isValidatorWorking = primaryBee?.role == BeeRole.ROYAL_VALIDATOR && hx.status == BeeStatus.WORKING
                val honeyBrush = when {
                    isValidatorWorking -> Brush.verticalGradient(
                        colors = listOf(Color(0xE0C4B5FD), Color(0xC78B5CF6), Color(0xD1B45309)),
                        startY = surfaceY - 4f,
                        endY = y + innerR
                    )
                    isDone -> Brush.verticalGradient(
                        colors = listOf(palette.honeyDoneTop, palette.honeyDoneMid, palette.honeyDoneBottom),
                        startY = surfaceY - 4f,
                        endY = y + innerR
                    )
                    else -> Brush.verticalGradient(
                        colors = listOf(palette.honeyTop, palette.honeyMid, palette.honeyBottom),
                        startY = surfaceY - 4f,
                        endY = y + innerR
                    )
                }

                drawPath(path = cache.meniscusPath, brush = honeyBrush)
                drawPath(
                    path = cache.meniscusLinePath,
                    color = if (isDone) Color(0xD9A7F3D0) else Color(0xC7FEF9C3),
                    style = Stroke(width = 1.5f)
                )

                // 3 gentle rising honey bubbles (disabled in Power Saver)
                if (!isPowerSave) {
                    for (bi in 0 until 3) {
                        val phase = ((t * (0.28f + bi * 0.09f) + bi * 0.37f + x * 0.01f) % 1f + 1f) % 1f
                        val bx = x + sin(t * 1.4f + bi * 2.3f) * (r * 0.34f)
                        val span = max(4f, (y + innerR - surfaceY - 8f))
                        val by = (y + innerR - 4f) - phase * span
                        if (by > surfaceY + 4f) {
                            drawCircle(
                                color = Color(0x8CFEF9C3),
                                radius = 1.4f + (bi % 2) * 0.8f,
                                center = Offset(bx, by)
                            )
                        }
                    }
                }

                // Specular glass edge highlight
                drawLine(
                    color = Color(0x40FFFFFF),
                    start = Offset(x - r * 0.68f, y - r * 0.25f),
                    end = Offset(x - r * 0.12f, y - r * 0.76f),
                    strokeWidth = 2.1f,
                    cap = StrokeCap.Round
                )
            }
        }

        // State-glow hex border (alpha-stacked GPU strokes — zero BlurMaskFilter!)
        when {
            isSelected -> {
                drawPath(cache.hexPath, color = accent.copy(alpha = 0.28f), style = Stroke(width = 6.5f))
                drawPath(cache.hexPath, color = accent, style = Stroke(width = 2.6f))
            }
            isDone -> {
                drawPath(cache.hexPath, color = palette.successAccent.copy(alpha = 0.24f), style = Stroke(width = 5.2f))
                drawPath(cache.hexPath, color = palette.successAccent, style = Stroke(width = 2.1f))
            }
            hx.status == BeeStatus.WORKING -> {
                val pulse = 0.6f + 0.4f * sin(t * 4.2f)
                drawPath(cache.hexPath, color = accent.copy(alpha = 0.20f * pulse), style = Stroke(width = 5.0f))
                drawPath(cache.hexPath, color = accent, style = Stroke(width = 1.6f + pulse * 0.7f))
            }
            else -> {
                drawPath(cache.hexPath, color = palette.hexBorderIdle, style = Stroke(width = 1.3f))
            }
        }

        // Emerald honey-drop checkmark badge on DONE hexes
        if (isDone) {
            drawHoneyDropCheck(cache, x + r * 0.58f, y - r * 0.60f, 8.2f)
        }
    }
}

private fun DrawScope.drawHoneyDropCheck(cache: HiveStaticCache, cx: Float, cy: Float, r: Float) {
    cache.dropPath.reset()
    cache.dropPath.moveTo(cx, cy - r * 1.15f)
    cache.dropPath.cubicTo(
        cx + r * 0.95f, cy - r * 0.15f,
        cx + r * 0.95f, cy + r * 0.95f,
        cx, cy + r * 0.95f
    )
    cache.dropPath.cubicTo(
        cx - r * 0.95f, cy + r * 0.95f,
        cx - r * 0.95f, cy - r * 0.15f,
        cx, cy - r * 1.15f
    )
    cache.dropPath.close()

    drawPath(cache.dropPath, color = Color(0xFF10B981))
    drawPath(cache.dropPath, color = Color(0xFFECFDF5), style = Stroke(width = 1.1f))

    cache.checkPath.reset()
    cache.checkPath.moveTo(cx - r * 0.36f, cy + r * 0.12f)
    cache.checkPath.lineTo(cx - r * 0.06f, cy + r * 0.42f)
    cache.checkPath.lineTo(cx + r * 0.40f, cy - r * 0.16f)
    drawPath(
        path = cache.checkPath,
        color = Color.White,
        style = Stroke(width = 1.65f, cap = StrokeCap.Round, join = StrokeJoin.Round)
    )
}

private fun computeWaxSealScale(p: Float): Float = if (p < 0.55f) {
    val u = p / 0.55f
    1.55f - 0.62f * (u * u)
} else {
    val u = (p - 0.55f) / 0.45f
    0.93f + 0.07f * sin(u * (PI.toFloat() * 0.5f))
}

private fun DrawScope.drawWaxSealGeometry(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache
) {
    val hub = engine.hexes.firstOrNull { it.angleDegrees == null } ?: return
    val scale = computeWaxSealScale(engine.waxSealProgress)
    val sealR = max(36f, engine.hexRadius * 0.82f)

    withTransform({
        translate(hub.x, hub.y)
        scale(scale, scale, pivot = Offset.Zero)
    }) {
        // Warm glow halo behind scalloped seal (pre-cached Brush)
        drawCircle(
            brush = cache.waxSealGlowBrush,
            radius = sealR * 1.45f,
            center = Offset.Zero
        )

        drawPath(path = cache.waxSealPath, brush = cache.waxSealBrush)
        drawCircle(
            color = Color(0xD9FEF9C3),
            radius = sealR * 0.80f,
            center = Offset.Zero,
            style = Stroke(width = 1.5f)
        )

        // Periodic diagonal sheen across inner coin
        val shimmer = (((engine.timeSec - engine.waxSealStampedAt) * 0.7f) % 3.2f + 3.2f) % 3.2f
        if (shimmer < 1f) {
            cache.shimmerPath.reset()
            cache.shimmerPath.addOval(Rect(-sealR * 0.86f, -sealR * 0.86f, sealR * 0.86f, sealR * 0.86f))
            clipPath(cache.shimmerPath) {
                val gx = -sealR * 1.3f + shimmer * sealR * 2.6f
                cache.wavePath.reset()
                cache.wavePath.moveTo(gx - 8f, -sealR)
                cache.wavePath.lineTo(gx + 6f, -sealR)
                cache.wavePath.lineTo(gx - 4f, sealR)
                cache.wavePath.lineTo(gx - 18f, sealR)
                cache.wavePath.close()
                drawPath(cache.wavePath, color = Color(0x52FFFFFF))
            }
        }

        // Engraved horizontal ribbon banner sized >= 1.95 * r
        val ribW = max(sealR * 1.95f, 84f)
        val ribH = 20f
        drawRoundRect(
            color = Color(0xFF92400E),
            topLeft = Offset(-ribW * 0.5f, -ribH * 0.5f),
            size = Size(ribW, ribH),
            cornerRadius = CornerRadius(6f, 6f)
        )
        drawRoundRect(
            color = Color(0xFFFEF08A),
            topLeft = Offset(-ribW * 0.5f, -ribH * 0.5f),
            size = Size(ribW, ribH),
            cornerRadius = CornerRadius(6f, 6f),
            style = Stroke(width = 1.3f)
        )
    }
}

private fun DrawScope.drawDispatchWavesPollenAndSparkles(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache
) {
    // Hexagonal dispatch waves from Queen
    for (w in engine.dispatchWaves) {
        if (!w.active || w.alpha <= 0.01f) continue
        traceHex(cache.wavePath, w.x, w.y, w.radius)
        drawPath(
            path = cache.wavePath,
            color = Color(w.colorArgb).copy(alpha = w.alpha.coerceIn(0f, 1f)),
            style = Stroke(width = 2.0f)
        )
    }

    // Sparkle bursts & trails
    for (s in engine.sparkles) {
        if (!s.active) continue
        val alpha = (1f - s.life / s.maxLife).coerceIn(0f, 1f)
        if (alpha <= 0.02f) continue
        drawCircle(
            color = Color(s.colorArgb).copy(alpha = alpha),
            radius = s.size * alpha,
            center = Offset(s.x, s.y)
        )
    }

    // Curved quadratic Bezier @mention pollen packets
    for (p in engine.packets) {
        if (!p.active) continue
        val baseColor = Color(p.colorArgb)
        if (p.trailCount > 1) {
            for (i in 1 until p.trailCount) {
                val frac = i.toFloat() / p.trailCount.toFloat()
                drawLine(
                    color = baseColor.copy(alpha = frac * 0.72f),
                    start = Offset(p.trailX[i - 1], p.trailY[i - 1]),
                    end = Offset(p.trailX[i], p.trailY[i]),
                    strokeWidth = 1.2f + frac * 3.0f,
                    cap = StrokeCap.Round
                )
            }
        }
        // Glowing pollen orb
        drawCircle(
            color = baseColor.copy(alpha = 0.28f),
            radius = 9.5f,
            center = Offset(p.x, p.y)
        )
        drawCircle(
            color = baseColor,
            radius = 4.5f,
            center = Offset(p.x, p.y)
        )
        drawCircle(
            color = Color(0xFFFFFBEB),
            radius = 2.0f,
            center = Offset(p.x - 1f, p.y - 1f)
        )
    }
}

private fun roleDrawLayer(role: BeeRole): Int = when (role) {
    BeeRole.WORKER -> 0
    BeeRole.MONITOR_SCOUT -> 1
    BeeRole.QA_SCOUT -> 2
    BeeRole.RED_TEAM_GUARD -> 3
    BeeRole.QUEEN -> 4
    BeeRole.ROYAL_VALIDATOR -> 5
}

private fun DrawScope.drawAllBeesGeometry(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache,
    palette: HiveThemePalette,
    selectedBeeId: String?
) {
    // Zero-allocation deterministic z-order: workers/monitor/qa/guard -> queen -> validator on top
    for (layer in 0..5) {
        for (b in engine.bees.values) {
            if (b.alpha <= 0.02f || roleDrawLayer(b.role) != layer) continue
            drawSingleBee(engine, cache, palette, b, isSelected = selectedBeeId == b.id)
        }
    }
}

private fun DrawScope.drawBeeWingPair(
    status: BeeStatus,
    wingTint: Color,
    wingStroke: Color,
    baseWingAlpha: Float,
    alpha: Float,
    phaseVal: Float,
    alphaMul: Float
) {
    for (side in SIDES) {
        val spreadRad = if (status == BeeStatus.WAITING || status == BeeStatus.STOPPED) {
            side * (0.48f + phaseVal * 0.06f)
        } else {
            side * (0.92f + phaseVal * 0.36f)
        }
        val spreadDeg = spreadRad * (180f / PI.toFloat())
        withTransform({
            translate(1f, side * 3.5f)
            rotate(spreadDeg, pivot = Offset.Zero)
        }) {
            // Primary forewing
            withTransform({
                translate(-2.5f, side * 7.2f)
                rotate(side * -14f, pivot = Offset.Zero)
            }) {
                drawOval(
                    color = wingTint.copy(alpha = baseWingAlpha * alphaMul),
                    topLeft = Offset(-5.2f, -8.6f),
                    size = Size(10.4f, 17.2f)
                )
                drawOval(
                    color = wingStroke.copy(alpha = wingStroke.alpha * alpha * alphaMul),
                    topLeft = Offset(-5.2f, -8.6f),
                    size = Size(10.4f, 17.2f),
                    style = Stroke(width = 0.85f)
                )
            }
            // Wing vein
            drawLine(
                color = Color.White.copy(alpha = 0.45f * alpha * alphaMul),
                start = Offset(-1f, side * 2f),
                end = Offset(-3.5f, side * 11f),
                strokeWidth = 0.7f
            )
            // Hindwing
            drawOval(
                color = wingTint.copy(alpha = baseWingAlpha * 0.75f * alphaMul),
                topLeft = Offset(-5.5f - 3.2f, side * 4.5f - 5.2f),
                size = Size(6.4f, 10.4f)
            )
        }
    }
}

private fun DrawScope.drawSingleBee(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache,
    palette: HiveThemePalette,
    b: HiveSimulationEngine.BeeBody,
    isSelected: Boolean
) {
    val t = engine.timeSec
    val accent = Color(HiveSimulationEngine.accentForRole(b.role))
    val alpha = b.alpha.coerceIn(0f, 1f)
    val roleScale = when (b.role) {
        BeeRole.QUEEN -> 1.20f
        BeeRole.ROYAL_VALIDATOR -> 1.08f
        BeeRole.MONITOR_SCOUT -> 0.94f
        else -> 1.0f
    }

    // Under-bee selection ring & pulse
    if (isSelected || b.pulse > 0.05f) {
        val ringR = (if (b.role == BeeRole.QUEEN) 23f else 19f) + b.pulse * 12f
        val ringAlpha = (if (isSelected) 0.85f else b.pulse * 0.8f) * alpha
        drawCircle(
            color = accent.copy(alpha = ringAlpha),
            radius = ringR,
            center = Offset(b.x, b.y),
            style = Stroke(width = if (isSelected) 2.2f else 1.8f)
        )
    }

    // Role ambient auras / QA scan beam / Red Team radar sector (pre-cached Brushes — zero per-frame alloc)
    when (b.role) {
        BeeRole.QUEEN -> {
            withTransform({ translate(b.x, b.y) }) {
                drawCircle(
                    brush = cache.queenHaloBrush,
                    radius = 30f,
                    center = Offset.Zero,
                    alpha = alpha
                )
            }
        }
        BeeRole.QA_SCOUT -> if (b.status == BeeStatus.WORKING) {
            val deg = (b.angleRad + sin(t * 4.6f) * 0.32f) * (180f / PI.toFloat())
            withTransform({
                translate(b.x, b.y)
                rotate(deg, pivot = Offset.Zero)
            }) {
                drawArc(
                    brush = cache.qaScanConeBrush,
                    startAngle = -20f,
                    sweepAngle = 40f,
                    useCenter = true,
                    topLeft = Offset(8f - 44f, -44f),
                    size = Size(88f, 88f),
                    alpha = alpha
                )
            }
        }
        BeeRole.RED_TEAM_GUARD -> if (b.status == BeeStatus.WORKING) {
            val sweepDeg = (t * 3.8f) * (180f / PI.toFloat())
            withTransform({
                translate(b.x, b.y)
                rotate(sweepDeg, pivot = Offset.Zero)
            }) {
                drawArc(
                    brush = cache.redTeamRadarBrush,
                    startAngle = -26f,
                    sweepAngle = 52f,
                    useCenter = true,
                    topLeft = Offset(-34f, -34f),
                    size = Size(68f, 68f),
                    alpha = alpha
                )
                drawArc(
                    color = Color(0x8CEF4444).copy(alpha = 0.55f * alpha),
                    startAngle = -26f,
                    sweepAngle = 52f,
                    useCenter = false,
                    topLeft = Offset(-30f, -30f),
                    size = Size(60f, 60f),
                    style = Stroke(width = 1.3f)
                )
            }
        }
        BeeRole.WORKER -> if (b.status == BeeStatus.DONE) {
            withTransform({ translate(b.x, b.y) }) {
                drawCircle(
                    brush = cache.workerDoneGlowBrush,
                    radius = 24f,
                    center = Offset.Zero,
                    alpha = alpha
                )
            }
        }
        BeeRole.ROYAL_VALIDATOR -> if (b.status == BeeStatus.WORKING || b.swoop != HiveSimulationEngine.ValidatorSwoop.NONE) {
            withTransform({ translate(b.x, b.y) }) {
                drawCircle(
                    brush = cache.validatorHaloBrush,
                    radius = 30f,
                    center = Offset.Zero,
                    alpha = alpha
                )
            }
        }
        BeeRole.MONITOR_SCOUT -> Unit
    }

    // 3D altitude hover shadow
    val shadowScale = max(0.62f, 1f - b.z * 0.025f)
    val shadowRx = 11f * roleScale * shadowScale
    val shadowRy = 5.2f * roleScale * shadowScale
    drawOval(
        color = palette.beeShadow.copy(alpha = palette.beeShadow.alpha * alpha),
        topLeft = Offset(b.x - shadowRx, b.y + b.z * 0.95f + 5f - shadowRy),
        size = Size(shadowRx * 2f, shadowRy * 2f)
    )

    // Bee body transform
    val angleDeg = b.angleRad * (180f / PI.toFloat())
    withTransform({
        translate(b.x, b.y)
        rotate(angleDeg, pivot = Offset.Zero)
        scale(roleScale, roleScale, pivot = Offset.Zero)
    }) {
        val isGuard = b.role == BeeRole.RED_TEAM_GUARD
        val isQueen = b.role == BeeRole.QUEEN
        val isValidator = b.role == BeeRole.ROYAL_VALIDATOR
        val isQa = b.role == BeeRole.QA_SCOUT
        val isMonitor = b.role == BeeRole.MONITOR_SCOUT

        val wingTint = when (b.role) {
            BeeRole.ROYAL_VALIDATOR -> Color(0xFFE9D5FF)
            BeeRole.QA_SCOUT -> Color(0xFFCCFBF1)
            BeeRole.RED_TEAM_GUARD -> Color(0xFFFEE2E2)
            BeeRole.MONITOR_SCOUT -> Color(0xFFFEF3C7)
            else -> Color(0xFFE0F2FE)
        }
        val wingStroke = when (b.role) {
            BeeRole.ROYAL_VALIDATOR -> Color(0xB8C084FC)
            BeeRole.QA_SCOUT -> Color(0xB32DD4BF)
            else -> Color(0xBFFFFFFF)
        }
        val baseWingAlpha = (if (b.status == BeeStatus.WORKING) 0.56f else 0.68f) * alpha

        val flutter = sin(b.wingPhase)
        if (b.status == BeeStatus.WORKING) {
            drawBeeWingPair(b.status, wingTint, wingStroke, baseWingAlpha, alpha, sin(b.wingPhase - 0.85f), 0.45f)
        }
        drawBeeWingPair(b.status, wingTint, wingStroke, baseWingAlpha, alpha, flutter, 1.0f)

        // Stinger
        cache.stingerPath.reset()
        if (isGuard) {
            cache.stingerPath.moveTo(-11f, -2.2f)
            cache.stingerPath.lineTo(-16.5f, 0f)
            cache.stingerPath.lineTo(-11f, 2.2f)
        } else {
            cache.stingerPath.moveTo(-10f, -1.8f)
            cache.stingerPath.lineTo(-13.8f, 0f)
            cache.stingerPath.lineTo(-10f, 1.8f)
        }
        cache.stingerPath.close()
        drawPath(cache.stingerPath, color = (if (isGuard) Color(0xFF7F1D1D) else Color(0xFF1E1B18)).copy(alpha = alpha))

        // Striped 3D abdomen
        val abdRx = if (isGuard) 9.5f else 8.8f
        val abdRy = if (isGuard) 5.6f else 6.7f
        cache.abdomenPath.reset()
        cache.abdomenPath.addOval(Rect(-3.8f - abdRx, -abdRy, -3.8f + abdRx, abdRy))

        val baseAbdColor = when (b.role) {
            BeeRole.QUEEN -> Color(0xFFFBBF24)
            BeeRole.RED_TEAM_GUARD -> Color(0xFFDC2626)
            BeeRole.ROYAL_VALIDATOR -> Color(0xFF8B5CF6)
            BeeRole.QA_SCOUT -> Color(0xFF14B8A6)
            BeeRole.MONITOR_SCOUT -> Color(0xFFD97706)
            BeeRole.WORKER -> Color(0xFFF59E0B)
        }.copy(alpha = alpha)

        val darkBand = when (b.role) {
            BeeRole.QUEEN -> Color(0xFF291A0D)
            BeeRole.RED_TEAM_GUARD -> Color(0xFF1F1722)
            BeeRole.ROYAL_VALIDATOR -> Color(0xFF1E1B4B)
            BeeRole.QA_SCOUT -> Color(0xFF0F292E)
            BeeRole.MONITOR_SCOUT -> Color(0xFF334155)
            BeeRole.WORKER -> Color(0xFF1E293B)
        }.copy(alpha = alpha)

        val centerStripe = when (b.role) {
            BeeRole.QUEEN -> Color(0xFFFEF08A)
            BeeRole.RED_TEAM_GUARD -> Color(0xFFF59E0B)
            BeeRole.ROYAL_VALIDATOR -> Color(0xFFFDE68A)
            BeeRole.QA_SCOUT -> Color(0xFFFBBF24)
            BeeRole.MONITOR_SCOUT -> Color(0xFF38BDF8)
            BeeRole.WORKER -> Color(0xFF22D3EE)
        }.copy(alpha = alpha)

        clipPath(cache.abdomenPath) {
            drawRect(color = baseAbdColor, topLeft = Offset(-15f, -10f), size = Size(22f, 20f))
            drawRect(color = darkBand, topLeft = Offset(-10.4f, -9f), size = Size(2.6f, 18f))
            drawRect(color = darkBand, topLeft = Offset(-4.0f, -9f), size = Size(2.6f, 18f))
            drawRect(color = centerStripe, topLeft = Offset(-7.2f, -9f), size = Size(2.5f, 18f))
            // Specular highlight
            drawOval(
                color = Color.White.copy(alpha = 0.28f * alpha),
                topLeft = Offset(-3.8f - 6.2f, -3.2f - 1.9f),
                size = Size(12.4f, 3.8f)
            )
        }
        drawPath(cache.abdomenPath, color = Color(0x8C0F172A).copy(alpha = 0.55f * alpha), style = Stroke(width = 1.1f))

        // Thorax
        val thoraxColor = when {
            isGuard -> Color(0xFF271A24)
            isValidator -> Color(0xFF312E81)
            isMonitor -> Color(0xFF334155)
            else -> Color(0xFF291D14)
        }.copy(alpha = alpha)
        drawCircle(color = thoraxColor, radius = 5.1f, center = Offset(4.2f, 0f))
        drawCircle(color = accent.copy(alpha = alpha), radius = 5.1f, center = Offset(4.2f, 0f), style = Stroke(width = 1.05f))

        // Head
        val headColor = when {
            isQueen -> Color(0xFFF59E0B)
            isValidator -> Color(0xFF6D28D9)
            isGuard -> Color(0xFF991B1B)
            else -> Color(0xFF3B281B)
        }.copy(alpha = alpha)
        drawCircle(color = headColor, radius = 4.1f, center = Offset(9.4f, 0f))

        // Glossy eyes
        for (ey in EYE_OFFSETS) {
            drawCircle(color = Color(0xFF0B0F19).copy(alpha = alpha), radius = 1.55f, center = Offset(11.1f, ey))
            drawCircle(color = Color.White.copy(alpha = alpha), radius = 0.58f, center = Offset(11.6f, ey - 0.45f))
        }

        // Wiggling antennae with glowing role-accent tips
        val antWag = sin(t * 6.5f + b.orbitPhase) * 0.9f
        val antStroke = (if (isQueen) Color(0xFFFDE68A) else Color(0xFFCBD5E1)).copy(alpha = alpha)
        for (side in SIDES) {
            cache.antennaPath.reset()
            cache.antennaPath.moveTo(12.2f, side * 1.6f)
            cache.antennaPath.quadraticTo(
                15.6f, side * (3.6f + antWag * 0.4f),
                17.0f, side * (4.4f + antWag)
            )
            drawPath(
                path = cache.antennaPath,
                color = antStroke,
                style = Stroke(width = 1.15f, cap = StrokeCap.Round)
            )
            drawCircle(
                color = accent.copy(alpha = alpha),
                radius = 1.2f,
                center = Offset(17.2f, side * (4.5f + antWag))
            )
        }

        // Role Emblem (Queen crown, Guard kite shield, QA magnifying glass, Monitor beacon, Validator royal star)
        when (b.role) {
            BeeRole.QUEEN -> {
                withTransform({
                    translate(8.4f, -0.2f)
                    rotate(-90f, pivot = Offset.Zero)
                }) {
                    drawPath(cache.crownPath, color = Color(0xFFFDE047).copy(alpha = alpha))
                    drawPath(cache.crownPath, color = Color(0xFFB45309).copy(alpha = alpha), style = Stroke(width = 0.85f))
                    drawCircle(color = Color(0xFFEF4444).copy(alpha = alpha), radius = 0.95f, center = Offset(0f, 0.4f))
                }
            }
            BeeRole.RED_TEAM_GUARD -> {
                withTransform({ translate(3.8f, 0f) }) {
                    drawPath(cache.shieldPath, color = Color(0xFFEF4444).copy(alpha = alpha))
                    drawPath(cache.shieldPath, color = Color(0xFFFDE047).copy(alpha = alpha), style = Stroke(width = 1.05f))
                }
            }
            BeeRole.QA_SCOUT -> {
                withTransform({ translate(12.2f, 5.2f) }) {
                    drawLine(
                        color = Color(0xFFF59E0B).copy(alpha = alpha),
                        start = Offset(-2.5f, -1.8f),
                        end = Offset(0.5f, 0.4f),
                        strokeWidth = 1.5f,
                        cap = StrokeCap.Round
                    )
                    drawCircle(color = Color(0xB899F6E4).copy(alpha = 0.72f * alpha), radius = 3.2f, center = Offset(3.0f, 1.8f))
                    drawCircle(
                        color = Color(0xFF0D9488).copy(alpha = alpha),
                        radius = 3.2f,
                        center = Offset(3.0f, 1.8f),
                        style = Stroke(width = 1.25f)
                    )
                    drawLine(
                        color = Color.White.copy(alpha = alpha),
                        start = Offset(1.8f, 0.5f),
                        end = Offset(3.6f, 0.1f),
                        strokeWidth = 1.0f,
                        cap = StrokeCap.Round
                    )
                }
            }
            BeeRole.MONITOR_SCOUT -> {
                drawCircle(color = Color(0xFF38BDF8).copy(alpha = alpha), radius = 2.4f, center = Offset(4.2f, 0f))
                drawCircle(
                    color = Color(0xFFFEF08A).copy(alpha = alpha),
                    radius = 2.4f,
                    center = Offset(4.2f, 0f),
                    style = Stroke(width = 1.0f)
                )
            }
            BeeRole.ROYAL_VALIDATOR -> {
                withTransform({ translate(4.2f, 0f) }) {
                    drawPath(cache.starPath, color = Color(0xFFFDE047).copy(alpha = alpha))
                }
            }
            BeeRole.WORKER -> Unit
        }
    }
}

// =========================================================================
// Crisp Native-Pixel Typography Layer (L5 — TextMeasurer Cached, >= 12sp)
// =========================================================================

private fun measureCached(
    cache: HiveStaticCache,
    measurer: TextMeasurer,
    key: String,
    text: String,
    style: TextStyle,
    maxWidthPx: Int = Int.MAX_VALUE,
    maxLines: Int = 1,
    softWrap: Boolean = false
): TextLayoutResult {
    if (cache.textCache.size > 256) cache.textCache.clear()
    return cache.textCache.getOrPut(key) {
        measurer.measure(
            text = text,
            style = style,
            maxLines = maxLines,
            softWrap = softWrap,
            overflow = TextOverflow.Ellipsis,
            constraints = Constraints(maxWidth = max(16, maxWidthPx))
        )
    }
}

private fun DrawScope.drawHexTypography(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache,
    palette: HiveThemePalette,
    measurer: TextMeasurer,
    density: Float
) {
    val rPx = engine.hexRadius * density
    // Pointy-top hex inner wall width is 1.732 * rPx; keep pill <= 1.34 * rPx so zero text ever crosses hex borders!
    val maxLabelTextWidthPx = max(34, (rPx * 1.16f).roundToInt())

    for (hx in engine.hexes) {
        val isHub = hx.angleDegrees == null && hx.id == "hub"
        if (isHub && engine.waxSealActive) continue

        val xPx = hx.x * density
        val yPx = hx.y * density
        val isDone = hx.fill >= 0.985f && !isHub
        val pctInt = (hx.fill * 100f).roundToInt().coerceIn(0, 100)
        val pctText = "$pctInt%"

        val lblLayout = measureCached(
            cache = cache,
            measurer = measurer,
            key = "lbl2_${hx.label}_${maxLabelTextWidthPx}_${palette.isLight}",
            text = hx.label,
            style = cache.labelStyle,
            maxWidthPx = maxLabelTextWidthPx,
            maxLines = 2,
            softWrap = true
        )
        val pctLayout = measureCached(cache, measurer, "pct_${pctText}_${isDone}_${palette.isLight}", pctText, if (isDone) cache.pctDoneStyle else cache.pctStyle)

        val labelCenterY = yPx + rPx * 0.14f
        val pctCenterY = yPx + rPx * 0.62f

        val pillPadH = 5f * density
        val pillW = min(rPx * 1.34f, max(lblLayout.size.width + pillPadH * 2f, 38f * density))
        val pillH = lblLayout.size.height + 4f * density

        drawRoundRect(
            color = palette.labelPillBg,
            topLeft = Offset(xPx - pillW * 0.5f, labelCenterY - pillH * 0.5f),
            size = Size(pillW, pillH),
            cornerRadius = CornerRadius(6f * density, 6f * density)
        )
        drawText(
            textLayoutResult = lblLayout,
            topLeft = Offset(
                xPx - lblLayout.size.width * 0.5f,
                labelCenterY - lblLayout.size.height * 0.5f
            )
        )
        drawText(
            textLayoutResult = pctLayout,
            topLeft = Offset(
                xPx - pctLayout.size.width * 0.5f,
                pctCenterY - pctLayout.size.height * 0.5f
            )
        )
    }
}

private fun DrawScope.drawWaxSealTypography(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache,
    measurer: TextMeasurer,
    density: Float
) {
    val hub = engine.hexes.firstOrNull { it.angleDegrees == null } ?: return
    val hubPx = Offset(hub.x * density, hub.y * density)
    val sealScale = computeWaxSealScale(engine.waxSealProgress)

    val shadowLayout = measureCached(cache, measurer, "wax_approved_shadow", "APPROVED", cache.waxShadowStyle)
    val frontLayout = measureCached(cache, measurer, "wax_approved_front", "APPROVED", cache.waxFrontStyle)

    withTransform({
        scale(sealScale, sealScale, pivot = hubPx)
    }) {
        val baseX = hubPx.x - frontLayout.size.width * 0.5f
        val baseY = hubPx.y - frontLayout.size.height * 0.5f
        drawText(shadowLayout, topLeft = Offset(baseX + 0.7f * density, baseY + 1.0f * density))
        drawText(frontLayout, topLeft = Offset(baseX, baseY))
    }
}

private fun DrawScope.drawBeeHandleTags(
    engine: HiveSimulationEngine,
    cache: HiveStaticCache,
    palette: HiveThemePalette,
    viewMode: HiveViewMode,
    selectedBeeId: String?,
    measurer: TextMeasurer,
    density: Float
) {
    for (b in engine.bees.values) {
        if (b.alpha <= 0.05f) continue
        if (viewMode != HiveViewMode.FULL_HIVE && selectedBeeId != b.id) continue

        val roleScale = when (b.role) {
            BeeRole.QUEEN -> 1.20f
            BeeRole.ROYAL_VALIDATOR -> 1.08f
            else -> 1.0f
        }
        val tag = "@${b.id}"
        val layout = measureCached(cache, measurer, "tag_${tag}_${palette.isLight}", tag, cache.tagStyle)
        val pillW = layout.size.width + 12f * density
        val pillH = layout.size.height + 4f * density
        val margin = 6f * density
        val tx = (b.x * density).coerceIn(pillW * 0.5f + margin, max(pillW * 0.5f + margin, size.width - pillW * 0.5f - margin))
        val ty = max(pillH * 0.5f + 4f * density, (b.y - 23f * roleScale) * density)
        val accent = Color(HiveSimulationEngine.accentForRole(b.role))

        drawRoundRect(
            color = palette.tagPillBg,
            topLeft = Offset(tx - pillW * 0.5f, ty - pillH * 0.5f),
            size = Size(pillW, pillH),
            cornerRadius = CornerRadius(9f * density, 9f * density)
        )
        drawRoundRect(
            color = accent,
            topLeft = Offset(tx - pillW * 0.5f, ty - pillH * 0.5f),
            size = Size(pillW, pillH),
            cornerRadius = CornerRadius(9f * density, 9f * density),
            style = Stroke(width = 1.2f * density)
        )
        drawText(
            textLayoutResult = layout,
            topLeft = Offset(tx - layout.size.width * 0.5f, ty - layout.size.height * 0.5f)
        )
    }
}

// =========================================================================
// Detailed Bee Inspector Card (FULL_HIVE & SPLIT_HIVE_AND_BOARD) & Mini Vector Bee Portrait
// =========================================================================

@Composable
private fun BeeInspectorCard(
    agent: BeeAgentUi,
    hexLabel: String,
    hexPct: Int,
    recentPosts: List<BoardMessageUi>,
    isFiltered: Boolean,
    isCompact: Boolean,
    maxCardHeight: Dp,
    onToggleFilter: () -> Unit,
    onClose: () -> Unit,
    modifier: Modifier = Modifier
) {
    val palette = LocalHivePalette.current
    val bodyScrollState = rememberScrollState()
    LaunchedEffect(agent.id) {
        bodyScrollState.scrollTo(0)
    }

    val statusColor = when (agent.state) {
        BeeStatus.WORKING -> palette.warningAccent
        BeeStatus.DONE -> palette.successAccent
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        shadowElevation = 3.dp,
        modifier = modifier
            .fillMaxWidth()
            .heightIn(max = maxCardHeight)
    ) {
        Column(
            modifier = Modifier.padding(
                horizontal = if (isCompact) 10.dp else 11.dp,
                vertical = if (isCompact) 7.dp else 9.dp
            ),
            verticalArrangement = Arrangement.spacedBy(if (isCompact) 5.dp else 7.dp)
        ) {
            // Header: Avatar + Role/Handle + Model + Status + Filter + Close
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.size(if (isCompact) 30.dp else 34.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            MiniBeeAvatar(
                                role = agent.role,
                                modifier = Modifier.size(if (isCompact) 22.dp else 26.dp)
                            )
                        }
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = "${agent.displayName} (@${agent.id})",
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f, fill = false)
                            )
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = statusColor.copy(alpha = 0.16f)
                            ) {
                                Text(
                                    text = "${statusRuLabel(agent.state)} · $hexPct%",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = statusColor,
                                    maxLines = 1,
                                    softWrap = false,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp)
                                )
                            }
                        }
                        Text(
                            text = "${roleRuLabel(agent.role, agent.roleLabel)} · ${agent.modelLabel.ifBlank { "Агент" }} · «$hexLabel»",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Surface(
                        onClick = onToggleFilter,
                        shape = RoundedCornerShape(8.dp),
                        color = if (isFiltered) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.primary
                    ) {
                        Text(
                            text = if (isFiltered) "Снять" else "Фильтр",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isFiltered) MaterialTheme.colorScheme.onSecondary else MaterialTheme.colorScheme.onPrimary,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                    IconButton(
                        onClick = onClose,
                        modifier = Modifier.size(28.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Close,
                            contentDescription = "Закрыть инспектор",
                            modifier = Modifier.size(16.dp)
                        )
                    }
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            // Scrollable detail body: Task + Live Step + Recent Board Report History (up to 4 items)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(bodyScrollState),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 7.dp),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(
                            text = "Порученная задача и текущий шаг",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (agent.assignedTask.isNotBlank()) {
                            Text(
                                text = agent.assignedTask,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        val liveStep = agent.liveMicroAction.trim()
                        if (liveStep.isNotBlank() && !liveStep.equals(agent.assignedTask.trim(), ignoreCase = true)) {
                            Text(
                                text = "Сейчас: $liveStep",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.primary
                            )
                        } else if (agent.assignedTask.isBlank()) {
                            Text(
                                text = "На связи с ульем",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 7.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text(
                            text = "История отчётов (${recentPosts.size})",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (recentPosts.isEmpty()) {
                            Text(
                                text = "Пока нет сообщений на доске от @${agent.id}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            recentPosts.forEach { post ->
                                Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
                                    Text(
                                        text = "#${post.seq} · ${post.time.ifBlank { "доска" }}",
                                        style = MaterialTheme.typography.labelSmall,
                                        fontFamily = FontFamily.Monospace,
                                        color = MaterialTheme.colorScheme.primary
                                    )
                                    Text(
                                        text = post.preview,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        maxLines = 3,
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
}

private fun roleEmoji(role: BeeRole, agentId: String = ""): String = when (role) {
    BeeRole.QUEEN -> "👑"
    BeeRole.WORKER -> if (agentId.contains("crawler", ignoreCase = true)) "🔎" else "🛠"
    BeeRole.QA_SCOUT -> "🧪"
    BeeRole.RED_TEAM_GUARD -> "🛡"
    BeeRole.ROYAL_VALIDATOR -> "⭐"
    BeeRole.MONITOR_SCOUT -> "📡"
}

private fun roleRuLabel(role: BeeRole, rawRoleLabel: String): String = when (role) {
    BeeRole.QUEEN -> "Координатор"
    BeeRole.QA_SCOUT -> "Инженер QA"
    BeeRole.RED_TEAM_GUARD -> "Red Team"
    BeeRole.ROYAL_VALIDATOR -> "Валидатор"
    BeeRole.MONITOR_SCOUT -> "Монитор"
    BeeRole.WORKER -> rawRoleLabel.ifBlank { "Воркер" }
}

@Composable
fun MiniBeeAvatar(
    role: BeeRole,
    modifier: Modifier = Modifier
) {
    val bodyColor = when (role) {
        BeeRole.QUEEN -> Color(0xFFFBBF24)
        BeeRole.WORKER -> Color(0xFFF59E0B)
        BeeRole.QA_SCOUT -> Color(0xFF14B8A6)
        BeeRole.RED_TEAM_GUARD -> Color(0xFFDC2626)
        BeeRole.ROYAL_VALIDATOR -> Color(0xFF8B5CF6)
        BeeRole.MONITOR_SCOUT -> Color(0xFFD97706)
    }
    val stripeColor = when (role) {
        BeeRole.WORKER -> Color(0xFF22D3EE)
        BeeRole.ROYAL_VALIDATOR -> Color(0xFFFDE68A)
        BeeRole.RED_TEAM_GUARD -> Color(0xFFF59E0B)
        BeeRole.MONITOR_SCOUT -> Color(0xFF38BDF8)
        else -> Color(0xFFFEF08A)
    }

    Canvas(modifier = modifier) {
        val cx = size.width * 0.5f
        val cy = size.height * 0.54f
        val u = min(size.width, size.height) * 0.34f

        // Wings
        drawOval(
            color = Color(0xA6E0F2FE),
            topLeft = Offset(cx - u * 1.15f, cy - u * 1.15f),
            size = Size(u * 1.1f, u * 0.72f)
        )
        drawOval(
            color = Color(0xA6E0F2FE),
            topLeft = Offset(cx + u * 0.05f, cy - u * 1.15f),
            size = Size(u * 1.1f, u * 0.72f)
        )
        // Body
        drawOval(
            color = bodyColor,
            topLeft = Offset(cx - u * 0.95f, cy - u * 0.65f),
            size = Size(u * 1.9f, u * 1.3f)
        )
        // Center energy stripe
        drawRect(
            color = stripeColor,
            topLeft = Offset(cx - u * 0.2f, cy - u * 0.62f),
            size = Size(u * 0.4f, u * 1.24f)
        )
        // Crown dot for Queen / star accent for Validator
        if (role == BeeRole.QUEEN || role == BeeRole.ROYAL_VALIDATOR) {
            drawCircle(
                color = Color(0xFFFDE047),
                radius = u * 0.28f,
                center = Offset(cx, cy - u * 0.95f)
            )
        }
    }
}

// =========================================================================
// Swarm Board Feed (Доска роя)
// =========================================================================

@Composable
private fun SwarmBoardFeed(
    messages: List<BoardMessageUi>,
    agents: List<BeeAgentUi>,
    selectedBeeId: String?,
    filterAgentId: String?,
    onClearFilter: () -> Unit,
    onFocusBee: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val listState = rememberLazyListState()
    val agentById = remember(agents) { agents.associateBy { it.id } }

    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.size - 1)
        }
    }

    Column(modifier = modifier) {
        Surface(
            color = MaterialTheme.colorScheme.surface,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "Доска роя",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (!filterAgentId.isNullOrBlank()) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = MaterialTheme.colorScheme.primaryContainer
                        ) {
                            Text(
                                text = "@$filterAgentId",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        }
                    }
                }
                if (!filterAgentId.isNullOrBlank()) {
                    TextButton(
                        onClick = onClearFilter,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                    ) {
                        Text("Показать всех", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

        LazyColumn(
            state = listState,
            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxSize()
        ) {
            if (messages.isEmpty()) {
                item(key = "board_empty") {
                    Text(
                        text = "Сообщений на доске пока нет.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            } else {
                items(items = messages, key = { it.seq }) { post ->
                    val agent = agentById[post.from]
                    val accent = Color(HiveSimulationEngine.accentForRole(agent?.role ?: BeeRole.WORKER))
                    val isSel = selectedBeeId == post.from

                    Surface(
                        onClick = { onFocusBee(post.from) },
                        shape = RoundedCornerShape(14.dp),
                        color = if (isSel) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.25f)
                        else MaterialTheme.colorScheme.surface,
                        border = BorderStroke(
                            1.dp,
                            if (isSel) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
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
                                            .size(9.dp)
                                            .clip(CircleShape)
                                            .background(accent)
                                    )
                                    Text(
                                        text = "@${post.from}",
                                        style = MaterialTheme.typography.labelMedium,
                                        fontWeight = FontWeight.Bold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    if (!agent?.modelLabel.isNullOrBlank()) {
                                        Text(
                                            text = "· ${agent!!.modelLabel}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                                Text(
                                    text = "#${post.seq} · ${post.time}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }

                            val primaryColor = MaterialTheme.colorScheme.primary
                            val formattedPreview = remember(post.preview, primaryColor) {
                                highlightMentions(post.preview, primaryColor)
                            }
                            Text(
                                text = formattedPreview,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun highlightMentions(raw: String, mentionColor: Color) = buildAnnotatedString {
    val regex = Regex("@[a-zA-Z0-9_-]{1,24}")
    var cursor = 0
    for (match in regex.findAll(raw)) {
        if (match.range.first > cursor) {
            append(raw.substring(cursor, match.range.first))
        }
        withStyle(SpanStyle(color = mentionColor, fontWeight = FontWeight.SemiBold)) {
            append(match.value)
        }
        cursor = match.range.last + 1
    }
    if (cursor < raw.length) {
        append(raw.substring(cursor))
    }
}

private fun statusRuLabel(status: BeeStatus): String = when (status) {
    BeeStatus.WORKING -> "Работает"
    BeeStatus.DONE -> "Готово"
    BeeStatus.STOPPED -> "Остановлен"
    BeeStatus.KILLED -> "Завершён"
    BeeStatus.WAITING -> "Ждёт"
}
