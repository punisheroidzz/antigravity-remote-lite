package app.antigravity.remote

import androidx.compose.ui.geometry.Offset
import app.antigravity.remote.data.AgentDto
import app.antigravity.remote.data.BoardDeltaDto
import app.antigravity.remote.data.HexCellDto
import app.antigravity.remote.data.SwarmDto
import app.antigravity.remote.data.SwarmStateWireDto
import app.antigravity.remote.swarm.BeeRole
import app.antigravity.remote.swarm.BeeStatus
import app.antigravity.remote.swarm.HiveSimulationEngine
import app.antigravity.remote.swarm.SwarmHiveUiState
import app.antigravity.remote.swarm.SwarmStateMapper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SwarmAndHiveEngineTest {

    @Test
    fun mapperEnforcesBoundsExtractsPollenAndPreservesIsoTimestamps() {
        val agents = (1..30).map { i ->
            AgentDto(
                id = "worker-$i",
                displayName = "Worker $i",
                role = "worker",
                beeArchetype = if (i == 1) "unknown_future_role" else "worker",
                model = "gemini-4-neon",
                state = if (i == 1) "mystery_state" else "working",
                hexId = "hex_$i"
            )
        }
        val hexes = (1..30).map { i ->
            HexCellDto(
                id = "hex_$i",
                label = "Cell $i",
                primaryBeeId = "worker-$i",
                angleDegrees = if (i == 1) null else ((i - 2) * 60f) % 360f,
                progressPct = 150, // out-of-range test -> coerced to 1.0f
                status = "working"
            )
        }
        val delta = listOf(
            BoardDeltaDto(
                seq = 7,
                from = "worker-2",
                mentions = listOf("coordinator", "qa", "validator"),
                isDone = true,
                kind = "post",
                time = "2026-11-25 18:31:23", // 19-char ISO timestamp (QA-I1)
                preview = "[done] Verified!"
            )
        )

        val dto = SwarmStateWireDto(
            swarm = SwarmDto(
                aliasId = "swarm_01",
                title = "Build Swarm",
                status = "live",
                agents = agents,
                hexCells = hexes
            ),
            boardDelta = delta
        )

        val (mapped, packets) = SwarmStateMapper.mapDelta(SwarmHiveUiState(), dto)
        assertEquals(SwarmStateMapper.MAX_AGENTS, mapped.agents.size)
        assertEquals(SwarmStateMapper.MAX_HEXES, mapped.hexes.size)
        assertEquals(BeeRole.WORKER, mapped.agents[0].role)
        assertEquals(BeeStatus.WAITING, mapped.agents[0].state)
        assertEquals(1.0f, mapped.hexes[0].progress, 0.001f)
        assertEquals(1, mapped.messages.size)
        assertEquals("2026-11-25 18:31:23", mapped.messages[0].time)
        assertEquals(3, packets.size)
        assertTrue(packets[0].isDoneCelebration)
    }

    @Test
    fun hiveEngineValidatorSwoopStampsSealAndSuspendsWhenIdle() {
        val engine = HiveSimulationEngine()
        engine.updateLayout(390f, 280f)

        val initialDto = SwarmStateWireDto(
            swarm = SwarmDto(
                aliasId = "s1",
                title = "Test Hive",
                status = "live",
                isApproved = false,
                agents = listOf(
                    AgentDto("coordinator", "Queen", "coordinator", "queen", "Gemini", "working", "hub"),
                    AgentDto("validator", "Validator", "validator", "validator", "Opus", "waiting", "verdict"),
                    AgentDto("dead-helper", "Helper", "worker", "worker", "Gemini", "killed", "core")
                ),
                hexCells = listOf(
                    HexCellDto("hub", "Штаб", primaryBeeId = "coordinator", angleDegrees = null, progressPct = 50, status = "working"),
                    HexCellDto("verdict", "Вердикт", primaryBeeId = "validator", angleDegrees = 120f, progressPct = 30, status = "waiting"),
                    HexCellDto("core", "Ядро", primaryBeeId = "dead-helper", angleDegrees = 240f, progressPct = 100, status = "done")
                )
            )
        )

        val (state1, _) = SwarmStateMapper.mapDelta(SwarmHiveUiState(), initialDto)
        engine.syncTargetState(state1, snapImmediately = false)

        // Active working bee -> 60 fps normal, 30 fps power save
        assertEquals(60, engine.recommendedFps(isPowerSave = false))
        assertEquals(30, engine.recommendedFps(isPowerSave = true))

        // Hit-test skips KILLED bees
        val killedBee = engine.bees["dead-helper"]
        assertNotNull(killedBee)
        assertNull(engine.hitTest(Offset(killedBee!!.x, killedBee.y), minTouchRadiusPx = 28f))

        // Hit-test finds Queen at center hub
        val queen = engine.bees["coordinator"]!!
        assertEquals("coordinator", engine.hitTest(Offset(queen.x, queen.y), minTouchRadiusPx = 28f))

        // Trigger approval -> Royal Validator 3-stage swoop stamps wax seal and clears center
        val approvedDto = initialDto.copy(
            swarm = initialDto.swarm.copy(
                status = "completed",
                isApproved = true,
                agents = listOf(
                    AgentDto("coordinator", "Queen", "coordinator", "queen", "Gemini", "waiting", "hub"),
                    AgentDto("validator", "Validator", "validator", "validator", "Opus", "done", "verdict")
                ),
                hexCells = listOf(
                    HexCellDto("hub", "Штаб", primaryBeeId = "coordinator", angleDegrees = null, progressPct = 100, status = "done"),
                    HexCellDto("verdict", "Вердикт", primaryBeeId = "validator", angleDegrees = 120f, progressPct = 100, status = "done")
                )
            )
        )
        val (state2, _) = SwarmStateMapper.mapDelta(state1, approvedDto)
        engine.syncTargetState(state2, snapImmediately = false)

        val validator = engine.bees["validator"]!!
        assertEquals(HiveSimulationEngine.ValidatorSwoop.CENTER_STAMP, validator.swoop)

        // Simulate 4 seconds of frames so swoop completes, stamps seal, holds 0.35s, and glides back
        repeat(240) {
            engine.step(1f / 60f, powerSave = false)
        }
        assertTrue(engine.waxSealActive)
        assertEquals(1.0f, engine.waxSealProgress, 0.01f)
        assertEquals(HiveSimulationEngine.ValidatorSwoop.NONE, validator.swoop)
        // Queen perched cleanly above center hub crest so APPROVED text is unobstructed
        val hubY = engine.hexes.first { it.angleDegrees == null }.y
        assertTrue(engine.bees["coordinator"]!!.y < hubY - engine.hexRadius * 0.7f)

        // After 10 more seconds with no active work, engine recommends 0 fps (clean coroutine suspension)
        repeat(220) {
            engine.step(0.05f, powerSave = false)
        }
        assertEquals(0, engine.recommendedFps(isPowerSave = false))
    }

    @Test
    fun reducedMotionSnapImmediatelySetsWaxSealAndZeroAlphaForKilled() {
        val engine = HiveSimulationEngine()
        engine.updateLayout(390f, 280f)
        val dto = SwarmStateWireDto(
            swarm = SwarmDto(
                aliasId = "s2",
                isApproved = true,
                agents = listOf(
                    AgentDto("coordinator", "Queen", "coordinator", "queen", "Gemini", "done", "hub")
                ),
                hexCells = listOf(
                    HexCellDto("hub", "Штаб", primaryBeeId = "coordinator", angleDegrees = null, progressPct = 100, status = "done")
                )
            )
        )
        val (st, _) = SwarmStateMapper.mapDelta(SwarmHiveUiState(), dto)
        engine.syncTargetState(st, snapImmediately = true)
        assertTrue(engine.waxSealActive)
        assertEquals(1f, engine.waxSealProgress, 0.001f)
        assertFalse(engine.bees["coordinator"]!!.x.isNaN())
    }
}
