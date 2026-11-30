package app.antigravity.remote.swarm

import androidx.compose.ui.geometry.Offset
import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.sin
import kotlin.random.Random

/**
 * Zero-allocation mutable kinematics engine for LivingHiveCanvas.
 * Mutates fixed-size ring buffers in-place so the 60fps DrawScope loop produces zero GC pressure.
 */
class HiveSimulationEngine {

    class HexBody(
        val id: String,
        var label: String,
        var primaryBeeId: String,
        var angleDegrees: Float?,
        var x: Float = 0f,
        var y: Float = 0f,
        var fill: Float = 0f,
        var targetFill: Float = 0f,
        var status: BeeStatus = BeeStatus.WAITING
    )

    enum class ValidatorSwoop { NONE, CENTER_STAMP, STAMP_HOLD }

    class BeeBody(
        val id: String,
        var role: BeeRole,
        var hexId: String,
        var status: BeeStatus,
        var x: Float = 0f,
        var y: Float = 0f,
        var vx: Float = 0f,
        var vy: Float = 0f,
        var angleRad: Float = -0.35f,
        var z: Float = 6f,
        var wingPhase: Float = 0f,
        var orbitPhase: Float = 0f,
        var pulse: Float = 0f,
        var alpha: Float = 1f,
        var trailTimer: Float = 0f,
        var swoop: ValidatorSwoop = ValidatorSwoop.NONE,
        var swoopT: Float = 0f,
        var holdTimer: Float = 0f
    )

    class PollenPacket {
        var active: Boolean = false
        var fromId: String = ""
        var toId: String = ""
        var sx: Float = 0f
        var sy: Float = 0f
        var cpx: Float = 0f
        var cpy: Float = 0f
        var x: Float = 0f
        var y: Float = 0f
        var u: Float = 0f
        var duration: Float = 0.85f
        var colorArgb: Long = 0xFFFBBF24L
        var trailCount: Int = 0
        val trailX = FloatArray(TRAIL_CAPACITY)
        val trailY = FloatArray(TRAIL_CAPACITY)
    }

    class Sparkle {
        var active: Boolean = false
        var x: Float = 0f
        var y: Float = 0f
        var vx: Float = 0f
        var vy: Float = 0f
        var life: Float = 0f
        var maxLife: Float = 0.5f
        var size: Float = 2f
        var colorArgb: Long = 0xFFFDE047L
    }

    class DispatchWave {
        var active: Boolean = false
        var x: Float = 0f
        var y: Float = 0f
        var radius: Float = 0f
        var maxRadius: Float = 120f
        var alpha: Float = 0f
        var colorArgb: Long = 0xFFF59E0BL
    }

    var width: Float = 0f
        private set
    var height: Float = 0f
        private set
    var cx: Float = 0f
        private set
    var cy: Float = 0f
        private set
    var hexRadius: Float = 44f
        private set
    var timeSec: Float = 0f
        private set

    var waxSealActive: Boolean = false
        private set
    var waxSealProgress: Float = 0f
        private set
    var waxSealStampedAt: Float = 0f
        private set

    var isOnline: Boolean = true
        private set

    val hexes: MutableList<HexBody> = mutableListOf()
    val bees: LinkedHashMap<String, BeeBody> = linkedMapOf()

    // Fixed-size zero-allocation pools
    val packets: Array<PollenPacket> = Array(MAX_PACKETS) { PollenPacket() }
    val sparkles: Array<Sparkle> = Array(MAX_SPARKLES) { Sparkle() }
    val dispatchWaves: Array<DispatchWave> = Array(MAX_WAVES) { DispatchWave() }

    private var packetCursor = 0
    private var sparkleCursor = 0
    private var waveCursor = 0
    private var ambientCooldown = 1.6f
    private var settledIdleTimer = 0f
    private var wasApproved = false

    fun updateLayout(w: Float, h: Float) {
        if (w < 10f || h < 10f) return
        val firstLayout = width < 10f
        width = w
        height = h
        cx = w * 0.5f
        cy = h * 0.5f

        val outerCount = hexes.count { it.angleDegrees != null }
        val ringScale = if (outerCount > 6) 9.4f else 6.9f
        val hScale = if (outerCount > 6) 8.4f else 5.9f
        hexRadius = min(w / ringScale, h / hScale).coerceIn(24f, 64f)
        positionHexes()

        if (firstLayout) {
            snapBeesToAnchors()
        }
    }

    private fun positionHexes() {
        if (hexes.isEmpty()) return
        val r = hexRadius
        val ring1Dist = r * 1.84f
        val ring2Dist = r * 3.35f
        var extraIndex = 0

        hexes.forEach { hx ->
            val deg = hx.angleDegrees
            if (deg == null) {
                hx.x = 0f
                hx.y = 0f
            } else if (extraIndex < 6) {
                val rad = deg * (PI.toFloat() / 180f)
                hx.x = cos(rad) * ring1Dist
                hx.y = sin(rad) * ring1Dist
                extraIndex++
            } else {
                // Automatic 2-ring honeycomb spiral for large swarms (7..24 cells)
                val ring2Angle = ((extraIndex - 6) * 30f) * (PI.toFloat() / 180f)
                hx.x = cos(ring2Angle) * ring2Dist
                hx.y = sin(ring2Angle) * ring2Dist
                extraIndex++
            }
        }

        // Center the active honeycomb cluster inside the canvas viewport (fixes off-center 2..5 hex layouts)
        var minX = Float.POSITIVE_INFINITY
        var maxX = Float.NEGATIVE_INFINITY
        var minY = Float.POSITIVE_INFINITY
        var maxY = Float.NEGATIVE_INFINITY
        hexes.forEach { hx ->
            if (hx.x < minX) minX = hx.x
            if (hx.x > maxX) maxX = hx.x
            if (hx.y < minY) minY = hx.y
            if (hx.y > maxY) maxY = hx.y
        }
        val shiftX = cx - (minX + maxX) * 0.5f
        val shiftY = cy - (minY + maxY) * 0.5f
        hexes.forEach { hx ->
            hx.x += shiftX
            hx.y += shiftY
        }
    }

    fun syncTargetState(uiState: SwarmHiveUiState, snapImmediately: Boolean) {
        isOnline = uiState.isOnline
        settledIdleTimer = 0f

        // Sync hexes
        val existingHexMap = hexes.associateBy { it.id }
        hexes.clear()
        uiState.hexes.forEach { h ->
            val prev = existingHexMap[h.id]
            val body = if (prev != null) {
                prev.label = h.label
                prev.primaryBeeId = h.primaryBeeId
                prev.angleDegrees = h.angleDegrees
                prev.targetFill = h.progress
                prev.status = h.status
                if (snapImmediately) prev.fill = h.progress
                prev
            } else {
                HexBody(
                    id = h.id,
                    label = h.label,
                    primaryBeeId = h.primaryBeeId,
                    angleDegrees = h.angleDegrees,
                    fill = if (snapImmediately) h.progress else h.progress * 0.85f,
                    targetFill = h.progress,
                    status = h.status
                )
            }
            hexes.add(body)
        }
        if (width >= 10f) positionHexes()

        // Sync bees
        val activeIds = HashSet<String>()
        uiState.agents.forEachIndexed { idx, a ->
            activeIds.add(a.id)
            val prev = bees[a.id]
            if (prev != null) {
                val becameDone = prev.status != BeeStatus.DONE && a.state == BeeStatus.DONE
                prev.role = a.role
                prev.hexId = a.hexId
                prev.status = a.state
                if (becameDone && !snapImmediately) {
                    val hx = findHex(a.hexId)
                    if (hx != null) spawnHexBurst(hx.x, hx.y, accentForRole(a.role), 12)
                }
            } else {
                val anchor = findHex(a.hexId)
                bees[a.id] = BeeBody(
                    id = a.id,
                    role = a.role,
                    hexId = a.hexId,
                    status = a.state,
                    x = anchor?.x ?: cx,
                    y = (anchor?.y ?: cy) - hexRadius * 0.2f,
                    wingPhase = idx * 1.3f,
                    orbitPhase = idx * 1.15f,
                    alpha = if (a.state == BeeStatus.KILLED) 0f else 1f
                )
            }
        }
        val iter = bees.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            if (entry.key !in activeIds) iter.remove()
        }

        // Trigger Royal Validator swoop on false -> true approval transition
        if (uiState.isApproved && !wasApproved) {
            if (snapImmediately) {
                waxSealActive = true
                waxSealProgress = 1f
                waxSealStampedAt = timeSec
            } else {
                val validator = bees.values.firstOrNull { it.role == BeeRole.ROYAL_VALIDATOR }
                if (validator != null) {
                    validator.swoop = ValidatorSwoop.CENTER_STAMP
                    validator.swoopT = 0f
                    validator.holdTimer = 0f
                } else {
                    waxSealActive = true
                    waxSealProgress = 0f
                    waxSealStampedAt = timeSec
                }
            }
        } else if (!uiState.isApproved) {
            waxSealActive = false
            waxSealProgress = 0f
            bees.values.forEach {
                it.swoop = ValidatorSwoop.NONE
                it.swoopT = 0f
            }
        }
        wasApproved = uiState.isApproved

        if (snapImmediately) {
            snapBeesToAnchors()
        }
    }

    private fun snapBeesToAnchors() {
        val r = hexRadius
        bees.values.forEach { b ->
            val hx = findHex(b.hexId)
            val ax = hx?.x ?: cx
            val ay = hx?.y ?: cy
            b.x = ax
            b.y = if (b.role == BeeRole.QUEEN && waxSealActive) ay - r * 0.96f else ay - r * 0.24f
            b.angleRad = -0.35f
            b.alpha = if (b.status == BeeStatus.KILLED) 0f else if (b.status == BeeStatus.STOPPED) 0.45f else 1f
        }
    }

    fun spawnPollenPacket(fromId: String, toId: String, isDoneCelebration: Boolean = false) {
        val from = bees[fromId] ?: return
        val to = bees[toId] ?: bees.values.firstOrNull { it.role == BeeRole.QUEEN } ?: return
        settledIdleTimer = 0f

        val p = packets[packetCursor]
        packetCursor = (packetCursor + 1) % MAX_PACKETS
        p.active = true
        p.fromId = from.id
        p.toId = to.id
        p.sx = from.x
        p.sy = from.y
        val dx = to.x - from.x
        val dy = to.y - from.y
        val dist = max(1f, hypot(dx, dy))
        val bend = (dist * 0.30f).coerceIn(18f, 46f) * if (Random.nextBoolean()) 1f else -1f
        p.cpx = (from.x + to.x) * 0.5f - (dy / dist) * bend
        p.cpy = (from.y + to.y) * 0.5f + (dx / dist) * bend
        p.x = from.x
        p.y = from.y
        p.u = 0f
        p.duration = 0.85f
        p.colorArgb = accentForRole(from.role)
        p.trailCount = 0

        if (from.role == BeeRole.QUEEN) {
            spawnDispatchWave(0xFFF59E0BL)
        }
        if (isDoneCelebration) {
            spawnHexBurst(from.x, from.y, 0xFF10B981L, 10)
        }
    }

    fun pulseBee(beeId: String) {
        val b = bees[beeId] ?: return
        b.pulse = 1f
        settledIdleTimer = 0f
    }

    fun spawnDispatchWave(colorArgb: Long) {
        val hub = hexes.firstOrNull { it.angleDegrees == null }
        val w = dispatchWaves[waveCursor]
        waveCursor = (waveCursor + 1) % MAX_WAVES
        w.active = true
        w.x = hub?.x ?: cx
        w.y = hub?.y ?: cy
        w.radius = hexRadius * 0.45f
        w.maxRadius = hexRadius * 3.1f
        w.alpha = 0.82f
        w.colorArgb = colorArgb
    }

    private fun spawnSparkle(x: Float, y: Float, colorArgb: Long, speedScale: Float = 1f) {
        val s = sparkles[sparkleCursor]
        sparkleCursor = (sparkleCursor + 1) % MAX_SPARKLES
        val ang = Random.nextFloat() * (2f * PI.toFloat())
        val spd = (12f + Random.nextFloat() * 26f) * speedScale
        s.active = true
        s.x = x
        s.y = y
        s.vx = cos(ang) * spd
        s.vy = sin(ang) * spd - 6f
        s.life = 0f
        s.maxLife = 0.45f + Random.nextFloat() * 0.4f
        s.size = 1.6f + Random.nextFloat() * 2.0f
        s.colorArgb = colorArgb
    }

    private fun spawnHexBurst(x: Float, y: Float, primaryColor: Long, count: Int) {
        for (i in 0 until count) {
            val c = if (i % 2 == 0) primaryColor else 0xFFFDE047L
            spawnSparkle(x, y, c, 2.0f)
        }
    }

    fun recommendedFps(isPowerSave: Boolean): Int {
        if (bees.isEmpty() && hexes.isEmpty()) return 0

        val hasActiveMotion =
            bees.values.any {
                it.status == BeeStatus.WORKING ||
                    it.swoop != ValidatorSwoop.NONE ||
                    it.pulse > 0.02f ||
                    (it.status == BeeStatus.KILLED && it.alpha > 0.02f)
            } ||
                hexes.any { kotlin.math.abs(it.targetFill - it.fill) > 0.005f } ||
                packets.any { it.active } ||
                dispatchWaves.any { it.active } ||
                (waxSealActive && waxSealProgress < 0.999f)

        if (hasActiveMotion) {
            settledIdleTimer = 0f
            return if (isPowerSave) 30 else 60
        }

        // Gentle breathing for 8s after settling, then suspend cleanly (0 fps) until next WS event!
        return if (settledIdleTimer < 8f) {
            if (isPowerSave) 15 else 20
        } else {
            0
        }
    }

    fun step(dt: Float, powerSave: Boolean) {
        timeSec += dt
        val speedMul = if (isOnline) 1.0f else 0.35f
        val r = hexRadius

        var anyBusy = false

        hexes.forEach { hx ->
            val diff = hx.targetFill - hx.fill
            if (kotlin.math.abs(diff) > 0.002f) {
                hx.fill += diff * min(1f, dt * 3.5f)
                anyBusy = true
            } else {
                hx.fill = hx.targetFill
            }
        }

        if (waxSealActive && waxSealProgress < 1f) {
            waxSealProgress = min(1f, waxSealProgress + dt * 2.6f)
            anyBusy = true
        }

        val queen = bees.values.firstOrNull { it.role == BeeRole.QUEEN }
        if (queen != null && queen.status == BeeStatus.WORKING && isOnline && !powerSave) {
            ambientCooldown -= dt
            if (ambientCooldown <= 0f) {
                ambientCooldown = 3.6f + Random.nextFloat() * 1.4f
                spawnDispatchWave(0xFFF59E0BL)
            }
        }

        bees.values.forEach { b ->
            if (b.status == BeeStatus.KILLED) {
                b.alpha = max(0f, b.alpha - dt * 2.5f)
                if (b.alpha > 0f) anyBusy = true
                return@forEach
            }
            b.alpha = if (b.status == BeeStatus.STOPPED) 0.45f else min(1f, b.alpha + dt * 3f)
            b.pulse = max(0f, b.pulse - dt * 2.2f)
            if (b.pulse > 0f) anyBusy = true

            val wingRate = when (b.status) {
                BeeStatus.WORKING -> 38f
                BeeStatus.DONE -> 11f
                BeeStatus.STOPPED -> 0f
                else -> 4.5f
            }
            b.wingPhase += dt * wingRate * speedMul
            b.orbitPhase += dt * (if (b.status == BeeStatus.WORKING) 1.75f else 0.75f) * speedMul

            val anchor = findHex(b.hexId)
            val ax = anchor?.x ?: cx
            val ay = anchor?.y ?: cy
            var tx = ax
            var ty = ay
            var targetZ = 5f

            when {
                b.role == BeeRole.QUEEN -> {
                    if (waxSealActive) {
                        // Perch cleanly above the upper hub rim so APPROVED banner stays 100% legible
                        tx = ax + cos(timeSec * 1.1f) * (r * 0.14f)
                        ty = ay - r * 0.96f + sin(timeSec * 2.0f) * 2.2f
                        targetZ = 8f + sin(timeSec * 2.1f) * 1.0f
                    } else {
                        val amp = if (b.status == BeeStatus.WORKING) r * 0.22f else r * 0.10f
                        tx = ax + cos(timeSec * 1.25f) * amp
                        ty = ay - r * 0.22f + sin(timeSec * 2.1f) * (amp * 0.6f)
                        targetZ = if (b.status == BeeStatus.WORKING) 11f + sin(timeSec * 3.1f) * 1.6f else 7f
                    }
                }
                b.role == BeeRole.RED_TEAM_GUARD && b.status == BeeStatus.WORKING -> {
                    val rx = min(r * 2.50f, width * 0.42f)
                    val ry = min(r * 2.26f, height * 0.40f)
                    val pAng = b.orbitPhase * 0.62f + 0.85f
                    tx = cx + cos(pAng) * rx
                    ty = cy + sin(pAng) * ry
                    targetZ = 12f + sin(timeSec * 4.5f) * 1.5f
                    anyBusy = true
                }
                b.role == BeeRole.QA_SCOUT && b.status == BeeStatus.WORKING -> {
                    val peerHex = hexes.firstOrNull { it.angleDegrees != null && it.id != b.hexId }
                    val px = peerHex?.x ?: ax
                    val py = peerHex?.y ?: ay
                    val blend = (sin(timeSec * 0.85f) + 1f) * 0.24f
                    tx = ax * (1f - blend) + px * blend + cos(timeSec * 2.2f) * (r * 0.34f)
                    ty = ay * (1f - blend) + py * blend + sin(timeSec * 2.8f) * (r * 0.26f)
                    targetZ = 10f + sin(timeSec * 3.5f) * 1.5f
                    anyBusy = true
                }
                b.role == BeeRole.ROYAL_VALIDATOR && b.swoop == ValidatorSwoop.CENTER_STAMP -> {
                    val hub = hexes.firstOrNull { it.angleDegrees == null }
                    val hubX = hub?.x ?: cx
                    val hubY = hub?.y ?: cy
                    b.swoopT = min(1f, b.swoopT + dt * 1.35f)
                    val ease = 1f - (1f - b.swoopT).pow(3)
                    tx = ax + (hubX - ax) * ease + sin(b.swoopT * PI.toFloat()) * 24f
                    ty = ay + (hubY - 6f - ay) * ease - sin(b.swoopT * PI.toFloat()) * 26f
                    targetZ = 14f - ease * 6f
                    anyBusy = true
                    if (b.swoopT >= 1f) {
                        if (!waxSealActive) {
                            waxSealActive = true
                            waxSealProgress = 0f
                            waxSealStampedAt = timeSec
                            spawnDispatchWave(0xFFFBBF24L)
                            spawnDispatchWave(0xFFA78BFAL)
                            if (!powerSave) spawnHexBurst(hubX, hubY, 0xFFFDE047L, 22)
                        }
                        b.swoop = ValidatorSwoop.STAMP_HOLD
                        b.holdTimer = 0.35f
                    }
                }
                b.role == BeeRole.ROYAL_VALIDATOR && b.swoop == ValidatorSwoop.STAMP_HOLD -> {
                    val hub = hexes.firstOrNull { it.angleDegrees == null }
                    tx = hub?.x ?: cx
                    ty = (hub?.y ?: cy) - 10f
                    targetZ = 10f
                    b.holdTimer -= dt
                    anyBusy = true
                    if (b.holdTimer <= 0f) {
                        b.swoop = ValidatorSwoop.NONE // Glides cleanly back to Verdict cell!
                    }
                }
                b.role == BeeRole.ROYAL_VALIDATOR && b.status == BeeStatus.WORKING -> {
                    tx = ax + cos(b.orbitPhase * 1.15f) * (r * 0.50f) + r * 0.20f
                    ty = ay + sin(b.orbitPhase * 1.4f) * (r * 0.38f) - r * 0.12f
                    targetZ = 11.5f + sin(timeSec * 3.2f) * 1.5f
                    anyBusy = true
                }
                b.role == BeeRole.MONITOR_SCOUT -> {
                    tx = ax + cos(timeSec * 0.95f) * (r * 0.16f)
                    ty = ay - r * 0.24f + sin(timeSec * 1.9f) * 2.2f
                    targetZ = 6.5f + sin(timeSec * 2.2f) * 0.9f
                }
                b.status == BeeStatus.WORKING -> {
                    val p = b.orbitPhase * 1.35f
                    tx = ax + sin(p) * (r * 0.46f)
                    ty = ay + sin(p * 2f) * (r * 0.24f) - r * 0.08f
                    targetZ = 10f + sin(timeSec * 4.2f) * 1.6f
                    anyBusy = true
                }
                b.status == BeeStatus.DONE -> {
                    tx = ax + cos(timeSec * 1.1f + b.orbitPhase * 0.2f) * (r * 0.14f)
                    ty = ay - r * 0.24f + sin(timeSec * 2.1f + b.orbitPhase * 0.2f) * 2.4f
                    targetZ = 7.5f + sin(timeSec * 2.4f) * 1.0f
                }
                else -> {
                    tx = ax + r * 0.10f
                    ty = ay - r * 0.24f + sin(timeSec * 2.2f) * 1.6f
                    targetZ = 4.2f + sin(timeSec * 2.2f) * 0.6f
                }
            }

            val prevX = b.x
            val prevY = b.y
            val follow = min(1f, dt * 6.5f)
            b.x += (tx - b.x) * follow
            b.y += (ty - b.y) * follow
            b.z += (targetZ - b.z) * min(1f, dt * 6f)
            b.vx = (b.x - prevX) / max(dt, 0.001f)
            b.vy = (b.y - prevY) / max(dt, 0.001f)

            val speed = hypot(b.vx, b.vy)
            if (speed > 14f && (b.status == BeeStatus.WORKING || b.swoop == ValidatorSwoop.CENTER_STAMP)) {
                b.angleRad = lerpAngle(b.angleRad, atan2(b.vy, b.vx), min(1f, dt * 9f))
            } else {
                val idleAngle = -0.35f + sin(timeSec * 1.8f + b.orbitPhase) * 0.12f
                b.angleRad = lerpAngle(b.angleRad, idleAngle, min(1f, dt * 4.5f))
            }

            if (b.status == BeeStatus.WORKING && isOnline && !powerSave) {
                b.trailTimer += dt
                if (b.trailTimer > 0.16f) {
                    b.trailTimer = 0f
                    spawnSparkle(
                        b.x - cos(b.angleRad) * 10f,
                        b.y - sin(b.angleRad) * 10f,
                        accentForRole(b.role),
                        0.45f
                    )
                }
            }
        }

        // Update curved Bezier pollen packets
        packets.forEach { p ->
            if (!p.active) return@forEach
            anyBusy = true
            p.u += (dt / p.duration) * speedMul
            val target = bees[p.toId]
            val ex = target?.x ?: cx
            val ey = target?.y ?: cy
            val uc = min(1f, p.u)
            val ease = if (uc < 0.5f) 2f * uc * uc else 1f - (-2f * uc + 2f).pow(2) / 2f
            val inv = 1f - ease
            p.x = inv * inv * p.sx + 2f * inv * ease * p.cpx + ease * ease * ex
            p.y = inv * inv * p.sy + 2f * inv * ease * p.cpy + ease * ease * ey

            if (p.trailCount < TRAIL_CAPACITY) {
                p.trailX[p.trailCount] = p.x
                p.trailY[p.trailCount] = p.y
                p.trailCount++
            } else {
                for (i in 0 until TRAIL_CAPACITY - 1) {
                    p.trailX[i] = p.trailX[i + 1]
                    p.trailY[i] = p.trailY[i + 1]
                }
                p.trailX[TRAIL_CAPACITY - 1] = p.x
                p.trailY[TRAIL_CAPACITY - 1] = p.y
            }

            if (!powerSave && Random.nextFloat() < 0.35f) {
                spawnSparkle(p.x, p.y, p.colorArgb, 0.38f)
            }

            if (p.u >= 1f) {
                p.active = false
                if (target != null) {
                    target.pulse = 1f
                    if (!powerSave) spawnHexBurst(target.x, target.y, p.colorArgb, 6)
                }
            }
        }

        // Update dispatch waves
        dispatchWaves.forEach { w ->
            if (!w.active) return@forEach
            anyBusy = true
            w.radius += dt * hexRadius * 2.25f
            w.alpha = max(0f, 1f - w.radius / w.maxRadius) * 0.72f
            if (w.radius >= w.maxRadius) w.active = false
        }

        // Update sparkle pool
        sparkles.forEach { s ->
            if (!s.active) return@forEach
            s.life += dt
            s.x += s.vx * dt
            s.y += s.vy * dt
            s.vx *= 0.96f
            s.vy *= 0.96f
            if (s.life >= s.maxLife) s.active = false
        }

        if (!anyBusy) {
            settledIdleTimer += dt
        } else {
            settledIdleTimer = 0f
        }
    }

    fun hitTest(tap: Offset, minTouchRadiusPx: Float): String? {
        var bestId: String? = null
        var bestDist = minTouchRadiusPx
        bees.values.forEach { b ->
            if (b.status == BeeStatus.KILLED) return@forEach
            val d = hypot(tap.x - b.x, tap.y - b.y)
            if (d < bestDist) {
                bestDist = d
                bestId = b.id
            }
        }
        if (bestId != null) return bestId

        val hexHitR = hexRadius * 0.92f
        hexes.forEach { hx ->
            if (hypot(tap.x - hx.x, tap.y - hx.y) < hexHitR) {
                val target = bees[hx.primaryBeeId]
                if (target != null && target.status != BeeStatus.KILLED) {
                    return target.id
                }
            }
        }
        return null
    }

    private fun findHex(hexId: String): HexBody? =
        hexes.firstOrNull { it.id == hexId } ?: hexes.firstOrNull { it.angleDegrees == null }

    private fun lerpAngle(a: Float, b: Float, t: Float): Float {
        val twoPi = (2.0 * PI).toFloat()
        val pi = PI.toFloat()
        val diff = ((b - a + 3f * pi) % twoPi) - pi
        return a + diff * t
    }

    companion object {
        const val MAX_PACKETS = 16
        const val MAX_SPARKLES = 48
        const val MAX_WAVES = 6
        const val TRAIL_CAPACITY = 12

        fun accentForRole(role: BeeRole): Long = when (role) {
            BeeRole.QUEEN -> 0xFFF59E0BL
            BeeRole.WORKER -> 0xFF22D3EEL
            BeeRole.QA_SCOUT -> 0xFF14B8A6L
            BeeRole.RED_TEAM_GUARD -> 0xFFEF4444L
            BeeRole.ROYAL_VALIDATOR -> 0xFF8B5CF6L
            BeeRole.MONITOR_SCOUT -> 0xFFD97706L
        }
    }
}
