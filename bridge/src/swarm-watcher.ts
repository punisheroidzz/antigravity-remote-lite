import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { PathJail } from './path-jail.js';
import type { Redactor } from './redactor.js';
import type {
  AgentDto,
  BeeArchetype,
  BeeState,
  BoardDeltaDto,
  HexCellDto,
  SwarmDto,
  SwarmStateWireDto,
  SwarmStatus,
} from './types.js';

const MAX_AGENTS = 24;
const MAX_HEXES = 24;
const MAX_BOARD_DELTA = 50;
const MAX_TRACKED_SWARMS = 16;
const MAX_JSONL_LINE_BYTES = 64 * 1024; // 64 KiB line cap (RT-08)
const TOOL_NAME_REGEX = /^[a-zA-Z0-9_.-]{1,32}$/; // Strict tool-name-only extraction (RT-01)
const ROSETTE_ANGLES = [0, 60, 120, 180, 240, 300];

export interface SwarmSessionSummary {
  hasSwarm: boolean;
  workingCount: number;
  totalCount: number;
  status: SwarmStatus | null;
}

interface RawMembersFile {
  title?: string;
  members?: Record<
    string,
    {
      conversation_id?: string;
      role?: string;
      desired_state?: string;
      phase?: string;
      wake_mode?: string;
      model?: string;
      applied_model?: string;
      desired_model?: string;
      killed?: boolean;
      last_read_seq?: number;
      wait_since?: number;
    }
  >;
}

interface RawPlanFile {
  goal?: { title?: string; line?: string };
  tasks?: Record<string, string>;
  threads?: { id?: string; title?: string; goal?: string; tasks?: string[] }[];
}

interface RawBoardEntry {
  seq?: number;
  agent?: string;
  text?: string;
  time?: string;
  kind?: string;
}

interface TrackedSwarm {
  aliasId: string;
  brainRoot: string;
  convId: string;
  swarmDir: string;
  boardOffset: number;
  boardPartial: string;
  boardPosts: BoardDeltaDto[];
  lastEmittedBoardSeq: number;
  memberTranscriptOffsets: Map<string, { offset: number; partial: string; latestTool: string }>;
  memberConvToName: Map<string, string>;
  lastStateJson: string;
  latestState: SwarmStateWireDto | null;
  lastValidMembers: RawMembersFile | null;
  lastValidPlan: RawPlanFile | null;
  mtimeMs: number;
}

/**
 * Canonical single-source-of-truth archetype classifier (QA-H2 / #10 / #28).
 */
export function classifyBeeArchetype(name: string, role: string, model: string): BeeArchetype {
  const n = name.toLowerCase();
  const r = role.toLowerCase();
  const m = model.toLowerCase();

  if (r === 'coordinator' || n === 'coordinator') return 'queen';
  if (n.includes('monitor')) return 'monitor';
  if (n.includes('red') || n.includes('sec') || n.includes('guard')) return 'redteam';
  if (
    n.includes('valid') ||
    n.includes('verif') ||
    n.includes('audit') ||
    n.includes('review') ||
    m.includes('opus')
  ) {
    return 'validator';
  }
  if (n.includes('qa') || n.includes('test') || n.includes('scout')) return 'qa';
  return 'worker';
}

/**
 * Canonical agent state mapper with explicit W1 fallback:
 * ANY non-working wake_mode (including "mentions", "all", "anything", etc.) defaults to "waiting" (or "done").
 */
export function classifyBeeState(params: {
  killed?: boolean;
  phase?: string;
  wakeMode?: string;
  hasDonePost: boolean;
}): BeeState {
  if (params.killed) return 'killed';
  const phase = (params.phase || '').toUpperCase();
  if (phase === 'STOPPED') return 'stopped';
  const wake = (params.wakeMode || '').toLowerCase();
  if (wake === 'working') return 'working';
  if (params.hasDonePost) return 'done';
  return 'waiting';
}

/**
 * Pre-parses @mentions BEFORE redaction or preview truncation (QA-M4).
 */
export function extractMentions(rawText: string): string[] {
  const matches = rawText.matchAll(/@([a-zA-Z0-9_-]{1,24})/g);
  const seen = new Set<string>();
  for (const m of matches) {
    const id = m[1].toLowerCase();
    if (id !== 'all') seen.add(id);
    if (seen.size >= 8) break;
  }
  return [...seen];
}

/**
 * Safe incremental JSONL reader with strict 64 KiB line cap (RT-08).
 */
function readNewJsonlLines(
  filePath: string,
  prevOffset: number,
  prevPartial: string
): { lines: string[]; nextOffset: number; nextPartial: string } {
  if (!fs.existsSync(filePath)) {
    return { lines: [], nextOffset: prevOffset, nextPartial: prevPartial };
  }
  const st = fs.statSync(filePath);
  let offset = prevOffset;
  let partial = prevPartial;
  if (st.size < offset) {
    // File was truncated/rotated
    offset = 0;
    partial = '';
  }
  if (st.size === offset) {
    return { lines: [], nextOffset: offset, nextPartial: partial };
  }

  const fd = fs.openSync(filePath, 'r');
  try {
    const chunkSize = Math.min(st.size - offset, 256 * 1024);
    const buf = Buffer.alloc(chunkSize);
    const bytesRead = fs.readSync(fd, buf, 0, chunkSize, offset);
    offset += bytesRead;
    const text = partial + buf.subarray(0, bytesRead).toString('utf8');
    const parts = text.split('\n');
    const nextPartial = parts.pop() ?? '';
    const boundedPartial =
      Buffer.byteLength(nextPartial, 'utf8') > MAX_JSONL_LINE_BYTES ? '' : nextPartial;

    const lines: string[] = [];
    for (const rawLine of parts) {
      const line = rawLine.trim();
      if (!line) continue;
      if (Buffer.byteLength(line, 'utf8') > MAX_JSONL_LINE_BYTES) {
        continue; // Discard oversize line safely (RT-08)
      }
      lines.push(line);
    }
    return { lines, nextOffset: offset, nextPartial: boundedPartial };
  } finally {
    fs.closeSync(fd);
  }
}

function readJsonWithRetry<T>(filePath: string, retries = 3): T | null {
  for (let i = 0; i < retries; i++) {
    try {
      if (!fs.existsSync(filePath)) return null;
      const raw = fs.readFileSync(filePath, 'utf8');
      if (!raw.trim()) return null;
      return JSON.parse(raw) as T;
    } catch {
      // Transient EBUSY/EPERM or partial write on Windows
    }
  }
  return null;
}

export class SwarmWatcher extends EventEmitter {
  private readonly brainRoots: string[];
  private readonly tracked = new Map<string, TrackedSwarm>();
  private readonly ownedSessionIds = new Set<string>();
  private readonly watchers: fs.FSWatcher[] = [];
  private scanTimer: NodeJS.Timeout | null = null;
  private aliasCounter = 0;
  private activeSwarmKey: string | null = null;
  private latestState: SwarmStateWireDto | null = null;

  constructor(
    private readonly redactor: Redactor,
    private readonly watchJail: PathJail | null,
    options?: { brainRoots?: string[]; scanIntervalMs?: number }
  ) {
    super();
    const userProfile = process.env.USERPROFILE || os.homedir();
    // Dual-root support (P5 / RT-P0-4): Desktop App brain + CLI/ACP brain
    this.brainRoots = options?.brainRoots ?? [
      path.join(userProfile, '.gemini', 'antigravity', 'brain'),
      path.join(userProfile, '.gemini', 'antigravity-cli', 'brain'),
    ];
    this.scanIntervalMs = options?.scanIntervalMs ?? 2000;
  }

  private readonly scanIntervalMs: number;

  /**
   * Registers an ACP session ID created by the Bridge itself so its Swarms are
   * always visible even when watchAllowlist is empty.
   */
  registerOwnedSession(acpSessionId: string): void {
    this.ownedSessionIds.add(acpSessionId.toLowerCase());
    this.scanNow();
  }

  /**
   * Unregisters a closed/pruned window's ACP session ID so its swarm stops streaming
   * immediately when not covered by an explicit standalone watchAllowlist (RT-V1-04).
   */
  unregisterOwnedSession(acpSessionId: string): void {
    if (!acpSessionId || typeof acpSessionId !== 'string') return;
    const key = acpSessionId.trim().toLowerCase();
    if (!key) return;
    this.ownedSessionIds.delete(key);
    const tr = this.tracked.get(key);
    if (tr && !this.isSwarmAllowed(tr.brainRoot, tr.convId)) {
      this.tracked.delete(key);
      if (this.activeSwarmKey === key) {
        const remaining = [...this.tracked.entries()].sort((a, b) => b[1].mtimeMs - a[1].mtimeMs);
        const preferred =
          remaining.find(([, v]) => v.latestState?.swarm.status === 'live') ??
          remaining[0];
        this.activeSwarmKey = preferred ? preferred[0] : null;
        this.latestState = preferred ? preferred[1].latestState : null;
      }
    }
  }

  start(): void {
    this.scanNow();
    for (const root of this.brainRoots) {
      if (!fs.existsSync(root)) continue;
      try {
        const w = fs.watch(root, { persistent: false }, () => {
          this.scheduleScan();
        });
        this.watchers.push(w);
      } catch {
        // Fallback polling covers watch unavailability
      }
    }
    this.scanTimer = setInterval(() => this.scanNow(), this.scanIntervalMs);
    this.scanTimer.unref();
  }

  stop(): void {
    if (this.scanTimer) {
      clearInterval(this.scanTimer);
      this.scanTimer = null;
    }
    for (const w of this.watchers) {
      try {
        w.close();
      } catch {}
    }
    this.watchers.length = 0;
  }

  private debounceHandle: NodeJS.Timeout | null = null;
  private scheduleScan(): void {
    if (this.debounceHandle) return;
    this.debounceHandle = setTimeout(() => {
      this.debounceHandle = null;
      this.scanNow();
    }, 120);
    this.debounceHandle.unref();
  }

  getActiveSwarmState(): SwarmStateWireDto | null {
    const tr = this.activeSwarmKey ? this.tracked.get(this.activeSwarmKey) : null;
    if (tr?.latestState) {
      return {
        swarm: tr.latestState.swarm,
        boardDelta: tr.boardPosts.slice(-MAX_BOARD_DELTA),
      };
    }
    if (!this.latestState) return null;
    return this.latestState;
  }

  getSwarmStateForConvId(convId: string): SwarmStateWireDto | null {
    if (!convId || typeof convId !== 'string') return null;
    const tr = this.tracked.get(convId.trim().toLowerCase());
    if (!tr?.latestState) return null;
    return {
      swarm: tr.latestState.swarm,
      boardDelta: tr.boardPosts.slice(-MAX_BOARD_DELTA),
    };
  }

  getSwarmSummaryForConvId(convId: string): SwarmSessionSummary {
    if (!convId || typeof convId !== 'string') {
      return { hasSwarm: false, workingCount: 0, totalCount: 0, status: null };
    }
    const tr = this.tracked.get(convId.trim().toLowerCase());
    if (!tr?.latestState) {
      return { hasSwarm: false, workingCount: 0, totalCount: 0, status: null };
    }
    const agents = tr.latestState.swarm.agents;
    const workingCount = agents.filter((a) => a.state === 'working').length;
    return {
      hasSwarm: true,
      workingCount,
      totalCount: agents.length,
      status: tr.latestState.swarm.status,
    };
  }

  listAllTrackedSwarms(): Array<{ convId: string; dto: SwarmStateWireDto }> {
    return [...this.tracked.values()]
      .filter((tr): tr is TrackedSwarm & { latestState: SwarmStateWireDto } => tr.latestState !== null)
      .sort((a, b) => b.mtimeMs - a.mtimeMs)
      .map((tr) => ({
        convId: tr.convId,
        dto: {
          swarm: tr.latestState.swarm,
          boardDelta: tr.boardPosts.slice(-MAX_BOARD_DELTA),
        },
      }));
  }

  hasLiveSwarm(): boolean {
    for (const tr of this.tracked.values()) {
      if (tr.latestState?.swarm.status === 'live') return true;
    }
    return false;
  }

  /**
   * Resolves worker conversation UUID (from `<worker-uuid>:call_...` in P11 / RT-P0-4)
   * into human-readable roster name without exposing the raw UUID.
   */
  resolveWorkerNameByConversationId(convUuid: string): string | null {
    const key = convUuid.toLowerCase();
    for (const tr of this.tracked.values()) {
      const name = tr.memberConvToName.get(key);
      if (name) return name;
    }
    return null;
  }

  /**
   * Checks whether a swarm directory is allowed to be streamed (RT-01 / RT-P0-4):
   * - Always allowed if convId belongs to a Bridge-owned window session.
   * - Otherwise allowed ONLY if watchJail has configured roots AND the swarm's workspace matches watchAllowlist.
   */
  private isSwarmAllowed(brainRoot: string, convId: string): boolean {
    if (this.ownedSessionIds.has(convId.toLowerCase())) {
      return true;
    }
    if (!this.watchJail || this.watchJail.listRootsForClient().length === 0) {
      return false; // Opt-in by default (RT-01)
    }
    // Check optional workspace metadata file or transcript cwd if present
    const metaPath = path.join(brainRoot, convId, '.system_generated', 'swarm', 'workspace.json');
    const meta = readJsonWithRetry<{ cwd?: string }>(metaPath, 1);
    if (meta?.cwd && this.watchJail.isDirectoryAllowed(meta.cwd)) {
      return true;
    }
    // Fallback: if watchAllowlist explicitly includes this brainRoot (e.g., opt-in test or explicit brain watch)
    return this.watchJail.isDirectoryAllowed(path.join(brainRoot, convId));
  }

  scanNow(): void {
    const discovered: { convKey: string; brainRoot: string; convId: string; swarmDir: string; mtimeMs: number }[] = [];

    for (const brainRoot of this.brainRoots) {
      if (!fs.existsSync(brainRoot)) continue;
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(brainRoot, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const ent of entries) {
        if (!ent.isDirectory()) continue;
        const swarmDir = path.join(brainRoot, ent.name, '.system_generated', 'swarm');
        const swarmJson = path.join(swarmDir, 'swarm.json');
        if (!fs.existsSync(swarmJson)) continue;
        if (!this.isSwarmAllowed(brainRoot, ent.name)) continue;

        let mtimeMs = 0;
        for (const f of ['board.jsonl', 'members.json', 'plan.json', 'swarm.json']) {
          const fp = path.join(swarmDir, f);
          try {
            if (fs.existsSync(fp)) {
              mtimeMs = Math.max(mtimeMs, fs.statSync(fp).mtimeMs);
            }
          } catch {}
        }
        discovered.push({
          convKey: ent.name.toLowerCase(),
          brainRoot,
          convId: ent.name,
          swarmDir,
          mtimeMs,
        });
      }
    }

    if (discovered.length === 0) {
      this.tracked.clear();
      this.activeSwarmKey = null;
      this.latestState = null;
      return;
    }

    // Track up to MAX_TRACKED_SWARMS (16) most recently active allowed swarms concurrently (deduped by convKey)
    discovered.sort((a, b) => b.mtimeMs - a.mtimeMs);
    const topDiscovered: typeof discovered = [];
    const activeKeys = new Set<string>();
    for (const item of discovered) {
      if (activeKeys.has(item.convKey)) continue;
      activeKeys.add(item.convKey);
      topDiscovered.push(item);
      if (topDiscovered.length >= MAX_TRACKED_SWARMS) break;
    }

    for (const existingKey of [...this.tracked.keys()]) {
      if (!activeKeys.has(existingKey)) {
        this.tracked.delete(existingKey);
      }
    }

    for (const item of topDiscovered) {
      let tr = this.tracked.get(item.convKey);
      if (!tr) {
        this.aliasCounter += 1;
        tr = {
          aliasId: `swarm_${String(this.aliasCounter).padStart(2, '0')}`,
          brainRoot: item.brainRoot,
          convId: item.convId,
          swarmDir: item.swarmDir,
          boardOffset: 0,
          boardPartial: '',
          boardPosts: [],
          lastEmittedBoardSeq: 0,
          memberTranscriptOffsets: new Map(),
          memberConvToName: new Map(),
          lastStateJson: '',
          latestState: null,
          lastValidMembers: null,
          lastValidPlan: null,
          mtimeMs: item.mtimeMs,
        };
        this.tracked.set(item.convKey, tr);
      } else {
        tr.mtimeMs = item.mtimeMs;
        tr.brainRoot = item.brainRoot;
        tr.swarmDir = item.swarmDir;
      }

      this.pollTrackedSwarm(tr);
    }

    // Maintain backward-compatible activeSwarmKey (prefer newest live tracked swarm, else newest overall)
    const preferred =
      topDiscovered.find((item) => this.tracked.get(item.convKey)?.latestState?.swarm.status === 'live') ??
      topDiscovered.find((item) => this.tracked.get(item.convKey)?.latestState !== null) ??
      topDiscovered[0];
    this.activeSwarmKey = preferred ? preferred.convKey : null;
    this.latestState = preferred ? (this.tracked.get(preferred.convKey)?.latestState ?? null) : null;
  }

  private pollTrackedSwarm(tr: TrackedSwarm): void {
    const membersPath = path.join(tr.swarmDir, 'members.json');
    const planPath = path.join(tr.swarmDir, 'plan.json');
    const boardPath = path.join(tr.swarmDir, 'board.jsonl');

    const membersRead = readJsonWithRetry<RawMembersFile>(membersPath);
    if (membersRead) tr.lastValidMembers = membersRead;
    const members = tr.lastValidMembers;
    if (!members || !members.members) return;

    // plan.json is OPTIONAL (P6)
    const planRead = readJsonWithRetry<RawPlanFile>(planPath, 2);
    if (planRead) tr.lastValidPlan = planRead;
    const plan = tr.lastValidPlan;

    // Update worker conversation UUID -> roster name index (P11)
    tr.memberConvToName.clear();
    for (const [name, info] of Object.entries(members.members)) {
      if (info.conversation_id) {
        tr.memberConvToName.set(info.conversation_id.toLowerCase(), name);
      }
    }

    // Tail board.jsonl incrementally with 64 KiB cap
    const boardRead = readNewJsonlLines(boardPath, tr.boardOffset, tr.boardPartial);
    tr.boardOffset = boardRead.nextOffset;
    tr.boardPartial = boardRead.nextPartial;

    const newDelta: BoardDeltaDto[] = [];
    for (const line of boardRead.lines) {
      let entry: RawBoardEntry;
      try {
        entry = JSON.parse(line) as RawBoardEntry;
      } catch {
        continue;
      }
      if (typeof entry.seq !== 'number' || typeof entry.agent !== 'string') continue;
      const rawText = typeof entry.text === 'string' ? entry.text : '';
      // Extract @mentions BEFORE redaction/truncation (QA-M4)
      const mentions = extractMentions(rawText);
      const isDone = /(?:^|\s)\[done\]/i.test(rawText) || /VERDICT:\s*APPROVED/i.test(rawText);
      const redacted = this.redactor.redactString(rawText);
      const hasMore = redacted.length > 280;
      const preview = hasMore ? `${redacted.slice(0, 277)}...` : redacted;

      const safeAgent = this.redactor.redactString(entry.agent).slice(0, 32);
      const post: BoardDeltaDto = {
        seq: entry.seq,
        from: safeAgent,
        mentions,
        isDone,
        kind: String(entry.kind || 'post').slice(0, 24),
        time: String(entry.time || '').slice(0, 24), // up to 24 chars (QA-I1)
        preview,
        hasMore,
      };
      tr.boardPosts.push(post);
      if (tr.boardPosts.length > 200) {
        tr.boardPosts.shift();
      }
      if (post.seq > tr.lastEmittedBoardSeq) {
        newDelta.push(post);
      }
    }

    // Extract strictly validated tool names from each member's transcript.jsonl (RT-01)
    for (const [name, info] of Object.entries(members.members)) {
      if (!info.conversation_id) continue;
      const tPath = path.join(
        tr.brainRoot,
        info.conversation_id,
        '.system_generated',
        'logs',
        'transcript.jsonl'
      );
      const state = tr.memberTranscriptOffsets.get(name) ?? {
        offset: 0,
        partial: '',
        latestTool: '',
      };
      const tRead = readNewJsonlLines(tPath, state.offset, state.partial);
      state.offset = tRead.nextOffset;
      state.partial = tRead.nextPartial;
      for (const line of tRead.lines) {
        try {
          const obj = JSON.parse(line) as { tool_calls?: { name?: unknown }[] };
          if (Array.isArray(obj.tool_calls)) {
            for (const tc of obj.tool_calls) {
              if (typeof tc?.name === 'string' && TOOL_NAME_REGEX.test(tc.name)) {
                state.latestTool = tc.name;
              }
            }
          }
        } catch {
          // Ignore malformed line
        }
      }
      tr.memberTranscriptOffsets.set(name, state);
    }

    const dto = this.buildWireDto(tr, members, plan, newDelta.slice(-MAX_BOARD_DELTA));
    const snapshotSig = JSON.stringify({
      swarm: dto.swarm,
      head: dto.swarm.boardHeadSeq,
      deltaCount: dto.boardDelta.length,
    });

    if (snapshotSig !== tr.lastStateJson || dto.boardDelta.length > 0) {
      tr.lastStateJson = snapshotSig;
      if (dto.boardDelta.length > 0) {
        tr.lastEmittedBoardSeq = dto.boardDelta[dto.boardDelta.length - 1].seq;
      }
      tr.latestState = dto;
      this.latestState = dto;
      this.emit('state', dto, tr.convId);
    } else if (!tr.latestState) {
      tr.latestState = dto;
    }
  }

  private buildWireDto(
    tr: TrackedSwarm,
    members: RawMembersFile,
    plan: RawPlanFile | null,
    boardDelta: BoardDeltaDto[]
  ): SwarmStateWireDto {
    const memberEntries = Object.entries(members.members ?? {}).slice(0, MAX_AGENTS);

    // Track latest post & [done] status per agent
    const lastPostByAgent = new Map<string, BoardDeltaDto>();
    const hasDoneByAgent = new Map<string, boolean>();
    const briefByTarget = new Map<string, string>();
    let isApproved = false;
    let stallDetected = false;

    for (const p of tr.boardPosts) {
      lastPostByAgent.set(p.from, p);
      if (p.isDone) hasDoneByAgent.set(p.from, true);
      if (/VERDICT:\s*APPROVED/i.test(p.preview)) isApproved = true;
      if (p.from === 'monitor' && /\[stall\]/i.test(p.preview)) stallDetected = true;
      if (p.kind === 'brief' && p.mentions.length > 0) {
        for (const m of p.mentions) {
          if (!briefByTarget.has(m)) {
            briefByTarget.set(m, p.preview.slice(0, 120));
          }
        }
      }
    }

    // Build hex cells from plan.json if present, otherwise synthesize cleanly from members.json (P6)
    const hexCells: HexCellDto[] = [];
    const agentHexMap = new Map<string, string>();

    // Always reserve Center Hub for coordinator
    const coordEntry = memberEntries.find(([n, m]) => m.role === 'coordinator' || n === 'coordinator');
    const coordId = coordEntry ? coordEntry[0] : 'coordinator';
    agentHexMap.set(coordId, 'hub');

    const nonCoordMembers = memberEntries.filter(([n]) => n !== coordId);

    if (plan?.threads && plan.threads.length > 0) {
      const threads = plan.threads.slice(0, MAX_HEXES - 1);
      threads.forEach((th, idx) => {
        const assignees = (th.tasks ?? []).filter((t) => typeof t === 'string').slice(0, 8);
        const primary = assignees[0] ?? coordId;
        const hexId = String(th.id || `hex_${idx + 1}`).slice(0, 32);
        for (const a of assignees) {
          if (!agentHexMap.has(a)) agentHexMap.set(a, hexId);
        }
        const states = assignees.map((a) => {
          const m = members.members?.[a];
          return classifyBeeState({
            killed: m?.killed,
            phase: m?.phase,
            wakeMode: m?.wake_mode,
            hasDonePost: Boolean(hasDoneByAgent.get(a)),
          });
        });
        const progressPct = computeHexProgress(states);
        const status = aggregateHexStatus(states);
        hexCells.push({
          id: hexId,
          label: this.redactor.redactString(String(th.title || primary)).slice(0, 24),
          goal: this.redactor.redactString(String(th.goal || '')).slice(0, 140),
          assignees,
          primaryBeeId: primary,
          angleDegrees: idx < ROSETTE_ANGLES.length ? ROSETTE_ANGLES[idx] : null,
          progressPct,
          status,
        });
      });
    } else {
      // Synthesize hex cells from members.json + board briefs (P6)
      const allNonMonitorDone =
        nonCoordMembers.length > 0 &&
        nonCoordMembers.every(([n, inf]) => {
          const a = classifyBeeArchetype(n, String(inf.role || 'worker'), String(inf.model || ''));
          if (a === 'monitor') return true;
          const s = classifyBeeState({
            killed: inf.killed,
            phase: inf.phase,
            wakeMode: inf.wake_mode,
            hasDonePost: Boolean(hasDoneByAgent.get(n)),
          });
          return s === 'done' || s === 'killed';
        });
      const swarmEffectivelyDone = isApproved || allNonMonitorDone;

      nonCoordMembers.slice(0, MAX_HEXES - 1).forEach(([name, info], idx) => {
        const hexId = `hex_${name}`.slice(0, 32);
        agentHexMap.set(name, hexId);
        const archetype = classifyBeeArchetype(
          name,
          String(info.role || 'worker'),
          String(info.applied_model || info.model || '')
        );
        let st = classifyBeeState({
          killed: info.killed,
          phase: info.phase,
          wakeMode: info.wake_mode,
          hasDonePost: Boolean(hasDoneByAgent.get(name)),
        });
        if (swarmEffectivelyDone && archetype === 'monitor' && st === 'waiting') {
          st = 'done';
        }
        hexCells.push({
          id: hexId,
          label: name.slice(0, 24),
          goal: this.redactor.redactString(briefByTarget.get(name) || `Worker ${name}`).slice(0, 140),
          assignees: [name],
          primaryBeeId: name,
          angleDegrees: idx < ROSETTE_ANGLES.length ? ROSETTE_ANGLES[idx] : null,
          progressPct:
            swarmEffectivelyDone || st === 'done' || st === 'killed'
              ? 100
              : st === 'working'
                ? 55
                : 20,
          status: st,
        });
      });
    }

    // Compute overall progress for Center Hub
    const allOuterDone =
      hexCells.length > 0 &&
      hexCells.every((h) => {
        const primaryInfo = members.members?.[h.primaryBeeId];
        const arch = classifyBeeArchetype(
          h.primaryBeeId,
          String(primaryInfo?.role || 'worker'),
          String(primaryInfo?.applied_model || primaryInfo?.model || '')
        );
        return h.status === 'done' || h.status === 'killed' || (isApproved && arch === 'monitor');
      });
    if (isApproved || allOuterDone) {
      for (const h of hexCells) {
        if (h.progressPct < 100) h.progressPct = 100;
        if (h.status === 'waiting') h.status = 'done';
      }
    }
    const outerAvg =
      isApproved
        ? 100
        : hexCells.length > 0
          ? Math.round(hexCells.reduce((acc, h) => acc + h.progressPct, 0) / hexCells.length)
          : 0;
    const coordInfo = coordEntry?.[1];
    const coordState = classifyBeeState({
      killed: coordInfo?.killed,
      phase: coordInfo?.phase,
      wakeMode: coordInfo?.wake_mode,
      hasDonePost: Boolean(hasDoneByAgent.get(coordId)) || isApproved,
    });
    hexCells.unshift({
      id: 'hub',
      label: 'Hub',
      goal: this.redactor.redactString(plan?.goal?.line || members.title || 'Swarm coordination').slice(0, 140),
      assignees: [coordId],
      primaryBeeId: coordId,
      angleDegrees: null,
      progressPct: isApproved ? 100 : outerAvg,
      status: coordState,
    });

    // Build agents[]
    const agents: AgentDto[] = memberEntries.map(([name, info]) => {
      const role = String(info.role || 'worker');
      const model = String(info.applied_model || info.model || info.desired_model || 'unknown');
      const state = classifyBeeState({
        killed: info.killed,
        phase: info.phase,
        wakeMode: info.wake_mode,
        hasDonePost: Boolean(hasDoneByAgent.get(name)),
      });
      const archetype = classifyBeeArchetype(name, role, model);
      const assignedTask = this.redactor
        .redactString(plan?.tasks?.[name] || briefByTarget.get(name) || `Role: ${role}`)
        .slice(0, 140);
      const toolName = tr.memberTranscriptOffsets.get(name)?.latestTool || '';
      const liveMicroAction =
        state === 'working'
          ? toolName || 'Working'
          : state === 'done'
            ? 'Completed'
            : state === 'killed'
              ? 'Retired'
              : 'Standing by';

      const safeId = this.redactor.redactString(name).slice(0, 32);
      const safeModel = this.redactor.redactString(model).slice(0, 48);
      return {
        id: safeId,
        displayName: formatDisplayName(safeId),
        role: this.redactor.redactString(role).slice(0, 32),
        beeArchetype: archetype,
        model: safeModel,
        state,
        hexId: agentHexMap.get(name) ?? 'hub',
        assignedTask,
        liveMicroAction,
        lastPostSeq: lastPostByAgent.get(name)?.seq ?? null,
      };
    });

    const workingCount = agents.filter((a) => a.state === 'working').length;
    const doneCount = agents.filter((a) => a.state === 'done' || a.state === 'killed').length;
    const allWorkersDone =
      nonCoordMembers.length > 0 &&
      agents
        .filter((a) => a.id !== coordId && a.beeArchetype !== 'monitor')
        .every((a) => a.state === 'done' || a.state === 'killed');

    const status: SwarmStatus =
      isApproved || (allWorkersDone && coordState !== 'working')
        ? 'completed'
        : stallDetected && workingCount === 0
          ? 'stalled'
          : 'live';

    const boardHeadSeq = tr.boardPosts.length > 0 ? tr.boardPosts[tr.boardPosts.length - 1].seq : 0;

    const swarm: SwarmDto = {
      aliasId: tr.aliasId,
      title: this.redactor.redactString(members.title || 'Active Swarm').slice(0, 80),
      goalTitle: this.redactor.redactString(plan?.goal?.title || members.title || 'Swarm').slice(0, 80),
      goalLine: this.redactor.redactString(plan?.goal?.line || '').slice(0, 140),
      stageBadge:
        status === 'completed'
          ? 'Done'
          : `${doneCount}/${agents.length} · ${outerAvg}%`,
      liveStatusBanner:
        status === 'completed'
          ? isApproved
            ? 'Approved by Validator'
            : 'Swarm finished'
          : workingCount > 0
            ? `${workingCount} working · #${boardHeadSeq}`
            : `Standing by · #${boardHeadSeq}`,
      status,
      isApproved,
      boardHeadSeq,
      agents,
      hexCells: hexCells.slice(0, MAX_HEXES),
    };

    return { swarm, boardDelta };
  }
}

function computeHexProgress(states: BeeState[]): number {
  if (states.length === 0) return 0;
  let sum = 0;
  for (const s of states) {
    if (s === 'done' || s === 'killed') sum += 100;
    else if (s === 'working') sum += 60;
    else sum += 20;
  }
  return Math.round(sum / states.length);
}

function aggregateHexStatus(states: BeeState[]): BeeState {
  if (states.some((s) => s === 'working')) return 'working';
  if (states.length > 0 && states.every((s) => s === 'done' || s === 'killed')) return 'done';
  if (states.every((s) => s === 'stopped')) return 'stopped';
  return 'waiting';
}

function formatDisplayName(id: string): string {
  return id
    .split(/[-_]/)
    .filter(Boolean)
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join(' ')
    .slice(0, 48);
}
