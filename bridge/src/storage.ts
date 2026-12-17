import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { validateEcP256SpkiPublicKey } from './e2ee.js';
import type {
  ArtifactPreviewKind,
  ChatMessageDto,
  DeviceAuthScheme,
  DiffDto,
  NamedOptionDto,
  PairedDeviceRecord,
  PolicyPreset,
  ServerEnvelope,
  StoredArtifactPreviewRow,
  WindowSummaryDto,
} from './types.js';

export const RETENTION_MS = 7 * 24 * 60 * 60 * 1000; // 7-day SQLite retention (RT-01)
export const MAX_STORED_ARTIFACT_PREVIEWS = 500;
export const MAX_SAFE_EPOCH_MS = Date.UTC(2100, 0, 1);
const MAX_RING_EVENTS = 2000;
const MAX_RING_BYTES = 8 * 1024 * 1024;

function sanitizeEpochMs(val: unknown, fallbackMs: number): number {
  if (typeof val === 'number' && Number.isSafeInteger(val) && val > 0 && val <= MAX_SAFE_EPOCH_MS) {
    return val;
  }
  return Math.trunc(fallbackMs);
}

export interface StoredWindowRow {
  windowId: string;
  acpSessionId: string;
  title: string;
  cwd: string;
  cwdDisplay: string;
  projectKey?: string | null;
  projectName?: string | null;
  policy: PolicyPreset;
  model: string;
  availableModels: NamedOptionDto[];
  thoughtLevel: string;
  availableThoughtLevels: NamedOptionDto[];
  unreadCount: number;
  createdAt: number;
  updatedAt: number;
  closed: boolean;
}

/**
 * Best-effort user-only NTFS ACL hardening on Windows Bridge data directory (RT-01).
 */
export function restrictDirectoryToCurrentUser(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true });
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(dirPath, 0o700);
    } catch {}
    return;
  }
  const user = process.env.USERNAME;
  if (!user) return;
  try {
    execFileSync(
      'icacls',
      [dirPath, '/inheritance:r', '/grant:r', `${user}:(OI)(CI)F`],
      { stdio: 'ignore', windowsHide: true }
    );
  } catch {
    // Non-fatal if icacls is restricted in sandboxed test env
  }
}

export class EventJournal {
  private headSeq = 0;
  private readonly buffer: { envelope: ServerEnvelope; bytes: number }[] = [];
  private totalBytes = 0;

  getHeadSeq(): number {
    return this.headSeq;
  }

  /**
   * Creates a non-incrementing control envelope (for "hello" and "hb.ack" per canonical contract W2).
   */
  makeControlEnvelope<T>(type: string, payload: T, sessionId: string | null = null): ServerEnvelope<T> {
    return {
      v: 1,
      seq: this.headSeq,
      ts: Date.now(),
      sessionId,
      type,
      payload,
    };
  }

  /**
   * Appends an immutable event with a single bridge-wide monotonic seq and pushes into bounded ring buffer.
   */
  append<T>(type: string, payload: T, sessionId: string | null = null): ServerEnvelope<T> {
    this.headSeq += 1;
    const envelope: ServerEnvelope<T> = {
      v: 1,
      seq: this.headSeq,
      ts: Date.now(),
      sessionId,
      type,
      payload,
    };
    const bytes = Buffer.byteLength(JSON.stringify(envelope), 'utf8');
    this.buffer.push({ envelope, bytes });
    this.totalBytes += bytes;

    while (
      this.buffer.length > MAX_RING_EVENTS ||
      (this.totalBytes > MAX_RING_BYTES && this.buffer.length > 1)
    ) {
      const removed = this.buffer.shift();
      if (removed) this.totalBytes -= removed.bytes;
    }
    return envelope;
  }

  /**
   * Returns replayable delta events strictly newer than lastSeq, or null if lastSeq fell behind ring buffer.
   */
  replaySince(lastSeq: number): ServerEnvelope[] | null {
    if (lastSeq < 0 || lastSeq > this.headSeq) return null;
    if (lastSeq === this.headSeq) return [];
    if (this.buffer.length === 0) return null;
    const oldestSeq = this.buffer[0].envelope.seq;
    if (lastSeq + 1 < oldestSeq) {
      return null; // caller should send fresh hello + chat.snapshot
    }
    return this.buffer.filter((e) => e.envelope.seq > lastSeq).map((e) => e.envelope);
  }
}

export interface CachedActiveV2Device {
  record: PairedDeviceRecord;
  pubKeyObj: crypto.KeyObject | null;
}

export class BridgeStorage {
  private db!: DatabaseSync;
  public readonly dbPath: string;
  private txDepth = 0;
  private readonly activeV2DeviceCache = new Map<string, CachedActiveV2Device>();

  constructor(dataDir: string, options?: { skipAcl?: boolean }) {
    if (!options?.skipAcl) {
      restrictDirectoryToCurrentUser(dataDir);
    } else {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    this.dbPath = path.join(dataDir, 'bridge.db');
    this.db = this.openOrRecoverDatabase();
    this.purgeOldRecords();
    this.refreshActiveV2DeviceCache();
  }

  private buildCachedV2Entry(record: PairedDeviceRecord): CachedActiveV2Device {
    let pubKeyObj: crypto.KeyObject | null = null;
    if (record.devicePubKey) {
      try {
        pubKeyObj = validateEcP256SpkiPublicKey(record.devicePubKey);
      } catch {
        pubKeyObj = null;
      }
    }
    return { record, pubKeyObj };
  }

  private refreshActiveV2DeviceCache(): void {
    this.activeV2DeviceCache.clear();
    const rows = this.db
      .prepare("SELECT * FROM devices WHERE auth_scheme = 'ecdsa_p256_v2' AND revoked_at IS NULL")
      .all() as Record<string, unknown>[];
    for (const r of rows) {
      const rec = this.mapDeviceRow(r);
      if (rec.deviceId) {
        this.activeV2DeviceCache.set(rec.deviceId, this.buildCachedV2Entry(rec));
      }
    }
  }

  /**
   * O(1) in-memory check for active v2 device IDs (RT-01 / CB-11 / RT-V1010-05),
   * keeping SQLite strictly behind the per-deviceId / unknown ARL2 verify budget.
   */
  hasActiveV2DeviceInCache(deviceId: string): boolean {
    return this.activeV2DeviceCache.has(deviceId);
  }

  /**
   * O(1) in-memory active v2 device record + pre-parsed ECDSA P-256 `KeyObject` cache
   * (RT-V1010-05): eliminates SQLite reads and SPKI re-parsing on ARL2 auth hot paths.
   */
  getActiveV2DeviceCacheEntry(deviceId: string): CachedActiveV2Device | null {
    return this.activeV2DeviceCache.get(deviceId) ?? null;
  }

  private openOrRecoverDatabase(): DatabaseSync {
    const attemptOpen = (): DatabaseSync => {
      const handle = new DatabaseSync(this.dbPath);
      try {
        handle.exec('PRAGMA journal_mode = WAL;');
        handle.exec('PRAGMA foreign_keys = ON;');
        this.db = handle;
        this.initSchema();
        return handle;
      } catch (err) {
        try {
          handle.close();
        } catch {}
        throw err;
      }
    };

    try {
      return attemptOpen();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? '');
      const isCorrupt =
        /not a database|malformed|SQLITE_NOTADB|SQLITE_CORRUPT|disk image|file is encrypted/i.test(msg);
      if (!isCorrupt || !fs.existsSync(this.dbPath)) {
        throw err;
      }
      // FRT-11: Quarantine corrupt bridge.db + WAL/SHM sidecars so Bridge never enters an infinite boot crash loop
      const stamp = Date.now();
      for (const suffix of ['', '-wal', '-shm']) {
        const src = `${this.dbPath}${suffix}`;
        if (!fs.existsSync(src)) continue;
        try {
          fs.renameSync(src, `${src}.corrupt-${stamp}`);
        } catch {
          try {
            fs.unlinkSync(src);
          } catch {}
        }
      }
      console.warn(
        `[storage] Quarantined corrupted SQLite database (${path.basename(this.dbPath)}.corrupt-${stamp}): ${msg}`
      );
      return attemptOpen();
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS windows (
        window_id TEXT PRIMARY KEY,
        acp_session_id TEXT NOT NULL,
        title TEXT NOT NULL,
        cwd TEXT NOT NULL,
        cwd_display TEXT NOT NULL,
        policy TEXT NOT NULL,
        model TEXT NOT NULL,
        available_models_json TEXT NOT NULL,
        thought_level TEXT NOT NULL,
        available_thoughts_json TEXT NOT NULL,
        unread_count INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        closed INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS messages (
        message_id TEXT PRIMARY KEY,
        window_id TEXT NOT NULL,
        role TEXT NOT NULL,
        text TEXT NOT NULL,
        tool_name TEXT,
        tool_status TEXT,
        diff_json TEXT,
        has_image INTEGER NOT NULL DEFAULT 0,
        attachment_ids_json TEXT,
        thought_meta_json TEXT,
        ls_step_index INTEGER,
        revert_disabled_reason TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER,
        FOREIGN KEY (window_id) REFERENCES windows(window_id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_messages_window_created
        ON messages(window_id, created_at);

      CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        device_name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        auth_scheme TEXT NOT NULL DEFAULT 'bearer_v1',
        device_pub_key TEXT,
        disc_key_dpapi TEXT,
        created_at INTEGER NOT NULL,
        revoked_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS bridge_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        detail TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS artifact_previews (
        artifact_id TEXT PRIMARY KEY,
        real_path TEXT NOT NULL,
        file_name TEXT NOT NULL,
        title TEXT NOT NULL,
        kind TEXT NOT NULL,
        mime_type TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_accessed_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_artifact_previews_accessed
        ON artifact_previews(last_accessed_at);
    `);

    // Idempotent schema migration for pre-v0.2.0 SQLite databases
    const cols = this.db.prepare('PRAGMA table_info(devices)').all() as Array<{ name?: string }>;
    const colNames = new Set(cols.map((c) => String(c.name || '')));
    if (!colNames.has('auth_scheme')) {
      this.db.exec("ALTER TABLE devices ADD COLUMN auth_scheme TEXT NOT NULL DEFAULT 'bearer_v1';");
    }
    if (!colNames.has('device_pub_key')) {
      this.db.exec('ALTER TABLE devices ADD COLUMN device_pub_key TEXT;');
    }
    if (!colNames.has('disc_key_dpapi')) {
      this.db.exec('ALTER TABLE devices ADD COLUMN disc_key_dpapi TEXT;');
    }

    // Idempotent schema migration for v0.5.0 clickable chat photo attachment IDs & v0.5.1 coalesced thought metadata
    const msgCols = this.db.prepare('PRAGMA table_info(messages)').all() as Array<{ name?: string }>;
    const msgColNames = new Set(msgCols.map((c) => String(c.name || '')));
    if (!msgColNames.has('attachment_ids_json')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN attachment_ids_json TEXT;');
    }
    if (!msgColNames.has('thought_meta_json')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN thought_meta_json TEXT;');
    }
    if (!msgColNames.has('updated_at')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN updated_at INTEGER;');
      this.db.exec('UPDATE messages SET updated_at = created_at WHERE updated_at IS NULL;');
    }
    // Idempotent schema migration for v1.0.10 1:1 Desktop Prompt Revert (CB-08)
    if (!msgColNames.has('ls_step_index')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN ls_step_index INTEGER;');
    }
    if (!msgColNames.has('revert_disabled_reason')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN revert_disabled_reason TEXT;');
    }
    this.backfillLegacyUserStepIndices();

    // Idempotent schema migration for v1.0.4 Antigravity Project grouping
    const winCols = this.db.prepare('PRAGMA table_info(windows)').all() as Array<{ name?: string }>;
    const winColNames = new Set(winCols.map((c) => String(c.name || '')));
    if (!winColNames.has('project_key')) {
      this.db.exec('ALTER TABLE windows ADD COLUMN project_key TEXT;');
    }
    if (!winColNames.has('project_name')) {
      this.db.exec('ALTER TABLE windows ADD COLUMN project_name TEXT;');
    }
  }

  /**
   * Idempotent startup backfill for pre-v1.0.10 `msg_<windowId>_u_<stepIdx>` rows (CB-08).
   * Uses an anchored JS regex so window IDs containing `_u_` never misparse.
   */
  private backfillLegacyUserStepIndices(): void {
    const candidates = this.db
      .prepare(
        "SELECT message_id FROM messages WHERE role = 'user' AND ls_step_index IS NULL AND message_id LIKE 'msg_%'"
      )
      .all() as Array<{ message_id?: unknown }>;
    if (candidates.length === 0) return;

    const updates: Array<{ messageId: string; stepIndex: number }> = [];
    for (const row of candidates) {
      const id = typeof row.message_id === 'string' ? row.message_id : '';
      const match = id.match(/^msg_.+_u_(\d+)$/);
      if (!match) continue;
      const idx = Number.parseInt(match[1], 10);
      if (Number.isSafeInteger(idx) && idx >= 0) {
        updates.push({ messageId: id, stepIndex: idx });
      }
    }
    if (updates.length === 0) return;

    this.runInTransaction(() => {
      const stmt = this.db.prepare(
        'UPDATE messages SET ls_step_index = ? WHERE message_id = ? AND ls_step_index IS NULL'
      );
      for (const u of updates) {
        stmt.run(u.stepIndex, u.messageId);
      }
    });
  }

  purgeOldRecords(now = Date.now()): void {
    const cutoff = now - RETENTION_MS;
    this.db.prepare('DELETE FROM messages WHERE created_at < ?').run(cutoff);
    this.db.prepare('DELETE FROM windows WHERE closed = 1 AND updated_at < ?').run(cutoff);
    this.db.prepare('DELETE FROM audit_log WHERE ts < ?').run(cutoff);
    this.db.prepare('DELETE FROM artifact_previews WHERE last_accessed_at < ?').run(cutoff);
    // BRG-23: Gate synchronous VACUUM behind freelist threshold or 7-day cadence to keep startup fast
    try {
      const freelistRow = this.db.prepare('PRAGMA freelist_count;').get() as
        | { freelist_count?: number }
        | undefined;
      const freelistCount = Number(freelistRow?.freelist_count ?? 0);
      const lastVacuumRaw = this.getMeta('last_vacuum_at');
      const lastVacuumAt = lastVacuumRaw ? Number(lastVacuumRaw) : 0;
      const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
      if (freelistCount >= 128 || (lastVacuumAt > 0 && now - lastVacuumAt >= sevenDaysMs)) {
        this.db.exec('VACUUM;');
        this.setMeta('last_vacuum_at', String(now));
      } else if (!lastVacuumRaw) {
        this.setMeta('last_vacuum_at', String(now));
      }
    } catch {}
  }

  upsertArtifactPreview(rec: StoredArtifactPreviewRow): void {
    this.db
      .prepare(
        `INSERT INTO artifact_previews (
          artifact_id, real_path, file_name, title, kind, mime_type, created_at, last_accessed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(artifact_id) DO UPDATE SET
          real_path = excluded.real_path,
          file_name = excluded.file_name,
          title = excluded.title,
          kind = excluded.kind,
          mime_type = excluded.mime_type,
          last_accessed_at = excluded.last_accessed_at`
      )
      .run(
        rec.artifactId,
        rec.realPath,
        rec.fileName,
        rec.title,
        rec.kind,
        rec.mimeType,
        rec.createdAt,
        rec.lastAccessedAt
      );

    const countRow = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM artifact_previews')
      .get() as { cnt?: number } | undefined;
    const total = Number(countRow?.cnt ?? 0);
    if (total > MAX_STORED_ARTIFACT_PREVIEWS) {
      const excess = total - MAX_STORED_ARTIFACT_PREVIEWS;
      this.db
        .prepare(
          `DELETE FROM artifact_previews WHERE artifact_id IN (
             SELECT artifact_id FROM artifact_previews ORDER BY last_accessed_at ASC, rowid ASC LIMIT ?
           )`
        )
        .run(excess);
    }
  }

  getArtifactPreview(artifactId: string): StoredArtifactPreviewRow | null {
    const row = this.db
      .prepare('SELECT * FROM artifact_previews WHERE artifact_id = ?')
      .get(artifactId) as Record<string, unknown> | undefined;
    if (!row) return null;
    const rawKind = String(row.kind || '');
    const kind: ArtifactPreviewKind =
      rawKind === 'html' || rawKind === 'markdown' || rawKind === 'image' ? rawKind : 'markdown';
    return {
      artifactId: String(row.artifact_id),
      realPath: String(row.real_path),
      fileName: String(row.file_name),
      title: String(row.title),
      kind,
      mimeType: String(row.mime_type),
      createdAt: Number(row.created_at),
      lastAccessedAt: Number(row.last_accessed_at),
    };
  }

  touchArtifactPreview(artifactId: string, now = Date.now()): void {
    this.db
      .prepare('UPDATE artifact_previews SET last_accessed_at = ? WHERE artifact_id = ?')
      .run(now, artifactId);
  }

  deleteArtifactPreview(artifactId: string): void {
    this.db.prepare('DELETE FROM artifact_previews WHERE artifact_id = ?').run(artifactId);
  }

  getMeta(key: string): string | null {
    const row = this.db
      .prepare('SELECT value FROM bridge_meta WHERE key = ?')
      .get(key) as { value?: string } | undefined;
    return row && typeof row.value === 'string' ? row.value : null;
  }

  setMeta(key: string, value: string): void {
    this.db
      .prepare(
        `INSERT INTO bridge_meta (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`
      )
      .run(key, value);
  }

  getCurrentDiscoverySeq(): number {
    const raw = this.getMeta('discovery_seq');
    const n = raw ? Number(raw) : 0;
    return Number.isSafeInteger(n) && n >= 0 ? n : 0;
  }

  nextDiscoverySeq(): number {
    const next = this.getCurrentDiscoverySeq() + 1;
    this.setMeta('discovery_seq', String(next));
    return next;
  }

  /**
   * Strictly monotonic NIP-33 `created_at` integer seconds persisted across rapid restarts
   * so events published within the same wall-clock second always overwrite previous slots on relays.
   */
  nextRelayCreatedAt(nowSec = Math.floor(Date.now() / 1000)): number {
    const raw = this.getMeta('relay_last_created_at');
    const prev = raw ? Number(raw) : 0;
    const safePrev = Number.isSafeInteger(prev) && prev > 0 ? prev : 0;
    const next = Math.max(nowSec, safePrev + 1);
    this.setMeta('relay_last_created_at', String(next));
    return next;
  }

  getPasswordLoginLockState(): { failCount: number; cooldownUntil: number; lockedUntil: number } {
    const raw = this.getMeta('auth_v3_lock_state');
    if (!raw) {
      return { failCount: 0, cooldownUntil: 0, lockedUntil: 0 };
    }
    try {
      const parsed = JSON.parse(raw) as Partial<{
        failCount: number;
        cooldownUntil: number;
        lockedUntil: number;
      }>;
      const failCount =
        typeof parsed.failCount === 'number' && Number.isSafeInteger(parsed.failCount) && parsed.failCount >= 0
          ? parsed.failCount
          : 0;
      const cooldownUntil =
        typeof parsed.cooldownUntil === 'number' && Number.isSafeInteger(parsed.cooldownUntil) && parsed.cooldownUntil >= 0
          ? parsed.cooldownUntil
          : 0;
      const lockedUntil =
        typeof parsed.lockedUntil === 'number' && Number.isSafeInteger(parsed.lockedUntil) && parsed.lockedUntil >= 0
          ? parsed.lockedUntil
          : 0;
      return { failCount, cooldownUntil, lockedUntil };
    } catch {
      return { failCount: 0, cooldownUntil: 0, lockedUntil: 0 };
    }
  }

  setPasswordLoginLockState(state: {
    failCount: number;
    cooldownUntil: number;
    lockedUntil: number;
  }): void {
    this.setMeta(
      'auth_v3_lock_state',
      JSON.stringify({
        failCount: Math.max(0, Math.floor(state.failCount)),
        cooldownUntil: Math.max(0, Math.floor(state.cooldownUntil)),
        lockedUntil: Math.max(0, Math.floor(state.lockedUntil)),
      })
    );
  }

  resetPasswordLoginLockState(): void {
    this.setPasswordLoginLockState({ failCount: 0, cooldownUntil: 0, lockedUntil: 0 });
  }

  upsertWindow(win: StoredWindowRow): void {
    const nowMs = Math.trunc(Date.now());
    const createdAt = sanitizeEpochMs(win.createdAt, nowMs);
    const updatedAt = sanitizeEpochMs(win.updatedAt, nowMs);
    this.db
      .prepare(
        `INSERT INTO windows (
          window_id, acp_session_id, title, cwd, cwd_display, project_key, project_name, policy, model,
          available_models_json, thought_level, available_thoughts_json,
          unread_count, created_at, updated_at, closed
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(window_id) DO UPDATE SET
          acp_session_id = excluded.acp_session_id,
          title = excluded.title,
          cwd = excluded.cwd,
          cwd_display = excluded.cwd_display,
          project_key = excluded.project_key,
          project_name = excluded.project_name,
          policy = excluded.policy,
          model = excluded.model,
          available_models_json = excluded.available_models_json,
          thought_level = excluded.thought_level,
          available_thoughts_json = excluded.available_thoughts_json,
          unread_count = excluded.unread_count,
          updated_at = excluded.updated_at,
          closed = excluded.closed`
      )
      .run(
        win.windowId,
        win.acpSessionId,
        win.title,
        win.cwd,
        win.cwdDisplay,
        win.projectKey ?? null,
        win.projectName ?? null,
        win.policy,
        win.model,
        JSON.stringify(win.availableModels),
        win.thoughtLevel,
        JSON.stringify(win.availableThoughtLevels),
        win.unreadCount,
        createdAt,
        updatedAt,
        win.closed ? 1 : 0
      );
  }

  getWindow(windowId: string): StoredWindowRow | null {
    const row = this.db
      .prepare('SELECT * FROM windows WHERE window_id = ? AND closed = 0')
      .get(windowId) as Record<string, unknown> | undefined;
    return row ? this.mapWindowRow(row) : null;
  }

  getWindowIncludingClosed(windowId: string): StoredWindowRow | null {
    const row = this.db
      .prepare('SELECT * FROM windows WHERE window_id = ?')
      .get(windowId) as Record<string, unknown> | undefined;
    return row ? this.mapWindowRow(row) : null;
  }

  listOpenWindows(): StoredWindowRow[] {
    const rows = this.db
      .prepare('SELECT * FROM windows WHERE closed = 0 ORDER BY updated_at DESC')
      .all() as Record<string, unknown>[];
    return rows.map((r) => this.mapWindowRow(r));
  }

  markWindowClosed(windowId: string): void {
    this.db
      .prepare('UPDATE windows SET closed = 1, updated_at = ? WHERE window_id = ?')
      .run(Date.now(), windowId);
  }

  hasMessage(messageId: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS ok FROM messages WHERE message_id = ?')
      .get(messageId) as { ok?: number } | undefined;
    return Boolean(row?.ok === 1);
  }

  saveMessage(windowId: string, msg: ChatMessageDto): void {
    const attachmentIdsJson =
      Array.isArray(msg.attachmentIds) && msg.attachmentIds.length > 0
        ? JSON.stringify(msg.attachmentIds)
        : null;
    const validThoughtSteps = Array.isArray(msg.thoughtSteps)
      ? msg.thoughtSteps.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
      : [];
    const cleanThoughtSummary =
      typeof msg.thoughtSummary === 'string' && msg.thoughtSummary.trim().length > 0
        ? msg.thoughtSummary.trim()
        : undefined;
    const cleanThoughtStepCount =
      typeof msg.thoughtStepCount === 'number' &&
      Number.isInteger(msg.thoughtStepCount) &&
      msg.thoughtStepCount > 0
        ? msg.thoughtStepCount
        : undefined;
    const thoughtMetaJson =
      cleanThoughtSummary !== undefined ||
      cleanThoughtStepCount !== undefined ||
      validThoughtSteps.length > 0
        ? JSON.stringify({
            ...(cleanThoughtSummary !== undefined ? { summary: cleanThoughtSummary } : {}),
            ...(cleanThoughtStepCount !== undefined ? { stepCount: cleanThoughtStepCount } : {}),
            ...(validThoughtSteps.length > 0 ? { steps: validThoughtSteps } : {}),
          })
        : null;
    const nowMs = Math.trunc(Date.now());
    const createdAt = sanitizeEpochMs(msg.createdAt, nowMs);
    const rawUpdated =
      msg.updatedAt === undefined || msg.updatedAt === null
        ? createdAt
        : sanitizeEpochMs(msg.updatedAt, nowMs);
    const updatedAt = Math.max(createdAt, rawUpdated);
    const lsStepIndex =
      typeof msg.lsStepIndex === 'number' && Number.isSafeInteger(msg.lsStepIndex) && msg.lsStepIndex >= 0
        ? msg.lsStepIndex
        : null;
    const revertDisabledReason =
      typeof msg.revertDisabledReason === 'string' && msg.revertDisabledReason.trim().length > 0
        ? msg.revertDisabledReason.trim().slice(0, 240)
        : null;
    this.db
      .prepare(
        `INSERT INTO messages (
          message_id, window_id, role, text, tool_name, tool_status, diff_json, has_image,
          attachment_ids_json, thought_meta_json, ls_step_index, revert_disabled_reason, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(message_id) DO UPDATE SET
          text = excluded.text,
          tool_status = excluded.tool_status,
          diff_json = excluded.diff_json,
          attachment_ids_json = COALESCE(excluded.attachment_ids_json, messages.attachment_ids_json),
          thought_meta_json = COALESCE(excluded.thought_meta_json, messages.thought_meta_json),
          ls_step_index = COALESCE(excluded.ls_step_index, messages.ls_step_index),
          revert_disabled_reason = COALESCE(excluded.revert_disabled_reason, messages.revert_disabled_reason),
          updated_at = MAX(COALESCE(messages.updated_at, messages.created_at), excluded.updated_at)`
      )
      .run(
        msg.messageId,
        windowId,
        msg.role,
        msg.text,
        msg.toolName ?? null,
        msg.toolStatus ?? null,
        msg.diff ? JSON.stringify(msg.diff) : null,
        msg.hasImage ? 1 : 0,
        attachmentIdsJson,
        thoughtMetaJson,
        lsStepIndex,
        revertDisabledReason,
        createdAt,
        updatedAt
      );
  }

  getMessageById(windowId: string, messageId: string): ChatMessageDto | null {
    const row = this.db
      .prepare('SELECT * FROM messages WHERE window_id = ? AND message_id = ?')
      .get(windowId, messageId) as Record<string, unknown> | undefined;
    return row ? this.mapMessageRow(row) : null;
  }

  updateMessageRevertMeta(
    windowId: string,
    messageId: string,
    lsStepIndex: number | null,
    revertDisabledReason?: string | null
  ): boolean {
    const cleanStep =
      typeof lsStepIndex === 'number' && Number.isSafeInteger(lsStepIndex) && lsStepIndex >= 0
        ? lsStepIndex
        : null;
    const cleanReason =
      revertDisabledReason === undefined
        ? undefined
        : typeof revertDisabledReason === 'string' && revertDisabledReason.trim().length > 0
          ? revertDisabledReason.trim().slice(0, 240)
          : null;

    if (cleanReason === undefined) {
      const res = this.db
        .prepare(
          'UPDATE messages SET ls_step_index = COALESCE(?, ls_step_index) WHERE window_id = ? AND message_id = ?'
        )
        .run(cleanStep, windowId, messageId);
      return Number(res.changes) > 0;
    }
    const res = this.db
      .prepare(
        'UPDATE messages SET ls_step_index = COALESCE(?, ls_step_index), revert_disabled_reason = ? WHERE window_id = ? AND message_id = ?'
      )
      .run(cleanStep, cleanReason, windowId, messageId);
    return Number(res.changes) > 0;
  }

  /**
   * Hybrid revert truncation (CB-08): deletes the anchor message plus all messages with
   * `ls_step_index >= anchorStepIndex` OR (when `ls_step_index IS NULL`) ordered at/after
   * the anchor by `(created_at, rowid)` — NEVER relying on raw `rowid >= anchorRowid` alone!
   */
  deleteMessagesFromRevertAnchor(
    windowId: string,
    anchorMessageId: string,
    anchorStepIndex: number
  ): number {
    return this.runInTransaction(() => {
      const anchor = this.db
        .prepare('SELECT rowid AS _rid, created_at FROM messages WHERE window_id = ? AND message_id = ?')
        .get(windowId, anchorMessageId) as { _rid?: number; created_at?: number } | undefined;
      if (!anchor || typeof anchor._rid !== 'number' || typeof anchor.created_at !== 'number') {
        const resFallback = this.db
          .prepare(
            'DELETE FROM messages WHERE window_id = ? AND (message_id = ? OR (ls_step_index IS NOT NULL AND ls_step_index >= ?))'
          )
          .run(windowId, anchorMessageId, anchorStepIndex);
        return Number(resFallback.changes);
      }
      const res = this.db
        .prepare(
          `DELETE FROM messages
           WHERE window_id = ?
             AND (
               message_id = ?
               OR (ls_step_index IS NOT NULL AND ls_step_index >= ?)
               OR (ls_step_index IS NULL AND (created_at > ? OR (created_at = ? AND rowid >= ?)))
             )`
        )
        .run(windowId, anchorMessageId, anchorStepIndex, anchor.created_at, anchor.created_at, anchor._rid);
      return Number(res.changes);
    });
  }

  private mapMessageRow(r: Record<string, unknown>): ChatMessageDto {
    let attachmentIds: string[] | undefined;
    if (typeof r.attachment_ids_json === 'string' && r.attachment_ids_json.trim()) {
      try {
        const parsed = JSON.parse(r.attachment_ids_json);
        if (Array.isArray(parsed)) {
          const valid = parsed.filter((x): x is string => typeof x === 'string' && x.length > 0);
          if (valid.length > 0) attachmentIds = valid;
        }
      } catch {}
    }
    let thoughtSummary: string | undefined;
    let thoughtStepCount: number | undefined;
    let thoughtSteps: string[] | undefined;
    if (typeof r.thought_meta_json === 'string' && r.thought_meta_json.trim()) {
      try {
        const parsed = JSON.parse(r.thought_meta_json) as {
          summary?: unknown;
          stepCount?: unknown;
          steps?: unknown;
        };
        if (typeof parsed.summary === 'string' && parsed.summary.trim()) {
          thoughtSummary = parsed.summary.trim();
        }
        if (
          typeof parsed.stepCount === 'number' &&
          Number.isInteger(parsed.stepCount) &&
          parsed.stepCount > 0
        ) {
          thoughtStepCount = parsed.stepCount;
        }
        if (Array.isArray(parsed.steps)) {
          const valid = parsed.steps.filter(
            (x): x is string => typeof x === 'string' && x.trim().length > 0
          );
          if (valid.length > 0) thoughtSteps = valid;
        }
      } catch {}
    }
    const nowMs = Math.trunc(Date.now());
    const createdAt = sanitizeEpochMs(Number(r.created_at), nowMs);
    const rawUpdated =
      r.updated_at === null || r.updated_at === undefined
        ? createdAt
        : sanitizeEpochMs(Number(r.updated_at), createdAt);
    const updatedAt = Math.max(createdAt, rawUpdated);
    const lsStepIndex =
      r.ls_step_index !== null &&
      r.ls_step_index !== undefined &&
      Number.isSafeInteger(Number(r.ls_step_index)) &&
      Number(r.ls_step_index) >= 0
        ? Number(r.ls_step_index)
        : undefined;
    const revertDisabledReason =
      typeof r.revert_disabled_reason === 'string' && r.revert_disabled_reason.trim().length > 0
        ? r.revert_disabled_reason.trim()
        : undefined;
    return {
      messageId: String(r.message_id),
      role: r.role as ChatMessageDto['role'],
      text: String(r.text),
      isStreaming: false,
      toolName: r.tool_name ? String(r.tool_name) : null,
      toolStatus: r.tool_status ? String(r.tool_status) : null,
      diff: r.diff_json ? (JSON.parse(String(r.diff_json)) as DiffDto) : null,
      hasImage: Number(r.has_image) === 1,
      ...(attachmentIds ? { attachmentIds } : {}),
      ...(thoughtSummary !== undefined ? { thoughtSummary } : {}),
      ...(thoughtStepCount !== undefined ? { thoughtStepCount } : {}),
      ...(thoughtSteps !== undefined ? { thoughtSteps } : {}),
      ...(lsStepIndex !== undefined ? { lsStepIndex } : {}),
      ...(revertDisabledReason !== undefined ? { revertDisabledReason } : {}),
      createdAt,
      updatedAt,
    };
  }

  getRecentMessages(windowId: string, limit = 80): ChatMessageDto[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM (
           SELECT rowid AS _rid, * FROM messages WHERE window_id = ? ORDER BY created_at DESC, _rid DESC LIMIT ?
         ) ORDER BY created_at ASC, _rid ASC`
      )
      .all(windowId, limit) as Record<string, unknown>[];

    return rows.map((r) => this.mapMessageRow(r));
  }

  saveDevice(rec: PairedDeviceRecord): void {
    const scheme: DeviceAuthScheme = rec.authScheme ?? 'bearer_v1';
    this.db
      .prepare(
        `INSERT INTO devices (
          device_id, device_name, token_hash, auth_scheme, device_pub_key, disc_key_dpapi, created_at, revoked_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        rec.deviceId,
        rec.deviceName,
        rec.tokenHash,
        scheme,
        rec.devicePubKey ?? null,
        rec.discKeyDpapi ?? null,
        rec.createdAt,
        rec.revokedAt
      );
    if (scheme === 'ecdsa_p256_v2' && rec.revokedAt === null) {
      this.activeV2DeviceCache.set(
        rec.deviceId,
        this.buildCachedV2Entry({ ...rec, authScheme: scheme })
      );
    } else {
      this.activeV2DeviceCache.delete(rec.deviceId);
    }
  }

  findActiveDeviceByTokenHash(tokenHash: string): PairedDeviceRecord | null {
    const row = this.db
      .prepare(
        "SELECT * FROM devices WHERE token_hash = ? AND auth_scheme = 'bearer_v1' AND revoked_at IS NULL"
      )
      .get(tokenHash) as Record<string, unknown> | undefined;
    return row ? this.mapDeviceRow(row) : null;
  }

  findActiveDeviceById(deviceId: string): PairedDeviceRecord | null {
    const row = this.db
      .prepare('SELECT * FROM devices WHERE device_id = ? AND revoked_at IS NULL')
      .get(deviceId) as Record<string, unknown> | undefined;
    return row ? this.mapDeviceRow(row) : null;
  }

  isDeviceActive(deviceId: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS ok FROM devices WHERE device_id = ? AND revoked_at IS NULL')
      .get(deviceId) as { ok?: number } | undefined;
    return Boolean(row?.ok === 1);
  }

  countActiveV2Devices(): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM devices WHERE auth_scheme = 'ecdsa_p256_v2' AND revoked_at IS NULL")
      .get() as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  findOldestActiveV2Device(): PairedDeviceRecord | null {
    const row = this.db
      .prepare(
        "SELECT * FROM devices WHERE auth_scheme = 'ecdsa_p256_v2' AND revoked_at IS NULL ORDER BY created_at ASC, rowid ASC LIMIT 1"
      )
      .get() as Record<string, unknown> | undefined;
    return row ? this.mapDeviceRow(row) : null;
  }

  listDevices(): PairedDeviceRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM devices ORDER BY created_at DESC')
      .all() as Record<string, unknown>[];
    return rows.map((r) => this.mapDeviceRow(r));
  }

  revokeDevice(deviceId: string): boolean {
    const res = this.db
      .prepare('UPDATE devices SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL')
      .run(Date.now(), deviceId);
    this.activeV2DeviceCache.delete(deviceId);
    return Number(res.changes) > 0;
  }

  revokeLegacyBearerDevices(): number {
    const res = this.db
      .prepare(
        "UPDATE devices SET revoked_at = ? WHERE auth_scheme = 'bearer_v1' AND revoked_at IS NULL"
      )
      .run(Date.now());
    this.refreshActiveV2DeviceCache();
    return Number(res.changes);
  }

  revokeAllDevices(): number {
    const res = this.db
      .prepare('UPDATE devices SET revoked_at = ? WHERE revoked_at IS NULL')
      .run(Date.now());
    this.activeV2DeviceCache.clear();
    return Number(res.changes);
  }

  appendAudit(eventType: string, actor: string, detail: string): void {
    this.db
      .prepare('INSERT INTO audit_log (ts, event_type, actor, detail) VALUES (?, ?, ?, ?)')
      .run(Date.now(), eventType, actor, detail.slice(0, 1000));
  }

  runInTransaction<T>(fn: () => T): T {
    if (this.txDepth > 0) {
      return fn();
    }
    this.txDepth += 1;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {}
      throw err;
    } finally {
      this.txDepth -= 1;
    }
  }

  close(): void {
    this.db.close();
  }

  private mapDeviceRow(row: Record<string, unknown>): PairedDeviceRecord {
    const rawScheme = String(row.auth_scheme || 'bearer_v1');
    const authScheme: DeviceAuthScheme =
      rawScheme === 'ecdsa_p256_v2' ? 'ecdsa_p256_v2' : 'bearer_v1';
    return {
      deviceId: String(row.device_id),
      deviceName: String(row.device_name),
      tokenHash: String(row.token_hash),
      authScheme,
      devicePubKey: row.device_pub_key ? String(row.device_pub_key) : null,
      discKeyDpapi: row.disc_key_dpapi ? String(row.disc_key_dpapi) : null,
      createdAt: Number(row.created_at),
      revokedAt: row.revoked_at === null ? null : Number(row.revoked_at),
    };
  }

  private mapWindowRow(r: Record<string, unknown>): StoredWindowRow {
    const nowMs = Math.trunc(Date.now());
    const createdAt = sanitizeEpochMs(Number(r.created_at), nowMs);
    const updatedAt = sanitizeEpochMs(Number(r.updated_at), createdAt);
    return {
      windowId: String(r.window_id),
      acpSessionId: String(r.acp_session_id),
      title: String(r.title),
      cwd: String(r.cwd),
      cwdDisplay: String(r.cwd_display),
      projectKey: typeof r.project_key === 'string' && r.project_key.trim() ? r.project_key.trim() : null,
      projectName: typeof r.project_name === 'string' && r.project_name.trim() ? r.project_name.trim() : null,
      policy: r.policy as PolicyPreset,
      model: String(r.model),
      availableModels: JSON.parse(String(r.available_models_json)) as NamedOptionDto[],
      thoughtLevel: String(r.thought_level),
      availableThoughtLevels: JSON.parse(String(r.available_thoughts_json)) as NamedOptionDto[],
      unreadCount: Number(r.unread_count),
      createdAt,
      updatedAt,
      closed: Number(r.closed) === 1,
    };
  }
}

export function toWindowSummaryDto(
  row: StoredWindowRow,
  runState: 'idle' | 'running'
): WindowSummaryDto {
  return {
    windowId: row.windowId,
    title: row.title,
    cwdDisplay: row.cwdDisplay,
    projectKey: row.projectKey ?? null,
    projectName: row.projectName ?? null,
    model: row.model,
    availableModels: row.availableModels,
    thoughtLevel: row.thoughtLevel,
    availableThoughtLevels: row.availableThoughtLevels,
    policy: row.policy,
    runState,
    unreadCount: row.unreadCount,
    updatedAt: row.updatedAt,
  };
}
