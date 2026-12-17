import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';
import { MAX_PROMPT_ATTACHMENTS } from './attachments.js';
import type { Redactor } from './redactor.js';
import type { NamedOptionDto, PolicyPreset, RevertFileAction } from './types.js';

const DEFAULT_DISCOVER_RETRY_COUNT = 5;
const DEFAULT_DISCOVER_RETRY_DELAY_MS = 1_200;
const DEFAULT_PERMISSION_CACHE_TTL_MS = 5_000;
const MAX_CONNECT_FRAME_BYTES = 16 * 1024 * 1024; // 16 MiB safety cap per frame
const MAX_SUMMARIES_PER_FRAME = 2_000;
const MAX_CASCADE_ID_LENGTH = 128;
const RESERVED_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const UNARY_TIMEOUT_MS = 15_000;
const MEDIA_UNARY_TIMEOUT_MS = 30_000;
const STATUS_TIMEOUT_MS = 8_000;

function sanitizeCascadeId(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_CASCADE_ID_LENGTH) return '';
  if (RESERVED_PROTO_KEYS.has(trimmed)) return '';
  return trimmed;
}

const SENSITIVE_HOME_DIRS = [
  '.ssh',
  '.gnupg',
  '.aws',
  '.kube',
  '.gemini',
  '.claude',
  'AppData',
];

export type DesktopPermissionPreset =
  | 'AGENT_PERMISSION_PRESET_REQUEST_REVIEW'
  | 'AGENT_PERMISSION_PRESET_DEFAULT'
  | 'AGENT_PERMISSION_PRESET_AUTO'
  | 'AGENT_PERMISSION_PRESET_VETTED'
  | 'AGENT_PERMISSION_PRESET_TURBO'
  | 'AGENT_PERMISSION_PRESET_UNSPECIFIED'
  | 'AGENT_PERMISSION_PRESET_NONE'
  | string;

export interface DesktopPermissionSettings {
  globalPreset: DesktopPermissionPreset;
  globalArtifactReviewMode?: string;
}

export interface DesktopHubEndpoint {
  pid: number;
  httpPort: number;
  httpsPort: number;
  lsVersion: string;
  csrfToken: string;
  filePath: string;
}

export interface DesktopAvailableModelEntry {
  key: string;
  baseModel: string;
  thoughtLevel: string | null;
  displayName: string;
  modelEnum: string;
  supportsImages: boolean;
  supportsThinking: boolean;
}

export interface DesktopProjectEntry {
  projectId: string;
  name: string;
  folderUris: string[];
}

export interface DesktopConversationSummary {
  cascadeId: string;
  title: string;
  summary: string;
  updatedAtMs: number;
  createdAtMs: number;
  runState: 'idle' | 'running';
  workspaceUris: string[];
  archived: boolean;
  parentConversationId: string | null;
  projectId?: string | null;
  /** Raw Desktop LS metadata for ghost/blank-tab filtering (v1.0.10) */
  source?: string | null;
  stepCount?: number | null;
  hasExplicitTimestamp?: boolean;
  hasRealTitleOrSummary?: boolean;
  isHollowTombstone?: boolean;
}

export interface DesktopListConversationsResult {
  items: DesktopConversationSummary[];
  /** True ONLY when pagination ended cleanly with empty nextPageToken, zero errors, and no cap hit (CB-04). */
  complete: boolean;
}

export interface DesktopRevertDiffLine {
  text: string;
  type: 'insert' | 'delete' | 'unchanged';
}

export interface DesktopRawRevertFilePreview {
  fileUri: string;
  action: RevertFileAction;
  hasDiff: boolean;
  addedLines: number | null;
  removedLines: number | null;
  unifiedDiffPreview: string | null;
}

export function isHollowDesktopSummary(input: {
  hasExplicitTimestamp: boolean;
  hasRealTitleOrSummary: boolean;
  stepCount: number | null;
  runState: 'idle' | 'running';
}): boolean {
  return (
    !input.hasExplicitTimestamp &&
    !input.hasRealTitleOrSummary &&
    (input.stepCount === null || input.stepCount <= 0) &&
    input.runState !== 'running'
  );
}

export function isUnstartedBlankDesktopSummary(summary: DesktopConversationSummary): boolean {
  if (summary.isHollowTombstone) return true;
  if (summary.runState === 'running') return false;
  if (summary.hasRealTitleOrSummary === true) return false;
  if (typeof summary.stepCount === 'number' && summary.stepCount > 0) return false;
  const titleNorm = (summary.title || '').trim();
  const hasNonDefaultTitle = Boolean(titleNorm && !isDefaultConversationTitle(titleNorm));
  if (hasNonDefaultTitle || Boolean(summary.summary?.trim())) return false;
  return summary.updatedAtMs <= 0 || summary.updatedAtMs === summary.createdAtMs;
}

export function normalizeRevertActionType(raw: unknown): RevertFileAction {
  if (raw === 2 || raw === '2' || raw === 'CODE_REVERT_ACTION_TYPE_CREATE' || raw === 'create') {
    return 'create';
  }
  if (raw === 3 || raw === '3' || raw === 'CODE_REVERT_ACTION_TYPE_DELETE' || raw === 'delete') {
    return 'delete';
  }
  return 'modify';
}

export function normalizeUnifiedDiffLineType(raw: unknown): 'insert' | 'delete' | 'unchanged' {
  if (raw === 1 || raw === '1' || raw === 'UNIFIED_DIFF_LINE_TYPE_INSERT') {
    return 'insert';
  }
  if (raw === 2 || raw === '2' || raw === 'UNIFIED_DIFF_LINE_TYPE_DELETE') {
    return 'delete';
  }
  return 'unchanged';
}

const MAX_REVERT_DIFF_PREVIEW_LINES = 120;
const MAX_REVERT_DIFF_PREVIEW_BYTES = 8 * 1024;
const REVERT_DIFF_CONTEXT_LINES = 3;

/**
 * Counts insertions/deletions across ALL diff lines and compacts unchanged runs into +/-3-line
 * unified-diff hunks bounded to <=120 lines and <=8 KiB UTF-8 per file (v1.0.10 CB-07).
 */
export function compactUnifiedDiffPreview(lines: DesktopRevertDiffLine[]): {
  addedLines: number;
  removedLines: number;
  unifiedDiffPreview: string;
} {
  let addedLines = 0;
  let removedLines = 0;
  const changedIndices: number[] = [];
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].type;
    if (t === 'insert') {
      addedLines += 1;
      changedIndices.push(i);
    } else if (t === 'delete') {
      removedLines += 1;
      changedIndices.push(i);
    }
  }

  const outLines: string[] = [];
  let truncated = false;
  let usedBytes = 0;
  const pushBounded = (lineText: string): boolean => {
    if (outLines.length >= MAX_REVERT_DIFF_PREVIEW_LINES) {
      truncated = true;
      return false;
    }
    const clean = lineText.replace(/\r?\n/g, ' ');
    const lineBytes = Buffer.byteLength(clean, 'utf8') + 1;
    if (usedBytes + lineBytes > MAX_REVERT_DIFF_PREVIEW_BYTES) {
      truncated = true;
      return false;
    }
    outLines.push(clean);
    usedBytes += lineBytes;
    return true;
  };

  const formatLine = (line: DesktopRevertDiffLine): string => {
    const prefix = line.type === 'insert' ? '+' : line.type === 'delete' ? '-' : ' ';
    return `${prefix}${line.text}`;
  };

  if (changedIndices.length === 0) {
    const cap = Math.min(lines.length, 40);
    for (let i = 0; i < cap; i++) {
      if (!pushBounded(formatLine(lines[i]))) break;
    }
    if (lines.length > cap) truncated = true;
  } else {
    // Merge overlapping [idx - 3, idx + 3] ranges
    const ranges: Array<[number, number]> = [];
    for (const idx of changedIndices) {
      const start = Math.max(0, idx - REVERT_DIFF_CONTEXT_LINES);
      const end = Math.min(lines.length - 1, idx + REVERT_DIFF_CONTEXT_LINES);
      if (ranges.length > 0 && start <= ranges[ranges.length - 1][1] + 1) {
        ranges[ranges.length - 1][1] = Math.max(ranges[ranges.length - 1][1], end);
      } else {
        ranges.push([start, end]);
      }
    }
    for (let rIdx = 0; rIdx < ranges.length; rIdx++) {
      const [start, end] = ranges[rIdx];
      if (rIdx > 0 || start > 0) {
        if (!pushBounded(`@@ -${start + 1} @@`)) break;
      }
      let hitLimit = false;
      for (let i = start; i <= end; i++) {
        if (!pushBounded(formatLine(lines[i]))) {
          hitLimit = true;
          break;
        }
      }
      if (hitLimit) break;
    }
    if (!truncated && ranges.length > 0 && ranges[ranges.length - 1][1] < lines.length - 1) {
      pushBounded('...');
    }
  }

  if (truncated) {
    outLines.push('... (diff truncated)');
  }
  return {
    addedLines,
    removedLines,
    unifiedDiffPreview: outLines.join('\n'),
  };
}

export interface DesktopRequestedInteraction {
  trajectoryId: string;
  stepIndex: number;
  kind: 'permission' | 'runCommand' | 'filePermission' | 'mcp' | 'approvalInteraction';
  action: string;
  /**
   * Unredacted raw target kept strictly in Bridge memory for local PathJail verification
   * (RT-SYNC-02); NEVER persist or send over WebSocket.
   */
  rawTarget: string;
  redactedTarget: string;
  actionDescription: string;
  shellName?: string;
  rawRedacted: Record<string, unknown>;
}

export interface DesktopAgentStepSnapshot {
  stepIndex: number;
  type: string;
  status: string;
  userText?: string;
  hasMedia?: boolean;
  plannerResponseText?: string;
  plannerThinkingText?: string;
  plannerFocusHint?: string;
  plannerModel?: string;
  toolName?: string;
  toolStatus?: string;
  toolCommandOrPath?: string;
  diff?: { path: string; oldText: string; newText: string } | null;
  errorMessage?: string | null;
  requestedInteraction?: DesktopRequestedInteraction | null;
  createdAtMs?: number;
  updatedAtMs?: number;
}

export interface DesktopAgentStateSnapshot {
  conversationId: string;
  trajectoryId: string;
  status: 'idle' | 'running' | 'unknown';
  fullyIdle: boolean;
  steps: DesktopAgentStepSnapshot[];
  /**
   * Step indices currently present in this snapshot that have NO requestedInteraction
   * (used to detect concurrent Desktop GUI resolution of pending approvals).
   */
  clearedInteractionStepIndices: number[];
}

export interface DesktopLsPrivilegeCheck {
  allowed: boolean;
  desktopRank: number;
  windowRank: number;
  desktopPreset: string;
  reason: string | null;
}

export interface DesktopLsClientOptions {
  redactor: Redactor;
  daemonDir?: string;
  expectedLsBinDir?: string;
  antigravityInstallDir?: string;
  userProfile?: string;
  extraDeniedSegments?: string[];
  cliSettingsPath?: string;
  discoverRetryCount?: number;
  discoverRetryDelayMs?: number;
  permissionCacheTtlMs?: number;
  /** Injectable process lookup for unit tests (returns Map<pid, normalizedExecutablePath>). */
  processLookup?: () => Promise<Map<number, string>>;
  /** Injectable mounted drive list for unit tests (e.g. ['C:/', 'D:/']). */
  mountedDrivesProvider?: () => string[];
  /** Optional pre-redaction rewriter for assistant response artifact embeds/links (Feature 6). */
  rewriteAssistantArtifacts?: (rawText: string) => string;
}

export interface ActiveStreamHandle {
  close(): void;
}

// =========================================================================
// Pure Security & Privilege-Ceiling Helpers (RT-SYNC-01 / RT-SYNC-01b)
// =========================================================================

/**
 * Maps Desktop `GetPermissionSettings().globalPreset` to a numeric privilege rank.
 * Unknown, empty, or error states ALWAYS return 99 (fail closed).
 */
export function desktopPresetRank(globalPreset: string | null | undefined): number {
  switch (String(globalPreset || '').trim()) {
    case 'AGENT_PERMISSION_PRESET_REQUEST_REVIEW':
      return 1;
    case 'AGENT_PERMISSION_PRESET_DEFAULT':
      return 2;
    case 'AGENT_PERMISSION_PRESET_AUTO':
    case 'AGENT_PERMISSION_PRESET_VETTED':
      return 3;
    case 'AGENT_PERMISSION_PRESET_TURBO':
      return 4;
    default:
      return 99;
  }
}

/**
 * Maps a phone window's policy + authorized Bridge capabilities to a privilege rank.
 */
export function windowPolicyRank(
  policy: PolicyPreset,
  capabilities: { allowRemoteAuto: boolean; allowRemoteTurbo: boolean }
): number {
  switch (policy) {
    case 'review':
      return 1;
    case 'default':
      return 2;
    case 'auto':
      return capabilities.allowRemoteAuto ? 3 : 2;
    case 'turbo':
      return capabilities.allowRemoteTurbo ? 4 : 2;
  }
}

/**
 * Hard fail-closed privilege-ceiling gate (`#15` §2 / `RT-SYNC-01`).
 * Mutating Desktop RPCs (`StartCascade` / `SendUserCascadeMessage`) are permitted
 * ONLY when `desktopPresetRank <= windowEffectivePolicyRank`.
 */
export function canExecuteOnDesktopLs(
  desktopPreset: string | null | undefined,
  policy: PolicyPreset,
  capabilities: { allowRemoteAuto: boolean; allowRemoteTurbo: boolean }
): DesktopLsPrivilegeCheck {
  const presetStr = String(desktopPreset || 'UNKNOWN');
  const dRank = desktopPresetRank(desktopPreset);
  const wRank = windowPolicyRank(policy, capabilities);
  if (dRank <= wRank) {
    return {
      allowed: true,
      desktopRank: dRank,
      windowRank: wRank,
      desktopPreset: presetStr,
      reason: null,
    };
  }

  let reason: string;
  if (dRank === 4) {
    reason =
      'На ноутбуке включён режим Turbo — для безопасности этот чат выполнен в изолированном режиме. Чтобы сообщения с телефона сразу появлялись в открытом окне Antigravity на ноутбуке, переключите режим в Antigravity на ноутбуке на «Default» или «Request Review» (либо включите Turbo для этого окна).';
  } else if (dRank >= 99) {
    reason =
      'Не удалось подтвердить режим безопасности Antigravity на ноутбуке — чат выполнен в изолированном режиме.';
  } else {
    reason =
      'Режим прав Antigravity на ноутбуке шире выбранного режима этого окна — чат выполнен в изолированном режиме.';
  }

  return {
    allowed: false,
    desktopRank: dRank,
    windowRank: wRank,
    desktopPreset: presetStr,
    reason,
  };
}

/**
 * Derives the initial phone window policy from Desktop's active `globalPreset`,
 * strictly capped by Bridge's verified remote capabilities (`allowRemoteAuto` / `allowRemoteTurbo`).
 */
export function deriveInitialWindowPolicy(
  desktopPreset: string | null | undefined,
  capabilities: { allowRemoteAuto: boolean; allowRemoteTurbo: boolean }
): PolicyPreset {
  switch (String(desktopPreset || '').trim()) {
    case 'AGENT_PERMISSION_PRESET_TURBO':
      return capabilities.allowRemoteTurbo ? 'turbo' : 'default';
    case 'AGENT_PERMISSION_PRESET_AUTO':
    case 'AGENT_PERMISSION_PRESET_VETTED':
      return capabilities.allowRemoteAuto ? 'auto' : 'default';
    case 'AGENT_PERMISSION_PRESET_REQUEST_REVIEW':
      return 'review';
    default:
      return 'default';
  }
}

/**
 * Recognizes empty or default placeholder chat titles that should be omitted on
 * `CreateConversation` and smoothly replaced once Antigravity generates `state.summary`.
 */
export function isDefaultConversationTitle(title: string | null | undefined): boolean {
  const normalized = String(title || '').trim().toLowerCase();
  return (
    !normalized ||
    normalized === 'новый чат' ||
    normalized === 'новый диалог' ||
    normalized === 'new task' ||
    normalized === 'диалог на ноутбуке' ||
    normalized === 'untitled conversation'
  );
}

export function enumerateMountedWindowsDrives(): string[] {
  if (process.platform !== 'win32') {
    return ['/'];
  }
  const drives: string[] = [];
  for (let code = 65; code <= 90; code++) {
    const letter = String.fromCharCode(code);
    const root = `${letter}:\\`;
    try {
      if (fs.existsSync(root)) {
        drives.push(`${letter}:/`);
      }
    } catch {
      // Skip inaccessible drive letters (e.g., empty removable media)
    }
  }
  if (!drives.includes('C:/')) {
    drives.unshift('C:/');
  }
  return drives;
}

export function toForwardSlashPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/\/+$/, '');
}

export function pathToFileUri(localPath: string): string {
  try {
    return pathToFileURL(localPath).href;
  } catch {
    const fwd = localPath.replace(/\\/g, '/');
    return fwd.startsWith('/') ? `file://${fwd}` : `file:///${fwd}`;
  }
}

export function readCliDenyRules(cliSettingsPath?: string, userProfile?: string): string[] {
  const home = userProfile || process.env.USERPROFILE || os.homedir();
  const target =
    cliSettingsPath ?? path.join(home, '.gemini', 'antigravity-cli', 'settings.json');
  if (!fs.existsSync(target)) return [];
  try {
    const rawText = fs.readFileSync(target, 'utf8').replace(/^\uFEFF/, '').trim();
    const parsed = JSON.parse(rawText) as {
      permissions?: { deny?: unknown };
    };
    if (!Array.isArray(parsed?.permissions?.deny)) return [];
    return parsed.permissions.deny.filter((x): x is string => typeof x === 'string' && x.trim().length > 0);
  } catch {
    return [];
  }
}

/**
 * Builds mandatory per-turn `cascadeConfig` injected on EVERY `SendUserCascadeMessage`
 * (`#13` QA #1: effectiveGrants is strictly non-sticky per turn; `#15` §2 defense-in-depth).
 */
export function buildLockedCascadeConfig(options: {
  modelEnum?: string;
  policy: PolicyPreset;
  userProfile?: string;
  extraDeniedSegments?: string[];
  cliDenyRules?: string[];
  mountedDrives?: string[];
}): Record<string, unknown> {
  const home = toForwardSlashPath(options.userProfile || process.env.USERPROFILE || os.homedir());
  const denySet = new Set<string>();

  // Always deny sensitive home directories for both read_file and write_file
  const sensitiveDirs = new Set<string>(SENSITIVE_HOME_DIRS);
  for (const extra of options.extraDeniedSegments ?? []) {
    const cleaned = extra.trim().replace(/^[/\\]+|[/\\]+$/g, '');
    if (cleaned) sensitiveDirs.add(cleaned);
  }
  for (const seg of sensitiveDirs) {
    const full = `${home}/${seg}`;
    denySet.add(`read_file(${full})`);
    denySet.add(`write_file(${full})`);
  }

  // Propagate valid file/command/url/mcp deny grants from CLI settings.json if formatted as action(...)
  for (const rule of options.cliDenyRules ?? []) {
    const trimmed = rule.trim();
    if (/^(?:read_file|write_file|command|unsandboxed|mcp|read_url|download_url|execute_url)\(.+\)$/i.test(trimmed)) {
      denySet.add(trimmed);
    } else if (trimmed.startsWith('.') || /^[A-Za-z0-9_.-]+$/.test(trimmed)) {
      const full = `${home}/${trimmed.replace(/^[/\\]+/, '')}`;
      denySet.add(`read_file(${full})`);
      denySet.add(`write_file(${full})`);
    }
  }

  const plannerConfig: Record<string, unknown> = {};
  if (options.modelEnum) {
    plannerConfig.requestedModel = { model: options.modelEnum };
  }

  if (options.policy === 'turbo') {
    // v0.4.0 (#58 Bug #2): In explicit permanent Turbo mode, do NOT inject .gemini or
    // home-directory effectiveGrants.deny (which permanently poisoned Desktop conversations
    // with "Matches user-configured deny rule"). Keep strict effectiveGrants.deny + ask
    // strictly on non-Turbo (review/default/auto) turns, while keeping MCP disabled (RT-P0-3).
    plannerConfig.toolConfig = {
      mcp: { forceDisable: true },
    };
    return { plannerConfig };
  }

  // Non-Turbo mandatory lockdown (#15 §2):
  // - deny: execute_url(*) (mitigates ExecuteURLAllowOverridesAsk), download_url(*), mcp(*) (RT-P0-3), + sensitive dirs
  // - ask: command(*), unsandboxed(*), read_url(*), + read_file/write_file on all mounted Windows drives + '/'
  denySet.add('execute_url(*)');
  denySet.add('download_url(*)');
  denySet.add('mcp(*)');

  const askSet = new Set<string>(['command(*)', 'unsandboxed(*)', 'read_url(*)']);
  const drives = options.mountedDrives ?? enumerateMountedWindowsDrives();
  for (const d of drives) {
    const norm = d.endsWith('/') ? d : `${d}/`;
    askSet.add(`read_file(${norm})`);
    askSet.add(`write_file(${norm})`);
  }
  askSet.add('read_file(/)');
  askSet.add('write_file(/)');

  plannerConfig.toolConfig = {
    mcp: { forceDisable: true },
    readUrlContent: { forceDisable: true },
    antigravityBrowser: {
      enabled: false,
      enableBrowserSubagentV2: false,
      enableBrowserSubagentWebview: false,
      enableBrowserSubagentAutoInvoke: false,
      disableOpenUrl: true,
      disableReadBrowserPage: true,
    },
    permissionConfig: {
      permissionsV2: true,
      enterpriseConfig: {
        enforceWorkspaceValidation: true,
        enforceUnsandboxedCommandReview: true,
        enforceOutsideWorkspaceFileReview: true,
      },
      effectiveGrants: {
        deny: [...denySet],
        ask: [...askSet],
      },
    },
  };

  return { plannerConfig };
}

// =========================================================================
// Connect Streaming Framing (`application/connect+json`)
// =========================================================================

export function encodeConnectFrame(payload: unknown): Buffer {
  const jsonBuf = Buffer.from(JSON.stringify(payload), 'utf8');
  const envelope = Buffer.allocUnsafe(5 + jsonBuf.length);
  envelope.writeUInt8(0, 0);
  envelope.writeUInt32BE(jsonBuf.length, 1);
  jsonBuf.copy(envelope, 5);
  return envelope;
}

export interface DecodedConnectFrame {
  flags: number;
  isEndStream: boolean;
  json: Record<string, unknown> | null;
  error?: { code?: string; message?: string };
}

/**
 * Stateful decoder for Connect server-streaming 5-byte envelopes:
 *   [flags: uint8, length: uint32BE] + payload[length]
 * Handles arbitrary TCP chunk splits, optional gzip flag (0x01), end-stream trailers (0x02),
 * and enforces a 16 MiB per-frame safety ceiling.
 */
export class ConnectFrameDecoder {
  private acc: Buffer = Buffer.alloc(0);

  push(chunk: Buffer): DecodedConnectFrame[] {
    if (chunk.length === 0) return [];
    this.acc = this.acc.length === 0 ? Buffer.from(chunk) : Buffer.concat([this.acc, chunk]);
    const frames: DecodedConnectFrame[] = [];

    while (this.acc.length >= 5) {
      const flags = this.acc.readUInt8(0);
      const len = this.acc.readUInt32BE(1);
      if (len > MAX_CONNECT_FRAME_BYTES) {
        this.acc = Buffer.alloc(0);
        throw new Error(`Connect frame exceeds safety cap (${len} bytes)`);
      }
      if (this.acc.length < 5 + len) {
        break;
      }

      const rawPayload = this.acc.subarray(5, 5 + len);
      this.acc = this.acc.subarray(5 + len);

      const isCompressed = (flags & 0x01) !== 0;
      const isEndStream = (flags & 0x02) !== 0;

      let text: string;
      try {
        const decodedBuf = isCompressed
          ? zlib.gunzipSync(rawPayload, { maxOutputLength: MAX_CONNECT_FRAME_BYTES })
          : rawPayload;
        text = decodedBuf.toString('utf8');
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code === 'ERR_BUFFER_TOO_LARGE') {
          this.acc = Buffer.alloc(0);
          throw new Error(`Decompressed Connect frame exceeds safety cap (${MAX_CONNECT_FRAME_BYTES} bytes)`);
        }
        frames.push({ flags, isEndStream, json: null });
        continue;
      }

      let parsed: Record<string, unknown> | null = null;
      if (text.trim().length > 0) {
        try {
          parsed = JSON.parse(text) as Record<string, unknown>;
        } catch {
          parsed = null;
        }
      }

      const errObj =
        isEndStream && parsed && typeof parsed.error === 'object' && parsed.error !== null
          ? (parsed.error as { code?: string; message?: string })
          : undefined;

      frames.push({ flags, isEndStream, json: parsed, error: errObj });
    }

    return frames;
  }
}

// =========================================================================
// Default Windows Process Lookup & Model Key Parsing
// =========================================================================

export async function lookupLiveLanguageServerProcesses(): Promise<Map<number, string>> {
  const result = new Map<number, string>();
  if (process.platform !== 'win32') return result;

  return new Promise((resolve) => {
    const psCmd =
      "Get-CimInstance Win32_Process -Filter \"Name='language_server.exe'\" | Select-Object ProcessId,ExecutablePath | ConvertTo-Json -Compress";
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', psCmd],
      { windowsHide: true, timeout: 5_000 },
      (err, stdout) => {
        if (err || !stdout.trim()) {
          resolve(result);
          return;
        }
        try {
          const parsed = JSON.parse(stdout.trim()) as
            | { ProcessId?: unknown; ExecutablePath?: unknown }
            | Array<{ ProcessId?: unknown; ExecutablePath?: unknown }>;
          const list = Array.isArray(parsed) ? parsed : [parsed];
          for (const item of list) {
            const pid = Number(item?.ProcessId);
            const exePath = typeof item?.ExecutablePath === 'string' ? item.ExecutablePath : '';
            if (Number.isInteger(pid) && pid > 0 && exePath) {
              result.set(pid, exePath);
            }
          }
        } catch {
          // Ignore malformed CIM JSON safely
        }
        resolve(result);
      }
    );
  });
}

export interface StaticModelFallbackEntry {
  baseModel: string;
  thoughtLevel: string | null;
  displayName: string;
  /** True for alias/orchestrator enums that resolve cleanly to a base model but should not override primary reverse lookup. */
  isAlias?: boolean;
}

/**
 * Static fallback catalog for known Antigravity `MODEL_PLACEHOLDER_*` and provider model enums.
 * Used whenever live `GetAvailableModels()` has not loaded yet or for persisted `bridge.db` rows
 * so raw `MODEL_PLACEHOLDER_*` identifiers NEVER surface in phone UI (`#58` Bug #1).
 */
export const STATIC_MODEL_ENUM_MAP: Readonly<Record<string, StaticModelFallbackEntry>> = {
  // Gemini 4 Neon
  MODEL_PLACEHOLDER_M532: { baseModel: 'gemini-4-neon', thoughtLevel: 'high', displayName: 'Gemini 4 Neon' },
  MODEL_PLACEHOLDER_M533: { baseModel: 'gemini-4-neon', thoughtLevel: 'medium', displayName: 'Gemini 4 Neon' },
  MODEL_PLACEHOLDER_M534: { baseModel: 'gemini-4-neon', thoughtLevel: 'low', displayName: 'Gemini 4 Neon' },
  MODEL_PLACEHOLDER_M535: { baseModel: 'gemini-4-neon', thoughtLevel: 'xhigh', displayName: 'Gemini 4 Neon' },
  MODEL_PLACEHOLDER_M537: { baseModel: 'gemini-4-neon', thoughtLevel: 'xhigh', displayName: 'Gemini 4 Neon', isAlias: true },
  // Gemini 4 Carbon
  MODEL_PLACEHOLDER_M427: { baseModel: 'gemini-4-carbon', thoughtLevel: 'high', displayName: 'Gemini 4 Carbon' },
  MODEL_PLACEHOLDER_M437: { baseModel: 'gemini-4-carbon', thoughtLevel: 'medium', displayName: 'Gemini 4 Carbon' },
  MODEL_PLACEHOLDER_M438: { baseModel: 'gemini-4-carbon', thoughtLevel: 'low', displayName: 'Gemini 4 Carbon' },
  MODEL_PLACEHOLDER_M667: { baseModel: 'gemini-4-carbon', thoughtLevel: 'high', displayName: 'Gemini 4 Carbon', isAlias: true },
  // Gemini 4 Hydrogen
  MODEL_PLACEHOLDER_M525: { baseModel: 'gemini-4-hydrogen', thoughtLevel: 'high', displayName: 'Gemini 4 Hydrogen' },
  MODEL_PLACEHOLDER_M526: { baseModel: 'gemini-4-hydrogen', thoughtLevel: 'medium', displayName: 'Gemini 4 Hydrogen' },
  MODEL_PLACEHOLDER_M527: { baseModel: 'gemini-4-hydrogen', thoughtLevel: 'low', displayName: 'Gemini 4 Hydrogen' },
  MODEL_PLACEHOLDER_M528: { baseModel: 'gemini-4-hydrogen', thoughtLevel: 'xhigh', displayName: 'Gemini 4 Hydrogen' },
  MODEL_PLACEHOLDER_M530: { baseModel: 'gemini-4-hydrogen', thoughtLevel: 'high', displayName: 'Gemini 4 Hydrogen', isAlias: true },
  MODEL_PLACEHOLDER_M531: { baseModel: 'gemini-4-hydrogen', thoughtLevel: 'xhigh', displayName: 'Gemini 4 Hydrogen', isAlias: true },
  MODEL_PLACEHOLDER_M669: { baseModel: 'gemini-4-hydrogen', thoughtLevel: 'xhigh', displayName: 'Gemini 4 Hydrogen', isAlias: true },
  // Gemini 4 Argon
  MODEL_PLACEHOLDER_M417: { baseModel: 'gemini-4-argon', thoughtLevel: 'high', displayName: 'Gemini 4 Argon' },
  MODEL_PLACEHOLDER_M418: { baseModel: 'gemini-4-argon', thoughtLevel: 'medium', displayName: 'Gemini 4 Argon' },
  MODEL_PLACEHOLDER_M419: { baseModel: 'gemini-4-argon', thoughtLevel: 'low', displayName: 'Gemini 4 Argon' },
  MODEL_PLACEHOLDER_M420: { baseModel: 'gemini-4-argon', thoughtLevel: 'high', displayName: 'Gemini 4 Argon', isAlias: true },
  MODEL_PLACEHOLDER_M421: { baseModel: 'gemini-4-argon', thoughtLevel: 'high', displayName: 'Gemini 4 Argon', isAlias: true },
  MODEL_PLACEHOLDER_M681: { baseModel: 'gemini-4-argon', thoughtLevel: 'high', displayName: 'Gemini 4 Argon', isAlias: true },
  // Claude Opus 5.5
  MODEL_PLACEHOLDER_M400: { baseModel: 'claude-opus-5-5', thoughtLevel: 'low', displayName: 'Claude Opus 5.5' },
  MODEL_PLACEHOLDER_M401: { baseModel: 'claude-opus-5-5', thoughtLevel: 'medium', displayName: 'Claude Opus 5.5' },
  MODEL_PLACEHOLDER_M402: { baseModel: 'claude-opus-5-5', thoughtLevel: 'high', displayName: 'Claude Opus 5.5' },
  // Claude Sonnet 5.5
  MODEL_PLACEHOLDER_M403: { baseModel: 'claude-sonnet-5-5', thoughtLevel: 'low', displayName: 'Claude Sonnet 5.5' },
  MODEL_PLACEHOLDER_M404: { baseModel: 'claude-sonnet-5-5', thoughtLevel: 'medium', displayName: 'Claude Sonnet 5.5' },
  MODEL_PLACEHOLDER_M405: { baseModel: 'claude-sonnet-5-5', thoughtLevel: 'high', displayName: 'Claude Sonnet 5.5' },
  // Gemini 3.8 Flash & Gemini 3 family
  MODEL_PLACEHOLDER_M318: { baseModel: 'gemini-3.8-flash', thoughtLevel: 'high', displayName: 'Gemini 3.8 Flash' },
  MODEL_PLACEHOLDER_M319: { baseModel: 'gemini-3.8-flash', thoughtLevel: 'medium', displayName: 'Gemini 3.8 Flash' },
  MODEL_PLACEHOLDER_M320: { baseModel: 'gemini-3.8-flash', thoughtLevel: 'low', displayName: 'Gemini 3.8 Flash' },
  MODEL_PLACEHOLDER_M322: { baseModel: 'gemini-3.8-flash', thoughtLevel: 'high', displayName: 'Gemini 3.8 Flash', isAlias: true },
  MODEL_PLACEHOLDER_M18: { baseModel: 'gemini-3-flash', thoughtLevel: 'high', displayName: 'Gemini 3 Flash' },
  MODEL_PLACEHOLDER_M50: { baseModel: 'gemini-3.1-flash-lite', thoughtLevel: 'low', displayName: 'Gemini 3.1 Flash Lite' },
  MODEL_PLACEHOLDER_M198: { baseModel: 'gemini-3.5-flash-lite', thoughtLevel: 'low', displayName: 'Gemini 3.5 Flash Lite' },
  // Legacy / Provider enum names
  MODEL_GOOGLE_GEMINI_2_5_FLASH: { baseModel: 'gemini-2.5-flash', thoughtLevel: 'low', displayName: 'Gemini 2.5 Flash' },
  MODEL_GOOGLE_GEMINI_2_5_FLASH_LITE: { baseModel: 'gemini-2.5-flash-lite', thoughtLevel: 'low', displayName: 'Gemini 2.5 Flash Lite' },
  MODEL_GOOGLE_GEMINI_2_5_FLASH_THINKING: { baseModel: 'gemini-2.5-flash', thoughtLevel: 'high', displayName: 'Gemini 2.5 Flash', isAlias: true },
  MODEL_OPENAI_GPT_OSS_120B_MEDIUM: { baseModel: 'gpt-oss-120b', thoughtLevel: 'medium', displayName: 'GPT-OSS 120B' },
};

const INTERNAL_MODEL_KEY_REGEX =
  /^tab_|(?:^|-)image$|(?:^|-)sonar$|(?:^|-)tiered(?:-(?:low|medium|high|xhigh))?$|(?:^|-)orchestrator(?:-[a-z0-9]+)?$|(?:^|-)worker(?:-agy)?$/i;

const PREFERRED_UI_MODEL_ORDER = [
  'gemini-4-neon',
  'gemini-4-carbon',
  'claude-opus-5-5',
  'claude-sonnet-5-5',
  'gemini-4-hydrogen',
  'gemini-4-argon',
  'gemini-3.8-flash',
  'gemini-3-flash',
  'gemini-3.5-flash-lite',
  'gemini-3.1-flash-lite',
  'gpt-oss-120b',
];

export function isRawModelPlaceholder(rawModel: string | null | undefined): boolean {
  const trimmed = String(rawModel ?? '').trim();
  return /^(?:MODEL_PLACEHOLDER_|MODEL_GOOGLE_|MODEL_OPENAI_)/i.test(trimmed);
}

export function cleanModelDisplayName(displayName: string, fallbackBase: string): string {
  const cleaned = displayName
    .replace(/\s*\((?:Low|Medium|High|XHigh|Max|Orchestrator)\)\s*$/i, '')
    .trim();
  return cleaned || fallbackBase;
}

export function splitModelCatalogKey(key: string): { baseModel: string; thoughtLevel: string | null } {
  const trimmed = key.trim();
  // Normalize tiered variants (e.g. gemini-4-hydrogen-tiered-high -> gemini-4-hydrogen + high)
  const tieredMatch = trimmed.match(/^(.+?)-tiered(?:-(low|medium|high|xhigh))?$/i);
  if (tieredMatch) {
    return {
      baseModel: tieredMatch[1],
      thoughtLevel: tieredMatch[2] ? tieredMatch[2].toLowerCase() : null,
    };
  }
  const m = trimmed.match(/^(.+?)-(low|medium|high|xhigh)$/i);
  if (m) {
    return { baseModel: m[1], thoughtLevel: m[2].toLowerCase() };
  }
  return { baseModel: trimmed, thoughtLevel: null };
}

export interface ResolvedHumanModel {
  model: string;
  thoughtLevel: string | null;
  displayName: string | null;
  /** False only if input was an unrecognized MODEL_PLACEHOLDER_* enum and fell back to default. */
  resolved: boolean;
}

/**
 * Bidirectional resolver converting any raw `MODEL_PLACEHOLDER_*` / `MODEL_*` enum or catalog key
 * into clean human family ID + thought level + display name (`#58` Bug #1).
 * Guarantees the returned `model` NEVER begins with `MODEL_PLACEHOLDER_`.
 */
export function resolveHumanModelFromPlaceholder(
  rawModel: string | null | undefined,
  liveEnumMap?: ReadonlyMap<string, DesktopAvailableModelEntry>
): ResolvedHumanModel {
  const trimmed = String(rawModel ?? '').trim();
  if (!trimmed) {
    return { model: 'gemini-4-neon', thoughtLevel: null, displayName: 'Gemini 4 Neon', resolved: false };
  }

  const upper = trimmed.toUpperCase();
  if (liveEnumMap) {
    const live = liveEnumMap.get(upper);
    if (live && !isRawModelPlaceholder(live.baseModel)) {
      return {
        model: live.baseModel,
        thoughtLevel: live.thoughtLevel,
        displayName: cleanModelDisplayName(live.displayName, live.baseModel),
        resolved: true,
      };
    }
  }

  const staticEntry = STATIC_MODEL_ENUM_MAP[upper];
  if (staticEntry) {
    return {
      model: staticEntry.baseModel,
      thoughtLevel: staticEntry.thoughtLevel,
      displayName: staticEntry.displayName,
      resolved: true,
    };
  }

  if (isRawModelPlaceholder(trimmed)) {
    // Unknown future placeholder enum when LS catalog doesn't list it: NEVER leak MODEL_PLACEHOLDER_*!
    return {
      model: 'gemini-4-neon',
      thoughtLevel: null,
      displayName: 'Gemini 4 Neon',
      resolved: false,
    };
  }

  const split = splitModelCatalogKey(trimmed);
  return {
    model: split.baseModel,
    thoughtLevel: split.thoughtLevel,
    displayName: null,
    resolved: true,
  };
}

export const MAX_SAFE_EPOCH_MS = Date.UTC(2100, 0, 1);
const MAX_SAFE_EPOCH_SEC = Math.floor(MAX_SAFE_EPOCH_MS / 1e3);

export function isSafeEpochMs(ms: unknown): ms is number {
  return (
    typeof ms === 'number' &&
    Number.isSafeInteger(ms) &&
    ms > 0 &&
    ms <= MAX_SAFE_EPOCH_MS
  );
}

export function parseTimestampMs(val: unknown, fallback = 0): number {
  const accept = (candidate: number): number => (isSafeEpochMs(candidate) ? candidate : fallback);

  if (typeof val === 'number') {
    if (!Number.isFinite(val) || val <= 0 || val > MAX_SAFE_EPOCH_MS) {
      return fallback;
    }
    return accept(Math.trunc(val));
  }
  if (typeof val === 'string' && val.trim()) {
    const trimmed = val.trim();
    if (/^\d{10,16}$/.test(trimmed)) {
      const num = Number(trimmed);
      if (Number.isSafeInteger(num) && num > 0) {
        const ms = trimmed.length <= 10 ? num * 1000 : num;
        return accept(ms);
      }
      return fallback;
    }
    const ms = Date.parse(trimmed);
    if (Number.isFinite(ms) && ms > 0) {
      return accept(Math.trunc(ms));
    }
    return fallback;
  }
  if (val && typeof val === 'object') {
    const obj = val as { seconds?: unknown; nanos?: unknown };
    const sec = Number(obj.seconds);
    if (!Number.isFinite(sec) || sec <= 0 || sec > MAX_SAFE_EPOCH_SEC) {
      return fallback;
    }
    const rawNanos = obj.nanos === undefined || obj.nanos === null ? 0 : Number(obj.nanos);
    const subMs =
      Number.isFinite(rawNanos) && rawNanos >= 0 && rawNanos < 1e9
        ? Math.trunc(rawNanos / 1e6)
        : 0;
    const ms = Math.trunc(sec * 1e3) + subMs;
    return accept(ms);
  }
  return fallback;
}

export function extractTargetFromInteraction(
  rawInteraction: Record<string, unknown>,
  redactor: Redactor,
  trajectoryId: string,
  stepIndex: number
): DesktopRequestedInteraction | null {
  const perm = rawInteraction.permission as Record<string, unknown> | undefined;
  if (perm && typeof perm === 'object') {
    const res = (perm.resource ?? {}) as Record<string, unknown>;
    const action = String(res.action || 'permission');
    const rawTarget = String(res.target || '');
    const actionDescription = redactor.redactString(String(perm.actionDescription || action)).slice(0, 160);
    const shellName = typeof perm.shellName === 'string' ? perm.shellName : undefined;
    return {
      trajectoryId,
      stepIndex,
      kind: 'permission',
      action,
      rawTarget,
      redactedTarget: redactor.redactString(rawTarget).slice(0, 1200),
      actionDescription,
      shellName,
      rawRedacted: redactor.redactValue(rawInteraction),
    };
  }

  const runCmd = rawInteraction.runCommand as Record<string, unknown> | undefined;
  if (runCmd && typeof runCmd === 'object') {
    const rawTarget = String(runCmd.proposedCommandLine || runCmd.commandLine || '');
    return {
      trajectoryId,
      stepIndex,
      kind: 'runCommand',
      action: 'command',
      rawTarget,
      redactedTarget: redactor.redactString(rawTarget).slice(0, 1200),
      actionDescription: 'Run shell command',
      rawRedacted: redactor.redactValue(rawInteraction),
    };
  }

  const filePerm = rawInteraction.filePermission as Record<string, unknown> | undefined;
  if (filePerm && typeof filePerm === 'object') {
    const rawUri = String(filePerm.absolutePathUri || '');
    const rawTarget = stripFileUriPrefix(rawUri);
    return {
      trajectoryId,
      stepIndex,
      kind: 'filePermission',
      action: 'read_file',
      rawTarget,
      redactedTarget: redactor.redactString(rawTarget).slice(0, 1200),
      actionDescription: 'File access permission',
      rawRedacted: redactor.redactValue(rawInteraction),
    };
  }

  const mcp = rawInteraction.mcp as Record<string, unknown> | undefined;
  if (mcp && typeof mcp === 'object') {
    const rawTarget = String(mcp.serverName || mcp.toolName || 'mcp');
    return {
      trajectoryId,
      stepIndex,
      kind: 'mcp',
      action: 'mcp',
      rawTarget,
      redactedTarget: redactor.redactString(rawTarget).slice(0, 1200),
      actionDescription: 'MCP tool invocation',
      rawRedacted: redactor.redactValue(rawInteraction),
    };
  }

  if (Object.keys(rawInteraction).length > 0) {
    const firstKey = Object.keys(rawInteraction)[0] || 'approval';
    return {
      trajectoryId,
      stepIndex,
      kind: 'approvalInteraction',
      action: firstKey,
      rawTarget: firstKey,
      redactedTarget: redactor.redactString(firstKey).slice(0, 200),
      actionDescription: `Approve ${redactor.redactString(firstKey).slice(0, 64)}`,
      rawRedacted: redactor.redactValue(rawInteraction),
    };
  }

  return null;
}

function stripFileUriPrefix(raw: string): string {
  if (!raw) return '';
  if (raw.startsWith('file:///')) {
    try {
      const decoded = decodeURIComponent(raw.slice('file:///'.length));
      return process.platform === 'win32' && /^[A-Za-z]:/.test(decoded) ? decoded : `/${decoded}`;
    } catch {
      return raw.slice('file:///'.length);
    }
  }
  return raw;
}

export function buildInteractionResponsePayload(
  interaction: DesktopRequestedInteraction,
  allow: boolean
): Record<string, unknown> {
  const base: Record<string, unknown> = {
    trajectoryId: interaction.trajectoryId,
    stepIndex: interaction.stepIndex,
  };
  switch (interaction.kind) {
    case 'permission':
      base.permission = {
        allow,
        scope: 'PERMISSION_SCOPE_ONCE',
      };
      break;
    case 'filePermission':
      base.filePermission = {
        allow,
        scope: 'PERMISSION_SCOPE_ONCE',
      };
      break;
    case 'runCommand':
      base.runCommand = {
        confirm: allow,
      };
      break;
    case 'mcp':
      base.mcp = {
        confirm: allow,
      };
      break;
    default:
      base.approvalInteraction = {
        confirm: allow,
      };
      break;
  }
  return base;
}

// =========================================================================
// Main DesktopLsClient (Loopback Connect Client for Desktop Antigravity)
// =========================================================================

export class DesktopLsClient {
  private readonly redactor: Redactor;
  private readonly daemonDir: string;
  private readonly allowedLsBinDirsLower: string[];
  private readonly userProfile: string;
  private readonly extraDeniedSegments: string[];
  private readonly cliSettingsPath?: string;
  private readonly discoverRetryCount: number;
  private readonly discoverRetryDelayMs: number;
  private readonly permissionCacheTtlMs: number;
  private readonly processLookup: () => Promise<Map<number, string>>;
  private readonly mountedDrivesProvider: () => string[];
  private assistantArtifactRewriter: ((rawText: string) => string) | null;

  private endpoint: DesktopHubEndpoint | null = null;
  private cachedPermissions: { value: DesktopPermissionSettings; fetchedAt: number } | null = null;
  private modelCatalog = new Map<string, DesktopAvailableModelEntry>();
  private modelCatalogByBase = new Map<string, DesktopAvailableModelEntry[]>();
  private modelCatalogByEnum = new Map<string, DesktopAvailableModelEntry>();
  private modelCatalogFetchedAt = 0;

  private readonly activeStreams = new Set<ActiveStreamHandle>();

  constructor(options: DesktopLsClientOptions) {
    this.redactor = options.redactor;
    this.userProfile = options.userProfile || process.env.USERPROFILE || os.homedir();
    const localAppData =
      process.env.LOCALAPPDATA || path.join(this.userProfile, 'AppData', 'Local');
    const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
    const programFilesX86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    this.daemonDir =
      options.daemonDir || path.join(this.userProfile, '.gemini', 'antigravity', 'daemon');
    const rawAllowedDirs = options.expectedLsBinDir
      ? [options.expectedLsBinDir]
      : [
          path.join(localAppData, 'Programs', 'Antigravity', 'resources', 'bin'),
          path.join(localAppData, 'Programs', 'Antigravity', 'resources', 'app', 'bin'),
          path.join(localAppData, 'Antigravity', 'resources', 'bin'),
          path.join(localAppData, 'Antigravity', 'resources', 'app', 'bin'),
          path.join(programFiles, 'Antigravity', 'resources', 'bin'),
          path.join(programFiles, 'Antigravity', 'resources', 'app', 'bin'),
          path.join(programFilesX86, 'Antigravity', 'resources', 'bin'),
          ...(options.antigravityInstallDir
            ? [
                path.join(options.antigravityInstallDir, 'resources', 'bin'),
                path.join(options.antigravityInstallDir, 'resources', 'app', 'bin'),
              ]
            : []),
        ];
    this.allowedLsBinDirsLower = [
      ...new Set(
        rawAllowedDirs
          .filter((d) => Boolean(d && d.trim()))
          .map((d) => d.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase())
      ),
    ];
    this.extraDeniedSegments = options.extraDeniedSegments ?? [];
    this.cliSettingsPath = options.cliSettingsPath;
    this.discoverRetryCount = Math.max(1, options.discoverRetryCount ?? DEFAULT_DISCOVER_RETRY_COUNT);
    this.discoverRetryDelayMs = Math.max(50, options.discoverRetryDelayMs ?? DEFAULT_DISCOVER_RETRY_DELAY_MS);
    this.permissionCacheTtlMs = Math.max(
      100,
      options.permissionCacheTtlMs ?? DEFAULT_PERMISSION_CACHE_TTL_MS
    );
    this.processLookup = options.processLookup ?? lookupLiveLanguageServerProcesses;
    this.mountedDrivesProvider = options.mountedDrivesProvider ?? enumerateMountedWindowsDrives;
    this.assistantArtifactRewriter = options.rewriteAssistantArtifacts ?? null;
  }

  setAssistantArtifactRewriter(fn: ((rawText: string) => string) | null): void {
    this.assistantArtifactRewriter = fn;
  }

  isConnected(): boolean {
    return this.endpoint !== null;
  }

  getConnectedLsVersion(): string | null {
    return this.endpoint?.lsVersion ?? null;
  }

  private isAllowedLanguageServerExe(exePath: string): boolean {
    const normExe = exePath.replace(/\\/g, '/').toLowerCase();
    return this.allowedLsBinDirsLower.some(
      (dir) => normExe === `${dir}/language_server.exe` || normExe.startsWith(`${dir}/`)
    );
  }

  /**
   * Read-only process check verifying whether Desktop Antigravity's `language_server.exe`
   * is still running on the laptop (distinguishes heavy Swarm CPU load from an actual Desktop exit).
   */
  async isDesktopLsProcessRunning(): Promise<boolean> {
    try {
      const liveProcs = await this.processLookup();
      for (const [pid, exePath] of liveProcs.entries()) {
        if (!Number.isInteger(pid) || pid <= 0) continue;
        if (this.isAllowedLanguageServerExe(exePath)) {
          return true;
        }
      }
      return false;
    } catch {
      return false;
    }
  }

  /**
   * Discovers the active Desktop `language_server.exe` via `daemon/hub_<PORT>.json`
   * + live PID + exact executable path check + `GetStatus` liveness probe.
   * Immediately registers `<csrfToken>` with `Redactor.registerEphemeralSecret()`.
   */
  async discoverLiveEndpoint(): Promise<DesktopHubEndpoint | null> {
    if (!fs.existsSync(this.daemonDir)) {
      this.endpoint = null;
      return null;
    }

    const liveProcs = await this.processLookup();
    if (liveProcs.size === 0) {
      this.endpoint = null;
      return null;
    }

    // Filter strictly to Desktop Antigravity's allowlisted language_server.exe directories (prevents PID-reuse spoofing)
    const allowedPids = new Set<number>();
    for (const [pid, exePath] of liveProcs.entries()) {
      if (this.isAllowedLanguageServerExe(exePath)) {
        allowedPids.add(pid);
      }
    }
    if (allowedPids.size === 0) {
      this.endpoint = null;
      return null;
    }

    let entries: Array<{ fullPath: string; mtimeMs: number }> = [];
    try {
      for (const name of fs.readdirSync(this.daemonDir)) {
        if (!/^hub_\d+\.json$/i.test(name)) continue;
        const fullPath = path.join(this.daemonDir, name);
        try {
          const st = fs.statSync(fullPath);
          if (st.isFile() && st.size > 0 && st.size <= 16_384) {
            entries.push({ fullPath, mtimeMs: st.mtimeMs });
          }
        } catch {
          // Skip transient file
        }
      }
    } catch {
      this.endpoint = null;
      return null;
    }

    // Check newest discovery files first
    entries.sort((a, b) => b.mtimeMs - a.mtimeMs);

    for (const item of entries) {
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(fs.readFileSync(item.fullPath, 'utf8')) as Record<string, unknown>;
      } catch {
        continue;
      }

      const pid = Number(parsed.pid);
      const httpPort = Number(parsed.httpPort);
      const httpsPort = Number(parsed.httpsPort || 0);
      const csrfToken = typeof parsed.csrfToken === 'string' ? parsed.csrfToken.trim() : '';
      const lsVersion = typeof parsed.lsVersion === 'string' ? parsed.lsVersion.trim() : 'unknown';

      if (!allowedPids.has(pid)) continue;
      if (!Number.isInteger(httpPort) || httpPort <= 0 || httpPort > 65535) continue;
      if (!csrfToken) continue;

      // Register ephemeral secret BEFORE making any call or potentially logging errors (RT-SYNC-03)
      this.redactor.registerEphemeralSecret(csrfToken);

      const candidate: DesktopHubEndpoint = {
        pid,
        httpPort,
        httpsPort,
        lsVersion,
        csrfToken,
        filePath: item.fullPath,
      };

      const alive = await this.probeStatus(candidate);
      if (alive) {
        this.endpoint = candidate;
        return candidate;
      }
    }

    this.endpoint = null;
    return null;
  }

  /**
   * Re-discovers Desktop LS with bounded retries (default 3x over ~3.6-4s) to survive
   * `Antigravity.exe` auto-restart (`exit 42` / crash port rotation).
   */
  async discoverWithRetry(): Promise<DesktopHubEndpoint | null> {
    for (let attempt = 0; attempt < this.discoverRetryCount; attempt++) {
      const found = await this.discoverLiveEndpoint();
      if (found) return found;
      if (attempt + 1 < this.discoverRetryCount) {
        await new Promise((r) => setTimeout(r, this.discoverRetryDelayMs));
      }
    }
    return null;
  }

  markDisconnected(): void {
    this.endpoint = null;
    this.cachedPermissions = null;
  }

  closeAllStreams(): void {
    for (const handle of [...this.activeStreams]) {
      this.activeStreams.delete(handle);
      try {
        handle.close();
      } catch {}
    }
  }

  private async probeStatus(ep: DesktopHubEndpoint): Promise<boolean> {
    try {
      const res = await this.callUnaryOnEndpoint(
        ep,
        '/exa.language_server_pb.LanguageServerService/GetStatus',
        {},
        'x-codeium-csrf-token',
        STATUS_TIMEOUT_MS
      );
      return res.status === 200;
    } catch {
      return false;
    }
  }

  async getStatus(): Promise<boolean> {
    if (!this.endpoint) return false;
    const ok = await this.probeStatus(this.endpoint);
    if (!ok) {
      this.markDisconnected();
    }
    return ok;
  }

  /**
   * Fetches Desktop `GetPermissionSettings()`.
   * Always returns `null` on RPC error (which `desktopPresetRank` maps to rank 99 = fail closed).
   * Pass `forceRefresh = true` before mutating RPCs and before `default`-mode auto-approvals (`RT-SYNC-01b`).
   */
  async getPermissionSettings(forceRefresh = false): Promise<DesktopPermissionSettings | null> {
    const ep = this.endpoint;
    if (!ep) return null;

    const now = Date.now();
    if (
      !forceRefresh &&
      this.cachedPermissions &&
      now - this.cachedPermissions.fetchedAt <= this.permissionCacheTtlMs
    ) {
      return this.cachedPermissions.value;
    }

    try {
      const res = await this.callUnaryOnEndpoint(
        ep,
        '/exa.language_server_pb.LanguageServerService/GetPermissionSettings',
        {},
        'x-codeium-csrf-token',
        5_000
      );
      if (res.status !== 200 || !res.json) {
        return null;
      }
      const value: DesktopPermissionSettings = {
        globalPreset:
          typeof res.json.globalPreset === 'string'
            ? res.json.globalPreset
            : 'AGENT_PERMISSION_PRESET_UNSPECIFIED',
        globalArtifactReviewMode:
          typeof res.json.globalArtifactReviewMode === 'string'
            ? res.json.globalArtifactReviewMode
            : undefined,
      };
      this.cachedPermissions = { value, fetchedAt: now };
      return value;
    } catch {
      return null;
    }
  }

  /**
   * Fetches and caches `GetAvailableModels()` to dynamically map `{ model, thoughtLevel }`
   * onto `MODEL_PLACEHOLDER_*` enums across Antigravity versions.
   */
  async refreshAvailableModels(forceRefresh = false): Promise<NamedOptionDto[]> {
    const ep = this.endpoint;
    if (!ep) return [];

    const now = Date.now();
    if (!forceRefresh && this.modelCatalog.size > 0 && now - this.modelCatalogFetchedAt < 5 * 60_000) {
      return this.buildUiModelOptions();
    }

    try {
      const res = await this.callUnaryOnEndpoint(
        ep,
        '/exa.language_server_pb.LanguageServerService/GetAvailableModels',
        {},
        'x-codeium-csrf-token',
        10_000
      );
      if (res.status !== 200 || !res.json) return this.buildUiModelOptions();

      const resp = (res.json.response ?? res.json) as { models?: Record<string, Record<string, unknown>> };
      const rawModels = resp?.models;
      if (!rawModels || typeof rawModels !== 'object') return this.buildUiModelOptions();

      const byKey = new Map<string, DesktopAvailableModelEntry>();
      const byBase = new Map<string, DesktopAvailableModelEntry[]>();
      const byEnum = new Map<string, DesktopAvailableModelEntry>();

      for (const [key, info] of Object.entries(rawModels)) {
        const modelEnum = typeof info?.model === 'string' ? info.model : '';
        if (!modelEnum) continue;
        const { baseModel, thoughtLevel } = splitModelCatalogKey(key);
        const displayName =
          typeof info?.displayName === 'string' && info.displayName.trim()
            ? info.displayName.trim()
            : baseModel;
        const entry: DesktopAvailableModelEntry = {
          key,
          baseModel,
          thoughtLevel,
          displayName,
          modelEnum,
          supportsImages: Boolean(info?.supportsImages),
          supportsThinking: Boolean(info?.supportsThinking),
        };
        byKey.set(key.toLowerCase(), entry);
        const list = byBase.get(baseModel.toLowerCase()) ?? [];
        list.push(entry);
        byBase.set(baseModel.toLowerCase(), list);

        const enumKey = modelEnum.toUpperCase();
        const existingEnum = byEnum.get(enumKey);
        // Prefer primary non-internal keys over tiered/orchestrator aliases when mapping enum -> human model
        if (!existingEnum || (INTERNAL_MODEL_KEY_REGEX.test(existingEnum.key) && !INTERNAL_MODEL_KEY_REGEX.test(key))) {
          byEnum.set(enumKey, entry);
        }
      }

      if (byKey.size > 0) {
        this.modelCatalog = byKey;
        this.modelCatalogByBase = byBase;
        this.modelCatalogByEnum = byEnum;
        this.modelCatalogFetchedAt = now;
      }
    } catch {
      // Keep previous cache on transient error
    }

    return this.buildUiModelOptions();
  }

  resolveHumanModelFromPlaceholder(rawModel: string | null | undefined): ResolvedHumanModel {
    return resolveHumanModelFromPlaceholder(rawModel, this.modelCatalogByEnum);
  }

  resolveModelEnum(modelId: string, thoughtLevel?: string | null): string | undefined {
    const cleanModel = (modelId || '').trim().toLowerCase();
    const cleanEffort = (thoughtLevel || '').trim().toLowerCase();
    if (!cleanModel) return undefined;

    // If caller somehow passed a valid MODEL_PLACEHOLDER_* directly, resolve its base family first
    if (isRawModelPlaceholder(cleanModel)) {
      return cleanModel.toUpperCase();
    }

    if (cleanEffort) {
      const combined = this.modelCatalog.get(`${cleanModel}-${cleanEffort}`);
      if (combined) return combined.modelEnum;
    }
    const exact = this.modelCatalog.get(cleanModel);
    if (exact) return exact.modelEnum;

    const variants = this.modelCatalogByBase.get(cleanModel);
    if (variants && variants.length > 0) {
      if (cleanEffort) {
        const matched = variants.find((v) => v.thoughtLevel === cleanEffort);
        if (matched) return matched.modelEnum;
      }
      const preferred =
        variants.find((v) => v.thoughtLevel === 'high') ??
        variants.find((v) => v.thoughtLevel === 'medium') ??
        variants[0];
      return preferred?.modelEnum;
    }

    // v1.0.9: When the live account catalog (GetAvailableModels) is already populated, NEVER fall
    // back to STATIC_MODEL_ENUM_MAP for models absent from this account (prevents `model unavailable`
    // on public accounts that do not have internal models like `gemini-4-neon`).
    if (this.modelCatalog.size > 0) {
      return undefined;
    }

    // Static fallback reverse lookup ONLY when live GetAvailableModels() hasn't populated yet
    let fallbackMatch: string | undefined;
    for (const [enumName, entry] of Object.entries(STATIC_MODEL_ENUM_MAP)) {
      if (entry.isAlias) continue;
      if (entry.baseModel.toLowerCase() !== cleanModel) continue;
      if (cleanEffort && entry.thoughtLevel === cleanEffort) {
        return enumName;
      }
      if (!fallbackMatch || entry.thoughtLevel === 'high') {
        fallbackMatch = enumName;
      }
    }
    return fallbackMatch;
  }

  private buildUiModelOptions(): NamedOptionDto[] {
    const seen = new Map<string, string>();
    for (const entry of this.modelCatalog.values()) {
      if (INTERNAL_MODEL_KEY_REGEX.test(entry.key) || /^gemini-2\.5-flash/i.test(entry.key)) {
        continue;
      }
      if (!seen.has(entry.baseModel)) {
        const cleanLabel = cleanModelDisplayName(entry.displayName, entry.baseModel);
        seen.set(entry.baseModel, cleanLabel);
      }
    }
    return [...seen.entries()]
      .sort(([a], [b]) => {
        const ia = PREFERRED_UI_MODEL_ORDER.indexOf(a);
        const ib = PREFERRED_UI_MODEL_ORDER.indexOf(b);
        if (ia !== -1 && ib !== -1) return ia - ib;
        if (ia !== -1) return -1;
        if (ib !== -1) return 1;
        return a.localeCompare(b);
      })
      .map(([id, name]) => ({ id, name }));
  }

  async listConversationsWithStatus(
    maxResults = 500,
    options?: { projectId?: string }
  ): Promise<DesktopListConversationsResult> {
    const ep = this.endpoint;
    if (!ep) return { items: [], complete: false };
    const targetLimit = Math.min(Math.max(Math.trunc(maxResults), 1), 1_000);
    const out: DesktopConversationSummary[] = [];
    const seenIds = new Set<string>();
    let pageToken = '';
    const maxPages = Math.min(20, Math.max(1, Math.ceil(targetLimit / 100) + 2));
    let complete = false;

    for (let page = 0; page < maxPages && out.length < targetLimit; page++) {
      const remaining = targetLimit - out.length;
      const reqBody: Record<string, unknown> = {
        pageSize: Math.min(Math.max(remaining, 1), 100),
        includeArchived: false,
      };
      if (options?.projectId && options.projectId.trim()) {
        reqBody.projectId = options.projectId.trim();
      }
      if (pageToken) {
        reqBody.pageToken = pageToken;
      }

      let res: { status: number; json: Record<string, unknown> | null };
      try {
        res = await this.callUnaryOnEndpoint(
          ep,
          '/product.v1.ConversationService/ListConversations',
          reqBody,
          'x-antigravity-csrf-token',
          25_000
        );
      } catch (err) {
        // CB-04: Mid-pagination error MUST return complete=false so callers never mass-prune page 2+!
        if (out.length > 0) return { items: out, complete: false };
        throw err;
      }
      if (res.status !== 200 || !res.json) {
        return { items: out, complete: false };
      }
      const rawList = Array.isArray(res.json.conversations)
        ? (res.json.conversations as Array<Record<string, unknown>>)
        : [];
      if (rawList.length === 0) {
        complete = true;
        break;
      }

      let addedOnPage = 0;
      let hitTargetCapMidPage = false;
      for (const c of rawList as unknown[]) {
        if (out.length >= targetLimit) {
          hitTargetCapMidPage = true;
          break;
        }
        if (!c || typeof c !== 'object' || Array.isArray(c)) continue;
        const rec = c as Record<string, unknown>;
        const id = sanitizeCascadeId(rec.id);
        if (!id || seenIds.has(id)) continue;
        seenIds.add(id);
        addedOnPage += 1;
        const meta = (
          rec.metadata && typeof rec.metadata === 'object' && !Array.isArray(rec.metadata)
            ? rec.metadata
            : {}
        ) as Record<string, unknown>;
        const ann = (
          rec.annotations && typeof rec.annotations === 'object' && !Array.isArray(rec.annotations)
            ? rec.annotations
            : {}
        ) as Record<string, unknown>;
        const st = (
          rec.state && typeof rec.state === 'object' && !Array.isArray(rec.state)
            ? rec.state
            : {}
        ) as Record<string, unknown>;
        const parentId =
          typeof meta.parentConversationId === 'string' && meta.parentConversationId.trim()
            ? meta.parentConversationId.trim()
            : null;
        const projectId =
          typeof meta.projectId === 'string' && meta.projectId.trim()
            ? meta.projectId.trim()
            : null;
        const annTitle = typeof ann.title === 'string' ? ann.title.trim() : '';
        const rawSummary = typeof st.summary === 'string' ? st.summary.trim() : '';
        const hasRealTitleOrSummary = Boolean(
          (annTitle && !isDefaultConversationTitle(annTitle)) || rawSummary
        );
        const rawTitle =
          (annTitle && !isDefaultConversationTitle(annTitle) ? annTitle : '') ||
          rawSummary ||
          annTitle ||
          'Диалог на ноутбуке';
        // W4 + zero Date.now() fabrication: parse both raw timestamps without inventing now()
        const rawUpdatedMs = parseTimestampMs(st.updateTime, 0);
        const rawCreatedMs = parseTimestampMs(meta.createTime, 0);
        const hasExplicitTimestamp = rawCreatedMs > 0 || rawUpdatedMs > 0;
        const createdAtMs = rawCreatedMs > 0 ? rawCreatedMs : rawUpdatedMs;
        const updatedAtMs = rawUpdatedMs > 0 ? rawUpdatedMs : rawCreatedMs;
        const rawStep = st.stepCount ?? rec.stepCount;
        const stepCount =
          typeof rawStep === 'number' && Number.isFinite(rawStep) && rawStep >= 0
            ? Math.trunc(rawStep)
            : null;
        const source =
          typeof rec.source === 'string' && rec.source.trim()
            ? rec.source.trim()
            : typeof meta.source === 'string' && meta.source.trim()
              ? meta.source.trim()
              : null;
        const runState: 'idle' | 'running' =
          String(st.runState || '') === 'RUN_STATE_RUNNING' ? 'running' : 'idle';
        const isHollowTombstone = isHollowDesktopSummary({
          hasExplicitTimestamp,
          hasRealTitleOrSummary,
          stepCount,
          runState,
        });
        out.push({
          cascadeId: id,
          title: this.redactor.redactString(rawTitle).slice(0, 64) || 'Диалог на ноутбуке',
          summary: this.redactor.redactString(rawSummary).slice(0, 200),
          createdAtMs,
          updatedAtMs,
          runState,
          workspaceUris: [],
          archived: Boolean(ann.archived),
          parentConversationId: parentId,
          projectId,
          source,
          stepCount,
          hasExplicitTimestamp,
          hasRealTitleOrSummary,
          isHollowTombstone,
        });
      }

      const nextToken =
        typeof res.json.nextPageToken === 'string' ? res.json.nextPageToken.trim() : '';
      if (!nextToken) {
        complete = !hitTargetCapMidPage;
        break;
      }
      if (nextToken === pageToken || addedOnPage === 0) {
        complete = false;
        break;
      }
      pageToken = nextToken;
    }
    return { items: out, complete };
  }

  async listConversations(
    maxResults = 500,
    options?: { projectId?: string }
  ): Promise<DesktopConversationSummary[]> {
    const res = await this.listConversationsWithStatus(maxResults, options);
    return res.items;
  }

  /**
   * Lists user-created Antigravity Projects (`ListProjects` + `ReadProjects`),
   * excluding the built-in `outside-of-project` sentinel.
   */
  async listProjects(): Promise<DesktopProjectEntry[]> {
    const ep = this.endpoint;
    if (!ep) return [];
    try {
      const listRes = await this.callUnaryOnEndpoint(
        ep,
        '/exa.language_server_pb.LanguageServerService/ListProjects',
        {},
        'x-codeium-csrf-token',
        8_000
      );
      if (listRes.status !== 200 || !listRes.json) return [];
      const rawIds = Array.isArray(listRes.json.projectIds) ? listRes.json.projectIds : [];
      const cleanIds = rawIds
        .filter((x): x is string => typeof x === 'string')
        .map((s) => s.trim())
        .filter((s) => s.length > 0 && s !== 'outside-of-project')
        .slice(0, 200);
      if (cleanIds.length === 0) return [];

      const readRes = await this.callUnaryOnEndpoint(
        ep,
        '/exa.language_server_pb.LanguageServerService/ReadProjects',
        { ids: cleanIds },
        'x-codeium-csrf-token',
        8_000
      );
      if (readRes.status !== 200 || !readRes.json) return [];
      const rawProjects = Array.isArray(readRes.json.projects)
        ? (readRes.json.projects as Array<Record<string, unknown>>)
        : [];
      const out: DesktopProjectEntry[] = [];
      const seen = new Set<string>();
      for (const p of rawProjects) {
        if (!p || typeof p !== 'object') continue;
        const pid = typeof p.id === 'string' ? p.id.trim() : '';
        if (!pid || pid === 'outside-of-project' || seen.has(pid)) continue;
        const rawName = typeof p.name === 'string' ? p.name.trim() : '';
        const folderUris: string[] = [];
        const projRes = p.projectResources as Record<string, unknown> | undefined;
        const resources = Array.isArray(projRes?.resources)
          ? (projRes!.resources as Array<Record<string, unknown>>)
          : [];
        for (const r of resources) {
          if (typeof r?.folderUri === 'string' && r.folderUri.trim()) {
            folderUris.push(r.folderUri.trim());
          }
        }
        let fallbackFolderName = 'Project';
        if (folderUris[0]) {
          try {
            const parsedPath = decodeURIComponent(folderUris[0].replace(/^file:\/\/\/?/i, ''));
            const base = path.basename(parsedPath.replace(/[\\/]+$/, ''));
            if (base) fallbackFolderName = base;
          } catch {}
        }
        const safeName =
          this.redactor
            .redactString(rawName || fallbackFolderName)
            .replace(/\s+/g, ' ')
            .trim()
            .slice(0, 64) || 'Project';
        seen.add(pid);
        out.push({
          projectId: pid,
          name: safeName,
          folderUris,
        });
      }
      return out;
    } catch {
      return [];
    }
  }

  /**
   * Creates an EMPTY general-column conversation (`projectId: "outside-of-project"`) via
   * `/product.v1.ConversationService/CreateConversation` so chats appear 1:1 in Desktop
   * Antigravity's general sidebar column without creating folder sections.
   * Omits `title` when default/empty so Antigravity auto-generates `state.summary` on first prompt.
   * Falls back to `startCascade({ workspaceUris: [] })` ONLY if `CreateConversation` is unavailable.
   */
  async createGeneralConversation(options?: {
    model?: string;
    title?: string;
  }): Promise<{ conversationId: string; projectId: string }> {
    return this.createConversationInProject({
      projectId: 'outside-of-project',
      model: options?.model,
      title: options?.title,
      fallbackWorkspaceUris: [],
    });
  }

  /**
   * Creates an EMPTY conversation inside a specific `projectId` (`"outside-of-project"` or an
   * Antigravity Project ID from `ListProjects`) via `/product.v1.ConversationService/CreateConversation`.
   */
  async createConversationInProject(options: {
    projectId: string;
    model?: string;
    title?: string;
    fallbackWorkspaceUris?: string[];
  }): Promise<{ conversationId: string; projectId: string }> {
    const ep = this.requireEndpoint();
    const targetProjectId = options.projectId.trim() || 'outside-of-project';
    const rawTitle = typeof options?.title === 'string' ? options.title.trim() : '';
    const isDefaultTitle = isDefaultConversationTitle(rawTitle);

    const buildPayload = (includeModel: boolean): Record<string, unknown> => {
      const body: Record<string, unknown> = {
        projectId: targetProjectId,
      };
      if (!isDefaultTitle) {
        body.title = rawTitle.slice(0, 64);
      }
      if (includeModel && typeof options?.model === 'string' && options.model.trim()) {
        body.model = options.model.trim();
      }
      return body;
    };

    try {
      let res = await this.callUnaryOnEndpoint(
        ep,
        '/product.v1.ConversationService/CreateConversation',
        buildPayload(true),
        'x-antigravity-csrf-token',
        UNARY_TIMEOUT_MS
      );
      // Retry without model if ConversationService rejects a custom model alias
      if (res.status === 400 && options?.model) {
        res = await this.callUnaryOnEndpoint(
          ep,
          '/product.v1.ConversationService/CreateConversation',
          buildPayload(false),
          'x-antigravity-csrf-token',
          UNARY_TIMEOUT_MS
        );
      }
      if (res.status === 200 && res.json) {
        const conv = (res.json.conversation ?? res.json) as Record<string, unknown>;
        const cid = typeof conv.id === 'string' ? conv.id.trim() : '';
        if (cid) {
          const meta = (conv.metadata ?? {}) as Record<string, unknown>;
          const pid =
            typeof meta.projectId === 'string' && meta.projectId.trim()
              ? meta.projectId.trim()
              : targetProjectId;
          return { conversationId: cid, projectId: pid };
        }
      }
    } catch {
      // Fall through cleanly to StartCascade fallback
    }

    const requestedModelEnum = options?.model
      ? this.resolveModelEnum(options.model, 'high')
      : undefined;
    const cascadeId = await this.startCascade({
      workspaceUris: options.fallbackWorkspaceUris ?? [],
      requestedModelEnum,
    });
    return { conversationId: cascadeId, projectId: targetProjectId };
  }

  /**
   * Archives a Desktop conversation cleanly via `/product.v1.ConversationService/UpdateConversation`.
   */
  async archiveConversation(conversationId: string): Promise<boolean> {
    const ep = this.endpoint;
    const cleanId = conversationId.trim();
    if (!ep || !cleanId) return false;
    try {
      const res = await this.callUnaryOnEndpoint(
        ep,
        '/product.v1.ConversationService/UpdateConversation',
        {
          conversationId: cleanId,
          annotations: { archived: true },
        },
        'x-antigravity-csrf-token',
        8_000
      );
      return res.status === 200;
    } catch {
      return false;
    }
  }

  /**
   * Permanently deletes a Desktop conversation via `/product.v1.ConversationService/DeleteConversation`
   * (with fallback to `DeleteCascadeTrajectory` for CLI trajectories and `archiveConversation` on older LS builds).
   */
  async deleteConversation(conversationId: string): Promise<boolean> {
    const ep = this.endpoint;
    const cleanId = conversationId.trim();
    if (!ep || !cleanId) return false;
    try {
      const res = await this.callUnaryOnEndpoint(
        ep,
        '/product.v1.ConversationService/DeleteConversation',
        { conversationId: cleanId },
        'x-antigravity-csrf-token',
        8_000
      );
      if (res.status === 200) return true;
    } catch {
      // Fall through to DeleteCascadeTrajectory / archive fallback below
    }
    if (await this.deleteCascadeTrajectory(cleanId)) {
      return true;
    }
    return this.archiveConversation(cleanId);
  }

  /**
   * Read-only lookup of a single Desktop conversation's existence, archived flag, and projectId.
   * Returns `null` if LS is disconnected or the RPC is unavailable/errored transiently.
   */
  async getConversation(
    conversationId: string
  ): Promise<{ exists: boolean; archived: boolean; projectId: string | null } | null> {
    const ep = this.endpoint;
    const cleanId = conversationId.trim();
    if (!ep || !cleanId) return null;
    try {
      const res = await this.callUnaryOnEndpoint(
        ep,
        '/product.v1.ConversationService/GetConversation',
        { conversationId: cleanId },
        'x-antigravity-csrf-token',
        5_000
      );
      if (res.status === 404) {
        // Distinguish missing RPC endpoint vs Connect not_found error
        const errCode = typeof res.json?.code === 'string' ? res.json.code.toLowerCase() : '';
        if (errCode === 'not_found') {
          return { exists: false, archived: true, projectId: null };
        }
        return null;
      }
      if (res.status !== 200 || !res.json) return null;
      const conv = (
        res.json.conversation && typeof res.json.conversation === 'object'
          ? res.json.conversation
          : res.json
      ) as Record<string, unknown>;
      const meta = (conv.metadata ?? {}) as Record<string, unknown>;
      const ann = (conv.annotations ?? {}) as Record<string, unknown>;
      const projectId =
        typeof meta.projectId === 'string' && meta.projectId.trim() ? meta.projectId.trim() : null;
      return {
        exists: true,
        archived: Boolean(ann.archived),
        projectId,
      };
    } catch {
      return null;
    }
  }

  /**
   * Creates an EMPTY Desktop cascade (`StartCascade`).
   * Security invariant (`#13` QA #1): NEVER passes `initialPrompt` or `items` here —
   * prompts are ONLY sent via `sendUserCascadeMessage()` with locked `cascadeConfig`.
   */
  async startCascade(options: {
    workspaceUris: string[];
    requestedModelEnum?: string;
    cascadeId?: string;
  }): Promise<string> {
    const ep = this.requireEndpoint();
    const payload: Record<string, unknown> = {
      source: 'CORTEX_TRAJECTORY_SOURCE_CASCADE_CLIENT',
      workspaceUris: options.workspaceUris,
    };
    if (options.requestedModelEnum) {
      payload.requestedModel = options.requestedModelEnum;
    }
    if (options.cascadeId) {
      payload.cascadeId = options.cascadeId;
    }

    const res = await this.callUnaryOnEndpoint(
      ep,
      '/exa.language_server_pb.LanguageServerService/StartCascade',
      payload,
      'x-codeium-csrf-token',
      UNARY_TIMEOUT_MS
    );
    if (res.status !== 200 || !res.json || typeof res.json.cascadeId !== 'string') {
      throw new Error(`StartCascade failed (HTTP ${res.status})`);
    }
    return res.json.cascadeId;
  }

  buildCascadeConfigForTurn(policy: PolicyPreset, modelId: string, thoughtLevel?: string | null): Record<string, unknown> {
    const modelEnum = this.resolveModelEnum(modelId, thoughtLevel);
    const cliDenyRules = readCliDenyRules(this.cliSettingsPath, this.userProfile);
    const mountedDrives = this.mountedDrivesProvider();
    return buildLockedCascadeConfig({
      modelEnum,
      policy,
      userProfile: this.userProfile,
      extraDeniedSegments: this.extraDeniedSegments,
      cliDenyRules,
      mountedDrives,
    });
  }

  async sendUserCascadeMessage(options: {
    cascadeId: string;
    text: string;
    media?: Array<{ mimeType: string; inlineData: string }>;
    cascadeConfig: Record<string, unknown>;
  }): Promise<void> {
    const ep = this.requireEndpoint();
    const normalizedMedia: Array<{ mimeType: string; inlineData: string }> = [];
    for (const item of (options.media ?? []).slice(0, MAX_PROMPT_ATTACHMENTS)) {
      const rawMime = String(item?.mimeType ?? '').trim().toLowerCase();
      const mimeType = rawMime === 'image/jpg' ? 'image/jpeg' : rawMime;
      const inlineData = String(item?.inlineData ?? '')
        .replace(/^data:[^;]+;base64,/i, '')
        .replace(/\s+/g, '');
      if (mimeType && inlineData) {
        normalizedMedia.push({ mimeType, inlineData });
      }
    }

    const effectiveText =
      options.text.trim() ||
      (normalizedMedia.length > 1
        ? 'Please inspect the attached screenshots.'
        : normalizedMedia.length === 1
          ? 'Please inspect the attached image.'
          : '');

    const payload: Record<string, unknown> = {
      cascadeId: options.cascadeId,
      items: [{ text: effectiveText }],
      cascadeConfig: options.cascadeConfig,
    };
    if (normalizedMedia.length > 0) {
      payload.media = normalizedMedia;
    }

    const res = await this.callUnaryOnEndpoint(
      ep,
      '/exa.language_server_pb.LanguageServerService/SendUserCascadeMessage',
      payload,
      'x-codeium-csrf-token',
      normalizedMedia.length > 0 ? MEDIA_UNARY_TIMEOUT_MS : UNARY_TIMEOUT_MS
    );
    if (res.status !== 200) {
      throw new Error(`SendUserCascadeMessage failed (HTTP ${res.status})`);
    }
  }

  async handleCascadeUserInteraction(
    cascadeId: string,
    interactionPayload: Record<string, unknown>
  ): Promise<void> {
    const ep = this.requireEndpoint();
    const res = await this.callUnaryOnEndpoint(
      ep,
      '/exa.language_server_pb.LanguageServerService/HandleCascadeUserInteraction',
      {
        cascadeId,
        interaction: interactionPayload,
      },
      'x-codeium-csrf-token',
      UNARY_TIMEOUT_MS
    );
    if (res.status !== 200) {
      throw new Error(`HandleCascadeUserInteraction failed (HTTP ${res.status})`);
    }
  }

  async cancelCascadeInvocation(cascadeId: string): Promise<void> {
    const ep = this.requireEndpoint();
    await this.callUnaryOnEndpoint(
      ep,
      '/exa.language_server_pb.LanguageServerService/CancelCascadeInvocation',
      { cascadeId, killBackgroundTasks: true },
      'x-codeium-csrf-token',
      8_000
    );
  }

  /**
   * 1:1 Desktop `GetRevertPreview` Connect-RPC call (v1.0.10 CB-07):
   * - Supports `stepIndex = userStepIndex - 1` including `-1` for Prompt #1 (`userStepIndex === 0`).
   * - Parses real Connect-JSON string enums AND numeric enums, `diff.lines` AND `diff.unifiedDiff.lines`,
   *   and `{}` empty response cleanly, compacting diffs into bounded +/-3-line hunks.
   */
  async getRevertPreview(options: {
    cascadeId: string;
    stepIndex: number;
    overrideConfig?: Record<string, unknown>;
  }): Promise<DesktopRawRevertFilePreview[]> {
    const ep = this.requireEndpoint();
    const payload: Record<string, unknown> = {
      cascadeId: options.cascadeId,
      stepIndex: options.stepIndex,
    };
    if (options.overrideConfig) {
      payload.overrideConfig = options.overrideConfig;
    }
    const res = await this.callUnaryOnEndpoint(
      ep,
      '/exa.language_server_pb.LanguageServerService/GetRevertPreview',
      payload,
      'x-codeium-csrf-token',
      20_000
    );
    if (res.status !== 200) {
      const msg =
        (res.json && typeof res.json.message === 'string' ? res.json.message : '') ||
        res.raw.slice(0, 300) ||
        `HTTP ${res.status}`;
      throw new Error(`GetRevertPreview failed (HTTP ${res.status}): ${msg}`);
    }
    const rawList =
      res.json && Array.isArray(res.json.codeEditPreviews)
        ? (res.json.codeEditPreviews as Array<Record<string, unknown>>)
        : [];
    const previews: DesktopRawRevertFilePreview[] = [];
    for (const item of rawList) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const fileUri = typeof item.fileUri === 'string' ? item.fileUri.trim() : '';
      if (!fileUri) continue;
      const action = normalizeRevertActionType(item.actionType);
      const diffObj =
        item.diff && typeof item.diff === 'object' && !Array.isArray(item.diff)
          ? (item.diff as Record<string, unknown>)
          : null;
      const nestedUnified =
        diffObj?.unifiedDiff &&
        typeof diffObj.unifiedDiff === 'object' &&
        !Array.isArray(diffObj.unifiedDiff)
          ? (diffObj.unifiedDiff as Record<string, unknown>)
          : null;
      const rawLines = Array.isArray(diffObj?.lines)
        ? (diffObj.lines as Array<Record<string, unknown>>)
        : Array.isArray(nestedUnified?.lines)
          ? (nestedUnified.lines as Array<Record<string, unknown>>)
          : null;

      if (rawLines && rawLines.length > 0) {
        const parsedLines: DesktopRevertDiffLine[] = [];
        for (const ln of rawLines) {
          if (!ln || typeof ln !== 'object') continue;
          parsedLines.push({
            text: typeof ln.text === 'string' ? ln.text : '',
            type: normalizeUnifiedDiffLineType(ln.type),
          });
        }
        const compacted = compactUnifiedDiffPreview(parsedLines);
        previews.push({
          fileUri,
          action,
          hasDiff: true,
          addedLines: compacted.addedLines,
          removedLines: compacted.removedLines,
          unifiedDiffPreview: compacted.unifiedDiffPreview,
        });
      } else {
        previews.push({
          fileUri,
          action,
          hasDiff: Boolean(diffObj),
          addedLines: null,
          removedLines: null,
          unifiedDiffPreview: null,
        });
      }
    }
    return previews;
  }

  /**
   * 1:1 Desktop `RevertToCascadeStep` Connect-RPC call (v1.0.10):
   * - Sends `{ cascadeId, stepIndex, conversationOnly, overrideConfig? }` (explicitly omits `suppressErrorStep`).
   */
  async revertToCascadeStep(options: {
    cascadeId: string;
    stepIndex: number;
    conversationOnly: boolean;
    overrideConfig?: Record<string, unknown>;
  }): Promise<void> {
    const ep = this.requireEndpoint();
    const payload: Record<string, unknown> = {
      cascadeId: options.cascadeId,
      stepIndex: options.stepIndex,
      conversationOnly: Boolean(options.conversationOnly),
    };
    if (options.overrideConfig) {
      payload.overrideConfig = options.overrideConfig;
    }
    const res = await this.callUnaryOnEndpoint(
      ep,
      '/exa.language_server_pb.LanguageServerService/RevertToCascadeStep',
      payload,
      'x-codeium-csrf-token',
      25_000
    );
    if (res.status !== 200) {
      const msg =
        (res.json && typeof res.json.message === 'string' ? res.json.message : '') ||
        res.raw.slice(0, 300) ||
        `HTTP ${res.status}`;
      throw new Error(`RevertToCascadeStep failed (HTTP ${res.status}): ${msg}`);
    }
  }

  async updateConversationAnnotations(
    cascadeId: string,
    annotations: { title?: string; archived?: boolean }
  ): Promise<void> {
    const ep = this.requireEndpoint();
    await this.callUnaryOnEndpoint(
      ep,
      '/exa.language_server_pb.LanguageServerService/UpdateConversationAnnotations',
      {
        cascadeId,
        annotations,
        mergeAnnotations: true,
      },
      'x-codeium-csrf-token',
      8_000
    );
  }

  async loadTrajectory(cascadeId: string): Promise<boolean> {
    const ep = this.endpoint;
    if (!ep) return false;
    try {
      const res = await this.callUnaryOnEndpoint(
        ep,
        '/exa.language_server_pb.LanguageServerService/LoadTrajectory',
        { cascadeId },
        'x-codeium-csrf-token',
        8_000
      );
      return res.status === 200;
    } catch {
      return false;
    }
  }

  async deleteCascadeTrajectory(cascadeId: string): Promise<boolean> {
    const ep = this.endpoint;
    if (!ep) return false;
    try {
      const res = await this.callUnaryOnEndpoint(
        ep,
        '/exa.language_server_pb.LanguageServerService/DeleteCascadeTrajectory',
        { cascadeId },
        'x-codeium-csrf-token',
        8_000
      );
      return res.status === 200;
    } catch {
      return false;
    }
  }

  /**
   * Subscribes to live sidebar conversation summary updates (`JetboxSubscribeToSummaries`).
   * All extracted text fields are scrubbed through `Redactor` (`RT-SYNC-03`).
   */
  subscribeSummaries(
    onSummaries: (summaries: DesktopConversationSummary[]) => void,
    onDisconnect: (reason: string) => void
  ): ActiveStreamHandle {
    const ep = this.requireEndpoint();
    return this.openConnectStream(
      ep,
      '/exa.language_server_pb.LanguageServerService/JetboxSubscribeToSummaries',
      {},
      (frame) => {
        if (!frame.json || frame.isEndStream) return;
        const parsed = this.extractSummariesFromFrame(frame.json);
        if (parsed.length > 0) {
          onSummaries(parsed);
        }
      },
      onDisconnect
    );
  }

  /**
   * Subscribes to live chat turns, thinking, tool calls, diffs, and interactive
   * permission prompts (`StreamAgentStateUpdates`) for a single conversation.
   */
  subscribeAgentState(
    conversationId: string,
    onState: (snapshot: DesktopAgentStateSnapshot) => void,
    onDisconnect: (reason: string) => void
  ): ActiveStreamHandle {
    const ep = this.requireEndpoint();
    const subscriberId = `arl_${crypto.randomBytes(6).toString('hex')}`;
    return this.openConnectStream(
      ep,
      '/exa.language_server_pb.LanguageServerService/StreamAgentStateUpdates',
      {
        conversationId,
        subscriberId,
        trajectoryVerbosity: 'CLIENT_TRAJECTORY_VERBOSITY_PROD_UI',
      },
      (frame) => {
        if (!frame.json || frame.isEndStream) return;
        const snapshot = this.parseAgentStateFrame(conversationId, frame.json);
        if (snapshot) {
          onState(snapshot);
        }
      },
      onDisconnect
    );
  }

  // =========================================================================
  // Frame Parsing & Mandatory Recursive Redaction (RT-SYNC-03)
  // =========================================================================

  private extractSummariesFromFrame(frameJson: Record<string, unknown>): DesktopConversationSummary[] {
    const out: DesktopConversationSummary[] = [];
    const seen = new Set<string>();

    const ingestEntry = (rawCascadeId: string, raw: Record<string, unknown>) => {
      if (out.length >= MAX_SUMMARIES_PER_FRAME) return;
      const cascadeId = sanitizeCascadeId(rawCascadeId);
      if (!cascadeId || seen.has(cascadeId)) return;
      const ann = (
        raw.annotations && typeof raw.annotations === 'object' && !Array.isArray(raw.annotations)
          ? raw.annotations
          : {}
      ) as Record<string, unknown>;
      const meta = (
        raw.metadata && typeof raw.metadata === 'object' && !Array.isArray(raw.metadata)
          ? raw.metadata
          : {}
      ) as Record<string, unknown>;
      const trajMeta = (
        raw.trajectoryMetadata &&
        typeof raw.trajectoryMetadata === 'object' &&
        !Array.isArray(raw.trajectoryMetadata)
          ? raw.trajectoryMetadata
          : {}
      ) as Record<string, unknown>;
      const st = (
        raw.state && typeof raw.state === 'object' && !Array.isArray(raw.state)
          ? raw.state
          : {}
      ) as Record<string, unknown>;
      const annTitle = typeof ann.title === 'string' ? ann.title.trim() : '';
      const rawSummary =
        (typeof raw.summary === 'string' && raw.summary.trim()) ||
        (typeof st.summary === 'string' && st.summary.trim()) ||
        '';
      const rawTitle =
        (annTitle && !isDefaultConversationTitle(annTitle) ? annTitle : '') ||
        rawSummary ||
        annTitle ||
        'Диалог на ноутбуке';
      const rawStatus = String(raw.status || raw.runState || st.runState || '');
      const isRunning =
        rawStatus === 'CASCADE_RUN_STATUS_RUNNING' || rawStatus === 'RUN_STATE_RUNNING';

      const uriSet = new Set<string>();
      const collectWorkspaces = (arr: unknown) => {
        if (!Array.isArray(arr)) return;
        for (const ws of arr as Array<Record<string, unknown>>) {
          if (typeof ws?.workspaceFolderAbsoluteUri === 'string' && ws.workspaceFolderAbsoluteUri.trim()) {
            uriSet.add(ws.workspaceFolderAbsoluteUri.trim());
          }
        }
      };
      const collectUris = (arr: unknown) => {
        if (!Array.isArray(arr)) return;
        for (const u of arr) {
          if (typeof u === 'string' && u.trim()) uriSet.add(u.trim());
        }
      };
      collectWorkspaces(raw.workspaces);
      collectWorkspaces(trajMeta.workspaces);
      collectUris(raw.workspaceUris);
      collectUris(trajMeta.workspaceUris);
      const uris = [...uriSet];

      const rootId =
        typeof trajMeta.rootConversationId === 'string' && trajMeta.rootConversationId.trim()
          ? trajMeta.rootConversationId.trim()
          : typeof meta.rootConversationId === 'string' && meta.rootConversationId.trim()
            ? meta.rootConversationId.trim()
            : null;
      const parentId =
        typeof raw.parentConversationId === 'string' && raw.parentConversationId.trim()
          ? raw.parentConversationId.trim()
          : typeof meta.parentConversationId === 'string' && meta.parentConversationId.trim()
            ? meta.parentConversationId.trim()
            : typeof trajMeta.parentConversationId === 'string' && trajMeta.parentConversationId.trim()
              ? trajMeta.parentConversationId.trim()
              : rootId && rootId.toLowerCase() !== cascadeId.trim().toLowerCase()
                ? rootId
                : null;
      const projectId =
        typeof meta.projectId === 'string' && meta.projectId.trim()
          ? meta.projectId.trim()
          : typeof trajMeta.projectId === 'string' && trajMeta.projectId.trim()
            ? trajMeta.projectId.trim()
            : typeof raw.projectId === 'string' && raw.projectId.trim()
              ? raw.projectId.trim()
              : null;

      // W4 + zero Date.now() fabrication (v1.0.10): parse both raw timestamps cleanly without inventing now()
      const rawCreated = raw.createdTime ?? meta.createTime ?? trajMeta.createdAt;
      const rawUpdated = raw.lastModifiedTime ?? st.updateTime ?? raw.updatedAt;
      const rawCreatedMs = parseTimestampMs(rawCreated, 0);
      const rawUpdatedMs = parseTimestampMs(rawUpdated, 0);
      const hasExplicitTimestamp = rawCreatedMs > 0 || rawUpdatedMs > 0;
      const createdAtMs = rawCreatedMs > 0 ? rawCreatedMs : rawUpdatedMs;
      const updatedAtMs = rawUpdatedMs > 0 ? rawUpdatedMs : rawCreatedMs;
      const hasRealTitleOrSummary = Boolean(
        (annTitle && !isDefaultConversationTitle(annTitle)) || rawSummary
      );
      const rawStep = raw.stepCount ?? st.stepCount;
      const stepCount =
        typeof rawStep === 'number' && Number.isFinite(rawStep) && rawStep >= 0
          ? Math.trunc(rawStep)
          : null;
      const source =
        typeof raw.source === 'string' && raw.source.trim()
          ? raw.source.trim()
          : typeof meta.source === 'string' && meta.source.trim()
            ? meta.source.trim()
            : null;
      const runState: 'idle' | 'running' = isRunning ? 'running' : 'idle';
      const isHollowTombstone = isHollowDesktopSummary({
        hasExplicitTimestamp,
        hasRealTitleOrSummary,
        stepCount,
        runState,
      });
      seen.add(cascadeId);
      out.push({
        cascadeId,
        title: this.redactor.redactString(rawTitle).slice(0, 64) || 'Диалог на ноутбуке',
        summary: this.redactor.redactString(rawSummary).slice(0, 200),
        createdAtMs,
        updatedAtMs,
        runState,
        workspaceUris: uris,
        archived: Boolean(ann.archived ?? raw.archived),
        parentConversationId: parentId,
        projectId,
        source,
        stepCount,
        hasExplicitTimestamp,
        hasRealTitleOrSummary,
        isHollowTombstone,
      });
    };

    // Handle map formats (`updates`, `summaries`, `trajectorySummaries`, `update.itemsUpdated`, etc.)
    const scanMap = (obj: unknown) => {
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
      for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
        if (out.length >= MAX_SUMMARIES_PER_FRAME) break;
        if (v && typeof v === 'object' && !Array.isArray(v)) {
          const rec = v as Record<string, unknown>;
          const cid = sanitizeCascadeId(
            typeof rec.cascadeId === 'string'
              ? rec.cascadeId
              : typeof rec.conversationId === 'string'
                ? rec.conversationId
                : /^[0-9a-f-]{16,}$/i.test(k)
                  ? k
                  : ''
          );
          if (cid) ingestEntry(cid, rec);
        }
      }
    };

    scanMap(frameJson.updates);
    scanMap(frameJson.summaries);
    scanMap(frameJson.trajectorySummaries);
    const update = frameJson.update as Record<string, unknown> | undefined;
    if (update && typeof update === 'object' && !Array.isArray(update)) {
      scanMap(update.updates);
      scanMap(update.itemsUpdated);
      scanMap(update.summaries);
      if (Array.isArray(update.entries)) {
        for (const e of update.entries as unknown[]) {
          if (out.length >= MAX_SUMMARIES_PER_FRAME) break;
          if (!e || typeof e !== 'object' || Array.isArray(e)) continue;
          const rec = e as Record<string, unknown>;
          const cid = sanitizeCascadeId(rec.cascadeId ?? rec.conversationId ?? rec.id);
          const sum = (
            rec.summary && typeof rec.summary === 'object' && !Array.isArray(rec.summary)
              ? rec.summary
              : rec
          ) as Record<string, unknown>;
          if (cid) ingestEntry(cid, sum);
        }
      }
    }

    return out;
  }

  private parseAgentStateFrame(
    fallbackConversationId: string,
    frameJson: Record<string, unknown>
  ): DesktopAgentStateSnapshot | null {
    const update = frameJson.update as Record<string, unknown> | undefined;
    if (!update || typeof update !== 'object') return null;

    const conversationId =
      typeof update.conversationId === 'string' && update.conversationId
        ? update.conversationId
        : fallbackConversationId;
    const trajectoryId =
      typeof update.trajectoryId === 'string' && update.trajectoryId
        ? update.trajectoryId
        : conversationId;

    const rawStatus = String(update.status || '');
    const status: 'idle' | 'running' | 'unknown' =
      rawStatus === 'CASCADE_RUN_STATUS_RUNNING'
        ? 'running'
        : rawStatus === 'CASCADE_RUN_STATUS_IDLE'
          ? 'idle'
          : 'unknown';
    const fullyIdle = Boolean(update.fullyIdle);

    const mainTraj = (update.mainTrajectoryUpdate ?? {}) as Record<string, unknown>;
    const stepsUpdate = (mainTraj.stepsUpdate ?? {}) as Record<string, unknown>;
    const rawSteps = Array.isArray(stepsUpdate.steps)
      ? (stepsUpdate.steps as Array<Record<string, unknown>>)
      : [];
    const rawIndices = Array.isArray(stepsUpdate.indices)
      ? (stepsUpdate.indices as Array<unknown>).map((n) => Number(n))
      : [];

    const steps: DesktopAgentStepSnapshot[] = [];
    const clearedInteractionStepIndices: number[] = [];

    for (let i = 0; i < rawSteps.length; i++) {
      const rawStep = rawSteps[i];
      if (!rawStep || typeof rawStep !== 'object') continue;
      const stepIndex = Number.isInteger(rawIndices[i]) ? rawIndices[i] : i;
      const stepType = String(rawStep.type || '');
      const stepStatus = String(rawStep.status || '');

      // Extract requestedInteraction BEFORE redacting rawTarget so Bridge can run PathJail locally,
      // while ensuring every display/wire field in DesktopRequestedInteraction is redacted (RT-SYNC-02 + RT-SYNC-03).
      let requestedInteraction: DesktopRequestedInteraction | null = null;
      if (
        rawStep.requestedInteraction &&
        typeof rawStep.requestedInteraction === 'object' &&
        !Array.isArray(rawStep.requestedInteraction)
      ) {
        requestedInteraction = extractTargetFromInteraction(
          rawStep.requestedInteraction as Record<string, unknown>,
          this.redactor,
          trajectoryId,
          stepIndex
        );
      } else {
        clearedInteractionStepIndices.push(stepIndex);
      }

      // Inspect raw userInput media BEFORE redaction & strip bulky base64 inlineData/thumbnail
      // so Redactor doesn't run regex passes over multi-megabyte JPEG/PNG payloads on every frame.
      const rawUserInput = rawStep.userInput as Record<string, unknown> | undefined;
      let rawHasMedia = false;
      let stepForRedaction: Record<string, unknown> = rawStep;
      if (rawUserInput && typeof rawUserInput === 'object') {
        const rawItems = Array.isArray(rawUserInput.items)
          ? (rawUserInput.items as Array<Record<string, unknown>>)
          : [];
        rawHasMedia =
          (Array.isArray(rawUserInput.media) && rawUserInput.media.length > 0) ||
          (Array.isArray(rawUserInput.images) && rawUserInput.images.length > 0) ||
          rawItems.some((it) => Boolean(it && typeof it === 'object' && (it.media || it.image)));
        if (rawHasMedia) {
          stepForRedaction = {
            ...rawStep,
            userInput: {
              ...rawUserInput,
              media: Array.isArray(rawUserInput.media)
                ? (rawUserInput.media as Array<Record<string, unknown>>).map((m) => ({
                    mimeType: typeof m?.mimeType === 'string' ? m.mimeType : '',
                  }))
                : undefined,
              images: Array.isArray(rawUserInput.images)
                ? (rawUserInput.images as Array<Record<string, unknown>>).map((img) => ({
                    mimeType: typeof img?.mimeType === 'string' ? img.mimeType : '',
                  }))
                : undefined,
            },
          };
        }
      }

      // Feature 6: Rewrite valid `<agent-embed>` and `[label](file://...)` links in assistant
      // plannerResponse text into opaque `arl-artifact://<32-hex>` tokens BEFORE `redactValue`
      // scrubs `%USERPROFILE%` and conversation UUIDs (NEVER touches thinking/userInput/tools).
      if (this.assistantArtifactRewriter) {
        const rawPlanner = stepForRedaction.plannerResponse as Record<string, unknown> | undefined;
        if (rawPlanner && typeof rawPlanner === 'object' && !Array.isArray(rawPlanner)) {
          const rewrittenPlanner: Record<string, unknown> = { ...rawPlanner };
          let plannerMutated = false;
          if (typeof rawPlanner.modifiedResponse === 'string' && rawPlanner.modifiedResponse) {
            rewrittenPlanner.modifiedResponse = this.assistantArtifactRewriter(rawPlanner.modifiedResponse);
            plannerMutated = true;
          }
          if (typeof rawPlanner.response === 'string' && rawPlanner.response) {
            rewrittenPlanner.response = this.assistantArtifactRewriter(rawPlanner.response);
            plannerMutated = true;
          }
          if (plannerMutated) {
            stepForRedaction = { ...stepForRedaction, plannerResponse: rewrittenPlanner };
          }
        }
      }

      // Recursively redact the entire step payload before extracting any display/chat fields (RT-SYNC-03)
      const safeStep = this.redactor.redactValue(stepForRedaction);
      const stepMeta = (safeStep.metadata ?? {}) as Record<string, unknown>;
      // Feature 7: Parse true step timestamps without fabricating Date.now() on every stream frame
      const parsedCreatedAtMs = parseTimestampMs(
        stepMeta.createdAt ??
          stepMeta.created_at ??
          safeStep.createdAt ??
          safeStep.created_at ??
          safeStep.timestamp,
        0
      );
      const parsedUpdatedAtMs = parseTimestampMs(
        stepMeta.completedAt ??
          stepMeta.completed_at ??
          stepMeta.updatedAt ??
          stepMeta.updated_at ??
          stepMeta.lastUpdatedAt ??
          safeStep.completedAt ??
          safeStep.updatedAt,
        0
      );

      const snap: DesktopAgentStepSnapshot = {
        stepIndex,
        type: stepType,
        status: stepStatus,
        requestedInteraction,
        ...(parsedCreatedAtMs > 0 ? { createdAtMs: parsedCreatedAtMs } : {}),
        ...(parsedUpdatedAtMs > 0 ? { updatedAtMs: parsedUpdatedAtMs } : {}),
      };

      // User input step
      const userInput = safeStep.userInput as Record<string, unknown> | undefined;
      if (userInput && typeof userInput === 'object') {
        const items = Array.isArray(userInput.items)
          ? (userInput.items as Array<Record<string, unknown>>)
          : [];
        const textParts = items
          .map((it) => (typeof it?.text === 'string' ? it.text : ''))
          .filter(Boolean);
        const rawUserText =
          textParts.join('\n').trim() ||
          (typeof userInput.userResponse === 'string' ? userInput.userResponse.trim() : '') ||
          (typeof userInput.query === 'string' ? userInput.query.trim() : '');
        if (rawUserText) snap.userText = rawUserText;
        snap.hasMedia =
          rawHasMedia ||
          (Array.isArray(userInput.media) && userInput.media.length > 0) ||
          (Array.isArray(userInput.images) && userInput.images.length > 0);
      }

      // Planner response / thinking step
      const planner = safeStep.plannerResponse as Record<string, unknown> | undefined;
      if (planner && typeof planner === 'object') {
        const respText =
          (typeof planner.modifiedResponse === 'string' && planner.modifiedResponse) ||
          (typeof planner.response === 'string' && planner.response) ||
          '';
        const thinkText = typeof planner.thinking === 'string' ? planner.thinking : '';
        if (respText) snap.plannerResponseText = respText;
        if (thinkText) snap.plannerThinkingText = thinkText;
        if (typeof stepMeta.generatorModel === 'string' && stepMeta.generatorModel) {
          snap.plannerModel = stepMeta.generatorModel;
        }
        const toolCalls = Array.isArray(planner.toolCalls)
          ? (planner.toolCalls as Array<Record<string, unknown>>)
          : [];
        for (const tc of toolCalls) {
          if (!tc || typeof tc !== 'object') continue;
          const tcName = String(tc.name || tc.functionName || '').trim().toLowerCase();
          if (tcName !== 'update_focus' && tcName !== 'run_command') continue;
          let parsedArgs: Record<string, unknown> | null = null;
          if (tc.args && typeof tc.args === 'object' && !Array.isArray(tc.args)) {
            parsedArgs = tc.args as Record<string, unknown>;
          } else if (tc.arguments && typeof tc.arguments === 'object' && !Array.isArray(tc.arguments)) {
            parsedArgs = tc.arguments as Record<string, unknown>;
          } else if (typeof tc.argumentsJson === 'string' && tc.argumentsJson.trim()) {
            try {
              const p = JSON.parse(tc.argumentsJson);
              if (p && typeof p === 'object' && !Array.isArray(p)) {
                parsedArgs = p as Record<string, unknown>;
              }
            } catch {}
          }
          if (!parsedArgs) continue;
          if (tcName === 'update_focus' && typeof parsedArgs.focus === 'string' && parsedArgs.focus.trim()) {
            snap.plannerFocusHint = this.redactor.redactString(parsedArgs.focus).trim().slice(0, 140);
            break;
          }
          if (
            tcName === 'run_command' &&
            !snap.plannerFocusHint &&
            typeof parsedArgs.toolSummary === 'string' &&
            parsedArgs.toolSummary.trim()
          ) {
            snap.plannerFocusHint = this.redactor.redactString(parsedArgs.toolSummary).trim().slice(0, 140);
          }
        }
      }

      // Tool steps (run_command, view_file, write_to_file, edit_file, etc.)
      const runCmd = safeStep.runCommand as Record<string, unknown> | undefined;
      const viewFile = safeStep.viewFile as Record<string, unknown> | undefined;
      const writeFile = safeStep.writeToFile as Record<string, unknown> | undefined;
      const editFile = safeStep.editFile as Record<string, unknown> | undefined;
      if (runCmd && typeof runCmd === 'object') {
        snap.toolName = 'run_command';
        snap.toolStatus = mapStepStatusToToolStatus(stepStatus);
        snap.toolCommandOrPath = String(runCmd.commandLine || runCmd.proposedCommandLine || '').slice(0, 1200);
      } else if (viewFile && typeof viewFile === 'object') {
        snap.toolName = 'read_file';
        snap.toolStatus = mapStepStatusToToolStatus(stepStatus);
        snap.toolCommandOrPath = stripFileUriPrefix(String(viewFile.absolutePathUri || '')).slice(0, 1200);
      } else if (writeFile && typeof writeFile === 'object') {
        snap.toolName = 'write_file';
        snap.toolStatus = mapStepStatusToToolStatus(stepStatus);
        snap.toolCommandOrPath = stripFileUriPrefix(String(writeFile.targetFile || writeFile.absolutePathUri || '')).slice(0, 1200);
      } else if (editFile && typeof editFile === 'object') {
        snap.toolName = 'edit_file';
        snap.toolStatus = mapStepStatusToToolStatus(stepStatus);
        snap.toolCommandOrPath = stripFileUriPrefix(String(editFile.targetFile || editFile.absolutePathUri || '')).slice(0, 1200);
      }

      const errObj = safeStep.error as Record<string, unknown> | undefined;
      if (errObj && typeof errObj === 'object') {
        const msg = String(errObj.userErrorMessage || errObj.shortError || '').trim();
        if (msg) snap.errorMessage = msg.slice(0, 500);
      }

      steps.push(snap);
    }

    return {
      conversationId,
      trajectoryId,
      status,
      fullyIdle,
      steps,
      clearedInteractionStepIndices,
    };
  }

  // =========================================================================
  // Low-level Loopback HTTP Helpers
  // =========================================================================

  private requireEndpoint(): DesktopHubEndpoint {
    if (!this.endpoint) {
      throw new Error('Desktop Language Server is not connected.');
    }
    return this.endpoint;
  }

  private callUnaryOnEndpoint(
    ep: DesktopHubEndpoint,
    rpcPath: string,
    bodyObj: Record<string, unknown>,
    csrfHeaderName: 'x-codeium-csrf-token' | 'x-antigravity-csrf-token',
    timeoutMs: number
  ): Promise<{ status: number; raw: string; json: Record<string, unknown> | null }> {
    return new Promise((resolve, reject) => {
      const body = JSON.stringify(bodyObj);
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: ep.httpPort,
          path: rpcPath,
          method: 'POST',
          agent: false,
          headers: {
            'Content-Type': 'application/json',
            'Connect-Protocol-Version': '1',
            [csrfHeaderName]: ep.csrfToken,
            'Content-Length': Buffer.byteLength(body),
          },
          timeout: timeoutMs,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            let json: Record<string, unknown> | null = null;
            if (raw.trim().length > 0) {
              try {
                json = JSON.parse(raw) as Record<string, unknown>;
              } catch {
                json = null;
              }
            }
            resolve({ status: res.statusCode ?? 0, raw, json });
          });
        }
      );
      req.on('error', (err) => reject(err));
      req.on('timeout', () => {
        req.destroy(new Error(`Desktop LS unary timeout (${timeoutMs}ms)`));
      });
      req.write(body);
      req.end();
    });
  }

  private openConnectStream(
    ep: DesktopHubEndpoint,
    rpcPath: string,
    bodyObj: Record<string, unknown>,
    onFrame: (frame: DecodedConnectFrame) => void,
    onDisconnect: (reason: string) => void
  ): ActiveStreamHandle {
    const framedBody = encodeConnectFrame(bodyObj);
    const decoder = new ConnectFrameDecoder();
    let closed = false;
    let disconnectFired = false;

    const fireDisconnect = (reason: string) => {
      if (closed || disconnectFired) return;
      disconnectFired = true;
      this.activeStreams.delete(handle);
      onDisconnect(reason);
    };

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: ep.httpPort,
        path: rpcPath,
        method: 'POST',
        agent: false,
        headers: {
          'Content-Type': 'application/connect+json',
          'Connect-Protocol-Version': '1',
          'x-codeium-csrf-token': ep.csrfToken,
          'Content-Length': framedBody.length,
        },
      },
      (res) => {
        if ((res.statusCode ?? 0) !== 200) {
          res.resume();
          fireDisconnect(`HTTP ${res.statusCode ?? 0}`);
          return;
        }
        res.on('data', (chunk: Buffer) => {
          if (closed) return;
          try {
            const frames = decoder.push(chunk);
            for (const f of frames) {
              onFrame(f);
              if (f.isEndStream) {
                fireDisconnect(f.error?.message || 'end_stream');
                return;
              }
            }
          } catch (err) {
            fireDisconnect(err instanceof Error ? err.message : 'decode_error');
            try {
              req.destroy();
            } catch {}
          }
        });
        res.on('end', () => fireDisconnect('eof'));
        res.on('error', (err) => fireDisconnect(err.message || 'stream_error'));
      }
    );

    req.on('error', (err) => fireDisconnect(err.message || 'request_error'));
    req.write(framedBody);
    req.end();

    const handle: ActiveStreamHandle = {
      close: () => {
        if (closed) return;
        closed = true;
        this.activeStreams.delete(handle);
        try {
          req.destroy();
        } catch {}
      },
    };
    this.activeStreams.add(handle);
    return handle;
  }
}

function mapStepStatusToToolStatus(stepStatus: string): string {
  switch (stepStatus) {
    case 'CORTEX_STEP_STATUS_DONE':
      return 'completed';
    case 'CORTEX_STEP_STATUS_ERROR':
      return 'failed';
    case 'CORTEX_STEP_STATUS_WAITING':
      return 'pending';
    default:
      return 'in_progress';
  }
}
