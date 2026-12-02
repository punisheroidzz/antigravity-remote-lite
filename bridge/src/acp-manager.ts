import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { MAX_PROMPT_ATTACHMENTS, type AttachmentStore } from './attachments.js';
import { parseFileUriToLocalPath, type ArtifactPreviewStore } from './artifact-preview.js';
import { BRIDGE_VERSION, isAgyBinaryAvailable, resolveAgyBinary } from './config.js';
import {
  buildInteractionResponsePayload,
  canExecuteOnDesktopLs,
  deriveInitialWindowPolicy,
  DesktopLsClient,
  isDefaultConversationTitle,
  isRawModelPlaceholder,
  parseTimestampMs,
  pathToFileUri,
  resolveHumanModelFromPlaceholder,
  type ActiveStreamHandle,
  type DesktopAgentStateSnapshot,
  type DesktopConversationSummary,
  type DesktopProjectEntry,
  type DesktopRequestedInteraction,
} from './desktop-ls-client.js';
import {
  expandLocalEnvVars,
  hasSensitivePathSegment,
  validateTargetFileInsideWindowCwd,
} from './path-jail.js';
import { normalizeWindowsToolPath, type Redactor } from './redactor.js';
import { inspectCliDenyBaseline, type BaselineSettingsAudit } from './security.js';
import {
  BUILTIN_SLASH_COMMANDS,
  discoverSlashCommands,
  type DiscoverSlashCommandsOptions,
} from './slash-commands.js';
import type { BridgeStorage, StoredWindowRow } from './storage.js';
import { toWindowSummaryDto } from './storage.js';
import type { SwarmWatcher } from './swarm-watcher.js';
import type {
  BridgeCapabilitiesDto,
  BridgeConfig,
  ChatMessageDto,
  DiffDto,
  NamedOptionDto,
  PermissionOptionDto,
  PermissionRequestDto,
  PolicyPreset,
  ProjectSummaryDto,
  SwarmStateWireDto,
  WindowSummaryDto,
} from './types.js';

export { BUILTIN_SLASH_COMMANDS, discoverSlashCommands };

const PERMISSION_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes safety cap
const WORKER_UUID_PREFIX_REGEX = /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):(.*)$/i;
const DESKTOP_LIST_SYNC_INTERVAL_MS = 15_000;
const DESKTOP_TRANSCRIPT_TAIL_INTERVAL_MS = 1_500;
export const NEW_MOBILE_WINDOW_PRUNE_GRACE_MS = 15_000;
export const MAX_QUEUED_FOLLOWUPS_PER_WINDOW = 10;
const MAX_THOUGHT_BULLETS = 12;
const MAX_THOUGHT_SUMMARY_CHARS = 120;
const MAX_THOUGHT_BULLET_CHARS = 110;
const GENERAL_CHAT_PROJECT_ID = 'outside-of-project';
const GENERAL_CHAT_CWD_DISPLAY = 'Общий диалог';
const GENERAL_LIST_FETCH_LIMIT = 500;
const PER_PROJECT_LIST_FETCH_LIMIT = 500;
const MAX_SYNCED_DESKTOP_WINDOWS = 1_000;
const MAX_EAGER_LS_STREAMS = 24;
const MAX_CONCURRENT_IDLE_LS_STREAMS = 28;
const MAX_JETBOX_ACTIVE_SUMMARIES = 2_000;
const MAX_TRANSCRIPT_LINE_BYTES = 2 * 1024 * 1024; // 2 MiB line safety cap for transcript_full.jsonl

function stripRawTagsAndUrisForBullet(input: string): string {
  return input
    .replace(/<(?!redacted-)[a-zA-Z/][^>\n]{0,80}>/g, ' ')
    .replace(/\b(?:sidecar|file):\/\/[^\s)\]]+/gi, ' ');
}

/**
 * Extracts a concise single-line reasoning step headline from redacted thinking text
 * (preferring explicit `update_focus` / `run_command` focus hints when present).
 */
export function extractThoughtStepBullet(
  redactedThinking: string,
  focusHint?: string | null
): string {
  const cleanFocus = stripRawTagsAndUrisForBullet(focusHint ?? '')
    .replace(/^\s*>+\s*/gm, '')
    .replace(/[*_`#]+/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleanFocus.length >= 4) {
    return cleanFocus.slice(0, MAX_THOUGHT_BULLET_CHARS);
  }
  const text = stripRawTagsAndUrisForBullet(redactedThinking).trim();
  if (!text) return '';

  // 1. Prefer markdown heading or leading bold summary line
  const headingMatch = text.match(/^(?:#{1,4}\s+([^\n]{4,110})|\*\*([^*\n]{4,100})\*\*)/m);
  if (headingMatch) {
    const raw = (headingMatch[1] ?? headingMatch[2] ?? '')
      .replace(/^\s*>+\s*/gm, '')
      .replace(/[*_`#]+/g, '')
      .replace(/^[-•*\d.)]+\s*/, '')
      .replace(/\s+/g, ' ')
      .trim();
    if (raw.length >= 4) return raw.slice(0, MAX_THOUGHT_BULLET_CHARS);
  }

  // 2. First meaningful sentence with code blocks & markdown stripped
  const plain = text
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/^\s*>+\s*/gm, '')
    .replace(/[*_`#]+/g, '')
    .replace(/\s+/g, ' ')
    .trim();
  const sentences = plain
    .split(/(?<=[.!?])\s+/)
    .map((s) => s.replace(/^[-•*\d.)]+\s*/, '').trim())
    .filter((s) => s.length >= 6);
  const candidate = sentences[0] ?? plain;
  if (candidate.length <= MAX_THOUGHT_BULLET_CHARS) return candidate;
  const cut = candidate.slice(0, MAX_THOUGHT_BULLET_CHARS);
  const lastSpace = cut.lastIndexOf(' ');
  return `${(lastSpace > 40 ? cut.slice(0, lastSpace) : cut).trim()}…`;
}

/**
 * Builds a concise 1-line summary (without step-count prefix) from coalesced reasoning bullets.
 */
export function buildThoughtGroupSummary(bullets: string[]): string {
  const unique: string[] = [];
  for (const b of bullets) {
    const norm = b.replace(/\s+/g, ' ').trim();
    if (norm && unique[unique.length - 1] !== norm) unique.push(norm);
  }
  if (unique.length === 0) return '';
  if (unique.length === 1) return unique[0].slice(0, MAX_THOUGHT_SUMMARY_CHARS);
  const latest = unique[unique.length - 1];
  if (latest.length >= 48) return latest.slice(0, MAX_THOUGHT_SUMMARY_CHARS);
  const first = unique[0];
  const combined = `${first}; ${latest}`;
  return combined.length <= MAX_THOUGHT_SUMMARY_CHARS
    ? combined
    : latest.slice(0, MAX_THOUGHT_SUMMARY_CHARS);
}

function extractFocusHintFromToolCalls(toolCalls: unknown, redactor: Redactor): string | null {
  if (!Array.isArray(toolCalls)) return null;
  let fallbackSummary: string | null = null;
  for (const raw of toolCalls) {
    if (!raw || typeof raw !== 'object') continue;
    const tc = raw as Record<string, unknown>;
    const name = String(tc.name || tc.functionName || '').trim().toLowerCase();
    if (name !== 'update_focus' && name !== 'run_command') continue;
    let argsObj: Record<string, unknown> | null = null;
    if (tc.args && typeof tc.args === 'object' && !Array.isArray(tc.args)) {
      argsObj = tc.args as Record<string, unknown>;
    } else if (tc.arguments && typeof tc.arguments === 'object' && !Array.isArray(tc.arguments)) {
      argsObj = tc.arguments as Record<string, unknown>;
    } else if (typeof tc.arguments === 'string' && tc.arguments.trim()) {
      try {
        const parsed = JSON.parse(tc.arguments);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          argsObj = parsed as Record<string, unknown>;
        }
      } catch {}
    } else if (typeof tc.argumentsJson === 'string' && tc.argumentsJson.trim()) {
      try {
        const parsed = JSON.parse(tc.argumentsJson);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          argsObj = parsed as Record<string, unknown>;
        }
      } catch {}
    }
    if (!argsObj) continue;
    if (name === 'update_focus' && typeof argsObj.focus === 'string' && argsObj.focus.trim()) {
      return redactor.redactString(argsObj.focus).trim().slice(0, 140);
    }
    if (
      name === 'run_command' &&
      !fallbackSummary &&
      typeof argsObj.toolSummary === 'string' &&
      argsObj.toolSummary.trim()
    ) {
      fallbackSummary = redactor.redactString(argsObj.toolSummary).trim().slice(0, 140);
    }
  }
  return fallbackSummary;
}

function dedupeThoughtBullets(rawBullets: string[], redactor: Redactor): string[] {
  const out: string[] = [];
  for (const b of rawBullets) {
    const clean = redactor.redactString(b).replace(/\s+/g, ' ').trim().slice(0, MAX_THOUGHT_BULLET_CHARS);
    if (clean && out[out.length - 1] !== clean) {
      out.push(clean);
      if (out.length >= MAX_THOUGHT_BULLETS) break;
    }
  }
  return out;
}

function buildCoalescedThoughtMessage(
  messageId: string,
  steps: Array<{ bullet: string; rawText: string }>,
  createdAt: number,
  isStreaming: boolean,
  redactor: Redactor,
  updatedAt?: number
): ChatMessageDto {
  const stepCount = Math.max(1, steps.length);
  const bullets = dedupeThoughtBullets(
    steps.map((s) => s.bullet).filter((b) => b.length > 0),
    redactor
  );
  const rawSummary = buildThoughtGroupSummary(bullets);
  const summary = rawSummary ? redactor.redactString(rawSummary).slice(0, MAX_THOUGHT_SUMMARY_CHARS) : null;
  const text =
    stepCount === 1
      ? steps[0].rawText
      : bullets.length > 0
        ? bullets.map((b) => `• ${b}`).join('\n').slice(0, 6_000)
        : steps[steps.length - 1].rawText;
  const effectiveUpdatedAt =
    typeof updatedAt === 'number' && Number.isFinite(updatedAt) && updatedAt > 0
      ? Math.max(createdAt, Math.floor(updatedAt))
      : createdAt;

  return {
    messageId,
    role: 'thought',
    text,
    isStreaming,
    thoughtSummary: summary,
    thoughtStepCount: stepCount,
    ...(bullets.length > 0 ? { thoughtSteps: bullets } : {}),
    createdAt,
    updatedAt: effectiveUpdatedAt,
  };
}

function stripLegacyLaptopPrefix(cwdDisplay: string): string {
  return cwdDisplay.replace(/^Ноутбук · /, '');
}

function isGeneralUnmatchedCwdDisplay(cwdDisplay: string): boolean {
  const clean = stripLegacyLaptopPrefix(cwdDisplay);
  return (
    clean === 'Desktop' ||
    clean === GENERAL_CHAT_CWD_DISPLAY ||
    clean === 'Быстрый чат'
  );
}

export const DEFAULT_ACP_MODELS: NamedOptionDto[] = [
  { id: 'gemini-4-neon', name: 'Gemini 4 Neon' },
  { id: 'gemini-4-carbon', name: 'Gemini 4 Carbon' },
  { id: 'claude-opus-5-5', name: 'Claude Opus 5.5' },
  { id: 'claude-sonnet-5-5', name: 'Claude Sonnet 5.5' },
  { id: 'gemini-4-hydrogen', name: 'Gemini 4 Hydrogen' },
  { id: 'gemini-4-argon', name: 'Gemini 4 Argon' },
  { id: 'gemini-3.8-flash', name: 'Gemini 3.8 Flash' },
  { id: 'gpt-oss-120b', name: 'GPT-OSS 120B' },
];

export const DEFAULT_THOUGHT_LEVELS: NamedOptionDto[] = [
  { id: 'low', name: 'Low' },
  { id: 'medium', name: 'Medium' },
  { id: 'high', name: 'High' },
  { id: 'xhigh', name: 'Extra' },
];

type WorkerPoolKind = 'standard' | 'sandbox' | 'turbo';

interface JsonRpcRequestMsg {
  jsonrpc: '2.0';
  id: number | string;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponseMsg {
  jsonrpc: '2.0';
  id: number | string;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

interface JsonRpcNotificationMsg {
  jsonrpc: '2.0';
  method: string;
  params?: Record<string, unknown>;
}

interface RawConfigOption {
  id?: string;
  name?: string;
  category?: string;
  currentValue?: string;
  options?: Array<{ value?: string; id?: string; name?: string; options?: Array<{ value?: string; id?: string; name?: string }> }>;
}

interface RawSessionResult {
  sessionId?: string;
  configOptions?: RawConfigOption[];
  models?: {
    currentModelId?: string;
    availableModels?: Array<{ modelId?: string; id?: string; name?: string }>;
  };
}

interface PendingRpc {
  resolve: (val: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

interface PendingPermissionEntry {
  source: 'acp' | 'desktop_ls';
  dto: PermissionRequestDto;
  acpSessionId: string;
  rawOptions: PermissionOptionDto[];
  resolve?: (result: { outcome: { outcome: 'selected'; optionId: string } }) => void;
  lsCascadeId?: string;
  lsStepIndex?: number;
  lsInteraction?: DesktopRequestedInteraction;
  timer: NodeJS.Timeout;
}

interface RawSessionListEntry {
  sessionId?: string;
  cwd?: string;
  title?: string;
  updatedAt?: string | number;
}

interface ResolvedWorkspaceRootEntry {
  id: string;
  label: string;
  realPath: string;
  lowerPath: string;
  slashPath: string;
}

interface QueuedFollowUpEntry {
  messageId: string;
  cleanText: string;
  effectiveText: string;
  redactedUserText: string;
  attachmentIds: string[];
  deviceId: string;
  createdAt: number;
}

interface ActiveWindowRuntime {
  row: StoredWindowRow;
  pool: WorkerPoolKind;
  attachedWorker: AcpRpcProcess | null;
  runState: 'idle' | 'running';
  startingTurn: boolean;
  cancelGeneration: number;
  syncMode: 'live_desktop' | 'isolated_cli';
  needsDesktopReload: boolean;
  activeAgentMsgId: string | null;
  activeAgentText: string;
  emittedAgentText: string;
  activeAgentCreatedAt: number;
  activeAgentUpdatedAt: number;
  activeThoughtMsgId: string | null;
  activeThoughtText: string;
  emittedThoughtText: string;
  activeThoughtCreatedAt: number;
  activeThoughtUpdatedAt: number;
  acpThoughtBullets: string[];
  acpThoughtStepCount: number;
  acpThoughtCurrentSegment: string;
  acpToolCreatedAt: Map<string, number>;
  turnChunksReceived: number;
  lastCommandsSig: string;
  lastActivityAt: number;
  isDesktopSynced: boolean;
  transcriptPath: string | null;
  transcriptOffset: number;
  transcriptPartial: string;
  transcriptPendingThoughtFirstIdx: number | null;
  transcriptPendingThoughtCreatedAt: number;
  transcriptPendingThoughtUpdatedAt: number;
  transcriptPendingThoughtSteps: Array<{ bullet: string; rawText: string }>;
  ignoreTranscriptUntilMs: number;
  workspaceMatched: boolean;
  lsStateStream: ActiveStreamHandle | null;
  lsSubscribedCascadeId: string | null;
  lsReattachTimer?: NodeJS.Timeout | null;
  lsCreatedUnstarted: boolean;
  lsStepEmittedText: Map<number, string>;
  lsStepEmittedThought: Map<number, string>;
  lsStepLastToolSig: Map<number, string>;
  lsStepCreatedAt: Map<number, number>;
  lsStepFinalizedAgent: Set<number>;
  lsActiveThoughtGroupId: string | null;
  lsActiveThoughtCreatedAt: number;
  lsActiveThoughtUpdatedAt: number;
  lsThoughtSteps: Map<number, { bullet: string; rawText: string }>;
  lsFinalizedThoughtStepIndices: Set<number>;
  lsLastThoughtEmitSig: string;
  lsLastPersistedThoughtSig: string;
  lsSeenRunning: boolean;
  lsFallbackNoticeShownForPreset: string | null;
  lastSentUserText: string | null;
  lastSentEffectiveText: string | null;
  lastSentUserAtMs: number;
  pendingFollowUps: QueuedFollowUpEntry[];
  steerInterruptPending?: boolean;
}

export interface AcpManagerEvents {
  windowUpdated: [window: WindowSummaryDto];
  windowClosed: [windowId: string];
  chatMessage: [windowId: string, message: ChatMessageDto];
  chatDelta: [windowId: string, messageId: string, role: 'agent' | 'thought', delta: string];
  chatTurnEnd: [windowId: string, stopReason: string, error: string | null];
  permRequest: [permission: PermissionRequestDto];
  permResolved: [permId: string, optionId: string];
  error: [code: string, message: string, windowId: string | null];
  activityChanged: [hasRunningTurns: boolean];
  desktopSessionTurnCompleted: [acpSessionId: string];
}

const activeAgyChildren = new Set<ChildProcess>();

function killChildTree(child: ChildProcess | null): void {
  if (!child) return;
  activeAgyChildren.delete(child);
  if (process.platform === 'win32' && child.pid) {
    // Run taskkill /F /T FIRST while parent PID is still alive so Windows tears down
    // the entire process tree (including --process-per-session child agy.exe processes).
    try {
      execFileSync('taskkill', ['/F', '/T', '/PID', String(child.pid)], {
        stdio: 'ignore',
        windowsHide: true,
      });
    } catch {}
  }
  if (child.exitCode !== null) return;
  try {
    child.kill('SIGTERM');
  } catch {}
}

process.on('exit', () => {
  for (const child of activeAgyChildren) {
    killChildTree(child);
  }
});

/**
 * Low-level stdio JSON-RPC 2.0 client wrapping `agy.exe acp`.
 * Spawns strictly with `shell: false, windowsHide: true` and cleans up the full Windows process tree.
 */
export interface AntigravityStatusDto {
  desktopConnected: boolean;
  desktopLsVersion: string | null;
  agyAvailable: boolean;
  mode: 'live_desktop' | 'cli_ready' | 'not_detected';
}

function formatAcpFailureMessage(base: string, stderrSummary: string): string {
  const combined = `${base} ${stderrSummary}`;
  if (/--login|not authenticated|unauthenticated|oauth token|login required|credentials/i.test(combined)) {
    const detail = stderrSummary ? ` (${stderrSummary})` : '';
    return `Antigravity CLI is not signed in. Run "agy acp --login" on your PC or open Antigravity Desktop.${detail}`;
  }
  return stderrSummary ? `${base}: ${stderrSummary}` : base;
}

export class AcpRpcProcess {
  private child: ChildProcess | null = null;
  private nextId = 1;
  private readonly pending = new Map<number, PendingRpc>();
  public readonly stderrTail: string[] = [];
  public exited = false;
  public exitCode: number | null = null;
  private initialized = false;

  public onNotification: ((msg: JsonRpcNotificationMsg) => void) | null = null;
  public onRequest: ((msg: JsonRpcRequestMsg) => Promise<unknown>) | null = null;
  public onExit: ((code: number | null, exitMessage?: string) => void) | null = null;

  constructor(
    private readonly agyBinary: string,
    private readonly extraArgs: string[],
    private readonly cwd: string,
    private readonly redactor: Redactor
  ) {}

  getRecentStderrSummary(): string {
    return this.stderrTail
      .map((line) => line.trim())
      .filter((line) => line.length > 0)
      .slice(-2)
      .join(' | ')
      .slice(0, 320);
  }

  start(): void {
    if (this.child) return;
    // Security (RT-P0-3): never pass --override_user_agent_name or --ide-mcp-port
    const args = ['acp', ...this.extraArgs];
    this.child = spawn(this.agyBinary, args, {
      cwd: this.cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
    });
    activeAgyChildren.add(this.child);

    if (this.child.stdout) {
      const rlOut = readline.createInterface({ input: this.child.stdout });
      rlOut.on('line', (line) => this.handleStdoutLine(line));
    }

    if (this.child.stderr) {
      const rlErr = readline.createInterface({ input: this.child.stderr });
      rlErr.on('line', (line) => {
        if (this.stderrTail.length >= 100) this.stderrTail.shift();
        this.stderrTail.push(this.redactor.redactString(line).slice(0, 300));
      });
    }

    this.child.on('error', (err) => {
      this.exited = true;
      if (this.child) activeAgyChildren.delete(this.child);
      const code = (err as NodeJS.ErrnoException).code;
      const friendly =
        code === 'ENOENT'
          ? 'Antigravity Desktop is not running and Antigravity CLI (agy) was not found on this PC. Open Antigravity Desktop or install agy CLI and run "agy acp --login".'
          : `ACP process error: ${err.message}`;
      this.failAllPending(new Error(friendly));
    });

    this.child.on('exit', (code) => {
      this.exited = true;
      this.exitCode = code;
      if (this.child) activeAgyChildren.delete(this.child);
      const exitMsg = formatAcpFailureMessage(
        `ACP process exited (code=${code ?? 'signal'})`,
        this.getRecentStderrSummary()
      );
      this.failAllPending(new Error(exitMsg));
      this.onExit?.(code, exitMsg);
    });
  }

  private handleStdoutLine(line: string): void {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      return; // Safely ignore stray non-JSON stdout
    }

    if (parsed.id !== undefined && typeof parsed.method === 'string') {
      const req = parsed as unknown as JsonRpcRequestMsg;
      if (this.onRequest) {
        Promise.resolve(this.onRequest(req))
          .then((result) => {
            this.sendRaw({ jsonrpc: '2.0', id: req.id, result });
          })
          .catch((err: unknown) => {
            this.sendRaw({
              jsonrpc: '2.0',
              id: req.id,
              error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
            });
          });
      } else {
        this.sendRaw({
          jsonrpc: '2.0',
          id: req.id,
          error: { code: -32601, message: `Unhandled client request: ${req.method}` },
        });
      }
      return;
    }

    if (parsed.id !== undefined) {
      const resp = parsed as unknown as JsonRpcResponseMsg;
      const p = this.pending.get(Number(resp.id));
      if (p) {
        clearTimeout(p.timer);
        this.pending.delete(Number(resp.id));
        if (resp.error) {
          p.reject(new Error(resp.error.message || `ACP RPC error (${resp.error.code})`));
        } else {
          p.resolve(resp.result);
        }
      }
      return;
    }

    if (typeof parsed.method === 'string') {
      this.onNotification?.(parsed as unknown as JsonRpcNotificationMsg);
    }
  }

  private failAllPending(err: Error): void {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    this.pending.clear();
  }

  sendRaw(obj: unknown): void {
    if (!this.child || this.exited || !this.child.stdin || this.child.stdin.destroyed) return;
    this.child.stdin.write(JSON.stringify(obj) + '\n');
  }

  request<T = unknown>(method: string, params: Record<string, unknown>, timeoutMs = 45_000): Promise<T> {
    if (!this.child || this.exited) {
      return Promise.reject(new Error(`ACP worker is not running for ${method}`));
    }
    return new Promise<T>((resolve, reject) => {
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`ACP timeout (${timeoutMs}ms) waiting for ${method}`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        timer,
      });
      this.sendRaw({ jsonrpc: '2.0', id, method, params });
    });
  }

  notify(method: string, params: Record<string, unknown>): void {
    this.sendRaw({ jsonrpc: '2.0', method, params });
  }

  async ensureInitialized(): Promise<void> {
    if (this.initialized) return;
    this.start();
    await this.request(
      'initialize',
      {
        protocolVersion: 1,
        clientInfo: { name: 'antigravity-remote-lite', version: BRIDGE_VERSION },
        clientCapabilities: {
          fs: { readTextFile: false, writeTextFile: false },
          terminal: false,
        },
      },
      25_000
    );
    this.initialized = true;
  }

  isAlive(): boolean {
    return Boolean(this.child && !this.exited && this.child.exitCode === null);
  }

  async stop(): Promise<void> {
    if (!this.child) return;
    const target = this.child;
    this.child = null;
    this.initialized = false;
    try {
      target.stdin?.end();
    } catch {}
    if (process.platform !== 'win32') {
      await new Promise((r) => setTimeout(r, 200));
    }
    killChildTree(target);
  }
}

export interface DesktopProjectRuntime {
  projectId: string;
  projectKey: string;
  name: string;
  folderUris: string[];
  safeLocalDir: string | null;
}

export interface CreateWindowOptions {
  workspaceFree?: boolean;
  desktopProjectId?: string;
  projectKey?: string | null;
  projectName?: string | null;
  projectFolderUris?: string[];
}

export interface AcpManagerInterface extends EventEmitter {
  runStartupChecks(options?: { skipSandboxProbe?: boolean; probeCwd?: string; runLiveSandboxCommandProbe?: boolean }): Promise<BridgeCapabilitiesDto>;
  getCapabilities(): BridgeCapabilitiesDto;
  getAntigravityStatus?(): AntigravityStatusDto;
  listWindows(): WindowSummaryDto[];
  listProjects?(): ProjectSummaryDto[];
  resolveDesktopProjectByKey?(projectKey: string): DesktopProjectRuntime | null;
  refreshDesktopProjects?(): Promise<DesktopProjectRuntime[]>;
  getWindow(windowId: string): WindowSummaryDto | null;
  getWindowIdForSession(acpSessionId: string): string | null;
  getSwarmsByWindow(): Record<string, SwarmStateWireDto>;
  notifySwarmChangedForSession(convId: string): void;
  getInProgressMessages(windowId: string): ChatMessageDto[];
  getPendingPermissions(): PermissionRequestDto[];
  hasRunningTurns(): boolean;
  createWindow(cwd: string, title?: string, customCwdDisplay?: string, options?: CreateWindowOptions): Promise<WindowSummaryDto>;
  sendPrompt(
    windowId: string,
    text: string,
    attachmentIds: string[],
    deviceId: string,
    sendImmediate?: boolean
  ): Promise<void>;
  purgePendingFollowUpsForDevice?(deviceId?: string): number;
  cancelTurn(windowId: string): Promise<void>;
  setConfig(windowId: string, configId: 'model' | 'thought_level', value: string): Promise<WindowSummaryDto>;
  setPolicy(windowId: string, policy: PolicyPreset): Promise<WindowSummaryDto>;
  respondPermission(permId: string, optionId: string, actor: string): Promise<boolean>;
  activateWindow?(windowId: string): void;
  closeWindow(windowId: string): Promise<void>;
  shutdown(): Promise<void>;
}

export class AcpManager extends EventEmitter implements AcpManagerInterface {
  private readonly agyBinary: string;
  private readonly userProfile: string;
  private readonly desktopBrainRoot: string;
  private readonly resolvedRoots: ResolvedWorkspaceRootEntry[];
  private readonly workers = new Map<WorkerPoolKind, AcpRpcProcess>();
  private readonly windows = new Map<string, ActiveWindowRuntime>();
  private readonly acpSessionToWindowId = new Map<string, string>();
  private readonly knownDesktopProjects = new Map<string, DesktopProjectRuntime>();
  private readonly projectKeyToId = new Map<string, string>();
  private readonly focusedWindowIds: string[] = [];
  private readonly lastSwarmSummaryByWindow = new Map<string, string>();
  private readonly pendingPermissions = new Map<string, PendingPermissionEntry>();
  private readonly pendingLsInteractionKeys = new Map<string, string>();
  private readonly inFlightLsInteractionKeys = new Set<string>();
  private readonly desktopLs: DesktopLsClient | null;
  private readonly createSandboxProbeProcess?: (
    agyBinary: string,
    extraArgs: string[],
    cwd: string,
    redactor: Redactor
  ) => Pick<
    AcpRpcProcess,
    'ensureInitialized' | 'request' | 'stop' | 'isAlive' | 'onRequest' | 'onNotification'
  >;
  private readonly createWorkerProcess?: (
    pool: WorkerPoolKind,
    agyBinary: string,
    extraArgs: string[],
    cwd: string,
    redactor: Redactor
  ) => AcpRpcProcess;
  private lsSummaryStream: ActiveStreamHandle | null = null;
  private readonly jetboxActiveSummaries = new Map<string, DesktopConversationSummary>();
  private jetboxSummaryWaitListeners = new Set<() => void>();
  private jetboxIngestDefaults: {
    initial?: boolean;
    uiModels?: NamedOptionDto[];
    defaultPolicy?: PolicyPreset;
    desktopPreset?: string | null;
  } | null = null;
  private lsReconnectingPromise: Promise<void> | null = null;
  private lsRetryTimer: NodeJS.Timeout | null = null;
  private lsQuietRetryAttempt = 0;
  private idleSweepTimer: NodeJS.Timeout | null = null;
  private desktopListTimer: NodeJS.Timeout | null = null;
  private desktopTailTimer: NodeJS.Timeout | null = null;
  private syncingDesktop = false;
  private shuttingDown = false;
  private readonly slashCommandRoots?: DiscoverSlashCommandsOptions;
  private readonly artifactPreviews: ArtifactPreviewStore | null;

  private baselineAudit: BaselineSettingsAudit;
  private sandboxHealthy = false;
  private capabilities: BridgeCapabilitiesDto = {
    allowRemoteAuto: false,
    allowRemoteTurbo: false,
    sandboxHealthy: false,
    slashCommands: [],
  };

  constructor(
    private readonly config: BridgeConfig,
    private readonly storage: BridgeStorage,
    private readonly redactor: Redactor,
    private readonly attachments: AttachmentStore,
    private readonly swarmWatcher: SwarmWatcher,
    options?: {
      desktopLsClient?: DesktopLsClient | null;
      disableDesktopLs?: boolean;
      slashCommandRoots?: DiscoverSlashCommandsOptions;
      artifactPreviews?: ArtifactPreviewStore | null;
      createSandboxProbeProcess?: (
        agyBinary: string,
        extraArgs: string[],
        cwd: string,
        redactor: Redactor
      ) => Pick<
        AcpRpcProcess,
        'ensureInitialized' | 'request' | 'stop' | 'isAlive' | 'onRequest' | 'onNotification'
      >;
      createWorkerProcess?: (
        pool: WorkerPoolKind,
        agyBinary: string,
        extraArgs: string[],
        cwd: string,
        redactor: Redactor
      ) => AcpRpcProcess;
    }
  ) {
    super();
    this.createSandboxProbeProcess = options?.createSandboxProbeProcess;
    this.createWorkerProcess = options?.createWorkerProcess;
    this.slashCommandRoots = options?.slashCommandRoots;
    this.artifactPreviews = options?.artifactPreviews ?? null;
    this.agyBinary = resolveAgyBinary(config.agyBinaryPath);
    const userProfile = process.env.USERPROFILE || os.homedir();
    this.userProfile = userProfile;
    this.desktopBrainRoot =
      config.desktopBrainRoot || path.join(userProfile, '.gemini', 'antigravity', 'brain');
    this.resolvedRoots = resolveConfiguredWorkspaceRoots(config.workspaceRoots);
    this.baselineAudit = inspectCliDenyBaseline(config.cliSettingsPath);
    this.capabilities.slashCommands = discoverSlashCommands(this.redactor, this.slashCommandRoots);

    if (options?.desktopLsClient !== undefined) {
      this.desktopLs = options.desktopLsClient;
    } else if (!options?.disableDesktopLs && config.syncDesktopWindows !== false) {
      this.desktopLs = new DesktopLsClient({
        redactor,
        userProfile,
        antigravityInstallDir: config.antigravityInstallDir,
        extraDeniedSegments: config.extraDeniedSegments,
        cliSettingsPath: config.cliSettingsPath,
      });
    } else {
      this.desktopLs = null;
    }
    if (this.desktopLs && this.artifactPreviews) {
      const store = this.artifactPreviews;
      this.desktopLs.setAssistantArtifactRewriter((raw) =>
        store.rewriteArtifactLinksBeforeRedaction(raw)
      );
    }

    // Load previously open windows from SQLite registry (permanent per-window policy + heal MODEL_PLACEHOLDER_*)
    for (const row of this.storage.listOpenWindows()) {
      let rowDirty = false;
      // v0.4.0 (#58 Bug #2): Permanent Turbo — never auto-revert by TTL; only downgrade if config disables allowRemoteTurbo
      if (row.policy === 'turbo' && !this.config.allowRemoteTurbo) {
        row.policy = 'default';
        rowDirty = true;
      }
      // v0.4.0 (#58 Bug #1): Heal any persisted MODEL_PLACEHOLDER_* rows in bridge.db on startup!
      if (isRawModelPlaceholder(row.model)) {
        const healed = this.normalizeModelAndEffort(row.model);
        row.model = healed.model;
        if (healed.thoughtLevel) {
          row.thoughtLevel = healed.thoughtLevel;
        }
        rowDirty = true;
      }
      const cleanModels = this.sanitizeAvailableModels(row.availableModels);
      if (
        cleanModels.length !== row.availableModels.length ||
        cleanModels.some((m, i) => m.id !== row.availableModels[i]?.id || m.name !== row.availableModels[i]?.name)
      ) {
        row.availableModels = cleanModels;
        rowDirty = true;
      }
      if (row.availableThoughtLevels.length === 0) {
        row.availableThoughtLevels = DEFAULT_THOUGHT_LEVELS;
        rowDirty = true;
      }
      if (row.cwdDisplay.startsWith('Ноутбук · ')) {
        row.cwdDisplay = stripLegacyLaptopPrefix(row.cwdDisplay);
        rowDirty = true;
      }
      if (rowDirty) {
        this.storage.upsertWindow(row);
      }
      const isDesktopSynced = row.windowId.startsWith('desk_');
      const initialPool: WorkerPoolKind =
        row.policy === 'turbo' && this.config.allowRemoteTurbo ? 'turbo' : 'standard';
      const lsCreatedUnstarted =
        !isDesktopSynced &&
        this.desktopLs !== null &&
        this.storage.getRecentMessages(row.windowId, 1).length === 0 &&
        !this.resolveTranscriptFilePath(row.acpSessionId);
      this.windows.set(row.windowId, {
        row,
        pool: initialPool,
        attachedWorker: null,
        runState: 'idle',
        startingTurn: false,
        cancelGeneration: 0,
        syncMode: 'isolated_cli',
        needsDesktopReload: false,
        activeAgentMsgId: null,
        activeAgentText: '',
        emittedAgentText: '',
        activeAgentCreatedAt: 0,
        activeAgentUpdatedAt: 0,
        activeThoughtMsgId: null,
        activeThoughtText: '',
        emittedThoughtText: '',
        activeThoughtCreatedAt: 0,
        activeThoughtUpdatedAt: 0,
        acpThoughtBullets: [],
        acpThoughtStepCount: 0,
        acpThoughtCurrentSegment: '',
        acpToolCreatedAt: new Map(),
        turnChunksReceived: 0,
        lastCommandsSig: '',
        lastActivityAt: row.updatedAt,
        isDesktopSynced,
        transcriptPath: isDesktopSynced ? this.resolveTranscriptFilePath(row.acpSessionId) : null,
        transcriptOffset: 0,
        transcriptPartial: '',
        transcriptPendingThoughtFirstIdx: null,
        transcriptPendingThoughtCreatedAt: 0,
        transcriptPendingThoughtUpdatedAt: 0,
        transcriptPendingThoughtSteps: [],
        ignoreTranscriptUntilMs: 0,
        workspaceMatched: !isGeneralUnmatchedCwdDisplay(row.cwdDisplay),
        lsStateStream: null,
        lsSubscribedCascadeId: null,
        lsCreatedUnstarted,
        lsStepEmittedText: new Map(),
        lsStepEmittedThought: new Map(),
        lsStepLastToolSig: new Map(),
        lsStepCreatedAt: new Map(),
        lsStepFinalizedAgent: new Set(),
        lsActiveThoughtGroupId: null,
        lsActiveThoughtCreatedAt: 0,
        lsActiveThoughtUpdatedAt: 0,
        lsThoughtSteps: new Map(),
        lsFinalizedThoughtStepIndices: new Set(),
        lsLastThoughtEmitSig: '',
        lsLastPersistedThoughtSig: '',
        lsSeenRunning: false,
        lsFallbackNoticeShownForPreset: null,
        lastSentUserText: null,
        lastSentEffectiveText: null,
        lastSentUserAtMs: 0,
        pendingFollowUps: [],
      });
      this.acpSessionToWindowId.set(row.acpSessionId, row.windowId);
      this.swarmWatcher.registerOwnedSession(row.acpSessionId);
    }

    this.idleSweepTimer = setInterval(() => void this.evictIdleWorkers(), 60_000);
    this.idleSweepTimer.unref();
  }

  isLiveDesktopSyncActive(): boolean {
    return Boolean(this.desktopLs?.isConnected());
  }

  private normalizeModelAndEffort(
    rawModel: string | null | undefined,
    preserveModelIfUnknown?: string
  ): { model: string; thoughtLevel: string | null } {
    const resolved = this.desktopLs
      ? this.desktopLs.resolveHumanModelFromPlaceholder(rawModel)
      : resolveHumanModelFromPlaceholder(rawModel);
    if (!resolved.resolved && preserveModelIfUnknown && !isRawModelPlaceholder(preserveModelIfUnknown)) {
      return { model: preserveModelIfUnknown, thoughtLevel: null };
    }
    return { model: resolved.model, thoughtLevel: resolved.thoughtLevel };
  }

  private sanitizeAvailableModels(models: NamedOptionDto[]): NamedOptionDto[] {
    if (!Array.isArray(models) || models.length === 0) {
      return DEFAULT_ACP_MODELS;
    }
    const seen = new Map<string, string>();
    for (const item of models) {
      if (!item || typeof item.id !== 'string' || !item.id.trim()) continue;
      let id = item.id.trim();
      let name = typeof item.name === 'string' && item.name.trim() ? item.name.trim() : id;
      if (isRawModelPlaceholder(id) || isRawModelPlaceholder(name)) {
        const res = this.desktopLs
          ? this.desktopLs.resolveHumanModelFromPlaceholder(isRawModelPlaceholder(id) ? id : name)
          : resolveHumanModelFromPlaceholder(isRawModelPlaceholder(id) ? id : name);
        if (!res.resolved) continue;
        id = res.model;
        name = res.displayName || res.model;
      }
      if (!seen.has(id)) {
        seen.set(id, name);
      }
    }
    if (seen.size === 0) return DEFAULT_ACP_MODELS;
    return [...seen.entries()].map(([id, name]) => ({ id, name }));
  }

  private buildWindowSummary(rt: ActiveWindowRuntime): WindowSummaryDto {
    const base = toWindowSummaryDto(rt.row, rt.runState);
    const safeModel = isRawModelPlaceholder(base.model)
      ? this.normalizeModelAndEffort(base.model).model
      : base.model;
    const effectiveLastActivity = Math.max(base.updatedAt, rt.lastActivityAt || 0);
    const sw = this.swarmWatcher.getSwarmSummaryForConvId(rt.row.acpSessionId);
    const swarmSig = `${sw.hasSwarm ? 1 : 0}:${sw.workingCount}:${sw.totalCount}`;
    this.lastSwarmSummaryByWindow.set(rt.row.windowId, swarmSig);
    return {
      ...base,
      cwdDisplay: stripLegacyLaptopPrefix(base.cwdDisplay),
      updatedAt: effectiveLastActivity,
      lastActivityAt: effectiveLastActivity,
      model: safeModel,
      availableModels: this.sanitizeAvailableModels(base.availableModels),
      syncMode: rt.syncMode,
      needsDesktopReload: rt.needsDesktopReload,
      queuedCount: rt.pendingFollowUps.length,
      hasSwarm: sw.hasSwarm,
      swarmWorkingCount: sw.workingCount,
      swarmTotalCount: sw.totalCount,
    };
  }

  getCapabilities(): BridgeCapabilitiesDto {
    return {
      ...this.capabilities,
      slashCommands: this.capabilities.slashCommands ? [...this.capabilities.slashCommands] : [],
    };
  }

  getBaselineAudit(): BaselineSettingsAudit {
    return { ...this.baselineAudit };
  }

  getAntigravityStatus(): AntigravityStatusDto {
    const desktopConnected = Boolean(this.desktopLs?.isConnected());
    const desktopLsVersion = this.desktopLs?.getConnectedLsVersion() ?? null;
    const agyInfo = isAgyBinaryAvailable(this.config.agyBinaryPath);
    const mode: AntigravityStatusDto['mode'] = desktopConnected
      ? 'live_desktop'
      : agyInfo.available
        ? 'cli_ready'
        : 'not_detected';
    return {
      desktopConnected,
      desktopLsVersion,
      agyAvailable: agyInfo.available,
      mode,
    };
  }

  /**
   * Startup diagnostics for settings.json deny baseline (P3) and Windows --sandbox health (P4 / RT-P0-1).
   * Keeps allowRemoteAuto & allowRemoteTurbo strictly locked FALSE unless explicitly configured AND verified.
   */
  async runStartupChecks(options?: {
    skipSandboxProbe?: boolean;
    probeCwd?: string;
    runLiveSandboxCommandProbe?: boolean;
  }): Promise<BridgeCapabilitiesDto> {
    this.baselineAudit = inspectCliDenyBaseline(this.config.cliSettingsPath);
    this.sandboxHealthy = false;

    const shouldRunLiveSandboxProbe =
      !options?.skipSandboxProbe &&
      (Boolean(options?.runLiveSandboxCommandProbe) ||
        (this.config.allowRemoteAuto && this.baselineAudit.hasBaselineDenyRules));

    if (shouldRunLiveSandboxProbe) {
      const probeCwd = options?.probeCwd || process.cwd();
      this.sandboxHealthy = await this.probeSandboxExecution(probeCwd);
    }

    // RT-BASE-01: Strictly gate allowRemoteAuto & allowRemoteTurbo on verified settings.json deny baseline!
    const allowRemoteAutoEffective =
      Boolean(this.config.allowRemoteAuto) && this.baselineAudit.hasBaselineDenyRules;
    const allowRemoteTurboEffective =
      Boolean(this.config.allowRemoteTurbo) && this.baselineAudit.hasBaselineDenyRules;

    this.capabilities = {
      sandboxHealthy: this.sandboxHealthy,
      allowRemoteAuto: allowRemoteAutoEffective,
      allowRemoteTurbo: allowRemoteTurboEffective,
      slashCommands: discoverSlashCommands(this.redactor, this.slashCommandRoots),
    };

    this.storage.appendAudit(
      'bridge.startup_checks',
      'system',
      `settingsExists=${this.baselineAudit.exists} denyBaseline=${this.baselineAudit.hasBaselineDenyRules} sandboxHealthy=${this.capabilities.sandboxHealthy} allowAuto=${this.capabilities.allowRemoteAuto} allowTurbo=${this.capabilities.allowRemoteTurbo}`
    );

    if (this.config.syncDesktopWindows) {
      const lsConnected = await this.tryConnectDesktopLs({ initial: true }).catch(() => false);
      if (!lsConnected) {
        await this.syncDesktopSessionsNow({ initial: true }).catch(() => {});
      }
      this.startDesktopSyncLoops();
    }

    return this.getCapabilities();
  }

  /**
   * Live --sandbox self-test checking for Windows 11 0xC0000142 / -1073741502 crash (P4 / RT-P0-1).
   * Always uses an isolated temporary directory in os.tmpdir() for BOTH --app-data-dir and cwd
   * so Bridge startups NEVER write "Untitled Conversation" into Desktop's real brain/trajectory store.
   */
  private async probeSandboxExecution(_cwd?: string): Promise<boolean> {
    const probeBaseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arl-sandbox-probe-'));
    const probeAppDataDir = path.join(probeBaseDir, 'app-data');
    const probeWorkDir = path.join(probeBaseDir, 'cwd');
    fs.mkdirSync(probeAppDataDir, { recursive: true });
    fs.mkdirSync(probeWorkDir, { recursive: true });

    // FRT-09: agy.exe 1.5.17 requires a relative --app-data-dir inside --gemini-dir
    const probeArgs = ['--sandbox', '--gemini-dir', probeBaseDir, '--app-data-dir', 'app-data'];
    const probe = this.createSandboxProbeProcess
      ? this.createSandboxProbeProcess(this.agyBinary, probeArgs, probeWorkDir, this.redactor)
      : new AcpRpcProcess(this.agyBinary, probeArgs, probeWorkDir, this.redactor);
    let sessionId: string | null = null;
    try {
      await probe.ensureInitialized();
      let sawDllCrash = false;
      let sawCleanExitZero = false;

      probe.onRequest = async (req) => {
        if (req.method === 'session/request_permission') {
          const opts = (req.params?.options as PermissionOptionDto[] | undefined) ?? [];
          const deny = opts.find((o) => o.kind === 'reject_once') ?? opts[opts.length - 1];
          return { outcome: { outcome: 'selected', optionId: deny?.optionId ?? 'deny' } };
        }
        throw new Error(`Unexpected probe request: ${req.method}`);
      };

      probe.onNotification = (msg) => {
        if (msg.method !== 'session/update') return;
        const u = (msg.params?.update ?? msg.params) as Record<string, unknown> | undefined;
        if (!u) return;
        const raw = JSON.stringify(u);
        if (raw.includes('-1073741502') || /0xc0000142/i.test(raw)) {
          sawDllCrash = true;
        }
        if (
          u.sessionUpdate === 'tool_call_update' &&
          u.name === 'run_command' &&
          u.status === 'completed'
        ) {
          const out = u.rawOutput as { exit_code?: number; output?: string } | undefined;
          if (out?.exit_code === 0 && typeof out.output === 'string' && out.output.includes('SANDBOX_SELF_TEST_OK')) {
            sawCleanExitZero = true;
          }
        }
      };

      const created = await probe.request<RawSessionResult>(
        'session/new',
        { cwd: probeWorkDir, mcpServers: [] },
        25_000
      );
      sessionId = created.sessionId ?? null;
      if (!sessionId) return false;

      await probe.request(
        'session/set_config_option',
        { sessionId, configId: 'mode', value: 'auto' },
        15_000
      );

      await probe.request(
        'session/prompt',
        {
          sessionId,
          prompt: [{ type: 'text', text: 'Run `echo SANDBOX_SELF_TEST_OK` and reply with OK.' }],
        },
        35_000
      );

      return sawCleanExitZero && !sawDllCrash;
    } catch {
      return false;
    } finally {
      if (sessionId && probe.isAlive()) {
        try {
          await probe.request('session/close', { sessionId }, 3_000);
        } catch {}
      }
      await probe.stop();
      try {
        fs.rmSync(probeBaseDir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
      } catch {}
    }
  }

  listWindows(): WindowSummaryDto[] {
    return [...this.windows.values()]
      .sort((a, b) => b.row.updatedAt - a.row.updatedAt)
      .map((rt) => this.buildWindowSummary(rt));
  }

  listProjects(): ProjectSummaryDto[] {
    const countsByKey = new Map<string, { count: number; maxUpdatedAt: number; fallbackName: string }>();
    for (const rt of this.windows.values()) {
      const pKey = rt.row.projectKey?.trim();
      if (!pKey) continue;
      const cur = countsByKey.get(pKey) ?? {
        count: 0,
        maxUpdatedAt: 0,
        fallbackName: rt.row.projectName?.trim() || 'Project',
      };
      cur.count += 1;
      cur.maxUpdatedAt = Math.max(cur.maxUpdatedAt, rt.row.updatedAt, rt.lastActivityAt || 0);
      if (rt.row.projectName?.trim()) {
        cur.fallbackName = rt.row.projectName.trim();
      }
      countsByKey.set(pKey, cur);
    }

    const merged = new Map<string, { projectKey: string; name: string; chatCount: number; maxUpdatedAt: number }>();
    for (const proj of this.knownDesktopProjects.values()) {
      const stat = countsByKey.get(proj.projectKey);
      merged.set(proj.projectKey, {
        projectKey: proj.projectKey,
        name: proj.name,
        chatCount: stat?.count ?? 0,
        maxUpdatedAt: stat?.maxUpdatedAt ?? 0,
      });
    }
    for (const [pKey, stat] of countsByKey.entries()) {
      if (!merged.has(pKey)) {
        merged.set(pKey, {
          projectKey: pKey,
          name: stat.fallbackName,
          chatCount: stat.count,
          maxUpdatedAt: stat.maxUpdatedAt,
        });
      }
    }

    return [...merged.values()]
      .sort((a, b) => {
        if (b.maxUpdatedAt !== a.maxUpdatedAt) return b.maxUpdatedAt - a.maxUpdatedAt;
        return a.name.localeCompare(b.name);
      })
      .map(({ projectKey, name, chatCount }) => ({ projectKey, name, chatCount }));
  }

  resolveDesktopProjectByKey(projectKey: string): DesktopProjectRuntime | null {
    const cleanKey = projectKey.trim().toLowerCase();
    if (!/^proj_[0-9a-f]{12}$/.test(cleanKey)) return null;
    const pid = this.projectKeyToId.get(cleanKey);
    if (!pid) return null;
    return this.knownDesktopProjects.get(pid) ?? null;
  }

  async refreshDesktopProjects(): Promise<DesktopProjectRuntime[]> {
    if (!this.desktopLs || !this.desktopLs.isConnected() || this.shuttingDown) {
      return [...this.knownDesktopProjects.values()];
    }
    const entries: DesktopProjectEntry[] = await this.desktopLs.listProjects().catch(() => []);
    // Only replace cached map when LS responded; if LS has 0 projects, clear stale entries cleanly
    const nextMap = new Map<string, DesktopProjectRuntime>();
    const nextKeyMap = new Map<string, string>();
    for (const e of entries) {
      const pKey = computeProjectKey(e.projectId);
      const safeDir = resolveSafeProjectFolderFromUris(
        e.folderUris,
        this.userProfile,
        this.config.dataDir,
        this.config.extraDeniedSegments
      );
      if (safeDir) {
        this.artifactPreviews?.addDynamicWorkspaceRoot(safeDir);
      }
      const rtProj: DesktopProjectRuntime = {
        projectId: e.projectId,
        projectKey: pKey,
        name: e.name,
        folderUris: e.folderUris,
        safeLocalDir: safeDir,
      };
      nextMap.set(e.projectId, rtProj);
      nextKeyMap.set(pKey, e.projectId);
    }
    this.knownDesktopProjects.clear();
    this.projectKeyToId.clear();
    for (const [k, v] of nextMap.entries()) this.knownDesktopProjects.set(k, v);
    for (const [k, v] of nextKeyMap.entries()) this.projectKeyToId.set(k, v);

    // Refresh projectName on any already-loaded window if renamed in Desktop IDE
    for (const rt of this.windows.values()) {
      const pKey = rt.row.projectKey?.trim();
      if (!pKey) continue;
      const pid = this.projectKeyToId.get(pKey);
      const proj = pid ? this.knownDesktopProjects.get(pid) : undefined;
      if (proj && rt.row.projectName !== proj.name) {
        rt.row.projectName = proj.name;
        this.storage.upsertWindow(rt.row);
      }
    }

    return [...this.knownDesktopProjects.values()];
  }

  getWindow(windowId: string): WindowSummaryDto | null {
    const rt = this.windows.get(windowId);
    return rt ? this.buildWindowSummary(rt) : null;
  }

  /**
   * Marks [windowId] as actively viewed on mobile, lazily attaching its Desktop LS state stream
   * (or local transcript reader) on demand while keeping concurrent idle HTTP streams bounded.
   */
  activateWindow(windowId: string): void {
    if (this.shuttingDown || !windowId) return;
    const rt = this.windows.get(windowId);
    if (!rt || rt.row.closed) return;

    const existingIdx = this.focusedWindowIds.indexOf(windowId);
    if (existingIdx >= 0) {
      this.focusedWindowIds.splice(existingIdx, 1);
    }
    this.focusedWindowIds.unshift(windowId);
    if (this.focusedWindowIds.length > 12) {
      this.focusedWindowIds.length = 12;
    }

    if (this.desktopLs?.isConnected()) {
      this.ensureLsStateStream(rt);
      this.enforceIdleLsStreamCap(windowId);
    } else if (rt.isDesktopSynced) {
      this.tailSingleDesktopTranscript(rt, true);
    }
  }

  private enforceIdleLsStreamCap(protectedWindowId?: string): void {
    const idleStreamRts: ActiveWindowRuntime[] = [];
    for (const rt of this.windows.values()) {
      if (!rt.lsStateStream) continue;
      if (!rt.isDesktopSynced || rt.runState === 'running') continue;
      idleStreamRts.push(rt);
    }
    if (idleStreamRts.length <= MAX_CONCURRENT_IDLE_LS_STREAMS) return;

    const focusedSet = new Set(this.focusedWindowIds);
    const evictable = idleStreamRts
      .filter((rt) => rt.row.windowId !== protectedWindowId)
      .sort((a, b) => {
        const aFocused = focusedSet.has(a.row.windowId) ? 1 : 0;
        const bFocused = focusedSet.has(b.row.windowId) ? 1 : 0;
        if (aFocused !== bFocused) return aFocused - bFocused;
        return a.row.updatedAt - b.row.updatedAt;
      });

    let excess = idleStreamRts.length - MAX_CONCURRENT_IDLE_LS_STREAMS;
    for (const victim of evictable) {
      if (excess <= 0) break;
      if (victim.lsStateStream) {
        victim.lsStateStream.close();
        victim.lsStateStream = null;
        victim.lsSubscribedCascadeId = null;
        excess -= 1;
      }
    }
  }

  /**
   * Resolves an internal ACP/Desktop conversation UUID strictly to its opaque Bridge `windowId`.
   * RT-01: Never returns or exposes raw conversation UUIDs over the wire.
   */
  getWindowIdForSession(acpSessionId: string): string | null {
    if (!acpSessionId || typeof acpSessionId !== 'string') return null;
    const exact = this.acpSessionToWindowId.get(acpSessionId);
    if (exact && this.windows.has(exact)) return exact;
    const targetLower = acpSessionId.trim().toLowerCase();
    if (!targetLower) return null;
    for (const [sessId, winId] of this.acpSessionToWindowId.entries()) {
      if (sessId.toLowerCase() === targetLower && this.windows.has(winId)) {
        return winId;
      }
    }
    return null;
  }

  /**
   * Returns active swarms keyed strictly by opaque `windowId` (never raw `<convId>` UUIDs).
   */
  getSwarmsByWindow(): Record<string, SwarmStateWireDto> {
    const out: Record<string, SwarmStateWireDto> = {};
    for (const rt of this.windows.values()) {
      const state = this.swarmWatcher.getSwarmStateForConvId(rt.row.acpSessionId);
      if (!state) continue;
      out[rt.row.windowId] = {
        ...state,
        windowId: rt.row.windowId,
      };
    }
    return out;
  }

  /**
   * Emits `windowUpdated` immediately when a bound session's swarm summary (`hasSwarm`, counts) changes.
   */
  notifySwarmChangedForSession(convId: string): void {
    const windowId = this.getWindowIdForSession(convId);
    if (!windowId) return;
    const rt = this.windows.get(windowId);
    if (!rt) return;
    const sw = this.swarmWatcher.getSwarmSummaryForConvId(rt.row.acpSessionId);
    const nextSig = `${sw.hasSwarm ? 1 : 0}:${sw.workingCount}:${sw.totalCount}`;
    const prevSig = this.lastSwarmSummaryByWindow.get(windowId);
    if (prevSig !== nextSig) {
      this.lastSwarmSummaryByWindow.set(windowId, nextSig);
      this.emit('windowUpdated', this.buildWindowSummary(rt));
    }
  }

  /**
   * Rewrites valid `<agent-embed src="file:///...">` and `[label](file:///...)` links into
   * opaque `arl-artifact://<32-hex>` tokens BEFORE `Redactor.redactString` runs so local
   * user paths & UUIDs are never exposed while artifacts remain clickable on Android (Feature 6).
   */
  private sanitizeAssistantText(rawText: string, maxChars = 48_000): string {
    if (!rawText) return '';
    const rewritten = this.artifactPreviews
      ? this.artifactPreviews.rewriteArtifactLinksBeforeRedaction(rawText)
      : rawText;
    return this.redactor.redactString(rewritten).slice(0, maxChars);
  }

  /**
   * Returns any non-empty in-progress streaming thought/agent buffers for mid-turn
   * fresh joins (`chat.snapshot`, QA-B5), always passed through full Redactor.
   */
  getInProgressMessages(windowId: string): ChatMessageDto[] {
    const rt = this.windows.get(windowId);
    if (!rt) return [];
    const out: ChatMessageDto[] = [];
    if (rt.lsActiveThoughtGroupId && rt.lsThoughtSteps.size > 0) {
      const ordered = [...rt.lsThoughtSteps.entries()]
        .sort((a, b) => a[0] - b[0])
        .map(([, v]) => v);
      const thCreated = rt.lsActiveThoughtCreatedAt || rt.lastActivityAt;
      const thUpdated = rt.lsActiveThoughtUpdatedAt || thCreated;
      out.push(
        buildCoalescedThoughtMessage(
          rt.lsActiveThoughtGroupId,
          ordered,
          thCreated,
          true,
          this.redactor,
          thUpdated
        )
      );
    } else if (rt.activeThoughtMsgId && rt.activeThoughtText.length > 0) {
      const safeThought = this.redactor.redactString(rt.activeThoughtText);
      const currentBullets = [...rt.acpThoughtBullets];
      if (rt.acpThoughtCurrentSegment.trim().length > 0) {
        const b = extractThoughtStepBullet(this.redactor.redactString(rt.acpThoughtCurrentSegment));
        if (b) currentBullets.push(b);
      }
      const deduped = dedupeThoughtBullets(currentBullets, this.redactor);
      const summary = buildThoughtGroupSummary(deduped);
      const thCreated = rt.activeThoughtCreatedAt || rt.lastActivityAt;
      const thUpdated = Math.max(thCreated, rt.activeThoughtUpdatedAt || rt.lastActivityAt);
      out.push({
        messageId: rt.activeThoughtMsgId,
        role: 'thought',
        text: safeThought,
        isStreaming: true,
        thoughtSummary: summary ? this.redactor.redactString(summary).slice(0, MAX_THOUGHT_SUMMARY_CHARS) : null,
        thoughtStepCount: Math.max(1, rt.acpThoughtStepCount, deduped.length),
        ...(deduped.length > 0 ? { thoughtSteps: deduped } : {}),
        createdAt: thCreated,
        updatedAt: thUpdated,
      });
    }
    if (rt.activeAgentMsgId && rt.activeAgentText.length > 0) {
      const agCreated = rt.activeAgentCreatedAt || rt.lastActivityAt;
      const agUpdated = Math.max(agCreated, rt.activeAgentUpdatedAt || rt.lastActivityAt);
      out.push({
        messageId: rt.activeAgentMsgId,
        role: 'agent',
        text: this.sanitizeAssistantText(rt.activeAgentText),
        isStreaming: true,
        createdAt: agCreated,
        updatedAt: agUpdated,
      });
    }
    return out;
  }

  getPendingPermissions(): PermissionRequestDto[] {
    return [...this.pendingPermissions.values()].map((p) => p.dto);
  }

  hasRunningTurns(): boolean {
    for (const rt of this.windows.values()) {
      if (rt.runState === 'running') return true;
    }
    return false;
  }

  private async ensureWorker(pool: WorkerPoolKind, initialCwd: string): Promise<AcpRpcProcess> {
    const existing = this.workers.get(pool);
    if (existing && existing.isAlive()) {
      return existing;
    }

    const args = ['--process-per-session'];
    if (this.config.acpAppDataDir && pool !== 'sandbox') {
      args.push('--app-data-dir', this.config.acpAppDataDir);
    }
    if (pool === 'sandbox') {
      args.unshift('--sandbox');
    } else if (pool === 'turbo') {
      args.unshift('--dangerously-skip-permissions');
    }

    const proc = this.createWorkerProcess
      ? this.createWorkerProcess(pool, this.agyBinary, args, initialCwd, this.redactor)
      : new AcpRpcProcess(this.agyBinary, args, initialCwd, this.redactor);
    proc.onNotification = (msg) => this.handleAcpNotification(msg);
    proc.onRequest = (req) => this.handleAcpRequest(pool, req);
    proc.onExit = (_code, exitMessage) => {
      if (this.workers.get(pool) === proc) {
        this.workers.delete(pool);
      }
      // End any running turns tied to this worker cleanly so mobile UI never hangs
      const msg = exitMessage
        ? this.redactor.redactString(exitMessage)
        : 'Worker process terminated unexpectedly.';
      for (const rt of this.windows.values()) {
        if (rt.pool === pool && rt.runState === 'running') {
          this.finalizeTurn(rt, 'error', msg);
        }
      }
    };

    await proc.ensureInitialized();
    this.workers.set(pool, proc);
    return proc;
  }

  /**
   * Creates a new Bridge-owned ACP window in an already-jail-validated directory
   * (or workspace-free general chat column when `options.workspaceFree === true`).
   * Always forces `mcpServers: []` (RT-P0-3) and matches Desktop's active `globalPreset`
   * capped by verified Bridge capabilities when Desktop LS is connected.
   */
  async createWindow(
    resolvedCwd: string,
    customTitle?: string,
    customCwdDisplay?: string,
    options?: CreateWindowOptions
  ): Promise<WindowSummaryDto> {
    const isolatedWorkerWindowCount = [...this.windows.values()].filter(
      (w) => !w.isDesktopSynced && (w.syncMode === 'isolated_cli' || w.attachedWorker !== null)
    ).length;
    if (isolatedWorkerWindowCount >= this.config.maxActiveWorkers) {
      throw new Error(`Maximum open windows (${this.config.maxActiveWorkers}) reached; close a window first.`);
    }

    const workspaceFree = Boolean(options?.workspaceFree);
    const desktopProjectId =
      typeof options?.desktopProjectId === 'string' && options.desktopProjectId.trim()
        ? options.desktopProjectId.trim()
        : '';
    const explicitProjectKey =
      options?.projectKey?.trim() || (desktopProjectId ? computeProjectKey(desktopProjectId) : null);
    const explicitProjectName = options?.projectName?.trim() || null;
    const defaultPolicy: PolicyPreset = 'default';
    const now = Date.now();
    const windowId = `win_${crypto.randomBytes(6).toString('hex')}`;
    const folderBase = explicitProjectName || path.basename(resolvedCwd) || 'Workspace';
    const title =
      this.redactor
        .redactString(
          (customTitle || (workspaceFree || desktopProjectId ? 'Новый чат' : folderBase)).trim()
        )
        .slice(0, 64) || (workspaceFree || desktopProjectId ? 'Новый чат' : 'New Task');
    const cwdDisplay = customCwdDisplay
      ? this.redactor.redactString(customCwdDisplay).slice(0, 120)
      : explicitProjectName
        ? this.redactor.redactString(explicitProjectName).slice(0, 120)
        : workspaceFree
          ? GENERAL_CHAT_CWD_DISPLAY
          : this.redactor.redactString(normalizeWindowsToolPath(resolvedCwd));

    // Live Desktop LS path: ONLY create on Desktop LS when gate.allowed === true (VAL-V5-01).
    // When !gate.allowed (e.g., Desktop TURBO with allowRemoteTurbo=false), fall straight through to
    // isolated agy.exe acp session/new so we never leave broken 0-step Desktop-LS-RAM-only stubs.
    if (this.desktopLs) {
      if (!this.desktopLs.isConnected()) {
        await this.desktopLs.discoverLiveEndpoint().catch(() => null);
      }
      if (this.desktopLs.isConnected()) {
        const perm = await this.desktopLs.getPermissionSettings(true);
        const initialPolicy = deriveInitialWindowPolicy(perm?.globalPreset, this.capabilities);
        const gate = canExecuteOnDesktopLs(perm?.globalPreset, initialPolicy, this.capabilities);
        if (gate.allowed) {
          try {
            const uiModels = await this.desktopLs.refreshAvailableModels(false);
            const defaultModel = uiModels.some((m) => m.id === 'gemini-4-neon')
              ? 'gemini-4-neon'
              : uiModels[0]?.id || 'gemini-4-neon';
            const modelEnum = this.desktopLs.resolveModelEnum(defaultModel, 'high');

            let cascadeId: string;
            if (desktopProjectId) {
              // Create directly inside the selected Antigravity Project (`projectId`), omitting
              // default placeholder titles so Antigravity auto-generates `state.summary` on first prompt.
              const created = await this.desktopLs.createConversationInProject({
                projectId: desktopProjectId,
                model: defaultModel,
                title: isDefaultConversationTitle(title) ? undefined : title,
                fallbackWorkspaceUris:
                  options?.projectFolderUris && options.projectFolderUris.length > 0
                    ? options.projectFolderUris
                    : !workspaceFree
                      ? [pathToFileUri(resolvedCwd)]
                      : [],
              });
              cascadeId = created.conversationId;
            } else if (workspaceFree) {
              // General column chat (projectId = "outside-of-project", zero folder sections);
              // omit default title so Antigravity auto-generates state.summary on first prompt.
              const created = await this.desktopLs.createGeneralConversation({
                model: defaultModel,
                title: isDefaultConversationTitle(title) ? undefined : title,
              });
              cascadeId = created.conversationId;
            } else {
              // Explicit workspace requested -> create EMPTY cascade (never pass initialPrompt/items, #13 QA #1)
              cascadeId = await this.desktopLs.startCascade({
                workspaceUris: [pathToFileUri(resolvedCwd)],
                requestedModelEnum: modelEnum,
              });
              await this.desktopLs.updateConversationAnnotations(cascadeId, { title }).catch(() => {});
            }

            const initialPool: WorkerPoolKind = this.computeTargetPoolForPolicy(initialPolicy);

            const row: StoredWindowRow = {
              windowId,
              acpSessionId: cascadeId,
              title,
              cwd: resolvedCwd,
              cwdDisplay,
              projectKey: explicitProjectKey,
              projectName: explicitProjectName,
              policy: initialPolicy,
              model: defaultModel,
              availableModels: uiModels.length > 0 ? uiModels : DEFAULT_ACP_MODELS,
              thoughtLevel: 'high',
              availableThoughtLevels: DEFAULT_THOUGHT_LEVELS,
              unreadCount: 0,
              createdAt: now,
              updatedAt: now,
              closed: false,
            };

            this.storage.upsertWindow(row);
            const rt = this.createWindowRuntime(
              row,
              initialPool,
              null,
              false,
              !workspaceFree,
              'live_desktop',
              true
            );
            this.windows.set(windowId, rt);
            // Register canonical mapping BEFORE subscribing so JetboxSubscribeToSummaries never creates a duplicate desk_* row
            this.acpSessionToWindowId.set(cascadeId, windowId);
            this.swarmWatcher.registerOwnedSession(cascadeId);
            this.ensureLsStateStream(rt);

            this.storage.appendAudit(
              'window.created',
              'operator',
              `windowId=${windowId} syncMode=live_desktop policy=${initialPolicy} workspaceFree=${workspaceFree} cwd=${cwdDisplay}`
            );
            const summary = this.buildWindowSummary(rt);
            this.emit('windowUpdated', summary);
            return summary;
          } catch {
            // Fall through cleanly to isolated agy.exe acp worker if Desktop LS disconnected mid-call
            this.desktopLs.markDisconnected();
          }
        }
      }
    }

    const worker = await this.ensureWorker('standard', resolvedCwd);
    // RT-P0-3: ALWAYS force mcpServers: [] and strip any client _meta / additionalDirectories
    const res = await worker.request<RawSessionResult>(
      'session/new',
      {
        cwd: resolvedCwd,
        mcpServers: [],
      },
      30_000
    );

    if (!res?.sessionId) {
      throw new Error('ACP server did not return a valid sessionId.');
    }

    const parsedConfig = parseAcpConfigOptions(res);

    // Policy mapping (#28): `default` -> ACP `mode: "accept-edits"` (auto-allows workspace edits, prompts shell commands)
    let updatedConfig = parsedConfig;
    try {
      const modeRes = await worker.request<{ configOptions?: RawConfigOption[] }>(
        'session/set_config_option',
        {
          sessionId: res.sessionId,
          configId: 'mode',
          value: mapPolicyToAcpMode(defaultPolicy),
        },
        15_000
      );
      if (modeRes?.configOptions) {
        updatedConfig = parseAcpConfigOptions({ configOptions: modeRes.configOptions }, updatedConfig);
      }
    } catch {
      // If mode option fails on a custom backend, continue with server default safely
    }

    const row: StoredWindowRow = {
      windowId,
      acpSessionId: res.sessionId,
      title,
      cwd: resolvedCwd,
      cwdDisplay,
      projectKey: explicitProjectKey,
      projectName: explicitProjectName,
      policy: defaultPolicy,
      model: updatedConfig.model,
      availableModels: updatedConfig.availableModels,
      thoughtLevel: updatedConfig.thoughtLevel,
      availableThoughtLevels: updatedConfig.availableThoughtLevels,
      unreadCount: 0,
      createdAt: now,
      updatedAt: now,
      closed: false,
    };

    this.storage.upsertWindow(row);
    const rt = this.createWindowRuntime(row, 'standard', worker, false, !workspaceFree, 'isolated_cli');
    this.windows.set(windowId, rt);
    this.acpSessionToWindowId.set(res.sessionId, windowId);
    this.swarmWatcher.registerOwnedSession(res.sessionId);

    this.storage.appendAudit(
      'window.created',
      'operator',
      `windowId=${windowId} syncMode=isolated_cli workspaceFree=${workspaceFree} cwd=${cwdDisplay}`
    );

    const summary = this.buildWindowSummary(rt);
    this.emit('windowUpdated', summary);
    return summary;
  }

  private computeTargetPoolForPolicy(policy: PolicyPreset): WorkerPoolKind {
    if (policy === 'auto' && this.sandboxHealthy) return 'sandbox';
    if (policy === 'turbo' && this.capabilities.allowRemoteTurbo) return 'turbo';
    return 'standard';
  }

  private createWindowRuntime(
    row: StoredWindowRow,
    pool: WorkerPoolKind,
    attachedWorker: AcpRpcProcess | null,
    isDesktopSynced: boolean,
    workspaceMatched: boolean,
    syncMode: 'live_desktop' | 'isolated_cli',
    lsCreatedUnstarted = false
  ): ActiveWindowRuntime {
    return {
      row,
      pool,
      attachedWorker,
      runState: 'idle',
      startingTurn: false,
      cancelGeneration: 0,
      syncMode,
      needsDesktopReload: false,
      activeAgentMsgId: null,
      activeAgentText: '',
      emittedAgentText: '',
      activeAgentCreatedAt: 0,
      activeAgentUpdatedAt: 0,
      activeThoughtMsgId: null,
      activeThoughtText: '',
      emittedThoughtText: '',
      activeThoughtCreatedAt: 0,
      activeThoughtUpdatedAt: 0,
      acpThoughtBullets: [],
      acpThoughtStepCount: 0,
      acpThoughtCurrentSegment: '',
      acpToolCreatedAt: new Map(),
      turnChunksReceived: 0,
      lastCommandsSig: '',
      lastActivityAt: row.updatedAt,
      isDesktopSynced,
      transcriptPath: this.resolveTranscriptFilePath(row.acpSessionId),
      transcriptOffset: 0,
      transcriptPartial: '',
      transcriptPendingThoughtFirstIdx: null,
      transcriptPendingThoughtCreatedAt: 0,
      transcriptPendingThoughtUpdatedAt: 0,
      transcriptPendingThoughtSteps: [],
      ignoreTranscriptUntilMs: 0,
      workspaceMatched,
      lsStateStream: null,
      lsSubscribedCascadeId: null,
      lsCreatedUnstarted,
      lsStepEmittedText: new Map(),
      lsStepEmittedThought: new Map(),
      lsStepLastToolSig: new Map(),
      lsStepCreatedAt: new Map(),
      lsStepFinalizedAgent: new Set(),
      lsActiveThoughtGroupId: null,
      lsActiveThoughtCreatedAt: 0,
      lsActiveThoughtUpdatedAt: 0,
      lsThoughtSteps: new Map(),
      lsFinalizedThoughtStepIndices: new Set(),
      lsLastThoughtEmitSig: '',
      lsLastPersistedThoughtSig: '',
      lsSeenRunning: false,
      lsFallbackNoticeShownForPreset: null,
      lastSentUserText: null,
      lastSentEffectiveText: null,
      lastSentUserAtMs: 0,
      pendingFollowUps: [],
    };
  }

  /**
   * Ensures a persisted window is attached to its target isolated CLI worker process.
   * For a 0-turn Desktop-LS-created window transitioning to `isolated_cli` (VAL-V5-01),
   * creates a fresh `session/new` on the worker, archives the unused 0-step Desktop stub,
   * and re-applies the user's pre-selected `model`, `thoughtLevel`, and `policy` cleanly.
   */
  private async ensureWindowAttached(rt: ActiveWindowRuntime): Promise<AcpRpcProcess> {
    // Always re-derive pool from current policy so a downgraded review/default window can NEVER run on the turbo pool!
    rt.pool = this.computeTargetPoolForPolicy(rt.row.policy);

    const existing = this.workers.get(rt.pool);
    if (existing && existing.isAlive() && rt.attachedWorker === existing) {
      return existing;
    }

    const desiredModel = rt.row.model;
    const desiredThoughtLevel = rt.row.thoughtLevel;

    const worker = await this.ensureWorker(rt.pool, rt.row.cwd);
    if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
      return worker;
    }
    let sessionRes: RawSessionResult;

    if (rt.lsCreatedUnstarted) {
      // VAL-V5-01: 0-step Desktop-LS conversation lives only in LS RAM (no persisted .pb trajectory
      // for agy.exe acp). Create a fresh isolated CLI session via session/new and archive the unused stub.
      const staleDesktopCascadeId = rt.row.acpSessionId;
      if (rt.lsStateStream) {
        rt.lsStateStream.close();
        rt.lsStateStream = null;
        rt.lsSubscribedCascadeId = null;
      }

      sessionRes = await worker.request<RawSessionResult>(
        'session/new',
        {
          cwd: rt.row.cwd,
          mcpServers: [],
        },
        30_000
      );
      if (!sessionRes?.sessionId) {
        throw new Error('ACP server did not return a valid sessionId.');
      }
      if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
        if (worker.isAlive()) {
          void worker.request('session/close', { sessionId: sessionRes.sessionId }, 2_000).catch(() => {});
        }
        return worker;
      }

      const newSessionId = sessionRes.sessionId;
      if (this.acpSessionToWindowId.get(staleDesktopCascadeId) === rt.row.windowId) {
        this.acpSessionToWindowId.delete(staleDesktopCascadeId);
      }
      rt.row.acpSessionId = newSessionId;
      this.acpSessionToWindowId.set(newSessionId, rt.row.windowId);
      this.swarmWatcher.registerOwnedSession(newSessionId);
      rt.lsCreatedUnstarted = false;
      rt.transcriptPath = this.resolveTranscriptFilePath(newSessionId);
      rt.transcriptOffset = 0;
      rt.transcriptPartial = '';

      if (this.desktopLs?.isConnected() && staleDesktopCascadeId && staleDesktopCascadeId !== newSessionId) {
        void this.desktopLs.archiveConversation(staleDesktopCascadeId).catch(() => {});
      }
    } else {
      sessionRes = await worker.request<RawSessionResult>(
        'session/resume',
        {
          sessionId: rt.row.acpSessionId,
          cwd: rt.row.cwd,
          mcpServers: [],
        },
        25_000
      );
      if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
        return worker;
      }
    }

    rt.attachedWorker = worker;
    const parsed = parseAcpConfigOptions(sessionRes, {
      model: desiredModel,
      availableModels: rt.row.availableModels,
      thoughtLevel: desiredThoughtLevel,
      availableThoughtLevels: rt.row.availableThoughtLevels,
    });
    rt.row.model = parsed.model;
    rt.row.availableModels = parsed.availableModels;
    rt.row.thoughtLevel = parsed.thoughtLevel;
    rt.row.availableThoughtLevels = parsed.availableThoughtLevels;

    // Preserve & re-apply user's pre-selected model across worker attach (VAL-V5-01)
    if (desiredModel && desiredModel !== rt.row.model) {
      if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
        return worker;
      }
      try {
        const modelRes = await worker.request<{ configOptions?: RawConfigOption[] }>(
          'session/set_config_option',
          {
            sessionId: rt.row.acpSessionId,
            configId: 'model',
            value: desiredModel,
          },
          15_000
        );
        const reParsed = parseAcpConfigOptions(
          { configOptions: modelRes?.configOptions },
          {
            model: desiredModel,
            availableModels: rt.row.availableModels,
            thoughtLevel: rt.row.thoughtLevel,
            availableThoughtLevels: rt.row.availableThoughtLevels,
          }
        );
        rt.row.model = reParsed.model;
        rt.row.availableModels = reParsed.availableModels;
        rt.row.thoughtLevel = reParsed.thoughtLevel;
        rt.row.availableThoughtLevels = reParsed.availableThoughtLevels;
      } catch {
        // Keep worker's supported model if custom Desktop alias is not offered by isolated CLI
      }
    }

    // Preserve & re-apply user's pre-selected thoughtLevel across worker attach (VAL-V5-01)
    if (desiredThoughtLevel && desiredThoughtLevel !== rt.row.thoughtLevel) {
      if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
        return worker;
      }
      try {
        const thoughtRes = await worker.request<{ configOptions?: RawConfigOption[] }>(
          'session/set_config_option',
          {
            sessionId: rt.row.acpSessionId,
            configId: 'thought_level',
            value: desiredThoughtLevel,
          },
          15_000
        );
        const reParsed = parseAcpConfigOptions(
          { configOptions: thoughtRes?.configOptions },
          {
            model: rt.row.model,
            availableModels: rt.row.availableModels,
            thoughtLevel: desiredThoughtLevel,
            availableThoughtLevels: rt.row.availableThoughtLevels,
          }
        );
        rt.row.model = reParsed.model;
        rt.row.availableModels = reParsed.availableModels;
        rt.row.thoughtLevel = reParsed.thoughtLevel;
        rt.row.availableThoughtLevels = reParsed.availableThoughtLevels;
      } catch {}
    }

    // Re-apply window's policy mode cleanly
    if (rt.pool !== 'turbo') {
      if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
        return worker;
      }
      try {
        const modeRes = await worker.request<{ configOptions?: RawConfigOption[] }>(
          'session/set_config_option',
          {
            sessionId: rt.row.acpSessionId,
            configId: 'mode',
            value: mapPolicyToAcpMode(rt.row.policy),
          },
          15_000
        );
        if (modeRes?.configOptions) {
          const reParsed = parseAcpConfigOptions(
            { configOptions: modeRes.configOptions },
            {
              model: rt.row.model,
              availableModels: rt.row.availableModels,
              thoughtLevel: rt.row.thoughtLevel,
              availableThoughtLevels: rt.row.availableThoughtLevels,
            }
          );
          rt.row.model = reParsed.model;
          rt.row.availableModels = reParsed.availableModels;
          rt.row.thoughtLevel = reParsed.thoughtLevel;
          rt.row.availableThoughtLevels = reParsed.availableThoughtLevels;
        }
      } catch {}
    }

    if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
      return worker;
    }
    this.storage.upsertWindow(rt.row);
    return worker;
  }

  async sendPrompt(
    windowId: string,
    text: string,
    attachmentIds: string[],
    deviceId: string,
    sendImmediate = false
  ): Promise<void> {
    const rt = this.windows.get(windowId);
    if (!rt || rt.row.closed) {
      throw new Error(`Unknown window: ${windowId}`);
    }
    // RT-P1-01: Strictly fail-closed if the submitting device has been revoked or does not exist
    if (!this.storage.isDeviceActive(deviceId)) {
      const err = new Error('Device has been revoked or is not active.');
      (err as Error & { code?: string }).code = 'DEVICE_REVOKED';
      throw err;
    }

    const cleanText = text.trim();
    const safeAttachmentIds = [
      ...new Set((attachmentIds ?? []).filter((id) => typeof id === 'string' && id.trim().length > 0)),
    ].slice(0, MAX_PROMPT_ATTACHMENTS);
    if (!cleanText && safeAttachmentIds.length === 0) {
      throw new Error('Prompt text or image attachment is required.');
    }

    // Validate every attachment upfront before either queueing or launching a turn
    for (const attId of safeAttachmentIds) {
      const loaded = this.attachments.readBase64(attId, deviceId);
      if (!loaded) {
        throw new Error(`Attachment not found or expired: ${attId}`);
      }
    }

    const effectiveText =
      cleanText ||
      (safeAttachmentIds.length > 1
        ? 'Please inspect the attached screenshots.'
        : 'Please inspect the attached screenshot.');
    const rawDisplayText =
      cleanText || (safeAttachmentIds.length > 1 ? `[Фото (${safeAttachmentIds.length})]` : '[Фото]');
    const redactedUserText = this.redactor.redactString(rawDisplayText);
    const nowTs = Date.now();
    const messageId = `msg_${crypto.randomBytes(6).toString('hex')}`;

    const entry: QueuedFollowUpEntry = {
      messageId,
      cleanText,
      effectiveText,
      redactedUserText,
      attachmentIds: safeAttachmentIds,
      deviceId,
      createdAt: nowTs,
    };

    // Feature 2: Never corrupt active streaming buffers when a follow-up arrives mid-turn!
    // Enqueue FIFO (bounded to MAX_QUEUED_FOLLOWUPS_PER_WINDOW), persist & broadcast `queued: true`,
    // and auto-drain cleanly once the active turn completes — UNLESS `sendImmediate` ("Send now") is requested!
    if (rt.runState === 'running' || rt.startingTurn) {
      if (sendImmediate && !rt.startingTurn && rt.syncMode === 'live_desktop' && this.desktopLs?.isConnected()) {
        // Antigravity IDE "Send Now": inject high-priority user message straight into the live running Desktop cascade
        const lsMedia: Array<{ mimeType: string; inlineData: string }> = [];
        for (const attId of safeAttachmentIds) {
          const loaded = this.attachments.readBase64(attId, deviceId);
          if (loaded) lsMedia.push({ mimeType: loaded.mimeType, inlineData: loaded.data });
        }
        const cascadeConfig = this.desktopLs.buildCascadeConfigForTurn(
          rt.row.policy,
          rt.row.model,
          rt.row.thoughtLevel
        );
        const immediateMsg: ChatMessageDto = {
          messageId,
          role: 'user',
          text: redactedUserText,
          isStreaming: false,
          hasImage: safeAttachmentIds.length > 0,
          ...(safeAttachmentIds.length > 0 ? { attachmentIds: safeAttachmentIds } : {}),
          queued: false,
          createdAt: nowTs,
          updatedAt: nowTs,
        };
        rt.lastSentUserText = redactedUserText.trim();
        rt.lastSentEffectiveText = this.redactor.redactString(effectiveText).trim();
        rt.lastSentUserAtMs = nowTs;
        rt.lastActivityAt = nowTs;
        rt.row.updatedAt = nowTs;
        this.storage.saveMessage(windowId, immediateMsg);
        this.storage.upsertWindow(rt.row);
        this.emit('chatMessage', windowId, immediateMsg);
        this.emit('windowUpdated', this.buildWindowSummary(rt));
        await this.desktopLs.sendUserCascadeMessage({
          cascadeId: rt.row.acpSessionId,
          text: effectiveText,
          media: lsMedia.length > 0 ? lsMedia : undefined,
          cascadeConfig,
        });
        return;
      }

      if (rt.pendingFollowUps.length >= MAX_QUEUED_FOLLOWUPS_PER_WINDOW) {
        throw new Error(
          `Очередь сообщений переполнена (максимум ${MAX_QUEUED_FOLLOWUPS_PER_WINDOW}).`
        );
      }
      const queuedMsg: ChatMessageDto = {
        messageId,
        role: 'user',
        text: redactedUserText,
        isStreaming: false,
        hasImage: safeAttachmentIds.length > 0,
        ...(safeAttachmentIds.length > 0 ? { attachmentIds: safeAttachmentIds } : {}),
        queued: true,
        createdAt: nowTs,
        updatedAt: nowTs,
      };
      this.storage.saveMessage(windowId, queuedMsg);
      this.emit('chatMessage', windowId, queuedMsg);
      if (sendImmediate) {
        rt.pendingFollowUps.unshift(entry);
        rt.steerInterruptPending = true;
        rt.cancelGeneration += 1;
        const worker = this.workers.get(rt.pool);
        if (worker && worker.isAlive()) {
          worker.notify('session/cancel', { sessionId: rt.row.acpSessionId });
        }
      } else {
        rt.pendingFollowUps.push(entry);
      }
      rt.lastActivityAt = nowTs;
      rt.row.updatedAt = nowTs;
      this.storage.upsertWindow(rt.row);
      this.emit('windowUpdated', this.buildWindowSummary(rt));
      return;
    }

    rt.startingTurn = true;
    try {
      const userMsg: ChatMessageDto = {
        messageId,
        role: 'user',
        text: redactedUserText,
        isStreaming: false,
        hasImage: safeAttachmentIds.length > 0,
        ...(safeAttachmentIds.length > 0 ? { attachmentIds: safeAttachmentIds } : {}),
        createdAt: nowTs,
        updatedAt: nowTs,
      };
      this.storage.saveMessage(windowId, userMsg);
      this.emit('chatMessage', windowId, userMsg);
      await this.executePromptTurn(rt, entry);
    } catch (err) {
      if (
        !rt.row.closed &&
        this.windows.get(windowId) === rt &&
        (rt.runState as 'idle' | 'running') !== 'running' &&
        rt.pendingFollowUps.length > 0
      ) {
        this.clearPendingFollowUps(rt, !this.shuttingDown);
      }
      throw err;
    } finally {
      rt.startingTurn = false;
    }
  }

  /**
   * RT-P1-01: Purges queued mid-turn follow-ups belonging to a revoked/inactive device
   * across all open windows immediately upon revocation (or all inactive devices when `deviceId` is omitted).
   */
  purgePendingFollowUpsForDevice(deviceId?: string): number {
    let totalPurged = 0;
    for (const rt of this.windows.values()) {
      if (rt.row.closed || rt.pendingFollowUps.length === 0) continue;
      const kept: QueuedFollowUpEntry[] = [];
      const removed: QueuedFollowUpEntry[] = [];
      for (const item of rt.pendingFollowUps) {
        const matchesTarget = deviceId !== undefined && item.deviceId === deviceId;
        if (matchesTarget || !this.storage.isDeviceActive(item.deviceId)) {
          removed.push(item);
        } else {
          kept.push(item);
        }
      }
      if (removed.length === 0) continue;
      rt.pendingFollowUps.splice(0, rt.pendingFollowUps.length, ...kept);
      totalPurged += removed.length;
      const windowId = rt.row.windowId;
      for (const item of removed) {
        const updatedMsg: ChatMessageDto = {
          messageId: item.messageId,
          role: 'user',
          text: item.redactedUserText,
          isStreaming: false,
          hasImage: item.attachmentIds.length > 0,
          ...(item.attachmentIds.length > 0 ? { attachmentIds: item.attachmentIds } : {}),
          queued: false,
          createdAt: item.createdAt,
        };
        this.storage.saveMessage(windowId, updatedMsg);
        if (!this.shuttingDown) {
          this.emit('chatMessage', windowId, updatedMsg);
        }
      }
      this.storage.appendAudit(
        'prompt.revoked_queued_purged',
        'security',
        `windowId=${windowId} count=${removed.length}${deviceId ? ` deviceId=${deviceId}` : ''}`
      );
      if (!this.shuttingDown && !rt.row.closed && this.windows.get(windowId) === rt) {
        this.emit('windowUpdated', this.buildWindowSummary(rt));
      }
    }
    return totalPurged;
  }

  private isTurnLaunchAborted(
    rt: ActiveWindowRuntime,
    turnGen: number,
    deviceId: string
  ): { aborted: boolean; reason: 'closed' | 'cancelled' | 'revoked' | null } {
    if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
      return { aborted: true, reason: 'closed' };
    }
    if (rt.cancelGeneration !== turnGen) {
      return { aborted: true, reason: 'cancelled' };
    }
    if (!this.storage.isDeviceActive(deviceId)) {
      return { aborted: true, reason: 'revoked' };
    }
    return { aborted: false, reason: null };
  }

  private handleAbortedTurnLaunch(
    rt: ActiveWindowRuntime,
    reason: 'closed' | 'cancelled' | 'revoked',
    entry: QueuedFollowUpEntry
  ): void {
    rt.runState = 'idle';
    if (reason === 'closed') {
      // Closed/pruned window or shutdown: return silently (ZERO RPC, ZERO upsertWindow, ZERO windowUpdated!)
      return;
    }
    if (reason === 'revoked') {
      this.storage.appendAudit(
        'prompt.revoked_aborted',
        'security',
        `windowId=${rt.row.windowId} deviceId=${entry.deviceId}`
      );
      this.purgePendingFollowUpsForDevice(entry.deviceId);
    }
    if (!this.shuttingDown && !rt.row.closed && this.windows.get(rt.row.windowId) === rt) {
      this.emit('chatTurnEnd', rt.row.windowId, 'cancelled', null);
      this.emit('windowUpdated', this.buildWindowSummary(rt));
      this.emit('activityChanged', this.hasRunningTurns());
    }
  }

  private async executePromptTurn(rt: ActiveWindowRuntime, entry: QueuedFollowUpEntry): Promise<void> {
    const windowId = rt.row.windowId;
    const turnGen = rt.cancelGeneration;
    const initialAbort = this.isTurnLaunchAborted(rt, turnGen, entry.deviceId);
    if (initialAbort.aborted) {
      this.handleAbortedTurnLaunch(rt, initialAbort.reason!, entry);
      return;
    }

    const promptBlocks: Array<Record<string, unknown>> = [];
    const lsMedia: Array<{ mimeType: string; inlineData: string }> = [];

    for (const attId of entry.attachmentIds) {
      const loaded = this.attachments.readBase64(attId, entry.deviceId);
      if (!loaded) {
        throw new Error(`Attachment not found or expired: ${attId}`);
      }
      promptBlocks.push({
        type: 'image',
        mimeType: loaded.mimeType,
        data: loaded.data,
      });
      lsMedia.push({
        mimeType: loaded.mimeType,
        inlineData: loaded.data,
      });
    }

    promptBlocks.push({
      type: 'text',
      text: entry.effectiveText,
    });

    // Stamp echo-suppression timestamp at actual dispatch time (works even after long queued waits)
    rt.lastSentUserText = entry.redactedUserText.trim();
    rt.lastSentEffectiveText = this.redactor.redactString(entry.effectiveText).trim();
    rt.lastSentUserAtMs = Date.now();

    // Hybrid Live Desktop LS Gate (#15 §2 / RT-SYNC-01):
    // Check live Desktop LS availability + fresh GetPermissionSettings() ceiling!
    const lsRoute = await this.evaluateDesktopLsRouteForTurn(rt);
    const postRouteAbort = this.isTurnLaunchAborted(rt, turnGen, entry.deviceId);
    if (postRouteAbort.aborted) {
      this.handleAbortedTurnLaunch(rt, postRouteAbort.reason!, entry);
      return;
    }

    if (lsRoute.useLiveDesktop && this.desktopLs) {
      // Transition from isolated ACP worker if Desktop reopened mid-session (#15 §5)
      if (rt.attachedWorker && rt.attachedWorker.isAlive()) {
        try {
          await rt.attachedWorker.request('session/close', { sessionId: rt.row.acpSessionId }, 3_000);
        } catch {}
        rt.attachedWorker = null;
        await this.desktopLs.loadTrajectory(rt.row.acpSessionId).catch(() => false);
        const postHandoffAbort = this.isTurnLaunchAborted(rt, turnGen, entry.deviceId);
        if (postHandoffAbort.aborted) {
          this.handleAbortedTurnLaunch(rt, postHandoffAbort.reason!, entry);
          return;
        }
      }

      this.ensureLsStateStream(rt);

      // Strictly per-turn locked cascadeConfig (#13 QA #1 + #15 §2)
      const cascadeConfig = this.desktopLs.buildCascadeConfigForTurn(
        rt.row.policy,
        rt.row.model,
        rt.row.thoughtLevel
      );

      rt.syncMode = 'live_desktop';
      rt.needsDesktopReload = false;
      rt.lsCreatedUnstarted = false;
      rt.runState = 'running';
      rt.lsSeenRunning = false;
      rt.activeAgentMsgId = null;
      rt.activeAgentText = '';
      rt.emittedAgentText = '';
      rt.activeAgentCreatedAt = 0;
      rt.activeAgentUpdatedAt = 0;
      rt.activeThoughtMsgId = null;
      rt.activeThoughtText = '';
      rt.emittedThoughtText = '';
      rt.activeThoughtCreatedAt = 0;
      rt.activeThoughtUpdatedAt = 0;
      rt.acpThoughtBullets = [];
      rt.acpThoughtStepCount = 0;
      rt.acpThoughtCurrentSegment = '';
      rt.acpToolCreatedAt.clear();
      this.resetLsActiveThoughtGroup(rt, false);
      rt.turnChunksReceived = 0;
      rt.lastActivityAt = Date.now();
      rt.row.updatedAt = rt.lastActivityAt;
      this.storage.upsertWindow(rt.row);

      this.emit('windowUpdated', this.buildWindowSummary(rt));
      this.emit('activityChanged', this.hasRunningTurns());

      this.desktopLs
        .sendUserCascadeMessage({
          cascadeId: rt.row.acpSessionId,
          text: entry.effectiveText,
          media: lsMedia.length > 0 ? lsMedia : undefined,
          cascadeConfig,
        })
        .catch((err: unknown) => {
          if (this.windows.get(rt.row.windowId) !== rt || rt.row.closed) return;
          const msg = this.redactor.redactString(err instanceof Error ? err.message : String(err));
          this.finalizeLiveDesktopTurn(rt, 'error', msg);
        });
      return;
    }

    // Fail-closed isolated CLI path (Desktop closed OR Desktop preset > window policy, e.g. Desktop TURBO)
    if (lsRoute.desktopConnected && lsRoute.blockedReason) {
      const presetKey = lsRoute.desktopPreset || 'UNKNOWN';
      if (rt.lsFallbackNoticeShownForPreset !== presetKey) {
        rt.lsFallbackNoticeShownForPreset = presetKey;
        const sysMsg: ChatMessageDto = {
          messageId: `sys_${crypto.randomBytes(6).toString('hex')}`,
          role: 'system',
          text: lsRoute.blockedReason,
          isStreaming: false,
          createdAt: Date.now(),
        };
        this.storage.saveMessage(windowId, sysMsg);
        this.emit('chatMessage', windowId, sysMsg);
      }
      if (rt.isDesktopSynced || rt.lsSubscribedCascadeId) {
        rt.needsDesktopReload = true;
      }
    } else if (!lsRoute.desktopConnected) {
      rt.needsDesktopReload = false;
    }
    rt.syncMode = 'isolated_cli';

    const worker = await this.ensureWindowAttached(rt);
    const postAttachAbort = this.isTurnLaunchAborted(rt, turnGen, entry.deviceId);
    if (postAttachAbort.aborted) {
      this.handleAbortedTurnLaunch(rt, postAttachAbort.reason!, entry);
      return;
    }

    rt.runState = 'running';
    rt.activeAgentMsgId = null;
    rt.activeAgentText = '';
    rt.emittedAgentText = '';
    rt.activeAgentCreatedAt = 0;
    rt.activeAgentUpdatedAt = 0;
    rt.activeThoughtMsgId = null;
    rt.activeThoughtText = '';
    rt.emittedThoughtText = '';
    rt.activeThoughtCreatedAt = 0;
    rt.activeThoughtUpdatedAt = 0;
    rt.acpThoughtBullets = [];
    rt.acpThoughtStepCount = 0;
    rt.acpThoughtCurrentSegment = '';
    rt.acpToolCreatedAt.clear();
    rt.turnChunksReceived = 0;
    rt.lastActivityAt = Date.now();
    rt.row.updatedAt = rt.lastActivityAt;
    this.storage.upsertWindow(rt.row);

    this.emit('windowUpdated', this.buildWindowSummary(rt));
    this.emit('activityChanged', this.hasRunningTurns());

    // Execute prompt asynchronously so WS loop stays responsive for perm.respond / chat.cancel
    worker
      .request<{ stopReason?: string }>(
        'session/prompt',
        {
          sessionId: rt.row.acpSessionId,
          prompt: promptBlocks,
        },
        15 * 60 * 1000 // long-running agent/swarm turns
      )
      .then((res) => {
        if (this.windows.get(rt.row.windowId) !== rt || rt.row.closed) return;
        this.finalizeTurn(rt, res?.stopReason || 'end_turn', null);
      })
      .catch((err: unknown) => {
        if (this.windows.get(rt.row.windowId) !== rt || rt.row.closed) return;
        const msg = this.redactor.redactString(err instanceof Error ? err.message : String(err));
        this.finalizeTurn(rt, 'error', msg);
      });
  }

  private clearPendingFollowUps(rt: ActiveWindowRuntime, emitNotice: boolean): number {
    const dropped = rt.pendingFollowUps.splice(0);
    if (dropped.length === 0) return 0;
    if (rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
      return dropped.length;
    }
    const windowId = rt.row.windowId;
    for (const item of dropped) {
      const updatedMsg: ChatMessageDto = {
        messageId: item.messageId,
        role: 'user',
        text: item.redactedUserText,
        isStreaming: false,
        hasImage: item.attachmentIds.length > 0,
        ...(item.attachmentIds.length > 0 ? { attachmentIds: item.attachmentIds } : {}),
        queued: false,
        createdAt: item.createdAt,
      };
      this.storage.saveMessage(windowId, updatedMsg);
      this.emit('chatMessage', windowId, updatedMsg);
    }
    if (emitNotice && !this.shuttingDown) {
      const sysMsg: ChatMessageDto = {
        messageId: `sys_${crypto.randomBytes(6).toString('hex')}`,
        role: 'system',
        text: `Очередь сообщений очищена (${dropped.length}).`,
        isStreaming: false,
        createdAt: Date.now(),
      };
      this.storage.saveMessage(windowId, sysMsg);
      this.emit('chatMessage', windowId, sysMsg);
    }
    this.emit('windowUpdated', this.buildWindowSummary(rt));
    return dropped.length;
  }

  private drainNextPendingFollowUp(
    rt: ActiveWindowRuntime,
    stopReason: string,
    error: string | null
  ): void {
    if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) {
      rt.pendingFollowUps.length = 0;
      return;
    }
    const wasSteerInterrupt = Boolean(rt.steerInterruptPending);
    rt.steerInterruptPending = false;
    if (rt.pendingFollowUps.length === 0) return;
    if ((stopReason === 'cancelled' && !wasSteerInterrupt) || error !== null) {
      this.clearPendingFollowUps(rt, !this.shuttingDown);
      return;
    }

    // RT-P1-01: Re-verify device active status right before shifting/dispatching each queued follow-up
    const windowId = rt.row.windowId;
    let next: QueuedFollowUpEntry | null = null;
    let purgedCount = 0;
    while (rt.pendingFollowUps.length > 0) {
      const candidate = rt.pendingFollowUps.shift()!;
      if (!this.storage.isDeviceActive(candidate.deviceId)) {
        purgedCount += 1;
        const droppedMsg: ChatMessageDto = {
          messageId: candidate.messageId,
          role: 'user',
          text: candidate.redactedUserText,
          isStreaming: false,
          hasImage: candidate.attachmentIds.length > 0,
          ...(candidate.attachmentIds.length > 0 ? { attachmentIds: candidate.attachmentIds } : {}),
          queued: false,
          createdAt: candidate.createdAt,
        };
        this.storage.saveMessage(windowId, droppedMsg);
        this.emit('chatMessage', windowId, droppedMsg);
        continue;
      }
      next = candidate;
      break;
    }
    if (purgedCount > 0) {
      this.storage.appendAudit(
        'prompt.revoked_queued_purged',
        'security',
        `windowId=${windowId} count=${purgedCount} trigger=drain`
      );
      this.emit('windowUpdated', this.buildWindowSummary(rt));
    }
    if (!next) return;

    const dispatchedMsg: ChatMessageDto = {
      messageId: next.messageId,
      role: 'user',
      text: next.redactedUserText,
      isStreaming: false,
      hasImage: next.attachmentIds.length > 0,
      ...(next.attachmentIds.length > 0 ? { attachmentIds: next.attachmentIds } : {}),
      queued: false,
      createdAt: next.createdAt,
    };
    this.storage.saveMessage(windowId, dispatchedMsg);
    this.emit('chatMessage', windowId, dispatchedMsg);

    rt.startingTurn = true;
    void this.dispatchQueuedFollowUp(rt, next);
  }

  private async dispatchQueuedFollowUp(
    rt: ActiveWindowRuntime,
    entry: QueuedFollowUpEntry
  ): Promise<void> {
    try {
      if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) return;
      await this.executePromptTurn(rt, entry);
    } catch (err: unknown) {
      if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) return;
      const msg = this.redactor.redactString(err instanceof Error ? err.message : String(err));
      this.clearPendingFollowUps(rt, true);
      this.emit('error', 'PROMPT_FAILED', msg, rt.row.windowId);
      this.emit('chatTurnEnd', rt.row.windowId, 'error', msg);
      this.emit('windowUpdated', this.buildWindowSummary(rt));
      this.emit('activityChanged', this.hasRunningTurns());
    } finally {
      rt.startingTurn = false;
    }
  }

  private finalizeTurn(rt: ActiveWindowRuntime, stopReason: string, error: string | null): void {
    // RT-P1-04: Never resurrect a closed/removed window from a late RPC settlement
    if (this.windows.get(rt.row.windowId) !== rt || rt.row.closed) {
      rt.runState = 'idle';
      rt.pendingFollowUps.length = 0;
      return;
    }
    // FRT-08: Prevent duplicate chat.turn_end when both proc.onExit and session/prompt.catch settle
    if (rt.runState !== 'running') {
      return;
    }

    const finalizeNow = Date.now();
    // RT-CODE-4: Re-redact full assembled streaming text before SQLite writes & emit corrective update if modified
    if (rt.activeThoughtMsgId && rt.activeThoughtText.length > 0) {
      const safeThought = this.redactor.redactString(rt.activeThoughtText);
      const rawBullets = [...rt.acpThoughtBullets];
      if (rt.acpThoughtCurrentSegment.trim().length > 0) {
        const b = extractThoughtStepBullet(this.redactor.redactString(rt.acpThoughtCurrentSegment));
        if (b) rawBullets.push(b);
      }
      const bullets = dedupeThoughtBullets(rawBullets, this.redactor);
      const stepCount = Math.max(1, rt.acpThoughtStepCount, bullets.length);
      const rawSummary = buildThoughtGroupSummary(bullets);
      const summary = rawSummary
        ? this.redactor.redactString(rawSummary).slice(0, MAX_THOUGHT_SUMMARY_CHARS)
        : null;
      const thCreatedAt = rt.activeThoughtCreatedAt || finalizeNow;
      const thUpdatedAt = Math.max(thCreatedAt, rt.activeThoughtUpdatedAt || finalizeNow);
      const finalizedMsg: ChatMessageDto = {
        messageId: rt.activeThoughtMsgId,
        role: 'thought',
        text: safeThought,
        isStreaming: false,
        thoughtSummary: summary,
        thoughtStepCount: stepCount,
        ...(bullets.length > 0 ? { thoughtSteps: bullets } : {}),
        createdAt: thCreatedAt,
        updatedAt: thUpdatedAt,
      };
      this.storage.saveMessage(rt.row.windowId, finalizedMsg);
      this.emit('chatMessage', rt.row.windowId, finalizedMsg);
    }
    if (rt.activeAgentMsgId && rt.activeAgentText.length > 0) {
      const safeAgent = this.sanitizeAssistantText(rt.activeAgentText);
      const agCreatedAt = rt.activeAgentCreatedAt || finalizeNow;
      const agUpdatedAt = Math.max(agCreatedAt, rt.activeAgentUpdatedAt || finalizeNow);
      const finalizedMsg: ChatMessageDto = {
        messageId: rt.activeAgentMsgId,
        role: 'agent',
        text: safeAgent,
        isStreaming: false,
        createdAt: agCreatedAt,
        updatedAt: agUpdatedAt,
      };
      this.storage.saveMessage(rt.row.windowId, finalizedMsg);
      if (safeAgent !== rt.emittedAgentText) {
        this.emit('chatMessage', rt.row.windowId, finalizedMsg);
      }
    }

    rt.activeAgentMsgId = null;
    rt.activeAgentText = '';
    rt.emittedAgentText = '';
    rt.activeAgentCreatedAt = 0;
    rt.activeAgentUpdatedAt = 0;
    rt.activeThoughtMsgId = null;
    rt.activeThoughtText = '';
    rt.emittedThoughtText = '';
    rt.activeThoughtCreatedAt = 0;
    rt.activeThoughtUpdatedAt = 0;
    rt.acpThoughtBullets = [];
    rt.acpThoughtStepCount = 0;
    rt.acpThoughtCurrentSegment = '';
    rt.acpToolCreatedAt.clear();
    rt.runState = 'idle';
    rt.lastActivityAt = finalizeNow;
    rt.ignoreTranscriptUntilMs = rt.lastActivityAt + 2_500;
    this.fastForwardTranscriptOffset(rt);
    rt.row.updatedAt = rt.lastActivityAt;
    this.storage.upsertWindow(rt.row);

    // QA-P0-1: ALWAYS emit chat.turn_end even on 0-chunk turns!
    this.emit('chatTurnEnd', rt.row.windowId, stopReason, error);
    this.emit('windowUpdated', this.buildWindowSummary(rt));
    this.emit('activityChanged', this.hasRunningTurns());
    if (rt.isDesktopSynced && rt.syncMode !== 'live_desktop' && !error) {
      this.emit('desktopSessionTurnCompleted', rt.row.acpSessionId);
    }

    this.drainNextPendingFollowUp(rt, stopReason, error);
  }

  async cancelTurn(windowId: string): Promise<void> {
    const rt = this.windows.get(windowId);
    if (!rt || rt.row.closed) throw new Error(`Unknown window: ${windowId}`);
    // RT-P1-04: Synchronously bump cancelGeneration BEFORE any await so in-flight turn setup aborts cleanly
    rt.steerInterruptPending = false;
    rt.cancelGeneration += 1;
    this.clearPendingFollowUps(rt, true);
    if (rt.syncMode === 'live_desktop' && this.desktopLs?.isConnected()) {
      await this.desktopLs.cancelCascadeInvocation(rt.row.acpSessionId).catch(() => {});
    }
    const worker = this.workers.get(rt.pool);
    if (worker && worker.isAlive()) {
      worker.notify('session/cancel', { sessionId: rt.row.acpSessionId });
    }
  }

  async setConfig(
    windowId: string,
    configId: 'model' | 'thought_level',
    value: string
  ): Promise<WindowSummaryDto> {
    const rt = this.windows.get(windowId);
    if (!rt) throw new Error(`Unknown window: ${windowId}`);
    if (configId !== 'model' && configId !== 'thought_level') {
      throw new Error(`Unsupported configId: ${configId}`);
    }

    // In live Desktop LS mode (whenever Desktop LS is connected and no isolated ACP worker owns this window),
    // model & thought level are applied dynamically per turn via GetAvailableModels enum mapping.
    if (this.desktopLs?.isConnected() && !rt.attachedWorker) {
      const uiModels = await this.desktopLs.refreshAvailableModels(false).catch(() => []);
      if (uiModels.length > 0) {
        rt.row.availableModels = uiModels;
      }
      if (configId === 'model') {
        const normalized = this.normalizeModelAndEffort(value, rt.row.model);
        rt.row.model = normalized.model;
        if (normalized.thoughtLevel) {
          rt.row.thoughtLevel = normalized.thoughtLevel;
        }
      } else {
        rt.row.thoughtLevel = value;
      }
      rt.row.updatedAt = Date.now();
      rt.lastActivityAt = rt.row.updatedAt;
      this.storage.upsertWindow(rt.row);

      const summary = this.buildWindowSummary(rt);
      this.emit('windowUpdated', summary);
      return summary;
    }

    const worker = await this.ensureWindowAttached(rt);
    const res = await worker.request<{ configOptions?: RawConfigOption[] }>(
      'session/set_config_option',
      {
        sessionId: rt.row.acpSessionId,
        configId,
        value,
      },
      20_000
    );

    const parsed = parseAcpConfigOptions(
      { configOptions: res?.configOptions },
      {
        model: configId === 'model' ? value : rt.row.model,
        availableModels: rt.row.availableModels,
        thoughtLevel: configId === 'thought_level' ? value : rt.row.thoughtLevel,
        availableThoughtLevels: rt.row.availableThoughtLevels,
      }
    );

    rt.row.model = parsed.model;
    rt.row.availableModels = parsed.availableModels;
    rt.row.thoughtLevel = parsed.thoughtLevel;
    rt.row.availableThoughtLevels = parsed.availableThoughtLevels;
    rt.row.updatedAt = Date.now();
    rt.lastActivityAt = rt.row.updatedAt;
    this.storage.upsertWindow(rt.row);

    const summary = this.buildWindowSummary(rt);
    this.emit('windowUpdated', summary);
    return summary;
  }

  async setPolicy(windowId: string, policy: PolicyPreset): Promise<WindowSummaryDto> {
    const rt = this.windows.get(windowId);
    if (!rt) throw new Error(`Unknown window: ${windowId}`);

    if (policy === 'auto' && !this.capabilities.allowRemoteAuto) {
      const err = new Error(
        'Remote Auto mode is locked by Bridge security policy (requires verified settings.json deny baseline + healthy Windows sandbox).'
      );
      (err as Error & { code?: string }).code = 'POLICY_LOCKED';
      throw err;
    }
    if (policy === 'turbo' && !this.capabilities.allowRemoteTurbo) {
      const err = new Error(
        'Remote Turbo mode is locked by Bridge security policy (allowRemoteTurbo is disabled).'
      );
      (err as Error & { code?: string }).code = 'POLICY_LOCKED';
      throw err;
    }

    // Reset fallback notice cache when operator changes policy so live eligibility re-evaluates cleanly
    rt.lsFallbackNoticeShownForPreset = null;

    if (this.desktopLs?.isConnected() && !rt.attachedWorker) {
      // v0.4.0 (#58 Bug #2): Permanent Turbo — no auto-revert timer; stays active until operator switches modes!
      // Re-evaluate live_desktop eligibility immediately against Desktop LS globalPreset without spawning agy.exe acp.
      const freshPerm = await this.desktopLs.getPermissionSettings(true).catch(() => null);
      const gate = canExecuteOnDesktopLs(freshPerm?.globalPreset, policy, this.capabilities);
      rt.row.policy = policy;
      rt.pool = this.computeTargetPoolForPolicy(policy);
      rt.syncMode = gate.allowed ? 'live_desktop' : 'isolated_cli';
      if (gate.allowed) {
        rt.needsDesktopReload = false;
      }
      rt.row.updatedAt = Date.now();
      rt.lastActivityAt = rt.row.updatedAt;
      this.storage.upsertWindow(rt.row);
      this.storage.appendAudit('window.policy_changed', 'operator', `windowId=${windowId} policy=${policy}`);

      const summary = this.buildWindowSummary(rt);
      this.emit('windowUpdated', summary);
      return summary;
    }

    // On Windows 11 where headless --sandbox hits 0xC0000142, run Auto cleanly on standard worker with ACP mode="auto"
    const targetPool: WorkerPoolKind =
      policy === 'auto' && this.sandboxHealthy
        ? 'sandbox'
        : policy === 'turbo'
          ? 'turbo'
          : 'standard';

    if (targetPool !== rt.pool) {
      // Cross-pool handoff via session/resume (P8 / T8 verified)
      const targetWorker = await this.ensureWorker(targetPool, rt.row.cwd);
      await targetWorker.request(
        'session/resume',
        {
          sessionId: rt.row.acpSessionId,
          cwd: rt.row.cwd,
          mcpServers: [],
        },
        25_000
      );
      rt.pool = targetPool;
      rt.attachedWorker = targetWorker;
    }

    const worker = await this.ensureWindowAttached(rt);
    if (policy !== 'turbo') {
      const res = await worker.request<{ configOptions?: RawConfigOption[] }>(
        'session/set_config_option',
        {
          sessionId: rt.row.acpSessionId,
          configId: 'mode',
          value: mapPolicyToAcpMode(policy),
        },
        15_000
      );
      if (res?.configOptions) {
        const parsed = parseAcpConfigOptions({ configOptions: res.configOptions }, {
          model: rt.row.model,
          availableModels: rt.row.availableModels,
          thoughtLevel: rt.row.thoughtLevel,
          availableThoughtLevels: rt.row.availableThoughtLevels,
        });
        rt.row.model = parsed.model;
        rt.row.availableModels = parsed.availableModels;
        rt.row.thoughtLevel = parsed.thoughtLevel;
        rt.row.availableThoughtLevels = parsed.availableThoughtLevels;
      }
    }

    rt.row.policy = policy;
    rt.row.updatedAt = Date.now();
    rt.lastActivityAt = rt.row.updatedAt;
    this.storage.upsertWindow(rt.row);
    this.storage.appendAudit('window.policy_changed', 'operator', `windowId=${windowId} policy=${policy}`);

    const summary = this.buildWindowSummary(rt);
    this.emit('windowUpdated', summary);
    return summary;
  }

  async respondPermission(permId: string, optionId: string, actor: string): Promise<boolean> {
    const pending = this.pendingPermissions.get(permId);
    if (!pending) return false;

    clearTimeout(pending.timer);
    this.pendingPermissions.delete(permId);

    // Map canonical "allow"/"deny" or exact optionId onto offered optionId
    const lower = optionId.toLowerCase();
    const matched =
      pending.rawOptions.find((o) => o.optionId === optionId) ??
      (lower === 'allow'
        ? pending.rawOptions.find((o) => o.kind.startsWith('allow') || /allow/i.test(o.optionId))
        : pending.rawOptions.find((o) => o.kind.startsWith('reject') || /deny|reject/i.test(o.optionId))) ??
      pending.rawOptions.find((o) => o.kind.startsWith('reject')) ??
      pending.rawOptions[pending.rawOptions.length - 1];

    const resolvedOptionId = matched?.optionId ?? 'deny';
    this.storage.appendAudit(
      'perm.responded',
      actor,
      `permId=${permId} source=${pending.source} windowId=${pending.dto.windowId} tool=${pending.dto.toolName} choice=${resolvedOptionId}`
    );

    if (pending.source === 'desktop_ls' && pending.lsCascadeId && pending.lsInteraction) {
      const key = `${pending.lsCascadeId}:${pending.lsStepIndex ?? 0}`;
      if (this.pendingLsInteractionKeys.get(key) === permId) {
        this.pendingLsInteractionKeys.delete(key);
      }
      const allow =
        Boolean(matched?.kind.startsWith('allow')) || lower === 'allow';
      // Always resolve with PERMISSION_SCOPE_ONCE — never persist global/workspace grants from mobile!
      const payload = buildInteractionResponsePayload(pending.lsInteraction, allow);
      if (this.desktopLs?.isConnected()) {
        await this.desktopLs
          .handleCascadeUserInteraction(pending.lsCascadeId, payload)
          .catch(() => {});
      }
      this.emit('permResolved', permId, resolvedOptionId);
      return true;
    }

    pending.resolve?.({
      outcome: {
        outcome: 'selected',
        optionId: resolvedOptionId,
      },
    });
    this.emit('permResolved', permId, resolvedOptionId);
    return true;
  }

  async closeWindow(windowId: string): Promise<void> {
    const rt = this.windows.get(windowId);
    if (!rt) return;

    // RT-P1-04: Synchronously mark closed, bump cancelGeneration, clear queue, and remove from active maps
    // BEFORE any await so concurrent executePromptTurn / ensureWindowAttached / finalizeTurn NEVER resurrect it!
    const wasRunning = rt.runState === 'running';
    rt.row.closed = true;
    rt.cancelGeneration += 1;
    rt.pendingFollowUps.length = 0;
    rt.runState = 'idle';
    rt.acpToolCreatedAt.clear();
    rt.lsStepCreatedAt.clear();
    rt.lsStepFinalizedAgent.clear();
    rt.lsStepEmittedText.clear();
    rt.lsStepEmittedThought.clear();
    rt.lsStepLastToolSig.clear();
    rt.lsThoughtSteps.clear();
    rt.lsFinalizedThoughtStepIndices.clear();
    this.windows.delete(windowId);
    this.lastSwarmSummaryByWindow.delete(windowId);
    this.jetboxActiveSummaries.delete(rt.row.acpSessionId);
    if (this.acpSessionToWindowId.get(rt.row.acpSessionId) === windowId) {
      this.acpSessionToWindowId.delete(rt.row.acpSessionId);
      this.swarmWatcher.unregisterOwnedSession(rt.row.acpSessionId);
    }
    this.storage.markWindowClosed(windowId);

    if (rt.lsReattachTimer) {
      clearTimeout(rt.lsReattachTimer);
      rt.lsReattachTimer = null;
    }
    if (rt.lsStateStream) {
      rt.lsStateStream.close();
      rt.lsStateStream = null;
      rt.lsSubscribedCascadeId = null;
    }

    // Auto-deny any pending permissions belonging to this window
    for (const [permId, entry] of [...this.pendingPermissions.entries()]) {
      if (entry.dto.windowId === windowId) {
        await this.respondPermission(permId, 'deny', 'window_close');
      }
    }

    if (rt.syncMode === 'live_desktop' && this.desktopLs?.isConnected()) {
      if (wasRunning) {
        await this.desktopLs.cancelCascadeInvocation(rt.row.acpSessionId).catch(() => {});
      }
    }

    const worker = this.workers.get(rt.pool);
    if (worker && worker.isAlive()) {
      if (wasRunning) {
        worker.notify('session/cancel', { sessionId: rt.row.acpSessionId });
      }
      // Do not destroy the user's Desktop session when merely hiding/closing its tab on mobile
      if (!rt.isDesktopSynced) {
        try {
          await worker.request('session/close', { sessionId: rt.row.acpSessionId }, 3_000);
        } catch {
          // Best effort close
        }
      }
    }

    this.storage.appendAudit('window.closed', 'operator', `windowId=${windowId}`);

    this.emit('windowClosed', windowId);
    this.emit('activityChanged', this.hasRunningTurns());

    // QA-P0-2: if no open windows remain on this pool, terminate the worker process cleanly
    await this.stopUnusedWorkerPools();
  }

  // =========================================================================
  // Live Desktop Antigravity Connect Sync (`DesktopLsClient`) + CLI Fallback
  // =========================================================================

  private async evaluateDesktopLsRouteForTurn(rt: ActiveWindowRuntime): Promise<{
    useLiveDesktop: boolean;
    desktopConnected: boolean;
    desktopPreset: string | null;
    blockedReason: string | null;
  }> {
    if (!this.desktopLs) {
      return { useLiveDesktop: false, desktopConnected: false, desktopPreset: null, blockedReason: null };
    }
    if (!this.desktopLs.isConnected()) {
      const rediscovered = await this.desktopLs.discoverLiveEndpoint().catch(() => null);
      if (rediscovered) {
        this.startDesktopLsSummaryStream();
      }
    }
    if (!this.desktopLs.isConnected()) {
      return { useLiveDesktop: false, desktopConnected: false, desktopPreset: null, blockedReason: null };
    }

    // RT-SYNC-01: Mandatory fresh GetPermissionSettings() ceiling check before EVERY mutating RPC!
    const perm = await this.desktopLs.getPermissionSettings(true);
    const gate = canExecuteOnDesktopLs(perm?.globalPreset, rt.row.policy, this.capabilities);
    return {
      useLiveDesktop: gate.allowed,
      desktopConnected: true,
      desktopPreset: gate.desktopPreset,
      blockedReason: gate.reason,
    };
  }

  public async tryConnectDesktopLs(options?: { initial?: boolean }): Promise<boolean> {
    if (!this.desktopLs || this.shuttingDown) return false;
    const ep = this.desktopLs.isConnected()
      ? (await this.desktopLs.getStatus()) ? { ok: true } : await this.desktopLs.discoverLiveEndpoint()
      : await this.desktopLs.discoverLiveEndpoint();
    if (!ep) return false;

    if (this.lsRetryTimer) {
      clearTimeout(this.lsRetryTimer);
      this.lsRetryTimer = null;
    }
    this.lsQuietRetryAttempt = 0;

    const uiModels = await this.desktopLs.refreshAvailableModels(false).catch(() => []);
    const permSettings = await this.desktopLs.getPermissionSettings(true).catch(() => null);

    // Heal any already-loaded windows with fresh live model catalog (clears any MODEL_PLACEHOLDER_* rows)
    for (const rt of this.windows.values()) {
      let healedChanged = false;
      if (isRawModelPlaceholder(rt.row.model)) {
        const healed = this.normalizeModelAndEffort(rt.row.model);
        rt.row.model = healed.model;
        if (healed.thoughtLevel) rt.row.thoughtLevel = healed.thoughtLevel;
        healedChanged = true;
      }
      if (uiModels.length > 0) {
        const prevSig = rt.row.availableModels.map((m) => `${m.id}:${m.name}`).join('|');
        const nextSig = uiModels.map((m) => `${m.id}:${m.name}`).join('|');
        if (prevSig !== nextSig) {
          rt.row.availableModels = uiModels;
          healedChanged = true;
        }
      }
      if (!rt.attachedWorker) {
        const gate = canExecuteOnDesktopLs(permSettings?.globalPreset, rt.row.policy, this.capabilities);
        const targetSyncMode = gate.allowed ? 'live_desktop' : 'isolated_cli';
        if (rt.syncMode !== targetSyncMode) {
          rt.syncMode = targetSyncMode;
          if (gate.allowed) rt.needsDesktopReload = false;
          healedChanged = true;
        }
      }
      if (healedChanged) {
        this.storage.upsertWindow(rt.row);
        if (!options?.initial) {
          this.emit('windowUpdated', this.buildWindowSummary(rt));
        }
      }
    }

    // Refresh Antigravity Projects first (<30ms) so JetboxSubscribeToSummaries maps project chats immediately
    const defaultPolicy = deriveInitialWindowPolicy(permSettings?.globalPreset, this.capabilities);
    await this.refreshDesktopProjects().catch(() => []);

    if (options?.initial) {
      // On initial startup, JetboxSubscribeToSummaries streams all 500+ summaries in ~20ms on Antigravity 2.36+
      this.jetboxIngestDefaults = {
        initial: true,
        uiModels,
        defaultPolicy,
        desktopPreset: permSettings?.globalPreset,
      };
      try {
        this.startDesktopLsSummaryStream();
        await this.waitForInitialJetboxBurst(350);
      } finally {
        this.jetboxIngestDefaults = null;
      }
    }

    if (options?.initial && this.jetboxActiveSummaries.size > 0) {
      // BRG-07: Do NOT run authoritative project/general pruning off an initial partial Jetbox burst
      // (a multi-frame initial snapshot can arrive over >50ms on large histories). The periodic
      // fetchAuthoritativeDesktopSummaries() reconcile will safely prune archived/deleted windows.
    } else {
      // Fallback when JetboxSubscribeToSummaries does not push an initial snapshot (or on reconnect): query ListConversations
      const { generalList, projectSummaries, combined, generalSucceeded, succeededProjectKeys } =
        await this.fetchAuthoritativeDesktopSummaries();
      if (combined.length > 0) {
        this.ingestDesktopLsSummaries(combined, {
          initial: options?.initial,
          uiModels,
          defaultPolicy,
          desktopPreset: permSettings?.globalPreset,
        });
        await this.pruneNonGeneralOrArchivedWindows(generalList, projectSummaries, {
          emitClose: !options?.initial,
          generalAuthoritative: generalSucceeded,
          authoritativeProjectKeys: succeededProjectKeys,
        });
      }
      this.startDesktopLsSummaryStream();
    }

    // Attach StreamAgentStateUpdates for active/mobile/recent windows (desktop closed -> opened transition, #15 §5)
    // while keeping concurrent HTTP streams bounded when hundreds of historical chats exist.
    const focusedSet = new Set(this.focusedWindowIds);
    const orderedWindows = [...this.windows.values()].sort((a, b) => b.row.updatedAt - a.row.updatedAt);
    let eagerAttached = 0;
    for (const rt of orderedWindows) {
      if (rt.runState === 'running' && rt.attachedWorker) {
        // Never interrupt an in-flight isolated ACP turn; will attach once idle
        continue;
      }
      if (rt.attachedWorker && rt.attachedWorker.isAlive()) {
        try {
          await rt.attachedWorker.request('session/close', { sessionId: rt.row.acpSessionId }, 3_000);
        } catch {}
        rt.attachedWorker = null;
        await this.desktopLs.loadTrajectory(rt.row.acpSessionId).catch(() => false);
      }
      const mustAttach =
        !rt.isDesktopSynced ||
        rt.runState === 'running' ||
        focusedSet.has(rt.row.windowId);
      if (!mustAttach && eagerAttached >= MAX_EAGER_LS_STREAMS) {
        continue;
      }
      if (rt.isDesktopSynced && rt.runState !== 'running') {
        eagerAttached += 1;
      }
      if (!rt.lsStateStream) {
        this.ensureLsStateStream(rt);
      }
    }
    this.enforceIdleLsStreamCap();

    return true;
  }

  private startDesktopLsSummaryStream(): void {
    if (!this.desktopLs?.isConnected() || this.lsSummaryStream || this.shuttingDown) return;
    try {
      this.lsSummaryStream = this.desktopLs.subscribeSummaries(
        (summaries) => {
          const enriched: DesktopConversationSummary[] = [];
          for (const s of summaries) {
            const proj =
              s.projectId && s.projectId !== GENERAL_CHAT_PROJECT_ID
                ? this.knownDesktopProjects.get(s.projectId)
                : undefined;
            const item: DesktopConversationSummary =
              proj && s.workspaceUris.length === 0 && proj.folderUris.length > 0
                ? { ...s, workspaceUris: proj.folderUris }
                : s;
            enriched.push(item);
            if (!item.cascadeId) continue;
            const isAllowedProj =
              !item.projectId ||
              item.projectId === GENERAL_CHAT_PROJECT_ID ||
              this.knownDesktopProjects.has(item.projectId);
            if (item.archived || item.parentConversationId || !isAllowedProj) {
              this.jetboxActiveSummaries.delete(item.cascadeId);
            } else {
              if (this.jetboxActiveSummaries.has(item.cascadeId)) {
                this.jetboxActiveSummaries.delete(item.cascadeId);
              }
              this.jetboxActiveSummaries.set(item.cascadeId, item);
              while (this.jetboxActiveSummaries.size > MAX_JETBOX_ACTIVE_SUMMARIES) {
                const oldestKey = this.jetboxActiveSummaries.keys().next().value;
                if (oldestKey === undefined) break;
                this.jetboxActiveSummaries.delete(oldestKey);
              }
            }
          }
          const defaults = this.jetboxIngestDefaults;
          this.ingestDesktopLsSummaries(
            enriched,
            defaults ? { ...defaults } : { initial: false }
          );
          for (const notify of [...this.jetboxSummaryWaitListeners]) {
            notify();
          }
        },
        () => {
          this.lsSummaryStream = null;
          this.jetboxActiveSummaries.clear();
          void this.handleDesktopLsDisconnect();
        }
      );
    } catch {
      this.lsSummaryStream = null;
    }
  }

  private waitForInitialJetboxBurst(maxInitialWaitMs = 350): Promise<void> {
    if (!this.lsSummaryStream || this.shuttingDown) return Promise.resolve();
    return new Promise<void>((resolve) => {
      let settled = false;
      let quietTimer: NodeJS.Timeout | null = null;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(maxTimer);
        if (quietTimer) clearTimeout(quietTimer);
        this.jetboxSummaryWaitListeners.delete(onFrame);
        resolve();
      };
      const onFrame = () => {
        if (quietTimer) clearTimeout(quietTimer);
        quietTimer = setTimeout(finish, 120);
        quietTimer.unref();
      };
      this.jetboxSummaryWaitListeners.add(onFrame);
      const maxTimer = setTimeout(finish, maxInitialWaitMs);
      maxTimer.unref();
    });
  }

  private async fetchAuthoritativeDesktopSummaries(): Promise<{
    generalList: DesktopConversationSummary[];
    projectSummaries: DesktopConversationSummary[];
    combined: DesktopConversationSummary[];
    generalSucceeded: boolean;
    succeededProjectKeys: Set<string>;
  }> {
    if (!this.desktopLs || !this.desktopLs.isConnected() || this.shuttingDown) {
      return {
        generalList: [],
        projectSummaries: [],
        combined: [],
        generalSucceeded: false,
        succeededProjectKeys: new Set(),
      };
    }
    const projects = await this.refreshDesktopProjects().catch(() => []);
    let generalSucceeded = false;
    const generalRaw = await this.desktopLs
      .listConversations(GENERAL_LIST_FETCH_LIMIT, { projectId: GENERAL_CHAT_PROJECT_ID })
      .then((list) => {
        generalSucceeded = true;
        return list;
      })
      .catch(() => [] as DesktopConversationSummary[]);
    const generalList = generalRaw.map((s) => ({
      ...s,
      projectId: s.projectId || GENERAL_CHAT_PROJECT_ID,
    }));

    const projectSummaries: DesktopConversationSummary[] = [];
    const succeededProjectKeys = new Set<string>();
    if (projects.length > 0) {
      const batchSize = 2;
      for (let i = 0; i < projects.length; i += batchSize) {
        if (this.shuttingDown || !this.desktopLs?.isConnected()) break;
        const slice = projects.slice(i, i + batchSize);
        const perProjLists = await Promise.all(
          slice.map((proj) =>
            this.desktopLs!
              .listConversations(PER_PROJECT_LIST_FETCH_LIMIT, { projectId: proj.projectId })
              .then((list) => {
                succeededProjectKeys.add(proj.projectKey);
                return list.map((s) => ({
                  ...s,
                  projectId: s.projectId || proj.projectId,
                  workspaceUris:
                    s.workspaceUris.length > 0 ? s.workspaceUris : proj.folderUris,
                }));
              })
              .catch(() => [] as DesktopConversationSummary[])
          )
        );
        for (const list of perProjLists) {
          projectSummaries.push(...list);
        }
      }
    }

    return {
      generalList,
      projectSummaries,
      combined: [...generalList, ...projectSummaries],
      generalSucceeded,
      succeededProjectKeys,
    };
  }

  private ingestDesktopLsSummaries(
    summaries: DesktopConversationSummary[],
    options?: {
      initial?: boolean;
      uiModels?: NamedOptionDto[];
      defaultPolicy?: PolicyPreset;
      desktopPreset?: string | null;
      authoritativeGeneralList?: boolean;
    }
  ): void {
    if (this.shuttingDown || summaries.length === 0) return;
    this.storage.runInTransaction(() => {
      this.ingestDesktopLsSummariesInTx(summaries, options);
    });
  }

  private ingestDesktopLsSummariesInTx(
    summaries: DesktopConversationSummary[],
    options?: {
      initial?: boolean;
      uiModels?: NamedOptionDto[];
      defaultPolicy?: PolicyPreset;
      desktopPreset?: string | null;
      authoritativeGeneralList?: boolean;
    }
  ): void {

    // Immediately prune any open window that Desktop explicitly marked as archived
    // or moved into an unknown unregistered internal CLI stub project
    for (const s of summaries) {
      if (!s.cascadeId) continue;
      const mappedId = this.acpSessionToWindowId.get(s.cascadeId);
      if (!mappedId) continue;
      const existingRt = this.windows.get(mappedId);
      if (!existingRt || existingRt.runState === 'running') continue;
      const isAllowedProject =
        !s.projectId ||
        s.projectId === GENERAL_CHAT_PROJECT_ID ||
        this.knownDesktopProjects.has(s.projectId);
      if (s.archived || (!isAllowedProject && existingRt.isDesktopSynced)) {
        this.pruneWindowLocally(mappedId, !options?.initial);
      }
    }

    const dynamicCap = Math.min(
      MAX_SYNCED_DESKTOP_WINDOWS,
      300 + this.knownDesktopProjects.size * 100
    );
    const limit = Math.min(
      MAX_SYNCED_DESKTOP_WINDOWS,
      Math.max(this.config.syncDesktopWindowsLimit ?? 500, dynamicCap)
    );
    const sorted = [...summaries]
      .filter(
        (s) =>
          s.cascadeId &&
          !s.archived &&
          !s.parentConversationId &&
          (!s.projectId ||
            s.projectId === GENERAL_CHAT_PROJECT_ID ||
            this.knownDesktopProjects.has(s.projectId))
      )
      .sort((a, b) => b.updatedAtMs - a.updatedAtMs)
      .slice(0, limit);

    const fallbackCwd = this.getDefaultFallbackCwd();
    const focusedSet = new Set(this.focusedWindowIds);
    const isIncrementalPush = !options?.initial && sorted.length <= 8;
    let eagerStreamRank = 0;

    for (const item of sorted) {
      const cascadeId = item.cascadeId;
      if (this.swarmWatcher.resolveWorkerNameByConversationId(cascadeId) !== null) {
        continue;
      }

      const matchedProj =
        item.projectId && item.projectId !== GENERAL_CHAT_PROJECT_ID
          ? this.knownDesktopProjects.get(item.projectId) ?? null
          : null;

      // Single canonical key (#15 §5): if already mapped to a mobile win_* or desk_* window, update it in-place (NEVER duplicate!)
      const existingMappedId = this.acpSessionToWindowId.get(cascadeId);
      if (existingMappedId) {
        const existingRt = this.windows.get(existingMappedId);
        if (existingRt) {
          const shouldAttachExisting =
            item.runState === 'running' ||
            existingRt.runState === 'running' ||
            !existingRt.isDesktopSynced ||
            focusedSet.has(existingMappedId) ||
            isIncrementalPush ||
            eagerStreamRank < MAX_EAGER_LS_STREAMS;
          if (existingRt.isDesktopSynced && item.runState !== 'running') {
            eagerStreamRank += 1;
          }
          let changed = false;
          const incomingTitle = item.title?.trim() || '';
          const incomingIsPlaceholder = isDefaultConversationTitle(incomingTitle);
          const canUpdateTitle =
            !incomingIsPlaceholder &&
            (existingRt.isDesktopSynced || isDefaultConversationTitle(existingRt.row.title));
          if (incomingTitle && incomingTitle !== existingRt.row.title && canUpdateTitle) {
            existingRt.row.title = incomingTitle;
            changed = true;
          }
          if (item.updatedAtMs > existingRt.row.updatedAt) {
            existingRt.row.updatedAt = item.updatedAtMs;
            changed = true;
          }
          if (options?.uiModels && options.uiModels.length > 0) {
            existingRt.row.availableModels = options.uiModels;
          }
          if (matchedProj) {
            if (
              existingRt.row.projectKey !== matchedProj.projectKey ||
              existingRt.row.projectName !== matchedProj.name
            ) {
              existingRt.row.projectKey = matchedProj.projectKey;
              existingRt.row.projectName = matchedProj.name;
              changed = true;
            }
            if (matchedProj.safeLocalDir && !existingRt.workspaceMatched) {
              existingRt.row.cwd = matchedProj.safeLocalDir;
              existingRt.row.cwdDisplay = matchedProj.name;
              existingRt.workspaceMatched = true;
              changed = true;
            } else if (isGeneralUnmatchedCwdDisplay(existingRt.row.cwdDisplay)) {
              existingRt.row.cwdDisplay = matchedProj.name;
              changed = true;
            }
          } else if (
            (item.projectId === GENERAL_CHAT_PROJECT_ID || options?.authoritativeGeneralList) &&
            isGeneralUnmatchedCwdDisplay(existingRt.row.cwdDisplay) &&
            existingRt.row.cwdDisplay !== GENERAL_CHAT_CWD_DISPLAY
          ) {
            existingRt.row.cwdDisplay = GENERAL_CHAT_CWD_DISPLAY;
            existingRt.workspaceMatched = false;
            changed = true;
          }
          // RT-P2-02: When JetboxSubscribeToSummaries supplies real workspaceUris for an unmatched Desktop window,
          // bind to the actual narrowed subdirectory inside the matched workspace root!
          if (!existingRt.workspaceMatched && item.workspaceUris.length > 0) {
            const matchedWs = matchWorkspaceRootFromUris(item.workspaceUris, this.resolvedRoots);
            if (matchedWs) {
              existingRt.row.cwd = matchedWs.exactDir;
              existingRt.row.cwdDisplay = this.redactor
                .redactString(matchedWs.displayLabel)
                .slice(0, 120);
              existingRt.workspaceMatched = true;
              changed = true;
            }
          }
          if (shouldAttachExisting && !existingRt.lsStateStream && !existingRt.attachedWorker) {
            this.ensureLsStateStream(existingRt);
          }
          if (changed) {
            this.storage.upsertWindow(existingRt.row);
            if (!options?.initial) {
              this.emit('windowUpdated', this.buildWindowSummary(existingRt));
            }
          }
        }
        continue;
      }

      const windowId = computeDesktopWindowId(cascadeId);
      const priorStored = this.storage.getWindowIncludingClosed(windowId);
      if (priorStored && priorStored.closed && item.updatedAtMs <= priorStored.updatedAt + 2_000) {
        continue;
      }

      const matchedWs = matchWorkspaceRootFromUris(item.workspaceUris, this.resolvedRoots);
      const isGeneralColumn =
        !matchedProj &&
        (item.projectId === GENERAL_CHAT_PROJECT_ID || Boolean(options?.authoritativeGeneralList));
      const cwd =
        matchedWs?.exactDir || matchedProj?.safeLocalDir || priorStored?.cwd || fallbackCwd;
      const cwdDisplay = matchedProj
        ? matchedProj.name
        : matchedWs
          ? this.redactor.redactString(matchedWs.displayLabel).slice(0, 120)
          : isGeneralColumn
            ? GENERAL_CHAT_CWD_DISPLAY
            : priorStored?.cwdDisplay
              ? stripLegacyLaptopPrefix(priorStored.cwdDisplay)
              : 'Desktop';
      const hasWorkspaceFolder = Boolean(matchedWs || matchedProj?.safeLocalDir);

      const priorHealed = priorStored?.model
        ? this.normalizeModelAndEffort(priorStored.model)
        : null;
      const effectivePolicy: PolicyPreset =
        priorStored?.policy &&
        (priorStored.policy !== 'turbo' || this.config.allowRemoteTurbo)
          ? priorStored.policy
          : options?.defaultPolicy ?? 'default';
      const initialPool: WorkerPoolKind =
        effectivePolicy === 'turbo' && this.capabilities.allowRemoteTurbo ? 'turbo' : 'standard';
      const initialSyncMode: 'live_desktop' | 'isolated_cli' =
        options?.desktopPreset !== undefined
          ? canExecuteOnDesktopLs(options.desktopPreset, effectivePolicy, this.capabilities).allowed
            ? 'live_desktop'
            : 'isolated_cli'
          : 'live_desktop';

      const row: StoredWindowRow = {
        windowId,
        acpSessionId: cascadeId,
        title: item.title || 'Диалог на ноутбуке',
        cwd,
        cwdDisplay,
        projectKey: matchedProj?.projectKey ?? priorStored?.projectKey ?? null,
        projectName: matchedProj?.name ?? priorStored?.projectName ?? null,
        policy: effectivePolicy,
        model: priorHealed?.model || 'gemini-4-neon',
        availableModels:
          options?.uiModels && options.uiModels.length > 0
            ? options.uiModels
            : priorStored && priorStored.availableModels.length > 0
              ? this.sanitizeAvailableModels(priorStored.availableModels)
              : DEFAULT_ACP_MODELS,
        thoughtLevel: priorStored?.thoughtLevel || priorHealed?.thoughtLevel || 'high',
        availableThoughtLevels:
          priorStored && priorStored.availableThoughtLevels.length > 0
            ? priorStored.availableThoughtLevels
            : DEFAULT_THOUGHT_LEVELS,
        unreadCount: 0,
        createdAt: priorStored?.createdAt || item.createdAtMs,
        updatedAt: item.updatedAtMs,
        closed: false,
      };

      this.storage.upsertWindow(row);
      const rt = this.createWindowRuntime(
        row,
        initialPool,
        null,
        true,
        hasWorkspaceFolder || !isGeneralUnmatchedCwdDisplay(cwdDisplay),
        initialSyncMode
      );
      if (item.runState === 'running') {
        rt.runState = 'running';
        rt.lsSeenRunning = true;
      }
      this.windows.set(windowId, rt);
      this.acpSessionToWindowId.set(cascadeId, windowId);
      this.swarmWatcher.registerOwnedSession(cascadeId);

      const shouldAttachNew =
        item.runState === 'running' ||
        focusedSet.has(windowId) ||
        isIncrementalPush ||
        eagerStreamRank < MAX_EAGER_LS_STREAMS;
      if (item.runState !== 'running') {
        eagerStreamRank += 1;
      }
      if (shouldAttachNew) {
        this.ensureLsStateStream(rt);
      }

      if (!options?.initial) {
        this.emit('windowUpdated', this.buildWindowSummary(rt));
      }
    }

    this.enforceIdleLsStreamCap();
  }

  private ensureLsStateStream(rt: ActiveWindowRuntime): void {
    if (!this.desktopLs?.isConnected() || this.shuttingDown) return;
    if (rt.lsStateStream && rt.lsSubscribedCascadeId === rt.row.acpSessionId) return;
    if (rt.lsReattachTimer) {
      clearTimeout(rt.lsReattachTimer);
      rt.lsReattachTimer = null;
    }
    if (rt.lsStateStream) {
      rt.lsStateStream.close();
      rt.lsStateStream = null;
      rt.lsSubscribedCascadeId = null;
    }

    try {
      rt.lsSubscribedCascadeId = rt.row.acpSessionId;
      rt.lsStateStream = this.desktopLs.subscribeAgentState(
        rt.row.acpSessionId,
        (snapshot) => {
          this.handleLsAgentStateSnapshot(rt, snapshot);
        },
        () => {
          rt.lsStateStream = null;
          rt.lsSubscribedCascadeId = null;
          void this.handleSingleLsStateStreamClosed(rt);
        }
      );
    } catch {
      rt.lsStateStream = null;
      rt.lsSubscribedCascadeId = null;
    }
  }

  /**
   * Handles a single conversation's `StreamAgentStateUpdates` EOF/disconnect without
   * tearing down all other active streams when Desktop LS itself is still responsive (`200 OK`).
   */
  private async handleSingleLsStateStreamClosed(rt: ActiveWindowRuntime): Promise<void> {
    if (this.shuttingDown) return;
    const ls = this.desktopLs;
    if (!ls) return;

    if (ls.isConnected() && (await ls.getStatus().catch(() => false))) {
      if (this.shuttingDown) return;
      if (this.windows.get(rt.row.windowId) !== rt) return;
      const cascadeId = rt.row.acpSessionId;
      const meta = await ls.getConversation(cascadeId).catch(() => null);
      if (this.shuttingDown || this.windows.get(rt.row.windowId) !== rt) return;
      if (meta && (!meta.exists || meta.archived)) {
        return;
      }
      if (rt.lsReattachTimer) {
        clearTimeout(rt.lsReattachTimer);
        rt.lsReattachTimer = null;
      }
      rt.lsReattachTimer = setTimeout(() => {
        rt.lsReattachTimer = null;
        if (
          !this.shuttingDown &&
          this.desktopLs?.isConnected() &&
          this.windows.get(rt.row.windowId) === rt &&
          rt.row.acpSessionId === cascadeId &&
          !rt.lsStateStream
        ) {
          this.ensureLsStateStream(rt);
        }
      }, 1_500);
      rt.lsReattachTimer.unref();
      return;
    }

    await this.handleDesktopLsDisconnect();
  }

  private resetLsActiveThoughtGroup(rt: ActiveWindowRuntime, markStepsFinalized: boolean): void {
    if (markStepsFinalized) {
      for (const idx of rt.lsThoughtSteps.keys()) {
        rt.lsFinalizedThoughtStepIndices.add(idx);
      }
    }
    rt.lsActiveThoughtGroupId = null;
    rt.lsActiveThoughtCreatedAt = 0;
    rt.lsActiveThoughtUpdatedAt = 0;
    rt.lsThoughtSteps.clear();
    rt.lsLastThoughtEmitSig = '';
    rt.lsLastPersistedThoughtSig = '';
  }

  private flushLsActiveThoughtGroup(rt: ActiveWindowRuntime, resetAfterFlush: boolean): void {
    if (!rt.lsActiveThoughtGroupId || rt.lsThoughtSteps.size === 0) {
      if (resetAfterFlush) {
        this.resetLsActiveThoughtGroup(rt, true);
      }
      return;
    }
    const ordered = [...rt.lsThoughtSteps.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([, v]) => v);
    const thCreatedAt = rt.lsActiveThoughtCreatedAt || Date.now();
    const thUpdatedAt = rt.lsActiveThoughtUpdatedAt || thCreatedAt;
    const thMsg = buildCoalescedThoughtMessage(
      rt.lsActiveThoughtGroupId,
      ordered,
      thCreatedAt,
      false,
      this.redactor,
      thUpdatedAt
    );
    const sig = `final|${thMsg.text}|${thMsg.thoughtStepCount}|${thMsg.thoughtSummary ?? ''}|${(thMsg.thoughtSteps ?? []).join('\u001f')}`;
    if (rt.lsLastPersistedThoughtSig !== sig || !this.storage.hasMessage(thMsg.messageId)) {
      this.storage.saveMessage(rt.row.windowId, thMsg);
      rt.lsLastPersistedThoughtSig = sig;
    }
    if (rt.lsLastThoughtEmitSig !== sig) {
      rt.lsLastThoughtEmitSig = sig;
      this.emit('chatMessage', rt.row.windowId, thMsg);
    }
    if (resetAfterFlush) {
      this.resetLsActiveThoughtGroup(rt, true);
    }
  }

  private handleLsAgentStateSnapshot(
    rt: ActiveWindowRuntime,
    snapshot: DesktopAgentStateSnapshot
  ): void {
    if (this.shuttingDown || rt.row.closed || this.windows.get(rt.row.windowId) !== rt) return;
    this.storage.runInTransaction(() => {
      this.handleLsAgentStateSnapshotInTx(rt, snapshot);
    });
  }

  private handleLsAgentStateSnapshotInTx(
    rt: ActiveWindowRuntime,
    snapshot: DesktopAgentStateSnapshot
  ): void {
    const windowId = rt.row.windowId;
    // Feature 7: Track real activity changes strictly (NEVER bump lastActivityAt on no-op snapshots!)
    let realActivityChanged = false;
    let latestActivityTs = 0;
    const markActivity = (tsCandidate: number) => {
      realActivityChanged = true;
      const effectiveTs = tsCandidate > 0 ? tsCandidate : Date.now();
      if (effectiveTs > latestActivityTs) latestActivityTs = effectiveTs;
    };

    // 1. Detect concurrent Desktop GUI resolution of pending approvals
    for (const clearedStepIdx of snapshot.clearedInteractionStepIndices) {
      const key = `${rt.row.acpSessionId}:${clearedStepIdx}`;
      const permId = this.pendingLsInteractionKeys.get(key);
      if (permId) {
        this.pendingLsInteractionKeys.delete(key);
        const entry = this.pendingPermissions.get(permId);
        if (entry) {
          clearTimeout(entry.timer);
          this.pendingPermissions.delete(permId);
          this.storage.appendAudit(
            'perm.resolved_on_desktop',
            'desktop',
            `permId=${permId} windowId=${windowId}`
          );
          this.emit('permResolved', permId, 'resolved_on_desktop');
          markActivity(Date.now());
        }
      }
    }

    let windowMetaChanged = false;
    if (snapshot.steps.length > 0) {
      rt.lsCreatedUnstarted = false;
    }

    const isIdleHistoricalHydration =
      snapshot.status !== 'running' && !rt.lsSeenRunning && rt.row.updatedAt > 0;
    const fallbackStepTs = isIdleHistoricalHydration ? rt.row.updatedAt : Date.now();

    for (const step of snapshot.steps) {
      const stepIdx = step.stepIndex;
      let stepCreatedAt = rt.lsStepCreatedAt.get(stepIdx);
      if (stepCreatedAt === undefined) {
        stepCreatedAt = step.createdAtMs && step.createdAtMs > 0 ? step.createdAtMs : fallbackStepTs;
        rt.lsStepCreatedAt.set(stepIdx, stepCreatedAt);
      } else if (step.createdAtMs && step.createdAtMs > 0 && step.createdAtMs < stepCreatedAt) {
        // Refine earlier server timestamp if LS populates metadata on a subsequent frame
        stepCreatedAt = step.createdAtMs;
        rt.lsStepCreatedAt.set(stepIdx, stepCreatedAt);
      }
      const stepUpdatedAt =
        step.updatedAtMs && step.updatedAtMs > 0
          ? Math.max(stepCreatedAt, step.updatedAtMs)
          : Math.max(stepCreatedAt, fallbackStepTs);
      const isFinalStep =
        step.status === 'CORTEX_STEP_STATUS_DONE' || step.status === 'CORTEX_STEP_STATUS_ERROR';

      // 2. Interactive permission requests (RT-SYNC-01b + RT-SYNC-02)
      if (step.requestedInteraction) {
        void this.handleLsRequestedInteraction(rt, step.requestedInteraction);
      }

      // 3. User input steps (Laptop -> Phone real-time sync, suppressing echo of mobile prompt just sent)
      if (step.userText || step.hasMedia) {
        this.flushLsActiveThoughtGroup(rt, true);
        const cleanUser = this.redactor.redactString(step.userText || '[Фото]').slice(0, 32_000);
        const trimmedClean = cleanUser.trim();
        const isMobileEcho =
          Date.now() - rt.lastSentUserAtMs < 15_000 &&
          ((rt.lastSentUserText !== null && trimmedClean === rt.lastSentUserText) ||
            (rt.lastSentEffectiveText !== null && trimmedClean === rt.lastSentEffectiveText));
        const msgId = `msg_${windowId}_u_${stepIdx}`;
        if (!isMobileEcho && !this.storage.hasMessage(msgId)) {
          const userMsg: ChatMessageDto = {
            messageId: msgId,
            role: 'user',
            text: cleanUser,
            isStreaming: false,
            hasImage: Boolean(step.hasMedia),
            createdAt: stepCreatedAt,
            updatedAt: stepCreatedAt,
          };
          this.storage.saveMessage(windowId, userMsg);
          this.emit('chatMessage', windowId, userMsg);
          markActivity(stepCreatedAt);
        }
      }

      // 4. Feature 3 + 7: Coalesce consecutive planner thinking steps within the same assistant turn
      //    into ONE `role: 'thought'` ChatMessageDto with accurate start/end timestamps
      if (step.plannerThinkingText && !rt.lsFinalizedThoughtStepIndices.has(stepIdx)) {
        const safeThought = this.redactor.redactString(step.plannerThinkingText).slice(0, 6_000);
        const safeFocus = step.plannerFocusHint
          ? this.redactor.redactString(step.plannerFocusHint)
          : null;
        const bullet = extractThoughtStepBullet(safeThought, safeFocus);
        if (!rt.lsActiveThoughtGroupId) {
          rt.lsActiveThoughtGroupId = `msg_${windowId}_thg_${stepIdx}`;
          rt.lsActiveThoughtCreatedAt = Math.max(1, stepCreatedAt - 1);
          rt.lsActiveThoughtUpdatedAt = Math.max(rt.lsActiveThoughtCreatedAt, stepUpdatedAt);
        }
        rt.lsThoughtSteps.set(stepIdx, { bullet, rawText: safeThought });
        rt.lsStepEmittedThought.set(stepIdx, safeThought);

        const ordered = [...rt.lsThoughtSteps.entries()]
          .sort((a, b) => a[0] - b[0])
          .map(([, v]) => v);
        const groupIsStreaming =
          !isFinalStep || (snapshot.status === 'running' && !step.plannerResponseText);
        const candidateUpdatedAt = Math.max(
          rt.lsActiveThoughtUpdatedAt || rt.lsActiveThoughtCreatedAt,
          stepUpdatedAt
        );
        const thMsg = buildCoalescedThoughtMessage(
          rt.lsActiveThoughtGroupId,
          ordered,
          rt.lsActiveThoughtCreatedAt,
          groupIsStreaming,
          this.redactor,
          candidateUpdatedAt
        );
        const sig = `${groupIsStreaming ? 'stream' : 'final'}|${thMsg.text}|${thMsg.thoughtStepCount}|${thMsg.thoughtSummary ?? ''}|${(thMsg.thoughtSteps ?? []).join('\u001f')}`;
        const needsPersist =
          !groupIsStreaming &&
          (rt.lsLastPersistedThoughtSig !== sig || !this.storage.hasMessage(thMsg.messageId));
        const needsEmit = rt.lsLastThoughtEmitSig !== sig;
        if (needsPersist || needsEmit) {
          rt.lsActiveThoughtUpdatedAt = candidateUpdatedAt;
          if (needsPersist) {
            this.storage.saveMessage(windowId, thMsg);
            rt.lsLastPersistedThoughtSig = sig;
          }
          if (needsEmit) {
            rt.lsLastThoughtEmitSig = sig;
            this.emit('chatMessage', windowId, thMsg);
          }
          markActivity(candidateUpdatedAt);
        }
      }

      // 5. Planner response deltas (cross-chunk full-buffer redaction, RT-CODE-4 / RT-SYNC-03)
      if (step.plannerModel) {
        const parsedModel = this.normalizeModelAndEffort(step.plannerModel, rt.row.model);
        if (parsedModel.model && parsedModel.model !== rt.row.model) {
          rt.row.model = parsedModel.model;
          windowMetaChanged = true;
        }
        if (parsedModel.thoughtLevel && parsedModel.thoughtLevel !== rt.row.thoughtLevel) {
          rt.row.thoughtLevel = parsedModel.thoughtLevel;
          windowMetaChanged = true;
        }
      }

      if (step.plannerResponseText) {
        if (isFinalStep && rt.lsActiveThoughtGroupId) {
          this.flushLsActiveThoughtGroup(rt, true);
        }
        const agId = `msg_${windowId}_a_${stepIdx}`;
        const safeAgent = this.sanitizeAssistantText(step.plannerResponseText, 48_000);
        const prevEmitted = rt.lsStepEmittedText.get(stepIdx) ?? '';
        const contentChanged = safeAgent !== prevEmitted;
        const transitioningToFinal = isFinalStep && !rt.lsStepFinalizedAgent.has(stepIdx);
        if (contentChanged || transitioningToFinal) {
          const agUpdatedAt = Math.max(stepCreatedAt, stepUpdatedAt);
          if (isFinalStep) {
            rt.lsStepFinalizedAgent.add(stepIdx);
          }
          rt.activeAgentMsgId = isFinalStep ? null : agId;
          rt.activeAgentText = isFinalStep ? '' : safeAgent;
          rt.emittedAgentText = isFinalStep ? '' : safeAgent;
          rt.activeAgentCreatedAt = isFinalStep ? 0 : stepCreatedAt;
          rt.activeAgentUpdatedAt = isFinalStep ? 0 : agUpdatedAt;
          if (contentChanged && safeAgent.startsWith(prevEmitted) && prevEmitted.length > 0 && !isFinalStep) {
            const delta = safeAgent.slice(prevEmitted.length);
            rt.lsStepEmittedText.set(stepIdx, safeAgent);
            if (delta) {
              this.emit('chatDelta', windowId, agId, 'agent', delta);
            }
          } else {
            rt.lsStepEmittedText.set(stepIdx, safeAgent);
            const agMsg: ChatMessageDto = {
              messageId: agId,
              role: 'agent',
              text: safeAgent,
              isStreaming: !isFinalStep,
              createdAt: stepCreatedAt,
              updatedAt: agUpdatedAt,
            };
            if (isFinalStep) {
              this.storage.saveMessage(windowId, agMsg);
            }
            this.emit('chatMessage', windowId, agMsg);
          }
          markActivity(agUpdatedAt);
        }
      }

      // 6. Tool call cards
      if (step.toolName) {
        const toolId = `msg_${windowId}_tool_${stepIdx}`;
        const toolStatus = step.toolStatus || 'in_progress';
        const toolText = this.redactor.redactString(step.toolCommandOrPath || '').slice(0, 1200);
        const sig = `${step.toolName}|${toolStatus}|${toolText}`;
        if (rt.lsStepLastToolSig.get(stepIdx) !== sig) {
          rt.lsStepLastToolSig.set(stepIdx, sig);
          const toolUpdatedAt = Math.max(stepCreatedAt, stepUpdatedAt);
          const toolMsg: ChatMessageDto = {
            messageId: toolId,
            role: 'tool',
            text: toolText,
            isStreaming: toolStatus === 'in_progress' || toolStatus === 'pending',
            toolName: step.toolName,
            toolStatus,
            diff: step.diff ?? null,
            createdAt: stepCreatedAt,
            updatedAt: toolUpdatedAt,
          };
          this.storage.saveMessage(windowId, toolMsg);
          this.emit('chatMessage', windowId, toolMsg);
          markActivity(toolUpdatedAt);
        }
      }
    }

    // 7. Turn runState transitions
    if (snapshot.status === 'running') {
      rt.lsSeenRunning = true;
      if (rt.runState !== 'running') {
        rt.runState = 'running';
        windowMetaChanged = true;
        markActivity(Date.now());
        this.emit('activityChanged', this.hasRunningTurns());
      }
    } else if (snapshot.status === 'idle' && rt.lsSeenRunning && rt.runState === 'running') {
      this.finalizeLiveDesktopTurn(rt, 'end_turn', null);
      return;
    }

    if (realActivityChanged) {
      const nowMs = Date.now();
      const boundedStepTs = latestActivityTs > 0 ? Math.min(latestActivityTs, nowMs) : nowMs;
      const activityTs = snapshot.status === 'running' ? nowMs : boundedStepTs;
      const bump = Math.max(rt.lastActivityAt, activityTs);
      rt.lastActivityAt = bump;
      if (bump > rt.row.updatedAt) {
        rt.row.updatedAt = bump;
        windowMetaChanged = true;
      }
    }

    if (windowMetaChanged) {
      this.storage.upsertWindow(rt.row);
      this.emit('windowUpdated', this.buildWindowSummary(rt));
    }
  }

  /**
   * Handles a `requestedInteraction` pushed from Desktop `StreamAgentStateUpdates`:
   * - `RT-SYNC-02`: For `read_file`/`write_file`, runs `validateTargetFileInsideWindowCwd()`
   *   against THIS window's own jailed `cwd` (rejects symlinks, junctions, hardlinks `nlink!==1`,
   *   UNC/ADS, sensitive segments, and sensitive filenames like `.env*`, `*.key`, `admin.json`).
   *   Hard-denies immediately when `hardDeny === true`.
   * - `RT-SYNC-01b`: In `default` mode, re-checks `GetPermissionSettings(true)` right before
   *   auto-approving an allowed in-workspace file operation — if Desktop escalated to `TURBO`
   *   mid-turn, fails closed and forwards the prompt to Phone instead!
   * - Always resolves with `PERMISSION_SCOPE_ONCE` (never persists global/workspace grants).
   */
  private async handleLsRequestedInteraction(
    rt: ActiveWindowRuntime,
    interaction: DesktopRequestedInteraction
  ): Promise<void> {
    const ls = this.desktopLs;
    if (!ls?.isConnected() || this.shuttingDown) return;

    const cascadeId = rt.row.acpSessionId;
    const key = `${cascadeId}:${interaction.stepIndex}`;
    // RT-P2-02: Synchronous in-flight guard BEFORE any await to block back-to-back stream frame races!
    if (this.pendingLsInteractionKeys.has(key) || this.inFlightLsInteractionKeys.has(key)) {
      return;
    }
    this.inFlightLsInteractionKeys.add(key);

    try {
      const actionLower = interaction.action.toLowerCase();
      const isFileLikeAction =
        actionLower === 'read_file' ||
        actionLower === 'write_file' ||
        actionLower === 'edit_file' ||
        actionLower === 'write_to_file' ||
        actionLower === 'view_file' ||
        actionLower === 'delete_file' ||
        actionLower === 'list_dir';
      const isAutoApprovableFileAction =
        actionLower === 'read_file' ||
        actionLower === 'write_file' ||
        actionLower === 'edit_file' ||
        actionLower === 'write_to_file' ||
        actionLower === 'view_file' ||
        actionLower === 'list_dir';

      if (isFileLikeAction && interaction.rawTarget) {
        const check = validateTargetFileInsideWindowCwd(
          interaction.rawTarget,
          rt.row.cwd,
          this.config.extraDeniedSegments
        );

        if (check.hardDeny) {
          // RT-SYNC-02 / RT-P2-02: Hard-deny sensitive files, symlinks, hardlinks, UNC, ADS across ALL file-like actions!
          this.storage.appendAudit(
            'perm.hard_denied_ls',
            'path_jail',
            `windowId=${rt.row.windowId} action=${actionLower} reason=${check.reason ?? 'HARD_DENY'}`
          );
          const denyPayload = buildInteractionResponsePayload(interaction, false);
          await ls.handleCascadeUserInteraction(cascadeId, denyPayload).catch(() => {});
          return;
        }

        // RT-P2-02: Strictly require `rt.workspaceMatched === true` (never auto-approve unmatched Desktop windows against fallback workspaceRoots[0]!)
        if (
          rt.row.policy === 'default' &&
          rt.workspaceMatched &&
          isAutoApprovableFileAction &&
          check.allowed
        ) {
          // RT-SYNC-01b: Re-verify Desktop global preset right before auto-approving in case
          // operator switched Desktop to TURBO mid-turn!
          const freshPerm = await ls.getPermissionSettings(true);
          const freshGate = canExecuteOnDesktopLs(
            freshPerm?.globalPreset,
            rt.row.policy,
            this.capabilities
          );
          if (freshGate.allowed) {
            this.storage.appendAudit(
              'perm.auto_approved_ls',
              'path_jail',
              `windowId=${rt.row.windowId} action=${actionLower}`
            );
            const allowPayload = buildInteractionResponsePayload(interaction, true);
            await ls.handleCascadeUserInteraction(cascadeId, allowPayload).catch(() => {});
            return;
          }
          // Else fail closed: fall through to Phone prompt!
        }
      }

      // Forward redacted permission request to Phone
      const permId = `perm_${crypto.randomBytes(8).toString('hex')}`;
      const rawOptions: PermissionOptionDto[] = [
        { optionId: 'allow', name: 'Разрешить один раз', kind: 'allow_once' },
        { optionId: 'deny', name: 'Отклонить', kind: 'reject_once' },
      ];
      const toolName = this.redactor.redactString(actionLower || 'permission').slice(0, 48);
      const title = this.redactor
        .redactString(interaction.actionDescription || toolName)
        .slice(0, 160);
      const commandOrPath = this.redactor
        .redactString(normalizeWindowsToolPath(interaction.redactedTarget))
        .slice(0, 1200);

      const dto: PermissionRequestDto = {
        permId,
        windowId: rt.row.windowId,
        workerName: null,
        toolName,
        kind: isFileLikeAction ? 'edit' : actionLower === 'command' ? 'execute' : 'other',
        title,
        commandOrPath,
        diff: null,
        cwdDisplay: rt.row.cwdDisplay,
        options: rawOptions,
        createdAt: Date.now(),
      };

      this.storage.appendAudit(
        'perm.requested',
        'desktop_ls',
        `permId=${permId} windowId=${rt.row.windowId} tool=${toolName}`
      );

      const timer = setTimeout(() => {
        if (!this.pendingPermissions.has(permId)) return;
        void this.respondPermission(permId, 'deny', 'timeout');
      }, PERMISSION_TIMEOUT_MS);
      timer.unref();

      this.pendingLsInteractionKeys.set(key, permId);
      this.pendingPermissions.set(permId, {
        source: 'desktop_ls',
        dto,
        acpSessionId: cascadeId,
        rawOptions,
        lsCascadeId: cascadeId,
        lsStepIndex: interaction.stepIndex,
        lsInteraction: interaction,
        timer,
      });

      rt.lastActivityAt = Math.max(rt.lastActivityAt, dto.createdAt);
      if (dto.createdAt > rt.row.updatedAt) {
        rt.row.updatedAt = dto.createdAt;
        this.storage.upsertWindow(rt.row);
        this.emit('windowUpdated', this.buildWindowSummary(rt));
      }
      this.emit('permRequest', dto);
    } finally {
      this.inFlightLsInteractionKeys.delete(key);
    }
  }

  private finalizeLiveDesktopTurn(
    rt: ActiveWindowRuntime,
    stopReason: string,
    error: string | null
  ): void {
    // RT-P1-04: Never resurrect a closed/removed window from a late Desktop LS stream or error callback
    if (this.windows.get(rt.row.windowId) !== rt || rt.row.closed) {
      rt.runState = 'idle';
      rt.pendingFollowUps.length = 0;
      return;
    }
    this.flushLsActiveThoughtGroup(rt, true);
    rt.activeAgentMsgId = null;
    rt.activeAgentText = '';
    rt.emittedAgentText = '';
    rt.activeAgentCreatedAt = 0;
    rt.activeAgentUpdatedAt = 0;
    rt.activeThoughtMsgId = null;
    rt.activeThoughtText = '';
    rt.emittedThoughtText = '';
    rt.activeThoughtCreatedAt = 0;
    rt.activeThoughtUpdatedAt = 0;
    rt.lsSeenRunning = false;
    rt.runState = 'idle';
    rt.lastActivityAt = Date.now();
    rt.ignoreTranscriptUntilMs = rt.lastActivityAt + 2_500;
    this.fastForwardTranscriptOffset(rt);
    rt.row.updatedAt = rt.lastActivityAt;
    this.storage.upsertWindow(rt.row);

    // Note: Live Desktop turns do NOT emit desktopSessionTurnCompleted (zero Desktop kill/restart!)
    this.emit('chatTurnEnd', rt.row.windowId, stopReason, error);
    this.emit('windowUpdated', this.buildWindowSummary(rt));
    this.emit('activityChanged', this.hasRunningTurns());

    this.drainNextPendingFollowUp(rt, stopReason, error);
  }

  /**
   * Handles Desktop LS disconnects / crashes / port rotations (`#15` §5):
   * retries discovery 5x; if recovered on a new port, re-subscribes transparently;
   * if `language_server.exe` is still running (heavy Swarm load), retries quietly without
   * emitting false "Antigravity на ноутбуке закрыт." errors;
   * if Desktop truly closed, finalizes orphaned live turns cleanly and falls back to `agy.exe acp`.
   */
  public async handleDesktopLsDisconnect(): Promise<void> {
    const ls = this.desktopLs;
    if (!ls || this.shuttingDown) return;
    if (this.lsReconnectingPromise) return this.lsReconnectingPromise;

    this.lsReconnectingPromise = (async () => {
      try {
        if (this.lsRetryTimer) {
          clearTimeout(this.lsRetryTimer);
          this.lsRetryTimer = null;
        }
        if (this.lsSummaryStream) {
          this.lsSummaryStream.close();
          this.lsSummaryStream = null;
        }
        this.jetboxActiveSummaries.clear();
        for (const rt of this.windows.values()) {
          if (rt.lsStateStream) {
            rt.lsStateStream.close();
            rt.lsStateStream = null;
            rt.lsSubscribedCascadeId = null;
          }
        }
        ls.closeAllStreams();
        ls.markDisconnected();

        const recovered = await ls.discoverWithRetry();
        if (this.shuttingDown) return;

        if (recovered) {
          await this.tryConnectDesktopLs({ initial: false }).catch(() => false);
          return;
        }

        // Bug 2 (v0.5.1): If Desktop language_server.exe is still running (e.g. heavy Swarm load),
        // do NOT emit false "Antigravity на ноутбуке закрыт." errors — retry quietly in background!
        if (await ls.isDesktopLsProcessRunning().catch(() => false)) {
          this.scheduleQuietDesktopLsReconnect();
          return;
        }

        // Desktop Antigravity truly closed: finalize any orphaned live-desktop turns and switch to isolated_cli
        for (const [permId, entry] of [...this.pendingPermissions.entries()]) {
          if (entry.source === 'desktop_ls') {
            clearTimeout(entry.timer);
            this.pendingPermissions.delete(permId);
            if (entry.lsCascadeId) {
              this.pendingLsInteractionKeys.delete(
                `${entry.lsCascadeId}:${entry.lsStepIndex ?? 0}`
              );
            }
            this.emit('permResolved', permId, 'deny');
          }
        }

        for (const rt of this.windows.values()) {
          if (rt.syncMode === 'live_desktop') {
            rt.syncMode = 'isolated_cli';
            rt.needsDesktopReload = false;
            if (rt.runState === 'running') {
              this.finalizeLiveDesktopTurn(rt, 'error', 'Antigravity на ноутбуке закрыт.');
            } else {
              this.emit('windowUpdated', this.buildWindowSummary(rt));
            }
          }
        }
      } finally {
        this.lsReconnectingPromise = null;
      }
    })();

    return this.lsReconnectingPromise;
  }

  private scheduleQuietDesktopLsReconnect(delayMs?: number): void {
    if (this.shuttingDown || this.lsRetryTimer) return;
    const backoffTable = [5_000, 10_000, 15_000, 30_000];
    const effectiveDelay =
      delayMs ?? backoffTable[Math.min(this.lsQuietRetryAttempt, backoffTable.length - 1)];
    this.lsQuietRetryAttempt = Math.min(this.lsQuietRetryAttempt + 1, 12);
    this.lsRetryTimer = setTimeout(() => {
      this.lsRetryTimer = null;
      if (this.shuttingDown || !this.desktopLs || this.desktopLs.isConnected()) return;
      void this.tryConnectDesktopLs({ initial: false })
        .then((connected) => {
          if (connected || this.shuttingDown || !this.desktopLs || this.desktopLs.isConnected()) {
            return;
          }
          return this.desktopLs.isDesktopLsProcessRunning().then((stillAlive) => {
            if (this.shuttingDown || !this.desktopLs || this.desktopLs.isConnected()) return;
            if (stillAlive && this.lsQuietRetryAttempt < 12) {
              this.scheduleQuietDesktopLsReconnect();
            } else {
              this.lsQuietRetryAttempt = 0;
              void this.handleDesktopLsDisconnect();
            }
          });
        })
        .catch(() => {});
    }, effectiveDelay);
    this.lsRetryTimer.unref();
  }

  private startDesktopSyncLoops(): void {
    if (!this.desktopListTimer) {
      this.desktopListTimer = setInterval(() => {
        void this.reconcileDesktopSync({ fromBackgroundTimer: true }).catch(() => {});
      }, DESKTOP_LIST_SYNC_INTERVAL_MS);
      this.desktopListTimer.unref();
    }
    if (!this.desktopTailTimer) {
      this.desktopTailTimer = setInterval(() => {
        this.tailAllDesktopTranscripts(true);
      }, DESKTOP_TRANSCRIPT_TAIL_INTERVAL_MS);
      this.desktopTailTimer.unref();
    }
  }

  public async reconcileDesktopSync(options?: { fromBackgroundTimer?: boolean }): Promise<void> {
    if (this.shuttingDown) return;
    if (this.desktopLs) {
      if (this.desktopLs.isConnected()) {
        if (!this.lsSummaryStream) {
          this.startDesktopLsSummaryStream();
        }
        // When JetboxSubscribeToSummaries is actively streaming live updates, avoid hammering
        // LanguageServerService/ListConversations on background timer ticks; only refresh lightweight projects list.
        if (options?.fromBackgroundTimer && this.lsSummaryStream && this.jetboxActiveSummaries.size > 0) {
          await this.refreshDesktopProjects().catch(() => []);
          return;
        }
        if (this.syncingDesktop) return;
        this.syncingDesktop = true;
        try {
          const {
            generalList,
            projectSummaries,
            combined,
            generalSucceeded,
            succeededProjectKeys,
          } = await this.fetchAuthoritativeDesktopSummaries();
          if (this.shuttingDown) return;
          if (combined.length > 0) {
            const [uiModels, permSettings] = await Promise.all([
              this.desktopLs.refreshAvailableModels(false).catch(() => []),
              this.desktopLs.getPermissionSettings(false).catch(() => null),
            ]);
            const defaultPolicy = deriveInitialWindowPolicy(
              permSettings?.globalPreset,
              this.capabilities
            );
            this.ingestDesktopLsSummaries(combined, {
              initial: false,
              uiModels: uiModels.length > 0 ? uiModels : undefined,
              defaultPolicy,
              desktopPreset: permSettings?.globalPreset,
            });
            await this.pruneNonGeneralOrArchivedWindows(generalList, projectSummaries, {
              emitClose: true,
              generalAuthoritative: generalSucceeded,
              authoritativeProjectKeys: succeededProjectKeys,
            });
          }
        } finally {
          this.syncingDesktop = false;
        }
        return;
      }
      // Desktop might have just opened mid-session (#15 §5)
      const connected = await this.tryConnectDesktopLs({ initial: false }).catch(() => false);
      if (connected) return;
    }
    await this.syncDesktopSessionsNow({ initial: false }).catch(() => {});
  }

  /**
   * Prunes open `desk_*` (and archived/stub `win_*`) windows in Bridge memory/SQLite
   * that were archived/deleted on Desktop or belong to unregistered CLI 0-step stubs.
   * Only runs when at least one authoritative summary was returned so transient empty responses never wipe open windows.
   */
  private async pruneNonGeneralOrArchivedWindows(
    generalList: DesktopConversationSummary[],
    projectSummaries: DesktopConversationSummary[] = [],
    options?: {
      emitClose?: boolean;
      generalAuthoritative?: boolean;
      authoritativeProjectKeys?: Set<string>;
    }
  ): Promise<void> {
    if (this.shuttingDown || (generalList.length === 0 && projectSummaries.length === 0)) return;
    const emitClose = options?.emitClose !== false;
    const generalAuthoritative = options?.generalAuthoritative !== false;
    const authoritativeProjectKeys = options?.authoritativeProjectKeys;
    const now = Date.now();
    const liveAuthoritativeIds = new Set<string>();
    for (const s of generalList) liveAuthoritativeIds.add(s.cascadeId);
    for (const s of projectSummaries) liveAuthoritativeIds.add(s.cascadeId);

    const oldestGeneralUpdatedAt =
      generalList.length > 0 ? Math.min(...generalList.map((s) => s.updatedAtMs)) : Infinity;
    const fetchedCompleteGeneralSet =
      generalAuthoritative && generalList.length > 0 && generalList.length < GENERAL_LIST_FETCH_LIMIT;

    for (const [windowId, rt] of [...this.windows.entries()]) {
      if (liveAuthoritativeIds.has(rt.row.acpSessionId)) continue;
      if (rt.runState === 'running') continue;

      if (rt.isDesktopSynced) {
        if (now - rt.row.createdAt < 5_000) continue;
        // Never prune windows from a project whose ListConversations call failed transiently
        if (rt.row.projectKey && authoritativeProjectKeys && !authoritativeProjectKeys.has(rt.row.projectKey)) {
          continue;
        }
        if (!rt.row.projectKey && !generalAuthoritative) {
          continue;
        }
        this.pruneWindowLocally(windowId, emitClose);
        continue;
      }

      // Mobile-created win_* windows: never prune freshly created sessions still propagating (< 15s)
      if (now - rt.row.createdAt < NEW_MOBILE_WINDOW_PRUNE_GRACE_MS) continue;
      // Never auto-prune an actively attached isolated CLI worker window
      if (rt.attachedWorker !== null) continue;

      const isGeneralOrLegacyQuickChat =
        !rt.row.projectKey &&
        (!rt.workspaceMatched || isGeneralUnmatchedCwdDisplay(rt.row.cwdDisplay));
      if (
        isGeneralOrLegacyQuickChat &&
        generalList.length > 0 &&
        (fetchedCompleteGeneralSet || rt.row.updatedAt >= oldestGeneralUpdatedAt)
      ) {
        this.pruneWindowLocally(windowId, emitClose);
        continue;
      }

      // For explicit-workspace win_* windows (or older general win_* beyond page 30),
      // verify directly via read-only GetConversation before pruning (works on startup too before streams attach).
      if (this.desktopLs?.isConnected()) {
        const meta = await this.desktopLs.getConversation(rt.row.acpSessionId).catch(() => null);
        if (meta && (!meta.exists || meta.archived)) {
          this.pruneWindowLocally(windowId, emitClose);
        }
      }
    }
  }

  /**
   * Closes a window strictly inside Bridge memory + SQLite without modifying Desktop LS.
   */
  private pruneWindowLocally(windowId: string, emitClose: boolean): void {
    const rt = this.windows.get(windowId);
    if (!rt) return;

    rt.row.closed = true;
    rt.cancelGeneration += 1;
    rt.pendingFollowUps.length = 0;
    rt.runState = 'idle';
    rt.acpToolCreatedAt.clear();
    rt.lsStepCreatedAt.clear();
    rt.lsStepFinalizedAgent.clear();
    rt.lsStepEmittedText.clear();
    rt.lsStepEmittedThought.clear();
    rt.lsStepLastToolSig.clear();
    rt.lsThoughtSteps.clear();
    rt.lsFinalizedThoughtStepIndices.clear();

    if (rt.lsReattachTimer) {
      clearTimeout(rt.lsReattachTimer);
      rt.lsReattachTimer = null;
    }
    if (rt.lsStateStream) {
      rt.lsStateStream.close();
      rt.lsStateStream = null;
      rt.lsSubscribedCascadeId = null;
    }

    for (const [permId, entry] of [...this.pendingPermissions.entries()]) {
      if (entry.dto.windowId === windowId) {
        clearTimeout(entry.timer);
        this.pendingPermissions.delete(permId);
        if (entry.lsCascadeId) {
          this.pendingLsInteractionKeys.delete(
            `${entry.lsCascadeId}:${entry.lsStepIndex ?? 0}`
          );
        }
        this.emit('permResolved', permId, 'deny');
      }
    }

    this.windows.delete(windowId);
    this.lastSwarmSummaryByWindow.delete(windowId);
    this.jetboxActiveSummaries.delete(rt.row.acpSessionId);
    if (this.acpSessionToWindowId.get(rt.row.acpSessionId) === windowId) {
      this.acpSessionToWindowId.delete(rt.row.acpSessionId);
      this.swarmWatcher.unregisterOwnedSession(rt.row.acpSessionId);
    }
    this.storage.markWindowClosed(windowId);
    if (emitClose) {
      this.emit('windowClosed', windowId);
    }
    this.emit('activityChanged', this.hasRunningTurns());
  }

  private getDefaultFallbackCwd(): string {
    if (this.resolvedRoots.length > 0) {
      return this.resolvedRoots[0].realPath;
    }
    return process.cwd();
  }

  private resolveTranscriptFilePath(acpSessionId: string): string | null {
    const logsDir = path.join(this.desktopBrainRoot, acpSessionId, '.system_generated', 'logs');
    const fullPath = path.join(logsDir, 'transcript_full.jsonl');
    if (fs.existsSync(fullPath)) return fullPath;
    const compactPath = path.join(logsDir, 'transcript.jsonl');
    if (fs.existsSync(compactPath)) return compactPath;
    return null;
  }

  private fastForwardTranscriptOffset(rt: ActiveWindowRuntime): void {
    const resolved = this.resolveTranscriptFilePath(rt.row.acpSessionId) ?? rt.transcriptPath;
    if (!resolved || !fs.existsSync(resolved)) return;
    try {
      const st = fs.statSync(resolved);
      rt.transcriptPath = resolved;
      rt.transcriptOffset = st.size;
      rt.transcriptPartial = '';
    } catch {}
  }

  /**
   * Synchronizes top-level Desktop Antigravity conversations via `session/list` (`--app-data-dir antigravity`)
   * and tails their local `transcript_full.jsonl` logs for instant history + live Laptop->Phone chat streaming.
   */
  public async syncDesktopSessionsNow(options?: { initial?: boolean }): Promise<void> {
    if (!this.config.syncDesktopWindows || this.syncingDesktop || this.shuttingDown) return;
    this.syncingDesktop = true;
    try {
      const entries = await this.fetchDesktopSessionList();
      if (this.shuttingDown || entries.length === 0) {
        this.tailAllDesktopTranscripts(!options?.initial);
        return;
      }

      const limit = Math.max(this.config.syncDesktopWindowsLimit ?? 200, 1);
      const sorted = [...entries]
        .filter((e): e is RawSessionListEntry & { sessionId: string } => typeof e.sessionId === 'string' && e.sessionId.length > 0)
        .sort((a, b) => parseIsoOrEpochMs(b.updatedAt) - parseIsoOrEpochMs(a.updatedAt))
        .slice(0, limit);

      const fallbackCwd = this.getDefaultFallbackCwd();

      for (const item of sorted) {
        const sessionId = item.sessionId;
        // Skip Swarm worker child sessions if any
        if (this.swarmWatcher.resolveWorkerNameByConversationId(sessionId) !== null) {
          continue;
        }
        // Skip if already open as a Bridge-created mobile window (`win_...`)
        const existingMappedId = this.acpSessionToWindowId.get(sessionId);
        if (existingMappedId && !existingMappedId.startsWith('desk_')) {
          continue;
        }

        const windowId = computeDesktopWindowId(sessionId);
        const remoteUpdatedAt = parseIsoOrEpochMs(item.updatedAt, Date.now());
        const safeTitle =
          this.redactor.redactString((item.title || 'Диалог на ноутбуке').trim()).slice(0, 64) ||
          'Диалог на ноутбуке';

        const activeRt = this.windows.get(windowId);
        if (activeRt) {
          let changed = false;
          if (safeTitle && safeTitle !== activeRt.row.title) {
            activeRt.row.title = safeTitle;
            changed = true;
          }
          if (remoteUpdatedAt > activeRt.row.updatedAt + 500) {
            activeRt.row.updatedAt = remoteUpdatedAt;
            changed = true;
          }
          if (changed) {
            this.storage.upsertWindow(activeRt.row);
            if (!options?.initial) {
              this.emit('windowUpdated', this.buildWindowSummary(activeRt));
            }
          }
          continue;
        }

        // Respect explicit user close on mobile unless new Desktop activity occurred after closing
        const priorStored = this.storage.getWindowIncludingClosed(windowId);
        if (priorStored && priorStored.closed && remoteUpdatedAt <= priorStored.updatedAt + 2_000) {
          continue;
        }

        const priorHealed = priorStored?.model
          ? this.normalizeModelAndEffort(priorStored.model)
          : null;
        const row: StoredWindowRow = {
          windowId,
          acpSessionId: sessionId,
          title: safeTitle,
          cwd: priorStored?.cwd || fallbackCwd,
          cwdDisplay: priorStored?.cwdDisplay ? stripLegacyLaptopPrefix(priorStored.cwdDisplay) : 'Desktop',
          policy:
            priorStored?.policy &&
            (priorStored.policy !== 'turbo' || this.config.allowRemoteTurbo)
              ? priorStored.policy
              : 'default',
          model: priorHealed?.model || 'gemini-4-neon',
          availableModels:
            priorStored && priorStored.availableModels.length > 0
              ? this.sanitizeAvailableModels(priorStored.availableModels)
              : DEFAULT_ACP_MODELS,
          thoughtLevel: priorStored?.thoughtLevel || priorHealed?.thoughtLevel || 'high',
          availableThoughtLevels:
            priorStored && priorStored.availableThoughtLevels.length > 0
              ? priorStored.availableThoughtLevels
              : DEFAULT_THOUGHT_LEVELS,
          unreadCount: 0,
          createdAt: priorStored?.createdAt || remoteUpdatedAt,
          updatedAt: remoteUpdatedAt,
          closed: false,
        };

        this.storage.upsertWindow(row);
        const rt = this.createWindowRuntime(
          row,
          'standard',
          null,
          true,
          !isGeneralUnmatchedCwdDisplay(row.cwdDisplay),
          'isolated_cli'
        );
        this.windows.set(windowId, rt);
        this.acpSessionToWindowId.set(sessionId, windowId);
        this.swarmWatcher.registerOwnedSession(sessionId);

        if (!options?.initial) {
          this.emit('windowUpdated', this.buildWindowSummary(rt));
        }
      }

      this.tailAllDesktopTranscripts(!options?.initial);
    } finally {
      this.syncingDesktop = false;
    }
  }

  private async fetchDesktopSessionList(): Promise<RawSessionListEntry[]> {
    // Reuse running standard worker when available; otherwise spawn standard worker cleanly
    const worker = await this.ensureWorker('standard', this.getDefaultFallbackCwd());
    const res = await worker.request<{ sessions?: RawSessionListEntry[] }>('session/list', {}, 15_000);
    return Array.isArray(res?.sessions) ? res.sessions : [];
  }

  public tailAllDesktopTranscripts(emitLiveEvents: boolean): void {
    if (this.shuttingDown) return;
    const focusedSet = new Set(this.focusedWindowIds);
    const ordered = [...this.windows.values()].sort((a, b) => b.row.updatedAt - a.row.updatedAt);
    let tailedIdleCount = 0;
    for (const rt of ordered) {
      if (!rt.isDesktopSynced) continue;
      // Skip disk transcript tailing while live StreamAgentStateUpdates is streaming for this window
      if (rt.lsStateStream) continue;
      const isPriority = rt.runState === 'running' || focusedSet.has(rt.row.windowId);
      if (!isPriority && tailedIdleCount >= MAX_EAGER_LS_STREAMS) continue;
      if (!isPriority) tailedIdleCount += 1;
      this.tailSingleDesktopTranscript(rt, emitLiveEvents);
    }
  }

  public tailSingleDesktopTranscript(rt: ActiveWindowRuntime, emitLiveEvents: boolean): void {
    const resolvedPath = this.resolveTranscriptFilePath(rt.row.acpSessionId);
    if (!resolvedPath || !fs.existsSync(resolvedPath)) return;

    // If transcript switched from compact transcript.jsonl to transcript_full.jsonl, reset offset safely
    if (rt.transcriptPath !== resolvedPath) {
      rt.transcriptPath = resolvedPath;
      rt.transcriptOffset = 0;
      rt.transcriptPartial = '';
    }

    // While a mobile-initiated ACP prompt is actively streaming (or just finished), fast-forward disk offset to prevent duplicates
    if (rt.runState === 'running' || Date.now() < rt.ignoreTranscriptUntilMs) {
      this.fastForwardTranscriptOffset(rt);
      return;
    }

    const { lines, nextOffset, nextPartial } = readIncrementalTranscriptLines(
      resolvedPath,
      rt.transcriptOffset,
      rt.transcriptPartial
    );
    rt.transcriptOffset = nextOffset;
    rt.transcriptPartial = nextPartial;

    if (lines.length === 0) return;

    let windowMetaChanged = false;
    rt.lsCreatedUnstarted = false;
    const newlyDiscoveredMessages: ChatMessageDto[] = [];

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx];
      // RT-V5-02: Never promote workspace-free / general chats to workspaceMatched from raw transcript text
      if (
        !rt.workspaceMatched &&
        !isGeneralUnmatchedCwdDisplay(rt.row.cwdDisplay) &&
        this.resolvedRoots.length > 0
      ) {
        const matchedRoot = matchWorkspaceRootFromLine(line, this.resolvedRoots);
        if (matchedRoot) {
          rt.row.cwd = matchedRoot.realPath;
          rt.row.cwdDisplay = this.redactor
            .redactString(matchedRoot.label)
            .slice(0, 120);
          rt.workspaceMatched = true;
          windowMetaChanged = true;
        }
      }

      // Fast pre-filter: skip large TOOL_RESULT / SYSTEM lines without JSON.parse overhead
      if (!line.includes('"USER_EXPLICIT"') && !line.includes('"PLANNER_RESPONSE"')) {
        continue;
      }

      let entry: Record<string, unknown>;
      try {
        entry = JSON.parse(line) as Record<string, unknown>;
      } catch {
        continue;
      }

      const stepIndex =
        typeof entry.step_index === 'number' && Number.isInteger(entry.step_index)
          ? entry.step_index
          : idx;
      const fallbackNow = Date.now();
      const createdAt = parseIsoOrEpochMs(
        entry.created_at ?? entry.createdAt ?? entry.timestamp,
        fallbackNow
      );
      const updatedAt = Math.max(
        createdAt,
        parseIsoOrEpochMs(
          entry.updated_at ?? entry.completed_at ?? entry.updatedAt ?? entry.completedAt,
          createdAt
        )
      );

      if (entry.source === 'USER_EXPLICIT' && entry.type === 'USER_INPUT') {
        rt.transcriptPendingThoughtFirstIdx = null;
        rt.transcriptPendingThoughtCreatedAt = 0;
        rt.transcriptPendingThoughtUpdatedAt = 0;
        rt.transcriptPendingThoughtSteps = [];

        const rawContent = typeof entry.content === 'string' ? entry.content : '';
        const cleanUserText = extractCleanUserTranscriptText(rawContent);
        const hasImage = Array.isArray(entry.media) && entry.media.length > 0;
        if (!cleanUserText && !hasImage) continue;

        const msgId = `msg_${rt.row.windowId}_u_${stepIndex}`;
        const alreadyStored = this.storage.hasMessage(msgId);
        const msg: ChatMessageDto = {
          messageId: msgId,
          role: 'user',
          text: this.redactor.redactString(cleanUserText || '[Скриншот]').slice(0, 32_000),
          isStreaming: false,
          hasImage,
          createdAt,
          updatedAt,
        };
        this.storage.saveMessage(rt.row.windowId, msg);
        if (!alreadyStored) {
          newlyDiscoveredMessages.push(msg);
          const boundedActivityTs = Math.min(updatedAt, fallbackNow);
          rt.lastActivityAt = Math.max(rt.lastActivityAt, boundedActivityTs);
          if (boundedActivityTs > rt.row.updatedAt) {
            rt.row.updatedAt = boundedActivityTs;
            windowMetaChanged = true;
          }
        }
        continue;
      }

      if (entry.source === 'MODEL' && entry.type === 'PLANNER_RESPONSE') {
        if (typeof entry.model === 'string' && entry.model.trim()) {
          const parsedModel = this.normalizeModelAndEffort(entry.model.trim(), rt.row.model);
          if (parsedModel.model && parsedModel.model !== rt.row.model) {
            rt.row.model = parsedModel.model;
            windowMetaChanged = true;
          }
          if (parsedModel.thoughtLevel && parsedModel.thoughtLevel !== rt.row.thoughtLevel) {
            rt.row.thoughtLevel = parsedModel.thoughtLevel;
            windowMetaChanged = true;
          }
        }

        const focusHint = extractFocusHintFromToolCalls(entry.tool_calls, this.redactor);
        const rawThinking = typeof entry.thinking === 'string' ? entry.thinking.trim() : '';
        if (rawThinking) {
          // RT-P1-05: Always redact full rawThinking BEFORE slicing so PEM/secrets straddling 6,000 chars never leak
          const safeThinking = this.redactor.redactString(rawThinking).slice(0, 6_000);
          const bullet = extractThoughtStepBullet(safeThinking, focusHint);
          if (rt.transcriptPendingThoughtFirstIdx === null) {
            rt.transcriptPendingThoughtFirstIdx = stepIndex;
            rt.transcriptPendingThoughtCreatedAt = Math.max(1, createdAt - 1);
            rt.transcriptPendingThoughtUpdatedAt = updatedAt;
          } else {
            rt.transcriptPendingThoughtUpdatedAt = Math.max(
              rt.transcriptPendingThoughtUpdatedAt,
              updatedAt
            );
          }
          rt.transcriptPendingThoughtSteps.push({ bullet, rawText: safeThinking });
        }

        const rawAgentText = typeof entry.content === 'string' ? entry.content.trim() : '';
        if (!rawAgentText) continue;

        if (
          rt.transcriptPendingThoughtFirstIdx !== null &&
          rt.transcriptPendingThoughtSteps.length > 0
        ) {
          const thId = `msg_${rt.row.windowId}_thg_${rt.transcriptPendingThoughtFirstIdx}`;
          const thStored = this.storage.hasMessage(thId);
          const thStart = Math.max(1, Math.min(rt.transcriptPendingThoughtCreatedAt, createdAt - 1));
          const thEnd = Math.max(thStart, rt.transcriptPendingThoughtUpdatedAt || thStart);
          const thMsg = buildCoalescedThoughtMessage(
            thId,
            rt.transcriptPendingThoughtSteps,
            thStart,
            false,
            this.redactor,
            thEnd
          );
          this.storage.saveMessage(rt.row.windowId, thMsg);
          if (!thStored) {
            newlyDiscoveredMessages.push(thMsg);
          }
          rt.transcriptPendingThoughtFirstIdx = null;
          rt.transcriptPendingThoughtCreatedAt = 0;
          rt.transcriptPendingThoughtUpdatedAt = 0;
          rt.transcriptPendingThoughtSteps = [];
        }

        const agId = `msg_${rt.row.windowId}_a_${stepIndex}`;
        const agStored = this.storage.hasMessage(agId);
        const agMsg: ChatMessageDto = {
          messageId: agId,
          role: 'agent',
          text: this.sanitizeAssistantText(rawAgentText, 48_000),
          isStreaming: false,
          createdAt,
          updatedAt,
        };
        this.storage.saveMessage(rt.row.windowId, agMsg);
        if (!agStored) {
          newlyDiscoveredMessages.push(agMsg);
          const boundedActivityTs = Math.min(updatedAt, fallbackNow);
          rt.lastActivityAt = Math.max(rt.lastActivityAt, boundedActivityTs);
          if (boundedActivityTs > rt.row.updatedAt) {
            rt.row.updatedAt = boundedActivityTs;
            windowMetaChanged = true;
          }
        }
      }
    }

    if (windowMetaChanged) {
      this.storage.upsertWindow(rt.row);
      if (emitLiveEvents) {
        this.emit('windowUpdated', this.buildWindowSummary(rt));
      }
    }

    if (emitLiveEvents && newlyDiscoveredMessages.length > 0) {
      // Cap live burst to most recent 60 messages if an existing long chat was newly discovered mid-session
      for (const msg of newlyDiscoveredMessages.slice(-60)) {
        this.emit('chatMessage', rt.row.windowId, msg);
      }
    }
  }

  private async stopUnusedWorkerPools(): Promise<void> {
    for (const [pool, worker] of [...this.workers.entries()]) {
      const hasAnyWindow = [...this.windows.values()].some((w) => w.pool === pool);
      if (!hasAnyWindow) {
        this.workers.delete(pool);
        await worker.stop();
      }
    }
  }

  private async evictIdleWorkers(): Promise<void> {
    const now = Date.now();
    for (const [pool, worker] of [...this.workers.entries()]) {
      const poolWindows = [...this.windows.values()].filter((w) => w.pool === pool);
      if (poolWindows.length === 0) {
        this.workers.delete(pool);
        await worker.stop();
        continue;
      }
      const anyRunning = poolWindows.some((w) => w.runState === 'running');
      const mostRecent = Math.max(...poolWindows.map((w) => w.lastActivityAt));
      if (!anyRunning && now - mostRecent > this.config.workerIdleEvictMs) {
        this.workers.delete(pool);
        await worker.stop();
      }
    }
  }

  async shutdown(): Promise<void> {
    this.shuttingDown = true;
    if (this.lsRetryTimer) {
      clearTimeout(this.lsRetryTimer);
      this.lsRetryTimer = null;
    }
    this.lsQuietRetryAttempt = 0;
    if (this.idleSweepTimer) {
      clearInterval(this.idleSweepTimer);
      this.idleSweepTimer = null;
    }
    if (this.desktopListTimer) {
      clearInterval(this.desktopListTimer);
      this.desktopListTimer = null;
    }
    if (this.desktopTailTimer) {
      clearInterval(this.desktopTailTimer);
      this.desktopTailTimer = null;
    }
    if (this.lsSummaryStream) {
      this.lsSummaryStream.close();
      this.lsSummaryStream = null;
    }

    for (const rt of this.windows.values()) {
      rt.cancelGeneration += 1;
      rt.pendingFollowUps.length = 0;
      if (rt.lsReattachTimer) {
        clearTimeout(rt.lsReattachTimer);
        rt.lsReattachTimer = null;
      }
      if (rt.lsStateStream) {
        rt.lsStateStream.close();
        rt.lsStateStream = null;
        rt.lsSubscribedCascadeId = null;
      }
    }

    // Deny all outstanding permissions cleanly
    for (const [permId] of [...this.pendingPermissions.entries()]) {
      await this.respondPermission(permId, 'deny', 'shutdown');
    }
    this.pendingLsInteractionKeys.clear();
    this.desktopLs?.closeAllStreams();
    this.desktopLs?.markDisconnected();

    // Best-effort session/close on Bridge-created attached windows (never close Desktop user sessions!)
    const closePromises: Promise<unknown>[] = [];
    for (const rt of this.windows.values()) {
      if (rt.isDesktopSynced || !rt.attachedWorker) continue;
      const worker = this.workers.get(rt.pool);
      if (worker && worker.isAlive()) {
        closePromises.push(
          worker.request('session/close', { sessionId: rt.row.acpSessionId }, 2_000).catch(() => {})
        );
      }
    }
    await Promise.allSettled(closePromises);

    const stopPromises: Promise<void>[] = [];
    for (const [pool, worker] of [...this.workers.entries()]) {
      this.workers.delete(pool);
      stopPromises.push(worker.stop());
    }
    await Promise.allSettled(stopPromises);
  }

  // =========================================================================
  // Inbound ACP Notifications & Permission Requests
  // =========================================================================

  private handleAcpNotification(msg: JsonRpcNotificationMsg): void {
    if (msg.method !== 'session/update' || !msg.params) return;
    const sessionId = typeof msg.params.sessionId === 'string' ? msg.params.sessionId : null;
    if (!sessionId) return;

    const windowId = this.acpSessionToWindowId.get(sessionId);
    if (!windowId) return; // Ignore sessions not owned by Bridge (RT-P0-2)
    const rt = this.windows.get(windowId);
    if (!rt) return;

    const u = (msg.params.update ?? msg.params) as Record<string, unknown>;
    const kind = String(u.sessionUpdate || u.type || '');

    if (kind === 'agent_message_chunk') {
      const rawText = extractContentText(u.content);
      if (!rawText) return;
      const now = Date.now();
      if (!rt.activeAgentMsgId) {
        rt.activeAgentMsgId = `msg_${crypto.randomBytes(6).toString('hex')}`;
        rt.activeAgentText = '';
        rt.emittedAgentText = '';
        rt.activeAgentCreatedAt = now;
      }
      rt.activeAgentUpdatedAt = now;
      rt.lastActivityAt = Math.max(rt.lastActivityAt, now);
      rt.row.updatedAt = Math.max(rt.row.updatedAt, now);
      // RT-CODE-4: Redact across the full assembled stream to catch secrets split across chunk boundaries
      rt.activeAgentText += rawText;
      const fullyRedacted = this.sanitizeAssistantText(rt.activeAgentText);
      rt.turnChunksReceived += 1;
      if (fullyRedacted.startsWith(rt.emittedAgentText)) {
        const delta = fullyRedacted.slice(rt.emittedAgentText.length);
        rt.emittedAgentText = fullyRedacted;
        if (delta) {
          this.emit('chatDelta', windowId, rt.activeAgentMsgId, 'agent', delta);
        }
      } else {
        rt.emittedAgentText = fullyRedacted;
        this.emit('chatMessage', windowId, {
          messageId: rt.activeAgentMsgId,
          role: 'agent',
          text: fullyRedacted,
          isStreaming: true,
          createdAt: rt.activeAgentCreatedAt || now,
          updatedAt: rt.activeAgentUpdatedAt,
        });
      }
      return;
    }

    if (kind === 'agent_thought_chunk') {
      const rawText = extractContentText(u.content);
      if (!rawText) return;
      const now = Date.now();
      if (!rt.activeThoughtMsgId) {
        rt.activeThoughtMsgId = `th_${crypto.randomBytes(6).toString('hex')}`;
        rt.activeThoughtText = '';
        rt.emittedThoughtText = '';
        rt.activeThoughtCreatedAt = now;
        rt.acpThoughtBullets = [];
        rt.acpThoughtStepCount = 1;
        rt.acpThoughtCurrentSegment = '';
      } else if (rt.acpThoughtCurrentSegment.length === 0 && rt.activeThoughtText.length > 0) {
        rt.activeThoughtText += '\n\n';
        rt.acpThoughtStepCount += 1;
      }
      rt.activeThoughtUpdatedAt = now;
      rt.lastActivityAt = Math.max(rt.lastActivityAt, now);
      rt.row.updatedAt = Math.max(rt.row.updatedAt, now);
      rt.activeThoughtText += rawText;
      rt.acpThoughtCurrentSegment += rawText;
      const fullyRedacted = this.redactor.redactString(rt.activeThoughtText);
      rt.turnChunksReceived += 1;
      if (fullyRedacted.startsWith(rt.emittedThoughtText)) {
        const delta = fullyRedacted.slice(rt.emittedThoughtText.length);
        rt.emittedThoughtText = fullyRedacted;
        if (delta) {
          this.emit('chatDelta', windowId, rt.activeThoughtMsgId, 'thought', delta);
        }
      } else {
        rt.emittedThoughtText = fullyRedacted;
        this.emit('chatMessage', windowId, {
          messageId: rt.activeThoughtMsgId,
          role: 'thought',
          text: fullyRedacted,
          isStreaming: true,
          createdAt: rt.activeThoughtCreatedAt || now,
          updatedAt: rt.activeThoughtUpdatedAt,
        });
      }
      return;
    }

    if (kind === 'tool_call' || kind === 'tool_call_update') {
      const now = Date.now();
      rt.lastActivityAt = Math.max(rt.lastActivityAt, now);
      rt.row.updatedAt = Math.max(rt.row.updatedAt, now);
      // Seal current ACP thought segment into a bullet so subsequent thought bursts increment step count cleanly
      const rawToolNameLower = String(u.name || '').trim().toLowerCase();
      const rawToolInput = (u.rawInput ?? u.args ?? {}) as Record<string, unknown>;
      const toolFocusHint =
        rawToolNameLower === 'update_focus' && typeof rawToolInput.focus === 'string'
          ? this.redactor.redactString(rawToolInput.focus).trim()
          : rawToolNameLower === 'run_command' && typeof rawToolInput.toolSummary === 'string'
            ? this.redactor.redactString(rawToolInput.toolSummary).trim()
            : null;
      if (rt.acpThoughtCurrentSegment.trim().length > 0 || toolFocusHint) {
        const bullet = extractThoughtStepBullet(
          this.redactor.redactString(rt.acpThoughtCurrentSegment),
          toolFocusHint
        );
        if (
          bullet &&
          rt.acpThoughtBullets[rt.acpThoughtBullets.length - 1] !== bullet &&
          rt.acpThoughtBullets.length < MAX_THOUGHT_BULLETS
        ) {
          rt.acpThoughtBullets.push(bullet);
        }
        rt.acpThoughtCurrentSegment = '';
        if (rt.activeThoughtMsgId) {
          rt.activeThoughtUpdatedAt = now;
        }
      }

      // Flush current text segment so tool cards interleave chronologically (re-redacted across chunks, RT-CODE-4)
      if (rt.activeAgentMsgId && rt.activeAgentText.length > 0) {
        const safeAgent = this.sanitizeAssistantText(rt.activeAgentText);
        const agCreatedAt = rt.activeAgentCreatedAt || now;
        const flushedMsg: ChatMessageDto = {
          messageId: rt.activeAgentMsgId,
          role: 'agent',
          text: safeAgent,
          isStreaming: false,
          createdAt: agCreatedAt,
          updatedAt: Math.max(agCreatedAt, now),
        };
        this.storage.saveMessage(windowId, flushedMsg);
        if (safeAgent !== rt.emittedAgentText) {
          this.emit('chatMessage', windowId, flushedMsg);
        }
        rt.activeAgentMsgId = null;
        rt.activeAgentText = '';
        rt.emittedAgentText = '';
        rt.activeAgentCreatedAt = 0;
        rt.activeAgentUpdatedAt = 0;
      }

      const rawCallId = String(u.toolCallId || crypto.randomBytes(6).toString('hex'));
      // Hash rawCallId so worker UUIDs in `<uuid>:call_...` never leak over wire (P11)
      const safeMsgId = `tool_${crypto.createHash('sha256').update(rawCallId).digest('hex').slice(0, 14)}`;
      const toolName = this.redactor.redactString(String(u.name || 'tool')).slice(0, 48);
      const toolStatus = String(u.status || 'in_progress').slice(0, 24);
      const commandOrPath = this.extractSanitizedCommandOrPath(u);
      const diff = this.extractSanitizedDiff(u);
      const toolCreatedAt = rt.acpToolCreatedAt.get(safeMsgId) ?? now;
      rt.acpToolCreatedAt.set(safeMsgId, toolCreatedAt);

      const toolMsg: ChatMessageDto = {
        messageId: safeMsgId,
        role: 'tool',
        text: commandOrPath,
        isStreaming: toolStatus === 'in_progress' || toolStatus === 'pending',
        toolName,
        toolStatus,
        diff,
        createdAt: toolCreatedAt,
        updatedAt: Math.max(toolCreatedAt, now),
      };
      this.storage.saveMessage(windowId, toolMsg);
      this.emit('chatMessage', windowId, toolMsg);
      return;
    }

    if (kind === 'session_info_update') {
      const rawTitle = typeof u.title === 'string' ? u.title.trim() : '';
      if (rawTitle) {
        const safeTitle = this.redactor.redactString(rawTitle).slice(0, 64);
        if (safeTitle && safeTitle !== rt.row.title) {
          rt.row.title = safeTitle;
          rt.row.updatedAt = Date.now();
          this.storage.upsertWindow(rt.row);
          this.emit('windowUpdated', this.buildWindowSummary(rt));
        }
      }
      return;
    }

    if (kind === 'config_option_update' && Array.isArray(u.configOptions)) {
      const parsed = parseAcpConfigOptions(
        { configOptions: u.configOptions as RawConfigOption[] },
        {
          model: rt.row.model,
          availableModels: rt.row.availableModels,
          thoughtLevel: rt.row.thoughtLevel,
          availableThoughtLevels: rt.row.availableThoughtLevels,
        }
      );
      rt.row.model = parsed.model;
      rt.row.availableModels = parsed.availableModels;
      rt.row.thoughtLevel = parsed.thoughtLevel;
      rt.row.availableThoughtLevels = parsed.availableThoughtLevels;
      rt.row.updatedAt = Date.now();
      this.storage.upsertWindow(rt.row);
      this.emit('windowUpdated', this.buildWindowSummary(rt));
      return;
    }

    if (kind === 'available_commands_update') {
      // V-P0-1 / P10: value-level redact and deduplicate; do NOT forward raw unredacted descriptions to mobile
      const redactedCommands = this.redactor.redactValue(u.availableCommands ?? []);
      const sig = JSON.stringify(redactedCommands);
      if (sig !== rt.lastCommandsSig) {
        rt.lastCommandsSig = sig;
      }
    }
  }

  private async handleAcpRequest(
    _pool: WorkerPoolKind,
    req: JsonRpcRequestMsg
  ): Promise<unknown> {
    if (req.method !== 'session/request_permission') {
      throw new Error(`Unsupported client request: ${req.method}`);
    }

    const params = req.params ?? {};
    const acpSessionId = typeof params.sessionId === 'string' ? params.sessionId : '';
    const windowId = this.acpSessionToWindowId.get(acpSessionId);
    const rt = windowId ? this.windows.get(windowId) : undefined;

    const rawOptions = Array.isArray(params.options)
      ? (params.options as Array<Record<string, unknown>>).map((o) => ({
          optionId: String(o.optionId || o.id || 'deny'),
          name: this.redactor.redactString(String(o.name || o.optionId || 'Option')).slice(0, 32),
          kind: String(o.kind || ''),
        }))
      : [
          { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
          { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
        ];

    if (!rt || !windowId) {
      const deny = rawOptions.find((o) => o.kind.startsWith('reject')) ?? rawOptions[rawOptions.length - 1];
      return { outcome: { outcome: 'selected', optionId: deny?.optionId ?? 'deny' } };
    }

    const toolCall = (params.toolCall ?? {}) as Record<string, unknown>;
    const rawToolCallId = String(toolCall.toolCallId || '');

    // P11 / RT-P0-4: Detect worker-prefixed `<worker-uuid>:call_...` and resolve to safe workerName
    let workerName: string | null = null;
    const workerMatch = rawToolCallId.match(WORKER_UUID_PREFIX_REGEX);
    if (workerMatch) {
      const workerUuid = workerMatch[1];
      workerName = this.swarmWatcher.resolveWorkerNameByConversationId(workerUuid);
      if (!workerName) {
        this.swarmWatcher.scanNow();
        workerName = this.swarmWatcher.resolveWorkerNameByConversationId(workerUuid) || 'swarm-worker';
      }
    }

    const permId = `perm_${crypto.randomBytes(8).toString('hex')}`;
    const toolName = this.redactor.redactString(String(toolCall.name || 'tool')).slice(0, 48);
    const kind = String(toolCall.kind || 'other').slice(0, 24);
    const title = this.redactor.redactString(String(toolCall.title || toolName)).slice(0, 160);
    const commandOrPath = this.extractSanitizedCommandOrPath(toolCall);
    const diff = this.extractSanitizedDiff(toolCall);

    const permNow = Date.now();
    const dto: PermissionRequestDto = {
      permId,
      windowId,
      workerName,
      toolName,
      kind,
      title,
      commandOrPath,
      diff,
      cwdDisplay: rt.row.cwdDisplay,
      options: rawOptions,
      createdAt: permNow,
    };

    rt.lastActivityAt = Math.max(rt.lastActivityAt, permNow);
    rt.row.updatedAt = Math.max(rt.row.updatedAt, permNow);

    this.storage.appendAudit(
      'perm.requested',
      workerName ? `worker:${workerName}` : 'agent',
      `permId=${permId} windowId=${windowId} tool=${toolName} kind=${kind}`
    );

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (!this.pendingPermissions.has(permId)) return;
        this.pendingPermissions.delete(permId);
        const deny = rawOptions.find((o) => o.kind.startsWith('reject')) ?? rawOptions[rawOptions.length - 1];
        const denyId = deny?.optionId ?? 'deny';
        this.storage.appendAudit('perm.timeout_denied', 'system', `permId=${permId}`);
        resolve({ outcome: { outcome: 'selected', optionId: denyId } });
        this.emit('permResolved', permId, denyId);
      }, PERMISSION_TIMEOUT_MS);
      timer.unref();

      this.pendingPermissions.set(permId, {
        source: 'acp',
        dto,
        acpSessionId,
        rawOptions,
        resolve,
        timer,
      });

      this.emit('permRequest', dto);
    });
  }

  private extractSanitizedCommandOrPath(toolCall: Record<string, unknown>): string {
    const rawInput = (toolCall.rawInput ?? toolCall.args ?? {}) as Record<string, unknown>;
    const locations = Array.isArray(toolCall.locations)
      ? (toolCall.locations as Array<{ path?: unknown }>)
      : [];

    const candidates: unknown[] = [
      rawInput.CommandLine,
      rawInput.command,
      rawInput.Path,
      rawInput.path,
      locations[0]?.path,
      toolCall.title,
      toolCall.name,
    ];

    for (const c of candidates) {
      if (typeof c === 'string' && c.trim()) {
        return this.redactor.redactString(normalizeWindowsToolPath(c)).slice(0, 1200);
      }
    }
    return '';
  }

  private extractSanitizedDiff(toolCall: Record<string, unknown>): DiffDto | null {
    const content = toolCall.content;
    if (!Array.isArray(content)) return null;
    for (const block of content) {
      if (block && typeof block === 'object' && (block as { type?: unknown }).type === 'diff') {
        const d = block as { path?: unknown; oldText?: unknown; newText?: unknown };
        return {
          path: this.redactor.redactString(normalizeWindowsToolPath(String(d.path ?? ''))).slice(0, 260),
          oldText: this.redactor.redactString(String(d.oldText ?? '')).slice(0, 8000),
          newText: this.redactor.redactString(String(d.newText ?? '')).slice(0, 8000),
        };
      }
    }
    return null;
  }
}

export function mapPolicyToAcpMode(policy: PolicyPreset): 'default' | 'accept-edits' | 'auto' {
  switch (policy) {
    case 'review':
      return 'default';
    case 'default':
      return 'accept-edits';
    case 'auto':
      return 'auto';
    case 'turbo':
      return 'auto';
  }
}

function extractContentText(content: unknown): string {
  if (typeof content === 'string') return content;
  if (content && typeof content === 'object') {
    const c = content as { text?: unknown };
    if (typeof c.text === 'string') return c.text;
  }
  return '';
}

function flattenOptions(raw?: RawConfigOption['options']): NamedOptionDto[] {
  if (!Array.isArray(raw)) return [];
  const out: NamedOptionDto[] = [];
  for (const item of raw) {
    if (Array.isArray(item.options)) {
      for (const sub of item.options) {
        const id = String(sub.value ?? sub.id ?? '');
        if (!id) continue;
        out.push({ id, name: String(sub.name || id) });
      }
    } else {
      const id = String(item.value ?? item.id ?? '');
      if (!id) continue;
      out.push({ id, name: String(item.name || id) });
    }
  }
  return out;
}

export function parseAcpConfigOptions(
  res: RawSessionResult | undefined,
  fallback?: {
    model: string;
    availableModels: NamedOptionDto[];
    thoughtLevel: string;
    availableThoughtLevels: NamedOptionDto[];
  }
): {
  model: string;
  availableModels: NamedOptionDto[];
  thoughtLevel: string;
  availableThoughtLevels: NamedOptionDto[];
} {
  let model = fallback?.model ?? 'gemini-4-neon';
  let availableModels = fallback?.availableModels ?? [];
  let thoughtLevel = fallback?.thoughtLevel ?? 'high';
  let availableThoughtLevels = fallback?.availableThoughtLevels ?? [];

  const opts = Array.isArray(res?.configOptions) ? res!.configOptions! : [];
  const modelOpt = opts.find((o) => o.category === 'model' || o.id === 'model');
  if (modelOpt) {
    if (typeof modelOpt.currentValue === 'string' && modelOpt.currentValue) {
      model = modelOpt.currentValue;
    }
    const flat = flattenOptions(modelOpt.options);
    if (flat.length > 0) availableModels = flat;
  } else if (res?.models) {
    if (res.models.currentModelId) model = res.models.currentModelId;
    if (Array.isArray(res.models.availableModels) && res.models.availableModels.length > 0) {
      availableModels = res.models.availableModels
        .filter((m) => m.modelId || m.id)
        .map((m) => ({
          id: String(m.modelId ?? m.id),
          name: String(m.name || m.modelId || m.id),
        }));
    }
  }

  const thoughtOpt = opts.find(
    (o) => o.category === 'thought_level' || o.id === 'thought_level'
  );
  if (thoughtOpt) {
    if (typeof thoughtOpt.currentValue === 'string' && thoughtOpt.currentValue) {
      thoughtLevel = thoughtOpt.currentValue;
    }
    const flat = flattenOptions(thoughtOpt.options);
    if (flat.length > 0) availableThoughtLevels = flat;
  }

  return { model, availableModels, thoughtLevel, availableThoughtLevels };
}

export function computeDesktopWindowId(acpSessionId: string): string {
  const hash = crypto
    .createHash('sha256')
    .update(acpSessionId.trim().toLowerCase(), 'utf8')
    .digest('hex')
    .slice(0, 12);
  return `desk_${hash}`;
}

export function computeProjectKey(projectId: string): string {
  const hash = crypto
    .createHash('sha256')
    .update(projectId.trim().toLowerCase(), 'utf8')
    .digest('hex')
    .slice(0, 12);
  return `proj_${hash}`;
}

const PROJECT_HOME_DENIED_SEGMENTS = new Set([
  '.ssh',
  '.gnupg',
  '.aws',
  '.kube',
  '.gemini',
  '.claude',
  'appdata',
  'secret',
  'secrets',
  'keystore',
  'keychain',
  'credentials',
]);

export function resolveSafeProjectFolderFromUris(
  folderUris: string[],
  userProfile: string,
  bridgeDataDir?: string,
  extraDeniedSegments?: string[]
): string | null {
  if (!Array.isArray(folderUris) || folderUris.length === 0) return null;
  const normHome = path.resolve(userProfile).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
  const normDataDir = bridgeDataDir
    ? path.resolve(expandLocalEnvVars(bridgeDataDir)).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()
    : '';
  const denied = new Set(PROJECT_HOME_DENIED_SEGMENTS);
  for (const seg of extraDeniedSegments ?? []) {
    const clean = seg.trim().toLowerCase();
    if (clean) denied.add(clean);
  }

  for (const rawUri of folderUris) {
    const localCandidate = rawUri.toLowerCase().startsWith('file://')
      ? parseFileUriToLocalPath(rawUri)
      : null;
    if (!localCandidate) continue;
    try {
      const lstat = fs.lstatSync(localCandidate);
      if (lstat.isSymbolicLink() || !lstat.isDirectory()) continue;
      const realDir = fs.realpathSync.native(localCandidate);
      const normDir = realDir.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
      if (!normDir || /^[a-z]:$/i.test(normDir) || normDir === '/') continue;
      if (normDir === normHome) continue;
      if (
        /^[a-z]:\/(?:windows|program files|program files \(x86\)|programdata)(?:\/|$)/i.test(
          normDir
        )
      ) {
        continue;
      }
      if (normDataDir && (normDir === normDataDir || normDir.startsWith(`${normDataDir}/`))) {
        continue;
      }
      const relToCheck = normDir.startsWith(`${normHome}/`)
        ? normDir.slice(normHome.length + 1)
        : normDir.replace(/^[a-z]:\//i, '');
      if (relToCheck && hasSensitivePathSegment(relToCheck, denied)) {
        continue;
      }
      return realDir;
    } catch {
      continue;
    }
  }
  return null;
}

export function extractCleanUserTranscriptText(rawContent: string): string {
  if (!rawContent) return '';
  const stripped = rawContent
    .replace(/<CONTEXT_SUMMARY>[\s\S]*?<\/CONTEXT_SUMMARY>/gi, '')
    .replace(/<SYSTEM_MESSAGE>[\s\S]*?<\/SYSTEM_MESSAGE>/gi, '')
    .replace(/<ADDITIONAL_METADATA>[\s\S]*?<\/ADDITIONAL_METADATA>/gi, '')
    .replace(/<USER_SETTINGS_CHANGE>[\s\S]*?<\/USER_SETTINGS_CHANGE>/gi, '')
    .trim();
  if (!stripped) return '';

  const matches = [...stripped.matchAll(/<USER_REQUEST>\s*([\s\S]*?)\s*<\/USER_REQUEST>/gi)];
  if (matches.length > 0) {
    return matches[matches.length - 1][1].trim();
  }
  return stripped;
}

export function splitTranscriptModelId(rawModel: string): {
  model: string;
  thoughtLevel: string | null;
} {
  const trimmed = rawModel.trim();
  const m = trimmed.match(/^(.+?)-(low|medium|high|xhigh)$/i);
  if (m) {
    return {
      model: m[1],
      thoughtLevel: m[2].toLowerCase(),
    };
  }
  return { model: trimmed, thoughtLevel: null };
}

function parseIsoOrEpochMs(val: unknown, fallback = 0): number {
  return parseTimestampMs(val, fallback);
}

function resolveConfiguredWorkspaceRoots(
  roots: BridgeConfig['workspaceRoots']
): ResolvedWorkspaceRootEntry[] {
  const out: ResolvedWorkspaceRootEntry[] = [];
  for (const r of roots ?? []) {
    try {
      const expanded = expandLocalEnvVars(r.path);
      if (!fs.existsSync(expanded)) continue;
      const realPath = fs.realpathSync.native(expanded);
      if (!fs.statSync(realPath).isDirectory()) continue;
      out.push({
        id: r.id,
        label: r.label,
        realPath,
        lowerPath: realPath.toLowerCase(),
        slashPath: realPath.replace(/\\/g, '/').toLowerCase(),
      });
    } catch {
      // Ignore unavailable workspace root
    }
  }
  return out;
}

function matchWorkspaceRootFromLine(
  line: string,
  roots: ResolvedWorkspaceRootEntry[]
): ResolvedWorkspaceRootEntry | null {
  const lower = line.toLowerCase().replace(/\\\\/g, '\\');
  for (const r of roots) {
    if (lower.includes(r.lowerPath) || lower.includes(r.slashPath)) {
      return r;
    }
  }
  return null;
}

function matchWorkspaceRootFromUris(
  uris: string[],
  roots: ResolvedWorkspaceRootEntry[]
): { root: ResolvedWorkspaceRootEntry; exactDir: string; displayLabel: string } | null {
  if (!Array.isArray(uris) || uris.length === 0 || roots.length === 0) return null;
  for (const rawUri of uris) {
    let candidate = rawUri;
    if (candidate.startsWith('file:///')) {
      try {
        candidate = decodeURIComponent(candidate.slice('file:///'.length));
      } catch {
        candidate = candidate.slice('file:///'.length);
      }
    }
    const normCandidate = normalizeWindowsToolPath(candidate);
    let realCandidate: string;
    try {
      if (!fs.existsSync(normCandidate)) continue;
      realCandidate = fs.realpathSync.native(normCandidate);
      if (!fs.statSync(realCandidate).isDirectory()) continue;
    } catch {
      continue;
    }
    const lowerFwd = realCandidate.replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();
    for (const r of roots) {
      if (lowerFwd === r.slashPath || lowerFwd.startsWith(`${r.slashPath}/`)) {
        // RT-P2-02: Narrow cwd to the actual matched subdirectory instead of widening to parent root!
        const rel = path.relative(r.realPath, realCandidate);
        const displayLabel = rel ? `${r.label}/${rel.replace(/\\/g, '/')}` : r.label;
        return { root: r, exactDir: realCandidate, displayLabel };
      }
    }
  }
  return null;
}

function readIncrementalTranscriptLines(
  filePath: string,
  prevOffset: number,
  prevPartial: string
): { lines: string[]; nextOffset: number; nextPartial: string } {
  let st: fs.Stats;
  try {
    st = fs.statSync(filePath);
  } catch {
    return { lines: [], nextOffset: prevOffset, nextPartial: prevPartial };
  }

  let offset = prevOffset;
  let partial = prevPartial;
  if (st.size < offset) {
    offset = 0;
    partial = '';
  }
  if (st.size === offset) {
    return { lines: [], nextOffset: offset, nextPartial: partial };
  }

  const lines: string[] = [];
  const fd = fs.openSync(filePath, 'r');
  try {
    const chunkBuf = Buffer.allocUnsafe(256 * 1024);
    while (offset < st.size) {
      const toRead = Math.min(chunkBuf.length, st.size - offset);
      const bytesRead = fs.readSync(fd, chunkBuf, 0, toRead, offset);
      if (bytesRead <= 0) break;
      offset += bytesRead;

      const combined = partial + chunkBuf.subarray(0, bytesRead).toString('utf8');
      const parts = combined.split('\n');
      const trailing = parts.pop() ?? '';
      partial =
        Buffer.byteLength(trailing, 'utf8') > MAX_TRANSCRIPT_LINE_BYTES ? '' : trailing;

      for (const rawLine of parts) {
        const trimmed = rawLine.trim();
        if (!trimmed) continue;
        if (Buffer.byteLength(trimmed, 'utf8') > MAX_TRANSCRIPT_LINE_BYTES) continue;
        lines.push(trimmed);
      }
    }
  } finally {
    fs.closeSync(fd);
  }

  return { lines, nextOffset: offset, nextPartial: partial };
}
