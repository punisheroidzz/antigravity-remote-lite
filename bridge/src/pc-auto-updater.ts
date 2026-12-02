import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { BRIDGE_VERSION } from './config.js';
import { renameWithRetrySync } from './e2ee.js';
import { isAutomatedTestEnvironment } from './security.js';
import {
  applyPcBridgeZipFileUpdate,
  compareSemver,
  computeFileSha256,
  detectStandalonePcInstall,
  downloadVerifiedReleaseAssetToFile,
  getLoopbackTestReleaseConfig,
  isSymlinkOrReparsePointSync,
  MAX_RELEASE_ZIP_BYTES,
  type ApplyPcBridgeZipUpdateOptions,
  type ParsedGitHubReleaseInfo,
  type ReleaseAssetInfo,
  type StandaloneIneligibleReason,
  type StandaloneInstallCheckResult,
} from './github-release-updater.js';

export const PC_UPDATE_CACHE_SUBDIR = 'cache-pc-update';
export const PENDING_PC_UPDATE_FILENAME = 'pending-update.json';
export const BRIDGE_STARTUP_PID_FILENAME = 'bridge.pid';

export const DEFAULT_PC_UPDATE_STARTUP_DELAY_MS = 3 * 60 * 1000; // 3 min settle after daemon boot
export const DEFAULT_PC_UPDATE_POLL_INTERVAL_MS = 6 * 60 * 60 * 1000; // 6 hours background check
export const DEFAULT_UPDATE_INFO_GRACE_MS = 45_000; // Phone is older & likely about to fetch /update-apk
export const DEFAULT_CLIENT_ALREADY_UPDATED_GRACE_MS = 5_000; // Phone already updated on cellular
export const DEFAULT_AFTER_APK_STREAM_DELAY_MS = 2_000; // Flush delay after /api/app/update-apk ends
export const DEFAULT_IDLE_BACKGROUND_SETTLE_MS = 15_000; // Quiet window before silent background restart
export const DEFAULT_BUSY_RETRY_MS = 30_000; // Retry interval while turns/swarms/APK streams active
export const DEFAULT_CLIENT_VERSION_CHECK_COOLDOWN_MS = 15 * 60 * 1000; // Rate-limit client-version triggers
export const DEFAULT_RESTART_GUARD_DELAY_MS = 7_000; // Exceeds run-bridge-daemon.ps1 5s sleep loop

const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
const SEMVER_CLEAN_REGEX = /^[vV]?\d{1,3}\.\d{1,3}(?:\.\d{1,3}){0,2}$/;
const FAILURE_BACKOFF_MS = [5 * 60_000, 15 * 60_000, 60 * 60_000, 6 * 60 * 60_000] as const;

export interface PendingUpdateMarker {
  versionName: string;
  sha256: string;
  createdAt: number;
}

export interface LoopbackTestTimingOverrides {
  startupDelayMs?: number;
  idleBackgroundSettleMs?: number;
  updateInfoGraceMs?: number;
  clientAlreadyUpdatedGraceMs?: number;
  afterApkStreamDelayMs?: number;
  restartGuardDelayMs?: number;
}

/**
 * Optional timing overrides strictly gated behind the loopback test harness env vars
 * (`ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST=1` + `ARL_TEST_ALLOW_LOOPBACK_RELEASE=1` + valid
 * loopback `ARL_TEST_RELEASE_API_URL`). ALWAYS returns `{}` in production.
 */
export function resolveLoopbackTestTimingOverrides(
  env: NodeJS.ProcessEnv = process.env
): LoopbackTestTimingOverrides {
  if (!getLoopbackTestReleaseConfig(env)) {
    return {};
  }
  const parseMs = (raw: string | undefined, maxMs = 120_000): number | undefined => {
    if (!raw || !/^\d+$/.test(raw.trim())) return undefined;
    const n = Number(raw.trim());
    if (!Number.isSafeInteger(n) || n < 0 || n > maxMs) return undefined;
    return n;
  };
  return {
    startupDelayMs: parseMs(env.ARL_TEST_STARTUP_DELAY_MS),
    idleBackgroundSettleMs: parseMs(env.ARL_TEST_IDLE_SETTLE_MS),
    updateInfoGraceMs: parseMs(env.ARL_TEST_UPDATE_INFO_GRACE_MS),
    clientAlreadyUpdatedGraceMs: parseMs(env.ARL_TEST_CLIENT_UPDATED_GRACE_MS),
    afterApkStreamDelayMs: parseMs(env.ARL_TEST_AFTER_APK_DELAY_MS),
    restartGuardDelayMs: parseMs(env.ARL_TEST_GUARD_DELAY_MS),
  };
}

export function sanitizeClientVersionHeader(rawHeader: unknown): string | null {
  if (typeof rawHeader !== 'string') return null;
  const trimmed = rawHeader.trim();
  if (!trimmed || trimmed.length > 32 || !SEMVER_CLEAN_REGEX.test(trimmed)) return null;
  return trimmed.replace(/^[vV]/, '');
}

function sanitizeUpdaterErrorMessage(err: unknown, fallback: string): string {
  const raw = err instanceof Error ? err.message : String(err || '');
  const singleLine = raw.replace(/[\r\n\t]+/g, ' ').trim();
  if (!singleLine) return fallback;
  // Scrub potential URLs, local host:port endpoints, IPv4:port, or filesystem paths before exposing via status
  return singleLine
    .replace(/https?:\/\/\S+/gi, '<redacted-url>')
    .replace(
      /(?:127\.0\.0\.1|localhost|\[::1\]|(?:\d{1,3}\.){3}\d{1,3}):\d{1,5}/gi,
      '<redacted-host>:<redacted-port>'
    )
    .replace(/[A-Za-z]:\\[^\s"']+/g, '<redacted-path>')
    .slice(0, 180);
}

// ============================================================================
// 1. Verified PC Update Disk Cache & Boot-Time Deferred Marker
// ============================================================================

export function getPcUpdateCacheDir(dataDir: string): string {
  return path.join(dataDir, PC_UPDATE_CACHE_SUBDIR);
}

export function getPendingPcUpdateMarkerPath(dataDir: string): string {
  return path.join(getPcUpdateCacheDir(dataDir), PENDING_PC_UPDATE_FILENAME);
}

export async function ensureCachedVerifiedPcZip(
  dataDir: string,
  asset: ReleaseAssetInfo,
  fetchImpl: typeof fetch = fetch
): Promise<string> {
  const expectedSha = asset.sha256.trim().toLowerCase();
  if (!SHA256_HEX_REGEX.test(expectedSha)) {
    throw new Error('Invalid SHA-256 digest for PC update zip.');
  }
  const cacheDir = getPcUpdateCacheDir(dataDir);
  if (isSymlinkOrReparsePointSync(cacheDir)) {
    throw new Error('Refusing to use symlinked PC update cache directory.');
  }
  fs.mkdirSync(cacheDir, { recursive: true });
  const targetPath = path.join(cacheDir, `${expectedSha}.zip`);
  if (isSymlinkOrReparsePointSync(targetPath)) {
    throw new Error('Refusing to use symlinked cached PC update zip.');
  }

  if (fs.existsSync(targetPath)) {
    try {
      const actualSha = await computeFileSha256(targetPath);
      if (actualSha === expectedSha) {
        return targetPath;
      }
    } catch {}
    try {
      fs.unlinkSync(targetPath);
    } catch {}
  }

  await downloadVerifiedReleaseAssetToFile(asset, targetPath, MAX_RELEASE_ZIP_BYTES, fetchImpl);

  // Prune older cached zips & orphaned .tmp-* files (keep pending-update.json intact)
  try {
    for (const name of fs.readdirSync(cacheDir)) {
      if (name === `${expectedSha}.zip`) continue;
      if (name.endsWith('.zip') || name.includes('.tmp-')) {
        try {
          fs.unlinkSync(path.join(cacheDir, name));
        } catch {}
      }
    }
  } catch {}

  return targetPath;
}

export function writePendingPcUpdateMarker(
  dataDir: string,
  record: { versionName: string; sha256: string }
): string {
  const versionName = record.versionName.trim().replace(/^[vV]/, '');
  const sha256 = record.sha256.trim().toLowerCase();
  if (!SEMVER_CLEAN_REGEX.test(versionName)) {
    throw new Error('Invalid versionName for pending PC update marker.');
  }
  if (!SHA256_HEX_REGEX.test(sha256)) {
    throw new Error('Invalid sha256 for pending PC update marker.');
  }

  const cacheDir = getPcUpdateCacheDir(dataDir);
  if (isSymlinkOrReparsePointSync(cacheDir)) {
    throw new Error('Refusing to write pending update marker into symlinked directory.');
  }
  fs.mkdirSync(cacheDir, { recursive: true });

  const markerPath = getPendingPcUpdateMarkerPath(dataDir);
  if (isSymlinkOrReparsePointSync(markerPath)) {
    throw new Error('Refusing to overwrite symlinked pending update marker.');
  }

  const tmpPath = `${markerPath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const payload: PendingUpdateMarker = {
    versionName,
    sha256,
    createdAt: Date.now(),
  };
  fs.writeFileSync(tmpPath, `${JSON.stringify(payload)}\n`, { mode: 0o600 });
  renameWithRetrySync(tmpPath, markerPath);
  return markerPath;
}

/**
 * FRT-13: Refreshes `%LOCALAPPDATA%\antigravity-remote-lite\run-bridge-daemon.ps1` (and hidden VBS)
 * in-place after an auto-update without touching Task Scheduler registration or restarting tasks.
 */
function refreshInstalledDaemonScriptsBestEffort(installRootDir: string): void {
  if (process.platform !== 'win32' || isAutomatedTestEnvironment()) return;
  try {
    const installScript = path.join(installRootDir, 'bridge', 'scripts', 'install-autostart.ps1');
    if (!fs.existsSync(installScript)) return;
    execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', installScript, '-RefreshScriptsOnly'],
      { stdio: 'ignore', windowsHide: true, timeout: 10_000 }
    );
  } catch {
    // Non-fatal: daemon can still launch with existing wrapper
  }
}

export function readPendingPcUpdateMarker(dataDir: string): PendingUpdateMarker | null {
  const cacheDir = getPcUpdateCacheDir(dataDir);
  const markerPath = getPendingPcUpdateMarkerPath(dataDir);
  if (isSymlinkOrReparsePointSync(cacheDir) || isSymlinkOrReparsePointSync(markerPath)) {
    return null;
  }
  if (!fs.existsSync(markerPath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(markerPath, 'utf8')) as {
      versionName?: unknown;
      sha256?: unknown;
      createdAt?: unknown;
    };
    const versionName =
      typeof raw.versionName === 'string' ? raw.versionName.trim().replace(/^[vV]/, '') : '';
    const sha256 = typeof raw.sha256 === 'string' ? raw.sha256.trim().toLowerCase() : '';
    if (!SEMVER_CLEAN_REGEX.test(versionName) || !SHA256_HEX_REGEX.test(sha256)) {
      return null;
    }
    const createdAt =
      typeof raw.createdAt === 'number' && Number.isFinite(raw.createdAt) ? raw.createdAt : 0;
    return { versionName, sha256, createdAt };
  } catch {
    return null;
  }
}

export function clearPendingPcUpdateMarker(dataDir: string): void {
  const markerPath = getPendingPcUpdateMarkerPath(dataDir);
  try {
    if (!isSymlinkOrReparsePointSync(markerPath) && fs.existsSync(markerPath)) {
      fs.unlinkSync(markerPath);
    }
  } catch {}
}

export interface BootDeferredUpdateResult {
  applied: boolean;
  versionName?: string;
  reason:
    | 'no_pending_marker'
    | 'already_up_to_date'
    | 'missing_cached_zip'
    | 'sha256_mismatch'
    | 'apply_failed'
    | 'applied'
    | StandaloneIneligibleReason;
}

/**
 * Boot-time deferred update hook called in `index.ts` right BEFORE `server.start()` and
 * `tunnelSupervisor.start()` on standalone Windows installs.
 * If a previous run deferred a verified update because of `deferred_remote_no_gist`, this
 * re-verifies the cached zip's SHA-256 and applies it cleanly before Quick Tunnel starts.
 */
export async function applyDeferredPendingUpdateOnBoot(options: {
  dataDir: string;
  installRootDir: string;
  currentVersion?: string;
  allowInTest?: boolean;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  applyZipFileFn?: (
    zipFilePath: string,
    installRootDir: string,
    opts?: ApplyPcBridgeZipUpdateOptions
  ) => Promise<{ updatedNodeModules: boolean }>;
}): Promise<BootDeferredUpdateResult> {
  const marker = readPendingPcUpdateMarker(options.dataDir);
  if (!marker) {
    return { applied: false, reason: 'no_pending_marker' };
  }

  const guard = detectStandalonePcInstall(options.installRootDir, {
    allowInTest: options.allowInTest,
    env: options.env,
    platform: options.platform,
  });
  if (!guard.eligible) {
    return { applied: false, reason: guard.reason as StandaloneIneligibleReason };
  }

  const currentVersion = options.currentVersion ?? BRIDGE_VERSION;
  if (compareSemver(marker.versionName, currentVersion) <= 0) {
    clearPendingPcUpdateMarker(options.dataDir);
    return { applied: false, reason: 'already_up_to_date' };
  }

  const cacheDir = getPcUpdateCacheDir(options.dataDir);
  const zipPath = path.join(cacheDir, `${marker.sha256}.zip`);
  if (
    isSymlinkOrReparsePointSync(cacheDir) ||
    isSymlinkOrReparsePointSync(zipPath) ||
    !fs.existsSync(zipPath)
  ) {
    clearPendingPcUpdateMarker(options.dataDir);
    return { applied: false, reason: 'missing_cached_zip' };
  }

  try {
    const actualSha = await computeFileSha256(zipPath);
    if (actualSha !== marker.sha256) {
      try {
        fs.unlinkSync(zipPath);
      } catch {}
      clearPendingPcUpdateMarker(options.dataDir);
      return { applied: false, reason: 'sha256_mismatch' };
    }
  } catch {
    clearPendingPcUpdateMarker(options.dataDir);
    return { applied: false, reason: 'sha256_mismatch' };
  }

  const applyFn = options.applyZipFileFn ?? applyPcBridgeZipFileUpdate;
  try {
    await applyFn(zipPath, guard.installRootDir, {
      skipTaskRestart: true,
      allowInTest: options.allowInTest,
    });
    refreshInstalledDaemonScriptsBestEffort(guard.installRootDir);
    clearPendingPcUpdateMarker(options.dataDir);
    return { applied: true, versionName: marker.versionName, reason: 'applied' };
  } catch {
    // Clear marker on boot-apply error so boot never loops on a bad archive
    clearPendingPcUpdateMarker(options.dataDir);
    return { applied: false, reason: 'apply_failed' };
  }
}

// ============================================================================
// 2. Dual-Mode Windows Self-Restart & Detached t=7s Liveness Safety Net
// ============================================================================

/**
 * Extracts daemon-safe CLI flags from `process.argv.slice(2)` for fallback relaunch
 * (preserves `--tunnel`, `--config`, `--host`, `--port`; strips one-shot flags like `--pair`).
 */
export function buildRelaunchArgsFromArgv(argv: string[]): string[] {
  const out: string[] = [];
  let sawTunnel = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--tunnel') {
      sawTunnel = true;
      out.push('--tunnel');
    } else if ((a === '--config' || a === '--host' || a === '--port') && argv[i + 1]) {
      out.push(a, argv[++i]);
    }
  }
  if (!sawTunnel && out.length === 0) {
    out.push('--tunnel');
  }
  return out;
}

export function writeBridgeStartupPidMarker(dataDir: string, pid = process.pid): string {
  fs.mkdirSync(dataDir, { recursive: true });
  const pidFile = path.join(dataDir, BRIDGE_STARTUP_PID_FILENAME);
  if (isSymlinkOrReparsePointSync(pidFile)) {
    throw new Error('Refusing to overwrite symlinked bridge.pid file.');
  }
  fs.writeFileSync(pidFile, JSON.stringify({ pid, startedAt: Date.now() }), { mode: 0o600 });
  return pidFile;
}

export function removeBridgeStartupPidMarker(dataDir: string, expectedPid = process.pid): void {
  const pidFile = path.join(dataDir, BRIDGE_STARTUP_PID_FILENAME);
  try {
    if (isSymlinkOrReparsePointSync(pidFile) || !fs.existsSync(pidFile)) return;
    const raw = JSON.parse(fs.readFileSync(pidFile, 'utf8')) as { pid?: unknown };
    if (raw.pid === expectedPid) {
      fs.unlinkSync(pidFile);
    }
  } catch {}
}

/**
 * Pure Node.js detached liveness safety-net script (executed by `process.execPath`).
 *
 * Dual-mode Windows guarantee:
 *  - Mode A (Scheduled Task `run-bridge-daemon.ps1`): `run-bridge-daemon.ps1` sleeps 5s after the old
 *    `node.exe` exits and starts the new `dist/src/index.js --tunnel`. At `t = 7s`, this guard probes
 *    `admin.json` -> `GET /admin/auth/status` (and also checks `bridge.pid` if `runStartupChecks()` is
 *    still booting) -> detects the new healthy daemon and exits 0 with ZERO duplicate instances.
 *  - Mode B (Direct detached fallback from `Start-Remote-Lite.cmd` without Scheduled Task):
 *    At `t = 7s`, neither `admin.json` responds 200 nor any new `bridge.pid` is booting -> spawns a
 *    single detached `dist/src/index.js <relaunchArgs>` process and exits 0.
 */
export function buildDetachedRelaunchGuardScript(): string {
  return `
const fs = require('node:fs');
const cp = require('node:child_process');

const oldPid = Number(process.env.ARL_OLD_PID || '0');
const adminJsonPath = String(process.env.ARL_ADMIN_JSON || '');
const startupPidPath = String(process.env.ARL_STARTUP_PID_JSON || '');
const bridgeDir = String(process.env.ARL_BRIDGE_DIR || '');
const delayMs = Math.max(100, Number(process.env.ARL_GUARD_DELAY_MS || '7000'));
let relaunchArgs = ['--tunnel'];
try {
  const parsed = JSON.parse(String(process.env.ARL_RELAUNCH_ARGS_JSON || '["--tunnel"]'));
  if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string')) relaunchArgs = parsed;
} catch {}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err && err.code === 'EPERM';
  }
}

async function probeAdminAlive() {
  if (!adminJsonPath || !fs.existsSync(adminJsonPath)) return false;
  try {
    const adm = JSON.parse(fs.readFileSync(adminJsonPath, 'utf8'));
    if (
      !Number.isInteger(adm.port) ||
      adm.port < 1 ||
      adm.port > 65535 ||
      typeof adm.secret !== 'string' ||
      !adm.secret.trim()
    ) {
      return false;
    }
    if (Number.isInteger(adm.pid) && adm.pid === oldPid) {
      return false;
    }
    if (Number.isInteger(adm.pid) && !isPidAlive(adm.pid)) {
      return false;
    }
    const resp = await fetch('http://127.0.0.1:' + adm.port + '/admin/auth/status', {
      method: 'GET',
      headers: { 'X-Bridge-Admin': adm.secret },
      signal: AbortSignal.timeout(2000),
    });
    return resp.ok;
  } catch {
    return false;
  }
}

function isNewBridgeBooting() {
  if (!startupPidPath || !fs.existsSync(startupPidPath)) return false;
  try {
    const raw = JSON.parse(fs.readFileSync(startupPidPath, 'utf8'));
    const pid = Number(raw.pid);
    const startedAt = Number(raw.startedAt || 0);
    if (!Number.isInteger(pid) || pid <= 0 || pid === oldPid) return false;
    if (startedAt > 0 && Date.now() - startedAt > 120000) return false;
    return isPidAlive(pid);
  } catch {
    return false;
  }
}

(async () => {
  // 1. Wait up to 15s for old Bridge PID to actually exit
  const waitOldDeadline = Date.now() + 15000;
  while (oldPid > 0 && isPidAlive(oldPid) && Date.now() < waitOldDeadline) {
    await sleep(200);
  }
  if (oldPid > 0 && isPidAlive(oldPid)) {
    process.exit(0);
  }

  // 2. Wait t = 7s so run-bridge-daemon.ps1 (5s sleep) wins cleanly when installed
  await sleep(delayMs);

  // 3. Check /admin/auth/status liveness; if a new PID is booting, allow up to 4x2s extra grace
  for (let check = 0; check < 5; check++) {
    if (await probeAdminAlive()) {
      process.exit(0);
    }
    if (!isNewBridgeBooting()) {
      break;
    }
    await sleep(2000);
  }

  // Final guard right before spawning fallback
  if ((await probeAdminAlive()) || isNewBridgeBooting()) {
    process.exit(0);
  }

  if (!bridgeDir) {
    process.exit(1);
  }
  const child = cp.spawn(process.execPath, ['dist/src/index.js', ...relaunchArgs], {
    cwd: bridgeDir,
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
  });
  child.unref();
  process.exit(0);
})().catch(() => process.exit(1));
`.trim();
}

export interface SpawnRestartSafetyNetOptions {
  dataDir: string;
  bridgeDir: string;
  relaunchArgs: string[];
  oldPid?: number;
  delayMs?: number;
  extraEnv?: Record<string, string>;
  spawnImpl?: typeof spawn;
}

export function spawnDetachedRestartSafetyNet(options: SpawnRestartSafetyNetOptions): void {
  const spawnFn = options.spawnImpl ?? spawn;
  const script = buildDetachedRelaunchGuardScript();
  const child = spawnFn(process.execPath, ['-e', script], {
    cwd: options.bridgeDir,
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
    env: {
      ...process.env,
      ...(options.extraEnv ?? {}),
      ARL_OLD_PID: String(options.oldPid ?? process.pid),
      ARL_ADMIN_JSON: path.join(options.dataDir, 'admin.json'),
      ARL_STARTUP_PID_JSON: path.join(options.dataDir, BRIDGE_STARTUP_PID_FILENAME),
      ARL_BRIDGE_DIR: path.resolve(options.bridgeDir),
      ARL_RELAUNCH_ARGS_JSON: JSON.stringify(options.relaunchArgs),
      ARL_GUARD_DELAY_MS: String(options.delayMs ?? DEFAULT_RESTART_GUARD_DELAY_MS),
    },
  });
  child.unref();
}

// ============================================================================
// 3. PcAutoUpdater Orchestrator (Coupled Phone + PC + Idle Background Updates)
// ============================================================================

export type PcAutoUpdateState =
  | 'ineligible'
  | 'idle'
  | 'downloading'
  | 'ready_waiting_grace'
  | 'ready_waiting_idle'
  | 'deferred_remote_no_gist'
  | 'applying'
  | 'restarting';

export interface PcAutoUpdaterStatus {
  eligible: boolean;
  ineligibleReason: StandaloneIneligibleReason | null;
  state: PcAutoUpdateState;
  currentVersion: string;
  targetVersion: string | null;
  lastCheckedAt: number;
  lastError: string | null;
}

export interface PcAutoUpdaterOptions {
  dataDir: string;
  installRootDir: string;
  currentVersion?: string;
  releaseApkPath?: string;
  allowInTest?: boolean;
  getLatestRelease: (forceRefresh?: boolean) => Promise<ParsedGitHubReleaseInfo | null>;
  getActiveApkStreams: () => number;
  hasRunningTurns: () => boolean;
  hasLiveSwarm: () => boolean;
  hasGistDiscovery: () => boolean;
  hasPinnedTunnelHost: () => boolean;
  hasRemoteTunnel: () => boolean;
  hasConnectedLanClient: () => boolean;
  requestGracefulRestart: (reason: string) => Promise<void>;
  fetchImpl?: typeof fetch;
  applyZipFileFn?: (
    zipFilePath: string,
    installRootDir: string,
    opts?: ApplyPcBridgeZipUpdateOptions
  ) => Promise<{ updatedNodeModules: boolean }>;
  nowMs?: () => number;
  startupDelayMs?: number;
  pollIntervalMs?: number;
  updateInfoGraceMs?: number;
  clientAlreadyUpdatedGraceMs?: number;
  afterApkStreamDelayMs?: number;
  idleBackgroundSettleMs?: number;
  busyRetryMs?: number;
  clientVersionCheckCooldownMs?: number;
}

interface PendingPcUpdate {
  versionName: string;
  asset: ReleaseAssetInfo;
  cachedZipPath: string | null;
  triggerSource: 'phone_update_info' | 'phone_apk_stream' | 'client_newer_version' | 'background_poll';
  triggerViaLan: boolean;
  apkStreamCompleted: boolean;
}

export class PcAutoUpdater {
  private readonly currentVersion: string;
  private readonly eligibility: StandaloneInstallCheckResult;
  private readonly nowMs: () => number;
  private readonly fetchImpl: typeof fetch;
  private readonly applyZipFileFn: (
    zipFilePath: string,
    installRootDir: string,
    opts?: ApplyPcBridgeZipUpdateOptions
  ) => Promise<{ updatedNodeModules: boolean }>;

  private state: PcAutoUpdateState;
  private pending: PendingPcUpdate | null = null;
  private inFlightDownload: { sha256: string; promise: Promise<string> } | null = null;
  private applyingPromise: Promise<void> | null = null;
  private failedBackoffBySha = new Map<string, { attempts: number; nextRetryAt: number }>();

  private startupTimer: NodeJS.Timeout | null = null;
  private pollTimer: NodeJS.Timeout | null = null;
  private applyTimer: NodeJS.Timeout | null = null;

  private lastCheckedAt = 0;
  private lastClientVersionTriggerAt = 0;
  private lastError: string | null = null;
  private stopped = false;

  constructor(private readonly options: PcAutoUpdaterOptions) {
    this.currentVersion = options.currentVersion ?? BRIDGE_VERSION;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.applyZipFileFn = options.applyZipFileFn ?? applyPcBridgeZipFileUpdate;
    this.eligibility = detectStandalonePcInstall(options.installRootDir, {
      releaseApkPath: options.releaseApkPath,
      allowInTest: options.allowInTest,
    });
    this.state = this.eligibility.eligible ? 'idle' : 'ineligible';
  }

  isEligible(): boolean {
    return this.eligibility.eligible;
  }

  getStatus(): PcAutoUpdaterStatus {
    return {
      eligible: this.eligibility.eligible,
      ineligibleReason: this.eligibility.eligible
        ? null
        : (this.eligibility.reason as StandaloneIneligibleReason),
      state: this.state,
      currentVersion: this.currentVersion,
      targetVersion: this.pending?.versionName ?? null,
      lastCheckedAt: this.lastCheckedAt,
      lastError: this.lastError,
    };
  }

  start(): void {
    if (this.stopped || !this.eligibility.eligible) return;

    const startupDelay = this.options.startupDelayMs ?? DEFAULT_PC_UPDATE_STARTUP_DELAY_MS;
    const pollInterval = this.options.pollIntervalMs ?? DEFAULT_PC_UPDATE_POLL_INTERVAL_MS;

    if (startupDelay > 0) {
      this.startupTimer = setTimeout(() => {
        this.startupTimer = null;
        void this.checkNow('background_poll', { viaLan: false });
      }, startupDelay);
      this.startupTimer.unref();
    }

    if (pollInterval > 0) {
      this.pollTimer = setInterval(() => {
        void this.checkNow('background_poll', { viaLan: false });
      }, pollInterval);
      this.pollTimer.unref();
    }
  }

  stop(): void {
    this.stopped = true;
    if (this.startupTimer) {
      clearTimeout(this.startupTimer);
      this.startupTimer = null;
    }
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    this.clearApplyTimer();
  }

  private clearApplyTimer(): void {
    if (this.applyTimer) {
      clearTimeout(this.applyTimer);
      this.applyTimer = null;
    }
  }

  private isShaInBackoff(sha256: string): boolean {
    const rec = this.failedBackoffBySha.get(sha256);
    if (!rec) return false;
    return this.nowMs() < rec.nextRetryAt;
  }

  private recordShaFailure(sha256: string, err: unknown, fallbackMsg: string): void {
    const prev = this.failedBackoffBySha.get(sha256);
    const attempts = (prev?.attempts ?? 0) + 1;
    const delay = FAILURE_BACKOFF_MS[Math.min(attempts - 1, FAILURE_BACKOFF_MS.length - 1)];
    this.failedBackoffBySha.set(sha256, {
      attempts,
      nextRetryAt: this.nowMs() + delay,
    });
    this.lastError = sanitizeUpdaterErrorMessage(err, fallbackMsg);
  }

  private isNewerPcRelease(
    rel: ParsedGitHubReleaseInfo | null
  ): rel is ParsedGitHubReleaseInfo & { pcZipAsset: ReleaseAssetInfo } {
    if (!rel || !rel.pcZipAsset) return false;
    return compareSemver(rel.versionName, this.currentVersion) > 0;
  }

  private ensurePreDownload(
    rel: ParsedGitHubReleaseInfo & { pcZipAsset: ReleaseAssetInfo },
    triggerSource: PendingPcUpdate['triggerSource'],
    viaLan: boolean
  ): Promise<string> {
    const asset = rel.pcZipAsset;
    const sha = asset.sha256.toLowerCase();

    if (!this.pending || this.pending.asset.sha256 !== sha) {
      this.pending = {
        versionName: rel.versionName,
        asset,
        cachedZipPath: null,
        triggerSource,
        triggerViaLan: viaLan,
        apkStreamCompleted: false,
      };
    } else {
      if (viaLan) this.pending.triggerViaLan = true;
      if (triggerSource === 'phone_apk_stream' || triggerSource === 'phone_update_info') {
        this.pending.triggerSource = triggerSource;
      }
    }

    if (this.pending.cachedZipPath && fs.existsSync(this.pending.cachedZipPath)) {
      return Promise.resolve(this.pending.cachedZipPath);
    }

    if (this.inFlightDownload && this.inFlightDownload.sha256 === sha) {
      return this.inFlightDownload.promise;
    }

    this.state = 'downloading';
    const dlPromise = ensureCachedVerifiedPcZip(this.options.dataDir, asset, this.fetchImpl)
      .then((zipPath) => {
        if (this.pending && this.pending.asset.sha256 === sha) {
          this.pending.cachedZipPath = zipPath;
        }
        return zipPath;
      })
      .finally(() => {
        if (this.inFlightDownload?.sha256 === sha) {
          this.inFlightDownload = null;
        }
      });

    this.inFlightDownload = { sha256: sha, promise: dlPromise };
    return dlPromise;
  }

  private scheduleApplyCheck(delayMs: number): void {
    if (this.stopped || !this.eligibility.eligible || !this.pending || this.applyingPromise) return;
    this.clearApplyTimer();
    this.applyTimer = setTimeout(() => {
      this.applyTimer = null;
      void this.tryApplyPendingUpdate();
    }, Math.max(0, delayMs));
    this.applyTimer.unref();
  }

  /**
   * Called by `GET /api/app/update-info` on standalone PC installs when a newer GitHub release exists.
   * Immediately kicks off single-flight background pre-download of `windows-pc.zip` without blocking
   * the HTTP response, and arms a grace window (short if phone already updated over cellular, longer
   * if phone is about to call `/api/app/update-apk`).
   */
  notifyUpdateInfoRequested(ctx: {
    release: ParsedGitHubReleaseInfo | null;
    clientVersion: string | null;
    viaLan: boolean;
  }): boolean {
    if (this.stopped || !this.eligibility.eligible) return false;
    if (!this.isNewerPcRelease(ctx.release)) return false;
    const sha = ctx.release.pcZipAsset.sha256.toLowerCase();
    if (this.isShaInBackoff(sha)) return false;

    const cleanClientVer = sanitizeClientVersionHeader(ctx.clientVersion);
    const clientAlreadyUpdated =
      Boolean(cleanClientVer) && compareSemver(cleanClientVer!, ctx.release.versionName) >= 0;
    const graceMs = clientAlreadyUpdated
      ? (this.options.clientAlreadyUpdatedGraceMs ?? DEFAULT_CLIENT_ALREADY_UPDATED_GRACE_MS)
      : (this.options.updateInfoGraceMs ?? DEFAULT_UPDATE_INFO_GRACE_MS);

    void this.ensurePreDownload(ctx.release, 'phone_update_info', ctx.viaLan)
      .then(() => {
        if (this.stopped || this.applyingPromise) return;
        if (this.options.getActiveApkStreams() > 0) {
          this.state = 'ready_waiting_idle';
          return;
        }
        if (this.pending?.apkStreamCompleted) {
          this.state = 'ready_waiting_idle';
          this.scheduleApplyCheck(
            this.options.afterApkStreamDelayMs ?? DEFAULT_AFTER_APK_STREAM_DELAY_MS
          );
          return;
        }
        this.state = 'ready_waiting_grace';
        this.scheduleApplyCheck(graceMs);
      })
      .catch((err: unknown) => {
        this.recordShaFailure(sha, err, 'PC zip pre-download failed.');
        this.state = 'idle';
      });

    return true;
  }

  /**
   * Called at the start of `GET /api/app/update-apk` (before fetching/streaming APK).
   * Cancels any early grace timer so the Bridge NEVER restarts mid-APK download.
   */
  notifyApkStreamStarted(ctx: { release: ParsedGitHubReleaseInfo | null; viaLan: boolean }): void {
    if (this.stopped || !this.eligibility.eligible) return;
    this.clearApplyTimer();
    if (!this.isNewerPcRelease(ctx.release)) return;
    const sha = ctx.release.pcZipAsset.sha256.toLowerCase();
    if (this.isShaInBackoff(sha)) return;

    void this.ensurePreDownload(ctx.release, 'phone_apk_stream', ctx.viaLan).catch((err: unknown) => {
      this.recordShaFailure(sha, err, 'PC zip pre-download failed.');
    });
  }

  /**
   * Called when `GET /api/app/update-apk` finishes streaming cleanly.
   */
  notifyApkStreamCompleted(ctx: { viaLan: boolean }): void {
    if (this.stopped || !this.eligibility.eligible || !this.pending) return;
    if (ctx.viaLan) this.pending.triggerViaLan = true;
    this.pending.apkStreamCompleted = true;
    if (this.options.getActiveApkStreams() > 0) return;

    const flushDelay = this.options.afterApkStreamDelayMs ?? DEFAULT_AFTER_APK_STREAM_DELAY_MS;
    if (this.inFlightDownload) {
      const inflight = this.inFlightDownload.promise;
      void inflight
        .then(() => {
          if (!this.stopped && this.options.getActiveApkStreams() === 0) {
            this.state = 'ready_waiting_idle';
            this.scheduleApplyCheck(flushDelay);
          }
        })
        .catch(() => {});
      return;
    }

    if (this.pending.cachedZipPath) {
      this.state = 'ready_waiting_idle';
      this.scheduleApplyCheck(flushDelay);
    }
  }

  /**
   * Called when an authenticated phone connects with `X-Client-Version` newer than `BRIDGE_VERSION`
   * (e.g. phone updated via direct GitHub fallback while on cellular).
   */
  notifyClientVersionObserved(clientVersion: string | null, viaLan: boolean): void {
    if (this.stopped || !this.eligibility.eligible) return;
    const cleanVer = sanitizeClientVersionHeader(clientVersion);
    if (!cleanVer) return;
    if (compareSemver(cleanVer, this.currentVersion) <= 0) return;
    const now = this.nowMs();
    const cooldown =
      this.options.clientVersionCheckCooldownMs ?? DEFAULT_CLIENT_VERSION_CHECK_COOLDOWN_MS;
    if (this.lastClientVersionTriggerAt > 0 && now - this.lastClientVersionTriggerAt < cooldown) {
      return;
    }
    this.lastClientVersionTriggerAt = now;
    void this.checkNow('client_newer_version', { viaLan });
  }

  /**
   * Called whenever a paired phone opens a Direct LAN WebSocket connection.
   * Unblocks any update previously deferred solely because the PC had no Gist discovery while remote.
   */
  notifyLanClientConnected(): void {
    if (this.stopped || !this.eligibility.eligible || !this.pending) return;
    if (this.state === 'deferred_remote_no_gist' && this.pending.cachedZipPath) {
      this.pending.triggerViaLan = true;
      this.state = 'ready_waiting_idle';
      this.scheduleApplyCheck(
        this.options.idleBackgroundSettleMs ?? DEFAULT_IDLE_BACKGROUND_SETTLE_MS
      );
    }
  }

  /**
   * Called when ACP turns finish, a Swarm completes, or an aborted APK stream releases.
   */
  notifyActivityEnded(): void {
    if (this.stopped || !this.eligibility.eligible || !this.pending || this.applyingPromise) return;
    if (!this.pending.cachedZipPath) return;
    if (this.state === 'ready_waiting_idle' && !this.applyTimer) {
      const delay =
        this.pending.triggerSource === 'phone_apk_stream' || this.pending.apkStreamCompleted
          ? (this.options.afterApkStreamDelayMs ?? DEFAULT_AFTER_APK_STREAM_DELAY_MS)
          : (this.options.idleBackgroundSettleMs ?? DEFAULT_IDLE_BACKGROUND_SETTLE_MS);
      this.scheduleApplyCheck(delay);
    }
  }

  async checkNow(
    triggerSource: PendingPcUpdate['triggerSource'] = 'background_poll',
    opts?: { viaLan?: boolean; forceRefresh?: boolean }
  ): Promise<boolean> {
    if (this.stopped || !this.eligibility.eligible || this.applyingPromise) return false;
    this.lastCheckedAt = this.nowMs();
    try {
      const rel = await this.options.getLatestRelease(opts?.forceRefresh);
      if (!this.isNewerPcRelease(rel)) return false;
      const sha = rel.pcZipAsset.sha256.toLowerCase();
      if (this.isShaInBackoff(sha)) return false;

      await this.ensurePreDownload(rel, triggerSource, Boolean(opts?.viaLan));
      if (this.stopped) return false;
      this.state = 'ready_waiting_idle';
      this.scheduleApplyCheck(
        this.options.idleBackgroundSettleMs ?? DEFAULT_IDLE_BACKGROUND_SETTLE_MS
      );
      return true;
    } catch (err) {
      this.lastError = sanitizeUpdaterErrorMessage(err, 'Release check failed.');
      if (this.state === 'downloading') this.state = 'idle';
      return false;
    }
  }

  /**
   * Checks idle gates & Quick Tunnel continuity, verifies on-disk zip SHA-256, applies atomically,
   * and triggers clean daemon restart with detached `t=7s` safety-net relauncher.
   */
  async tryApplyPendingUpdate(): Promise<boolean> {
    if (this.stopped || !this.eligibility.eligible || !this.pending || this.applyingPromise) {
      return false;
    }

    const pending = this.pending;
    if (!pending.cachedZipPath || !fs.existsSync(pending.cachedZipPath)) {
      return false;
    }

    // 1. Strict busy gate: NEVER interrupt active APK streams, ACP turns, or live Swarms
    if (
      this.options.getActiveApkStreams() > 0 ||
      this.options.hasRunningTurns() ||
      this.options.hasLiveSwarm()
    ) {
      this.state = 'ready_waiting_idle';
      this.scheduleApplyCheck(this.options.busyRetryMs ?? DEFAULT_BUSY_RETRY_MS);
      return false;
    }

    // 2. Quick Tunnel Continuity Gate:
    //    If PC relies on an ephemeral *.trycloudflare.com Quick Tunnel WITHOUT Gist discovery
    //    and WITHOUT a pinned custom domain, do NOT sever remote access while the user is away!
    //    Persist `pending-update.json` so either home LAN connect OR next PC reboot applies it cleanly.
    const canRestartWithoutBreakingRemote =
      this.options.hasGistDiscovery() ||
      this.options.hasPinnedTunnelHost() ||
      !this.options.hasRemoteTunnel() ||
      this.options.hasConnectedLanClient() ||
      pending.triggerViaLan;

    if (!canRestartWithoutBreakingRemote) {
      this.state = 'deferred_remote_no_gist';
      try {
        writePendingPcUpdateMarker(this.options.dataDir, {
          versionName: pending.versionName,
          sha256: pending.asset.sha256.toLowerCase(),
        });
      } catch {}
      console.log(
        `[updater] PC Bridge v${pending.versionName} is verified and cached; deferring restart until home LAN connection or next PC boot so non-Gist Quick Tunnel stays reachable.`
      );
      return false;
    }

    // 3. Single-flight apply + restart
    let succeeded = false;
    this.applyingPromise = (async () => {
      this.state = 'applying';
      try {
        const expectedSha = pending.asset.sha256.toLowerCase();
        const actualSha = await computeFileSha256(pending.cachedZipPath!);
        if (actualSha !== expectedSha) {
          try {
            fs.unlinkSync(pending.cachedZipPath!);
          } catch {}
          clearPendingPcUpdateMarker(this.options.dataDir);
          throw new Error('Cached PC update zip failed pre-apply SHA-256 verification.');
        }

        console.log(
          `[updater] Applying verified PC Bridge update v${pending.versionName} (sha256=${expectedSha.slice(0, 12)}...)...`
        );
        await this.applyZipFileFn(pending.cachedZipPath!, this.eligibility.installRootDir, {
          skipTaskRestart: true,
          releaseApkPath: this.options.releaseApkPath,
          allowInTest: this.options.allowInTest,
        });
        refreshInstalledDaemonScriptsBestEffort(this.eligibility.installRootDir);

        clearPendingPcUpdateMarker(this.options.dataDir);
        this.state = 'restarting';
        succeeded = true;
        console.log(
          `[updater] PC Bridge updated to v${pending.versionName}; initiating clean restart.`
        );
        await this.options.requestGracefulRestart(`pc-auto-update-v${pending.versionName}`);
      } catch (err) {
        this.recordShaFailure(pending.asset.sha256.toLowerCase(), err, 'Unknown PC update error.');
        this.state = 'idle';
        console.warn(
          `[updater] PC Bridge auto-update to v${pending.versionName} failed: ${this.lastError}`
        );
      }
    })().finally(() => {
      this.applyingPromise = null;
    });

    await this.applyingPromise;
    return succeeded;
  }
}
