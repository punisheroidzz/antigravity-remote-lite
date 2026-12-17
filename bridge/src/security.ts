import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type http from 'node:http';
import selfsigned from 'selfsigned';
import {
  buildEnrollTranscript,
  buildLoginTranscriptV3,
  computeEnrollClientProof,
  computeEnrollInitTag,
  computeEnrollServerProof,
  computeLoginAppGateV3,
  computeLoginPwdProofV3,
  computeX25519SharedSecret,
  decryptAes256GcmB64Url,
  deriveEnrollSessionKeys,
  deriveLoginGateKeyV3,
  deriveLoginReqWrapKeyV3,
  deriveLoginRespWrapKeyV3,
  encryptAes256GcmB64Url,
  generateX25519Keypair,
  renameWithRetrySync,
  signLoginServerTranscriptV3,
  validateEcP256SpkiPublicKey,
  writeFileAtomicWithRetrySync,
  ZERO_GIST_ID,
  type BridgeIdentityStore,
} from './e2ee.js';
import type { BridgeStorage } from './storage.js';
import type { PairedDeviceRecord } from './types.js';

const UNAUTH_MAX_FAILURES = 10;
const UNAUTH_LOCKOUT_MS = 15 * 60 * 1000;
const UNAUTH_MAX_BUCKETS = 2000;
const UNAUTH_BUCKET_TTL_MS = 15 * 60 * 1000;
const GLOBAL_UNAUTH_WINDOW_MS = 60 * 1000;
const GLOBAL_UNAUTH_MAX_FAILURES = 12;
const GLOBAL_UNAUTH_LOCKOUT_MS = 5 * 60 * 1000;
const PAIRING_TTL_MS = 90 * 1000;
const PAIRING_MAX_ATTEMPTS = 3;

const ENROLL_CHALLENGE_TTL_MS = 30 * 1000;
const ENROLL_MAX_PENDING_CHALLENGES = 8;
const ENROLL_NONCE_TTL_MS = 10 * 60 * 1000;
const ENROLL_MAX_NONCES = 2000;
const ENROLL_INIT_CLOCK_TOLERANCE_MS = 5 * 60 * 1000;
const ENROLL_TOKEN_BUCKET_PER_SEC = 20;
const ENROLL_FAIL_MAX_PER_IP = 10;
const ENROLL_FAIL_LOCKOUT_MS = 15 * 60 * 1000;

const ARL2_NONCE_TTL_MS = 4 * 60 * 1000;
const ARL2_MAX_NONCES = 10_000;

const DL_WINDOW_MS = 60 * 1000;
const DL_MAX_PER_IP_PER_MIN = 15;
const DL_MAX_GLOBAL_PER_MIN = 30;
const DL_BAD_TOKEN_MAX_PER_IP = 5;
const DL_BAD_TOKEN_LOCKOUT_MS = 15 * 60 * 1000;

const REQUIRED_BASELINE_DENY_PATTERNS = ['.ssh', '.env', '.aws'];

export const DEFAULT_BASELINE_DENY_RULES: readonly string[] = [
  'read_file(**/.ssh/**)',
  'write_file(**/.ssh/**)',
  'read_file(**/.env)',
  'write_file(**/.env)',
  'read_file(**/.env.*)',
  'write_file(**/.env.*)',
  'read_file(**/.aws/**)',
  'write_file(**/.aws/**)',
];

export interface BaselineSettingsAudit {
  settingsPath: string;
  exists: boolean;
  denyCount: number;
  hasBaselineDenyRules: boolean;
  missingRecommendedPatterns: string[];
}

export function resolveCliSettingsPath(customSettingsPath?: string): string {
  const userProfile = process.env.USERPROFILE || os.homedir();
  return customSettingsPath ?? path.join(userProfile, '.gemini', 'antigravity-cli', 'settings.json');
}

/**
 * Creates a baseline ~/.gemini/antigravity-cli/settings.json with required deny rules
 * (`.ssh`, `.env`, `.aws`) ONLY when the file does not exist yet (pure UTF-8 without BOM).
 * Never overwrites an existing user settings.json.
 */
export function ensureCliDenyBaseline(customSettingsPath?: string): {
  settingsPath: string;
  created: boolean;
  audit: BaselineSettingsAudit;
} {
  const settingsPath = resolveCliSettingsPath(customSettingsPath);
  if (fs.existsSync(settingsPath)) {
    return {
      settingsPath,
      created: false,
      audit: inspectCliDenyBaseline(settingsPath),
    };
  }
  const dir = path.dirname(settingsPath);
  fs.mkdirSync(dir, { recursive: true });
  const payload =
    JSON.stringify(
      {
        permissions: {
          deny: [...DEFAULT_BASELINE_DENY_RULES],
        },
      },
      null,
      2
    ) + '\n';
  const tmpPath = `${settingsPath}.tmp.${process.pid}.${Date.now()}`;
  try {
    fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600 });
    renameWithRetrySync(tmpPath, settingsPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
  return {
    settingsPath,
    created: true,
    audit: inspectCliDenyBaseline(settingsPath),
  };
}

/**
 * Read-only audit of ~/.gemini/antigravity-cli/settings.json baseline deny rules (P3 / RT-02 / C3).
 * Strips UTF-8 BOM (\uFEFF) so PowerShell 5.1 `Set-Content -Encoding UTF8` files parse cleanly.
 */
export function inspectCliDenyBaseline(customSettingsPath?: string): BaselineSettingsAudit {
  const settingsPath = resolveCliSettingsPath(customSettingsPath);
  if (!fs.existsSync(settingsPath)) {
    return {
      settingsPath,
      exists: false,
      denyCount: 0,
      hasBaselineDenyRules: false,
      missingRecommendedPatterns: [...REQUIRED_BASELINE_DENY_PATTERNS],
    };
  }
  try {
    const rawText = fs.readFileSync(settingsPath, 'utf8').replace(/^\uFEFF/, '').trim();
    const parsed = JSON.parse(rawText) as {
      permissions?: { deny?: unknown };
    };
    const denyList = Array.isArray(parsed?.permissions?.deny)
      ? parsed.permissions.deny.filter((x): x is string => typeof x === 'string')
      : [];
    const lowerDeny = denyList.map((d) => d.toLowerCase());
    const missing = REQUIRED_BASELINE_DENY_PATTERNS.filter(
      (pat) => !lowerDeny.some((rule) => rule.includes(pat))
    );
    return {
      settingsPath,
      exists: true,
      denyCount: denyList.length,
      hasBaselineDenyRules: denyList.length > 0 && missing.length === 0,
      missingRecommendedPatterns: missing,
    };
  } catch {
    return {
      settingsPath,
      exists: true,
      denyCount: 0,
      hasBaselineDenyRules: false,
      missingRecommendedPatterns: [...REQUIRED_BASELINE_DENY_PATTERNS],
    };
  }
}

export function hashBearerToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

export function constantTimeEqualString(a: string, b: string): boolean {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ba.length !== bb.length) {
    // Compare against dummy buffer to avoid early-return timing delta
    crypto.timingSafeEqual(ba, Buffer.alloc(ba.length));
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

/**
 * Rejects ANY HTTP or WebSocket Upgrade request carrying an Origin header (RT-04 CSWSH guard).
 * Native OkHttp clients do not attach Origin headers.
 */
export function hasDisallowedOriginHeader(req: http.IncomingMessage): boolean {
  return req.headers.origin !== undefined;
}

/**
 * Enforces strict Host header allowlist (RT-04 DNS rebinding guard -> 421 Misdirected Request).
 */
export function isAllowedHostHeader(
  req: http.IncomingMessage,
  allowedHosts: ReadonlySet<string>
): boolean {
  const rawHost = req.headers.host;
  if (!rawHost || typeof rawHost !== 'string') return false;
  const normalized = rawHost.trim().toLowerCase();
  if (allowedHosts.has(normalized)) return true;
  // Also allow hostname without default port if host-only entry was configured
  const hostWithoutPort = normalized.replace(/:\d+$/, '');
  return allowedHosts.has(hostWithoutPort);
}

/**
 * Separated Rate Limiter (RT-04 / RT-CODE-3):
 * - Tracks failures ONLY for unauthenticated traffic so scanners on a shared
 *   127.0.0.1 tunnel socket can NEVER lock out valid authenticated devices.
 * - Bounds per-client buckets (max 2,000 + TTL sweep) to prevent Map OOM via rotating headers.
 * - Enforces a global unauthenticated burst cap so rotating spoofed Cf-Connecting-IP
 *   headers cannot bypass rate limiting.
 */
export class UnauthenticatedRateLimiter {
  private readonly buckets = new Map<string, { failures: number; lockedUntil: number; updatedAt: number }>();
  private globalFailures: number[] = [];
  private globalLockedUntil = 0;

  getClientKey(req: http.IncomingMessage, trustCfConnectingIp: boolean): string {
    const remote = req.socket.remoteAddress || 'unknown';
    const isLoopback = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1';
    if (isLoopback && trustCfConnectingIp) {
      const cfIp = req.headers['cf-connecting-ip'];
      if (typeof cfIp === 'string' && cfIp.trim()) {
        return `cf:${cfIp.trim().slice(0, 64)}`;
      }
    }
    return `ip:${remote}`;
  }

  getBucketCount(): number {
    return this.buckets.size;
  }

  isLocked(key: string, now = Date.now()): boolean {
    if (this.globalLockedUntil > now) return true;
    const entry = this.buckets.get(key);
    if (!entry) return false;
    if (entry.lockedUntil > now) return true;
    if (entry.lockedUntil > 0 && entry.lockedUntil <= now) {
      this.buckets.delete(key);
    }
    return false;
  }

  recordFailure(key: string, now = Date.now()): void {
    this.sweepExpired(now);

    // Global unauthenticated burst cap (blocks rotating Cf-Connecting-IP attacks)
    this.globalFailures = this.globalFailures.filter((ts) => now - ts < GLOBAL_UNAUTH_WINDOW_MS);
    this.globalFailures.push(now);
    if (this.globalFailures.length >= GLOBAL_UNAUTH_MAX_FAILURES) {
      this.globalLockedUntil = now + GLOBAL_UNAUTH_LOCKOUT_MS;
    }

    if (!this.buckets.has(key) && this.buckets.size >= UNAUTH_MAX_BUCKETS) {
      // Evict oldest entry (Map maintains insertion order)
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) {
        this.buckets.delete(oldestKey);
      }
    }

    const entry = this.buckets.get(key) ?? { failures: 0, lockedUntil: 0, updatedAt: now };
    entry.failures += 1;
    entry.updatedAt = now;
    if (entry.failures >= UNAUTH_MAX_FAILURES) {
      entry.lockedUntil = now + UNAUTH_LOCKOUT_MS;
    }
    // Refresh insertion order for LRU eviction
    this.buckets.delete(key);
    this.buckets.set(key, entry);
  }

  clear(key: string): void {
    this.buckets.delete(key);
  }

  private sweepExpired(now: number): void {
    for (const [k, v] of this.buckets) {
      const expiredLock = v.lockedUntil > 0 && v.lockedUntil <= now;
      const staleIdle = v.lockedUntil === 0 && now - v.updatedAt > UNAUTH_BUCKET_TTL_MS;
      if (expiredLock || staleIdle) {
        this.buckets.delete(k);
      }
    }
  }
}

/**
 * Dedicated Rate Limiter for `/dl/` APK download route (RT-AUTH-05).
 */
export class DownloadRateLimiter {
  private readonly perIpReq = new Map<string, number[]>();
  private readonly badTokenBuckets = new Map<string, { fails: number; lockedUntil: number }>();
  private globalReq: number[] = [];

  checkAllowed(clientKey: string, now = Date.now()): boolean {
    const bad = this.badTokenBuckets.get(clientKey);
    if (bad) {
      if (bad.lockedUntil > now) return false;
      if (bad.lockedUntil > 0) this.badTokenBuckets.delete(clientKey);
    }

    this.globalReq = this.globalReq.filter((ts) => now - ts < DL_WINDOW_MS);
    if (this.globalReq.length >= DL_MAX_GLOBAL_PER_MIN) return false;

    const ipList = (this.perIpReq.get(clientKey) ?? []).filter((ts) => now - ts < DL_WINDOW_MS);
    if (ipList.length >= DL_MAX_PER_IP_PER_MIN) return false;

    this.globalReq.push(now);
    ipList.push(now);
    if (!this.perIpReq.has(clientKey) && this.perIpReq.size >= 1000) {
      const oldest = this.perIpReq.keys().next().value;
      if (oldest !== undefined) this.perIpReq.delete(oldest);
    }
    this.perIpReq.set(clientKey, ipList);
    return true;
  }

  recordBadToken(clientKey: string, now = Date.now()): void {
    if (!this.badTokenBuckets.has(clientKey) && this.badTokenBuckets.size >= 1000) {
      const oldest = this.badTokenBuckets.keys().next().value;
      if (oldest !== undefined) this.badTokenBuckets.delete(oldest);
    }
    const cur = this.badTokenBuckets.get(clientKey) ?? { fails: 0, lockedUntil: 0 };
    cur.fails += 1;
    if (cur.fails >= DL_BAD_TOKEN_MAX_PER_IP) {
      cur.lockedUntil = now + DL_BAD_TOKEN_LOCKOUT_MS;
    }
    this.badTokenBuckets.set(clientKey, cur);
  }
}

/**
 * Bounded single-use nonce replay cache for ARL2 Proof-of-Possession requests (4-min window, max 10,000 entries).
 */
export class Arl2ReplayCache {
  private readonly seen = new Map<string, number>();

  checkAndRemember(deviceId: string, nonce: string, now = Date.now()): boolean {
    const key = `${deviceId}:${nonce}`;
    const existing = this.seen.get(key);
    if (existing !== undefined && now - existing < ARL2_NONCE_TTL_MS) {
      return false; // Replay!
    }
    if (this.seen.size >= ARL2_MAX_NONCES) {
      this.sweep(now);
      while (this.seen.size >= ARL2_MAX_NONCES) {
        const oldest = this.seen.keys().next().value;
        if (oldest === undefined) break;
        this.seen.delete(oldest);
      }
    }
    this.seen.set(key, now);
    return true;
  }

  private sweep(now: number): void {
    for (const [k, ts] of this.seen) {
      if (now - ts >= ARL2_NONCE_TTL_MS) {
        this.seen.delete(k);
      }
    }
  }
}

export function normalizePairingDeviceName(raw: string): string {
  return (
    String(raw || 'Android Device')
      .replace(/[\u0000-\u001F\u007F\u2018-\u201F\u2032-\u2037]/g, '')
      .trim()
      .slice(0, 48) || 'Android Device'
  );
}

const WINDOWS_TOAST_PS_SCRIPT = [
  'try {',
  '  $dev = [string]$env:ARL_TOAST_DEVICE',
  '  if (-not $dev) { $dev = "Android Device" }',
  '  $safeDev = [System.Security.SecurityElement]::Escape($dev)',
  '  [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null',
  '  [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null',
  '  $xml = New-Object Windows.Data.Xml.Dom.XmlDocument',
  '  $xml.LoadXml("<toast><visual><binding template=`"ToastText02`"><text id=`"1`">Antigravity Remote Lite</text><text id=`"2`"></text></binding></visual></toast>")',
  '  $nodes = $xml.GetElementsByTagName("text")',
  '  if ($nodes.Length -ge 2) { $nodes.Item(1).InnerText = "Новое устройство подключено: " + $safeDev }',
  '  $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)',
  '  $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("Windows PowerShell")',
  '  $notifier.Show($toast)',
  '} catch {}',
].join('\n');

const WINDOWS_GENERIC_TOAST_PS_SCRIPT = [
  'try {',
  '  $msg = [string]$env:ARL_TOAST_MESSAGE',
  '  if (-not $msg) { exit 0 }',
  '  $safeMsg = [System.Security.SecurityElement]::Escape($msg)',
  '  [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null',
  '  [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null',
  '  $xml = New-Object Windows.Data.Xml.Dom.XmlDocument',
  '  $xml.LoadXml("<toast><visual><binding template=`"ToastText02`"><text id=`"1`">Antigravity Remote Lite</text><text id=`"2`"></text></binding></visual></toast>")',
  '  $nodes = $xml.GetElementsByTagName("text")',
  '  if ($nodes.Length -ge 2) { $nodes.Item(1).InnerText = $safeMsg }',
  '  $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)',
  '  $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("Windows PowerShell")',
  '  $notifier.Show($toast)',
  '} catch {}',
].join('\n');

/**
 * Detects automated test runners (`node --test`, Vitest, Jest, NODE_ENV=test, or explicit `ARL_TEST_MODE=1`)
 * so unit/integration tests stay isolated from live external services and OS UI.
 * FRT-14: Strictly decoupled from `ARL_DISABLE_TOAST` / `ARL_SUPPRESS_TOASTS` so disabling desktop
 * toast notifications never silently disables auto-updates, cloudflared bootstrap, or clipboard copy.
 */
export function isAutomatedTestEnvironment(overrides?: {
  env?: NodeJS.ProcessEnv;
  argv?: string[];
  execArgv?: string[];
}): boolean {
  const env = overrides?.env ?? process.env;
  const argv = overrides?.argv ?? process.argv;
  const execArgv = overrides?.execArgv ?? process.execArgv;
  if (env.ARL_TEST_MODE === '1') return true;
  if (env.VITEST) return true;
  if (env.NODE_ENV === 'test') return true;
  if (env.NODE_TEST_CONTEXT) return true;
  if (env.JEST_WORKER_ID) return true;
  if (execArgv.some((arg) => arg === '--test' || arg.startsWith('--test-'))) return true;
  if (
    argv.some(
      (arg) =>
        arg === '--test' ||
        arg.startsWith('--test-') ||
        /(?:\.test|\.spec)\.[cm]?[jt]s$/i.test(arg)
    )
  ) {
    return true;
  }
  return false;
}

export function isToastSuppressed(overrides?: {
  env?: NodeJS.ProcessEnv;
  argv?: string[];
  execArgv?: string[];
}): boolean {
  const env = overrides?.env ?? process.env;
  if (env.ARL_DISABLE_TOAST === '1' || env.ARL_SUPPRESS_TOASTS === '1') return true;
  return isAutomatedTestEnvironment(overrides);
}

/**
 * Non-blocking sanitized Windows Toast notification (RT-P2-01 safe: passes text strictly via env + XML Escape/InnerText).
 */
export function fireWindowsSecurityToast(message: string): void {
  if (process.platform !== 'win32' || isToastSuppressed()) return;
  const safeMsg = String(message || '')
    .replace(/[\u0000-\u001F\u007F\u2018-\u201F\u2032-\u2037<>&"'`]/g, '')
    .trim()
    .slice(0, 140);
  if (!safeMsg) return;
  try {
    execFile(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-WindowStyle',
        'Hidden',
        '-Command',
        WINDOWS_GENERIC_TOAST_PS_SCRIPT,
      ],
      {
        windowsHide: true,
        timeout: 8_000,
        env: {
          ...process.env,
          ARL_TOAST_MESSAGE: safeMsg,
        },
      },
      () => {}
    );
  } catch {}
}

/**
 * Non-blocking informational Windows Toast notification fired whenever a new v2/v3 device enrolls.
 * RT-P2-01: Never interpolates untrusted deviceName into PowerShell -Command; passes strictly via env + XML Escape/InnerText.
 */
export function fireWindowsEnrollmentToast(deviceName: string): void {
  if (process.platform !== 'win32' || isToastSuppressed()) return;
  const safeName = normalizePairingDeviceName(deviceName).replace(/[<>&"'`]/g, '');
  try {
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', WINDOWS_TOAST_PS_SCRIPT],
      {
        windowsHide: true,
        timeout: 8_000,
        env: {
          ...process.env,
          ARL_TOAST_DEVICE: safeName,
        },
      },
      () => {}
    );
  } catch {}
}

// =========================================================================
// Option A+ Rev 3 — 2-RTT Zero-Exposure Enrollment Manager
// =========================================================================

interface PendingEnrollChallenge {
  challengeId: string;
  transcript: string;
  kC2S: Buffer;
  kWrap: Buffer;
  expiresAt: number;
}

export interface EnrollInitResult {
  challengeId: string;
  sPub: string;
  serverNonce: string;
  serverProof: string;
}

export interface EnrollFinishPlainResponse {
  deviceId: string;
  serverName: string;
  serverIdPub: string;
  discoveryUrl: string | null;
  deviceDiscKey: string;
  lanUrl: string | null;
  lanSpkiSha256: string | null;
  discoverySeq: number;
}

const ENROLL_FINISH_IDEMPOTENCY_TTL_MS = 15_000;
const ENROLL_FINISH_IDEMPOTENCY_MAX_ENTRIES = 32;

export interface EnrollFinishEncryptedResponse {
  iv: string;
  ct: string;
  deviceId: string;
  deviceName: string;
  evictedDeviceId: string | null;
  evictedDeviceIds: string[];
  legacyRevokedCount: number;
}

interface CompletedEnrollFinishEntry {
  reqDigest: Buffer;
  response: EnrollFinishEncryptedResponse;
  expiresAt: number;
}

interface InFlightEnrollFinishEntry {
  reqDigest: Buffer;
  epoch: number;
  promise: Promise<
    | { ok: true; data: EnrollFinishEncryptedResponse }
    | { ok: false; status: number; code: string; message: string }
  >;
}

export class EnrollmentManager {
  private readonly pendingChallenges = new Map<string, PendingEnrollChallenge>();
  private readonly completedFinishCache = new Map<string, CompletedEnrollFinishEntry>();
  private readonly inFlightFinishes = new Map<string, InFlightEnrollFinishEntry>();
  private finishCacheEpoch = 0;
  private readonly seenInitNonces = new Map<string, number>();
  private readonly initFailByIp = new Map<string, { fails: number; lockedUntil: number }>();
  private bucketTokens = ENROLL_TOKEN_BUCKET_PER_SEC;
  private bucketLastRefillMs = Date.now();

  private enrollmentWindowExpiresAt = 0;
  private keepAlwaysOpen: boolean;
  private readonly autoLockAfterPair: boolean;
  private readonly maxPairedDevices: number;
  private readonly allowLegacyBearerV1: boolean;
  private readonly enableToast: boolean;

  constructor(
    private readonly storage: BridgeStorage,
    private readonly identity: BridgeIdentityStore,
    private readonly serverName: string,
    options?: {
      maxPairedDevices?: number;
      autoLockAfterPair?: boolean;
      keepAlwaysOpen?: boolean;
      allowLegacyBearerV1?: boolean;
      enableToast?: boolean;
    }
  ) {
    this.maxPairedDevices = options?.maxPairedDevices ?? 3;
    this.autoLockAfterPair = options?.autoLockAfterPair !== false;
    const savedKeep = this.storage.getMeta('keep_enrollment_always_open');
    this.keepAlwaysOpen =
      savedKeep !== null ? savedKeep === '1' : Boolean(options?.keepAlwaysOpen === true);
    this.allowLegacyBearerV1 = Boolean(options?.allowLegacyBearerV1 === true);
    this.enableToast = options?.enableToast !== false;
  }

  getMaxPairedDevices(): number {
    return this.maxPairedDevices;
  }

  isKeepAlwaysOpen(): boolean {
    return this.keepAlwaysOpen;
  }

  getEnrollmentWindowExpiresAt(): number {
    return this.enrollmentWindowExpiresAt;
  }

  /**
   * Enrollment is open automatically ONLY when:
   * - zero active v2 devices exist (zero-friction first-time setup), OR
   * - owner explicitly enabled `keepEnrollmentAlwaysOpen`, OR
   * - native Setup Card opened a generous (default 15-min) non-panicky window.
   */
  isEnrollmentOpen(now = Date.now()): boolean {
    if (this.keepAlwaysOpen) return true;
    if (this.enrollmentWindowExpiresAt > now) return true;
    if (this.storage.countActiveV2Devices() === 0) return true;
    return false;
  }

  openEnrollmentWindow(
    durationMs = 15 * 60 * 1000,
    now = Date.now(),
    options?: { silent?: boolean }
  ): number {
    const clamped = Math.max(30_000, Math.min(durationMs, 60 * 60 * 1000));
    this.enrollmentWindowExpiresAt = now + clamped;
    if (!options?.silent) {
      this.storage.appendAudit('enroll.window_opened', 'operator', `ttlMs=${clamped}`);
    }
    return this.enrollmentWindowExpiresAt;
  }

  /**
   * Silently extends an already-opened, still-active enrollment window while Setup Wizard stays open
   * without writing `enroll.window_opened` rows to SQLite `audit_log` every 2.5s poll,
   * without overriding an explicit lock (`enrollmentWindowExpiresAt === 0`, e.g. RT-AUTH-02 auto-lock),
   * and without resurrecting naturally-expired windows (`enrollmentWindowExpiresAt <= now`, RT-V107-02).
   */
  keepAliveEnrollmentWindow(
    durationMs = 15 * 60 * 1000,
    renewThresholdMs = 10 * 60 * 1000,
    now = Date.now()
  ): number {
    if (this.enrollmentWindowExpiresAt <= 0 || this.enrollmentWindowExpiresAt <= now) {
      this.enrollmentWindowExpiresAt = 0;
      return 0;
    }
    if (this.enrollmentWindowExpiresAt - now < renewThresholdMs) {
      return this.openEnrollmentWindow(durationMs, now, { silent: true });
    }
    return this.enrollmentWindowExpiresAt;
  }

  private zeroizeAndClearPendingChallenges(): void {
    for (const ch of this.pendingChallenges.values()) {
      ch.kC2S.fill(0);
      ch.kWrap.fill(0);
    }
    this.pendingChallenges.clear();
  }

  lockEnrollmentWindow(): void {
    this.enrollmentWindowExpiresAt = 0;
    // RT-V107-01: Invalidate pre-issued unfinished challenges immediately on explicit operator lock
    this.zeroizeAndClearPendingChallenges();
  }

  setKeepAlwaysOpen(enabled: boolean): void {
    this.keepAlwaysOpen = Boolean(enabled);
    this.storage.setMeta('keep_enrollment_always_open', this.keepAlwaysOpen ? '1' : '0');
    this.storage.appendAudit(
      'enroll.keep_always_open',
      'operator',
      `enabled=${this.keepAlwaysOpen}`
    );
  }

  clearPendingChallenges(): void {
    this.zeroizeAndClearPendingChallenges();
    // RT-V107-04: Bump epoch so any mid-flight finish from a prior Master Key never populates completedFinishCache
    this.finishCacheEpoch += 1;
    this.completedFinishCache.clear();
  }

  private consumeGlobalCpuToken(now: number): boolean {
    const elapsedSec = (now - this.bucketLastRefillMs) / 1000;
    if (elapsedSec > 0) {
      this.bucketTokens = Math.min(
        ENROLL_TOKEN_BUCKET_PER_SEC,
        this.bucketTokens + elapsedSec * ENROLL_TOKEN_BUCKET_PER_SEC
      );
      this.bucketLastRefillMs = now;
    }
    if (this.bucketTokens < 1) return false;
    this.bucketTokens -= 1;
    return true;
  }

  private recordInvalidInitAttempt(clientKey: string, now: number): void {
    if (!this.initFailByIp.has(clientKey) && this.initFailByIp.size >= 1000) {
      const oldest = this.initFailByIp.keys().next().value;
      if (oldest !== undefined) this.initFailByIp.delete(oldest);
    }
    const cur = this.initFailByIp.get(clientKey) ?? { fails: 0, lockedUntil: 0 };
    cur.fails += 1;
    if (cur.fails >= ENROLL_FAIL_MAX_PER_IP) {
      cur.lockedUntil = now + ENROLL_FAIL_LOCKOUT_MS;
    }
    this.initFailByIp.set(clientKey, cur);
  }

  private isIpInitLocked(clientKey: string, now: number): boolean {
    const cur = this.initFailByIp.get(clientKey);
    if (!cur) return false;
    if (cur.lockedUntil > now) return true;
    if (cur.lockedUntil > 0) this.initFailByIp.delete(clientKey);
    return false;
  }

  handleEnrollInit(
    body: {
      v?: unknown;
      keyId?: unknown;
      cPub?: unknown;
      clientNonce?: unknown;
      ts?: unknown;
      initTag?: unknown;
    },
    clientKey: string,
    bridgeStartedAtMs: number,
    now = Date.now()
  ): { ok: true; data: EnrollInitResult } | { ok: false; status: number; code: string; message: string } {
    // 1. CPU flood token bucket (20 req/s) — completely decoupled from /api/* scanner limiter
    if (!this.consumeGlobalCpuToken(now)) {
      return { ok: false, status: 429, code: 'RATE_LIMITED', message: 'Too many enrollment requests.' };
    }

    if (!this.isEnrollmentOpen(now)) {
      return {
        ok: false,
        status: 403,
        code: 'ENROLLMENT_DISABLED',
        message: 'Enrollment is locked. Open the Setup Card on the laptop to pair a new device.',
      };
    }

    if (
      body.v !== 2 ||
      typeof body.keyId !== 'string' ||
      typeof body.cPub !== 'string' ||
      typeof body.clientNonce !== 'string' ||
      typeof body.ts !== 'number' ||
      !Number.isSafeInteger(body.ts) ||
      typeof body.initTag !== 'string'
    ) {
      this.recordInvalidInitAttempt(clientKey, now);
      return { ok: false, status: 400, code: 'INVALID_REQUEST', message: 'Malformed enrollment init request.' };
    }

    const cPubRaw = Buffer.from(body.cPub, 'base64url');
    const cNonceRaw = Buffer.from(body.clientNonce, 'base64url');
    if (cPubRaw.length !== 32 || cNonceRaw.length < 12 || cNonceRaw.length > 32) {
      this.recordInvalidInitAttempt(clientKey, now);
      return { ok: false, status: 400, code: 'INVALID_REQUEST', message: 'Invalid key or nonce length.' };
    }

    // 2. Stateless pre-auth HMAC gate BEFORE allocating any RAM or blocking valid owner!
    const expectedKeyId = this.identity.getKeyId();
    const kAuth = this.identity.getEnrollAuthKey();
    const expectedTag = computeEnrollInitTag(kAuth, expectedKeyId, body.cPub, body.clientNonce, body.ts);
    kAuth.fill(0);

    const keyIdOk = constantTimeEqualString(body.keyId.trim().toLowerCase(), expectedKeyId);
    const tagOk = constantTimeEqualString(body.initTag, expectedTag);

    if (!keyIdOk || !tagOk) {
      this.recordInvalidInitAttempt(clientKey, now);
      if (this.isIpInitLocked(clientKey, now)) {
        return { ok: false, status: 429, code: 'RATE_LIMITED', message: 'Too many failed enrollment attempts.' };
      }
      return { ok: false, status: 401, code: 'INVALID_SETUP_KEY', message: 'Invalid setup key.' };
    }

    // Valid MK proof -> bypasses unauthenticated IP failure lockout!
    this.initFailByIp.delete(clientKey);

    // 3. Anti-replay timestamp & nonce check (only AFTER valid HMAC -> zero unauth skew oracle)
    if (body.ts < bridgeStartedAtMs) {
      return { ok: false, status: 401, code: 'EPOCH_RESET', message: 'Bridge restarted; retry enrollment.' };
    }
    if (Math.abs(now - body.ts) > ENROLL_INIT_CLOCK_TOLERANCE_MS) {
      return { ok: false, status: 401, code: 'TIMESTAMP_SKEW', message: 'Clock skew exceeds 5 minutes.' };
    }

    this.sweepExpiredNonces(now);
    if (this.seenInitNonces.has(body.clientNonce)) {
      return { ok: false, status: 401, code: 'NONCE_REPLAY', message: 'Enrollment nonce already used.' };
    }
    if (this.seenInitNonces.size >= ENROLL_MAX_NONCES) {
      const oldest = this.seenInitNonces.keys().next().value;
      if (oldest !== undefined) this.seenInitNonces.delete(oldest);
    }
    this.seenInitNonces.set(body.clientNonce, now);

    // 4. Generate ephemeral X25519 + derive session keys bound to transcript & MK
    const sEph = generateX25519Keypair();
    let dh: Buffer;
    try {
      dh = computeX25519SharedSecret(sEph.priv, cPubRaw);
    } catch {
      return { ok: false, status: 400, code: 'INVALID_EPHEMERAL_KEY', message: 'Invalid ephemeral public key.' };
    }

    const serverNonce = crypto.randomBytes(16).toString('base64url');
    const challengeId = crypto.randomBytes(16).toString('base64url');
    const transcript = buildEnrollTranscript({
      keyId: expectedKeyId,
      cPub: body.cPub,
      sPub: sEph.pubB64Url,
      clientNonce: body.clientNonce,
      serverNonce,
    });

    const mk = this.identity.getMasterKey();
    const keys = deriveEnrollSessionKeys(dh, mk, transcript);
    dh.fill(0);
    mk.fill(0);

    const serverProof = computeEnrollServerProof(keys.kS2C, transcript);
    keys.kS2C.fill(0);

    this.sweepExpiredChallenges(now);
    while (this.pendingChallenges.size >= ENROLL_MAX_PENDING_CHALLENGES) {
      const oldestId = this.pendingChallenges.keys().next().value;
      if (oldestId === undefined) break;
      const old = this.pendingChallenges.get(oldestId);
      if (old) {
        old.kC2S.fill(0);
        old.kWrap.fill(0);
      }
      this.pendingChallenges.delete(oldestId);
    }

    this.pendingChallenges.set(challengeId, {
      challengeId,
      transcript,
      kC2S: keys.kC2S,
      kWrap: keys.kWrap,
      expiresAt: now + ENROLL_CHALLENGE_TTL_MS,
    });

    return {
      ok: true,
      data: {
        challengeId,
        sPub: sEph.pubB64Url,
        serverNonce,
        serverProof,
      },
    };
  }

  private computeEnrollFinishRequestDigest(
    challengeId: string,
    iv: string,
    ct: string,
    clientProof: string
  ): Buffer {
    return crypto
      .createHash('sha256')
      .update(JSON.stringify([challengeId, iv, ct, clientProof]), 'utf8')
      .digest();
  }

  async handleEnrollFinish(
    body: {
      challengeId?: unknown;
      iv?: unknown;
      ct?: unknown;
      clientProof?: unknown;
    },
    ctx: {
      lanUrl: string | null;
      lanSpkiSha256: string | null;
      syncDiscovery: () => Promise<{ discoveryUrl: string | null; discoverySeq: number }>;
      onDeviceEvicted?: (deviceId: string) => void;
      onLegacyRevoked: () => void;
    },
    now = Date.now()
  ): Promise<
    | { ok: true; data: EnrollFinishEncryptedResponse }
    | { ok: false; status: number; code: string; message: string }
  > {
    if (
      typeof body.challengeId !== 'string' ||
      typeof body.iv !== 'string' ||
      typeof body.ct !== 'string' ||
      typeof body.clientProof !== 'string'
    ) {
      return { ok: false, status: 400, code: 'INVALID_REQUEST', message: 'Malformed enrollment finish request.' };
    }

    this.sweepCompletedFinishCache(now);
    const reqDigest = this.computeEnrollFinishRequestDigest(
      body.challengeId,
      body.iv,
      body.ct,
      body.clientProof
    );

    const ch = this.pendingChallenges.get(body.challengeId);
    // Strictly single-use: delete immediately regardless of outcome!
    this.pendingChallenges.delete(body.challengeId);

    if (!ch) {
      const inFlight = this.inFlightFinishes.get(body.challengeId);
      if (
        inFlight &&
        inFlight.epoch === this.finishCacheEpoch &&
        reqDigest.length === inFlight.reqDigest.length &&
        crypto.timingSafeEqual(reqDigest, inFlight.reqDigest)
      ) {
        try {
          const res = await inFlight.promise;
          if (
            inFlight.epoch === this.finishCacheEpoch &&
            res.ok &&
            this.storage.isDeviceActive(res.data.deviceId)
          ) {
            return {
              ok: true,
              data: {
                ...res.data,
                evictedDeviceIds: [...res.data.evictedDeviceIds],
              },
            };
          }
        } catch {
          // Fall through to 404 CHALLENGE_NOT_FOUND
        }
        return { ok: false, status: 404, code: 'CHALLENGE_NOT_FOUND', message: 'Enrollment challenge expired or unknown.' };
      }

      const cached = this.completedFinishCache.get(body.challengeId);
      if (cached && now <= cached.expiresAt) {
        if (
          reqDigest.length === cached.reqDigest.length &&
          crypto.timingSafeEqual(reqDigest, cached.reqDigest)
        ) {
          if (this.storage.isDeviceActive(cached.response.deviceId)) {
            return {
              ok: true,
              data: {
                ...cached.response,
                evictedDeviceIds: [...cached.response.evictedDeviceIds],
              },
            };
          }
          this.completedFinishCache.delete(body.challengeId);
        }
      }
      return { ok: false, status: 404, code: 'CHALLENGE_NOT_FOUND', message: 'Enrollment challenge expired or unknown.' };
    }

    try {
      if (now > ch.expiresAt) {
        return { ok: false, status: 404, code: 'CHALLENGE_EXPIRED', message: 'Enrollment challenge expired.' };
      }

      // RT-V107-01: Re-check enrollment window on fresh challenges so pre-issued challenges
      // cannot bypass RT-AUTH-02 auto-lock, explicit operator lock, or natural window expiry.
      if (!this.isEnrollmentOpen(now)) {
        return {
          ok: false,
          status: 403,
          code: 'ENROLLMENT_DISABLED',
          message: 'Enrollment is locked. Open the Setup Card on the laptop to pair a new device.',
        };
      }

      const expectedClientProof = computeEnrollClientProof(ch.kC2S, ch.transcript, body.iv, body.ct);
      if (!constantTimeEqualString(body.clientProof, expectedClientProof)) {
        this.storage.appendAudit('enroll.v2_failed', 'remote', 'clientProof mismatch');
        return { ok: false, status: 401, code: 'INVALID_CLIENT_PROOF', message: 'Client proof verification failed.' };
      }

      let decrypted: { deviceName?: unknown; devicePubKey?: unknown; authScheme?: unknown };
      try {
        const plain = decryptAes256GcmB64Url(
          ch.kWrap,
          body.iv,
          body.ct,
          `arl-enroll-req-v2|${ch.challengeId}`
        );
        decrypted = JSON.parse(plain) as {
          deviceName?: unknown;
          devicePubKey?: unknown;
          authScheme?: unknown;
        };
      } catch {
        return { ok: false, status: 401, code: 'DECRYPT_FAILED', message: 'Failed to decrypt enrollment payload.' };
      }

      if (
        decrypted.authScheme !== 'ecdsa_p256_v2' ||
        typeof decrypted.devicePubKey !== 'string' ||
        !decrypted.devicePubKey.trim()
      ) {
        return { ok: false, status: 400, code: 'INVALID_DEVICE_KEY', message: 'ECDSA P-256 public key is required.' };
      }

      const cleanPubB64 = decrypted.devicePubKey.trim();
      try {
        validateEcP256SpkiPublicKey(cleanPubB64);
      } catch {
        return { ok: false, status: 400, code: 'INVALID_DEVICE_KEY', message: 'Invalid ECDSA P-256 SPKI public key.' };
      }

      const deviceName = normalizePairingDeviceName(
        typeof decrypted.deviceName === 'string' ? decrypted.deviceName : 'Android Device'
      );
      const deviceId = `dev_${crypto.randomBytes(8).toString('hex')}`;
      const deviceDiscKeyRaw = crypto.randomBytes(32);
      try {
        const discKeyDpapi = this.identity.protectDeviceDiscKey(deviceId, deviceDiscKeyRaw);

        const rec: PairedDeviceRecord = {
          deviceId,
          deviceName,
          tokenHash: hashBearerToken(`v2:${deviceId}:${cleanPubB64}`),
          authScheme: 'ecdsa_p256_v2',
          devicePubKey: cleanPubB64,
          discKeyDpapi,
          createdAt: now,
          revokedAt: null,
        };

        // v1.0.7: Atomically evict oldest active v2 device(s) when at maxPairedDevices strictly AFTER
        // MK HMAC + clientProof + AES-GCM decrypt + ECDSA P-256 validation + DPAPI protect succeed.
        const evictedDevices: PairedDeviceRecord[] = [];
        this.storage.runInTransaction(() => {
          while (this.storage.countActiveV2Devices() >= this.maxPairedDevices) {
            const oldest = this.storage.findOldestActiveV2Device();
            if (!oldest) break;
            const revoked = this.storage.revokeDevice(oldest.deviceId);
            if (!revoked) break;
            evictedDevices.push(oldest);
            this.storage.appendAudit(
              'enroll.v2_lru_evicted',
              'remote',
              `evicted=${oldest.deviceId} name=${oldest.deviceName}`
            );
          }
          this.storage.saveDevice(rec);
          this.storage.appendAudit('enroll.v2_completed', 'remote', `deviceId=${deviceId} name=${deviceName}`);
        });

        for (const oldest of evictedDevices) {
          this.identity.evictDeviceDiscKeyCache(oldest.deviceId);
          ctx.onDeviceEvicted?.(oldest.deviceId);
          if (this.enableToast) {
            fireWindowsSecurityToast(
              `Заменено старое устройство (${normalizePairingDeviceName(oldest.deviceName)}) при привязке нового телефона по QR.`
            );
          }
        }

        // RT-AUTH-02 / RT-V107-01: Auto-lock enrollment after pairing and zeroize/clear any
        // pre-issued sibling challenges (keeping completedFinishCache intact for 15s finish retry).
        if (this.autoLockAfterPair && !this.keepAlwaysOpen) {
          this.enrollmentWindowExpiresAt = 0;
          this.zeroizeAndClearPendingChallenges();
        }

        // RT-AUTH-02: Sunset legacy bearer_v1 devices automatically upon first v2 enrollment
        let legacyRevokedCount = 0;
        if (!this.allowLegacyBearerV1) {
          legacyRevokedCount = this.storage.revokeLegacyBearerDevices();
          if (legacyRevokedCount > 0) {
            this.storage.appendAudit('auth.v1_sunset', 'system', `revokedLegacyCount=${legacyRevokedCount}`);
            ctx.onLegacyRevoked();
          }
        }

        // RT-V107-04: Capture epoch before awaiting syncDiscovery so mid-flight setup-key rotation
        // cannot be bypassed by a late completedFinishCache.set().
        const epoch = this.finishCacheEpoch;
        const finalizePromise = (async (): Promise<
          | { ok: true; data: EnrollFinishEncryptedResponse }
          | { ok: false; status: number; code: string; message: string }
        > => {
          const synced = await ctx.syncDiscovery();

          const respPlain: EnrollFinishPlainResponse = {
            deviceId,
            serverName: this.serverName,
            serverIdPub: this.identity.getServerIdPubSpkiB64(),
            discoveryUrl: synced.discoveryUrl,
            deviceDiscKey: deviceDiscKeyRaw.toString('base64url'),
            lanUrl: ctx.lanUrl,
            lanSpkiSha256: ctx.lanSpkiSha256,
            discoverySeq: synced.discoverySeq,
          };

          const encryptedResp = encryptAes256GcmB64Url(
            ch.kWrap,
            JSON.stringify(respPlain),
            `arl-enroll-resp-v2|${ch.challengeId}`
          );

          if (this.enableToast) {
            fireWindowsEnrollmentToast(deviceName);
          }

          const responseData: EnrollFinishEncryptedResponse = {
            iv: encryptedResp.iv,
            ct: encryptedResp.ct,
            deviceId,
            deviceName,
            evictedDeviceId: evictedDevices[0]?.deviceId ?? null,
            evictedDeviceIds: evictedDevices.map((d) => d.deviceId),
            legacyRevokedCount,
          };

          if (epoch === this.finishCacheEpoch && this.storage.isDeviceActive(deviceId)) {
            this.sweepCompletedFinishCache(now);
            while (this.completedFinishCache.size >= ENROLL_FINISH_IDEMPOTENCY_MAX_ENTRIES) {
              const oldestId = this.completedFinishCache.keys().next().value;
              if (oldestId === undefined) break;
              this.completedFinishCache.delete(oldestId);
            }
            this.completedFinishCache.set(ch.challengeId, {
              reqDigest,
              response: responseData,
              expiresAt: now + ENROLL_FINISH_IDEMPOTENCY_TTL_MS,
            });
          }

          return {
            ok: true,
            data: {
              ...responseData,
              evictedDeviceIds: [...responseData.evictedDeviceIds],
            },
          };
        })();

        this.inFlightFinishes.set(ch.challengeId, { reqDigest, epoch, promise: finalizePromise });
        try {
          return await finalizePromise;
        } finally {
          this.inFlightFinishes.delete(ch.challengeId);
        }
      } finally {
        deviceDiscKeyRaw.fill(0);
      }
    } finally {
      ch.kC2S.fill(0);
      ch.kWrap.fill(0);
    }
  }

  private sweepCompletedFinishCache(now: number): void {
    for (const [id, entry] of this.completedFinishCache) {
      if (now > entry.expiresAt) {
        this.completedFinishCache.delete(id);
      }
    }
  }

  private sweepExpiredChallenges(now: number): void {
    for (const [id, ch] of this.pendingChallenges) {
      if (now > ch.expiresAt) {
        ch.kC2S.fill(0);
        ch.kWrap.fill(0);
        this.pendingChallenges.delete(id);
      }
    }
  }

  private sweepExpiredNonces(now: number): void {
    for (const [nonce, ts] of this.seenInitNonces) {
      if (now - ts >= ENROLL_NONCE_TTL_MS) {
        this.seenInitNonces.delete(nonce);
      }
    }
  }
}

// =========================================================================
// v0.3.0 Zero-QR Autonomous Password Login Manager (`auth_v3`, RT-V3-01..06 + QA-V3-01..05)
// =========================================================================

const LOGIN_V3_CHALLENGE_TTL_MS = 60 * 1000;
const LOGIN_V3_MAX_PENDING_CHALLENGES = 8;
const LOGIN_V3_NONCE_TTL_MS = 10 * 60 * 1000;
const LOGIN_V3_MAX_NONCES = 2000;
const LOGIN_V3_CLOCK_TOLERANCE_MS = 5 * 60 * 1000;
const LOGIN_V3_TOKEN_BUCKET_PER_SEC = 20;
const LOGIN_V3_WRONG_PASSWORD_DELAY_MS = 1000;
const LOGIN_V3_COOLDOWN_3_MS = 30 * 1000;
const LOGIN_V3_COOLDOWN_5_MS = 15 * 60 * 1000;
const LOGIN_V3_LOCK_10_MS = 24 * 60 * 60 * 1000;

interface PendingLoginChallengeV3 {
  challengeId: string;
  transcript: string;
  dh: Buffer;
  kReqWrap: Buffer;
  expiresAt: number;
}

export interface LoginInitResultV3 {
  challengeId: string;
  sPub: string;
  serverNonce: string;
  kdfSalt: string;
  kdfIter: number;
  serverSig: string;
}

export type LoginInitOutcomeV3 =
  | { ok: true; data: LoginInitResultV3 }
  | {
      ok: false;
      status: number;
      bareNotFound?: boolean;
      code: string;
      message: string;
      includeDateHeader?: boolean;
      authErrorHeader?: 'timestamp_skew';
      retryAfterSec?: number;
      unlockAt?: number;
    };

export type LoginFinishOutcomeV3 =
  | {
      ok: true;
      data: {
        iv: string;
        ct: string;
        deviceId: string;
        deviceName: string;
        evictedDeviceId: string | null;
        legacyRevokedCount: number;
      };
    }
  | {
      ok: false;
      status: number;
      bareNotFound?: boolean;
      code: string;
      message: string;
      retryAfterSec?: number;
      unlockAt?: number;
      attemptsRemaining?: number;
      maxDevices?: number;
      oldestDeviceId?: string;
      oldestDeviceName?: string;
    };

const LOGIN_V3_FINISH_CACHE_TTL_MS = 15_000;
const LOGIN_V3_FINISH_CACHE_MAX = 32;

interface CompletedLoginFinishEntry {
  reqDigest: Buffer;
  expiresAt: number;
  response: {
    iv: string;
    ct: string;
    deviceId: string;
    deviceName: string;
    evictedDeviceId: string | null;
    legacyRevokedCount: number;
  };
}

export class PasswordLoginManager {
  private readonly pendingChallenges = new Map<string, PendingLoginChallengeV3>();
  private readonly completedFinishCache = new Map<string, CompletedLoginFinishEntry>();
  private finishCacheEpoch = 0;
  private readonly seenInitNonces = new Map<string, number>();
  private bucketTokens = LOGIN_V3_TOKEN_BUCKET_PER_SEC;
  private bucketLastRefillMs = Date.now();

  private readonly maxPairedDevices: number;
  private readonly allowLegacyBearerV1: boolean;
  private readonly enableToast: boolean;
  private readonly wrongPasswordDelayMs: number;

  constructor(
    private readonly storage: BridgeStorage,
    private readonly identity: BridgeIdentityStore,
    private readonly serverName: string,
    options?: {
      maxPairedDevices?: number;
      allowLegacyBearerV1?: boolean;
      enableToast?: boolean;
      wrongPasswordDelayMs?: number;
    }
  ) {
    this.maxPairedDevices = options?.maxPairedDevices ?? 3;
    this.allowLegacyBearerV1 = Boolean(options?.allowLegacyBearerV1 === true);
    this.enableToast = options?.enableToast !== false;
    this.wrongPasswordDelayMs =
      typeof options?.wrongPasswordDelayMs === 'number' && options.wrongPasswordDelayMs >= 0
        ? options.wrongPasswordDelayMs
        : LOGIN_V3_WRONG_PASSWORD_DELAY_MS;
  }

  clearPendingChallenges(): void {
    for (const ch of this.pendingChallenges.values()) {
      ch.dh.fill(0);
      ch.kReqWrap.fill(0);
    }
    this.pendingChallenges.clear();
    // RT-R1-11: Bump epoch so any in-flight handleLoginFinish awaiting syncDiscovery() never repopulates cache
    this.finishCacheEpoch += 1;
    this.completedFinishCache.clear();
  }

  private sweepCompletedFinishCache(now: number): void {
    for (const [id, entry] of this.completedFinishCache.entries()) {
      if (now > entry.expiresAt) {
        this.completedFinishCache.delete(id);
      }
    }
  }

  resetLockout(actor: string): void {
    this.storage.resetPasswordLoginLockState();
    this.storage.appendAudit('auth.v3_lockout_reset', actor, 'Password login lockout cleared');
  }

  private getEffectiveLockState(now: number): {
    failCount: number;
    cooldownUntil: number;
    lockedUntil: number;
  } {
    const state = this.storage.getPasswordLoginLockState();
    // RT-V3-01: 24h lock auto-expires cleanly so a traveling owner is never permanently stranded!
    if (state.lockedUntil > 0 && now >= state.lockedUntil) {
      this.storage.resetPasswordLoginLockState();
      this.storage.appendAudit('auth.v3_lock_auto_expired', 'system', '24h password lock expired');
      return { failCount: 0, cooldownUntil: 0, lockedUntil: 0 };
    }
    return state;
  }

  private checkLockoutStatus(now: number):
    | null
    | {
        status: 403 | 429;
        code: 'PASSWORD_LOGIN_LOCKED' | 'RATE_LIMITED';
        message: string;
        retryAfterSec: number;
        unlockAt: number;
      } {
    const state = this.getEffectiveLockState(now);
    if (state.lockedUntil > now) {
      const retryAfterSec = Math.max(1, Math.ceil((state.lockedUntil - now) / 1000));
      return {
        status: 403,
        code: 'PASSWORD_LOGIN_LOCKED',
        message: 'Password login temporarily locked for 24h after 10 failed attempts.',
        retryAfterSec,
        unlockAt: state.lockedUntil,
      };
    }
    if (state.cooldownUntil > now) {
      const retryAfterSec = Math.max(1, Math.ceil((state.cooldownUntil - now) / 1000));
      return {
        status: 429,
        code: 'RATE_LIMITED',
        message: `Too many failed password attempts. Try again in ${retryAfterSec}s.`,
        retryAfterSec,
        unlockAt: state.cooldownUntil,
      };
    }
    return null;
  }

  private consumeCpuToken(now: number): boolean {
    const elapsedSec = (now - this.bucketLastRefillMs) / 1000;
    if (elapsedSec > 0) {
      this.bucketTokens = Math.min(
        LOGIN_V3_TOKEN_BUCKET_PER_SEC,
        this.bucketTokens + elapsedSec * LOGIN_V3_TOKEN_BUCKET_PER_SEC
      );
      this.bucketLastRefillMs = now;
    }
    if (this.bucketTokens < 1) return false;
    this.bucketTokens -= 1;
    return true;
  }

  handleLoginInit(
    body: {
      v?: unknown;
      cPub?: unknown;
      clientNonce?: unknown;
      ts?: unknown;
      appGate?: unknown;
    },
    gistId: string,
    now = Date.now()
  ): LoginInitOutcomeV3 {
    // 1. Strict schema + stateless appGate HMAC verification BEFORE touching any counters or RAM (RT-V3-06 -> bare 404!)
    if (
      !body ||
      body.v !== 3 ||
      typeof body.cPub !== 'string' ||
      typeof body.clientNonce !== 'string' ||
      typeof body.ts !== 'number' ||
      !Number.isSafeInteger(body.ts) ||
      typeof body.appGate !== 'string'
    ) {
      return { ok: false, status: 404, bareNotFound: true, code: 'NOT_FOUND', message: '' };
    }

    const cPubRaw = Buffer.from(body.cPub, 'base64url');
    const cNonceRaw = Buffer.from(body.clientNonce, 'base64url');
    if (cPubRaw.length !== 32 || cNonceRaw.length < 12 || cNonceRaw.length > 32) {
      return { ok: false, status: 404, bareNotFound: true, code: 'NOT_FOUND', message: '' };
    }

    const kLoc = this.identity.getLocatorKey();
    const kGatePrimary = deriveLoginGateKeyV3(kLoc, gistId);
    const expectedGatePrimary = computeLoginAppGateV3(
      kGatePrimary,
      body.cPub,
      body.clientNonce,
      body.ts
    );
    kGatePrimary.fill(0);
    const matchesPrimary = constantTimeEqualString(body.appGate, expectedGatePrimary);

    // v1.0.8: Also accept ZERO_GIST_ID gate in constant time so relay-only arl-loc:// locators
    // continue working seamlessly even if GitHub Gist sync is later enabled on the same PC.
    let matchesZero = false;
    if (gistId.trim().toLowerCase() !== ZERO_GIST_ID) {
      const kGateZero = deriveLoginGateKeyV3(kLoc, ZERO_GIST_ID);
      const expectedGateZero = computeLoginAppGateV3(
        kGateZero,
        body.cPub,
        body.clientNonce,
        body.ts
      );
      kGateZero.fill(0);
      matchesZero = constantTimeEqualString(body.appGate, expectedGateZero);
    }
    kLoc.fill(0);

    if (!matchesPrimary && !matchesZero) {
      return { ok: false, status: 404, bareNotFound: true, code: 'NOT_FOUND', message: '' };
    }

    // 2. Global CPU token bucket (only AFTER valid appGate so scanners still only see bare 404)
    if (!this.consumeCpuToken(now)) {
      return {
        ok: false,
        status: 429,
        code: 'RATE_LIMITED',
        message: 'Too many login requests.',
        retryAfterSec: 5,
      };
    }

    // 3. RT-V3-03: Allow ±300s clock skew WITHOUT bridgeStartedAtMs check; emit 401 timestamp_skew + Date ONLY after valid appGate
    if (Math.abs(now - body.ts) > LOGIN_V3_CLOCK_TOLERANCE_MS) {
      return {
        ok: false,
        status: 401,
        code: 'TIMESTAMP_SKEW',
        authErrorHeader: 'timestamp_skew',
        includeDateHeader: true,
        message: 'Clock skew exceeds 5 minutes.',
      };
    }

    this.sweepExpiredNonces(now);
    if (this.seenInitNonces.has(body.clientNonce)) {
      return { ok: false, status: 401, code: 'NONCE_REPLAY', message: 'Login nonce already used.' };
    }
    if (this.seenInitNonces.size >= LOGIN_V3_MAX_NONCES) {
      const oldest = this.seenInitNonces.keys().next().value;
      if (oldest !== undefined) this.seenInitNonces.delete(oldest);
    }
    this.seenInitNonces.set(body.clientNonce, now);

    // 4. QA-V3-05: Return explicit 503 PASSWORD_NOT_CONFIGURED if owner hasn't run `npm run set-password` yet
    const verifier = this.identity.getPasswordAuthVerifier();
    if (!verifier) {
      return {
        ok: false,
        status: 503,
        code: 'PASSWORD_NOT_CONFIGURED',
        message: 'Access password is not configured on the laptop yet. Run `npm run set-password`.',
      };
    }
    verifier.pwdKey.fill(0);

    // 5. Persistent lockout / progressive cooldown check (RT-V3-01)
    const lock = this.checkLockoutStatus(now);
    if (lock) {
      return {
        ok: false,
        status: lock.status,
        code: lock.code,
        message: lock.message,
        retryAfterSec: lock.retryAfterSec,
        unlockAt: lock.unlockAt,
      };
    }

    // 6. Generate ephemeral X25519 + signed server transcript (`SHA256withECDSA` DER via immutable serverIdPriv)
    const sEph = generateX25519Keypair();
    let dh: Buffer;
    try {
      dh = computeX25519SharedSecret(sEph.priv, cPubRaw);
    } catch {
      return { ok: false, status: 400, code: 'INVALID_EPHEMERAL_KEY', message: 'Invalid ephemeral public key.' };
    }

    const serverNonce = crypto.randomBytes(16).toString('base64url');
    const challengeId = crypto.randomBytes(16).toString('base64url');
    const transcript = buildLoginTranscriptV3({
      challengeId,
      cPub: body.cPub,
      sPub: sEph.pubB64Url,
      clientNonce: body.clientNonce,
      serverNonce,
      kdfSalt: verifier.kdfSalt,
      kdfIter: verifier.kdfIter,
    });

    const serverSig = signLoginServerTranscriptV3(this.identity.getServerIdPriv(), transcript);
    const kReqWrap = deriveLoginReqWrapKeyV3(dh, transcript);

    this.sweepExpiredChallenges(now);
    while (this.pendingChallenges.size >= LOGIN_V3_MAX_PENDING_CHALLENGES) {
      const oldestId = this.pendingChallenges.keys().next().value;
      if (oldestId === undefined) break;
      const old = this.pendingChallenges.get(oldestId);
      if (old) {
        old.dh.fill(0);
        old.kReqWrap.fill(0);
      }
      this.pendingChallenges.delete(oldestId);
    }

    this.pendingChallenges.set(challengeId, {
      challengeId,
      transcript,
      dh,
      kReqWrap,
      expiresAt: now + LOGIN_V3_CHALLENGE_TTL_MS,
    });

    return {
      ok: true,
      data: {
        challengeId,
        sPub: sEph.pubB64Url,
        serverNonce,
        kdfSalt: verifier.kdfSalt,
        kdfIter: verifier.kdfIter,
        serverSig,
      },
    };
  }

  async handleLoginFinish(
    body: {
      challengeId?: unknown;
      iv?: unknown;
      ct?: unknown;
    },
    ctx: {
      lanUrl: string | null;
      lanSpkiSha256: string | null;
      syncDiscovery: () => Promise<{ discoveryUrl: string | null; discoverySeq: number }>;
      onDeviceEvicted: (deviceId: string) => void;
      onLegacyRevoked: () => void;
    },
    now = Date.now()
  ): Promise<LoginFinishOutcomeV3> {
    if (
      !body ||
      typeof body.challengeId !== 'string' ||
      typeof body.iv !== 'string' ||
      typeof body.ct !== 'string'
    ) {
      // RT-V3-P4-03: Bare 404 prevents unauthenticated endpoint fingerprinting
      return { ok: false, status: 404, bareNotFound: true, code: 'NOT_FOUND', message: '' };
    }

    this.sweepCompletedFinishCache(now);
    const ch = this.pendingChallenges.get(body.challengeId);
    // Strictly single-use: delete immediately regardless of outcome!
    this.pendingChallenges.delete(body.challengeId);

    if (!ch) {
      // BRG-14: 15-second idempotency cache for dropped LTE/tunnel responses on /api/auth/login/finish
      const cached = this.completedFinishCache.get(body.challengeId);
      if (cached && now <= cached.expiresAt) {
        const reqDigest = crypto
          .createHash('sha256')
          .update(`${body.challengeId}|${body.iv}:${body.ct}`, 'utf8')
          .digest();
        if (
          reqDigest.length === cached.reqDigest.length &&
          crypto.timingSafeEqual(reqDigest, cached.reqDigest)
        ) {
          if (this.storage.isDeviceActive(cached.response.deviceId)) {
            return {
              ok: true,
              data: { ...cached.response },
            };
          }
          this.completedFinishCache.delete(body.challengeId);
        }
      }
      // RT-V3-P4-03: Unknown challengeId returns bare 404 (matches login/init scanner stealth)
      return { ok: false, status: 404, bareNotFound: true, code: 'NOT_FOUND', message: '' };
    }

    let verifierPwdKey: Buffer | null = null;
    try {
      if (now > ch.expiresAt) {
        return { ok: false, status: 404, code: 'CHALLENGE_EXPIRED', message: 'Login challenge expired.' };
      }

      const lock = this.checkLockoutStatus(now);
      if (lock) {
        return {
          ok: false,
          status: lock.status,
          code: lock.code,
          message: lock.message,
          retryAfterSec: lock.retryAfterSec,
          unlockAt: lock.unlockAt,
        };
      }

      const verifier = this.identity.getPasswordAuthVerifier();
      if (!verifier) {
        return {
          ok: false,
          status: 503,
          code: 'PASSWORD_NOT_CONFIGURED',
          message: 'Access password is not configured on the laptop yet.',
        };
      }
      verifierPwdKey = verifier.pwdKey;

      let decrypted: {
        pwdProof?: unknown;
        deviceName?: unknown;
        devicePubKey?: unknown;
        authScheme?: unknown;
        replaceOldestIfFull?: unknown;
      };
      try {
        const plain = decryptAes256GcmB64Url(
          ch.kReqWrap,
          body.iv,
          body.ct,
          `arl-login-req-v3|${ch.challengeId}`
        );
        decrypted = JSON.parse(plain) as typeof decrypted;
      } catch {
        return { ok: false, status: 401, code: 'DECRYPT_FAILED', message: 'Failed to decrypt login payload.' };
      }

      const providedProof = typeof decrypted.pwdProof === 'string' ? decrypted.pwdProof : '';
      const expectedProof = computeLoginPwdProofV3(verifierPwdKey, ch.transcript, ch.dh);
      if (!constantTimeEqualString(providedProof, expectedProof)) {
        // RT-V3-P4-02: Compute & persist lockout state SYNCHRONOUSLY BEFORE sleeping so parallel
        // pre-opened challenges can NEVER race past the 3/5/10 thresholds!
        const lockBaseNow = now + this.wrongPasswordDelayMs;
        const prev = this.getEffectiveLockState(now);
        const nextFailCount = prev.failCount + 1;
        this.storage.appendAudit('auth.v3_wrong_password', 'remote', `failCount=${nextFailCount}`);

        let failOutcome: LoginFinishOutcomeV3;
        if (nextFailCount >= 10) {
          const lockedUntil = lockBaseNow + LOGIN_V3_LOCK_10_MS;
          this.storage.setPasswordLoginLockState({
            failCount: nextFailCount,
            cooldownUntil: lockedUntil,
            lockedUntil,
          });
          this.clearPendingChallenges();
          if (this.enableToast) {
            fireWindowsSecurityToast(
              'Вход по паролю временно заблокирован на 24 часа после 10 неверных попыток.'
            );
          }
          failOutcome = {
            ok: false,
            status: 403,
            code: 'PASSWORD_LOGIN_LOCKED',
            message: 'Password login locked for 24h after 10 failed attempts.',
            retryAfterSec: Math.ceil(LOGIN_V3_LOCK_10_MS / 1000),
            unlockAt: lockedUntil,
          };
        } else if (nextFailCount >= 5) {
          const cooldownUntil = lockBaseNow + LOGIN_V3_COOLDOWN_5_MS;
          this.storage.setPasswordLoginLockState({
            failCount: nextFailCount,
            cooldownUntil,
            lockedUntil: 0,
          });
          this.clearPendingChallenges();
          if (this.enableToast) {
            fireWindowsSecurityToast(
              `Предупреждение безопасности: ${nextFailCount} неверных попыток входа по паролю.`
            );
          }
          failOutcome = {
            ok: false,
            status: 429,
            code: 'RATE_LIMITED',
            message: 'Too many wrong passwords. Please wait 15 minutes.',
            retryAfterSec: Math.ceil(LOGIN_V3_COOLDOWN_5_MS / 1000),
            unlockAt: cooldownUntil,
          };
        } else if (nextFailCount >= 3) {
          const cooldownUntil = lockBaseNow + LOGIN_V3_COOLDOWN_3_MS;
          this.storage.setPasswordLoginLockState({
            failCount: nextFailCount,
            cooldownUntil,
            lockedUntil: 0,
          });
          this.clearPendingChallenges();
          failOutcome = {
            ok: false,
            status: 429,
            code: 'RATE_LIMITED',
            message: 'Too many wrong passwords. Please wait 30 seconds.',
            retryAfterSec: Math.ceil(LOGIN_V3_COOLDOWN_3_MS / 1000),
            unlockAt: cooldownUntil,
          };
        } else {
          this.storage.setPasswordLoginLockState({
            failCount: nextFailCount,
            cooldownUntil: 0,
            lockedUntil: 0,
          });
          failOutcome = {
            ok: false,
            status: 401,
            code: 'INVALID_PASSWORD',
            message: 'Invalid access password.',
            attemptsRemaining: Math.max(0, 3 - nextFailCount),
          };
        }

        // Mandatory 1,000 ms delay AFTER persisting state & burning queued challenges (RT-V3-01 + RT-V3-P4-02)
        if (this.wrongPasswordDelayMs > 0) {
          await new Promise((r) => setTimeout(r, this.wrongPasswordDelayMs));
        }
        return failOutcome;
      }

      // Password proof verified! Immediately clear any accumulated failure counter.
      this.storage.resetPasswordLoginLockState();

      if (
        decrypted.authScheme !== 'ecdsa_p256_v2' ||
        typeof decrypted.devicePubKey !== 'string' ||
        !decrypted.devicePubKey.trim()
      ) {
        return { ok: false, status: 400, code: 'INVALID_DEVICE_KEY', message: 'ECDSA P-256 public key is required.' };
      }

      const cleanPubB64 = decrypted.devicePubKey.trim();
      try {
        validateEcP256SpkiPublicKey(cleanPubB64);
      } catch {
        return {
          ok: false,
          status: 400,
          code: 'INVALID_DEVICE_KEY',
          message: 'Invalid ECDSA P-256 SPKI public key.',
        };
      }

      // RT-V3-05: Handle maxPairedDevices (default 3) with explicit LRU confirmation
      let evictedDeviceId: string | null = null;
      if (this.storage.countActiveV2Devices() >= this.maxPairedDevices) {
        const oldest = this.storage.findOldestActiveV2Device();
        if (decrypted.replaceOldestIfFull !== true || !oldest) {
          return {
            ok: false,
            status: 403,
            code: 'DEVICE_LIMIT',
            maxDevices: this.maxPairedDevices,
            oldestDeviceId: oldest?.deviceId,
            oldestDeviceName: oldest?.deviceName ?? 'Unknown Device',
            message: `Maximum paired devices (${this.maxPairedDevices}) reached.`,
          };
        }
        this.storage.revokeDevice(oldest.deviceId);
        this.identity.evictDeviceDiscKeyCache(oldest.deviceId);
        ctx.onDeviceEvicted(oldest.deviceId);
        evictedDeviceId = oldest.deviceId;
        this.storage.appendAudit(
          'auth.v3_lru_evicted',
          'remote',
          `evicted=${oldest.deviceId} name=${oldest.deviceName}`
        );
        if (this.enableToast) {
          fireWindowsSecurityToast(
            `Заменено старое устройство (${normalizePairingDeviceName(oldest.deviceName)}) при входе нового телефона.`
          );
        }
      }

      const deviceName = normalizePairingDeviceName(
        typeof decrypted.deviceName === 'string' ? decrypted.deviceName : 'Android Device'
      );
      const deviceId = `dev_${crypto.randomBytes(8).toString('hex')}`;
      const deviceDiscKeyRaw = crypto.randomBytes(32);
      const discKeyDpapi = this.identity.protectDeviceDiscKey(deviceId, deviceDiscKeyRaw);

      const rec: PairedDeviceRecord = {
        deviceId,
        deviceName,
        tokenHash: hashBearerToken(`v2:${deviceId}:${cleanPubB64}`),
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: cleanPubB64,
        discKeyDpapi,
        createdAt: now,
        revokedAt: null,
      };
      this.storage.saveDevice(rec);
      this.storage.appendAudit('auth.v3_login_completed', 'remote', `deviceId=${deviceId} name=${deviceName}`);

      let legacyRevokedCount = 0;
      if (!this.allowLegacyBearerV1) {
        legacyRevokedCount = this.storage.revokeLegacyBearerDevices();
        if (legacyRevokedCount > 0) {
          this.storage.appendAudit('auth.v1_sunset', 'system', `revokedLegacyCount=${legacyRevokedCount}`);
          ctx.onLegacyRevoked();
        }
      }

      // RT-R1-11: Capture epoch before awaiting syncDiscovery so clearPendingChallenges() during password change/clear
      // prevents a stale mid-flight finish from populating completedFinishCache.
      const finishEpoch = this.finishCacheEpoch;
      const synced = await ctx.syncDiscovery();
      const respPlain: EnrollFinishPlainResponse = {
        deviceId,
        serverName: this.serverName,
        serverIdPub: this.identity.getServerIdPubSpkiB64(),
        discoveryUrl: synced.discoveryUrl,
        deviceDiscKey: deviceDiscKeyRaw.toString('base64url'),
        lanUrl: ctx.lanUrl,
        lanSpkiSha256: ctx.lanSpkiSha256,
        discoverySeq: synced.discoverySeq,
      };
      deviceDiscKeyRaw.fill(0);

      // RT-V3-02: Hybrid K_resp_wrap = HKDF(DH || pwdKey, SHA-256(loginTranscript), "login-resp-aes256gcm", 32)
      const kRespWrap = deriveLoginRespWrapKeyV3(ch.dh, verifierPwdKey, ch.transcript);
      let encryptedResp: { iv: string; ct: string };
      try {
        encryptedResp = encryptAes256GcmB64Url(
          kRespWrap,
          JSON.stringify(respPlain),
          `arl-login-resp-v3|${ch.challengeId}`
        );
      } finally {
        kRespWrap.fill(0);
      }

      if (this.enableToast) {
        fireWindowsEnrollmentToast(deviceName);
      }

      const finishData = {
        iv: encryptedResp.iv,
        ct: encryptedResp.ct,
        deviceId,
        deviceName,
        evictedDeviceId,
        legacyRevokedCount,
      };

      // Cache successful finish response for 15s (max 32 entries) so transient LTE retries recover cleanly
      if (finishEpoch === this.finishCacheEpoch && this.storage.isDeviceActive(deviceId)) {
        while (this.completedFinishCache.size >= LOGIN_V3_FINISH_CACHE_MAX) {
          const oldestKey = this.completedFinishCache.keys().next().value;
          if (oldestKey === undefined) break;
          this.completedFinishCache.delete(oldestKey);
        }
        this.completedFinishCache.set(ch.challengeId, {
          reqDigest: crypto
            .createHash('sha256')
            .update(`${body.challengeId}|${body.iv}:${body.ct}`, 'utf8')
            .digest(),
          expiresAt: now + LOGIN_V3_FINISH_CACHE_TTL_MS,
          response: { ...finishData },
        });
      }

      return {
        ok: true,
        data: finishData,
      };
    } finally {
      ch.dh.fill(0);
      ch.kReqWrap.fill(0);
      if (verifierPwdKey) verifierPwdKey.fill(0);
    }
  }

  private sweepExpiredChallenges(now: number): void {
    for (const [id, ch] of this.pendingChallenges) {
      if (now > ch.expiresAt) {
        ch.dh.fill(0);
        ch.kReqWrap.fill(0);
        this.pendingChallenges.delete(id);
      }
    }
  }

  private sweepExpiredNonces(now: number): void {
    for (const [nonce, ts] of this.seenInitNonces) {
      if (now - ts >= LOGIN_V3_NONCE_TTL_MS) {
        this.seenInitNonces.delete(nonce);
      }
    }
  }
}

// =========================================================================
// Legacy v1 Pairing Manager (Opt-In Only — Disabled by Default in v0.2.0)
// =========================================================================

/**
 * Deterministic 6-digit SAS code shared 1-to-1 between Bridge and Android (RT-CODE-2 / QA-B1).
 */
export function computeDeterministicSasCode(pairCode: string, deviceName: string): string {
  const normalizedDevice = normalizePairingDeviceName(deviceName);
  const sasHash = crypto
    .createHash('sha256')
    .update(`${pairCode.trim()}|${normalizedDevice}`, 'utf8')
    .digest();
  const sasNum = sasHash.readUInt32BE(0) % 1_000_000;
  return String(sasNum).padStart(6, '0');
}

export interface ActivePairingSession {
  pairCode: string;
  createdAt: number;
  expiresAt: number;
  failedAttempts: number;
  autoConfirmLoopbackOnly: boolean;
  confirmCallback?: (info: { deviceName: string; sasCode: string }) => Promise<boolean>;
}

export interface PairingSuccessResult {
  deviceId: string;
  token: string;
  sasCode: string;
  serverName: string;
}

export class PairingManager {
  private active: ActivePairingSession | null = null;

  constructor(
    private readonly storage: BridgeStorage,
    private readonly serverName: string
  ) {}

  startPairingWindow(options?: {
    ttlMs?: number;
    autoConfirmLoopbackOnly?: boolean;
    confirmCallback?: (info: { deviceName: string; sasCode: string }) => Promise<boolean>;
  }): { pairCode: string; expiresAt: number } {
    const pairCode = crypto.randomBytes(16).toString('base64url');
    const now = Date.now();
    const expiresAt = now + (options?.ttlMs ?? PAIRING_TTL_MS);
    this.active = {
      pairCode,
      createdAt: now,
      expiresAt,
      failedAttempts: 0,
      autoConfirmLoopbackOnly: Boolean(options?.autoConfirmLoopbackOnly),
      confirmCallback: options?.confirmCallback,
    };
    this.storage.appendAudit('pair.started', 'operator', '90s pairing window opened');
    return { pairCode, expiresAt };
  }

  cancelPairingWindow(): void {
    this.active = null;
  }

  isPairingActive(now = Date.now()): boolean {
    if (!this.active) return false;
    if (now > this.active.expiresAt) {
      this.active = null;
      return false;
    }
    return true;
  }

  async handlePairRequest(
    pairCode: string,
    deviceNameRaw: string,
    isLoopbackRemote: boolean
  ): Promise<{ ok: true; data: PairingSuccessResult } | { ok: false; status: number; code: string; message: string }> {
    if (!this.isPairingActive()) {
      return { ok: false, status: 404, code: 'PAIRING_INACTIVE', message: 'Pairing mode is not active.' };
    }
    const session = this.active!;

    if (typeof pairCode !== 'string' || !pairCode.trim()) {
      session.failedAttempts += 1;
      if (session.failedAttempts >= PAIRING_MAX_ATTEMPTS) this.active = null;
      return { ok: false, status: 401, code: 'INVALID_PAIR_CODE', message: 'Invalid pairing code.' };
    }

    const matched = constantTimeEqualString(pairCode.trim(), session.pairCode);
    if (!matched) {
      session.failedAttempts += 1;
      this.storage.appendAudit('pair.failed', 'remote', `attempt=${session.failedAttempts}`);
      if (session.failedAttempts >= PAIRING_MAX_ATTEMPTS) {
        this.active = null;
      }
      return { ok: false, status: 401, code: 'INVALID_PAIR_CODE', message: 'Invalid pairing code.' };
    }

    this.active = null;

    const deviceName = normalizePairingDeviceName(deviceNameRaw);
    const sasCode = computeDeterministicSasCode(session.pairCode, deviceName);

    let confirmed = false;
    if (session.autoConfirmLoopbackOnly && isLoopbackRemote) {
      confirmed = true;
    } else if (session.confirmCallback) {
      confirmed = await session.confirmCallback({ deviceName, sasCode });
    } else {
      confirmed = false;
    }

    if (!confirmed) {
      this.storage.appendAudit('pair.rejected_sas', 'operator', `device=${deviceName}`);
      return { ok: false, status: 403, code: 'SAS_REJECTED', message: 'Pairing was rejected on the laptop.' };
    }

    const deviceId = `dev_${crypto.randomBytes(8).toString('hex')}`;
    const token = crypto.randomBytes(32).toString('base64url');
    const rec: PairedDeviceRecord = {
      deviceId,
      deviceName,
      tokenHash: hashBearerToken(token),
      authScheme: 'bearer_v1',
      devicePubKey: null,
      discKeyDpapi: null,
      createdAt: Date.now(),
      revokedAt: null,
    };
    this.storage.saveDevice(rec);
    this.storage.appendAudit('pair.completed', 'operator', `deviceId=${deviceId} name=${deviceName}`);

    return {
      ok: true,
      data: {
        deviceId,
        token,
        sasCode,
        serverName: this.serverName,
      },
    };
  }
}

export function extractBearerToken(req: http.IncomingMessage): string | null {
  const header = req.headers.authorization;
  if (!header || typeof header !== 'string') return null;
  const m = header.match(/^Bearer\s+([A-Za-z0-9._~+/=-]{20,})$/);
  return m ? m[1] : null;
}

export interface LanTlsBundle {
  keyPem: string;
  certPem: string;
  lanSpkiSha256: string;
}

function validateLanTlsPair(keyPem: string, certPem: string): { x509: crypto.X509Certificate } {
  const x509 = new crypto.X509Certificate(certPem);
  const privKey = crypto.createPrivateKey(keyPem);
  const derivedPubSpki = crypto.createPublicKey(privKey).export({ type: 'spki', format: 'der' });
  const certPubSpki = x509.publicKey.export({ type: 'spki', format: 'der' });
  if (!Buffer.from(derivedPubSpki).equals(Buffer.from(certPubSpki))) {
    throw new Error('LAN TLS private key does not match certificate public key.');
  }
  const validToMs = Date.parse(x509.validTo);
  if (!Number.isFinite(validToMs) || validToMs <= Date.now() + 7 * 24 * 60 * 60 * 1000) {
    throw new Error('LAN TLS certificate is expired or nearing expiry.');
  }
  return { x509 };
}

/**
 * Loads or generates a self-signed LAN TLS certificate and computes its exact
 * SPKI SHA-256 fingerprint (`sha256/<base64>`) for `lanHttpClient` single-cert pinning (RT-05).
 * FRT-06: Validates existing PEMs (X509Certificate + private key match + expiry) inside try/catch
 * and atomically regenerates if 0-byte, truncated, corrupted, mismatched, or expired.
 */
export function ensureLanTlsCert(dataDir: string, lanIp?: string): LanTlsBundle {
  const keyPath = path.join(dataDir, 'lan-tls.key');
  const certPath = path.join(dataDir, 'lan-tls.crt');
  let keyPem = '';
  let certPem = '';
  let validX509: crypto.X509Certificate | null = null;

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    try {
      const candidateKey = fs.readFileSync(keyPath, 'utf8');
      const candidateCert = fs.readFileSync(certPath, 'utf8');
      if (candidateKey.trim() && candidateCert.trim()) {
        const checked = validateLanTlsPair(candidateKey, candidateCert);
        keyPem = candidateKey;
        certPem = candidateCert;
        validX509 = checked.x509;
      }
    } catch (err) {
      console.warn(
        `[security] Existing LAN TLS certificate/key invalid (${(err as Error).message}); regenerating atomically.`
      );
    }
  }

  if (!validX509) {
    const altNames: { type: number; value?: string; ip?: string }[] = [
      { type: 2, value: 'localhost' },
      { type: 7, ip: '127.0.0.1' },
    ];
    if (lanIp && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(lanIp)) {
      altNames.push({ type: 7, ip: lanIp });
    }
    const pems = selfsigned.generate(
      [{ name: 'commonName', value: 'Antigravity Remote Lite LAN' }],
      {
        days: 365,
        algorithm: 'sha256',
        keySize: 2048,
        extensions: [{ name: 'subjectAltName', altNames }],
      }
    );
    keyPem = pems.private;
    certPem = pems.cert;
    validX509 = new crypto.X509Certificate(certPem);
    writeFileAtomicWithRetrySync(keyPath, keyPem, { mode: 0o600 });
    writeFileAtomicWithRetrySync(certPath, certPem, { mode: 0o644 });
  }

  const spkiDer = validX509.publicKey.export({ type: 'spki', format: 'der' });
  const lanSpkiSha256 = `sha256/${crypto.createHash('sha256').update(spkiDer).digest('base64')}`;

  return { keyPem, certPem, lanSpkiSha256 };
}
