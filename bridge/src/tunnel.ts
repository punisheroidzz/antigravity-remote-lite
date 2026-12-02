import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { detectAllPrivateLanIpv4s, getDefaultDataDir, loadBridgeConfig } from './config.js';
import { renameWithRetrySync } from './e2ee.js';
import { isAutomatedTestEnvironment } from './security.js';

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));

const TRYCLOUDFLARE_URL_REGEX = /https:\/\/([a-z0-9-]+\.trycloudflare\.com)\b/i;
const STRICT_MULTI_LABEL_HOSTNAME_REGEX =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
// W3 / RT-V107-10: Strict alphabetic or punycode TLD rejects decimal, octal (0177.0.0.1), and hex (0x7f...) IPv4 literals
const STRICT_VALID_TLD_REGEX = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59}[a-z0-9])$/;

export function isValidPublicTunnelHostname(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase();
  const withoutScheme = trimmed.replace(/^https?:\/\//, '');
  const cleanHost = withoutScheme.endsWith('/') ? withoutScheme.slice(0, -1) : withoutScheme;
  if (!cleanHost || cleanHost.length > 253 || !STRICT_MULTI_LABEL_HOSTNAME_REGEX.test(cleanHost)) {
    return null;
  }
  const lastDot = cleanHost.lastIndexOf('.');
  const tld = lastDot >= 0 ? cleanHost.slice(lastDot + 1) : '';
  if (!STRICT_VALID_TLD_REGEX.test(tld)) {
    return null;
  }
  return cleanHost;
}
export const TUNNEL_PROBE_HEADER = 'x-arl-tunnel-probe';
export const TUNNEL_ENSURE_HEALTHY_THROTTLE_MS = 25_000;
export const TUNNEL_STARTUP_GRACE_MS = 45_000;
const STARTUP_INITIAL_DNS_SETTLE_MS = 1_500;
const CONNECTIVITY_PROBE_TIMEOUT_MS = 2_500;
const WAKE_CONNECTIVITY_MAX_WAIT_MS = 10_000;
const WAKE_CONNECTIVITY_POLL_MS = 2_000;

export type TunnelHealthProbeStatus = 'alive' | 'dead' | 'inconclusive';

export interface StartedTunnel {
  url: string;
  hostname: string;
  isProcessAlive: () => boolean;
  stop: () => Promise<void>;
}

/**
 * Fast IP-literal HTTPS connectivity check (zero system-DNS dependency).
 * Uses Cloudflare 1.1.1.1 trace first, with Google 8.8.8.8 DoH fallback.
 */
export async function checkInternetConnectivity(
  fetchImpl: typeof fetch = fetch,
  timeoutMs = CONNECTIVITY_PROBE_TIMEOUT_MS
): Promise<boolean> {
  try {
    const traceResp = await fetchImpl('https://1.1.1.1/cdn-cgi/trace', {
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (traceResp.status > 0 && traceResp.status < 500) {
      return true;
    }
  } catch {
    // Fallback to 8.8.8.8 DoH below
  }

  try {
    const dohResp = await fetchImpl('https://8.8.8.8/resolve?name=cloudflare.com&type=A', {
      headers: { Accept: 'application/dns-json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    return dohResp.ok;
  } catch {
    return false;
  }
}

/**
 * Probes Quick Tunnel health using positive-evidence-only death detection (v1.0.7 DPI-safe).
 *
 * - Returns `'dead'` ONLY on positive evidence of tunnel death:
 *   (a) valid HTTP 200 DoH JSON with `Status === 3` (NXDOMAIN) or `Status === 0` with empty `Answer`
 *       (after cross-checking the secondary DoH resolver against stale negative cache), OR
 *   (b) TLS-verified HTTPS response from Cloudflare edge returning `530` or `404` on `/api/health`.
 * - Returns `'alive'` when direct HTTPS reaches the Bridge (`< 500`, not `404`) or DoH confirms
 *   `Status === 0` with non-empty `Answer` while direct HTTPS is reset/timed out by ISP DPI.
 * - Returns `'inconclusive'` when BOTH DoH and direct HTTPS fail with network/TLS/timeout errors
 *   (e.g. ISP DPI blocking PC-side probes), DoH returns `SERVFAIL`/`REFUSED`/non-DNS JSON,
 *   or direct HTTPS returns transient `502`/`503`/`504`/`52x`.
 */
export async function probeQuickTunnelHealth(
  hostname: string,
  fetchImpl: typeof fetch = fetch,
  probeToken?: string
): Promise<TunnelHealthProbeStatus> {
  // W3 / RT-V107-03 / RT-V107-10: Strict multi-label DNS hostname + alphabetic/punycode TLD check
  const cleanHost = isValidPublicTunnelHostname(hostname);
  if (!cleanHost) {
    return 'dead';
  }

  let dohConfirmedAlive = false;
  let dohReportedDead = false;
  const dohEndpoints = [
    `https://8.8.8.8/resolve?name=${encodeURIComponent(cleanHost)}&type=A`,
    `https://1.1.1.1/dns-query?name=${encodeURIComponent(cleanHost)}&type=A`,
  ];

  for (const dohUrl of dohEndpoints) {
    try {
      const dohResp = await fetchImpl(dohUrl, {
        headers: { Accept: 'application/dns-json' },
        redirect: 'manual',
        signal: AbortSignal.timeout(4_000),
      });
      if (dohResp.ok) {
        const data = (await dohResp.json()) as { Status?: unknown; Answer?: unknown };
        if (typeof data?.Status !== 'number') {
          continue;
        }
        if (data.Status === 0 && Array.isArray(data.Answer) && data.Answer.length > 0) {
          dohConfirmedAlive = true;
          dohReportedDead = false;
          break;
        }
        if (
          data.Status === 3 ||
          (data.Status === 0 && (!Array.isArray(data.Answer) || data.Answer.length === 0))
        ) {
          dohReportedDead = true;
          // Cross-check secondary DoH resolver in case the first holds a stale negative cache
        }
        // Status 2 (SERVFAIL) / 5 (REFUSED) are transient resolver errors, not tunnel death
      }
    } catch {
      // Network error / timeout / TLS reset (common under ISP DPI) — inconclusive
    }
  }

  // W2 / BRG-08: Always run direct HTTPS `/api/health` even when DoH reported NXDOMAIN so a live
  // 2xx/401 response from our Bridge overrides stale/poisoned DoH negative cache to `'alive'`.
  try {
    const probe = await fetchImpl(`https://${cleanHost}/api/health`, {
      ...(probeToken ? { headers: { [TUNNEL_PROBE_HEADER]: probeToken } } : {}),
      redirect: 'manual',
      signal: AbortSignal.timeout(5_000),
    });
    if (probe.status === 530 || probe.status === 404) {
      return 'dead';
    }
    if (probe.status >= 300 && probe.status < 400) {
      // RT-V107-03: Never follow redirects and never treat 3xx as alive
      return dohReportedDead && !dohConfirmedAlive ? 'dead' : 'inconclusive';
    }
    if (probe.status > 0 && probe.status < 500) {
      return 'alive';
    }
    // Transient 500/502/503/504/52x is NOT positive evidence of death unless DoH already reported dead
    return dohReportedDead && !dohConfirmedAlive ? 'dead' : 'inconclusive';
  } catch {
    if (dohReportedDead && !dohConfirmedAlive) {
      return 'dead';
    }
    // Outbound ISP DPI throttling/reset on *.trycloudflare.com MUST NOT kill a live cloudflared.exe
    return dohConfirmedAlive ? 'alive' : 'inconclusive';
  }
}

export async function isQuickTunnelHealthy(
  hostname: string,
  fetchImpl: typeof fetch = fetch,
  probeToken?: string
): Promise<boolean> {
  return (await probeQuickTunnelHealth(hostname, fetchImpl, probeToken)) !== 'dead';
}

function killProcessTree(child: ChildProcess | null): void {
  if (!child || child.exitCode !== null) return;
  try {
    child.kill('SIGTERM');
  } catch {}
  if (process.platform === 'win32' && child.pid) {
    try {
      execFileSync('taskkill', ['/F', '/T', '/PID', String(child.pid)], {
        stdio: 'ignore',
        windowsHide: true,
      });
    } catch {}
  }
}

export function getManagedCloudflaredPath(): string {
  return path.join(getDefaultDataDir(), 'bin', 'cloudflared.exe');
}

export function resolveCloudflaredBinary(): string {
  if (process.env.CLOUDFLARED_PATH && fs.existsSync(process.env.CLOUDFLARED_PATH)) {
    return process.env.CLOUDFLARED_PATH;
  }
  const candidates = [
    path.resolve(MODULE_DIR, '..', '..', 'bin', 'cloudflared.exe'),
    path.resolve(MODULE_DIR, '..', 'bin', 'cloudflared.exe'),
    getManagedCloudflaredPath(),
    path.join(process.env.ProgramFiles || 'C:\\Program Files', 'cloudflared', 'cloudflared.exe'),
    path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'cloudflared', 'cloudflared.exe'),
    path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WinGet', 'Links', 'cloudflared.exe'),
  ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return 'cloudflared';
}

function isCommandInWindowsPath(cmd: string): boolean {
  try {
    execFileSync('where.exe', [cmd], { stdio: 'ignore', windowsHide: true });
    return true;
  } catch {
    return false;
  }
}

let cloudflaredBootstrapPromise: Promise<string> | null = null;

/**
 * Ensures `cloudflared.exe` is available on Windows. If not installed on the user's PC,
 * automatically downloads the official standalone Cloudflare release binary into
 * `%LOCALAPPDATA%\antigravity-remote-lite\bin\cloudflared.exe` (verified PE header & size).
 */
export async function ensureCloudflaredBinary(fetchImpl: typeof fetch = fetch): Promise<string> {
  const resolved = resolveCloudflaredBinary();
  if (resolved !== 'cloudflared' || process.platform !== 'win32' || isAutomatedTestEnvironment()) {
    return resolved;
  }
  if (isCommandInWindowsPath('cloudflared')) {
    return 'cloudflared';
  }
  if (cloudflaredBootstrapPromise) {
    return cloudflaredBootstrapPromise;
  }

  cloudflaredBootstrapPromise = (async () => {
    try {
      const targetPath = getManagedCloudflaredPath();
      if (fs.existsSync(targetPath)) return targetPath;
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      const assetName =
        process.arch === 'ia32' ? 'cloudflared-windows-386.exe' : 'cloudflared-windows-amd64.exe';
      const downloadUrl = `https://github.com/cloudflare/cloudflared/releases/latest/download/${assetName}`;
      const resp = await fetchImpl(downloadUrl, {
        redirect: 'follow',
        signal: AbortSignal.timeout(90_000),
      });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} downloading ${assetName}`);
      }
      const buf = Buffer.from(await resp.arrayBuffer());
      // Sanity check: Windows PE MZ signature ("MZ") and > 5 MiB binary size
      if (buf.length < 5 * 1024 * 1024 || buf[0] !== 0x4d || buf[1] !== 0x5a) {
        throw new Error('Downloaded cloudflared binary failed PE validation.');
      }
      const tmpPart = `${targetPath}.${process.pid}.part`;
      fs.writeFileSync(tmpPart, buf);
      renameWithRetrySync(tmpPart, targetPath);
      return targetPath;
    } finally {
      cloudflaredBootstrapPromise = null;
    }
  })();

  return cloudflaredBootstrapPromise;
}

/**
 * Spawns a Cloudflare Quick Tunnel pointing strictly at the local Bridge URL
 * (`shell: false, windowsHide: true`) and resolves once the `trycloudflare.com`
 * HTTPS endpoint is assigned.
 */
export async function startCloudflareQuickTunnel(
  localTargetUrl: string,
  options?: { timeoutMs?: number; noTlsVerify?: boolean; probeToken?: string }
): Promise<StartedTunnel> {
  const bin = await ensureCloudflaredBinary();
  // Force --protocol http2 (TCP/TLS 443) so UDP QUIC throttling never blocks registration
  const args = ['tunnel', '--url', localTargetUrl, '--no-autoupdate', '--protocol', 'http2'];
  if (options?.noTlsVerify) {
    args.push('--no-tls-verify');
  }

  const child = spawn(bin, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: false,
    windowsHide: true,
  });

  const timeoutMs = options?.timeoutMs ?? 30_000;

  return new Promise<StartedTunnel>((resolve, reject) => {
    let settled = false;
    let detectedHostname: string | null = null;
    let edgeRegistered = false;
    const recentStderr: string[] = [];

    let timer: NodeJS.Timeout | null = setTimeout(() => {
      if (settled) return;
      settled = true;
      killProcessTree(child);
      reject(
        new Error(
          `Timed out waiting for cloudflared tunnel URL/registration. Recent log: ${recentStderr.slice(-3).join(' | ')}`
        )
      );
    }, timeoutMs);

    const clearOuterTimer = () => {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    };

    let verifyingDns = false;
    const tryComplete = () => {
      if (settled || verifyingDns || !detectedHostname || !edgeRegistered) return;
      verifyingDns = true;
      // BRG-19: Once edge registration succeeded, clear the startup registration timer so a slow
      // initial registration is never killed mid-way through the 15s DNS verification settle loop.
      clearOuterTimer();
      const host = detectedHostname;
      void (async () => {
        // Brief settle pause before first DoH query to avoid poisoning recursive negative NXDOMAIN cache
        await new Promise((r) => setTimeout(r, STARTUP_INITIAL_DNS_SETTLE_MS));
        if (settled) return;
        const deadline = Date.now() + 15_000;
        while (!settled && Date.now() < deadline) {
          const status = await probeQuickTunnelHealth(host, fetch, options?.probeToken);
          // Break on 'alive' OR 'inconclusive' (PC-side DPI blocks probes even though cloudflared registered)
          if (status !== 'dead') break;
          await new Promise((r) => setTimeout(r, 1000));
        }
        if (settled) return;
        settled = true;
        clearOuterTimer();
        resolve({
          url: `https://${host}`,
          hostname: host,
          isProcessAlive: () => child.exitCode === null && !child.killed,
          stop: async () => {
            killProcessTree(child);
          },
        });
      })();
    };

    const inspectLine = (line: string) => {
      if (settled) return;
      if (recentStderr.length < 40) recentStderr.push(line.slice(0, 200));
      const m = line.match(TRYCLOUDFLARE_URL_REGEX);
      if (m && !detectedHostname) {
        detectedHostname = m[1].toLowerCase();
      }
      if (line.includes('Registered tunnel connection')) {
        edgeRegistered = true;
      }
      tryComplete();
    };

    if (child.stdout) {
      readline.createInterface({ input: child.stdout }).on('line', inspectLine);
    }
    if (child.stderr) {
      readline.createInterface({ input: child.stderr }).on('line', inspectLine);
    }

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearOuterTimer();
      reject(new Error(`Failed to launch cloudflared (${bin}): ${err.message}`));
    });

    child.on('exit', (code) => {
      if (settled) return;
      settled = true;
      clearOuterTimer();
      reject(new Error(`cloudflared exited early (code=${code}). ${recentStderr.slice(-3).join(' | ')}`));
    });
  });
}

/**
 * Spawns a Named Cloudflare Tunnel using `tunnelToken` passed strictly via `TUNNEL_TOKEN` env var
 * (NEVER CLI argv, preventing `Win32_Process.CommandLine` token exposure) bound to a static hostname.
 */
export async function startCloudflareNamedTunnel(
  tunnelToken: string,
  pinnedHostname: string,
  options?: { timeoutMs?: number }
): Promise<StartedTunnel> {
  const cleanHost = isValidPublicTunnelHostname(pinnedHostname);
  if (!cleanHost) {
    throw new Error('Invalid pinned tunnelHostname for named Cloudflare tunnel.');
  }
  const cleanToken = tunnelToken.trim();
  if (!cleanToken || /\s/.test(cleanToken)) {
    throw new Error('Invalid Cloudflare named tunnel token.');
  }
  const bin = await ensureCloudflaredBinary();
  const child = spawn(bin, ['tunnel', '--no-autoupdate', '--protocol', 'http2', 'run'], {
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: false,
    windowsHide: true,
    env: { ...process.env, TUNNEL_TOKEN: cleanToken },
  });
  const timeoutMs = options?.timeoutMs ?? 30_000;
  const scrubTokenLine = (raw: string): string => {
    let out = raw;
    if (cleanToken && out.includes(cleanToken)) {
      out = out.split(cleanToken).join('<redacted-token>');
    }
    out = out.replace(/\bTUNNEL_TOKEN\s*[:=]\s*\S+/gi, 'TUNNEL_TOKEN=<redacted-secret>');
    out = out.replace(
      /(?<![A-Za-z0-9+/=_-])eyJ(?:hIjoi|0Ijoi|zIjoi)[A-Za-z0-9+/=_-]{48,512}(?![A-Za-z0-9+/=_-])/g,
      '<redacted-token>'
    );
    return out;
  };
  return new Promise<StartedTunnel>((resolve, reject) => {
    let settled = false;
    const recentStderr: string[] = [];
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      killProcessTree(child);
      reject(
        new Error(
          `Timed out waiting for named Cloudflare tunnel registration: ${recentStderr.slice(-3).join(' | ')}`
        )
      );
    }, timeoutMs);
    const onLine = (line: string) => {
      if (settled) return;
      if (recentStderr.length < 40) recentStderr.push(scrubTokenLine(line).slice(0, 200));
      if (/Registered tunnel connection/i.test(line)) {
        settled = true;
        clearTimeout(timer);
        resolve({
          url: `https://${cleanHost}`,
          hostname: cleanHost,
          isProcessAlive: () => child.exitCode === null && !child.killed,
          stop: async () => {
            killProcessTree(child);
          },
        });
      }
    };
    if (child.stdout) readline.createInterface({ input: child.stdout }).on('line', onLine);
    if (child.stderr) readline.createInterface({ input: child.stderr }).on('line', onLine);
    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`Failed to launch named cloudflared (${bin}): ${scrubTokenLine(err.message)}`));
    });
    child.on('exit', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`Named cloudflared exited early (code=${code ?? 'signal'})`));
    });
  });
}

export const TUNNEL_RETRY_BACKOFF_MS = [3_000, 6_000, 12_000, 25_000, 45_000] as const;
export const EARLY_WAKEUP_BACKOFF_THRESHOLD_MS = 8_000;

export interface ManagedQuickTunnelOptions {
  noTlsVerify?: boolean;
  /** Ephemeral per-process probe token sent on `/api/health` checks so watchdog never increments UnauthenticatedRateLimiter (RT-P1-07). */
  probeToken?: string;
  onTunnelReady: (tunnel: StartedTunnel) => Promise<void> | void;
  startTunnelFn?: (
    localTargetUrl: string,
    options?: { timeoutMs?: number; noTlsVerify?: boolean; probeToken?: string }
  ) => Promise<StartedTunnel>;
  isHealthyFn?: (hostname: string) => Promise<boolean>;
  checkConnectivityFn?: () => Promise<boolean>;
  detectLanIpsFn?: () => string[];
  sleepFn?: (ms: number) => Promise<void>;
  nowMs?: () => number;
  watchdogIntervalMs?: number;
  ensureHealthyThrottleMs?: number;
  startupGraceMs?: number;
}

export class ManagedQuickTunnelSupervisor {
  private current: StartedTunnel | null = null;
  private rotatingPromise: Promise<StartedTunnel> | null = null;
  private watchdogTimer: NodeJS.Timeout | null = null;
  private sleepDetectorTimer: NodeJS.Timeout | null = null;
  private readonly startTunnelFn: (
    localTargetUrl: string,
    options?: { timeoutMs?: number; noTlsVerify?: boolean; probeToken?: string }
  ) => Promise<StartedTunnel>;
  private readonly isHealthyFn: (hostname: string) => Promise<boolean>;
  private readonly checkConnectivityFn: () => Promise<boolean>;
  private readonly detectLanIpsFn: () => string[];
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly nowMs: () => number;
  private readonly watchdogIntervalMs: number;
  private readonly ensureHealthyThrottleMs: number;
  private readonly startupGraceMs: number;
  private lastWatchdogTickAt: number;
  private lastSleepClockAt: number;
  private lastHealthProbeAt: number;
  private currentTunnelStartedAt = 0;
  private lastKnownLanIpSig: string;
  private consecutiveFailures = 0;
  private retryAttempt = 0;
  private nextRetryAt = 0;
  private wasOfflineDuringBackoff = false;
  private earlyWakeupChecking = false;
  private stopped = false;

  constructor(
    private readonly localTargetUrl: string,
    private readonly options: ManagedQuickTunnelOptions
  ) {
    this.startTunnelFn = options.startTunnelFn ?? startCloudflareQuickTunnel;
    this.isHealthyFn =
      options.isHealthyFn ?? ((host) => isQuickTunnelHealthy(host, fetch, options.probeToken));
    this.checkConnectivityFn =
      options.checkConnectivityFn ??
      (options.startTunnelFn ? async () => true : () => checkInternetConnectivity());
    this.detectLanIpsFn =
      options.detectLanIpsFn ??
      (options.startTunnelFn ? () => [] : detectAllPrivateLanIpv4s);
    this.sleepFn = options.sleepFn ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.watchdogIntervalMs = options.watchdogIntervalMs ?? 15_000;
    this.ensureHealthyThrottleMs = options.ensureHealthyThrottleMs ?? TUNNEL_ENSURE_HEALTHY_THROTTLE_MS;
    this.startupGraceMs = options.startupGraceMs ?? TUNNEL_STARTUP_GRACE_MS;
    const now = this.nowMs();
    this.lastWatchdogTickAt = now;
    this.lastSleepClockAt = now;
    this.lastHealthProbeAt = now;
    this.lastKnownLanIpSig = this.detectLanIpsFn().join(',');
  }

  private async waitForConnectivityOnWake(
    maxWaitMs = WAKE_CONNECTIVITY_MAX_WAIT_MS,
    pollIntervalMs = WAKE_CONNECTIVITY_POLL_MS
  ): Promise<boolean> {
    const start = this.nowMs();
    let waitedMs = 0;
    while (!this.stopped) {
      if (await this.checkConnectivityFn().catch(() => false)) {
        return true;
      }
      const elapsed = Math.max(this.nowMs() - start, waitedMs);
      if (elapsed >= maxWaitMs) {
        return false;
      }
      const waitMs = Math.min(pollIntervalMs, maxWaitMs - elapsed);
      await this.sleepFn(waitMs);
      waitedMs += waitMs;
    }
    return false;
  }

  /**
   * Public hook callable when BridgeServer observes a primary LAN NIC IP change.
   * Immediately wakes any pending retry backoff instead of waiting for backoff expiry.
   */
  notifyNetworkChanged(): void {
    if (this.stopped) return;
    this.lastKnownLanIpSig = this.detectLanIpsFn().join(',');
    if (this.nextRetryAt > 0 && !this.rotatingPromise) {
      this.retryAttempt = 0;
      this.nextRetryAt = 0;
      this.wasOfflineDuringBackoff = false;
      void this.rotateNow('network interface changed').catch(() => {});
    }
  }

  private async checkEarlyBackoffWakeup(): Promise<boolean> {
    if (this.stopped || this.rotatingPromise || this.earlyWakeupChecking) return false;
    const now = this.nowMs();
    const needsTunnel =
      !this.current || !this.current.isProcessAlive() || this.consecutiveFailures >= 2;
    if (!needsTunnel || this.nextRetryAt - now <= EARLY_WAKEUP_BACKOFF_THRESHOLD_MS) {
      return false;
    }

    this.earlyWakeupChecking = true;
    try {
      const curLanSig = this.detectLanIpsFn().join(',');
      if (curLanSig && curLanSig !== this.lastKnownLanIpSig) {
        this.lastKnownLanIpSig = curLanSig;
        this.retryAttempt = 0;
        this.nextRetryAt = 0;
        this.wasOfflineDuringBackoff = false;
        await this.rotateNow('early wakeup: LAN NIC IP changed').catch(() => {});
        return true;
      }

      const online = await this.checkConnectivityFn().catch(() => false);
      if (!online) {
        this.wasOfflineDuringBackoff = true;
        return false;
      }
      if (this.wasOfflineDuringBackoff) {
        this.wasOfflineDuringBackoff = false;
        this.retryAttempt = 0;
        this.nextRetryAt = 0;
        await this.rotateNow('early wakeup: internet connectivity restored', {
          connectivityAlreadyVerified: true,
        }).catch(() => {});
        return true;
      }
      return false;
    } finally {
      this.earlyWakeupChecking = false;
    }
  }

  async start(): Promise<StartedTunnel | null> {
    // QA-P0-TUNNEL-NONFATAL: Install watchdog & sleep timers FIRST so initial Cloudflare 503/429
    // NEVER crashes Bridge (LAN HTTPS TLS + UDP Rendezvous stay online and tunnel retries with backoff).
    const now = this.nowMs();
    this.lastWatchdogTickAt = now;
    this.lastSleepClockAt = now;
    this.lastHealthProbeAt = now;
    this.lastKnownLanIpSig = this.detectLanIpsFn().join(',');
    this.watchdogTimer = setInterval(() => {
      void this.runWatchdogCheck();
    }, this.watchdogIntervalMs);
    this.watchdogTimer.unref();

    // Fast 5s wall-clock jump detector + early backoff wakeup on connectivity return / NIC change
    this.sleepDetectorTimer = setInterval(() => {
      const cur = this.nowMs();
      const elapsed = cur - this.lastSleepClockAt;
      this.lastSleepClockAt = cur;
      if (this.stopped) return;
      if (elapsed > 20_000 && !this.rotatingPromise) {
        this.retryAttempt = 0;
        this.nextRetryAt = 0;
        this.wasOfflineDuringBackoff = false;
        void this.ensureHealthyNow({ fromWake: true }).catch(() => {});
        return;
      }
      void this.checkEarlyBackoffWakeup().catch(() => {});
    }, 5_000);
    this.sleepDetectorTimer.unref();

    try {
      return await this.rotateNow('initial startup');
    } catch {
      return null;
    }
  }

  getCurrent(): StartedTunnel | null {
    return this.current;
  }

  getRetryAttempt(): number {
    return this.retryAttempt;
  }

  getNextRetryAt(): number {
    return this.nextRetryAt;
  }

  /**
   * Guarantees the tunnel is genuinely alive right now (used before issuing a pairing QR,
   * on manual operator `[R]` refresh, or immediately after laptop wake-from-sleep).
   * Non-forced calls honor `startupGraceMs` (45s), `ensureHealthyThrottleMs` (25s), and retry backoff.
   */
  async ensureHealthyNow(opts?: { fromWake?: boolean; force?: boolean }): Promise<StartedTunnel> {
    if (this.rotatingPromise) return this.rotatingPromise;
    const now = this.nowMs();

    if (opts?.fromWake) {
      const online = await this.waitForConnectivityOnWake();
      if (!online) {
        this.wasOfflineDuringBackoff = true;
        if (!this.stopped) {
          this.nextRetryAt = this.nowMs() + TUNNEL_RETRY_BACKOFF_MS[0];
        }
        throw new Error('Internet connectivity not yet ready after wake.');
      }
    }

    if (this.current && this.current.isProcessAlive()) {
      // v1.0.7: Throttle non-forced on-demand checks (>= 25s) and respect startup DNS grace period
      if (!opts?.force && !opts?.fromWake) {
        if (
          this.currentTunnelStartedAt > 0 &&
          now - this.currentTunnelStartedAt < this.startupGraceMs
        ) {
          return this.current;
        }
        if (
          this.lastHealthProbeAt > 0 &&
          now - this.lastHealthProbeAt < this.ensureHealthyThrottleMs
        ) {
          return this.current;
        }
      }
      const ok = await this.isHealthyFn(this.current.hostname);
      this.lastHealthProbeAt = this.nowMs();
      if (ok) {
        this.consecutiveFailures = 0;
        return this.current;
      }
      if (!opts?.force && !opts?.fromWake && this.nowMs() < this.nextRetryAt) {
        return this.current;
      }
    } else if (!opts?.force && !opts?.fromWake && now < this.nextRetryAt) {
      // Do not bypass exponential retry backoff on non-forced callers while tunnel is absent
      throw new Error('Quick Tunnel retry backoff active.');
    }

    if (opts?.force) {
      this.nextRetryAt = 0;
    }

    return this.rotateNow(
      opts?.fromWake
        ? 'laptop woke from sleep with expired tunnel'
        : opts?.force
          ? 'manual operator refresh health check failed'
          : 'on-demand health check failed',
      { fromWake: opts?.fromWake, connectivityAlreadyVerified: Boolean(opts?.fromWake) }
    );
  }

  async runWatchdogCheck(): Promise<void> {
    if (this.stopped || this.rotatingPromise) return;
    const now = this.nowMs();
    const wokeFromSleep = now - this.lastWatchdogTickAt > 75_000;
    this.lastWatchdogTickAt = now;

    if (wokeFromSleep) {
      this.retryAttempt = 0;
      this.nextRetryAt = 0;
      this.wasOfflineDuringBackoff = false;
    }

    if (!this.current || !this.current.isProcessAlive()) {
      if (now < this.nextRetryAt) {
        await this.checkEarlyBackoffWakeup();
        return;
      }
      const reason = this.current ? 'cloudflared process exited' : 'backoff retry';
      await this.rotateNow(reason, { fromWake: wokeFromSleep }).catch(() => {});
      return;
    }

    // v1.0.7: Never kill a newly spawned live cloudflared.exe during initial DNS propagation grace period
    if (
      !wokeFromSleep &&
      this.currentTunnelStartedAt > 0 &&
      now - this.currentTunnelStartedAt < this.startupGraceMs
    ) {
      if (now < this.nextRetryAt) {
        await this.checkEarlyBackoffWakeup();
      }
      return;
    }

    // Keep healthy DoH/HTTPS probes at 30s cadence unless recovering from laptop sleep
    if (!wokeFromSleep && now - this.lastHealthProbeAt < 30_000) {
      if (now < this.nextRetryAt) {
        await this.checkEarlyBackoffWakeup();
      }
      return;
    }
    this.lastHealthProbeAt = now;

    if (wokeFromSleep) {
      const online = await this.waitForConnectivityOnWake();
      if (!online) {
        this.wasOfflineDuringBackoff = true;
        this.nextRetryAt = this.nowMs() + TUNNEL_RETRY_BACKOFF_MS[0];
        return;
      }
    }

    const healthy = await this.isHealthyFn(this.current.hostname);
    if (healthy) {
      this.consecutiveFailures = 0;
      return;
    }

    this.consecutiveFailures += 1;
    // Rotate immediately after Windows sleep/wake NXDOMAIN or after 2 consecutive failed probes
    if ((wokeFromSleep || this.consecutiveFailures >= 2) && now >= this.nextRetryAt) {
      await this.rotateNow(
        wokeFromSleep ? 'laptop woke from sleep with expired tunnel' : 'tunnel unreachable',
        { fromWake: wokeFromSleep, connectivityAlreadyVerified: wokeFromSleep }
      ).catch(() => {});
    } else if (now < this.nextRetryAt) {
      await this.checkEarlyBackoffWakeup();
    }
  }

  private rotateNow(
    reason: string,
    opts?: { fromWake?: boolean; connectivityAlreadyVerified?: boolean }
  ): Promise<StartedTunnel> {
    if (this.rotatingPromise) return this.rotatingPromise;
    this.rotatingPromise = (async () => {
      const prev = this.current;
      const prevAlive = prev ? prev.isProcessAlive() : false;

      // Fast connectivity pre-check BEFORE spawning cloudflared so post-sleep / offline states
      // never burn retries or escalate backoff while Windows Wi-Fi/TUN is still coming up.
      if (!opts?.connectivityAlreadyVerified) {
        const online = opts?.fromWake
          ? await this.waitForConnectivityOnWake()
          : await this.checkConnectivityFn().catch(() => false);
        if (!online) {
          this.wasOfflineDuringBackoff = true;
          if (!this.stopped) {
            this.retryAttempt = Math.min(this.retryAttempt, 1);
            this.nextRetryAt = this.nowMs() + TUNNEL_RETRY_BACKOFF_MS[0];
            console.warn(
              `[tunnel] Connectivity pre-check failed (${reason}); deferring cloudflared spawn for ${Math.round(TUNNEL_RETRY_BACKOFF_MS[0] / 1000)}s.`
            );
          }
          throw new Error('Internet connectivity unavailable before spawning cloudflared.');
        }
      }

      // Make-Before-Break (v0.5.1): keep an alive `prev` tunnel running while provisioning `next`.
      // Only stop & clear `prev` up front if its cloudflared process has already exited.
      if (prev && !prevAlive) {
        this.current = null;
        await prev.stop().catch(() => {});
      }
      console.log(`[tunnel] Provisioning fresh Cloudflare Quick Tunnel (${reason})...`);
      try {
        const next = await this.startTunnelFn(this.localTargetUrl, {
          noTlsVerify: this.options.noTlsVerify,
          probeToken: this.options.probeToken,
        });
        if (this.stopped) {
          await next.stop().catch(() => {});
          throw new Error('Tunnel supervisor stopped during provisioning.');
        }
        const readyNow = this.nowMs();
        this.current = next;
        this.currentTunnelStartedAt = readyNow;
        this.consecutiveFailures = 0;
        this.retryAttempt = 0;
        this.nextRetryAt = 0;
        this.wasOfflineDuringBackoff = false;
        this.lastKnownLanIpSig = this.detectLanIpsFn().join(',');
        this.lastHealthProbeAt = readyNow;
        try {
          await this.options.onTunnelReady(next);
        } finally {
          if (prev && prevAlive && prev !== next) {
            await prev.stop().catch(() => {});
          }
        }
        return next;
      } catch (err) {
        // Make-Before-Break preservation: if `prev` is still alive, keep `this.current = prev`
        // so Cloudflare 429/503 rotation failures NEVER drop an active tunnel!
        if (prev && prevAlive) {
          if (!this.stopped && prev.isProcessAlive()) {
            this.current = prev;
          } else if (this.current === prev) {
            this.current = null;
            await prev.stop().catch(() => {});
          }
        }
        if (!this.stopped) {
          const delayMs =
            TUNNEL_RETRY_BACKOFF_MS[Math.min(this.retryAttempt, TUNNEL_RETRY_BACKOFF_MS.length - 1)];
          this.retryAttempt += 1;
          this.nextRetryAt = this.nowMs() + delayMs;
          const stillLive = this.current !== null && this.current.isProcessAlive();
          console.warn(
            stillLive
              ? `[tunnel] Fresh Quick Tunnel unavailable during ${reason}; keeping existing Quick Tunnel active. Retrying in ${Math.round(delayMs / 1000)}s (attempt #${this.retryAttempt}).`
              : `[tunnel] Quick Tunnel unavailable during ${reason}; Bridge remains ONLINE on LAN TLS. Retrying in ${Math.round(delayMs / 1000)}s (attempt #${this.retryAttempt}).`
          );
        }
        throw err;
      }
    })().finally(() => {
      this.rotatingPromise = null;
    });
    return this.rotatingPromise;
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.watchdogTimer) {
      clearInterval(this.watchdogTimer);
      this.watchdogTimer = null;
    }
    if (this.sleepDetectorTimer) {
      clearInterval(this.sleepDetectorTimer);
      this.sleepDetectorTimer = null;
    }
    const prev = this.current;
    this.current = null;
    if (prev) {
      await prev.stop().catch(() => {});
    }
  }
}

async function runCli(): Promise<void> {
  const config = loadBridgeConfig();
  const proto = config.enableTls ? 'https' : 'http';
  const target = `${proto}://127.0.0.1:${config.port}`;
  console.log(`[tunnel] Starting Cloudflare Quick Tunnel -> ${target} ...`);
  const tunnel = await startCloudflareQuickTunnel(target, { noTlsVerify: config.enableTls });
  console.log(`[tunnel] Active HTTPS endpoint: ${tunnel.url}`);

  // If Bridge is already running with local admin control, register the tunnel hostname dynamically
  const adminFile = path.join(config.dataDir, 'admin.json');
  if (fs.existsSync(adminFile)) {
    try {
      const admin = JSON.parse(fs.readFileSync(adminFile, 'utf8')) as {
        port: number;
        secret: string;
      };
      const resp = await fetch(`http://127.0.0.1:${admin.port}/admin/tunnel`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Bridge-Admin': admin.secret,
        },
        body: JSON.stringify({ url: tunnel.url, hostname: tunnel.hostname }),
      });
      if (resp.ok) {
        console.log('[tunnel] Registered tunnel hostname in running Bridge allowlist.');
      }
    } catch {
      // Bridge may not be running yet; operator can pass --tunnel directly to bridge
    }
  }

  console.log('[tunnel] Press Ctrl+C to stop the tunnel.');
  const cleanup = async () => {
    await tunnel.stop();
    process.exit(0);
  };
  process.on('SIGINT', () => void cleanup());
  process.on('SIGTERM', () => void cleanup());
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli().catch((err) => {
    console.error(`[tunnel] Error: ${(err as Error).message}`);
    process.exit(1);
  });
}
