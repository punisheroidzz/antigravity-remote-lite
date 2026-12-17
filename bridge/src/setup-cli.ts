import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import QRCode from 'qrcode';
import { BRIDGE_VERSION, loadBridgeConfig } from './config.js';
import { validateAccessPasswordStrength } from './e2ee.js';
import {
  applyPcBridgeZipUpdate,
  compareSemver,
  detectStandalonePcInstall,
  downloadVerifiedReleaseAsset,
  fetchLatestPublicRelease,
  MAX_RELEASE_ZIP_BYTES,
  resolveBridgeInstallPaths,
} from './github-release-updater.js';
import { isAutomatedTestEnvironment } from './security.js';

export interface SetupCardDeviceDto {
  deviceId: string;
  deviceName: string;
  authScheme: string;
  createdAt: number;
  revokedAt: number | null;
}

export interface SetupCardDataResponse {
  setupUri: string;
  qrPngBase64?: string;
  keyId: string;
  serverName: string;
  enrollmentOpen: boolean;
  keepEnrollmentAlwaysOpen: boolean;
  enrollmentWindowExpiresAt: number;
  maxPairedDevices: number;
  activeV2Count: number;
  hasPassword: boolean;
  lanReady: boolean;
  lanPort?: number;
  lanRendezvousPort?: number;
  tunnelReady: boolean;
  locatorUri: string | null;
  discoveryStatus?: string;
  relayStatus?: {
    enabled: boolean;
    configuredRelays: number;
    acceptedRelays: number;
    lastPublishedAt: number | null;
  };
  antigravityStatus?: {
    desktopConnected: boolean;
    desktopLsVersion: string | null;
    agyAvailable: boolean;
    mode: 'live_desktop' | 'cli_ready' | 'not_detected';
  };
  allowRemoteAuto?: boolean;
  allowRemoteTurbo?: boolean;
  devices: SetupCardDeviceDto[];
}

export interface LanFirewallStatus {
  allowed: boolean;
  networkCategory: string;
  ruleCount: number;
  checked: boolean;
}

export interface FirewallEnableResult {
  ok: boolean;
  cancelled?: boolean;
  error?: string;
}

export interface SetupCliFlags {
  configPath?: string;
  dataDir?: string;
  once: boolean;
}

export interface SetupCliDeps {
  fetchImpl?: typeof fetch;
  stdin?: NodeJS.ReadStream;
  stdout?: Pick<NodeJS.WriteStream, 'write'>;
  isTty?: boolean;
  clipboardWriter?: (text: string) => Promise<void>;
  passwordReader?: (promptText: string) => Promise<string | null>;
  qrRenderer?: (setupUri: string) => Promise<string>;
  pollIntervalMs?: number;
  initialTunnelWaitMs?: number;
  initialTunnelPollMs?: number;
  firewallChecker?: (lanPort: number) => Promise<LanFirewallStatus>;
  firewallEnabler?: (lanPort: number, rendezvousPort: number) => Promise<FirewallEnableResult>;
  installRootDir?: string;
  allowPcUpdateInTest?: boolean;
}

export function parseSetupCliArgs(argv: string[]): SetupCliFlags {
  const flags: SetupCliFlags = { once: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--config' && argv[i + 1]) {
      flags.configPath = argv[++i];
    } else if (a === '--data-dir' && argv[i + 1]) {
      flags.dataDir = argv[++i];
    } else if (a === '--once') {
      flags.once = true;
    }
  }
  return flags;
}

export function resolveAdminJsonPath(options?: { configPath?: string; dataDir?: string }): string {
  if (options?.dataDir) {
    return path.join(path.resolve(options.dataDir), 'admin.json');
  }
  const config = loadBridgeConfig(options?.configPath);
  const primary = path.join(config.dataDir, 'admin.json');
  if (fs.existsSync(primary)) {
    return primary;
  }
  const localAppData =
    process.env.LOCALAPPDATA || path.join(process.env.USERPROFILE || os.homedir(), 'AppData', 'Local');
  const legacyAlt = path.join(localAppData, 'AntigravityRemoteLite', 'admin.json');
  if (fs.existsSync(legacyAlt)) {
    return legacyAlt;
  }
  return primary;
}

/**
 * Copies text to the Windows clipboard strictly via `clip.exe` stdin pipe.
 * Security invariants (RT-AUTH-02 / RT-AUTH-05):
 * - NEVER passes secret text via command-line arguments (avoids process-list exposure).
 * - NEVER writes temporary files to disk.
 * - Never invokes real `clip.exe` inside automated test environments unless explicitly injected.
 */
export async function copyTextToClipboard(
  text: string,
  options?: { allowInTest?: boolean; spawnImpl?: typeof spawn }
): Promise<void> {
  if (!text) {
    throw new Error('Nothing to copy to clipboard.');
  }
  if (!options?.spawnImpl && !options?.allowInTest && isAutomatedTestEnvironment()) {
    throw new Error('Clipboard access is disabled in automated test environments.');
  }
  if (!options?.spawnImpl && process.platform !== 'win32') {
    throw new Error('Clipboard helper (clip.exe) is only available on Windows.');
  }
  const spawnFn = options?.spawnImpl ?? spawn;
  await new Promise<void>((resolve, reject) => {
    const child = spawnFn('clip.exe', [], {
      stdio: ['pipe', 'ignore', 'ignore'],
      windowsHide: true,
    });
    child.once('error', (err) => reject(err));
    child.once('close', (code) => {
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(`clip.exe exited with code ${code ?? 'unknown'}.`));
      }
    });
    if (!child.stdin) {
      reject(new Error('clip.exe stdin pipe unavailable.'));
      return;
    }
    child.stdin.end(text, 'utf8');
  });
}

/**
 * Interactive masked `*` password prompt on a TTY stream.
 * Returns `null` if the operator cancels with Esc or Ctrl+C.
 */
export async function readMaskedPassword(
  promptText: string,
  io?: { stdin?: NodeJS.ReadStream; stdout?: Pick<NodeJS.WriteStream, 'write'> }
): Promise<string | null> {
  const stdin = io?.stdin ?? process.stdin;
  const stdout = io?.stdout ?? process.stdout;
  if (!stdin.isTTY) {
    throw new Error('Interactive terminal (TTY) is required to enter a password.');
  }
  return new Promise<string | null>((resolve) => {
    stdout.write(promptText);
    const wasRaw = Boolean(stdin.isRaw);
    if (typeof stdin.setRawMode === 'function') {
      stdin.setRawMode(true);
    }
    stdin.resume();

    const chars: string[] = [];

    const cleanup = () => {
      stdin.off('data', onData);
      if (typeof stdin.setRawMode === 'function') {
        try {
          stdin.setRawMode(wasRaw);
        } catch {}
      }
    };

    const onData = (chunk: Buffer | string) => {
      const str = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
      for (const ch of str) {
        const code = ch.charCodeAt(0);
        if (ch === '\u0003' || ch === '\u001b') {
          // Ctrl+C or Esc -> cancel password entry cleanly
          cleanup();
          stdout.write('\n');
          resolve(null);
          return;
        }
        if (ch === '\r' || ch === '\n') {
          cleanup();
          stdout.write('\n');
          resolve(chars.join(''));
          return;
        }
        if (code === 8 || code === 127) {
          if (chars.length > 0) {
            chars.pop();
            stdout.write('\b \b');
          }
          continue;
        }
        if (code < 32) {
          continue;
        }
        chars.push(ch);
        stdout.write('*');
      }
    };

    stdin.on('data', onData);
  });
}

export function validatePortInt(port: unknown, min: number, max = 65535): number {
  if (typeof port !== 'number' || !Number.isInteger(port) || port < min || port > max) {
    throw new Error(`Invalid port number: expected integer in ${min}..${max}.`);
  }
  return port;
}

/**
 * Non-admin Windows Defender Firewall status probe for Direct LAN Wi-Fi (v1.0.10 CB-02).
 * Uses env-var parameter passing (`ARL_FW_TCP`) with zero shell interpolation.
 */
export async function checkLanFirewallStatus(
  lanPort: number,
  options?: { allowInTest?: boolean; spawnImpl?: typeof spawn }
): Promise<LanFirewallStatus> {
  const safePort = validatePortInt(lanPort, 1, 65535);
  if (!options?.spawnImpl && !options?.allowInTest && isAutomatedTestEnvironment()) {
    return { allowed: false, networkCategory: 'Test', ruleCount: 0, checked: false };
  }
  if (!options?.spawnImpl && process.platform !== 'win32') {
    return { allowed: false, networkCategory: 'NonWindows', ruleCount: 0, checked: false };
  }
  const spawnFn = options?.spawnImpl ?? spawn;
  const psScript = [
    "$ErrorActionPreference = 'SilentlyContinue';",
    '$port = [string]$env:ARL_FW_TCP;',
    '$cats = @(Get-NetConnectionProfile | Select-Object -ExpandProperty NetworkCategory | ForEach-Object { [string]$_ } | Sort-Object -Unique);',
    "$catStr = if ($cats.Count -gt 0) { $cats -join ',' } else { 'Public' };",
    "$rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Where-Object { $_.DisplayName -like 'Antigravity Remote Lite Bridge*' });",
    '$matched = 0;',
    'foreach ($r in $rules) {',
    '  $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r;',
    '  $af = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r;',
    '  $protoOk = ($pf.Protocol -eq "TCP" -or $pf.Protocol -eq "Any");',
    '  $portOk = ($pf.LocalPort -contains $port -or $pf.LocalPort -eq $port -or $pf.LocalPort -eq "Any");',
    '  $addrOk = ($af.RemoteAddress -contains "LocalSubnet" -or $af.RemoteAddress -eq "LocalSubnet" -or $af.RemoteAddress -eq "Any");',
    '  $prof = [string]$r.Profile;',
    '  $profOk = ($prof -match "Any");',
    '  if (-not $profOk) {',
    '    $profOk = $true;',
    '    foreach ($c in $cats) {',
    '      $need = if ($c -eq "DomainAuthenticated") { "Domain" } else { $c };',
    '      if ($prof -notmatch $need) { $profOk = $false; break }',
    '    }',
    '  }',
    '  if ($protoOk -and $portOk -and $addrOk -and $profOk) { $matched++ }',
    '}',
    'Write-Output (@{ allowed = ($matched -gt 0); networkCategory = $catStr; ruleCount = $rules.Count; checked = $true } | ConvertTo-Json -Compress)',
  ].join(' ');

  return new Promise<LanFirewallStatus>((resolve) => {
    let stdoutBuf = '';
    const child = spawnFn(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psScript],
      {
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'ignore'],
        env: { ...process.env, ARL_FW_TCP: String(safePort) },
      }
    );
    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {}
      resolve({ allowed: false, networkCategory: 'Unknown', ruleCount: 0, checked: false });
    }, 12_000);
    timer.unref?.();
    child.stdout?.on('data', (chunk: Buffer | string) => {
      stdoutBuf += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
    });
    child.once('error', () => {
      clearTimeout(timer);
      resolve({ allowed: false, networkCategory: 'Unknown', ruleCount: 0, checked: false });
    });
    child.once('close', (code) => {
      clearTimeout(timer);
      if (code !== 0) {
        resolve({ allowed: false, networkCategory: 'Unknown', ruleCount: 0, checked: false });
        return;
      }
      try {
        const parsed = JSON.parse(stdoutBuf.trim()) as Partial<LanFirewallStatus>;
        resolve({
          allowed: Boolean(parsed.allowed),
          networkCategory: typeof parsed.networkCategory === 'string' ? parsed.networkCategory : 'Unknown',
          ruleCount: typeof parsed.ruleCount === 'number' ? parsed.ruleCount : 0,
          checked: Boolean(parsed.checked),
        });
      } catch {
        resolve({ allowed: false, networkCategory: 'Unknown', ruleCount: 0, checked: false });
      }
    });
  });
}

/**
 * Elevates `scripts/enable-lan-firewall.ps1` via UAC (`-Verb RunAs`) using strictly validated
 * environment variables (`ARL_FW_SCRIPT`, `ARL_FW_TCP`, `ARL_FW_UDP`) — zero shell interpolation
 * even on paths containing quotes, spaces, or Cyrillic characters (v1.0.10 CB-02).
 */
export async function enableLanFirewallRules(
  lanPort: number,
  rendezvousPort: number,
  options?: { scriptPath?: string; allowInTest?: boolean; spawnImpl?: typeof spawn }
): Promise<FirewallEnableResult> {
  const safeTcp = validatePortInt(lanPort, 1, 65535);
  const safeUdp = validatePortInt(rendezvousPort, 0, 65535);
  if (!options?.spawnImpl && !options?.allowInTest && isAutomatedTestEnvironment()) {
    return { ok: false, error: 'Firewall UAC elevation is disabled in automated tests.' };
  }
  if (!options?.spawnImpl && process.platform !== 'win32') {
    return { ok: false, error: 'Windows Firewall helper is only available on Windows.' };
  }
  const scriptPath =
    options?.scriptPath ??
    path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'enable-lan-firewall.ps1');
  if (/["\r\n]/.test(scriptPath)) {
    return { ok: false, error: 'Firewall helper script path contains invalid characters.' };
  }
  if (!options?.spawnImpl && !fs.existsSync(scriptPath)) {
    return { ok: false, error: 'Firewall helper script (enable-lan-firewall.ps1) not found.' };
  }

  const spawnFn = options?.spawnImpl ?? spawn;
  // RT-V1010-02: Quote $env:ARL_FW_SCRIPT with [char]34 so PowerShell 5.1 Start-Process -ArgumentList
  // never splits install paths containing spaces (fixes spaced-path crash & CWE-428 elevated .ps1 hijack).
  const psCommand =
    "try { $q = [char]34; $s = $env:ARL_FW_SCRIPT; if (-not $s -or $s.IndexOf($q) -ge 0) { exit 2 }; $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',($q + $s + $q),'-LanPort',$env:ARL_FW_TCP,'-RendezvousPort',$env:ARL_FW_UDP); exit $p.ExitCode } catch { if ($_.Exception.Message -match 'canceled|cancelled|1223') { exit 1223 }; Write-Error $_.Exception.Message; exit 1 }";

  return new Promise<FirewallEnableResult>((resolve) => {
    let stderrBuf = '';
    const child = spawnFn(
      'powershell.exe',
      ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', psCommand],
      {
        shell: false,
        windowsHide: true,
        stdio: ['ignore', 'ignore', 'pipe'],
        env: {
          ...process.env,
          ARL_FW_SCRIPT: scriptPath,
          ARL_FW_TCP: String(safeTcp),
          ARL_FW_UDP: String(safeUdp),
        },
      }
    );
    child.stderr?.on('data', (chunk: Buffer | string) => {
      stderrBuf += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
    });
    child.once('error', (err) => {
      resolve({ ok: false, error: err.message });
    });
    child.once('close', (code) => {
      if (code === 0) {
        resolve({ ok: true });
      } else if (code === 1223 || /cancel/i.test(stderrBuf)) {
        resolve({ ok: false, cancelled: true });
      } else {
        resolve({
          ok: false,
          error: stderrBuf.trim().split(/\r?\n/)[0]?.slice(0, 120) || `Exit code ${code ?? 'unknown'}`,
        });
      }
    });
  });
}

export function formatSetupScreen(
  data: SetupCardDataResponse,
  qrText: string,
  options?: {
    notice?: string;
    interactive?: boolean;
    nowMs?: number;
    firewallStatus?: LanFirewallStatus | null;
  }
): string {
  const now = options?.nowMs ?? Date.now();
  const remainingMin =
    data.enrollmentWindowExpiresAt > now
      ? Math.max(1, Math.ceil((data.enrollmentWindowExpiresAt - now) / 60_000))
      : 0;
  const enrollmentShort = data.keepEnrollmentAlwaysOpen
    ? 'Always open'
    : data.enrollmentOpen
      ? remainingMin > 0
        ? `Open ${remainingMin}m`
        : 'Open'
      : 'Locked';

  const pcName = (data.serverName || 'Antigravity-PC').slice(0, 20);
  const agStatus = data.antigravityStatus;
  const agShort = agStatus
    ? agStatus.desktopConnected
      ? `● Desktop${agStatus.desktopLsVersion ? ` ${agStatus.desktopLsVersion}` : ''}`
      : agStatus.agyAvailable
        ? '● CLI ready'
        : '○ Offline'
    : '● Ready';

  const fw = options?.firewallStatus;
  const fwTag = fw?.checked ? (fw.allowed ? 'FW: ● OK' : 'FW: ⚠ [F]') : '';
  const lanPart = `${data.lanReady ? '● Ready' : '○ Wait'}${fwTag ? ` (${fwTag})` : ''}`;
  const remotePart = data.tunnelReady ? '● Ready' : '○ Wait';
  const syncPart =
    data.discoveryStatus === 'static_tunnel'
      ? 'Static'
      : data.discoveryStatus === 'gist_ready'
        ? data.relayStatus?.enabled
          ? `Relays ${data.relayStatus.acceptedRelays}/${data.relayStatus.configuredRelays}+Gist`
          : 'Gist'
        : data.relayStatus?.enabled
          ? `Relays ${data.relayStatus.acceptedRelays}/${data.relayStatus.configuredRelays}`
          : 'LAN';

  const turboEnabled = Boolean(data.allowRemoteTurbo || data.allowRemoteAuto);
  const pwdPart = data.hasPassword ? '● Configured' : '○ Off';
  const bar = '============================================================================';
  const sep = '----------------------------------------------------------------------------';

  const lines: string[] = [
    bar,
    `  Antigravity Remote Lite v${BRIDGE_VERSION} — PC Setup Wizard`,
    sep,
    `  PC: ${pcName} | Bridge: ● Running | AG: ${agShort}`,
    `  LAN TLS: ${lanPart} | Remote: ${remotePart} | ${syncPart}`,
    `  Remote Auto/Trb: ${turboEnabled ? '● ON' : '○ OFF'} | Pwd: ${pwdPart} | Paired: ${data.activeV2Count}/${data.maxPairedDevices} | ${enrollmentShort}`,
    sep,
    '  Scan in Antigravity Remote Lite on Android (keys stay in RAM only):',
    qrText.trimEnd(),
    sep,
  ];

  if (options?.interactive) {
    const row1 = '  [C] Copy link  [R] Refresh QR  [F] Wi-Fi Firewall  [D] Unpair all';
    const row2Parts = [
      '[P] Password',
      `[T] Auto/Turbo: ${turboEnabled ? 'ON' : 'OFF'}`,
      ...(data.locatorUri ? ['[L] Locator'] : []),
      '[U] Update',
      '[Q] Quit',
    ];
    lines.push(row1);
    lines.push(`  ${row2Parts.join('  ')}`);
  } else {
    lines.push('  Run `Start-Remote-Lite.cmd` or `npm run setup` in a terminal for hotkeys.');
  }

  if (options?.notice) {
    const cleanNotice = options.notice.replace(/[\r\n]+/g, ' ').trim();
    lines.push(`  ${cleanNotice}`);
  }
  lines.push(bar);
  return `${lines.join('\n')}\n`;
}

async function fetchSetupCard(
  fetchImpl: typeof fetch,
  baseUrl: string,
  secret: string,
  mode: 'open' | 'poll' | 'refresh' = 'open'
): Promise<SetupCardDataResponse> {
  const qs = mode === 'refresh' ? '?refresh=1' : mode === 'poll' ? '?poll=1' : '';
  const resp = await fetchImpl(`${baseUrl}/admin/setup-card/data${qs}`, {
    method: 'GET',
    headers: {
      'X-Bridge-Admin': secret,
    },
    signal: AbortSignal.timeout(5_000),
  });
  if (!resp.ok) {
    throw new Error(`Bridge admin API returned HTTP ${resp.status}.`);
  }
  return (await resp.json()) as SetupCardDataResponse;
}

function readValidAdminJson(adminFile: string): { port: number; secret: string } {
  let admin: { port?: unknown; secret?: unknown };
  try {
    admin = JSON.parse(fs.readFileSync(adminFile, 'utf8')) as { port?: unknown; secret?: unknown };
  } catch {
    throw new Error(
      'Bridge runtime metadata (admin.json) is unreadable or incomplete. Launch Start-Remote-Lite.cmd to restart the Bridge.'
    );
  }
  if (
    typeof admin.port !== 'number' ||
    !Number.isInteger(admin.port) ||
    admin.port < 1 ||
    admin.port > 65535 ||
    typeof admin.secret !== 'string' ||
    !admin.secret.trim()
  ) {
    throw new Error('Malformed admin.json: port must be an integer (1..65535) and secret must be non-empty.');
  }
  return { port: admin.port, secret: admin.secret };
}

async function postRevokeAllDevices(
  fetchImpl: typeof fetch,
  baseUrl: string,
  secret: string
): Promise<{ ok: boolean; revokedCount: number; disconnectedSockets: number; error?: string }> {
  const resp = await fetchImpl(`${baseUrl}/admin/devices/revoke`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Admin': secret,
    },
    body: JSON.stringify({ all: true }),
  });
  const body = (await resp.json().catch(() => ({}))) as {
    ok?: boolean;
    revokedCount?: number;
    disconnectedSockets?: number;
    error?: string;
  };
  if (!resp.ok || !body.ok) {
    return {
      ok: false,
      revokedCount: 0,
      disconnectedSockets: 0,
      error: body.error || `HTTP ${resp.status}`,
    };
  }
  return {
    ok: true,
    revokedCount: typeof body.revokedCount === 'number' ? body.revokedCount : 0,
    disconnectedSockets: typeof body.disconnectedSockets === 'number' ? body.disconnectedSockets : 0,
  };
}

async function postSetPassword(
  fetchImpl: typeof fetch,
  baseUrl: string,
  secret: string,
  password: string
): Promise<{ ok: boolean; error?: string; locatorRotated?: boolean }> {
  const resp = await fetchImpl(`${baseUrl}/admin/auth/set-password`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Admin': secret,
    },
    body: JSON.stringify({ password }),
  });
  const body = (await resp.json().catch(() => ({}))) as {
    ok?: boolean;
    error?: string;
    locatorRotated?: boolean;
  };
  if (!resp.ok || !body.ok) {
    return { ok: false, error: body.error || `HTTP ${resp.status}` };
  }
  return { ok: true, locatorRotated: Boolean(body.locatorRotated) };
}

async function postToggleRemotePolicy(
  fetchImpl: typeof fetch,
  baseUrl: string,
  secret: string,
  enabled: boolean
): Promise<{ ok: boolean; allowRemoteAuto?: boolean; allowRemoteTurbo?: boolean; error?: string }> {
  const resp = await fetchImpl(`${baseUrl}/admin/remote-policy`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Admin': secret,
    },
    body: JSON.stringify({ allowRemoteAuto: enabled, allowRemoteTurbo: enabled }),
  });
  const body = (await resp.json().catch(() => ({}))) as {
    ok?: boolean;
    allowRemoteAuto?: boolean;
    allowRemoteTurbo?: boolean;
    error?: string;
  };
  if (!resp.ok || !body.ok) {
    return { ok: false, error: body.error || `HTTP ${resp.status}` };
  }
  return {
    ok: true,
    allowRemoteAuto: Boolean(body.allowRemoteAuto),
    allowRemoteTurbo: Boolean(body.allowRemoteTurbo),
  };
}

async function defaultRenderQr(setupUri: string): Promise<string> {
  return QRCode.toString(setupUri, {
    type: 'terminal',
    small: true,
    errorCorrectionLevel: 'L',
    margin: 1,
  });
}

export async function runSetupCli(
  argv: string[] = process.argv.slice(2),
  deps?: SetupCliDeps
): Promise<void> {
  const flags = parseSetupCliArgs(argv);
  const fetchImpl = deps?.fetchImpl ?? fetch;
  const stdin = deps?.stdin ?? process.stdin;
  const stdout = deps?.stdout ?? process.stdout;
  const isTty = deps?.isTty ?? Boolean(stdin.isTTY);
  const interactive = !flags.once && isTty;
  const clipboardWriter = deps?.clipboardWriter ?? ((text: string) => copyTextToClipboard(text));
  const passwordReader =
    deps?.passwordReader ?? ((promptText: string) => readMaskedPassword(promptText, { stdin, stdout }));
  const qrRenderer = deps?.qrRenderer ?? defaultRenderQr;
  const firewallChecker = deps?.firewallChecker ?? ((port: number) => checkLanFirewallStatus(port));
  const firewallEnabler =
    deps?.firewallEnabler ??
    ((lanPort: number, rPort: number) => enableLanFirewallRules(lanPort, rPort));

  const adminFile = resolveAdminJsonPath({
    configPath: flags.configPath,
    dataDir: flags.dataDir,
  });
  if (!fs.existsSync(adminFile)) {
    throw new Error(
      'Running Bridge not found (admin.json missing). Launch Start-Remote-Lite.cmd or `npm start` first.'
    );
  }

  const initialAdmin = readValidAdminJson(adminFile);
  let baseUrl = `http://127.0.0.1:${initialAdmin.port}`;
  let adminSecret = initialAdmin.secret;

  let currentData = await fetchSetupCard(fetchImpl, baseUrl, adminSecret, 'open');
  let firewallStatus: LanFirewallStatus | null = null;
  try {
    firewallStatus = await firewallChecker(currentData.lanPort ?? 8443);
  } catch {
    firewallStatus = null;
  }

  const pollIntervalMs =
    deps?.pollIntervalMs !== undefined
      ? deps.pollIntervalMs
      : deps?.fetchImpl
        ? 0
        : 2_500;
  const initialTunnelWaitMs =
    deps?.initialTunnelWaitMs !== undefined
      ? deps.initialTunnelWaitMs
      : !interactive || pollIntervalMs === 0 || isAutomatedTestEnvironment()
        ? 0
        : 8_000;
  const initialTunnelPollMs = Math.max(20, deps?.initialTunnelPollMs ?? 1_000);

  let initialNotice: string | undefined;
  if (interactive && !currentData.tunnelReady && initialTunnelWaitMs > 0) {
    const waitSec = Math.max(1, Math.ceil(initialTunnelWaitMs / 1_000));
    stdout.write(`Preparing encrypted tunnel & local Wi-Fi (up to ${waitSec}s)...\n`);
    const deadline = Date.now() + initialTunnelWaitMs;
    let abortedEarly = false;
    const wasRawWait = Boolean(stdin.isRaw);
    const onWaitKey = (chunk: Buffer | string) => {
      const s = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
      if (s.includes('\u0003') || s.toLowerCase().includes('q')) {
        abortedEarly = true;
      }
    };
    if (typeof stdin.setRawMode === 'function') {
      try {
        stdin.setRawMode(true);
      } catch {}
    }
    stdin.resume?.();
    stdin.on('data', onWaitKey);
    try {
      while (!currentData.tunnelReady && !abortedEarly && Date.now() < deadline) {
        const sleepMs = Math.min(initialTunnelPollMs, Math.max(1, deadline - Date.now()));
        await new Promise((r) => setTimeout(r, sleepMs));
        if (abortedEarly) break;
        try {
          currentData = await fetchSetupCard(fetchImpl, baseUrl, adminSecret, 'poll');
        } catch {}
      }
    } finally {
      stdin.off('data', onWaitKey);
      if (typeof stdin.setRawMode === 'function') {
        try {
          stdin.setRawMode(wasRawWait);
        } catch {}
      }
    }
    if (abortedEarly) {
      stdin.pause?.();
      stdout.write('\nWizard closed. Antigravity Remote Lite Bridge keeps running in the background.\n');
      return;
    }
    if (!currentData.tunnelReady) {
      initialNotice = '⚠ Remote tunnel offline/blocked — LAN QR ready. Press [F] for Wi-Fi.';
    }
  }

  let currentQr = currentData.setupUri ? await qrRenderer(currentData.setupUri) : '(QR unavailable)';

  const render = (notice?: string) => {
    if (interactive) {
      // v1.0.10 (CB-01): Clear scrollback buffer (\x1b[3J) + viewport (\x1b[2J) + home (\x1b[H)
      stdout.write('\u001b[3J\u001b[2J\u001b[H');
    }
    stdout.write(formatSetupScreen(currentData, currentQr, { notice, interactive, firewallStatus }));
  };

  render(initialNotice);

  if (!interactive) {
    return;
  }

  await new Promise<void>((resolve) => {
    const UNPAIR_CONFIRM_WINDOW_MS = 3_000;
    let busy = false;
    let finished = false;
    let pollInFlight = false;
    let consecutivePollFailures = 0;
    let pendingUnpairConfirmUntil = 0;
    const wasRaw = Boolean(stdin.isRaw);

    const setRaw = (enabled: boolean) => {
      if (typeof stdin.setRawMode === 'function') {
        try {
          stdin.setRawMode(enabled);
        } catch {}
      }
    };

    let pollTimer: NodeJS.Timeout | null = null;
    if (pollIntervalMs > 0) {
      pollTimer = setInterval(() => {
        if (busy || finished || pollInFlight) return;
        pollInFlight = true;
        void (async () => {
          try {
            const next = await fetchSetupCard(fetchImpl, baseUrl, adminSecret, 'poll');
            consecutivePollFailures = 0;
            if (busy || finished) return;
            // v1.0.10 (CB-01): Strictly suppress QR redraws on telemetry churn (acceptedRelays/antigravityStatus)
            const qrChanged = next.setupUri !== currentData.setupUri;
            const materialChanged =
              qrChanged ||
              next.enrollmentOpen !== currentData.enrollmentOpen ||
              next.activeV2Count !== currentData.activeV2Count ||
              next.hasPassword !== currentData.hasPassword ||
              next.allowRemoteAuto !== currentData.allowRemoteAuto ||
              next.allowRemoteTurbo !== currentData.allowRemoteTurbo;
            const becameReady = !currentData.tunnelReady && next.tunnelReady;
            const pairedDelta = next.activeV2Count > currentData.activeV2Count;
            // Always update currentData silently so [C]/[L] copy fresh values without jumping the QR!
            currentData = next;
            if (materialChanged) {
              if (qrChanged) {
                currentQr = currentData.setupUri ? await qrRenderer(currentData.setupUri) : '(QR unavailable)';
              }
              if (!busy && !finished) {
                const autoNotice = pairedDelta
                  ? '✓ Phone paired! Connection active.'
                  : becameReady
                    ? '✓ Remote relay ready — QR code updated automatically.'
                    : undefined;
                render(autoNotice);
              }
            }
          } catch {
            // BRG-16: If Bridge restarted (e.g. after [U] update or watchdog restart), reload admin.json
            consecutivePollFailures += 1;
            if (consecutivePollFailures >= 2 && fs.existsSync(adminFile)) {
              try {
                const reloaded = readValidAdminJson(adminFile);
                const nextUrl = `http://127.0.0.1:${reloaded.port}`;
                if (nextUrl !== baseUrl || reloaded.secret !== adminSecret) {
                  baseUrl = nextUrl;
                  adminSecret = reloaded.secret;
                  consecutivePollFailures = 0;
                }
              } catch {}
            }
          } finally {
            pollInFlight = false;
          }
        })();
      }, pollIntervalMs);
      pollTimer.unref?.();
    }

    const finish = (message?: string) => {
      if (finished) return;
      finished = true;
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      stdin.off('data', onData);
      setRaw(wasRaw);
      if (typeof stdin.pause === 'function') {
        stdin.pause();
      }
      if (message) {
        stdout.write(`\n${message}\n`);
      }
      resolve();
    };

    const handleKey = async (rawKey: string) => {
      const key = rawKey.toLowerCase();
      const now = Date.now();
      if (pendingUnpairConfirmUntil > 0 && key !== 'd') {
        pendingUnpairConfirmUntil = 0;
      }
      if (rawKey === '\u0003' || key === 'q') {
        finish('Wizard closed. Antigravity Remote Lite Bridge keeps running in the background.');
        return;
      }

      if (key === 'c') {
        if (!currentData.setupUri) {
          render('✗ Pairing key is not ready yet. Press [R] to refresh.');
          return;
        }
        try {
          await clipboardWriter(currentData.setupUri);
          render('✓ Pairing key copied to clipboard (never saved to disk).');
        } catch (err) {
          render(`✗ Clipboard copy failed: ${(err as Error).message}`);
        }
        return;
      }

      if (key === 'l') {
        if (!currentData.locatorUri) {
          render('✗ Locator code is unavailable until remote relay or built-in discovery sync is active. Press [R] to retry.');
          return;
        }
        try {
          await clipboardWriter(currentData.locatorUri);
          render('✓ Locator code copied to clipboard (paste in Android -> Sign in with password).');
        } catch (err) {
          render(`✗ Clipboard copy failed: ${(err as Error).message}`);
        }
        return;
      }

      if (key === 'r') {
        try {
          currentData = await fetchSetupCard(fetchImpl, baseUrl, adminSecret, 'refresh');
          currentQr = currentData.setupUri ? await qrRenderer(currentData.setupUri) : '(QR unavailable)';
          render('✓ QR refreshed and enrollment window extended to 15 minutes.');
        } catch (err) {
          render(`✗ Refresh failed: ${(err as Error).message}`);
        }
        return;
      }

      if (key === 'f') {
        const tcpPort = currentData.lanPort ?? 8443;
        const udpPort = currentData.lanRendezvousPort ?? 41927;
        render('Opening Windows Firewall prompt (LocalSubnet TCP+UDP only)...');
        try {
          const res = await firewallEnabler(tcpPort, udpPort);
          try {
            firewallStatus = await firewallChecker(tcpPort);
          } catch {}
          if (res.ok) {
            render(`✓ Wi-Fi Firewall enabled (LocalSubnet TCP ${tcpPort}${udpPort > 0 ? ` + UDP ${udpPort}` : ''}).`);
          } else if (res.cancelled) {
            render('⚠ Firewall setup cancelled (UAC declined).');
          } else {
            render(`✗ Firewall setup failed: ${res.error ?? 'Unknown error'}`);
          }
        } catch (err) {
          render(`✗ Firewall setup failed: ${(err as Error).message}`);
        }
        return;
      }

      if (key === 'd') {
        // W4 / BRG-11: Require 2-press confirmation within 3 seconds so accidental keypresses never wipe paired phones
        if (now > pendingUnpairConfirmUntil) {
          pendingUnpairConfirmUntil = now + UNPAIR_CONFIRM_WINDOW_MS;
          render('⚠ Press [D] again within 3s to unpair ALL paired devices (any other key cancels).');
          return;
        }
        pendingUnpairConfirmUntil = 0;
        try {
          const res = await postRevokeAllDevices(fetchImpl, baseUrl, adminSecret);
          if (!res.ok) {
            render(`✗ Failed to unpair devices: ${res.error ?? 'Unknown error'}`);
            return;
          }
          currentData = await fetchSetupCard(fetchImpl, baseUrl, adminSecret, 'poll');
          currentQr = currentData.setupUri ? await qrRenderer(currentData.setupUri) : '(QR unavailable)';
          if (res.revokedCount > 0) {
            const wsInfo =
              res.disconnectedSockets > 0
                ? ` (disconnected ${res.disconnectedSockets} active session${res.disconnectedSockets === 1 ? '' : 's'})`
                : '';
            render(
              `✓ Unpaired ${res.revokedCount} device${res.revokedCount === 1 ? '' : 's'}${wsInfo}. Scan QR to pair a phone.`
            );
          } else {
            render('✓ No paired devices to unpair. Scan QR to pair a phone.');
          }
        } catch (err) {
          render(`✗ Unpair failed: ${(err as Error).message}`);
        }
        return;
      }

      if (key === 'u') {
        try {
          const installRootDir =
            deps?.installRootDir ?? resolveBridgeInstallPaths(import.meta.url).installRootDir;
          const guard = detectStandalonePcInstall(installRootDir, {
            allowInTest: deps?.allowPcUpdateInTest,
          });
          if (!guard.eligible) {
            render(
              `✗ PC self-update is disabled for this folder (${guard.reason}). Developer git checkouts should update via git pull.`
            );
            return;
          }
          render('Checking GitHub Releases for PC Bridge updates...');
          const rel = await fetchLatestPublicRelease(fetchImpl);
          if (!rel || !rel.pcZipAsset) {
            render('✗ Could not check GitHub Releases right now. Try again in a moment.');
            return;
          }
          if (compareSemver(rel.versionName, BRIDGE_VERSION) <= 0) {
            render(`✓ PC Bridge is already on the latest version (v${BRIDGE_VERSION}).`);
            return;
          }
          render(
            `Downloading v${rel.versionName} (${Math.max(1, Math.round(rel.pcZipAsset.sizeBytes / (1024 * 1024)))} MB, verifying SHA-256)...`
          );
          const zipBuf = await downloadVerifiedReleaseAsset(
            rel.pcZipAsset,
            MAX_RELEASE_ZIP_BYTES,
            fetchImpl
          );
          await applyPcBridgeZipUpdate(zipBuf, installRootDir, {
            skipTaskRestart: true,
            allowInTest: deps?.allowPcUpdateInTest,
          });
          let restarted = false;
          try {
            const restartResp = await fetchImpl(`${baseUrl}/admin/pc-update/restart`, {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'X-Bridge-Admin': adminSecret,
              },
              body: JSON.stringify({ reason: `setup-cli-update-v${rel.versionName}` }),
            });
            restarted = restartResp.ok;
          } catch {}
          render(
            restarted
              ? `✓ Updated PC Bridge to v${rel.versionName}! Background service is restarting cleanly (reopen Start-Remote-Lite.cmd to see the new wizard).`
              : `✓ Updated PC Bridge to v${rel.versionName}! Restart Start-Remote-Lite.cmd to launch the new version.`
          );
        } catch (err) {
          render(`✗ Update failed: ${(err as Error).message}`);
        }
        return;
      }

      if (key === 't') {
        const currentlyOn = Boolean(currentData.allowRemoteTurbo || currentData.allowRemoteAuto);
        const targetState = !currentlyOn;
        try {
          const res = await postToggleRemotePolicy(fetchImpl, baseUrl, adminSecret, targetState);
          if (!res.ok) {
            render(`✗ Failed to change Remote Auto/Turbo: ${res.error ?? 'Unknown error'}`);
            return;
          }
          currentData = await fetchSetupCard(fetchImpl, baseUrl, adminSecret, 'poll');
          currentQr = currentData.setupUri ? await qrRenderer(currentData.setupUri) : '(QR unavailable)';
          render(
            res.allowRemoteTurbo || res.allowRemoteAuto
              ? '✓ Remote Auto/Turbo ENABLED (saved to bridge.config.local.json).'
              : '✓ Remote Auto/Turbo LOCKED (saved to bridge.config.local.json).'
          );
        } catch (err) {
          render(`✗ Remote Auto/Turbo toggle failed: ${(err as Error).message}`);
        }
        return;
      }

      if (key === 'p') {
        stdin.off('data', onData);
        setRaw(false);
        try {
          stdout.write('\n--- Access Password Setup (min 10 chars, Esc/Ctrl+C to cancel) ---\n');
          const first = await passwordReader('New access password: ');
          if (first === null) {
            render('Password setup cancelled.');
            return;
          }
          const strength = validateAccessPasswordStrength(first);
          if (!strength.ok) {
            render(`✗ ${strength.messageEn}`);
            return;
          }
          const confirm = await passwordReader('Confirm password   : ');
          if (confirm === null) {
            render('Password setup cancelled.');
            return;
          }
          if (first !== confirm) {
            render('✗ Passwords do not match. Try again with [P].');
            return;
          }
          stdout.write('Securing password (PBKDF2 600,000 + Windows DPAPI)...\n');
          const res = await postSetPassword(fetchImpl, baseUrl, adminSecret, first);
          if (!res.ok) {
            render(`✗ Failed to save password: ${res.error ?? 'Unknown error'}`);
            return;
          }
          currentData = await fetchSetupCard(fetchImpl, baseUrl, adminSecret, 'poll');
          currentQr = currentData.setupUri ? await qrRenderer(currentData.setupUri) : '(QR unavailable)';
          const hint = currentData.locatorUri
            ? res.locatorRotated
              ? ' Press [L] to copy your NEW locator code for password login.'
              : ' Press [L] to copy your locator code for public APK password login.'
            : '';
          render(
            res.locatorRotated
              ? `✓ Access password updated & locator key rotated (protected by Windows DPAPI).${hint}`
              : `✓ Access password saved (protected by Windows DPAPI).${hint}`
          );
        } catch (err) {
          render(`✗ Password setup failed: ${(err as Error).message}`);
        } finally {
          if (!finished) {
            setRaw(true);
            stdin.resume();
            stdin.on('data', onData);
          }
        }
      }
    };

    const onData = (chunk: Buffer | string) => {
      if (busy || finished) return;
      const str = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
      if (!str) return;
      const firstChar = str[0];
      busy = true;
      void handleKey(firstChar).finally(() => {
        busy = false;
      });
    };

    setRaw(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runSetupCli().catch((err) => {
    console.error(`[setup] Error: ${(err as Error).message}`);
    process.exit(1);
  });
}
