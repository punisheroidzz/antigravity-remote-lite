import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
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
  devices: SetupCardDeviceDto[];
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

export function formatSetupScreen(
  data: SetupCardDataResponse,
  qrText: string,
  options?: { notice?: string; interactive?: boolean; nowMs?: number }
): string {
  const now = options?.nowMs ?? Date.now();
  const remainingMin =
    data.enrollmentWindowExpiresAt > now
      ? Math.max(1, Math.ceil((data.enrollmentWindowExpiresAt - now) / 60_000))
      : 0;
  const enrollmentStatus = data.keepEnrollmentAlwaysOpen
    ? 'Always open'
    : data.enrollmentOpen
      ? remainingMin > 0
        ? `Open (${remainingMin} min)`
        : 'Open (first device)'
      : 'Locked';

  const agStatus = data.antigravityStatus;
  const agLine = agStatus
    ? agStatus.desktopConnected
      ? `● Desktop connected${agStatus.desktopLsVersion ? ` (${agStatus.desktopLsVersion})` : ''}`
      : agStatus.agyAvailable
        ? '● CLI ready (open Antigravity Desktop for live sync)'
        : '○ Not detected (open Antigravity Desktop or install agy CLI)'
    : null;
  const syncLine =
    data.discoveryStatus === 'static_tunnel'
      ? '● Static tunnel'
      : data.discoveryStatus === 'gist_ready'
        ? data.relayStatus?.enabled
          ? `● Relays (${data.relayStatus.acceptedRelays}/${data.relayStatus.configuredRelays}) + Gist`
          : '● GitHub Gist active'
        : data.relayStatus?.enabled
          ? `● Built-in relays (${data.relayStatus.acceptedRelays}/${data.relayStatus.configuredRelays})`
          : null;

  const lines: string[] = [
    '',
    '========================================================================',
    `  Antigravity Remote Lite v${BRIDGE_VERSION} — PC Setup Wizard`,
    '========================================================================',
    `  Server name     : ${data.serverName}`,
    '  Bridge service  : ● Running',
    ...(agLine ? [`  Antigravity     : ${agLine}`] : []),
    `  Direct LAN TLS  : ${data.lanReady ? '● Ready' : '○ Starting…'}`,
    `  Remote relay    : ${data.tunnelReady ? '● Ready' : '○ Starting…'}`,
    ...(syncLine ? [`  Cross-reboot    : ${syncLine}`] : []),
    `  Access password : ${data.hasPassword ? '● Configured' : '○ Not set (optional)'}`,
    `  Paired devices  : ${data.activeV2Count} / ${data.maxPairedDevices}`,
    `  Enrollment      : ${enrollmentStatus} (keyId=${data.keyId})`,
    '------------------------------------------------------------------------',
    '  Scan this QR code in Antigravity Remote Lite on your Android phone:',
    '',
    qrText.trimEnd(),
    '',
    '  Security: pairing keys stay in memory only and are never saved to disk.',
    '------------------------------------------------------------------------',
  ];

  if (options?.interactive) {
    const primaryActions = [
      '[C] Copy pairing link',
      '[R] Refresh QR',
      '[D] Unpair devices',
    ];
    const secondaryActions = [
      '[P] Set password',
      ...(data.locatorUri ? ['[L] Copy locator code'] : []),
      '[U] Check updates',
      '[Q] Close window',
    ];
    lines.push(`  ${primaryActions.join('   ')}`);
    lines.push(`  ${secondaryActions.join('   ')}`);
  } else {
    lines.push('  Run `npm run setup` or `Start-Remote-Lite.cmd` in a terminal for hotkeys.');
  }

  if (options?.notice) {
    lines.push('');
    lines.push(`  ${options.notice}`);
  }
  lines.push('========================================================================');
  lines.push('');
  return lines.join('\n');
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
): Promise<{ ok: boolean; error?: string }> {
  const resp = await fetchImpl(`${baseUrl}/admin/auth/set-password`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Bridge-Admin': secret,
    },
    body: JSON.stringify({ password }),
  });
  const body = (await resp.json().catch(() => ({}))) as { ok?: boolean; error?: string };
  if (!resp.ok || !body.ok) {
    return { ok: false, error: body.error || `HTTP ${resp.status}` };
  }
  return { ok: true };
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
  let currentQr = currentData.setupUri ? await qrRenderer(currentData.setupUri) : '(QR unavailable)';

  const render = (notice?: string) => {
    if (interactive) {
      stdout.write('\u001b[2J\u001b[H');
    }
    stdout.write(formatSetupScreen(currentData, currentQr, { notice, interactive }));
  };

  render();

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
    const pollIntervalMs =
      deps?.pollIntervalMs !== undefined
        ? deps.pollIntervalMs
        : deps?.fetchImpl
          ? 0
          : 2_500;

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
            const changed =
              next.lanReady !== currentData.lanReady ||
              next.tunnelReady !== currentData.tunnelReady ||
              next.activeV2Count !== currentData.activeV2Count ||
              next.hasPassword !== currentData.hasPassword ||
              next.enrollmentOpen !== currentData.enrollmentOpen ||
              next.locatorUri !== currentData.locatorUri ||
              next.setupUri !== currentData.setupUri ||
              next.relayStatus?.acceptedRelays !== currentData.relayStatus?.acceptedRelays ||
              next.antigravityStatus?.mode !== currentData.antigravityStatus?.mode;
            if (changed) {
              const becameReady = !currentData.tunnelReady && next.tunnelReady;
              const pairedDelta = next.activeV2Count > currentData.activeV2Count;
              currentData = next;
              currentQr = currentData.setupUri ? await qrRenderer(currentData.setupUri) : '(QR unavailable)';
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
            ? ' Press [L] to copy your locator code for public APK password login.'
            : '';
          render(`✓ Access password saved (protected by Windows DPAPI).${hint}`);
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
