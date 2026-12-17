import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  dpapiProtectBytes,
  dpapiUnprotectBytes,
  writeFileAtomicWithRetrySync,
} from './e2ee.js';
import { expandLocalEnvVars, resolveWindowsDocumentsDir } from './path-jail.js';
import type { BridgeConfig } from './types.js';

export { resolveWindowsDocumentsDir };

export const BRIDGE_VERSION = '1.0.10';

export function getDefaultScratchDir(): string {
  const userProfile = process.env.USERPROFILE || os.homedir();
  return path.join(userProfile, '.gemini', 'antigravity', 'scratch');
}

export function getDefaultQuickChatDir(): string {
  return path.join(resolveWindowsDocumentsDir(), 'Antigravity-QuickChat');
}

export function getDefaultDataDir(): string {
  const localAppData =
    process.env.LOCALAPPDATA || path.join(process.env.USERPROFILE || os.homedir(), 'AppData', 'Local');
  return path.join(localAppData, 'antigravity-remote-lite');
}

/**
 * Resolves the Antigravity CLI (`agy.exe`) binary on Windows with explicit
 * `%LOCALAPPDATA%\agy\bin\agy.exe` priority (Phase 0 Pitfall P1).
 */
export function resolveAgyBinary(configuredPath?: string): string {
  if (configuredPath) {
    const expanded = expandLocalEnvVars(configuredPath);
    if (fs.existsSync(expanded)) return expanded;
  }
  if (process.env.AGY_PATH) {
    const expanded = expandLocalEnvVars(process.env.AGY_PATH);
    if (fs.existsSync(expanded)) return expanded;
  }
  const userProfile = process.env.USERPROFILE || os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(userProfile, 'AppData', 'Local');

  const candidates = [
    path.join(localAppData, 'agy', 'bin', 'agy.exe'),
    path.join(userProfile, '.local', 'bin', 'agy.exe'),
    path.join(userProfile, '.antigravity', 'bin', 'agy.exe'),
    path.join(localAppData, 'Programs', 'agy', 'agy.exe'),
    path.join(localAppData, 'antigravity', 'agy.exe'),
    path.join(localAppData, 'Antigravity', 'bin', 'agy.exe'),
  ];
  for (const candidate of candidates) {
    if (candidate && fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return 'agy';
}

export function isAgyBinaryAvailable(configuredPath?: string): { available: boolean; resolvedPath: string } {
  const resolved = resolveAgyBinary(configuredPath);
  if (resolved !== 'agy' && fs.existsSync(resolved)) {
    return { available: true, resolvedPath: resolved };
  }
  if (process.platform === 'win32') {
    try {
      const out = execFileSync('where.exe', ['agy'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        windowsHide: true,
        timeout: 2_000,
      }).trim();
      const firstLine = out.split(/\r?\n/)[0]?.trim();
      if (firstLine && fs.existsSync(firstLine)) {
        return { available: true, resolvedPath: firstLine };
      }
    } catch {
      // Not on PATH
    }
  }
  return { available: false, resolvedPath: resolved };
}

const VIRTUAL_NIC_PATTERN =
  /\b(?:wsl|hyper-v|vethernet|docker|virtualbox|vmware|vboxnet|tailscale|zerotier|wireguard|amnezia|radmin|hamachi|clash|nekoray|sing-box|wintun|outline|openvpn|proxifier|tun|tap|nordlynx|loopback|default switch|bluetooth|teredo|isatap)\b/i;

const PHYSICAL_LAN_NAME_PATTERN = /\b(?:wi-?fi|wlan|беспроводн|ethernet)\b/i;

export function detectAllPrivateLanIpv4s(): string[] {
  const ifaces = os.networkInterfaces();
  const primaryPhysical: string[] = [];
  const preferred: string[] = [];
  const fallback: string[] = [];

  for (const [name, entries] of Object.entries(ifaces)) {
    if (!entries) continue;
    const isVirtual = VIRTUAL_NIC_PATTERN.test(name);
    const isNamedPhysical = !isVirtual && PHYSICAL_LAN_NAME_PATTERN.test(name);
    for (const info of entries) {
      if (info.family !== 'IPv4' || info.internal) continue;
      if (
        info.address.startsWith('192.168.') ||
        info.address.startsWith('10.') ||
        /^172\.(1[6-9]|2\d|3[0-1])\./.test(info.address)
      ) {
        if (isVirtual) {
          fallback.push(info.address);
        } else if (isNamedPhysical) {
          primaryPhysical.push(info.address);
        } else {
          preferred.push(info.address);
        }
      }
    }
  }

  // Prefer named physical Wi-Fi/Ethernet NICs first, then other non-virtual RFC1918 NICs, then virtual NICs
  primaryPhysical.sort((a, b) => rankLanIpv4(a) - rankLanIpv4(b));
  preferred.sort((a, b) => rankLanIpv4(a) - rankLanIpv4(b));
  fallback.sort((a, b) => rankLanIpv4(a) - rankLanIpv4(b));
  return [...new Set([...primaryPhysical, ...preferred, ...fallback])];
}

function rankLanIpv4(ip: string): number {
  if (ip.startsWith('192.168.')) return 0;
  if (ip.startsWith('10.')) return 1;
  return 2;
}

export function detectPrimaryLanIpv4(): string | null {
  return detectAllPrivateLanIpv4s()[0] ?? null;
}

export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
}

export function buildAllowedHostSet(config: BridgeConfig, extraHosts: string[] = []): Set<string> {
  const set = new Set<string>([
    '127.0.0.1',
    `127.0.0.1:${config.port}`,
    'localhost',
    `localhost:${config.port}`,
    '[::1]',
    `[::1]:${config.port}`,
  ]);

  const addHost = (raw?: string) => {
    if (!raw || typeof raw !== 'string') return;
    const h = raw.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (!h) return;
    set.add(h);
    if (!h.includes(':') && config.port > 0) {
      set.add(`${h}:${config.port}`);
    }
  };

  if (config.host && config.host !== '0.0.0.0' && config.host !== '::') {
    addHost(config.host);
  }
  if (config.host === '0.0.0.0' || config.host === '::' || config.enableTls) {
    const lanIp = detectPrimaryLanIpv4();
    if (lanIp) addHost(lanIp);
  }
  if (config.tunnelHostname) {
    addHost(config.tunnelHostname);
  }
  for (const h of config.allowedHosts ?? []) {
    addHost(h);
  }
  for (const h of extraHosts) {
    addHost(h);
  }
  return set;
}

/**
 * Persists a shallow JSON patch into a local bridge config file atomically (pure UTF-8 without BOM).
 * Refuses to mutate `bridge.config.example.json`.
 */
export function persistBridgeConfigPatch(
  configPath: string,
  patch: Record<string, unknown>
): boolean {
  if (!configPath) return false;
  const resolved = path.resolve(configPath);
  if (path.basename(resolved).toLowerCase() === 'bridge.config.example.json') {
    return false;
  }
  let base: Record<string, unknown> = {};
  if (fs.existsSync(resolved)) {
    try {
      const text = fs.readFileSync(resolved, 'utf8').replace(/^\uFEFF/, '').trim();
      if (text) {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          base = parsed as Record<string, unknown>;
        }
      }
    } catch {
      return false;
    }
  }
  const merged = { ...base, ...patch };
  writeFileAtomicWithRetrySync(resolved, JSON.stringify(merged, null, 2) + '\n', {
    encoding: 'utf8',
    mode: 0o600,
  });
  return true;
}

/**
 * Resolves `tunnelToken` with automatic Windows DPAPI protection (v1.0.9 / Opus L2):
 * - Prefers `ARL_TUNNEL_TOKEN` env var if set (never written to disk).
 * - Transparently decrypts `dpapi:<base64>` values on Windows.
 * - On Windows, automatically seals plaintext `tunnelToken` inside `bridge.config.local.json`
 *   in-place using CurrentUser DPAPI so the token never remains plaintext on disk.
 */
function resolveAndProtectTunnelToken(
  rawToken: unknown,
  loadedConfigPath: string | null,
  protectOnDisk: boolean
): string | undefined {
  const envToken = (process.env.ARL_TUNNEL_TOKEN || '').trim();
  if (envToken) {
    return envToken;
  }
  if (typeof rawToken !== 'string') return undefined;
  const trimmed = rawToken.trim();
  if (!trimmed) return undefined;

  if (trimmed.startsWith('dpapi:')) {
    if (process.platform !== 'win32') {
      console.warn('[config] Ignoring dpapi:-protected tunnelToken on non-Windows platform.');
      return undefined;
    }
    try {
      const plain = dpapiUnprotectBytes(trimmed.slice('dpapi:'.length)).toString('utf8').trim();
      return plain || undefined;
    } catch (err) {
      console.warn(
        `[config] Failed to decrypt DPAPI-protected tunnelToken (${(err as Error).message}); named tunnel disabled until reconfigured.`
      );
      return undefined;
    }
  }

  // Plaintext token in local config -> automatically seal with Windows DPAPI on disk
  if (
    protectOnDisk &&
    process.platform === 'win32' &&
    loadedConfigPath &&
    path.basename(loadedConfigPath).toLowerCase() !== 'bridge.config.example.json'
  ) {
    try {
      const sealed = `dpapi:${dpapiProtectBytes(Buffer.from(trimmed, 'utf8'))}`;
      persistBridgeConfigPatch(loadedConfigPath, { tunnelToken: sealed });
      console.log(
        `[config] Protected tunnelToken with Windows DPAPI in ${path.basename(loadedConfigPath)}.`
      );
    } catch (err) {
      console.warn(
        `[config] Could not auto-seal tunnelToken with Windows DPAPI (${(err as Error).message}); continuing in memory.`
      );
    }
  }
  return trimmed;
}

export function loadBridgeConfig(
  customConfigPath?: string,
  options?: { protectTunnelTokenOnDisk?: boolean }
): BridgeConfig {
  const cwd = process.cwd();
  const candidates = [
    customConfigPath,
    path.join(cwd, 'bridge.config.local.json'),
    path.join(cwd, 'bridge', 'bridge.config.local.json'),
    path.join(cwd, 'bridge.config.example.json'),
    path.join(cwd, 'bridge', 'bridge.config.example.json'),
  ].filter((p): p is string => Boolean(p));

  let raw: Partial<BridgeConfig> = {};
  let loadedConfigPath: string | null = null;
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      try {
        // v1.0.9: Strip UTF-8 BOM (\uFEFF) so PowerShell 5.1 Set-Content -Encoding UTF8 never breaks JSON.parse
        const text = fs.readFileSync(candidate, 'utf8').replace(/^\uFEFF/, '').trim();
        if (!text) {
          throw new Error('Empty configuration file');
        }
        const parsed = JSON.parse(text);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Configuration root must be a JSON object');
        }
        raw = parsed as Partial<BridgeConfig>;
        loadedConfigPath = path.resolve(candidate);
        break;
      } catch (err) {
        // FRT-11: Quarantine corrupt/truncated config so Bridge never enters an infinite boot crash loop
        const stamp = Date.now();
        try {
          fs.renameSync(candidate, `${candidate}.corrupt-${stamp}`);
        } catch {}
        console.warn(
          `[config] Quarantined unreadable bridge config at ${path.basename(candidate)} (${(err as Error).message}); falling back to safe defaults.`
        );
      }
    }
  }

  const effectiveWritableConfigPath = loadedConfigPath
    ? path.basename(loadedConfigPath).toLowerCase() === 'bridge.config.example.json'
      ? path.join(path.dirname(loadedConfigPath), 'bridge.config.local.json')
      : loadedConfigPath
    : customConfigPath
      ? path.resolve(customConfigPath)
      : path.join(cwd, 'bridge.config.local.json');
  const resolvedTunnelToken = resolveAndProtectTunnelToken(
    raw.tunnelToken,
    loadedConfigPath,
    options?.protectTunnelTokenOnDisk !== false
  );

  const defaultRoots = [
    {
      id: 'documents',
      label: 'Documents',
      path: resolveWindowsDocumentsDir(),
    },
  ];

  const workspaceRoots =
    Array.isArray(raw.workspaceRoots) && raw.workspaceRoots.length > 0
      ? raw.workspaceRoots
      : defaultRoots;

  const host = typeof raw.host === 'string' && raw.host.trim() ? raw.host.trim() : '127.0.0.1';
  // QA-B2: auto-enable TLS whenever binding to a non-loopback interface so cleartext LAN URLs are never emitted
  const enableTls = Boolean(raw.enableTls === true) || !isLoopbackHost(host);
  const syncDesktopWindows = raw.syncDesktopWindows !== false;
  const syncDesktopWindowsLimit =
    typeof raw.syncDesktopWindowsLimit === 'number' &&
    Number.isInteger(raw.syncDesktopWindowsLimit) &&
    raw.syncDesktopWindowsLimit >= 1
      ? Math.min(raw.syncDesktopWindowsLimit, 1_000)
      : 500;
  const acpAppDataDir =
    typeof raw.acpAppDataDir === 'string' && raw.acpAppDataDir.trim()
      ? raw.acpAppDataDir.trim()
      : syncDesktopWindows
        ? 'antigravity'
        : undefined;
  const desktopBrainRoot =
    typeof raw.desktopBrainRoot === 'string' && raw.desktopBrainRoot.trim()
      ? expandLocalEnvVars(raw.desktopBrainRoot.trim())
      : undefined;

  return {
    host,
    port: typeof raw.port === 'number' && Number.isInteger(raw.port) && raw.port >= 0 ? raw.port : 8080,
    serverName:
      typeof raw.serverName === 'string' && raw.serverName.trim()
        ? raw.serverName.trim().slice(0, 48)
        : 'Antigravity-Laptop',
    dataDir:
      typeof raw.dataDir === 'string' && raw.dataDir.trim()
        ? expandLocalEnvVars(raw.dataDir.trim())
        : getDefaultDataDir(),
    agyBinaryPath: raw.agyBinaryPath ? expandLocalEnvVars(raw.agyBinaryPath) : undefined,
    workspaceRoots,
    extraDeniedSegments: Array.isArray(raw.extraDeniedSegments)
      ? raw.extraDeniedSegments.filter((s): s is string => typeof s === 'string' && s.trim().length > 0)
      : [],
    watchAllowlist: Array.isArray(raw.watchAllowlist) ? raw.watchAllowlist : [],
    allowedHosts: Array.isArray(raw.allowedHosts) ? raw.allowedHosts : [],
    tunnelHostname: raw.tunnelHostname,
    tunnelToken: resolvedTunnelToken,
    configFilePath: effectiveWritableConfigPath,
    discoveryRelays: Array.isArray(raw.discoveryRelays)
      ? raw.discoveryRelays.filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
      : undefined,
    antigravityInstallDir:
      typeof raw.antigravityInstallDir === 'string' && raw.antigravityInstallDir.trim()
        ? expandLocalEnvVars(raw.antigravityInstallDir.trim())
        : undefined,
    // Security ceiling locked OFF by default (P3 / RT-P0-1 / C3)
    allowRemoteAuto: Boolean(raw.allowRemoteAuto === true),
    allowRemoteTurbo: Boolean(raw.allowRemoteTurbo === true),
    turboTtlMs:
      typeof raw.turboTtlMs === 'number' && raw.turboTtlMs >= 60_000
        ? Math.min(raw.turboTtlMs, 60 * 60 * 1000)
        : 15 * 60 * 1000,
    maxActiveWorkers:
      typeof raw.maxActiveWorkers === 'number' && raw.maxActiveWorkers >= 1
        ? Math.min(raw.maxActiveWorkers, 16)
        : 6,
    workerIdleEvictMs:
      typeof raw.workerIdleEvictMs === 'number' && raw.workerIdleEvictMs >= 30_000
        ? raw.workerIdleEvictMs
        : 15 * 60 * 1000,
    enableTls,
    keepAwakeWhileActive: raw.keepAwakeWhileActive !== false,
    customRedactionPatternsFile: raw.customRedactionPatternsFile
      ? expandLocalEnvVars(raw.customRedactionPatternsFile)
      : undefined,
    brainRoots: Array.isArray(raw.brainRoots)
      ? raw.brainRoots.map((r) => expandLocalEnvVars(r))
      : undefined,
    previewRoots: Array.isArray(raw.previewRoots)
      ? raw.previewRoots
          .filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
          .map((r) => expandLocalEnvVars(r.trim()))
      : undefined,
    cliSettingsPath: raw.cliSettingsPath ? expandLocalEnvVars(raw.cliSettingsPath) : undefined,
    syncDesktopWindows,
    syncDesktopWindowsLimit,
    acpAppDataDir,
    desktopBrainRoot,
    autoReloadDesktopApp: Boolean(raw.autoReloadDesktopApp === true),
    enableGistDiscovery: raw.enableGistDiscovery !== false,
    quickChatDir:
      typeof raw.quickChatDir === 'string' && raw.quickChatDir.trim()
        ? expandLocalEnvVars(raw.quickChatDir.trim())
        : undefined,
    maxPairedDevices:
      typeof raw.maxPairedDevices === 'number' &&
      Number.isInteger(raw.maxPairedDevices) &&
      raw.maxPairedDevices >= 1
        ? Math.min(raw.maxPairedDevices, 20)
        : 3,
    autoLockEnrollmentAfterPair: raw.autoLockEnrollmentAfterPair !== false,
    keepEnrollmentAlwaysOpen: Boolean(raw.keepEnrollmentAlwaysOpen === true),
    allowLegacyBearerV1: Boolean(raw.allowLegacyBearerV1 === true),
    enableLanListener: raw.enableLanListener !== false,
    lanPort:
      typeof raw.lanPort === 'number' && Number.isInteger(raw.lanPort) && raw.lanPort >= 0 && raw.lanPort <= 65535
        ? raw.lanPort
        : 8443,
    enableLanRendezvous: raw.enableLanRendezvous !== false,
    lanRendezvousPort:
      typeof raw.lanRendezvousPort === 'number' &&
      Number.isInteger(raw.lanRendezvousPort) &&
      raw.lanRendezvousPort >= 0 &&
      raw.lanRendezvousPort <= 65535
        ? raw.lanRendezvousPort
        : 41927,
  };
}
