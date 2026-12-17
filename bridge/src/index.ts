import fs from 'node:fs';
import path from 'node:path';
import { BRIDGE_VERSION, isLoopbackHost, loadBridgeConfig } from './config.js';
import { resolveBridgeInstallPaths } from './github-release-updater.js';
import { promptSasApproval, renderTerminalQr } from './pair-cli.js';
import {
  applyDeferredPendingUpdateOnBoot,
  buildRelaunchArgsFromArgv,
  DEFAULT_RESTART_GUARD_DELAY_MS,
  removeBridgeStartupPidMarker,
  resolveLoopbackTestTimingOverrides,
  spawnDetachedRestartSafetyNet,
  writeBridgeStartupPidMarker,
} from './pc-auto-updater.js';
import { BridgeServer } from './server.js';
import { ensureCliDenyBaseline, isAutomatedTestEnvironment } from './security.js';
import { BridgeStorage } from './storage.js';
import {
  ManagedQuickTunnelSupervisor,
  startCloudflareNamedTunnel,
} from './tunnel.js';

async function notifyRunningBridgeAdmin(
  dataDir: string,
  route: string,
  payload: Record<string, unknown>
): Promise<Record<string, unknown> | null> {
  const adminFile = path.join(dataDir, 'admin.json');
  if (!fs.existsSync(adminFile)) return null;
  try {
    const admin = JSON.parse(fs.readFileSync(adminFile, 'utf8')) as {
      port?: number;
      secret?: string;
    };
    if (!admin.port || !admin.secret) return null;
    const resp = await fetch(`http://127.0.0.1:${admin.port}${route}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Bridge-Admin': admin.secret,
      },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) return null;
    return (await resp.json()) as Record<string, unknown>;
  } catch {
    return null;
  }
}

async function notifyRunningBridgeRevoke(
  dataDir: string,
  payload: { deviceId?: string; all?: boolean; legacyOnly?: boolean }
): Promise<number> {
  const data = await notifyRunningBridgeAdmin(dataDir, '/admin/devices/revoke', payload);
  return typeof data?.disconnectedSockets === 'number' ? data.disconnectedSockets : 0;
}

interface CliFlags {
  configPath?: string;
  host?: string;
  port?: number;
  pair: boolean;
  autoConfirmTest: boolean;
  tunnel: boolean;
  listDevices: boolean;
  revokeDeviceId?: string;
  revokeAll: boolean;
  revokeLegacy: boolean;
  rotateSetupKey: boolean;
}

function parseCliArgs(argv: string[]): CliFlags {
  const flags: CliFlags = {
    pair: false,
    autoConfirmTest: false,
    tunnel: false,
    listDevices: false,
    revokeAll: false,
    revokeLegacy: false,
    rotateSetupKey: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--config' && argv[i + 1]) {
      flags.configPath = argv[++i];
    } else if (a === '--host' && argv[i + 1]) {
      flags.host = argv[++i];
    } else if (a === '--port' && argv[i + 1]) {
      flags.port = Number(argv[++i]);
    } else if (a === '--pair') {
      flags.pair = true;
    } else if (a === '--auto-confirm-test') {
      flags.autoConfirmTest = true;
    } else if (a === '--tunnel') {
      flags.tunnel = true;
    } else if (a === '--list-devices') {
      flags.listDevices = true;
    } else if (a === '--revoke' && argv[i + 1]) {
      flags.revokeDeviceId = argv[++i];
    } else if (a === '--revoke-all') {
      flags.revokeAll = true;
    } else if (a === '--revoke-legacy') {
      flags.revokeLegacy = true;
    } else if (a === '--rotate-setup-key') {
      flags.rotateSetupKey = true;
    }
  }
  return flags;
}

async function main(): Promise<void> {
  const flags = parseCliArgs(process.argv.slice(2));
  const config = loadBridgeConfig(flags.configPath);

  // v1.0.9: On clean PCs without agy.exe, auto-create baseline ~/.gemini/antigravity-cli/settings.json
  // (.ssh, .env, .aws deny rules, pure UTF-8 without BOM) if missing so Desktop Turbo/Auto works out of the box.
  if (!isAutomatedTestEnvironment()) {
    try {
      const baseline = ensureCliDenyBaseline(config.cliSettingsPath);
      if (baseline.created) {
        console.log('[bridge] Created baseline CLI deny rules (~/.gemini/antigravity-cli/settings.json).');
      }
    } catch (err) {
      console.warn(
        `[bridge] Could not initialize baseline settings.json (${(err as Error).message}); remote Auto/Turbo will remain locked until configured.`
      );
    }
  }

  if (flags.host) config.host = flags.host;
  if (typeof flags.port === 'number' && Number.isInteger(flags.port) && flags.port >= 0) {
    config.port = flags.port;
  }

  if (flags.rotateSetupKey) {
    const res = await notifyRunningBridgeAdmin(config.dataDir, '/admin/setup-key/rotate', {});
    if (res && typeof res.keyId === 'string') {
      console.log(`[bridge] Rotated Master Setup Key (new keyId=${res.keyId}). Paired devices remain active.`);
      return;
    }
    console.error('[bridge] Running Bridge not found. Start Bridge first or use the Setup Card.');
    process.exit(1);
  }

  // Device management commands (run offline without launching server)
  if (flags.listDevices || flags.revokeDeviceId || flags.revokeAll || flags.revokeLegacy) {
    const storage = new BridgeStorage(config.dataDir);
    try {
      if (flags.revokeLegacy) {
        const count = storage.revokeLegacyBearerDevices();
        const disconnected = await notifyRunningBridgeRevoke(config.dataDir, { legacyOnly: true });
        console.log(
          `[bridge] Revoked ${count} legacy bearer_v1 device(s) (closed ${disconnected} active WebSocket session(s)).`
        );
        return;
      }
      if (flags.revokeAll) {
        const count = storage.revokeAllDevices();
        const disconnected = await notifyRunningBridgeRevoke(config.dataDir, { all: true });
        console.log(
          `[bridge] Revoked ${count} paired device(s) (closed ${disconnected} active WebSocket session(s)).`
        );
        return;
      }
      if (flags.revokeDeviceId) {
        const ok = storage.revokeDevice(flags.revokeDeviceId);
        const disconnected = await notifyRunningBridgeRevoke(config.dataDir, {
          deviceId: flags.revokeDeviceId,
        });
        console.log(
          ok
            ? `[bridge] Revoked device ${flags.revokeDeviceId} (closed ${disconnected} active WebSocket session(s)).`
            : `[bridge] Active device not found: ${flags.revokeDeviceId}.`
        );
        return;
      }
      const devices = storage.listDevices();
      if (devices.length === 0) {
        console.log('[bridge] No paired devices.');
      } else {
        for (const d of devices) {
          const status = d.revokedAt ? 'REVOKED' : 'ACTIVE';
          const scheme = d.authScheme ?? 'bearer_v1';
          console.log(`- ${d.deviceId}  ${d.deviceName}  [${scheme}]  [${status}]`);
        }
      }
    } finally {
      storage.close();
    }
    return;
  }

  // Hard security guard: --auto-confirm-test is strictly forbidden outside loopback!
  if (flags.autoConfirmTest && !isLoopbackHost(config.host)) {
    console.error('[bridge] Refusing to start: --auto-confirm-test is strictly restricted to loopback (127.0.0.1).');
    process.exit(1);
  }

  const installPaths = resolveBridgeInstallPaths(import.meta.url);
  const relaunchArgs = buildRelaunchArgsFromArgv(process.argv.slice(2));
  const testTiming = resolveLoopbackTestTimingOverrides();
  const restartGuardDelayMs = testTiming.restartGuardDelayMs ?? DEFAULT_RESTART_GUARD_DELAY_MS;

  // Boot-time deferred PC update: if a previous run deferred a verified zip due to
  // `deferred_remote_no_gist`, apply it right now BEFORE server.start() & tunnelSupervisor.start()!
  if (process.env.ARL_BOOT_UPDATE_RELAUNCHED !== '1') {
    const bootUpdate = await applyDeferredPendingUpdateOnBoot({
      dataDir: config.dataDir,
      installRootDir: installPaths.installRootDir,
      currentVersion: BRIDGE_VERSION,
    });
    if (bootUpdate.applied) {
      console.log(
        `[updater] Applied deferred PC Bridge update v${bootUpdate.versionName} on boot; relaunching cleanly...`
      );
      spawnDetachedRestartSafetyNet({
        dataDir: config.dataDir,
        bridgeDir: installPaths.bridgeDir,
        relaunchArgs,
        delayMs: restartGuardDelayMs,
        extraEnv: { ARL_BOOT_UPDATE_RELAUNCHED: '1' },
      });
      process.exit(0);
    }
  }

  writeBridgeStartupPidMarker(config.dataDir);

  let server: BridgeServer;
  let tunnelSupervisor: ManagedQuickTunnelSupervisor | null = null;
  let shuttingDown = false;

  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log('\n[bridge] Shutting down cleanly...');
    if (tunnelSupervisor) {
      await tunnelSupervisor.stop();
    }
    await server.stop();
    removeBridgeStartupPidMarker(config.dataDir);
    process.exit(0);
  };

  const handleGracefulRestart = async (reason: string) => {
    if (shuttingDown) return;
    console.log(
      `[bridge] Graceful restart requested (${reason}); arming detached relaunch safety net...`
    );
    try {
      spawnDetachedRestartSafetyNet({
        dataDir: config.dataDir,
        bridgeDir: installPaths.bridgeDir,
        relaunchArgs,
        delayMs: restartGuardDelayMs,
      });
    } catch (err) {
      console.warn(`[bridge] Failed to arm relaunch safety net: ${(err as Error).message}`);
    }
    await shutdown();
  };

  server = new BridgeServer({ config });
  server.setRequestGracefulRestartHook(handleGracefulRestart);
  server.setRequestGracefulShutdownHook(async () => {
    await shutdown();
  });
  let info: Awaited<ReturnType<BridgeServer['start']>>;
  try {
    info = await server.start();
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'EADDRINUSE' && isLoopbackHost(config.host) && !flags.port) {
      // FRT-13 / BRG-13: Always close the failed first BridgeServer before recreating on port 0
      await server.stop().catch(() => {});
      console.warn('[bridge] Configured local port is busy; selecting a free local port automatically...');
      config.port = 0;
      server = new BridgeServer({ config });
      server.setRequestGracefulRestartHook(handleGracefulRestart);
      server.setRequestGracefulShutdownHook(async () => {
        await shutdown();
      });
      try {
        info = await server.start();
      } catch (retryErr) {
        await server.stop().catch(() => {});
        removeBridgeStartupPidMarker(config.dataDir);
        throw retryErr;
      }
    } else {
      await server.stop().catch(() => {});
      removeBridgeStartupPidMarker(config.dataDir);
      throw err;
    }
  }
  const caps = server.getCapabilities();

  // RT-AUTH-05: Never log raw local port numbers or tunnel URLs into bridge-daemon.log
  console.log(
    `[bridge] Antigravity Remote Lite Bridge v${BRIDGE_VERSION} started (proto=${info.protocol}, loopback=${isLoopbackHost(info.host)}, keyId=${server.getIdentityStore().getKeyId()})`
  );
  console.log(
    `[bridge] Security policy: sandboxHealthy=${caps.sandboxHealthy}, allowRemoteAuto=${caps.allowRemoteAuto}, allowRemoteTurbo=${caps.allowRemoteTurbo}, legacyV1=${Boolean(config.allowLegacyBearerV1)}`
  );
  if (info.lanSpkiSha256) {
    console.log(
      `[bridge] LAN TLS listener ready (active=${info.lanPort > 0}, rendezvous=${info.lanRendezvousPort > 0}, spki=${info.lanSpkiSha256.slice(0, 18)}...)`
    );
  }

  if (flags.tunnel) {
    const localTarget = `${info.protocol}://127.0.0.1:${info.port}`;
    const useNamedTunnel = Boolean(config.tunnelToken && config.tunnelHostname);
    tunnelSupervisor = new ManagedQuickTunnelSupervisor(localTarget, {
      noTlsVerify: info.protocol === 'https',
      probeToken: server.getTunnelProbeToken(),
      ...(useNamedTunnel
        ? {
            startTunnelFn: (_target, opts) =>
              startCloudflareNamedTunnel(config.tunnelToken!, config.tunnelHostname!, {
                timeoutMs: opts?.timeoutMs,
              }),
          }
        : {}),
      onTunnelReady: async (tun) => {
        server.registerTunnelEndpoint(tun.url, tun.hostname, { skipSync: true });
        // RT-AUTH-05: Never print raw trycloudflare.com URL to daemon logs
        console.log(
          useNamedTunnel
            ? '[bridge] Named remote HTTPS tunnel ready (endpoint redacted from logs).'
            : '[bridge] Remote HTTPS tunnel ready (endpoint redacted from logs).'
        );
        const discUrl = await server.syncDiscoveryGist();
        const relayStatus = server.getRelayDiscoveryStatus();
        if (discUrl || relayStatus.acceptedRelays > 0) {
          console.log(
            `[bridge] Encrypted discovery synced (gist=${Boolean(discUrl)}, relays=${relayStatus.acceptedRelays}/${relayStatus.configuredRelays}).`
          );
        }
      },
    });
    server.setEnsureTunnelHealthyHook(async (opts) => {
      await tunnelSupervisor?.ensureHealthyNow(opts).catch(() => {});
    });
    server.setOnLanIpChangedHook(() => {
      tunnelSupervisor?.notifyNetworkChanged();
    });
    await tunnelSupervisor.start();
  }

  if (flags.pair) {
    if (config.allowLegacyBearerV1) {
      const started = server.openPairingWindow({
        autoConfirmLoopbackOnly: flags.autoConfirmTest,
        confirmCallback: flags.autoConfirmTest ? undefined : promptSasApproval,
      });
      await renderTerminalQr(started.qrPayload);
      console.log('[bridge] Legacy pairing window active for 90 seconds.');
    } else {
      server.getEnrollmentManager().openEnrollmentWindow(15 * 60 * 1000);
      console.log('[bridge] v0.2.0 enrollment window opened (15 min). Launch the Setup Card shortcut to display QR.');
    }
  }

  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());
}

main().catch((err) => {
  console.error(`[bridge] Fatal error: ${(err as Error).message}`);
  process.exit(1);
});
