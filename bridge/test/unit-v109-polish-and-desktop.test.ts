import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  AcpManager,
  parseAcpConfigOptions,
  RemotePolicyLockedError,
} from '../src/acp-manager.js';
import { AttachmentStore } from '../src/attachments.js';
import { BRIDGE_VERSION, loadBridgeConfig } from '../src/config.js';
import { DesktopLsClient, readCliDenyRules } from '../src/desktop-ls-client.js';
import { BridgeIdentityStore } from '../src/e2ee.js';
import {
  buildSignedRelayEvent,
  deriveDeviceRelaySlot,
  MAX_RELAY_FUTURE_SKEW_SEC,
  verifyAndDecryptRelayEvent,
} from '../src/nostr-relay.js';
import { Redactor } from '../src/redactor.js';
import { ensureCliDenyBaseline, inspectCliDenyBaseline } from '../src/security.js';
import { BridgeServer } from '../src/server.js';
import { formatSetupScreen, runSetupCli, type SetupCardDataResponse } from '../src/setup-cli.js';
import { BridgeStorage } from '../src/storage.js';
import { SwarmWatcher } from '../src/swarm-watcher.js';
import type { BridgeConfig } from '../src/types.js';

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rawHttpRequest(opts: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers: opts.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (opts.body !== undefined) {
      req.write(opts.body);
    }
    req.end();
  });
}

async function startFakeDesktopLs(options: {
  globalPreset: string;
  models: Array<{ key: string; model: string; label: string }>;
}): Promise<{
  port: number;
  csrf: string;
  daemonDir: string;
  expectedBinDir: string;
  fakePid: number;
  createdBodies: Record<string, unknown>[];
  sentBodies: Record<string, unknown>[];
  close: () => Promise<void>;
}> {
  const dir = makeTmpDir('arl-v109-ls-');
  const daemonDir = path.join(dir, 'daemon');
  const expectedBinDir = path.join(dir, 'bin');
  fs.mkdirSync(daemonDir, { recursive: true });
  fs.mkdirSync(expectedBinDir, { recursive: true });
  const csrf = `csrf_${crypto.randomBytes(8).toString('hex')}`;
  const fakePid = process.pid;
  const createdBodies: Record<string, unknown>[] = [];
  const sentBodies: Record<string, unknown>[] = [];
  const openStreams = new Set<http.ServerResponse>();
  let convCounter = 0;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    req.on('end', () => {
      const urlPath = req.url || '';
      if (
        urlPath.endsWith('/JetboxSubscribeToSummaries') ||
        urlPath.endsWith('/StreamCascadeReactiveUpdates')
      ) {
        res.writeHead(200, { 'Content-Type': 'application/connect+json' });
        openStreams.add(res);
        res.on('close', () => openStreams.delete(res));
        return;
      }
      let body: Record<string, unknown> = {};
      try {
        const txt = Buffer.concat(chunks).toString('utf8').trim();
        if (txt) body = JSON.parse(txt) as Record<string, unknown>;
      } catch {}

      if (urlPath.endsWith('/GetStatus')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, version: '2.36.0' }));
        return;
      }
      if (urlPath.endsWith('/GetPermissionSettings')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ globalPreset: options.globalPreset }));
        return;
      }
      if (urlPath.endsWith('/GetAvailableModels') || urlPath.endsWith('/GetCascadeModelConfigData')) {
        const modelsMap: Record<string, Record<string, unknown>> = {};
        for (const m of options.models) {
          modelsMap[m.key] = {
            displayName: m.label,
            model: m.model,
            supportsImages: true,
            supportsThinking: true,
          };
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ response: { models: modelsMap } }));
        return;
      }
      if (urlPath.endsWith('/ListProjects') || urlPath.endsWith('/ListConversations')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ projects: [], conversations: [] }));
        return;
      }
      if (urlPath.endsWith('/CreateConversation')) {
        convCounter += 1;
        createdBodies.push(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            conversation: {
              id: `conv-v109-${convCounter}`,
              metadata: { projectId: 'outside-of-project' },
            },
          })
        );
        return;
      }
      if (urlPath.endsWith('/StartCascade')) {
        convCounter += 1;
        createdBodies.push(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ cascadeId: `conv-v109-${convCounter}` }));
        return;
      }
      if (urlPath.endsWith('/SendUserCascadeMessage')) {
        sentBodies.push(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (urlPath.endsWith('/DeleteConversation')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({}));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({}));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as { port: number }).port;
  fs.writeFileSync(
    path.join(daemonDir, `hub_${port}.json`),
    JSON.stringify({
      pid: fakePid,
      httpsPort: port + 1,
      httpPort: port,
      csrfToken: csrf,
      lsVersion: '2.36.0',
    }),
    'utf8'
  );

  return {
    port,
    csrf,
    daemonDir,
    expectedBinDir,
    fakePid,
    createdBodies,
    sentBodies,
    close: async () => {
      for (const s of [...openStreams]) {
        try {
          s.end();
        } catch {}
      }
      openStreams.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

describe('v1.0.9 Out-of-the-Box Desktop Turbo, BOM Resilience, Public Models & Opus Polish (L1/L2/L5)', () => {
  it('auto-creates UTF-8 (no BOM) settings.json baseline without overwriting existing files, and strips UTF-8 BOM across config/security/LS readers', () => {
    const tmpDir = makeTmpDir('arl-v109-bom-');
    try {
      const settingsPath = path.join(tmpDir, '.gemini', 'antigravity-cli', 'settings.json');
      assert.equal(fs.existsSync(settingsPath), false);

      // 1. ensureCliDenyBaseline creates pure UTF-8 (no BOM) with .ssh, .env, .aws
      const created = ensureCliDenyBaseline(settingsPath);
      assert.equal(created.created, true);
      assert.equal(created.audit.exists, true);
      assert.equal(created.audit.hasBaselineDenyRules, true);
      const rawBytes = fs.readFileSync(settingsPath);
      assert.notEqual(rawBytes[0], 0xef, 'Auto-created settings.json MUST NOT carry UTF-8 BOM');

      // 2. Never overwrites existing user file
      const customContent = JSON.stringify({ permissions: { deny: ['read_file(**/.ssh/**)'] }, customFlag: 42 });
      fs.writeFileSync(settingsPath, customContent, 'utf8');
      const second = ensureCliDenyBaseline(settingsPath);
      assert.equal(second.created, false);
      assert.equal(second.audit.hasBaselineDenyRules, false);
      assert.equal(fs.readFileSync(settingsPath, 'utf8'), customContent);

      // 3. UTF-8 BOM (\uFEFF) files from PowerShell 5.1 parse cleanly in inspectCliDenyBaseline, readCliDenyRules & loadBridgeConfig
      const bomSettings =
        '\uFEFF' +
        JSON.stringify({
          permissions: {
            deny: ['read_file(**/.ssh/**)', 'read_file(**/.env)', 'read_file(**/.aws/**)'],
          },
        });
      fs.writeFileSync(settingsPath, bomSettings, 'utf8');
      const auditBom = inspectCliDenyBaseline(settingsPath);
      assert.equal(auditBom.hasBaselineDenyRules, true);
      assert.equal(auditBom.denyCount, 3);

      const denyRules = readCliDenyRules(settingsPath);
      assert.equal(denyRules.length, 3);

      const bomConfigPath = path.join(tmpDir, 'bridge.config.local.json');
      fs.writeFileSync(
        bomConfigPath,
        '\uFEFF' + JSON.stringify({ host: '127.0.0.1', port: 8081, allowRemoteAuto: true, allowRemoteTurbo: true }),
        'utf8'
      );
      const cfg = loadBridgeConfig(bomConfigPath, { protectTunnelTokenOnDisk: false });
      assert.equal(cfg.port, 8081);
      assert.equal(cfg.allowRemoteAuto, true);
      assert.equal(cfg.allowRemoteTurbo, true);
      assert.equal(cfg.configFilePath, path.resolve(bomConfigPath));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('selects live public-account models without falling back to STATIC_MODEL_ENUM_MAP or hardcoded gemini-4-neon', async () => {
    const tmpDir = makeTmpDir('arl-v109-models-');
    const wsDir = path.join(tmpDir, 'ws');
    const dataDir = path.join(tmpDir, 'data');
    const settingsPath = path.join(tmpDir, 'settings.json');
    fs.mkdirSync(wsDir, { recursive: true });
    ensureCliDenyBaseline(settingsPath);

    // Simulate a public Antigravity account that has Claude Sonnet & Gemini 3.8 Flash, but NO gemini-4-neon
    const fakeLs = await startFakeDesktopLs({
      globalPreset: 'AGENT_PERMISSION_PRESET_TURBO',
      models: [
        { key: 'claude-sonnet-4-5', model: 'MODEL_CLAUDE_4_5_SONNET', label: 'Claude Sonnet 4.5' },
        { key: 'gemini-2-5-pro', model: 'MODEL_GOOGLE_GEMINI_2_5_PRO', label: 'Gemini 2.5 Pro' },
      ],
    });

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir: fakeLs.daemonDir,
      expectedLsBinDir: fakeLs.expectedBinDir,
      processLookup: async () => new Map([[fakeLs.fakePid, path.join(fakeLs.expectedBinDir, 'language_server.exe')]]),
      cliSettingsPath: settingsPath,
    });

    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'PublicAccountPC',
      dataDir,
      workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: true,
      allowRemoteTurbo: true,
      turboTtlMs: 900_000,
      maxActiveWorkers: 4,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      cliSettingsPath: settingsPath,
      syncDesktopWindows: true,
      enableLanListener: false,
      enableLanRendezvous: false,
    };

    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });

      // 1. Live catalog populated -> resolveModelEnum('gemini-4-neon') MUST return undefined (NEVER static placeholder!)
      assert.equal(lsClient.resolveModelEnum('gemini-4-neon', 'high'), undefined);
      // Available live model MUST still resolve cleanly
      assert.equal(lsClient.resolveModelEnum('claude-sonnet-4-5', 'high'), 'MODEL_CLAUDE_4_5_SONNET');

      // 2. Creating a window picks a real model from the account's live catalog (never hardcoded gemini-4-neon)
      const win = await mgr.createWindow(wsDir, 'Public Chat', 'Общий диалог', { workspaceFree: true });
      assert.notEqual(win.model, 'gemini-4-neon');
      assert.ok(win.availableModels.some((m) => m.id === win.model));

      // 3. parseAcpConfigOptions without currentValue picks availableModels[0].id
      const parsedAcp = parseAcpConfigOptions({
        models: {
          availableModels: [
            { modelId: 'claude-sonnet-4-5', name: 'Claude Sonnet 4.5' },
            { modelId: 'gemini-2-5-pro', name: 'Gemini 2.5 Pro' },
          ],
        },
      });
      assert.equal(parsedAcp.model, 'claude-sonnet-4-5');
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('surfaces RemotePolicyLockedError instead of false Desktop-not-running when Desktop is TURBO without agy.exe, and toggles live via [T] + /admin/remote-policy', async () => {
    const tmpDir = makeTmpDir('arl-v109-turbo-toggle-');
    const wsDir = path.join(tmpDir, 'ws');
    const dataDir = path.join(tmpDir, 'data');
    const settingsPath = path.join(tmpDir, '.gemini', 'antigravity-cli', 'settings.json');
    const configPath = path.join(tmpDir, 'bridge.config.local.json');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.writeFileSync(
      configPath,
      JSON.stringify({ host: '127.0.0.1', port: 0, allowRemoteAuto: false, allowRemoteTurbo: false }, null, 2),
      'utf8'
    );

    const fakeLs = await startFakeDesktopLs({
      globalPreset: 'AGENT_PERMISSION_PRESET_TURBO',
      models: [{ key: 'claude-sonnet-4-5', model: 'MODEL_CLAUDE_4_5_SONNET', label: 'Claude Sonnet 4.5' }],
    });

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir: fakeLs.daemonDir,
      expectedLsBinDir: fakeLs.expectedBinDir,
      processLookup: async () => new Map([[fakeLs.fakePid, path.join(fakeLs.expectedBinDir, 'language_server.exe')]]),
      cliSettingsPath: settingsPath,
    });

    // Point agyBinaryPath to a guaranteed non-existent binary & make PATH empty for where.exe check by overriding agy path
    const missingAgy = path.join(tmpDir, 'nonexistent-agy-binary.exe');
    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'DesktopOnlyPC',
      dataDir,
      agyBinaryPath: missingAgy,
      configFilePath: configPath,
      workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 4,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      cliSettingsPath: settingsPath,
      syncDesktopWindows: true,
      enableLanListener: false,
      enableLanRendezvous: false,
    };

    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });
    const server = new BridgeServer({
      config: cfg,
      acpManager: mgr,
      skipAcl: true,
      allowHiddenTestSubtree: true,
      skipStartupSandboxProbe: false, // also proves sandbox probe is skipped cleanly when agy.exe is absent or auto is off
    });

    try {
      await server.start();
      const admin = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
        port: number;
        secret: string;
      };
      assert.ok(admin.port > 0 && admin.secret.length > 0);

      // 1. While allowRemoteTurbo=false and Desktop=TURBO: createWindow throws RemotePolicyLockedError
      // (NOTE: on developer PCs where real agy.exe is on PATH, we test both direct RemotePolicyLockedError check and /admin/remote-policy toggle)
      const prevPath = process.env.PATH;
      const prevLocalAppData = process.env.LOCALAPPDATA;
      const prevUserProfile = process.env.USERPROFILE;
      const prevAgyPath = process.env.AGY_PATH;
      process.env.PATH = tmpDir;
      process.env.LOCALAPPDATA = tmpDir;
      process.env.USERPROFILE = tmpDir;
      delete process.env.AGY_PATH;
      try {
        await assert.rejects(
          () => mgr.createWindow(wsDir, 'Test', 'Общий диалог', { workspaceFree: true }),
          (err: unknown) => {
            assert.ok(err instanceof RemotePolicyLockedError, `Expected RemotePolicyLockedError, got ${String(err)}`);
            assert.equal(err.code, 'REMOTE_POLICY_LOCKED');
            assert.ok(err.message.includes('[T]'));
            assert.ok(err.messageRu.includes('[T]'));
            return true;
          }
        );
      } finally {
        process.env.PATH = prevPath;
        if (prevLocalAppData === undefined) delete process.env.LOCALAPPDATA;
        else process.env.LOCALAPPDATA = prevLocalAppData;
        if (prevUserProfile === undefined) delete process.env.USERPROFILE;
        else process.env.USERPROFILE = prevUserProfile;
        if (prevAgyPath === undefined) delete process.env.AGY_PATH;
        else process.env.AGY_PATH = prevAgyPath;
      }

      // 2. Toggle ON via setup-cli [T] hotkey -> hits POST /admin/remote-policy, auto-creates settings.json, persists config!
      const fakeStdin = new EventEmitter() as NodeJS.ReadStream;
      (fakeStdin as { isTTY?: boolean }).isTTY = true;
      (fakeStdin as { setRawMode?: (m: boolean) => void }).setRawMode = () => {};
      (fakeStdin as { resume?: () => void }).resume = () => {};
      (fakeStdin as { pause?: () => void }).pause = () => {};
      let cliOut = '';
      const fakeStdout = {
        write: (chunk: string | Uint8Array) => {
          cliOut += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
          return true;
        },
      };

      const cliDone = runSetupCli(['--data-dir', dataDir], {
        stdin: fakeStdin,
        stdout: fakeStdout,
        isTty: true,
        qrRenderer: async () => '[QR]',
        pollIntervalMs: 0,
      });

      const waitOut = async (substr: string) => {
        const deadline = Date.now() + 5_000;
        while (!cliOut.includes(substr) && Date.now() < deadline) {
          await new Promise((r) => setTimeout(r, 25));
        }
        assert.ok(cliOut.includes(substr), `Expected setup-cli output to include "${substr}"`);
      };

      await waitOut('[T] Auto/Turbo: OFF');
      fakeStdin.emit('data', 't');
      await waitOut('Remote Auto/Turbo ENABLED');
      assert.ok(cliOut.includes('[T] Auto/Turbo: ON'));
      fakeStdin.emit('data', 'q');
      await cliDone;

      // Verify baseline settings.json was auto-created & bridge.config.local.json persisted allowRemoteTurbo=true
      assert.equal(fs.existsSync(settingsPath), true);
      assert.equal(inspectCliDenyBaseline(settingsPath).hasBaselineDenyRules, true);
      const savedCfg = JSON.parse(fs.readFileSync(configPath, 'utf8')) as {
        allowRemoteAuto: boolean;
        allowRemoteTurbo: boolean;
      };
      assert.equal(savedCfg.allowRemoteAuto, true);
      assert.equal(savedCfg.allowRemoteTurbo, true);
      assert.equal(mgr.getCapabilities().allowRemoteTurbo, true);

      // 3. Now createWindow succeeds directly on live Desktop LS in TURBO mode without touching agy.exe!
      const win = await mgr.createWindow(wsDir, 'After Toggle', 'Общий диалог', { workspaceFree: true });
      assert.equal(win.syncMode, 'live_desktop');
      assert.equal(win.policy, 'turbo');

      // 4. Verify formatSetupScreen shows version 1.0.9 and Remote Auto/Turbo status
      const sampleCard: SetupCardDataResponse = {
        setupUri: 'ag2://test',
        keyId: '0123456789abcdef',
        serverName: 'TestPC',
        enrollmentOpen: true,
        keepEnrollmentAlwaysOpen: false,
        enrollmentWindowExpiresAt: Date.now() + 600_000,
        maxPairedDevices: 3,
        activeV2Count: 0,
        hasPassword: false,
        lanReady: true,
        tunnelReady: true,
        locatorUri: null,
        allowRemoteAuto: true,
        allowRemoteTurbo: true,
        devices: [],
      };
      const screen = formatSetupScreen(sampleCard, '[QR]', { interactive: true });
      assert.ok(screen.includes(`v${BRIDGE_VERSION}`));
      assert.ok(screen.includes('Remote Auto/Trb'));
      assert.ok(screen.includes('[T] Auto/Turbo: ON'));
    } finally {
      await server.stop();
      storage.close();
      await fakeLs.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Opus L1: rotates kLoc on password change (preserving artifactIdKey & first-time kLoc) and rejects far-future relay events', async () => {
    const tmpDir = makeTmpDir('arl-v109-l1-');
    const dataDir = path.join(tmpDir, 'data');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });

    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'L1-Test',
      dataDir,
      workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      syncDesktopWindows: false,
      enableLanListener: false,
      enableLanRendezvous: false,
      discoveryRelays: [],
    };

    const server = new BridgeServer({
      config: cfg,
      skipAcl: true,
      skipStartupSandboxProbe: true,
      allowHiddenTestSubtree: true,
    });

    try {
      await server.start();
      const admin = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
        port: number;
        secret: string;
      };
      const identity = server.getIdentityStore();
      const initialKLoc = identity.getLocatorKeyB64Url();
      const initialArtifactKey = identity.deriveArtifactIdKey();
      const initialPub = identity.getServerIdPubSpkiB64();

      // 1. First-time password setup keeps initial kLoc
      const res1 = await rawHttpRequest({
        port: admin.port,
        method: 'POST',
        path: '/admin/auth/set-password',
        headers: {
          Host: `127.0.0.1:${admin.port}`,
          'Content-Type': 'application/json',
          'X-Bridge-Admin': admin.secret,
        },
        body: JSON.stringify({ password: 'First-Strong-Pass#2026!' }),
      });
      assert.equal(res1.status, 200);
      const body1 = JSON.parse(res1.body) as { ok: boolean; locatorRotated: boolean };
      assert.equal(body1.ok, true);
      assert.equal(body1.locatorRotated, false);
      assert.equal(identity.getLocatorKeyB64Url(), initialKLoc);
      assert.ok(identity.deriveArtifactIdKey().equals(initialArtifactKey));

      // 2. Changing an existing password rotates kLoc while preserving artifactIdKey & serverIdPub
      const res2 = await rawHttpRequest({
        port: admin.port,
        method: 'POST',
        path: '/admin/auth/set-password',
        headers: {
          Host: `127.0.0.1:${admin.port}`,
          'Content-Type': 'application/json',
          'X-Bridge-Admin': admin.secret,
        },
        body: JSON.stringify({ password: 'Second-Strong-Pass#2026!' }),
      });
      assert.equal(res2.status, 200);
      const body2 = JSON.parse(res2.body) as { ok: boolean; locatorRotated: boolean };
      assert.equal(body2.ok, true);
      assert.equal(body2.locatorRotated, true);
      const rotatedKLoc = identity.getLocatorKeyB64Url();
      assert.notEqual(rotatedKLoc, initialKLoc, 'Changing password MUST rotate kLoc (Opus L1)');
      assert.equal(identity.getServerIdPubSpkiB64(), initialPub, 'serverIdPub MUST remain immutable');
      assert.ok(
        identity.deriveArtifactIdKey().equals(initialArtifactKey),
        'deriveArtifactIdKey MUST remain immutable across kLoc rotation'
      );

      // 3. Reloading from disk preserves both rotated kLoc and original artifactIdKey
      const reloaded = new BridgeIdentityStore(dataDir, { skipDpapi: process.platform !== 'win32' });
      assert.equal(reloaded.getLocatorKeyB64Url(), rotatedKLoc);
      assert.ok(reloaded.deriveArtifactIdKey().equals(initialArtifactKey));

      // 4. Relay future timestamp rejection (> nowSec + 600s)
      const discKey = crypto.randomBytes(32);
      const slot = deriveDeviceRelaySlot(discKey, initialPub, 'dev_future_test');
      const nowSec = 1_800_000_000;

      const okEvent = buildSignedRelayEvent({
        slot,
        seq: 5,
        ts: (nowSec + 300) * 1000,
        createdAt: nowSec + 300,
        remoteUrl: 'https://valid-skew.trycloudflare.com',
        lanUrl: null,
        lanSpkiSha256: null,
        serverIdPriv: identity.getServerIdPriv(),
      });
      assert.ok(
        verifyAndDecryptRelayEvent(okEvent, slot, { serverIdPubSpkiB64: initialPub, nowSec }),
        'Event within +300s clock skew must be accepted'
      );

      const futureCreatedAtEv = buildSignedRelayEvent({
        slot,
        seq: 6,
        ts: nowSec * 1000,
        createdAt: nowSec + MAX_RELAY_FUTURE_SKEW_SEC + 1,
        remoteUrl: 'https://squatted-future.trycloudflare.com',
        lanUrl: null,
        lanSpkiSha256: null,
        serverIdPriv: identity.getServerIdPriv(),
      });
      assert.equal(
        verifyAndDecryptRelayEvent(futureCreatedAtEv, slot, { serverIdPubSpkiB64: initialPub, nowSec }),
        null,
        'Event with created_at > nowSec + 600 MUST be rejected (Opus L1)'
      );

      const futureInnerTsEv = buildSignedRelayEvent({
        slot,
        seq: 7,
        ts: (nowSec + MAX_RELAY_FUTURE_SKEW_SEC + 60) * 1000,
        createdAt: nowSec,
        remoteUrl: 'https://squatted-ts.trycloudflare.com',
        lanUrl: null,
        lanSpkiSha256: null,
        serverIdPriv: identity.getServerIdPriv(),
      });
      assert.equal(
        verifyAndDecryptRelayEvent(futureInnerTsEv, slot, { serverIdPubSpkiB64: initialPub, nowSec }),
        null,
        'Event with inner ts > (nowSec + 600) * 1000 MUST be rejected'
      );
    } finally {
      await server.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Opus L2: auto-seals plaintext tunnelToken with Windows DPAPI in bridge.config.local.json and supports ARL_TUNNEL_TOKEN env override', () => {
    const tmpDir = makeTmpDir('arl-v109-l2-');
    const cfgPath = path.join(tmpDir, 'bridge.config.local.json');
    const plainSecret = 'cf_named_tunnel_test_secret_token_v109_0123456789abcdef';
    const prevEnv = process.env.ARL_TUNNEL_TOKEN;
    try {
      delete process.env.ARL_TUNNEL_TOKEN;
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({ host: '127.0.0.1', port: 8080, tunnelToken: plainSecret }, null, 2),
        'utf8'
      );

      const cfg1 = loadBridgeConfig(cfgPath);
      assert.equal(cfg1.tunnelToken, plainSecret);

      if (process.platform === 'win32') {
        const diskJson = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { tunnelToken: string };
        assert.ok(
          diskJson.tunnelToken.startsWith('dpapi:'),
          'Plaintext tunnelToken in bridge.config.local.json MUST be auto-sealed with DPAPI on Windows (Opus L2)'
        );
        assert.equal(
          fs.readFileSync(cfgPath, 'utf8').includes(plainSecret),
          false,
          'Plaintext tunnelToken MUST NOT remain on disk after sealing'
        );

        // Second load transparently decrypts dpapi: value back to the original secret
        const cfg2 = loadBridgeConfig(cfgPath);
        assert.equal(cfg2.tunnelToken, plainSecret);
      }

      // ARL_TUNNEL_TOKEN env override takes precedence without touching disk
      process.env.ARL_TUNNEL_TOKEN = 'env_override_tunnel_token_987654321';
      const cfgEnv = loadBridgeConfig(cfgPath);
      assert.equal(cfgEnv.tunnelToken, 'env_override_tunnel_token_987654321');
    } finally {
      if (prevEnv === undefined) delete process.env.ARL_TUNNEL_TOKEN;
      else process.env.ARL_TUNNEL_TOKEN = prevEnv;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Opus L5: install-autostart.ps1 replaces slow Get-Content -Tail with fast .NET FileStream tail reader and parses cleanly in PowerShell', () => {
    const bridgeRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
    const autostartPath = path.join(bridgeRoot, 'scripts', 'install-autostart.ps1');
    const scriptText = fs.readFileSync(autostartPath, 'utf8');

    assert.equal(
      /Get-Content[^\r\n]*-Tail\b/i.test(scriptText),
      false,
      'install-autostart.ps1 MUST NOT use slow Get-Content -Tail (Opus L5)'
    );
    assert.ok(scriptText.includes('Read-FastLogTail'));
    assert.ok(scriptText.includes('Read-FastDaemonLogTail'));
    assert.ok(scriptText.includes('System.IO.File]::Open'));

    if (process.platform === 'win32') {
      const tmpDir = makeTmpDir('arl-v109-l5-');
      try {
        const fakeLocalAppData = path.join(tmpDir, 'LocalAppData');
        const dataDir = path.join(fakeLocalAppData, 'antigravity-remote-lite');
        fs.mkdirSync(dataDir, { recursive: true });
        const logPath = path.join(dataDir, 'bridge-daemon.log');

        // Write a >1.4 MiB adversarial log (1.2 MiB single line + 6,000 regular lines + secret token to scrub)
        const hugeLine = 'X'.repeat(1_250_000) + '\n';
        const manyLines: string[] = [];
        for (let i = 1; i <= 5_500; i++) {
          manyLines.push(`line-${i} Bearer secret_tok_${i}`);
        }
        fs.writeFileSync(logPath, hugeLine + manyLines.join('\n') + '\n', 'utf8');

        const t0 = Date.now();
        execFileSync(
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'Bypass',
            '-File',
            autostartPath,
            '-RefreshScriptsOnly',
          ],
          {
            env: { ...process.env, LOCALAPPDATA: fakeLocalAppData },
            stdio: 'pipe',
            windowsHide: true,
          }
        );
        const elapsedMs = Date.now() - t0;
        assert.ok(elapsedMs < 10_000, `Fast .NET tail took too long: ${elapsedMs}ms`);

        // Verify generated run-bridge-daemon.ps1 parses with 0 PowerShell AST errors
        const generatedPs1 = path.join(dataDir, 'run-bridge-daemon.ps1');
        assert.equal(fs.existsSync(generatedPs1), true);
        execFileSync(
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'Bypass',
            '-Command',
            "$e=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile($env:GEN_PS1,[ref]$null,[ref]$e); if($e -and $e.Count -gt 0){ $e | ForEach-Object { Write-Error $_.Message }; exit 1 }",
          ],
          {
            env: { ...process.env, GEN_PS1: generatedPs1 },
            stdio: 'pipe',
            windowsHide: true,
          }
        );

        // Verify trimmed log dropped the 1.2 MiB old single line, kept <=5000 tail lines, and scrubbed Bearer tokens
        const trimmedText = fs.readFileSync(logPath, 'utf8');
        const trimmedLines = trimmedText.trim().split(/\r?\n/);
        assert.ok(trimmedLines.length <= 5_000, `Expected <=5000 lines, got ${trimmedLines.length}`);
        assert.equal(trimmedText.includes('secret_tok_5500'), false, 'Secrets must be scrubbed during tail trim');
        assert.ok(trimmedText.includes('line-5500 Bearer <redacted-token>'));
        assert.equal(trimmedText.includes('XXXXXXXXXXXX'), false, 'Oversized old single line must be trimmed out');
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });
});
