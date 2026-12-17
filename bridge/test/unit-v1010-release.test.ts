import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import QRCode from 'qrcode';
import { WebSocket, WebSocketServer } from 'ws';
import {
  AcpManager,
  AUTHORITATIVE_RECONCILE_INTERVAL_MS,
  PromptRevertError,
  RemotePolicyLockedError,
} from '../src/acp-manager.js';
import { ArtifactPreviewStore } from '../src/artifact-preview.js';
import { AttachmentStore } from '../src/attachments.js';
import { BRIDGE_VERSION } from '../src/config.js';
import {
  compactUnifiedDiffPreview,
  DesktopLsClient,
  isHollowDesktopSummary,
  isUnstartedBlankDesktopSummary,
  normalizeRevertActionType,
  normalizeUnifiedDiffLineType,
} from '../src/desktop-ls-client.js';
import { sweepOrphanGistTempFiles } from '../src/discovery.js';
import {
  buildArl2CanonicalString,
  buildEnrollTranscript,
  buildSetupUri,
  clientStartWsE2eeHandshake,
  computeEnrollClientProof,
  computeEnrollInitTag,
  computeX25519SharedSecret,
  decryptAes256GcmB64Url,
  deriveEnrollAuthKey,
  deriveEnrollSessionKeys,
  deriveMasterKeyId,
  EMPTY_SHA256_HEX,
  encryptAes256GcmB64Url,
  generateX25519Keypair,
} from '../src/e2ee.js';
import { deriveSyntheticVersionCode } from '../src/github-release-updater.js';
import { isRevertTargetPathAllowed } from '../src/path-jail.js';
import { Redactor } from '../src/redactor.js';
import { BridgeServer } from '../src/server.js';
import {
  enableLanFirewallRules,
  formatSetupScreen,
  runSetupCli,
  type SetupCardDataResponse,
} from '../src/setup-cli.js';
import { BridgeStorage } from '../src/storage.js';
import { SwarmWatcher } from '../src/swarm-watcher.js';
import type { BridgeConfig, ChatMessageDto, ChatRevertedPayloadDto } from '../src/types.js';

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function encodeConnectFrame(obj: unknown): Buffer {
  const payload = Buffer.from(JSON.stringify(obj), 'utf8');
  const frame = Buffer.alloc(5 + payload.length);
  frame[0] = 0;
  frame.writeUInt32BE(payload.length, 1);
  payload.copy(frame, 5);
  return frame;
}

function rawHttpRequest(opts: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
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
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}

async function waitFor(pred: () => boolean, timeoutMs = 4_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!pred() && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.equal(pred(), true, 'Timed out waiting for condition');
}

const VALID_1X1_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aK3cAAAAASUVORK5CYII=',
  'base64'
);

interface MiniFakeLsState {
  csrfToken: string;
  globalPreset: string;
  conversations: Array<Record<string, unknown>>;
  failListPage2: boolean;
  getConversationMap: Map<string, { exists: boolean; archived: boolean }>;
  revertPreviewHandler: (body: Record<string, unknown>) => { status: number; body: Record<string, unknown> } | Promise<{ status: number; body: Record<string, unknown> }>;
  revertExecHandler: (body: Record<string, unknown>) => { status: number; body: Record<string, unknown> } | Promise<{ status: number; body: Record<string, unknown> }>;
  onCancel?: (cascadeId: string) => void;
  cancelCalls: string[];
  sendMessageCalls: Array<Record<string, unknown>>;
  revertPreviewCalls: Array<Record<string, unknown>>;
  revertExecCalls: Array<Record<string, unknown>>;
  stateStreams: Map<string, Set<http.ServerResponse>>;
  summaryStreams: Set<http.ServerResponse>;
}

async function startMiniFakeDesktopLs(globalPreset = 'AGENT_PERMISSION_PRESET_DEFAULT'): Promise<{
  port: number;
  state: MiniFakeLsState;
  pushSummary: (payload: Record<string, unknown>) => void;
  pushState: (cid: string, payload: Record<string, unknown>) => void;
  close: () => Promise<void>;
}> {
  const state: MiniFakeLsState = {
    csrfToken: crypto.randomBytes(12).toString('hex'),
    globalPreset,
    conversations: [],
    failListPage2: false,
    getConversationMap: new Map(),
    revertPreviewHandler: () => ({ status: 200, body: {} }),
    revertExecHandler: () => ({ status: 200, body: {} }),
    cancelCalls: [],
    sendMessageCalls: [],
    revertPreviewCalls: [],
    revertExecCalls: [],
    stateStreams: new Map(),
    summaryStreams: new Set(),
  };

  const server = http.createServer((req, res) => {
    const urlPath = req.url || '';
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', async () => {
      const rawBuf = Buffer.concat(chunks);
      let body: Record<string, unknown> = {};
      try {
        const text =
          (req.headers['content-type'] || '').includes('connect+json') && rawBuf.length >= 5
            ? rawBuf.subarray(5, 5 + rawBuf.readUInt32BE(1)).toString('utf8')
            : rawBuf.toString('utf8');
        if (text.trim()) body = JSON.parse(text) as Record<string, unknown>;
      } catch {}

      const sendJson = (status: number, obj: unknown) => {
        const s = JSON.stringify(obj);
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(s);
      };

      if (urlPath.endsWith('/GetUserStatus')) {
        return sendJson(200, { userStatus: { name: 'Test' } });
      }
      if (urlPath.endsWith('/GetPermissionSettings')) {
        return sendJson(200, { globalPreset: state.globalPreset });
      }
      if (urlPath.endsWith('/GetAvailableModels')) {
        return sendJson(200, { models: [] });
      }
      if (urlPath.endsWith('/ListProjects')) {
        return sendJson(200, { projects: [] });
      }
      if (urlPath.endsWith('/ListConversations')) {
        const token = typeof body.pageToken === 'string' ? body.pageToken : '';
        if (state.failListPage2 && token === 'page2') {
          return sendJson(500, { message: 'Simulated page 2 failure' });
        }
        if (state.failListPage2 && !token) {
          return sendJson(200, {
            conversations: state.conversations.slice(0, 1),
            nextPageToken: 'page2',
          });
        }
        return sendJson(200, { conversations: state.conversations, nextPageToken: '' });
      }
      if (urlPath.endsWith('/GetConversation')) {
        const cid = String(body.conversationId || body.id || '');
        const entry = state.getConversationMap.get(cid);
        if (!entry || !entry.exists) {
          return sendJson(404, { code: 'not_found', message: 'not found' });
        }
        return sendJson(200, {
          conversation: {
            id: cid,
            annotations: { archived: entry.archived },
            metadata: { projectId: 'outside-of-project' },
          },
        });
      }
      if (urlPath.endsWith('/GetRevertPreview')) {
        state.revertPreviewCalls.push(body);
        const r = await state.revertPreviewHandler(body);
        return sendJson(r.status, r.body);
      }
      if (urlPath.endsWith('/RevertToCascadeStep')) {
        state.revertExecCalls.push(body);
        const r = await state.revertExecHandler(body);
        return sendJson(r.status, r.body);
      }
      if (urlPath.endsWith('/CancelCascadeInvocation')) {
        const cid = String(body.cascadeId || '');
        state.cancelCalls.push(cid);
        state.onCancel?.(cid);
        return sendJson(200, {});
      }
      if (urlPath.endsWith('/SendUserCascadeMessage')) {
        state.sendMessageCalls.push(body);
        return sendJson(200, {});
      }
      if (urlPath.endsWith('/JetboxSubscribeToSummaries')) {
        res.writeHead(200, { 'Content-Type': 'application/connect+json' });
        res.flushHeaders();
        state.summaryStreams.add(res);
        res.on('close', () => state.summaryStreams.delete(res));
        return;
      }
      if (urlPath.endsWith('/StreamAgentStateUpdates')) {
        const cid = String(body.conversationId || '');
        res.writeHead(200, { 'Content-Type': 'application/connect+json' });
        res.flushHeaders();
        let set = state.stateStreams.get(cid);
        if (!set) {
          set = new Set();
          state.stateStreams.set(cid, set);
        }
        set.add(res);
        res.on('close', () => set?.delete(res));
        return;
      }
      sendJson(200, {});
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;

  return {
    port,
    state,
    pushSummary: (payload) => {
      const frame = encodeConnectFrame(payload);
      for (const s of state.summaryStreams) {
        try {
          s.write(frame);
        } catch {}
      }
    },
    pushState: (cid, payload) => {
      const frame = encodeConnectFrame(payload);
      for (const s of state.stateStreams.get(cid) ?? []) {
        try {
          s.write(frame);
        } catch {}
      }
    },
    close: async () => {
      for (const s of state.summaryStreams) {
        try {
          s.end();
        } catch {}
      }
      for (const set of state.stateStreams.values()) {
        for (const s of set) {
          try {
            s.end();
          } catch {}
        }
      }
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function writeFakeHubJson(daemonDir: string, pid: number, httpPort: number, csrfToken: string): void {
  fs.writeFileSync(
    path.join(daemonDir, `hub_${pid}.json`),
    JSON.stringify({
      pid,
      httpPort,
      httpsPort: 0,
      lsVersion: '2.35.2',
      csrfToken,
    }),
    'utf8'
  );
}

describe('v1.0.10 Unified Release — All 5 Workstreams & Blind-Spot Shields (CB-01..11, W1..5, RT-01/05, QA-F2)', () => {
  it('WS1 (CB-01/02): compact setup screen <=44x78, scrollback clear, 8s tunnel wait, strict redraw suppression, and zero-injection [F] firewall helper', async () => {
    assert.equal(BRIDGE_VERSION, '1.0.10');
    assert.equal(deriveSyntheticVersionCode(BRIDGE_VERSION), 21);

    const mk = crypto.randomBytes(32);
    const demoGistId = '0123456789abcdef0123456789abcdef';
    const uris = [
      buildSetupUri(demoGistId, mk, {
        lanUrl: 'https://192.168.1.42:8443',
        lanSpkiSha256: 'a'.repeat(64),
      }),
      buildSetupUri(demoGistId, mk, {
        remoteUrl: 'https://demo-quick-tunnel-check.trycloudflare.com',
        lanUrl: 'https://192.168.1.42:8443',
        lanSpkiSha256: 'a'.repeat(64),
      }),
      buildSetupUri(demoGistId, mk, {
        remoteUrl: 'https://bridge.example-custom-host.org',
        lanUrl: 'https://192.168.1.42:8443',
        lanSpkiSha256: 'a'.repeat(64),
        pinnedCustomHost: 'bridge.example-custom-host.org',
      }),
    ];

    const sampleCard: SetupCardDataResponse = {
      setupUri: uris[2],
      keyId: '0123456789abcdef',
      serverName: 'Workstation-2026-LongNameTest',
      enrollmentOpen: true,
      keepEnrollmentAlwaysOpen: false,
      enrollmentWindowExpiresAt: Date.now() + 15 * 60_000,
      maxPairedDevices: 3,
      activeV2Count: 1,
      hasPassword: true,
      lanReady: true,
      lanPort: 8443,
      lanRendezvousPort: 41927,
      tunnelReady: true,
      locatorUri: 'arl-loc://demo',
      discoveryStatus: 'relay_ready',
      relayStatus: { enabled: true, configuredRelays: 6, acceptedRelays: 6, lastPublishedAt: Date.now() },
      antigravityStatus: {
        desktopConnected: true,
        desktopLsVersion: '2.35.2',
        agyAvailable: true,
        mode: 'live_desktop',
      },
      allowRemoteAuto: true,
      allowRemoteTurbo: true,
      devices: [],
    };

    for (const uri of uris) {
      const qr = await QRCode.toString(uri, {
        type: 'terminal',
        small: true,
        errorCorrectionLevel: 'L',
        margin: 1,
      });
      const screen = formatSetupScreen(sampleCard, qr, {
        interactive: true,
        notice: '⚠ Remote tunnel offline/blocked — LAN QR ready. Press [F] for Wi-Fi.',
        firewallStatus: { allowed: false, networkCategory: 'Public', ruleCount: 0, checked: true },
      });
      const lines = screen.trimEnd().split('\n');
      assert.ok(lines.length <= 44, `Expected <=44 lines, got ${lines.length} for URI len ${uri.length}`);
      for (const ln of lines) {
        const visible = ln.replace(/\u001b\[[0-9;]*m/g, '');
        assert.ok(visible.length <= 78, `Line exceeded 78 visible cols (${visible.length}): ${visible}`);
      }
      assert.equal(/\bvpn\b/i.test(screen), false);
      assert.ok(screen.includes('[F] Wi-Fi Firewall'));
    }

    // Verify bounded initial tunnel wait + strict redraw suppression on telemetry churn + [F] hotkey
    const tmpDir = makeTmpDir('arl-v1010-setup-');
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'admin.json'),
        JSON.stringify({ port: 49991, secret: 'test-admin-sec' }),
        'utf8'
      );
      let pollSeq = 0;
      let qrRenderCount = 0;
      const mockFetch = (async () => {
        pollSeq += 1;
        // Stay offline during initial wait, then churn acceptedRelays & antigravityStatus.mode WITHOUT changing setupUri!
        const card: SetupCardDataResponse = {
          ...sampleCard,
          setupUri: uris[0],
          tunnelReady: false,
          relayStatus: {
            enabled: true,
            configuredRelays: 6,
            acceptedRelays: Math.min(6, pollSeq),
            lastPublishedAt: Date.now(),
          },
          antigravityStatus: {
            desktopConnected: pollSeq > 2,
            desktopLsVersion: '2.35.2',
            agyAvailable: true,
            mode: pollSeq > 2 ? 'live_desktop' : 'cli_ready',
          },
        };
        return new Response(JSON.stringify(card), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as unknown as typeof fetch;

      const fakeStdin = Object.assign(new EventEmitter(), {
        isTTY: true,
        isRaw: false,
        setRawMode() {},
        resume() {},
        pause() {},
      }) as unknown as NodeJS.ReadStream;

      let out = '';
      let fwEnableCalls: Array<{ tcp: number; udp: number }> = [];
      let fwAllowed = false;

      const cli = runSetupCli(['--data-dir', tmpDir], {
        fetchImpl: mockFetch,
        stdin: fakeStdin,
        stdout: { write: (s: string) => { out += s; return true; } },
        isTty: true,
        qrRenderer: async () => {
          qrRenderCount += 1;
          return '██ QR ██';
        },
        initialTunnelWaitMs: 60,
        initialTunnelPollMs: 20,
        pollIntervalMs: 30,
        firewallChecker: async () => ({
          allowed: fwAllowed,
          networkCategory: 'Public',
          ruleCount: fwAllowed ? 2 : 0,
          checked: true,
        }),
        firewallEnabler: async (tcp, udp) => {
          fwEnableCalls.push({ tcp, udp });
          fwAllowed = true;
          return { ok: true };
        },
      });

      await waitFor(() => out.includes('LAN QR ready. Press [F] for Wi-Fi.'));
      const clearsAfterInitial = (out.match(/\u001b\[3J\u001b\[2J\u001b\[H/g) || []).length;
      assert.equal(clearsAfterInitial, 1, 'Initial render must emit \\x1b[3J\\x1b[2J\\x1b[H once');

      // Wait across 4+ background telemetry ticks -> ZERO redundant QR redraws!
      await new Promise((r) => setTimeout(r, 150));
      const clearsAfterChurn = (out.match(/\u001b\[3J\u001b\[2J\u001b\[H/g) || []).length;
      assert.equal(clearsAfterChurn, 1, 'Telemetry churn (acceptedRelays/AG mode) MUST NOT redraw QR');
      assert.equal(qrRenderCount, 1);

      // Press [F] -> invokes firewallEnabler(8443, 41927) and updates status
      fakeStdin.emit('data', Buffer.from('f'));
      await waitFor(() => out.includes('Wi-Fi Firewall enabled (LocalSubnet TCP 8443 + UDP 41927)'));
      assert.deepEqual(fwEnableCalls, [{ tcp: 8443, udp: 41927 }]);

      fakeStdin.emit('data', Buffer.from('q'));
      await cli;

      // Zero-injection spawn check for enableLanFirewallRules (paths with quotes/spaces/brackets passed via env!)
      let capturedArgs: readonly string[] = [];
      let capturedEnv: NodeJS.ProcessEnv | undefined;
      let capturedShell: unknown;
      const weirdPath = "C:\\Path With 'Quotes' & [Brackets]\\enable-lan-firewall.ps1";
      const fwRes = await enableLanFirewallRules(8443, 41927, {
        scriptPath: weirdPath,
        allowInTest: true,
        spawnImpl: ((_cmd: string, args: readonly string[], opts: { env?: NodeJS.ProcessEnv; shell?: unknown }) => {
          capturedArgs = args;
          capturedEnv = opts.env;
          capturedShell = opts.shell;
          const child = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
          setImmediate(() => child.emit('close', 0));
          return child as never;
        }) as never,
      });
      assert.equal(fwRes.ok, true);
      assert.equal(capturedShell, false);
      assert.equal(capturedArgs.join(' ').includes(weirdPath), false, 'Path MUST never be interpolated into args');
      assert.equal(capturedArgs.join(' ').includes('($q + $s + $q)'), true, 'RT-V1010-02: must double-quote $env:ARL_FW_SCRIPT via [char]34');
      assert.equal(capturedEnv?.ARL_FW_SCRIPT, weirdPath);
      assert.equal(capturedEnv?.ARL_FW_TCP, '8443');
      assert.equal(capturedEnv?.ARL_FW_UDP, '41927');

      // RT-V1010-02: scriptPath containing double-quote or CR/LF MUST be rejected before spawning
      const badQuoteRes = await enableLanFirewallRules(8443, 41927, {
        scriptPath: 'C:\\Bad"Dir\\enable-lan-firewall.ps1',
        allowInTest: true,
        spawnImpl: (() => {
          throw new Error('spawn must not be called on quoted scriptPath');
        }) as never,
      });
      assert.equal(badQuoteRes.ok, false);

      // PowerShell AST check for enable-lan-firewall.ps1 & Start-Remote-Lite.cmd WT_SESSION guard
      const bridgeRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
      const fwPs1 = path.join(bridgeRoot, 'scripts', 'enable-lan-firewall.ps1');
      const fwContent = fs.readFileSync(fwPs1, 'utf8');
      assert.ok(fwContent.includes('-Profile Private,Public'));
      assert.ok(fwContent.includes('-RemoteAddress LocalSubnet'));
      assert.equal(fwContent.includes('-Program'), false, 'Must not create over-broad -Program node.exe rule');
      if (process.platform === 'win32') {
        execFileSync(
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'Bypass',
            '-Command',
            '$e=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile($env:FW_PS1,[ref]$null,[ref]$e); if($e -and $e.Count -gt 0){ exit 1 }',
          ],
          { env: { ...process.env, FW_PS1: fwPs1 }, stdio: 'pipe', windowsHide: true }
        );
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('WS1 (CB-03): BridgeServer publishes LAN-only Nostr boot/dev slots when Cloudflare is offline while keeping loc strictly WAN-only', async () => {
    const tmpDir = makeTmpDir('arl-v1010-cb03-');
    const dataDir = path.join(tmpDir, 'data');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });

    const receivedEvents: Array<Record<string, unknown>> = [];
    const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
    await new Promise<void>((resolve) => wss.once('listening', resolve));
    const relayPort = (wss.address() as AddressInfo).port;
    wss.on('connection', (ws) => {
      ws.on('message', (data) => {
        try {
          const arr = JSON.parse(data.toString('utf8')) as unknown[];
          if (arr[0] === 'EVENT' && arr[1] && typeof arr[1] === 'object') {
            const ev = arr[1] as Record<string, unknown>;
            receivedEvents.push(ev);
            ws.send(JSON.stringify(['OK', ev.id, true, '']));
          }
        } catch {}
      });
    });

    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'DPI-LAN-PC',
        dataDir,
        workspaceRoots: [{ id: 'w', label: 'W', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        discoveryRelays: [`ws://127.0.0.1:${relayPort}`],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        syncDesktopWindows: false,
        enableGistDiscovery: false,
        enableLanListener: true,
        lanPort: 0,
        enableLanRendezvous: false,
      },
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
      detectLanIpv4s: () => ['192.168.10.55'],
    });

    try {
      await server.start();
      // Password set (would trigger loc if remoteUrl existed), enrollment open (triggers boot), NO Cloudflare tunnel!
      server.getIdentityStore().setAccessPassword('StrongDpiPass!2026');
      await server.syncDiscoveryGist();
      // Expect strictly 1 event (boot slot with LAN hint), ZERO loc slot (RT-V3-01 WAN-only preserved!)
      assert.equal(receivedEvents.length, 1, 'Expected boot slot published even with remoteTunnelUrl === null');
    } finally {
      await server.stop();
      wss.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('WS2 (CB-04/05/06 & Opus W1..W5): blocks hollow tombstones, protects closed real chats, resurrects blank->titled, preserves running w/o ts, and blocks mid-pagination mass-prune', async () => {
    const tmpDir = makeTmpDir('arl-v1010-ws2-');
    const dataDir = path.join(tmpDir, 'data');
    const daemonDir = path.join(tmpDir, 'daemon');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });

    const fakeLs = await startMiniFakeDesktopLs('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 64101;
    const binDir = path.join(tmpDir, 'Antigravity', 'resources', 'bin');
    writeFakeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    storage.saveDevice({
      deviceId: 'dev_ws2_test',
      deviceName: 'WS2 Test Phone',
      tokenHash: crypto.randomBytes(32).toString('hex'),
      authScheme: 'bearer_v1',
      devicePubKey: null,
      discKeyDpapi: null,
      createdAt: Date.now(),
      revokedAt: null,
    });
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: binDir,
      processLookup: async () => new Map([[fakePid, path.join(binDir, 'language_server.exe')]]),
    });

    const now = Date.now();
    const ghostDeadCid = 'dead0001-1111-2222-3333-444444444444';
    const ghostJetboxCid = 'dead0002-1111-2222-3333-444444444444';
    const userClosedRealCid = 'a1a10001-1111-2222-3333-444444444444';
    const blankPrunedCid = 'b2b20001-1111-2222-3333-444444444444';
    const runningNoTsCid = 'c3c30001-1111-2222-3333-444444444444';
    const oldZeroMsgRealCid = 'd4d40001-1111-2222-3333-444444444444';
    const page2ChatCid = 'e5e50001-1111-2222-3333-444444444444';

    const makeWinRow = (windowId: string, acpSessionId: string, title: string, closed: boolean, updatedAt: number) => ({
      windowId,
      acpSessionId,
      title,
      cwd: wsDir,
      cwdDisplay: 'Общий диалог',
      policy: 'default' as const,
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: updatedAt - 60_000,
      updatedAt,
      closed,
    });

    const computeDeskId = (cid: string) =>
      `desk_${crypto.createHash('sha256').update(cid).digest('hex').slice(0, 12)}`;

    // Seed pre-existing windows:
    // 1a. Pre-existing dead ghost row absent from ListConversations -> startup authoritative reconcile confirms 404 & prunes
    storage.upsertWindow(makeWinRow(computeDeskId(ghostDeadCid), ghostDeadCid, 'Диалог на ноутбуке', false, now - 86_400_000));
    // 1b. Pre-existing open window that starts alive, then receives a hollow Jetbox tombstone -> live self-heal prune
    storage.upsertWindow(makeWinRow(computeDeskId(ghostJetboxCid), ghostJetboxCid, 'Jetbox Ghost Candidate', false, now - 600_000));
    // 2. Explicitly user-closed custom-titled real chat (closed = 1, updated_at = now from markWindowClosed) -> MUST NOT resurrect! (CB-05)
    storage.upsertWindow(makeWinRow(computeDeskId(userClosedRealCid), userClosedRealCid, 'User Closed Real Chat', true, now));
    // 3. Previously blank-pruned placeholder tab (closed = 1, default title) -> MUST resurrect once titled/started! (W2)
    storage.upsertWindow(makeWinRow(computeDeskId(blankPrunedCid), blankPrunedCid, 'Диалог на ноутбуке', true, now));
    // 4. Legitimate 20-day-old chat with 0 SQLite messages (storage.ts:318 retention) -> MUST stay preserved! (W1)
    storage.upsertWindow(makeWinRow(computeDeskId(oldZeroMsgRealCid), oldZeroMsgRealCid, 'Older Real Chat', false, now - 20 * 86_400_000));
    // 5. Chat that lives on page 2 of ListConversations -> MUST survive mid-pagination failure! (CB-04)
    storage.upsertWindow(makeWinRow(computeDeskId(page2ChatCid), page2ChatCid, 'Page 2 Real Chat', false, now - 300_000));

    fakeLs.state.getConversationMap.set(ghostDeadCid, { exists: false, archived: true });
    fakeLs.state.getConversationMap.set(ghostJetboxCid, { exists: true, archived: false });
    fakeLs.state.getConversationMap.set(oldZeroMsgRealCid, { exists: true, archived: false });
    fakeLs.state.getConversationMap.set(page2ChatCid, { exists: true, archived: false });
    fakeLs.state.conversations = [
      {
        id: oldZeroMsgRealCid,
        metadata: { projectId: 'outside-of-project', createTime: new Date(now - 20 * 86_400_000).toISOString() },
        annotations: { title: 'Older Real Chat' },
        state: { updateTime: new Date(now - 20 * 86_400_000).toISOString(), runState: 'RUN_STATE_IDLE', stepCount: 6 },
      },
      {
        id: page2ChatCid,
        metadata: { projectId: 'outside-of-project', createTime: new Date(now - 300_000).toISOString() },
        annotations: { title: 'Page 2 Real Chat' },
        state: { updateTime: new Date(now - 300_000).toISOString(), runState: 'RUN_STATE_IDLE', stepCount: 4 },
      },
      {
        id: ghostJetboxCid,
        metadata: { projectId: 'outside-of-project', createTime: new Date(now - 600_000).toISOString() },
        annotations: { title: 'Jetbox Ghost Candidate' },
        state: { updateTime: new Date(now - 600_000).toISOString(), runState: 'RUN_STATE_IDLE', stepCount: 2 },
      },
    ];

    const mgr = new AcpManager(
      {
        host: '127.0.0.1',
        port: 0,
        serverName: 'WS2-Test',
        dataDir,
        workspaceRoots: [{ id: 'w', label: 'W', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        syncDesktopWindows: true,
      },
      storage,
      redactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(redactor, null),
      { desktopLsClient: lsClient }
    );

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      await waitFor(() => fakeLs.state.summaryStreams.size > 0);

      // Pure classification unit checks (zero Date.now() fabrication, W4)
      assert.equal(
        isHollowDesktopSummary({
          hasExplicitTimestamp: false,
          hasRealTitleOrSummary: false,
          stepCount: null,
          runState: 'idle',
        }),
        true
      );
      assert.equal(
        isUnstartedBlankDesktopSummary({
          cascadeId: 'x',
          title: 'Диалог на ноутбуке',
          summary: '',
          createdAtMs: now - 10_000,
          updatedAtMs: now - 10_000,
          runState: 'idle',
          workspaceUris: [],
          archived: false,
          parentConversationId: null,
          hasExplicitTimestamp: true,
          hasRealTitleOrSummary: false,
          stepCount: 0,
        }),
        true
      );

      // Confirm startup authoritative reconcile pruned ghostDeadCid while keeping ghostJetboxCid open
      assert.equal(mgr.getWindow(computeDeskId(ghostDeadCid)), null, 'Authoritative startup reconcile MUST confirm & prune dead ghost');
      assert.ok(mgr.getWindow(computeDeskId(ghostJetboxCid)), 'Live chat must survive startup before becoming hollow');

      // Now delete ghostJetboxCid on LS and push Jetbox frame exercising:
      // - hollow CLI tombstone for pre-existing ghostJetboxCid (live Jetbox self-heal prune!)
      // - userClosedRealCid (old timestamp <= closed updated_at, custom title -> MUST NOT resurrect!)
      // - blankPrunedCid (gained title & stepCount=2 -> MUST resurrect despite old timestamp!)
      // - runningNoTsCid (CASCADE_RUN_STATUS_RUNNING with NO timestamps -> MUST NOT be dropped, W3!)
      fakeLs.state.getConversationMap.set(ghostJetboxCid, { exists: false, archived: true });
      fakeLs.pushSummary({
        updates: {
          [ghostJetboxCid]: {
            source: 'CORTEX_TRAJECTORY_SOURCE_CLI',
            trajectoryMetadata: {},
          },
          [userClosedRealCid]: {
            summary: 'User Closed Real Chat',
            stepCount: 10,
            createdTime: new Date(now - 3_600_000).toISOString(),
            lastModifiedTime: new Date(now - 60_000).toISOString(),
          },
          [blankPrunedCid]: {
            summary: 'Started Blank Tab',
            stepCount: 2,
            createdTime: new Date(now - 120_000).toISOString(),
            lastModifiedTime: new Date(now - 120_000).toISOString(),
          },
          [runningNoTsCid]: {
            status: 'CASCADE_RUN_STATUS_RUNNING',
            trajectoryMetadata: {},
          },
        },
      });

      await waitFor(
        () =>
          !mgr.getWindow(computeDeskId(ghostJetboxCid)) &&
          Boolean(mgr.getWindow(computeDeskId(blankPrunedCid))) &&
          Boolean(mgr.getWindow(computeDeskId(runningNoTsCid)))
      );
      assert.equal(mgr.getWindow(computeDeskId(ghostJetboxCid)), null, 'Hollow tombstone MUST self-heal prune');
      assert.equal(mgr.getWindow(computeDeskId(userClosedRealCid)), null, 'CB-05: User-closed real chat MUST NOT resurrect');
      assert.ok(mgr.getWindow(computeDeskId(blankPrunedCid)), 'W2: Blank-pruned tab MUST resurrect once titled/started');
      assert.ok(mgr.getWindow(computeDeskId(runningNoTsCid)), 'W3: Running frame without timestamps MUST NOT be dropped');
      assert.ok(mgr.getWindow(computeDeskId(oldZeroMsgRealCid)), 'W1: 20d-old real chat with 0 SQLite msgs MUST survive');

      // CB-04: Mid-pagination page-2 error returns complete=false and MUST NOT prune page2ChatCid!
      fakeLs.state.failListPage2 = true;
      const partialRes = await lsClient.listConversationsWithStatus(500, { projectId: 'outside-of-project' });
      assert.equal(partialRes.complete, false);
      assert.equal(partialRes.items.length, 1);

      await mgr.reconcileDesktopSync({ fromBackgroundTimer: false });
      assert.ok(
        mgr.getWindow(computeDeskId(page2ChatCid)),
        'CB-04: Mid-pagination failure MUST NOT prune page 2+ chats'
      );
      assert.equal(AUTHORITATIVE_RECONCILE_INTERVAL_MS, 5 * 60_000);
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('WS3 (CB-07/08/09): 1:1 Desktop Prompt Revert — stepIndex=-1, Connect-JSON enums, hunk compaction, SQLite inversion-safe delete, PathJail carve-out, active-turn cancel & WS chat.reverted', async () => {
    // 1. Unit check enum normalization & hunk compaction on 2,400-line file (CB-07)
    assert.equal(normalizeRevertActionType('CODE_REVERT_ACTION_TYPE_DELETE'), 'delete');
    assert.equal(normalizeRevertActionType('CODE_REVERT_ACTION_TYPE_CREATE'), 'create');
    assert.equal(normalizeRevertActionType('CODE_REVERT_ACTION_TYPE_MODIFY'), 'modify');
    assert.equal(normalizeRevertActionType(3), 'delete');
    assert.equal(normalizeUnifiedDiffLineType('UNIFIED_DIFF_LINE_TYPE_INSERT'), 'insert');
    assert.equal(normalizeUnifiedDiffLineType('UNIFIED_DIFF_LINE_TYPE_DELETE'), 'delete');
    assert.equal(normalizeUnifiedDiffLineType(3), 'unchanged');

    const hugeDiffLines = Array.from({ length: 2_400 }, (_, i) => ({
      text: `line ${i + 1}`,
      type: (i === 500 ? 'delete' : i === 501 ? 'insert' : 'unchanged') as 'insert' | 'delete' | 'unchanged',
    }));
    const compacted = compactUnifiedDiffPreview(hugeDiffLines);
    assert.equal(compacted.addedLines, 1);
    assert.equal(compacted.removedLines, 1);
    assert.ok(compacted.unifiedDiffPreview.split('\n').length <= 15, 'Must compact 2,400 lines to +/-3 context hunk');
    assert.ok(compacted.unifiedDiffPreview.includes('-line 501'));
    assert.ok(compacted.unifiedDiffPreview.includes('+line 502'));

    // 2. Unit check CB-09 PathJail carve-out vs sensitive blocks
    const tmpDir = makeTmpDir('arl-v1010-ws3-');
    const dataDir = path.join(tmpDir, 'data');
    const daemonDir = path.join(tmpDir, 'daemon');
    const wsDir = path.join(tmpDir, 'ws');
    const brainRoot = path.join(tmpDir, 'fakehome', '.gemini', 'antigravity', 'brain');
    const scratchRoot = path.join(tmpDir, 'fakehome', '.gemini', 'antigravity', 'scratch');
    const cascadeId = 'rev00001-1111-2222-3333-444444444444';
    const otherCascadeId = 'oth00002-1111-2222-3333-444444444444';
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(path.join(brainRoot, cascadeId, 'browser_sandbox', 'uploads'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, cascadeId, '.system_generated', 'logs'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, otherCascadeId), { recursive: true });
    fs.mkdirSync(scratchRoot, { recursive: true });
    fs.mkdirSync(path.join(tmpDir, 'fakehome', '.gemini', 'antigravity-cli'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, '.custom-vault'), { recursive: true });

    const jailOpts = {
      cascadeId,
      desktopBrainRoots: [brainRoot],
      scratchRoots: [scratchRoot],
      dataDir,
      windowCwd: wsDir,
      extraDeniedSegments: ['.custom-vault'],
    };
    assert.equal(isRevertTargetPathAllowed(path.join(wsDir, 'app.ts'), jailOpts).allowed, true);
    assert.equal(isRevertTargetPathAllowed(path.join(brainRoot, cascadeId, 'plan.md'), jailOpts).allowed, true);
    assert.equal(isRevertTargetPathAllowed(path.join(scratchRoot, 'draft.md'), jailOpts).allowed, true);
    assert.equal(isRevertTargetPathAllowed(path.join(brainRoot, otherCascadeId, 'plan.md'), jailOpts).allowed, false);
    assert.equal(isRevertTargetPathAllowed(path.join(brainRoot, cascadeId, '.system_generated', 'logs', 'a.md'), jailOpts).allowed, false);
    assert.equal(isRevertTargetPathAllowed(path.join(brainRoot, cascadeId, 'browser_sandbox', 'uploads', 'a.png'), jailOpts).allowed, false);
    assert.equal(isRevertTargetPathAllowed(path.join(tmpDir, 'fakehome', '.gemini', 'antigravity-cli', 'settings.json'), jailOpts).allowed, false);
    assert.equal(isRevertTargetPathAllowed(path.join(wsDir, '.env'), jailOpts).allowed, false);
    assert.equal(isRevertTargetPathAllowed(path.join(wsDir, '.custom-vault', 'note.md'), jailOpts).allowed, false);
    assert.equal(isRevertTargetPathAllowed(path.join(dataDir, 'bridge.db'), jailOpts).allowed, false);

    // RT-V1010-01 + RT-V1010-03: Positive root containment, Windows system roots, nested browser_sandbox uploads/downloads, and intermediate NTFS junctions!
    if (process.platform === 'win32') {
      const sysVerdict = isRevertTargetPathAllowed('C:\\Windows\\System32\\drivers\\etc\\hosts', jailOpts);
      assert.equal(sysVerdict.allowed, false);
      assert.equal(sysVerdict.reason, 'SYSTEM_ROOT_BLOCKED');
    }
    const outsideDir = path.join(tmpDir, 'unrelated-outside-project');
    fs.mkdirSync(outsideDir, { recursive: true });
    const outsideVerdict = isRevertTargetPathAllowed(path.join(outsideDir, 'other.ts'), jailOpts);
    assert.equal(outsideVerdict.allowed, false);
    assert.equal(outsideVerdict.reason, 'OUTSIDE_ALLOWED_ROOTS');

    fs.mkdirSync(path.join(brainRoot, cascadeId, 'browser_sandbox', 'sub', 'uploads'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, cascadeId, 'browser_sandbox', 'a', 'b', 'downloads'), { recursive: true });
    assert.equal(
      isRevertTargetPathAllowed(path.join(brainRoot, cascadeId, 'browser_sandbox', 'sub', 'uploads', 'leak.png'), jailOpts).allowed,
      false,
      'RT-V1010-03: nested browser_sandbox/**/uploads MUST be denied'
    );
    assert.equal(
      isRevertTargetPathAllowed(path.join(brainRoot, cascadeId, 'browser_sandbox', 'a', 'b', 'downloads', 'leak.html'), jailOpts).allowed,
      false,
      'RT-V1010-03: nested browser_sandbox/**/downloads MUST be denied'
    );

    if (process.platform === 'win32') {
      const juncPath = path.join(brainRoot, cascadeId, 'escape-junc');
      fs.mkdirSync(path.join(outsideDir, 'nested'), { recursive: true });
      fs.writeFileSync(path.join(outsideDir, 'nested', 'target.txt'), 'secret', 'utf8');
      fs.symlinkSync(outsideDir, juncPath, 'junction');
      try {
        const juncExisting = isRevertTargetPathAllowed(path.join(juncPath, 'nested', 'target.txt'), jailOpts);
        assert.equal(juncExisting.allowed, false);
        assert.equal(juncExisting.reason, 'ANCESTOR_SYMLINK_BLOCKED');
        const juncNonExisting = isRevertTargetPathAllowed(path.join(juncPath, 'nested', 'new.txt'), jailOpts);
        assert.equal(juncNonExisting.allowed, false);
        assert.equal(juncNonExisting.reason, 'ANCESTOR_SYMLINK_BLOCKED');
      } finally {
        try { fs.rmdirSync(juncPath); } catch {}
      }
    }

    // RT-V1010-07: Redactor scrubs generic C:\Users\<name>\ while preserving %USERPROFILE%
    const redCheck = new Redactor({ userProfile: 'C:\\Users\\HostDemo' });
    const scrubbedGeneric = redCheck.redactString('C:\\Users\\Alice\\Documents\\tax.txt and %USERPROFILE%\\ok.txt');
    assert.equal(scrubbedGeneric.includes('Alice'), false);
    assert.ok(scrubbedGeneric.includes('%USERPROFILE%\\Documents\\tax.txt'));
    assert.ok(scrubbedGeneric.includes('%USERPROFILE%\\ok.txt'));

    // 3. Unit check CB-08 SQLite migration backfill & rowid-inversion-safe deletion
    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const winId = 'desk_revtest00001';
    const tBase = Date.now() - 60_000;
    storage.upsertWindow({
      windowId: winId,
      acpSessionId: cascadeId,
      title: 'Revert Test Chat',
      cwd: wsDir,
      cwdDisplay: 'WS',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: tBase,
      updatedAt: tBase,
      closed: false,
    });
    // Deliberately insert messages OUT OF rowid order (newer rowid has earlier created_at, mimicking live 47/59 bridge.db inversions!)
    storage.saveMessage(winId, {
      messageId: `msg_${winId}_u_5`,
      role: 'user',
      text: 'Second prompt',
      isStreaming: false,
      lsStepIndex: 5,
      createdAt: tBase + 5_000,
    });
    storage.saveMessage(winId, {
      messageId: `msg_${winId}_a_6`,
      role: 'agent',
      text: 'Second answer',
      isStreaming: false,
      lsStepIndex: 6,
      createdAt: tBase + 6_000,
    });
    storage.saveMessage(winId, {
      messageId: `msg_${winId}_u_0`,
      role: 'user',
      text: 'First prompt (inserted later -> higher rowid!)',
      isStreaming: false,
      lsStepIndex: 0,
      createdAt: tBase + 1_000,
    });
    storage.saveMessage(winId, {
      messageId: `msg_${winId}_a_1`,
      role: 'agent',
      text: 'First answer',
      isStreaming: false,
      lsStepIndex: 1,
      createdAt: tBase + 2_000,
    });
    // Truncating from second prompt (step 5) MUST keep step 0 and step 1 even though their rowids are HIGHER than step 5!
    storage.deleteMessagesFromRevertAnchor(winId, `msg_${winId}_u_5`, 5);
    const afterTrunc = storage.getRecentMessages(winId);
    assert.deepEqual(
      afterTrunc.map((m) => m.messageId),
      [`msg_${winId}_u_0`, `msg_${winId}_a_1`]
    );

    // 4. Full End-to-End AcpManager + BridgeServer ARL2 REST + WS chat.reverted (Prompt #1 stepIndex=-1 + PathJail 403)
    const fakeLs = await startMiniFakeDesktopLs('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 64202;
    const binDir = path.join(tmpDir, 'Antigravity', 'resources', 'bin');
    writeFakeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);
    fakeLs.state.conversations = [
      {
        id: cascadeId,
        metadata: { projectId: 'outside-of-project', createTime: new Date(tBase).toISOString() },
        annotations: { title: 'Revert Test Chat' },
        state: { updateTime: new Date(tBase + 10_000).toISOString(), runState: 'RUN_STATE_IDLE', stepCount: 2 },
      },
    ];

    const wsFile = path.join(wsDir, 'main.ts');
    const brainArtifact = path.join(brainRoot, cascadeId, 'plan.md');
    fs.writeFileSync(wsFile, 'console.log("v2");\n', 'utf8');
    fs.writeFileSync(brainArtifact, '# Plan\n', 'utf8');
    const envSecretFile = path.join(wsDir, '.env');
    fs.writeFileSync(envSecretFile, 'SECRET=1\n', 'utf8');

    let returnProtectedFile = false;
    fakeLs.state.revertPreviewHandler = () => {
      if (returnProtectedFile) {
        return {
          status: 200,
          body: {
            codeEditPreviews: [
              { fileUri: pathToFileURL(envSecretFile).href, actionType: 'CODE_REVERT_ACTION_TYPE_MODIFY' },
            ],
          },
        };
      }
      return {
        status: 200,
        body: {
          codeEditPreviews: [
            {
              fileUri: pathToFileURL(wsFile).href,
              actionType: 'CODE_REVERT_ACTION_TYPE_MODIFY',
              diff: {
                lines: [
                  { text: 'const secret = "ghp_123456789012345678901234567890123456";', type: 'UNIFIED_DIFF_LINE_TYPE_DELETE' },
                  { text: 'const safe = true;', type: 'UNIFIED_DIFF_LINE_TYPE_INSERT' },
                ],
              },
            },
            {
              fileUri: pathToFileURL(brainArtifact).href,
              actionType: 'CODE_REVERT_ACTION_TYPE_DELETE',
            },
          ],
        },
      };
    };

    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: binDir,
      processLookup: async () => new Map([[fakePid, path.join(binDir, 'language_server.exe')]]),
    });
    const config: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'WS3-Revert-PC',
      dataDir,
      desktopBrainRoot: brainRoot,
      workspaceRoots: [{ id: 'w', label: 'WS', path: wsDir }],
      extraDeniedSegments: ['.custom-vault'],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      syncDesktopWindows: true,
      enableGistDiscovery: false,
      enableLanListener: false,
      enableLanRendezvous: false,
    };

    const acp = new AcpManager(
      config,
      storage,
      redactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(redactor, null),
      { desktopLsClient: lsClient }
    );
    const server = new BridgeServer({
      config,
      acpManager: acp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    try {
      await acp.runStartupChecks({ skipSandboxProbe: true });
      const info = await server.start();
      const summary = acp.getWindow(winId);
      assert.equal(summary?.canRevertPrompt, true);

      // Pair v2 device & open E2EE WS to verify chat.reverted broadcast
      const mk = server.getIdentityStore().getMasterKey();
      const keyId = deriveMasterKeyId(mk);
      const kAuth = deriveEnrollAuthKey(mk, keyId);
      const { publicKey: devPubKey, privateKey: devPrivKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPubB64 = (devPubKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64');
      const ce = generateX25519Keypair();
      const cNonce = crypto.randomBytes(16).toString('base64url');
      const ts = Date.now();
      const initRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/init',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          v: 2,
          keyId,
          cPub: ce.pubB64Url,
          clientNonce: cNonce,
          ts,
          initTag: computeEnrollInitTag(kAuth, keyId, ce.pubB64Url, cNonce, ts),
        }),
      });
      const initJson = JSON.parse(initRes.body) as { challengeId: string; sPub: string; serverNonce: string };
      const shared = computeX25519SharedSecret(ce.priv, Buffer.from(initJson.sPub, 'base64url'));
      const transcript = buildEnrollTranscript({
        keyId,
        cPub: ce.pubB64Url,
        sPub: initJson.sPub,
        clientNonce: cNonce,
        serverNonce: initJson.serverNonce,
      });
      const eKeys = deriveEnrollSessionKeys(shared, mk, transcript);
      const encReq = encryptAes256GcmB64Url(
        eKeys.kWrap,
        JSON.stringify({ deviceName: 'RevertPhone', devicePubKey: devPubB64, authScheme: 'ecdsa_p256_v2' }),
        `arl-enroll-req-v2|${initJson.challengeId}`
      );
      const finRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: initJson.challengeId,
          clientProof: computeEnrollClientProof(eKeys.kC2S, transcript, encReq.iv, encReq.ct),
          iv: encReq.iv,
          ct: encReq.ct,
        }),
      });
      const finOuter = JSON.parse(finRes.body) as { iv: string; ct: string };
      const finPlain = JSON.parse(
        decryptAes256GcmB64Url(eKeys.kWrap, finOuter.iv, finOuter.ct, `arl-enroll-resp-v2|${initJson.challengeId}`)
      ) as { deviceId: string; serverIdPub: string };
      mk.fill(0);

      const signArl2 = (method: string, pathname: string, bodyStr = '') => {
        const host = `127.0.0.1:${info.port}`;
        const nonce = crypto.randomBytes(16).toString('base64url');
        const tsMs = Date.now();
        const sha = bodyStr
          ? crypto.createHash('sha256').update(bodyStr, 'utf8').digest('hex')
          : EMPTY_SHA256_HEX;
        const canonical = buildArl2CanonicalString({
          method,
          pathname,
          rawQuery: '',
          host,
          tsMs,
          nonce,
          contentSha256: sha,
        });
        const sig = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), devPrivKey).toString('base64url');
        return {
          nonce,
          headers: {
            Host: host,
            Authorization: `ARL2 ${finPlain.deviceId}.${tsMs}.${nonce}.${sig}`,
            ...(bodyStr ? { 'Content-Type': 'application/json', 'X-Content-SHA256': sha } : {}),
          },
        };
      };

      const wsAuth = signArl2('GET', '/ws');
      const ws = new WebSocket(`ws://127.0.0.1:${info.port}/ws`, {
        headers: { Authorization: wsAuth.headers.Authorization, 'X-ARL-Protocol': 'e2ee-v2' },
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      const wsEvents: Array<{ type: string; payload: unknown }> = [];
      let e2eeChan: ReturnType<ReturnType<typeof clientStartWsE2eeHandshake>['complete']> | null = null;
      const hs = clientStartWsE2eeHandshake({
        deviceId: finPlain.deviceId,
        devicePrivKey: devPrivKey,
        upgradeNonce: wsAuth.nonce,
      });
      ws.on('message', (raw) => {
        const s = raw.toString('utf8');
        if (!e2eeChan) {
          e2eeChan = hs.complete(s, finPlain.serverIdPub);
          ws.send(e2eeChan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
        } else {
          wsEvents.push(JSON.parse(e2eeChan.decryptFrame(s)) as { type: string; payload: unknown });
        }
      });
      ws.send(JSON.stringify(hs.clientHello));
      await waitFor(() => wsEvents.some((e) => e.type === 'hello'));

      // (a) POST /revert/preview on Prompt #1 (lsStepIndex === 0 -> wire stepIndex === -1!) + Redactor check
      const prevBody = JSON.stringify({ messageId: `msg_${winId}_u_0` });
      const prevRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/api/windows/${winId}/revert/preview`,
        headers: signArl2('POST', `/api/windows/${winId}/revert/preview`, prevBody).headers,
        body: prevBody,
      });
      assert.equal(prevRes.status, 200);
      assert.equal(fakeLs.state.revertPreviewCalls[0].stepIndex, -1, 'Prompt #1 MUST send stepIndex=-1');
      const prevJson = JSON.parse(prevRes.body) as {
        files: Array<{ basename: string; action: string; unifiedDiffPreview?: string | null }>;
        filesTruncated: boolean;
      };
      assert.equal(prevJson.files.length, 2);
      assert.equal(prevJson.files[0].basename, 'main.ts');
      assert.equal(prevJson.files[0].action, 'modify');
      assert.equal(prevJson.files[0].unifiedDiffPreview?.includes('ghp_'), false, 'Secrets in diff MUST be redacted');
      assert.equal(prevJson.files[1].basename, 'plan.md');
      assert.equal(prevJson.files[1].action, 'delete');

      // (b) RT-V1010-04: Protected .env target MUST be masked in /revert/preview (zero leaked diff/filename!) AND 403 PATH_DENIED on /revert conversationOnly=false!
      returnProtectedFile = true;
      const blockedPrevRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/api/windows/${winId}/revert/preview`,
        headers: signArl2('POST', `/api/windows/${winId}/revert/preview`, prevBody).headers,
        body: prevBody,
      });
      assert.equal(blockedPrevRes.status, 200);
      const blockedPrevJson = JSON.parse(blockedPrevRes.body) as {
        files: Array<{ basename: string; relativePath: string; unifiedDiffPreview: string | null; addedLines: number | null; removedLines: number | null }>;
        error: string | null;
      };
      assert.equal(blockedPrevJson.files.length, 1);
      assert.equal(blockedPrevJson.files[0].basename, '[protected file]');
      assert.equal(blockedPrevJson.files[0].relativePath, '[protected file]');
      assert.equal(blockedPrevJson.files[0].unifiedDiffPreview, null);
      assert.equal(blockedPrevJson.files[0].addedLines, null);
      assert.equal(blockedPrevJson.files[0].removedLines, null);
      assert.ok(typeof blockedPrevJson.error === 'string' && blockedPrevJson.error.length > 0);
      assert.equal(blockedPrevRes.body.includes('.env'), false, 'RT-V1010-04: protected filename must not leak in preview');

      const blockedBody = JSON.stringify({ messageId: `msg_${winId}_u_0`, conversationOnly: false });
      const blockedRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/api/windows/${winId}/revert`,
        headers: signArl2('POST', `/api/windows/${winId}/revert`, blockedBody).headers,
        body: blockedBody,
      });
      assert.equal(blockedRes.status, 403);
      assert.equal((JSON.parse(blockedRes.body) as { code: string }).code, 'PATH_DENIED');

      // (c) Allowed workspace + THIS conversation brain artifact -> 200 OK, omits suppressErrorStep, broadcasts WS chat.reverted!
      returnProtectedFile = false;
      const okBody = JSON.stringify({ messageId: `msg_${winId}_u_0`, conversationOnly: false });
      const okRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/api/windows/${winId}/revert`,
        headers: signArl2('POST', `/api/windows/${winId}/revert`, okBody).headers,
        body: okBody,
      });
      assert.equal(okRes.status, 200);
      const okJson = JSON.parse(okRes.body) as { ok: boolean; revertedFilesCount: number; restoredPromptText: string };
      assert.equal(okJson.ok, true);
      assert.equal(okJson.revertedFilesCount, 2);
      assert.equal(fakeLs.state.revertExecCalls[0].stepIndex, -1);
      assert.equal(fakeLs.state.revertExecCalls[0].conversationOnly, false);
      assert.equal('suppressErrorStep' in fakeLs.state.revertExecCalls[0], false, 'Must omit suppressErrorStep');

      await waitFor(() => wsEvents.some((e) => e.type === 'chat.reverted'));
      const revEv = wsEvents.find((e) => e.type === 'chat.reverted')!.payload as ChatRevertedPayloadDto;
      assert.equal(revEv.windowId, winId);
      assert.equal(revEv.revertedFromMessageId, `msg_${winId}_u_0`);
      assert.equal(storage.getRecentMessages(winId).length, 0);
      ws.close();
    } finally {
      await server.stop();
      await acp.shutdown();
      storage.close();
      await fakeLs.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('WS4 (CB-10): allows scratch/ (including lazy boot creation), browser_sandbox screenshots/references, and opt-in previewRoots while blocking uploads/downloads & extraDeniedSegments', () => {
    const tmpDir = makeTmpDir('arl-v1010-ws4-');
    const dataDir = path.join(tmpDir, 'data');
    const fakeProfile = path.join(tmpDir, 'profile');
    const brainRoot = path.join(fakeProfile, '.gemini', 'antigravity', 'brain');
    const scratchDir = path.join(fakeProfile, '.gemini', 'antigravity', 'scratch');
    const cliScratchDir = path.join(fakeProfile, '.gemini', 'antigravity-cli', 'scratch'); // intentionally NOT created at boot!
    const customPreviewDir = path.join(tmpDir, 'staging-preview'); // intentionally NOT created at boot!
    const deniedPreviewDir = path.join(tmpDir, '.custom-vault', 'staging');

    fs.mkdirSync(path.join(brainRoot, 'conv1', 'browser_sandbox', 'screenshots'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, 'conv1', 'browser_sandbox', 'references'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, 'conv1', 'browser_sandbox', 'uploads'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, 'conv1', 'browser_sandbox', 'downloads'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, 'conv1', '.user_uploaded'), { recursive: true });
    fs.mkdirSync(scratchDir, { recursive: true });
    fs.mkdirSync(deniedPreviewDir, { recursive: true });

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const store = new ArtifactPreviewStore({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'WS4-Test',
        dataDir,
        brainRoots: [brainRoot],
        previewRoots: [customPreviewDir, deniedPreviewDir, fakeProfile],
        workspaceRoots: [],
        extraDeniedSegments: ['.custom-vault'],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
      },
      storage,
      redactor,
      hmacKey: crypto.randomBytes(32),
      userProfile: fakeProfile,
      includeDocumentsRoot: false,
    });

    try {
      // 1. Existing .gemini/antigravity/scratch -> ALLOWED
      const scratchPng = path.join(scratchDir, 'demo.png');
      fs.writeFileSync(scratchPng, VALID_1X1_PNG);
      assert.ok(store.registerFilePath(scratchPng), 'antigravity/scratch PNG must register');

      // 2. Lazily created .gemini/antigravity-cli/scratch AFTER boot -> ALLOWED (CB-10d)
      fs.mkdirSync(cliScratchDir, { recursive: true });
      const cliHtml = path.join(cliScratchDir, 'preview.html');
      fs.writeFileSync(cliHtml, '<html><title>Lazy</title><body>OK</body></html>', 'utf8');
      assert.ok(store.registerFilePath(cliHtml), 'Lazily created antigravity-cli/scratch HTML must register');

      // 3. browser_sandbox screenshots & references -> ALLOWED; uploads & downloads & .user_uploaded -> DENIED (CB-10b)
      const shotPng = path.join(brainRoot, 'conv1', 'browser_sandbox', 'screenshots', 'home.png');
      const refHtml = path.join(brainRoot, 'conv1', 'browser_sandbox', 'references', 'ref.html');
      const uploadPng = path.join(brainRoot, 'conv1', 'browser_sandbox', 'uploads', 'u.png');
      const downloadHtml = path.join(brainRoot, 'conv1', 'browser_sandbox', 'downloads', 'd.html');
      const userUpPng = path.join(brainRoot, 'conv1', '.user_uploaded', 'p.png');
      fs.writeFileSync(shotPng, VALID_1X1_PNG);
      fs.writeFileSync(refHtml, '<html><body>ref</body></html>', 'utf8');
      fs.writeFileSync(uploadPng, VALID_1X1_PNG);
      fs.writeFileSync(downloadHtml, '<html><body>dl</body></html>', 'utf8');
      fs.writeFileSync(userUpPng, VALID_1X1_PNG);

      assert.ok(store.registerFilePath(shotPng), 'browser_sandbox/screenshots PNG must register');
      assert.ok(store.registerFilePath(refHtml), 'browser_sandbox/references HTML must register');
      assert.equal(store.registerFilePath(uploadPng), null, 'browser_sandbox/uploads MUST be denied');
      assert.equal(store.registerFilePath(downloadHtml), null, 'browser_sandbox/downloads MUST be denied');
      assert.equal(store.registerFilePath(userUpPng), null, '.user_uploaded MUST be denied');

      // RT-V1010-03: Deeply nested browser_sandbox/<sub>/uploads & downloads MUST ALSO be denied!
      const nestedUploadDir = path.join(brainRoot, 'conv1', 'browser_sandbox', 'sub', 'uploads');
      const nestedDownloadDir = path.join(brainRoot, 'conv1', 'browser_sandbox', 'sub', 'downloads');
      fs.mkdirSync(nestedUploadDir, { recursive: true });
      fs.mkdirSync(nestedDownloadDir, { recursive: true });
      const nestedUpPng = path.join(nestedUploadDir, 'leak.png');
      const nestedDlHtml = path.join(nestedDownloadDir, 'leak.html');
      fs.writeFileSync(nestedUpPng, VALID_1X1_PNG);
      fs.writeFileSync(nestedDlHtml, '<html><body>nested-dl</body></html>', 'utf8');
      assert.equal(store.registerFilePath(nestedUpPng), null, 'RT-V1010-03: nested browser_sandbox/sub/uploads MUST be denied');
      assert.equal(store.registerFilePath(nestedDlHtml), null, 'RT-V1010-03: nested browser_sandbox/sub/downloads MUST be denied');

      // RT-V1010-07: Polyglot HTML disguised as .png MUST be rejected at registration time (no dead chip)
      const polyglotPng = path.join(scratchDir, 'polyglot.png');
      fs.writeFileSync(polyglotPng, '<html><script>alert(1)</script></html>', 'utf8');
      assert.equal(store.registerFilePath(polyglotPng), null, 'RT-V1010-07: polyglot .png must fail magic pre-check at registration');

      // 4. previewRoots containing extraDeniedSegments or userProfile MUST be denied (CB-10c)
      const deniedVaultFile = path.join(deniedPreviewDir, 'leak.html');
      fs.writeFileSync(deniedVaultFile, '<html><body>no</body></html>', 'utf8');
      assert.equal(store.registerFilePath(deniedVaultFile), null, 'extraDeniedSegments previewRoot MUST be rejected');
      const profileRootFile = path.join(fakeProfile, 'root.md');
      fs.writeFileSync(profileRootFile, '# profile root', 'utf8');
      assert.equal(store.registerFilePath(profileRootFile), null, 'USERPROFILE root previewRoot MUST be rejected');
    } finally {
      store.destroy();
      storage.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('WS5 (RT-01/CB-11, RT-05, QA-F2, discovery.ts): isolates unknown ARL2 flood from paired phone, rotates kLoc on clear-password, emits WS messageRu, and sweeps orphan gist temps', async () => {
    const tmpDir = makeTmpDir('arl-v1010-ws5-');
    const dataDir = path.join(tmpDir, 'data');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });

    // 1. discovery.ts 5-min orphan sweep
    const staleGist = path.join(dataDir, 'gist-patch-999-old.json');
    const freshGist = path.join(dataDir, 'gist-patch-999-fresh.json');
    fs.writeFileSync(staleGist, '{}', 'utf8');
    fs.writeFileSync(freshGist, '{}', 'utf8');
    const oldDate = new Date(Date.now() - 10 * 60_000);
    fs.utimesSync(staleGist, oldDate, oldDate);
    assert.equal(sweepOrphanGistTempFiles(dataDir), 1);
    assert.equal(fs.existsSync(staleGist), false);
    assert.equal(fs.existsSync(freshGist), true);

    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'WS5-Hardening',
        dataDir,
        workspaceRoots: [{ id: 'w', label: 'WS', path: wsDir }],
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
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
      },
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
    });

    try {
      const info = await server.start();
      const admin = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
        port: number;
        secret: string;
      };

      // Enroll a legitimate v2 device
      const mk = server.getIdentityStore().getMasterKey();
      const keyId = deriveMasterKeyId(mk);
      const kAuth = deriveEnrollAuthKey(mk, keyId);
      const { publicKey: devPubKey, privateKey: devPrivKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPubB64 = (devPubKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64');
      const ce = generateX25519Keypair();
      const cNonce = crypto.randomBytes(16).toString('base64url');
      const ts = Date.now();
      const initRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/init',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          v: 2,
          keyId,
          cPub: ce.pubB64Url,
          clientNonce: cNonce,
          ts,
          initTag: computeEnrollInitTag(kAuth, keyId, ce.pubB64Url, cNonce, ts),
        }),
      });
      const initJson = JSON.parse(initRes.body) as { challengeId: string; sPub: string; serverNonce: string };
      const shared = computeX25519SharedSecret(ce.priv, Buffer.from(initJson.sPub, 'base64url'));
      const transcript = buildEnrollTranscript({
        keyId,
        cPub: ce.pubB64Url,
        sPub: initJson.sPub,
        clientNonce: cNonce,
        serverNonce: initJson.serverNonce,
      });
      const eKeys = deriveEnrollSessionKeys(shared, mk, transcript);
      const encReq = encryptAes256GcmB64Url(
        eKeys.kWrap,
        JSON.stringify({ deviceName: 'LegitPhone', devicePubKey: devPubB64, authScheme: 'ecdsa_p256_v2' }),
        `arl-enroll-req-v2|${initJson.challengeId}`
      );
      const finRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: initJson.challengeId,
          clientProof: computeEnrollClientProof(eKeys.kC2S, transcript, encReq.iv, encReq.ct),
          iv: encReq.iv,
          ct: encReq.ct,
        }),
      });
      const finOuter = JSON.parse(finRes.body) as { iv: string; ct: string };
      const finPlain = JSON.parse(
        decryptAes256GcmB64Url(eKeys.kWrap, finOuter.iv, finOuter.ct, `arl-enroll-resp-v2|${initJson.challengeId}`)
      ) as { deviceId: string; serverIdPub: string };
      mk.fill(0);

      assert.equal(server.getStorage().hasActiveV2DeviceInCache(finPlain.deviceId), true);
      assert.ok(server.getStorage().getActiveV2DeviceCacheEntry(finPlain.deviceId)?.pubKeyObj, 'RT-V1010-05: active v2 KeyObject must be cached in memory');

      // Enable tunnel hostname so CF-Connecting-IP isolates distinct attacker vs victim IPs
      const tunnelHost = 'ws5-rt-test.trycloudflare.com';
      server.registerTunnelEndpoint(`https://${tunnelHost}`, tunnelHost, { skipSync: true });
      const validFakeSig88 = 'A'.repeat(88);

      // 2a. RT-01 / RT-V1010-05: Flood 55 syntactically valid forged unknown-deviceId ARL2 requests (88-char sig!)
      //     from rotating attacker IPs -> MUST exhaust unknownArl2Bucket (429), while legitimate phone STILL returns 200 OK!
      let flood429Count = 0;
      for (let i = 0; i < 55; i++) {
        const fakeDev = `dev_attacker_${i.toString().padStart(3, '0')}`;
        const r = await rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/health',
          headers: {
            Host: tunnelHost,
            'CF-Connecting-IP': `198.51.100.${(i % 200) + 1}`,
            Authorization: `ARL2 ${fakeDev}.${Date.now()}.nonce_${i.toString().padStart(4, '0')}.${validFakeSig88}`,
          },
        });
        if (r.status === 429) flood429Count += 1;
      }
      assert.ok(flood429Count > 0, 'Unknown-device flood with valid 88-char fake sig must hit unknownArl2Bucket 429');

      // 2b. RT-V1010-05: Flood 85 syntactically valid forged ARL2 requests naming Victim's KNOWN deviceId from attacker IP
      //     -> attacker IP gets locked & routed to tiny probe sub-bucket without draining Victim's shared knownArl2Buckets!
      let knownSpoof429 = 0;
      for (let i = 0; i < 85; i++) {
        const r = await rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/health',
          headers: {
            Host: tunnelHost,
            'CF-Connecting-IP': '203.0.113.99',
            Authorization: `ARL2 ${finPlain.deviceId}.${Date.now()}.spoof_${i.toString().padStart(4, '0')}.${validFakeSig88}`,
          },
        });
        if (r.status === 429) knownSpoof429 += 1;
      }
      assert.ok(knownSpoof429 >= 70, `Expected >=70 429s from locked attacker IP, got ${knownSpoof429}`);

      const host = `127.0.0.1:${info.port}`;
      const legitNonce = crypto.randomBytes(16).toString('base64url');
      const legitTs = Date.now();
      const legitCanon = buildArl2CanonicalString({
        method: 'GET',
        pathname: '/api/health',
        rawQuery: '',
        host: tunnelHost,
        tsMs: legitTs,
        nonce: legitNonce,
        contentSha256: EMPTY_SHA256_HEX,
      });
      const legitSig = crypto.sign('sha256', Buffer.from(legitCanon, 'utf8'), devPrivKey).toString('base64url');
      const legitRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: {
          Host: tunnelHost,
          'CF-Connecting-IP': '203.0.113.10',
          Authorization: `ARL2 ${finPlain.deviceId}.${legitTs}.${legitNonce}.${legitSig}`,
        },
      });
      assert.equal(legitRes.status, 200, 'RT-V1010-05: Victim paired device MUST NOT be starved by known-deviceId spoof flood from locked attacker IP!');

      // 3. RT-05: POST /admin/auth/clear-password rotates kLoc and returns locatorRotated=true (preserving artifactIdKey!)
      const beforeKLoc = server.getIdentityStore().getLocatorKeyB64Url();
      const beforeArtKey = server.getIdentityStore().deriveArtifactIdKey().toString('hex');
      server.getIdentityStore().setAccessPassword('StrongClearPass!2026');
      const clearRes = await rawHttpRequest({
        port: admin.port,
        method: 'POST',
        path: '/admin/auth/clear-password',
        headers: { Host: `127.0.0.1:${admin.port}`, 'X-Bridge-Admin': admin.secret },
      });
      assert.equal(clearRes.status, 200);
      const clearJson = JSON.parse(clearRes.body) as { ok: boolean; hasPassword: boolean; locatorRotated: boolean };
      assert.equal(clearJson.ok, true);
      assert.equal(clearJson.hasPassword, false);
      assert.equal(clearJson.locatorRotated, true);
      assert.notEqual(server.getIdentityStore().getLocatorKeyB64Url(), beforeKLoc, 'RT-05: clear-password MUST rotate kLoc');
      assert.equal(server.getIdentityStore().deriveArtifactIdKey().toString('hex'), beforeArtKey, 'artifactIdKey must stay invariant');

      // 4. QA-F2: WS chat.prompt RemotePolicyLockedError emits { code, message, messageRu }
      const acpAny = (server as unknown as { acpManager: { sendPrompt: (...args: unknown[]) => Promise<void> } }).acpManager;
      acpAny.sendPrompt = async () => {
        throw new RemotePolicyLockedError('AGENT_PERMISSION_PRESET_TURBO');
      };
      const wsNonce = crypto.randomBytes(16).toString('base64url');
      const wsTs = Date.now();
      const wsCanon = buildArl2CanonicalString({
        method: 'GET',
        pathname: '/ws',
        rawQuery: '',
        host,
        tsMs: wsTs,
        nonce: wsNonce,
        contentSha256: EMPTY_SHA256_HEX,
      });
      const wsSig = crypto.sign('sha256', Buffer.from(wsCanon, 'utf8'), devPrivKey).toString('base64url');
      const ws = new WebSocket(`ws://${host}/ws`, {
        headers: {
          Authorization: `ARL2 ${finPlain.deviceId}.${wsTs}.${wsNonce}.${wsSig}`,
          'X-ARL-Protocol': 'e2ee-v2',
        },
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      const frames: Array<{ type: string; payload: Record<string, unknown> }> = [];
      let chan: ReturnType<ReturnType<typeof clientStartWsE2eeHandshake>['complete']> | null = null;
      const hs = clientStartWsE2eeHandshake({
        deviceId: finPlain.deviceId,
        devicePrivKey: devPrivKey,
        upgradeNonce: wsNonce,
      });
      ws.on('message', (raw) => {
        const s = raw.toString('utf8');
        if (!chan) {
          chan = hs.complete(s, finPlain.serverIdPub);
          ws.send(chan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
        } else {
          frames.push(JSON.parse(chan.decryptFrame(s)) as { type: string; payload: Record<string, unknown> });
        }
      });
      ws.send(JSON.stringify(hs.clientHello));
      await waitFor(() => frames.some((f) => f.type === 'hello'));
      ws.send(chan!.encryptFrame(JSON.stringify({ type: 'chat.prompt', windowId: 'win_test', text: 'hello' })));
      await waitFor(() => frames.some((f) => f.type === 'error'));
      const errFrame = frames.find((f) => f.type === 'error')!.payload;
      assert.equal(errFrame.code, 'REMOTE_POLICY_LOCKED');
      assert.ok(typeof errFrame.messageRu === 'string' && errFrame.messageRu.includes('Turbo'));
      ws.close();
    } finally {
      await server.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Opus W-A / W-D.2 / W-G: blocks concurrent prompts & defers queued flush during revert (409 REVERT_IN_PROGRESS + messageRu), blocks .git in PathJail, and emits localized preview errorRu', async () => {
    const tmpDir = makeTmpDir('arl-v1010-opus-refinements-');
    const dataDir = path.join(tmpDir, 'data');
    const daemonDir = path.join(tmpDir, 'daemon');
    const wsDir = path.join(tmpDir, 'ws');
    const brainRoot = path.join(tmpDir, 'fakehome', '.gemini', 'antigravity', 'brain');
    const scratchRoot = path.join(tmpDir, 'fakehome', '.gemini', 'antigravity', 'scratch');
    const cascadeId = 'aabbccdd-1111-2222-3333-444444444444';
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(path.join(wsDir, '.git', 'hooks'), { recursive: true });
    fs.mkdirSync(path.join(wsDir, '.github', 'workflows'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, cascadeId), { recursive: true });
    fs.mkdirSync(scratchRoot, { recursive: true });

    const gitConfigPath = path.join(wsDir, '.git', 'config');
    const gitHookPath = path.join(wsDir, '.git', 'hooks', 'pre-commit');
    const gitignorePath = path.join(wsDir, '.gitignore');
    const ghWorkflowPath = path.join(wsDir, '.github', 'workflows', 'ci.yml');
    const wsAppPath = path.join(wsDir, 'app.ts');
    fs.writeFileSync(gitConfigPath, '[core]\n  repositoryformatversion = 0\n', 'utf8');
    fs.writeFileSync(gitHookPath, '#!/bin/sh\necho hi\n', 'utf8');
    fs.writeFileSync(gitignorePath, 'node_modules/\n', 'utf8');
    fs.writeFileSync(ghWorkflowPath, 'name: CI\n', 'utf8');
    fs.writeFileSync(wsAppPath, 'export const ok = true;\n', 'utf8');

    // 1. W-D.2 unit checks: .git/* denied while .gitignore & .github/* remain allowed
    const jailOpts = {
      cascadeId,
      desktopBrainRoots: [brainRoot],
      scratchRoots: [scratchRoot],
      dataDir,
      windowCwd: wsDir,
      allowedWorkspaceRoots: [wsDir],
    };
    const gitCfgVerdict = isRevertTargetPathAllowed(gitConfigPath, jailOpts);
    assert.equal(gitCfgVerdict.allowed, false);
    assert.equal(gitCfgVerdict.reason, 'GIT_INTERNAL_BLOCKED');
    assert.equal(isRevertTargetPathAllowed(gitHookPath, jailOpts).allowed, false);
    assert.equal(isRevertTargetPathAllowed(path.join(wsDir, '.git.', 'config'), jailOpts).allowed, false);
    assert.equal(isRevertTargetPathAllowed(gitignorePath, jailOpts).allowed, true, '.gitignore must stay allowed');
    assert.equal(isRevertTargetPathAllowed(ghWorkflowPath, jailOpts).allowed, true, '.github workflow must stay allowed');

    // 2. Live server E2E for W-D.2 + W-G (errorRu) + W-A (sendPrompt + WS chat.prompt + deferred queued flush)
    const fakeLs = await startMiniFakeDesktopLs('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 73019;
    const binDir = path.join(tmpDir, 'Antigravity', 'resources', 'bin');
    writeFakeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const winId = 'desk_opusref00001';
    const now = Date.now();
    storage.upsertWindow({
      windowId: winId,
      acpSessionId: cascadeId,
      title: 'Opus Refinements Chat',
      cwd: wsDir,
      cwdDisplay: 'WS',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: now - 30_000,
      updatedAt: now - 10_000,
      closed: false,
    });
    storage.saveMessage(winId, {
      messageId: `msg_${winId}_u_0`,
      role: 'user',
      text: 'Initial prompt',
      isStreaming: false,
      lsStepIndex: 0,
      createdAt: now - 20_000,
    });

    let returnGitConfigInPreview = true;
    let releaseRevertExec: (() => void) = () => {};
    let revertExecEnteredResolve: (() => void) = () => {};
    const revertExecEntered = new Promise<void>((r) => {
      revertExecEnteredResolve = r;
    });

    fakeLs.state.revertPreviewHandler = () => ({
      status: 200,
      body: {
        codeEditPreviews: [
          returnGitConfigInPreview
            ? {
                fileUri: pathToFileURL(gitConfigPath).href,
                actionType: 'CODE_REVERT_ACTION_TYPE_MODIFY',
                diff: { lines: [{ text: 'url = https://token@example.com/repo.git', type: 'UNIFIED_DIFF_LINE_TYPE_DELETE' }] },
              }
            : {
                fileUri: pathToFileURL(wsAppPath).href,
                actionType: 'CODE_REVERT_ACTION_TYPE_MODIFY',
                diff: { lines: [{ text: 'export const ok = true;', type: 'UNIFIED_DIFF_LINE_TYPE_DELETE' }] },
              },
        ],
      },
    });
    fakeLs.state.revertExecHandler = async () => {
      revertExecEnteredResolve?.();
      await new Promise<void>((resolve) => {
        releaseRevertExec = resolve;
      });
      return { status: 200, body: {} };
    };

    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: binDir,
      processLookup: async () => new Map([[fakePid, path.join(binDir, 'language_server.exe')]]),
    });
    const config: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'Opus-Refinements-PC',
      dataDir,
      desktopBrainRoot: brainRoot,
      workspaceRoots: [{ id: 'w', label: 'WS', path: wsDir }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      syncDesktopWindows: true,
      enableGistDiscovery: false,
      enableLanListener: false,
      enableLanRendezvous: false,
    };
    const acp = new AcpManager(
      config,
      storage,
      redactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(redactor, null),
      { desktopLsClient: lsClient }
    );
    const server = new BridgeServer({
      config,
      acpManager: acp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    try {
      await acp.runStartupChecks({ skipSandboxProbe: true });
      const info = await server.start();

      // Enroll v2 device
      const mk = server.getIdentityStore().getMasterKey();
      const keyId = deriveMasterKeyId(mk);
      const kAuth = deriveEnrollAuthKey(mk, keyId);
      const { publicKey: devPubKey, privateKey: devPrivKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPubB64 = (devPubKey.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64');
      const ce = generateX25519Keypair();
      const cNonce = crypto.randomBytes(16).toString('base64url');
      const ts = Date.now();
      const initRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/init',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          v: 2,
          keyId,
          cPub: ce.pubB64Url,
          clientNonce: cNonce,
          ts,
          initTag: computeEnrollInitTag(kAuth, keyId, ce.pubB64Url, cNonce, ts),
        }),
      });
      const initJson = JSON.parse(initRes.body) as { challengeId: string; sPub: string; serverNonce: string };
      const shared = computeX25519SharedSecret(ce.priv, Buffer.from(initJson.sPub, 'base64url'));
      const transcript = buildEnrollTranscript({
        keyId,
        cPub: ce.pubB64Url,
        sPub: initJson.sPub,
        clientNonce: cNonce,
        serverNonce: initJson.serverNonce,
      });
      const eKeys = deriveEnrollSessionKeys(shared, mk, transcript);
      const encReq = encryptAes256GcmB64Url(
        eKeys.kWrap,
        JSON.stringify({ deviceName: 'Opus-Phone', devicePubKey: devPubB64, authScheme: 'ecdsa_p256_v2' }),
        `arl-enroll-req-v2|${initJson.challengeId}`
      );
      const finRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: initJson.challengeId,
          clientProof: computeEnrollClientProof(eKeys.kC2S, transcript, encReq.iv, encReq.ct),
          iv: encReq.iv,
          ct: encReq.ct,
        }),
      });
      const finOuter = JSON.parse(finRes.body) as { iv: string; ct: string };
      const finPlain = JSON.parse(
        decryptAes256GcmB64Url(eKeys.kWrap, finOuter.iv, finOuter.ct, `arl-enroll-resp-v2|${initJson.challengeId}`)
      ) as { deviceId: string; serverIdPub: string };
      mk.fill(0);

      const signArl2 = (method: string, reqPath: string, bodyStr = '') => {
        const host = `127.0.0.1:${info.port}`;
        const nonce = crypto.randomBytes(16).toString('base64url');
        const tsMs = Date.now();
        const sha = bodyStr ? crypto.createHash('sha256').update(bodyStr, 'utf8').digest('hex') : EMPTY_SHA256_HEX;
        const canonical = buildArl2CanonicalString({ method, pathname: reqPath, rawQuery: '', host, tsMs, nonce, contentSha256: sha });
        const sig = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), devPrivKey).toString('base64url');
        return {
          nonce,
          headers: {
            Host: host,
            Authorization: `ARL2 ${finPlain.deviceId}.${tsMs}.${nonce}.${sig}`,
            ...(bodyStr ? { 'Content-Type': 'application/json', 'X-Content-SHA256': sha } : {}),
          },
        };
      };

      // (a) W-D.2 + W-G: /revert/preview masks .git/config & returns localized EN error + RU errorRu; /revert returns 403 PATH_DENIED!
      const prevBody = JSON.stringify({ messageId: `msg_${winId}_u_0` });
      const gitPrevRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/api/windows/${winId}/revert/preview`,
        headers: signArl2('POST', `/api/windows/${winId}/revert/preview`, prevBody).headers,
        body: prevBody,
      });
      assert.equal(gitPrevRes.status, 200);
      const gitPrevJson = JSON.parse(gitPrevRes.body) as {
        files: Array<{ basename: string; relativePath: string; unifiedDiffPreview: string | null }>;
        error: string | null;
        errorRu: string | null;
      };
      assert.equal(gitPrevJson.files[0].basename, '[protected file]');
      assert.equal(gitPrevJson.files[0].unifiedDiffPreview, null);
      assert.equal(gitPrevRes.body.includes('.git'), false, 'W-D.2: .git path must not leak in preview');
      assert.ok(typeof gitPrevJson.error === 'string' && gitPrevJson.error.includes('protected'));
      assert.ok(typeof gitPrevJson.errorRu === 'string' && gitPrevJson.errorRu.includes('защищённых'));

      const gitExecBody = JSON.stringify({ messageId: `msg_${winId}_u_0`, conversationOnly: false });
      const gitExecRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/api/windows/${winId}/revert`,
        headers: signArl2('POST', `/api/windows/${winId}/revert`, gitExecBody).headers,
        body: gitExecBody,
      });
      assert.equal(gitExecRes.status, 403);
      assert.equal((JSON.parse(gitExecRes.body) as { code: string }).code, 'PATH_DENIED');

      // (b) W-A: Open E2EE WS, start an in-flight revert (paused at RevertToCascadeStep),
      //     and prove BOTH direct acp.sendPrompt() AND WS chat.prompt return 409 REVERT_IN_PROGRESS + messageRu,
      //     while ZERO SendUserCascadeMessage calls escape to LS!
      const wsAuth = signArl2('GET', '/ws');
      const ws = new WebSocket(`ws://127.0.0.1:${info.port}/ws`, {
        headers: { Authorization: wsAuth.headers.Authorization, 'X-ARL-Protocol': 'e2ee-v2' },
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      const wsEvents: Array<{ type: string; payload: Record<string, unknown> }> = [];
      let e2eeChan: ReturnType<ReturnType<typeof clientStartWsE2eeHandshake>['complete']> | null = null;
      const hs = clientStartWsE2eeHandshake({
        deviceId: finPlain.deviceId,
        devicePrivKey: devPrivKey,
        upgradeNonce: wsAuth.nonce,
      });
      ws.on('message', (raw) => {
        const s = raw.toString('utf8');
        if (!e2eeChan) {
          e2eeChan = hs.complete(s, finPlain.serverIdPub);
          ws.send(e2eeChan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
        } else {
          wsEvents.push(JSON.parse(e2eeChan.decryptFrame(s)) as { type: string; payload: Record<string, unknown> });
        }
      });
      ws.send(JSON.stringify(hs.clientHello));
      await waitFor(() => wsEvents.some((e) => e.type === 'hello'));

      returnGitConfigInPreview = false;
      const okExecBody = JSON.stringify({ messageId: `msg_${winId}_u_0`, conversationOnly: false });
      const inFlightRevertReq = rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: `/api/windows/${winId}/revert`,
        headers: signArl2('POST', `/api/windows/${winId}/revert`, okExecBody).headers,
        body: okExecBody,
      });
      await revertExecEntered;

      // Direct AcpManager.sendPrompt() MUST throw PromptRevertError 409 REVERT_IN_PROGRESS with EN + RU messages
      await assert.rejects(
        () => acp.sendPrompt(winId, 'Concurrent prompt during revert', [], finPlain.deviceId, false),
        (err: unknown) =>
          err instanceof PromptRevertError &&
          err.statusCode === 409 &&
          err.code === 'REVERT_IN_PROGRESS' &&
          typeof err.messageRu === 'string' &&
          err.messageRu.length > 0
      );

      // WS chat.prompt MUST emit error frame with code=REVERT_IN_PROGRESS and localized messageRu
      ws.send(e2eeChan!.encryptFrame(JSON.stringify({ type: 'chat.prompt', windowId: winId, text: 'WS concurrent prompt' })));
      await waitFor(() => wsEvents.some((e) => e.type === 'error' && e.payload.code === 'REVERT_IN_PROGRESS'));
      const revErrPayload = wsEvents.find((e) => e.type === 'error' && e.payload.code === 'REVERT_IN_PROGRESS')!.payload;
      assert.ok(typeof revErrPayload.messageRu === 'string' && revErrPayload.messageRu.includes('откат'));
      assert.equal(fakeLs.state.sendMessageCalls.length, 0, 'W-A: ZERO SendUserCascadeMessage calls allowed during revert');

      // Release revert & confirm HTTP 200 completion
      releaseRevertExec();
      const completedRevertRes = await inFlightRevertReq;
      assert.equal(completedRevertRes.status, 200);
      assert.equal(fakeLs.state.sendMessageCalls.length, 0);
      ws.close();
    } finally {
      releaseRevertExec();
      await server.stop();
      await acp.shutdown();
      storage.close();
      await fakeLs.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('Opus W-A Crash Shield (#23): failing revert on running turn (post-cancel 403 & pre-flight 403 w/ queued follow-up) emits ZERO unhandledRejection', async () => {
    const unhandledRejections: unknown[] = [];
    const onUnhandled = (reason: unknown) => {
      unhandledRejections.push(reason);
    };
    process.on('unhandledRejection', onUnhandled);

    const tmpDir = makeTmpDir('arl-v1010-wa-crash-shield-');
    const dataDir = path.join(tmpDir, 'data');
    const daemonDir = path.join(tmpDir, 'daemon');
    const wsDir = path.join(tmpDir, 'ws');
    const brainRoot = path.join(tmpDir, 'fakehome', '.gemini', 'antigravity', 'brain');
    const cascadeId = 'ccddeeff-1111-2222-3333-444444444444';
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(path.join(wsDir, '.git'), { recursive: true });
    fs.mkdirSync(path.join(brainRoot, cascadeId), { recursive: true });
    const appPath = path.join(wsDir, 'app.ts');
    const gitConfigPath = path.join(wsDir, '.git', 'config');
    fs.writeFileSync(appPath, 'export const v = 1;\n', 'utf8');
    fs.writeFileSync(gitConfigPath, '[core]\n', 'utf8');

    const fakeLs = await startMiniFakeDesktopLs('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 73099;
    const binDir = path.join(tmpDir, 'Antigravity', 'resources', 'bin');
    writeFakeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const devId = 'dev_wa_crash_shield';
    storage.saveDevice({
      deviceId: devId,
      deviceName: 'WA-Phone',
      tokenHash: crypto.randomBytes(32).toString('hex'),
      authScheme: 'bearer_v1',
      devicePubKey: null,
      discKeyDpapi: null,
      createdAt: Date.now(),
      revokedAt: null,
    });
    const winId = 'desk_wacrash00001';
    const now = Date.now();
    storage.upsertWindow({
      windowId: winId,
      acpSessionId: cascadeId,
      title: 'WA Crash Shield Chat',
      cwd: wsDir,
      cwdDisplay: 'WS',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: now - 30_000,
      updatedAt: now - 10_000,
      closed: false,
    });
    storage.saveMessage(winId, {
      messageId: `msg_${winId}_u_0`,
      role: 'user',
      text: 'Prompt 1',
      isStreaming: false,
      lsStepIndex: 0,
      createdAt: now - 20_000,
    });

    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: binDir,
      processLookup: async () => new Map([[fakePid, path.join(binDir, 'language_server.exe')]]),
    });
    const config: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'WA-Crash-Shield-PC',
      dataDir,
      desktopBrainRoot: brainRoot,
      workspaceRoots: [{ id: 'w', label: 'WS', path: wsDir }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      syncDesktopWindows: true,
      enableGistDiscovery: false,
      enableLanListener: false,
      enableLanRendezvous: false,
    };
    const acp = new AcpManager(
      config,
      storage,
      redactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(redactor, null),
      { desktopLsClient: lsClient }
    );

    let releasePreFlight: () => void = () => {};
    try {
      await acp.runStartupChecks({ skipSandboxProbe: true });
      await waitFor(() => (fakeLs.state.stateStreams.get(cascadeId)?.size ?? 0) > 0);

      // Scenario A: Running turn (empty queue) -> CancelCascadeInvocation finalizes turn while revertingPromise is set ->
      // post-cancel GetRevertPreview returns protected .git/config -> revert rejects 403 PATH_DENIED with ZERO unhandledRejection!
      fakeLs.pushState(cascadeId, {
        update: { conversationId: cascadeId, status: 'CASCADE_RUN_STATUS_RUNNING', mainTrajectoryUpdate: { stepsUpdate: { indices: [], steps: [] } } },
      });
      await waitFor(() => acp.getWindow(winId)?.runState === 'running');

      let previewCallNum = 0;
      fakeLs.state.revertPreviewHandler = () => {
        previewCallNum += 1;
        return {
          status: 200,
          body: {
            codeEditPreviews: [
              {
                fileUri: pathToFileURL(previewCallNum === 1 ? appPath : gitConfigPath).href,
                actionType: 'CODE_REVERT_ACTION_TYPE_MODIFY',
              },
            ],
          },
        };
      };
      fakeLs.state.onCancel = (cid) => {
        setTimeout(() => {
          fakeLs.pushState(cid, {
            update: { conversationId: cid, status: 'CASCADE_RUN_STATUS_IDLE', mainTrajectoryUpdate: { stepsUpdate: { indices: [], steps: [] } } },
          });
        }, 25);
      };

      await assert.rejects(
        () => acp.revertPrompt(winId, `msg_${winId}_u_0`, false, 'test'),
        (err: unknown) => err instanceof PromptRevertError && err.statusCode === 403 && err.code === 'PATH_DENIED'
      );
      assert.equal(previewCallNum, 2, 'Must run both pre-cancel and post-cancel PathJail preview');
      assert.equal(fakeLs.state.revertExecCalls.length, 0);

      // Scenario B: Running turn WITH a queued follow-up -> turn finishes DURING pre-flight preview (attaching
      // `activeRevert.then(resume, resume)`) -> pre-flight fails with 403 PATH_DENIED -> ZERO unhandledRejection!
      fakeLs.state.onCancel = undefined;
      fakeLs.pushState(cascadeId, {
        update: { conversationId: cascadeId, status: 'CASCADE_RUN_STATUS_RUNNING', mainTrajectoryUpdate: { stepsUpdate: { indices: [], steps: [] } } },
      });
      await waitFor(() => acp.getWindow(winId)?.runState === 'running');

      // Queue a follow-up while running
      await acp.sendPrompt(winId, 'Queued follow-up during running turn', [], devId, false);
      assert.equal(acp.getWindow(winId)?.queuedCount, 1);

      let enteredPreFlightResolve: () => void = () => {};
      const enteredPreFlight = new Promise<void>((r) => {
        enteredPreFlightResolve = r;
      });
      fakeLs.state.revertPreviewHandler = async () => {
        enteredPreFlightResolve();
        await new Promise<void>((r) => {
          releasePreFlight = r;
        });
        return {
          status: 200,
          body: {
            codeEditPreviews: [{ fileUri: pathToFileURL(gitConfigPath).href, actionType: 'CODE_REVERT_ACTION_TYPE_MODIFY' }],
          },
        };
      };

      const failingRevertPromise = acp.revertPrompt(winId, `msg_${winId}_u_0`, false, 'test');
      await enteredPreFlight;

      // Turn finishes while revert is paused in pre-flight -> drainNextPendingFollowUp attaches `.then(resume, resume)`!
      fakeLs.pushState(cascadeId, {
        update: { conversationId: cascadeId, status: 'CASCADE_RUN_STATUS_IDLE', mainTrajectoryUpdate: { stepsUpdate: { indices: [], steps: [] } } },
      });
      await waitFor(() => acp.getWindow(winId)?.runState === 'idle');
      assert.equal(fakeLs.state.sendMessageCalls.length, 0, 'Queued follow-up MUST remain deferred while revert is in flight');

      // Now let pre-flight finish and reject 403 PATH_DENIED
      releasePreFlight();
      await assert.rejects(
        () => failingRevertPromise,
        (err: unknown) => err instanceof PromptRevertError && err.statusCode === 403 && err.code === 'PATH_DENIED'
      );

      // Give microtasks + timers time to flush any potential unhandledRejection
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(
        unhandledRejections.length,
        0,
        `Opus W-A Crash Shield: MUST emit 0 unhandledRejections, got ${unhandledRejections.length}`
      );
    } finally {
      releasePreFlight();
      process.off('unhandledRejection', onUnhandled);
      await acp.shutdown();
      storage.close();
      await fakeLs.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
