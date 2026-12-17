import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, describe, it } from 'node:test';
import { WebSocket } from 'ws';
import { AcpManager, type AcpManagerInterface, type CreateWindowOptions } from '../src/acp-manager.js';
import { AttachmentStore } from '../src/attachments.js';
import { Redactor } from '../src/redactor.js';
import { BridgeStorage } from '../src/storage.js';
import { SwarmWatcher } from '../src/swarm-watcher.js';
import { TUNNEL_PROBE_HEADER } from '../src/tunnel.js';
import {
  buildEnrollTranscript,
  buildLoginTranscriptV3,
  clientStartWsE2eeHandshake,
  computeEnrollClientProof,
  computeEnrollInitTag,
  computeEnrollServerProof,
  computeLoginAppGateV3,
  computeLoginPwdProofV3,
  computeX25519SharedSecret,
  decryptAes256GcmB64Url,
  deriveEnrollAuthKey,
  deriveEnrollSessionKeys,
  deriveLoginGateKeyV3,
  deriveLoginReqWrapKeyV3,
  deriveLoginRespWrapKeyV3,
  deriveMasterKeyId,
  derivePasswordKeyV3,
  encryptAes256GcmB64Url,
  generateX25519Keypair,
  parseLocatorUriV3,
  signArl2Header,
  verifyLoginServerSigV3,
} from '../src/e2ee.js';
import { runSetPasswordCli } from '../src/set-password-cli.js';
import {
  buildLanProbePacketV1,
  verifyLanPongV1,
  type LanPongPayloadV1,
} from '../src/lan-rendezvous.js';
import { BridgeServer, REJECTED_HOST_LAN_REFRESH_COOLDOWN_MS } from '../src/server.js';
import type {
  BridgeCapabilitiesDto,
  BridgeConfig,
  ChatMessageDto,
  HelloPayloadDto,
  PermissionRequestDto,
  PolicyPreset,
  ServerEnvelope,
  SwarmStateWireDto,
  WindowSummaryDto,
} from '../src/types.js';
import { makeSolidPng } from './helpers.js';

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `arl-srv-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  }
});

class FakeAcpManager extends EventEmitter implements AcpManagerInterface {
  private readonly windows = new Map<string, WindowSummaryDto>();
  private readonly pendingPerms = new Map<string, PermissionRequestDto>();
  public inProgressByWindow = new Map<string, ChatMessageDto[]>();
  public lastCreateWindowArgs: {
    cwd: string;
    title?: string;
    customCwdDisplay?: string;
    options?: CreateWindowOptions;
  } | null = null;
  public lastPromptAttachmentIds: string[] = [];
  public activatedWindowIds: string[] = [];
  private caps: BridgeCapabilitiesDto = {
    allowRemoteAuto: false,
    allowRemoteTurbo: false,
    sandboxHealthy: false,
    slashCommands: [
      { command: '/swarm', title: 'Рой агентов', description: 'Запустить рой', source: 'builtin' },
      { command: '/plan', title: 'План задачи', description: 'Составить план', source: 'builtin' },
    ],
  };

  async runStartupChecks(): Promise<BridgeCapabilitiesDto> {
    return this.getCapabilities();
  }

  getCapabilities(): BridgeCapabilitiesDto {
    return { ...this.caps };
  }

  listWindows(): WindowSummaryDto[] {
    return [...this.windows.values()];
  }

  getWindow(windowId: string): WindowSummaryDto | null {
    return this.windows.get(windowId) ?? null;
  }

  getWindowIdForSession(_acpSessionId: string): string | null {
    return null;
  }

  getSwarmsByWindow(): Record<string, SwarmStateWireDto> {
    return {};
  }

  notifySwarmChangedForSession(_convId: string): void {}

  activateWindow(windowId: string): void {
    this.activatedWindowIds.push(windowId);
  }

  getInProgressMessages(windowId: string): ChatMessageDto[] {
    return this.inProgressByWindow.get(windowId) ?? [];
  }

  getPendingPermissions(): PermissionRequestDto[] {
    return [...this.pendingPerms.values()];
  }

  hasRunningTurns(): boolean {
    return [...this.windows.values()].some((w) => w.runState === 'running');
  }

  async createWindow(
    cwd: string,
    title?: string,
    customCwdDisplay?: string,
    options?: CreateWindowOptions
  ): Promise<WindowSummaryDto> {
    this.lastCreateWindowArgs = { cwd, title, customCwdDisplay, options };
    const win: WindowSummaryDto = {
      windowId: `win_${crypto.randomBytes(4).toString('hex')}`,
      title: title || path.basename(cwd),
      cwdDisplay: customCwdDisplay || path.basename(cwd),
      model: 'gemini-4-neon',
      availableModels: [
        { id: 'gemini-4-neon', name: 'Gemini 4 Neon' },
        { id: 'claude-opus-5-5', name: 'Claude Opus 5.5' },
      ],
      thoughtLevel: 'high',
      availableThoughtLevels: [
        { id: 'low', name: 'Low' },
        { id: 'high', name: 'High' },
        { id: 'xhigh', name: 'Extra' },
      ],
      policy: 'default',
      runState: 'idle',
      unreadCount: 0,
      updatedAt: Date.now(),
    };
    this.windows.set(win.windowId, win);
    this.emit('windowUpdated', win);
    return win;
  }

  async sendPrompt(windowId: string, text: string, attachmentIds: string[] = []): Promise<void> {
    const win = this.windows.get(windowId);
    if (!win) throw new Error('Unknown window');
    this.lastPromptAttachmentIds = [...attachmentIds];

    win.runState = 'running';
    this.emit('windowUpdated', { ...win });

    if (text === 'ZERO_CHUNK_TEST') {
      // QA-P0-1: 0 chunks emitted, chat.turn_end MUST still fire
      win.runState = 'idle';
      this.emit('chatTurnEnd', windowId, 'end_turn', null);
      this.emit('windowUpdated', { ...win });
      return;
    }

    if (text === 'TRIGGER_PERM') {
      const perm: PermissionRequestDto = {
        permId: 'perm_test_01',
        windowId,
        workerName: 'runner',
        toolName: 'run_command',
        kind: 'execute',
        title: 'echo test',
        commandOrPath: 'echo test',
        diff: null,
        cwdDisplay: win.cwdDisplay,
        options: [
          { optionId: 'allow', name: 'Allow', kind: 'allow_once' },
          { optionId: 'deny', name: 'Deny', kind: 'reject_once' },
        ],
        createdAt: Date.now(),
      };
      this.pendingPerms.set(perm.permId, perm);
      this.emit('permRequest', perm);
      return;
    }

    const msgId = `msg_${crypto.randomBytes(4).toString('hex')}`;
    this.emit('chatDelta', windowId, msgId, 'agent', 'Hello ');
    this.emit('chatDelta', windowId, msgId, 'agent', 'world!');
    win.runState = 'idle';
    this.emit('chatTurnEnd', windowId, 'end_turn', null);
    this.emit('windowUpdated', { ...win });
  }

  emitSyntheticBurst(windowId: string): void {
    const msgId = 'msg_offline_burst';
    this.emit('chatDelta', windowId, msgId, 'agent', 'chunk-1 ');
    this.emit('chatDelta', windowId, msgId, 'agent', 'chunk-2 ');
    this.emit('chatTurnEnd', windowId, 'end_turn', null);
  }

  async cancelTurn(windowId: string): Promise<void> {
    const win = this.windows.get(windowId);
    if (!win) throw new Error('Unknown window');
    win.runState = 'idle';
    this.emit('chatTurnEnd', windowId, 'cancelled', null);
    this.emit('windowUpdated', { ...win });
  }

  async setConfig(windowId: string, configId: 'model' | 'thought_level', value: string): Promise<WindowSummaryDto> {
    const win = this.windows.get(windowId);
    if (!win) throw new Error('Unknown window');
    if (configId === 'model') {
      win.model = value;
      win.availableThoughtLevels =
        value === 'claude-opus-5-5'
          ? [{ id: 'low', name: 'Low' }, { id: 'high', name: 'High' }]
          : [{ id: 'low', name: 'Low' }, { id: 'high', name: 'High' }, { id: 'xhigh', name: 'Extra' }];
    } else {
      win.thoughtLevel = value;
    }
    this.emit('windowUpdated', { ...win });
    return { ...win };
  }

  async setPolicy(windowId: string, policy: PolicyPreset): Promise<WindowSummaryDto> {
    const win = this.windows.get(windowId);
    if (!win) throw new Error('Unknown window');
    if (policy === 'auto' || policy === 'turbo') {
      const err = new Error('Locked by Bridge policy');
      (err as Error & { code?: string }).code = 'POLICY_LOCKED';
      throw err;
    }
    win.policy = policy;
    this.emit('windowUpdated', { ...win });
    return { ...win };
  }

  async respondPermission(permId: string, optionId: string): Promise<boolean> {
    const perm = this.pendingPerms.get(permId);
    if (!perm) return false;
    this.pendingPerms.delete(permId);
    this.emit('permResolved', permId, optionId);
    const win = this.windows.get(perm.windowId);
    if (win) {
      win.runState = 'idle';
      this.emit('chatTurnEnd', perm.windowId, 'end_turn', null);
      this.emit('windowUpdated', { ...win });
    }
    return true;
  }

  async closeWindow(windowId: string): Promise<void> {
    this.windows.delete(windowId);
    this.emit('windowClosed', windowId);
  }

  async shutdown(): Promise<void> {}
}

function rawHttpRequest(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: Buffer | string;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: options.port,
        method: options.method,
        path: options.path,
        headers: options.headers,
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
    if (options.body) req.write(options.body);
    req.end();
  });
}

function collectWsFrames(ws: WebSocket): {
  frames: ServerEnvelope[];
  waitFor: (predicate: (f: ServerEnvelope) => boolean, timeoutMs?: number) => Promise<ServerEnvelope>;
} {
  const frames: ServerEnvelope[] = [];
  const waiters: Array<{ pred: (f: ServerEnvelope) => boolean; resolve: (f: ServerEnvelope) => void }> = [];

  ws.on('message', (data) => {
    const env = JSON.parse(data.toString('utf8')) as ServerEnvelope;
    frames.push(env);
    for (let i = waiters.length - 1; i >= 0; i--) {
      if (waiters[i].pred(env)) {
        const w = waiters.splice(i, 1)[0];
        w.resolve(env);
      }
    }
  });

  const waitFor = (predicate: (f: ServerEnvelope) => boolean, timeoutMs = 5000): Promise<ServerEnvelope> => {
    const existing = frames.find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Timeout waiting for WS frame. Received: ${frames.map((f) => f.type).join(', ')}`));
      }, timeoutMs);
      waiters.push({
        pred: predicate,
        resolve: (f) => {
          clearTimeout(timer);
          resolve(f);
        },
      });
    });
  };

  return { frames, waitFor };
}

describe('BridgeServer HTTP/WS Protocol & Security Integration', () => {
  it('enforces Origin 403, Host 421, Pairing 90s/SAS, Split Rate-Limiter, PathJail, Attachments, and WS client.resume 0-loss replay', async () => {
    const dataDir = makeTempDir('data');
    const wsRoot = makeTempDir('wsroot');
    const outsideDir = makeTempDir('outside');
    const fakeAcp = new FakeAcpManager();

    const config: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'Test-Laptop',
      dataDir,
      workspaceRoots: [{ id: 'test', label: 'TestRoot', path: wsRoot }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 4,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      allowLegacyBearerV1: true,
    };

    const server = new BridgeServer({
      config,
      acpManager: fakeAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    const info = await server.start();
    try {
      // 1. Origin header -> 403 (RT-04 CSWSH)
      const originRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: `127.0.0.1:${info.port}`, Origin: 'https://evil.example' },
      });
      assert.equal(originRes.status, 403);

      // 2. Unknown Host header -> 421 (RT-04 DNS rebinding)
      const hostRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: 'rebind.evil.test:8080' },
      });
      assert.equal(hostRes.status, 421);

      // 3. POST /api/pair returns 404 when pairing window inactive
      const pairInactive = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/pair',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairCode: 'nope', deviceName: 'Phone' }),
      });
      assert.equal(pairInactive.status, 404);

      // 4. Proxy header blocks loopback autoConfirmLoopbackOnly!
      const p1 = server.openPairingWindow({ autoConfirmLoopbackOnly: true });
      const spoofed = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/pair',
        headers: {
          Host: `127.0.0.1:${info.port}`,
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.10',
        },
        body: JSON.stringify({ pairCode: p1.pairCode, deviceName: 'TunneledPhone' }),
      });
      assert.equal(spoofed.status, 403);

      // 5. Legitimate loopback pairing succeeds & burns single-use code
      const p2 = server.openPairingWindow({ autoConfirmLoopbackOnly: true });
      assert.equal(p2.qrPayload.v, 1);
      assert.equal(p2.qrPayload.pairCode, p2.pairCode);
      const pairOk = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/pair',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairCode: p2.pairCode, deviceName: 'TestPixel' }),
      });
      assert.equal(pairOk.status, 200);
      const paired = JSON.parse(pairOk.body) as {
        deviceId: string;
        token: string;
        sasCode: string;
        serverName: string;
      };
      assert.match(paired.sasCode, /^\d{6}$/);
      assert.equal(paired.serverName, 'Test-Laptop');
      assert.ok(paired.token.length >= 32);

      // 6. Split Rate-Limiter: 10 bad unauth requests lock out unauth, while valid Bearer STILL succeeds!
      for (let i = 0; i < 10; i++) {
        const bad = await rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/health',
          headers: { Host: `127.0.0.1:${info.port}`, Authorization: 'Bearer invalid_token_12345678901234' },
        });
        assert.equal(bad.status, 401);
      }
      const lockedUnauth = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: `127.0.0.1:${info.port}` },
      });
      assert.equal(lockedUnauth.status, 429);

      const authHeaders = {
        Host: `127.0.0.1:${info.port}`,
        Authorization: `Bearer ${paired.token}`,
      };
      const healthRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: authHeaders,
      });
      assert.equal(healthRes.status, 200);
      const health = JSON.parse(healthRes.body) as {
        ok: boolean;
        version: string;
        sandboxHealthy: boolean;
        allowRemoteAuto: boolean;
        allowRemoteTurbo: boolean;
      };
      assert.equal(health.ok, true);
      assert.equal(health.version, '1.0.10');
      assert.equal(health.allowRemoteAuto, false);
      assert.equal(health.allowRemoteTurbo, false);

      // 7. GET /api/workspaces & POST /api/windows PathJail + 1-tap instant scratch window checks
      const instantWinRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/windows',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(instantWinRes.status, 200);
      const instantWin = (JSON.parse(instantWinRes.body) as { window: WindowSummaryDto }).window;
      assert.equal(instantWin.title, 'Новый чат');
      await fakeAcp.closeWindow(instantWin.windowId);
      const wsRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/workspaces',
        headers: authHeaders,
      });
      assert.equal(wsRes.status, 200);
      const wsJson = JSON.parse(wsRes.body) as { roots: { id: string; path: string }[]; windows: unknown[] };
      assert.equal(wsJson.roots.length, 1);

      const deniedOut = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/windows',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ cwd: outsideDir }),
      });
      assert.equal(deniedOut.status, 403);

      const deniedUnc = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/windows',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ cwd: '\\\\evil.example\\share' }),
      });
      assert.equal(deniedUnc.status, 403);

      const winOk = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/windows',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ cwd: wsRoot, title: 'My Task' }),
      });
      assert.equal(winOk.status, 200);
      const createdWin = (JSON.parse(winOk.body) as { window: WindowSummaryDto }).window;
      assert.equal(createdWin.title, 'My Task');

      // 8. POST /api/attachments (valid PNG 200 + fake HTML 415)
      const boundary = '----ArlTestBoundary99';
      const buildMultipart = (filename: string, mime: string, bytes: Buffer): Buffer =>
        Buffer.concat([
          Buffer.from(
            `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: ${mime}\r\n\r\n`
          ),
          bytes,
          Buffer.from(`\r\n--${boundary}--\r\n`),
        ]);

      const pngUpload = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/attachments',
        headers: {
          ...authHeaders,
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
        },
        body: buildMultipart('shot.png', 'image/png', makeSolidPng(16, 16)),
      });
      assert.equal(pngUpload.status, 200);
      const att = JSON.parse(pngUpload.body) as { attachmentId: string; mimeType: string; sizeBytes: number };
      assert.match(att.attachmentId, /^[0-9a-f]{32}$/);
      assert.equal(att.mimeType, 'image/png');

      const htmlUpload = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/attachments',
        headers: {
          ...authHeaders,
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
        },
        body: buildMultipart('fake.png', 'image/png', Buffer.from('<html><script>alert(1)</script></html>')),
      });
      assert.equal(htmlUpload.status, 415);

      // 9. WS Origin rejection (403) & unauth rejection (401/429)
      await assert.rejects(
        () =>
          new Promise<void>((resolve, reject) => {
            const badWs = new WebSocket(`ws://127.0.0.1:${info.port}/ws`, {
              headers: { Authorization: `Bearer ${paired.token}`, Origin: 'https://evil.example' },
            });
            badWs.on('open', () => {
              badWs.close();
              resolve();
            });
            badWs.on('error', reject);
          })
      );

      // 10. Authenticated WS lifecycle: hello, hb -> hb.ack, POLICY_LOCKED, 0-chunk turn_end, perm round-trip, client.resume 0-loss replay
      const ws1 = new WebSocket(`ws://127.0.0.1:${info.port}/ws`, {
        headers: { Authorization: `Bearer ${paired.token}` },
      });
      const c1 = collectWsFrames(ws1);
      await new Promise<void>((resolve, reject) => {
        ws1.once('open', () => resolve());
        ws1.once('error', reject);
      });
      ws1.send(JSON.stringify({ type: 'client.resume', lastSeq: 0 }));

      const hello = await c1.waitFor((f) => f.type === 'hello');
      assert.equal(hello.v, 1);
      const headBeforeHb = hello.seq;

      // Heartbeat must NOT increment seq
      ws1.send(JSON.stringify({ type: 'hb' }));
      const hbAck = await c1.waitFor((f) => f.type === 'hb.ack');
      assert.equal(hbAck.seq, headBeforeHb);

      // Locked Auto/Turbo policy returns error frame
      ws1.send(JSON.stringify({ type: 'chat.set_policy', windowId: createdWin.windowId, policy: 'auto' }));
      const policyErr = await c1.waitFor(
        (f) => f.type === 'error' && (f.payload as { code?: string }).code === 'POLICY_LOCKED'
      );
      assert.ok(policyErr);

      // 0-chunk turn still emits chat.turn_end (QA-P0-1)
      ws1.send(JSON.stringify({ type: 'chat.prompt', windowId: createdWin.windowId, text: 'ZERO_CHUNK_TEST' }));
      const zeroEnd = await c1.waitFor((f) => f.type === 'chat.turn_end');
      assert.equal((zeroEnd.payload as { stopReason: string }).stopReason, 'end_turn');

      // Permission card round-trip
      ws1.send(JSON.stringify({ type: 'chat.prompt', windowId: createdWin.windowId, text: 'TRIGGER_PERM' }));
      const permReq = await c1.waitFor((f) => f.type === 'perm.request');
      assert.equal((permReq.payload as { permission: PermissionRequestDto }).permission.workerName, 'runner');
      ws1.send(JSON.stringify({ type: 'perm.respond', permId: 'perm_test_01', optionId: 'deny' }));
      const permRes = await c1.waitFor((f) => f.type === 'perm.resolved');
      assert.equal((permRes.payload as { optionId: string }).optionId, 'deny');

      // Record highest seq before disconnect, emit 3 events while offline, then reconnect & client.resume!
      const seqBeforeDrop = Math.max(...c1.frames.map((f) => f.seq));
      ws1.close();
      await new Promise((r) => setTimeout(r, 50));

      fakeAcp.emitSyntheticBurst(createdWin.windowId);

      const ws2 = new WebSocket(`ws://127.0.0.1:${info.port}/ws`, {
        headers: { Authorization: `Bearer ${paired.token}` },
      });
      const c2 = collectWsFrames(ws2);
      await new Promise<void>((resolve, reject) => {
        ws2.once('open', () => resolve());
        ws2.once('error', reject);
      });
      ws2.send(JSON.stringify({ type: 'client.resume', lastSeq: seqBeforeDrop }));

      await c2.waitFor(
        (f) => f.type === 'chat.turn_end' && f.seq === seqBeforeDrop + 3
      );
      const replayedSeqs = c2.frames.map((f) => f.seq);
      assert.deepEqual(replayedSeqs, [seqBeforeDrop + 1, seqBeforeDrop + 2, seqBeforeDrop + 3]);

      // Close window & verify QA-B5 mid-turn in-progress snapshot & RT-CODE-1 live WS revocation (4001)
      fakeAcp.inProgressByWindow.set(createdWin.windowId, [
        {
          messageId: 'msg_inprog_1',
          role: 'agent',
          text: 'Streaming partial answer...',
          isStreaming: true,
          createdAt: Date.now(),
        },
      ]);
      const wsMid = new WebSocket(`ws://127.0.0.1:${info.port}/ws`, {
        headers: { Authorization: `Bearer ${paired.token}` },
      });
      const cMid = collectWsFrames(wsMid);
      await new Promise<void>((resolve, reject) => {
        wsMid.once('open', () => resolve());
        wsMid.once('error', reject);
      });
      wsMid.send(JSON.stringify({ type: 'client.resume', lastSeq: 0 }));
      const midSnap = await cMid.waitFor((f) => f.type === 'chat.snapshot');
      const snapMsgs = (midSnap.payload as { messages: ChatMessageDto[] }).messages;
      assert.ok(snapMsgs.some((m) => m.messageId === 'msg_inprog_1' && m.isStreaming === true));

      // QA-B2: Loopback QR omits `lan` when a remote tunnel is active
      server.registerTunnelEndpoint('https://demo.trycloudflare.com', 'demo.trycloudflare.com');
      const tunnelQr = server.openPairingWindow({ autoConfirmLoopbackOnly: true }).qrPayload;
      assert.equal(tunnelQr.lan, null);
      assert.equal(tunnelQr.remote, 'https://demo.trycloudflare.com');
      server.cancelPairingWindow();

      // RT-CODE-1: Revoking device in DB immediately closes active WS with code 4001 on next frame
      const closeCodePromise = new Promise<number>((resolve) => {
        wsMid.once('close', (code) => resolve(code));
      });
      server.getStorage().revokeDevice(paired.deviceId);
      wsMid.send(JSON.stringify({ type: 'hb' }));
      const closeCode = await closeCodePromise;
      assert.equal(closeCode, 4001);

      // RT-CODE-1: Direct server.revokeConnectedClients closes active WS immediately with 4001
      const closeCode2Promise = new Promise<number>((resolve) => {
        ws2.once('close', (code) => resolve(code));
      });
      const dropped = server.revokeConnectedClients(paired.deviceId);
      assert.equal(dropped, 1);
      assert.equal(await closeCode2Promise, 4001);
    } finally {
      await server.stop();
    }
  });

  it('auto-enables TLS on non-loopback host and supports loopback /admin/devices/revoke closing live WS with 4001 (QA-B2 / RT-CODE-1)', async () => {
    const dataDir = makeTempDir('admin-revoke');
    const wsRoot = makeTempDir('admin-ws');
    const fakeAcp = new FakeAcpManager();
    const server = new BridgeServer({
      config: {
        host: '0.0.0.0',
        port: 0,
        serverName: 'AutoTls-Laptop',
        dataDir,
        workspaceRoots: [{ id: 'w', label: 'W', path: wsRoot }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: false, // Intentionally false -> must auto-upgrade to HTTPS on 0.0.0.0!
        keepAwakeWhileActive: false,
        allowLegacyBearerV1: true,
      },
      acpManager: fakeAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: false,
    });

    const info = await server.start();
    try {
      assert.equal(info.protocol, 'https');
      assert.ok(info.lanSpkiSha256?.startsWith('sha256/'));

      const pairWin = server.openPairingWindow({ autoConfirmLoopbackOnly: true });
      if (pairWin.qrPayload.lan !== null) {
        assert.ok(pairWin.qrPayload.lan.startsWith('https://'));
      }

      // Pair over HTTPS loopback
      const pairBody = JSON.stringify({ pairCode: pairWin.pairCode, deviceName: 'AdminTestPhone' });
      const pairData = await new Promise<{ deviceId: string; token: string }>((resolve, reject) => {
        const req = https.request(
          {
            host: '127.0.0.1',
            port: info.port,
            path: '/api/pair',
            method: 'POST',
            headers: {
              Host: `127.0.0.1:${info.port}`,
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(pairBody),
            },
            rejectUnauthorized: false,
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')) as { deviceId: string; token: string }));
          }
        );
        req.on('error', reject);
        req.write(pairBody);
        req.end();
      });

      const ws = new WebSocket(`wss://127.0.0.1:${info.port}/ws`, {
        headers: { Authorization: `Bearer ${pairData.token}` },
        rejectUnauthorized: false,
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });

      const closedCode = new Promise<number>((resolve) => {
        ws.once('close', (code) => resolve(code));
      });

      // Invoke loopback /admin/devices/revoke exactly like CLI --revoke-all
      const admin = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
        port: number;
        secret: string;
      };
      const revResp = await fetch(`http://127.0.0.1:${admin.port}/admin/devices/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Bridge-Admin': admin.secret },
        body: JSON.stringify({ all: true }),
      });
      assert.equal(revResp.status, 200);
      const revJson = (await revResp.json()) as { disconnectedSockets: number };
      assert.equal(revJson.disconnectedSockets, 1);
      assert.equal(await closedCode, 4001);
    } finally {
      await server.stop();
    }
  });

  it('supports optional self-signed LAN TLS with matching SPKI SHA-256 pin (RT-05)', async () => {
    const dataDir = makeTempDir('tls-data');
    const wsRoot = makeTempDir('tls-ws');
    const fakeAcp = new FakeAcpManager();
    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'TLS-Laptop',
        dataDir,
        workspaceRoots: [{ id: 'w', label: 'W', path: wsRoot }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: true,
        keepAwakeWhileActive: false,
      },
      acpManager: fakeAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    const info = await server.start();
    try {
      assert.equal(info.protocol, 'https');
      assert.ok(info.lanSpkiSha256?.startsWith('sha256/'));

      const servedSpki = await new Promise<string>((resolve, reject) => {
        const req = https.request(
          {
            host: '127.0.0.1',
            port: info.port,
            path: '/api/pair',
            method: 'POST',
            rejectUnauthorized: false,
          },
          (res) => {
            const tlsSock = res.socket as import('node:tls').TLSSocket;
            const peer = tlsSock.getPeerCertificate(true);
            const x509 = new crypto.X509Certificate(peer.raw);
            const spki = x509.publicKey.export({ type: 'spki', format: 'der' });
            const pin = `sha256/${crypto.createHash('sha256').update(spki).digest('base64')}`;
            res.resume();
            resolve(pin);
          }
        );
        req.on('error', reject);
        req.end();
      });

      assert.equal(servedSpki, info.lanSpkiSha256);
    } finally {
      await server.stop();
    }
  });

  it('enforces v0.2.0 Option A+ Rev 3: 2-RTT enrollment, scanner immunity, auto-lock, ARL2 PoP (RT-AUTH-04b), X-Content-SHA256, Phase-1 WS E2EE (RT-AUTH-01), hardened adminServer (RT-AUTH-02), and /dl/ rate limit (RT-AUTH-05)', async () => {
    const dataDir = makeTempDir('v2-data');
    const wsRoot = makeTempDir('v2-ws');
    const fakeAcp = new FakeAcpManager();
    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'V2-Hardened-Laptop',
        dataDir,
        workspaceRoots: [{ id: 'w', label: 'W', path: wsRoot }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        enableGistDiscovery: false,
        maxPairedDevices: 2,
        autoLockEnrollmentAfterPair: true,
        keepEnrollmentAlwaysOpen: false,
        allowLegacyBearerV1: false,
      },
      acpManager: fakeAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: false,
    });

    const info = await server.start();
    const hostHeader = `127.0.0.1:${info.port}`;
    try {
      // 1. Legacy POST /api/pair & Bearer disabled by default (RT-AUTH-02)
      const legPair = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/pair',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairCode: 'any', deviceName: 'Old' }),
      });
      assert.equal(legPair.status, 404);

      const legBearer = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: hostHeader, Authorization: 'Bearer some_legacy_token_0123456789abcd' },
      });
      assert.equal(legBearer.status, 403);
      assert.equal(legBearer.headers['x-arl-auth-error'], 'revoked');

      // 1b. RT-AUTH-04b & RT-P2-03 on fresh unlocked limiter:
      // 1 prior legBearer failure + 9 invalid ARL2 failures = 10 -> all return 403 revoked (NO 401 skew hint),
      // and the 11th attempt locks out -> 429 RATE_LIMITED!
      for (let i = 0; i < 9; i++) {
        const badArl2 = await rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/health',
          headers: {
            Host: hostHeader,
            Authorization: `ARL2 dev_unknown01.${server.getBridgeStartedAtMs() - 50_000}.nonce12345678.${Buffer.alloc(64, 1).toString('base64url')}`,
          },
        });
        assert.equal(badArl2.status, 403);
        assert.equal(badArl2.headers['x-arl-auth-error'], 'revoked');
      }
      const arl2Locked = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: {
          Host: hostHeader,
          Authorization: `ARL2 dev_unknown01.${Date.now()}.nonce12345678.${Buffer.alloc(64, 1).toString('base64url')}`,
        },
      });
      assert.equal(arl2Locked.status, 429);

      // 2. Hardened adminServer blocks arbitrary Host (421) and Origin (403) (RT-AUTH-02)
      const admin = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
        port: number;
        secret: string;
      };
      const badAdminHost = await rawHttpRequest({
        port: admin.port,
        method: 'GET',
        path: '/admin/setup-card/data',
        headers: { Host: 'evil.rebind.example', 'X-Bridge-Admin': admin.secret },
      });
      assert.equal(badAdminHost.status, 421);

      const badAdminOrigin = await rawHttpRequest({
        port: admin.port,
        method: 'GET',
        path: '/admin/setup-card/data',
        headers: {
          Host: `127.0.0.1:${admin.port}`,
          Origin: 'https://evil.example',
          'X-Bridge-Admin': admin.secret,
        },
      });
      assert.equal(badAdminOrigin.status, 403);

      const setupCardRes = await rawHttpRequest({
        port: admin.port,
        method: 'GET',
        path: '/admin/setup-card/data',
        headers: { Host: `127.0.0.1:${admin.port}`, 'X-Bridge-Admin': admin.secret },
      });
      assert.equal(setupCardRes.status, 200);
      const setupCard = JSON.parse(setupCardRes.body) as {
        setupUri: string;
        qrPngBase64: string;
        keyId: string;
        hasPassword: boolean;
        lanReady: boolean;
        tunnelReady: boolean;
        locatorUri: string | null;
      };
      assert.ok(setupCard.setupUri.startsWith('ag2://'));
      assert.ok(Buffer.from(setupCard.qrPngBase64, 'base64').subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47])));
      assert.equal(typeof setupCard.hasPassword, 'boolean');
      assert.equal(typeof setupCard.lanReady, 'boolean');
      assert.equal(typeof setupCard.tunnelReady, 'boolean');
      assert.ok(setupCard.locatorUri === null || setupCard.locatorUri.startsWith('arl-loc://'));

      // 3. Scanner flood on /api/health (12 failures -> global 429) MUST NOT block valid v2 enroll/init!
      for (let i = 0; i < 12; i++) {
        await rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/health',
          headers: { Host: hostHeader },
        });
      }
      const healthLocked = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: hostHeader },
      });
      assert.equal(healthLocked.status, 429);

      // Seed a legacy bearer_v1 row to prove automatic sunset upon first v2 enrollment!
      server.getStorage().saveDevice({
        deviceId: 'dev_old_legacy_1',
        deviceName: 'LegacyPhone',
        tokenHash: 'deadbeef0123456789abcdef',
        authScheme: 'bearer_v1',
        createdAt: Date.now() - 1000,
        revokedAt: null,
      });

      // 4. Full 2-RTT Zero-Exposure Enrollment (X25519 + MK + HKDF + AES-GCM)
      const mk = server.getIdentityStore().getMasterKey();
      const keyId = deriveMasterKeyId(mk);
      const kAuth = deriveEnrollAuthKey(mk, keyId);
      const cEph = generateX25519Keypair();
      const clientNonce = crypto.randomBytes(16).toString('base64url');
      const initTs = Date.now();
      const initTag = computeEnrollInitTag(kAuth, keyId, cEph.pubB64Url, clientNonce, initTs);

      const initRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/init',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          v: 2,
          keyId,
          cPub: cEph.pubB64Url,
          clientNonce,
          ts: initTs,
          initTag,
        }),
      });
      assert.equal(initRes.status, 200, `Expected enroll/init 200 despite scanner flood, got ${initRes.status}: ${initRes.body}`);
      const initData = JSON.parse(initRes.body) as {
        challengeId: string;
        sPub: string;
        serverNonce: string;
        serverProof: string;
      };

      const dh = computeX25519SharedSecret(cEph.priv, Buffer.from(initData.sPub, 'base64url'));
      const transcript = buildEnrollTranscript({
        keyId,
        cPub: cEph.pubB64Url,
        sPub: initData.sPub,
        clientNonce,
        serverNonce: initData.serverNonce,
      });
      const sess = deriveEnrollSessionKeys(dh, mk, transcript);
      assert.equal(initData.serverProof, computeEnrollServerProof(sess.kS2C, transcript));

      const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPubB64 = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const encReq = encryptAes256GcmB64Url(
        sess.kWrap,
        JSON.stringify({
          deviceName: 'Pixel-V2',
          devicePubKey: devPubB64,
          authScheme: 'ecdsa_p256_v2',
        }),
        `arl-enroll-req-v2|${initData.challengeId}`
      );
      const clientProof = computeEnrollClientProof(sess.kC2S, transcript, encReq.iv, encReq.ct);

      const finRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: initData.challengeId,
          iv: encReq.iv,
          ct: encReq.ct,
          clientProof,
        }),
      });
      assert.equal(finRes.status, 200);
      const finWire = JSON.parse(finRes.body) as { iv: string; ct: string };
      const finPlain = JSON.parse(
        decryptAes256GcmB64Url(sess.kWrap, finWire.iv, finWire.ct, `arl-enroll-resp-v2|${initData.challengeId}`)
      ) as {
        deviceId: string;
        serverName: string;
        serverIdPub: string;
        deviceDiscKey: string;
      };
      assert.ok(finPlain.deviceId.startsWith('dev_'));
      assert.equal(finPlain.serverName, 'V2-Hardened-Laptop');
      assert.equal(Buffer.from(finPlain.deviceDiscKey, 'base64url').length, 32);

      // Verify auto-lock after first enrollment + legacy bearer_v1 automatic sunset!
      assert.equal(server.getEnrollmentManager().isEnrollmentOpen(), false);
      assert.equal(server.getStorage().isDeviceActive('dev_old_legacy_1'), false);

      // 5. ARL2 Proof-of-Possession + RT-AUTH-04b + RT-P2-03 rate-limiter + X-Content-SHA256 + QuickChat RT-UX-01
      // First clear rate limiter via valid ARL2, then test RT-AUTH-04b and RT-P2-03 explicitly!
      const firstValidAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'GET',
        pathname: '/api/health',
        host: hostHeader,
      });
      const firstOk = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: hostHeader, Authorization: firstValidAuth.authorization },
      });
      assert.equal(firstOk.status, 200);

      // RT-AUTH-04b: On a real enrolled deviceId after valid auth cleared bucket, bad signature with stale ts
      // MUST return 403 revoked (NO 401 skew hint)!
      const badSigHeader = `ARL2 ${finPlain.deviceId}.${server.getBridgeStartedAtMs() - 50_000}.nonce12345678.${Buffer.alloc(64, 1).toString('base64url')}`;
      const badSigOldTs = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: hostHeader, Authorization: badSigHeader },
      });
      assert.equal(badSigOldTs.status, 403);
      assert.equal(badSigOldTs.headers['x-arl-auth-error'], 'revoked');

      // Valid signature STILL succeeds despite global lockout (scanner immunity) AND valid epoch mismatch -> 401 epoch_reset!
      const staleEpochAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'GET',
        pathname: '/api/health',
        host: hostHeader,
        tsMs: server.getBridgeStartedAtMs() - 5_000,
      });
      const epochRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: hostHeader, Authorization: staleEpochAuth.authorization },
      });
      assert.equal(epochRes.status, 401);
      assert.equal(epochRes.headers['x-arl-auth-error'], 'epoch_reset');
      assert.ok(epochRes.headers.date);

      // Replaying exact same nonce -> 401 nonce_replay!
      const replayHealth = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: hostHeader, Authorization: firstValidAuth.authorization },
      });
      assert.equal(replayHealth.status, 401);
      assert.equal(replayHealth.headers['x-arl-auth-error'], 'nonce_replay');

      // POST /api/windows empty cwd -> creates window inside PathJail-safe quickChatDir (RT-UX-01)
      const winBody = JSON.stringify({ cwd: '' });
      const winSha = crypto.createHash('sha256').update(winBody).digest('hex');
      const winAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'POST',
        pathname: '/api/windows',
        host: hostHeader,
        contentSha256: winSha,
      });
      const winRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/windows',
        headers: {
          Host: hostHeader,
          'Content-Type': 'application/json',
          'X-Content-SHA256': winSha,
          Authorization: winAuth.authorization,
        },
        body: winBody,
      });
      assert.equal(winRes.status, 200);
      const createdQuickWin = (JSON.parse(winRes.body) as { window: WindowSummaryDto }).window;
      assert.equal(createdQuickWin.title, 'Новый чат');
      assert.ok(fs.existsSync(path.join(process.env.USERPROFILE || os.homedir(), 'Documents', 'Antigravity-QuickChat')));

      // Tampered body with wrong X-Content-SHA256 -> 400 CONTENT_HASH_MISMATCH
      const badBodyAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'POST',
        pathname: '/api/windows',
        host: hostHeader,
        contentSha256: winSha,
      });
      const mismatchRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/windows',
        headers: {
          Host: hostHeader,
          'Content-Type': 'application/json',
          'X-Content-SHA256': winSha,
          Authorization: badBodyAuth.authorization,
        },
        body: JSON.stringify({ cwd: '', title: 'TAMPERED' }),
      });
      assert.equal(mismatchRes.status, 400);

      // 6. Phase-1 Mandatory WebSocket E2EE (`e2ee_v2`, RT-AUTH-01):
      // 6a. Cleartext frame before E2EE handshake -> immediate close 4003!
      const badWsAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'GET',
        pathname: '/ws',
        host: hostHeader,
      });
      const badWs = new WebSocket(`ws://${hostHeader}/ws`, {
        headers: { Authorization: badWsAuth.authorization, 'X-ARL-Protocol': 'e2ee-v2' },
      });
      await new Promise<void>((resolve, reject) => {
        badWs.once('open', () => resolve());
        badWs.once('error', reject);
      });
      const badCloseCode = new Promise<number>((resolve) => badWs.once('close', (code) => resolve(code)));
      badWs.send(JSON.stringify({ type: 'chat.set_policy', windowId: 'win_1', policy: 'turbo' }));
      assert.equal(await badCloseCode, 4003);

      // 6b. Valid 1-RTT E2EE handshake + encrypted client.resume -> hello + hb -> hb.ack + cleartext injection -> 4003!
      const wsAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'GET',
        pathname: '/ws',
        host: hostHeader,
      });
      const ws = new WebSocket(`ws://${hostHeader}/ws`, {
        headers: { Authorization: wsAuth.authorization, 'X-ARL-Protocol': 'e2ee-v2' },
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });

      const hs = clientStartWsE2eeHandshake({
        deviceId: finPlain.deviceId,
        devicePrivKey: devEc.privateKey,
        upgradeNonce: wsAuth.nonce,
      });
      const rawQueue: string[] = [];
      const rawWaiters: Array<(s: string) => void> = [];
      ws.on('message', (d) => {
        const s = d.toString('utf8');
        const waiter = rawWaiters.shift();
        if (waiter) waiter(s);
        else rawQueue.push(s);
      });
      const nextRawMsg = () =>
        rawQueue.length > 0
          ? Promise.resolve(rawQueue.shift()!)
          : new Promise<string>((resolve) => rawWaiters.push(resolve));

      ws.send(JSON.stringify(hs.clientHello));
      const serverHelloRaw = await nextRawMsg();
      const e2eeChan = hs.complete(serverHelloRaw, finPlain.serverIdPub);

      // Encrypted client.resume -> receives encrypted hello (n=0) + chat.snapshot (n=1)!
      ws.send(e2eeChan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
      const helloPlain = JSON.parse(e2eeChan.decryptFrame(await nextRawMsg())) as ServerEnvelope;
      assert.equal(helloPlain.type, 'hello');
      const snapPlain = JSON.parse(e2eeChan.decryptFrame(await nextRawMsg())) as ServerEnvelope;
      assert.equal(snapPlain.type, 'chat.snapshot');

      // Encrypted hb -> receives encrypted hb.ack (n=2)!
      ws.send(e2eeChan.encryptFrame(JSON.stringify({ type: 'hb' })));
      const hbPlain = JSON.parse(e2eeChan.decryptFrame(await nextRawMsg())) as ServerEnvelope;
      assert.equal(hbPlain.type, 'hb.ack');

      // Active cleartext injection after E2EE established -> immediate close 4003!
      const injectClose = new Promise<number>((resolve) => ws.once('close', (code) => resolve(code)));
      ws.send(JSON.stringify({ type: 'chat.prompt', windowId: 'win_1', text: 'injected' }));
      assert.equal(await injectClose, 4003);

      // 7. Key rotation invalidates old keyId while keeping existing v2 device active
      const rotRes = await rawHttpRequest({
        port: admin.port,
        method: 'POST',
        path: '/admin/setup-key/rotate',
        headers: { Host: `127.0.0.1:${admin.port}`, 'X-Bridge-Admin': admin.secret },
        body: '{}',
      });
      assert.equal(rotRes.status, 200);
      const rotData = JSON.parse(rotRes.body) as { keyId: string };
      assert.notEqual(rotData.keyId, setupCard.keyId);
      assert.equal(server.getStorage().isDeviceActive(finPlain.deviceId), true);

      // 8. Dedicated /dl/ rate limiter locks bad-token probing (RT-AUTH-05)
      for (let i = 0; i < 5; i++) {
        const dlBad = await rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/dl/invalid-token-probe/app.apk',
          headers: { Host: hostHeader },
        });
        assert.equal(dlBad.status, 404);
      }
      const dlLocked = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/dl/invalid-token-probe/app.apk',
        headers: { Host: hostHeader },
      });
      assert.equal(dlLocked.status, 429);
    } finally {
      await server.stop();
    }
  });

  it('enforces v0.3.0 Zero-QR auth_v3: bare 404 bad appGate (RT-V3-06), 503 PASSWORD_NOT_CONFIGURED (QA-V3-05), ±300s clock skew without bridgeStartedAtMs (RT-V3-03), 1000ms wrong-pw delay & progressive 3/5/10 lock + ARL2 unlock (RT-V3-01), DEVICE_LIMIT LRU eviction (RT-V3-05), & ARL2 /api/app/update-info + /api/app/update-apk', async () => {
    const dataDir = makeTempDir('v3-data');
    const wsRoot = makeTempDir('v3-ws');
    const fakeApkPath = path.join(dataDir, 'fake-release-v030.apk');
    const fakeApkBytes = Buffer.from('PK\x03\x04ANTIGRAVITY-V030-SIGNED-TEST-APK-BYTES');
    fs.writeFileSync(fakeApkPath, fakeApkBytes);
    const expectedApkSha = crypto.createHash('sha256').update(fakeApkBytes).digest('hex');

    const fakeAcp = new FakeAcpManager();
    const testGistId = '0123456789abcdef0123456789abcdef';
    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'V3-ZeroQR-Laptop',
        dataDir,
        workspaceRoots: [{ id: 'w', label: 'W', path: wsRoot }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        enableGistDiscovery: false,
        maxPairedDevices: 2,
        allowLegacyBearerV1: false,
      },
      acpManager: fakeAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: false,
      testGistId,
      releaseApkPath: fakeApkPath,
    });

    const info = await server.start();
    const hostHeader = `127.0.0.1:${info.port}`;
    const kLoc = server.getIdentityStore().getLocatorKey();
    const kGate = deriveLoginGateKeyV3(kLoc, testGistId);
    const serverIdPub = server.getIdentityStore().getServerIdPubSpkiB64();
    const admin = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
      port: number;
      secret: string;
    };

    const doLoginInit = async (opts?: { ts?: number; badGate?: boolean; cPub?: string; clientNonce?: string }) => {
      const cEph = generateX25519Keypair();
      const cPub = opts?.cPub ?? cEph.pubB64Url;
      const clientNonce = opts?.clientNonce ?? crypto.randomBytes(16).toString('base64url');
      const ts = opts?.ts ?? Date.now();
      const appGate = opts?.badGate
        ? crypto.randomBytes(32).toString('base64url')
        : computeLoginAppGateV3(kGate, cPub, clientNonce, ts);
      const res = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/login/init',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({ v: 3, cPub, clientNonce, ts, appGate }),
      });
      return { res, cEph, cPub, clientNonce, ts };
    };

    const doFullLogin = async (
      password: string,
      deviceName: string,
      opts?: { replaceOldestIfFull?: boolean; ts?: number }
    ) => {
      const init = await doLoginInit({ ts: opts?.ts });
      if (init.res.status !== 200) return { stage: 'init' as const, res: init.res };
      const initData = JSON.parse(init.res.body) as {
        challengeId: string;
        sPub: string;
        serverNonce: string;
        kdfSalt: string;
        kdfIter: number;
        serverSig: string;
      };
      const transcript = buildLoginTranscriptV3({
        challengeId: initData.challengeId,
        cPub: init.cPub,
        sPub: initData.sPub,
        clientNonce: init.clientNonce,
        serverNonce: initData.serverNonce,
        kdfSalt: initData.kdfSalt,
        kdfIter: initData.kdfIter,
      });
      assert.equal(verifyLoginServerSigV3(serverIdPub, transcript, initData.serverSig), true);
      const dh = computeX25519SharedSecret(init.cEph.priv, Buffer.from(initData.sPub, 'base64url'));
      const kReqWrap = deriveLoginReqWrapKeyV3(dh, transcript);
      const pwdKey = derivePasswordKeyV3(password, initData.kdfSalt, initData.kdfIter);
      const pwdProof = computeLoginPwdProofV3(pwdKey, transcript, dh);
      const kRespWrap = deriveLoginRespWrapKeyV3(dh, pwdKey, transcript);

      const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPubB64 = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const encReq = encryptAes256GcmB64Url(
        kReqWrap,
        JSON.stringify({
          pwdProof,
          deviceName,
          devicePubKey: devPubB64,
          authScheme: 'ecdsa_p256_v2',
          replaceOldestIfFull: opts?.replaceOldestIfFull === true,
        }),
        `arl-login-req-v3|${initData.challengeId}`
      );
      const finRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/login/finish',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: initData.challengeId,
          iv: encReq.iv,
          ct: encReq.ct,
        }),
      });
      if (finRes.status !== 200) return { stage: 'finish' as const, res: finRes, challengeId: initData.challengeId };
      const wire = JSON.parse(finRes.body) as { iv: string; ct: string };
      const plain = JSON.parse(
        decryptAes256GcmB64Url(kRespWrap, wire.iv, wire.ct, `arl-login-resp-v3|${initData.challengeId}`)
      ) as {
        deviceId: string;
        serverName: string;
        serverIdPub: string;
        deviceDiscKey: string;
        lanUrl: string | null;
      };
      return { stage: 'ok' as const, res: finRes, plain, devEc };
    };

    try {
      // 1. RT-V3-06: Invalid appGate or malformed JSON returns bare 404 (zero JSON error fields!)
      const badGate = await doLoginInit({ badGate: true });
      assert.equal(badGate.res.status, 404);
      assert.equal(badGate.res.body, '');

      const badJson = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/login/init',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: '{not-valid-json',
      });
      assert.equal(badJson.status, 404);
      assert.equal(badJson.body, '');

      // 2. QA-V3-05: Before password is configured -> 503 PASSWORD_NOT_CONFIGURED
      const noPw = await doLoginInit();
      assert.equal(noPw.res.status, 503);
      assert.equal((JSON.parse(noPw.res.body) as { code: string }).code, 'PASSWORD_NOT_CONFIGURED');

      // 3. Configure password via authenticated loopback admin API (weak password rejected per RT-V3-02!)
      const weakSet = await rawHttpRequest({
        port: admin.port,
        method: 'POST',
        path: '/admin/auth/set-password',
        headers: {
          Host: `127.0.0.1:${admin.port}`,
          'Content-Type': 'application/json',
          'X-Bridge-Admin': admin.secret,
        },
        body: JSON.stringify({ password: '1234567890' }),
      });
      assert.equal(weakSet.status, 400);

      const goodPw = 'Космос-Звезда-2026!';
      const goodSet = await rawHttpRequest({
        port: admin.port,
        method: 'POST',
        path: '/admin/auth/set-password',
        headers: {
          Host: `127.0.0.1:${admin.port}`,
          'Content-Type': 'application/json',
          'X-Bridge-Admin': admin.secret,
        },
        body: JSON.stringify({ password: goodPw }),
      });
      assert.equal(goodSet.status, 200);
      assert.equal(server.getIdentityStore().getServerIdPubSpkiB64(), serverIdPub);

      // 4. RT-V3-03: Phone lagging 10s behind bridgeStartedAtMs STILL succeeds (NO bridgeStartedAtMs check on login/init!),
      //    while >300s clock skew returns 401 TIMESTAMP_SKEW + Date!
      const skewErr = await doLoginInit({ ts: Date.now() - 400_000 });
      assert.equal(skewErr.res.status, 401);
      assert.equal(skewErr.res.headers['x-arl-auth-error'], 'timestamp_skew');
      assert.ok(skewErr.res.headers.date);

      const lagLogin = await doFullLogin(goodPw, 'Phone-1-Oldest', {
        ts: server.getBridgeStartedAtMs() - 10_000,
      });
      assert.equal(lagLogin.stage, 'ok');
      if (lagLogin.stage !== 'ok') return;
      assert.equal(lagLogin.plain.serverName, 'V3-ZeroQR-Laptop');
      assert.equal(lagLogin.plain.serverIdPub, serverIdPub);

      // 5. Wrong password enforces mandatory >=900ms delay (RT-V3-01) and burns single-use challenge
      const t0 = Date.now();
      const wrong1 = await doFullLogin('Wrong-Passphrase-99!', 'Attacker');
      const elapsed = Date.now() - t0;
      assert.equal(wrong1.stage, 'finish');
      if (wrong1.stage === 'finish') {
        assert.equal(wrong1.res.status, 401);
        assert.equal((JSON.parse(wrong1.res.body) as { code: string }).code, 'INVALID_PASSWORD');
        assert.ok(elapsed >= 900, `Expected >=900ms wrong-password delay, got ${elapsed}ms`);

        // Reusing burned challengeId or malformed JSON on /login/finish -> bare 404 (RT-V3-P4-03!)
        const replayCh = await rawHttpRequest({
          port: info.port,
          method: 'POST',
          path: '/api/auth/login/finish',
          headers: { Host: hostHeader, 'Content-Type': 'application/json' },
          body: JSON.stringify({ challengeId: wrong1.challengeId, iv: 'AAAAAAAAAAAAAAAA', ct: 'AAAAAAAAAAAAAAAAAAAAAA' }),
        });
        assert.equal(replayCh.status, 404);
        assert.equal(replayCh.body, '');

        const badFinJson = await rawHttpRequest({
          port: info.port,
          method: 'POST',
          path: '/api/auth/login/finish',
          headers: { Host: hostHeader, 'Content-Type': 'application/json' },
          body: '{malformed',
        });
        assert.equal(badFinJson.status, 404);
        assert.equal(badFinJson.body, '');
      }

      // 5b. RT-V3-P4-02: Parallel 6-challenge wrong-password burst MUST NOT bypass 3-fail 30s cooldown!
      //     (Reset lock state to 0, pre-open 6 challenges, fire all 6 concurrently, assert failCount stops at EXACTLY 3!)
      server.getStorage().resetPasswordLoginLockState();
      const preOpened: Array<{ challengeId: string; iv: string; ct: string }> = [];
      for (let i = 0; i < 6; i++) {
        const init = await doLoginInit();
        assert.equal(init.res.status, 200);
        const initData = JSON.parse(init.res.body) as {
          challengeId: string;
          sPub: string;
          serverNonce: string;
          kdfSalt: string;
          kdfIter: number;
          serverSig: string;
        };
        const transcript = buildLoginTranscriptV3({
          challengeId: initData.challengeId,
          cPub: init.cPub,
          sPub: initData.sPub,
          clientNonce: init.clientNonce,
          serverNonce: initData.serverNonce,
          kdfSalt: initData.kdfSalt,
          kdfIter: initData.kdfIter,
        });
        const dh = computeX25519SharedSecret(init.cEph.priv, Buffer.from(initData.sPub, 'base64url'));
        const kReqWrap = deriveLoginReqWrapKeyV3(dh, transcript);
        const enc = encryptAes256GcmB64Url(
          kReqWrap,
          JSON.stringify({
            pwdProof: crypto.randomBytes(32).toString('base64url'),
            deviceName: `BurstAttacker-${i}`,
            devicePubKey: serverIdPub,
            authScheme: 'ecdsa_p256_v2',
          }),
          `arl-login-req-v3|${initData.challengeId}`
        );
        preOpened.push({ challengeId: initData.challengeId, iv: enc.iv, ct: enc.ct });
      }
      const burstResults = await Promise.all(
        preOpened.map((p) =>
          rawHttpRequest({
            port: info.port,
            method: 'POST',
            path: '/api/auth/login/finish',
            headers: { Host: hostHeader, 'Content-Type': 'application/json' },
            body: JSON.stringify(p),
          })
        )
      );
      const lockAfterBurst = server.getStorage().getPasswordLoginLockState();
      assert.equal(lockAfterBurst.failCount, 3, `RT-V3-P4-02 race bypassed! Expected failCount=3, got ${lockAfterBurst.failCount}`);
      assert.ok(lockAfterBurst.cooldownUntil > Date.now(), '30s cooldown must be active after 3rd parallel failure');
      assert.ok(burstResults.some((r) => r.status === 429), '3rd parallel failure must return 429 RATE_LIMITED');
      assert.equal(
        burstResults.filter((r) => r.status === 404 && r.body === '').length,
        3,
        'Remaining 3 pre-opened challenges must be immediately invalidated to bare 404'
      );

      // 6. Test progressive 3/5/10 persistent lockout & ARL2 unlock (RT-V3-01)
      // Simulate 9 prior failures in persistent SQLite, then 10th triggers 24h PASSWORD_LOGIN_LOCKED (403)!
      server.getStorage().setPasswordLoginLockState({ failCount: 9, cooldownUntil: 0, lockedUntil: 0 });
      const wrong10 = await doFullLogin('Wrong-Passphrase-10!', 'Attacker');
      assert.equal(wrong10.stage, 'finish');
      if (wrong10.stage === 'finish') {
        assert.equal(wrong10.res.status, 403);
        const lockBody = JSON.parse(wrong10.res.body) as { code: string; unlockAt: number };
        assert.equal(lockBody.code, 'PASSWORD_LOGIN_LOCKED');
        assert.ok(lockBody.unlockAt > Date.now() + 23 * 3600 * 1000);
      }
      // Subsequent init is immediately rejected with 403 PASSWORD_LOGIN_LOCKED
      const blockedInit = await doLoginInit();
      assert.equal(blockedInit.res.status, 403);
      assert.equal((JSON.parse(blockedInit.res.body) as { code: string }).code, 'PASSWORD_LOGIN_LOCKED');

      // Already-paired ARL2 device remains 100% immune AND can immediately unlock via POST /api/auth/unlock-password-login!
      const unlockBody = '{}';
      const unlockSha = crypto.createHash('sha256').update(unlockBody).digest('hex');
      const unlockAuth = signArl2Header(lagLogin.plain.deviceId, lagLogin.devEc.privateKey, {
        method: 'POST',
        pathname: '/api/auth/unlock-password-login',
        host: hostHeader,
        contentSha256: unlockSha,
      });
      const unlockRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/unlock-password-login',
        headers: {
          Host: hostHeader,
          'Content-Type': 'application/json',
          'X-Content-SHA256': unlockSha,
          Authorization: unlockAuth.authorization,
        },
        body: unlockBody,
      });
      assert.equal(unlockRes.status, 200);

      // 7. RT-V3-05: Fill maxPairedDevices=2, then 3rd device gets 403 DEVICE_LIMIT with oldestDeviceName,
      //    and retrying with replaceOldestIfFull=true evicts Phone-1-Oldest cleanly!
      const dev2 = await doFullLogin(goodPw, 'Phone-2-Second');
      assert.equal(dev2.stage, 'ok');
      const dev3Blocked = await doFullLogin(goodPw, 'Phone-3-New');
      assert.equal(dev3Blocked.stage, 'finish');
      if (dev3Blocked.stage === 'finish') {
        assert.equal(dev3Blocked.res.status, 403);
        const lim = JSON.parse(dev3Blocked.res.body) as { code: string; oldestDeviceName: string };
        assert.equal(lim.code, 'DEVICE_LIMIT');
        assert.equal(lim.oldestDeviceName, 'Phone-1-Oldest');
      }
      const dev3Replace = await doFullLogin(goodPw, 'Phone-3-New', { replaceOldestIfFull: true });
      assert.equal(dev3Replace.stage, 'ok');
      if (dev3Replace.stage !== 'ok') return;
      assert.equal(server.getStorage().isDeviceActive(lagLogin.plain.deviceId), false);
      assert.equal(server.getStorage().isDeviceActive(dev3Replace.plain.deviceId), true);

      // 8. ARL2-authenticated in-app self-update routes: GET /api/app/update-info & GET /api/app/update-apk
      const updInfoAuth = signArl2Header(dev3Replace.plain.deviceId, dev3Replace.devEc.privateKey, {
        method: 'GET',
        pathname: '/api/app/update-info',
        host: hostHeader,
      });
      const updInfoRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/app/update-info',
        headers: { Host: hostHeader, Authorization: updInfoAuth.authorization },
      });
      assert.equal(updInfoRes.status, 200);
      const updInfo = JSON.parse(updInfoRes.body) as {
        available: boolean;
        versionName: string;
        versionCode: number;
        sizeBytes: number;
        sha256: string;
        downloadPath: string;
      };
      assert.equal(updInfo.available, true);
      assert.ok(updInfo.versionName.length > 0);
      assert.ok(Number.isInteger(updInfo.versionCode) && updInfo.versionCode > 0);
      assert.equal(updInfo.sizeBytes, fakeApkBytes.length);
      assert.equal(updInfo.sha256, expectedApkSha);
      assert.equal(updInfo.downloadPath, '/api/app/update-apk');

      // Sibling release-meta.json takes priority and parses v0.6.0 / versionCode=10 cleanly
      fs.writeFileSync(
        path.join(path.dirname(fakeApkPath), 'release-meta.json'),
        JSON.stringify({ versionName: '0.6.0', versionCode: 10 }),
        'utf8'
      );
      const updInfoMetaAuth = signArl2Header(dev3Replace.plain.deviceId, dev3Replace.devEc.privateKey, {
        method: 'GET',
        pathname: '/api/app/update-info',
        host: hostHeader,
      });
      const updInfoMetaRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/app/update-info',
        headers: { Host: hostHeader, Authorization: updInfoMetaAuth.authorization },
      });
      assert.equal(updInfoMetaRes.status, 200);
      const updInfoMeta = JSON.parse(updInfoMetaRes.body) as {
        available: boolean;
        versionName: string;
        versionCode: number;
      };
      assert.equal(updInfoMeta.available, true);
      assert.equal(updInfoMeta.versionName, '0.6.0');
      assert.equal(updInfoMeta.versionCode, 10);

      const updApkAuth = signArl2Header(dev3Replace.plain.deviceId, dev3Replace.devEc.privateKey, {
        method: 'GET',
        pathname: '/api/app/update-apk',
        host: hostHeader,
      });
      const updApkRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/app/update-apk',
        headers: { Host: hostHeader, Authorization: updApkAuth.authorization },
      });
      assert.equal(updApkRes.status, 200);
      assert.equal(updApkRes.headers['x-apk-sha256'], expectedApkSha);
      assert.equal(
        updApkRes.headers['content-disposition'],
        'attachment; filename="antigravity-remote-lite-v0.6.0.apk"'
      );
      assert.equal(updApkRes.body, fakeApkBytes.toString('utf8'));

      // 9. set-password CLI forbids CLI password args & supports --clear + hot-reload via /admin/auth/reload
      await assert.rejects(
        () => runSetPasswordCli(['--password', 'leak']),
        /strictly forbidden/i
      );
      await runSetPasswordCli(['--data-dir', dataDir, '--skip-dpapi-for-test', '--clear']);
      assert.equal(server.getIdentityStore().hasAccessPassword(), false);
    } finally {
      await server.stop();
    }
  });

  it('v0.4.0 Dual-Listener LAN HTTPS TLS + Keyed UDP LAN Rendezvous (anti-amplification & signed pong) + Encrypted hello lanUrl + OkHttp JPEG upload', async () => {
    const dataDir = makeTempDir('v4-lan');
    const wsRoot = makeTempDir('v4-ws');
    const fakeAcp = new FakeAcpManager();
    const testGistId = '0123456789abcdef0123456789abcdef';

    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'V4-DualLan-Laptop',
        dataDir,
        workspaceRoots: [{ id: 'w', label: 'W', path: wsRoot }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        enableGistDiscovery: false,
        maxPairedDevices: 3,
        allowLegacyBearerV1: false,
        enableLanListener: true,
        lanPort: 0,
        enableLanRendezvous: true,
        lanRendezvousPort: 0,
      },
      acpManager: fakeAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: false,
      testGistId,
    });

    const info = await server.start();
    const loopbackHost = `127.0.0.1:${info.port}`;
    try {
      assert.equal(info.protocol, 'http');
      assert.ok(info.lanPort > 0, 'Secondary LAN HTTPS TLS listener must bind');
      assert.ok(info.lanSpkiSha256?.startsWith('sha256/'), 'LAN SPKI pin must be generated');
      assert.ok(info.lanRendezvousPort > 0, 'UDP LAN Rendezvous responder must bind');

      // Simulate active Cloudflare Quick Tunnel alongside secondary LAN TLS listener
      server.registerTunnelEndpoint('https://dual-lan-demo.trycloudflare.com', 'dual-lan-demo.trycloudflare.com', {
        skipSync: true,
      });

      // Configure password & enroll a v2/v3 device via loopback
      server.getIdentityStore().setAccessPassword('Solar-Orbit-94!', { kdfIter: 300_000 });
      const kLoc = server.getIdentityStore().getLocatorKey();
      const kGate = deriveLoginGateKeyV3(kLoc, testGistId);
      const serverIdPub = server.getIdentityStore().getServerIdPubSpkiB64();

      const cEph = generateX25519Keypair();
      const cNonce = crypto.randomBytes(16).toString('base64url');
      const ts = Date.now();
      const initRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/login/init',
        headers: { Host: loopbackHost, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          v: 3,
          cPub: cEph.pubB64Url,
          clientNonce: cNonce,
          ts,
          appGate: computeLoginAppGateV3(kGate, cEph.pubB64Url, cNonce, ts),
        }),
      });
      assert.equal(initRes.status, 200);
      const initData = JSON.parse(initRes.body) as {
        challengeId: string;
        sPub: string;
        serverNonce: string;
        kdfSalt: string;
        kdfIter: number;
        serverSig: string;
      };
      const transcript = buildLoginTranscriptV3({
        challengeId: initData.challengeId,
        cPub: cEph.pubB64Url,
        sPub: initData.sPub,
        clientNonce: cNonce,
        serverNonce: initData.serverNonce,
        kdfSalt: initData.kdfSalt,
        kdfIter: initData.kdfIter,
      });
      const dh = computeX25519SharedSecret(cEph.priv, Buffer.from(initData.sPub, 'base64url'));
      const kReqWrap = deriveLoginReqWrapKeyV3(dh, transcript);
      const pwdKey = derivePasswordKeyV3('Solar-Orbit-94!', initData.kdfSalt, initData.kdfIter);
      const pwdProof = computeLoginPwdProofV3(pwdKey, transcript, dh);
      const kRespWrap = deriveLoginRespWrapKeyV3(dh, pwdKey, transcript);

      const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPubB64 = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const encReq = encryptAes256GcmB64Url(
        kReqWrap,
        JSON.stringify({
          pwdProof,
          deviceName: 'Pixel-LAN',
          devicePubKey: devPubB64,
          authScheme: 'ecdsa_p256_v2',
        }),
        `arl-login-req-v3|${initData.challengeId}`
      );
      const finRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/login/finish',
        headers: { Host: loopbackHost, 'Content-Type': 'application/json' },
        body: JSON.stringify({ challengeId: initData.challengeId, iv: encReq.iv, ct: encReq.ct }),
      });
      assert.equal(finRes.status, 200);
      const finWire = JSON.parse(finRes.body) as { iv: string; ct: string };
      const finPlain = JSON.parse(
        decryptAes256GcmB64Url(kRespWrap, finWire.iv, finWire.ct, `arl-login-resp-v3|${initData.challengeId}`)
      ) as {
        deviceId: string;
        deviceDiscKey: string;
        lanUrl: string | null;
        lanSpkiSha256: string | null;
      };
      assert.equal(finPlain.lanSpkiSha256, info.lanSpkiSha256);

      // Helper to send a UDP packet and wait up to timeoutMs for a reply
      const sendUdpProbe = (payload: Buffer, timeoutMs = 150): Promise<Buffer | null> =>
        new Promise((resolve) => {
          const sock = dgram.createSocket('udp4');
          const timer = setTimeout(() => {
            try {
              sock.close();
            } catch {}
            resolve(null);
          }, timeoutMs);
          sock.once('message', (msg) => {
            clearTimeout(timer);
            try {
              sock.close();
            } catch {}
            resolve(msg);
          });
          sock.send(payload, info.lanRendezvousPort, '127.0.0.1');
        });

      // 1. Unauthenticated short packet & forged MAC packet -> SILENT DROP (0 bytes, zero amplification!)
      assert.equal(await sendUdpProbe(Buffer.from('{"v":1,"op":"probe"}', 'utf8')), null);
      const wrongKeyProbe = buildLanProbePacketV1({
        deviceId: finPlain.deviceId,
        deviceDiscKey: crypto.randomBytes(32),
      });
      assert.equal(await sendUdpProbe(wrongKeyProbe.packet), null);

      // 2. Valid authenticated probe -> signed ECDSA P-256 pong with respBytes <= reqBytes!
      const discKeyBuf = Buffer.from(finPlain.deviceDiscKey, 'base64url');
      const goodProbe = buildLanProbePacketV1({
        deviceId: finPlain.deviceId,
        deviceDiscKey: discKeyBuf,
      });
      const replyBuf = await sendUdpProbe(goodProbe.packet, 500);
      assert.ok(replyBuf, 'Expected signed UDP LAN Rendezvous pong');
      assert.ok(
        replyBuf.length <= goodProbe.packet.length,
        `Anti-amplification violated: resp=${replyBuf.length} > req=${goodProbe.packet.length}`
      );
      const pong = JSON.parse(replyBuf.toString('utf8')) as LanPongPayloadV1;
      assert.equal(pong.v, 1);
      assert.equal(pong.op, 'pong');
      assert.equal(pong.n, goodProbe.nonce);
      assert.equal(pong.ip, '127.0.0.1');
      assert.equal(pong.port, info.lanPort);
      assert.equal(pong.spki, info.lanSpkiSha256);
      assert.equal(
        verifyLanPongV1(
          serverIdPub,
          {
            deviceId: finPlain.deviceId,
            nonce: pong.n,
            ip: pong.ip,
            port: pong.port,
            spki: pong.spki,
            ts: pong.ts,
          },
          pong.sig
        ),
        true
      );

      // 3. Replaying exact same probe nonce -> SILENT DROP!
      assert.equal(await sendUdpProbe(goodProbe.packet), null);

      // 4. Direct HTTPS REST (GET /api/health + POST /api/attachments OkHttp JPEG) over secondary LAN TLS port!
      const lanHost = `127.0.0.1:${info.lanPort}`;
      const httpsRequest = (opts: {
        method: string;
        path: string;
        headers: Record<string, string>;
        body?: Buffer;
      }) =>
        new Promise<{ status: number; body: string }>((resolve, reject) => {
          const req = https.request(
            {
              host: '127.0.0.1',
              port: info.lanPort,
              method: opts.method,
              path: opts.path,
              headers: opts.headers,
              rejectUnauthorized: false,
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c: Buffer) => chunks.push(c));
              res.on('end', () =>
                resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
              );
            }
          );
          req.on('error', reject);
          if (opts.body) req.write(opts.body);
          req.end();
        });

      const lanHealthAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'GET',
        pathname: '/api/health',
        host: lanHost,
      });
      const lanHealthRes = await httpsRequest({
        method: 'GET',
        path: '/api/health',
        headers: { Host: lanHost, Authorization: lanHealthAuth.authorization },
      });
      assert.equal(lanHealthRes.status, 200);
      assert.equal((JSON.parse(lanHealthRes.body) as { version: string }).version, '1.0.10');

      // OkHttp MultipartBody.FORM JPEG upload over secondary LAN HTTPS TLS with ARL2 + X-Content-SHA256
      const sampleJpeg = Buffer.from([
        0xff, 0xd8, 0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x20, 0x00, 0x30, 0x01, 0x01, 0x11, 0x00, 0xff,
        0xda, 0x00, 0x02, 0xff, 0xd9,
      ]);
      const okBoundary = 'okhttp-boundary-v040-test';
      const okMultipart = Buffer.concat([
        Buffer.from(
          `--${okBoundary}\r\n` +
            `Content-Disposition: form-data; name="file"; filename="photo.jpg"\r\n` +
            `Content-Type: image/jpeg\r\n` +
            `Content-Length: ${sampleJpeg.length}\r\n\r\n`,
          'utf8'
        ),
        sampleJpeg,
        Buffer.from(`\r\n--${okBoundary}--\r\n`, 'utf8'),
      ]);
      const upSha = crypto.createHash('sha256').update(okMultipart).digest('hex');
      const upAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'POST',
        pathname: '/api/attachments',
        host: lanHost,
        contentSha256: upSha,
      });
      const upRes = await httpsRequest({
        method: 'POST',
        path: '/api/attachments',
        headers: {
          Host: lanHost,
          'Content-Type': `multipart/form-data; boundary=${okBoundary}`,
          'Content-Length': String(okMultipart.length),
          'X-Content-SHA256': upSha,
          Authorization: upAuth.authorization,
        },
        body: okMultipart,
      });
      assert.equal(upRes.status, 200, `Expected 200 on LAN JPEG upload, got ${upRes.status}: ${upRes.body}`);
      assert.equal((JSON.parse(upRes.body) as { mimeType: string }).mimeType, 'image/jpeg');

      // 5. Encrypted WSS over secondary LAN HTTPS TLS carries lanSpkiSha256 & lanUrl inside `hello`!
      const wsAuth = signArl2Header(finPlain.deviceId, devEc.privateKey, {
        method: 'GET',
        pathname: '/ws',
        host: lanHost,
      });
      const ws = new WebSocket(`wss://${lanHost}/ws`, {
        headers: { Authorization: wsAuth.authorization, 'X-ARL-Protocol': 'e2ee-v2' },
        rejectUnauthorized: false,
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      const hs = clientStartWsE2eeHandshake({
        deviceId: finPlain.deviceId,
        devicePrivKey: devEc.privateKey,
        upgradeNonce: wsAuth.nonce,
      });
      const wsMsgs: string[] = [];
      const wsWaiters: Array<(s: string) => void> = [];
      ws.on('message', (d) => {
        const s = d.toString('utf8');
        const w = wsWaiters.shift();
        if (w) w(s);
        else wsMsgs.push(s);
      });
      const nextMsg = () =>
        wsMsgs.length > 0 ? Promise.resolve(wsMsgs.shift()!) : new Promise<string>((r) => wsWaiters.push(r));
      ws.send(JSON.stringify(hs.clientHello));
      const e2eeChan = hs.complete(await nextMsg(), serverIdPub);
      ws.send(e2eeChan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
      const helloEnv = JSON.parse(e2eeChan.decryptFrame(await nextMsg())) as ServerEnvelope<{
        lanUrl: string | null;
        lanSpkiSha256: string | null;
      }>;
      assert.equal(helloEnv.type, 'hello');
      assert.equal(helloEnv.payload.lanSpkiSha256, info.lanSpkiSha256);
      ws.close();

      // 6. Revoking device immediately cuts off UDP LAN Rendezvous replies (0 bytes)!
      server.getStorage().revokeDevice(finPlain.deviceId);
      const revokedProbe = buildLanProbePacketV1({
        deviceId: finPlain.deviceId,
        deviceDiscKey: discKeyBuf,
      });
      assert.equal(await sendUdpProbe(revokedProbe.packet), null);
    } finally {
      await server.stop();
    }
  });

  it('v0.5.0 GET /api/attachments/:id (200, 401 unauth, 400 invalid, 404 missing, cross-device ARL2, restart disk fallback, 403 revoked) & POST /api/windows workspaceFree', async () => {
    const dataDir = makeTempDir('v050-att-data');
    const wsDir = makeTempDir('v050-att-ws');
    const acp = new FakeAcpManager();

    const makeConfig = (): BridgeConfig => ({
      host: '127.0.0.1',
      port: 0,
      serverName: 'V050-Att-Test',
      dataDir,
      workspaceRoots: [{ id: 'ws1', label: 'WS', path: wsDir }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 15 * 60 * 1000,
      maxActiveWorkers: 4,
      workerIdleEvictMs: 15 * 60 * 1000,
      enableTls: false,
      keepAwakeWhileActive: false,
      syncDesktopWindows: false,
      enableGistDiscovery: false,
      enableLanListener: false,
      enableLanRendezvous: false,
      maxPairedDevices: 3,
    });

    const httpRaw = (opts: {
      port: number;
      method: string;
      path: string;
      headers?: Record<string, string>;
      body?: Buffer;
    }) =>
      new Promise<{ status: number; headers: http.IncomingHttpHeaders; rawBody: Buffer }>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port: opts.port,
            method: opts.method,
            path: opts.path,
            headers: opts.headers,
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () =>
              resolve({
                status: res.statusCode ?? 0,
                headers: res.headers,
                rawBody: Buffer.concat(chunks),
              })
            );
          }
        );
        req.on('error', reject);
        if (opts.body) req.write(opts.body);
        req.end();
      });

    // Helper to register an active ARL2 ECDSA P-256 device directly in storage
    const registerV2Device = (srv: BridgeServer, deviceId: string, deviceName: string) => {
      const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const pubB64 = ec.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      srv.getStorage().saveDevice({
        deviceId,
        deviceName,
        tokenHash: `v2:${crypto.createHash('sha256').update(pubB64).digest('hex')}`,
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: pubB64,
        discKeyDpapi: null,
        createdAt: Date.now(),
        revokedAt: null,
      });
      return { deviceId, privKey: ec.privateKey };
    };

    const server1 = new BridgeServer({
      config: makeConfig(),
      acpManager: acp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    let uploadedAttId = '';
    const samplePng = makeSolidPng(32, 24, 40, 120, 220);
    let devA!: { deviceId: string; privKey: crypto.KeyObject };
    let devB!: { deviceId: string; privKey: crypto.KeyObject };

    try {
      const info1 = await server1.start();
      const host1 = `127.0.0.1:${info1.port}`;
      devA = registerV2Device(server1, 'dev_v050_phone_a', 'Phone A');
      devB = registerV2Device(server1, 'dev_v050_phone_b', 'Phone B');

      // 1. POST /api/windows with empty {} passes workspaceFree: true and cwdDisplay: 'Общий диалог'
      const emptyWinBody = Buffer.from('{}', 'utf8');
      const emptyWinSha = crypto.createHash('sha256').update(emptyWinBody).digest('hex');
      const winAuth = signArl2Header(devA.deviceId, devA.privKey, {
        method: 'POST',
        pathname: '/api/windows',
        host: host1,
        contentSha256: emptyWinSha,
      });
      const winRes = await httpRaw({
        port: info1.port,
        method: 'POST',
        path: '/api/windows',
        headers: {
          Host: host1,
          'Content-Type': 'application/json',
          'Content-Length': String(emptyWinBody.length),
          'X-Content-SHA256': emptyWinSha,
          Authorization: winAuth.authorization,
        },
        body: emptyWinBody,
      });
      assert.equal(winRes.status, 200);
      assert.equal(acp.lastCreateWindowArgs?.options?.workspaceFree, true);
      assert.equal(acp.lastCreateWindowArgs?.customCwdDisplay, 'Общий диалог');
      assert.equal(acp.lastCreateWindowArgs?.title, 'Новый чат');

      // 2. Device A uploads a valid PNG via POST /api/attachments
      const boundary = 'v050-png-boundary';
      const multipart = Buffer.concat([
        Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="shot.png"\r\nContent-Type: image/png\r\n\r\n`,
          'utf8'
        ),
        samplePng,
        Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8'),
      ]);
      const upSha = crypto.createHash('sha256').update(multipart).digest('hex');
      const upAuth = signArl2Header(devA.deviceId, devA.privKey, {
        method: 'POST',
        pathname: '/api/attachments',
        host: host1,
        contentSha256: upSha,
      });
      const upRes = await httpRaw({
        port: info1.port,
        method: 'POST',
        path: '/api/attachments',
        headers: {
          Host: host1,
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(multipart.length),
          'X-Content-SHA256': upSha,
          Authorization: upAuth.authorization,
        },
        body: multipart,
      });
      assert.equal(upRes.status, 200);
      const upJson = JSON.parse(upRes.rawBody.toString('utf8')) as {
        attachmentId: string;
        mimeType: string;
        sizeBytes: number;
      };
      uploadedAttId = upJson.attachmentId;
      assert.match(uploadedAttId, /^[0-9a-f]{32}$/);
      assert.equal(upJson.mimeType, 'image/png');

      // 3. Unauthenticated GET /api/attachments/:id -> 401
      const unauthRes = await httpRaw({
        port: info1.port,
        method: 'GET',
        path: `/api/attachments/${uploadedAttId}`,
        headers: { Host: host1 },
      });
      assert.equal(unauthRes.status, 401);

      // 4. Same-device ARL2 GET -> 200 with exact PNG bytes & hardened headers
      const getPath = `/api/attachments/${uploadedAttId}`;
      const getAuthA = signArl2Header(devA.deviceId, devA.privKey, {
        method: 'GET',
        pathname: getPath,
        host: host1,
      });
      const getResA = await httpRaw({
        port: info1.port,
        method: 'GET',
        path: getPath,
        headers: { Host: host1, Authorization: getAuthA.authorization },
      });
      assert.equal(getResA.status, 200);
      assert.equal(getResA.headers['content-type'], 'image/png');
      assert.equal(getResA.headers['cache-control'], 'private, max-age=86400');
      assert.equal(getResA.headers['x-content-type-options'], 'nosniff');
      assert.equal(getResA.headers['content-security-policy'], "default-src 'none'; sandbox");
      assert.deepEqual(getResA.rawBody, samplePng);

      // 5. Cross-device ARL2 GET (Device B reading Device A's chat photo) -> 200!
      const getAuthB = signArl2Header(devB.deviceId, devB.privKey, {
        method: 'GET',
        pathname: getPath,
        host: host1,
      });
      const getResB = await httpRaw({
        port: info1.port,
        method: 'GET',
        path: getPath,
        headers: { Host: host1, Authorization: getAuthB.authorization },
      });
      assert.equal(getResB.status, 200);
      assert.deepEqual(getResB.rawBody, samplePng);

      // 6. Invalid IDs (malformed, traversal, uppercase) -> 400 INVALID_ATTACHMENT_ID
      for (const badId of ['not-hex', '..%2Fbridge.db', 'ABCDEF01234567890123456789012345', 'short']) {
        const badPath = `/api/attachments/${badId}`;
        const badAuth = signArl2Header(devA.deviceId, devA.privKey, {
          method: 'GET',
          pathname: badPath,
          host: host1,
        });
        const badRes = await httpRaw({
          port: info1.port,
          method: 'GET',
          path: badPath,
          headers: { Host: host1, Authorization: badAuth.authorization },
        });
        assert.equal(badRes.status, 400, `Expected 400 for bad attachmentId=${badId}`);
        assert.equal((JSON.parse(badRes.rawBody.toString('utf8')) as { code: string }).code, 'INVALID_ATTACHMENT_ID');
      }

      // 7. Missing valid 32-hex ID -> 404 ATTACHMENT_NOT_FOUND
      const missingPath = '/api/attachments/00000000000000000000000000000000';
      const missingAuth = signArl2Header(devA.deviceId, devA.privKey, {
        method: 'GET',
        pathname: missingPath,
        host: host1,
      });
      const missingRes = await httpRaw({
        port: info1.port,
        method: 'GET',
        path: missingPath,
        headers: { Host: host1, Authorization: missingAuth.authorization },
      });
      assert.equal(missingRes.status, 404);
      assert.equal((JSON.parse(missingRes.rawBody.toString('utf8')) as { code: string }).code, 'ATTACHMENT_NOT_FOUND');
    } finally {
      await server1.stop();
    }

    // 8. Bridge restart: fresh BridgeServer with empty in-memory AttachmentStore MUST serve photo via magic-byte disk fallback!
    const server2 = new BridgeServer({
      config: makeConfig(),
      acpManager: new FakeAcpManager(),
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });
    try {
      const info2 = await server2.start();
      const host2 = `127.0.0.1:${info2.port}`;
      const getPath = `/api/attachments/${uploadedAttId}`;
      const authAfterRestart = signArl2Header(devB.deviceId, devB.privKey, {
        method: 'GET',
        pathname: getPath,
        host: host2,
      });
      const resAfterRestart = await httpRaw({
        port: info2.port,
        method: 'GET',
        path: getPath,
        headers: { Host: host2, Authorization: authAfterRestart.authorization },
      });
      assert.equal(resAfterRestart.status, 200);
      assert.equal(resAfterRestart.headers['content-type'], 'image/png');
      assert.deepEqual(resAfterRestart.rawBody, samplePng);

      // 9. Revoking Device B immediately blocks GET /api/attachments/:id -> 403!
      server2.getStorage().revokeDevice(devB.deviceId);
      const revokedAuth = signArl2Header(devB.deviceId, devB.privKey, {
        method: 'GET',
        pathname: getPath,
        host: host2,
      });
      const revokedRes = await httpRaw({
        port: info2.port,
        method: 'GET',
        path: getPath,
        headers: { Host: host2, Authorization: revokedAuth.authorization },
      });
      assert.equal(revokedRes.status, 403);
    } finally {
      await server2.stop();
    }
  });

  it('RT-V4-01: enforces 5,000 ms cooldown on refreshLanAllowedHosts() triggered by rejected Host headers while recovering after DHCP change', async () => {
    const dataDir = makeTempDir('v050-rtv401-data');
    const wsDir = makeTempDir('v050-rtv401-ws');
    let fakeNow = 100_000;
    let currentLanIps = ['192.168.50.10'];
    let detectLanCalls = 0;

    const config: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'V050-RT-V4-01',
      dataDir,
      workspaceRoots: [{ id: 'ws1', label: 'WS', path: wsDir }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 15 * 60 * 1000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 15 * 60 * 1000,
      enableTls: false,
      keepAwakeWhileActive: false,
      syncDesktopWindows: false,
      enableGistDiscovery: false,
      enableLanListener: true,
      lanPort: 0,
      enableLanRendezvous: false,
    };

    const server = new BridgeServer({
      config,
      acpManager: new FakeAcpManager(),
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
      detectLanIpv4s: () => {
        detectLanCalls += 1;
        return [...currentLanIps];
      },
      nowMs: () => fakeNow,
    });

    const rawHttpGet = (port: number, hostHeader: string, reqPath = '/api/health') =>
      new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = http.request(
          {
            host: '127.0.0.1',
            port,
            method: 'GET',
            path: reqPath,
            headers: { Host: hostHeader },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () =>
              resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
            );
          }
        );
        req.on('error', reject);
        req.end();
      });

    try {
      const info = await server.start();
      assert.ok(info.lanPort > 0, 'Expected secondary LAN listener to bind');
      assert.equal(REJECTED_HOST_LAN_REFRESH_COOLDOWN_MS, 5_000);

      // Reset counter after initial startup refreshes
      detectLanCalls = 0;

      // 1. Flood 10 rejected Host requests across 900ms (< 5,000 ms cooldown) -> ONLY 1 refresh allowed!
      for (let i = 0; i < 10; i++) {
        const res = await rawHttpGet(info.port, `attacker-${i}.invalid`);
        assert.equal(res.status, 421);
        fakeNow += 100;
      }
      assert.equal(detectLanCalls, 1, 'Rejected Host flood within 5s MUST trigger at most 1 LAN NIC refresh');

      // 2. At +4,999 ms from first trigger, cooldown is STILL active -> still 1 call
      fakeNow = 100_000 + REJECTED_HOST_LAN_REFRESH_COOLDOWN_MS - 1;
      const stillCooledRes = await rawHttpGet(info.port, 'attacker-edge.invalid');
      assert.equal(stillCooledRes.status, 421);
      assert.equal(detectLanCalls, 1);

      // 3. Simulate DHCP IP rotation & advance fake clock to +5,000 ms -> cooldown expires and new LAN IP is accepted!
      currentLanIps = ['192.168.50.22'];
      fakeNow = 100_000 + REJECTED_HOST_LAN_REFRESH_COOLDOWN_MS;
      const newLanHost = `192.168.50.22:${info.lanPort}`;
      const afterCooldownRes = await rawHttpGet(info.port, newLanHost);
      assert.equal(detectLanCalls, 2, 'After 5,000 ms cooldown, refreshLanAllowedHosts MUST run again');
      // Host is now allowed -> proceeds past Host check to auth gate (401, NOT 421!)
      assert.equal(afterCooldownRes.status, 401);
      assert.equal(server.getAllowedHosts().has(newLanHost), true);
    } finally {
      await server.stop();
    }
  });

  it('v0.5.1 Integration: /api/workspaces & hello expose slashCommands, WS chat.prompt forwards 8 attachments, and LAN IP change fires onLanIpChangedHook', async () => {
    const dataDir = makeTempDir('v051-int-data');
    const wsRoot = makeTempDir('v051-int-ws');
    const fakeAcp = new FakeAcpManager();
    let currentLanIps = ['192.168.77.10'];
    let lanChangeHookCount = 0;

    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'V051-Integration',
        dataDir,
        workspaceRoots: [{ id: 'w1', label: 'W1', path: wsRoot }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 4,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        allowLegacyBearerV1: true,
        enableLanListener: true,
        lanPort: 0,
        enableLanRendezvous: false,
      },
      acpManager: fakeAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
      detectLanIpv4s: () => [...currentLanIps],
    });
    server.setOnLanIpChangedHook(() => {
      lanChangeHookCount += 1;
    });

    const info = await server.start();
    const hostHdr = `127.0.0.1:${info.port}`;
    try {
      // Pair legacy loopback test client
      const pair = server.openPairingWindow({ autoConfirmLoopbackOnly: true });
      const pairRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/pair',
        headers: { Host: hostHdr, 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairCode: pair.pairCode, deviceName: 'V051TestPhone' }),
      });
      assert.equal(pairRes.status, 200);
      const { token } = JSON.parse(pairRes.body) as { token: string };
      const authHeaders = { Host: hostHdr, Authorization: `Bearer ${token}` };

      // 1. GET /api/workspaces returns capabilities.slashCommands
      const wsResp = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/workspaces',
        headers: authHeaders,
      });
      assert.equal(wsResp.status, 200);
      const wsBody = JSON.parse(wsResp.body) as {
        capabilities?: BridgeCapabilitiesDto;
      };
      assert.ok(Array.isArray(wsBody.capabilities?.slashCommands));
      assert.ok(wsBody.capabilities!.slashCommands!.some((c) => c.command === '/swarm'));

      // 2. Create window and connect WS -> hello carries capabilities.slashCommands & chat.prompt forwards 8 attachmentIds (10 sliced to 8)
      const win = await fakeAcp.createWindow(wsRoot, 'MultiPhotoWin');
      const ws = new WebSocket(`ws://${hostHdr}/ws`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const collector = collectWsFrames(ws);
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      ws.send(JSON.stringify({ type: 'client.resume', lastSeq: 0 }));
      const hello = (await collector.waitFor((f) => f.type === 'hello')) as ServerEnvelope<{
        capabilities: BridgeCapabilitiesDto;
      }>;
      assert.ok(hello.payload.capabilities.slashCommands?.some((c) => c.command === '/plan'));

      const tenAtts = Array.from({ length: 10 }, (_, i) => `${String(i).padStart(32, 'a')}`);
      ws.send(
        JSON.stringify({
          type: 'chat.prompt',
          windowId: win.windowId,
          text: 'Check 8 photos',
          attachmentIds: tenAtts,
        })
      );
      await collector.waitFor((f) => f.type === 'chat.turn_end');
      assert.equal(fakeAcp.lastPromptAttachmentIds.length, 8);
      assert.deepEqual(fakeAcp.lastPromptAttachmentIds, tenAtts.slice(0, 8));
      ws.close();

      // 3. LAN IP change triggers setOnLanIpChangedHook cleanly
      currentLanIps = ['192.168.77.22'];
      const probeRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: `192.168.77.22:${info.lanPort}` },
      });
      assert.equal(probeRes.status, 401);
      assert.equal(lanChangeHookCount, 1);
    } finally {
      await server.stop();
    }
  });

  it('RT-P1-07: authenticated X-ARL-Tunnel-Probe /api/health returns 204 without tripping UnauthenticatedRateLimiter while unauth requests still lock at 10', async () => {
    const dataDir = makeTempDir('rt-p1-07-data');
    const wsRoot = makeTempDir('rt-p1-07-ws');
    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'RT-P1-07-Probe',
        dataDir,
        workspaceRoots: [{ id: 'w1', label: 'W1', path: wsRoot }],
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
      acpManager: new FakeAcpManager(),
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    const info = await server.start();
    const hostHdr = `127.0.0.1:${info.port}`;
    try {
      const probeToken = server.getTunnelProbeToken();
      assert.ok(probeToken.length >= 32);

      // 15 consecutive health probes through simulated Cloudflare proxy -> ALL 204, ZERO 429!
      for (let i = 0; i < 15; i++) {
        const res = await rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/health',
          headers: {
            Host: hostHdr,
            'CF-Connecting-IP': '198.51.100.50',
            [TUNNEL_PROBE_HEADER]: probeToken,
          },
        });
        assert.equal(res.status, 204, `Expected 204 on tunnel probe #${i + 1}`);
      }

      // Wrong probe token STILL hits auth failure (401) and locks out after 10 failures -> 429!
      for (let i = 0; i < 10; i++) {
        const bad = await rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/health',
          headers: {
            Host: hostHdr,
            'CF-Connecting-IP': '198.51.100.51',
            [TUNNEL_PROBE_HEADER]: 'forged-wrong-token',
          },
        });
        assert.equal(bad.status, 401);
      }
      const locked = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: {
          Host: hostHdr,
          'CF-Connecting-IP': '198.51.100.51',
        },
      });
      assert.equal(locked.status, 429);

      // Valid tunnel probe token STILL succeeds with 204 even while unauth attackers are locked!
      const probeAfterLock = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: {
          Host: hostHdr,
          'CF-Connecting-IP': '198.51.100.51',
          [TUNNEL_PROBE_HEADER]: probeToken,
        },
      });
      assert.equal(probeAfterLock.status, 204);
    } finally {
      await server.stop();
    }
  });

  it('RT-P1-01 Integration: /admin/devices/revoke immediately purges queued mid-turn follow-ups in real AcpManager and closes WS with 4001', async () => {
    const dataDir = makeTempDir('rt-p1-01-srv-data');
    const wsRoot = makeTempDir('rt-p1-01-srv-ws');
    const config: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'RT-P1-01-AdminRevoke',
      dataDir,
      workspaceRoots: [{ id: 'w1', label: 'W1', path: wsRoot }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      allowLegacyBearerV1: true,
      syncDesktopWindows: false,
    };

    const promptTexts: string[] = [];
    const promptResolvers: Array<(res: { stopReason: string }) => void> = [];
    const acpStorage = new BridgeStorage(dataDir, { skipAcl: true });
    const acpRedactor = new Redactor();
    const realAcp = new AcpManager(
      config,
      acpStorage,
      acpRedactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(acpRedactor, null),
      {
        disableDesktopLs: true,
        createWorkerProcess: () => {
          const fakeWorker = {
            onNotification: null,
            onRequest: null,
            onExit: null,
            async ensureInitialized() {},
            isAlive: () => true,
            notify() {},
            async stop() {},
            async request<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
              if (method === 'session/new') return { sessionId: 'sess-srv-revoke', configOptions: [] } as T;
              if (method === 'session/prompt') {
                const blocks = (params.prompt as Array<{ type?: string; text?: string }>) ?? [];
                promptTexts.push(blocks.find((b) => b.type === 'text')?.text ?? '');
                return new Promise<T>((resolve) => {
                  promptResolvers.push(resolve as unknown as (res: { stopReason: string }) => void);
                });
              }
              return {} as T;
            },
          };
          return fakeWorker as never;
        },
      }
    );

    const server = new BridgeServer({
      config,
      acpManager: realAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: false,
    });

    const info = await server.start();
    const hostHdr = `127.0.0.1:${info.port}`;
    try {
      const pair = server.openPairingWindow({ autoConfirmLoopbackOnly: true });
      const pairRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/pair',
        headers: { Host: hostHdr, 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairCode: pair.pairCode, deviceName: 'RevokeQueuePhone' }),
      });
      assert.equal(pairRes.status, 200);
      const { deviceId, token } = JSON.parse(pairRes.body) as { deviceId: string; token: string };

      const win = await realAcp.createWindow(wsRoot, 'Admin Revoke Queue');
      const ws = new WebSocket(`ws://${hostHdr}/ws`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const collector = collectWsFrames(ws);
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      ws.send(JSON.stringify({ type: 'client.resume', lastSeq: 0 }));
      await collector.waitFor((f) => f.type === 'hello');

      // Send Turn 1 (stays active) and enqueue Follow-up from Device A
      ws.send(JSON.stringify({ type: 'chat.prompt', windowId: win.windowId, text: 'Turn 1 running' }));
      await new Promise<void>((resolve, reject) => {
        const start = Date.now();
        const iv = setInterval(() => {
          if (promptTexts.length === 1) {
            clearInterval(iv);
            resolve();
          } else if (Date.now() - start > 3000) {
            clearInterval(iv);
            reject(new Error('Timeout waiting for Turn 1'));
          }
        }, 15);
      });

      ws.send(JSON.stringify({ type: 'chat.prompt', windowId: win.windowId, text: 'Queued attack prompt' }));
      await collector.waitFor(
        (f) => f.type === 'window.updated' && (f.payload as { window?: WindowSummaryDto }).window?.queuedCount === 1
      );

      // Revoke Device A via real /admin/devices/revoke endpoint!
      const closeCodePromise = new Promise<number>((resolve) => {
        ws.once('close', (code) => resolve(code));
      });
      const admin = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
        port: number;
        secret: string;
      };
      const revResp = await fetch(`http://127.0.0.1:${admin.port}/admin/devices/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Bridge-Admin': admin.secret },
        body: JSON.stringify({ deviceId }),
      });
      assert.equal(revResp.status, 200);
      assert.equal(await closeCodePromise, 4001);
      assert.equal(realAcp.getWindow(win.windowId)?.queuedCount, 0);

      // Complete Turn 1 -> queued prompt from revoked device MUST NEVER execute!
      promptResolvers[0]({ stopReason: 'end_turn' });
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(promptTexts.length, 1);
    } finally {
      await server.stop();
      acpStorage.close();
    }
  });

  it('Feature 6 Integration: GET /api/artifacts/:id enforces ARL2 auth, security headers, HTML/MD redaction, PNG base64, hardlink swap 404, and device revocation 403', async () => {
    const dataDir = makeTempDir('feat6-srv-data');
    const brainRoot = makeTempDir('feat6-srv-brain');
    const wsRoot = makeTempDir('feat6-srv-ws');
    const outsideDir = makeTempDir('feat6-srv-outside');

    const convScratch = path.join(brainRoot, '22222222-3333-4444-8555-666666666666', 'scratch');
    fs.mkdirSync(convScratch, { recursive: true });
    const htmlFile = path.join(convScratch, 'preview.html');
    fs.writeFileSync(
      htmlFile,
      '<!doctype html><html><head><title>Live Preview</title></head><body>IP 203.0.113.88:44321</body></html>',
      'utf8'
    );
    const mdFile = path.join(wsRoot, 'notes.md');
    fs.writeFileSync(mdFile, '# Project Notes\nSecret token sk-abcdef1234567890abcdef123456\n', 'utf8');
    const pngFile = path.join(wsRoot, 'diagram.png');
    const samplePng = makeSolidPng(14, 14);
    fs.writeFileSync(pngFile, samplePng);
    const outsideSecret = path.join(outsideDir, 'outside.md');
    fs.writeFileSync(outsideSecret, '# Outside Secret', 'utf8');
    const swappableMd = path.join(wsRoot, 'swap.md');
    fs.writeFileSync(swappableMd, '# Initially safe', 'utf8');

    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'Feature6-Server',
        dataDir,
        brainRoots: [brainRoot],
        workspaceRoots: [{ id: 'w1', label: 'W1', path: wsRoot }],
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
      },
      acpManager: new FakeAcpManager(),
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    const info = await server.start();
    const hostHdr = `127.0.0.1:${info.port}`;
    try {
      // Seed an active ARL2 ECDSA P-256 device
      const { privateKey: devPriv, publicKey: devPub } = crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
      });
      const devPubB64 = devPub.export({ type: 'spki', format: 'der' }).toString('base64');
      const devId = 'dev_feat6_arl2';
      server.getStorage().saveDevice({
        deviceId: devId,
        deviceName: 'Pixel-Feat6',
        tokenHash: crypto.createHash('sha256').update(`v2:${devId}:${devPubB64}`).digest('hex'),
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: devPubB64,
        discKeyDpapi: null,
        createdAt: Date.now(),
        revokedAt: null,
      });

      const store = server.getArtifactPreviewStore();
      const htmlReg = store.registerFilePath(htmlFile)!;
      const mdReg = store.registerFilePath(mdFile)!;
      const pngReg = store.registerFilePath(pngFile)!;
      const swapReg = store.registerFilePath(swappableMd)!;
      assert.ok(htmlReg && mdReg && pngReg && swapReg);

      const signedGet = (reqPath: string) => {
        const auth = signArl2Header(devId, devPriv, {
          method: 'GET',
          pathname: reqPath,
          host: hostHdr,
        });
        return rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: reqPath,
          headers: { Host: hostHdr, Authorization: auth.authorization },
        });
      };

      // 1. Unauthenticated -> 401; bad Origin -> 403; bad Host -> 421
      const unauth = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: `/api/artifacts/${htmlReg.artifactId}`,
        headers: { Host: hostHdr },
      });
      assert.equal(unauth.status, 401);

      const badOrigin = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: `/api/artifacts/${htmlReg.artifactId}`,
        headers: { Host: hostHdr, Origin: 'https://evil.example' },
      });
      assert.equal(badOrigin.status, 403);

      const badHost = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: `/api/artifacts/${htmlReg.artifactId}`,
        headers: { Host: 'rebind.evil.test' },
      });
      assert.equal(badHost.status, 421);

      // 2. Invalid ID -> 400; unknown valid 32-hex ID -> 404
      const badIdRes = await signedGet('/api/artifacts/not-a-valid-hex-id');
      assert.equal(badIdRes.status, 400);
      assert.equal((JSON.parse(badIdRes.body) as { code: string }).code, 'INVALID_ARTIFACT_ID');

      const missingRes = await signedGet(`/api/artifacts/${'f'.repeat(32)}`);
      assert.equal(missingRes.status, 404);
      assert.equal((JSON.parse(missingRes.body) as { code: string }).code, 'ARTIFACT_NOT_FOUND');

      // 3. Valid HTML artifact -> 200 + strict headers + redacted content + no realPath
      const htmlRes = await signedGet(`/api/artifacts/${htmlReg.artifactId}`);
      assert.equal(htmlRes.status, 200);
      assert.equal(htmlRes.headers['cache-control'], 'private, no-store');
      assert.equal(htmlRes.headers['x-content-type-options'], 'nosniff');
      assert.equal(htmlRes.headers['content-security-policy'], "default-src 'none'; sandbox");
      const htmlDto = JSON.parse(htmlRes.body) as Record<string, unknown>;
      assert.equal(htmlDto.kind, 'html');
      assert.equal(htmlDto.title, 'Live Preview');
      assert.equal(htmlDto.fileName, 'preview.html');
      assert.equal('realPath' in htmlDto, false);
      assert.ok(String(htmlDto.textContent).includes('<redacted-ip>:<redacted-port>'));
      assert.equal(String(htmlDto.textContent).includes('203.0.113.88'), false);
      assert.equal(String(htmlDto.textContent).includes('44321'), false);

      // 4. Valid Markdown artifact -> 200 + scrubbed token
      const mdRes = await signedGet(`/api/artifacts/${mdReg.artifactId}`);
      assert.equal(mdRes.status, 200);
      const mdDto = JSON.parse(mdRes.body) as { kind: string; title: string; textContent: string };
      assert.equal(mdDto.kind, 'markdown');
      assert.equal(mdDto.title, 'Project Notes');
      assert.equal(mdDto.textContent.includes('sk-abcdef'), false);

      // 5. Valid PNG artifact -> 200 + exact base64 bytes
      const pngRes = await signedGet(`/api/artifacts/${pngReg.artifactId}`);
      assert.equal(pngRes.status, 200);
      const pngDto = JSON.parse(pngRes.body) as {
        kind: string;
        mimeType: string;
        textContent: string | null;
        base64Data: string;
      };
      assert.equal(pngDto.kind, 'image');
      assert.equal(pngDto.mimeType, 'image/png');
      assert.equal(pngDto.textContent, null);
      assert.ok(Buffer.from(pngDto.base64Data, 'base64').equals(samplePng));

      // 6. Post-registration NTFS hardlink swap -> uniform 404 (RT-P1-06)
      fs.unlinkSync(swappableMd);
      fs.linkSync(outsideSecret, swappableMd);
      const swappedRes = await signedGet(`/api/artifacts/${swapReg.artifactId}`);
      assert.equal(swappedRes.status, 404);
      assert.equal((JSON.parse(swappedRes.body) as { code: string }).code, 'ARTIFACT_NOT_FOUND');

      // 7. Device revocation immediately returns 403!
      server.getStorage().revokeDevice(devId);
      const revokedRes = await signedGet(`/api/artifacts/${htmlReg.artifactId}`);
      assert.equal(revokedRes.status, 403);
    } finally {
      await server.stop();
    }
  });

  it('v1.0.0 Per-Session Swarm Wire Isolation (hello.swarmsByWindow + swarm.state + zero UUID leak) & Admin Locator URI', async () => {
    const dataDir = makeTempDir('v100-swarm-data');
    const wsRoot = makeTempDir('v100-swarm-ws');
    const brainRoot = makeTempDir('v100-swarm-brain');

    const convBound = '1111aaaa-2222-4333-8444-555555555501';
    const convPlain = '2222bbbb-2222-4333-8444-555555555502';
    const convOrphan = '3333cccc-2222-4333-8444-555555555503';
    const testGistId = 'f0e1d2c3b4a5968778695a4b3c2d1e0f';

    const writeSwarmDir = (convId: string, title: string, wakeMode: string, seq: number, text: string) => {
      const dir = path.join(brainRoot, convId, '.system_generated', 'swarm');
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'swarm.json'), JSON.stringify({ id: convId }), 'utf8');
      fs.writeFileSync(
        path.join(dir, 'members.json'),
        JSON.stringify({
          title,
          members: {
            coordinator: { conversation_id: convId, role: 'coordinator', wake_mode: 'mentions', applied_model: 'gemini-4-neon' },
            worker1: {
              conversation_id: `9999aaaa-2222-4333-8444-${convId.slice(-12)}`,
              role: 'worker',
              wake_mode: wakeMode,
              applied_model: 'gemini-4-neon',
            },
          },
        }),
        'utf8'
      );
      fs.writeFileSync(
        path.join(dir, 'board.jsonl'),
        JSON.stringify({ seq, agent: 'worker1', kind: 'post', time: '2026-11-27 14:00:00', text }) + '\n',
        'utf8'
      );
    };

    writeSwarmDir(convBound, 'Bound Swarm One', 'working', 1, '@coordinator Working on feature');
    writeSwarmDir(convOrphan, 'Orphan Closed Swarm', 'working', 1, '@coordinator Orphan work');

    // Pre-seed two active windows in BridgeStorage (Bound + Plain) — convOrphan is NOT an active window!
    const preStorage = new BridgeStorage(dataDir, { skipAcl: true });
    const now = Date.now();
    preStorage.upsertWindow({
      windowId: 'win_bound_001',
      acpSessionId: convBound,
      title: 'Swarm Session',
      cwd: wsRoot,
      cwdDisplay: 'Общий диалог',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: now,
      updatedAt: now,
      closed: false,
    });
    preStorage.upsertWindow({
      windowId: 'win_plain_002',
      acpSessionId: convPlain,
      title: 'Plain Session',
      cwd: wsRoot,
      cwdDisplay: 'Общий диалог',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: now,
      updatedAt: now,
      closed: false,
    });
    preStorage.close();

    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'V100SwarmBridge',
      dataDir,
      workspaceRoots: [{ id: 'ws', label: 'WS', path: wsRoot }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 4,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      syncDesktopWindows: false,
      brainRoots: [brainRoot],
      desktopBrainRoot: brainRoot,
      enableGistDiscovery: false,
      enableLanListener: false,
      enableLanRendezvous: false,
    };

    const server = new BridgeServer({
      config: cfg,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: false,
      testGistId,
    });

    try {
      const info = await server.start();
      const hostHdr = `127.0.0.1:${info.port}`;

      // Register orphan swarm on watcher to prove server NEVER binds it to win_bound_001 or win_plain_002
      server.getSwarmWatcher().registerOwnedSession(convOrphan);
      server.getSwarmWatcher().scanNow();

      // 1. Verify /admin/setup-card/data exposes hasPassword, lanReady, tunnelReady, and valid arl-loc:// URI
      const admin = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
        port: number;
        secret: string;
      };
      const setupRes = await rawHttpRequest({
        port: admin.port,
        method: 'GET',
        path: '/admin/setup-card/data',
        headers: { Host: `127.0.0.1:${admin.port}`, 'X-Bridge-Admin': admin.secret },
      });
      assert.equal(setupRes.status, 200);
      const setupPayload = JSON.parse(setupRes.body) as {
        hasPassword: boolean;
        lanReady: boolean;
        tunnelReady: boolean;
        locatorUri: string | null;
      };
      assert.equal(setupPayload.hasPassword, false);
      assert.equal(setupPayload.lanReady, true);
      assert.equal(setupPayload.tunnelReady, false);
      assert.ok(setupPayload.locatorUri?.startsWith('arl-loc://'));
      const decodedLoc = parseLocatorUriV3(setupPayload.locatorUri!);
      assert.equal(decodedLoc.v, 3);
      assert.equal(decodedLoc.gistId, testGistId);
      assert.equal(decodedLoc.serverIdPub, server.getIdentityStore().getServerIdPubSpkiB64());
      // Strictly zero private/password/token fields inside locator payload
      const rawLocJson = Buffer.from(setupPayload.locatorUri!.slice('arl-loc://'.length), 'base64url').toString('utf8');
      assert.deepEqual(Object.keys(JSON.parse(rawLocJson)).sort(), ['gistId', 'gistOwner', 'kLoc', 'serverIdPub', 'v']);

      // 2. Register v2 device and establish E2EE WebSocket session to inspect wire `hello` & live `swarm.state`
      const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const pubB64 = ec.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const devId = 'dev_v100_swarm';
      server.getStorage().saveDevice({
        deviceId: devId,
        deviceName: 'SwarmPhone',
        tokenHash: `v2:${crypto.createHash('sha256').update(pubB64).digest('hex')}`,
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: pubB64,
        discKeyDpapi: null,
        createdAt: Date.now(),
        revokedAt: null,
      });

      const wsAuth = signArl2Header(devId, ec.privateKey, {
        method: 'GET',
        pathname: '/ws',
        host: hostHdr,
      });
      const ws = new WebSocket(`ws://${hostHdr}/ws`, {
        headers: { Host: hostHdr, Authorization: wsAuth.authorization },
      });

      const received: ServerEnvelope[] = [];
      let e2eeChan: ReturnType<ReturnType<typeof clientStartWsE2eeHandshake>['complete']> | null = null;
      const clientHs = clientStartWsE2eeHandshake({
        deviceId: devId,
        devicePrivKey: ec.privateKey,
        upgradeNonce: wsAuth.nonce,
      });

      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('Timed out waiting for E2EE hello')), 8_000);
        ws.once('error', (err) => {
          clearTimeout(timer);
          reject(err);
        });
        ws.on('open', () => {
          ws.send(JSON.stringify(clientHs.clientHello));
        });
        ws.on('message', (data) => {
          const text = data.toString('utf8');
          if (!e2eeChan) {
            e2eeChan = clientHs.complete(text, server.getIdentityStore().getServerIdPubSpkiB64());
            ws.send(e2eeChan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
            return;
          }
          const env = JSON.parse(e2eeChan.decryptFrame(text)) as ServerEnvelope;
          received.push(env);
          if (env.type === 'hello') {
            clearTimeout(timer);
            resolve();
          }
        });
      });

      try {
        const helloEnv = received.find((e) => e.type === 'hello')!;
        const helloPayload = helloEnv.payload as HelloPayloadDto;

        // swarmsByWindow contains ONLY win_bound_001 (NOT win_plain_002, NOT convOrphan!)
        assert.ok(helloPayload.swarmsByWindow);
        assert.deepEqual(Object.keys(helloPayload.swarmsByWindow), ['win_bound_001']);
        assert.equal(helloPayload.swarmsByWindow['win_bound_001'].windowId, 'win_bound_001');
        assert.equal(helloPayload.swarmsByWindow['win_bound_001'].swarm.title, 'Bound Swarm One');
        assert.deepEqual(helloPayload.swarmsByWindow['win_bound_001'].boardDelta, []);
        assert.ok(Buffer.byteLength(JSON.stringify(helloEnv), 'utf8') < 220 * 1024);

        const wBound = helloPayload.windows.find((w) => w.windowId === 'win_bound_001')!;
        const wPlain = helloPayload.windows.find((w) => w.windowId === 'win_plain_002')!;
        assert.equal(wBound.hasSwarm, true);
        assert.equal(wBound.swarmWorkingCount, 1);
        assert.equal(wBound.swarmTotalCount, 2);
        assert.equal(wPlain.hasSwarm, false);
        assert.equal(wPlain.swarmWorkingCount, 0);
        assert.equal(wPlain.swarmTotalCount, 0);

        // Live swarm updates: bound swarm carries windowId=win_bound_001 + triggers window.updated;
        // RT-V1-04: orphan/unbound swarm MUST NOT broadcast over WebSocket when watchAllowlist is empty!
        writeSwarmDir(convBound, 'Bound Swarm One', 'mentions', 2, '@coordinator [done] Completed.');
        fs.appendFileSync(
          path.join(brainRoot, convOrphan, '.system_generated', 'swarm', 'board.jsonl'),
          JSON.stringify({ seq: 2, agent: 'worker1', kind: 'post', time: '2026-11-27 14:01:00', text: '@coordinator Still orphaned.' }) + '\n',
          'utf8'
        );
        server.getSwarmWatcher().scanNow();

        await new Promise<void>((resolve) => setTimeout(resolve, 200));

        const boundEvt = received.find(
          (e) => e.type === 'swarm.state' && (e.payload as SwarmStateWireDto).windowId === 'win_bound_001'
        );
        assert.ok(boundEvt, 'Expected bound swarm.state with windowId=win_bound_001');
        assert.equal(boundEvt.sessionId, 'win_bound_001');

        const winUpdatedEvt = received.find(
          (e) =>
            e.type === 'window.updated' &&
            (e.payload as { window: WindowSummaryDto }).window.windowId === 'win_bound_001'
        );
        assert.ok(winUpdatedEvt, 'Expected window.updated immediately when swarm workingCount changed');
        assert.equal((winUpdatedEvt.payload as { window: WindowSummaryDto }).window.swarmWorkingCount, 0);

        const orphanEvt = received.find(
          (e) =>
            e.type === 'swarm.state' &&
            (e.payload as SwarmStateWireDto).swarm.title === 'Orphan Closed Swarm'
        );
        assert.equal(orphanEvt, undefined, 'RT-V1-04: Unbound/closed swarm MUST NOT broadcast when watchAllowlist is empty');

        // RT-V1-04: Closing win_bound_001 unregisters its owned session and stops streaming future swarm updates!
        ws.send(e2eeChan!.encryptFrame(JSON.stringify({ type: 'window.close', windowId: 'win_bound_001' })));
        await new Promise<void>((resolve) => setTimeout(resolve, 150));
        const swarmCountAfterClose = received.filter((e) => e.type === 'swarm.state').length;
        fs.appendFileSync(
          path.join(brainRoot, convBound, '.system_generated', 'swarm', 'board.jsonl'),
          JSON.stringify({ seq: 3, agent: 'worker1', kind: 'post', time: '2026-11-27 14:02:00', text: '@coordinator Post after close.' }) + '\n',
          'utf8'
        );
        server.getSwarmWatcher().scanNow();
        await new Promise<void>((resolve) => setTimeout(resolve, 150));
        assert.equal(
          received.filter((e) => e.type === 'swarm.state').length,
          swarmCountAfterClose,
          'RT-V1-04: Closed window MUST NOT emit further swarm.state frames'
        );
        assert.equal(server.getSwarmWatcher().getSwarmStateForConvId(convBound), null);

        // RT-01: Prove ZERO raw <convId> UUID leakage across ALL wire envelopes!
        const allWireJson = JSON.stringify(received);
        for (const rawUuid of [convBound, convPlain, convOrphan]) {
          assert.equal(allWireJson.toLowerCase().includes(rawUuid.toLowerCase()), false, `Raw UUID leaked over WS: ${rawUuid}`);
        }
      } finally {
        ws.close();
      }
    } finally {
      await server.stop();
    }
  });

  it('v1.0.6 window.select triggers lazy activateWindow + chat.snapshot and hello trims large window lists under byte cap', async () => {
    const tmpRoot = makeTempDir('v106-winselect');
    const dataDir = path.join(tmpRoot, 'data');
    const wsDir = path.join(tmpRoot, 'workspace');
    fs.mkdirSync(wsDir, { recursive: true });

    const fakeAcp = new FakeAcpManager();
    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'WinSelectPC',
        dataDir,
        workspaceRoots: [{ id: 'ws1', label: 'WS1', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 4,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        syncDesktopWindows: false,
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
      },
      acpManager: fakeAcp,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    try {
      const info = await server.start();
      server.registerTunnelEndpoint('https://demo-v106-select.trycloudflare.com', 'demo-v106-select.trycloudflare.com', {
        skipSync: true,
      });

      // Seed 45 idle windows (beyond eager 40-window snapshot cap) with persisted messages
      const createdIds: string[] = [];
      for (let i = 0; i < 45; i++) {
        const w = await fakeAcp.createWindow(wsDir, `History Chat #${i + 1}`);
        createdIds.push(w.windowId);
      }
      server.getStorage().runInTransaction(() => {
        for (let i = 0; i < createdIds.length; i++) {
          const wId = createdIds[i];
          const ts = Date.now() - (45 - i) * 1000;
          server.getStorage().upsertWindow({
            windowId: wId,
            acpSessionId: `sess_${i}`,
            title: `History Chat #${i + 1}`,
            cwd: wsDir,
            cwdDisplay: 'workspace',
            policy: 'default',
            model: 'gemini-4-neon',
            availableModels: [],
            thoughtLevel: 'high',
            availableThoughtLevels: [],
            unreadCount: 0,
            createdAt: ts,
            updatedAt: ts,
            closed: false,
          });
          server.getStorage().saveMessage(wId, {
            messageId: `msg_${i}`,
            role: 'agent',
            text: `Stored history for chat ${i + 1}`,
            isStreaming: false,
            createdAt: ts,
            updatedAt: ts,
          });
        }
      });
      const deepWindowId = createdIds[44];

      // Register v2 device
      const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const pubB64 = ec.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const devId = 'dev_v106_winselect';
      server.getStorage().saveDevice({
        deviceId: devId,
        deviceName: 'SelectPhone',
        tokenHash: `v2:${crypto.createHash('sha256').update(pubB64).digest('hex')}`,
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: pubB64,
        discKeyDpapi: null,
        createdAt: Date.now(),
        revokedAt: null,
      });

      const hostHdr = `127.0.0.1:${info.port}`;
      const wsAuth = signArl2Header(devId, ec.privateKey, {
        method: 'GET',
        pathname: '/ws',
        host: hostHdr,
      });
      const ws = new WebSocket(`ws://127.0.0.1:${info.port}/ws`, {
        headers: {
          Host: hostHdr,
          Authorization: wsAuth.authorization,
          'X-ARL-Protocol': 'e2ee-v2',
        },
      });
      const clientHs = clientStartWsE2eeHandshake({
        deviceId: devId,
        devicePrivKey: ec.privateKey,
        upgradeNonce: wsAuth.nonce,
      });

      const received: ServerEnvelope[] = [];
      let e2eeChan: ReturnType<typeof clientHs.complete> | null = null;
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('WS hello timeout')), 8000);
        ws.on('error', (err) => {
          clearTimeout(timer);
          reject(err);
        });
        ws.on('open', () => {
          ws.send(JSON.stringify(clientHs.clientHello));
        });
        ws.on('message', (data) => {
          const text = data.toString('utf8');
          if (!e2eeChan) {
            e2eeChan = clientHs.complete(text, server.getIdentityStore().getServerIdPubSpkiB64());
            ws.send(e2eeChan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
            return;
          }
          const env = JSON.parse(e2eeChan.decryptFrame(text)) as ServerEnvelope;
          received.push(env);
          if (env.type === 'hello') {
            clearTimeout(timer);
            resolve();
          }
        });
      });

      try {
        await new Promise((r) => setTimeout(r, 150));

        const helloEnv = received.find((e) => e.type === 'hello')!;
        const helloPayload = helloEnv.payload as HelloPayloadDto;
        assert.equal(helloPayload.remoteUrl, 'https://demo-v106-select.trycloudflare.com');
        assert.ok(Buffer.byteLength(JSON.stringify(helloEnv), 'utf8') <= 240 * 1024);

        // Eager initial burst sends at most 40 idle snapshots and auto-activates window #0
        const eagerSnapshots = received.filter((e) => e.type === 'chat.snapshot');
        assert.equal(eagerSnapshots.length, 40, 'Expected bounded eager snapshot burst of 40 idle windows');
        assert.ok(fakeAcp.activatedWindowIds.includes(createdIds[0]));
        assert.equal(
          eagerSnapshots.some((e) => (e.payload as { windowId: string }).windowId === deepWindowId),
          false,
          'Window #45 should be deferred until window.select'
        );

        // Sending `window.select` for window #45 activates it and streams its chat.snapshot on demand!
        ws.send(e2eeChan!.encryptFrame(JSON.stringify({ type: 'window.select', windowId: deepWindowId })));
        const deadline = Date.now() + 3000;
        while (
          !received.some(
            (e) => e.type === 'chat.snapshot' && (e.payload as { windowId: string }).windowId === deepWindowId
          ) &&
          Date.now() < deadline
        ) {
          await new Promise((r) => setTimeout(r, 25));
        }

        assert.ok(
          fakeAcp.activatedWindowIds.includes(deepWindowId),
          'window.select must call acpManager.activateWindow(windowId)'
        );
        const deepSnap = received.find(
          (e) => e.type === 'chat.snapshot' && (e.payload as { windowId: string }).windowId === deepWindowId
        );
        assert.ok(deepSnap, 'window.select must return chat.snapshot for the selected historical window');
        const snapMessages = (deepSnap!.payload as { messages: ChatMessageDto[] }).messages;
        assert.equal(snapMessages.length, 1);
        assert.equal(snapMessages[0].text, 'Stored history for chat 45');

        // RT-V106-05: A single oversized (>220 KiB) persisted message must be truncated to stay <= 220 KiB
        const hugeWin = await fakeAcp.createWindow(wsDir, 'Oversized Single Message Chat');
        const hugeTs = Date.now() - 500;
        const hugeText = 'X'.repeat(250 * 1024);
        const hugeThoughtSteps = Array.from({ length: 12 }, (_, idx) => `Step ${idx}: ` + 'T'.repeat(2048));
        server.getStorage().upsertWindow({
          windowId: hugeWin.windowId,
          acpSessionId: 'sess_huge_rt_v106_05',
          title: 'Oversized Single Message Chat',
          cwd: wsDir,
          cwdDisplay: 'workspace',
          policy: 'default',
          model: 'gemini-4-neon',
          availableModels: [],
          thoughtLevel: 'high',
          availableThoughtLevels: [],
          unreadCount: 0,
          createdAt: hugeTs,
          updatedAt: hugeTs,
          closed: false,
        });
        server.getStorage().saveMessage(hugeWin.windowId, {
          messageId: 'msg_huge_single',
          role: 'agent',
          text: hugeText,
          thoughtSummary: 'Massive reasoning step',
          thoughtSteps: hugeThoughtSteps,
          isStreaming: false,
          createdAt: hugeTs,
          updatedAt: hugeTs,
        });

        ws.send(e2eeChan!.encryptFrame(JSON.stringify({ type: 'window.select', windowId: hugeWin.windowId })));
        const hugeDeadline = Date.now() + 3000;
        while (
          !received.some(
            (e) => e.type === 'chat.snapshot' && (e.payload as { windowId: string }).windowId === hugeWin.windowId
          ) &&
          Date.now() < hugeDeadline
        ) {
          await new Promise((r) => setTimeout(r, 25));
        }

        const hugeSnap = received.find(
          (e) => e.type === 'chat.snapshot' && (e.payload as { windowId: string }).windowId === hugeWin.windowId
        );
        assert.ok(hugeSnap, 'Expected chat.snapshot for single oversized message window');
        const hugeSnapBytes = Buffer.byteLength(JSON.stringify(hugeSnap), 'utf8');
        assert.ok(
          hugeSnapBytes <= 220 * 1024,
          `Single oversized chat.snapshot must stay <= 220 KiB, got ${hugeSnapBytes} bytes`
        );
        const hugeSnapMsgs = (hugeSnap!.payload as { messages: ChatMessageDto[] }).messages;
        assert.equal(hugeSnapMsgs.length, 1);
        assert.ok(hugeSnapMsgs[0].text.endsWith('…[truncated]'));
        // Persisted SQLite message must remain untouched
        assert.equal(server.getStorage().getRecentMessages(hugeWin.windowId, 1)[0].text.length, hugeText.length);
      } finally {
        ws.close();
      }
    } finally {
      await server.stop();
    }
  });

  it('v1.0.7 E2E: silent ?poll=1 hygiene, ?refresh=1 force check, post-auth QR LRU eviction (WS 4001 + 403 revoked), 15s finish retry idempotency, and POST /admin/devices/revoke {all:true}', async () => {
    const tmp = makeTempDir('v107-e2e-');
    const dataDir = path.join(tmp, 'data');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(wsDir, { recursive: true });

    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'V107-Test-PC',
        dataDir,
        workspaceRoots: [{ id: 'ws', label: 'Workspace', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 300_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 60_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        allowLegacyBearerV1: false,
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
        maxPairedDevices: 2,
      },
      acpManager: new FakeAcpManager(),
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
    });

    const hookCalls: Array<{ force?: boolean }> = [];
    server.setEnsureTunnelHealthyHook(async (opts) => {
      hookCalls.push({ force: opts?.force });
    });

    const countAudit = (eventType: string): number => {
      const db = new DatabaseSync(server.getStorage().dbPath, { readOnly: true });
      try {
        const row = db
          .prepare('SELECT COUNT(*) AS cnt FROM audit_log WHERE event_type = ?')
          .get(eventType) as { cnt?: number };
        return Number(row?.cnt ?? 0);
      } finally {
        db.close();
      }
    };

    try {
      const info = await server.start();
      const hostHeader = `127.0.0.1:${info.port}`;
      const adminJson = JSON.parse(fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')) as {
        port: number;
        secret: string;
      };
      const adminHeaders = {
        Host: `127.0.0.1:${adminJson.port}`,
        'X-Bridge-Admin': adminJson.secret,
      };

      // 1. Initial open -> opens 15m window (1 audit row) and schedules 1 non-forced hook call
      const openRes = await rawHttpRequest({
        port: adminJson.port,
        method: 'GET',
        path: '/admin/setup-card/data',
        headers: adminHeaders,
      });
      assert.equal(openRes.status, 200);
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(hookCalls.length, 1);
      assert.equal(hookCalls[0].force, undefined);
      assert.equal(countAudit('enroll.window_opened'), 1);

      // 2. Repeated ?poll=1 calls: 0 hook calls, 0 new audit rows, silent keep-alive when TTL < 10m!
      server.getEnrollmentManager().openEnrollmentWindow(5 * 60 * 1000, Date.now(), { silent: true });
      const beforeKeepAlive = server.getEnrollmentManager().getEnrollmentWindowExpiresAt();
      for (let i = 0; i < 4; i++) {
        const pollRes = await rawHttpRequest({
          port: adminJson.port,
          method: 'GET',
          path: '/admin/setup-card/data?poll=1',
          headers: adminHeaders,
        });
        assert.equal(pollRes.status, 200);
      }
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(hookCalls.length, 1, '?poll=1 MUST NOT invoke ensureTunnelHealthyHook');
      assert.equal(countAudit('enroll.window_opened'), 1, '?poll=1 MUST NOT spam enroll.window_opened');
      const afterKeepAlive = server.getEnrollmentManager().getEnrollmentWindowExpiresAt();
      assert.ok(
        afterKeepAlive > beforeKeepAlive + 8 * 60 * 1000,
        'Expected ?poll=1 keepAliveEnrollmentWindow to silently extend remaining <10m TTL to ~15m'
      );

      // Helper for full 2-RTT v2 QR enrollment over real HTTP
      const mk = server.getIdentityStore().getMasterKey();
      const keyId = deriveMasterKeyId(mk);
      const kAuth = deriveEnrollAuthKey(mk, keyId);
      const enrollDevice = async (name: string) => {
        const cEph = generateX25519Keypair();
        const clientNonce = crypto.randomBytes(16).toString('base64url');
        const ts = Date.now();
        const initTag = computeEnrollInitTag(kAuth, keyId, cEph.pubB64Url, clientNonce, ts);
        const initRes = await rawHttpRequest({
          port: info.port,
          method: 'POST',
          path: '/api/auth/enroll/init',
          headers: { Host: hostHeader, 'Content-Type': 'application/json' },
          body: JSON.stringify({ v: 2, keyId, cPub: cEph.pubB64Url, clientNonce, ts, initTag }),
        });
        assert.equal(initRes.status, 200, `enroll/init failed for ${name}: ${initRes.status} ${initRes.body}`);
        const initData = JSON.parse(initRes.body) as {
          challengeId: string;
          sPub: string;
          serverNonce: string;
          serverProof: string;
        };
        const dh = computeX25519SharedSecret(cEph.priv, Buffer.from(initData.sPub, 'base64url'));
        const transcript = buildEnrollTranscript({
          keyId,
          cPub: cEph.pubB64Url,
          sPub: initData.sPub,
          clientNonce,
          serverNonce: initData.serverNonce,
        });
        const sess = deriveEnrollSessionKeys(dh, mk, transcript);
        assert.equal(initData.serverProof, computeEnrollServerProof(sess.kS2C, transcript));
        const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        const devPubB64 = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
        const enc = encryptAes256GcmB64Url(
          sess.kWrap,
          JSON.stringify({ deviceName: name, devicePubKey: devPubB64, authScheme: 'ecdsa_p256_v2' }),
          `arl-enroll-req-v2|${initData.challengeId}`
        );
        const clientProof = computeEnrollClientProof(sess.kC2S, transcript, enc.iv, enc.ct);
        const finishPayload = JSON.stringify({
          challengeId: initData.challengeId,
          iv: enc.iv,
          ct: enc.ct,
          clientProof,
        });
        const finRes = await rawHttpRequest({
          port: info.port,
          method: 'POST',
          path: '/api/auth/enroll/finish',
          headers: { Host: hostHeader, 'Content-Type': 'application/json' },
          body: finishPayload,
        });
        assert.equal(finRes.status, 200, `enroll/finish failed for ${name}: ${finRes.status} ${finRes.body}`);
        const finWire = JSON.parse(finRes.body) as { iv: string; ct: string };
        const finPlain = JSON.parse(
          decryptAes256GcmB64Url(sess.kWrap, finWire.iv, finWire.ct, `arl-enroll-resp-v2|${initData.challengeId}`)
        ) as { deviceId: string };
        return {
          deviceId: finPlain.deviceId,
          devEc,
          finishPayload,
          finWire,
          challengeId: initData.challengeId,
        };
      };

      // 3. Enroll Phone 1 -> autoLockAfterPair locks window -> ?poll=1 MUST NOT re-open locked window!
      const phone1 = await enrollDevice('Phone-1');
      assert.equal(server.getEnrollmentManager().getEnrollmentWindowExpiresAt(), 0);
      assert.equal(server.getEnrollmentManager().isEnrollmentOpen(), false);
      const lockedPoll = await rawHttpRequest({
        port: adminJson.port,
        method: 'GET',
        path: '/admin/setup-card/data?poll=1',
        headers: adminHeaders,
      });
      assert.equal(lockedPoll.status, 200);
      assert.equal((JSON.parse(lockedPoll.body) as { enrollmentOpen: boolean }).enrollmentOpen, false);
      assert.equal(server.getEnrollmentManager().isEnrollmentOpen(), false);

      // 4. ?refresh=1 ([R]) invokes ensureTunnelHealthyHook({ force: true }) and re-opens window
      const refreshRes = await rawHttpRequest({
        port: adminJson.port,
        method: 'GET',
        path: '/admin/setup-card/data?refresh=1',
        headers: adminHeaders,
      });
      assert.equal(refreshRes.status, 200);
      assert.equal(hookCalls.length, 2);
      assert.equal(hookCalls[1].force, true);
      assert.equal(server.getEnrollmentManager().isEnrollmentOpen(), true);
      assert.equal(countAudit('enroll.window_opened'), 2);

      // Enroll Phone 2 -> now at maxPairedDevices (2 / 2)
      await new Promise((r) => setTimeout(r, 15));
      const phone2 = await enrollDevice('Phone-2');
      assert.equal(server.getStorage().countActiveV2Devices(), 2);

      // Connect Phone 1 over live WebSocket so we can verify instant close code 4001 upon LRU eviction
      const p1WsAuth = signArl2Header(phone1.deviceId, phone1.devEc.privateKey, {
        method: 'GET',
        pathname: '/ws',
        host: hostHeader,
      });
      const p1Ws = new WebSocket(`ws://${hostHeader}/ws`, {
        headers: { Authorization: p1WsAuth.authorization, 'X-ARL-Protocol': 'e2ee-v2' },
      });
      await new Promise<void>((resolve, reject) => {
        p1Ws.once('open', () => resolve());
        p1Ws.once('error', reject);
      });
      const p1ClosePromise = new Promise<number>((resolve) => {
        p1Ws.once('close', (code) => resolve(code));
      });

      // Re-open window for Phone 3 attempts at 2/2 full
      await rawHttpRequest({
        port: adminJson.port,
        method: 'GET',
        path: '/admin/setup-card/data?refresh=1',
        headers: adminHeaders,
      });

      // 5a. Invalid initTag at 2/2 full -> 401 INVALID_SETUP_KEY, 0 devices evicted!
      const badInitRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/init',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          v: 2,
          keyId,
          cPub: generateX25519Keypair().pubB64Url,
          clientNonce: crypto.randomBytes(16).toString('base64url'),
          ts: Date.now(),
          initTag: 'invalid_hmac_tag_value_0000000000000000000',
        }),
      });
      assert.equal(badInitRes.status, 401);
      assert.equal((JSON.parse(badInitRes.body) as { code: string }).code, 'INVALID_SETUP_KEY');
      assert.equal(server.getStorage().isDeviceActive(phone1.deviceId), true);
      assert.equal(server.getStorage().isDeviceActive(phone2.deviceId), true);

      // 5b. Valid init + bad clientProof on finish at 2/2 full -> 401, 0 devices evicted!
      const startBadFinishChallenge = async () => {
        const cEph = generateX25519Keypair();
        const clientNonce = crypto.randomBytes(16).toString('base64url');
        const ts = Date.now();
        const initTag = computeEnrollInitTag(kAuth, keyId, cEph.pubB64Url, clientNonce, ts);
        const r = await rawHttpRequest({
          port: info.port,
          method: 'POST',
          path: '/api/auth/enroll/init',
          headers: { Host: hostHeader, 'Content-Type': 'application/json' },
          body: JSON.stringify({ v: 2, keyId, cPub: cEph.pubB64Url, clientNonce, ts, initTag }),
        });
        assert.equal(r.status, 200);
        const d = JSON.parse(r.body) as { challengeId: string; sPub: string; serverNonce: string };
        const dh = computeX25519SharedSecret(cEph.priv, Buffer.from(d.sPub, 'base64url'));
        const transcript = buildEnrollTranscript({
          keyId,
          cPub: cEph.pubB64Url,
          sPub: d.sPub,
          clientNonce,
          serverNonce: d.serverNonce,
        });
        return { challengeId: d.challengeId, transcript, sess: deriveEnrollSessionKeys(dh, mk, transcript) };
      };

      const badProofCh = await startBadFinishChallenge();
      const badProofRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: badProofCh.challengeId,
          iv: 'AAAAAAAAAAAAAAAA',
          ct: 'BBBBBBBBBBBBBBBBBBBBBB',
          clientProof: 'wrong_client_proof_value',
        }),
      });
      assert.equal(badProofRes.status, 401);
      assert.equal(server.getStorage().isDeviceActive(phone1.deviceId), true);
      assert.equal(server.getStorage().isDeviceActive(phone2.deviceId), true);

      // 5c. Valid init + valid clientProof + malformed ECDSA public key at 2/2 full -> 400, 0 devices evicted!
      const badKeyCh = await startBadFinishChallenge();
      const badKeyEnc = encryptAes256GcmB64Url(
        badKeyCh.sess.kWrap,
        JSON.stringify({ deviceName: 'BadKeyPhone', devicePubKey: 'bm90LWEtdmFsaWQtZWNkc2Eta2V5', authScheme: 'ecdsa_p256_v2' }),
        `arl-enroll-req-v2|${badKeyCh.challengeId}`
      );
      const badKeyProof = computeEnrollClientProof(badKeyCh.sess.kC2S, badKeyCh.transcript, badKeyEnc.iv, badKeyEnc.ct);
      const badKeyRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: badKeyCh.challengeId,
          iv: badKeyEnc.iv,
          ct: badKeyEnc.ct,
          clientProof: badKeyProof,
        }),
      });
      assert.equal(badKeyRes.status, 400);
      assert.equal(server.getStorage().isDeviceActive(phone1.deviceId), true);
      assert.equal(server.getStorage().isDeviceActive(phone2.deviceId), true);
      assert.equal(countAudit('enroll.v2_lru_evicted'), 0);

      // 6. Valid QR enrollment for Phone 3 at 2/2 full -> 200, atomically evicts Phone 1 (WS 4001 + 403 X-ARL-Auth-Error: revoked)!
      const phone3 = await enrollDevice('Phone-3');
      assert.equal(server.getStorage().countActiveV2Devices(), 2);
      assert.equal(server.getStorage().isDeviceActive(phone1.deviceId), false, 'Oldest device (Phone 1) must be evicted');
      assert.equal(server.getStorage().isDeviceActive(phone2.deviceId), true);
      assert.equal(server.getStorage().isDeviceActive(phone3.deviceId), true);
      assert.equal(countAudit('enroll.v2_lru_evicted'), 1);

      const p1CloseCode = await p1ClosePromise;
      assert.equal(p1CloseCode, 4001, 'Evicted device live WS must close immediately with 4001');

      const p1FollowUpAuth = signArl2Header(phone1.deviceId, phone1.devEc.privateKey, {
        method: 'GET',
        pathname: '/api/health',
        host: hostHeader,
      });
      const p1AfterEvict = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/health',
        headers: { Host: hostHeader, Authorization: p1FollowUpAuth.authorization },
      });
      assert.equal(p1AfterEvict.status, 403);
      assert.equal(p1AfterEvict.headers['x-arl-auth-error'], 'revoked');

      // 7. Exact retry of Phone 3 POST /api/auth/enroll/finish within 15s -> idempotent cached 200, NO 4th device, NO Phone 2 eviction!
      const p3Retry = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: phone3.finishPayload,
      });
      assert.equal(p3Retry.status, 200);
      assert.deepEqual(JSON.parse(p3Retry.body), phone3.finWire);
      assert.equal(server.getStorage().countActiveV2Devices(), 2);
      assert.equal(server.getStorage().isDeviceActive(phone2.deviceId), true, 'Idempotent retry MUST NOT evict Phone 2');
      assert.equal(countAudit('enroll.v2_lru_evicted'), 1);

      // Mismatched retry for Phone 3 challengeId -> 404 CHALLENGE_NOT_FOUND
      const p3BadRetry = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: phone3.challengeId,
          iv: 'tampered_iv',
          ct: 'tampered_ct',
          clientProof: 'tampered_proof',
        }),
      });
      assert.equal(p3BadRetry.status, 404);
      assert.equal((JSON.parse(p3BadRetry.body) as { code: string }).code, 'CHALLENGE_NOT_FOUND');

      // 7b. RT-V107-01: Pre-issued sibling challenge MUST fail after explicit POST /admin/enrollment/state { open: false } lock
      await rawHttpRequest({
        port: adminJson.port,
        method: 'GET',
        path: '/admin/setup-card/data?refresh=1',
        headers: adminHeaders,
      });
      const preLockedCh = await startBadFinishChallenge();
      const lockStateRes = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/enrollment/state',
        headers: { ...adminHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ open: false }),
      });
      assert.equal(lockStateRes.status, 200);
      const preLockedDev = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const preLockedPub = preLockedDev.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const preLockedEnc = encryptAes256GcmB64Url(
        preLockedCh.sess.kWrap,
        JSON.stringify({ deviceName: 'LockedPhone', devicePubKey: preLockedPub, authScheme: 'ecdsa_p256_v2' }),
        `arl-enroll-req-v2|${preLockedCh.challengeId}`
      );
      const preLockedProof = computeEnrollClientProof(
        preLockedCh.sess.kC2S,
        preLockedCh.transcript,
        preLockedEnc.iv,
        preLockedEnc.ct
      );
      const preLockedFin = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: hostHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: preLockedCh.challengeId,
          iv: preLockedEnc.iv,
          ct: preLockedEnc.ct,
          clientProof: preLockedProof,
        }),
      });
      assert.ok(
        preLockedFin.status === 403 || preLockedFin.status === 404,
        `Pre-issued challenge after explicit lock must fail (got ${preLockedFin.status})`
      );
      assert.equal(server.getStorage().isDeviceActive(phone2.deviceId), true);
      assert.equal(server.getStorage().isDeviceActive(phone3.deviceId), true);
      assert.equal(countAudit('enroll.v2_lru_evicted'), 1);

      // 7c. RT-V107-02: Naturally expired window (0 < expiresAt <= now) MUST NOT be resurrected by ?poll=1
      server.getEnrollmentManager().openEnrollmentWindow(30_000, Date.now() - 60_000, { silent: true });
      const expiredPollRes = await rawHttpRequest({
        port: adminJson.port,
        method: 'GET',
        path: '/admin/setup-card/data?poll=1',
        headers: adminHeaders,
      });
      assert.equal(expiredPollRes.status, 200);
      const expiredPollJson = JSON.parse(expiredPollRes.body) as {
        enrollmentOpen: boolean;
        enrollmentWindowExpiresAt: number;
      };
      assert.equal(expiredPollJson.enrollmentOpen, false, '?poll=1 MUST NOT resurrect a naturally expired window');
      assert.equal(expiredPollJson.enrollmentWindowExpiresAt, 0);

      // 8. POST /admin/devices/revoke { all: true } revokes all active devices, closes Phone 3 WS with 4001, and writes devices.revoked_all audit row
      const p3WsAuth = signArl2Header(phone3.deviceId, phone3.devEc.privateKey, {
        method: 'GET',
        pathname: '/ws',
        host: hostHeader,
      });
      const p3Ws = new WebSocket(`ws://${hostHeader}/ws`, {
        headers: { Authorization: p3WsAuth.authorization, 'X-ARL-Protocol': 'e2ee-v2' },
      });
      await new Promise<void>((resolve, reject) => {
        p3Ws.once('open', () => resolve());
        p3Ws.once('error', reject);
      });
      const p3ClosePromise = new Promise<number>((resolve) => {
        p3Ws.once('close', (code) => resolve(code));
      });

      const revokeAllRes = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/devices/revoke',
        headers: { ...adminHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ all: true }),
      });
      assert.equal(revokeAllRes.status, 200);
      const revokeAllJson = JSON.parse(revokeAllRes.body) as {
        ok: boolean;
        revokedCount: number;
        disconnectedSockets: number;
      };
      assert.equal(revokeAllJson.ok, true);
      assert.equal(revokeAllJson.revokedCount, 2);
      assert.equal(revokeAllJson.disconnectedSockets, 1);
      assert.equal(await p3ClosePromise, 4001);
      assert.equal(server.getStorage().countActiveV2Devices(), 0);
      assert.equal(countAudit('devices.revoked_all'), 1);
    } finally {
      await server.stop();
    }
  });
});
