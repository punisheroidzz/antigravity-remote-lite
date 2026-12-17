import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { WebSocket } from 'ws';
import { resolveAgyBinary } from '../src/config.js';
import { DesktopLsClient } from '../src/desktop-ls-client.js';
import { Redactor } from '../src/redactor.js';
import { BridgeServer } from '../src/server.js';
import { BridgeStorage } from '../src/storage.js';
import type {
  BridgeConfig,
  PermissionRequestDto,
  ServerEnvelope,
  SwarmStateWireDto,
  WindowSummaryDto,
} from '../src/types.js';
import { makeSolidPng } from './helpers.js';

function listTestOrOrphanAgyPids(testPid: number): Set<number> {
  if (process.platform !== 'win32') return new Set();
  try {
    const out = execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `$tp = ${testPid}; $procs = Get-CimInstance Win32_Process -Filter "Name='agy.exe'" -ErrorAction SilentlyContinue; foreach ($p in $procs) { $parentAlive = $null -ne (Get-Process -Id $p.ParentProcessId -ErrorAction SilentlyContinue); if ($p.ParentProcessId -eq $tp -or -not $parentAlive) { $p.ProcessId } }`,
      ],
      { encoding: 'utf8', windowsHide: true }
    );
    return new Set(
      out
        .split(/\r?\n/)
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isInteger(n) && n > 0)
    );
  } catch {
    return new Set();
  }
}

function httpRequest(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: Buffer | string;
}): Promise<{ status: number; body: string }> {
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
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') })
        );
      }
    );
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

function attachWsCollector(ws: WebSocket) {
  const frames: ServerEnvelope[] = [];
  const waiters: Array<{ pred: (f: ServerEnvelope) => boolean; resolve: (f: ServerEnvelope) => void }> = [];

  ws.on('message', (raw) => {
    const env = JSON.parse(raw.toString('utf8')) as ServerEnvelope;
    frames.push(env);
    for (let i = waiters.length - 1; i >= 0; i--) {
      if (waiters[i].pred(env)) {
        const w = waiters.splice(i, 1)[0];
        w.resolve(env);
      }
    }
  });

  const waitFor = (
    pred: (f: ServerEnvelope) => boolean,
    timeoutMs = 55_000,
    startIndex = 0
  ): Promise<ServerEnvelope> => {
    const hit = frames.slice(startIndex).find(pred);
    if (hit) return Promise.resolve(hit);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(
          new Error(
            `Timed out (${timeoutMs}ms) waiting for WS event. Seen types: ${frames
              .slice(startIndex)
              .map((f) => `${f.seq}:${f.type}`)
              .join(', ')}`
          )
        );
      }, timeoutMs);
      waiters.push({
        pred,
        resolve: (f) => {
          clearTimeout(timer);
          resolve(f);
        },
      });
    });
  };

  return { frames, waitFor };
}

describe('Live End-to-End Bridge + Real agy.exe acp Integration', () => {
  it('runs real agy acp window creation, dynamic model/thinking switch, red image prompt, permission card deny, WS resume, SwarmWatcher, and 0 orphan agy.exe', { timeout: 180_000 }, async () => {
    const agyBin = resolveAgyBinary();
    assert.ok(fs.existsSync(agyBin), `Expected real agy.exe at ${agyBin}`);

    const preAgyPids = listTestOrOrphanAgyPids(process.pid);
    const baseDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arl-live-e2e-'));
    const dataDir = path.join(baseDir, 'data');
    const workspaceDir = path.join(baseDir, 'workspace');
    const brainRoot = path.join(baseDir, 'fake-brain');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(workspaceDir, { recursive: true });
    fs.mkdirSync(brainRoot, { recursive: true });
    fs.writeFileSync(path.join(workspaceDir, 'sample.txt'), 'LIVE_E2E_WORKSPACE\n', 'utf8');

    const config: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'Live-E2E-Laptop',
      dataDir,
      agyBinaryPath: agyBin,
      workspaceRoots: [{ id: 'live', label: 'LiveTest', path: workspaceDir }],
      watchAllowlist: [brainRoot],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 4,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      brainRoots: [brainRoot],
      syncDesktopWindows: false,
      enableLanListener: false,
      enableLanRendezvous: false,
    };

    const server = new BridgeServer({
      config,
      skipStartupSandboxProbe: true,
      skipAcl: true,
      allowHiddenTestSubtree: true,
      disableAdminControl: true,
    });

    const started = await server.start();
    let ws: WebSocket | null = null;
    let ws2: WebSocket | null = null;
    let createdWindowId: string | null = null;
    let createdAcpSessionId: string | null = null;

    try {
      // 1. Pair via loopback --auto-confirm-test
      const { pairCode } = server.openPairingWindow({ autoConfirmLoopbackOnly: true });
      const pairRes = await httpRequest({
        port: started.port,
        method: 'POST',
        path: '/api/pair',
        headers: { Host: `127.0.0.1:${started.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairCode, deviceName: 'LiveTestClient' }),
      });
      assert.equal(pairRes.status, 200);
      const { token } = JSON.parse(pairRes.body) as { token: string };
      const authHeaders = {
        Host: `127.0.0.1:${started.port}`,
        Authorization: `Bearer ${token}`,
      };

      // 2. Verify /api/health
      const healthRes = await httpRequest({
        port: started.port,
        method: 'GET',
        path: '/api/health',
        headers: authHeaders,
      });
      assert.equal(healthRes.status, 200);
      const health = JSON.parse(healthRes.body) as {
        ok: boolean;
        allowRemoteAuto: boolean;
        allowRemoteTurbo: boolean;
      };
      assert.equal(health.ok, true);
      assert.equal(health.allowRemoteAuto, false);
      assert.equal(health.allowRemoteTurbo, false);

      // 3. Connect WS and receive hello
      ws = new WebSocket(`ws://127.0.0.1:${started.port}/ws`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const col = attachWsCollector(ws);
      await new Promise<void>((resolve, reject) => {
        ws!.once('open', () => resolve());
        ws!.once('error', reject);
      });
      ws.send(JSON.stringify({ type: 'client.resume', lastSeq: 0 }));
      await col.waitFor((f) => f.type === 'hello', 10_000);

      // 4. Create real ACP window via POST /api/windows
      const winRes = await httpRequest({
        port: started.port,
        method: 'POST',
        path: '/api/windows',
        headers: { ...authHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ cwd: workspaceDir, title: 'Live Test Window' }),
      });
      assert.equal(winRes.status, 200, `Create window failed: ${winRes.body}`);
      const created = (JSON.parse(winRes.body) as { window: WindowSummaryDto }).window;
      createdWindowId = created.windowId;
      assert.ok(created.windowId.startsWith('win_'));
      assert.ok(created.availableModels.length >= 2, 'Expected server-driven models list');
      const hasClaude = created.availableModels.some((m) => /claude/i.test(m.id));
      const hasGemini = created.availableModels.some((m) => /gemini/i.test(m.id));
      assert.equal(hasGemini, true, 'Expected Gemini models in availableModels');
      assert.equal(hasClaude, true, 'Expected Claude models in availableModels');
      assert.ok(created.availableThoughtLevels.length >= 2, 'Expected dynamic thought_level options');

      // 5. Switch model & thought level dynamically via chat.set_config
      const markConfig = col.frames.length;
      ws.send(
        JSON.stringify({
          type: 'chat.set_config',
          windowId: created.windowId,
          configId: 'thought_level',
          value: 'low',
        })
      );
      const updThought = await col.waitFor(
        (f) =>
          f.type === 'window.updated' &&
          (f.payload as { window: WindowSummaryDto }).window.thoughtLevel === 'low',
        20_000,
        markConfig
      );
      assert.equal((updThought.payload as { window: WindowSummaryDto }).window.thoughtLevel, 'low');

      const altModel = created.availableModels.find((m) => m.id === 'gemini-4-carbon')?.id ?? created.availableModels[0].id;
      const markModel = col.frames.length;
      ws.send(
        JSON.stringify({
          type: 'chat.set_config',
          windowId: created.windowId,
          configId: 'model',
          value: altModel,
        })
      );
      const updModel = await col.waitFor(
        (f) =>
          f.type === 'window.updated' &&
          (f.payload as { window: WindowSummaryDto }).window.model === altModel,
        20_000,
        markModel
      );
      assert.equal((updModel.payload as { window: WindowSummaryDto }).window.model, altModel);

      // 6. Verify policy enforcement: review succeeds, auto is POLICY_LOCKED
      const markPol = col.frames.length;
      ws.send(JSON.stringify({ type: 'chat.set_policy', windowId: created.windowId, policy: 'review' }));
      await col.waitFor(
        (f) =>
          f.type === 'window.updated' &&
          (f.payload as { window: WindowSummaryDto }).window.policy === 'review',
        15_000,
        markPol
      );

      const markLocked = col.frames.length;
      ws.send(JSON.stringify({ type: 'chat.set_policy', windowId: created.windowId, policy: 'auto' }));
      await col.waitFor(
        (f) => f.type === 'error' && (f.payload as { code: string }).code === 'POLICY_LOCKED',
        10_000,
        markLocked
      );

      // 7. Upload real red 32x32 PNG & send multimodal image prompt
      const boundary = '----LiveRedPngBoundary';
      const pngBytes = makeSolidPng(32, 32, 235, 20, 20);
      const mpBody = Buffer.concat([
        Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="red.png"\r\nContent-Type: image/png\r\n\r\n`
        ),
        pngBytes,
        Buffer.from(`\r\n--${boundary}--\r\n`),
      ]);
      const upRes = await httpRequest({
        port: started.port,
        method: 'POST',
        path: '/api/attachments',
        headers: { ...authHeaders, 'Content-Type': `multipart/form-data; boundary=${boundary}` },
        body: mpBody,
      });
      assert.equal(upRes.status, 200);
      const { attachmentId } = JSON.parse(upRes.body) as { attachmentId: string };

      const markImg = col.frames.length;
      ws.send(
        JSON.stringify({
          type: 'chat.prompt',
          windowId: created.windowId,
          text: 'What single solid color is this attached image? Answer in 1 word only. Do not run any tools.',
          attachmentIds: [attachmentId],
        })
      );
      await col.waitFor((f) => f.type === 'chat.turn_end', 55_000, markImg);
      const imgReply = col.frames
        .slice(markImg)
        .filter((f) => f.type === 'chat.delta' && (f.payload as { role: string }).role === 'agent')
        .map((f) => (f.payload as { delta: string }).delta)
        .join('');
      assert.match(imgReply, /red/i, `Expected color "red" in image reply, got: ${imgReply}`);

      // 8. Live permission card round-trip (deny run_command in review mode)
      const markPerm = col.frames.length;
      ws.send(
        JSON.stringify({
          type: 'chat.prompt',
          windowId: created.windowId,
          text: 'Run the shell command `echo BRIDGE_LIVE_PERM_DENY` right now.',
        })
      );
      const permEvt = await col.waitFor((f) => f.type === 'perm.request', 55_000, markPerm);
      const permDto = (permEvt.payload as { permission: PermissionRequestDto }).permission;
      assert.ok(permDto.permId.startsWith('perm_'));
      assert.equal(permDto.windowId, created.windowId);
      assert.ok(permDto.commandOrPath.includes('BRIDGE_LIVE_PERM_DENY'));

      ws.send(JSON.stringify({ type: 'perm.respond', permId: permDto.permId, optionId: 'deny' }));
      await col.waitFor(
        (f) => f.type === 'perm.resolved' && (f.payload as { permId: string }).permId === permDto.permId,
        15_000,
        markPerm
      );
      await col.waitFor((f) => f.type === 'chat.turn_end', 45_000, markPerm);

      // 9. Live WS disconnect + client.resume 0-loss replay during a real prompt
      const lastSeqBeforeDrop = Math.max(...col.frames.map((f) => f.seq));
      ws.send(
        JSON.stringify({
          type: 'chat.prompt',
          windowId: created.windowId,
          text: 'Reply with exactly the single token: RESUME_E2E_OK. Do not run any tools.',
        })
      );
      // Immediately drop WS before reply finishes!
      ws.close();
      ws = null;
      await new Promise((r) => setTimeout(r, 1500));

      ws2 = new WebSocket(`ws://127.0.0.1:${started.port}/ws`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const col2 = attachWsCollector(ws2);
      await new Promise<void>((resolve, reject) => {
        ws2!.once('open', () => resolve());
        ws2!.once('error', reject);
      });
      ws2.send(JSON.stringify({ type: 'client.resume', lastSeq: lastSeqBeforeDrop }));

      await col2.waitFor((f) => f.type === 'chat.turn_end', 45_000);
      const resumedText = col2.frames
        .filter((f) => f.type === 'chat.delta' && (f.payload as { role: string }).role === 'agent')
        .map((f) => (f.payload as { delta: string }).delta)
        .join('');
      assert.ok(
        resumedText.includes('RESUME_E2E_OK'),
        `Expected RESUME_E2E_OK in resumed stream, got: ${resumedText}`
      );
      // Verify strictly monotonic seq with zero gaps
      const seqs = col2.frames.map((f) => f.seq);
      assert.equal(seqs[0], lastSeqBeforeDrop + 1);
      for (let i = 1; i < seqs.length; i++) {
        assert.equal(seqs[i], seqs[i - 1] + 1);
      }

      // 10. Live SwarmWatcher stream over WS (no plan.json -> P6 synthesis)
      const swConvId = '99999999-8888-4777-8666-555555555555';
      const swDir = path.join(brainRoot, swConvId, '.system_generated', 'swarm');
      fs.mkdirSync(swDir, { recursive: true });
      fs.writeFileSync(path.join(swDir, 'swarm.json'), JSON.stringify({ id: swConvId }), 'utf8');
      fs.writeFileSync(
        path.join(swDir, 'members.json'),
        JSON.stringify({
          title: 'Live Hive Test',
          members: {
            coordinator: { role: 'coordinator', wake_mode: 'mentions', model: 'gemini-4-neon' },
            qa: { role: 'worker', wake_mode: 'working', model: 'gemini-4-carbon' },
          },
        }),
        'utf8'
      );
      fs.writeFileSync(
        path.join(swDir, 'board.jsonl'),
        JSON.stringify({
          seq: 1,
          agent: 'coordinator',
          kind: 'brief',
          time: '2026-11-25 18:30:00',
          text: '@qa Run live checks',
        }) + '\n',
        'utf8'
      );
      server.getSwarmWatcher().scanNow();

      const swarmEvt = await col2.waitFor((f) => f.type === 'swarm.state', 10_000);
      const swPayload = swarmEvt.payload as SwarmStateWireDto;
      assert.equal(swPayload.swarm.title, 'Live Hive Test');
      assert.ok(swPayload.swarm.hexCells.length >= 2);
      assert.equal(swPayload.boardDelta[0].mentions[0], 'qa');

      // 11. Close window cleanly via WS
      const markClose = col2.frames.length;
      ws2.send(JSON.stringify({ type: 'window.close', windowId: created.windowId }));
      await col2.waitFor((f) => f.type === 'window.closed', 10_000, markClose);
      ws2.close();
      ws2 = null;
    } finally {
      try {
        ws?.close();
      } catch {}
      try {
        ws2?.close();
      } catch {}
      await server.stop();
      // v1.0.9: Clean up the live test conversation from Antigravity Desktop / CLI Project so runs leave 0 clutter
      if (createdWindowId) {
        try {
          const st = new BridgeStorage(dataDir, { skipAcl: true });
          try {
            createdAcpSessionId = st.getWindowIncludingClosed(createdWindowId)?.acpSessionId ?? null;
          } finally {
            st.close();
          }
        } catch {}
      }
      if (createdAcpSessionId) {
        try {
          const cleanupLs = new DesktopLsClient({ redactor: new Redactor() });
          const ep = await cleanupLs.discoverLiveEndpoint();
          if (ep) {
            await cleanupLs.deleteConversation(createdAcpSessionId);
          }
        } catch {}
      }
      // Give Windows a short tick for terminated agy.exe handles to clear
      await new Promise((r) => setTimeout(r, 400));
      try {
        fs.rmSync(baseDir, { recursive: true, force: true });
      } catch {}
    }

    // 12. Verify ZERO orphan agy.exe processes created by this test!
    const postAgyPids = listTestOrOrphanAgyPids(process.pid);
    const leaked = [...postAgyPids].filter((pid) => !preAgyPids.has(pid));
    assert.deepEqual(leaked, [], `Leaked orphan agy.exe PIDs: ${leaked.join(', ')}`);
  });
});
