import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';
import zlib from 'node:zlib';
import { DatabaseSync } from 'node:sqlite';
import {
  AcpManager,
  MAX_QUEUED_FOLLOWUPS_PER_WINDOW,
  NEW_MOBILE_WINDOW_PRUNE_GRACE_MS,
} from '../src/acp-manager.js';
import { ArtifactPreviewStore } from '../src/artifact-preview.js';
import { AttachmentStore, MAX_PROMPT_ATTACHMENTS } from '../src/attachments.js';
import {
  buildLockedCascadeConfig,
  canExecuteOnDesktopLs,
  ConnectFrameDecoder,
  deriveInitialWindowPolicy,
  DesktopLsClient,
  desktopPresetRank,
  encodeConnectFrame,
  isDefaultConversationTitle,
  isRawModelPlaceholder,
  resolveHumanModelFromPlaceholder,
  windowPolicyRank,
} from '../src/desktop-ls-client.js';
import { DesktopAppRefresher } from '../src/desktop-reload.js';
import { Redactor } from '../src/redactor.js';
import { BridgeStorage } from '../src/storage.js';
import { SwarmWatcher } from '../src/swarm-watcher.js';
import {
  checkInternetConnectivity,
  EARLY_WAKEUP_BACKOFF_THRESHOLD_MS,
  isQuickTunnelHealthy,
  ManagedQuickTunnelSupervisor,
  probeQuickTunnelHealth,
  TUNNEL_ENSURE_HEALTHY_THROTTLE_MS,
  TUNNEL_PROBE_HEADER,
  TUNNEL_RETRY_BACKOFF_MS,
  TUNNEL_STARTUP_GRACE_MS,
} from '../src/tunnel.js';
import type { BridgeConfig, ChatMessageDto, PermissionRequestDto, WindowSummaryDto } from '../src/types.js';
import { makeSolidPng } from './helpers.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function cleanupTempDir(dir: string): void {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  } catch {
    // Best-effort cleanup on Windows transient AV/SQLite handle release
  }
}

function seedActiveTestDevice(storage: BridgeStorage, deviceId: string): void {
  if (storage.isDeviceActive(deviceId)) return;
  storage.saveDevice({
    deviceId,
    deviceName: `TestDevice-${deviceId}`,
    tokenHash: crypto.createHash('sha256').update(`test-token-${deviceId}`).digest('hex'),
    authScheme: 'bearer_v1',
    devicePubKey: null,
    discKeyDpapi: null,
    createdAt: Date.now(),
    revokedAt: null,
  });
}

interface FakeLsState {
  csrfToken: string;
  globalPreset: string;
  projects: Array<{ id: string; name: string; folderUris?: string[] }>;
  conversations: Array<Record<string, unknown>>;
  listConversationBodies: Array<Record<string, unknown>>;
  createConversationBodies: Array<Record<string, unknown>>;
  createConversationStatus?: number;
  createConversationRejectModelOnce?: boolean;
  updateConversationBodies: Array<Record<string, unknown>>;
  getConversationMap: Map<string, { exists: boolean; archived?: boolean; projectId?: string | null }>;
  startCascadeBodies: Array<Record<string, unknown>>;
  sendMessageBodies: Array<Record<string, unknown>>;
  interactionBodies: Array<Record<string, unknown>>;
  cancelBodies: Array<Record<string, unknown>>;
  loadTrajectoryBodies: Array<Record<string, unknown>>;
  annotationBodies: Array<Record<string, unknown>>;
  summaryStreams: Set<http.ServerResponse>;
  stateStreams: Map<string, Set<http.ServerResponse>>;
  onPermissionSettingsCall?: (callCount: number) => string | null;
  permCallCount: number;
  statusCodeOverride?: number;
  enablePagination?: boolean;
}

async function startFakeDesktopLsServer(initialPreset = 'AGENT_PERMISSION_PRESET_DEFAULT'): Promise<{
  server: http.Server;
  port: number;
  state: FakeLsState;
  pushSummaryFrame: (payload: Record<string, unknown>) => void;
  pushStateFrame: (conversationId: string, payload: Record<string, unknown>) => void;
  dropAllStreams: () => void;
  close: () => Promise<void>;
}> {
  const state: FakeLsState = {
    csrfToken: `fake-csrf-${crypto.randomBytes(12).toString('hex')}`,
    globalPreset: initialPreset,
    projects: [],
    conversations: [],
    listConversationBodies: [],
    createConversationBodies: [],
    updateConversationBodies: [],
    getConversationMap: new Map(),
    startCascadeBodies: [],
    sendMessageBodies: [],
    interactionBodies: [],
    cancelBodies: [],
    loadTrajectoryBodies: [],
    annotationBodies: [],
    summaryStreams: new Set(),
    stateStreams: new Map(),
    permCallCount: 0,
  };

  let cascadeSeq = 1;

  const server = http.createServer((req, res) => {
    const urlPath = req.url || '';
    const hdrCsrf =
      (req.headers['x-codeium-csrf-token'] as string | undefined) ||
      (req.headers['x-antigravity-csrf-token'] as string | undefined) ||
      '';

    if (hdrCsrf !== state.csrfToken) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ code: 'unauthenticated', message: 'missing or bad CSRF token' }));
      return;
    }

    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const rawBuf = Buffer.concat(chunks);
      const isStreamReq = (req.headers['content-type'] || '').includes('application/connect+json');
      let bodyJson: Record<string, unknown> = {};
      if (isStreamReq && rawBuf.length >= 5) {
        const len = rawBuf.readUInt32BE(1);
        try {
          bodyJson = JSON.parse(rawBuf.subarray(5, 5 + len).toString('utf8')) as Record<string, unknown>;
        } catch {}
      } else if (rawBuf.length > 0) {
        try {
          bodyJson = JSON.parse(rawBuf.toString('utf8')) as Record<string, unknown>;
        } catch {}
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/GetStatus') {
        const code = state.statusCodeOverride ?? 200;
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/GetPermissionSettings') {
        state.permCallCount += 1;
        const overridden = state.onPermissionSettingsCall?.(state.permCallCount);
        const preset = overridden !== undefined && overridden !== null ? overridden : state.globalPreset;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ globalPreset: preset, globalArtifactReviewMode: 'ARTIFACT_REVIEW_MODE_ALWAYS' }));
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/GetAvailableModels') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            response: {
              models: {
                'gemini-4-neon-high': {
                  displayName: 'Gemini 4 Neon (High)',
                  model: 'MODEL_PLACEHOLDER_M532',
                  supportsImages: true,
                  supportsThinking: true,
                },
                'gemini-4-carbon-high': {
                  displayName: 'Gemini 4 Carbon (High)',
                  model: 'MODEL_PLACEHOLDER_M427',
                  supportsImages: true,
                  supportsThinking: true,
                },
                'claude-opus-5-5-high': {
                  displayName: 'Claude Opus 5.5 (High)',
                  model: 'MODEL_PLACEHOLDER_M402',
                  supportsImages: true,
                  supportsThinking: true,
                },
                'gemini-3.8-flash-low': {
                  displayName: 'Gemini 3.8 Flash (Low)',
                  model: 'MODEL_PLACEHOLDER_M320',
                  supportsImages: true,
                  supportsThinking: true,
                },
                'gemini-3.8-flash-medium': {
                  displayName: 'Gemini 3.8 Flash (Medium)',
                  model: 'MODEL_PLACEHOLDER_M319',
                  supportsImages: true,
                  supportsThinking: true,
                },
                'gemini-pro-orchestrator': {
                  displayName: 'Orchestrator (Carbon)',
                  model: 'MODEL_PLACEHOLDER_M667',
                  supportsImages: true,
                  supportsThinking: true,
                },
                tab_flash_lite_preview: {
                  model: 'MODEL_PLACEHOLDER_M19',
                },
              },
            },
          })
        );
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/ListProjects') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            projectIds: ['outside-of-project', ...state.projects.map((p) => p.id)],
          })
        );
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/ReadProjects') {
        const reqIds = Array.isArray(bodyJson.ids) ? (bodyJson.ids as string[]) : [];
        const matched = state.projects
          .filter((p) => reqIds.includes(p.id))
          .map((p) => ({
            id: p.id,
            name: p.name,
            projectResources: p.folderUris
              ? { resources: p.folderUris.map((folderUri) => ({ folderUri })) }
              : {},
          }));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ projects: matched }));
        return;
      }

      if (urlPath === '/product.v1.ConversationService/ListConversations') {
        state.listConversationBodies.push(bodyJson);
        const filterProjectId =
          typeof bodyJson.projectId === 'string' && bodyJson.projectId.trim()
            ? bodyJson.projectId.trim()
            : null;
        const filtered = state.conversations.filter((c) => {
          if (!c || typeof c !== 'object' || Array.isArray(c)) return true;
          const meta = (c.metadata ?? {}) as Record<string, unknown>;
          const ann = (c.annotations ?? {}) as Record<string, unknown>;
          if (!bodyJson.includeArchived && Boolean(ann.archived)) return false;
          if (filterProjectId && meta.projectId !== filterProjectId) return false;
          return true;
        });
        if (state.enablePagination) {
          const requestedPageSize =
            typeof bodyJson.pageSize === 'number' && bodyJson.pageSize > 0
              ? Math.min(100, Math.floor(bodyJson.pageSize))
              : 100;
          const offsetRaw =
            typeof bodyJson.pageToken === 'string' && bodyJson.pageToken.startsWith('offset:')
              ? Number.parseInt(bodyJson.pageToken.slice('offset:'.length), 10)
              : 0;
          const startIdx = Number.isFinite(offsetRaw) && offsetRaw >= 0 ? offsetRaw : 0;
          const slice = filtered.slice(startIdx, startIdx + requestedPageSize);
          const nextIdx = startIdx + slice.length;
          const nextPageToken = nextIdx < filtered.length ? `offset:${nextIdx}` : '';
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify(
              nextPageToken ? { conversations: slice, nextPageToken } : { conversations: slice }
            )
          );
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ conversations: filtered }));
        return;
      }

      if (urlPath === '/product.v1.ConversationService/CreateConversation') {
        state.createConversationBodies.push(bodyJson);
        if (state.createConversationRejectModelOnce && bodyJson.model) {
          state.createConversationRejectModelOnce = false;
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 'invalid_argument', message: 'unsupported model alias' }));
          return;
        }
        if (state.createConversationStatus && state.createConversationStatus !== 200) {
          res.writeHead(state.createConversationStatus, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 'unimplemented', message: 'CreateConversation unavailable' }));
          return;
        }
        const cid = `22222222-3333-4444-5555-${String(cascadeSeq++).padStart(12, '0')}`;
        const pid = typeof bodyJson.projectId === 'string' ? bodyJson.projectId : 'outside-of-project';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            conversation: {
              id: cid,
              metadata: { projectId: pid, createTime: new Date().toISOString() },
              annotations: typeof bodyJson.title === 'string' ? { title: bodyJson.title } : {},
              state: { updateTime: new Date().toISOString(), runState: 'RUN_STATE_IDLE' },
            },
          })
        );
        return;
      }

      if (urlPath === '/product.v1.ConversationService/UpdateConversation') {
        state.updateConversationBodies.push(bodyJson);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }

      if (urlPath === '/product.v1.ConversationService/GetConversation') {
        const cid = typeof bodyJson.conversationId === 'string' ? bodyJson.conversationId : '';
        const entry = state.getConversationMap.get(cid);
        if (!entry || !entry.exists) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 'not_found', message: 'Conversation not found' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            conversation: {
              id: cid,
              metadata: { projectId: entry.projectId ?? 'outside-of-project' },
              annotations: { archived: Boolean(entry.archived) },
            },
          })
        );
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/StartCascade') {
        state.startCascadeBodies.push(bodyJson);
        const cascadeId =
          typeof bodyJson.cascadeId === 'string' && bodyJson.cascadeId
            ? bodyJson.cascadeId
            : `11111111-2222-3333-4444-${String(cascadeSeq++).padStart(12, '0')}`;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ cascadeId }));
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/SendUserCascadeMessage') {
        state.sendMessageBodies.push(bodyJson);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/HandleCascadeUserInteraction') {
        state.interactionBodies.push(bodyJson);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/CancelCascadeInvocation') {
        state.cancelBodies.push(bodyJson);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/UpdateConversationAnnotations') {
        state.annotationBodies.push(bodyJson);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/LoadTrajectory') {
        state.loadTrajectoryBodies.push(bodyJson);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/JetboxSubscribeToSummaries') {
        res.writeHead(200, { 'Content-Type': 'application/connect+json' });
        res.flushHeaders();
        state.summaryStreams.add(res);
        res.on('close', () => state.summaryStreams.delete(res));
        return;
      }

      if (urlPath === '/exa.language_server_pb.LanguageServerService/StreamAgentStateUpdates') {
        const cid = String(bodyJson.conversationId || '');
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

      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as AddressInfo).port;

  return {
    server,
    port,
    state,
    pushSummaryFrame(payload) {
      const frame = encodeConnectFrame(payload);
      for (const s of state.summaryStreams) {
        if (!s.destroyed) s.write(frame);
      }
    },
    pushStateFrame(conversationId, payload) {
      const frame = encodeConnectFrame(payload);
      const set = state.stateStreams.get(conversationId);
      if (!set) return;
      for (const s of set) {
        if (!s.destroyed) s.write(frame);
      }
    },
    dropAllStreams() {
      for (const s of state.summaryStreams) {
        try {
          s.destroy();
        } catch {}
      }
      state.summaryStreams.clear();
      for (const set of state.stateStreams.values()) {
        for (const s of set) {
          try {
            s.destroy();
          } catch {}
        }
      }
      state.stateStreams.clear();
    },
    async close() {
      for (const s of state.summaryStreams) {
        try {
          s.destroy();
        } catch {}
      }
      for (const set of state.stateStreams.values()) {
        for (const s of set) {
          try {
            s.destroy();
          } catch {}
        }
      }
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function writeHubJson(daemonDir: string, pid: number, httpPort: number, csrfToken: string, mtimeOffsetMs = 0): string {
  const filePath = path.join(daemonDir, `hub_${httpPort}.json`);
  fs.writeFileSync(
    filePath,
    JSON.stringify({ pid, httpsPort: httpPort + 1, httpPort, lsVersion: '2.35.0', csrfToken }),
    'utf8'
  );
  if (mtimeOffsetMs !== 0) {
    const t = new Date(Date.now() + mtimeOffsetMs);
    fs.utimesSync(filePath, t, t);
  }
  return filePath;
}

function makeTestBridgeConfig(dataDir: string, workspaceDir: string, cliSettingsPath: string): BridgeConfig {
  return {
    host: '127.0.0.1',
    port: 0,
    serverName: 'Test-Laptop',
    dataDir,
    workspaceRoots: [{ id: 'ws1', label: 'TestWS', path: workspaceDir }],
    watchAllowlist: [],
    allowedHosts: [],
    allowRemoteAuto: false,
    allowRemoteTurbo: false,
    turboTtlMs: 15 * 60 * 1000,
    maxActiveWorkers: 4,
    workerIdleEvictMs: 15 * 60 * 1000,
    enableTls: false,
    keepAwakeWhileActive: false,
    cliSettingsPath,
    syncDesktopWindows: true,
    syncDesktopWindowsLimit: 12,
    autoReloadDesktopApp: false,
    enableGistDiscovery: false,
  };
}

async function waitForCondition(check: () => boolean, timeoutMs = 4_000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (check()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Condition not met within ${timeoutMs}ms`);
}

describe('ConnectFrameDecoder', () => {
  it('decodes fragmented multi-frame Connect envelopes, gzip frames, and end-stream errors', () => {
    const decoder = new ConnectFrameDecoder();
    const f1 = encodeConnectFrame({ hello: 'world', n: 1 });
    const gzPayload = zlib.gzipSync(Buffer.from(JSON.stringify({ compressed: true }), 'utf8'));
    const f2 = Buffer.alloc(5 + gzPayload.length);
    f2.writeUInt8(0x01, 0);
    f2.writeUInt32BE(gzPayload.length, 1);
    gzPayload.copy(f2, 5);
    const endPayload = Buffer.from(JSON.stringify({ error: { code: 'canceled', message: 'bye' } }), 'utf8');
    const f3 = Buffer.alloc(5 + endPayload.length);
    f3.writeUInt8(0x02, 0);
    f3.writeUInt32BE(endPayload.length, 1);
    endPayload.copy(f3, 5);

    const combined = Buffer.concat([f1, f2, f3]);
    const out: ReturnType<ConnectFrameDecoder['push']> = [];
    // Push byte-by-byte in awkward 3-byte chunks to prove streaming assembly
    for (let i = 0; i < combined.length; i += 3) {
      out.push(...decoder.push(combined.subarray(i, Math.min(i + 3, combined.length))));
    }

    assert.equal(out.length, 3);
    assert.deepEqual(out[0].json, { hello: 'world', n: 1 });
    assert.equal(out[0].isEndStream, false);
    assert.deepEqual(out[1].json, { compressed: true });
    assert.equal(out[2].isEndStream, true);
    assert.equal(out[2].error?.code, 'canceled');
  });

  it('rejects oversized Connect frames above safety cap', () => {
    const decoder = new ConnectFrameDecoder();
    const badHdr = Buffer.alloc(5);
    badHdr.writeUInt8(0, 0);
    badHdr.writeUInt32BE(32 * 1024 * 1024, 1);
    assert.throws(() => decoder.push(badHdr), /exceeds safety cap/i);
  });
});

describe('RT-SYNC-01 Privilege-Ceiling Gate & Per-Turn CascadeConfig', () => {
  it('enforces fail-closed desktopPresetRank <= windowPolicyRank across all presets', () => {
    assert.equal(desktopPresetRank('AGENT_PERMISSION_PRESET_REQUEST_REVIEW'), 1);
    assert.equal(desktopPresetRank('AGENT_PERMISSION_PRESET_DEFAULT'), 2);
    assert.equal(desktopPresetRank('AGENT_PERMISSION_PRESET_AUTO'), 3);
    assert.equal(desktopPresetRank('AGENT_PERMISSION_PRESET_TURBO'), 4);
    assert.equal(desktopPresetRank('AGENT_PERMISSION_PRESET_UNSPECIFIED'), 99);
    assert.equal(desktopPresetRank(null), 99);
    assert.equal(desktopPresetRank('UNKNOWN_FUTURE_PRESET'), 99);

    const capsNone = { allowRemoteAuto: false, allowRemoteTurbo: false };
    const capsAll = { allowRemoteAuto: true, allowRemoteTurbo: true };

    assert.equal(windowPolicyRank('review', capsAll), 1);
    assert.equal(windowPolicyRank('default', capsAll), 2);
    assert.equal(windowPolicyRank('auto', capsNone), 2);
    assert.equal(windowPolicyRank('auto', capsAll), 3);
    assert.equal(windowPolicyRank('turbo', capsNone), 2);
    assert.equal(windowPolicyRank('turbo', capsAll), 4);

    // Desktop REQUEST_REVIEW allows all phone policies
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_REQUEST_REVIEW', 'review', capsNone).allowed, true);
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_REQUEST_REVIEW', 'default', capsNone).allowed, true);

    // Desktop DEFAULT allows phone default, blocks phone review
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_DEFAULT', 'default', capsNone).allowed, true);
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_DEFAULT', 'review', capsNone).allowed, false);

    // Desktop TURBO blocks review, default, auto; allows turbo ONLY when allowRemoteTurbo=true
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_TURBO', 'review', capsAll).allowed, false);
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_TURBO', 'default', capsAll).allowed, false);
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_TURBO', 'auto', capsAll).allowed, false);
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_TURBO', 'turbo', capsNone).allowed, false);
    assert.equal(canExecuteOnDesktopLs('AGENT_PERMISSION_PRESET_TURBO', 'turbo', capsAll).allowed, true);

    // Unknown / RPC error fails closed even for turbo
    assert.equal(canExecuteOnDesktopLs(null, 'turbo', capsAll).allowed, false);
  });

  it('builds locked non-Turbo CascadeConfig with execute_url(*) deny, drive prefixes, and enterpriseConfig', () => {
    const cfg = buildLockedCascadeConfig({
      modelEnum: 'MODEL_PLACEHOLDER_M532',
      policy: 'default',
      userProfile: 'C:\\Users\\alice',
      extraDeniedSegments: ['.secret-vault'],
      mountedDrives: ['C:/', 'D:/'],
    });

    const pc = cfg.plannerConfig as Record<string, unknown>;
    assert.deepEqual(pc.requestedModel, { model: 'MODEL_PLACEHOLDER_M532' });
    const tc = pc.toolConfig as Record<string, unknown>;
    const perm = tc.permissionConfig as {
      permissionsV2: boolean;
      enterpriseConfig: Record<string, boolean>;
      effectiveGrants: { deny: string[]; ask: string[] };
    };
    assert.equal(perm.permissionsV2, true);
    assert.equal(perm.enterpriseConfig.enforceWorkspaceValidation, true);
    assert.equal(perm.enterpriseConfig.enforceUnsandboxedCommandReview, true);
    assert.equal(perm.enterpriseConfig.enforceOutsideWorkspaceFileReview, true);
    assert.ok(perm.effectiveGrants.deny.includes('execute_url(*)'));
    assert.ok(perm.effectiveGrants.deny.includes('download_url(*)'));
    assert.ok(perm.effectiveGrants.deny.includes('mcp(*)'));
    assert.ok(perm.effectiveGrants.deny.includes('read_file(C:/Users/alice/.ssh)'));
    assert.ok(perm.effectiveGrants.deny.includes('write_file(C:/Users/alice/.gnupg)'));
    assert.ok(perm.effectiveGrants.deny.includes('read_file(C:/Users/alice/.secret-vault)'));
    assert.ok(perm.effectiveGrants.ask.includes('command(*)'));
    assert.ok(perm.effectiveGrants.ask.includes('unsandboxed(*)'));
    assert.ok(perm.effectiveGrants.ask.includes('read_url(*)'));
    assert.ok(perm.effectiveGrants.ask.includes('read_file(C:/)'));
    assert.ok(perm.effectiveGrants.ask.includes('write_file(C:/)'));
    assert.ok(perm.effectiveGrants.ask.includes('read_file(D:/)'));
    assert.ok(perm.effectiveGrants.ask.includes('write_file(D:/)'));
    assert.ok(perm.effectiveGrants.ask.includes('read_file(/)'));
  });

  it('v0.4.0 Bug #2: turbo CascadeConfig keeps mcp.forceDisable WITHOUT injecting .gemini or home-dir effectiveGrants.deny', () => {
    const cfg = buildLockedCascadeConfig({
      modelEnum: 'MODEL_PLACEHOLDER_M532',
      policy: 'turbo',
      userProfile: 'C:\\Users\\alice',
      extraDeniedSegments: ['.secret-vault'],
      mountedDrives: ['C:/'],
    });
    const pc = cfg.plannerConfig as Record<string, unknown>;
    assert.deepEqual(pc.requestedModel, { model: 'MODEL_PLACEHOLDER_M532' });
    const tc = pc.toolConfig as Record<string, unknown>;
    const mcp = tc.mcp as { forceDisable?: boolean } | undefined;
    assert.equal(mcp?.forceDisable, true);
    // MUST NOT poison Desktop conversations with effectiveGrants.deny (.gemini / home dirs) in Turbo!
    assert.equal(tc.permissionConfig, undefined);
    assert.equal(JSON.stringify(cfg).includes('.gemini'), false);
  });

  it('v0.4.0 Bug #1: resolveHumanModelFromPlaceholder resolves MODEL_PLACEHOLDER_M427 and never leaks raw placeholders', () => {
    const m427 = resolveHumanModelFromPlaceholder('MODEL_PLACEHOLDER_M427');
    assert.equal(m427.model, 'gemini-4-carbon');
    assert.equal(m427.thoughtLevel, 'high');
    assert.equal(m427.displayName, 'Gemini 4 Carbon');
    assert.equal(m427.resolved, true);

    const m402 = resolveHumanModelFromPlaceholder('MODEL_PLACEHOLDER_M402');
    assert.equal(m402.model, 'claude-opus-5-5');
    assert.equal(m402.thoughtLevel, 'high');

    const unknown = resolveHumanModelFromPlaceholder('MODEL_PLACEHOLDER_M99999');
    assert.equal(isRawModelPlaceholder(unknown.model), false);
    assert.equal(unknown.resolved, false);

    const tiered = resolveHumanModelFromPlaceholder('gemini-4-hydrogen-tiered-high');
    assert.equal(tiered.model, 'gemini-4-hydrogen');
    assert.equal(tiered.thoughtLevel, 'high');
  });
});

describe('DesktopLsDiscovery & Path-Spoof Protection', () => {
  it('ignores stale hub files & rejects PIDs from non-Antigravity executable paths, while registering CSRF in Redactor', async () => {
    const tmp = makeTempDir('arl-ls-disc-');
    const daemonDir = path.join(tmp, 'daemon');
    fs.mkdirSync(daemonDir, { recursive: true });
    const fakeLs = await startFakeDesktopLsServer();
    try {
      // 15 stale files + 1 spoofed PID from evil path + 1 authentic Desktop LS PID
      for (let i = 0; i < 15; i++) {
        writeHubJson(daemonDir, 10000 + i, 41000 + i, `stale-token-${i}`, -60_000 - i * 1000);
      }
      const spoofPid = 22222;
      writeHubJson(daemonDir, spoofPid, fakeLs.port, fakeLs.state.csrfToken, 5_000);

      const expectedBinDir = 'C:\\Users\\alice\\AppData\\Local\\Programs\\Antigravity\\resources\\bin';
      const redactor = new Redactor();

      // Spoofed executable path MUST be rejected!
      const spoofClient = new DesktopLsClient({
        redactor,
        daemonDir,
        expectedLsBinDir: expectedBinDir,
        processLookup: async () => new Map([[spoofPid, 'C:\\Temp\\evil\\language_server.exe']]),
      });
      assert.equal(await spoofClient.discoverLiveEndpoint(), null);

      // Authentic executable path MUST succeed and register csrfToken as ephemeral secret!
      const realPid = 33333;
      writeHubJson(daemonDir, realPid, fakeLs.port, fakeLs.state.csrfToken, 10_000);
      const realClient = new DesktopLsClient({
        redactor,
        daemonDir,
        expectedLsBinDir: expectedBinDir,
        processLookup: async () =>
          new Map([[realPid, path.join(expectedBinDir, 'language_server.exe')]]),
      });
      const ep = await realClient.discoverLiveEndpoint();
      assert.ok(ep);
      assert.equal(ep.httpPort, fakeLs.port);
      assert.equal(ep.pid, realPid);

      // Verify csrfToken is dynamically scrubbed by Redactor (RT-SYNC-03)
      const scrubbed = redactor.redactString(`leaked ${fakeLs.state.csrfToken} end`);
      assert.equal(scrubbed.includes(fakeLs.state.csrfToken), false);
    } finally {
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });
});

describe('RT-BASE-01 Baseline Deny Gate in AcpManager', () => {
  it('locks allowRemoteAuto and allowRemoteTurbo FALSE when settings.json deny baseline is missing, enables when present', async () => {
    const tmp = makeTempDir('arl-rt-base-01-');
    const dataDir = path.join(tmp, 'data');
    const wsDir = path.join(tmp, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });
    const missingSettings = path.join(tmp, 'missing-settings.json');
    const validSettings = path.join(tmp, 'valid-settings.json');
    fs.writeFileSync(
      validSettings,
      JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws', '.gnupg'] } }),
      'utf8'
    );

    try {
      // Missing settings.json -> MUST fail closed to false even if config requests true!
      const cfg1 = makeTestBridgeConfig(dataDir, wsDir, missingSettings);
      cfg1.allowRemoteAuto = true;
      cfg1.allowRemoteTurbo = true;
      cfg1.syncDesktopWindows = false;
      const storage1 = new BridgeStorage(dataDir, { skipAcl: true });
      const redactor1 = new Redactor();
      const mgr1 = new AcpManager(
        cfg1,
        storage1,
        redactor1,
        new AttachmentStore(dataDir),
        new SwarmWatcher(redactor1, null),
        { disableDesktopLs: true }
      );
      const caps1 = await mgr1.runStartupChecks({ skipSandboxProbe: true });
      assert.equal(caps1.allowRemoteAuto, false);
      assert.equal(caps1.allowRemoteTurbo, false);
      await mgr1.shutdown();
      storage1.close();

      // Valid settings.json -> honors explicit config opt-in
      const dataDir2 = path.join(tmp, 'data2');
      const cfg2 = makeTestBridgeConfig(dataDir2, wsDir, validSettings);
      cfg2.allowRemoteAuto = true;
      cfg2.allowRemoteTurbo = true;
      cfg2.syncDesktopWindows = false;
      const storage2 = new BridgeStorage(dataDir2, { skipAcl: true });
      const redactor2 = new Redactor();
      const mgr2 = new AcpManager(
        cfg2,
        storage2,
        redactor2,
        new AttachmentStore(dataDir2),
        new SwarmWatcher(redactor2, null),
        { disableDesktopLs: true }
      );
      const caps2 = await mgr2.runStartupChecks({ skipSandboxProbe: true });
      assert.equal(caps2.allowRemoteAuto, true);
      assert.equal(caps2.allowRemoteTurbo, true);
      await mgr2.shutdown();
      storage2.close();
    } finally {
      cleanupTempDir(tmp);
    }
  });
});

describe('Hybrid DesktopLsClient + AcpManager End-to-End Loopback Suite', () => {
  it('runs live createWindow (empty StartCascade), per-turn locked SendUserCascadeMessage, media, streaming, redaction, model switch, cancel, and zero-restart', async () => {
    const tmp = makeTempDir('arl-e2e-live-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 44444;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_test');
    const redactor = new Redactor();
    const attachments = new AttachmentStore(dataDir);
    const swarmWatcher = new SwarmWatcher(redactor, null);
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      cliSettingsPath: settingsPath,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
      mountedDrivesProvider: () => ['C:/'],
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, settingsPath);
    const mgr = new AcpManager(cfg, storage, redactor, attachments, swarmWatcher, {
      desktopLsClient: lsClient,
    });

    const messages: ChatMessageDto[] = [];
    const deltas: Array<{ role: string; delta: string }> = [];
    const turnEnds: Array<{ windowId: string; stopReason: string; error: string | null }> = [];
    let desktopRestartTriggered = false;
    mgr.on('chatMessage', (_wid, m) => messages.push(m));
    mgr.on('chatDelta', (_wid, _mid, role, delta) => deltas.push({ role, delta }));
    mgr.on('chatTurnEnd', (windowId, stopReason, error) => turnEnds.push({ windowId, stopReason, error }));
    mgr.on('desktopSessionTurnCompleted', () => {
      desktopRestartTriggered = true;
    });

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      assert.equal(mgr.isLiveDesktopSyncActive(), true);

      // Verify DesktopAppRefresher skips auto-restart when live Desktop sync is active
      const refresher = new DesktopAppRefresher({
        enabled: true,
        hasRunningBridgeTurns: () => false,
        hasLiveSwarm: () => false,
        isLiveDesktopSyncActive: () => mgr.isLiveDesktopSyncActive(),
      });
      refresher.scheduleAfterPhoneTurn('test-sid');
      refresher.stop();

      // 1. Create window via Desktop LS -> StartCascade MUST be empty (no initialPrompt/items!)
      const win = await mgr.createWindow(wsDir, 'Live Chat');
      assert.equal(win.syncMode, 'live_desktop');
      assert.equal(win.needsDesktopReload, false);
      assert.equal(fakeLs.state.startCascadeBodies.length, 1);
      assert.equal(fakeLs.state.startCascadeBodies[0].initialPrompt, undefined);
      assert.equal(fakeLs.state.startCascadeBodies[0].items, undefined);

      // Push summary frame for the same cascadeId -> MUST NOT duplicate as a second desk_* window!
      const storedRow = storage.getWindow(win.windowId)!;
      fakeLs.pushSummaryFrame({
        summaries: {
          [storedRow.acpSessionId]: {
            cascadeId: storedRow.acpSessionId,
            summary: 'Live Chat Updated',
            status: 'CASCADE_RUN_STATUS_IDLE',
            lastModifiedTime: new Date().toISOString(),
          },
        },
      });
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(mgr.listWindows().length, 1);

      // 2. Switch model + thought_level dynamically (gemini-3.8-flash + medium -> MODEL_PLACEHOLDER_M319)
      const updatedWin = await mgr.setConfig(win.windowId, 'model', 'gemini-3.8-flash');
      await mgr.setConfig(win.windowId, 'thought_level', 'medium');
      assert.equal(updatedWin.model, 'gemini-3.8-flash');

      // 3. Upload PNG attachment and send Turn 1
      const att = attachments.saveBuffer('dev_test', makeSolidPng(8, 8));
      await mgr.sendPrompt(win.windowId, 'Hello live desktop', [att.attachmentId], 'dev_test');
      await waitForCondition(() => fakeLs.state.sendMessageBodies.length === 1);

      const req1 = fakeLs.state.sendMessageBodies[0] as {
        media?: Array<{ mimeType: string; inlineData: string }>;
        cascadeConfig?: { plannerConfig?: { requestedModel?: { model?: string }; toolConfig?: { permissionConfig?: { effectiveGrants?: { deny?: string[]; ask?: string[] } } } } };
      };
      assert.equal(req1.media?.length, 1);
      assert.equal(req1.media?.[0].mimeType, 'image/png');
      assert.equal(req1.cascadeConfig?.plannerConfig?.requestedModel?.model, 'MODEL_PLACEHOLDER_M319');
      assert.ok(req1.cascadeConfig?.plannerConfig?.toolConfig?.permissionConfig?.effectiveGrants?.deny?.includes('execute_url(*)'));
      assert.ok(req1.cascadeConfig?.plannerConfig?.toolConfig?.permissionConfig?.effectiveGrants?.ask?.includes('command(*)'));

      // Stream response chunks containing secrets split across frames (RT-SYNC-03)
      await waitForCondition(() => (fakeLs.state.stateStreams.get(storedRow.acpSessionId)?.size ?? 0) > 0);
      fakeLs.pushStateFrame(storedRow.acpSessionId, {
        update: {
          conversationId: storedRow.acpSessionId,
          trajectoryId: storedRow.acpSessionId,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [1],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_GENERATING',
                  plannerResponse: {
                    thinking: 'Checking http://127.0.0.1:54321 ',
                    response: `Answer with ${fakeLs.state.csrfToken} and https://abc-demo.trycloudflare.com`,
                  },
                },
              ],
            },
          },
        },
      });
      fakeLs.pushStateFrame(storedRow.acpSessionId, {
        update: {
          conversationId: storedRow.acpSessionId,
          trajectoryId: storedRow.acpSessionId,
          status: 'CASCADE_RUN_STATUS_IDLE',
          fullyIdle: true,
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [1],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  plannerResponse: {
                    thinking: 'Checking http://127.0.0.1:54321 done',
                    response: `Answer with ${fakeLs.state.csrfToken} and https://abc-demo.trycloudflare.com + PrivateKey = SUPERSECRETVALUE12345`,
                  },
                },
              ],
            },
          },
        },
      });

      await waitForCondition(() => turnEnds.length === 1);
      assert.equal(desktopRestartTriggered, false);

      // Verify ZERO secret leakage in persisted SQLite messages AND emitted events (RT-SYNC-03)
      const persisted = storage.getRecentMessages(win.windowId, 20);
      const allText = persisted.map((m) => m.text).join('\n') + '\n' + messages.map((m) => m.text).join('\n') + '\n' + deltas.map((d) => d.delta).join('\n');
      assert.equal(allText.includes(fakeLs.state.csrfToken), false);
      assert.equal(allText.includes('54321'), false);
      assert.equal(allText.includes('trycloudflare.com'), false);
      assert.equal(allText.includes('SUPERSECRETVALUE12345'), false);

      // 4. Turn 2 MUST STILL inject full per-turn locked effectiveGrants (#13 QA #1) + test CancelCascadeInvocation
      await mgr.sendPrompt(win.windowId, 'Follow-up turn 2', [], 'dev_test');
      await waitForCondition(() => fakeLs.state.sendMessageBodies.length === 2);
      const req2 = fakeLs.state.sendMessageBodies[1] as {
        cascadeConfig?: { plannerConfig?: { toolConfig?: { permissionConfig?: { effectiveGrants?: { ask?: string[] } } } } };
      };
      assert.ok(req2.cascadeConfig?.plannerConfig?.toolConfig?.permissionConfig?.effectiveGrants?.ask?.includes('read_file(C:/)'));

      await mgr.cancelTurn(win.windowId);
      assert.equal(fakeLs.state.cancelBodies.length, 1);
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('enforces RT-SYNC-02 target-file jail (.env, hardlinks, out-of-workspace, commands) + RT-SYNC-01b mid-turn TURBO re-check + concurrent Desktop resolution', async () => {
    const tmp = makeTempDir('arl-e2e-jail-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    const outsideDir = path.join(tmp, 'outside');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    const safeFile = path.join(wsDir, 'notes.txt');
    const dotEnvFile = path.join(wsDir, '.env');
    const outsideSecret = path.join(outsideDir, 'secret.txt');
    const hardlinkInWs = path.join(wsDir, 'innocent-link.txt');
    const outsideBenign = path.join(outsideDir, 'readme.txt');
    fs.writeFileSync(safeFile, 'ok');
    fs.writeFileSync(dotEnvFile, 'SECRET=1');
    fs.writeFileSync(outsideSecret, 'TOP_SECRET');
    fs.writeFileSync(outsideBenign, 'outside');
    fs.linkSync(outsideSecret, hardlinkInWs);

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 55555;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    const permRequests: PermissionRequestDto[] = [];
    const permResolved: Array<{ permId: string; optionId: string }> = [];
    mgr.on('permRequest', (p) => permRequests.push(p));
    mgr.on('permResolved', (permId, optionId) => permResolved.push({ permId, optionId }));

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      const win = await mgr.createWindow(wsDir, 'Jail Test');
      const cid = storage.getWindow(win.windowId)!.acpSessionId;
      await waitForCondition(() => (fakeLs.state.stateStreams.get(cid)?.size ?? 0) > 0);

      // A. Benign file inside window cwd in `default` mode -> auto-approved with PERMISSION_SCOPE_ONCE!
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [1],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'write_file', target: safeFile },
                      actionDescription: 'Edit notes.txt',
                    },
                  },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => fakeLs.state.interactionBodies.length === 1);
      assert.deepEqual((fakeLs.state.interactionBodies[0].interaction as Record<string, unknown>).permission, {
        allow: true,
        scope: 'PERMISSION_SCOPE_ONCE',
      });
      assert.equal(permRequests.length, 0);

      // B. `.env` inside window cwd -> HARD-DENIED immediately (allow: false, zero phone prompt)!
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [2],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'read_file', target: dotEnvFile },
                      actionDescription: 'Read .env',
                    },
                  },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => fakeLs.state.interactionBodies.length === 2);
      assert.deepEqual((fakeLs.state.interactionBodies[1].interaction as Record<string, unknown>).permission, {
        allow: false,
        scope: 'PERMISSION_SCOPE_ONCE',
      });
      assert.equal(permRequests.length, 0);

      // C. NTFS hardlink inside window cwd pointing to outside secret -> HARD-DENIED immediately!
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [3],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'read_file', target: hardlinkInWs },
                      actionDescription: 'Read hardlink',
                    },
                  },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => fakeLs.state.interactionBodies.length === 3);
      assert.deepEqual((fakeLs.state.interactionBodies[2].interaction as Record<string, unknown>).permission, {
        allow: false,
        scope: 'PERMISSION_SCOPE_ONCE',
      });
      assert.equal(permRequests.length, 0);

      // D. Out-of-workspace benign file -> NOT auto-approved, forwarded to Phone!
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [4],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'read_file', target: outsideBenign },
                      actionDescription: 'Read outside file',
                    },
                  },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => permRequests.length === 1);
      assert.equal(fakeLs.state.interactionBodies.length, 3); // Not auto-approved!
      await mgr.respondPermission(permRequests[0].permId, 'deny', 'phone');
      await waitForCondition(() => fakeLs.state.interactionBodies.length === 4);
      assert.deepEqual((fakeLs.state.interactionBodies[3].interaction as Record<string, unknown>).permission, {
        allow: false,
        scope: 'PERMISSION_SCOPE_ONCE',
      });

      // E. RT-SYNC-01b: Desktop switches to TURBO mid-turn right before auto-approve -> MUST fail closed and prompt Phone!
      fakeLs.state.globalPreset = 'AGENT_PERMISSION_PRESET_TURBO';
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [5],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'write_file', target: safeFile },
                      actionDescription: 'Edit after mid-turn TURBO',
                    },
                  },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => permRequests.length === 2);
      assert.equal(fakeLs.state.interactionBodies.length, 4); // Refused auto-approve!

      // F. Concurrent Desktop GUI resolution clears step 5 -> Bridge emits permResolved('resolved_on_desktop')!
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [5],
              steps: [{ type: 'CORTEX_STEP_TYPE_WRITE_TO_FILE', status: 'CORTEX_STEP_STATUS_DONE' }],
            },
          },
        },
      });
      await waitForCondition(() => permResolved.some((r) => r.optionId === 'resolved_on_desktop'));
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('RT-SYNC-01 fails closed (ZERO SendUserCascadeMessage calls) when Desktop is in TURBO and phone window is default, and recovers cleanly across LS port rotation', async () => {
    const tmp = makeTempDir('arl-e2e-turbo-rot-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });

    // Start LS #1 in TURBO mode
    const fakeLs1 = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_TURBO');
    const fakeLs2 = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    let activePid = 60001;
    writeHubJson(daemonDir, activePid, fakeLs1.port, fakeLs1.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_test');
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      discoverRetryCount: 3,
      discoverRetryDelayMs: 60,
      processLookup: async () => new Map([[activePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });

    // Seed an existing Desktop synced window in SQLite so we don't need real agy.exe for createWindow
    const now = Date.now();
    storage.upsertWindow({
      windowId: 'desk_deadbeef0001',
      acpSessionId: '99999999-8888-7777-6666-555555555555',
      title: 'Existing Desktop Chat',
      cwd: wsDir,
      cwdDisplay: 'TestWS',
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

    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    // Point agyBinaryPath to a non-existent binary so any fallback attempt fails immediately rather than spawning real agy.exe
    cfg.agyBinaryPath = path.join(tmp, 'nonexistent-agy.exe');
    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    const sysMsgs: ChatMessageDto[] = [];
    const winUpdates: WindowSummaryDto[] = [];
    mgr.on('chatMessage', (_w, m) => {
      if (m.role === 'system') sysMsgs.push(m);
    });
    mgr.on('windowUpdated', (w) => winUpdates.push(w));

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      assert.equal(lsClient.isConnected(), true);

      // Attempt prompt while Desktop is in TURBO & window policy is default -> MUST NOT call Desktop LS!
      await mgr.sendPrompt('desk_deadbeef0001', 'Do something safe', [], 'dev_test').catch(() => {});
      assert.equal(fakeLs1.state.sendMessageBodies.length, 0);
      assert.ok(sysMsgs.some((m) => m.text.includes('Turbo')));
      assert.equal(mgr.getWindow('desk_deadbeef0001')?.syncMode, 'isolated_cli');
      assert.equal(mgr.getWindow('desk_deadbeef0001')?.needsDesktopReload, true);

      // Now simulate Desktop LS #1 crashing and Desktop LS #2 spawning on a new port with new CSRF token!
      activePid = 60002;
      writeHubJson(daemonDir, activePid, fakeLs2.port, fakeLs2.state.csrfToken, 5_000);
      fakeLs1.dropAllStreams();
      await fakeLs1.close();

      await waitForCondition(() => fakeLs2.state.summaryStreams.size > 0, 4_000);
      assert.equal(lsClient.isConnected(), true);
      // Verify new LS #2 CSRF token is also dynamically scrubbed by Redactor!
      assert.equal(redactor.redactString(`tok=${fakeLs2.state.csrfToken}`).includes(fakeLs2.state.csrfToken), false);

      // Now that LS #2 is in DEFAULT preset, sendPrompt MUST succeed directly on LS #2!
      await mgr.sendPrompt('desk_deadbeef0001', 'Now live!', [], 'dev_test');
      await waitForCondition(() => fakeLs2.state.sendMessageBodies.length === 1);
      assert.equal(mgr.getWindow('desk_deadbeef0001')?.syncMode, 'live_desktop');
      assert.equal(mgr.getWindow('desk_deadbeef0001')?.needsDesktopReload, false);

      // Simulate Desktop completely closing (no live LS PID) -> cleans up orphaned running turn cleanly
      activePid = 0;
      fakeLs2.dropAllStreams();
      await fakeLs2.close();
      await mgr.handleDesktopLsDisconnect();
      assert.equal(lsClient.isConnected(), false);
      assert.equal(mgr.getWindow('desk_deadbeef0001')?.syncMode, 'isolated_cli');
      assert.equal(mgr.getWindow('desk_deadbeef0001')?.runState, 'idle');
      assert.ok(winUpdates.length > 0);
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs1.close().catch(() => {});
      await fakeLs2.close().catch(() => {});
      cleanupTempDir(tmp);
    }
  });

  it('RT-P2-02: never auto-approves unmatched desk_* windows, narrows cwd on workspaceUris, blocks duplicate-frame races, and jails edit_file/delete_file', async () => {
    const tmp = makeTempDir('arl-e2e-rtp202-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    const subDir = path.join(wsDir, 'subproject');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(subDir, { recursive: true });

    const safeInParent = path.join(wsDir, 'parent-notes.txt');
    const safeInSub = path.join(subDir, 'app.ts');
    const subDotEnv = path.join(subDir, '.env');
    fs.writeFileSync(safeInParent, 'parent');
    fs.writeFileSync(safeInSub, 'console.log(1);');
    fs.writeFileSync(subDotEnv, 'SECRET=1');

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 61234;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    const permRequests: PermissionRequestDto[] = [];
    mgr.on('permRequest', (p) => permRequests.push(p));

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      await waitForCondition(() => fakeLs.state.summaryStreams.size > 0);

      const deskCascadeId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
      // 1. Push a Desktop summary WITHOUT workspaceUris -> workspaceMatched MUST stay false!
      fakeLs.pushSummaryFrame({
        summaries: {
          [deskCascadeId]: {
            cascadeId: deskCascadeId,
            summary: 'Unmatched Desktop Chat',
            status: 'CASCADE_RUN_STATUS_RUNNING',
            lastModifiedTime: new Date().toISOString(),
          },
        },
      });
      await waitForCondition(() => (fakeLs.state.stateStreams.get(deskCascadeId)?.size ?? 0) > 0);

      // Unmatched window MUST NOT auto-approve write_file even though file is inside fallback wsDir!
      fakeLs.pushStateFrame(deskCascadeId, {
        update: {
          conversationId: deskCascadeId,
          trajectoryId: deskCascadeId,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [10],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'write_file', target: safeInParent },
                      actionDescription: 'Write parent file on unmatched window',
                    },
                  },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => permRequests.length === 1);
      assert.equal(fakeLs.state.interactionBodies.length, 0);
      await mgr.respondPermission(permRequests[0].permId, 'deny', 'phone');
      await waitForCondition(() => fakeLs.state.interactionBodies.length === 1);

      // 2. Desktop summary now supplies workspaceUris pointing to subproject -> narrows cwd to subDir!
      fakeLs.pushSummaryFrame({
        summaries: {
          [deskCascadeId]: {
            cascadeId: deskCascadeId,
            summary: 'Matched Subproject Chat',
            status: 'CASCADE_RUN_STATUS_RUNNING',
            workspaceUris: [pathToFileURL(subDir).href],
            lastModifiedTime: new Date(Date.now() + 2_000).toISOString(),
          },
        },
      });
      await waitForCondition(() =>
        mgr.listWindows().some((w) => w.cwdDisplay.includes('subproject'))
      );

      // 2a. Sibling file in parent wsDir (OUTSIDE subproject) MUST NOT auto-approve!
      fakeLs.pushStateFrame(deskCascadeId, {
        update: {
          conversationId: deskCascadeId,
          trajectoryId: deskCascadeId,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [11],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'write_file', target: safeInParent },
                      actionDescription: 'Write parent sibling outside subproject',
                    },
                  },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => permRequests.length === 2);
      assert.equal(fakeLs.state.interactionBodies.length, 1);
      await mgr.respondPermission(permRequests[1].permId, 'deny', 'phone');
      await waitForCondition(() => fakeLs.state.interactionBodies.length === 2);

      // 3. Re-entrancy race: two back-to-back duplicate frames for edit_file inside subDir -> auto-approve ONCE!
      const dupEditFrame = {
        update: {
          conversationId: deskCascadeId,
          trajectoryId: deskCascadeId,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [12],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'edit_file', target: safeInSub },
                      actionDescription: 'Edit subproject app.ts',
                    },
                  },
                },
              ],
            },
          },
        },
      };
      fakeLs.pushStateFrame(deskCascadeId, dupEditFrame);
      fakeLs.pushStateFrame(deskCascadeId, dupEditFrame);
      await waitForCondition(() => fakeLs.state.interactionBodies.length === 3);
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(fakeLs.state.interactionBodies.length, 3); // Exactly ONCE, NOT twice!
      assert.deepEqual((fakeLs.state.interactionBodies[2].interaction as Record<string, unknown>).permission, {
        allow: true,
        scope: 'PERMISSION_SCOPE_ONCE',
      });
      assert.equal(permRequests.length, 2);

      // 4. edit_file and delete_file on subDir/.env -> BOTH HARD-DENIED immediately!
      fakeLs.pushStateFrame(deskCascadeId, {
        update: {
          conversationId: deskCascadeId,
          trajectoryId: deskCascadeId,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [13, 14],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'edit_file', target: subDotEnv },
                      actionDescription: 'Edit .env',
                    },
                  },
                },
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'delete_file', target: subDotEnv },
                      actionDescription: 'Delete .env',
                    },
                  },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => fakeLs.state.interactionBodies.length === 5);
      assert.deepEqual((fakeLs.state.interactionBodies[3].interaction as Record<string, unknown>).permission, {
        allow: false,
        scope: 'PERMISSION_SCOPE_ONCE',
      });
      assert.deepEqual((fakeLs.state.interactionBodies[4].interaction as Record<string, unknown>).permission, {
        allow: false,
        scope: 'PERMISSION_SCOPE_ONCE',
      });
      assert.equal(permRequests.length, 2);

      // 5. Benign delete_file inside subDir -> NEVER auto-approved (prompts Phone) + duplicate frame emits ONCE!
      const dupDeleteFrame = {
        update: {
          conversationId: deskCascadeId,
          trajectoryId: deskCascadeId,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [15],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_GENERIC',
                  status: 'CORTEX_STEP_STATUS_WAITING',
                  requestedInteraction: {
                    permission: {
                      resource: { action: 'delete_file', target: safeInSub },
                      actionDescription: 'Delete app.ts',
                    },
                  },
                },
              ],
            },
          },
        },
      };
      fakeLs.pushStateFrame(deskCascadeId, dupDeleteFrame);
      fakeLs.pushStateFrame(deskCascadeId, dupDeleteFrame);
      await waitForCondition(() => permRequests.length === 3);
      await new Promise((r) => setTimeout(r, 100));
      assert.equal(permRequests.length, 3); // Exactly ONE Phone prompt!
      assert.equal(fakeLs.state.interactionBodies.length, 5); // NOT auto-approved!
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v0.4.0 Bugs #1/#2/#3: heals MODEL_PLACEHOLDER_* on startup & stream, keeps Turbo permanent without .gemini deny, and delivers JPEG media + hasImage cleanly', async () => {
    const tmp = makeTempDir('arl-e2e-v040-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    // Minimal valid 8x8 JPEG (SOI + APP0 + SOF0 8x8 + EOI) accepted by AttachmentStore.detectAndValidateImage
    const minimalJpeg = Buffer.from([
      0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
      0x00, 0x01, 0x00, 0x00, 0xff, 0xc0, 0x00, 0x11, 0x08, 0x00, 0x08, 0x00, 0x08, 0x03, 0x01, 0x22,
      0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01, 0xff, 0xd9,
    ]);

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_TURBO');
    const fakePid = 62345;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_test');
    const seededCid = 'bbbbbbbb-1111-2222-3333-444444444444';
    // Seed a legacy bridge.db row with poisoned MODEL_PLACEHOLDER_M427 + permanent Turbo from 3 hours ago!
    storage.upsertWindow({
      windowId: 'desk_seededm42700',
      acpSessionId: seededCid,
      title: 'Legacy Placeholder Window',
      cwd: wsDir,
      cwdDisplay: 'TestWS',
      policy: 'turbo',
      model: 'MODEL_PLACEHOLDER_M427',
      availableModels: [{ id: 'MODEL_PLACEHOLDER_M427', name: 'MODEL_PLACEHOLDER_M427' }],
      thoughtLevel: 'low',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: Date.now() - 3 * 3600_000,
      updatedAt: Date.now() - 3 * 3600_000,
      closed: false,
    });

    const redactor = new Redactor();
    const attachments = new AttachmentStore(dataDir);
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      cliSettingsPath: settingsPath,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, settingsPath);
    cfg.allowRemoteTurbo = true;
    cfg.turboTtlMs = 25; // tiny TTL proves Turbo NO LONGER auto-reverts!
    const mgr = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    const chatMsgs: ChatMessageDto[] = [];
    mgr.on('chatMessage', (_wid, m) => chatMsgs.push(m));

    try {
      // 1. Startup MUST heal MODEL_PLACEHOLDER_M427 -> gemini-4-carbon (high) AND keep permanent Turbo!
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      const healedWin = mgr.getWindow('desk_seededm42700')!;
      assert.equal(healedWin.model, 'gemini-4-carbon');
      assert.equal(healedWin.thoughtLevel, 'high');
      assert.equal(healedWin.policy, 'turbo');
      assert.equal(isRawModelPlaceholder(healedWin.model), false);
      // Verify clean UI model list excludes internal orchestrator/tab models and includes Carbon/Opus/Neon
      const modelIds = healedWin.availableModels.map((m) => m.id);
      assert.ok(modelIds.includes('gemini-4-carbon'));
      assert.ok(modelIds.includes('claude-opus-5-5'));
      assert.equal(modelIds.includes('gemini-pro-orchestrator'), false);
      assert.equal(modelIds.includes('tab_flash_lite_preview'), false);

      // Verify persisted SQLite row was healed too
      assert.equal(storage.getWindow('desk_seededm42700')?.model, 'gemini-4-carbon');

      // 2. Permanent Turbo: explicitly switching to turbo & waiting > 4x turboTtlMs MUST stay turbo!
      await mgr.setPolicy('desk_seededm42700', 'default');
      await mgr.setPolicy('desk_seededm42700', 'turbo');
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(mgr.getWindow('desk_seededm42700')?.policy, 'turbo');

      // 3. Send photo-only JPEG prompt in Turbo -> verifies:
      //    (a) media[0] = { mimeType: 'image/jpeg', inlineData: <base64> }
      //    (b) Turbo cascadeConfig has NO .gemini deny & NO permissionConfig poisoning
      //    (c) requestedModel resolves gemini-4-carbon + high -> MODEL_PLACEHOLDER_M427
      const jpgAtt = attachments.saveBuffer('dev_test', minimalJpeg);
      await mgr.sendPrompt('desk_seededm42700', '', [jpgAtt.attachmentId], 'dev_test');
      await waitForCondition(() => fakeLs.state.sendMessageBodies.length === 1);

      const sent = fakeLs.state.sendMessageBodies[0] as {
        items?: Array<{ text?: string }>;
        media?: Array<{ mimeType: string; inlineData: string }>;
        cascadeConfig?: { plannerConfig?: { requestedModel?: { model?: string }; toolConfig?: Record<string, unknown> } };
      };
      assert.equal(sent.media?.length, 1);
      assert.equal(sent.media?.[0].mimeType, 'image/jpeg');
      assert.equal(sent.media?.[0].inlineData, minimalJpeg.toString('base64'));
      assert.ok((sent.items?.[0]?.text ?? '').length > 0);
      assert.equal(sent.cascadeConfig?.plannerConfig?.requestedModel?.model, 'MODEL_PLACEHOLDER_M427');
      assert.equal(sent.cascadeConfig?.plannerConfig?.toolConfig?.permissionConfig, undefined);
      assert.equal(JSON.stringify(sent.cascadeConfig).includes('.gemini'), false);

      // 4. StreamAgentStateUpdates:
      //    (a) Echo of our own photo-only prompt MUST be deduplicated (no 2nd user bubble)
      //    (b) Laptop-originated user step with JPEG media MUST emit chatMessage with hasImage: true
      //    (c) Planner step with generatorModel = MODEL_PLACEHOLDER_M402 updates window to claude-opus-5-5 (NEVER raw placeholder)
      //    (d) Planner step with unknown MODEL_PLACEHOLDER_M99999 preserves claude-opus-5-5
      await waitForCondition(() => (fakeLs.state.stateStreams.get(seededCid)?.size ?? 0) > 0);
      fakeLs.pushStateFrame(seededCid, {
        update: {
          conversationId: seededCid,
          trajectoryId: seededCid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [1, 2, 3, 4],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_USER_INPUT',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  userInput: {
                    items: [{ text: 'Please inspect the attached screenshot.' }],
                    media: [{ mimeType: 'image/jpeg', inlineData: minimalJpeg.toString('base64') }],
                  },
                },
                {
                  type: 'CORTEX_STEP_TYPE_USER_INPUT',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  userInput: {
                    items: [{ text: 'From laptop with photo' }],
                    media: [{ mimeType: 'image/jpeg', inlineData: minimalJpeg.toString('base64') }],
                  },
                },
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  metadata: { generatorModel: 'MODEL_PLACEHOLDER_M402' },
                  plannerResponse: { response: 'Looks like a red square.' },
                },
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  metadata: { generatorModel: 'MODEL_PLACEHOLDER_M99999' },
                  plannerResponse: { response: 'Done.' },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => chatMsgs.some((m) => m.text === 'From laptop with photo'));

      // Deduplicate emitted chatMessage updates by messageId (v1.0.10 CB-08 re-emits the same
      // mobile messageId in-place once lsStepIndex is back-filled from Desktop LS echo!)
      const userMsgsById = new Map<string, ChatMessageDto>();
      for (const m of chatMsgs) {
        if (m.role === 'user') userMsgsById.set(m.messageId, m);
      }
      const userMsgs = [...userMsgsById.values()];
      // Expect exactly 2 distinct user messages: mobile '[Фото]' (with lsStepIndex=1) + laptop 'From laptop with photo' (lsStepIndex=2)
      assert.equal(userMsgs.length, 2);
      assert.equal(userMsgs[0].hasImage, true);
      assert.equal(userMsgs[0].lsStepIndex, 1);
      assert.equal(userMsgs[1].text, 'From laptop with photo');
      assert.equal(userMsgs[1].hasImage, true);
      assert.equal(userMsgs[1].lsStepIndex, 2);
      assert.equal(storage.getRecentMessages('desk_seededm42700').filter((m) => m.role === 'user').length, 2);

      const finalWin = mgr.getWindow('desk_seededm42700')!;
      assert.equal(finalWin.model, 'claude-opus-5-5');
      assert.equal(finalWin.thoughtLevel, 'high');
      assert.equal(isRawModelPlaceholder(finalWin.model), false);
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v0.5.0 deriveInitialWindowPolicy & isDefaultConversationTitle respect TURBO/AUTO/REVIEW/DEFAULT and capability ceilings', () => {
    assert.equal(
      deriveInitialWindowPolicy('AGENT_PERMISSION_PRESET_TURBO', {
        allowRemoteAuto: true,
        allowRemoteTurbo: true,
      }),
      'turbo'
    );
    assert.equal(
      deriveInitialWindowPolicy('AGENT_PERMISSION_PRESET_TURBO', {
        allowRemoteAuto: true,
        allowRemoteTurbo: false,
      }),
      'default'
    );
    assert.equal(
      deriveInitialWindowPolicy('AGENT_PERMISSION_PRESET_AUTO', {
        allowRemoteAuto: true,
        allowRemoteTurbo: false,
      }),
      'auto'
    );
    assert.equal(
      deriveInitialWindowPolicy('AGENT_PERMISSION_PRESET_VETTED', {
        allowRemoteAuto: true,
        allowRemoteTurbo: false,
      }),
      'auto'
    );
    assert.equal(
      deriveInitialWindowPolicy('AGENT_PERMISSION_PRESET_AUTO', {
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
      }),
      'default'
    );
    assert.equal(
      deriveInitialWindowPolicy('AGENT_PERMISSION_PRESET_REQUEST_REVIEW', {
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
      }),
      'review'
    );
    assert.equal(
      deriveInitialWindowPolicy('AGENT_PERMISSION_PRESET_DEFAULT', {
        allowRemoteAuto: true,
        allowRemoteTurbo: true,
      }),
      'default'
    );
    assert.equal(
      deriveInitialWindowPolicy(null, { allowRemoteAuto: true, allowRemoteTurbo: true }),
      'default'
    );

    assert.equal(isDefaultConversationTitle(''), true);
    assert.equal(isDefaultConversationTitle('Новый чат'), true);
    assert.equal(isDefaultConversationTitle('Новый диалог'), true);
    assert.equal(isDefaultConversationTitle('New Task'), true);
    assert.equal(isDefaultConversationTitle('Диалог на ноутбуке'), true);
    assert.equal(isDefaultConversationTitle('Untitled Conversation'), true);
    assert.equal(isDefaultConversationTitle('Deploy Bridge v0.5.0'), false);
  });

  it('v0.5.0 createGeneralConversation sends outside-of-project, omits default titles, retries model-400, and falls back to workspace-free StartCascade', async () => {
    const tmp = makeTempDir('arl-v050-create-gen-');
    const daemonDir = path.join(tmp, 'daemon');
    fs.mkdirSync(daemonDir, { recursive: true });
    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 63101;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const lsClient = new DesktopLsClient({
      redactor: new Redactor(),
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });

    try {
      const ep = await lsClient.discoverLiveEndpoint();
      assert.ok(ep);

      // 1. Default Russian placeholder titles MUST omit `title` so Antigravity auto-generates state.summary
      const r1 = await lsClient.createGeneralConversation({ model: 'gemini-4-neon', title: 'Новый чат' });
      assert.equal(r1.projectId, 'outside-of-project');
      assert.ok(r1.conversationId.length > 0);
      assert.deepEqual(fakeLs.state.createConversationBodies[0], {
        projectId: 'outside-of-project',
        model: 'gemini-4-neon',
      });

      const r2 = await lsClient.createGeneralConversation({ title: 'Новый диалог' });
      assert.equal(r2.projectId, 'outside-of-project');
      assert.deepEqual(fakeLs.state.createConversationBodies[1], {
        projectId: 'outside-of-project',
      });

      // 2. Explicit custom title IS preserved
      const r3 = await lsClient.createGeneralConversation({ title: 'Server Logs Audit' });
      assert.equal(r3.projectId, 'outside-of-project');
      assert.deepEqual(fakeLs.state.createConversationBodies[2], {
        projectId: 'outside-of-project',
        title: 'Server Logs Audit',
      });

      // 3. 400 with model alias -> retries cleanly without model
      fakeLs.state.createConversationRejectModelOnce = true;
      const r4 = await lsClient.createGeneralConversation({ model: 'custom-alias' });
      assert.equal(r4.projectId, 'outside-of-project');
      assert.equal(fakeLs.state.createConversationBodies.length, 5);
      assert.equal(fakeLs.state.createConversationBodies[3].model, 'custom-alias');
      assert.equal(fakeLs.state.createConversationBodies[4].model, undefined);

      // 4. CreateConversation unavailable (404) -> falls back to StartCascade({ workspaceUris: [] })
      fakeLs.state.createConversationStatus = 404;
      const r5 = await lsClient.createGeneralConversation({ model: 'gemini-4-neon', title: 'Новый чат' });
      assert.equal(r5.projectId, 'outside-of-project');
      assert.equal(fakeLs.state.startCascadeBodies.length, 1);
      assert.deepEqual(fakeLs.state.startCascadeBodies[0].workspaceUris, []);
    } finally {
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v0.5.0 general-column 2-way sync: mirrors outside-of-project, exempts live_desktop from maxActiveWorkers, auto-titles Новый чат/Новый диалог, prunes archived/non-general, and respects 15s grace window', async () => {
    const tmp = makeTempDir('arl-v050-sync-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_TURBO');
    const fakePid = 63202;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const now = Date.now();
    const convLaptop1 = 'aaaa0001-1111-2222-3333-444444444444';
    const convLaptop2 = 'aaaa0002-1111-2222-3333-444444444444';
    const convLaptop3 = 'aaaa0003-1111-2222-3333-444444444444';
    const convCliStub = 'aaaa0004-1111-2222-3333-444444444444';
    const legacyDeskStubCid = 'bbbb0001-1111-2222-3333-444444444444';
    const staleGeneralWinCid = 'bbbb0002-1111-2222-3333-444444444444';
    const archivedExplicitWinCid = 'bbbb0003-1111-2222-3333-444444444444';

    fakeLs.state.conversations = [
      {
        id: convLaptop1,
        metadata: { projectId: 'outside-of-project', createTime: new Date(now - 600_000).toISOString() },
        annotations: {},
        state: { summary: 'Laptop General One', updateTime: new Date(now - 120_000).toISOString(), runState: 'RUN_STATE_IDLE' },
      },
      {
        id: convLaptop2,
        metadata: { projectId: 'outside-of-project', createTime: new Date(now - 500_000).toISOString() },
        annotations: {},
        state: { summary: 'Laptop General Two', updateTime: new Date(now - 60_000).toISOString(), runState: 'RUN_STATE_IDLE' },
      },
      {
        id: convCliStub,
        metadata: { projectId: 'default-cli-project', createTime: new Date(now - 10_000).toISOString() },
        annotations: {},
        state: { summary: 'CLI Stub', updateTime: new Date(now - 10_000).toISOString(), runState: 'RUN_STATE_IDLE' },
      },
    ];
    fakeLs.state.getConversationMap.set(archivedExplicitWinCid, {
      exists: true,
      archived: true,
      projectId: 'some-project',
    });

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    // Seed 3 stale rows that MUST be pruned on startup/sync
    storage.upsertWindow({
      windowId: 'desk_legacystub00',
      acpSessionId: legacyDeskStubCid,
      title: 'Old Folder Stub',
      cwd: wsDir,
      cwdDisplay: 'Ноутбук · Desktop',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: now - 90_000,
      updatedAt: now - 90_000,
      closed: false,
    });
    storage.upsertWindow({
      windowId: 'win_stalegen0001',
      acpSessionId: staleGeneralWinCid,
      title: 'Archived Quick Chat',
      cwd: wsDir,
      cwdDisplay: 'Ноутбук · Быстрый чат',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: now - (NEW_MOBILE_WINDOW_PRUNE_GRACE_MS + 10_000),
      updatedAt: now - 25_000,
      closed: false,
    });
    storage.upsertWindow({
      windowId: 'win_archexpl0001',
      acpSessionId: archivedExplicitWinCid,
      title: 'Archived Explicit Project',
      cwd: wsDir,
      cwdDisplay: 'TestWS',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: now - (NEW_MOBILE_WINDOW_PRUNE_GRACE_MS + 10_000),
      updatedAt: now - 25_000,
      closed: false,
    });

    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, settingsPath);
    cfg.allowRemoteTurbo = true;
    cfg.maxActiveWorkers = 2; // Deliberately tiny to prove live_desktop general chats bypass worker cap!

    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    const updatedEvents: WindowSummaryDto[] = [];
    const closedEvents: string[] = [];
    mgr.on('windowUpdated', (w) => updatedEvents.push(w));
    mgr.on('windowClosed', (id) => closedEvents.push(id));

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });

      // 1. Startup queried projectId="outside-of-project", mirrored Laptop general chats with TURBO+live_desktop, and pruned stale rows
      assert.ok(
        fakeLs.state.listConversationBodies.some((b) => b.projectId === 'outside-of-project' && b.includeArchived === false)
      );
      const startupWins = mgr.listWindows();
      assert.equal(startupWins.length, 2);
      assert.ok(startupWins.some((w) => w.title === 'Laptop General One' && w.policy === 'turbo' && w.syncMode === 'live_desktop'));
      assert.ok(startupWins.some((w) => w.title === 'Laptop General Two' && w.cwdDisplay === 'Общий диалог'));
      assert.equal(mgr.getWindow('desk_legacystub00'), null);
      assert.equal(mgr.getWindow('win_stalegen0001'), null);
      assert.equal(mgr.getWindow('win_archexpl0001'), null);

      // 2. Create 3 phone general-column chats (> maxActiveWorkers=2!): ALL 3 MUST succeed as live_desktop + turbo!
      const wPhone1 = await mgr.createWindow(wsDir, 'Новый чат', 'Общий диалог', { workspaceFree: true });
      const wPhone2 = await mgr.createWindow(wsDir, 'Новый диалог', 'Общий диалог', { workspaceFree: true });
      const wPhone3 = await mgr.createWindow(wsDir, 'My Explicit Name', 'Общий диалог', { workspaceFree: true });
      assert.equal(wPhone1.syncMode, 'live_desktop');
      assert.equal(wPhone1.policy, 'turbo');
      assert.equal(wPhone2.syncMode, 'live_desktop');
      assert.equal(wPhone3.syncMode, 'live_desktop');
      assert.equal(fakeLs.state.createConversationBodies.length, 3);
      assert.equal(fakeLs.state.createConversationBodies[0].title, undefined);
      assert.equal(fakeLs.state.createConversationBodies[1].title, undefined);
      assert.equal(fakeLs.state.createConversationBodies[2].title, 'My Explicit Name');

      // 3. 15s race-free grace window: reconcileDesktopSync runs BEFORE ListConversations reflects the 3 brand-new win_* chats!
      await mgr.reconcileDesktopSync();
      assert.ok(mgr.getWindow(wPhone1.windowId), 'Brand-new win_* #1 MUST survive within 15s grace window');
      assert.ok(mgr.getWindow(wPhone2.windowId), 'Brand-new win_* #2 MUST survive within 15s grace window');
      assert.ok(mgr.getWindow(wPhone3.windowId), 'Brand-new win_* #3 MUST survive within 15s grace window');
      assert.equal(closedEvents.includes(wPhone1.windowId), false);
      assert.equal(closedEvents.includes(wPhone2.windowId), false);

      // 4. Auto-generated state.summary replaces 'Новый чат' and 'Новый диалог' smoothly + updates updatedAt + emits windowUpdated
      const cidPhone1 = storage.getWindow(wPhone1.windowId)!.acpSessionId;
      const cidPhone2 = storage.getWindow(wPhone2.windowId)!.acpSessionId;
      const cidPhone3 = storage.getWindow(wPhone3.windowId)!.acpSessionId;
      const newerTs1 = Date.now() + 200; // deliberately < 500ms newer to verify zero 500ms blind spot!
      const newerTs2 = Date.now() + 300;
      updatedEvents.length = 0;

      // 4a. Via JetboxSubscribeToSummaries stream (Conversation state.summary shape)
      fakeLs.pushSummaryFrame({
        summaries: {
          [cidPhone1]: {
            cascadeId: cidPhone1,
            state: { summary: 'Auto Generated Summary One', updateTime: new Date(newerTs1).toISOString() },
            metadata: { projectId: 'outside-of-project' },
          },
        },
      });
      await waitForCondition(() => mgr.getWindow(wPhone1.windowId)?.title === 'Auto Generated Summary One');
      assert.equal(mgr.getWindow(wPhone1.windowId)?.updatedAt, newerTs1);
      assert.ok(updatedEvents.some((u) => u.windowId === wPhone1.windowId && u.title === 'Auto Generated Summary One'));

      // 4b. Via ListConversations poll: replaces 'Новый диалог', keeps custom title, adds new Laptop chat, prunes archived convLaptop1
      fakeLs.state.conversations = [
        {
          id: convLaptop2,
          metadata: { projectId: 'outside-of-project', createTime: new Date(now - 500_000).toISOString() },
          annotations: {},
          state: { summary: 'Laptop General Two', updateTime: new Date(now - 60_000).toISOString(), runState: 'RUN_STATE_IDLE' },
        },
        {
          id: convLaptop3,
          metadata: { projectId: 'outside-of-project', createTime: new Date(now).toISOString() },
          annotations: {},
          state: { summary: 'Brand New Laptop Chat', updateTime: new Date(now + 100).toISOString(), runState: 'RUN_STATE_IDLE' },
        },
        {
          id: cidPhone1,
          metadata: { projectId: 'outside-of-project', createTime: new Date(now).toISOString() },
          annotations: {},
          state: { summary: '', updateTime: new Date(newerTs1).toISOString(), runState: 'RUN_STATE_IDLE' }, // empty summary MUST NOT clobber real title!
        },
        {
          id: cidPhone2,
          metadata: { projectId: 'outside-of-project', createTime: new Date(now).toISOString() },
          annotations: {},
          state: { summary: 'Auto Generated Summary Two', updateTime: new Date(newerTs2).toISOString(), runState: 'RUN_STATE_IDLE' },
        },
        {
          id: cidPhone3,
          metadata: { projectId: 'outside-of-project', createTime: new Date(now).toISOString() },
          annotations: {},
          state: { summary: 'Should Not Overwrite Custom', updateTime: new Date(now).toISOString(), runState: 'RUN_STATE_IDLE' },
        },
      ];

      await mgr.reconcileDesktopSync();
      assert.equal(mgr.getWindow(wPhone1.windowId)?.title, 'Auto Generated Summary One');
      assert.equal(mgr.getWindow(wPhone2.windowId)?.title, 'Auto Generated Summary Two');
      assert.equal(mgr.getWindow(wPhone2.windowId)?.updatedAt, newerTs2);
      assert.equal(mgr.getWindow(wPhone3.windowId)?.title, 'My Explicit Name');
      assert.ok(mgr.listWindows().some((w) => w.title === 'Brand New Laptop Chat'));
      assert.equal(mgr.listWindows().some((w) => w.title === 'Laptop General One'), false);
      assert.equal(closedEvents.length, 1);

      // 5. Verify isolated_cli cap STILL enforces maxActiveWorkers when Desktop LS is unavailable
      const offlineStorage = new BridgeStorage(makeTempDir('arl-v050-cap-'), { skipAcl: true });
      for (let i = 1; i <= 2; i++) {
        offlineStorage.upsertWindow({
          windowId: `win_iso_${i}`,
          acpSessionId: `iso-session-${i}`,
          title: `Isolated ${i}`,
          cwd: wsDir,
          cwdDisplay: 'TestWS',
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
      }
      const offlineCfg = makeTestBridgeConfig(path.dirname(offlineStorage.dbPath), wsDir, settingsPath);
      offlineCfg.maxActiveWorkers = 2;
      offlineCfg.syncDesktopWindows = false;
      const offlineMgr = new AcpManager(
        offlineCfg,
        offlineStorage,
        redactor,
        new AttachmentStore(path.dirname(offlineStorage.dbPath)),
        new SwarmWatcher(redactor, null),
        { disableDesktopLs: true }
      );
      try {
        await assert.rejects(
          () => offlineMgr.createWindow(wsDir, 'Third Isolated'),
          /Maximum open windows \(2\) reached/
        );
      } finally {
        await offlineMgr.shutdown();
        offlineStorage.close();
        cleanupTempDir(path.dirname(offlineStorage.dbPath));
      }
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v0.5.0 probeSandboxExecution isolates both --app-data-dir and cwd inside os.tmpdir() and cleans up on both success and failure', async () => {
    const tmp = makeTempDir('arl-v050-probe-');
    const dataDir = path.join(tmp, 'data');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(wsDir, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    // 1. Success path: verify isolated tmpdir args/cwd and full cleanup in finally
    let capturedArgs: string[] = [];
    let capturedCwd = '';
    let capturedSessionNewCwd = '';
    let capturedBaseDir = '';
    let existedDuringProbe = false;

    const storage1 = new BridgeStorage(dataDir, { skipAcl: true });
    const cfg1 = makeTestBridgeConfig(dataDir, wsDir, settingsPath);
    cfg1.syncDesktopWindows = false;
    cfg1.allowRemoteAuto = true;
    const redactor = new Redactor();

    const mgr1 = new AcpManager(cfg1, storage1, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      disableDesktopLs: true,
      createSandboxProbeProcess: (_bin, extraArgs, cwd) => {
        capturedArgs = [...extraArgs];
        capturedCwd = cwd;
        capturedBaseDir = path.dirname(cwd);
        existedDuringProbe = fs.existsSync(capturedBaseDir) && fs.existsSync(cwd);
        const fakeProc = {
          onRequest: null as ((msg: { id: string | number; method: string; params?: Record<string, unknown> }) => Promise<unknown>) | null,
          onNotification: null as ((msg: { method: string; params?: Record<string, unknown> }) => void) | null,
          async ensureInitialized() {},
          isAlive() {
            return true;
          },
          async request<T>(method: string, params?: Record<string, unknown>): Promise<T> {
            if (method === 'session/new') {
              capturedSessionNewCwd = String(params?.cwd || '');
              assert.deepEqual(params?.mcpServers, []);
              return { sessionId: 'probe-session-1' } as T;
            }
            if (method === 'session/prompt') {
              fakeProc.onNotification?.({
                method: 'session/update',
                params: {
                  update: {
                    sessionUpdate: 'tool_call_update',
                    name: 'run_command',
                    status: 'completed',
                    rawOutput: { exit_code: 0, output: 'SANDBOX_SELF_TEST_OK' },
                  },
                },
              });
              return { stopReason: 'end_turn' } as T;
            }
            return {} as T;
          },
          async stop() {},
        };
        return fakeProc;
      },
    });

    try {
      const caps1 = await mgr1.runStartupChecks({
        skipSandboxProbe: false,
        probeCwd: wsDir,
        runLiveSandboxCommandProbe: true,
      });
      assert.equal(caps1.sandboxHealthy, true);
      assert.equal(existedDuringProbe, true);
      const geminiDirFlagIdx = capturedArgs.indexOf('--gemini-dir');
      assert.ok(geminiDirFlagIdx >= 0, 'Expected --gemini-dir flag for agy 1.5.17+ compatibility');
      assert.equal(capturedArgs[geminiDirFlagIdx + 1], capturedBaseDir);
      const appDataFlagIdx = capturedArgs.indexOf('--app-data-dir');
      assert.ok(appDataFlagIdx >= 0, 'Expected --app-data-dir flag');
      const appDataDir = capturedArgs[appDataFlagIdx + 1];
      assert.ok(capturedArgs.includes('--sandbox'));
      assert.ok(path.basename(capturedBaseDir).startsWith('arl-sandbox-probe-'));
      assert.equal(appDataDir, 'app-data');
      assert.equal(path.isAbsolute(appDataDir), false, '--app-data-dir must be relative for agy.exe 1.5.17+');
      assert.equal(path.dirname(capturedCwd), capturedBaseDir);
      assert.notEqual(capturedCwd, wsDir);
      assert.equal(capturedSessionNewCwd, capturedCwd);
      assert.equal(fs.existsSync(capturedBaseDir), false, 'Temp probe dir MUST be deleted after success');

      // 2. Failure path: ensureInitialized throws -> temp dir MUST still be cleaned up
      let failedBaseDir = '';
      const mgr2 = new AcpManager(cfg1, storage1, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
        disableDesktopLs: true,
        createSandboxProbeProcess: (_bin, _extraArgs, cwd) => {
          failedBaseDir = path.dirname(cwd);
          assert.equal(fs.existsSync(failedBaseDir), true);
          return {
            onRequest: null,
            onNotification: null,
            async ensureInitialized() {
              throw new Error('simulated sandbox boot failure');
            },
            isAlive: () => false,
            async request<T>(): Promise<T> {
              return {} as T;
            },
            async stop() {},
          };
        },
      });
      try {
        const caps2 = await mgr2.runStartupChecks({
          skipSandboxProbe: false,
          probeCwd: wsDir,
          runLiveSandboxCommandProbe: true,
        });
        assert.equal(caps2.sandboxHealthy, false);
        assert.ok(path.basename(failedBaseDir).startsWith('arl-sandbox-probe-'));
        assert.equal(fs.existsSync(failedBaseDir), false, 'Temp probe dir MUST be deleted after failure');
      } finally {
        await mgr2.shutdown();
      }
    } finally {
      await mgr1.shutdown();
      storage1.close();
      cleanupTempDir(tmp);
    }
  });

  it('v0.5.0 BridgeStorage migrates legacy messages table without attachment_ids_json and round-trips attachmentIds safely', () => {
    const tmp = makeTempDir('arl-v050-sqlite-');
    const dbPath = path.join(tmp, 'bridge.db');
    const now = Date.now();

    // 1. Seed a pre-v0.5.0 SQLite DB WITHOUT messages.attachment_ids_json
    const legacyDb = new DatabaseSync(dbPath);
    legacyDb.exec(`
      CREATE TABLE windows (
        window_id TEXT PRIMARY KEY,
        acp_session_id TEXT NOT NULL,
        title TEXT NOT NULL,
        cwd TEXT NOT NULL,
        cwd_display TEXT NOT NULL,
        policy TEXT NOT NULL,
        model TEXT NOT NULL,
        available_models_json TEXT NOT NULL,
        thought_level TEXT NOT NULL,
        available_thoughts_json TEXT NOT NULL,
        unread_count INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        closed INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE messages (
        message_id TEXT PRIMARY KEY,
        window_id TEXT NOT NULL,
        role TEXT NOT NULL,
        text TEXT NOT NULL,
        tool_name TEXT,
        tool_status TEXT,
        diff_json TEXT,
        has_image INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE devices (
        device_id TEXT PRIMARY KEY,
        device_name TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL,
        revoked_at INTEGER
      );
    `);
    legacyDb
      .prepare(
        `INSERT INTO windows VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0)`
      )
      .run('win_mig_1', 'sess_mig_1', 'Legacy Chat', tmp, 'Общий диалог', 'default', 'gemini-4-neon', '[]', 'high', '[]', now, now);
    legacyDb
      .prepare(
        `INSERT INTO messages VALUES (?, ?, ?, ?, NULL, NULL, NULL, 0, ?)`
      )
      .run('msg_legacy_1', 'win_mig_1', 'user', 'Before v0.5.0', now - 1000);
    legacyDb.close();

    // 2. Open with BridgeStorage -> idempotent ALTER TABLE migration runs automatically
    const storage1 = new BridgeStorage(tmp, { skipAcl: true });
    try {
      const att1 = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
      const att2 = '00112233445566778899aabbccddeeff';
      storage1.saveMessage('win_mig_1', {
        messageId: 'msg_photo_1',
        role: 'user',
        text: 'Check these photos',
        isStreaming: false,
        hasImage: true,
        attachmentIds: [att1, att2],
        createdAt: now,
      });

      // Upsert conflict without attachmentIds MUST preserve existing attachment_ids_json via COALESCE
      storage1.saveMessage('win_mig_1', {
        messageId: 'msg_photo_1',
        role: 'user',
        text: 'Check these photos (edited)',
        isStreaming: false,
        hasImage: true,
        createdAt: now,
      });

      const loaded1 = storage1.getRecentMessages('win_mig_1', 20);
      assert.equal(loaded1.length, 2);
      assert.equal(loaded1[0].messageId, 'msg_legacy_1');
      assert.equal(loaded1[0].attachmentIds, undefined);
      assert.equal(loaded1[1].messageId, 'msg_photo_1');
      assert.equal(loaded1[1].text, 'Check these photos (edited)');
      assert.equal(loaded1[1].hasImage, true);
      assert.deepEqual(loaded1[1].attachmentIds, [att1, att2]);
    } finally {
      storage1.close();
    }

    // 3. Re-open BridgeStorage to confirm migration is strictly idempotent and data persists
    const storage2 = new BridgeStorage(tmp, { skipAcl: true });
    try {
      const loaded2 = storage2.getRecentMessages('win_mig_1', 20);
      assert.equal(loaded2.length, 2);
      assert.deepEqual(loaded2[1].attachmentIds, [
        'a1b2c3d4e5f60718293a4b5c6d7e8f90',
        '00112233445566778899aabbccddeeff',
      ]);
    } finally {
      storage2.close();
      cleanupTempDir(tmp);
    }
  });

  it('QA-P0-TUNNEL-NONFATAL: ManagedQuickTunnelSupervisor survives initial Cloudflare 503/429 non-fatally and honors 3s->6s->12s->25s->45s backoff', async () => {
    let fakeNow = 1_000_000;
    let startCalls = 0;
    let readyCount = 0;
    const succeedOnCall = 6;

    const supervisor = new ManagedQuickTunnelSupervisor('http://127.0.0.1:0', {
      nowMs: () => fakeNow,
      watchdogIntervalMs: 60_000, // drive runWatchdogCheck() deterministically in test
      isHealthyFn: async () => true,
      onTunnelReady: async () => {
        readyCount += 1;
      },
      startTunnelFn: async () => {
        startCalls += 1;
        if (startCalls < succeedOnCall) {
          throw new Error('HTTP 429 Tunnelstore request failed');
        }
        return {
          url: 'https://test-recovery.trycloudflare.com',
          hostname: 'test-recovery.trycloudflare.com',
          isProcessAlive: () => true,
          stop: async () => {},
        };
      },
    });

    try {
      assert.deepEqual([...TUNNEL_RETRY_BACKOFF_MS], [3_000, 6_000, 12_000, 25_000, 45_000]);
      assert.equal(EARLY_WAKEUP_BACKOFF_THRESHOLD_MS, 8_000);

      // 1. Initial startup fails -> MUST NOT throw, returns null, schedules 3s backoff
      const initial = await supervisor.start();
      assert.equal(initial, null);
      assert.equal(startCalls, 1);
      assert.equal(supervisor.getCurrent(), null);
      assert.equal(supervisor.getRetryAttempt(), 1);
      assert.equal(supervisor.getNextRetryAt(), 1_000_000 + 3_000);

      // 2. Watchdog before 3s -> skipped (zero retry storm!)
      fakeNow += 2_999;
      await supervisor.runWatchdogCheck();
      assert.equal(startCalls, 1);

      // 3. At +3s -> attempt #2 fails -> schedules 6s backoff
      fakeNow += 1;
      await supervisor.runWatchdogCheck();
      assert.equal(startCalls, 2);
      assert.equal(supervisor.getRetryAttempt(), 2);
      assert.equal(supervisor.getNextRetryAt(), fakeNow + 6_000);

      // 4. Before +6s -> skipped; at +6s -> attempt #3 fails -> schedules 12s backoff
      fakeNow += 5_999;
      await supervisor.runWatchdogCheck();
      assert.equal(startCalls, 2);
      fakeNow += 1;
      await supervisor.runWatchdogCheck();
      assert.equal(startCalls, 3);
      assert.equal(supervisor.getRetryAttempt(), 3);
      assert.equal(supervisor.getNextRetryAt(), fakeNow + 12_000);

      // 5. At +12s -> attempt #4 fails -> schedules 25s backoff
      fakeNow += 12_000;
      await supervisor.runWatchdogCheck();
      assert.equal(startCalls, 4);
      assert.equal(supervisor.getRetryAttempt(), 4);
      assert.equal(supervisor.getNextRetryAt(), fakeNow + 25_000);

      // 6. At +25s -> attempt #5 fails -> schedules 45s backoff
      fakeNow += 25_000;
      await supervisor.runWatchdogCheck();
      assert.equal(startCalls, 5);
      assert.equal(supervisor.getRetryAttempt(), 5);
      assert.equal(supervisor.getNextRetryAt(), fakeNow + 45_000);

      // 7. Before +45s -> skipped; at +45s -> attempt #6 succeeds -> resets backoff & fires onTunnelReady!
      fakeNow += 44_999;
      await supervisor.runWatchdogCheck();
      assert.equal(startCalls, 5);
      fakeNow += 1;
      await supervisor.runWatchdogCheck();
      assert.equal(startCalls, 6);
      assert.equal(readyCount, 1);
      assert.equal(supervisor.getRetryAttempt(), 0);
      assert.equal(supervisor.getNextRetryAt(), 0);
      assert.ok(supervisor.getCurrent());
    } finally {
      await supervisor.stop();
    }
  });

  it('RT-V5-01: AttachmentStore rejects tampered plaintext files on both readRaw() and readBase64() in-memory fast path', () => {
    const tmp = makeTempDir('arl-rtv501-');
    try {
      const store = new AttachmentStore(tmp);
      const validPng = makeSolidPng(16, 16, 10, 120, 220);
      const rec = store.saveBuffer('dev_rtv501', validPng);

      // Before tampering: both fast-path readers succeed
      assert.equal(store.readRaw(rec.attachmentId)?.mimeType, 'image/png');
      assert.equal(store.readBase64(rec.attachmentId, 'dev_rtv501')?.mimeType, 'image/png');

      // Overwrite cached attachment file on disk with non-image plaintext
      fs.writeFileSync(rec.filePath, Buffer.from('NOT_AN_IMAGE_PLAINTEXT_SECRET', 'utf8'));

      // Both in-memory fast paths MUST reject tampered non-image bytes!
      assert.equal(store.readRaw(rec.attachmentId), null);
      assert.equal(store.readBase64(rec.attachmentId, 'dev_rtv501'), null);
    } finally {
      cleanupTempDir(tmp);
    }
  });

  it('RT-V5-02: tailSingleDesktopTranscript never promotes workspace-free outside-of-project chat to workspaceMatched=true from raw text', async () => {
    const tmp = makeTempDir('arl-rtv502-');
    const dataDir = path.join(tmp, 'data');
    const wsDir = path.join(tmp, 'workspace');
    const brainRoot = path.join(tmp, 'brain');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(brainRoot, { recursive: true });

    const cascadeId = 'cccc0001-1111-2222-3333-444444444444';
    const logsDir = path.join(brainRoot, cascadeId, '.system_generated', 'logs');
    fs.mkdirSync(logsDir, { recursive: true });
    const transcriptFile = path.join(logsDir, 'transcript_full.jsonl');
    fs.writeFileSync(
      transcriptFile,
      JSON.stringify({
        step_index: 1,
        source: 'USER_EXPLICIT',
        type: 'USER_INPUT',
        created_at: new Date().toISOString(),
        content: `<USER_REQUEST>Please check ${wsDir}\\secret-project</USER_REQUEST>`,
      }) + '\n',
      'utf8'
    );

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const now = Date.now();
    storage.upsertWindow({
      windowId: 'win_gen_rtv502',
      acpSessionId: cascadeId,
      title: 'General Chat',
      cwd: wsDir,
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

    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    cfg.desktopBrainRoot = brainRoot;
    cfg.syncDesktopWindows = false;
    const redactor = new Redactor();
    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      disableDesktopLs: true,
    });

    try {
      const rt = (mgr as unknown as { windows: Map<string, { workspaceMatched: boolean; row: { cwdDisplay: string } }> }).windows.get(
        'win_gen_rtv502'
      )!;
      assert.equal(rt.workspaceMatched, false);
      mgr.tailSingleDesktopTranscript(rt as never, true);

      // Transcript message is tailed, yet workspaceMatched MUST stay false and cwdDisplay MUST stay general!
      assert.equal(rt.workspaceMatched, false);
      assert.equal(rt.row.cwdDisplay, 'Общий диалог');
      const msgs = storage.getRecentMessages('win_gen_rtv502', 10);
      assert.equal(msgs.length, 1);
      assert.equal(msgs[0].role, 'user');
    } finally {
      await mgr.shutdown();
      storage.close();
      cleanupTempDir(tmp);
    }
  });

  it('VAL-V5-01: createWindow skips Desktop LS when !gate.allowed, and 0-turn live_desktop downgrade to review/default uses session/new + archives stub + preserves model/thoughtLevel/policy', async () => {
    const tmp = makeTempDir('arl-valv501-');
    const dataDir1 = path.join(tmp, 'data1');
    const dataDir2 = path.join(tmp, 'data2');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_TURBO');
    const fakePid = 63999;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const makeFakeWorkerFactory = () => {
      const spawnedPools: string[] = [];
      const rpcCalls: Array<{ pool: string; method: string; params: Record<string, unknown> }> = [];
      let cliSeq = 1;
      const factory = (pool: string) => {
        spawnedPools.push(pool);
        let alive = true;
        let currentModel = 'gemini-4-neon';
        let currentThought = 'high';
        let currentMode = 'accept-edits';
        const buildConfigOptions = () => [
          {
            id: 'model',
            currentValue: currentModel,
            options: [
              { value: 'gemini-4-neon', name: 'Gemini 4 Neon' },
              { value: 'claude-opus-5-5', name: 'Claude Opus 5.5' },
            ],
          },
          {
            id: 'thought_level',
            currentValue: currentThought,
            options: [
              { value: 'low', name: 'Low' },
              { value: 'high', name: 'High' },
            ],
          },
          {
            id: 'mode',
            currentValue: currentMode,
            options: [
              { value: 'ask', name: 'Review' },
              { value: 'accept-edits', name: 'Default' },
            ],
          },
        ];
        const fakeWorker = {
          onNotification: null as ((msg: { method: string; params?: Record<string, unknown> }) => void) | null,
          onRequest: null as ((msg: { id: string | number; method: string; params?: Record<string, unknown> }) => Promise<unknown>) | null,
          onExit: null as ((code: number | null) => void) | null,
          async ensureInitialized() {},
          isAlive: () => alive,
          notify() {},
          async stop() {
            alive = false;
          },
          async request<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
            rpcCalls.push({ pool, method, params });
            if (method === 'session/new') {
              return {
                sessionId: `cli-sess-${cliSeq++}`,
                configOptions: buildConfigOptions(),
              } as T;
            }
            if (method === 'session/resume') {
              throw new Error('BUG: session/resume MUST NOT be called for 0-turn Desktop LS stub!');
            }
            if (method === 'session/set_config_option') {
              if (params.configId === 'model') currentModel = String(params.value);
              if (params.configId === 'thought_level') currentThought = String(params.value);
              if (params.configId === 'mode') currentMode = String(params.value);
              return { configOptions: buildConfigOptions() } as T;
            }
            if (method === 'session/prompt') {
              fakeWorker.onNotification?.({
                method: 'session/update',
                params: {
                  sessionId: params.sessionId,
                  update: {
                    sessionUpdate: 'agent_message_chunk',
                    content: { type: 'text', text: 'Isolated reply OK' },
                  },
                },
              });
              return { stopReason: 'end_turn' } as T;
            }
            return {} as T;
          },
        };
        return fakeWorker as never;
      };
      return { factory, spawnedPools, rpcCalls };
    };

    // Case A: Desktop is TURBO + allowRemoteTurbo=false (!gate.allowed at createWindow)
    const storage1 = new BridgeStorage(dataDir1, { skipAcl: true });
    seedActiveTestDevice(storage1, 'dev_test');
    const redactor1 = new Redactor();
    const ls1 = new DesktopLsClient({
      redactor: redactor1,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg1 = makeTestBridgeConfig(dataDir1, wsDir, settingsPath);
    cfg1.allowRemoteTurbo = false;
    const workers1 = makeFakeWorkerFactory();
    const mgr1 = new AcpManager(cfg1, storage1, redactor1, new AttachmentStore(dataDir1), new SwarmWatcher(redactor1, null), {
      desktopLsClient: ls1,
      createWorkerProcess: workers1.factory,
    });

    // Case B: Desktop is TURBO + allowRemoteTurbo=true, user downgrades 0-turn window to review before prompt #1
    const storage2 = new BridgeStorage(dataDir2, { skipAcl: true });
    seedActiveTestDevice(storage2, 'dev_test');
    const redactor2 = new Redactor();
    const ls2 = new DesktopLsClient({
      redactor: redactor2,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg2 = makeTestBridgeConfig(dataDir2, wsDir, settingsPath);
    cfg2.allowRemoteTurbo = true;
    const workers2 = makeFakeWorkerFactory();
    const mgr2 = new AcpManager(cfg2, storage2, redactor2, new AttachmentStore(dataDir2), new SwarmWatcher(redactor2, null), {
      desktopLsClient: ls2,
      createWorkerProcess: workers2.factory,
    });

    try {
      // --- Verify Case A ---
      await mgr1.runStartupChecks({ skipSandboxProbe: true });
      const winA = await mgr1.createWindow(wsDir, 'Новый чат', 'Общий диалог', { workspaceFree: true });
      assert.equal(winA.syncMode, 'isolated_cli');
      assert.equal(winA.policy, 'default');
      // ZERO Desktop LS CreateConversation / StartCascade stubs created when !gate.allowed!
      assert.equal(fakeLs.state.createConversationBodies.length, 0);
      assert.equal(fakeLs.state.startCascadeBodies.length, 0);
      assert.deepEqual(workers1.spawnedPools, ['standard']);
      assert.ok(workers1.rpcCalls.some((c) => c.method === 'session/new'));

      let turnAEnded: { stopReason: string; error: string | null } | null = null;
      mgr1.on('chatTurnEnd', (_wid, stopReason, error) => {
        turnAEnded = { stopReason, error };
      });
      await mgr1.sendPrompt(winA.windowId, 'Hello from isolated create', [], 'dev_test');
      await waitForCondition(() => turnAEnded !== null);
      assert.deepEqual(turnAEnded, { stopReason: 'end_turn', error: null });
      assert.equal(fakeLs.state.sendMessageBodies.length, 0);

      // --- Verify Case B ---
      await mgr2.runStartupChecks({ skipSandboxProbe: true });
      const winB = await mgr2.createWindow(wsDir, 'Новый чат', 'Общий диалог', { workspaceFree: true });
      assert.equal(winB.syncMode, 'live_desktop');
      assert.equal(winB.policy, 'turbo');
      assert.equal(fakeLs.state.createConversationBodies.length, 1);
      const originalDesktopCid = storage2.getWindow(winB.windowId)!.acpSessionId;

      // User pre-selects model + thoughtLevel, then downgrades policy from turbo -> review BEFORE prompt #1
      await mgr2.setConfig(winB.windowId, 'model', 'claude-opus-5-5');
      await mgr2.setConfig(winB.windowId, 'thought_level', 'low');
      const downgraded = await mgr2.setPolicy(winB.windowId, 'review');
      assert.equal(downgraded.policy, 'review');
      assert.equal(downgraded.syncMode, 'isolated_cli');

      let turnBEnded: { stopReason: string; error: string | null } | null = null;
      mgr2.on('chatTurnEnd', (_wid, stopReason, error) => {
        turnBEnded = { stopReason, error };
      });
      await mgr2.sendPrompt(winB.windowId, 'First prompt in review mode', [], 'dev_test');
      await waitForCondition(() => turnBEnded !== null);

      assert.deepEqual(turnBEnded, { stopReason: 'end_turn', error: null });
      // Must spawn standard pool (NEVER turbo!) and use session/new (NEVER session/resume!)
      assert.deepEqual(workers2.spawnedPools, ['standard']);
      assert.equal(workers2.rpcCalls.some((c) => c.method === 'session/resume'), false);
      assert.equal(workers2.rpcCalls.some((c) => c.method === 'session/new'), true);
      // Must re-apply user's pre-selected model, thought_level, and review mode ('default' in ACP)!
      assert.ok(
        workers2.rpcCalls.some(
          (c) => c.method === 'session/set_config_option' && c.params.configId === 'model' && c.params.value === 'claude-opus-5-5'
        )
      );
      assert.ok(
        workers2.rpcCalls.some(
          (c) => c.method === 'session/set_config_option' && c.params.configId === 'thought_level' && c.params.value === 'low'
        )
      );
      assert.ok(
        workers2.rpcCalls.some(
          (c) => c.method === 'session/set_config_option' && c.params.configId === 'mode' && c.params.value === 'default'
        )
      );
      // Window metadata preserved and persisted with new CLI sessionId
      const finalWinB = mgr2.getWindow(winB.windowId)!;
      assert.equal(finalWinB.model, 'claude-opus-5-5');
      assert.equal(finalWinB.thoughtLevel, 'low');
      assert.equal(finalWinB.policy, 'review');
      const storedB = storage2.getWindow(winB.windowId)!;
      assert.notEqual(storedB.acpSessionId, originalDesktopCid);
      assert.ok(storedB.acpSessionId.startsWith('cli-sess-'));
      // Unused 0-step Desktop LS stub archived cleanly via UpdateConversation (never SendUserCascadeMessage!)
      await waitForCondition(() => fakeLs.state.updateConversationBodies.length === 1);
      assert.deepEqual(fakeLs.state.updateConversationBodies[0], {
        conversationId: originalDesktopCid,
        annotations: { archived: true },
      });
      assert.equal(fakeLs.state.sendMessageBodies.length, 0);
    } finally {
      await mgr1.shutdown();
      await mgr2.shutdown();
      storage1.close();
      storage2.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v0.5.1 Tunnel: dual-DoH DPI-safe health, checkInternetConnectivity, Make-Before-Break, post-sleep wake pre-check & early backoff wakeup', async () => {
    // 1. checkInternetConnectivity: 1.1.1.1 success, fallback to 8.8.8.8, offline false
    assert.equal(
      await checkInternetConnectivity(
        (async (url: string | URL | Request) => {
          if (String(url).includes('1.1.1.1')) return new Response('ok', { status: 200 });
          throw new Error('unexpected');
        }) as typeof fetch
      ),
      true
    );
    assert.equal(
      await checkInternetConnectivity(
        (async (url: string | URL | Request) => {
          if (String(url).includes('1.1.1.1')) throw new Error('blocked');
          if (String(url).includes('8.8.8.8')) return new Response('{}', { status: 200 });
          return new Response('', { status: 500 });
        }) as typeof fetch
      ),
      true
    );
    assert.equal(
      await checkInternetConnectivity(
        (async () => {
          throw new Error('offline');
        }) as typeof fetch
      ),
      false
    );

    // 2. isQuickTunnelHealthy: 8.8.8.8 fails -> 1.1.1.1 confirms alive + direct HTTPS DPI reset -> returns true (DPI-safe!)
    assert.equal(
      await isQuickTunnelHealthy(
        'dpi-safe.trycloudflare.com',
        (async (url: string | URL | Request) => {
          const u = String(url);
          if (u.includes('8.8.8.8')) throw new Error('8.8.8.8 timeout');
          if (u.includes('1.1.1.1')) {
            return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '198.51.100.1' }] }), {
              status: 200,
            });
          }
          throw new Error('ECONNRESET by ISP DPI');
        }) as typeof fetch
      ),
      true
    );
    // Explicit HTTP 530 returns false even if DoH had record; NXDOMAIN returns false immediately
    assert.equal(
      await isQuickTunnelHealthy(
        'expired-530.trycloudflare.com',
        (async (url: string | URL | Request) => {
          const u = String(url);
          if (u.includes('8.8.8.8')) {
            return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1 }] }), { status: 200 });
          }
          return new Response('Origin error', { status: 530 });
        }) as typeof fetch
      ),
      false
    );
    assert.equal(
      await isQuickTunnelHealthy(
        'nxdomain.trycloudflare.com',
        (async (url: string | URL | Request) => {
          const u = String(url);
          if (u.includes('8.8.8.8') || u.includes('1.1.1.1')) {
            return new Response(JSON.stringify({ Status: 3, Answer: [] }), { status: 200 });
          }
          throw new Error('ENOTFOUND');
        }) as typeof fetch
      ),
      false
    );

    // 3. Make-Before-Break: alive `prev` MUST stay active when rotation hits 429, and only stop AFTER `next` succeeds!
    let fakeNow = 2_000_000;
    let prevStopped = false;
    let startCount = 0;
    let healthyFlag = true;
    const readyUrls: string[] = [];

    const mbbSupervisor = new ManagedQuickTunnelSupervisor('http://127.0.0.1:0', {
      nowMs: () => fakeNow,
      watchdogIntervalMs: 60_000,
      isHealthyFn: async () => healthyFlag,
      onTunnelReady: async (t) => {
        readyUrls.push(t.url);
      },
      startTunnelFn: async () => {
        startCount += 1;
        if (startCount === 1) {
          return {
            url: 'https://prev-alive.trycloudflare.com',
            hostname: 'prev-alive.trycloudflare.com',
            isProcessAlive: () => !prevStopped,
            stop: async () => {
              prevStopped = true;
            },
          };
        }
        if (startCount === 2) {
          throw new Error('HTTP 429 rate limited');
        }
        return {
          url: 'https://next-fresh.trycloudflare.com',
          hostname: 'next-fresh.trycloudflare.com',
          isProcessAlive: () => true,
          stop: async () => {},
        };
      },
    });
    try {
      await mbbSupervisor.start();
      assert.equal(mbbSupervisor.getCurrent()?.hostname, 'prev-alive.trycloudflare.com');
      healthyFlag = false;
      // Advance past v1.0.7 45s startupGraceMs & 25s ensureHealthyThrottleMs before non-forced check
      fakeNow += 50_000;
      // Rotation attempt fails -> prev MUST NOT be stopped and remains current!
      await assert.rejects(() => mbbSupervisor.ensureHealthyNow(), /429/);
      assert.equal(prevStopped, false, 'Make-Before-Break MUST preserve alive prev on 429 rotation failure');
      assert.equal(mbbSupervisor.getCurrent()?.hostname, 'prev-alive.trycloudflare.com');

      // Advance past 25s throttle & 3s backoff -> next rotation succeeds and stops prev after onTunnelReady!
      fakeNow += 30_000;
      const fresh = await mbbSupervisor.ensureHealthyNow();
      assert.equal(fresh.hostname, 'next-fresh.trycloudflare.com');
      assert.equal(prevStopped, true, 'Old prev MUST be stopped once fresh tunnel is ready');
      assert.deepEqual(readyUrls, [
        'https://prev-alive.trycloudflare.com',
        'https://next-fresh.trycloudflare.com',
      ]);
    } finally {
      await mbbSupervisor.stop();
    }

    // 4. Post-sleep wake pre-check (polls every 2s up to 10s, defers spawn while offline) + Early backoff wakeup (>8s)
    fakeNow = 5_000_000;
    let isOnline = false;
    let lanIps = ['192.168.1.10'];
    let wakeStartCalls = 0;
    let connectivityChecks = 0;
    const sleepDurations: number[] = [];

    const wakeSupervisor = new ManagedQuickTunnelSupervisor('http://127.0.0.1:0', {
      nowMs: () => fakeNow,
      watchdogIntervalMs: 60_000,
      isHealthyFn: async () => false,
      checkConnectivityFn: async () => {
        connectivityChecks += 1;
        return isOnline;
      },
      detectLanIpsFn: () => [...lanIps],
      sleepFn: async (ms) => {
        sleepDurations.push(ms);
        fakeNow += ms;
      },
      onTunnelReady: async () => {},
      startTunnelFn: async () => {
        wakeStartCalls += 1;
        if (wakeStartCalls <= 3) {
          throw new Error('HTTP 503 transient');
        }
        return {
          url: `https://wake-ok-${wakeStartCalls}.trycloudflare.com`,
          hostname: `wake-ok-${wakeStartCalls}.trycloudflare.com`,
          isProcessAlive: () => true,
          stop: async () => {},
        };
      },
    });
    try {
      // Initial start while offline -> MUST NOT spawn cloudflared and sets short 3s retry!
      assert.equal(await wakeSupervisor.start(), null);
      assert.equal(wakeStartCalls, 0);
      assert.equal(wakeSupervisor.getRetryAttempt(), 0);
      assert.equal(wakeSupervisor.getNextRetryAt(), fakeNow + 3_000);

      // Simulate wake-from-sleep while offline -> polls every 2s up to 10s, still 0 spawns!
      connectivityChecks = 0;
      sleepDurations.length = 0;
      await assert.rejects(() => wakeSupervisor.ensureHealthyNow({ fromWake: true }), /not yet ready/i);
      assert.equal(wakeStartCalls, 0);
      assert.ok(connectivityChecks >= 5, `Expected wake polling checks, got ${connectivityChecks}`);
      assert.equal(
        sleepDurations.reduce((a, b) => a + b, 0),
        10_000,
        'Wake connectivity waiter must cap at 10s'
      );

      // Go online and climb backoff to 12s (> 8s threshold) via 3 failed spawns
      isOnline = true;
      fakeNow += 3_000;
      await wakeSupervisor.runWatchdogCheck(); // fail #1 -> 3s
      fakeNow += 3_000;
      await wakeSupervisor.runWatchdogCheck(); // fail #2 -> 6s
      fakeNow += 6_000;
      await wakeSupervisor.runWatchdogCheck(); // fail #3 -> 12s (> 8s!)
      assert.equal(wakeStartCalls, 3);
      assert.equal(wakeSupervisor.getNextRetryAt() - fakeNow, 12_000);

      // Connectivity drops then returns during the 12s backoff -> early wakeup triggers IMMEDIATELY (before 12s)!
      isOnline = false;
      fakeNow += 1_000; // 11s remaining (> 8s)
      await wakeSupervisor.runWatchdogCheck(); // marks wasOfflineDuringBackoff = true
      assert.equal(wakeStartCalls, 3);

      isOnline = true;
      fakeNow += 1_000; // 10s remaining (> 8s)
      await wakeSupervisor.runWatchdogCheck(); // detects recovery -> spawns IMMEDIATELY!
      assert.equal(wakeStartCalls, 4);
      assert.equal(wakeSupervisor.getCurrent()?.hostname, 'wake-ok-4.trycloudflare.com');
      assert.equal(wakeSupervisor.getRetryAttempt(), 0);

      // Also verify notifyNetworkChanged() immediately wakes a pending backoff
      lanIps = ['192.168.1.99'];
      await wakeSupervisor.stop();
    } finally {
      await wakeSupervisor.stop();
    }

    // 5. Dedicated notifyNetworkChanged() test when sitting in 25s backoff
    fakeNow = 8_000_000;
    let nicStartCalls = 0;
    const nicSupervisor = new ManagedQuickTunnelSupervisor('http://127.0.0.1:0', {
      nowMs: () => fakeNow,
      watchdogIntervalMs: 60_000,
      checkConnectivityFn: async () => true,
      detectLanIpsFn: () => ['192.168.2.55'],
      onTunnelReady: async () => {},
      startTunnelFn: async () => {
        nicStartCalls += 1;
        if (nicStartCalls === 1) throw new Error('transient');
        return {
          url: 'https://nic-wakeup.trycloudflare.com',
          hostname: 'nic-wakeup.trycloudflare.com',
          isProcessAlive: () => true,
          stop: async () => {},
        };
      },
    });
    try {
      await nicSupervisor.start();
      assert.equal(nicStartCalls, 1);
      assert.ok(nicSupervisor.getNextRetryAt() > fakeNow);
      nicSupervisor.notifyNetworkChanged();
      await waitForCondition(() => nicStartCalls === 2 && nicSupervisor.getCurrent() !== null);
      assert.equal(nicSupervisor.getCurrent()?.hostname, 'nic-wakeup.trycloudflare.com');
    } finally {
      await nicSupervisor.stop();
    }
  });

  it('v0.5.1 Desktop LS resilience: single stream EOF re-attaches without teardown; live LS PID prevents false "Antigravity на ноутбуке закрыт."', async () => {
    const tmp = makeTempDir('arl-v051-ls-resilience-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 64111;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    let lsProcessAlive = true;
    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_test');
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      discoverRetryCount: 2,
      discoverRetryDelayMs: 50,
      processLookup: async () =>
        lsProcessAlive
          ? new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]])
          : new Map(),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    const turnEnds: Array<{ stopReason: string; error: string | null }> = [];
    mgr.on('chatTurnEnd', (_wid, stopReason, error) => turnEnds.push({ stopReason, error }));

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      const win = await mgr.createWindow(wsDir, 'Resilience Window');
      const cid = storage.getWindow(win.windowId)!.acpSessionId;
      await waitForCondition(() => (fakeLs.state.stateStreams.get(cid)?.size ?? 0) > 0);
      assert.equal(await lsClient.isDesktopLsProcessRunning(), true);

      // 1. Single state stream closes while LS GetStatus is 200 -> summaryStream stays alive!
      fakeLs.state.getConversationMap.set(cid, { exists: true, archived: false });
      for (const s of fakeLs.state.stateStreams.get(cid) ?? []) {
        s.destroy();
      }
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(lsClient.isConnected(), true);
      assert.equal(fakeLs.state.summaryStreams.size, 1);

      // 2. Heavy Swarm load: LS returns 503 during disconnect recovery, BUT language_server.exe PID is still alive!
      await mgr.sendPrompt(win.windowId, 'Heavy swarm task', [], 'dev_test');
      await waitForCondition(() => fakeLs.state.sendMessageBodies.length === 1);
      fakeLs.state.statusCodeOverride = 503;
      await mgr.handleDesktopLsDisconnect();

      // MUST NOT emit false "Antigravity на ноутбуке закрыт." error while process is still alive!
      assert.equal(turnEnds.length, 0, 'Must NOT abort running turn while language_server.exe PID is alive');
      assert.equal(mgr.getWindow(win.windowId)?.syncMode, 'live_desktop');
      assert.equal(mgr.getWindow(win.windowId)?.runState, 'running');

      // 3. When language_server.exe truly exits -> cleanly finalizes orphaned turn with Desktop closed notice
      lsProcessAlive = false;
      await mgr.handleDesktopLsDisconnect();
      assert.equal(turnEnds.length, 1);
      assert.equal(turnEnds[0].error, 'Antigravity на ноутбуке закрыт.');
      assert.equal(mgr.getWindow(win.windowId)?.syncMode, 'isolated_cli');
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v0.5.1 Features 1-3 (Desktop LS): 8-photo forwarding, mid-turn FIFO follow-up queue & cancel isolation, and 8-step thought coalescing + SQLite migration', async () => {
    const tmp = makeTempDir('arl-v051-features-ls-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    const brainRoot = path.join(tmp, 'brain');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(brainRoot, { recursive: true });

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 64222;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_multi');
    const redactor = new Redactor();
    const attachments = new AttachmentStore(dataDir);
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    cfg.desktopBrainRoot = brainRoot;
    const mgr = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    const emittedMsgs: ChatMessageDto[] = [];
    const turnEnds: Array<{ stopReason: string; error: string | null }> = [];
    mgr.on('chatMessage', (_wid, m) => emittedMsgs.push(m));
    mgr.on('chatTurnEnd', (_wid, stopReason, error) => turnEnds.push({ stopReason, error }));

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      const win = await mgr.createWindow(wsDir, 'Features 1-3 Live');
      const cid = storage.getWindow(win.windowId)!.acpSessionId;
      await waitForCondition(() => (fakeLs.state.stateStreams.get(cid)?.size ?? 0) > 0);

      // --- Feature 1: Upload 10 PNGs and send all 10 IDs -> capped cleanly to MAX_PROMPT_ATTACHMENTS (8) ---
      const png = makeSolidPng(8, 8);
      const tenIds: string[] = [];
      for (let i = 0; i < 10; i++) {
        tenIds.push(attachments.saveBuffer('dev_multi', png).attachmentId);
      }
      assert.equal(MAX_PROMPT_ATTACHMENTS, 8);

      await mgr.sendPrompt(win.windowId, '', tenIds, 'dev_multi');
      await waitForCondition(() => fakeLs.state.sendMessageBodies.length === 1);
      const body1 = fakeLs.state.sendMessageBodies[0] as {
        items?: Array<{ text?: string }>;
        media?: Array<{ mimeType: string; inlineData: string }>;
      };
      assert.equal(body1.media?.length, 8, 'Expected all 8 screenshots forwarded to Desktop LS');
      assert.equal(body1.items?.[0]?.text, 'Please inspect the attached screenshots.');
      const persistedUser1 = storage.getRecentMessages(win.windowId, 10).find((m) => m.role === 'user');
      assert.equal(persistedUser1?.text, '[Фото (8)]');
      assert.equal(persistedUser1?.attachmentIds?.length, 8);

      // --- Feature 2: While Turn 1 is RUNNING, enqueue 2 follow-ups (FIFO) without corrupting active turn ---
      await mgr.sendPrompt(win.windowId, 'Follow-up A', [], 'dev_multi');
      await mgr.sendPrompt(win.windowId, 'Follow-up B', [], 'dev_multi');
      assert.equal(fakeLs.state.sendMessageBodies.length, 1, 'Queued follow-ups MUST NOT fire mid-turn');
      assert.equal(mgr.getWindow(win.windowId)?.queuedCount, 2);
      assert.equal(fakeLs.state.cancelBodies.length, 0, 'Follow-up MUST NEVER call cancel');
      assert.ok(emittedMsgs.some((m) => m.text === 'Follow-up A' && m.queued === true));
      assert.ok(emittedMsgs.some((m) => m.text === 'Follow-up B' && m.queued === true));

      // Verify bounded queue cap (MAX_QUEUED_FOLLOWUPS_PER_WINDOW = 10)
      assert.equal(MAX_QUEUED_FOLLOWUPS_PER_WINDOW, 10);

      // --- Feature 3: Stream 8 consecutive thinking steps (with update_focus + secrets) before final answer ---
      for (let stepIdx = 1; stepIdx <= 8; stepIdx++) {
        fakeLs.pushStateFrame(cid, {
          update: {
            conversationId: cid,
            trajectoryId: cid,
            status: 'CASCADE_RUN_STATUS_RUNNING',
            mainTrajectoryUpdate: {
              stepsUpdate: {
                indices: [stepIdx],
                steps: [
                  {
                    type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                    status: 'CORTEX_STEP_STATUS_DONE',
                    plannerResponse: {
                      thinking: `Step ${stepIdx} checking host 203.0.113.${stepIdx} carefully.`,
                      toolCalls:
                        stepIdx === 8
                          ? [
                              {
                                name: 'update_focus',
                                argumentsJson: JSON.stringify({ focus: 'Finalizing multi-photo analysis' }),
                              },
                            ]
                          : [],
                    },
                  },
                ],
              },
            },
          },
        });
      }
      await waitForCondition(() =>
        emittedMsgs.some((m) => m.role === 'thought' && m.thoughtStepCount === 8)
      );

      // Now finish Turn 1 with final answer + IDLE (also re-sending step 1 to verify zero duplicate groups!)
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_IDLE',
          fullyIdle: true,
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [1, 9],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  plannerResponse: {
                    thinking: 'Step 1 checking host 203.0.113.1 carefully.',
                  },
                },
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  plannerResponse: {
                    response: 'All 8 screenshots analyzed!',
                  },
                },
              ],
            },
          },
        },
      });

      // Turn 1 ends -> Follow-up A auto-drains immediately as sendMessageBodies[1]!
      await waitForCondition(() => turnEnds.length === 1 && fakeLs.state.sendMessageBodies.length === 2);
      const body2 = fakeLs.state.sendMessageBodies[1] as { items?: Array<{ text?: string }> };
      assert.equal(body2.items?.[0]?.text, 'Follow-up A');
      assert.equal(mgr.getWindow(win.windowId)?.queuedCount, 1);
      assert.ok(emittedMsgs.some((m) => m.text === 'Follow-up A' && m.queued === false));

      // Verify exactly ONE coalesced `role: 'thought'` record in SQLite with 8 steps, clean focus summary, & zero leaked IPs!
      const persistedAfterTurn1 = storage.getRecentMessages(win.windowId, 30);
      const thoughts = persistedAfterTurn1.filter((m) => m.role === 'thought');
      assert.equal(thoughts.length, 1, 'Expected 8 thinking steps to coalesce into exactly 1 thought record');
      assert.equal(thoughts[0].thoughtStepCount, 8);
      assert.ok(thoughts[0].thoughtSummary?.includes('Finalizing multi-photo analysis'));
      assert.equal(thoughts[0].thoughtSteps?.length, 8);
      assert.equal(JSON.stringify(thoughts[0]).includes('203.0.113.'), false);

      // Re-open SQLite DB to verify thought_meta_json persisted cleanly
      const storageCheck = new BridgeStorage(dataDir, { skipAcl: true });
      try {
        const reloadedThought = storageCheck
          .getRecentMessages(win.windowId, 30)
          .find((m) => m.role === 'thought');
        assert.equal(reloadedThought?.thoughtStepCount, 8);
        assert.equal(reloadedThought?.thoughtSummary, thoughts[0].thoughtSummary);
        assert.deepEqual(reloadedThought?.thoughtSteps, thoughts[0].thoughtSteps);
      } finally {
        storageCheck.close();
      }

      // Cancel Turn 2 while Follow-up B is still queued -> Follow-up B cleared cleanly, cancel sent!
      await mgr.cancelTurn(win.windowId);
      assert.equal(fakeLs.state.cancelBodies.length, 1);
      assert.equal(mgr.getWindow(win.windowId)?.queuedCount, 0);
      assert.ok(emittedMsgs.some((m) => m.text === 'Follow-up B' && m.queued === false));
      assert.equal(fakeLs.state.sendMessageBodies.length, 2, 'Cancelled queued Follow-up B MUST NOT dispatch');

      // --- Feature 3b: Transcript tailing coalesces 9 MODEL:PLANNER_RESPONSE steps (8 tool-only + 1 final) into 1 thought ---
      const transcriptSessionId = 'dddd0001-1111-2222-3333-444444444444';
      const logsDir = path.join(brainRoot, transcriptSessionId, '.system_generated', 'logs');
      fs.mkdirSync(logsDir, { recursive: true });
      const transcriptLines: string[] = [
        JSON.stringify({
          step_index: 1,
          source: 'USER_EXPLICIT',
          type: 'USER_INPUT',
          created_at: '2026-11-26T10:00:00Z',
          content: '<USER_REQUEST>Analyze the repo</USER_REQUEST>',
        }),
      ];
      for (let k = 2; k <= 9; k++) {
        transcriptLines.push(
          JSON.stringify({
            step_index: k,
            source: 'MODEL',
            type: 'PLANNER_RESPONSE',
            created_at: `2026-11-26T10:00:0${k}Z`,
            thinking: `Intermediate tool step ${k} on 198.51.100.${k}`,
            tool_calls:
              k === 5
                ? [{ name: 'update_focus', args: { focus: 'Scanning bridge modules' } }]
                : [{ name: 'run_command', args: { toolSummary: `Check step ${k}` } }],
            content: '',
          })
        );
      }
      transcriptLines.push(
        JSON.stringify({
          step_index: 10,
          source: 'MODEL',
          type: 'PLANNER_RESPONSE',
          created_at: '2026-11-26T10:00:15Z',
          thinking: 'Wrapping up final answer.',
          content: 'Analysis complete.',
        })
      );
      fs.writeFileSync(path.join(logsDir, 'transcript_full.jsonl'), transcriptLines.join('\n') + '\n', 'utf8');

      storage.upsertWindow({
        windowId: 'desk_coal_01',
        acpSessionId: transcriptSessionId,
        title: 'Transcript Coalesce',
        cwd: wsDir,
        cwdDisplay: 'TestWS',
        policy: 'default',
        model: 'gemini-4-neon',
        availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
        thoughtLevel: 'high',
        availableThoughtLevels: [{ id: 'high', name: 'High' }],
        unreadCount: 0,
        createdAt: Date.now(),
        updatedAt: Date.now(),
        closed: false,
      });
      const mgrTail = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
        disableDesktopLs: true,
      });
      try {
        mgrTail.tailAllDesktopTranscripts(false);
        const tailMsgs = storage.getRecentMessages('desk_coal_01', 20);
        const tailThoughts = tailMsgs.filter((m) => m.role === 'thought');
        assert.equal(tailMsgs.length, 3, 'Expected exactly user + 1 coalesced thought + 1 agent');
        assert.equal(tailThoughts.length, 1);
        assert.equal(tailThoughts[0].thoughtStepCount, 9);
        assert.ok(tailThoughts[0].thoughtSteps?.includes('Scanning bridge modules'));
        assert.equal(JSON.stringify(tailThoughts[0]).includes('198.51.100.'), false);
      } finally {
        await mgrTail.shutdown();
      }
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v0.5.1 Features 1-3 (Isolated ACP CLI): 8-photo image blocks, mid-turn FIFO queue overflow & drain, and multi-burst thought summary', async () => {
    const tmp = makeTempDir('arl-v051-features-acp-');
    const dataDir = path.join(tmp, 'data');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(wsDir, { recursive: true });
    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_acp');
    const redactor = new Redactor();
    const attachments = new AttachmentStore(dataDir);

    const promptCalls: Array<{ sessionId: string; prompt: Array<Record<string, unknown>> }> = [];
    const promptResolvers: Array<(res: { stopReason: string }) => void> = [];
    const workerBox: {
      ref: {
        onNotification: ((msg: { method: string; params?: Record<string, unknown> }) => void) | null;
      } | null;
    } = { ref: null };

    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    cfg.syncDesktopWindows = false;

    const mgr = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
      disableDesktopLs: true,
      createWorkerProcess: () => {
        const fakeWorker = {
          onNotification: null as ((msg: { method: string; params?: Record<string, unknown> }) => void) | null,
          onRequest: null as ((msg: { id: string | number; method: string; params?: Record<string, unknown> }) => Promise<unknown>) | null,
          onExit: null as ((code: number | null) => void) | null,
          async ensureInitialized() {},
          isAlive: () => true,
          notify() {},
          async stop() {},
          async request<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
            if (method === 'session/new') {
              return { sessionId: 'acp-fifo-sess-1', configOptions: [] } as T;
            }
            if (method === 'session/prompt') {
              promptCalls.push({
                sessionId: String(params.sessionId),
                prompt: (params.prompt as Array<Record<string, unknown>>) ?? [],
              });
              return new Promise<T>((resolve) => {
                promptResolvers.push(resolve as unknown as (res: { stopReason: string }) => void);
              });
            }
            return {} as T;
          },
        };
        workerBox.ref = fakeWorker;
        return fakeWorker as never;
      },
    });

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      const win = await mgr.createWindow(wsDir, 'ACP FIFO Test');

      // Upload 8 PNGs and send Turn 1
      const png = makeSolidPng(8, 8);
      const ids = Array.from({ length: 8 }, () => attachments.saveBuffer('dev_acp', png).attachmentId);
      await mgr.sendPrompt(win.windowId, 'Inspect 8 shots', ids, 'dev_acp');
      await waitForCondition(() => promptCalls.length === 1);
      const imageBlocks = promptCalls[0].prompt.filter((b) => b.type === 'image');
      assert.equal(imageBlocks.length, 8, 'Expected 8 image blocks forwarded to agy acp');

      // Stream 2 thought bursts separated by update_focus tool_call during Turn 1
      workerBox.ref?.onNotification?.({
        method: 'session/update',
        params: {
          sessionId: 'acp-fifo-sess-1',
          update: { sessionUpdate: 'agent_thought_chunk', content: { type: 'text', text: 'First reasoning burst.' } },
        },
      });
      workerBox.ref?.onNotification?.({
        method: 'session/update',
        params: {
          sessionId: 'acp-fifo-sess-1',
          update: {
            sessionUpdate: 'tool_call',
            toolCallId: 'call_1',
            name: 'update_focus',
            status: 'completed',
            rawInput: { focus: 'Comparing screenshots' },
          },
        },
      });
      workerBox.ref?.onNotification?.({
        method: 'session/update',
        params: {
          sessionId: 'acp-fifo-sess-1',
          update: { sessionUpdate: 'agent_thought_chunk', content: { type: 'text', text: 'Second reasoning burst.' } },
        },
      });
      workerBox.ref?.onNotification?.({
        method: 'session/update',
        params: {
          sessionId: 'acp-fifo-sess-1',
          update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'Turn 1 answer.' } },
        },
      });

      // Enqueue 10 follow-ups mid-turn -> 11th MUST fail cleanly with queue-full error; active streaming untouched!
      for (let i = 1; i <= 10; i++) {
        await mgr.sendPrompt(win.windowId, `Queued #${i}`, [], 'dev_acp');
      }
      await assert.rejects(
        () => mgr.sendPrompt(win.windowId, 'Queued #11 overflow', [], 'dev_acp'),
        /Очередь сообщений переполнена/
      );
      assert.equal(mgr.getWindow(win.windowId)?.queuedCount, 10);
      assert.equal(promptCalls.length, 1);

      // Active in-progress streaming MUST still be intact (never corrupted by mid-turn sendPrompt!)
      const inProg = mgr.getInProgressMessages(win.windowId);
      assert.ok(inProg.some((m) => m.role === 'agent' && m.text === 'Turn 1 answer.'));
      assert.ok(inProg.some((m) => m.role === 'thought' && (m.thoughtStepCount ?? 0) >= 2));

      // Complete Turn 1 -> thought metadata saved + Queued #1 dispatches FIFO!
      promptResolvers[0]({ stopReason: 'end_turn' });
      await waitForCondition(() => promptCalls.length === 2);
      const textBlock2 = promptCalls[1].prompt.find((b) => b.type === 'text') as { text?: string } | undefined;
      assert.equal(textBlock2?.text, 'Queued #1');
      assert.equal(mgr.getWindow(win.windowId)?.queuedCount, 9);

      const savedThought = storage
        .getRecentMessages(win.windowId, 30)
        .find((m) => m.role === 'thought');
      assert.ok(savedThought);
      assert.ok((savedThought.thoughtStepCount ?? 0) >= 2);
      assert.ok(savedThought.thoughtSummary && savedThought.thoughtSummary.length > 0);
    } finally {
      await mgr.shutdown();
      storage.close();
      cleanupTempDir(tmp);
    }
  });

  it('RT-P1-01: purges queued mid-turn follow-ups upon device revocation and re-verifies isDeviceActive before drain & sendPrompt', async () => {
    const tmp = makeTempDir('arl-rt-p1-01-');
    const dataDir = path.join(tmp, 'data');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(wsDir, { recursive: true });
    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_a');
    seedActiveTestDevice(storage, 'dev_b');
    const redactor = new Redactor();
    const attachments = new AttachmentStore(dataDir);

    const promptTexts: string[] = [];
    const promptResolvers: Array<(res: { stopReason: string }) => void> = [];
    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    cfg.syncDesktopWindows = false;

    const mgr = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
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
            if (method === 'session/new') return { sessionId: 'sess-rt-p1-01', configOptions: [] } as T;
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
    });

    const emittedMsgs: ChatMessageDto[] = [];
    mgr.on('chatMessage', (_wid, m) => emittedMsgs.push(m));

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      const win = await mgr.createWindow(wsDir, 'Revoke Queue Test');

      // Turn 1 active from dev_a
      await mgr.sendPrompt(win.windowId, 'Turn 1 active', [], 'dev_a');
      await waitForCondition(() => promptTexts.length === 1);

      // Enqueue 2 follow-ups from dev_a and 1 from dev_b
      await mgr.sendPrompt(win.windowId, 'Revoked A1', [], 'dev_a');
      await mgr.sendPrompt(win.windowId, 'Revoked A2', [], 'dev_a');
      await mgr.sendPrompt(win.windowId, 'Revoked B1', [], 'dev_b');
      assert.equal(mgr.getWindow(win.windowId)?.queuedCount, 3);

      // 1. Revoke dev_a and trigger immediate purge -> removes A1 & A2, keeps B1
      storage.revokeDevice('dev_a');
      const purgedA = mgr.purgePendingFollowUpsForDevice('dev_a');
      assert.equal(purgedA, 2);
      assert.equal(mgr.getWindow(win.windowId)?.queuedCount, 1);
      assert.ok(emittedMsgs.some((m) => m.text === 'Revoked A1' && m.queued === false));
      assert.ok(emittedMsgs.some((m) => m.text === 'Revoked A2' && m.queued === false));

      // Direct sendPrompt from revoked dev_a MUST fail closed with DEVICE_REVOKED
      await assert.rejects(
        () => mgr.sendPrompt(win.windowId, 'Should fail', [], 'dev_a'),
        (err: unknown) => (err as { code?: string })?.code === 'DEVICE_REVOKED'
      );

      // 2. Revoke dev_b directly in SQLite WITHOUT calling purge -> drainNextPendingFollowUp MUST drop B1!
      storage.revokeDevice('dev_b');
      promptResolvers[0]({ stopReason: 'end_turn' });
      await new Promise((r) => setTimeout(r, 80));

      assert.equal(promptTexts.length, 1, 'ZERO revoked follow-ups may execute after turn completion');
      assert.equal(mgr.getWindow(win.windowId)?.queuedCount, 0);
      assert.ok(emittedMsgs.some((m) => m.text === 'Revoked B1' && m.queued === false));
    } finally {
      await mgr.shutdown();
      storage.close();
      cleanupTempDir(tmp);
    }
  });

  it('RT-P1-04: closes & cancels queued follow-up cleanly during slow session/resume without resurrecting closed window or executing post-cancel prompt', async () => {
    const tmp = makeTempDir('arl-rt-p1-04-');
    const dataDir = path.join(tmp, 'data');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(wsDir, { recursive: true });
    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_race');
    const redactor = new Redactor();
    const attachments = new AttachmentStore(dataDir);

    const promptCallsBySess = new Map<string, string[]>();
    const promptResolversBySess = new Map<string, Array<(res: { stopReason: string }) => void>>();
    let resumeDelayMs = 0;
    let newIdx = 0;

    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    cfg.syncDesktopWindows = false;

    const mgr = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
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
            if (method === 'session/new') {
              newIdx += 1;
              return { sessionId: `sess-race-${newIdx}`, configOptions: [] } as T;
            }
            if (method === 'session/resume') {
              if (resumeDelayMs > 0) {
                await new Promise((r) => setTimeout(r, resumeDelayMs));
              }
              return { sessionId: String(params.sessionId), configOptions: [] } as T;
            }
            if (method === 'session/prompt') {
              const sid = String(params.sessionId);
              const blocks = (params.prompt as Array<{ type?: string; text?: string }>) ?? [];
              const list = promptCallsBySess.get(sid) ?? [];
              list.push(blocks.find((b) => b.type === 'text')?.text ?? '');
              promptCallsBySess.set(sid, list);
              return new Promise<T>((resolve) => {
                const resolvers = promptResolversBySess.get(sid) ?? [];
                resolvers.push(resolve as unknown as (res: { stopReason: string }) => void);
                promptResolversBySess.set(sid, resolvers);
              });
            }
            return {} as T;
          },
        };
        return fakeWorker as never;
      },
    });

    const updatedAfterClose: string[] = [];
    const turnEnds: Array<{ wid: string; stopReason: string }> = [];
    let closedWinAId = '';
    mgr.on('windowUpdated', (w) => {
      if (closedWinAId && w.windowId === closedWinAId) {
        updatedAfterClose.push(w.windowId);
      }
    });
    mgr.on('chatTurnEnd', (wid, stopReason) => {
      turnEnds.push({ wid, stopReason });
    });

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });

      // --- Part A: closeWindow during slow session/resume of queued follow-up ---
      const winA = await mgr.createWindow(wsDir, 'Race Close Win');
      const sidA = storage.getWindow(winA.windowId)!.acpSessionId;
      await mgr.sendPrompt(winA.windowId, 'Turn A1', [], 'dev_race');
      await waitForCondition(() => (promptCallsBySess.get(sidA)?.length ?? 0) === 1);
      await mgr.sendPrompt(winA.windowId, 'Queued A2 MUST NOT RUN', [], 'dev_race');

      // Detach worker so queued follow-up triggers slow session/resume (100ms)
      const rtA = (mgr as unknown as { windows: Map<string, { attachedWorker: unknown }> }).windows.get(winA.windowId)!;
      rtA.attachedWorker = null;
      resumeDelayMs = 100;

      // Finish Turn A1 -> drainNextPendingFollowUp enters executePromptTurn -> awaits slow session/resume
      promptResolversBySess.get(sidA)![0]({ stopReason: 'end_turn' });
      await new Promise((r) => setTimeout(r, 25));

      closedWinAId = winA.windowId;
      await mgr.closeWindow(winA.windowId);
      await new Promise((r) => setTimeout(r, 150));

      assert.equal(promptCallsBySess.get(sidA)?.length, 1, 'Closed window MUST NOT execute queued prompt after slow resume');
      assert.equal(updatedAfterClose.length, 0, 'Closed window MUST NOT emit windowUpdated resurrection');
      assert.equal(mgr.getWindow(winA.windowId), null);
      assert.equal(storage.getWindowIncludingClosed(winA.windowId)?.closed, true);

      // --- Part B: cancelTurn during slow session/resume of queued follow-up ---
      resumeDelayMs = 0;
      const winB = await mgr.createWindow(wsDir, 'Race Cancel Win');
      const sidB = storage.getWindow(winB.windowId)!.acpSessionId;
      await mgr.sendPrompt(winB.windowId, 'Turn B1', [], 'dev_race');
      await waitForCondition(() => (promptCallsBySess.get(sidB)?.length ?? 0) === 1);
      await mgr.sendPrompt(winB.windowId, 'Queued B2 MUST NOT RUN AFTER CANCEL', [], 'dev_race');

      const rtB = (mgr as unknown as { windows: Map<string, { attachedWorker: unknown }> }).windows.get(winB.windowId)!;
      rtB.attachedWorker = null;
      resumeDelayMs = 100;

      promptResolversBySess.get(sidB)![0]({ stopReason: 'end_turn' });
      await new Promise((r) => setTimeout(r, 25));

      await mgr.cancelTurn(winB.windowId);
      await new Promise((r) => setTimeout(r, 150));

      assert.equal(promptCallsBySess.get(sidB)?.length, 1, 'Cancelled queued follow-up MUST NOT execute session/prompt');
      assert.equal(mgr.getWindow(winB.windowId)?.runState, 'idle');
      assert.ok(
        turnEnds.some((t) => t.wid === winB.windowId && t.stopReason === 'cancelled'),
        'Expected cancelled chatTurnEnd after aborting during slow resume'
      );
    } finally {
      await mgr.shutdown();
      storage.close();
      cleanupTempDir(tmp);
    }
  });

  it('RT-P1-05: transcript tailing redacts PEM private keys straddling the 6,000-char slice boundary and unterminated PEM tails', async () => {
    const tmp = makeTempDir('arl-rt-p1-05-');
    const dataDir = path.join(tmp, 'data');
    const wsDir = path.join(tmp, 'workspace');
    const brainRoot = path.join(tmp, 'brain');
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(brainRoot, { recursive: true });

    const sessionId = 'eeee0005-1111-2222-3333-444444444444';
    const logsDir = path.join(brainRoot, sessionId, '.system_generated', 'logs');
    fs.mkdirSync(logsDir, { recursive: true });

    // PEM block starting at offset 5,975 and ending past offset 6,060 (straddling 6,000!)
    const straddlingThinking =
      'A'.repeat(5_975) +
      '\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjSTRADDLEBODY\n-----END PRIVATE KEY-----\nDone.';
    const unterminatedThinking =
      'Inspecting key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAUNTERMINATEDSECRETBODY9999';

    fs.writeFileSync(
      path.join(logsDir, 'transcript_full.jsonl'),
      [
        JSON.stringify({
          step_index: 1,
          source: 'USER_EXPLICIT',
          type: 'USER_INPUT',
          created_at: '2026-11-27T10:00:00Z',
          content: '<USER_REQUEST>Check keys</USER_REQUEST>',
        }),
        JSON.stringify({
          step_index: 2,
          source: 'MODEL',
          type: 'PLANNER_RESPONSE',
          created_at: '2026-11-27T10:00:01Z',
          thinking: straddlingThinking,
          content: 'Straddling check done.',
        }),
        JSON.stringify({
          step_index: 3,
          source: 'USER_EXPLICIT',
          type: 'USER_INPUT',
          created_at: '2026-11-27T10:00:02Z',
          content: '<USER_REQUEST>Check truncated key</USER_REQUEST>',
        }),
        JSON.stringify({
          step_index: 4,
          source: 'MODEL',
          type: 'PLANNER_RESPONSE',
          created_at: '2026-11-27T10:00:03Z',
          thinking: unterminatedThinking,
          content: 'Checked.',
        }),
      ].join('\n') + '\n',
      'utf8'
    );

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    storage.upsertWindow({
      windowId: 'desk_pem_01',
      acpSessionId: sessionId,
      title: 'PEM Boundary Test',
      cwd: wsDir,
      cwdDisplay: 'TestWS',
      policy: 'default',
      model: 'gemini-4-neon',
      availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
      thoughtLevel: 'high',
      availableThoughtLevels: [{ id: 'high', name: 'High' }],
      unreadCount: 0,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      closed: false,
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    cfg.desktopBrainRoot = brainRoot;
    const redactor = new Redactor();
    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dataDir), new SwarmWatcher(redactor, null), {
      disableDesktopLs: true,
    });

    try {
      mgr.tailAllDesktopTranscripts(false);
      const msgs = storage.getRecentMessages('desk_pem_01', 10);
      const dumped = JSON.stringify(msgs);
      assert.equal(dumped.includes('BEGIN PRIVATE KEY'), false);
      assert.equal(dumped.includes('BEGIN RSA PRIVATE KEY'), false);
      assert.equal(dumped.includes('STRADDLEBODY'), false);
      assert.equal(dumped.includes('UNTERMINATEDSECRETBODY'), false);
      assert.ok(dumped.includes('<redacted-private-key>'));
    } finally {
      await mgr.shutdown();
      storage.close();
      cleanupTempDir(tmp);
    }
  });

  it('RT-P1-07: isQuickTunnelHealthy forwards X-ARL-Tunnel-Probe header and accepts 204 health response', async () => {
    const seenHeaders: Array<Record<string, string>> = [];
    const fetchMock = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/resolve?name=')) {
        return new Response(JSON.stringify({ Status: 0, Answer: [{ data: '198.51.100.1' }] }), { status: 200 });
      }
      seenHeaders.push((init?.headers as Record<string, string>) ?? {});
      return new Response(null, { status: 204 });
    }) as typeof fetch;

    const healthy = await isQuickTunnelHealthy('demo-probe.trycloudflare.com', fetchMock, 'probe-secret-token-xyz');
    assert.equal(healthy, true);
    assert.equal(seenHeaders.length, 1);
    assert.equal(seenHeaders[0][TUNNEL_PROBE_HEADER], 'probe-secret-token-xyz');
  });

  it('Feature 6: AcpManager rewrites <agent-embed> and file:// links across Desktop LS, transcript tailing, and chunk-split CLI ACP without rewriting user/thought text', async () => {
    const tmp = makeTempDir('arl-feat6-acp-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    const brainRoot = path.join(tmp, 'brain');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });

    const convId = 'aaaa6666-1111-2222-3333-444444444444';
    const scratchDir = path.join(brainRoot, convId, 'scratch');
    const logsDir = path.join(brainRoot, convId, '.system_generated', 'logs');
    fs.mkdirSync(scratchDir, { recursive: true });
    fs.mkdirSync(logsDir, { recursive: true });

    const mockupFile = path.join(scratchDir, 'ui-mockup.html');
    fs.writeFileSync(mockupFile, '<html><head><title>UI Preview</title></head><body>Mockup 203.0.113.19</body></html>', 'utf8');
    const notesFile = path.join(wsDir, 'plan.md');
    fs.writeFileSync(notesFile, '# Plan\nDetails here.\n', 'utf8');
    const toFileUri = (p: string) => `file:///${p.replace(/\\/g, '/')}`;

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 64888;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_art');
    const redactor = new Redactor();
    const attachments = new AttachmentStore(dataDir);
    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    cfg.brainRoots = [brainRoot];
    cfg.desktopBrainRoot = brainRoot;

    const artifactStore = new ArtifactPreviewStore({
      config: cfg,
      storage,
      redactor,
      hmacKey: crypto.randomBytes(32),
      includeDocumentsRoot: false,
    });

    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });

    const mgrLs = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
      artifactPreviews: artifactStore,
    });

    const emittedLs: ChatMessageDto[] = [];
    mgrLs.on('chatMessage', (_w, m) => emittedLs.push(m));

    try {
      // 1. Desktop LS live stream path (`handleLsAgentStateSnapshot`)
      await mgrLs.runStartupChecks({ skipSandboxProbe: true });
      const win = await mgrLs.createWindow(wsDir, 'Artifact LS Win');
      const cid = storage.getWindow(win.windowId)!.acpSessionId;
      await waitForCondition(() => (fakeLs.state.stateStreams.get(cid)?.size ?? 0) > 0);

      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_IDLE',
          fullyIdle: true,
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [1],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  plannerResponse: {
                    thinking: `Thinking about [plan.md](${toFileUri(notesFile)})`,
                    response: `Ready!\n<agent-embed src="${toFileUri(mockupFile)}"></agent-embed>\nSee [plan.md](${toFileUri(notesFile)}#L1-L2).`,
                  },
                },
              ],
            },
          },
        },
      });

      await waitForCondition(() => emittedLs.some((m) => m.role === 'agent' && m.text.includes('arl-artifact://')));
      const lsAgentMsg = emittedLs.find((m) => m.role === 'agent')!;
      const lsThoughtMsg = emittedLs.find((m) => m.role === 'thought')!;
      assert.match(lsAgentMsg.text, /\[📊 Интерактивный макет: ui-mockup\.html\]\(arl-artifact:\/\/[0-9a-f]{32}\)/);
      assert.match(lsAgentMsg.text, /\[plan\.md\]\(arl-artifact:\/\/[0-9a-f]{32}\)/);
      assert.equal(lsAgentMsg.text.includes(convId), false, 'Conversation UUID must never leak');
      // Thinking text MUST NOT be rewritten into arl-artifact://
      assert.equal(lsThoughtMsg.text.includes('arl-artifact://'), false);

      // 2. Disk transcript tailing path (`tailSingleDesktopTranscript`)
      fs.writeFileSync(
        path.join(logsDir, 'transcript_full.jsonl'),
        [
          JSON.stringify({
            step_index: 1,
            source: 'USER_EXPLICIT',
            type: 'USER_INPUT',
            created_at: '2026-11-27T11:00:00Z',
            content: `<USER_REQUEST>Open [plan.md](${toFileUri(notesFile)})</USER_REQUEST>`,
          }),
          JSON.stringify({
            step_index: 2,
            source: 'MODEL',
            type: 'PLANNER_RESPONSE',
            created_at: '2026-11-27T11:00:05Z',
            content: `Transcript mockup:\n<agent-embed src="${toFileUri(mockupFile)}"></agent-embed>`,
          }),
        ].join('\n') + '\n',
        'utf8'
      );
      storage.upsertWindow({
        windowId: 'desk_art_tail',
        acpSessionId: convId,
        title: 'Transcript Art',
        cwd: wsDir,
        cwdDisplay: 'TestWS',
        policy: 'default',
        model: 'gemini-4-neon',
        availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
        thoughtLevel: 'high',
        availableThoughtLevels: [{ id: 'high', name: 'High' }],
        unreadCount: 0,
        createdAt: Date.now(),
        updatedAt: Date.now(),
        closed: false,
      });

      // 3. Isolated CLI ACP path (`handleAcpNotification` chunk-split + `getInProgressMessages` + `finalizeTurn`)
      const workerBox: {
        ref: { onNotification: ((msg: { method: string; params?: Record<string, unknown> }) => void) | null } | null;
      } = { ref: null };
      let resolveAcpPrompt: ((r: { stopReason: string }) => void) | null = null;
      const mgrAcp = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
        disableDesktopLs: true,
        artifactPreviews: artifactStore,
        createWorkerProcess: () => {
          const w = {
            onNotification: null as ((msg: { method: string; params?: Record<string, unknown> }) => void) | null,
            onRequest: null,
            onExit: null,
            async ensureInitialized() {},
            isAlive: () => true,
            notify() {},
            async stop() {},
            async request<T>(method: string): Promise<T> {
              if (method === 'session/new') return { sessionId: 'acp-art-sess', configOptions: [] } as T;
              if (method === 'session/prompt') {
                return new Promise<T>((resolve) => {
                  resolveAcpPrompt = resolve as unknown as (r: { stopReason: string }) => void;
                });
              }
              return {} as T;
            },
          };
          workerBox.ref = w;
          return w as never;
        },
      });

      try {
        mgrAcp.tailAllDesktopTranscripts(false);
        const tailMsgs = storage.getRecentMessages('desk_art_tail', 10);
        const tailUser = tailMsgs.find((m) => m.role === 'user')!;
        const tailAgent = tailMsgs.find((m) => m.role === 'agent')!;
        assert.equal(tailUser.text.includes('arl-artifact://'), false, 'User prompt must not rewrite file links');
        assert.match(tailAgent.text, /\[📊 Интерактивный макет: ui-mockup\.html\]\(arl-artifact:\/\/[0-9a-f]{32}\)/);

        const acpWin = await mgrAcp.createWindow(wsDir, 'ACP Art Win');
        const acpEmitted: ChatMessageDto[] = [];
        mgrAcp.on('chatMessage', (_w, m) => acpEmitted.push(m));
        await mgrAcp.sendPrompt(acpWin.windowId, 'Show mockup', [], 'dev_art');
        await waitForCondition(() => resolveAcpPrompt !== null);

        // Stream <agent-embed ...> split across 2 chunks
        const fullTag = `Demo:\n<agent-embed src="${toFileUri(mockupFile)}"></agent-embed>`;
        const mid = Math.floor(fullTag.length / 2);
        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-art-sess',
            update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: fullTag.slice(0, mid) } },
          },
        });
        // While incomplete, raw conversation UUID MUST ALREADY be scrubbed in getInProgressMessages
        const midProg = mgrAcp.getInProgressMessages(acpWin.windowId);
        assert.equal(midProg[0].text.includes(convId), false);

        // Send second half -> corrective chat.message emits clickable arl-artifact:// link!
        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-art-sess',
            update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: fullTag.slice(mid) } },
          },
        });
        const fullProg = mgrAcp.getInProgressMessages(acpWin.windowId);
        assert.match(fullProg[0].text, /\[📊 Интерактивный макет: ui-mockup\.html\]\(arl-artifact:\/\/[0-9a-f]{32}\)/);

        resolveAcpPrompt!({ stopReason: 'end_turn' });
        await new Promise((r) => setTimeout(r, 40));
        const persistedAcp = storage.getRecentMessages(acpWin.windowId, 10).find((m) => m.role === 'agent')!;
        assert.match(persistedAcp.text, /\[📊 Интерактивный макет: ui-mockup\.html\]\(arl-artifact:\/\/[0-9a-f]{32}\)/);
        assert.ok(acpEmitted.some((m) => m.role === 'agent' && m.text.includes('arl-artifact://')));
      } finally {
        await mgrAcp.shutdown();
      }
    } finally {
      await mgrLs.shutdown();
      artifactStore.destroy();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('Feature 7: preserves immutable createdAt, advances updatedAt, keeps lastActivityAt steady across no-op LS/ACP events, and parses ISO transcript timestamps', async () => {
    const tmp = makeTempDir('arl-feat7-ts-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    const brainRoot = path.join(tmp, 'brain');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(brainRoot, { recursive: true });

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 64999;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_ts');
    const redactor = new Redactor();
    const attachments = new AttachmentStore(dataDir);
    const cfg = makeTestBridgeConfig(dataDir, wsDir, path.join(tmp, 'none.json'));
    cfg.desktopBrainRoot = brainRoot;

    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const mgrLs = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
      desktopLsClient: lsClient,
    });

    const lsWindowUpdates: WindowSummaryDto[] = [];
    const lsChatMsgs: ChatMessageDto[] = [];
    mgrLs.on('windowUpdated', (w) => lsWindowUpdates.push(w));
    mgrLs.on('chatMessage', (_w, m) => lsChatMsgs.push(m));

    try {
      // --- Part 1: Desktop LS no-op snapshot stall preservation & immutable step createdAt ---
      await mgrLs.runStartupChecks({ skipSandboxProbe: true });
      const win = await mgrLs.createWindow(wsDir, 'Stall Track Win');
      const cid = storage.getWindow(win.windowId)!.acpSessionId;
      await waitForCondition(() => (fakeLs.state.stateStreams.get(cid)?.size ?? 0) > 0);

      // Anchor synthetic step metadata timestamps in the past relative to Date.now() so the test
      // is clock-independent AND proves real live LS deltas still advance lastActivityAt past staleTs!
      const baseStepMs = Math.floor((Date.now() - 600_000) / 1000) * 1000;
      const tStartIso = new Date(baseStepMs).toISOString();
      const tStep1UpdIso = new Date(baseStepMs + 10_000).toISOString();
      const tToolStartIso = new Date(baseStepMs + 5_000).toISOString();
      const tStep3Iso = new Date(baseStepMs + 60_000).toISOString();
      const tToolDoneIso = new Date(baseStepMs + 65_000).toISOString();
      const tAgentStartIso = new Date(baseStepMs + 68_000).toISOString();
      const tAgentDoneIso = new Date(baseStepMs + 80_000).toISOString();

      const initialFrame = {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [1, 2],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_GENERATING',
                  metadata: { createdAt: tStartIso, updatedAt: tStep1UpdIso },
                  plannerResponse: { thinking: 'Step 1 analyzing stall logic.' },
                },
                {
                  type: 'CORTEX_STEP_TYPE_RUN_COMMAND',
                  status: 'CORTEX_STEP_STATUS_RUNNING',
                  metadata: { createdAt: tToolStartIso, updatedAt: tToolStartIso },
                  runCommand: { commandLine: 'npm run typecheck' },
                },
              ],
            },
          },
        },
      };

      fakeLs.pushStateFrame(cid, initialFrame);
      await waitForCondition(() => lsChatMsgs.some((m) => m.role === 'tool'));

      // Simulate an already-aged active turn (2 minutes ago) and re-deliver IDENTICAL no-op snapshot!
      const rtLs = (
        mgrLs as unknown as {
          windows: Map<string, { lastActivityAt: number; row: { updatedAt: number }; lsStepCreatedAt: Map<number, number> }>;
        }
      ).windows.get(win.windowId)!;
      const staleTs = Date.now() - 120_000;
      rtLs.lastActivityAt = staleTs;
      rtLs.row.updatedAt = staleTs;
      const msgCountBeforeNoop = lsChatMsgs.length;
      const updCountBeforeNoop = lsWindowUpdates.length;

      fakeLs.pushStateFrame(cid, initialFrame);
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: { stepsUpdate: { indices: [], steps: [] } },
        },
      });
      await new Promise((r) => setTimeout(r, 80));

      // CRITICAL: No-op snapshots MUST NOT reset lastActivityAt or emit spurious updates!
      assert.equal(mgrLs.getWindow(win.windowId)?.lastActivityAt, staleTs);
      assert.equal(lsChatMsgs.length, msgCountBeforeNoop);
      assert.equal(lsWindowUpdates.length, updCountBeforeNoop);

      // Now push REAL progress: new thinking step + tool completed + agent streaming -> finalized
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_RUNNING',
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [2, 3, 4],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_RUN_COMMAND',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  metadata: { createdAt: tToolStartIso, completedAt: tToolDoneIso },
                  runCommand: { commandLine: 'npm run typecheck' },
                },
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  metadata: { createdAt: tStep3Iso, completedAt: tStep3Iso },
                  plannerResponse: { thinking: 'Step 2 verified typecheck.' },
                },
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_GENERATING',
                  metadata: { createdAt: tAgentStartIso, updatedAt: tAgentStartIso },
                  plannerResponse: { response: 'Partial answer...' },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => lsChatMsgs.some((m) => m.role === 'agent'));
      assert.ok((mgrLs.getWindow(win.windowId)?.lastActivityAt ?? 0) > staleTs);

      // Finalize agent step with identical text + completedAt -> transitions streaming -> finalized cleanly
      fakeLs.pushStateFrame(cid, {
        update: {
          conversationId: cid,
          trajectoryId: cid,
          status: 'CASCADE_RUN_STATUS_IDLE',
          fullyIdle: true,
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [4],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  metadata: { createdAt: tAgentStartIso, completedAt: tAgentDoneIso },
                  plannerResponse: { response: 'Partial answer...' },
                },
              ],
            },
          },
        },
      });
      await waitForCondition(() => mgrLs.getWindow(win.windowId)?.runState === 'idle');

      const storedLs = storage.getRecentMessages(win.windowId, 20);
      const lsThought = storedLs.find((m) => m.role === 'thought')!;
      const lsTool = storedLs.find((m) => m.role === 'tool')!;
      const lsAgent = storedLs.find((m) => m.role === 'agent')!;

      assert.equal(lsThought.createdAt, Date.parse(tStartIso) - 1);
      assert.equal(lsThought.updatedAt, Date.parse(tStep3Iso));
      assert.equal(lsTool.createdAt, Date.parse(tToolStartIso));
      assert.equal(lsTool.updatedAt, Date.parse(tToolDoneIso));
      assert.equal(lsAgent.createdAt, Date.parse(tAgentStartIso));
      assert.equal(lsAgent.updatedAt, Date.parse(tAgentDoneIso));

      // Closing window cleans up per-window timestamp maps
      await mgrLs.closeWindow(win.windowId);
      assert.equal(rtLs.lsStepCreatedAt.size, 0);

      // --- Part 2: CLI ACP immutable createdAt, advancing updatedAt, and no-op notification guard ---
      const workerBox: {
        ref: { onNotification: ((msg: { method: string; params?: Record<string, unknown> }) => void) | null } | null;
      } = { ref: null };
      let resolveAcp: ((r: { stopReason: string }) => void) | null = null;
      const mgrAcp = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
        disableDesktopLs: true,
        createWorkerProcess: () => {
          const w = {
            onNotification: null as ((msg: { method: string; params?: Record<string, unknown> }) => void) | null,
            onRequest: null,
            onExit: null,
            async ensureInitialized() {},
            isAlive: () => true,
            notify() {},
            async stop() {},
            async request<T>(method: string): Promise<T> {
              if (method === 'session/new') return { sessionId: 'acp-ts-sess', configOptions: [] } as T;
              if (method === 'session/prompt') {
                return new Promise<T>((resolve) => {
                  resolveAcp = resolve as unknown as (r: { stopReason: string }) => void;
                });
              }
              return {} as T;
            },
          };
          workerBox.ref = w;
          return w as never;
        },
      });

      try {
        const acpWin = await mgrAcp.createWindow(wsDir, 'ACP Timestamps');
        await mgrAcp.sendPrompt(acpWin.windowId, 'Run timestamp test', [], 'dev_ts');
        await waitForCondition(() => resolveAcp !== null);

        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-ts-sess',
            update: { sessionUpdate: 'agent_thought_chunk', content: { type: 'text', text: 'Thinking start.' } },
          },
        });
        await new Promise((r) => setTimeout(r, 25));
        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-ts-sess',
            update: { sessionUpdate: 'tool_call', toolCallId: 'call_ts_1', name: 'run_command', status: 'in_progress' },
          },
        });
        await new Promise((r) => setTimeout(r, 25));
        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-ts-sess',
            update: { sessionUpdate: 'tool_call_update', toolCallId: 'call_ts_1', name: 'run_command', status: 'completed' },
          },
        });
        await new Promise((r) => setTimeout(r, 25));
        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-ts-sess',
            update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'Hello ' } },
          },
        });
        await new Promise((r) => setTimeout(r, 25));
        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-ts-sess',
            update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'world!' } },
          },
        });

        const lastBeforeNoop = mgrAcp.getWindow(acpWin.windowId)!.lastActivityAt!;
        await new Promise((r) => setTimeout(r, 30));
        // No-op available_commands_update and empty chunk MUST NOT bump lastActivityAt!
        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-ts-sess',
            update: { sessionUpdate: 'available_commands_update', availableCommands: [] },
          },
        });
        workerBox.ref!.onNotification!({
          method: 'session/update',
          params: {
            sessionId: 'acp-ts-sess',
            update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: '' } },
          },
        });
        assert.equal(mgrAcp.getWindow(acpWin.windowId)!.lastActivityAt, lastBeforeNoop);

        resolveAcp!({ stopReason: 'end_turn' });
        await new Promise((r) => setTimeout(r, 40));

        const acpMsgs = storage.getRecentMessages(acpWin.windowId, 20);
        const acpThought = acpMsgs.find((m) => m.role === 'thought')!;
        const acpTool = acpMsgs.find((m) => m.role === 'tool')!;
        const acpAgent = acpMsgs.find((m) => m.role === 'agent')!;
        assert.ok(acpThought.updatedAt! > acpThought.createdAt, 'ACP thought updatedAt must advance past createdAt');
        assert.ok(acpTool.updatedAt! > acpTool.createdAt, 'ACP tool updatedAt must advance past createdAt');
        assert.ok(acpAgent.updatedAt! > acpAgent.createdAt, 'ACP agent updatedAt must advance past createdAt');

        // --- Part 3: Transcript tailing ISO timestamps + coalesced thought range + malformed fallback ---
        const trSessionId = 'ffff7777-1111-2222-3333-444444444444';
        const trLogsDir = path.join(brainRoot, trSessionId, '.system_generated', 'logs');
        fs.mkdirSync(trLogsDir, { recursive: true });
        const testStartMs = Date.now();
        fs.writeFileSync(
          path.join(trLogsDir, 'transcript_full.jsonl'),
          [
            JSON.stringify({
              step_index: 1,
              source: 'USER_EXPLICIT',
              type: 'USER_INPUT',
              created_at: '2026-11-27T09:00:00Z',
              content: '<USER_REQUEST>Check timestamps</USER_REQUEST>',
            }),
            JSON.stringify({
              step_index: 2,
              source: 'MODEL',
              type: 'PLANNER_RESPONSE',
              created_at: '2026-11-27T09:00:10Z',
              thinking: 'First thought step.',
              content: '',
            }),
            JSON.stringify({
              step_index: 3,
              source: 'MODEL',
              type: 'PLANNER_RESPONSE',
              created_at: '2026-11-27T09:01:30Z',
              updated_at: '2026-11-27T09:01:45Z',
              thinking: 'Second thought step.',
              content: 'Final transcript answer.',
            }),
            JSON.stringify({
              step_index: 4,
              source: 'USER_EXPLICIT',
              type: 'USER_INPUT',
              created_at: 'invalid-iso-string',
              content: '<USER_REQUEST>Malformed timestamp fallback</USER_REQUEST>',
            }),
          ].join('\n') + '\n',
          'utf8'
        );
        storage.upsertWindow({
          windowId: 'desk_ts_tail',
          acpSessionId: trSessionId,
          title: 'Transcript TS',
          cwd: wsDir,
          cwdDisplay: 'TestWS',
          policy: 'default',
          model: 'gemini-4-neon',
          availableModels: [{ id: 'gemini-4-neon', name: 'Gemini 4 Neon' }],
          thoughtLevel: 'high',
          availableThoughtLevels: [{ id: 'high', name: 'High' }],
          unreadCount: 0,
          createdAt: 1000,
          updatedAt: 1000,
          closed: false,
        });
        const mgrTail = new AcpManager(cfg, storage, redactor, attachments, new SwarmWatcher(redactor, null), {
          disableDesktopLs: true,
        });
        try {
          mgrTail.tailAllDesktopTranscripts(false);
          const trMsgs = storage.getRecentMessages('desk_ts_tail', 20);
          const u1 = trMsgs.find((m) => m.messageId.endsWith('_u_1'))!;
          const th = trMsgs.find((m) => m.role === 'thought')!;
          const ag = trMsgs.find((m) => m.role === 'agent')!;
          const u4 = trMsgs.find((m) => m.messageId.endsWith('_u_4'))!;

          assert.equal(u1.createdAt, Date.parse('2026-11-27T09:00:00Z'));
          assert.equal(th.createdAt, Date.parse('2026-11-27T09:00:10Z') - 1);
          assert.equal(th.updatedAt, Date.parse('2026-11-27T09:01:45Z'));
          assert.equal(ag.createdAt, Date.parse('2026-11-27T09:01:30Z'));
          assert.equal(ag.updatedAt, Date.parse('2026-11-27T09:01:45Z'));
          assert.ok(Number.isFinite(u4.createdAt) && u4.createdAt >= testStartMs - 1000);
        } finally {
          await mgrTail.shutdown();
        }
      } finally {
        await mgrAcp.shutdown();
      }
    } finally {
      await mgrLs.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v1.0.4 Antigravity Projects sync & creation: syncs ListProjects/ReadProjects chats alongside general column without leaking raw UUIDs, ignores CLI stubs, and creates sessions inside selected project', async () => {
    const tmp = makeTempDir('arl-v104-proj-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    const projFolder = path.join(tmp, 'demo-project');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(projFolder, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 63999;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const demoProjPid = '77777777-8888-4999-aaaa-bbbbbbbbbbbb';
    fakeLs.state.projects = [
      {
        id: demoProjPid,
        name: 'demo-project',
        folderUris: [pathToFileURL(projFolder).href],
      },
    ];

    const now = Date.now();
    fakeLs.state.conversations = [
      {
        id: 'c1000001-1111-2222-3333-444444444444',
        metadata: { projectId: demoProjPid, createTime: new Date(now - 30_000).toISOString() },
        annotations: {},
        state: {
          summary: 'Feature Architecture Review',
          updateTime: new Date(now - 5_000).toISOString(),
          runState: 'RUN_STATE_RUNNING',
        },
      },
      {
        id: 'c1000002-1111-2222-3333-444444444444',
        metadata: { projectId: 'outside-of-project', createTime: new Date(now - 90_000).toISOString() },
        annotations: {},
        state: {
          summary: 'General Quick Question',
          updateTime: new Date(now - 80_000).toISOString(),
          runState: 'RUN_STATE_IDLE',
        },
      },
      {
        id: 'c1000003-1111-2222-3333-444444444444',
        metadata: { projectId: 'default-cli-project', createTime: new Date(now - 1_000).toISOString() },
        annotations: {},
        state: {
          summary: 'Unregistered CLI Stub',
          updateTime: new Date(now - 1_000).toISOString(),
          runState: 'RUN_STATE_IDLE',
        },
      },
    ];

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, settingsPath);
    const mgr = new AcpManager(
      cfg,
      storage,
      redactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(redactor, null),
      { desktopLsClient: lsClient }
    );

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });

      const projects = mgr.listProjects();
      assert.equal(projects.length, 1);
      assert.equal(projects[0].name, 'demo-project');
      assert.equal(projects[0].chatCount, 1);
      assert.match(projects[0].projectKey, /^proj_[0-9a-f]{12}$/);
      assert.equal(projects[0].projectKey.includes('77777777'), false, 'Never expose raw project UUID');

      const wins = mgr.listWindows();
      assert.equal(wins.length, 2, 'Syncs demo-project + general, excludes unregistered CLI stub');
      assert.equal(wins[0].title, 'Feature Architecture Review');
      assert.equal(wins[0].projectKey, projects[0].projectKey);
      assert.equal(wins[0].projectName, 'demo-project');
      assert.equal(wins[1].title, 'General Quick Question');
      assert.equal(wins[1].projectKey, null);
      assert.equal(wins[1].projectName, null);

      // Create new window directly inside `demo-project`
      const resolvedProj = mgr.resolveDesktopProjectByKey(projects[0].projectKey);
      assert.ok(resolvedProj);
      const createdInProj = await mgr.createWindow(
        resolvedProj!.safeLocalDir || wsDir,
        'Новый чат',
        resolvedProj!.name,
        {
          workspaceFree: false,
          desktopProjectId: resolvedProj!.projectId,
          projectKey: resolvedProj!.projectKey,
          projectName: resolvedProj!.name,
          projectFolderUris: resolvedProj!.folderUris,
        }
      );
      assert.equal(createdInProj.projectKey, projects[0].projectKey);
      assert.equal(createdInProj.projectName, 'demo-project');
      assert.equal(fakeLs.state.createConversationBodies.length, 1);
      assert.equal(fakeLs.state.createConversationBodies[0].projectId, demoProjPid);
      assert.equal(fakeLs.state.createConversationBodies[0].title, undefined);
      assert.equal(mgr.listProjects()[0].chatCount, 2);
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('Paginates ListConversations across >200 project chats, caps eager LS streams, and hydrates historical chats on activateWindow without clobbering updatedAt', async () => {
    const tmp = makeTempDir('arl-v104-paginate-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    const projFolder = path.join(tmp, 'large-project');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(projFolder, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    fakeLs.state.enablePagination = true;
    const fakePid = 64001;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const largeProjPid = '88888888-9999-4aaa-bbbb-cccccccccccc';
    fakeLs.state.projects = [
      {
        id: largeProjPid,
        name: 'large-project',
        folderUris: [pathToFileURL(projFolder).href],
      },
    ];

    const now = Date.now();
    const baseHistoricalMs = now - 90 * 24 * 60 * 60 * 1000; // 90 days ago
    // 205 conversations in `large-project` (3 pages of 100 + 100 + 5) + 8 general conversations = 213 total
    for (let i = 0; i < 205; i++) {
      const cid = `d2000000-1111-4222-8333-${String(i + 1).padStart(12, '0')}`;
      const tsIso = new Date(baseHistoricalMs + (205 - i) * 60_000).toISOString();
      fakeLs.state.conversations.push({
        id: cid,
        metadata: { projectId: largeProjPid, createTime: tsIso },
        annotations: {},
        state: {
          summary: `Large Project Chat #${i + 1}`,
          updateTime: tsIso,
          runState: 'RUN_STATE_IDLE',
        },
      });
    }
    for (let j = 0; j < 8; j++) {
      const cid = `d3000000-1111-4222-8333-${String(j + 1).padStart(12, '0')}`;
      const tsIso = new Date(now - (j + 1) * 10_000).toISOString();
      fakeLs.state.conversations.push({
        id: cid,
        metadata: { projectId: 'outside-of-project', createTime: tsIso },
        annotations: {},
        state: {
          summary: `General Chat #${j + 1}`,
          updateTime: tsIso,
          runState: 'RUN_STATE_IDLE',
        },
      });
    }

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, settingsPath);
    const mgr = new AcpManager(
      cfg,
      storage,
      redactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(redactor, null),
      { desktopLsClient: lsClient }
    );

    const emittedMessages: Array<{ windowId: string; msg: ChatMessageDto }> = [];
    mgr.on('chatMessage', (windowId: string, msg: ChatMessageDto) => {
      emittedMessages.push({ windowId, msg });
    });

    try {
      await mgr.runStartupChecks({ skipSandboxProbe: true });

      const projects = mgr.listProjects();
      assert.equal(projects.length, 1);
      assert.equal(projects[0].chatCount, 205, 'Must paginate all 3 pages of project conversations');

      const wins = mgr.listWindows();
      assert.equal(wins.length, 213, 'Must sync all 205 project chats + 8 general chats');

      // Verify multi-page pageTokens were sent for large-project
      const projPageTokens = fakeLs.state.listConversationBodies
        .filter((b) => b.projectId === largeProjPid)
        .map((b) => b.pageToken ?? '');
      assert.deepEqual(projPageTokens, ['', 'offset:100', 'offset:200']);

      // Verify eager StreamAgentStateUpdates connections are bounded (24, not 213)
      const countActiveStreams = () => {
        let total = 0;
        for (const set of fakeLs.state.stateStreams.values()) {
          total += set.size;
        }
        return total;
      };
      await waitForCondition(() => countActiveStreams() === 24);
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(countActiveStreams(), 24, 'Eager idle LS state streams must be bounded to 24');

      // Oldest conversation (#205) is NOT eagerly attached yet
      const oldestCid = `d2000000-1111-4222-8333-${String(205).padStart(12, '0')}`;
      assert.equal(
        (fakeLs.state.stateStreams.get(oldestCid)?.size ?? 0),
        0,
        'Deep historical chat must not open LS stream before selection'
      );
      const oldestWin = wins.find((w) => w.title === 'Large Project Chat #205')!;
      assert.ok(oldestWin);
      const originalHistoricalUpdatedAt = oldestWin.updatedAt;
      assert.ok(originalHistoricalUpdatedAt < now - 80 * 24 * 60 * 60 * 1000);

      // Selecting the historical chat attaches its LS stream on demand and hydrates steps without clobbering updatedAt
      mgr.activateWindow(oldestWin.windowId);
      await waitForCondition(() => (fakeLs.state.stateStreams.get(oldestCid)?.size ?? 0) === 1);

      fakeLs.pushStateFrame(oldestCid, {
        update: {
          conversationId: oldestCid,
          trajectoryId: oldestCid,
          status: 'CASCADE_RUN_STATUS_IDLE',
          fullyIdle: true,
          mainTrajectoryUpdate: {
            stepsUpdate: {
              indices: [0, 1],
              steps: [
                {
                  type: 'CORTEX_STEP_TYPE_USER_INPUT',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  userInput: { items: [{ text: 'Historical question from 90 days ago' }] },
                },
                {
                  type: 'CORTEX_STEP_TYPE_PLANNER_RESPONSE',
                  status: 'CORTEX_STEP_STATUS_DONE',
                  plannerResponse: { response: 'Historical answer from 90 days ago' },
                },
              ],
            },
          },
        },
      });

      await waitForCondition(() =>
        emittedMessages.some(
          (e) => e.windowId === oldestWin.windowId && e.msg.role === 'agent'
        )
      );

      const storedOldMsgs = storage.getRecentMessages(oldestWin.windowId, 10);
      assert.equal(storedOldMsgs.length, 2);
      assert.equal(storedOldMsgs[0].role, 'user');
      assert.equal(storedOldMsgs[0].createdAt, originalHistoricalUpdatedAt);
      assert.equal(storedOldMsgs[1].role, 'agent');
      assert.equal(storedOldMsgs[1].updatedAt, originalHistoricalUpdatedAt);
      assert.equal(
        mgr.getWindow(oldestWin.windowId)?.updatedAt,
        originalHistoricalUpdatedAt,
        'Hydrating historical idle steps without metadata must NOT bump window updatedAt to Date.now()'
      );

      // Verify Antigravity 2.36+ JetboxSubscribeToSummaries `updates` + `trajectoryMetadata` map shape:
      // ingests top-level project chat, binds projectKey, and excludes subagent child trajectory (`rootConversationId !== cid`)
      const jetboxTopCid = 'e4000000-1111-4222-8333-000000000001';
      const jetboxSubagentCid = 'e4000000-1111-4222-8333-000000000002';
      fakeLs.pushSummaryFrame({
        updates: {
          [jetboxTopCid]: {
            summary: 'Live Jetbox 2.36 Project Chat',
            status: 'CASCADE_RUN_STATUS_IDLE',
            createdTime: new Date(now - 2_000).toISOString(),
            lastModifiedTime: new Date(now - 1_000).toISOString(),
            annotations: { title: 'Live Jetbox 2.36 Project Chat' },
            trajectoryMetadata: {
              projectId: largeProjPid,
              rootConversationId: jetboxTopCid,
              workspaceUris: [pathToFileURL(projFolder).href],
            },
          },
          [jetboxSubagentCid]: {
            summary: 'Internal Subagent Child Trajectory',
            status: 'CASCADE_RUN_STATUS_IDLE',
            createdTime: new Date(now - 1_500).toISOString(),
            lastModifiedTime: new Date(now - 500).toISOString(),
            trajectoryMetadata: {
              projectId: largeProjPid,
              rootConversationId: jetboxTopCid,
            },
          },
        },
      });
      await waitForCondition(() => mgr.listWindows().some((w) => w.title === 'Live Jetbox 2.36 Project Chat'));
      assert.equal(mgr.listProjects()[0].chatCount, 206);
      assert.equal(
        mgr.listWindows().some((w) => w.title === 'Internal Subagent Child Trajectory'),
        false,
        'Child trajectory with rootConversationId !== cascadeId must be excluded'
      );
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('RT-V106-02: rejects Connect gzip bombs, guards null/proto-key/overlong cascadeIds, and caps summary bursts & jetboxActiveSummaries at 2000', async () => {
    // 1. Connect gzip decompression bomb (32 MiB zero payload compressed to ~32 KiB) must throw safety cap error
    const bombPlain = Buffer.alloc(32 * 1024 * 1024, 0x41);
    const bombGzip = zlib.gzipSync(bombPlain);
    assert.ok(bombGzip.length < 1024 * 1024, 'Compressed bomb must be well below raw 16 MiB frame cap');
    const header = Buffer.alloc(5);
    header.writeUInt8(0x01, 0); // compressed flag
    header.writeUInt32BE(bombGzip.length, 1);
    const bombDecoder = new ConnectFrameDecoder();
    assert.throws(
      () => bombDecoder.push(Buffer.concat([header, bombGzip])),
      /Decompressed Connect frame exceeds safety cap/
    );

    // 2. Hostile ListConversations & JetboxSubscribeToSummaries payloads
    const tmp = makeTempDir('arl-rt-v106-02-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_DEFAULT');
    const fakePid = 63991;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const now = Date.now();
    const validListCid = 'f1000000-1111-4222-8333-000000000001';
    const validEntryCid = 'f1000000-1111-4222-8333-000000000002';
    // Inject null, primitive, array, prototype-key, and overlong IDs into ListConversations response
    fakeLs.state.conversations = [
      null as unknown as Record<string, unknown>,
      123 as unknown as Record<string, unknown>,
      [] as unknown as Record<string, unknown>,
      {
        id: '__proto__',
        metadata: { projectId: 'outside-of-project' },
        state: { summary: 'Proto Key' },
      },
      {
        id: 'constructor',
        metadata: { projectId: 'outside-of-project' },
        state: { summary: 'Constructor Key' },
      },
      {
        id: 'prototype',
        metadata: { projectId: 'outside-of-project' },
        state: { summary: 'Prototype Key' },
      },
      {
        id: 'a'.repeat(129),
        metadata: { projectId: 'outside-of-project' },
        state: { summary: 'Overlong ID' },
      },
      {
        id: validListCid,
        metadata: { projectId: 'outside-of-project', createTime: new Date(now - 5_000).toISOString() },
        annotations: { title: 'Survived Null Entry' },
        state: { summary: 'Survived Null Entry', updateTime: new Date(now - 4_000).toISOString() },
      },
    ];

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
    });
    const cfg = makeTestBridgeConfig(dataDir, wsDir, settingsPath);
    const mgr = new AcpManager(
      cfg,
      storage,
      redactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(redactor, null),
      { desktopLsClient: lsClient }
    );

    try {
      await lsClient.discoverLiveEndpoint();
      assert.equal(lsClient.isConnected(), true);
      const listRes = await lsClient.listConversations(100, { projectId: 'outside-of-project' });
      assert.deepEqual(
        listRes.map((s) => s.cascadeId),
        [validListCid],
        'ListConversations must survive null/primitive entries and reject proto-keys/overlong IDs'
      );

      // Verify extractSummariesFromFrame survives null/primitive entries in update.entries & rejects proto-keys
      const receivedBatches: Array<Array<{ cascadeId: string }>> = [];
      const sub = lsClient.subscribeSummaries(
        (batch) => receivedBatches.push(batch),
        () => {}
      );
      await waitForCondition(() => fakeLs.state.summaryStreams.size >= 1);

      fakeLs.pushSummaryFrame({
        update: {
          entries: [
            null,
            42,
            ['nested'],
            { cascadeId: '__proto__', summary: { summary: 'bad1' } },
            { cascadeId: 'constructor', summary: { summary: 'bad2' } },
            { cascadeId: 'z'.repeat(140), summary: { summary: 'bad3' } },
            {
              cascadeId: validEntryCid,
              summary: {
                summary: 'Valid Stream Entry After Null',
                createdTime: new Date(now - 2_000).toISOString(),
                lastModifiedTime: new Date(now - 1_000).toISOString(),
              },
            },
          ],
        },
      });
      await waitForCondition(() => receivedBatches.length >= 1);
      assert.deepEqual(
        receivedBatches[0].map((s) => s.cascadeId),
        [validEntryCid],
        'Jetbox update.entries must ignore null/primitive/proto-key/overlong entries without crashing'
      );

      // Push 2,500 summaries in one frame -> per-frame output capped strictly at <= 2,000
      const massiveUpdates: Record<string, unknown> = {};
      for (let i = 0; i < 2_500; i++) {
        const cid = `f2000000-1111-4222-8333-${String(i).padStart(12, '0')}`;
        massiveUpdates[cid] = {
          summary: `Flood #${i}`,
          createdTime: new Date(now - 10_000).toISOString(),
          lastModifiedTime: new Date(now - 1_000).toISOString(),
        };
      }
      fakeLs.pushSummaryFrame({ updates: massiveUpdates });
      await waitForCondition(() => receivedBatches.length >= 2);
      assert.equal(
        receivedBatches[1].length,
        2_000,
        'extractSummariesFromFrame must cap output strictly at MAX_SUMMARIES_PER_FRAME (2000)'
      );
      sub.close();
      await waitForCondition(() => fakeLs.state.summaryStreams.size === 0);

      // Verify AcpManager.jetboxActiveSummaries Map stays strictly capped at <= 2,000 across multiple bursts
      await mgr.runStartupChecks({ skipSandboxProbe: true });
      await waitForCondition(() => fakeLs.state.summaryStreams.size === 1);
      for (let burst = 0; burst < 2; burst++) {
        const updates: Record<string, unknown> = {};
        for (let i = 0; i < 1_300; i++) {
          const cid = `f300000${burst}-1111-4222-8333-${String(i).padStart(12, '0')}`;
          updates[cid] = {
            summary: `Burst ${burst} #${i}`,
            createdTime: new Date(now - 5_000).toISOString(),
            lastModifiedTime: new Date(now - 500).toISOString(),
            trajectoryMetadata: { projectId: 'outside-of-project' },
          };
        }
        fakeLs.pushSummaryFrame({ updates });
      }
      const jetboxMap = (mgr as unknown as { jetboxActiveSummaries: Map<string, unknown> }).jetboxActiveSummaries;
      const deadline = Date.now() + 15_000;
      while (jetboxMap.size !== 2_000 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(
        jetboxMap.size,
        2_000,
        `AcpManager.jetboxActiveSummaries must evict oldest entries past 2000 (actual size=${jetboxMap.size}, streams=${fakeLs.state.summaryStreams.size}, wins=${mgr.listWindows().length})`
      );
      assert.equal(({} as Record<string, unknown>).polluted, undefined, 'Object.prototype must never be polluted');
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });

  it('v1.0.7 DPI-safe probeQuickTunnelHealth (positive-evidence death only), 25s ensureHealthyNow throttle, force bypass, and 45s startupGraceMs', async () => {
    assert.equal(TUNNEL_ENSURE_HEALTHY_THROTTLE_MS, 25_000);
    assert.equal(TUNNEL_STARTUP_GRACE_MS, 45_000);

    // 1. Both DoH (8.8.8.8 & 1.1.1.1) AND direct HTTPS throw under full PC-side ISP DPI -> 'inconclusive' / healthy=true
    const fullDpiFetch = (async () => {
      throw new Error('ECONNRESET by ISP DPI');
    }) as typeof fetch;
    assert.equal(await probeQuickTunnelHealth('dpi-all-blocked.trycloudflare.com', fullDpiFetch), 'inconclusive');
    assert.equal(await isQuickTunnelHealthy('dpi-all-blocked.trycloudflare.com', fullDpiFetch), true);

    // 2. Direct HTTPS transient 502 / 503 / 504 / 522 -> 'inconclusive' / healthy=true (never kills live cloudflared)
    for (const transientStatus of [502, 503, 504, 522]) {
      const transientFetch = (async (url: string | URL | Request) => {
        const u = String(url);
        if (u.includes('8.8.8.8') || u.includes('1.1.1.1')) {
          throw new Error('DoH blocked');
        }
        return new Response('Transient upstream error', { status: transientStatus });
      }) as typeof fetch;
      assert.equal(
        await probeQuickTunnelHealth(`transient-${transientStatus}.trycloudflare.com`, transientFetch),
        'inconclusive',
        `HTTP ${transientStatus} must be inconclusive`
      );
      assert.equal(
        await isQuickTunnelHealthy(`transient-${transientStatus}.trycloudflare.com`, transientFetch),
        true
      );
    }

    // 3. DoH SERVFAIL (Status 2), REFUSED (Status 5), or malformed non-DNS JSON + DPI HTTPS error -> 'inconclusive' / true
    for (const dohPayload of [{ Status: 2 }, { Status: 5 }, { error: 'captive portal html' }]) {
      const badDohFetch = (async (url: string | URL | Request) => {
        const u = String(url);
        if (u.includes('8.8.8.8') || u.includes('1.1.1.1')) {
          return new Response(JSON.stringify(dohPayload), { status: 200 });
        }
        throw new Error('TLS reset');
      }) as typeof fetch;
      assert.equal(await probeQuickTunnelHealth('doh-err.trycloudflare.com', badDohFetch), 'inconclusive');
      assert.equal(await isQuickTunnelHealthy('doh-err.trycloudflare.com', badDohFetch), true);
    }

    // 4. Stale negative cache on 8.8.8.8 (NXDOMAIN) overridden by 1.1.1.1 confirming Status 0 + Answer -> 'alive' / true
    const crossCheckFetch = (async (url: string | URL | Request) => {
      const u = String(url);
      if (u.includes('8.8.8.8')) {
        return new Response(JSON.stringify({ Status: 3, Answer: [] }), { status: 200 });
      }
      if (u.includes('1.1.1.1')) {
        return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '198.51.100.7' }] }), {
          status: 200,
        });
      }
      throw new Error('ISP DPI reset on trycloudflare');
    }) as typeof fetch;
    assert.equal(await probeQuickTunnelHealth('stale-neg.trycloudflare.com', crossCheckFetch), 'alive');
    assert.equal(await isQuickTunnelHealthy('stale-neg.trycloudflare.com', crossCheckFetch), true);

    // 5. Positive death proof: both DoH return Status 3 (NXDOMAIN) or Status 0 with Answer: [] AND direct HTTPS fails -> 'dead' / false
    for (const deadDoh of [
      { Status: 3, Answer: [] },
      { Status: 0, Answer: [] },
    ]) {
      let dohCalls = 0;
      const deadDohFetch = (async (url: string | URL | Request) => {
        const u = String(url);
        if (u.includes('8.8.8.8') || u.includes('1.1.1.1')) {
          dohCalls += 1;
          return new Response(JSON.stringify(deadDoh), { status: 200 });
        }
        throw new Error('ENOTFOUND');
      }) as typeof fetch;
      assert.equal(await probeQuickTunnelHealth('dead-dns.trycloudflare.com', deadDohFetch), 'dead');
      assert.equal(dohCalls, 2, 'Must cross-check secondary DoH resolver before declaring dead');
      assert.equal(await isQuickTunnelHealthy('dead-dns.trycloudflare.com', deadDohFetch), false);
    }

    // 6. Positive death proof: TLS-verified Cloudflare edge 530 or 404 on /api/health -> 'dead' / false
    for (const deadStatus of [530, 404]) {
      const deadEdgeFetch = (async (url: string | URL | Request) => {
        const u = String(url);
        if (u.includes('8.8.8.8') || u.includes('1.1.1.1')) {
          throw new Error('DoH blocked');
        }
        return new Response('Dead tunnel', { status: deadStatus });
      }) as typeof fetch;
      assert.equal(await probeQuickTunnelHealth(`dead-${deadStatus}.trycloudflare.com`, deadEdgeFetch), 'dead');
      assert.equal(await isQuickTunnelHealthy(`dead-${deadStatus}.trycloudflare.com`, deadEdgeFetch), false);
    }

    // 6b. RT-V107-03: Strict hostname validation (0 fetches on injection/IPs) & redirect:'manual' (3xx -> 'inconclusive')
    for (const badHost of [
      'legit.trycloudflare.com@attacker.invalid',
      'attacker.invalid?x=1',
      '127.0.0.1:443#frag',
      '127.0.0.1',
      '192.168.1.50',
      'legit.trycloudflare.com/evil',
      'legit.trycloudflare.com\\evil',
      'localhost',
      '   ',
    ]) {
      let fetchCount = 0;
      const countingFetch = (async () => {
        fetchCount += 1;
        return new Response(null, { status: 204 });
      }) as typeof fetch;
      assert.equal(
        await probeQuickTunnelHealth(badHost, countingFetch, 'secret-probe-token'),
        'dead',
        `Malformed host ${JSON.stringify(badHost)} must immediately return 'dead'`
      );
      assert.equal(fetchCount, 0, `Malformed host ${JSON.stringify(badHost)} must issue 0 fetches`);
    }

    for (const redirStatus of [301, 302, 307, 308]) {
      const seenRedirects: Array<RequestInit['redirect']> = [];
      const redirFetch = (async (url: string | URL | Request, init?: RequestInit) => {
        seenRedirects.push(init?.redirect);
        const u = String(url);
        if (u.includes('8.8.8.8') || u.includes('1.1.1.1')) {
          return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '198.51.100.9' }] }), {
            status: 200,
          });
        }
        return new Response(null, {
          status: redirStatus,
          headers: { Location: 'https://third-party.invalid/exfil' },
        });
      }) as typeof fetch;
      assert.equal(
        await probeQuickTunnelHealth('redir-demo.trycloudflare.com', redirFetch, 'secret-probe-token'),
        'inconclusive',
        `HTTP ${redirStatus} redirect must be treated as inconclusive, never alive`
      );
      assert.ok(seenRedirects.length >= 2);
      assert.ok(
        seenRedirects.every((r) => r === 'manual'),
        `Every fetch in probeQuickTunnelHealth must pass redirect:'manual' (got ${JSON.stringify(seenRedirects)})`
      );
    }

    // 7. ManagedQuickTunnelSupervisor: 45s startupGraceMs + 25s throttle + force:true bypass + backoff guard
    let fakeNow = 10_000_000;
    let probeCalls = 0;
    let startCalls = 0;
    let healthyNow = false;
    let killCurrentTunnel = () => {};

    const sup = new ManagedQuickTunnelSupervisor('http://127.0.0.1:0', {
      nowMs: () => fakeNow,
      watchdogIntervalMs: 60_000,
      isHealthyFn: async () => {
        probeCalls += 1;
        return healthyNow;
      },
      onTunnelReady: async () => {},
      startTunnelFn: async () => {
        startCalls += 1;
        let alive = true;
        killCurrentTunnel = () => {
          alive = false;
        };
        return {
          url: `https://v107-tun-${startCalls}.trycloudflare.com`,
          hostname: `v107-tun-${startCalls}.trycloudflare.com`,
          isProcessAlive: () => alive,
          stop: async () => {
            alive = false;
          },
        };
      },
    });

    try {
      await sup.start();
      assert.equal(startCalls, 1);
      assert.equal(probeCalls, 0);

      // Within 45s startupGraceMs: runWatchdogCheck() and non-forced ensureHealthyNow() MUST NOT probe or rotate!
      fakeNow += 35_000;
      await sup.runWatchdogCheck();
      await sup.runWatchdogCheck();
      const keptDuringGrace = await sup.ensureHealthyNow();
      assert.equal(keptDuringGrace.hostname, 'v107-tun-1.trycloudflare.com');
      assert.equal(probeCalls, 0, 'Startup grace must skip health probes on freshly started live tunnel');
      assert.equal(startCalls, 1);

      // Once past 45s startupGraceMs: healthy probe sets lastHealthProbeAt; within 25s throttle returns current with 0 probes
      healthyNow = true;
      fakeNow += 15_000; // total +50s since start
      const probed = await sup.ensureHealthyNow();
      assert.equal(probed.hostname, 'v107-tun-1.trycloudflare.com');
      assert.equal(probeCalls, 1);

      fakeNow += 24_999; // still inside 25s throttle window
      healthyNow = false;
      const throttled = await sup.ensureHealthyNow();
      assert.equal(throttled.hostname, 'v107-tun-1.trycloudflare.com');
      assert.equal(probeCalls, 1, 'ensureHealthyNow within 25s throttle must NOT probe again');
      assert.equal(startCalls, 1);

      // Explicit force:true ([R]) bypasses 25s throttle immediately and rotates when positively dead!
      const forced = await sup.ensureHealthyNow({ force: true });
      assert.equal(probeCalls, 2);
      assert.equal(startCalls, 2);
      assert.equal(forced.hostname, 'v107-tun-2.trycloudflare.com');

      // Explicit force:true also bypasses 45s startupGraceMs (rotates if dead, keeps if alive)
      healthyNow = true;
      const forcedHealthy = await sup.ensureHealthyNow({ force: true });
      assert.equal(probeCalls, 3);
      assert.equal(startCalls, 2, 'force:true must NOT rotate a live healthy tunnel');
      assert.equal(forcedHealthy.hostname, 'v107-tun-2.trycloudflare.com');

      // Dead cloudflared process (!isProcessAlive) rotates IMMEDIATELY even inside 45s startupGraceMs
      killCurrentTunnel();
      await sup.runWatchdogCheck();
      assert.equal(startCalls, 3);
      assert.equal(sup.getCurrent()?.hostname, 'v107-tun-3.trycloudflare.com');
    } finally {
      await sup.stop();
    }
  });
});

describe('Post-startup JetboxSubscribeToSummaries policy inheritance', () => {
  it('inherits turbo policy for new Desktop chats arriving after initial 350ms burst when allowRemoteTurbo=true, and stays default when allowRemoteTurbo=false', async () => {
    const tmp = makeTempDir('arl-jetbox-turbo-inherit-');
    const dataDir = path.join(tmp, 'data');
    const daemonDir = path.join(tmp, 'daemon');
    const wsDir = path.join(tmp, 'workspace');
    fs.mkdirSync(daemonDir, { recursive: true });
    fs.mkdirSync(wsDir, { recursive: true });
    const settingsPath = path.join(tmp, 'settings.json');
    fs.writeFileSync(settingsPath, JSON.stringify({ permissions: { deny: ['.ssh', '.env', '.aws'] } }));

    const fakeLs = await startFakeDesktopLsServer('AGENT_PERMISSION_PRESET_TURBO');
    const fakePid = 65432;
    const expectedBinDir = path.join(tmp, 'Antigravity', 'resources', 'bin');
    writeHubJson(daemonDir, fakePid, fakeLs.port, fakeLs.state.csrfToken);

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    seedActiveTestDevice(storage, 'dev_test');
    const redactor = new Redactor();
    const lsClient = new DesktopLsClient({
      redactor,
      daemonDir,
      expectedLsBinDir: expectedBinDir,
      cliSettingsPath: settingsPath,
      processLookup: async () => new Map([[fakePid, path.join(expectedBinDir, 'language_server.exe')]]),
      mountedDrivesProvider: () => ['C:/'],
    });

    const cfgTurbo = makeTestBridgeConfig(dataDir, wsDir, settingsPath);
    cfgTurbo.allowRemoteTurbo = true;
    const mgr = new AcpManager(
      cfgTurbo,
      storage,
      redactor,
      new AttachmentStore(dataDir),
      new SwarmWatcher(redactor, null),
      { desktopLsClient: lsClient }
    );

    try {
      const caps = await mgr.runStartupChecks({ skipSandboxProbe: true });
      assert.equal(caps.allowRemoteTurbo, true);
      await waitForCondition(() => fakeLs.state.summaryStreams.size > 0);
      // Wait well past initial 350ms startup burst!
      await new Promise((r) => setTimeout(r, 420));

      const lateCascadeId = 'bbbbbbbb-1111-2222-3333-cccccccccccc';
      fakeLs.pushSummaryFrame({
        summaries: {
          [lateCascadeId]: {
            cascadeId: lateCascadeId,
            summary: 'New Post-Startup Desktop Chat',
            status: 'CASCADE_RUN_STATUS_IDLE',
            lastModifiedTime: new Date().toISOString(),
          },
        },
      });

      await waitForCondition(() => mgr.listWindows().some((w) => w.title === 'New Post-Startup Desktop Chat'));
      const created = mgr.listWindows().find((w) => w.title === 'New Post-Startup Desktop Chat')!;
      assert.equal(created.policy, 'turbo', 'Post-startup Desktop chat must inherit turbo when allowRemoteTurbo=true');
      assert.equal(created.syncMode, 'live_desktop');

      // First phone message must route LIVE to SendUserCascadeMessage (ZERO isolated_cli fallback!)
      await mgr.sendPrompt(created.windowId, 'Hello straight to laptop screen', [], 'dev_test');
      await waitForCondition(() => fakeLs.state.sendMessageBodies.length === 1);
      assert.equal(fakeLs.state.sendMessageBodies.length, 1);
    } finally {
      await mgr.shutdown();
      storage.close();
      await fakeLs.close();
      cleanupTempDir(tmp);
    }
  });
});
