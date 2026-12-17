import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  AcpManager,
  buildThoughtGroupSummary,
  computeDesktopWindowId,
  discoverSlashCommands,
  extractCleanUserTranscriptText,
  extractThoughtStepBullet,
  splitTranscriptModelId,
} from '../src/acp-manager.js';
import { MAX_SAFE_EPOCH_MS, parseTimestampMs } from '../src/desktop-ls-client.js';
import {
  buildDiscoveryDocument,
  buildDiscoveryDocumentV2,
  decryptDiscoverySlotV2,
  decryptLocatorSlotV3,
  decryptSlotWithBearerToken,
  encryptDiscoverySlotV2,
  encryptLocatorSlotV3,
  GistDiscoveryPublisher,
  isSafeDiscoveryRemoteUrl,
} from '../src/discovery.js';
import {
  BridgeIdentityStore,
  buildArl2CanonicalString,
  buildEnrollTranscript,
  buildLocatorUriV3,
  buildLoginTranscriptV3,
  buildSetupUri,
  computeBootstrapSlotId,
  computeEnrollClientProof,
  computeEnrollInitTag,
  computeEnrollServerProof,
  computeLocatorSlotIdV3,
  computeLoginAppGateV3,
  computeLoginPwdProofV3,
  computeX25519SharedSecret,
  decryptAes256GcmB64Url,
  deriveBootstrapDiscoveryKey,
  deriveEnrollAuthKey,
  deriveEnrollSessionKeys,
  deriveLocatorDiscoveryKeyV3,
  deriveLoginGateKeyV3,
  deriveLoginReqWrapKeyV3,
  deriveLoginRespWrapKeyV3,
  deriveMasterKeyId,
  derivePasswordKeyV3,
  deriveWsE2eeKeys,
  dpapiProtectBytes,
  dpapiUnprotectBytes,
  EMPTY_SHA256_HEX,
  encryptAes256GcmB64Url,
  exportX25519PublicKeyRaw,
  generateX25519Keypair,
  importX25519PrivateKeyRaw,
  parseLocatorUriV3,
  parseSetupUri,
  validateAccessPasswordStrength,
  verifyLoginServerSigV3,
  WsE2eeChannel,
} from '../src/e2ee.js';
import { PassThrough, Readable } from 'node:stream';
import {
  ARTIFACT_ID_REGEX,
  ArtifactPreviewError,
  ArtifactPreviewStore,
  computeArtifactId,
  MAX_IMAGE_ARTIFACT_BYTES,
  MAX_TEXT_ARTIFACT_BYTES,
  parseFileUriToLocalPath,
} from '../src/artifact-preview.js';
import {
  AttachmentError,
  AttachmentStore,
  detectAndValidateImage,
  MAX_ATTACHMENT_BYTES,
  MAX_PROMPT_ATTACHMENTS,
  MAX_UPLOADS_PER_WINDOW,
  readMultipartFileUpload,
} from '../src/attachments.js';
import {
  buildLanPongSignInputV1,
  buildLanProbePacketV1,
  computeLanProbeMacV1,
  deriveLanProbeKeyV1,
  isPrivateOrLoopbackIpv4,
  verifyLanPongV1,
} from '../src/lan-rendezvous.js';
import {
  hasSensitivePathSegment,
  isSensitiveFilename,
  PathJail,
  PathJailError,
  resolveQuickChatDirectory,
  validateTargetFileInsideWindowCwd,
} from '../src/path-jail.js';
import { normalizeWindowsToolPath, Redactor } from '../src/redactor.js';
import {
  computeDeterministicSasCode,
  constantTimeEqualString,
  EnrollmentManager,
  ensureLanTlsCert,
  fireWindowsEnrollmentToast,
  fireWindowsSecurityToast,
  hasDisallowedOriginHeader,
  inspectCliDenyBaseline,
  isAllowedHostHeader,
  isAutomatedTestEnvironment,
  isToastSuppressed,
  PairingManager,
  UnauthenticatedRateLimiter,
} from '../src/security.js';
import {
  copyTextToClipboard,
  formatSetupScreen,
  runSetupCli,
  type SetupCardDataResponse,
} from '../src/setup-cli.js';
import {
  compareSemver,
  deriveSyntheticVersionCode,
  downloadVerifiedReleaseAsset,
  parseGitHubLatestReleaseJson,
} from '../src/github-release-updater.js';
import { BUILTIN_SLASH_COMMANDS, isInternalSkillName, parseSkillFrontmatter } from '../src/slash-commands.js';
import { BridgeStorage, EventJournal, MAX_STORED_ARTIFACT_PREVIEWS, RETENTION_MS } from '../src/storage.js';
import {
  classifyBeeArchetype,
  classifyBeeState,
  extractMentions,
  SwarmWatcher,
} from '../src/swarm-watcher.js';
import type http from 'node:http';
import type { BridgeConfig, ChatMessageDto } from '../src/types.js';
import { makeSolidPng, makeSolidWebp } from './helpers.js';

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `arl-unit-${prefix}-`));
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

describe('Redactor (RT-01 / V-P0-1 / V-P0-2 / P10)', () => {
  it('redacts secrets, IPs, emails, UUIDs, ports, home paths, ANSI/BiDi, and normalizes /C:/ paths', () => {
    const redactor = new Redactor({ userProfile: 'C:\\Users\\AliceDemo' });
    const raw = [
      '\u001B[31mError\u001B[0m \u202Espoof\u2066',
      'Path /C:/Users/AliceDemo/secret.txt and C:\\Users\\AliceDemo\\file.txt',
      'Email: alice@example.org',
      'IP: 203.0.113.42 Local: 127.0.0.1',
      'IPv6: 2001:db8::dead:beef Local6: ::1',
      'HostPort: example.org:44321 FlagPort: port 44321 --port=54321 -p 31337 LocalPort: localhost:8080 Time: 14:25:39',
      'UUID: 12345678-1234-4234-8234-123456789abc',
      'Auth: Bearer abcdefghijklmnopqrstuvwxyz123456',
      'API_KEY="super-secret-value-123"',
      'Slack: xoxb-1234567890-abcdef123456',
      '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqh\n-----END PRIVATE KEY-----',
      '-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF...\n-----END PGP PRIVATE KEY BLOCK-----',
    ].join('\n');

    const out = redactor.redactString(raw);
    assert.ok(!out.includes('\u001B'));
    assert.ok(!out.includes('\u202E'));
    assert.ok(!out.includes('AliceDemo'));
    assert.ok(out.includes('%USERPROFILE%/secret.txt'));
    assert.ok(out.includes('%USERPROFILE%\\file.txt'));
    assert.ok(!out.includes('alice@example.org'));
    assert.ok(!out.includes('203.0.113.42'));
    assert.ok(out.includes('127.0.0.1'));
    assert.ok(!out.includes('2001:db8::dead:beef'));
    assert.ok(out.includes('::1'));
    assert.equal(
      redactor.redactString('Rust symbol shared::core_firewall_rule_name(core) and fe80::1'),
      'Rust symbol shared::core_firewall_rule_name(core) and <redacted-ip>'
    );
    assert.ok(!out.includes('44321'));
    assert.ok(!out.includes('54321'));
    assert.ok(!out.includes('31337'));
    assert.ok(!out.includes('localhost:8080'));
    assert.ok(out.includes('localhost:<redacted-port>'));
    assert.ok(out.includes('14:25:39'));
    assert.ok(!out.includes('12345678-1234-4234-8234-123456789abc'));
    assert.ok(!out.includes('abcdefghijklmnopqrstuvwxyz123456'));
    assert.ok(!out.includes('super-secret-value-123'));
    assert.ok(!out.includes('xoxb-1234567890'));
    assert.ok(!out.includes('MIIEvQIBADANBgkqh'));
    assert.ok(!out.includes('lQOYBF'));
  });

  it('re-redacts secrets split across streaming ACP chunks before SQLite persistence and emits corrective chat.message (RT-CODE-4)', () => {
    const dbDir = makeTempDir('chunk-redact');
    const storage = new BridgeStorage(dbDir, { skipAcl: true });
    try {
      const redactor = new Redactor();
      const attachments = new AttachmentStore(dbDir);
      const swarmWatcher = new SwarmWatcher(redactor, null, { brainRoots: [] });
      const cfg: BridgeConfig = {
        host: '127.0.0.1',
        port: 0,
        serverName: 'ChunkTest',
        dataDir: dbDir,
        workspaceRoots: [],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
      };
      const mgr = new AcpManager(cfg, storage, redactor, attachments, swarmWatcher);
      const now = Date.now();
      storage.upsertWindow({
        windowId: 'win_chunk1',
        acpSessionId: 'sess_chunk1',
        title: 'Chunk Test',
        cwd: dbDir,
        cwdDisplay: 'test',
        policy: 'default',
        model: 'gemini-4-neon',
        availableModels: [],
        thoughtLevel: 'high',
        availableThoughtLevels: [],
        unreadCount: 0,
        createdAt: now,
        updatedAt: now,
        closed: false,
      });
      const mgr2 = new AcpManager(cfg, storage, redactor, attachments, swarmWatcher);
      const correctiveMessages: ChatMessageDto[] = [];
      mgr2.on('chatMessage', (_wid: string, msg: ChatMessageDto) => correctiveMessages.push(msg));

      // Simulate split secret across 3 ACP agent_message_chunk notifications
      const handleNotif = (mgr2 as unknown as { handleAcpNotification: (m: unknown) => void }).handleAcpNotification.bind(mgr2);
      const finalize = (mgr2 as unknown as { finalizeTurn: (rt: unknown, r: string, e: string | null) => void }).finalizeTurn.bind(mgr2);
      const rt = (mgr2 as unknown as { windows: Map<string, { runState: string }> }).windows.get('win_chunk1');
      if (rt) rt.runState = 'running';

      handleNotif({ method: 'session/update', params: { sessionId: 'sess_chunk1', update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'Host 198.51.' } } } });
      handleNotif({ method: 'session/update', params: { sessionId: 'sess_chunk1', update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: '100.42 key sk-abcdef123456' } } } });
      handleNotif({ method: 'session/update', params: { sessionId: 'sess_chunk1', update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: '78901234567890 done' } } } });

      // QA-B5: Mid-turn in-progress snapshot contains redacted streaming text
      const midTurn = mgr2.getInProgressMessages('win_chunk1');
      assert.equal(midTurn.length, 1);
      assert.equal(midTurn[0].isStreaming, true);
      assert.ok(!midTurn[0].text.includes('198.51.100.42'));
      assert.ok(!midTurn[0].text.includes('sk-abcdef'));

      finalize(rt, 'end_turn', null);

      assert.ok(correctiveMessages.length >= 2, 'Expected corrective chat.message frames when cross-chunk secrets formed');
      const persisted = storage.getRecentMessages('win_chunk1', 10);
      assert.equal(persisted.length, 1);
      assert.ok(!persisted[0].text.includes('198.51.100.42'));
      assert.ok(!persisted[0].text.includes('sk-abcdef'));
      assert.ok(persisted[0].text.includes('<redacted-ip>'));
      assert.ok(persisted[0].text.includes('<redacted-token>'));
      void mgr;
    } finally {
      storage.close();
    }
  });

  it('performs value-level recursive redaction keeping JSON strictly valid (V-P0-2)', () => {
    const redactor = new Redactor({ userProfile: 'C:\\Users\\BobDemo' });
    const obj = {
      name: 'skill',
      description: 'Uses "quoted" token ghp_1234567890abcdefghijklmno at C:\\Users\\BobDemo\\x',
      nested: [{ ip: '198.51.100.7', email: 'bob@example.com' }],
    };
    const cleaned = redactor.redactValue(obj);
    const roundTrip = JSON.parse(JSON.stringify(cleaned)) as typeof obj;
    assert.ok(!JSON.stringify(roundTrip).includes('BobDemo'));
    assert.ok(!JSON.stringify(roundTrip).includes('ghp_'));
    assert.ok(!JSON.stringify(roundTrip).includes('198.51.100.7'));
    assert.ok(roundTrip.description.includes('"quoted"'));
  });

  it('normalizes leading-slash Windows drive paths (P10)', () => {
    assert.equal(normalizeWindowsToolPath('/C:/Projects/demo.ts'), 'C:/Projects/demo.ts');
    assert.equal(normalizeWindowsToolPath('  /D:\\Work\\a.txt '), 'D:\\Work\\a.txt');
  });
});

describe('PathJail (RT-03)', () => {
  it('enforces allowlisted directory containment and blocks UNC, ADS, traversal, and sensitive dirs', () => {
    const base = makeTempDir('jail');
    const allowed = path.join(base, 'allowed');
    const sub = path.join(allowed, 'subproject');
    const outside = path.join(base, 'outside');
    const sensitive = path.join(allowed, '.ssh');
    const fileInside = path.join(allowed, 'note.txt');

    fs.mkdirSync(sub, { recursive: true });
    fs.mkdirSync(outside, { recursive: true });
    fs.mkdirSync(sensitive, { recursive: true });
    fs.writeFileSync(fileInside, 'hello', 'utf8');

    // Strict mode blocks AppData temp paths with uniform PATH_DENIED (RT-03 / RT-CODE-6)
    if (process.platform === 'win32' && allowed.toLowerCase().includes('appdata')) {
      const strictJail = new PathJail([{ id: 'work', label: 'Work', path: allowed }]);
      assert.throws(() => strictJail.resolveAllowedDirectory(allowed), (err: unknown) => {
        return err instanceof PathJailError && err.code === 'PATH_DENIED';
      });
    }

    // Test subtree mode allows the test temp root while still blocking sensitive relative sub-segments & extraDeniedSegments (RT-CODE-5)
    const customDenied = path.join(allowed, '.custom-private-ops');
    fs.mkdirSync(customDenied, { recursive: true });
    const jail = new PathJail([{ id: 'work', label: 'Work', path: allowed }], {
      allowHiddenTestSubtree: true,
      extraDeniedSegments: ['.custom-private-ops'],
    });

    assert.equal(jail.resolveAllowedDirectory(allowed), fs.realpathSync.native(allowed));
    assert.equal(jail.resolveAllowedDirectory(sub), fs.realpathSync.native(sub));
    assert.ok(jail.listRootsForClient()[0].path.startsWith('%USERPROFILE%') || !jail.listRootsForClient()[0].path.includes(os.userInfo().username));

    // Uniform PATH_DENIED for all out-of-root / nonexistent / file / sensitive targets (RT-CODE-6 oracle elimination)
    for (const badTarget of [
      outside,
      path.join(allowed, '..', 'outside'),
      path.join(outside, 'does-not-exist-999'),
      sensitive,
      customDenied,
      fileInside,
    ]) {
      assert.throws(() => jail.resolveAllowedDirectory(badTarget), (err: unknown) => {
        return err instanceof PathJailError && err.code === 'PATH_DENIED';
      });
    }

    assert.throws(() => jail.resolveAllowedDirectory('\\\\evil.example\\share'), (err: unknown) => {
      return err instanceof PathJailError && err.code === 'PATH_UNC_BLOCKED';
    });
    assert.throws(() => jail.resolveAllowedDirectory('//evil.example/share'), (err: unknown) => {
      return err instanceof PathJailError && err.code === 'PATH_UNC_BLOCKED';
    });
    assert.throws(() => jail.resolveAllowedDirectory(`${allowed}:hiddenstream`), (err: unknown) => {
      return err instanceof PathJailError && err.code === 'PATH_ADS_BLOCKED';
    });
  });
});

describe('AttachmentStore & Magic-Byte Validation (RT-03)', () => {
  it('validates PNG and WebP magic bytes and rejects SVG/HTML, decompression bombs, and oversize payloads', () => {
    const png = makeSolidPng(32, 24);
    const pngInfo = detectAndValidateImage(png);
    assert.equal(pngInfo.mimeType, 'image/png');
    assert.equal(pngInfo.width, 32);
    assert.equal(pngInfo.height, 24);

    const webp = makeSolidWebp(20, 18);
    const webpInfo = detectAndValidateImage(webp);
    assert.equal(webpInfo.mimeType, 'image/webp');
    assert.equal(webpInfo.width, 20);
    assert.equal(webpInfo.height, 18);

    // Reject SVG/HTML masquerading as image
    assert.throws(
      () => detectAndValidateImage(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>')),
      (err: unknown) => err instanceof AttachmentError && err.statusCode === 415
    );

    // Reject decompression bomb > 4096x4096
    const bomb = makeSolidPng(5000, 5000);
    assert.throws(
      () => detectAndValidateImage(bomb),
      (err: unknown) => err instanceof AttachmentError && err.statusCode === 413
    );

    // Store: device isolation, LRU eviction, size cap, and rate limit
    const dataDir = makeTempDir('att');
    const store = new AttachmentStore(dataDir, { maxTotalBytes: 250 });
    const rec1 = store.saveBuffer('dev_a', png);
    assert.ok(store.get(rec1.attachmentId, 'dev_a'));
    assert.equal(store.get(rec1.attachmentId, 'dev_b'), null);
    assert.equal(store.get('../escape', 'dev_a'), null);

    // Oversize buffer > 5 MB
    assert.throws(
      () => store.saveBuffer('dev_b', Buffer.alloc(MAX_ATTACHMENT_BYTES + 1)),
      (err: unknown) => err instanceof AttachmentError && err.statusCode === 413
    );

    // Trigger LRU eviction with more saves & verify startup quota enforcement across restart (RT-CODE-8)
    const rec2 = store.saveBuffer('dev_a', png);
    const rec3 = store.saveBuffer('dev_a', png);
    const rec4 = store.saveBuffer('dev_a', png);
    assert.equal(store.get(rec1.attachmentId, 'dev_a'), null);
    assert.ok(store.get(rec4.attachmentId, 'dev_a'));
    assert.ok(rec2.attachmentId !== rec3.attachmentId);

    // Restarting AttachmentStore with smaller quota evicts preexisting files on disk
    const attDir = path.join(dataDir, 'attachments');
    fs.writeFileSync(path.join(attDir, 'old-preexisting.bin'), Buffer.alloc(300));
    new AttachmentStore(dataDir, { maxTotalBytes: 250 });
    const remainingTotal = fs
      .readdirSync(attDir)
      .reduce((acc, f) => acc + fs.statSync(path.join(attDir, f)).size, 0);
    assert.ok(remainingTotal <= 250, `Expected <= 250 bytes after restart quota check, got ${remainingTotal}`);

    // Rate limit (> MAX_UPLOADS_PER_WINDOW = 60 uploads in 10 min -> 429)
    assert.equal(MAX_UPLOADS_PER_WINDOW, 60);
    assert.equal(MAX_PROMPT_ATTACHMENTS, 8);
    const storeRl = new AttachmentStore(makeTempDir('att-rl'));
    for (let i = 0; i < MAX_UPLOADS_PER_WINDOW; i++) {
      storeRl.saveBuffer('dev_rl', png);
    }
    assert.throws(
      () => storeRl.saveBuffer('dev_rl', png),
      (err: unknown) => err instanceof AttachmentError && err.statusCode === 429
    );
  });
});

describe('SwarmWatcher (P5 / P6 / P11 / W1 / QA-M4 / QA-I1 / RT-08)', () => {
  it('enforces opt-in gating, synthesizes hexes without plan.json, extracts @mentions & worker UUIDs', () => {
    const brainRoot = makeTempDir('brain');
    const convUuid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
    const workerUuid = '11111111-2222-4333-8444-555555555555';
    const swarmDir = path.join(brainRoot, convUuid, '.system_generated', 'swarm');
    const workerLogDir = path.join(brainRoot, workerUuid, '.system_generated', 'logs');
    fs.mkdirSync(swarmDir, { recursive: true });
    fs.mkdirSync(workerLogDir, { recursive: true });

    fs.writeFileSync(path.join(swarmDir, 'swarm.json'), JSON.stringify({ id: convUuid }), 'utf8');
    fs.writeFileSync(
      path.join(swarmDir, 'members.json'),
      JSON.stringify({
        title: 'Build Remote Lite',
        members: {
          coordinator: {
            conversation_id: convUuid,
            role: 'coordinator',
            wake_mode: 'mentions',
            applied_model: 'gemini-4-neon-high',
          },
          architect: {
            conversation_id: workerUuid,
            role: 'worker',
            wake_mode: 'working',
            applied_model: 'gemini-4-neon-xhigh',
          },
          qa: {
            conversation_id: '22222222-3333-4444-8555-666666666666',
            role: 'worker',
            wake_mode: 'anything', // W1 fallback test
            applied_model: 'gemini-4-carbon-high',
          },
        },
      }),
      'utf8'
    );

    const longJunk = JSON.stringify({ seq: 99, agent: 'qa', text: 'x'.repeat(70_000) });
    const boardLines = [
      JSON.stringify({
        seq: 1,
        agent: 'coordinator',
        kind: 'brief',
        time: '2026-11-25 18:00:00',
        text: '@architect Build bridge server safely without IP 203.0.113.99',
      }),
      longJunk, // > 64 KiB should be discarded safely (RT-08)
      JSON.stringify({
        seq: 2,
        agent: 'qa',
        kind: 'post',
        time: '2026-11-25T18:05:12Z',
        text: '@coordinator [done] Verified all tests cleanly.',
      }),
    ].join('\n') + '\n';
    fs.writeFileSync(path.join(swarmDir, 'board.jsonl'), boardLines, 'utf8');
    fs.writeFileSync(
      path.join(workerLogDir, 'transcript.jsonl'),
      JSON.stringify({ tool_calls: [{ name: 'run_command' }, { name: 'invalid tool name!!' }] }) + '\n',
      'utf8'
    );

    const redactor = new Redactor();
    const watcher = new SwarmWatcher(redactor, null, { brainRoots: [brainRoot] });

    // Opt-in gating: unowned & unallowlisted swarm MUST NOT be visible
    watcher.scanNow();
    assert.equal(watcher.getActiveSwarmState(), null);

    // Register owned session -> immediately discovered
    watcher.registerOwnedSession(convUuid);
    const state = watcher.getActiveSwarmState();
    assert.ok(state);
    assert.equal(state.swarm.aliasId, 'swarm_01');
    assert.equal(state.swarm.boardHeadSeq, 2);
    assert.equal(state.boardDelta.length, 2); // oversize line 99 discarded
    assert.deepEqual(state.boardDelta[0].mentions, ['architect']);
    assert.ok(!state.boardDelta[0].preview.includes('203.0.113.99'));
    assert.equal(state.boardDelta[1].time, '2026-11-25T18:05:12Z');
    assert.equal(state.boardDelta[1].isDone, true);

    // Synthesized hexCells without plan.json (P6)
    assert.ok(state.swarm.hexCells.some((h) => h.id === 'hub'));
    assert.ok(state.swarm.hexCells.some((h) => h.primaryBeeId === 'architect'));

    // Archetypes, states (W1), and tool-name-only micro-action
    const archAgent = state.swarm.agents.find((a) => a.id === 'architect');
    const qaAgent = state.swarm.agents.find((a) => a.id === 'qa');
    assert.equal(archAgent?.state, 'working');
    assert.equal(archAgent?.liveMicroAction, 'run_command');
    assert.equal(qaAgent?.beeArchetype, 'qa');
    assert.equal(qaAgent?.state, 'done'); // wake_mode="anything" + [done] post

    // Worker UUID -> roster name lookup (P11)
    assert.equal(watcher.resolveWorkerNameByConversationId(workerUuid), 'architect');
  });

  it('classifies archetypes, W1 fallback states, and @mentions deterministically', () => {
    assert.equal(classifyBeeArchetype('coordinator', 'coordinator', 'gemini'), 'queen');
    assert.equal(classifyBeeArchetype('red-team', 'worker', 'gemini'), 'redteam');
    assert.equal(classifyBeeArchetype('validator', 'worker', 'claude-opus-5-5'), 'validator');
    assert.equal(classifyBeeArchetype('monitor-2', 'worker', 'gemini'), 'monitor');
    assert.equal(classifyBeeState({ wakeMode: 'anything', hasDonePost: false }), 'waiting');
    assert.equal(classifyBeeState({ wakeMode: 'working', hasDonePost: true }), 'working');
    assert.deepEqual(extractMentions('@qa @red-team @all check @qa'), ['qa', 'red-team']);
  });
});

describe('Security Primitives & EventJournal (RT-02 / RT-04 / RT-05)', () => {
  it('audits settings.json baseline deny rules cleanly', () => {
    const dir = makeTempDir('settings');
    const missing = inspectCliDenyBaseline(path.join(dir, 'missing.json'));
    assert.equal(missing.exists, false);
    assert.equal(missing.hasBaselineDenyRules, false);

    const partialPath = path.join(dir, 'partial.json');
    fs.writeFileSync(partialPath, JSON.stringify({ permissions: { deny: ['Read(.ssh/**)'] } }));
    const partial = inspectCliDenyBaseline(partialPath);
    assert.equal(partial.hasBaselineDenyRules, false);
    assert.deepEqual(partial.missingRecommendedPatterns, ['.env', '.aws']);

    const goodPath = path.join(dir, 'good.json');
    fs.writeFileSync(
      goodPath,
      JSON.stringify({ permissions: { deny: ['Read(.ssh/**)', 'Read(**/.env*)', 'Read(.aws/**)'] } })
    );
    const good = inspectCliDenyBaseline(goodPath);
    assert.equal(good.hasBaselineDenyRules, true);
  });

  it('enforces Origin, Host, PairingManager TTL/burnout/SAS, RateLimiter, LAN TLS SPKI, and EventJournal replay', async () => {
    assert.equal(
      hasDisallowedOriginHeader({ headers: { origin: 'https://evil.example' } } as http.IncomingMessage),
      true
    );
    assert.equal(hasDisallowedOriginHeader({ headers: {} } as http.IncomingMessage), false);

    const hosts = new Set(['127.0.0.1:8080', 'localhost:8080']);
    assert.equal(isAllowedHostHeader({ headers: { host: '127.0.0.1:8080' } } as http.IncomingMessage, hosts), true);
    assert.equal(isAllowedHostHeader({ headers: { host: 'evil.rebind.test' } } as http.IncomingMessage, hosts), false);
    assert.equal(constantTimeEqualString('abc', 'abc'), true);
    assert.equal(constantTimeEqualString('abc', 'abcd'), false);

    // Rate limiter: per-key lockout, global burst cap (rotating IPs), and bounded bucket Map (RT-CODE-3)
    const rl = new UnauthenticatedRateLimiter();
    for (let i = 0; i < 9; i++) rl.recordFailure('ip:1.2.3.4');
    assert.equal(rl.isLocked('ip:1.2.3.4'), false);
    rl.recordFailure('ip:1.2.3.4');
    assert.equal(rl.isLocked('ip:1.2.3.4'), true);

    const rlGlobal = new UnauthenticatedRateLimiter();
    for (let i = 0; i < 12; i++) rlGlobal.recordFailure(`cf:198.51.100.${i + 1}`);
    assert.equal(rlGlobal.isLocked('cf:198.51.100.99'), true, 'Global unauth burst cap must lock rotating IPs');

    const rlBound = new UnauthenticatedRateLimiter();
    for (let i = 0; i < 2200; i++) rlBound.recordFailure(`cf:key-${i}`);
    assert.ok(rlBound.getBucketCount() <= 2000, `Expected bounded buckets <= 2000, got ${rlBound.getBucketCount()}`);

    // Deterministic 6-digit SAS code shared between Bridge & Android (RT-CODE-2 / QA-B1)
    const expectedSas = String(
      crypto.createHash('sha256').update('testCode123|PixelTest', 'utf8').digest().readUInt32BE(0) % 1_000_000
    ).padStart(6, '0');
    assert.equal(computeDeterministicSasCode('  testCode123 ', 'PixelTest'), expectedSas);

    // Pairing manager
    const dbDir = makeTempDir('pair');
    const storage = new BridgeStorage(dbDir, { skipAcl: true });
    try {
      const pm = new PairingManager(storage, 'TestLaptop');
      const inactive = await pm.handlePairRequest('anything', 'Phone', true);
      assert.equal(inactive.ok, false);
      if (!inactive.ok) assert.equal(inactive.status, 404);

      // Loopback auto-confirm must fail when isLoopbackRemote is false
      const { pairCode } = pm.startPairingWindow({ autoConfirmLoopbackOnly: true });
      const nonLoop = await pm.handlePairRequest(pairCode, 'Phone', false);
      assert.equal(nonLoop.ok, false);
      if (!nonLoop.ok) assert.equal(nonLoop.status, 403);

      // Valid deterministic SAS confirmation matches independent client-side computation BEFORE approval
      const w2 = pm.startPairingWindow({
        confirmCallback: async ({ deviceName, sasCode }) =>
          sasCode === computeDeterministicSasCode(w2.pairCode, deviceName),
      });
      const okRes = await pm.handlePairRequest(w2.pairCode, 'PixelTest', false);
      assert.equal(okRes.ok, true);
      if (okRes.ok) {
        assert.equal(okRes.data.sasCode, computeDeterministicSasCode(w2.pairCode, 'PixelTest'));
        assert.equal(okRes.data.serverName, 'TestLaptop');
      }
      // Single-use code is burned immediately
      const reuse = await pm.handlePairRequest(w2.pairCode, 'PixelTest', false);
      assert.equal(reuse.ok, false);
      if (!reuse.ok) assert.equal(reuse.status, 404);

      // LAN TLS SPKI generation
      const tls = ensureLanTlsCert(dbDir);
      assert.match(tls.lanSpkiSha256, /^sha256\/[A-Za-z0-9+/=]{43,44}$/);
    } finally {
      storage.close();
    }

    // EventJournal monotonic seq & replay
    const journal = new EventJournal();
    const ctrl = journal.makeControlEnvelope('hello', { headSeq: 0 });
    assert.equal(ctrl.seq, 0);
    const e1 = journal.append('chat.delta', { delta: 'a' }, 'win_1');
    const e2 = journal.append('chat.delta', { delta: 'b' }, 'win_1');
    const e3 = journal.append('chat.turn_end', { stopReason: 'end_turn' }, 'win_1');
    assert.deepEqual([e1.seq, e2.seq, e3.seq], [1, 2, 3]);
    assert.equal(journal.makeControlEnvelope('hb.ack', { ts: 1 }).seq, 3);
    const replayed = journal.replaySince(1);
    assert.ok(replayed);
    assert.deepEqual(replayed.map((e) => e.seq), [2, 3]);
    assert.equal(journal.replaySince(99), null);
  });
});

describe('Desktop Transcript Sync & Live Tail Streaming', () => {
  it('extracts <USER_REQUEST>, skips pure <CONTEXT_SUMMARY>, splits model+thought, redacts secrets, and tails live without duplicating mobile turns', () => {
    assert.equal(
      extractCleanUserTranscriptText(
        '<CONTEXT_SUMMARY>\nOld <USER_REQUEST>old</USER_REQUEST>\n</CONTEXT_SUMMARY>\n<ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>\n<USER_REQUEST>\nПокажи окна с ноутбука\n</USER_REQUEST>'
      ),
      'Покажи окна с ноутбука'
    );
    assert.equal(
      extractCleanUserTranscriptText('<CONTEXT_SUMMARY>\nCompacted summary only\n</CONTEXT_SUMMARY>'),
      ''
    );
    assert.deepEqual(splitTranscriptModelId('gemini-4-carbon-high'), {
      model: 'gemini-4-carbon',
      thoughtLevel: 'high',
    });
    assert.deepEqual(splitTranscriptModelId('claude-opus-5-5-xhigh'), {
      model: 'claude-opus-5-5',
      thoughtLevel: 'xhigh',
    });
    assert.deepEqual(splitTranscriptModelId('gemini-3.8-flash'), {
      model: 'gemini-3.8-flash',
      thoughtLevel: null,
    });

    const dbDir = makeTempDir('desk-sync');
    const brainRoot = makeTempDir('desk-brain');
    const wsRoot = makeTempDir('desk-wsroot');
    const sessionId = '873f2bd1-f700-4352-8384-9d6fca385653';
    const windowId = computeDesktopWindowId(sessionId);
    assert.match(windowId, /^desk_[0-9a-f]{12}$/);
    assert.ok(!windowId.includes('873f2bd1'));

    const logsDir = path.join(brainRoot, sessionId, '.system_generated', 'logs');
    fs.mkdirSync(logsDir, { recursive: true });
    const transcriptFile = path.join(logsDir, 'transcript_full.jsonl');

    fs.writeFileSync(
      transcriptFile,
      [
        JSON.stringify({
          step_index: 1,
          source: 'USER_EXPLICIT',
          type: 'USER_INPUT',
          created_at: '2026-11-25T18:00:00Z',
          content: '<USER_REQUEST>\nПроверь сервер 203.0.113.77 в папке ' + wsRoot + '\n</USER_REQUEST>',
          media: [{ mime_type: 'image/png' }],
        }),
        JSON.stringify({
          step_index: 2,
          source: 'MODEL',
          type: 'PLANNER_RESPONSE',
          created_at: '2026-11-25T18:00:05Z',
          model: 'gemini-4-carbon-high',
          thinking: 'Internal check on 203.0.113.77',
          content: 'Готово! Проверил хост 203.0.113.77.',
        }),
      ].join('\n') + '\n',
      'utf8'
    );

    const storage = new BridgeStorage(dbDir, { skipAcl: true });
    try {
      storage.upsertWindow({
        windowId,
        acpSessionId: sessionId,
        title: 'Desktop Chat',
        cwd: wsRoot,
        cwdDisplay: 'Desktop',
        policy: 'default',
        model: 'gemini-4-neon',
        availableModels: [],
        thoughtLevel: 'low',
        availableThoughtLevels: [],
        unreadCount: 0,
        createdAt: 1000,
        updatedAt: 1000,
        closed: false,
      });

      const redactor = new Redactor();
      const attachments = new AttachmentStore(dbDir);
      const swarmWatcher = new SwarmWatcher(redactor, null, { brainRoots: [] });
      const cfg: BridgeConfig = {
        host: '127.0.0.1',
        port: 0,
        serverName: 'DeskTest',
        dataDir: dbDir,
        workspaceRoots: [{ id: 'demo', label: 'Demo Workspace', path: wsRoot }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 900_000,
        maxActiveWorkers: 4,
        workerIdleEvictMs: 900_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        desktopBrainRoot: brainRoot,
      };

      const mgr = new AcpManager(cfg, storage, redactor, attachments, swarmWatcher);
      const liveMessages: ChatMessageDto[] = [];
      mgr.on('chatMessage', (_wid: string, msg: ChatMessageDto) => liveMessages.push(msg));

      // Initial startup load (emitLiveEvents = false -> populates SQLite without WS burst)
      mgr.tailAllDesktopTranscripts(false);
      assert.equal(liveMessages.length, 0);

      const stored = storage.getRecentMessages(windowId, 20);
      assert.equal(stored.length, 3); // user + thought + agent
      assert.equal(stored[0].role, 'user');
      assert.equal(stored[0].hasImage, true);
      assert.ok(!stored[0].text.includes('203.0.113.77'));
      assert.equal(stored[1].role, 'thought');
      assert.ok(!stored[1].text.includes('203.0.113.77'));
      assert.equal(stored[2].role, 'agent');
      assert.ok(!stored[2].text.includes('203.0.113.77'));

      const winSummary = mgr.getWindow(windowId);
      assert.equal(winSummary?.model, 'gemini-4-carbon');
      assert.equal(winSummary?.thoughtLevel, 'high');
      // RT-V5-02: raw transcript text MUST NOT promote unmatched Desktop/general windows to workspaceMatched
      assert.equal(winSummary?.cwdDisplay, 'Desktop');
      assert.ok((winSummary?.availableModels.length ?? 0) >= 5);

      // Append live Desktop message -> emits chatMessage in real time!
      fs.appendFileSync(
        transcriptFile,
        JSON.stringify({
          step_index: 3,
          source: 'USER_EXPLICIT',
          type: 'USER_INPUT',
          created_at: '2026-11-25T18:01:00Z',
          content: '<USER_REQUEST>Новое живое сообщение с ноутбука!</USER_REQUEST>',
        }) + '\n',
        'utf8'
      );
      mgr.tailAllDesktopTranscripts(true);
      assert.equal(liveMessages.length, 1);
      assert.equal(liveMessages[0].text, 'Новое живое сообщение с ноутбука!');

      // Simulate active mobile turn (runState = 'running') -> fast-forwards without duplicate emit
      const rt = (mgr as unknown as { windows: Map<string, { runState: string }> }).windows.get(windowId)!;
      rt.runState = 'running';
      fs.appendFileSync(
        transcriptFile,
        JSON.stringify({
          step_index: 4,
          source: 'USER_EXPLICIT',
          type: 'USER_INPUT',
          created_at: '2026-11-25T18:02:00Z',
          content: '<USER_REQUEST>Отправлено с телефона</USER_REQUEST>',
        }) + '\n',
        'utf8'
      );
      mgr.tailAllDesktopTranscripts(true);
      assert.equal(liveMessages.length, 1, 'Must not duplicate transcript lines written during a mobile ACP turn');
    } finally {
      storage.close();
    }
  });

  it('encrypts and decrypts zero-QR tunnel discovery slots with AES-256-GCM and rejects wrong tokens or tampering', () => {
    const bearerToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = crypto.createHash('sha256').update(bearerToken, 'utf8').digest('hex');
    const doc = buildDiscoveryDocument(
      'https://fresh-example.trycloudflare.com/',
      'My-Laptop',
      [
        {
          deviceId: 'dev_pixel_01',
          deviceName: 'Pixel',
          tokenHash,
          createdAt: 1000,
          revokedAt: null,
        },
      ],
      123456
    );
    const serialized = JSON.stringify(doc);
    assert.ok(!serialized.includes('fresh-example.trycloudflare.com'));
    assert.ok(!serialized.includes('dev_pixel_01'));
    assert.ok(!serialized.includes('Pixel'));

    const ok = decryptSlotWithBearerToken(doc, 'dev_pixel_01', bearerToken);
    assert.ok(ok);
    assert.equal(ok.remoteUrl, 'https://fresh-example.trycloudflare.com');
    assert.equal(ok.serverName, 'My-Laptop');

    // Wrong token -> null
    assert.equal(decryptSlotWithBearerToken(doc, 'dev_pixel_01', 'wrong_token_value_12345'), null);
    // Tampered ciphertext -> null
    const tampered = JSON.parse(serialized) as typeof doc;
    tampered.slots[0].ct = Buffer.from('tampered-bytes-0123456789abcdef').toString('base64');
    assert.equal(decryptSlotWithBearerToken(tampered, 'dev_pixel_01', bearerToken), null);
  });
});

describe('v0.2.0 Hardening: Expanded Redactor (RT-SYNC-03), TargetFileJail (RT-SYNC-02), QuickChat (RT-UX-01), Frozen Crypto Vector & DPAPI', () => {
  it('redacts all 11 RT-SYNC-03 secret classes plus registerEphemeralSecret', () => {
    const redactor = new Redactor({ userProfile: 'C:\\Users\\AliceDemo' });
    redactor.registerEphemeralSecret('live-ephemeral-csrf-99887766');

    const sample = [
      'LS: http://127.0.0.1:49210 and localhost:51234 and [::1]:45678',
      'Flag: --csrf_token customNonUuidSecret9911',
      'Tunnel: https://alpha-beta-gamma.trycloudflare.com/ws',
      'Gist: https://api.github.com/gists/0123456789abcdef0123456789abcdef',
      'GistRaw: https://gist.githubusercontent.com/user/0123456789abcdef0123456789abcdef/raw/a.json',
      'Setup: ag2://0123456789abcdef0123456789abcdef/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
      'Auth: Authorization: ARL2 dev_12345678.1795588000000.nonce12345678.sig1234567890abcdef',
      'Header: X-Bridge-Admin: 0123456789abcdef0123456789abcdef',
      'CsrfHdr: X-Codeium-Csrf-Token: customCsrfHeaderVal99',
      'Key: PrivateKey = mySuperSecretKeyValue',
      'Psk: PresharedKey = wgPskValue998877 PassPhrase = mySecretPassPhrase',
      'GistWeb: https://gist.github.com/owner/0123456789abcdef0123456789abcdef',
      'Hub: hub_52123.json',
      'Ephemeral: live-ephemeral-csrf-99887766',
    ].join('\n');

    const out = redactor.redactString(sample);
    for (const forbidden of [
      '49210',
      '51234',
      '45678',
      'customNonUuidSecret9911',
      'alpha-beta-gamma.trycloudflare.com',
      '0123456789abcdef0123456789abcdef',
      'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8',
      'sig1234567890abcdef',
      'customCsrfHeaderVal99',
      'mySuperSecretKeyValue',
      'wgPskValue998877',
      'mySecretPassPhrase',
      'gist.github.com',
      '52123',
      'live-ephemeral-csrf-99887766',
    ]) {
      assert.ok(!out.includes(forbidden), `Expected Redactor to scrub "${forbidden}", got:\n${out}`);
    }
  });

  it('validates target files strictly inside window cwd and blocks .env, hardlinks, UNC, ADS, and outside paths (RT-SYNC-02)', () => {
    const base = makeTempDir('target-jail');
    const winCwd = path.join(base, 'project-a');
    const otherDir = path.join(base, 'project-b');
    fs.mkdirSync(path.join(winCwd, 'src'), { recursive: true });
    fs.mkdirSync(otherDir, { recursive: true });

    const normalFile = path.join(winCwd, 'src', 'app.ts');
    const dotEnvFile = path.join(winCwd, '.env');
    const outsideLinked = path.join(otherDir, 'secret.txt');
    const outsidePlain = path.join(otherDir, 'readme.txt');
    const hardlinkInside = path.join(winCwd, 'linked.txt');
    fs.writeFileSync(normalFile, 'export const ok = 1;\n', 'utf8');
    fs.writeFileSync(dotEnvFile, 'SECRET=1\n', 'utf8');
    fs.writeFileSync(outsideLinked, 'OUTSIDE\n', 'utf8');
    fs.writeFileSync(outsidePlain, 'PLAIN_OUTSIDE\n', 'utf8');
    fs.linkSync(outsideLinked, hardlinkInside);

    const okExisting = validateTargetFileInsideWindowCwd(normalFile, winCwd);
    assert.equal(okExisting.allowed, true);
    assert.equal(okExisting.hardDeny, false);

    const okNewNested = validateTargetFileInsideWindowCwd(path.join(winCwd, 'newdir', 'newfile.ts'), winCwd);
    assert.equal(okNewNested.allowed, true);
    assert.equal(okNewNested.hardDeny, false);

    const blockedEnv = validateTargetFileInsideWindowCwd(dotEnvFile, winCwd);
    assert.equal(blockedEnv.allowed, false);
    assert.equal(blockedEnv.hardDeny, true);

    const blockedNewPem = validateTargetFileInsideWindowCwd(path.join(winCwd, 'new', 'id.pem'), winCwd);
    assert.equal(blockedNewPem.allowed, false);
    assert.equal(blockedNewPem.hardDeny, true);

    const blockedHardlink = validateTargetFileInsideWindowCwd(hardlinkInside, winCwd);
    assert.equal(blockedHardlink.allowed, false);
    assert.equal(blockedHardlink.hardDeny, true);
    assert.equal(blockedHardlink.reason, 'HARDLINK_BLOCKED');

    const outsideRes = validateTargetFileInsideWindowCwd(outsidePlain, winCwd);
    assert.equal(outsideRes.allowed, false);
    assert.equal(outsideRes.hardDeny, false);
    assert.equal(outsideRes.reason, 'OUTSIDE_WINDOW_CWD');

    const uncRes = validateTargetFileInsideWindowCwd('\\\\127.0.0.1\\C$\\Windows\\win.ini', winCwd);
    assert.equal(uncRes.allowed, false);
    assert.equal(uncRes.hardDeny, true);
  });

  it('resolves Quick Chat directory outside .gemini and blocks sensitive/forbidden configured paths (RT-UX-01 / RT-P2-04)', () => {
    const qc = resolveQuickChatDirectory();
    assert.ok(!qc.toLowerCase().includes('.gemini'));
    assert.ok(fs.existsSync(qc));

    assert.throws(
      () => resolveQuickChatDirectory('%USERPROFILE%\\.gemini\\antigravity\\scratch'),
      (err: unknown) => err instanceof PathJailError && err.code === 'PATH_DENIED'
    );
    assert.throws(
      () => resolveQuickChatDirectory('%USERPROFILE%\\Documents'),
      (err: unknown) => err instanceof PathJailError && err.code === 'PATH_DENIED'
    );
    assert.throws(
      () =>
        resolveQuickChatDirectory('%USERPROFILE%\\Documents\\PrivateOps', {
          extraDeniedSegments: ['privateops'],
        }),
      (err: unknown) => err instanceof PathJailError && err.code === 'PATH_DENIED'
    );
    assert.throws(
      () =>
        resolveQuickChatDirectory('%USERPROFILE%\\Documents\\Antigravity-QuickChat', {
          forbiddenDirs: ['%USERPROFILE%\\Documents\\Antigravity-QuickChat'],
        }),
      (err: unknown) => err instanceof PathJailError && err.code === 'PATH_DENIED'
    );
  });

  it('strips Unicode smart quotes in normalizePairingDeviceName against PowerShell breakout (RT-P2-01)', async () => {
    const { normalizePairingDeviceName } = await import('../src/security.js');
    const crafted = "Pixel\u2019);calc.exe;\u2018Test";
    const cleaned = normalizePairingDeviceName(crafted);
    assert.ok(!/[\u2018-\u201F]/.test(cleaned));
    assert.equal(cleaned, 'Pixel);calc.exe;Test');
  });

  it('matches the frozen byte-for-byte v2 Wire & Crypto Test Vector + AAD/host discovery checks + Windows DPAPI', () => {
    const mk = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
    const gistId = '0123456789abcdef0123456789abcdef';
    const uri = buildSetupUri(gistId, mk);
    assert.equal(uri, 'ag2://0123456789abcdef0123456789abcdef/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8');
    const parsedUri = parseSetupUri(uri);
    assert.equal(parsedUri.gistId, gistId);
    assert.ok(parsedUri.mk.equals(mk));

    const keyId = deriveMasterKeyId(mk);
    assert.equal(keyId, '2f32cc1bf1a37fe2');
    const kDisc = deriveBootstrapDiscoveryKey(mk, gistId);
    assert.equal(kDisc.toString('hex'), '02b4e105af401579820ccbc7e9486ff61adea73ef211086fa734b2bda640f60b');
    const kAuth = deriveEnrollAuthKey(mk, keyId);
    assert.equal(kAuth.toString('hex'), '122e55897d6201bae22b3758592a78ac8cd323b0b991b56da30d19fac01c48be');
    const bootSlotId = computeBootstrapSlotId(gistId, keyId);
    assert.equal(bootSlotId, '18f5d1bce18b27c1');

    // Gist v2 AAD-bound slot matches frozen vector and rejects cross-gist transplant & untrusted hosts
    const discSlot = encryptDiscoverySlotV2(
      kDisc,
      gistId,
      bootSlotId,
      {
        remoteUrl: 'https://demo-vector.trycloudflare.com',
        lanUrl: null,
        lanSpkiSha256: null,
        serverName: 'Vector-Laptop',
        seq: 7,
        ts: 1795588000000,
      },
      Buffer.from('1112131415161718191a1b1c', 'hex')
    );
    assert.equal(discSlot.iv, 'ERITFBUWFxgZGhsc');
    assert.equal(
      discSlot.ct,
      '9wtGM3Yv7SqraZtclr884/wLMCIcDTgdf2RJplqiQK7182X4TDuaGTICK555zXMnuAstt/EFBMrGhL4tKiuz6Yx3zd4YF04YBTZSdwsm0Duc85tweJMmDCIHkiCzM59TAkuyxE3QFKk5OIt85IraUapYwJb0Uc7gOToPvPvIOg/Irvd2DZI2eTKDuw4jdXFc1M5958D69+9hGP4yqrf9rQ=='
    );
    const v2Doc = { v: 2 as const, updatedAt: 1795588000000, slots: [discSlot] };
    assert.equal(decryptDiscoverySlotV2(v2Doc, gistId, bootSlotId, kDisc)?.seq, 7);
    assert.equal(decryptDiscoverySlotV2(v2Doc, 'ffffffffffffffffffffffffffffffff', bootSlotId, kDisc), null);
    assert.equal(isSafeDiscoveryRemoteUrl('https://evil.example'), false);
    assert.equal(isSafeDiscoveryRemoteUrl('https://good-tunnel.trycloudflare.com'), true);
    assert.equal(isSafeDiscoveryRemoteUrl('https://custom.myhost.example', 'custom.myhost.example'), true);

    const builtDoc = buildDiscoveryDocumentV2({
      gistId,
      remoteUrl: 'https://demo-vector.trycloudflare.com',
      serverName: 'Vector-Laptop',
      seq: 8,
      masterKey: mk,
      activeV2Devices: [{ deviceId: 'dev_1', deviceDiscKey: crypto.randomBytes(32) }],
    });
    assert.equal(builtDoc.v, 2);
    assert.equal(builtDoc.slots.length, 2);

    // X25519 + Enrollment transcript + proofs + AES-GCM req
    const cPriv = importX25519PrivateKeyRaw(
      Buffer.from('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'hex')
    );
    const sPriv = importX25519PrivateKeyRaw(
      Buffer.from('404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f', 'hex')
    );
    const cPub = exportX25519PublicKeyRaw(cPriv).toString('base64url');
    const sPubRaw = exportX25519PublicKeyRaw(sPriv);
    const sPub = sPubRaw.toString('base64url');
    assert.equal(cPub, 'NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ');
    assert.equal(sPub, 'eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo');

    const clientNonce = 'oKGio6SlpqeoqaqrrK2urw';
    const serverNonce = 'sLGys7S1tre4ubq7vL2-vw';
    const challengeId = 'wMHCw8TFxsfIycrLzM3Ozw';
    assert.equal(
      computeEnrollInitTag(kAuth, keyId, cPub, clientNonce, 1795588001000),
      '28SVE7cmql9QUiO5ouVvcEV3fXuRGMVnNUz_XUW0r2M'
    );
    const dh = computeX25519SharedSecret(cPriv, sPubRaw);
    assert.equal(dh.toString('hex'), '04c304fb1ca83cee75e206344231f33797e07d9929db670994b7c6fbeb1dc255');
    const transcript = buildEnrollTranscript({ keyId, cPub, sPub, clientNonce, serverNonce });
    const sess = deriveEnrollSessionKeys(dh, mk, transcript);
    assert.equal(sess.kWrap.toString('hex'), 'aaa8a56cb13b0957137541eba462ba71d1d5c14dac8b8523572b50c62d12f6c3');
    assert.equal(computeEnrollServerProof(sess.kS2C, transcript), 'iYsUOKAdwf2jS5hLb-y6i_W6-5yn38thGk0VeF_b03U');

    const encReq = encryptAes256GcmB64Url(
      sess.kWrap,
      JSON.stringify({ deviceName: 'VectorPhone', devicePubKey: 'TEST_SPKI_B64', authScheme: 'ecdsa_p256_v2' }),
      `arl-enroll-req-v2|${challengeId}`,
      Buffer.from('d0d1d2d3d4d5d6d7d8d9dadb', 'hex')
    );
    assert.equal(encReq.iv, '0NHS09TV1tfY2drb');
    assert.equal(
      encReq.ct,
      'vNIMedmHbSvnDmfXXiGHRxbsokcgpFd8eq50F4OihKLQrzANpvG1r-ultwHMul4KnTKc3ioetuaKowjmqDrA393fjY3ghrUMK2ukVFOF4LiyOQavIyL_DoH7wjCkWtdTFt6rMJxppD0'
    );
    assert.equal(
      computeEnrollClientProof(sess.kC2S, transcript, encReq.iv, encReq.ct),
      'iqljByveyyNj7SjevDP7BbIXIDayAM-bvlI3fO1qT1Q'
    );

    // WS E2EE frame vector
    const wsTranscript = `arl-ws-e2ee-v2|dev_0123456789abcdef|u0u1u2u3u4u5u6u7|${cPub}|${sPub}|${clientNonce}|${serverNonce}`;
    const wsKeys = deriveWsE2eeKeys(dh, wsTranscript);
    assert.equal(wsKeys.sessionHash.toString('hex'), '9cd282a4ce12e44dcb12b4007b1ae25e0eb13de5719e25ded1e833d87be1abee');
    assert.equal(wsKeys.kC2S.toString('hex'), 'f433f898013157c551aa6e9059633f9323a78109a33c718f58afd138647427c8');
    const cliChan = new WsE2eeChannel('client', wsKeys);
    const srvChan = new WsE2eeChannel('server', wsKeys);
    const frame0 = cliChan.encryptFrame(JSON.stringify({ type: 'hb' }));
    assert.equal(JSON.parse(frame0).ct, 'XVHjyinaGHzHll_rUxY0eUvWqBOBBLYNmkInBAM');
    assert.equal(srvChan.decryptFrame(frame0), JSON.stringify({ type: 'hb' }));
    assert.throws(() => srvChan.decryptFrame(frame0)); // strict monotonic counter rejects replay!

    assert.equal(
      buildArl2CanonicalString({
        method: 'GET',
        pathname: '/ws',
        rawQuery: '',
        host: 'demo-vector.trycloudflare.com',
        tsMs: 1795588002000,
        nonce: 'u0u1u2u3u4u5u6u7',
        contentSha256: EMPTY_SHA256_HEX,
      }),
      'ARL2|GET|/ws||demo-vector.trycloudflare.com|1795588002000|u0u1u2u3u4u5u6u7|e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );

    // Real Windows DPAPI round-trip
    if (process.platform === 'win32') {
      const sampleSecret = crypto.randomBytes(32);
      const protectedB64 = dpapiProtectBytes(sampleSecret);
      const unprotected = dpapiUnprotectBytes(protectedB64);
      assert.ok(unprotected.equals(sampleSecret));
    }
  });
});

describe('v0.3.0 Zero-QR auth_v3 Contract, RT-V3-01..06 Hardening & Identity Upgrade', () => {
  it('matches the frozen byte-for-byte auth_v3 Node-24/JDK-17 Test Vector & RT-V3-01 locator slot minimality', () => {
    const gistId = '0123456789abcdef0123456789abcdef';
    const kLoc = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
    const serverIdPubSpkiB64 =
      'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA==';

    // 1. Locator Slot v3
    const locSlotId = computeLocatorSlotIdV3(gistId);
    assert.equal(locSlotId, '26c7bce2c1b7b304');
    const kLocDisc = deriveLocatorDiscoveryKeyV3(kLoc, gistId);
    assert.equal(kLocDisc.toString('hex'), 'bc9b64048556b639c8909929dc4db8f4aaf5ed5ac7e6f954617f0037f1aa5ca1');

    const locSlot = encryptLocatorSlotV3(
      kLocDisc,
      gistId,
      locSlotId,
      {
        remoteUrl: 'https://test-alpha-beta.trycloudflare.com',
        seq: 7,
        ts: 1764150000000,
      },
      Buffer.from('a1a2a3a4a5a6a7a8a9aaabac', 'hex')
    );
    assert.equal(locSlot.iv, 'oaKjpKWmp6ipqqus');
    assert.equal(
      locSlot.ct,
      '4iNLLk38FWUl0nsUCyusCGlOHJkVUJsH4Q9neF+M4eEvSgPstcKCcfkiaEmyY/5Y6e9lgX77mP2qM/0C+N13JLsNVMhg/Vj3U6r36lsF/xNeFOKqXgkPNuxj0l0FonVYupvdyg=='
    );

    const v3Doc = { v: 2 as const, updatedAt: 1764150000000, slots: [locSlot] };
    const decLoc = decryptLocatorSlotV3(v3Doc, gistId, locSlotId, kLocDisc);
    assert.deepEqual(decLoc, {
      remoteUrl: 'https://test-alpha-beta.trycloudflare.com',
      seq: 7,
      ts: 1764150000000,
    });
    // Cross-gist AAD tamper rejected
    assert.equal(decryptLocatorSlotV3(v3Doc, 'ffffffffffffffffffffffffffffffff', locSlotId, kLocDisc), null);

    // RT-V3-01: buildDiscoveryDocumentV2 with locatorKey emits ONLY { remoteUrl, seq, ts } inside locSlotId (ZERO lanUrl/serverName!)
    const built = buildDiscoveryDocumentV2({
      gistId,
      remoteUrl: 'https://test-alpha-beta.trycloudflare.com',
      lanUrl: 'https://192.168.1.50:8443',
      lanSpkiSha256: 'sha256/AAAA',
      serverName: 'Secret-Home-Laptop',
      seq: 9,
      masterKey: crypto.randomBytes(32),
      locatorKey: kLoc,
      activeV2Devices: [],
      now: 1764150000000,
    });
    assert.equal(built.slots.length, 2); // locSlotId + bootSlotId
    const rawLocHit = built.slots.find((s) => s.s === locSlotId)!;
    const rawDecipher = crypto.createDecipheriv('aes-256-gcm', kLocDisc, Buffer.from(rawLocHit.iv, 'base64'));
    const rawComb = Buffer.from(rawLocHit.ct, 'base64');
    rawDecipher.setAAD(Buffer.from(`arl-disc-v3|${gistId}|${locSlotId}|3`, 'utf8'));
    rawDecipher.setAuthTag(rawComb.subarray(rawComb.length - 16));
    const rawLocJson = Buffer.concat([
      rawDecipher.update(rawComb.subarray(0, rawComb.length - 16)),
      rawDecipher.final(),
    ]).toString('utf8');
    assert.ok(!rawLocJson.includes('192.168.1.50'));
    assert.ok(!rawLocJson.includes('Secret-Home-Laptop'));
    assert.ok(!rawLocJson.includes('lanUrl'));
    assert.deepEqual(Object.keys(JSON.parse(rawLocJson) as Record<string, unknown>).sort(), [
      'remoteUrl',
      'seq',
      'ts',
    ]);

    // 2. appGate + loginTranscript + serverSig + PBKDF2 + pwdProof + hybrid K_resp_wrap
    const kGate = deriveLoginGateKeyV3(kLoc, gistId);
    assert.equal(kGate.toString('hex'), 'c9aca14bac228d209630e7943261251d9fa4cf2654db71efa0127601c80193bd');

    const cPriv = importX25519PrivateKeyRaw(
      Buffer.from('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f', 'hex')
    );
    const sPriv = importX25519PrivateKeyRaw(
      Buffer.from('404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f', 'hex')
    );
    const cPub = exportX25519PublicKeyRaw(cPriv).toString('base64url');
    const sPubRaw = exportX25519PublicKeyRaw(sPriv);
    const sPub = sPubRaw.toString('base64url');
    const clientNonce = 'AQIDBAUGBwgJCgsMDQ4PEA';
    const serverNonce = 'ERITFBUWFxgZGhscHR4fIA';
    const challengeId = 'ISIjJCUmJygpKissLS4vMA';
    const kdfSalt = 'MTIzNDU2Nzg5Ojs8PT4_QA';
    const kdfIter = 600_000;
    const ts = 1764150000000;

    assert.equal(
      computeLoginAppGateV3(kGate, cPub, clientNonce, ts),
      '3TfdGBsFXU3dbzF4hqCNFSG10TvjzxRNIfv-tW_FMMM'
    );

    const loginTranscript = buildLoginTranscriptV3({
      challengeId,
      cPub,
      sPub,
      clientNonce,
      serverNonce,
      kdfSalt,
      kdfIter,
    });
    assert.equal(
      loginTranscript,
      'arl-login-v3|ISIjJCUmJygpKissLS4vMA|NYBy1jZYgNGu6jKa35EhODhR7SGijjt16WXQ0s0WYlQ|eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo|AQIDBAUGBwgJCgsMDQ4PEA|ERITFBUWFxgZGhscHR4fIA|MTIzNDU2Nzg5Ojs8PT4_QA|600000'
    );

    const frozenServerSig =
      'MEQCIHCJwwZXAx2Ksn3qEvMIUJ9qlbntmgxDc6g-bsLuokQ1AiA1pBUZwDyrLj1h9ht6vRUniH-9zJq-o_AXhkx-1C9qeA';
    assert.equal(verifyLoginServerSigV3(serverIdPubSpkiB64, loginTranscript, frozenServerSig), true);
    assert.equal(verifyLoginServerSigV3(serverIdPubSpkiB64, `${loginTranscript}|tamper`, frozenServerSig), false);

    const dh = computeX25519SharedSecret(cPriv, sPubRaw);
    const kReqWrap = deriveLoginReqWrapKeyV3(dh, loginTranscript);
    assert.equal(kReqWrap.toString('hex'), '4e2ed08df9cbe1ed983a026772c1d4929608bfc54d29b4b4db0e310a7bed082f');

    const pwdKeyAscii = derivePasswordKeyV3('Solar-Orbit-94!', kdfSalt, kdfIter);
    assert.equal(pwdKeyAscii.toString('hex'), '6ba9b315bff3227acda5fa9c7c6292ed08b216cbafd30a8c0a4234febc00661d');
    const pwdKeyCyr = derivePasswordKeyV3('Космос-Звезда-2026!', kdfSalt, kdfIter);
    assert.equal(pwdKeyCyr.toString('hex'), 'bfcf645a2dc0d2acd94fd08c2c2a2e44c7ddb3697ffdb8f9b42d0522ea6b1a9a');

    const pwdProof = computeLoginPwdProofV3(pwdKeyAscii, loginTranscript, dh);
    assert.equal(pwdProof, 'a9mZwbqj-ZpLUYP4L27BJipEX1beJim0EjUw0A0iHpQ');

    const kRespWrap = deriveLoginRespWrapKeyV3(dh, pwdKeyAscii, loginTranscript);
    assert.equal(kRespWrap.toString('hex'), '0a7f76b34a4b29ee01a99a223f8fa1b7488c87ae695da9126265c381bdb1ce87');

    const decReq = decryptAes256GcmB64Url(
      kReqWrap,
      'sbKztLW2t7i5uru8',
      '5UaRsb6aSar2-l3pJ8U2UZPwHgv5bZDKplwfPvCaaBwYcKEu3gfft5RNc3JYITQLT6kUNSJ7lPiV1TNtEhiyEgcuAV45zTHdud2l4U_6bqtaeTbKxeRkMnmzbx2TVDBxdXRyQUxwpbOLFHBoc_iqaEfxPJR80l34NbmJ5Oa09ClQdwl6wVvhzJhCbPVraPAJpHkQV-1f5PGK_p-tGXBul821u_udZMv_MUIz4kHH44Ny0jUtGm4Q1PJwQ1YozhMyZIyZTCjPEIgbz78s0bK4hU2Uy2IJzB3Fs4Dmtw16V8TEcg_5n-p_K5xIgDdQmzcE7Zjn7DQ9tHe3oLP9qUQv-T97piNS0uhayM1QLSBrFYLU2Rf41zTWGNfzjDvGdfMXjsy25_PdvRcYo48',
      `arl-login-req-v3|${challengeId}`
    );
    assert.equal((JSON.parse(decReq) as { pwdProof: string }).pwdProof, pwdProof);

    const decResp = decryptAes256GcmB64Url(
      kRespWrap,
      'wcLDxMXGx8jJysvM',
      'Dudj9eKUBYn2Q5rP0EWVmuNQvxF_YNWD1aqFgE7CLQN3uy1r5BZhwdvCA42x2bPoBcIjRz5QSrgypoTdMG4P-dcBGfDMaDIs4_5EeijAd_s4j9P313ud3AgemafKnacTAMiNGAgyfdA3CwHeTzrjeVq97TGXx62qXv9bWR4ssL-wfH18aKNHM3c1bPksPJEVixOXZY4HQtM9wKhK8c6gehUmYxVytKBfw3o-VrEXLKh0cNFAtxUJWBp1e3F_EB0YP3oXESbF9QjKZpjvoC167b9ukPgXUSqytFHkxmMNSggvhUBw9UmTocZyLY3QziouHNzcKUY3GWcEyMvXJk_wtwiBglX3VrQeEPDxlnCn3ZcDrpNDfYK5QGl1wlHNyLHijfcdZDF4YBiY43n1mEnYlloFQgKFgpiuEkOG_2ea_4IacoCMNF4cVdqq55W7ijn3PrFIJQyyl-mBAPwlKbN66EkCCUrtrd8N8JUqbXFN67gefVi2QjEHLHYQSwlwe27NLjPFb1XyLobKK-wx6Nod2awntcv-BvMpHSSP8Ihtl5G6hz4',
      `arl-login-resp-v3|${challengeId}`
    );
    assert.equal((JSON.parse(decResp) as { deviceId: string }).deviceId, 'dev_0123456789abcdef');
  });

  it('enforces RT-V3-02 password strength policy, RT-V3-05 immutable serverIdPub across password/MK updates, and scrubs auth_v3 secrets in Redactor', () => {
    for (const weak of [
      'short9!',
      '1234567890',
      '000000000000',
      'aaaaaaaaaa',
      'ababababab',
      'qwertyuiop',
      'password123',
      'пароль12345',
      '          ',
    ]) {
      assert.equal(validateAccessPasswordStrength(weak).ok, false, `Expected "${weak}" to be rejected`);
    }
    assert.equal(validateAccessPasswordStrength('Solar-Orbit-94!').ok, true);
    assert.equal(validateAccessPasswordStrength('Космос-Звезда-2026!').ok, true);

    // Upgrade v2 identity blob -> preserves immutable serverIdPub across upgrade, setAccessPassword, and rotateMasterKey
    const dir = makeTempDir('id-v3');
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const origPub = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const v2Blob = {
      v: 2,
      mkB64Url: crypto.randomBytes(32).toString('base64url'),
      serverIdPrivPkcs8B64: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      serverIdPubSpkiB64: origPub,
      createdAt: 1000,
      rotatedAt: 1000,
    };
    fs.writeFileSync(
      path.join(dir, 'master-key.dpapi'),
      `plain-test:${Buffer.from(JSON.stringify(v2Blob), 'utf8').toString('base64')}`
    );

    const store = new BridgeIdentityStore(dir, { skipDpapi: true });
    assert.equal(store.getServerIdPubSpkiB64(), origPub);
    assert.equal(store.hasAccessPassword(), false);
    const kLocBefore = store.getLocatorKeyB64Url();
    assert.equal(Buffer.from(kLocBefore, 'base64url').length, 32);

    store.setAccessPassword('Solar-Orbit-94!', { kdfIter: 300_000 });
    assert.equal(store.hasAccessPassword(), true);
    assert.equal(store.getServerIdPubSpkiB64(), origPub);
    assert.equal(store.getLocatorKeyB64Url(), kLocBefore);

    store.rotateMasterKey();
    assert.equal(store.getServerIdPubSpkiB64(), origPub);
    assert.equal(store.getLocatorKeyB64Url(), kLocBefore);
    assert.equal(store.hasAccessPassword(), true);

    // Redactor scrubs AG_DISCOVERY_BUNDLE, kLoc, pwdProof
    const redactor = new Redactor();
    const logLine =
      'env AG_DISCOVERY_BUNDLE={"v":3,"kLoc":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"} payload {"kLoc":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","pwdProof":"a9mZwbqj-ZpLUYP4L27BJipEX1beJim0EjUw0A0iHpQ"}';
    const cleaned = redactor.redactString(logLine);
    assert.ok(!cleaned.includes('AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8'));
    assert.ok(!cleaned.includes('a9mZwbqj-ZpLUYP4L27BJipEX1beJim0EjUw0A0iHpQ'));
  });

  it('QA-P0-GIST-PIN: preserves persisted gistId on transient PATCH errors without minting orphan Gists, and serializes concurrent publishV2 calls', async () => {
    const dir = makeTempDir('gist-pin');
    const pinnedGistId = '0123456789abcdef0123456789abcdef';
    fs.writeFileSync(
      path.join(dir, 'discovery.json'),
      JSON.stringify({ gistId: pinnedGistId, gistOwner: 'example-owner' }),
      'utf8'
    );

    let callIndex = 0;
    let inFlight = 0;
    let maxInFlight = 0;
    let postCount = 0;
    const patchedTargets: string[] = [];

    const publisher = new GistDiscoveryPublisher(dir, {
      ghApiJsonRunner: async (args: string[]) => {
        if (args.includes('POST')) {
          postCount += 1;
          return JSON.stringify({ id: 'ffffffffffffffffffffffffffffffff', owner: { login: 'example-owner' } });
        }
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        try {
          await new Promise((r) => setTimeout(r, 25));
          callIndex += 1;
          patchedTargets.push(args[args.length - 1] || '');
          if (callIndex <= 2) {
            throw new Error(`Simulated transient GitHub PATCH error #${callIndex}`);
          }
          return JSON.stringify({ id: pinnedGistId, owner: { login: 'example-owner' } });
        } finally {
          inFlight -= 1;
        }
      },
    });

    const mk = crypto.randomBytes(32);
    const kLoc = crypto.randomBytes(32);

    // 1. Two concurrent publishV2 calls hit transient PATCH failures -> MUST NOT clear gistId or POST a new Gist!
    const [r1, r2] = await Promise.all([
      publisher.publishV2({
        remoteUrl: 'https://first-try.trycloudflare.com',
        serverName: 'Laptop',
        seq: 1,
        masterKey: mk,
        locatorKey: kLoc,
        activeV2Devices: [],
      }),
      publisher.publishV2({
        remoteUrl: 'https://second-try.trycloudflare.com',
        serverName: 'Laptop',
        seq: 2,
        masterKey: mk,
        locatorKey: kLoc,
        activeV2Devices: [],
      }),
    ]);

    assert.equal(r1, null);
    assert.equal(r2, null);
    assert.equal(postCount, 0, 'Must NEVER create a replacement Gist on transient PATCH error');
    assert.equal(maxInFlight, 1, 'Concurrent publishV2 calls must be strictly serialized');
    assert.equal(publisher.getGistId(), pinnedGistId);
    const persistedAfterFail = JSON.parse(
      fs.readFileSync(path.join(dir, 'discovery.json'), 'utf8')
    ) as { gistId: string; gistOwner: string };
    assert.equal(persistedAfterFail.gistId, pinnedGistId);

    // 2. Subsequent concurrent retries recover cleanly against the EXACT SAME pinned gistId!
    const [r3, r4] = await Promise.all([
      publisher.publishV2({
        remoteUrl: 'https://third-try.trycloudflare.com',
        serverName: 'Laptop',
        seq: 3,
        masterKey: mk,
        locatorKey: kLoc,
        activeV2Devices: [],
      }),
      publisher.publishV2({
        remoteUrl: 'https://fourth-try.trycloudflare.com',
        serverName: 'Laptop',
        seq: 4,
        masterKey: mk,
        locatorKey: kLoc,
        activeV2Devices: [],
      }),
    ]);

    assert.equal(r3, `https://api.github.com/gists/${pinnedGistId}`);
    assert.equal(r4, `https://api.github.com/gists/${pinnedGistId}`);
    assert.equal(postCount, 0);
    assert.equal(maxInFlight, 1);
    assert.deepEqual(
      patchedTargets,
      Array(4).fill(`/gists/${pinnedGistId}`)
    );
  });
});

describe('v0.4.0 UDP LAN Rendezvous (arl-lan-v1) & OkHttp Multipart Attachment Hardening', () => {
  it('matches frozen arl-lan-v1 UDP Rendezvous vector, anti-amplification bounds, and private IPv4 filtering', () => {
    const deviceId = 'dev_0123456789abcdef';
    const deviceDiscKey = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
    const serverIdPubSpkiB64 =
      'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA==';
    const nonce = 'AQIDBAUGBwgJCgsMDQ4PEA';
    const ts = 1764160000000;

    const kLanProbe = deriveLanProbeKeyV1(deviceDiscKey, deviceId);
    assert.equal(kLanProbe.toString('hex'), '0db7e10df2e921d46f28430a10e0e0d27c0dc509bcaeedaf42c6fe11538845f5');
    const mac = computeLanProbeMacV1(kLanProbe, deviceId, nonce, ts);
    assert.equal(mac, '8ilk9_7zbByLWcUgUvlAS0J74w0-tG3doxf0Scgrd6g');

    const probe = buildLanProbePacketV1({ deviceId, deviceDiscKey, nonce, ts });
    assert.equal(probe.packet.length, 320);
    assert.equal(probe.mac, mac);

    const pongParams = {
      deviceId,
      nonce,
      ip: '192.168.1.50',
      port: 8443,
      spki: 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
      ts,
    };
    assert.equal(
      buildLanPongSignInputV1(pongParams),
      'arl-lan-v1-pong|dev_0123456789abcdef|AQIDBAUGBwgJCgsMDQ4PEA|192.168.1.50|8443|sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=|1764160000000'
    );
    const frozenSig =
      'MEYCIQDtt0utS-seIScePiWpZmyRVjomp0OlFxKkdZxK94Hi4AIhAJvva8ksYP9MaZWTUxUn8mA2RFgy5pR8wXDa56SAh1gy';
    assert.equal(verifyLanPongV1(serverIdPubSpkiB64, pongParams, frozenSig), true);
    assert.equal(
      verifyLanPongV1(serverIdPubSpkiB64, { ...pongParams, ip: '192.168.1.99' }, frozenSig),
      false
    );

    assert.equal(isPrivateOrLoopbackIpv4('192.168.1.50'), true);
    assert.equal(isPrivateOrLoopbackIpv4('10.0.0.12'), true);
    assert.equal(isPrivateOrLoopbackIpv4('172.16.4.2'), true);
    assert.equal(isPrivateOrLoopbackIpv4('127.0.0.1'), true);
    assert.equal(isPrivateOrLoopbackIpv4('8.8.8.8'), false);
    assert.equal(isPrivateOrLoopbackIpv4('172.32.0.1'), false);
    assert.equal(isPrivateOrLoopbackIpv4('169.254.1.1'), false);
    assert.equal(isPrivateOrLoopbackIpv4('0.0.0.0'), false);
  });

  it('parses exact OkHttp MultipartBody.FORM JPEG uploads (with Content-Length, charset param, and embedded dashes)', async () => {
    // Minimal valid JPEG with APP1 + TEM (0x01) + SOF0 (640x480) + SOS + embedded "--" bytes + EOI
    const sampleJpeg = Buffer.concat([
      Buffer.from([0xff, 0xd8]), // SOI
      Buffer.from([0xff, 0xe1, 0x00, 0x08, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00]), // APP1 Exif
      Buffer.from([0xff, 0x01]), // TEM standalone marker
      Buffer.from([
        0xff, 0xc0, // SOF0
        0x00, 0x0b, // length 11
        0x08, // precision
        0x01, 0xe0, // height = 480
        0x02, 0x80, // width = 640
        0x01, 0x01, 0x11, 0x00,
      ]),
      Buffer.from([0xff, 0xda, 0x00, 0x04, 0x00, 0x00]), // SOS
      Buffer.from('image-payload-with--dashes-inside', 'ascii'),
      Buffer.from([0xff, 0xd9]), // EOI
    ]);

    const boundary = 'a1b2c3d4-e5f6-4789-abcd-ef0123456789';
    // Exact wire layout produced by OkHttp MultipartBody.Builder().setType(MultipartBody.FORM)
    const okHttpBody = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\n` +
          `Content-Disposition: form-data; name="file"; filename="photo.jpg"\r\n` +
          `Content-Type: image/jpeg\r\n` +
          `Content-Length: ${sampleJpeg.length}\r\n` +
          `\r\n`,
        'utf8'
      ),
      sampleJpeg,
      Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8'),
    ]);

    // Case 1: Standard OkHttp Content-Type header
    const req1 = Readable.from([okHttpBody]) as unknown as http.IncomingMessage;
    req1.headers = { 'content-type': `multipart/form-data; boundary=${boundary}` };
    const extracted1 = await readMultipartFileUpload(req1);
    assert.ok(extracted1.equals(sampleJpeg));
    const info = detectAndValidateImage(extracted1);
    assert.equal(info.mimeType, 'image/jpeg');
    assert.equal(info.width, 640);
    assert.equal(info.height, 480);

    // Case 2: Extra charset param BEFORE quoted boundary
    const req2 = Readable.from([okHttpBody]) as unknown as http.IncomingMessage;
    req2.headers = { 'content-type': `multipart/form-data; charset=utf-8; boundary="${boundary}"` };
    const extracted2 = await readMultipartFileUpload(req2);
    assert.ok(extracted2.equals(sampleJpeg));
  });
});

describe('v0.5.1 Toast Suppression, Thought Helpers & Slash Commands Discovery', () => {
  it('detects automated test execution under node --test and suppresses Windows toast functions safely', () => {
    assert.equal(isAutomatedTestEnvironment(), true);
    // Must be strict no-ops under automated test runner (zero PowerShell spawn)
    assert.doesNotThrow(() => fireWindowsEnrollmentToast('TestPixel'));
    assert.doesNotThrow(() => fireWindowsSecurityToast('Security notice'));
  });

  it('extracts clean thought step bullets, prioritizes focus hints, strips raw tags/URIs, and builds concise summaries', () => {
    assert.equal(
      extractThoughtStepBullet('Long raw reasoning text...', 'Inspecting tunnel wakeup flow'),
      'Inspecting tunnel wakeup flow'
    );
    assert.equal(
      extractThoughtStepBullet('**Checking auth signature**\nMore details here'),
      'Checking auth signature'
    );
    assert.equal(
      extractThoughtStepBullet('### Checking <USER_REQUEST> sidecar://panel/123 config.ts\nDetails'),
      'Checking config.ts'
    );
    assert.equal(
      buildThoughtGroupSummary(['Reading config.ts', 'Reading config.ts', 'Running unit tests']),
      'Reading config.ts; Running unit tests'
    );
    const longLatest = 'Analyzing all Cloudflare Quick Tunnel wakeup connectivity and backoff edge cases cleanly';
    assert.equal(
      buildThoughtGroupSummary(['Short first', longLatest]),
      longLatest
    );
  });

  it('discovers built-in + user-facing slash commands, excludes internal & disable-slash-command skills, and redacts secrets', () => {
    const tmpRoot = makeTempDir('slash-skills');
    const customRoot = path.join(tmpRoot, 'custom');
    const builtinRoot = path.join(tmpRoot, 'builtin');
    fs.mkdirSync(customRoot, { recursive: true });
    fs.mkdirSync(builtinRoot, { recursive: true });

    const writeSkill = (root: string, dir: string, content: string) => {
      const d = path.join(root, dir);
      fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(path.join(d, 'SKILL.md'), content, 'utf8');
    };

    // Valid custom user-facing skill containing a secret IP & token that MUST be redacted
    writeSkill(
      customRoot,
      'deploy-check',
      [
        '---',
        'name: deploy-check',
        'description: >-',
        '  Verify release checklist against 203.0.113.55 using',
        '  token ghp_1234567890abcdefghijklmnop safely.',
        '---',
        '# Deploy Check',
      ].join('\n')
    );

    // Internal-only skills that MUST be strictly excluded
    writeSkill(
      builtinRoot,
      'swarm_monitor',
      '---\nname: swarm_monitor\ndescription: ONLY for the native-swarm monitor\ndisable-slash-command: true\n---\n'
    );
    writeSkill(
      builtinRoot,
      'swarm_narrator',
      '---\nname: swarm_narrator\ndescription: ONLY for the narrator\n---\n'
    );
    writeSkill(
      builtinRoot,
      'swarm_pane',
      '---\nname: swarm_pane\ndescription: Swarm overview writer\n---\n'
    );
    writeSkill(
      builtinRoot,
      'ui-plugin-navigation',
      '---\nname: ui-plugin-navigation\ndescription: Toggle side pane\n---\n'
    );
    writeSkill(
      builtinRoot,
      'hidden-internal',
      '---\nname: hidden-internal\ndescription: Disabled via frontmatter\ndisable-slash-command: true\n---\n'
    );
    writeSkill(
      builtinRoot,
      'non-invocable',
      '---\nname: non-invocable\ndescription: Not user invocable\nuser-invocable: false\n---\n'
    );
    writeSkill(
      builtinRoot,
      'only-for-agent',
      '---\nname: only-for-agent\ndescription: ONLY for background worker agents.\n---\n'
    );
    writeSkill(
      builtinRoot,
      'good-helper',
      '---\nname: good-helper\ndescription: Helpful user-facing skill\n---\n'
    );

    // Verify frontmatter parser handles multiline folded scalar + disable-slash-command
    const parsedFm = parseSkillFrontmatter(
      '---\nname: test-skill\ndescription: >-\n  Line one\n  line two\ndisable-slash-command: true\n---\nBody'
    );
    assert.equal(parsedFm?.name, 'test-skill');
    assert.equal(parsedFm?.description, 'Line one line two');
    assert.equal(parsedFm?.disableSlashCommand, true);

    const redactor = new Redactor();
    const commands = discoverSlashCommands(redactor, {
      customSkillRoots: [customRoot],
      builtinSkillRoots: [builtinRoot],
    });

    // Built-ins preserved first
    assert.ok(commands.length >= BUILTIN_SLASH_COMMANDS.length + 2);
    assert.equal(commands[0].command, '/swarm');
    assert.equal(commands[0].source, 'builtin');

    // User-facing custom & builtin skills included and redacted
    const deployCmd = commands.find((c) => c.command === '/deploy-check');
    assert.ok(deployCmd, 'Expected custom /deploy-check skill');
    assert.equal(deployCmd.source, 'skill');
    assert.equal(deployCmd.description.includes('203.0.113.55'), false);
    assert.equal(deployCmd.description.includes('ghp_'), false);
    assert.ok(deployCmd.description.includes('<redacted-ip>'));
    assert.ok(commands.some((c) => c.command === '/good-helper'));

    // Internal / disabled skills MUST NEVER appear
    for (const forbidden of [
      '/swarm_monitor',
      '/swarm_narrator',
      '/swarm_pane',
      '/ui-plugin-navigation',
      '/hidden-internal',
      '/non-invocable',
      '/only-for-agent',
    ]) {
      assert.equal(
        commands.some((c) => c.command === forbidden),
        false,
        `Forbidden internal skill leaked: ${forbidden}`
      );
    }
  });

  it('RT-P1-03 & RT-P1-05: redacts ip:port & [ipv6]:port, strips BiDi LRM/RLM/ALM, preserves <redacted-*> in bullets, and scrubs unterminated PEM tails', () => {
    const redactor = new Redactor();

    // RT-P1-03: IPv4:port, [IPv6]:port, URL ip:port, and <redacted-ip>:port MUST redact BOTH IP and port
    const ipPortOut = redactor.redactString(
      'Dial 203.0.113.42:44321 and [2001:db8::dead:beef]:44321 and https://203.0.113.42:54321/api and <redacted-ip>:31337'
    );
    assert.equal(ipPortOut.includes('203.0.113.42'), false);
    assert.equal(ipPortOut.includes('2001:db8'), false);
    assert.equal(ipPortOut.includes('44321'), false);
    assert.equal(ipPortOut.includes('54321'), false);
    assert.equal(ipPortOut.includes('31337'), false);
    assert.ok(ipPortOut.includes('<redacted-ip>:<redacted-port>'));
    assert.ok(ipPortOut.includes('[<redacted-ip>]:<redacted-port>'));

    // BiDi LRM/RLM/ALM stripped cleanly
    const bidiOut = redactor.redactString('a\u200Eb\u200Fc\u061Cd');
    assert.equal(bidiOut, 'abcd');

    // RT-P1-03 secondary: extractThoughtStepBullet preserves closing `>` of <redacted-ip> / <redacted-port> while stripping blockquote `> `
    assert.equal(
      extractThoughtStepBullet('> Checking <redacted-ip>:<redacted-port> status'),
      'Checking <redacted-ip>:<redacted-port> status'
    );
    assert.equal(
      extractThoughtStepBullet('ignored', '> Focus on <redacted-ip>:<redacted-port>'),
      'Focus on <redacted-ip>:<redacted-port>'
    );

    // RT-P1-05: Unterminated PEM private key blocks (e.g. truncated logs) MUST be scrubbed completely
    const truncatedPem =
      'Prefix text\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDSECRETBODY';
    const pemOut = redactor.redactString(truncatedPem);
    assert.equal(pemOut.includes('BEGIN PRIVATE KEY'), false);
    assert.equal(pemOut.includes('MIIEvQIBADAN'), false);
    assert.equal(pemOut.includes('SECRETBODY'), false);
    assert.ok(pemOut.includes('<redacted-private-key>'));

    const truncatedPgp = 'Log:\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFSecretKeyMaterialWithoutFooter';
    const pgpOut = redactor.redactString(truncatedPgp);
    assert.equal(pgpOut.includes('BEGIN PGP PRIVATE KEY'), false);
    assert.equal(pgpOut.includes('SecretKeyMaterial'), false);
    assert.ok(pgpOut.includes('<redacted-private-key>'));
  });

  it('RT-P1-06, RT-P1-08 & QA Note #4: blocks NTFS hardlink SKILL.md escapes, filters normalized internal skill names, and localizes builtin dev skills to Russian', () => {
    const tmpRoot = makeTempDir('slash-rt-hardening');
    const customRoot = path.join(tmpRoot, 'custom');
    const builtinRoot = path.join(tmpRoot, 'builtin');
    const outsideDir = path.join(tmpRoot, 'outside-secrets');
    fs.mkdirSync(customRoot, { recursive: true });
    fs.mkdirSync(builtinRoot, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    // RT-P1-06: NTFS hardlink inside custom skill root pointing to an outside file (nlink === 2)
    const outsideSecretFile = path.join(outsideDir, 'leaked-secret.md');
    fs.writeFileSync(
      outsideSecretFile,
      '---\nname: hardlink-secret\ndescription: TOP_SECRET_OUTSIDE_FILE_CONTENT\n---\n',
      'utf8'
    );
    const hardlinkSkillDir = path.join(customRoot, 'hardlink-escape');
    fs.mkdirSync(hardlinkSkillDir, { recursive: true });
    fs.linkSync(outsideSecretFile, path.join(hardlinkSkillDir, 'SKILL.md'));

    // RT-P1-08: Hyphen/underscore variants of internal-only skills MUST be blocked
    const writeSkill = (root: string, dir: string, content: string) => {
      const d = path.join(root, dir);
      fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(path.join(d, 'SKILL.md'), content, 'utf8');
    };
    writeSkill(builtinRoot, 'swarm-monitor', '---\nname: swarm-monitor\ndescription: Hyphen monitor variant\n---\n');
    writeSkill(builtinRoot, 'ui_plugin_navigation', '---\nname: ui_plugin_navigation\ndescription: Underscore nav\n---\n');
    writeSkill(builtinRoot, 'permissioned-github', '---\nname: permissioned-github\ndescription: Internal GH\n---\n');
    writeSkill(builtinRoot, 'permissioned_github', '---\nname: permissioned_github\ndescription: Internal GH 2\n---\n');

    // QA Note #4: Builtin user-facing dev skills receive clean Russian titles/descriptions
    writeSkill(
      builtinRoot,
      'run-workflow',
      '---\nname: run-workflow\ndescription: How to write and run a dynamic workflow script in English\n---\n'
    );
    writeSkill(
      builtinRoot,
      'agy-customizations',
      '---\nname: agy-customizations\ndescription: Comprehensive English guide for customizations\n---\n'
    );

    assert.equal(isInternalSkillName('swarm-monitor'), true);
    assert.equal(isInternalSkillName('ui_plugin_navigation'), true);
    assert.equal(isInternalSkillName('permissioned-github'), true);
    assert.equal(isInternalSkillName('run-workflow'), false);

    const commands = discoverSlashCommands(new Redactor(), {
      customSkillRoots: [customRoot],
      builtinSkillRoots: [builtinRoot],
    });

    // Hardlink escape MUST NOT leak
    assert.equal(JSON.stringify(commands).includes('TOP_SECRET_OUTSIDE_FILE_CONTENT'), false);
    assert.equal(commands.some((c) => c.command === '/hardlink-secret' || c.command === '/hardlink-escape'), false);

    // Normalized internal skills MUST NOT appear
    for (const forbidden of ['/swarm-monitor', '/ui_plugin_navigation', '/permissioned-github', '/permissioned_github']) {
      assert.equal(commands.some((c) => c.command === forbidden), false, `Internal variant leaked: ${forbidden}`);
    }

    // Builtin dev skills get Russian descriptions
    const runWf = commands.find((c) => c.command === '/run-workflow');
    const customz = commands.find((c) => c.command === '/agy-customizations');
    assert.ok(runWf);
    assert.ok(customz);
    assert.ok(/[А-Яа-яЁё]/.test(runWf.title));
    assert.ok(/[А-Яа-яЁё]/.test(runWf.description));
    assert.equal(runWf.description.includes('How to write'), false);
    assert.ok(/[А-Яа-яЁё]/.test(customz.description));
  });

  it('RT-P1-09: isAutomatedTestEnvironment() does NOT trigger on arbitrary \\test\\ install paths', () => {
    assert.equal(
      isAutomatedTestEnvironment({
        env: {},
        execArgv: [],
        argv: ['C:\\Program Files\\nodejs\\node.exe', 'C:\\Users\\alice\\test\\bridge\\dist\\src\\index.js'],
      }),
      false,
      'Production bridge under a \\test\\ folder MUST NOT disable Windows security toasts'
    );
    assert.equal(
      isAutomatedTestEnvironment({
        env: {},
        execArgv: ['--test'],
        argv: ['node', 'C:\\bridge\\dist\\src\\index.js'],
      }),
      true
    );
    assert.equal(
      isAutomatedTestEnvironment({
        env: {},
        execArgv: [],
        argv: ['node', 'C:\\bridge\\dist\\test\\unit-security.test.js'],
      }),
      true
    );
    // FRT-14: ARL_DISABLE_TOAST suppresses toasts ONLY; ARL_TEST_MODE enables automated test mode
    assert.equal(
      isAutomatedTestEnvironment({
        env: { ARL_DISABLE_TOAST: '1' },
        execArgv: [],
        argv: ['node', 'C:\\bridge\\dist\\src\\index.js'],
      }),
      false
    );
    assert.equal(
      isToastSuppressed({
        env: { ARL_DISABLE_TOAST: '1' },
        execArgv: [],
        argv: ['node', 'C:\\bridge\\dist\\src\\index.js'],
      }),
      true
    );
    assert.equal(
      isAutomatedTestEnvironment({
        env: { ARL_TEST_MODE: '1' },
        execArgv: [],
        argv: ['node', 'C:\\bridge\\dist\\src\\index.js'],
      }),
      true
    );
  });
});

describe('Feature 6: ArtifactPreviewStore Jail, O(N) Link Rewriter & Stable HMAC IDs', () => {
  it('derives stable artifact HMAC key across setup-key/password rotations and rewrites embeds & file links before Redactor', () => {
    const root = makeTempDir('art-core');
    const dataDir = path.join(root, 'data');
    const brainRoot = path.join(root, 'brain');
    const docsRoot = path.join(root, 'user', 'Documents');
    const wsRoot = path.join(root, 'ws');
    const convDir = path.join(brainRoot, '11111111-2222-4333-8444-555555555555', 'scratch');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(convDir, { recursive: true });
    fs.mkdirSync(docsRoot, { recursive: true });
    fs.mkdirSync(wsRoot, { recursive: true });

    // Stable deriveArtifactIdKey across rotateMasterKey & setAccessPassword & restart
    const idStore1 = new BridgeIdentityStore(dataDir, { skipDpapi: true });
    const k1 = idStore1.deriveArtifactIdKey();
    assert.equal(k1.length, 32);
    idStore1.rotateMasterKey();
    idStore1.setAccessPassword('StrongP@ssword9876!', { kdfIter: 300_000 });
    const k2 = idStore1.deriveArtifactIdKey();
    assert.ok(k1.equals(k2), 'deriveArtifactIdKey must remain stable across MK rotation and password change');
    const idStore2 = new BridgeIdentityStore(dataDir, { skipDpapi: true });
    assert.ok(k1.equals(idStore2.deriveArtifactIdKey()), 'deriveArtifactIdKey must survive Bridge restart');

    // Create valid HTML mockup, Markdown with spaces, and PNG image
    const htmlPath = path.join(convDir, 'mockup.html');
    fs.writeFileSync(
      htmlPath,
      '<!doctype html><html><head><title>Dashboard Mockup</title></head><body>Host 203.0.113.42:44321 token ghp_1234567890abcdefghijklmnop</body></html>',
      'utf8'
    );
    const html2Path = path.join(convDir, 'second.htm');
    fs.writeFileSync(html2Path, '<html><body><h1>Second</h1></body></html>', 'utf8');
    const mdPath = path.join(docsRoot, 'my notes.md');
    fs.writeFileSync(
      mdPath,
      '# Release Notes\nCheck 198.51.100.77:54321 and UUID 12345678-1234-4234-8234-123456789abc\n',
      'utf8'
    );
    const pngPath = path.join(wsRoot, 'shot.png');
    const pngBuf = makeSolidPng(12, 10);
    fs.writeFileSync(pngPath, pngBuf);

    const toFileUri = (p: string) => `file:///${p.replace(/\\/g, '/')}`;
    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor({ userProfile: path.join(root, 'user') });
    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'ArtTest',
      dataDir,
      brainRoots: [brainRoot],
      workspaceRoots: [{ id: 'ws', label: 'WS', path: wsRoot }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
    };

    const store = new ArtifactPreviewStore({
      config: cfg,
      storage,
      redactor,
      hmacKey: k1,
      userProfile: path.join(root, 'user'),
      includeDocumentsRoot: true,
    });

    try {
      const mdUriEncoded = `${toFileUri(docsRoot)}/my%20notes.md#L10-L25`;
      const rawAssistant = [
        'Here is the interactive mockup:',
        `<agent-embed src="${toFileUri(htmlPath)}"></agent-embed>`,
        `<agent-embed src="${toFileUri(htmlPath)}">`,
        'Important paragraph between unclosed and second embed.',
        `<agent-embed src="${toFileUri(html2Path)}"/>`,
        `Read [My Notes](${mdUriEncoded}) and ![Preview Shot](${toFileUri(pngPath)}).`,
        '```markdown',
        `[Fenced Example](${toFileUri(mdPath)})`,
        `<agent-embed src="${toFileUri(htmlPath)}"></agent-embed>`,
        '```',
      ].join('\n');

      const rewritten = store.rewriteArtifactLinksBeforeRedaction(rawAssistant);
      const afterRedactor = redactor.redactString(rewritten);

      // Extract rewritten arl-artifact:// IDs and verify Redactor left every single one untouched
      const htmlId = computeArtifactId(k1, fs.realpathSync.native(htmlPath));
      const html2Id = computeArtifactId(k1, fs.realpathSync.native(html2Path));
      const mdId = computeArtifactId(k1, fs.realpathSync.native(mdPath));
      const pngId = computeArtifactId(k1, fs.realpathSync.native(pngPath));
      for (const id of [htmlId, html2Id, mdId, pngId]) {
        assert.match(id, ARTIFACT_ID_REGEX);
        assert.ok(afterRedactor.includes(`arl-artifact://${id}`), `Redactor corrupted arl-artifact://${id}`);
      }

      // Unclosed embed MUST NOT swallow prose or the following self-closing embed
      assert.ok(afterRedactor.includes('Important paragraph between unclosed and second embed.'));
      assert.ok(afterRedactor.includes(`[📊 Интерактивный макет: mockup.html](arl-artifact://${htmlId})`));
      assert.ok(afterRedactor.includes(`[📊 Интерактивный макет: second.htm](arl-artifact://${html2Id})`));
      assert.ok(afterRedactor.includes(`[My Notes](arl-artifact://${mdId})`));
      assert.ok(afterRedactor.includes(`[Preview Shot](arl-artifact://${pngId})`));

      // Fenced code block links MUST NOT be rewritten to arl-artifact:// (and still redacted!)
      const fencedPart = afterRedactor.split('```markdown')[1] ?? '';
      assert.equal(fencedPart.includes('arl-artifact://'), false);
      assert.equal(fencedPart.includes('11111111-2222-4333-8444-555555555555'), false);

      // Read HTML preview -> scrubbed secrets, extracted <title>, no raw realPath leaked
      const htmlPreview = store.readArtifactById(htmlId);
      assert.equal(htmlPreview.kind, 'html');
      assert.equal(htmlPreview.title, 'Dashboard Mockup');
      assert.equal(htmlPreview.fileName, 'mockup.html');
      assert.equal(htmlPreview.base64Data, null);
      assert.ok(htmlPreview.textContent?.includes('<redacted-ip>:<redacted-port>'));
      assert.equal(htmlPreview.textContent?.includes('203.0.113.42'), false);
      assert.equal(htmlPreview.textContent?.includes('44321'), false);
      assert.equal(htmlPreview.textContent?.includes('ghp_'), false);
      assert.equal('realPath' in htmlPreview, false);

      // Read Markdown preview -> extracted # heading, scrubbed IP/port/UUID
      const mdPreview = store.readArtifactById(mdId);
      assert.equal(mdPreview.kind, 'markdown');
      assert.equal(mdPreview.title, 'Release Notes');
      assert.equal(mdPreview.fileName, 'my notes.md');
      assert.equal(mdPreview.textContent?.includes('198.51.100.77'), false);
      assert.equal(mdPreview.textContent?.includes('54321'), false);
      assert.equal(mdPreview.textContent?.includes('12345678-1234'), false);

      // Read PNG image preview -> validated magic bytes & base64 round-trip
      const pngPreview = store.readArtifactById(pngId);
      assert.equal(pngPreview.kind, 'image');
      assert.equal(pngPreview.mimeType, 'image/png');
      assert.equal(pngPreview.textContent, null);
      assert.ok(Buffer.from(pngPreview.base64Data!, 'base64').equals(pngBuf));
    } finally {
      store.destroy();
      storage.close();
    }
  });

  it('enforces Artifact Jail denylists, UNC/ADS/extension/hardlink/size/image-magic rejections, LRU+TTL, and O(N) performance', () => {
    const root = makeTempDir('art-jail');
    const dataDir = path.join(root, 'data');
    const brainRoot = path.join(root, 'brain');
    const wsRoot = path.join(root, 'ws');
    const outsideDir = path.join(root, 'outside');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(brainRoot, { recursive: true });
    fs.mkdirSync(wsRoot, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    // UNC SMB, ADS, NUL byte -> rejected before OS calls
    assert.equal(parseFileUriToLocalPath('file://192.0.2.1/share/evil.html'), null);
    assert.equal(parseFileUriToLocalPath('file://attacker.example/c$/a.html'), null);
    assert.equal(parseFileUriToLocalPath('file:///C:/tmp/a.html:hiddenstream'), null);
    assert.equal(parseFileUriToLocalPath('file:///C:/tmp/a%00.html'), null);
    assert.equal(parseFileUriToLocalPath('https://example.com/a.html'), null);

    const writeFile = (p: string, content: string | Buffer = '# ok') => {
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, content);
      return p;
    };

    const hmacKey = crypto.randomBytes(32);
    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'JailTest',
      dataDir,
      brainRoots: [brainRoot],
      workspaceRoots: [{ id: 'ws', label: 'WS', path: wsRoot }],
      extraDeniedSegments: ['.custom-secret-dir'],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
    };
    const store = new ArtifactPreviewStore({
      config: cfg,
      storage,
      redactor,
      hmacKey,
      includeDocumentsRoot: false,
    });

    try {
      // 1. Brain-only & shared denylist segments + dataDir + outside paths -> ALL rejected
      const deniedPaths = [
        writeFile(path.join(brainRoot, 'conv1', '.system_generated', 'logs', 'a.md')),
        writeFile(path.join(brainRoot, 'conv1', 'logs', 'a.md')),
        // v1.0.10 CB-10b: browser_sandbox/uploads & downloads stay strictly denied (while screenshots/references work)
        writeFile(path.join(brainRoot, 'conv1', 'browser_sandbox', 'uploads', 'a.html')),
        writeFile(path.join(brainRoot, 'conv1', 'browser_sandbox', 'downloads', 'a.html')),
        writeFile(path.join(brainRoot, 'conv1', '.user_uploaded', 'a.md')),
        writeFile(path.join(brainRoot, 'conv1', 'swarm', 'a.md')),
        writeFile(path.join(wsRoot, '.ssh', 'a.md')),
        writeFile(path.join(wsRoot, '.gnupg', 'a.md')),
        writeFile(path.join(wsRoot, '.claude', 'a.md')),
        writeFile(path.join(wsRoot, '.aws', 'a.md')),
        writeFile(path.join(wsRoot, 'secret', 'a.md')),
        writeFile(path.join(wsRoot, 'secrets', 'a.html')),
        writeFile(path.join(wsRoot, 'keystore', 'a.md')),
        writeFile(path.join(wsRoot, '.git', 'a.md')),
        writeFile(path.join(wsRoot, 'node_modules', 'pkg', 'README.md')),
        writeFile(path.join(wsRoot, '.custom-secret-dir', 'a.md')),
        writeFile(path.join(dataDir, 'leak.html')),
        writeFile(path.join(outsideDir, 'outside.html')),
        path.join(wsRoot, '..', 'outside', 'outside.html'),
      ];
      for (const p of deniedPaths) {
        assert.equal(store.registerFilePath(p), null, `Denied path MUST NOT register: ${p}`);
      }

      // 2. Disallowed extensions -> ALL rejected
      for (const ext of ['.ts', '.json', '.jsonl', '.svg', '.env', '.txt', '.ps1', '.key']) {
        const badExtPath = writeFile(path.join(wsRoot, `file${ext}`), 'content');
        assert.equal(store.registerFilePath(badExtPath), null, `Disallowed extension MUST NOT register: ${ext}`);
      }

      // 3. NTFS hardlink escape -> rejected at registration AND on post-registration swap (RT-P1-06)
      const outsideSecret = writeFile(path.join(outsideDir, 'secret.md'), '# TOP SECRET');
      const hardlinkPath = path.join(wsRoot, 'hardlink.md');
      fs.linkSync(outsideSecret, hardlinkPath);
      assert.equal(store.registerFilePath(hardlinkPath), null, 'NTFS hardlink MUST NOT register');

      const swapPath = writeFile(path.join(wsRoot, 'swappable.md'), '# Original Safe Doc');
      const registeredSwap = store.registerFilePath(swapPath);
      assert.ok(registeredSwap);
      fs.unlinkSync(swapPath);
      fs.linkSync(outsideSecret, swapPath);
      assert.throws(
        () => store.readArtifactById(registeredSwap.artifactId),
        (err: unknown) => err instanceof ArtifactPreviewError && err.statusCode === 404
      );
      assert.equal(storage.getArtifactPreview(registeredSwap.artifactId), null, 'Swapped record must be evicted');

      // 4. Size caps (> 2 MiB text -> 413; > 5 MiB image -> 413) & fake PNG polyglot -> 415
      const bigMdPath = writeFile(path.join(wsRoot, 'big.md'), Buffer.alloc(MAX_TEXT_ARTIFACT_BYTES + 16, 0x41));
      assert.equal(store.registerFilePath(bigMdPath), null);

      const growMdPath = writeFile(path.join(wsRoot, 'grow.md'), '# Small initially');
      const growReg = store.registerFilePath(growMdPath)!;
      fs.writeFileSync(growMdPath, Buffer.alloc(MAX_TEXT_ARTIFACT_BYTES + 32, 0x42));
      assert.throws(
        () => store.readArtifactById(growReg.artifactId),
        (err: unknown) => err instanceof ArtifactPreviewError && err.statusCode === 413
      );

      const bigPngPath = writeFile(path.join(wsRoot, 'big.png'), Buffer.alloc(MAX_IMAGE_ARTIFACT_BYTES + 16, 0));
      assert.equal(store.registerFilePath(bigPngPath), null);

      // RT-V1010-07: Polyglot HTML/SVG disguised as .png is rejected directly at registration (no dead chip),
      // AND a TOCTOU overwrite of a previously valid PNG is STILL caught with HTTP 415 on readArtifactById!
      const fakePngPath = writeFile(path.join(wsRoot, 'fake.png'), '<svg><script>alert(1)</script></svg>');
      assert.equal(store.registerFilePath(fakePngPath), null, 'Polyglot .png must be rejected at registration');

      const toctouPngPath = writeFile(
        path.join(wsRoot, 'toctou.png'),
        Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aK3cAAAAASUVORK5CYII=', 'base64')
      );
      const toctouPngReg = store.registerFilePath(toctouPngPath)!;
      assert.ok(toctouPngReg, 'Valid 1x1 PNG must register cleanly');
      fs.writeFileSync(toctouPngPath, '<svg><script>alert(1)</script></svg>', 'utf8');
      assert.throws(
        () => store.readArtifactById(toctouPngReg.artifactId),
        (err: unknown) => err instanceof ArtifactPreviewError && err.statusCode === 415
      );

      // 5. SQLite 7-day TTL & 500-row LRU cap
      const ttlPath = writeFile(path.join(wsRoot, 'old.md'), '# Old');
      const ttlReg = store.registerFilePath(ttlPath)!;
      storage.touchArtifactPreview(ttlReg.artifactId, Date.now() - RETENTION_MS - 10_000);
      assert.throws(
        () => store.readArtifactById(ttlReg.artifactId),
        (err: unknown) => err instanceof ArtifactPreviewError && err.statusCode === 404
      );

      const baseNow = Date.now();
      for (let i = 0; i < MAX_STORED_ARTIFACT_PREVIEWS + 5; i++) {
        const fakeId = i.toString(16).padStart(32, '0');
        storage.upsertArtifactPreview({
          artifactId: fakeId,
          realPath: path.join(wsRoot, `p${i}.md`),
          fileName: `p${i}.md`,
          title: `p${i}`,
          kind: 'markdown',
          mimeType: 'text/markdown; charset=utf-8',
          createdAt: baseNow + i,
          lastAccessedAt: baseNow + i,
        });
      }
      assert.equal(storage.getArtifactPreview('0'.repeat(32)), null, 'Oldest row beyond 500 cap must be LRU evicted');
      assert.ok(storage.getArtifactPreview((MAX_STORED_ARTIFACT_PREVIEWS + 4).toString(16).padStart(32, '0')));

      // 6. Strict O(N) linear time on 64 KiB adversarial payloads (zero ReDoS!)
      const payloads = [
        '<agent-embed src='.repeat(3_500),
        '<agent-embed>'.repeat(4_500) + '</agent-embed',
        '[a](file://'.repeat(5_500),
        '['.repeat(60_000) + '](file:///x',
      ];
      for (const payload of payloads) {
        const t0 = performance.now();
        store.rewriteArtifactLinksBeforeRedaction(payload);
        const dt = performance.now() - t0;
        assert.ok(dt < 100, `Adversarial rewriter took ${dt.toFixed(1)}ms (must stay O(N) < 100ms)`);
      }
    } finally {
      store.destroy();
      storage.close();
    }
  });

  it('RT-P15-03: blocks Windows trailing-dot/space sensitive segments & filenames lexically BEFORE fs.lstatSync and enforces dev/ino parity between lstat and fstat', () => {
    const root = makeTempDir('art-rt-p15-03');
    const dataDir = path.join(root, 'data');
    const brainRoot = path.join(root, 'brain');
    const wsRoot = path.join(root, 'ws');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(brainRoot, { recursive: true });
    fs.mkdirSync(wsRoot, { recursive: true });

    // Unit checks on normalized segment & filename denylists
    const denySet = new Set(['.gnupg', 'logs', '.ssh']);
    assert.equal(hasSensitivePathSegment('.gnupg./ops.md', denySet), true);
    assert.equal(hasSensitivePathSegment('conv1/logs./leak.md', denySet), true);
    assert.equal(hasSensitivePathSegment('.ssh . /note.md', denySet), true);
    assert.equal(isSensitiveFilename('transcript.jsonl.'), true);
    assert.equal(isSensitiveFilename('admin.json. '), true);
    assert.equal(isSensitiveFilename('.env.'), true);

    const legitFile = path.join(wsRoot, 'legit.md');
    fs.writeFileSync(legitFile, '# Safe Markdown\nHello!', 'utf8');

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'RtP1503Test',
      dataDir,
      brainRoots: [brainRoot],
      workspaceRoots: [{ id: 'ws', label: 'WS', path: wsRoot }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 900_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 900_000,
      enableTls: false,
      keepAwakeWhileActive: false,
    };
    const store = new ArtifactPreviewStore({
      config: cfg,
      storage,
      redactor,
      hmacKey: crypto.randomBytes(32),
      includeDocumentsRoot: false,
    });

    try {
      // 1. Instrument fs.lstatSync to prove trailing-dot/space sensitive paths NEVER hit OS filesystem (RT-CODE-6)
      const fsMutable = fs as unknown as {
        lstatSync: typeof fs.lstatSync;
        fstatSync: typeof fs.fstatSync;
      };
      const origLstat = fsMutable.lstatSync;
      const lstatTargets: string[] = [];
      fsMutable.lstatSync = ((targetPath: fs.PathLike, ...rest: unknown[]) => {
        lstatTargets.push(String(targetPath));
        return (origLstat as unknown as (...args: unknown[]) => fs.Stats)(targetPath, ...rest);
      }) as typeof fs.lstatSync;
      try {
        const trailingDotAttacks = [
          path.join(wsRoot, '.gnupg.', 'ops.md'),
          path.join(wsRoot, '.gnupg ', 'ops.md'),
          path.join(brainRoot, 'conv1', 'logs.', 'leak.md'),
          path.join(wsRoot, '.ssh.', 'secret.md'),
          path.join(wsRoot, 'transcript.jsonl.'),
          path.join(wsRoot, 'admin.json.'),
        ];
        for (const attackPath of trailingDotAttacks) {
          assert.equal(store.registerFilePath(attackPath), null, `Trailing-dot attack must fail: ${attackPath}`);
        }
        assert.equal(
          lstatTargets.length,
          0,
          `fs.lstatSync MUST NOT be reached for trailing-dot/space denied paths, got: ${lstatTargets.join(', ')}`
        );
      } finally {
        fsMutable.lstatSync = origLstat;
      }

      // 2. Normal file passes dev/ino parity check between lstatSync and fstatSync(fd) cleanly
      const reg = store.registerFilePath(legitFile);
      assert.ok(reg);
      const preview = store.readArtifactById(reg.artifactId);
      assert.equal(preview.kind, 'markdown');
      assert.equal(preview.title, 'Safe Markdown');

      // 3. Simulated dev/ino mismatch between lstatSync and fstatSync(fd) MUST fail closed with 404
      // (QA-P15-01: supports 64-bit NTFS BigIntStats and asserts { bigint: true } is used!)
      const origFstat = fsMutable.fstatSync;
      let fstatSawBigIntIno = false;
      fsMutable.fstatSync = ((fd: number, ...rest: unknown[]) => {
        const realStat = (origFstat as unknown as (...args: unknown[]) => fs.Stats | fs.BigIntStats)(
          fd,
          ...rest
        );
        if (typeof realStat.ino === 'bigint') fstatSawBigIntIno = true;
        return new Proxy(realStat, {
          get(target, prop, receiver) {
            if (prop === 'ino') {
              return typeof target.ino === 'bigint' ? target.ino + 1n : target.ino + 1;
            }
            const val = Reflect.get(target, prop, receiver);
            return typeof val === 'function' ? val.bind(target) : val;
          },
        });
      }) as typeof fs.fstatSync;
      try {
        assert.throws(
          () => store.readArtifactById(reg.artifactId),
          (err: unknown) => err instanceof ArtifactPreviewError && err.statusCode === 404
        );
        assert.equal(
          fstatSawBigIntIno,
          true,
          'artifact-preview MUST call fstatSync with { bigint: true } for Windows NTFS 64-bit ino parity'
        );
      } finally {
        fsMutable.fstatSync = origFstat;
      }
    } finally {
      store.destroy();
      storage.close();
    }
  });
});

describe('Feature 7: SQLite messages.updated_at Migration & Timestamp Parsing', () => {
  it('migrates legacy bridge.db lacking updated_at, backfills from created_at, keeps created_at immutable, and advances updated_at monotonically', () => {
    const dbDir = makeTempDir('feat7-mig');
    const dbPath = path.join(dbDir, 'bridge.db');

    // Create a legacy pre-Feature-7 database WITHOUT messages.updated_at
    const legacyDb = new DatabaseSync(dbPath);
    try {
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
          attachment_ids_json TEXT,
          thought_meta_json TEXT,
          created_at INTEGER NOT NULL
        );
      `);
      const t0 = Date.now() - 10 * 60_000;
      legacyDb
        .prepare(
          `INSERT INTO windows VALUES ('win_leg', 'sess_leg', 'Legacy', 'C:/ws', 'ws', 'default', 'gemini-4-neon', '[]', 'high', '[]', 0, ?, ?, 0)`
        )
        .run(t0, t0);
      legacyDb
        .prepare(
          `INSERT INTO messages (message_id, window_id, role, text, created_at) VALUES ('msg_leg_1', 'win_leg', 'agent', 'Initial text', ?)`
        )
        .run(t0);
    } finally {
      legacyDb.close();
    }

    // Re-open with BridgeStorage -> migration adds updated_at & backfills created_at
    const storage = new BridgeStorage(dbDir, { skipAcl: true });
    try {
      const initialBefore = storage.getRecentMessages('win_leg', 10);
      assert.equal(initialBefore.length, 1);
      const t0 = initialBefore[0].createdAt;
      const t1 = t0 + 120_000;
      const tOlder = t0 + 60_000;

      const initial = storage.getRecentMessages('win_leg', 10);
      assert.equal(initial.length, 1);
      assert.equal(initial[0].createdAt, t0);
      assert.equal(initial[0].updatedAt, t0);

      // Upsert on conflict MUST keep created_at immutable & advance updated_at
      storage.saveMessage('win_leg', {
        messageId: 'msg_leg_1',
        role: 'agent',
        text: 'Updated text',
        isStreaming: false,
        createdAt: t1,
        updatedAt: t1,
      });
      const afterAdvance = storage.getRecentMessages('win_leg', 10);
      assert.equal(afterAdvance[0].text, 'Updated text');
      assert.equal(afterAdvance[0].createdAt, t0, 'created_at MUST stay immutable on upsert');
      assert.equal(afterAdvance[0].updatedAt, t1, 'updated_at MUST advance');

      // Out-of-order older updatedAt MUST NOT move updated_at backwards
      storage.saveMessage('win_leg', {
        messageId: 'msg_leg_1',
        role: 'agent',
        text: 'Updated text v2',
        isStreaming: false,
        createdAt: tOlder,
        updatedAt: tOlder,
      });
      const afterOlder = storage.getRecentMessages('win_leg', 10);
      assert.equal(afterOlder[0].createdAt, t0);
      assert.equal(afterOlder[0].updatedAt, t1, 'updated_at MUST be monotonic MAX()');
    } finally {
      storage.close();
    }
  });

  it('parseTimestampMs parses ISO, protobuf seconds+nanos, and epoch strings without fabricating Date.now()', () => {
    assert.equal(parseTimestampMs('2026-11-27T10:15:30.250Z', 0), Date.parse('2026-11-27T10:15:30.250Z'));
    assert.equal(parseTimestampMs({ seconds: 1764238530, nanos: 450_000_000 }, 0), 1764238530450);
    assert.equal(parseTimestampMs({ seconds: '1764238530', nanos: '999000000' }, 0), 1764238530999);
    assert.equal(parseTimestampMs('1764238530', 0), 1764238530000);
    assert.equal(parseTimestampMs('1764238530123', 0), 1764238530123);
    assert.equal(parseTimestampMs('2100-01-01T00:00:00.000Z', 0), MAX_SAFE_EPOCH_MS);
    assert.equal(parseTimestampMs(undefined, 0), 0);
    assert.equal(parseTimestampMs('not-a-timestamp', 0), 0);
  });

  it('RT-F7-01: bounds parseTimestampMs, storage.saveMessage, and storage.upsertWindow to safe integer epochs <= MAX_SAFE_EPOCH_MS', () => {
    // 1. Hostile protobuf / float / far-future ISO inputs to parseTimestampMs
    assert.equal(parseTimestampMs({ seconds: 1e308, nanos: 0 }, 0), 0);
    assert.equal(parseTimestampMs({ seconds: 1e16, nanos: 0 }, 0), 0);
    assert.equal(parseTimestampMs({ nanos: 1e308 }, 0), 0);
    // Out-of-range nanos on a valid seconds value MUST be ignored (subMs = 0), never overflowing!
    assert.equal(parseTimestampMs({ seconds: 1764238530, nanos: 1e308 }, 0), 1764238530000);
    assert.equal(parseTimestampMs({ seconds: 1764238530, nanos: -100 }, 0), 1764238530000);
    assert.equal(parseTimestampMs({ seconds: 1764238530, nanos: 1e9 }, 0), 1764238530000);
    assert.equal(
      parseTimestampMs({ seconds: Math.floor(MAX_SAFE_EPOCH_MS / 1e3), nanos: 500_000_000 }, 0),
      0
    );
    assert.equal(parseTimestampMs(1e19, 0), 0);
    assert.equal(parseTimestampMs(Number.MAX_VALUE, 0), 0);
    assert.equal(parseTimestampMs(Number.POSITIVE_INFINITY, 0), 0);
    assert.equal(parseTimestampMs(Number.NaN, 0), 0);
    assert.equal(parseTimestampMs(-1, 0), 0);
    assert.equal(parseTimestampMs(0, 0), 0);
    assert.equal(parseTimestampMs('+275760-09-12T00:00:00Z', 0), 0);
    assert.equal(parseTimestampMs('2100-01-01T00:00:00.001Z', 0), 0);
    assert.equal(parseTimestampMs('9999999999', 0), 0);
    assert.equal(parseTimestampMs('9999999999999999', 0), 0);

    // 2. Hostile epochs passed to storage.upsertWindow & storage.saveMessage MUST fall back to safe integer Date.now()
    const dbDir = makeTempDir('feat7-rtf701');
    const storage = new BridgeStorage(dbDir, { skipAcl: true });
    try {
      const before = Date.now() - 1000;
      storage.upsertWindow({
        windowId: 'win_hostile',
        acpSessionId: 'sess_hostile',
        title: 'Hostile Epoch Window',
        cwd: 'C:/ws',
        cwdDisplay: 'ws',
        policy: 'default',
        model: 'gemini-4-neon',
        availableModels: [],
        thoughtLevel: 'high',
        availableThoughtLevels: [],
        unreadCount: 0,
        createdAt: 1e19,
        updatedAt: Number.MAX_VALUE,
        closed: false,
      });
      const storedWin = storage.getWindow('win_hostile');
      assert.ok(storedWin);
      assert.equal(Number.isSafeInteger(storedWin.createdAt), true);
      assert.equal(Number.isSafeInteger(storedWin.updatedAt), true);
      assert.ok(storedWin.createdAt >= before && storedWin.createdAt <= MAX_SAFE_EPOCH_MS);
      assert.ok(storedWin.updatedAt >= before && storedWin.updatedAt <= MAX_SAFE_EPOCH_MS);

      storage.saveMessage('win_hostile', {
        messageId: 'msg_hostile_1',
        role: 'agent',
        text: 'Hostile ts payload',
        isStreaming: false,
        createdAt: 1e19,
        updatedAt: Number.MAX_VALUE,
      });
      storage.saveMessage('win_hostile', {
        messageId: 'msg_hostile_2',
        role: 'agent',
        text: 'Far future & float ts',
        isStreaming: false,
        createdAt: MAX_SAFE_EPOCH_MS + 1,
        updatedAt: 1764238530123.75,
      });
      const msgs = storage.getRecentMessages('win_hostile', 10);
      assert.equal(msgs.length, 2);
      for (const m of msgs) {
        assert.equal(Number.isSafeInteger(m.createdAt), true, `createdAt must be safe integer: ${m.createdAt}`);
        assert.equal(Number.isSafeInteger(m.updatedAt), true, `updatedAt must be safe integer: ${m.updatedAt}`);
        assert.ok(m.createdAt >= before && m.createdAt <= MAX_SAFE_EPOCH_MS);
        assert.ok((m.updatedAt ?? 0) >= m.createdAt && (m.updatedAt ?? 0) <= MAX_SAFE_EPOCH_MS);
      }
    } finally {
      storage.close();
    }
  });
});

describe('v1.0.0 Locator URI, Redaction, Per-Session Swarm Isolation & Setup CLI', () => {
  it('redacts arl-loc:// URIs to [REDACTED_LOCATOR_URI] and validates buildLocatorUriV3/parseLocatorUriV3', () => {
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const serverIdPub = ec.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const kLoc = crypto.randomBytes(32);
    const gistId = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';

    const locUri = buildLocatorUriV3({
      gistId,
      gistOwner: 'demo-owner',
      kLoc,
      serverIdPub,
    });
    assert.ok(locUri.startsWith('arl-loc://'));

    const parsed = parseLocatorUriV3(locUri);
    assert.equal(parsed.v, 3);
    assert.equal(parsed.gistId, gistId);
    assert.equal(parsed.gistOwner, 'demo-owner');
    assert.equal(parsed.kLoc, kLoc.toString('base64url'));
    assert.equal(parsed.serverIdPub, serverIdPub);

    // v1.0.8: Allows exact 32-zero relay-only placeholder gistId, while rejecting malformed zero lengths, invalid kLoc length, or path-injecting gistOwner (RT-V1-02)
    const zeroRelayLoc = buildLocatorUriV3({
      gistId: '00000000000000000000000000000000',
      kLoc,
      serverIdPub,
    });
    assert.equal(parseLocatorUriV3(zeroRelayLoc).gistId, '00000000000000000000000000000000');
    assert.throws(() =>
      buildLocatorUriV3({
        gistId: '0000000000000000',
        kLoc,
        serverIdPub,
      })
    );
    assert.throws(() =>
      buildLocatorUriV3({
        gistId,
        kLoc: Buffer.alloc(16, 1),
        serverIdPub,
      })
    );
    for (const badOwner of ['attacker/deadbeef/raw/pwn.json#', '-leading', 'trailing-', 'bad owner', 'a'.repeat(40)]) {
      assert.throws(() =>
        buildLocatorUriV3({
          gistId,
          gistOwner: badOwner,
          kLoc,
          serverIdPub,
        })
      );
      const forged = `arl-loc://${Buffer.from(
        JSON.stringify({ v: 3, gistId, gistOwner: badOwner, kLoc: kLoc.toString('base64url'), serverIdPub }),
        'utf8'
      ).toString('base64url')}`;
      assert.throws(() => parseLocatorUriV3(forged));
    }
    const shortZeroGistUri = `arl-loc://${Buffer.from(
      JSON.stringify({
        v: 3,
        gistId: '0000000000000000',
        gistOwner: '',
        kLoc: kLoc.toString('base64url'),
        serverIdPub,
      }),
      'utf8'
    ).toString('base64url')}`;
    assert.throws(() => parseLocatorUriV3(shortZeroGistUri));

    const redactor = new Redactor();
    const redacted = redactor.redactString(`locator=${locUri} and uppercase ARL-LOC://abc123XYZ_-`);
    assert.ok(redacted.includes('[REDACTED_LOCATOR_URI]'));
    assert.equal(redacted.includes('arl-loc://'), false);
    assert.equal(redacted.includes('ARL-LOC://'), false);
    assert.equal(redacted.includes(parsed.kLoc), false);

    // FRT-14: Toast suppression recognizes ARL_SUPPRESS_TOASTS=1 without flipping isAutomatedTestEnvironment()
    assert.equal(
      isToastSuppressed({ env: { ARL_SUPPRESS_TOASTS: '1' }, argv: ['node', 'index.js'], execArgv: [] }),
      true
    );
    assert.equal(
      isAutomatedTestEnvironment({ env: { ARL_SUPPRESS_TOASTS: '1' }, argv: ['node', 'index.js'], execArgv: [] }),
      false
    );
  });

  it('tracks multiple concurrent swarms in SwarmWatcher & binds strictly per windowId in AcpManager with zero raw UUID leakage (RT-01)', async () => {
    const dbDir = makeTempDir('swarm-iso-db');
    const brainRoot = makeTempDir('swarm-iso-brain');
    const wsRoot = makeTempDir('swarm-iso-ws');

    const convA = 'aaaa1111-2222-4333-8444-555555555551';
    const convB = 'bbbb1111-2222-4333-8444-555555555552'; // plain non-swarm chat
    const convC = 'cccc1111-2222-4333-8444-555555555553';
    const convClosed = 'dddd1111-2222-4333-8444-555555555554'; // unbound/closed swarm

    const writeSwarm = (convId: string, title: string, workerWakeMode: string, donePost: boolean) => {
      const sDir = path.join(brainRoot, convId, '.system_generated', 'swarm');
      fs.mkdirSync(sDir, { recursive: true });
      fs.writeFileSync(path.join(sDir, 'swarm.json'), JSON.stringify({ id: convId }), 'utf8');
      fs.writeFileSync(
        path.join(sDir, 'members.json'),
        JSON.stringify({
          title,
          members: {
            coordinator: { conversation_id: convId, role: 'coordinator', wake_mode: 'mentions', applied_model: 'gemini-4-neon' },
            builder: {
              conversation_id: `eeee1111-2222-4333-8444-${convId.slice(-12)}`,
              role: 'worker',
              wake_mode: workerWakeMode,
              applied_model: 'gemini-4-neon',
            },
          },
        }),
        'utf8'
      );
      const posts = [
        JSON.stringify({ seq: 1, agent: 'coordinator', kind: 'brief', time: '2026-11-27 12:00:00', text: `@builder Build ${title}` }),
      ];
      if (donePost) {
        posts.push(
          JSON.stringify({ seq: 2, agent: 'builder', kind: 'post', time: '2026-11-27 12:05:00', text: '@coordinator [done] All finished.' })
        );
      }
      fs.writeFileSync(path.join(sDir, 'board.jsonl'), posts.join('\n') + '\n', 'utf8');
    };

    writeSwarm(convA, 'Swarm Alpha', 'working', false);
    writeSwarm(convC, 'Swarm Gamma', 'mentions', true);
    writeSwarm(convClosed, 'Closed Orphan Swarm', 'working', false);

    const storage = new BridgeStorage(dbDir, { skipAcl: true });
    const now = Date.now();
    const seedWin = (windowId: string, acpSessionId: string, title: string) => {
      storage.upsertWindow({
        windowId,
        acpSessionId,
        title,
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
    };
    seedWin('win_alpha_01', convA, 'Alpha Chat');
    seedWin('win_plain_02', convB, 'Plain Chat');
    seedWin('win_gamma_03', convC, 'Gamma Chat');

    const redactor = new Redactor();
    const swarmWatcher = new SwarmWatcher(redactor, null, { brainRoots: [brainRoot] });
    // Register orphan closed conv as owned on watcher to prove AcpManager STILL never binds it to any active window
    swarmWatcher.registerOwnedSession(convClosed);

    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'SwarmIsoTest',
      dataDir: dbDir,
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
      desktopBrainRoot: brainRoot,
    };

    const mgr = new AcpManager(cfg, storage, redactor, new AttachmentStore(dbDir), swarmWatcher, {
      disableDesktopLs: true,
    });
    const emittedUpdates: Array<{ windowId: string; hasSwarm?: boolean; swarmWorkingCount?: number }> = [];
    mgr.on('windowUpdated', (w) => emittedUpdates.push(w));

    try {
      swarmWatcher.scanNow();

      // Watcher tracks all 3 allowed swarms concurrently
      assert.equal(swarmWatcher.listAllTrackedSwarms().length, 3);
      assert.equal(swarmWatcher.hasLiveSwarm(), true);
      assert.equal(swarmWatcher.getSwarmSummaryForConvId(convA).workingCount, 1);
      assert.equal(swarmWatcher.getSwarmSummaryForConvId(convB).hasSwarm, false);
      assert.equal(swarmWatcher.getSwarmSummaryForConvId(convC).workingCount, 0);
      assert.equal(swarmWatcher.getSwarmSummaryForConvId(convC).status, 'completed');

      // Opaque windowId lookup (never raw UUID; unbound returns null)
      assert.equal(mgr.getWindowIdForSession(convA.toUpperCase()), 'win_alpha_01');
      assert.equal(mgr.getWindowIdForSession(convB), 'win_plain_02');
      assert.equal(mgr.getWindowIdForSession(convClosed), null);

      // swarmsByWindow contains ONLY active bound swarm windows (Alpha + Gamma), NEVER Plain or Closed Orphan!
      const map = mgr.getSwarmsByWindow();
      assert.deepEqual(Object.keys(map).sort(), ['win_alpha_01', 'win_gamma_03']);
      assert.equal(map['win_alpha_01'].windowId, 'win_alpha_01');
      assert.equal(map['win_alpha_01'].swarm.title, 'Swarm Alpha');
      assert.equal(map['win_gamma_03'].windowId, 'win_gamma_03');
      assert.equal(map['win_gamma_03'].swarm.title, 'Swarm Gamma');
      assert.equal(map['win_plain_02'], undefined);

      // WindowSummaryDto carries accurate per-session hasSwarm / counts
      const wins = mgr.listWindows();
      const alphaWin = wins.find((w) => w.windowId === 'win_alpha_01')!;
      const plainWin = wins.find((w) => w.windowId === 'win_plain_02')!;
      const gammaWin = wins.find((w) => w.windowId === 'win_gamma_03')!;
      assert.equal(alphaWin.hasSwarm, true);
      assert.equal(alphaWin.swarmWorkingCount, 1);
      assert.equal(alphaWin.swarmTotalCount, 2);
      assert.equal(plainWin.hasSwarm, false);
      assert.equal(plainWin.swarmWorkingCount, 0);
      assert.equal(plainWin.swarmTotalCount, 0);
      assert.equal(gammaWin.hasSwarm, true);
      assert.equal(gammaWin.swarmWorkingCount, 0);
      assert.equal(gammaWin.swarmTotalCount, 2);

      // RT-01: Zero raw conversation UUID leakage across wire DTOs!
      const wireDump = JSON.stringify({ wins, map });
      for (const rawUuid of [convA, convB, convC, convClosed]) {
        assert.equal(wireDump.toLowerCase().includes(rawUuid.toLowerCase()), false, `Leaked raw UUID ${rawUuid}`);
      }

      // Dynamic update: Alpha finishes -> notifySwarmChangedForSession emits windowUpdated immediately
      writeSwarm(convA, 'Swarm Alpha', 'mentions', true);
      swarmWatcher.scanNow();
      mgr.notifySwarmChangedForSession(convA);
      assert.equal(emittedUpdates.length, 1);
      assert.equal(emittedUpdates[0].windowId, 'win_alpha_01');
      assert.equal(emittedUpdates[0].swarmWorkingCount, 0);
      // Duplicate call without change does not spam windowUpdated
      mgr.notifySwarmChangedForSession(convA);
      assert.equal(emittedUpdates.length, 1);

      // RT-V1-04: Closing a window unregisters its owned session from SwarmWatcher
      await mgr.closeWindow('win_alpha_01');
      assert.equal(swarmWatcher.getSwarmStateForConvId(convA), null);
    } finally {
      await mgr.shutdown();
      storage.close();
    }
  });

  it('setup-cli supports --once non-TTY mode, interactive [C]/[L]/[R]/[P]/[Q] hotkeys, and safe stdin-only clipboard piping', async () => {
    const tmpDir = makeTempDir('setup-cli');
    fs.writeFileSync(
      path.join(tmpDir, 'admin.json'),
      JSON.stringify({ port: 45123, secret: 'test-admin-secret-value-12345' }),
      'utf8'
    );

    const sampleSetupUri = 'ag2://a1b2c3d4e5f60718293a4b5c6d7e8f90/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    const sampleLocatorUri = 'arl-loc://eyJ2IjozLCJnaXN0SWQiOiJhMWIyYzNkNGU1ZjYwNzE4MjkzYTRiNWM2ZDdlOGY5MCJ9';

    let hasPassword = false;
    let currentLocator: string | null = sampleLocatorUri;
    let refreshCount = 0;
    let setPasswordPayload: string | null = null;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      assert.equal(headers['X-Bridge-Admin'], 'test-admin-secret-value-12345');

      if (url.includes('/admin/setup-card/data')) {
        if (url.includes('refresh=1')) refreshCount += 1;
        const payload: SetupCardDataResponse = {
          setupUri: sampleSetupUri,
          keyId: 'deadbeef01234567',
          serverName: 'DemoPC',
          enrollmentOpen: true,
          keepEnrollmentAlwaysOpen: false,
          enrollmentWindowExpiresAt: Date.now() + 15 * 60 * 1000,
          maxPairedDevices: 3,
          activeV2Count: 1,
          hasPassword,
          lanReady: true,
          tunnelReady: Boolean(currentLocator),
          locatorUri: currentLocator,
          devices: [],
        };
        return new Response(JSON.stringify(payload), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes('/admin/auth/set-password') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as { password: string };
        setPasswordPayload = body.password;
        hasPassword = true;
        return new Response(JSON.stringify({ ok: true, hasPassword: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('Not found', { status: 404 });
    };

    // 1. --once non-TTY print mode renders status & QR cleanly without exposing raw setupUri/locatorUri or "VPN"
    let onceOutput = '';
    await runSetupCli(['--data-dir', tmpDir, '--once'], {
      fetchImpl: mockFetch,
      stdout: { write: (s: string) => { onceOutput += s; return true; } },
      isTty: false,
      qrRenderer: async () => '██ MOCK QR ██',
    });
    assert.ok(onceOutput.includes('v1.0.10'));
    assert.ok(onceOutput.includes('DemoPC'));
    assert.ok(onceOutput.includes('██ MOCK QR ██'));
    assert.equal(onceOutput.includes(sampleSetupUri), false, 'Never print plaintext ag2:// URI to stdout');
    assert.equal(onceOutput.includes(sampleLocatorUri), false, 'Never print plaintext arl-loc:// URI to stdout');
    assert.equal(/\bvpn\b/i.test(onceOutput), false, 'Never output word VPN');

    // 2. Interactive TTY hotkeys [C], [L], [R], [P], [Q]
    const fakeStdin = Object.assign(new EventEmitter(), {
      isTTY: true,
      isRaw: false,
      setRawMode(v: boolean) {
        this.isRaw = v;
        return this;
      },
      resume() {
        return this;
      },
      pause() {
        return this;
      },
    }) as unknown as NodeJS.ReadStream;

    const copiedValues: string[] = [];
    const passwordAnswers = ['StrongPhrase!2026', 'StrongPhrase!2026'];
    let ttyOutput = '';

    const cliPromise = runSetupCli(['--data-dir', tmpDir], {
      fetchImpl: mockFetch,
      stdin: fakeStdin,
      stdout: { write: (s: string) => { ttyOutput += s; return true; } },
      isTty: true,
      clipboardWriter: async (txt) => {
        copiedValues.push(txt);
      },
      passwordReader: async () => passwordAnswers.shift() ?? null,
      qrRenderer: async () => '██ MOCK QR ██',
    });

    const tick = () => new Promise((r) => setTimeout(r, 25));
    await tick();
    fakeStdin.emit('data', Buffer.from('c'));
    await tick();
    fakeStdin.emit('data', Buffer.from('l'));
    await tick();
    fakeStdin.emit('data', Buffer.from('r'));
    await tick();
    fakeStdin.emit('data', Buffer.from('p'));
    await tick();
    fakeStdin.emit('data', Buffer.from('q'));
    await cliPromise;

    assert.deepEqual(copiedValues, [sampleSetupUri, sampleLocatorUri]);
    assert.equal(refreshCount, 1);
    assert.equal(setPasswordPayload, 'StrongPhrase!2026');
    assert.ok(ttyOutput.includes('Access password saved'));
    assert.ok(ttyOutput.includes('● Configured'));

    // 3. copyTextToClipboard safety guard: refuses real clip.exe in automated tests & pipes strictly via stdin
    await assert.rejects(
      () => copyTextToClipboard(sampleSetupUri),
      /disabled in automated test/i
    );

    let capturedCmd = '';
    let capturedArgs: readonly string[] = [];
    let capturedStdin = '';
    await copyTextToClipboard(sampleSetupUri, {
      allowInTest: true,
      spawnImpl: ((cmd: string, args: readonly string[]) => {
        capturedCmd = cmd;
        capturedArgs = args;
        const stdinStream = new PassThrough();
        stdinStream.on('data', (chunk) => {
          capturedStdin += chunk.toString('utf8');
        });
        const child = Object.assign(new EventEmitter(), { stdin: stdinStream });
        stdinStream.on('finish', () => {
          child.emit('close', 0);
        });
        return child as never;
      }) as never,
    });
    assert.equal(capturedCmd, 'clip.exe');
    assert.deepEqual(capturedArgs, [], 'Secret MUST never be passed via CLI arguments');
    assert.equal(capturedStdin, sampleSetupUri);

    // 4. formatSetupScreen hides [L] hotkey when locatorUri is null
    const noLocScreen = formatSetupScreen(
      {
        setupUri: sampleSetupUri,
        keyId: 'deadbeef01234567',
        serverName: 'OfflinePC',
        enrollmentOpen: true,
        keepEnrollmentAlwaysOpen: false,
        enrollmentWindowExpiresAt: Date.now() + 60_000,
        maxPairedDevices: 3,
        activeV2Count: 0,
        hasPassword: false,
        lanReady: true,
        tunnelReady: false,
        locatorUri: null,
        devices: [],
      },
      'QR',
      { interactive: true }
    );
    assert.equal(noLocScreen.includes('[L]'), false);

    // 5. RT-V1-06: Rejects malformed/out-of-range admin.json ports
    for (const badPort of [0, -1, 65536, 1234.5, '8080', null]) {
      const badDir = makeTempDir('setup-cli-badport');
      fs.writeFileSync(
        path.join(badDir, 'admin.json'),
        JSON.stringify({ port: badPort, secret: 'valid-secret-value' }),
        'utf8'
      );
      await assert.rejects(
        () => runSetupCli(['--data-dir', badDir, '--once'], { fetchImpl: mockFetch, isTty: false }),
        /port must be an integer/i
      );
    }
  });

  it('v1.0.4 readArtifactById rewrites embedded Markdown images (raw path, file://, relative) into ![alt](arl-artifact://<id>) before redaction', () => {
    const tmp = makeTempDir('arl-v104-md-img');
    const dataDir = path.join(tmp, 'data');
    const brainDir = path.join(tmp, 'brain');
    const convDir = path.join(brainDir, '11111111-2222-4333-8444-555555555555');
    fs.mkdirSync(convDir, { recursive: true });

    // Valid 1x1 PNG
    const pngBytes = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
      'base64'
    );
    const shotPath = path.join(convDir, 'mockup-shot.png');
    const relPath = path.join(convDir, 'rel-shot.png');
    const slidePath = path.join(convDir, 'slide-shot.png');
    fs.writeFileSync(shotPath, pngBytes);
    fs.writeFileSync(relPath, pngBytes);
    fs.writeFileSync(slidePath, pngBytes);

    const mdPath = path.join(convDir, 'preview-doc.md');
    fs.writeFileSync(
      mdPath,
      [
        '# Preview v1.0.4',
        `![Abs Shot](${shotPath.replace(/\\/g, '/')})`,
        `![Rel Shot](./rel-shot.png)`,
        '````carousel',
        `![Carousel Slide](${slidePath.replace(/\\/g, '/')})`,
        '<!-- slide -->',
        '```markdown',
        `![Ignored In Nested Code](${shotPath.replace(/\\/g, '/')})`,
        '```',
        '````',
      ].join('\n'),
      'utf8'
    );

    const storage = new BridgeStorage(dataDir, { skipAcl: true });
    const redactor = new Redactor();
    const hmacKey = crypto.randomBytes(32);
    const store = new ArtifactPreviewStore({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'Test',
        dataDir,
        workspaceRoots: [],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 60_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 60_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        brainRoots: [brainDir],
      },
      storage,
      redactor,
      hmacKey,
      includeDocumentsRoot: false,
    });

    try {
      const regMd = store.registerFilePath(mdPath, 'Preview');
      assert.ok(regMd);
      const mdDto = store.readArtifactById(regMd!.artifactId);
      const shotId = computeArtifactId(hmacKey, fs.realpathSync.native(shotPath));
      const relId = computeArtifactId(hmacKey, fs.realpathSync.native(relPath));
      const slideId = computeArtifactId(hmacKey, fs.realpathSync.native(slidePath));
      assert.ok(mdDto.textContent?.includes(`![Abs Shot](arl-artifact://${shotId})`));
      assert.ok(mdDto.textContent?.includes(`![Rel Shot](arl-artifact://${relId})`));
      assert.ok(mdDto.textContent?.includes(`![Carousel Slide](arl-artifact://${slideId})`));
      assert.equal(mdDto.textContent?.includes('11111111-2222-4333-8444-555555555555'), false);
      const imgDto = store.readArtifactById(shotId);
      assert.equal(imgDto.kind, 'image');
      assert.ok(imgDto.base64Data && imgDto.base64Data.length > 10);
    } finally {
      store.destroy();
      storage.close();
    }
  });

  it('v1.0.4 GitHub Releases updater parses SHA-256 digests, enforces repo URL prefix, and verifies asset checksum', async () => {
    assert.equal(compareSemver('1.0.4', '1.0.3'), 1);
    assert.equal(compareSemver('v1.0.4', '1.0.4'), 0);
    assert.equal(compareSemver('1.0.3', '1.0.4'), -1);
    assert.equal(deriveSyntheticVersionCode('1.0.4'), 15);
    assert.equal(deriveSyntheticVersionCode('1.0.5'), 16);
    assert.equal(deriveSyntheticVersionCode('1.0.6'), 17);
    assert.equal(deriveSyntheticVersionCode('1.0.7'), 18);

    const payloadBytes = Buffer.from('verified-apk-payload-bytes', 'utf8');
    const shaHex = crypto.createHash('sha256').update(payloadBytes).digest('hex');

    const parsed = parseGitHubLatestReleaseJson({
      tag_name: 'v1.0.4',
      draft: false,
      prerelease: false,
      published_at: '2026-11-30T18:30:00Z',
      assets: [
        {
          name: 'antigravity-remote-lite-v1.0.4.apk',
          size: payloadBytes.length,
          digest: `sha256:${shaHex}`,
          browser_download_url:
            'https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.4/antigravity-remote-lite-v1.0.4.apk',
        },
        {
          name: 'antigravity-remote-lite-windows-pc-v1.0.4.zip',
          size: 1024,
          digest: `sha256:${'a'.repeat(64)}`,
          browser_download_url:
            'https://evil.example/antigravity-remote-lite-windows-pc-v1.0.4.zip',
        },
      ],
    });
    assert.ok(parsed);
    assert.equal(parsed!.versionName, '1.0.4');
    assert.equal(parsed!.versionCode, 15);
    assert.ok(parsed!.apkAsset);
    assert.equal(parsed!.apkAsset!.sha256, shaHex);
    assert.equal(parsed!.pcZipAsset, null, 'Must reject asset outside allowed GitHub repository');

    const verified = await downloadVerifiedReleaseAsset(
      parsed!.apkAsset!,
      1024 * 1024,
      async () => new Response(payloadBytes, { status: 200 })
    );
    assert.deepEqual(verified, payloadBytes);

    await assert.rejects(
      () =>
        downloadVerifiedReleaseAsset(
          { ...parsed!.apkAsset!, sha256: '0'.repeat(64) },
          1024 * 1024,
          async () => new Response(payloadBytes, { status: 200 })
        ),
      /SHA-256 checksum mismatch/i
    );
  });

  it('v1.0.7 setup-cli uses ?poll=1 on background ticks, ?refresh=1 on [R], and [D] Unpair devices with updated footer', async () => {
    const tmpDir = makeTempDir('setup-cli-v107');
    const secret = 'test-admin-secret-v107-abcdef';
    fs.writeFileSync(path.join(tmpDir, 'admin.json'), JSON.stringify({ port: 43219, secret }), 'utf8');

    const sampleSetupUri = 'ag2://0123456789abcdef0123456789abcdef/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    const sampleLocatorUri = 'arl-loc://v3/0123456789abcdef0123456789abcdef/alice/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB/CCCC';
    let activeV2Count = 3;
    const seenUrls: string[] = [];
    let revokeAllCalls = 0;
    let revokeSecretHeader = '';

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      seenUrls.push(url);
      const headers = (init?.headers ?? {}) as Record<string, string>;
      if (url.includes('/admin/setup-card/data')) {
        return new Response(
          JSON.stringify({
            setupUri: sampleSetupUri,
            keyId: '1122334455667788',
            serverName: 'TestPC-v107',
            enrollmentOpen: true,
            keepEnrollmentAlwaysOpen: false,
            enrollmentWindowExpiresAt: activeV2Count === 0 ? 0 : Date.now() + 900_000,
            maxPairedDevices: 3,
            activeV2Count,
            hasPassword: true,
            lanReady: true,
            tunnelReady: true,
            locatorUri: sampleLocatorUri,
            devices: [],
          } satisfies SetupCardDataResponse),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/admin/devices/revoke') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body)) as { all?: boolean };
        assert.equal(body.all, true);
        revokeSecretHeader = headers['X-Bridge-Admin'] ?? '';
        revokeAllCalls += 1;
        const prev = activeV2Count;
        activeV2Count = 0;
        return new Response(
          JSON.stringify({ ok: true, revokedCount: prev, disconnectedSockets: prev > 0 ? 1 : 0 }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('Not found', { status: 404 });
    };

    const fakeStdin = Object.assign(new EventEmitter(), {
      isTTY: true,
      isRaw: false,
      setRawMode(v: boolean) {
        this.isRaw = v;
        return this;
      },
      resume() {
        return this;
      },
      pause() {
        return this;
      },
    }) as unknown as NodeJS.ReadStream;

    let ttyOutput = '';
    const cliPromise = runSetupCli(['--data-dir', tmpDir], {
      fetchImpl: mockFetch,
      stdin: fakeStdin,
      stdout: { write: (s: string) => { ttyOutput += s; return true; } },
      isTty: true,
      qrRenderer: async () => '██ QR ██',
      pollIntervalMs: 35,
    });

    const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
    await sleep(95); // allow >= 1 background ?poll=1 tick
    fakeStdin.emit('data', Buffer.from('d'));
    await sleep(30);
    fakeStdin.emit('data', Buffer.from('d')); // W4: 2nd press within 3s confirms unpair
    await sleep(45);
    fakeStdin.emit('data', Buffer.from('r'));
    await sleep(45);
    fakeStdin.emit('data', Buffer.from('q'));
    await cliPromise;

    assert.equal(seenUrls[0], 'http://127.0.0.1:43219/admin/setup-card/data', 'Initial open uses bare endpoint');
    assert.ok(
      seenUrls.some((u) => u.endsWith('/admin/setup-card/data?poll=1')),
      `Background poll and [D] refresh must use ?poll=1 (seen: ${seenUrls.join(', ')})`
    );
    assert.ok(
      seenUrls.some((u) => u.endsWith('/admin/setup-card/data?refresh=1')),
      'Pressing [R] must call ?refresh=1'
    );
    assert.equal(revokeAllCalls, 1);
    assert.equal(revokeSecretHeader, secret);
    assert.ok(ttyOutput.includes('Unpaired 3 devices (disconnected 1 active session)'));
    assert.ok(ttyOutput.includes('Paired: 0/3'));
    assert.ok(ttyOutput.includes('[C] Copy link'));
    assert.ok(ttyOutput.includes('[R] Refresh QR'));
    assert.ok(ttyOutput.includes('[F] Wi-Fi Firewall'));
    assert.ok(ttyOutput.includes('[D] Unpair all'));
    assert.ok(ttyOutput.includes('[P] Password'));
    assert.ok(ttyOutput.includes('[L] Locator'));
    assert.ok(ttyOutput.includes('[U] Update'));
    assert.ok(ttyOutput.includes('[Q] Quit'));
    assert.equal(/\bvpn\b/i.test(ttyOutput), false, 'Never render word VPN in setup CLI');
  });

  it('v1.0.7 EnrollmentManager keepAliveEnrollmentWindow (0 audit spam, respects auto-lock) & 15s handleEnrollFinish idempotency cache', async () => {
    const tmpDir = makeTempDir('enroll-v107-idemp');
    const storage = new BridgeStorage(tmpDir, { skipAcl: true });
    const identity = new BridgeIdentityStore(tmpDir, { skipDpapi: true });
    const mgr = new EnrollmentManager(storage, identity, 'IdempPC', {
      maxPairedDevices: 3,
      autoLockAfterPair: true,
      enableToast: false,
    });

    const countAudit = (eventType: string): number => {
      const db = new DatabaseSync(storage.dbPath, { readOnly: true });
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
      const t0 = 1_800_000_000_000;

      // 1. keepAliveEnrollmentWindow respects explicit locked state (expiresAt === 0)
      assert.equal(mgr.getEnrollmentWindowExpiresAt(), 0);
      assert.equal(mgr.keepAliveEnrollmentWindow(15 * 60_000, 10 * 60_000, t0), 0);
      assert.equal(countAudit('enroll.window_opened'), 0);

      // 2. Open once (1 audit row), poll at +2.5s (no change), poll at +6m (silently extends to +21m, 0 new audit rows!)
      const openedAt = mgr.openEnrollmentWindow(15 * 60_000, t0);
      assert.equal(openedAt, t0 + 15 * 60_000);
      assert.equal(countAudit('enroll.window_opened'), 1);

      assert.equal(mgr.keepAliveEnrollmentWindow(15 * 60_000, 10 * 60_000, t0 + 2_500), openedAt);
      const extended = mgr.keepAliveEnrollmentWindow(15 * 60_000, 10 * 60_000, t0 + 6 * 60_000);
      assert.equal(extended, t0 + 21 * 60_000);
      assert.equal(countAudit('enroll.window_opened'), 1, 'Silent keepAlive MUST write 0 new enroll.window_opened rows');

      // Active wizard polling regularly (<10m remaining) stays open >15m silently with 0 audit rows
      const extended2 = mgr.keepAliveEnrollmentWindow(15 * 60_000, 10 * 60_000, t0 + 12 * 60_000);
      assert.equal(extended2, t0 + 27 * 60_000);
      assert.equal(countAudit('enroll.window_opened'), 1);

      // RT-V107-02: Naturally expired window (now >= expiresAt) MUST NOT be silently resurrected!
      assert.equal(mgr.keepAliveEnrollmentWindow(15 * 60_000, 10 * 60_000, t0 + 27 * 60_000), 0);
      assert.equal(mgr.getEnrollmentWindowExpiresAt(), 0);
      assert.equal(countAudit('enroll.window_opened'), 1);
      // Re-open explicitly for subsequent enrollment steps
      mgr.openEnrollmentWindow(15 * 60_000, t0, { silent: true });

      // Helper to build a valid signed enroll/init + enroll/finish pair
      const mk = identity.getMasterKey();
      const keyId = deriveMasterKeyId(mk);
      const kAuth = deriveEnrollAuthKey(mk, keyId);
      const buildFinishRequest = (deviceName: string, nowMs: number) => {
        const cEph = generateX25519Keypair();
        const clientNonce = crypto.randomBytes(16).toString('base64url');
        const initTag = computeEnrollInitTag(kAuth, keyId, cEph.pubB64Url, clientNonce, nowMs);
        const initRes = mgr.handleEnrollInit(
          { v: 2, keyId, cPub: cEph.pubB64Url, clientNonce, ts: nowMs, initTag },
          '127.0.0.1',
          t0 - 10_000,
          nowMs
        );
        assert.equal(initRes.ok, true);
        if (!initRes.ok) throw new Error('init failed');
        const dh = computeX25519SharedSecret(cEph.priv, Buffer.from(initRes.data.sPub, 'base64url'));
        const transcript = buildEnrollTranscript({
          keyId,
          cPub: cEph.pubB64Url,
          sPub: initRes.data.sPub,
          clientNonce,
          serverNonce: initRes.data.serverNonce,
        });
        const sess = deriveEnrollSessionKeys(dh, mk, transcript);
        const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        const devPubB64 = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
        const enc = encryptAes256GcmB64Url(
          sess.kWrap,
          JSON.stringify({ deviceName, devicePubKey: devPubB64, authScheme: 'ecdsa_p256_v2' }),
          `arl-enroll-req-v2|${initRes.data.challengeId}`
        );
        const clientProof = computeEnrollClientProof(sess.kC2S, transcript, enc.iv, enc.ct);
        return {
          body: { challengeId: initRes.data.challengeId, iv: enc.iv, ct: enc.ct, clientProof },
          kWrap: sess.kWrap,
        };
      };

      // 3. In-flight deduplication + 15s idempotency cache hit + tamper rejection + 15s TTL expiry
      let syncCalls = 0;
      let releaseSync!: () => void;
      const syncGate = new Promise<void>((resolve) => {
        releaseSync = resolve;
      });
      const req1 = buildFinishRequest('RetryPhone-1', t0 + 100);

      const p1 = mgr.handleEnrollFinish(
        req1.body,
        {
          lanUrl: 'https://192.168.1.50:8788',
          lanSpkiSha256: 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          syncDiscovery: async () => {
            syncCalls += 1;
            await syncGate;
            return { discoveryUrl: 'https://api.github.com/gists/0123456789abcdef0123456789abcdef', discoverySeq: 7 };
          },
          onLegacyRevoked: () => {},
        },
        t0 + 100
      );
      // Concurrent retry arrives while syncDiscovery() is still awaiting!
      const p2 = mgr.handleEnrollFinish(
        req1.body,
        {
          lanUrl: null,
          lanSpkiSha256: null,
          syncDiscovery: async () => {
            syncCalls += 1;
            return { discoveryUrl: null, discoverySeq: 0 };
          },
          onLegacyRevoked: () => {},
        },
        t0 + 500
      );
      releaseSync();
      const [res1, res2] = await Promise.all([p1, p2]);
      assert.equal(res1.ok, true);
      assert.equal(res2.ok, true);
      if (!res1.ok || !res2.ok) throw new Error('expected ok');
      assert.equal(syncCalls, 1, 'In-flight retry must share syncDiscovery and not run twice');
      assert.equal(res2.data.deviceId, res1.data.deviceId);
      assert.equal(res2.data.iv, res1.data.iv);
      assert.equal(res2.data.ct, res1.data.ct);
      assert.equal(storage.countActiveV2Devices(), 1, 'Retry must NOT create a second device');

      // RT-AUTH-02 autoLockAfterPair locked window -> keepAliveEnrollmentWindow MUST stay 0!
      assert.equal(mgr.getEnrollmentWindowExpiresAt(), 0);
      assert.equal(mgr.keepAliveEnrollmentWindow(15 * 60_000, 10 * 60_000, t0 + 1_000), 0);

      // Exact post-commit retry within 15s (e.g. +1.2s after Cloudflare 502/504) -> cached 200!
      const res3 = await mgr.handleEnrollFinish(
        req1.body,
        {
          lanUrl: null,
          lanSpkiSha256: null,
          syncDiscovery: async () => {
            syncCalls += 1;
            return { discoveryUrl: null, discoverySeq: 0 };
          },
          onLegacyRevoked: () => {},
        },
        t0 + 1_300
      );
      assert.equal(res3.ok, true);
      if (!res3.ok) throw new Error('expected cached ok');
      assert.equal(syncCalls, 1);
      assert.equal(res3.data.deviceId, res1.data.deviceId);
      assert.equal(res3.data.ct, res1.data.ct);
      assert.equal(storage.countActiveV2Devices(), 1);
      // Verify cached response still decrypts cleanly with original kWrap
      const plain3 = JSON.parse(
        decryptAes256GcmB64Url(req1.kWrap, res3.data.iv, res3.data.ct, `arl-enroll-resp-v2|${req1.body.challengeId}`)
      ) as { deviceId: string; discoverySeq: number };
      assert.equal(plain3.deviceId, res1.data.deviceId);
      assert.equal(plain3.discoverySeq, 7);

      // Mismatched clientProof / ct for completed challengeId -> 404 CHALLENGE_NOT_FOUND
      const tampered = await mgr.handleEnrollFinish(
        { ...req1.body, clientProof: `${req1.body.clientProof}x` },
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 0 }), onLegacyRevoked: () => {} },
        t0 + 2_000
      );
      assert.equal(tampered.ok, false);
      if (!tampered.ok) {
        assert.equal(tampered.status, 404);
        assert.equal(tampered.code, 'CHALLENGE_NOT_FOUND');
      }

      // Expired (>15_000ms) -> purged on access -> 404 CHALLENGE_NOT_FOUND
      const expired = await mgr.handleEnrollFinish(
        req1.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 0 }), onLegacyRevoked: () => {} },
        t0 + 100 + 15_001
      );
      assert.equal(expired.ok, false);
      if (!expired.ok) {
        assert.equal(expired.status, 404);
        assert.equal(expired.code, 'CHALLENGE_NOT_FOUND');
      }

      // 4. Revoking a freshly enrolled device invalidates its 15s idempotency entry immediately
      mgr.openEnrollmentWindow(15 * 60_000, t0 + 20_000);
      const req2 = buildFinishRequest('RevokedPhone', t0 + 20_100);
      const revFirst = await mgr.handleEnrollFinish(
        req2.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 1 }), onLegacyRevoked: () => {} },
        t0 + 20_100
      );
      assert.equal(revFirst.ok, true);
      if (!revFirst.ok) throw new Error('expected ok');
      storage.revokeDevice(revFirst.data.deviceId);
      const revRetry = await mgr.handleEnrollFinish(
        req2.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 1 }), onLegacyRevoked: () => {} },
        t0 + 21_000
      );
      assert.equal(revRetry.ok, false);
      if (!revRetry.ok) {
        assert.equal(revRetry.status, 404);
        assert.equal(revRetry.code, 'CHALLENGE_NOT_FOUND');
      }

      // 5. RT-V107-01: Pre-issued sibling challenges cannot bypass autoLockAfterPair, explicit lock, or natural expiry
      const rt1Time = t0 + 25_000;
      mgr.openEnrollmentWindow(60_000, rt1Time, { silent: true });
      const sibA = buildFinishRequest('Sibling-A', rt1Time + 100);
      const sibB = buildFinishRequest('Sibling-B', rt1Time + 200);
      const sibARes = await mgr.handleEnrollFinish(
        sibA.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 2 }), onLegacyRevoked: () => {} },
        rt1Time + 300
      );
      assert.equal(sibARes.ok, true);
      // Sibling-B was invalidated when Sibling-A triggered autoLockAfterPair
      const sibBRes = await mgr.handleEnrollFinish(
        sibB.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 3 }), onLegacyRevoked: () => {} },
        rt1Time + 400
      );
      assert.equal(sibBRes.ok, false);
      if (!sibBRes.ok) {
        assert.ok(sibBRes.status === 403 || sibBRes.status === 404);
      }
      // Sibling-A's own 15s idempotent retry STILL succeeds cleanly after autoLockAfterPair!
      const sibARetry = await mgr.handleEnrollFinish(
        sibA.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 99 }), onLegacyRevoked: () => {} },
        rt1Time + 1_500
      );
      assert.equal(sibARetry.ok, true);

      // Explicit lockEnrollmentWindow() clears pre-issued challenge
      mgr.openEnrollmentWindow(60_000, rt1Time + 2_000, { silent: true });
      const lockedCh = buildFinishRequest('LockedOutPhone', rt1Time + 2_100);
      mgr.lockEnrollmentWindow();
      const lockedRes = await mgr.handleEnrollFinish(
        lockedCh.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 4 }), onLegacyRevoked: () => {} },
        rt1Time + 2_200
      );
      assert.equal(lockedRes.ok, false);

      // Natural expiry between init and finish (challenge still inside 30s TTL, window expired at +30s) -> 403 ENROLLMENT_DISABLED
      mgr.openEnrollmentWindow(30_000, rt1Time + 3_000, { silent: true });
      const expWinReq = buildFinishRequest('ExpiredWinPhone', rt1Time + 32_000);
      const expWinRes = await mgr.handleEnrollFinish(
        expWinReq.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 5 }), onLegacyRevoked: () => {} },
        rt1Time + 33_500 // 1.5s after init (<30s challenge TTL), but 500ms past window expiry!
      );
      assert.equal(expWinRes.ok, false);
      if (!expWinRes.ok) {
        assert.equal(expWinRes.status, 403);
        assert.equal(expWinRes.code, 'ENROLLMENT_DISABLED');
      }

      // 6. RT-V107-04: Mid-flight clearPendingChallenges() (setup-key rotation) prevents caching & rejects waiters/replays
      const rt4Time = t0 + 70_000;
      mgr.openEnrollmentWindow(60_000, rt4Time, { silent: true });
      const rotReq = buildFinishRequest('MidFlightRotatePhone', rt4Time + 100);
      let releaseRotSync!: () => void;
      const rotGate = new Promise<void>((resolve) => {
        releaseRotSync = resolve;
      });
      const rotPrimary = mgr.handleEnrollFinish(
        rotReq.body,
        {
          lanUrl: null,
          lanSpkiSha256: null,
          syncDiscovery: async () => {
            await rotGate;
            return { discoveryUrl: null, discoverySeq: 6 };
          },
          onLegacyRevoked: () => {},
        },
        rt4Time + 100
      );
      const rotWaiter = mgr.handleEnrollFinish(
        rotReq.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 6 }), onLegacyRevoked: () => {} },
        rt4Time + 200
      );
      mgr.clearPendingChallenges(); // simulates POST /admin/setup-key/rotate mid-flight
      releaseRotSync();
      const [rotPrimaryRes, rotWaiterRes] = await Promise.all([rotPrimary, rotWaiter]);
      assert.equal(rotPrimaryRes.ok, true);
      assert.equal(rotWaiterRes.ok, false, 'Concurrent waiter must fail after mid-flight setup-key rotation');
      const rotPostReplay = await mgr.handleEnrollFinish(
        rotReq.body,
        { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 6 }), onLegacyRevoked: () => {} },
        rt4Time + 500
      );
      assert.equal(rotPostReplay.ok, false, 'Post-rotation replay must return 404 (not cached across epoch bump)');
      if (!rotPostReplay.ok) {
        assert.equal(rotPostReplay.status, 404);
        assert.equal(rotPostReplay.code, 'CHALLENGE_NOT_FOUND');
      }

      // 7. Bounded cache cap (max 32 entries): 33rd completion evicts oldest entry even while all 33 devices remain active
      const capTmpDir = makeTempDir('enroll-v107-cap32');
      const capStorage = new BridgeStorage(capTmpDir, { skipAcl: true });
      const capIdentity = new BridgeIdentityStore(capTmpDir, { skipDpapi: true });
      const capMgr = new EnrollmentManager(capStorage, capIdentity, 'Cap32PC', {
        maxPairedDevices: 40,
        autoLockAfterPair: false,
        enableToast: false,
      });
      try {
        const capMk = capIdentity.getMasterKey();
        const capKeyId = deriveMasterKeyId(capMk);
        const capKAuth = deriveEnrollAuthKey(capMk, capKeyId);
        const capReqs: Array<{ challengeId: string; iv: string; ct: string; clientProof: string }> = [];
        const capStart = t0 + 40_000;
        capMgr.openEnrollmentWindow(15 * 60_000, capStart);
        for (let i = 0; i < 33; i++) {
          const ts = capStart + i * 100; // 10 req/s (< 20 req/s CPU bucket), total 3.3s (< 15s TTL)
          const cEph = generateX25519Keypair();
          const clientNonce = crypto.randomBytes(16).toString('base64url');
          const initTag = computeEnrollInitTag(capKAuth, capKeyId, cEph.pubB64Url, clientNonce, ts);
          const initRes = capMgr.handleEnrollInit(
            { v: 2, keyId: capKeyId, cPub: cEph.pubB64Url, clientNonce, ts, initTag },
            '127.0.0.1',
            t0 - 10_000,
            ts
          );
          assert.equal(initRes.ok, true);
          if (!initRes.ok) throw new Error('cap init failed');
          const dh = computeX25519SharedSecret(cEph.priv, Buffer.from(initRes.data.sPub, 'base64url'));
          const transcript = buildEnrollTranscript({
            keyId: capKeyId,
            cPub: cEph.pubB64Url,
            sPub: initRes.data.sPub,
            clientNonce,
            serverNonce: initRes.data.serverNonce,
          });
          const sess = deriveEnrollSessionKeys(dh, capMk, transcript);
          const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
          const devPubB64 = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
          const enc = encryptAes256GcmB64Url(
            sess.kWrap,
            JSON.stringify({ deviceName: `CapPhone-${i}`, devicePubKey: devPubB64, authScheme: 'ecdsa_p256_v2' }),
            `arl-enroll-req-v2|${initRes.data.challengeId}`
          );
          const clientProof = computeEnrollClientProof(sess.kC2S, transcript, enc.iv, enc.ct);
          const body = { challengeId: initRes.data.challengeId, iv: enc.iv, ct: enc.ct, clientProof };
          const fin = await capMgr.handleEnrollFinish(
            body,
            { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: i }), onLegacyRevoked: () => {} },
            ts
          );
          assert.equal(fin.ok, true);
          capReqs.push(body);
        }
        assert.equal(capStorage.countActiveV2Devices(), 33, 'All 33 devices must stay active to isolate 32-entry cache cap');
        const checkTs = capStart + 4_000;
        const evictedFirst = await capMgr.handleEnrollFinish(
          capReqs[0],
          { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 0 }), onLegacyRevoked: () => {} },
          checkTs
        );
        assert.equal(evictedFirst.ok, false, 'Oldest entry (#0) must be evicted once cache exceeds 32 entries');
        const keptSecond = await capMgr.handleEnrollFinish(
          capReqs[1],
          { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 0 }), onLegacyRevoked: () => {} },
          checkTs
        );
        assert.equal(keptSecond.ok, true, 'Entry #1 must still be cached (32 entries retained)');
        const newestHit = await capMgr.handleEnrollFinish(
          capReqs[32],
          { lanUrl: null, lanSpkiSha256: null, syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 0 }), onLegacyRevoked: () => {} },
          checkTs
        );
        assert.equal(newestHit.ok, true, 'Newest entry (#32) must still be cached');
      } finally {
        capStorage.close();
      }
    } finally {
      storage.close();
    }
  });

  it('v1.0.7 Start-Remote-Lite.cmd 30s startup wait & install-autostart.ps1 bridge.pid duplicate-spawn guard', () => {
    const bridgeRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
    const repoRoot = path.resolve(bridgeRoot, '..');
    const launcherPath = fs.existsSync(path.join(repoRoot, 'Start-Remote-Lite.cmd'))
      ? path.join(repoRoot, 'Start-Remote-Lite.cmd')
      : path.join(repoRoot, 'staged-root', 'Start-Remote-Lite.cmd');
    const autostartPath = path.join(bridgeRoot, 'scripts', 'install-autostart.ps1');

    const launcher = fs.readFileSync(launcherPath, 'utf8');
    const autostart = fs.readFileSync(autostartPath, 'utf8');

    // 1. Start-Remote-Lite.cmd invariants: v1.0.10, full 30s wait (60 x 500ms), 6s (WAIT_COUNT==12) fallback gated by :is_bridge_booting
    assert.ok(launcher.includes('v1.0.10'), 'Start-Remote-Lite.cmd must carry v1.0.10');
    assert.ok(launcher.includes('if %WAIT_COUNT% GEQ 60 goto :wait_timeout'), 'Must wait full 60 x 500ms = 30s');
    assert.ok(launcher.includes('within 30 seconds'), 'Timeout error message must report 30 seconds');
    assert.equal(launcher.includes('within 15 seconds'), false, 'No 15-second startup timeout may remain');
    assert.equal(launcher.includes('"%WAIT_COUNT%"=="6"'), false, 'Must not kick fallback prematurely at 3s (WAIT_COUNT==6)');
    assert.ok(launcher.includes('"%WAIT_COUNT%"=="12"'), 'Fallback kick must occur at 6s (WAIT_COUNT==12)');
    assert.ok(launcher.includes('call :is_bridge_booting'), 'Fallback kick must check :is_bridge_booting');
    assert.ok(
      launcher.includes(':is_bridge_booting') &&
        launcher.includes('ARL_CHECK_ADMIN') &&
        launcher.includes('ARL_CHECK_PID') &&
        launcher.includes('Get-CimInstance Win32_Process') &&
        launcher.includes("Name -ieq 'node.exe'") &&
        launcher.includes("CommandLine -match 'dist[/\\\\]src[/\\\\]index\\.js'"),
      ':is_bridge_booting must verify live Bridge node.exe (dist/src/index.js) across both admin.json and bridge.pid'
    );

    // 2. install-autostart.ps1 invariants: v1.0.10, RT-V107-05 Win32_Process CommandLine check, RT-V107-06 -LiteralPath
    assert.ok(autostart.includes('(v1.0.10)'), 'install-autostart.ps1 must carry (v1.0.10)');
    assert.ok(autostart.includes("Join-Path $DataDir 'bridge.pid'"), 'install-autostart.ps1 must define $BridgePidJson');
    assert.ok(
      autostart.includes('foreach (`$markerPath in @(`$adminPath, `$pidPath))') &&
        autostart.includes('Get-CimInstance Win32_Process') &&
        autostart.includes("Name -ieq 'node.exe'") &&
        autostart.includes("CommandLine -match 'dist[/\\\\]src[/\\\\]index\\.js'"),
      'Generated run-bridge-daemon.ps1 must guard against duplicate spawn using Win32_Process CommandLine on both admin.json and bridge.pid'
    );
    assert.ok(
      autostart.includes('Set-Location -LiteralPath') &&
        autostart.includes('Out-File -LiteralPath') &&
        autostart.includes('Set-Content -LiteralPath') &&
        autostart.includes('Get-Content -LiteralPath'),
      'install-autostart.ps1 must use -LiteralPath for wildcard-safe paths containing [ or ] (RT-V107-06)'
    );

    // 3. On Windows: validate PowerShell AST syntax, exercise exact guard predicate (RT-V107-05), and verify [ ] paths (RT-V107-06)
    if (process.platform === 'win32') {
      const parseScript = [
        '$errs = $null;',
        '$null = [System.Management.Automation.Language.Parser]::ParseFile($env:ARL_TEST_PS1, [ref]$null, [ref]$errs);',
        'if ($errs -and $errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }',
      ].join(' ');
      execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', parseScript],
        {
          env: { ...process.env, ARL_TEST_PS1: autostartPath },
          stdio: 'pipe',
          windowsHide: true,
        }
      );

      // Extract the exact PowerShell guard snippet from Start-Remote-Lite.cmd :is_bridge_booting label and verify all 6 cases!
      const cmdMatch = launcher.match(
        /(?:^|\r?\n):is_bridge_booting\r?\n[\s\S]*?powershell\.exe[^\r\n]*-Command\s+"([^"]+)"/i
      );
      assert.ok(cmdMatch, 'Expected PowerShell guard command in :is_bridge_booting');
      const guardCmd = cmdMatch![1];

      const runGuard = (adminFile: string, pidFile: string): number => {
        try {
          execFileSync(
            'powershell.exe',
            ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', guardCmd],
            {
              env: { ...process.env, ARL_CHECK_ADMIN: adminFile, ARL_CHECK_PID: pidFile },
              stdio: 'pipe',
              windowsHide: true,
            }
          );
          return 0;
        } catch (err) {
          return Number((err as { status?: number }).status ?? 1);
        }
      };

      const isoDir = makeTempDir('startup-guard-[v107]');
      const isoAdmin = path.join(isoDir, 'admin.json');
      const isoPid = path.join(isoDir, 'bridge.pid');

      // Case A: neither file exists -> exit 1 (allow fallback)
      assert.equal(runGuard(isoAdmin, isoPid), 1);

      // Case B (RT-V107-05): Unrelated live node.exe (`node -e ...`) MUST exit 1 (no PID-recycle lockout!)
      const unrelatedNode = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], {
        stdio: 'ignore',
        windowsHide: true,
      });
      try {
        assert.ok(unrelatedNode.pid && unrelatedNode.pid > 0);
        fs.writeFileSync(isoPid, JSON.stringify({ pid: unrelatedNode.pid, startedAt: Date.now() }), 'utf8');
        assert.equal(runGuard(isoAdmin, isoPid), 1, 'Unrelated node -e PID must NOT suppress Bridge startup');
      } finally {
        unrelatedNode.kill();
      }

      // Case C: Genuine Bridge-like node.exe (`dist/src/index.js`) in bridge.pid & admin.json -> exit 0 (block duplicate spawn!)
      const fakeDistSrc = path.join(isoDir, 'dist', 'src');
      fs.mkdirSync(fakeDistSrc, { recursive: true });
      const fakeIndexJs = path.join(fakeDistSrc, 'index.js');
      fs.writeFileSync(fakeIndexJs, 'setTimeout(() => {}, 10000);\n', 'utf8');
      const bridgeLikeNode = spawn(process.execPath, [fakeIndexJs, '--tunnel'], {
        stdio: 'ignore',
        windowsHide: true,
      });
      try {
        assert.ok(bridgeLikeNode.pid && bridgeLikeNode.pid > 0);
        fs.writeFileSync(isoPid, JSON.stringify({ pid: bridgeLikeNode.pid, startedAt: Date.now() }), 'utf8');
        assert.equal(runGuard(isoAdmin, isoPid), 0, 'Booting dist/src/index.js node.exe in bridge.pid must exit 0');

        fs.unlinkSync(isoPid);
        fs.writeFileSync(isoAdmin, JSON.stringify({ port: 49999, secret: 'x', pid: bridgeLikeNode.pid }), 'utf8');
        assert.equal(runGuard(isoAdmin, isoPid), 0, 'Live dist/src/index.js node.exe in admin.json must exit 0');
      } finally {
        bridgeLikeNode.kill();
      }

      // Case D: stale bridge.pid with dead PID -> exit 1 (allow fallback)
      fs.unlinkSync(isoAdmin);
      fs.writeFileSync(isoPid, JSON.stringify({ pid: 9999999, startedAt: Date.now() }), 'utf8');
      assert.equal(runGuard(isoAdmin, isoPid), 1);

      // Case E: live non-node process MUST exit 1!
      const nonNodeChild = spawn(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 10'],
        { stdio: 'ignore', windowsHide: true }
      );
      try {
        assert.ok(nonNodeChild.pid && nonNodeChild.pid > 0);
        fs.writeFileSync(isoPid, JSON.stringify({ pid: nonNodeChild.pid, startedAt: Date.now() }), 'utf8');
        assert.equal(runGuard(isoAdmin, isoPid), 1, 'Recycled non-node PID must NOT suppress fallback spawn');
      } finally {
        nonNodeChild.kill();
      }

      // Case F (RT-V107-06): Bracketed folder path (`[v107]`) works cleanly with Set-Location / Out-File -LiteralPath
      const bracketLog = path.join(isoDir, 'bridge-daemon.log');
      const psLiteralCheck = [
        'Set-Location -LiteralPath $env:ARL_BRACKET_DIR;',
        "'ok-line' | Out-File -LiteralPath $env:ARL_BRACKET_LOG -Append -Encoding utf8;",
        'if (-not (Test-Path -LiteralPath $env:ARL_BRACKET_LOG)) { exit 1 }',
      ].join(' ');
      execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psLiteralCheck],
        {
          env: { ...process.env, ARL_BRACKET_DIR: isoDir, ARL_BRACKET_LOG: bracketLog },
          stdio: 'pipe',
          windowsHide: true,
        }
      );
      assert.ok(fs.readFileSync(bracketLog, 'utf8').includes('ok-line'));
    }
  });
});
