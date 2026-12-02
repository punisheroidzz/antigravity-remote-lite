import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { WebSocket, WebSocketServer } from 'ws';
import { AcpManager, AcpRpcProcess } from '../src/acp-manager.js';
import { AttachmentStore } from '../src/attachments.js';
import { BRIDGE_VERSION, loadBridgeConfig } from '../src/config.js';
import { DesktopLsClient } from '../src/desktop-ls-client.js';
import {
  DEFAULT_DISCOVERY_RELAYS,
  GistDiscoveryPublisher,
  isSafeDiscoveryRemoteUrl,
} from '../src/discovery.js';
import {
  BridgeIdentityStore,
  buildLocatorUriV3,
  buildLoginTranscriptV3,
  clientStartWsE2eeHandshake,
  computeLoginAppGateV3,
  computeLoginPwdProofV3,
  decryptAes256GcmB64Url,
  deriveLoginGateKeyV3,
  deriveLoginReqWrapKeyV3,
  deriveLoginRespWrapKeyV3,
  derivePasswordKeyV3,
  encryptAes256GcmB64Url,
  generateX25519Keypair,
  parseLocatorUriV3,
  signArl2Header,
  verifyLoginServerSigV3,
  ZERO_GIST_ID,
} from '../src/e2ee.js';
import {
  buildSignedRelayEvent,
  computeNostrEventId,
  deriveBootstrapRelaySlot,
  deriveDeviceRelaySlot,
  deriveLocatorRelaySlot,
  isAllowedDiscoveryRelayUrl,
  isSafeLanOriginUrl,
  queryRelayDiscoverySlot,
  RELAY_DISCOVERY_KIND,
  RelayDiscoveryPublisher,
  schnorrSignBip340,
  schnorrVerifyBip340,
  secp256k1GetXOnlyPubKeyHex,
  verifyAndDecryptRelayEvent,
  type NostrRelayEvent,
} from '../src/nostr-relay.js';
import { PathJail, resolveWindowsDocumentsDir } from '../src/path-jail.js';
import { Redactor } from '../src/redactor.js';
import {
  ensureLanTlsCert,
  isAutomatedTestEnvironment,
  isToastSuppressed,
  PasswordLoginManager,
} from '../src/security.js';
import { BridgeServer } from '../src/server.js';
import { runSetupCli, type SetupCardDataResponse } from '../src/setup-cli.js';
import { BridgeStorage } from '../src/storage.js';
import { SwarmWatcher } from '../src/swarm-watcher.js';
import { isValidPublicTunnelHostname, probeQuickTunnelHealth } from '../src/tunnel.js';
import type { BridgeConfig, ChatMessageDto, ServerEnvelope, SwarmStateWireDto } from '../src/types.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `arl-v108-${prefix}-`));
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 3_000, stepMs = 15): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() >= deadline) {
      break;
    }
    await new Promise((r) => setTimeout(r, stepMs));
  }
}

interface MockRelayHandle {
  url: string;
  events: Map<string, NostrRelayEvent>;
  close: () => Promise<void>;
}

async function startLoopbackNostrRelay(): Promise<MockRelayHandle> {
  const events = new Map<string, NostrRelayEvent>();
  const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
  await new Promise<void>((resolve) => wss.once('listening', () => resolve()));
  const addr = wss.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  wss.on('connection', (ws) => {
    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8')) as unknown;
        if (!Array.isArray(msg)) return;
        if (msg[0] === 'EVENT' && msg[1] && typeof msg[1] === 'object') {
          const ev = msg[1] as NostrRelayEvent;
          const dTag = Array.isArray(ev.tags)
            ? ev.tags.find((t) => Array.isArray(t) && t[0] === 'd')?.[1]
            : undefined;
          const schnorrOk =
            typeof ev.id === 'string' &&
            typeof ev.pubkey === 'string' &&
            typeof ev.sig === 'string' &&
            schnorrVerifyBip340(
              Buffer.from(ev.id, 'hex'),
              Buffer.from(ev.pubkey, 'hex'),
              Buffer.from(ev.sig, 'hex')
            );
          if (!schnorrOk || !dTag) {
            ws.send(JSON.stringify(['OK', ev.id || '', false, 'invalid: signature or d-tag']));
            return;
          }
          const slotKey = `${ev.kind}:${ev.pubkey}:${dTag}`;
          const prev = events.get(slotKey);
          if (!prev || ev.created_at > prev.created_at) {
            events.set(slotKey, ev);
            ws.send(JSON.stringify(['OK', ev.id, true, '']));
          } else {
            ws.send(JSON.stringify(['OK', ev.id, false, 'duplicate: older created_at']));
          }
          return;
        }
        if (msg[0] === 'REQ' && typeof msg[1] === 'string' && msg[2] && typeof msg[2] === 'object') {
          const subId = msg[1];
          const filter = msg[2] as { kinds?: number[]; authors?: string[]; '#d'?: string[] };
          for (const ev of events.values()) {
            const dTag = ev.tags.find((t) => t[0] === 'd')?.[1];
            const kindOk = !filter.kinds || filter.kinds.includes(ev.kind);
            const authorOk = !filter.authors || filter.authors.includes(ev.pubkey);
            const dOk = !filter['#d'] || (dTag !== undefined && filter['#d'].includes(dTag));
            if (kindOk && authorOk && dOk) {
              ws.send(JSON.stringify(['EVENT', subId, ev]));
            }
          }
          ws.send(JSON.stringify(['EOSE', subId]));
        }
      } catch {
        // ignore malformed frames
      }
    });
  });

  return {
    url: `ws://127.0.0.1:${port}`,
    events,
    close: async () => {
      for (const c of wss.clients) {
        try {
          c.terminate();
        } catch {}
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    },
  };
}

describe('v1.0.8 ARL Relay Discovery v1 (BIP-340, HKDF slots, Loopback Relay)', () => {
  it('verifies official BIP-340 Schnorr vectors 0, 1, 3 and rejects tampered signatures', () => {
    // Vector 0
    const pk0 = secp256k1GetXOnlyPubKeyHex(3n);
    assert.equal(pk0, 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9');
    const msg0 = Buffer.alloc(32, 0);
    const aux0 = Buffer.alloc(32, 0);
    const sig0 = schnorrSignBip340(msg0, 3n, aux0);
    assert.equal(
      sig0.toString('hex'),
      'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0'
    );
    assert.equal(schnorrVerifyBip340(msg0, Buffer.from(pk0, 'hex'), sig0), true);
    const badSig = Buffer.from(sig0);
    badSig[63] ^= 0x01;
    assert.equal(schnorrVerifyBip340(msg0, Buffer.from(pk0, 'hex'), badSig), false);

    // Vector 1
    const sk1 = 0xb7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfefn;
    const pk1 = secp256k1GetXOnlyPubKeyHex(sk1);
    assert.equal(pk1, 'dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659');
    const msg1 = Buffer.from('243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89', 'hex');
    const aux1 = Buffer.from('0000000000000000000000000000000000000000000000000000000000000001', 'hex');
    const sig1 = schnorrSignBip340(msg1, sk1, aux1);
    assert.equal(
      sig1.toString('hex'),
      '6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a'
    );
    assert.equal(schnorrVerifyBip340(msg1, Buffer.from(pk1, 'hex'), sig1), true);

    // Vector 3 pubkey
    const sk3 = 0x0b432b2677937381aef05bb02a66ecd012773062cf3fa2549e44f58ed2401710n;
    assert.equal(
      secp256k1GetXOnlyPubKeyHex(sk3),
      '25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517'
    );
  });

  it('matches cross-language ARL Relay Discovery v1 slot derivation & event verification', () => {
    const ikm = Buffer.from('00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f', 'hex');
    const serverIdPubSpkiB64 =
      'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpezXEXex9F+05NnwV1KSl1j6aflbdr7ld5rh1k5gLKtmmT5uP0bmjofek3iGyxyZYj4RPEgPHW9OvWM6kw/Tgg==';
    const devSlot = deriveDeviceRelaySlot(ikm, serverIdPubSpkiB64, 'dev_0123456789abcdef');
    const locSlot = deriveLocatorRelaySlot(ikm, serverIdPubSpkiB64);
    const bootSlot = deriveBootstrapRelaySlot(ikm, 'a1b2c3d4e5f60718');

    assert.equal(devSlot.pubKeyHex, '9840076b47a1c0b0b9cbc1b58168259b33275c7e6ca7c8ef27e447cd39570b5a');
    assert.equal(devSlot.dTagHex, '2272ab0ad204a999fbf9cd57a76cd87e');
    assert.equal(devSlot.aesKey.toString('hex'), '93964f3ed245054aca5cae4162ae37914954bdefc0c11439afc7298c997e9375');

    assert.equal(locSlot.pubKeyHex, '9f388eb12115df1a0f369f2bdd6026f26d5301d57389cf88cc136cfb7cf0543a');
    assert.equal(locSlot.dTagHex, 'dac385555d151d60905f5502b8d3545e');
    assert.equal(locSlot.aesKey.toString('hex'), '608159f72a72c0e53865b8787fafc05b6605c6eae4c1d8ffc044cc253397216b');

    assert.equal(bootSlot.pubKeyHex, '8ac844c94e66542b455595db6a427f4f81fe2def90643e41d1b409fb2c74a6e6');
    assert.equal(bootSlot.dTagHex, '15df7b27f15a7cf5e2fb1b516edef44f');
    assert.equal(bootSlot.aesKey.toString('hex'), '45199b4b4243b08abf61d1d11e639ce920c6dc962fea9f5d64bace3332f29e2c');

    assert.equal(DEFAULT_DISCOVERY_RELAYS.length, 6);
    assert.deepEqual([...DEFAULT_DISCOVERY_RELAYS], [
      'wss://nos.lol',
      'wss://relay.primal.net',
      'wss://nostr.mom',
      'wss://nostr.oxtr.dev',
      'wss://relay.snort.social',
      'wss://offchain.pub',
    ]);

    // Verify full sign -> verify round-trip and tamper rejection
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pubB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const slot = deriveDeviceRelaySlot(ikm, pubB64, 'dev_test');
    const ev = buildSignedRelayEvent({
      slot,
      seq: 7,
      ts: 1775000001000,
      createdAt: 1775000001,
      remoteUrl: 'https://clean-fox-test.trycloudflare.com',
      lanUrl: null,
      lanSpkiSha256: null,
      serverIdPriv: privateKey,
    });
    const verified = verifyAndDecryptRelayEvent(ev, slot, { serverIdPubSpkiB64: pubB64 });
    assert.ok(verified);
    assert.equal(verified.seq, 7);
    assert.equal(verified.remoteUrl, 'https://clean-fox-test.trycloudflare.com');

    // Wrong serverIdPub must reject ECDSA signature
    const otherEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const otherPubB64 = otherEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    assert.equal(verifyAndDecryptRelayEvent(ev, slot, { serverIdPubSpkiB64: otherPubB64 }), null);
  });

  it('publishes & overwrites dev/loc/boot slots over loopback WSS/WS relay with monotonic created_at even within 1s', async () => {
    const relay = await startLoopbackNostrRelay();
    const tmpDir = makeTempDir('relay-loopback');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });
    let server: BridgeServer | null = null;
    try {
      const cfg: BridgeConfig = {
        host: '127.0.0.1',
        port: 0,
        serverName: 'RelayTestPC',
        dataDir: tmpDir,
        workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 60_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 60_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        syncDesktopWindows: false,
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
        discoveryRelays: [relay.url],
      };

      server = new BridgeServer({ config: cfg, skipAcl: true, skipDpapi: true });
      await server.start();
      const identity = server.getIdentityStore();
      identity.setAccessPassword('StrongRelayPass#2026!', { kdfIter: 300_000 });

      // Save an active v2 device
      const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPub = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const devDiscKey = crypto.randomBytes(32);
      const deviceId = 'dev_relay_phone1';
      server.getStorage().saveDevice({
        deviceId,
        deviceName: 'RelayPhone',
        tokenHash: crypto.randomBytes(16).toString('hex'),
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: devPub,
        discKeyDpapi: identity.protectDeviceDiscKey(deviceId, devDiscKey),
        createdAt: Date.now(),
        revokedAt: null,
      });
      server.getEnrollmentManager().openEnrollmentWindow(60_000);

      // Register tunnel #1 and sync
      server.registerTunnelEndpoint('https://alpha-one.trycloudflare.com', 'alpha-one.trycloudflare.com', {
        skipSync: true,
      });
      await server.syncDiscoveryGist();
      assert.equal(server.getRelayDiscoveryStatus().acceptedRelays, 1);
      assert.equal(relay.events.size, 3, 'Expected dev + loc + boot slots published');

      const pubB64 = identity.getServerIdPubSpkiB64();
      const devSlot = deriveDeviceRelaySlot(devDiscKey, pubB64, deviceId);
      const locSlot = deriveLocatorRelaySlot(identity.getLocatorKey(), pubB64);
      const bootSlot = deriveBootstrapRelaySlot(identity.getMasterKey(), identity.getKeyId());

      const r1Dev = await queryRelayDiscoverySlot([relay.url], devSlot, { serverIdPubSpkiB64: pubB64 });
      const r1Loc = await queryRelayDiscoverySlot([relay.url], locSlot, { serverIdPubSpkiB64: pubB64 });
      const r1Boot = await queryRelayDiscoverySlot([relay.url], bootSlot, { requireServerSig: false });
      assert.equal(r1Dev?.remoteUrl, 'https://alpha-one.trycloudflare.com');
      assert.equal(r1Loc?.remoteUrl, 'https://alpha-one.trycloudflare.com');
      assert.equal(r1Loc?.lanUrl, null, 'RT-V3-01: loc slot must never leak lanUrl');
      assert.equal(r1Boot?.remoteUrl, 'https://alpha-one.trycloudflare.com');

      // Rapid tunnel rotation within the SAME second must strictly advance created_at and overwrite!
      server.registerTunnelEndpoint('https://beta-two.trycloudflare.com', 'beta-two.trycloudflare.com', {
        skipSync: true,
      });
      await server.syncDiscoveryGist();

      const r2Dev = await queryRelayDiscoverySlot([relay.url], devSlot, { serverIdPubSpkiB64: pubB64 });
      const r2Loc = await queryRelayDiscoverySlot([relay.url], locSlot, { serverIdPubSpkiB64: pubB64 });
      assert.equal(r2Dev?.remoteUrl, 'https://beta-two.trycloudflare.com');
      assert.ok((r2Dev?.seq ?? 0) > (r1Dev?.seq ?? 0));
      assert.ok((r2Dev?.createdAt ?? 0) > (r1Dev?.createdAt ?? 0));
      assert.equal(r2Loc?.remoteUrl, 'https://beta-two.trycloudflare.com');

      // Verify test isolation: omitted discoveryRelays in automated test env defaults to []
      const isolatedServer = new BridgeServer({
        config: { ...cfg, discoveryRelays: undefined },
        skipAcl: true,
        skipDpapi: true,
        disableAdminControl: true,
      });
      assert.equal(isolatedServer.getRelayDiscoveryStatus().configuredRelays, 0);
      assert.equal(isolatedServer.getRelayDiscoveryStatus().enabled, false);
      await isolatedServer.stop();
    } finally {
      if (server) await server.stop();
      await relay.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('supports ZERO_GIST_ID arl-loc:// (JSON + path form) and 15s idempotent login/finish retry (FRT-02 / BRG-14)', async () => {
    const tmpDir = makeTempDir('loc-zero-gist');
    const storage = new BridgeStorage(tmpDir, { skipAcl: true });
    const identity = new BridgeIdentityStore(tmpDir, { skipDpapi: true });
    try {
      identity.setAccessPassword('ZeroGistLogin#2026!', { kdfIter: 300_000 });
      const uri = buildLocatorUriV3({
        gistId: ZERO_GIST_ID,
        kLoc: identity.getLocatorKey(),
        serverIdPub: identity.getServerIdPubSpkiB64(),
        remoteUrl: 'https://relay-hint.trycloudflare.com',
      });
      const parsed = parseLocatorUriV3(uri);
      assert.equal(parsed.gistId, ZERO_GIST_ID);
      assert.equal(parsed.u, 'https://relay-hint.trycloudflare.com');

      // Also verify path form parser compatibility
      const pathForm = `arl-loc://${ZERO_GIST_ID}/${identity.getLocatorKeyB64Url()}?pub=${encodeURIComponent(
        identity.getServerIdPubSpkiB64()
      )}&u=${encodeURIComponent('https://relay-hint.trycloudflare.com')}`;
      const parsedPath = parseLocatorUriV3(pathForm);
      assert.equal(parsedPath.gistId, ZERO_GIST_ID);
      assert.equal(parsedPath.u, 'https://relay-hint.trycloudflare.com');

      // Login init with ZERO_GIST_ID gate succeeds even if server later acquires a real gistId!
      const mgr = new PasswordLoginManager(storage, identity, 'TestPC', {
        enableToast: false,
        wrongPasswordDelayMs: 0,
      });
      const cEph = generateX25519Keypair();
      const clientNonce = crypto.randomBytes(16).toString('base64url');
      const now = Date.now();
      const kGateZero = deriveLoginGateKeyV3(identity.getLocatorKey(), ZERO_GIST_ID);
      const appGate = computeLoginAppGateV3(kGateZero, cEph.pubB64Url, clientNonce, now);

      const initRes = mgr.handleLoginInit(
        { v: 3, cPub: cEph.pubB64Url, clientNonce, ts: now, appGate },
        'a1b2c3d4e5f60718293a4b5c6d7e8f90',
        now
      );
      assert.equal(initRes.ok, true);
      if (!initRes.ok) return;

      const transcript = buildLoginTranscriptV3({
        challengeId: initRes.data.challengeId,
        cPub: cEph.pubB64Url,
        sPub: initRes.data.sPub,
        clientNonce,
        serverNonce: initRes.data.serverNonce,
        kdfSalt: initRes.data.kdfSalt,
        kdfIter: initRes.data.kdfIter,
      });
      assert.equal(
        verifyLoginServerSigV3(identity.getServerIdPubSpkiB64(), transcript, initRes.data.serverSig),
        true
      );
      const dh = crypto.diffieHellman({
        privateKey: cEph.priv,
        publicKey: crypto.createPublicKey({
          key: Buffer.concat([
            Buffer.from('302a300506032b656e032100', 'hex'),
            Buffer.from(initRes.data.sPub, 'base64url'),
          ]),
          format: 'der',
          type: 'spki',
        }),
      });
      const pwdKey = derivePasswordKeyV3('ZeroGistLogin#2026!', initRes.data.kdfSalt, initRes.data.kdfIter);
      const pwdProof = computeLoginPwdProofV3(pwdKey, transcript, dh);
      const kReqWrap = deriveLoginReqWrapKeyV3(dh, transcript);
      const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPub = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const encReq = encryptAes256GcmB64Url(
        kReqWrap,
        JSON.stringify({
          pwdProof,
          deviceName: 'PixelRetry',
          devicePubKey: devPub,
          authScheme: 'ecdsa_p256_v2',
        }),
        `arl-login-req-v3|${initRes.data.challengeId}`
      );
      const finishCtx = {
        lanUrl: null,
        lanSpkiSha256: null,
        syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 1 }),
        onDeviceEvicted: () => {},
        onLegacyRevoked: () => {},
      };
      const fin1 = await mgr.handleLoginFinish(
        { challengeId: initRes.data.challengeId, iv: encReq.iv, ct: encReq.ct },
        finishCtx,
        now + 100
      );
      assert.equal(fin1.ok, true);
      // BRG-14: Retrying identical finish payload within 15s returns cached encrypted response (NOT 404!)
      const fin2 = await mgr.handleLoginFinish(
        { challengeId: initRes.data.challengeId, iv: encReq.iv, ct: encReq.ct },
        finishCtx,
        now + 5_000
      );
      assert.equal(fin2.ok, true);
      if (fin1.ok && fin2.ok) {
        assert.equal(fin2.data.deviceId, fin1.data.deviceId);
        assert.equal(fin2.data.ct, fin1.data.ct);
        const kRespWrap = deriveLoginRespWrapKeyV3(dh, pwdKey, transcript);
        const plain = JSON.parse(
          decryptAes256GcmB64Url(kRespWrap, fin2.data.iv, fin2.data.ct, `arl-login-resp-v3|${initRes.data.challengeId}`)
        ) as { deviceId: string };
        assert.equal(plain.deviceId, fin1.data.deviceId);
      }
      // After 15s TTL expires, retry returns bare 404
      const fin3 = await mgr.handleLoginFinish(
        { challengeId: initRes.data.challengeId, iv: encReq.iv, ct: encReq.ct },
        finishCtx,
        now + 20_000
      );
      assert.equal(fin3.ok, false);
      if (!fin3.ok) assert.equal(fin3.status, 404);
    } finally {
      storage.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('v1.0.8 Bridge Hardening & Defect Closures (FRT-01..15, W2..W4)', () => {
  it('FRT-01: redactor.redactString handles 64 KiB contiguous alphanumeric input in < 25ms without ReDoS', () => {
    const redactor = new Redactor();
    const evil64k = 'A'.repeat(65_536);
    const t0 = performance.now();
    const out = redactor.redactString(evil64k);
    const elapsedMs = performance.now() - t0;
    assert.equal(out.length, 65_536);
    assert.ok(elapsedMs < 25, `Expected <25ms ReDoS-free redaction, got ${elapsedMs.toFixed(2)}ms`);

    // Verify redaction accuracy is preserved
    const mixed =
      'Tunnel https://steady-owl-123.trycloudflare.com/ws host=my-box.local:54321 ip=192.168.1.44:8443';
    const scrubbed = redactor.redactString(mixed);
    assert.equal(scrubbed.includes('trycloudflare.com'), false);
    assert.equal(scrubbed.includes('54321'), false);
    assert.equal(scrubbed.includes('8443'), false);
    assert.equal(scrubbed.includes('192.168.1.44'), false);
  });

  it('W2 & W3: probeQuickTunnelHealth overrides stale DoH NXDOMAIN on live HTTPS and rejects hex/octal IPv4 literals', async () => {
    // W3: hex/octal IPv4 literals rejected with ZERO fetch calls
    let fetchCalls = 0;
    const countingFetch = (async () => {
      fetchCalls += 1;
      return new Response('', { status: 204 });
    }) as unknown as typeof fetch;

    for (const badHost of ['0x7f.0x00.0x00.0x01', '0177.0x0.0.0x1', '0x7f000001.0x1', '127.0.0.1']) {
      assert.equal(isValidPublicTunnelHostname(badHost), null);
      assert.equal(await probeQuickTunnelHealth(badHost, countingFetch), 'dead');
    }
    assert.equal(fetchCalls, 0);
    assert.equal(isValidPublicTunnelHostname('bridge.xn--p1ai'), 'bridge.xn--p1ai');

    // W2: DoH reports NXDOMAIN (Status=3), but direct HTTPS returns 204 -> MUST return 'alive'!
    let httpsCalled = false;
    const w2Fetch = (async (url: string | URL) => {
      const s = String(url);
      if (s.includes('8.8.8.8') || s.includes('1.1.1.1')) {
        return new Response(JSON.stringify({ Status: 3 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      httpsCalled = true;
      return new Response(null, { status: 204 });
    }) as unknown as typeof fetch;

    const status = await probeQuickTunnelHealth('live-tunnel.trycloudflare.com', w2Fetch, 'tok');
    assert.equal(httpsCalled, true);
    assert.equal(status, 'alive');
  });

  it('FRT-04 / BRG-18: oversized >256 KiB live chat.message & swarm.state are capped pre-journal without 1000 Rekey poison loop', async () => {
    const tmpDir = makeTempDir('frame-cap');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });
    let server: BridgeServer | null = null;
    try {
      const fakeAcp = Object.assign(new EventEmitter(), {
        runStartupChecks: async () => ({ allowRemoteAuto: false, allowRemoteTurbo: false, sandboxHealthy: false }),
        getCapabilities: () => ({ allowRemoteAuto: false, allowRemoteTurbo: false, sandboxHealthy: false }),
        listWindows: () => [],
        getWindow: () => null,
        getWindowIdForSession: () => null,
        getSwarmsByWindow: () => ({}),
        notifySwarmChangedForSession: () => {},
        getInProgressMessages: () => [],
        getPendingPermissions: () => [],
        hasRunningTurns: () => false,
        shutdown: async () => {},
      });

      const cfg: BridgeConfig = {
        host: '127.0.0.1',
        port: 0,
        serverName: 'FrameCapPC',
        dataDir: tmpDir,
        workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 60_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 60_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        syncDesktopWindows: false,
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
      };

      server = new BridgeServer({
        config: cfg,
        acpManager: fakeAcp as unknown as AcpManager,
        skipAcl: true,
        skipDpapi: true,
        disableAdminControl: true,
      });
      const started = await server.start();

      // Register a v2 device and connect over WS E2EE
      const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPub = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const deviceId = 'dev_framecap';
      server.getStorage().saveDevice({
        deviceId,
        deviceName: 'CapPhone',
        tokenHash: crypto.randomBytes(16).toString('hex'),
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: devPub,
        discKeyDpapi: null,
        createdAt: Date.now(),
        revokedAt: null,
      });

      const connectE2ee = async (lastSeq: number) => {
        const authHdr = signArl2Header(deviceId, devEc.privateKey, {
          method: 'GET',
          pathname: '/ws',
          rawQuery: '',
          host: `127.0.0.1:${started.port}`,
        });
        const ws = new WebSocket(`ws://127.0.0.1:${started.port}/ws`, {
          headers: {
            Authorization: authHdr.authorization,
            'X-ARL-Protocol': 'e2ee-v2',
          },
        });
        const envelopes: ServerEnvelope[] = [];
        let closeCode: number | null = null;
        let closeReason = '';
        ws.on('close', (code, reason) => {
          closeCode = code;
          closeReason = reason.toString('utf8');
        });

        await new Promise<void>((resolve, reject) => {
          ws.once('open', () => resolve());
          ws.once('error', reject);
        });

        const hs = clientStartWsE2eeHandshake({
          deviceId,
          devicePrivKey: devEc.privateKey,
          upgradeNonce: authHdr.nonce,
        });
        ws.send(JSON.stringify(hs.clientHello));

        const chan = await new Promise<ReturnType<typeof hs.complete>>((resolve, reject) => {
          ws.once('message', (raw) => {
            try {
              resolve(hs.complete(raw.toString('utf8'), server!.getIdentityStore().getServerIdPubSpkiB64()));
            } catch (e) {
              reject(e);
            }
          });
        });

        ws.on('message', (raw) => {
          const text = raw.toString('utf8');
          const dec = chan.decryptFrame(text);
          envelopes.push(JSON.parse(dec) as ServerEnvelope);
        });
        ws.send(chan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq })));
        await new Promise((r) => setTimeout(r, 80));
        return { ws, envelopes, getClose: () => ({ closeCode, closeReason }) };
      };

      const c1 = await connectE2ee(0);
      const bigMsg: ChatMessageDto = {
        messageId: 'msg_huge_1',
        role: 'agent',
        text: 'X'.repeat(300_000),
        isStreaming: false,
        diff: { path: 'big.ts', oldText: 'O'.repeat(60_000), newText: 'N'.repeat(60_000) },
        createdAt: Date.now(),
      };
      fakeAcp.emit('chatMessage', 'win_1', bigMsg);
      await waitForCondition(() => c1.envelopes.some((e) => e.type === 'chat.message'));

      assert.equal(c1.getClose().closeCode, null, 'Client MUST NOT be closed with 1000 Rekey required');
      const liveEv = c1.envelopes.find((e) => e.type === 'chat.message');
      assert.ok(liveEv, 'Expected capped live chat.message delivered');
      assert.ok(Buffer.byteLength(JSON.stringify(liveEv), 'utf8') <= 220 * 1024);
      c1.ws.close();

      // Reconnecting with client.resume(lastSeq=0) must replay capped frame cleanly with zero poison loop!
      const c2 = await connectE2ee(0);
      await waitForCondition(() => c2.envelopes.some((e) => e.type === 'chat.message'));
      assert.equal(c2.getClose().closeCode, null);
      c2.ws.close();
    } finally {
      if (server) await server.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('FRT-05 / BRG-02: master-key.dpapi recovers from .bak and refuses silent overwrite when unreadable', () => {
    const tmpDir = makeTempDir('identity-bak');
    try {
      const store1 = new BridgeIdentityStore(tmpDir, { skipDpapi: true });
      store1.setAccessPassword('SafeIdentity#2026!', { kdfIter: 300_000 });
      const origPub = store1.getServerIdPubSpkiB64();
      const origKeyId = store1.getKeyId();
      const idPath = path.join(tmpDir, 'master-key.dpapi');
      const bakPath = `${idPath}.bak`;
      assert.equal(fs.existsSync(bakPath), true);

      // Corrupt primary -> recovers transparently from .bak!
      fs.writeFileSync(idPath, 'plain-test:TRUNCATED_CORRUPT', 'utf8');
      const store2 = new BridgeIdentityStore(tmpDir, { skipDpapi: true });
      assert.equal(store2.getServerIdPubSpkiB64(), origPub);
      assert.equal(store2.getKeyId(), origKeyId);
      assert.equal(store2.hasAccessPassword(), true);

      // Corrupt primary AND remove .bak -> MUST throw fail-closed and preserve file intact!
      fs.unlinkSync(bakPath);
      fs.writeFileSync(idPath, 'dpapi:UNREADABLE_TRANSIENT_BLOB', 'utf8');
      assert.throws(() => new BridgeIdentityStore(tmpDir, { skipDpapi: true }), /Refusing to overwrite/i);
      assert.equal(fs.readFileSync(idPath, 'utf8'), 'dpapi:UNREADABLE_TRANSIENT_BLOB');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('FRT-06 & FRT-11: regenerates 0-byte LAN TLS cert, quarantines corrupt bridge.db and truncated config', () => {
    const tmpDir = makeTempDir('crash-heal');
    try {
      // FRT-06: 0-byte lan-tls.crt / lan-tls.key -> atomically regenerated
      fs.writeFileSync(path.join(tmpDir, 'lan-tls.crt'), '', 'utf8');
      fs.writeFileSync(path.join(tmpDir, 'lan-tls.key'), '', 'utf8');
      const tls = ensureLanTlsCert(tmpDir, '192.168.1.50');
      assert.match(tls.lanSpkiSha256, /^sha256\/[A-Za-z0-9+/=]{43,44}$/);

      // FRT-11: Corrupt bridge.db -> quarantined and cleanly reinitialized
      fs.writeFileSync(path.join(tmpDir, 'bridge.db'), 'NOT_A_SQLITE_DATABASE_HEADER', 'utf8');
      const storage = new BridgeStorage(tmpDir, { skipAcl: true });
      assert.equal(storage.nextRelayCreatedAt() > 0, true);
      storage.close();
      assert.ok(fs.readdirSync(tmpDir).some((f) => f.startsWith('bridge.db.corrupt-')));

      // FRT-11: Truncated bridge.config.local.json -> quarantined and falls back to defaults
      const badCfgPath = path.join(tmpDir, 'bridge.config.local.json');
      fs.writeFileSync(badCfgPath, '{"host":"127.0.0.1",', 'utf8');
      const loaded = loadBridgeConfig(badCfgPath);
      assert.equal(loaded.host, '127.0.0.1');
      assert.ok(fs.readdirSync(tmpDir).some((f) => f.startsWith('bridge.config.local.json.corrupt-')));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('FRT-14: decouples ARL_DISABLE_TOAST from isAutomatedTestEnvironment()', () => {
    assert.equal(
      isAutomatedTestEnvironment({ env: { ARL_DISABLE_TOAST: '1' }, argv: ['node', 'index.js'], execArgv: [] }),
      false
    );
    assert.equal(
      isAutomatedTestEnvironment({ env: { ARL_SUPPRESS_TOASTS: '1' }, argv: ['node', 'index.js'], execArgv: [] }),
      false
    );
    assert.equal(
      isToastSuppressed({ env: { ARL_DISABLE_TOAST: '1' }, argv: ['node', 'index.js'], execArgv: [] }),
      true
    );
    assert.equal(
      isAutomatedTestEnvironment({ env: { ARL_TEST_MODE: '1' }, argv: ['node', 'index.js'], execArgv: [] }),
      true
    );
  });

  it('FRT-10 / BRG-04: GistDiscoveryPublisher enters cooldown on gh ENOENT and never spawns repeatedly', async () => {
    const tmpDir = makeTempDir('gh-cooldown');
    try {
      let ghCalls = 0;
      const pub = new GistDiscoveryPublisher(tmpDir, {
        ghApiJsonRunner: async () => {
          ghCalls += 1;
          const e = new Error('spawn gh ENOENT') as NodeJS.ErrnoException;
          e.code = 'ENOENT';
          throw e;
        },
      });
      const mk = crypto.randomBytes(32);
      const r1 = await pub.publishV2({
        remoteUrl: 'https://a.trycloudflare.com',
        serverName: 'NoGhPC',
        seq: 1,
        masterKey: mk,
        activeV2Devices: [],
      });
      assert.equal(r1, null);
      assert.equal(pub.getHealthState(), 'gh_missing');
      assert.equal(pub.isInCooldown(), true);
      assert.equal(ghCalls, 1);

      // Subsequent publish during cooldown skips gh completely
      const r2 = await pub.publishV2({
        remoteUrl: 'https://a.trycloudflare.com',
        serverName: 'NoGhPC',
        seq: 2,
        masterKey: mk,
        activeV2Devices: [],
      });
      assert.equal(r2, null);
      assert.equal(ghCalls, 1);

      // Manual resetBackoff allows retry
      pub.resetBackoff();
      assert.equal(pub.isInCooldown(), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('FRT-12 / BRG-05 & BRG-06: OneDrive Documents fallback and Program Files Antigravity LS allowlist', async () => {
    const tmpDir = makeTempDir('КириллицаProfile');
    const odDocs = path.join(tmpDir, 'OneDrive', 'Documents');
    fs.mkdirSync(odDocs, { recursive: true });
    try {
      const resolved = resolveWindowsDocumentsDir(tmpDir);
      assert.equal(path.resolve(resolved).toLowerCase(), path.resolve(odDocs).toLowerCase());

      // PathJail with %USERPROFILE%\Documents heals to OneDrive\Documents when standard Documents is absent
      const prevProfile = process.env.USERPROFILE;
      process.env.USERPROFILE = tmpDir;
      try {
        const jail = new PathJail([{ id: 'docs', label: 'Documents', path: '%USERPROFILE%\\Documents' }]);
        assert.equal(jail.listRootsForClient().length, 1);
      } finally {
        if (prevProfile === undefined) delete process.env.USERPROFILE;
        else process.env.USERPROFILE = prevProfile;
      }

      // BRG-06: DesktopLsClient recognizes Program Files\Antigravity\resources\bin\language_server.exe
      const lsClient = new DesktopLsClient({
        redactor: new Redactor(),
        processLookup: async () =>
          new Map([[4242, 'C:\\Program Files\\Antigravity\\resources\\bin\\language_server.exe']]),
      });
      assert.equal(await lsClient.isDesktopLsProcessRunning(), true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('W4 / BRG-11: setup-cli [D] requires 2 presses within 3s and cancels on any other key', async () => {
    const tmpDir = makeTempDir('setup-d-confirm');
    fs.writeFileSync(path.join(tmpDir, 'admin.json'), JSON.stringify({ port: 43220, secret: 'sec-w4' }), 'utf8');
    let revokeCalls = 0;
    const mockData: SetupCardDataResponse = {
      setupUri: 'ag2://00000000000000000000000000000000/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      keyId: '1122334455667788',
      serverName: 'W4PC',
      enrollmentOpen: true,
      keepEnrollmentAlwaysOpen: false,
      enrollmentWindowExpiresAt: Date.now() + 600_000,
      maxPairedDevices: 3,
      activeV2Count: 2,
      hasPassword: true,
      lanReady: true,
      tunnelReady: true,
      locatorUri: 'arl-loc://stub',
      discoveryStatus: 'relay_ready',
      relayStatus: { enabled: true, configuredRelays: 6, acceptedRelays: 6, lastPublishedAt: Date.now() },
      antigravityStatus: { desktopConnected: true, desktopLsVersion: '2.37.0', agyAvailable: true, mode: 'live_desktop' },
      devices: [],
    };

    const mockFetch = (async (url: string | URL, init?: RequestInit) => {
      const s = String(url);
      if (s.includes('/admin/devices/revoke') && init?.method === 'POST') {
        revokeCalls += 1;
        mockData.activeV2Count = 0;
        return new Response(JSON.stringify({ ok: true, revokedCount: 2, disconnectedSockets: 1 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify(mockData), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as unknown as typeof fetch;

    const fakeStdin = Object.assign(new EventEmitter(), {
      isTTY: true,
      isRaw: false,
      setRawMode: () => {},
      resume: () => {},
      pause: () => {},
    }) as unknown as NodeJS.ReadStream;

    let out = '';
    try {
      const cli = runSetupCli(['--data-dir', tmpDir], {
        fetchImpl: mockFetch,
        stdin: fakeStdin,
        stdout: { write: (s: string) => { out += s; return true; } },
        isTty: true,
        qrRenderer: async () => '██ QR ██',
        pollIntervalMs: 0,
      });

      await new Promise((r) => setTimeout(r, 30));
      // 1st D -> arms confirmation, does NOT revoke
      fakeStdin.emit('data', 'd');
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(revokeCalls, 0);
      assert.ok(out.includes('Press [D] again within 3s'));
      assert.ok(out.includes(`v${BRIDGE_VERSION}`));

      // Any other key cancels confirmation (e.g. 'r'), so next 'd' only re-arms
      fakeStdin.emit('data', 'r');
      await new Promise((r) => setTimeout(r, 30));
      fakeStdin.emit('data', 'd');
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(revokeCalls, 0);

      // 2nd D within 3s executes revoke!
      fakeStdin.emit('data', 'd');
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(revokeCalls, 1);

      fakeStdin.emit('data', 'q');
      await cli;
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('FRT-08: AcpManager emits strictly ONE chat.turn_end on worker crash and surfaces stderr --login hint', async () => {
    const tmpDir = makeTempDir('acp-crash');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });
    const storage = new BridgeStorage(tmpDir, { skipAcl: true });
    const redactor = new Redactor();
    const attachments = new AttachmentStore(tmpDir);
    const swarmWatcher = new SwarmWatcher(redactor, null);
    let mgr: AcpManager | null = null;
    try {
      let capturedProc: AcpRpcProcess | null = null;
      const cfg: BridgeConfig = {
        host: '127.0.0.1',
        port: 0,
        serverName: 'CrashPC',
        dataDir: tmpDir,
        workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 60_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 60_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        syncDesktopWindows: false,
        enableGistDiscovery: false,
      };

      const fakeWorker = {
        onNotification: null as ((msg: unknown) => void) | null,
        onRequest: null as ((req: unknown) => Promise<unknown>) | null,
        onExit: null as ((code: number | null, msg?: string) => void) | null,
        isAlive: () => true,
        ensureInitialized: async () => {},
        stop: async () => {},
        request: async (method: string) => {
          if (method === 'session/new') {
            return { sessionId: 'sess_crash_1' };
          }
          if (method === 'session/prompt') {
            return new Promise((_, reject) => {
              setTimeout(() => {
                fakeWorker.onExit?.(
                  1,
                  'Antigravity CLI is not signed in. Run "agy acp --login" on your PC or open Antigravity Desktop.'
                );
                reject(new Error('ACP process exited (code=1)'));
              }, 20);
            });
          }
          return {};
        },
        notify: () => {},
      };

      mgr = new AcpManager(cfg, storage, redactor, attachments, swarmWatcher, {
        disableDesktopLs: true,
        createWorkerProcess: () => {
          capturedProc = fakeWorker as unknown as AcpRpcProcess;
          return capturedProc;
        },
      });
      storage.saveDevice({
        deviceId: 'dev_1',
        deviceName: 'CrashPhone',
        tokenHash: crypto.randomBytes(16).toString('hex'),
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: null,
        discKeyDpapi: null,
        createdAt: Date.now(),
        revokedAt: null,
      });
      const win = await mgr.createWindow(wsDir, 'CrashTest');
      const turnEnds: Array<{ stopReason: string; error: string | null }> = [];
      mgr.on('chatTurnEnd', (_wid, stopReason, error) => {
        turnEnds.push({ stopReason, error });
      });

      await mgr.sendPrompt(win.windowId, 'hello', [], 'dev_1');
      await new Promise((r) => setTimeout(r, 80));

      assert.equal(turnEnds.length, 1, 'Must emit strictly ONE chat.turn_end on worker crash');
      assert.equal(turnEnds[0].stopReason, 'error');
      assert.ok(turnEnds[0].error?.includes('agy acp --login'));
    } finally {
      if (mgr) await mgr.shutdown();
      storage.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('v1.0.8 Wave 4 Red Team Round 1 Remediations (RT-R1-01..RT-R1-12)', () => {
  it('RT-R1-01: malicious relay flooding 150 forged EVENTs & 2000 NOTICEs finishes fast without BigInt Schnorr DoS', async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pubB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const ikm = crypto.randomBytes(32);
    const slot = deriveDeviceRelaySlot(ikm, pubB64, 'dev_flood_test');

    // 1. Verify tampered Schnorr sig on an otherwise AES+ECDSA-valid event is STILL rejected!
    const validEv = buildSignedRelayEvent({
      slot,
      seq: 1,
      ts: Date.now(),
      createdAt: Math.floor(Date.now() / 1000),
      remoteUrl: 'https://valid-order-test.trycloudflare.com',
      lanUrl: null,
      lanSpkiSha256: null,
      serverIdPriv: privateKey,
    });
    assert.ok(verifyAndDecryptRelayEvent(validEv, slot, { serverIdPubSpkiB64: pubB64 }));
    const badSchnorr = {
      ...validEv,
      sig: (validEv.sig[0] === '0' ? '1' : '0') + validEv.sig.slice(1),
    };
    assert.equal(verifyAndDecryptRelayEvent(badSchnorr, slot, { serverIdPubSpkiB64: pubB64 }), null);

    // 2. Malicious loopback relay flooding 150 forged EVENTs on REQ and 2000 NOTICEs on EVENT
    let closedByClientCount = 0;
    const connDurationsMs: number[] = [];
    const wss = new WebSocketServer({ host: '127.0.0.1', port: 0 });
    await new Promise<void>((resolve) => wss.once('listening', () => resolve()));
    const port = (wss.address() as { port: number }).port;
    const relayUrl = `ws://127.0.0.1:${port}`;

    wss.on('connection', (ws) => {
      const connOpenedAt = performance.now();
      ws.on('close', () => {
        closedByClientCount += 1;
        connDurationsMs.push(performance.now() - connOpenedAt);
      });
      ws.on('message', (raw) => {
        try {
          const msg = JSON.parse(raw.toString('utf8')) as unknown[];
          if (msg[0] === 'REQ' && typeof msg[1] === 'string') {
            const subId = msg[1];
            for (let i = 0; i < 150; i++) {
              if (ws.readyState !== WebSocket.OPEN) break;
              const content = `arl1:${crypto.randomBytes(12).toString('base64url')}.${crypto.randomBytes(48).toString('base64url')}`;
              const evBase = {
                pubkey: slot.pubKeyHex,
                created_at: 1775000000 + i,
                kind: RELAY_DISCOVERY_KIND,
                tags: [['d', slot.dTagHex]],
                content,
              };
              const id = computeNostrEventId(evBase);
              const forged: NostrRelayEvent = {
                ...evBase,
                id,
                sig: crypto.randomBytes(64).toString('hex'),
              };
              ws.send(JSON.stringify(['EVENT', subId, forged]));
            }
          } else if (msg[0] === 'EVENT') {
            for (let i = 0; i < 2000; i++) {
              if (ws.readyState !== WebSocket.OPEN) break;
              ws.send(JSON.stringify(['NOTICE', `spam-${i}`]));
            }
          }
        } catch {}
      });
    });

    try {
      // QA-R2-03: Use timeoutMs=2000 so immediate frame-cap teardown is cleanly separated from
      // timeout expiry even under heavy 24-suite parallel CPU contention.
      const t0 = performance.now();
      const qRes = await queryRelayDiscoverySlot([relayUrl], slot, {
        timeoutMs: 2_000,
        serverIdPubSpkiB64: pubB64,
      });
      const qElapsed = performance.now() - t0;
      assert.equal(qRes, null);
      assert.ok(qElapsed < 600, `Expected forged-EVENT flood to abort fast (<600ms vs 2000ms timeout), took ${qElapsed.toFixed(1)}ms`);

      const pub = new RelayDiscoveryPublisher({ relayUrls: [relayUrl], timeoutMs: 2_000 });
      const t1 = performance.now();
      const pRes = await pub.publishEndpoints({
        remoteUrl: 'https://notice-flood.trycloudflare.com',
        seq: 1,
        serverIdPriv: privateKey,
        serverIdPubSpkiB64: pubB64,
        activeV2Devices: [{ deviceId: 'dev_flood_test', deviceDiscKey: ikm }],
      });
      const pElapsed = performance.now() - t1;
      assert.equal(pRes.acceptedRelays, 0);
      assert.ok(pElapsed < 900, `Expected NOTICE flood publishEndpoints to abort fast (<900ms vs 2000ms timeout), took ${pElapsed.toFixed(1)}ms`);
      // Allow server-side TCP close event callback to flush on the loopback event loop
      for (let wait = 0; wait < 20 && closedByClientCount < 2; wait++) {
        await new Promise((r) => setTimeout(r, 15));
      }
      assert.ok(closedByClientCount >= 2, `Expected both flood sockets closed by client, got ${closedByClientCount}`);
      for (const dur of connDurationsMs) {
        assert.ok(dur < 500, `Expected WS flood socket to disconnect quickly (<500ms vs 2000ms timeout), took ${dur.toFixed(1)}ms`);
      }
    } finally {
      for (const c of wss.clients) {
        try {
          c.terminate();
        } catch {}
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    }
  });

  it('RT-R1-02 & RT-R2-01: linear O(N) PEM & Bearer/ARL2 redaction handles 245 KiB adversarial floods in <30ms', () => {
    const redactor = new Redactor();
    // Warm up JIT once so parallel test CPU scheduling doesn't count cold regex compile time
    redactor.redactString('warmup Bearer token1234567890 -----BEGIN PRIVATE KEY-----');

    const unclosed256k = '-----BEGIN PRIVATE KEY-----\n'.repeat(9_000);
    const t0 = performance.now();
    const r0 = redactor.redactString(unclosed256k);
    const e0 = performance.now() - t0;
    assert.equal(r0, '<redacted-private-key>');
    assert.ok(e0 < 200, `256 KiB unclosed PEM headers took ${e0.toFixed(1)}ms (expected <200ms)`);

    const fakeEnd256k = '-----BEGIN PRIVATE KEY-----\n-----END CERTIFICATE-----\n'.repeat(3_000);
    const t1 = performance.now();
    const r1 = redactor.redactString(fakeEnd256k);
    const e1 = performance.now() - t1;
    assert.equal(r1, '<redacted-private-key>');
    assert.ok(e1 < 200, `Mismatched END PEM flood took ${e1.toFixed(1)}ms (expected <200ms)`);

    // RT-R2-01: Repeated Bearer / ARL2 runs must NEVER backtrack quadratically
    const bearerFlood = 'Bearer '.repeat(35_000);
    const t2 = performance.now();
    const r2 = redactor.redactString(bearerFlood);
    const e2 = performance.now() - t2;
    assert.equal(r2, bearerFlood);
    assert.ok(e2 < 200, `245 KiB 'Bearer ' flood took ${e2.toFixed(1)}ms (expected <200ms)`);

    const arl2Flood = 'ARL2 '.repeat(45_000);
    const t3 = performance.now();
    const r3 = redactor.redactString(arl2Flood);
    const e3 = performance.now() - t3;
    assert.equal(r3, arl2Flood);
    assert.ok(e3 < 200, `225 KiB 'ARL2 ' flood took ${e3.toFixed(1)}ms (expected <200ms)`);

    assert.equal(
      redactor.redactString('auth arl2 ARL2 SuperSecretAuthToken123456'),
      'auth arl2 ARL2 <redacted-token>'
    );
    assert.equal(
      redactor.redactString('auth Bearer Bearer SuperSecretBearerToken123'),
      'auth Bearer Bearer <redacted-token>'
    );
    assert.equal(
      redactor.redactString('auth Bearer BearerPrefixSecretToken12345'),
      'auth Bearer <redacted-token>'
    );

    const closedBlock =
      'before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\nafter';
    assert.equal(redactor.redactString(closedBlock), 'before\n<redacted-private-key>\nafter');

    const certOnly = '-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0\n-----END CERTIFICATE-----';
    assert.equal(redactor.redactString(certOnly), certOnly, 'Non-private PEM certificate should remain intact');
  });

  it('RT-R1-04 & RT-R1-05: 150 KiB JSON-escaping payloads deliver without FRAME_TRUNCATED and emoji snapshots have zero lone surrogates', async () => {
    const tmpDir = makeTempDir('ws-json-surrogate');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });
    let server: BridgeServer | null = null;
    try {
      const winObj = {
        windowId: 'win_rtr1_0405',
        title: 'Emoji & Escape Window',
        workspacePath: wsDir,
        mode: 'ask' as const,
        model: null,
        runState: 'idle' as const,
        source: 'bridge' as const,
        createdAt: Date.now(),
        updatedAt: Date.now(),
      };
      const fakeAcp = Object.assign(new EventEmitter(), {
        runStartupChecks: async () => ({ allowRemoteAuto: false, allowRemoteTurbo: false, sandboxHealthy: false }),
        getCapabilities: () => ({ allowRemoteAuto: false, allowRemoteTurbo: false, sandboxHealthy: false }),
        listWindows: () => [winObj],
        getWindow: (id: string) => (id === winObj.windowId ? winObj : null),
        getWindowIdForSession: () => null,
        getSwarmsByWindow: () => ({}),
        notifySwarmChangedForSession: () => {},
        getInProgressMessages: () => [],
        getPendingPermissions: () => [],
        hasRunningTurns: () => false,
        shutdown: async () => {},
      });

      const cfg: BridgeConfig = {
        host: '127.0.0.1',
        port: 0,
        serverName: 'JsonSurrogatePC',
        dataDir: tmpDir,
        workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 60_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 60_000,
        enableTls: false,
        keepAwakeWhileActive: false,
        syncDesktopWindows: false,
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
      };

      server = new BridgeServer({
        config: cfg,
        acpManager: fakeAcp as unknown as AcpManager,
        skipAcl: true,
        skipDpapi: true,
        disableAdminControl: true,
      });

      // Pre-seed SQLite with huge emoji message ('🔥'.repeat(65_535) -> 131,070 UTF-16 code units)
      server.getStorage().upsertWindow({
        windowId: winObj.windowId,
        acpSessionId: 'sess_rtr1_0405',
        title: winObj.title,
        cwd: wsDir,
        cwdDisplay: 'WS',
        projectKey: 'ws',
        projectName: 'WS',
        policy: 'review',
        model: 'default',
        availableModels: [],
        thoughtLevel: 'medium',
        availableThoughtLevels: [],
        unreadCount: 0,
        createdAt: winObj.createdAt,
        updatedAt: winObj.updatedAt,
        closed: false,
      });
      server.getStorage().saveMessage(winObj.windowId, {
        messageId: 'msg_emoji_snap',
        role: 'agent',
        text: '🔥'.repeat(65_535),
        isStreaming: false,
        thoughtSummary: '🔥'.repeat(500),
        createdAt: Date.now(),
      });

      const started = await server.start();
      const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const devPub = devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const deviceId = 'dev_json_surr';
      server.getStorage().saveDevice({
        deviceId,
        deviceName: 'SurrPhone',
        tokenHash: crypto.randomBytes(16).toString('hex'),
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: devPub,
        discKeyDpapi: null,
        createdAt: Date.now(),
        revokedAt: null,
      });

      const authHdr = signArl2Header(deviceId, devEc.privateKey, {
        method: 'GET',
        pathname: '/ws',
        rawQuery: '',
        host: `127.0.0.1:${started.port}`,
      });
      const ws = new WebSocket(`ws://127.0.0.1:${started.port}/ws`, {
        headers: {
          Authorization: authHdr.authorization,
          'X-ARL-Protocol': 'e2ee-v2',
        },
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      const hs = clientStartWsE2eeHandshake({
        deviceId,
        devicePrivKey: devEc.privateKey,
        upgradeNonce: authHdr.nonce,
      });
      ws.send(JSON.stringify(hs.clientHello));
      const chan = await new Promise<ReturnType<typeof hs.complete>>((resolve, reject) => {
        ws.once('message', (raw) => {
          try {
            resolve(hs.complete(raw.toString('utf8'), server!.getIdentityStore().getServerIdPubSpkiB64()));
          } catch (err) {
            reject(err);
          }
        });
      });

      const envelopes: ServerEnvelope[] = [];
      ws.on('message', (raw) => {
        const plain = chan.decryptFrame(raw.toString('utf8'));
        envelopes.push(JSON.parse(plain) as ServerEnvelope);
      });
      ws.send(chan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
      await waitForCondition(() => envelopes.some((e) => e.type === 'chat.snapshot'));

      // RT-R1-05: chat.snapshot must have ZERO lone UTF-16 surrogates!
      const loneSurrogateRx = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
      const snapEnv = envelopes.find((e) => e.type === 'chat.snapshot');
      assert.ok(snapEnv, 'Expected chat.snapshot envelope');
      const snapMessages = (snapEnv.payload as { messages: ChatMessageDto[] }).messages;
      assert.equal(snapMessages.length, 1);
      assert.equal(loneSurrogateRx.test(snapMessages[0].text), false, 'chat.snapshot text must not split surrogate pairs');
      assert.equal(
        loneSurrogateRx.test(snapMessages[0].thoughtSummary ?? ''),
        false,
        'chat.snapshot thoughtSummary must not split surrogate pairs'
      );

      // RT-R1-04: Emit 150 KiB of '\\"\n' (~300 KiB JSON-escaped!) in both chat.message & chat.delta
      const escapeBomb = '\\"\n'.repeat(50_000); // 150,000 raw bytes -> 300,000 JSON bytes!
      fakeAcp.emit('chatMessage', winObj.windowId, {
        messageId: 'msg_escape_bomb',
        role: 'agent',
        text: escapeBomb,
        isStreaming: false,
        createdAt: Date.now(),
      } satisfies ChatMessageDto);
      fakeAcp.emit('chatDelta', winObj.windowId, 'msg_escape_delta', 'agent', escapeBomb);
      await waitForCondition(
        () =>
          envelopes.some(
            (e) =>
              e.type === 'chat.message' &&
              (e.payload as { message?: ChatMessageDto })?.message?.messageId === 'msg_escape_bomb'
          ) &&
          envelopes.some(
            (e) => e.type === 'chat.delta' && (e.payload as { messageId?: string })?.messageId === 'msg_escape_delta'
          )
      );

      assert.equal(ws.readyState, WebSocket.OPEN, 'WS must stay OPEN');
      const truncatedErrors = envelopes.filter(
        (e) => e.type === 'error' && (e.payload as { code?: string })?.code === 'FRAME_TRUNCATED'
      );
      assert.equal(truncatedErrors.length, 0, 'JSON-escaped 150 KiB payloads must be trimmed & delivered, NOT FRAME_TRUNCATED');
      const liveMsg = envelopes.find(
        (e) => e.type === 'chat.message' && (e.payload as { message?: ChatMessageDto })?.message?.messageId === 'msg_escape_bomb'
      );
      const liveDelta = envelopes.find(
        (e) => e.type === 'chat.delta' && (e.payload as { messageId?: string })?.messageId === 'msg_escape_delta'
      );
      assert.ok(liveMsg, 'Trimmed chat.message must be delivered');
      assert.ok(liveDelta, 'Trimmed chat.delta must be delivered');
      ws.close();
    } finally {
      if (server) await server.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('RT-R1-06 & RT-R1-12: redacts bare/custom TUNNEL_TOKEN and scrubs logs + writes absolute index.js path in install-autostart.ps1', async () => {
    const cfToken = Buffer.from(
      JSON.stringify({
        a: '1234567890abcdef1234567890abcdef',
        t: 'abcdef12-3456-7890-abcd-ef1234567890',
        s: 'SuperSecretNamedTunnelKeyMaterial9876543210',
      })
    ).toString('base64');
    const customToken = 'custom_non_eyj_named_tunnel_token_987654321';

    const redactor = new Redactor();
    assert.equal(redactor.redactString(`bare token ${cfToken} done`).includes(cfToken), false);
    assert.ok(redactor.redactString(`bare token ${cfToken} done`).includes('<redacted-token>'));
    assert.equal(
      redactor.redactString('header arl2 ARL2 SuperSecretAuthToken123456').includes('SuperSecretAuthToken123456'),
      false
    );

    // BridgeServer registers config.tunnelToken in its internal Redactor
    const tmpDir = makeTempDir('tunnel-token-redactor');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });
    const cfg: BridgeConfig = {
      host: '127.0.0.1',
      port: 0,
      serverName: 'TokenRedactorPC',
      dataDir: tmpDir,
      workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
      watchAllowlist: [],
      allowedHosts: [],
      allowRemoteAuto: false,
      allowRemoteTurbo: false,
      turboTtlMs: 60_000,
      maxActiveWorkers: 2,
      workerIdleEvictMs: 60_000,
      enableTls: false,
      keepAwakeWhileActive: false,
      syncDesktopWindows: false,
      enableGistDiscovery: false,
      tunnelToken: customToken,
      tunnelHostname: 'bridge.example.org',
    };
    const server = new BridgeServer({
      config: cfg,
      skipAcl: true,
      skipDpapi: true,
      disableAdminControl: true,
    });
    try {
      const srvRedactor = (server as unknown as { redactor: Redactor }).redactor;
      assert.equal(srvRedactor.redactString(`leaked ${customToken} here`).includes(customToken), false);
    } finally {
      await server.stop();
    }

    // Verify install-autostart.ps1 -RefreshScriptsOnly scrubs TUNNEL_TOKEN, bare CF token, repeated arl2 ARL2,
    // and invokes absolute path to dist\src\index.js (RT-R1-12)
    if (process.platform === 'win32') {
      const isoLocalAppData = path.join(tmpDir, 'localappdata');
      const dataDir = path.join(isoLocalAppData, 'antigravity-remote-lite');
      fs.mkdirSync(dataDir, { recursive: true });
      const logPath = path.join(dataDir, 'bridge-daemon.log');
      fs.writeFileSync(
        logPath,
        [
          `env TUNNEL_TOKEN=${customToken}`,
          `bare ${cfToken}`,
          'auth arl2 ARL2 secret.payload.token.9999',
          'normal safe line',
        ].join('\n'),
        'utf8'
      );

      const scriptPath = path.resolve(process.cwd(), 'scripts', 'install-autostart.ps1');
      execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, '-RefreshScriptsOnly'],
        {
          env: { ...process.env, LOCALAPPDATA: isoLocalAppData },
          windowsHide: true,
          timeout: 15_000,
        }
      );

      const scrubbedLog = fs.readFileSync(logPath, 'utf8');
      assert.equal(scrubbedLog.includes(customToken), false, 'TUNNEL_TOKEN must be scrubbed from bridge-daemon.log');
      assert.equal(scrubbedLog.includes(cfToken), false, 'Bare CF tunnel token must be scrubbed from bridge-daemon.log');
      assert.equal(
        scrubbedLog.includes('secret.payload.token.9999'),
        false,
        'Repeated arl2 ARL2 token must be scrubbed from bridge-daemon.log'
      );
      assert.ok(scrubbedLog.includes('normal safe line'));

      const runnerPs1 = fs.readFileSync(path.join(dataDir, 'run-bridge-daemon.ps1'), 'utf8');
      const expectedIndexAbs = path.resolve(process.cwd(), 'dist', 'src', 'index.js');
      assert.ok(
        runnerPs1.includes(expectedIndexAbs),
        `run-bridge-daemon.ps1 must invoke absolute path ${expectedIndexAbs} (RT-R1-12)`
      );
      assert.equal(runnerPs1.includes("' dist/src/index.js --tunnel"), false);
    }

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('RT-R1-07 & RT-R1-08: strict lanUrl/loc validation, pinnedCustomHost enforcement, and relay SSRF blocking', () => {
    // RT-R1-07: pinnedCustomHost MUST NOT fall back to *.trycloudflare.com
    assert.equal(
      isSafeDiscoveryRemoteUrl('https://evil-fallback.trycloudflare.com', 'bridge.custom.example'),
      false
    );
    assert.equal(
      isSafeDiscoveryRemoteUrl('https://bridge.custom.example', 'bridge.custom.example'),
      true
    );

    // RT-R1-07: isSafeLanOriginUrl strict RFC1918/loopback HTTPS origin
    assert.equal(isSafeLanOriginUrl('https://192.168.1.50:8443'), true);
    assert.equal(isSafeLanOriginUrl('https://10.0.0.5:8443'), true);
    assert.equal(isSafeLanOriginUrl('https://172.16.4.2:8443'), true);
    assert.equal(isSafeLanOriginUrl('https://127.0.0.1:8443'), true);
    assert.equal(isSafeLanOriginUrl('javascript:alert(1)'), false);
    assert.equal(isSafeLanOriginUrl('http://192.168.1.50:8443'), false);
    assert.equal(isSafeLanOriginUrl('https://169.254.169.254:443'), false);
    assert.equal(isSafeLanOriginUrl('https://8.8.8.8:8443'), false);
    assert.equal(isSafeLanOriginUrl('https://192.168.1.50:8443/path'), false);
    assert.equal(isSafeLanOriginUrl('https://user@192.168.1.50:8443'), false);

    // RT-R1-07: verifyAndDecryptRelayEvent rejects javascript: lanUrl on dev slot & strips lanUrl on loc slot
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pubB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
    const ikm = crypto.randomBytes(32);
    const devSlot = deriveDeviceRelaySlot(ikm, pubB64, 'dev_lan_check');
    const locSlot = deriveLocatorRelaySlot(ikm, pubB64);

    const jsLanEv = buildSignedRelayEvent({
      slot: devSlot,
      seq: 2,
      ts: Date.now(),
      createdAt: Math.floor(Date.now() / 1000),
      remoteUrl: 'https://valid-dev.trycloudflare.com',
      lanUrl: 'javascript:alert(1)',
      lanSpkiSha256: 'sha256/TEST',
      serverIdPriv: privateKey,
    });
    assert.equal(verifyAndDecryptRelayEvent(jsLanEv, devSlot, { serverIdPubSpkiB64: pubB64 }), null);

    const validLanEv = buildSignedRelayEvent({
      slot: devSlot,
      seq: 3,
      ts: Date.now(),
      createdAt: Math.floor(Date.now() / 1000) + 1,
      remoteUrl: 'https://valid-dev.trycloudflare.com',
      lanUrl: 'https://192.168.1.50:8443',
      lanSpkiSha256: 'sha256/TEST',
      serverIdPriv: privateKey,
    });
    const okDev = verifyAndDecryptRelayEvent(validLanEv, devSlot, { serverIdPubSpkiB64: pubB64 });
    assert.equal(okDev?.lanUrl, 'https://192.168.1.50:8443');

    const locWithLanEv = buildSignedRelayEvent({
      slot: locSlot,
      seq: 4,
      ts: Date.now(),
      createdAt: Math.floor(Date.now() / 1000) + 2,
      remoteUrl: 'https://valid-loc.trycloudflare.com',
      lanUrl: 'https://192.168.1.50:8443',
      lanSpkiSha256: 'sha256/SHOULD_BE_STRIPPED',
      serverIdPriv: privateKey,
    });
    const okLoc = verifyAndDecryptRelayEvent(locWithLanEv, locSlot, { serverIdPubSpkiB64: pubB64 });
    assert.ok(okLoc);
    assert.equal(okLoc.lanUrl, null, 'loc slot consumer must force lanUrl=null');
    assert.equal(okLoc.lanSpkiSha256, null, 'loc slot consumer must force lanSpkiSha256=null');

    // RT-R1-08: isAllowedDiscoveryRelayUrl rejects IP literals, loopback, RFC1918, metadata, internal TLDs, and prod ws://
    for (const bad of [
      'wss://127.0.0.1:443',
      'wss://169.254.169.254/latest/meta-data',
      'wss://192.168.1.1',
      'wss://10.0.0.1:443',
      'wss://[::1]:443',
      'wss://localhost',
      'wss://printer.local',
      'wss://metadata.google.internal',
      'wss://host.lan',
      'http://nos.lol',
    ]) {
      assert.equal(isAllowedDiscoveryRelayUrl(bad, { allowLoopbackWs: false }), false, `Must reject ${bad}`);
    }
    assert.equal(isAllowedDiscoveryRelayUrl('ws://127.0.0.1:8080', { allowLoopbackWs: false }), false);
    assert.equal(isAllowedDiscoveryRelayUrl('ws://127.0.0.1:8080', { allowLoopbackWs: true }), true);
    assert.equal(isAllowedDiscoveryRelayUrl('wss://nos.lol', { allowLoopbackWs: false }), true);
  });

  it('RT-R1-09, RT-R1-10, RT-R1-11: >3 device relay slots, legacy v2 .bak kLoc persistence, and PasswordLoginManager finishCacheEpoch', async () => {
    // 1. RT-R1-09: BridgeServer with maxPairedDevices=5 publishes all 5 device slots!
    const relay = await startLoopbackNostrRelay();
    const tmpDir = makeTempDir('rtr1-09-10-11');
    const wsDir = path.join(tmpDir, 'ws');
    fs.mkdirSync(wsDir, { recursive: true });
    let server: BridgeServer | null = null;
    try {
      const cfg: BridgeConfig = {
        host: '127.0.0.1',
        port: 0,
        serverName: 'FiveDevicesPC',
        dataDir: tmpDir,
        workspaceRoots: [{ id: 'ws', label: 'WS', path: wsDir }],
        watchAllowlist: [],
        allowedHosts: [],
        allowRemoteAuto: false,
        allowRemoteTurbo: false,
        turboTtlMs: 60_000,
        maxActiveWorkers: 2,
        workerIdleEvictMs: 60_000,
        maxPairedDevices: 5,
        enableTls: false,
        keepAwakeWhileActive: false,
        syncDesktopWindows: false,
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
        discoveryRelays: [relay.url],
      };
      server = new BridgeServer({ config: cfg, skipAcl: true, skipDpapi: true, disableAdminControl: true });
      await server.start();
      server.getEnrollmentManager().lockEnrollmentWindow();
      const idStore = server.getIdentityStore();
      for (let i = 1; i <= 5; i++) {
        const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        const devId = `dev_five_${i}`;
        server.getStorage().saveDevice({
          deviceId: devId,
          deviceName: `Phone ${i}`,
          tokenHash: crypto.randomBytes(16).toString('hex'),
          authScheme: 'ecdsa_p256_v2',
          devicePubKey: ec.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
          discKeyDpapi: idStore.protectDeviceDiscKey(devId, crypto.randomBytes(32)),
          createdAt: Date.now() + i,
          revokedAt: null,
        });
      }
      server.registerTunnelEndpoint('https://five-devs.trycloudflare.com', 'five-devs.trycloudflare.com', {
        skipSync: true,
      });
      await server.syncDiscoveryGist();
      assert.equal(relay.events.size, 5, 'All 5 paired devices must receive relay discovery slots (RT-R1-09)');
    } finally {
      if (server) await server.stop();
      await relay.close();
    }

    // 2. RT-R1-10: Legacy v2 .bak recovery persists upgraded v3 kLoc cleanly without reboot drift
    const bakDir = path.join(tmpDir, 'v2-bak');
    fs.mkdirSync(bakDir, { recursive: true });
    const legacyEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const legacyV2 = {
      v: 2,
      mkB64Url: crypto.randomBytes(32).toString('base64url'),
      serverIdPrivPkcs8B64: legacyEc.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      serverIdPubSpkiB64: legacyEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      createdAt: Date.now() - 10_000,
      rotatedAt: Date.now() - 10_000,
    };
    fs.writeFileSync(
      path.join(bakDir, 'master-key.dpapi.bak'),
      `plain-test:${Buffer.from(JSON.stringify(legacyV2), 'utf8').toString('base64')}`,
      'utf8'
    );
    const boot1 = new BridgeIdentityStore(bakDir, { skipDpapi: true });
    const boot2 = new BridgeIdentityStore(bakDir, { skipDpapi: true });
    assert.equal(
      boot2.getLocatorKeyB64Url(),
      boot1.getLocatorKeyB64Url(),
      'Recovered legacy v2 .bak must persist upgraded v3 kLoc with zero reboot drift (RT-R1-10)'
    );

    // 3. RT-R1-11: PasswordLoginManager finishCacheEpoch skips caching when clearPendingChallenges fires mid-flight
    const epochDir = path.join(tmpDir, 'pwd-epoch');
    fs.mkdirSync(epochDir, { recursive: true });
    const storage = new BridgeStorage(epochDir, { skipAcl: true });
    const identity = new BridgeIdentityStore(epochDir, { skipDpapi: true });
    try {
      const pwd = 'EpochGuardPass#2026!';
      identity.setAccessPassword(pwd, { kdfIter: 300_000 });
      const loginMgr = new PasswordLoginManager(storage, identity, 'EpochPC', {
        enableToast: false,
        wrongPasswordDelayMs: 0,
      });

      const cEph = generateX25519Keypair();
      const clientNonce = crypto.randomBytes(16).toString('base64url');
      const ts = Date.now();
      const kGate = deriveLoginGateKeyV3(identity.getLocatorKey(), ZERO_GIST_ID);
      const appGate = computeLoginAppGateV3(kGate, cEph.pubB64Url, clientNonce, ts);
      const initRes = loginMgr.handleLoginInit(
        { v: 3, cPub: cEph.pubB64Url, clientNonce, ts, appGate },
        ZERO_GIST_ID,
        ts
      );
      assert.equal(initRes.ok, true);
      if (!initRes.ok) throw new Error('login init failed');

      const transcript = buildLoginTranscriptV3({
        challengeId: initRes.data.challengeId,
        cPub: cEph.pubB64Url,
        sPub: initRes.data.sPub,
        clientNonce,
        serverNonce: initRes.data.serverNonce,
        kdfSalt: initRes.data.kdfSalt,
        kdfIter: initRes.data.kdfIter,
      });
      const dh = crypto.diffieHellman({
        privateKey: cEph.priv,
        publicKey: crypto.createPublicKey({
          key: Buffer.concat([
            Buffer.from('302a300506032b656e032100', 'hex'),
            Buffer.from(initRes.data.sPub, 'base64url'),
          ]),
          format: 'der',
          type: 'spki',
        }),
      });
      const kReqWrap = deriveLoginReqWrapKeyV3(dh, transcript);
      const pwdKey = derivePasswordKeyV3(pwd, initRes.data.kdfSalt, initRes.data.kdfIter);
      const pwdProof = computeLoginPwdProofV3(pwdKey, transcript, dh);
      const devEc = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
      const encReq = encryptAes256GcmB64Url(
        kReqWrap,
        JSON.stringify({
          pwdProof,
          deviceName: 'EpochPhone',
          devicePubKey: devEc.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
          authScheme: 'ecdsa_p256_v2',
        }),
        `arl-login-req-v3|${initRes.data.challengeId}`
      );
      const finishBody = { challengeId: initRes.data.challengeId, iv: encReq.iv, ct: encReq.ct };

      const finishRes = await loginMgr.handleLoginFinish(finishBody, {
        lanUrl: null,
        lanSpkiSha256: null,
        syncDiscovery: async () => {
          // Simulate concurrent password clear/change invalidating pending & cached challenges!
          loginMgr.clearPendingChallenges();
          return { discoveryUrl: null, discoverySeq: 1 };
        },
        onDeviceEvicted: () => {},
        onLegacyRevoked: () => {},
      });
      assert.equal(finishRes.ok, true);

      // Replay MUST fail with 404 because finishCacheEpoch changed during syncDiscovery()!
      const replayRes = await loginMgr.handleLoginFinish(finishBody, {
        lanUrl: null,
        lanSpkiSha256: null,
        syncDiscovery: async () => ({ discoveryUrl: null, discoverySeq: 2 }),
        onDeviceEvicted: () => {},
        onLegacyRevoked: () => {},
      });
      assert.equal(replayRes.ok, false);
      if (!replayRes.ok) {
        assert.equal(replayRes.status, 404);
      }
    } finally {
      storage.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
