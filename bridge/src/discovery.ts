import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  computeBootstrapSlotId,
  computeDeviceSlotIdV2,
  computeLocatorSlotIdV3,
  deriveBootstrapDiscoveryKey,
  deriveDeviceDiscoveryKeyV2,
  deriveLocatorDiscoveryKeyV3,
  deriveMasterKeyId,
  writeFileAtomicWithRetrySync,
} from './e2ee.js';
import type { PairedDeviceRecord } from './types.js';

export const DEFAULT_DISCOVERY_RELAYS: readonly string[] = [
  'wss://nos.lol',
  'wss://relay.primal.net',
  'wss://nostr.mom',
  'wss://nostr.oxtr.dev',
  'wss://relay.snort.social',
  'wss://offchain.pub',
];

export type DiscoveryHealthState =
  | 'ready'
  | 'idle'
  | 'gh_missing'
  | 'gh_unauthenticated'
  | 'api_error';

const GH_UNAVAILABLE_COOLDOWN_MS = 5 * 60_000;

export interface EncryptedDiscoverySlot {
  s: string; // 16-hex anonymized slot ID
  iv: string; // base64 12-byte GCM IV
  ct: string; // base64(ciphertext || 16-byte GCM authTag)
}

export interface EncryptedDiscoveryDocument {
  v: 1;
  updatedAt: number;
  slots: EncryptedDiscoverySlot[];
}

export interface EncryptedDiscoveryDocumentV2 {
  v: 2;
  updatedAt: number;
  slots: EncryptedDiscoverySlot[];
}

export interface DecryptedTunnelPointer {
  remoteUrl: string;
  serverName: string;
  ts: number;
}

export interface DecryptedTunnelPointerV2 {
  remoteUrl: string;
  lanUrl: string | null;
  lanSpkiSha256: string | null;
  serverName: string;
  seq: number;
  ts: number;
}

/**
 * RT-V3-01: Locator slot (`locSlotId`) contains ONLY remoteUrl, seq, and ts.
 * Never expose RFC1918 lanUrl, lanSpkiSha256, or serverName inside APK-decryptable slots.
 */
export interface DecryptedLocatorPointerV3 {
  remoteUrl: string;
  seq: number;
  ts: number;
}

interface StoredDiscoveryMeta {
  gistId: string;
  gistOwner?: string;
}

const TRYCLOUDFLARE_HOST_REGEX = /^[a-z0-9][a-z0-9-]{1,62}\.trycloudflare\.com$/;

export function isSafeDiscoveryRemoteUrl(rawUrl: string, pinnedCustomHost?: string | null): boolean {
  try {
    const u = new URL(rawUrl.trim());
    if (u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    if (u.port && u.port !== '443') return false;
    if ((u.pathname && u.pathname !== '/') || u.search || u.hash) return false;
    const host = u.hostname.toLowerCase();
    // RT-R1-07: When pinnedCustomHost is configured, strictly enforce ONLY that exact host (no *.trycloudflare.com fallback!)
    const pinned = pinnedCustomHost
      ? pinnedCustomHost
          .trim()
          .toLowerCase()
          .replace(/^https?:\/\//, '')
          .replace(/\/.*$/, '')
      : '';
    if (pinned) {
      return host === pinned;
    }
    return TRYCLOUDFLARE_HOST_REGEX.test(host);
  } catch {
    return false;
  }
}

// =========================================================================
// Legacy v1 Discovery Helpers (preserved for unit-test compatibility)
// =========================================================================

export function computeDiscoverySlotId(deviceId: string): string {
  return crypto
    .createHash('sha256')
    .update(`arl-slot-v1|${deviceId.trim()}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
}

export function deriveDiscoveryAesKeyFromTokenHash(tokenHashHex: string): Buffer {
  return crypto
    .createHash('sha256')
    .update(`arl-disc-key-v1|${tokenHashHex.trim().toLowerCase()}`, 'utf8')
    .digest();
}

export function encryptSlotForDevice(
  deviceId: string,
  tokenHashHex: string,
  pointer: DecryptedTunnelPointer
): EncryptedDiscoverySlot {
  const key = deriveDiscoveryAesKeyFromTokenHash(tokenHashHex);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const plaintext = Buffer.from(JSON.stringify(pointer), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([encrypted, tag]);

  return {
    s: computeDiscoverySlotId(deviceId),
    iv: iv.toString('base64'),
    ct: combined.toString('base64'),
  };
}

export function decryptSlotWithBearerToken(
  doc: EncryptedDiscoveryDocument,
  deviceId: string,
  bearerToken: string
): DecryptedTunnelPointer | null {
  if (!doc || doc.v !== 1 || !Array.isArray(doc.slots)) return null;
  const expectedSlot = computeDiscoverySlotId(deviceId);
  const hit = doc.slots.find((x) => x && x.s === expectedSlot);
  if (!hit || !hit.iv || !hit.ct) return null;

  const tokenHashHex = crypto
    .createHash('sha256')
    .update(bearerToken.trim(), 'utf8')
    .digest('hex');
  const key = deriveDiscoveryAesKeyFromTokenHash(tokenHashHex);

  try {
    const iv = Buffer.from(hit.iv, 'base64');
    const combined = Buffer.from(hit.ct, 'base64');
    if (iv.length !== 12 || combined.length <= 16) return null;

    const ciphertext = combined.subarray(0, combined.length - 16);
    const tag = combined.subarray(combined.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plainBuf.toString('utf8')) as Partial<DecryptedTunnelPointer>;
    if (typeof parsed.remoteUrl !== 'string' || !parsed.remoteUrl.startsWith('https://')) {
      return null;
    }
    return {
      remoteUrl: parsed.remoteUrl,
      serverName: typeof parsed.serverName === 'string' ? parsed.serverName : 'Antigravity-Laptop',
      ts: typeof parsed.ts === 'number' ? parsed.ts : 0,
    };
  } catch {
    return null;
  }
}

export function buildDiscoveryDocument(
  remoteUrl: string,
  serverName: string,
  activeDevices: PairedDeviceRecord[],
  now = Date.now()
): EncryptedDiscoveryDocument {
  const cleanUrl = remoteUrl.trim().replace(/\/+$/, '');
  const slots = activeDevices
    .filter((d) => d.revokedAt === null && d.tokenHash && d.deviceId)
    .map((d) =>
      encryptSlotForDevice(d.deviceId, d.tokenHash, {
        remoteUrl: cleanUrl,
        serverName,
        ts: now,
      })
    );
  return {
    v: 1,
    updatedAt: now,
    slots,
  };
}

// =========================================================================
// Hardened v2 Discovery (AAD-Bound AES-256-GCM, Bootstrap + Per-Device Slots, Monotonic Seq)
// =========================================================================

export function buildDiscoverySlotAadV2(gistId: string, slotId: string): Buffer {
  return Buffer.from(
    `arl-disc-v2|${gistId.trim().toLowerCase()}|${slotId.trim().toLowerCase()}|2`,
    'utf8'
  );
}

export function encryptDiscoverySlotV2(
  key32: Buffer,
  gistId: string,
  slotId: string,
  pointer: DecryptedTunnelPointerV2,
  explicitIv?: Buffer
): EncryptedDiscoverySlot {
  const iv = explicitIv ?? crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv);
  cipher.setAAD(buildDiscoverySlotAadV2(gistId, slotId));
  const plaintext = Buffer.from(JSON.stringify(pointer), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    s: slotId.trim().toLowerCase(),
    iv: iv.toString('base64'),
    ct: Buffer.concat([encrypted, tag]).toString('base64'),
  };
}

export function decryptDiscoverySlotV2(
  doc: EncryptedDiscoveryDocumentV2,
  gistId: string,
  slotId: string,
  key32: Buffer,
  pinnedCustomHost?: string | null
): DecryptedTunnelPointerV2 | null {
  if (!doc || doc.v !== 2 || !Array.isArray(doc.slots)) return null;
  const targetSlot = slotId.trim().toLowerCase();
  const hit = doc.slots.find((x) => x && x.s === targetSlot);
  if (!hit || !hit.iv || !hit.ct) return null;

  try {
    const iv = Buffer.from(hit.iv, 'base64');
    const combined = Buffer.from(hit.ct, 'base64');
    if (iv.length !== 12 || combined.length <= 16) return null;
    const ciphertext = combined.subarray(0, combined.length - 16);
    const tag = combined.subarray(combined.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key32, iv);
    decipher.setAAD(buildDiscoverySlotAadV2(gistId, targetSlot));
    decipher.setAuthTag(tag);
    const plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plainBuf.toString('utf8')) as Partial<DecryptedTunnelPointerV2>;
    if (typeof parsed.remoteUrl !== 'string') return null;
    const cleanUrl = parsed.remoteUrl.trim().replace(/\/+$/, '');
    if (!isSafeDiscoveryRemoteUrl(cleanUrl, pinnedCustomHost)) return null;
    if (typeof parsed.seq !== 'number' || !Number.isSafeInteger(parsed.seq) || parsed.seq < 0) {
      return null;
    }
    return {
      remoteUrl: cleanUrl,
      lanUrl: typeof parsed.lanUrl === 'string' && parsed.lanUrl.trim() ? parsed.lanUrl.trim() : null,
      lanSpkiSha256:
        typeof parsed.lanSpkiSha256 === 'string' && parsed.lanSpkiSha256.trim()
          ? parsed.lanSpkiSha256.trim()
          : null,
      serverName: typeof parsed.serverName === 'string' ? parsed.serverName : 'Antigravity-Laptop',
      seq: parsed.seq,
      ts: typeof parsed.ts === 'number' ? parsed.ts : 0,
    };
  } catch {
    return null;
  }
}

export function buildDiscoverySlotAadV3(gistId: string, locSlotId: string): Buffer {
  return Buffer.from(
    `arl-disc-v3|${gistId.trim().toLowerCase()}|${locSlotId.trim().toLowerCase()}|3`,
    'utf8'
  );
}

export function encryptLocatorSlotV3(
  kLocDisc32: Buffer,
  gistId: string,
  locSlotId: string,
  pointer: DecryptedLocatorPointerV3,
  explicitIv?: Buffer
): EncryptedDiscoverySlot {
  const iv = explicitIv ?? crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', kLocDisc32, iv);
  cipher.setAAD(buildDiscoverySlotAadV3(gistId, locSlotId));
  // RT-V3-01: Strictly serialize ONLY { remoteUrl, seq, ts }!
  const minimalPointer: DecryptedLocatorPointerV3 = {
    remoteUrl: pointer.remoteUrl.trim().replace(/\/+$/, ''),
    seq: pointer.seq,
    ts: pointer.ts,
  };
  const plaintext = Buffer.from(JSON.stringify(minimalPointer), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    s: locSlotId.trim().toLowerCase(),
    iv: iv.toString('base64'),
    ct: Buffer.concat([encrypted, tag]).toString('base64'),
  };
}

export function decryptLocatorSlotV3(
  doc: EncryptedDiscoveryDocumentV2,
  gistId: string,
  locSlotId: string,
  kLocDisc32: Buffer,
  pinnedCustomHost?: string | null
): DecryptedLocatorPointerV3 | null {
  if (!doc || doc.v !== 2 || !Array.isArray(doc.slots)) return null;
  const targetSlot = locSlotId.trim().toLowerCase();
  const hit = doc.slots.find((x) => x && x.s === targetSlot);
  if (!hit || !hit.iv || !hit.ct) return null;

  try {
    const iv = Buffer.from(hit.iv, 'base64');
    const combined = Buffer.from(hit.ct, 'base64');
    if (iv.length !== 12 || combined.length <= 16) return null;
    const ciphertext = combined.subarray(0, combined.length - 16);
    const tag = combined.subarray(combined.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', kLocDisc32, iv);
    decipher.setAAD(buildDiscoverySlotAadV3(gistId, targetSlot));
    decipher.setAuthTag(tag);
    const plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plainBuf.toString('utf8')) as Partial<DecryptedLocatorPointerV3>;
    if (typeof parsed.remoteUrl !== 'string') return null;
    const cleanUrl = parsed.remoteUrl.trim().replace(/\/+$/, '');
    if (!isSafeDiscoveryRemoteUrl(cleanUrl, pinnedCustomHost)) return null;
    if (typeof parsed.seq !== 'number' || !Number.isSafeInteger(parsed.seq) || parsed.seq < 0) {
      return null;
    }
    return {
      remoteUrl: cleanUrl,
      seq: parsed.seq,
      ts: typeof parsed.ts === 'number' ? parsed.ts : 0,
    };
  } catch {
    return null;
  }
}

export function buildDiscoveryDocumentV2(params: {
  gistId: string;
  remoteUrl: string;
  lanUrl?: string | null;
  lanSpkiSha256?: string | null;
  serverName: string;
  seq: number;
  masterKey: Buffer;
  locatorKey?: Buffer | null;
  activeV2Devices: Array<{ deviceId: string; deviceDiscKey: Buffer }>;
  now?: number;
}): EncryptedDiscoveryDocumentV2 {
  const now = params.now ?? Date.now();
  const cleanGist = params.gistId.trim().toLowerCase();
  const cleanUrl = params.remoteUrl.trim().replace(/\/+$/, '');
  const pointer: DecryptedTunnelPointerV2 = {
    remoteUrl: cleanUrl,
    lanUrl: params.lanUrl ?? null,
    lanSpkiSha256: params.lanSpkiSha256 ?? null,
    serverName: params.serverName,
    seq: params.seq,
    ts: now,
  };

  const slots: EncryptedDiscoverySlot[] = [];

  // 0. v0.3.0 Zero-QR Locator Slot (`locSlotId`) — strictly { remoteUrl, seq, ts } ONLY (RT-V3-01)
  if (params.locatorKey && params.locatorKey.length === 32) {
    const locSlotId = computeLocatorSlotIdV3(cleanGist);
    const kLocDisc = deriveLocatorDiscoveryKeyV3(params.locatorKey, cleanGist);
    try {
      slots.push(
        encryptLocatorSlotV3(kLocDisc, cleanGist, locSlotId, {
          remoteUrl: cleanUrl,
          seq: params.seq,
          ts: now,
        })
      );
    } finally {
      kLocDisc.fill(0);
    }
  }

  // 1. Bootstrap slot (preserved for fallback manual/QR ag2:// recovery when DISCOVERY_BUNDLE is absent)
  const keyId = deriveMasterKeyId(params.masterKey);
  const bootSlotId = computeBootstrapSlotId(cleanGist, keyId);
  const kDisc = deriveBootstrapDiscoveryKey(params.masterKey, cleanGist);
  try {
    slots.push(encryptDiscoverySlotV2(kDisc, cleanGist, bootSlotId, pointer));
  } finally {
    kDisc.fill(0);
  }

  // 2. Per-device slots (separate discovery keys with zero API auth privilege)
  for (const dev of params.activeV2Devices) {
    if (!dev.deviceId || dev.deviceDiscKey.length !== 32) continue;
    const devSlotId = computeDeviceSlotIdV2(cleanGist, dev.deviceId);
    const kDev = deriveDeviceDiscoveryKeyV2(dev.deviceDiscKey, cleanGist, dev.deviceId);
    try {
      slots.push(encryptDiscoverySlotV2(kDev, cleanGist, devSlotId, pointer));
    } finally {
      kDev.fill(0);
    }
  }

  return {
    v: 2,
    updatedAt: now,
    slots,
  };
}

function runGhApiJson(args: string[], inputFilePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      'gh',
      [...args, '--input', inputFilePath],
      { windowsHide: true, timeout: 15_000 },
      (err, stdout, stderr) => {
        if (err) {
          const wrapped = new Error(stderr?.trim() || err.message) as NodeJS.ErrnoException;
          if ((err as NodeJS.ErrnoException).code) {
            wrapped.code = (err as NodeJS.ErrnoException).code;
          }
          reject(wrapped);
          return;
        }
        resolve(stdout);
      }
    );
  });
}

function runGhApiArgs(args: string[]): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile('gh', args, { windowsHide: true, timeout: 15_000 }, (err, stdout, stderr) => {
      if (err) {
        reject(new Error(stderr?.trim() || err.message));
        return;
      }
      resolve(stdout);
    });
  });
}

function extractOwnerLoginFromGistJson(rawJson: string): string | null {
  try {
    const parsed = JSON.parse(rawJson) as { owner?: { login?: unknown } };
    if (typeof parsed?.owner?.login === 'string' && /^[A-Za-z0-9-]{1,64}$/.test(parsed.owner.login.trim())) {
      return parsed.owner.login.trim();
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Publishes AAD-bound AES-256-GCM encrypted Quick Tunnel endpoints (v3 locator + v2 bootstrap + per-device slots)
 * to an unlisted user-owned GitHub Gist via `gh api` so phones discover rotated `*.trycloudflare.com`
 * URLs automatically with ZERO plaintext exposure and monotonic anti-downgrade `seq`.
 */
const ORPHAN_GIST_TEMP_REGEX = /^gist-(?:create|patch|payload)-.+\.json$/;
const ORPHAN_GIST_TEMP_MAX_AGE_MS = 5 * 60_000;
const SYNC_SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

export function unlinkWithRetrySync(filePath: string): void {
  const delays = [40, 80];
  for (let attempt = 0; attempt <= delays.length; attempt++) {
    try {
      fs.unlinkSync(filePath);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'ENOENT') return;
      if (attempt < delays.length && (code === 'EBUSY' || code === 'EPERM' || code === 'EACCES')) {
        try {
          Atomics.wait(SYNC_SLEEP_BUF, 0, 0, delays[attempt]);
        } catch {}
        continue;
      }
      return;
    }
  }
}

export function sweepOrphanGistTempFiles(dataDir: string, nowMs = Date.now()): number {
  let removed = 0;
  try {
    if (!fs.existsSync(dataDir)) return 0;
    for (const name of fs.readdirSync(dataDir)) {
      if (!ORPHAN_GIST_TEMP_REGEX.test(name)) continue;
      const fullPath = path.join(dataDir, name);
      try {
        const st = fs.lstatSync(fullPath);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        if (nowMs - st.mtimeMs >= ORPHAN_GIST_TEMP_MAX_AGE_MS) {
          unlinkWithRetrySync(fullPath);
          if (!fs.existsSync(fullPath)) removed += 1;
        }
      } catch {}
    }
  } catch {}
  return removed;
}

export class GistDiscoveryPublisher {
  private readonly metaPath: string;
  private readonly ghApiJsonRunner: (args: string[], inputFilePath: string) => Promise<string>;
  private readonly cooldownMs: number;
  private gistId: string | null = null;
  private gistOwner: string | null = null;
  private healthState: DiscoveryHealthState = 'idle';
  private backoffUntilMs = 0;
  private publishChain: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly dataDir: string,
    options?: {
      ghApiJsonRunner?: (args: string[], inputFilePath: string) => Promise<string>;
      cooldownMs?: number;
    }
  ) {
    this.metaPath = path.join(dataDir, 'discovery.json');
    this.ghApiJsonRunner = options?.ghApiJsonRunner ?? runGhApiJson;
    this.cooldownMs = options?.cooldownMs ?? GH_UNAVAILABLE_COOLDOWN_MS;
    this.loadExistingMeta();
    sweepOrphanGistTempFiles(dataDir);
    if (this.gistId) {
      this.healthState = 'ready';
    }
  }

  private enqueuePublish<T>(task: () => Promise<T>): Promise<T> {
    const run = this.publishChain.then(task, task);
    this.publishChain = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private loadExistingMeta(): void {
    try {
      if (!fs.existsSync(this.metaPath)) return;
      const raw = JSON.parse(fs.readFileSync(this.metaPath, 'utf8')) as Partial<StoredDiscoveryMeta>;
      if (typeof raw.gistId === 'string' && /^[0-9a-f]{16,64}$/i.test(raw.gistId.trim()) && !/^0+$/.test(raw.gistId.trim())) {
        this.gistId = raw.gistId.trim().toLowerCase();
      }
      if (typeof raw.gistOwner === 'string' && /^[A-Za-z0-9-]{1,64}$/.test(raw.gistOwner.trim())) {
        this.gistOwner = raw.gistOwner.trim();
      }
    } catch {}
  }

  private persistMeta(): void {
    if (!this.gistId) return;
    fs.mkdirSync(this.dataDir, { recursive: true });
    const meta: StoredDiscoveryMeta = this.gistOwner
      ? { gistId: this.gistId, gistOwner: this.gistOwner }
      : { gistId: this.gistId };
    writeFileAtomicWithRetrySync(this.metaPath, JSON.stringify(meta), { mode: 0o600 });
  }

  getGistId(): string | null {
    return this.gistId;
  }

  getGistOwner(): string | null {
    return this.gistOwner;
  }

  getHealthState(): DiscoveryHealthState {
    if (this.gistId) return 'ready';
    return this.healthState;
  }

  isInCooldown(now = Date.now()): boolean {
    return !this.gistId && now < this.backoffUntilMs;
  }

  canAttemptPublish(now = Date.now()): boolean {
    return Boolean(this.gistId) || now >= this.backoffUntilMs;
  }

  resetBackoff(): void {
    this.backoffUntilMs = 0;
  }

  private classifyGhFailure(err: unknown): DiscoveryHealthState {
    const code = (err as NodeJS.ErrnoException)?.code;
    const msg = err instanceof Error ? err.message : String(err ?? '');
    if (code === 'ENOENT' || /spawn gh ENOENT|not recognized|cannot find the file/i.test(msg)) {
      return 'gh_missing';
    }
    if (/not logged in|gh auth login|401|Requires authentication|Bad credentials|HTTP 401/i.test(msg)) {
      return 'gh_unauthenticated';
    }
    return 'api_error';
  }

  private recordGhFailure(err: unknown): void {
    const state = this.classifyGhFailure(err);
    this.healthState = state;
    if (!this.gistId && (state === 'gh_missing' || state === 'gh_unauthenticated')) {
      this.backoffUntilMs = Date.now() + this.cooldownMs;
    }
  }

  async resolveGistOwner(): Promise<string | null> {
    if (this.gistOwner) return this.gistOwner;
    if (!this.gistId) return null;
    try {
      const out = await runGhApiArgs(['api', `/gists/${this.gistId}`, '--jq', '.owner.login']);
      const login = out.trim();
      if (/^[A-Za-z0-9-]{1,64}$/.test(login)) {
        this.gistOwner = login;
        this.persistMeta();
        return this.gistOwner;
      }
    } catch {}
    return null;
  }

  getDiscoveryUrl(): string | null {
    return this.gistId ? `https://api.github.com/gists/${this.gistId}` : null;
  }

  private async ensureGistExists(initialContent: string): Promise<string | null> {
    if (this.gistId) return this.gistId;
    if (this.isInCooldown()) return null;
    fs.mkdirSync(this.dataDir, { recursive: true });
    const tmpReqPath = path.join(
      this.dataDir,
      `gist-create-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.json`
    );
    try {
      const createBody = {
        description: 'Antigravity Remote Encrypted Endpoint Sync',
        public: false,
        files: {
          'antigravity-sync.json': { content: initialContent },
        },
      };
      fs.writeFileSync(tmpReqPath, JSON.stringify(createBody), { encoding: 'utf8', mode: 0o600 });
      const out = await this.ghApiJsonRunner(['api', '--method', 'POST', '/gists'], tmpReqPath);
      const parsed = JSON.parse(out) as { id?: unknown };
      if (typeof parsed.id === 'string' && /^[0-9a-f]{16,64}$/i.test(parsed.id) && !/^0+$/.test(parsed.id)) {
        this.gistId = parsed.id.toLowerCase();
        this.healthState = 'ready';
        this.backoffUntilMs = 0;
        const owner = extractOwnerLoginFromGistJson(out);
        if (owner) this.gistOwner = owner;
        this.persistMeta();
        return this.gistId;
      }
      this.healthState = 'api_error';
      return null;
    } catch (err) {
      this.recordGhFailure(err);
      return null;
    } finally {
      unlinkWithRetrySync(tmpReqPath);
    }
  }

  async publishV2(params: {
    remoteUrl: string;
    lanUrl?: string | null;
    lanSpkiSha256?: string | null;
    serverName: string;
    seq: number;
    masterKey: Buffer;
    locatorKey?: Buffer | null;
    activeV2Devices: Array<{ deviceId: string; deviceDiscKey: Buffer }>;
  }): Promise<string | null> {
    // Copy key material before entering serialized queue so caller cleanup cannot race queued publishes
    const masterKeyCopy = Buffer.from(params.masterKey);
    const locatorKeyCopy = params.locatorKey ? Buffer.from(params.locatorKey) : null;
    const devicesCopy = params.activeV2Devices.map((d) => ({
      deviceId: d.deviceId,
      deviceDiscKey: Buffer.from(d.deviceDiscKey),
    }));

    return this.enqueuePublish(async () => {
      try {
        fs.mkdirSync(this.dataDir, { recursive: true });

        // Ensure we have a gistId ONLY on brand-new first run (never replace a persisted gistId!)
        if (!this.gistId) {
          const createdId = await this.ensureGistExists(
            JSON.stringify({ v: 2, updatedAt: Date.now(), slots: [] })
          );
          if (!createdId) return null;
        }

        const targetGistId = this.gistId!;
        const doc = buildDiscoveryDocumentV2({
          gistId: targetGistId,
          remoteUrl: params.remoteUrl,
          lanUrl: params.lanUrl ?? null,
          lanSpkiSha256: params.lanSpkiSha256 ?? null,
          serverName: params.serverName,
          seq: params.seq,
          masterKey: masterKeyCopy,
          locatorKey: locatorKeyCopy,
          activeV2Devices: devicesCopy,
        });
        const tmpReqPath = path.join(
          this.dataDir,
          `gist-patch-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.json`
        );
        try {
          const patchBody = {
            description: 'Antigravity Remote Encrypted Endpoint Sync',
            files: {
              'antigravity-sync.json': { content: JSON.stringify(doc) },
            },
          };
          fs.writeFileSync(tmpReqPath, JSON.stringify(patchBody), { encoding: 'utf8', mode: 0o600 });
          const out = await this.ghApiJsonRunner(
            ['api', '--method', 'PATCH', `/gists/${targetGistId}`],
            tmpReqPath
          );
          if (!this.gistOwner) {
            const owner = extractOwnerLoginFromGistJson(out);
            if (owner) {
              this.gistOwner = owner;
              this.persistMeta();
            }
          }
          return this.getDiscoveryUrl();
        } catch {
          // QA-P0-GIST-PIN: NEVER wipe a persisted gistId or create a replacement orphan Gist on
          // transient PATCH errors (network blip, sleep/wake, 5xx/409/422). Keep pinned gistId intact
          // so CI-pinned v0.3.0 APKs never lose discovery; retry same gistId on next sync tick.
          return null;
        } finally {
          unlinkWithRetrySync(tmpReqPath);
        }
      } finally {
        masterKeyCopy.fill(0);
        if (locatorKeyCopy) locatorKeyCopy.fill(0);
        for (const d of devicesCopy) d.deviceDiscKey.fill(0);
      }
    });
  }

  /** Legacy v1 publish kept for compatibility when called explicitly. */
  async publish(
    remoteUrl: string,
    serverName: string,
    activeDevices: PairedDeviceRecord[]
  ): Promise<string | null> {
    return this.enqueuePublish(async () => {
      const doc = buildDiscoveryDocument(remoteUrl, serverName, activeDevices);
      const contentStr = JSON.stringify(doc);

      fs.mkdirSync(this.dataDir, { recursive: true });
      const tmpReqPath = path.join(
        this.dataDir,
        `gist-payload-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.json`
      );

      try {
        if (this.gistId) {
          const patchBody = {
            description: 'Antigravity Remote Encrypted Endpoint Sync',
            files: {
              'antigravity-sync.json': { content: contentStr },
            },
          };
          fs.writeFileSync(tmpReqPath, JSON.stringify(patchBody), { encoding: 'utf8', mode: 0o600 });
          try {
            await this.ghApiJsonRunner(['api', '--method', 'PATCH', `/gists/${this.gistId}`], tmpReqPath);
            return this.getDiscoveryUrl();
          } catch {
            // QA-P0-GIST-PIN: Preserve persisted gistId on transient failure.
            return null;
          }
        }

        const createdId = await this.ensureGistExists(contentStr);
        return createdId ? this.getDiscoveryUrl() : null;
      } catch {
        return null;
      } finally {
        unlinkWithRetrySync(tmpReqPath);
      }
    });
  }
}
