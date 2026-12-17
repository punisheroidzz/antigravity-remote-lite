import crypto from 'node:crypto';
import WebSocket from 'ws';
import { DEFAULT_DISCOVERY_RELAYS, isSafeDiscoveryRemoteUrl } from './discovery.js';
import { isAutomatedTestEnvironment } from './security.js';

export { DEFAULT_DISCOVERY_RELAYS };

export const RELAY_DISCOVERY_KIND = 30078;
export const RELAY_BOOT_SALT = Buffer.from('arl-v2-relay-boot-salt', 'utf8');
// v1.0.9 (Opus L1): Reject relay events stamped too far in the future to mitigate slot-squatting DoS
export const MAX_RELAY_FUTURE_SKEW_SEC = 600;
const DEFAULT_RELAY_TIMEOUT_MS = 4_500;
const MAX_RELAY_EVENT_BYTES = 16_384;
// RT-R1-01: Strictly bound inbound WS frames & events per relay socket to prevent CPU/event-loop starvation
const MAX_RELAY_RX_FRAMES = 16;
const MAX_RELAY_EVENTS_PER_CONN = 4;

const STRICT_RELAY_HOSTNAME_REGEX =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const STRICT_RELAY_TLD_REGEX = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59}[a-z0-9])$/;
const BLOCKED_RELAY_SUFFIXES = [
  '.local',
  '.localhost',
  '.internal',
  '.localdomain',
  '.lan',
  '.arpa',
  '.invalid',
] as const;

export function isSafeLanOriginUrl(rawUrl: string): boolean {
  try {
    const trimmed = rawUrl.trim();
    if (!trimmed || trimmed.length > 128 || /[\r\n\s]/.test(trimmed)) return false;
    const u = new URL(trimmed);
    if (u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    if ((u.pathname && u.pathname !== '/') || u.search || u.hash) return false;
    if (u.port) {
      if (!/^\d{1,5}$/.test(u.port)) return false;
      const portNum = Number(u.port);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
    }
    const host = u.hostname.toLowerCase();
    // Require strict dotted-quad IPv4 (reject hex/octal/DNS/IPv6 in raw authority too)
    const authority = trimmed.slice('https://'.length).replace(/\/+$/, '');
    const rawHost = authority.includes(':') ? authority.slice(0, authority.lastIndexOf(':')) : authority;
    if (rawHost !== host) return false;
    const match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!match) return false;
    const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
    if (octets.some((o) => o < 0 || o > 255)) return false;
    const [o0, o1, o2, o3] = octets;
    const isRfc1918 =
      o0 === 10 || (o0 === 172 && o1 >= 16 && o1 <= 31) || (o0 === 192 && o1 === 168);
    const isLoopback = o0 === 127 && o1 === 0 && o2 === 0 && o3 === 1;
    return isRfc1918 || isLoopback;
  } catch {
    return false;
  }
}

// =========================================================================
// Pure-BigInt secp256k1 & BIP-340 Schnorr (Zero External Dependencies)
// =========================================================================

const SECP256K1_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP256K1_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const SECP256K1_SQRT_EXP = (SECP256K1_P + 1n) >> 2n;

interface SecpPoint {
  x: bigint;
  y: bigint;
}

const SECP256K1_G: SecpPoint = { x: SECP256K1_GX, y: SECP256K1_GY };

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a: bigint, m: bigint): bigint {
  let lm = 1n;
  let hm = 0n;
  let low = mod(a, m);
  let high = m;
  if (low === 0n) {
    throw new Error('Modular inverse of zero does not exist.');
  }
  while (low > 1n) {
    const q = high / low;
    const nm = hm - lm * q;
    const next = high - low * q;
    hm = lm;
    high = low;
    lm = nm;
    low = next;
  }
  return mod(lm, m);
}

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % m;
    }
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

function pointAdd(p1: SecpPoint | null, p2: SecpPoint | null): SecpPoint | null {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (p1.y !== p2.y || p1.y === 0n) return null;
    const lam = mod(3n * p1.x * p1.x * modInv(2n * p1.y, SECP256K1_P), SECP256K1_P);
    const x3 = mod(lam * lam - 2n * p1.x, SECP256K1_P);
    const y3 = mod(lam * (p1.x - x3) - p1.y, SECP256K1_P);
    return { x: x3, y: y3 };
  }
  const lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x, SECP256K1_P), SECP256K1_P);
  const x3 = mod(lam * lam - p1.x - p2.x, SECP256K1_P);
  const y3 = mod(lam * (p1.x - x3) - p1.y, SECP256K1_P);
  return { x: x3, y: y3 };
}

function pointMul(k: bigint, pt: SecpPoint): SecpPoint | null {
  let n = mod(k, SECP256K1_N);
  if (n === 0n) return null;
  let result: SecpPoint | null = null;
  let addend: SecpPoint | null = pt;
  while (n > 0n) {
    if ((n & 1n) === 1n) {
      result = pointAdd(result, addend);
    }
    addend = pointAdd(addend, addend);
    n >>= 1n;
  }
  return result;
}

function bigintToBytes32(v: bigint): Buffer {
  return Buffer.from(v.toString(16).padStart(64, '0'), 'hex');
}

function bytesToBigInt(b: Buffer): bigint {
  return BigInt('0x' + b.toString('hex'));
}

const tagHashCache = new Map<string, Buffer>();

function bip340TaggedHash(tag: string, msg: Buffer): Buffer {
  let tagHash = tagHashCache.get(tag);
  if (!tagHash) {
    tagHash = crypto.createHash('sha256').update(tag, 'utf8').digest();
    tagHashCache.set(tag, tagHash);
  }
  return crypto.createHash('sha256').update(tagHash).update(tagHash).update(msg).digest();
}

const SECP256K1_PUB_POINT_CACHE_MAX = 64;
const secp256k1PubPointCache = new Map<string, SecpPoint>();

function getSecp256k1PublicPoint(privScalar: bigint): SecpPoint {
  if (privScalar <= 0n || privScalar >= SECP256K1_N) {
    throw new Error('secp256k1 private scalar out of range.');
  }
  const scalarBytes = bigintToBytes32(privScalar);
  let cacheKey: string;
  try {
    // Key strictly by one-way SHA-256 digest; cache stores ONLY the public point P = privScalar * G
    cacheKey = crypto
      .createHash('sha256')
      .update('arl-secp-pub-v1|', 'utf8')
      .update(scalarBytes)
      .digest('hex');
  } finally {
    scalarBytes.fill(0);
  }
  const cached = secp256k1PubPointCache.get(cacheKey);
  if (cached) {
    // Refresh LRU order
    secp256k1PubPointCache.delete(cacheKey);
    secp256k1PubPointCache.set(cacheKey, cached);
    return cached;
  }
  const pt = pointMul(privScalar, SECP256K1_G);
  if (!pt) throw new Error('Invalid secp256k1 public point.');
  if (secp256k1PubPointCache.size >= SECP256K1_PUB_POINT_CACHE_MAX) {
    const oldest = secp256k1PubPointCache.keys().next().value;
    if (oldest !== undefined) secp256k1PubPointCache.delete(oldest);
  }
  secp256k1PubPointCache.set(cacheKey, pt);
  return pt;
}

export function secp256k1GetXOnlyPubKeyHex(privScalar: bigint): string {
  const pt = getSecp256k1PublicPoint(privScalar);
  return pt.x.toString(16).padStart(64, '0');
}

export function schnorrSignBip340(
  msg32: Buffer,
  privScalar: bigint,
  auxRand32?: Buffer
): Buffer {
  if (msg32.length !== 32) {
    throw new Error('BIP-340 message must be 32 bytes.');
  }
  if (privScalar <= 0n || privScalar >= SECP256K1_N) {
    throw new Error('BIP-340 private key out of range.');
  }
  const P = getSecp256k1PublicPoint(privScalar);
  const d = (P.y & 1n) === 0n ? privScalar : SECP256K1_N - privScalar;
  const px = bigintToBytes32(P.x);
  const dBytes = bigintToBytes32(d);
  const aux = auxRand32 ? Buffer.from(auxRand32) : crypto.randomBytes(32);
  if (aux.length !== 32) {
    throw new Error('BIP-340 aux randomness must be 32 bytes.');
  }
  const auxHash = bip340TaggedHash('BIP0340/aux', aux);
  const tBytes = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    tBytes[i] = dBytes[i] ^ auxHash[i];
  }
  const rand = bip340TaggedHash('BIP0340/nonce', Buffer.concat([tBytes, px, msg32]));
  const k0 = bytesToBigInt(rand) % SECP256K1_N;
  if (k0 === 0n) {
    throw new Error('BIP-340 nonce collapsed to zero.');
  }
  const R = pointMul(k0, SECP256K1_G);
  if (!R) throw new Error('Invalid BIP-340 nonce point.');
  const k = (R.y & 1n) === 0n ? k0 : SECP256K1_N - k0;
  const rx = bigintToBytes32(R.x);
  const e = bytesToBigInt(bip340TaggedHash('BIP0340/challenge', Buffer.concat([rx, px, msg32]))) % SECP256K1_N;
  const s = (k + e * d) % SECP256K1_N;
  dBytes.fill(0);
  tBytes.fill(0);
  aux.fill(0);
  return Buffer.concat([rx, bigintToBytes32(s)]);
}

export function schnorrVerifyBip340(msg32: Buffer, pubKeyX32: Buffer, sig64: Buffer): boolean {
  if (msg32.length !== 32 || pubKeyX32.length !== 32 || sig64.length !== 64) {
    return false;
  }
  const px = bytesToBigInt(pubKeyX32);
  if (px >= SECP256K1_P) return false;
  const c = mod(px * px * px + 7n, SECP256K1_P);
  let py = modPow(c, SECP256K1_SQRT_EXP, SECP256K1_P);
  if (mod(py * py, SECP256K1_P) !== c) return false;
  if ((py & 1n) !== 0n) py = SECP256K1_P - py;
  const pubPt: SecpPoint = { x: px, y: py };

  const rxBytes = sig64.subarray(0, 32);
  const r = bytesToBigInt(rxBytes);
  const s = bytesToBigInt(sig64.subarray(32, 64));
  if (r >= SECP256K1_P || s >= SECP256K1_N) return false;

  const e = bytesToBigInt(bip340TaggedHash('BIP0340/challenge', Buffer.concat([rxBytes, pubKeyX32, msg32]))) % SECP256K1_N;
  const sG = pointMul(s, SECP256K1_G);
  const negEP = e === 0n ? null : pointMul(SECP256K1_N - e, pubPt);
  const R = pointAdd(sG, negEP);
  return R !== null && (R.y & 1n) === 0n && R.x === r;
}

// =========================================================================
// ARL Relay Discovery v1 Slot Derivation & Event Crypto
// =========================================================================

export interface DerivedRelaySlot {
  domain: string;
  privKeyScalar: bigint;
  pubKeyHex: string;
  dTagHex: string;
  aesKey: Buffer;
}

export interface RelayEndpointInnerPayload {
  v: 1;
  seq: number;
  ts: number;
  remoteUrl: string | null;
  lanUrl: string | null;
  lanSpkiSha256: string | null;
  sig: string;
}

export interface NostrRelayEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export interface VerifiedRelayEndpoint {
  seq: number;
  ts: number;
  remoteUrl: string | null;
  lanUrl: string | null;
  lanSpkiSha256: string | null;
  createdAt: number;
  eventId: string;
}

export function computeServerIdRelaySalt(serverIdPubSpkiB64: string): Buffer {
  const spkiDer = Buffer.from(serverIdPubSpkiB64.trim(), 'base64');
  if (spkiDer.length < 64) {
    throw new Error('Invalid serverIdPubSpkiB64 for relay slot derivation.');
  }
  return crypto.createHash('sha256').update(spkiDer).digest();
}

export function deriveRelaySlot(ikm: Buffer, salt: Buffer, domain: string): DerivedRelaySlot {
  if (ikm.length !== 32) {
    throw new Error('Relay slot IKM must be 32 bytes.');
  }
  const rawScalar = Buffer.from(
    crypto.hkdfSync('sha256', ikm, salt, Buffer.from(`${domain}|secp256k1`, 'utf8'), 32)
  );
  let privKeyScalar: bigint;
  try {
    privKeyScalar = (bytesToBigInt(rawScalar) % (SECP256K1_N - 1n)) + 1n;
  } finally {
    rawScalar.fill(0);
  }
  const pubKeyHex = secp256k1GetXOnlyPubKeyHex(privKeyScalar);
  const dTagHex = Buffer.from(
    crypto.hkdfSync('sha256', ikm, salt, Buffer.from(`${domain}|d-tag`, 'utf8'), 16)
  ).toString('hex');
  const aesKey = Buffer.from(
    crypto.hkdfSync('sha256', ikm, salt, Buffer.from(`${domain}|aes-gcm`, 'utf8'), 32)
  );
  return {
    domain,
    privKeyScalar,
    pubKeyHex,
    dTagHex,
    aesKey,
  };
}

export function deriveDeviceRelaySlot(
  deviceDiscKey: Buffer,
  serverIdPubSpkiB64: string,
  deviceId: string
): DerivedRelaySlot {
  const salt = computeServerIdRelaySalt(serverIdPubSpkiB64);
  return deriveRelaySlot(deviceDiscKey, salt, `arl-relay-v1|dev|${deviceId.trim()}`);
}

export function deriveLocatorRelaySlot(
  kLoc: Buffer,
  serverIdPubSpkiB64: string
): DerivedRelaySlot {
  const salt = computeServerIdRelaySalt(serverIdPubSpkiB64);
  return deriveRelaySlot(kLoc, salt, 'arl-relay-v1|loc');
}

export function deriveBootstrapRelaySlot(mk: Buffer, keyId: string): DerivedRelaySlot {
  return deriveRelaySlot(mk, RELAY_BOOT_SALT, `arl-relay-v1|boot|${keyId.trim().toLowerCase()}`);
}

export function buildRelayCanonicalSigInput(params: {
  domain: string;
  seq: number;
  ts: number;
  remoteUrl: string | null;
  lanUrl: string | null;
  lanSpkiSha256: string | null;
}): string {
  return [
    'arl-relay-sig-v1',
    params.domain,
    String(params.seq),
    String(params.ts),
    params.remoteUrl ?? '',
    params.lanUrl ?? '',
    params.lanSpkiSha256 ?? '',
  ].join('|');
}

export function buildRelayGcmAad(pubKeyHex: string, dTagHex: string): Buffer {
  return Buffer.from(`arl-relay-gcm-v1|${pubKeyHex}|${dTagHex}`, 'utf8');
}

export function computeNostrEventId(event: {
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
}): string {
  const serialized = JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  return crypto.createHash('sha256').update(serialized, 'utf8').digest('hex');
}

export function buildSignedRelayEvent(params: {
  slot: DerivedRelaySlot;
  seq: number;
  ts: number;
  createdAt: number;
  remoteUrl: string | null;
  lanUrl: string | null;
  lanSpkiSha256: string | null;
  serverIdPriv: crypto.KeyObject;
  explicitIv?: Buffer;
  explicitAuxRand?: Buffer;
}): NostrRelayEvent {
  const cleanRemoteUrl = params.remoteUrl ? params.remoteUrl.trim().replace(/\/+$/, '') : null;
  const cleanLanUrl = params.lanUrl ? params.lanUrl.trim().replace(/\/+$/, '') : null;
  const cleanSpki = params.lanSpkiSha256 ? params.lanSpkiSha256.trim() : null;

  const canonical = buildRelayCanonicalSigInput({
    domain: params.slot.domain,
    seq: params.seq,
    ts: params.ts,
    remoteUrl: cleanRemoteUrl,
    lanUrl: cleanLanUrl,
    lanSpkiSha256: cleanSpki,
  });
  const ecdsaDerSig = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), params.serverIdPriv);
  const innerPayload: RelayEndpointInnerPayload = {
    v: 1,
    seq: params.seq,
    ts: params.ts,
    remoteUrl: cleanRemoteUrl,
    lanUrl: cleanLanUrl,
    lanSpkiSha256: cleanSpki,
    sig: ecdsaDerSig.toString('base64url'),
  };

  const iv = params.explicitIv ? Buffer.from(params.explicitIv) : crypto.randomBytes(12);
  if (iv.length !== 12) {
    throw new Error('AES-256-GCM IV must be 12 bytes.');
  }
  const cipher = crypto.createCipheriv('aes-256-gcm', params.slot.aesKey, iv);
  cipher.setAAD(buildRelayGcmAad(params.slot.pubKeyHex, params.slot.dTagHex));
  const plaintext = Buffer.from(JSON.stringify(innerPayload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const content = `arl1:${iv.toString('base64url')}.${Buffer.concat([encrypted, authTag]).toString('base64url')}`;

  const tags: string[][] = [['d', params.slot.dTagHex]];
  const id = computeNostrEventId({
    pubkey: params.slot.pubKeyHex,
    created_at: params.createdAt,
    kind: RELAY_DISCOVERY_KIND,
    tags,
    content,
  });
  const sig = schnorrSignBip340(
    Buffer.from(id, 'hex'),
    params.slot.privKeyScalar,
    params.explicitAuxRand
  ).toString('hex');

  return {
    id,
    pubkey: params.slot.pubKeyHex,
    created_at: params.createdAt,
    kind: RELAY_DISCOVERY_KIND,
    tags,
    content,
    sig,
  };
}

export function verifyAndDecryptRelayEvent(
  event: NostrRelayEvent,
  slot: DerivedRelaySlot,
  options?: {
    serverIdPubSpkiB64?: string | null;
    pinnedCustomHost?: string | null;
    requireServerSig?: boolean;
    nowSec?: number;
  }
): VerifiedRelayEndpoint | null {
  try {
    if (!event || typeof event !== 'object') return null;
    if (event.kind !== RELAY_DISCOVERY_KIND) return null;
    if (typeof event.pubkey !== 'string' || event.pubkey.toLowerCase() !== slot.pubKeyHex) return null;
    if (typeof event.created_at !== 'number' || !Number.isSafeInteger(event.created_at) || event.created_at <= 0) {
      return null;
    }
    const effectiveNowSec =
      typeof options?.nowSec === 'number' && Number.isFinite(options.nowSec)
        ? Math.floor(options.nowSec)
        : Math.floor(Date.now() / 1000);
    if (event.created_at > effectiveNowSec + MAX_RELAY_FUTURE_SKEW_SEC) {
      return null;
    }
    if (!Array.isArray(event.tags)) return null;
    const hasDTag = event.tags.some(
      (t) => Array.isArray(t) && t.length >= 2 && t[0] === 'd' && t[1] === slot.dTagHex
    );
    if (!hasDTag) return null;
    if (
      typeof event.content !== 'string' ||
      event.content.length > MAX_RELAY_EVENT_BYTES ||
      !event.content.startsWith('arl1:')
    ) {
      return null;
    }
    if (typeof event.id !== 'string' || !/^[0-9a-f]{64}$/i.test(event.id)) return null;
    if (typeof event.sig !== 'string' || !/^[0-9a-f]{128}$/i.test(event.sig)) return null;

    // 1. Cheap SHA-256 NIP-01 event ID verification (~0.005 ms)
    const expectedId = computeNostrEventId({
      pubkey: event.pubkey.toLowerCase(),
      created_at: event.created_at,
      kind: event.kind,
      tags: event.tags,
      content: event.content,
    });
    if (expectedId !== event.id.toLowerCase()) return null;

    // 2. RT-R1-01: Run native OpenSSL AES-256-GCM decryption & AAD verification (~0.005 ms)
    //    BEFORE pure-BigInt BIP-340 Schnorr (~44 ms) so unauthenticated forged relay events
    //    without `slot.aesKey` are rejected immediately with zero event-loop starvation.
    const body = event.content.slice('arl1:'.length);
    const dotIdx = body.indexOf('.');
    if (dotIdx <= 0 || dotIdx !== body.lastIndexOf('.')) return null;
    const iv = Buffer.from(body.slice(0, dotIdx), 'base64url');
    const combined = Buffer.from(body.slice(dotIdx + 1), 'base64url');
    if (iv.length !== 12 || combined.length <= 16) return null;

    const ciphertext = combined.subarray(0, combined.length - 16);
    const authTag = combined.subarray(combined.length - 16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', slot.aesKey, iv);
    decipher.setAAD(buildRelayGcmAad(slot.pubKeyHex, slot.dTagHex));
    decipher.setAuthTag(authTag);
    const plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const parsed = JSON.parse(plainBuf.toString('utf8')) as Partial<RelayEndpointInnerPayload>;

    if (parsed.v !== 1) return null;
    if (typeof parsed.seq !== 'number' || !Number.isSafeInteger(parsed.seq) || parsed.seq < 0) return null;
    if (typeof parsed.ts !== 'number' || !Number.isFinite(parsed.ts) || parsed.ts < 0) return null;
    if (parsed.ts > (effectiveNowSec + MAX_RELAY_FUTURE_SKEW_SEC) * 1000) return null;

    const remoteUrl =
      typeof parsed.remoteUrl === 'string' && parsed.remoteUrl.trim()
        ? parsed.remoteUrl.trim().replace(/\/+$/, '')
        : null;
    if (remoteUrl && !isSafeDiscoveryRemoteUrl(remoteUrl, options?.pinnedCustomHost)) {
      return null;
    }
    const rawLanUrl =
      typeof parsed.lanUrl === 'string' && parsed.lanUrl.trim()
        ? parsed.lanUrl.trim().replace(/\/+$/, '')
        : null;
    const rawLanSpkiSha256 =
      typeof parsed.lanSpkiSha256 === 'string' && parsed.lanSpkiSha256.trim()
        ? parsed.lanSpkiSha256.trim()
        : null;

    // RT-R1-07: Enforce strict LAN origin validation on dev/boot slots & zero LAN info on loc slots
    const isLocSlot = slot.domain === 'arl-relay-v1|loc';
    if (!isLocSlot && rawLanUrl !== null && !isSafeLanOriginUrl(rawLanUrl)) {
      return null;
    }

    // 3. Fast native OpenSSL ECDSA P-256 server-identity signature verification (~0.08 ms)
    const requireSig = options?.requireServerSig ?? Boolean(options?.serverIdPubSpkiB64);
    if (requireSig) {
      if (!options?.serverIdPubSpkiB64 || typeof parsed.sig !== 'string' || !parsed.sig.trim()) {
        return null;
      }
      const canonical = buildRelayCanonicalSigInput({
        domain: slot.domain,
        seq: parsed.seq,
        ts: parsed.ts,
        remoteUrl,
        lanUrl: rawLanUrl,
        lanSpkiSha256: rawLanSpkiSha256,
      });
      const pubKey = crypto.createPublicKey({
        key: Buffer.from(options.serverIdPubSpkiB64.trim(), 'base64'),
        format: 'der',
        type: 'spki',
      });
      const sigOk = crypto.verify(
        'sha256',
        Buffer.from(canonical, 'utf8'),
        pubKey,
        Buffer.from(parsed.sig.trim(), 'base64url')
      );
      if (!sigOk) return null;
    }

    // 4. Pure-BigInt BIP-340 Schnorr signature verification LAST (after AES-GCM & ECDSA pass)
    const schnorrOk = schnorrVerifyBip340(
      Buffer.from(expectedId, 'hex'),
      Buffer.from(slot.pubKeyHex, 'hex'),
      Buffer.from(event.sig, 'hex')
    );
    if (!schnorrOk) return null;

    const finalLanUrl = isLocSlot ? null : rawLanUrl;
    const finalLanSpkiSha256 = isLocSlot || !finalLanUrl ? null : rawLanSpkiSha256;

    return {
      seq: parsed.seq,
      ts: parsed.ts,
      remoteUrl,
      lanUrl: finalLanUrl,
      lanSpkiSha256: finalLanSpkiSha256,
      createdAt: event.created_at,
      eventId: expectedId,
    };
  } catch {
    return null;
  }
}

// =========================================================================
// Relay URL Hygiene & WebSocket Publisher / Query Client
// =========================================================================

function isPublicRelayDnsHostname(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!host || host.length > 253 || !STRICT_RELAY_HOSTNAME_REGEX.test(host)) {
    return false;
  }
  const lastDot = host.lastIndexOf('.');
  const tld = lastDot >= 0 ? host.slice(lastDot + 1) : '';
  if (!STRICT_RELAY_TLD_REGEX.test(tld)) {
    return false;
  }
  for (const suffix of BLOCKED_RELAY_SUFFIXES) {
    if (host.endsWith(suffix)) return false;
  }
  return true;
}

export function isAllowedDiscoveryRelayUrl(
  rawUrl: string,
  options?: { allowLoopbackWs?: boolean }
): boolean {
  try {
    const trimmed = rawUrl.trim();
    if (!trimmed || trimmed.length > 256 || /[\r\n\s]/.test(trimmed)) return false;
    const u = new URL(trimmed);
    if (u.username || u.password || u.hash) return false;
    if (u.protocol === 'wss:') {
      if (u.port && u.port !== '443') return false;
      // RT-R1-08: Reject IP literals (127.0.0.1, 169.254.169.254, RFC1918, IPv6), localhost, .local, .internal
      return isPublicRelayDnsHostname(u.hostname);
    }
    if (u.protocol === 'ws:') {
      const allowLoopback = options?.allowLoopbackWs ?? isAutomatedTestEnvironment();
      if (!allowLoopback) return false;
      const host = u.hostname.toLowerCase();
      return host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1';
    }
    return false;
  } catch {
    return false;
  }
}

export function normalizeDiscoveryRelays(
  relays: readonly string[] | undefined,
  options?: { allowLoopbackWs?: boolean }
): string[] {
  const source = relays ?? DEFAULT_DISCOVERY_RELAYS;
  const deduped: string[] = [];
  const seen = new Set<string>();
  for (const raw of source) {
    if (typeof raw !== 'string') continue;
    const clean = raw.trim();
    if (!isAllowedDiscoveryRelayUrl(clean, options)) continue;
    const key = clean.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(clean);
  }
  return deduped;
}

export interface RelayPublishResult {
  attemptedRelays: number;
  acceptedRelays: number;
  eventCount: number;
}

export interface RelayPublisherStatus {
  enabled: boolean;
  configuredRelays: number;
  acceptedRelays: number;
  lastPublishedAt: number | null;
}

function publishBatchToSingleRelay(
  relayUrl: string,
  events: NostrRelayEvent[],
  timeoutMs: number
): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    let settled = false;
    let ws: WebSocket | null = null;
    const pendingIds = new Set(events.map((e) => e.id));
    let acceptedAny = false;
    let rxFrames = 0;
    const maxRxFrames = Math.max(MAX_RELAY_RX_FRAMES, events.length + 8);

    const finish = (ok: boolean, hardClose = false) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (ws) {
        try {
          if (!hardClose && ws.readyState === WebSocket.OPEN) {
            ws.close();
          } else {
            ws.terminate();
          }
        } catch {
          try {
            ws.terminate();
          } catch {}
        }
        ws = null;
      }
      resolve(ok);
    };

    const timer = setTimeout(() => {
      finish(acceptedAny, true);
    }, timeoutMs);
    timer.unref?.();

    try {
      ws = new WebSocket(relayUrl, {
        handshakeTimeout: Math.min(timeoutMs, 3_500),
        maxPayload: MAX_RELAY_EVENT_BYTES,
      });
    } catch {
      finish(false);
      return;
    }

    ws.on('error', () => {
      finish(acceptedAny, true);
    });

    ws.on('close', () => {
      finish(acceptedAny);
    });

    ws.on('open', () => {
      if (settled || !ws) return;
      try {
        for (const ev of events) {
          ws.send(JSON.stringify(['EVENT', ev]));
        }
      } catch {
        finish(acceptedAny, true);
      }
    });

    ws.on('message', (data, isBinary) => {
      if (settled) return;
      if (isBinary) {
        finish(acceptedAny, true);
        return;
      }
      if (++rxFrames > maxRxFrames) {
        finish(acceptedAny, true);
        return;
      }
      try {
        const text = typeof data === 'string' ? data : data.toString('utf8');
        if (text.length > MAX_RELAY_EVENT_BYTES) {
          finish(acceptedAny, true);
          return;
        }
        const msg = JSON.parse(text) as unknown;
        if (!Array.isArray(msg) || msg[0] !== 'OK' || typeof msg[1] !== 'string') return;
        const evId = msg[1].toLowerCase();
        if (!pendingIds.has(evId)) return;
        if (msg[2] === true) {
          acceptedAny = true;
        }
        pendingIds.delete(evId);
        if (pendingIds.size === 0) {
          finish(acceptedAny);
        }
      } catch {
        // Ignore malformed relay frames
      }
    });
  });
}

export class RelayDiscoveryPublisher {
  private readonly relayUrls: string[];
  private readonly timeoutMs: number;
  private readonly nextCreatedAtFn: () => number;
  private publishChain: Promise<unknown> = Promise.resolve();
  private lastAcceptedRelays = 0;
  private lastPublishedAt: number | null = null;
  private localLastCreatedAt = 0;

  constructor(options?: {
    relayUrls?: readonly string[];
    timeoutMs?: number;
    nextCreatedAt?: () => number;
    allowLoopbackWs?: boolean;
  }) {
    this.relayUrls = normalizeDiscoveryRelays(options?.relayUrls, {
      allowLoopbackWs: options?.allowLoopbackWs,
    });
    this.timeoutMs = options?.timeoutMs ?? DEFAULT_RELAY_TIMEOUT_MS;
    this.nextCreatedAtFn =
      options?.nextCreatedAt ??
      (() => {
        const nowSec = Math.floor(Date.now() / 1000);
        this.localLastCreatedAt = Math.max(nowSec, this.localLastCreatedAt + 1);
        return this.localLastCreatedAt;
      });
  }

  private enqueuePublish<T>(task: () => Promise<T>): Promise<T> {
    const run = this.publishChain.then(task, task);
    this.publishChain = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  isEnabled(): boolean {
    return this.relayUrls.length > 0;
  }

  getRelayUrls(): string[] {
    return [...this.relayUrls];
  }

  getStatus(): RelayPublisherStatus {
    return {
      enabled: this.relayUrls.length > 0,
      configuredRelays: this.relayUrls.length,
      acceptedRelays: this.lastAcceptedRelays,
      lastPublishedAt: this.lastPublishedAt,
    };
  }

  async publishEndpoints(params: {
    remoteUrl: string | null;
    lanUrl?: string | null;
    lanSpkiSha256?: string | null;
    seq: number;
    ts?: number;
    serverIdPriv: crypto.KeyObject;
    serverIdPubSpkiB64: string;
    activeV2Devices: Array<{ deviceId: string; deviceDiscKey: Buffer }>;
    maxDevices?: number;
    locatorKey?: Buffer | null;
    includeLocatorSlot?: boolean;
    masterKey?: Buffer | null;
    keyId?: string | null;
    includeBootstrapSlot?: boolean;
  }): Promise<RelayPublishResult> {
    if (this.relayUrls.length === 0) {
      return { attemptedRelays: 0, acceptedRelays: 0, eventCount: 0 };
    }

    // RT-R1-09: Respect configured maxPairedDevices (up to 20), never hardcoding .slice(0, 3)
    const maxDevices = Math.max(1, Math.min(20, Math.floor(params.maxDevices ?? 20)));
    // Copy sensitive buffers before queuing so caller zeroization cannot race queued publishes
    const devicesCopy = params.activeV2Devices.slice(0, maxDevices).map((d) => ({
      deviceId: d.deviceId,
      deviceDiscKey: Buffer.from(d.deviceDiscKey),
    }));
    const locatorKeyCopy =
      params.includeLocatorSlot && params.locatorKey && params.locatorKey.length === 32
        ? Buffer.from(params.locatorKey)
        : null;
    const masterKeyCopy =
      params.includeBootstrapSlot && params.masterKey && params.masterKey.length === 32 && params.keyId
        ? Buffer.from(params.masterKey)
        : null;
    const keyId = params.keyId ?? null;

    return this.enqueuePublish(async () => {
      const derivedAesKeys: Buffer[] = [];
      try {
        const ts = params.ts ?? Date.now();
        const createdAt = this.nextCreatedAtFn();
        const events: NostrRelayEvent[] = [];

        // 1. Per-device slots (active v2 devices, max 3)
        for (const dev of devicesCopy) {
          if (!dev.deviceId || dev.deviceDiscKey.length !== 32) continue;
          const slot = deriveDeviceRelaySlot(dev.deviceDiscKey, params.serverIdPubSpkiB64, dev.deviceId);
          derivedAesKeys.push(slot.aesKey);
          events.push(
            buildSignedRelayEvent({
              slot,
              seq: params.seq,
              ts,
              createdAt,
              remoteUrl: params.remoteUrl,
              lanUrl: params.lanUrl ?? null,
              lanSpkiSha256: params.lanSpkiSha256 ?? null,
              serverIdPriv: params.serverIdPriv,
            })
          );
        }

        // 2. Password-locator slot (`loc`) — RT-V3-01: strictly omit LAN URL/SPKI!
        if (locatorKeyCopy && params.remoteUrl) {
          const slot = deriveLocatorRelaySlot(locatorKeyCopy, params.serverIdPubSpkiB64);
          derivedAesKeys.push(slot.aesKey);
          events.push(
            buildSignedRelayEvent({
              slot,
              seq: params.seq,
              ts,
              createdAt,
              remoteUrl: params.remoteUrl,
              lanUrl: null,
              lanSpkiSha256: null,
              serverIdPriv: params.serverIdPriv,
            })
          );
        }

        // 3. Bootstrap QR slot (`boot`) when enrollment is open
        if (masterKeyCopy && keyId) {
          const slot = deriveBootstrapRelaySlot(masterKeyCopy, keyId);
          derivedAesKeys.push(slot.aesKey);
          events.push(
            buildSignedRelayEvent({
              slot,
              seq: params.seq,
              ts,
              createdAt,
              remoteUrl: params.remoteUrl,
              lanUrl: params.lanUrl ?? null,
              lanSpkiSha256: params.lanSpkiSha256 ?? null,
              serverIdPriv: params.serverIdPriv,
            })
          );
        }

        if (events.length === 0) {
          return { attemptedRelays: 0, acceptedRelays: 0, eventCount: 0 };
        }

        const results = await Promise.allSettled(
          this.relayUrls.map((url) => publishBatchToSingleRelay(url, events, this.timeoutMs))
        );
        let acceptedRelays = 0;
        for (const r of results) {
          if (r.status === 'fulfilled' && r.value) {
            acceptedRelays++;
          }
        }
        this.lastAcceptedRelays = acceptedRelays;
        if (acceptedRelays > 0) {
          this.lastPublishedAt = Date.now();
        }
        return {
          attemptedRelays: this.relayUrls.length,
          acceptedRelays,
          eventCount: events.length,
        };
      } finally {
        for (const d of devicesCopy) d.deviceDiscKey.fill(0);
        if (locatorKeyCopy) locatorKeyCopy.fill(0);
        if (masterKeyCopy) masterKeyCopy.fill(0);
        for (const k of derivedAesKeys) k.fill(0);
      }
    });
  }
}

function querySingleRelaySlot(
  relayUrl: string,
  slot: DerivedRelaySlot,
  timeoutMs: number,
  verifyOptions?: {
    serverIdPubSpkiB64?: string | null;
    pinnedCustomHost?: string | null;
    requireServerSig?: boolean;
  }
): Promise<VerifiedRelayEndpoint | null> {
  return new Promise<VerifiedRelayEndpoint | null>((resolve) => {
    let settled = false;
    let ws: WebSocket | null = null;
    let best: VerifiedRelayEndpoint | null = null;
    let rxFrames = 0;
    let rxEvents = 0;

    const finish = (hardClose = false) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (ws) {
        try {
          if (!hardClose && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify(['CLOSE', 'r1']));
            ws.close();
          } else {
            ws.terminate();
          }
        } catch {
          try {
            ws.terminate();
          } catch {}
        }
        ws = null;
      }
      resolve(best);
    };

    const timer = setTimeout(() => finish(true), timeoutMs);
    timer.unref?.();

    try {
      ws = new WebSocket(relayUrl, {
        handshakeTimeout: Math.min(timeoutMs, 3_000),
        maxPayload: MAX_RELAY_EVENT_BYTES,
      });
    } catch {
      finish(true);
      return;
    }

    ws.on('error', () => finish(true));
    ws.on('close', () => finish());

    ws.on('open', () => {
      if (settled || !ws) return;
      try {
        ws.send(
          JSON.stringify([
            'REQ',
            'r1',
            {
              kinds: [RELAY_DISCOVERY_KIND],
              authors: [slot.pubKeyHex],
              '#d': [slot.dTagHex],
              limit: 1,
            },
          ])
        );
      } catch {
        finish(true);
      }
    });

    ws.on('message', (data, isBinary) => {
      if (settled) return;
      if (isBinary) {
        finish(true);
        return;
      }
      if (++rxFrames > MAX_RELAY_RX_FRAMES) {
        finish(true);
        return;
      }
      try {
        const text = typeof data === 'string' ? data : data.toString('utf8');
        if (text.length > MAX_RELAY_EVENT_BYTES) {
          finish(true);
          return;
        }
        const msg = JSON.parse(text) as unknown;
        if (!Array.isArray(msg)) return;
        if (msg[0] === 'EOSE' && msg[1] === 'r1') {
          finish();
          return;
        }
        if (msg[0] === 'EVENT' && msg[1] === 'r1' && msg[2] && typeof msg[2] === 'object') {
          if (++rxEvents > MAX_RELAY_EVENTS_PER_CONN) {
            finish(true);
            return;
          }
          const verified = verifyAndDecryptRelayEvent(msg[2] as NostrRelayEvent, slot, verifyOptions);
          if (verified && (!best || verified.seq > best.seq || (verified.seq === best.seq && verified.createdAt > best.createdAt))) {
            best = verified;
          }
          if (rxEvents >= MAX_RELAY_EVENTS_PER_CONN) {
            finish(true);
            return;
          }
        }
      } catch {
        // Ignore malformed relay frames
      }
    });
  });
}

export async function queryRelayDiscoverySlot(
  relayUrls: readonly string[],
  slot: DerivedRelaySlot,
  options?: {
    timeoutMs?: number;
    serverIdPubSpkiB64?: string | null;
    pinnedCustomHost?: string | null;
    requireServerSig?: boolean;
    allowLoopbackWs?: boolean;
  }
): Promise<VerifiedRelayEndpoint | null> {
  const validRelays = normalizeDiscoveryRelays(relayUrls, {
    allowLoopbackWs: options?.allowLoopbackWs,
  });
  if (validRelays.length === 0) return null;
  const timeoutMs = options?.timeoutMs ?? 3_500;
  const results = await Promise.allSettled(
    validRelays.map((url) => querySingleRelaySlot(url, slot, timeoutMs, options))
  );
  let best: VerifiedRelayEndpoint | null = null;
  for (const r of results) {
    if (r.status === 'fulfilled' && r.value) {
      const candidate = r.value;
      if (
        !best ||
        candidate.seq > best.seq ||
        (candidate.seq === best.seq && candidate.createdAt > best.createdAt)
      ) {
        best = candidate;
      }
    }
  }
  return best;
}
