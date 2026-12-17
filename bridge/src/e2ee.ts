import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const EMPTY_SHA256_HEX =
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
export const WS_E2EE_MAX_OUTER_BYTES = 393_216; // 384 KiB (fits Base64url expansion of 256 KiB plaintext)
export const WS_E2EE_MAX_INNER_BYTES = 262_144; // 256 KiB decrypted UTF-8 plaintext envelope cap
export const WS_E2EE_MAX_COUNTER = 0x8000_0000n; // 2^31 frames before mandatory rekey/reconnect
export const AUTH_V3_DEFAULT_KDF_ITER = 600_000;
export const AUTH_V3_MIN_KDF_ITER = 300_000;
export const AUTH_V3_MAX_KDF_ITER = 1_500_000;
export const AUTH_V3_MIN_PASSWORD_LEN = 10;
export const AUTH_V3_MAX_PASSWORD_LEN = 128;

export const ZERO_GIST_ID = '00000000000000000000000000000000';

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

const DPAPI_PROTECT_CMD =
  '$ErrorActionPreference = "Stop"; ' +
  'Add-Type -AssemblyName System.Security; ' +
  '$raw=[Console]::In.ReadToEnd().Trim(); ' +
  '$b=[Convert]::FromBase64String($raw); ' +
  '$e=[System.Security.Cryptography.ProtectedData]::Protect($b,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); ' +
  '[Console]::Out.Write([Convert]::ToBase64String($e))';

const DPAPI_UNPROTECT_CMD =
  '$ErrorActionPreference = "Stop"; ' +
  'Add-Type -AssemblyName System.Security; ' +
  '$raw=[Console]::In.ReadToEnd().Trim(); ' +
  '$b=[Convert]::FromBase64String($raw); ' +
  '$d=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser); ' +
  '[Console]::Out.Write([Convert]::ToBase64String($d))';

const SLEEP_SYNC_ARR = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
  if (ms <= 0) return;
  try {
    Atomics.wait(SLEEP_SYNC_ARR, 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // Fallback busy wait only if Atomics.wait unavailable
    }
  }
}

/**
 * Windows Defender / AV-resilient synchronous rename helper (BRG-22).
 * Retries transient EPERM/EBUSY/EACCES locks briefly before surfacing the error.
 */
export function renameWithRetrySync(srcPath: string, destPath: string, maxAttempts = 5): void {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      fs.renameSync(srcPath, destPath);
      return;
    } catch (err) {
      lastErr = err;
      const code = (err as NodeJS.ErrnoException)?.code;
      if (attempt < maxAttempts && (code === 'EPERM' || code === 'EBUSY' || code === 'EACCES')) {
        sleepSyncMs(attempt * 50);
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

/**
 * Atomically writes a file via temp sibling + AV-resilient rename (FRT-05 / FRT-06 / BRG-22).
 */
export function writeFileAtomicWithRetrySync(
  targetPath: string,
  data: string | Buffer,
  options?: { mode?: number; encoding?: BufferEncoding }
): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  try {
    if (typeof data === 'string') {
      fs.writeFileSync(tmpPath, data, {
        encoding: options?.encoding ?? 'utf8',
        mode: options?.mode,
      });
    } else {
      fs.writeFileSync(tmpPath, data, { mode: options?.mode });
    }
    renameWithRetrySync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

export function dpapiProtectBytes(plain: Buffer): string {
  if (process.platform !== 'win32') {
    throw new Error('Windows DPAPI is only available on win32.');
  }
  let lastErr: unknown;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const out = execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', DPAPI_PROTECT_CMD],
        {
          input: plain.toString('base64'),
          encoding: 'utf8',
          windowsHide: true,
          timeout: 15_000,
        }
      ).trim();
      if (!out) throw new Error('DPAPI Protect returned empty output.');
      return out;
    } catch (err) {
      lastErr = err;
      if (attempt < 2) {
        sleepSyncMs(300);
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

export function dpapiUnprotectBytes(protectedB64: string): Buffer {
  if (process.platform !== 'win32') {
    throw new Error('Windows DPAPI is only available on win32.');
  }
  let lastErr: unknown;
  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const out = execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', DPAPI_UNPROTECT_CMD],
        {
          input: protectedB64.trim(),
          encoding: 'utf8',
          windowsHide: true,
          timeout: 15_000,
        }
      ).trim();
      if (!out) throw new Error('DPAPI Unprotect returned empty output.');
      return Buffer.from(out, 'base64');
    } catch (err) {
      lastErr = err;
      if (attempt < 2) {
        sleepSyncMs(300);
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

export function constantTimeEqualBytes(a: Buffer, b: Buffer): boolean {
  if (a.length !== b.length) {
    crypto.timingSafeEqual(a, Buffer.alloc(a.length));
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

// =========================================================================
// Master Setup Key & Discovery Key Derivations (Frozen v2 Contract)
// =========================================================================

export function deriveMasterKeyId(mk: Buffer): string {
  if (mk.length !== 32) throw new Error('Master key must be 32 bytes.');
  return crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from('arl-v2-keyid|', 'utf8'), mk]))
    .digest('hex')
    .slice(0, 16);
}

export function deriveBootstrapDiscoveryKey(mk: Buffer, gistId: string): Buffer {
  if (mk.length !== 32) throw new Error('Master key must be 32 bytes.');
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      mk,
      Buffer.from('arl-v2-disc', 'utf8'),
      Buffer.from(`boot|${gistId.trim().toLowerCase()}`, 'utf8'),
      32
    )
  );
}

export function deriveEnrollAuthKey(mk: Buffer, keyId: string): Buffer {
  if (mk.length !== 32) throw new Error('Master key must be 32 bytes.');
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      mk,
      Buffer.from('arl-v2-auth', 'utf8'),
      Buffer.from(`enroll|${keyId.trim().toLowerCase()}`, 'utf8'),
      32
    )
  );
}

export function computeBootstrapSlotId(gistId: string, keyId: string): string {
  return crypto
    .createHash('sha256')
    .update(`arl-v2-boot-slot|${gistId.trim().toLowerCase()}|${keyId.trim().toLowerCase()}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
}

export function computeDeviceSlotIdV2(gistId: string, deviceId: string): string {
  return crypto
    .createHash('sha256')
    .update(`arl-v2-dev-slot|${gistId.trim().toLowerCase()}|${deviceId.trim()}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
}

export function deriveDeviceDiscoveryKeyV2(
  deviceDiscKey: Buffer,
  gistId: string,
  deviceId: string
): Buffer {
  if (deviceDiscKey.length !== 32) throw new Error('Device discovery key must be 32 bytes.');
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      deviceDiscKey,
      Buffer.from('arl-v2-dev-disc', 'utf8'),
      Buffer.from(`${gistId.trim().toLowerCase()}|${deviceId.trim()}`, 'utf8'),
      32
    )
  );
}

export interface ParsedSetupUri {
  gistId: string;
  mk: Buffer;
  remoteUrl?: string;
  lanUrl?: string;
  lanSpkiSha256?: string;
  pinnedCustomHost?: string;
}

export function buildSetupUri(
  gistId: string,
  mk: Buffer,
  opts?: {
    remoteUrl?: string | null;
    lanUrl?: string | null;
    lanSpkiSha256?: string | null;
    pinnedCustomHost?: string | null;
  }
): string {
  const cleanGist = gistId.trim().toLowerCase();
  if (!/^[0-9a-f]{16,64}$/.test(cleanGist)) {
    throw new Error('Invalid gistId for ag2:// setup URI.');
  }
  if (mk.length !== 32) throw new Error('Master key must be 32 bytes.');
  const base = `ag2://${cleanGist}/${mk.toString('base64url')}`;
  const params = new URLSearchParams();
  if (opts?.remoteUrl) params.set('u', opts.remoteUrl);
  if (opts?.lanUrl) params.set('lan', opts.lanUrl);
  if (opts?.lanSpkiSha256) params.set('spki', opts.lanSpkiSha256);
  if (opts?.pinnedCustomHost) params.set('host', opts.pinnedCustomHost);
  const qs = params.toString();
  return qs ? `${base}?${qs}` : base;
}

export function parseSetupUri(raw: string): ParsedSetupUri {
  const trimmed = raw.trim();
  if (!trimmed.toLowerCase().startsWith('ag2://')) {
    throw new Error('Setup URI must start with ag2://');
  }
  const rest = trimmed.slice(6);
  const qIdx = rest.indexOf('?');
  const pathPart = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
  const queryPart = qIdx >= 0 ? rest.slice(qIdx + 1) : '';
  const slashIdx = pathPart.indexOf('/');
  if (slashIdx <= 0) throw new Error('Malformed ag2:// URI.');
  const gistId = pathPart.slice(0, slashIdx).trim().toLowerCase();
  const mkB64Url = pathPart.slice(slashIdx + 1).trim();
  if (!/^[0-9a-f]{16,64}$/.test(gistId)) {
    throw new Error('Invalid gistId in ag2:// URI.');
  }
  const mk = Buffer.from(mkB64Url, 'base64url');
  if (mk.length !== 32) {
    throw new Error('Invalid master key length in ag2:// URI.');
  }
  const params = new URLSearchParams(queryPart);
  return {
    gistId,
    mk,
    remoteUrl: params.get('u') || undefined,
    lanUrl: params.get('lan') || undefined,
    lanSpkiSha256: params.get('spki') || undefined,
    pinnedCustomHost: params.get('host') || undefined,
  };
}

export interface LocatorUriPayloadV3 {
  v: 3;
  gistId: string;
  gistOwner: string;
  kLoc: string;
  serverIdPub: string;
  u?: string;
}

const GITHUB_USERNAME_REGEX = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;

export function isValidGistOwner(rawOwner: string): boolean {
  if (rawOwner === '') return true;
  return GITHUB_USERNAME_REGEX.test(rawOwner);
}

export function isSyntheticZeroGistId(gistId: string): boolean {
  return gistId.trim().toLowerCase() === ZERO_GIST_ID;
}

function isValidLocatorGistId(cleanGist: string): boolean {
  if (cleanGist === ZERO_GIST_ID) return true;
  return /^[0-9a-f]{16,64}$/.test(cleanGist) && !/^0+$/.test(cleanGist);
}

function normalizeOptionalLocatorRemoteUrl(raw?: string | null): string | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return undefined;
  try {
    const u = new URL(trimmed);
    if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) return undefined;
    if (u.pathname && u.pathname !== '/') return undefined;
    return `https://${u.hostname.toLowerCase()}${u.port && u.port !== '443' ? `:${u.port}` : ''}`;
  } catch {
    return undefined;
  }
}

/**
 * Encodes a v3 public/locator discovery tuple as `arl-loc://<base64url-json>`.
 * Strictly excludes passwords, device tokens, master keys, and private keys.
 * v1.0.8: Allows `ZERO_GIST_ID` (`0000...0000`) for built-in relay discovery without GitHub Gist,
 * with optional direct remote URL hint `u`.
 */
export function buildLocatorUriV3(params: {
  gistId: string;
  gistOwner?: string | null;
  kLoc: Buffer | string;
  serverIdPub: string;
  remoteUrl?: string | null;
}): string {
  const cleanGist = params.gistId.trim().toLowerCase();
  if (!isValidLocatorGistId(cleanGist)) {
    throw new Error('Invalid gistId for arl-loc:// locator URI.');
  }
  const kLocBuf = typeof params.kLoc === 'string' ? Buffer.from(params.kLoc.trim(), 'base64url') : params.kLoc;
  if (kLocBuf.length !== 32) {
    throw new Error('Locator key kLoc must be 32 bytes.');
  }
  const serverIdPub = params.serverIdPub.trim();
  validateEcP256SpkiPublicKey(serverIdPub);
  const gistOwner = typeof params.gistOwner === 'string' ? params.gistOwner.trim() : '';
  if (!isValidGistOwner(gistOwner)) {
    throw new Error('Invalid gistOwner for arl-loc:// locator URI.');
  }
  const cleanRemoteUrl = normalizeOptionalLocatorRemoteUrl(params.remoteUrl);
  const payload: LocatorUriPayloadV3 = {
    v: 3,
    gistId: cleanGist,
    gistOwner: cleanGist === ZERO_GIST_ID ? '' : gistOwner,
    kLoc: kLocBuf.toString('base64url'),
    serverIdPub,
    ...(cleanRemoteUrl ? { u: cleanRemoteUrl } : {}),
  };
  return `arl-loc://${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')}`;
}

export function parseLocatorUriV3(raw: string): LocatorUriPayloadV3 {
  const trimmed = raw.trim();
  if (!trimmed.toLowerCase().startsWith('arl-loc://')) {
    throw new Error('Locator URI must start with arl-loc://');
  }
  const rest = trimmed.slice('arl-loc://'.length).trim();
  if (!rest) {
    throw new Error('Empty arl-loc:// payload.');
  }

  // Support path form: arl-loc://<gistId>/<kLoc>?pub=<serverIdPub>[&u=<remoteUrl>][&owner=<gistOwner>]
  const qIdx = rest.indexOf('?');
  const headPart = qIdx >= 0 ? rest.slice(0, qIdx).trim() : rest;
  const queryPart = qIdx >= 0 ? rest.slice(qIdx + 1) : '';
  const queryParams = new URLSearchParams(queryPart);

  if (headPart.includes('/')) {
    const slashIdx = headPart.indexOf('/');
    const cleanGist = headPart.slice(0, slashIdx).trim().toLowerCase();
    const kLoc = headPart.slice(slashIdx + 1).trim();
    const serverIdPub = (queryParams.get('pub') || '').trim();
    const gistOwner = (queryParams.get('owner') || '').trim();
    const u = normalizeOptionalLocatorRemoteUrl(queryParams.get('u'));
    if (!isValidLocatorGistId(cleanGist)) {
      throw new Error('Invalid gistId in arl-loc:// URI.');
    }
    const kLocBuf = Buffer.from(kLoc, 'base64url');
    if (kLocBuf.length !== 32) {
      throw new Error('Invalid kLoc length in arl-loc:// URI.');
    }
    validateEcP256SpkiPublicKey(serverIdPub);
    if (!isValidGistOwner(gistOwner)) {
      throw new Error('Invalid gistOwner in arl-loc:// URI.');
    }
    return {
      v: 3,
      gistId: cleanGist,
      gistOwner: cleanGist === ZERO_GIST_ID ? '' : gistOwner,
      kLoc,
      serverIdPub,
      ...(u ? { u } : {}),
    };
  }

  const parsed = JSON.parse(Buffer.from(headPart, 'base64url').toString('utf8')) as Partial<LocatorUriPayloadV3>;
  if (parsed.v !== 3 || typeof parsed.gistId !== 'string' || typeof parsed.kLoc !== 'string' || typeof parsed.serverIdPub !== 'string') {
    throw new Error('Invalid arl-loc:// JSON schema.');
  }
  const cleanGist = parsed.gistId.trim().toLowerCase();
  if (!isValidLocatorGistId(cleanGist)) {
    throw new Error('Invalid gistId in arl-loc:// URI.');
  }
  const kLocBuf = Buffer.from(parsed.kLoc.trim(), 'base64url');
  if (kLocBuf.length !== 32) {
    throw new Error('Invalid kLoc length in arl-loc:// URI.');
  }
  validateEcP256SpkiPublicKey(parsed.serverIdPub);
  const gistOwner = typeof parsed.gistOwner === 'string' ? parsed.gistOwner.trim() : '';
  if (!isValidGistOwner(gistOwner)) {
    throw new Error('Invalid gistOwner in arl-loc:// URI.');
  }
  const u = normalizeOptionalLocatorRemoteUrl(
    typeof parsed.u === 'string' ? parsed.u : queryParams.get('u')
  );
  return {
    v: 3,
    gistId: cleanGist,
    gistOwner: cleanGist === ZERO_GIST_ID ? '' : gistOwner,
    kLoc: parsed.kLoc.trim(),
    serverIdPub: parsed.serverIdPub.trim(),
    ...(u ? { u } : {}),
  };
}

// =========================================================================
// X25519 Ephemeral Key Exchange Helpers (RFC 7748)
// =========================================================================

export function generateX25519Keypair(): {
  priv: crypto.KeyObject;
  pubRaw: Buffer;
  pubB64Url: string;
} {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const pubRaw = Buffer.from(spkiDer.subarray(spkiDer.length - 32));
  return { priv: privateKey, pubRaw, pubB64Url: pubRaw.toString('base64url') };
}

export function importX25519PrivateKeyRaw(raw32: Buffer): crypto.KeyObject {
  if (raw32.length !== 32) throw new Error('X25519 private key must be 32 bytes.');
  return crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, raw32]),
    format: 'der',
    type: 'pkcs8',
  });
}

export function exportX25519PublicKeyRaw(priv: crypto.KeyObject): Buffer {
  const pub = crypto.createPublicKey(priv);
  const der = pub.export({ type: 'spki', format: 'der' });
  return Buffer.from(der.subarray(der.length - 32));
}

export function computeX25519SharedSecret(priv: crypto.KeyObject, peerPubRaw: Buffer): Buffer {
  if (peerPubRaw.length !== 32) {
    throw new Error('Peer X25519 public key must be 32 bytes.');
  }
  const peerKey = crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, peerPubRaw]),
    format: 'der',
    type: 'spki',
  });
  const secret = crypto.diffieHellman({ privateKey: priv, publicKey: peerKey });
  let nonZero = 0;
  for (const byte of secret) nonZero |= byte;
  if (nonZero === 0) {
    throw new Error('Rejected all-zero X25519 shared secret.');
  }
  return secret;
}

// =========================================================================
// 2-RTT Zero-Exposure Enrollment Crypto (Frozen v2 Contract)
// =========================================================================

export function computeEnrollInitTag(
  kAuth: Buffer,
  keyId: string,
  cPubB64Url: string,
  clientNonceB64Url: string,
  ts: number
): string {
  return crypto
    .createHmac('sha256', kAuth)
    .update(`init|${keyId}|${cPubB64Url}|${clientNonceB64Url}|${ts}`, 'utf8')
    .digest('base64url');
}

export function buildEnrollTranscript(params: {
  keyId: string;
  cPub: string;
  sPub: string;
  clientNonce: string;
  serverNonce: string;
}): string {
  return `arl-enroll-v2|${params.keyId}|${params.cPub}|${params.sPub}|${params.clientNonce}|${params.serverNonce}`;
}

export interface EnrollSessionKeys {
  transcript: string;
  kS2C: Buffer;
  kC2S: Buffer;
  kWrap: Buffer;
}

export function deriveEnrollSessionKeys(
  dh: Buffer,
  mk: Buffer,
  transcript: string
): EnrollSessionKeys {
  const salt = crypto.createHash('sha256').update(transcript, 'utf8').digest();
  const ikm = Buffer.concat([dh, mk]);
  const kS2C = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('srv-proof', 'utf8'), 32));
  const kC2S = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, Buffer.from('cli-proof', 'utf8'), 32));
  const kWrap = Buffer.from(
    crypto.hkdfSync('sha256', ikm, salt, Buffer.from('wrap-aes256gcm', 'utf8'), 32)
  );
  ikm.fill(0);
  return { transcript, kS2C, kC2S, kWrap };
}

export function computeEnrollServerProof(kS2C: Buffer, transcript: string): string {
  return crypto
    .createHmac('sha256', kS2C)
    .update(`srv|${transcript}`, 'utf8')
    .digest('base64url');
}

export function computeEnrollClientProof(
  kC2S: Buffer,
  transcript: string,
  ivB64Url: string,
  ctB64Url: string
): string {
  return crypto
    .createHmac('sha256', kC2S)
    .update(`cli|${transcript}|${ivB64Url}|${ctB64Url}`, 'utf8')
    .digest('base64url');
}

export function encryptAes256GcmB64Url(
  key: Buffer,
  plaintextUtf8: string,
  aadUtf8: string,
  explicitIv?: Buffer
): { iv: string; ct: string } {
  const iv = explicitIv ?? crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aadUtf8, 'utf8'));
  const enc = Buffer.concat([cipher.update(Buffer.from(plaintextUtf8, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: iv.toString('base64url'),
    ct: Buffer.concat([enc, tag]).toString('base64url'),
  };
}

export function decryptAes256GcmB64Url(
  key: Buffer,
  ivB64Url: string,
  ctB64Url: string,
  aadUtf8: string
): string {
  const iv = Buffer.from(ivB64Url, 'base64url');
  const combined = Buffer.from(ctB64Url, 'base64url');
  if (iv.length !== 12 || combined.length < 16) {
    throw new Error('Invalid AES-GCM envelope.');
  }
  const ciphertext = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(aadUtf8, 'utf8'));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return plain.toString('utf8');
}

// =========================================================================
// ARL2 Per-Request ECDSA P-256 Proof-of-Possession (Frozen v2 Contract)
// =========================================================================

export interface ParsedArl2Header {
  deviceId: string;
  tsMs: number;
  nonce: string;
  sigDer: Buffer;
}

export function parseArl2AuthorizationHeader(header: string | undefined): ParsedArl2Header | null {
  if (!header || typeof header !== 'string') return null;
  const match = header.match(/^ARL2\s+([A-Za-z0-9_-]{6,64})\.(\d{10,16})\.([A-Za-z0-9_-]{8,64})\.([A-Za-z0-9_-]{40,140})$/);
  if (!match) return null;
  const tsMs = Number(match[2]);
  if (!Number.isSafeInteger(tsMs) || tsMs <= 0) return null;
  const sigDer = Buffer.from(match[4], 'base64url');
  if (sigDer.length < 32 || sigDer.length > 104) return null;
  return {
    deviceId: match[1],
    tsMs,
    nonce: match[3],
    sigDer,
  };
}

export function buildArl2CanonicalString(params: {
  method: string;
  pathname: string;
  rawQuery: string;
  host: string;
  tsMs: number;
  nonce: string;
  contentSha256: string;
}): string {
  return [
    'ARL2',
    params.method.trim().toUpperCase(),
    params.pathname,
    params.rawQuery,
    params.host.trim().toLowerCase(),
    String(params.tsMs),
    params.nonce,
    params.contentSha256.trim().toLowerCase(),
  ].join('|');
}

export function validateEcP256SpkiPublicKey(spkiB64: string): crypto.KeyObject {
  const der = Buffer.from(spkiB64.trim(), 'base64');
  if (der.length < 64 || der.length > 160) {
    throw new Error('Invalid EC P-256 SPKI length.');
  }
  const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ec') {
    throw new Error('Device public key must be EC.');
  }
  const details = key.asymmetricKeyDetails;
  if (details?.namedCurve !== 'prime256v1' && details?.namedCurve !== 'P-256') {
    throw new Error(`Unsupported EC curve: ${details?.namedCurve ?? 'unknown'}`);
  }
  return key;
}

export function verifyArl2Signature(
  devicePubKey: string | crypto.KeyObject,
  canonical: string,
  sigDer: Buffer
): boolean {
  try {
    const pub =
      typeof devicePubKey === 'string'
        ? validateEcP256SpkiPublicKey(devicePubKey)
        : devicePubKey;
    return crypto.verify('sha256', Buffer.from(canonical, 'utf8'), pub, sigDer);
  } catch {
    return false;
  }
}

export function signArl2Header(
  deviceId: string,
  devicePrivKey: crypto.KeyObject,
  params: {
    method: string;
    pathname: string;
    rawQuery?: string;
    host: string;
    tsMs?: number;
    nonce?: string;
    contentSha256?: string;
  }
): { authorization: string; tsMs: number; nonce: string; contentSha256: string } {
  const tsMs = params.tsMs ?? Date.now();
  const nonce = params.nonce ?? crypto.randomBytes(16).toString('base64url');
  const contentSha256 = params.contentSha256 ?? EMPTY_SHA256_HEX;
  const canonical = buildArl2CanonicalString({
    method: params.method,
    pathname: params.pathname,
    rawQuery: params.rawQuery ?? '',
    host: params.host,
    tsMs,
    nonce,
    contentSha256,
  });
  const sig = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), devicePrivKey);
  return {
    authorization: `ARL2 ${deviceId}.${tsMs}.${nonce}.${sig.toString('base64url')}`,
    tsMs,
    nonce,
    contentSha256,
  };
}

// =========================================================================
// Phase-1 Mandatory WebSocket E2EE (`e2ee_v2`) Session State Machine
// =========================================================================

export interface WsE2eeClientHello {
  type: 'e2ee.client_hello';
  v: 2;
  cPub: string;
  cNonce: string;
  sig: string;
}

export interface WsE2eeServerHello {
  type: 'e2ee.server_hello';
  v: 2;
  sPub: string;
  sNonce: string;
  sig: string;
}

export interface WsE2eeDerivedKeys {
  sessionHash: Buffer;
  kC2S: Buffer;
  ivPreC2S: Buffer;
  kS2C: Buffer;
  ivPreS2C: Buffer;
}

export function buildWsE2eeTranscript(params: {
  deviceId: string;
  upgradeNonce: string;
  cPub: string;
  sPub: string;
  cNonce: string;
  sNonce: string;
}): string {
  return `arl-ws-e2ee-v2|${params.deviceId}|${params.upgradeNonce}|${params.cPub}|${params.sPub}|${params.cNonce}|${params.sNonce}`;
}

export function deriveWsE2eeKeys(wsDH: Buffer, wsTranscript: string): WsE2eeDerivedKeys {
  const sessionHash = crypto.createHash('sha256').update(wsTranscript, 'utf8').digest();
  const kC2S = Buffer.from(
    crypto.hkdfSync('sha256', wsDH, sessionHash, Buffer.from('c2s-aes256gcm', 'utf8'), 32)
  );
  const ivPreC2S = Buffer.from(
    crypto.hkdfSync('sha256', wsDH, sessionHash, Buffer.from('c2s-iv-prefix', 'utf8'), 4)
  );
  const kS2C = Buffer.from(
    crypto.hkdfSync('sha256', wsDH, sessionHash, Buffer.from('s2c-aes256gcm', 'utf8'), 32)
  );
  const ivPreS2C = Buffer.from(
    crypto.hkdfSync('sha256', wsDH, sessionHash, Buffer.from('s2c-iv-prefix', 'utf8'), 4)
  );
  return { sessionHash, kC2S, ivPreC2S, kS2C, ivPreS2C };
}

export class WsE2eeChannel {
  private txCounter = 0n;
  private expectedRxCounter = 0n;
  private readonly txKey: Buffer;
  private readonly txIvPrefix: Buffer;
  private readonly txDir: 'c2s' | 's2c';
  private readonly rxKey: Buffer;
  private readonly rxIvPrefix: Buffer;
  private readonly rxDir: 'c2s' | 's2c';
  private readonly sessionHash: Buffer;

  constructor(role: 'server' | 'client', keys: WsE2eeDerivedKeys) {
    this.sessionHash = Buffer.from(keys.sessionHash);
    if (role === 'server') {
      this.txKey = Buffer.from(keys.kS2C);
      this.txIvPrefix = Buffer.from(keys.ivPreS2C);
      this.txDir = 's2c';
      this.rxKey = Buffer.from(keys.kC2S);
      this.rxIvPrefix = Buffer.from(keys.ivPreC2S);
      this.rxDir = 'c2s';
    } else {
      this.txKey = Buffer.from(keys.kC2S);
      this.txIvPrefix = Buffer.from(keys.ivPreC2S);
      this.txDir = 'c2s';
      this.rxKey = Buffer.from(keys.kS2C);
      this.rxIvPrefix = Buffer.from(keys.ivPreS2C);
      this.rxDir = 's2c';
    }
  }

  encryptFrame(plaintextUtf8: string): string {
    const plainBytes = Buffer.from(plaintextUtf8, 'utf8');
    if (plainBytes.length > WS_E2EE_MAX_INNER_BYTES) {
      throw new Error(`Plaintext WS frame exceeds ${WS_E2EE_MAX_INNER_BYTES} bytes.`);
    }
    if (this.txCounter >= WS_E2EE_MAX_COUNTER) {
      throw new Error('WS E2EE frame counter limit reached; rekey required.');
    }
    const n = this.txCounter;
    this.txCounter += 1n;

    const iv = Buffer.alloc(12);
    this.txIvPrefix.copy(iv, 0);
    iv.writeBigUInt64BE(n, 4);

    const aad = Buffer.concat([
      Buffer.from(`arl-ws-frame-v2|${this.txDir}|${n.toString()}|`, 'utf8'),
      this.sessionHash,
    ]);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.txKey, iv);
    cipher.setAAD(aad);
    const enc = Buffer.concat([cipher.update(plainBytes), cipher.final(), cipher.getAuthTag()]);
    return JSON.stringify({
      type: 'e2ee.frame',
      n: Number(n),
      ct: enc.toString('base64url'),
    });
  }

  decryptFrame(rawWireJson: string): string {
    if (Buffer.byteLength(rawWireJson, 'utf8') > WS_E2EE_MAX_OUTER_BYTES) {
      throw new Error('Outer WS E2EE frame exceeds 384 KiB cap.');
    }
    let parsed: { type?: unknown; n?: unknown; ct?: unknown };
    try {
      parsed = JSON.parse(rawWireJson) as { type?: unknown; n?: unknown; ct?: unknown };
    } catch {
      throw new Error('Malformed E2EE frame JSON.');
    }
    if (parsed.type !== 'e2ee.frame' || typeof parsed.n !== 'number' || typeof parsed.ct !== 'string') {
      throw new Error('Non-E2EE or malformed frame rejected on E2EE session.');
    }
    if (!Number.isSafeInteger(parsed.n) || parsed.n < 0) {
      throw new Error('Invalid E2EE frame counter.');
    }
    const nBig = BigInt(parsed.n);
    if (nBig !== this.expectedRxCounter) {
      throw new Error(
        `Strict E2EE counter mismatch: expected ${this.expectedRxCounter.toString()}, got ${nBig.toString()}.`
      );
    }

    const combined = Buffer.from(parsed.ct, 'base64url');
    if (combined.length < 16) {
      throw new Error('Truncated E2EE ciphertext.');
    }
    const ciphertext = combined.subarray(0, combined.length - 16);
    const tag = combined.subarray(combined.length - 16);

    const iv = Buffer.alloc(12);
    this.rxIvPrefix.copy(iv, 0);
    iv.writeBigUInt64BE(nBig, 4);

    const aad = Buffer.concat([
      Buffer.from(`arl-ws-frame-v2|${this.rxDir}|${nBig.toString()}|`, 'utf8'),
      this.sessionHash,
    ]);
    const decipher = crypto.createDecipheriv('aes-256-gcm', this.rxKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    if (plain.length > WS_E2EE_MAX_INNER_BYTES) {
      throw new Error(`Decrypted WS frame exceeds ${WS_E2EE_MAX_INNER_BYTES} bytes.`);
    }
    this.expectedRxCounter += 1n;
    return plain.toString('utf8');
  }

  destroy(): void {
    this.txKey.fill(0);
    this.rxKey.fill(0);
    this.txIvPrefix.fill(0);
    this.rxIvPrefix.fill(0);
    this.sessionHash.fill(0);
  }
}

export function serverCompleteWsE2eeHandshake(
  rawClientHello: string,
  params: {
    deviceId: string;
    devicePubKeySpkiB64: string;
    upgradeNonce: string;
    serverIdPriv: crypto.KeyObject;
  }
): { serverHello: WsE2eeServerHello; channel: WsE2eeChannel } {
  let msg: Partial<WsE2eeClientHello>;
  try {
    msg = JSON.parse(rawClientHello) as Partial<WsE2eeClientHello>;
  } catch {
    throw new Error('Malformed e2ee.client_hello JSON.');
  }
  if (
    msg.type !== 'e2ee.client_hello' ||
    msg.v !== 2 ||
    typeof msg.cPub !== 'string' ||
    typeof msg.cNonce !== 'string' ||
    typeof msg.sig !== 'string'
  ) {
    throw new Error('Expected e2ee.client_hello v2.');
  }
  const cPubRaw = Buffer.from(msg.cPub, 'base64url');
  const cNonceRaw = Buffer.from(msg.cNonce, 'base64url');
  const cSigDer = Buffer.from(msg.sig, 'base64url');
  if (cPubRaw.length !== 32 || cNonceRaw.length < 12 || cNonceRaw.length > 32) {
    throw new Error('Invalid e2ee.client_hello key/nonce size.');
  }

  const cliSigned = `arl-ws-e2ee-v2-cli|${params.deviceId}|${msg.cPub}|${msg.cNonce}|${params.upgradeNonce}`;
  if (!verifyArl2Signature(params.devicePubKeySpkiB64, cliSigned, cSigDer)) {
    throw new Error('Invalid client ECDSA signature in e2ee.client_hello.');
  }

  const sEph = generateX25519Keypair();
  const sNonce = crypto.randomBytes(16).toString('base64url');
  const wsDH = computeX25519SharedSecret(sEph.priv, cPubRaw);
  const wsTranscript = buildWsE2eeTranscript({
    deviceId: params.deviceId,
    upgradeNonce: params.upgradeNonce,
    cPub: msg.cPub,
    sPub: sEph.pubB64Url,
    cNonce: msg.cNonce,
    sNonce,
  });
  const sSig = crypto
    .sign('sha256', Buffer.from(`arl-ws-e2ee-v2-srv|${wsTranscript}`, 'utf8'), params.serverIdPriv)
    .toString('base64url');

  const keys = deriveWsE2eeKeys(wsDH, wsTranscript);
  wsDH.fill(0);

  return {
    serverHello: {
      type: 'e2ee.server_hello',
      v: 2,
      sPub: sEph.pubB64Url,
      sNonce,
      sig: sSig,
    },
    channel: new WsE2eeChannel('server', keys),
  };
}

export function clientStartWsE2eeHandshake(params: {
  deviceId: string;
  devicePrivKey: crypto.KeyObject;
  upgradeNonce: string;
}): {
  clientHello: WsE2eeClientHello;
  complete: (rawServerHello: string, pinnedServerIdPubB64: string) => WsE2eeChannel;
} {
  const cEph = generateX25519Keypair();
  const cNonce = crypto.randomBytes(16).toString('base64url');
  const cliSigned = `arl-ws-e2ee-v2-cli|${params.deviceId}|${cEph.pubB64Url}|${cNonce}|${params.upgradeNonce}`;
  const sig = crypto
    .sign('sha256', Buffer.from(cliSigned, 'utf8'), params.devicePrivKey)
    .toString('base64url');

  return {
    clientHello: {
      type: 'e2ee.client_hello',
      v: 2,
      cPub: cEph.pubB64Url,
      cNonce,
      sig,
    },
    complete: (rawServerHello: string, pinnedServerIdPubB64: string): WsE2eeChannel => {
      const srv = JSON.parse(rawServerHello) as Partial<WsE2eeServerHello>;
      if (
        srv.type !== 'e2ee.server_hello' ||
        srv.v !== 2 ||
        typeof srv.sPub !== 'string' ||
        typeof srv.sNonce !== 'string' ||
        typeof srv.sig !== 'string'
      ) {
        throw new Error('Expected e2ee.server_hello v2.');
      }
      const wsTranscript = buildWsE2eeTranscript({
        deviceId: params.deviceId,
        upgradeNonce: params.upgradeNonce,
        cPub: cEph.pubB64Url,
        sPub: srv.sPub,
        cNonce,
        sNonce: srv.sNonce,
      });
      const srvSigDer = Buffer.from(srv.sig, 'base64url');
      if (!verifyArl2Signature(pinnedServerIdPubB64, `arl-ws-e2ee-v2-srv|${wsTranscript}`, srvSigDer)) {
        throw new Error('Server identity signature mismatch in e2ee.server_hello.');
      }
      const sPubRaw = Buffer.from(srv.sPub, 'base64url');
      const wsDH = computeX25519SharedSecret(cEph.priv, sPubRaw);
      const keys = deriveWsE2eeKeys(wsDH, wsTranscript);
      wsDH.fill(0);
      return new WsE2eeChannel('client', keys);
    },
  };
}

// =========================================================================
// v0.3.0 Zero-QR Autonomous Password Auth (`auth_v3`, Frozen Contract)
// =========================================================================

const COMMON_WEAK_PASSWORDS = new Set([
  'password123',
  'password1234',
  'qwerty1234',
  'qwerty12345',
  'qwertyuiop',
  'qwertyuiop1',
  '1234567890',
  '0987654321',
  '12345678901',
  '123456789012',
  'abcdefghij',
  'abcdefghijk',
  'antigravity',
  'antigravity1',
  'antigravity123',
  'antigravity2025',
  'antigravity2026',
  'administrator',
  'admin12345',
  'admin123456',
  'letmein123',
  'welcome123',
  'iloveyou123',
  'passw0rd12',
  'p@ssw0rd12',
  'parol12345',
  'пароль1234',
  'пароль12345',
  'йцукенгшщз',
  'йцукен1234',
  'йцукен12345',
  'привет1234',
  'привет12345',
  'мойпароль1',
  'суперпароль',
]);

export type PasswordStrengthResult =
  | { ok: true }
  | { ok: false; code: string; messageRu: string; messageEn: string };

/**
 * Enforces RT-V3-02 password strength policy:
 * - Minimum 10 characters, max 128 characters
 * - Rejects whitespace-only, numeric-only PINs, single-character repeats, low-diversity patterns,
 *   obvious keyboard/alphabet runs, and common weak passwords.
 */
export function validateAccessPasswordStrength(password: string): PasswordStrengthResult {
  if (typeof password !== 'string') {
    return {
      ok: false,
      code: 'WEAK_PASSWORD',
      messageRu: 'Пароль должен быть строкой длиной не менее 10 символов.',
      messageEn: 'Password must be a string of at least 10 characters.',
    };
  }
  if (password.length < AUTH_V3_MIN_PASSWORD_LEN) {
    return {
      ok: false,
      code: 'PASSWORD_TOO_SHORT',
      messageRu: `Пароль слишком короткий: нужно минимум ${AUTH_V3_MIN_PASSWORD_LEN} символов (сейчас ${password.length}).`,
      messageEn: `Password must be at least ${AUTH_V3_MIN_PASSWORD_LEN} characters.`,
    };
  }
  if (password.length > AUTH_V3_MAX_PASSWORD_LEN) {
    return {
      ok: false,
      code: 'PASSWORD_TOO_LONG',
      messageRu: `Пароль слишком длинный (максимум ${AUTH_V3_MAX_PASSWORD_LEN} символов).`,
      messageEn: `Password must be at most ${AUTH_V3_MAX_PASSWORD_LEN} characters.`,
    };
  }
  if (password.trim().length === 0) {
    return {
      ok: false,
      code: 'WEAK_PASSWORD',
      messageRu: 'Пароль не может состоять только из пробелов.',
      messageEn: 'Password cannot be whitespace only.',
    };
  }
  if (/^\d+$/.test(password.trim())) {
    return {
      ok: false,
      code: 'NUMERIC_ONLY_PASSWORD',
      messageRu: 'Пароль не может состоять только из цифр. Добавьте буквы или символы.',
      messageEn: 'Numeric-only passwords and PINs are rejected.',
    };
  }
  if (/^(.)\1+$/.test(password)) {
    return {
      ok: false,
      code: 'REPEATED_CHAR_PASSWORD',
      messageRu: 'Пароль не может состоять из одного повторяющегося символа.',
      messageEn: 'Repeated single-character passwords are rejected.',
    };
  }
  const uniqueChars = new Set([...password]);
  if (uniqueChars.size < 4) {
    return {
      ok: false,
      code: 'LOW_ENTROPY_PASSWORD',
      messageRu: 'Пароль слишком однообразный — используйте минимум 4 разных символа.',
      messageEn: 'Password must contain at least 4 distinct characters.',
    };
  }
  const normalized = password.trim().toLowerCase();
  const compact = normalized.replace(/[\s_-]+/g, '');
  if (COMMON_WEAK_PASSWORDS.has(normalized) || COMMON_WEAK_PASSWORDS.has(compact)) {
    return {
      ok: false,
      code: 'COMMON_PASSWORD',
      messageRu: 'Этот пароль слишком распространённый. Придумайте уникальную фразу (например, из 2–3 слов и цифр).',
      messageEn: 'Common weak passwords are rejected.',
    };
  }
  const seqRuns = [
    '01234567890',
    '98765432109',
    'abcdefghijklmnopqrstuvwxyz',
    'qwertyuiopasdfghjklzxcvbnm',
    'йцукенгшщзхъфывапролджэячсмитьбю',
    'абвгдеёжзийклмнопрстуфхцчшщъыьэюя',
  ];
  if (seqRuns.some((run) => run.includes(compact))) {
    return {
      ok: false,
      code: 'SEQUENTIAL_PASSWORD',
      messageRu: 'Пароль не должен быть простой последовательностью букв или клавиш.',
      messageEn: 'Sequential keyboard or alphabetical passwords are rejected.',
    };
  }
  return { ok: true };
}

export function computeLocatorSlotIdV3(gistId: string): string {
  return crypto
    .createHash('sha256')
    .update(`arl-v3-loc-slot|${gistId.trim().toLowerCase()}`, 'utf8')
    .digest('hex')
    .slice(0, 16);
}

export function deriveLocatorDiscoveryKeyV3(kLoc: Buffer, gistId: string): Buffer {
  if (kLoc.length !== 32) throw new Error('Locator key must be 32 bytes.');
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      kLoc,
      Buffer.from('arl-v3-loc', 'utf8'),
      Buffer.from(`loc|${gistId.trim().toLowerCase()}`, 'utf8'),
      32
    )
  );
}

export function deriveLoginGateKeyV3(kLoc: Buffer, gistId: string): Buffer {
  if (kLoc.length !== 32) throw new Error('Locator key must be 32 bytes.');
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      kLoc,
      Buffer.from('arl-v3-gate', 'utf8'),
      Buffer.from(`login-init|${gistId.trim().toLowerCase()}`, 'utf8'),
      32
    )
  );
}

export function computeLoginAppGateV3(
  kGate: Buffer,
  cPubB64Url: string,
  clientNonceB64Url: string,
  ts: number
): string {
  return crypto
    .createHmac('sha256', kGate)
    .update(`arl-login-v3-init|${cPubB64Url}|${clientNonceB64Url}|${ts}`, 'utf8')
    .digest('base64url');
}

export function buildLoginTranscriptV3(params: {
  challengeId: string;
  cPub: string;
  sPub: string;
  clientNonce: string;
  serverNonce: string;
  kdfSalt: string;
  kdfIter: number;
}): string {
  return [
    'arl-login-v3',
    params.challengeId,
    params.cPub,
    params.sPub,
    params.clientNonce,
    params.serverNonce,
    params.kdfSalt,
    String(params.kdfIter),
  ].join('|');
}

export function signLoginServerTranscriptV3(
  serverIdPriv: crypto.KeyObject,
  loginTranscript: string
): string {
  return crypto
    .sign('sha256', Buffer.from(`arl-login-v3-srv|${loginTranscript}`, 'utf8'), serverIdPriv)
    .toString('base64url');
}

export function verifyLoginServerSigV3(
  serverIdPubSpkiB64: string,
  loginTranscript: string,
  serverSigB64Url: string
): boolean {
  try {
    const sigDer = Buffer.from(serverSigB64Url, 'base64url');
    return verifyArl2Signature(serverIdPubSpkiB64, `arl-login-v3-srv|${loginTranscript}`, sigDer);
  } catch {
    return false;
  }
}

export function derivePasswordKeyV3(
  password: string,
  kdfSaltB64Url: string,
  kdfIter = AUTH_V3_DEFAULT_KDF_ITER
): Buffer {
  const salt = Buffer.from(kdfSaltB64Url, 'base64url');
  if (salt.length < 16 || salt.length > 64) {
    throw new Error('Invalid PBKDF2 salt length.');
  }
  if (!Number.isSafeInteger(kdfIter) || kdfIter < AUTH_V3_MIN_KDF_ITER || kdfIter > AUTH_V3_MAX_KDF_ITER) {
    throw new Error(`Invalid PBKDF2 iteration count: ${kdfIter}`);
  }
  return crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, kdfIter, 32, 'sha256');
}

export function deriveLoginReqWrapKeyV3(dh: Buffer, loginTranscript: string): Buffer {
  if (dh.length !== 32) throw new Error('DH shared secret must be 32 bytes.');
  const salt = crypto.createHash('sha256').update(loginTranscript, 'utf8').digest();
  return Buffer.from(
    crypto.hkdfSync('sha256', dh, salt, Buffer.from('login-req-aes256gcm', 'utf8'), 32)
  );
}

export function computeLoginPwdProofV3(
  pwdKey: Buffer,
  loginTranscript: string,
  dh: Buffer
): string {
  if (pwdKey.length !== 32 || dh.length !== 32) {
    throw new Error('pwdKey and dh must be 32 bytes.');
  }
  return crypto
    .createHmac('sha256', pwdKey)
    .update(`arl-login-v3-pwd|${loginTranscript}|${dh.toString('base64url')}`, 'utf8')
    .digest('base64url');
}

/**
 * RT-V3-02: Hybrid key mixing binds response decryption to BOTH ephemeral X25519 DH and PBKDF2 pwdKey.
 */
export function deriveLoginRespWrapKeyV3(
  dh: Buffer,
  pwdKey: Buffer,
  loginTranscript: string
): Buffer {
  if (dh.length !== 32 || pwdKey.length !== 32) {
    throw new Error('dh and pwdKey must be 32 bytes.');
  }
  const salt = crypto.createHash('sha256').update(loginTranscript, 'utf8').digest();
  const ikm = Buffer.concat([dh, pwdKey]);
  try {
    return Buffer.from(
      crypto.hkdfSync('sha256', ikm, salt, Buffer.from('login-resp-aes256gcm', 'utf8'), 32)
    );
  } finally {
    ikm.fill(0);
  }
}

// =========================================================================
// Bridge Identity Store (DPAPI-Protected MK + kLoc + Password Verifier + Immutable Server Identity ECDSA Keypair)
// =========================================================================

interface PersistedPasswordAuth {
  kdfSaltB64Url: string;
  kdfIter: number;
  pwdKeyB64Url: string;
  updatedAt: number;
}

interface PersistedIdentityBlob {
  v: 2 | 3;
  mkB64Url: string;
  kLocB64Url: string;
  artifactSecretB64Url?: string;
  serverIdPrivPkcs8B64: string;
  serverIdPubSpkiB64: string;
  passwordAuth?: PersistedPasswordAuth | null;
  createdAt: number;
  rotatedAt: number;
}

export class BridgeIdentityStore {
  private readonly identityPath: string;
  private readonly backupPath: string;
  private readonly useDpapi: boolean;
  private mk: Buffer;
  private kLoc: Buffer;
  private artifactSecret: Buffer;
  private keyId: string;
  private kAuth: Buffer;
  private serverIdPriv: crypto.KeyObject;
  private serverIdPubSpkiB64: string;
  private passwordAuth: PersistedPasswordAuth | null;
  private createdAt: number;
  private rotatedAt: number;
  private readonly deviceDiscKeyCache = new Map<string, Buffer>();

  constructor(dataDir: string, options?: { skipDpapi?: boolean }) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.useDpapi = process.platform === 'win32' && !options?.skipDpapi;
    this.identityPath = path.join(dataDir, 'master-key.dpapi');
    this.backupPath = `${this.identityPath}.bak`;

    const loaded = this.loadOrCreateIdentity();
    this.mk = Buffer.from(loaded.mkB64Url, 'base64url');
    this.kLoc = Buffer.from(loaded.kLocB64Url, 'base64url');
    this.artifactSecret = Buffer.from(
      loaded.artifactSecretB64Url || loaded.kLocB64Url,
      'base64url'
    );
    this.keyId = deriveMasterKeyId(this.mk);
    this.kAuth = deriveEnrollAuthKey(this.mk, this.keyId);
    this.serverIdPriv = crypto.createPrivateKey({
      key: Buffer.from(loaded.serverIdPrivPkcs8B64, 'base64'),
      format: 'der',
      type: 'pkcs8',
    });
    this.serverIdPubSpkiB64 = loaded.serverIdPubSpkiB64;
    this.passwordAuth = loaded.passwordAuth ?? null;
    this.createdAt = loaded.createdAt;
    this.rotatedAt = loaded.rotatedAt;
  }

  private readExistingIdentityBlobFromPath(filePath: string): PersistedIdentityBlob | null {
    if (!fs.existsSync(filePath)) return null;
    const rawText = fs.readFileSync(filePath, 'utf8').trim();
    if (!rawText) return null;
    let jsonStr: string;
    if (rawText.startsWith('dpapi:')) {
      jsonStr = dpapiUnprotectBytes(rawText.slice(6)).toString('utf8');
    } else if (rawText.startsWith('plain-test:')) {
      if (this.useDpapi) {
        throw new Error('Refusing plain-test identity file when DPAPI is enabled.');
      }
      jsonStr = Buffer.from(rawText.slice('plain-test:'.length), 'base64').toString('utf8');
    } else {
      throw new Error('Unrecognized identity file format.');
    }
    const parsed = JSON.parse(jsonStr) as Partial<PersistedIdentityBlob>;
    if (
      (parsed.v === 2 || parsed.v === 3) &&
      typeof parsed.mkB64Url === 'string' &&
      typeof parsed.serverIdPrivPkcs8B64 === 'string' &&
      typeof parsed.serverIdPubSpkiB64 === 'string'
    ) {
      let needsUpgradePersist = false;
      let kLocB64Url = typeof parsed.kLocB64Url === 'string' ? parsed.kLocB64Url.trim() : '';
      if (!kLocB64Url || Buffer.from(kLocB64Url, 'base64url').length !== 32) {
        kLocB64Url = crypto.randomBytes(32).toString('base64url');
        needsUpgradePersist = true;
      }
      const passwordAuth =
        parsed.passwordAuth &&
        typeof parsed.passwordAuth.kdfSaltB64Url === 'string' &&
        typeof parsed.passwordAuth.kdfIter === 'number' &&
        typeof parsed.passwordAuth.pwdKeyB64Url === 'string' &&
        Buffer.from(parsed.passwordAuth.pwdKeyB64Url, 'base64url').length === 32
          ? {
              kdfSaltB64Url: parsed.passwordAuth.kdfSaltB64Url,
              kdfIter: parsed.passwordAuth.kdfIter,
              pwdKeyB64Url: parsed.passwordAuth.pwdKeyB64Url,
              updatedAt:
                typeof parsed.passwordAuth.updatedAt === 'number'
                  ? parsed.passwordAuth.updatedAt
                  : Date.now(),
            }
          : null;

      let artifactSecretB64Url =
        typeof parsed.artifactSecretB64Url === 'string' ? parsed.artifactSecretB64Url.trim() : '';
      if (!artifactSecretB64Url || Buffer.from(artifactSecretB64Url, 'base64url').length !== 32) {
        // Preserve exact pre-v1.0.9 deriveArtifactIdKey() outputs by seeding artifactSecret from initial kLoc
        artifactSecretB64Url = kLocB64Url;
      }

      const upgraded: PersistedIdentityBlob = {
        v: 3,
        mkB64Url: parsed.mkB64Url,
        kLocB64Url,
        artifactSecretB64Url,
        serverIdPrivPkcs8B64: parsed.serverIdPrivPkcs8B64,
        serverIdPubSpkiB64: parsed.serverIdPubSpkiB64,
        passwordAuth,
        createdAt: typeof parsed.createdAt === 'number' ? parsed.createdAt : Date.now(),
        rotatedAt: typeof parsed.rotatedAt === 'number' ? parsed.rotatedAt : Date.now(),
      };
      if (filePath === this.identityPath && (needsUpgradePersist || parsed.v !== 3)) {
        // RT-V3-05: Preserve immutable serverIdPriv/Pub & MK while adding kLoc on v2->v3 upgrade
        this.persistIdentityBlob(upgraded);
      }
      return upgraded;
    }
    throw new Error('Identity file JSON is missing required fields.');
  }

  private readExistingIdentityBlob(): PersistedIdentityBlob | null {
    return this.readExistingIdentityBlobFromPath(this.identityPath);
  }

  private tryRecoverFromBackup(): PersistedIdentityBlob | null {
    try {
      if (!fs.existsSync(this.backupPath) || fs.statSync(this.backupPath).size === 0) {
        return null;
      }
      const recovered = this.readExistingIdentityBlobFromPath(this.backupPath);
      if (recovered) {
        // RT-R1-10: Persist normalized/upgraded v3 blob (preserving synthesized kLoc if .bak was legacy v2)
        // atomically to primary & synced .bak so kLoc never drifts across subsequent reboots.
        this.persistIdentityBlob(recovered);
        console.warn('[e2ee] Recovered Bridge identity from master-key.dpapi.bak.');
        return recovered;
      }
    } catch {
      // Backup unreadable as well
    }
    return null;
  }

  private loadOrCreateIdentity(): PersistedIdentityBlob {
    const primaryExists = fs.existsSync(this.identityPath);
    const primarySize = primaryExists ? fs.statSync(this.identityPath).size : 0;

    if (primaryExists && primarySize > 0) {
      let primaryErr: unknown = null;
      try {
        const existing = this.readExistingIdentityBlobFromPath(this.identityPath);
        if (existing) {
          // Ensure a .bak copy exists for existing v1.0.7 installs on first v1.0.8 boot
          try {
            if (!fs.existsSync(this.backupPath) || fs.statSync(this.backupPath).size === 0) {
              const rawCurrent = fs.readFileSync(this.identityPath, 'utf8');
              writeFileAtomicWithRetrySync(this.backupPath, rawCurrent, { mode: 0o600 });
            }
          } catch {}
          return existing;
        }
      } catch (err) {
        primaryErr = err;
      }

      // FRT-05 / BRG-02: Try known-good .bak first; NEVER silently overwrite a non-empty unreadable master-key.dpapi!
      const recovered = this.tryRecoverFromBackup();
      if (recovered) {
        return recovered;
      }
      const detail = primaryErr instanceof Error ? primaryErr.message : String(primaryErr ?? 'parse error');
      throw new Error(
        `Refusing to overwrite existing unreadable Bridge identity (${path.basename(this.identityPath)}): ${detail}`
      );
    }

    // Primary absent or 0 bytes: check .bak before generating a brand-new identity
    const recoveredFromBak = this.tryRecoverFromBackup();
    if (recoveredFromBak) {
      return recoveredFromBak;
    }

    const mk = crypto.randomBytes(32);
    const kLoc = crypto.randomBytes(32);
    const artifactSecret = crypto.randomBytes(32);
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const now = Date.now();
    const blob: PersistedIdentityBlob = {
      v: 3,
      mkB64Url: mk.toString('base64url'),
      kLocB64Url: kLoc.toString('base64url'),
      artifactSecretB64Url: artifactSecret.toString('base64url'),
      serverIdPrivPkcs8B64: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      serverIdPubSpkiB64: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      passwordAuth: null,
      createdAt: now,
      rotatedAt: now,
    };
    this.persistIdentityBlob(blob);
    return blob;
  }

  private buildCurrentBlob(): PersistedIdentityBlob {
    return {
      v: 3,
      mkB64Url: this.mk.toString('base64url'),
      kLocB64Url: this.kLoc.toString('base64url'),
      artifactSecretB64Url: this.artifactSecret.toString('base64url'),
      serverIdPrivPkcs8B64: this.serverIdPriv
        .export({ type: 'pkcs8', format: 'der' })
        .toString('base64'),
      serverIdPubSpkiB64: this.serverIdPubSpkiB64,
      passwordAuth: this.passwordAuth ? { ...this.passwordAuth } : null,
      createdAt: this.createdAt,
      rotatedAt: this.rotatedAt,
    };
  }

  private persistIdentityBlob(blob: PersistedIdentityBlob): void {
    const plainBytes = Buffer.from(JSON.stringify(blob), 'utf8');
    const serialized = this.useDpapi
      ? `dpapi:${dpapiProtectBytes(plainBytes)}`
      : `plain-test:${plainBytes.toString('base64')}`;
    plainBytes.fill(0);

    // Crash-consistent dual atomic write:
    // 1. Primary is atomically swapped via tmp+rename (while existing .bak still holds prior valid blob)
    writeFileAtomicWithRetrySync(this.identityPath, serialized, { mode: 0o600 });
    // 2. Once primary is safely committed, atomically sync .bak to match latest committed identity/password
    try {
      writeFileAtomicWithRetrySync(this.backupPath, serialized, { mode: 0o600 });
    } catch {}
  }

  /**
   * Hot-reloads `master-key.dpapi` from disk into a running Bridge daemon (used by `/admin/auth/reload`).
   */
  reloadFromDisk(): { hasPassword: boolean; keyId: string } {
    const reloaded = this.readExistingIdentityBlob();
    if (!reloaded) {
      throw new Error('Identity file could not be reloaded from disk.');
    }
    const nextMk = Buffer.from(reloaded.mkB64Url, 'base64url');
    const nextKLoc = Buffer.from(reloaded.kLocB64Url, 'base64url');
    const nextArtifactSecret = Buffer.from(
      reloaded.artifactSecretB64Url || reloaded.kLocB64Url,
      'base64url'
    );
    const nextKeyId = deriveMasterKeyId(nextMk);
    const nextKAuth = deriveEnrollAuthKey(nextMk, nextKeyId);
    const nextServerPriv = crypto.createPrivateKey({
      key: Buffer.from(reloaded.serverIdPrivPkcs8B64, 'base64'),
      format: 'der',
      type: 'pkcs8',
    });

    this.mk.fill(0);
    this.kLoc.fill(0);
    this.artifactSecret.fill(0);
    this.kAuth.fill(0);
    this.mk = nextMk;
    this.kLoc = nextKLoc;
    this.artifactSecret = nextArtifactSecret;
    this.keyId = nextKeyId;
    this.kAuth = nextKAuth;
    this.serverIdPriv = nextServerPriv;
    this.serverIdPubSpkiB64 = reloaded.serverIdPubSpkiB64;
    this.passwordAuth = reloaded.passwordAuth ?? null;
    this.createdAt = reloaded.createdAt;
    this.rotatedAt = reloaded.rotatedAt;
    return { hasPassword: this.hasAccessPassword(), keyId: this.keyId };
  }

  getMasterKey(): Buffer {
    return Buffer.from(this.mk);
  }

  getLocatorKey(): Buffer {
    return Buffer.from(this.kLoc);
  }

  getLocatorKeyB64Url(): string {
    return this.kLoc.toString('base64url');
  }

  /**
   * Derives a dedicated 256-bit HMAC key for deterministic 32-hex artifact preview IDs
   * from the immutable DPAPI-protected `artifactSecret` (never rotated by setup-key, password, or kLoc updates).
   */
  deriveArtifactIdKey(): Buffer {
    return Buffer.from(
      crypto.hkdfSync(
        'sha256',
        this.artifactSecret,
        Buffer.from('arl-v1-artifact-preview', 'utf8'),
        Buffer.from('artifact-id-hmac', 'utf8'),
        32
      )
    );
  }

  getKeyId(): string {
    return this.keyId;
  }

  getEnrollAuthKey(): Buffer {
    return Buffer.from(this.kAuth);
  }

  getServerIdPriv(): crypto.KeyObject {
    return this.serverIdPriv;
  }

  getServerIdPubSpkiB64(): string {
    return this.serverIdPubSpkiB64;
  }

  hasAccessPassword(): boolean {
    return Boolean(this.passwordAuth && this.passwordAuth.pwdKeyB64Url);
  }

  getPasswordAuthVerifier(): { kdfSalt: string; kdfIter: number; pwdKey: Buffer } | null {
    if (!this.passwordAuth) return null;
    const pwdKey = Buffer.from(this.passwordAuth.pwdKeyB64Url, 'base64url');
    if (pwdKey.length !== 32) return null;
    return {
      kdfSalt: this.passwordAuth.kdfSaltB64Url,
      kdfIter: this.passwordAuth.kdfIter,
      pwdKey,
    };
  }

  /**
   * Sets or changes the owner's personal access password (RT-V3-02 + RT-V3-05 + v1.0.9 L1):
   * - Validates password strength strictly
   * - Generates a fresh 128-bit salt + PBKDF2-HMAC-SHA256 (600,000 iterations)
   * - NEVER rotates `serverIdPriv`/`serverIdPub`, `artifactSecret`, or `MK`
   * - Optionally rotates `kLoc` (`rotateLocatorKey: true`, used on password change via `[P]` / L1)
   *   so any previously shared `arl-loc://` locator slot is permanently invalidated.
   */
  setAccessPassword(
    password: string,
    options?: { kdfIter?: number; rotateLocatorKey?: boolean }
  ): { kdfIter: number; updatedAt: number; locatorRotated: boolean } {
    const check = validateAccessPasswordStrength(password);
    if (!check.ok) {
      const err = new Error(check.messageEn) as Error & { code?: string; messageRu?: string };
      err.code = check.code;
      err.messageRu = check.messageRu;
      throw err;
    }
    const kdfIter = options?.kdfIter ?? AUTH_V3_DEFAULT_KDF_ITER;
    const kdfSaltB64Url = crypto.randomBytes(16).toString('base64url');
    const pwdKey = derivePasswordKeyV3(password, kdfSaltB64Url, kdfIter);
    const updatedAt = Date.now();
    const shouldRotateLocator = Boolean(options?.rotateLocatorKey);
    try {
      this.passwordAuth = {
        kdfSaltB64Url,
        kdfIter,
        pwdKeyB64Url: pwdKey.toString('base64url'),
        updatedAt,
      };
      if (shouldRotateLocator) {
        const nextKLoc = crypto.randomBytes(32);
        this.kLoc.fill(0);
        this.kLoc = nextKLoc;
      }
      this.persistIdentityBlob(this.buildCurrentBlob());
      return { kdfIter, updatedAt, locatorRotated: shouldRotateLocator };
    } finally {
      pwdKey.fill(0);
    }
  }

  /**
   * Rotates ONLY the 256-bit locator key (`kLoc`, v1.0.9 L1) while preserving `serverIdPriv`/`Pub`,
   * `MK`, `artifactSecret`, and paired devices' per-device discovery keys.
   */
  rotateLocatorKey(): { kLocB64Url: string } {
    const nextKLoc = crypto.randomBytes(32);
    this.kLoc.fill(0);
    this.kLoc = nextKLoc;
    this.persistIdentityBlob(this.buildCurrentBlob());
    return { kLocB64Url: this.getLocatorKeyB64Url() };
  }

  /**
   * Clears the access password AND rotates `kLoc` (RT-05, v1.0.10) so prior `arl-loc://`
   * locators are invalidated immediately while paired devices' per-device discovery keys keep working.
   */
  clearAccessPassword(): { locatorRotated: boolean } {
    this.passwordAuth = null;
    const nextKLoc = crypto.randomBytes(32);
    this.kLoc.fill(0);
    this.kLoc = nextKLoc;
    this.persistIdentityBlob(this.buildCurrentBlob());
    return { locatorRotated: true };
  }

  /**
   * Rotates ONLY the 256-bit Master Setup Key (`MK`) while preserving `serverIdPriv`/`serverIdPub`,
   * `kLoc`, and `passwordAuth` (`RT-V3-05`), invalidating any old `ag2://` URI without disconnecting
   * paired phones or breaking CI-pinned `serverIdPub`.
   */
  rotateMasterKey(): { keyId: string } {
    const nextMk = crypto.randomBytes(32);
    const nextKeyId = deriveMasterKeyId(nextMk);
    const nextKAuth = deriveEnrollAuthKey(nextMk, nextKeyId);
    const now = Date.now();
    this.mk.fill(0);
    this.kAuth.fill(0);
    this.mk = nextMk;
    this.keyId = nextKeyId;
    this.kAuth = nextKAuth;
    this.rotatedAt = now;
    this.persistIdentityBlob(this.buildCurrentBlob());
    return { keyId: this.keyId };
  }

  protectDeviceDiscKey(deviceId: string, rawKey32: Buffer): string {
    if (rawKey32.length !== 32) throw new Error('Device discovery key must be 32 bytes.');
    this.deviceDiscKeyCache.set(deviceId, Buffer.from(rawKey32));
    if (this.useDpapi) {
      return `dpapi:${dpapiProtectBytes(rawKey32)}`;
    }
    return `plain-test:${rawKey32.toString('base64')}`;
  }

  unprotectDeviceDiscKey(deviceId: string, stored: string | null | undefined): Buffer | null {
    const cached = this.deviceDiscKeyCache.get(deviceId);
    if (cached) return Buffer.from(cached);
    if (!stored || typeof stored !== 'string') return null;
    try {
      let raw: Buffer;
      if (stored.startsWith('dpapi:')) {
        raw = dpapiUnprotectBytes(stored.slice(6));
      } else if (stored.startsWith('plain-test:') && !this.useDpapi) {
        raw = Buffer.from(stored.slice('plain-test:'.length), 'base64');
      } else {
        return null;
      }
      if (raw.length !== 32) return null;
      this.deviceDiscKeyCache.set(deviceId, Buffer.from(raw));
      return raw;
    } catch {
      return null;
    }
  }

  evictDeviceDiscKeyCache(deviceId?: string): void {
    if (deviceId) {
      const buf = this.deviceDiscKeyCache.get(deviceId);
      if (buf) buf.fill(0);
      this.deviceDiscKeyCache.delete(deviceId);
    } else {
      for (const buf of this.deviceDiscKeyCache.values()) buf.fill(0);
      this.deviceDiscKeyCache.clear();
    }
  }
}
