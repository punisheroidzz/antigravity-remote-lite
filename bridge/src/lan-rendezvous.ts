import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { verifyArl2Signature } from './e2ee.js';
import { constantTimeEqualString } from './security.js';

export const LAN_RENDEZVOUS_UDP_PORT = 41927;
export const LAN_RENDEZVOUS_MIN_REQ_BYTES = 320;
export const LAN_RENDEZVOUS_MAX_REQ_BYTES = 512;
const LAN_RENDEZVOUS_CLOCK_TOLERANCE_MS = 120_000;
const LAN_RENDEZVOUS_NONCE_TTL_MS = 240_000;
const LAN_RENDEZVOUS_MAX_NONCES = 1_000;
const LAN_RENDEZVOUS_MAX_PER_IP_PER_SEC = 10;
const LAN_RENDEZVOUS_MAX_GLOBAL_PER_SEC = 30;

export interface LanPongPayloadV1 {
  v: 1;
  op: 'pong';
  n: string;
  ip: string;
  port: number;
  spki: string;
  ts: number;
  sig: string;
}

export function isPrivateOrLoopbackIpv4(rawIp: string): boolean {
  const ip = rawIp.trim();
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;
  const [a, b] = nums;
  if (a === 127 && nums[1] === 0 && nums[2] === 0 && nums[3] === 1) return true;
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function deriveLanProbeKeyV1(deviceDiscKey: Buffer, deviceId: string): Buffer {
  if (deviceDiscKey.length !== 32) {
    throw new Error('Device discovery key must be 32 bytes.');
  }
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      deviceDiscKey,
      Buffer.from('arl-lan-v1', 'utf8'),
      Buffer.from(`probe|${deviceId.trim()}`, 'utf8'),
      32
    )
  );
}

export function computeLanProbeMacV1(
  kLanProbe: Buffer,
  deviceId: string,
  nonce: string,
  ts: number
): string {
  return crypto
    .createHmac('sha256', kLanProbe)
    .update(`arl-lan-v1-probe|${deviceId.trim()}|${nonce}|${ts}`, 'utf8')
    .digest('base64url');
}

export function buildLanPongSignInputV1(params: {
  deviceId: string;
  nonce: string;
  ip: string;
  port: number;
  spki: string;
  ts: number;
}): string {
  return [
    'arl-lan-v1-pong',
    params.deviceId.trim(),
    params.nonce,
    params.ip.trim(),
    String(params.port),
    params.spki.trim(),
    String(params.ts),
  ].join('|');
}

export function signLanPongV1(
  serverIdPriv: crypto.KeyObject,
  params: {
    deviceId: string;
    nonce: string;
    ip: string;
    port: number;
    spki: string;
    ts: number;
  }
): string {
  const input = buildLanPongSignInputV1(params);
  return crypto.sign('sha256', Buffer.from(input, 'utf8'), serverIdPriv).toString('base64url');
}

export function verifyLanPongV1(
  serverIdPubSpkiB64: string,
  params: {
    deviceId: string;
    nonce: string;
    ip: string;
    port: number;
    spki: string;
    ts: number;
  },
  sigB64Url: string
): boolean {
  try {
    const input = buildLanPongSignInputV1(params);
    return verifyArl2Signature(serverIdPubSpkiB64, input, Buffer.from(sigB64Url, 'base64url'));
  } catch {
    return false;
  }
}

/**
 * Builds a properly padded (`>= 320` bytes) authenticated UDP LAN Rendezvous probe packet.
 */
export function buildLanProbePacketV1(params: {
  deviceId: string;
  deviceDiscKey: Buffer;
  nonce?: string;
  ts?: number;
}): { packet: Buffer; nonce: string; ts: number; mac: string } {
  const nonce = params.nonce ?? crypto.randomBytes(16).toString('base64url');
  const ts = params.ts ?? Date.now();
  const kLanProbe = deriveLanProbeKeyV1(params.deviceDiscKey, params.deviceId);
  let mac: string;
  try {
    mac = computeLanProbeMacV1(kLanProbe, params.deviceId, nonce, ts);
  } finally {
    kLanProbe.fill(0);
  }
  const obj = {
    v: 1,
    op: 'probe',
    d: params.deviceId,
    n: nonce,
    ts,
    mac,
    p: '',
  };
  const baseLen = Buffer.byteLength(JSON.stringify(obj), 'utf8');
  if (baseLen < LAN_RENDEZVOUS_MIN_REQ_BYTES) {
    obj.p = '0'.repeat(LAN_RENDEZVOUS_MIN_REQ_BYTES - baseLen);
  }
  const packet = Buffer.from(JSON.stringify(obj), 'utf8');
  return { packet, nonce, ts, mac };
}

export interface LanRendezvousEndpoint {
  ip: string;
  port: number;
  spki: string;
}

export interface LanRendezvousResponderOptions {
  port?: number;
  bindAddress?: string;
  resolveDeviceDiscKey: (deviceId: string) => Buffer | null;
  getServerIdPriv: () => crypto.KeyObject;
  resolveLanEndpointForPeer: (peerAddress: string) => LanRendezvousEndpoint | null;
}

/**
 * RustDesk-inspired keyed UDP LAN Rendezvous responder (`arl-lan-v1`):
 * - Zero amplification (`CVE-2026-30784` safe): unauthenticated/malformed/replayed/public-IP packets
 *   are silently dropped (0 bytes sent), requests must be >= 320 bytes, and responses are strictly <= reqBytes.
 * - Authenticated probes (HMAC-SHA256 under active paired device's `deviceDiscKey`) receive a unicast
 *   ECDSA P-256 signed response binding `(deviceId, nonce, ip, port, spki, ts)` so rogue Wi-Fi attackers
 *   cannot spoof or poison LAN routing.
 */
export class LanRendezvousResponder {
  private socket: dgram.Socket | null = null;
  private boundPort = 0;
  private readonly seenNonces = new Map<string, number>();
  private readonly perIpHits = new Map<string, number[]>();
  private globalHits: number[] = [];

  constructor(private readonly options: LanRendezvousResponderOptions) {}

  getBoundPort(): number {
    return this.boundPort;
  }

  async start(): Promise<number | null> {
    if (this.socket) return this.boundPort;
    const targetPort = this.options.port ?? LAN_RENDEZVOUS_UDP_PORT;
    const bindAddr = this.options.bindAddress ?? '0.0.0.0';

    try {
      const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      sock.on('error', () => {
        // Non-fatal: LAN rendezvous must never crash Bridge daemon
      });
      sock.on('message', (msg, rinfo) => {
        this.handleDatagram(msg, rinfo);
      });

      await new Promise<void>((resolve, reject) => {
        sock.once('error', reject);
        sock.bind(targetPort, bindAddr, () => {
          sock.off('error', reject);
          resolve();
        });
      });

      this.socket = sock;
      this.boundPort = sock.address().port;
      return this.boundPort;
    } catch {
      this.socket = null;
      this.boundPort = 0;
      return null;
    }
  }

  async stop(): Promise<void> {
    const sock = this.socket;
    this.socket = null;
    this.boundPort = 0;
    this.seenNonces.clear();
    this.perIpHits.clear();
    this.globalHits = [];
    if (!sock) return;
    await new Promise<void>((resolve) => {
      try {
        sock.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  private allowRate(sourceIp: string, now: number): boolean {
    this.globalHits = this.globalHits.filter((t) => now - t < 1000);
    if (this.globalHits.length >= LAN_RENDEZVOUS_MAX_GLOBAL_PER_SEC) return false;

    const ipList = (this.perIpHits.get(sourceIp) ?? []).filter((t) => now - t < 1000);
    if (ipList.length >= LAN_RENDEZVOUS_MAX_PER_IP_PER_SEC) return false;

    this.globalHits.push(now);
    ipList.push(now);
    if (!this.perIpHits.has(sourceIp) && this.perIpHits.size >= 256) {
      const oldest = this.perIpHits.keys().next().value;
      if (oldest !== undefined) this.perIpHits.delete(oldest);
    }
    this.perIpHits.set(sourceIp, ipList);
    return true;
  }

  private rememberNonce(deviceId: string, nonce: string, now: number): boolean {
    const key = `${deviceId}:${nonce}`;
    const prev = this.seenNonces.get(key);
    if (prev !== undefined && now - prev < LAN_RENDEZVOUS_NONCE_TTL_MS) {
      return false;
    }
    if (this.seenNonces.size >= LAN_RENDEZVOUS_MAX_NONCES) {
      for (const [k, ts] of this.seenNonces) {
        if (now - ts >= LAN_RENDEZVOUS_NONCE_TTL_MS) this.seenNonces.delete(k);
      }
      while (this.seenNonces.size >= LAN_RENDEZVOUS_MAX_NONCES) {
        const oldest = this.seenNonces.keys().next().value;
        if (oldest === undefined) break;
        this.seenNonces.delete(oldest);
      }
    }
    this.seenNonces.set(key, now);
    return true;
  }

  private handleDatagram(msg: Buffer, rinfo: dgram.RemoteInfo): void {
    try {
      const now = Date.now();
      // 1. Anti-amplification strict packet size gate (silently drop anything outside 320..512 bytes)
      if (msg.length < LAN_RENDEZVOUS_MIN_REQ_BYTES || msg.length > LAN_RENDEZVOUS_MAX_REQ_BYTES) {
        return;
      }
      // 2. Private RFC1918 / loopback source IP gate ONLY (never reflect to public Internet)
      if (!isPrivateOrLoopbackIpv4(rinfo.address)) {
        return;
      }
      // 3. Per-IP and global 1s rate limit
      if (!this.allowRate(rinfo.address, now)) {
        return;
      }

      const parsed = JSON.parse(msg.toString('utf8')) as {
        v?: unknown;
        op?: unknown;
        d?: unknown;
        n?: unknown;
        ts?: unknown;
        mac?: unknown;
      };
      if (
        !parsed ||
        parsed.v !== 1 ||
        parsed.op !== 'probe' ||
        typeof parsed.d !== 'string' ||
        !/^[A-Za-z0-9_-]{6,64}$/.test(parsed.d) ||
        typeof parsed.n !== 'string' ||
        typeof parsed.ts !== 'number' ||
        !Number.isSafeInteger(parsed.ts) ||
        typeof parsed.mac !== 'string'
      ) {
        return;
      }

      const nonceRaw = Buffer.from(parsed.n, 'base64url');
      const macRaw = Buffer.from(parsed.mac, 'base64url');
      if (nonceRaw.length < 12 || nonceRaw.length > 32 || macRaw.length !== 32) {
        return;
      }

      if (Math.abs(now - parsed.ts) > LAN_RENDEZVOUS_CLOCK_TOLERANCE_MS) {
        return;
      }

      // 4. Keyed authentication against active paired device's deviceDiscKey
      const discKey = this.options.resolveDeviceDiscKey(parsed.d);
      if (!discKey || discKey.length !== 32) {
        return;
      }
      let macOk = false;
      const kLanProbe = deriveLanProbeKeyV1(discKey, parsed.d);
      try {
        const expectedMac = computeLanProbeMacV1(kLanProbe, parsed.d, parsed.n, parsed.ts);
        macOk = constantTimeEqualString(parsed.mac, expectedMac);
      } finally {
        discKey.fill(0);
        kLanProbe.fill(0);
      }
      if (!macOk) {
        return;
      }

      // 5. Anti-replay single-use nonce cache
      if (!this.rememberNonce(parsed.d, parsed.n, now)) {
        return;
      }

      // 6. Resolve live LAN HTTPS endpoint for this peer
      const endpoint = this.options.resolveLanEndpointForPeer(rinfo.address);
      if (
        !endpoint ||
        !isPrivateOrLoopbackIpv4(endpoint.ip) ||
        !Number.isInteger(endpoint.port) ||
        endpoint.port <= 0 ||
        endpoint.port > 65535 ||
        !endpoint.spki.startsWith('sha256/')
      ) {
        return;
      }

      const sig = signLanPongV1(this.options.getServerIdPriv(), {
        deviceId: parsed.d,
        nonce: parsed.n,
        ip: endpoint.ip,
        port: endpoint.port,
        spki: endpoint.spki,
        ts: now,
      });

      const respObj: LanPongPayloadV1 = {
        v: 1,
        op: 'pong',
        n: parsed.n,
        ip: endpoint.ip,
        port: endpoint.port,
        spki: endpoint.spki,
        ts: now,
        sig,
      };
      const respBuf = Buffer.from(JSON.stringify(respObj), 'utf8');

      // 7. Hard mathematical anti-amplification invariant (CVE-2026-30784): NEVER emit > reqBytes!
      if (respBuf.length > msg.length) {
        return;
      }

      this.socket?.send(respBuf, rinfo.port, rinfo.address);
    } catch {
      // Silent drop on any malformed datagram
    }
  }
}
