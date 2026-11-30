import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const PUBLIC_GITHUB_REPO = 'punisheroidzz/antigravity-remote-lite';
export const PUBLIC_GITHUB_LATEST_API_URL = `https://api.github.com/repos/${PUBLIC_GITHUB_REPO}/releases/latest`;
export const ALLOWED_GITHUB_DOWNLOAD_PREFIX = `https://github.com/${PUBLIC_GITHUB_REPO}/releases/download/`;
export const MAX_RELEASE_APK_BYTES = 50 * 1024 * 1024;
export const MAX_RELEASE_ZIP_BYTES = 120 * 1024 * 1024;

const SHA256_DIGEST_REGEX = /^sha256:([0-9a-f]{64})$/i;

export interface ReleaseAssetInfo {
  name: string;
  sizeBytes: number;
  sha256: string;
  downloadUrl: string;
}

export interface ParsedGitHubReleaseInfo {
  versionName: string;
  versionCode: number;
  updatedAt: number;
  apkAsset: ReleaseAssetInfo | null;
  pcZipAsset: ReleaseAssetInfo | null;
}

function parseSemverParts(raw: string): number[] | null {
  const clean = raw.trim().replace(/^[vV]/, '').split('-')[0]?.trim() ?? '';
  if (!/^\d+(?:\.\d+){1,3}$/.test(clean)) return null;
  const parts = clean.split('.').map((n) => Number(n));
  if (parts.some((n) => !Number.isSafeInteger(n) || n < 0)) return null;
  return parts;
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return 0;
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va !== vb) return va > vb ? 1 : -1;
  }
  return 0;
}

export function deriveSyntheticVersionCode(versionName: string): number {
  const parts = parseSemverParts(versionName);
  if (!parts) return 10;
  const major = parts[0] ?? 1;
  const minor = parts[1] ?? 0;
  const patch = parts[2] ?? 0;
  if (major === 1 && minor === 0) {
    return 11 + patch;
  }
  return major * 10_000 + minor * 100 + patch;
}

function parseVerifiedAsset(rawAsset: unknown, maxBytes: number): ReleaseAssetInfo | null {
  if (!rawAsset || typeof rawAsset !== 'object') return null;
  const obj = rawAsset as Record<string, unknown>;
  const name = typeof obj.name === 'string' ? obj.name.trim() : '';
  const url = typeof obj.browser_download_url === 'string' ? obj.browser_download_url.trim() : '';
  const size = typeof obj.size === 'number' && Number.isInteger(obj.size) ? obj.size : 0;
  const rawDigest = typeof obj.digest === 'string' ? obj.digest.trim() : '';
  if (!name || size <= 0 || size > maxBytes) return null;
  if (!url.startsWith(ALLOWED_GITHUB_DOWNLOAD_PREFIX)) return null;
  const digestMatch = rawDigest.match(SHA256_DIGEST_REGEX);
  if (!digestMatch?.[1]) return null;
  return {
    name,
    sizeBytes: size,
    sha256: digestMatch[1].toLowerCase(),
    downloadUrl: url,
  };
}

export function parseGitHubLatestReleaseJson(rawJson: unknown): ParsedGitHubReleaseInfo | null {
  if (!rawJson || typeof rawJson !== 'object') return null;
  const obj = rawJson as Record<string, unknown>;
  if (obj.draft === true || obj.prerelease === true) return null;

  const rawTag = typeof obj.tag_name === 'string' ? obj.tag_name.trim() : '';
  const versionName = rawTag.replace(/^[vV]/, '').trim();
  if (!parseSemverParts(versionName)) return null;

  const publishedStr =
    typeof obj.published_at === 'string'
      ? obj.published_at
      : typeof obj.created_at === 'string'
        ? obj.created_at
        : '';
  const parsedTime = publishedStr ? Date.parse(publishedStr) : NaN;
  const updatedAt = Number.isFinite(parsedTime) && parsedTime > 0 ? parsedTime : Date.now();

  const assets = Array.isArray(obj.assets) ? obj.assets : [];
  let apkAsset: ReleaseAssetInfo | null = null;
  let pcZipAsset: ReleaseAssetInfo | null = null;

  for (const a of assets) {
    if (!a || typeof a !== 'object') continue;
    const rawName = typeof (a as { name?: unknown }).name === 'string' ? (a as { name: string }).name.toLowerCase() : '';
    if (!apkAsset && rawName.endsWith('.apk')) {
      apkAsset = parseVerifiedAsset(a, MAX_RELEASE_APK_BYTES);
    } else if (!pcZipAsset && rawName.endsWith('.zip') && rawName.includes('windows-pc')) {
      pcZipAsset = parseVerifiedAsset(a, MAX_RELEASE_ZIP_BYTES);
    }
  }

  return {
    versionName,
    versionCode: deriveSyntheticVersionCode(versionName),
    updatedAt,
    apkAsset,
    pcZipAsset,
  };
}

export async function fetchLatestPublicRelease(
  fetchImpl: typeof fetch = fetch
): Promise<ParsedGitHubReleaseInfo | null> {
  const resp = await fetchImpl(PUBLIC_GITHUB_LATEST_API_URL, {
    method: 'GET',
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'AntigravityRemoteLiteBridge',
    },
    signal: AbortSignal.timeout(8_000),
  });
  if (!resp.ok) return null;
  const body = (await resp.json()) as unknown;
  return parseGitHubLatestReleaseJson(body);
}

export async function downloadVerifiedReleaseAsset(
  asset: ReleaseAssetInfo,
  maxBytes: number,
  fetchImpl: typeof fetch = fetch
): Promise<Buffer> {
  if (!asset.downloadUrl.startsWith(ALLOWED_GITHUB_DOWNLOAD_PREFIX)) {
    throw new Error('Rejected untrusted release asset URL.');
  }
  if (!/^[0-9a-f]{64}$/.test(asset.sha256)) {
    throw new Error('Missing valid SHA-256 digest for release asset.');
  }
  const resp = await fetchImpl(asset.downloadUrl, {
    method: 'GET',
    redirect: 'follow',
    headers: {
      'User-Agent': 'AntigravityRemoteLiteBridge',
    },
    signal: AbortSignal.timeout(120_000),
  });
  if (!resp.ok || !resp.body) {
    throw new Error(`Asset download failed with HTTP ${resp.status}.`);
  }

  const reader = resp.body.getReader();
  const chunks: Buffer[] = [];
  const hasher = crypto.createHash('sha256');
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value || value.byteLength === 0) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error('Downloaded release asset exceeded size cap.');
    }
    const buf = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
    hasher.update(buf);
    chunks.push(buf);
  }

  const actualSha = hasher.digest('hex').toLowerCase();
  if (actualSha !== asset.sha256.toLowerCase()) {
    throw new Error('SHA-256 checksum mismatch on downloaded release asset.');
  }
  return Buffer.concat(chunks, total);
}

export async function applyPcBridgeZipUpdate(
  zipBytes: Buffer,
  repoRootDir: string
): Promise<void> {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'arl-pc-upd-'));
  const zipFile = path.join(tmpRoot, 'update.zip');
  const extractDir = path.join(tmpRoot, 'extracted');
  try {
    fs.writeFileSync(zipFile, zipBytes);
    fs.mkdirSync(extractDir, { recursive: true });
    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Expand-Archive -LiteralPath $args[0] -DestinationPath $args[1] -Force',
        zipFile,
        extractDir,
      ],
      { stdio: 'ignore', windowsHide: true, timeout: 60_000 }
    );

    const entries = fs.readdirSync(extractDir, { withFileTypes: true });
    const stageRoot =
      entries.length === 1 && entries[0].isDirectory()
        ? path.join(extractDir, entries[0].name)
        : extractDir;

    const newDistSrc = path.join(stageRoot, 'bridge', 'dist', 'src');
    if (!fs.existsSync(path.join(newDistSrc, 'index.js'))) {
      throw new Error('Update archive does not contain compiled bridge/dist/src/index.js.');
    }

    for (const topFile of ['Start-Remote-Lite.cmd', 'README.md', 'LICENSE']) {
      const s = path.join(stageRoot, topFile);
      if (fs.existsSync(s)) {
        fs.copyFileSync(s, path.join(repoRootDir, topFile));
      }
    }

    const dstBridge = path.join(repoRootDir, 'bridge');
    for (const bFile of ['package.json', 'bridge.config.example.json']) {
      const s = path.join(stageRoot, 'bridge', bFile);
      if (fs.existsSync(s)) {
        fs.copyFileSync(s, path.join(dstBridge, bFile));
      }
    }

    fs.cpSync(path.join(stageRoot, 'bridge', 'dist'), path.join(dstBridge, 'dist'), {
      recursive: true,
      force: true,
    });
    if (fs.existsSync(path.join(stageRoot, 'bridge', 'scripts'))) {
      fs.cpSync(path.join(stageRoot, 'bridge', 'scripts'), path.join(dstBridge, 'scripts'), {
        recursive: true,
        force: true,
      });
    }

    // Restart Scheduled Task best-effort so the background daemon picks up the new dist immediately
    try {
      execFileSync(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          "Stop-ScheduledTask -TaskName 'AntigravityRemoteLiteBridge' -ErrorAction SilentlyContinue; Start-Sleep -Seconds 1; Start-ScheduledTask -TaskName 'AntigravityRemoteLiteBridge' -ErrorAction SilentlyContinue",
        ],
        { stdio: 'ignore', windowsHide: true, timeout: 15_000 }
      );
    } catch {
      // Non-fatal if running outside Scheduled Task
    }
  } finally {
    try {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {}
  }
}
