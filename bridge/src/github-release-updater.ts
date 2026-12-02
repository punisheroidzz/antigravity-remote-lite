import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renameWithRetrySync } from './e2ee.js';
import { isAutomatedTestEnvironment } from './security.js';

export const PUBLIC_GITHUB_REPO = 'punisheroidzz/antigravity-remote-lite';
export const PUBLIC_GITHUB_LATEST_API_URL = `https://api.github.com/repos/${PUBLIC_GITHUB_REPO}/releases/latest`;
export const ALLOWED_GITHUB_API_PATH_PREFIX = `/repos/${PUBLIC_GITHUB_REPO}/`;
export const ALLOWED_GITHUB_DOWNLOAD_PREFIX = `https://github.com/${PUBLIC_GITHUB_REPO}/releases/download/`;
export const ALLOWED_GITHUB_ASSET_REDIRECT_HOSTS: ReadonlySet<string> = new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'github-releases.githubusercontent.com',
]);
export const MAX_RELEASE_REDIRECT_HOPS = 5;
export const MAX_RELEASE_APK_BYTES = 50 * 1024 * 1024;
export const MAX_RELEASE_ZIP_BYTES = 120 * 1024 * 1024;

export const MAX_PC_ZIP_ENTRIES = 10_000;
export const MAX_PC_ZIP_SINGLE_FILE_BYTES = 32 * 1024 * 1024; // 32 MiB (bridge/bin/* is skipped)
export const MAX_PC_ZIP_TOTAL_UNCOMPRESSED_BYTES = 250 * 1024 * 1024; // 250 MiB total decompressed cap

const SHA256_DIGEST_REGEX = /^sha256:([0-9a-f]{64})$/i;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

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

export interface LoopbackTestReleaseConfig {
  apiUrl: string;
  allowedDownloadPrefix: string;
}

function hasAuthorityAtSign(rawUrl: string): boolean {
  const schemeIdx = rawUrl.indexOf('://');
  if (schemeIdx < 0) return true;
  const afterScheme = rawUrl.slice(schemeIdx + 3);
  const endIdx = afterScheme.search(/[/?#]/);
  const authority = endIdx < 0 ? afterScheme : afterScheme.slice(0, endIdx);
  return authority.includes('@');
}

/**
 * Strictly gated test-only loopback release override for isolated `%TEMP%` live process E2E tests.
 * NEVER active when `NODE_ENV === 'production'`, nor unless ALL THREE conditions are explicitly satisfied:
 *  1. `ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST=1`
 *  2. `ARL_TEST_ALLOW_LOOPBACK_RELEASE=1`
 *  3. `ARL_TEST_RELEASE_API_URL` is strictly `http://127.0.0.1:<port>/...` (no credentials, loopback IPv4 only).
 */
export function getLoopbackTestReleaseConfig(
  env: NodeJS.ProcessEnv = process.env
): LoopbackTestReleaseConfig | null {
  if ((env.NODE_ENV || '').trim().toLowerCase() === 'production') {
    return null;
  }
  if (
    env.ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST !== '1' ||
    env.ARL_TEST_ALLOW_LOOPBACK_RELEASE !== '1'
  ) {
    return null;
  }
  const rawUrl = (env.ARL_TEST_RELEASE_API_URL || '').trim();
  if (!rawUrl || !/^http:\/\/127\.0\.0\.1:\d{1,5}(?:\/|$)/.test(rawUrl) || hasAuthorityAtSign(rawUrl)) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' || parsed.hostname !== '127.0.0.1') return null;
    if (parsed.username || parsed.password) return null;
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
    return {
      apiUrl: parsed.toString(),
      allowedDownloadPrefix: `http://127.0.0.1:${portNum}/`,
    };
  } catch {
    return null;
  }
}

export function isAllowedReleaseApiUrl(
  rawUrl: string,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  const url = rawUrl.trim();
  if (!url || /[\u0000-\u001F\u007F]/.test(url) || hasAuthorityAtSign(url)) return false;
  try {
    const parsed = new URL(url);
    if (parsed.username || parsed.password) return false;
    if (
      parsed.protocol === 'https:' &&
      parsed.hostname.toLowerCase() === 'api.github.com' &&
      (parsed.port === '' || parsed.port === '443') &&
      parsed.pathname.startsWith(ALLOWED_GITHUB_API_PATH_PREFIX) &&
      !parsed.pathname.includes('..')
    ) {
      return true;
    }
    const loopbackCfg = getLoopbackTestReleaseConfig(env);
    if (
      loopbackCfg &&
      parsed.protocol === 'http:' &&
      parsed.hostname === '127.0.0.1' &&
      `${parsed.origin}/` === loopbackCfg.allowedDownloadPrefix
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function isAllowedReleaseDownloadUrl(
  rawUrl: string,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  const url = rawUrl.trim();
  if (!url || /[\u0000-\u001F\u007F]/.test(url) || hasAuthorityAtSign(url)) return false;
  if (url.startsWith(ALLOWED_GITHUB_DOWNLOAD_PREFIX)) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com') return false;
      if (parsed.port !== '' && parsed.port !== '443') return false;
      if (parsed.username || parsed.password) return false;
      return parsed.toString().startsWith(ALLOWED_GITHUB_DOWNLOAD_PREFIX);
    } catch {
      return false;
    }
  }
  const loopbackCfg = getLoopbackTestReleaseConfig(env);
  if (loopbackCfg && url.startsWith(loopbackCfg.allowedDownloadPrefix)) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'http:' || parsed.hostname !== '127.0.0.1') return false;
      if (parsed.username || parsed.password) return false;
      return `${parsed.origin}/` === loopbackCfg.allowedDownloadPrefix;
    } catch {
      return false;
    }
  }
  return false;
}

export function isAllowedReleaseAssetRedirectUrl(
  candidateUrl: string,
  initialAssetUrl: string,
  hopIndex: number,
  env: NodeJS.ProcessEnv = process.env
): boolean {
  if (hopIndex === 0) {
    return isAllowedReleaseDownloadUrl(candidateUrl, env);
  }
  const url = candidateUrl.trim();
  if (!url || /[\u0000-\u001F\u007F]/.test(url) || hasAuthorityAtSign(url)) return false;
  try {
    const parsed = new URL(url);
    if (parsed.username || parsed.password) return false;

    if (initialAssetUrl.startsWith(ALLOWED_GITHUB_DOWNLOAD_PREFIX)) {
      if (parsed.protocol !== 'https:') return false;
      if (parsed.port !== '' && parsed.port !== '443') return false;
      const host = parsed.hostname.toLowerCase();
      if (!ALLOWED_GITHUB_ASSET_REDIRECT_HOSTS.has(host)) return false;
      if (host === 'github.com' && !parsed.pathname.startsWith(`/${PUBLIC_GITHUB_REPO}/`)) {
        return false;
      }
      return true;
    }

    const loopbackCfg = getLoopbackTestReleaseConfig(env);
    if (!loopbackCfg) return false;
    return (
      parsed.protocol === 'http:' &&
      parsed.hostname === '127.0.0.1' &&
      `${parsed.origin}/` === loopbackCfg.allowedDownloadPrefix
    );
  } catch {
    return false;
  }
}

async function fetchWithValidatedRedirects(
  initialUrl: string,
  opts: {
    headers: Record<string, string>;
    timeoutMs: number;
    fetchImpl: typeof fetch;
    validateHopUrl: (candidateUrl: string, hopIndex: number) => boolean;
    maxHops?: number;
  }
): Promise<Response> {
  const maxHops = opts.maxHops ?? MAX_RELEASE_REDIRECT_HOPS;
  let currentUrl = initialUrl;
  if (!opts.validateHopUrl(currentUrl, 0)) {
    throw new Error('Rejected untrusted release URL.');
  }

  const deadline = Date.now() + opts.timeoutMs;
  for (let hop = 0; hop <= maxHops; hop++) {
    const remainingMs = Math.max(100, deadline - Date.now());
    const resp = await opts.fetchImpl(currentUrl, {
      method: 'GET',
      redirect: 'manual',
      headers: opts.headers,
      signal: AbortSignal.timeout(remainingMs),
    });

    const isRedirect =
      resp.status === 301 ||
      resp.status === 302 ||
      resp.status === 303 ||
      resp.status === 307 ||
      resp.status === 308;

    if (!isRedirect) {
      if (resp.url && !opts.validateHopUrl(resp.url, hop)) {
        await resp.body?.cancel().catch(() => {});
        throw new Error('Rejected untrusted final URL during release fetch.');
      }
      return resp;
    }

    const location = resp.headers.get('location')?.trim() || '';
    await resp.body?.cancel().catch(() => {});

    if (!location) {
      throw new Error('Release redirect response missing Location header.');
    }
    if (hop >= maxHops) {
      throw new Error('Release fetch exceeded maximum redirect hops.');
    }

    let nextUrl: string;
    try {
      nextUrl = new URL(location, currentUrl).toString();
    } catch {
      throw new Error('Rejected malformed redirect Location URL.');
    }

    if (!opts.validateHopUrl(nextUrl, hop + 1)) {
      throw new Error('Rejected untrusted redirect target during release fetch.');
    }

    currentUrl = nextUrl;
  }

  throw new Error('Release fetch exceeded maximum redirect hops.');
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

function parseVerifiedAsset(
  rawAsset: unknown,
  maxBytes: number,
  env: NodeJS.ProcessEnv = process.env
): ReleaseAssetInfo | null {
  if (!rawAsset || typeof rawAsset !== 'object') return null;
  const obj = rawAsset as Record<string, unknown>;
  const name = typeof obj.name === 'string' ? obj.name.trim() : '';
  const url = typeof obj.browser_download_url === 'string' ? obj.browser_download_url.trim() : '';
  const size = typeof obj.size === 'number' && Number.isInteger(obj.size) ? obj.size : 0;
  const rawDigest = typeof obj.digest === 'string' ? obj.digest.trim() : '';
  if (!name || size <= 0 || size > maxBytes) return null;
  if (!isAllowedReleaseDownloadUrl(url, env)) return null;
  const digestMatch = rawDigest.match(SHA256_DIGEST_REGEX);
  if (!digestMatch?.[1]) return null;
  return {
    name,
    sizeBytes: size,
    sha256: digestMatch[1].toLowerCase(),
    downloadUrl: url,
  };
}

export function parseGitHubLatestReleaseJson(
  rawJson: unknown,
  options?: { env?: NodeJS.ProcessEnv }
): ParsedGitHubReleaseInfo | null {
  if (!rawJson || typeof rawJson !== 'object') return null;
  const env = options?.env ?? process.env;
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
    const rawName =
      typeof (a as { name?: unknown }).name === 'string'
        ? (a as { name: string }).name.toLowerCase()
        : '';
    if (!apkAsset && rawName.endsWith('.apk')) {
      apkAsset = parseVerifiedAsset(a, MAX_RELEASE_APK_BYTES, env);
    } else if (!pcZipAsset && rawName.endsWith('.zip') && rawName.includes('windows-pc')) {
      pcZipAsset = parseVerifiedAsset(a, MAX_RELEASE_ZIP_BYTES, env);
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
  fetchImpl: typeof fetch = fetch,
  options?: { env?: NodeJS.ProcessEnv }
): Promise<ParsedGitHubReleaseInfo | null> {
  const env = options?.env ?? process.env;
  const loopbackCfg = getLoopbackTestReleaseConfig(env);
  const apiUrl = loopbackCfg?.apiUrl ?? PUBLIC_GITHUB_LATEST_API_URL;
  const resp = await fetchWithValidatedRedirects(apiUrl, {
    headers: {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'AntigravityRemoteLiteBridge',
    },
    timeoutMs: 8_000,
    fetchImpl,
    validateHopUrl: (candidate) => isAllowedReleaseApiUrl(candidate, env),
  });
  if (!resp.ok) {
    await resp.body?.cancel().catch(() => {});
    return null;
  }
  const body = (await resp.json()) as unknown;
  return parseGitHubLatestReleaseJson(body, { env });
}

export async function computeFileSha256(filePath: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.once('error', reject);
    stream.once('end', () => resolve(hash.digest('hex').toLowerCase()));
  });
}

export async function downloadVerifiedReleaseAsset(
  asset: ReleaseAssetInfo,
  maxBytes: number,
  fetchImpl: typeof fetch = fetch,
  options?: { env?: NodeJS.ProcessEnv }
): Promise<Buffer> {
  const env = options?.env ?? process.env;
  if (!isAllowedReleaseDownloadUrl(asset.downloadUrl, env)) {
    throw new Error('Rejected untrusted release asset URL.');
  }
  const expectedSha = asset.sha256.trim().toLowerCase();
  if (!SHA256_HEX_REGEX.test(expectedSha)) {
    throw new Error('Missing valid SHA-256 digest for release asset.');
  }
  const resp = await fetchWithValidatedRedirects(asset.downloadUrl, {
    headers: {
      'User-Agent': 'AntigravityRemoteLiteBridge',
    },
    timeoutMs: 120_000,
    fetchImpl,
    validateHopUrl: (candidate, hop) =>
      isAllowedReleaseAssetRedirectUrl(candidate, asset.downloadUrl, hop, env),
  });
  if (!resp.ok || !resp.body) {
    await resp.body?.cancel().catch(() => {});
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
  if (actualSha !== expectedSha) {
    throw new Error('SHA-256 checksum mismatch on downloaded release asset.');
  }
  return Buffer.concat(chunks, total);
}

/**
 * Streams a GitHub Release asset directly to disk with bounded size cap & incremental SHA-256
 * verification, avoiding buffering 60–120 MB release zips in RAM.
 */
export async function downloadVerifiedReleaseAssetToFile(
  asset: ReleaseAssetInfo,
  targetFilePath: string,
  maxBytes: number = MAX_RELEASE_ZIP_BYTES,
  fetchImpl: typeof fetch = fetch,
  options?: { env?: NodeJS.ProcessEnv }
): Promise<string> {
  const env = options?.env ?? process.env;
  if (!isAllowedReleaseDownloadUrl(asset.downloadUrl, env)) {
    throw new Error('Rejected untrusted release asset URL.');
  }
  const expectedSha = asset.sha256.trim().toLowerCase();
  if (!SHA256_HEX_REGEX.test(expectedSha)) {
    throw new Error('Missing valid SHA-256 digest for release asset.');
  }

  const resp = await fetchWithValidatedRedirects(asset.downloadUrl, {
    headers: {
      'User-Agent': 'AntigravityRemoteLiteBridge',
    },
    timeoutMs: 180_000,
    fetchImpl,
    validateHopUrl: (candidate, hop) =>
      isAllowedReleaseAssetRedirectUrl(candidate, asset.downloadUrl, hop, env),
  });
  if (!resp.ok || !resp.body) {
    await resp.body?.cancel().catch(() => {});
    throw new Error(`Asset download failed with HTTP ${resp.status}.`);
  }

  const targetDir = path.dirname(targetFilePath);
  if (isSymlinkOrReparsePointSync(targetDir)) {
    throw new Error('Refusing to write release asset into symlinked directory.');
  }
  fs.mkdirSync(targetDir, { recursive: true });
  if (isSymlinkOrReparsePointSync(targetFilePath)) {
    throw new Error('Refusing to overwrite symlinked target asset file.');
  }
  const tmpPath = `${targetFilePath}.tmp-${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;

  const reader = resp.body.getReader();
  const hasher = crypto.createHash('sha256');
  const writeStream = fs.createWriteStream(tmpPath, { mode: 0o600 });
  let streamError: Error | null = null;
  let rejectWaiter: ((err: Error) => void) | null = null;
  writeStream.on('error', (err: Error) => {
    streamError = err;
    if (rejectWaiter) {
      const rej = rejectWaiter;
      rejectWaiter = null;
      rej(err);
    }
  });
  let total = 0;

  try {
    while (true) {
      if (streamError) throw streamError;
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error('Downloaded release asset exceeded size cap.');
      }
      const chunk = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
      hasher.update(chunk);
      if (streamError) throw streamError;
      if (!writeStream.write(chunk)) {
        await new Promise<void>((resolve, reject) => {
          if (streamError) {
            reject(streamError);
            return;
          }
          const onDrain = () => {
            rejectWaiter = null;
            resolve();
          };
          rejectWaiter = (err: Error) => {
            writeStream.off('drain', onDrain);
            reject(err);
          };
          writeStream.once('drain', onDrain);
        });
      }
    }

    if (streamError) throw streamError;
    await new Promise<void>((resolve, reject) => {
      if (streamError) {
        reject(streamError);
        return;
      }
      rejectWaiter = reject;
      writeStream.end(() => {
        rejectWaiter = null;
        if (streamError) reject(streamError);
        else resolve();
      });
    });

    const actualSha = hasher.digest('hex').toLowerCase();
    if (actualSha !== expectedSha) {
      throw new Error('SHA-256 checksum mismatch on downloaded release asset.');
    }

    renameWithRetrySync(tmpPath, targetFilePath);
    return targetFilePath;
  } catch (err) {
    rejectWaiter = null;
    try {
      writeStream.destroy();
    } catch {}
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

// ============================================================================
// Install Path Resolution & Developer Repo Guard
// ============================================================================

export interface BridgeInstallPaths {
  bridgeDir: string;
  installRootDir: string;
}

/**
 * Resolves `{ bridgeDir, installRootDir }` safely in both compiled (`bridge/dist/src/*.js`)
 * and tsx/dev (`bridge/src/*.ts`) execution modes.
 */
export function resolveBridgeInstallPaths(moduleUrl: string = import.meta.url): BridgeInstallPaths {
  const moduleDir = path.dirname(fileURLToPath(moduleUrl));
  const dirName = path.basename(moduleDir).toLowerCase();
  const parentName = path.basename(path.dirname(moduleDir)).toLowerCase();

  let bridgeDir: string;
  if (dirName === 'src' && parentName === 'dist') {
    bridgeDir = path.resolve(moduleDir, '..', '..');
  } else if (dirName === 'src') {
    bridgeDir = path.resolve(moduleDir, '..');
  } else {
    bridgeDir = path.resolve(moduleDir, '..', '..');
  }

  return {
    bridgeDir,
    installRootDir: path.resolve(bridgeDir, '..'),
  };
}

export type StandaloneIneligibleReason =
  | 'disabled_by_env'
  | 'automated_test_env'
  | 'non_windows_platform'
  | 'explicit_release_apk_path'
  | 'git_checkout'
  | 'bridge_ts_sources'
  | 'tsconfig_present'
  | 'android_project_present'
  | 'local_dist_apk_present'
  | 'symlink_install_root'
  | 'missing_standalone_markers';

export interface StandaloneInstallCheckResult {
  eligible: boolean;
  reason: StandaloneIneligibleReason | 'standalone_zip_install';
  installRootDir: string;
  bridgeDir: string;
}

export function isSymlinkOrReparsePointSync(targetPath: string): boolean {
  try {
    return fs.lstatSync(targetPath).isSymbolicLink();
  } catch {
    return false;
  }
}

function hasTypeScriptSources(dirPath: string): boolean {
  try {
    if (!fs.existsSync(dirPath)) return false;
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    return entries.some((ent) => ent.isFile() && ent.name.toLowerCase().endsWith('.ts'));
  } catch {
    return false;
  }
}

/**
 * Strict Developer Repo Guard:
 * Returns `eligible: true` ONLY for an external user's standalone Windows PC release folder
 * (`Antigravity-Remote-Lite-PC`, produced by `.github/workflows/build-apk.yml`) so developer
 * checkouts (`.git`, `bridge/src/*.ts`, `tsconfig.json`, `android/app/build.gradle.kts`,
 * `dist-apk`, `releaseApkPath`) are NEVER overwritten by public release zips.
 */
export function detectStandalonePcInstall(
  installRootDir: string,
  options?: {
    releaseApkPath?: string;
    env?: NodeJS.ProcessEnv;
    platform?: NodeJS.Platform;
    allowInTest?: boolean;
  }
): StandaloneInstallCheckResult {
  const resolvedRoot = path.resolve(installRootDir);
  const bridgeDir = path.join(resolvedRoot, 'bridge');
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;
  const allowInTest =
    options?.allowInTest === true || env.ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST === '1';

  const deny = (reason: StandaloneIneligibleReason): StandaloneInstallCheckResult => ({
    eligible: false,
    reason,
    installRootDir: resolvedRoot,
    bridgeDir,
  });

  if (env.ARL_DISABLE_PC_AUTO_UPDATE === '1') {
    return deny('disabled_by_env');
  }
  if (!allowInTest && isAutomatedTestEnvironment({ env })) {
    return deny('automated_test_env');
  }
  if (platform !== 'win32') {
    return deny('non_windows_platform');
  }
  if (options?.releaseApkPath && options.releaseApkPath.trim().length > 0) {
    return deny('explicit_release_apk_path');
  }
  if (isSymlinkOrReparsePointSync(resolvedRoot) || isSymlinkOrReparsePointSync(bridgeDir)) {
    return deny('symlink_install_root');
  }

  // Negative signals (developer / source checkout indicators — NEVER bypassed!)
  if (fs.existsSync(path.join(resolvedRoot, '.git'))) {
    return deny('git_checkout');
  }
  if (hasTypeScriptSources(path.join(bridgeDir, 'src'))) {
    return deny('bridge_ts_sources');
  }
  if (fs.existsSync(path.join(bridgeDir, 'tsconfig.json'))) {
    return deny('tsconfig_present');
  }
  if (fs.existsSync(path.join(resolvedRoot, 'android', 'app', 'build.gradle.kts'))) {
    return deny('android_project_present');
  }
  if (
    fs.existsSync(
      path.join(
        resolvedRoot,
        'dist-apk',
        'antigravity-remote-lite-apk',
        'antigravity-remote-lite-release.apk'
      )
    )
  ) {
    return deny('local_dist_apk_present');
  }

  // Positive signals (standalone zip structure from build-apk.yml)
  const hasLauncher = fs.existsSync(path.join(resolvedRoot, 'Start-Remote-Lite.cmd'));
  const hasCompiledIndex = fs.existsSync(path.join(bridgeDir, 'dist', 'src', 'index.js'));
  const hasPackageJson = fs.existsSync(path.join(bridgeDir, 'package.json'));
  if (!hasLauncher || !hasCompiledIndex || !hasPackageJson) {
    return deny('missing_standalone_markers');
  }

  return {
    eligible: true,
    reason: 'standalone_zip_install',
    installRootDir: resolvedRoot,
    bridgeDir,
  };
}

// ============================================================================
// Hardened Two-Pass `.NET ZipFile` Extraction + Atomic Backup & Rollback
// ============================================================================

/**
 * Hardened Windows PowerShell 5.1+ `.NET` ZipFile extractor:
 *  - Loads both `System.IO.Compression` and `System.IO.Compression.FileSystem`.
 *  - Reads all inputs strictly via environment variables (fixes v1.0.4 `-Command` `$args[0]` bug).
 *  - Pass 1 atomically validates every entry before writing a single byte:
 *      - Entry count cap
 *      - Zip-Slip (`..`, `.`, rooted `/` / `\`, UNC, drive/ADS `:`, NUL/control/invalid chars,
 *        reserved Windows device names, trailing dot/space)
 *      - Unix symlinks (`S_IFLNK = 0xA000`) & special file types via `(($extAttr -shr 16) -band 0xFFFF)`
 *      - Windows `ReparsePoint` (`0x0400`)
 *      - Duplicate normalized destination paths (case-insensitive)
 *      - Strict `GetFullPath` containment prefix check
 *  - Pass 2 streams decompressed bytes with a 64 KiB buffer, enforcing LIVE byte caps (defeats
 *    spoofed-header Zip-Bombs) while skipping `bridge/bin/*`, `bridge/bridge.config.local.json`,
 *    `.git/*`, and `bridge/src/*`.
 */
export const SAFE_DOTNET_ZIP_EXTRACT_PS_SCRIPT = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$zipPath = [string]$env:ARL_ZIP_PATH
$destRoot = [string]$env:ARL_EXTRACT_DIR
$maxEntries = [int64]$env:ARL_MAX_ENTRIES
$maxFileBytes = [int64]$env:ARL_MAX_FILE_BYTES
$maxTotalBytes = [int64]$env:ARL_MAX_TOTAL_BYTES

if (-not $zipPath -or -not (Test-Path -LiteralPath $zipPath)) {
  throw 'ZIP archive path is missing.'
}
if (-not $destRoot) {
  throw 'Extraction destination directory is missing.'
}
if ($maxEntries -le 0 -or $maxFileBytes -le 0 -or $maxTotalBytes -le 0) {
  throw 'Invalid ZIP extraction limits.'
}

$destFull = [System.IO.Path]::GetFullPath($destRoot)
[System.IO.Directory]::CreateDirectory($destFull) | Out-Null
$destPrefix = $destFull.TrimEnd('\\', '/') + [System.IO.Path]::DirectorySeparatorChar

$reservedRegex = '^(?i)(CON|PRN|AUX|NUL|CLOCK\\$|CONIN\\$|CONOUT\\$|COM[0-9\\u00B9\\u00B2\\u00B3]|LPT[0-9\\u00B9\\u00B2\\u00B3])(\\s*\\.|\\s*$)'

function Assert-NoReparseAncestor([string]$pathToCheck, [string]$rootFull) {
  $cur = $pathToCheck
  while ($cur -and $cur.Length -ge $rootFull.Length) {
    if ([System.IO.File]::Exists($cur) -or [System.IO.Directory]::Exists($cur)) {
      $attrs = [System.IO.File]::GetAttributes($cur)
      if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Rejected reparse point/symlink at destination: $cur"
      }
    }
    if ($cur.Equals($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) { break }
    $parent = [System.IO.Path]::GetDirectoryName($cur)
    if (-not $parent -or $parent -eq $cur) { break }
    $cur = $parent
  }
}

function Test-IsSkippedRelPath([string]$relLower) {
  return (
    $relLower -eq 'bridge/bin' -or
    $relLower.StartsWith('bridge/bin/') -or
    $relLower -eq 'bridge/bridge.config.local.json' -or
    $relLower -eq '.git' -or
    $relLower.StartsWith('.git/') -or
    $relLower -eq 'bridge/src' -or
    $relLower.StartsWith('bridge/src/')
  )
}

$archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
try {
  $entries = $archive.Entries
  if ($entries.Count -eq 0) {
    throw 'ZIP archive is empty.'
  }
  if ($entries.Count -gt $maxEntries) {
    throw "ZIP archive exceeded max entry count ($maxEntries)."
  }

  $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
  $topLevelNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
  $validated = New-Object 'System.Collections.Generic.List[object]'

  # Pass 1: Strict validation of every entry before writing a single byte to disk
  foreach ($entry in $entries) {
    $rawName = [string]$entry.FullName
    if ([string]::IsNullOrWhiteSpace($rawName)) {
      throw 'ZIP contains an empty entry name.'
    }
    if ($rawName -match '[\\x00-\\x1F\\x7F]') {
      throw 'ZIP entry contains control characters.'
    }
    if ($rawName.StartsWith('/') -or $rawName.StartsWith('\\')) {
      throw "ZIP entry has rooted/UNC path: $rawName"
    }
    if ($rawName.Contains(':')) {
      throw "ZIP entry contains forbidden drive/ADS colon: $rawName"
    }
    if ($rawName -match '[*?"<>|]') {
      throw "ZIP entry contains invalid Windows filename character: $rawName"
    }

    # Check Unix mode (upper 16 bits) & Windows attributes (lower 16 bits) for symlinks/reparse/special files
    $extAttr = [int]$entry.ExternalAttributes
    $unixMode = (($extAttr -shr 16) -band 0xFFFF)
    $unixType = ($unixMode -band 0xF000)
    $winAttr = ($extAttr -band 0xFFFF)
    if (($winAttr -band 0x0400) -ne 0) {
      throw "ZIP entry has Windows ReparsePoint attribute: $rawName"
    }
    if ($unixType -ne 0 -and $unixType -ne 0x8000 -and $unixType -ne 0x4000) {
      throw ("ZIP entry has disallowed Unix file type (0x{0:X4}): {1}" -f $unixType, $rawName)
    }

    $isDir = $rawName.EndsWith('/') -or $rawName.EndsWith('\\') -or ($unixType -eq 0x4000)
    $trimmed = $rawName.TrimEnd('/', '\\')
    if (-not $trimmed) { continue }

    $segments = $trimmed -split '[/\\\\]+'
    $cleanSegments = New-Object 'System.Collections.Generic.List[string]'
    foreach ($seg in $segments) {
      if ([string]::IsNullOrEmpty($seg)) {
        throw "ZIP entry has empty path segment: $rawName"
      }
      if ($seg -eq '.' -or $seg -eq '..') {
        throw "ZIP entry contains path traversal segment: $rawName"
      }
      if ($seg.EndsWith('.') -or $seg.EndsWith(' ')) {
        throw "ZIP entry contains trailing dot/space segment: $rawName"
      }
      if ($seg -match $reservedRegex) {
        throw "ZIP entry contains reserved Windows device name: $rawName"
      }
      $cleanSegments.Add($seg)
    }
    if ($cleanSegments.Count -eq 0) { continue }

    $normRel = [string]::Join('/', $cleanSegments)
    if (-not $isDir) {
      if (-not $seenPaths.Add($normRel)) {
        throw "ZIP contains duplicate entry path: $normRel"
      }
    }
    $normLowerForTop = $normRel.ToLowerInvariant()
    if (-not (Test-IsSkippedRelPath $normLowerForTop)) {
      [void]$topLevelNames.Add($cleanSegments[0])
    }

    $winRel = [string]::Join([System.IO.Path]::DirectorySeparatorChar, $cleanSegments)
    $fullTarget = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($destFull, $winRel))
    if (-not $fullTarget.StartsWith($destPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
      throw "ZIP entry escapes destination directory: $rawName"
    }

    $validated.Add([PSCustomObject]@{
      Entry = $entry
      NormRel = $normRel
      Segments = $cleanSegments.ToArray()
      FullTarget = $fullTarget
      IsDir = $isDir
    })
  }

  $singleTopFolder = $false
  if ($topLevelNames.Count -eq 1) {
    $onlyTop = $null
    foreach ($n in $topLevelNames) { $onlyTop = $n; break }
    $onlyTopLower = if ($onlyTop) { $onlyTop.ToLowerInvariant() } else { '' }
    if ($onlyTopLower -and $onlyTopLower -ne 'bridge' -and $onlyTopLower -ne '.git') {
      $singleTopFolder = $true
    }
  }

  $totalExtracted = [int64]0
  $buf = New-Object byte[] 65536

  # Pass 2: Extract allowed entries with live byte-counter Zip-Bomb protection
  foreach ($item in $validated) {
    $hasGitSegment = $false
    foreach ($segCheck in $item.Segments) {
      if ($segCheck.ToLowerInvariant() -eq '.git') { $hasGitSegment = $true; break }
    }
    if ($hasGitSegment) {
      continue
    }

    $rawLowerRel = $item.NormRel.ToLowerInvariant()
    $strippedFirstLower = ''
    if ($item.Segments.Length -gt 1) {
      $strippedFirstLower = ([string]::Join('/', $item.Segments[1..($item.Segments.Length - 1)])).ToLowerInvariant()
    }

    if (
      (Test-IsSkippedRelPath $rawLowerRel) -or
      ($strippedFirstLower -and (Test-IsSkippedRelPath $strippedFirstLower))
    ) {
      continue
    }

    $logicalRel = $item.NormRel
    if ($singleTopFolder -and $item.Segments.Length -gt 1) {
      $logicalRel = [string]::Join('/', $item.Segments[1..($item.Segments.Length - 1)])
    } elseif ($singleTopFolder -and $item.Segments.Length -eq 1 -and $item.IsDir) {
      Assert-NoReparseAncestor $item.FullTarget $destFull
      [System.IO.Directory]::CreateDirectory($item.FullTarget) | Out-Null
      continue
    }

    if ($item.IsDir) {
      Assert-NoReparseAncestor $item.FullTarget $destFull
      [System.IO.Directory]::CreateDirectory($item.FullTarget) | Out-Null
      continue
    }

    $parentDir = [System.IO.Path]::GetDirectoryName($item.FullTarget)
    if ($parentDir) {
      Assert-NoReparseAncestor $parentDir $destFull
      [System.IO.Directory]::CreateDirectory($parentDir) | Out-Null
    }
    Assert-NoReparseAncestor $item.FullTarget $destFull

    $inStream = $item.Entry.Open()
    try {
      $outStream = [System.IO.File]::Open(
        $item.FullTarget,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
      )
      try {
        $entryBytes = [int64]0
        while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {
          $entryBytes += $read
          $totalExtracted += $read
          if ($entryBytes -gt $maxFileBytes) {
            throw "ZIP entry exceeded single-file decompressed cap ($maxFileBytes bytes): $logicalRel"
          }
          if ($totalExtracted -gt $maxTotalBytes) {
            throw "ZIP archive exceeded total decompressed cap ($maxTotalBytes bytes)."
          }
          $outStream.Write($buf, 0, $read)
        }
      } finally {
        $outStream.Dispose()
      }
    } finally {
      $inStream.Dispose()
    }
  }
} finally {
  $archive.Dispose()
}
`.trim();

export interface ExtractZipOptions {
  maxEntries?: number;
  maxSingleFileBytes?: number;
  maxTotalUncompressedBytes?: number;
  timeoutMs?: number;
}

/**
 * Extracts a verified PC release ZIP asynchronously using `.NET ZipFile` in PowerShell
 * with full Zip-Slip, symlink/reparse, and Zip-Bomb protection (never blocks Node event loop).
 */
export async function extractVerifiedPcZipSafely(
  zipFilePath: string,
  extractDir: string,
  options?: ExtractZipOptions
): Promise<void> {
  if (process.platform !== 'win32') {
    throw new Error('Safe Windows ZIP extraction requires Windows PowerShell.');
  }
  fs.mkdirSync(extractDir, { recursive: true });
  await new Promise<void>((resolve, reject) => {
    execFile(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-WindowStyle',
        'Hidden',
        '-Command',
        SAFE_DOTNET_ZIP_EXTRACT_PS_SCRIPT,
      ],
      {
        windowsHide: true,
        timeout: options?.timeoutMs ?? 90_000,
        maxBuffer: 256 * 1024,
        env: {
          ...process.env,
          ARL_ZIP_PATH: path.resolve(zipFilePath),
          ARL_EXTRACT_DIR: path.resolve(extractDir),
          ARL_MAX_ENTRIES: String(options?.maxEntries ?? MAX_PC_ZIP_ENTRIES),
          ARL_MAX_FILE_BYTES: String(options?.maxSingleFileBytes ?? MAX_PC_ZIP_SINGLE_FILE_BYTES),
          ARL_MAX_TOTAL_BYTES: String(
            options?.maxTotalUncompressedBytes ?? MAX_PC_ZIP_TOTAL_UNCOMPRESSED_BYTES
          ),
        },
      },
      (err, _stdout, stderr) => {
        if (err) {
          const detail = stderr?.trim().split(/\r?\n/)[0]?.slice(0, 220) || err.message;
          reject(new Error(`Safe ZIP extraction failed: ${detail}`));
          return;
        }
        resolve();
      }
    );
  });
}

export interface ApplyPcBridgeZipUpdateOptions {
  /**
   * Retained for explicit caller intent (`true` by default). In v1.0.5+, the updater NEVER calls
   * `Stop-ScheduledTask` directly; daemon restarts flow cleanly through `/admin/pc-update/restart`
   * or `PcAutoUpdater`'s graceful restart hook with detached liveness safety net.
   */
  skipTaskRestart?: boolean;
  /** Passed to Developer Repo Guard (strictly refuses overwriting owner checkout). */
  releaseApkPath?: string;
  /** Test-only override for running unit/E2E tests inside `node --test`. */
  allowInTest?: boolean;
  /** Optional custom extractor for unit tests. */
  extractZipFn?: (zipFilePath: string, extractDir: string) => Promise<void>;
}

function readDependenciesSignature(packageJsonPath: string): string | null {
  try {
    if (!fs.existsSync(packageJsonPath)) return null;
    const parsed = JSON.parse(fs.readFileSync(packageJsonPath, 'utf8')) as {
      dependencies?: Record<string, unknown>;
    };
    const deps = parsed?.dependencies;
    if (!deps || typeof deps !== 'object') return '{}';
    const sortedEntries = Object.keys(deps)
      .sort()
      .map((k) => [k, deps[k]]);
    return JSON.stringify(sortedEntries);
  } catch {
    return null;
  }
}

async function renameWithWindowsRetry(srcPath: string, dstPath: string, retries = 4): Promise<void> {
  let lastErr: unknown;
  for (let i = 0; i < retries; i++) {
    try {
      fs.renameSync(srcPath, dstPath);
      return;
    } catch (err) {
      lastErr = err;
      const code = (err as NodeJS.ErrnoException)?.code;
      if ((code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') && i < retries - 1) {
        await new Promise((r) => setTimeout(r, 150 * (i + 1)));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

function assertNotSymlinkIfExists(targetPath: string): void {
  if (isSymlinkOrReparsePointSync(targetPath)) {
    throw new Error(`Refusing to modify symlink/reparse point: ${path.basename(targetPath)}`);
  }
}

function copyFileAtomicSameVolume(srcFile: string, dstFile: string, suffix: string): void {
  assertNotSymlinkIfExists(srcFile);
  assertNotSymlinkIfExists(dstFile);
  const tmpFile = `${dstFile}.new-${suffix}`;
  try {
    fs.copyFileSync(srcFile, tmpFile);
    renameWithRetrySync(tmpFile, dstFile);
  } catch (err) {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {}
    throw err;
  }
}

/**
 * Applies a verified standalone Windows PC release ZIP file to `installRootDir` with:
 *  - Strict Developer Repo Guard (refuses overwriting `.git` / `bridge/src` / `dist-apk`)
 *  - Safe two-pass `.NET ZipFile` extraction (skips `bridge/bin/*` & `bridge/bridge.config.local.json`)
 *  - Same-volume staging (`bridge/dist.new-<pid>-<ts>`) + atomic backup (`bridge/dist.bak-<pid>-<ts>`)
 *  - Full rollback of `bridge/dist`, `bridge/scripts`, `bridge/node_modules`, and manifest files on failure
 *  - Zero `Stop-ScheduledTask` calls (safe for both in-daemon self-update and setup-cli `[U]`)
 */
export async function applyPcBridgeZipFileUpdate(
  zipFilePath: string,
  installRootDir: string,
  options?: ApplyPcBridgeZipUpdateOptions
): Promise<{ updatedNodeModules: boolean }> {
  const guard = detectStandalonePcInstall(installRootDir, {
    releaseApkPath: options?.releaseApkPath,
    allowInTest: options?.allowInTest,
  });
  if (!guard.eligible) {
    throw new Error(`Refusing PC Bridge self-update (${guard.reason}).`);
  }

  const resolvedRoot = guard.installRootDir;
  const dstBridge = guard.bridgeDir;
  const suffix = `${process.pid}-${Date.now()}`;
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'arl-pc-upd-'));
  const extractDir = path.join(tmpRoot, 'extracted');

  const dstDist = path.join(dstBridge, 'dist');
  const stagedDistNew = path.join(dstBridge, `dist.new-${suffix}`);
  const distBackup = path.join(dstBridge, `dist.bak-${suffix}`);

  const dstScripts = path.join(dstBridge, 'scripts');
  const stagedScriptsNew = path.join(dstBridge, `scripts.new-${suffix}`);
  const scriptsBackup = path.join(dstBridge, `scripts.bak-${suffix}`);

  const dstNodeModules = path.join(dstBridge, 'node_modules');
  const stagedNodeModulesNew = path.join(dstBridge, `node_modules.new-${suffix}`);
  const nodeModulesBackup = path.join(dstBridge, `node_modules.bak-${suffix}`);

  const fileBackupDir = path.join(dstBridge, `.update-files-bak-${suffix}`);
  const backedUpFiles: Array<{ dstPath: string; backupPath: string; existed: boolean }> = [];

  let distSwapped = false;
  let scriptsSwapped = false;
  let nodeModulesSwapped = false;

  try {
    const extractFn = options?.extractZipFn ?? extractVerifiedPcZipSafely;
    await extractFn(zipFilePath, extractDir);

    const entries = fs.readdirSync(extractDir, { withFileTypes: true });
    const stageRoot =
      entries.length === 1 &&
      entries[0].isDirectory() &&
      entries[0].name.toLowerCase() !== 'bridge'
        ? path.join(extractDir, entries[0].name)
        : extractDir;

    const stageBridge = path.join(stageRoot, 'bridge');
    const stageDist = path.join(stageBridge, 'dist');
    const stageDistIndex = path.join(stageDist, 'src', 'index.js');
    const stageDistSetup = path.join(stageDist, 'src', 'setup-cli.js');
    const stagePkgJson = path.join(stageBridge, 'package.json');

    if (
      !fs.existsSync(stageDistIndex) ||
      !fs.existsSync(stageDistSetup) ||
      !fs.existsSync(stagePkgJson)
    ) {
      throw new Error(
        'Update archive is missing required compiled bridge/dist/src/{index,setup-cli}.js or bridge/package.json.'
      );
    }

    // Destination symlink checks before mutating anything
    assertNotSymlinkIfExists(dstDist);
    assertNotSymlinkIfExists(dstScripts);
    assertNotSymlinkIfExists(dstNodeModules);

    // Determine whether prod node_modules needs updating (only if missing or dependencies changed)
    const stageNodeModules = path.join(stageBridge, 'node_modules');
    const oldDepsSig = readDependenciesSignature(path.join(dstBridge, 'package.json'));
    const newDepsSig = readDependenciesSignature(stagePkgJson);
    const shouldUpdateNodeModules =
      fs.existsSync(stageNodeModules) &&
      (!fs.existsSync(dstNodeModules) || oldDepsSig !== newDepsSig);

    const stageScripts = path.join(stageBridge, 'scripts');
    const shouldUpdateScripts = fs.existsSync(stageScripts);

    // Phase 1: Stage new directories on the SAME volume as dstBridge (original files untouched!)
    fs.cpSync(stageDist, stagedDistNew, { recursive: true, force: true, verbatimSymlinks: false });
    if (!fs.existsSync(path.join(stagedDistNew, 'src', 'index.js'))) {
      throw new Error('Staged bridge/dist verification failed.');
    }

    if (shouldUpdateScripts) {
      fs.cpSync(stageScripts, stagedScriptsNew, {
        recursive: true,
        force: true,
        verbatimSymlinks: false,
      });
    }

    if (shouldUpdateNodeModules) {
      fs.cpSync(stageNodeModules, stagedNodeModulesNew, {
        recursive: true,
        force: true,
        verbatimSymlinks: false,
      });
    }

    // Phase 2: Back up individual manifest/launcher files before replacement
    const fileReplacements: Array<{ src: string; dst: string; key: string }> = [];
    for (const topFile of ['Start-Remote-Lite.cmd', 'Stop-Remote-Lite.cmd', 'README.md', 'LICENSE']) {
      const s = path.join(stageRoot, topFile);
      if (fs.existsSync(s)) {
        fileReplacements.push({
          src: s,
          dst: path.join(resolvedRoot, topFile),
          key: `top-${topFile}`,
        });
      }
    }
    for (const bFile of ['package.json', 'bridge.config.example.json']) {
      const s = path.join(stageBridge, bFile);
      if (fs.existsSync(s)) {
        fileReplacements.push({
          src: s,
          dst: path.join(dstBridge, bFile),
          key: `bridge-${bFile}`,
        });
      }
    }

    fs.mkdirSync(fileBackupDir, { recursive: true });
    for (const rep of fileReplacements) {
      assertNotSymlinkIfExists(rep.dst);
      const backupPath = path.join(fileBackupDir, rep.key);
      const existed = fs.existsSync(rep.dst);
      if (existed) {
        fs.copyFileSync(rep.dst, backupPath);
      }
      backedUpFiles.push({ dstPath: rep.dst, backupPath, existed });
    }

    // Phase 3: Atomic swaps with full rollback on ANY failure
    try {
      if (fs.existsSync(dstDist)) {
        await renameWithWindowsRetry(dstDist, distBackup);
      }
      await renameWithWindowsRetry(stagedDistNew, dstDist);
      distSwapped = true;

      if (shouldUpdateScripts) {
        if (fs.existsSync(dstScripts)) {
          await renameWithWindowsRetry(dstScripts, scriptsBackup);
        }
        await renameWithWindowsRetry(stagedScriptsNew, dstScripts);
        scriptsSwapped = true;
      }

      if (shouldUpdateNodeModules) {
        if (fs.existsSync(dstNodeModules)) {
          await renameWithWindowsRetry(dstNodeModules, nodeModulesBackup);
        }
        await renameWithWindowsRetry(stagedNodeModulesNew, dstNodeModules);
        nodeModulesSwapped = true;
      }

      for (const rep of fileReplacements) {
        copyFileAtomicSameVolume(rep.src, rep.dst, suffix);
      }
    } catch (swapErr) {
      // Atomic Rollback
      for (const entry of backedUpFiles) {
        try {
          if (entry.existed && fs.existsSync(entry.backupPath)) {
            fs.copyFileSync(entry.backupPath, entry.dstPath);
          } else if (!entry.existed && fs.existsSync(entry.dstPath)) {
            fs.unlinkSync(entry.dstPath);
          }
        } catch {}
      }
      if (nodeModulesSwapped || (!fs.existsSync(dstNodeModules) && fs.existsSync(nodeModulesBackup))) {
        try {
          if (fs.existsSync(dstNodeModules)) {
            fs.rmSync(dstNodeModules, { recursive: true, force: true });
          }
          if (fs.existsSync(nodeModulesBackup)) {
            fs.renameSync(nodeModulesBackup, dstNodeModules);
          }
        } catch {}
      }
      if (scriptsSwapped || (!fs.existsSync(dstScripts) && fs.existsSync(scriptsBackup))) {
        try {
          if (fs.existsSync(dstScripts)) {
            fs.rmSync(dstScripts, { recursive: true, force: true });
          }
          if (fs.existsSync(scriptsBackup)) {
            fs.renameSync(scriptsBackup, dstScripts);
          }
        } catch {}
      }
      if (distSwapped || (!fs.existsSync(dstDist) && fs.existsSync(distBackup))) {
        try {
          if (fs.existsSync(dstDist)) {
            fs.rmSync(dstDist, { recursive: true, force: true });
          }
          if (fs.existsSync(distBackup)) {
            fs.renameSync(distBackup, dstDist);
          }
        } catch {}
      }
      throw swapErr;
    }

    // Phase 4: Best-effort cleanup of backups after verified swap
    for (const cleanupPath of [distBackup, scriptsBackup, nodeModulesBackup, fileBackupDir]) {
      try {
        if (fs.existsSync(cleanupPath)) {
          fs.rmSync(cleanupPath, { recursive: true, force: true });
        }
      } catch {}
    }

    return { updatedNodeModules: shouldUpdateNodeModules };
  } finally {
    for (const residual of [
      stagedDistNew,
      stagedScriptsNew,
      stagedNodeModulesNew,
      fileBackupDir,
      tmpRoot,
    ]) {
      try {
        if (fs.existsSync(residual)) {
          fs.rmSync(residual, { recursive: true, force: true });
        }
      } catch {}
    }
  }
}

/**
 * Buffer wrapper around `applyPcBridgeZipFileUpdate` (used by `setup-cli.ts` `[U]` and tests).
 */
export async function applyPcBridgeZipUpdate(
  zipBytes: Buffer,
  installRootDir: string,
  options?: ApplyPcBridgeZipUpdateOptions
): Promise<{ updatedNodeModules: boolean }> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arl-pc-buf-'));
  const zipPath = path.join(tmpDir, 'update.zip');
  try {
    fs.writeFileSync(zipPath, zipBytes, { mode: 0o600 });
    return await applyPcBridgeZipFileUpdate(zipPath, installRootDir, options);
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  }
}
