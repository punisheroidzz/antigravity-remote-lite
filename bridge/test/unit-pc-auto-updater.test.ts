import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { WebSocket } from 'ws';
import { BRIDGE_VERSION } from '../src/config.js';
import {
  buildArl2CanonicalString,
  buildEnrollTranscript,
  clientStartWsE2eeHandshake,
  computeEnrollClientProof,
  computeEnrollInitTag,
  computeX25519SharedSecret,
  decryptAes256GcmB64Url,
  deriveEnrollAuthKey,
  deriveEnrollSessionKeys,
  deriveMasterKeyId,
  EMPTY_SHA256_HEX,
  encryptAes256GcmB64Url,
  generateX25519Keypair,
} from '../src/e2ee.js';
import {
  applyPcBridgeZipFileUpdate,
  applyPcBridgeZipUpdate,
  detectStandalonePcInstall,
  downloadVerifiedReleaseAsset,
  downloadVerifiedReleaseAssetToFile,
  extractVerifiedPcZipSafely,
  fetchLatestPublicRelease,
  getLoopbackTestReleaseConfig,
  isAllowedReleaseAssetRedirectUrl,
  isAllowedReleaseDownloadUrl,
  MAX_RELEASE_ZIP_BYTES,
  parseGitHubLatestReleaseJson,
  type ParsedGitHubReleaseInfo,
} from '../src/github-release-updater.js';
import {
  applyDeferredPendingUpdateOnBoot,
  buildDetachedRelaunchGuardScript,
  buildRelaunchArgsFromArgv,
  ensureCachedVerifiedPcZip,
  getPcUpdateCacheDir,
  PcAutoUpdater,
  readPendingPcUpdateMarker,
  removeBridgeStartupPidMarker,
  resolveLoopbackTestTimingOverrides,
  sanitizeClientVersionHeader,
  writeBridgeStartupPidMarker,
  writePendingPcUpdateMarker,
} from '../src/pc-auto-updater.js';
import { BridgeServer } from '../src/server.js';
import { runSetupCli } from '../src/setup-cli.js';
import type { BridgeConfig } from '../src/types.js';

const tmpDirs: string[] = [];

function makeTmpDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tmpDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  }
});

interface CraftedZipEntry {
  name: string;
  content?: string | Buffer;
  externalAttributes?: number;
  isDir?: boolean;
}

/**
 * Builds a real `.zip` archive using Windows `.NET System.IO.Compression.ZipArchive` so tests can
 * craft exact paths, Unix modes (`S_IFLNK = 0xA1FF0000`), Windows `ReparsePoint` (`0x0400`),
 * duplicates, and high-compression Zip-Bomb payloads.
 */
function buildCraftedZipFile(zipPath: string, entries: CraftedZipEntry[]): Buffer {
  const manifest = entries.map((e) => ({
    name: e.name,
    b64: e.content === undefined ? null : Buffer.from(e.content).toString('base64'),
    extAttr: e.externalAttributes === undefined ? null : (e.externalAttributes | 0),
    isDir: Boolean(e.isDir),
  }));
  const manifestPath = `${zipPath}.manifest.json`;
  fs.writeFileSync(manifestPath, JSON.stringify(manifest), 'utf8');
  const psScript = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zipOut = [string]$env:ARL_BUILD_ZIP_OUT
$manifestFile = [string]$env:ARL_BUILD_ZIP_MANIFEST
if (Test-Path -LiteralPath $zipOut) { Remove-Item -LiteralPath $zipOut -Force }
$items = Get-Content -LiteralPath $manifestFile -Raw -Encoding UTF8 | ConvertFrom-Json
if ($items -isnot [System.Array]) { $items = @($items) }
$archive = [System.IO.Compression.ZipFile]::Open($zipOut, [System.IO.Compression.ZipArchiveMode]::Create)
try {
  foreach ($it in $items) {
    $entry = $archive.CreateEntry([string]$it.name, [System.IO.Compression.CompressionLevel]::Optimal)
    if ($null -ne $it.extAttr) {
      $entry.ExternalAttributes = [int]$it.extAttr
    }
    if (-not $it.isDir -and $null -ne $it.b64) {
      $bytes = [Convert]::FromBase64String([string]$it.b64)
      $s = $entry.Open()
      try { $s.Write($bytes, 0, $bytes.Length) } finally { $s.Dispose() }
    }
  }
} finally {
  $archive.Dispose()
}
`.trim();
  try {
    execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', psScript],
      {
        windowsHide: true,
        timeout: 30_000,
        env: {
          ...process.env,
          ARL_BUILD_ZIP_OUT: path.resolve(zipPath),
          ARL_BUILD_ZIP_MANIFEST: path.resolve(manifestPath),
        },
      }
    );
    return fs.readFileSync(zipPath);
  } finally {
    try {
      if (fs.existsSync(manifestPath)) fs.unlinkSync(manifestPath);
    } catch {}
  }
}

function createMockStandaloneInstall(
  rootDir: string,
  options?: {
    version?: string;
    deps?: Record<string, string>;
    indexMarker?: string;
  }
): void {
  const ver = options?.version ?? '1.0.5';
  const deps = options?.deps ?? { ws: '^8.18.1' };
  const bridgeDir = path.join(rootDir, 'bridge');
  fs.mkdirSync(path.join(bridgeDir, 'dist', 'src'), { recursive: true });
  fs.mkdirSync(path.join(bridgeDir, 'scripts'), { recursive: true });
  fs.mkdirSync(path.join(bridgeDir, 'bin'), { recursive: true });
  fs.mkdirSync(path.join(bridgeDir, 'node_modules', 'ws'), { recursive: true });

  fs.writeFileSync(path.join(rootDir, 'Start-Remote-Lite.cmd'), `@echo off\necho v${ver}\n`, 'utf8');
  fs.writeFileSync(path.join(rootDir, 'README.md'), `# v${ver}\n`, 'utf8');
  fs.writeFileSync(
    path.join(bridgeDir, 'package.json'),
    JSON.stringify({ name: 'antigravity-remote-lite-bridge', version: ver, dependencies: deps }, null, 2),
    'utf8'
  );
  fs.writeFileSync(
    path.join(bridgeDir, 'bridge.config.local.json'),
    JSON.stringify({ serverName: 'USER-LOCAL-CONFIG-MUST-SURVIVE', port: 8080 }, null, 2),
    'utf8'
  );
  fs.writeFileSync(
    path.join(bridgeDir, 'dist', 'src', 'index.js'),
    `// ${options?.indexMarker ?? `old-index-${ver}`}\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(bridgeDir, 'dist', 'src', 'setup-cli.js'),
    `// old-setup-${ver}\n`,
    'utf8'
  );
  fs.writeFileSync(
    path.join(bridgeDir, 'scripts', 'install-autostart.ps1'),
    `# old-script-${ver}\n`,
    'utf8'
  );
  fs.writeFileSync(path.join(bridgeDir, 'bin', 'node.exe'), 'ORIGINAL-NODE-BINARY', 'utf8');
  fs.writeFileSync(
    path.join(bridgeDir, 'node_modules', 'ws', 'index.js'),
    '// original-ws-module\n',
    'utf8'
  );
}

function buildValidStandaloneReleaseZip(
  zipPath: string,
  options?: {
    version?: string;
    deps?: Record<string, string>;
    indexMarker?: string;
    includeSkippedSensitiveEntries?: boolean;
  }
): { zipPath: string; zipBytes: Buffer; sha256: string } {
  const ver = options?.version ?? '1.0.6';
  const deps = options?.deps ?? { ws: '^8.18.1' };
  const top = 'Antigravity-Remote-Lite-PC';
  const entries: CraftedZipEntry[] = [
    { name: `${top}/Start-Remote-Lite.cmd`, content: `@echo off\necho v${ver}\n` },
    { name: `${top}/Stop-Remote-Lite.cmd`, content: `@echo off\necho stop v${ver}\n` },
    { name: `${top}/README.md`, content: `# v${ver}\n` },
    { name: `${top}/LICENSE`, content: 'MIT\n' },
    {
      name: `${top}/bridge/package.json`,
      content: JSON.stringify(
        { name: 'antigravity-remote-lite-bridge', version: ver, dependencies: deps },
        null,
        2
      ),
    },
    { name: `${top}/bridge/bridge.config.example.json`, content: '{"port":8080}\n' },
    {
      name: `${top}/bridge/dist/src/index.js`,
      content: `// ${options?.indexMarker ?? `updated-index-${ver}`}\n`,
    },
    { name: `${top}/bridge/dist/src/setup-cli.js`, content: `// updated-setup-${ver}\n` },
    {
      name: `${top}/bridge/scripts/install-autostart.ps1`,
      content: `# updated-script-${ver}\n`,
    },
    {
      name: `${top}/bridge/scripts/stop-bridge.ps1`,
      content: `# stop-script-${ver}\n`,
    },
    {
      name: `${top}/bridge/node_modules/ws/index.js`,
      content: `// updated-ws-module-${ver}\n`,
    },
  ];
  if (options?.includeSkippedSensitiveEntries) {
    entries.push(
      { name: `${top}/bridge/bin/node.exe`, content: 'SHOULD-BE-SKIPPED-NODE' },
      { name: `${top}/bridge/bin/cloudflared.exe`, content: 'SHOULD-BE-SKIPPED-CF' },
      {
        name: `${top}/bridge/bridge.config.local.json`,
        content: '{"serverName":"OVERWRITTEN-BAD"}',
      },
      { name: `${top}/.git/HEAD`, content: 'ref: refs/heads/evil\n' },
      { name: `${top}/bridge/src/evil.ts`, content: 'export const evil = true;\n' }
    );
  }
  const zipBytes = buildCraftedZipFile(zipPath, entries);
  const sha256 = crypto.createHash('sha256').update(zipBytes).digest('hex').toLowerCase();
  return { zipPath, zipBytes, sha256 };
}

async function rawHttpRequest(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string | Buffer;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: options.port,
        method: options.method,
        path: options.path,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          });
        });
      }
    );
    req.once('error', reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

describe('Antigravity Remote Lite v1.0.5 — PC Auto-Updater Security & Lifecycle', () => {
  it('detectStandalonePcInstall enforces Developer Repo Guard on every negative signal and accepts clean standalone installs', () => {
    const cleanRoot = makeTmpDir('arl-standalone-ok-');
    createMockStandaloneInstall(cleanRoot);

    // 1. Rejects automated test environment by default
    const defaultCheck = detectStandalonePcInstall(cleanRoot);
    assert.equal(defaultCheck.eligible, false);
    assert.equal(defaultCheck.reason, 'automated_test_env');

    // 2. Accepts clean standalone folder when allowInTest=true on win32
    const okCheck = detectStandalonePcInstall(cleanRoot, { allowInTest: true, platform: 'win32' });
    assert.equal(okCheck.eligible, true);
    assert.equal(okCheck.reason, 'standalone_zip_install');

    // 3. ARL_DISABLE_PC_AUTO_UPDATE=1 overrides allowInTest
    assert.equal(
      detectStandalonePcInstall(cleanRoot, {
        allowInTest: true,
        platform: 'win32',
        env: { ARL_DISABLE_PC_AUTO_UPDATE: '1' },
      }).reason,
      'disabled_by_env'
    );

    // 4. Non-Windows platform rejected
    assert.equal(
      detectStandalonePcInstall(cleanRoot, { allowInTest: true, platform: 'linux' }).reason,
      'non_windows_platform'
    );

    // 5. Explicit releaseApkPath rejected
    assert.equal(
      detectStandalonePcInstall(cleanRoot, {
        allowInTest: true,
        platform: 'win32',
        releaseApkPath: 'C:\\some\\app.apk',
      }).reason,
      'explicit_release_apk_path'
    );

    // 6. .git checkout rejected (even with ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST=1!)
    const gitRoot = makeTmpDir('arl-dev-git-');
    createMockStandaloneInstall(gitRoot);
    fs.mkdirSync(path.join(gitRoot, '.git'));
    assert.equal(
      detectStandalonePcInstall(gitRoot, {
        allowInTest: true,
        platform: 'win32',
        env: { ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST: '1' },
      }).reason,
      'git_checkout'
    );

    // 7. bridge/src/*.ts rejected
    const tsRoot = makeTmpDir('arl-dev-ts-');
    createMockStandaloneInstall(tsRoot);
    fs.mkdirSync(path.join(tsRoot, 'bridge', 'src'), { recursive: true });
    fs.writeFileSync(path.join(tsRoot, 'bridge', 'src', 'index.ts'), 'export {};\n');
    assert.equal(
      detectStandalonePcInstall(tsRoot, { allowInTest: true, platform: 'win32' }).reason,
      'bridge_ts_sources'
    );

    // 8. bridge/tsconfig.json rejected
    const tscRoot = makeTmpDir('arl-dev-tsc-');
    createMockStandaloneInstall(tscRoot);
    fs.writeFileSync(path.join(tscRoot, 'bridge', 'tsconfig.json'), '{}');
    assert.equal(
      detectStandalonePcInstall(tscRoot, { allowInTest: true, platform: 'win32' }).reason,
      'tsconfig_present'
    );

    // 9. android/app/build.gradle.kts rejected
    const androidRoot = makeTmpDir('arl-dev-android-');
    createMockStandaloneInstall(androidRoot);
    fs.mkdirSync(path.join(androidRoot, 'android', 'app'), { recursive: true });
    fs.writeFileSync(path.join(androidRoot, 'android', 'app', 'build.gradle.kts'), '// gradle\n');
    assert.equal(
      detectStandalonePcInstall(androidRoot, { allowInTest: true, platform: 'win32' }).reason,
      'android_project_present'
    );

    // 10. dist-apk present rejected
    const apkRoot = makeTmpDir('arl-dev-apk-');
    createMockStandaloneInstall(apkRoot);
    fs.mkdirSync(path.join(apkRoot, 'dist-apk', 'antigravity-remote-lite-apk'), { recursive: true });
    fs.writeFileSync(
      path.join(apkRoot, 'dist-apk', 'antigravity-remote-lite-apk', 'antigravity-remote-lite-release.apk'),
      'PK'
    );
    assert.equal(
      detectStandalonePcInstall(apkRoot, { allowInTest: true, platform: 'win32' }).reason,
      'local_dist_apk_present'
    );

    // 11. Missing standalone markers rejected
    const emptyRoot = makeTmpDir('arl-empty-');
    assert.equal(
      detectStandalonePcInstall(emptyRoot, { allowInTest: true, platform: 'win32' }).reason,
      'missing_standalone_markers'
    );

    // 12. Directory junction/symlink install root rejected on Windows
    if (process.platform === 'win32') {
      const linkParent = makeTmpDir('arl-symlink-parent-');
      const junctionRoot = path.join(linkParent, 'linked-install');
      fs.symlinkSync(cleanRoot, junctionRoot, 'junction');
      assert.equal(
        detectStandalonePcInstall(junctionRoot, { allowInTest: true, platform: 'win32' }).reason,
        'symlink_install_root'
      );
    }

    // 13. Real developer repository checkout is strictly ineligible
    const realRepoRoot = path.resolve(process.cwd(), '..');
    const realRepoCheck = detectStandalonePcInstall(realRepoRoot, {
      allowInTest: true,
      platform: 'win32',
    });
    assert.equal(realRepoCheck.eligible, false);
  });

  it('loopback test release override is strictly gated on all 3 env vars and exact 127.0.0.1 origin', () => {
    assert.equal(getLoopbackTestReleaseConfig({}), null);
    assert.equal(
      getLoopbackTestReleaseConfig({
        ARL_TEST_ALLOW_LOOPBACK_RELEASE: '1',
        ARL_TEST_RELEASE_API_URL: 'http://127.0.0.1:18080/releases/latest',
      }),
      null
    );
    assert.equal(
      getLoopbackTestReleaseConfig({
        ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST: '1',
        ARL_TEST_ALLOW_LOOPBACK_RELEASE: '1',
        ARL_TEST_RELEASE_API_URL: 'http://evil.example:8080/releases/latest',
      }),
      null
    );
    assert.equal(
      getLoopbackTestReleaseConfig({
        ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST: '1',
        ARL_TEST_ALLOW_LOOPBACK_RELEASE: '1',
        ARL_TEST_RELEASE_API_URL: 'http://localhost:18080/releases/latest',
      }),
      null
    );

    const validEnv = {
      ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST: '1',
      ARL_TEST_ALLOW_LOOPBACK_RELEASE: '1',
      ARL_TEST_RELEASE_API_URL: 'http://127.0.0.1:19123/releases/latest',
      ARL_TEST_GUARD_DELAY_MS: '500',
    };
    const cfg = getLoopbackTestReleaseConfig(validEnv);
    assert.ok(cfg);
    assert.equal(cfg.allowedDownloadPrefix, 'http://127.0.0.1:19123/');
    assert.equal(
      isAllowedReleaseDownloadUrl('http://127.0.0.1:19123/assets/pc.zip', validEnv),
      true
    );
    assert.equal(
      isAllowedReleaseDownloadUrl('http://127.0.0.1:19124/assets/pc.zip', validEnv),
      false,
      'Must reject cross-port loopback SSRF'
    );
    assert.equal(
      isAllowedReleaseDownloadUrl('http://127.0.0.1:19123/assets/pc.zip', {}),
      false,
      'Must never accept loopback URL without all test env vars'
    );
    assert.equal(resolveLoopbackTestTimingOverrides({}).restartGuardDelayMs, undefined);
    assert.equal(resolveLoopbackTestTimingOverrides(validEnv).restartGuardDelayMs, 500);

    // sanitizeClientVersionHeader
    assert.equal(sanitizeClientVersionHeader('v1.0.6'), '1.0.6');
    assert.equal(sanitizeClientVersionHeader('1.0.5'), '1.0.5');
    assert.equal(sanitizeClientVersionHeader('1.0.5; rm -rf /'), null);
    assert.equal(sanitizeClientVersionHeader('not-a-semver'), null);
  });

  it('two-pass .NET ZipFile extractor rejects Zip-Slip, UNC/rooted, drive/ADS, reserved names, symlinks, ReparsePoint, duplicates, and Zip-Bombs', async () => {
    if (process.platform !== 'win32') return;
    const workDir = makeTmpDir('arl-zip-sec-');

    const cases: Array<{ label: string; entries: CraftedZipEntry[]; maxSingleFileBytes?: number }> = [
      {
        label: 'Zip-Slip ../',
        entries: [{ name: '../escaped.txt', content: 'pwn' }],
      },
      {
        label: 'Nested Zip-Slip a/../../escaped.txt',
        entries: [{ name: 'Antigravity-Remote-Lite-PC/../../escaped.txt', content: 'pwn' }],
      },
      {
        label: 'Rooted path /evil.txt',
        entries: [{ name: '/evil.txt', content: 'pwn' }],
      },
      {
        label: 'UNC path \\\\server\\share\\evil.txt',
        entries: [{ name: '\\\\server\\share\\evil.txt', content: 'pwn' }],
      },
      {
        label: 'Drive colon C:evil.txt',
        entries: [{ name: 'C:evil.txt', content: 'pwn' }],
      },
      {
        label: 'NTFS ADS colon file.txt:stream',
        entries: [{ name: 'Antigravity-Remote-Lite-PC/bridge/index.js:hidden', content: 'pwn' }],
      },
      {
        label: 'Reserved Windows device CON.txt',
        entries: [{ name: 'Antigravity-Remote-Lite-PC/bridge/CON.txt', content: 'pwn' }],
      },
      {
        label: 'Trailing dot segment',
        entries: [{ name: 'Antigravity-Remote-Lite-PC/bridge/evil.', content: 'pwn' }],
      },
      {
        label: 'Unix S_IFLNK symlink (0xA1FF0000)',
        entries: [
          {
            name: 'Antigravity-Remote-Lite-PC/bridge/dist/src/index.js',
            content: 'target',
            externalAttributes: 0xa1ff0000,
          },
        ],
      },
      {
        label: 'Windows ReparsePoint attribute (0x0400)',
        entries: [
          {
            name: 'Antigravity-Remote-Lite-PC/bridge/dist/src/index.js',
            content: 'target',
            externalAttributes: 0x0400,
          },
        ],
      },
      {
        label: 'Duplicate case-insensitive target path',
        entries: [
          { name: 'Antigravity-Remote-Lite-PC/bridge/dist/src/Index.js', content: 'a' },
          { name: 'Antigravity-Remote-Lite-PC/bridge/dist/src/index.js', content: 'b' },
        ],
      },
      {
        label: 'Zip-Bomb exceeding live single-file decompressed cap',
        entries: [
          {
            name: 'Antigravity-Remote-Lite-PC/bridge/dist/src/bomb.txt',
            content: Buffer.alloc(256 * 1024, 0x41),
          },
        ],
        maxSingleFileBytes: 32 * 1024,
      },
    ];

    for (let i = 0; i < cases.length; i++) {
      const c = cases[i];
      const zipPath = path.join(workDir, `bad-${i}.zip`);
      const outDir = path.join(workDir, `out-${i}`);
      buildCraftedZipFile(zipPath, c.entries);
      await assert.rejects(
        () =>
          extractVerifiedPcZipSafely(zipPath, outDir, {
            maxSingleFileBytes: c.maxSingleFileBytes,
          }),
        /Safe ZIP extraction failed/,
        `Expected rejection for: ${c.label}`
      );
    }

    // Valid release zip extracts cleanly AND skips bridge/bin/*, bridge.config.local.json, .git/*, bridge/src/*
    const goodZip = path.join(workDir, 'good.zip');
    const goodOut = path.join(workDir, 'out-good');
    buildValidStandaloneReleaseZip(goodZip, {
      version: '1.0.6',
      includeSkippedSensitiveEntries: true,
    });
    await extractVerifiedPcZipSafely(goodZip, goodOut);

    const extractedRoot = path.join(goodOut, 'Antigravity-Remote-Lite-PC');
    assert.equal(fs.existsSync(path.join(extractedRoot, 'bridge', 'dist', 'src', 'index.js')), true);
    assert.equal(fs.existsSync(path.join(extractedRoot, 'bridge', 'bin', 'node.exe')), false);
    assert.equal(fs.existsSync(path.join(extractedRoot, 'bridge', 'bin', 'cloudflared.exe')), false);
    assert.equal(fs.existsSync(path.join(extractedRoot, 'bridge', 'bridge.config.local.json')), false);
    assert.equal(fs.existsSync(path.join(extractedRoot, '.git', 'HEAD')), false);
    assert.equal(fs.existsSync(path.join(extractedRoot, 'bridge', 'src', 'evil.ts')), false);
  });

  it('applyPcBridgeZipFileUpdate performs atomic staging, skips unchanged node_modules, preserves local config/bin, and rolls back on failure', async () => {
    if (process.platform !== 'win32') return;
    const workDir = makeTmpDir('arl-apply-');
    const installRoot = path.join(workDir, 'install');
    createMockStandaloneInstall(installRoot, { version: '1.0.5', deps: { ws: '^8.18.1' } });

    // 1. Apply update with same dependencies -> node_modules NOT swapped, local config & bin preserved
    const zip1 = buildValidStandaloneReleaseZip(path.join(workDir, 'v1.0.6.zip'), {
      version: '1.0.6',
      deps: { ws: '^8.18.1' },
      indexMarker: 'updated-v1.0.6',
      includeSkippedSensitiveEntries: true,
    });
    const res1 = await applyPcBridgeZipFileUpdate(zip1.zipPath, installRoot, {
      skipTaskRestart: true,
      allowInTest: true,
    });
    assert.equal(res1.updatedNodeModules, false);
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'bridge', 'dist', 'src', 'index.js'), 'utf8')
        .includes('updated-v1.0.6')
    );
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'bridge', 'bridge.config.local.json'), 'utf8')
        .includes('USER-LOCAL-CONFIG-MUST-SURVIVE')
    );
    assert.equal(
      fs.readFileSync(path.join(installRoot, 'bridge', 'bin', 'node.exe'), 'utf8'),
      'ORIGINAL-NODE-BINARY'
    );
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'bridge', 'node_modules', 'ws', 'index.js'), 'utf8')
        .includes('original-ws-module')
    );
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'Stop-Remote-Lite.cmd'), 'utf8')
        .includes('stop v1.0.6'),
      'v1.0.5 -> v1.0.6 auto-update must install Stop-Remote-Lite.cmd'
    );
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'bridge', 'scripts', 'stop-bridge.ps1'), 'utf8')
        .includes('stop-script-1.0.6'),
      'v1.0.5 -> v1.0.6 auto-update must install bridge/scripts/stop-bridge.ps1'
    );

    // 2. Apply update with changed dependencies -> node_modules IS swapped
    const zip2 = buildValidStandaloneReleaseZip(path.join(workDir, 'v1.0.7.zip'), {
      version: '1.0.7',
      deps: { ws: '^8.19.0' },
      indexMarker: 'updated-v1.0.7',
    });
    const res2 = await applyPcBridgeZipUpdate(zip2.zipBytes, installRoot, {
      skipTaskRestart: true,
      allowInTest: true,
    });
    assert.equal(res2.updatedNodeModules, true);
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'bridge', 'node_modules', 'ws', 'index.js'), 'utf8')
        .includes('updated-ws-module-1.0.7')
    );

    // 3. Missing bridge/dist/src/index.js in zip fails cleanly without touching existing dist
    const brokenZip = path.join(workDir, 'broken-missing-index.zip');
    buildCraftedZipFile(brokenZip, [
      { name: 'Antigravity-Remote-Lite-PC/Start-Remote-Lite.cmd', content: 'echo broken\n' },
      { name: 'Antigravity-Remote-Lite-PC/bridge/package.json', content: '{"version":"9.9.9"}' },
    ]);
    await assert.rejects(
      () =>
        applyPcBridgeZipFileUpdate(brokenZip, installRoot, {
          skipTaskRestart: true,
          allowInTest: true,
        }),
      /missing required compiled/i
    );
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'bridge', 'dist', 'src', 'index.js'), 'utf8')
        .includes('updated-v1.0.7')
    );

    // 4. Mid-swap error rolls back bridge/dist atomically
    //    Replace README.md with a directory so copyFileAtomicSameVolume fails AFTER dist was swapped!
    const readmePath = path.join(installRoot, 'README.md');
    fs.unlinkSync(readmePath);
    fs.mkdirSync(readmePath);
    const zip3 = buildValidStandaloneReleaseZip(path.join(workDir, 'v1.0.8.zip'), {
      version: '1.0.8',
      deps: { ws: '^8.19.0' },
      indexMarker: 'should-be-rolled-back-v1.0.8',
    });
    await assert.rejects(() =>
      applyPcBridgeZipFileUpdate(zip3.zipPath, installRoot, {
        skipTaskRestart: true,
        allowInTest: true,
      })
    );
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'bridge', 'dist', 'src', 'index.js'), 'utf8')
        .includes('updated-v1.0.7'),
      'bridge/dist must roll back completely on mid-swap error'
    );
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'Stop-Remote-Lite.cmd'), 'utf8')
        .includes('stop v1.0.7'),
      'Stop-Remote-Lite.cmd must roll back to previous version on mid-swap error'
    );
    assert.ok(
      fs
        .readFileSync(path.join(installRoot, 'bridge', 'scripts', 'stop-bridge.ps1'), 'utf8')
        .includes('stop-script-1.0.7'),
      'bridge/scripts/stop-bridge.ps1 must roll back to previous version on mid-swap error'
    );

    // 4b. Mid-swap error when Stop-Remote-Lite.cmd did NOT previously exist unlinks it cleanly on rollback
    fs.unlinkSync(path.join(installRoot, 'Stop-Remote-Lite.cmd'));
    await assert.rejects(() =>
      applyPcBridgeZipFileUpdate(zip3.zipPath, installRoot, {
        skipTaskRestart: true,
        allowInTest: true,
      })
    );
    assert.equal(
      fs.existsSync(path.join(installRoot, 'Stop-Remote-Lite.cmd')),
      false,
      'Newly introduced Stop-Remote-Lite.cmd must be unlinked on mid-swap rollback'
    );
  });

  it('PcAutoUpdater enforces busy gates, coupled APK flow, deferred_remote_no_gist + LAN unblock + boot apply', async () => {
    const workDir = makeTmpDir('arl-state-machine-');
    const dataDir = path.join(workDir, 'data');
    const installRoot = path.join(workDir, 'install');
    createMockStandaloneInstall(installRoot, { version: '1.0.5' });

    const fakeZipBytes = Buffer.from('PK\x03\x04MOCK-VERIFIED-ZIP-V106');
    const fakeSha = crypto.createHash('sha256').update(fakeZipBytes).digest('hex').toLowerCase();
    const releaseV106: ParsedGitHubReleaseInfo = {
      versionName: '1.0.6',
      versionCode: 17,
      updatedAt: Date.now(),
      apkAsset: null,
      pcZipAsset: {
        name: 'antigravity-remote-lite-windows-pc-v1.0.6.zip',
        sizeBytes: fakeZipBytes.length,
        sha256: fakeSha,
        downloadUrl:
          'https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.6/antigravity-remote-lite-windows-pc-v1.0.6.zip',
      },
    };

    const mockFetch: typeof fetch = async () =>
      new Response(fakeZipBytes, { status: 200 });

    // Scenario A: Busy gates (activeApkStreams, runningTurns, liveSwarm) + coupled APK finish
    let activeApkStreams = 1;
    let runningTurns = true;
    let liveSwarm = false;
    let appliedCount = 0;
    let restartReasons: string[] = [];

    const updaterA = new PcAutoUpdater({
      dataDir,
      installRootDir: installRoot,
      currentVersion: '1.0.5',
      allowInTest: true,
      getLatestRelease: async () => releaseV106,
      getActiveApkStreams: () => activeApkStreams,
      hasRunningTurns: () => runningTurns,
      hasLiveSwarm: () => liveSwarm,
      hasGistDiscovery: () => true,
      hasPinnedTunnelHost: () => false,
      hasRemoteTunnel: () => true,
      hasConnectedLanClient: () => false,
      requestGracefulRestart: async (reason) => {
        restartReasons.push(reason);
      },
      fetchImpl: mockFetch,
      applyZipFileFn: async () => {
        appliedCount += 1;
        return { updatedNodeModules: false };
      },
      updateInfoGraceMs: 500,
      afterApkStreamDelayMs: 40,
      idleBackgroundSettleMs: 40,
      busyRetryMs: 10_000,
    });

    assert.equal(updaterA.isEligible(), true);
    assert.equal(
      updaterA.notifyUpdateInfoRequested({
        release: releaseV106,
        clientVersion: '1.0.5',
        viaLan: false,
      }),
      true
    );
    updaterA.notifyApkStreamStarted({ release: releaseV106, viaLan: false });
    await new Promise((r) => setTimeout(r, 80));

    // Must NOT apply while activeApkStreams > 0
    assert.equal(await updaterA.tryApplyPendingUpdate(), false);
    assert.equal(appliedCount, 0);

    // Finish APK stream, but runningTurns is STILL true -> must NOT apply yet!
    activeApkStreams = 0;
    updaterA.notifyApkStreamCompleted({ viaLan: false });
    assert.equal(await updaterA.tryApplyPendingUpdate(), false);
    assert.equal(appliedCount, 0);

    // Finish turns, start live swarm -> still blocked
    runningTurns = false;
    liveSwarm = true;
    assert.equal(await updaterA.tryApplyPendingUpdate(), false);
    assert.equal(appliedCount, 0);

    // End swarm -> notifyActivityEnded() triggers apply + graceful restart
    liveSwarm = false;
    assert.equal(await updaterA.tryApplyPendingUpdate(), true);
    assert.equal(appliedCount, 1);
    assert.deepEqual(restartReasons, ['pc-auto-update-v1.0.6']);
    assert.equal(updaterA.getStatus().state, 'restarting');
    updaterA.stop();

    // Scenario B: deferred_remote_no_gist persists pending-update.json, unblocked by LAN client
    const dataDirB = path.join(workDir, 'data-b');
    let connectedLan = false;
    let appliedB = 0;
    const restartsB: string[] = [];

    const updaterB = new PcAutoUpdater({
      dataDir: dataDirB,
      installRootDir: installRoot,
      currentVersion: '1.0.5',
      allowInTest: true,
      getLatestRelease: async () => releaseV106,
      getActiveApkStreams: () => 0,
      hasRunningTurns: () => false,
      hasLiveSwarm: () => false,
      hasGistDiscovery: () => false,
      hasPinnedTunnelHost: () => false,
      hasRemoteTunnel: () => true,
      hasConnectedLanClient: () => connectedLan,
      requestGracefulRestart: async (r) => {
        restartsB.push(r);
      },
      fetchImpl: mockFetch,
      applyZipFileFn: async () => {
        appliedB += 1;
        return { updatedNodeModules: false };
      },
      idleBackgroundSettleMs: 30,
    });

    const found = await updaterB.checkNow('background_poll', { viaLan: false });
    assert.equal(found, true);
    const appliedRemote = await updaterB.tryApplyPendingUpdate();
    assert.equal(appliedRemote, false);
    assert.equal(updaterB.getStatus().state, 'deferred_remote_no_gist');
    assert.equal(appliedB, 0);

    // pending-update.json must be persisted for boot-time recovery
    const marker = readPendingPcUpdateMarker(dataDirB);
    assert.ok(marker);
    assert.equal(marker.versionName, '1.0.6');
    assert.equal(marker.sha256, fakeSha);

    // Phone connects over Direct LAN -> unblocks deferred update and clears pending-update.json
    connectedLan = true;
    updaterB.notifyLanClientConnected();
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(appliedB, 1);
    assert.deepEqual(restartsB, ['pc-auto-update-v1.0.6']);
    assert.equal(readPendingPcUpdateMarker(dataDirB), null);
    updaterB.stop();

    // Scenario C: Boot-time deferred update (`applyDeferredPendingUpdateOnBoot`)
    const dataDirC = path.join(workDir, 'data-c');
    await ensureCachedVerifiedPcZip(dataDirC, releaseV106.pcZipAsset!, mockFetch);
    writePendingPcUpdateMarker(dataDirC, { versionName: '1.0.6', sha256: fakeSha });

    let bootAppliedZip = '';
    const bootRes = await applyDeferredPendingUpdateOnBoot({
      dataDir: dataDirC,
      installRootDir: installRoot,
      currentVersion: '1.0.5',
      allowInTest: true,
      platform: 'win32',
      applyZipFileFn: async (zipPath) => {
        bootAppliedZip = zipPath;
        return { updatedNodeModules: false };
      },
    });
    assert.equal(bootRes.applied, true);
    assert.equal(bootRes.versionName, '1.0.6');
    assert.equal(bootAppliedZip, path.join(getPcUpdateCacheDir(dataDirC), `${fakeSha}.zip`));
    assert.equal(readPendingPcUpdateMarker(dataDirC), null, 'Marker must be cleared after boot apply');

    // Corrupt zip on boot -> sha256_mismatch + marker cleared
    const corruptPath = path.join(getPcUpdateCacheDir(dataDirC), `${fakeSha}.zip`);
    fs.writeFileSync(corruptPath, 'TAMPERED-BYTES');
    writePendingPcUpdateMarker(dataDirC, { versionName: '1.0.6', sha256: fakeSha });
    const corruptBoot = await applyDeferredPendingUpdateOnBoot({
      dataDir: dataDirC,
      installRootDir: installRoot,
      currentVersion: '1.0.5',
      allowInTest: true,
      platform: 'win32',
    });
    assert.equal(corruptBoot.applied, false);
    assert.equal(corruptBoot.reason, 'sha256_mismatch');
    assert.equal(fs.existsSync(corruptPath), false);
    assert.equal(readPendingPcUpdateMarker(dataDirC), null);

    // Helper checks: buildRelaunchArgsFromArgv, bridge.pid marker, detached guard script syntax
    assert.deepEqual(
      buildRelaunchArgsFromArgv(['--tunnel', '--pair', '--config', 'C:\\cfg.json', '--auto-confirm-test']),
      ['--tunnel', '--config', 'C:\\cfg.json']
    );
    assert.deepEqual(buildRelaunchArgsFromArgv([]), ['--tunnel']);
    assert.deepEqual(buildRelaunchArgsFromArgv(['--config', 'test.json', '--port', '0']), [
      '--config',
      'test.json',
      '--port',
      '0',
    ]);

    const pidPath = writeBridgeStartupPidMarker(dataDirC, 999999);
    assert.equal(fs.existsSync(pidPath), true);
    removeBridgeStartupPidMarker(dataDirC, 888888);
    assert.equal(fs.existsSync(pidPath), true, 'Must not remove another PID marker');
    removeBridgeStartupPidMarker(dataDirC, 999999);
    assert.equal(fs.existsSync(pidPath), false);

    // Ensure detached relaunch guard script is valid JS syntax
    const guardScript = buildDetachedRelaunchGuardScript();
    assert.doesNotThrow(() => new Function(guardScript));
  });

  it('BridgeServer E2E: coupled /update-info + /update-apk real zip apply, /admin/pc-update/restart security, hello.remoteUrl, and setup-cli [U]', async () => {
    if (process.platform !== 'win32') return;
    const workDir = makeTmpDir('arl-e2e-server-');
    const dataDir = path.join(workDir, 'data');
    const wsRoot = path.join(workDir, 'workspace');
    const standaloneRoot = path.join(workDir, 'standalone-install');
    fs.mkdirSync(wsRoot, { recursive: true });
    createMockStandaloneInstall(standaloneRoot, { version: BRIDGE_VERSION });

    const apkBytes = Buffer.from('PK\x03\x04FAKE-ANDROID-APK-V1011');
    const apkSha = crypto.createHash('sha256').update(apkBytes).digest('hex').toLowerCase();
    const pcZip = buildValidStandaloneReleaseZip(path.join(workDir, 'release-v1.0.11.zip'), {
      version: '1.0.11',
      deps: { ws: '^8.18.1' },
      indexMarker: 'E2E-APPLIED-V1011-MARKER',
      includeSkippedSensitiveEntries: true,
    });

    // Local mock release server on 127.0.0.1:0
    let releasePort = 0;
    const mockReleaseServer = http.createServer((req, res) => {
      if (req.url === '/releases/latest') {
        const body = JSON.stringify({
          tag_name: 'v1.0.11',
          draft: false,
          prerelease: false,
          published_at: new Date().toISOString(),
          assets: [
            {
              name: 'antigravity-remote-lite-v1.0.11.apk',
              size: apkBytes.length,
              digest: `sha256:${apkSha}`,
              browser_download_url: `http://127.0.0.1:${releasePort}/download/app.apk`,
            },
            {
              name: 'antigravity-remote-lite-windows-pc-v1.0.11.zip',
              size: pcZip.zipBytes.length,
              digest: `sha256:${pcZip.sha256}`,
              browser_download_url: `http://127.0.0.1:${releasePort}/download/windows-pc.zip`,
            },
          ],
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(body);
        return;
      }
      if (req.url === '/download/app.apk') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(apkBytes);
        return;
      }
      if (req.url === '/download/windows-pc.zip') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(pcZip.zipBytes);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockReleaseServer.listen(0, '127.0.0.1', resolve));
    releasePort = (mockReleaseServer.address() as AddressInfo).port;

    const prevEnv = {
      ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST: process.env.ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST,
      ARL_TEST_ALLOW_LOOPBACK_RELEASE: process.env.ARL_TEST_ALLOW_LOOPBACK_RELEASE,
      ARL_TEST_RELEASE_API_URL: process.env.ARL_TEST_RELEASE_API_URL,
    };
    process.env.ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST = '1';
    process.env.ARL_TEST_ALLOW_LOOPBACK_RELEASE = '1';
    process.env.ARL_TEST_RELEASE_API_URL = `http://127.0.0.1:${releasePort}/releases/latest`;

    let server: BridgeServer | null = null;
    try {
      const config: BridgeConfig = {
        host: '127.0.0.1',
        port: 0,
        serverName: 'UpdaterTestPC',
        dataDir,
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
        syncDesktopWindows: false,
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
      };

      const restartEvents: string[] = [];
      const shutdownEvents: string[] = [];
      server = new BridgeServer({
        config,
        skipStartupSandboxProbe: true,
        skipAcl: true,
        skipDpapi: true,
        allowHiddenTestSubtree: true,
        pcUpdateInstallRootDir: standaloneRoot,
        allowPcAutoUpdateInTest: true,
        pcAutoUpdaterOptions: {
          startupDelayMs: 0,
          pollIntervalMs: 0,
          updateInfoGraceMs: 60_000,
          afterApkStreamDelayMs: 80,
          idleBackgroundSettleMs: 80,
        },
      });
      server.setRequestGracefulRestartHook(async (reason) => {
        restartEvents.push(reason);
      });
      server.setRequestGracefulShutdownHook(async (reason) => {
        shutdownEvents.push(reason);
      });

      const info = await server.start();
      server.registerTunnelEndpoint('https://demo-unit-test.trycloudflare.com', 'demo-unit-test.trycloudflare.com', {
        skipSync: true,
      });

      // Enroll a v2 device via /api/auth/enroll/{init,finish}
      const mk = server.getIdentityStore().getMasterKey();
      const keyId = deriveMasterKeyId(mk);
      const kAuth = deriveEnrollAuthKey(mk, keyId);
      const serverPub = server.getIdentityStore().getServerIdPubSpkiB64();
      const { publicKey: devPubKey, privateKey: devPrivKey } = crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
      });
      const devPubSpkiB64 = (devPubKey.export({ type: 'spki', format: 'der' }) as Buffer).toString(
        'base64'
      );
      const clientEphemeral = generateX25519Keypair();
      const clientNonce = crypto.randomBytes(16).toString('base64url');
      const ts = Date.now();
      const initTag = computeEnrollInitTag(kAuth, keyId, clientEphemeral.pubB64Url, clientNonce, ts);

      const initRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/init',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          v: 2,
          keyId,
          cPub: clientEphemeral.pubB64Url,
          clientNonce,
          ts,
          initTag,
        }),
      });
      assert.equal(initRes.status, 200);
      const initJson = JSON.parse(initRes.body.toString('utf8')) as {
        challengeId: string;
        sPub: string;
        serverNonce: string;
      };
      const shared = computeX25519SharedSecret(
        clientEphemeral.priv,
        Buffer.from(initJson.sPub, 'base64url')
      );
      const transcript = buildEnrollTranscript({
        keyId,
        cPub: clientEphemeral.pubB64Url,
        sPub: initJson.sPub,
        clientNonce,
        serverNonce: initJson.serverNonce,
      });
      const enrollKeys = deriveEnrollSessionKeys(shared, mk, transcript);
      const encReq = encryptAes256GcmB64Url(
        enrollKeys.kWrap,
        JSON.stringify({
          deviceName: 'TestPhone',
          devicePubKey: devPubSpkiB64,
          authScheme: 'ecdsa_p256_v2',
        }),
        `arl-enroll-req-v2|${initJson.challengeId}`
      );
      const clientProof = computeEnrollClientProof(
        enrollKeys.kC2S,
        transcript,
        encReq.iv,
        encReq.ct
      );
      const finRes = await rawHttpRequest({
        port: info.port,
        method: 'POST',
        path: '/api/auth/enroll/finish',
        headers: { Host: `127.0.0.1:${info.port}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: initJson.challengeId,
          clientProof,
          iv: encReq.iv,
          ct: encReq.ct,
        }),
      });
      assert.equal(finRes.status, 200);
      const finOuter = JSON.parse(finRes.body.toString('utf8')) as { iv: string; ct: string };
      const finPlain = JSON.parse(
        decryptAes256GcmB64Url(
          enrollKeys.kWrap,
          finOuter.iv,
          finOuter.ct,
          `arl-enroll-resp-v2|${initJson.challengeId}`
        )
      ) as { deviceId: string; serverIdPub: string };
      assert.equal(finPlain.serverIdPub, serverPub);
      const deviceId = finPlain.deviceId;
      mk.fill(0);

      const signArl2 = (method: string, pathname: string) => {
        const host = `127.0.0.1:${info.port}`;
        const nonce = crypto.randomBytes(16).toString('base64url');
        const tsMs = Date.now();
        const canonical = buildArl2CanonicalString({
          method,
          pathname,
          rawQuery: '',
          host,
          tsMs,
          nonce,
          contentSha256: EMPTY_SHA256_HEX,
        });
        const sigDer = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), devPrivKey);
        return {
          nonce,
          headers: {
            Host: host,
            Authorization: `ARL2 ${deviceId}.${tsMs}.${nonce}.${sigDer.toString('base64url')}`,
          },
        };
      };

      // 0. E2EE WebSocket `hello` payload includes `remoteUrl` for non-Gist Quick Tunnel sync!
      const wsAuth = signArl2('GET', '/ws');
      const ws = new WebSocket(`ws://127.0.0.1:${info.port}/ws`, {
        headers: {
          Authorization: wsAuth.headers.Authorization,
          'X-ARL-Protocol': 'e2ee-v2',
        },
      });
      await new Promise<void>((resolve, reject) => {
        ws.once('open', () => resolve());
        ws.once('error', reject);
      });
      const wsQueue: string[] = [];
      const wsWaiters: Array<(s: string) => void> = [];
      ws.on('message', (d) => {
        const s = d.toString('utf8');
        const waiter = wsWaiters.shift();
        if (waiter) waiter(s);
        else wsQueue.push(s);
      });
      const nextWsMsg = () =>
        wsQueue.length > 0
          ? Promise.resolve(wsQueue.shift()!)
          : new Promise<string>((resolve) => wsWaiters.push(resolve));
      const hs = clientStartWsE2eeHandshake({
        deviceId,
        devicePrivKey: devPrivKey,
        upgradeNonce: wsAuth.nonce,
      });
      ws.send(JSON.stringify(hs.clientHello));
      const e2eeChan = hs.complete(await nextWsMsg(), finPlain.serverIdPub);
      ws.send(e2eeChan.encryptFrame(JSON.stringify({ type: 'client.resume', lastSeq: 0 })));
      const helloEnv = JSON.parse(e2eeChan.decryptFrame(await nextWsMsg())) as {
        type: string;
        payload: { remoteUrl?: string | null };
      };
      assert.equal(helloEnv.type, 'hello');
      assert.equal(helloEnv.payload.remoteUrl, 'https://demo-unit-test.trycloudflare.com');
      ws.close();

      // 1. GET /api/app/update-info returns pcUpdateScheduled: true
      const infoRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/app/update-info',
        headers: { ...signArl2('GET', '/api/app/update-info').headers, 'X-Client-Version': BRIDGE_VERSION },
      });
      assert.equal(infoRes.status, 200);
      const updateInfoJson = JSON.parse(infoRes.body.toString('utf8')) as {
        available: boolean;
        versionName: string;
        sha256: string;
        pcUpdateScheduled: boolean;
      };
      assert.equal(updateInfoJson.available, true);
      assert.equal(updateInfoJson.versionName, '1.0.11');
      assert.equal(updateInfoJson.sha256, apkSha);
      assert.equal(updateInfoJson.pcUpdateScheduled, true);

      // 2. GET /api/app/update-apk streams verified APK, tracks activeApkStreams -> 0, and triggers PC self-update!
      const apkRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/app/update-apk',
        headers: signArl2('GET', '/api/app/update-apk').headers,
      });
      assert.equal(apkRes.status, 200);
      assert.deepEqual(apkRes.body, apkBytes);
      const streamReleaseDeadline = Date.now() + 1_000;
      while (server.getActiveApkStreams() > 0 && Date.now() < streamReleaseDeadline) {
        await new Promise((r) => setTimeout(r, 15));
      }
      assert.equal(server.getActiveApkStreams(), 0);

      // Wait for real `.NET` ZIP extraction + atomic swap + restart hook!
      const deadline = Date.now() + 15_000;
      while (restartEvents.length === 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.deepEqual(restartEvents, ['pc-auto-update-v1.0.11']);
      assert.ok(
        fs
          .readFileSync(path.join(standaloneRoot, 'bridge', 'dist', 'src', 'index.js'), 'utf8')
          .includes('E2E-APPLIED-V1011-MARKER')
      );
      assert.ok(
        fs
          .readFileSync(path.join(standaloneRoot, 'bridge', 'bridge.config.local.json'), 'utf8')
          .includes('USER-LOCAL-CONFIG-MUST-SURVIVE')
      );

      // 3. Verify POST /admin/pc-update/restart security & functionality
      const adminJson = JSON.parse(
        fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')
      ) as { port: number; secret: string };

      const badOrigin = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/pc-update/restart',
        headers: {
          Host: `127.0.0.1:${adminJson.port}`,
          Origin: 'https://evil.example',
          'X-Bridge-Admin': adminJson.secret,
        },
      });
      assert.equal(badOrigin.status, 403);

      const badHost = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/pc-update/restart',
        headers: {
          Host: 'evil.example',
          'X-Bridge-Admin': adminJson.secret,
        },
      });
      assert.equal(badHost.status, 421);

      const badSecret = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/pc-update/restart',
        headers: {
          Host: `127.0.0.1:${adminJson.port}`,
          'X-Bridge-Admin': 'wrong-secret',
        },
      });
      assert.equal(badSecret.status, 401);

      const goodRestart = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/pc-update/restart',
        headers: {
          Host: `127.0.0.1:${adminJson.port}`,
          'X-Bridge-Admin': adminJson.secret,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ reason: 'test-admin-restart' }),
      });
      assert.equal(goodRestart.status, 200);
      assert.equal(JSON.parse(goodRestart.body.toString('utf8')).scheduled, true);
      await new Promise((r) => setTimeout(r, 250));
      assert.ok(restartEvents.includes('test-admin-restart'));

      // 4. Verify GET /admin/auth/status includes pid, bridgeDir, and pcAutoUpdate status (with zero secrets)
      const statusRes = await rawHttpRequest({
        port: adminJson.port,
        method: 'GET',
        path: '/admin/auth/status',
        headers: {
          Host: `127.0.0.1:${adminJson.port}`,
          'X-Bridge-Admin': adminJson.secret,
        },
      });
      assert.equal(statusRes.status, 200);
      const statusJson = JSON.parse(statusRes.body.toString('utf8')) as {
        version: string;
        pid: number;
        bridgeDir: string;
        pcAutoUpdate: { eligible: boolean; state: string };
      };
      assert.equal(statusJson.version, BRIDGE_VERSION);
      assert.equal(statusJson.pid, process.pid);
      assert.ok(typeof statusJson.bridgeDir === 'string' && statusJson.bridgeDir.length > 0);
      assert.equal(statusJson.pcAutoUpdate.eligible, true);
      assert.equal(statusJson.pcAutoUpdate.state, 'restarting');

      // 4b. Verify POST /admin/shutdown security & invocation of gracefulShutdownHook (NOT restartHook!)
      const badShutOrigin = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/shutdown',
        headers: {
          Host: `127.0.0.1:${adminJson.port}`,
          Origin: 'https://evil.example',
          'X-Bridge-Admin': adminJson.secret,
        },
      });
      assert.equal(badShutOrigin.status, 403);

      const badShutHost = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/shutdown',
        headers: {
          Host: 'evil.example',
          'X-Bridge-Admin': adminJson.secret,
        },
      });
      assert.equal(badShutHost.status, 421);

      const badShutSecret = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/shutdown',
        headers: {
          Host: `127.0.0.1:${adminJson.port}`,
          'X-Bridge-Admin': 'wrong-secret',
        },
      });
      assert.equal(badShutSecret.status, 401);

      const restartsBeforeShutdown = restartEvents.length;
      const goodShutdown = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/shutdown',
        headers: {
          Host: `127.0.0.1:${adminJson.port}`,
          'X-Bridge-Admin': adminJson.secret,
        },
      });
      assert.equal(goodShutdown.status, 200);
      assert.equal(JSON.parse(goodShutdown.body.toString('utf8')).ok, true);
      await new Promise((r) => setTimeout(r, 250));
      assert.deepEqual(shutdownEvents, ['admin-shutdown']);
      assert.equal(
        restartEvents.length,
        restartsBeforeShutdown,
        'POST /admin/shutdown must NOT invoke graceful restart hook'
      );

      // 5. Verify setup-cli.ts [U] refuses developer .git checkout cleanly without downloading
      const devCheckoutDir = makeTmpDir('arl-setup-cli-dev-');
      createMockStandaloneInstall(devCheckoutDir);
      fs.mkdirSync(path.join(devCheckoutDir, '.git'));
      const fakeStdin = Object.assign(new EventEmitter(), {
        isTTY: true,
        isRaw: false,
        setRawMode(v: boolean) {
          this.isRaw = v;
        },
        resume() {},
        pause() {},
      }) as unknown as NodeJS.ReadStream;
      let cliOut = '';
      const cliDone = runSetupCli(['--data-dir', dataDir], {
        stdin: fakeStdin,
        stdout: { write: (s: string) => { cliOut += s; return true; } },
        isTty: true,
        qrRenderer: async () => 'QR',
        pollIntervalMs: 0,
        installRootDir: devCheckoutDir,
        allowPcUpdateInTest: true,
      });
      const readyDeadline1 = Date.now() + 5_000;
      while (!cliOut.includes('QR') && Date.now() < readyDeadline1) {
        await new Promise((r) => setTimeout(r, 25));
      }
      fakeStdin.emit('data', 'u');
      const rejectDeadline = Date.now() + 5_000;
      while (!cliOut.includes('git_checkout') && Date.now() < rejectDeadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      await new Promise((r) => setTimeout(r, 25));
      fakeStdin.emit('data', 'q');
      await cliDone;
      assert.ok(cliOut.includes('git_checkout'), 'setup-cli [U] must reject developer .git checkout');

      // 5b. Verify setup-cli.ts [U] succeeds on a clean standalone install and calls POST /admin/pc-update/restart
      const cliStandaloneDir = makeTmpDir('arl-setup-cli-standalone-');
      createMockStandaloneInstall(cliStandaloneDir, { version: BRIDGE_VERSION });
      const fakeStdin2 = Object.assign(new EventEmitter(), {
        isTTY: true,
        isRaw: false,
        setRawMode(v: boolean) {
          this.isRaw = v;
        },
        resume() {},
        pause() {},
      }) as unknown as NodeJS.ReadStream;
      let cliOut2 = '';
      const cliDone2 = runSetupCli(['--data-dir', dataDir], {
        stdin: fakeStdin2,
        stdout: { write: (s: string) => { cliOut2 += s; return true; } },
        isTty: true,
        qrRenderer: async () => 'QR',
        pollIntervalMs: 0,
        installRootDir: cliStandaloneDir,
        allowPcUpdateInTest: true,
      });
      const readyDeadline2 = Date.now() + 5_000;
      while (!cliOut2.includes('QR') && Date.now() < readyDeadline2) {
        await new Promise((r) => setTimeout(r, 25));
      }
      fakeStdin2.emit('data', 'u');
      const cliDeadline = Date.now() + 15_000;
      while (!cliOut2.includes('Updated PC Bridge to v1.0.11') && Date.now() < cliDeadline) {
        await new Promise((r) => setTimeout(r, 100));
      }
      await new Promise((r) => setTimeout(r, 25));
      fakeStdin2.emit('data', 'q');
      await cliDone2;
      assert.ok(cliOut2.includes('Updated PC Bridge to v1.0.11'));
      assert.ok(
        fs
          .readFileSync(path.join(cliStandaloneDir, 'bridge', 'dist', 'src', 'index.js'), 'utf8')
          .includes('E2E-APPLIED-V1011-MARKER')
      );
      await new Promise((r) => setTimeout(r, 250));
      assert.ok(restartEvents.includes('setup-cli-update-v1.0.11'));

      // 6. Verify parseGitHubLatestReleaseJson works with loopback env
      const parsedLoop = parseGitHubLatestReleaseJson(
        {
          tag_name: 'v1.0.8',
          draft: false,
          prerelease: false,
          assets: [
            {
              name: 'antigravity-remote-lite-windows-pc-v1.0.8.zip',
              size: pcZip.zipBytes.length,
              digest: `sha256:${pcZip.sha256}`,
              browser_download_url: `http://127.0.0.1:${releasePort}/download/windows-pc.zip`,
            },
          ],
        },
        { env: process.env }
      );
      assert.ok(parsedLoop?.pcZipAsset);
    } finally {
      if (server) await server.stop();
      await new Promise<void>((resolve) => mockReleaseServer.close(() => resolve()));
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('RT-UPD-01: manual redirect loop blocks 1-hop, 2-hop bounce, API 302 SSRF, hop overflow, and untrusted CDN hosts BEFORE sending request', async () => {
    const workDir = makeTmpDir('arl-rt-upd-01-');
    const validBytes = Buffer.from('PK\x03\x04VALID-REDIRECT-ASSET');
    const validSha = crypto.createHash('sha256').update(validBytes).digest('hex').toLowerCase();

    let victimHits = 0;
    const victimServer = http.createServer((req, res) => {
      victimHits += 1;
      if (req.url === '/ssrf-bounce-hop') {
        res.writeHead(302, { Location: `http://127.0.0.1:${mockPort}/valid.zip` });
        res.end();
        return;
      }
      if (req.url === '/evil-release.json') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ tag_name: 'v9.9.9', draft: false, prerelease: false, assets: [] }));
        return;
      }
      res.writeHead(200);
      res.end('SECRET-VICTIM-DATA');
    });

    let mockPort = 0;
    let victimPort = 0;
    const mockServer = http.createServer((req, res) => {
      if (req.url === '/releases/latest-redir') {
        res.writeHead(302, { Location: `http://127.0.0.1:${victimPort}/evil-release.json` });
        res.end();
        return;
      }
      if (req.url === '/redir-1hop.zip') {
        res.writeHead(302, { Location: `http://127.0.0.1:${victimPort}/trap-1hop` });
        res.end();
        return;
      }
      if (req.url === '/redir-2hop-bounce.zip') {
        res.writeHead(302, { Location: `http://127.0.0.1:${victimPort}/ssrf-bounce-hop` });
        res.end();
        return;
      }
      if (req.url === '/redir-same-origin.zip') {
        res.writeHead(302, { Location: `http://127.0.0.1:${mockPort}/valid.zip` });
        res.end();
        return;
      }
      if (req.url?.startsWith('/redir-loop-')) {
        const n = Number(req.url.replace('/redir-loop-', ''));
        res.writeHead(302, { Location: `http://127.0.0.1:${mockPort}/redir-loop-${n + 1}` });
        res.end();
        return;
      }
      if (req.url === '/valid.zip') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(validBytes);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((r) => victimServer.listen(0, '127.0.0.1', r));
    await new Promise<void>((r) => mockServer.listen(0, '127.0.0.1', r));
    victimPort = (victimServer.address() as AddressInfo).port;
    mockPort = (mockServer.address() as AddressInfo).port;

    const testEnv: NodeJS.ProcessEnv = {
      ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST: '1',
      ARL_TEST_ALLOW_LOOPBACK_RELEASE: '1',
      ARL_TEST_RELEASE_API_URL: `http://127.0.0.1:${mockPort}/releases/latest-redir`,
    };

    try {
      // 1. API 302 redirect to disallowed origin blocked BEFORE hitting victim
      await assert.rejects(
        () => fetchLatestPublicRelease(fetch, { env: testEnv }),
        /Rejected untrusted redirect target/i
      );
      assert.equal(victimHits, 0, 'Victim server must receive ZERO requests on API redirect');

      // 2. 1-hop 302 asset redirect blocked BEFORE hitting victim
      await assert.rejects(
        () =>
          downloadVerifiedReleaseAsset(
            {
              name: 'pc.zip',
              sizeBytes: validBytes.length,
              sha256: validSha,
              downloadUrl: `http://127.0.0.1:${mockPort}/redir-1hop.zip`,
            },
            MAX_RELEASE_ZIP_BYTES,
            fetch,
            { env: testEnv }
          ),
        /Rejected untrusted redirect target/i
      );
      assert.equal(victimHits, 0, 'Victim server must receive ZERO requests on 1-hop asset redirect');

      // 3. 2-hop bounce (mock -> victim -> mock) blocked at hop 1 BEFORE hitting victim
      await assert.rejects(
        () =>
          downloadVerifiedReleaseAssetToFile(
            {
              name: 'pc.zip',
              sizeBytes: validBytes.length,
              sha256: validSha,
              downloadUrl: `http://127.0.0.1:${mockPort}/redir-2hop-bounce.zip`,
            },
            path.join(workDir, 'bounce.zip'),
            MAX_RELEASE_ZIP_BYTES,
            fetch,
            { env: testEnv }
          ),
        /Rejected untrusted redirect target/i
      );
      assert.equal(victimHits, 0, 'Victim server must receive ZERO requests on 2-hop bounce redirect');

      // 4. Valid same-origin 302 succeeds cleanly
      const savedPath = await downloadVerifiedReleaseAssetToFile(
        {
          name: 'pc.zip',
          sizeBytes: validBytes.length,
          sha256: validSha,
          downloadUrl: `http://127.0.0.1:${mockPort}/redir-same-origin.zip`,
        },
        path.join(workDir, 'valid-same-origin.zip'),
        MAX_RELEASE_ZIP_BYTES,
        fetch,
        { env: testEnv }
      );
      assert.deepEqual(fs.readFileSync(savedPath), validBytes);

      // 5. >5 redirect hops rejected
      await assert.rejects(
        () =>
          downloadVerifiedReleaseAsset(
            {
              name: 'pc.zip',
              sizeBytes: validBytes.length,
              sha256: validSha,
              downloadUrl: `http://127.0.0.1:${mockPort}/redir-loop-0`,
            },
            MAX_RELEASE_ZIP_BYTES,
            fetch,
            { env: testEnv }
          ),
        /exceeded maximum redirect hops/i
      );

      // 6. Production GitHub CDN redirect allowlist checks
      const prodInit =
        'https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.5/app.zip';
      assert.equal(
        isAllowedReleaseAssetRedirectUrl(
          'https://objects.githubusercontent.com/github-production-release-asset/123',
          prodInit,
          1,
          {}
        ),
        true
      );
      assert.equal(
        isAllowedReleaseAssetRedirectUrl(
          'https://release-assets.githubusercontent.com/github-production-release-asset/123',
          prodInit,
          1,
          {}
        ),
        true
      );
      assert.equal(
        isAllowedReleaseAssetRedirectUrl(
          'https://github-releases.githubusercontent.com/123/asset.zip',
          prodInit,
          1,
          {}
        ),
        true
      );
      assert.equal(
        isAllowedReleaseAssetRedirectUrl('https://evil.example/app.zip', prodInit, 1, {}),
        false
      );
      assert.equal(
        isAllowedReleaseAssetRedirectUrl(
          'https://github.com/attacker/other-repo/releases/download/v1/app.zip',
          prodInit,
          1,
          {}
        ),
        false
      );
      assert.equal(
        isAllowedReleaseAssetRedirectUrl(
          'https://objects.githubusercontent.com:8443/asset.zip',
          prodInit,
          1,
          {}
        ),
        false
      );
      assert.equal(
        isAllowedReleaseAssetRedirectUrl(
          'https://@objects.githubusercontent.com/asset.zip',
          prodInit,
          1,
          {}
        ),
        false
      );
    } finally {
      await new Promise<void>((r) => mockServer.close(() => r()));
      await new Promise<void>((r) => victimServer.close(() => r()));
    }
  });

  it('RT-UPD-05 & RT-UPD-07: blocks multi-top-level skip-list smuggling, CON .js/COM¹.js, NODE_ENV=production override, and redacts ports in PcAutoUpdater.lastError', async () => {
    if (process.platform !== 'win32') return;
    const workDir = makeTmpDir('arl-rt-upd-05-07-');

    // RT-UPD-05: Smuggling .git/dummy alongside Antigravity-Remote-Lite-PC/ must NOT extract skipped paths
    const smuggleZip = path.join(workDir, 'smuggle.zip');
    const smuggleOut = path.join(workDir, 'smuggle-out');
    buildCraftedZipFile(smuggleZip, [
      { name: '.git/dummy', content: 'flip-top-level-count' },
      { name: 'Antigravity-Remote-Lite-PC/Start-Remote-Lite.cmd', content: 'echo ok\n' },
      { name: 'Antigravity-Remote-Lite-PC/bridge/package.json', content: '{"version":"1.0.6"}' },
      { name: 'Antigravity-Remote-Lite-PC/bridge/dist/src/index.js', content: '// ok' },
      { name: 'Antigravity-Remote-Lite-PC/bridge/dist/src/setup-cli.js', content: '// ok' },
      {
        name: 'Antigravity-Remote-Lite-PC/bridge/bridge.config.local.json',
        content: '{"pwn":true}',
      },
      { name: 'Antigravity-Remote-Lite-PC/bridge/bin/node.exe', content: 'EVIL-BIN' },
      { name: 'Antigravity-Remote-Lite-PC/bridge/src/backdoor.ts', content: 'export {};' },
    ]);
    await extractVerifiedPcZipSafely(smuggleZip, smuggleOut);
    assert.equal(
      fs.existsSync(path.join(smuggleOut, 'Antigravity-Remote-Lite-PC', 'bridge', 'dist', 'src', 'index.js')),
      true
    );
    assert.equal(fs.existsSync(path.join(smuggleOut, '.git', 'dummy')), false);
    assert.equal(
      fs.existsSync(
        path.join(smuggleOut, 'Antigravity-Remote-Lite-PC', 'bridge', 'bridge.config.local.json')
      ),
      false
    );
    assert.equal(
      fs.existsSync(path.join(smuggleOut, 'Antigravity-Remote-Lite-PC', 'bridge', 'bin', 'node.exe')),
      false
    );
    assert.equal(
      fs.existsSync(path.join(smuggleOut, 'Antigravity-Remote-Lite-PC', 'bridge', 'src', 'backdoor.ts')),
      false
    );

    // RT-UPD-07a: Tightened Windows reserved device regex catches `CON .js` and `COM¹.js`
    for (const badName of [
      'Antigravity-Remote-Lite-PC/bridge/dist/CON .js',
      'Antigravity-Remote-Lite-PC/bridge/dist/COM\u00B9.js',
      'Antigravity-Remote-Lite-PC/bridge/dist/LPT\u00B2.txt',
    ]) {
      const zPath = path.join(workDir, `res-${crypto.randomBytes(3).toString('hex')}.zip`);
      const oDir = path.join(workDir, `out-${crypto.randomBytes(3).toString('hex')}`);
      buildCraftedZipFile(zPath, [{ name: badName, content: 'x' }]);
      await assert.rejects(
        () => extractVerifiedPcZipSafely(zPath, oDir),
        /Safe ZIP extraction failed/,
        `Must reject reserved device variant: ${badName}`
      );
    }

    // RT-UPD-07b: NODE_ENV=production MUST disable loopback test override even if all 3 env vars are set
    assert.equal(
      getLoopbackTestReleaseConfig({
        NODE_ENV: 'production',
        ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST: '1',
        ARL_TEST_ALLOW_LOOPBACK_RELEASE: '1',
        ARL_TEST_RELEASE_API_URL: 'http://127.0.0.1:19123/releases/latest',
      }),
      null
    );

    // RT-UPD-07c: PcAutoUpdater redacts 127.0.0.1:<port> in lastError
    const installRoot = path.join(workDir, 'install');
    createMockStandaloneInstall(installRoot);
    const updater = new PcAutoUpdater({
      dataDir: path.join(workDir, 'data'),
      installRootDir: installRoot,
      currentVersion: '1.0.5',
      allowInTest: true,
      getLatestRelease: async () => {
        throw new Error('connect ECONNREFUSED 127.0.0.1:49231');
      },
      getActiveApkStreams: () => 0,
      hasRunningTurns: () => false,
      hasLiveSwarm: () => false,
      hasGistDiscovery: () => true,
      hasPinnedTunnelHost: () => false,
      hasRemoteTunnel: () => true,
      hasConnectedLanClient: () => false,
      requestGracefulRestart: async () => {},
    });
    await updater.checkNow('background_poll');
    const lastErr = updater.getStatus().lastError || '';
    assert.ok(lastErr.includes('<redacted-host>:<redacted-port>'));
    assert.equal(lastErr.includes('49231'), false, 'lastError must never leak local port');
    assert.equal(lastErr.includes('127.0.0.1'), false, 'lastError must never leak loopback IP');
    updater.stop();
  });

  it('RT-UPD-02, RT-UPD-03, RT-UPD-04 & RT-UPD-07: guards client disconnect during fetch, coalesces concurrent APK downloads, enforces cap + Slow-Loris timeout + fast stop(), and sanitizes restart reason', async () => {
    const workDir = makeTmpDir('arl-rt-upd-234-');
    const dataDir = path.join(workDir, 'data');
    const wsRoot = path.join(workDir, 'ws');
    const standaloneRoot = path.join(workDir, 'standalone');
    fs.mkdirSync(wsRoot, { recursive: true });
    createMockStandaloneInstall(standaloneRoot, { version: BRIDGE_VERSION });

    // 3 MiB APK so TCP send buffer fills and backpressure engages on Slow-Loris pause
    const apkBytes = crypto.randomBytes(3 * 1024 * 1024);
    const apkSha = crypto.createHash('sha256').update(apkBytes).digest('hex').toLowerCase();

    let upstreamApkHits = 0;
    let upstreamDelayMs = 450;
    let failUpstream = false;
    let mockPort = 0;
    const mockUpstream = http.createServer((req, res) => {
      if (req.url === '/download/app.apk') {
        upstreamApkHits += 1;
        setTimeout(() => {
          if (failUpstream) {
            res.writeHead(500);
            res.end('internal secret http://127.0.0.1:9999/secret');
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
          res.end(apkBytes);
        }, upstreamDelayMs);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((r) => mockUpstream.listen(0, '127.0.0.1', r));
    mockPort = (mockUpstream.address() as AddressInfo).port;

    const prevEnv = {
      ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST: process.env.ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST,
      ARL_TEST_ALLOW_LOOPBACK_RELEASE: process.env.ARL_TEST_ALLOW_LOOPBACK_RELEASE,
      ARL_TEST_RELEASE_API_URL: process.env.ARL_TEST_RELEASE_API_URL,
    };
    process.env.ARL_ALLOW_STANDALONE_AUTO_UPDATE_IN_TEST = '1';
    process.env.ARL_TEST_ALLOW_LOOPBACK_RELEASE = '1';
    process.env.ARL_TEST_RELEASE_API_URL = `http://127.0.0.1:${mockPort}/releases/latest`;

    const restartReasons: string[] = [];
    const server = new BridgeServer({
      config: {
        host: '127.0.0.1',
        port: 0,
        serverName: 'RT234TestPC',
        dataDir,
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
        syncDesktopWindows: false,
        enableGistDiscovery: false,
        enableLanListener: false,
        enableLanRendezvous: false,
      },
      skipStartupSandboxProbe: true,
      skipAcl: true,
      skipDpapi: true,
      allowHiddenTestSubtree: true,
      pcUpdateInstallRootDir: standaloneRoot,
      allowPcAutoUpdateInTest: true,
      maxConcurrentApkStreams: 2,
      apkStreamInactivityTimeoutMs: 300,
      publicReleaseFetcher: async () => ({
        versionName: '1.0.8',
        versionCode: 19,
        updatedAt: Date.now(),
        apkAsset: {
          name: 'app-v1.0.8.apk',
          sizeBytes: apkBytes.length,
          sha256: apkSha,
          downloadUrl: `http://127.0.0.1:${mockPort}/download/app.apk`,
        },
        pcZipAsset: null,
      }),
      pcAutoUpdaterOptions: {
        startupDelayMs: 0,
        pollIntervalMs: 0,
      },
    });
    server.setRequestGracefulRestartHook(async (reason) => {
      restartReasons.push(reason);
    });

    try {
      const info = await server.start();

      // Seed active v2 device directly in storage for ARL2 signing
      const { publicKey: devPub, privateKey: devPriv } = crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
      });
      const devPubB64 = (devPub.export({ type: 'spki', format: 'der' }) as Buffer).toString('base64');
      const deviceId = 'dev_rt234_test_01';
      server.getStorage().saveDevice({
        deviceId,
        deviceName: 'RTPhone',
        tokenHash: crypto.randomBytes(32).toString('hex'),
        authScheme: 'ecdsa_p256_v2',
        devicePubKey: devPubB64,
        discKeyDpapi: null,
        createdAt: Date.now(),
        revokedAt: null,
      });

      const signArl2 = (method: string, pathname: string) => {
        const host = `127.0.0.1:${info.port}`;
        const nonce = crypto.randomBytes(16).toString('base64url');
        const tsMs = Date.now();
        const canonical = buildArl2CanonicalString({
          method,
          pathname,
          rawQuery: '',
          host,
          tsMs,
          nonce,
          contentSha256: EMPTY_SHA256_HEX,
        });
        const sigDer = crypto.sign('sha256', Buffer.from(canonical, 'utf8'), devPriv);
        return {
          Host: host,
          Authorization: `ARL2 ${deviceId}.${tsMs}.${nonce}.${sigDer.toString('base64url')}`,
        };
      };

      // 1. RT-UPD-03 error sanitization: upstream 500 returns sanitized 502 (no raw error details)
      failUpstream = true;
      upstreamDelayMs = 20;
      const errRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/app/update-apk',
        headers: signArl2('GET', '/api/app/update-apk'),
      });
      assert.equal(errRes.status, 502);
      const errJson = JSON.parse(errRes.body.toString('utf8')) as { code: string; message: string };
      assert.equal(errJson.code, 'APK_FETCH_FAILED');
      assert.equal(errJson.message, 'Failed to download verified release APK.');
      assert.equal(server.getActiveApkStreams(), 0);

      // 2. RT-UPD-02: Client destroys socket while ensureCachedRemoteApkFile is in flight -> activeApkStreams MUST drop to 0!
      failUpstream = false;
      upstreamDelayMs = 500;
      upstreamApkHits = 0;
      await new Promise<void>((resolve) => {
        const req = http.request({
          hostname: '127.0.0.1',
          port: info.port,
          method: 'GET',
          path: '/api/app/update-apk',
          headers: signArl2('GET', '/api/app/update-apk'),
        });
        req.on('error', () => {});
        req.end();
        setTimeout(() => {
          req.destroy();
          resolve();
        }, 120);
      });
      // Wait for disconnect to propagate AND for upstream download to finish
      await new Promise((r) => setTimeout(r, 650));
      assert.equal(
        server.getActiveApkStreams(),
        0,
        'RT-UPD-02: activeApkStreams must return to 0 after client aborts mid-fetch'
      );

      // 3. RT-UPD-03: 4 concurrent uncached APK downloads coalesce into 1 upstream fetch (raise cap temporarily? cap is 2, test 2 concurrent uncached!)
      // Clear cached APK first to force uncached concurrent fetch
      const cachedApkPath = path.join(dataDir, 'cache-public-apk', `${apkSha}.apk`);
      if (fs.existsSync(cachedApkPath)) fs.unlinkSync(cachedApkPath);
      upstreamApkHits = 0;
      upstreamDelayMs = 250;
      const parallelResults = await Promise.all([
        rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/app/update-apk',
          headers: signArl2('GET', '/api/app/update-apk'),
        }),
        rawHttpRequest({
          port: info.port,
          method: 'GET',
          path: '/api/app/update-apk',
          headers: signArl2('GET', '/api/app/update-apk'),
        }),
      ]);
      assert.deepEqual(
        parallelResults.map((r) => r.status),
        [200, 200]
      );
      assert.equal(upstreamApkHits, 1, 'RT-UPD-03: Concurrent uncached APK fetches must coalesce single-flight');
      assert.equal(parallelResults[0].body.length, apkBytes.length);
      assert.equal(parallelResults[1].body.length, apkBytes.length);

      const relDeadline = Date.now() + 1_000;
      while (server.getActiveApkStreams() > 0 && Date.now() < relDeadline) {
        await new Promise((r) => setTimeout(r, 15));
      }
      assert.equal(server.getActiveApkStreams(), 0);

      // 4. RT-UPD-04: Concurrency cap (max=2 -> 3rd gets 429) + Slow-Loris inactivity eviction (300ms)
      const openPausedApk = () =>
        new Promise<{ req: http.ClientRequest; res: http.IncomingMessage }>((resolve, reject) => {
          const req = http.request(
            {
              hostname: '127.0.0.1',
              port: info.port,
              method: 'GET',
              path: '/api/app/update-apk',
              headers: signArl2('GET', '/api/app/update-apk'),
            },
            (res) => {
              res.pause();
              res.socket?.pause();
              resolve({ req, res });
            }
          );
          req.on('error', () => {});
          req.once('error', reject);
          req.end();
        });

      const slow1 = await openPausedApk();
      const slow2 = await openPausedApk();
      assert.equal(slow1.res.statusCode, 200);
      assert.equal(slow2.res.statusCode, 200);
      assert.equal(server.getActiveApkStreams(), 2);

      // 3rd concurrent download must be rejected with 429 RATE_LIMITED
      const cappedRes = await rawHttpRequest({
        port: info.port,
        method: 'GET',
        path: '/api/app/update-apk',
        headers: signArl2('GET', '/api/app/update-apk'),
      });
      assert.equal(cappedRes.status, 429);

      // Wait for inactivity watchdog (~300ms) to evict both Slow-Loris streams automatically!
      const evictDeadline = Date.now() + 3_000;
      while (server.getActiveApkStreams() > 0 && Date.now() < evictDeadline) {
        await new Promise((r) => setTimeout(r, 40));
      }
      assert.equal(
        server.getActiveApkStreams(),
        0,
        'RT-UPD-04: Stalled Slow-Loris APK streams must be evicted by inactivity watchdog'
      );
      slow1.req.destroy();
      slow2.req.destroy();

      // 5. RT-UPD-07d: /admin/pc-update/restart strips control characters from reason
      const adminJson = JSON.parse(
        fs.readFileSync(path.join(dataDir, 'admin.json'), 'utf8')
      ) as { port: number; secret: string };
      const ctrlRes = await rawHttpRequest({
        port: adminJson.port,
        method: 'POST',
        path: '/admin/pc-update/restart',
        headers: {
          Host: `127.0.0.1:${adminJson.port}`,
          'X-Bridge-Admin': adminJson.secret,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ reason: 'update\r\nFAKE-LOG-LINE\x00tail' }),
      });
      assert.equal(ctrlRes.status, 200);
      await new Promise((r) => setTimeout(r, 250));
      assert.equal(restartReasons[restartReasons.length - 1], 'update FAKE-LOG-LINE tail');

      // 6. RT-UPD-04b: server.stop() completes cleanly even with an active paused HTTP socket (grace closeAllConnections)
      const slowStop = await openPausedApk();
      const stopStart = Date.now();
      await server.stop();
      const stopElapsed = Date.now() - stopStart;
      slowStop.req.destroy();
      assert.ok(stopElapsed < 4_500, `server.stop() took too long (${stopElapsed}ms) with stalled socket`);
    } finally {
      await server.stop().catch(() => {});
      await new Promise<void>((r) => mockUpstream.close(() => r()));
      for (const [k, v] of Object.entries(prevEnv)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('downloadVerifiedReleaseAssetToFile emits zero MaxListenersExceededWarning across 24+ backpressure drain cycles', async () => {
    const workDir = makeTmpDir('arl-stream-backpressure-');
    const outPath = path.join(workDir, 'large-stream.zip');
    // 28 x 512 KiB = 14 MiB (>10 highWaterMark drain cycles to trigger MaxListenersExceededWarning if leaked)
    const chunkCount = 28;
    const chunkBuf = Buffer.alloc(512 * 1024, 0x5a);
    const hasher = crypto.createHash('sha256');
    for (let i = 0; i < chunkCount; i++) {
      hasher.update(chunkBuf);
    }
    const expectedSha = hasher.digest('hex').toLowerCase();

    const warnings: string[] = [];
    const onWarning = (w: Error) => {
      warnings.push(`${w.name}: ${w.message}`);
    };
    process.on('warning', onWarning);
    try {
      let emitted = 0;
      const bodyStream = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (emitted >= chunkCount) {
            controller.close();
            return;
          }
          emitted += 1;
          controller.enqueue(new Uint8Array(chunkBuf.buffer, chunkBuf.byteOffset, chunkBuf.byteLength));
        },
      });
      const mockFetch: typeof fetch = async () => new Response(bodyStream, { status: 200 });
      await downloadVerifiedReleaseAssetToFile(
        {
          name: 'antigravity-remote-lite-windows-pc-v1.0.6.zip',
          sizeBytes: chunkCount * chunkBuf.length,
          sha256: expectedSha,
          downloadUrl:
            'https://github.com/punisheroidzz/antigravity-remote-lite/releases/download/v1.0.6/antigravity-remote-lite-windows-pc-v1.0.6.zip',
        },
        outPath,
        MAX_RELEASE_ZIP_BYTES,
        mockFetch
      );
      // Allow any async process.emitWarning tick to flush
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(fs.statSync(outPath).size, chunkCount * chunkBuf.length);
      assert.deepEqual(
        warnings.filter((w) => w.includes('MaxListenersExceededWarning')),
        [],
        `Must emit zero MaxListenersExceededWarning during multi-chunk backpressure streaming, got: ${warnings.join('; ')}`
      );
    } finally {
      process.off('warning', onWarning);
    }
  });
});
