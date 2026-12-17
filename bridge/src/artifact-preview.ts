import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AttachmentError, detectAndValidateImage } from './attachments.js';
import {
  assertSafeWindowsPathSyntax,
  expandLocalEnvVars,
  hasDeniedSegmentPair,
  hasSensitivePathSegment,
  isSensitiveFilename,
  resolveWindowsDocumentsDir,
} from './path-jail.js';
import { stripUnsafeDisplayChars, type Redactor } from './redactor.js';
import { RETENTION_MS, type BridgeStorage } from './storage.js';
import type { ArtifactPreviewDto, ArtifactPreviewKind, BridgeConfig } from './types.js';

export const ARTIFACT_ID_REGEX = /^[0-9a-f]{32}$/;
export const MAX_TEXT_ARTIFACT_BYTES = 2 * 1024 * 1024; // 2 MiB for .html/.htm/.md
export const MAX_IMAGE_ARTIFACT_BYTES = 5 * 1024 * 1024; // 5 MiB for .png/.jpg/.jpeg/.webp
export const MAX_ARTIFACTS_PER_MESSAGE = 24;

const ALLOWED_EXTENSIONS: Readonly<
  Record<string, { kind: ArtifactPreviewKind; mimeType: string; maxBytes: number }>
> = {
  '.html': { kind: 'html', mimeType: 'text/html; charset=utf-8', maxBytes: MAX_TEXT_ARTIFACT_BYTES },
  '.htm': { kind: 'html', mimeType: 'text/html; charset=utf-8', maxBytes: MAX_TEXT_ARTIFACT_BYTES },
  '.md': { kind: 'markdown', mimeType: 'text/markdown; charset=utf-8', maxBytes: MAX_TEXT_ARTIFACT_BYTES },
  '.png': { kind: 'image', mimeType: 'image/png', maxBytes: MAX_IMAGE_ARTIFACT_BYTES },
  '.jpg': { kind: 'image', mimeType: 'image/jpeg', maxBytes: MAX_IMAGE_ARTIFACT_BYTES },
  '.jpeg': { kind: 'image', mimeType: 'image/jpeg', maxBytes: MAX_IMAGE_ARTIFACT_BYTES },
  '.webp': { kind: 'image', mimeType: 'image/webp', maxBytes: MAX_IMAGE_ARTIFACT_BYTES },
};

const BASE_DENIED_SEGMENTS = [
  '.ssh',
  '.gnupg',
  '.aws',
  '.kube',
  '.gemini',
  '.claude',
  'secret',
  'secrets',
  'keystore',
  'keychain',
  'credentials',
  'ntuser.dat',
  '.git',
  'node_modules',
  'appdata',
];

const BRAIN_ONLY_DENIED_SEGMENTS = [
  '.system_generated',
  'logs',
  'daemon',
  'swarm',
  '.user_uploaded',
];

const BRAIN_DENIED_SEGMENT_PAIRS: readonly (readonly [string, string])[] = [
  ['browser_sandbox', 'uploads'],
  ['browser_sandbox', 'downloads'],
];

export class ArtifactPreviewError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'ArtifactPreviewError';
  }
}

interface ResolvedArtifactRoot {
  kind: 'brain' | 'workspace';
  realPath: string;
  normLower: string;
}

export interface ArtifactPreviewStoreOptions {
  config: BridgeConfig;
  storage: BridgeStorage;
  redactor: Redactor;
  hmacKey: Buffer;
  userProfile?: string;
  includeDocumentsRoot?: boolean;
  forbiddenDirs?: string[];
}

function normalizeForContainment(p: string): string {
  const fwd = p.replace(/\\/g, '/').replace(/\/+$/, '');
  return process.platform === 'win32' ? fwd.toLowerCase() : fwd;
}

function isStrictlyInsideRoot(normRoot: string, normTarget: string): { inside: boolean; rel: string } {
  if (normTarget === normRoot) {
    return { inside: false, rel: '' }; // Root directory itself is never a regular file
  }
  const prefix = `${normRoot}/`;
  if (!normTarget.startsWith(prefix)) {
    return { inside: false, rel: '' };
  }
  return { inside: true, rel: normTarget.slice(prefix.length) };
}

export function computeArtifactId(hmacKey: Buffer, canonicalRealPath: string): string {
  const norm = normalizeForContainment(canonicalRealPath);
  return crypto
    .createHmac('sha256', hmacKey)
    .update(`arl-artifact-v1|${norm}`, 'utf8')
    .digest('hex')
    .slice(0, 32);
}

/**
 * Safely converts a `file://` URI into a local filesystem path BEFORE touching the OS.
 * - Strips `#fragment` (`#L10-L20`) and `?query`.
 * - Rejects remote hosts (`file://evil/share/...`) so Windows never triggers SMB/NTLMv2 (RT-03).
 * - Decodes percent-escapes (`%20`, UTF-8 Russian names), rejects NUL/control chars and ADS colons.
 */
export function parseFileUriToLocalPath(rawUri: string): string | null {
  if (typeof rawUri !== 'string') return null;
  let trimmed = stripUnsafeDisplayChars(rawUri).trim();
  if (!trimmed.toLowerCase().startsWith('file://')) return null;

  // Strip fragment (#L12-L34) and query (?...)
  const hashIdx = trimmed.indexOf('#');
  if (hashIdx >= 0) trimmed = trimmed.slice(0, hashIdx);
  const queryIdx = trimmed.indexOf('?');
  if (queryIdx >= 0) trimmed = trimmed.slice(0, queryIdx);

  const afterScheme = trimmed.slice('file://'.length);
  let rawPathPart: string;
  if (afterScheme.startsWith('/')) {
    // file:///C:/... or file:///home/...
    rawPathPart = afterScheme;
  } else if (afterScheme.toLowerCase().startsWith('localhost/')) {
    rawPathPart = afterScheme.slice('localhost'.length);
  } else {
    // Non-empty non-localhost authority (UNC/SMB host) -> hard reject before OS calls!
    return null;
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPathPart);
  } catch {
    return null;
  }
  if (!decoded || decoded.includes('\u0000')) return null;

  // Windows: strip single leading slash before drive letter (`/C:/...` -> `C:/...`)
  if (process.platform === 'win32' && /^\/[A-Za-z]:[\\/]/.test(decoded)) {
    decoded = decoded.slice(1);
  }

  try {
    return assertSafeWindowsPathSyntax(decoded);
  } catch {
    return null;
  }
}

function sanitizeDisplayFileName(rawPath: string, redactor: Redactor): string {
  const base = path.basename(rawPath).replace(/[\r\n[\]()<>]/g, '').trim();
  const clean = redactor.redactString(base).replace(/\s+/g, ' ').trim().slice(0, 120);
  return clean || 'artifact';
}

function sanitizeMarkdownLabel(rawLabel: string, fallback: string, redactor: Redactor): string {
  const stripped = stripUnsafeDisplayChars(rawLabel)
    .replace(/[\r\n[\]]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const safe = redactor.redactString(stripped || fallback).trim().slice(0, 140);
  return safe || fallback;
}

function extractTitleFromText(
  kind: ArtifactPreviewKind,
  redactedText: string,
  fallbackFileName: string
): string {
  if (kind === 'html') {
    const headChunk = redactedText.slice(0, 16_384);
    const match = headChunk.match(/<title[^>]*>([^<\r\n]{1,120})<\/title>/i);
    if (match?.[1]) {
      const t = stripUnsafeDisplayChars(match[1]).replace(/\s+/g, ' ').trim();
      if (t) return t.slice(0, 96);
    }
  } else if (kind === 'markdown') {
    const lines = redactedText.slice(0, 8_192).split(/\r?\n/);
    for (const line of lines.slice(0, 20)) {
      const m = line.match(/^\s*#{1,3}\s+(.{2,120})$/);
      if (m?.[1]) {
        const t = stripUnsafeDisplayChars(m[1]).replace(/[*_`#]+/g, '').replace(/\s+/g, ' ').trim();
        if (t) return t.slice(0, 96);
      }
    }
  }
  return fallbackFileName.slice(0, 96);
}

interface ValidatedArtifactFile {
  realPath: string;
  normRealPath: string;
  fileName: string;
  kind: ArtifactPreviewKind;
  mimeType: string;
  maxBytes: number;
  sizeBytes: number;
}

export class ArtifactPreviewStore {
  private readonly storage: BridgeStorage;
  private readonly redactor: Redactor;
  private readonly hmacKey: Buffer;
  private readonly roots: ResolvedArtifactRoot[] = [];
  private readonly seenRoots = new Set<string>();
  private readonly candidateLazyRoots: Array<{
    rawDir: string;
    normPrefix: string;
    kind: 'brain' | 'preview';
  }> = [];
  private readonly userProfileNorm: string;
  private readonly forbiddenNormDirs: string[] = [];
  private readonly workspaceDenylist: Set<string>;
  private readonly brainDenylist: Set<string>;

  constructor(options: ArtifactPreviewStoreOptions) {
    this.storage = options.storage;
    this.redactor = options.redactor;
    this.hmacKey = Buffer.from(options.hmacKey);

    this.workspaceDenylist = new Set(BASE_DENIED_SEGMENTS);
    this.brainDenylist = new Set([...BASE_DENIED_SEGMENTS, ...BRAIN_ONLY_DENIED_SEGMENTS]);
    for (const seg of options.config.extraDeniedSegments ?? []) {
      const clean = seg.trim().toLowerCase();
      if (clean) {
        this.workspaceDenylist.add(clean);
        this.brainDenylist.add(clean);
      }
    }

    const userProfile = options.userProfile ?? process.env.USERPROFILE ?? os.homedir();
    this.userProfileNorm = normalizeForContainment(path.resolve(userProfile));

    // Forbidden directories (never allow reading Bridge's own dataDir as an artifact)
    const rawForbidden = [options.config.dataDir, ...(options.forbiddenDirs ?? [])];
    for (const dir of rawForbidden) {
      if (!dir) continue;
      const expanded = expandLocalEnvVars(dir);
      try {
        const checked = assertSafeWindowsPathSyntax(expanded);
        this.forbiddenNormDirs.push(normalizeForContainment(path.resolve(checked)));
        if (fs.existsSync(checked)) {
          this.forbiddenNormDirs.push(normalizeForContainment(fs.realpathSync.native(checked)));
        }
      } catch {}
    }

    // Group A: Antigravity brain & official General-chat scratch roots (v1.0.10 CB-10)
    const brainCandidates = [
      ...(options.config.brainRoots ?? []),
      options.config.desktopBrainRoot,
      path.join(userProfile, '.gemini', 'antigravity', 'brain'),
      path.join(userProfile, '.gemini', 'antigravity-cli', 'brain'),
      path.join(userProfile, '.gemini', 'antigravity', 'scratch'),
      path.join(userProfile, '.gemini', 'antigravity-cli', 'scratch'),
    ];
    for (const b of brainCandidates) {
      if (!b || !b.trim()) continue;
      if (!this.tryAddTrustedRoot(b, 'brain')) {
        this.registerLazyCandidate(b, 'brain');
      }
    }

    // Group B: Configured workspaceRoots + %USERPROFILE%\Documents
    for (const ws of options.config.workspaceRoots ?? []) {
      this.tryAddTrustedRoot(ws.path, 'workspace');
    }
    if (options.includeDocumentsRoot !== false) {
      this.tryAddTrustedRoot(resolveWindowsDocumentsDir(userProfile), 'workspace');
    }

    // Group C: Optional user-configured read-only previewRoots (hardened like dynamic workspace roots)
    for (const previewRoot of options.config.previewRoots ?? []) {
      if (!previewRoot || !previewRoot.trim()) continue;
      if (!this.addDynamicWorkspaceRoot(previewRoot)) {
        this.registerLazyCandidate(previewRoot, 'preview');
      }
    }
  }

  private tryAddTrustedRoot(rawDir: string | undefined, kind: 'brain' | 'workspace'): boolean {
    if (!rawDir || !rawDir.trim()) return false;
    const expanded = expandLocalEnvVars(rawDir.trim());
    try {
      const checked = assertSafeWindowsPathSyntax(expanded);
      const lstat = fs.lstatSync(checked);
      if (lstat.isSymbolicLink() || !lstat.isDirectory()) return false;
      const real = fs.realpathSync.native(checked);
      const normLower = normalizeForContainment(real);
      if (this.seenRoots.has(`${kind}:${normLower}`)) return true;
      this.seenRoots.add(`${kind}:${normLower}`);
      this.roots.push({ kind, realPath: real, normLower });
      return true;
    } catch {
      return false;
    }
  }

  private registerLazyCandidate(rawDir: string, kind: 'brain' | 'preview'): void {
    const expanded = expandLocalEnvVars(rawDir.trim());
    try {
      const checked = assertSafeWindowsPathSyntax(expanded);
      if (fs.existsSync(checked)) return; // Already existed and failed validation — never retry lazily!
      const normPrefix = normalizeForContainment(path.resolve(checked));
      if (!normPrefix || /^[a-z]:$/i.test(normPrefix) || normPrefix === '/') return;
      if (this.candidateLazyRoots.some((c) => c.kind === kind && c.normPrefix === normPrefix)) return;
      this.candidateLazyRoots.push({ rawDir, normPrefix, kind });
    } catch {}
  }

  /**
   * Safely registers an explicit Desktop Antigravity Project directory or opt-in `previewRoot`
   * as a read-only workspace root (rejecting drive roots, `%USERPROFILE%` root itself,
   * Windows system dirs, symlinks, forbidden directories, and ANY sensitive/extraDenied segment
   * across the full path — CB-10c).
   */
  addDynamicWorkspaceRoot(rawDir: string): boolean {
    if (!rawDir || !rawDir.trim()) return false;
    const expanded = expandLocalEnvVars(rawDir.trim());
    try {
      const checked = assertSafeWindowsPathSyntax(expanded);
      const lexicalNorm = normalizeForContainment(path.resolve(checked));
      if (hasSensitivePathSegment(lexicalNorm, this.workspaceDenylist)) {
        return false;
      }
      const lstat = fs.lstatSync(checked);
      if (lstat.isSymbolicLink() || !lstat.isDirectory()) return false;
      const real = fs.realpathSync.native(checked);
      const normLower = normalizeForContainment(real);
      if (!normLower || /^[a-z]:$/i.test(normLower) || normLower === '/') return false;
      if (normLower === this.userProfileNorm) return false;
      if (
        /^[a-z]:\/(?:windows|program files|program files \(x86\)|programdata)(?:\/|$)/i.test(
          normLower
        )
      ) {
        return false;
      }
      for (const forbidden of this.forbiddenNormDirs) {
        if (normLower === forbidden || normLower.startsWith(`${forbidden}/`)) return false;
      }
      if (hasSensitivePathSegment(normLower, this.workspaceDenylist)) {
        return false;
      }
      if (this.seenRoots.has(`workspace:${normLower}`)) return true;
      this.seenRoots.add(`workspace:${normLower}`);
      this.roots.push({ kind: 'workspace', realPath: real, normLower });
      return true;
    } catch {
      return false;
    }
  }

  destroy(): void {
    this.hmacKey.fill(0);
  }

  /**
   * Validates `candidatePath` strictly against the Read-Only Artifact Jail and `RT-P1-06`
   * `fd`-based `fstatSync` + pre/post `realpathSync.native` invariants.
   * When `readBytes === true`, reads bounded content strictly from the verified `fd`.
   */
  private validateAndOptionallyRead(
    candidatePath: string,
    readBytes: boolean
  ): { meta: ValidatedArtifactFile; bytes: Buffer | null } | { error: ArtifactPreviewError } {
    let syntaxChecked: string;
    try {
      syntaxChecked = assertSafeWindowsPathSyntax(candidatePath);
    } catch {
      return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
    }

    const ext = path.extname(syntaxChecked).toLowerCase();
    const spec = ALLOWED_EXTENSIONS[ext];
    if (!spec) {
      return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
    }

    // Strict lexical pre-check (root containment + denylists + forbiddenDirs + sensitive filename)
    // BEFORE touching the OS filesystem (RT-CODE-6 oracle elimination)
    const lexicalResolved = path.resolve(syntaxChecked);
    const lexicalNorm = normalizeForContainment(lexicalResolved);
    if (!this.isPathAllowedInJail(lexicalResolved, lexicalNorm)) {
      return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
    }

    let fd: number | null = null;
    try {
      // Pre-open lstat with { bigint: true } so 64-bit Windows NTFS File Reference Numbers (`ino`)
      // never lose low bits in IEEE-754 double precision (QA-P15-01); reject symlinks & hardlinks
      const lstat = fs.lstatSync(syntaxChecked, { bigint: true });
      if (lstat.isSymbolicLink() || !lstat.isFile() || lstat.nlink !== 1n) {
        return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
      }

      const realFile = fs.realpathSync.native(syntaxChecked);
      const normReal = normalizeForContainment(realFile);

      // Re-check extension after resolving realpath (defends against extensionless/alias tricks)
      const realExt = path.extname(realFile).toLowerCase();
      const realSpec = ALLOWED_EXTENSIONS[realExt];
      if (!realSpec || realSpec.kind !== spec.kind) {
        return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
      }

      if (!this.isPathAllowedInJail(realFile, normReal)) {
        return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
      }

      // RT-P1-06 + RT-P15-03 + QA-P15-01: Open fd, verify BigInt fstatSync (isFile && !isSymbolicLink && nlink === 1n
      // && exact 64-bit dev/ino match pre-open lstat), and verify post-open realpathSync.native matches pre-open realpath!
      fd = fs.openSync(syntaxChecked, 'r');
      const fst = fs.fstatSync(fd, { bigint: true });
      if (
        fst.isSymbolicLink() ||
        !fst.isFile() ||
        fst.nlink !== 1n ||
        fst.dev !== lstat.dev ||
        fst.ino !== lstat.ino
      ) {
        return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
      }

      const postRealNorm = normalizeForContainment(fs.realpathSync.native(syntaxChecked));
      if (postRealNorm !== normReal || !this.isPathAllowedInJail(realFile, postRealNorm)) {
        return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
      }

      if (fst.size > BigInt(realSpec.maxBytes)) {
        return {
          error: new ArtifactPreviewError(
            413,
            'ARTIFACT_TOO_LARGE',
            `Artifact exceeds ${realSpec.maxBytes} byte preview cap.`
          ),
        };
      }
      if (realSpec.kind === 'image' && fst.size < 16n) {
        return {
          error: new ArtifactPreviewError(415, 'INVALID_IMAGE', 'Artifact is too small to be a valid image.'),
        };
      }

      let bytes: Buffer | null = null;
      if (readBytes) {
        bytes = readBoundedFromFd(fd, realSpec.maxBytes);
        if (bytes === null) {
          return {
            error: new ArtifactPreviewError(
              413,
              'ARTIFACT_TOO_LARGE',
              `Artifact exceeds ${realSpec.maxBytes} byte preview cap.`
            ),
          };
        }
      } else if (realSpec.kind === 'image') {
        // RT-V1010-07: Pre-check first 16 image magic bytes during registration so polyglot HTML/SVG
        // disguised as .png/.jpg/.webp never pre-issues dead clickable preview chips.
        const headerBuf = Buffer.allocUnsafe(16);
        const headerRead = fs.readSync(fd, headerBuf, 0, 16, 0);
        const isPng =
          headerRead >= 16 &&
          headerBuf[0] === 0x89 &&
          headerBuf[1] === 0x50 &&
          headerBuf[2] === 0x4e &&
          headerBuf[3] === 0x47 &&
          headerBuf[4] === 0x0d &&
          headerBuf[5] === 0x0a &&
          headerBuf[6] === 0x1a &&
          headerBuf[7] === 0x0a &&
          headerBuf.toString('ascii', 12, 16) === 'IHDR';
        const isJpeg =
          headerRead >= 16 &&
          headerBuf[0] === 0xff &&
          headerBuf[1] === 0xd8 &&
          headerBuf[2] === 0xff;
        const isWebp =
          headerRead >= 16 &&
          headerBuf.toString('ascii', 0, 4) === 'RIFF' &&
          headerBuf.toString('ascii', 8, 12) === 'WEBP';
        if (!isPng && !isJpeg && !isWebp) {
          return {
            error: new ArtifactPreviewError(415, 'INVALID_IMAGE', 'Artifact is not a valid image.'),
          };
        }
      }

      return {
        meta: {
          realPath: realFile,
          normRealPath: normReal,
          fileName: sanitizeDisplayFileName(realFile, this.redactor),
          kind: realSpec.kind,
          mimeType: realSpec.mimeType,
          maxBytes: realSpec.maxBytes,
          sizeBytes: bytes ? bytes.length : Number(fst.size),
        },
        bytes,
      };
    } catch {
      return { error: new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.') };
    } finally {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {}
      }
    }
  }

  private isPathAllowedInJail(filePath: string, normPath: string): boolean {
    if (isSensitiveFilename(path.basename(filePath))) return false;

    const canonicalSegPath = normPath
      .split('/')
      .map((seg) => seg.replace(/[. ]+$/, ''))
      .join('/');

    for (const forbidden of this.forbiddenNormDirs) {
      if (
        normPath === forbidden ||
        normPath.startsWith(`${forbidden}/`) ||
        canonicalSegPath === forbidden ||
        canonicalSegPath.startsWith(`${forbidden}/`)
      ) {
        return false;
      }
    }

    const checkRoots = (): boolean => {
      for (const root of this.roots) {
        const { inside, rel } = isStrictlyInsideRoot(root.normLower, normPath);
        if (!inside || !rel) continue;
        const denylist = root.kind === 'brain' ? this.brainDenylist : this.workspaceDenylist;
        if (hasSensitivePathSegment(rel, denylist)) {
          return false;
        }
        if (root.kind === 'brain' && hasDeniedSegmentPair(rel, BRAIN_DENIED_SEGMENT_PAIRS)) {
          return false;
        }
        return true;
      }
      return false;
    };

    if (checkRoots()) return true;

    // CB-10d: Lazily register scratch/previewRoots that did not exist yet when Bridge booted
    let addedAny = false;
    for (let i = this.candidateLazyRoots.length - 1; i >= 0; i--) {
      const cand = this.candidateLazyRoots[i];
      if (!normPath.startsWith(`${cand.normPrefix}/`)) continue;
      const registered =
        cand.kind === 'brain'
          ? this.tryAddTrustedRoot(cand.rawDir, 'brain')
          : this.addDynamicWorkspaceRoot(cand.rawDir);
      if (registered) {
        this.candidateLazyRoots.splice(i, 1);
        addedAny = true;
      }
    }
    return addedAny ? checkRoots() : false;
  }

  /**
   * Registers a single local file path if and only if it passes the strict Read-Only Artifact Jail.
   * Persists the deterministic 32-hex HMAC ID into SQLite `artifact_previews`.
   */
  registerFilePath(
    localPath: string,
    optionalTitle?: string
  ): { artifactId: string; fileName: string; kind: ArtifactPreviewKind } | null {
    const validated = this.validateAndOptionallyRead(localPath, false);
    if ('error' in validated) return null;

    const { meta } = validated;
    const artifactId = computeArtifactId(this.hmacKey, meta.realPath);
    const now = Date.now();
    const safeTitle = optionalTitle
      ? sanitizeMarkdownLabel(optionalTitle, meta.fileName, this.redactor).slice(0, 96)
      : meta.fileName.slice(0, 96);

    this.storage.upsertArtifactPreview({
      artifactId,
      realPath: meta.realPath,
      fileName: meta.fileName,
      title: safeTitle,
      kind: meta.kind,
      mimeType: meta.mimeType,
      createdAt: now,
      lastAccessedAt: now,
    });

    return { artifactId, fileName: meta.fileName, kind: meta.kind };
  }

  /**
   * Rewrites `<agent-embed src="file:///...">` and `[label](file:///...)` / `![alt](file:///...)`
   * into clickable `arl-artifact://<32-hex>` Markdown links BEFORE `Redactor.redactString` runs.
   * Strictly O(N) linear time; leaves fenced code blocks untouched.
   */
  rewriteArtifactLinksBeforeRedaction(rawText: string): string {
    if (!rawText) return rawText;
    const lower = rawText.toLowerCase();
    if (!lower.includes('file://') && !lower.includes('<agent-embed')) {
      return rawText;
    }

    const lines = rawText.split('\n');
    const out: string[] = [];
    let nonCodeBuf: string[] = [];
    let activeFenceChar = '';
    let activeFenceLen = 0;
    let carouselFenceChar = '';
    let carouselFenceLen = 0;
    const budget = { remaining: MAX_ARTIFACTS_PER_MESSAGE };

    const flushNonCode = () => {
      if (nonCodeBuf.length === 0) return;
      const chunk = nonCodeBuf.join('\n');
      nonCodeBuf = [];
      const afterEmbeds = this.rewriteAgentEmbedsLinear(chunk, budget);
      const afterLinks = this.rewriteFileMarkdownLinksLinear(afterEmbeds, budget);
      out.push(afterLinks);
    };

    for (const line of lines) {
      const trimmed = line.trimStart();
      const firstCh = trimmed[0];
      if (firstCh === '`' || firstCh === '~') {
        let count = 0;
        while (count < trimmed.length && trimmed[count] === firstCh) count++;
        if (count >= 3) {
          const fenceInfo = trimmed.slice(count).trim().toLowerCase();
          if (activeFenceLen === 0 && carouselFenceLen === 0 && fenceInfo === 'carousel') {
            carouselFenceChar = firstCh;
            carouselFenceLen = count;
            nonCodeBuf.push(line);
            continue;
          }
          if (
            activeFenceLen === 0 &&
            carouselFenceLen > 0 &&
            firstCh === carouselFenceChar &&
            count >= carouselFenceLen &&
            fenceInfo === ''
          ) {
            carouselFenceChar = '';
            carouselFenceLen = 0;
            nonCodeBuf.push(line);
            continue;
          }
          if (activeFenceLen === 0) {
            flushNonCode();
            activeFenceChar = firstCh;
            activeFenceLen = count;
            out.push(line);
            continue;
          } else if (
            firstCh === activeFenceChar &&
            count >= activeFenceLen &&
            fenceInfo === ''
          ) {
            activeFenceChar = '';
            activeFenceLen = 0;
            out.push(line);
            continue;
          }
        }
      }

      if (activeFenceLen > 0) {
        out.push(line);
      } else {
        nonCodeBuf.push(line);
      }
    }
    flushNonCode();
    return out.join('\n');
  }

  private rewriteAgentEmbedsLinear(src: string, budget: { remaining: number }): string {
    const lower = src.toLowerCase();
    if (!lower.includes('<agent-embed')) return src;

    const n = src.length;
    const out: string[] = [];
    let closeSearchCursor = 0;
    let cachedCloseStart = -1;
    let cachedCloseEnd = -1;
    let closeExhausted = false;

    let openSearchCursor = 0;
    let cachedNextOpen = -1;
    let openExhausted = false;

    const findNextOpenTag = (minPos: number): number => {
      if (openExhausted) return -1;
      if (cachedNextOpen >= minPos) return cachedNextOpen;
      const scan = Math.max(minPos, openSearchCursor);
      const found = lower.indexOf('<agent-embed', scan);
      if (found < 0) {
        openExhausted = true;
        cachedNextOpen = -1;
        return -1;
      }
      cachedNextOpen = found;
      openSearchCursor = found + 1;
      return found;
    };

    const findNextValidCloseTag = (minPos: number): [number, number] | null => {
      if (closeExhausted) return null;
      if (cachedCloseStart >= minPos) return [cachedCloseStart, cachedCloseEnd];
      let scan = Math.max(minPos, closeSearchCursor);
      while (scan < n) {
        const found = lower.indexOf('</agent-embed', scan);
        if (found < 0) {
          closeExhausted = true;
          return null;
        }
        let p = found + '</agent-embed'.length;
        while (p < n && /\s/.test(src[p])) p++;
        if (p < n && src[p] === '>') {
          cachedCloseStart = found;
          cachedCloseEnd = p + 1;
          closeSearchCursor = p + 1;
          return [cachedCloseStart, cachedCloseEnd];
        }
        scan = p;
        closeSearchCursor = p;
      }
      closeExhausted = true;
      return null;
    };

    let i = 0;
    while (i < n) {
      const lt = findNextOpenTag(i);
      if (lt < 0) {
        out.push(src.slice(i));
        break;
      }
      if (lt > i) out.push(src.slice(i, lt));

      const afterOpen = lt + '<agent-embed'.length;
      if (afterOpen < n && /[a-z0-9_]/i.test(src[afterOpen])) {
        out.push(src.slice(lt, afterOpen));
        i = afterOpen;
        continue;
      }

      let p = afterOpen;
      while (p < n && src[p] !== '>' && src[p] !== '<') p++;
      if (p >= n || src[p] !== '>') {
        // Incomplete/unclosed streaming tag -> keep verbatim so Redactor scrubs any partial path
        out.push(src.slice(lt, p));
        i = p;
        continue;
      }

      const attrsSlice = src.slice(afterOpen, p);
      const selfClosing = p > afterOpen && src[p - 1] === '/';
      let endIdx = p + 1;
      if (!selfClosing) {
        const closePair = findNextValidCloseTag(p + 1);
        const subsequentOpen = findNextOpenTag(p + 1);
        // Only consume matching </agent-embed> if it appears before any subsequent <agent-embed>
        if (closePair && (subsequentOpen < 0 || closePair[0] < subsequentOpen)) {
          endIdx = closePair[1];
        }
      }

      const srcAttr = extractSrcAttribute(attrsSlice);
      let registered: { artifactId: string; fileName: string; kind: ArtifactPreviewKind } | null = null;
      if (srcAttr && budget.remaining > 0) {
        const localPath = parseFileUriToLocalPath(srcAttr);
        if (localPath) {
          registered = this.registerFilePath(localPath);
          if (registered) budget.remaining -= 1;
        }
      }

      if (registered) {
        out.push(`\n[📊 Интерактивный макет: ${registered.fileName}](arl-artifact://${registered.artifactId})\n`);
      } else {
        // Rejected / inaccessible embed: replace without leaking host path
        out.push('\n📊 Интерактивный макет доступен на ноутбуке\n');
      }
      i = endIdx;
    }

    return out.join('');
  }

  private rewriteFileMarkdownLinksLinear(
    src: string,
    budget: { remaining: number },
    preserveImageSyntax = false
  ): string {
    const lower = src.toLowerCase();
    const anchorStr = '](file://';
    if (!lower.includes(anchorStr)) return src;

    const n = src.length;
    const out: string[] = [];
    let emittedUpTo = 0;
    let searchPos = 0;

    while (searchPos < n) {
      const anchor = lower.indexOf(anchorStr, searchPos);
      if (anchor < 0) break;

      const urlStart = anchor + 2; // points at 'f' in 'file://'
      let urlEnd = urlStart + 'file://'.length;
      while (
        urlEnd < n &&
        src[urlEnd] !== ')' &&
        src[urlEnd] !== '[' &&
        src[urlEnd] !== ']' &&
        src[urlEnd] !== '(' &&
        !/\s/.test(src[urlEnd])
      ) {
        urlEnd++;
      }
      if (urlEnd >= n) break;
      if (src[urlEnd] !== ')') {
        searchPos = src[urlEnd] === ']' ? urlEnd : urlEnd + 1;
        continue;
      }

      const closeParen = urlEnd;
      let openBracket = -1;
      for (let back = anchor - 1; back >= emittedUpTo; back--) {
        const ch = src[back];
        if (ch === '[') {
          openBracket = back;
          break;
        }
        if (ch === ']' || ch === '\n' || ch === '\r') break;
      }
      if (openBracket < 0) {
        searchPos = closeParen + 1;
        continue;
      }

      const isImageSyntax = openBracket > emittedUpTo && src[openBracket - 1] === '!';
      const replaceStart = isImageSyntax ? openBracket - 1 : openBracket;
      const rawLabel = src.slice(openBracket + 1, anchor);
      const rawUri = src.slice(urlStart, closeParen);

      let registered: { artifactId: string; fileName: string; kind: ArtifactPreviewKind } | null = null;
      if (budget.remaining > 0) {
        const localPath = parseFileUriToLocalPath(rawUri);
        if (localPath) {
          registered = this.registerFilePath(localPath, rawLabel || undefined);
          if (registered) budget.remaining -= 1;
        }
      }

      if (registered) {
        if (replaceStart > emittedUpTo) {
          out.push(src.slice(emittedUpTo, replaceStart));
        }
        const labelFallback =
          isImageSyntax || registered.kind === 'image'
            ? `🖼 ${registered.fileName}`
            : registered.fileName;
        const safeLabel = sanitizeMarkdownLabel(rawLabel, labelFallback, this.redactor);
        const prefix =
          preserveImageSyntax && isImageSyntax && registered.kind === 'image' ? '!' : '';
        out.push(`${prefix}[${safeLabel}](arl-artifact://${registered.artifactId})`);
        emittedUpTo = closeParen + 1;
      }

      searchPos = closeParen + 1;
    }

    if (emittedUpTo === 0) return src;
    if (emittedUpTo < n) out.push(src.slice(emittedUpTo));
    return out.join('');
  }

  /**
   * Rewrites embedded images (`![alt](C:/...)`, `![alt](file:///...)`, `![alt](./img.png)`) and
   * nested `file://` links inside a `.md` artifact into `arl-artifact://<32-hex>` BEFORE `Redactor`
   * runs so inline images render directly inside the mobile Markdown preview modal (`v1.0.4`).
   */
  rewriteMarkdownDocumentBeforeRedaction(rawMarkdown: string, documentDirPath: string): string {
    if (!rawMarkdown) return rawMarkdown;
    const lines = rawMarkdown.split('\n');
    const out: string[] = [];
    let nonCodeBuf: string[] = [];
    let activeFenceChar = '';
    let activeFenceLen = 0;
    let carouselFenceChar = '';
    let carouselFenceLen = 0;
    const budget = { remaining: MAX_ARTIFACTS_PER_MESSAGE };

    const flushNonCode = () => {
      if (nonCodeBuf.length === 0) return;
      const chunk = nonCodeBuf.join('\n');
      nonCodeBuf = [];
      const afterEmbeds = this.rewriteAgentEmbedsLinear(chunk, budget);
      const afterFileLinks = this.rewriteFileMarkdownLinksLinear(afterEmbeds, budget, true);
      const afterImages = this.rewriteMarkdownImagePathsLinear(
        afterFileLinks,
        documentDirPath,
        budget
      );
      out.push(afterImages);
    };

    for (const line of lines) {
      const trimmed = line.trimStart();
      const firstCh = trimmed[0];
      if (firstCh === '`' || firstCh === '~') {
        let count = 0;
        while (count < trimmed.length && trimmed[count] === firstCh) count++;
        if (count >= 3) {
          const fenceInfo = trimmed.slice(count).trim().toLowerCase();
          if (activeFenceLen === 0 && carouselFenceLen === 0 && fenceInfo === 'carousel') {
            carouselFenceChar = firstCh;
            carouselFenceLen = count;
            nonCodeBuf.push(line);
            continue;
          }
          if (
            activeFenceLen === 0 &&
            carouselFenceLen > 0 &&
            firstCh === carouselFenceChar &&
            count >= carouselFenceLen &&
            fenceInfo === ''
          ) {
            carouselFenceChar = '';
            carouselFenceLen = 0;
            nonCodeBuf.push(line);
            continue;
          }
          if (activeFenceLen === 0) {
            flushNonCode();
            activeFenceChar = firstCh;
            activeFenceLen = count;
            out.push(line);
            continue;
          } else if (
            firstCh === activeFenceChar &&
            count >= activeFenceLen &&
            fenceInfo === ''
          ) {
            activeFenceChar = '';
            activeFenceLen = 0;
            out.push(line);
            continue;
          }
        }
      }
      if (activeFenceLen > 0) {
        out.push(line);
      } else {
        nonCodeBuf.push(line);
      }
    }
    flushNonCode();
    return out.join('\n');
  }

  private rewriteMarkdownImagePathsLinear(
    src: string,
    documentDirPath: string,
    budget: { remaining: number }
  ): string {
    if (!src.includes('![') || budget.remaining <= 0) return src;
    const n = src.length;
    const out: string[] = [];
    let emittedUpTo = 0;
    let searchPos = 0;

    while (searchPos < n && budget.remaining > 0) {
      const bang = src.indexOf('![', searchPos);
      if (bang < 0) break;
      const closeBracket = src.indexOf('](', bang + 2);
      if (closeBracket < 0) break;
      // Reject multiline alt text
      const altSlice = src.slice(bang + 2, closeBracket);
      if (altSlice.includes('\n') || altSlice.includes('\r') || altSlice.includes('[')) {
        searchPos = bang + 2;
        continue;
      }

      const urlStart = closeParenScanStart(closeBracket + 2);
      let urlEnd = urlStart;
      while (
        urlEnd < n &&
        src[urlEnd] !== ')' &&
        src[urlEnd] !== '\n' &&
        src[urlEnd] !== '\r'
      ) {
        urlEnd++;
      }
      if (urlEnd >= n || src[urlEnd] !== ')') {
        searchPos = closeBracket + 2;
        continue;
      }

      const rawTarget = src.slice(urlStart, urlEnd).trim();
      if (rawTarget.toLowerCase().startsWith('arl-artifact://')) {
        searchPos = urlEnd + 1;
        continue;
      }

      const candidatePath = resolveMarkdownImageCandidatePath(rawTarget, documentDirPath);
      if (candidatePath) {
        const registered = this.registerFilePath(candidatePath, altSlice || undefined);
        if (registered && registered.kind === 'image') {
          budget.remaining -= 1;
          if (bang > emittedUpTo) {
            out.push(src.slice(emittedUpTo, bang));
          }
          const safeLabel = sanitizeMarkdownLabel(
            altSlice,
            `🖼 ${registered.fileName}`,
            this.redactor
          );
          out.push(`![${safeLabel}](arl-artifact://${registered.artifactId})`);
          emittedUpTo = urlEnd + 1;
        }
      }
      searchPos = urlEnd + 1;
    }

    if (emittedUpTo === 0) return src;
    if (emittedUpTo < n) out.push(src.slice(emittedUpTo));
    return out.join('');
  }

  /**
   * Re-validates the Artifact Jail & `RT-P1-06` `fd` invariants on EVERY `GET /api/artifacts/:id` read,
   * enforces 7-day TTL, scrubs text artifacts through `Redactor.redactString`, and validates images via `detectAndValidateImage`.
   */
  readArtifactById(artifactId: string): ArtifactPreviewDto {
    const cleanId = artifactId.trim().toLowerCase();
    if (!ARTIFACT_ID_REGEX.test(cleanId)) {
      throw new ArtifactPreviewError(400, 'INVALID_ARTIFACT_ID', 'Invalid artifact ID.');
    }

    const row = this.storage.getArtifactPreview(cleanId);
    if (!row) {
      throw new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.');
    }

    const now = Date.now();
    if (now - row.lastAccessedAt > RETENTION_MS) {
      this.storage.deleteArtifactPreview(cleanId);
      throw new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.');
    }

    const validated = this.validateAndOptionallyRead(row.realPath, true);
    if ('error' in validated) {
      if (validated.error.statusCode === 404) {
        // Evict stale or now-jailed-out record cleanly
        this.storage.deleteArtifactPreview(cleanId);
      }
      throw validated.error;
    }

    const { meta, bytes } = validated;
    if (!bytes) {
      throw new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.');
    }

    // Verify deterministic HMAC still binds this canonical path to the requested ID
    if (computeArtifactId(this.hmacKey, meta.realPath) !== cleanId) {
      this.storage.deleteArtifactPreview(cleanId);
      throw new ArtifactPreviewError(404, 'ARTIFACT_NOT_FOUND', 'Artifact not found.');
    }

    this.storage.touchArtifactPreview(cleanId, now);

    if (meta.kind === 'image') {
      try {
        const imgInfo = detectAndValidateImage(bytes);
        return {
          artifactId: cleanId,
          kind: 'image',
          title: meta.fileName.slice(0, 96),
          fileName: meta.fileName,
          mimeType: imgInfo.mimeType,
          sizeBytes: bytes.length,
          textContent: null,
          base64Data: bytes.toString('base64'),
        };
      } catch (err) {
        if (err instanceof AttachmentError) {
          throw new ArtifactPreviewError(err.statusCode, err.code, err.message);
        }
        throw new ArtifactPreviewError(415, 'INVALID_IMAGE', 'Artifact is not a valid image.');
      }
    }

    const rawUtf8 = bytes.toString('utf8');
    const preRewritten =
      meta.kind === 'markdown'
        ? this.rewriteMarkdownDocumentBeforeRedaction(rawUtf8, path.dirname(meta.realPath))
        : rawUtf8;
    const redactedText = this.redactor.redactString(preRewritten);
    const title = extractTitleFromText(meta.kind, redactedText, meta.fileName);

    return {
      artifactId: cleanId,
      kind: meta.kind,
      title,
      fileName: meta.fileName,
      mimeType: meta.mimeType,
      sizeBytes: Buffer.byteLength(redactedText, 'utf8'),
      textContent: redactedText,
      base64Data: null,
    };
  }
}

function closeParenScanStart(idx: number): number {
  return idx;
}

function resolveMarkdownImageCandidatePath(rawTarget: string, documentDirPath: string): string | null {
  if (!rawTarget || rawTarget.length > 2_048) return null;
  let cleaned = stripUnsafeDisplayChars(rawTarget).trim();
  // Strip optional surrounding <...> in Markdown image targets
  if (cleaned.startsWith('<') && cleaned.endsWith('>')) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  if (!cleaned) return null;
  if (cleaned.toLowerCase().startsWith('file://')) {
    return parseFileUriToLocalPath(cleaned);
  }
  // Reject non-file URI schemes (http:, https:, data:, javascript:, arl-artifact:, etc.)
  // while permitting single-letter Windows drive paths like `C:/...` or `C:\...`
  if (/^[a-zA-Z][a-zA-Z0-9+.-]+:/.test(cleaned)) {
    return null;
  }
  // Reject UNC / network share paths (`\\server\...` or `//server/...`)
  if (/^[/\\]{2}/.test(cleaned)) {
    return null;
  }
  const hashIdx = cleaned.indexOf('#');
  if (hashIdx >= 0) cleaned = cleaned.slice(0, hashIdx);
  const queryIdx = cleaned.indexOf('?');
  if (queryIdx >= 0) cleaned = cleaned.slice(0, queryIdx);
  cleaned = cleaned.trim();
  if (!cleaned) return null;

  try {
    if (cleaned.includes('%')) {
      cleaned = decodeURIComponent(cleaned);
    }
  } catch {
    // Keep literal path if percent is part of filename
  }
  if (!cleaned || cleaned.includes('\u0000')) return null;

  if (process.platform === 'win32' && /^\/[A-Za-z]:[\\/]/.test(cleaned)) {
    cleaned = cleaned.slice(1);
  }

  const resolved = path.isAbsolute(cleaned)
    ? cleaned
    : path.resolve(documentDirPath, cleaned);
  try {
    return assertSafeWindowsPathSyntax(resolved);
  } catch {
    return null;
  }
}

function extractSrcAttribute(attrsSlice: string): string | null {
  if (attrsSlice.length > 4_096) return null;
  const match = attrsSlice.match(/\bsrc\s*=\s*(?:"([^"\r\n]{1,2048})"|'([^'\r\n]{1,2048})')/i);
  const val = match?.[1] ?? match?.[2] ?? '';
  return val.trim() || null;
}

function readBoundedFromFd(fd: number, maxBytes: number): Buffer | null {
  const chunks: Buffer[] = [];
  let total = 0;
  let offset = 0;
  const stepBuf = Buffer.allocUnsafe(64 * 1024);
  while (true) {
    const remainingAllowed = maxBytes - total + 1; // +1 sentinel detects file growth past cap
    const toRead = Math.min(stepBuf.length, remainingAllowed);
    const n = fs.readSync(fd, stepBuf, 0, toRead, offset);
    if (n <= 0) break;
    total += n;
    offset += n;
    if (total > maxBytes) return null;
    chunks.push(Buffer.from(stepBuf.subarray(0, n)));
  }
  return Buffer.concat(chunks, total);
}
