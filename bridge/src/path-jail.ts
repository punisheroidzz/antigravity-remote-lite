import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { normalizeWindowsToolPath } from './redactor.js';
import type { WorkspaceRootDto } from './types.js';

const DEFAULT_SENSITIVE_SEGMENT_DENYLIST = [
  '.ssh',
  '.gnupg',
  '.aws',
  '.kube',
  '.gemini',
  '.claude',
  'appdata',
  'ntuser.dat',
  'credentials',
  'keychain',
  'keystore',
];

const ALWAYS_SENSITIVE_SEGMENTS_EVEN_IN_TEMP = new Set([
  '.ssh',
  '.gnupg',
  '.aws',
  '.kube',
  '.gemini',
  '.claude',
  'ntuser.dat',
  'credentials',
  'keychain',
  'keystore',
]);

const SENSITIVE_EXACT_FILENAMES = new Set([
  'admin.json',
  'bridge.db',
  'bridge.db-wal',
  'bridge.db-shm',
  'master-key.dpapi',
  'bridge.config.local.json',
  'settings.json',
  '.npmrc',
  '.netrc',
  'discovery.json',
  'id_rsa',
  'id_ed25519',
  'credentials',
  'credentials.json',
  'ntuser.dat',
  'transcript.jsonl',
  'transcript_full.jsonl',
]);

export interface PathJailRoot {
  id: string;
  label: string;
  configuredPath: string;
  realPath: string;
  realPathLower: string;
}

export interface TargetFileValidationResult {
  allowed: boolean;
  hardDeny: boolean;
  resolvedPath: string | null;
  reason: string | null;
}

export class PathJailError extends Error {
  constructor(
    public readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'PathJailError';
  }
}

export function expandLocalEnvVars(raw: string): string {
  const userProfile = process.env.USERPROFILE || os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(userProfile, 'AppData', 'Local');
  return raw
    .replace(/%USERPROFILE%/gi, userProfile)
    .replace(/%LOCALAPPDATA%/gi, localAppData);
}

/**
 * Validates raw path syntax BEFORE hitting the OS filesystem so Windows
 * never initiates outbound SMB NTLMv2 authentication on UNC paths (RT-03).
 */
export function assertSafeWindowsPathSyntax(rawInput: string): string {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    throw new PathJailError('PATH_EMPTY', 'Workspace path is required.');
  }
  const normalized = normalizeWindowsToolPath(rawInput);

  if (/[\u0000-\u001F]/.test(normalized)) {
    throw new PathJailError('PATH_CONTROL_CHAR', 'Path contains invalid control characters.');
  }
  if (
    normalized.startsWith('\\\\') ||
    normalized.startsWith('//') ||
    normalized.startsWith('\\?') ||
    normalized.startsWith('\\.')
  ) {
    throw new PathJailError('PATH_UNC_BLOCKED', 'UNC and Windows device paths are forbidden.');
  }

  // Block Alternate Data Streams (dir:stream) and malformed colons outside drive index 1
  const firstColon = normalized.indexOf(':');
  const lastColon = normalized.lastIndexOf(':');
  if (process.platform === 'win32') {
    if (!/^[A-Za-z]:[\\/]/.test(normalized)) {
      throw new PathJailError(
        'PATH_NOT_DRIVE_ABSOLUTE',
        'Windows workspace path must be an absolute drive-rooted path (e.g. C:\\Projects).'
      );
    }
    if (firstColon !== 1 || lastColon !== 1) {
      throw new PathJailError('PATH_ADS_BLOCKED', 'Colons outside drive letter (NTFS ADS) are forbidden.');
    }
  } else if (firstColon !== -1) {
    throw new PathJailError('PATH_COLON_BLOCKED', 'Unexpected colon in path.');
  }

  return normalized;
}

export function hasSensitivePathSegment(
  resolvedPath: string,
  denylist: ReadonlySet<string>
): boolean {
  const parts = resolvedPath
    .replace(/\\/g, '/')
    .split('/')
    .map((seg) => seg.replace(/[. ]+$/, '').trim().toLowerCase())
    .filter(Boolean);
  for (const part of parts) {
    if (denylist.has(part)) {
      return true;
    }
  }
  return false;
}

/**
 * Checks ancestor-descendant normalized path segment pairs at ANY nesting depth
 * (e.g. `browser_sandbox/.../uploads` or `browser_sandbox/.../downloads`, v1.0.10 CB-10b / RT-V1010-03)
 * with Windows trailing-dot/space stripping.
 */
export function hasDeniedSegmentPair(
  resolvedPath: string,
  deniedPairs: readonly (readonly [string, string])[]
): boolean {
  if (deniedPairs.length === 0) return false;
  const parts = resolvedPath
    .replace(/\\/g, '/')
    .split('/')
    .map((seg) => seg.replace(/[. ]+$/, '').trim().toLowerCase())
    .filter(Boolean);
  for (const [da, db] of deniedPairs) {
    const firstIdx = parts.indexOf(da);
    if (firstIdx !== -1 && parts.indexOf(db, firstIdx + 1) !== -1) {
      return true;
    }
  }
  return false;
}

const REVERT_BRAIN_DENIED_SEGMENTS = new Set([
  '.system_generated',
  'logs',
  'daemon',
  'swarm',
  '.user_uploaded',
]);

const REVERT_BRAIN_DENIED_PAIRS: readonly (readonly [string, string])[] = [
  ['browser_sandbox', 'uploads'],
  ['browser_sandbox', 'downloads'],
];

// Opus W-D.2: Deny `.git` metadata/hooks unconditionally in revert PathJail (`.gitignore` & `.github` remain allowed).
const REVERT_GIT_DENYLIST = new Set(['.git']);

const WINDOWS_SYSTEM_ROOT_REGEX =
  /^[a-z]:\/(?:windows|program files|program files \(x86\)|programdata)(?:\/|$)/i;

/**
 * Validates a `GetRevertPreview` target path before previewing or executing `RevertToCascadeStep`
 * (v1.0.10 CB-09 / RT-V1010-01 / RT-V1010-03):
 * - Enforces positive root containment strictly inside ONE of: `windowCwd`, `allowedWorkspaceRoots`,
 *   THIS conversation's own `brain/<cascadeId>/`, or `.gemini/antigravity(-cli)?/scratch/`.
 * - Blocks Windows system roots, UNC/ADS/control chars, symlinks/junctions on target OR any
 *   existing intermediate ancestor segment between matched root and target (`ANCESTOR_SYMLINK_BLOCKED`),
 *   hardlinks (`nlink !== 1`), `dataDir`, all `extraDeniedSegments`, and all sensitive filenames.
 * - Requires BOTH lexical and canonical containment inside the same matched root.
 */
export function isRevertTargetPathAllowed(
  rawLocalPath: string,
  options: {
    cascadeId: string;
    desktopBrainRoots: string[];
    scratchRoots: string[];
    dataDir: string;
    windowCwd?: string;
    allowedWorkspaceRoots?: string[];
    extraDeniedSegments?: string[];
  }
): { allowed: boolean; reason: string | null } {
  let syntaxChecked: string;
  try {
    syntaxChecked = assertSafeWindowsPathSyntax(rawLocalPath);
  } catch (err) {
    return { allowed: false, reason: err instanceof PathJailError ? err.code : 'INVALID_PATH_SYNTAX' };
  }

  const normalizeCmp = (p: string): string => {
    const fwd = path.resolve(p).replace(/\\/g, '/').replace(/\/+$/, '');
    return process.platform === 'win32' ? fwd.toLowerCase() : fwd;
  };
  const tryRealPath = (p: string): string | null => {
    try {
      return fs.realpathSync.native(p);
    } catch {
      return null;
    }
  };
  const tryRealNorm = (p: string): string | null => {
    const r = tryRealPath(p);
    return r ? normalizeCmp(r) : null;
  };

  // Resolve canonical path safely (handles existing files AND non-existent files for CREATE/DELETE)
  let canonicalPath: string;
  try {
    let existingLstat: fs.Stats | null = null;
    try {
      existingLstat = fs.lstatSync(syntaxChecked);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') {
        return { allowed: false, reason: 'LSTAT_FAILED' };
      }
    }
    if (existingLstat !== null) {
      if (existingLstat.isSymbolicLink()) {
        return { allowed: false, reason: 'SYMLINK_BLOCKED' };
      }
      if (existingLstat.isFile() && existingLstat.nlink !== 1) {
        return { allowed: false, reason: 'HARDLINK_BLOCKED' };
      }
      canonicalPath = fs.realpathSync.native(syntaxChecked);
    } else {
      const resolvedLex = path.resolve(syntaxChecked);
      const remaining: string[] = [];
      let cursor = resolvedLex;
      let ancestorLstat: fs.Stats | null = null;
      while (true) {
        try {
          ancestorLstat = fs.lstatSync(cursor);
          break;
        } catch (err) {
          const code = (err as NodeJS.ErrnoException)?.code;
          if (code !== 'ENOENT' && code !== 'ENOTDIR') {
            return { allowed: false, reason: 'ANCESTOR_LSTAT_FAILED' };
          }
          const parent = path.dirname(cursor);
          if (parent === cursor) {
            return { allowed: false, reason: 'NO_EXISTING_ANCESTOR' };
          }
          remaining.unshift(path.basename(cursor));
          cursor = parent;
        }
      }
      if (ancestorLstat.isSymbolicLink() || !ancestorLstat.isDirectory()) {
        return { allowed: false, reason: 'ANCESTOR_INVALID' };
      }
      const realAncestor = fs.realpathSync.native(cursor);
      canonicalPath = path.join(realAncestor, ...remaining);
    }
  } catch {
    return { allowed: false, reason: 'REALPATH_FAILED' };
  }

  const lexicalNorm = normalizeCmp(syntaxChecked);
  const canonicalNorm = normalizeCmp(canonicalPath);

  // 0. Unconditionally block Windows system roots and `.git` internal metadata/hooks (W-D.2)
  if (WINDOWS_SYSTEM_ROOT_REGEX.test(lexicalNorm) || WINDOWS_SYSTEM_ROOT_REGEX.test(canonicalNorm)) {
    return { allowed: false, reason: 'SYSTEM_ROOT_BLOCKED' };
  }
  if (
    hasSensitivePathSegment(lexicalNorm, REVERT_GIT_DENYLIST) ||
    hasSensitivePathSegment(canonicalNorm, REVERT_GIT_DENYLIST)
  ) {
    return { allowed: false, reason: 'GIT_INTERNAL_BLOCKED' };
  }

  // 1. Block Bridge's own dataDir (lexical and canonical)
  const dataDirNorms = [normalizeCmp(options.dataDir)];
  const realDataDir = tryRealNorm(options.dataDir);
  if (realDataDir) dataDirNorms.push(realDataDir);
  for (const dd of dataDirNorms) {
    if (
      lexicalNorm === dd ||
      lexicalNorm.startsWith(`${dd}/`) ||
      canonicalNorm === dd ||
      canonicalNorm.startsWith(`${dd}/`)
    ) {
      return { allowed: false, reason: 'DATA_DIR_BLOCKED' };
    }
  }

  // 2. Block sensitive filenames on basename or any path segment
  const checkSensitiveFilenames = (p: string): boolean => {
    if (isSensitiveFilename(path.basename(p))) return true;
    const parts = p
      .replace(/\\/g, '/')
      .split('/')
      .map((s) => s.trim())
      .filter(Boolean);
    return parts.some((seg) => isSensitiveFilename(seg));
  };
  if (checkSensitiveFilenames(syntaxChecked) || checkSensitiveFilenames(canonicalPath)) {
    return { allowed: false, reason: 'SENSITIVE_FILENAME' };
  }

  // 3. Enforce extraDeniedSegments unconditionally across entire lexical & canonical path
  const extraDeny = new Set<string>();
  for (const seg of options.extraDeniedSegments ?? []) {
    const cleaned = seg.trim().toLowerCase();
    if (cleaned) extraDeny.add(cleaned);
  }
  if (
    extraDeny.size > 0 &&
    (hasSensitivePathSegment(lexicalNorm, extraDeny) || hasSensitivePathSegment(canonicalNorm, extraDeny))
  ) {
    return { allowed: false, reason: 'EXTRA_DENIED_SEGMENT' };
  }

  const fullDenylist = new Set([...DEFAULT_SENSITIVE_SEGMENT_DENYLIST, ...extraDeny]);
  const brainRelDenylist = new Set([...fullDenylist, ...REVERT_BRAIN_DENIED_SEGMENTS]);

  const checkStrictlyUnder = (baseNorm: string, targetNorm: string): string | null => {
    const prefix = `${baseNorm}/`;
    if (!targetNorm.startsWith(prefix)) return null;
    return targetNorm.slice(prefix.length);
  };

  // Walk every existing intermediate segment strictly below `rootBaseAbs` via lstatSync to catch
  // Windows NTFS directory junctions & symlinks transparently traversed by realpath/lstat on leaf.
  const hasIntermediateSymlink = (rootBaseAbs: string, relForward: string): boolean => {
    const segments = relForward.split('/').filter(Boolean);
    let cur = path.resolve(rootBaseAbs);
    for (const seg of segments) {
      cur = path.join(cur, seg);
      try {
        const st = fs.lstatSync(cur);
        if (st.isSymbolicLink()) return true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === 'ENOENT' || code === 'ENOTDIR') {
          return false;
        }
        return true;
      }
    }
    return false;
  };

  const matchContainedRoot = (
    rawRoot: string
  ):
    | { status: 'matched'; relLex: string; relCanon: string; rootCanonNorm: string }
    | { status: 'symlink_blocked' }
    | { status: 'no_match' } => {
    const rootLexAbs = path.resolve(rawRoot);
    const rootLexNorm = normalizeCmp(rootLexAbs);
    const rootCanonReal = tryRealPath(rootLexAbs);
    const rootCanonNorm = rootCanonReal ? normalizeCmp(rootCanonReal) : rootLexNorm;

    const relLexFromLex = checkStrictlyUnder(rootLexNorm, lexicalNorm);
    const relLexFromCanon = checkStrictlyUnder(rootCanonNorm, lexicalNorm);
    const relLex = relLexFromLex ?? relLexFromCanon;
    if (relLex !== null) {
      const walkBase = relLexFromLex !== null ? rootLexAbs : (rootCanonReal ?? rootLexAbs);
      if (hasIntermediateSymlink(walkBase, relLex)) {
        return { status: 'symlink_blocked' };
      }
    }

    const relCanon = checkStrictlyUnder(rootCanonNorm, canonicalNorm);
    if (relLex === null || relCanon === null) {
      return { status: 'no_match' };
    }
    return { status: 'matched', relLex, relCanon, rootCanonNorm };
  };

  // 4. Carve-out A: strictly inside THIS conversation's brain/<cascadeId>/ (both lexical & canonical)
  const cleanCascadeId = options.cascadeId.trim();
  if (/^[A-Za-z0-9_-]{4,128}$/.test(cleanCascadeId)) {
    for (const rawBrain of options.desktopBrainRoots) {
      if (!rawBrain) continue;
      const m = matchContainedRoot(path.join(rawBrain, cleanCascadeId));
      if (m.status === 'symlink_blocked') {
        return { allowed: false, reason: 'ANCESTOR_SYMLINK_BLOCKED' };
      }
      if (m.status === 'matched') {
        if (
          hasSensitivePathSegment(m.relCanon, brainRelDenylist) ||
          hasSensitivePathSegment(m.relLex, brainRelDenylist) ||
          hasDeniedSegmentPair(m.relCanon, REVERT_BRAIN_DENIED_PAIRS) ||
          hasDeniedSegmentPair(m.relLex, REVERT_BRAIN_DENIED_PAIRS)
        ) {
          return { allowed: false, reason: 'BRAIN_INTERNAL_BLOCKED' };
        }
        return { allowed: true, reason: null };
      }
    }
  }

  // 5. Carve-out B: strictly inside official .gemini/antigravity(-cli)?/scratch/ (both lexical & canonical)
  for (const rawScratch of options.scratchRoots) {
    if (!rawScratch) continue;
    const m = matchContainedRoot(rawScratch);
    if (m.status === 'symlink_blocked') {
      return { allowed: false, reason: 'ANCESTOR_SYMLINK_BLOCKED' };
    }
    if (m.status === 'matched') {
      if (
        hasSensitivePathSegment(m.relCanon, fullDenylist) ||
        hasSensitivePathSegment(m.relLex, fullDenylist)
      ) {
        return { allowed: false, reason: 'SCRATCH_SENSITIVE_BLOCKED' };
      }
      return { allowed: true, reason: null };
    }
  }

  // 6. Standard workspace files: POSITIVE containment strictly inside windowCwd or allowedWorkspaceRoots
  const homeNorms = new Set<string>([normalizeCmp(os.homedir())]);
  const realHome = tryRealNorm(os.homedir());
  if (realHome) homeNorms.add(realHome);

  const workspaceCandidates = [
    ...(options.windowCwd ? [options.windowCwd] : []),
    ...(options.allowedWorkspaceRoots ?? []),
  ];
  const seenWsRoots = new Set<string>();
  for (const rawWs of workspaceCandidates) {
    if (!rawWs || !rawWs.trim()) continue;
    const wsNorm = normalizeCmp(rawWs);
    if (seenWsRoots.has(wsNorm)) continue;
    seenWsRoots.add(wsNorm);
    // Never treat drive roots, Windows system roots, or raw user home dir as a broad workspace root
    if (!wsNorm || /^[a-z]:$/i.test(wsNorm) || WINDOWS_SYSTEM_ROOT_REGEX.test(wsNorm) || homeNorms.has(wsNorm)) {
      continue;
    }
    const m = matchContainedRoot(rawWs);
    if (m.status === 'symlink_blocked') {
      return { allowed: false, reason: 'ANCESTOR_SYMLINK_BLOCKED' };
    }
    if (m.status === 'matched') {
      const effectiveFullDenylist = hasSensitivePathSegment(m.rootCanonNorm, new Set(['appdata']))
        ? new Set([...ALWAYS_SENSITIVE_SEGMENTS_EVEN_IN_TEMP, ...extraDeny])
        : fullDenylist;
      if (
        hasSensitivePathSegment(m.relCanon, fullDenylist) ||
        hasSensitivePathSegment(m.relLex, fullDenylist) ||
        hasSensitivePathSegment(canonicalNorm, effectiveFullDenylist)
      ) {
        return { allowed: false, reason: 'SENSITIVE_PATH_SEGMENT' };
      }
      return { allowed: true, reason: null };
    }
  }

  // 7. Fail closed for any path outside windowCwd, allowedWorkspaceRoots, brain/<cascadeId>, and scratch
  return { allowed: false, reason: 'OUTSIDE_ALLOWED_ROOTS' };
}

export function isSensitiveFilename(name: string): boolean {
  const lower = name.replace(/[. ]+$/, '').trim().toLowerCase();
  if (!lower) return false;
  if (SENSITIVE_EXACT_FILENAMES.has(lower)) return true;
  if (/^\.env(\..+)?$/i.test(lower)) return true;
  if (/\.(key|pem|p12|pfx|jks|keystore|pass|kdbx|dpapi|ovpn|ppk)$/i.test(lower)) return true;
  if (/^hub_\d+\.json$/i.test(lower)) return true;
  return false;
}

function isPathInsideRoot(rootNorm: string, targetNorm: string): { inside: boolean; rel: string } {
  const rel = path.relative(rootNorm, targetNorm);
  const inside = rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
  return { inside, rel };
}

export interface QuickChatDirOptions {
  extraDeniedSegments?: string[];
  forbiddenDirs?: string[];
}

/**
 * Resolves and ensures the dedicated, PathJail-safe 1-tap Quick Chat directory
 * (`%USERPROFILE%\Documents\Antigravity-QuickChat` by default) — closing RT-UX-01 & RT-P2-04:
 * - Applies `extraDeniedSegments` in addition to baseline sensitive segments.
 * - Rejects `%USERPROFILE%`, `%USERPROFILE%\Documents` root itself, and any overlap/junction
 *   into `forbiddenDirs` (such as `config.dataDir` or the Bridge install/repo directory).
 */
const regPersonalFolderCache = new Map<string, string | null>();

/**
 * Resolves the active Windows Documents directory, seamlessly handling Windows 11
 * OneDrive Known Folder Move (`%OneDrive%\Documents`, `%USERPROFILE%\OneDrive\Documents`,
 * localized `Документы`, and Windows Shell Folder registry `Personal`) as well as Cyrillic user profiles
 * (FRT-12 / BRG-05).
 */
export function resolveWindowsDocumentsDir(userProfileOverride?: string): string {
  const userProfile = userProfileOverride || process.env.USERPROFILE || os.homedir();
  const standardDocs = path.join(userProfile, 'Documents');

  const isExistingDir = (dir: string): boolean => {
    try {
      return Boolean(dir) && fs.existsSync(dir) && fs.statSync(dir).isDirectory();
    } catch {
      return false;
    }
  };

  // 1. Standard %USERPROFILE%\Documents if it actually exists
  if (isExistingDir(standardDocs)) {
    return standardDocs;
  }

  // 2. Windows 11 OneDrive Known Folder Move locations
  const oneDriveRoots = [
    ...(userProfileOverride
      ? []
      : [process.env.OneDrive, process.env.OneDriveConsumer, process.env.OneDriveCommercial]),
    path.join(userProfile, 'OneDrive'),
  ].filter((p): p is string => Boolean(p && p.trim()));

  for (const odRoot of oneDriveRoots) {
    for (const sub of ['Documents', 'Документы']) {
      const candidate = path.join(odRoot.trim(), sub);
      if (isExistingDir(candidate)) {
        return candidate;
      }
    }
  }

  // 3. Windows registry fallback for custom redirected Personal shell folder (cached per profile)
  if (process.platform === 'win32' && !userProfileOverride) {
    const cacheKey = userProfile.toLowerCase();
    let regPath = regPersonalFolderCache.get(cacheKey);
    if (regPath === undefined) {
      regPath = null;
      try {
        const out = execFileSync(
          'reg',
          [
            'query',
            'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders',
            '/v',
            'Personal',
          ],
          { encoding: 'utf8', timeout: 2_000, windowsHide: true }
        );
        const match = out.match(/Personal\s+REG_(?:EXPAND_)?SZ\s+(.+)/i);
        if (match?.[1]) {
          const expanded = expandLocalEnvVars(match[1].trim());
          if (isExistingDir(expanded)) {
            regPath = expanded;
          }
        }
      } catch {
        // Ignore registry query failure
      }
      regPersonalFolderCache.set(cacheKey, regPath);
    }
    if (regPath && isExistingDir(regPath)) {
      return regPath;
    }
  }

  return standardDocs;
}

export function resolveQuickChatDirectory(
  configuredDir?: string,
  options?: QuickChatDirOptions
): string {
  const userProfile = process.env.USERPROFILE || os.homedir();
  const standardDocs = path.join(userProfile, 'Documents');
  const docsRoot = resolveWindowsDocumentsDir(userProfile);
  const raw =
    typeof configuredDir === 'string' && configuredDir.trim()
      ? configuredDir.trim()
      : path.join(docsRoot, 'Antigravity-QuickChat');

  const expanded = expandLocalEnvVars(raw);
  const syntaxChecked = assertSafeWindowsPathSyntax(expanded);
  const denylist = new Set(DEFAULT_SENSITIVE_SEGMENT_DENYLIST);
  for (const seg of options?.extraDeniedSegments ?? []) {
    const cleaned = seg.trim().toLowerCase();
    if (cleaned) denylist.add(cleaned);
  }

  if (hasSensitivePathSegment(syntaxChecked, denylist)) {
    throw new PathJailError('PATH_DENIED', 'Quick Chat directory cannot reside in a sensitive path.');
  }

  const normalizeCmp = (p: string): string => {
    const resolved = path.resolve(p);
    return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  };
  const tryRealNorm = (p: string): string | null => {
    try {
      const r = fs.realpathSync.native(p);
      return process.platform === 'win32' ? r.toLowerCase() : r;
    } catch {
      return null;
    }
  };

  const forbiddenExact = new Set<string>([
    normalizeCmp(userProfile),
    normalizeCmp(standardDocs),
    normalizeCmp(docsRoot),
  ]);
  const docsReal = tryRealNorm(docsRoot);
  if (docsReal) forbiddenExact.add(docsReal);
  const stdDocsReal = tryRealNorm(standardDocs);
  if (stdDocsReal) forbiddenExact.add(stdDocsReal);
  const profileReal = tryRealNorm(userProfile);
  if (profileReal) forbiddenExact.add(profileReal);

  const forbiddenTrees: string[] = [];
  for (const fDir of options?.forbiddenDirs ?? []) {
    if (!fDir || typeof fDir !== 'string') continue;
    forbiddenTrees.push(normalizeCmp(expandLocalEnvVars(fDir)));
    const realF = tryRealNorm(expandLocalEnvVars(fDir));
    if (realF) forbiddenTrees.push(realF);
  }

  const assertNotForbidden = (candidatePath: string): void => {
    const candNorm = normalizeCmp(candidatePath);
    if (forbiddenExact.has(candNorm)) {
      throw new PathJailError('PATH_DENIED', 'Quick Chat directory must be a dedicated subfolder.');
    }
    for (const tree of forbiddenTrees) {
      if (isPathInsideRoot(tree, candNorm).inside || isPathInsideRoot(candNorm, tree).inside) {
        throw new PathJailError('PATH_DENIED', 'Quick Chat directory overlaps a forbidden application directory.');
      }
    }
  };

  assertNotForbidden(syntaxChecked);

  fs.mkdirSync(syntaxChecked, { recursive: true });
  const realDir = fs.realpathSync.native(syntaxChecked);
  const st = fs.statSync(realDir);
  if (!st.isDirectory()) {
    throw new PathJailError('PATH_DENIED', 'Quick Chat path is not a directory.');
  }
  if (hasSensitivePathSegment(realDir, denylist)) {
    throw new PathJailError('PATH_DENIED', 'Resolved Quick Chat directory resides in a sensitive path.');
  }
  assertNotForbidden(realDir);
  return realDir;
}

/**
 * Strict target-file validation for `default`-mode file auto-approve (RT-SYNC-02):
 * - Rejects UNC/ADS/control-char/relative paths BEFORE touching filesystem.
 * - Enforces containment strictly inside the window's own jailed `cwd` (never any other root).
 * - For existing files: `lstatSync` rejects symlinks AND `nlink !== 1` NTFS hardlinks,
 *   then verifies `realpathSync.native()` containment + sensitive segment/filename denylist.
 * - For non-existent files: walks up to nearest existing ancestor (rejecting symlinks along
 *   the way via `lstatSync` + `realpathSync.native()`) and validates every remaining segment.
 */
export function validateTargetFileInsideWindowCwd(
  rawTarget: string,
  windowJailedCwd: string,
  extraDeniedSegments?: string[]
): TargetFileValidationResult {
  let syntaxTarget: string;
  let syntaxCwd: string;
  try {
    syntaxTarget = assertSafeWindowsPathSyntax(rawTarget);
    syntaxCwd = assertSafeWindowsPathSyntax(windowJailedCwd);
  } catch (err) {
    return {
      allowed: false,
      hardDeny: true,
      resolvedPath: null,
      reason: err instanceof PathJailError ? err.code : 'INVALID_PATH_SYNTAX',
    };
  }

  let realCwd: string;
  try {
    realCwd = fs.realpathSync.native(syntaxCwd);
    if (!fs.statSync(realCwd).isDirectory()) {
      return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'INVALID_WINDOW_CWD' };
    }
  } catch {
    return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'INVALID_WINDOW_CWD' };
  }

  const denylist = new Set(DEFAULT_SENSITIVE_SEGMENT_DENYLIST);
  const tempSafeDenylist = new Set(ALWAYS_SENSITIVE_SEGMENTS_EVEN_IN_TEMP);
  for (const seg of extraDeniedSegments ?? []) {
    const cleaned = seg.trim().toLowerCase();
    if (cleaned) {
      denylist.add(cleaned);
      tempSafeDenylist.add(cleaned);
    }
  }

  const realCwdNorm = process.platform === 'win32' ? realCwd.toLowerCase() : realCwd;
  const cwdIsUnderAppData = hasSensitivePathSegment(realCwd, new Set(['appdata']));
  const fullPathDenylist = cwdIsUnderAppData ? tempSafeDenylist : denylist;

  const inspectSegmentsAndName = (candidatePath: string, relPath: string | null): string | null => {
    if (
      (relPath !== null && hasSensitivePathSegment(relPath, denylist)) ||
      hasSensitivePathSegment(candidatePath, fullPathDenylist)
    ) {
      return 'SENSITIVE_PATH_SEGMENT';
    }
    const segSource = relPath !== null ? relPath : candidatePath;
    const relParts = segSource
      .replace(/\\/g, '/')
      .split('/')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const seg of relParts) {
      if (isSensitiveFilename(seg)) {
        return 'SENSITIVE_FILENAME';
      }
    }
    const base = path.basename(candidatePath);
    if (isSensitiveFilename(base)) {
      return 'SENSITIVE_FILENAME';
    }
    return null;
  };

  // Check if target already exists using lstatSync (does NOT follow symlinks)
  let existingLstat: fs.Stats | null = null;
  try {
    existingLstat = fs.lstatSync(syntaxTarget);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'ENOENT' && code !== 'ENOTDIR') {
      return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'LSTAT_FAILED' };
    }
  }

  if (existingLstat !== null) {
    if (existingLstat.isSymbolicLink()) {
      return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'SYMLINK_BLOCKED' };
    }
    if (existingLstat.isFile() && existingLstat.nlink !== 1) {
      return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'HARDLINK_BLOCKED' };
    }

    let realTarget: string;
    try {
      realTarget = fs.realpathSync.native(syntaxTarget);
    } catch {
      return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'REALPATH_FAILED' };
    }

    const realTargetNorm = process.platform === 'win32' ? realTarget.toLowerCase() : realTarget;
    const { inside, rel } = isPathInsideRoot(realCwdNorm, realTargetNorm);

    const sensitiveReason = inspectSegmentsAndName(realTarget, inside ? rel : null);
    if (sensitiveReason) {
      return { allowed: false, hardDeny: true, resolvedPath: realTarget, reason: sensitiveReason };
    }
    if (!inside) {
      return { allowed: false, hardDeny: false, resolvedPath: realTarget, reason: 'OUTSIDE_WINDOW_CWD' };
    }
    return { allowed: true, hardDeny: false, resolvedPath: realTarget, reason: null };
  }

  // Non-existent target: walk up to nearest existing ancestor via lstatSync + realpathSync.native()
  const resolvedLexical = path.resolve(syntaxTarget);
  const remainingSegments: string[] = [];
  let cursor = resolvedLexical;
  let ancestorLstat: fs.Stats | null = null;

  while (true) {
    try {
      ancestorLstat = fs.lstatSync(cursor);
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR') {
        return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'ANCESTOR_LSTAT_FAILED' };
      }
      const parent = path.dirname(cursor);
      if (parent === cursor) {
        return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'NO_EXISTING_ANCESTOR' };
      }
      remainingSegments.unshift(path.basename(cursor));
      cursor = parent;
    }
  }

  if (ancestorLstat.isSymbolicLink()) {
    return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'ANCESTOR_SYMLINK_BLOCKED' };
  }
  if (!ancestorLstat.isDirectory()) {
    return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'ANCESTOR_NOT_DIRECTORY' };
  }

  let realAncestor: string;
  try {
    realAncestor = fs.realpathSync.native(cursor);
  } catch {
    return { allowed: false, hardDeny: true, resolvedPath: null, reason: 'ANCESTOR_REALPATH_FAILED' };
  }

  const candidateReal = path.join(realAncestor, ...remainingSegments);
  const candidateRealNorm = process.platform === 'win32' ? candidateReal.toLowerCase() : candidateReal;
  const { inside, rel } = isPathInsideRoot(realCwdNorm, candidateRealNorm);

  const sensitiveReason = inspectSegmentsAndName(candidateReal, inside ? rel : null);
  if (sensitiveReason) {
    return { allowed: false, hardDeny: true, resolvedPath: candidateReal, reason: sensitiveReason };
  }
  if (!inside) {
    return { allowed: false, hardDeny: false, resolvedPath: candidateReal, reason: 'OUTSIDE_WINDOW_CWD' };
  }

  return { allowed: true, hardDeny: false, resolvedPath: candidateReal, reason: null };
}

export class PathJail {
  private readonly roots: PathJailRoot[] = [];
  private readonly allowHiddenTestSubtree: boolean;
  private readonly denylist: Set<string>;

  constructor(
    configuredRoots: { id: string; label: string; path: string }[],
    options?: { allowHiddenTestSubtree?: boolean; extraDeniedSegments?: string[] }
  ) {
    this.allowHiddenTestSubtree = Boolean(options?.allowHiddenTestSubtree);
    this.denylist = new Set(DEFAULT_SENSITIVE_SEGMENT_DENYLIST);
    for (const seg of options?.extraDeniedSegments ?? []) {
      const cleaned = seg.trim().toLowerCase();
      if (cleaned) this.denylist.add(cleaned);
    }

    const userProfile = process.env.USERPROFILE || os.homedir();
    const standardDocsLower = path.resolve(path.join(userProfile, 'Documents')).toLowerCase();

    for (const r of configuredRoots) {
      let expanded = expandLocalEnvVars(r.path);
      try {
        let checked = assertSafeWindowsPathSyntax(expanded);
        // FRT-12 / BRG-05: If an existing config specifies %USERPROFILE%\Documents and Windows 11
        // OneDrive Known Folder Move relocated Documents, transparently resolve the active Documents dir.
        if (
          !fs.existsSync(checked) &&
          path.resolve(checked).toLowerCase() === standardDocsLower
        ) {
          const relocated = resolveWindowsDocumentsDir(userProfile);
          if (relocated && fs.existsSync(relocated)) {
            expanded = relocated;
            checked = assertSafeWindowsPathSyntax(relocated);
          }
        }
        if (!fs.existsSync(checked)) continue;
        const real = fs.realpathSync.native(checked);
        const st = fs.statSync(real);
        if (!st.isDirectory()) continue;
        this.roots.push({
          id: r.id,
          label: r.label,
          configuredPath: r.path,
          realPath: real,
          realPathLower: process.platform === 'win32' ? real.toLowerCase() : real,
        });
      } catch {
        // Skip invalid/non-existent configured roots cleanly
      }
    }
  }

  listRootsForClient(): WorkspaceRootDto[] {
    const userProfile = process.env.USERPROFILE || os.homedir();
    const userProfileLower = process.platform === 'win32' ? userProfile.toLowerCase() : userProfile;
    return this.roots.map((r) => {
      let safePath = r.realPath;
      if (userProfile && userProfile.length >= 4) {
        const cmp = process.platform === 'win32' ? safePath.toLowerCase() : safePath;
        if (
          cmp === userProfileLower ||
          cmp.startsWith(userProfileLower + path.sep) ||
          cmp.startsWith(userProfileLower + '/')
        ) {
          safePath = '%USERPROFILE%' + safePath.slice(userProfile.length);
        }
      }
      return {
        id: r.id,
        label: r.label,
        path: safePath,
      };
    });
  }

  /**
   * Resolves and verifies that candidatePath is an existing directory strictly
   * inside one of the allowlisted roots after resolving NTFS junctions, symlinks,
   * and 8.3 short names via fs.realpathSync.native() (RT-03).
   *
   * Security (RT-CODE-6): Pre-checks lexical root containment BEFORE touching the OS
   * filesystem and returns a single uniform `PATH_DENIED` error for all out-of-root
   * or inaccessible targets so callers cannot probe host filesystem existence.
   */
  resolveAllowedDirectory(candidatePath: string): string {
    if (this.roots.length === 0) {
      throw new PathJailError('PATH_DENIED', 'Requested workspace path is not allowed.');
    }

    const expanded = expandLocalEnvVars(candidatePath);
    const syntaxChecked = assertSafeWindowsPathSyntax(expanded);

    // Lexical pre-check BEFORE touching OS filesystem (eliminates host enumeration oracle RT-CODE-6)
    const lexicalResolved = path.resolve(syntaxChecked);
    const lexicalNorm =
      process.platform === 'win32' ? lexicalResolved.toLowerCase() : lexicalResolved;
    const lexicallyAllowed = this.roots.some(
      (root) => isPathInsideRoot(root.realPathLower, lexicalNorm).inside
    );
    if (!lexicallyAllowed) {
      throw new PathJailError('PATH_DENIED', 'Requested workspace path is not allowed.');
    }

    let realTarget: string;
    try {
      realTarget = fs.realpathSync.native(syntaxChecked);
    } catch {
      throw new PathJailError('PATH_DENIED', 'Requested workspace path is not allowed.');
    }

    let stat: fs.Stats;
    try {
      stat = fs.statSync(realTarget);
    } catch {
      throw new PathJailError('PATH_DENIED', 'Requested workspace path is not allowed.');
    }
    if (!stat.isDirectory()) {
      throw new PathJailError('PATH_DENIED', 'Requested workspace path is not allowed.');
    }

    if (!this.allowHiddenTestSubtree && hasSensitivePathSegment(realTarget, this.denylist)) {
      throw new PathJailError('PATH_DENIED', 'Requested workspace path is not allowed.');
    }

    const realTargetNorm = process.platform === 'win32' ? realTarget.toLowerCase() : realTarget;

    for (const root of this.roots) {
      const { inside, rel } = isPathInsideRoot(root.realPathLower, realTargetNorm);
      if (inside) {
        if (this.allowHiddenTestSubtree && hasSensitivePathSegment(rel, this.denylist)) {
          throw new PathJailError('PATH_DENIED', 'Requested workspace path is not allowed.');
        }
        return realTarget;
      }
    }

    throw new PathJailError('PATH_DENIED', 'Requested workspace path is not allowed.');
  }

  /**
   * Checks whether a given directory path falls inside an allowlist of watch roots
   * (used by SwarmWatcher / RT-01). Never throws; returns boolean.
   */
  isDirectoryAllowed(candidatePath: string): boolean {
    try {
      this.resolveAllowedDirectory(candidatePath);
      return true;
    } catch {
      return false;
    }
  }
}
