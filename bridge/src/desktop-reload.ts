import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const AUTO_RELOAD_DEBOUNCE_MS = 45_000;
const BUSY_RETRY_MS = 30_000;
const RECENT_TRANSCRIPT_ACTIVITY_MS = 50_000;

export function resolveDesktopAntigravityBinary(configuredPath?: string): string | null {
  if (configuredPath && fs.existsSync(configuredPath)) return configuredPath;
  const userProfile = process.env.USERPROFILE || os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(userProfile, 'AppData', 'Local');
  const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
  const programFilesX86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const candidates = [
    path.join(localAppData, 'Programs', 'antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'Programs', 'Antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'Antigravity', 'Antigravity.exe'),
    path.join(programFiles, 'Antigravity', 'Antigravity.exe'),
    path.join(programFilesX86, 'Antigravity', 'Antigravity.exe'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

export interface DesktopBusyCheck {
  busy: boolean;
  reason: string | null;
}

export interface DesktopReloadResult {
  ok: boolean;
  deferred: boolean;
  message: string;
}

/**
 * Safely refreshes Desktop Antigravity (`Antigravity.exe`) as a manual / fallback path when
 * isolated CLI (`agy.exe acp`) turns mutated an already-loaded Desktop conversation — strictly
 * refusing or deferring whenever ANY Swarm or chat turn is active on the laptop.
 *
 * When turns execute live via `DesktopLsClient` (v0.2.0+), `AcpManager` does NOT emit
 * `desktopSessionTurnCompleted`, so Desktop is never killed or restarted.
 */
export class DesktopAppRefresher {
  private readonly desktopBinary: string | null;
  private readonly desktopBrainRoot: string;
  private reloadTimer: NodeJS.Timeout | null = null;
  private pendingExcludeSessionId: string | null = null;
  private reloadingNow = false;
  private stopped = false;

  constructor(
    private readonly options: {
      enabled: boolean;
      desktopBinaryPath?: string;
      desktopBrainRoot?: string;
      hasRunningBridgeTurns: () => boolean;
      hasLiveSwarm: () => boolean;
      isLiveDesktopSyncActive?: () => boolean;
    }
  ) {
    const userProfile = process.env.USERPROFILE || os.homedir();
    this.desktopBinary = resolveDesktopAntigravityBinary(options.desktopBinaryPath);
    this.desktopBrainRoot =
      options.desktopBrainRoot || path.join(userProfile, '.gemini', 'antigravity', 'brain');
  }

  stop(): void {
    this.stopped = true;
    if (this.reloadTimer) {
      clearTimeout(this.reloadTimer);
      this.reloadTimer = null;
    }
  }

  /**
   * Checks across ALL conversations & swarms on disk (even outside watchAllowlist!)
   * so an active Swarm or active Desktop generation is NEVER interrupted.
   */
  checkBusy(excludeSessionId?: string | null): DesktopBusyCheck {
    if (this.options.hasRunningBridgeTurns()) {
      return { busy: true, reason: 'Сейчас выполняется запрос с телефона.' };
    }
    if (this.options.hasLiveSwarm()) {
      return { busy: true, reason: 'На ноутбуке сейчас работает активный рой.' };
    }

    if (fs.existsSync(this.desktopBrainRoot)) {
      const now = Date.now();
      let entries: fs.Dirent[] = [];
      try {
        entries = fs.readdirSync(this.desktopBrainRoot, { withFileTypes: true });
      } catch {}

      for (const ent of entries) {
        if (!ent.isDirectory()) continue;
        const convDir = path.join(this.desktopBrainRoot, ent.name);

        // 1. Check any swarm members.json for wake_mode === "working"
        const membersPath = path.join(convDir, '.system_generated', 'swarm', 'members.json');
        if (fs.existsSync(membersPath)) {
          try {
            const raw = JSON.parse(fs.readFileSync(membersPath, 'utf8')) as {
              members?: Record<string, { wake_mode?: string; killed?: boolean }>;
            };
            for (const m of Object.values(raw.members ?? {})) {
              if (!m.killed && String(m.wake_mode || '').toLowerCase() === 'working') {
                return { busy: true, reason: 'На ноутбуке сейчас работают пчёлки роя.' };
              }
            }
          } catch {}
        }

        // 2. Check recent transcript writes on any other conversation
        if (excludeSessionId && ent.name.toLowerCase() === excludeSessionId.toLowerCase()) {
          continue;
        }
        const trPath = path.join(convDir, '.system_generated', 'logs', 'transcript.jsonl');
        if (fs.existsSync(trPath)) {
          try {
            const ageMs = now - fs.statSync(trPath).mtimeMs;
            if (ageMs >= 0 && ageMs < RECENT_TRANSCRIPT_ACTIVITY_MS) {
              return { busy: true, reason: 'В другом окне на ноутбуке сейчас печатает агент.' };
            }
          } catch {}
        }
      }
    }

    return { busy: false, reason: null };
  }

  scheduleAfterPhoneTurn(sessionId: string): void {
    if (!this.options.enabled || this.stopped || !this.desktopBinary) return;
    // Never disruptively restart Desktop when live DesktopLsClient sync is active
    if (this.options.isLiveDesktopSyncActive?.()) return;
    this.pendingExcludeSessionId = sessionId;
    this.armTimer(AUTO_RELOAD_DEBOUNCE_MS);
  }

  private armTimer(delayMs: number): void {
    if (this.reloadTimer) {
      clearTimeout(this.reloadTimer);
      this.reloadTimer = null;
    }
    this.reloadTimer = setTimeout(() => {
      this.reloadTimer = null;
      void this.runScheduledReloadCheck();
    }, delayMs);
    this.reloadTimer.unref();
  }

  private async runScheduledReloadCheck(): Promise<void> {
    if (this.stopped || this.reloadingNow || !this.desktopBinary) return;
    const isRunning = await isDesktopProcessRunning();
    if (!isRunning) {
      this.pendingExcludeSessionId = null;
      return;
    }

    const busy = this.checkBusy(this.pendingExcludeSessionId);
    if (busy.busy) {
      // Defer safely until Swarm / active chat finishes
      this.armTimer(BUSY_RETRY_MS);
      return;
    }

    const sid = this.pendingExcludeSessionId;
    this.pendingExcludeSessionId = null;
    void sid;
    await this.performRestart().catch(() => {});
  }

  async triggerManualReload(): Promise<DesktopReloadResult> {
    if (process.platform !== 'win32' || !this.desktopBinary) {
      return {
        ok: false,
        deferred: false,
        message: 'Приложение Antigravity на ноутбуке не найдено.',
      };
    }
    if (this.reloadingNow) {
      return {
        ok: true,
        deferred: false,
        message: 'Окно Antigravity на ноутбуке уже перезапускается…',
      };
    }

    const busy = this.checkBusy(null);
    if (busy.busy) {
      this.pendingExcludeSessionId = null;
      this.armTimer(BUSY_RETRY_MS);
      return {
        ok: false,
        deferred: true,
        message: `${busy.reason} Окно автоматически обновится сразу после завершения.`,
      };
    }

    const ok = await this.performRestart();
    return ok
      ? {
          ok: true,
          deferred: false,
          message: 'Окно Antigravity на ноутбуке обновлено — сообщения с телефона подтянуты!',
        }
      : {
          ok: false,
          deferred: false,
          message: 'Не удалось перезапустить окно Antigravity на ноутбуке.',
        };
  }

  private async performRestart(): Promise<boolean> {
    if (!this.desktopBinary || this.reloadingNow) return false;
    this.reloadingNow = true;
    try {
      const installDir = path.dirname(this.desktopBinary);
      const psScript = [
        `$dir = $env:ARL_DESKTOP_DIR;`,
        `if (-not $dir) { exit 1 };`,
        `$procs = Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase) };`,
        `foreach ($p in $procs) { try { $null = $p.CloseMainWindow() } catch {} };`,
        `Start-Sleep -Milliseconds 1800;`,
        `Get-Process -Name 'Antigravity','language_server' -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue;`,
        `Start-Sleep -Milliseconds 700;`,
      ].join(' ');

      await new Promise<void>((resolve) => {
        execFile(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', psScript],
          {
            windowsHide: true,
            timeout: 15_000,
            env: { ...process.env, ARL_DESKTOP_DIR: installDir },
          },
          () => resolve()
        );
      });

      const child = spawn(this.desktopBinary, [], {
        cwd: installDir,
        detached: true,
        stdio: 'ignore',
        windowsHide: false,
      });
      child.unref();
      return true;
    } catch {
      return false;
    } finally {
      this.reloadingNow = false;
    }
  }
}

function isDesktopProcessRunning(): Promise<boolean> {
  if (process.platform !== 'win32') return Promise.resolve(false);
  return new Promise((resolve) => {
    execFile(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        "if (Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue) { '1' } else { '0' }",
      ],
      { windowsHide: true, timeout: 5_000 },
      (_err, stdout) => {
        resolve(stdout.trim() === '1');
      }
    );
  });
}
