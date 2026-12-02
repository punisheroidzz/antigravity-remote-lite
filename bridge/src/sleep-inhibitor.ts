import { spawn, type ChildProcess } from 'node:child_process';

/**
 * Optional Windows sleep inhibitor using Win32 SetThreadExecutionState
 * (`ES_CONTINUOUS | ES_SYSTEM_REQUIRED`) while an active agent turn or live Swarm is running.
 * Automatically releases on idle or Bridge shutdown.
 */
export class SleepInhibitor {
  private helper: ChildProcess | null = null;
  private active = false;

  constructor(private readonly enabled: boolean) {}

  setActive(shouldStayAwake: boolean): void {
    if (!this.enabled || process.platform !== 'win32') return;
    if (shouldStayAwake === this.active) return;
    this.active = shouldStayAwake;

    if (shouldStayAwake) {
      this.start();
    } else {
      this.stop();
    }
  }

  private start(): void {
    if (this.helper) return;
    const psScript = `
Add-Type -Namespace Win32 -Name Power -MemberDefinition @"
[DllImport("kernel32.dll")]
public static extern uint SetThreadExecutionState(uint esFlags);
"@
[Win32.Power]::SetThreadExecutionState(0x80000001) | Out-Null
try {
  while ($true) { Start-Sleep -Seconds 30 }
} finally {
  [Win32.Power]::SetThreadExecutionState(0x80000000) | Out-Null
}
`.trim();
    try {
      this.helper = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript], {
        stdio: 'ignore',
        windowsHide: true,
      });
      this.helper.on('error', () => {
        this.helper = null;
      });
      this.helper.on('exit', () => {
        this.helper = null;
      });
      this.helper.unref();
    } catch {
      this.helper = null;
    }
  }

  stop(): void {
    this.active = false;
    if (this.helper && this.helper.exitCode === null) {
      try {
        this.helper.kill('SIGTERM');
      } catch {}
    }
    this.helper = null;
  }
}
