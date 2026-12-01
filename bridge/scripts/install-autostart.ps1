param(
  [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$TaskName = 'AntigravityRemoteLiteBridge'
$BridgeDir = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$BundledBin = Join-Path $BridgeDir 'bin'
$BundledNode = Join-Path $BundledBin 'node.exe'
$NodeExe = if (Test-Path -LiteralPath $BundledNode) { $BundledNode } else { 'node' }
$DataDir = if ($env:LOCALAPPDATA) {
  Join-Path $env:LOCALAPPDATA 'antigravity-remote-lite'
} else {
  Join-Path $HOME 'AppData\Local\antigravity-remote-lite'
}

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

$DesktopDir = [Environment]::GetFolderPath('Desktop')
$LegacySetupShortcut = Join-Path $DesktopDir 'Antigravity Remote — Подключить телефон.lnk'
$LegacySetupCardVbs = Join-Path $DataDir 'show-setup-card.vbs'

# v0.3.0 Zero-QR: Always remove legacy Desktop QR shortcut & Setup Card launcher if present
if (Test-Path -LiteralPath $LegacySetupShortcut) {
  Remove-Item -LiteralPath $LegacySetupShortcut -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $LegacySetupCardVbs) {
  Remove-Item -LiteralPath $LegacySetupCardVbs -Force -ErrorAction SilentlyContinue
}

if ($Uninstall) {
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
  Write-Host "[autostart] Removed scheduled task '$TaskName'."
  exit 0
}

$RunnerPs1 = Join-Path $DataDir 'run-bridge-daemon.ps1'
$RunnerVbs = Join-Path $DataDir 'run-bridge-hidden.vbs'
$LogFile = Join-Path $DataDir 'bridge-daemon.log'
$AdminJson = Join-Path $DataDir 'admin.json'
$BridgePidJson = Join-Path $DataDir 'bridge.pid'

# RT-P2-05 / RT-AUTH-05: Scrub any plaintext tunnel URLs/ports/tokens/auth_v3 fields in existing bridge-daemon.log
if (Test-Path -LiteralPath $LogFile) {
  try {
    $rawLines = Get-Content -LiteralPath $LogFile -Encoding UTF8 -ErrorAction Stop
    $scrubbed = foreach ($ln in $rawLines) {
      $s = [string]$ln
      $s = $s -replace 'https?://[a-z0-9-]+\.trycloudflare\.com\S*', '<redacted-tunnel-url>'
      $s = $s -replace 'https?://(?:api\.github\.com/gists|gist\.githubusercontent\.com|gist\.github\.com)/\S+', '<redacted-gist-url>'
      $s = $s -replace 'ag2://\S+', '<redacted-setup-uri>'
      $s = $s -replace '(?i)arl-loc://[^\s"''<>|]+', '[REDACTED_LOCATOR_URI]'
      $s = $s -replace '(?i)(Bearer|ARL2)\s+\S+', '$1 <redacted-token>'
      $s = $s -replace '(?i)AG_DISCOVERY_BUNDLE\s*[:=]\s*\S+', 'AG_DISCOVERY_BUNDLE=<redacted-secret>'
      $s = $s -replace '(?i)"(kLoc|pwdProof|pwdKey)"\s*:\s*"[^"]+"', '"$1":"<redacted-secret>"'
      $s = $s -replace '(127\.0\.0\.1|localhost|\[::1\]):\d{4,5}', '$1:<redacted-port>'
      $s
    }
    Set-Content -LiteralPath $LogFile -Value $scrubbed -Encoding UTF8
  } catch {}
}

# RT-AUTH-05: Scrub any accidental tunnel URLs, ports, ag2:// URIs, auth_v3 secrets, or ARL2 tokens before writing bridge-daemon.log
$Ps1Content = @"
`$ErrorActionPreference = 'Continue'
`$adminPath = '$($AdminJson.Replace("'", "''"))'
`$pidPath = '$($BridgePidJson.Replace("'", "''"))'
foreach (`$markerPath in @(`$adminPath, `$pidPath)) {
  if (Test-Path -LiteralPath `$markerPath) {
    try {
      `$marker = Get-Content -LiteralPath `$markerPath -Raw | ConvertFrom-Json
      `$markerPid = [int]`$marker.pid
      if (`$markerPid -gt 0) {
        `$proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + `$markerPid) -ErrorAction SilentlyContinue
        if (`$proc -and `$proc.Name -ieq 'node.exe' -and `$proc.CommandLine -match 'dist[/\\]src[/\\]index\.js') {
          exit 0
        }
      }
    } catch {}
  }
}
Set-Location -LiteralPath '$($BridgeDir.Replace("'", "''"))'
if (Test-Path -LiteralPath '$($BundledBin.Replace("'", "''"))') {
  `$env:PATH = '$($BundledBin.Replace("'", "''"));' + `$env:PATH
}
while (`$true) {
  `"[`$(Get-Date -Format o)] Starting Antigravity Remote Lite Bridge (--tunnel)...`" | Out-File -LiteralPath '$($LogFile.Replace("'", "''"))' -Append -Encoding utf8
  & '$($NodeExe.Replace("'", "''"))' dist/src/index.js --tunnel 2>&1 | ForEach-Object {
    `$line = [string]`$_
    `$line = `$line -replace 'https?://[a-z0-9-]+\.trycloudflare\.com\S*', '<redacted-tunnel-url>'
    `$line = `$line -replace 'https?://(?:api\.github\.com/gists|gist\.githubusercontent\.com|gist\.github\.com)/\S+', '<redacted-gist-url>'
    `$line = `$line -replace 'ag2://\S+', '<redacted-setup-uri>'
    `$line = `$line -replace '(?i)arl-loc://[^\s"''<>|]+', '[REDACTED_LOCATOR_URI]'
    `$line = `$line -replace '(?i)(Bearer|ARL2)\s+\S+', '`$1 <redacted-token>'
    `$line = `$line -replace '(?i)AG_DISCOVERY_BUNDLE\s*[:=]\s*\S+', 'AG_DISCOVERY_BUNDLE=<redacted-secret>'
    `$line = `$line -replace '(?i)"(kLoc|pwdProof|pwdKey)"\s*:\s*"[^"]+"', '"`$1":"<redacted-secret>"'
    `$line = `$line -replace '(127\.0\.0\.1|localhost|\[::1\]):\d{4,5}', '`$1:<redacted-port>'
    `$line
  } | Out-File -LiteralPath '$($LogFile.Replace("'", "''"))' -Append -Encoding utf8
  Start-Sleep -Seconds 5
}
"@
Set-Content -LiteralPath $RunnerPs1 -Value $Ps1Content -Encoding UTF8

# Write VBS launcher in Unicode (UTF-16LE) so non-ASCII Windows paths are always preserved cleanly!
$VbsContent = @"
Set sh = CreateObject("WScript.Shell")
sh.Run "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File ""$RunnerPs1""", 0, False
"@
Set-Content -LiteralPath $RunnerVbs -Value $VbsContent -Encoding Unicode

$Action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //NoLogo `"$RunnerVbs`""
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Description 'Starts Antigravity Remote Lite Bridge + Cloudflare Quick Tunnel silently at user logon' -Force | Out-Null

# Optional best-effort Windows Defender Firewall rule for Direct LAN Wi-Fi when elevated (no-op if non-admin)
try {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($isAdmin) {
    $resolvedNode = if (Test-Path -LiteralPath $BundledNode) { $BundledNode } else { (Get-Command node -ErrorAction Stop).Source }
    $fwName = 'Antigravity Remote Lite Bridge (Private LAN)'
    Remove-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $fwName -Direction Inbound -Action Allow -Program $resolvedNode -Profile Private -ErrorAction SilentlyContinue | Out-Null
  }
} catch {}

Write-Host "[autostart] Installed silent logon task '$TaskName' -> $RunnerVbs (v1.0.7)"
