param(
  [switch]$Uninstall,
  [switch]$RefreshScriptsOnly
)

$ErrorActionPreference = 'Stop'
$TaskName = 'AntigravityRemoteLiteBridge'
$BridgeDir = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$IndexJs = Join-Path $BridgeDir 'dist\src\index.js'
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

# RT-P2-05 / RT-AUTH-05 / BRG-20 / v1.0.9 L5: Fast O(1)-memory .NET FileStream tail reader (last <=1 MiB / 5,000 lines)
function Read-FastLogTail {
  param(
    [Parameter(Mandatory = $true)][string]$Path,
    [int]$MaxLines = 5000,
    [int]$MaxBytes = 1048576
  )
  $fs = $null
  try {
    $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $len = $fs.Length
    if ($len -le 0) { return @() }
    $offset = [Math]::Max([int64]0, $len - [int64]$MaxBytes)
    $readLen = [int]($len - $offset)
    $null = $fs.Seek($offset, [System.IO.SeekOrigin]::Begin)
    $buf = New-Object byte[] $readLen
    $total = 0
    while ($total -lt $readLen) {
      $n = $fs.Read($buf, $total, $readLen - $total)
      if ($n -le 0) { break }
      $total += $n
    }
    $text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $total)
    if ($offset -gt 0) {
      $nl = $text.IndexOf("`n")
      if ($nl -ge 0 -and ($nl + 1) -lt $text.Length) {
        $text = $text.Substring($nl + 1)
      }
    }
    $lines = $text -split "`r?`n"
    if ($lines.Length -gt 0 -and $lines[$lines.Length - 1] -eq '') {
      if ($lines.Length -eq 1) { return @() }
      $lines = $lines[0..($lines.Length - 2)]
    }
    if ($lines.Length -gt $MaxLines) {
      $lines = $lines[($lines.Length - $MaxLines)..($lines.Length - 1)]
    }
    return ,$lines
  } finally {
    if ($null -ne $fs) { $fs.Dispose() }
  }
}

if (Test-Path -LiteralPath $LogFile) {
  try {
    $rawLines = Read-FastLogTail -Path $LogFile -MaxLines 5000 -MaxBytes 1048576
    $scrubbed = foreach ($ln in $rawLines) {
      $s = [string]$ln
      $s = $s -replace 'https?://[a-z0-9-]+\.trycloudflare\.com\S*', '<redacted-tunnel-url>'
      $s = $s -replace 'https?://(?:api\.github\.com/gists|gist\.githubusercontent\.com|gist\.github\.com)/\S+', '<redacted-gist-url>'
      $s = $s -replace 'ag2://\S+', '<redacted-setup-uri>'
      $s = $s -replace '(?i)arl-loc://[^\s"''<>|]+', '[REDACTED_LOCATOR_URI]'
      $s = $s -replace '(?i)\b((?:Bearer|ARL2)[ \t]+)(?!(?:Bearer|ARL2)(?:[ \t]|$))\S+', '$1<redacted-token>'
      $s = $s -replace '(?i)\bTUNNEL_TOKEN\s*[:=]\s*\S+', 'TUNNEL_TOKEN=<redacted-secret>'
      $s = $s -replace '(?<![A-Za-z0-9+/=_-])eyJ(?:hIjoi|0Ijoi|zIjoi)[A-Za-z0-9+/=_-]{48,512}(?![A-Za-z0-9+/=_-])', '<redacted-token>'
      $s = $s -replace '(?i)AG_DISCOVERY_BUNDLE\s*[:=]\s*\S+', 'AG_DISCOVERY_BUNDLE=<redacted-secret>'
      $s = $s -replace '(?i)"(kLoc|pwdProof|pwdKey)"\s*:\s*"[^"]+"', '"$1":"<redacted-secret>"'
      $s = $s -replace '(127\.0\.0\.1|localhost|\[::1\]):\d{4,5}', '$1:<redacted-port>'
      $s
    }
    Set-Content -LiteralPath $LogFile -Value $scrubbed -Encoding UTF8
  } catch {}
}

# RT-AUTH-05 / BRG-20 / RT-R1-06 / RT-R1-12 / v1.0.9 L5: Scrub secrets, enforce ~1 MiB / 5,000-line cap via fast .NET FileStream tail, and invoke absolute index.js path
$Ps1Content = @"
`$ErrorActionPreference = 'Continue'
`$adminPath = '$($AdminJson.Replace("'", "''"))'
`$pidPath = '$($BridgePidJson.Replace("'", "''"))'
`$logPath = '$($LogFile.Replace("'", "''"))'
function Read-FastDaemonLogTail {
  param([string]`$Path, [int]`$MaxLines = 5000, [int]`$MaxBytes = 1048576)
  `$fs = `$null
  try {
    `$fs = [System.IO.File]::Open(`$Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    `$len = `$fs.Length
    if (`$len -le 0) { return @() }
    `$offset = [Math]::Max([int64]0, `$len - [int64]`$MaxBytes)
    `$readLen = [int](`$len - `$offset)
    `$null = `$fs.Seek(`$offset, [System.IO.SeekOrigin]::Begin)
    `$buf = New-Object byte[] `$readLen
    `$total = 0
    while (`$total -lt `$readLen) {
      `$n = `$fs.Read(`$buf, `$total, `$readLen - `$total)
      if (`$n -le 0) { break }
      `$total += `$n
    }
    `$text = [System.Text.Encoding]::UTF8.GetString(`$buf, 0, `$total)
    if (`$offset -gt 0) {
      `$nl = `$text.IndexOf("``n")
      if (`$nl -ge 0 -and (`$nl + 1) -lt `$text.Length) {
        `$text = `$text.Substring(`$nl + 1)
      }
    }
    `$lines = `$text -split "``r?``n"
    if (`$lines.Length -gt 0 -and `$lines[`$lines.Length - 1] -eq '') {
      if (`$lines.Length -eq 1) { return @() }
      `$lines = `$lines[0..(`$lines.Length - 2)]
    }
    if (`$lines.Length -gt `$MaxLines) {
      `$lines = `$lines[(`$lines.Length - `$MaxLines)..(`$lines.Length - 1)]
    }
    return ,`$lines
  } finally {
    if (`$null -ne `$fs) { `$fs.Dispose() }
  }
}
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
  try {
    if ((Test-Path -LiteralPath `$logPath) -and ((Get-Item -LiteralPath `$logPath).Length -gt 1048576)) {
      `$trimmed = Read-FastDaemonLogTail -Path `$logPath -MaxLines 5000 -MaxBytes 1048576
      if (`$null -ne `$trimmed) {
        Set-Content -LiteralPath `$logPath -Value `$trimmed -Encoding UTF8 -ErrorAction SilentlyContinue
      }
    }
  } catch {}
  `"[`$(Get-Date -Format o)] Starting Antigravity Remote Lite Bridge (--tunnel)...`" | Out-File -LiteralPath `$logPath -Append -Encoding utf8
  & '$($NodeExe.Replace("'", "''"))' '$($IndexJs.Replace("'", "''"))' --tunnel 2>&1 | ForEach-Object {
    `$line = [string]`$_
    `$line = `$line -replace 'https?://[a-z0-9-]+\.trycloudflare\.com\S*', '<redacted-tunnel-url>'
    `$line = `$line -replace 'https?://(?:api\.github\.com/gists|gist\.githubusercontent\.com|gist\.github\.com)/\S+', '<redacted-gist-url>'
    `$line = `$line -replace 'ag2://\S+', '<redacted-setup-uri>'
    `$line = `$line -replace '(?i)arl-loc://[^\s"''<>|]+', '[REDACTED_LOCATOR_URI]'
    `$line = `$line -replace '(?i)\b((?:Bearer|ARL2)[ \t]+)(?!(?:Bearer|ARL2)(?:[ \t]|$))\S+', '`$1<redacted-token>'
    `$line = `$line -replace '(?i)\bTUNNEL_TOKEN\s*[:=]\s*\S+', 'TUNNEL_TOKEN=<redacted-secret>'
    `$line = `$line -replace '(?<![A-Za-z0-9+/=_-])eyJ(?:hIjoi|0Ijoi|zIjoi)[A-Za-z0-9+/=_-]{48,512}(?![A-Za-z0-9+/=_-])', '<redacted-token>'
    `$line = `$line -replace '(?i)AG_DISCOVERY_BUNDLE\s*[:=]\s*\S+', 'AG_DISCOVERY_BUNDLE=<redacted-secret>'
    `$line = `$line -replace '(?i)"(kLoc|pwdProof|pwdKey)"\s*:\s*"[^"]+"', '"`$1":"<redacted-secret>"'
    `$line = `$line -replace '(127\.0\.0\.1|localhost|\[::1\]):\d{4,5}', '`$1:<redacted-port>'
    `$line
  } | Out-File -LiteralPath `$logPath -Append -Encoding utf8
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

if ($RefreshScriptsOnly) {
  Write-Host "[autostart] Refreshed daemon wrapper scripts -> $RunnerPs1 (v1.0.10)"
  exit 0
}

$Action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "//B //NoLogo `"$RunnerVbs`""
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Description 'Starts Antigravity Remote Lite Bridge + Cloudflare Quick Tunnel silently at user logon' -Force | Out-Null

# v1.0.10 (CB-02): Narrow LocalSubnet TCP/UDP Windows Defender Firewall rule for Direct LAN Wi-Fi when elevated (no-op if non-admin)
try {
  $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($isAdmin) {
    $lanPort = 8443
    $rendezvousPort = 41927
    $localCfgPath = Join-Path $BridgeDir 'bridge.config.local.json'
    if (Test-Path -LiteralPath $localCfgPath) {
      try {
        $rawCfg = (Get-Content -LiteralPath $localCfgPath -Raw -Encoding UTF8) -replace "^\uFEFF", ""
        $parsedCfg = $rawCfg | ConvertFrom-Json
        if ($null -ne $parsedCfg.lanPort -and [int]$parsedCfg.lanPort -ge 1 -and [int]$parsedCfg.lanPort -le 65535) {
          $lanPort = [int]$parsedCfg.lanPort
        }
        if ($null -ne $parsedCfg.lanRendezvousPort -and [int]$parsedCfg.lanRendezvousPort -ge 0 -and [int]$parsedCfg.lanRendezvousPort -le 65535) {
          $rendezvousPort = [int]$parsedCfg.lanRendezvousPort
        }
        if ($parsedCfg.enableLanRendezvous -eq $false) {
          $rendezvousPort = 0
        }
      } catch {}
    }
    $fwHelper = Join-Path $PSScriptRoot 'enable-lan-firewall.ps1'
    if (Test-Path -LiteralPath $fwHelper) {
      & $fwHelper -LanPort $lanPort -RendezvousPort $rendezvousPort | Out-Null
    }
  }
} catch {}

Write-Host "[autostart] Installed silent logon task '$TaskName' -> $RunnerVbs (v1.0.10)"
