param(
  [string]$BridgeDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
)

$ErrorActionPreference = 'SilentlyContinue'
$myPid = $PID
$fullBridgeDir = [System.IO.Path]::GetFullPath($BridgeDir).TrimEnd('\', '/')
$fullBridgeBinPrefix = (Join-Path $fullBridgeDir 'bin').TrimEnd('\', '/') + '\'
$dataDir = Join-Path $env:LOCALAPPDATA 'antigravity-remote-lite'
$dataDirBinPrefix = (Join-Path $dataDir 'bin').TrimEnd('\', '/') + '\'
$adminPath = Join-Path $dataDir 'admin.json'
$pidFilePath = Join-Path $dataDir 'bridge.pid'
$stopped = New-Object 'System.Collections.Generic.List[string]'

# 1. Stop Scheduled Task instance first so Task Scheduler does not keep runner alive
try {
  Stop-ScheduledTask -TaskName 'AntigravityRemoteLiteBridge' -ErrorAction SilentlyContinue
} catch {}

# 2. Read admin.json and bridge.pid before shutting down
$adminPid = 0
$adminPort = 0
$adminSecret = ''
if (Test-Path $adminPath) {
  try {
    $adm = Get-Content $adminPath -Raw | ConvertFrom-Json
    if ($adm.pid) { $adminPid = [int]$adm.pid }
    if ($adm.port) { $adminPort = [int]$adm.port }
    if ($adm.secret) { $adminSecret = [string]$adm.secret }
  } catch {}
}

$startupPid = 0
if (Test-Path $pidFilePath) {
  try {
    $pidInfo = Get-Content $pidFilePath -Raw | ConvertFrom-Json
    if ($pidInfo.pid) { $startupPid = [int]$pidInfo.pid }
  } catch {}
}

# 3. Stop watchdog loop processes (run-bridge-hidden.vbs / run-bridge-daemon.ps1) BEFORE killing node.exe
#    so the while($true) loop cannot respawn node.exe, and record their PIDs to match direct Bridge children.
$watchdogPids = New-Object 'System.Collections.Generic.HashSet[int]'
Get-CimInstance Win32_Process | Where-Object {
  $_.ProcessId -ne $myPid -and
  $_.Name -in @('wscript.exe', 'cscript.exe', 'powershell.exe') -and
  ($_.CommandLine -like '*run-bridge-hidden.vbs*' -or $_.CommandLine -like '*run-bridge-daemon.ps1*')
} | ForEach-Object {
  [void]$watchdogPids.Add([int]$_.ProcessId)
  Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
  $stopped.Add("$($_.Name) (PID $($_.ProcessId))")
}

# 4. Authenticate live Bridge PID via /admin/auth/status and request graceful shutdown via /admin/shutdown
#    (closes WS/LAN, cloudflared, and ACP workers WITHOUT arming the detached auto-update restart safety net).
#    Only treat a PID as pre-verified if the live loopback admin API confirmed it right now (prevents PID-recycle kills).
$gracefulOk = $false
$verifiedAdminPid = 0
if ($adminPort -gt 0 -and $adminSecret) {
  try {
    $statusResp = Invoke-RestMethod `
      -Method Get `
      -Uri "http://127.0.0.1:$adminPort/admin/auth/status" `
      -Headers @{ 'X-Bridge-Admin' = $adminSecret } `
      -TimeoutSec 2
    if ($statusResp -and $statusResp.ok -eq $true) {
      if ($statusResp.pid -and [int]$statusResp.pid -gt 0) {
        $verifiedAdminPid = [int]$statusResp.pid
      } elseif ($adminPid -gt 0) {
        $verifiedAdminPid = $adminPid
      }
    }
  } catch {}
  try {
    Invoke-RestMethod `
      -Method Post `
      -Uri "http://127.0.0.1:$adminPort/admin/shutdown" `
      -Headers @{ 'X-Bridge-Admin' = $adminSecret } `
      -TimeoutSec 2 | Out-Null
    $gracefulOk = $true
    if ($verifiedAdminPid -le 0 -and $adminPid -gt 0) {
      $verifiedAdminPid = $adminPid
    }
    if ($verifiedAdminPid -gt 0) {
      $stopped.Add("node.exe (PID $verifiedAdminPid, graceful shutdown)")
    }
    Start-Sleep -Milliseconds 700
  } catch {}
}

# 5. Force-stop ONLY strictly verified Bridge node.exe processes (RT-V106-01).
#    NEVER match bare dist/src/index.js or stale unverified PIDs from admin.json/bridge.pid.
function Test-IsBridgeNodeProcess {
  param($Proc)
  if (-not $Proc -or $Proc.Name -ne 'node.exe') { return $false }
  if ($Proc.ExecutablePath -and $Proc.ExecutablePath.StartsWith($fullBridgeBinPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    return $true
  }
  if ($watchdogPids.Contains([int]$Proc.ParentProcessId)) {
    return $true
  }
  $cmd = [string]$Proc.CommandLine
  if (-not $cmd) { return $false }
  if ($cmd -like '*ARL_ADMIN_JSON*') {
    return $true
  }
  if ($cmd -match 'dist[/\\]src[/\\](index|setup-cli|pair-cli|set-password-cli)\.js(?:\s|["'']|$)') {
    if (
      $cmd.IndexOf($fullBridgeDir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
      $cmd -match 'antigravity-remote-lite|Antigravity-Remote-Lite'
    ) {
      return $true
    }
  }
  return $false
}

$bridgePids = New-Object 'System.Collections.Generic.HashSet[int]'
if ($verifiedAdminPid -gt 0) { [void]$bridgePids.Add($verifiedAdminPid) }

Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object {
  ($verifiedAdminPid -gt 0 -and [int]$_.ProcessId -eq $verifiedAdminPid) -or
  (Test-IsBridgeNodeProcess $_)
} | ForEach-Object {
  [void]$bridgePids.Add([int]$_.ProcessId)
  if (Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue) {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    $stopped.Add("node.exe (PID $($_.ProcessId))")
  }
}

if ($verifiedAdminPid -gt 0) {
  $proc = Get-Process -Id $verifiedAdminPid -ErrorAction SilentlyContinue
  if ($proc -and $proc.ProcessName -eq 'node') {
    Stop-Process -Id $verifiedAdminPid -Force -ErrorAction SilentlyContinue
    $stopped.Add("node.exe (PID $verifiedAdminPid)")
  }
}

# 6. Force-stop ONLY verified Cloudflare Quick Tunnel helpers spawned by the Bridge
Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" | Where-Object {
  $bridgePids.Contains([int]$_.ParentProcessId) -or
  ($_.ExecutablePath -and (
    $_.ExecutablePath.StartsWith($fullBridgeBinPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
    $_.ExecutablePath.StartsWith($dataDirBinPrefix, [System.StringComparison]::OrdinalIgnoreCase)
  )) -or
  ($_.CommandLine -and $_.CommandLine -like '*--no-autoupdate*' -and $_.CommandLine -like '*--protocol http2*' -and $_.CommandLine -like '*127.0.0.1*')
} | ForEach-Object {
  if (Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue) {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    $stopped.Add("cloudflared.exe (PID $($_.ProcessId))")
  }
}

# 7. Clean up stale admin.json and bridge.pid if left behind
foreach ($marker in @($adminPath, $pidFilePath)) {
  if (Test-Path $marker) {
    Remove-Item $marker -Force -ErrorAction SilentlyContinue
  }
}

if ($stopped.Count -gt 0 -or $gracefulOk) {
  Write-Host '[OK] Все процессы Antigravity Remote Lite остановлены:' -ForegroundColor Green
  $stopped | Select-Object -Unique | ForEach-Object { Write-Host "  - $_" }
} else {
  Write-Host '[INFO] Запущенных процессов Antigravity Remote Lite не найдено (мост уже выключен).' -ForegroundColor Yellow
}
