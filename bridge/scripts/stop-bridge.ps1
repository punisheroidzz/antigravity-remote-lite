param(
  [string]$BridgeDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
)

$ErrorActionPreference = 'SilentlyContinue'
$myPid = $PID
$fullBridgeDir = [System.IO.Path]::GetFullPath($BridgeDir)
$dataDir = Join-Path $env:LOCALAPPDATA 'antigravity-remote-lite'
$adminPath = Join-Path $dataDir 'admin.json'
$stopped = New-Object 'System.Collections.Generic.List[string]'

# 1. Stop Scheduled Task instance first so Task Scheduler does not keep runner alive
try {
  Stop-ScheduledTask -TaskName 'AntigravityRemoteLiteBridge' -ErrorAction SilentlyContinue
} catch {}

# 2. Read admin.json before shutting down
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

# 3. Stop watchdog loop processes (run-bridge-hidden.vbs / run-bridge-daemon.ps1) BEFORE killing node.exe
#    so the while($true) loop cannot respawn node.exe!
Get-CimInstance Win32_Process | Where-Object {
  $_.ProcessId -ne $myPid -and
  $_.Name -in @('wscript.exe', 'cscript.exe', 'powershell.exe') -and
  ($_.CommandLine -like '*run-bridge-hidden.vbs*' -or $_.CommandLine -like '*run-bridge-daemon.ps1*')
} | ForEach-Object {
  Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
  $stopped.Add("$($_.Name) (PID $($_.ProcessId))")
}

# 4. Request graceful Bridge shutdown via loopback admin API (closes WS/LAN, cloudflared, and ACP workers)
$gracefulOk = $false
if ($adminPort -gt 0 -and $adminSecret) {
  try {
    Invoke-RestMethod `
      -Method Post `
      -Uri "http://127.0.0.1:$adminPort/admin/shutdown" `
      -Headers @{ 'X-Bridge-Admin' = $adminSecret } `
      -TimeoutSec 2 | Out-Null
    $gracefulOk = $true
    if ($adminPid -gt 0) {
      $stopped.Add("node.exe (PID $adminPid, graceful shutdown)")
    }
    Start-Sleep -Milliseconds 700
  } catch {}
}

# 5. Force-stop any remaining Bridge node.exe processes (daemon or setup wizard)
$bridgePids = New-Object 'System.Collections.Generic.HashSet[int]'
if ($adminPid -gt 0) { [void]$bridgePids.Add($adminPid) }

Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object {
  $_.ProcessId -eq $adminPid -or
  ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($fullBridgeDir, [System.StringComparison]::OrdinalIgnoreCase)) -or
  $_.CommandLine -match 'antigravity-remote-lite|Antigravity-Remote-Lite|dist[/\\]src[/\\](index|setup-cli|pair-cli|set-password-cli)\.js'
} | ForEach-Object {
  [void]$bridgePids.Add([int]$_.ProcessId)
  if (Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue) {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    $stopped.Add("node.exe (PID $($_.ProcessId))")
  }
}

if ($adminPid -gt 0 -and (Get-Process -Id $adminPid -ErrorAction SilentlyContinue)) {
  Stop-Process -Id $adminPid -Force -ErrorAction SilentlyContinue
  $stopped.Add("node.exe (PID $adminPid)")
}

# 6. Force-stop any remaining Cloudflare Quick Tunnel helper spawned by the Bridge
Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" | Where-Object {
  $bridgePids.Contains([int]$_.ParentProcessId) -or
  ($_.ExecutablePath -and (
    $_.ExecutablePath.StartsWith($fullBridgeDir, [System.StringComparison]::OrdinalIgnoreCase) -or
    $_.ExecutablePath.StartsWith($dataDir, [System.StringComparison]::OrdinalIgnoreCase)
  )) -or
  ($_.CommandLine -like '*--no-autoupdate*' -and $_.CommandLine -like '*127.0.0.1*')
} | ForEach-Object {
  if (Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue) {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    $stopped.Add("cloudflared.exe (PID $($_.ProcessId))")
  }
}

# 7. Clean up stale admin.json if left behind
if (Test-Path $adminPath) {
  Remove-Item $adminPath -Force -ErrorAction SilentlyContinue
}

if ($stopped.Count -gt 0 -or $gracefulOk) {
  Write-Host '[OK] Все процессы Antigravity Remote Lite остановлены:' -ForegroundColor Green
  $stopped | Select-Object -Unique | ForEach-Object { Write-Host "  - $_" }
} else {
  Write-Host '[INFO] Запущенных процессов Antigravity Remote Lite не найдено (мост уже выключен).' -ForegroundColor Yellow
}
