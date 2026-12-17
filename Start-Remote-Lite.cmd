@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul

title Antigravity Remote Lite v1.0.10 — Setup Wizard

set "REPO_DIR=%~dp0"
set "BRIDGE_DIR=%REPO_DIR%bridge"
set "BUNDLED_BIN=%BRIDGE_DIR%\bin"
if exist "%BUNDLED_BIN%\node.exe" set "PATH=%BUNDLED_BIN%;%PATH%"
set "DATA_DIR=%LOCALAPPDATA%\antigravity-remote-lite"
set "ADMIN_JSON=%DATA_DIR%\admin.json"
set "BRIDGE_PID=%DATA_DIR%\bridge.pid"
set "TASK_NAME=AntigravityRemoteLiteBridge"

echo.
echo ========================================================================
echo   Antigravity Remote Lite v1.0.10 — Windows PC Launcher
echo ========================================================================
echo.

:: 1. Verify Node.js >= 22.12.0
where node >nul 2>&1
if errorlevel 1 goto :node_missing

node -e "const p=process.versions.node.split('.').map(Number); process.exit((p[0]>22||(p[0]===22&&p[1]>=12))?0:1);"
if errorlevel 1 goto :node_too_old

:: 2. Install bridge dependencies if missing
if exist "%BRIDGE_DIR%\node_modules" goto :check_build
echo [1/4] Installing Bridge dependencies...
call npm --prefix "%BRIDGE_DIR%" ci
if not errorlevel 1 goto :check_build
echo [WARN] npm ci failed; retrying with npm install...
call npm --prefix "%BRIDGE_DIR%" install
if errorlevel 1 goto :install_failed

:check_build
:: 3. Build TypeScript if dist/src/setup-cli.js or dist/src/index.js is missing or stale (skipped in prebuilt release zip)
if not exist "%BRIDGE_DIR%\dist\src\setup-cli.js" goto :do_build
if not exist "%BRIDGE_DIR%\dist\src\index.js" goto :do_build
node -e "const fs=require('fs'),p=require('path');const b=process.argv[1],src=p.join(b,'src'),ts=p.join(b,'node_modules','typescript');if(!fs.existsSync(src)||!fs.existsSync(ts))process.exit(0);const d=fs.statSync(p.join(b,'dist','src','setup-cli.js')).mtimeMs;const stale=fs.readdirSync(src).some(f=>f.endsWith('.ts')&&fs.statSync(p.join(src,f)).mtimeMs>d+2000);process.exit(stale?1:0);" "%BRIDGE_DIR%"
if errorlevel 1 goto :do_build
goto :check_config

:do_build
echo [2/4] Building Bridge...
call npm --prefix "%BRIDGE_DIR%" run build
if errorlevel 1 goto :build_failed

:check_config
:: 4. Ensure valid bridge.config.local.json exists (FRT-11: quarantine 0-byte/truncated JSON and regenerate atomically)
if exist "%BRIDGE_DIR%\bridge.config.local.json" (
  node -e "const fs=require('fs'),p=require('path');const f=p.join(process.argv[1],'bridge.config.local.json');try{const raw=fs.readFileSync(f,'utf8').replace(/^\uFEFF/,'').trim();const parsed=JSON.parse(raw);if(!parsed||typeof parsed!=='object'||Array.isArray(parsed))process.exit(1);process.exit(0);}catch{try{fs.renameSync(f,f+'.corrupt-'+Date.now());}catch{}process.exit(1);}" "%BRIDGE_DIR%" >nul 2>&1
  if not errorlevel 1 goto :check_running
  echo [WARN] Corrupted bridge.config.local.json backed up; regenerating safe defaults...
)
echo [3/4] Creating default bridge\bridge.config.local.json...
node -e "const fs=require('fs'),p=require('path');const b=process.argv[1];const cfg=JSON.parse(fs.readFileSync(p.join(b,'bridge.config.example.json'),'utf8').replace(/^\uFEFF/,''));if(process.env.COMPUTERNAME){cfg.serverName=process.env.COMPUTERNAME.slice(0,48);}cfg.host='127.0.0.1';if(typeof cfg.allowRemoteAuto!=='boolean'){cfg.allowRemoteAuto=true;}if(typeof cfg.allowRemoteTurbo!=='boolean'){cfg.allowRemoteTurbo=true;}const dst=p.join(b,'bridge.config.local.json');const tmp=dst+'.tmp.'+process.pid;fs.writeFileSync(tmp,JSON.stringify(cfg,null,2)+'\n','utf8');fs.renameSync(tmp,dst);" "%BRIDGE_DIR%"
if errorlevel 1 goto :config_failed

:check_running
:: 4b. Ensure cloudflared Quick Tunnel helper is available (bundled in release zip, or auto-downloaded once on git clone)
if exist "%BUNDLED_BIN%\cloudflared.exe" goto :cloudflared_ok
where cloudflared >nul 2>&1
if not errorlevel 1 goto :cloudflared_ok
if exist "%DATA_DIR%\bin\cloudflared.exe" goto :cloudflared_ok
if exist "%ProgramFiles%\cloudflared\cloudflared.exe" goto :cloudflared_ok
if exist "%ProgramFiles(x86)%\cloudflared\cloudflared.exe" goto :cloudflared_ok
if exist "%LOCALAPPDATA%\Microsoft\WinGet\Links\cloudflared.exe" goto :cloudflared_ok
echo [3/4] Downloading Cloudflare Quick Tunnel helper ^(first run only^)...
node -e "const fs=require('fs'),p=require('path');(async()=>{try{const t=p.join(process.argv[1],'bin','cloudflared.exe');fs.mkdirSync(p.dirname(t),{recursive:true});const a=process.arch==='ia32'?'cloudflared-windows-386.exe':'cloudflared-windows-amd64.exe';const r=await fetch('https://github.com/cloudflare/cloudflared/releases/latest/download/'+a,{redirect:'follow',signal:AbortSignal.timeout(90000)});if(!r.ok)process.exit(1);const buf=Buffer.from(await r.arrayBuffer());if(buf.length<5242880||buf[0]!==0x4d||buf[1]!==0x5a)process.exit(1);const tmp=t+'.part';fs.writeFileSync(tmp,buf);fs.renameSync(tmp,t);process.exit(0);}catch{process.exit(1);}})();" "%DATA_DIR%"
if errorlevel 1 echo [INFO] Could not download cloudflared helper; continuing in Direct LAN Wi-Fi mode.

:cloudflared_ok
:: 5. Check whether the Bridge background daemon is already responsive AND running this exact Bridge version & directory
call :probe_bridge
set "PROBE_CODE=%ERRORLEVEL%"
if "%PROBE_CODE%"=="0" (
  echo [4/4] Bridge background service is already running.
  goto :launch_wizard
)

if "%PROBE_CODE%"=="2" (
  echo [4/4] Updating running Bridge background service to match this folder...
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%BRIDGE_DIR%\scripts\install-autostart.ps1"
  call :stop_stale_bridge
) else (
  :: FRT-03 / BRG-01: Always verify/sync run-bridge-daemon.ps1 & Scheduled Task to THIS exact folder before starting!
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%BRIDGE_DIR%\scripts\install-autostart.ps1"
)

echo [4/4] Starting Antigravity Remote Lite Bridge in the background...
call :start_bridge_bg

:: Wait up to 30 seconds (60 x 500ms) for Bridge readiness; handle stale-folder PROBE_CODE=2 immediately
set "WAIT_COUNT=0"
set "STALE_FIXED=0"
:wait_loop
call :probe_bridge
set "WAIT_PROBE=%ERRORLEVEL%"
if "%WAIT_PROBE%"=="0" goto :launch_wizard
if "%WAIT_PROBE%"=="2" if "%STALE_FIXED%"=="0" (
  set "STALE_FIXED=1"
  echo [4/4] Detected stale Bridge folder/version during startup; refreshing service...
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%BRIDGE_DIR%\scripts\install-autostart.ps1"
  call :stop_stale_bridge
  call :start_bridge_bg
  set "WAIT_COUNT=0"
  goto :wait_loop
)
if %WAIT_COUNT% GEQ 60 goto :wait_timeout
set /a WAIT_COUNT+=1
if "%WAIT_COUNT%"=="12" (
  call :is_bridge_booting
  if errorlevel 1 call :spawn_bridge_fallback
)
node -e "setTimeout(()=>{},500)"
goto :wait_loop

:launch_wizard
:: v1.0.10 (CB-01 / QA-DEFECT-01): Enlarge classic conhost.exe viewport non-destructively (clamped to MaxWindowSize, guarding BufferSize <= 9000 & >= 300). Skip under Windows Terminal (WT_SESSION).
if not defined WT_SESSION (
  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { $raw = $Host.UI.RawUI; $max = $raw.MaxWindowSize; if ($max.Width -gt 0 -and $max.Height -gt 0) { $w = [Math]::Min($max.Width, [Math]::Max($raw.WindowSize.Width, 88)); $h = [Math]::Min($max.Height, [Math]::Max($raw.WindowSize.Height, 48)); $buf = $raw.BufferSize; if ($buf.Width -lt $w -or $buf.Height -lt [Math]::Max($h, 300)) { $raw.BufferSize = New-Object System.Management.Automation.Host.Size([Math]::Max($buf.Width, $w), [Math]::Min(9000, [Math]::Max($buf.Height, [Math]::Max($h, 300)))); }; $raw.WindowSize = New-Object System.Management.Automation.Host.Size($w, $h); } } catch {}; exit 0" >nul 2>&1
)
node "%BRIDGE_DIR%\dist\src\setup-cli.js" %*
set "WIZARD_EXIT=%ERRORLEVEL%"
if not "%WIZARD_EXIT%"=="0" (
  echo.
  echo [ERROR] Setup wizard exited with code %WIZARD_EXIT%.
  pause
)
exit /b %WIZARD_EXIT%

:probe_bridge
if not exist "%ADMIN_JSON%" exit /b 1
node -e "const fs=require('fs'),p=require('path');(async()=>{try{const a=JSON.parse(fs.readFileSync(process.argv[1],'utf8'));const bDir=p.resolve(process.argv[2]);const pkgVer=JSON.parse(fs.readFileSync(p.join(bDir,'package.json'),'utf8')).version;if(Number.isInteger(a.port)===false||a.port<1||a.port>65535||(typeof a.secret==='string')===false||a.secret.trim().length===0)process.exit(1);const c=new AbortController();const t=setTimeout(()=>c.abort(),1500);const r=await fetch('http://127.0.0.1:'+a.port+'/admin/auth/status',{headers:{'X-Bridge-Admin':a.secret},signal:c.signal});clearTimeout(t);if(!r.ok)process.exit(1);const st=await r.json();const sameVer=st&&st.version===pkgVer;const sameDir=!st||!st.bridgeDir||p.resolve(String(st.bridgeDir)).toLowerCase()===bDir.toLowerCase();process.exit((sameVer&&sameDir)?0:2);}catch{process.exit(1);}})();" "%ADMIN_JSON%" "%BRIDGE_DIR%" >nul 2>&1
exit /b %ERRORLEVEL%

:is_bridge_booting
if not exist "%ADMIN_JSON%" if not exist "%BRIDGE_PID%" exit /b 1
set "ARL_CHECK_ADMIN=%ADMIN_JSON%"
set "ARL_CHECK_PID=%BRIDGE_PID%"
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "foreach ($p in @($env:ARL_CHECK_ADMIN, $env:ARL_CHECK_PID)) { if ($p -and (Test-Path -LiteralPath $p)) { try { $m = Get-Content -LiteralPath $p -Raw -ErrorAction Stop | ConvertFrom-Json; $id = [int]$m.pid; if ($id -gt 0) { $proc = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $id) -ErrorAction SilentlyContinue; if ($proc -and $proc.Name -ieq 'node.exe' -and $proc.CommandLine -match 'dist[/\\]src[/\\]index\.js') { exit 0 } } } catch {} } }; exit 1" >nul 2>&1
exit /b %ERRORLEVEL%

:start_bridge_bg
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { Start-ScheduledTask -TaskName 'AntigravityRemoteLiteBridge' -ErrorAction Stop; exit 0 } catch { exit 1 }" >nul 2>&1
if errorlevel 1 (
  call :spawn_bridge_fallback
)
exit /b 0

:spawn_bridge_fallback
:: FRT-03: Always spawn the CURRENT folder's Bridge directly instead of a potentially stale run-bridge-hidden.vbs
node -e "const cp=require('child_process'),p=require('path');const b=p.resolve(process.argv[1]);cp.spawn(process.execPath,[p.join(b,'dist','src','index.js'),'--tunnel'],{cwd:b,detached:true,stdio:'ignore',windowsHide:true}).unref();" "%BRIDGE_DIR%"
exit /b 0

:stop_stale_bridge
if exist "%BRIDGE_DIR%\scripts\stop-bridge.ps1" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%BRIDGE_DIR%\scripts\stop-bridge.ps1" -BridgeDir "%BRIDGE_DIR%" >nul 2>&1
  exit /b 0
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { Stop-ScheduledTask -TaskName 'AntigravityRemoteLiteBridge' -ErrorAction SilentlyContinue } catch {}; Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -ne $PID -and $_.Name -in @('wscript.exe','cscript.exe','powershell.exe') -and ($_.CommandLine -like '*run-bridge-daemon.ps1*' -or $_.CommandLine -like '*run-bridge-hidden.vbs*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1
if exist "%ADMIN_JSON%" (
  node -e "const fs=require('fs');(async()=>{try{const a=JSON.parse(fs.readFileSync(process.argv[1],'utf8'));let verifiedPid=0;try{const c0=new AbortController();const t0=setTimeout(()=>c0.abort(),1200);const r0=await fetch('http://127.0.0.1:'+a.port+'/admin/auth/status',{headers:{'X-Bridge-Admin':a.secret},signal:c0.signal});clearTimeout(t0);if(r0.ok){const st=await r0.json();if(st&&st.ok){verifiedPid=(Number(st.pid)>0)?Number(st.pid):(Number(a.pid)||0);}}}catch{}try{const c=new AbortController();const t=setTimeout(()=>c.abort(),1200);const r=await fetch('http://127.0.0.1:'+a.port+'/admin/shutdown',{method:'POST',headers:{'X-Bridge-Admin':a.secret},signal:c.signal});clearTimeout(t);if(r.ok&&verifiedPid<=0){verifiedPid=Number(a.pid)||0;}}catch{}await new Promise(r=>setTimeout(r,800));if(verifiedPid>0){try{process.kill(verifiedPid);}catch{}}try{fs.unlinkSync(process.argv[1]);}catch{}if(process.argv[2]){try{fs.unlinkSync(process.argv[2]);}catch{}}}catch{}})();" "%ADMIN_JSON%" "%BRIDGE_PID%" >nul 2>&1
)
exit /b 0

:node_missing
echo [ERROR] Node.js is not installed or not in PATH.
echo         Please install Node.js 22.12+ LTS ^(or 24+^) from: https://nodejs.org/
echo.
echo [ОШИБКА] Node.js не найден. Установите Node.js 22.12+ с сайта: https://nodejs.org/
echo.
pause
exit /b 1

:node_too_old
for /f "delims=" %%v in ('node -v') do set "NODE_VER=%%v"
echo [ERROR] Node.js %NODE_VER% is too old. Version 22.12.0 or newer is required.
echo         Download from: https://nodejs.org/
echo.
echo [ОШИБКА] Версия Node.js %NODE_VER% устарела. Требуется Node.js 22.12.0 или новее.
echo.
pause
exit /b 1

:install_failed
echo [ERROR] Failed to install Bridge dependencies.
pause
exit /b 1

:build_failed
echo [ERROR] Bridge build failed.
pause
exit /b 1

:config_failed
echo [ERROR] Failed to create bridge.config.local.json.
pause
exit /b 1

:wait_timeout
echo [ERROR] Bridge did not become ready within 30 seconds.
echo         Check "%DATA_DIR%\bridge-daemon.log" for diagnostics.
echo.
pause
exit /b 1
