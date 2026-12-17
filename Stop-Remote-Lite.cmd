@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul

title Antigravity Remote Lite v1.0.10 — Stop Bridge

set "REPO_DIR=%~dp0"
set "BRIDGE_DIR=%REPO_DIR%bridge"

echo.
echo ========================================================================
echo   Antigravity Remote Lite — Остановка фонового моста и туннеля
echo ========================================================================
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%BRIDGE_DIR%\scripts\stop-bridge.ps1" -BridgeDir "%BRIDGE_DIR%"

echo.
if /I "%~1"=="--quiet" exit /b 0
if /I "%~1"=="--no-pause" exit /b 0
pause
exit /b 0
