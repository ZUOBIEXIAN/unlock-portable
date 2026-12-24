@echo off
setlocal
title unlock - Build managed desktop (.NET)
cd /d "%~dp0"
where dotnet >nul 2>&1
if errorlevel 1 (
  echo .NET SDK not found. Install .NET 10 SDK, e.g.: winget install Microsoft.DotNet.SDK.10
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1" %*
if errorlevel 1 (
  echo Build failed. See the message above.
  pause
  exit /b 1
)
echo Build completed: %~dp0release\UnlockPortable.exe
pause
exit /b 0
