@echo off
setlocal
title unlock - Build native desktop (Win32 + MinGW)
cd /d "%~dp0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1" %*
if errorlevel 1 (
  echo Build failed. See the message above.
  pause
  exit /b 1
)
echo Build completed: %~dp0release\UnlockPortable-Native.exe
pause
exit /b 0
