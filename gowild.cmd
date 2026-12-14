@echo off
rem gowild launcher shim: lets you type "gowild" from cmd or PowerShell.
setlocal
set "GOWILD_SCRIPT=%~dp0gowild.ps1"
if not exist "%GOWILD_SCRIPT%" (
  echo [ERROR] gowild.ps1 not found next to gowild.cmd
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%GOWILD_SCRIPT%" %*
exit /b %errorlevel%
