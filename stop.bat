@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PID="
if exist ".reconfox.pid" set /p PID=<.reconfox.pid

if defined PID (
  taskkill /PID %PID% /T /F >nul 2>nul
  if not errorlevel 1 (
    echo   [ok] stopped ReconnFox333 ^(PID %PID%^)
    set "STOPPED=1"
  )
  del /f /q ".reconfox.pid" >nul 2>nul
)

if not defined STOPPED (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "$root=(Resolve-Path '%~dp0').Path; $procs=Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'node.exe' -and $_.CommandLine -and $_.CommandLine.Contains($root) -and $_.CommandLine -match 'server\.js' }; if($procs){ foreach($p in $procs){ taskkill /PID $p.ProcessId /T /F | Out-Null; Write-Host ('   [ok] stopped server.js PID ' + $p.ProcessId) } } else { Write-Host '   [--] ReconnFox333 is not running' }"
)

echo.
pause
endlocal
