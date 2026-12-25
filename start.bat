@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PORT=%~1"
if not defined PORT set "PORT=3333"

title ReconnFox333 - http://localhost:%PORT%

where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo   Node.js was not found.
  echo   Run the installer first: powershell -ExecutionPolicy Bypass -File .\install.ps1
  echo.
  pause
  exit /b 1
)

echo.
echo   ReconnFox333 - starting local web console
echo   URL:  http://localhost:%PORT%
echo   Stop: CTRL+C in this window, or run stop.bat
echo.

node "%~dp0server.js" --port %PORT%

set "CODE=%ERRORLEVEL%"
echo.
echo   Server stopped (exit code %CODE%).
pause
endlocal
