@echo off
setlocal
cd /d "%~dp0"

if exist "dist\MarauderWifiMgmt-1.3.0-portable.exe" (
  start "" "dist\MarauderWifiMgmt-1.3.0-portable.exe"
  exit /b 0
)
if exist "dist\MarauderWifiMgmt-1.2.0-portable.exe" (
  start "" "dist\MarauderWifiMgmt-1.2.0-portable.exe"
  exit /b 0
)
if exist "dist\MarauderWifiMgmt-1.1.0-portable.exe" (
  start "" "dist\MarauderWifiMgmt-1.1.0-portable.exe"
  exit /b 0
)

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js not found. Please install Node.js LTS, then run: npm install ^&^& npm run dist:win
  pause
  exit /b 1
)

if not exist "node_modules\electron" (
  echo Installing dependencies...
  call npm install
  if errorlevel 1 (
    echo npm install failed
    pause
    exit /b 1
  )
)

echo Starting Marauder WiFi Mgmt Tool...
call npm start
