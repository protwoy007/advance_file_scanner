@echo off
setlocal
title Zip Scanner
cd /d "%~dp0"

if not defined PORT set "PORT=3000"

where node >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Node.js is not installed or not in PATH.
    echo Please install Node.js 18+ from https://nodejs.org/ and try again.
    echo.
    pause
    exit /b 1
)

if not exist "node_modules\" (
    echo Installing dependencies...
    call npm install
    if errorlevel 1 (
        echo.
        echo [ERROR] Failed to install dependencies.
        pause
        exit /b 1
    )
)

echo Starting Zip Scanner at http://localhost:%PORT%
echo Press Ctrl+C to stop the server.
echo.

start "" /b cmd /c "ping -n 3 127.0.0.1 >nul & start http://localhost:%PORT%"
node server.js

if errorlevel 1 (
    echo.
    echo [ERROR] Server exited with an error.
    pause
)
endlocal
