@echo off
setlocal
title Zip Scanner
cd /d "%~dp0"

if not defined PORT set "PORT=3000"

where node >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Node.js is not installed or not in PATH.
    echo Please install Node.js 18+ from https://nodejs.org/ and try again.
    start https://nodejs.org/
    pause
    exit /b 1
)

if not exist "node_modules\express\" (
    echo Installing dependencies...
    call npm install
    if errorlevel 1 (
        echo.
        echo [ERROR] Failed to install dependencies.
        pause
        exit /b 1
    )
)

echo Starting Zip Scanner. Your browser opens by itself.
echo Press Ctrl+C to stop the server.
echo.

node server.js

if errorlevel 1 (
    echo.
    echo [ERROR] Server exited with an error.
    pause
)
endlocal
