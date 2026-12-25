@echo off
chcp 65001 >nul
title Magen 3.7.3 - Admin QA Control Studio (http://127.0.0.1:8199)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    rem What/How/Why (CRIT-25 / SCR-20261222-09): Pass %~f0 via environment variable $env:SELF
    rem instead of raw string interpolation to prevent PowerShell command injection under RunAs.
    set "SELF=%~f0"
    powershell -NoProfile -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\Start-Admin-QA-Server.ps1"
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Admin QA Studio exited with code %errorlevel%.
    pause
)
