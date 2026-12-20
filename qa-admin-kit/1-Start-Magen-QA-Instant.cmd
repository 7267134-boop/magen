@echo off
chcp 65001 >nul
title Magen 3.7.3 - 1-Click Instant VM QA Start (No Password Prompts)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\Quick-Start-Magen-QA.ps1"
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Quick start exited with code %errorlevel%.
    pause
)
