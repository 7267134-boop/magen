@echo off
chcp 65001 >nul
title Magen 3.7.3 - 1-Click Clean VM Uninstall (QA Lab)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0scripts\Quick-Uninstall-Magen-QA.ps1"
pause
