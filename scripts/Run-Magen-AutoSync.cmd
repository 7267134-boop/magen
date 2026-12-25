@echo off
chcp 65001 >nul
setlocal
REM === EDIT MAGEN_REPO IF YOUR LOCAL CLONE IS IN A DIFFERENT FOLDER ===
if "%MAGEN_REPO%"=="" set "MAGEN_REPO=C:\Users\%USERNAME%\magen"
set "MAGEN_PATCH_DIR=%~dp0"
if "%MAGEN_PATCH_DIR:~-1%"=="\" set "MAGEN_PATCH_DIR=%MAGEN_PATCH_DIR:~0,-1%"

set "PS_EXE=powershell.exe"
where pwsh.exe >nul 2>&1
if %ERRORLEVEL%==0 set "PS_EXE=pwsh.exe"

echo [Magen AutoSync] Shell: %PS_EXE%
echo [Magen AutoSync] Repo:  %MAGEN_REPO%
echo [Magen AutoSync] Drive: %MAGEN_PATCH_DIR%

"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%MAGEN_PATCH_DIR%\Magen-AutoSync-And-WatchCI.ps1" -RepoPath "%MAGEN_REPO%" -PatchFolder "%MAGEN_PATCH_DIR%" -DryRunBuild %*
set "EXIT_CODE=%ERRORLEVEL%"

if not "%EXIT_CODE%"=="0" (
    echo [Magen AutoSync] FAILED with exit code %EXIT_CODE%.
) else (
    echo [Magen AutoSync] Completed cleanly (exit code 0).
)
exit /b %EXIT_CODE%
