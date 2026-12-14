@echo off
setlocal
REM Magen v3.7.3 — 1-Click Offline Ed25519 Signing for Vision v7.0 Ultra (SCR-20261214-16)
REM Usage: tools\Sign-VisionV7-Offline.cmd C:\secure\magen-model-signing.key
if "%~1"=="" (
  echo Usage: %~nx0 ^<path-to-offline-ed25519-private-key^>
  exit /b 1
)
set KEY_PATH=%~1
set MODEL_INT8=models\v3.6-production\magen-vision-v7.0-ultra-int8-fast.onnx
if not exist "%MODEL_INT8%" (
  echo ERROR: %MODEL_INT8% not found. Copy the assembled INT8-Fast model there first.
  exit /b 1
)
python tools\sign_v7_offline.py --key "%KEY_PATH%" --model "%MODEL_INT8%"
if errorlevel 1 exit /b 1
echo.
echo [SUCCESS] Signed %MODEL_INT8% -> %MODEL_INT8%.sig
echo Next: git add %MODEL_INT8% %MODEL_INT8%.sig && git commit -m "chore(models): sign Vision v7.0 Ultra INT8-Fast" && git push
