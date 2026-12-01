#!/usr/bin/env bash
# =============================================================================
# Magen 3.2 Unified — Lab 04 Automated Linux VM Build, Smoke Test & TRX Runner
# Place the 5 Lab04 *.cs files into:
#   tests/Magen.Tests/ValidationLabs/Lab04_VisionQualityAndVisualSplicing/
# Then run this script from the repo root (Magen-3.2-Unified-Full-Source).
# =============================================================================
set -euo pipefail

export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/.dotnet}"
export PATH="$DOTNET_ROOT:$DOTNET_ROOT/tools:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export LD_LIBRARY_PATH="/tmp/magen_linux_natives/lib:${LD_LIBRARY_PATH:-}"

echo "[1/4] Building Magen.Tests (Release, -m:2 --disable-build-servers)..."
dotnet build tests/Magen.Tests/Magen.Tests.csproj -c Release -m:2 --disable-build-servers

BIN_DIR="$(find tests/Magen.Tests/bin/Release -maxdepth 2 -type d -name 'net*' | head -n 1)"
echo "[2/4] Staging Linux native .so bridge, Microsoft.Bcl.AsyncInterfaces, and signed ONNX model into $BIN_DIR..."
cp -f /tmp/magen_linux_natives/lib/libSkiaSharp.so* "$BIN_DIR/"
cp -f /tmp/magen_linux_natives/lib/libonnxruntime.so* "$BIN_DIR/"

BCL_DLL="$HOME/.nuget/packages/microsoft.bcl.asyncinterfaces/6.0.0/lib/netstandard2.1/Microsoft.Bcl.AsyncInterfaces.dll"
if [ -f "$BCL_DLL" ]; then
  cp -f "$BCL_DLL" "$BIN_DIR/"
fi

mkdir -p "$BIN_DIR/models" "$BIN_DIR/artifacts"
cp -f src/Magen.AI.Worker/models/* "$BIN_DIR/models/" 2>/dev/null || true
cp -f artifacts/modesty-calibration-0-100.json* "$BIN_DIR/artifacts/" 2>/dev/null || true

echo "[3/4] Running ALL Lab 04 Vision & Visual Splicing tests (314+ live tests) -> TRX XML..."
OUT_TRX="${1:-Lab04-Vision-And-VisualSplicing-TestResults.xml}"
dotnet "$BIN_DIR/Magen.Tests.dll" \
  -namespace "Magen.Tests.ValidationLabs.Lab04_VisionQualityAndVisualSplicing" \
  -result-trx "$OUT_TRX" \
  -maxThreads 4 \
  -noLogo

echo "[4/4] Done! TRX XML saved to: $OUT_TRX"
