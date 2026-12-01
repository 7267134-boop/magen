#!/usr/bin/env bash
# =============================================================================
# Magen 3.2 Unified — Lab 05 Automated Linux VM Build, FFmpeg Test & Scorecard Runner
# Place the 6 Lab05 *.cs files into:
#   tests/Magen.Tests/ValidationLabs/Lab05_RealVideoStreamsAndRangeSplicing/
# Then run this script from the repo root (Magen-3.2-Unified-Full-Source).
# =============================================================================
set -euo pipefail

export DOTNET_ROOT="${DOTNET_ROOT:-$HOME/.dotnet}"
export PATH="$DOTNET_ROOT:$DOTNET_ROOT/tools:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export LD_LIBRARY_PATH="/tmp/magen_linux_natives/lib:${LD_LIBRARY_PATH:-}"

OUT_DIR="${1:-/var/tmp/magen_lab05/out}"
mkdir -p "$OUT_DIR"

echo "[1/5] Verifying FFmpeg & .NET 10 SDK..."
ffmpeg -version | head -n 2
dotnet --version

echo "[2/5] Building Magen.Tests (Release, x64, -m:2 --disable-build-servers)..."
dotnet build tests/Magen.Tests/Magen.Tests.csproj \
  -c Release \
  -p:Platform=x64 \
  -p:EnableWindowsTargeting=true \
  -m:2 --disable-build-servers

BIN_DIR="$(find tests/Magen.Tests/bin -type d -path '*/Release/net10.0-windows' | head -n 1)"
echo "[3/5] Staging native Linux .so bridge into $BIN_DIR..."
cp -f /tmp/magen_linux_natives/lib/libSkiaSharp.so* "$BIN_DIR/"
cp -f /tmp/magen_linux_natives/lib/libonnxruntime.so* "$BIN_DIR/"

BCL_DLL="$HOME/.nuget/packages/microsoft.bcl.asyncinterfaces/6.0.0/lib/netstandard2.1/Microsoft.Bcl.AsyncInterfaces.dll"
if [ -f "$BCL_DLL" ]; then
  cp -f "$BCL_DLL" "$BIN_DIR/"
fi

echo "[4/5] Running ALL Lab 05 FFmpeg Video Streaming & Splicing tests (300+ cases)..."
export LAB05_SCORECARD_OUT="$OUT_DIR/Lab05-Video-Streaming-And-Splicing-Scorecard.json"
OUT_TRX="$OUT_DIR/Lab05-RealVideoStreamsAndRangeSplicing-TestResults.xml"

dotnet "$BIN_DIR/Magen.Tests.dll" \
  -namespace "Magen.Tests.ValidationLabs.Lab05_RealVideoStreamsAndRangeSplicing" \
  -result-trx "$OUT_TRX" \
  -maxThreads 4 \
  -noLogo

echo "[5/5] Packaging test suite ZIP..."
(cd tests/Magen.Tests/ValidationLabs && zip -q -r "$OUT_DIR/Lab05-RealVideoStreamsAndRangeSplicing-Tests.zip" Lab05_RealVideoStreamsAndRangeSplicing/)

echo "DONE!"
echo "  TRX XML:   $OUT_TRX"
echo "  Scorecard: $LAB05_SCORECARD_OUT"
echo "  Test ZIP:  $OUT_DIR/Lab05-RealVideoStreamsAndRangeSplicing-Tests.zip"
