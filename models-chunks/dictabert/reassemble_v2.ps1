# Magen 2.2 — Reassemble & Verify DictaBERT v2 INT8 ONNX + Signed Vocab
# Reassembles 24 chunks (part01..part24) into text_dictabert_v2_int8.onnx
# and verifies SHA-256 digests against text_dictabert_v2_int8.onnx.sha256 and vocab.txt.sha256.

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutFile = Join-Path $ScriptDir "text_dictabert_v2_int8.onnx"
$ExpectedParts = 24

Write-Host "Reassembling text_dictabert_v2_int8.onnx from $ExpectedParts chunks..." -ForegroundColor Cyan
$outStream = [System.IO.File]::Create($OutFile)
try {
    for ($i = 1; $i -le $ExpectedParts; $i++) {
        $partName = "text_dictabert_v2_int8.onnx.part{0:D2}" -f $i
        $partPath = Join-Path $ScriptDir $partName
        if (-not (Test-Path $partPath)) {
            throw "Missing chunk: $partPath"
        }
        $bytes = [System.IO.File]::ReadAllBytes($partPath)
        $outStream.Write($bytes, 0, $bytes.Length)
    }
}
finally {
    $outStream.Close()
}

function Verify-Sha256([string]$FilePath, [string]$ShaFilePath) {
    if (-not (Test-Path $ShaFilePath)) {
        throw "Missing SHA-256 sidecar: $ShaFilePath"
    }
    $expected = ((Get-Content $ShaFilePath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 MISMATCH for $FilePath! Expected $expected, got $actual"
    }
    Write-Host "[OK] $(Split-Path -Leaf $FilePath) SHA-256 verified: $actual" -ForegroundColor Green
}

Verify-Sha256 $OutFile (Join-Path $ScriptDir "text_dictabert_v2_int8.onnx.sha256")
if (Test-Path (Join-Path $ScriptDir "vocab.txt")) {
    Verify-Sha256 (Join-Path $ScriptDir "vocab.txt") (Join-Path $ScriptDir "vocab.txt.sha256")
}

Write-Host "Reassembly complete! Output size: $((Get-Item $OutFile).Length) bytes." -ForegroundColor Cyan
