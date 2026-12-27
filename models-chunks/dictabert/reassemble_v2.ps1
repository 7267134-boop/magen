# Magen 3.7.3 — Reassemble & Verify DictaBERT v2 INT8 ONNX + Signed Vocab
# Reassembles 24 chunks (part01..part24) into src\Magen.AI.Worker\models\text_dictabert_int8.onnx
# (default; overridable via -OutputPath) and verifies SHA-256 digests against
# text_dictabert_v2_int8.onnx.sha256 and vocab.txt.sha256.

[CmdletBinding()]
param(
    [string]$OutputPath = ''
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent (Split-Path -Parent $ScriptDir)
# What/How/Why (SCR-20261226-23, LOW-59): Output directly to the canonical runtime model path and filename.
$OutFile = if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    Join-Path $RepoRoot "src\Magen.AI.Worker\models\text_dictabert_int8.onnx"
} else {
    $OutputPath
}
$outDir = Split-Path -Parent $OutFile
if (-not [string]::IsNullOrWhiteSpace($outDir) -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}
$ExpectedParts = 24

Write-Host "Reassembling $OutFile from $ExpectedParts chunks..." -ForegroundColor Cyan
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
