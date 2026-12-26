# Magen 3.7.3 — Reassemble text_dictabert_int8.onnx from 24 Drive/Git chunks (SCR-20261213-01, F-072)
param(
    [string]$ChunksDir = (Join-Path $PSScriptRoot '..\..\..\models-chunks\dictabert'),
    [string]$OutFile = (Join-Path $PSScriptRoot 'text_dictabert_int8.onnx')
)
$ErrorActionPreference = 'Stop'
$resolvedChunks = (Resolve-Path -LiteralPath $ChunksDir).Path
$parts = Get-ChildItem -LiteralPath $resolvedChunks -Filter "text_dictabert*int8.onnx.part*" | Sort-Object Name
if ($parts.Count -ne 24) {
    throw "Expected 24 text_dictabert part files in '$resolvedChunks', found $($parts.Count)."
}
$outStream = [System.IO.File]::Create($OutFile)
try {
    foreach ($p in $parts) {
        $bytes = [System.IO.File]::ReadAllBytes($p.FullName)
        $outStream.Write($bytes, 0, $bytes.Length)
    }
} finally {
    $outStream.Close()
}
$hash = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "Reassembled SHA-256: $hash -> $OutFile"
if ($hash -eq "0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f") {
    $sigFile = "$OutFile.sig"
    if (Test-Path -LiteralPath $sigFile) {
        $sigLen = (Get-Item -LiteralPath $sigFile).Length
        if ($sigLen -ne 64) {
            Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
            throw "Ed25519 signature sidecar '$sigFile' invalid length ($sigLen B; expected 64 B). Deleted reassembled file."
        }
        Write-Host "OK: Exact SHA-256 match (165,346,425 B) and 64-byte Ed25519 signature sidecar present! Verify signature with magen-model-signing.pub before production use."
    } else {
        Write-Host "OK: Exact SHA-256 match (165,346,425 B)! WARNING: Missing $sigFile — verify Ed25519 signature before loading."
    }
} else {
    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
    throw "SHA-256 MISMATCH! Expected 0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f, got $hash. Corrupt file removed."
}
