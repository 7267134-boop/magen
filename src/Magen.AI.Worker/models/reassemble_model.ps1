# Magen 3.2 Unified — Reassemble text_dictabert_int8.onnx from Drive chunks (24 parts)
$parts = Get-ChildItem -Filter "text_dictabert*int8.onnx.part*" | Sort-Object Name
if ($parts.Count -eq 0) { throw "No text_dictabert part files found in current directory." }
$outStream = [System.IO.File]::Create("text_dictabert_int8.onnx")
try {
    foreach ($p in $parts) {
        $bytes = [System.IO.File]::ReadAllBytes($p.FullName)
        $outStream.Write($bytes, 0, $bytes.Length)
    }
} finally {
    $outStream.Close()
}
$hash = (Get-FileHash "text_dictabert_int8.onnx" -Algorithm SHA256).Hash.ToLower()
Write-Host "Reassembled SHA-256: $hash"
if ($hash -eq "0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f") {
    Write-Host "OK: Exact SHA-256 match (165,346,425 B)! Verify Ed25519 with magen-model-signing.pub and text_dictabert_int8.onnx.sig."
} else {
    throw "SHA-256 MISMATCH! Expected 0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f, got $hash"
}
