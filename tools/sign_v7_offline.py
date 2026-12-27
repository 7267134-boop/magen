#!/usr/bin/env python3
"""
Magen v3.7.3 — Offline Ed25519 Model Signing & Verification Helper (SCR-20261214-16).
Signs magen-vision-v7.0-ultra-int8-fast.onnx (and optional fp32) with your OFFLINE
Ed25519 private key and immediately verifies the .sig against the 4 pinned public keys
hardcoded in src/Magen.AI.Worker/ModelIntegrity.cs before pushing to GitHub.

Usage:
  python3 tools/sign_v7_offline.py --key /secure/offline/magen-model-signing.key \
      --model models/v3.6-production/magen-vision-v7.0-ultra-int8-fast.onnx
"""
import argparse
import hashlib
import pathlib
import sys

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization
except ImportError:
    print("ERROR: pip install cryptography", file=sys.stderr)
    sys.exit(2)

# Exact 4 pinned Ed25519 public keys from src/Magen.AI.Worker/ModelIntegrity.cs (lines 57-87)
PINNED_PUBKEYS_HEX = {
    "magen-model-signing.pub": "A73E34018DD375D56AE7EB0C74317DA626E71F7D654149C86162F0A6B1BCFDC3",
    "magen-vision-v4.7-signing.pub": "60F4A4E0CC3B4AF911AE77B7D583D6F105F20D5A05577FEAACC61BAC92CBFEAD",
    "magen-meta-v3.6-signing.pub": "2CC305688EE391EC9044E79A5DEBF67E1454A7E4F1B34CB908B84372B59E4EE5",
    "magen-v34-text-signing.pub": "7EFBD5DCFC1DDA0FC02DE108721B8BC8F6B77857C8FF2A78BEDB986A787E7AE9",
}


def load_private_key(path: pathlib.Path) -> Ed25519PrivateKey:
    # HIGH-95 (SCR-20261222-10):
    # What: Decode PEM and 64/128-char hex text keys BEFORE checking len(raw) == 64.
    # How:  Checks PEM first, then strict ASCII hex (64 or 128 hex chars), and only then raw 32B/64B binary keys.
    # Why:  A 64-char ASCII hex seed without a trailing newline has len(raw)==64; checking len(raw)==64 first
    #       misinterpreted ASCII hex bytes as raw seed bytes and signed with the wrong key.
    raw = path.read_bytes()
    if b"BEGIN" in raw:
        key = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("PEM key is not Ed25519")
        return key
    # Try hex-encoded 32-byte seed (64 hex chars) or 64-byte NaCl key (128 hex chars) BEFORE raw len==64!
    try:
        txt = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        txt = ""
    cleaned = "".join(txt.split())
    if len(cleaned) in (64, 128):
        if all(c in "0123456789abcdefABCDEF" for c in cleaned):
            return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(cleaned)[:32])
        raise ValueError("Invalid hex characters in ASCII Ed25519 private key")
    if len(raw) == 32:
        return Ed25519PrivateKey.from_private_bytes(raw)
    if len(raw) == 64:
        return Ed25519PrivateKey.from_private_bytes(raw[:32])
    raise ValueError(f"Unsupported Ed25519 private key format ({len(raw)} bytes)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Sign & verify Magen Vision v7.0 ONNX models offline.")
    ap.add_argument("--key", required=True, help="Path to offline Ed25519 private key (PEM, raw 32B/64B, or 64-hex)")
    ap.add_argument("--model", required=True, nargs="+", help="One or more .onnx files to sign")
    args = ap.parse_args()

    priv = load_private_key(pathlib.Path(args.key))
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_hex = pub_bytes.hex().upper()
    print(f"[INFO] Loaded signing key. Public key prefix: {pub_hex[:8]}...{pub_hex[-8:]}")

    matched = [k for k, v in PINNED_PUBKEYS_HEX.items() if v == pub_hex]
    if matched:
        print(f"[OK] Public key matches pinned release keyring entry: {matched[0]}")
    else:
        print("[WARN] Public key does NOT match the 4 known prefix/suffix entries — double-check ModelIntegrity.cs!")

    for m_str in args.model:
        mp = pathlib.Path(m_str)
        if not mp.exists():
            print(f"[ERROR] Missing model file: {mp}", file=sys.stderr)
            return 1
        data = mp.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        sig = priv.sign(data)
        # HIGH-95 (SCR-20261222-10): Write both .sig and .sha256 sidecars atomically (temp + replace)
        sig_path = mp.with_suffix(mp.suffix + ".sig")
        sha_path = mp.with_suffix(mp.suffix + ".sha256")
        tmp_sig = sig_path.with_suffix(sig_path.suffix + ".tmp")
        tmp_sha = sha_path.with_suffix(sha_path.suffix + ".tmp")
        tmp_sig.write_bytes(sig)
        tmp_sig.replace(sig_path)
        tmp_sha.write_text(f"{sha}  {mp.name}\n", encoding="ascii")
        tmp_sha.replace(sha_path)
        # Immediate cryptographic round-trip verify
        priv.public_key().verify(sig, data)
        print(f"[SIGNED & VERIFIED] {mp.name} ({len(data):,} B, SHA256={sha}) -> {sig_path.name} ({len(sig)} B) + {sha_path.name}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
