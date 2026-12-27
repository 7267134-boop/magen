#!/usr/bin/env python3
"""
Generates a fresh RSA-2048 keypair for Magen 2.6.2 Zero-Knowledge Password Recovery:
  - recovery_public.pem  -> Copy to %ProgramData%\\Magen\\secrets\\recovery_public.pem (SYSTEM-only ACL!)
  - recovery_private.pem -> Paste into Google Apps Script -> Project Settings -> Script Properties
                            under key name: MAGEN_RSA_PRIVATE_KEY_PEM (NEVER commit to GitHub!)
"""
import argparse
import os
import subprocess
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def _write_private_key_secure(path: Path, data: bytes) -> None:
    """SCR-20261226-20 (MED-139): Write private key with 0o600 at creation (no TOCTOU) on POSIX
    and restrictive owner+SYSTEM ACL on Windows."""
    if os.name == "posix":
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
    else:
        path.write_bytes(data)
        user = os.environ.get("USERNAME")
        if user:
            res = subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:F", "*S-1-5-18:F"],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                raise RuntimeError(f"icacls failed ({res.returncode}): {res.stderr or res.stdout}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate RSA-2048 recovery keypair for MAGEN-R2.")
    parser.add_argument("--out-dir", type=Path, default=Path("generated_keys"))
    parser.add_argument("--passphrase-env", type=str, default="MAGEN_RECOVERY_KEY_PASSPHRASE")
    parser.add_argument(
        "--allow-unencrypted-for-dev",
        action="store_true",
        help="Explicit opt-out allowing unencrypted PKCS#8 PEM output (required only for direct Apps Script import).",
    )
    args = parser.parse_args()

    passphrase = os.environ.get(args.passphrase_env, "")
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    elif args.allow_unencrypted_for_dev:
        encryption = serialization.NoEncryption()
    else:
        raise SystemExit(
            f"Refusing to write unencrypted private key: set {args.passphrase_env} or pass --allow-unencrypted-for-dev."
        )

    out: Path = args.out_dir
    out.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = out / "recovery_private.pem"
    pub_path = out / "recovery_public.pem"
    _write_private_key_secure(priv_path, priv_pem)
    pub_path.write_bytes(pub_pem)
    mode_label = "encrypted PKCS#8" if passphrase else "UNENCRYPTED dev PKCS#8"
    print(f"Generated RSA-2048 keypair ({mode_label}) in {out}/")
    print("1. Copy recovery_public.pem -> %ProgramData%\\Magen\\secrets\\recovery_public.pem")
    print("2. Store recovery_private.pem safely in Google Apps Script Script Properties (MAGEN_RSA_PRIVATE_KEY_PEM)")
    print("3. Securely delete recovery_private.pem from local disk after import!")


if __name__ == "__main__":
    main()
