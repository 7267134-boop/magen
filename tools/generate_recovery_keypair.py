#!/usr/bin/env python3
"""
Generates a fresh RSA-2048 keypair for Magen 2.6.2 Zero-Knowledge Password Recovery:
  - recovery_public.pem  -> Copy to %ProgramData%\\Magen\\secrets\\recovery_public.pem (SYSTEM-only ACL!)
  - recovery_private.pem -> Paste into Google Apps Script -> Project Settings -> Script Properties
                            under key name: MAGEN_RSA_PRIVATE_KEY_PEM (NEVER commit to GitHub!)
"""
import os
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def main():
    out = Path("generated_keys")
    out.mkdir(exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path = out / "recovery_private.pem"
    pub_path = out / "recovery_public.pem"
    priv_path.write_bytes(priv_pem)
    if os.name == "posix":
        os.chmod(priv_path, 0o600)
    pub_path.write_bytes(pub_pem)
    print("Generated RSA-2048 keypair in ./generated_keys/")
    print("1. Copy generated_keys/recovery_public.pem -> %ProgramData%\\Magen\\secrets\\recovery_public.pem")
    print("2. Paste generated_keys/recovery_private.pem into Google Apps Script Script Properties (MAGEN_RSA_PRIVATE_KEY_PEM)")
    print("3. Delete generated_keys/recovery_private.pem from your local disk after pasting!")


if __name__ == "__main__":
    main()
