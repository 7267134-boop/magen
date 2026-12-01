#!/usr/bin/env python3
"""
Magen 3.2 Unified — DictaBERT v2 Deterministic Streaming Assembler & Ed25519 Verifier
=====================================================================================
What: Reassembles all 24 parts of `text_dictabert_v2_int8.onnx.part01..part24` into the
      canonical `text_dictabert_int8.onnx` (165,346,425 bytes), verifies SHA-256 and Ed25519
      signature against `magen-model-signing.pub`, and runs a live ONNX Runtime smoke test.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

import numpy as np
import onnxruntime as ort
from cryptography.hazmat.primitives import serialization

EXPECTED_BYTES = 165_346_425
EXPECTED_SHA256 = "0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f"


def assemble_and_verify(parts_dir: Path, out_model: Path, sig_path: Path, pub_pem: Path) -> None:
    parts = sorted(parts_dir.glob("text_dictabert_v2_int8.onnx.part*"))
    if len(parts) != 24:
        raise RuntimeError(f"Expected 24 DictaBERT v2 parts, found {len(parts)} in {parts_dir}")

    h = hashlib.sha256()
    total = 0
    out_model.parent.mkdir(parents=True, exist_ok=True)
    with open(out_model, "wb") as out_f:
        for p in parts:
            data = p.read_bytes()
            out_f.write(data)
            h.update(data)
            total += len(data)

    digest = h.hexdigest()
    assert total == EXPECTED_BYTES, f"Byte size mismatch: {total} != {EXPECTED_BYTES}"
    assert digest == EXPECTED_SHA256, f"SHA-256 mismatch: {digest} != {EXPECTED_SHA256}"

    pub = serialization.load_pem_public_key(pub_pem.read_bytes())
    sig = sig_path.read_bytes()
    pub.verify(sig, out_model.read_bytes())

    (out_model.parent / f"{out_model.name}.sha256").write_text(f"{digest}  {out_model.name}\n", encoding="utf-8")
    (out_model.parent / f"{out_model.name}.sig").write_bytes(sig)

    # Live ORT smoke test
    sess = ort.InferenceSession(str(out_model), providers=["CPUExecutionProvider"])
    ids = np.array([[2, 100, 200, 3] + [0] * 28], dtype=np.int64)
    mask = np.array([[1, 1, 1, 1] + [0] * 28], dtype=np.int64)
    feeds = {"input_ids": ids, "attention_mask": mask}
    if any(i.name == "token_type_ids" for i in sess.get_inputs()):
        feeds["token_type_ids"] = np.zeros_like(ids)
    out = sess.run(None, feeds)[0]
    print(f"[OK] DictaBERT v2 assembled, Ed25519 verified & ORT smoke passed: shape={out.shape}, sha256={digest}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--parts-dir", type=Path, required=True)
    ap.add_argument("--out-model", type=Path, required=True)
    ap.add_argument("--sig", type=Path, required=True)
    ap.add_argument("--pub-key", type=Path, required=True)
    args = ap.parse_args()
    assemble_and_verify(args.parts_dir, args.out_model, args.sig, args.pub_key)
