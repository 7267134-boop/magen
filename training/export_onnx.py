#!/usr/bin/env python3
"""
MAGEN 2.1 — ONNX EXPORT & VERIFICATION (offline, step 3/3)
===========================================================
Converts the trained HuggingFace checkpoint into an ONNX model (dynamic INT8
by default, or FP32 with --no-quantize), exports tokenizer assets alongside
the .onnx file, runs post-export ONNX Runtime smoke inference, and writes the
exact contract expected by Magen.AI.Worker:
  - models/text-classifier.onnx
  - models/text-classifier.onnx.sha256
  - models/tokenizer.json (+ tokenizer_config.json / vocab / config.json)

Usage:
    python training/export_onnx.py \
        --checkpoint artifacts/weights/text-classifier-checkpoint \
        --out models/text-classifier.onnx [--no-quantize]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

TOKENIZER_FILENAMES = (
    "tokenizer.json",
    "tokenizer_config.json",
    "vocab.txt",
    "spm.model",
    "sentencepiece.bpe.model",
    "special_tokens_map.json",
    "config.json",
)


def fail(msg: str) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)
    sys.exit(1)


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def export_tokenizer_assets(checkpoint_dir: Path, out_dir: Path) -> list[str]:
    """Save/copy tokenizer and model config files alongside the exported .onnx."""
    out_dir.mkdir(parents=True, exist_ok=True)
    exported: list[str] = []

    try:
        from transformers import AutoTokenizer

        tok = AutoTokenizer.from_pretrained(str(checkpoint_dir))
        tok.save_pretrained(str(out_dir))
    except Exception:
        pass

    for name in TOKENIZER_FILENAMES:
        src = checkpoint_dir / name
        dst = out_dir / name
        if src.exists() and src.resolve() != dst.resolve():
            shutil.copy2(src, dst)
        if dst.exists():
            exported.append(name)

    return sorted(set(exported))


def run_ort_smoke_inference(onnx_path: Path, tokenizer_dir: Path) -> dict:
    """Verify exported ONNX loads in ORT CPUExecutionProvider and yields finite logits."""
    import numpy as np
    import onnxruntime as ort
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(str(tokenizer_dir))
    session = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    input_names = {inp.name for inp in session.get_inputs()}

    sample_text = "בדיקת שפיות למודל מגן 2.1 — Magen safety smoke test."
    encoded = tokenizer(
        sample_text,
        return_tensors="np",
        truncation=True,
        max_length=128,
        padding=True,
    )
    ort_inputs = {
        k: v.astype(np.int64)
        for k, v in encoded.items()
        if k in input_names
    }
    if not ort_inputs:
        fail(f"Tokenizer outputs {list(encoded.keys())} do not match ONNX inputs {sorted(input_names)}")

    outputs = session.run(None, ort_inputs)
    if not outputs:
        fail("ONNX Runtime smoke inference returned no outputs.")

    logits = np.asarray(outputs[0], dtype=np.float32)
    if logits.ndim != 2 or logits.shape[0] != 1 or logits.shape[1] < 2:
        fail(f"Unexpected logits shape from smoke inference: {logits.shape}")
    if not np.all(np.isfinite(logits)):
        fail(f"Non-finite logits detected during smoke inference: {logits}")

    input_specs = [
        {"name": inp.name, "type": inp.type, "shape": list(inp.shape)}
        for inp in session.get_inputs()
    ]
    is_transformer = "input_ids" in input_names
    return {
        "inputs": sorted(ort_inputs.keys()),
        "input_specs": input_specs,
        "logits_shape": list(logits.shape),
        "sample_logits": [round(float(x), 5) for x in logits[0].tolist()],
        "worker_contract": (
            "transformer_int64 (requires WordPiece/SentencePiece tokenizer in Magen.AI.Worker; "
            "incompatible with legacy float32[1,128] HashBag OnnxTextScorer until C# tokenizer is wired)"
            if is_transformer else "hashbag_float32"
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Magen 2.1 ONNX exporter & verifier")
    ap.add_argument(
        "--checkpoint",
        type=Path,
        required=True,
        help="Trainer output dir from train_text_classifier.py",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=Path("models/text-classifier.onnx"),
        help="Destination ONNX model path (default: models/text-classifier.onnx)",
    )
    ap.add_argument(
        "--quantize",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Apply dynamic INT8 quantization (pass --no-quantize for FP32)",
    )
    ap.add_argument("--opset", type=int, default=17, help="ONNX opset version")
    args = ap.parse_args()

    try:
        from onnxruntime.quantization import QuantType, quantize_dynamic
        from optimum.exporters.onnx import main_export
    except ImportError as exc:
        fail(
            f"Export dependencies missing ({exc}). "
            f"Install with: pip install -e ./training"
        )

    if not args.checkpoint.exists():
        fail(f"Checkpoint not found: {args.checkpoint}")

    # Step 1: FP32 ONNX export via Optimum.
    fp32_dir = args.checkpoint / "onnx-fp32"
    print(f"[EXPORT] Exporting FP32 ONNX (opset={args.opset})...")
    main_export(
        str(args.checkpoint),
        output=str(fp32_dir),
        task="text-classification",
        opset=args.opset,
    )

    fp32_model = fp32_dir / "model.onnx"
    if not fp32_model.exists():
        fail(f"Exporter did not produce {fp32_model}")

    # Step 2: Quantize to INT8 unless --no-quantize was requested.
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.quantize:
        print("[EXPORT] Quantizing to dynamic INT8...")
        quantize_dynamic(
            model_input=str(fp32_model),
            model_output=str(args.out),
            weight_type=QuantType.QInt8,
        )
    else:
        print("[EXPORT] Skipping quantization (--no-quantize); copying FP32 ONNX...")
        shutil.copy2(fp32_model, args.out)

    # Step 3: Export tokenizer files alongside the .onnx artifact.
    tokenizer_files = export_tokenizer_assets(args.checkpoint, args.out.parent)

    # Step 4: Post-export ORT smoke inference check.
    print("[VERIFY] Running post-export ONNX Runtime smoke inference...")
    smoke = run_ort_smoke_inference(args.out, args.out.parent)

    # Step 5: Write sidecar SHA-256 file matching Magen.AI.Worker contract.
    digest = sha256_of(args.out)
    sha_path = Path(f"{args.out}.sha256")
    sha_path.write_text(f"{digest}\n", encoding="utf-8")

    size_mb = round(args.out.stat().st_size / (1024 * 1024), 2)
    print(json.dumps({
        "artifact": str(args.out),
        "sha256_file": str(sha_path),
        "sha256": digest,
        "quantized": args.quantize,
        "size_mb": size_mb,
        "tokenizer_files": tokenizer_files,
        "smoke_inference": smoke,
        "note": "Register this SHA-256 in the next signed bundle. Magen.AI.Worker refuses unsigned models.",
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
