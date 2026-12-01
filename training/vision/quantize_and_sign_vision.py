#!/usr/bin/env python3
"""
Magen 3.2 Unified — Static QDQ INT8 Quantizer, Drift Gate (<= 0.008) & Ed25519 Signer
=====================================================================================
What: Converts FP32 Vision v4.2 ONNX to TRUE Static QDQ INT8 (quantizing all 52 Conv layers,
      unlike v4.1's dynamic MatMul-only quantization), verifies Max Softmax Drift <= 0.008
      with selective FP32 layer fallback (capped at 15% Conv exclusion), audits Protobuf Conv
      quantization (>= 80%), and signs with Ed25519 + SHA-256 + public-key self-verify.
Why:  Resolves QA Report 18 P1-02 (52 FP32 Conv layers) and Shabbat Council Skeptical Auditor
      0.008 Softmax Drift Gate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import List, Optional

import numpy as np
import onnx
import onnxruntime as ort
from cryptography.hazmat.primitives import serialization
from onnxruntime.quantization import (
    CalibrationDataReader,
    CalibrationMethod,
    QuantFormat,
    QuantType,
    quantize_static,
)

MAX_SOFTMAX_DRIFT = 0.008
MIN_QUANTIZED_CONV_RATIO = 0.80
MAX_EXCLUDED_CONV_RATIO = 0.15


class BalancedCalibrationReader(CalibrationDataReader):
    def __init__(self, samples: np.ndarray, input_name: str = "images"):
        self._iter = iter([{input_name: samples[i : i + 1]} for i in range(len(samples))])

    def get_next(self):
        return next(self._iter, None)


def softmax(x: np.ndarray) -> np.ndarray:
    e = np.exp(x - np.max(x, axis=-1, keepdims=True))
    return e / np.sum(e, axis=-1, keepdims=True)


def audit_quantized_conv_ratio(onnx_path: Path) -> float:
    m = onnx.load(str(onnx_path))
    conv_nodes = [n for n in m.graph.node if n.op_type == "Conv"]
    dq_outputs = {n.output[0] for n in m.graph.node if n.op_type == "DequantizeLinear"}
    q_convs = sum(1 for n in conv_nodes if any(inp in dq_outputs for inp in n.input))
    return q_convs / max(1, len(conv_nodes))


def measure_max_softmax_drift(fp32_path: Path, int8_path: Path, val_samples: np.ndarray) -> Tuple[float, float]:
    s_fp32 = ort.InferenceSession(str(fp32_path), providers=["CPUExecutionProvider"])
    s_int8 = ort.InferenceSession(str(int8_path), providers=["CPUExecutionProvider"])
    inp_name = s_fp32.get_inputs()[0].name
    diffs = []
    for i in range(len(val_samples)):
        batch = val_samples[i : i + 1]
        p32 = softmax(s_fp32.run(None, {inp_name: batch})[0])
        p8 = softmax(s_int8.run(None, {inp_name: batch})[0])
        diffs.append(float(np.max(np.abs(p32 - p8))))
    return float(np.max(diffs)), float(np.percentile(diffs, 99))


def sign_ed25519_and_verify(target: Path, priv_pem: Path, pub_pem: Path) -> str:
    raw = target.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    (target.parent / f"{target.name}.sha256").write_text(f"{sha}  {target.name}\n", encoding="utf-8")

    priv = serialization.load_pem_private_key(priv_pem.read_bytes(), password=None)
    pub = serialization.load_pem_public_key(pub_pem.read_bytes())
    sig = priv.sign(raw)
    assert len(sig) == 64
    pub.verify(sig, raw)  # Round-trip self-verification (matches ModelIntegrity.cs RFC 8032)
    (target.parent / f"{target.name}.sig").write_bytes(sig)
    return sha


def quantize_with_drift_gate(
    fp32_path: Path,
    out_int8_path: Path,
    calib_samples: np.ndarray,
    val_samples: np.ndarray,
    priv_pem: Optional[Path] = None,
    pub_pem: Optional[Path] = None,
) -> dict:
    m = onnx.load(str(fp32_path))
    conv_names = [n.name for n in m.graph.node if n.op_type == "Conv"]
    gemm_names = [n.name for n in m.graph.node if n.op_type in ("Gemm", "MatMul")]

    # Stage 1: Full Static QDQ INT8 (per-channel QInt8 weights, QUInt8 activations, Entropy calibration)
    # Stage 2 fallback: exclude Stem Conv_0 + Classifier head to FP32 if drift > 0.008
    candidates: List[List[str]] = [
        [],
        ([conv_names[0]] if conv_names else []) + gemm_names[-1:],
    ]

    best_report = None
    for excluded in candidates:
        excl_ratio = len([n for n in excluded if n in conv_names]) / max(1, len(conv_names))
        if excl_ratio > MAX_EXCLUDED_CONV_RATIO:
            raise RuntimeError(f"Fallback exceeded {MAX_EXCLUDED_CONV_RATIO*100:.0f}% Conv exclusion — switch to QAT!")

        quantize_static(
            model_input=str(fp32_path),
            model_output=str(out_int8_path),
            calibration_data_reader=BalancedCalibrationReader(calib_samples),
            quant_format=QuantFormat.QDQ,
            activation_type=QuantType.QUInt8,
            weight_type=QuantType.QInt8,
            per_channel=True,
            calibrate_method=CalibrationMethod.Entropy,
            nodes_to_exclude=excluded,
        )

        q_ratio = audit_quantized_conv_ratio(out_int8_path)
        max_drift, p99_drift = measure_max_softmax_drift(fp32_path, out_int8_path, val_samples)
        best_report = {
            "excluded_nodes": excluded,
            "quantized_conv_ratio": round(q_ratio, 4),
            "max_softmax_drift": round(max_drift, 6),
            "p99_softmax_drift": round(p99_drift, 6),
            "passed_drift_gate": max_drift <= MAX_SOFTMAX_DRIFT and q_ratio >= MIN_QUANTIZED_CONV_RATIO,
        }
        if best_report["passed_drift_gate"]:
            break

    if not best_report or not best_report["passed_drift_gate"]:
        raise RuntimeError(f"Static QDQ INT8 FAILED Drift/Conv Gate: {best_report}. Run 3-5 epochs of QAT.")

    if priv_pem and pub_pem:
        best_report["sha256"] = sign_ed25519_and_verify(out_int8_path, priv_pem, pub_pem)
        best_report["ed25519_verified"] = True

    return best_report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Magen 3.2 Static QDQ INT8 Quantizer + Ed25519 Signer")
    ap.add_argument("--fp32", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--calib-npy", type=Path, required=True, help="NHWC/NCHW float32 [0,1] calibration array (N,3,128,128)")
    ap.add_argument("--priv-key", type=Path, default=None)
    ap.add_argument("--pub-key", type=Path, default=None)
    args = ap.parse_args()

    arr = np.load(args.calib_npy).astype(np.float32)
    mid = max(1, len(arr) // 2)
    rep = quantize_with_drift_gate(args.fp32, args.out, arr[:mid], arr[mid:], args.priv_key, args.pub_key)
    print(json.dumps(rep, indent=2))
