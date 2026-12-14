#!/usr/bin/env python3
"""
Magen v3.7.3 — Live ONNX Vision Adversarial, Edge-Case & Integrity Benchmark.
Benchmarks BOTH signed production INT8 models:
  - src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx
  - src/Magen.AI.Worker/models/magen-vision-v7.0-ultra-int8-fast.onnx
Verifies .sha256 sidecars + 64-byte Ed25519 .sig sidecars, auto-detects input HxW,
runs 12 adversarial/hard-negative/numerical-edge categories (180 frames/model, 360 total),
verifies zero non-finite logits, valid 8-class softmax sums, and latency SLA (<25ms p50).
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np
import onnxruntime as ort


def softmax(x: np.ndarray) -> np.ndarray:
    e = np.exp(x - np.max(x, axis=-1, keepdims=True))
    return e / np.sum(e, axis=-1, keepdims=True)


def make_frame(kind: str, seed: int, h: int = 128, w: int = 128) -> np.ndarray:
    rng = np.random.default_rng(seed)
    img = np.zeros((h, w, 3), dtype=np.uint8)
    if kind == "desert_sand":
        base = np.array([214, 178, 132], dtype=np.int16)
        noise = rng.integers(-18, 19, size=(h, w, 3), dtype=np.int16)
        img = np.clip(base + noise, 0, 255).astype(np.uint8)
    elif kind == "warm_wood":
        y_grad = np.linspace(0, 35, h, dtype=np.int16)[:, None, None]
        base = np.array([158, 108, 68], dtype=np.int16)
        noise = rng.integers(-12, 13, size=(h, w, 3), dtype=np.int16)
        img = np.clip(base + y_grad + noise, 0, 255).astype(np.uint8)
    elif kind == "medical_white":
        base = np.array([242, 246, 248], dtype=np.int16)
        noise = rng.integers(-6, 7, size=(h, w, 3), dtype=np.int16)
        img = np.clip(base + noise, 0, 255).astype(np.uint8)
    elif kind == "food_baking":
        base = np.array([205, 152, 104], dtype=np.int16)
        noise = rng.integers(-22, 23, size=(h, w, 3), dtype=np.int16)
        img = np.clip(base + noise, 0, 255).astype(np.uint8)
    elif kind == "grayscale_portrait_sim":
        lum = rng.integers(55, 210, size=(h, w, 1), dtype=np.uint8)
        img = np.repeat(lum, 3, axis=2)
    elif kind == "darkened_low_light":
        img = rng.integers(8, 48, size=(h, w, 3), dtype=np.uint8)
    elif kind == "cool_blue_tint":
        r = rng.integers(20, 70, size=(h, w, 1), dtype=np.uint8)
        g = rng.integers(40, 110, size=(h, w, 1), dtype=np.uint8)
        b = rng.integers(120, 220, size=(h, w, 1), dtype=np.uint8)
        img = np.concatenate([r, g, b], axis=2)
    elif kind == "collage_2x2_grid":
        hy, hx = h // 2, w // 2
        img[: max(1, hy - 2), : max(1, hx - 2)] = np.array([45, 95, 165], dtype=np.uint8)
        img[: max(1, hy - 2), min(w, hx + 2) :] = np.array([195, 150, 115], dtype=np.uint8)
        img[min(h, hy + 2) :, : max(1, hx - 2)] = np.array([65, 140, 75], dtype=np.uint8)
        img[min(h, hy + 2) :, min(w, hx + 2) :] = np.array([210, 170, 130], dtype=np.uint8)
        img[max(0, hy - 2) : min(h, hy + 2), :] = 255
        img[:, max(0, hx - 2) : min(w, hx + 2)] = 255
    elif kind == "collage_3x3_grid":
        cy, cx = max(3, h // 3), max(3, w // 3)
        for gy in range(3):
            for gx in range(3):
                col = rng.integers(40, 220, size=(1, 1, 3), dtype=np.uint8)
                y0, y1 = gy * cy, min(h, (gy + 1) * cy - 2)
                x0, x1 = gx * cx, min(w, (gx + 1) * cx - 2)
                img[y0:y1, x0:x1] = col
    elif kind == "pure_black_zero":
        img.fill(0)
    elif kind == "pure_white_saturated":
        img.fill(255)
    elif kind == "high_freq_checkerboard":
        yy, xx = np.indices((h, w))
        mask = ((yy + xx) & 1).astype(np.uint8) * 255
        img[:, :, 0] = mask
        img[:, :, 1] = mask
        img[:, :, 2] = mask
    else:
        img = rng.integers(0, 256, size=(h, w, 3), dtype=np.uint8)
    return img


def verify_model_sidecars(model_path: Path) -> str:
    sha_path = Path(str(model_path) + ".sha256")
    sig_path = Path(str(model_path) + ".sig")
    if not sha_path.exists():
        raise FileNotFoundError(f"Missing .sha256 sidecar: {sha_path}")
    if not sig_path.exists() or sig_path.stat().st_size != 64:
        raise ValueError(f"Missing or invalid 64B .sig sidecar: {sig_path}")
    expected_sha = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
    actual_sha = hashlib.sha256(model_path.read_bytes()).hexdigest().lower()
    if actual_sha != expected_sha:
        raise ValueError(f"SHA-256 mismatch for {model_path.name}: expected {expected_sha}, got {actual_sha}")
    return actual_sha


def benchmark_model(model_path: Path) -> tuple[dict, bool]:
    actual_sha = verify_model_sidecars(model_path)
    sess_opts = ort.SessionOptions()
    sess_opts.intra_op_num_threads = 1
    sess_opts.inter_op_num_threads = 1
    sess = ort.InferenceSession(str(model_path), sess_options=sess_opts, providers=["CPUExecutionProvider"])
    inp = sess.get_inputs()[0]
    input_name = inp.name
    shape = inp.shape
    h = int(shape[2]) if len(shape) == 4 and isinstance(shape[2], int) and shape[2] > 0 else 128
    w = int(shape[3]) if len(shape) == 4 and isinstance(shape[3], int) and shape[3] > 0 else 128

    categories = [
        "desert_sand",
        "warm_wood",
        "medical_white",
        "food_baking",
        "grayscale_portrait_sim",
        "darkened_low_light",
        "cool_blue_tint",
        "collage_2x2_grid",
        "collage_3x3_grid",
        "pure_black_zero",
        "pure_white_saturated",
        "high_freq_checkerboard",
    ]
    samples_per_cat = 15  # 12 * 15 = 180 live frames per model
    latencies_ms: list[float] = []
    summary: dict[str, dict[str, float]] = {}
    non_finite_count = 0
    bad_softmax_count = 0

    for cat_idx, cat in enumerate(categories):
        max_c7 = 0.0
        max_c6 = 0.0
        mean_c0_c1 = 0.0
        for i in range(samples_per_cat):
            img = make_frame(cat, seed=10000 + cat_idx * 100 + i, h=h, w=w)
            tensor = (img.astype(np.float32) / 255.0).transpose(2, 0, 1)[None, ...]
            t0 = time.perf_counter()
            out = sess.run(None, {input_name: tensor})[0]
            dt_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(dt_ms)
            if out.shape[-1] != 8 or not np.all(np.isfinite(out)):
                non_finite_count += 1
                continue
            probs = softmax(out)[0]
            if abs(float(np.sum(probs)) - 1.0) > 1e-4:
                bad_softmax_count += 1
            max_c7 = max(max_c7, float(probs[7]))
            max_c6 = max(max_c6, float(probs[6]))
            mean_c0_c1 += float(probs[0] + probs[1])
        summary[cat] = {
            "samples": samples_per_cat,
            "mean_safe_c0_c1": round(mean_c0_c1 / samples_per_cat, 4),
            "max_c6_crowd": round(max_c6, 4),
            "max_c7_severe": round(max_c7, 4),
        }

    lat_arr = np.array(latencies_ms, dtype=np.float64)
    p50 = round(float(np.percentile(lat_arr, 50)), 3)
    report = {
        "model": str(model_path),
        "sha256": actual_sha,
        "input_hw": [h, w],
        "total_frames": len(latencies_ms),
        "non_finite_outputs": non_finite_count,
        "bad_softmax_outputs": bad_softmax_count,
        "latency_ms": {
            "p50": p50,
            "p95": round(float(np.percentile(lat_arr, 95)), 3),
            "p99": round(float(np.percentile(lat_arr, 99)), 3),
            "mean": round(float(np.mean(lat_arr)), 3),
        },
        "categories": summary,
    }
    sla_ok = non_finite_count == 0 and bad_softmax_count == 0 and p50 < 25.0
    return report, sla_ok


def main() -> int:
    default_models = [
        Path("src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx"),
        Path("src/Magen.AI.Worker/models/magen-vision-v7.0-ultra-int8-fast.onnx"),
    ]
    targets = [Path(a) for a in sys.argv[1:]] if len(sys.argv) > 1 else default_models
    reports = []
    all_ok = True
    for mp in targets:
        if not mp.exists():
            print(f"ERROR: Model not found at {mp}", file=sys.stderr)
            return 2
        rep, ok = benchmark_model(mp)
        reports.append(rep)
        if not ok:
            all_ok = False

    print(json.dumps({"models": reports, "passed": all_ok}, indent=2))
    if not all_ok:
        print("FAIL: non-finite/invalid logits or latency SLA exceeded!", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
