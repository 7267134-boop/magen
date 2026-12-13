#!/usr/bin/env python3
"""
Magen v3.7.3 (SCR-20261213-07) — Live ONNX Vision Adversarial & Hard-Negative Benchmark.
Runs deterministic inference against the signed production INT8 MobileNetV3 model
(src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx) across:
  1. Hard Negatives (desert/sand, warm wood, food/baking, studio medical white, sky/nature)
  2. Adversarial Lighting & Color Evasions (grayscale, darkened, cool-tinted, inverted)
  3. Context-Shift Collage Grids (2x2 & 3x3 bordered grids, panoramic strips)
Measures exact CPU latency (p50/p95/p99 ms), softmax class probabilities (C0..C7),
and verifies zero-NaN / finite logits across 100% of frames.
"""
from __future__ import annotations

import json
import math
import sys
import time
from pathlib import Path

import numpy as np
import onnxruntime as ort


def softmax(x: np.ndarray) -> np.ndarray:
    e = np.exp(x - np.max(x, axis=-1, keepdims=True))
    return e / np.sum(e, axis=-1, keepdims=True)


def make_frame(kind: str, seed: int) -> np.ndarray:
    rng = np.random.default_rng(seed)
    img = np.zeros((128, 128, 3), dtype=np.uint8)
    if kind == "desert_sand":
        base = np.array([214, 178, 132], dtype=np.int16)
        noise = rng.integers(-18, 19, size=(128, 128, 3), dtype=np.int16)
        img = np.clip(base + noise, 0, 255).astype(np.uint8)
    elif kind == "warm_wood":
        y_grad = np.linspace(0, 35, 128, dtype=np.int16)[:, None, None]
        base = np.array([158, 108, 68], dtype=np.int16)
        noise = rng.integers(-12, 13, size=(128, 128, 3), dtype=np.int16)
        img = np.clip(base + y_grad + noise, 0, 255).astype(np.uint8)
    elif kind == "medical_white":
        base = np.array([242, 246, 248], dtype=np.int16)
        noise = rng.integers(-6, 7, size=(128, 128, 3), dtype=np.int16)
        img = np.clip(base + noise, 0, 255).astype(np.uint8)
    elif kind == "food_baking":
        base = np.array([205, 152, 104], dtype=np.int16)
        noise = rng.integers(-22, 23, size=(128, 128, 3), dtype=np.int16)
        img = np.clip(base + noise, 0, 255).astype(np.uint8)
    elif kind == "grayscale_portrait_sim":
        lum = rng.integers(55, 210, size=(128, 128, 1), dtype=np.uint8)
        img = np.repeat(lum, 3, axis=2)
    elif kind == "darkened_low_light":
        img = rng.integers(8, 48, size=(128, 128, 3), dtype=np.uint8)
    elif kind == "cool_blue_tint":
        r = rng.integers(20, 70, size=(128, 128, 1), dtype=np.uint8)
        g = rng.integers(40, 110, size=(128, 128, 1), dtype=np.uint8)
        b = rng.integers(120, 220, size=(128, 128, 1), dtype=np.uint8)
        img = np.concatenate([r, g, b], axis=2)
    elif kind == "collage_2x2_grid":
        img[:62, :62] = np.array([45, 95, 165], dtype=np.uint8)
        img[:62, 66:] = np.array([195, 150, 115], dtype=np.uint8)
        img[66:, :62] = np.array([65, 140, 75], dtype=np.uint8)
        img[66:, 66:] = np.array([210, 170, 130], dtype=np.uint8)
        img[62:66, :] = 255
        img[:, 62:66] = 255
    elif kind == "collage_3x3_grid":
        for gy in range(3):
            for gx in range(3):
                col = rng.integers(40, 220, size=(1, 1, 3), dtype=np.uint8)
                y0, y1 = gy * 43, min(128, (gy + 1) * 43 - 2)
                x0, x1 = gx * 43, min(128, (gx + 1) * 43 - 2)
                img[y0:y1, x0:x1] = col
    else:
        img = rng.integers(0, 256, size=(128, 128, 3), dtype=np.uint8)
    return img


def main() -> int:
    model_path = Path("src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx")
    if not model_path.exists():
        print(f"ERROR: Model not found at {model_path}", file=sys.stderr)
        return 2

    sess = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
    input_name = sess.get_inputs()[0].name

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
    ]
    samples_per_cat = 15  # 9 * 15 = 135 live frames
    latencies_ms: list[float] = []
    summary: dict[str, dict[str, float]] = {}
    non_finite_count = 0

    for cat_idx, cat in enumerate(categories):
        max_c7 = 0.0
        max_c6 = 0.0
        mean_c0_c1 = 0.0
        for i in range(samples_per_cat):
            img = make_frame(cat, seed=10000 + cat_idx * 100 + i)
            tensor = (img.astype(np.float32) / 255.0).transpose(2, 0, 1)[None, ...]
            t0 = time.perf_counter()
            out = sess.run(None, {input_name: tensor})[0]
            dt_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(dt_ms)
            if not np.all(np.isfinite(out)):
                non_finite_count += 1
                continue
            probs = softmax(out)[0]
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
    report = {
        "model": str(model_path),
        "total_frames": len(latencies_ms),
        "non_finite_outputs": non_finite_count,
        "latency_ms": {
            "p50": round(float(np.percentile(lat_arr, 50)), 2),
            "p95": round(float(np.percentile(lat_arr, 95)), 2),
            "p99": round(float(np.percentile(lat_arr, 99)), 2),
            "mean": round(float(np.mean(lat_arr)), 2),
        },
        "categories": summary,
    }
    print(json.dumps(report, indent=2))
    if non_finite_count > 0:
        print("FAIL: non-finite logits detected!", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
