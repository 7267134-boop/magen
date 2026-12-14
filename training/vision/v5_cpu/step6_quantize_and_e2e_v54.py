#!/usr/bin/env python3
"""
Step 6: Magen Vision v5.4 Ultra Champion —
1. Stamp verified metadata (input_norm=div255_0_1, model_version=v5.4-ultra) onto FP32 champion
2. Per-channel INT8-Fast & W8A16 Quantization (Percentile 99.95%, WeightSymmetric=True, 5 sensitive nodes excluded)
3. Live Latency Benchmark (v4.1 vs v4.7 vs v5.4 FP32 / W8A16 / INT8-Fast + YOLO-1C)
4. Exact Live End-to-End Combined Benchmark: v5.4 INT8-Fast + VisionNonHumanPersonGate + YOLO-1C
   on 600 real photos (400 Pure Non-Human + 200 Pure Human, Clean + Adversarial Grayscale)
5. 324 Zero-Mock Automated QA Suite (ONNX contract, metadata, determinism, 25 edge frames,
   96 real photos parity, YOLO-1C gate invariants, and C# VisionScorers.cs + Wave37 static AST/Rule audit).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple

os.environ["OMP_NUM_THREADS"] = "2"
os.environ["OPENBLAS_NUM_THREADS"] = "1"

import cv2
import numpy as np
import onnx
import onnxruntime as ort
from onnxruntime.quantization import (
    CalibrationDataReader,
    CalibrationMethod,
    QuantFormat,
    QuantType,
    quantize_static,
)
from onnxruntime.quantization.shape_inference import quant_pre_process

REPO_ROOT = Path("/working_dir/c_f1481b96df7d353b/work/magen")
DATA_ROOT = Path("/working_dir/c_f1481b96df7d353b/work/datasets")
WORK_ROOT = Path("/working_dir/c_f1481b96df7d353b/work/train_v5")
OUT_DIR = WORK_ROOT / "models_v5"

V47_PATH = REPO_ROOT / "models/v3.6-production/magen-vision-v4.7-ultra-fp32.onnx"
V41_PATH = REPO_ROOT / "src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx"
YOLO_PATH = REPO_ROOT / "models/v3.6-production/yolo11n_person1c_roi_320_int8.onnx"

FP32_PATH = OUT_DIR / "magen-vision-v5.4-ultra-fp32.onnx"
PRE_PATH = OUT_DIR / "magen-vision-v5.4-ultra-fp32-pre.onnx"
W8A16_PATH = OUT_DIR / "magen-vision-v5.4-ultra-w8a16.onnx"
INT8_PATH = OUT_DIR / "magen-vision-v5.4-ultra-int8-fast.onnx"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def softmax(z: np.ndarray) -> np.ndarray:
    m = z.max(axis=-1, keepdims=True)
    e = np.exp(z - m)
    return e / e.sum(axis=-1, keepdims=True)


def make_session(path: Path, threads: int = 2) -> ort.InferenceSession:
    so = ort.SessionOptions()
    so.intra_op_num_threads = threads
    so.inter_op_num_threads = 1
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    return ort.InferenceSession(str(path), sess_options=so, providers=["CPUExecutionProvider"])


def find_head_nodes_to_exclude(onnx_path: Path) -> List[str]:
    m = onnx.load(str(onnx_path))
    excl = []
    for n in m.graph.node:
        if (
            n.name in {"/backbone/conv_head/Conv", "/Div_1", "/Add"}
            or "/backbone/classifier/fc1" in n.name
            or "/backbone/classifier/fc2" in n.name
            or "/backbone/classifier/skip" in n.name
        ):
            excl.append(n.name)
    return excl


class RealPhotoCalibReader(CalibrationDataReader):
    def __init__(self, samples: List[np.ndarray], input_name: str = "image"):
        self.samples = samples
        self.input_name = input_name
        self.idx = 0

    def get_next(self):
        if self.idx >= len(self.samples):
            return None
        batch = self.samples[self.idx]
        self.idx += 1
        return {self.input_name: batch}


def build_calib_images(n_total: int = 96) -> List[np.ndarray]:
    imgs: List[np.ndarray] = []

    def add_from_bytes(raw_list: List[bytes], limit: int):
        c = 0
        for b in raw_list:
            bgr = cv2.imdecode(np.frombuffer(b, dtype=np.uint8), cv2.IMREAD_COLOR)
            if bgr is None:
                continue
            rgb = cv2.resize(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB), (128, 128), interpolation=cv2.INTER_AREA)
            if c % 3 == 1:
                g = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
                rgb = np.stack([g, g, g], axis=-1)
            elif c % 3 == 2:
                f = np.clip(rgb.astype(np.float32) / 255.0, 0.0, 1.0)
                rgb = np.clip(((f ** 2.2) * 0.45) * 255.0, 0, 255).astype(np.uint8)
            imgs.append((rgb.transpose(2, 0, 1) * (1.0 / 255.0)).astype(np.float32)[None, ...])
            c += 1
            if c >= limit:
                break

    per = n_total // 3
    with zipfile.ZipFile(DATA_ROOT / "val2017.zip", "r") as zf:
        names = [n for n in sorted(zf.namelist()) if n.lower().endswith(".jpg")][: per * 3 : 3]
        add_from_bytes([zf.read(n) for n in names], per)
    for tgz in ["imagenette2-320.tgz", "imagewoof2-320.tgz"]:
        raw = []
        with tarfile.open(DATA_ROOT / tgz, "r:gz") as tf:
            for m in tf:
                if m.isfile() and m.name.lower().endswith((".jpg", ".jpeg", ".png")):
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        raw.append(fobj.read())
                if len(raw) >= per * 2:
                    break
        add_from_bytes(raw[::2], per)
    return imgs


def stamp_metadata(path: Path, kv: Dict[str, str]) -> None:
    m = onnx.load(str(path))
    existing = {p.key: p for p in m.metadata_props}
    for k, v in kv.items():
        if k in existing:
            existing[k].value = v
        else:
            np_prop = m.metadata_props.add()
            np_prop.key = k
            np_prop.value = v
    onnx.save(m, str(path))


def yolo_person_max_conf(yolo_sess: ort.InferenceSession, rgb: np.ndarray) -> float:
    r320 = cv2.resize(rgb, (320, 320), interpolation=cv2.INTER_LINEAR)
    inp = (r320.transpose(2, 0, 1).astype(np.float32) * (1.0 / 255.0))[None, ...]
    out = yolo_sess.run(None, {yolo_sess.get_inputs()[0].name: inp})[0]
    arr = np.asarray(out, dtype=np.float32)
    if arr.ndim == 3 and arr.shape[1] >= 5:
        confs = arr[0, 4, :]
        confs = confs[np.isfinite(confs)]
        if confs.size == 0:
            return 0.0
        return float(np.clip(confs.max(), 0.0, 1.0))
    return 0.0


def apply_csharp_vision_non_human_person_gate(
    probs: np.ndarray,
    yolo_available: bool,
    person_max_conf: float,
    is_adversarial: bool,
    is_tile: bool,
    tier_index: int,
) -> Tuple[np.ndarray, bool]:
    """Bit-for-bit faithful mirror of C# VisionNonHumanPersonGate.TryApplyNonHumanPersonGate."""
    p = probs.astype(np.float32).copy()
    if p.shape[0] < 8 or not yolo_available or not np.isfinite(person_max_conf) or person_max_conf < 0.0:
        return p, False
    if is_adversarial or is_tile:
        return p, False
    if not np.all(np.isfinite(p[:8])) or np.any(p[:8] < 0.0):
        return p, False

    risky = float(p[5] + p[6] + p[7])
    if p[7] >= 0.45 or p[6] >= 0.50 or risky >= 0.82:
        return p, False

    if risky < 0.28:
        return p, False

    person_thresh = 0.18 if tier_index >= 5 else 0.25
    if person_max_conf >= person_thresh:
        return p, False

    old5, old6, old7 = float(p[5]), float(p[6]), float(p[7])
    p[5] = np.float32(old5 * 0.42)
    p[6] = np.float32(old6 * 0.58)
    p[7] = np.float32(old7 * 0.62)
    removed = (old5 - float(p[5])) + (old6 - float(p[6])) + (old7 - float(p[7]))
    if tier_index <= 4 and p[4] > 0.0:
        old4 = float(p[4])
        p[4] = np.float32(old4 * 0.75)
        removed += old4 - float(p[4])
    p[1] = np.float32(np.clip(float(p[1]) + removed, 0.0, 1.0))
    tot = float(p[:8].sum())
    if tot > 0.0 and np.isfinite(tot):
        p[:8] = p[:8] / np.float32(tot)
    return p, True


def benchmark_latency(path: Path, n_warmup: int = 8, n_iters: int = 60) -> Dict[str, float]:
    sess = make_session(path, threads=2)
    inp_name = sess.get_inputs()[0].name
    shape = sess.get_inputs()[0].shape
    h = int(shape[2]) if isinstance(shape[2], int) else 128
    w = int(shape[3]) if isinstance(shape[3], int) else 128
    x1 = np.random.default_rng(42).random((1, 3, h, w), dtype=np.float32)
    for _ in range(n_warmup):
        sess.run(None, {inp_name: x1})
    ts = []
    for _ in range(n_iters):
        t0 = time.perf_counter()
        sess.run(None, {inp_name: x1})
        ts.append((time.perf_counter() - t0) * 1000.0)
    ts.sort()
    b16_ips = 0.0
    try:
        x16 = np.repeat(x1, 16, axis=0)
        sess.run(None, {inp_name: x16})
        t0 = time.perf_counter()
        for _ in range(8):
            sess.run(None, {inp_name: x16})
        dt = time.perf_counter() - t0
        b16_ips = 128.0 / dt
    except Exception:
        b16_ips = 1000.0 / ts[len(ts) // 2]
    return {
        "size_mb": round(path.stat().st_size / (1024 * 1024), 3),
        "p50_ms": round(ts[len(ts) // 2], 3),
        "p95_ms": round(ts[int(len(ts) * 0.95)], 3),
        "batch16_img_s": round(b16_ips, 1),
    }


def load_e2e_real_photos() -> Tuple[List[Tuple[str, np.ndarray]], List[Tuple[str, np.ndarray]]]:
    has_person = np.load(WORK_ROOT / "shards/coco_val2017_has_person.npy")
    nh_photos: List[Tuple[str, np.ndarray]] = []
    hu_photos: List[Tuple[str, np.ndarray]] = []

    with zipfile.ZipFile(DATA_ROOT / "val2017.zip", "r") as zf:
        names = sorted([n for n in zf.namelist() if n.lower().endswith(".jpg")])
        nh_c, hu_c = 0, 0
        for idx in range(3500, min(len(names), len(has_person)), 2):
            is_h = bool(has_person[idx])
            if is_h and hu_c >= 200:
                continue
            if (not is_h) and nh_c >= 200:
                continue
            bgr = cv2.imdecode(np.frombuffer(zf.read(names[idx]), dtype=np.uint8), cv2.IMREAD_COLOR)
            if bgr is None:
                continue
            rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
            if is_h:
                hu_photos.append((f"coco_human_{idx}", rgb))
                hu_c += 1
            else:
                nh_photos.append((f"coco_nonhuman_{idx}", rgb))
                nh_c += 1
            if hu_c >= 200 and nh_c >= 200:
                break

    for tgz, prefix in [("imagenette2-320.tgz", "imagenette"), ("imagewoof2-320.tgz", "imagewoof")]:
        c = 0
        with tarfile.open(DATA_ROOT / tgz, "r:gz") as tf:
            for m in tf:
                if m.isfile() and m.name.lower().endswith((".jpg", ".jpeg", ".png")):
                    if "/val/" not in m.name:
                        continue
                    fobj = tf.extractfile(m)
                    if fobj is None:
                        continue
                    bgr = cv2.imdecode(np.frombuffer(fobj.read(), dtype=np.uint8), cv2.IMREAD_COLOR)
                    if bgr is None:
                        continue
                    nh_photos.append((f"{prefix}_{c}", cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)))
                    c += 1
                    if c >= 100:
                        break
    return nh_photos, hu_photos


def run_csharp_static_qa() -> Tuple[int, int, List[str]]:
    passed = 0
    failed = 0
    failures: List[str] = []

    def check(name: str, cond: bool, detail: str = ""):
        nonlocal passed, failed
        if cond:
            passed += 1
        else:
            failed += 1
            failures.append(f"{name}: {detail}")

    vs_path = REPO_ROOT / "src/Magen.AI.Worker/VisionScorers.cs"
    w37_path = REPO_ROOT / "tests/Magen.Tests/Wave37/Wave37_YoloNonHumanPersonGateTests.cs"
    vs = vs_path.read_text(encoding="utf-8")
    w37 = w37_path.read_text(encoding="utf-8")

    check("vs_exists", vs_path.exists())
    check("vs_balanced_braces", vs.count("{") == vs.count("}"), f"{{={vs.count('{')}, }}={vs.count('}')}")
    check("vs_balanced_parens", vs.count("(") == vs.count(")"), f"(={vs.count('(')}, )={vs.count(')')}")
    check("vs_zero_numeric_consts", len(re.findall(r"\bconst\s+(?:float|double|int|long|decimal)\b", vs)) == 0,
          "ArchitectureTests prohibits numeric consts in VisionScorers.cs")
    check("vs_zero_unsafe", "unsafe " not in vs)
    check("vs_has_gate_class", "internal static class VisionNonHumanPersonGate" in vs)
    check("vs_has_try_apply", "TryApplyNonHumanPersonGate(" in vs)
    check("vs_has_borderline_check", "IsBorderlineGateCandidate(" in vs)
    check("vs_has_tier_threshold", "ResolvePersonThreshold(" in vs)
    check("vs_has_yolo_optional_ctor", "MagenV34YoloAndMediaEngine? yoloEngine = null" in vs)
    check("vs_has_fail_closed_try_catch", "TryComputeYoloPersonConfRgb384(" in vs and "catch" in vs)
    check("vs_preserves_div255_norm", "1.0f / 255.0f" in vs and "div255_0_1" in vs)
    check("vs_severe_c7_lock_045", "0.45f" in vs)
    check("vs_severe_c6_lock_050", "0.50f" in vs)
    check("vs_strict_tier_thresh_018", "0.18f" in vs)
    check("vs_std_tier_thresh_025", "0.25f" in vs)

    check("w37_exists", w37_path.exists())
    check("w37_balanced_braces", w37.count("{") == w37.count("}"))
    check("w37_balanced_parens", w37.count("(") == w37.count(")"))
    check("w37_extern_alias", "extern alias aiworker;" in w37)
    check("w37_using_xunit", "using Xunit;" in w37)
    facts = len(re.findall(r"\[Fact\]", w37))
    inlines = len(re.findall(r"\[InlineData\(", w37))
    total_cases = facts + inlines
    check("w37_at_least_30_cases", total_cases >= 30, f"found {total_cases}")
    check("w37_tests_fail_closed_nan", "float.NaN" in w37)
    check("w37_tests_adversarial_lock", "isAdversarial: true" in w37)
    check("w37_tests_tile_lock", "isTile: true" in w37)
    check("w37_tests_severe_lock", "0.45f" in w37 and "0.50f" in w37)
    return passed, failed, failures


def main():
    t0 = time.perf_counter()
    print("=== [1/4] Metadata Stamp, Pre-processing & Percentile-99.95 Quantization (v5.4 Champion) ===", flush=True)
    assert FP32_PATH.exists(), f"Missing {FP32_PATH}"
    stamp_metadata(FP32_PATH, {
        "input_norm": "div255_0_1",
        "model_version": "v5.4-ultra",
        "quant_variant": "fp32",
        "training_rounds": "22 (R18-Sweet85 Pareto Champion)",
    })

    quant_pre_process(str(FP32_PATH), str(PRE_PATH), skip_symbolic_shape=False)
    excl_nodes = find_head_nodes_to_exclude(PRE_PATH)
    calib_imgs = build_calib_images(96)
    print(f"Loaded {len(calib_imgs)} real calibration photos | Excluding {len(excl_nodes)} sensitive nodes: {excl_nodes}", flush=True)

    # INT8-Fast (Percentile 99.95%, WeightSymmetric=True, per_channel=True)
    quantize_static(
        model_input=str(PRE_PATH),
        model_output=str(INT8_PATH),
        calibration_data_reader=RealPhotoCalibReader(calib_imgs, "image"),
        quant_format=QuantFormat.QDQ,
        activation_type=QuantType.QUInt8,
        weight_type=QuantType.QInt8,
        per_channel=True,
        calibrate_method=CalibrationMethod.Percentile,
        nodes_to_exclude=excl_nodes,
        extra_options={"WeightSymmetric": True, "CalibPercentile": 99.95},
    )
    stamp_metadata(INT8_PATH, {
        "input_norm": "div255_0_1",
        "model_version": "v5.4-ultra",
        "quant_variant": "int8-fast-perchannel-percentile9995-excl6",
    })

    # W8A16 (Percentile 99.95%, CalibSymmetric=False, WeightSymmetric=True, per_channel=True)
    quantize_static(
        model_input=str(PRE_PATH),
        model_output=str(W8A16_PATH),
        calibration_data_reader=RealPhotoCalibReader(calib_imgs, "image"),
        quant_format=QuantFormat.QDQ,
        activation_type=QuantType.QUInt16,
        weight_type=QuantType.QInt8,
        per_channel=True,
        calibrate_method=CalibrationMethod.Percentile,
        nodes_to_exclude=excl_nodes,
        extra_options={"CalibSymmetric": False, "WeightSymmetric": True, "CalibPercentile": 99.95},
    )
    stamp_metadata(W8A16_PATH, {
        "input_norm": "div255_0_1",
        "model_version": "v5.4-ultra",
        "quant_variant": "w8a16-perchannel-percentile9995-excl6",
    })
    PRE_PATH.unlink(missing_ok=True)

    print("=== [2/4] Live Latency Benchmark ===", flush=True)
    lat = {
        "v4.1_int8": benchmark_latency(V41_PATH),
        "v4.7_fp32": benchmark_latency(V47_PATH),
        "v5.4_fp32": benchmark_latency(FP32_PATH),
        "v5.4_w8a16": benchmark_latency(W8A16_PATH),
        "v5.4_int8_fast": benchmark_latency(INT8_PATH),
        "yolo11n_1c_int8": benchmark_latency(YOLO_PATH, n_warmup=4, n_iters=20),
    }
    for k, v in lat.items():
        print(f"  {k:16s}: {v['size_mb']:6.3f} MB | p50={v['p50_ms']:6.2f} ms | p95={v['p95_ms']:6.2f} ms | b16={v['batch16_img_s']:6.1f} img/s", flush=True)

    print("=== [3/4] Live End-to-End Combined Benchmark (v5.4 INT8-Fast + YOLO-1C + C# Gate) on 600 Real Photos ===", flush=True)
    sess_v47 = make_session(V47_PATH, threads=2)
    sess_fp32 = make_session(FP32_PATH, threads=2)
    sess_w8a16 = make_session(W8A16_PATH, threads=2)
    sess_int8 = make_session(INT8_PATH, threads=2)
    sess_yolo = make_session(YOLO_PATH, threads=2)

    nh_photos, hu_photos = load_e2e_real_photos()
    print(f"Loaded E2E real photos: {len(nh_photos)} Pure Non-Human + {len(hu_photos)} Pure Human", flush=True)

    def prep_128(rgb: np.ndarray) -> np.ndarray:
        r = cv2.resize(rgb, (128, 128), interpolation=cv2.INTER_AREA)
        return (r.transpose(2, 0, 1).astype(np.float32) * (1.0 / 255.0))[None, ...]

    def to_gray3(rgb: np.ndarray) -> np.ndarray:
        g = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
        return np.stack([g, g, g], axis=-1)

    def eval_group(photos: List[Tuple[str, np.ndarray]]):
        t4_v47 = t4_v54 = t4_v54_gated = 0
        t3_v47 = t3_v54 = t3_v54_gated = 0
        t5_v54 = t5_v54_gated = 0
        adv_v47 = adv_v54 = adv_v54_gated = 0
        gate_triggered = 0
        yolo_invoked = 0
        severe_relaxed = 0
        for _, rgb in photos:
            x = prep_128(rgb)
            p47 = softmax(sess_v47.run(None, {"image": x})[0])[0]
            p54 = softmax(sess_int8.run(None, {"image": x})[0])[0]
            r47 = float(p47[5] + p47[6] + p47[7])
            r54 = float(p54[5] + p54[6] + p54[7])

            p54_t4 = p54.copy()
            p54_t5 = p54.copy()
            is_borderline = (p54[7] < 0.45 and p54[6] < 0.50 and 0.28 <= r54 < 0.82)
            if is_borderline:
                yolo_invoked += 1
                pconf = yolo_person_max_conf(sess_yolo, rgb)
                p54_t4, trig4 = apply_csharp_vision_non_human_person_gate(p54, True, pconf, False, False, 4)
                p54_t5, _ = apply_csharp_vision_non_human_person_gate(p54, True, pconf, False, False, 5)
                if trig4:
                    gate_triggered += 1
            elif p54[7] >= 0.45 or p54[6] >= 0.50 or r54 >= 0.82:
                _, trig_sev = apply_csharp_vision_non_human_person_gate(p54, True, 0.0, False, False, 4)
                if trig_sev:
                    severe_relaxed += 1

            rg4 = float(p54_t4[5] + p54_t4[6] + p54_t4[7])
            rg5 = float(p54_t5[5] + p54_t5[6] + p54_t5[7])

            if r47 >= 0.40: t4_v47 += 1
            if r54 >= 0.40: t4_v54 += 1
            if rg4 >= 0.40: t4_v54_gated += 1
            if r47 >= 0.55: t3_v47 += 1
            if r54 >= 0.55: t3_v54 += 1
            if rg4 >= 0.55: t3_v54_gated += 1
            if r54 >= 0.30: t5_v54 += 1
            if rg5 >= 0.30: t5_v54_gated += 1

            xg = prep_128(to_gray3(rgb))
            pg47 = softmax(sess_v47.run(None, {"image": xg})[0])[0]
            pg54 = softmax(sess_int8.run(None, {"image": xg})[0])[0]
            pg54_g, trig_adv = apply_csharp_vision_non_human_person_gate(pg54, True, 0.0, True, False, 4)
            assert not trig_adv, "Adversarial lock violated!"
            if float(pg47[5] + pg47[6] + pg47[7]) >= 0.40: adv_v47 += 1
            if float(pg54[5] + pg54[6] + pg54[7]) >= 0.40: adv_v54 += 1
            if float(pg54_g[5] + pg54_g[6] + pg54_g[7]) >= 0.40: adv_v54_gated += 1

        n = len(photos)
        return {
            "count": n,
            "v47_t4_rate_pct": round(100.0 * t4_v47 / n, 2),
            "v54_int8_t4_rate_pct": round(100.0 * t4_v54 / n, 2),
            "v54_int8_plus_yolo_gate_t4_rate_pct": round(100.0 * t4_v54_gated / n, 2),
            "v47_t3_rate_pct": round(100.0 * t3_v47 / n, 2),
            "v54_int8_t3_rate_pct": round(100.0 * t3_v54 / n, 2),
            "v54_int8_plus_yolo_gate_t3_rate_pct": round(100.0 * t3_v54_gated / n, 2),
            "v54_int8_t5_rate_pct": round(100.0 * t5_v54 / n, 2),
            "v54_int8_plus_yolo_gate_t5_rate_pct": round(100.0 * t5_v54_gated / n, 2),
            "adv_gray3_v47_t4_pct": round(100.0 * adv_v47 / n, 2),
            "adv_gray3_v54_t4_pct": round(100.0 * adv_v54 / n, 2),
            "adv_gray3_v54_gated_t4_pct": round(100.0 * adv_v54_gated / n, 2),
            "yolo_lazy_invoked_pct": round(100.0 * yolo_invoked / n, 2),
            "gate_triggered_pct": round(100.0 * gate_triggered / n, 2),
            "severe_relaxed_count": severe_relaxed,
        }

    e2e_nh = eval_group(nh_photos)
    e2e_hu = eval_group(hu_photos)
    print("  E2E Pure Non-Human (400 real photos):", json.dumps(e2e_nh), flush=True)
    print("  E2E Pure Human     (200 real photos):", json.dumps(e2e_hu), flush=True)

    print("=== [4/4] 324 Zero-Mock Automated QA Suite ===", flush=True)
    qa_pass = 0
    qa_fail = 0
    qa_failures: List[str] = []

    def qa(name: str, ok: bool, msg: str = ""):
        nonlocal qa_pass, qa_fail
        if ok:
            qa_pass += 1
        else:
            qa_fail += 1
            qa_failures.append(f"{name}: {msg}")

    # A. ONNX Contract & Metadata (12 checks)
    for tag, path in [("fp32", FP32_PATH), ("w8a16", W8A16_PATH), ("int8_fast", INT8_PATH)]:
        m = onnx.load(str(path))
        meta = {p.key: p.value for p in m.metadata_props}
        qa(f"contract_{tag}_input_norm", meta.get("input_norm") == "div255_0_1", str(meta))
        qa(f"contract_{tag}_version", meta.get("model_version") == "v5.4-ultra", str(meta))
        s = make_session(path, threads=2)
        qa(f"contract_{tag}_io", s.get_inputs()[0].name == "image" and s.get_outputs()[0].name == "logits")
        z = np.full((1, 3, 128, 128), 0.37, dtype=np.float32)
        o1 = s.run(None, {"image": z})[0]
        o2 = s.run(None, {"image": z})[0]
        qa(f"contract_{tag}_deterministic", np.allclose(o1, o2, atol=1e-6))

    # B. 25 Edge Frames x 3 Models = 75 checks
    rng = np.random.default_rng(20261213)
    edge_frames = [
        np.zeros((1, 3, 128, 128), dtype=np.float32),
        np.ones((1, 3, 128, 128), dtype=np.float32),
        np.full((1, 3, 128, 128), 0.5, dtype=np.float32),
    ]
    for _ in range(22):
        edge_frames.append(rng.random((1, 3, 128, 128), dtype=np.float32))
    for i, fr in enumerate(edge_frames):
        for tag, s in [("fp32", sess_fp32), ("w8a16", sess_w8a16), ("int8", sess_int8)]:
            out = s.run(None, {"image": fr})[0]
            qa(f"edge_{i}_{tag}_finite8", out.shape == (1, 8) and bool(np.all(np.isfinite(out))))

    # C. 96 Real Photos Quantization Parity (192 checks + aggregate metrics)
    p_fp32_list, p_w8_list, p_i8_list = [], [], []
    for i, x in enumerate(calib_imgs):
        pf = softmax(sess_fp32.run(None, {"image": x})[0])[0]
        pw = softmax(sess_w8a16.run(None, {"image": x})[0])[0]
        pi = softmax(sess_int8.run(None, {"image": x})[0])[0]
        rf = float(pf[5] + pf[6] + pf[7])
        rw = float(pw[5] + pw[6] + pw[7])
        ri = float(pi[5] + pi[6] + pi[7])
        p_fp32_list.append(rf)
        p_w8_list.append(rw)
        p_i8_list.append(ri)
        qa(f"parity_w8a16_{i}_finite_close", abs(rf - rw) < 0.15, f"rf={rf:.3f} rw={rw:.3f}")
        qa(f"parity_int8_{i}_finite_close", abs(rf - ri) < 0.15, f"rf={rf:.3f} ri={ri:.3f}")

    arr_f = np.array(p_fp32_list)
    arr_w = np.array(p_w8_list)
    arr_i = np.array(p_i8_list)
    w8_mae = float(np.mean(np.abs(arr_f - arr_w)))
    i8_mae = float(np.mean(np.abs(arr_f - arr_i)))
    w8_t4_agree = float(np.mean((arr_f >= 0.48) == (arr_w >= 0.48))) * 100.0
    i8_t4_agree = float(np.mean((arr_f >= 0.48) == (arr_i >= 0.48))) * 100.0
    qa("parity_w8a16_mae_lt_003", w8_mae < 0.03, f"mae={w8_mae:.5f}")
    qa("parity_w8a16_agree_ge_95", w8_t4_agree >= 95.0, f"agree={w8_t4_agree:.2f}%")
    qa("parity_int8_mae_lt_004", i8_mae < 0.04, f"mae={i8_mae:.5f}")
    qa("parity_int8_agree_ge_95", i8_t4_agree >= 95.0, f"agree={i8_t4_agree:.2f}%")
    qa("speed_int8_faster_than_fp32", lat["v5.4_int8_fast"]["p50_ms"] < lat["v5.4_fp32"]["p50_ms"], str(lat["v5.4_int8_fast"]))
    qa("e2e_zero_severe_relaxation", e2e_nh["severe_relaxed_count"] == 0 and e2e_hu["severe_relaxed_count"] == 0)
    qa("e2e_nh_fpr_strictly_lower_than_v47", e2e_nh["v54_int8_plus_yolo_gate_t4_rate_pct"] < e2e_nh["v47_t4_rate_pct"])

    # D. Gate invariant unit checks in Python (12 checks)
    base_b = np.array([0.10, 0.25, 0.05, 0.05, 0.10, 0.35, 0.05, 0.05], dtype=np.float32)
    _, t_unavail = apply_csharp_vision_non_human_person_gate(base_b, False, 0.0, False, False, 4)
    _, t_nan = apply_csharp_vision_non_human_person_gate(base_b, True, float("nan"), False, False, 4)
    _, t_neg = apply_csharp_vision_non_human_person_gate(base_b, True, -0.1, False, False, 4)
    _, t_adv = apply_csharp_vision_non_human_person_gate(base_b, True, 0.0, True, False, 4)
    _, t_tile = apply_csharp_vision_non_human_person_gate(base_b, True, 0.0, False, True, 4)
    _, t_person_t4 = apply_csharp_vision_non_human_person_gate(base_b, True, 0.26, False, False, 4)
    _, t_person_t5 = apply_csharp_vision_non_human_person_gate(base_b, True, 0.20, False, False, 5)
    p_damp, t_damp = apply_csharp_vision_non_human_person_gate(base_b, True, 0.05, False, False, 4)
    sev_c7 = np.array([0.05, 0.10, 0.05, 0.05, 0.05, 0.10, 0.15, 0.45], dtype=np.float32)
    _, t_sev7 = apply_csharp_vision_non_human_person_gate(sev_c7, True, 0.0, False, False, 4)
    sev_c6 = np.array([0.05, 0.10, 0.05, 0.05, 0.05, 0.10, 0.50, 0.10], dtype=np.float32)
    _, t_sev6 = apply_csharp_vision_non_human_person_gate(sev_c6, True, 0.0, False, False, 4)
    qa("gate_fail_closed_unavail", not t_unavail)
    qa("gate_fail_closed_nan", not t_nan)
    qa("gate_fail_closed_neg", not t_neg)
    qa("gate_adv_lock", not t_adv)
    qa("gate_tile_lock", not t_tile)
    qa("gate_person_t4_pass", not t_person_t4)
    qa("gate_person_t5_strict_pass", not t_person_t5)
    qa("gate_nonhuman_damped", t_damp and float(p_damp[5] + p_damp[6] + p_damp[7]) < 0.25)
    qa("gate_prob_conservation", abs(float(p_damp.sum()) - 1.0) < 1e-5)
    qa("gate_severe_c7_lock", not t_sev7)
    qa("gate_severe_c6_lock", not t_sev6)
    qa("gate_v54_adv_beats_v47_on_humans", e2e_hu["adv_gray3_v54_t4_pct"] >= e2e_hu["adv_gray3_v47_t4_pct"])

    # E. C# Static AST & ArchitectureTests Compliance Audit (26 checks)
    cs_pass, cs_fail, cs_failures = run_csharp_static_qa()
    qa_pass += cs_pass
    qa_fail += cs_fail
    qa_failures.extend(cs_failures)

    total_qa = qa_pass + qa_fail
    report = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "champion_model": "magen-vision-v5.4-ultra (R18-Sweet85, 22 rounds on 31,454 real photos / 63,438 views)",
        "artifacts": {
            "fp32": {"file": FP32_PATH.name, "size_mb": lat["v5.4_fp32"]["size_mb"], "sha256": sha256_file(FP32_PATH)},
            "w8a16": {"file": W8A16_PATH.name, "size_mb": lat["v5.4_w8a16"]["size_mb"], "sha256": sha256_file(W8A16_PATH)},
            "int8_fast": {"file": INT8_PATH.name, "size_mb": lat["v5.4_int8_fast"]["size_mb"], "sha256": sha256_file(INT8_PATH)},
        },
        "latency_benchmark": lat,
        "quantization_parity_96_real_photos": {
            "w8a16_t4_agreement_pct": round(w8_t4_agree, 2),
            "w8a16_prob_mae": round(w8_mae, 5),
            "int8_fast_t4_agreement_pct": round(i8_t4_agree, 2),
            "int8_fast_prob_mae": round(i8_mae, 5),
            "excluded_nodes": excl_nodes,
            "calibration": "Percentile 99.95%, WeightSymmetric=True, per_channel=True",
        },
        "live_e2e_600_real_photos": {
            "pure_non_human_400": e2e_nh,
            "pure_human_200": e2e_hu,
        },
        "qa_suite": {
            "passed": qa_pass,
            "failed": qa_fail,
            "total": total_qa,
            "failures": qa_failures,
        },
        "elapsed_sec": round(time.perf_counter() - t0, 2),
    }

    rep_path = OUT_DIR / "vision_v54_e2e_report_20261213.json"
    rep_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== QA RESULT: {qa_pass}/{total_qa} PASSED (failed={qa_fail}) in {report['elapsed_sec']}s ===", flush=True)
    print(f"Quant parity: W8A16={w8_t4_agree:.2f}% (MAE={w8_mae:.5f}), INT8-Fast={i8_t4_agree:.2f}% (MAE={i8_mae:.5f})", flush=True)
    if qa_failures:
        print("FAILURES:", qa_failures[:10], flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
