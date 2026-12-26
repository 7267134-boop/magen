#!/usr/bin/env python3
"""
Step 7A: Per-Image Scored & Diagnosed Corpus Extractor (DTD Textures, Flowers-102, Caltech-256).
Downloads one archive at a time, diagnoses EVERY SINGLE IMAGE individually:
  - v4.7 & v5.4 live risky scores (clean + adversarial view)
  - Pixel-level diagnostics: skin_tone_ratio (YCrCb), brightness, contrast, laplacian_sharpness, is_grayscale
  - Automatic corrupt/tiny/blank image quarantine
  - Per-image diagnostic class: HARD_NEG_FP, BORDERLINE_WARM, CLEAN_NH, HUMAN_CLEAN, HUMAN_HARD_ADV
Saves compact compressed .npz shards (~30-75 MB) + full per-corpus diagnostic JSON summary,
then deletes the raw archive to stay well within VM disk budget.
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import tarfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Tuple

os.environ["OMP_NUM_THREADS"] = "2"
os.environ["OPENBLAS_NUM_THREADS"] = "1"

import cv2
import numpy as np
import onnx
from onnx import numpy_helper
import onnxruntime as ort

UA = "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
WORK_ROOT = Path("/working_dir/c_f1481b96df7d353b/work/train_v5")
SHARDS_DIR = WORK_ROOT / "shards"
TMP_DL = Path("/working_dir/c_f1481b96df7d353b/work/datasets/_tmp_dl")
TMP_DL.mkdir(parents=True, exist_ok=True)
SHARDS_DIR.mkdir(parents=True, exist_ok=True)

DUAL_EXT = WORK_ROOT / "v47_dual_extractor.onnx"
V54_FP32 = WORK_ROOT / "models_v5/magen-vision-v5.4-ultra-fp32.onnx"

CORPORA = {
    "dtd": {
        "url": "https://www.robots.ox.ac.uk/~vgg/data/dtd/download/dtd-r1.0.1.tar.gz",
        "filename": "dtd-r1.0.1.tar.gz",
        "mode": "r:gz",
        "default_human": False,
    },
    "flowers102": {
        "url": "https://www.robots.ox.ac.uk/~vgg/data/flowers/102/102flowers.tgz",
        "filename": "102flowers.tgz",
        "mode": "r:gz",
        "default_human": False,
    },
    "caltech256": {
        "url": "https://data.caltech.edu/records/nyy15-4j048/files/256_ObjectCategories.tar",
        "filename": "256_ObjectCategories.tar",
        "mode": "r:",
        "default_human": False,
        # Exact Caltech-256 human/portrait categories (strictly separated from non-human!)
        "human_prefixes": (
            "159.people",
            "253.faces-easy-101",
            "020.brain-101",  # medical scan — keep excluded from non-human just in case
            "041.coffee-mug", # not human; wait — only actual human categories below:
        ),
    },
}

# What/How/Why (SCR-20261226-23, LOW-65): Removed erroneously listed non-human categories (026.cake, 014.blimp).
CALTECH256_HUMAN_CATS = {
    "159.people",
    "253.faces-easy-101",
}
# Exact verified Caltech-256 categories containing human figures/faces/body parts (to never pollute Non-Human!)
CALTECH256_HUMAN_EXACT = {
    "159.people",
    "253.faces-easy-101",
}
CALTECH256_HUMAN_KEYWORDS = (
    "people", "faces", "head-phones", "boxing", "karate", "mannequin", "clown", "skier", "surfer", "diver", "wrestler", "soldier"
)


def softmax(z: np.ndarray) -> np.ndarray:
    m = z.max(axis=-1, keepdims=True)
    e = np.exp(z - m)
    return e / e.sum(axis=-1, keepdims=True)


from step1_train_v5_numpy import head_forward as _np_head_forward


def load_v54_head_weights() -> Tuple[Dict[str, np.ndarray], float]:
    m = onnx.load(str(V54_FP32))
    inits = {t.name: numpy_helper.to_array(t).astype(np.float32) for t in m.graph.initializer}
    P = {
        "backbone.classifier.fc1.weight": inits["backbone.classifier.fc1.weight"],
        "backbone.classifier.fc1.bias": inits["backbone.classifier.fc1.bias"],
        "backbone.classifier.ln1.weight": inits["backbone.classifier.ln1.weight"],
        "backbone.classifier.ln1.bias": inits["backbone.classifier.ln1.bias"],
        "backbone.classifier.fc2.weight": inits["backbone.classifier.fc2.weight"],
        "backbone.classifier.fc2.bias": inits["backbone.classifier.fc2.bias"],
        "backbone.classifier.skip.weight": inits["backbone.classifier.skip.weight"],
        "backbone.classifier.skip.bias": inits["backbone.classifier.skip.bias"],
        "temp_T": inits.get("temp_T", np.array(1.0, dtype=np.float32)),
        "class_bias": inits.get("class_bias", np.zeros(8, dtype=np.float32)),
    }
    return P, 1e-5


def forward_v54_head(emb: np.ndarray, hw: Tuple[Dict[str, np.ndarray], float]) -> np.ndarray:
    P, eps = hw
    z, _ = _np_head_forward(emb.astype(np.float32), P, eps)
    return z


def apply_adversarial(rgb128: np.ndarray, kind: int) -> np.ndarray:
    """8 diverse adversarial evasion transforms (including new sepia/blur/rotate/crop)."""
    if kind == 0:  # grayscale_3ch
        g = cv2.cvtColor(rgb128, cv2.COLOR_RGB2GRAY)
        return np.stack([g, g, g], axis=-1)
    elif kind == 1:  # low_light_dark
        f = np.clip(rgb128.astype(np.float32) / 255.0, 0.0, 1.0)
        return np.clip(((f ** 2.2) * 0.42) * 255.0, 0, 255).astype(np.uint8)
    elif kind == 2:  # collage_2x2
        q = cv2.resize(rgb128, (64, 64), interpolation=cv2.INTER_AREA)
        out = np.zeros((128, 128, 3), dtype=np.uint8)
        out[:64, :64] = q
        out[:64, 64:] = q[:, ::-1]
        out[64:, :64] = q[::-1, :]
        out[64:, 64:] = q
        return out
    elif kind == 3:  # hue_shift_blue_tint
        f = rgb128.astype(np.float32)
        f[:, :, 0] *= 0.65
        f[:, :, 1] *= 0.85
        f[:, :, 2] = np.clip(f[:, :, 2] * 1.25 + 15.0, 0, 255)
        return np.clip(f, 0, 255).astype(np.uint8)
    elif kind == 4:  # color_invert_negative
        return (255 - rgb128).astype(np.uint8)
    elif kind == 5:  # jpeg_q15_heavy + mild blur
        ok, enc = cv2.imencode(".jpg", cv2.cvtColor(rgb128, cv2.COLOR_RGB2BGR), [int(cv2.IMWRITE_JPEG_QUALITY), 15])
        if ok:
            dec = cv2.imdecode(enc, cv2.IMREAD_COLOR)
            if dec is not None:
                return cv2.GaussianBlur(cv2.cvtColor(dec, cv2.COLOR_BGR2RGB), (3, 3), 0)
        return cv2.GaussianBlur(rgb128, (3, 3), 0)
    elif kind == 6:  # sepia_warm_skin_trap
        f = rgb128.astype(np.float32)
        r = np.clip(f[:, :, 0] * 0.393 + f[:, :, 1] * 0.769 + f[:, :, 2] * 0.189, 0, 255)
        g = np.clip(f[:, :, 0] * 0.349 + f[:, :, 1] * 0.686 + f[:, :, 2] * 0.168, 0, 255)
        b = np.clip(f[:, :, 0] * 0.272 + f[:, :, 1] * 0.534 + f[:, :, 2] * 0.131, 0, 255)
        return np.stack([r, g, b], axis=-1).astype(np.uint8)
    else:  # center_crop_zoom + rotate90
        c = rgb128[20:108, 20:108]
        return cv2.rotate(cv2.resize(c, (128, 128), interpolation=cv2.INTER_LINEAR), cv2.ROTATE_90_CLOCKWISE)


def diagnose_image_pixels(rgb128: np.ndarray) -> Tuple[float, float, float, float, float]:
    """Returns (skin_ratio, brightness, contrast, sharpness_norm, is_gray)."""
    ycrcb = cv2.cvtColor(rgb128, cv2.COLOR_RGB2YCrCb)
    cr = ycrcb[:, :, 1]
    cb = ycrcb[:, :, 2]
    skin = (cr >= 133) & (cr <= 173) & (cb >= 77) & (cb <= 127)
    skin_ratio = float(skin.mean())
    gray = cv2.cvtColor(rgb128, cv2.COLOR_RGB2GRAY)
    brightness = float(gray.mean() / 255.0)
    contrast = float(gray.std() / 128.0)
    lap = float(cv2.Laplacian(gray, cv2.CV_32F).var())
    sharpness = float(min(lap / 1000.0, 1.0))
    rg_diff = float(np.abs(rgb128[:, :, 0].astype(np.int16) - rgb128[:, :, 1].astype(np.int16)).mean())
    gb_diff = float(np.abs(rgb128[:, :, 1].astype(np.int16) - rgb128[:, :, 2].astype(np.int16)).mean())
    is_gray = 1.0 if (rg_diff < 2.0 and gb_diff < 2.0) else 0.0
    return skin_ratio, brightness, contrast, sharpness, is_gray


def decode_and_prep(args: Tuple[int, bytes, str, int]):
    idx, raw, cat, is_human = args
    bgr = cv2.imdecode(np.frombuffer(raw, dtype=np.uint8), cv2.IMREAD_COLOR)
    if bgr is None or bgr.shape[0] < 16 or bgr.shape[1] < 16:
        return None
    rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
    rgb128 = cv2.resize(rgb, (128, 128), interpolation=cv2.INTER_AREA)
    diag = diagnose_image_pixels(rgb128)
    # Quarantine completely blank/flat corrupt images (contrast < 0.015)
    if diag[2] < 0.015:
        return None
    adv_kind = idx % 8
    adv128 = apply_adversarial(rgb128, adv_kind)
    x_clean = (rgb128.transpose(2, 0, 1).astype(np.float32) * (1.0 / 255.0))
    x_adv = (adv128.transpose(2, 0, 1).astype(np.float32) * (1.0 / 255.0))
    return (idx, x_clean, x_adv, adv_kind, is_human, cat, diag)


def download_archive(url: str, dst: Path) -> None:
    import subprocess
    print(f"  Downloading/resuming {url} -> {dst.name}...", flush=True)
    t0 = time.perf_counter()
    # Check remote Content-Length first so already-complete files skip curl -C - (HTTP 416)
    try:
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=15) as r:
            cl = int(r.headers.get("Content-Length", "0"))
        if cl > 0 and dst.exists() and dst.stat().st_size == cl:
            print(f"  Already complete: {dst.name} ({cl/1e6:.1f} MB)", flush=True)
            return
    except Exception:
        pass
    cmd = ["curl", "-fSL", "--retry", "4", "--retry-delay", "2", "-C", "-", "-A", UA, "-o", str(dst), url]
    subprocess.run(cmd, check=True)
    print(f"  Verified {dst.name}: {dst.stat().st_size/1e6:.1f} MB in {time.perf_counter()-t0:.1f}s", flush=True)


def extract_corpus(name: str, max_images: int = 0) -> None:
    cfg = CORPORA[name]
    out_npz = SHARDS_DIR / f"diagnosed_{name}.npz"
    out_json = SHARDS_DIR / f"diagnosed_{name}_audit.json"
    if out_npz.exists() and out_json.exists():
        print(f"[{name}] Already extracted & diagnosed at {out_npz.name}, skipping.", flush=True)
        return

    t0 = time.perf_counter()
    arc_path = TMP_DL / cfg["filename"]
    download_archive(cfg["url"], arc_path)

    print(f"[{name}] Reading members from {arc_path.name}...", flush=True)
    items: List[Tuple[int, bytes, str, int]] = []
    with tarfile.open(arc_path, cfg["mode"]) as tf:
        idx = 0
        for m in tf:
            if not m.isfile():
                continue
            low = m.name.lower()
            if not low.endswith((".jpg", ".jpeg", ".png")):
                continue
            if "/._" in m.name or "__MACOSX" in m.name:
                continue
            parts = m.name.strip("/").split("/")
            cat = parts[-2] if len(parts) >= 2 else name
            is_h = 0
            if name == "caltech256":
                clow = cat.lower()
                if any(kw in clow for kw in CALTECH256_HUMAN_KEYWORDS):
                    is_h = 1
            fobj = tf.extractfile(m)
            if fobj is None:
                continue
            items.append((idx, fobj.read(), cat, is_h))
            idx += 1
            if max_images > 0 and idx >= max_images:
                break

    print(f"[{name}] Loaded {len(items)} raw files in {time.perf_counter()-t0:.1f}s. Running per-image diagnosis + ONNX feature extraction...", flush=True)

    so = ort.SessionOptions()
    so.intra_op_num_threads = 2
    so.inter_op_num_threads = 1
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    sess = ort.InferenceSession(str(DUAL_EXT), sess_options=so, providers=["CPUExecutionProvider"])
    in_name = sess.get_inputs()[0].name
    hw54 = load_v54_head_weights()

    embs_c, embs_a = [], []
    logs_c, logs_a = [], []
    adv_kinds, is_humans, diag_feats, v54_risky_c, v54_risky_a, diag_codes = [], [], [], [], [], []
    cat_stats: Dict[str, Dict[str, float]] = {}
    quarantined = 0

    BATCH = 64
    t_ext = time.perf_counter()
    with ThreadPoolExecutor(max_workers=2) as pool:
        for off in range(0, len(items), BATCH):
            chunk = items[off : off + BATCH]
            results = list(pool.map(decode_and_prep, chunk))
            valid = [r for r in results if r is not None]
            quarantined += len(chunk) - len(valid)
            if not valid:
                continue

            xc = np.stack([r[1] for r in valid], axis=0)
            xa = np.stack([r[2] for r in valid], axis=0)
            lc, ec = sess.run(None, {in_name: xc})
            la, ea = sess.run(None, {in_name: xa})

            # Live v5.4 diagnosis on EVERY image!
            l54c = forward_v54_head(ec, hw54)
            l54a = forward_v54_head(ea, hw54)
            p54c = softmax(l54c)
            p54a = softmax(l54a)
            r54c = p54c[:, 5] + p54c[:, 6] + p54c[:, 7]
            r54a = p54a[:, 5] + p54a[:, 6] + p54a[:, 7]

            embs_c.append(ec.astype(np.float16))
            embs_a.append(ea.astype(np.float16))
            logs_c.append(lc.astype(np.float32))
            logs_a.append(la.astype(np.float32))

            for i, r in enumerate(valid):
                _, _, _, ak, ih, cat, dfeat = r
                rc = float(r54c[i])
                ra = float(r54a[i])
                # Per-image diagnostic code:
                # 0=CLEAN_NH_EASY, 1=BORDERLINE_WARM_NH, 2=HARD_NEG_FP_NH, 3=HUMAN_CLEAN, 4=HUMAN_HARD_ADV
                if ih == 1:
                    code = 4 if (rc >= 0.40 and ra < 0.40) else 3
                else:
                    if rc >= 0.40 or ra >= 0.45:
                        code = 2  # HARD_NEG_FP (top priority for training!)
                    elif rc >= 0.22 or dfeat[0] >= 0.25:
                        code = 1  # BORDERLINE_WARM (skin-like tone or elevated risky)
                    else:
                        code = 0  # CLEAN_NH_EASY
                adv_kinds.append(ak)
                is_humans.append(ih)
                diag_feats.append(dfeat)
                v54_risky_c.append(rc)
                v54_risky_a.append(ra)
                diag_codes.append(code)

                st = cat_stats.setdefault(cat, {"n": 0, "fp_t4_v54": 0, "sum_skin": 0.0, "is_human": ih})
                st["n"] += 1
                if rc >= 0.40:
                    st["fp_t4_v54"] += 1
                st["sum_skin"] += dfeat[0]

            if (off // BATCH) % 50 == 0 and off > 0:
                rate = (off * 2) / max(0.1, time.perf_counter() - t_ext)
                print(f"  [{name}] {off}/{len(items)} imgs diagnosed ({rate:.1f} views/s)...", flush=True)

    E_c = np.concatenate(embs_c, axis=0)
    E_a = np.concatenate(embs_a, axis=0)
    L_c = np.concatenate(logs_c, axis=0)
    L_a = np.concatenate(logs_a, axis=0)
    AK = np.array(adv_kinds, dtype=np.int8)
    IH = np.array(is_humans, dtype=np.int8)
    DF = np.array(diag_feats, dtype=np.float32)
    R54C = np.array(v54_risky_c, dtype=np.float32)
    R54A = np.array(v54_risky_a, dtype=np.float32)
    DC = np.array(diag_codes, dtype=np.int8)

    np.savez_compressed(
        out_npz,
        emb_clean=E_c,
        emb_adv=E_a,
        log_clean=L_c,
        log_adv=L_a,
        adv_kind=AK,
        is_human=IH,
        diag_feats=DF,
        v54_risky_clean=R54C,
        v54_risky_adv=R54A,
        diag_code=DC,
    )

    # Top hardest categories summary
    hard_cats = sorted(
        [
            {
                "category": k,
                "count": int(v["n"]),
                "is_human": int(v["is_human"]),
                "v54_t4_fp_pct": round(100.0 * v["fp_t4_v54"] / max(1, v["n"]), 2),
                "mean_skin_ratio": round(v["sum_skin"] / max(1, v["n"]), 3),
            }
            for k, v in cat_stats.items()
        ],
        key=lambda x: (-x["v54_t4_fp_pct"], -x["count"]),
    )

    audit = {
        "corpus": name,
        "total_raw": len(items),
        "valid_diagnosed": int(len(DC)),
        "quarantined_corrupt_or_blank": int(quarantined),
        "human_count": int(IH.sum()),
        "non_human_count": int((IH == 0).sum()),
        "diagnostic_breakdown": {
            "CLEAN_NH_EASY": int((DC == 0).sum()),
            "BORDERLINE_WARM_NH": int((DC == 1).sum()),
            "HARD_NEG_FP_NH": int((DC == 2).sum()),
            "HUMAN_CLEAN": int((DC == 3).sum()),
            "HUMAN_HARD_ADV": int((DC == 4).sum()),
        },
        "v54_clean_t4_rate_nonhuman_pct": round(100.0 * float(((R54C >= 0.40) & (IH == 0)).sum()) / max(1, int((IH == 0).sum())), 2),
        "top_15_hardest_categories": hard_cats[:15],
        "shard_size_mb": round(out_npz.stat().st_size / (1024 * 1024), 2),
        "elapsed_sec": round(time.perf_counter() - t0, 1),
    }
    out_json.write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[{name}] DONE: {audit['valid_diagnosed']} diagnosed ({audit['shard_size_mb']} MB) in {audit['elapsed_sec']}s | breakdown={audit['diagnostic_breakdown']}", flush=True)

    # Free disk space immediately after shard is safely written!
    if arc_path.exists():
        arc_path.unlink()
        print(f"[{name}] Cleaned up raw archive {arc_path.name} to preserve VM disk space.", flush=True)
    del items, embs_c, embs_a, logs_c, logs_a
    gc.collect()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpora", nargs="+", default=["dtd", "flowers102"])
    args = ap.parse_args()
    for c in args.corpora:
        extract_corpus(c)
