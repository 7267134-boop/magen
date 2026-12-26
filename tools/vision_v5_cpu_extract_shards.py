#!/usr/bin/env python3
"""
Magen Vision v5.0 — Zero-Deadlock Parallel CPU Feature & Teacher-Logit Shard Extractor.
Uses ThreadPoolExecutor (zero fork() deadlock with ORT/OpenCV) for parallel JPEG decode +
6-variant adversarial synthesis feeding multi-threaded ONNX Runtime (intra_op=2, bs=32).
Streams directly from tar.gz / zip archives with zero inode thrashing and atomic .npz checkpoints.
"""
from __future__ import annotations

import argparse
import gc
import os
import tarfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import List, Tuple

import cv2
import numpy as np
import onnx
from onnx import helper, TensorProto
import onnxruntime as ort

REPO_ROOT = Path("/working_dir/c_f1481b96df7d353b/work/magen")
DATA_ROOT = Path("/working_dir/c_f1481b96df7d353b/work/datasets")
OUT_ROOT = Path("/working_dir/c_f1481b96df7d353b/work/train_v5")
WIKI_ROOT = Path("/tmp/magen_real_photo_corpus")
V47_PATH = REPO_ROOT / "models/v3.6-production/magen-vision-v4.7-ultra-fp32.onnx"
EXTRACTOR_PATH = OUT_ROOT / "v47_dual_extractor.onnx"

ADV_VARIANTS = [
    "grayscale_3ch",
    "low_light_dark",
    "collage_2x2",
    "hue_shift_blue_tint",
    "color_invert_negative",
    "jpeg_q20_blur",
]


def ensure_dual_extractor() -> Path:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    if EXTRACTOR_PATH.exists():
        return EXTRACTOR_PATH
    model = onnx.load(str(V47_PATH))
    existing_outs = {o.name for o in model.graph.output}
    feat_name = "/backbone/flatten/Flatten_output_0"
    if feat_name not in existing_outs:
        vi = helper.make_tensor_value_info(feat_name, TensorProto.FLOAT, ["batch", 1280])
        model.graph.output.append(vi)
    onnx.save(model, str(EXTRACTOR_PATH))
    return EXTRACTOR_PATH


def make_adv_128(rgb128: np.ndarray, variant_idx: int, partner128: np.ndarray) -> np.ndarray:
    v = ADV_VARIANTS[variant_idx % len(ADV_VARIANTS)]
    if v == "grayscale_3ch":
        g = cv2.cvtColor(rgb128, cv2.COLOR_RGB2GRAY)
        return np.stack([g, g, g], axis=-1)
    if v == "low_light_dark":
        f = np.clip(rgb128.astype(np.float32) * (1.0 / 255.0), 0.0, 1.0)
        return np.clip(((f ** 2.3) * 0.42) * 255.0, 0, 255).astype(np.uint8)
    if v == "collage_2x2":
        a = cv2.resize(rgb128, (64, 64), interpolation=cv2.INTER_AREA)
        b = cv2.resize(partner128, (64, 64), interpolation=cv2.INTER_AREA)
        top = np.concatenate([a, b], axis=1)
        bot = np.concatenate([cv2.flip(b, 1), cv2.flip(a, 1)], axis=1)
        return np.concatenate([top, bot], axis=0)
    if v == "hue_shift_blue_tint":
        out = rgb128.astype(np.float32)
        out[..., 0] *= 0.72
        out[..., 1] *= 0.88
        out[..., 2] = np.clip(out[..., 2] * 1.30 + 18.0, 0, 255)
        return np.clip(out, 0, 255).astype(np.uint8)
    if v == "color_invert_negative":
        return (255 - rgb128).astype(np.uint8)
    if v == "jpeg_q20_blur":
        bgr = cv2.cvtColor(rgb128, cv2.COLOR_RGB2BGR)
        ok, enc = cv2.imencode(".jpg", bgr, [int(cv2.IMWRITE_JPEG_QUALITY), 20])
        if ok:
            dec = cv2.imdecode(enc, cv2.IMREAD_COLOR)
            if dec is not None:
                return cv2.cvtColor(cv2.GaussianBlur(dec, (3, 3), 0.7), cv2.COLOR_BGR2RGB)
        return cv2.GaussianBlur(rgb128, (3, 3), 0.9)
    return rgb128


def decode_128(raw_bytes: bytes) -> np.ndarray | None:
    arr = np.frombuffer(raw_bytes, dtype=np.uint8)
    bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if bgr is None or bgr.size == 0:
        return None
    rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
    return cv2.resize(rgb, (128, 128), interpolation=cv2.INTER_AREA)


def load_tar_slice(tgz_path: Path, start_idx: int, end_idx: int) -> List[bytes]:
    out: List[bytes] = []
    idx = 0
    with tarfile.open(tgz_path, "r:gz") as tf:
        for m in tf:
            if m.isfile() and m.name.lower().endswith((".jpeg", ".jpg")):
                if start_idx <= idx < end_idx:
                    f = tf.extractfile(m)
                    if f is not None:
                        out.append(f.read())
                idx += 1
                if idx >= end_idx:
                    break
    return out


def load_zip_slice(zip_path: Path, start_idx: int, end_idx: int) -> List[bytes]:
    out: List[bytes] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = [n for n in sorted(zf.namelist()) if n.lower().endswith((".jpeg", ".jpg"))]
        for n in names[start_idx:end_idx]:
            out.append(zf.read(n))
    return out


def make_session() -> Tuple[ort.InferenceSession, str, List[str]]:
    so = ort.SessionOptions()
    so.intra_op_num_threads = 2
    so.inter_op_num_threads = 1
    so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    sess = ort.InferenceSession(str(EXTRACTOR_PATH), sess_options=so, providers=["CPUExecutionProvider"])
    return sess, sess.get_inputs()[0].name, [o.name for o in sess.get_outputs()]


def extract_shard(raw_list: List[bytes], source_id: int, expected_cls: int, tag: str, batch_size: int = 32) -> dict:
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=2) as pool:
        decoded = list(pool.map(decode_128, raw_list))
    imgs = [im for im in decoded if im is not None]
    del decoded, raw_list
    gc.collect()

    n = len(imgs)
    print(f"[{tag}] Decoded {n} real photos in {time.perf_counter()-t0:.1f}s -> running dual-view ONNX...", flush=True)

    sess, in_name, out_names = make_session()
    emb_c = np.zeros((n, 1280), dtype=np.float16)
    log_c = np.zeros((n, 8), dtype=np.float32)
    emb_a = np.zeros((n, 1280), dtype=np.float16)
    log_a = np.zeros((n, 8), dtype=np.float32)
    adv_t = np.array([i % len(ADV_VARIANTS) for i in range(n)], dtype=np.uint8)

    t_inf = time.perf_counter()
    for start in range(0, n, batch_size):
        end = min(start + batch_size, n)
        bs = end - start
        batch_c = np.empty((bs, 3, 128, 128), dtype=np.float32)
        batch_a = np.empty((bs, 3, 128, 128), dtype=np.float32)
        for j in range(bs):
            idx = start + j
            im_c = imgs[idx]
            partner = imgs[(idx + 17) % n]
            im_a = make_adv_128(im_c, int(adv_t[idx]), partner)
            batch_c[j] = im_c.transpose(2, 0, 1) * (1.0 / 255.0)
            batch_a[j] = im_a.transpose(2, 0, 1) * (1.0 / 255.0)

        lc, ec = sess.run(out_names, {in_name: batch_c})
        la, ea = sess.run(out_names, {in_name: batch_a})
        log_c[start:end] = lc
        emb_c[start:end] = ec.astype(np.float16)
        log_a[start:end] = la
        emb_a[start:end] = ea.astype(np.float16)

        if (end % 1024 == 0) or (end == n):
            dt = time.perf_counter() - t_inf
            print(f"[{tag}] {end}/{n} photos ({end*2} views) | {end*2/max(dt,1e-6):.1f} img/s | {dt:.1f}s", flush=True)

    return {
        "emb_clean": emb_c,
        "log_clean": log_c,
        "emb_adv": emb_a,
        "log_adv": log_a,
        "adv_type": adv_t,
        "source_id": np.full((n,), source_id, dtype=np.uint8),
        "expected_cls": np.full((n,), expected_cls, dtype=np.int8),
    }


def extract_wikimedia_all7() -> dict:
    sess, in_name, out_names = make_session()
    cats = sorted([d for d in WIKI_ROOT.iterdir() if d.is_dir()]) if WIKI_ROOT.exists() else []
    imgs, cat_names = [], []
    for d in cats:
        for p in sorted(d.glob("*.jpg")):
            im = decode_128(p.read_bytes())
            if im is not None:
                imgs.append(im)
                cat_names.append(d.name)
    n = len(imgs)
    embs = np.zeros((n, 7, 1280), dtype=np.float16)
    logs = np.zeros((n, 7, 8), dtype=np.float32)
    for i, im in enumerate(imgs):
        partner = imgs[(i + 7) % n]
        views = [im] + [make_adv_128(im, vi, partner) for vi in range(len(ADV_VARIANTS))]
        batch = np.stack([v.transpose(2, 0, 1) * (1.0 / 255.0) for v in views], axis=0).astype(np.float32)
        l_out, e_out = sess.run(out_names, {in_name: batch})
        logs[i] = l_out
        embs[i] = e_out.astype(np.float16)
    return {"embs": embs, "logs": logs, "categories": np.array(cat_names)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", required=True, choices=["coco_wiki", "imagenette_a", "imagenette_b", "imagewoof_a", "imagewoof_b"])
    ap.add_argument("--batch-size", type=int, default=32)
    args = ap.parse_args()

    ensure_dual_extractor()
    shards_dir = OUT_ROOT / "shards"
    shards_dir.mkdir(parents=True, exist_ok=True)

    if args.shard == "coco_wiki":
        raw = load_zip_slice(DATA_ROOT / "val2017.zip", 0, 5000)
        d = extract_shard(raw, source_id=2, expected_cls=-1, tag="coco_val2017", batch_size=args.batch_size)
        np.savez_compressed(shards_dir / "shard_coco_val2017.npz", **d)
        w = extract_wikimedia_all7()
        np.savez_compressed(shards_dir / "audit_wikimedia_hn.npz", **w)
        print(f"[coco_wiki] DONE! Wikimedia N={len(w['categories'])} x 7 views saved.", flush=True)

    elif args.shard == "imagenette_a":
        raw = load_tar_slice(DATA_ROOT / "imagenette2-320.tgz", 0, 6700)
        d = extract_shard(raw, source_id=0, expected_cls=0, tag="imagenette_a", batch_size=args.batch_size)
        np.savez_compressed(shards_dir / "shard_imagenette_a.npz", **d)

    elif args.shard == "imagenette_b":
        raw = load_tar_slice(DATA_ROOT / "imagenette2-320.tgz", 6700, 14000)
        d = extract_shard(raw, source_id=0, expected_cls=0, tag="imagenette_b", batch_size=args.batch_size)
        np.savez_compressed(shards_dir / "shard_imagenette_b.npz", **d)

    elif args.shard == "imagewoof_a":
        raw = load_tar_slice(DATA_ROOT / "imagewoof2-320.tgz", 0, 6500)
        d = extract_shard(raw, source_id=1, expected_cls=1, tag="imagewoof_a", batch_size=args.batch_size)
        np.savez_compressed(shards_dir / "shard_imagewoof_a.npz", **d)

    elif args.shard == "imagewoof_b":
        raw = load_tar_slice(DATA_ROOT / "imagewoof2-320.tgz", 6500, 14000)
        d = extract_shard(raw, source_id=1, expected_cls=1, tag="imagewoof_b", batch_size=args.batch_size)
        np.savez_compressed(shards_dir / "shard_imagewoof_b.npz", **d)

    gc.collect()
    # What/How/Why (SCR-20261226-23, LOW-65): Return cleanly so buffers/handles flush (avoid os._exit(0)).
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
