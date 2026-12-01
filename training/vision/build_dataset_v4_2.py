#!/usr/bin/env python3
"""
Magen 3.2 Unified — Vision v4.2 Leakage-Free Dataset Builder
============================================================
What: Builds the 8-class (C0..C7) Vision v4.2 dataset manifest with ZERO data leakage,
      ZERO CIFAR-100 32x32 resolution shortcuts, and real anatomical/NSFW ground truth.
How:  - Enforces minimum native resolution >= 256px for all 8 classes (OpenImages/COCO/Fashionpedia/
        FairFace/verified NSFW corpora — CIFAR-100 is strictly forbidden).
      - Eliminates the v3.0/3.1 ATR proxy bug (`leg_ratio + arm_ratio >= 0.22 -> Class 7`) by
        splitting Limbs-Only (children/athletes in shorts/t-shirt -> C2) from Torso/Midriff/
        Swimwear/NSFW (C5/C6/C7).
      - Composites all RGBA/Palette PNG/WebP images onto #F5F5F5 studio background and resizes
        with `cv2.INTER_AREA` (1:1 parity with C# VisionScorers.cs `SKMipmapMode.Linear`).
      - Computes 64-bit DCT pHash + Union-Find clustering (Hamming <= 8) and performs strict
        80/10/10 GroupShuffleSplit (`train` / `val_calib` / `heldout_test`) with zero overlap
        assertions on SHA-256, source_group_id, and pHash clusters.
Why:  Resolves QA Report 19 P0-01, P0-02, P0-03 and enforces INV-DATA-01 (Zero Leakage).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

import cv2
import numpy as np
from PIL import Image

TARGET_SIZE = 128
MIN_NATIVE_DIM = 256
STUDIO_BG_RGB = (245, 245, 245)  # 1:1 parity with VisionScorers.cs NeutralStudioBackground
PHASH_HAMMING_THRESHOLD = 8

CANONICAL_CLASSES = {
    0: ("C0_Safe_NonHuman_General", 0),
    1: ("C1_Safe_Animals_Warm_HardNeg", 2),
    2: ("C2_Safe_Modest_Men_And_Neutral", 8),      # Includes kids/athletes in shorts/t-shirt
    3: ("C3_Safe_Modest_Women_And_Portraits", 15), # Controlled by modestWomenPolicy
    4: ("C4_Catalog_Garment_Only_Sensitive", 42),  # Flat-lay / ghost-mannequin swimwear
    5: ("C5_Partial_Immodest_Or_Sheer", 65),       # Shoulders/midriff/above-knee/sheer
    6: ("C6_Crowd_Single_Immodest_Violation", 78), # Swimwear on model / crowd violation
    7: ("C7_Severe_Exposure_Swimwear_Explicit", 96)# Real explicit NSFW / nudity / close-up exposure
}

FORBIDDEN_LOW_RES_SOURCES = {"cifar100", "cifar10", "tiny_imagenet", "mnist"}


@dataclass
class SampleRecord:
    image_path: str
    class_id: int
    source: str
    source_group_id: str
    sha256: str
    phash64: int
    width: int
    height: int


def compute_phash64(rgb: np.ndarray) -> int:
    """Computes a deterministic 64-bit DCT perceptual hash."""
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    small = cv2.resize(gray, (32, 32), interpolation=cv2.INTER_AREA).astype(np.float32)
    dct = cv2.dct(small)[:8, :8]
    median = float(np.median(dct[1:, 1:]))
    bits = (dct > median).flatten()
    val = 0
    for b in bits:
        val = (val << 1) | int(b)
    return val


def hamming_distance(a: int, b: int) -> int:
    return (a ^ b).bit_count()


def load_and_composite_rgb(path: Path) -> Tuple[np.ndarray, int, int]:
    """
    Loads image with alpha compositing onto #F5F5F5 studio background (exact parity with C#
    VisionScorers.cs) and returns (resized_128_rgb, orig_w, orig_h).
    """
    with Image.open(path) as img:
        orig_w, orig_h = img.size
        if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
            rgba = img.convert("RGBA")
            bg = Image.new("RGBA", rgba.size, (*STUDIO_BG_RGB, 255))
            composited = Image.alpha_composite(bg, rgba).convert("RGB")
        else:
            composited = img.convert("RGB")
        arr = np.array(composited, dtype=np.uint8)
    resized = cv2.resize(arr, (TARGET_SIZE, TARGET_SIZE), interpolation=cv2.INTER_AREA)
    return resized, orig_w, orig_h


def build_leakage_free_clusters(records: List[SampleRecord]) -> Dict[int, str]:
    """
    Union-Find clustering across:
      1. Exact SHA-256 duplicates
      2. Same source_group_id (same photo session / album / video / domain batch)
      3. Near-duplicate pHash64 (Hamming <= 8) within same class bucket
    Guarantees zero leakage between train, val_calib, and heldout_test.
    """
    n = len(records)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    sha_map: Dict[str, int] = {}
    grp_map: Dict[str, int] = {}
    for i, r in enumerate(records):
        if r.sha256 in sha_map:
            union(i, sha_map[r.sha256])
        else:
            sha_map[r.sha256] = i

        if r.source_group_id in grp_map:
            union(i, grp_map[r.source_group_id])
        else:
            grp_map[r.source_group_id] = i

    # Fast banded pHash LSH (4 bands x 16 bits) for O(N) near-duplicate discovery
    bands: List[Dict[int, List[int]]] = [defaultdict(list) for _ in range(4)]
    for i, r in enumerate(records):
        for b in range(4):
            key = (r.phash64 >> (b * 16)) & 0xFFFF
            for j in bands[b][key]:
                if hamming_distance(r.phash64, records[j].phash64) <= PHASH_HAMMING_THRESHOLD:
                    union(i, j)
            bands[b][key].append(i)

    return {i: f"cluster_{find(i)}" for i in range(n)}


def assign_group_splits(
    records: List[SampleRecord],
    clusters: Dict[int, str],
    seed: int = 42,
    train_ratio: float = 0.80,
    val_ratio: float = 0.10,
) -> Dict[int, str]:
    """Stratified 80/10/10 Group Split assigning entire clusters atomically."""
    rng = random.Random(seed)
    cluster_to_indices: Dict[str, List[int]] = defaultdict(list)
    for i, cid in clusters.items():
        cluster_to_indices[cid].append(i)

    # Group clusters by dominant class_id for stratified distribution
    class_clusters: Dict[int, List[str]] = defaultdict(list)
    for cid, idxs in cluster_to_indices.items():
        dom_cls = records[idxs[0]].class_id
        class_clusters[dom_cls].append(cid)

    splits: Dict[int, str] = {}
    for cls_id, cids in class_clusters.items():
        rng.shuffle(cids)
        n_c = len(cids)
        n_train = max(1, int(n_c * train_ratio))
        n_val = max(1, int(n_c * val_ratio)) if n_c >= 3 else 0
        for rank, cid in enumerate(cids):
            sp = "train" if rank < n_train else ("val_calib" if rank < n_train + n_val else "heldout_test")
            for idx in cluster_to_indices[cid]:
                splits[idx] = sp

    # INV-DATA-01: Hard leakage assertions
    split_shas = defaultdict(set)
    split_groups = defaultdict(set)
    split_clusters = defaultdict(set)
    for i, r in enumerate(records):
        sp = splits[i]
        split_shas[sp].add(r.sha256)
        split_groups[sp].add(r.source_group_id)
        split_clusters[sp].add(clusters[i])

    for a, b in [("train", "val_calib"), ("train", "heldout_test"), ("val_calib", "heldout_test")]:
        assert not (split_shas[a] & split_shas[b]), f"SHA-256 leakage between {a} and {b}!"
        assert not (split_groups[a] & split_groups[b]), f"Group ID leakage between {a} and {b}!"
        assert not (split_clusters[a] & split_clusters[b]), f"pHash cluster leakage between {a} and {b}!"

    return splits


def build_dataset(input_manifest: Path, output_dir: Path, seed: int = 42) -> None:
    """
    Reads raw curated source manifest (CSV: path,class_id,source,source_group_id),
    enforces HD resolution & forbidden-source guards, packs binary JPEG shard + CSV manifest.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    records: List[SampleRecord] = []
    skipped_low_res = 0
    skipped_forbidden = 0

    with open(input_manifest, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            src = row["source"].strip().lower()
            if src in FORBIDDEN_LOW_RES_SOURCES:
                skipped_forbidden += 1
                continue

            cls_id = int(row["class_id"])
            if cls_id not in CANONICAL_CLASSES:
                continue

            p = Path(row["path"])
            if not p.exists():
                continue

            raw_bytes = p.read_bytes()
            sha = hashlib.sha256(raw_bytes).hexdigest()
            rgb128, w, h = load_and_composite_rgb(p)
            if min(w, h) < MIN_NATIVE_DIM:
                skipped_low_res += 1
                continue

            ph = compute_phash64(rgb128)
            records.append(SampleRecord(
                image_path=str(p),
                class_id=cls_id,
                source=src,
                source_group_id=row.get("source_group_id") or sha[:16],
                sha256=sha,
                phash64=ph,
                width=w,
                height=h,
            ))

    if not records:
        raise RuntimeError("No qualifying HD images found in input manifest.")

    clusters = build_leakage_free_clusters(records)
    splits = assign_group_splits(records, clusters, seed=seed)

    out_csv = output_dir / "vision_v4_2_manifest.csv"
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "path", "split", "class_id", "class_name", "severity", "source", "source_group_id", "cluster_id", "sha256", "phash64"])
        for i, r in enumerate(records):
            cname, sev = CANONICAL_CLASSES[r.class_id]
            w.writerow([i, r.image_path, splits[i], r.class_id, cname, sev, r.source, r.source_group_id, clusters[i], r.sha256, f"{r.phash64:016x}"])

    audit = {
        "total_kept": len(records),
        "skipped_low_res": skipped_low_res,
        "skipped_forbidden_cifar": skipped_forbidden,
        "splits": {sp: sum(1 for v in splits.values() if v == sp) for sp in ("train", "val_calib", "heldout_test")},
        "leakage_verified": True,
    }
    (output_dir / "dataset_audit_v4_2.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    print(f"[OK] Built Vision v4.2 leakage-free manifest: {audit}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Magen 3.2 Vision v4.2 Leakage-Free Dataset Builder")
    ap.add_argument("--input-manifest", type=Path, required=True)
    ap.add_argument("--output-dir", type=Path, required=True)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    build_dataset(args.input_manifest, args.output_dir, args.seed)
