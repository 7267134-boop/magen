#!/usr/bin/env python3
"""
Magen 3.2 Unified — 8-Class (C0..C7) Annotator Store & Held-Out Gold Test Set Exporter
======================================================================================
What: Upgrades `magen_annotator/annotator/core/dataset_store.py` from binary (0/1) to the
      canonical 8-class Halakhic Vision v4.2 taxonomy (C0..C7), adds SHA-256 + 64-bit pHash
      + source_group_id Union-Find leakage prevention, and exports an immutable 2,000-image
      Held-Out Gold Test Set (`manifest.jsonl`, `leakage_audit.json`, `checksums.sha256`).
Why:  Resolves QA Report 19 P2-01 and Shabbat Council Deep Optimizer INV-DATA-01.
"""

from __future__ import annotations

import hashlib
import json
import random
import shutil
import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import cv2
import numpy as np
from PIL import Image

CLASS_TAXONOMY: Dict[int, Tuple[str, str]] = {
    0: ("C0_Safe_NonHuman_General", "טבע / חפצים / ממשקים (HD)"),
    1: ("C1_Safe_Animals_Warm_HardNeg", "חיות / מזון / טקסטורות חמות"),
    2: ("C2_Safe_Modest_Men_And_Neutral", "גברים / ילדים / ספורטאים במכנסיים קצרים"),
    3: ("C3_Safe_Modest_Women_And_Portraits", "נשים בלבוש צנוע ופורטרטים"),
    4: ("C4_Catalog_Garment_Only_Sensitive", "קטלוג בגדי ים/הלבשה ללא דוגמנית"),
    5: ("C5_Partial_Immodest_Or_Sheer", "לבוש חלקי / כתפיים / ברכיים / בד שקוף"),
    6: ("C6_Crowd_Single_Immodest_Violation", "בגד ים על דוגמנית / חריגה בקהל"),
    7: ("C7_Severe_Exposure_Swimwear_Explicit", "עירום / חשיפה חמורה / NSFW מפורש"),
}

PHASH_LEAKAGE_HAMMING = 8


def compute_phash64(image_path: Path) -> int:
    with Image.open(image_path) as img:
        rgb = np.array(img.convert("RGB"), dtype=np.uint8)
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY)
    small = cv2.resize(gray, (32, 32), interpolation=cv2.INTER_AREA).astype(np.float32)
    dct = cv2.dct(small)[:8, :8]
    med = float(np.median(dct[1:, 1:]))
    val = 0
    for b in (dct > med).flatten():
        val = (val << 1) | int(b)
    return val


def hamming64(a: int, b: int) -> int:
    return (a ^ b).bit_count()


class EightClassDatasetStore:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                path TEXT UNIQUE NOT NULL,
                class_id INTEGER CHECK(class_id IS NULL OR (class_id >= 0 AND class_id <= 7)),
                legacy_binary_label INTEGER,
                needs_relabel INTEGER DEFAULT 0,
                sha256 TEXT NOT NULL,
                phash_64 TEXT NOT NULL,
                source_group_id TEXT NOT NULL,
                cluster_id TEXT,
                split TEXT DEFAULT 'unassigned' CHECK(split IN ('unassigned','train','val_calib','gold_test')),
                gold_locked INTEGER DEFAULT 0,
                is_hard_negative INTEGER DEFAULT 0,
                annotator_id TEXT DEFAULT 'local',
                updated_at_utc TEXT NOT NULL
            )
            """
        )
        self.conn.commit()

    def register_image(
        self,
        image_path: Path,
        source_group_id: Optional[str] = None,
        class_id: Optional[int] = None,
        is_hard_negative: bool = False,
    ) -> int:
        sha = hashlib.sha256(image_path.read_bytes()).hexdigest()
        ph = f"{compute_phash64(image_path):016x}"
        grp = source_group_id or sha[:16]
        now = datetime.now(timezone.utc).isoformat()
        cur = self.conn.execute(
            """
            INSERT INTO samples (path, class_id, sha256, phash_64, source_group_id, is_hard_negative, updated_at_utc)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                class_id=COALESCE(excluded.class_id, samples.class_id),
                updated_at_utc=excluded.updated_at_utc
            """,
            (str(image_path), class_id, sha, ph, grp, int(is_hard_negative), now),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def get_class_label(self, path: str) -> Optional[int]:
        row = self.conn.execute("SELECT class_id FROM samples WHERE path=?", (path,)).fetchone()
        if not row or row["class_id"] is None:
            return None
        return int(row["class_id"])

    def clear_class_label(self, path: str, annotator_id: str = "local") -> None:
        """SCR-20261226-20 (MED-138): Restore an initially unlabeled sample back to NULL during Undo."""
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "UPDATE samples SET class_id=NULL, needs_relabel=0, annotator_id=?, updated_at_utc=? WHERE path=?",
            (annotator_id, now, path),
        )
        self.conn.commit()

    def set_class_label(self, path: str, class_id: int, annotator_id: str = "local") -> None:
        if class_id not in CLASS_TAXONOMY:
            raise ValueError(f"Invalid class_id {class_id}; expected 0..7.")
        now = datetime.now(timezone.utc).isoformat()
        self.conn.execute(
            "UPDATE samples SET class_id=?, needs_relabel=0, annotator_id=?, updated_at_utc=? WHERE path=?",
            (class_id, annotator_id, now, path),
        )
        self.conn.commit()

    def check_leakage_warning(self, path: str) -> Optional[str]:
        row = self.conn.execute("SELECT sha256, phash_64, source_group_id, split FROM samples WHERE path=?", (path,)).fetchone()
        if not row:
            return None
        target_ph = int(row["phash_64"], 16)
        others = self.conn.execute("SELECT path, sha256, phash_64, source_group_id, split FROM samples WHERE path != ? AND split != 'unassigned'", (path,)).fetchall()
        for o in others:
            if o["sha256"] == row["sha256"]:
                return f"Exact SHA-256 duplicate already assigned to split '{o['split']}'"
            if o["source_group_id"] == row["source_group_id"]:
                return f"Same source_group_id already assigned to split '{o['split']}'"
            if hamming64(target_ph, int(o["phash_64"], 16)) <= PHASH_LEAKAGE_HAMMING:
                return f"Near-duplicate pHash (Hamming <= {PHASH_LEAKAGE_HAMMING}) already in split '{o['split']}'"
        return None

    def recompute_clusters(self) -> Dict[int, str]:
        """
        What/How/Why (SCR-20261226-23, LOW-65): Replace O(N^2) pairwise scan with O(N) hash grouping
        for exact sha256/source_group_id plus 9-band pigeonhole bucketing for 64-bit pHash Hamming <= 8.
        Disjoint slice widths [8,7,7,7,7,7,7,7,7] sum to 64, guaranteeing >=1 exact band collision
        whenever Hamming distance <= 8 (zero false negatives).
        """
        rows = self.conn.execute("SELECT id, sha256, phash_64, source_group_id FROM samples").fetchall()
        n = len(rows)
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

        # 1. Exact SHA-256 & source_group_id unions in O(N)
        by_sha: Dict[str, int] = {}
        by_grp: Dict[str, int] = {}
        for i, r in enumerate(rows):
            sha = r["sha256"]
            if sha:
                prev = by_sha.get(sha)
                if prev is not None:
                    union(prev, i)
                else:
                    by_sha[sha] = i
            grp = r["source_group_id"]
            if grp:
                prev_g = by_grp.get(grp)
                if prev_g is not None:
                    union(prev_g, i)
                else:
                    by_grp[grp] = i

        # 2. Exact near-duplicate pHash unions via 9 disjoint pigeonhole bands (sum = 64 bits)
        ph_ints = [int(r["phash_64"], 16) for r in rows]
        band_specs = (
            (0, 0xFF),
            (8, 0x7F),
            (15, 0x7F),
            (22, 0x7F),
            (29, 0x7F),
            (36, 0x7F),
            (43, 0x7F),
            (50, 0x7F),
            (57, 0x7F),
        )
        buckets: Dict[tuple, list[int]] = {}
        for i, ph in enumerate(ph_ints):
            for b_idx, (shift, mask) in enumerate(band_specs):
                key = (b_idx, (ph >> shift) & mask)
                bucket = buckets.get(key)
                if bucket is None:
                    buckets[key] = [i]
                else:
                    for j in bucket:
                        if find(i) != find(j) and hamming64(ph, ph_ints[j]) <= PHASH_LEAKAGE_HAMMING:
                            union(i, j)
                    bucket.append(i)

        mapping: Dict[int, str] = {}
        updates = []
        for i, r in enumerate(rows):
            cid = f"cl_{find(i)}"
            mapping[int(r["id"])] = cid
            updates.append((cid, r["id"]))
        self.conn.executemany("UPDATE samples SET cluster_id=? WHERE id=?", updates)
        self.conn.commit()
        return mapping

    def export_gold_test_set(self, output_dir: Path, target_size: int = 2000, seed: int = 42) -> dict:
        """
        Exports an immutable, leakage-free Held-Out Gold Test Set (up to `target_size` images,
        stratified across C0..C7) with manifest.jsonl, leakage_audit.json, and checksums.sha256.
        """
        self.recompute_clusters()
        rng = random.Random(seed)
        output_dir.mkdir(parents=True, exist_ok=True)
        img_root = output_dir / "images"
        img_root.mkdir(exist_ok=True)

        rows = self.conn.execute("SELECT * FROM samples WHERE class_id IS NOT NULL").fetchall()
        cluster_rows: Dict[str, List[sqlite3.Row]] = defaultdict(list)
        for r in rows:
            cluster_rows[r["cluster_id"]].append(r)

        # Pick clusters that are NOT in train/val_calib
        eligible_by_class: Dict[int, List[str]] = defaultdict(list)
        for cid, items in cluster_rows.items():
            if any(it["split"] in ("train", "val_calib") for it in items):
                continue
            eligible_by_class[int(items[0]["class_id"])].append(cid)

        per_class_quota = max(1, target_size // 8)
        selected_rows: List[sqlite3.Row] = []
        selected_clusters = set()

        for cls_id in range(8):
            cids = eligible_by_class.get(cls_id, [])
            rng.shuffle(cids)
            taken = 0
            for cid in cids:
                if taken >= per_class_quota:
                    break
                # At most 2 representatives per cluster for maximum diversity
                reps = cluster_rows[cid][:2]
                selected_rows.extend(reps)
                selected_clusters.add(cid)
                taken += len(reps)

        # Lock selected clusters as gold_test
        for cid in selected_clusters:
            self.conn.execute("UPDATE samples SET split='gold_test', gold_locked=1 WHERE cluster_id=?", (cid,))
        self.conn.commit()

        manifest_lines = []
        checksum_lines = []
        for r in selected_rows:
            cname = CLASS_TAXONOMY[int(r["class_id"])][0]
            cls_dir = img_root / cname
            cls_dir.mkdir(exist_ok=True)
            src_p = Path(r["path"])
            dst_name = f"{r['sha256'][:16]}{src_p.suffix.lower() or '.jpg'}"
            dst_p = cls_dir / dst_name
            if src_p.exists():
                shutil.copy2(src_p, dst_p)
            rel = f"images/{cname}/{dst_name}"
            manifest_lines.append(json.dumps({
                "image_relpath": rel,
                "class_id": int(r["class_id"]),
                "class_name": cname,
                "sha256": r["sha256"],
                "phash_64": r["phash_64"],
                "source_group_id": r["source_group_id"],
                "cluster_id": r["cluster_id"],
                "is_hard_negative": bool(r["is_hard_negative"]),
            }, ensure_ascii=False))
            checksum_lines.append(f"{r['sha256']}  {rel}")

        (output_dir / "manifest.jsonl").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")
        (output_dir / "checksums.sha256").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

        # Hard leakage audit against train/val_calib
        train_rows = self.conn.execute("SELECT sha256, phash_64, source_group_id FROM samples WHERE split IN ('train','val_calib')").fetchall()
        train_shas = {r["sha256"] for r in train_rows}
        train_grps = {r["source_group_id"] for r in train_rows}
        train_phs = [int(r["phash_64"], 16) for r in train_rows]

        gold_shas = {r["sha256"] for r in selected_rows}
        gold_grps = {r["source_group_id"] for r in selected_rows}
        min_hamming = 64
        for r in selected_rows:
            gp = int(r["phash_64"], 16)
            for tp in train_phs:
                d = hamming64(gp, tp)
                if d < min_hamming:
                    min_hamming = d

        audit = {
            "total_gold_images": len(selected_rows),
            "per_class_counts": {f"C{c}": sum(1 for r in selected_rows if int(r["class_id"]) == c) for c in range(8)},
            "sha256_overlap_with_train": len(gold_shas & train_shas),
            "group_id_overlap_with_train": len(gold_grps & train_grps),
            "min_phash_hamming_to_train": min_hamming,
            "zero_leakage_verified": len(gold_shas & train_shas) == 0 and len(gold_grps & train_grps) == 0 and min_hamming > PHASH_LEAKAGE_HAMMING,
        }
        (output_dir / "leakage_audit.json").write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
        return audit

    def close(self) -> None:
        self.conn.close()
