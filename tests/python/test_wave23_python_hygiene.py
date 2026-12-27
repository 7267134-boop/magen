"""SCR-20261226-23 (LOW-65): Unit tests for Wave 23 Python hygiene & pigeonhole clustering exactness."""
from __future__ import annotations

import random
import tempfile
from pathlib import Path

from magen_annotator.dataset_store_v4_2 import EightClassDatasetStore, PHASH_LEAKAGE_HAMMING, hamming64


def test_recompute_clusters_matches_bruteforce_exact():
    rng = random.Random(20261226)
    base_hashes = [rng.getrandbits(64) for _ in range(40)]
    items = []
    # Mix exact duplicates, near-duplicates (Hamming 1..8), boundary (Hamming 9), and random hashes.
    for idx, h in enumerate(base_hashes):
        items.append((f"img_{idx}_a.png", f"sha_{idx}_a", f"grp_{idx}", f"{h:016x}"))
        if idx < 15:
            # Flip (idx % 8) + 1 distinct bits => Hamming 1..8 (MUST merge)
            bits = rng.sample(range(64), (idx % 8) + 1)
            nh = h
            for b in bits:
                nh ^= 1 << b
            assert hamming64(h, nh) <= PHASH_LEAKAGE_HAMMING
            items.append((f"img_{idx}_near.png", f"sha_{idx}_n", f"grp_n_{idx}", f"{nh:016x}"))
        if idx == 16:
            # Flip 9 bits => Hamming 9 (MUST NOT merge by pHash alone)
            bits = rng.sample(range(64), 9)
            fh = h
            for b in bits:
                fh ^= 1 << b
            assert hamming64(h, fh) == 9
            items.append((f"img_{idx}_far.png", f"sha_{idx}_f", f"grp_f_{idx}", f"{fh:016x}"))
    # Shared source_group_id and shared sha256 cases
    items.append(("dup_sha.png", "sha_0_a", "grp_dup_sha", f"{rng.getrandbits(64):016x}"))
    items.append(("dup_grp.png", "sha_dup_grp", "grp_1", f"{rng.getrandbits(64):016x}"))

    with tempfile.TemporaryDirectory() as tmp:
        store = EightClassDatasetStore(Path(tmp) / "test.sqlite")
        try:
            for path, sha, grp, ph in items:
                store.conn.execute(
                    "INSERT INTO samples (path, sha256, phash_64, source_group_id, split, updated_at_utc) VALUES (?, ?, ?, ?, 'unassigned', '2026-12-26T00:00:00+00:00')",
                    (path, sha, ph, grp),
                )
            store.conn.commit()
            clusters = store.recompute_clusters()
        finally:
            store.conn.close()

    # Brute-force reference equivalence check (same connected components)
    n = len(items)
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

    for i in range(n):
        for j in range(i + 1, n):
            if (
                items[i][1] == items[j][1]
                or items[i][2] == items[j][2]
                or hamming64(int(items[i][3], 16), int(items[j][3], 16)) <= PHASH_LEAKAGE_HAMMING
            ):
                union(i, j)

    # Row IDs are 1..n in insertion order
    by_fast: dict[str, set[int]] = {}
    by_bf: dict[int, set[int]] = {}
    for i in range(n):
        by_fast.setdefault(clusters[i + 1], set()).add(i + 1)
        by_bf.setdefault(find(i), set()).add(i + 1)

    assert sorted(sorted(v) for v in by_fast.values()) == sorted(sorted(v) for v in by_bf.values())


def test_training_scripts_no_os_exit_and_clean_caltech_cats():
    repo_root = Path(__file__).resolve().parents[2]
    for rel in (
        "tools/train_vision_v5_targeted.py",
        "tools/vision_v5_cpu_extract_shards.py",
        "tools/vision_v5_cpu_quantize_and_qa.py",
        "tools/vision_v5_cpu_train_balanced.py",
        "tools/vision_v5_cpu_train_head.py",
    ):
        txt = (repo_root / rel).read_text(encoding="utf-8")
        assert "os._exit(" not in txt, f"Found os._exit( in {rel}"

    corpora = (repo_root / "training/vision/v5_cpu/extract_diagnosed_corpora.py").read_text(encoding="utf-8")
    assert '"026.cake"' not in corpora
    assert '"014.blimp"' not in corpora
