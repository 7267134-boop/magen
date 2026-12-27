"""Wave 20 Annotator SQLite Undo & Golden Parity tests (SCR-20261226-20): MED-138, 140."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "magen_annotator"))


def test_med138_dataset_store_get_and_clear_label_for_undo() -> None:
    from dataset_store_v4_2 import EightClassDatasetStore

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "test.sqlite"
        img_path = str(Path(tmp) / "sample.png")
        store = EightClassDatasetStore(db)
        try:
            now = "2026-12-26T00:00:00Z"
            store.conn.execute(
                "INSERT INTO samples (path, class_id, sha256, phash_64, source_group_id, is_hard_negative, updated_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (img_path, None, "abc123", "0000000000000000", "grp1", 0, now),
            )
            store.conn.commit()
            assert store.get_class_label(img_path) is None
            store.set_class_label(img_path, 3)
            assert store.get_class_label(img_path) == 3
            store.set_class_label(img_path, 6)
            assert store.get_class_label(img_path) == 6
            store.set_class_label(img_path, 3)
            assert store.get_class_label(img_path) == 3
            store.clear_class_label(img_path)
            assert store.get_class_label(img_path) is None
        finally:
            store.conn.close()

    mw_src = (REPO_ROOT / "magen_annotator" / "main_window_v4_2.py").read_text(encoding="utf-8")
    assert "prev_label = self.store.get_class_label(path)" in mw_src
    assert "self.store.clear_class_label(path)" in mw_src
    assert "self.store.set_class_label(path, prev_label)" in mw_src


def test_med140_golden_parity_vision_v47_simplex_and_sens_prob() -> None:
    data = json.loads((REPO_ROOT / "golden_parity" / "golden_parity_vision_v47.json").read_text(encoding="utf-8"))
    assert len(data) == 8
    for row in data:
        probs = row["python_probs"]
        assert len(probs) == 8
        assert abs(sum(probs) - 1.0) < 1e-3
        assert abs(sum(probs[5:]) - row["python_sens_prob"]) < 2e-3


def test_med140_golden_parity_meta_and_text_valid_json() -> None:
    meta = json.loads((REPO_ROOT / "golden_parity" / "golden_parity_meta_v36.json").read_text(encoding="utf-8"))
    text = json.loads((REPO_ROOT / "golden_parity" / "golden_parity_text_v34.json").read_text(encoding="utf-8"))
    assert bool(meta)
    assert bool(text)
