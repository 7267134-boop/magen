#!/usr/bin/env python3
"""
MAGEN 2.1 — DATASET PREPARATION (offline training pipeline, step 1/3)
======================================================================
Converts reviewer-labeled CSV or JSONL files into a clean, balanced,
stratified JSONL dataset ready for train_text_classifier.py.

Expected input formats:
  - CSV (UTF-8): columns text,label[,lang]
  - JSONL (UTF-8): {"text": "...", "label": "safe|unsafe|block|immodest", "lang": "he|en"}

Labels:  safe | unsafe  (binary; legacy labels 'block'/'immodest' map to 'unsafe',
                         'allow' maps to 'safe')

Outputs:
  artifacts/datasets/text/train.jsonl
  artifacts/datasets/text/val.jsonl

Safety: runs OFFLINE on the training workstation only — never on the endpoint VM.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import unicodedata
from collections import Counter
from pathlib import Path

LABEL_ALIASES = {
    "safe": "safe",
    "allow": "safe",
    "0": "safe",
    "unsafe": "unsafe",
    "block": "unsafe",
    "immodest": "unsafe",
    "1": "unsafe",
}
REQUIRED_CLASSES = ("safe", "unsafe")
DEFAULT_TRAIN_RATIO = 0.9
DEFAULT_MIN_PER_CLASS = 2
SEED = 1337  # deterministic splits for reproducible calibration


class DatasetValidationError(ValueError):
    """Raised when input data fails class-balance or minimum-size checks."""


def normalize_text(text: str) -> str:
    """Normalizes text identically to Magen.AI.Worker.WordPieceTokenizer.CleanAndNormalizeText
    (SCR-20261226-20, MED-136): NFKC fold, strip control/format/zero-width chars, strip Hebrew
    Niqqud/cantillation, lowercase, strip Latin combining marks, and collapse whitespace."""
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    cleaned: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp == 0 or cp == 0xFFFD:
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf"):
            continue
        # Strip Hebrew cantillation & Niqqud (matches WordPieceTokenizer.IsHebrewNiqqudOrCantillation)
        if (0x0591 <= cp <= 0x05BD) or cp in (0x05BF, 0x05C1, 0x05C2, 0x05C4, 0x05C5, 0x05C7):
            continue
        cleaned.append(ch)
    text = "".join(cleaned).lower()
    # Strip combining marks (NFD Mn) for Latin accents while leaving base letters intact
    text = "".join(c for c in unicodedata.normalize("NFD", text) if unicodedata.category(c) != "Mn")
    text = unicodedata.normalize("NFC", text)
    return " ".join(text.split())


def load_rows(input_path: Path) -> list[dict]:
    if not input_path.exists():
        raise DatasetValidationError(f"Input dataset not found: {input_path}")

    rows: list[dict] = []
    skipped = 0

    if input_path.suffix.lower() == ".jsonl":
        with input_path.open(encoding="utf-8-sig") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    skipped += 1
                    continue
                text = normalize_text(str(rec.get("text", "")))
                raw_label = str(rec.get("label", "")).strip().lower()
                label = LABEL_ALIASES.get(raw_label)
                lang = str(rec.get("lang") or "he").strip().lower()
                if not text or label is None:
                    skipped += 1
                    continue
                rows.append({"text": text, "label": label, "lang": lang})
    else:
        with input_path.open(newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            if not reader.fieldnames or not {"text", "label"}.issubset(set(reader.fieldnames)):
                raise DatasetValidationError(
                    f"CSV header must include 'text' and 'label'; found: {reader.fieldnames}"
                )
            for row in reader:
                text = normalize_text(row.get("text") or "")
                raw_label = (row.get("label") or "").strip().lower()
                label = LABEL_ALIASES.get(raw_label)
                lang = (row.get("lang") or "he").strip().lower()
                if not text or label is None:
                    skipped += 1
                    continue
                rows.append({"text": text, "label": label, "lang": lang})

    if skipped:
        print(f"[WARN] Skipped {skipped} malformed or invalid rows.", file=sys.stderr)
    return rows


def balance_and_split(
    rows: list[dict],
    train_ratio: float = DEFAULT_TRAIN_RATIO,
    min_per_class: int = DEFAULT_MIN_PER_CLASS,
    seed: int = SEED,
) -> tuple[list[dict], list[dict]]:
    """
    Validate class coverage and minimum sample counts, downsample the majority
    class to avoid Bayesian calibration skew, and perform a deterministic
    stratified train/val split so both splits contain every class.
    """
    if not rows:
        raise DatasetValidationError("No valid rows found in input dataset.")
    if not (0.0 < train_ratio < 1.0):
        raise DatasetValidationError(f"train_ratio must be in (0, 1); got {train_ratio}")
    if min_per_class < 2:
        raise DatasetValidationError(
            f"min_per_class must be >= 2 so train and val each receive >= 1 sample per class; got {min_per_class}"
        )

    by_label: dict[str, list[dict]] = {cls: [] for cls in REQUIRED_CLASSES}
    for r in rows:
        by_label.setdefault(r["label"], []).append(r)

    present = [cls for cls in REQUIRED_CLASSES if by_label[cls]]
    missing = [cls for cls in REQUIRED_CLASSES if not by_label[cls]]
    if missing:
        raise DatasetValidationError(
            f"Single-class or incomplete dataset: present={present}, missing={missing}. "
            f"Both 'safe' and 'unsafe' samples are required."
        )

    counts = {cls: len(by_label[cls]) for cls in REQUIRED_CLASSES}
    min_size = min(counts.values())
    if min_size < min_per_class:
        raise DatasetValidationError(
            f"Dataset too small for stratified split: class counts={counts}, "
            f"minimum required per class is {min_per_class}."
        )

    rng = random.Random(seed)
    train_rows: list[dict] = []
    val_rows: list[dict] = []

    # Stratified split per class: guarantee at least 1 sample in train and 1 in val.
    per_class_train = max(1, min(min_size - 1, int(round(min_size * train_ratio))))
    for cls in REQUIRED_CLASSES:
        items = list(by_label[cls])
        rng.shuffle(items)
        balanced_cls = items[:min_size]
        train_rows.extend(balanced_cls[:per_class_train])
        val_rows.extend(balanced_cls[per_class_train:])

    rng.shuffle(train_rows)
    rng.shuffle(val_rows)
    return train_rows, val_rows


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="Magen 2.1 dataset preparation")
    ap.add_argument("--input", type=Path, required=True, help="Labeled CSV or JSONL input file")
    ap.add_argument("--out-dir", type=Path, default=Path("artifacts/datasets/text"))
    ap.add_argument("--train-ratio", type=float, default=DEFAULT_TRAIN_RATIO)
    ap.add_argument("--min-per-class", type=int, default=DEFAULT_MIN_PER_CLASS)
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()

    try:
        rows = load_rows(args.input)
        label_counts = Counter(r["label"] for r in rows)
        print(f"[INFO] Loaded {len(rows)} rows: {dict(label_counts)}")

        train, val = balance_and_split(
            rows,
            train_ratio=args.train_ratio,
            min_per_class=args.min_per_class,
            seed=args.seed,
        )
    except DatasetValidationError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    write_jsonl(args.out_dir / "train.jsonl", train)
    write_jsonl(args.out_dir / "val.jsonl", val)

    print(
        f"[OK] train={len(train)} {dict(Counter(r['label'] for r in train))} | "
        f"val={len(val)} {dict(Counter(r['label'] for r in val))}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
