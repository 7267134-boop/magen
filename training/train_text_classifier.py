#!/usr/bin/env python3
"""
MAGEN 2.1 — TEXT CLASSIFIER TRAINING (offline, step 2/3)
=========================================================
Fine-tunes a Hebrew-first transformer (default: dicta-il/dictabert) or
multilingual alternative (microsoft/mdeberta-v3-base,
distilbert-base-multilingual-cased) on the prepared JSONL dataset
(prepare_dataset.py output) and enforces the Magen 2.1 quality SLA gate.

Usage:
    python training/train_text_classifier.py \
        --train artifacts/datasets/text/train.jsonl \
        --val   artifacts/datasets/text/val.jsonl \
        --out   artifacts/weights/text-classifier-checkpoint \
        --model dicta-il/dictabert

NOTE: runs OFFLINE on the training workstation. The endpoint never sees
Python or this checkpoint — only the exported ONNX (export_onnx.py).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_MODEL = "dicta-il/dictabert"
RECOMMENDED_MODELS = (
    "dicta-il/dictabert",
    "microsoft/mdeberta-v3-base",
    "distilbert-base-multilingual-cased",
)


def fail(msg: str, code: int = 1) -> None:
    print(f"[FAIL] {msg}", file=sys.stderr)
    sys.exit(code)


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        fail(f"Dataset file not found: {path}")
    rows: list[dict] = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    if not rows:
        fail(f"Empty dataset: {path}")
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description="Magen 2.1 text classifier fine-tuning")
    ap.add_argument("--train", type=Path, required=True, help="Prepared train.jsonl")
    ap.add_argument("--val", type=Path, required=True, help="Prepared val.jsonl")
    ap.add_argument(
        "--out",
        type=Path,
        default=Path("artifacts/weights/text-classifier-checkpoint"),
        help="Output checkpoint directory",
    )
    ap.add_argument(
        "--model",
        "--base-model",
        dest="model",
        default=DEFAULT_MODEL,
        help=(
            f"HuggingFace model checkpoint (default: {DEFAULT_MODEL}; "
            f"supported presets: {', '.join(RECOMMENDED_MODELS)})"
        ),
    )
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch-size", type=int, default=16)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--max-length", type=int, default=256)
    ap.add_argument("--min-accuracy", type=float, default=0.90, help="SLA gate minimum accuracy")
    ap.add_argument("--min-f1", type=float, default=0.88, help="SLA gate minimum F1 score")
    args = ap.parse_args()

    try:
        import numpy as np
        from datasets import Dataset
        from sklearn.metrics import accuracy_score, precision_recall_fscore_support
        from transformers import (
            AutoModelForSequenceClassification,
            AutoTokenizer,
            Trainer,
            TrainingArguments,
        )
    except ImportError as exc:
        fail(
            f"Training dependencies missing ({exc}). "
            f"Install with: pip install -e ./training"
        )

    label2id = {"safe": 0, "unsafe": 1}
    id2label = {v: k for k, v in label2id.items()}

    train_rows = load_jsonl(args.train)
    val_rows = load_jsonl(args.val)

    print(f"[INFO] Base model: {args.model}")
    tokenizer = AutoTokenizer.from_pretrained(args.model)

    def prepare_ds(rows: list[dict]) -> Dataset:
        ds = Dataset.from_list(rows)
        ds = ds.map(
            lambda batch: tokenizer(
                batch["text"],
                truncation=True,
                max_length=args.max_length,
                padding="max_length",
            ),
            batched=True,
        )
        return ds.map(lambda row: {"labels": label2id[row["label"]]})

    train_ds = prepare_ds(train_rows)
    val_ds = prepare_ds(val_rows)

    model = AutoModelForSequenceClassification.from_pretrained(
        args.model,
        num_labels=2,
        id2label=id2label,
        label2id=label2id,
    )

    targs = TrainingArguments(
        output_dir=str(args.out),
        num_train_epochs=args.epochs,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.batch_size,
        learning_rate=args.lr,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
        logging_steps=50,
        seed=1337,
    )

    def compute_metrics(eval_pred) -> dict[str, float]:
        logits, labels = eval_pred
        preds = np.argmax(logits, axis=-1)
        acc = float(accuracy_score(labels, preds))
        precision, recall, f1, _ = precision_recall_fscore_support(
            labels, preds, average="binary", pos_label=1, zero_division=0
        )
        return {
            "accuracy": round(acc, 6),
            "precision": round(float(precision), 6),
            "recall": round(float(recall), 6),
            "f1": round(float(f1), 6),
        }

    trainer = Trainer(
        model=model,
        args=targs,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        compute_metrics=compute_metrics,
    )

    print("[TRAIN] Starting fine-tuning...")
    trainer.train()

    metrics = trainer.evaluate()
    accuracy = float(metrics.get("eval_accuracy", 0.0))
    precision = float(metrics.get("eval_precision", 0.0))
    recall = float(metrics.get("eval_recall", 0.0))
    f1 = float(metrics.get("eval_f1", 0.0))

    sla_passed = (accuracy >= args.min_accuracy) and (f1 >= args.min_f1)
    summary = {
        "model": args.model,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "sla_min_accuracy": args.min_accuracy,
        "sla_min_f1": args.min_f1,
        "sla_passed": sla_passed,
        "raw_metrics": metrics,
    }

    args.out.mkdir(parents=True, exist_ok=True)
    trainer.save_model(str(args.out))
    tokenizer.save_pretrained(str(args.out))
    (args.out / "metrics.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(
        f"[METRICS] accuracy={accuracy:.4f} precision={precision:.4f} "
        f"recall={recall:.4f} f1={f1:.4f} (sla_passed={sla_passed})"
    )

    if not sla_passed:
        print(
            f"[FAIL] SLA gate failed: accuracy={accuracy:.4f} (min {args.min_accuracy:.2f}), "
            f"f1={f1:.4f} (min {args.min_f1:.2f}). Checkpoint saved for audit only; "
            f"do NOT promote.",
            file=sys.stderr,
        )
        return 2

    print(f"[OK] Checkpoint passed SLA gate and saved to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
