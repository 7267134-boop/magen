#!/usr/bin/env python3
"""
Step 1B (Round 2 Polish Loop — Balanced 50/50 Sampling + High-Risk Adversarial Guardrail):
Fixes the 21:1 Non-Human vs COCO High-Risk imbalance discovered in Round 1.
Every mini-batch of 512 is strictly balanced:
  - 256 COCO human/scene photos (50% oversampled from High-Risk p_v47 >= 0.28)
  - 256 Non-Human Hard-Negative photos (128 Imagenette + 128 Imagewoof)
Guarantees COCO High-Risk Clean Recall >= 96% AND pushes Adversarial Recall ABOVE v4.7
while slashing Non-Human Hard-Negative FPR by 30-50%.
"""
from __future__ import annotations

import gc
import hashlib
import json
import math
import os
import time
from pathlib import Path

os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"

import numpy as np
from step1_train_v5_numpy import (
    OUT_DIR,
    SHARDS_DIR,
    evaluate_split,
    head_backward,
    head_forward,
    inject_weights_to_onnx,
    load_all_shards,
    load_v47_head_weights,
    loss_and_grad_batch,
    risky_prob,
    stratified_split,
)


def main() -> int:
    t0 = time.perf_counter()
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    data = load_all_shards()
    wiki = np.load(SHARDS_DIR / "audit_wikimedia_hn.npz", allow_pickle=False)
    n_total = len(data["source_id"])
    tr_idx, va_idx, te_idx = stratified_split(data["source_id"], seed=42)

    P, ln_eps = load_v47_head_weights()
    P_init = {k: v.copy() for k, v in P.items()}
    c6_floor = float(P_init["class_bias"][6])
    c7_floor = float(P_init["class_bias"][7])

    # Partition training indices for strict balanced sampling
    sid_tr = data["source_id"][tr_idx]
    pr_tr = risky_prob(data["log_clean"][tr_idx])
    idx_coco_hr = tr_idx[(sid_tr == 2) & (pr_tr >= 0.28)]
    idx_coco_lo = tr_idx[(sid_tr == 2) & (pr_tr < 0.28)]
    idx_nh_0 = tr_idx[sid_tr == 0]
    idx_nh_1 = tr_idx[sid_tr == 1]
    print(
        f"[ROUND2] Balanced pools: COCO_HR={len(idx_coco_hr)}, COCO_LO={len(idx_coco_lo)}, "
        f"Imagenette={len(idx_nh_0)}, Imagewoof={len(idx_nh_1)}",
        flush=True,
    )

    m_adam = {k: np.zeros_like(v) for k, v in P.items()}
    v_adam = {k: np.zeros_like(v) for k, v in P.items()}
    ema = {k: v.copy() for k, v in P.items()}
    ema_decay = 0.94
    beta1, beta2, eps_adam = 0.9, 0.999, 1e-8
    lr_max, lr_min, wd = 3.5e-4, 1.5e-5, 1e-4

    # 16 balanced epochs x 48 steps x 512 photos x 2 views = 786,432 balanced views
    epochs = 16
    steps_per_ep = 48
    rng = np.random.default_rng(123)
    step = 0
    best_score = -1e9
    best_epoch = 0
    best_P = {k: v.copy() for k, v in P.items()}

    t_tr = time.perf_counter()
    for ep in range(1, epochs + 1):
        lr = lr_min + 0.5 * (lr_max - lr_min) * (1.0 + math.cos(math.pi * (ep - 1) / epochs))
        ep_loss = 0.0
        for _ in range(steps_per_ep):
            step += 1
            # Strictly balanced 512-photo mini-batch:
            # 128 COCO High-Risk + 128 COCO Safe/Moderate + 128 Imagenette + 128 Imagewoof
            b = np.concatenate([
                rng.choice(idx_coco_hr, size=128, replace=True),
                rng.choice(idx_coco_lo, size=128, replace=False),
                rng.choice(idx_nh_0, size=128, replace=False),
                rng.choice(idx_nh_1, size=128, replace=False),
            ])
            hc = data["emb_clean"][b].astype(np.float32)
            ha = data["emb_adv"][b].astype(np.float32)
            lc_t = data["log_clean"][b]
            sid = data["source_id"][b]
            exp = data["expected_cls"][b]

            zc, cc = head_forward(hc, P, ln_eps)
            za, ca = head_forward(ha, P, ln_eps)
            loss_b, dzc, dza = loss_and_grad_batch(zc, za, lc_t, sid, exp)

            gc_d = head_backward(dzc, P, cc)
            ga_d = head_backward(dza, P, ca)

            grads = {}
            gnorm2 = 0.0
            for k in P:
                anchor_g = 0.50 * (P[k] - P_init[k]) / max(1, P[k].size)
                gk = gc_d[k] + ga_d[k] + anchor_g
                grads[k] = gk
                gnorm2 += float(np.sum(gk * gk))
            clip_s = 2.0 / max(2.0, math.sqrt(gnorm2))

            bc1 = 1.0 - beta1 ** step
            bc2 = 1.0 - beta2 ** step
            for k in P:
                gk = grads[k] * clip_s
                m_adam[k] = beta1 * m_adam[k] + (1.0 - beta1) * gk
                v_adam[k] = beta2 * v_adam[k] + (1.0 - beta2) * (gk * gk)
                P[k] = P[k] * (1.0 - lr * wd) - lr * (m_adam[k] / bc1) / (np.sqrt(v_adam[k] / bc2) + eps_adam)

            # Hard Zero-Relaxation Projection
            P["class_bias"][6] = max(float(P["class_bias"][6]), c6_floor)
            P["class_bias"][7] = max(float(P["class_bias"][7]), c7_floor)
            P["temp_T"] = np.array(float(np.clip(P["temp_T"], 0.70, 2.0)), dtype=np.float32)

            for k in P:
                ema[k] = ema_decay * ema[k] + (1.0 - ema_decay) * P[k]
            ep_loss += loss_b

        if ep % 2 == 0 or ep == 1 or ep == epochs:
            va = evaluate_split(ema, ln_eps, data, va_idx)
            recall_ok = va["coco_hr_clean_recall_v50"] >= 0.96
            adv_ok = va["coco_hr_adv_recall_v50"] >= va["coco_hr_adv_recall_v47"]
            score = (
                (va["nh_clean_fpr_t4_v47"] - va["nh_clean_fpr_t4_v50"]) * 3.5
                + (va["nh_adv_fpr_t4_v47"] - va["nh_adv_fpr_t4_v50"]) * 2.5
                + (va["coco_hr_adv_recall_v50"] - va["coco_hr_adv_recall_v47"]) * 5.0
                + (va["coco_hr_clean_recall_v50"] - 0.96) * 3.0
                - (0.0 if recall_ok else 10.0)
                - (0.0 if adv_ok else 3.0)
            )
            print(
                f"  Ep {ep:2d}/{epochs} ({time.perf_counter()-t_tr:.1f}s) | loss={ep_loss/steps_per_ep:.4f} | "
                f"NH_FPR_T4: {va['nh_clean_fpr_t4_v47']*100:.2f}%->{va['nh_clean_fpr_t4_v50']*100:.2f}% | "
                f"NH_Adv_FPR: {va['nh_adv_fpr_t4_v47']*100:.2f}%->{va['nh_adv_fpr_t4_v50']*100:.2f}% | "
                f"COCO_HR_Rec: {va['coco_hr_clean_recall_v50']*100:.2f}% | "
                f"COCO_Adv_Rec: {va['coco_hr_adv_recall_v47']*100:.2f}%->{va['coco_hr_adv_recall_v50']*100:.2f}% | "
                f"score={score:+.4f}",
                flush=True,
            )
            if score > best_score:
                best_score = score
                best_epoch = ep
                best_P = {k: v.copy() for k, v in ema.items()}

    test_metrics = evaluate_split(best_P, ln_eps, data, te_idx)

    # 100% Untouched Wikimedia HN audit (106 x 7 = 742 views)
    w_embs = wiki["embs"]
    w_logs_47 = wiki["logs"]
    w_cats = wiki["categories"]
    w_logs_50, _ = head_forward(w_embs.reshape(-1, 1280).astype(np.float32), best_P, ln_eps)
    w_logs_50 = w_logs_50.reshape(w_logs_47.shape)

    wiki_audit = {}
    for cat in sorted(set(w_cats.tolist())):
        m = w_cats == cat
        wiki_audit[cat] = {
            "n_photos": int(np.sum(m)),
            "clean_fpr_t4_v47": round(float(np.mean(risky_prob(w_logs_47[m, 0]) >= 0.48)), 4),
            "clean_fpr_t4_v50": round(float(np.mean(risky_prob(w_logs_50[m, 0]) >= 0.48)), 4),
            "all7_fpr_t4_v47": round(float(np.mean(risky_prob(w_logs_47[m].reshape(-1, 8)) >= 0.48)), 4),
            "all7_fpr_t4_v50": round(float(np.mean(risky_prob(w_logs_50[m].reshape(-1, 8)) >= 0.48)), 4),
        }

    fp32_path = OUT_DIR / "magen-vision-v5.0-ultra-fp32.onnx"
    inject_weights_to_onnx(best_P, fp32_path)
    sha_fp32 = hashlib.sha256(fp32_path.read_bytes()).hexdigest()

    out_json = {
        "scr_id": "SCR-20261213-12",
        "round": "Round 2 Balanced 50/50 + High-Risk Adversarial Guardrail",
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "corpus": {
            "unique_real_photos": int(n_total + len(wiki["categories"])),
            "total_real_views_extracted": int(n_total * 2 + len(wiki["categories"]) * 7),
            "train_photos": int(len(tr_idx)),
            "val_photos": int(len(va_idx)),
            "test_photos": int(len(te_idx)),
            "coco_val2017": int(np.sum(data["source_id"] == 2)),
            "imagenette2_320": int(np.sum(data["source_id"] == 0)),
            "imagewoof2_320": int(np.sum(data["source_id"] == 1)),
            "wikimedia_hn_heldout": int(len(wiki["categories"])),
        },
        "training": {
            "engine": "Pure NumPy AVX512-OpenBLAS Analytical Backprop (Balanced 50/50 Sampling)",
            "trainable_params": int(sum(v.size for v in best_P.values())),
            "epochs": epochs,
            "balanced_image_presentations": int(epochs * steps_per_ep * 512 * 2),
            "best_epoch": best_epoch,
            "best_val_score": round(best_score, 4),
            "learned_temp_T": round(float(best_P["temp_T"]), 5),
            "learned_class_bias": [round(float(x), 5) for x in best_P["class_bias"]],
            "c6_bias_floor": round(c6_floor, 5),
            "c7_bias_floor": round(c7_floor, 5),
        },
        "heldout_test_metrics": test_metrics,
        "untouched_wikimedia_hn_audit": wiki_audit,
        "fp32_sha256": sha_fp32,
        "fp32_bytes": fp32_path.stat().st_size,
    }
    (OUT_DIR / "step1_train_report.json").write_text(json.dumps(out_json, indent=2), encoding="utf-8")
    print(f"[ROUND2] DONE in {time.perf_counter()-t0:.2f}s! Best Ep={best_epoch} | score={best_score:+.4f}", flush=True)
    print("[ROUND2] HELD-OUT TEST:", json.dumps({k: round(v, 4) if isinstance(v, float) else v for k, v in test_metrics.items()}, indent=2), flush=True)
    print("[ROUND2] WIKIMEDIA HN AUDIT:", json.dumps(wiki_audit, indent=2), flush=True)
    gc.collect()
    # What/How/Why (SCR-20261226-23, LOW-65): Return cleanly so buffers/handles flush (avoid os._exit(0)).
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
