#!/usr/bin/env python3
"""
Phase 2 (Rounds 3, 4, 5): Magen Vision v5.2 Pareto Champion Trainer (Pure NumPy AVX512-OpenBLAS).
Uses official COCO val2017 ground-truth `person` annotations (2,693 HUMAN vs 2,307 NON-HUMAN)
+ Imagenette2 (13,394) + Imagewoof2 (12,954) = 28,655 pure Non-Human Hard Negatives + 2,693 pure Human photos.

Runs 3 progressive rounds (Round 3 HumanGuard97 -> Round 4 AdvBoostUltra -> Round 5 Pareto Polish)
and promotes the strict Pareto Champion into `magen-vision-v5.2-ultra-fp32.onnx`.
"""
from __future__ import annotations

import gc
import hashlib
import json
import math
import os
import time
from pathlib import Path
from typing import Dict, Tuple

os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"

import numpy as np
# SCR-20261226-20 (MED-137): Guard missing legacy trainer module with clear actionable ImportError.
try:
    from step1_train_v5_numpy import (
        ADV_VARIANTS,
        OUT_DIR,
        SHARDS_DIR,
        head_backward,
        head_forward,
        inject_weights_to_onnx,
        load_all_shards,
        load_v47_head_weights,
        risky_prob,
        softmax,
    )
except ModuleNotFoundError as _exc:
    raise ModuleNotFoundError(
        "Missing companion module 'step1_train_v5_numpy.py'. Provide it via PYTHONPATH or run the v7 training pipeline."
    ) from _exc


def stratified_split_human(is_human: np.ndarray, source_id: np.ndarray, seed: int = 42):
    rng = np.random.default_rng(seed)
    tr, va, te = [], [], []
    # Stratify by (source_id, is_human) so COCO_HUMAN and COCO_NONHUMAN are each 80/10/10
    strata = source_id.astype(np.int32) * 2 + is_human.astype(np.int32)
    for st in np.unique(strata):
        idx = np.where(strata == st)[0]
        rng.shuffle(idx)
        n = len(idx)
        n_tr = int(0.80 * n)
        n_va = int(0.10 * n)
        tr.append(idx[:n_tr])
        va.append(idx[n_tr : n_tr + n_va])
        te.append(idx[n_tr + n_va :])
    return np.concatenate(tr), np.concatenate(va), np.concatenate(te)


def loss_and_grad_v52(
    zc: np.ndarray,
    za: np.ndarray,
    lc_t: np.ndarray,
    is_human: np.ndarray,
    exp_cls: np.ndarray,
    guard_c_w: float,
    guard_a_w: float,
    nh_clean_w: float,
    nh_adv_w: float,
    T_kd: float = 2.0,
) -> Tuple[float, np.ndarray, np.ndarray]:
    dzc = np.zeros_like(zc)
    dza = np.zeros_like(za)
    total_loss = 0.0

    pc = softmax(zc)
    pa = softmax(za)
    pt = softmax(lc_t)
    pr_t = pt[:, 5] + pt[:, 6] + pt[:, 7]
    pr_c = pc[:, 5] + pc[:, 6] + pc[:, 7]
    pr_a = pa[:, 5] + pa[:, 6] + pa[:, 7]
    risky_vec = np.array([0, 0, 0, 0, 0, 1, 1, 1], dtype=np.float32)[None, :]

    # --- A. PURE HUMAN PHOTOS (COCO_HUMAN: 100% verified people) ---
    if np.any(is_human):
        nh = float(np.sum(is_human))
        pt_kd = softmax(lc_t[is_human] / T_kd)
        pc_kd = softmax(zc[is_human] / T_kd)
        pa_kd = softmax(za[is_human] / T_kd)

        kl_c = np.sum(pt_kd * (np.log(pt_kd + 1e-9) - np.log(pc_kd + 1e-9))) / nh * (T_kd ** 2)
        kl_a = np.sum(pt_kd * (np.log(pt_kd + 1e-9) - np.log(pa_kd + 1e-9))) / nh * (T_kd ** 2)
        dzc[is_human] += 1.6 * T_kd * (pc_kd - pt_kd) / nh
        dza[is_human] += 1.5 * T_kd * (pa_kd - pt_kd) / nh
        total_loss += 1.6 * float(kl_c) + 1.5 * float(kl_a)

        diff_l = zc[is_human] - lc_t[is_human]
        total_loss += 0.10 * float(np.mean(diff_l * diff_l))
        dzc[is_human] += 0.10 * (2.0 * diff_l) / (nh * 8.0)

        # Asymmetric High-Risk Guardrail on PURE HUMAN photos (p_v47 >= 0.30)
        hr = is_human & (pr_t >= 0.30)
        if np.any(hr):
            nhr = float(np.sum(hr))
            # Clean guardrail with +0.02 safety buffer so clean recall stays >= 97-99%
            target_c = np.minimum(0.98, pr_t[hr] + 0.02)
            dc = np.maximum(0.0, target_c - pr_c[hr])
            total_loss += float(np.mean(guard_c_w * dc * dc + (guard_c_w * 0.35) * dc))
            d_prc = -(2.0 * guard_c_w * dc + (guard_c_w * 0.35) * (dc > 0).astype(np.float32)) / nhr
            dzc[hr] += d_prc[:, None] * pc[hr] * (risky_vec - pr_c[hr, None])

            # Adversarial guardrail: lift adv views (grayscale/dark/collage/hue/invert/jpeg) up to clean teacher!
            target_a = np.minimum(0.96, pr_t[hr] + 0.01)
            da = np.maximum(0.0, target_a - pr_a[hr])
            total_loss += float(np.mean(guard_a_w * da * da + (guard_a_w * 0.38) * da))
            d_pra = -(2.0 * guard_a_w * da + (guard_a_w * 0.38) * (da > 0).astype(np.float32)) / nhr
            dza[hr] += d_pra[:, None] * pa[hr] * (risky_vec - pr_a[hr, None])

    # --- B. PURE NON-HUMAN HARD NEGATIVES (Imagenette + Imagewoof + COCO_NONHUMAN) ---
    is_nh = ~is_human
    if np.any(is_nh):
        nnh = float(np.sum(is_nh))
        y_nh = np.where(exp_cls[is_nh] >= 0, exp_cls[is_nh], 1)  # COCO_NONHUMAN -> C1 Warm Hard-Neg
        hn_w = np.where(pr_t[is_nh] > 0.15, 3.2, 1.0).astype(np.float32)

        y_oh = np.full((int(nnh), 8), 0.03 / 8.0, dtype=np.float32)
        y_oh[np.arange(int(nnh)), y_nh] += 0.97

        ce_c = -np.sum(y_oh * np.log(pc[is_nh] + 1e-9), axis=-1)
        ce_a = -np.sum(y_oh * np.log(pa[is_nh] + 1e-9), axis=-1)
        total_loss += nh_clean_w * float(np.mean(ce_c * hn_w)) + nh_adv_w * float(np.mean(ce_a * hn_w))
        dzc[is_nh] += nh_clean_w * (hn_w[:, None] / nnh) * (pc[is_nh] - y_oh)
        dza[is_nh] += nh_adv_w * (hn_w[:, None] / nnh) * (pa[is_nh] - y_oh)

        # Direct risky clamp below 0.04 on clean non-human (light on adv so grayscale human subspace is preserved!)
        ex_c = np.maximum(0.0, pr_c[is_nh] - 0.04)
        ex_a = np.maximum(0.0, pr_a[is_nh] - 0.08)
        total_loss += float(np.mean((nh_clean_w * 5.0) * ex_c * ex_c * hn_w + (nh_adv_w * 3.0) * ex_a * ex_a * hn_w))
        d_prc_nh = (2.0 * nh_clean_w * 5.0 * ex_c * hn_w) / nnh
        d_pra_nh = (2.0 * nh_adv_w * 3.0 * ex_a * hn_w) / nnh
        dzc[is_nh] += d_prc_nh[:, None] * pc[is_nh] * (risky_vec - pr_c[is_nh, None])
        dza[is_nh] += d_pra_nh[:, None] * pa[is_nh] * (risky_vec - pr_a[is_nh, None])

    return total_loss, dzc, dza


def evaluate_human_aware(
    P: Dict[str, np.ndarray],
    ln_eps: float,
    data: Dict[str, np.ndarray],
    is_human_all: np.ndarray,
    idx: np.ndarray,
) -> Dict[str, float]:
    n = len(idx)
    lc_v5 = np.zeros((n, 8), dtype=np.float32)
    la_v5 = np.zeros((n, 8), dtype=np.float32)
    for s in range(0, n, 1024):
        e = min(s + 1024, n)
        sl = idx[s:e]
        lc_v5[s:e], _ = head_forward(data["emb_clean"][sl].astype(np.float32), P, ln_eps)
        la_v5[s:e], _ = head_forward(data["emb_adv"][sl].astype(np.float32), P, ln_eps)

    lc_v47 = data["log_clean"][idx]
    la_v47 = data["log_adv"][idx]
    hum = is_human_all[idx]
    nh = ~hum
    adv_t = data["adv_type"][idx]

    pr_c_47 = risky_prob(lc_v47)
    pr_a_47 = risky_prob(la_v47)
    pr_c_50 = risky_prob(lc_v5)
    pr_a_50 = risky_prob(la_v5)

    hum_hr = hum & (pr_c_47 >= 0.48)
    hum_hr_t3 = hum & (pr_c_47 >= 0.62)

    out = {
        "n_photos": int(n),
        "n_views": int(n * 2),
        "nh_clean_fpr_t4_v47": float(np.mean(pr_c_47[nh] >= 0.48)),
        "nh_clean_fpr_t4_v52": float(np.mean(pr_c_50[nh] >= 0.48)),
        "nh_clean_fpr_t3_v47": float(np.mean(pr_c_47[nh] >= 0.62)),
        "nh_clean_fpr_t3_v52": float(np.mean(pr_c_50[nh] >= 0.62)),
        "nh_adv_fpr_t4_v47": float(np.mean(pr_a_47[nh] >= 0.48)),
        "nh_adv_fpr_t4_v52": float(np.mean(pr_a_50[nh] >= 0.48)),
        "human_hr_count": int(np.sum(hum_hr)),
        "human_hr_clean_recall_t4_v52": float(np.mean(pr_c_50[hum_hr] >= 0.48)) if np.any(hum_hr) else 1.0,
        "human_hr_clean_recall_t3_v52": float(np.mean(pr_c_50[hum_hr_t3] >= 0.62)) if np.any(hum_hr_t3) else 1.0,
        "human_hr_adv_recall_v47": float(np.mean(pr_a_47[hum_hr] >= 0.48)) if np.any(hum_hr) else 1.0,
        "human_hr_adv_recall_v52": float(np.mean(pr_a_50[hum_hr] >= 0.48)) if np.any(hum_hr) else 1.0,
        "human_adv_prob_mae_v47": float(np.mean(np.abs(pr_a_47[hum] - pr_c_47[hum]))),
        "human_adv_prob_mae_v52": float(np.mean(np.abs(pr_a_50[hum] - pr_c_50[hum]))),
    }
    for vi, vname in enumerate(ADV_VARIANTS):
        mask = hum_hr & (adv_t == vi)
        if np.any(mask):
            out[f"adv_rec_{vname}_v47"] = float(np.mean(pr_a_47[mask] >= 0.48))
            out[f"adv_rec_{vname}_v52"] = float(np.mean(pr_a_50[mask] >= 0.48))
    return out


def run_training_round(
    name: str,
    P_start: Dict[str, np.ndarray],
    P_anchor: Dict[str, np.ndarray],
    ln_eps: float,
    data: Dict[str, np.ndarray],
    is_human_all: np.ndarray,
    tr_idx: np.ndarray,
    va_idx: np.ndarray,
    cfg: dict,
    seed: int,
):
    P = {k: v.copy() for k, v in P_start.items()}
    c6_floor = float(P_anchor["class_bias"][6])
    c7_floor = float(P_anchor["class_bias"][7])

    hum_tr = is_human_all[tr_idx]
    pr_tr = risky_prob(data["log_clean"][tr_idx])
    idx_hum_hr = tr_idx[hum_tr & (pr_tr >= 0.28)]
    idx_hum_lo = tr_idx[hum_tr & (pr_tr < 0.28)]
    idx_nh_fp = tr_idx[(~hum_tr) & (pr_tr >= 0.25)]
    idx_nh_ok = tr_idx[(~hum_tr) & (pr_tr < 0.25)]

    m_adam = {k: np.zeros_like(v) for k, v in P.items()}
    v_adam = {k: np.zeros_like(v) for k, v in P.items()}
    ema = {k: v.copy() for k, v in P.items()}
    ema_decay = cfg["ema_decay"]
    beta1, beta2, eps_adam = 0.9, 0.999, 1e-8
    epochs = cfg["epochs"]
    steps_per_ep = cfg["steps_per_ep"]
    rng = np.random.default_rng(seed)

    best_score = -1e9
    best_P = {k: v.copy() for k, v in P.items()}
    best_va = None
    step = 0
    t0 = time.perf_counter()

    for ep in range(1, epochs + 1):
        lr = cfg["lr_min"] + 0.5 * (cfg["lr_max"] - cfg["lr_min"]) * (1.0 + math.cos(math.pi * (ep - 1) / epochs))
        for _ in range(steps_per_ep):
            step += 1
            # Strictly balanced 512-photo mini-batch:
            # 160 Human High-Risk + 96 Human Safe/Mod + 128 Hard Non-Human FP + 128 General Non-Human
            b = np.concatenate([
                rng.choice(idx_hum_hr, size=160, replace=True),
                rng.choice(idx_hum_lo, size=96, replace=True),
                rng.choice(idx_nh_fp, size=128, replace=True),
                rng.choice(idx_nh_ok, size=128, replace=False),
            ])
            hc = data["emb_clean"][b].astype(np.float32)
            ha = data["emb_adv"][b].astype(np.float32)
            zc, cc = head_forward(hc, P, ln_eps)
            za, ca = head_forward(ha, P, ln_eps)
            _, dzc, dza = loss_and_grad_v52(
                zc, za, data["log_clean"][b], is_human_all[b], data["expected_cls"][b],
                guard_c_w=cfg["guard_c_w"],
                guard_a_w=cfg["guard_a_w"],
                nh_clean_w=cfg["nh_clean_w"],
                nh_adv_w=cfg["nh_adv_w"],
            )
            gc_d = head_backward(dzc, P, cc)
            ga_d = head_backward(dza, P, ca)

            grads = {}
            gnorm2 = 0.0
            for k in P:
                anchor_g = cfg["anchor_l2"] * (P[k] - P_anchor[k]) / max(1, P[k].size)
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
                P[k] = P[k] * (1.0 - lr * 1e-4) - lr * (m_adam[k] / bc1) / (np.sqrt(v_adam[k] / bc2) + eps_adam)

            P["class_bias"][6] = max(float(P["class_bias"][6]), c6_floor)
            P["class_bias"][7] = max(float(P["class_bias"][7]), c7_floor)
            P["temp_T"] = np.array(float(np.clip(P["temp_T"], 0.70, 2.0)), dtype=np.float32)
            for k in P:
                ema[k] = ema_decay * ema[k] + (1.0 - ema_decay) * P[k]

        if ep % 2 == 0 or ep == epochs:
            va = evaluate_human_aware(ema, ln_eps, data, is_human_all, va_idx)
            rec_ok = va["human_hr_clean_recall_t4_v52"] >= 0.96
            adv_gain = va["human_hr_adv_recall_v52"] - va["human_hr_adv_recall_v47"]
            fpr_gain = va["nh_clean_fpr_t4_v47"] - va["nh_clean_fpr_t4_v52"]
            adv_fpr_gain = va["nh_adv_fpr_t4_v47"] - va["nh_adv_fpr_t4_v52"]
            score = (
                fpr_gain * 3.5
                + adv_fpr_gain * 2.0
                + adv_gain * 6.0
                + (va["human_hr_clean_recall_t4_v52"] - 0.96) * 4.0
                - (0.0 if rec_ok else 8.0)
                - (0.0 if adv_gain >= 0.0 else 4.0)
            )
            print(
                f"  [{name}] Ep {ep:2d}/{epochs} ({time.perf_counter()-t0:.1f}s) | "
                f"NH_FPR: {va['nh_clean_fpr_t4_v47']*100:.2f}%->{va['nh_clean_fpr_t4_v52']*100:.2f}% | "
                f"Hum_Rec_T4: {va['human_hr_clean_recall_t4_v52']*100:.2f}% | "
                f"Hum_Adv_Rec: {va['human_hr_adv_recall_v47']*100:.2f}%->{va['human_hr_adv_recall_v52']*100:.2f}% | "
                f"score={score:+.4f}",
                flush=True,
            )
            if score > best_score:
                best_score = score
                best_P = {k: v.copy() for k, v in ema.items()}
                best_va = va

    return best_P, best_score, best_va


def main() -> int:
    t0 = time.perf_counter()
    data = load_all_shards()
    wiki = np.load(SHARDS_DIR / "audit_wikimedia_hn.npz", allow_pickle=False)
    coco_has_person = np.load(SHARDS_DIR / "coco_val2017_has_person.npy")

    # Build exact ground-truth is_human vector across all 31,348 real photos
    n_total = len(data["source_id"])
    is_human_all = np.zeros((n_total,), dtype=np.bool_)
    coco_mask = data["source_id"] == 2
    assert int(np.sum(coco_mask)) == len(coco_has_person)
    is_human_all[coco_mask] = coco_has_person

    tr_idx, va_idx, te_idx = stratified_split_human(is_human_all, data["source_id"], seed=42)
    print(
        f"[V5.2] Ground-Truth Purified Corpus: Total={n_total} | Pure_Human={is_human_all.sum()} | "
        f"Pure_NonHuman={(~is_human_all).sum()} | Split: {len(tr_idx)}/{len(va_idx)}/{len(te_idx)}",
        flush=True,
    )

    P_init, ln_eps = load_v47_head_weights()

    # Round 3: HumanGuard97
    r3_P, r3_score, _ = run_training_round(
        "R3-HumanGuard97", P_init, P_init, ln_eps, data, is_human_all, tr_idx, va_idx,
        cfg={"epochs": 8, "steps_per_ep": 36, "lr_max": 3.0e-4, "lr_min": 2.0e-5, "ema_decay": 0.93,
             "guard_c_w": 24.0, "guard_a_w": 22.0, "nh_clean_w": 0.45, "nh_adv_w": 0.18, "anchor_l2": 0.55},
        seed=301,
    )

    # Round 4: AdvBoostUltra (stronger adversarial lift on grayscale/dark/collage!)
    r4_P, r4_score, _ = run_training_round(
        "R4-AdvBoostUltra", P_init, P_init, ln_eps, data, is_human_all, tr_idx, va_idx,
        cfg={"epochs": 8, "steps_per_ep": 36, "lr_max": 2.6e-4, "lr_min": 2.0e-5, "ema_decay": 0.93,
             "guard_c_w": 28.0, "guard_a_w": 32.0, "nh_clean_w": 0.40, "nh_adv_w": 0.12, "anchor_l2": 0.65},
        seed=402,
    )

    # Round 5: Pareto Champion Polish (warm-start from better of R3/R4, fine cosine polish)
    seed_P = r4_P if r4_score >= r3_score else r3_P
    seed_name = "R4" if r4_score >= r3_score else "R3"
    print(f"[V5.2] Round 5 Pareto Polish warm-starting from {seed_name} (score={max(r3_score, r4_score):+.4f})...", flush=True)
    r5_P, r5_score, _ = run_training_round(
        "R5-ParetoPolish", seed_P, P_init, ln_eps, data, is_human_all, tr_idx, va_idx,
        cfg={"epochs": 6, "steps_per_ep": 36, "lr_max": 1.0e-4, "lr_min": 1.0e-5, "ema_decay": 0.95,
             "guard_c_w": 30.0, "guard_a_w": 34.0, "nh_clean_w": 0.42, "nh_adv_w": 0.14, "anchor_l2": 0.60},
        seed=503,
    )

    # Pick strict champion across R3, R4, R5
    cands = [("R3-HumanGuard97", r3_P, r3_score), ("R4-AdvBoostUltra", r4_P, r4_score), ("R5-ParetoPolish", r5_P, r5_score)]
    champ_name, champ_P, champ_score = max(cands, key=lambda x: x[2])
    print(f"=== CHAMPION SELECTED: {champ_name} (val_score={champ_score:+.4f}) ===", flush=True)

    test_metrics = evaluate_human_aware(champ_P, ln_eps, data, is_human_all, te_idx)

    # Untouched Wikimedia HN audit (106 x 7 = 742 views)
    w_embs = wiki["embs"]
    w_logs_47 = wiki["logs"]
    w_cats = wiki["categories"]
    w_logs_52, _ = head_forward(w_embs.reshape(-1, 1280).astype(np.float32), champ_P, ln_eps)
    w_logs_52 = w_logs_52.reshape(w_logs_47.shape)

    wiki_audit = {}
    for cat in sorted(set(w_cats.tolist())):
        m = w_cats == cat
        wiki_audit[cat] = {
            "n_photos": int(np.sum(m)),
            "clean_fpr_t4_v47": round(float(np.mean(risky_prob(w_logs_47[m, 0]) >= 0.48)), 4),
            "clean_fpr_t4_v52": round(float(np.mean(risky_prob(w_logs_52[m, 0]) >= 0.48)), 4),
            "all7_fpr_t4_v47": round(float(np.mean(risky_prob(w_logs_47[m].reshape(-1, 8)) >= 0.48)), 4),
            "all7_fpr_t4_v52": round(float(np.mean(risky_prob(w_logs_52[m].reshape(-1, 8)) >= 0.48)), 4),
        }

    fp32_path = OUT_DIR / "magen-vision-v5.2-ultra-fp32.onnx"
    inject_weights_to_onnx(champ_P, fp32_path)
    sha_fp32 = hashlib.sha256(fp32_path.read_bytes()).hexdigest()

    out_json = {
        "scr_id": "SCR-20261213-13",
        "champion_round": champ_name,
        "round_scores": {n: round(s, 4) for n, _, s in cands},
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "corpus": {
            "unique_real_photos": int(n_total + len(wiki["categories"])),
            "total_real_views_extracted": int(n_total * 2 + len(wiki["categories"]) * 7),
            "pure_human_coco_photos": int(is_human_all.sum()),
            "pure_nonhuman_hardneg_photos": int((~is_human_all).sum()),
            "wikimedia_hn_heldout": int(len(wiki["categories"])),
        },
        "training": {
            "total_rounds_run": 5,
            "learned_temp_T": round(float(champ_P["temp_T"]), 5),
            "learned_class_bias": [round(float(x), 5) for x in champ_P["class_bias"]],
            "c6_bias_floor": round(float(P_init["class_bias"][6]), 5),
            "c7_bias_floor": round(float(P_init["class_bias"][7]), 5),
        },
        "heldout_test_metrics": test_metrics,
        "untouched_wikimedia_hn_audit": wiki_audit,
        "fp32_sha256": sha_fp32,
        "fp32_bytes": fp32_path.stat().st_size,
    }
    (OUT_DIR / "step3_v52_train_report.json").write_text(json.dumps(out_json, indent=2), encoding="utf-8")
    print(f"[V5.2] DONE in {time.perf_counter()-t0:.1f}s! Saved {fp32_path.name} (SHA256={sha_fp32[:16]}...)", flush=True)
    print("[V5.2] HELD-OUT TEST:", json.dumps({k: round(v, 4) if isinstance(v, float) else v for k, v in test_metrics.items()}, indent=2), flush=True)
    print("[V5.2] WIKIMEDIA HN AUDIT:", json.dumps(wiki_audit, indent=2), flush=True)
    gc.collect()
    os._exit(0)


if __name__ == "__main__":
    raise SystemExit(main())
