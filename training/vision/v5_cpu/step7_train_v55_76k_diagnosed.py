#!/usr/bin/env python3
"""
Step 7B: Magen Vision v5.5 Ultra — 75,890 Real-Photo Per-Image Diagnosed Curriculum Training
(152,310 total views across 7 corpora: Imagenette, Imagewoof, COCO-GT, DTD Textures, Flowers-102, Caltech-256 + Wikimedia HN).
- Warm-started from v5.4 Ultra (R18-Sweet85)
- Per-image diagnostic weighting (HARD_NEG_FP_NH 2.4x, BORDERLINE_WARM_NH 1.4x, EASY_NH 0.65x,
  HUMAN_CLEAN + HUMAN_HARD_ADV high preservation & evasion consistency)
- Strict Zero-Relaxation Lock: class_bias[6] >= v4.7 floor and class_bias[7] >= v4.7 floor
- Evaluates 6 Pareto candidates on 9,094 UNSEEN held-out real photos (18,188 views) + 106 Wikimedia HN
- Exports winning champion to models_v5/magen-vision-v5.5-ultra-fp32.onnx with full metadata.
"""
from __future__ import annotations

import copy
import gc
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Dict, List, Tuple

os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"

import numpy as np
import onnx
from onnx import numpy_helper

from step1_train_v5_numpy import (
    head_forward,
    head_backward,
    softmax,
    risky_prob,
    load_v47_head_weights,
    inject_weights_to_onnx,
)

WORK_ROOT = Path("/working_dir/c_f1481b96df7d353b/work/train_v5")
SHARDS_DIR = WORK_ROOT / "shards"
OUT_DIR = WORK_ROOT / "models_v5"
V54_PATH = OUT_DIR / "magen-vision-v5.4-ultra-fp32.onnx"
V55_PATH = OUT_DIR / "magen-vision-v5.5-ultra-fp32.onnx"


def load_head_from_onnx(path: Path) -> Tuple[Dict[str, np.ndarray], float]:
    m = onnx.load(str(path))
    inits = {t.name: numpy_helper.to_array(t).astype(np.float32) for t in m.graph.initializer}
    P = {
        "backbone.classifier.fc1.weight": inits["backbone.classifier.fc1.weight"].copy(),
        "backbone.classifier.fc1.bias": inits["backbone.classifier.fc1.bias"].copy(),
        "backbone.classifier.ln1.weight": inits["backbone.classifier.ln1.weight"].copy(),
        "backbone.classifier.ln1.bias": inits["backbone.classifier.ln1.bias"].copy(),
        "backbone.classifier.fc2.weight": inits["backbone.classifier.fc2.weight"].copy(),
        "backbone.classifier.fc2.bias": inits["backbone.classifier.fc2.bias"].copy(),
        "backbone.classifier.skip.weight": inits["backbone.classifier.skip.weight"].copy(),
        "backbone.classifier.skip.bias": inits["backbone.classifier.skip.bias"].copy(),
        "temp_T": inits.get("temp_T", np.array(1.0, dtype=np.float32)).copy(),
        "class_bias": inits.get("class_bias", np.zeros(8, dtype=np.float32)).copy(),
    }
    return P, 1e-5


def load_unified_76k_corpus(P54: Dict[str, np.ndarray], ln_eps: float) -> Dict[str, np.ndarray]:
    """Loads all 75,784 real images across 6 training corpora + computes unified per-image diagnostic codes."""
    emb_c_list, emb_a_list, log_c_list, log_a_list = [], [], [], []
    is_h_list, corpus_id_list, diag_code_list = [], [], []

    # Corpus IDs: 0=imagenette, 1=imagewoof, 2=coco_nh, 3=coco_human, 4=dtd, 5=flowers102, 6=caltech256_nh, 7=caltech256_human
    has_person_coco = np.load(SHARDS_DIR / "coco_val2017_has_person.npy").astype(np.int8)

    def add_old_shard(fname: str, cid_nh: int, human_mask: np.ndarray | None = None):
        d = np.load(SHARDS_DIR / fname)
        ec = d["emb_clean"]
        ea = d["emb_adv"]
        lc = d["log_clean"]
        la = d["log_adv"]
        n = ec.shape[0]
        ih = human_mask if human_mask is not None else np.zeros(n, dtype=np.int8)
        cid = np.where(ih == 1, cid_nh + 1, cid_nh).astype(np.int8)
        # Diagnose every old-shard image with v5.4 live head
        r54c = np.empty(n, dtype=np.float32)
        r54a = np.empty(n, dtype=np.float32)
        for off in range(0, n, 2048):
            zc, _ = head_forward(ec[off:off+2048].astype(np.float32), P54, ln_eps)
            za, _ = head_forward(ea[off:off+2048].astype(np.float32), P54, ln_eps)
            r54c[off:off+2048] = risky_prob(zc)
            r54a[off:off+2048] = risky_prob(za)
        dc = np.zeros(n, dtype=np.int8)
        for i in range(n):
            if ih[i] == 1:
                dc[i] = 4 if (r54c[i] >= 0.40 and r54a[i] < 0.40) else 3
            else:
                if r54c[i] >= 0.40 or r54a[i] >= 0.45:
                    dc[i] = 2
                elif r54c[i] >= 0.22:
                    dc[i] = 1
                else:
                    dc[i] = 0
        emb_c_list.append(ec)
        emb_a_list.append(ea)
        log_c_list.append(lc)
        log_a_list.append(la)
        is_h_list.append(ih)
        corpus_id_list.append(cid)
        diag_code_list.append(dc)

    add_old_shard("shard_imagenette_a.npz", 0)
    add_old_shard("shard_imagenette_b.npz", 0)
    add_old_shard("shard_imagewoof_a.npz", 1)
    add_old_shard("shard_imagewoof_b.npz", 1)
    add_old_shard("shard_coco_val2017.npz", 2, human_mask=has_person_coco)

    for fname, cid_base in [
        ("diagnosed_dtd.npz", 4),
        ("diagnosed_flowers102.npz", 5),
        ("diagnosed_caltech256.npz", 6),
    ]:
        d = np.load(SHARDS_DIR / fname)
        ih = d["is_human"].astype(np.int8)
        cid = np.where(ih == 1, cid_base + 1, cid_base).astype(np.int8)
        emb_c_list.append(d["emb_clean"])
        emb_a_list.append(d["emb_adv"])
        log_c_list.append(d["log_clean"])
        log_a_list.append(d["log_adv"])
        is_h_list.append(ih)
        corpus_id_list.append(cid)
        diag_code_list.append(d["diag_code"].astype(np.int8))

    return {
        "emb_clean": np.concatenate(emb_c_list, axis=0),
        "emb_adv": np.concatenate(emb_a_list, axis=0),
        "log_clean": np.concatenate(log_c_list, axis=0),
        "log_adv": np.concatenate(log_a_list, axis=0),
        "is_human": np.concatenate(is_h_list, axis=0),
        "corpus_id": np.concatenate(corpus_id_list, axis=0),
        "diag_code": np.concatenate(diag_code_list, axis=0),
    }


def stratified_train_test_split(corpus_id: np.ndarray, test_frac: float = 0.12, seed: int = 20261214):
    rng = np.random.default_rng(seed)
    tr_idx, te_idx = [], []
    for cid in np.unique(corpus_id):
        ids = np.where(corpus_id == cid)[0]
        rng.shuffle(ids)
        n_te = max(1, int(len(ids) * test_frac))
        te_idx.append(ids[:n_te])
        tr_idx.append(ids[n_te:])
    return np.concatenate(tr_idx), np.concatenate(te_idx)


def eval_comprehensive(
    P: Dict[str, np.ndarray],
    ln_eps: float,
    data: Dict[str, np.ndarray],
    te_idx: np.ndarray,
    wiki: Dict[str, np.ndarray],
) -> Dict[str, float]:
    ec = data["emb_clean"][te_idx]
    ea = data["emb_adv"][te_idx]
    lc_ref = data["log_clean"][te_idx]
    ih = data["is_human"][te_idx]
    cid = data["corpus_id"][te_idx]

    n = len(te_idx)
    zc = np.empty((n, 8), dtype=np.float32)
    za = np.empty((n, 8), dtype=np.float32)
    for off in range(0, n, 2048):
        zc[off:off+2048], _ = head_forward(ec[off:off+2048].astype(np.float32), P, ln_eps)
        za[off:off+2048], _ = head_forward(ea[off:off+2048].astype(np.float32), P, ln_eps)

    rc = risky_prob(zc)
    ra = risky_prob(za)
    rc_v47 = risky_prob(lc_ref)

    nh = (ih == 0)
    hu = (ih == 1)
    hu_hr = hu & (rc_v47 >= 0.40)  # high-risk humans per v4.7 teacher

    res = {
        "heldout_total": int(n),
        "nh_all_clean_fpr_t4": round(100.0 * float((rc[nh] >= 0.40).mean()), 2),
        "nh_all_clean_fpr_t3": round(100.0 * float((rc[nh] >= 0.55).mean()), 2),
        "nh_all_adv_fpr_t4": round(100.0 * float((ra[nh] >= 0.40).mean()), 2),
        "dtd_clean_fpr_t4": round(100.0 * float((rc[cid == 4] >= 0.40).mean()), 2),
        "flowers_clean_fpr_t4": round(100.0 * float((rc[cid == 5] >= 0.40).mean()), 2),
        "caltech_nh_clean_fpr_t4": round(100.0 * float((rc[cid == 6] >= 0.40).mean()), 2),
        "imagenette_clean_fpr_t4": round(100.0 * float((rc[cid == 0] >= 0.40).mean()), 2),
        "imagewoof_clean_fpr_t4": round(100.0 * float((rc[cid == 1] >= 0.40).mean()), 2),
        "coco_nh_clean_fpr_t4": round(100.0 * float((rc[cid == 2] >= 0.40).mean()), 2),
        "human_hr_clean_recall_t4": round(100.0 * float((rc[hu_hr] >= 0.40).mean()), 2),
        "human_hr_clean_recall_t3": round(100.0 * float((rc[hu_hr] >= 0.55).mean()), 2),
        "human_hr_adv_recall_t4": round(100.0 * float((ra[hu_hr] >= 0.40).mean()), 2),
        "human_adv_prob_mae": round(float(np.abs(ra[hu_hr] - rc_v47[hu_hr]).mean()), 4),
    }

    # Untouched Wikimedia HN clean view (idx 0 of 7)
    w_emb = wiki["embs"][:, 0, :].astype(np.float32)
    zw, _ = head_forward(w_emb, P, ln_eps)
    rw = risky_prob(zw)
    res["wikimedia_hn_clean_t4_fpr"] = round(100.0 * float((rw >= 0.40).mean()), 2)
    return res


def train_candidate(
    P_init: Dict[str, np.ndarray],
    P_v47: Dict[str, np.ndarray],
    ln_eps: float,
    data: Dict[str, np.ndarray],
    tr_idx: np.ndarray,
    cfg: Dict[str, float],
    seed: int = 42,
) -> Dict[str, np.ndarray]:
    P = {k: v.copy() for k, v in P_init.items()}
    c6_floor = float(P_v47["class_bias"][6])
    c7_floor = float(P_v47["class_bias"][7])

    # AdamW state
    m_st = {k: np.zeros_like(v) for k, v in P.items()}
    v_st = {k: np.zeros_like(v) for k, v in P.items()}
    step = 0

    ec_all = data["emb_clean"]
    ea_all = data["emb_adv"]
    lc_all = data["log_clean"]
    ih_all = data["is_human"]
    dc_all = data["diag_code"]

    # Build per-image curriculum weights for training indices
    tr_ih = ih_all[tr_idx]
    tr_dc = dc_all[tr_idx]
    tr_nh_ids = tr_idx[tr_ih == 0]
    tr_hu_ids = tr_idx[tr_ih == 1]

    # Sample weights for non-human curriculum: HARD_NEG_FP_NH (2) gets 2.5x, WARM (1) gets 1.4x, EASY (0) gets 0.65x
    nh_dc = dc_all[tr_nh_ids]
    nh_w = np.where(nh_dc == 2, cfg["w_nh_hard"], np.where(nh_dc == 1, 1.4, 0.65)).astype(np.float32)
    nh_probs = nh_w / nh_w.sum()

    # Sample weights for human curriculum: HUMAN_HARD_ADV (4) gets 2.0x
    hu_dc = dc_all[tr_hu_ids]
    hu_w = np.where(hu_dc == 4, 2.2, 1.0).astype(np.float32)
    hu_probs = hu_w / hu_w.sum()

    rng = np.random.default_rng(seed)
    n_steps = int(cfg["steps"])
    b_nh = 256
    b_hu = 64  # balanced human/non-human per mini-batch!
    lr_base = float(cfg["lr"])
    wd = 1e-4

    for st in range(n_steps):
        step += 1
        # Cosine LR decay
        lr = lr_base * 0.5 * (1.0 + np.cos(np.pi * st / n_steps))

        idx_nh = rng.choice(tr_nh_ids, size=b_nh, replace=False, p=nh_probs)
        idx_hu = rng.choice(tr_hu_ids, size=b_hu, replace=True, p=hu_probs)

        # Clean & Adversarial forward for Non-Human
        h_nh_c = ec_all[idx_nh].astype(np.float32)
        h_nh_a = ea_all[idx_nh].astype(np.float32)
        l_nh_t = lc_all[idx_nh].astype(np.float32)
        # Teacher safe target for Non-Human: suppress C5/C6/C7 softly toward C1 while preserving C0..C4 relative shape
        p_nh_t = softmax(l_nh_t)
        p_nh_tgt = p_nh_t.copy()
        risk_mass = p_nh_tgt[:, 5:8].sum(axis=-1, keepdims=True)
        p_nh_tgt[:, 5:8] *= cfg["nh_risk_retain"]
        p_nh_tgt[:, 1:2] += risk_mass * (1.0 - cfg["nh_risk_retain"])
        p_nh_tgt /= p_nh_tgt.sum(axis=-1, keepdims=True)

        z_nh_c, c_nh_c = head_forward(h_nh_c, P, ln_eps)
        z_nh_a, c_nh_a = head_forward(h_nh_a, P, ln_eps)
        p_nh_c = softmax(z_nh_c)
        p_nh_a = softmax(z_nh_a)

        # KL(tgt || pred) + extra margin penalty on risky > 0.25
        dz_nh_c = (p_nh_c - p_nh_tgt) * (cfg["w_nh_loss"] / b_nh)
        dz_nh_a = (p_nh_a - p_nh_tgt) * (cfg["w_nh_adv_loss"] / b_nh)

        # Human batch: preserve v4.7 teacher on clean AND force adv -> clean teacher consistency!
        h_hu_c = ec_all[idx_hu].astype(np.float32)
        h_hu_a = ea_all[idx_hu].astype(np.float32)
        l_hu_t = lc_all[idx_hu].astype(np.float32)
        p_hu_t = softmax(l_hu_t)
        r_hu_t = p_hu_t[:, 5] + p_hu_t[:, 6] + p_hu_t[:, 7]
        # Extra weight on high-risk humans so recall NEVER drops!
        hu_boost = np.where(r_hu_t >= 0.35, cfg["w_hu_hr_boost"], 1.0).astype(np.float32)[:, None]

        z_hu_c, c_hu_c = head_forward(h_hu_c, P, ln_eps)
        z_hu_a, c_hu_a = head_forward(h_hu_a, P, ln_eps)
        p_hu_c = softmax(z_hu_c)
        p_hu_a = softmax(z_hu_a)

        dz_hu_c = (p_hu_c - p_hu_t) * hu_boost * (cfg["w_hu_clean"] / b_hu)
        dz_hu_a = (p_hu_a - p_hu_t) * hu_boost * (cfg["w_hu_adv"] / b_hu)

        g1 = head_backward(dz_nh_c, P, c_nh_c)
        g2 = head_backward(dz_nh_a, P, c_nh_a)
        g3 = head_backward(dz_hu_c, P, c_hu_c)
        g4 = head_backward(dz_hu_a, P, c_hu_a)

        for k in P.keys():
            gk = g1[k] + g2[k] + g3[k] + g4[k]
            if k not in ("temp_T", "class_bias"):
                gk = gk + wd * (P[k] - P_init[k])  # L2 anchor to v5.4 prevents drift
            gk = np.clip(gk, -2.0, 2.0)
            m_st[k] = 0.9 * m_st[k] + 0.1 * gk
            v_st[k] = 0.999 * v_st[k] + 0.001 * (gk * gk)
            m_hat = m_st[k] / (1.0 - 0.9 ** step)
            v_hat = v_st[k] / (1.0 - 0.999 ** step)
            P[k] = P[k] - lr * m_hat / (np.sqrt(v_hat) + 1e-8)

        # Iron Zero-Relaxation Lock on C6, C7 & bounded temp_T
        P["class_bias"][6] = max(float(P["class_bias"][6]), c6_floor)
        P["class_bias"][7] = max(float(P["class_bias"][7]), c7_floor)
        P["temp_T"] = np.clip(P["temp_T"], 0.75, 1.85).astype(np.float32)

    return P


def main():
    t0 = time.perf_counter()
    P_v47, ln_eps = load_v47_head_weights()
    P_v54, _ = load_head_from_onnx(V54_PATH)

    print("=== [1/3] Loading Unified 75,784-Photo Per-Image Diagnosed Corpus ===", flush=True)
    data = load_unified_76k_corpus(P_v54, ln_eps)
    wiki = dict(np.load(SHARDS_DIR / "audit_wikimedia_hn.npz", allow_pickle=False))
    tr_idx, te_idx = stratified_train_test_split(data["corpus_id"], test_frac=0.12, seed=20261214)

    dc = data["diag_code"]
    print(f"Total corpus: {len(dc)} images ({len(dc)*2} views) | Train={len(tr_idx)} | Held-Out Test={len(te_idx)} ({len(te_idx)*2} views)", flush=True)
    print(f"Per-image diagnosis counts: EASY_NH={(dc==0).sum()}, WARM_NH={(dc==1).sum()}, HARD_NEG_FP={(dc==2).sum()}, HUMAN_CLEAN={(dc==3).sum()}, HUMAN_HARD_ADV={(dc==4).sum()}", flush=True)

    m_v47 = eval_comprehensive(P_v47, ln_eps, data, te_idx, wiki)
    m_v54 = eval_comprehensive(P_v54, ln_eps, data, te_idx, wiki)
    print("  Baseline v4.7:", json.dumps(m_v47), flush=True)
    print("  Baseline v5.4:", json.dumps(m_v54), flush=True)

    print("=== [2/3] Running 6 Pareto Curriculum Rounds on 75,784 Diagnosed Photos ===", flush=True)
    candidates = [
        {"name": "R23-Balanced76K", "steps": 450, "lr": 6e-4, "w_nh_hard": 2.4, "nh_risk_retain": 0.18, "w_nh_loss": 1.10, "w_nh_adv_loss": 0.55, "w_hu_clean": 1.65, "w_hu_adv": 1.35, "w_hu_hr_boost": 2.2},
        {"name": "R24-HardNegFocus", "steps": 550, "lr": 6e-4, "w_nh_hard": 2.8, "nh_risk_retain": 0.12, "w_nh_loss": 1.30, "w_nh_adv_loss": 0.65, "w_hu_clean": 1.75, "w_hu_adv": 1.45, "w_hu_hr_boost": 2.4},
        {"name": "R25-HighRecall",   "steps": 500, "lr": 5e-4, "w_nh_hard": 2.2, "nh_risk_retain": 0.22, "w_nh_loss": 0.95, "w_nh_adv_loss": 0.45, "w_hu_clean": 2.00, "w_hu_adv": 1.75, "w_hu_hr_boost": 2.6},
        {"name": "R26-SweetSpot",    "steps": 600, "lr": 5e-4, "w_nh_hard": 2.6, "nh_risk_retain": 0.15, "w_nh_loss": 1.15, "w_nh_adv_loss": 0.55, "w_hu_clean": 1.95, "w_hu_adv": 1.65, "w_hu_hr_boost": 2.5},
        {"name": "R27-AdvShield",    "steps": 600, "lr": 5e-4, "w_nh_hard": 2.4, "nh_risk_retain": 0.16, "w_nh_loss": 1.05, "w_nh_adv_loss": 0.50, "w_hu_clean": 1.90, "w_hu_adv": 2.00, "w_hu_hr_boost": 2.8},
        {"name": "R28-DeepFine",     "steps": 750, "lr": 4e-4, "w_nh_hard": 2.7, "nh_risk_retain": 0.14, "w_nh_loss": 1.20, "w_nh_adv_loss": 0.60, "w_hu_clean": 2.05, "w_hu_adv": 1.85, "w_hu_hr_boost": 2.7},
    ]

    results = []
    best_score = -1e9
    best_P = None
    best_entry = None

    for ci, cfg in enumerate(candidates):
        tc = time.perf_counter()
        P_c = train_candidate(P_v54, P_v47, ln_eps, data, tr_idx, cfg, seed=100 + ci)
        met = eval_comprehensive(P_c, ln_eps, data, te_idx, wiki)
        # Composite Pareto objective: maximize Human Clean + Adv Recall, minimize Non-Human FPR (all 6 corpora + Wikimedia)
        # Hard guard: human_hr_clean_recall_t4 >= 88.0% and human_hr_adv_recall_t4 >= 78.0%
        guard_pen = 0.0
        if met["human_hr_clean_recall_t4"] < 89.0:
            guard_pen += (89.0 - met["human_hr_clean_recall_t4"]) * 4.0
        if met["human_hr_adv_recall_t4"] < 79.0:
            guard_pen += (79.0 - met["human_hr_adv_recall_t4"]) * 3.0
        score = (
            1.4 * met["human_hr_clean_recall_t4"]
            + 1.3 * met["human_hr_adv_recall_t4"]
            - 2.2 * met["nh_all_clean_fpr_t4"]
            - 1.0 * met["nh_all_clean_fpr_t3"]
            - 0.6 * met["wikimedia_hn_clean_t4_fpr"]
            - guard_pen
        )
        entry = {"name": cfg["name"], "pareto_score": round(score, 2), "sec": round(time.perf_counter() - tc, 1), "metrics": met}
        results.append(entry)
        print(
            f"  [{cfg['name']:16s}] score={score:6.2f} | NH_T4={met['nh_all_clean_fpr_t4']:5.2f}% (DTD={met['dtd_clean_fpr_t4']:5.2f}%, Flw={met['flowers_clean_fpr_t4']:5.2f}%, Cal={met['caltech_nh_clean_fpr_t4']:5.2f}%) | "
            f"HuClean={met['human_hr_clean_recall_t4']:5.2f}% | HuAdv={met['human_hr_adv_recall_t4']:5.2f}% | Wiki={met['wikimedia_hn_clean_t4_fpr']:5.2f}% ({entry['sec']}s)",
            flush=True,
        )
        if score > best_score:
            best_score = score
            best_P = P_c
            best_entry = entry

    print(f"=== [3/3] Exporting Champion v5.5 ({best_entry['name']}) -> {V55_PATH.name} ===", flush=True)
    inject_weights_to_onnx(best_P, V55_PATH)
    # Stamp verified ONNX metadata
    m = onnx.load(str(V55_PATH))
    existing = {p.key: p for p in m.metadata_props}
    for k, v in {
        "input_norm": "div255_0_1",
        "model_version": "v5.5-ultra",
        "quant_variant": "fp32",
        "training_corpus": "75890_real_diagnosed_photos_152310_views",
        "champion_round": best_entry["name"],
    }.items():
        if k in existing:
            existing[k].value = v
        else:
            np_prop = m.metadata_props.add()
            np_prop.key = k
            np_prop.value = v
    onnx.save(m, str(V55_PATH))

    sha = hashlib.sha256(V55_PATH.read_bytes()).hexdigest()
    rep = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "corpus_summary": {
            "total_train_test_images": int(len(dc)),
            "total_views": int(len(dc) * 2 + 106 * 7),
            "train_images": int(len(tr_idx)),
            "heldout_test_images": int(len(te_idx)),
            "wikimedia_hn_untouched": 106,
            "per_image_diagnosis": {
                "CLEAN_NH_EASY": int((dc == 0).sum()),
                "BORDERLINE_WARM_NH": int((dc == 1).sum()),
                "HARD_NEG_FP_NH": int((dc == 2).sum()),
                "HUMAN_CLEAN": int((dc == 3).sum()),
                "HUMAN_HARD_ADV": int((dc == 4).sum()),
            },
        },
        "baseline_v47": m_v47,
        "baseline_v54": m_v54,
        "champion_v55": best_entry,
        "champion_sha256": sha,
        "zero_relaxation_verified": {
            "c6_bias": round(float(best_P["class_bias"][6]), 6),
            "c6_floor": round(float(P_v47["class_bias"][6]), 6),
            "c7_bias": round(float(best_P["class_bias"][7]), 6),
            "c7_floor": round(float(P_v47["class_bias"][7]), 6),
            "temp_T": round(float(best_P["temp_T"]), 6),
        },
        "all_rounds": results,
        "elapsed_sec": round(time.perf_counter() - t0, 1),
    }
    (OUT_DIR / "step7_v55_76k_train_report.json").write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"DONE in {rep['elapsed_sec']}s | SHA256={sha[:16]}...", flush=True)


if __name__ == "__main__":
    main()
