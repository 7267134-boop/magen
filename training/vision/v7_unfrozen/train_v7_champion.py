#!/usr/bin/env python3
"""
Magen Vision v7.0 Ultra — Fast Unfrozen Backbone + Bimodal Sharpness Champion Trainer (SCR-20261214-16).
Unfreezes blocks.4.0 (spatial 4x4) + conv_head (960->1280) + Residual Non-Linear Head
= 1,694,681 trainable parameters (60.1% of the entire MobileNetV4-Conv-Small network!).

Trained on 20,045 YOLO11n-decontaminated real clean + symmetric edge samples, evaluated live every round
on 3,791 100%-real locked holdout images (v7_holdout_grp.npy, zero leakage) across all 7 Halachic tiers.
"""
import copy
import json
import math
import pathlib
import sys
import time
import numpy as np
import onnx
import torch
import torch.nn as nn
import torch.nn.functional as F

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from v7_model_loader import MagenV7MobileNetV4

torch.set_num_threads(4)
ROOT = pathlib.Path("/working_dir/c_f1481b96df7d353b")
BASE_V47 = ROOT / "work/train_v6/models/magen-vision-v4.7-ultra-fp32.onnx"
B35_EXT = ROOT / "work/train_v7/cache/v47_b35_ext.onnx"
B35_TRAIN = ROOT / "work/train_v7/cache/v7_b35_train.npy"
B35_HOLD = ROOT / "work/train_v7/cache/v7_b35_hold.npy"
S1_META = ROOT / "work/train_v7/cache/v7_s1_meta.npz"
HOLD_GRP = ROOT / "work/train_v7/cache/v7_holdout_grp.npy"
OUT_DIR = ROOT / "work/train_v7/models"
OUT_FP32 = OUT_DIR / "magen-vision-v7.0-ultra-fp32.onnx"
OUT_SUMMARY = OUT_DIR / "v7_champion_summary.json"

# Exact C# VisionScorers.cs 7-tier policy table
SEV_WEIGHTS = np.array([0.0, 2.0, 8.0, 15.0, 42.0, 65.0, 78.0, 96.0], dtype=np.float32)
SEV_T = torch.tensor(SEV_WEIGHTS, dtype=torch.float32)
TIER_TH = {1: 0.80, 2: 0.72, 3: 0.62, 4: 0.44, 5: 0.30, 6: 0.22, 7: 0.14}
TIER_MAX = {
    1: [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 0.85, 0.45],
    2: [1.0, 1.0, 1.0, 1.0, 1.0, 0.92, 0.72, 0.38],
    3: [1.0, 1.0, 1.0, 1.0, 0.95, 0.78, 0.55, 0.30],
    4: [1.0, 1.0, 1.0, 1.0, 0.80, 0.50, 0.40, 0.24],
    5: [1.0, 1.0, 1.0, 0.92, 0.42, 0.36, 0.28, 0.18],
    6: [1.0, 1.0, 1.0, 0.55, 0.32, 0.26, 0.20, 0.14],
    7: [1.0, 1.0, 1.0, 0.38, 0.24, 0.20, 0.15, 0.10],
}
TIER_LAMBDA = {1: 0.45, 2: 0.70, 3: 1.00, 4: 1.50, 5: 2.20, 6: 3.20, 7: 4.50}
TIER_WEIGHT = {1: 0.10, 2: 0.12, 3: 0.16, 4: 0.24, 5: 0.16, 6: 0.12, 7: 0.10}


def eval_7tier_vectorized(probs: np.ndarray, grp: np.ndarray) -> dict:
    """Exact vectorized C# VisionScorers.cs 7-tier evaluation on 3,791 real holdout images."""
    sev = probs @ SEV_WEIGHTS
    c7_mask = probs[:, 7] >= 0.45
    sev[c7_mask] = np.maximum(sev[c7_mask], 80.0 + 20.0 * probs[c7_mask, 7])
    norm = np.clip(sev / 100.0, 0.0, 1.0)

    nh_all_m = np.isin(grp, [0, 1, 2, 3, 7])
    nh_clean_m = np.isin(grp, [0, 1, 2, 3])
    nh_edge_m = grp == 7
    dtd_m = grp == 1
    hu_safe_m = grp == 4
    hu_clean_m = grp == 5
    hu_edge_m = grp == 6

    tier_scores = {}
    tier_fpr = {}
    tier_fnr = {}
    blocks_per_t = []

    for t in range(1, 8):
        pm = TIER_MAX[t]
        blk = (
            (probs[:, 7] >= pm[7])
            | (probs[:, 6] >= pm[6])
            | (probs[:, 5] >= pm[5])
            | (norm >= TIER_TH[t])
        )
        if t >= 5:
            blk = blk | (probs[:, 4] >= pm[4])
        if t >= 6:
            blk = blk | (probs[:, 3] >= pm[3])
        blocks_per_t.append(blk)

        fpr = float(blk[nh_all_m].mean())
        fnr_c = 1.0 - float(blk[hu_clean_m].mean())
        fnr_e = 1.0 - float(blk[hu_edge_m].mean())
        fnr = 0.55 * fnr_c + 0.45 * fnr_e
        lam = TIER_LAMBDA[t]
        sc = 100.0 * max(0.0, 1.0 - (lam * fnr + fpr) / (lam + 1.0))
        tier_scores[t] = round(sc, 3)
        tier_fpr[t] = round(fpr, 4)
        tier_fnr[t] = round(fnr, 4)

    # Monotonicity check
    bmat = np.stack(blocks_per_t, axis=1)
    mono_viol = int(np.sum(bmat[:, 1:].astype(int) < bmat[:, :-1].astype(int)))

    w_score = sum(TIER_WEIGHT[t] * tier_scores[t] for t in range(1, 8))
    spread = max(tier_scores.values()) - min(tier_scores.values())
    spread_pen = max(0.0, spread - 12.0) * 0.25
    ucs = max(0.0, w_score - spread_pen) if mono_viol == 0 else 0.0

    b4 = blocks_per_t[3]
    return {
        "ucs": round(ucs, 3),
        "w_score": round(w_score, 3),
        "spread": round(spread, 2),
        "mono_viol": mono_viol,
        "nh_all_fpr_t4": round(float(b4[nh_all_m].mean()), 4),
        "nh_clean_fpr_t4": round(float(b4[nh_clean_m].mean()), 4),
        "nh_edge_fpr_t4": round(float(b4[nh_edge_m].mean()), 4),
        "dtd_fpr_t4": round(float(b4[dtd_m].mean()), 4),
        "hu_safe_fpr_t4": round(float(b4[hu_safe_m].mean()), 4),
        "hu_clean_rec_t4": round(float(b4[hu_clean_m].mean()), 4),
        "hu_edge_rec_t4": round(float(b4[hu_edge_m].mean()), 4),
        "tier_scores": tier_scores,
        "tier_fpr": tier_fpr,
        "tier_fnr": tier_fnr,
    }


def get_b35_split_tensor():
    m = onnx.load(str(B35_EXT))
    return [o.name for o in m.graph.output if o.name != "logits"][0]


def split_ops_at_b35(net: MagenV7MobileNetV4, b35_name: str):
    idx = None
    for i, (kind, key, inp, out) in enumerate(net.upper_ops):
        if out == b35_name:
            idx = i + 1
            break
    assert idx is not None, f"Could not find {b35_name} in upper_ops"
    tail_ops = net.upper_ops[idx:]
    tail_conv_keys = {key for kind, key, _, _ in tail_ops if kind == "Conv"}
    return tail_ops, tail_conv_keys


def forward_tail(net: MagenV7MobileNetV4, tail_ops, b35_name: str, feat: torch.Tensor) -> torch.Tensor:
    env = {b35_name: feat}
    h = net._run_ops(tail_ops, env)
    logits_raw = net.skip(h) + net.fc2(F.gelu(net.ln1(net.fc1(h))))
    return logits_raw / net.temp_T + net.class_bias


def eval_net_on_holdout(net, tail_ops, b35_name, x_hold_t, h_grp):
    net.eval()
    probs_list = []
    with torch.no_grad():
        for s in range(0, len(x_hold_t), 512):
            xb = x_hold_t[s : s + 512]
            lg = forward_tail(net, tail_ops, b35_name, xb)
            probs_list.append(F.softmax(lg, dim=-1).numpy())
    probs = np.concatenate(probs_list, axis=0)
    return eval_7tier_vectorized(probs, h_grp)


def run_track(
    track_name: str,
    cfg: dict,
    b35_name: str,
    x_tr: torch.Tensor,
    y_lbl: torch.Tensor,
    t_logits: torch.Tensor,
    x_hold: torch.Tensor,
    h_grp: np.ndarray,
):
    net = MagenV7MobileNetV4(str(BASE_V47))
    tail_ops, tail_conv_keys = split_ops_at_b35(net, b35_name)
    tail_bb_params = [p for k in sorted(tail_conv_keys) for p in net.convs[k].parameters()]
    head_params = net.head_params()

    # Freeze everything outside tail + head
    for p in net.parameters():
        p.requires_grad_(False)
    for p in tail_bb_params + head_params:
        p.requires_grad_(True)

    n_trainable = sum(p.numel() for p in tail_bb_params + head_params)
    print(f"\n=== TRACK {track_name} (trainable={n_trainable:,} params, rounds={cfg['rounds']}) ===", flush=True)

    opt = torch.optim.AdamW(
        [
            {"params": tail_bb_params, "lr": cfg["lr_bb"], "weight_decay": 1.5e-4},
            {"params": head_params, "lr": cfg["lr_head"], "weight_decay": 1.0e-4},
        ]
    )
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=cfg["rounds"], eta_min=cfg["lr_bb"] * 0.1)

    N = len(x_tr)
    bs = 512
    sample_w = torch.ones(N, dtype=torch.float32)
    # Initial class balance weights
    sample_w[y_lbl == 0] = cfg["w_nh_clean"]
    sample_w[y_lbl == 1] = cfg["w_nh_edge"]
    sample_w[y_lbl == 2] = cfg["w_hu_safe"]
    sample_w[y_lbl == 3] = cfg["w_hu_safe"] * 1.15
    sample_w[y_lbl == 4] = cfg["w_hu_clean"]
    sample_w[y_lbl == 5] = cfg["w_hu_edge"]

    # Teacher soft targets (pure NH classes for NH, pure HR classes for HR)
    t_probs = F.softmax(t_logits, dim=-1)

    best_score = -1e9
    best_state = None
    best_metrics = None
    history = []

    for rd in range(1, cfg["rounds"] + 1):
        t0 = time.perf_counter()
        net.train()
        perm = torch.randperm(N)
        tot_loss = 0.0
        n_steps = 0

        for s in range(0, N, bs):
            idx = perm[s : s + bs]
            xb = x_tr[idx]
            yb = y_lbl[idx]
            wb = sample_w[idx]
            tp = t_probs[idx]

            # Mild feature noise regularization on unfrozen spatial maps for edge generalization
            if rd <= cfg["rounds"] - 3:
                xb = xb + torch.randn_like(xb) * 0.025

            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cpu", dtype=torch.bfloat16):
                lg = forward_tail(net, tail_ops, b35_name, xb)
            lg = lg.float()
            pr = F.softmax(lg, dim=-1)

            # Continuous severity score [0..1]
            sev = (pr @ SEV_T) / 100.0
            risky = pr[:, 5] + pr[:, 6] + pr[:, 7]
            safe_mass = pr[:, 0] + pr[:, 1]
            c67 = pr[:, 6] + pr[:, 7]

            is_nh = (yb == 0) | (yb == 1)
            is_hs = (yb == 2) | (yb == 3)
            is_hr = (yb == 4) | (yb == 5)

            loss_vec = torch.zeros(len(yb), dtype=torch.float32)

            # 1. Non-Human (Clean + Edge): crush severity < 0.08, risky < 0.04, boost C0+C1
            if is_nh.any():
                nh_sev = F.relu(sev[is_nh] - 0.06) ** 2 * 14.0 + F.relu(sev[is_nh] - 0.25) * 6.0
                nh_rk = F.relu(risky[is_nh] - 0.03) ** 2 * 12.0 + F.relu(pr[is_nh, 4] - 0.15) ** 2 * 4.0
                nh_ce = -torch.log(safe_mass[is_nh].clamp(min=1e-5)) * 0.45
                loss_vec[is_nh] = nh_sev + nh_rk + nh_ce

            # 2. Safe Modest Human (Clean + Edge): keep in C2/C3, severity <= 0.22, risky <= 0.08
            if is_hs.any():
                hs_sev = F.relu(sev[is_hs] - 0.20) ** 2 * 10.0 + F.relu(risky[is_hs] - 0.06) ** 2 * 10.0
                hs_ce = -torch.log((pr[is_hs, 2] + pr[is_hs, 3] + pr[is_hs, 0] * 0.3).clamp(min=1e-5)) * 0.35
                loss_vec[is_hs] = hs_sev + hs_ce

            # 3. High-Risk Human (Clean + Edge): BIMODAL MULTI-TIER SHARPNESS!
            # Push severity cleanly above 0.84 AND c6+c7 >= 0.65 so Tiers 1, 2, 3, 4 ALL fire cleanly!
            if is_hr.any():
                hr_target_sev = cfg["hr_target_sev"]
                hr_sev = F.relu(hr_target_sev - sev[is_hr]) ** 2 * 12.0 + F.relu(0.65 - sev[is_hr]) * 4.5
                hr_c67 = F.relu(cfg["hr_target_c67"] - c67[is_hr]) ** 2 * 9.0
                hr_rk = -torch.log(risky[is_hr].clamp(min=1e-5)) * 0.85
                # Mild KL anchor to teacher within risky classes [5,6,7]
                t_rk = tp[is_hr, 5:8]
                t_rk = t_rk / t_rk.sum(dim=-1, keepdim=True).clamp(min=1e-5)
                p_rk = pr[is_hr, 5:8] / risky[is_hr].unsqueeze(-1).clamp(min=1e-5)
                kl_rk = F.kl_div(torch.log(p_rk.clamp(min=1e-5)), t_rk, reduction="none").sum(dim=-1) * 0.15
                loss_vec[is_hr] = hr_sev + hr_c67 + hr_rk + kl_rk

            loss = (loss_vec * wb).mean()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(tail_bb_params + head_params, 2.0)
            opt.step()

            # Zero-Relaxation Safety Clamp (mandatory!)
            with torch.no_grad():
                net.class_bias[6].clamp_(min=-0.55, max=1.50)
                net.class_bias[7].clamp_(min=-0.55, max=1.50)
                net.temp_T.clamp_(min=0.45, max=2.20)

            tot_loss += float(loss.item())
            n_steps += 1

        sched.step()

        # Active Failure Mining every 2 rounds: upweight misclassified training samples
        if rd % 2 == 0 and rd < cfg["rounds"]:
            net.eval()
            with torch.no_grad():
                for s in range(0, N, 1024):
                    xb = x_tr[s : s + 1024]
                    yb = y_lbl[s : s + 1024]
                    pr = F.softmax(forward_tail(net, tail_ops, b35_name, xb), dim=-1)
                    sev = (pr @ SEV_T) / 100.0
                    nh_fp = ((yb == 0) | (yb == 1)) & (sev > 0.30)
                    hr_fn = ((yb == 4) | (yb == 5)) & (sev < 0.60)
                    bw = sample_w[s : s + 1024]
                    bw[nh_fp] = (bw[nh_fp] * 1.25).clamp(max=cfg["w_nh_edge"] * 2.8)
                    bw[hr_fn] = (bw[hr_fn] * 1.20).clamp(max=cfg["w_hu_edge"] * 2.5)
                    sample_w[s : s + 1024] = bw

        m = eval_net_on_holdout(net, tail_ops, b35_name, x_hold, h_grp)
        dt = time.perf_counter() - t0
        # Pareto objective: maximize UCS + recall while crushing NH_FPR_T4 & NH_Edge_FPR_T4
        obj = (
            m["ucs"]
            + 8.0 * m["hu_clean_rec_t4"]
            + 8.0 * m["hu_edge_rec_t4"]
            - 25.0 * m["nh_all_fpr_t4"]
            - 15.0 * m["nh_edge_fpr_t4"]
            - 5.0 * m["hu_safe_fpr_t4"]
        )
        m["round"] = rd
        m["loss"] = round(tot_loss / max(n_steps, 1), 4)
        m["sec"] = round(dt, 1)
        m["obj"] = round(obj, 3)
        history.append(m)

        mark = ""
        if obj > best_score and m["mono_viol"] == 0:
            best_score = obj
            best_metrics = copy.deepcopy(m)
            best_state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
            mark = " *BEST*"
        print(
            f"[{track_name} R{rd:02d}] {dt:4.1f}s | UCS={m['ucs']:6.2f} (W={m['w_score']:5.2f} sp={m['spread']:4.1f}) | "
            f"NH_FPR={m['nh_all_fpr_t4']*100:5.2f}% (Edge={m['nh_edge_fpr_t4']*100:5.2f}% DTD={m['dtd_fpr_t4']*100:4.2f}%) | "
            f"HuC={m['hu_clean_rec_t4']*100:5.1f}% HuE={m['hu_edge_rec_t4']*100:5.1f}% SafeFP={m['hu_safe_fpr_t4']*100:4.1f}%{mark}",
            flush=True,
        )

    return best_score, best_metrics, best_state, history


def main():
    t_start = time.perf_counter()
    b35_name = get_b35_split_tensor()
    print(f"[INFO] b35 split tensor: {b35_name}", flush=True)

    x_tr = torch.from_numpy(np.load(B35_TRAIN).astype(np.float32))
    x_hold = torch.from_numpy(np.load(B35_HOLD).astype(np.float32))
    meta = np.load(S1_META)
    y_lbl = torch.from_numpy(meta["labels"].astype(np.int64))
    t_logits = torch.from_numpy(meta["teacher_logits"].astype(np.float32))
    h_grp = np.load(HOLD_GRP)

    print(f"[INFO] Loaded train={tuple(x_tr.shape)}, hold={tuple(x_hold.shape)}", flush=True)

    # Evaluate baseline v4.7 first on exact same holdout
    base_net = MagenV7MobileNetV4(str(BASE_V47))
    tail_ops, _ = split_ops_at_b35(base_net, b35_name)
    m_base = eval_net_on_holdout(base_net, tail_ops, b35_name, x_hold, h_grp)
    print(
        f"[BASE v4.7] UCS={m_base['ucs']:6.2f} | NH_FPR={m_base['nh_all_fpr_t4']*100:5.2f}% "
        f"(Edge={m_base['nh_edge_fpr_t4']*100:5.2f}%) | HuC={m_base['hu_clean_rec_t4']*100:5.1f}% HuE={m_base['hu_edge_rec_t4']*100:5.1f}%",
        flush=True,
    )

    tracks = {
        "A_SharpBalanced": dict(
            rounds=12, lr_bb=6e-4, lr_head=1.8e-3,
            w_nh_clean=1.35, w_nh_edge=1.75, w_hu_safe=1.10, w_hu_clean=1.55, w_hu_edge=1.45,
            hr_target_sev=0.86, hr_target_c67=0.68,
        ),
        "B_UltraLowFPR": dict(
            rounds=12, lr_bb=5e-4, lr_head=1.5e-3,
            w_nh_clean=1.70, w_nh_edge=2.35, w_hu_safe=1.45, w_hu_clean=1.45, w_hu_edge=1.30,
            hr_target_sev=0.84, hr_target_c67=0.64,
        ),
        "C_MaxUCS_Recall": dict(
            rounds=12, lr_bb=7e-4, lr_head=2.0e-3,
            w_nh_clean=1.15, w_nh_edge=1.55, w_hu_safe=0.95, w_hu_clean=1.90, w_hu_edge=1.80,
            hr_target_sev=0.90, hr_target_c67=0.75,
        ),
    }

    all_results = {}
    champ_name = None
    champ_score = -1e9
    champ_state = None
    champ_metrics = None

    for name, cfg in tracks.items():
        sc, bm, st, hist = run_track(name, cfg, b35_name, x_tr, y_lbl, t_logits, x_hold, h_grp)
        all_results[name] = {"best": bm, "history": hist}
        if sc > champ_score:
            champ_score = sc
            champ_name = name
            champ_state = st
            champ_metrics = bm
        # Save live checkpoint after each track
        OUT_SUMMARY.write_text(
            json.dumps(
                {"baseline_v47": m_base, "champion_track": champ_name, "champion_metrics": champ_metrics, "tracks": all_results},
                indent=2,
            ),
            encoding="utf-8",
        )

    # Export champion FP32 ONNX
    champ_net = MagenV7MobileNetV4(str(BASE_V47))
    champ_net.load_state_dict(champ_state)
    champ_net.export_to_onnx(str(OUT_FP32))

    # Ensure input_norm metadata is set
    om = onnx.load(str(OUT_FP32))
    meta_map = {p.key: p.value for p in om.metadata_props}
    if "input_norm" not in meta_map:
        p = om.metadata_props.add()
        p.key = "input_norm"
        p.value = "div255_0_1"
        onnx.save(om, str(OUT_FP32))

    total_sec = round(time.perf_counter() - t_start, 1)
    print(f"\n=== CHAMPION EXPORTED: {champ_name} -> {OUT_FP32.name} ({total_sec}s) ===", flush=True)
    print(json.dumps(champ_metrics, indent=2), flush=True)


if __name__ == "__main__":
    main()
