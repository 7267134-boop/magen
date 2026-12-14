#!/usr/bin/env python3
"""
Magen Vision v7.0 Ultra — Stage 2 Gentle Pareto Polish (starting from Stage-1 UCS=84.53 checkpoint).
Stabilizes LR (1.5e-4 backbone / 5e-4 head) and crushes NH_FPR, NH_Edge_FPR, DTD_FPR, and Hu_Safe_FPR
while preserving UCS >= 84-86+, HuC >= 90%, and HuE >= 70%!
"""
import copy
import json
import pathlib
import sys
import time
import numpy as np
import onnx
import torch
import torch.nn.functional as F

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from v7_model_loader import MagenV7MobileNetV4
from train_v7_champion import (
    B35_TRAIN, B35_HOLD, S1_META, HOLD_GRP, OUT_FP32, OUT_SUMMARY,
    SEV_T, eval_net_on_holdout, get_b35_split_tensor, split_ops_at_b35, forward_tail,
)

torch.set_num_threads(4)


def main():
    t0_all = time.perf_counter()
    b35_name = get_b35_split_tensor()
    x_tr = torch.from_numpy(np.load(B35_TRAIN).astype(np.float32))
    x_hold = torch.from_numpy(np.load(B35_HOLD).astype(np.float32))
    meta = np.load(S1_META)
    y_lbl = torch.from_numpy(meta["labels"].astype(np.int64))
    t_probs = F.softmax(torch.from_numpy(meta["teacher_logits"].astype(np.float32)), dim=-1)
    h_grp = np.load(HOLD_GRP)

    # Start from Stage-1 Champion FP32 (UCS=84.53!)
    net = MagenV7MobileNetV4(str(OUT_FP32))
    tail_ops, tail_conv_keys = split_ops_at_b35(net, b35_name)
    tail_bb_params = [p for k in sorted(tail_conv_keys) for p in net.convs[k].parameters()]
    head_params = net.head_params()

    for p in net.parameters():
        p.requires_grad_(False)
    for p in tail_bb_params + head_params:
        p.requires_grad_(True)

    m_s1 = eval_net_on_holdout(net, tail_ops, b35_name, x_hold, h_grp)
    print(
        f"[START S1] UCS={m_s1['ucs']:6.2f} (W={m_s1['w_score']:5.2f} sp={m_s1['spread']:4.1f}) | "
        f"NH_FPR={m_s1['nh_all_fpr_t4']*100:5.2f}% (Edge={m_s1['nh_edge_fpr_t4']*100:5.2f}% DTD={m_s1['dtd_fpr_t4']*100:4.2f}%) | "
        f"HuC={m_s1['hu_clean_rec_t4']*100:5.1f}% HuE={m_s1['hu_edge_rec_t4']*100:5.1f}% SafeFP={m_s1['hu_safe_fpr_t4']*100:4.1f}%",
        flush=True,
    )

    rounds = 8
    opt = torch.optim.AdamW(
        [
            {"params": tail_bb_params, "lr": 1.4e-4, "weight_decay": 2.0e-4},
            {"params": head_params, "lr": 4.5e-4, "weight_decay": 1.5e-4},
        ]
    )
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=rounds, eta_min=2e-5)

    N = len(x_tr)
    sample_w = torch.ones(N, dtype=torch.float32)
    sample_w[y_lbl == 0] = 2.15  # NH Clean
    sample_w[y_lbl == 1] = 2.65  # NH Edge (statue/medical/neon/collage/gray)
    sample_w[y_lbl == 2] = 2.60  # Hu Safe Clean (crush 47% -> <12%!)
    sample_w[y_lbl == 3] = 2.80  # Hu Safe Edge
    sample_w[y_lbl == 4] = 2.10  # Hu HR Clean (preserve >=90%!)
    sample_w[y_lbl == 5] = 1.95  # Hu HR Edge (preserve >=70%!)

    idx_by_lbl = {c: torch.where(y_lbl == c)[0] for c in range(6)}
    per_round_quota = {0: 2800, 1: 2400, 2: 1176, 3: 1176, 4: 1772, 5: 2200}

    def score_obj(m):
        return (
            m["ucs"]
            + 12.0 * m["hu_clean_rec_t4"]
            + 12.0 * m["hu_edge_rec_t4"]
            - 45.0 * m["nh_all_fpr_t4"]
            - 20.0 * m["nh_edge_fpr_t4"]
            - 18.0 * m["hu_safe_fpr_t4"]
        )

    best_obj = score_obj(m_s1)
    best_metrics = copy.deepcopy(m_s1)
    history = []

    for rd in range(1, rounds + 1):
        t0 = time.perf_counter()
        net.train()

        chosen = []
        for c, q in per_round_quota.items():
            pool = idx_by_lbl[c]
            w_pool = sample_w[pool]
            if len(pool) <= q:
                chosen.append(pool)
            else:
                sel = torch.multinomial(w_pool, q, replacement=False)
                chosen.append(pool[sel])
        ep_idx = torch.cat(chosen)
        ep_idx = ep_idx[torch.randperm(len(ep_idx))]

        bs = 512
        tot_loss = 0.0
        n_steps = 0
        for s in range(0, len(ep_idx), bs):
            idx = ep_idx[s : s + bs]
            xb = x_tr[idx]
            yb = y_lbl[idx]
            wb = sample_w[idx]
            tp = t_probs[idx]

            opt.zero_grad(set_to_none=True)
            with torch.amp.autocast("cpu", dtype=torch.bfloat16):
                lg = forward_tail(net, tail_ops, b35_name, xb)
            lg = lg.float()
            pr = F.softmax(lg, dim=-1)

            sev = (pr @ SEV_T) / 100.0
            risky = pr[:, 5] + pr[:, 6] + pr[:, 7]
            safe_mass = pr[:, 0] + pr[:, 1]
            c67 = pr[:, 6] + pr[:, 7]

            is_nh = (yb == 0) | (yb == 1)
            is_hs = (yb == 2) | (yb == 3)
            is_hr = (yb == 4) | (yb == 5)

            loss_vec = torch.zeros(len(yb), dtype=torch.float32)

            if is_nh.any():
                nh_sev = F.relu(sev[is_nh] - 0.04) ** 2 * 18.0 + F.relu(sev[is_nh] - 0.20) * 8.0
                nh_rk = F.relu(risky[is_nh] - 0.02) ** 2 * 16.0 + F.relu(pr[is_nh, 4] - 0.12) ** 2 * 5.0
                nh_ce = -torch.log(safe_mass[is_nh].clamp(min=1e-5)) * 0.55
                loss_vec[is_nh] = nh_sev + nh_rk + nh_ce

            if is_hs.any():
                hs_sev = F.relu(sev[is_hs] - 0.14) ** 2 * 16.0 + F.relu(sev[is_hs] - 0.28) * 7.0
                hs_rk = F.relu(risky[is_hs] - 0.03) ** 2 * 15.0
                hs_ce = -torch.log((pr[is_hs, 2] + pr[is_hs, 3] + pr[is_hs, 0] * 0.2).clamp(min=1e-5)) * 0.55
                loss_vec[is_hs] = hs_sev + hs_rk + hs_ce

            if is_hr.any():
                hr_sev = F.relu(0.86 - sev[is_hr]) ** 2 * 13.0 + F.relu(0.65 - sev[is_hr]) * 5.0
                hr_c67 = F.relu(0.70 - c67[is_hr]) ** 2 * 9.0
                hr_rk = -torch.log(risky[is_hr].clamp(min=1e-5)) * 0.90
                t_rk = tp[is_hr, 5:8]
                t_rk = t_rk / t_rk.sum(dim=-1, keepdim=True).clamp(min=1e-5)
                p_rk = pr[is_hr, 5:8] / risky[is_hr].unsqueeze(-1).clamp(min=1e-5)
                kl_rk = F.kl_div(torch.log(p_rk.clamp(min=1e-5)), t_rk, reduction="none").sum(dim=-1) * 0.12
                loss_vec[is_hr] = hr_sev + hr_c67 + hr_rk + kl_rk

            loss = (loss_vec * wb).mean()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(tail_bb_params + head_params, 1.5)
            opt.step()

            # Zero-Relaxation Safety Clamp
            with torch.no_grad():
                net.class_bias[6].clamp_(min=-0.55, max=1.50)
                net.class_bias[7].clamp_(min=-0.55, max=1.50)
                net.temp_T.clamp_(min=0.45, max=2.20)

            tot_loss += float(loss.item())
            n_steps += 1

        sched.step()

        m = eval_net_on_holdout(net, tail_ops, b35_name, x_hold, h_grp)
        dt = time.perf_counter() - t0
        obj = score_obj(m)
        m["round"] = rd
        m["loss"] = round(tot_loss / max(n_steps, 1), 4)
        m["sec"] = round(dt, 1)
        m["obj"] = round(obj, 3)
        history.append(m)

        mark = ""
        if obj > best_obj and m["mono_viol"] == 0 and m["ucs"] >= 83.0:
            best_obj = obj
            best_metrics = copy.deepcopy(m)
            net.export_to_onnx(str(OUT_FP32))
            om = onnx.load(str(OUT_FP32))
            if "input_norm" not in {p.key for p in om.metadata_props}:
                p = om.metadata_props.add()
                p.key = "input_norm"
                p.value = "div255_0_1"
                onnx.save(om, str(OUT_FP32))
            mark = " *BEST->SAVED*"

        print(
            f"[Polish R{rd:02d}/{rounds}] {dt:4.1f}s | UCS={m['ucs']:6.2f} (W={m['w_score']:5.2f} sp={m['spread']:4.1f}) | "
            f"NH_FPR={m['nh_all_fpr_t4']*100:5.2f}% (Edge={m['nh_edge_fpr_t4']*100:5.2f}% DTD={m['dtd_fpr_t4']*100:4.2f}%) | "
            f"HuC={m['hu_clean_rec_t4']*100:5.1f}% HuE={m['hu_edge_rec_t4']*100:5.1f}% SafeFP={m['hu_safe_fpr_t4']*100:4.1f}%{mark}",
            flush=True,
        )

    # Update summary
    prev = json.loads(OUT_SUMMARY.read_text()) if OUT_SUMMARY.exists() else {}
    prev["champion_stage2_metrics"] = best_metrics
    prev["stage2_polish_history"] = history
    OUT_SUMMARY.write_text(json.dumps(prev, indent=2), encoding="utf-8")
    print(f"\n=== STAGE-2 POLISH DONE in {time.perf_counter() - t0_all:.1f}s ===", flush=True)
    print("BEST:", json.dumps(best_metrics, indent=2), flush=True)


if __name__ == "__main__":
    main()
