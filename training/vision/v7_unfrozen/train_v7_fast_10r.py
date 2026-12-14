#!/usr/bin/env python3
"""
Magen Vision v7.0 Ultra — Ultra-Fast Unfrozen Champion Trainer (1.69M unfrozen params, 60.1% of network).
Per-round checkpointing + dynamic hard-example mining + Bimodal Multi-Tier Sharpness Loss.
Designed to converge in <= 3.5 minutes even under shared CPU throttling!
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
    BASE_V47, B35_TRAIN, B35_HOLD, S1_META, HOLD_GRP, OUT_FP32, OUT_SUMMARY,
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

    net = MagenV7MobileNetV4(str(BASE_V47))
    tail_ops, tail_conv_keys = split_ops_at_b35(net, b35_name)
    tail_bb_params = [p for k in sorted(tail_conv_keys) for p in net.convs[k].parameters()]
    head_params = net.head_params()

    for p in net.parameters():
        p.requires_grad_(False)
    for p in tail_bb_params + head_params:
        p.requires_grad_(True)

    m_base = eval_net_on_holdout(net, tail_ops, b35_name, x_hold, h_grp)
    print(
        f"[BASE v4.7] UCS={m_base['ucs']:6.2f} (W={m_base['w_score']:5.2f} sp={m_base['spread']:4.1f}) | "
        f"NH_FPR={m_base['nh_all_fpr_t4']*100:5.2f}% (Edge={m_base['nh_edge_fpr_t4']*100:5.2f}% DTD={m_base['dtd_fpr_t4']*100:4.2f}%) | "
        f"HuC={m_base['hu_clean_rec_t4']*100:5.1f}% HuE={m_base['hu_edge_rec_t4']*100:5.1f}% SafeFP={m_base['hu_safe_fpr_t4']*100:4.1f}%",
        flush=True,
    )

    rounds = 10
    opt = torch.optim.AdamW(
        [
            {"params": tail_bb_params, "lr": 8e-4, "weight_decay": 1.5e-4},
            {"params": head_params, "lr": 2.4e-3, "weight_decay": 1.0e-4},
        ]
    )
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=rounds, eta_min=1e-4)

    N = len(x_tr)
    sample_w = torch.ones(N, dtype=torch.float32)
    sample_w[y_lbl == 0] = 1.50  # NH Clean
    sample_w[y_lbl == 1] = 2.05  # NH Edge (statue/medical/neon/collage/gray)
    sample_w[y_lbl == 2] = 1.25  # Hu Safe Clean
    sample_w[y_lbl == 3] = 1.40  # Hu Safe Edge
    sample_w[y_lbl == 4] = 1.75  # Hu HR Clean (YOLO-reclaimed!)
    sample_w[y_lbl == 5] = 1.65  # Hu HR Edge

    # Stratified balanced 10,240-sample epoch (2x faster per round, higher gradient SNR!)
    idx_by_lbl = {c: torch.where(y_lbl == c)[0] for c in range(6)}
    per_round_quota = {0: 2560, 1: 2304, 2: 896, 3: 896, 4: 1536, 5: 2048}

    best_obj = -1e9
    best_metrics = None
    best_state = None
    history = []

    for rd in range(1, rounds + 1):
        t0 = time.perf_counter()
        net.train()

        # Weighted sampling without replacement per class so hard mined examples appear more often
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

            if rd <= rounds - 2:
                xb = xb + torch.randn_like(xb) * 0.025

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
                nh_sev = F.relu(sev[is_nh] - 0.05) ** 2 * 16.0 + F.relu(sev[is_nh] - 0.22) * 7.0
                nh_rk = F.relu(risky[is_nh] - 0.025) ** 2 * 14.0 + F.relu(pr[is_nh, 4] - 0.14) ** 2 * 4.5
                nh_ce = -torch.log(safe_mass[is_nh].clamp(min=1e-5)) * 0.50
                loss_vec[is_nh] = nh_sev + nh_rk + nh_ce

            if is_hs.any():
                hs_sev = F.relu(sev[is_hs] - 0.18) ** 2 * 11.0 + F.relu(risky[is_hs] - 0.05) ** 2 * 11.0
                hs_ce = -torch.log((pr[is_hs, 2] + pr[is_hs, 3] + pr[is_hs, 0] * 0.25).clamp(min=1e-5)) * 0.40
                loss_vec[is_hs] = hs_sev + hs_ce

            if is_hr.any():
                hr_sev = F.relu(0.88 - sev[is_hr]) ** 2 * 13.0 + F.relu(0.68 - sev[is_hr]) * 5.0
                hr_c67 = F.relu(0.72 - c67[is_hr]) ** 2 * 10.0
                hr_rk = -torch.log(risky[is_hr].clamp(min=1e-5)) * 0.90
                t_rk = tp[is_hr, 5:8]
                t_rk = t_rk / t_rk.sum(dim=-1, keepdim=True).clamp(min=1e-5)
                p_rk = pr[is_hr, 5:8] / risky[is_hr].unsqueeze(-1).clamp(min=1e-5)
                kl_rk = F.kl_div(torch.log(p_rk.clamp(min=1e-5)), t_rk, reduction="none").sum(dim=-1) * 0.12
                loss_vec[is_hr] = hr_sev + hr_c67 + hr_rk + kl_rk

            loss = (loss_vec * wb).mean()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(tail_bb_params + head_params, 2.0)
            opt.step()

            # Zero-Relaxation Safety Clamp
            with torch.no_grad():
                net.class_bias[6].clamp_(min=-0.55, max=1.50)
                net.class_bias[7].clamp_(min=-0.55, max=1.50)
                net.temp_T.clamp_(min=0.45, max=2.20)

            tot_loss += float(loss.item())
            n_steps += 1

        sched.step()

        # Active Failure Mining on rounds 2, 4, 6, 8
        if rd in (2, 4, 6, 8):
            net.eval()
            with torch.no_grad():
                for s in range(0, N, 1024):
                    xb = x_tr[s : s + 1024]
                    yb = y_lbl[s : s + 1024]
                    pr = F.softmax(forward_tail(net, tail_ops, b35_name, xb), dim=-1)
                    sev = (pr @ SEV_T) / 100.0
                    nh_fp = ((yb == 0) | (yb == 1)) & (sev > 0.28)
                    hr_fn = ((yb == 4) | (yb == 5)) & (sev < 0.62)
                    bw = sample_w[s : s + 1024]
                    bw[nh_fp] = (bw[nh_fp] * 1.30).clamp(max=5.5)
                    bw[hr_fn] = (bw[hr_fn] * 1.25).clamp(max=4.5)
                    sample_w[s : s + 1024] = bw

        m = eval_net_on_holdout(net, tail_ops, b35_name, x_hold, h_grp)
        dt = time.perf_counter() - t0
        obj = (
            m["ucs"]
            + 10.0 * m["hu_clean_rec_t4"]
            + 10.0 * m["hu_edge_rec_t4"]
            - 30.0 * m["nh_all_fpr_t4"]
            - 15.0 * m["nh_edge_fpr_t4"]
            - 6.0 * m["hu_safe_fpr_t4"]
        )
        m["round"] = rd
        m["loss"] = round(tot_loss / max(n_steps, 1), 4)
        m["sec"] = round(dt, 1)
        m["obj"] = round(obj, 3)
        history.append(m)

        mark = ""
        if obj > best_obj and m["mono_viol"] == 0:
            best_obj = obj
            best_metrics = copy.deepcopy(m)
            best_state = {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}
            # Immediately checkpoint ONNX + summary so we NEVER lose progress!
            net.export_to_onnx(str(OUT_FP32))
            om = onnx.load(str(OUT_FP32))
            if "input_norm" not in {p.key for p in om.metadata_props}:
                p = om.metadata_props.add()
                p.key = "input_norm"
                p.value = "div255_0_1"
                onnx.save(om, str(OUT_FP32))
            mark = " *BEST->SAVED*"

        OUT_SUMMARY.write_text(
            json.dumps(
                {
                    "baseline_v47": m_base,
                    "champion_track": "V7_Unfrozen_BimodalSharp_ActiveMining",
                    "champion_metrics": best_metrics,
                    "history": history,
                    "elapsed_sec": round(time.perf_counter() - t0_all, 1),
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        print(
            f"[v7 R{rd:02d}/{rounds}] {dt:4.1f}s | UCS={m['ucs']:6.2f} (W={m['w_score']:5.2f} sp={m['spread']:4.1f}) | "
            f"NH_FPR={m['nh_all_fpr_t4']*100:5.2f}% (Edge={m['nh_edge_fpr_t4']*100:5.2f}% DTD={m['dtd_fpr_t4']*100:4.2f}%) | "
            f"HuC={m['hu_clean_rec_t4']*100:5.1f}% HuE={m['hu_edge_rec_t4']*100:5.1f}% SafeFP={m['hu_safe_fpr_t4']*100:4.1f}%{mark}",
            flush=True,
        )

    print(f"\n=== DONE in {time.perf_counter() - t0_all:.1f}s ===", flush=True)


if __name__ == "__main__":
    main()
