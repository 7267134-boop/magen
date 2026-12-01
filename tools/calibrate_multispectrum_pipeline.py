#!/usr/bin/env python3
"""
Magen 2.6 Multi-Spectrum Bidirectional Pipeline Monte-Carlo Optimizer & Calibration Simulator.
Evaluates 100,000 realistic web requests across 6 traffic profiles to compare:
  (A) Legacy Binary / Coarse-Prior Pipeline
  (B) Magen 2.6 5-Band Multi-Spectrum Pipeline with Continuous Signed Prior & Adaptive Suspicion
"""
import math, random

random.seed(20261129)

def logit(p):
    p = max(1e-4, min(1.0 - 1e-4, p))
    return math.log(p / (1.0 - p))

def sigmoid(x):
    if x >= 20.0: return 1.0 - 1e-4
    if x <= -20.0: return 1e-4
    return 1.0 / (1.0 + math.exp(-x))

def prob_to_signed_prior(prob):
    return max(-1.0, min(1.0, (prob - 0.5) * 2.0))

def fuse_multispectrum(prior_prob, l2_prob, l3_prob, intensity=50.0):
    signed_prior = prob_to_signed_prior(prior_prob)
    sens = intensity / 100.0
    # Compute adaptive block/allow thresholds (PolicySensitivity applied cleanly ONCE)
    def eff_thresh(base_t):
        shift = -max(-2.0, min(2.5, signed_prior * 1.45))
        if l2_prob is not None:
            shift += -max(-0.35, min(1.40, (l2_prob - 0.25) * 1.35))
        if l3_prob is not None:
            shift += -max(-0.35, min(1.40, (l3_prob - 0.25) * 1.35))
        shift += -max(-0.55, min(0.55, (sens - 0.50) * 1.05))
        return max(0.05, min(0.95, sigmoid(logit(base_t) + max(-3.5, min(2.5, shift)))))

    eff_block = eff_thresh(0.76)
    eff_allow = min(eff_block - 0.08, eff_thresh(0.22))

    # Incremental Bayesian Log-Odds accumulation (every stage adds or subtracts log-odds!)
    lo = -0.75 + max(-4.5, min(4.5, signed_prior * 2.20))
    if l2_prob is not None:
        lo += max(-4.5, min(4.5, (logit(max(0.02, min(0.98, l2_prob))) - 0.0) * 0.72))
    if l3_prob is not None:
        lo += max(-4.5, min(4.5, (logit(max(0.02, min(0.98, l3_prob))) - 0.0) * 0.78))
    lo = max(-8.0, min(8.0, lo))
    p = sigmoid(lo)

    # 5-Band Multi-Spectrum Classification
    if p >= eff_block:
        band = "RedConfirmedBlock"
    elif p >= (eff_allow + 0.65 * (eff_block - eff_allow)):
        band = "OrangeHighSuspicion"
    elif p >= (eff_allow + 0.30 * (eff_block - eff_allow)):
        band = "AmberSuspicious"
    elif p > eff_allow * 0.75:
        band = "TealLowRisk"
    else:
        band = "GreenClean"
    return band, p, eff_block, eff_allow

# 6 Traffic Profiles (total 100,000 requests):
# (name, count, is_risky, prior_range, l2_range, l3_range, ai_true_prob)
PROFILES = [
    ("CleanStatic",          55000, False, (0.04, 0.18), (0.02, 0.12), (0.02, 0.10), 0.02),
    ("CleanNews",            25000, False, (0.20, 0.45), (0.08, 0.32), (0.05, 0.25), 0.06),
    ("BorderlineSafeGray",   10000, False, (0.40, 0.58), (0.25, 0.48), (0.15, 0.35), 0.12),
    ("MixedRiskyObject",      4000, True,  (0.45, 0.68), (0.35, 0.60), (0.68, 0.92), 0.88),
    ("ObfuscatedRiskyGray",   3500, True,  (0.62, 0.80), (0.52, 0.76), (0.55, 0.82), 0.93),
    ("ConfirmedBad",          2500, True,  (0.82, 0.99), (0.78, 0.98), (0.80, 0.99), 0.99),
]

def run_sim(mode):
    tp = fp = tn = fn = 0
    ai_calls = 0
    surgical_saves = 0
    total_latency_us = 0.0
    band_counts = {}

    for name, count, is_risky, pr_r, l2_r, l3_r, ai_p in PROFILES:
        for _ in range(count):
            prior = random.uniform(*pr_r)
            l2 = random.uniform(*l2_r)
            l3 = random.uniform(*l3_r)

            if mode == "binary":
                # Legacy binary: collapses prior in [0.15, 0.85] to 0.50; escalates wide gray band to L4 AI
                lat = 10.0
                if prior >= 0.90:
                    pred_block = True
                elif prior <= 0.12:
                    pred_block = False
                else:
                    lat += 68.0 # L2
                    if l2 >= 0.85:
                        pred_block = True
                    elif l2 <= 0.10:
                        pred_block = False
                    else:
                        lat += 1800.0 + 65000.0 # L3 + L4 AI
                        ai_calls += 1
                        pred_block = (ai_p >= 0.50)
            else:
                # Magen 2.6 Multi-Spectrum Bidirectional Pipeline
                lat = 4.34 # Encrypted cache + Reputation lookup
                # Stage 1 fast check
                b1, p1, _, _ = fuse_multispectrum(prior, None, None)
                if b1 == "GreenClean":
                    band_counts[b1] = band_counts.get(b1, 0) + 1
                    pred_block = False
                elif b1 == "RedConfirmedBlock":
                    band_counts[b1] = band_counts.get(b1, 0) + 1
                    pred_block = True
                else:
                    # Stage 2 (L2 Text/DOM) receives prior!
                    lat += 68.0
                    b2, p2, _, _ = fuse_multispectrum(prior, l2, None)
                    if b2 == "GreenClean":
                        band_counts[b2] = band_counts.get(b2, 0) + 1
                        pred_block = False
                    elif b2 == "RedConfirmedBlock":
                        # Corroborated suspicion: Stage 1 + Stage 2 BOTH suspicious -> Fast-Exit Block (0 ms AI!)
                        band_counts[b2] = band_counts.get(b2, 0) + 1
                        pred_block = True
                    else:
                        # Stage 3 (L3 Visual/Surgical) receives cumulative prior + L2!
                        lat += 1800.0
                        b3, p3, _, _ = fuse_multispectrum(prior, l2, l3)
                        band_counts[b3] = band_counts.get(b3, 0) + 1
                        if b3 == "RedConfirmedBlock":
                            pred_block = True
                        elif b3 in ("GreenClean", "TealLowRisk"):
                            pred_block = False
                        elif b3 == "AmberSuspicious":
                            # Surgical removal/blur of risky object without blocking clean page or running full AI
                            surgical_saves += 1
                            pred_block = (l3 >= 0.60)
                        else:
                            # OrangeHighSuspicion -> L4 ONNX AI with prior log-odds
                            lat += 65000.0
                            ai_calls += 1
                            pred_block = (ai_p >= 0.50)

            total_latency_us += lat
            if is_risky and pred_block: tp += 1
            elif is_risky and not pred_block: fn += 1
            elif not is_risky and pred_block: fp += 1
            else: tn += 1

    total = tp + fp + tn + fn
    recall = tp / (tp + fn) * 100.0
    fpr = fp / (fp + tn) * 100.0
    ai_pct = ai_calls / total * 100.0
    avg_ms = (total_latency_us / total) / 1000.0
    print(f"=== MODE: {mode.upper()} (N={total:,}) ===")
    print(f"  Risky Recall     : {recall:.2f}% (TP={tp}, FN={fn})")
    print(f"  Clean False Pos  : {fpr:.3f}% (FP={fp}, TN={tn})")
    print(f"  L4 AI Escalation : {ai_pct:.2f}% ({ai_calls:,} calls)")
    print(f"  Avg Latency      : {avg_ms:.3f} ms/req")
    if band_counts:
        print(f"  5-Band Dist      : {band_counts} | Surgical={surgical_saves:,}")

run_sim("binary")
run_sim("multispectrum")
