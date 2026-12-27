namespace Magen.Inspect;

/// <summary>
/// VISION RULES ENGINE ⟲ prompt §3: combines stage-2 pixel heuristics with
/// stage-3 AI semantic labels (YOLO/MediaPipe class map) into the terminal
/// funnel decision for images and sampled video frames.
///
/// RULES (⟲ prompt example + fail-safe doctrine 05.6):
/// • skin &lt;1.5% ⇒ Allow (stage-2 short-circuit echo)
/// • label Face/Hand ⇒ Allow (legitimate skin ⟲ prompt)
/// • label Torso/OtherSkin, skin ≥10% ⇒ Block (the prompt's flagship rule)
/// • AI unavailable (worker down) ⇒ degraded-but-decided:
///   skin ≥25% ⇒ Block; skin ≥10% ⇒ AllowWithFlag (HITL feed); else Allow.
/// </summary>
internal static class VisionRulesEngine
{
    internal enum VisionLabel : byte
    { None = 0, Background = 1, Face = 2, Hand = 3, Torso = 4, OtherSkin = 5 }

    public enum Verdict : byte { Allow = 0, Block = 1, AllowWithFlag = 2 }

    private static readonly double ShortCircuitPct = 1.5;
    private static readonly double BlockThresholdPct = 10.0;
    private static readonly double NoAiBlockPct = 25.0;
    private static readonly double FlagThresholdPct = 10.0;

    public static Verdict Combine(in PixelHeuristicsEngine.PixelHeuristicResult h,
        VisionLabel? label)
    {
        // LOW-45 (SCR-20261226-22): Fail-closed on NaN/Infinity SkinPercent and honor VisionLabel.Background explicitly.
        if (!double.IsFinite(h.SkinPercent))
            return Verdict.Block;

        // Zero-FN (SCR-20261214-17): Evaluate explicit Vision AI Torso/OtherSkin labels BEFORE SkinPercent < 1.5 short-circuit.
        if (label is VisionLabel.Torso or VisionLabel.OtherSkin)
            return h.SkinPercent >= BlockThresholdPct
                ? Verdict.Block : Verdict.AllowWithFlag;

        if (h.SkinPercent < ShortCircuitPct) return Verdict.Allow;

        if (label is VisionLabel.Face or VisionLabel.Hand or VisionLabel.Background)
            return Verdict.Allow; // legitimate skin ⟲ prompt

        // No AI verdict — degrade gracefully but always decide ⟲ fail-safe:
        if (h.SkinPercent >= NoAiBlockPct)
            return Verdict.Block;
        if (h.SkinPercent >= FlagThresholdPct)
            return Verdict.AllowWithFlag;
        return Verdict.Allow;
    }
}
