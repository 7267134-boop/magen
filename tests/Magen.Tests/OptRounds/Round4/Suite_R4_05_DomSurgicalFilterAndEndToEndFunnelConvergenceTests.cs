using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.OptRounds.Round4.Suite_R4_05_DomSurgicalFilterAndEndToEndFunnelConvergence;

public sealed class Suite_R4_05_DomSurgicalFilterAndEndToEndFunnelConvergenceTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r4_05_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try { File.AppendAllText(TelemetryPath, $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n"); }
        catch { }
    }

    private static readonly TextScoringEngine Engine = new(new[]
    {
        "porn", "porno", "sexy", "nude", "xxx", "whore", "ass", "boobs",
        "פורנו", "תועבה", "זנות", "עירום", "סקס", "זונה"
    });

    public static IEnumerable<object[]> EndToEndFunnelCases()
    {
        var benignDocs = new[]
        {
            "<html><body><article><h1>מערכות הפעלה ורשתות</h1><p>שיעור בנושא זיכרון וירטואלי וניהול תהליכים.</p></article></body></html>",
            "<html><body><main><h1>Computer Architecture</h1><p>Pipeline hazards, branch prediction, and L1 cache associativity.</p></main></body></html>",
            "<html><body><section><h1>הלכה יומית</h1><p>לימוד משנה וגמרא בבית המדרש.</p></section></body></html>",
            "<html><body><div class='news'><p>תחזית מזג האוויר בישראל לשבוע הקרוב: נאה ונוח.</p></div></body></html>",
            "<html><body><article><p>Научная статья по информатике и алгоритмам сортировки.</p></article></body></html>",
        };
        var hostileDocs = new[]
        {
            "<html><body><div><p>Watch free p0rn0 and seeeeexy clips</p></div></body></html>",
            "<html><body><div><p>תוכן תו״עבה וזנ״ות וע״ירום</p></div></body></html>",
            "<html><body><div><p>Hidden \u202Enrop\u202C and \u0440\u03BFrn evasion</p></div></body></html>",
            "<html><body><div><p>Click for wh0r3 and @$$ gallery</p></div></body></html>",
            "<html><body><div><p>פּוֹרְנוֹ וסססקססס ברשת</p></div></body></html>",
        };

        for (int i = 0; i < 100; i++)
            yield return new object[] { i, benignDocs[i % benignDocs.Length], 30 + (i % 7) * 10, false };
        for (int i = 0; i < 100; i++)
            yield return new object[] { 100 + i, hostileDocs[i % hostileDocs.Length], 30 + (i % 7) * 10, true };
    }

    [Theory]
    [MemberData(nameof(EndToEndFunnelCases))]
    public void R4_05_EndToEnd_DomTextAndPriorFusion_Convergence(int idx, string html, int intensity, bool expectFlagged)
    {
        var dom = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var domRes = dom.FilterHtml(html, snap);
        Assert.NotNull(domRes.Html);

        int hits = Engine.CountFlaggedWords(html);
        double textRisk = hits > 0 ? Math.Min(1.0, 0.35 + hits * 0.25) : 0.02;
        var ctx = new StageSignalContext
        {
            DomainReputationPrior = expectFlagged ? 0.30 : -0.30,
            L2TextRiskScore = textRisk,
            L3VisualHeuristicScore = 0.05
        };
        var fused = PipelinePriorFusion.FuseLogOdds(in ctx, snap);

        if (expectFlagged)
        {
            Assert.True(hits > 0, $"Hostile doc idx={idx} must trigger text hits");
            Assert.True(fused.FusedProbability > 0.30, $"Hostile doc idx={idx} fused prob too low: {fused.FusedProbability:F3}");
        }
        else
        {
            Assert.Equal(0, hits);
            Assert.True(fused.FusedProbability < 0.35, $"Benign doc idx={idx} fused prob too high: {fused.FusedProbability:F3}");
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void R4_05_Benchmark_EndToEnd_TextAndFusion_ZeroAlloc(int seed)
    {
        var snap = UnifiedPolicySnapshot.Create(55);
        string text = $"מאמר טכנולוגי נקי מספר {seed} על מערכות הפעלה, תקשורת ואבטחת מידע בישראל.";

        for (int w = 0; w < 500; w++)
        {
            int h = Engine.CountFlaggedWords(text);
            var ctx = new StageSignalContext { DomainReputationPrior = -0.2, L2TextRiskScore = h > 0 ? 0.8 : 0.02 };
            _ = PipelinePriorFusion.FuseLogOdds(in ctx, snap);
        }

        int iters = 20_000;
        double nsPerOp = double.MaxValue;
        double bPerOp = double.MaxValue;
        for (int trial = 0; trial < 3; trial++)
        {
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            double sum = 0;
            for (int i = 0; i < iters; i++)
            {
                int h = Engine.CountFlaggedWords(text);
                var ctx = new StageSignalContext { DomainReputationPrior = -0.2, L2TextRiskScore = h > 0 ? 0.8 : 0.02 };
                sum += PipelinePriorFusion.FuseLogOdds(in ctx, snap).FusedProbability;
            }
            long t1 = Stopwatch.GetTimestamp();
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            Assert.True(sum > 0);
            double trialNs = ((t1 - t0) / (double)Stopwatch.Frequency) * 1e9 / iters;
            double trialBPerOp = Math.Max(0L, a1 - a0) / (double)iters;
            if (trialNs < nsPerOp) nsPerOp = trialNs;
            if (trialBPerOp < bPerOp) bPerOp = trialBPerOp;
            if (bPerOp == 0.0) break;
        }

        RecordTelemetry($"R4_05_E2E_TextFusion_{seed}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R4_05_E2E_TextFusion_{seed}", "alloc_b_per_op", bPerOp, "B/op");
        // SCR-20261213-02: Any real per-op managed allocation is >= 24 B/op; < 1.0 B/op tolerates
        // one-time GC thread-allocation-context refill artifacts during parallel xUnit runs.
        Assert.True(bPerOp < 1.0, $"Expected zero per-op managed allocations (< 1.0 B/op), got {bPerOp:F4} B/op");
    }
}
