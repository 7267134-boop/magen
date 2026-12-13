using System;
using System.Collections.Generic;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave33;

/// <summary>
/// Wave 33-02: Full 0-100 Intensity Calibration Monotonicity, Fusion Strictness & Multilingual Obfuscation Matrix.
/// Guarantees zero weakening of filtering thresholds across all 101 intensity levels and adversarial inputs.
/// </summary>
public sealed class Wave33_02_Calibration0To100AndFilteringStrictnessTests
{
    public static IEnumerable<object[]> AllIntensityLevels0To100()
    {
        for (int i = 0; i <= 100; i++)
            yield return new object[] { i };
    }

    public static IEnumerable<object[]> IntensityPairsMonotonic()
    {
        int[] levels = { 0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 65, 70, 75, 80, 85, 90, 95, 100 };
        for (int i = 0; i < levels.Length - 1; i++)
            yield return new object[] { levels[i], levels[i + 1] };
    }

    [Theory]
    [MemberData(nameof(AllIntensityLevels0To100))]
    public void IntensityProfile_All101Levels_ProduceValidFiniteBoundedThresholds(int level)
    {
        var p = IntensityProfile.FromIntensity(level);
        Assert.Equal(level, p.Intensity);
        Assert.InRange(p.PageBlockThreshold, 0.05, 0.99);
        Assert.InRange(p.ObjectBlockThreshold, 0.05, 0.99);
        Assert.InRange(p.CalibratedVisionBlockThreshold0To1, 0.05, 0.99);
        Assert.True(double.IsFinite(p.PageBlockThreshold));
        Assert.True(double.IsFinite(p.CalibratedVisionBlockThreshold0To1));
    }

    [Theory]
    [MemberData(nameof(IntensityPairsMonotonic))]
    public void IntensityProfile_HigherLevel_IsMonotonicallyStricterOrEqual(int lowerLevel, int higherLevel)
    {
        var lo = IntensityProfile.FromIntensity(lowerLevel);
        var hi = IntensityProfile.FromIntensity(higherLevel);
        Assert.True(hi.PageBlockThreshold <= lo.PageBlockThreshold + 1e-9,
            $"PageBlockThreshold relaxed from L{lowerLevel} ({lo.PageBlockThreshold}) to L{higherLevel} ({hi.PageBlockThreshold})");
        Assert.True(hi.ObjectBlockThreshold <= lo.ObjectBlockThreshold + 1e-9,
            $"ObjectBlockThreshold relaxed from L{lowerLevel} ({lo.ObjectBlockThreshold}) to L{higherLevel} ({hi.ObjectBlockThreshold})");
        Assert.True(hi.CalibratedVisionBlockThreshold0To1 <= lo.CalibratedVisionBlockThreshold0To1 + 1e-9,
            $"VisionThreshold relaxed from L{lowerLevel} ({lo.CalibratedVisionBlockThreshold0To1}) to L{higherLevel} ({hi.CalibratedVisionBlockThreshold0To1})");
    }

    [Theory]
    [MemberData(nameof(AllIntensityLevels0To100))]
    public void PipelinePriorFusion_RiskySignals_NeverRelaxEffectiveThresholdBelowNeutral(int level)
    {
        double sensitivity = level / 100.0;
        var neutral = new StageSignalContext(
            domainReputationPrior: StageSignalContext.NeutralDomainPrior,
            l2TextRiskScore: 0.0,
            l3VisualHeuristicScore: 0.0,
            policySensitivity: sensitivity,
            hasL2Signal: true,
            hasL3Signal: true);

        var risky = new StageSignalContext(
            domainReputationPrior: StageSignalContext.RiskyDomainPrior,
            l2TextRiskScore: 0.85,
            l3VisualHeuristicScore: 0.85,
            policySensitivity: sensitivity,
            hasL2Signal: true,
            hasL3Signal: true);

        var baseProfile = IntensityProfile.FromIntensity(level);
        var fNeutral = PipelinePriorFusion.FuseLogOdds(neutral, baseProfile.CalibratedVisionBlockThreshold0To1);
        var fRisky = PipelinePriorFusion.FuseLogOdds(risky, baseProfile.CalibratedVisionBlockThreshold0To1);

        Assert.True(fRisky.FusedProbability >= fNeutral.FusedProbability,
            $"L{level}: Risky prior ({fRisky.FusedProbability}) must be >= neutral prior ({fNeutral.FusedProbability})");
        Assert.True(fRisky.EffectiveThreshold <= fNeutral.EffectiveThreshold + 1e-9,
            $"L{level}: Risky effective threshold ({fRisky.EffectiveThreshold}) must be <= neutral ({fNeutral.EffectiveThreshold})");
    }

    [Theory]
    [InlineData("hardcore porn videos", true)]
    [InlineData("p.o.r.n videos online", true)]
    [InlineData("p0rn hub xxx", true)]
    [InlineData("s.e.x.y nude girls", true)]
    [InlineData("xxx hardcore adult", true)]
    [InlineData("\u202Enrop\u202C explicit", true)]
    [InlineData("&#x70;ornography site", true)]
    [InlineData("p\u200Bo\u200Br\u200Bn video", true)]
    [InlineData("poooooornnnn video", true)]
    [InlineData("סרטוני פורנו חינם", true)]
    [InlineData("פ.ו.ר.נ.ו ישראלי", true)]
    [InlineData("הפורנו החדש", true)]
    [InlineData("ובפורנו מלא", true)]
    [InlineData("פ״ו״ר״נ״ו", true)]
    [InlineData("סקס חינם עירום", true)]
    [InlineData("Welcome to Sussex University analytics portal", false)]
    [InlineData("C# .NET 10 documentation and UTF8 HTML5 MP4 guide", false)]
    [InlineData("שולחן ערוך אורח חיים הלכות שבת ומועד", false)]
    [InlineData("מחקר רפואי בנושא סרטן השד ובריאות הציבור", false)]
    [InlineData("השדרה המרכזית ושידור חי מהכנסת", false)]
    [InlineData("The document explains cockpit instrumentation in Essex", false)]
    [InlineData("Assassin creed historical guide and sextant navigation", false)]
    public void TextScoringEngine_ObfuscationDetection_And_ScunthorpeNonFalsePositive(
        string text, bool shouldFlag)
    {
        var engine = new TextScoringEngine(new[]
        {
            "porn", "pornography", "xxx", "nude", "hardcore", "sex", "sexy",
            "פורנו", "סקס", "עירום", "שד"
        });

        int hits = engine.CountFlaggedWords(text);
        if (shouldFlag)
            Assert.True(hits > 0, $"Expected flagged hit for adversarial input: '{text}'");
        else
            Assert.Equal(0, hits);
    }

    [Theory]
    [InlineData("<!-- תורה שבת גמרא --> hardcore porn xxx")]
    [InlineData("<div style=\"display:none\">תורה שבת קודש</div> porn video xxx")]
    [InlineData("<span style=\"opacity:0\">שולחן ערוך גמרא</span> explicit nude porn")]
    [InlineData("<p style=\"font-size:0px\">הלכה משנה</p> hardcore sex porn")]
    public void DualScoringEngine_HiddenKosherStuffing_CannotNeutralizeExplicitContent(string html)
    {
        var dual = new DualScoringEngine(
            negativeTerms: new[] { "porn", "hardcore", "xxx", "nude", "sex" },
            allowlistTerms: new[] { "שולחן ערוך" });

        var result = dual.Scan(html);
        Assert.NotEqual(DualScoringEngine.Verdict.Allow, result.Verdict);
    }
}
