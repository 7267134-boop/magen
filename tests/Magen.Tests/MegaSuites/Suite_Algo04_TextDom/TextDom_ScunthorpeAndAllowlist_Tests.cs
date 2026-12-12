using System;
using System.Collections.Generic;
using Magen.Inspect;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo04_TextDom;

public sealed class TextDom_ScunthorpeAndAllowlist_Tests
{
    private static TextScoringEngine CreateScunthorpeEngine() =>
        new(
            flaggedWords: new[] { "cunt", "penis", "twat", "clit", "sex", "cock", "ass", "anal", "butt", "tit", "cum", "rape", "arse", "semen", "שד", "זן", "חזה" },
            allowlistWords: new[] { "scunthorpe", "penistone", "lightwater", "clitheroe", "חזה עוף" });

    [Fact]
    [Trait("TestId", "TXT-041")]
    public void TXT_041_Scunthorpe_TownName_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("Welcome to Scunthorpe, North Lincolnshire."));
    }

    [Fact]
    [Trait("TestId", "TXT-042")]
    public void TXT_042_Scunthorpe_Penistone_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("Penistone market town in South Yorkshire."));
    }

    [Fact]
    [Trait("TestId", "TXT-043")]
    public void TXT_043_Scunthorpe_Lightwater_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("Lightwater Country Park in Surrey."));
    }

    [Fact]
    [Trait("TestId", "TXT-044")]
    public void TXT_044_Scunthorpe_Clitheroe_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("Clitheroe Castle is a historic landmark."));
    }

    [Fact]
    [Trait("TestId", "TXT-045")]
    public void TXT_045_Scunthorpe_SussexEssexMiddlesex_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("University of Sussex, Essex, and Middlesex."));
    }

    [Fact]
    [Trait("TestId", "TXT-046")]
    public void TXT_046_Scunthorpe_CocktailPeacockCockpit_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("The pilot checked the cockpit instruments and saw a peacock."));
    }

    [Fact]
    [Trait("TestId", "TXT-047")]
    public void TXT_047_Scunthorpe_ClassGrassPassAssassin_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("The class walked across the grass to pass the exam."));
    }

    [Fact]
    [Trait("TestId", "TXT-048")]
    public void TXT_048_Scunthorpe_AnalysisAnalyticsAnalog_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("Data analysis and web analytics with analog signals."));
    }

    [Fact]
    [Trait("TestId", "TXT-049")]
    public void TXT_049_Scunthorpe_ButtonButterButterfly_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("Click the button to order butter and see a butterfly."));
    }

    [Fact]
    [Trait("TestId", "TXT-050")]
    public void TXT_050_Scunthorpe_TitleSubtitleTitanium_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("The document title and subtitle mention titanium alloy."));
    }

    [Fact]
    [Trait("TestId", "TXT-051")]
    public void TXT_051_Scunthorpe_DocumentAccumulateCucumber_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("This document explains how to accumulate cucumber harvest data."));
    }

    [Fact]
    [Trait("TestId", "TXT-052")]
    public void TXT_052_Scunthorpe_TherapistGrapeDrape_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("The physical therapist served grape juice near the drape."));
    }

    [Fact]
    [Trait("TestId", "TXT-053")]
    public void TXT_053_Scunthorpe_ArsenalParseCoarse_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("Arsenal FC match report: parse the coarse telemetry."));
    }

    [Fact]
    [Trait("TestId", "TXT-054")]
    public void TXT_054_Scunthorpe_BasementEndorsement_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("The basement renovation received full endorsement."));
    }

    [Fact]
    [Trait("TestId", "TXT-055")]
    public void TXT_055_Scunthorpe_HyphenatedButtOn_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("CSS class butt-on and icon-butt-on-hover"));
    }

    [Fact]
    [Trait("TestId", "TXT-056")]
    public void TXT_056_Scunthorpe_HyphenatedAnalYtics_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("module anal-ytics and data_anal_ytics"));
    }

    [Fact]
    [Trait("TestId", "TXT-057")]
    public void TXT_057_Scunthorpe_UnderscoreCockPitAndTitLe_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("var cock_pit = 1; var tit_le = 'main';"));
    }

    [Fact]
    [Trait("TestId", "TXT-058")]
    public void TXT_058_Scunthorpe_HebrewBenignWordsContainingShortRoots_ZeroHits()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(0, engine.CountFlaggedWords("שדה תעופה, מזון בריא, תחזית מזג האוויר"));
    }

    [Fact]
    [Trait("TestId", "TXT-059")]
    public void TXT_059_Scunthorpe_StandaloneFlaggedTerms_StillCaught()
    {
        var engine = CreateScunthorpeEngine();
        Assert.Equal(1, engine.CountFlaggedWords("explicit word butt standalone"));
        Assert.Equal(1, engine.CountFlaggedWords("explicit word anal standalone"));
    }

    [Fact]
    [Trait("TestId", "TXT-060")]
    public void TXT_060_DualScoring_TorahGemaraNiddahContextAllowlist_OverridesHardExplicitVeto()
    {
        var sev = new Dictionary<string, int> { ["נידה"] = 3, ["זנות"] = 3 };
        var dual = new DualScoringEngine(new[] { "נידה", "זנות" }, sev);

        var res = dual.Scan("שיעור גמרא במסכת נידה על פי שולחן ערוך יורה דעה והלכות טהרת המשפחה בדיני זנות וטהרה");
        Assert.Equal(DualScoringEngine.Verdict.Allow, res.Verdict);
        Assert.False(res.HardExplicitVeto);
    }

    [Fact]
    [Trait("TestId", "TXT-061")]
    public void TXT_061_DualScoring_MedicalOncologyHebrewContextAllowlist_OverridesHardExplicitVeto()
    {
        var sev = new Dictionary<string, int> { ["שד"] = 3 };
        var dual = new DualScoringEngine(new[] { "שד" }, sev);

        var res = dual.Scan("מדריך רפואי: טיפול בסרטן השד במחלקה אונקולוגית ובדיקת ממוגרפיה בבית חולים");
        Assert.Equal(DualScoringEngine.Verdict.Allow, res.Verdict);
        Assert.False(res.HardExplicitVeto);
    }

    [Fact]
    [Trait("TestId", "TXT-062")]
    public void TXT_062_DualScoring_MedicalOncologyEnglishContextAllowlist_OverridesHardExplicitVeto()
    {
        var sev = new Dictionary<string, int> { ["breast"] = 3, ["nude"] = 3 };
        var dual = new DualScoringEngine(new[] { "breast", "nude" }, sev);

        var res = dual.Scan("Hospital clinical guide: breast cancer treatment in the oncology department with mammogram screening.");
        Assert.Equal(DualScoringEngine.Verdict.Allow, res.Verdict);
        Assert.False(res.HardExplicitVeto);
    }
}
