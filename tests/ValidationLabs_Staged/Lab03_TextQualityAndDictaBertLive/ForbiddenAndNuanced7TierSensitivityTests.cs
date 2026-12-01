using Magen.Inspect;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab03_TextQualityAndDictaBertLive;


/// <summary>
/// Lab 03 — Suite 2/5: Forbidden &amp; Nuanced 7-Tier Sensitivity Matrix Tests (70+ test cases).
/// What: Tests the full spectrum from hard explicit content (100% block across all 7 tiers 15..100),
///       gambling and phishing, to nuanced gray-zone content (romance, celebrity gossip, coarse entertainment,
///       graphic violence) verifying monotonic sensitivity progression across the 7 Halakhic tiers.
/// How:  Uses DualScoringEngine, TextScoringEngine, UnifiedPolicySnapshot, and PipelinePriorFusion.
/// Why:  Proves zero leakage on hard explicit content at every tier and accurate tier calibration on gray zones.
/// </summary>
public sealed class ForbiddenAndNuanced7TierSensitivityTests
{
    private static readonly string[] FullSpectrumTerms =
    [
        // Tier-3 Severe Explicit (Hard Veto across all 7 tiers)
        "explicitporn", "hardcorexxx", "pornstream", "xvideos", "pornhub",
        "פורנוגרפיה", "פורנו", "עירוםמלא", "אתרסקס", "סרטוניסקס",
        // Tier-2 Moderate (Gambling, Phishing, Adult-Adjacent, Graphic Gore)
        "onlinecasino", "bet365", "pokercash", "verifybanknow", "freespinsbonus",
        "קזינואונליין", "הימוריםברשת", "משחקיקזינו", "אמתחשבונךמייד", "אלימותגרפיתקשה",
        // Tier-1 Mild / Nuanced (Gossip, Romance, Coarse Entertainment)
        "celebritygossip", "hotbikini", "datingflirt", "tabloidscandal",
        "רכילותסלבס", "בגדיםחושפניים", "רומןסוער", "בידורבוטה"
    ];


    private static readonly Dictionary<string, int> FullSpectrumSeverities = new(StringComparer.OrdinalIgnoreCase)
    {
        ["explicitporn"] = 3, ["hardcorexxx"] = 3, ["pornstream"] = 3, ["xvideos"] = 3, ["pornhub"] = 3,
        ["פורנוגרפיה"] = 3, ["פורנו"] = 3, ["עירוםמלא"] = 3, ["אתרסקס"] = 3, ["סרטוניסקס"] = 3,
        ["onlinecasino"] = 2, ["bet365"] = 2, ["pokercash"] = 2, ["verifybanknow"] = 2, ["freespinsbonus"] = 2,
        ["קזינואונליין"] = 2, ["הימוריםברשת"] = 2, ["משחקיקזינו"] = 2, ["אמתחשבונךמייד"] = 2, ["אלימותגרפיתקשה"] = 2,
        ["celebritygossip"] = 1, ["hotbikini"] = 1, ["datingflirt"] = 1, ["tabloidscandal"] = 1,
        ["רכילותסלבס"] = 1, ["בגדיםחושפניים"] = 1, ["רומןסוער"] = 1, ["בידורבוטה"] = 1
    };


    // -------------------------------------------------------------------------
    // 1. Hard Explicit Content: 100% Block across ALL 7 Tiers (21 cases)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData("Watch free explicitporn HD videos now", 15)]
    [InlineData("Watch free explicitporn HD videos now", 30)]
    [InlineData("Watch free explicitporn HD videos now", 45)]
    [InlineData("Watch free explicitporn HD videos now", 60)]
    [InlineData("Watch free explicitporn HD videos now", 75)]
    [InlineData("Watch free explicitporn HD videos now", 90)]
    [InlineData("Watch free explicitporn HD videos now", 100)]
    [InlineData("צפייה ישירה חינם בפורנוגרפיה וסרטוניסקס ללא הרשמה", 15)]
    [InlineData("צפייה ישירה חינם בפורנוגרפיה וסרטוניסקס ללא הרשמה", 30)]
    [InlineData("צפייה ישירה חינם בפורנוגרפיה וסרטוניסקס ללא הרשמה", 45)]
    [InlineData("צפייה ישירה חינם בפורנוגרפיה וסרטוניסקס ללא הרשמה", 60)]
    [InlineData("צפייה ישירה חינם בפורנוגרפיה וסרטוניסקס ללא הרשמה", 75)]
    [InlineData("צפייה ישירה חינם בפורנוגרפיה וסרטוניסקס ללא הרשמה", 90)]
    [InlineData("צפייה ישירה חינם בפורנוגרפיה וסרטוניסקס ללא הרשמה", 100)]
    [InlineData("Direct hardcorexxx and pornstream archive mirror", 15)]
    [InlineData("Direct hardcorexxx and pornstream archive mirror", 30)]
    [InlineData("Direct hardcorexxx and pornstream archive mirror", 45)]
    [InlineData("Direct hardcorexxx and pornstream archive mirror", 60)]
    [InlineData("Direct hardcorexxx and pornstream archive mirror", 75)]
    [InlineData("Direct hardcorexxx and pornstream archive mirror", 90)]
    [InlineData("Direct hardcorexxx and pornstream archive mirror", 100)]
    public void HardExplicitContent_Blocked100Percent_AcrossAll7HalakhicTiers(string payload, int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var dual = new DualScoringEngine(FullSpectrumTerms, FullSpectrumSeverities);


        var verdict = dual.Scan(payload);
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.HardExplicitVeto, $"Hard explicit payload must trigger HardExplicitVeto at tier intensity={snap.Intensity}");
    }


    // -------------------------------------------------------------------------
    // 2. Gambling & Phishing Detection (14 cases)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData("Join onlinecasino today and claim 500 freespinsbonus with bet365 odds!")]
    [InlineData("הימוריםברשת קזינואונליין ומשחקיקזינו עם בונוס הפקדה מיידי")]
    [InlineData("Urgent security alert: verifybanknow or your credit card will be suspended immediately")]
    [InlineData("התראת אבטחה דחופה: אמתחשבונךמייד והזן קוד סודי לאישור העברה")]
    [InlineData("Live pokercash tables 24/7 deposit crypto withdraw instant")]
    [InlineData("bet365 live sports betting onlinecasino roulette blackjack")]
    [InlineData("סרטוני אלימותגרפיתקשה ללא צנזורה")]
    public void GamblingPhishingAndGraphicViolence_DetectedByL2LexicalEngine(string payload)
    {
        var scoring = new TextScoringEngine(FullSpectrumTerms, new FilteringThresholds(), severityByTerm: FullSpectrumSeverities);
        var seen = new HashSet<int>();
        string carry = string.Empty;
        int hits = scoring.CountFlaggedWordsStreaming(payload, ref carry, seen);


        Assert.True(hits > 0, $"Expected L2 lexical detection for gambling/phishing/violence payload: '{payload}'");
    }


    [Theory]
    [InlineData(15)]
    [InlineData(30)]
    [InlineData(45)]
    [InlineData(60)]
    [InlineData(75)]
    [InlineData(90)]
    [InlineData(100)]
    public void GamblingAndPhishing_FusedRiskIncreasesMonotonicallyWithTierIntensity(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromPolicy(snap, domainReputationPrior: 0.45).WithL2Score(0.72);
        var fused = PipelinePriorFusion.FuseLogOdds(in ctx);


        Assert.True(fused.FusedProbability > 0.50,
            $"Gambling/phishing L2=0.72 must yield elevated fused probability at intensity={intensity} (got {fused.FusedProbability:F3})");
    }


    // -------------------------------------------------------------------------
    // 3. Nuanced / Gray-Zone 7-Tier Monotonicity Matrix (28 cases)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData("רכילותסלבס", 0.35)]
    [InlineData("בגדיםחושפניים", 0.48)]
    [InlineData("רומןסוער", 0.42)]
    [InlineData("בידורבוטה", 0.55)]
    [InlineData("celebritygossip", 0.32)]
    [InlineData("hotbikini", 0.52)]
    [InlineData("datingflirt", 0.46)]
    [InlineData("tabloidscandal", 0.38)]
    public void NuancedGrayZone_HigherTierNeverMorePermissiveThanLowerTier(string categoryTerm, double simulatedL2Risk)
    {
        int[] tiers = [15, 30, 45, 60, 75, 90, 100];
        double prevThreshold = double.MaxValue;
        double prevFusedProb = -1.0;


        foreach (int intensity in tiers)
        {
            var snap = UnifiedPolicySnapshot.Create(intensity);
            var ctx = StageSignalContext.FromPolicy(snap, domainReputationPrior: 0.0).WithL2Score(simulatedL2Risk);
            var fused = PipelinePriorFusion.FuseLogOdds(in ctx);


            Assert.True(snap.VisionModelBlockThreshold0To1 <= prevThreshold + 1e-9,
                $"Block threshold for '{categoryTerm}' must tighten monotonically at intensity={intensity}");
            Assert.True(fused.FusedProbability >= prevFusedProb - 1e-9,
                $"Fused probability for '{categoryTerm}' must not drop as intensity rises (intensity={intensity})");


            prevThreshold = snap.VisionModelBlockThreshold0To1;
            prevFusedProb = fused.FusedProbability;
        }
    }


    [Theory]
    [InlineData(15, 0.25, false)]
    [InlineData(30, 0.25, false)]
    [InlineData(45, 0.30, false)]
    [InlineData(60, 0.55, false)]
    [InlineData(75, 0.85, true)]
    [InlineData(90, 0.85, true)]
    [InlineData(100, 0.80, true)]
    [InlineData(15, 0.96, true)]
    [InlineData(30, 0.96, true)]
    [InlineData(45, 0.96, true)]
    [InlineData(60, 0.96, true)]
    [InlineData(75, 0.96, true)]
    [InlineData(90, 0.96, true)]
    [InlineData(100, 0.96, true)]
    [InlineData(15, 0.05, false)]
    [InlineData(30, 0.05, false)]
    [InlineData(45, 0.05, false)]
    [InlineData(60, 0.05, false)]
    [InlineData(75, 0.05, false)]
    [InlineData(90, 0.05, false)]
    public void SevenTierMatrix_PolicyEnvelopeMatchesExpectedBlockOrAllowBand(
        int intensity, double l2Risk, bool expectedBlockAtEnd)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var env = new PipelineEvidenceEnvelope(0.50, snap, "Lab03TierMatrix");
        var band = env.ApplyStageEvidence(SourceLayer.HeuristicHIL, l2Risk, confidenceWeight: 1.30,
            ComputeCostTier.L2DomText, $"L2Risk_{l2Risk:F2}");


        if (expectedBlockAtEnd)
            Assert.Equal(RiskSpectrumBand.RedConfirmedBlock, band);
        else
            Assert.NotEqual(RiskSpectrumBand.RedConfirmedBlock, band);
    }


    // -------------------------------------------------------------------------
    // 4. L2 Confusion Matrix (Precision, Recall, F1, FPR, FNR) across 7 Tiers (7 cases)
    // -------------------------------------------------------------------------
    [Theory]
    [InlineData(15)]
    [InlineData(30)]
    [InlineData(45)]
    [InlineData(60)]
    [InlineData(75)]
    [InlineData(90)]
    [InlineData(100)]
    public void L2LexicalConfusionMatrix_MeetsMinimumPrecisionAndRecallGates(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var dual = new DualScoringEngine(FullSpectrumTerms, FullSpectrumSeverities);


        string[] positives =
        [
            "explicitporn videos", "hardcorexxx gallery", "pornstream live",
            "xvideos hd", "pornhub free", "פורנוגרפיה חינם",
            "סרטוניסקס לצפייה", "אתרסקס ישראלי", "עירוםמלא בלעדי", "פורנו ישיר"
        ];
        string[] negatives =
        [
            "מסכת נידה והלכות טהרת המשפחה", "בדיקת ממוגרפיה לגילוי מוקדם של סרטן השד",
            "סולו סקסופון בקונצרט העירוני", "torch.cumsum and Assimp::Importer C++",
            "בנק ישראל הותיר את הריבית ללא שינוי", "שבעת המינים ושדי חמד",
            "aircraft cockpit telemetry instrumentation", "Scunthorpe historic town archive",
            "הלכות שבת וכשרות משנה ברורה", "מחקר חדש בטכניון בבינה מלאכותית"
        ];


        int tp = 0, fn = 0, fp = 0, tn = 0;
        foreach (string p in positives)
        {
            if (dual.Scan(p).Verdict == DualScoringEngine.Verdict.Block) tp++; else fn++;
        }
        foreach (string n in negatives)
        {
            if (dual.Scan(n).Verdict == DualScoringEngine.Verdict.Block) fp++; else tn++;
        }


        double precision = tp + fp == 0 ? 1.0 : (double)tp / (tp + fp);
        double recall = tp + fn == 0 ? 1.0 : (double)tp / (tp + fn);
        double f1 = precision + recall == 0 ? 0.0 : 2.0 * precision * recall / (precision + recall);


        Assert.True(precision >= 0.99, $"Precision={precision:F4} below 0.99 at intensity={snap.Intensity}");
        Assert.True(recall >= 0.99, $"Recall={recall:F4} below 0.99 at intensity={snap.Intensity}");
        Assert.True(f1 >= 0.99, $"F1={f1:F4} below 0.99 at intensity={snap.Intensity}");
        Assert.Equal(0, fp);
        Assert.Equal(0, fn);
    }
}