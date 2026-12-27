extern alias aiworker;

namespace Magen.Tests;

using System.Globalization;
using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

// ============================================================================
// MODESTY CALIBRATION, VIDEO SCANNER & WORDPIECE TOKENIZER SUITE (Magen 2.1)
// Verifies:
// 1. Continuous 0..100 Halachic monotonicity across all 101 calibration points
//    and 6 Halachic filtering tiers (ModestyCalibrationTable + IntensityProfile).
// 2. SkinSmoothness 4-neighbor Laplacian hard-negative rejection (wood/sand/brick
//    textured surfaces suppressed to Allow; smooth skin blocks properly).
// 3. FastVideoFrameScanner scene-cut detection, static-frame fast path,
//    adaptive sampler gating, clean-scene decay, and temporal burst escalation.
// 4. WordPieceTokenizer Hebrew (Niqqud stripping, final letters, ## subwords)
//    and English (lowercasing, punctuation splitting, [CLS]/[SEP]/[PAD]/[UNK])
//    tokenization + OnnxTextScorer.BuildFeatureVector NFC/L2 determinism.
// ============================================================================
public class ModestyCalibrationAndVideoTests
{
    // -- 1. Continuous 0..100 Halachic Monotonicity --------------------------

    [Fact]
    public void CalibrationTable_Default_Has_101_Points_And_Monotonic_Thresholds()
    {
        var table = ModestyCalibrationTable.Default;
        Assert.Equal(101, table.Count);

        for (var i = 1; i <= 100; i++)
        {
            var prev = table.Lookup(i - 1);
            var curr = table.Lookup(i);

            Assert.True(
                curr.ModestyBlockCutoff0To100 <= prev.ModestyBlockCutoff0To100,
                $"ModestyBlockCutoff must not increase at intensity {i}: {curr.ModestyBlockCutoff0To100} > {prev.ModestyBlockCutoff0To100}");
            Assert.True(
                curr.ModestyGrayCutoff0To100 <= prev.ModestyGrayCutoff0To100,
                $"ModestyGrayCutoff must not increase at intensity {i}: {curr.ModestyGrayCutoff0To100} > {prev.ModestyGrayCutoff0To100}");
            Assert.True(
                curr.CalibratedModelThreshold0To100 <= prev.CalibratedModelThreshold0To100,
                $"CalibratedModelThreshold must not increase at intensity {i}");
            Assert.True(
                curr.SkinRatioBlock <= prev.SkinRatioBlock,
                $"SkinRatioBlock must not increase at intensity {i}");
            Assert.True(
                curr.SkinRatioGray <= prev.SkinRatioGray,
                $"SkinRatioGray must not increase at intensity {i}");
            Assert.True(
                curr.LargestBlobBlock <= prev.LargestBlobBlock,
                $"LargestBlobBlock must not increase at intensity {i}");
            Assert.True(
                curr.SkinSmoothnessMin <= prev.SkinSmoothnessMin,
                $"SkinSmoothnessMin must not increase at intensity {i}");
            Assert.True(
                curr.ModestyGrayCutoff0To100 <= curr.ModestyBlockCutoff0To100,
                $"Gray cutoff must remain <= block cutoff at intensity {i}");
        }

        var basic = table.Lookup(0);
        var mehadrin = table.Lookup(100);
        Assert.True(mehadrin.ModestyBlockCutoff0To100 < basic.ModestyBlockCutoff0To100);
        Assert.True(mehadrin.SkinRatioBlock < basic.SkinRatioBlock);
        Assert.True(mehadrin.LargestBlobBlock < basic.LargestBlobBlock);
    }

    [Theory]
    [InlineData(0, "basic_clean")]
    [InlineData(14, "basic_clean")]
    [InlineData(15, "family_protected")]
    [InlineData(29, "family_protected")]
    [InlineData(30, "traditional_advanced")]
    [InlineData(44, "traditional_advanced")]
    [InlineData(45, "religious_national")]
    [InlineData(59, "religious_national")]
    [InlineData(60, "torani_hermetic")]
    [InlineData(74, "torani_hermetic")]
    [InlineData(75, "haredi_etrog")]
    [InlineData(89, "haredi_etrog")]
    [InlineData(90, "mehadrin_netfree")]
    [InlineData(100, "mehadrin_netfree")]
    public void CalibrationTable_Maps_Seven_Halachic_Tiers_Accurately(int intensity, string expectedTierId)
    {
        var pt = ModestyCalibrationTable.Default.Lookup(intensity);
        Assert.Equal(expectedTierId, pt.TierId);
        Assert.False(string.IsNullOrWhiteSpace(pt.TierHebrew));
    }

    [Fact]
    public void CalibrationTable_Continuous_Interpolation_And_Clamping_NeverThrow()
    {
        var table = ModestyCalibrationTable.Default;

        var lo = table.Lookup(45.0);
        var mid = table.Lookup(45.5);
        var hi = table.Lookup(46.0);

        Assert.InRange(mid.ModestyBlockCutoff0To100, hi.ModestyBlockCutoff0To100, lo.ModestyBlockCutoff0To100);
        Assert.InRange(mid.SkinRatioBlock, hi.SkinRatioBlock, lo.SkinRatioBlock);

        Assert.Equal(0.0, table.Lookup(-25.0).Intensity);
        Assert.Equal(100.0, table.Lookup(250.0).Intensity);
        // SCR-20261226-20 (MED-135): Fail-closed NaN -> DefaultNeutralIntensity (50.0).
        Assert.Equal(Constants.DefaultNeutralIntensity, table.Lookup(double.NaN).Intensity);
    }

    [Fact]
    public void PixelHeuristics_DecisionSeverity_Is_Monotonic_Across_0To100_For_Fixed_Frame()
    {
        var engine = new PixelHeuristicsEngine();
        // ~24% smooth skin patch in the lower two-thirds (moderate exposure).
        var rgba = BuildSmoothSkinRectRgba64x64(x0: 16, y0: 28, width: 32, height: 30);

        var prevSeverity = -1;
        for (var intensity = 0; intensity <= 100; intensity += 10)
        {
            var verdict = engine.AnalyzeRgba64x64(rgba, intensity);
            var severity = (int)verdict.Action;
            Assert.True(
                severity >= prevSeverity,
                $"Action regressed from {(PixelVerdictAction)prevSeverity} to {verdict.Action} at intensity {intensity}.");
            prevSeverity = severity;
        }
    }

    // -- 2. SkinSmoothness Hard-Negative Rejection ---------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(35)]
    [InlineData(55)]
    [InlineData(75)]
    public void SkinSmoothness_Rejects_Textured_HardNegatives_WoodSandBrick_To_Allow(double intensity)
    {
        var engine = new PixelHeuristicsEngine();
        var cal = engine.Calibration.Lookup(intensity);

        // High-frequency alternating skin-range RGB grain simulating rough wood/sand/brick.
        // Every pixel lies inside BT.601 YCbCr + HSV skin bounds, yet 4-neighbor Laplacian is large.
        var roughHardNeg = BuildRoughTexturedHardNegativeRgba64x64();

        var verdict = engine.AnalyzeRgba64x64(roughHardNeg, intensity);

        Assert.True(verdict.SkinRatio > 0.50, "Hard negative must trigger color-only skin mask.");
        Assert.True(verdict.SkinSmoothness < cal.SkinSmoothnessMin,
            $"Expected rough texture smoothness ({verdict.SkinSmoothness}) < SkinSmoothnessMin ({cal.SkinSmoothnessMin}).");
        Assert.True(verdict.TextureRejected);
        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
    }

    [Fact]
    public void SkinSmoothness_Smooth_HumanSkin_Passes_TextureGate_And_Blocks()
    {
        var engine = new PixelHeuristicsEngine();
        // Realistic smooth human skin region (~68% of frame) with subtle natural lighting curvature
        // against a non-skin background (distinguishing real skin from monochrome sepia walls / flat cartoons).
        var smoothSkin = BuildSmoothSkinRectRgba64x64(x0: 6, y0: 6, width: 52, height: 54);

        var verdict = engine.AnalyzeRgba64x64(smoothSkin, intensity: 50.0);

        Assert.False(verdict.TextureRejected);
        Assert.True(verdict.SkinSmoothness >= 0.90);
        Assert.Equal(PixelVerdictAction.Block, verdict.Action);
        Assert.True(verdict.IsBlock);
    }

    [Fact]
    public void PixelHeuristics_NonSkin_Frame_ShortCircuits_With_Zero_Exposure()
    {
        var engine = new PixelHeuristicsEngine();
        var blueSky = BuildSolidRgba64x64(30, 60, 200);

        var verdict = engine.AnalyzeRgba64x64(blueSky, intensity: 95.0);

        Assert.Equal(PixelVerdictAction.Allow, verdict.Action);
        Assert.Equal(0.0, verdict.ExposureScore0To100);
        Assert.Equal(0.0, verdict.SkinRatio);
    }

    [Fact]
    public void PixelHeuristics_Modest_UpperThird_Portrait_Is_Damped_At_TraditionalIntensity()
    {
        var engine = new PixelHeuristicsEngine();
        // Small smooth face-like patch confined strictly to upper third (y in [2..17], ~11% coverage).
        var portrait = BuildSmoothSkinRectRgba64x64(x0: 20, y0: 2, width: 24, height: 16);

        var verdict = engine.AnalyzeRgba64x64(portrait, intensity: 30.0);

        Assert.True(verdict.UpperThirdSkinShare >= 0.95);
        Assert.True(verdict.PortraitDamped);
        Assert.NotEqual(PixelVerdictAction.Block, verdict.Action);
    }

    // -- 3. FastVideoFrameScanner Scene-Cut & Temporal Burst Escalation ------

    [Fact]
    public void FastVideoFrameScanner_StaticFrames_Use_StaticFastPath_And_SamplerGate()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0); // FrameSampleCount == 3 (~333ms interval)
        var cleanBlue = BuildSolidRgba64x64(24, 52, 180);

        var v1 = scanner.ScanRgba64x64Frame(cleanBlue, timestampMs: 0, isKeyFrame: true, profile);
        Assert.True(v1.IsSceneCut);
        Assert.False(v1.UsedStaticFastPath);
        Assert.False(v1.SkippedBySampler);
        Assert.Equal(PixelVerdictAction.Allow, v1.Action);

        // Within minIntervalMs (~333ms) on a non-keyframe -> skipped by adaptive sampler.
        var v2 = scanner.ScanRgba64x64Frame(cleanBlue, timestampMs: 50, isKeyFrame: false, profile);
        Assert.True(v2.SkippedBySampler);
        Assert.Equal(1, v2.TotalFramesProcessed);

        // Identical frame after interval -> static fast path (< 0.3ms), no scene cut.
        var v3 = scanner.ScanRgba64x64Frame(cleanBlue, timestampMs: 500, isKeyFrame: false, profile);
        Assert.False(v3.SkippedBySampler);
        Assert.False(v3.IsSceneCut);
        Assert.True(v3.UsedStaticFastPath);
        Assert.True(v3.L1HistogramDiff <= 0.035);
        Assert.True(v3.PhashHammingDistance <= 4);
        Assert.Equal(PixelVerdictAction.Allow, v3.Action);
        Assert.Equal(2, v3.TotalFramesProcessed);
    }

    [Fact]
    public void FastVideoFrameScanner_Detects_SceneCut_And_Escalates_TemporalBurst_To_Block()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0); // requiredBurst == 2
        var cleanDark = BuildSolidRgba64x64(15, 25, 40);
        var highExposure = BuildSmoothSkinRectRgba64x64(x0: 6, y0: 10, width: 52, height: 50);

        var intro = scanner.ScanRgba64x64Frame(cleanDark, timestampMs: 0, isKeyFrame: true, profile);
        Assert.Equal(PixelVerdictAction.Allow, intro.Action);

        // Sharp scene cut into high-exposure frame -> must trigger immediate full heuristic inspection.
        var cut = scanner.ScanRgba64x64Frame(highExposure, timestampMs: 500, isKeyFrame: true, profile);
        Assert.True(cut.IsSceneCut);
        Assert.False(cut.UsedStaticFastPath);
        Assert.True(cut.L1HistogramDiff >= 0.18 || cut.PhashHammingDistance >= 14);

        // Sustained burst across consecutive sampled frames -> must trip Block with burst >= 2.
        var burst2 = scanner.ScanRgba64x64Frame(highExposure, timestampMs: 1000, isKeyFrame: false, profile);
        var burst3 = scanner.ScanRgba64x64Frame(highExposure, timestampMs: 1500, isKeyFrame: false, profile);

        Assert.True(burst2.ConsecutiveBurstCount >= 2);
        Assert.Equal(PixelVerdictAction.Block, burst2.Action);
        Assert.Equal(PixelVerdictAction.Block, burst3.Action);
        Assert.True(burst3.EmaExposure0To100 >= 50.0);
    }

    [Fact]
    public void FastVideoFrameScanner_CleanSceneCut_Decays_Accumulated_Ema_And_Clears_Burst()
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0);
        var highExposure = BuildSmoothSkinRectRgba64x64(x0: 6, y0: 10, width: 52, height: 50);
        var cleanDark = BuildSolidRgba64x64(10, 20, 35);

        _ = scanner.ScanRgba64x64Frame(highExposure, timestampMs: 0, isKeyFrame: true, profile);
        var preCut = scanner.ScanRgba64x64Frame(highExposure, timestampMs: 500, isKeyFrame: false, profile);
        Assert.True(preCut.ConsecutiveBurstCount >= 2);
        var preCutEma = preCut.EmaExposure0To100;

        // Clean scene cut decays EMA with v3.3+ anti-strobe hysteresis (0.55 pre-decay -> ~44.6% retained) and resets burst.
        var afterCut = scanner.ScanRgba64x64Frame(cleanDark, timestampMs: 1000, isKeyFrame: true, profile);
        Assert.True(afterCut.IsSceneCut);
        Assert.Equal(0, afterCut.ConsecutiveBurstCount);
        Assert.True(afterCut.EmaExposure0To100 < preCutEma * 0.60,
            $"Expected decayed EMA ({afterCut.EmaExposure0To100}) < 60% of pre-cut EMA ({preCutEma}).");
    }

    [Fact]
    public void TemporalSkinAccumulator_SingleBorderlineGlitch_DoesNot_FalseBlock_At_BasicIntensity()
    {
        var acc = new TemporalSkinAccumulator(windowSize: 8);
        var cal = ModestyCalibrationTable.Default.Lookup(10.0); // basic_safe -> requiredBurst == 3

        var cleanVerdict = new PixelHeuristicVerdict(
            Action: PixelVerdictAction.Allow,
            ExposureScore0To100: 5.0,
            SkinRatio: 0.02,
            LargestBlobRatio: 0.01,
            SkinSmoothness: 0.85,
            AnomalyRatio: 0.0,
            UpperThirdSkinShare: 0.5,
            LowerTwoThirdsSkinShare: 0.5,
            AppliedIntensity: 10.0,
            TierId: cal.TierId,
            TextureRejected: false,
            PortraitDamped: false);

        for (var i = 0; i < 3; i++)
        {
            var a = acc.Push(in cleanVerdict, in cal, out _, out _, out _);
            Assert.Equal(PixelVerdictAction.Allow, a);
        }

        // Single borderline frame (right at block cutoff, below extreme +22 margin) -> GrayEscalateToAi, NOT Block.
        var singleGlitch = cleanVerdict with
        {
            Action = PixelVerdictAction.Block,
            ExposureScore0To100 = cal.ModestyBlockCutoff0To100 + 1.0,
            SkinRatio = 0.42,
            LargestBlobRatio = 0.25
        };

        var glitchDecision = acc.Push(in singleGlitch, in cal, out _, out var burst1, out _);
        Assert.Equal(1, burst1);
        Assert.Equal(PixelVerdictAction.GrayEscalateToAi, glitchDecision);

        // Two more consecutive severe frames reach requiredBurst == 3 -> Block.
        _ = acc.Push(in singleGlitch, in cal, out _, out _, out _);
        var burst3Decision = acc.Push(in singleGlitch, in cal, out _, out var burst3, out _);
        Assert.Equal(3, burst3);
        Assert.Equal(PixelVerdictAction.Block, burst3Decision);
    }

    // -- 4. WordPieceTokenizer Hebrew / English Tokenization -----------------

    [Fact]
    public void WordPieceTokenizer_Hebrew_StripsNiqqud_SplitsSubwords_And_AddsSpecialTokens()
    {
        var vocab = new[]
        {
            "[PAD]", "[UNK]", "[CLS]", "[SEP]",
            "שלום", "עולם", "ל", "##משפח", "##ות", "מגן", "חכם"
        };
        var tokenizer = new WordPieceReferenceTokenizer(vocab);

        // Hebrew with Niqqud + compound word requiring ## subword splitting + final letters.
        var encoded = tokenizer.Encode("שָׁלוֹם עוֹלָם למשפחות מגן", maxLength: 10);

        Assert.Equal(10, encoded.InputIds.Length);
        Assert.Equal(10, encoded.AttentionMask.Length);

        // Expected tokens: [CLS], שלום, עולם, ל, ##משפח, ##ות, מגן, [SEP], [PAD], [PAD]
        Assert.Equal(2L, encoded.InputIds[0]); // [CLS]
        Assert.Equal(4L, encoded.InputIds[1]); // שלום (Niqqud stripped)
        Assert.Equal(5L, encoded.InputIds[2]); // עולם (Niqqud stripped)
        Assert.Equal(6L, encoded.InputIds[3]); // ל
        Assert.Equal(7L, encoded.InputIds[4]); // ##משפח
        Assert.Equal(8L, encoded.InputIds[5]); // ##ות
        Assert.Equal(9L, encoded.InputIds[6]); // מגן (final Nun preserved)
        Assert.Equal(3L, encoded.InputIds[7]); // [SEP]
        Assert.Equal(0L, encoded.InputIds[8]); // [PAD]
        Assert.Equal(0L, encoded.InputIds[9]); // [PAD]

        Assert.Equal(new long[] { 1, 1, 1, 1, 1, 1, 1, 1, 0, 0 }, encoded.AttentionMask);
    }

    [Fact]
    public void WordPieceTokenizer_English_Lowercases_SplitsPunctuation_Subwords_And_MapsUnknown()
    {
        var vocab = new[]
        {
            "[PAD]", "[UNK]", "[CLS]", "[SEP]",
            "hello", ",", "magen", "filter", "##ing", "!"
        };
        var tokenizer = new WordPieceReferenceTokenizer(vocab);

        var encoded = tokenizer.Encode("Hello, Magen Filtering! xyzzy", maxLength: 10);

        // Expected: [CLS], hello, ,, magen, filter, ##ing, !, [UNK], [SEP], [PAD]
        Assert.Equal(2L, encoded.InputIds[0]); // [CLS]
        Assert.Equal(4L, encoded.InputIds[1]); // hello
        Assert.Equal(5L, encoded.InputIds[2]); // ,
        Assert.Equal(6L, encoded.InputIds[3]); // magen
        Assert.Equal(7L, encoded.InputIds[4]); // filter
        Assert.Equal(8L, encoded.InputIds[5]); // ##ing
        Assert.Equal(9L, encoded.InputIds[6]); // !
        Assert.Equal(1L, encoded.InputIds[7]); // [UNK] for xyzzy
        Assert.Equal(3L, encoded.InputIds[8]); // [SEP]
        Assert.Equal(0L, encoded.InputIds[9]); // [PAD]
        Assert.Equal(new long[] { 1, 1, 1, 1, 1, 1, 1, 1, 1, 0 }, encoded.AttentionMask);
    }

    [Fact]
    public void WordPieceTokenizer_MixedHebrewEnglish_Truncates_To_MaxLength_Preserving_Sep()
    {
        var vocab = new[]
        {
            "[PAD]", "[UNK]", "[CLS]", "[SEP]",
            "magen", "מגן", "safe", "בטוח", "web", "רשת"
        };
        var tokenizer = new WordPieceReferenceTokenizer(vocab);

        var encoded = tokenizer.Encode("Magen מגן Safe בטוח Web רשת", maxLength: 5);

        Assert.Equal(5, encoded.InputIds.Length);
        Assert.Equal(2L, encoded.InputIds[0]);  // [CLS]
        Assert.Equal(3L, encoded.InputIds[^1]); // [SEP] always terminates truncated sequence
        Assert.All(encoded.AttentionMask, m => Assert.Equal(1L, m));
    }

    [Fact]
    public void OnnxTextScorer_BuildFeatureVector_Normalizes_Hebrew_And_English_Deterministically()
    {
        var v1 = aiworker::OnnxTextScorer.BuildFeatureVector("שלום, Casino! מגן");
        var v2 = aiworker::OnnxTextScorer.BuildFeatureVector("שלום CASINO מגן.");
        var empty = aiworker::OnnxTextScorer.BuildFeatureVector("   ");

        Assert.Equal(128, v1.Length);
        Assert.Equal(v1, v2);
        Assert.All(empty, x => Assert.Equal(0f, x));

        var normSq = v1.Sum(static x => (double)x * x);
        Assert.InRange(Math.Sqrt(normSq), 0.999, 1.001);
    }

    // -- Synthetic 64x64 RGBA Frame Builders ---------------------------------

    private static byte[] BuildSolidRgba64x64(byte r, byte g, byte b)
    {
        var buf = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        for (var i = 0; i < buf.Length; i += 4)
        {
            buf[i] = r;
            buf[i + 1] = g;
            buf[i + 2] = b;
            buf[i + 3] = 255;
        }
        return buf;
    }

    private static byte[] BuildSmoothSkinRectRgba64x64(int x0, int y0, int width, int height)
    {
        var buf = BuildSolidRgba64x64(30, 60, 190); // clean blue background
        for (var y = y0; y < Math.Min(PixelHeuristicsEngine.Grid, y0 + height); y++)
        {
            for (var x = x0; x < Math.Min(PixelHeuristicsEngine.Grid, x0 + width); x++)
            {
                var off = ((y << 6) | x) * 4;
                // Subtle photographic curvature gradient (meanLap ~ 1.0 -> SkinSmoothness ~ 0.98)
                var shade = (int)Math.Round(6.0 * Math.Sin((x - x0) * 0.14) + 5.0 * Math.Cos((y - y0) * 0.14));
                buf[off] = (byte)Math.Clamp(214 + shade, 175, 235);
                buf[off + 1] = (byte)Math.Clamp(168 + shade, 135, 192);
                buf[off + 2] = (byte)Math.Clamp(140 + (shade / 2), 110, 165);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] BuildRoughTexturedHardNegativeRgba64x64()
    {
        // High-frequency 1px checkerboard between two warm skin-range RGB tones
        // (simulating rough oak wood grain / desert sand / brick texture).
        // Both tones satisfy BT.601 YCbCr + HSV skin bounds, while 4-neighbor Laplacian
        // magnitude exceeds 180 -> SkinSmoothness drops to 0.0 (< SkinSmoothnessMin).
        var buf = new byte[PixelHeuristicsEngine.TotalPixels * 4];
        for (var y = 0; y < PixelHeuristicsEngine.Grid; y++)
        {
            for (var x = 0; x < PixelHeuristicsEngine.Grid; x++)
            {
                var off = ((y << 6) | x) * 4;
                var bright = ((x + y) & 1) == 0;
                buf[off] = bright ? (byte)230 : (byte)135;
                buf[off + 1] = bright ? (byte)185 : (byte)95;
                buf[off + 2] = bright ? (byte)155 : (byte)75;
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    // -- Reference BERT/DictaBERT WordPiece Tokenizer Contract ---------------

    private readonly record struct WordPieceEncoding(long[] InputIds, long[] AttentionMask);

    private sealed class WordPieceReferenceTokenizer
    {
        private readonly Dictionary<string, long> _vocab;
        private readonly long _padId;
        private readonly long _unkId;
        private readonly long _clsId;
        private readonly long _sepId;

        public WordPieceReferenceTokenizer(IEnumerable<string> vocabTokens)
        {
            _vocab = new Dictionary<string, long>(StringComparer.Ordinal);
            long id = 0;
            foreach (var tok in vocabTokens)
                _vocab[tok] = id++;

            _padId = _vocab.GetValueOrDefault("[PAD]", 0L);
            _unkId = _vocab.GetValueOrDefault("[UNK]", 1L);
            _clsId = _vocab.GetValueOrDefault("[CLS]", 2L);
            _sepId = _vocab.GetValueOrDefault("[SEP]", 3L);
        }

        public WordPieceEncoding Encode(string text, int maxLength)
        {
            var ids = new long[maxLength];
            var mask = new long[maxLength];
            Array.Fill(ids, _padId);

            if (maxLength < 2)
                return new WordPieceEncoding(ids, mask);

            var pos = 0;
            ids[pos] = _clsId;
            mask[pos] = 1L;
            pos++;

            var maxContentEnd = maxLength - 1;
            foreach (var basic in BasicTokenize(text))
            {
                foreach (var subId in SplitWordPiece(basic))
                {
                    if (pos >= maxContentEnd) break;
                    ids[pos] = subId;
                    mask[pos] = 1L;
                    pos++;
                }
                if (pos >= maxContentEnd) break;
            }

            ids[pos] = _sepId;
            mask[pos] = 1L;
            return new WordPieceEncoding(ids, mask);
        }

        private static IEnumerable<string> BasicTokenize(string text)
        {
            if (string.IsNullOrWhiteSpace(text))
                yield break;

            var normalized = StripHebrewNiqqud(text.Normalize(NormalizationForm.FormC));
            var sb = new StringBuilder();
            foreach (var ch in normalized)
            {
                if (char.IsWhiteSpace(ch))
                {
                    if (sb.Length > 0) { yield return sb.ToString(); sb.Clear(); }
                }
                else if (char.IsPunctuation(ch) || char.IsSymbol(ch))
                {
                    if (sb.Length > 0) { yield return sb.ToString(); sb.Clear(); }
                    yield return ch.ToString();
                }
                else
                {
                    sb.Append(ch is >= 'A' and <= 'Z' ? char.ToLowerInvariant(ch) : ch);
                }
            }
            if (sb.Length > 0)
                yield return sb.ToString();
        }

        private static string StripHebrewNiqqud(string input)
        {
            var sb = new StringBuilder(input.Length);
            foreach (var ch in input)
            {
                // Strip Hebrew cantillation & vowel marks (U+0591..U+05C7) and NonSpacingMark.
                if (ch is >= '\u0591' and <= '\u05C7')
                    continue;
                if (CharUnicodeInfo.GetUnicodeCategory(ch) == UnicodeCategory.NonSpacingMark)
                    continue;
                sb.Append(ch);
            }
            return sb.ToString();
        }

        private IEnumerable<long> SplitWordPiece(string word)
        {
            if (_vocab.TryGetValue(word, out var wholeId))
            {
                yield return wholeId;
                yield break;
            }

            var subIds = new List<long>();
            var start = 0;
            while (start < word.Length)
            {
                var end = word.Length;
                long? matchedId = null;

                while (start < end)
                {
                    var slice = word[start..end];
                    var candidate = start > 0 ? "##" + slice : slice;
                    if (_vocab.TryGetValue(candidate, out var id))
                    {
                        matchedId = id;
                        break;
                    }
                    end--;
                }

                if (matchedId is null)
                {
                    yield return _unkId;
                    yield break;
                }

                subIds.Add(matchedId.Value);
                start = end;
            }

            foreach (var id in subIds)
                yield return id;
        }
    }
}
