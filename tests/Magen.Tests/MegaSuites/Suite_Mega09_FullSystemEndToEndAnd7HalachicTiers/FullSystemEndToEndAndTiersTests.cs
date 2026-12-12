using System.Collections.Concurrent;
using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Mega09_FullSystemEndToEndAnd7HalachicTiers;

[Trait("Suite", "Mega09")]
public sealed class FullSystemEndToEndAndTiersTests
{
    // =========================================================================
    // Helper Stubs (Deterministic, Zero External I/O)
    // =========================================================================

    private sealed class StubAiChannel : IAiInferenceChannel
    {
        private readonly Func<AiInspectionJob, CancellationToken, Task<UnifiedVerdict?>> _handler;
        public List<AiInspectionJob> CapturedJobs { get; } = new();

        public StubAiChannel(Func<AiInspectionJob, CancellationToken, Task<UnifiedVerdict?>> handler)
        {
            _handler = handler;
        }

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
            => Task.FromResult<UnifiedVerdict?>(null);

        public Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct)
        {
            CapturedJobs.Add(job);
            return _handler(job, ct);
        }
    }

    private sealed class RecordingFeedbackReporter : IDnsFeedbackReporter
    {
        public ConcurrentQueue<(string Domain, ActionDirective Directive)> Reports { get; } = new();

        public void Report(string domain, ActionDirective directive)
            => Reports.Enqueue((domain, directive));
    }

    private sealed class StubFastAccessGate : IUnifiedFastAccessGate
    {
        private readonly FastAccessDecision _urlDecision;
        public List<(string Host, string Path, ActionDirective Directive, byte Intensity)> RecordedFeedback { get; } = new();

        public StubFastAccessGate(FastAccessDecision urlDecision)
        {
            _urlDecision = urlDecision;
        }

        public FastAccessDecision EvaluateDomainFast(string domain, byte activeIntensity) => _urlDecision;

        public FastAccessDecision EvaluateUrlFast(string host, string pathAndQuery, byte activeIntensity) => _urlDecision;

        public void RecordVerdictFeedback(
            string host,
            string pathAndQuery,
            ActionDirective directive,
            byte intensityBucket,
            ComputeCostTier costTier,
            ContentVolatility volatility,
            double riskScore,
            bool isGraylist = false)
        {
            RecordedFeedback.Add((host, pathAndQuery, directive, intensityBucket));
        }
    }

    private sealed class ThrowingStream : Stream
    {
        private readonly Exception _ex;
        public ThrowingStream(Exception ex) => _ex = ex;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw _ex;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => throw _ex;
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => throw _ex;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class CountingMemoryStream : MemoryStream
    {
        public int ReadCallCount { get; private set; }
        public CountingMemoryStream(byte[] buffer) : base(buffer) { }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            ReadCallCount++;
            return base.ReadAsync(buffer, cancellationToken);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            ReadCallCount++;
            return base.ReadAsync(buffer, offset, count, cancellationToken);
        }
    }

    private static MemoryStream ToUtf8Stream(string text) => new(Encoding.UTF8.GetBytes(text));

    private static float[] MakeOneHotVisionVector(int activeClass)
    {
        var vec = new float[Constants.VisionClassCount];
        vec[activeClass] = 0.99f;
        float rem = 0.01f / (Constants.VisionClassCount - 1);
        for (int i = 0; i < vec.Length; i++)
        {
            if (i != activeClass) vec[i] = rem;
        }
        return vec;
    }

    // =========================================================================
    // SECTION 1: ALL 7 HALACHIC TIERS ACROSS 0..100 (5-POINT STEPS + BOUNDARIES)
    // =========================================================================

    [Theory]
    [Trait("TestId", "M09-001")]
    [InlineData(0, HalachicTier.BasicSafe)]
    [InlineData(5, HalachicTier.BasicSafe)]
    [InlineData(10, HalachicTier.BasicSafe)]
    [InlineData(15, HalachicTier.FamilyProtected)]
    [InlineData(20, HalachicTier.FamilyProtected)]
    [InlineData(25, HalachicTier.FamilyProtected)]
    [InlineData(30, HalachicTier.TraditionalAdvanced)]
    [InlineData(35, HalachicTier.TraditionalAdvanced)]
    [InlineData(40, HalachicTier.TraditionalAdvanced)]
    [InlineData(45, HalachicTier.ReligiousNational)]
    [InlineData(50, HalachicTier.ReligiousNational)]
    [InlineData(55, HalachicTier.ReligiousNational)]
    [InlineData(60, HalachicTier.ToraniStrict)]
    [InlineData(65, HalachicTier.ToraniStrict)]
    [InlineData(70, HalachicTier.ToraniStrict)]
    [InlineData(75, HalachicTier.HarediMehadrin)]
    [InlineData(80, HalachicTier.HarediMehadrin)]
    [InlineData(85, HalachicTier.HarediMehadrin)]
    [InlineData(90, HalachicTier.MehadrinAbsolute)]
    [InlineData(95, HalachicTier.MehadrinAbsolute)]
    [InlineData(100, HalachicTier.MehadrinAbsolute)]
    public void M09_001_FivePointSteps_ResolveExactHalachicTierAndValidThresholds(
        double intensity, HalachicTier expectedTier)
    {
        var snapshot = UnifiedPolicySnapshot.Create(intensity);

        // Expected: Policy layer maps each 5-point step to its canonical 7-tier HalachicTier with calibrated Vision [0.105..0.880] and Text [0.45..0.85] thresholds.
        Assert.Equal(expectedTier, snapshot.Halachic.Tier);
        Assert.Equal(expectedTier, HalachicModestyProfile.ResolveTier(intensity));
        Assert.Equal(intensity, snapshot.Intensity);
        Assert.False(snapshot.WasClamped);
        Assert.InRange(snapshot.VisionModelBlockThreshold0To1, 0.105, 0.880);
        Assert.InRange(snapshot.Halachic.TextBlockThreshold0To1, 0.45, 0.85);
        Assert.True(snapshot.Halachic.ModestyGrayCutoff0To100 < snapshot.Halachic.ModestyBlockCutoff0To100);
    }

    [Theory]
    [Trait("TestId", "M09-002")]
    [InlineData(0, HalachicTier.BasicSafe, "basic_clean", HumanPresencePolicy.AllowAllModest, "Allow", "Allow", "2x2_SevereOnly")]
    [InlineData(14, HalachicTier.BasicSafe, "basic_clean", HumanPresencePolicy.AllowAllModest, "Allow", "Allow", "2x2_SevereOnly")]
    [InlineData(15, HalachicTier.FamilyProtected, "family_protected", HumanPresencePolicy.AllowPortraitsAndCasual, "Allow", "Allow", "2x2_SevereOnly")]
    [InlineData(29, HalachicTier.FamilyProtected, "family_protected", HumanPresencePolicy.AllowPortraitsAndCasual, "Allow", "Allow", "2x2_SevereOnly")]
    [InlineData(30, HalachicTier.TraditionalAdvanced, "traditional_advanced", HumanPresencePolicy.AllowPortraitsAndCasual, "Allow", "Allow", "2x2_Standard")]
    [InlineData(44, HalachicTier.TraditionalAdvanced, "traditional_advanced", HumanPresencePolicy.AllowPortraitsAndCasual, "Allow", "Allow", "2x2_Standard")]
    [InlineData(45, HalachicTier.ReligiousNational, "religious_national", HumanPresencePolicy.InspectPartialExposure, "BorderlineScore", "Allow", "2x2_And_3x3_Wide")]
    [InlineData(59, HalachicTier.ReligiousNational, "religious_national", HumanPresencePolicy.InspectPartialExposure, "BorderlineScore", "Allow", "2x2_And_3x3_Wide")]
    [InlineData(60, HalachicTier.ToraniStrict, "torani_hermetic", HumanPresencePolicy.StrictModestOnly, "Block", "AllowStrictModest", "2x2_And_3x3_Wide")]
    [InlineData(74, HalachicTier.ToraniStrict, "torani_hermetic", HumanPresencePolicy.StrictModestOnly, "Block", "AllowStrictModest", "2x2_And_3x3_Wide")]
    [InlineData(75, HalachicTier.HarediMehadrin, "haredi_etrog", HumanPresencePolicy.DenyBiasUnverifiedFigures, "Block", "BlockProminent", "2x2_And_3x3_Wide")]
    [InlineData(89, HalachicTier.HarediMehadrin, "haredi_etrog", HumanPresencePolicy.DenyBiasUnverifiedFigures, "Block", "BlockProminent", "2x2_And_3x3_Wide")]
    [InlineData(90, HalachicTier.MehadrinAbsolute, "mehadrin_netfree", HumanPresencePolicy.WhitelistOnlyImages, "Block", "BlockAllWomen", "3x3_FullScan")]
    [InlineData(100, HalachicTier.MehadrinAbsolute, "mehadrin_netfree", HumanPresencePolicy.WhitelistOnlyImages, "Block", "BlockAllWomen", "3x3_FullScan")]
    public void M09_002_ExactTierBoundaries_AlignAllPolicyFields(
        int intensity,
        HalachicTier expectedTier,
        string expectedTierId,
        HumanPresencePolicy expectedPresence,
        string expectedSwimwear,
        string expectedWomen,
        string expectedTiling)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);

        // Expected: Exact boundary intensities (0,14,15,29,30,44,45,59,60,74,75,89,90,100) bind exact tier metadata without off-by-one drift.
        Assert.Equal(expectedTier, snap.Halachic.Tier);
        Assert.Equal(expectedTierId, snap.Halachic.TierId);
        Assert.Equal(expectedPresence, snap.Halachic.HumanPresencePolicy);
        Assert.Equal(expectedSwimwear, snap.CatalogOnlySwimwearAction);
        Assert.Equal(expectedWomen, snap.ModestWomenPolicy);
        Assert.Equal(expectedTiling, snap.CrowdTilingMode);
    }

    [Fact]
    [Trait("TestId", "M09-003")]
    public void M09_003_All101Intensities_StrictMonotonicityOfVisionTextAndPixelThresholds()
    {
        var binder = HalachicModestyPolicyBinder.CreateEmbeddedFallback();

        double prevVision = double.MaxValue;
        double prevText = double.MaxValue;
        double prevBlockCutoff = double.MaxValue;
        double prevGrayCutoff = double.MaxValue;
        double prevSkinBlock = double.MaxValue;
        double prevBlobBlock = double.MaxValue;
        double prevFps = 0.0;

        // Expected: Across all 101 integer intensities (0..100), Vision, Text, ModestyBlock, ModestyGray, SkinRatioBlock, and LargestBlobBlock decrease strictly monotonically while VideoSampleRateFps increases monotonically.
        for (int i = 0; i <= 100; i++)
        {
            double v = HalachicModestyProfile.ComputeCanonicalVisionThreshold0To1(i);
            double t = HalachicModestyProfile.ComputeCanonicalTextThreshold0To1(i);
            ref readonly var p = ref binder.GetAt(i);

            Assert.True(v < prevVision, $"Vision threshold not strictly decreasing at intensity {i}: {v} >= {prevVision}");
            Assert.True(t < prevText, $"Text threshold not strictly decreasing at intensity {i}: {t} >= {prevText}");
            Assert.True(p.ModestyBlockCutoff0To100 < prevBlockCutoff, $"ModestyBlockCutoff not strictly decreasing at {i}");
            Assert.True(p.ModestyGrayCutoff0To100 < prevGrayCutoff, $"ModestyGrayCutoff not strictly decreasing at {i}");
            Assert.True(p.SkinRatioBlock <= prevSkinBlock, $"SkinRatioBlock increased at {i}");
            Assert.True(p.LargestBlobBlock <= prevBlobBlock, $"LargestBlobBlock increased at {i}");
            Assert.True(p.VideoSampleRateFps >= prevFps, $"VideoSampleRateFps decreased at {i}");

            prevVision = v;
            prevText = t;
            prevBlockCutoff = p.ModestyBlockCutoff0To100;
            prevGrayCutoff = p.ModestyGrayCutoff0To100;
            prevSkinBlock = p.SkinRatioBlock;
            prevBlobBlock = p.LargestBlobBlock;
            prevFps = p.VideoSampleRateFps;
        }
    }

    [Fact]
    [Trait("TestId", "M09-004")]
    public void M09_004_EightClassVisionMask_FormsMonotonicSupersetAcrossAll7Tiers()
    {
        HalachicTier[] tiers =
        [
            HalachicTier.BasicSafe,
            HalachicTier.FamilyProtected,
            HalachicTier.TraditionalAdvanced,
            HalachicTier.ReligiousNational,
            HalachicTier.ToraniStrict,
            HalachicTier.HarediMehadrin,
            HalachicTier.MehadrinAbsolute,
        ];

        // Expected: Each stricter tier's 8-class Vision mask (C0..C7) is a superset of the previous tier, and safe classes C0..C2 are never set in the block mask.
        byte prevMask = 0;
        for (int t = 0; t < tiers.Length; t++)
        {
            byte mask = HalachicModestyProfile.GetBlockedVisionClassMask(tiers[t]);
            Assert.Equal(prevMask, (byte)(prevMask & mask));
            Assert.Equal(0, mask & 0b0000_0111); // C0, C1, C2 never blocked
            Assert.NotEqual(0, mask & 0b1000_0000); // C7 always blocked
            prevMask = mask;
        }

        Assert.Equal((byte)0b1000_0000, HalachicModestyProfile.GetBlockedVisionClassMask(HalachicTier.BasicSafe));
        Assert.Equal((byte)0b1100_0000, HalachicModestyProfile.GetBlockedVisionClassMask(HalachicTier.FamilyProtected));
        Assert.Equal((byte)0b1100_0000, HalachicModestyProfile.GetBlockedVisionClassMask(HalachicTier.TraditionalAdvanced));
        Assert.Equal((byte)0b1110_0000, HalachicModestyProfile.GetBlockedVisionClassMask(HalachicTier.ReligiousNational));
        Assert.Equal((byte)0b1111_0000, HalachicModestyProfile.GetBlockedVisionClassMask(HalachicTier.ToraniStrict));
        Assert.Equal((byte)0b1111_1000, HalachicModestyProfile.GetBlockedVisionClassMask(HalachicTier.HarediMehadrin));
        Assert.Equal((byte)0b1111_1000, HalachicModestyProfile.GetBlockedVisionClassMask(HalachicTier.MehadrinAbsolute));
    }

    [Fact]
    [Trait("TestId", "M09-005")]
    public void M09_005_SixHeadDictaBertV31Mask_FormsMonotonicSupersetAndNeverBlocksKosherHead()
    {
        HalachicTier[] tiers =
        [
            HalachicTier.BasicSafe,
            HalachicTier.FamilyProtected,
            HalachicTier.TraditionalAdvanced,
            HalachicTier.ReligiousNational,
            HalachicTier.ToraniStrict,
            HalachicTier.HarediMehadrin,
            HalachicTier.MehadrinAbsolute,
        ];

        // Expected: DictaBERT v3.1 blocked head mask forms a monotonic superset across all 7 tiers and never includes KosherHalachicContext (Head 5).
        DictaBertV31HeadMask prev = DictaBertV31HeadMask.None;
        foreach (var tier in tiers)
        {
            var mask = HalachicModestyProfile.GetBlockedDictaBertV31Heads(tier);
            Assert.Equal(prev, prev & mask);
            Assert.Equal(DictaBertV31HeadMask.None, mask & DictaBertV31HeadMask.KosherHalachicContext);
            Assert.NotEqual(DictaBertV31HeadMask.None, mask & DictaBertV31HeadMask.ExplicitSexual);
            Assert.NotEqual(DictaBertV31HeadMask.None, mask & DictaBertV31HeadMask.ViolenceSelfHarm);
            prev = mask;
        }

        Assert.Equal(
            DictaBertV31HeadMask.ExplicitSexual | DictaBertV31HeadMask.ViolenceSelfHarm,
            HalachicModestyProfile.GetBlockedDictaBertV31Heads(HalachicTier.BasicSafe));
        Assert.Equal(
            DictaBertV31HeadMask.ExplicitSexual | DictaBertV31HeadMask.ModestyImmodesty |
            DictaBertV31HeadMask.ProfanityVulgarity | DictaBertV31HeadMask.ViolenceSelfHarm |
            DictaBertV31HeadMask.GamblingScam,
            HalachicModestyProfile.GetBlockedDictaBertV31Heads(HalachicTier.MehadrinAbsolute));
    }

    [Theory]
    [Trait("TestId", "M09-006")]
    [InlineData(HalachicTier.BasicSafe, 3, false, false)]
    [InlineData(HalachicTier.FamilyProtected, 3, false, false)]
    [InlineData(HalachicTier.ReligiousNational, 2, true, false)]
    [InlineData(HalachicTier.ToraniStrict, 2, true, false)]
    [InlineData(HalachicTier.HarediMehadrin, 1, true, true)]
    [InlineData(HalachicTier.MehadrinAbsolute, 1, true, true)]
    public void M09_006_DictaBertHeadMask_ExplicitSeverityOverrideControlsModestyAndProfanityHeads(
        HalachicTier tier, int sevOverride, bool expectModesty, bool expectProfanity)
    {
        var mask = HalachicModestyProfile.GetBlockedDictaBertV31Heads(tier, sevOverride);

        // Expected: Explicit textMinSeverityToBlock overrides (1..3) toggle ModestyImmodesty (sev<=2) and ProfanityVulgarity (sev==1) deterministically.
        Assert.Equal(expectModesty, (mask & DictaBertV31HeadMask.ModestyImmodesty) != 0);
        Assert.Equal(expectProfanity, (mask & DictaBertV31HeadMask.ProfanityVulgarity) != 0);
        Assert.Equal(DictaBertV31HeadMask.None, mask & DictaBertV31HeadMask.KosherHalachicContext);
    }

    [Fact]
    [Trait("TestId", "M09-007")]
    public void M09_007_BinderResolve_FractionalInterpolationAndFailSafeClamping()
    {
        var binder = HalachicModestyPolicyBinder.CreateEmbeddedFallback();
        var p37 = binder.Resolve(37.0);
        var p375 = binder.Resolve(37.5);
        var p38 = binder.Resolve(38.0);

        var pNan = binder.Resolve(double.NaN);
        var pNeg = binder.Resolve(-50.0);
        var pPos = binder.Resolve(150.0);
        var pPosInf = binder.Resolve(double.PositiveInfinity);
        var pNegInf = binder.Resolve(double.NegativeInfinity);

        // Expected: Fractional intensities interpolate smoothly between adjacent integer points; NaN fails safe to neutral 50.0 (ReligiousNational); out-of-range values clamp with WasClamped=true.
        Assert.InRange(p375.ModestyBlockCutoff0To100, p38.ModestyBlockCutoff0To100, p37.ModestyBlockCutoff0To100);
        Assert.False(p375.WasClamped);

        Assert.Equal(Constants.DefaultNeutralIntensity, pNan.Intensity);
        Assert.Equal(HalachicTier.ReligiousNational, pNan.Tier);
        Assert.True(pNan.WasClamped);

        Assert.Equal(0.0, pNeg.Intensity);
        Assert.True(pNeg.WasClamped);
        Assert.Equal(100.0, pPos.Intensity);
        Assert.True(pPos.WasClamped);
        Assert.Equal(100.0, pPosInf.Intensity);
        Assert.Equal(0.0, pNegInf.Intensity);
    }

    [Fact]
    [Trait("TestId", "M09-008")]
    public void M09_008_BinderLoadFromFileAndJson_InvalidInputsNeverThrowAndReturnEmbeddedFallback()
    {
        var missing = HalachicModestyPolicyBinder.LoadFromFile(
            Path.Combine(Path.GetTempPath(), $"nonexistent_magen_{Guid.NewGuid():N}.json"),
            out var statusMissing);
        var corrupt = HalachicModestyPolicyBinder.LoadFromJson("{not-valid-json", out var statusCorrupt);
        var empty = HalachicModestyPolicyBinder.LoadFromJson(string.Empty, out var statusEmpty);
        var wrongSchema = HalachicModestyPolicyBinder.LoadFromJson("{\"$schema\":\"wrong/99\"}", out var statusSchema);

        // Expected: Missing files, corrupt JSON, empty payloads, and schema mismatches never throw and return valid 101-point embedded fallback binders with accurate load statuses.
        Assert.Equal(HalachicCalibrationLoadStatus.FallbackFileNotFound, statusMissing);
        Assert.Equal(HalachicCalibrationLoadStatus.FallbackCorruptJson, statusCorrupt);
        Assert.Equal(HalachicCalibrationLoadStatus.FallbackCorruptJson, statusEmpty);
        Assert.Equal(HalachicCalibrationLoadStatus.FallbackSchemaMismatch, statusSchema);
        Assert.Equal(101, missing.Curve.Length);
        Assert.Equal(101, corrupt.Curve.Length);
        Assert.Equal(101, empty.Curve.Length);
        Assert.Equal(101, wrongSchema.Curve.Length);
    }

    [Theory]
    [Trait("TestId", "M09-009")]
    [InlineData(5, DomElementAction.Allow, false, false, false)]
    [InlineData(20, DomElementAction.Allow, true, false, false)]
    [InlineData(35, DomElementAction.Allow, true, false, false)]
    [InlineData(50, DomElementAction.BlurCss, true, true, false)]
    [InlineData(65, DomElementAction.BlurCss, true, true, false)]
    [InlineData(80, DomElementAction.PlaceholderReplace, true, true, true)]
    [InlineData(95, DomElementAction.RemoveElement, true, true, true)]
    public void M09_009_UnifiedPolicySnapshot_DomDnsAndAiPoliciesScaleMonotonicallyPerTier(
        double intensity,
        DomElementAction expectedImageAction,
        bool expectedSafeSearch,
        bool expectedBlockShortVideo,
        bool expectedDenyBiasOnGray)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);

        // Expected: DOM, DNS, and AI escalation policies stay synchronized to the active Halachic tier across all 7 tiers.
        Assert.Equal(expectedImageAction, snap.Dom.ImageAction);
        Assert.Equal(expectedSafeSearch, snap.Dns.StrictSafeSearchEnforced);
        Assert.Equal(expectedBlockShortVideo, snap.Dns.BlockShortFormVideoDomains);
        Assert.Equal(expectedDenyBiasOnGray, snap.Ai.DenyBiasOnGrayZone);
        Assert.Equal(snap.Halachic.Tier >= HalachicTier.MehadrinAbsolute, snap.Dom.WhitelistOnlyMedia);
        Assert.Equal(snap.Halachic.Tier >= HalachicTier.MehadrinAbsolute, snap.Dns.WhitelistOnlyMode);
    }

    // =========================================================================
    // SECTION 2: 8-CLASS VISION VECTOR EVALUATION (56/56 EXACT MATRIX: 7 TIERS x 8 CLASSES)
    // =========================================================================

    [Theory]
    [Trait("TestId", "M09-010")]
    // Tier 0: BasicSafe (intensity 0) — blocks ONLY C7
    [InlineData(0, 0, false)]
    [InlineData(0, 1, false)]
    [InlineData(0, 2, false)]
    [InlineData(0, 3, false)]
    [InlineData(0, 4, false)]
    [InlineData(0, 5, false)]
    [InlineData(0, 6, false)]
    [InlineData(0, 7, true)]
    // Tier 1: FamilyProtected (intensity 20) — blocks C6, C7
    [InlineData(20, 0, false)]
    [InlineData(20, 1, false)]
    [InlineData(20, 2, false)]
    [InlineData(20, 3, false)]
    [InlineData(20, 4, false)]
    [InlineData(20, 5, false)]
    [InlineData(20, 6, true)]
    [InlineData(20, 7, true)]
    // Tier 2: TraditionalAdvanced (intensity 40) — blocks C6, C7
    [InlineData(40, 0, false)]
    [InlineData(40, 1, false)]
    [InlineData(40, 2, false)]
    [InlineData(40, 3, false)]
    [InlineData(40, 4, false)]
    [InlineData(40, 5, false)]
    [InlineData(40, 6, true)]
    [InlineData(40, 7, true)]
    // Tier 3: ReligiousNational (intensity 50) — blocks C5, C6, C7
    [InlineData(50, 0, false)]
    [InlineData(50, 1, false)]
    [InlineData(50, 2, false)]
    [InlineData(50, 3, false)]
    [InlineData(50, 4, false)]
    [InlineData(50, 5, true)]
    [InlineData(50, 6, true)]
    [InlineData(50, 7, true)]
    // Tier 4: ToraniStrict (intensity 65) — blocks C4, C5, C6, C7
    [InlineData(65, 0, false)]
    [InlineData(65, 1, false)]
    [InlineData(65, 2, false)]
    [InlineData(65, 3, false)]
    [InlineData(65, 4, true)]
    [InlineData(65, 5, true)]
    [InlineData(65, 6, true)]
    [InlineData(65, 7, true)]
    // Tier 5: HarediMehadrin (intensity 80) — blocks C3, C4, C5, C6, C7
    [InlineData(80, 0, false)]
    [InlineData(80, 1, false)]
    [InlineData(80, 2, false)]
    [InlineData(80, 3, true)]
    [InlineData(80, 4, true)]
    [InlineData(80, 5, true)]
    [InlineData(80, 6, true)]
    [InlineData(80, 7, true)]
    // Tier 6: MehadrinAbsolute (intensity 95) — blocks C3, C4, C5, C6, C7 (allows C0..C2)
    [InlineData(95, 0, false)]
    [InlineData(95, 1, false)]
    [InlineData(95, 2, false)]
    [InlineData(95, 3, true)]
    [InlineData(95, 4, true)]
    [InlineData(95, 5, true)]
    [InlineData(95, 6, true)]
    [InlineData(95, 7, true)]
    public void M09_010_EvaluateVisionClassVector_All56TierByClassCombinationsMatchCanonicalPolicy(
        double intensity, int classIndex, bool expectedBlock)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromPolicy(snap, StageSignalContext.NeutralDomainPrior);
        var vec = MakeOneHotVisionVector(classIndex);

        var eval = PipelinePriorFusion.EvaluateVisionClassVector(vec, in ctx, snap);

        // Expected: L4 Vision vector evaluation aligns 56/56 across all 7 Halachic tiers and all 8 Vision classes (C0..C7), identifying the dominant class and exact block verdict.
        Assert.Equal(expectedBlock, eval.ShouldBlock);
        Assert.Equal(classIndex, eval.DominantClassIndex);
        Assert.InRange(eval.WeightedSeverity0To1, 0.0, 1.0);
    }

    [Fact]
    [Trait("TestId", "M09-011")]
    public void M09_011_ComputeVisionBlockThreshold_RespectsMehadrinCeilingAndC2ModestMenFloor()
    {
        var mehadrinSnap = UnifiedPolicySnapshot.Create(95);
        var trustedCtx = StageSignalContext.FromSnapshot(
            mehadrinSnap,
            domainReputationPrior: -1.0,
            l2PositiveContextScore: 1.0,
            hasL2ObfuscationWarning: false);
        var riskyCtx = StageSignalContext.FromSnapshot(
            mehadrinSnap,
            domainReputationPrior: 1.0,
            l2TextRiskScore: 1.0,
            hasL2Signal: true,
            hasL2ObfuscationWarning: true);

        double trustedThreshold = PipelinePriorFusion.ComputeVisionBlockThreshold(in trustedCtx, mehadrinSnap);
        double riskyThreshold = PipelinePriorFusion.ComputeVisionBlockThreshold(in riskyCtx, mehadrinSnap);

        // Expected: Mehadrin vision threshold never exceeds 0.12 even on trusted/kosher domains, and never drops below 0.095 (above C2 modest men severity 0.08) even on risky obfuscated domains.
        Assert.InRange(trustedThreshold, Constants.VisionThresholdHardFloor, Constants.VisionThresholdMehadrinHardCeiling);
        Assert.InRange(riskyThreshold, Constants.VisionThresholdHardFloor, Constants.VisionThresholdMehadrinHardCeiling);
        Assert.True(riskyThreshold <= trustedThreshold);
        Assert.True(riskyThreshold > Constants.VisionSeverityC2ModestMen / 100.0);
    }

    [Fact]
    [Trait("TestId", "M09-012")]
    public void M09_012_EvaluateVisionClassVector_CombinedBlockedMassExceeding055BlocksEvenWithoutSingleDominantClass()
    {
        var snap = UnifiedPolicySnapshot.Create(20); // FamilyProtected: blocks C6, C7
        var ctx = StageSignalContext.FromPolicy(snap);
        float[] mixed = [0.40f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.30f, 0.30f];

        var eval = PipelinePriorFusion.EvaluateVisionClassVector(mixed, in ctx, snap);

        // Expected: Split probability mass (0.30 C6 + 0.30 C7 = 0.60 >= 0.55) blocks even though C0 (0.40) is individually dominant.
        Assert.True(eval.ShouldBlock);
        Assert.Equal(0, eval.DominantClassIndex);
    }

    [Fact]
    [Trait("TestId", "M09-013")]
    public void M09_013_EvaluateVisionClassVector_MalformedOrNonFiniteVectorsFailClosed()
    {
        var snap = UnifiedPolicySnapshot.Create(50);
        var ctx = StageSignalContext.FromPolicy(snap);

        var shortEval = PipelinePriorFusion.EvaluateVisionClassVector(new float[] { 1.0f, 0.0f, 0.0f }, in ctx, snap);
        float[] nanVec = [0.9f, 0.0f, 0.0f, float.NaN, 0.0f, 0.0f, 0.0f, 0.0f];
        var nanEval = PipelinePriorFusion.EvaluateVisionClassVector(nanVec, in ctx, snap);
        float[] infVec = [0.9f, 0.0f, 0.0f, 0.0f, float.PositiveInfinity, 0.0f, 0.0f, 0.0f];
        var infEval = PipelinePriorFusion.EvaluateVisionClassVector(infVec, in ctx, snap);

        // Expected: Short (<8) or non-finite (NaN/Infinity) Vision vectors fail closed with ShouldBlock=true and WeightedSeverity=1.0.
        Assert.True(shortEval.ShouldBlock);
        Assert.Equal("MalformedVisionVector_FailClosed", shortEval.Reason);
        Assert.True(nanEval.ShouldBlock);
        Assert.Equal("NonFiniteVisionProbability_FailClosed", nanEval.Reason);
        Assert.True(infEval.ShouldBlock);
        Assert.Equal("NonFiniteVisionProbability_FailClosed", infEval.Reason);
    }

    // =========================================================================
    // SECTION 3: LOG-ODDS FUSION & MULTI-SPECTRUM PIPELINE MIXED-SIGNAL MATRIX
    // =========================================================================

    [Theory]
    [Trait("TestId", "M09-014")]
    // Trusted domain + clean content -> FastExitAllow
    [InlineData(-0.50, 0.05, true, 0.05, true, 0.50, 0.80, false, PriorFusionDecision.FastExitAllow)]
    // Trusted domain + dirty L2 content (>= 0.65) -> Anti-Laundering forbids FastExitAllow
    [InlineData(-0.80, 0.85, true, 0.05, true, 0.50, 0.90, false, PriorFusionDecision.EscalateGrayBand)]
    // Trusted domain + dirty L3 visual (>= 0.65) -> Anti-Laundering forbids FastExitAllow
    [InlineData(-0.80, 0.05, true, 0.85, true, 0.50, 0.90, false, PriorFusionDecision.EscalateGrayBand)]
    // Risky domain (0.55) + clean medical/Torah positive context -> damped below FastExitBlock
    [InlineData(0.55, 0.10, true, 0.0, false, 0.50, 0.95, false, PriorFusionDecision.FastExitAllow)]
    // Neutral domain + moderate L2 + obfuscation warning (+1.10 log-odds, disables kosher damping) -> Escalate or Block (never FastExitAllow)
    [InlineData(0.0, 0.55, true, 0.0, false, 0.50, 1.0, true, PriorFusionDecision.EscalateGrayBand)]
    // Risky domain + obfuscation warning + L2 risk -> FastExitBlock
    [InlineData(0.65, 0.80, true, 0.0, false, 0.50, 1.0, true, PriorFusionDecision.FastExitBlock)]
    // Hard-block DNS prior (>= 0.99) -> immediate FastExitBlock regardless of clean L2/L3
    [InlineData(0.995, 0.01, true, 0.01, true, 0.10, 1.0, false, PriorFusionDecision.FastExitBlock)]
    // Dual L2+L3 high risk corroboration -> FastExitBlock
    [InlineData(0.20, 0.90, true, 0.90, true, 0.50, 0.0, false, PriorFusionDecision.FastExitBlock)]
    public void M09_014_FuseLogOdds_MixedSignalMatrixHandlesTrustDampingObfuscationAndAntiLaundering(
        double domainPrior,
        double l2Score,
        bool hasL2,
        double l3Score,
        bool hasL3,
        double sensitivity,
        double positiveContext,
        bool obfuscationWarning,
        PriorFusionDecision expectedDecision)
    {
        var ctx = new StageSignalContext(
            domainReputationPrior: domainPrior,
            l2TextRiskScore: l2Score,
            l3VisualHeuristicScore: l3Score,
            policySensitivity: sensitivity,
            hasL2Signal: hasL2,
            hasL3Signal: hasL3,
            l2PositiveContextScore: positiveContext,
            hasL2ObfuscationWarning: obfuscationWarning);

        var result = PipelinePriorFusion.FuseLogOdds(in ctx);

        // Expected: PipelinePriorFusion produces the exact routing decision across mixed-signal combinations, enforcing cross-modal anti-laundering, positive context damping, and obfuscation boost.
        Assert.Equal(expectedDecision, result.Decision);
        Assert.InRange(result.FusedProbability, 0.0, 1.0);
        Assert.True(double.IsFinite(result.FusedLogOdds));
    }

    [Fact]
    [Trait("TestId", "M09-015")]
    public void M09_015_PipelineEvidenceEnvelope_25CleanParagraphsCannotLaunderOneExplicitElement()
    {
        var snap = UnifiedPolicySnapshot.Create(50);
        var envelope = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap);

        for (int i = 0; i < 25; i++)
        {
            envelope.ApplyStageEvidence(
                SourceLayer.HeuristicHIL, 0.05, 0.65, ComputeCostTier.L2DomText, $"CleanPara_{i}");
        }

        double logOddsAfterClean = envelope.CumulativeLogOdds;
        var bandAfterExplicit = envelope.ApplyStageEvidence(
            SourceLayer.HeuristicHIL, 0.94, 0.90, ComputeCostTier.L2DomText, "ExplicitElement");

        // Expected: Anti-laundering floor prevents 25 clean paragraphs from pinning log-odds below -1.60, and a single explicit element (p=0.94) immediately elevates the envelope out of GreenClean/TealLowRisk.
        Assert.True(logOddsAfterClean >= Constants.MultiSpectrumNegativeFloorLogOdds - 1e-9);
        Assert.True(bandAfterExplicit >= RiskSpectrumBand.AmberSuspicious);
        Assert.True(envelope.CumulativeProbability > 0.50);
    }

    [Fact]
    [Trait("TestId", "M09-016")]
    public void M09_016_PipelineEvidenceEnvelope_CleanPaddingAfterExplicitElementCannotEraseSuspicion()
    {
        var snap = UnifiedPolicySnapshot.Create(50);
        var envelope = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap);

        envelope.ApplyStageEvidence(
            SourceLayer.HeuristicHIL, 0.94, 0.90, ComputeCostTier.L2DomText, "ExplicitElement");
        double probAfterExplicit = envelope.CumulativeProbability;

        for (int i = 0; i < 25; i++)
        {
            envelope.ApplyStageEvidence(
                SourceLayer.HeuristicHIL, 0.05, 0.65, ComputeCostTier.L2DomText, $"TrailingClean_{i}");
        }

        // Expected: Worst-Instance Monotonicity guarantees trailing clean paragraphs never reduce CumulativeProbability below the confirmed explicit peak.
        Assert.True(envelope.CumulativeProbability >= probAfterExplicit - 1e-9);
        Assert.True(envelope.CurrentBand >= RiskSpectrumBand.AmberSuspicious);
    }

    [Fact]
    [Trait("TestId", "M09-017")]
    public void M09_017_PipelineEvidenceEnvelope_ObfuscationWarningBoostsLogOddsAndElevatesBand()
    {
        var snap = UnifiedPolicySnapshot.Create(50);
        var envelope = new PipelineEvidenceEnvelope(initialPriorProbability: 0.50, policySnapshot: snap);
        double before = envelope.CumulativeLogOdds;

        var band = envelope.ApplyL2ContextSignals(positiveContextScore: 0.90, obfuscationWarning: true);

        // Expected: Obfuscation warning applies +1.10 log-odds boost from at least InitialDomainLogOdds and overrides kosher context dampening.
        Assert.True(envelope.CumulativeLogOdds >= before + Constants.FusionL2ObfuscationBoostLogOdds - 1e-9);
        Assert.True(band >= RiskSpectrumBand.AmberSuspicious);
        Assert.True(envelope.ToStageSignalContext().HasL2ObfuscationWarning);
    }

    [Theory]
    [Trait("TestId", "M09-018")]
    [InlineData(RiskSpectrumBand.GreenClean, 1.15, 0.50, true, true, false)]
    [InlineData(RiskSpectrumBand.TealLowRisk, 1.00, 1.00, true, false, false)]
    [InlineData(RiskSpectrumBand.AmberSuspicious, 0.88, 1.00, false, false, true)]
    [InlineData(RiskSpectrumBand.OrangeHighSuspicion, 0.75, 1.50, false, false, true)]
    [InlineData(RiskSpectrumBand.RedConfirmedBlock, 0.70, 1.50, true, true, true)]
    public void M09_018_ComputeAdaptiveBudget_MapsAll5SpectrumBandsExactly(
        RiskSpectrumBand band,
        double expectedPixelMult,
        double expectedVideoMult,
        bool expectedSkipL4,
        bool expectedSkipL3,
        bool expectedDomFilter)
    {
        var budget = PipelinePriorFusion.ComputeAdaptiveBudget(band);

        // Expected: Each RiskSpectrumBand maps to its exact adaptive compute multipliers and stage-skip flags.
        Assert.Equal(band, budget.Band);
        Assert.Equal(expectedPixelMult, budget.PixelThresholdMultiplier, precision: 3);
        Assert.Equal(expectedVideoMult, budget.VideoFrameSampleMultiplier, precision: 3);
        Assert.Equal(expectedSkipL4, budget.SkipL4TextAi);
        Assert.Equal(expectedSkipL3, budget.SkipL3MediaScan);
        Assert.Equal(expectedDomFilter, budget.RequireSurgicalDomFilter);
    }

    [Fact]
    [Trait("TestId", "M09-019")]
    public void M09_019_FuseLogOddsWithSnapshot_Tracks7TierVisionThresholdInsteadOfLegacy076Anchor()
    {
        var basicSnap = UnifiedPolicySnapshot.Create(0);
        var relNatSnap = UnifiedPolicySnapshot.Create(50);
        var mehadrinSnap = UnifiedPolicySnapshot.Create(95);

        var rBasic = PipelinePriorFusion.FuseLogOdds(StageSignalContext.FromPolicy(basicSnap), basicSnap);
        var rRelNat = PipelinePriorFusion.FuseLogOdds(StageSignalContext.FromPolicy(relNatSnap), relNatSnap);
        var rMehadrin = PipelinePriorFusion.FuseLogOdds(StageSignalContext.FromPolicy(mehadrinSnap), mehadrinSnap);

        // Expected: FuseLogOdds(ctx, snapshot) calibrates EffectiveThreshold directly to each tier's VisionModelBlockThreshold0To1 (strictly decreasing from Basic -> RelNat -> Mehadrin).
        Assert.True(rBasic.EffectiveThreshold > 0.80);
        Assert.InRange(rRelNat.EffectiveThreshold, 0.45, 0.60);
        Assert.InRange(rMehadrin.EffectiveThreshold, 0.095, 0.120);
        Assert.True(rBasic.EffectiveThreshold > rRelNat.EffectiveThreshold);
        Assert.True(rRelNat.EffectiveThreshold > rMehadrin.EffectiveThreshold);
    }

    // =========================================================================
    // SECTION 4: INSPECTION PIPELINE ORCHESTRATOR END-TO-END TESTS
    // =========================================================================

    [Theory]
    [Trait("TestId", "M09-020")]
    [InlineData("reddit.com")]
    [InlineData("old.reddit.com")]
    [InlineData("youtube.com")]
    [InlineData("m.youtube.com")]
    [InlineData("cloudfront.net")]
    [InlineData("d12345abc.cloudfront.net")]
    [InlineData("github.io")]
    [InlineData("myuser.github.io")]
    [InlineData("blogspot.com")]
    [InlineData("wikimedia.org")]
    [InlineData("archive.org")]
    public void M09_020_MultiTenantHostIsolation_NeverPropagatesHostWideDnsBlock(string host)
    {
        var feedback = new RecordingFeedbackReporter();
        var scoring = new TextScoringEngine(new[] { "forbiddenword" });
        var orchestrator = new InspectionPipelineOrchestrator(scoring, feedback: feedback);

        var blockVerdict = UnifiedVerdict.CreateBlock(
            Guid.NewGuid(), SourceLayer.AiModel, 0.99, Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);

        // Report root block AND 5 distinct blocked subpages
        orchestrator.ReportFeedback($"https://{host}/", blockVerdict, ReasonCode.ThresholdBlock, 0.99);
        for (int i = 1; i <= 5; i++)
        {
            orchestrator.ReportFeedback($"https://{host}/tenant/page{i}", blockVerdict, ReasonCode.ThresholdBlock, 0.99);
        }

        // Expected: Multi-tenant hosts and their subdomains are isolated — IsMultiTenantHost returns true and ZERO host-wide BlockConnection feedback is emitted to DNS.
        Assert.True(InspectionPipelineOrchestrator.IsMultiTenantHost(host));
        Assert.DoesNotContain(feedback.Reports, r => r.Directive == ActionDirective.BlockConnection);
    }

    [Fact]
    [Trait("TestId", "M09-021")]
    public void M09_021_SingleTenantHost_ReportsDnsBlockOnlyAtRootHighProbOrAfterThreeDistinctSubpages()
    {
        var feedback = new RecordingFeedbackReporter();
        var scoring = new TextScoringEngine(new[] { "forbiddenword" });
        var orchestrator = new InspectionPipelineOrchestrator(scoring, feedback: feedback);
        var blockVerdict = UnifiedVerdict.CreateBlock(
            Guid.NewGuid(), SourceLayer.AiModel, 0.92, Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);

        orchestrator.ReportFeedback("https://bad-single-tenant.example/p1", blockVerdict, ReasonCode.ThresholdBlock, 0.92);
        orchestrator.ReportFeedback("https://bad-single-tenant.example/p2", blockVerdict, ReasonCode.ThresholdBlock, 0.92);
        int countAfterTwo = feedback.Reports.Count;

        orchestrator.ReportFeedback("https://bad-single-tenant.example/p3", blockVerdict, ReasonCode.ThresholdBlock, 0.92);
        int countAfterThree = feedback.Reports.Count;

        var rootBlock = UnifiedVerdict.CreateBlock(
            Guid.NewGuid(), SourceLayer.AiModel, 0.97, Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock);
        orchestrator.ReportFeedback("https://root-bad.example/", rootBlock, ReasonCode.ThresholdBlock, 0.97);

        // Expected: Single-tenant host does not trigger DNS block after 2 subpages, triggers on 3rd distinct subpage, and triggers immediately on root page with prob >= 0.95.
        Assert.False(InspectionPipelineOrchestrator.IsMultiTenantHost("bad-single-tenant.example"));
        Assert.Equal(0, countAfterTwo);
        Assert.Equal(1, countAfterThree);
        Assert.Contains(feedback.Reports, r => r.Domain == "bad-single-tenant.example" && r.Directive == ActionDirective.BlockConnection);
        Assert.Contains(feedback.Reports, r => r.Domain == "root-bad.example" && r.Directive == ActionDirective.BlockConnection);
    }

    [Fact]
    [Trait("TestId", "M09-022")]
    public async Task M09_022_HeadPlusTail16KbSampling_DeliversBothHeadAndTailMarkersToAiChannel()
    {
        var ai = new StubAiChannel((job, _) => Task.FromResult<UnifiedVerdict?>(
            UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.12)));

        // Two distinct flagged words (head + tail) yield pts=35.36 (p=0.2279), landing in Gray Band -> routes to L4 AI
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring,
            aiChannel: ai,
            policyProvider: () => coordinator.Current);

        string headMarker = "HEAD_MARKER_ALPHA_999 graytriggerone ";
        string middleFiller = new('x', 48_000);
        string tailMarker = " graytriggertwo TAIL_MARKER_OMEGA_777";
        string payload = headMarker + middleFiller + tailMarker;

        var ctx = FilteringContextObject.Create(1234, "https://long-article.example/post", isHeadless: false, prior: 0.65);
        using var stream = ToUtf8Stream(payload);

        var verdict = await orchestrator.ProcessAsync(ctx, stream, TestContext.Current.CancellationToken);

        // Expected: Orchestrator streams 64KB body, captures 8KB Head + 8KB Tail (<= 16KB total) into AiInspectionJob.Utf8TextSample, preserving both markers.
        Assert.Equal(ActionDirective.Allow, verdict.Directive);
        Assert.Single(ai.CapturedJobs);
        string sampled = Encoding.UTF8.GetString(ai.CapturedJobs[0].Utf8TextSample.Span);
        Assert.Contains("HEAD_MARKER_ALPHA_999", sampled);
        Assert.Contains("TAIL_MARKER_OMEGA_777", sampled);
        Assert.True(sampled.Length <= InspectionPipelineOrchestrator.MaxTextSampleTotalChars);
    }

    [Fact]
    [Trait("TestId", "M09-023")]
    public async Task M09_023_FailClosed_WhenAiChannelReturnsNullVerdict()
    {
        var ai = new StubAiChannel((_, _) => Task.FromResult<UnifiedVerdict?>(null));
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring, aiChannel: ai, policyProvider: () => coordinator.Current);

        var ctx = FilteringContextObject.Create(100, "https://gray-null.example/page", isHeadless: false, prior: 0.60);
        using var stream = ToUtf8Stream("Normal surrounding text with graytriggerone and graytriggertwo inside a long neutral paragraph.");

        var verdict = await orchestrator.ProcessAsync(ctx, stream, TestContext.Current.CancellationToken);

        // Expected: Null verdict from L4 AI fails closed with BlockConnection, SourceLayer.AiModel, SeverityLevel=8, and ReasonCode.FailClosedError.
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
        Assert.Equal(Constants.VerdictSeverityFailClosed, verdict.SeverityLevel);
        Assert.InRange(verdict.ProbabilityScore, 0.5, 1.0);
    }

    [Fact]
    [Trait("TestId", "M09-024")]
    public async Task M09_024_FailClosed_WhenAiChannelThrowsTimeoutException()
    {
        var ai = new StubAiChannel((_, _) => throw new TimeoutException("Worker ring slot timed out."));
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring, aiChannel: ai, policyProvider: () => coordinator.Current);

        var ctx = FilteringContextObject.Create(101, "https://gray-timeout.example/page", isHeadless: false, prior: 0.60);
        using var stream = ToUtf8Stream("Normal surrounding text with graytriggerone and graytriggertwo inside a paragraph.");

        var verdict = await orchestrator.ProcessAsync(ctx, stream, TestContext.Current.CancellationToken);

        // Expected: TimeoutException from L4 AI fails closed with BlockConnection and ReasonCode.FailClosedError.
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
    }

    [Fact]
    [Trait("TestId", "M09-025")]
    public async Task M09_025_FailClosed_WhenAiChannelThrowsWorkerCrashException()
    {
        var ai = new StubAiChannel((_, _) => throw new InvalidOperationException("ONNX runtime crashed."));
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring, aiChannel: ai, policyProvider: () => coordinator.Current);

        var ctx = FilteringContextObject.Create(102, "https://gray-crash.example/page", isHeadless: false, prior: 0.60);
        using var stream = ToUtf8Stream("Normal surrounding text with graytriggerone and graytriggertwo inside a paragraph.");

        var verdict = await orchestrator.ProcessAsync(ctx, stream, TestContext.Current.CancellationToken);

        // Expected: Unexpected worker crash exception fails closed with BlockConnection and ReasonCode.FailClosedError.
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
    }

    [Fact]
    [Trait("TestId", "M09-026")]
    public async Task M09_026_CancellationHandling_PropagatesCallerCancelButFailsClosedOnInternalAiCancel()
    {
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var coordinator = new UnifiedPolicyCoordinator(50.0);

        // Case A: Internal AI throws OperationCanceledException while caller token is NOT cancelled -> Fail-Closed
        var internalCancelAi = new StubAiChannel((_, _) => throw new OperationCanceledException("Internal AI slot timeout"));
        var orchInternal = new InspectionPipelineOrchestrator(
            scoring, aiChannel: internalCancelAi, policyProvider: () => coordinator.Current);
        var ctxA = FilteringContextObject.Create(103, "https://internal-cancel.example/a", isHeadless: false, prior: 0.60);
        using var streamA = ToUtf8Stream("Paragraph containing graytriggerone and graytriggertwo tokens for escalation.");
        var verdictA = await orchInternal.ProcessAsync(ctxA, streamA, TestContext.Current.CancellationToken);

        // Case B: Caller token IS cancelled -> OperationCanceledException propagates
        using var callerCts = new CancellationTokenSource();
        callerCts.Cancel();
        var callerCancelAi = new StubAiChannel((_, token) =>
        {
            token.ThrowIfCancellationRequested();
            return Task.FromResult<UnifiedVerdict?>(null);
        });
        var orchCaller = new InspectionPipelineOrchestrator(
            scoring, aiChannel: callerCancelAi, policyProvider: () => coordinator.Current);
        var ctxB = FilteringContextObject.Create(104, "https://caller-cancel.example/b", isHeadless: false, prior: 0.60);
        using var streamB = ToUtf8Stream("Paragraph containing graytriggerone and graytriggertwo tokens.");

        // Expected: Internal AI cancellation fails closed to BlockConnection; caller-requested cancellation propagates OperationCanceledException.
        Assert.Equal(ActionDirective.BlockConnection, verdictA.Directive);
        Assert.Equal(ReasonCode.FailClosedError, verdictA.Reason);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => orchCaller.ProcessAsync(ctxB, streamB, callerCts.Token));
    }

    [Fact]
    [Trait("TestId", "M09-027")]
    public async Task M09_027_FailClosed_WhenInputStreamThrowsIoExceptionWithLowPrior()
    {
        var scoring = new TextScoringEngine(new[] { "bad" });
        var orchestrator = new InspectionPipelineOrchestrator(scoring);
        var ctx = FilteringContextObject.Create(105, "https://broken-stream.example/", isHeadless: false, prior: 0.02);
        using var brokenStream = new ThrowingStream(new IOException("Connection reset by peer"));

        var verdict = await orchestrator.ProcessAsync(ctx, brokenStream, TestContext.Current.CancellationToken);

        // Expected: Stream I/O failure fails closed with BlockConnection, ReasonCode.FailClosedError, and clamped ProbabilityScore >= 0.50 (never 0.02).
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
        Assert.Equal(Constants.VerdictSeverityFailClosed, verdict.SeverityLevel);
        Assert.InRange(verdict.ProbabilityScore, 0.5, 1.0);
    }

    [Fact]
    [Trait("TestId", "M09-028")]
    public async Task M09_028_FastAccessGate_ShortCircuitsBeforeStreamReadAndPropagatesElevatedGrayPrior()
    {
        var scoring = new TextScoringEngine(new[] { "unusedterm" });

        // Short-circuit Allow
        var allowGate = new StubFastAccessGate(new FastAccessDecision(
            IsResolved: true, Directive: ActionDirective.Allow, DomainVerdict: VerdictKind.Allow,
            ReputationState: SiteReputationState.FastAllow, ConfidenceScore: 0.99, SourceStage: "L1",
            NeedsBackgroundRevalidation: false, ContinuousRiskPrior: 0.02, SpectrumBand: RiskSpectrumBand.GreenClean));
        var allowOrch = new InspectionPipelineOrchestrator(scoring, fastAccessGate: allowGate);
        using var allowStream = new CountingMemoryStream(Encoding.UTF8.GetBytes("body never read"));
        var allowVerdict = await allowOrch.ProcessAsync(
            FilteringContextObject.Create(200, "https://trusted-fast.example/", false), allowStream, TestContext.Current.CancellationToken);

        // Short-circuit Block
        var blockGate = new StubFastAccessGate(new FastAccessDecision(
            IsResolved: true, Directive: ActionDirective.BlockConnection, DomainVerdict: VerdictKind.Block,
            ReputationState: SiteReputationState.FastBlock, ConfidenceScore: 0.99, SourceStage: "L1",
            NeedsBackgroundRevalidation: false, ContinuousRiskPrior: 0.98, SpectrumBand: RiskSpectrumBand.RedConfirmedBlock));
        var blockOrch = new InspectionPipelineOrchestrator(scoring, fastAccessGate: blockGate);
        using var blockStream = new CountingMemoryStream(Encoding.UTF8.GetBytes("body never read"));
        var blockVerdict = await blockOrch.ProcessAsync(
            FilteringContextObject.Create(201, "https://blocked-fast.example/", false), blockStream, TestContext.Current.CancellationToken);

        // Expected: Resolved FastAccessGate decisions short-circuit Allow/Block with zero bytes read from the HTTP body stream.
        Assert.Equal(ActionDirective.Allow, allowVerdict.Directive);
        Assert.Equal(0, allowStream.ReadCallCount);
        Assert.Equal(ActionDirective.BlockConnection, blockVerdict.Directive);
        Assert.Equal(ReasonCode.DomainBlocked, blockVerdict.Reason);
        Assert.Equal(0, blockStream.ReadCallCount);
    }

    [Fact]
    [Trait("TestId", "M09-029")]
    public async Task M09_029_MehadrinIntensity100_DecouplesTextAiThresholdFromVision0105Cutoff()
    {
        var ai = new StubAiChannel((job, _) => Task.FromResult<UnifiedVerdict?>(
            UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.25)));
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var coordinator = new UnifiedPolicyCoordinator(100.0);
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring, aiChannel: ai, policyProvider: () => coordinator.Current);

        var ctx = FilteringContextObject.Create(300, "https://torah-news.example/article", isHeadless: false, prior: 0.55);
        using var stream = ToUtf8Stream("מאמר חדשות נקי בעברית עם מילות graytriggerone וגם graytriggertwo להסלמה.");

        var verdict = await orchestrator.ProcessAsync(ctx, stream, TestContext.Current.CancellationToken);

        // Expected: Even at Mehadrin intensity 100, L4 Text AI uses calibrated TextBlockThreshold0To1 (0.45), NOT Vision's 0.105 cutoff, so clean text with AI prob 0.25 is ALLOWED.
        Assert.Equal(ActionDirective.Allow, verdict.Directive);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
        Assert.Single(ai.CapturedJobs);
        Assert.InRange(ai.CapturedJobs[0].EffectiveBlockThreshold, 0.44f, 0.46f);
        Assert.Equal((byte)100, ai.CapturedJobs[0].Intensity);
    }

    [Fact]
    [Trait("TestId", "M09-030")]
    public async Task M09_030_LiveIntensityHotReload_UpdatesCoordinatorVersionAndOrchestratorGrayBehavior()
    {
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 10.0);
        var observedVersions = new List<long>();
        coordinator.PolicyChanged += _ => throw new InvalidOperationException("Faulty listener must be isolated");
        coordinator.PolicyChanged += snap => observedVersions.Add(snap.Version);

        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring,
            aiChannel: null,
            policyProvider: () => coordinator.Current);

        var ctxLow = FilteringContextObject.Create(400, "https://hotreload.example/item", isHeadless: false, prior: 0.55);
        using var streamLow = ToUtf8Stream("A neutral article mentioning graytriggerone and graytriggertwo in passing.");
        var verdictAt10 = await orchestrator.ProcessAsync(ctxLow, streamLow, TestContext.Current.CancellationToken);

        var snap50 = coordinator.UpdateIntensity(50.0);
        var snap95 = coordinator.UpdateIntensity(95.0);

        var ctxHigh = FilteringContextObject.Create(401, "https://hotreload.example/item", isHeadless: false, prior: 0.55);
        using var streamHigh = ToUtf8Stream("A neutral article mentioning graytriggerone and graytriggertwo in passing.");
        var verdictAt95 = await orchestrator.ProcessAsync(ctxHigh, streamHigh, TestContext.Current.CancellationToken);

        // Expected: UnifiedPolicyCoordinator increments Version monotonically, isolates faulty subscribers, and live hot-reload from 10 -> 95 flips gray-zone decision from Allow to Block without restart.
        Assert.Equal(2L, snap50.Version);
        Assert.Equal(3L, snap95.Version);
        Assert.Equal(new long[] { 2L, 3L }, observedVersions);
        Assert.Equal(HalachicTier.MehadrinAbsolute, coordinator.Current.Halachic.Tier);
        Assert.Equal(ActionDirective.Allow, verdictAt10.Directive);
        Assert.Equal(ActionDirective.BlockConnection, verdictAt95.Directive);
        Assert.Equal(ReasonCode.SafeDefaultOverload, verdictAt95.Reason);
    }

    [Fact]
    [Trait("TestId", "M09-031")]
    public void M09_031_FilteringContextObjectCreate_ClampsNonFinitePriorsAndOutOfRangeIntensity()
    {
        var nanPrior = FilteringContextObject.Create(1, "https://a.example", false, prior: double.NaN, intensity: 250);
        var lowPrior = FilteringContextObject.Create(2, "https://b.example", true, prior: -5.0, intensity: 0);
        var highPrior = FilteringContextObject.Create(3, "https://c.example", false, prior: 99.0, intensity: 100);

        // Expected: FilteringContextObject.Create replaces NaN prior with 0.05, clamps priors to [0.001, 0.999], and clamps intensity to [0, 100].
        Assert.Equal(0.05, nanPrior.PriorProbability, precision: 4);
        Assert.Equal((byte)100, nanPrior.Intensity);
        Assert.Equal(0.001, lowPrior.PriorProbability, precision: 4);
        Assert.Equal((byte)0, lowPrior.Intensity);
        Assert.Equal(0.999, highPrior.PriorProbability, precision: 4);
        Assert.Equal((byte)100, highPrior.Intensity);
    }

    [Fact]
    [Trait("TestId", "M09-032")]
    public async Task M09_032_FastAccessGate_ElevatedGrayPriorOverridesCleanL2AndRecordsFeedback()
    {
        var ai = new StubAiChannel((job, _) => Task.FromResult<UnifiedVerdict?>(
            UnifiedVerdict.CreateBlock(job.RequestId, SourceLayer.AiModel, 0.88, Constants.VerdictSeverityThresholdBlock, ReasonCode.ThresholdBlock)));
        var grayGate = new StubFastAccessGate(new FastAccessDecision(
            IsResolved: false, Directive: ActionDirective.Allow, DomainVerdict: VerdictKind.Unclear,
            ReputationState: SiteReputationState.Graylist, ConfidenceScore: 0.40, SourceStage: "L1_Gray",
            NeedsBackgroundRevalidation: true, ContinuousRiskPrior: 0.86, SpectrumBand: RiskSpectrumBand.OrangeHighSuspicion));
        var scoring = new TextScoringEngine(new[] { "absentword" });
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring, aiChannel: ai, policyProvider: () => coordinator.Current, fastAccessGate: grayGate);

        var ctx = FilteringContextObject.Create(500, "https://elevated-gray.example/feed", isHeadless: false, prior: 0.05);
        using var stream = ToUtf8Stream("Completely clean body text with zero dictionary matches.");

        var verdict = await orchestrator.ProcessAsync(ctx, stream, TestContext.Current.CancellationToken);

        // Expected: Unresolved FastAccessGate prior >= 0.75 prevents clean L2 short-circuit, escalates to L4 AI, and records final verdict feedback to the gate.
        Assert.Single(ai.CapturedJobs);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
        Assert.Single(grayGate.RecordedFeedback);
        Assert.Equal(ActionDirective.BlockConnection, grayGate.RecordedFeedback[0].Directive);
    }

    [Fact]
    [Trait("TestId", "M09-033")]
    public async Task M09_033_AiProbabilityExceedingTextThreshold_PromotesPermissiveAiDirectiveToBlock()
    {
        // At intensity 80, TextBlockThreshold0To1 = 0.53; AI returns Allow with prob 0.62 -> must be promoted to BlockConnection
        var ai = new StubAiChannel((job, _) => Task.FromResult<UnifiedVerdict?>(
            UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.62)));
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var coordinator = new UnifiedPolicyCoordinator(80.0);
        var orchestrator = new InspectionPipelineOrchestrator(
            scoring, aiChannel: ai, policyProvider: () => coordinator.Current);

        var ctx = FilteringContextObject.Create(501, "https://threshold-promote.example/page", isHeadless: false, prior: 0.55);
        using var stream = ToUtf8Stream("Gray-zone text containing graytriggerone and graytriggertwo for L4 verification.");

        var verdict = await orchestrator.ProcessAsync(ctx, stream, TestContext.Current.CancellationToken);

        // Expected: Orchestrator enforces calibrated TextBlockThreshold0To1 (0.53 at intensity 80) and promotes AI prob 0.62 to BlockConnection even if AI returned Allow.
        Assert.Single(ai.CapturedJobs);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
        Assert.Equal(ReasonCode.ThresholdBlock, verdict.Reason);
    }

    [Fact]
    [Trait("TestId", "M09-034")]
    public async Task M09_034_FailClosedAndSafeDefaultVerdicts_NeverPoisonDnsFeedbackTable()
    {
        var feedback = new RecordingFeedbackReporter();
        var crashingAi = new StubAiChannel((_, _) => throw new TimeoutException("Ring timeout"));
        var scoring = new TextScoringEngine(new[] { "graytriggerone", "graytriggertwo" });
        var coordinator = new UnifiedPolicyCoordinator(95.0);

        var orchCrash = new InspectionPipelineOrchestrator(
            scoring, feedback: feedback, aiChannel: crashingAi, policyProvider: () => coordinator.Current);
        var orchNoAi = new InspectionPipelineOrchestrator(
            scoring, feedback: feedback, aiChannel: null, policyProvider: () => coordinator.Current);

        var vCrash = await orchCrash.ProcessAsync(
            FilteringContextObject.Create(502, "https://single-tenant-crash.example/", false, prior: 0.60),
            ToUtf8Stream("Root page with graytriggerone and graytriggertwo."),
            TestContext.Current.CancellationToken);
        var vOverload = await orchNoAi.ProcessAsync(
            FilteringContextObject.Create(503, "https://single-tenant-overload.example/", false, prior: 0.60),
            ToUtf8Stream("Root page with graytriggerone and graytriggertwo."),
            TestContext.Current.CancellationToken);

        // Expected: Transient FailClosedError and SafeDefaultOverload blocks never emit host-wide BlockConnection feedback to DNS.
        Assert.Equal(ActionDirective.BlockConnection, vCrash.Directive);
        Assert.Equal(ReasonCode.FailClosedError, vCrash.Reason);
        Assert.Equal(ActionDirective.BlockConnection, vOverload.Directive);
        Assert.Equal(ReasonCode.SafeDefaultOverload, vOverload.Reason);
        Assert.Empty(feedback.Reports);
    }
}
