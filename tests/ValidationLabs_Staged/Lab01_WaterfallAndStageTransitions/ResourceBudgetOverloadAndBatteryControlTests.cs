using System.Text;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab01_WaterfallAndStageTransitions;


/// <summary>
/// Lab 01 — Suite 4/5: Resource Budget Overload, Battery Control &amp; Fail-Closed Load-Shedding Tests (60 tests).
/// What: Validates real-time transitions of SystemResourceGovernor (IResourceBudgetProvider),
///       FastPath ResourceGovernor byte budgets, and MultiSpectrumPipeline adaptive budgets across
///       Nominal -&gt; CPU 92% Critical -&gt; Battery Saver -&gt; Recovery.
/// How:  Tests exact pressure classification thresholds, live queue-depth pressure transitions,
///       cache budget enforcement, and InspectionPipelineOrchestrator behavior when L4 AI is
///       shed (SkipL4TextAi / null / throwing) at high Halachic tiers.
/// Why:  Proves that even under extreme CPU/battery load-shedding, Magen NEVER falls into Fail-Open
///       on suspicious content at high tiers (75..100) and strictly tightens L2/L3 thresholds.
/// </summary>
public sealed class ResourceBudgetOverloadAndBatteryControlTests
{
    private sealed class ThrowingOverloadAiChannel : IAiInferenceChannel
    {
        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
            => throw new TimeoutException("Simulated L4 AI saturation under 92% CPU overload");


        public Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct)
            => throw new TimeoutException("Simulated L4 AI saturation under 92% CPU overload");
    }


    private sealed class SimulatedResourceBudgetProvider : IResourceBudgetProvider
    {
        public void ReportPendingRingJobs(int pendingJobs) { } // HIGH-97 (SCR-20261222-10)
        private SystemResourceSnapshot _current;


        public SimulatedResourceBudgetProvider(ResourcePressureLevel initial = ResourcePressureLevel.Nominal)
        {
            _current = BuildSnapshot(initial, false, 100, false, 15.0, 0.35, 0);
        }


        public SystemResourceSnapshot GetCurrentSnapshot() => _current;


        public void TransitionTo(
            bool onBattery, int batteryPct, bool batterySaver,
            double cpuPct, double memLoad, int pendingJobs)
        {
            var level = SystemResourceGovernor.ClassifyPressure(onBattery, batteryPct, batterySaver, cpuPct, memLoad, pendingJobs);
            _current = BuildSnapshot(level, onBattery, batteryPct, batterySaver, cpuPct, memLoad, pendingJobs);
        }


        private static SystemResourceSnapshot BuildSnapshot(
            ResourcePressureLevel level, bool onBattery, int batteryPct, bool batterySaver,
            double cpuPct, double memLoad, int pendingJobs)
        {
            (double tile, double video) = level switch
            {
                ResourcePressureLevel.Critical => (0.35, 0.40),
                ResourcePressureLevel.Elevated => (0.60, 0.65),
                ResourcePressureLevel.PowerSaving => (0.70, 0.75),
                _ => (1.00, 1.00),
            };
            return new SystemResourceSnapshot(
                level, onBattery, batteryPct, batterySaver, cpuPct, memLoad, pendingJobs,
                tile, video, DateTimeOffset.UtcNow);
        }
    }


    [Theory]
    [InlineData(false, 100, false, 12.0, 0.35, 0, ResourcePressureLevel.Nominal)]
    [InlineData(false, 100, false, 45.0, 0.50, 2, ResourcePressureLevel.Nominal)]
    [InlineData(true, 80, false, 20.0, 0.40, 1, ResourcePressureLevel.Nominal)]
    [InlineData(true, 100, true, 18.0, 0.40, 0, ResourcePressureLevel.PowerSaving)]
    [InlineData(false, 100, true, 25.0, 0.45, 0, ResourcePressureLevel.PowerSaving)]
    [InlineData(true, 20, false, 22.0, 0.40, 0, ResourcePressureLevel.PowerSaving)]
    [InlineData(true, 25, false, 30.0, 0.45, 0, ResourcePressureLevel.PowerSaving)]
    [InlineData(false, 100, false, 80.0, 0.50, 0, ResourcePressureLevel.Elevated)]
    [InlineData(false, 100, false, 35.0, 0.85, 0, ResourcePressureLevel.Elevated)]
    [InlineData(false, 100, false, 30.0, 0.50, 12, ResourcePressureLevel.Elevated)]
    [InlineData(false, 100, false, 92.0, 0.50, 0, ResourcePressureLevel.Critical)]
    [InlineData(false, 100, false, 98.5, 0.70, 8, ResourcePressureLevel.Critical)]
    [InlineData(false, 100, false, 40.0, 0.93, 0, ResourcePressureLevel.Critical)]
    [InlineData(true, 10, false, 15.0, 0.30, 0, ResourcePressureLevel.Critical)]
    [InlineData(true, 5, true, 10.0, 0.25, 0, ResourcePressureLevel.Critical)]
    [InlineData(true, 15, false, 25.0, 0.40, 0, ResourcePressureLevel.Critical)]
    [InlineData(false, 100, false, 95.0, 0.95, 16, ResourcePressureLevel.Critical)]
    public void SystemResourceGovernor_ClassifyPressure_MatchesExactThresholds(
        bool onBattery, int batteryPct, bool batterySaver,
        double cpuPct, double memLoad, int pendingJobs,
        ResourcePressureLevel expected)
    {
        var actual = SystemResourceGovernor.ClassifyPressure(
            onBattery, batteryPct, batterySaver, cpuPct, memLoad, pendingJobs);
        Assert.Equal(expected, actual);
    }


    [Fact]
    public void LifecycleTransition_Nominal_ToCpu92Critical_ToBatterySaver_BackToNominal_UpdatesMultipliersCleanly()
    {
        var provider = new SimulatedResourceBudgetProvider();


        var s0 = provider.GetCurrentSnapshot();
        Assert.Equal(ResourcePressureLevel.Nominal, s0.Pressure);
        Assert.Equal(1.00, s0.TileBudgetMultiplier);
        Assert.Equal(1.00, s0.VideoSampleBudgetMultiplier);


        provider.TransitionTo(onBattery: false, batteryPct: 100, batterySaver: false, cpuPct: 92.0, memLoad: 0.65, pendingJobs: 10);
        var s1 = provider.GetCurrentSnapshot();
        Assert.Equal(ResourcePressureLevel.Critical, s1.Pressure);
        Assert.Equal(0.35, s1.TileBudgetMultiplier);
        Assert.Equal(0.40, s1.VideoSampleBudgetMultiplier);


        provider.TransitionTo(onBattery: true, batteryPct: 45, batterySaver: true, cpuPct: 28.0, memLoad: 0.45, pendingJobs: 1);
        var s2 = provider.GetCurrentSnapshot();
        Assert.Equal(ResourcePressureLevel.PowerSaving, s2.Pressure);
        Assert.Equal(0.70, s2.TileBudgetMultiplier);
        Assert.Equal(0.75, s2.VideoSampleBudgetMultiplier);


        provider.TransitionTo(onBattery: false, batteryPct: 95, batterySaver: false, cpuPct: 18.0, memLoad: 0.40, pendingJobs: 0);
        var s3 = provider.GetCurrentSnapshot();
        Assert.Equal(ResourcePressureLevel.Nominal, s3.Pressure);
        Assert.Equal(1.00, s3.TileBudgetMultiplier);
        Assert.Equal(1.00, s3.VideoSampleBudgetMultiplier);
    }


    [Theory]
    [InlineData(0, ResourcePressureLevel.Nominal)]
    [InlineData(12, ResourcePressureLevel.Elevated)]
    [InlineData(24, ResourcePressureLevel.Elevated)]
    [InlineData(32, ResourcePressureLevel.Elevated)]
    public void LiveSystemResourceGovernor_RespondsToPendingRingJobDepthAndRecoversToZero(
        int queuedJobs, ResourcePressureLevel minExpectedPressure)
    {
        var gov = new SystemResourceGovernor();
        gov.ReportPendingRingJobs(queuedJobs);
        var snap = gov.GetCurrentSnapshot();
        Assert.Equal(queuedJobs, snap.PendingRingJobs);
        Assert.True(snap.Pressure >= minExpectedPressure,
            $"Expected pressure >= {minExpectedPressure} with {queuedJobs} pending jobs, got {snap.Pressure}");


        gov.ReportPendingRingJobs(0);
        var recovered = gov.GetCurrentSnapshot();
        Assert.Equal(0, recovered.PendingRingJobs);
    }


    [Fact]
    public void LiveSystemResourceGovernor_ClampsNegativePendingJobsToZero()
    {
        var gov = new SystemResourceGovernor();
        gov.ReportPendingRingJobs(-42);
        Assert.Equal(0, gov.GetCurrentSnapshot().PendingRingJobs);
    }


    [Theory]
    [InlineData(75)] [InlineData(80)] [InlineData(85)] [InlineData(90)] [InlineData(95)] [InlineData(100)]
    public async Task HighHalachicTiers_UnderL4AiUnavailableOrLoadShedding_NeverFailOpenOnSuspiciousGrayContent(int intensity)
    {
        var ct = TestContext.Current.CancellationToken;
        var snap = UnifiedPolicySnapshot.Create(intensity);
        Assert.True(snap.Ai.DenyBiasOnGrayZone, $"Intensity {intensity} must enforce DenyBiasOnGrayZone");


        var scoring = new TextScoringEngine(["nsfwvideo", "adultcam"], new FilteringThresholds());
        var orch = new InspectionPipelineOrchestrator(
            scoring: scoring,
            thresholds: new FilteringThresholds(),
            dualScoring: null,
            aiChannel: null,
            policyProvider: () => snap);


        string grayBody = "Discussion page containing nsfwvideo link and suspicious media reference.";
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(grayBody));
        var fctx = new FilteringContextObject(
            Guid.NewGuid(), 401, "https://overload-gray.example/post",
            DateTimeOffset.UtcNow, 0.78, IsHeadless: false)
        {
            Intensity = (byte)intensity
        };


        var verdict = await orch.ProcessAsync(fctx, stream, ct);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
    }


    [Theory]
    [InlineData(75)] [InlineData(80)] [InlineData(85)] [InlineData(90)] [InlineData(95)] [InlineData(100)]
    public async Task HighHalachicTiers_WhenL4AiThrowsUnder92PctCpuSaturation_FailClosedWithExplicitReasonCode(int intensity)
    {
        var ct = TestContext.Current.CancellationToken;
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var scoring = new TextScoringEngine(["nsfwvideo", "adultcam"], new FilteringThresholds());
        var orch = new InspectionPipelineOrchestrator(
            scoring: scoring,
            thresholds: new FilteringThresholds(),
            dualScoring: null,
            aiChannel: new ThrowingOverloadAiChannel(),
            policyProvider: () => snap);


        string grayBody = "Suspicious gray-band page with nsfwvideo preview under heavy CPU load.";
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(grayBody));
        var fctx = new FilteringContextObject(
            Guid.NewGuid(), 402, "https://cpu92-gray.example/item",
            DateTimeOffset.UtcNow, 0.78, IsHeadless: false)
        {
            Intensity = (byte)intensity
        };


        var verdict = await orch.ProcessAsync(fctx, stream, ct);
        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.True(verdict.Reason is ReasonCode.FailClosedError or ReasonCode.SafeDefaultOverload or ReasonCode.ThresholdBlock);
    }


    [Theory]
    [InlineData(RiskSpectrumBand.GreenClean, 1.15, 0.50, true, true, false)]
    [InlineData(RiskSpectrumBand.TealLowRisk, 1.00, 1.00, true, false, false)]
    [InlineData(RiskSpectrumBand.AmberSuspicious, 0.88, 1.00, false, false, true)]
    [InlineData(RiskSpectrumBand.OrangeHighSuspicion, 0.75, 1.50, false, false, true)]
    [InlineData(RiskSpectrumBand.RedConfirmedBlock, 0.70, 1.50, true, true, true)]
    public void MultiSpectrumAdaptiveBudget_StrictlyTightensL2L3MultipliersAsRiskIncreases(
        RiskSpectrumBand band,
        double expectedPixelMult,
        double expectedVideoMult,
        bool expectedSkipL4,
        bool expectedSkipL3,
        bool expectedSurgicalDom)
    {
        var budget = PipelinePriorFusion.ComputeAdaptiveBudget(band);
        Assert.Equal(band, budget.Band);
        Assert.Equal(expectedPixelMult, budget.PixelThresholdMultiplier, precision: 4);
        Assert.Equal(expectedVideoMult, budget.VideoFrameSampleMultiplier, precision: 4);
        Assert.Equal(expectedSkipL4, budget.SkipL4TextAi);
        Assert.Equal(expectedSkipL3, budget.SkipL3MediaScan);
        Assert.Equal(expectedSurgicalDom, budget.RequireSurgicalDomFilter);
    }


    [Fact]
    public void MultiSpectrumAdaptiveBudget_PixelMultiplierIsMonotonicallyTighterAcrossAll5Bands()
    {
        var bands = new[]
        {
            RiskSpectrumBand.GreenClean,
            RiskSpectrumBand.TealLowRisk,
            RiskSpectrumBand.AmberSuspicious,
            RiskSpectrumBand.OrangeHighSuspicion,
            RiskSpectrumBand.RedConfirmedBlock
        };


        double prevPixel = double.MaxValue;
        double prevVideo = 0.0;
        foreach (var b in bands)
        {
            var budget = PipelinePriorFusion.ComputeAdaptiveBudget(b);
            Assert.True(budget.PixelThresholdMultiplier < prevPixel, $"PixelThresholdMultiplier must tighten on band {b}");
            Assert.True(budget.VideoFrameSampleMultiplier >= prevVideo, $"VideoFrameSampleMultiplier must not decrease on band {b}");
            prevPixel = budget.PixelThresholdMultiplier;
            prevVideo = budget.VideoFrameSampleMultiplier;
        }
    }


    [Theory]
    [InlineData(0)] [InlineData(20)] [InlineData(40)] [InlineData(60)] [InlineData(75)] [InlineData(90)] [InlineData(100)]
    public void FastPathResourceGovernor_EnforcesByteBudgetsAndCountsOverflowsWithoutThrowing(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        var gov = new ResourceGovernor(snap.IntensityProfile);


        gov.UpdateBudgets(historyBytes: 1024, scoreCacheBytes: 1024, whitelistBytes: 1024, blacklistBytes: 1024);
        Assert.Equal(1024, gov.Budget(CacheNamespace.ScoreCache));


        int committed = 0;
        for (int i = 0; i < 20; i++)
        {
            if (gov.TryReserveAndCommit(CacheNamespace.ScoreCache, 200))
                committed++;
            else
                gov.CountOverflow(CacheNamespace.ScoreCache);
        }


        Assert.True(committed > 0);
        Assert.True(gov.Used(CacheNamespace.ScoreCache) <= 1024);
        Assert.True(gov.Overflow(CacheNamespace.ScoreCache) > 0);


        gov.Release(CacheNamespace.ScoreCache, 200);
        Assert.True(gov.Used(CacheNamespace.ScoreCache) < 1024);
    }


    [Theory]
    [InlineData(0, 100)] [InlineData(20, 85)] [InlineData(50, 95)] [InlineData(100, 15)]
    public void FastPathResourceGovernor_LiveBudgetUpdateFromIntensityProfile_SucceedsSafely(int fromIntensity, int toIntensity)
    {
        var p1 = UnifiedPolicySnapshot.Create(fromIntensity).IntensityProfile;
        var p2 = UnifiedPolicySnapshot.Create(toIntensity).IntensityProfile;


        var gov = new ResourceGovernor(p1);
        Assert.Equal(p1.ScoreCacheBudgetBytes, gov.Budget(CacheNamespace.ScoreCache));


        gov.UpdateBudgets(p2);
        Assert.Equal(Math.Max(1024, p2.ScoreCacheBudgetBytes), gov.Budget(CacheNamespace.ScoreCache));
        Assert.Equal(Math.Max(1024, p2.HistoryBudgetBytes), gov.Budget(CacheNamespace.VisitHistory));
    }


    [Fact]
    public void ConcurrentResourceGovernorReservations_Across16Threads_NeverOversubscribeNamespaceBudget()
    {
        var gov = new ResourceGovernor(UnifiedPolicySnapshot.Create(50).IntensityProfile);
        gov.UpdateBudgets(4096, 4096, 4096, 4096);


        Parallel.For(0, 16, new ParallelOptions { MaxDegreeOfParallelism = 16 }, _ =>
        {
            for (int i = 0; i < 50; i++)
            {
                if (!gov.TryReserveAndCommit(CacheNamespace.VisitHistory, 128))
                    gov.CountOverflow(CacheNamespace.VisitHistory);
            }
        });


        Assert.InRange(gov.Used(CacheNamespace.VisitHistory), 1, 4096);
        Assert.True(gov.Overflow(CacheNamespace.VisitHistory) > 0);
    }


    [Theory]
    [InlineData(double.NaN)] [InlineData(double.PositiveInfinity)] [InlineData(double.NegativeInfinity)]
    public void ClassifySpectrumBand_NonFiniteFusionResult_FailsSafeToOrangeHighSuspicion(double badProb)
    {
        var malformed = new PriorFusionResult(
            PriorFusionDecision.FastExitAllow,
            FusedProbability: badProb,
            FusedLogOdds: 0.0,
            EffectiveThreshold: 0.50,
            EffectiveAllowThreshold: 0.15,
            BaseThreshold: 0.50);


        var band = PipelinePriorFusion.ClassifySpectrumBand(in malformed);
        Assert.Equal(RiskSpectrumBand.OrangeHighSuspicion, band);
        var budget = PipelinePriorFusion.ComputeAdaptiveBudget(band);
        Assert.False(budget.SkipL4TextAi);
        Assert.True(budget.RequireSurgicalDomFilter);
    }


    [Theory]
    [InlineData(0.35, 0.40, ResourcePressureLevel.Critical)]
    [InlineData(0.60, 0.65, ResourcePressureLevel.Elevated)]
    [InlineData(0.70, 0.75, ResourcePressureLevel.PowerSaving)]
    [InlineData(1.00, 1.00, ResourcePressureLevel.Nominal)]
    public void ResourcePressureMultipliers_NeverDropToZeroEvenAtCriticalOverload(
        double expectedTile, double expectedVideo, ResourcePressureLevel level)
    {
        var provider = new SimulatedResourceBudgetProvider(level);
        var snap = provider.GetCurrentSnapshot();
        Assert.Equal(expectedTile, snap.TileBudgetMultiplier);
        Assert.Equal(expectedVideo, snap.VideoSampleBudgetMultiplier);
        Assert.True(snap.TileBudgetMultiplier > 0.0);
        Assert.True(snap.VideoSampleBudgetMultiplier > 0.0);
    }
}