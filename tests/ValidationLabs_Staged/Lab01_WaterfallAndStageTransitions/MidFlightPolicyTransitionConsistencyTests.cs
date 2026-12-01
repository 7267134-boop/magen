using System.Collections.Concurrent;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;


namespace Magen.Tests.ValidationLabs.Lab01_WaterfallAndStageTransitions;


/// <summary>
/// Lab 01 — Suite 5/5: Mid-Flight Policy Transition Consistency &amp; 32-Thread Concurrency Tests (62 tests).
/// What: Stress-tests live user intensity transitions (20 &lt;-&gt; 85, 0 &lt;-&gt; 100, 15 &lt;-&gt; 90) while 32 concurrent
///       threads drive requests through UnifiedPolicyCoordinator, DomainVerdictEngine, UnifiedFastAccessGate,
///       PipelinePriorFusion, PipelineEvidenceEnvelope, and InspectionPipelineOrchestrator.
/// How:  Verifies atomic lock-free Volatile.Read snapshots, internal cross-field consistency of every
///       UnifiedPolicySnapshot (zero 20/85 hybrid tearing), strictly monotonic Version increments,
///       faulty subscriber isolation, immediate next-request visibility, and single-snapshot pinning.
/// Why:  Guarantees that no single in-flight request suffers mixed-tier schizophrenia (L1 at 20 + L3 at 85)
///       when snapshot-pinned, and that the very next request immediately enforces the updated tier.
/// </summary>
public sealed class MidFlightPolicyTransitionConsistencyTests
{
    private static void AssertSnapshotInternallyConsistent(UnifiedPolicySnapshot snap)
    {
        var expected = UnifiedPolicySnapshot.Create(snap.Intensity, version: snap.Version, updatedAtUtc: snap.UpdatedAtUtc);
        Assert.Equal(expected.Halachic.Tier, snap.Halachic.Tier);
        Assert.Equal(expected.Dns.BlockShortFormVideoDomains, snap.Dns.BlockShortFormVideoDomains);
        Assert.Equal(expected.Dns.BlockUnverifiedMediaCdn, snap.Dns.BlockUnverifiedMediaCdn);
        Assert.Equal(expected.Dns.WhitelistOnlyMode, snap.Dns.WhitelistOnlyMode);
        Assert.Equal(expected.Dns.DomainBlockLikelihoodThreshold, snap.Dns.DomainBlockLikelihoodThreshold, precision: 6);
        Assert.Equal(expected.Dom.ImageAction, snap.Dom.ImageAction);
        Assert.Equal(expected.Dom.VideoAction, snap.Dom.VideoAction);
        Assert.Equal(expected.Dom.BlurRadiusPx, snap.Dom.BlurRadiusPx);
        Assert.Equal(expected.Ai.DenyBiasOnGrayZone, snap.Ai.DenyBiasOnGrayZone);
        Assert.Equal(expected.VisionModelBlockThreshold0To1, snap.VisionModelBlockThreshold0To1, precision: 6);
        Assert.Equal(expected.PixelHeuristics.SkinRatioBlock, snap.PixelHeuristics.SkinRatioBlock, precision: 6);
    }


    [Fact]
    public async Task Concurrent32Threads_Intensity20To85Toggle_EveryCapturedSnapshotIs100PctAtomicAndZeroHybridMix()
    {
        var ct = TestContext.Current.CancellationToken;
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 20.0);
        var errors = new ConcurrentQueue<Exception>();
        long totalEvaluations = 0;


        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);


        var writerTask = Task.Run(() =>
        {
            for (int i = 0; i < 400; i++)
            {
                double next = (i % 2 == 0) ? 85.0 : 20.0;
                var updated = coordinator.UpdateIntensity(next);
                if (updated.Intensity != next)
                    errors.Enqueue(new InvalidOperationException($"Expected {next}, got {updated.Intensity}"));
            }
            cts.Cancel();
        }, ct);


        var workerTasks = Enumerable.Range(0, 32).Select(_ => Task.Run(() =>
        {
            long localPrevVersion = 0;
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var snap = coordinator.Current;
                    if (snap.Version < localPrevVersion)
                        throw new InvalidOperationException($"Version regressed: {snap.Version} < {localPrevVersion}");
                    localPrevVersion = snap.Version;


                    if (snap.Intensity == 20.0)
                    {
                        if (snap.Halachic.Tier != HalachicTier.FamilyProtected ||
                            snap.Ai.DenyBiasOnGrayZone ||
                            snap.Dns.BlockShortFormVideoDomains)
                            throw new InvalidOperationException("Hybrid torn snapshot detected at intensity 20!");
                    }
                    else if (snap.Intensity == 85.0)
                    {
                        if (snap.Halachic.Tier != HalachicTier.HarediMehadrin ||
                            !snap.Ai.DenyBiasOnGrayZone ||
                            !snap.Dns.BlockShortFormVideoDomains)
                            throw new InvalidOperationException("Hybrid torn snapshot detected at intensity 85!");
                    }
                    else
                    {
                        throw new InvalidOperationException($"Unexpected intensity {snap.Intensity}");
                    }


                    var env = new PipelineEvidenceEnvelope(0.55, snap, "Concurrent32T");
                    env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.58, 0.72, ComputeCostTier.L2DomText, "L2");
                    env.ApplyStageEvidence(SourceLayer.HeuristicHIL, 0.52, 0.70, ComputeCostTier.L3PixelVideo, "L3");
                    var sigCtx = env.ToStageSignalContext();
                    double vThresh = PipelinePriorFusion.ComputeVisionBlockThreshold(in sigCtx, snap);


                    if (!double.IsFinite(vThresh))
                        throw new InvalidOperationException("Non-finite vision threshold under concurrency");


                    Interlocked.Increment(ref totalEvaluations);
                }
                catch (Exception ex)
                {
                    errors.Enqueue(ex);
                    break;
                }
            }
        }, ct)).ToArray();


        await writerTask;
        await Task.WhenAll(workerTasks);


        Assert.Empty(errors);
        Assert.True(totalEvaluations > 0, "Expected 32 worker threads to execute pipeline evaluations");
        Assert.Equal(401L, coordinator.Version);
    }


    [Theory]
    [InlineData(20, 85)] [InlineData(85, 20)] [InlineData(0, 100)] [InlineData(100, 0)]
    [InlineData(15, 90)] [InlineData(90, 15)] [InlineData(30, 75)] [InlineData(75, 30)]
    [InlineData(40, 80)] [InlineData(80, 40)] [InlineData(50, 95)] [InlineData(95, 50)]
    public void NextRequestAfterPolicyTransition_ImmediatelySeesNewIntensityAndDomainVerdictPolicyEpoch(
        int beforeIntensity, int afterIntensity)
    {
        var coordinator = new UnifiedPolicyCoordinator(beforeIntensity);
        var catProvider = new CategorizedDnsIndexProvider();
        catProvider.Swap(CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("social-transition.example", DnsCategory.SocialMedia),
            new KeyValuePair<string, DnsCategory>("shortform-transition.example", DnsCategory.ShortFormVideo),
        ]));


        using var dns = new DomainVerdictEngine(
            BinaryFuseFilter.Create(["hardblock.example"]),
            new RadixRuleSet(),
            policyProvider: coordinator,
            categorizedIndex: catProvider);


        var vBefore = dns.EvaluateDomain("social-transition.example");
        bool expectBlockBefore = beforeIntensity >= Constants.DnsCategorySocialMediaMinIntensity;
        Assert.Equal(expectBlockBefore ? VerdictKind.Block : VerdictKind.Unclear, vBefore);


        var updated = coordinator.UpdateIntensity(afterIntensity);
        Assert.Equal((double)afterIntensity, updated.Intensity);
        Assert.Equal(2L, updated.Version);


        var vAfter = dns.EvaluateDomain("social-transition.example");
        bool expectBlockAfter = afterIntensity >= Constants.DnsCategorySocialMediaMinIntensity;
        Assert.Equal(expectBlockAfter ? VerdictKind.Block : VerdictKind.Unclear, vAfter);
    }


    [Theory]
    [InlineData(0)] [InlineData(5)] [InlineData(10)] [InlineData(14)] [InlineData(15)]
    [InlineData(20)] [InlineData(29)] [InlineData(30)] [InlineData(40)] [InlineData(44)]
    [InlineData(45)] [InlineData(50)] [InlineData(59)] [InlineData(60)] [InlineData(74)]
    [InlineData(75)] [InlineData(85)] [InlineData(89)] [InlineData(90)] [InlineData(95)]
    [InlineData(100)]
    public void UnifiedPolicySnapshot_AllDerivedSubPoliciesMatchCanonicalIntensity(int intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity, version: 7);
        Assert.Equal((double)intensity, snap.Intensity);
        Assert.Equal(7L, snap.Version);
        Assert.False(snap.WasClamped);
        AssertSnapshotInternallyConsistent(snap);
    }


    [Theory]
    [InlineData(-50.0, 0.0)] [InlineData(-0.1, 0.0)] [InlineData(100.1, 100.0)] [InlineData(250.0, 100.0)]
    [InlineData(double.NaN, 50.0)] [InlineData(double.PositiveInfinity, 50.0)] [InlineData(double.NegativeInfinity, 50.0)]
    public void UnifiedPolicyCoordinator_OutOfRangeAndNonFiniteIntensities_ClampDeterministically(
        double rawInput, double expectedClamped)
    {
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var snap = coordinator.UpdateIntensity(rawInput);
        Assert.Equal(expectedClamped, snap.Intensity);
        Assert.True(snap.WasClamped);
        AssertSnapshotInternallyConsistent(snap);
    }


    [Fact]
    public void ConcurrentWriters_Across16Threads_ProduceStrictlyMonotonicUniqueVersions()
    {
        var coordinator = new UnifiedPolicyCoordinator(50.0);
        var observedVersions = new ConcurrentBag<long>();


        Parallel.For(0, 16, new ParallelOptions { MaxDegreeOfParallelism = 16 }, tid =>
        {
            for (int i = 0; i < 25; i++)
            {
                var snap = coordinator.UpdateIntensity((tid * 7 + i * 3) % 101);
                observedVersions.Add(snap.Version);
                AssertSnapshotInternallyConsistent(snap);
            }
        });


        Assert.Equal(400, observedVersions.Count);
        var distinct = observedVersions.Distinct().OrderBy(v => v).ToArray();
        Assert.Equal(400, distinct.Length);
        Assert.Equal(2L, distinct[0]);
        Assert.Equal(401L, distinct[^1]);
        Assert.Equal(401L, coordinator.Version);
    }


    [Fact]
    public void FaultyPolicyChangedSubscriber_IsIsolatedSoDomainVerdictEngineStillReceivesEpochBump()
    {
        var coordinator = new UnifiedPolicyCoordinator(20.0);
        int goodSubscriberHits = 0;
        coordinator.PolicyChanged += _ => throw new InvalidOperationException("Simulated faulty UI subscriber");
        coordinator.PolicyChanged += _ => Interlocked.Increment(ref goodSubscriberHits);


        var catProvider = new CategorizedDnsIndexProvider();
        catProvider.Swap(CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("tiktok-like.example", DnsCategory.ShortFormVideo)
        ]));
        using var dns = new DomainVerdictEngine(
            BinaryFuseFilter.Create(["x.example"]),
            new RadixRuleSet(),
            policyProvider: coordinator,
            categorizedIndex: catProvider);


        Assert.Equal(VerdictKind.Unclear, dns.EvaluateDomain("tiktok-like.example"));


        var updated = coordinator.UpdateIntensity(85.0);
        Assert.Equal(85.0, updated.Intensity);
        Assert.Equal(1, goodSubscriberHits);
        Assert.Equal(VerdictKind.Block, dns.EvaluateDomain("tiktok-like.example"));
    }


    [Theory]
    [InlineData(20, 85)] [InlineData(85, 20)] [InlineData(10, 95)]
    [InlineData(95, 10)] [InlineData(0, 90)] [InlineData(90, 0)]
    public async Task PinnedRequestSnapshot_Remains100PctImmutableEvenWhenGlobalCoordinatorChangesMidStream(
        int startIntensity, int midFlightIntensity)
    {
        var ct = TestContext.Current.CancellationToken;
        var coordinator = new UnifiedPolicyCoordinator(startIntensity);


        var pinned = coordinator.Current;
        var scoring = new TextScoringEngine(["explicitporn", "nsfwvideo"], new FilteringThresholds());
        var orch = new InspectionPipelineOrchestrator(
            scoring: scoring,
            thresholds: new FilteringThresholds(),
            dualScoring: null,
            aiChannel: null,
            policyProvider: () => pinned);


        var nextGlobal = coordinator.UpdateIntensity(midFlightIntensity);
        Assert.Equal((double)midFlightIntensity, nextGlobal.Intensity);


        Assert.Equal((double)startIntensity, pinned.Intensity);
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes("Mild text with nsfwvideo mention."));
        var fctx = new FilteringContextObject(
            Guid.NewGuid(), 99, "https://midflight-pinned.example/page",
            DateTimeOffset.UtcNow, 0.65, IsHeadless: false);


        var verdict = await orch.ProcessAsync(fctx, stream, ct);
        Assert.True(double.IsFinite(verdict.ProbabilityScore));


        var nextPinned = coordinator.Current;
        Assert.Equal((double)midFlightIntensity, nextPinned.Intensity);
        Assert.True(nextPinned.Version > pinned.Version);
    }


    [Fact]
    public async Task Concurrent32Threads_OrchestratorAndGatePipeline_UnderRapidPolicyFlips_ZeroExceptionsAndZeroInvalidVerdicts()
    {
        var ct = TestContext.Current.CancellationToken;
        string dir = Path.Combine(Path.GetTempPath(), $"magen_lab01_conc_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            uint now = 1_800_000_000u;
            var coordinator = new UnifiedPolicyCoordinator(20.0);
            using var diskStore = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 2, nowUnixSeconds: () => now);
            var rep = new SiteReputationStore(() => now);
            var catProvider = new CategorizedDnsIndexProvider();
            catProvider.Swap(CategorizedDomainIndex.Build([
                new KeyValuePair<string, DnsCategory>("sefaria.org", DnsCategory.TorahEdu),
                new KeyValuePair<string, DnsCategory>("social-flip.example", DnsCategory.SocialMedia),
                new KeyValuePair<string, DnsCategory>("dualuse-flip.example", DnsCategory.DualUseRequireDeepInspect),
            ]));
            using var dns = new DomainVerdictEngine(
                BinaryFuseFilter.Create(["blocked-flip.example"]),
                new RadixRuleSet(),
                policyProvider: coordinator,
                diskVerdictStore: diskStore,
                categorizedIndex: catProvider);
            var gate = new UnifiedFastAccessGate(dns, diskStore, rep);
            var scoring = new TextScoringEngine(["explicitporn", "nsfwvideo"], new FilteringThresholds());
            var dual = new DualScoringEngine(["explicitporn", "nsfwvideo"]);


            var exceptions = new ConcurrentQueue<Exception>();
            long completed = 0;


            var tasks = new List<Task>(33);
            tasks.Add(Task.Run(() =>
            {
                for (int i = 0; i < 60; i++)
                    coordinator.UpdateIntensity(i % 2 == 0 ? 85.0 : 20.0);
            }, ct));


            for (int t = 0; t < 32; t++)
            {
                int tid = t;
                tasks.Add(Task.Run(async () =>
                {
                    for (int iter = 0; iter < 10; iter++)
                    {
                        try
                        {
                            var snap = coordinator.Current;
                            AssertSnapshotInternallyConsistent(snap);


                            var orch = new InspectionPipelineOrchestrator(
                                scoring, new FilteringThresholds(), null, dual, null,
                                policyProvider: () => snap, fastAccessGate: gate);


                            string host = (tid + iter) % 3 == 0 ? "sefaria.org" : "dualuse-flip.example";
                            string bodyText = host == "sefaria.org"
                                ? "Torah study halacha gemara parsha."
                                : "Article discussion with nsfwvideo reference.";


                            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(bodyText));
                            var fctx = new FilteringContextObject(
                                Guid.NewGuid(), (uint)(1000 + tid), $"https://{host}/p/{tid}/{iter}",
                                DateTimeOffset.UtcNow, host == "sefaria.org" ? 0.05 : 0.62, false);


                            var v = await orch.ProcessAsync(fctx, stream, ct);
                            if (host == "sefaria.org" && v.Directive != ActionDirective.Allow)
                                throw new InvalidOperationException("TorahEdu domain was blocked during policy transition!");


                            Interlocked.Increment(ref completed);
                        }
                        catch (Exception ex)
                        {
                            exceptions.Enqueue(ex);
                        }
                    }
                }, ct));
            }


            await Task.WhenAll(tasks);
            Assert.Empty(exceptions);
            Assert.Equal(320L, completed);
        }
        finally
        {
            try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
        }
    }


    [Theory]
    [InlineData(0, HalachicTier.BasicSafe, DomElementAction.Allow, false)]
    [InlineData(15, HalachicTier.FamilyProtected, DomElementAction.Allow, false)]
    [InlineData(30, HalachicTier.TraditionalAdvanced, DomElementAction.Allow, false)]
    [InlineData(45, HalachicTier.ReligiousNational, DomElementAction.BlurCss, false)]
    [InlineData(60, HalachicTier.ToraniStrict, DomElementAction.BlurCss, false)]
    [InlineData(75, HalachicTier.HarediMehadrin, DomElementAction.PlaceholderReplace, true)]
    [InlineData(90, HalachicTier.MehadrinAbsolute, DomElementAction.RemoveElement, true)]
    [InlineData(100, HalachicTier.MehadrinAbsolute, DomElementAction.RemoveElement, true)]
    public void TierTransitionBoundaries_SynchronizeHalachicDomAndAiPoliciesAtomically(
        int intensity, HalachicTier expectedTier, DomElementAction expectedImgAction, bool expectedDenyBias)
    {
        var coordinator = new UnifiedPolicyCoordinator(0.0);
        var snap = coordinator.UpdateIntensity(intensity);


        Assert.Equal(expectedTier, snap.Halachic.Tier);
        Assert.Equal(expectedImgAction, snap.Dom.ImageAction);
        Assert.Equal(expectedDenyBias, snap.Ai.DenyBiasOnGrayZone);
    }


    [Theory]
    [InlineData(20, 85)] [InlineData(15, 75)] [InlineData(30, 90)] [InlineData(45, 100)]
    public void PolicyTransition_UpwardIntensityJump_InvalidatesLenientL05CacheWhilePreservingStrictBlocks(
        int lowIntensity, int highIntensity)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_lab01_l05_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            uint now = 1_800_000_000u;
            var coordinator = new UnifiedPolicyCoordinator(lowIntensity);
            using var diskStore = new ShardedDiskVerdictStore(dir, maxDiskBytes: 256 * 1024, shardCount: 1, nowUnixSeconds: () => now);
            var rep = new SiteReputationStore(() => now);
            using var dns = new DomainVerdictEngine(
                BinaryFuseFilter.Create(["x.example"]),
                new RadixRuleSet(),
                policyProvider: coordinator,
                diskVerdictStore: diskStore);
            var gate = new UnifiedFastAccessGate(dns, diskStore, rep);


            gate.RecordVerdictFeedback("news-portal.example", "/item1", ActionDirective.Allow, (byte)lowIntensity,
                ComputeCostTier.L2DomText, ContentVolatility.SemiStatic, 0.12);
            gate.RecordVerdictFeedback("news-portal.example", "/bad1", ActionDirective.BlockConnection, (byte)lowIntensity,
                ComputeCostTier.L2DomText, ContentVolatility.SemiStatic, 0.92);


            coordinator.UpdateIntensity(highIntensity);


            Assert.False(gate.EvaluateUrlFast("news-portal.example", "/item1", (byte)highIntensity).IsResolved);
            var blockCheck = gate.EvaluateUrlFast("news-portal.example", "/bad1", (byte)highIntensity);
            Assert.True(blockCheck.IsResolved);
            Assert.Equal(ActionDirective.BlockConnection, blockCheck.Directive);
        }
        finally
        {
            try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
        }
    }
}