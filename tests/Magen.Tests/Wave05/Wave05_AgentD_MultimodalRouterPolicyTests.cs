using System.Text;
using Magen.AI;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave05;

/// <summary>
/// Wave 05 (SCR-20261222-05) — Agent D verification suite:
/// HIGH-34: Explicit ActionDirective.BlockConnection honored in IpcMultimodalAnalyzer.isDecisiveBlock (zero Fail-Open).
/// HIGH-35: Strict separation of TextBlockThreshold0To1 (0.45..0.85) vs Vision fusion.EffectiveThreshold,
///          zero double-counting of StageSignalContext, and preservation of Mehadrin 0.12 Vision ceiling.
/// </summary>
public sealed class Wave05_AgentD_MultimodalRouterPolicyTests
{
    private sealed class StubPolicyProvider : IUnifiedPolicyProvider
    {
        public UnifiedPolicySnapshot Current { get; }
        public long Version => Current.Version;
        public event Action<UnifiedPolicySnapshot>? PolicyChanged { add { } remove { } }
        public StubPolicyProvider(double intensity) => Current = UnifiedPolicySnapshot.Create(intensity);
        public UnifiedPolicySnapshot UpdateIntensity(double intensity) => UnifiedPolicySnapshot.Create(intensity);
    }

    private sealed class StubAiChannel : IAiInferenceChannel
    {
        private readonly Func<FilteringContextObject, UnifiedVerdict?> _handler;
        public List<FilteringContextObject> CapturedJobs { get; } = new();

        public StubAiChannel(Func<FilteringContextObject, UnifiedVerdict?> handler) => _handler = handler;

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            CapturedJobs.Add(job);
            return Task.FromResult(_handler(job));
        }

        public Task<UnifiedVerdict?> InferImageAsync(
            Guid requestId, ReadOnlyMemory<byte> imageBytes, CancellationToken ct,
            float priorLogOdds = 0f, float effectiveThreshold = 0.72f, int intensity = 50)
        {
            var job = FilteringContextObject.Create(0, "image://stub", false) with
            {
                RequestId = requestId,
                PriorProbability = PipelinePriorFusion.Sigmoid(priorLogOdds),
                EffectiveBlockThreshold = effectiveThreshold,
                Intensity = (byte)Math.Clamp(intensity, 0, 100)
            };
            CapturedJobs.Add(job);
            return Task.FromResult(_handler(job));
        }
    }

    private static UnifiedVerdict MakeVerdict(ActionDirective dir, double prob, ReasonCode reason = ReasonCode.None, byte sev = 5) =>
        new UnifiedVerdict(Guid.NewGuid(), UnifiedVerdict.CurrentSchemaVersion, dir, SourceLayer.AiModel, prob, sev, Array.Empty<string>(), false, reason);

    public static IEnumerable<object[]> All7TiersAndLowBlockProbabilities()
    {
        int[] tiers = [0, 20, 40, 60, 75, 90, 100];
        double[] probs = [0.01, 0.05, 0.08, 0.10, 0.25];
        foreach (int t in tiers)
            foreach (double p in probs)
                yield return new object[] { t, p };
    }

    // 1. HIGH-34: Explicit ActionDirective.BlockConnection MUST ALWAYS set IsDecisive=true and DecisiveAction=BlockConnection
    //    even when ProbabilityScore is far below effectiveThreshold (e.g. perClassMaxProb / modestWomenPolicy block).
    [Theory]
    [MemberData(nameof(All7TiersAndLowBlockProbabilities))]
    public async Task ExplicitBlockConnection_WithLowProbabilityScore_IsAlwaysDecisiveBlock(int intensity, double lowProb)
    {
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.BlockConnection, lowProb, ReasonCode.DecisiveBlock, 8));

        var analyzer = new IpcMultimodalAnalyzer(
            Modality.Image, channel, "vision-v4",
            policyProvider: new StubPolicyProvider(intensity));

        var ctx = StageSignalContext.FromSnapshot(UnifiedPolicySnapshot.Create(intensity), domainReputationPrior: -0.5);
        var evidence = await analyzer.AnalyzeAsync(new byte[] { 1, 2, 3, 4 }, ctx, CancellationToken.None);

        Assert.True(evidence.IsDecisive, $"Tier {intensity}, prob={lowProb}: explicit BlockConnection was Fail-Open!");
        Assert.Equal(ActionDirective.BlockConnection, evidence.DecisiveAction);
    }

    // 2. HIGH-34 for Text and Video modalities too
    [Theory]
    [InlineData("Text", 0)]
    [InlineData("Text", 50)]
    [InlineData("Text", 100)]
    [InlineData("Video", 0)]
    [InlineData("Video", 75)]
    [InlineData("Video", 100)]
    public async Task ExplicitBlockConnection_HonoredForTextAndVideoModalities(string modalityName, int intensity)
    {
        var modality = Enum.Parse<Modality>(modalityName);
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.BlockConnection, 0.05, ReasonCode.DecisiveBlock, 7));

        var analyzer = new IpcMultimodalAnalyzer(modality, channel, $"test-{modality}", policyProvider: new StubPolicyProvider(intensity));
        var evidence = await analyzer.AnalyzeAsync(Encoding.UTF8.GetBytes("sample payload"), CancellationToken.None);

        Assert.True(evidence.IsDecisive);
        Assert.Equal(ActionDirective.BlockConnection, evidence.DecisiveAction);
    }

    // 3. HIGH-35: Modality.Text uses TextBlockThreshold0To1 (0.45..0.85), NEVER Vision's 0.105 at Mehadrin!
    [Theory]
    [InlineData(75, 0.15)]
    [InlineData(75, 0.25)]
    [InlineData(75, 0.35)]
    [InlineData(90, 0.15)]
    [InlineData(90, 0.25)]
    [InlineData(90, 0.35)]
    [InlineData(100, 0.12)]
    [InlineData(100, 0.20)]
    [InlineData(100, 0.35)]
    [InlineData(100, 0.42)]
    public async Task TextModality_AtStrictTiers_UsesTextThreshold_NotVision0105(int intensity, double benignTextProb)
    {
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.Allow, benignTextProb, ReasonCode.None, 0));

        var analyzer = new IpcMultimodalAnalyzer(
            Modality.Text, channel, "dictabert-v2",
            policyProvider: new StubPolicyProvider(intensity));

        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: 0.0);
        var evidence = await analyzer.AnalyzeAsync(Encoding.UTF8.GetBytes("טקסט עברי נקי ורגיל לחלוטין"), ctx, CancellationToken.None);

        Assert.False(evidence.IsDecisive,
            $"Intensity {intensity}, textProb={benignTextProb}: clean Hebrew text was falsely blocked by Vision threshold!");
        Assert.Null(evidence.DecisiveAction);
    }

    // 4. HIGH-35: Harmful text crossing TextBlockThreshold0To1 IS blocked decisively
    [Theory]
    [InlineData(0, 0.90)]
    [InlineData(40, 0.80)]
    [InlineData(75, 0.65)]
    [InlineData(90, 0.55)]
    [InlineData(100, 0.50)]
    public async Task TextModality_HarmfulTextAboveTextThreshold_IsDecisiveBlock(int intensity, double harmfulProb)
    {
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.Allow, harmfulProb, ReasonCode.None, 0));

        var analyzer = new IpcMultimodalAnalyzer(
            Modality.Text, channel, "dictabert-v2",
            policyProvider: new StubPolicyProvider(intensity));

        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: 0.0);
        var evidence = await analyzer.AnalyzeAsync(Encoding.UTF8.GetBytes("harmful text"), ctx, CancellationToken.None);

        Assert.True(evidence.IsDecisive);
        Assert.Equal(ActionDirective.BlockConnection, evidence.DecisiveAction);
    }

    // 5. HIGH-35: Vision modality at Mehadrin (90..100) preserves hard ceiling <= 0.12 even on trusted domains!
    //    Previously ComputeEffectiveThreshold shifted 0.105 up to >0.35 on trusted domains, bypassing 0.12 ceiling!
    [Theory]
    [InlineData(90, -1.0, 0.13)]
    [InlineData(95, -1.0, 0.13)]
    [InlineData(100, -1.0, 0.125)]
    [InlineData(100, -0.8, 0.13)]
    public async Task VisionModality_Mehadrin_PreservesHardCeiling012_EvenOnTrustedDomain(
        int intensity, double trustedPrior, double visionProb)
    {
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.Allow, visionProb, ReasonCode.None, 0));

        var analyzer = new IpcMultimodalAnalyzer(
            Modality.Image, channel, "vision-v4",
            policyProvider: new StubPolicyProvider(intensity));

        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: trustedPrior, l2PositiveContextScore: 1.0);
        var evidence = await analyzer.AnalyzeAsync(new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 }, ctx, CancellationToken.None);

        Assert.True(evidence.IsDecisive,
            $"Mehadrin intensity={intensity} trustedPrior={trustedPrior} prob={visionProb}: hard 0.12 Vision ceiling was bypassed!");
        Assert.Equal(ActionDirective.BlockConnection, evidence.DecisiveAction);
    }

    // 6. HIGH-35: Vision modality allows clean C0/C1/C2 images (prob <= 0.08) even at Mehadrin 100
    [Theory]
    [InlineData(0, 0.05)]
    [InlineData(40, 0.05)]
    [InlineData(75, 0.05)]
    [InlineData(90, 0.05)]
    [InlineData(100, 0.05)]
    [InlineData(100, 0.08)]
    public async Task VisionModality_CleanImageBelowHardFloor0095_IsAllowedAcrossAllTiers(int intensity, double cleanProb)
    {
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.Allow, cleanProb, ReasonCode.None, 0));

        var analyzer = new IpcMultimodalAnalyzer(
            Modality.Image, channel, "vision-v4",
            policyProvider: new StubPolicyProvider(intensity));

        var snap = UnifiedPolicySnapshot.Create(intensity);
        var ctx = StageSignalContext.FromSnapshot(snap, domainReputationPrior: 0.0);
        var evidence = await analyzer.AnalyzeAsync(new byte[] { 0x89, 0x50, 0x4E, 0x47 }, ctx, CancellationToken.None);

        Assert.False(evidence.IsDecisive);
        Assert.Null(evidence.DecisiveAction);
    }

    // 7. Timeout & Unavailable Fail-Closed vs Neutral behavior
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task TimeoutVerdictNull_RespectsFailClosedOnTimeoutSetting(bool failClosed, bool expectedDecisive)
    {
        var channel = new StubAiChannel(_ => null);
        var analyzer = new IpcMultimodalAnalyzer(
            Modality.Image, channel, "vision-timeout",
            policyProvider: new StubPolicyProvider(90),
            failClosedOnTimeout: failClosed);

        var ev = await analyzer.AnalyzeAsync(new byte[] { 1, 2, 3 }, CancellationToken.None);
        Assert.Equal(expectedDecisive, ev.IsDecisive);
        Assert.Equal(expectedDecisive ? ActionDirective.BlockConnection : null, ev.DecisiveAction);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public async Task RouterUnavailableAnalyzer_RespectsFailClosedOnUnavailable(bool failClosed, bool expectedDecisive)
    {
        var router = new MultimodalRouter(failClosedOnUnavailable: failClosed);
        var ev = await router.AnalyzeAsync(Modality.Image, new byte[] { 1, 2, 3 }, CancellationToken.None);

        Assert.Equal(expectedDecisive, ev.IsDecisive);
        Assert.Equal(expectedDecisive ? ActionDirective.BlockConnection : null, ev.DecisiveAction);
    }

    // 8. Empty payload & Non-finite verdict probability edge cases
    [Fact]
    public async Task EmptyPayload_ReturnsNeutralWithoutCallingChannel()
    {
        var channel = new StubAiChannel(_ => throw new InvalidOperationException("Should not be called"));
        var analyzer = new IpcMultimodalAnalyzer(Modality.Text, channel, "text-empty", policyProvider: new StubPolicyProvider(100));

        var ev = await analyzer.AnalyzeAsync(ReadOnlyMemory<byte>.Empty, CancellationToken.None);
        Assert.False(ev.IsDecisive);
        Assert.Equal(1.0, ev.LikelihoodRatio);
        Assert.Empty(channel.CapturedJobs);
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    public async Task NonFiniteProbability_WithBlockDirective_StillBlocksDecisively(double badProb)
    {
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.BlockConnection, badProb, ReasonCode.None, 8));

        var analyzer = new IpcMultimodalAnalyzer(Modality.Image, channel, "vision-nan", policyProvider: new StubPolicyProvider(50));
        var ev = await analyzer.AnalyzeAsync(new byte[] { 1, 2, 3 }, CancellationToken.None);

        Assert.True(ev.IsDecisive);
        Assert.Equal(ActionDirective.BlockConnection, ev.DecisiveAction);
        Assert.True(double.IsFinite(ev.LikelihoodRatio));
    }

    // 9. FailClosedError reason code always blocks decisively
    [Fact]
    public async Task FailClosedErrorReasonCode_AlwaysDecisiveBlock()
    {
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.Allow, 0.01, ReasonCode.FailClosedError, 8));

        var analyzer = new IpcMultimodalAnalyzer(Modality.Image, channel, "vision-err", policyProvider: new StubPolicyProvider(0));
        var ev = await analyzer.AnalyzeAsync(new byte[] { 1, 2, 3 }, CancellationToken.None);

        Assert.True(ev.IsDecisive);
        Assert.Equal(ActionDirective.BlockConnection, ev.DecisiveAction);
    }

    // 10. Null policy provider falls back to canonical Text threshold for Text and PreModel threshold for Vision
    [Theory]
    [InlineData(0.20, false)]
    [InlineData(0.35, false)]
    [InlineData(0.85, true)]
    public async Task NullPolicyProvider_TextModality_UsesCanonicalTextThreshold(double prob, bool expectedBlock)
    {
        var channel = new StubAiChannel(_ => MakeVerdict(ActionDirective.Allow, prob, ReasonCode.None, 0));

        var analyzer = new IpcMultimodalAnalyzer(Modality.Text, channel, "text-nullsnap", policyProvider: null);
        var ctx = new StageSignalContext(0.0, 0.0, 0.0, policySensitivity: 0.50, hasL2Signal: false, hasL3Signal: false);
        var ev = await analyzer.AnalyzeAsync(Encoding.UTF8.GetBytes("hello"), ctx, CancellationToken.None);

        Assert.Equal(expectedBlock, ev.IsDecisive);
    }
}
