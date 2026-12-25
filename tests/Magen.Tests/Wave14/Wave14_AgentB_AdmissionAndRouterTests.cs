using System.Text;
using Magen.AI;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave14;

/// <summary>
/// Wave 14 (SCR-20261225-14) — Agent B verification suite:
/// MED-45: AdmissionControl honors PageBlockThresholdHeadless under IUnifiedPolicyProvider and returns Fail-Closed severity 8 / prob 1.0 on NaN/Infinity.
/// MED-50: IpcMultimodalAnalyzer routes Image &amp; Video via InferImageAsync on non-MMF IAiInferenceChannel wrappers.
/// </summary>
public sealed class Wave14_AgentB_AdmissionAndRouterTests
{
    private sealed class StubPolicyProvider : IUnifiedPolicyProvider
    {
        public UnifiedPolicySnapshot Current { get; }
        public long Version => Current.Version;
        public event Action<UnifiedPolicySnapshot>? PolicyChanged { add { } remove { } }
        public StubPolicyProvider(UnifiedPolicySnapshot snapshot) => Current = snapshot;
        public StubPolicyProvider(double intensity) => Current = UnifiedPolicySnapshot.Create(intensity);
        public UnifiedPolicySnapshot UpdateIntensity(double intensity) => UnifiedPolicySnapshot.Create(intensity);
    }

    private sealed class RecordingAiChannel : IAiInferenceChannel
    {
        public List<FilteringContextObject> TextJobs { get; } = new();
        public List<(Guid RequestId, byte[] Payload, float PriorLogOdds, float Threshold, int Intensity)> ImageCalls { get; } = new();

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            TextJobs.Add(job);
            return Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.25));
        }

        public Task<UnifiedVerdict?> InferImageAsync(
            Guid requestId,
            ReadOnlyMemory<byte> imageBytes,
            CancellationToken ct,
            float priorLogOdds = 0f,
            float blockThreshold = 0.5f,
            int intensity = 50)
        {
            ImageCalls.Add((requestId, imageBytes.ToArray(), priorLogOdds, blockThreshold, intensity));
            return Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateAllow(requestId, SourceLayer.AiModel, 0.20));
        }
    }

    // ── MED-45: Headless PageBlockThreshold & NaN/Infinity Fail-Closed ──────

    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    [InlineData(40)]
    [InlineData(50)]
    [InlineData(65)]
    [InlineData(80)]
    [InlineData(100)]
    public void Med45_AiEscalationPolicy_ComputesHeadlessBlockThresholdStrictlyBelowGui(double intensity)
    {
        var snap = UnifiedPolicySnapshot.Create(intensity);
        Assert.True(snap.Ai.PageBlockThresholdHeadless <= snap.Ai.PageBlockThreshold);
        Assert.True(snap.Ai.PageBlockThresholdHeadless >= 0.40);
        Assert.True(snap.Ai.PageBlockThresholdHeadless > snap.Ai.PageAllowThresholdHeadless);
    }

    [Theory]
    [InlineData(0, 0.72)]
    [InlineData(25, 0.70)]
    [InlineData(50, 0.66)]
    [InlineData(75, 0.62)]
    [InlineData(100, 0.58)]
    public void Med45_AdmissionControl_UsesPageBlockThresholdHeadless_UnderPolicyProvider(double intensity, double probBetween)
    {
        var provider = new StubPolicyProvider(intensity);
        var ai = provider.Current.Ai;
        Assert.InRange(probBetween, ai.PageBlockThresholdHeadless, ai.PageBlockThreshold);

        var ac = new AdmissionControl(maxInFlight: 8, policyProvider: provider);
        var headlessDecision = ac.Decide(probBetween, "img", headless: true);
        Assert.Equal(AdmissionKind.Terminal, headlessDecision.Kind);
        Assert.Equal(0, ac.InFlight);

        var guiDecision = ac.Decide(probBetween, "img", headless: false);
        Assert.Equal(AdmissionKind.Escalate, guiDecision.Kind);
        Assert.Equal(1, ac.InFlight);
        ac.Release();
    }

    [Theory]
    [InlineData(double.NaN, false)]
    [InlineData(double.NaN, true)]
    [InlineData(double.PositiveInfinity, false)]
    [InlineData(double.PositiveInfinity, true)]
    [InlineData(double.NegativeInfinity, false)]
    [InlineData(double.NegativeInfinity, true)]
    public void Med45_AdmissionControl_NonFiniteProbability_FailsClosedSeverity8Prob1(double badProb, bool headless)
    {
        var ac = new AdmissionControl(policyProvider: new StubPolicyProvider(50));
        var rid = Guid.NewGuid();
        var decision = ac.Decide(badProb, "img", headless, rid);

        Assert.Equal(AdmissionKind.SafeDefaultBlock, decision.Kind);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
        Assert.NotNull(decision.SafeDefaultVerdict);
        Assert.Equal(rid, decision.SafeDefaultVerdict!.RequestId);
        Assert.Equal(1.0, decision.SafeDefaultVerdict.ProbabilityScore);
        Assert.Equal(Constants.VerdictSeverityFailClosed, decision.SafeDefaultVerdict.SeverityLevel);
    }

    [Fact]
    public void Med45_AdmissionControl_NonFinitePolicyThreshold_FailsClosedSeverity8()
    {
        var baseSnap = UnifiedPolicySnapshot.Create(50);
        var corruptedSnap = baseSnap with { Ai = baseSnap.Ai with { PageBlockThresholdHeadless = double.NaN } };
        var ac = new AdmissionControl(policyProvider: new StubPolicyProvider(corruptedSnap));

        var decision = ac.Decide(0.30, "img", headless: true);
        Assert.Equal(AdmissionKind.SafeDefaultBlock, decision.Kind);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
        Assert.Equal(Constants.VerdictSeverityFailClosed, decision.SafeDefaultVerdict!.SeverityLevel);
        Assert.Equal(1.0, decision.SafeDefaultVerdict.ProbabilityScore);
    }

    [Fact]
    public void Med45_AdmissionDecision_SafeDefault_KeepsSeverity5ForOverload_AndSeverity8ForFailClosed()
    {
        var overload = AdmissionDecision.SafeDefault(ReasonCode.SafeDefaultOverload);
        Assert.Equal(Constants.VerdictSeverityGraySafeDefault, overload.SafeDefaultVerdict!.SeverityLevel);
        Assert.Equal(0.5, overload.SafeDefaultVerdict.ProbabilityScore);

        var failClosed = AdmissionDecision.SafeDefault(ReasonCode.FailClosedError);
        Assert.Equal(Constants.VerdictSeverityFailClosed, failClosed.SafeDefaultVerdict!.SeverityLevel);
        Assert.Equal(1.0, failClosed.SafeDefaultVerdict.ProbabilityScore);
    }

    // ── MED-50: IpcMultimodalAnalyzer visual routing on custom IAiInferenceChannel ──

    [Theory]
    [InlineData("Image", 0)]
    [InlineData("Image", 40)]
    [InlineData("Image", 75)]
    [InlineData("Image", 95)]
    [InlineData("Video", 0)]
    [InlineData("Video", 50)]
    [InlineData("Video", 80)]
    [InlineData("Video", 100)]
    public async Task Med50_CustomChannel_VisualModalities_RouteToInferImageAsync_WithRawBytesAndPolicy(
        string modalityName, int intensity)
    {
        var modality = Enum.Parse<Modality>(modalityName);
        var channel = new RecordingAiChannel();
        var analyzer = new IpcMultimodalAnalyzer(
            modality, channel, $"custom-{modality}",
            policyProvider: new StubPolicyProvider(intensity));

        byte[] payload = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, (byte)intensity];
        var ctx = StageSignalContext.FromSnapshot(UnifiedPolicySnapshot.Create(intensity), domainReputationPrior: 0.4);
        var ev = await analyzer.AnalyzeAsync(payload, ctx, TestContext.Current.CancellationToken);

        Assert.Empty(channel.TextJobs);
        Assert.Single(channel.ImageCalls);
        Assert.Equal(payload, channel.ImageCalls[0].Payload);
        Assert.Equal(intensity, channel.ImageCalls[0].Intensity);
        Assert.True(float.IsFinite(channel.ImageCalls[0].PriorLogOdds));
        Assert.InRange(channel.ImageCalls[0].Threshold, 0.095f, 0.92f);
        Assert.True(double.IsFinite(ev.LikelihoodRatio));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(50)]
    [InlineData(100)]
    public async Task Med50_CustomChannel_TextModality_StillRoutesToInferAsync(int intensity)
    {
        var channel = new RecordingAiChannel();
        var analyzer = new IpcMultimodalAnalyzer(
            Modality.Text, channel, "custom-text",
            policyProvider: new StubPolicyProvider(intensity));

        var text = "בדיקת טקסט עברי נקי";
        await analyzer.AnalyzeAsync(Encoding.UTF8.GetBytes(text), TestContext.Current.CancellationToken);

        Assert.Empty(channel.ImageCalls);
        Assert.Single(channel.TextJobs);
        Assert.Equal(text, channel.TextJobs[0].Url);
        Assert.Equal((byte)intensity, channel.TextJobs[0].Intensity);
    }
}
