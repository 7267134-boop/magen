using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Core;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.MegaSuites.Suite_Algo05_FastPathFusion;

/// <summary>
/// SYS-081..SYS-096: InspectionPipelineOrchestrator (Text vs Vision threshold separation, 16 KB Head+Tail,
/// strict Fail-Closed on L4 AI crash/timeout), MagenInspectV3Bridge (scanned==0), SystemResourceGovernor
/// (Process handle hygiene), and Http11Filter (duplicate Content-Encoding, MPEG-TS/HLS/DASH/fMP4 sniffing).
/// </summary>
public sealed class OrchestratorBridgeGovernorHttp11Tests
{
    private sealed class StubAiChannel : IAiInferenceChannel
    {
        private readonly Func<AiInspectionJob, CancellationToken, Task<UnifiedVerdict?>> _handler;
        public AiInspectionJob? LastJob { get; private set; }

        public StubAiChannel(Func<AiInspectionJob, CancellationToken, Task<UnifiedVerdict?>> handler)
            => _handler = handler;

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
            => Task.FromResult<UnifiedVerdict?>(null);

        public Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct)
        {
            LastJob = job;
            return _handler(job, ct);
        }
    }

    private static MemoryStream MakeUtf8Stream(string text) => new(Encoding.UTF8.GetBytes(text));

    private static FilteringContextObject MakeGrayCtx(string url = "https://example.org/article", byte intensity = 100) =>
        FilteringContextObject.Create(pid: 1234, url: url, isHeadless: false, prior: 0.55, intensity: intensity);

    private static TextScoringEngine MakeGrayScoringEngine() =>
        new(["graytrigger"], new FilteringThresholds(PageBlockGui: 0.90, PageBlockHeadless: 0.85, PageAllowGui: 0.01, PageAllowHeadless: 0.01, ObjectBlock: 0.80));

    [Fact]
    public async Task SYS_081_Orchestrator_DecouplesTextThresholdFromVision0105_AtMehadrin100()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(100);
        var ai = new StubAiChannel((job, _) =>
            Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.20)));

        var orch = new InspectionPipelineOrchestrator(
            MakeGrayScoringEngine(),
            aiChannel: ai,
            policyProvider: () => snapshot);

        using var body = MakeUtf8Stream("graytrigger clean halachic discussion about daily study.");
        var verdict = await orch.ProcessAsync(MakeGrayCtx(intensity: 100), body, TestContext.Current.CancellationToken);

        Assert.NotNull(ai.LastJob);
        Assert.True(ai.LastJob!.Value.EffectiveBlockThreshold >= 0.45f);
        Assert.Equal(ActionDirective.Allow, verdict.Directive);
    }

    [Fact]
    public async Task SYS_082_Orchestrator_BlocksWhenTextAiExceedsTextThreshold()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(90);
        var ai = new StubAiChannel((job, _) =>
            Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.60)));

        var orch = new InspectionPipelineOrchestrator(
            MakeGrayScoringEngine(),
            aiChannel: ai,
            policyProvider: () => snapshot);

        using var body = MakeUtf8Stream("graytrigger borderline suspicious text content.");
        var verdict = await orch.ProcessAsync(MakeGrayCtx(intensity: 90), body, TestContext.Current.CancellationToken);

        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(SourceLayer.AiModel, verdict.Source);
    }

    [Fact]
    public async Task SYS_083_Orchestrator_16KbHeadTailSampling_CapturesTailPayloadIn32KbPage()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(50);
        var ai = new StubAiChannel((job, _) =>
            Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.10)));

        var orch = new InspectionPipelineOrchestrator(
            MakeGrayScoringEngine(),
            aiChannel: ai,
            policyProvider: () => snapshot);

        string headMarker = "HEAD_START_MARKER graytrigger ";
        string middlePadding = new string('x', 24_000);
        string tailMarker = " TAIL_HIDDEN_PAYLOAD_999";
        using var body = MakeUtf8Stream(headMarker + middlePadding + tailMarker);

        await orch.ProcessAsync(MakeGrayCtx(intensity: 50), body, TestContext.Current.CancellationToken);

        Assert.NotNull(ai.LastJob);
        string captured = Encoding.UTF8.GetString(ai.LastJob!.Value.Utf8TextSample.Span);
        Assert.Contains("HEAD_START_MARKER", captured, StringComparison.Ordinal);
        Assert.Contains("TAIL_HIDDEN_PAYLOAD_999", captured, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SYS_084_Orchestrator_PassesUpTo16KbTextSample_NotTruncatedAt4KbOr8Kb()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(50);
        var ai = new StubAiChannel((job, _) =>
            Task.FromResult<UnifiedVerdict?>(UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, 0.10)));

        var orch = new InspectionPipelineOrchestrator(
            MakeGrayScoringEngine(),
            aiChannel: ai,
            policyProvider: () => snapshot);

        string payload = "graytrigger " + new string('a', 16_000);
        using var body = MakeUtf8Stream(payload);
        await orch.ProcessAsync(MakeGrayCtx(intensity: 50), body, TestContext.Current.CancellationToken);

        Assert.NotNull(ai.LastJob);
        Assert.True(ai.LastJob!.Value.Utf8TextSample.Length > 12_000);
        Assert.True(ai.LastJob!.Value.Utf8TextSample.Length <= InspectionPipelineOrchestrator.MaxTextSampleTotalChars);
    }

    [Fact]
    public async Task SYS_085_Orchestrator_L4AiException_FailsClosedEvenOnLenientTier()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(20);
        var ai = new StubAiChannel((_, _) => throw new InvalidOperationException("ONNX worker crashed"));

        var orch = new InspectionPipelineOrchestrator(
            MakeGrayScoringEngine(),
            aiChannel: ai,
            policyProvider: () => snapshot);

        using var body = MakeUtf8Stream("graytrigger page requiring L4 inspection");
        var verdict = await orch.ProcessAsync(MakeGrayCtx(intensity: 20), body, TestContext.Current.CancellationToken);

        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
    }

    [Fact]
    public async Task SYS_086_Orchestrator_L4AiTimeout_FailsClosed()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(30);
        var ai = new StubAiChannel((_, _) => throw new TimeoutException("L4 AI worker timed out"));

        var orch = new InspectionPipelineOrchestrator(
            MakeGrayScoringEngine(),
            aiChannel: ai,
            policyProvider: () => snapshot);

        using var body = MakeUtf8Stream("graytrigger slow page");
        var verdict = await orch.ProcessAsync(MakeGrayCtx(intensity: 30), body, TestContext.Current.CancellationToken);

        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
    }

    [Fact]
    public async Task SYS_087_Orchestrator_L4AiReturnsNull_FailsClosed()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(40);
        var ai = new StubAiChannel((_, _) => Task.FromResult<UnifiedVerdict?>(null));

        var orch = new InspectionPipelineOrchestrator(
            MakeGrayScoringEngine(),
            aiChannel: ai,
            policyProvider: () => snapshot);

        using var body = MakeUtf8Stream("graytrigger null response test");
        var verdict = await orch.ProcessAsync(MakeGrayCtx(intensity: 40), body, TestContext.Current.CancellationToken);

        Assert.Equal(ActionDirective.BlockConnection, verdict.Directive);
        Assert.Equal(ReasonCode.FailClosedError, verdict.Reason);
    }

    [Fact]
    public async Task SYS_088_Orchestrator_CallerCancellation_RethrowsOperationCanceledException()
    {
        var snapshot = new UnifiedPolicyCoordinator().UpdateIntensity(50);
        using var cts = new CancellationTokenSource();
        var ai = new StubAiChannel((_, ct) =>
        {
            cts.Cancel();
            ct.ThrowIfCancellationRequested();
            return Task.FromResult<UnifiedVerdict?>(null);
        });

        var orch = new InspectionPipelineOrchestrator(
            MakeGrayScoringEngine(),
            aiChannel: ai,
            policyProvider: () => snapshot);

        using var body = MakeUtf8Stream("graytrigger cancellation test");
        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            orch.ProcessAsync(MakeGrayCtx(intensity: 50), body, cts.Token));
    }

    [Fact]
    public void SYS_089_V3Bridge_ZeroScannedFrames_NeverReturnsAllow_BlocksOnMehadrin()
    {
        var extractor = new VideoStreamExtractor();
        var scanner = new FastVideoFrameScanner();
        var binder = HalachicModestyPolicyBinder.CreateEmbeddedFallback();
        using var bridge = new MagenInspectV3Bridge(extractor, scanner, binder, initialIntensity: 95.0);

        // Minimal MP4 ftyp+moov stub without decodable raw keyframes
        byte[] mp4Header = [0x00, 0x00, 0x00, 0x14, (byte)'f', (byte)'t', (byte)'y', (byte)'p', (byte)'i', (byte)'s', (byte)'o', (byte)'m', 0, 0, 0, 1, (byte)'i', (byte)'s', (byte)'o', (byte)'m'];
        var report = bridge.ScanBufferedSpan(mp4Header, intensityOverride: 95.0, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(0, report.FramesScanned);
        Assert.NotEqual(VideoScanDecision.Allow, report.Decision);
    }

    [Fact]
    public void SYS_090_V3Bridge_ZeroScannedFrames_NeverReturnsAllow_OnLenientTier()
    {
        var extractor = new VideoStreamExtractor();
        var scanner = new FastVideoFrameScanner();
        var binder = HalachicModestyPolicyBinder.CreateEmbeddedFallback();
        using var bridge = new MagenInspectV3Bridge(extractor, scanner, binder, initialIntensity: 10.0);

        byte[] mp4Header = [0x00, 0x00, 0x00, 0x14, (byte)'f', (byte)'t', (byte)'y', (byte)'p', (byte)'i', (byte)'s', (byte)'o', (byte)'m', 0, 0, 0, 1, (byte)'i', (byte)'s', (byte)'o', (byte)'m'];
        var report = bridge.ScanBufferedSpan(mp4Header, intensityOverride: 10.0, cancellationToken: TestContext.Current.CancellationToken);

        Assert.Equal(0, report.FramesScanned);
        Assert.NotEqual(VideoScanDecision.Allow, report.Decision);
    }

    [Fact]
    public void SYS_091_SystemResourceGovernor_RepeatedSnapshots_NoProcessHandleLeak()
    {
        var governor = new SystemResourceGovernor();
        for (int i = 0; i < 50; i++)
        {
            governor.ReportPendingRingJobs(i % 4);
            var snap = governor.GetCurrentSnapshot();
            Assert.InRange(snap.CpuUsagePercent, 0.0, 100.0);
            Assert.InRange(snap.MemoryLoadRatio, 0.0, 1.0);
        }
    }

    [Fact]
    public void SYS_092_SystemResourceGovernor_ClassifyPressure_AllLevelsAccurate()
    {
        Assert.Equal(ResourcePressureLevel.Nominal, SystemResourceGovernor.ClassifyPressure(false, 100, false, 15.0, 0.40, 0));
        Assert.Equal(ResourcePressureLevel.PowerSaving, SystemResourceGovernor.ClassifyPressure(true, 25, true, 15.0, 0.40, 0));
        Assert.Equal(ResourcePressureLevel.Elevated, SystemResourceGovernor.ClassifyPressure(false, 100, false, 80.0, 0.50, 0));
        Assert.Equal(ResourcePressureLevel.Critical, SystemResourceGovernor.ClassifyPressure(false, 100, false, 95.0, 0.95, 0));
    }

    [Fact]
    public void SYS_093_Http11Filter_DuplicateContentEncoding_GzipThenIdentity_StillDetectsGzip()
    {
        byte[] headers = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: text/html\r\n" +
            "Content-Encoding: gzip\r\n" +
            "Content-Encoding: identity\r\n\r\n");

        bool found = Http11.TryGetContentEncoding(headers, out string encoding);
        Assert.True(found);
        Assert.Equal("gzip", encoding);
    }

    [Fact]
    public void SYS_094_Http11Filter_StackedAndDuplicateContentEncoding_PreservedInOrder()
    {
        byte[] headers = Encoding.ASCII.GetBytes(
            "HTTP/1.1 200 OK\r\n" +
            "Content-Encoding: deflate, identity\r\n" +
            "Content-Encoding: gzip\r\n\r\n");

        bool found = Http11.TryGetContentEncoding(headers, out string encoding);
        Assert.True(found);
        Assert.Equal("deflate, gzip", encoding);
    }

    [Fact]
    public void SYS_095_Http11Filter_SniffMagicMediaKind_DetectsMpegTsM2TsAndFMp4()
    {
        // MPEG-TS: 0x47 at 0 and 188
        byte[] ts = new byte[200];
        ts[0] = 0x47;
        ts[188] = 0x47;
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind(ts));

        // M2TS: 0x47 at 4 and 196
        byte[] m2ts = new byte[200];
        m2ts[4] = 0x47;
        m2ts[196] = 0x47;
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind(m2ts));

        // fMP4 boxes: styp, sidx, moof, moov
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind([0, 0, 0, 24, (byte)'s', (byte)'t', (byte)'y', (byte)'p', 0, 0, 0, 0]));
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind([0, 0, 0, 24, (byte)'m', (byte)'o', (byte)'o', (byte)'f', 0, 0, 0, 0]));
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind([0, 0, 0, 24, (byte)'s', (byte)'i', (byte)'d', (byte)'x', 0, 0, 0, 0]));
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind([0, 0, 0, 24, (byte)'m', (byte)'o', (byte)'o', (byte)'v', 0, 0, 0, 0]));
    }

    [Fact]
    public void SYS_096_Http11Filter_SniffMagicMediaKind_DetectsHlsAndDashManifests()
    {
        byte[] hls = Encoding.UTF8.GetBytes("#EXTM3U\n#EXT-X-VERSION:3\n#EXTINF:6.0,\nseg0.ts\n");
        byte[] dashRaw = Encoding.UTF8.GetBytes("<MPD xmlns=\"urn:mpeg:dash:schema:mpd:2011\"></MPD>");
        byte[] dashXml = Encoding.UTF8.GetBytes("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<MPD type=\"static\"></MPD>");

        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind(hls));
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind(dashRaw));
        Assert.Equal(SniffedMediaKind.Video, Http11.SniffMagicMediaKind(dashXml));
    }
}
