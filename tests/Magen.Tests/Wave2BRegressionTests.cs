extern alias aiworker;

namespace Magen.Tests;

using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using System.Text;
using Magen.AI;
using Magen.AI.Ipc;
using Magen.Core;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Options;
using Xunit;
using WorkerMainRef = aiworker::Magen.AI.Worker.WorkerMain;
using WordPieceTokenizerRef = aiworker::Magen.AI.Worker.WordPieceTokenizer;
using ModelIntegrityRef = aiworker::Magen.AI.Worker.ModelIntegrity;

/// <summary>
/// Wave-2B Regression Test Suite verifying all 9 CRITICAL fixes, HIGH/MEDIUM bug fixes,
/// cross-stage prior propagation, and RAM/latency optimizations across Magen.FastPath,
/// Magen.AI, Magen.AI.Worker, Magen.Core, Magen.Watchdog, and Magen.Shared.
/// </summary>
public sealed class Wave2BRegressionTests
{
    // ── 1C-BUG-01: IUnifiedPolicyProvider live propagation ──────────────────

    [Fact]
    public void UnifiedPolicyProvider_LiveUpdates_PropagateTo_DomainVerdictEngine()
    {
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 20.0);
        var rules = new RadixRuleSet();
        rules.Allow("trusted.edu");
        var filter = BinaryFuseFilter.Create(["known-bad.test"]);
        using var engine = new DomainVerdictEngine(filter, rules, policyProvider: coordinator);

        // At intensity 20 (BasicSafe): short-form video and unknown domains are NOT blocked by policy.
        Assert.Equal(VerdictKind.Unclear, engine.Evaluate("tiktok.com"));
        Assert.Equal(VerdictKind.Unclear, engine.Evaluate("unknown-site.org"));

        // Live intensity bump to 50 (ReligiousNational): BlockShortFormVideoDomains activates & cache invalidates.
        coordinator.UpdateIntensity(50.0);
        Assert.Equal(VerdictKind.Block, engine.Evaluate("www.tiktok.com."));
        Assert.Equal(VerdictKind.Unclear, engine.Evaluate("unknown-site.org"));

        // Live intensity bump to 80 (HarediMehadrin): BlockUnverifiedMediaCdn activates.
        coordinator.UpdateIntensity(80.0);
        Assert.Equal(VerdictKind.Block, engine.Evaluate("media.fbcdn.net"));

        // Live intensity bump to 100 (MehadrinAbsolute): WhitelistOnlyMode blocks unknown domains, allows whitelisted.
        coordinator.UpdateIntensity(100.0);
        Assert.Equal(VerdictKind.Block, engine.Evaluate("unknown-site.org"));
        Assert.Equal(VerdictKind.Allow, engine.Evaluate("trusted.edu"));
    }

    [Fact]
    public async Task UnifiedPolicyProvider_LiveSinkholeTtl_PropagatesTo_DnsSinkholeResponder()
    {
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 100.0);
        var expectedTtl = coordinator.Current.Dns.SinkholeTtlSeconds;
        Assert.True(expectedTtl > 60, "Intensity 100 should elevate SinkholeTtlSeconds above 60s.");

        var rules = new RadixRuleSet();
        rules.Block("blocked.test");
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create(null), rules, policyProvider: coordinator);
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "1.1.1.1", UpstreamDnsPort = 53 });
        await using var responder = new DnsSinkholeResponder(engine, opts, policyProvider: coordinator);

        var query = BuildDnsAQuery("blocked.test");
        var response = await responder.HandleQueryAsync(query, CancellationToken.None);
        Assert.NotNull(response);

        // Answer RR starts at query.Length; TTL is at +6 bytes into Answer RR (ptr[2]+type[2]+class[2]).
        var ttlOffset = query.Length + 6;
        var wireTtl = BinaryPrimitives.ReadInt32BigEndian(response.AsSpan(ttlOffset, 4));
        Assert.Equal(expectedTtl, wireTtl);
    }

    [Fact]
    public void UnifiedPolicyProvider_LiveUpdates_PropagateTo_AdmissionControl()
    {
        var coordinator = new UnifiedPolicyCoordinator(initialIntensity: 0.0);
        var admission = new AdmissionControl(policyProvider: coordinator);
        Assert.Equal(2, coordinator.Current.Ai.MaxInFlight);

        var midProb = (coordinator.Current.Ai.PageAllowThresholdGui + coordinator.Current.Ai.PageBlockThreshold) / 2.0;
        Assert.Equal(AdmissionKind.Escalate, admission.Decide(midProb, "img", headless: false).Kind);
        Assert.Equal(AdmissionKind.Escalate, admission.Decide(midProb, "img", headless: false).Kind);
        // 3rd concurrent gray item saturates MaxInFlight=2 -> SafeDefaultBlock.
        Assert.Equal(AdmissionKind.SafeDefaultBlock, admission.Decide(midProb, "img", headless: false).Kind);

        // Live intensity bump to 100 raises MaxInFlight to 8 immediately -> 3rd item now escalates!
        coordinator.UpdateIntensity(100.0);
        Assert.Equal(8, coordinator.Current.Ai.MaxInFlight);
        var midProb100 = (coordinator.Current.Ai.PageAllowThresholdGui + coordinator.Current.Ai.PageBlockThreshold) / 2.0;
        Assert.Equal(AdmissionKind.Escalate, admission.Decide(midProb100, "img", headless: false).Kind);

        admission.Release();
        admission.Release();
        admission.Release();
    }

    // ── 1C-BUG-08: BinaryFuseFilter normalization & zero false-positive terminal block ──

    [Fact]
    public void BinaryFuseFilter_Normalizes_WwwAndTrailingDot_And_EliminatesFalsePositiveBlocks()
    {
        var blocked = Enumerable.Range(0, 2000).Select(i => $"www.bad-domain-{i}.example.").ToList();
        var filter = BinaryFuseFilter.Create(blocked);

        // Consistent normalization: www. and trailing dot match canonical keys.
        Assert.True(filter.MayContain("bad-domain-42.example"));
        Assert.True(filter.ContainsConfirmed("WWW.BAD-DOMAIN-42.EXAMPLE."));

        // Zero false-positive terminal blocks across 10,000 non-member domains.
        var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(filter, rules);
        var falsePositives = 0;
        for (var i = 0; i < 10_000; i++)
        {
            if (engine.Evaluate($"legit-bank-{i}.co.il") == VerdictKind.Block)
                falsePositives++;
        }

        Assert.Equal(0, falsePositives);
    }

    // ── BUG-21: RadixRuleSet longest-match precedence + IDisposable ─────────

    [Fact]
    public void RadixRuleSet_LongestMatch_SubdomainBlockOverridesParentAllow()
    {
        using var rules = new RadixRuleSet();
        rules.Allow("example.com");
        rules.Block("bad.example.com");
        rules.Allow("safe.bad.example.com");

        Assert.Equal(VerdictKind.Allow, rules.Evaluate("example.com"));
        Assert.Equal(VerdictKind.Allow, rules.Evaluate("good.example.com"));
        Assert.Equal(VerdictKind.Block, rules.Evaluate("bad.example.com"));
        Assert.Equal(VerdictKind.Block, rules.Evaluate("www.bad.example.com."));
        Assert.Equal(VerdictKind.Allow, rules.Evaluate("safe.bad.example.com"));
    }

    // ── 1C-BUG-06: Atomic MMF CAS slot claim & stale JobId poisoning prevention ──

    [Fact]
    public void NativeRingAtomics_CasSlotClaim_And_StaleJobIdPoisoningPrevention()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"magen_cas_test_{Guid.NewGuid():N}.mmf");
        try
        {
            var totalBytes = RingProtocol.TotalBytes(slotCount: 2);
            using var fs = new FileStream(tempFile, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite);
            fs.SetLength(totalBytes);
            using var mmf = MemoryMappedFile.CreateFromFile(fs, null, totalBytes, MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: false);
            using var acc = mmf.CreateViewAccessor();
            Assert.True(RingProtocol.EnsureHeader(acc, 2));

            // Stamp Request A into slot 0 as Filled.
            var jobA = Guid.NewGuid();
            var baseOff = RingProtocol.StatusBase(0);
            acc.WriteArray(baseOff + RingProtocol.OffJobId, jobA.ToByteArray(), 0, 16);
            RingProtocol.WriteStatus(acc, 0, (int)SlotStatus.Filled);

            // Atomic CAS: first worker claims Filled -> Processing; second competing worker MUST fail.
            Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, 0, (int)SlotStatus.Filled, (int)SlotStatus.Processing));
            Assert.False(NativeRingAtomics.TryCompareExchangeStatus(acc, 0, (int)SlotStatus.Filled, (int)SlotStatus.Processing));

            // Simulate producer reclaiming timed-out slot 0 for Request B while Worker A is still computing.
            var jobB = Guid.NewGuid();
            acc.WriteArray(baseOff + RingProtocol.OffJobId, jobB.ToByteArray(), 0, 16);

            // Worker A attempts to commit its stale verdict for jobA -> MUST be rejected (no poisoning!).
            var committedStale = NativeRingAtomics.TryCommitVerdict(
                acc, 0, jobA, 0.99f, (int)ActionDirective.BlockConnection, (int)ReasonCode.DecisiveBlock, DateTime.UtcNow.Ticks);
            Assert.False(committedStale);
            Assert.Equal((int)SlotStatus.Processing, RingProtocol.ReadStatus(acc, 0));

            // Worker B committing for current jobB -> succeeds and stamps ResultJobTag.
            var committedValid = NativeRingAtomics.TryCommitVerdict(
                acc, 0, jobB, 0.12f, (int)ActionDirective.Allow, (int)ReasonCode.None, DateTime.UtcNow.Ticks);
            Assert.True(committedValid);
            Assert.Equal((int)SlotStatus.Complete, RingProtocol.ReadStatus(acc, 0));
            Assert.Equal(RingProtocol.ComputeJobTag(jobB), acc.ReadInt64(baseOff + RingProtocol.OffResultJobTag));
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    // ── PERF-01: WordPieceTokenizer FrozenDictionary Hebrew/English accuracy ─

    [Fact]
    public void WordPieceTokenizer_FrozenDictionary_TokenizesHebrewAndEnglishAccurately()
    {
        var vocabLines = string.Join("\n", new[]
        {
            "[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]",
            "שלום", "עולם", "hello", "play", "##ing", "!", "."
        });
        var tokenizer = WordPieceTokenizerRef.FromVocabBytes(Encoding.UTF8.GetBytes(vocabLines));

        // Hebrew with niqqud stripped + English subword split ("playing" -> "play", "##ing")
        var tokens = tokenizer.Tokenize("שָׁלוֹם עוֹלָם! Playing.");
        Assert.Equal(new[] { "שלום", "עולם", "!", "play", "##ing", "." }, tokens);

        var encoded = tokenizer.Encode("שלום playing", maxLength: 8, padToMaxLength: true);
        Assert.Equal(8, encoded.InputIds.Length);
        Assert.Equal(tokenizer.ClsId, encoded.InputIds[0]);
        Assert.Equal(tokenizer.SepId, encoded.InputIds[4]);
        Assert.Equal(1, encoded.AttentionMask[0]);
        Assert.Equal(0, encoded.AttentionMask[5]);
    }

    // ── 1C-BUG-02: MultimodalRouter prior propagation, safe video, no sync-over-async ─

    [Fact]
    public async Task MultimodalRouter_PropagatesPrior_RoutesVideoSafely_AndAvoidsSyncOverAsync()
    {
        var capturingChannel = new CapturingAiChannel(returnedProb: 0.60);
        var policy = new UnifiedPolicyCoordinator(initialIntensity: 50.0);

        var textAnalyzer = new IpcMultimodalAnalyzer(Modality.Text, capturingChannel, "test-text", () => true, policy);
        var videoAnalyzer = new IpcMultimodalAnalyzer(Modality.Video, capturingChannel, "test-video", () => true, policy);

        var router = new MultimodalRouter()
            .Register(textAnalyzer)
            .Register(videoAnalyzer);

        // 1. Synchronous Analyze must NOT block via .GetAwaiter().GetResult(); returns async-required marker.
        var syncEv = router.Analyze(Modality.Text, Encoding.UTF8.GetBytes("test"));
        Assert.Contains("async-required", syncEv.AnalyzerId);
        Assert.Empty(capturingChannel.Calls);

        // 2. Modality.Video with raw binary bytes must NOT be UTF-8 decoded into text!
        var rawVideoFrame = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0xFE, 0xED };
        var riskySignal = new StageSignalContext(
            domainReputationPrior: StageSignalContext.RiskyDomainPrior,
            l2TextRiskScore: 0.70,
            l3VisualHeuristicScore: 0.75,
            policySensitivity: 0.80);

        var videoEv = await router.AnalyzeAsync(Modality.Video, rawVideoFrame, riskySignal, CancellationToken.None);
        // SCR-20261225-14 (MED-50): Visual modalities route raw bytes via InferImageAsync, never dummy text InferAsync.
        Assert.Empty(capturingChannel.Calls);
        Assert.Single(capturingChannel.ImageCalls);
        Assert.Equal(rawVideoFrame, capturingChannel.ImageCalls[0].Bytes);
        Assert.True(capturingChannel.ImageCalls[0].PriorLogOdds > 0f, "Risky upstream prior must propagate to AI image job.");
        Assert.True(double.IsFinite(videoEv.LikelihoodRatio) && videoEv.LikelihoodRatio <= Math.Exp(4.5) + 1e-6);
        Assert.True(videoEv.IsDecisive, "Risky prior + 0.60 model prob should cross shifted effective threshold.");
    }

    // ── 1C-BUG-07: Watchdog target process name matches Magen.Core assembly ─

    [Fact]
    public void WatchdogService_TargetProcessName_MatchesActualMagenCoreAssembly()
    {
        var actualCoreAssemblyName = typeof(Magen.Core.DependencyInjection).Assembly.GetName().Name;
        Assert.Equal(MagenWatchdogService.CoreProcessName, actualCoreAssemblyName);
        Assert.Equal("Magen.Core", MagenWatchdogService.CoreProcessName);
    }

    // ── BUG-12, BUG-18, BUG-22, BUG-27, 1C-BUG-03 supplementary checks ─────

    [Fact]
    public void PipelineContext_ApplyLikelihood_UpdatesCompletedStages()
    {
        var fco = FilteringContextObject.Create(1, "https://example.com", isHeadless: false);
        var ctx = new PipelineContext(fco);
        Assert.Equal(ScoringContext.StageCompletion.None, ctx.Risk.CompletedStages);

        ctx.ApplyLikelihood(SourceLayer.DnsReputation, 1.5, Array.Empty<ObjectEvidence>());
        Assert.True(ctx.Risk.CompletedStages.HasFlag(ScoringContext.StageCompletion.Dns));

        ctx.ApplyLikelihood(SourceLayer.HeuristicHIL, 1.2, Array.Empty<ObjectEvidence>());
        Assert.True(ctx.Risk.CompletedStages.HasFlag(ScoringContext.StageCompletion.Hil));

        ctx.ApplyLikelihood(SourceLayer.AiModel, 2.0, Array.Empty<ObjectEvidence>());
        Assert.True(ctx.Risk.CompletedStages.HasFlag(ScoringContext.StageCompletion.Ai));
    }

    [Fact]
    public void WorkerMain_Rejects_PathTraversal_And_ModelIntegrity_EnforcesStrictSignature()
    {
        Assert.False(WorkerMainRef.TryResolveModelPath("..\\..\\windows\\system32\\evil.txt", "vocab.txt", out _, out _));
        Assert.False(WorkerMainRef.TryResolveModelPath("/etc/passwd", "vocab.txt", out _, out _));

        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen_sig_strict_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var modelPath = Path.Combine(tmpDir, "dummy.onnx");
            var data = Encoding.UTF8.GetBytes("onnx-bytes");
            File.WriteAllBytes(modelPath, data);
            var shaHex = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)).ToLowerInvariant();
            File.WriteAllText(modelPath + ".sha256", shaHex);

            // Strict mode (requireSignature: true) MUST reject SHA-256-only model without .sig!
            Assert.False(ModelIntegrityRef.TryLoadVerifiedModel(modelPath, out _, out var err, requireSignature: true));
            Assert.Contains("signature missing", err, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Fact]
    public async Task AdminAuditApi_ReadBoundedLineAsync_BufferedReadsWorkAndEnforceCap()
    {
        await using var okStream = new MemoryStream(Encoding.UTF8.GetBytes("recent n=25\r\n"));
        var (line, tooLarge) = await AdminAuditApi.ReadBoundedLineAsync(okStream, 64, CancellationToken.None);
        Assert.False(tooLarge);
        Assert.Equal("recent n=25", line);

        await using var bigStream = new MemoryStream(Encoding.UTF8.GetBytes(new string('a', 100) + "\n"));
        var (bigLine, isBig) = await AdminAuditApi.ReadBoundedLineAsync(bigStream, 64, CancellationToken.None);
        Assert.True(isBig);
        Assert.Null(bigLine);
    }

    // ── Helpers ─────────────────────────────────────────────────────────────

    private static byte[] BuildDnsAQuery(string domain)
    {
        using var ms = new MemoryStream();
        // Header: TXID=0x1234, RD=1, QDCOUNT=1
        ms.Write(new byte[] { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (var label in domain.Split('.'))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0x00);
        ms.Write(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // QTYPE=A, QCLASS=IN
        return ms.ToArray();
    }

    private sealed class CapturingAiChannel(double returnedProb) : IAiInferenceChannel
    {
        public List<FilteringContextObject> Calls { get; } = new();
        public List<(Guid RequestId, byte[] Bytes, float PriorLogOdds, float BlockThreshold, int Intensity)> ImageCalls { get; } = new();

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            Calls.Add(job);
            return Task.FromResult<UnifiedVerdict?>(
                UnifiedVerdict.CreateAllow(job.RequestId, SourceLayer.AiModel, returnedProb));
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
            return Task.FromResult<UnifiedVerdict?>(
                UnifiedVerdict.CreateAllow(requestId, SourceLayer.AiModel, returnedProb));
        }
    }

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }
}
