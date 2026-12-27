using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.Wave08;

/// <summary>
/// SCR-20261222-08 Round-2 Deep Audit (v2 DeepVerified) — Hardening &amp; Regression Suite.
/// Covers all findings from the 4-agent parallel Shabbat Council audit:
/// - FINDING-R1 (HIGH-59): Positive -> 0 GB -> Positive resize harvests live RAM verdicts &amp; clears stale RAM map.
/// - CALLER-FINDING-C1 / FINDING-R2 (HIGH-54): InspectionPipelineOrchestrator forwards observedPath to IDnsFeedbackReporter.
/// - FINDING-R3 (HIGH-48/HIGH-53): Upstream receive loop skips spoofed mismatched-QNAME packet and accepts subsequent valid reply.
/// - FINDING-R4 (HIGH-52): LoadCategorizedTsvGzAsync fails closed (returns 0, preserves prior index) when maxDomains is exceeded.
/// - FINDING-R5 + P3 (HIGH-55): Zero-alloc span label check, bare "xn--" rejection, Hebrew + LatinExt brand confusable detection,
///   exact sibling homograph rule precision, and Cyrillic Extended / Cherokee Supplement / LatinExt+Cyrillic blocks.
/// - PERF-CONC-CRYPTO-P1/P6/P7: ArrayPool single-copy bounded file read, atomic upstream pool cap, LimitedStream sync Read/Span.
/// - TEST-AUDIT N1..N13: DisposeAsync unsubscribe, case-insensitive upstream QNAME, multi-class RD=0 eviction,
///   strict provider + lenient override, multi-tenant ProtectedAllow exemption, confidence clamp boundaries,
///   duplicate mask OR-merge + www stripping, MinEvaluatedTier lowering, idempotent double-resize + concurrent ComputeBlindKey.
/// </summary>
public sealed class Wave08_Round2DeepAuditTests : IDisposable
{
    private readonly string _tempDir;

    public Wave08_Round2DeepAuditTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen_w08_r2_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch
        {
            // best-effort temp cleanup
        }
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private sealed class MutablePolicyProvider(double intensity) : IUnifiedPolicyProvider
    {
        private UnifiedPolicySnapshot _current = UnifiedPolicySnapshot.Create(intensity);
        private long _version = 1;
        public UnifiedPolicySnapshot Current => _current;
        public long Version => Volatile.Read(ref _version);
        public event Action<UnifiedPolicySnapshot>? PolicyChanged;

        public UnifiedPolicySnapshot UpdateIntensity(double newIntensity)
        {
            SetIntensity(newIntensity);
            return _current;
        }

        public void SetIntensity(double newIntensity)
        {
            _current = UnifiedPolicySnapshot.Create(newIntensity);
            Interlocked.Increment(ref _version);
            PolicyChanged?.Invoke(_current);
        }
    }

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class RecordingFeedbackReporter : IDnsFeedbackReporter
    {
        public List<(string Domain, ActionDirective Directive, string? ObservedPath)> Calls { get; } = new();

        public void Report(string domain, ActionDirective directive) =>
            Calls.Add((domain, directive, null));

        public void Report(string domain, ActionDirective directive, string? observedPath) =>
            Calls.Add((domain, directive, observedPath));
    }

    private sealed class RecordingReputationStub : ISiteReputationStore
    {
        public List<(string Host, string Path, bool IsSafe, ComputeCostTier Tier, double Risk)> Records { get; } = new();

        public int TrackedSiteCount => Records.Count;

        public SiteReputationSnapshot GetReputation(string host, string pathPrefix = "/") =>
            new(host, 1.0, 1.0, 0.5, 0.0, 1.0, 0.5, SiteReputationState.Graylist, 0, 0);

        public SiteReputationSnapshot RecordObservation(string host, string pathPrefix, bool isSafe, ComputeCostTier costTier, double riskScore)
        {
            Records.Add((host, pathPrefix, isSafe, costTier, riskScore));
            return GetReputation(host, pathPrefix);
        }

        public IReadOnlyList<SiteReputationSnapshot> GetIdleRevalidationCandidates(int maxCount = 32) =>
            Array.Empty<SiteReputationSnapshot>();
    }

    private sealed class StubFastPathEngine(VerdictKind verdict) : IFastPathEngine
    {
        public VerdictKind EvaluateDomain(string domain) => verdict;
        public void InvalidateDomain(string domain) { }
    }

    private static byte[] BuildDnsQuery(string domain, ushort txId, ushort qType = 1, ushort qClass = 1, bool rd = true)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(txId >> 8));
        ms.WriteByte((byte)(txId & 0xFF));
        ms.WriteByte(rd ? (byte)0x01 : (byte)0x00);
        ms.WriteByte(0x00);
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
        ms.WriteByte(0x00); ms.WriteByte(0x00); // ANCOUNT=0
        ms.WriteByte(0x00); ms.WriteByte(0x00); // NSCOUNT=0
        ms.WriteByte(0x00); ms.WriteByte(0x00); // ARCOUNT=0
        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b, 0, b.Length);
        }
        ms.WriteByte(0x00);
        ms.WriteByte((byte)(qType >> 8));
        ms.WriteByte((byte)(qType & 0xFF));
        ms.WriteByte((byte)(qClass >> 8));
        ms.WriteByte((byte)(qClass & 0xFF));
        return ms.ToArray();
    }

    private static byte[] BuildDnsAResponse(ushort txId, string qname, byte[] ipv4, ushort qType = 1, ushort qClass = 1, bool rd = true)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(txId >> 8));
        ms.WriteByte((byte)(txId & 0xFF));
        ms.WriteByte(rd ? (byte)0x81 : (byte)0x80);
        ms.WriteByte(0x80); // NOERROR
        ms.WriteByte(0x00); ms.WriteByte(0x01); // QDCOUNT=1
        ms.WriteByte(0x00); ms.WriteByte(0x01); // ANCOUNT=1
        ms.WriteByte(0x00); ms.WriteByte(0x00);
        ms.WriteByte(0x00); ms.WriteByte(0x00);
        foreach (var label in qname.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b, 0, b.Length);
        }
        ms.WriteByte(0x00);
        ms.WriteByte((byte)(qType >> 8));
        ms.WriteByte((byte)(qType & 0xFF));
        ms.WriteByte((byte)(qClass >> 8));
        ms.WriteByte((byte)(qClass & 0xFF));
        // Answer pointing to offset 12
        ms.WriteByte(0xC0); ms.WriteByte(0x0C);
        ms.WriteByte((byte)(qType >> 8)); ms.WriteByte((byte)(qType & 0xFF));
        ms.WriteByte((byte)(qClass >> 8)); ms.WriteByte((byte)(qClass & 0xFF));
        ms.WriteByte(0x00); ms.WriteByte(0x00); ms.WriteByte(0x00); ms.WriteByte(0x3C); // TTL 60
        ms.WriteByte(0x00); ms.WriteByte((byte)ipv4.Length);
        ms.Write(ipv4, 0, ipv4.Length);
        return ms.ToArray();
    }

    private static bool IsSinkholeIpv4(byte[] resp) =>
        resp.Length >= 4 &&
        resp[^4] == 0 && resp[^3] == 0 && resp[^2] == 0 && resp[^1] == 0;

    private static byte[] GzipBytes(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
            gz.Write(raw, 0, raw.Length);
        return ms.ToArray();
    }

    private DnsSourceFetcher CreateFetcher(out CategorizedDnsIndexProvider catProvider)
    {
        catProvider = new CategorizedDnsIndexProvider();
        var blockProvider = new DnsBlocklistProvider();
        var opts = Options.Create(new IngestionOptions { CacheDirectory = _tempDir });
        return new DnsSourceFetcher(
            blockProvider,
            opts,
            NullLogger<DnsSourceFetcher>.Instance,
            engine: null,
            updateGate: null,
            categorizedProvider: catProvider);
    }

    // -------------------------------------------------------------------------
    // FINDING-R1 (HIGH-59): Positive -> 0 GB -> Positive preserves live verdicts & clears RAM map
    // -------------------------------------------------------------------------

    [Fact]
    public void R2_01_HIGH59_PositiveToZeroToPositive_PreservesLiveVerdictsAndPersistsAcrossRestart()
    {
        string dir = Path.Combine(_tempDir, "r2_01");
        uint now = 1_700_000_000u;

        using (var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 16L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true))
        {
            var (loA, hiA) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, "alpha.example/protected");
            store.Put(VerdictNamespace.UrlPrefix, loA, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(12), hiA);
            store.Flush();

            // Shrink to 0 GB -> alpha.example/protected promoted into _ramOnlyMap
            store.ResizeQuotaBytes(0);
            Assert.True(store.TryGet(VerdictNamespace.UrlPrefix, loA, 50, out var ramHit, hiA));
            Assert.Equal(ActionDirective.BlockConnection, (ActionDirective)ramHit.Verdict);

            // Also write a brand-new verdict while at 0 GB
            var (loB, hiB) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, "beta.example/during-zero");
            store.Put(VerdictNamespace.UrlPrefix, loB, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(12), hiB);

            // Expand back to 16 MB -> MUST harvest both alpha & beta from _ramOnlyMap onto encrypted shards!
            store.ResizeQuotaBytes(16L * 1024 * 1024);
            store.Flush();
        }

        // Reopen fresh instance from disk -> both alpha & beta must decrypt cleanly with 0 tamper
        using (var reopened = new ShardedDiskVerdictStore(dir, maxDiskBytes: 16L * 1024 * 1024, shardCount: 2, nowUnixSeconds: () => now + 60, enableEncryption: true))
        {
            var (loA, hiA) = reopened.ComputeBlindKey(VerdictNamespace.UrlPrefix, "alpha.example/protected");
            var (loB, hiB) = reopened.ComputeBlindKey(VerdictNamespace.UrlPrefix, "beta.example/during-zero");

            Assert.True(reopened.TryGet(VerdictNamespace.UrlPrefix, loA, 50, out var eA, hiA));
            Assert.Equal(ActionDirective.BlockConnection, (ActionDirective)eA.Verdict);

            Assert.True(reopened.TryGet(VerdictNamespace.UrlPrefix, loB, 50, out var eB, hiB));
            Assert.Equal(ActionDirective.BlockConnection, (ActionDirective)eB.Verdict);

            Assert.Equal(0L, reopened.TamperDetectedCount);
        }
    }

    // -------------------------------------------------------------------------
    // CALLER-FINDING-C1 / FINDING-R2 (HIGH-54): InspectionPipelineOrchestrator forwards observedPath
    // -------------------------------------------------------------------------

    [Fact]
    public void R2_02_HIGH54_InspectionPipelineOrchestrator_ForwardsObservedPathToDnsFeedbackReporter()
    {
        var recorder = new RecordingFeedbackReporter();
        var scoring = new TextScoringEngine();
        var orchestrator = new InspectionPipelineOrchestrator(scoring, feedback: recorder);

        var rootBlock = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.99, 50, ReasonCode.ThresholdBlock);
        orchestrator.ReportFeedback("https://bad-root.example/", rootBlock, ReasonCode.ThresholdBlock, 0.99);

        Assert.Single(recorder.Calls);
        Assert.Equal("bad-root.example", recorder.Calls[0].Domain);
        Assert.Equal(ActionDirective.BlockConnection, recorder.Calls[0].Directive);
        Assert.Equal("/", recorder.Calls[0].ObservedPath);

        // Distinct subpages reaching DomainBlockSubpageThreshold (3) must forward the actual AbsolutePath
        var subBlock = UnifiedVerdict.CreateBlock(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.95, 50, ReasonCode.ThresholdBlock);
        orchestrator.ReportFeedback("https://sub-bad.example/page1", subBlock, ReasonCode.ThresholdBlock, 0.95);
        orchestrator.ReportFeedback("https://sub-bad.example/page2", subBlock, ReasonCode.ThresholdBlock, 0.95);
        orchestrator.ReportFeedback("https://sub-bad.example/page3", subBlock, ReasonCode.ThresholdBlock, 0.95);
        orchestrator.ReportFeedback("https://sub-bad.example/page4", subBlock, ReasonCode.ThresholdBlock, 0.95);

        Assert.Equal(3, recorder.Calls.Count);
        Assert.Equal("/page3", recorder.Calls[1].ObservedPath);
        Assert.Equal("/page4", recorder.Calls[2].ObservedPath);

        // Root Allow must also forward "/"
        var rootAllow = UnifiedVerdict.CreateAllow(Guid.NewGuid(), SourceLayer.HeuristicHIL, 0.01);
        orchestrator.ReportFeedback("https://clean-root.example/", rootAllow, ReasonCode.None, 0.01);
        Assert.Equal(4, recorder.Calls.Count);
        Assert.Equal(ActionDirective.Allow, recorder.Calls[3].Directive);
        Assert.Equal("/", recorder.Calls[3].ObservedPath);
    }

    // -------------------------------------------------------------------------
    // FINDING-R3 (HIGH-48/HIGH-53): Spoofed mismatched-QNAME packet is skipped; real reply succeeds
    // -------------------------------------------------------------------------

    [Fact]
    public async Task R2_03_HIGH48_UpstreamSpoofedMismatchedQnamePacket_SkippedAndValidReplyAccepted()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var ep = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cts = new CancellationTokenSource();

        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var req = await server.ReceiveAsync(cts.Token);
                    ushort txId = (ushort)((req.Buffer[0] << 8) | req.Buffer[1]);
                    // First send a spoofed packet with matching TXID but wrong QNAME
                    var spoofed = BuildDnsAResponse(txId, "www.spoofed.example", [198, 51, 100, 99]);
                    await server.SendAsync(spoofed, req.RemoteEndPoint, cts.Token);
                    // Immediately follow with the real matching QNAME response
                    var real = BuildDnsAResponse(txId, "legit.example", [93, 184, 216, 34]);
                    await server.SendAsync(real, req.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        }, TestContext.Current.CancellationToken);

        try
        {
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions
            {
                UpstreamDnsIp = "127.0.0.1",
                UpstreamDnsPort = ep.Port
            });
            await using var responder = new DnsSinkholeResponder(engine, opts);

            var resp = await responder.HandleQueryAsync(BuildDnsQuery("legit.example", 0x4242), TestContext.Current.CancellationToken);
            Assert.NotNull(resp);
            Assert.False(IsSinkholeIpv4(resp));
            Assert.Equal(34, resp[^1]);
        }
        finally
        {
            cts.Cancel();
            server.Dispose();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // NEW-TEST-N1 & N2 & N3: DisposeAsync unsubscribe, case-insensitive QNAME, multi-class eviction
    // -------------------------------------------------------------------------

    [Fact]
    public async Task R2_04_HIGH48_DisposeAsync_UnsubscribesPolicyChangedCleanly()
    {
        var policy = new MutablePolicyProvider(50.0);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: policy);
        var responder = new DnsSinkholeResponder(engine, new StaticOptionsMonitor<DnsOptions>(new DnsOptions()), policyProvider: policy);

        await responder.DisposeAsync();

        // Triggering PolicyChanged after DisposeAsync must not throw
        var ex = Record.Exception(() => policy.SetIntensity(95.0));
        Assert.Null(ex);
    }

    [Fact]
    public async Task R2_05_HIGH48_CaseInsensitiveUpstreamQname_AcceptedAndPostEpochChangePreventsCacheStore()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var ep = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cts = new CancellationTokenSource();
        int requests = 0;
        DomainVerdictEngine? engineRef = null;
        bool bumpEpochOnFirst = false;

        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var req = await server.ReceiveAsync(cts.Token);
                    int n = Interlocked.Increment(ref requests);
                    ushort txId = (ushort)((req.Buffer[0] << 8) | req.Buffer[1]);
                    if (bumpEpochOnFirst && n == 1)
                        engineRef?.AdvancePolicyEpoch();
                    // Reply with mixed-case QNAME per RFC 1035
                    var reply = BuildDnsAResponse(txId, "CaseTest.ORG", [203, 0, 113, (byte)(10 + n)]);
                    await server.SendAsync(reply, req.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        }, TestContext.Current.CancellationToken);

        try
        {
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            engineRef = engine;
            bumpEpochOnFirst = true;

            var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions
            {
                UpstreamDnsIp = "127.0.0.1",
                UpstreamDnsPort = ep.Port
            });
            await using var responder = new DnsSinkholeResponder(engine, opts);

            // Query 1: upstream replies with CaseTest.ORG while epoch bumps mid-flight -> accepted, NOT cached!
            var r1 = await responder.HandleQueryAsync(BuildDnsQuery("casetest.org", 0x1234), TestContext.Current.CancellationToken);
            Assert.NotNull(r1);
            Assert.False(IsSinkholeIpv4(r1));
            Assert.Equal(11, r1[^1]);

            // Query 2: must NOT hit wire cache because postEpoch != effectiveEpoch during Query 1
            var r2 = await responder.HandleQueryAsync(BuildDnsQuery("casetest.org", 0x1235), TestContext.Current.CancellationToken);
            Assert.NotNull(r2);
            Assert.Equal(0, responder.WireCacheHits);
            Assert.Equal(2, Volatile.Read(ref requests));
            Assert.Equal(12, r2[^1]);
        }
        finally
        {
            cts.Cancel();
            server.Dispose();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken); } catch { }
        }
    }

    [Fact]
    public async Task R2_06_HIGH48_ReportBlockEvictsAllQTypesClassesRdWithoutTouchingBystander()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var ep = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cts = new CancellationTokenSource();
        int requests = 0;

        var serverTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var req = await server.ReceiveAsync(cts.Token);
                    Interlocked.Increment(ref requests);
                    bool rd = (req.Buffer[2] & 0x01) != 0;
                    // Echo back the exact question section as NOERROR answer
                    var resp = new byte[req.Buffer.Length];
                    Buffer.BlockCopy(req.Buffer, 0, resp, 0, req.Buffer.Length);
                    resp[2] = rd ? (byte)0x81 : (byte)0x80;
                    resp[3] = 0x80;
                    await server.SendAsync(resp, req.RemoteEndPoint, cts.Token);
                }
                catch { break; }
            }
        }, TestContext.Current.CancellationToken);

        try
        {
            var feedback = new DnsFeedbackCache();
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions
            {
                UpstreamDnsIp = "127.0.0.1",
                UpstreamDnsPort = ep.Port
            });
            await using var responder = new DnsSinkholeResponder(engine, opts, feedback: feedback);

            // Populate wire cache with 3 variants of victim.example + 1 bystander.example
            await responder.HandleQueryAsync(BuildDnsQuery("victim.example", 0x2001, qType: 1, qClass: 1, rd: true), TestContext.Current.CancellationToken);
            await responder.HandleQueryAsync(BuildDnsQuery("victim.example", 0x2002, qType: 16, qClass: 3, rd: false), TestContext.Current.CancellationToken);
            await responder.HandleQueryAsync(BuildDnsQuery("www.victim.example", 0x2003, qType: 28, qClass: 1, rd: true), TestContext.Current.CancellationToken);
            await responder.HandleQueryAsync(BuildDnsQuery("bystander.example", 0x2004, qType: 1, qClass: 1, rd: true), TestContext.Current.CancellationToken);
            Assert.Equal(4, Volatile.Read(ref requests));

            // Report BlockConnection on victim.example -> evicts all 3 victim variants using CanonicalDomain
            responder.Report("victim.example", ActionDirective.BlockConnection);
            // Clear feedback cache so subsequent queries test wire-cache eviction directly
            feedback.Remove("victim.example");

            // Bystander must still hit wire cache
            await responder.HandleQueryAsync(BuildDnsQuery("bystander.example", 0x2005, qType: 1, qClass: 1, rd: true), TestContext.Current.CancellationToken);
            Assert.Equal(1, responder.WireCacheHits);
            Assert.Equal(4, Volatile.Read(ref requests));

            // All 3 victim variants must miss wire cache and go upstream
            await responder.HandleQueryAsync(BuildDnsQuery("victim.example", 0x2006, qType: 1, qClass: 1, rd: true), TestContext.Current.CancellationToken);
            await responder.HandleQueryAsync(BuildDnsQuery("victim.example", 0x2007, qType: 16, qClass: 3, rd: false), TestContext.Current.CancellationToken);
            await responder.HandleQueryAsync(BuildDnsQuery("www.victim.example", 0x2008, qType: 28, qClass: 1, rd: true), TestContext.Current.CancellationToken);
            Assert.Equal(1, responder.WireCacheHits);
            Assert.Equal(7, Volatile.Read(ref requests));
        }
        finally
        {
            cts.Cancel();
            server.Dispose();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // NEW-TEST-N4 (HIGH-53): IPv6 stale drain cap (>64 packets) with deterministic TaskCompletionSource sync
    // -------------------------------------------------------------------------

    [Fact]
    public async Task R2_07_HIGH53_Ipv6StalePacketDrain_Over64Packets_DeterministicSyncSucceeds()
    {
        Assert.SkipWhen(!Socket.OSSupportsIPv6, "OS IPv6 unavailable");

        using var server = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        var ep = (IPEndPoint)server.Client.LocalEndPoint!;
        using var cts = new CancellationTokenSource();
        var staleSent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverReady = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        int qCount = 0;

        var serverTask = Task.Factory.StartNew(async () =>
        {
            serverReady.TrySetResult(true);
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    var req = await server.ReceiveAsync(cts.Token);
                    int n = Interlocked.Increment(ref qCount);
                    ushort txId = (ushort)((req.Buffer[0] << 8) | req.Buffer[1]);
                    string qname = n == 1 ? "ipv6-cap-1.example" : "ipv6-cap-2.example";
                    var real = BuildDnsAResponse(txId, qname, [198, 51, 100, (byte)(40 + n)]);
                    await server.SendAsync(real, req.RemoteEndPoint, cts.Token);

                    if (n == 1)
                    {
                        // Flood 70 stale orphan datagrams (>64 drain cap) to the pooled IPv6 client endpoint
                        var stale = BuildDnsAResponse(0x9999, "orphan.example", [1, 2, 3, 4]);
                        for (int i = 0; i < 70; i++)
                            await server.SendAsync(stale, req.RemoteEndPoint, cts.Token);
                        staleSent.TrySetResult(true);
                    }
                }
                catch { break; }
            }
        }, TestContext.Current.CancellationToken, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();

        try
        {
            using var rules = new RadixRuleSet();
            using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules);
            var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions
            {
                UpstreamDnsIp = "::1",
                UpstreamDnsPort = ep.Port
            });
            await using var responder = new DnsSinkholeResponder(engine, opts);

            await serverReady.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
            var r1 = await responder.HandleQueryAsync(BuildDnsQuery("ipv6-cap-1.example", 0x7101), TestContext.Current.CancellationToken);
            Assert.NotNull(r1);
            Assert.Equal(41, r1[^1]);

            await staleSent.Task.WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);

            var r2 = await responder.HandleQueryAsync(BuildDnsQuery("ipv6-cap-2.example", 0x7102), TestContext.Current.CancellationToken);
            Assert.NotNull(r2);
            Assert.False(IsSinkholeIpv4(r2));
            Assert.Equal(42, r2[^1]);
        }
        finally
        {
            cts.Cancel();
            server.Dispose();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken); } catch { }
        }
    }

    // -------------------------------------------------------------------------
    // NEW-TEST-N5 & N6 (HIGH-49 & HIGH-51): Strict provider + lenient override; Multi-tenant ProtectedAllow
    // -------------------------------------------------------------------------

    [Fact]
    public void R2_08_HIGH49_StrictProviderWithLenientIntensityOverride_OverridesWhitelistOnlyMode()
    {
        var strictProvider = new MutablePolicyProvider(95.0);
        using var rules = new RadixRuleSet();
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create([]), rules, policyProvider: strictProvider);

        Assert.Equal(VerdictKind.Block, engine.EvaluateDomain("unlisted-site.example"));
        Assert.Equal(VerdictKind.Unclear, engine.EvaluateDomain("unlisted-site.example", (byte)20));
    }

    [Fact]
    public void R2_09_HIGH51_MultiTenantCloudSuffix_ProtectedAllowSubdomainExemptFromDualUse()
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("github.io", DnsCategory.DualUseRequireDeepInspect),
            new KeyValuePair<string, DnsCategory>("torah.github.io", DnsCategory.TorahEdu)
        ]);

        Assert.True(idx.TryLookupWithSuffixes("torah.github.io", out var cat, out _));
        Assert.True((cat & DnsCategory.TorahEdu) != 0);
        Assert.Equal(DnsCategory.None, cat & DnsCategory.DualUseRequireDeepInspect);
    }

    // -------------------------------------------------------------------------
    // FINDING-R5 + NEW-TEST-N7 (HIGH-55): Bare "xn--", Hebrew+LatinExt, Sibling Rule Precision, Uncovered Blocks
    // -------------------------------------------------------------------------

    [Theory]
    [InlineData("xn--.example.com")]
    [InlineData("sub.xn--.com")]
    public void R2_10_HIGH55_BareEmptyPunycodeLabel_RejectedFailClosed(string domain)
    {
        var res = DnsHeuristicAnalyzer.Analyze(domain, intensity: 75);
        Assert.Equal(VerdictKind.Block, res.Verdict);
        Assert.Equal("idn:malformed-punycode", res.MatchedRule);
        Assert.Equal(0.92, res.RiskScore);
    }

    [Fact]
    public void R2_11_HIGH55_HebrewMixedWithLatinExtendedBrandConfusable_Blocked()
    {
        // Mix Hebrew char + Latin-Extended confusable for "google" (g + \u014F + \u014F + g + l + e)
        string spoof = "\u05D0g\u014F\u014Fgle.com";
        var res = DnsHeuristicAnalyzer.Analyze(spoof, intensity: 75);
        Assert.Equal(VerdictKind.Block, res.Verdict);
        Assert.StartsWith("idn:confusable-brand:", res.MatchedRule);
    }

    [Theory]
    [InlineData("xn--invalid999.xn--pple-43d.com")]
    [InlineData("xn--pple-43d.xn--invalid999.com")]
    [InlineData("xn--.xn--gogle-rce.com")]
    public void R2_12_HIGH55_MalformedSiblingNeverMasksRealHomographRule(string domain)
    {
        var res = DnsHeuristicAnalyzer.Analyze(domain, intensity: 75);
        Assert.Equal(VerdictKind.Block, res.Verdict);
        Assert.NotEqual("idn:malformed-punycode", res.MatchedRule);
        Assert.True(res.RiskScore >= 0.95);
    }

    [Theory]
    [InlineData("a\u1C80b.com")]   // Cyrillic Extended-C + Latin
    [InlineData("a\u2DE0b.com")]   // Cyrillic Extended-A + Latin
    [InlineData("a\uA640b.com")]   // Cyrillic Extended-B + Latin
    [InlineData("a\uAB70b.com")]   // Cherokee Supplement + Latin
    [InlineData("\u00E9\u0430.com")] // Pure Latin-Extended + Cyrillic (zero plain ASCII a-z)
    public void R2_13_HIGH55_UncoveredUnicodeBlocksAndLatinExtPlusCyrillic_Blocked(string domain)
    {
        var res = DnsHeuristicAnalyzer.Analyze(domain, intensity: 75);
        Assert.Equal(VerdictKind.Block, res.Verdict);
        Assert.Equal("idn:mixed-script-homograph", res.MatchedRule);
    }

    // -------------------------------------------------------------------------
    // NEW-TEST-N8 (HIGH-50): Confidence clamp boundaries & non-SiteReputationStore fallback
    // -------------------------------------------------------------------------

    [Fact]
    public void R2_14_HIGH50_RemoveNodeAndBlurNode_ClampConfidenceTo065_090OnCustomReputationStore()
    {
        var stub = new RecordingReputationStub();
        var cache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(cache, reputationStore: stub);

        engine.RecordDownstreamVerdict("clamp-low.example", ActionDirective.BlurNode, confidence: 0.10, observedPath: "/a");
        engine.RecordDownstreamVerdict("clamp-high.example", ActionDirective.RemoveNode, confidence: 0.99, observedPath: "/b");

        Assert.Equal(2, stub.Records.Count);
        Assert.False(stub.Records[0].IsSafe);
        Assert.Equal(0.65, stub.Records[0].Risk, 5);
        Assert.False(stub.Records[1].IsSafe);
        Assert.Equal(0.90, stub.Records[1].Risk, 5);
    }

    // -------------------------------------------------------------------------
    // FINDING-R4 + P1 + P7 + NEW-TEST-N9 & N10 (HIGH-52): Verifier bounds, LimitedStream sync, Fail-closed cap
    // -------------------------------------------------------------------------

    [Fact]
    public void R2_15_HIGH52_DnsEd25519Verifier_NegativeAndBoundaryCasesFailClosed()
    {
        string file = Path.Combine(_tempDir, "payload.bin");
        File.WriteAllBytes(file, [1, 2, 3, 4]);

        // maxBytes <= 0
        Assert.False(DnsEd25519Verifier.TryReadAndVerifyFile(file, out var out0, maxBytes: 0));
        Assert.Empty(out0);
        Assert.False(DnsEd25519Verifier.TryReadAndVerifyFile(file, out var outNeg, maxBytes: -5));
        Assert.Empty(outNeg);

        // Truncated 63-byte .sig
        File.WriteAllBytes(file + ".sig", new byte[63]);
        Assert.False(DnsEd25519Verifier.VerifyFile(file));

        // Oversized 65-byte .sig
        File.WriteAllBytes(file + ".sig", new byte[65]);
        Assert.False(DnsEd25519Verifier.VerifyFile(file));
    }

    [Fact]
    public async Task R2_16_HIGH52_DnsSourceFetcher_UnsignedCap_DuplicateMerge_WwwStrip_FailClosedCap()
    {
        using var fetcher = CreateFetcher(out var catProvider);

        // 1. Valid TSV with www. strip, duplicate OR-merge, and valid 2 unique domains (fits maxDomains: 2)
        string validPath = Path.Combine(_tempDir, "valid_merge.tsv.gz");
        string tsv = "www.dup.example\t1\ndup.example\t4\nsecond.example\t2\n";
        File.WriteAllBytes(validPath, GzipBytes(Encoding.UTF8.GetBytes(tsv)));

        int loaded = await fetcher.LoadCategorizedTsvGzAsync(
            validPath, TestContext.Current.CancellationToken,
            requireSignature: false, maxDomains: 2);
        Assert.Equal(2, loaded);
        Assert.True(catProvider.Current.TryLookupWithSuffixes("dup.example", out var mergedCat, out _));
        Assert.Equal((DnsCategory)(1 | 4), mergedCat);

        // 2. Exceeding maxDomains fails closed (returns 0 and PRESERVES prior valid 2-domain index!)
        string overCapPath = Path.Combine(_tempDir, "over_cap.tsv.gz");
        File.WriteAllBytes(overCapPath, GzipBytes(Encoding.UTF8.GetBytes("a.ex\t1\nb.ex\t1\nc.ex\t1\n")));
        int rejected = await fetcher.LoadCategorizedTsvGzAsync(
            overCapPath, TestContext.Current.CancellationToken,
            requireSignature: false, maxDomains: 2);
        Assert.Equal(0, rejected);
        Assert.Equal(2, catProvider.Current.Count);

        // 3. Unsigned maxCompressedBytes cap enforced
        int tooBig = await fetcher.LoadCategorizedTsvGzAsync(
            validPath, TestContext.Current.CancellationToken,
            requireSignature: false, maxCompressedBytes: 5);
        Assert.Equal(0, tooBig);
        Assert.Equal(2, catProvider.Current.Count);
    }

    [Fact]
    public void R2_17_HIGH52_LimitedStream_SyncReadAndSpanEnforceExactCapAndThrowOnOverflow()
    {
        // Exact cap -> succeeds cleanly
        using (var msExact = new MemoryStream([10, 20, 30, 40]))
        using (var limExact = new LimitedStream(msExact, limit: 4))
        {
            byte[] buf = new byte[8];
            int n1 = limExact.Read(buf, 0, 8);
            int n2 = limExact.Read(buf.AsSpan());
            Assert.Equal(4, n1);
            Assert.Equal(0, n2);
        }

        // Cap + 1 -> throws IOException
        using (var msOver = new MemoryStream([10, 20, 30, 40, 50]))
        using (var limOver = new LimitedStream(msOver, limit: 4))
        {
            byte[] buf = new byte[4];
            Assert.Equal(4, limOver.Read(buf, 0, 4));
            Assert.Throws<IOException>(() => limOver.Read(buf.AsSpan()));
        }
    }

    // -------------------------------------------------------------------------
    // NEW-TEST-N11 (HIGH-57): MinEvaluatedTier lowering when lenient safe follows strict safe
    // -------------------------------------------------------------------------

    [Fact]
    public void R2_18_HIGH57_SiteReputationStore_LenientSafeAfterStrictSafe_LowersMinEvaluatedTier()
    {
        uint now = 1_700_000_000u;
        var rep = new SiteReputationStore(() => now);

        for (int i = 0; i < 30; i++)
        {
            now += 900;
            rep.RecordObservationForIntensity("strict-then-lenient.example", $"/p{i}", isSafe: true, costTier: ComputeCostTier.L4OnnxText, riskScore: 0.01, intensityBucket: 90);
        }
        Assert.Equal(SiteReputationState.FastAllow, rep.GetReputationForIntensity("strict-then-lenient.example", "/", 90).State);

        // One lenient observation (intensity 20) lowers MinEvaluatedTier -> intensity 90 must no longer FastAllow
        now += 900;
        rep.RecordObservationForIntensity("strict-then-lenient.example", "/lenient", isSafe: true, costTier: ComputeCostTier.L4OnnxText, riskScore: 0.01, intensityBucket: 20);
        Assert.NotEqual(SiteReputationState.FastAllow, rep.GetReputationForIntensity("strict-then-lenient.example", "/", 90).State);
    }

    // -------------------------------------------------------------------------
    // NEW-TEST-N12 (HIGH-59): Idempotent double-resize & concurrent ComputeBlindKey during 0 -> >0 resize
    // -------------------------------------------------------------------------

    [Fact]
    public async Task R2_19_HIGH59_IdempotentDoubleResize_AndConcurrentComputeBlindKey_ZeroExceptions()
    {
        string dir = Path.Combine(_tempDir, "r2_19");
        uint now = 1_700_000_000u;

        using var store = new ShardedDiskVerdictStore(dir, maxDiskBytes: 0, shardCount: 2, nowUnixSeconds: () => now, enableEncryption: true);

        using var cts = new CancellationTokenSource();
        var readerTask = Task.Run(() =>
        {
            int iter = 0;
            while (!cts.IsCancellationRequested && iter < 5000)
            {
                var (lo, hi) = store.ComputeBlindKey(VerdictNamespace.UrlPrefix, $"concurrent-{iter}.example/p");
                if (lo == 0 && hi == 0) throw new InvalidOperationException("Zero blind key");
                iter++;
            }
        }, TestContext.Current.CancellationToken);

        store.ResizeQuotaBytes(16L * 1024 * 1024);
        var (kLo, kHi) = store.ComputeBlindKey(VerdictNamespace.Domain, "stable.example");
        store.Put(VerdictNamespace.Domain, kLo, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(6), kHi);

        // Idempotent second resize to same quota must preserve entries
        store.ResizeQuotaBytes(16L * 1024 * 1024);
        Assert.True(store.TryGet(VerdictNamespace.Domain, kLo, 50, out var hit, kHi));
        Assert.Equal(ActionDirective.BlockConnection, (ActionDirective)hit.Verdict);

        cts.Cancel();
        await readerTask.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.Equal(0L, store.TamperDetectedCount);
    }

    // -------------------------------------------------------------------------
    // NEW-TEST-N13 (HIGH-56): Exact Dual-Use decision metadata & non-DomainVerdictEngine IFastPathEngine branch
    // -------------------------------------------------------------------------

    [Fact]
    public void R2_20_HIGH56_ExactDualUseMetadata_AndCustomFastPathEngineBranch()
    {
        var catIdx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("reddit.com", DnsCategory.DualUseRequireDeepInspect)
        ]);
        var catProv = new CategorizedDnsIndexProvider();
        catProv.Swap(catIdx);

        using var engine = new DomainVerdictEngine(
            BinaryFuseFilter.Create([]),
            new RadixRuleSet(),
            categorizedIndex: catProv);
        using var disk = new ShardedDiskVerdictStore(Path.Combine(_tempDir, "r2_20"), maxDiskBytes: 0, shardCount: 2, enableEncryption: true);
        var rep = new SiteReputationStore();
        var gate = new UnifiedFastAccessGate(engine, disk, rep);

        var decision = gate.EvaluateUrlFast("reddit.com", "/r/new", 50);
        Assert.False(decision.IsResolved);
        Assert.Equal(VerdictKind.Unclear, decision.DomainVerdict);
        Assert.Equal(SiteReputationState.Graylist, decision.ReputationState);
        Assert.Equal("L1_DualUseRequireDeepInspect", decision.SourceStage);
        Assert.Equal(RiskSpectrumBand.AmberSuspicious, decision.SpectrumBand);
        Assert.True(decision.ContinuousRiskPrior >= 0.45);

        // Custom IFastPathEngine stub branch
        var stubGate = new UnifiedFastAccessGate(new StubFastPathEngine(VerdictKind.Block), disk, rep);
        var stubBlock = stubGate.EvaluateUrlFast("blocked-by-stub.example", "/any", 50);
        Assert.True(stubBlock.IsResolved);
        Assert.Equal(ActionDirective.BlockConnection, stubBlock.Directive);
    }
}
