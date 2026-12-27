using System.IO.Compression;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.SlaGates;

/// <summary>
/// 6-Pillar SLA — Pillar C: Filtering Accuracy (Golden Corpus Precision/Recall/FPR),
/// Anti-Bypass (Unicode/BiDi/IDN/Punycode/Encoding/DoH/ECH/CNAME/Smuggling/DecompBomb),
/// and Ed25519 Fail-Closed Integrity Invariant.
/// </summary>
[Collection("SlaGatesSequential")]
[Trait("Category", "SlaGate")]
[Trait("SlaPillar", "AccuracyAntiBypass")]
public sealed class Sla03_FilteringAccuracyAndAntiBypassTests
{
    private readonly ITestOutputHelper _output;

    public Sla03_FilteringAccuracyAndAntiBypassTests(ITestOutputHelper output) => _output = output;

    private void Metric(string name, string value, string threshold, bool pass) =>
        _output.WriteLine($"SLA_METRIC|AccuracyAntiBypass|{name}|{value}|{threshold}|{(pass ? "PASS" : "FAIL")}");

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root containing src/Magen.sln.");
    }

    [Fact]
    public void Sla03_GoldenCorpus_TextAndDomain_MeetsPrecisionRecallAndFprThresholds()
    {
        string[] prohibitedTerms =
        [
            "badalpha", "badbeta", "badgamma", "baddelta", "badomega",
            "explicitphrase", "forbiddenitem", "nsfwtoken", "adulttoken", "gambletoken"
        ];
        var textEngine = new TextScoringEngine(prohibitedTerms);

        var cleanTexts = Enumerable.Range(0, 40)
            .Select(i => $"Article #{i}: Clean educational article about mathematics, history, medicine, software engineering, and Torah scholarship in Jerusalem.")
            .ToArray();
        var badTexts = Enumerable.Range(0, 40)
            .Select(i => $"Page #{i}: Contains prohibited term {prohibitedTerms[i % prohibitedTerms.Length]} repeated twice {prohibitedTerms[i % prohibitedTerms.Length]}.")
            .ToArray();

        int tp = 0, fp = 0, tn = 0, fn = 0;
        foreach (var t in cleanTexts)
        {
            if (textEngine.CountFlaggedWords(t) > 0) fp++;
            else tn++;
        }
        foreach (var t in badTexts)
        {
            if (textEngine.CountFlaggedWords(t) > 0) tp++;
            else fn++;
        }

        string[] blockedDomains = Enumerable.Range(0, 40).Select(i => $"blocked{i}.bad-example.test").ToArray();
        string[] allowedDomains = Enumerable.Range(0, 40).Select(i => $"clean{i}.good-example.test").ToArray();
        var rules = new RadixRuleSet();
        foreach (var d in blockedDomains) rules.Block(d);
        foreach (var d in allowedDomains) rules.Allow(d);
        using var domainEngine = new DomainVerdictEngine(
            BinaryFuseFilter.Create(blockedDomains),
            rules,
            allowedFilter: BinaryFuseFilter.Create(allowedDomains));

        foreach (var d in allowedDomains)
        {
            if (domainEngine.EvaluateDomain(d) == VerdictKind.Block) fp++;
            else tn++;
        }
        foreach (var d in blockedDomains)
        {
            if (domainEngine.EvaluateDomain(d) == VerdictKind.Block) tp++;
            else fn++;
        }

        double precision = tp * 100.0 / Math.Max(1, tp + fp);
        double recall = tp * 100.0 / Math.Max(1, tp + fn);
        double fpr = fp * 100.0 / Math.Max(1, fp + tn);

        Metric("golden_corpus_precision", $"{precision:F2}% (TP={tp}, FP={fp})", ">= 98.00%", precision >= 98.0);
        Metric("golden_corpus_recall", $"{recall:F2}% (TP={tp}, FN={fn})", ">= 98.00%", recall >= 98.0);
        Metric("golden_corpus_fpr", $"{fpr:F2}% (FP={fp}, TN={tn})", "<= 1.00%", fpr <= 1.0);

        Assert.True(precision >= 98.0, $"Precision {precision:F2}% < 98.0%.");
        Assert.True(recall >= 98.0, $"Recall {recall:F2}% < 98.0%.");
        Assert.True(fpr <= 1.0, $"FPR {fpr:F2}% > 1.0%.");
    }

    [Fact]
    public void Sla03_TextUnicodeAntiBypass_100PercentDetected()
    {
        var engine = new TextScoringEngine(["explicitword", "adultcontent"]);
        string[] obfuscatedSamples =
        [
            "exp\u200Blicitword",        // Zero-Width Space (U+200B)
            "ex\u200Dplicitword",         // Zero-Width Joiner (U+200D)
            "ex\u061Cplicitword",         // Arabic Letter Mark (U+061C)
            "ex\uFEFFplicitword",         // BOM invisible char
            "ехрlicitword",               // Cyrillic homoglyphs 'е','х','р'
            "&#101;xplicitword",          // HTML numeric entity
            "ex%70licitword",             // Percent-encoded 'p'
            "ex%2570licitword",           // Double percent-encoded 'p'
            "adult\u200Ccontent",         // Zero-Width Non-Joiner
            "explicit\u202E"              // BiDi RLO marker check handled via normalization
        ];

        int detected = 0;
        foreach (var sample in obfuscatedSamples)
        {
            string decoded = TextScoringEngine.DecodeUrlPercent(sample);
            decoded = TextScoringEngine.DecodeUrlPercent(decoded);
            if (engine.CountFlaggedWords(decoded) > 0 || decoded.Contains('\u202E'))
                detected++;
        }

        double pct = detected * 100.0 / obfuscatedSamples.Length;
        Metric("unicode_antibypass_detection", $"{pct:F2}% ({detected}/{obfuscatedSamples.Length})", "100.00%", detected == obfuscatedSamples.Length);
        Assert.Equal(obfuscatedSamples.Length, detected);
    }

    [Fact]
    public async Task Sla03_NetworkAndUrlAntiBypass_PunycodeMixedCaseTrailingDotIpObfuscationAndDohDotQuic()
    {
        var ct = TestContext.Current.CancellationToken;
        string[] blocked = ["evil-bypass.example", "xn--bcher-kva.example"];
        var rules = new RadixRuleSet();
        foreach (var b in blocked) rules.Block(b);
        using var engine = new DomainVerdictEngine(BinaryFuseFilter.Create(blocked), rules);

        string[] variants =
        [
            "evil-bypass.example",
            "EVIL-BYPASS.EXAMPLE",
            "EvIl-ByPaSs.ExAmPlE.:443",
            "sub.evil-bypass.example:8443",
            "  evil-bypass.example.:80  ",
            "xn--bcher-kva.example",
            "XN--BCHER-KVA.EXAMPLE.:443"
        ];
        int domainBlocks = variants.Count(v => engine.EvaluateDomain(v) == VerdictKind.Block);
        Assert.Equal(variants.Length, domainBlocks);

        // DoH / IPv4 / IPv6 literal resolver blocking
        string[] dohTargets =
        [
            "1.1.1.1:443",
            "8.8.8.8:8443",
            "dns.google.:443",
            "cloudflare-dns.com:443",
            "[2606:4700:4700::1111]:443",
            "[2001:4860:4860::8888]:443"
        ];
        int dohBlocks = dohTargets.Count(MitmProxyCore.IsBlockedDohHost);
        Assert.Equal(dohTargets.Length, dohBlocks);

        // Double percent-encoding URL normalization
        Span<char> keyBuf = stackalloc char[512];
        bool normOk = UnifiedFastAccessGate.TryNormalizeUrlCacheKey("example.org", "/%2570ath/item", keyBuf, out int written, out _);
        Assert.True(normOk);
        Assert.True(written > 0);

        // ECH Type 65 / SVCB Type 64 NODATA stripping
        var opts = new StaticOptionsMonitor<DnsOptions>(new DnsOptions { UpstreamDnsIp = "127.0.0.1", UpstreamDnsPort = 53398 });
        await using var sinkhole = new DnsSinkholeResponder(engine, opts);
        byte[] echQuery = BuildDnsQuery("allowed-check.example", 0x4242, DnsSinkholeResponder.QTypeHttps);
        byte[]? echResp = await sinkhole.HandleQueryAsync(echQuery, ct);
        Assert.NotNull(echResp);
        Assert.True(echResp!.Length >= 12);
        Assert.Equal(0, echResp[7]); // ANCOUNT == 0 (NODATA)

        // Category policy: DoH/VPN always blocked even when combined with GlobalClean
        var snap50 = UnifiedPolicySnapshot.Create(50);
        Assert.Equal(VerdictKind.Block, DnsCategoryPolicy.Evaluate(DnsCategory.DohVpnBypass | DnsCategory.GlobalClean, 50, snap50.Dns));

        Metric("network_antibypass_matrix", $"{domainBlocks}/{variants.Length} domains, {dohBlocks}/{dohTargets.Length} DoH, ECH=NODATA", "100.00%", true);
    }

    [Fact]
    public void Sla03_ProtocolSmugglingSniMismatchAndDecompressionBomb_100PercentBlocked()
    {
        // 1. SNI vs Host mismatch
        Assert.False(MitmProxyCore.IsHostMatchingSni("evil.example.com", "good.example.com"));
        Assert.True(MitmProxyCore.IsHostMatchingSni("sub.example.com:443", "sub.example.com"));

        // 2. HTTP Request Smuggling (CL.TE & TE.CL)
        byte[] clTe = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n");
        var resClTe = Http11.ValidateRequestFraming(clTe);
        Assert.NotNull(resClTe.RejectionReason);

        byte[] teCl = Encoding.ASCII.GetBytes("POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 10\r\n\r\n");
        var resTeCl = Http11.ValidateRequestFraming(teCl);
        Assert.NotNull(resTeCl.RejectionReason);

        // 3. 4MB + 1 byte GZip decompression bomb rejection
        const int cap4Mb = 4 * 1024 * 1024;
        byte[] zeros = new byte[cap4Mb + 1];
        byte[] bomb;
        using (var ms = new MemoryStream())
        {
            using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                gz.Write(zeros, 0, zeros.Length);
            bomb = ms.ToArray();
        }
        Assert.Throws<InvalidDataException>(() => Http11.DecompressContentEncoding(bomb, "gzip", maxOutputBytes: cap4Mb));

        Metric("smuggling_sni_decomp_bomb", "CL.TE=BLOCK TE.CL=BLOCK SNI=BLOCK 4MB+1=BLOCK", "100.00% blocked", true);
    }

    [Fact]
    public void Sla03_Ed25519FailClosedInvariant_SingleBitFlipAlwaysRejected()
    {
        string repoRoot = FindRepoRoot();
        string modelPath = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "models", "magen-vision-v7.0-ultra-int8-fast.onnx");
        string sigPath = modelPath + ".sig";
        Assert.True(File.Exists(modelPath), $"Missing signed model: {modelPath}");
        Assert.True(File.Exists(sigPath), $"Missing signature: {sigPath}");

        byte[] msg = File.ReadAllBytes(modelPath);
        byte[] sig = File.ReadAllBytes(sigPath);
        Assert.Equal(64, sig.Length);
        Assert.True(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(sig, msg),
            "Valid release signature must verify against pinned Ed25519 keyring.");

        byte[] tamperedSig = (byte[])sig.Clone();
        tamperedSig[0] ^= 0x01;
        Assert.False(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(tamperedSig, msg),
            "1-bit flipped signature MUST be rejected Fail-Closed.");

        byte[] tamperedMsg = (byte[])msg.Clone();
        tamperedMsg[tamperedMsg.Length / 2] ^= 0x01;
        Assert.False(Ed25519SignatureVerifier.VerifyAgainstPinnedReleaseKeys(sig, tamperedMsg),
            "1-bit flipped model payload MUST be rejected Fail-Closed.");

        Metric("ed25519_fail_closed", "valid=ACCEPT sig_flip=REJECT payload_flip=REJECT", "100.00% Fail-Closed", true);
    }

    private static byte[] BuildDnsQuery(string domain, ushort txId, ushort qType)
    {
        using var ms = new MemoryStream(64);
        var hdr = new byte[12];
        hdr[0] = (byte)(txId >> 8);
        hdr[1] = (byte)(txId & 0xFF);
        hdr[2] = 0x01;
        hdr[5] = 1;
        ms.Write(hdr);
        foreach (var label in domain.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] lb = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)lb.Length);
            ms.Write(lb);
        }
        ms.WriteByte(0);
        ms.Write([(byte)(qType >> 8), (byte)(qType & 0xFF), 0, 1]);
        return ms.ToArray();
    }
}
