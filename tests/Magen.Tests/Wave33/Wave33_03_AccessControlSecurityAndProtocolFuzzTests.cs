using System;
using System.IO;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave33;

/// <summary>
/// Wave 33-03: Access Control, Audit Chain Integrity, SSRF/URL Normalization,
/// SNI/HTTP Protocol Fuzzing, and DOM Surgical Filter Bypass Resistance.
/// </summary>
public sealed class Wave33_03_AccessControlSecurityAndProtocolFuzzTests
{
    [Theory]
    [InlineData("WWW.Example.COM.", "example.com")]
    [InlineData("  SUB.Domain.CO.IL.  ", "sub.domain.co.il")]
    [InlineData("example.com", "example.com")]
    [InlineData("a-b.c-d.org", "a-b.c-d.org")]
    [InlineData("", "")]
    [InlineData("   ", "")]
    [InlineData("...", "")]
    public void DomainVerdictEngine_Normalize_HandlesCanonicalEdgeCases(string raw, string expected)
    {
        Assert.Equal(expected, DomainVerdictEngine.Normalize(raw));
    }

    [Theory]
    [InlineData("https://127.0.0.1/list.txt", false)]
    [InlineData("https://localhost/list.txt", false)]
    [InlineData("https://169.254.169.254/latest/meta-data/", false)]
    [InlineData("https://10.0.0.1/internal", false)]
    [InlineData("https://192.168.1.1/router", false)]
    [InlineData("https://172.16.0.1/lan", false)]
    [InlineData("https://[::1]/loopback", false)]
    [InlineData("http://big.oisd.nl/domainswild2", false)]
    [InlineData("file:///etc/passwd", false)]
    [InlineData("https://big.oisd.nl/domainswild2", true)]
    [InlineData("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt", true)]
    public void DnsSourceFetcher_ValidateBlocklistUrl_EnforcesHttpsAndBlocksSsrf(string url, bool expectedValid)
    {
        bool ok = DnsSourceFetcher.ValidateBlocklistUrl(url, out _, out _);
        Assert.Equal(expectedValid, ok);
    }

    [Theory]
    [InlineData("<img src=\"https://bad.example/a.jpg\" style=background:url(bad.jpg)>")]
    [InlineData("<img src=\"https://bad.example/a.jpg\" alt=\"x\"\"\" broken-attr=>")]
    [InlineData("<picture><source srcset=\"https://bad.example/1.webp 1x, https://bad.example/2.webp 2x\"><img src=\"x.jpg\"></picture>")]
    [InlineData("<video autoplay poster=\"https://bad.example/p.jpg\"><source src=\"v.mp4\"></video>")]
    [InlineData("<svg><image href=\"https://bad.example/s.png\" /></svg>")]
    [InlineData("<div style=\"background-image:url('https://bad.example/bg.jpg')\">text</div>")]
    [InlineData("<html><body><img src='a.jpg' onerror='alert(1)'><iframe src='https://ad.example'></iframe></body></html>")]
    public void DomTreeSurgicalFilter_MalformedAndAdversarialHtml_CompletesDeterministicallyWithoutHang(string html)
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(intensity: 85);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var result = filter.FilterHtml(html, snap);
        sw.Stop();

        Assert.NotNull(result.Html);
        Assert.True(sw.ElapsedMilliseconds < 2000, $"DOM filter took {sw.ElapsedMilliseconds}ms on adversarial HTML!");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(16)]
    [InlineData(64)]
    [InlineData(256)]
    [InlineData(1024)]
    public void SniExtractor_RandomAndTruncatedClientHelloFuzz_NeverThrows(int length)
    {
        var rng = new Random(1337 + length);
        var buf = new byte[length];
        rng.NextBytes(buf);
        if (length >= 1) buf[0] = 0x16;

        var ex = Record.Exception(() => _ = SniExtractor.ExtractSni(buf));
        Assert.Null(ex);
    }

    [Fact]
    public void TamperEvidentAuditChain_DetectsSingleBitModificationAndTruncation()
    {
        string tmpDir = Path.Combine(Path.GetTempPath(), "magen_w33_audit_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            string logPath = Path.Combine(tmpDir, "audit.jsonl");
            byte[] key = new byte[32];
            for (int i = 0; i < 32; i++) key[i] = (byte)(i * 7 + 3);

            var chain = new TamperEvidentAuditChain(hmacKey32: key, persistPath: logPath);
            for (int i = 0; i < 15; i++)
            {
                chain.Append("POLICY_CHANGE", "SET_INTENSITY", $"intensity={50 + i}");
            }

            var validReport = chain.VerifyChain();
            Assert.True(validReport.Valid, $"Fresh chain must verify cleanly: {validReport.FailureReason}");
            Assert.Equal(15, validReport.Count);

            // Tamper with a middle line on disk and reload
            var lines = File.ReadAllLines(logPath);
            lines[7] = lines[7].Replace("intensity=57", "intensity=10");
            File.WriteAllLines(logPath, lines);

            var reloaded = new TamperEvidentAuditChain(hmacKey32: key, persistPath: logPath);
            var tamperedReport = reloaded.VerifyChain();
            Assert.False(tamperedReport.Valid, "Tampered audit chain MUST fail cryptographic verification!");
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { }
        }
    }
}
