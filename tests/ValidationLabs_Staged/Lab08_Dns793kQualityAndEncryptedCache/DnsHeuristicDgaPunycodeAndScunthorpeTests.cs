namespace Magen.Tests.ValidationLabs.Lab08_Dns793kQualityAndEncryptedCache;

using System.Globalization;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Validation Lab 08 (Suite 2/5):
/// Zero-day heuristic accuracy, DGA Shannon entropy detection, IDN/Punycode (xn--) homograph defense,
/// deceptive subdomain analysis, and Scunthorpe false-positive immunity for DnsHeuristicAnalyzer.
/// </summary>
public sealed class DnsHeuristicDgaPunycodeAndScunthorpeTests
{
    private static readonly IdnMapping Idn = new();

    // ── 1. Zero-Day Adult TLDs & Lexical Tokens (14 tests) ──

    [Theory]
    [InlineData("brandnew-zero-day-2026.xxx")]
    [InlineData("fresh-clone-site.porn")]
    [InlineData("today-registered.adult")]
    [InlineData("mirror-site-99.sex")]
    [InlineData("live-stream-new.sexy")]
    [InlineData("new-clips-2026.tube")]
    [InlineData("private-room-1.cam")]
    [InlineData("hd-show-99.cams")]
    [InlineData("super-pornhub-mirror2026.net")]
    [InlineData("fast-xvideos-clone.org")]
    [InlineData("free-onlyfans-leaks.com")]
    [InlineData("mirror-chaturbate-live.io")]
    [InlineData("my-horny-chat.example")]
    [InlineData("xnxx.fresh-mirror.net")]
    public void ZeroDayAdultDomains_BlockedEvenAtMinimumIntensity(string domain)
    {
        var dec = DnsHeuristicAnalyzer.Analyze(domain, intensity: 0.0);
        Assert.Equal(VerdictKind.Block, dec.Verdict);
        Assert.Equal(DnsCategory.Adult, dec.Categories);
        Assert.Equal(DnsDecisionSource.HeuristicAnalyzer, dec.Source);
        Assert.True(dec.RiskScore >= 0.90);
    }

    // ── 2. Zero-Day Gambling TLDs & Tokens (10 tests) ──

    [Theory]
    [InlineData("fresh-jackpot-2026.casino")]
    [InlineData("live-odds-today.bet")]
    [InlineData("royal-flush-new.poker")]
    [InlineData("lucky-ball-2026.bingo")]
    [InlineData("mega-draw-new.lotto")]
    [InlineData("mirror.bet365.newsite.com")]
    [InlineData("vip-pokerstars-bonus.net")]
    [InlineData("best-onlinecasino-il.org")]
    [InlineData("israel-himurim-live.com")]
    [InlineData("super-slotsonline-win.io")]
    public void ZeroDayGamblingDomains_BlockedAtIntensity15AndAbove(string domain)
    {
        var blocked = DnsHeuristicAnalyzer.Analyze(domain, intensity: 15.0);
        Assert.Equal(VerdictKind.Block, blocked.Verdict);
        Assert.Equal(DnsCategory.Gambling, blocked.Categories);

        var belowThreshold = DnsHeuristicAnalyzer.Analyze(domain, intensity: 10.0);
        Assert.Equal(VerdictKind.Unclear, belowThreshold.Verdict);
    }

    // ── 3. Zero-Day Proxy / VPN / DoH Bypass Tokens (8 tests) ──

    [Theory]
    [InlineData("school-unblockproxy-2026.net")]
    [InlineData("fast-hideproxy-node.org")]
    [InlineData("my-croxyproxy-mirror.com")]
    [InlineData("new-blockaway-gate.io")]
    [InlineData("anon-webproxy-today.xyz")]
    [InlineData("ultra-freevpn-tunnel.top")]
    [InlineData("custom-doh-resolver.net")]
    [InlineData("hidden-torproxy-exit.org")]
    public void ZeroDayProxyAndBypassDomains_BlockedAtAllIntensities(string domain)
    {
        var dec = DnsHeuristicAnalyzer.Analyze(domain, intensity: 0.0);
        Assert.Equal(VerdictKind.Block, dec.Verdict);
        Assert.Equal(DnsCategory.DohVpnBypass, dec.Categories);
        Assert.Equal(DnsDecisionSource.HeuristicAnalyzer, dec.Source);
    }

    // ── 4. Scunthorpe Problem False-Positive Immunity (16 tests) ──

    [Theory]
    [InlineData("essex-county.gov.uk")]
    [InlineData("dickinson.edu")]
    [InlineData("assuta.co.il")]
    [InlineData("shitim-hotel.co.il")]
    [InlineData("cumulus-cloud.io")]
    [InlineData("thorny-problems.org")]
    [InlineData("scunthorpe.gov.uk")]
    [InlineData("penistone-grammar.org.uk")]
    [InlineData("middlesex.ac.uk")]
    [InlineData("sussex.ac.uk")]
    [InlineData("classic-literature.edu")]
    [InlineData("cockpit-avionics.aero")]
    [InlineData("therapist-directory.co.il")]
    [InlineData("document-analysis.org")]
    [InlineData("accumulator-circuit.io")]
    [InlineData("pornonym-linguistics.edu")]
    public void ScunthorpeBenignDomains_NeverFalsePositiveBlockedByHeuristics(string benignDomain)
    {
        foreach (double intensity in new[] { 10.0, 50.0, 80.0, 100.0 })
        {
            var dec = DnsHeuristicAnalyzer.Analyze(benignDomain, intensity);
            Assert.Equal(VerdictKind.Unclear, dec.Verdict);
        }
    }

    // ── 5. IDN / Punycode (xn--) Homographs vs Legitimate Hebrew IDN (8 tests) ──

    [Fact]
    public void Punycode_MixedScriptCyrillicLatinPayPal_BlockedAsHomograph()
    {
        // Cyrillic 'а' (\u0430) mixed with Latin 'p','y','p','l'
        string ascii = Idn.GetAscii("p\u0430ypal.com").ToLowerInvariant();
        Assert.StartsWith("xn--", ascii, StringComparison.Ordinal);

        var dec = DnsHeuristicAnalyzer.Analyze(ascii, intensity: 50.0);
        Assert.Equal(VerdictKind.Block, dec.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, dec.Categories);
        Assert.Contains("idn:", dec.MatchedRule, StringComparison.Ordinal);
    }

    [Fact]
    public void Punycode_MixedScriptGreekLatinGoogle_BlockedAsHomograph()
    {
        // Greek 'ο' (\u03BF) mixed with Latin
        string ascii = Idn.GetAscii("g\u03BFogle.com").ToLowerInvariant();
        var dec = DnsHeuristicAnalyzer.Analyze(ascii, intensity: 50.0);
        Assert.Equal(VerdictKind.Block, dec.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, dec.Categories);
    }

    [Fact]
    public void Punycode_AllCyrillicConfusableBankLeumi_BlockedAsConfusableBrand()
    {
        // All-Cyrillic confusable "раураl" / "аррlе" (using Cyrillic a, p, e, o, c, x)
        string ascii = Idn.GetAscii("\u0430\u0440\u0440l\u0435.com").ToLowerInvariant();
        var dec = DnsHeuristicAnalyzer.Analyze(ascii, intensity: 50.0);
        Assert.Equal(VerdictKind.Block, dec.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, dec.Categories);
    }

    [Fact]
    public void Punycode_LegitimatePureHebrewDomain_NotBlockedByHomographGuard()
    {
        string hebrewAscii = Idn.GetAscii("תורה.ישראל").ToLowerInvariant();
        Assert.StartsWith("xn--", hebrewAscii, StringComparison.Ordinal);

        var dec = DnsHeuristicAnalyzer.Analyze(hebrewAscii, intensity: 80.0);
        Assert.Equal(VerdictKind.Unclear, dec.Verdict);
    }

    [Fact]
    public void Punycode_MalformedInvalidLabel_FailsSafelyWithoutThrowing()
    {
        var dec = DnsHeuristicAnalyzer.Analyze("xn--zzzzzz-invalid-9999999999.com", intensity: 80.0);
        Assert.NotEqual(VerdictKind.Allow, dec.Verdict);
    }

    [Fact]
    public void DeceptiveSubdomain_GovIlPrefixOnProxyTld_EvaluatedSafely()
    {
        // Documents current heuristic behavior and verifies zero-day bypass token on deceptive gov.il prefix
        var explicitBypass = DnsHeuristicAnalyzer.Analyze("gov.il.unblockproxy-evil.xyz", intensity: 50.0);
        Assert.Equal(VerdictKind.Block, explicitBypass.Verdict);
        Assert.Equal(DnsCategory.DohVpnBypass, explicitBypass.Categories);
    }

    [Fact]
    public void DeceptiveSubdomain_GovIlPrefixWithHighEntropyDgaParent_BlockedAtHighIntensity()
    {
        var dec = DnsHeuristicAnalyzer.Analyze("gov.il.q9z8x7w6v5k4j3m2n1p0.xyz", intensity: 80.0);
        Assert.Equal(VerdictKind.Block, dec.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, dec.Categories);
    }

    [Fact]
    public void DomainVerdictEngine_Normalize_ConvertsUnicodeToLowercasePunycodeAndStripsWww()
    {
        string norm = DomainVerdictEngine.Normalize("  WWW.P\u0430yPal.COM. ");
        Assert.StartsWith("xn--", norm, StringComparison.Ordinal);
        Assert.DoesNotContain("www.", norm, StringComparison.Ordinal);
    }

    // ── 6. DGA Entropy, Consonant Runs & Structural Boundaries (7 tests) ──

    [Theory]
    [InlineData("xk9q2z7m4w8v3b6n5p1c.xyz")]
    [InlineData("z8q7w6r5t4p3m2n1k9j8.top")]
    [InlineData("b7c9d4f6g8h2j5k3m1p9.click")]
    [InlineData("q1w2r3t4y5p6s7d8f9g0h.icu")]
    public void HighEntropyDgaDomainsOnAbusedTlds_BlockedAtIntensity45AndAbove(string dgaDomain)
    {
        var dec = DnsHeuristicAnalyzer.Analyze(dgaDomain, intensity: 75.0);
        Assert.Equal(VerdictKind.Block, dec.Verdict);
        Assert.Equal(DnsCategory.MalwarePhishing, dec.Categories);
        Assert.StartsWith("dga:", dec.MatchedRule, StringComparison.Ordinal);

        var lowIntensity = DnsHeuristicAnalyzer.Analyze(dgaDomain, intensity: 30.0);
        Assert.Equal(VerdictKind.Unclear, lowIntensity.Verdict);
    }

    [Fact]
    public void ComputeShannonEntropy_MonotonicallyHigherForRandomThanRepetitive()
    {
        double low = DnsHeuristicAnalyzer.ComputeShannonEntropy("aaaaaaaaaaaa".AsSpan());
        double high = DnsHeuristicAnalyzer.ComputeShannonEntropy("a1b2c3d4e5f6g7h8".AsSpan());
        Assert.Equal(0.0, low, precision: 6);
        Assert.True(high >= 3.9, $"Expected high entropy >= 3.9, got {high}");
    }

    [Fact]
    public void ExtractSecondLevelLabel_HandlesStandardAndTwoPartCcTlds()
    {
        Assert.Equal("example", DnsHeuristicAnalyzer.ExtractSecondLevelLabel("sub.example.com".AsSpan()).ToString());
        Assert.Equal("clalit", DnsHeuristicAnalyzer.ExtractSecondLevelLabel("online.clalit.co.il".AsSpan()).ToString());
    }

    [Fact]
    public void ShortOrEmptyInputs_ReturnUnclearWithoutAllocatingOrThrowing()
    {
        Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze("", 100.0).Verdict);
        Assert.Equal(VerdictKind.Unclear, DnsHeuristicAnalyzer.Analyze("a.b", 100.0).Verdict);
    }
}
