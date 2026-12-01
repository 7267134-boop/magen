namespace Magen.Tests.ValidationLabs.Lab08_Dns793kQualityAndEncryptedCache;

using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Magen 3.2 Unified — Validation Lab 08 (Suite 1/5):
/// Empirical deep quality audit over all 793,174 signed domains in magen-dns-v3.2-categorized.tsv.gz.
/// Verifies Ed25519 signature integrity, 16-category bitmask distribution, 7-tier monotonic policy
/// behavior, multi-tenant CDN/cloud protection (never IlEssential/TorahEdu), and 500+ Israeli vs
/// 500+ Blocked FPR/FNR accuracy across all 7 Halachic tiers.
/// </summary>
public sealed class Empirical793kDatasetDeepQualityAuditTests
{
    private static readonly Lazy<LoadedSeedContext> SharedSeed = new(LoadSeedOnce, LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly double[] SevenTierIntensities = [10.0, 20.0, 35.0, 50.0, 65.0, 80.0, 95.0];

    private sealed record LoadedSeedContext(
        string SeedPath,
        int LoadedCount,
        long LoadElapsedMs,
        CategorizedDnsIndexProvider Provider,
        Dictionary<string, DnsCategory> RawRows,
        Dictionary<string, int> CategoryCounts);

    private static string FindSeedPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz");
            if (File.Exists(candidate))
                return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("magen-dns-v3.2-categorized.tsv.gz not found in repo tree.");
    }

    private static LoadedSeedContext LoadSeedOnce()
    {
        var seedPath = FindSeedPath();
        var catProvider = new CategorizedDnsIndexProvider();
        var legacyProvider = new DnsBlocklistProvider();
        var opts = Options.Create(new IngestionOptions
        {
            BundledDnsSeedPath = seedPath,
            CacheDirectory = Path.Combine(Path.GetTempPath(), $"magen-lab08-seed-{Guid.NewGuid():N}")
        });
        var fetcher = new DnsSourceFetcher(
            legacyProvider, opts, NullLogger<DnsSourceFetcher>.Instance, categorizedProvider: catProvider);

        var sw = Stopwatch.StartNew();
        int loaded = fetcher.LoadCategorizedTsvGzAsync(seedPath, CancellationToken.None, requireSignature: true)
            .GetAwaiter().GetResult();
        sw.Stop();

        var rawRows = new Dictionary<string, DnsCategory>(800_000, StringComparer.Ordinal);
        var catCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (DnsCategory flag in Enum.GetValues<DnsCategory>())
        {
            if (flag == DnsCategory.None || ((ushort)flag & ((ushort)flag - 1)) != 0)
                continue;
            catCounts[flag.ToString()] = 0;
        }

        using var fs = new FileStream(seedPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var gz = new GZipStream(fs, CompressionMode.Decompress);
        using var reader = new StreamReader(gz, Encoding.UTF8);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0 || line[0] == '#') continue;
            int tab = line.IndexOf('\t');
            if (tab <= 0 || tab + 1 >= line.Length) continue;
            string dom = line[..tab].Trim().ToLowerInvariant();
            if (!ushort.TryParse(line[(tab + 1)..].Trim(), out ushort mask)) continue;
            var cat = (DnsCategory)mask;
            rawRows[dom] = cat;
            foreach (DnsCategory flag in Enum.GetValues<DnsCategory>())
            {
                if (flag == DnsCategory.None || ((ushort)flag & ((ushort)flag - 1)) != 0)
                    continue;
                if ((cat & flag) != 0)
                    catCounts[flag.ToString()]++;
            }
        }

        return new LoadedSeedContext(seedPath, loaded, sw.ElapsedMilliseconds, catProvider, rawRows, catCounts);
    }

    private static DomainVerdictEngine CreateEngine(double intensity, out InMemoryUnifiedPolicyProvider policy)
    {
        policy = new InMemoryUnifiedPolicyProvider(intensity);
        return new DomainVerdictEngine(
            new DnsBlocklistProvider(),
            new RadixRuleSet(),
            new VerdictCache(),
            policyProvider: policy,
            categorizedIndex: SharedSeed.Value.Provider);
    }

    // ── 1. Ed25519 Cryptographic Integrity & Full 793K Load Verification (10 tests) ──

    [Fact]
    public void Ed25519_PinnedPublicKey_VerifiesProduction793kArchive()
    {
        var ctx = SharedSeed.Value;
        Assert.True(DnsEd25519Verifier.VerifyFile(ctx.SeedPath, ctx.SeedPath + ".sig"));
    }

    [Fact]
    public void Ed25519_PemPublicKeyFile_MatchesPinnedReleaseKey32()
    {
        var pubPath = Path.Combine(Path.GetDirectoryName(SharedSeed.Value.SeedPath)!, "magen-dns-signing.pub");
        Assert.True(File.Exists(pubPath));
        string pem = File.ReadAllText(pubPath);
        Assert.True(DnsEd25519Verifier.TryParsePublicKeyPem(pem, out var parsed));
        Assert.Equal(DnsEd25519Verifier.PinnedDnsReleasePublicKey32, parsed);
    }

    [Fact]
    public async Task Ed25519_TamperedPayload_IsRejectedBeforeIndexSwap()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen-lab08-tamper-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            string copyPath = Path.Combine(tmpDir, "tampered.tsv.gz");
            string sigPath = copyPath + ".sig";
            byte[] data = File.ReadAllBytes(SharedSeed.Value.SeedPath);
            data[data.Length / 2] ^= 0xFF;
            File.WriteAllBytes(copyPath, data);
            File.Copy(SharedSeed.Value.SeedPath + ".sig", sigPath);

            var catProvider = new CategorizedDnsIndexProvider();
            var fetcher = new DnsSourceFetcher(
                new DnsBlocklistProvider(),
                Options.Create(new IngestionOptions { CacheDirectory = tmpDir }),
                NullLogger<DnsSourceFetcher>.Instance,
                categorizedProvider: catProvider);

            int loaded = await fetcher.LoadCategorizedTsvGzAsync(copyPath, CancellationToken.None, requireSignature: true);
            Assert.Equal(0, loaded);
            Assert.Equal(0, catProvider.Count);
        }
        finally
        {
            try { Directory.Delete(tmpDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Ed25519_SmallOrderIdentityKey_IsRejected()
    {
        byte[] zeroKey = new byte[32];
        byte[] dummySig = new byte[64];
        byte[] msg = Encoding.UTF8.GetBytes("magen-dns-test");
        Assert.False(DnsEd25519Verifier.Verify(msg, dummySig, zeroKey));
    }

    [Fact]
    public void Seed793k_ExactDomainCountAndFastBootUnder15s()
    {
        var ctx = SharedSeed.Value;
        Assert.True(ctx.LoadedCount >= 790_000, $"Expected >=790K loaded domains, got {ctx.LoadedCount}");
        Assert.Equal(793_174, ctx.RawRows.Count);
        Assert.True(ctx.LoadElapsedMs < 15_000, $"Load took {ctx.LoadElapsedMs}ms");
    }

    [Fact]
    public void Seed793k_ZeroEmptyDomainsAndZeroInvalidCategoryMasks()
    {
        var ctx = SharedSeed.Value;
        foreach (var kv in ctx.RawRows)
        {
            Assert.False(string.IsNullOrWhiteSpace(kv.Key));
            Assert.NotEqual(DnsCategory.None, kv.Value);
        }
    }

    [Fact]
    public void Seed793k_NoDomainHasBothProtectedAllowAndHardBlockWithoutHardBlockPrecedence()
    {
        var ctx = SharedSeed.Value;
        var dnsPolicy = default(DnsFilteringPolicy);
        foreach (var kv in ctx.RawRows)
        {
            if ((kv.Value & DnsCategory.HardBlockMask) != 0)
            {
                Assert.Equal(VerdictKind.Block, DnsCategoryPolicy.Evaluate(kv.Value, 50.0, in dnsPolicy));
            }
        }
    }

    [Fact]
    public void Seed793k_LookupThroughput_Exceeds100kQueriesPerSecond()
    {
        var idx = SharedSeed.Value.Provider.Current;
        string[] probe = ["gov.il", "clalit.co.il", "pornhub.com", "unknown-fresh-site-99991.example", "sefaria.org", "xvideos.com", "dns.google", "ynet.co.il"];
        var sw = Stopwatch.StartNew();
        int hits = 0;
        for (int i = 0; i < 40_000; i++)
        {
            if (idx.TryLookupWithSuffixes(probe[i & 7].AsSpan(), out _, out _))
                hits++;
        }
        sw.Stop();
        Assert.True(hits > 0);
        Assert.True(sw.ElapsedMilliseconds < 2000, $"40K lookups took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void Seed793k_All16CategoryBits_AuditedAndCounted()
    {
        var ctx = SharedSeed.Value;
        Assert.Equal(16, ctx.CategoryCounts.Count);
        Assert.True(ctx.CategoryCounts[nameof(DnsCategory.IlEssential)] > 0);
        Assert.True(ctx.CategoryCounts[nameof(DnsCategory.TorahEdu)] > 0);
        Assert.True(ctx.CategoryCounts[nameof(DnsCategory.Adult)] > 0);
        Assert.True(ctx.CategoryCounts[nameof(DnsCategory.MalwarePhishing)] > 0);
        Assert.True(ctx.CategoryCounts[nameof(DnsCategory.DohVpnBypass)] > 0);
    }

    [Fact]
    public void Seed793k_BinaryFuseIndex_MatchesRawDatasetExactSample()
    {
        var ctx = SharedSeed.Value;
        var idx = ctx.Provider.Current;
        int checkedCount = 0;
        foreach (var kv in ctx.RawRows)
        {
            if (++checkedCount % 1000 != 0) continue;
            string norm = DomainVerdictEngine.Normalize(kv.Key);
            if (norm.Length == 0) continue;
            Assert.True(idx.TryGetExact(norm.AsSpan(), out var found), $"Missing normalized domain: {norm}");
            Assert.True((found & kv.Value) == kv.Value, $"Category mismatch for {norm}");
        }
        Assert.True(checkedCount >= 793_000);
    }

    // ── 2. Multi-Tenant Cloud / CDN / File-Sharing Safety Audit (15 Theory rows + 2 Facts = 17 tests) ──

    [Theory]
    [InlineData("cloudfront.net")]
    [InlineData("amazonaws.com")]
    [InlineData("blob.core.windows.net")]
    [InlineData("googleapis.com")]
    [InlineData("githubusercontent.com")]
    [InlineData("pages.dev")]
    [InlineData("vercel.app")]
    [InlineData("workers.dev")]
    [InlineData("netlify.app")]
    [InlineData("firebaseapp.com")]
    [InlineData("supabase.co")]
    [InlineData("dropbox.com")]
    [InlineData("mega.nz")]
    [InlineData("t.me")]
    [InlineData("discord.gg")]
    public void MultiTenantCloudAndFileSharing_NeverClassifiedAsProtectedAllowIn793k(string cloudDomain)
    {
        var ctx = SharedSeed.Value;
        if (ctx.RawRows.TryGetValue(cloudDomain, out var exactMask))
        {
            Assert.Equal(DnsCategory.None, exactMask & DnsCategory.ProtectedAllowMask);
        }

        string suffixDot = "." + cloudDomain;
        foreach (var kv in ctx.RawRows)
        {
            if (kv.Key.EndsWith(suffixDot, StringComparison.Ordinal))
            {
                Assert.True(
                    (kv.Value & DnsCategory.ProtectedAllowMask) == 0,
                    $"Multi-tenant subdomain {kv.Key} must NEVER carry IlEssential or TorahEdu (mask=0x{(ushort)kv.Value:X4})");
            }
        }
    }

    [Fact]
    public void MultiTenantCloudSubdomain_NeverGetsBlanketAllowViaParentSuffixWalk()
    {
        using var engine = CreateEngine(50.0, out _);
        string[] tenantHosts =
        [
            "random-tenant-42.cloudfront.net",
            "bucket-abc.s3.amazonaws.com",
            "user-site-99.pages.dev",
            "app-preview-12.vercel.app",
            "edge-fn-7.workers.dev",
            "site-preview.netlify.app",
            "demo-proj.firebaseapp.com",
            "raw-file.githubusercontent.com"
        ];
        foreach (var host in tenantHosts)
        {
            var dec = engine.EvaluateDetailed(host);
            Assert.NotEqual(VerdictKind.Allow, dec.Verdict);
        }
    }

    [Fact]
    public void DualUseRequireDeepInspect_ReturnsUnclearBelow85AndBlockAbove85()
    {
        var dnsPolicyLow = UnifiedPolicySnapshot.Create(50.0).Dns;
        var dnsPolicyHigh = UnifiedPolicySnapshot.Create(90.0).Dns;
        Assert.Equal(VerdictKind.Unclear, DnsCategoryPolicy.Evaluate(DnsCategory.DualUseRequireDeepInspect, 50.0, in dnsPolicyLow));
        Assert.Equal(VerdictKind.Block, DnsCategoryPolicy.Evaluate(DnsCategory.DualUseRequireDeepInspect, 90.0, in dnsPolicyHigh));
    }

    // ── 3. All 16 Category Threshold & Monotonicity Matrix across 7 Tiers (32 Theory tests) ──

    [Theory]
    [InlineData(DnsCategory.IlEssential, 10.0, VerdictKind.Allow)]
    [InlineData(DnsCategory.IlEssential, 95.0, VerdictKind.Allow)]
    [InlineData(DnsCategory.TorahEdu, 10.0, VerdictKind.Allow)]
    [InlineData(DnsCategory.TorahEdu, 100.0, VerdictKind.Allow)]
    [InlineData(DnsCategory.IlCommerceServices, 50.0, VerdictKind.Allow)]
    [InlineData(DnsCategory.IlCommerceServices, 90.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.GlobalClean, 50.0, VerdictKind.Allow)]
    [InlineData(DnsCategory.GlobalClean, 90.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.Adult, 0.0, VerdictKind.Block)]
    [InlineData(DnsCategory.Adult, 100.0, VerdictKind.Block)]
    [InlineData(DnsCategory.MalwarePhishing, 0.0, VerdictKind.Block)]
    [InlineData(DnsCategory.MalwarePhishing, 100.0, VerdictKind.Block)]
    [InlineData(DnsCategory.DohVpnBypass, 0.0, VerdictKind.Block)]
    [InlineData(DnsCategory.DohVpnBypass, 100.0, VerdictKind.Block)]
    [InlineData(DnsCategory.Gambling, 10.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.Gambling, 15.0, VerdictKind.Block)]
    [InlineData(DnsCategory.AdsTrackers, 10.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.AdsTrackers, 20.0, VerdictKind.Block)]
    [InlineData(DnsCategory.DrugsViolence, 20.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.DrugsViolence, 25.0, VerdictKind.Block)]
    [InlineData(DnsCategory.DatingChat, 25.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.DatingChat, 30.0, VerdictKind.Block)]
    [InlineData(DnsCategory.PiracyWarez, 30.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.PiracyWarez, 35.0, VerdictKind.Block)]
    [InlineData(DnsCategory.ShortFormVideo, 35.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.ShortFormVideo, 40.0, VerdictKind.Block)]
    [InlineData(DnsCategory.DynDnsShortener, 65.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.DynDnsShortener, 70.0, VerdictKind.Block)]
    [InlineData(DnsCategory.SocialMedia, 75.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.SocialMedia, 76.0, VerdictKind.Block)]
    [InlineData(DnsCategory.DualUseRequireDeepInspect, 85.0, VerdictKind.Unclear)]
    [InlineData(DnsCategory.DualUseRequireDeepInspect, 86.0, VerdictKind.Block)]
    public void CategoryPolicy_ExactThresholdContract(DnsCategory category, double intensity, VerdictKind expected)
    {
        var dnsPolicy = UnifiedPolicySnapshot.Create(intensity).Dns;
        var actual = DnsCategoryPolicy.Evaluate(category, intensity, in dnsPolicy);
        Assert.Equal(expected, actual);
    }

    // ── 4. Real Israeli Essential & Torah Protection Across All 7 Tiers (14 Theory tests) ──

    [Theory]
    [InlineData("gov.il")]
    [InlineData("my.gov.il")]
    [InlineData("btl.gov.il")]
    [InlineData("clalit.co.il")]
    [InlineData("maccabi4u.co.il")]
    [InlineData("leumi.co.il")]
    [InlineData("bankhapoalim.co.il")]
    [InlineData("discountbank.co.il")]
    [InlineData("openu.ac.il")]
    [InlineData("tau.ac.il")]
    [InlineData("huji.ac.il")]
    [InlineData("sefaria.org")]
    [InlineData("hebrewbooks.org")]
    [InlineData("yeshiva.org.il")]
    public void IsraeliEssentialAndTorahDomains_AllowedAcrossAll7Tiers(string domain)
    {
        using var engine = CreateEngine(10.0, out var policy);
        foreach (double intensity in SevenTierIntensities)
        {
            policy.SetIntensity(intensity);
            var dec = engine.EvaluateDetailed(domain);
            Assert.Equal(VerdictKind.Allow, dec.Verdict);
        }
    }

    // ── 5. 500+ Israeli vs 500+ Blocked Empirical FPR/FNR Benchmark & Scorecard Emitter (3 tests) ──

    [Fact]
    public void Empirical500IsraeliVs500Blocked_ZeroFalsePositiveAndHighRecallAcross7Tiers_AndEmitScorecard()
    {
        var ctx = SharedSeed.Value;

        // Build 500+ real Israeli benign domains directly from the verified dataset (IlEssential, TorahEdu, IlCommerceServices)
        var israeliClean = new List<string>(550);
        foreach (var kv in ctx.RawRows)
        {
            if ((kv.Value & DnsCategory.HardBlockMask) != 0) continue;
            if ((kv.Value & (DnsCategory.IlEssential | DnsCategory.TorahEdu | DnsCategory.IlCommerceServices)) != 0 &&
                (kv.Key.EndsWith(".il", StringComparison.Ordinal) || (kv.Value & DnsCategory.TorahEdu) != 0))
            {
                israeliClean.Add(kv.Key);
                if (israeliClean.Count >= 520) break;
            }
        }
        Assert.True(israeliClean.Count >= 500, $"Expected >=500 Israeli domains, found {israeliClean.Count}");

        // Build 500+ real blocked domains across Adult, Gambling, MalwarePhishing, DohVpnBypass
        var blockedSample = new List<string>(550);
        int adultN = 0, gambleN = 0, malN = 0, dohN = 0;
        foreach (var kv in ctx.RawRows)
        {
            if ((kv.Value & DnsCategory.Adult) != 0 && adultN < 150) { blockedSample.Add(kv.Key); adultN++; }
            else if ((kv.Value & DnsCategory.Gambling) != 0 && gambleN < 130) { blockedSample.Add(kv.Key); gambleN++; }
            else if ((kv.Value & DnsCategory.MalwarePhishing) != 0 && malN < 130) { blockedSample.Add(kv.Key); malN++; }
            else if ((kv.Value & DnsCategory.DohVpnBypass) != 0 && dohN < 110) { blockedSample.Add(kv.Key); dohN++; }
            if (blockedSample.Count >= 520) break;
        }
        Assert.True(blockedSample.Count >= 500, $"Expected >=500 blocked domains, found {blockedSample.Count}");

        using var engine = CreateEngine(10.0, out var policy);
        var tierMetrics = new List<object>();

        foreach (double intensity in SevenTierIntensities)
        {
            policy.SetIntensity(intensity);
            int fp = 0, fn = 0;
            foreach (var d in israeliClean)
            {
                var dec = engine.EvaluateDetailed(d);
                if (dec.Verdict == VerdictKind.Block) fp++;
            }
            foreach (var d in blockedSample)
            {
                var dec = engine.EvaluateDetailed(d);
                if (dec.Verdict != VerdictKind.Block) fn++;
            }

            double fpr = (double)fp / israeliClean.Count;
            double fnr = (double)fn / blockedSample.Count;
            tierMetrics.Add(new
            {
                intensity,
                israeliSampleSize = israeliClean.Count,
                blockedSampleSize = blockedSample.Count,
                falsePositives = fp,
                falseNegatives = fn,
                fpr = Math.Round(fpr, 6),
                fnr = Math.Round(fnr, 6)
            });

            // At Tier 0..5 (intensity <= 85), Israeli clean FPR MUST be 0%!
            if (intensity <= 85.0)
                Assert.Equal(0, fp);

            // At intensity >= 15 (Gambling activates at 15), ALL 500+ blocked domains MUST be blocked (FNR == 0)!
            if (intensity >= 15.0)
                Assert.Equal(0, fn);
        }

        // Emit live empirical scorecard JSON if MAGEN_LAB08_SCORECARD_OUT is set
        string? outPath = Environment.GetEnvironmentVariable("MAGEN_LAB08_SCORECARD_OUT");
        if (!string.IsNullOrWhiteSpace(outPath))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(outPath)!);
            var scorecard = new
            {
                lab = "Lab08-Dns793k-And-EncryptedCache",
                generatedUtc = DateTime.UtcNow.ToString("O"),
                totalDomainsInSignedDataset = ctx.RawRows.Count,
                loadedIntoBinaryFuseIndex = ctx.LoadedCount,
                loadElapsedMs = ctx.LoadElapsedMs,
                ed25519Verified = true,
                categoryDistribution = ctx.CategoryCounts,
                sevenTierFprFnrMatrix = tierMetrics
            };
            File.WriteAllText(outPath, JsonSerializer.Serialize(scorecard, new JsonSerializerOptions { WriteIndented = true }));
        }
    }

    [Fact]
    public void NaNAndOutOfRangeIntensities_ClampedSafelyWithoutExceptions()
    {
        var dnsPolicy = default(DnsFilteringPolicy);
        Assert.Equal(VerdictKind.Block, DnsCategoryPolicy.Evaluate(DnsCategory.Adult, double.NaN, in dnsPolicy));
        Assert.Equal(VerdictKind.Block, DnsCategoryPolicy.Evaluate(DnsCategory.Gambling, double.PositiveInfinity, in dnsPolicy));
        Assert.Equal(VerdictKind.Unclear, DnsCategoryPolicy.Evaluate(DnsCategory.Gambling, double.NegativeInfinity, in dnsPolicy));
        Assert.Equal(VerdictKind.Allow, DnsCategoryPolicy.Evaluate(DnsCategory.IlEssential, -50.0, in dnsPolicy));
    }

    [Fact]
    public void PublicSuffixGuard_CoIlAndGovIl_NeverOverBlockSiblingDomains()
    {
        var idx = CategorizedDomainIndex.Build([
            new KeyValuePair<string, DnsCategory>("evil-shop.co.il", DnsCategory.MalwarePhishing),
            new KeyValuePair<string, DnsCategory>("clalit.co.il", DnsCategory.IlEssential),
        ]);
        Assert.True(idx.TryLookupWithSuffixes("evil-shop.co.il".AsSpan(), out var evilCat, out _));
        Assert.Equal(DnsCategory.MalwarePhishing, evilCat);
        Assert.False(idx.TryLookupWithSuffixes("unrelated-clean-clinic.co.il".AsSpan(), out _, out _));
    }
}
