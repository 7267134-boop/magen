namespace Magen.Tests.Wave16;

using System.Buffers;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// SCR-20261226-16 Wave 16 Agent B:
/// - MED-65: Atomic paired DNS cache + manifest swap with .tmp/.bak crash recovery.
/// - MED-69: Require .sig on seed candidates and fall back to next signed seed.
/// - MED-71: SpanLineParser wildcard (*.domain) stripping &amp; IP/localhost filtering.
/// </summary>
public sealed class Wave16_AgentB_DnsFetcherAtomicAndParserTests
{
    private static string CreateTempDir(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"magen_w16b_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static DnsSourceFetcher CreateFetcher(string cacheDir, out DnsBlocklistProvider provider, string? seedPath = null)
    {
        provider = new DnsBlocklistProvider();
        var opts = Options.Create(new IngestionOptions
        {
            CacheDirectory = cacheDir,
            BundledDnsSeedPath = seedPath ?? string.Empty
        });
        return new DnsSourceFetcher(provider, opts, NullLogger<DnsSourceFetcher>.Instance);
    }

    private static string WriteGzipAndSha(string path, params string[] domains)
    {
        using (var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            using (var gz = new GZipStream(fs, CompressionLevel.Fastest, leaveOpen: true))
            {
                var payload = Encoding.UTF8.GetBytes(string.Join('\n', domains) + "\n");
                gz.Write(payload);
            }
            fs.Flush(true);
        }
        var bytes = File.ReadAllBytes(path);
        return Convert.ToHexString(SHA256.HashData(bytes));
    }

    // ── MED-65: Atomic Paired Cache + Manifest Swap & .bak Recovery ──

    [Fact]
    public async Task Med65_SaveCacheAsync_CreatesLivePairAndReplacesWithBakOnSecondSave()
    {
        string dir = CreateTempDir("save");
        try
        {
            using var fetcher = CreateFetcher(dir, out var provider);
            var set1 = DomainDedupSet.Create();
            set1.Add("first.example.com".AsSpan());
            var rep1 = new DnsFetchReport(1, 1, [], DateTimeOffset.UtcNow, true);
            await fetcher.SaveCacheAsync(set1, rep1, TestContext.Current.CancellationToken);

            string cacheFile = Path.Combine(dir, DnsSourceFetcher.CacheFileName);
            string manifestFile = Path.Combine(dir, DnsSourceFetcher.ManifestFileName);
            Assert.True(File.Exists(cacheFile));
            Assert.True(File.Exists(manifestFile));

            var set2 = DomainDedupSet.Create();
            set2.Add("second.example.com".AsSpan());
            set2.Add("third.example.com".AsSpan());
            var rep2 = new DnsFetchReport(2, 1, [], DateTimeOffset.UtcNow, true);
            await fetcher.SaveCacheAsync(set2, rep2, TestContext.Current.CancellationToken);

            Assert.True(File.Exists(cacheFile + ".bak"));
            Assert.True(File.Exists(manifestFile + ".bak"));

            int loaded = await fetcher.LoadCacheAsync(TestContext.Current.CancellationToken);
            Assert.Equal(2, loaded);
            Assert.True(provider.ContainsConfirmed("second.example.com"));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Med65_CrashAfterCacheSwap_RecoversFromStagedManifestTemp()
    {
        string dir = CreateTempDir("midswap");
        try
        {
            using var fetcher = CreateFetcher(dir, out var provider);
            string cacheFile = Path.Combine(dir, DnsSourceFetcher.CacheFileName);
            string manifestFile = Path.Combine(dir, DnsSourceFetcher.ManifestFileName);
            string manifestTemp = manifestFile + ".tmp";

            _ = WriteGzipAndSha(cacheFile, "new1.example.com", "new2.example.com");
            var newSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(cacheFile)));

            // Simulate stale live manifest vs new cache + matching staged manifest.tmp.
            await File.WriteAllTextAsync(manifestFile, JsonSerializer.Serialize(new DnsCacheManifest(1, "STALE_SHA", 1, [])), TestContext.Current.CancellationToken);
            await File.WriteAllTextAsync(manifestTemp, JsonSerializer.Serialize(new DnsCacheManifest(2, newSha, 2, ["S1"])), TestContext.Current.CancellationToken);

            int loaded = await fetcher.LoadCacheAsync(TestContext.Current.CancellationToken);
            Assert.Equal(2, loaded);
            Assert.True(provider.ContainsConfirmed("new1.example.com"));
            Assert.False(File.Exists(manifestTemp));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public async Task Med65_CorruptLiveCache_RollsBackToBakPair()
    {
        string dir = CreateTempDir("rollback");
        try
        {
            using var fetcher = CreateFetcher(dir, out var provider);
            string cacheFile = Path.Combine(dir, DnsSourceFetcher.CacheFileName);
            string manifestFile = Path.Combine(dir, DnsSourceFetcher.ManifestFileName);

            _ = WriteGzipAndSha(cacheFile + ".bak", "bak1.example.com", "bak2.example.com");
            var bakSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(cacheFile + ".bak")));
            await File.WriteAllTextAsync(manifestFile + ".bak", JsonSerializer.Serialize(new DnsCacheManifest(1, bakSha, 2, ["B"])), TestContext.Current.CancellationToken);

            // Corrupt both live files.
            await File.WriteAllBytesAsync(cacheFile, [0x00, 0x01, 0x02], TestContext.Current.CancellationToken);
            await File.WriteAllTextAsync(manifestFile, "{\"contentSha256\":\"BAD\"}", TestContext.Current.CancellationToken);

            int loaded = await fetcher.LoadCacheAsync(TestContext.Current.CancellationToken);
            Assert.Equal(2, loaded);
            Assert.True(provider.ContainsConfirmed("bak1.example.com"));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // ── MED-69: Require .sig on Seed Candidates & Fallback ──

    [Fact]
    public void Med69_EnumerateBundledSeedCandidates_IgnoresUnsignedSeeds()
    {
        string dir = CreateTempDir("unsigned");
        try
        {
            string unsignedSeed = Path.Combine(dir, "magen-dns-v3.2-categorized.tsv.gz");
            File.WriteAllBytes(unsignedSeed, [0x1F, 0x8B]);

            using var fetcher = CreateFetcher(dir, out _, seedPath: unsignedSeed);
            var candidates = fetcher.EnumerateBundledSeedCandidates();
            Assert.DoesNotContain(candidates, c => string.Equals(Path.GetFullPath(c), Path.GetFullPath(unsignedSeed), StringComparison.OrdinalIgnoreCase));
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    [Fact]
    public void Med69_DiscoverSignedVersionedDnsSeeds_SkipsUnsignedHigherVersion()
    {
        string dir = CreateTempDir("versions");
        try
        {
            string v9Unsigned = Path.Combine(dir, "magen-dns-v9.9-categorized.tsv.gz");
            string v4Signed = Path.Combine(dir, "magen-dns-v4.0-categorized.tsv.gz");
            File.WriteAllBytes(v9Unsigned, [0x1F, 0x8B]);
            File.WriteAllBytes(v4Signed, [0x1F, 0x8B]);
            File.WriteAllBytes(v4Signed + ".sig", new byte[64]);

            var list = DnsSourceFetcher.DiscoverSignedVersionedDnsSeeds([dir]);
            Assert.Single(list);
            Assert.Equal(Path.GetFullPath(v4Signed), list[0]);
        }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }

    // ── MED-71: SpanLineParser Wildcard (*.domain) & IP/Localhost Filtering ──

    [Theory]
    [InlineData("*.evil.example.com", "evil.example.com")]
    [InlineData("*.*.sub.evil.example.com", "sub.evil.example.com")]
    [InlineData("*.www.blocked.org", "blocked.org")]
    [InlineData("||*.adtrack.net^", "adtrack.net")]
    [InlineData("address=/*.dnsmasq-wild.net/0.0.0.0", "dnsmasq-wild.net")]
    [InlineData("0.0.0.0 *.host-wild.org", "host-wild.org")]
    [InlineData("plain.valid.example", "plain.valid.example")]
    public void Med71_SpanLineParser_StripsWildcardPrefixes(string line, string expectedDomain)
    {
        var set = DomainDedupSet.Create();
        var parser = new SpanLineParser(set);
        var seq = new ReadOnlySequence<byte>(Encoding.UTF8.GetBytes(line + "\n"));
        parser.Consume(ref seq);
        parser.FlushTail();

        Assert.Contains(expectedDomain, set.Domains);
    }

    [Theory]
    [InlineData("0.0.0.0 0.0.0.0")]
    [InlineData("127.0.0.1 127.0.0.1")]
    [InlineData("127.0.0.1 localhost")]
    [InlineData("127.0.0.1 localhost.localdomain")]
    [InlineData("0.0.0.0 localhost.localdomain")]
    [InlineData("::1 ip6-localhost")]
    [InlineData("::1 ip6-loopback")]
    [InlineData("192.168.1.1")]
    [InlineData("203.0.113.5")]
    [InlineData("foo.localhost")]
    [InlineData("foo.localdomain")]
    [InlineData("localdomain")]
    public void Med71_SpanLineParser_RejectsIpLiteralsAndLocalhostAliases(string line)
    {
        var set = DomainDedupSet.Create();
        var parser = new SpanLineParser(set);
        var seq = new ReadOnlySequence<byte>(Encoding.UTF8.GetBytes(line + "\n"));
        parser.Consume(ref seq);
        parser.FlushTail();

        Assert.Empty(set.Domains);
    }

    [Fact]
    public void Med71_SpanLineParser_StevenBlackMixedLines_KeepsOnlyRealDomains()
    {
        string input = string.Join('\n',
        [
            "127.0.0.1 localhost",
            "127.0.0.1 localhost.localdomain",
            "0.0.0.0 0.0.0.0",
            "0.0.0.0 bad1.example.com bad2.example.com",
            "*.wild.example.com",
            "0.0.0.0 localhost.localdomain good-block.example.org"
        ]) + "\n";

        var set = DomainDedupSet.Create();
        var parser = new SpanLineParser(set);
        var seq = new ReadOnlySequence<byte>(Encoding.UTF8.GetBytes(input));
        parser.Consume(ref seq);
        parser.FlushTail();

        Assert.Equal(4, set.Count);
        Assert.Contains("bad1.example.com", set.Domains);
        Assert.Contains("bad2.example.com", set.Domains);
        Assert.Contains("wild.example.com", set.Domains);
        Assert.Contains("good-block.example.org", set.Domains);
    }
}
