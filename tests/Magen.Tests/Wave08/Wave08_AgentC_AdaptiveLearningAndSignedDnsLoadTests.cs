using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Magen.Shared;
using Magen.FastPath;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.Wave08;

/// <summary>
/// Wave 08 Track C (SCR-20261222-08):
/// - HIGH-50: DnsAdaptiveLearningEngine & DnsFeedbackCache must NEVER treat RemoveNode / BlurNode as Allow.
/// - HIGH-52: DnsEd25519Verifier & DnsSourceFetcher single-pass bounded read + IncrementalHash + gzip-bomb LimitedStream cap.
/// </summary>
public sealed class Wave08_AgentC_AdaptiveLearningAndSignedDnsLoadTests : IDisposable
{
    private readonly string _tempDir;

    public Wave08_AgentC_AdaptiveLearningAndSignedDnsLoadTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "magen_w08_agentc_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch { /* best effort */ }
    }

    // =========================================================================
    // Pure-C# RFC 8032 Ed25519 Signer Helper (deterministic, zero third-party deps)
    // Used strictly in tests to generate genuine Ed25519 keypairs & signatures
    // verified by DnsEd25519Verifier.
    // =========================================================================
    private static class TestEd25519Signer
    {
        private static readonly BigInteger P = (BigInteger.One << 255) - 19;
        private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        private static readonly BigInteger D = Mod(new BigInteger(-121665) * ModInv(121666, P), P);
        private static readonly BigInteger By = Mod(4 * ModInv(5, P), P);
        private static readonly BigInteger Bx = RecoverX(By);

        public static (byte[] Seed32, byte[] PublicKey32) GenerateKeyPair(byte seedByte)
        {
            var seed = new byte[32];
            for (int i = 0; i < 32; i++)
                seed[i] = (byte)(seedByte ^ (i * 17 + 3));

            byte[] h = SHA512.HashData(seed);
            ClampScalar(h);
            BigInteger a = FromLittleEndianUnsigned(h.AsSpan(0, 32));
            var (ax, ay) = ScalarMul(a, Bx, By);
            return (seed, EncodePoint(ax, ay));
        }

        public static byte[] Sign(ReadOnlySpan<byte> message, byte[] seed32, byte[] publicKey32)
        {
            byte[] h = SHA512.HashData(seed32);
            ClampScalar(h);
            BigInteger a = FromLittleEndianUnsigned(h.AsSpan(0, 32));

            byte[] rHash;
            using (var inc = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
            {
                inc.AppendData(h.AsSpan(32, 32));
                inc.AppendData(message);
                rHash = inc.GetHashAndReset();
            }
            BigInteger r = Mod(FromLittleEndianUnsigned(rHash), L);
            var (rx, ry) = ScalarMul(r, Bx, By);
            byte[] rEnc = EncodePoint(rx, ry);

            byte[] kHash;
            using (var inc = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
            {
                inc.AppendData(rEnc);
                inc.AppendData(publicKey32);
                inc.AppendData(message);
                kHash = inc.GetHashAndReset();
            }
            BigInteger k = Mod(FromLittleEndianUnsigned(kHash), L);
            BigInteger s = Mod(r + k * a, L);
            byte[] sEnc = ToLittleEndian32(s);

            var sig = new byte[64];
            Buffer.BlockCopy(rEnc, 0, sig, 0, 32);
            Buffer.BlockCopy(sEnc, 0, sig, 32, 32);
            return sig;
        }

        private static void ClampScalar(byte[] h)
        {
            h[0] &= 248;
            h[31] &= 127;
            h[31] |= 64;
        }

        private static BigInteger Mod(BigInteger x, BigInteger m)
        {
            var r = x % m;
            return r < 0 ? r + m : r;
        }

        private static BigInteger ModInv(BigInteger x, BigInteger m) => BigInteger.ModPow(Mod(x, m), m - 2, m);

        private static BigInteger RecoverX(BigInteger y)
        {
            BigInteger y2 = Mod(y * y, P);
            BigInteger u = Mod(y2 - 1, P);
            BigInteger v = Mod(D * y2 + 1, P);
            BigInteger x2 = Mod(u * ModInv(v, P), P);
            BigInteger x = BigInteger.ModPow(x2, (P + 3) / 8, P);
            if (Mod(x * x - x2, P) != 0)
            {
                BigInteger sqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
                x = Mod(x * sqrtM1, P);
            }
            if (!x.IsEven) x = P - x;
            return x;
        }

        private static (BigInteger X, BigInteger Y) PointAdd(BigInteger x1, BigInteger y1, BigInteger x2, BigInteger y2)
        {
            BigInteger x1y2 = Mod(x1 * y2, P);
            BigInteger y1x2 = Mod(y1 * x2, P);
            BigInteger y1y2 = Mod(y1 * y2, P);
            BigInteger x1x2 = Mod(x1 * x2, P);
            BigInteger dx1x2y1y2 = Mod(D * x1x2 % P * y1y2, P);
            BigInteger x3 = Mod((x1y2 + y1x2) * ModInv(1 + dx1x2y1y2, P), P);
            BigInteger y3 = Mod((y1y2 + x1x2) * ModInv(1 - dx1x2y1y2, P), P);
            return (x3, y3);
        }

        private static (BigInteger X, BigInteger Y) ScalarMul(BigInteger k, BigInteger px, BigInteger py)
        {
            BigInteger rx = 0, ry = 1;
            BigInteger qx = px, qy = py;
            while (k > 0)
            {
                if (!k.IsEven)
                    (rx, ry) = PointAdd(rx, ry, qx, qy);
                (qx, qy) = PointAdd(qx, qy, qx, qy);
                k >>= 1;
            }
            return (rx, ry);
        }

        private static byte[] EncodePoint(BigInteger x, BigInteger y)
        {
            byte[] enc = ToLittleEndian32(y);
            if (!x.IsEven) enc[31] |= 0x80;
            return enc;
        }

        private static BigInteger FromLittleEndianUnsigned(ReadOnlySpan<byte> bytes) =>
            new BigInteger(bytes, isUnsigned: true, isBigEndian: false);

        private static byte[] ToLittleEndian32(BigInteger val)
        {
            byte[] raw = val.ToByteArray(isUnsigned: true, isBigEndian: false);
            var res = new byte[32];
            Buffer.BlockCopy(raw, 0, res, 0, Math.Min(raw.Length, 32));
            return res;
        }
    }

    private static byte[] GzipBytes(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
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

    // =========================================================================
    // HIGH-50: RemoveNode / BlurNode MUST NEVER register as Allow
    // =========================================================================

    [Theory]
    [InlineData(ActionDirective.RemoveNode)]
    [InlineData(ActionDirective.BlurNode)]
    public void HIGH50_FeedbackCache_Report_PartialSanitization_NeverStoresAllow(ActionDirective directive)
    {
        var cache = new DnsFeedbackCache();
        cache.Report("partial.example.com", directive);
        Assert.False(cache.TryGet("partial.example.com", DateTime.UtcNow.Ticks, out _));
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode)]
    [InlineData(ActionDirective.BlurNode)]
    public void HIGH50_FeedbackCache_Report_PartialSanitization_EvictsStaleAllow(ActionDirective directive)
    {
        var cache = new DnsFeedbackCache();
        long now = DateTime.UtcNow.Ticks;
        cache.Report("was-clean.example.com", VerdictKind.Allow, now);
        Assert.True(cache.TryGet("was-clean.example.com", now, out var before));
        Assert.Equal(VerdictKind.Allow, before);

        cache.Report("was-clean.example.com", directive);
        Assert.False(cache.TryGet("was-clean.example.com", now, out _));
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode)]
    [InlineData(ActionDirective.BlurNode)]
    public void HIGH50_FeedbackCache_Report_PartialSanitization_DoesNotDowngradeExistingBlock(ActionDirective directive)
    {
        var cache = new DnsFeedbackCache();
        long now = DateTime.UtcNow.Ticks;
        cache.Report("blocked.example.com", VerdictKind.Block, now);
        cache.Report("blocked.example.com", directive);

        Assert.True(cache.TryGet("blocked.example.com", now, out var verdict));
        Assert.Equal(VerdictKind.Block, verdict);
    }

    [Fact]
    public void HIGH50_FeedbackCache_Report_AllowStillCachesAllow()
    {
        var cache = new DnsFeedbackCache();
        cache.Report("clean.example.com", ActionDirective.Allow);
        Assert.True(cache.TryGet("clean.example.com", DateTime.UtcNow.Ticks, out var verdict));
        Assert.Equal(VerdictKind.Allow, verdict);
    }

    [Fact]
    public void HIGH50_FeedbackCache_Report_BlockConnectionCachesBlock()
    {
        var cache = new DnsFeedbackCache();
        cache.Report("bad.example.com", ActionDirective.BlockConnection);
        Assert.True(cache.TryGet("bad.example.com", DateTime.UtcNow.Ticks, out var verdict));
        Assert.Equal(VerdictKind.Block, verdict);
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode, 1)]
    [InlineData(ActionDirective.RemoveNode, 50)]
    [InlineData(ActionDirective.RemoveNode, 100)]
    [InlineData(ActionDirective.BlurNode, 1)]
    [InlineData(ActionDirective.BlurNode, 50)]
    [InlineData(ActionDirective.BlurNode, 100)]
    public void HIGH50_AdaptiveEngine_RepeatedPartialSanitization_NeverPromotesClean(ActionDirective directive, int count)
    {
        var cache = new DnsFeedbackCache();
        var rep = new SiteReputationStore(() => 1_700_000_000u);
        var engine = new DnsAdaptiveLearningEngine(cache, reputationStore: rep);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        for (int i = 0; i < count; i++)
        {
            long ts = t0 + (i / 10) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict(
                "mixed-media.example.com",
                directive,
                confidence: 0.92,
                reason: "partial-sanitization",
                nowTicksOverride: ts,
                observedPath: $"/page/{i}");
        }

        Assert.Equal(0L, engine.CleanPromotions);
        Assert.False(cache.TryGet("mixed-media.example.com", t0 + TimeSpan.FromMinutes(1).Ticks, out var v) && v == VerdictKind.Allow);
        var snap = rep.GetReputation("mixed-media.example.com", "/");
        Assert.NotEqual(SiteReputationState.FastAllow, snap.State);
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode)]
    [InlineData(ActionDirective.BlurNode)]
    public void HIGH50_AdaptiveEngine_PartialSanitization_ResetsCleanStreakAndIncrementsRegressionDemotion(ActionDirective directive)
    {
        var cache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(cache);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        // Build 49 clean hits across 4 time windows (1 shy of quorum 50)
        for (int i = 0; i < 49; i++)
        {
            long ts = t0 + (i / 12) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("almost-clean.example.com", ActionDirective.Allow, 0.95, "clean", ts, $"/article/{i}");
        }
        Assert.Equal(0L, engine.CleanPromotions);

        // Single BlurNode / RemoveNode must reset clean streak and count as regression demotion
        engine.RecordDownstreamVerdict("almost-clean.example.com", directive, 0.90, "blurred-image", t0 + 5 * DnsAdaptiveLearningEngine.CleanTimeWindowTicks, "/article/49");
        Assert.Equal(1L, engine.RegressionDemotions);

        // One more Allow must NOT trigger promotion because streak was reset to 0!
        engine.RecordDownstreamVerdict("almost-clean.example.com", ActionDirective.Allow, 0.95, "clean", t0 + 6 * DnsAdaptiveLearningEngine.CleanTimeWindowTicks, "/article/50");
        Assert.Equal(0L, engine.CleanPromotions);
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode)]
    [InlineData(ActionDirective.BlurNode)]
    public void HIGH50_AdaptiveEngine_PartialSanitization_DemotesAlreadyPromotedCleanDomain(ActionDirective directive)
    {
        var cache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(cache);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        // Reach CleanPromotionQuorum (50) across 4 time windows & 50 distinct paths
        for (int i = 0; i < DnsAdaptiveLearningEngine.CleanPromotionQuorum; i++)
        {
            long ts = t0 + (i / 10) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("promoted.example.com", ActionDirective.Allow, 0.98, "clean", ts, $"/doc/{i}");
        }
        Assert.Equal(1L, engine.CleanPromotions);

        // Manually seed Allow in feedback cache as well
        cache.Report("promoted.example.com", VerdictKind.Allow, t0);
        Assert.True(cache.TryGet("promoted.example.com", t0, out var before) && before == VerdictKind.Allow);

        // Now a BlurNode / RemoveNode arrives -> must demote and evict stale Allow
        engine.RecordDownstreamVerdict("promoted.example.com", directive, 0.88, "img-blur", t0 + 10 * DnsAdaptiveLearningEngine.CleanTimeWindowTicks, "/doc/bad");
        Assert.True(engine.RegressionDemotions >= 1);
        Assert.False(cache.TryGet("promoted.example.com", t0 + 10 * DnsAdaptiveLearningEngine.CleanTimeWindowTicks, out _));
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode)]
    [InlineData(ActionDirective.BlurNode)]
    public void HIGH50_AdaptiveEngine_PartialSanitization_DoesNotEraseExistingBlock(ActionDirective directive)
    {
        var cache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(cache);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        // First trigger a Block
        engine.RecordDownstreamVerdict("blocked-host.example.com", ActionDirective.BlockConnection, 0.99, "bad", t0, "/a");
        engine.RecordDownstreamVerdict("blocked-host.example.com", ActionDirective.BlockConnection, 0.99, "bad", t0 + 1, "/b");
        Assert.True(cache.TryGet("blocked-host.example.com", t0 + 2, out var b1));
        Assert.Equal(VerdictKind.Block, b1);

        // Partial sanitization must NOT erase or downgrade the Block
        engine.RecordDownstreamVerdict("blocked-host.example.com", directive, 0.85, "blur", t0 + 3, "/c");
        Assert.True(cache.TryGet("blocked-host.example.com", t0 + 4, out var b2));
        Assert.Equal(VerdictKind.Block, b2);
    }

    [Fact]
    public void HIGH50_AdaptiveEngine_PureAllow_PromotesAfterQuorumAndTimeWindows()
    {
        var cache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(cache);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        for (int i = 0; i < DnsAdaptiveLearningEngine.CleanPromotionQuorum; i++)
        {
            long ts = t0 + (i / 10) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("pure-clean.example.com", ActionDirective.Allow, 0.99, "clean", ts, $"/item/{i}");
        }

        Assert.Equal(1L, engine.CleanPromotions);
        Assert.Equal(0L, engine.RegressionDemotions);
    }

    [Theory]
    [InlineData("/styles/main.css")]
    [InlineData("/scripts/app.js")]
    [InlineData("/favicon.ico")]
    [InlineData("/fonts/rubik.woff2")]
    [InlineData("/assets/logo.svg")]
    public void HIGH50_AdaptiveEngine_StaticAssetPath_IgnoredForCleanPromotion(string staticPath)
    {
        var cache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(cache);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        for (int i = 0; i < 60; i++)
        {
            long ts = t0 + (i / 10) * DnsAdaptiveLearningEngine.CleanTimeWindowTicks;
            engine.RecordDownstreamVerdict("cdn-only.example.com", ActionDirective.Allow, 0.99, "clean", ts, staticPath);
        }

        Assert.Equal(0L, engine.CleanPromotions);
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode, "/styles/main.css")]
    [InlineData(ActionDirective.BlurNode, "/img/photo.jpg")]
    [InlineData(ActionDirective.RemoveNode, "/feed/post-1")]
    [InlineData(ActionDirective.BlurNode, null)]
    [InlineData(ActionDirective.RemoveNode, "")]
    public void HIGH50_AdaptiveEngine_PartialSanitization_RecordsNegativeReputationRegardlessOfPath(ActionDirective directive, string? path)
    {
        var cache = new DnsFeedbackCache();
        var rep = new SiteReputationStore(() => 1_700_000_000u);
        var engine = new DnsAdaptiveLearningEngine(cache, reputationStore: rep);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        engine.RecordDownstreamVerdict("news.example.com", directive, 0.90, "partial", t0, path);
        var snap = rep.GetReputation("news.example.com", "/");
        Assert.True(snap.BetaUnsafe > Constants.ReputationPriorBeta);
        Assert.NotEqual(SiteReputationState.FastAllow, snap.State);
    }

    [Theory]
    [InlineData(ActionDirective.BlockConnection)]
    public void HIGH50_AdaptiveEngine_HardBlockDirectives_PromoteToBlock(ActionDirective directive)
    {
        var cache = new DnsFeedbackCache();
        var dynLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0)));
        var engine = new DnsAdaptiveLearningEngine(cache, dynamicLists: dynLists);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        engine.RecordDownstreamVerdict("hard-block.example.com", directive, 0.95, "blocked", t0, "/p1");
        engine.RecordDownstreamVerdict("hard-block.example.com", directive, 0.95, "blocked", t0 + DnsAdaptiveLearningEngine.CleanTimeWindowTicks, "/p2");

        Assert.True(engine.BlockPromotions >= 1);
        Assert.True(cache.TryGet("hard-block.example.com", t0 + DnsAdaptiveLearningEngine.CleanTimeWindowTicks + 1, out var v));
        Assert.Equal(VerdictKind.Block, v);
    }

    // =========================================================================
    // HIGH-52: Ed25519 IncrementalHash + Bounded Single-Pass Read + Gzip Bomb Cap
    // =========================================================================

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(64)]
    [InlineData(1024)]
    [InlineData(65536)]
    [InlineData(262144)]
    public void HIGH52_Ed25519_IncrementalHash_VerifiesValidSignaturesAcrossPayloadSizes(int length)
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x42);
        var msg = new byte[length];
        for (int i = 0; i < length; i++) msg[i] = (byte)((i * 31 + 7) & 0xFF);
        var sig = TestEd25519Signer.Sign(msg, seed, pub);

        Assert.True(DnsEd25519Verifier.Verify(msg, sig, pub));

        if (length > 0)
        {
            msg[length / 2] ^= 0x01;
            Assert.False(DnsEd25519Verifier.Verify(msg, sig, pub));
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(31)]
    [InlineData(32)]
    [InlineData(63)]
    public void HIGH52_Ed25519_FlippedSignatureBit_AlwaysRejected(int bitByteIndex)
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x55);
        byte[] msg = Encoding.UTF8.GetBytes("magen-v3.7.3-wave08-signed-dns-payload");
        byte[] sig = TestEd25519Signer.Sign(msg, seed, pub);

        Assert.True(DnsEd25519Verifier.Verify(msg, sig, pub));
        sig[bitByteIndex] ^= 0x80;
        Assert.False(DnsEd25519Verifier.Verify(msg, sig, pub));
    }

    [Fact]
    public void HIGH52_Ed25519_SmallOrderPublicKey_Rejected()
    {
        byte[] identityKey = new byte[32];
        identityKey[0] = 1; // y = 1, x = 0 (identity element)
        byte[] sig = new byte[64];
        Assert.False(DnsEd25519Verifier.Verify("test"u8, sig, identityKey));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(63)]
    [InlineData(65)]
    public void HIGH52_Ed25519_InvalidSignatureLength_Rejected(int sigLen)
    {
        var (_, pub) = TestEd25519Signer.GenerateKeyPair(0x11);
        Assert.False(DnsEd25519Verifier.Verify("hello"u8, new byte[sigLen], pub));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    public void HIGH52_Ed25519_InvalidPublicKeyLength_Rejected(int keyLen)
    {
        Assert.False(DnsEd25519Verifier.Verify("hello"u8, new byte[64], new byte[keyLen]));
    }

    [Fact]
    public void HIGH52_TryReadAndVerifyFile_ValidFile_ReturnsVerifiedBytesSinglePass()
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x77);
        byte[] payload = Encoding.UTF8.GetBytes("bad1.example.com\t1\nbad2.example.com\t2\n");
        byte[] sig = TestEd25519Signer.Sign(payload, seed, pub);

        string dataPath = Path.Combine(_tempDir, "valid.tsv");
        string sigPath = dataPath + ".sig";
        File.WriteAllBytes(dataPath, payload);
        File.WriteAllBytes(sigPath, sig);

        bool ok = DnsEd25519Verifier.TryReadAndVerifyFile(dataPath, out byte[] verified, sigPath, pub, maxBytes: 1024);
        Assert.True(ok);
        Assert.Equal(payload, verified);
    }

    [Theory]
    [InlineData(10, 11)]
    [InlineData(64, 65)]
    [InlineData(1024, 2048)]
    [InlineData(4096, 4097)]
    public void HIGH52_TryReadAndVerifyFile_ExceedsMaxBytes_RejectedFailClosed(long maxBytes, int actualLen)
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x78);
        var payload = new byte[actualLen];
        Array.Fill(payload, (byte)'A');
        byte[] sig = TestEd25519Signer.Sign(payload, seed, pub);

        string dataPath = Path.Combine(_tempDir, $"oversize_{actualLen}.bin");
        File.WriteAllBytes(dataPath, payload);
        File.WriteAllBytes(dataPath + ".sig", sig);

        bool ok = DnsEd25519Verifier.TryReadAndVerifyFile(dataPath, out byte[] verified, dataPath + ".sig", pub, maxBytes: maxBytes);
        Assert.False(ok);
        Assert.Empty(verified);
    }

    [Fact]
    public void HIGH52_TryReadAndVerifyFile_MissingSigFile_Rejected()
    {
        var (_, pub) = TestEd25519Signer.GenerateKeyPair(0x79);
        string dataPath = Path.Combine(_tempDir, "nosig.bin");
        File.WriteAllBytes(dataPath, "data"u8.ToArray());

        Assert.False(DnsEd25519Verifier.TryReadAndVerifyFile(dataPath, out var verified, null, pub));
        Assert.Empty(verified);
    }

    [Fact]
    public void HIGH52_TryReadAndVerifyFile_WrongKey_Rejected()
    {
        var (seed1, pub1) = TestEd25519Signer.GenerateKeyPair(0x81);
        var (_, pub2) = TestEd25519Signer.GenerateKeyPair(0x82);
        byte[] payload = "signed-by-key1"u8.ToArray();
        byte[] sig = TestEd25519Signer.Sign(payload, seed1, pub1);

        string dataPath = Path.Combine(_tempDir, "wrongkey.bin");
        File.WriteAllBytes(dataPath, payload);
        File.WriteAllBytes(dataPath + ".sig", sig);

        Assert.False(DnsEd25519Verifier.TryReadAndVerifyFile(dataPath, out var verified, null, pub2));
        Assert.Empty(verified);
    }

    [Fact]
    public void HIGH52_TryReadBoundedFile_ExactLimit_Succeeds()
    {
        string path = Path.Combine(_tempDir, "exact.bin");
        byte[] data = new byte[512];
        Array.Fill(data, (byte)0x5A);
        File.WriteAllBytes(path, data);

        Assert.True(DnsEd25519Verifier.TryReadBoundedFile(path, 512, out byte[] read));
        Assert.Equal(data, read);
    }

    [Fact]
    public void HIGH52_TryReadBoundedFile_OneByteOverLimit_Fails()
    {
        string path = Path.Combine(_tempDir, "over1.bin");
        File.WriteAllBytes(path, new byte[513]);

        Assert.False(DnsEd25519Verifier.TryReadBoundedFile(path, 512, out byte[] read));
        Assert.Empty(read);
    }

    [Fact]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_ValidSignedFile_LoadsAllDomains()
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x90);
        string tsv = "# header comment\nadult1.example.com\t1\ngambling1.example.com\t4\nsocial1.example.com\t16\n";
        byte[] gz = GzipBytes(Encoding.UTF8.GetBytes(tsv));
        byte[] sig = TestEd25519Signer.Sign(gz, seed, pub);

        string path = Path.Combine(_tempDir, "valid-cat.tsv.gz");
        File.WriteAllBytes(path, gz);
        File.WriteAllBytes(path + ".sig", sig);

        using var fetcher = CreateFetcher(out var catProvider);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            path,
            TestContext.Current.CancellationToken,
            requireSignature: true,
            publicKeyOverride32: pub);

        Assert.Equal(3, count);
        Assert.Equal(3, catProvider.Current.Count);
        Assert.True(catProvider.Current.TryGetExact("adult1.example.com", out var c1) && c1 != DnsCategory.None);
        Assert.True(catProvider.Current.TryGetExact("gambling1.example.com", out var c2) && c2 != DnsCategory.None);
    }

    [Theory]
    [InlineData(1024, 512 * 1024)]
    [InlineData(4096, 1024 * 1024)]
    [InlineData(16384, 2 * 1024 * 1024)]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_SignedGzipBomb_RejectedFailClosedByLimitedStream(
        long maxDecompressedBytes,
        int bombUncompressedBytes)
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x91);

        // Construct a highly compressible signed gzip bomb: repeated valid TSV lines
        var sb = new StringBuilder(bombUncompressedBytes + 128);
        int idx = 0;
        while (sb.Length < bombUncompressedBytes)
        {
            sb.Append("bomb").Append(idx++).Append(".example.com\t1\n");
        }
        byte[] gzBomb = GzipBytes(Encoding.UTF8.GetBytes(sb.ToString()));
        // Compressed size is tiny (well under maxCompressedBytes), but decompressed explodes!
        Assert.True(gzBomb.Length < bombUncompressedBytes / 5);

        byte[] sig = TestEd25519Signer.Sign(gzBomb, seed, pub);
        string path = Path.Combine(_tempDir, $"bomb_{maxDecompressedBytes}.tsv.gz");
        File.WriteAllBytes(path, gzBomb);
        File.WriteAllBytes(path + ".sig", sig);

        using var fetcher = CreateFetcher(out var catProvider);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            path,
            TestContext.Current.CancellationToken,
            requireSignature: true,
            publicKeyOverride32: pub,
            maxCompressedBytes: 1024 * 1024,
            maxDecompressedBytes: maxDecompressedBytes);

        // Must fail closed: 0 domains loaded, provider NOT swapped with partial bomb data
        Assert.Equal(0, count);
        Assert.Equal(0, catProvider.Current.Count);
    }

    [Fact]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_UnsignedGzipBomb_RejectedFailClosed()
    {
        var sb = new StringBuilder(200_000);
        for (int i = 0; i < 8000; i++)
            sb.Append("ubomb").Append(i).Append(".example.com\t1\n");
        byte[] gzBomb = GzipBytes(Encoding.UTF8.GetBytes(sb.ToString()));

        string path = Path.Combine(_tempDir, "unsigned-bomb.tsv.gz");
        File.WriteAllBytes(path, gzBomb);

        using var fetcher = CreateFetcher(out var catProvider);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            path,
            TestContext.Current.CancellationToken,
            requireSignature: false,
            maxDecompressedBytes: 2048);

        Assert.Equal(0, count);
        Assert.Equal(0, catProvider.Current.Count);
    }

    [Fact]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_CorruptSignedGzip_RejectedFailClosed()
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x92);
        byte[] corrupt = new byte[] { 0x1F, 0x8B, 0x08, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 };
        byte[] sig = TestEd25519Signer.Sign(corrupt, seed, pub);

        string path = Path.Combine(_tempDir, "corrupt.tsv.gz");
        File.WriteAllBytes(path, corrupt);
        File.WriteAllBytes(path + ".sig", sig);

        using var fetcher = CreateFetcher(out var catProvider);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            path,
            TestContext.Current.CancellationToken,
            requireSignature: true,
            publicKeyOverride32: pub);

        Assert.Equal(0, count);
        Assert.Equal(0, catProvider.Current.Count);
    }

    [Fact]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_TamperedSignature_RejectedFailClosed()
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x93);
        byte[] gz = GzipBytes(Encoding.UTF8.GetBytes("evil.example.com\t1\n"));
        byte[] sig = TestEd25519Signer.Sign(gz, seed, pub);
        sig[10] ^= 0xFF;

        string path = Path.Combine(_tempDir, "tampered.tsv.gz");
        File.WriteAllBytes(path, gz);
        File.WriteAllBytes(path + ".sig", sig);

        using var fetcher = CreateFetcher(out var catProvider);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            path,
            TestContext.Current.CancellationToken,
            requireSignature: true,
            publicKeyOverride32: pub);

        Assert.Equal(0, count);
        Assert.Equal(0, catProvider.Current.Count);
    }

    [Fact]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_ExceedsMaxCompressedBytes_Rejected()
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x94);
        byte[] gz = GzipBytes(Encoding.UTF8.GetBytes("domain-a.example.com\t1\ndomain-b.example.com\t1\n"));
        byte[] sig = TestEd25519Signer.Sign(gz, seed, pub);

        string path = Path.Combine(_tempDir, "too-big-gz.tsv.gz");
        File.WriteAllBytes(path, gz);
        File.WriteAllBytes(path + ".sig", sig);

        using var fetcher = CreateFetcher(out var catProvider);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            path,
            TestContext.Current.CancellationToken,
            requireSignature: true,
            publicKeyOverride32: pub,
            maxCompressedBytes: 10);

        Assert.Equal(0, count);
        Assert.Equal(0, catProvider.Current.Count);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(10)]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_MaxDomainsCap_EnforcedStrictly(int maxDomains)
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x95);
        var sb = new StringBuilder();
        for (int i = 0; i < 25; i++)
            sb.Append($"d{i}.example.com\t1\n");
        byte[] gz = GzipBytes(Encoding.UTF8.GetBytes(sb.ToString()));
        byte[] sig = TestEd25519Signer.Sign(gz, seed, pub);

        string path = Path.Combine(_tempDir, $"capped_{maxDomains}.tsv.gz");
        File.WriteAllBytes(path, gz);
        File.WriteAllBytes(path + ".sig", sig);

        using var fetcher = CreateFetcher(out var catProvider);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            path,
            TestContext.Current.CancellationToken,
            requireSignature: true,
            publicKeyOverride32: pub,
            maxDomains: maxDomains);

        // SCR-20261222-08 Round-2 (FINDING-R4): Exceeding maxDomains fails closed (returns 0, never swaps partial index).
        Assert.Equal(0, count);
        Assert.Equal(0, catProvider.Current.Count);
    }

    [Fact]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_MalformedLinesSkipped_ValidLinesLoaded()
    {
        var (seed, pub) = TestEd25519Signer.GenerateKeyPair(0x96);
        string tsv = "no-tab-line\n\t1\nbad.example.com\tnotanumber\nvalid.example.com\t1\nzero.example.com\t0\n";
        byte[] gz = GzipBytes(Encoding.UTF8.GetBytes(tsv));
        byte[] sig = TestEd25519Signer.Sign(gz, seed, pub);

        string path = Path.Combine(_tempDir, "malformed-mix.tsv.gz");
        File.WriteAllBytes(path, gz);
        File.WriteAllBytes(path + ".sig", sig);

        using var fetcher = CreateFetcher(out var catProvider);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            path,
            TestContext.Current.CancellationToken,
            requireSignature: true,
            publicKeyOverride32: pub);

        Assert.Equal(1, count);
        Assert.True(catProvider.Current.TryGetExact("valid.example.com", out var cv) && cv != DnsCategory.None);
    }

    [Fact]
    public async Task HIGH52_LoadCategorizedTsvGzAsync_MissingFile_ReturnsZero()
    {
        using var fetcher = CreateFetcher(out _);
        int count = await fetcher.LoadCategorizedTsvGzAsync(
            Path.Combine(_tempDir, "does-not-exist.tsv.gz"),
            TestContext.Current.CancellationToken,
            requireSignature: true);
        Assert.Equal(0, count);
    }

    [Fact]
    public void HIGH52_TryParsePublicKeyPem_ValidSpkiPem_Succeeds()
    {
        var (_, pub) = TestEd25519Signer.GenerateKeyPair(0x99);
        byte[] spkiPrefix = { 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00 };
        var der = new byte[spkiPrefix.Length + 32];
        Buffer.BlockCopy(spkiPrefix, 0, der, 0, spkiPrefix.Length);
        Buffer.BlockCopy(pub, 0, der, spkiPrefix.Length, 32);
        string pem = "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String(der) + "\n-----END PUBLIC KEY-----\n";

        Assert.True(DnsEd25519Verifier.TryParsePublicKeyPem(pem, out byte[] parsed));
        Assert.Equal(pub, parsed);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-base64!!!")]
    [InlineData("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")]
    public void HIGH52_TryParsePublicKeyPem_InvalidInput_Fails(string badPem)
    {
        Assert.False(DnsEd25519Verifier.TryParsePublicKeyPem(badPem, out _));
    }

    [Theory]
    [InlineData(16)]
    [InlineData(64)]
    [InlineData(256)]
    [InlineData(1024)]
    public async Task HIGH52_LimitedStream_ThrowsIOExceptionImmediatelyOverLimit(long limit)
    {
        byte[] data = new byte[limit + 128];
        using var ms = new MemoryStream(data);
        await using var limited = new LimitedStream(ms, limit);
        var buf = new byte[limit + 64];

        await Assert.ThrowsAsync<IOException>(async () =>
        {
            while (await limited.ReadAsync(buf, TestContext.Current.CancellationToken) > 0) { }
        });
    }

    [Theory]
    [InlineData("amazonaws.com", true)]
    [InlineData("s3.eu-central-1.amazonaws.com", true)]
    [InlineData("github.io", true)]
    [InlineData("user.github.io", true)]
    [InlineData("pages.dev", true)]
    [InlineData("co.il", true)]
    [InlineData("example-private-corp.com", false)]
    [InlineData("yeshiva.org.il", false)]
    public void HIGH50_AdaptiveEngine_SharedHostingAndPublicSuffixGuard(string domain, bool expected)
    {
        Assert.Equal(expected, DnsAdaptiveLearningEngine.IsSharedHostingOrPublicSuffix(domain));
    }

    [Fact]
    public void HIGH50_AdaptiveEngine_ParentEscalation_BlockedOnSharedHosting()
    {
        var cache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(cache);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        for (int sub = 0; sub < 5; sub++)
        {
            string host = $"bad{sub}.github.io";
            engine.RecordDownstreamVerdict(host, ActionDirective.BlockConnection, 0.99, "bad", t0, "/a");
            engine.RecordDownstreamVerdict(host, ActionDirective.BlockConnection, 0.99, "bad", t0 + DnsAdaptiveLearningEngine.CleanTimeWindowTicks, "/b");
        }

        Assert.Equal(0L, engine.ParentEscalations);
    }

    [Fact]
    public void HIGH50_AdaptiveEngine_ParentEscalation_TriggersOnDedicatedDomain()
    {
        var cache = new DnsFeedbackCache();
        var dynLists = new DynamicListStore(new ResourceGovernor(IntensityProfile.FromIntensity(50.0)));
        var engine = new DnsAdaptiveLearningEngine(cache, dynamicLists: dynLists);
        long t0 = new DateTime(2026, 12, 22, 10, 0, 0, DateTimeKind.Utc).Ticks;

        for (int sub = 0; sub < DnsAdaptiveLearningEngine.ParentEscalationSubdomainQuorum; sub++)
        {
            string host = $"s{sub}.badnetwork.example";
            engine.RecordDownstreamVerdict(host, ActionDirective.BlockConnection, 0.99, "bad", t0, "/a");
            engine.RecordDownstreamVerdict(host, ActionDirective.BlockConnection, 0.99, "bad", t0 + DnsAdaptiveLearningEngine.CleanTimeWindowTicks, "/b");
        }

        Assert.True(engine.ParentEscalations >= 1);
    }

    [Fact]
    public void HIGH50_FeedbackCache_AdvancePolicyEpoch_ClearsStaleEntries()
    {
        var cache = new DnsFeedbackCache();
        long now = DateTime.UtcNow.Ticks;
        cache.Report("cached.example.com", VerdictKind.Allow, now);
        Assert.Equal(1, cache.Count);

        cache.AdvancePolicyEpoch(2u);
        Assert.Equal(2u, cache.PolicyEpoch);
        Assert.Equal(0, cache.Count);
        Assert.False(cache.TryGet("cached.example.com", now, out _));
    }

    [Theory]
    [InlineData(ActionDirective.RemoveNode, 0.1)]
    [InlineData(ActionDirective.RemoveNode, 0.5)]
    [InlineData(ActionDirective.RemoveNode, 0.99)]
    [InlineData(ActionDirective.BlurNode, 0.1)]
    [InlineData(ActionDirective.BlurNode, 0.5)]
    [InlineData(ActionDirective.BlurNode, 0.99)]
    public void HIGH50_AdaptiveEngine_PartialSanitization_AllConfidences_NeverCachesAllow(ActionDirective directive, double conf)
    {
        var cache = new DnsFeedbackCache();
        var engine = new DnsAdaptiveLearningEngine(cache);
        long t0 = DateTime.UtcNow.Ticks;
        engine.RecordDownstreamVerdict("conf-test.example.com", directive, conf, "partial", t0, "/page");
        Assert.False(cache.TryGet("conf-test.example.com", t0, out var v) && v == VerdictKind.Allow);
    }

    [Fact]
    public void HIGH52_Ed25519_DefaultMaxSignedFileBytes_Is128MiB()
    {
        Assert.Equal(128L * 1024 * 1024, DnsEd25519Verifier.DefaultMaxSignedFileBytes);
    }
}
