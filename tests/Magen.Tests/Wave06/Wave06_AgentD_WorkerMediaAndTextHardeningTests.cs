extern alias aiworker;

namespace Magen.Tests.Wave06;

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;
using CanonicalMediaDecoder = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;
using CanonicalTextEngine = aiworker::Magen.AI.Worker.MagenV34CanonicalTextEngine;
using MagenMediaFormat = aiworker::Magen.AI.Worker.MagenMediaFormat;
using MdicV32Reader = aiworker::Magen.AI.Worker.MagenV34MdicV32Reader;
using SafeImageDecoder = aiworker::Magen.AI.Worker.SafeImageDecoder;

/// <summary>
/// Wave 06 (SCR-20261222-06) Agent D — AI Worker Vision/Media/Text/MDIC Hardening Tests:
/// Covers HIGH-44 (GIF/WebP RequiredFrame compositing chain validation &amp; animation bomb budgets),
/// HIGH-45 (surrogate-safe FormKC, 100% Cyrillic/Greek homoglyph folding, surrogate-safe ExtractMultiWindowBatch),
/// HIGH-46 (removed hardcoded default passphrase, LoadVerified Ed25519+SHA-256, encLen overflow guard,
/// authenticated v3.3 HMAC-SHA256 envelope, word-boundary allowlist),
/// HIGH-47 (full-stream SVG detection past 8KB+ comment padding, hardened XmlReader XXE/SSRF/active-content blocking,
/// fail-closed on embedded base64 &gt; 2MB).
/// </summary>
public sealed class Wave06_AgentD_WorkerMediaAndTextHardeningTests
{
    private static CanonicalTextEngine CreateTestCanonicalEngine()
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06d_canon_{Guid.NewGuid():N}.json");
        try
        {
            string json = """
            {
              "homoglyph_map": {
                "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
                "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0455": "s",
                "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v"
              },
              "leet_map": { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t" },
              "translit_he_en": { "\u05e4\u05d5\u05e8\u05e0\u05d5": "porn" },
              "collocation_rules": []
            }
            """;
            File.WriteAllText(tmp, json, Encoding.UTF8);
            return new CanonicalTextEngine(tmp);
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    // =========================================================================
    // HIGH-44: SafeImageDecoder Animation Compositing Chain & Bomb Budgets
    // =========================================================================

    [Fact]
    public void W06D_001_CompositingChain_IndependentKeyframe_ReturnsSingleFrame()
    {
        int[] req = { -1, -1, -1 };
        Assert.True(SafeImageDecoder.TryBuildCompositingChain(req, 2, 256, out var chain, out var err));
        Assert.Equal(string.Empty, err);
        Assert.Equal(new[] { 2 }, chain);
    }

    [Fact]
    public void W06D_002_CompositingChain_DeltaSequence_OrdersRootToTarget()
    {
        int[] req = { -1, 0, 1, 2, 3 };
        Assert.True(SafeImageDecoder.TryBuildCompositingChain(req, 4, 256, out var chain, out _));
        Assert.Equal(new[] { 0, 1, 2, 3, 4 }, chain);
    }

    [Fact]
    public void W06D_003_CompositingChain_PartialResetKeyframe_StopsAtKeyframe()
    {
        int[] req = { -1, 0, -1, 2, 3 };
        Assert.True(SafeImageDecoder.TryBuildCompositingChain(req, 4, 256, out var chain, out _));
        Assert.Equal(new[] { 2, 3, 4 }, chain);
    }

    [Theory]
    [InlineData(new[] { 0 }, 0)]           // self-reference
    [InlineData(new[] { -1, 2, 1 }, 2)]    // cycle / forward reference
    [InlineData(new[] { -1, 5, 0 }, 1)]    // out-of-range forward reference
    [InlineData(new[] { -2 }, 0)]          // invalid negative < -1
    [InlineData(new[] { -1, 0 }, -1)]      // invalid target < 0
    [InlineData(new[] { -1, 0 }, 5)]       // invalid target >= length
    public void W06D_004_CompositingChain_RejectsMalformedCyclesAndOutOfRange(int[] req, int target)
    {
        Assert.False(SafeImageDecoder.TryBuildCompositingChain(req, target, 256, out _, out var err));
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Fact]
    public void W06D_005_CompositingChain_RejectsExcessiveDepthOverCap()
    {
        int[] req = new int[300];
        req[0] = -1;
        for (int i = 1; i < req.Length; i++) req[i] = i - 1;

        Assert.False(SafeImageDecoder.TryBuildCompositingChain(req, 299, 256, out _, out var err));
        Assert.Contains("cap", err, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(0, 100, 1, 1)]
    [InlineData(100, -5, 1, 1)]
    [InlineData(9000, 100, 1, 1)]            // > MaxImageDimensionPx (8192)
    [InlineData(6000, 6000, 1, 1)]           // 36M > MaxImagePixels (30M)
    [InlineData(100, 100, 3000, 4)]          // > MaxAnimationTotalFrames (2048)
    [InlineData(100, 100, 300, 260)]         // > MaxAnimationCompositingSteps (256)
    [InlineData(4000, 4000, 20, 10)]         // 160M > MaxAnimationCompositePixelBudget (120M)
    public void W06D_006_AnimationBudget_RejectsDecompressionAndFrameBombs(
        int w, int h, int frames, int steps)
    {
        Assert.False(SafeImageDecoder.IsWithinAnimationBudget(w, h, frames, steps, out var err));
        Assert.False(string.IsNullOrWhiteSpace(err));
    }

    [Theory]
    [InlineData(128, 128, 1, 1)]
    [InlineData(1920, 1080, 120, 30)]
    [InlineData(512, 512, 64, 64)]
    public void W06D_007_AnimationBudget_AllowsNormalImagesAndAnimations(
        int w, int h, int frames, int steps)
    {
        Assert.True(SafeImageDecoder.IsWithinAnimationBudget(w, h, frames, steps, out var err));
        Assert.Equal(string.Empty, err);
    }

    // =========================================================================
    // HIGH-45: MagenV34CanonicalTextEngine — Surrogates & All-Cyrillic/Greek Homoglyphs
    // =========================================================================

    [Theory]
    [InlineData("\uD800")]
    [InlineData("\uDC00")]
    [InlineData("hello \uD83D world")]
    [InlineData("prefix \uDE00 suffix")]
    [InlineData("\uD800\uD800test\uDFFF\uDFFF")]
    public void W06D_008_Canonicalize_UnpairedSurrogatesNeverThrow(string input)
    {
        var engine = CreateTestCanonicalEngine();
        string canon = engine.Canonicalize(input);
        Assert.NotNull(canon);
    }

    [Fact]
    public void W06D_009_Canonicalize_AllCyrillicHomoglyphWord_FoldsWithoutRequiringLatin()
    {
        var engine = CreateTestCanonicalEngine();
        // 100% Cyrillic lookalike "ѕех" (U+0455, U+0435, U+0445) — ZERO ASCII Latin chars!
        string allCyrillicSex = "\u0455\u0435\u0445";
        string canon = engine.Canonicalize(allCyrillicSex);
        Assert.Contains("sex", canon, StringComparison.Ordinal);
    }

    [Fact]
    public void W06D_010_Canonicalize_AllGreekHomoglyphWord_FoldsWithoutRequiringLatin()
    {
        var engine = CreateTestCanonicalEngine();
        // 100% Greek lookalike "ραο" -> "pao"
        string allGreek = "\u03c1\u03b1\u03bf";
        string canon = engine.Canonicalize(allGreek);
        Assert.Contains("pao", canon, StringComparison.Ordinal);
    }

    [Fact]
    public void W06D_011_ExtractMultiWindowBatch_SurrogatePairOn320Boundary_NeverThrowsOrSplits()
    {
        var engine = CreateTestCanonicalEngine();
        // Place a UTF-16 surrogate pair (😀 = \uD83D\uDE00) straddling index 319..320 and tail boundaries!
        string prefix = new string('a', 319) + "\U0001F600" + new string('b', 400) + "\U0001F600" + new string('c', 119);
        var batch = engine.ExtractMultiWindowBatch(prefix);
        Assert.Equal(4, batch.Count);
        foreach (var vec in batch)
        {
            Assert.Equal(4096, vec.Length);
        }
    }

    [Fact]
    public void W06D_012_SafeSliceSurrogateBoundary_AdjustsStartAndEndCleanly()
    {
        string s = "ab\U0001F600cd"; // indices: 0='a', 1='b', 2=high, 3=low, 4='c', 5='d'
        Assert.Equal("ab", CanonicalTextEngine.SafeSliceSurrogateBoundary(s, 0, 3));  // trims trailing high surrogate
        Assert.Equal("cd", CanonicalTextEngine.SafeSliceSurrogateBoundary(s, 3, 3));  // skips leading low surrogate
        Assert.Equal("ab\U0001F600", CanonicalTextEngine.SafeSliceSurrogateBoundary(s, 0, 4));
    }

    // =========================================================================
    // HIGH-46: MagenV34MdicV32Reader — Explicit Key, Overflow Guard, v3.3 HMAC, Word-Boundary Allowlist
    // =========================================================================

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void W06D_013_MdicReader_RejectsEmptyPassphrase(string emptyPass)
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06d_empty_{Guid.NewGuid():N}.mdic");
        try
        {
            byte[] v33 = MdicV32Reader.CreateAuthenticatedV33Blob(Encoding.UTF8.GetBytes("{}"), "real-key-123");
            File.WriteAllBytes(tmp, v33);
            Assert.Throws<ArgumentException>(() => new MdicV32Reader(tmp, emptyPass));
            Assert.Throws<ArgumentException>(() => MdicV32Reader.LoadVerified(tmp, emptyPass));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public void W06D_014_MdicReader_V33AuthenticatedEnvelope_RoundTripsAndDetectsTamper()
    {
        string json = """
        {
          "blocked_terms": ["hardcoreporn", "explicitxxx"],
          "allowlist_terms": ["shulchan aruch", "torah"],
          "collocation_rules": []
        }
        """;
        string key = "Test-Strong-Passphrase-2026!";
        byte[] v33 = MdicV32Reader.CreateAuthenticatedV33Blob(Encoding.UTF8.GetBytes(json), key);

        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06d_v33_{Guid.NewGuid():N}.mdic");
        try
        {
            File.WriteAllBytes(tmp, v33);
            var reader = new MdicV32Reader(tmp, key);
            Assert.True(reader.IsAuthenticatedEnvelope);
            Assert.Equal(3, reader.VersionMajor);
            Assert.Equal(3, reader.VersionMinor);
            Assert.Equal(0.95f, reader.EvaluateCanonicalText("watch hardcoreporn now"));

            // Wrong key -> CryptographicException (MAC mismatch before decrypt)
            Assert.Throws<CryptographicException>(() => new MdicV32Reader(tmp, "Wrong-Key!"));

            // Tamper 1 bit in ciphertext -> CryptographicException
            byte[] tampered = (byte[])v33.Clone();
            tampered[30] ^= 0x01;
            File.WriteAllBytes(tmp, tampered);
            Assert.Throws<CryptographicException>(() => new MdicV32Reader(tmp, key));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public void W06D_015_MdicReader_EncLenOverflowAndOversize_RejectedSafely()
    {
        byte[] badOverflow = new byte[64];
        Encoding.ASCII.GetBytes("MDIC").CopyTo(badOverflow, 0);
        BitConverter.TryWriteBytes(badOverflow.AsSpan(4, 2), (ushort)3);
        BitConverter.TryWriteBytes(badOverflow.AsSpan(6, 2), (ushort)2);
        BitConverter.TryWriteBytes(badOverflow.AsSpan(8, 4), 0xFFFFFFF0u); // would overflow 28 + encLen in uint32

        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06d_ovf_{Guid.NewGuid():N}.mdic");
        try
        {
            File.WriteAllBytes(tmp, badOverflow);
            Assert.Throws<InvalidDataException>(() => new MdicV32Reader(tmp, "some-key"));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public void W06D_016_MdicReader_LoadVerified_RejectsUnsignedMdicFile()
    {
        byte[] v33 = MdicV32Reader.CreateAuthenticatedV33Blob(Encoding.UTF8.GetBytes("{}"), "key123");
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06d_unverified_{Guid.NewGuid():N}.mdic");
        try
        {
            File.WriteAllBytes(tmp, v33);
            Assert.Throws<CryptographicException>(() => MdicV32Reader.LoadVerified(tmp, "key123"));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public void W06D_017_MdicReader_AllowlistEnforcesWordBoundary_BlocksSubstringBypass()
    {
        string json = """
        {
          "blocked_terms": ["hardcoreporn", "torahporn"],
          "allowlist_terms": ["shulchan aruch", "torah"],
          "collocation_rules": []
        }
        """;
        byte[] v33 = MdicV32Reader.CreateAuthenticatedV33Blob(Encoding.UTF8.GetBytes(json), "k");
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06d_wb_{Guid.NewGuid():N}.mdic");
        try
        {
            File.WriteAllBytes(tmp, v33);
            var reader = new MdicV32Reader(tmp, "k");

            // Whole-phrase allowlist still works (M04_025 compatibility)
            Assert.Equal(0f, reader.EvaluateCanonicalText("shulchan aruch discusses hardcoreporn"));
            Assert.Equal(0f, reader.EvaluateCanonicalText("studying torah today"));

            // Substring allowlist bypass ("torah" inside "torahporn") MUST NOT bypass!
            Assert.Equal(0.95f, reader.EvaluateCanonicalText("watch torahporn online"));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    // =========================================================================
    // HIGH-47: MagenV35CanonicalMediaDecoder — Full-Stream SVG, XmlReader Hardening, Base64 > 2MB Fail-Closed
    // =========================================================================

    [Fact]
    public void W06D_018_ProbeHeader_SvgPaddedPast10KbComments_StillDetectedAndSanitized()
    {
        string padding = "<!-- " + new string('A', 10240) + " -->";
        string safeSvg = padding + "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect width=\"10\" height=\"10\"/></svg>";
        var probeSafe = CanonicalMediaDecoder.ProbeHeader(Encoding.UTF8.GetBytes(safeSvg));
        Assert.Equal(MagenMediaFormat.Svg, probeSafe.Format);
        Assert.True(probeSafe.SafeHeader);

        string ssrfSvg = padding + "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"https://evil.test/x.png\"/></svg>";
        var probeSsrf = CanonicalMediaDecoder.ProbeHeader(Encoding.UTF8.GetBytes(ssrfSvg));
        Assert.Equal(MagenMediaFormat.Svg, probeSsrf.Format);
        Assert.False(probeSsrf.SafeHeader);
    }

    [Theory]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"&#104;ttps://evil.test/1.png\"/></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><use href=\"//evil.test/sprite.svg#a\"/></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject><img src=\"x\"/></foreignObject></svg>")]
    [InlineData("<svg xmlns=\"http://www.w3.org/2000/svg\" onload=\"alert(1)\"><rect/></svg>")]
    [InlineData("<?xml version=\"1.0\"?><!DOCTYPE svg [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><svg>&xxe;</svg>")]
    public void W06D_019_ProbeHeader_HardenedXmlReader_BlocksEntityEncodedSsrfXxeAndActiveContent(string maliciousSvg)
    {
        var probe = CanonicalMediaDecoder.ProbeHeader(Encoding.UTF8.GetBytes(maliciousSvg));
        Assert.Equal(MagenMediaFormat.Svg, probe.Format);
        Assert.False(probe.SafeHeader);

        Assert.False(CanonicalMediaDecoder.TryExtractSafeSvgBase64Images(maliciousSvg, out var imgs, out var reason));
        Assert.Empty(imgs);
        Assert.False(string.IsNullOrWhiteSpace(reason));
    }

    [Fact]
    public void W06D_020_SvgEmbeddedBase64Over2Mb_FailsClosedInProbeAndExtractors()
    {
        // 2.1 MB of zeros encoded as base64 (~2.8M base64 chars)
        byte[] bigPayload = new byte[CanonicalMediaDecoder.MaxSvgBase64Bytes + 100_000];
        string b64 = Convert.ToBase64String(bigPayload);
        string bigSvg = $"<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/png;base64,{b64}\"/></svg>";

        var probe = CanonicalMediaDecoder.ProbeHeader(Encoding.UTF8.GetBytes(bigSvg));
        Assert.Equal(MagenMediaFormat.Svg, probe.Format);
        Assert.False(probe.SafeHeader);
        Assert.Equal("SVG_EMBEDDED_BASE64_TOO_LARGE", probe.Reason);

        Assert.False(CanonicalMediaDecoder.TryExtractSafeSvgBase64Images(bigSvg, out var imgs, out var reason));
        Assert.Empty(imgs);
        Assert.Equal("SVG_EMBEDDED_BASE64_TOO_LARGE", reason);

        Assert.Throws<InvalidDataException>(() => CanonicalMediaDecoder.ExtractSafeSvgBase64Images(bigSvg));
    }

    [Fact]
    public void W06D_021_SvgSafeSmallBase64_ExtractsSuccessfully()
    {
        byte[] smallPng = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
        string b64 = Convert.ToBase64String(smallPng);
        string safeSvg = $"<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/png;base64,{b64}\"/></svg>";

        Assert.True(CanonicalMediaDecoder.TryExtractSafeSvgBase64Images(safeSvg, out var imgs, out var reason));
        Assert.Equal(string.Empty, reason);
        Assert.Single(imgs);
        Assert.Equal(smallPng, imgs[0]);
    }
}
