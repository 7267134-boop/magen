namespace Magen.Tests.Wave06;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 06 (SCR-20261222-06) Agent B — BinaryDictionary Cryptography, CRIT-15 Fail-Closed,
/// and TextScoringEngine Streaming/Obfuscation Hardening Tests:
/// Covers CRIT-15 (dictionary load failure / empty dictionary fail-closed),
/// HIGH-60 (pinned Ed25519 key precedence over .pub sidecar, reject unsigned v1/v2/v3 in prod, no CWD search paths),
/// HIGH-68 (streaming %XX/\uXXXX decoding, unclosed BiDi carry across chunks, carryScannedLen, Math-Alphanumeric fallthrough).
/// </summary>
public sealed class Wave06_AgentB_DictionaryCryptoAndTextStreamingTests
{
    private static readonly byte[] SamplePubKeyA = SHA256.HashData(Encoding.UTF8.GetBytes("magen-test-pinned-key-a"));
    private static readonly byte[] SamplePubKeyB = SHA256.HashData(Encoding.UTF8.GetBytes("magen-test-attacker-key-b"));

    private static string WriteUnsignedV1Mdic()
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06b_v1_{Guid.NewGuid():N}.mdic");
        BinaryDictionary.Compile(tmp, new[] { "badwordtest", "severebadtest" });
        return tmp;
    }

    private static string WriteUnsignedV2Mdic()
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06b_v2_{Guid.NewGuid():N}.mdic");
        var entries = new[]
        {
            new BinaryDictionary.DictionaryEntry("badwordtest", Severity: 2, ScriptAndFlags: 0x11),
            new BinaryDictionary.DictionaryEntry("severebadtest", Severity: 3, ScriptAndFlags: 0x11),
        };
        BinaryDictionary.CompileV2(tmp, entries, obfuscate: true);
        return tmp;
    }

    private static string WriteUnsignedV3Mdic()
    {
        string tmp = Path.Combine(Path.GetTempPath(), $"magen_w06b_v3_{Guid.NewGuid():N}.mdic");
        var entries = new[]
        {
            new BinaryDictionary.DictionaryEntry("badwordtest", Severity: 2, ScriptAndFlags: 0x11),
            new BinaryDictionary.DictionaryEntry("severebadtest", Severity: 3, ScriptAndFlags: 0x11),
        };
        BinaryDictionary.CompileV3(tmp, entries, obfuscate: true, ed25519Signer: null);
        return tmp;
    }

    // =========================================================================
    // CRIT-15: Empty / Missing / Corrupted Dictionary Fail-Closed
    // =========================================================================

    [Fact]
    public void W06B_001_EmptyDictionary_MarksDictionaryLoadedFalse_AndDecideFailsClosed()
    {
        var engine = new TextScoringEngine(Array.Empty<string>());
        Assert.False(engine.DictionaryLoaded);

        var decision = engine.Decide(0.0, headless: false);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Fact]
    public void W06B_002_EmptyDictionary_HeadlessMode_StillFailsClosed()
    {
        var engine = new TextScoringEngine(Array.Empty<string>());
        Assert.False(engine.DictionaryLoaded);

        var decision = engine.Decide(0.0, headless: true);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(1.5)]
    [InlineData(10.0)]
    [InlineData(50.0)]
    [InlineData(100.0)]
    public void W06B_003_EmptyDictionary_AllPointScoresFailClosed(double pts)
    {
        var engine = new TextScoringEngine(Array.Empty<string>());
        var decision = engine.Decide(pts, headless: false);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Fact]
    public void W06B_004_DefaultConstructor_NoWordsProvided_FailsClosedCrit15()
    {
        var engine = new TextScoringEngine();
        Assert.False(engine.DictionaryLoaded);
        var decision = engine.Decide(0.0, headless: false);
        Assert.Equal(ActionDirective.BlockConnection, decision.Directive);
        Assert.Equal(ReasonCode.FailClosedError, decision.Reason);
    }

    [Fact]
    public void W06B_005_CustomNonEmptyDictionary_DictionaryLoadedTrue_CleanAllows()
    {
        var engine = new TextScoringEngine(new[] { "forbiddenword" });
        Assert.True(engine.DictionaryLoaded);
        Assert.Equal(ActionDirective.Allow, engine.Decide(0.0, headless: false).Directive);
    }

    // =========================================================================
    // HIGH-60: Pinned Ed25519 Key Precedence, Unsigned v1/v2/v3 Rejection, No CWD Search Paths
    // =========================================================================

    [Fact]
    public void W06B_006_DictionarySearchPaths_ContainsZeroRelativePaths()
    {
        var paths = DependencyInjection.DictionarySearchPaths;
        Assert.NotEmpty(paths);
        foreach (string p in paths)
        {
            Assert.True(Path.IsPathRooted(p), $"Dictionary search path must be rooted/absolute, got: '{p}'");
            Assert.DoesNotContain("..", p);
        }
    }

    [Fact]
    public void W06B_007_OpenTrusted_RejectsUnsignedV1Mdic()
    {
        string tmp = WriteUnsignedV1Mdic();
        try
        {
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.OpenTrusted(tmp, SamplePubKeyA));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public void W06B_008_OpenTrusted_RejectsUnsignedV2Mdic()
    {
        string tmp = WriteUnsignedV2Mdic();
        try
        {
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.OpenTrusted(tmp, SamplePubKeyA));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public void W06B_009_OpenTrusted_RejectsUnsignedV3Mdic()
    {
        string tmp = WriteUnsignedV3Mdic();
        try
        {
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.OpenTrusted(tmp, SamplePubKeyA));
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
        }
    }

    [Fact]
    public void W06B_010_OpenTrusted_ForgedSignatureWithSidecarPub_StillRejectedByPinnedKey()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w06b_pinned_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        string mdicPath = Path.Combine(dir, "dict.mdic");
        string pubPath = mdicPath + ".pub";

        try
        {
            var entries = new[]
            {
                new BinaryDictionary.DictionaryEntry("badwordtest", Severity: 3, ScriptAndFlags: 0x11),
            };
            // Signed with forged 64-byte signature + attacker .pub sidecar next to dict.mdic
            BinaryDictionary.CompileV3(mdicPath, entries, obfuscate: true, ed25519Signer: _ => new byte[64]);
            File.WriteAllBytes(pubPath, SamplePubKeyB);

            // OpenTrusted enforces pinned key and refuses tampered/forged signature
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.OpenTrusted(mdicPath, SamplePubKeyA));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void W06B_011_Open_RequireSignatureTrue_RejectsUnsignedV1V2V3()
    {
        string v1 = WriteUnsignedV1Mdic();
        string v2 = WriteUnsignedV2Mdic();
        string v3 = WriteUnsignedV3Mdic();
        try
        {
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(v1, publicKey32: SamplePubKeyA, requireSignatureForV2: true, rejectV1: true));
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(v2, publicKey32: SamplePubKeyA, requireSignatureForV2: true, rejectV1: true));
            Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(v3, publicKey32: SamplePubKeyA, requireSignatureForV2: true, rejectV1: true));
        }
        finally
        {
            try { File.Delete(v1); } catch { }
            try { File.Delete(v2); } catch { }
            try { File.Delete(v3); } catch { }
        }
    }

    // =========================================================================
    // HIGH-68: Streaming %XX/\uXXXX Decoding, Unclosed BiDi Carry, carryScannedLen,
    // Math-Alphanumeric Fallthrough to Leet/Elongation
    // =========================================================================

    [Theory]
    [InlineData("%70%6f", "%72%6e", "porn")]
    [InlineData("hello %70%6f", "%72%6e world", "porn")]
    [InlineData("\\u0070\\u006f", "\\u0072\\u006e", "porn")]
    [InlineData("prefix \\u0070\\u006f", "\\u0072\\u006e suffix", "porn")]
    [InlineData("test %70", "orn end", "porn")]
    [InlineData("test p%6f", "rn end", "porn")]
    [InlineData("test \\u0070", "orn end", "porn")]
    public void W06B_012_Streaming_DetectsPercentAndJsonUnicodeSplitAcrossChunks(
        string chunk1, string chunk2, string blockedWord)
    {
        var engine = new TextScoringEngine(new[] { blockedWord });
        string carry = string.Empty;
        var seen = new HashSet<int>();
        int carryScanned = 0;

        int h1 = engine.CountFlaggedWordsStreaming(chunk1.AsSpan(), ref carry, seen, isFinal: false, ref carryScanned);
        int h2 = engine.CountFlaggedWordsStreaming(chunk2.AsSpan(), ref carry, seen, isFinal: true, ref carryScanned);

        Assert.True(h1 + h2 >= 1, $"Expected streaming hit for '{chunk1}' + '{chunk2}' -> '{blockedWord}'");
    }

    [Theory]
    [InlineData("\u202Enr", "op\u202C", "porn")]
    [InlineData("\u202Enr", "op", "porn")]
    [InlineData("hello \u202Enr", "op world", "porn")]
    [InlineData("\u2067nr", "op\u2069", "porn")]
    [InlineData("\u202Bnr", "op", "porn")]
    public void W06B_013_Streaming_UnclosedBidiOverrideCarriesAcrossChunkBoundary(
        string chunk1, string chunk2, string blockedWord)
    {
        var engine = new TextScoringEngine(new[] { blockedWord });
        string carry = string.Empty;
        var seen = new HashSet<int>();
        int carryScanned = 0;

        int h1 = engine.CountFlaggedWordsStreaming(chunk1.AsSpan(), ref carry, seen, isFinal: false, ref carryScanned);
        int h2 = engine.CountFlaggedWordsStreaming(chunk2.AsSpan(), ref carry, seen, isFinal: true, ref carryScanned);

        Assert.True(h1 + h2 >= 1, $"Expected BiDi streaming hit across chunks for '{blockedWord}'");
    }

    [Fact]
    public void W06B_014_Streaming_CarryScannedLenPreventsDuplicateCounting()
    {
        var engine = new TextScoringEngine(new[] { "badtarget" });
        string carry = string.Empty;
        int carryScanned = 0;

        int h1 = engine.CountFlaggedWordsStreaming("prefix badtarget ".AsSpan(), ref carry, null, isFinal: false, ref carryScanned);
        int h2 = engine.CountFlaggedWordsStreaming("clean suffix".AsSpan(), ref carry, null, isFinal: true, ref carryScanned);

        Assert.Equal(1, h1);
        Assert.Equal(0, h2);
    }

    [Fact]
    public void W06B_015_Streaming_MultiChunkCleanText_ZeroFalsePositives()
    {
        var engine = new TextScoringEngine(new[] { "porn", "xxx", "explicitword" });
        string[] chunks =
        {
            "The quick brown fox jumps over ",
            "the lazy dog near the university ",
            "library in Jerusalem during winter ",
            "semester lectures on algorithms."
        };
        string carry = string.Empty;
        var seen = new HashSet<int>();
        int carryScanned = 0;
        int total = 0;
        for (int i = 0; i < chunks.Length; i++)
        {
            total += engine.CountFlaggedWordsStreaming(
                chunks[i].AsSpan(), ref carry, seen, isFinal: i == chunks.Length - 1, ref carryScanned);
        }
        Assert.Equal(0, total);
    }

    [Theory]
    // Mathematical Bold + Leet ('0' -> 'o') + Elongation ('rr' -> 'r')
    [InlineData("\U0001D4290\U0001D42B\U0001D42B\U0001D42B\U0001D427", "porn")]
    // Mathematical Italic + Leet ('0' -> 'o')
    [InlineData("\U0001D45D0\U0001D45F\U0001D45B", "porn")]
    // Mathematical Sans-Serif Bold + Elongation
    [InlineData("\U0001D5FD\U0001D5FC\U0001D5FC\U0001D5FC\U0001D5FF\U0001D5FB", "porn")]
    // Mathematical Monospace + Leet ('3' -> 'e')
    [InlineData("\U0001D69C3\U0001D6A1", "sex")]
    // Fullwidth + Leet + Elongation
    [InlineData("\uFF500\uFF52\uFF52\uFF4E", "porn")]
    public void W06B_016_MathAlphanumeric_FallsThroughToLeetAndElongation(string obfuscated, string blockedWord)
    {
        var engine = new TextScoringEngine(new[] { blockedWord });
        int hits = engine.CountFlaggedWords(obfuscated);
        Assert.True(hits >= 1, $"Expected Math-Alphanumeric + leet/elongation hit for '{blockedWord}'");
    }

    [Theory]
    [InlineData("p%6frn", "porn")]
    [InlineData("%70%6F%72%6E", "porn")]
    [InlineData("\\u0070\\u006f\\u0072\\u006e", "porn")]
    [InlineData("s\\u0065x", "sex")]
    public void W06B_017_SinglePass_PercentAndJsonUnicodeDetected(string text, string blockedWord)
    {
        var engine = new TextScoringEngine(new[] { blockedWord });
        Assert.True(engine.CountFlaggedWords(text) >= 1);
    }

    [Fact]
    public void W06B_018_Streaming_FlushAtIsFinalTrue_CatchesTrailingEncodedToken()
    {
        var engine = new TextScoringEngine(new[] { "porn" });
        string carry = string.Empty;
        var seen = new HashSet<int>();
        int carryScanned = 0;

        int h1 = engine.CountFlaggedWordsStreaming("safe text %70%6f".AsSpan(), ref carry, seen, isFinal: false, ref carryScanned);
        int h2 = engine.CountFlaggedWordsStreaming("%72%6e".AsSpan(), ref carry, seen, isFinal: true, ref carryScanned);

        Assert.True(h1 + h2 >= 1);
    }

    [Fact]
    public void W06B_019_Streaming_ByteByByteFeed_StillDetectsSplitWord()
    {
        var engine = new TextScoringEngine(new[] { "forbidden" });
        string payload = "hello forbidden world";
        string carry = string.Empty;
        var seen = new HashSet<int>();
        int carryScanned = 0;
        int total = 0;

        for (int i = 0; i < payload.Length; i++)
        {
            total += engine.CountFlaggedWordsStreaming(
                payload.AsSpan(i, 1), ref carry, seen, isFinal: i == payload.Length - 1, ref carryScanned);
        }
        Assert.Equal(1, total);
    }
}
