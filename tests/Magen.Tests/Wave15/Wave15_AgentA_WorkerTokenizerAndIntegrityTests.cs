extern alias aiworker;

using System.IO.MemoryMappedFiles;
using System.Security.Cryptography;
using System.Text;
using Magen.Shared;
using Xunit;
using InferenceResult = aiworker::InferenceResult;
using IPayloadScorer = aiworker::IPayloadScorer;
using IVisionScorer = aiworker::Magen.AI.Worker.IVisionScorer;
using ModelIntegrityRef = aiworker::Magen.AI.Worker.ModelIntegrity;
using RingProtocolRef = aiworker::Magen.AI.Ipc.RingProtocol;
using RingStatusCodeRef = aiworker::Magen.AI.Ipc.RingStatusCode;
using SlotStatusRef = aiworker::Magen.AI.Ipc.SlotStatus;
using WordPieceTokenizerRef = aiworker::Magen.AI.Worker.WordPieceTokenizer;
using WorkerLoopRef = aiworker::Magen.AI.Worker.WorkerMain;

namespace Magen.Tests.Wave15;

/// <summary>
/// Wave 15 (SCR-20261225-15) — Agent A verification suite:
/// MED-54: Text thresholds &gt; 0.5 honored via IPayloadScorer.Score(text, blockThreshold); SevereOnlyOnTiles preserved in Multimodal.
/// MED-55: WordPieceTokenizer applies FormKC (fullwidth/math-alphanumeric) and Rune-safe non-BMP punctuation splitting.
/// MED-58: ModelIntegrity.VerifySha256Sidecar enforces 4 KB cap via TryReadBoundedSmallFile (no OOM).
/// </summary>
public sealed class Wave15_AgentA_WorkerTokenizerAndIntegrityTests
{
    private sealed class ThresholdAwareTextScorer(float fixedProb) : IPayloadScorer
    {
        public float LastThreshold { get; private set; }
        public InferenceResult Score(string text) => Score(text, 0.5f);
        public InferenceResult Score(string text, float blockThreshold)
        {
            LastThreshold = blockThreshold;
            return fixedProb >= blockThreshold
                ? new InferenceResult(fixedProb, ActionDirective.BlockConnection, ReasonCode.DecisiveBlock)
                : new InferenceResult(fixedProb, ActionDirective.Allow, ReasonCode.None);
        }
        public void Dispose() { }
    }

    private sealed class FixedVisionScorer(InferenceResult result) : IVisionScorer
    {
        public InferenceResult ScoreImage(byte[] imageBytes, int length) => result;
        public InferenceResult ScoreImage(byte[] imageBytes, int length, float blockThreshold, int tierIndex) => result;
        public InferenceResult ScoreRgb384(ReadOnlySpan<byte> rgb384, float blockThreshold, int tierIndex) => result;
        public InferenceResult ScoreRgb24(byte[] rgbBuffer, int width, int height, float blockThreshold, int tierIndex) => result;
        public void Dispose() { }
    }

    private static (MemoryMappedFile Mmf, MemoryMappedViewAccessor Acc) CreateRing(int slots = 1)
    {
        var total = RingProtocolRef.TotalBytes(slots);
        var path = Path.Combine(Path.GetTempPath(), $"magen_w15a_{Guid.NewGuid():N}.mmf");
        var fs = new FileStream(path, FileMode.Create, FileAccess.ReadWrite, FileShare.ReadWrite, 4096, FileOptions.DeleteOnClose);
        fs.SetLength(total);
        var mmf = MemoryMappedFile.CreateFromFile(fs, null, total, MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, false);
        var acc = mmf.CreateViewAccessor();
        RingProtocolRef.EnsureHeader(acc, slots, resetForHostStart: true);
        return (mmf, acc);
    }

    private static void WriteJobSlot(
        MemoryMappedViewAccessor acc,
        int slot,
        Guid jobId,
        int contentType,
        byte[] textBytes,
        byte[] mediaBytes,
        float blockThreshold,
        int intensity)
    {
        var b = RingProtocolRef.StatusBase(slot);
        acc.WriteArray(b + RingProtocolRef.OffJobId, jobId.ToByteArray(), 0, 16);
        acc.Write(b + RingProtocolRef.OffContentType, contentType);
        acc.Write(b + RingProtocolRef.OffTextPayloadLength, textBytes.Length);
        acc.Write(b + RingProtocolRef.OffMediaPayloadLength, mediaBytes.Length);
        acc.Write(b + RingProtocolRef.OffPayloadLength, textBytes.Length + mediaBytes.Length);
        acc.Write(b + RingProtocolRef.OffBlockThreshold, blockThreshold);
        acc.Write(b + RingProtocolRef.OffIntensity, intensity);
        if (textBytes.Length > 0) acc.WriteArray(b + RingProtocolRef.OffPayload, textBytes, 0, textBytes.Length);
        if (mediaBytes.Length > 0) acc.WriteArray(b + RingProtocolRef.OffPayload + textBytes.Length, mediaBytes, 0, mediaBytes.Length);
        RingProtocolRef.WriteStatus(acc, slot, (int)SlotStatusRef.Processing);
    }

    // ── MED-54: Text threshold > 0.5 & Multimodal SevereOnlyOnTiles ──────────

    [Theory]
    [InlineData(0.65f, 0.85f, 0)] // Allow when prob < 0.85
    [InlineData(0.84f, 0.85f, 0)] // Allow just below 0.85
    [InlineData(0.85f, 0.85f, 1)] // Block at 0.85
    [InlineData(0.92f, 0.85f, 1)] // Block above 0.85
    [InlineData(0.35f, 0.30f, 1)] // Block when threshold < 0.5
    [InlineData(0.25f, 0.30f, 0)] // Allow below 0.30
    public void Med54_RunInference_Text_HonorsDynamicThresholdAboveAndBelow05(
        float prob, float threshold, int expectedDirective)
    {
        var (mmf, acc) = CreateRing();
        using var _m = mmf;
        using var _a = acc;
        using var textScorer = new ThresholdAwareTextScorer(prob);
        using var visionScorer = new FixedVisionScorer(new InferenceResult(0.01f, ActionDirective.Allow, ReasonCode.None));

        var id = Guid.NewGuid();
        WriteJobSlot(acc, 0, id, RingProtocolRef.ContentTypeText, Encoding.UTF8.GetBytes("sample"), [], threshold, 50);

        Assert.True(WorkerLoopRef.RunInference(acc, 0, textScorer, visionScorer));
        Assert.Equal(threshold, textScorer.LastThreshold, precision: 3);
        Assert.Equal(expectedDirective, acc.ReadInt32(RingProtocolRef.StatusBase(0) + RingProtocolRef.OffDirective));
    }

    [Fact]
    public void Med54_RunInference_Multimodal_PreservesVisionAllowAboveScalarThreshold()
    {
        var (mmf, acc) = CreateRing();
        using var _m = mmf;
        using var _a = acc;
        // Text clean (0.05); Vision explicitly returns Allow with prob 0.72 (e.g. SevereOnlyOnTiles in Tier 1).
        using var textScorer = new ThresholdAwareTextScorer(0.05f);
        using var visionScorer = new FixedVisionScorer(new InferenceResult(0.72f, ActionDirective.Allow, ReasonCode.None));

        var id = Guid.NewGuid();
        byte[] dummyImg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        WriteJobSlot(acc, 0, id, RingProtocolRef.ContentTypeMultimodal, Encoding.UTF8.GetBytes("clean"), dummyImg, 0.50f, 5);

        Assert.True(WorkerLoopRef.RunInference(acc, 0, textScorer, visionScorer));
        Assert.Equal((int)ActionDirective.Allow, acc.ReadInt32(RingProtocolRef.StatusBase(0) + RingProtocolRef.OffDirective));
        Assert.Equal((int)RingStatusCodeRef.Ok, acc.ReadInt32(RingProtocolRef.StatusBase(0) + RingProtocolRef.OffStatusCode));
    }

    // ── MED-55: WordPieceTokenizer FormKC & Rune-safe punctuation splitting ──

    private static Dictionary<string, int> BuildVocab(params string[] tokens)
    {
        var dict = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < tokens.Length; i++) dict[tokens[i]] = i;
        return dict;
    }

    [Theory]
    [InlineData("ｃａｓｉｎｏ", "casino")]
    [InlineData("𝐚𝐛𝐜", "abc")]
    [InlineData("ｐｏｒｎ", "porn")]
    [InlineData("ﬁlm", "film")]
    public void Med55_WordPieceTokenizer_FormKC_FoldsFullwidthAndMathUnicode(string obfuscated, string canonical)
    {
        var vocab = BuildVocab("[PAD]", "[UNK]", "[CLS]", "[SEP]", "casino", "abc", "porn", "film", "שלום", "!");
        var tok = new WordPieceTokenizerRef(vocab);

        var ids = new long[8];
        var mask = new long[8];
        var segs = new long[8];
        tok.EncodeToIds(obfuscated.AsSpan(), ids, mask, segs);

        var expected = tok.Encode(canonical, maxLength: 8, padToMaxLength: true);
        Assert.Equal(expected.InputIds, ids);
        Assert.NotEqual(tok.UnkId, ids[1]);
    }

    [Fact]
    public void Med55_WordPieceTokenizer_EncodeToIds_HandlesNonBmpEmojiWithoutCorruptingTokens()
    {
        var vocab = BuildVocab("[PAD]", "[UNK]", "[CLS]", "[SEP]", "שלום", "casino", "!");
        var tok = new WordPieceTokenizerRef(vocab);

        var text = "שלום 😀 ｃａｓｉｎｏ!";
        var ids = new long[12];
        var mask = new long[12];
        var segs = new long[12];
        var count = tok.EncodeToIds(text.AsSpan(), ids, mask, segs);

        var refEnc = tok.Encode(text, maxLength: 12, padToMaxLength: true);
        Assert.Equal(refEnc.InputIds, ids);
        Assert.Equal(refEnc.AttentionMask, mask);
        Assert.Equal(refEnc.TokenCount, count);
    }

    // ── MED-58: ModelIntegrity .sha256 sidecar 4 KB OOM guard ────────────────

    [Fact]
    public void Med58_VerifyCompanionFile_RejectsOversizedSha256SidecarBeforeOom()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen_w15_sha_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var dataPath = Path.Combine(tmpDir, "dummy.bin");
            var data = Encoding.UTF8.GetBytes("payload");
            File.WriteAllBytes(dataPath, data);
            var validSha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

            // Write 64 KB sidecar (> 4 KB MaxSidecarFileBytes).
            var oversized = validSha + new string(' ', 64 * 1024);
            File.WriteAllText(dataPath + ".sha256", oversized, Encoding.ASCII);

            Assert.False(ModelIntegrityRef.VerifyCompanionFile(dataPath, out var err));
            Assert.Contains("integrity manifest", err, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(tmpDir, recursive: true);
        }
    }
}
