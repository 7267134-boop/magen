extern alias aiworker;

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using Magen.Shared;
using Xunit;
using DecoderRef = aiworker::Magen.AI.Worker.MagenV35CanonicalMediaDecoder;
using ModelIntegrityRef = aiworker::Magen.AI.Worker.ModelIntegrity;
using VisionScorerRef = aiworker::Magen.AI.Worker.OnnxVisionScorer;
using YoloEngineRef = aiworker::Magen.AI.Worker.MagenV34YoloAndMediaEngine;

namespace Magen.Tests.Wave15;

/// <summary>
/// Wave 15 (SCR-20261225-15) — Agent B verification suite:
/// MED-56: Strong color-cast detection &amp; unified ShouldRunCrowdTiling.
/// MED-57: YOLO NaN fail-closed (ExtractMaxPersonConfidence), Dispose safety, and ModelIntegrity check on path ctor.
/// MED-59: Hardened JPEG marker walker (0xFF fill, RST0..7, segLen &lt; 2, SOF1/3/9/10) + long overflow guards.
/// MED-60: reassemble_model.ps1 cleanup/AST, csproj exclusion, MagenOptions/appsettings sync, signed models-manifest.json.
/// </summary>
public sealed class Wave15_AgentB_VisionYoloJpegAndManifestTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    // ── MED-56: Strong color cast detection ──────────────────────────────────

    [Theory]
    [InlineData(220, 40, 40, true)]  // Heavy red stage lighting
    [InlineData(30, 200, 30, true)]  // Heavy green tint
    [InlineData(35, 35, 220, true)]  // Heavy blue club lighting
    [InlineData(128, 128, 128, false)] // Neutral gray
    [InlineData(200, 180, 170, false)] // Normal daylight warm
    public void Med56_IsStrongColorCastRgb_DetectsTintedLightingWithoutFalsePositives(
        byte r, byte g, byte b, bool expected)
    {
        const int w = 64, h = 64;
        var buf = new byte[w * h * 3];
        for (int i = 0; i < w * h; i++)
        {
            buf[i * 3] = r;
            buf[i * 3 + 1] = g;
            buf[i * 3 + 2] = b;
        }
        Assert.Equal(expected, VisionScorerRef.IsStrongColorCastRgb(buf, w, h, w * 3, 3));
    }

    // ── MED-57: YOLO NaN fail-closed & path ctor integrity ───────────────────

    [Fact]
    public void Med57_ExtractMaxPersonConfidence_ReturnsNaN_OnAnyNonFiniteAnchor()
    {
        float[] valid = [0.1f, 0.35f, 0.2f];
        Assert.Equal(0.35f, YoloEngineRef.ExtractMaxPersonConfidence(valid, 0.25f));
        Assert.Equal(0f, YoloEngineRef.ExtractMaxPersonConfidence([0.1f, 0.2f], 0.25f));

        Assert.True(float.IsNaN(YoloEngineRef.ExtractMaxPersonConfidence([0.1f, float.NaN, 0.8f], 0.25f)));
        Assert.True(float.IsNaN(YoloEngineRef.ExtractMaxPersonConfidence([0.1f, float.PositiveInfinity], 0.25f)));
        Assert.True(float.IsNaN(YoloEngineRef.ExtractMaxPersonConfidence([float.NegativeInfinity], 0.25f)));
    }

    [Fact]
    public void Med57_YoloPathCtor_RejectsUnsignedOrMissingModel_AndDisposeIsIdempotent()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"magen_w15_yolo_{Guid.NewGuid():N}.onnx");
        File.WriteAllBytes(tmp, [1, 2, 3, 4]);
        try
        {
            using var engine = new YoloEngineRef(tmp);
            var input = new Microsoft.ML.OnnxRuntime.Tensors.DenseTensor<float>(new[] { 1, 3, 320, 320 });
            Assert.Throws<InvalidOperationException>(() => engine.RunLazyYolo1ClassMaxPersonConf(input));
            engine.Dispose();
            engine.Dispose();
            Assert.Throws<ObjectDisposedException>(() => engine.RunLazyYolo1ClassMaxPersonConf(input));
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    // ── MED-59: JPEG fill/RST/SOF markers & RGB/CMYK overflow guards ─────────

    [Theory]
    [InlineData(0xC0)] // SOF0 Baseline
    [InlineData(0xC1)] // SOF1 Extended
    [InlineData(0xC2)] // SOF2 Progressive
    [InlineData(0xC3)] // SOF3 Lossless
    [InlineData(0xC9)] // SOF9 Extended Arithmetic
    [InlineData(0xCA)] // SOF10 Progressive Arithmetic
    public void Med59_DetectJpegCmyk_HandlesFillBytesRestartMarkersAndAllSofMarkers(byte sofMarker)
    {
        var jpeg = new List<byte>
        {
            0xFF, 0xD8,       // SOI
            0xFF, 0xFF, 0xFF, // Fill bytes
            0xFF, 0xD0,       // RST0 standalone (no length)
            0xFF, 0x01,       // TEM standalone (no length)
            0xFF, sofMarker,  // SOF marker
            0x00, 0x11,       // segLen = 17
            0x08,             // precision
            0x00, 0x10,       // height = 16
            0x00, 0x10,       // width = 16
            0x04              // Nf = 4 (CMYK)
        };
        jpeg.AddRange(new byte[12]);
        jpeg.AddRange([0xFF, 0xD9]);
        Assert.True(DecoderRef.DetectJpegCmyk(jpeg.ToArray()));
    }

    [Fact]
    public void Med59_JpegWalkers_SurviveMalformedSegLenBelow2AndTruncatedData()
    {
        byte[] badSegLen = [0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x01, 0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00, 0x01, 0x04];
        Assert.Equal(1, DecoderRef.ParseJpegExifOrientation(badSegLen));
        Assert.False(DecoderRef.DetectJpegCmyk(badSegLen));

        byte[] truncated = [0xFF, 0xD8, 0xFF];
        Assert.Equal(1, DecoderRef.ParseJpegExifOrientation(truncated));
        Assert.False(DecoderRef.DetectJpegCmyk(truncated));
    }

    [Fact]
    public void Med59_ParseJpegExifOrientation_SkipsFillAndRestartBeforeApp1()
    {
        var jpeg = new List<byte>
        {
            0xFF, 0xD8,
            0xFF, 0xFF, 0xD2, // fill + RST2
            0xFF, 0xE1,       // APP1
            0x00, 0x20,       // segLen = 32
            (byte)'E', (byte)'x', (byte)'i', (byte)'f', 0x00, 0x00,
            (byte)'I', (byte)'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00, // TIFF LE header, IFD at 8
            0x01, 0x00,       // 1 entry
            0x12, 0x01,       // Orientation tag 0x0112
            0x03, 0x00,       // SHORT
            0x01, 0x00, 0x00, 0x00, // count = 1
            0x06, 0x00, 0x00, 0x00, // value = 6
            0x00, 0x00, 0x00, 0x00
        };
        Assert.Equal(6, DecoderRef.ParseJpegExifOrientation(jpeg.ToArray()));
    }

    [Fact]
    public void Med59_ApplyExifOrientationRgb_And_ConvertCmykToSrgb_RejectInvalidBoundsAndOverflow()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => DecoderRef.ApplyExifOrientationRgb(new byte[12], 0, 2, 6));
        Assert.Throws<ArgumentException>(() => DecoderRef.ApplyExifOrientationRgb(new byte[3], 2, 2, 6));
        Assert.Throws<ArgumentException>(() => DecoderRef.ApplyExifOrientationRgb(new byte[3], 50_000, 50_000, 6));

        Assert.Throws<ArgumentOutOfRangeException>(() => DecoderRef.ConvertCmykToSrgb(new byte[4], -1));
        Assert.Throws<ArgumentException>(() => DecoderRef.ConvertCmykToSrgb(new byte[3], 1));
        Assert.Throws<ArgumentException>(() => DecoderRef.ConvertCmykToSrgb(new byte[4], int.MaxValue / 2));
    }

    // ── MED-60: Manifest signature, appsettings, MagenOptions & reassemble.ps1 ──

    [Fact]
    public void Med60_ModelsManifest_IncludesV70AndYolo_AndPassesEd25519Verification()
    {
        var repoRoot = FindRepoRoot();
        var manifestPath = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "models", "models-manifest.json");
        Assert.True(ModelIntegrityRef.VerifyCompanionFile(manifestPath, out var bytes, out var err), err);

        using var doc = JsonDocument.Parse(bytes);
        var files = doc.RootElement.GetProperty("models")
            .EnumerateArray()
            .Select(m => m.GetProperty("fileName").GetString())
            .ToHashSet(StringComparer.Ordinal);
        Assert.Contains("magen-vision-v7.0-ultra-int8-fast.onnx", files);
        Assert.Contains("yolo11n_person1c_roi_320_int8.onnx", files);
        Assert.Contains("vision_mobilenetv3_v4_1_qa_int8.onnx", files);
        Assert.Contains("text_dictabert_int8.onnx", files);
        Assert.Contains("modesty-calibration-0-100.json", files);
    }

    [Fact]
    public void Med60_MagenOptions_And_DevAppSettings_AlignedToProdAssets()
    {
        var repoRoot = FindRepoRoot();
        var devJson = File.ReadAllText(Path.Combine(repoRoot, "src", "Magen.Core", "appsettings.json"));
        using var doc = JsonDocument.Parse(devJson);
        Assert.Equal("models/dictionary_v2.mdic", doc.RootElement.GetProperty("Ingestion").GetProperty("DictionaryPath").GetString());
        Assert.Equal("models/text_dictabert_int8.onnx", doc.RootElement.GetProperty("AiWorker").GetProperty("ModelRelativePath").GetString());
        Assert.Equal(16, doc.RootElement.GetProperty("AiWorker").GetProperty("SlotCount").GetInt32());

        var dns = new DnsOptions();
        var ing = new IngestionOptions();
        var ai = new AiWorkerOptions();
        Assert.False(string.IsNullOrWhiteSpace(dns.CategorizedDatasetPath));
        Assert.False(string.IsNullOrWhiteSpace(ing.CalibrationProfilePath));
        Assert.False(string.IsNullOrWhiteSpace(ing.SniBypassPath));
        Assert.False(string.IsNullOrWhiteSpace(ing.TrustPolicyPath));
        Assert.Equal(16, ai.SlotCount);
        Assert.Equal("models/text_dictabert_int8.onnx", ai.ModelRelativePath);
        Assert.Equal("models/vision_mobilenetv3_v4_1_qa_int8.onnx", ai.VisionModelRelativePath);
        Assert.Equal("models/vocab.txt", ai.TokenizerVocabRelativePath);
    }

    [Fact]
    public void Med60_ReassembleScript_DeletesCorruptFile_AndIsExcludedFromCsproj()
    {
        var repoRoot = FindRepoRoot();
        var ps1Path = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "models", "reassemble_model.ps1");
        var ps1Text = File.ReadAllText(ps1Path);
        Assert.Contains("Remove-Item -LiteralPath $OutFile", ps1Text, StringComparison.Ordinal);
        Assert.Contains("0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f", ps1Text, StringComparison.OrdinalIgnoreCase);

        var csproj = File.ReadAllText(Path.Combine(repoRoot, "src", "Magen.AI.Worker", "Magen.AI.Worker.csproj"));
        Assert.Contains("Exclude=\"models\\reassemble_model.ps1\"", csproj, StringComparison.Ordinal);
    }
}
