extern alias aiworker;

namespace Magen.Tests;

using System.Buffers.Binary;
using System.Text;
using Magen.Shared;
using Xunit;

// ============================================================================
// VISION SCORER CONTRACT TESTS (Magen 2.1)
// Verifies:
// 1. OnnxVisionScorer allows {0=Background, 1=Face, 2=Hand} and blocks
//    {3=Torso, 4=OtherSkin} (and unknown labels fail closed)
// 2. HeuristicVisionScorer fails CLOSED on corrupt/empty/undecodable image bytes
// ============================================================================
public class VisionScorerContractTests : IDisposable
{
    private readonly string _tempDir =
        Path.Combine(Path.GetTempPath(), $"magen-vision-{Guid.NewGuid():N}");

    public VisionScorerContractTests() => Directory.CreateDirectory(_tempDir);

    // ── 1. OnnxVisionScorer semantic label contract ────────────────────────

    [Theory]
    [InlineData(0, ActionDirective.Allow)]           // 0 = Background
    [InlineData(1, ActionDirective.Allow)]           // 1 = Face
    [InlineData(2, ActionDirective.Allow)]           // 2 = Hand
    [InlineData(3, ActionDirective.BlockConnection)] // 3 = Torso
    [InlineData(4, ActionDirective.BlockConnection)] // 4 = OtherSkin
    [InlineData(99, ActionDirective.BlockConnection)] // Unknown label => fail-closed
    public void OnnxVisionScorer_Enforces_SemanticLabelContract(int modelLabel, ActionDirective expected)
    {
        var modelPath = Path.Combine(_tempDir, $"vision-label-{modelLabel}.onnx");
        File.WriteAllBytes(modelPath, BuildConstantLabelOnnxModel(modelLabel));

        using var scorer = new aiworker::Magen.AI.Worker.OnnxVisionScorer(File.ReadAllBytes(modelPath));
        var bmpBytes = CreateSolidBmp(width: 8, height: 8, r: 40, g: 80, b: 200);

        var result = scorer.ScoreImage(bmpBytes, bmpBytes.Length);

        Assert.Equal(expected, result.Directive);
        if (expected == ActionDirective.BlockConnection)
            Assert.True(result.Probability >= 0.5f);
        else
            Assert.True(result.Probability < 0.5f);
    }

#if DEBUG
    // ── 2. HeuristicVisionScorer fail-closed on corrupt/undecodable bytes ──

    [Theory]
    [MemberData(nameof(CorruptImagePayloads))]
    public void HeuristicVisionScorer_FailsClosed_On_CorruptOrUndecodableBytes(byte[] corruptBytes)
    {
        using var scorer = new aiworker::Magen.AI.Worker.HeuristicVisionScorer();
        var result = scorer.ScoreImage(corruptBytes, corruptBytes.Length);

        Assert.Equal(ActionDirective.BlockConnection, result.Directive);
        Assert.NotEqual(ReasonCode.None, result.Reason);
        Assert.True(result.Probability >= 0.5f,
            $"Fail-closed block must carry high block probability, got {result.Probability}");
    }

    public static IEnumerable<object[]> CorruptImagePayloads()
    {
        yield return new object[] { Array.Empty<byte>() };
        yield return new object[] { new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF } };
        yield return new object[] { new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A } }; // truncated PNG
        yield return new object[] { Encoding.UTF8.GetBytes("<html>not an image</html>") };
    }

    [Fact]
    public void HeuristicVisionScorer_Allows_NonSkinImage_And_Blocks_HighSkinImage()
    {
        using var scorer = new aiworker::Magen.AI.Worker.HeuristicVisionScorer();

        // Solid blue (0% skin) => Allow.
        var blueBmp = CreateSolidBmp(32, 32, r: 20, g: 60, b: 220);
        var allowResult = scorer.ScoreImage(blueBmp, blueBmp.Length);
        Assert.Equal(ActionDirective.Allow, allowResult.Directive);

        // Solid skin tone (R=220, G=170, B=140 -> Cb≈104, Cr≈151; 100% skin) => BlockConnection.
        var skinBmp = CreateSolidBmp(32, 32, r: 220, g: 170, b: 140);
        var blockResult = scorer.ScoreImage(skinBmp, skinBmp.Length);
        Assert.Equal(ActionDirective.BlockConnection, blockResult.Directive);
    }

#endif

    // ── Helpers: minimal 24-bit BMP & minimal ONNX IR v7 protobuf model ────

    private static byte[] CreateSolidBmp(int width, int height, byte r, byte g, byte b)
    {
        var rowStride = ((width * 3 + 3) / 4) * 4;
        var pixelBytes = rowStride * height;
        var fileSize = 54 + pixelBytes;
        var buf = new byte[fileSize];

        // BITMAPFILEHEADER (14 bytes)
        buf[0] = (byte)'B';
        buf[1] = (byte)'M';
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(2, 4), fileSize);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(10, 4), 54);

        // BITMAPINFOHEADER (40 bytes)
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(14, 4), 40);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(18, 4), width);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(22, 4), height);
        BinaryPrimitives.WriteInt16LittleEndian(buf.AsSpan(26, 2), 1);  // planes
        BinaryPrimitives.WriteInt16LittleEndian(buf.AsSpan(28, 2), 24); // 24-bit BGR
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(34, 4), pixelBytes);

        for (var y = 0; y < height; y++)
        {
            var row = 54 + y * rowStride;
            for (var x = 0; x < width; x++)
            {
                buf[row + x * 3 + 0] = b;
                buf[row + x * 3 + 1] = g;
                buf[row + x * 3 + 2] = r;
            }
        }
        return buf;
    }

    /// <summary>
    /// Emits a valid minimal ONNX ModelProto (IR v7, opset 13) with:
    ///   input  "images": float[1, 3, 64, 64]
    ///   output "label":  int64[1] = { label }
    /// </summary>
    private static byte[] BuildConstantLabelOnnxModel(int label)
    {
        // TensorProto: dims=[1], data_type=7 (INT64), int64_data=[label]
        var tensor = Concat(
            FieldVarint(1, 1),
            FieldVarint(2, 7),
            FieldVarint(7, (ulong)label));

        // AttributeProto: name="value", t=tensor, type=4 (TENSOR)
        var attr = Concat(
            FieldString(1, "value"),
            FieldBytes(5, tensor),
            FieldVarint(20, 4));

        // NodeProto: output="label", op_type="Constant", attribute=attr
        var node = Concat(
            FieldString(2, "label"),
            FieldString(4, "Constant"),
            FieldBytes(5, attr));

        // ValueInfoProto for input "images": float[1, 3, 64, 64]
        var inputInfo = BuildValueInfo("images", elemType: 1, 1, 3, 64, 64);

        // ValueInfoProto for output "label": int64[1]
        var outputInfo = BuildValueInfo("label", elemType: 7, 1);

        // GraphProto
        var graph = Concat(
            FieldBytes(1, node),
            FieldString(2, "vision_contract_graph"),
            FieldBytes(11, inputInfo),
            FieldBytes(12, outputInfo));

        // OperatorSetIdProto: version=13
        var opset = FieldVarint(2, 13);

        // ModelProto: ir_version=7, graph=graph, opset_import=opset
        return Concat(
            FieldVarint(1, 7),
            FieldBytes(7, graph),
            FieldBytes(8, opset));
    }

    private static byte[] BuildValueInfo(string name, int elemType, params long[] dims)
    {
        var shapeBytes = new List<byte[]>();
        foreach (var d in dims)
            shapeBytes.Add(FieldBytes(1, FieldVarint(1, (ulong)d)));
        var tensorType = Concat(
            FieldVarint(1, (ulong)elemType),
            FieldBytes(2, Concat(shapeBytes.ToArray())));
        var typeProto = FieldBytes(1, tensorType);
        return Concat(FieldString(1, name), FieldBytes(2, typeProto));
    }

    private static byte[] FieldVarint(int fieldNumber, ulong value)
    {
        using var ms = new MemoryStream();
        WriteVarint(ms, (ulong)((fieldNumber << 3) | 0));
        WriteVarint(ms, value);
        return ms.ToArray();
    }

    private static byte[] FieldString(int fieldNumber, string text) =>
        FieldBytes(fieldNumber, Encoding.UTF8.GetBytes(text));

    private static byte[] FieldBytes(int fieldNumber, byte[] payload)
    {
        using var ms = new MemoryStream();
        WriteVarint(ms, (ulong)((fieldNumber << 3) | 2));
        WriteVarint(ms, (ulong)payload.Length);
        ms.Write(payload);
        return ms.ToArray();
    }

    private static void WriteVarint(Stream s, ulong v)
    {
        while (v >= 0x80)
        {
            s.WriteByte((byte)((v & 0x7F) | 0x80));
            v >>= 7;
        }
        s.WriteByte((byte)v);
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var total = parts.Sum(p => p.Length);
        var result = new byte[total];
        var offset = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, result, offset, p.Length);
            offset += p.Length;
        }
        return result;
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
