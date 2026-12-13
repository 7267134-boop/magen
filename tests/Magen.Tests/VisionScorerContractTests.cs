extern alias aiworker;

namespace Magen.Tests;

using System.Buffers.Binary;
using System.Text;
using Magen.Shared;
using Xunit;

// ============================================================================
// VISION SCORER CONTRACT TESTS (Magen 3.7.3 — SCR-20261213-01, T-012)
// Verifies:
// 1. OnnxVisionScorer enforces the 8-class float[1,8] logit contract:
//    allows safe classes {C0, C1, C2} and blocks violation classes {C5, C6, C7},
//    and fails closed on NaN logits (INV-VIS-02).
// ============================================================================
public class VisionScorerContractTests : IDisposable
{
    private readonly string _tempDir =
        Path.Combine(Path.GetTempPath(), $"magen-vision-{Guid.NewGuid():N}");

    public VisionScorerContractTests() => Directory.CreateDirectory(_tempDir);

    // ── 1. OnnxVisionScorer 8-class float logit contract ───────────────────

    [Theory]
    [InlineData(0, ActionDirective.Allow)]           // C0 = Safe General
    [InlineData(1, ActionDirective.Allow)]           // C1 = Safe Face
    [InlineData(2, ActionDirective.Allow)]           // C2 = Modest Clothed
    [InlineData(5, ActionDirective.BlockConnection)] // C5 = Partial Immodest / Sheer
    [InlineData(6, ActionDirective.BlockConnection)] // C6 = Crowd Violation
    [InlineData(7, ActionDirective.BlockConnection)] // C7 = Severe Exposure
    [InlineData(-1, ActionDirective.BlockConnection)] // NaN logit => INV-VIS-02 Fail-Closed
    public void OnnxVisionScorer_Enforces_SemanticLabelContract(int dominantClassIndex, ActionDirective expected)
    {
        var modelPath = Path.Combine(_tempDir, $"vision-class-{dominantClassIndex}.onnx");
        File.WriteAllBytes(modelPath, BuildConstant8ClassLogitsOnnxModel(dominantClassIndex));

        using var scorer = new aiworker::Magen.AI.Worker.OnnxVisionScorer(File.ReadAllBytes(modelPath));
        var bmpBytes = CreateSolidBmp(width: 8, height: 8, r: 40, g: 80, b: 200);

        var result = scorer.ScoreImage(bmpBytes, bmpBytes.Length);

        Assert.Equal(expected, result.Directive);
        if (expected == ActionDirective.BlockConnection)
            Assert.True(result.Probability >= 0.5f);
        else
            Assert.True(result.Probability < 0.5f);

        if (dominantClassIndex < 0)
            Assert.Equal(ReasonCode.FailClosedError, result.Reason);
    }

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
    ///   output "logits": float[1, 8] (dominant class = +12.0f, others = -12.0f; or NaN if index &lt; 0)
    /// </summary>
    private static byte[] BuildConstant8ClassLogitsOnnxModel(int dominantClassIndex)
    {
        var rawFloats = new byte[8 * sizeof(float)];
        for (var c = 0; c < 8; c++)
        {
            float val = dominantClassIndex < 0
                ? float.NaN
                : (c == dominantClassIndex ? 12.0f : -12.0f);
            BinaryPrimitives.WriteInt32LittleEndian(rawFloats.AsSpan(c * 4, 4), BitConverter.SingleToInt32Bits(val));
        }

        // TensorProto: dims=[1, 8], data_type=1 (FLOAT), raw_data (field 9)
        var tensor = Concat(
            FieldVarint(1, 1),
            FieldVarint(1, 8),
            FieldVarint(2, 1),
            FieldBytes(9, rawFloats));

        // AttributeProto: name="value", t=tensor, type=4 (TENSOR)
        var attr = Concat(
            FieldString(1, "value"),
            FieldBytes(5, tensor),
            FieldVarint(20, 4));

        // NodeProto: output="logits", op_type="Constant", attribute=attr
        var node = Concat(
            FieldString(2, "logits"),
            FieldString(4, "Constant"),
            FieldBytes(5, attr));

        // ValueInfoProto for input "images": float[1, 3, 64, 64]
        var inputInfo = BuildValueInfo("images", elemType: 1, 1, 3, 64, 64);

        // ValueInfoProto for output "logits": float[1, 8]
        var outputInfo = BuildValueInfo("logits", elemType: 1, 1, 8);

        // GraphProto
        var graph = Concat(
            FieldBytes(1, node),
            FieldString(2, "vision_contract_graph_v373"),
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
