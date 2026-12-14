extern alias aiworker;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Magen.FastPath;
using Xunit;
using WorkerModelIntegrity = aiworker::Magen.AI.Worker.ModelIntegrity;
using WorkerMain = aiworker::Magen.AI.Worker.WorkerMain;

namespace Magen.Tests.Wave34;

/// <summary>
/// Wave34 Suite 01 — Cryptographic Ed25519 Release Keyring, v4.7/v3.6/v3.4 Model Verification,
/// and Tamper/Bit-Flip/Cross-Swap Fail-Closed Matrix (~120 parametric tests).
/// </summary>
public sealed class Wave34_01_Ed25519ReleaseKeyringAndVisionModelsTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _repoRoot;

    public Wave34_01_Ed25519ReleaseKeyringAndVisionModelsTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen_w34_01_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _repoRoot = LocateRepoRoot();
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); }
        catch { }
    }

    private static string LocateRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "models", "v3.6-production")) &&
                Directory.Exists(Path.Combine(dir.FullName, "src", "Magen.AI.Worker", "models")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate Magen repository root.");
    }

    [Fact]
    public void PinnedReleaseKeyring_ContainsFourDistinctValid32ByteKeys()
    {
        Assert.Equal(4, WorkerModelIntegrity.PinnedReleasePublicKeys32.Length);
        var unique = new HashSet<string>(StringComparer.Ordinal);
        foreach (var key in WorkerModelIntegrity.PinnedReleasePublicKeys32)
        {
            Assert.Equal(32, key.Length);
            Assert.True(unique.Add(Convert.ToHexString(key)), "Duplicate pinned key detected");
        }
    }

    [Fact]
    public void WorkerMain_DefaultVisionModelCandidates_PrioritizesVisionV47()
    {
        var ladder = WorkerMain.DefaultVisionModelCandidates;
        Assert.NotEmpty(ladder);
        int idx70 = Array.IndexOf(ladder, "magen-vision-v7.0-ultra-int8-fast.onnx");
        int idx60 = Array.IndexOf(ladder, "magen-vision-v6.0-ultra-int8-fast.onnx");
        int idx47 = Array.IndexOf(ladder, "magen-vision-v4.7-ultra-fp32.onnx");
        int idx41 = Array.IndexOf(ladder, "vision_mobilenetv3_v4_1_qa_int8.onnx");
        Assert.Equal(0, idx70);
        Assert.True(idx60 > idx70, "v6.0 must remain in the fallback ladder below v7.0");
        Assert.True(idx47 > idx60, "v4.7 must remain in the fallback ladder below v6.0");
        Assert.True(idx41 > idx47, "v4.7 must remain prioritized ahead of legacy v4.1");
    }

    [Theory]
    [InlineData("models/v3.6-production/magen-vision-v4.7-ultra-fp32.onnx")]
    [InlineData("models/v3.6-production/magen-meta-combiner-v3.6.onnx")]
    [InlineData("models/v3.6-production/student_4096_v2_int8.onnx")]
    [InlineData("src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx")]
    [InlineData("src/Magen.AI.Worker/models/magen-vision-v7.0-ultra-int8-fast.onnx")]
    public void SignedProductionOnnxModels_VerifyCleanlyWithPinnedReleaseKeyring(string relativePath)
    {
        string fullPath = Path.Combine(_repoRoot, relativePath.Replace('/', Path.DirectorySeparatorChar));
        Assert.True(File.Exists(fullPath), $"Missing model: {fullPath}");

        bool ok = WorkerModelIntegrity.TryLoadVerifiedModel(fullPath, out byte[] bytes, out string error, requireSignature: true);
        Assert.True(ok, $"Expected verified model '{relativePath}', got error: {error}");
        Assert.True(bytes.Length > 10_000);
    }

    [Theory]
    [InlineData("models/v3.6-production/magen-lexicon-v3.2.mdic")]
    [InlineData("src/Magen.AI.Worker/models/vocab.txt")]
    [InlineData("src/Magen.AI.Worker/models/models-manifest.json")]
    public void SignedProductionCompanionFiles_VerifyCleanlyWithPinnedReleaseKeyring(string relativePath)
    {
        string fullPath = Path.Combine(_repoRoot, relativePath.Replace('/', Path.DirectorySeparatorChar));
        Assert.True(File.Exists(fullPath), $"Missing companion: {fullPath}");

        bool ok = WorkerModelIntegrity.VerifyCompanionFile(fullPath, out byte[] bytes, out string error);
        Assert.True(ok, $"Expected verified companion '{relativePath}', got error: {error}");
        Assert.NotEmpty(bytes);
    }

    [Fact]
    public void Signed793kDnsDataset_VerifiesCleanlyWithPinnedDnsEd25519Key()
    {
        string dnsPath = Path.Combine(_repoRoot, "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz");
        Assert.True(File.Exists(dnsPath));
        Assert.True(DnsEd25519Verifier.VerifyFile(dnsPath, dnsPath + ".sig"));
    }

    public static IEnumerable<object[]> SigBitFlipCases()
    {
        for (int byteIdx = 0; byteIdx < 64; byteIdx++)
            yield return new object[] { byteIdx, byteIdx & 7 };
    }

    [Theory]
    [MemberData(nameof(SigBitFlipCases))]
    public void MetaCombinerV36_SingleBitFlipInAnyOf64SignatureBytes_AlwaysRejected(int byteIdx, int bitIdx)
    {
        string src = Path.Combine(_repoRoot, "models", "v3.6-production", "magen-meta-combiner-v3.6.onnx");
        string dst = Path.Combine(_tempDir, $"meta_sigflip_{byteIdx}.onnx");
        File.Copy(src, dst, overwrite: true);
        File.Copy(src + ".sha256", dst + ".sha256", overwrite: true);

        byte[] sig = File.ReadAllBytes(src + ".ed25519.sig");
        Assert.Equal(64, sig.Length);
        sig[byteIdx] ^= (byte)(1 << bitIdx);
        File.WriteAllBytes(dst + ".ed25519.sig", sig);

        bool ok = WorkerModelIntegrity.TryLoadVerifiedModel(dst, out _, out string error, requireSignature: true);
        Assert.False(ok, $"Bit flip at sig[{byteIdx}] bit {bitIdx} must be rejected");
        Assert.Contains("INVALID", error, StringComparison.OrdinalIgnoreCase);
    }

    public static IEnumerable<object[]> BodyBitFlipCases()
    {
        int[] offsets = [0, 1, 7, 16, 64, 255, 1024, 4096, 8192, 16384, 32768, 65536, 100000, 120000, 140000, -1, -2, -16, -64, -1024];
        for (int i = 0; i < offsets.Length; i++)
            yield return new object[] { i, offsets[i], i & 7 };
    }

    [Theory]
    [MemberData(nameof(BodyBitFlipCases))]
    public void MetaCombinerV36_SingleBitFlipInBody_AlwaysRejected(int caseId, int offset, int bitIdx)
    {
        string src = Path.Combine(_repoRoot, "models", "v3.6-production", "magen-meta-combiner-v3.6.onnx");
        string dst = Path.Combine(_tempDir, $"meta_bodyflip_{caseId}.onnx");
        byte[] body = File.ReadAllBytes(src);
        int idx = Math.Clamp(offset < 0 ? body.Length + offset : offset, 0, body.Length - 1);
        body[idx] ^= (byte)(1 << bitIdx);
        File.WriteAllBytes(dst, body);
        File.Copy(src + ".sha256", dst + ".sha256", overwrite: true);
        File.Copy(src + ".ed25519.sig", dst + ".ed25519.sig", overwrite: true);

        bool ok = WorkerModelIntegrity.TryLoadVerifiedModel(dst, out _, out _, requireSignature: true);
        Assert.False(ok, $"Body bit flip at offset {offset} must be rejected");
    }

    [Theory]
    [InlineData("magen-meta-combiner-v3.6.onnx", "student_4096_v2_int8.onnx.ed25519.sig")]
    [InlineData("student_4096_v2_int8.onnx", "magen-meta-combiner-v3.6.onnx.ed25519.sig")]
    [InlineData("magen-meta-combiner-v3.6.onnx", "magen-vision-v4.7-ultra-fp32.onnx.ed25519.sig")]
    [InlineData("student_4096_v2_int8.onnx", "magen-lexicon-v3.2.mdic.ed25519.sig")]
    public void CrossSwappedSignaturesBetweenModels_AlwaysRejected(string modelFile, string wrongSigFile)
    {
        string dir = Path.Combine(_repoRoot, "models", "v3.6-production");
        string src = Path.Combine(dir, modelFile);
        string dst = Path.Combine(_tempDir, $"swap_{modelFile}_{wrongSigFile}");
        File.Copy(src, dst, overwrite: true);
        File.Copy(src + ".sha256", dst + ".sha256", overwrite: true);
        File.Copy(Path.Combine(dir, wrongSigFile), dst + ".ed25519.sig", overwrite: true);

        bool ok = WorkerModelIntegrity.TryLoadVerifiedModel(dst, out _, out string error, requireSignature: true);
        Assert.False(ok);
        Assert.Contains("INVALID", error, StringComparison.OrdinalIgnoreCase);
    }

    public static IEnumerable<object[]> SmallOrderKeys()
    {
        // Known Curve25519 small-order points + degenerate keys
        string[] hexKeys =
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        };
        for (int i = 0; i < hexKeys.Length; i++)
            yield return new object[] { i, Convert.FromHexString(hexKeys[i]) };
    }

    [Theory]
    [MemberData(nameof(SmallOrderKeys))]
    public void DnsEd25519Verifier_RejectsSmallOrderAndInvalidPublicKeys(int idx, byte[] badKey32)
    {
        byte[] msg = System.Text.Encoding.UTF8.GetBytes($"magen-small-order-probe-{idx}");
        byte[] sig = new byte[64];
        sig[0] = 0x01;
        Assert.False(DnsEd25519Verifier.Verify(msg, sig, badKey32));
    }
}
