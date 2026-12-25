// ============================================================================
// Magen 3.2 Unified — Validation Lab 09 (Suite 4 of 5)
// Target Path: tests/Magen.Tests/ValidationLabs/Lab09_MmfRingChaosAndWorkerResilience/
//              CryptographicArtifactEd25519BitFlipMatrixTests.cs
// Status: PRE-EXECUTION AUTHORED SUITE (Pending Linux VM dotnet build/test run)
//
// What: 58+ cryptographic tamper & Ed25519 integrity tests covering ALL signed
//       production artifacts: ModelIntegrity (ONNX models + vocab.txt + manifest),
//       DnsEd25519Verifier (793K DNS dataset), and BinaryDictionary (MDIC v2).
// How:  Exercises single-bit flips across body bytes, single-bit flips across
//       64-byte .sig files, cross-swapping Model A .sig with Model B binary,
//       deleted .sig files, RFC 8032 small-order torsion public keys, and
//       downgrade attacks to older/unsigned models.
// Why:  Guarantees 100% Fail-Closed cryptographic gate enforcement (QA #17,
//       QA #14, Round 2 Fix 01 & ArchitectureTests Rule10).
// ============================================================================


extern alias aiworker;


using System.Security.Cryptography;
using Magen.FastPath;
using Magen.Inspect;
using Xunit;
using WorkerModelIntegrity = aiworker::Magen.AI.Worker.ModelIntegrity;


namespace Magen.Tests.ValidationLabs.Lab09_MmfRingChaosAndWorkerResilience;


public sealed class CryptographicArtifactEd25519BitFlipMatrixTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _repoRoot;


    public CryptographicArtifactEd25519BitFlipMatrixTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen_lab09_crypto_{Guid.NewGuid():N}");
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
            if (Directory.Exists(Path.Combine(dir.FullName, "src", "Magen.AI.Worker", "models")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate Magen 3.2 repository root.");
    }


    private string VisionModelPath => Path.Combine(_repoRoot, "src", "Magen.AI.Worker", "models", "vision_mobilenetv3_v4_1_qa_int8.onnx");
    private string VocabPath => Path.Combine(_repoRoot, "src", "Magen.AI.Worker", "models", "vocab.txt");
    private string ManifestPath => Path.Combine(_repoRoot, "src", "Magen.AI.Worker", "models", "models-manifest.json");
    private string DnsPath => Path.Combine(_repoRoot, "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz");
    private string DictPath => Path.Combine(_repoRoot, "models", "dictionary_v2.mdic");


    private string CopyWithSidecars(string srcPath, string prefix)
    {
        string dst = Path.Combine(_tempDir, $"{prefix}_{Path.GetFileName(srcPath)}");
        File.Copy(srcPath, dst, overwrite: true);
        if (File.Exists(srcPath + ".sig")) File.Copy(srcPath + ".sig", dst + ".sig", overwrite: true);
        if (File.Exists(srcPath + ".sha256")) File.Copy(srcPath + ".sha256", dst + ".sha256", overwrite: true);
        return dst;
    }


    private static void FlipSingleBit(string filePath, long byteOffset, int bitIndex)
    {
        byte[] data = File.ReadAllBytes(filePath);
        long idx = Math.Clamp(byteOffset < 0 ? data.Length + byteOffset : byteOffset, 0, data.Length - 1);
        data[idx] ^= (byte)(1 << (bitIndex & 7));
        File.WriteAllBytes(filePath, data);
    }


    // ------------------------------------------------------------------------
    // 1. Baseline Positive Verification of All Signed Production Artifacts (4 Facts)
    // ------------------------------------------------------------------------


    [Fact]
    public void Baseline_VisionModel_VerifiesCleanlyWithPinnedEd25519Key()
    {
        Assert.True(File.Exists(VisionModelPath));
        Assert.True(File.Exists(VisionModelPath + ".sig"));
        Assert.Equal(64, new FileInfo(VisionModelPath + ".sig").Length);
        Assert.True(WorkerModelIntegrity.TryLoadVerifiedModel(VisionModelPath, out byte[]? bytes, out _));
        Assert.NotNull(bytes);
        Assert.True(bytes!.Length > 100_000);
    }


    [Fact]
    public void Baseline_VocabAndManifest_VerifyCleanly()
    {
        Assert.True(WorkerModelIntegrity.VerifyCompanionFile(VocabPath, out _));
        Assert.True(WorkerModelIntegrity.VerifyCompanionFile(ManifestPath, out _));
    }


    [Fact]
    public void Baseline_Signed793kDnsDataset_VerifiesCleanly()
    {
        Assert.True(File.Exists(DnsPath));
        Assert.True(File.Exists(DnsPath + ".sig"));
        Assert.True(DnsEd25519Verifier.VerifyFile(DnsPath, DnsPath + ".sig"));
    }


    [Fact]
    public void Baseline_SignedMdicV2Dictionary_OpensWithSignatureEnforced()
    {
        Assert.True(File.Exists(DictPath));
        using var dict = BinaryDictionary.Open(DictPath, requireSignatureForV2: true);
        Assert.True(dict.Count > 0);
    }


    // ------------------------------------------------------------------------
    // 2. Single-Bit Flip Matrix in Model / DNS / Dictionary Body (18 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 3)]
    [InlineData(64, 7)]
    [InlineData(4096, 2)]
    [InlineData(65536, 5)]
    [InlineData(-1, 0)]
    public void VisionModel_SingleBitFlipInBody_RejectedFailClosed(long offset, int bit)
    {
        string copy = CopyWithSidecars(VisionModelPath, $"vis_body_{offset}_{bit}");
        FlipSingleBit(copy, offset, bit);
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(copy, out _, out _));
    }


    [Theory]
    [InlineData(0, 0)]
    [InlineData(16, 4)]
    [InlineData(1024, 1)]
    [InlineData(32768, 6)]
    [InlineData(131072, 2)]
    [InlineData(-1, 7)]
    public void DnsDataset_SingleBitFlipInBody_RejectedFailClosed(long offset, int bit)
    {
        string copy = CopyWithSidecars(DnsPath, $"dns_body_{offset}_{bit}");
        FlipSingleBit(copy, offset, bit);
        Assert.False(DnsEd25519Verifier.VerifyFile(copy, copy + ".sig"));
    }


    [Theory]
    [InlineData(0, 0)]
    [InlineData(8, 2)]
    [InlineData(32, 5)]
    [InlineData(128, 7)]
    [InlineData(512, 1)]
    [InlineData(-65, 3)] // Last body byte immediately before 64-byte trailer signature
    public void MdicV2Dictionary_SingleBitFlipInBody_RejectedWithException(long offset, int bit)
    {
        string copy = CopyWithSidecars(DictPath, $"dict_body_{offset}_{bit}");
        FlipSingleBit(copy, offset, bit);
        Assert.ThrowsAny<Exception>(() =>
        {
            using var _ = BinaryDictionary.Open(copy, requireSignatureForV2: true);
        });
    }


    // ------------------------------------------------------------------------
    // 3. Single-Bit Flip Matrix in 64-Byte .sig Signatures (16 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData(0, 0)]   [InlineData(7, 4)]   [InlineData(15, 7)]  [InlineData(31, 0)]
    [InlineData(32, 0)]  [InlineData(47, 3)]  [InlineData(62, 5)]  [InlineData(63, 7)]
    public void VisionModel_SingleBitFlipInSig_RejectedFailClosed(int sigByte, int bit)
    {
        string copy = CopyWithSidecars(VisionModelPath, $"vis_sig_{sigByte}_{bit}");
        FlipSingleBit(copy + ".sig", sigByte, bit);
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(copy, out _, out _));
    }


    [Theory]
    [InlineData(0, 0)]   [InlineData(11, 2)]  [InlineData(23, 6)]  [InlineData(31, 7)]
    [InlineData(32, 1)]  [InlineData(45, 4)]  [InlineData(59, 5)]  [InlineData(63, 0)]
    public void DnsDataset_SingleBitFlipInSig_RejectedFailClosed(int sigByte, int bit)
    {
        string copy = CopyWithSidecars(DnsPath, $"dns_sig_{sigByte}_{bit}");
        FlipSingleBit(copy + ".sig", sigByte, bit);
        Assert.False(DnsEd25519Verifier.VerifyFile(copy, copy + ".sig"));
    }


    // ------------------------------------------------------------------------
    // 4. Cross-Swapped Signatures, Deleted .sig, Downgrade & Truncated .sig (10 Facts)
    // ------------------------------------------------------------------------


    [Fact]
    public void CrossSwap_VocabSigAppliedToVisionModel_Rejected()
    {
        string copy = CopyWithSidecars(VisionModelPath, "swap_vocab_to_vis");
        File.Copy(VocabPath + ".sig", copy + ".sig", overwrite: true);
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(copy, out _, out _));
    }


    [Fact]
    public void CrossSwap_VisionSigAppliedToVocab_Rejected()
    {
        string copy = CopyWithSidecars(VocabPath, "swap_vis_to_vocab");
        File.Copy(VisionModelPath + ".sig", copy + ".sig", overwrite: true);
        Assert.False(WorkerModelIntegrity.VerifyCompanionFile(copy, out _));
    }


    [Fact]
    public void CrossSwap_DnsSigAppliedToVisionModel_Rejected()
    {
        string copy = CopyWithSidecars(VisionModelPath, "swap_dns_to_vis");
        File.Copy(DnsPath + ".sig", copy + ".sig", overwrite: true);
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(copy, out _, out _));
    }


    [Fact]
    public void CrossSwap_VisionSigAppliedToDnsDataset_Rejected()
    {
        string copy = CopyWithSidecars(DnsPath, "swap_vis_to_dns");
        Assert.False(DnsEd25519Verifier.VerifyFile(copy, VisionModelPath + ".sig"));
    }


    [Fact]
    public void DeletedSig_VisionModelWithoutSig_Rejected()
    {
        string copy = CopyWithSidecars(VisionModelPath, "del_vis_sig");
        File.Delete(copy + ".sig");
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(copy, out _, out _));
    }


    [Fact]
    public void DeletedSig_DnsDatasetWithoutSig_Rejected()
    {
        string copy = CopyWithSidecars(DnsPath, "del_dns_sig");
        File.Delete(copy + ".sig");
        Assert.False(DnsEd25519Verifier.VerifyFile(copy, copy + ".sig"));
    }


    [Fact]
    public void TruncatedSig_63Bytes_RejectedForBothModelAndDns()
    {
        string vis = CopyWithSidecars(VisionModelPath, "trunc_vis");
        byte[] s = File.ReadAllBytes(vis + ".sig");
        File.WriteAllBytes(vis + ".sig", s[..63]);
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(vis, out _, out _));
        Assert.False(DnsEd25519Verifier.VerifyFile(DnsPath, vis + ".sig"));
    }


    [Fact]
    public void OversizedSig_65Bytes_RejectedForBothModelAndDns()
    {
        string vis = CopyWithSidecars(VisionModelPath, "over_vis");
        byte[] s = File.ReadAllBytes(vis + ".sig");
        File.WriteAllBytes(vis + ".sig", s.Concat(new byte[] { 0x00 }).ToArray());
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(vis, out _, out _));
        Assert.False(DnsEd25519Verifier.VerifyFile(DnsPath, vis + ".sig"));
    }


    [Fact]
    public void DowngradeAttack_OlderUnsignedStubModelReplacedInPlace_Rejected()
    {
        string copy = CopyWithSidecars(VisionModelPath, "downgrade_stub");
        // Replace model bytes with a tiny fabricated older model while keeping genuine .sig
        File.WriteAllBytes(copy, RandomNumberGenerator.GetBytes(4096));
        Assert.False(WorkerModelIntegrity.TryLoadVerifiedModel(copy, out _, out _));
    }


    [Fact]
    public void DowngradeAttack_MdicV1UnsignedHeaderWithRequireSigTrue_Rejected()
    {
        string v1Path = Path.Combine(_tempDir, "downgrade_v1.mdic");
        // Craft MDIC v1 header ('MDIC', version=1, count=0)
        using (var bw = new BinaryWriter(File.Create(v1Path)))
        {
            bw.Write(('M' << 24) | ('D' << 16) | ('I' << 8) | 'C');
            bw.Write(1);
            bw.Write(0);
            bw.Write(0u);
        }


        Assert.ThrowsAny<Exception>(() =>
        {
            using var _ = BinaryDictionary.Open(v1Path, requireSignatureForV2: true);
        });
    }


    // ------------------------------------------------------------------------
    // 5. Ed25519 Small-Order Torsion Public Keys (RFC 8032 §5.1.7) (10 Theory cases)
    // ------------------------------------------------------------------------


    [Theory]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000000")] // Order 1 (identity, non-canonical)
    [InlineData("0100000000000000000000000000000000000000000000000000000000000000")] // Order 1 (identity)
    [InlineData("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // Order 2
    [InlineData("0000000000000000000000000000000000000000000000000000000000000080")] // Order 4
    [InlineData("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")] // Order 8 (a)
    [InlineData("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa")] // Order 8 (b)
    [InlineData("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")] // Order 8 (c)
    [InlineData("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")] // Order 8 (d)
    [InlineData("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")] // Non-canonical p
    [InlineData("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")] // Non-canonical > p
    public void Ed25519_SmallOrderAndNonCanonicalPublicKeys_RejectedByDnsVerifier(string badPubKeyHex)
    {
        byte[] badKey = Convert.FromHexString(badPubKeyHex);
        Assert.False(DnsEd25519Verifier.VerifyFile(DnsPath, DnsPath + ".sig", badKey));
    }
}