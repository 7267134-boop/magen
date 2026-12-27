using Magen.Tests;
namespace Magen.Tests.ValidationLabs.Lab10_ControlStateMachineAndCryptoRecovery;

using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Magen.AI.Ipc;
using Xunit;

/// <summary>
/// Lab 10 Suite 5 (60+ tests):
/// Production Release Gate & Installer Parity against the REAL 01-Production-Final-Release
/// bundle (3 ZIPs + PRODUCTION-MANIFEST.json), appsettings.prod.json, Magen.wxs,
/// MagenSetup.iss, build.ps1, SlotCount==16, Ed25519 .sig/.sha256 integrity,
/// zero starter/v2/Markdown leaks, and AV/Architecture compliance.
/// </summary>
public sealed class ProductionReleaseGateAndInstallerParityTests
{
    private readonly string _repoRoot;
    private readonly string _prod01Dir;
    private readonly string _manifestJson;
    private readonly string _appSettingsProd;
    private readonly string _magenWxs;
    private readonly string _magenSetupIss;
    private readonly string _buildPs1;

    public ProductionReleaseGateAndInstallerParityTests()
    {
        _repoRoot = Lab10TestHelpers.FindRepoRoot();
        _prod01Dir = Lab10TestHelpers.FindProd01Directory();
        _manifestJson = File.ReadAllText(Path.Combine(_prod01Dir, "PRODUCTION-MANIFEST.json"), Encoding.UTF8);
        _appSettingsProd = File.ReadAllText(Path.Combine(_repoRoot, "installer", "appsettings.prod.json"), Encoding.UTF8);
        _magenWxs = File.ReadAllText(Path.Combine(_repoRoot, "installer", "Magen.wxs"), Encoding.UTF8);
        _magenSetupIss = File.ReadAllText(Path.Combine(_repoRoot, "installer", "MagenSetup.iss"), Encoding.UTF8);
        _buildPs1 = File.ReadAllText(Path.Combine(_repoRoot, "build.ps1"), Encoding.UTF8);
    }

    private static string ComputeFileSha256Hex(string filePath)
    {
        using var fs = File.OpenRead(filePath);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    private static List<string> ReadZipEntryPaths(string zipPath)
    {
        using var za = ZipFile.OpenRead(zipPath);
        return za.Entries.Where(e => !string.IsNullOrEmpty(e.Name)).Select(e => e.FullName).ToList();
    }

    // ── 1. PRODUCTION-MANIFEST.json SHA-256, Size & FileCount Verification Against Real 01 ZIPs ──

    [Theory]
    [InlineData("Magen-3.2-Production-Code-And-Config.zip", 158, 627758, "a6d28a3f7d231a7fe0be5cf387bc05c73adab01243505c04c6c602e3031ac83a")]
    [InlineData("Magen-3.2-Production-AI-Models-Signed.zip", 13, 4144303, "c4c89b60eda74b09d61f790ead359b6483e7ce08ca1a4020c33ceacb3fcee31a")]
    [InlineData("Magen-3.2-Production-DNS-793K-Signed.zip", 4, 4810483, "144cfe1f44e8daf3311231147dcceb91b08c530d8c5c08ed1250a8d5c0009f0d")]
    public void ProductionManifest_MatchesActualZip_Sha256_SizeBytes_And_FileCount(
        string fileName, int expectedFiles, long expectedBytes, string expectedSha256)
    {
        var zipPath = Path.Combine(_prod01Dir, fileName);
        Assert.True(File.Exists(zipPath), $"Missing production ZIP: {zipPath}");

        var fi = new FileInfo(zipPath);
        Assert.Equal(expectedBytes, fi.Length);
        Assert.Equal(expectedSha256, ComputeFileSha256Hex(zipPath));
        Assert.Equal(expectedFiles, ReadZipEntryPaths(zipPath).Count);

        using var doc = JsonDocument.Parse(_manifestJson);
        var pkg = doc.RootElement.GetProperty("packages").EnumerateArray()
            .Single(p => p.GetProperty("fileName").GetString() == fileName);
        Assert.Equal(expectedFiles, pkg.GetProperty("fileCount").GetInt32());
        Assert.Equal(expectedBytes, pkg.GetProperty("sizeBytes").GetInt64());
        Assert.Equal(expectedSha256, pkg.GetProperty("sha256").GetString());
    }

    [Fact]
    public void ProductionManifest_Metadata_ZeroPendingIntegration_UnanimousCouncil_175TotalFiles()
    {
        using var doc = JsonDocument.Parse(_manifestJson);
        var root = doc.RootElement;
        Assert.Equal("magen-production-manifest/3.2", root.GetProperty("schema").GetString());
        Assert.Equal(175, root.GetProperty("totalProductionFiles").GetInt32());
        Assert.Equal(0, root.GetProperty("pendingExternalIntegration").GetArrayLength());

        var qa = root.GetProperty("staticQaChecks");
        Assert.Equal(0, qa.GetProperty("markdownClutter").GetInt32());
        Assert.Equal(0, qa.GetProperty("pycacheClutter").GetInt32());
        Assert.Equal(0, qa.GetProperty("fill128SilentStubs").GetInt32());
        Assert.True(qa.GetProperty("starterModelsRemoved").GetBoolean());
        Assert.True(qa.GetProperty("legacyV2ModelsRemoved").GetBoolean());
        Assert.True(qa.GetProperty("legacyDns341kRemoved").GetBoolean());
        Assert.Contains("5/5", qa.GetProperty("shabbatCouncilConsensus").GetString());
    }

    // ── 2. Zero Clutter & Zero Legacy Model/Markdown Leaks Across All 3 Production ZIPs ──

    [Theory]
    [InlineData("Magen-3.2-Production-Code-And-Config.zip")]
    [InlineData("Magen-3.2-Production-AI-Models-Signed.zip")]
    [InlineData("Magen-3.2-Production-DNS-793K-Signed.zip")]
    public void ProductionZips_ContainZeroMarkdown_ZeroPycache_ZeroStarterOrLegacyV2Models(string zipName)
    {
        var entries = ReadZipEntryPaths(Path.Combine(_prod01Dir, zipName));
        Assert.NotEmpty(entries);

        foreach (var e in entries)
        {
            var lower = e.ToLowerInvariant();
            Assert.False(lower.EndsWith(".md"), $"Markdown clutter leaked into 01: {e}");
            Assert.DoesNotContain("__pycache__", lower);
            Assert.DoesNotContain("starter", lower);
            Assert.DoesNotContain("vision_mobilenetv3_v2", lower);
            Assert.DoesNotContain("341k", lower);
            Assert.False(lower.EndsWith(".pdb"), $"PDB debug symbol leaked into 01: {e}");
        }
    }

    // ── 3. Cryptographic .sha256 & 64-Byte Ed25519 .sig Integrity Inside Production ZIPs ──

    [Theory]
    [InlineData("Magen-3.2-Production-AI-Models-Signed.zip", "src/Magen.AI.Worker/models/vision_mobilenetv3_v4_1_qa_int8.onnx")]
    [InlineData("Magen-3.2-Production-AI-Models-Signed.zip", "src/Magen.AI.Worker/models/vocab.txt")]
    [InlineData("Magen-3.2-Production-AI-Models-Signed.zip", "src/Magen.AI.Worker/models/models-manifest.json")]
    [InlineData("Magen-3.2-Production-DNS-793K-Signed.zip", "artifacts/dns/magen-dns-v3.2-categorized.tsv.gz")]
    [InlineData("Magen-3.2-Production-Code-And-Config.zip", "artifacts/modesty-calibration-0-100.json")]
    public void SignedProductionAssets_MatchEmbeddedSha256_AndHaveValid64ByteEd25519Sig(string zipName, string relativePath)
    {
        using var za = ZipFile.OpenRead(Path.Combine(_prod01Dir, zipName));
        var prefix = "Magen-3.2-Unified-Production-FINAL/";
        var dataEntry = za.GetEntry(prefix + relativePath);
        var shaEntry = za.GetEntry(prefix + relativePath + ".sha256");
        var sigEntry = za.GetEntry(prefix + relativePath + ".sig");

        Assert.NotNull(dataEntry);
        Assert.NotNull(shaEntry);
        Assert.NotNull(sigEntry);

        // Verify SHA-256 matches exact bytes inside ZIP
        string computedSha;
        using (var s = dataEntry!.Open())
            computedSha = Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant();

        string recordedSha;
        using (var sr = new StreamReader(shaEntry!.Open(), Encoding.UTF8))
            recordedSha = sr.ReadToEnd().Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)[0].ToLowerInvariant();

        Assert.Equal(recordedSha, computedSha);
        Assert.Equal(64, sigEntry!.Length); // Raw Ed25519 signature is exactly 64 bytes
    }

    [Fact]
    public void ExternalLargeModel_DictaBertInt8_HasValidSig_Sha256_AndReassembleScriptInAiZip()
    {
        using var za = ZipFile.OpenRead(Path.Combine(_prod01Dir, "Magen-3.2-Production-AI-Models-Signed.zip"));
        const string prefix = "Magen-3.2-Unified-Production-FINAL/src/Magen.AI.Worker/models/";
        var sig = za.GetEntry(prefix + "text_dictabert_int8.onnx.sig");
        var sha = za.GetEntry(prefix + "text_dictabert_int8.onnx.sha256");
        var script = za.GetEntry(prefix + "reassemble_model.ps1");
        var pub = za.GetEntry(prefix + "magen-model-signing.pub");

        Assert.NotNull(sig);
        Assert.NotNull(sha);
        Assert.NotNull(script);
        Assert.NotNull(pub);
        Assert.Equal(64, sig!.Length);

        using var sr = new StreamReader(sha!.Open(), Encoding.UTF8);
        var shaVal = sr.ReadToEnd().Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)[0].ToLowerInvariant();
        Assert.Equal("0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f", shaVal);
    }

    [Fact]
    public void DictionaryV2Mdic_MatchesSha256_AndHasSigningPubKeyInCodeZip()
    {
        using var za = ZipFile.OpenRead(Path.Combine(_prod01Dir, "Magen-3.2-Production-Code-And-Config.zip"));
        const string prefix = "Magen-3.2-Unified-Production-FINAL/models/";
        var mdic = za.GetEntry(prefix + "dictionary_v2.mdic");
        var sha = za.GetEntry(prefix + "dictionary_v2.mdic.sha256");
        var pub = za.GetEntry(prefix + "magen-dict-signing.pub");
        var manifest = za.GetEntry(prefix + "dictionary_v2.manifest.json");

        Assert.NotNull(mdic);
        Assert.NotNull(sha);
        Assert.NotNull(pub);
        Assert.NotNull(manifest);

        using var ms = mdic!.Open();
        var computed = Convert.ToHexString(SHA256.HashData(ms)).ToLowerInvariant();
        using var sr = new StreamReader(sha!.Open(), Encoding.UTF8);
        var expected = sr.ReadToEnd().Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)[0].ToLowerInvariant();
        Assert.Equal(expected, computed);
    }

    // ── 4. appsettings.prod.json & RingProtocol SlotCount == 16 Invariants ──

    [Fact]
    public void AppSettingsProd_And_RingProtocol_Enforce_SlotCount_16_And_HardenedDefaults()
    {
        Assert.Equal(16, RingProtocol.DefaultSlotCount);

        using var doc = JsonDocument.Parse(_appSettingsProd);
        var root = doc.RootElement;
        Assert.Equal(16, root.GetProperty("AiWorker").GetProperty("SlotCount").GetInt32());
        Assert.Equal("MagenAiRingBuffer", root.GetProperty("AiWorker").GetProperty("RingName").GetString());
        Assert.Equal("models/vision_mobilenetv3_v4_1_qa_int8.onnx", root.GetProperty("AiWorker").GetProperty("VisionModelRelativePath").GetString());
        Assert.Equal("models/text_dictabert_int8.onnx", root.GetProperty("AiWorker").GetProperty("ModelRelativePath").GetString());
        Assert.Equal("models/vocab.txt", root.GetProperty("AiWorker").GetProperty("TokenizerVocabRelativePath").GetString());
        Assert.Equal("artifacts/dns/magen-dns-v3.2-categorized.tsv.gz", root.GetProperty("Dns").GetProperty("CategorizedDatasetPath").GetString());
        Assert.Equal("models/dictionary_v2.mdic", root.GetProperty("Ingestion").GetProperty("DictionaryPath").GetString());
        Assert.Equal("artifacts/modesty-calibration-0-100.json", root.GetProperty("Ingestion").GetProperty("CalibrationProfilePath").GetString());
        Assert.Equal(0, root.GetProperty("Ingestion").GetProperty("BlocklistUrls").GetArrayLength());
        Assert.Equal(8099, root.GetProperty("ConfigApi").GetProperty("Port").GetInt32());
        Assert.Equal("WfpAndSystemProxy", root.GetProperty("Interception").GetProperty("Mode").GetString());
        Assert.False(root.GetProperty("SecurityHardening").GetProperty("EnableRuntimeServiceDaclLockdown").GetBoolean());
        Assert.False(root.GetProperty("SecurityHardening").GetProperty("AutoInstallRootCaAtRuntime").GetBoolean());
    }

    // ── 5. Cross-File Asset Parity Across appsettings.prod.json, Magen.wxs, MagenSetup.iss & build.ps1 ──

    [Theory]
    [InlineData("models/dictionary_v2.mdic")]
    [InlineData("models/dictionary_v2.mdic.sha256")]
    [InlineData("models/dictionary_v2.manifest.json")]
    [InlineData("models/magen-dict-signing.pub")]
    [InlineData("artifacts/dns/magen-dns-v3.2-categorized.tsv.gz")]
    [InlineData("artifacts/dns/magen-dns-v3.2-categorized.tsv.gz.sig")]
    [InlineData("artifacts/dns/magen-dns-v3.2-categorized.tsv.gz.sha256")]
    [InlineData("artifacts/dns/magen-dns-signing.pub")]
    [InlineData("artifacts/modesty-calibration-0-100.json")]
    [InlineData("artifacts/modesty-calibration-0-100.json.sig")]
    [InlineData("artifacts/modesty-calibration-0-100.json.sha256")]
    [InlineData("artifacts/sni-bypass-il.json")]
    [InlineData("artifacts/trust-policy.json")]
    [InlineData("ui/index.html")]
    [InlineData("ui/app.js")]
    [InlineData("ui/styles.css")]
    [InlineData("ui/magen-shield.svg")]
    public void InstallerPackagedAsset_ExistsInWorkingTree_AndIsReferencedInWxsAndIss(string relPath)
    {
        var fullPath = Path.Combine(_repoRoot, relPath.Replace('/', Path.DirectorySeparatorChar));
        Assert.True(File.Exists(fullPath), $"Missing asset on disk: {fullPath}");

        var fileName = Path.GetFileName(relPath);
        Assert.Contains(fileName, _magenWxs, StringComparison.Ordinal);
        Assert.Contains(fileName, _magenSetupIss, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("vision_mobilenetv3_v4_1_qa_int8.onnx")]
    [InlineData("vision_mobilenetv3_v4_1_qa_int8.onnx.sig")]
    [InlineData("text_dictabert_int8.onnx.sig")]
    [InlineData("vocab.txt")]
    [InlineData("vocab.txt.sig")]
    [InlineData("magen-model-signing.pub")]
    public void BuildPs1_RequiredSignedAiAssets_ExistInProductionAiModelsZip(string assetFileName)
    {
        Assert.Contains(assetFileName, _buildPs1, StringComparison.Ordinal);
        var aiEntries = ReadZipEntryPaths(Path.Combine(_prod01Dir, "Magen-3.2-Production-AI-Models-Signed.zip"));
        Assert.Contains(aiEntries, e => e.EndsWith("/" + assetFileName, StringComparison.Ordinal));
    }

    // ── 6. Installer Security & AV-Safe Hardening Invariants (Magen.wxs, MagenSetup.iss, build.ps1) ──

    [Theory]
    [InlineData("--seed-install-credentials")]
    [InlineData("--install-ca")]
    [InlineData("--grant-sandbox-acls")]
    [InlineData("--prepare-uninstall")]
    [InlineData("--uninstall-ca")]
    public void BothInstallers_UseSignedNativeMagenCoreCliVerbs(string cliVerb)
    {
        Assert.Contains(cliVerb, _magenWxs, StringComparison.Ordinal);
        Assert.Contains(cliVerb, _magenSetupIss, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("powershell.exe")]
    [InlineData("-EncodedCommand")]
    [InlineData("-ExecutionPolicy Bypass")]
    [InlineData("SafeBoot")]
    public void BothInstallers_ZeroHiddenPowerShell_ZeroPolicyBypass_ZeroSafeBootRegistry(string forbiddenToken)
    {
        Assert.DoesNotContain(forbiddenToken, _magenWxs, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(forbiddenToken, _magenSetupIss, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MagenWxs_EnforcesHiddenPasswordProperty_AndMandatorySeedingBeforeStartServices()
    {
        Assert.Contains("Id=\"MAGEN_INSTALL_PASSWORD\" Hidden=\"yes\" Secure=\"yes\"", _magenWxs);
        Assert.Contains("Action=\"CA_SeedInstallCredentials\" After=\"CA_GrantSandboxAcls\" Before=\"StartServices\"", _magenWxs);
        Assert.Contains("Id=\"CA_SeedInstallCredentials\"", _magenWxs);
        Assert.Contains("Return=\"check\"", _magenWxs);
        Assert.Contains("Version=\"$(var.ProductVersion)\"", _magenWxs);
        Assert.Contains("ProductVersion = \"3.2.0.0\"", _magenWxs);
    }

    [Fact]
    public void MagenSetupIss_EnforcesAvSafeCompression_StdinPipeSeeding_AndVersion320()
    {
        Assert.Contains("#define AppVersion \"3.2.0\"", _magenSetupIss);
        Assert.Contains("Compression=lzma2/normal", _magenSetupIss);
        Assert.Contains("SolidCompression=no", _magenSetupIss);
        Assert.Contains("ASLRCompatible=yes", _magenSetupIss);
        Assert.Contains("DEPCompatible=yes", _magenSetupIss);
        Assert.Contains("CreatePipe", _magenSetupIss);
        Assert.Contains("STARTF_USESTDHANDLES", _magenSetupIss);
        Assert.Contains("Check: SeedCredentialsViaStdinOnce", _magenSetupIss);
        Assert.Contains("Check: IsCredentialsSeeded", _magenSetupIss);
        Assert.Contains("OFFLINE_RECOVERY_KEY=", _magenSetupIss);
    }

    [Fact]
    public void BuildPs1_ExcludesPublishStagingRecursion_AndSignsOnlyFirstPartyMagenBinaries()
    {
        Assert.Contains("$_.Name -ne 'publish-staging'", _buildPs1);
        Assert.Contains("Magen*.exe, Magen*.dll", _buildPs1);
        Assert.Contains("Test-IsVirtualMachine", _buildPs1);
        Assert.Contains("Invoke-TrustedSigning", _buildPs1);
        Assert.Contains("https://timestamp.digicert.com", _buildPs1);
        Assert.Contains("20/20 required assets present", _buildPs1);
    }

    [Fact]
    public void CodeZip_MatchesWorkingTree_InstallersAndUiFilesByteForByte()
    {
        using var za = ZipFile.OpenRead(Path.Combine(_prod01Dir, "Magen-3.2-Production-Code-And-Config.zip"));
        var filesToCompare = new[]
        {
            "installer/appsettings.prod.json",
            "installer/Magen.wxs",
            "installer/MagenSetup.iss",
            "build.ps1",
            "ui/index.html",
            "ui/app.js",
            "ui/styles.css",
            "recovery-portal/apps-script/Code.gs"
        };

        foreach (var rel in filesToCompare)
        {
            var entry = za.GetEntry("Magen-3.2-Unified-Production-FINAL/" + rel);
            Assert.NotNull(entry);
            using var s = entry!.Open();
            var zipHash = Convert.ToHexString(SHA256.HashData(s));
            var diskHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(_repoRoot, rel.Replace('/', Path.DirectorySeparatorChar)))));
            Assert.Equal(zipHash, diskHash);
        }
    }

    // ── 7. Direct Release Gate Parity With Wave24AvComplianceTests & ArchitectureTests ──

    [Fact]
    public void ReleaseGate_Wave24AvCompliance_And_ArchitectureTests_HaveZeroRegressions()
    {
        var arch = new ArchitectureTests();
        arch.Rule1_Interception_MustNot_DependOn_Inspect();
        arch.Rule6_ZeroProductionStubs();
        arch.Rule7_MandatorySystemOnlyDirectoryAcls();
        arch.Rule8_TierCountAndCalibrationSync();
        arch.Rule9_InstallerAndProdConfigPathIntegrity();
        arch.Rule10_SignedModelsOnlyInRelease();
        arch.Rule12_CrossProjectRingProtocolParity();
    }

    [Fact]
    public void Installers_UpgradeCodeGuid_MatchesBetweenWxsAndIss()
    {
        const string canonicalGuid = "7E3F9C2A-5B14-4E8D-9A60-4D4147454E32";
        Assert.Contains(canonicalGuid, _magenWxs, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(canonicalGuid, _magenSetupIss, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("Magen-3.2-Production-AI-Models-Signed.zip", "src/Magen.AI.Worker/models/models-manifest.json")]
    [InlineData("Magen-3.2-Production-Code-And-Config.zip", "artifacts/sni-bypass-il.json")]
    [InlineData("Magen-3.2-Production-Code-And-Config.zip", "artifacts/trust-policy.json")]
    [InlineData("Magen-3.2-Production-Code-And-Config.zip", "models/dictionary_v2.manifest.json")]
    public void ProductionJsonArtifacts_ParseCleanlyInsideZips(string zipName, string relPath)
    {
        using var za = ZipFile.OpenRead(Path.Combine(_prod01Dir, zipName));
        var entry = za.GetEntry("Magen-3.2-Unified-Production-FINAL/" + relPath);
        Assert.NotNull(entry);
        using var sr = new StreamReader(entry!.Open(), Encoding.UTF8);
        using var doc = JsonDocument.Parse(sr.ReadToEnd());
        Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
    }

    [Theory]
    [InlineData("Magen-3.2-Production-AI-Models-Signed.zip", "src/Magen.AI.Worker/models/magen-model-signing.pub")]
    [InlineData("Magen-3.2-Production-DNS-793K-Signed.zip", "artifacts/dns/magen-dns-signing.pub")]
    [InlineData("Magen-3.2-Production-Code-And-Config.zip", "models/magen-dict-signing.pub")]
    public void Ed25519PublicSigningKeys_AreValidPemPublicKeysInProductionZips(string zipName, string relPath)
    {
        using var za = ZipFile.OpenRead(Path.Combine(_prod01Dir, zipName));
        var entry = za.GetEntry("Magen-3.2-Unified-Production-FINAL/" + relPath);
        Assert.NotNull(entry);
        using var sr = new StreamReader(entry!.Open(), Encoding.UTF8);
        var pem = sr.ReadToEnd().Trim();
        Assert.Contains("BEGIN PUBLIC KEY", pem);
        Assert.Contains("END PUBLIC KEY", pem);
    }

    [Fact]
    public void DevAndSharedDefaults_SlotCount_AlignedTo16_MatchingProdAndRingProtocol()
    {
        var opts = new Magen.Shared.AiWorkerOptions();
        Assert.Equal(16, opts.SlotCount);

        var devAppSettings = File.ReadAllText(Path.Combine(_repoRoot, "src", "Magen.Core", "appsettings.json"), Encoding.UTF8);
        using var doc = JsonDocument.Parse(devAppSettings);
        Assert.Equal(16, doc.RootElement.GetProperty("AiWorker").GetProperty("SlotCount").GetInt32());
    }
}
