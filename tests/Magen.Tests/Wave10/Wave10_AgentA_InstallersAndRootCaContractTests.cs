using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Magen.Core;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave10;

/// <summary>
/// Wave 10 (SCR-20261222-10) Track A — Round-2 DeepVerified:
/// Verifies CRIT-21 (WiX zero duplicate Property IDs + deferred JScript CustomAction Seed-MsiCredentials.js + --seed-file wipe),
/// HIGH-86 (Inno UninstallDelete all 6 subdirs + WasAlreadyInstalled captured in InitializeSetup BEFORE [Registry]),
/// HIGH-87 (Inno Pascal Script CloseHandle/ExitProcess declarations + IsValidEmailBasic forward order + silent fail-closed),
/// HIGH-88 (UTF-8 end-to-end across Inno Utf8Encode + Magen.Core Program.SeedInstallCredentialsFromStdinAsync / --seed-file),
/// and HIGH-89 (Install-RootCA.ps1 CN=Magen Local Filtering CA + pathlength=0 + unbroken PowerShell backtick continuation).
/// </summary>
public sealed class Wave10_AgentA_InstallersAndRootCaContractTests
{
    private static readonly string RepoRoot = ResolveRepoRoot();

    private static string ResolveRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate repo root containing src/Magen.sln");
    }

    private static string ReadRepoFile(string relPath) =>
        File.ReadAllText(Path.Combine(RepoRoot, relPath.Replace('/', Path.DirectorySeparatorChar)), Encoding.UTF8);

    // ── CRIT-21: WiX Magen.wxs XML Validity, Zero Duplicate Symbols & JScript STDIN/SeedFile ──

    [Fact]
    public void Crit21_WixMagenWxs_ParsesAsValidXmlWithZeroDuplicatePropertyIds()
    {
        var doc = XDocument.Load(Path.Combine(RepoRoot, "installer", "Magen.wxs"));
        var propIds = doc.Descendants()
            .Where(e => e.Name.LocalName == "Property")
            .Select(e => e.Attribute("Id")?.Value)
            .Where(id => !string.IsNullOrEmpty(id))
            .ToList();

        Assert.NotEmpty(propIds);
        var duplicates = propIds.GroupBy(id => id!, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1)
            .Select(g => g.Key)
            .ToList();
        Assert.Empty(duplicates);
    }

    [Theory]
    [InlineData("MAGEN_PASSWORD", true)]
    [InlineData("MAGEN_TRUSTEE_EMAIL", false)]
    [InlineData("MAGEN_INTENSITY", false)]
    [InlineData("MAGEN_SEED_CONFIRMED", false)]
    public void Crit21_WixProperty_IsDeclaredSecureAndPasswordHidden(string propName, bool mustBeHidden)
    {
        var doc = XDocument.Load(Path.Combine(RepoRoot, "installer", "Magen.wxs"));
        var prop = doc.Descendants().Single(e => e.Name.LocalName == "Property" && e.Attribute("Id")?.Value == propName);
        Assert.Equal("yes", prop.Attribute("Secure")?.Value);
        if (mustBeHidden)
            Assert.Equal("yes", prop.Attribute("Hidden")?.Value);
    }

    [Fact]
    public void Crit21_WixLaunchCondition_RequiresInstalledOrMagenPassword()
    {
        string wxs = ReadRepoFile("installer/Magen.wxs");
        Assert.Matches(@"<Launch\s+[^>]*Condition=""Installed OR (?:WIX_UPGRADE_DETECTED OR )?MAGEN_PASSWORD""", wxs);
    }

    [Fact]
    public void Crit21_WixUsesDeferredJScriptBinaryCustomActionInsteadOfBrokenExeCommandStdin()
    {
        var doc = XDocument.Load(Path.Combine(RepoRoot, "installer", "Magen.wxs"));
        var binary = doc.Descendants().Single(e => e.Name.LocalName == "Binary" && e.Attribute("Id")?.Value == "SeedMsiCredentialsJs");
        Assert.Equal("Seed-MsiCredentials.js", binary.Attribute("SourceFile")?.Value);

        var setData = doc.Descendants().Single(e => e.Name.LocalName == "CustomAction" && e.Attribute("Id")?.Value == "CA_SetSeedCredentialsData");
        Assert.Equal("yes", setData.Attribute("HideTarget")?.Value);
        Assert.Contains("[INSTALLFOLDER]", setData.Attribute("Value")?.Value ?? "", StringComparison.Ordinal);
        Assert.Contains("[MAGEN_PASSWORD]", setData.Attribute("Value")?.Value ?? "", StringComparison.Ordinal);

        var seedCa = doc.Descendants().Single(e => e.Name.LocalName == "CustomAction" && e.Attribute("Id")?.Value == "CA_SeedInstallCredentials");
        Assert.Equal("SeedMsiCredentialsJs", seedCa.Attribute("BinaryRef")?.Value);
        Assert.Equal("SeedInstallCredentials", seedCa.Attribute("JScriptCall")?.Value);
        Assert.Equal("deferred", seedCa.Attribute("Execute")?.Value);
        Assert.Equal("no", seedCa.Attribute("Impersonate")?.Value);
        Assert.Equal("check", seedCa.Attribute("Return")?.Value);
        Assert.Equal("yes", seedCa.Attribute("HideTarget")?.Value);
        Assert.Null(seedCa.Attribute("ExeCommand"));
    }

    [Fact]
    public void Crit21_SeedMsiCredentialsJs_ExistsAndUsesBomFreeUtf8AndFinallyCleanup()
    {
        string js = ReadRepoFile("installer/Seed-MsiCredentials.js");
        Assert.Contains("Session.Property(\"CustomActionData\")", js, StringComparison.Ordinal);
        Assert.Contains("ADODB.Stream", js, StringComparison.Ordinal);
        Assert.Contains("--seed-install-credentials --seed-file", js, StringComparison.Ordinal);
        Assert.Contains("finally", js, StringComparison.Ordinal);
        Assert.Contains("DeleteFile", js, StringComparison.Ordinal);
        Assert.DoesNotContain("--password", js, StringComparison.OrdinalIgnoreCase);
    }

    // ── HIGH-86 / HIGH-87 / HIGH-88: Inno Setup Pascal Script Static Integrity ──

    [Theory]
    [InlineData(@"{commonappdata}\Magen\secrets")]
    [InlineData(@"{commonappdata}\Magen\config")]
    [InlineData(@"{commonappdata}\Magen\cache")]
    [InlineData(@"{commonappdata}\Magen\logs")]
    [InlineData(@"{commonappdata}\Magen\certs")]
    [InlineData(@"{commonappdata}\Magen\bundles")]
    public void High86_InnoUninstallDelete_CleansAllSixProgramDataSubdirs(string expectedDir)
    {
        string iss = ReadRepoFile("installer/MagenSetup.iss");
        int start = iss.IndexOf("[UninstallDelete]", StringComparison.Ordinal);
        Assert.True(start >= 0);
        string section = iss[start..];
        Assert.Contains(expectedDir, section, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void High86_InnoCapturesWasAlreadyInstalledInInitializeSetupBeforeRegistryWrites()
    {
        string iss = ReadRepoFile("installer/MagenSetup.iss");
        int initIdx = iss.IndexOf("function InitializeSetup: Boolean;", StringComparison.Ordinal);
        int assignIdx = iss.IndexOf("WasAlreadyInstalled := RegKeyExists(HKLM, 'SOFTWARE\\Magen');", StringComparison.Ordinal);
        int useIdx = iss.IndexOf("and WasAlreadyInstalled then", StringComparison.Ordinal);
        Assert.True(initIdx > 0 && assignIdx > initIdx, "WasAlreadyInstalled must be captured inside InitializeSetup");
        Assert.True(useIdx > assignIdx, "already-configured bypass must check WasAlreadyInstalled, not post-[Registry] RegKeyExists");
    }

    [Fact]
    public void High87_InnoPascalExternalDeclarations_AreImmediatelyAttachedToTheirProcedures()
    {
        string[] lines = ReadRepoFile("installer/MagenSetup.iss").Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string trimmed = lines[i].Trim();
            if (trimmed.StartsWith("external '", StringComparison.OrdinalIgnoreCase))
            {
                // The immediately preceding non-empty line must be a function/procedure signature (not another external)
                int prev = i - 1;
                while (prev >= 0 && string.IsNullOrWhiteSpace(lines[prev])) prev--;
                Assert.True(prev >= 0, $"Orphan external at line {i + 1}");
                string prevTrim = lines[prev].Trim();
                Assert.False(prevTrim.StartsWith("external '", StringComparison.OrdinalIgnoreCase),
                    $"Detached/stacked external declaration at line {i + 1}: '{trimmed}' follows '{prevTrim}'");
            }
        }
    }

    [Fact]
    public void High87_InnoIsValidEmailBasic_IsDeclaredBeforeInitializeSetup()
    {
        string iss = ReadRepoFile("installer/MagenSetup.iss");
        int declIdx = iss.IndexOf("function IsValidEmailBasic(", StringComparison.Ordinal);
        int callIdx = iss.IndexOf("IsValidEmailBasic(SilentEmail)", StringComparison.Ordinal);
        Assert.True(declIdx > 0, "Missing IsValidEmailBasic declaration");
        Assert.True(callIdx > 0, "Missing IsValidEmailBasic(SilentEmail) call");
        Assert.True(declIdx < callIdx, "Pascal Script single-pass compiler requires IsValidEmailBasic before InitializeSetup");
    }

    [Fact]
    public void High88_InnoUsesUtf8EncodeAndProgramForcesUtf8InputEncoding()
    {
        string iss = ReadRepoFile("installer/MagenSetup.iss");
        Assert.Contains("Utf8Encode(", iss, StringComparison.Ordinal);
        Assert.DoesNotContain("AnsiString(Password", iss, StringComparison.OrdinalIgnoreCase);

        string programCs = ReadRepoFile("src/Magen.Core/Program.cs");
        Assert.Contains("Console.InputEncoding", programCs, StringComparison.Ordinal);
        Assert.Contains("UTF8Encoding(encoderShouldEmitUTF8Identifier: false)", programCs, StringComparison.Ordinal);
    }

    // ── HIGH-88 + CRIT-21 Behavioral Tests on Magen.Core.Program ─────────────

    [Theory]
    [InlineData("סיסמה-חזקה-1234!", "trustee@example.org", "70")]
    [InlineData("מגן-שלום-2026#@!", "parent+he@magen.il", "85")]
    [InlineData("ПарольБезопасность99!", "ru@example.com", "50")]
    [InlineData("كلمةالسرالقوية2026!", "ar@example.com", "60")]
    [InlineData("密码安全测试2026!@#", "zh@example.com", "90")]
    [InlineData("Magen🛡️Lock🔐2026!", "emoji@example.com", "40")]
    [InlineData("  P@ss with spaces 2026  ", "spaces@example.com", "100")]
    [InlineData("ShortPass1234!", "", "0")]
    public async Task High88_And_Crit21_SeedInstallCredentialsAsync_SeedFile_RoundTripsUtf8AndWipesTempFile(
        string password, string email, string intensity)
    {
        string tmpDir = Path.Combine(Path.GetTempPath(), "magen-w10-seedfile-" + Guid.NewGuid().ToString("N"));
        string secretsDir = Path.Combine(tmpDir, "secrets");
        string configPath = Path.Combine(tmpDir, "config", "dynamic-filtering.json");
        string seedFile = Path.Combine(tmpDir, ".msi-seed.tmp");
        Directory.CreateDirectory(secretsDir);
        try
        {
            var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
            await File.WriteAllTextAsync(seedFile, $"{password}\n{email}\n{intensity}\n", utf8NoBom, TestContext.Current.CancellationToken);

            int rc = await Program.SeedInstallCredentialsAsync(
                ["--seed-install-credentials", "--seed-file", seedFile],
                secretsDir: secretsDir,
                configPath: configPath);

            Assert.Equal(0, rc);
            Assert.False(File.Exists(seedFile), "Seed temp file MUST be wiped and deleted in finally");
            Assert.True(File.Exists(configPath), "Encrypted dynamic-filtering.json must be created");

            // Attempting a second seed must fail closed (HIGH-19 / HIGH-86)
            await File.WriteAllTextAsync(seedFile, $"{password}\n{email}\n{intensity}\n", utf8NoBom, TestContext.Current.CancellationToken);
            int rc2 = await Program.SeedInstallCredentialsAsync(
                ["--seed-install-credentials", "--seed-file", seedFile],
                secretsDir: secretsDir,
                configPath: configPath);
            Assert.Equal(1, rc2);
            Assert.False(File.Exists(seedFile), "Seed temp file MUST be deleted even on failure");
        }
        finally
        {
            if (Directory.Exists(tmpDir))
                Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("1234567")]
    public async Task High88_SeedInstallCredentialsFromStdinAsync_RejectsEmptyOrShortPassword(string badPassword)
    {
        string tmpDir = Path.Combine(Path.GetTempPath(), "magen-w10-badpw-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            using var reader = new StringReader($"{badPassword}\ntrustee@example.com\n50\n");
            int rc = await Program.SeedInstallCredentialsFromStdinAsync(
                reader: reader,
                secretsDir: Path.Combine(tmpDir, "secrets"),
                configPath: Path.Combine(tmpDir, "config", "config.json"));
            Assert.Equal(2, rc);
        }
        finally
        {
            if (Directory.Exists(tmpDir))
                Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("101")]
    [InlineData("999")]
    [InlineData("not-a-number")]
    public async Task High88_SeedInstallCredentialsFromStdinAsync_RejectsInvalidIntensityFailClosed(string badIntensity)
    {
        string tmpDir = Path.Combine(Path.GetTempPath(), "magen-w10-badint-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            using var reader = new StringReader($"ValidPassword123!\ntrustee@example.com\n{badIntensity}\n");
            int rc = await Program.SeedInstallCredentialsFromStdinAsync(
                reader: reader,
                secretsDir: Path.Combine(tmpDir, "secrets"),
                configPath: Path.Combine(tmpDir, "config", "config.json"));
            Assert.Equal(2, rc);
        }
        finally
        {
            if (Directory.Exists(tmpDir))
                Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Theory]
    [InlineData("not-an-email")]
    [InlineData("missing-dot@domain")]
    [InlineData("@nodomain.com")]
    [InlineData("has space@example.com")]
    public async Task High88_SeedInstallCredentialsFromStdinAsync_RejectsInvalidEmailFailClosed(string badEmail)
    {
        string tmpDir = Path.Combine(Path.GetTempPath(), "magen-w10-bademail-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tmpDir);
        try
        {
            using var reader = new StringReader($"ValidPassword123!\n{badEmail}\n50\n");
            int rc = await Program.SeedInstallCredentialsFromStdinAsync(
                reader: reader,
                secretsDir: Path.Combine(tmpDir, "secrets"),
                configPath: Path.Combine(tmpDir, "config", "config.json"));
            Assert.Equal(2, rc);
        }
        finally
        {
            if (Directory.Exists(tmpDir))
                Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Theory]
    [InlineData("--password=secret")]
    [InlineData("--password")]
    public async Task Crit21_SeedInstallCredentialsAsync_RejectsForbiddenPasswordCliArgsWithExit4(string badArg)
    {
        int rc = await Program.SeedInstallCredentialsAsync(["--seed-install-credentials", badArg, "MySecret123!"]);
        Assert.Equal(4, rc);
    }

    // ── HIGH-89: Install-RootCA.ps1 Subject, pathlength=0 & PowerShell Backtick Safety ──

    [Fact]
    public void High89_InstallRootCaPs1_UsesCanonicalSubjectAndPathLengthZero()
    {
        string ps1 = ReadRepoFile("installer/Install-RootCA.ps1");
        Assert.Contains("CN=Magen Local Filtering CA", ps1, StringComparison.Ordinal);
        Assert.Contains("pathlength=0", ps1, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("pathlength=1", ps1, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("CN=Magen Local Root CA", ps1, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("installer/Install-RootCA.ps1")]
    [InlineData("build.ps1")]
    public void High89_PowerShellScripts_NeverPlaceCommentLinesAfterBacktickContinuation(string relPath)
    {
        string[] lines = ReadRepoFile(relPath).Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length - 1; i++)
        {
            string cur = lines[i].TrimEnd();
            if (cur.EndsWith('`'))
            {
                string next = lines[i + 1].TrimStart();
                Assert.False(next.StartsWith('#'),
                    $"{relPath}:{i + 2} places a '#' comment immediately after backtick line continuation on line {i + 1}, breaking PowerShell syntax!");
            }
        }
    }
}
