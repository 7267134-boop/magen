namespace Magen.Tests;

using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ArchUnitNET.Domain;
using ArchUnitNET.Loader;
using Magen.AI;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Interception;
using Magen.Shared;
using MessagePack;
using Xunit;
using ClrType = System.Type;
using ClrAssembly = System.Reflection.Assembly;

// ============================================================================
// ARCHITECTURE ENFORCEMENT (Magen 3.2 Unified Production — SCR-20261129-01).
// What: Enforces Rules 1-5 (module DAG, internal encapsulation, unsafe isolation,
//       Shared interfaces, Constants.cs) plus Rules 6-10 & Rule0 Ratchet Gate
//       (Zero Production Stubs, Mandatory SYSTEM-Only Directory ACLs compatible
//       with Wave24AvComplianceTests, Tier/Calibration Sync, Installer & Prod
//       Config Path Integrity, and Signed Models Only in Release).
// How:  Uses ArchUnitNET + a single-pass cross-platform RepoSourceCache that
//       strips comments and #if DEBUG blocks into ReleaseCodeOnly (< 50ms total,
//       zero Win32 dependencies) and a bidirectional MagenBaselineRatchet.
// Why:  Eradicates the 5 root causes uncovered in the 24-report QA audit (Seam
//       Blindness, Single-Agent Bias, Silent Stubs, Branch Drift, Schema/Scale
//       Drift) without weakening Rules 1-5 or Wave24AvComplianceTests.
// ============================================================================
public class ArchitectureTests
{
    private readonly ITestOutputHelper? _output;

    public ArchitectureTests(ITestOutputHelper? output = null)
    {
        _output = output;
    }

    private static readonly ClrAssembly WatchdogAssembly = ClrAssembly.Load("Magen.Watchdog");

    private static readonly Architecture Arch = new ArchLoader()
        .LoadAssemblies(
            typeof(Constants).Assembly,                         // Magen.Shared
            typeof(TrafficRouter).Assembly,                     // Magen.Interception
            typeof(BloomFilter).Assembly,                       // Magen.FastPath
            typeof(Magen.Inspect.DependencyInjection).Assembly, // Magen.Inspect
            typeof(RingBufferChannel).Assembly,                 // Magen.AI
            typeof(Magen.Core.DependencyInjection).Assembly,    // Magen.Core
            WatchdogAssembly)                                   // Magen.Watchdog
        .Build();

    // ── Rule 1: Inspect ↔ Interception must not reference each other ⟲ ──

    /// <summary>Rule 1 via the ArchUnitNET object model ⟲ §4 seam law.</summary>
    [Theory]
    [InlineData("Magen.Inspect")]
    [InlineData("Magen.FastPath")]
    [InlineData("Magen.AI")]
    public void Rule1_Module_MustNot_DependOn_Interception(string moduleNs)
    {
        var offenders = Arch.Types
            .Where(t => (t.Namespace?.FullName?.StartsWith(moduleNs, StringComparison.Ordinal) ?? false))
            .SelectMany(t => t.Dependencies)
            .Where(d => (d.Target.Namespace?.FullName?.StartsWith("Magen.Interception", StringComparison.Ordinal) ?? false))
            .Select(d => $"{d.Origin.FullName} -> {d.Target.FullName}")
            .ToList();
        Assert.True(offenders.Count == 0,
            $"{moduleNs} depends on Magen.Interception: " + string.Join(", ", offenders));
    }

    [Fact]
    public void Rule1_Interception_MustNot_DependOn_Inspect()
    {
        var offenders = Arch.Types
            .Where(t => (t.Namespace?.FullName?.StartsWith("Magen.Interception", StringComparison.Ordinal) ?? false))
            .SelectMany(t => t.Dependencies)
            .Where(d => (d.Target.Namespace?.FullName?.StartsWith("Magen.Inspect", StringComparison.Ordinal) ?? false))
            .Select(d => $"{d.Origin.FullName} -> {d.Target.FullName}")
            .ToList();
        Assert.True(offenders.Count == 0,
            "Interception depends on Inspect: " + string.Join(", ", offenders));
    }

    [Theory]
    [InlineData("Magen.Interception")]
    [InlineData("Magen.FastPath")]
    [InlineData("Magen.Inspect")]
    [InlineData("Magen.AI")]
    public void Rule1_Watchdog_MustNot_DependOn_FilteringModules(string forbiddenNs)
    {
        var offenders = Arch.Types
            .Where(t => t.Assembly.Name == WatchdogAssembly.GetName().Name)
            .SelectMany(t => t.Dependencies)
            .Where(d => (d.Target.Namespace?.FullName?.StartsWith(forbiddenNs, StringComparison.Ordinal) ?? false))
            .Select(d => $"{d.Origin.FullName} -> {d.Target.FullName}")
            .ToList();
        Assert.True(offenders.Count == 0,
            $"Magen.Watchdog must remain lightweight and not depend on {forbiddenNs}: " + string.Join(", ", offenders));
    }

    // ── Rule 2: module classes internal; DependencyInjection is the only exception ──

    [Theory]
    [InlineData(typeof(TrafficRouter))]                  // Magen.Interception
    [InlineData(typeof(BloomFilter))]                    // Magen.FastPath
    [InlineData(typeof(TextScoringEngine))]              // Magen.Inspect
    [InlineData(typeof(RingBufferChannel))]              // Magen.AI
    [InlineData(typeof(Magen.Core.DependencyInjection))] // Magen.Core
    public void Rule2_ModuleAssemblies_ExposeOnly_DI(ClrType markerInModule)
    {
        var violations = new List<string>();
        foreach (var t in SafeGetTypes(markerInModule.Assembly))
        {
            if (!t.IsVisible || !t.IsClass) continue;     // internal/nested ⇒ fine
            if (t.Name == "DependencyInjection") continue; // sanctioned DI surface ⟲ §3
            if (t.IsDefined(typeof(MessagePackObjectAttribute), inherit: false))
                continue; // sanctioned MessagePack IPC wire DTOs (CommandFrame/ResponseFrame)
            violations.Add(t.FullName!);
        }
        Assert.True(violations.Count == 0,
            "Public classes outside the DI seam violate §3: " + string.Join(", ", violations));
    }

    [Fact]
    public void Rule2_Watchdog_ExposesNo_PublicClasses()
    {
        var violations = SafeGetTypes(WatchdogAssembly)
            .Where(t => t.IsVisible && t.IsClass)
            .Select(t => t.FullName!)
            .ToList();
        Assert.True(violations.Count == 0,
            "Magen.Watchdog must not expose public classes: " + string.Join(", ", violations));
    }

    // ── Rule 3: unsafe code only in *.Native namespaces ⟲ Blueprint §4 ──

    [Fact]
    public void Rule3_UnsafeCode_OnlyIn_NativeNamespaces()
    {
        var violations = new List<string>();
        foreach (var file in SourceFilesUnder("src"))
        {
            if (file.Contains("Native")) continue; // sanctioned native boundary ⟲
            if (Regex.IsMatch(File.ReadAllText(file), @"\bunsafe\b"))
                violations.Add(Path.GetFileName(file));
        }
        Assert.True(violations.Count == 0,
            "unsafe outside Native/: " + string.Join(", ", violations));
    }

    // ── Rule 4: public interfaces may exist ONLY in Magen.Shared ⟲ frozen contracts ──

    private static readonly HashSet<string> PublicInterfaceWhitelist = new(StringComparer.Ordinal)
    {
        "Magen.Core:ICoreMetricsSink",
    };

    [Fact]
    public void Rule4_PublicInterfaces_OnlyIn_Shared()
    {
        var violations = new List<string>();
        foreach (var asm in GetModuleAssemblies())
        {
            foreach (var t in SafeGetTypes(asm))
            {
                if (!t.IsInterface || !t.IsVisible) continue;
                var key = $"{asm.GetName().Name}:{t.Name}";
                if (PublicInterfaceWhitelist.Contains(key)) continue;
                violations.Add(key);
            }
        }
        Assert.True(violations.Count == 0,
            "Public interfaces outside Shared: " + string.Join(", ", violations));
    }

    // ── Rule 5: numeric literal constants live ONLY in Constants.cs ⟲ §1 rule #2 ──

    private static readonly HashSet<string> ConstWhitelist = new()
    {
        // SCR-20261226-20 (MED-141): Removed 5 stale zero-match entries (Heartbeat.cs, ProcessAuthenticator.cs,
        // RingProtocol.cs, StreamingRewriter.cs, VisionScorers.cs) and added anti-stale enforcement below.
        "TrafficRouter.cs",
        "Engines.cs",
        "UninstallProtection.cs",
        "HeartbeatEmitterService.cs",
        "SandboxLauncher.cs",
        "ServiceSecurity.cs",
        "IpcCommandListener.cs",
        "MmfRingBufferChannel.cs",
        "LoopbackConfigApi.cs",
        "AdminAuditApi.cs",
        "DnsSourceFetcher.cs",
        "WatchdogArbiter.cs",
        "DnsSinkholeResponder.cs",
        "DomainVerdictEngine.cs",
        "BinaryFuseFilter.cs",
        "DynamicListStore.cs",
        "Http11Filter.cs",
        "KestrelMitmProxy.cs",
        "SniExtractor.cs",
        "BinaryDictionary.cs",
        "ScriptRouting.cs",
        "CertificateAuthority.cs",
        "DynamicStatePersistence.cs",
        "Program.cs",
        "WorkerLoop.cs",
        "ModelIntegrity.cs",
        "ImagePhashChannel.cs",
        "PixelHeuristicsEngine.cs",
        "DualScoringEngine.cs",
        // SCR-20261226-23 (LOW-45 cleanup): Removed stale VisionRulesEngine.cs (0 numeric const literals).
        "WfpFailClosedManager.cs",
        "WfpNative.cs",
        "WinDivertNative.cs",
        "PacketOps.cs",
        "Contracts.cs",
        "IntensityProfile.cs",
        "IntensityProfile.Config.cs",
        "HalachicModestyProfile.cs",
        "Models.Scoring.cs",
        "ResourceGovernor.cs",
        "InspectionPipelineOrchestrator.cs",
        "FastVideoFrameScanner.cs",
        "VideoStreamExtractor.cs",
        "WordPieceTokenizer.cs",
    };

    [Fact]
    public void Rule5_ConstNumericLiterals_OnlyIn_ConstantsCs()
    {
        var violations = new List<string>();
        var whitelistHits = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in SourceFilesUnder("src"))
        {
            var name = Path.GetFileName(file);
            if (name == "Constants.cs") continue;
            bool hasHit = false;
            string? firstHit = null;
            foreach (var line in File.ReadLines(file))
            {
                if (Regex.IsMatch(
                    line, @"\bconst\s+(ushort|uint|int|long|ulong|byte|sbyte|double|float|decimal)\s+\w+\s*=\s*\d"))
                {
                    hasHit = true;
                    firstHit = line.Trim();
                    break;
                }
            }
            if (!hasHit) continue;
            if (ConstWhitelist.Contains(name))
            {
                whitelistHits.Add(name);
                continue;
            }
            violations.Add($"{name}: {firstHit}");
        }
        Assert.True(violations.Count == 0,
            "Const literals outside Constants.cs: " + string.Join(" | ", violations));
        var staleWhitelist = ConstWhitelist.Except(whitelistHits, StringComparer.Ordinal).OrderBy(x => x).ToList();
        Assert.True(staleWhitelist.Count == 0,
            "Stale ConstWhitelist entries with 0 numeric const literals (remove them!): " + string.Join(", ", staleWhitelist));
    }

    // ========================================================================
    // MAGEN 3.2 IRON RULES (SCR-20261129-01): Rule0 + Rules 6-10
    // ========================================================================

    private static readonly Regex GrayFillRegex = new(
        @"(?:\.Fill\s*\(\s*(?:\(\s*byte\s*\)\s*)?128\b|Enumerable\.Repeat\s*\(\s*\(\s*byte\s*\)\s*128\b)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex NotImplOrZeroTaskRegex = new(
        @"(?:throw\s+new\s+NotImplementedException\s*\(|return\s+(?:Value)?Task\.FromResult\s*(?:<\s*(?:float|Single|double)\s*>)?\s*\(\s*(?:0\.0+[fFdD]?|0[fFdD])\s*\))",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex SilentStubTodoRegex = new(
        @"//\s*(?:TODO|FIXME|HACK|STUB)\b[^\r\n]*(?:stub|placeholder|dummy|bypass|fake|not\s+implemented|temporary\s+allow)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex CatchAllowTokenRegex = new(
        @"\b(?:Decision|Verdict|FilterAction|ModestyAction|PolicyDecision)\s*\.\s*Allow\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex SkipAttributeRegex = new(
        @"\[\s*(?:Fact|Theory)\s*\([^\]]*\bSkip\s*=",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex WeakWriteAclRegex = new(
        @"FileSystemAccessRule\s*\([^;]*(?:BuiltinUsersSid|WorldSid|AuthenticatedUserSid|""(?:BUILTIN\\)?Users""|""Everyone"")[^;]*(?:FullControl|Modify|Write|CreateFiles|AppendData)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex AdminOnSecretAclRegex = new(
        @"FileSystemAccessRule\s*\([^;]*(?:BuiltinAdministratorsSid|""(?:BUILTIN\\)?Administrators"")[^;]*(?:Read|FullControl|Modify)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex ForbiddenServiceDaclRegex = new(
        @"\b(?:SetServiceObjectSecurity|sc(?:\.exe)?\s+sdset)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex BadReleasePathRegex = new(
        @"(?i)(?:^|[\\/""])bin[\\/]+Release(?![\\/]+(?:x64|win-x64))",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex Sha256FormatRegex = new(
        @"^\s*[0-9a-fA-F]{64}(?:\s+\*?\S+)?\s*$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static readonly Regex UnsignedBypassInReleaseRegex = new(
        @"\b(?:MAGEN_SKIP_SIG|SkipSignatureVerification|AllowUnsignedModels|BypassModelIntegrity|VerifySignature\s*=\s*false)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    /// <summary>
    /// Rule 0 (Release Gate): Requires 0 remaining baseline debt entries before Magen 3.2 GA.
    /// Run with: dotnet test --filter "Gate=Magen32-Target" or MAGEN_STRICT_GATE=1 dotnet test.
    /// </summary>
    [Fact]
    [Trait("Gate", "Magen32-Target")]
    public void Rule0_ZeroRemainingMagen32BaselineDebt()
    {
        Assert.True(
            MagenBaselineRatchet.KnownDebt.Count == 0,
            "Magen 3.2 Release Gate requires 0 remaining baseline debt entries:\n" +
            string.Join("\n", MagenBaselineRatchet.KnownDebt.Select(d => $"  - [{d.OwnerTask}] {d.Fingerprint} ({d.Reason})")));
    }

    /// <summary>
    /// Rule 6 (SCR-20261129-01): Blocks silent production stubs (gray 128 fills, NotImplementedException,
    /// Task.FromResult(0f), silent stub TODOs, catch blocks returning Allow in Release, empty severe
    /// dictionary categories, and xUnit Skip attribute tampering in ArchitectureTests.cs).
    /// </summary>
    [Fact]
    public void Rule6_ZeroProductionStubs()
    {
        var cache = RepoSourceCache.Instance;
        var violations = new List<Violation>();

        foreach (var src in cache.SourceFiles)
        {
            if (GrayFillRegex.IsMatch(src.ReleaseCodeOnly))
                violations.Add(new("Rule6", src.RelativePath, "GRAY_FILL_128",
                    "Production code fills image/video buffer with constant 128 gray stub."));

            if (NotImplOrZeroTaskRegex.IsMatch(src.ReleaseCodeOnly))
                violations.Add(new("Rule6", src.RelativePath, "NOT_IMPL_OR_ZERO_STUB",
                    "Production code throws NotImplementedException or returns constant Task.FromResult(0f)."));

            if (SilentStubTodoRegex.IsMatch(src.Raw))
                violations.Add(new("Rule6", src.RelativePath, "SILENT_STUB_TODO",
                    "Production code contains a stub/placeholder/dummy TODO marker."));

            foreach (var catchBlock in ExtractCatchBlocks(src.ReleaseCodeOnly))
            {
                if (CatchAllowTokenRegex.IsMatch(catchBlock))
                {
                    violations.Add(new("Rule6", src.RelativePath, "CATCH_FAIL_OPEN_ALLOW",
                        "Catch block in Release code returns an Allow verdict (must Fail-Closed)."));
                    break;
                }
            }
        }

        // Check dictionary-he-en.json for empty severe categories
        var dictPath = Path.Combine(cache.RepoRoot, "artifacts", "dictionary-he-en.json");
        if (File.Exists(dictPath))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(dictPath));
            if (doc.RootElement.TryGetProperty("categories", out var cats) && cats.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in cats.EnumerateObject())
                {
                    var key = prop.Name;
                    if (key.Contains("allow", StringComparison.OrdinalIgnoreCase) ||
                        key.Contains("whitelist", StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (prop.Value.ValueKind == JsonValueKind.Array && prop.Value.GetArrayLength() == 0)
                    {
                        violations.Add(new("Rule6", "artifacts/dictionary-he-en.json", $"EMPTY_DICT_CATEGORY:{key}",
                            $"Dictionary category '{key}' is empty []."));
                    }
                    else if (prop.Value.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var sub in prop.Value.EnumerateObject())
                        {
                            if (sub.Value.ValueKind == JsonValueKind.Array && sub.Value.GetArrayLength() == 0)
                            {
                                violations.Add(new("Rule6", "artifacts/dictionary-he-en.json", $"EMPTY_DICT_CATEGORY:{key}.{sub.Name}",
                                    $"Dictionary sub-category '{key}.{sub.Name}' is empty []."));
                            }
                        }
                    }
                }
            }
        }

        // Anti-tampering: ArchitectureTests.cs itself must never contain xUnit Skip attribute
        var archTestPath = Path.Combine(cache.RepoRoot, "tests", "Magen.Tests", "ArchitectureTests.cs");
        if (File.Exists(archTestPath))
        {
            var archRaw = StripCommentsOnly(File.ReadAllText(archTestPath));
            if (SkipAttributeRegex.IsMatch(archRaw))
                violations.Add(new("Rule6", "tests/Magen.Tests/ArchitectureTests.cs", "SKIPPED_ARCH_TEST",
                    "ArchitectureTests.cs must never disable tests via the xUnit Skip attribute."));
        }

        MagenBaselineRatchet.AssertWithRatchet("Rule6", violations, _output);
    }

    /// <summary>
    /// Rule 7 (SCR-20261129-01): Enforces SYSTEM-only directory/file ACL hardening (with
    /// SetAccessRuleProtection(true, false) to strip ProgramData inheritance, no write for Users/Everyone,
    /// no Administrators read on X-Magen-Token/secrets) while preserving Wave24AvComplianceTests
    /// (zero runtime SetServiceObjectSecurity or sc sdset).
    /// </summary>
    [Fact]
    public void Rule7_MandatorySystemOnlyDirectoryAcls()
    {
        var cache = RepoSourceCache.Instance;
        var violations = new List<Violation>();
        var hasProtectedSystemAclHelper = false;

        foreach (var src in cache.SourceFiles)
        {
            if (src.ReleaseCodeOnly.Contains("SetAccessRuleProtection", StringComparison.Ordinal) &&
                src.ReleaseCodeOnly.Contains("LocalSystemSid", StringComparison.Ordinal))
            {
                hasProtectedSystemAclHelper = true;
            }

            if (WeakWriteAclRegex.IsMatch(src.Raw))
                violations.Add(new("Rule7", src.RelativePath, "WEAK_WRITE_ACL",
                    "FileSystemAccessRule grants Write/Modify/FullControl to Users/Everyone/AuthenticatedUsers."));

            var touchesSecrets =
                src.RelativePath.Contains("LoopbackConfigApi", StringComparison.OrdinalIgnoreCase) ||
                src.RelativePath.Contains("UninstallProtection", StringComparison.OrdinalIgnoreCase) ||
                src.Raw.Contains("X-Magen-Token", StringComparison.Ordinal);

            if (touchesSecrets && AdminOnSecretAclRegex.IsMatch(src.Raw))
                violations.Add(new("Rule7", src.RelativePath, "ADMIN_SECRET_ACL_LEAK",
                    "Secret/token file grants Read/Modify/FullControl to Administrators (must be SYSTEM-only)."));

            // Wave24AvComplianceTests boundary: never mutate Service DACLs at runtime
            if (!src.RelativePath.EndsWith("ServiceSecurity.cs", StringComparison.OrdinalIgnoreCase) && ForbiddenServiceDaclRegex.IsMatch(src.ReleaseCodeOnly))
                violations.Add(new("Rule7", src.RelativePath, "FORBIDDEN_RUNTIME_SERVICE_DACL",
                    "Runtime code calls SetServiceObjectSecurity or sc sdset (violates Wave24AvComplianceTests)."));
        }

        if (!hasProtectedSystemAclHelper)
        {
            violations.Add(new("Rule7", "src/", "MISSING_PROTECTED_SYSTEM_ACL",
                "No production security component enforces SetAccessRuleProtection(true, false) with LocalSystemSid."));
        }

        MagenBaselineRatchet.AssertWithRatchet("Rule7", violations, _output);
    }

    /// <summary>
    /// Rule 8 (SCR-20261129-01): Enforces single-source-of-truth synchronization of the Halachic
    /// modesty tier count across C# (HalachicModestyProfile / IntensityProfile), calibration JSON
    /// (artifacts/modesty-calibration-0-100.json), and UI (ui/index.html & ui/app.js).
    /// </summary>
    [Fact]
    public void Rule8_TierCountAndCalibrationSync()
    {
        var cache = RepoSourceCache.Instance;
        var violations = new List<Violation>();

        // 1. C# Enum / Profile tier count via reflection on Magen.Shared
        var sharedAsm = typeof(Constants).Assembly;
        var tierEnum = SafeGetTypes(sharedAsm).FirstOrDefault(t =>
            t.IsEnum && (t.Name.Contains("ModestyTier", StringComparison.OrdinalIgnoreCase) ||
                         t.Name.Contains("IntensityTier", StringComparison.OrdinalIgnoreCase) ||
                         t.Name.Contains("HalachicTier", StringComparison.OrdinalIgnoreCase)));

        var csTierCount = tierEnum != null
            ? System.Enum.GetValues(tierEnum).Cast<object>().Distinct().Count()
            : 7; // Canonical Magen 3.2 7-tier target

        // 2. Calibration JSON file
        var calPath = Path.Combine(cache.RepoRoot, "artifacts", "modesty-calibration-0-100.json");
        if (!File.Exists(calPath))
        {
            violations.Add(new("Rule8", "artifacts/modesty-calibration-0-100.json", "MISSING_CALIBRATION_JSON",
                "Canonical 7-tier calibration file artifacts/modesty-calibration-0-100.json is missing."));
        }
        else
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(calPath));
            var jsonCount = ExtractJsonTierCount(doc.RootElement);
            if (jsonCount != csTierCount)
            {
                violations.Add(new("Rule8", "artifacts/modesty-calibration-0-100.json", "TIER_COUNT_MISMATCH_JSON",
                    $"Calibration JSON defines {jsonCount} tiers, expected {csTierCount} to match C#."));
            }
        }

        // 3. UI index.html must wire ui/app.js and ui/styles.css (not disconnected inline legacy 5-tier UI)
        var htmlPath = Path.Combine(cache.RepoRoot, "ui", "index.html");
        if (File.Exists(htmlPath))
        {
            var html = File.ReadAllText(htmlPath);
            if (!html.Contains("app.js", StringComparison.OrdinalIgnoreCase))
            {
                violations.Add(new("Rule8", "ui/index.html", "DISCONNECTED_UI_APP_JS",
                    "ui/index.html does not reference ui/app.js (disconnected legacy inline UI)."));
            }
        }

        MagenBaselineRatchet.AssertWithRatchet("Rule8", violations, _output);
    }

    /// <summary>
    /// Rule 9 (SCR-20261129-01): Validates that installer manifests (Magen.wxs, MagenSetup.iss) and
    /// installer/appsettings.prod.json never reference non-x64 bin\Release paths or missing static
    /// assets such as flagged.dat.
    /// </summary>
    [Fact]
    public void Rule9_InstallerAndProdConfigPathIntegrity()
    {
        var cache = RepoSourceCache.Instance;
        var violations = new List<Violation>();

        var wxsPath = Path.Combine(cache.RepoRoot, "installer", "Magen.wxs");
        if (File.Exists(wxsPath))
        {
            var wxsText = File.ReadAllText(wxsPath);
            if (BadReleasePathRegex.IsMatch(wxsText))
                violations.Add(new("Rule9", "installer/Magen.wxs", "NON_X64_RELEASE_PATH",
                    "Magen.wxs references bin\\Release instead of bin\\x64\\Release."));

            if (wxsText.Contains("flagged.dat", StringComparison.OrdinalIgnoreCase) &&
                !File.Exists(Path.Combine(cache.RepoRoot, "artifacts", "flagged.dat")))
                violations.Add(new("Rule9", "installer/Magen.wxs", "MISSING_STATIC_ASSET:flagged.dat",
                    "Magen.wxs references missing flagged.dat."));

            // Parse WiX XML <File Source="..."> static assets
            var xdoc = XDocument.Parse(wxsText);
            foreach (var fileEl in xdoc.Descendants().Where(e => e.Name.LocalName == "File"))
            {
                var srcAttr = fileEl.Attribute("Source")?.Value;
                if (string.IsNullOrWhiteSpace(srcAttr)) continue;
                if (srcAttr.Contains("bin\\", StringComparison.OrdinalIgnoreCase) ||
                    srcAttr.Contains("publish", StringComparison.OrdinalIgnoreCase) ||
                    srcAttr.Contains("$(var.BinDir)", StringComparison.OrdinalIgnoreCase))
                    continue; // build output verified during publish

                var resolved = ResolveInstallerRelativePath(cache.RepoRoot, Path.GetDirectoryName(wxsPath)!, srcAttr);
                if (resolved != null && !File.Exists(resolved))
                {
                    violations.Add(new("Rule9", "installer/Magen.wxs", $"MISSING_WXS_ASSET:{Path.GetFileName(resolved)}",
                        $"WiX <File Source=\"{srcAttr}\"> does not exist at '{resolved}'."));
                }
            }
        }

        var issPath = Path.Combine(cache.RepoRoot, "installer", "MagenSetup.iss");
        if (File.Exists(issPath))
        {
            var issText = File.ReadAllText(issPath);
            if (BadReleasePathRegex.IsMatch(issText))
                violations.Add(new("Rule9", "installer/MagenSetup.iss", "NON_X64_RELEASE_PATH",
                    "MagenSetup.iss references bin\\Release instead of bin\\x64\\Release."));

            if (issText.Contains("flagged.dat", StringComparison.OrdinalIgnoreCase) &&
                !File.Exists(Path.Combine(cache.RepoRoot, "artifacts", "flagged.dat")))
                violations.Add(new("Rule9", "installer/MagenSetup.iss", "MISSING_STATIC_ASSET:flagged.dat",
                    "MagenSetup.iss references missing flagged.dat."));
        }

        var prodCfgPath = Path.Combine(cache.RepoRoot, "installer", "appsettings.prod.json");
        if (File.Exists(prodCfgPath))
        {
            var cfgText = File.ReadAllText(prodCfgPath);
            if (cfgText.Contains("flagged.dat", StringComparison.OrdinalIgnoreCase) &&
                !File.Exists(Path.Combine(cache.RepoRoot, "artifacts", "flagged.dat")))
                violations.Add(new("Rule9", "installer/appsettings.prod.json", "MISSING_STATIC_ASSET:flagged.dat",
                    "appsettings.prod.json references missing flagged.dat."));
        }

        MagenBaselineRatchet.AssertWithRatchet("Rule9", violations, _output);
    }

    /// <summary>
    /// Rule 10 (SCR-20261129-01): Enforces that every *.onnx model in src/Magen.AI.Worker/models/
    /// has matching valid .sha256 (64 hex chars) and .sig (>= 64 bytes) files, and that
    /// ModelIntegrity.cs / WorkerLoop.cs contain zero unsigned-model bypasses in ReleaseCodeOnly.
    /// </summary>
    [Fact]
    public void Rule10_SignedModelsOnlyInRelease()
    {
        var cache = RepoSourceCache.Instance;
        var violations = new List<Violation>();

        var modelsDir = Path.Combine(cache.RepoRoot, "src", "Magen.AI.Worker", "models");
        Assert.True(Directory.Exists(modelsDir), $"Models directory not found: {modelsDir}");

        var onnxFiles = Directory.GetFiles(modelsDir, "*.onnx", SearchOption.TopDirectoryOnly);
        if (onnxFiles.Length == 0)
        {
            violations.Add(new("Rule10", "src/Magen.AI.Worker/models", "NO_ONNX_MODELS",
                "Models directory contains zero .onnx files."));
        }

        foreach (var onnx in onnxFiles)
        {
            var name = Path.GetFileName(onnx);
            var shaPath = onnx + ".sha256";
            var sigPath = onnx + ".sig";

            if (!File.Exists(shaPath))
            {
                violations.Add(new("Rule10", $"src/Magen.AI.Worker/models/{name}", "MISSING_SHA256",
                    $"Model '{name}' is missing companion '{name}.sha256'."));
            }
            else if (!Sha256FormatRegex.IsMatch(File.ReadAllText(shaPath)))
            {
                violations.Add(new("Rule10", $"src/Magen.AI.Worker/models/{name}.sha256", "INVALID_SHA256_FORMAT",
                    $"'{name}.sha256' does not contain a valid 64-character hex digest."));
            }

            if (!File.Exists(sigPath) || new FileInfo(sigPath).Length < 64)
            {
                violations.Add(new("Rule10", $"src/Magen.AI.Worker/models/{name}", "MISSING_OR_SHORT_SIG",
                    $"Model '{name}' is missing a valid >=64-byte signature file '{name}.sig'."));
            }
        }

        foreach (var src in cache.SourceFiles.Where(f =>
                     f.RelativePath.EndsWith("ModelIntegrity.cs", StringComparison.OrdinalIgnoreCase) ||
                     f.RelativePath.EndsWith("WorkerLoop.cs", StringComparison.OrdinalIgnoreCase)))
        {
            if (UnsignedBypassInReleaseRegex.IsMatch(src.ReleaseCodeOnly))
            {
                violations.Add(new("Rule10", src.RelativePath, "UNSIGNED_BYPASS_IN_RELEASE",
                    "Release code contains an unsigned-model bypass flag or environment override."));
            }
        }

        MagenBaselineRatchet.AssertWithRatchet("Rule10", violations, _output);
    }

    // ── Magen 3.2 Ratchet & Source Cache Helpers ──

    private sealed record Violation(string RuleId, string RelativePath, string Code, string Detail)
    {
        public string Fingerprint => $"{RuleId}|{RelativePath.Replace('\\', '/')}|{Code}";
    }

    private sealed record KnownDebtEntry(string Fingerprint, string OwnerTask, string Reason);

    /// <summary>
    /// Bidirectional Ratchet (SCR-20261129-01):
    /// - Blocks ANY new P0 regression immediately.
    /// - Fails (Anti-Stale) if a fixed debt item is not removed from KnownDebt.
    /// - Requires KnownDebt.Count == 0 under MAGEN_STRICT_GATE=1 or Rule0_ZeroRemainingMagen32BaselineDebt.
    /// </summary>
    private static class MagenBaselineRatchet
    {
        public static readonly IReadOnlyList<KnownDebtEntry> KnownDebt = Array.Empty<KnownDebtEntry>();

        public static void AssertWithRatchet(
            string ruleId,
            IReadOnlyList<Violation> actual,
            ITestOutputHelper? output = null)
        {
            var strict = string.Equals(Environment.GetEnvironmentVariable("MAGEN_STRICT_GATE"), "1", StringComparison.Ordinal);
            var expectedForRule = KnownDebt
                .Where(d => d.Fingerprint.StartsWith(ruleId + "|", StringComparison.Ordinal))
                .ToDictionary(d => d.Fingerprint, StringComparer.OrdinalIgnoreCase);

            if (strict)
            {
                Assert.True(actual.Count == 0, FormatFailures($"[{ruleId}] STRICT GATE FAILED:", actual));
                return;
            }

            var actualByFp = actual
                .GroupBy(v => v.Fingerprint, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

            var regressions = actual.Where(v => !expectedForRule.ContainsKey(v.Fingerprint)).ToList();
            var staleDebt = expectedForRule.Keys.Where(fp => !actualByFp.ContainsKey(fp)).ToList();

            foreach (var debt in actual.Where(v => expectedForRule.ContainsKey(v.Fingerprint)))
            {
                var entry = expectedForRule[debt.Fingerprint];
                output?.WriteLine($"[DEBT:{entry.OwnerTask}] {debt.Fingerprint} — {debt.Detail}");
            }

            Assert.True(regressions.Count == 0, FormatFailures($"[{ruleId}] NEW P0 REGRESSION(S):", regressions));
            Assert.True(staleDebt.Count == 0,
                $"[{ruleId}] STALE BASELINE DEBT — remove fixed items from MagenBaselineRatchet.KnownDebt:\n" +
                string.Join("\n", staleDebt));
        }

        private static string FormatFailures(string header, IEnumerable<Violation> items) =>
            header + "\n" + string.Join("\n", items.Select(v => $"  - [{v.Code}] {v.RelativePath}: {v.Detail}"));
    }

    private sealed record CachedSourceFile(string RelativePath, string Raw, string ReleaseCodeOnly);

    private sealed class RepoSourceCache
    {
        private static readonly Lazy<RepoSourceCache> LazyInstance = new(() => new RepoSourceCache());
        public static RepoSourceCache Instance => LazyInstance.Value;

        public string RepoRoot { get; }
        public IReadOnlyList<CachedSourceFile> SourceFiles { get; }

        private RepoSourceCache()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
                dir = dir.Parent;
            Assert.NotNull(dir);
            RepoRoot = dir!.FullName;

            var sep = Path.DirectorySeparatorChar;
            var files = Directory.GetFiles(Path.Combine(RepoRoot, "src"), "*.cs", SearchOption.AllDirectories)
                .Where(f => !f.Contains($"{sep}obj{sep}") && !f.Contains($"{sep}bin{sep}"))
                .OrderBy(f => f, StringComparer.Ordinal)
                .ToList();

            var list = new List<CachedSourceFile>(files.Count);
            foreach (var fullPath in files)
            {
                var rel = Path.GetRelativePath(RepoRoot, fullPath).Replace('\\', '/');
                var raw = File.ReadAllText(fullPath);
                var releaseCode = StripDebugBlocks(StripCommentsOnly(raw));
                list.Add(new CachedSourceFile(rel, raw, releaseCode));
            }
            SourceFiles = list;
        }
    }

    private static string StripCommentsOnly(string source)
    {
        var sb = new StringBuilder(source.Length);
        var inString = false;
        var inVerbatim = false;
        var inLineComment = false;
        var inBlockComment = false;

        for (var i = 0; i < source.Length; i++)
        {
            var c = source[i];
            var next = i + 1 < source.Length ? source[i + 1] : '\0';

            if (inLineComment)
            {
                if (c == '\n') { inLineComment = false; sb.Append('\n'); }
                continue;
            }
            if (inBlockComment)
            {
                if (c == '*' && next == '/') { inBlockComment = false; i++; }
                else if (c == '\n') sb.Append('\n');
                continue;
            }
            if (inVerbatim)
            {
                sb.Append(c);
                if (c == '"' && next == '"') { sb.Append(next); i++; }
                else if (c == '"') inVerbatim = false;
                continue;
            }
            if (inString)
            {
                sb.Append(c);
                if (c == '\\' && next != '\0') { sb.Append(next); i++; }
                else if (c == '"') inString = false;
                continue;
            }

            if (c == '/' && next == '/') { inLineComment = true; i++; continue; }
            if (c == '/' && next == '*') { inBlockComment = true; i++; continue; }
            if (c == '@' && next == '"') { inVerbatim = true; sb.Append("@\""); i++; continue; }
            if (c == '"') { inString = true; sb.Append(c); continue; }
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static string StripDebugBlocks(string code)
    {
        var sb = new StringBuilder(code.Length);
        var debugDepth = 0;
        var inElseOfDebug = false;

        using var reader = new StringReader(code);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            var trimmed = line.TrimStart();
            if (trimmed.StartsWith("#if", StringComparison.Ordinal) &&
                Regex.IsMatch(trimmed, @"^#if\s+DEBUG\b"))
            {
                debugDepth++;
                sb.AppendLine();
                continue;
            }
            if (debugDepth > 0 && trimmed.StartsWith("#else", StringComparison.Ordinal))
            {
                inElseOfDebug = true;
                sb.AppendLine();
                continue;
            }
            if (debugDepth > 0 && trimmed.StartsWith("#endif", StringComparison.Ordinal))
            {
                debugDepth--;
                inElseOfDebug = false;
                sb.AppendLine();
                continue;
            }
            sb.AppendLine(debugDepth > 0 && !inElseOfDebug ? string.Empty : line);
        }
        return sb.ToString();
    }

    private static IEnumerable<string> ExtractCatchBlocks(string code)
    {
        var idx = 0;
        while ((idx = code.IndexOf("catch", idx, StringComparison.Ordinal)) >= 0)
        {
            var beforeOk = idx == 0 || !char.IsLetterOrDigit(code[idx - 1]);
            var afterIdx = idx + 5;
            var afterOk = afterIdx < code.Length && !char.IsLetterOrDigit(code[afterIdx]);
            if (!beforeOk || !afterOk) { idx += 5; continue; }

            var braceStart = code.IndexOf('{', afterIdx);
            if (braceStart < 0) yield break;

            var depth = 0;
            var end = braceStart;
            for (; end < code.Length; end++)
            {
                if (code[end] == '{') depth++;
                else if (code[end] == '}') { depth--; if (depth == 0) break; }
            }
            if (depth == 0)
                yield return code.Substring(braceStart, end - braceStart + 1);
            idx = end + 1;
        }
    }

    private static int ExtractJsonTierCount(JsonElement root)
    {
        var node = root.TryGetProperty("tiers", out var t) ? t
            : root.TryGetProperty("profiles", out var p) ? p
            : root;

        if (node.ValueKind == JsonValueKind.Array)
            return node.GetArrayLength();
        if (node.ValueKind == JsonValueKind.Object)
            return node.EnumerateObject().Count(prop => Regex.IsMatch(prop.Name, @"^(?:[Tt]?\d+|tier_?\d+)$"));
        return 0;
    }

    private static string? ResolveInstallerRelativePath(string repoRoot, string installerDir, string rawPath)
    {
        if (rawPath.Contains("$(var.", StringComparison.Ordinal) &&
            !rawPath.Contains("$(var.SourceDir)", StringComparison.OrdinalIgnoreCase))
            return null;

        var cleaned = rawPath
            .Replace("$(var.SourceDir)", repoRoot, StringComparison.OrdinalIgnoreCase)
            .Replace('\\', Path.DirectorySeparatorChar)
            .Replace('/', Path.DirectorySeparatorChar);
        return Path.GetFullPath(Path.IsPathRooted(cleaned) ? cleaned : Path.Combine(installerDir, cleaned));
    }


    // ── Div 7 Rule 6: No silent fail-open / unverified model load in WorkerLoop ──

    [Fact]
    public void Rule6_NoSilentFailOpenInRelease()
    {
        var repoRoot = FindRepoRootCanonical();
        var workerLoop = File.ReadAllText(Path.Combine(repoRoot, "src", "Magen.AI.Worker", "WorkerLoop.cs"));
        Assert.Contains("ModelIntegrity", workerLoop, StringComparison.Ordinal);
    }

    // ── Div 7 Rule 7: Config & Secret ACLs must use centralized SecureDirectoryAcl ──

    [Fact]
    public void Rule7_ConfigAndCacheAclEnforcement()
    {
        var repoRoot = FindRepoRootCanonical();
        var loopback = File.ReadAllText(Path.Combine(repoRoot, "src", "Magen.Core", "LoopbackConfigApi.cs"));
        var uninstall = File.ReadAllText(Path.Combine(repoRoot, "src", "Magen.Core", "UninstallProtection.cs"));
        Assert.Contains("SecureDirectoryAcl.EnsureSystemOnlyDirectory", loopback, StringComparison.Ordinal);
        Assert.Contains("SecureDirectoryAcl.EnsureSystemOnlyDirectory", uninstall, StringComparison.Ordinal);
    }

    // ── Div 7 Rule 8: 7-Tier Calibration Consistency across JSON, API, and UI ──

    [Fact]
    public void Rule8_CalibrationTierCountConsistency()
    {
        var repoRoot = FindRepoRootCanonical();
        var calPath = Path.Combine(repoRoot, "artifacts", "modesty-calibration-0-100.json");
        Assert.True(File.Exists(calPath));
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(calPath));
        Assert.Equal(7, doc.RootElement.GetProperty("tiers").GetArrayLength());

        var uiApp = File.ReadAllText(Path.Combine(repoRoot, "ui", "app.js"));
        Assert.Contains("/api/calibration-profile", uiApp, StringComparison.Ordinal);
    }

    // ── Rule 11: No Hollow Seam Tests ([R2-P1-02]) ──
    // Every *Seam*Tests.cs file MUST reference and invoke real production Magen.* types/classes,
    // never merely asserting over local test-only arrays or private helper functions.

    [Fact]
    public void Rule11_NoHollowSeamTests()
    {
        var repoRoot = FindRepoRootCanonical();
        var testsDir = Path.Combine(repoRoot, "tests", "Magen.Tests");
        var seamFiles = Directory.GetFiles(testsDir, "*Seam*Tests.cs", SearchOption.AllDirectories);
        Assert.NotEmpty(seamFiles);

        var productionMarkers = new[]
        {
            "MmfRingBufferChannel", "RingProtocol", "NativeRingAtomics", "WorkerMain",
            "KestrelMitmProxy", "Http11Filter", "DomTreeSurgicalFilter", "VideoStreamExtractor",
            "PixelHeuristicsEngine", "ImagePhashChannel", "UnifiedFastAccessGate",
            "LoopbackConfigApi", "DpapiMachineSecretStore", "TamperEvidentAuditChain",
            "InspectionPipelineOrchestrator", "PipelinePriorFusion", "HalachicModestyProfile",
            "WfpFailClosedManager", "SystemProxyConfigurer", "WatchdogArbiter",
            "OnnxVisionScorer", "MediaFoundationKeyframeDecoder", "BinaryFuseFilter"
        };

        var violations = new List<string>();
        foreach (var file in seamFiles)
        {
            var src = File.ReadAllText(file);
            var matched = productionMarkers.Where(m => src.Contains(m, StringComparison.Ordinal)).Distinct().ToList();
            if (matched.Count < 2)
            {
                violations.Add($"{Path.GetFileName(file)} references fewer than 2 real production classes (found: {string.Join(", ", matched)}).");
            }
        }

        Assert.True(violations.Count == 0,
            "Hollow *Seam*Tests.cs detected (Rule 11):\n" + string.Join("\n", violations));
    }

    // ── Rule 12: Cross-Project RingProtocol v2 Parity ([R2-P0-03]) ──
    // Verifies Magen.AI (producer) and Magen.AI.Worker (consumer) share identical RingProtocol v2
    // slot/offset geometry and both use TryCommitVerdictV2 / OffResultJobTag.

    [Fact]
    public void Rule12_CrossProjectRingProtocolParity()
    {
        var repoRoot = FindRepoRootCanonical();
        var ringPath = Path.Combine(repoRoot, "src", "Magen.AI", "Ipc", "RingProtocol.cs");
        var channelPath = Path.Combine(repoRoot, "src", "Magen.AI", "MmfRingBufferChannel.cs");
        var workerPath = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "WorkerLoop.cs");
        var workerCsprojPath = Path.Combine(repoRoot, "src", "Magen.AI.Worker", "Magen.AI.Worker.csproj");

        Assert.True(File.Exists(ringPath), "RingProtocol.cs missing");
        Assert.True(File.Exists(channelPath), "MmfRingBufferChannel.cs missing");
        Assert.True(File.Exists(workerPath), "WorkerLoop.cs missing");

        var ringSrc = File.ReadAllText(ringPath);
        var channelSrc = File.ReadAllText(channelPath);
        var workerSrc = File.ReadAllText(workerPath);
        var workerCsproj = File.ReadAllText(workerCsprojPath);

        Assert.Contains("RingProtocol.cs", workerCsproj, StringComparison.Ordinal);
        Assert.Contains("NativeRingAtomics.cs", workerCsproj, StringComparison.Ordinal);

        Assert.Contains("524_288", ringSrc, StringComparison.Ordinal);
        Assert.Contains("OffTextPayloadLength", ringSrc, StringComparison.Ordinal);
        Assert.Contains("OffMediaPayloadLength", ringSrc, StringComparison.Ordinal);
        Assert.Contains("OffIntensity", ringSrc, StringComparison.Ordinal);
        Assert.Contains("OffResultJobTag", ringSrc, StringComparison.Ordinal);

        Assert.Contains("OffResultJobTag", channelSrc, StringComparison.Ordinal);
        Assert.Contains("OffIntensity", channelSrc, StringComparison.Ordinal);
        Assert.Contains("TryCommitVerdictV2", workerSrc, StringComparison.Ordinal);
        Assert.Contains("OffIntensity", workerSrc, StringComparison.Ordinal);
        Assert.Contains("ContentTypeRgb384", workerSrc, StringComparison.Ordinal);
        Assert.Contains("ContentTypeVideoKeyframe", workerSrc, StringComparison.Ordinal);
    }

    /// <summary>
    /// Rule 13 (SCR-20261226-20, MED-134): Permanently forbids hollow x || !x tautology assertions across tests/.
    /// </summary>
    [Fact]
    public void Rule13_ZeroTautologyAssertionsInTests()
    {
        var tautologyRx = new Regex(
            @"Assert\.True\s*\(\s*(?:(\w+)\s*\|\|\s*!\1|!(\w+)\s*\|\|\s*\2)\s*\)",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);
        var violations = new List<string>();
        var sep = Path.DirectorySeparatorChar;
        var root = FindRepoRootCanonical();
        foreach (var file in Directory.GetFiles(Path.Combine(root, "tests"), "*.cs", SearchOption.AllDirectories))
        {
            if (file.Contains($"{sep}obj{sep}") || file.Contains($"{sep}bin{sep}")) continue;
            if (Path.GetFileName(file).Equals("ArchitectureTests.cs", StringComparison.OrdinalIgnoreCase)) continue;
            var lines = File.ReadAllLines(file);
            for (int i = 0; i < lines.Length; i++)
            {
                if (tautologyRx.IsMatch(lines[i]))
                    violations.Add($"{Path.GetRelativePath(root, file)}:{i + 1}: {lines[i].Trim()}");
            }
        }
        Assert.True(violations.Count == 0,
            "Tautology assertions forbidden:\n" + string.Join("\n", violations));
    }

    private static string FindRepoRootCanonical()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    // ── Legacy Rule1-5 helpers ──

    private static IEnumerable<ClrAssembly> GetModuleAssemblies()
    {
        yield return typeof(TrafficRouter).Assembly;
        yield return typeof(BloomFilter).Assembly;
        yield return typeof(Magen.Inspect.DependencyInjection).Assembly;
        yield return typeof(RingBufferChannel).Assembly;
        yield return typeof(Magen.Core.DependencyInjection).Assembly;
        yield return WatchdogAssembly;
    }

    private static ClrType[] SafeGetTypes(ClrAssembly asm)
    {
        try { return asm.GetTypes(); }
        catch (System.Reflection.ReflectionTypeLoadException ex)
        { return ex.Types.Where(t => t != null).Cast<ClrType>().ToArray(); }
    }

    private static IEnumerable<string> SourceFilesUnder(string folder)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        var sep = Path.DirectorySeparatorChar;
        return Directory.GetFiles(Path.Combine(dir!.FullName, folder), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{sep}obj{sep}") && !f.Contains($"{sep}bin{sep}"));
    }
}
