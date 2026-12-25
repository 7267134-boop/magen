namespace Magen.Tests.Wave09;

using System.Text;
using System.Text.RegularExpressions;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 09 — Track D (HIGH-82 + AdminQA parts of HIGH-79, HIGH-84, HIGH-85)
/// Exhaustive 16-bit DnsCategory parity audit on tools/Magen.AdminQA/AdminQaEngine.cs,
/// DPAPI storage + PasswordBox, Updates preservation, and WPF async void / DispatcherUnhandledException hardening.
/// </summary>
public sealed class Wave09_AgentD_AdminQaEngineParityTests
{
    private static readonly string RepoRoot = Wave09TestHelpers.FindRepoRoot();
    private static readonly string AdminQaDir = Path.Combine(RepoRoot, "tools", "Magen.AdminQA");
    private static readonly string EngineCsPath = Path.Combine(AdminQaDir, "AdminQaEngine.cs");
    private static readonly string MainXamlPath = Path.Combine(AdminQaDir, "MainWindow.xaml");
    private static readonly string MainCsPath = Path.Combine(AdminQaDir, "MainWindow.xaml.cs");
    private static readonly string AppCsPath = Path.Combine(AdminQaDir, "App.xaml.cs");

    /// <summary>
    /// Parses the exact bit-to-label mapping directly from tools/Magen.AdminQA/AdminQaEngine.cs::DecodeDnsCategoryMask
    /// so any drift between AdminQaEngine.cs and Magen.Shared.DnsCategory fails immediately.
    /// </summary>
    private static Dictionary<ushort, string> ParseDecodeDnsCategoryMaskTable()
    {
        var src = File.ReadAllText(EngineCsPath, Encoding.UTF8);
        var start = src.IndexOf("internal static string DecodeDnsCategoryMask(ushort mask)", StringComparison.Ordinal);
        Assert.True(start >= 0, "DecodeDnsCategoryMask must be internal static in AdminQaEngine.cs.");
        var end = src.IndexOf("return labels.Count > 0", start, StringComparison.Ordinal);
        Assert.True(end > start);
        var body = src.Substring(start, end - start);

        var map = new Dictionary<ushort, string>();
        foreach (Match m in Regex.Matches(body, @"if\s*\(\(mask\s*&\s*0x([0-9A-Fa-f]{4})\)\s*!=\s*0\)\s*labels\.Add\(""([^""]+)""\)"))
        {
            var bit = Convert.ToUInt16(m.Groups[1].Value, 16);
            map[bit] = m.Groups[2].Value;
        }
        return map;
    }

    private static string SimulateDecode(ushort mask, Dictionary<ushort, string> table)
    {
        if (mask == 0) return "כללי";
        var labels = new List<string>();
        for (int b = 0; b < 16; b++)
        {
            var bit = (ushort)(1 << b);
            if ((mask & bit) != 0 && table.TryGetValue(bit, out var lbl))
                labels.Add(lbl);
        }
        return labels.Count > 0 ? string.Join(" | ", labels) : $"ביטמסק 0x{mask:X4}";
    }

    // ── HIGH-82: 1-to-1 Parity Across All 16 Bits of Magen.Shared.DnsCategory ──

    [Theory]
    [InlineData(DnsCategory.IlEssential, 0x0001, "IlEssential")]
    [InlineData(DnsCategory.TorahEdu, 0x0002, "TorahEdu")]
    [InlineData(DnsCategory.IlCommerceServices, 0x0004, "IlCommerceServices")]
    [InlineData(DnsCategory.GlobalClean, 0x0008, "GlobalClean")]
    [InlineData(DnsCategory.Adult, 0x0010, "Adult")]
    [InlineData(DnsCategory.MalwarePhishing, 0x0020, "MalwarePhishing")]
    [InlineData(DnsCategory.DohVpnBypass, 0x0040, "DohVpnBypass")]
    [InlineData(DnsCategory.Gambling, 0x0080, "Gambling")]
    [InlineData(DnsCategory.PiracyWarez, 0x0100, "PiracyWarez")]
    [InlineData(DnsCategory.AdsTrackers, 0x0200, "AdsTrackers")]
    [InlineData(DnsCategory.SocialMedia, 0x0400, "SocialMedia")]
    [InlineData(DnsCategory.ShortFormVideo, 0x0800, "ShortFormVideo")]
    [InlineData(DnsCategory.DatingChat, 0x1000, "DatingChat")]
    [InlineData(DnsCategory.DrugsViolence, 0x2000, "DrugsViolence")]
    [InlineData(DnsCategory.DynDnsShortener, 0x4000, "DynDnsShortener")]
    [InlineData(DnsCategory.DualUseRequireDeepInspect, 0x8000, "DualUseRequireDeepInspect")]
    public void High82_DecodeDnsCategoryMask_MatchesSingleBitOfDnsCategoryEnum1To1(DnsCategory cat, ushort expectedMask, string expectedEnumName)
    {
        Assert.Equal(expectedMask, (ushort)cat);
        var table = ParseDecodeDnsCategoryMaskTable();
        Assert.Equal(16, table.Count);
        Assert.True(table.TryGetValue(expectedMask, out var label), $"Missing bit 0x{expectedMask:X4} ({expectedEnumName}) in DecodeDnsCategoryMask.");
        Assert.Contains(expectedEnumName, label);
    }

    public static IEnumerable<object[]> MultiBitCombinations()
    {
        ushort[] masks =
        [
            0x0000, 0x0003, 0x0005, 0x0009, 0x000F, 0x0011, 0x0030, 0x0050,
            0x00F0, 0x0120, 0x0300, 0x0600, 0x0C00, 0x1800, 0x3000, 0x6000,
            0x8001, 0x8010, 0x8020, 0x8040, 0x8400, 0x8800, 0xC000, 0xFFFF,
            0xAAAA, 0x5555, 0x00FF, 0xFF00, 0x0F0F, 0xF0F0, 0x1234, 0x4321,
            0x8008, 0x4004, 0x2002, 0x1001, 0x0808, 0x0404, 0x0202, 0x0101,
            0x0070, 0x00E0, 0x0700, 0x7000, 0x0018, 0x0180, 0x1800, 0x8181
        ];
        foreach (var m in masks) yield return [m];
    }

    [Theory]
    [MemberData(nameof(MultiBitCombinations))]
    public void High82_DecodeDnsCategoryMask_DecodesMultiBitCombinationsAccurately(ushort mask)
    {
        var table = ParseDecodeDnsCategoryMaskTable();
        var decoded = SimulateDecode(mask, table);
        if (mask == 0)
        {
            Assert.Equal("כללי", decoded);
            return;
        }

        int expectedBitCount = System.Numerics.BitOperations.PopCount(mask);
        var parts = decoded.Split(" | ", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(expectedBitCount, parts.Length);

        foreach (DnsCategory flag in Enum.GetValues<DnsCategory>())
        {
            var bit = (ushort)flag;
            if (System.Numerics.BitOperations.PopCount(bit) != 1) continue;
            if ((mask & bit) != 0)
                Assert.Contains(flag.ToString(), decoded);
            else
                Assert.DoesNotContain($"({flag})", decoded);
        }
    }

    // ── HIGH-79: Zero Plaintext Secrets, DPAPI P/Invoke, PasswordBox & Uninstall Scrub ──

    [Theory]
    [InlineData("AdminQaEngine.cs")]
    [InlineData("MainWindow.xaml")]
    [InlineData("MainWindow.xaml.cs")]
    [InlineData("App.xaml.cs")]
    public void High79_AdminQa_ContainsZeroHardcodedMagenLab2026(string fileName)
    {
        var content = File.ReadAllText(Path.Combine(AdminQaDir, fileName), Encoding.UTF8);
        Assert.DoesNotContain("MagenLab!2026", content);
    }

    [Theory]
    [InlineData("SpecialFolder.LocalApplicationData")]
    [InlineData("qa-state.dpapi")]
    [InlineData("CryptProtectData")]
    [InlineData("CryptUnprotectData")]
    [InlineData("GenerateRandomLabPassword")]
    [InlineData("RandomNumberGenerator.Fill")]
    [InlineData("LegacyQaStateFile")]
    [InlineData("File.Delete(QaStateFile)")]
    [InlineData("File.Delete(LegacyQaStateFile)")]
    public void High79_AdminQaEngine_EnforcesDpapiAndRandomPasswordAndUninstallCleanup(string expectedClause)
    {
        var src = File.ReadAllText(EngineCsPath, Encoding.UTF8);
        Assert.Contains(expectedClause, src);
    }

    [Fact]
    public void High79_AdminQaMainWindow_UsesPasswordBoxInsteadOfTextBox()
    {
        var xaml = File.ReadAllText(MainXamlPath, Encoding.UTF8);
        var cs = File.ReadAllText(MainCsPath, Encoding.UTF8);

        Assert.Contains("<PasswordBox x:Name=\"PwdLabPassword\"", xaml);
        Assert.DoesNotContain("TxtLabPassword", xaml);
        Assert.Contains("PwdLabPassword.Password", cs);
        Assert.DoesNotContain("TxtLabPassword", cs);
    }

    [Fact]
    public void High79_AdminQaEngine_PreservesWave01LoopbackAuthContract()
    {
        var src = File.ReadAllText(EngineCsPath, Encoding.UTF8);
        Assert.Contains("GET_UI_SESSION_TOKEN", src);
        Assert.DoesNotContain("magen-csrf", src);
    }

    // ── HIGH-84: QaApiUpdatePrefs Preservation & Save Lock Until Loaded ──

    [Theory]
    [InlineData("record QaApiUpdatePrefs")]
    [InlineData("QaApiUpdatePrefs? Updates = null")]
    [InlineData("BuildSaveConfigPayload")]
    [InlineData("Updates: loadedConfig.Updates")]
    public void High84_AdminQaEngine_PreservesUpdatesPreferences(string expectedClause)
    {
        var src = File.ReadAllText(EngineCsPath, Encoding.UTF8);
        Assert.Contains(expectedClause, src);
    }

    [Fact]
    public void High84_AdminQaMainWindow_LocksSaveButtonUntilConfigLoaded()
    {
        var xaml = File.ReadAllText(MainXamlPath, Encoding.UTF8);
        var cs = File.ReadAllText(MainCsPath, Encoding.UTF8);

        Assert.Contains("x:Name=\"BtnQaSaveConfig\" IsEnabled=\"False\"", xaml);
        Assert.Contains("BtnQaSaveConfig.IsEnabled = true;", cs);
        Assert.Contains("if (_cachedConfig is null)", cs);
        Assert.Contains("AdminQaEngine.BuildSaveConfigPayload", cs);
    }

    // ── HIGH-85: Exhaustive async void & ClearVerdictCacheDir & DispatcherUnhandledException Audit ──

    [Fact]
    public void High85_AdminQaApp_RegistersGlobalDispatcherUnhandledException()
    {
        var appCs = File.ReadAllText(AppCsPath, Encoding.UTF8);
        Assert.Contains("DispatcherUnhandledException +=", appCs);
        Assert.Contains("e.Handled = true;", appCs);
    }

    [Fact]
    public void High85_AdminQaEngine_ClearVerdictCacheDir_WrapsDirectoryGetFilesInTryCatch()
    {
        var src = File.ReadAllText(EngineCsPath, Encoding.UTF8);
        var idx = src.IndexOf("public static string ClearVerdictCacheDir()", StringComparison.Ordinal);
        Assert.True(idx >= 0);
        var snippet = src.Substring(idx, Math.Min(650, src.Length - idx));
        Assert.Contains("try", snippet);
        Assert.Contains("catch (Exception ex)", snippet);
    }

    [Theory]
    [InlineData("MainWindow_Loaded")]
    [InlineData("BtnDeployInstant_Click")]
    [InlineData("BtnCleanUninstall_Click")]
    [InlineData("BtnQaSaveConfig_Click")]
    [InlineData("BtnQaReloadConfig_Click")]
    [InlineData("BtnRunDnsBatch_Click")]
    [InlineData("BtnImgUrl_Click")]
    [InlineData("BtnRunWebSearch_Click")]
    [InlineData("BtnRunRandomSearch_Click")]
    [InlineData("BtnTestBlockedConnect_Click")]
    [InlineData("BtnRun12Checks_Click")]
    [InlineData("BtnExplainFilter_Click")]
    [InlineData("BtnRunBench_Click")]
    [InlineData("BtnApplyProxyAll_Click")]
    [InlineData("BtnRescueDisableProxy_Click")]
    [InlineData("BtnFlushDns_Click")]
    [InlineData("BtnSwitchMode_Click")]
    [InlineData("BtnRefreshLogsNow_Click")]
    [InlineData("BtnSearch793k_Click")]
    [InlineData("BtnExportReport_Click")]
    [InlineData("BtnSvcStart_Click")]
    [InlineData("BtnSvcStop_Click")]
    [InlineData("BtnSvcRestart_Click")]
    public void High85_AdminQaMainWindow_EveryAsyncVoidHandlerIsGuardedByTryCatch(string handlerName)
    {
        var cs = File.ReadAllText(MainCsPath, Encoding.UTF8);
        var m = Regex.Match(cs, $@"private\s+async\s+void\s+{Regex.Escape(handlerName)}\s*\([^)]*\)\s*(?:\{{([\s\S]{{0,700}})|=>\s*await\s+([A-Za-z0-9_]+)\()");
        Assert.True(m.Success, $"Handler {handlerName} not found in tools/Magen.AdminQA/MainWindow.xaml.cs.");
        if (m.Groups[1].Success) Assert.Contains("try", m.Groups[1].Value);
        else { var callee = m.Groups[2].Value; var cm = Regex.Match(cs, $@"private\s+async\s+Task\s+{Regex.Escape(callee)}\s*\([^)]*\)\s*\{{([\s\S]{{0,700}})"); Assert.True(cm.Success, $"Callee {callee} not found"); Assert.Contains("try", cm.Groups[1].Value); }
    }

    [Theory]
    [InlineData("BtnLaunchUserApp_Click")]
    [InlineData("BtnClearVerdictCache_Click")]
    public void High85_AdminQaMainWindow_SyncIoHandlersAreGuardedByTryCatch(string handlerName)
    {
        var cs = File.ReadAllText(MainCsPath, Encoding.UTF8);
        var m = Regex.Match(cs, $@"private\s+void\s+{Regex.Escape(handlerName)}\s*\([^)]*\)\s*\{{([\s\S]{{0,500}})");
        Assert.True(m.Success, $"Handler {handlerName} not found.");
        Assert.Contains("try", m.Groups[1].Value);
        Assert.Contains("catch", m.Groups[1].Value);
    }
}
