namespace Magen.Tests.Wave09;

using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Magen.Core;
using Xunit;

/// <summary>
/// Wave 09 — Track C (HIGH-83, HIGH-84, HIGH-85)
/// Magen.App AuditChain JSON schema parity, config Updates preservation in WPF & ui/app.js,
/// and WPF async void / Clipboard / DispatcherUnhandledException hardening.
/// </summary>
public sealed class Wave09_AgentC_MagenAppAndWebUiTests
{
    private static readonly string RepoRoot = Wave09TestHelpers.FindRepoRoot();
    private static readonly string MagenApiClientPath = Path.Combine(RepoRoot, "src", "Magen.App", "MagenApiClient.cs");
    private static readonly string AppMainXamlPath = Path.Combine(RepoRoot, "src", "Magen.App", "MainWindow.xaml");
    private static readonly string AppMainCsPath = Path.Combine(RepoRoot, "src", "Magen.App", "MainWindow.xaml.cs");
    private static readonly string AppXamlCsPath = Path.Combine(RepoRoot, "src", "Magen.App", "App.xaml.cs");
    private static readonly string WebUiAppJsPath = Path.Combine(RepoRoot, "ui", "app.js");

    // ── HIGH-83: AuditChain JSON ("seq" & "action") + MainWindow.xaml EventName column ──

    [Theory]
    [InlineData("AUTH", "UNLOCK_GRANTED", "Admin unlock succeeded")]
    [InlineData("CONFIG", "POLICY_SAVED", "Intensity changed to 80")]
    [InlineData("RECOVERY", "CHALLENGE_ISSUED", "MAGEN-R2 challenge created")]
    [InlineData("SECURITY", "TAMPER_CHECK", "Audit chain verified")]
    [InlineData("DNS", "RELOAD_INDEX", "793K domains reloaded")]
    [InlineData("PROXY", "TLS_BYPASS_AUDIT", "Bypass list verified")]
    [InlineData("SYSTEM", "SERVICE_START", "MagenCore started")]
    [InlineData("WATCHDOG", "HEARTBEAT_OK", "IPC pipe healthy")]
    public void High83_TamperEvidentAuditChain_SerializesSeqAndActionMatchingMagenApiClient(string category, string action, string detail)
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"magen_w09_audit_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var chainPath = Path.Combine(tmpDir, "audit.jsonl");
            var key = new byte[32];
            for (int i = 0; i < 32; i++) key[i] = (byte)(i + 7);
            var chain = new TamperEvidentAuditChain(key, chainPath);
            chain.Append(category, action, detail);

            var entries = chain.GetRecent(10);
            Assert.Single(entries);
            var json = JsonSerializer.Serialize(new
            {
                valid = true,
                totalCount = entries.Count,
                entries
            }, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });

            using var doc = JsonDocument.Parse(json);
            var first = doc.RootElement.GetProperty("entries")[0];
            Assert.True(first.TryGetProperty("seq", out var seqProp));
            Assert.Equal(1L, seqProp.GetInt64());
            Assert.True(first.TryGetProperty("action", out var actProp));
            Assert.Equal(action, actProp.GetString());
            Assert.Equal(category, first.GetProperty("category").GetString());
            Assert.Equal(detail, first.GetProperty("detail").GetString());
        }
        finally
        {
            try { Directory.Delete(tmpDir, true); } catch { }
        }
    }

    [Fact]
    public void High83_MagenApiClient_ReadsSeqAndActionWithLegacyFallbacks()
    {
        var src = File.ReadAllText(MagenApiClientPath, Encoding.UTF8);
        Assert.Contains("ParseAuditChainJson", src);
        Assert.Contains("TryGetProperty(\"seq\"", src);
        Assert.Contains("TryGetProperty(\"action\"", src);
        Assert.Contains("TryGetProperty(\"sequence\"", src);
        Assert.Contains("TryGetProperty(\"event\"", src);
        Assert.Contains("TryGetProperty(\"eventType\"", src);
    }

    [Fact]
    public void High83_MainWindowXaml_DisplaysEventNameColumnInGridAuditChain()
    {
        var xaml = File.ReadAllText(AppMainXamlPath, Encoding.UTF8);
        Assert.Contains("x:Name=\"GridAuditChain\"", xaml);
        Assert.Contains("Binding=\"{Binding EventName}\"", xaml);
        Assert.Contains("Header=\"פעולה\"", xaml);
    }

    [Fact]
    public void High83_MagenApiClient_PreservesWave01LoopbackAuthContract()
    {
        var src = File.ReadAllText(MagenApiClientPath, Encoding.UTF8);
        Assert.Contains("GET_UI_SESSION_TOKEN", src);
        Assert.DoesNotContain("magen-csrf", src);
    }

    // ── HIGH-84: Prevent Pre-Load Overwrite & Preserve Updates in ui/app.js and Magen.App ──

    [Fact]
    public void High84_MagenApp_DisablesSaveUntilConfigLoaded_AndPreservesUpdates()
    {
        var xaml = File.ReadAllText(AppMainXamlPath, Encoding.UTF8);
        var cs = File.ReadAllText(AppMainCsPath, Encoding.UTF8);

        Assert.Contains("x:Name=\"BtnSaveConfig\" IsEnabled=\"False\"", xaml);
        Assert.Contains("if (_loadedConfig is null)", cs);
        Assert.Contains("BuildConfigSavePayload", cs);
        Assert.Contains("Updates: loadedConfig.Updates", cs);
        Assert.Contains("BtnSaveConfig.IsEnabled = true;", cs);
        Assert.Contains("BtnSaveConfig.IsEnabled = _loadedConfig is not null;", cs);
    }

    [Fact]
    public void High84_WebUiAppJs_BlocksSaveBeforeInitialConfigLoad()
    {
        var appJs = File.ReadAllText(WebUiAppJsPath, Encoding.UTF8);
        var script = $$"""
const vm = require('vm');
const putCalls = [];
const elements = {};
function mkEl(id) {
  return {
    id, value: '', textContent: '', innerHTML: '', className: '', disabled: false, style: {},
    classList: { add() {}, remove() {}, toggle() {} },
    listeners: {},
    addEventListener(ev, fn) { this.listeners[ev] = fn; }
  };
}
const sandbox = {
  console, Object, Array, String, Number, Boolean, RegExp, JSON, Math, Date, Promise,
  window: {},
  setTimeout: () => 0, clearTimeout: () => {},
  document: {
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById(id) { if (!elements[id]) elements[id] = mkEl(id); return elements[id]; }
  },
  fetch: async (url, opts) => {
    const method = (opts && opts.method) || 'GET';
    if (method === 'PUT') putCalls.push({ url, body: JSON.parse(opts.body) });
    // Simulate failed initial GET /api/config (503 Service Unavailable)
    return { ok: false, status: 503, json: async () => ({ error: 'offline' }) };
  }
};
vm.createContext(sandbox);
vm.runInContext({{JsonSerializer.Serialize(appJs)}}, sandbox);
(async () => {
  await new Promise(r => setImmediate(r));
  const btnDisabledBeforeLoad = elements['saveConfigBtn'].disabled;
  // Force-invoke click listener even while disabled to test guard
  await elements['saveConfigBtn'].listeners['click']();
  console.log(JSON.stringify({
    btnDisabledBeforeLoad,
    putCallCount: putCalls.length,
    statusText: elements['saveStatus'].textContent
  }));
})();
""";
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("btnDisabledBeforeLoad").GetBoolean());
        Assert.Equal(0, doc.RootElement.GetProperty("putCallCount").GetInt32());
        Assert.NotEmpty(doc.RootElement.GetProperty("statusText").GetString() ?? "");
    }

    [Theory]
    [InlineData(true, true, true, 12, true, "https://script.google.com/macros/s/abc123/exec", 75, 2048)]
    [InlineData(false, false, false, 48, false, "https://recovery.magen.org.il/portal", 90, 512)]
    [InlineData(true, false, true, 6, false, "https://script.google.com/macros/s/xyz999/exec", 25, 4096)]
    [InlineData(false, true, true, 24, true, "", 60, 1024)]
    [InlineData(true, true, false, 72, true, "https://custom.example.org/r2", 100, 0)]
    [InlineData(false, false, true, 1, false, "https://portal.local.test/exec", 0, 256)]
    public void High84_WebUiAppJs_PreservesAllUpdatesFieldsIncludingRecoveryPortalUrl(
        bool strictZero, bool autoVer, bool autoDns, int dnsHours, bool autoDict, string portalUrl, int newIntensity, int newDiskMb)
    {
        var appJs = File.ReadAllText(WebUiAppJsPath, Encoding.UTF8);
        var loadedCfg = JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 64, scoreCacheMb = 128, whitelistKb = 512, blacklistKb = 2048, diskCacheMb = 1024 },
            updates = new
            {
                strictZeroOutboundMode = strictZero,
                autoCheckVersionUpdates = autoVer,
                autoUpdateDnsDatabases = autoDns,
                dnsRefreshIntervalHours = dnsHours,
                autoUpdateDictionariesAndModels = autoDict,
                recoveryPortalUrl = portalUrl
            },
            whitelist = new[] { "gov.il" },
            blacklist = new[] { "bad.example" }
        });

        var script = $$"""
const vm = require('vm');
const putCalls = [];
const elements = {};
function mkEl(id) {
  return {
    id, value: '', textContent: '', innerHTML: '', className: '', disabled: false, style: {},
    classList: { add() {}, remove() {}, toggle() {} },
    listeners: {},
    addEventListener(ev, fn) { this.listeners[ev] = fn; }
  };
}
const sandbox = {
  console, Object, Array, String, Number, Boolean, RegExp, JSON, Math, Date, Promise,
  window: {},
  setTimeout: () => 0, clearTimeout: () => {},
  document: {
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById(id) { if (!elements[id]) elements[id] = mkEl(id); return elements[id]; }
  },
  fetch: async (url, opts) => {
    const method = (opts && opts.method) || 'GET';
    if (method === 'PUT' && url === '/api/config') {
      putCalls.push(JSON.parse(opts.body));
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    }
    if (url === '/api/config') return { ok: true, status: 200, json: async () => ({{loadedCfg}}) };
    if (url === '/api/calibration-profile') return { ok: true, status: 200, json: async () => ({ tiers: [], curve0To100: [] }) };
    if (url === '/api/status') return { ok: true, status: 200, json: async () => ({ status: 'OK', version: '3.7.3', auditChainValid: true, auditChainCount: 1 }) };
    if (url === '/api/auth/status') return { ok: true, status: 200, json: async () => ({ hasPassword: true }) };
    if (url.startsWith('/api/audit/chain')) return { ok: true, status: 200, json: async () => ({ valid: true, totalCount: 0, entries: [] }) };
    if (url.startsWith('/api/audit/recent')) return { ok: true, status: 200, json: async () => ([]) };
    return { ok: true, status: 200, json: async () => ({}) };
  }
};
vm.createContext(sandbox);
vm.runInContext({{JsonSerializer.Serialize(appJs)}}, sandbox);
(async () => {
  for (let i = 0; i < 5; i++) await new Promise(r => setImmediate(r));
  const enabledAfterLoad = !elements['saveConfigBtn'].disabled;
  elements['intensitySlider'].value = String({{newIntensity}});
  elements['diskCacheSlider'].value = String({{newDiskMb}});
  await elements['saveConfigBtn'].listeners['click']();
  console.log(JSON.stringify({ enabledAfterLoad, saved: putCalls[0] }));
})();
""";
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.True(doc.RootElement.GetProperty("enabledAfterLoad").GetBoolean());
        var saved = doc.RootElement.GetProperty("saved");
        Assert.Equal(newIntensity, saved.GetProperty("intensity").GetInt32());
        Assert.Equal(newDiskMb, saved.GetProperty("resources").GetProperty("diskCacheMb").GetInt32());
        Assert.Equal(64, saved.GetProperty("resources").GetProperty("historyMb").GetInt32());
        var upd = saved.GetProperty("updates");
        Assert.Equal(strictZero, upd.GetProperty("strictZeroOutboundMode").GetBoolean());
        Assert.Equal(autoVer, upd.GetProperty("autoCheckVersionUpdates").GetBoolean());
        Assert.Equal(autoDns, upd.GetProperty("autoUpdateDnsDatabases").GetBoolean());
        Assert.Equal(dnsHours, upd.GetProperty("dnsRefreshIntervalHours").GetInt32());
        Assert.Equal(autoDict, upd.GetProperty("autoUpdateDictionariesAndModels").GetBoolean());
        Assert.Equal(portalUrl, upd.GetProperty("recoveryPortalUrl").GetString());
    }

    // ── HIGH-85: WPF async void Guards, Clipboard Guard & Global DispatcherUnhandledException ──

    [Fact]
    public void High85_MagenApp_RegistersGlobalDispatcherUnhandledException()
    {
        var appCs = File.ReadAllText(AppXamlCsPath, Encoding.UTF8);
        Assert.Contains("DispatcherUnhandledException +=", appCs);
        Assert.Contains("e.Handled = true;", appCs);
    }

    [Fact]
    public void High85_MagenApp_GuardsPollTimerTickAndClipboardSetText()
    {
        var cs = File.ReadAllText(AppMainCsPath, Encoding.UTF8);
        Assert.DoesNotContain("_pollTimer.Tick += async (_, _) => await RefreshLiveStatusAsync();", cs);
        Assert.Contains("_pollTimer.Tick += async (_, _) =>", cs);

        // Clipboard.SetText must be inside a try block
        var clipIdx = cs.IndexOf("Clipboard.SetText", StringComparison.Ordinal);
        Assert.True(clipIdx > 0);
        var windowBeforeClip = cs.Substring(Math.Max(0, clipIdx - 250), Math.Min(250, clipIdx));
        Assert.Contains("try", windowBeforeClip);
    }

    [Theory]
    [InlineData("MainWindow_Loaded")]
    [InlineData("BtnRefresh_Click")]
    [InlineData("BtnUnlock_Click")]
    [InlineData("BtnSaveConfig_Click")]
    [InlineData("BtnRefreshLogs_Click")]
    [InlineData("BtnRunDryRun_Click")]
    [InlineData("BtnChangePassword_Click")]
    [InlineData("BtnIssueChallenge_Click")]
    [InlineData("BtnVerifyToken_Click")]
    [InlineData("BtnOfflineKeyReset_Click")]
    public void High85_MagenApp_EveryAsyncVoidHandlerContainsTryCatch(string handlerName)
    {
        var cs = File.ReadAllText(AppMainCsPath, Encoding.UTF8);
        var m = Regex.Match(cs, $@"private\s+async\s+void\s+{Regex.Escape(handlerName)}\s*\([^)]*\)\s*\{{([\s\S]{{0,600}})");
        Assert.True(m.Success, $"Handler {handlerName} not found.");
        Assert.Contains("try", m.Groups[1].Value);
    }
}
