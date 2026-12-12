namespace Magen.Tests.ValidationLabs.Lab10_ControlStateMachineAndCryptoRecovery;

using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Magen.Core;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Lab 10 Suite 4 (55+ tests):
/// Live Node.js `node --check ui/app.js`, live Node.js DOM simulation executing ui/app.js,
/// 100% fetch('/api/...') endpoint parity with LoopbackConfigApi.cs, 7-tier calibration
/// integrity across 0..100, and 100% offline Fail-Closed asset verification.
/// </summary>
public sealed class Ui7TierOfflineIntegrityAndJsSyntaxTests
{
    private readonly string _repoRoot;
    private readonly string _uiDir;
    private readonly string _appJs;
    private readonly string _indexHtml;
    private readonly string _stylesCss;
    private readonly string _shieldSvg;
    private readonly string _loopbackCs;

    public Ui7TierOfflineIntegrityAndJsSyntaxTests()
    {
        _repoRoot = Lab10TestHelpers.FindRepoRoot();
        _uiDir = Path.Combine(_repoRoot, "ui");
        _appJs = File.ReadAllText(Path.Combine(_uiDir, "app.js"), Encoding.UTF8);
        _indexHtml = File.ReadAllText(Path.Combine(_uiDir, "index.html"), Encoding.UTF8);
        _stylesCss = File.ReadAllText(Path.Combine(_uiDir, "styles.css"), Encoding.UTF8);
        _shieldSvg = File.ReadAllText(Path.Combine(_uiDir, "magen-shield.svg"), Encoding.UTF8);
        _loopbackCs = File.ReadAllText(Path.Combine(_repoRoot, "src", "Magen.Core", "LoopbackConfigApi.cs"), Encoding.UTF8);
    }

    // ── 1. Live `node --check ui/app.js` Syntax Verification ──

    [Fact]
    public void NodeCheck_UiAppJs_PassesWithZeroSyntaxErrors()
    {
        var appJsPath = Path.Combine(_uiDir, "app.js");
        var (exit, stdout, stderr) = Lab10TestHelpers.RunProcess("node", $"--check \"{appJsPath}\"");
        Assert.Equal(0, exit);
        Assert.True(string.IsNullOrWhiteSpace(stderr), $"Unexpected stderr from node --check: {stderr}");
        Assert.True(string.IsNullOrWhiteSpace(stdout));
    }

    // ── 2. 100% API Endpoint Parity Between ui/app.js and LoopbackConfigApi.cs ──

    [Fact]
    public void EveryApiFetchPathInAppJs_IsHandledByLoopbackConfigApi()
    {
        var matches = Regex.Matches(_appJs, @"apiFetch\s*\(\s*""(/api/[^""?]+)");
        Assert.True(matches.Count >= 9, $"Expected at least 9 apiFetch calls in ui/app.js, found {matches.Count}");

        var distinctPaths = matches.Select(m => m.Groups[1].Value).Distinct(StringComparer.Ordinal).ToList();
        foreach (var apiPath in distinctPaths)
        {
            Assert.Contains($"\"{apiPath}\"", _loopbackCs, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("/api/calibration-profile")]
    [InlineData("/api/config")]
    [InlineData("/api/status")]
    [InlineData("/api/auth/status")]
    [InlineData("/api/audit/chain")]
    [InlineData("/api/audit/recent")]
    [InlineData("/api/auth/unlock")]
    [InlineData("/api/diagnostics/dry-run")]
    [InlineData("/api/auth/recovery/challenge")]
    [InlineData("/api/auth/recovery/verify")]
    public void SpecificUiApiRoute_ExistsInBothAppJsAndLoopbackConfigApi(string route)
    {
        Assert.Contains(route, _appJs, StringComparison.Ordinal);
        Assert.Contains($"\"{route}\"", _loopbackCs, StringComparison.Ordinal);
    }

    // ── 3. 100% DOM Element ID Parity Between ui/app.js and ui/index.html ──

    [Fact]
    public void EveryGetElementByIdInAppJs_ExistsInIndexHtml()
    {
        var matches = Regex.Matches(_appJs, @"document\.getElementById\s*\(\s*""([^""]+)""\s*\)");
        Assert.True(matches.Count >= 20);
        var ids = matches.Select(m => m.Groups[1].Value).Distinct(StringComparer.Ordinal).ToList();
        foreach (var id in ids)
        {
            Assert.Contains($"id=\"{id}\"", _indexHtml, StringComparison.Ordinal);
        }
    }

    // ── 4. Live Node.js V8 DOM Simulation Executing Real ui/app.js ──

    [Fact]
    public void NodeDomSimulation_ExecutesRealAppJs_Renders7Tiers_HandlesUnlock_AndEscapesXss()
    {
        var simScript = """
'use strict';
const fs = require('fs');
const vm = require('vm');

const appJsPath = process.argv[2];
const appJs = fs.readFileSync(appJsPath, 'utf8');

class MockElement {
  constructor(id) {
    this.id = id;
    this.value = '';
    this.textContent = '';
    this.innerHTML = '';
    this.className = '';
    this.dataset = {};
    this.children = [];
    this.listeners = {};
    this._classes = new Set();
    this.classList = {
      add: (c) => this._classes.add(c),
      remove: (c) => this._classes.delete(c),
      contains: (c) => this._classes.has(c)
    };
  }
  addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
  dispatch(ev, arg) { for (const fn of (this.listeners[ev] || [])) fn(arg || { target: this }); }
  appendChild(child) { this.children.push(child); return child; }
  getAttribute(k) { return k === 'content' ? 'test-csrf-token-64hex' : null; }
}

const elements = new Map();
const getEl = (id) => {
  if (!elements.has(id)) elements.set(id, new MockElement(id));
  return elements.get(id);
};

const tabs = ['policy', 'audit', 'health', 'dryrun', 'recovery'].map((t) => {
  const el = new MockElement('btn-' + t);
  el.dataset.tab = t;
  return el;
});
const panels = ['policy', 'audit', 'health', 'dryrun', 'recovery'].map((t) => getEl('tab-' + t));

const fetchLog = [];
let unlockAccepted = false;

const tiers = [
  { tierIndex: 1, id: 'basic_clean', range: [0, 14], hebrewName: 'בסיסי / נקי', description: 'd1' },
  { tierIndex: 2, id: 'family_protected', range: [15, 29], hebrewName: 'מוגן משפחתי', description: 'd2' },
  { tierIndex: 3, id: 'traditional_advanced', range: [30, 44], hebrewName: 'מתקדם מסורתי', description: 'd3' },
  { tierIndex: 4, id: 'religious_national', range: [45, 59], hebrewName: 'דתי-לאומי מאוזן', description: 'd4' },
  { tierIndex: 5, id: 'torani_hermetic', range: [60, 74], hebrewName: 'תורני מוקפד', description: 'd5' },
  { tierIndex: 6, id: 'haredi_etrog', range: [75, 89], hebrewName: 'חרדי (אתרוג)', description: 'd6' },
  { tierIndex: 7, id: 'mehadrin_netfree', range: [90, 100], hebrewName: 'מהדרין מוחלט <script>xss</script>', description: 'd7' }
];

const mockFetch = async (path, opts = {}) => {
  fetchLog.push({ path, method: opts.method || 'GET', headers: opts.headers || {}, body: opts.body || null });
  if (path === '/api/calibration-profile') return { status: 200, ok: true, json: async () => ({ tiers }) };
  if (path === '/api/config' && (!opts.method || opts.method === 'GET')) {
    return { status: 200, ok: true, json: async () => ({ intensity: 50, failsafe: 'closed', resources: { diskCacheMb: 1024 }, whitelist: [], blacklist: [] }) };
  }
  if (path === '/api/config' && opts.method === 'PUT') {
    if (!opts.headers['X-Magen-Unlock']) {
      return { status: 403, ok: false, json: async () => ({ error: 'unlock required', requiresUnlock: true }) };
    }
    return { status: 200, ok: true, json: async () => ({ ok: true }) };
  }
  if (path === '/api/status') {
    return { status: 200, ok: true, json: async () => ({ status: 'Healthy', version: '3.2.0', configEncrypted: true, hasPassword: true, auditChainValid: true, auditChainCount: 3 }) };
  }
  if (path === '/api/auth/status') {
    return { status: 200, ok: true, json: async () => ({ hasPassword: true, maskedRecoveryEmail: 't***e@il.org' }) };
  }
  if (path === '/api/auth/unlock') {
    unlockAccepted = true;
    return { status: 200, ok: true, json: async () => ({ ok: true, unlockToken: 'unlocked-session-tok-123' }) };
  }
  if (path.startsWith('/api/audit/chain')) {
    return { status: 200, ok: true, json: async () => ({ valid: true, totalCount: 1, entries: [{ seq: 1, timestampUtc: '2026-11-30T00:00:00Z', category: 'AUTH', action: 'test', detail: '<img src=x onerror=alert(1)>', hmacSha256: 'abcdef1234567890' }] }) };
  }
  if (path.startsWith('/api/audit/recent')) {
    return { status: 200, ok: true, json: async () => ([{ host: 'bad.il', directive: 'Block', reason: 'dns', timestampUtc: '2026-11-30T00:00:00Z' }]) };
  }
  return { status: 404, ok: false, json: async () => ({}) };
};

const sandbox = {
  document: {
    querySelector: (sel) => sel.includes('magen-csrf') ? new MockElement('meta-csrf') : null,
    querySelectorAll: (sel) => sel === '.tab' ? tabs : (sel === '.panel' ? panels : []),
    getElementById: getEl,
    createElement: (tag) => new MockElement('created-' + tag)
  },
  fetch: mockFetch,
  Number, String, Array, Object, Math, JSON, Promise, RegExp, console
};

(async () => {
  vm.runInNewContext(appJs, sandbox, { filename: 'app.js' });
  await new Promise((r) => setTimeout(r, 30));

  const tierGrid = getEl('tierGrid');
  const tierCardCount = tierGrid.children.length;
  const xssEscapedInTier7 = tierGrid.children[6].innerHTML.includes('&lt;script&gt;') && !tierGrid.children[6].innerHTML.includes('<script>');
  const xssEscapedInAudit = getEl('auditChainBody').innerHTML.includes('&lt;img') && !getEl('auditChainBody').innerHTML.includes('<img');

  // Trigger locked PUT -> should open unlockModal
  getEl('unlockModal').classList.add('hidden');
  getEl('intensitySlider').value = '20';
  await getEl('saveConfigBtn').listeners['click'][0]();
  const modalOpenedOn403 = !getEl('unlockModal').classList.contains('hidden');

  // Unlock and retry PUT -> should send X-Magen-Unlock and succeed
  getEl('unlockPasswordInput').value = 'MagenStrong#2026';
  await getEl('confirmUnlockBtn').listeners['click'][0]();
  await getEl('saveConfigBtn').listeners['click'][0]();

  const lastPut = fetchLog.filter(f => f.path === '/api/config' && f.method === 'PUT').pop();
  const putBody = JSON.parse(lastPut.body);

  console.log(JSON.stringify({
    tierCardCount,
    xssEscapedInTier7,
    xssEscapedInAudit,
    modalOpenedOn403,
    unlockAccepted,
    csrfSent: lastPut.headers['X-Magen-Token'] === 'test-csrf-token-64hex',
    unlockSent: lastPut.headers['X-Magen-Unlock'] === 'unlocked-session-tok-123',
    failsafeClosed: putBody.failsafe === 'closed',
    svgRendered: getEl('curveSvg').innerHTML.includes('<polyline')
  }));
})();
""";
        var tmpJs = Path.Combine(Path.GetTempPath(), $"magen_dom_sim_{Guid.NewGuid():N}.js");
        try
        {
            File.WriteAllText(tmpJs, simScript, new UTF8Encoding(false));
            var (exit, stdout, stderr) = Lab10TestHelpers.RunProcess("node", $"\"{tmpJs}\" \"{Path.Combine(_uiDir, "app.js")}\"");
            Assert.Equal(0, exit);
            Assert.True(string.IsNullOrWhiteSpace(stderr), $"DOM simulation stderr: {stderr}");

            using var doc = JsonDocument.Parse(stdout.Trim());
            var root = doc.RootElement;
            Assert.Equal(7, root.GetProperty("tierCardCount").GetInt32());
            Assert.True(root.GetProperty("xssEscapedInTier7").GetBoolean());
            Assert.True(root.GetProperty("xssEscapedInAudit").GetBoolean());
            Assert.True(root.GetProperty("modalOpenedOn403").GetBoolean());
            Assert.True(root.GetProperty("unlockAccepted").GetBoolean());
            Assert.True(root.GetProperty("csrfSent").GetBoolean());
            Assert.True(root.GetProperty("unlockSent").GetBoolean());
            Assert.True(root.GetProperty("failsafeClosed").GetBoolean());
            Assert.True(root.GetProperty("svgRendered").GetBoolean());
        }
        finally
        {
            try { if (File.Exists(tmpJs)) File.Delete(tmpJs); } catch { }
        }
    }

    // ── 5. 7-Tier Calibration Profile Completeness (0..100 Contiguous & Non-Overlapping) ──

    [Fact]
    public void CalibrationProfile_Json_And_ApiFallback_BothDefineExactly7ContiguousTiersCovering0To100()
    {
        var calPath = Path.Combine(_repoRoot, "artifacts", "modesty-calibration-0-100.json");
        Assert.True(File.Exists(calPath));
        Verify7Tiers(File.ReadAllText(calPath, Encoding.UTF8));

        using var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = Lab10TestHelpers.GetFreeLoopbackPort() }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(Path.GetTempPath(), $"tok_{Guid.NewGuid():N}"),
            calibrationFileOverride: Path.Combine(Path.GetTempPath(), "nonexistent-calibration.json"));
        Verify7Tiers(api.LoadCalibrationProfileJson());
    }

    private static void Verify7Tiers(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var tiers = doc.RootElement.GetProperty("tiers");
        Assert.Equal(7, tiers.GetArrayLength());

        int expectedStart = 0;
        for (int i = 0; i < 7; i++)
        {
            var t = tiers[i];
            Assert.Equal(i + 1, t.GetProperty("tierIndex").GetInt32());
            var range = t.GetProperty("range");
            var min = range[0].GetInt32();
            var max = range[1].GetInt32();
            Assert.Equal(expectedStart, min);
            Assert.True(max >= min);
            Assert.False(string.IsNullOrWhiteSpace(t.GetProperty("hebrewName").GetString()));
            expectedStart = max + 1;
        }
        Assert.Equal(101, expectedStart);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(7, 1)]
    [InlineData(14, 1)]
    [InlineData(15, 2)]
    [InlineData(22, 2)]
    [InlineData(29, 2)]
    [InlineData(30, 3)]
    [InlineData(37, 3)]
    [InlineData(44, 3)]
    [InlineData(45, 4)]
    [InlineData(50, 4)]
    [InlineData(59, 4)]
    [InlineData(60, 5)]
    [InlineData(67, 5)]
    [InlineData(74, 5)]
    [InlineData(75, 6)]
    [InlineData(82, 6)]
    [InlineData(89, 6)]
    [InlineData(90, 7)]
    [InlineData(95, 7)]
    [InlineData(100, 7)]
    public void CalibrationProfile_MapsEveryIntensitySample_ToExactExpectedTier(int intensity, int expectedTier)
    {
        var calPath = Path.Combine(_repoRoot, "artifacts", "modesty-calibration-0-100.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(calPath, Encoding.UTF8));
        var matching = doc.RootElement.GetProperty("tiers").EnumerateArray()
            .Where(t => intensity >= t.GetProperty("range")[0].GetInt32() && intensity <= t.GetProperty("range")[1].GetInt32())
            .ToList();

        Assert.Single(matching);
        Assert.Equal(expectedTier, matching[0].GetProperty("tierIndex").GetInt32());
    }

    // ── 6. 100% Offline Fail-Closed Integrity (Zero External Fonts, CDNs, Scripts, Styles) ──

    [Theory]
    [InlineData("index.html")]
    [InlineData("app.js")]
    [InlineData("styles.css")]
    [InlineData("magen-shield.svg")]
    public void UiAssets_ZeroExternalCdnOrFontLinks_100PercentOfflineFailClosed(string fileName)
    {
        var content = File.ReadAllText(Path.Combine(_uiDir, fileName), Encoding.UTF8);

        // Strip benign XML namespace and example placeholder text
        var sanitized = content
            .Replace("xmlns=\"http://www.w3.org/2000/svg\"", "")
            .Replace("placeholder=\"https://example.co.il/article\"", "");

        Assert.DoesNotMatch(@"https?://", sanitized);
        Assert.DoesNotContain("fonts.googleapis.com", content, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("fonts.gstatic.com", content, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("cdn.jsdelivr.net", content, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("unpkg.com", content, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("cdnjs.cloudflare.com", content, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("@import", content, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("lang=\"he\"")]
    [InlineData("dir=\"rtl\"")]
    [InlineData("href=\"/styles.css\"")]
    [InlineData("src=\"/app.js\"")]
    [InlineData("src=\"/magen-shield.svg\"")]
    [InlineData("data-tab=\"policy\"")]
    [InlineData("data-tab=\"audit\"")]
    [InlineData("data-tab=\"health\"")]
    [InlineData("data-tab=\"dryrun\"")]
    [InlineData("data-tab=\"recovery\"")]
    [InlineData("MAGEN-R2")]
    [InlineData("HMAC-SHA256")]
    public void IndexHtml_ContainsRequiredRtlHebrewStructureAndLocalRelativeAssets(string expectedSnippet)
    {
        Assert.Contains(expectedSnippet, _indexHtml, StringComparison.Ordinal);
    }

    [Fact]
    public void IndexHtml_ZeroInlineScriptBlocks_StrictCspCompatible()
    {
        // Only external local <script src="/app.js"></script> is allowed under script-src 'self'
        var scriptTags = Regex.Matches(_indexHtml, @"<script\b[^>]*>([\s\S]*?)</script>", RegexOptions.IgnoreCase);
        Assert.Single(scriptTags);
        Assert.Contains("src=\"/app.js\"", scriptTags[0].Value, StringComparison.Ordinal);
        Assert.True(string.IsNullOrWhiteSpace(scriptTags[0].Groups[1].Value));
        Assert.DoesNotMatch(@"\son(?:click|load|input|change|submit)\s*=", _indexHtml);
    }
}
