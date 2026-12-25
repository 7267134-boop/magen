namespace Magen.Tests.Wave09;

using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Xunit;

/// <summary>
/// Wave 09 — Track B (CRIT-23, CRIT-24, CRIT-25, HIGH-79, HIGH-80, HIGH-81)
/// Security, CSRF, XSS DOM sanitization, .cmd injection defense, DPAPI, DNS port 53353, and fail-closed uninstall tests.
/// </summary>
public sealed class Wave09_AgentB_QaAdminKitSecurityTests
{
    private static readonly string RepoRoot = Wave09TestHelpers.FindRepoRoot();
    private static readonly string QaKitDir = Path.Combine(RepoRoot, "qa-admin-kit");
    private static readonly string ServerPs1Path = Path.Combine(QaKitDir, "scripts", "Start-Admin-QA-Server.ps1");
    private static readonly string QuickStartPs1Path = Path.Combine(QaKitDir, "scripts", "Quick-Start-Magen-QA.ps1");
    private static readonly string QuickUninstallPs1Path = Path.Combine(QaKitDir, "scripts", "Quick-Uninstall-Magen-QA.ps1");
    private static readonly string AdminQaHtmlPath = Path.Combine(QaKitDir, "web", "admin-qa.html");

    private static string ExtractAdminQaScript()
    {
        var html = File.ReadAllText(AdminQaHtmlPath, Encoding.UTF8);
        var m = Regex.Match(html, @"<script>([\s\S]*?)</script>", RegexOptions.IgnoreCase);
        Assert.True(m.Success, "admin-qa.html must contain an inline <script> block.");
        return m.Groups[1].Value;
    }

    // ── CRIT-23: CSRF Token, Host/Origin/Sec-Fetch-Site Guard, Content-Type, No Plaintext Key Leak ──

    [Theory]
    [InlineData("$script:QaSessionToken")]
    [InlineData("magen-qa-csrf")]
    [InlineData("Test-ConstantTimeEquals")]
    [InlineData("Test-QaRequestSecurity")]
    [InlineData("X-Magen-QA-Token")]
    [InlineData("Sec-Fetch-Site")]
    [InlineData("application/json")]
    [InlineData("hasOfflineRecoveryKey")]
    public void Crit23_ServerPs1_ContainsRequiredSecurityPrimitives(string expectedToken)
    {
        var ps = File.ReadAllText(ServerPs1Path, Encoding.UTF8);
        Assert.Contains(expectedToken, ps);
    }

    [Fact]
    public void Crit23_ServerPs1_NeverExposesPlaintextOfflineRecoveryKeyInOverview()
    {
        var ps = File.ReadAllText(ServerPs1Path, Encoding.UTF8);
        Assert.DoesNotContain("offlineRecoveryKey = $sess.offlineRecoveryKey", ps);
        Assert.Contains("hasOfflineRecoveryKey = (-not [string]::IsNullOrWhiteSpace($sess.offlineRecoveryKey))", ps);
    }

    [Fact]
    public void Crit23_AdminQaHtml_RemovesUnauthenticatedExportAnchor_AndUsesCsrfToken()
    {
        var html = File.ReadAllText(AdminQaHtmlPath, Encoding.UTF8);
        Assert.DoesNotContain("href=\"/qa/export-report\"", html);
        Assert.Contains("onclick=\"exportQaReport()\"", html);
        Assert.Contains("meta[name=\"magen-qa-csrf\"]", html);
        Assert.Contains("X-Magen-QA-Token", html);
    }

    [Theory]
    [InlineData("GET", "/qa/overview", null, false)]
    [InlineData("GET", "/qa/network", null, false)]
    [InlineData("GET", "/qa/logs", null, false)]
    [InlineData("POST", "/qa/tests/run-suite", null, true)]
    [InlineData("POST", "/qa/config/apply", "{\"intensity\":80}", true)]
    [InlineData("POST", "/qa/session/password", "{\"password\":\"x\"}", true)]
    [InlineData("POST", "/qa/probe/image", "{\"syntheticKind\":\"safe\"}", true)]
    [InlineData("POST", "/qa/probe/web-search", "{\"query\":\"test\"}", true)]
    [InlineData("PUT", "/qa/config/apply", "{\"intensity\":50}", true)]
    [InlineData("DELETE", "/qa/cache", null, true)]
    public void Crit23_AdminQaHtml_ApiHelper_AlwaysInjectsCsrfAndJsonContentType(string method, string url, string? body, bool expectJsonCtype)
    {
        var htmlJs = ExtractAdminQaScript();
        var optsExpr = body is null ? $"{{ method: {JsonSerializer.Serialize(method)} }}" : $"{{ method: {JsonSerializer.Serialize(method)}, body: {JsonSerializer.Serialize(body)} }}";
        var script = $$"""
const vm = require('vm');
const calls = [];
const elements = {};
function mkEl(id) {
  return {
    id, value: '', textContent: '', innerHTML: '', className: '', style: {},
    replaceChildren() {}, appendChild() {}, addEventListener() {}, remove() {}, click() {}
  };
}
const sandbox = {
  console, Object, Array, String, Number, Boolean, RegExp, JSON, Math, Date, Set, Map, Promise,
  setTimeout: () => 0, clearTimeout: () => {}, setInterval: () => 0, clearInterval: () => {},
  URL: { createObjectURL: () => 'blob:test', revokeObjectURL: () => {} },
  document: {
    body: { classList: { toggle: () => false }, appendChild() {} },
    querySelector(sel) {
      if (sel === 'meta[name="magen-qa-csrf"]') return { content: 'deadbeef0123456789abcdef' };
      return null;
    },
    querySelectorAll: () => [],
    getElementById(id) { if (!elements[id]) elements[id] = mkEl(id); return elements[id]; },
    createElement: (tag) => mkEl(tag),
    createTextNode: (t) => ({ textContent: t })
  },
  fetch: async (u, opts) => {
    calls.push({ url: u, opts });
    return { ok: true, status: 200, json: async () => ({ ok: true }), blob: async () => ({}) };
  }
};
vm.createContext(sandbox);
// Strip trailing auto-boot refreshAll() call so we only test api() cleanly
const cleaned = {{JsonSerializer.Serialize(htmlJs)}}.replace(/refreshAll\(\);\s*$/, '');
vm.runInContext(cleaned, sandbox);
(async () => {
  calls.length = 0;
  await sandbox.api({{JsonSerializer.Serialize(url)}}, {{optsExpr}});
  console.log(JSON.stringify(calls[0]));
})();
""";
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        var headers = doc.RootElement.GetProperty("opts").GetProperty("headers");
        Assert.Equal("deadbeef0123456789abcdef", headers.GetProperty("X-Magen-QA-Token").GetString());
        if (expectJsonCtype)
        {
            Assert.Equal("application/json", headers.GetProperty("Content-Type").GetString());
            Assert.True(doc.RootElement.GetProperty("opts").TryGetProperty("body", out var b) && b.ValueKind == JsonValueKind.String);
        }
    }

    // ── CRIT-24: Security Headers, Strict Raster Image MIME Whitelist & Zero innerHTML XSS ──

    [Theory]
    [InlineData("X-Content-Type-Options', 'nosniff'")]
    [InlineData("X-Frame-Options', 'DENY'")]
    [InlineData("Referrer-Policy', 'no-referrer'")]
    [InlineData("Content-Security-Policy")]
    [InlineData("object-src 'none'")]
    [InlineData("frame-ancestors 'none'")]
    [InlineData("@('image/png', 'image/jpeg', 'image/gif', 'image/webp')")]
    public void Crit24_ServerPs1_EnforcesSecurityHeadersAndRasterMimeWhitelist(string requiredClause)
    {
        var ps = File.ReadAllText(ServerPs1Path, Encoding.UTF8);
        Assert.Contains(requiredClause, ps);
    }

    [Theory]
    [InlineData("data:image/png;base64,iVBORw0KGgo=", true)]
    [InlineData("data:image/jpeg;base64,/9j/4AAQSkZJRg==", true)]
    [InlineData("data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", true)]
    [InlineData("data:image/webp;base64,UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=", true)]
    [InlineData("data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+", false)]
    [InlineData("data:image/svg+xml,<svg onload=alert(1)>", false)]
    [InlineData("data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("data:image/png;base64,abc\" onerror=\"alert(1)", false)]
    [InlineData("data:image/png;base64,abc' onerror='alert(1)", false)]
    [InlineData("data:image/png;base64,abc<script>alert(1)</script>", false)]
    [InlineData("https://evil.example/x.png", false)]
    [InlineData("", false)]
    [InlineData("data:image/bmp;base64,Qk0=", false)]
    [InlineData("data:image/x-icon;base64,AAABAAE=", false)]
    [InlineData("data:application/octet-stream;base64,AAAA", false)]
    public void Crit24_AdminQaHtml_RenderImageProbeResult_BlocksXssAndNonRasterDataUris(string candidateUri, bool shouldRenderImg)
    {
        var htmlJs = ExtractAdminQaScript();
        var script = $$"""
const vm = require('vm');
let innerHtmlWrites = 0;
function mkNode(tag) {
  const node = {
    tagName: tag,
    children: [],
    style: {},
    className: '',
    _text: '',
    get textContent() { return this._text; },
    set textContent(v) { this._text = String(v); },
    get innerHTML() { return ''; },
    set innerHTML(v) { innerHtmlWrites++; },
    replaceChildren(...kids) { this.children = kids; },
    appendChild(c) { this.children.push(c); return c; },
    addEventListener() {},
    remove() {},
    click() {}
  };
  return node;
}
const elements = {};
const sandbox = {
  console, Object, Array, String, Number, Boolean, RegExp, JSON, Math, Date, Set, Map, Promise,
  setTimeout: () => 0, clearTimeout: () => {}, setInterval: () => 0, clearInterval: () => {},
  document: {
    body: { classList: { toggle: () => false }, appendChild() {} },
    querySelector: () => null,
    querySelectorAll: () => [],
    getElementById(id) { if (!elements[id]) elements[id] = mkNode(id); return elements[id]; },
    createElement: (tag) => mkNode(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) })
  },
  fetch: async () => ({ ok: true, status: 200, json: async () => ({}) })
};
vm.createContext(sandbox);
const cleaned = {{JsonSerializer.Serialize(htmlJs)}}.replace(/refreshAll\(\);\s*$/, '');
vm.runInContext(cleaned, sandbox);
// Stub pushLiveFeed so only renderImageProbeResult innerHTML usage is measured
sandbox.pushLiveFeed = () => {};
innerHtmlWrites = 0;
sandbox.renderImageProbeResult({
  verdict: '<img src=x onerror=alert(1)>',
  statusCode: 200,
  elapsedMs: 12,
  previewDataUri: {{JsonSerializer.Serialize(candidateUri)}}
}, '"><script>alert(1)</script>');

function findImgs(n) {
  const out = [];
  if (n.tagName === 'img') out.push(n);
  for (const c of (n.children || [])) out.push(...findImgs(c));
  return out;
}
const imgs = findImgs(elements['imgResultBox']);
console.log(JSON.stringify({
  innerHtmlWrites,
  imgCount: imgs.length,
  imgSrc: imgs[0]?.src || '',
  validCheck: sandbox.isSafeRasterDataUri({{JsonSerializer.Serialize(candidateUri)}})
}));
""";
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(0, doc.RootElement.GetProperty("innerHtmlWrites").GetInt32());
        Assert.Equal(shouldRenderImg, doc.RootElement.GetProperty("validCheck").GetBoolean());
        Assert.Equal(shouldRenderImg ? 1 : 0, doc.RootElement.GetProperty("imgCount").GetInt32());
    }

    [Theory]
    [InlineData("<script>alert('xss')</script>", "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;")]
    [InlineData("\" onmouseover='alert(1)' &", "&quot; onmouseover=&#39;alert(1)&#39; &amp;")]
    [InlineData("O'Brien & Sons", "O&#39;Brien &amp; Sons")]
    public void Crit24_AdminQaHtml_EscFunction_EscapesAllFiveHtmlEntitiesIncludingSingleQuote(string input, string expected)
    {
        var htmlJs = ExtractAdminQaScript();
        var script = $$"""
const vm = require('vm');
const sandbox = {
  console, Object, Array, String, Number, Boolean, RegExp, JSON, Math, Date,
  setTimeout: () => 0, clearTimeout: () => {}, setInterval: () => 0, clearInterval: () => {},
  document: { querySelector: () => null, querySelectorAll: () => [], getElementById: () => ({ addEventListener() {}, value: '', textContent: '', style: {} }) },
  fetch: async () => ({ ok: true, status: 200, json: async () => ({}) })
};
vm.createContext(sandbox);
const cleaned = {{JsonSerializer.Serialize(htmlJs)}}.replace(/refreshAll\(\);\s*$/, '');
vm.runInContext(cleaned, sandbox);
console.log(sandbox.esc({{JsonSerializer.Serialize(input)}}));
""";
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        Assert.Equal(expected, stdout.TrimEnd('\r', '\n'));
    }

    // ── CRIT-25: .cmd Launchers Safe $env:SELF Elevation (Zero Command Injection) ──

    [Theory]
    [InlineData("1-Start-Magen-QA-Instant.cmd")]
    [InlineData("2-Open-Admin-QA-Studio.cmd")]
    [InlineData("3-Stop-And-Uninstall-QA.cmd")]
    public void Crit25_AllCmdLaunchers_UseEnvSelf_AndNeverInterpolateTildeF0InsidePowerShell(string fileName)
    {
        var content = File.ReadAllText(Path.Combine(QaKitDir, fileName), Encoding.UTF8);
        Assert.Contains("set \"SELF=%~f0\"", content);
        Assert.Contains("$env:SELF", content);
        Assert.DoesNotContain("'%~f0'", content);
        Assert.DoesNotContain("\"%~f0\"", content);
    }

    // ── HIGH-79: Zero Hardcoded MagenLab!2026 & DPAPI + Per-User ACL Storage ──

    [Theory]
    [InlineData("scripts/Quick-Start-Magen-QA.ps1")]
    [InlineData("scripts/Quick-Uninstall-Magen-QA.ps1")]
    [InlineData("scripts/Start-Admin-QA-Server.ps1")]
    [InlineData("web/admin-qa.html")]
    public void High79_QaAdminKit_ContainsZeroHardcodedMagenLab2026Password(string relPath)
    {
        var content = File.ReadAllText(Path.Combine(QaKitDir, relPath), Encoding.UTF8);
        Assert.DoesNotContain("MagenLab!2026", content);
    }

    [Theory]
    [InlineData("scripts/Quick-Start-Magen-QA.ps1")]
    [InlineData("scripts/Start-Admin-QA-Server.ps1")]
    public void High79_QaScripts_UseDpapiAndLocalAppDataWithIcacls(string relPath)
    {
        var content = File.ReadAllText(Path.Combine(QaKitDir, relPath), Encoding.UTF8);
        Assert.Contains("ProtectedData", content);
        Assert.Contains("LOCALAPPDATA", content);
        Assert.Contains("lab-session.dpapi.json", content);
        Assert.Contains("icacls", content);
        Assert.DoesNotContain("$labDataDir = 'C:\\ProgramData\\Magen-QA-Lab'", content);
    }

    // ── HIGH-80: Production DNS Sinkhole Port 53353 Parity ──

    [Fact]
    public void High80_ServerPs1AndHtml_UseDnsPort53353_NeverStalePort53()
    {
        var ps = File.ReadAllText(ServerPs1Path, Encoding.UTF8);
        var html = File.ReadAllText(AdminQaHtmlPath, Encoding.UTF8);

        Assert.Contains("$script:DnsSinkholePort = 53353", ps);
        Assert.DoesNotContain("'127.0.0.1', 53)", ps);
        Assert.DoesNotContain("'127.0.0.1:53'", ps);
        Assert.DoesNotContain("@(53, 8080", ps);
        Assert.DoesNotContain("LocalPort -eq 53", ps);

        Assert.Contains("127.0.0.1:53353", html);
        Assert.DoesNotMatch(@"127\.0\.0\.1:53(?!353)\b", html);
        Assert.DoesNotContain("(:53)", html);
    }

    // ── HIGH-81: Fail-Closed Uninstall, Multi-User Proxy Reset, Inno Uninstaller & Clean Removal ──

    [Theory]
    [InlineData("--prepare-uninstall")]
    [InlineData("LASTEXITCODE")]
    [InlineData("HKEY_USERS")]
    [InlineData("ProxyEnable")]
    [InlineData("InternetSetOption")]
    [InlineData("unins000.exe")]
    [InlineData("takeown")]
    [InlineData("icacls")]
    [InlineData("lab-session.dpapi.json")]
    public void High81_QuickUninstallPs1_EnforcesFailClosedAuthAndCompleteCleanup(string expectedClause)
    {
        var ps = File.ReadAllText(QuickUninstallPs1Path, Encoding.UTF8);
        Assert.Contains(expectedClause, ps);
    }

    [Fact]
    public void High84_AdminQaHtml_GuardsApplyPolicyNowUntilConfigLoaded()
    {
        var html = File.ReadAllText(AdminQaHtmlPath, Encoding.UTF8);
        Assert.Contains("let configLoaded = false;", html);
        Assert.Contains("if (!configLoaded || !latestOverview?.config)", html);
    }
}
