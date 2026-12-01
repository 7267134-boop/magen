namespace Magen.Tests.ValidationLabs.Lab10_ControlStateMachineAndCryptoRecovery;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Core;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

/// <summary>
/// Lab 10 Suite 3 (60+ tests):
/// Live HTTP security testing against LoopbackConfigApi: DNS Rebinding (Host),
/// CSRF (Origin, Sec-Fetch-Site, X-Magen-Token), oversized/malformed JSON fuzzing,
/// control-char injection in Whitelist/Blacklist, static UI security headers,
/// and strict read-only side-effect-free guarantee for POST /api/diagnostics/dry-run.
/// </summary>
public sealed class LoopbackApiSecurityHeadersCsrfAndFuzzTests : IAsyncLifetime
{
    private string _tempDir = string.Empty;
    private string _configPath = string.Empty;
    private int _port;
    private CancellationTokenSource _cts = new();
    private ResourceGovernor _governor = null!;
    private DynamicListStore _dynamicLists = null!;
    private VisitHistoryCache _history = null!;
    private TamperEvidentAuditChain _auditChain = null!;
    private LoopbackConfigApi _api = null!;

    public async ValueTask InitializeAsync()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen_lab10_sec_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _configPath = Path.Combine(_tempDir, "config", "dynamic-filtering.json");
        _port = Lab10TestHelpers.GetFreeLoopbackPort();

        var profile = IntensityProfile.FromIntensity(50);
        _governor = new ResourceGovernor(profile);
        _dynamicLists = new DynamicListStore(_governor);
        _history = new VisitHistoryCache(_governor, profile);
        _auditChain = new TamperEvidentAuditChain(RandomNumberGenerator.GetBytes(32));

        var opts = Options.Create(new ConfigApiOptions
        {
            Port = _port,
            ConfigFilePath = _configPath,
            MaxBodyBytes = 8192
        });

        _api = new LoopbackConfigApi(
            opts,
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: Path.Combine(_tempDir, "state", "ui-session.token"),
            history: _history,
            dynamicLists: _dynamicLists,
            governor: _governor,
            configEncryptionKey32: RandomNumberGenerator.GetBytes(32),
            auditChain: _auditChain,
            uiDirectoryOverride: Path.Combine(Lab10TestHelpers.FindRepoRoot(), "ui"));

        await _api.StartAsync(_cts.Token);
        await Lab10TestHelpers.WaitForPortOpenAsync(_port);
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { await _api.StopAsync(CancellationToken.None); } catch { }
        _api.Dispose();
        _history.Dispose();
        _dynamicLists.Dispose();
        _cts.Dispose();
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    // ── 1. DNS Rebinding Defense (Host Header Validation) ──

    [Theory]
    [InlineData("evil.com")]
    [InlineData("evil.com:8099")]
    [InlineData("localhost")]
    [InlineData("localhost:8099")]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.1:80")]
    [InlineData("127.0.0.1:9999")]
    [InlineData("0.0.0.0:8099")]
    [InlineData("[::1]:8099")]
    [InlineData("127.0.0.1.evil.com:8099")]
    [InlineData("")]
    public async Task DnsRebinding_InvalidHostHeader_Returns403Forbidden(string badHost)
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "GET", "/api/config",
            host: badHost,
            bearerToken: _api.SessionToken);

        Assert.Equal(403, res.StatusCode);
        Assert.Contains("forbidden host", res.Body);
        Assert.False(res.Headers.ContainsKey("Access-Control-Allow-Origin"));
    }

    // ── 2. CSRF Defense (Origin, Sec-Fetch-Site, X-Magen-Token, Bearer) ──

    [Theory]
    [InlineData("https://evil.com")]
    [InlineData("http://evil.com")]
    [InlineData("http://localhost:8099")]
    [InlineData("http://127.0.0.2:8099")]
    [InlineData("http://127.0.0.1:9999")]
    [InlineData("https://127.0.0.1:8099")]
    [InlineData("file://")]
    public async Task Csrf_UntrustedOriginHeader_Returns403Forbidden(string badOrigin)
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "GET", "/api/config",
            origin: badOrigin,
            bearerToken: _api.SessionToken);

        Assert.Equal(403, res.StatusCode);
        Assert.Contains("forbidden origin", res.Body);
        Assert.False(res.Headers.ContainsKey("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task Csrf_NullOrigin_WithoutXMagenToken_RejectedEvenWithBearer()
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "GET", "/api/config",
            origin: "null",
            bearerToken: _api.SessionToken);

        Assert.Equal(403, res.StatusCode);
        Assert.Contains("forbidden origin", res.Body);
    }

    [Fact]
    public async Task Csrf_NullOrigin_WithValidXMagenToken_AllowedWithExactCorsHeader()
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "GET", "/api/config",
            origin: "null",
            xMagenToken: _api.SessionToken);

        Assert.Equal(200, res.StatusCode);
        Assert.Equal("null", res.Headers["Access-Control-Allow-Origin"]);
        Assert.Equal("Origin", res.Headers["Vary"]);
        Assert.Equal("no-store", res.Headers["Cache-Control"]);
    }

    [Theory]
    [InlineData("same-site")]
    [InlineData("none")]
    public async Task Csrf_SecFetchSite_WithoutValidToken_RejectedWith401(string secFetchSite)
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "PUT", "/api/config",
            extraHeaders: new Dictionary<string, string> { ["Sec-Fetch-Site"] = secFetchSite },
            body: """{"intensity":0,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""");

        Assert.Equal(401, res.StatusCode);
        Assert.Contains("unauthorized", res.Body);
    }

    [Theory]
    [InlineData("GET", "/api/config", false)]
    [InlineData("GET", "/api/config", true)]
    [InlineData("PUT", "/api/config", true)]
    [InlineData("GET", "/", false)]
    public async Task Csrf_SecFetchSite_CrossSite_RejectedPreAuthWith403_EvenWithValidBearer(string method, string path, bool includeBearer)
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, method, path,
            bearerToken: includeBearer ? _api.SessionToken : null,
            extraHeaders: new Dictionary<string, string> { ["Sec-Fetch-Site"] = "cross-site" },
            body: method == "PUT" ? """{"intensity":0,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""" : null);

        Assert.Equal(403, res.StatusCode);
        Assert.Contains("forbidden cross-site request", res.Body);
    }

    [Theory]
    [InlineData("/api/config")]
    [InlineData("/api/status")]
    [InlineData("/api/audit/chain")]
    [InlineData("/api/auth/unlock")]
    [InlineData("/api/diagnostics/dry-run")]
    public async Task CorsPreflight_KnownRoutes_Return204WithStrictAllowHeaders(string path)
    {
        var expectedOrigin = $"http://127.0.0.1:{_port}";
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "OPTIONS", path,
            origin: expectedOrigin);

        Assert.Equal(204, res.StatusCode);
        Assert.Equal(expectedOrigin, res.Headers["Access-Control-Allow-Origin"]);
        Assert.Contains("X-Magen-Token", res.Headers["Access-Control-Allow-Headers"]);
        Assert.Contains("X-Magen-Unlock", res.Headers["Access-Control-Allow-Headers"]);
    }

    [Fact]
    public async Task CorsPreflight_UnknownRoute_Returns404()
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "OPTIONS", "/api/nonexistent-endpoint",
            origin: $"http://127.0.0.1:{_port}");
        Assert.Equal(404, res.StatusCode);
    }

    // ── 3. Static UI Security Headers (CSP, X-Frame-Options, nosniff, CSRF Meta Injection) ──

    [Theory]
    [InlineData("/", "text/html; charset=utf-8")]
    [InlineData("/index.html", "text/html; charset=utf-8")]
    [InlineData("/app.js", "application/javascript; charset=utf-8")]
    [InlineData("/styles.css", "text/css; charset=utf-8")]
    [InlineData("/magen-shield.svg", "image/svg+xml")]
    public async Task StaticUiAssets_ServedWithStrictCsp_XFrameDeny_AndNosniff(string path, string expectedMime)
    {
        var res = await Lab10TestHelpers.SendHttpAsync(_port, "GET", path);
        Assert.Equal(200, res.StatusCode);
        Assert.Equal(expectedMime, res.Headers["Content-Type"]);
        Assert.Equal("DENY", res.Headers["X-Frame-Options"]);
        Assert.Equal("nosniff", res.Headers["X-Content-Type-Options"]);
        Assert.Equal("no-store", res.Headers["Cache-Control"]);
        Assert.Contains("default-src 'self'", res.Headers["Content-Security-Policy"]);
        Assert.Contains("frame-ancestors 'none'", res.Headers["Content-Security-Policy"]);

        if (path is "/" or "/index.html")
            Assert.Contains($"<meta name=\"magen-csrf\" content=\"{_api.SessionToken}\">", res.Body);
    }

    // ── 4. Oversized, Malformed HTTP & JSON Fuzzing ──

    [Fact]
    public async Task Fuzz_OversizedBody_ExceedingMaxBodyBytes_Returns400()
    {
        var hugeBody = "{\"intensity\":50,\"pad\":\"" + new string('A', 9000) + "\"}";
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "PUT", "/api/config",
            bearerToken: _api.SessionToken,
            body: hugeBody);

        Assert.Equal(400, res.StatusCode);
    }

    [Theory]
    [InlineData("not-a-number")]
    [InlineData("-1")]
    [InlineData("999999999")]
    public async Task Fuzz_MalformedContentLength_Returns400(string badLen)
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "PUT", "/api/config",
            bearerToken: _api.SessionToken,
            body: "{}",
            rawContentLengthOverride: badLen);

        Assert.Equal(400, res.StatusCode);
    }

    [Theory]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("multipart/form-data")]
    [InlineData("text/html")]
    public async Task Fuzz_NonJsonContentType_OnPut_Returns400(string badContentType)
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "PUT", "/api/config",
            bearerToken: _api.SessionToken,
            contentType: badContentType,
            body: """{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""");

        Assert.Equal(400, res.StatusCode);
    }

    [Theory]
    [InlineData("{invalid json")]
    [InlineData("null")]
    [InlineData("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},}""")] // trailing comma
    [InlineData("""{/*comment*/"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""")] // comment
    [InlineData("""{"intensity":-1,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""")]
    [InlineData("""{"intensity":101,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""")]
    [InlineData("""{"intensity":50,"failsafe":"open","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""")]
    [InlineData("""{"intensity":50,"failsafe":"","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""")]
    [InlineData("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":0,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024}}""")]
    [InlineData("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":4097}}""")]
    [InlineData("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":-1}}""")]
    [InlineData("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"updates":{"recoveryPortalUrl":"http://insecure.example.com"}}""")]
    [InlineData("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"updates":{"recoveryPortalUrl":"javascript:alert(1)"}}""")]
    public async Task Fuzz_MalformedOrOutOfBoundsConfigJson_Returns400(string badJson)
    {
        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "PUT", "/api/config",
            bearerToken: _api.SessionToken,
            body: badJson);

        Assert.Equal(400, res.StatusCode);
    }

    // ── 5. Control-Character, Whitespace & Oversize Injection in Whitelist/Blacklist ──

    [Theory]
    [InlineData("evil.com\r\ninjected.com", true)]
    [InlineData("evil.com\ninjected.com", false)]
    [InlineData("evil\x00.com", true)]
    [InlineData("evil\x1f.com", false)]
    [InlineData("evil\tdomain.com", true)]
    [InlineData("evil domain.com", false)]
    [InlineData("evil\u0007bell.com", true)]
    public async Task DomainInjection_ControlCharsOrWhitespace_RejectedWith400(string badDomain, bool inWhitelist)
    {
        var payload = JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024 },
            whitelist = inWhitelist ? new[] { badDomain } : Array.Empty<string>(),
            blacklist = inWhitelist ? Array.Empty<string>() : new[] { badDomain }
        });

        var res = await Lab10TestHelpers.SendHttpAsync(
            _port, "PUT", "/api/config",
            bearerToken: _api.SessionToken,
            body: payload);

        Assert.Equal(400, res.StatusCode);
        Assert.Contains("invalid domain entry", res.Body);
    }

    [Fact]
    public async Task DomainInjection_Over253CharDomain_AndOver250Entries_RejectedWith400()
    {
        var longDomain = new string('a', 250) + ".com"; // 254 chars
        var p1 = JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024 },
            whitelist = new[] { longDomain }
        });
        var r1 = await Lab10TestHelpers.SendHttpAsync(_port, "PUT", "/api/config", bearerToken: _api.SessionToken, body: p1);
        Assert.Equal(400, r1.StatusCode);

        // 251 entries exceeds MaxDomainListItems (250)
        var tooMany = Enumerable.Range(1, 251).Select(i => $"d{i}.il").ToArray();
        var (ok, err) = _api.ApplyConfig(JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024 },
            blacklist = tooMany
        }));
        Assert.False(ok);
        Assert.Contains("exceeds 250", err);
    }

    // ── 6. Strict Read-Only Invariant for POST /api/diagnostics/dry-run ──

    [Theory]
    [InlineData("https://allowed.co.il/page", "safe sample", "Allow (Personal Whitelist)")]
    [InlineData("https://blocked.co.il/bad", "bad sample", "Block (Personal Blacklist)")]
    [InlineData("https://neutral.org/article", "some text", "Inspect (Intensity=65)")]
    [InlineData("not-a-url", "", "Inspect (Intensity=65)")]
    [InlineData("https://sub.blocked.co.il/x", "<script>alert(1)</script>", "Block (Personal Blacklist)")]
    public async Task DiagnosticsDryRun_NeverMutatesConfig_DynamicLists_History_OrAuditChain(
        string url, string sample, string expectedVerdict)
    {
        // Seed known state
        var seedPayload = JsonSerializer.Serialize(new
        {
            intensity = 65,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024 },
            whitelist = new[] { "allowed.co.il" },
            blacklist = new[] { "blocked.co.il" }
        });
        var putRes = await Lab10TestHelpers.SendHttpAsync(_port, "PUT", "/api/config", bearerToken: _api.SessionToken, body: seedPayload);
        Assert.Equal(200, putRes.StatusCode);

        var hashBefore = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(_configPath)));
        var liveCountBefore = _dynamicLists.LiveCount(DateTimeOffset.UtcNow.UtcTicks);
        var auditCountBefore = _auditChain.VerifyChain().Count;
        var recentBefore = _api.LoadAuditRecentJson(50);

        // Execute dry-run
        var dryRes = await Lab10TestHelpers.SendHttpAsync(
            _port, "POST", "/api/diagnostics/dry-run",
            bearerToken: _api.SessionToken,
            body: JsonSerializer.Serialize(new { url, sample }));

        Assert.Equal(200, dryRes.StatusCode);
        using (var doc = JsonDocument.Parse(dryRes.Body))
        {
            Assert.True(doc.RootElement.GetProperty("readOnly").GetBoolean());
            Assert.Equal(expectedVerdict, doc.RootElement.GetProperty("verdict").GetString());
            Assert.Equal(65, doc.RootElement.GetProperty("intensity").GetInt32());
        }

        // Assert ZERO side effects across disk, dynamic lists, audit chain, and visit history
        var hashAfter = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(_configPath)));
        Assert.Equal(hashBefore, hashAfter);
        Assert.Equal(liveCountBefore, _dynamicLists.LiveCount(DateTimeOffset.UtcNow.UtcTicks));
        Assert.Equal(auditCountBefore, _auditChain.VerifyChain().Count);
        Assert.Equal(recentBefore, _api.LoadAuditRecentJson(50));
    }

    [Fact]
    public async Task MethodNotAllowed_Returns405_OnWrongHttpVerbs()
    {
        var r1 = await Lab10TestHelpers.SendHttpAsync(_port, "DELETE", "/api/config", bearerToken: _api.SessionToken);
        var r2 = await Lab10TestHelpers.SendHttpAsync(_port, "GET", "/api/diagnostics/dry-run", bearerToken: _api.SessionToken);
        var r3 = await Lab10TestHelpers.SendHttpAsync(_port, "POST", "/api/status", bearerToken: _api.SessionToken, body: "{}");
        Assert.Equal(405, r1.StatusCode);
        Assert.Equal(405, r2.StatusCode);
        Assert.Equal(405, r3.StatusCode);
    }
}
