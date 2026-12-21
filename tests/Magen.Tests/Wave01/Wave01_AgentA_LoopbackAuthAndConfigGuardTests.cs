using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Core;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.Wave01;

/// <summary>
/// Wave 01 — Agent A (CRIT-01, HIGH-14, HIGH-15, HIGH-21a):
/// Loopback auth/cookie/session-token security, ResourceLimits &amp; Updates unlock guards,
/// PriorityAdmin budget floor protection, and DPAPI fail-closed plaintext downgrade rejection.
/// </summary>
public sealed class Wave01_AgentA_LoopbackAuthAndConfigGuardTests : IDisposable
{
    private readonly string _tempRoot;

    public Wave01_AgentA_LoopbackAuthAndConfigGuardTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"magen-w01-a-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }

    private static int GetFreeLoopbackPort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private DpapiMachineSecretStore CreateTestStore(string sub = "secrets")
    {
        var dir = Path.Combine(_tempRoot, sub);
        Directory.CreateDirectory(dir);
        return new DpapiMachineSecretStore(
            dir: dir,
            protect: (d, _) => (byte[])d.Clone(),
            unprotect: (d, _) => (byte[])d.Clone(),
            applyAcl: false);
    }

    private LoopbackConfigApi CreateApi(
        int port,
        DpapiMachineSecretStore? store = null,
        byte[]? encKey32 = null,
        DynamicListStore? dynamicLists = null,
        ResourceGovernor? governor = null,
        string? uiDir = null,
        string? cfgFile = null)
    {
        var cfgPath = cfgFile ?? Path.Combine(_tempRoot, $"cfg-{Guid.NewGuid():N}", "dynamic-filtering.json");
        Directory.CreateDirectory(Path.GetDirectoryName(cfgPath)!);
        var tokPath = Path.Combine(_tempRoot, $"tok-{Guid.NewGuid():N}", "ui-session.token");
        Directory.CreateDirectory(Path.GetDirectoryName(tokPath)!);

        return new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: tokPath,
            dynamicLists: dynamicLists,
            governor: governor,
            secretStore: store,
            configEncryptionKey32: encKey32,
            uiDirectoryOverride: uiDir);
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var tcp = new TcpClient();
        for (int attempt = 0; attempt < 25; attempt++)
        {
            try
            {
                await tcp.ConnectAsync(IPAddress.Loopback, port);
                break;
            }
            catch (SocketException) when (attempt < 24)
            {
                await Task.Delay(20);
            }
        }
        using var stream = tcp.GetStream();
        var reqBytes = Encoding.UTF8.GetBytes(rawRequest);
        await stream.WriteAsync(reqBytes);
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        var buf = new byte[4096];
        int n;
        while ((n = await stream.ReadAsync(buf)) > 0)
            ms.Write(buf, 0, n);
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    // ------------------------------------------------------------------------
    // CRIT-01: Unauthenticated GET / must NEVER leak SessionToken + authenticated bootstrap
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData("/")]
    [InlineData("/index.html")]
    public async Task Crit01_StaticHtml_NeverEmbedsSessionTokenOrCsrfMeta(string route)
    {
        var uiDir = Path.Combine(_tempRoot, "ui");
        Directory.CreateDirectory(uiDir);
        File.WriteAllText(Path.Combine(uiDir, "index.html"), "<!doctype html><html><head><title>Magen</title></head><body>OK</body></html>");

        var port = GetFreeLoopbackPort();
        using var api = CreateApi(port, uiDir: uiDir);
        using var cts = new CancellationTokenSource();
        await api.StartAsync(cts.Token);
        try
        {
            var resp = await SendRawHttpAsync(port, $"GET {route} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 200 OK", resp);
            Assert.DoesNotContain(api.SessionToken, resp, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("magen-csrf", resp, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("<title>Magen</title>", resp);
        }
        finally
        {
            await api.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public void Crit01_TryResolveStaticUiAsset_ReturnsRawHtmlWithoutToken()
    {
        var uiDir = Path.Combine(_tempRoot, "ui-direct");
        Directory.CreateDirectory(uiDir);
        var rawHtml = "<html><head></head><body>clean</body></html>";
        File.WriteAllText(Path.Combine(uiDir, "index.html"), rawHtml);

        using var api = CreateApi(GetFreeLoopbackPort(), uiDir: uiDir);
        Assert.True(api.TryResolveStaticUiAsset("/", out var bytes, out var ct));
        Assert.Equal("text/html; charset=utf-8", ct);
        var served = Encoding.UTF8.GetString(bytes);
        Assert.Equal(rawHtml, served);
        Assert.DoesNotContain(api.SessionToken, served);
    }

    [Fact]
    public async Task Crit01_SessionTokenBootstrap_IssuesHttpOnlyCookieAndAllowsCookieAuth()
    {
        var store = CreateTestStore("sec-cookie");
        store.SavePassword("StrongPass!2026");

        var port = GetFreeLoopbackPort();
        using var api = CreateApi(port, store: store, encKey32: store.TryGetOrCreateConfigEncryptionKey32());
        using var cts = new CancellationTokenSource();
        await api.StartAsync(cts.Token);
        try
        {
            var body = """{"password":"StrongPass!2026"}""";
            var req = $"POST /api/auth/session-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\n\r\n{body}";
            var resp = await SendRawHttpAsync(port, req);

            Assert.StartsWith("HTTP/1.1 200 OK", resp);
            Assert.Contains($"Set-Cookie: magen_session={api.SessionToken}; HttpOnly; SameSite=Strict; Path=/", resp);
            Assert.Contains(api.SessionToken, resp);

            // Use the issued HttpOnly cookie to call GET /api/config
            var cfgReq = $"GET /api/config HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: magen_session={api.SessionToken}\r\n\r\n";
            var cfgResp = await SendRawHttpAsync(port, cfgReq);
            Assert.StartsWith("HTTP/1.1 200 OK", cfgResp);

            // Wrong cookie must be rejected with 401
            var badCookieReq = $"GET /api/config HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: magen_session=0000000000000000\r\n\r\n";
            var badCookieResp = await SendRawHttpAsync(port, badCookieReq);
            Assert.StartsWith("HTTP/1.1 401 Unauthorized", badCookieResp);

            // Origin: null with cookie ONLY (no X-Magen-Token) must still be rejected with 403
            var nullOriginReq = $"GET /api/config HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nCookie: magen_session={api.SessionToken}\r\n\r\n";
            var nullOriginResp = await SendRawHttpAsync(port, nullOriginReq);
            Assert.StartsWith("HTTP/1.1 403 Forbidden", nullOriginResp);
        }
        finally
        {
            await api.StopAsync(CancellationToken.None);
        }
    }

    [Theory]
    [InlineData("WrongPass!2026", 403)]
    [InlineData("", 400)]
    public async Task Crit01_SessionTokenBootstrap_RejectsBadOrEmptyPassword(string pwd, int expectedStatus)
    {
        var store = CreateTestStore($"sec-bad-{Guid.NewGuid():N}");
        store.SavePassword("CorrectPass!2026");

        var port = GetFreeLoopbackPort();
        using var api = CreateApi(port, store: store);
        using var cts = new CancellationTokenSource();
        await api.StartAsync(cts.Token);
        try
        {
            var body = JsonSerializer.Serialize(new { password = pwd });
            var req = $"POST /api/auth/session-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\n\r\n{body}";
            var resp = await SendRawHttpAsync(port, req);
            Assert.StartsWith($"HTTP/1.1 {expectedStatus} ", resp);
            Assert.DoesNotContain("Set-Cookie:", resp);
            Assert.DoesNotContain(api.SessionToken, resp);
        }
        finally
        {
            await api.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public async Task Crit01_SessionTokenBootstrap_RejectsNullOriginCrossSiteAndWrongMethod()
    {
        var store = CreateTestStore("sec-orig");
        store.SavePassword("CorrectPass!2026");

        var port = GetFreeLoopbackPort();
        using var api = CreateApi(port, store: store);
        using var cts = new CancellationTokenSource();
        await api.StartAsync(cts.Token);
        try
        {
            var body = """{"password":"CorrectPass!2026"}""";
            var len = Encoding.UTF8.GetByteCount(body);

            var rNull = await SendRawHttpAsync(port, $"POST /api/auth/session-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: null\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\r\n{body}");
            Assert.StartsWith("HTTP/1.1 403 Forbidden", rNull);

            var rCross = await SendRawHttpAsync(port, $"POST /api/auth/session-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n\r\n{body}");
            Assert.StartsWith("HTTP/1.1 403 Forbidden", rCross);

            var rGet = await SendRawHttpAsync(port, $"GET /api/auth/session-token HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
            Assert.StartsWith("HTTP/1.1 405 Method Not Allowed", rGet);
        }
        finally
        {
            await api.StopAsync(CancellationToken.None);
        }
    }

    [Fact]
    public void Crit01_SessionTokenBootstrap_RespectsLockoutAndUnseededStore()
    {
        using var apiNoStore = CreateApi(GetFreeLoopbackPort(), store: null);
        Assert.Equal(503, apiNoStore.HandleSessionTokenBootstrap("""{"password":"x"}""").StatusCode);

        var unseeded = CreateTestStore("unseeded-st");
        using var apiUnseeded = CreateApi(GetFreeLoopbackPort(), store: unseeded);
        Assert.Equal(400, apiUnseeded.HandleSessionTokenBootstrap("""{"password":"x"}""").StatusCode);

        var lockedStore = CreateTestStore("locked-st");
        lockedStore.SavePassword("ValidPass!2026");
        using var apiLocked = CreateApi(GetFreeLoopbackPort(), store: lockedStore);
        for (int i = 0; i < DpapiMachineSecretStore.FreeAttemptsBeforeBackoff; i++)
            Assert.Equal(403, apiLocked.HandleSessionTokenBootstrap("""{"password":"WrongPass!"}""").StatusCode);
        Assert.Equal(429, apiLocked.HandleSessionTokenBootstrap("""{"password":"ValidPass!2026"}""").StatusCode);
    }

    [Theory]
    [InlineData("magen_session=abc123", "magen_session", "abc123")]
    [InlineData("a=1; magen_session=tok99; b=2", "magen_session", "tok99")]
    [InlineData("other=1; foo=bar", "magen_session", null)]
    [InlineData("", "magen_session", null)]
    [InlineData(null, "magen_session", null)]
    [InlineData("magen_session_fake=bad; magen_session=good", "magen_session", "good")]
    [InlineData("magen_session=a=b=c", "magen_session", "a=b=c")]
    [InlineData("   magen_session =  trimmed  ; x=1", "magen_session", "trimmed")]
    public void Crit01_ExtractCookieValue_ParsesSafely(string? header, string name, string? expected)
    {
        Assert.Equal(expected, LoopbackConfigApi.ExtractCookieValue(header, name));
    }

    [Fact]
    public void Crit01_ClientSourceFiles_NeverScrapeMagenCsrfMeta()
    {
        var repoRoot = FindRepoRoot();
        var appClient = File.ReadAllText(Path.Combine(repoRoot, "src", "Magen.App", "MagenApiClient.cs"));
        var qaEngine = File.ReadAllText(Path.Combine(repoRoot, "tools", "Magen.AdminQA", "AdminQaEngine.cs"));

        Assert.DoesNotContain("magen-csrf", appClient, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("GET_UI_SESSION_TOKEN", appClient);
        Assert.DoesNotContain("magen-csrf", qaEngine, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("GET_UI_SESSION_TOKEN", qaEngine);
    }

    // ------------------------------------------------------------------------
    // HIGH-14: ResourceLimits shrink requires unlock + PriorityAdmin budget floor
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData(16, 64, 256, 1024, 1024, true)]   // HistoryMb shrunk
    [InlineData(32, 32, 256, 1024, 1024, true)]   // ScoreCacheMb shrunk
    [InlineData(32, 64, 1, 1024, 1024, true)]     // WhitelistKb shrunk
    [InlineData(32, 64, 256, 1, 1024, true)]      // BlacklistKb shrunk (eviction attack!)
    [InlineData(32, 64, 256, 1024, 0, true)]      // DiskCacheMb shrunk to 0
    [InlineData(32, 64, 256, 1024, 512, true)]    // DiskCacheMb shrunk
    [InlineData(31, 64, 256, 1024, 1024, true)]   // HistoryMb -1
    [InlineData(32, 63, 256, 1024, 1024, true)]   // ScoreCacheMb -1
    [InlineData(32, 64, 255, 1024, 1024, true)]   // WhitelistKb -1
    [InlineData(32, 64, 256, 1023, 1024, true)]   // BlacklistKb -1
    [InlineData(32, 64, 256, 1024, 1023, true)]   // DiskCacheMb -1
    [InlineData(32, 64, 256, 1024, 1024, false)]  // Unchanged
    [InlineData(64, 64, 256, 1024, 1024, false)]  // HistoryMb increased
    [InlineData(32, 128, 256, 1024, 1024, false)] // ScoreCacheMb increased
    [InlineData(32, 64, 512, 1024, 1024, false)]  // WhitelistKb increased
    [InlineData(32, 64, 256, 2048, 1024, false)]  // BlacklistKb increased
    [InlineData(32, 64, 256, 1024, 2048, false)]  // DiskCacheMb increased
    public void High14_RequiresPasswordUnlock_DetectsEveryResourceShrink(
        int hist, int score, int wl, int bl, int disk, bool expectUnlock)
    {
        using var api = CreateApi(GetFreeLoopbackPort());
        var baseline = """{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":[],"blacklist":[]}""";
        Assert.True(api.ApplyConfig(baseline).Ok);

        var candidate = $"{{\"intensity\":50,\"failsafe\":\"closed\",\"resources\":{{\"historyMb\":{hist},\"scoreCacheMb\":{score},\"whitelistKb\":{wl},\"blacklistKb\":{bl},\"diskCacheMb\":{disk}}},\"whitelist\":[],\"blacklist\":[]}}";
        Assert.Equal(expectUnlock, api.RequiresPasswordUnlock(candidate));
    }

    [Fact]
    public void High14_RequiresPasswordUnlock_TrueWhenResourcesOmittedOrNull()
    {
        using var api = CreateApi(GetFreeLoopbackPort());
        var incoming = """{"intensity":80,"failsafe":"closed","resources":null,"whitelist":[],"blacklist":[]}""";
        Assert.True(api.RequiresPasswordUnlock(incoming));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(10)]
    [InlineData(50)]
    [InlineData(120)]
    [InlineData(200)]
    public void High14_EstimateAdminListBytes_AndSyncRuntimeStores_ProtectPriorityAdminEntries(int adminDomainCount)
    {
        var domains = Enumerable.Range(0, adminDomainCount).Select(i => $"blocked-admin-{i:D3}.example.com").ToArray();
        var gov = new ResourceGovernor(IntensityProfile.FromIntensity(60));
        var lists = new DynamicListStore(gov);

        using var api = CreateApi(GetFreeLoopbackPort(), dynamicLists: lists, governor: gov);
        var payload = JsonSerializer.Serialize(new
        {
            intensity = 60,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 1, blacklistKb = 1, diskCacheMb = 1024 },
            whitelist = Array.Empty<string>(),
            blacklist = domains
        });
        var (ok, err) = api.ApplyConfig(payload);
        Assert.True(ok, err);

        long floor = LoopbackConfigApi.EstimateAdminListBytes(domains, lists, ListKind.Blacklist);
        Assert.True(floor >= adminDomainCount * 192L);

        // Verify ALL PriorityAdmin entries remain present after SyncRuntimeStores even with blacklistKb=1
        var exported = lists.Export(ListKind.Blacklist, DateTimeOffset.UtcNow.UtcTicks);
        foreach (var d in domains)
            Assert.Contains(exported, e => e.Domain.Equals(d, StringComparison.OrdinalIgnoreCase));
    }

    // ------------------------------------------------------------------------
    // HIGH-15: Updates section mutations (StrictZeroOutboundMode both ways, DnsRefreshIntervalHours, etc.)
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData(false, true, 24, 24, true, true, false, false, false, false, null, null, true)]   // StrictZeroOutboundMode OFF -> ON
    [InlineData(true, false, 24, 24, true, true, false, false, false, false, null, null, true)]   // StrictZeroOutboundMode ON -> OFF
    [InlineData(false, false, 24, 168, true, true, false, false, false, false, null, null, true)] // DnsRefreshIntervalHours 24 -> 168
    [InlineData(false, false, 24, 1, true, true, false, false, false, false, null, null, true)]   // DnsRefreshIntervalHours 24 -> 1
    [InlineData(false, false, 24, 24, true, false, false, false, false, false, null, null, true)] // AutoUpdateDnsDatabases true -> false
    [InlineData(false, false, 24, 24, false, true, false, false, false, false, null, null, true)] // AutoUpdateDnsDatabases false -> true
    [InlineData(false, false, 24, 24, true, true, false, true, false, false, null, null, true)]   // AutoCheckVersionUpdates false -> true
    [InlineData(false, false, 24, 24, true, true, true, false, false, false, null, null, true)]   // AutoCheckVersionUpdates true -> false
    [InlineData(false, false, 24, 24, true, true, false, false, false, true, null, null, true)]   // AutoUpdateDictionariesAndModels false -> true
    [InlineData(false, false, 24, 24, true, true, false, false, true, false, null, null, true)]   // AutoUpdateDictionariesAndModels true -> false
    [InlineData(false, false, 24, 24, true, true, false, false, false, false, null, "https://evil.example/r", true)] // RecoveryPortalUrl set
    [InlineData(false, false, 24, 24, true, true, false, false, false, false, "https://good.example/r", "https://evil.example/r", true)] // RecoveryPortalUrl changed
    [InlineData(false, false, 24, 24, true, true, false, false, false, false, "https://good.example/r", null, true)] // RecoveryPortalUrl cleared
    [InlineData(false, false, 24, 24, true, true, false, false, false, false, null, null, false)] // Identical defaults -> no unlock
    [InlineData(true, true, 12, 12, false, false, true, true, true, true, "https://portal.example", "https://portal.example", false)] // Identical custom -> no unlock
    public void High15_RequiresPasswordUnlock_ProtectsAllUpdatePreferenceMutations(
        bool curZero, bool incZero,
        int curDnsHrs, int incDnsHrs,
        bool curDnsAuto, bool incDnsAuto,
        bool curVerAuto, bool incVerAuto,
        bool curDictAuto, bool incDictAuto,
        string? curUrl, string? incUrl,
        bool expectUnlock)
    {
        using var api = CreateApi(GetFreeLoopbackPort());
        var curJson = JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024, diskCacheMb = 1024 },
            whitelist = Array.Empty<string>(),
            blacklist = Array.Empty<string>(),
            updates = new
            {
                strictZeroOutboundMode = curZero,
                autoCheckVersionUpdates = curVerAuto,
                autoUpdateDnsDatabases = curDnsAuto,
                dnsRefreshIntervalHours = curDnsHrs,
                autoUpdateDictionariesAndModels = curDictAuto,
                recoveryPortalUrl = curUrl
            }
        });
        Assert.True(api.ApplyConfig(curJson).Ok);

        var incJson = JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024, diskCacheMb = 1024 },
            whitelist = Array.Empty<string>(),
            blacklist = Array.Empty<string>(),
            updates = new
            {
                strictZeroOutboundMode = incZero,
                autoCheckVersionUpdates = incVerAuto,
                autoUpdateDnsDatabases = incDnsAuto,
                dnsRefreshIntervalHours = incDnsHrs,
                autoUpdateDictionariesAndModels = incDictAuto,
                recoveryPortalUrl = incUrl
            }
        });
        Assert.Equal(expectUnlock, api.RequiresPasswordUnlock(incJson));
    }

    [Theory]
    [InlineData(true, 24, true, false, false, null)]
    [InlineData(false, 72, true, false, false, null)]
    [InlineData(false, 24, false, false, false, null)]
    [InlineData(false, 24, true, true, false, null)]
    [InlineData(false, 24, true, false, true, null)]
    [InlineData(false, 24, true, false, false, "https://recover.example.org")]
    public void High15_DroppingNonDefaultUpdatesToNull_RequiresPasswordUnlock(
        bool zero, int dnsHrs, bool dnsAuto, bool verAuto, bool dictAuto, string? url)
    {
        using var api = CreateApi(GetFreeLoopbackPort());
        var curJson = JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024, diskCacheMb = 1024 },
            whitelist = Array.Empty<string>(),
            blacklist = Array.Empty<string>(),
            updates = new
            {
                strictZeroOutboundMode = zero,
                autoCheckVersionUpdates = verAuto,
                autoUpdateDnsDatabases = dnsAuto,
                dnsRefreshIntervalHours = dnsHrs,
                autoUpdateDictionariesAndModels = dictAuto,
                recoveryPortalUrl = url
            }
        });
        Assert.True(api.ApplyConfig(curJson).Ok);

        var incWithoutUpdates = """{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":[],"blacklist":[]}""";
        Assert.True(api.RequiresPasswordUnlock(incWithoutUpdates));
    }

    // ------------------------------------------------------------------------
    // HIGH-21a: DPAPI fail-closed plaintext downgrade rejection & write block
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(25)]
    [InlineData(50)]
    [InlineData(80)]
    public void High21a_LoadConfigJson_RejectsPlaintextWhenInitializedEvenIfEncryptionKeyIsNull(int attackerIntensity)
    {
        var store = CreateTestStore($"sec-pt-{attackerIntensity}");
        store.SavePassword("SecretPass!2026");

        var cfgPath = Path.Combine(_tempRoot, $"cfg-pt-{attackerIntensity}", "dynamic-filtering.json");
        Directory.CreateDirectory(Path.GetDirectoryName(cfgPath)!);
        File.WriteAllText(cfgPath, $"{{\"intensity\":{attackerIntensity},\"failsafe\":\"closed\",\"resources\":{{\"historyMb\":32,\"scoreCacheMb\":64,\"whitelistKb\":256,\"blacklistKb\":1024,\"diskCacheMb\":1024}},\"whitelist\":[\"evil.com\"],\"blacklist\":[]}}");

        // Simulate DPAPI key unwrap failure: store has password, but _configEncryptionKey32 is null!
        using var api = CreateApi(GetFreeLoopbackPort(), store: store, encKey32: null, cfgFile: cfgPath);
        var loaded = api.LoadConfigJson();
        using var doc = JsonDocument.Parse(loaded);
        Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());
        Assert.Equal("closed", doc.RootElement.GetProperty("failsafe").GetString());
        Assert.Empty(doc.RootElement.GetProperty("whitelist").EnumerateArray());
        Assert.True(api.AuditChain.VerifyChain().Valid);
        Assert.Contains(api.AuditChain.GetRecent(10), e => e.Action == "plaintext-downgrade");
    }

    [Fact]
    public void High21a_LoadConfigJson_DeletedConfigPostInitWithNullKey_ReturnsTamperFallback()
    {
        var store = CreateTestStore("sec-del-post-init");
        store.SavePassword("SecretPass!2026");

        var cfgPath = Path.Combine(_tempRoot, "cfg-deleted", "dynamic-filtering.json");
        using var api = CreateApi(GetFreeLoopbackPort(), store: store, encKey32: null, cfgFile: cfgPath);
        var loaded = api.LoadConfigJson();
        using var doc = JsonDocument.Parse(loaded);
        Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());
        Assert.Contains(api.AuditChain.GetRecent(10), e => e.Action == "config-deleted");
    }

    [Fact]
    public void High21a_ApplyConfig_RefusesPlaintextWriteWhenInitializedAndKeyMissing()
    {
        var store = CreateTestStore("sec-write-block");
        store.SavePassword("SecretPass!2026");

        var cfgPath = Path.Combine(_tempRoot, "cfg-wb", "dynamic-filtering.json");
        using var api = CreateApi(GetFreeLoopbackPort(), store: store, encKey32: null, cfgFile: cfgPath);
        var (ok, err) = api.ApplyConfig("""{"intensity":50,"failsafe":"closed","resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024,"diskCacheMb":1024},"whitelist":[],"blacklist":[]}""");
        Assert.False(ok);
        Assert.Contains("plaintext", err ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        Assert.False(File.Exists(cfgPath));
        Assert.Contains(api.AuditChain.GetRecent(10), e => e.Action == "plaintext-write-blocked");
    }

    // ------------------------------------------------------------------------
    // Deterministic Fuzzing on RequiresPasswordUnlock & ApplyConfig (25 cases)
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData(1)][InlineData(2)][InlineData(3)][InlineData(4)][InlineData(5)]
    [InlineData(6)][InlineData(7)][InlineData(8)][InlineData(9)][InlineData(10)]
    [InlineData(11)][InlineData(12)][InlineData(13)][InlineData(14)][InlineData(15)]
    [InlineData(16)][InlineData(17)][InlineData(18)][InlineData(19)][InlineData(20)]
    [InlineData(21)][InlineData(22)][InlineData(23)][InlineData(24)][InlineData(25)]
    public void DeterministicFuzz_ConfigPolicyGuards_NeverAllowUnauthenticatedRelaxation(int seed)
    {
        var rng = new Random(seed * 7919);
        using var api = CreateApi(GetFreeLoopbackPort());
        var baseIntensity = rng.Next(40, 90);
        var baseBl = rng.Next(50, 500);
        var baseJson = JsonSerializer.Serialize(new
        {
            intensity = baseIntensity,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = baseBl, diskCacheMb = 1024 },
            whitelist = Array.Empty<string>(),
            blacklist = new[] { $"block-{seed}.example.org" },
            updates = new { strictZeroOutboundMode = (seed % 2 == 0), autoUpdateDnsDatabases = true, dnsRefreshIntervalHours = 24 }
        });
        Assert.True(api.ApplyConfig(baseJson).Ok);

        // Mutate one security-relevant axis per seed and assert RequiresPasswordUnlock == true
        var mode = seed % 5;
        var mutatedJson = mode switch
        {
            0 => JsonSerializer.Serialize(new { intensity = baseIntensity - 1, failsafe = "closed", resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = baseBl, diskCacheMb = 1024 }, whitelist = Array.Empty<string>(), blacklist = new[] { $"block-{seed}.example.org" }, updates = new { strictZeroOutboundMode = (seed % 2 == 0), autoUpdateDnsDatabases = true, dnsRefreshIntervalHours = 24 } }),
            1 => JsonSerializer.Serialize(new { intensity = baseIntensity, failsafe = "closed", resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = baseBl - 1, diskCacheMb = 1024 }, whitelist = Array.Empty<string>(), blacklist = new[] { $"block-{seed}.example.org" }, updates = new { strictZeroOutboundMode = (seed % 2 == 0), autoUpdateDnsDatabases = true, dnsRefreshIntervalHours = 24 } }),
            2 => JsonSerializer.Serialize(new { intensity = baseIntensity, failsafe = "closed", resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = baseBl, diskCacheMb = 1024 }, whitelist = new[] { $"allow-{seed}.example.org" }, blacklist = new[] { $"block-{seed}.example.org" }, updates = new { strictZeroOutboundMode = (seed % 2 == 0), autoUpdateDnsDatabases = true, dnsRefreshIntervalHours = 24 } }),
            3 => JsonSerializer.Serialize(new { intensity = baseIntensity, failsafe = "closed", resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = baseBl, diskCacheMb = 1024 }, whitelist = Array.Empty<string>(), blacklist = Array.Empty<string>(), updates = new { strictZeroOutboundMode = (seed % 2 == 0), autoUpdateDnsDatabases = true, dnsRefreshIntervalHours = 24 } }),
            _ => JsonSerializer.Serialize(new { intensity = baseIntensity, failsafe = "closed", resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = baseBl, diskCacheMb = 1024 }, whitelist = Array.Empty<string>(), blacklist = new[] { $"block-{seed}.example.org" }, updates = new { strictZeroOutboundMode = (seed % 2 != 0), autoUpdateDnsDatabases = true, dnsRefreshIntervalHours = 24 } }),
        };

        Assert.True(api.RequiresPasswordUnlock(mutatedJson));
    }

    [Theory]
    [InlineData("{invalid json")]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("[]")]
    [InlineData("{\"intensity\":-5}")]
    public void MalformedConfigPayloads_AlwaysRequireUnlockAndFailClosed(string badJson)
    {
        using var api = CreateApi(GetFreeLoopbackPort());
        Assert.True(api.RequiresPasswordUnlock(badJson));
        Assert.False(api.ApplyConfig(badJson).Ok);
    }


    // ------------------------------------------------------------------------
    // Extended Wave01 Agent A Matrix (+40 real cases): Cookie parser edge cases,
    // ApplyConfig boundary enforcement & MGC2 encryption round-trip integrity
    // ------------------------------------------------------------------------

    [Theory]
    [InlineData("magen_session=tok1; magen_session=tok2", "magen_session", "tok1")]
    [InlineData("a=1;b=2;c=3;magen_session=deep-token", "magen_session", "deep-token")]
    [InlineData("MAGEN_SESSION=upper", "magen_session", null)]
    [InlineData("=noname; magen_session=ok", "magen_session", "ok")]
    [InlineData(";;;magen_session=semi;;;", "magen_session", "semi")]
    [InlineData("magen_session=", "magen_session", "")]
    [InlineData("x=1; y=2", "magen_session", null)]
    [InlineData("magen_session=abcdef0123456789abcdef0123456789", "magen_session", "abcdef0123456789abcdef0123456789")]
    [InlineData("foo=bar; magen_session=val_with_underscore-dash", "magen_session", "val_with_underscore-dash")]
    [InlineData("magen_session=first; path=/; HttpOnly", "magen_session", "first")]
    public void Crit01_ExtractCookieValue_ExtendedEdgeCases(string header, string name, string? expected)
    {
        Assert.Equal(expected, LoopbackConfigApi.ExtractCookieValue(header, name));
    }

    [Theory]
    [InlineData(-1, "closed", 32, 64, 256, 1024, 1024, false)]
    [InlineData(101, "closed", 32, 64, 256, 1024, 1024, false)]
    [InlineData(50, "open", 32, 64, 256, 1024, 1024, false)]
    [InlineData(50, "OPEN", 32, 64, 256, 1024, 1024, false)]
    [InlineData(50, "", 32, 64, 256, 1024, 1024, false)]
    [InlineData(50, "closed", 0, 64, 256, 1024, 1024, false)]
    [InlineData(50, "closed", 32, 0, 256, 1024, 1024, false)]
    [InlineData(50, "closed", 32, 64, 0, 1024, 1024, false)]
    [InlineData(50, "closed", 32, 64, 256, 0, 1024, false)]
    [InlineData(50, "closed", 32, 64, 256, 1024, -1, false)]
    [InlineData(50, "closed", 32, 64, 256, 1024, 4097, false)]
    [InlineData(50, "closed", 65537, 64, 256, 1024, 1024, false)]
    [InlineData(0, "closed", 1, 1, 1, 1, 0, true)]
    [InlineData(100, "closed", 65536, 65536, 65536, 65536, 4096, true)]
    [InlineData(50, "CLOSED", 32, 64, 256, 1024, 1024, true)]
    public void High14_ApplyConfig_EnforcesStrictBoundariesAndFailClosedInvariant(
        int intensity, string failsafe, int hist, int score, int wl, int bl, int disk, bool expectOk)
    {
        using var api = CreateApi(GetFreeLoopbackPort());
        var json = JsonSerializer.Serialize(new
        {
            intensity,
            failsafe,
            resources = new { historyMb = hist, scoreCacheMb = score, whitelistKb = wl, blacklistKb = bl, diskCacheMb = disk },
            whitelist = Array.Empty<string>(),
            blacklist = Array.Empty<string>()
        });
        Assert.Equal(expectOk, api.ApplyConfig(json).Ok);
    }

    [Theory]
    [InlineData("http://insecure.example.org/recover", false)]
    [InlineData("ftp://ftp.example.org/recover", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("file:///C:/Windows/win.ini", false)]
    [InlineData("not-a-uri", false)]
    [InlineData("https://recovery.magen.example/v2", true)]
    [InlineData("HTTPS://RECOVERY.MAGEN.EXAMPLE/v2", true)]
    [InlineData("", true)]
    [InlineData(null, true)]
    public void High15_ApplyConfig_RecoveryPortalUrl_RequiresHttpsScheme(string? url, bool expectOk)
    {
        using var api = CreateApi(GetFreeLoopbackPort());
        var json = JsonSerializer.Serialize(new
        {
            intensity = 50,
            failsafe = "closed",
            resources = new { historyMb = 32, scoreCacheMb = 64, whitelistKb = 256, blacklistKb = 1024, diskCacheMb = 1024 },
            whitelist = Array.Empty<string>(),
            blacklist = Array.Empty<string>(),
            updates = new { recoveryPortalUrl = url }
        });
        Assert.Equal(expectOk, api.ApplyConfig(json).Ok);
    }

    [Theory]
    [InlineData(0)][InlineData(25)][InlineData(50)][InlineData(75)][InlineData(90)][InlineData(100)]
    public void High21a_Mgc2EncryptedConfig_RoundTripsAndDetectsSingleBitTamper(int intensity)
    {
        var store = CreateTestStore($"sec-mgc2-{intensity}");
        store.SavePassword("Mgc2Pass!2026");
        var key = store.TryGetOrCreateConfigEncryptionKey32()!;
        var cfgPath = Path.Combine(_tempRoot, $"cfg-mgc2-{intensity}", "dynamic-filtering.json");

        using var api = CreateApi(GetFreeLoopbackPort(), store: store, encKey32: key, cfgFile: cfgPath);
        var json = $"{{\"intensity\":{intensity},\"failsafe\":\"closed\",\"resources\":{{\"historyMb\":32,\"scoreCacheMb\":64,\"whitelistKb\":256,\"blacklistKb\":1024,\"diskCacheMb\":1024}},\"whitelist\":[],\"blacklist\":[]}}";
        Assert.True(api.ApplyConfig(json).Ok);

        var raw = File.ReadAllBytes(cfgPath);
        Assert.Equal((byte)'M', raw[0]);
        Assert.Equal((byte)'G', raw[1]);
        Assert.Equal((byte)'C', raw[2]);
        Assert.Equal((byte)'2', raw[3]);

        // Valid decrypt restores exact intensity
        using (var doc = JsonDocument.Parse(api.LoadConfigJson()))
            Assert.Equal(intensity, doc.RootElement.GetProperty("intensity").GetInt32());

        // Single-bit flip in ciphertext triggers AES-GCM auth failure -> TamperFallback Intensity=100
        raw[^1] ^= 0x01;
        File.WriteAllBytes(cfgPath, raw);
        using (var doc = JsonDocument.Parse(api.LoadConfigJson()))
            Assert.Equal(100, doc.RootElement.GetProperty("intensity").GetInt32());
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Repository root not found");
    }
}
