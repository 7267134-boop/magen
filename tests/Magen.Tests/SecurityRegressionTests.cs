namespace Magen.Tests;

using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using Magen.Core;
using Magen.Inspect;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

// ============================================================================
// SECURITY REGRESSION SUITE (Magen 2.1 QA-Verified)
// Locks down critical audit remediations:
// 1. ServiceSecurity SDDL hardening (no WD/Everyone, denies WO/SD to BA)
// 2. TrustPolicyLoader fail-closed on typo/unknown grantedTrust
// 3. CssInjector XSS breakout escape (</style><script>)
// 4. DualScoringEngine negative-first scan (defeats positive keyword stuffing)
// 5. LoopbackConfigApi rejecting unauthenticated PUT and "failsafe": "open"
// ============================================================================
public class SecurityRegressionTests : IDisposable
{
    private readonly string _tempDir =
        Path.Combine(Path.GetTempPath(), $"magen-sec-{Guid.NewGuid():N}");

    public SecurityRegressionTests() => Directory.CreateDirectory(_tempDir);

    // ── 1. ServiceSecurity SDDL Hardening & RestoreSddl ────────────────────

    [Fact]
    public void ServiceSecurity_BuildHardenedSddl_Denies_WO_And_SD_To_Admins_And_HasNoEveryoneGrant()
    {
        const string installerSid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        var sddl = ServiceSecurity.BuildHardenedSddl(installerSid);

        // Must never grant any permissions to Everyone (WD).
        Assert.DoesNotContain(";;;WD)", sddl, StringComparison.OrdinalIgnoreCase);

        // Must retain Full Access for SYSTEM and the installer SID.
        Assert.Contains("(A;;FA;;;SY)", sddl, StringComparison.Ordinal);
        Assert.Contains($"(A;;FA;;;{installerSid})", sddl, StringComparison.Ordinal);

        // Builtin Administrators (BA) explicit deny ACE must block Stop, Pause,
        // ChangeConfig, WriteDac, WriteOwner (WO), and Delete (SD).
        var baDenyMatch = Regex.Match(sddl, @"\(D;;([A-Z]+);;;BA\)");
        Assert.True(baDenyMatch.Success, $"Expected explicit deny ACE for BA in SDDL: {sddl}");

        var deniedRights = baDenyMatch.Groups[1].Value;
        Assert.Contains("WP", deniedRights); // SERVICE_STOP
        Assert.Contains("DT", deniedRights); // SERVICE_PAUSE_CONTINUE
        Assert.Contains("DC", deniedRights); // SERVICE_CHANGE_CONFIG
        Assert.Contains("WD", deniedRights); // WRITE_DAC
        Assert.Contains("WO", deniedRights); // WRITE_OWNER
        Assert.Contains("SD", deniedRights); // DELETE
    }

    [Fact]
    public void ServiceSecurity_RestoreSddl_Excludes_Everyone_WD()
    {
        var field = typeof(ServiceSecurity).GetField(
            "RestoreSddl",
            BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
        Assert.NotNull(field);

        var restoreSddl = Assert.IsType<string>(field!.GetValue(null));
        Assert.False(string.IsNullOrWhiteSpace(restoreSddl));
        Assert.DoesNotContain(";;;WD)", restoreSddl, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("(A;;FA;;;BA)", restoreSddl, StringComparison.Ordinal);
        Assert.Contains("(A;;FA;;;SY)", restoreSddl, StringComparison.Ordinal);
    }

    // ── 2. TrustPolicyLoader Fail-Closed on Unknown/Typo grantedTrust ──────

    [Theory]
    [InlineData("KnownAppTypo")]
    [InlineData("TrustedSytem")]
    [InlineData("AdminBypass")]
    [InlineData("")]
    public void TrustPolicyLoader_FailsClosed_On_TypoOrUnknown_GrantedTrust(string badGrantedTrust)
    {
        var path = Path.Combine(_tempDir, $"trust-{Guid.NewGuid():N}.json");
        var json = $$"""
            {
              "trustEnabled": true,
              "rules": [
                {
                  "id": "typo-rule",
                  "matchType": "fileNameExact",
                  "pattern": "evil.exe",
                  "grantedTrust": "{{badGrantedTrust}}",
                  "requireSignature": true
                }
              ]
            }
            """;
        File.WriteAllText(path, json);

        var doc = TrustPolicyLoader.Load(path);

        // Must NEVER silently promote a typo/unknown value to TrustedSystem or KnownApplication.
        Assert.DoesNotContain(doc.Rules, r =>
            r.GrantedTrust is TrafficTrust.TrustedSystem or TrafficTrust.KnownApplication);
    }

    // ── 3. CssInjector XSS Breakout Escape ─────────────────────────────────

    [Fact]
    public void CssInjector_Escapes_StyleTagBreakout_Preventing_Xss()
    {
        const string payload = "node1']{} </style><script>alert(1)</script><style>[x='";
        var injected = CssInjector.GenerateSurgicalOverride(new[] { payload });

        // The attacker's </style><script> breakout must never appear verbatim.
        Assert.DoesNotContain("</style><script>alert(1)</script>", injected, StringComparison.OrdinalIgnoreCase);

        // Only Magen's single MutationObserver <script> block may exist in the output.
        var scriptTagCount = Regex.Matches(injected, @"<script\b", RegexOptions.IgnoreCase).Count;
        Assert.True(scriptTagCount <= 1, "No attacker script tag may exist.");

        // Verify the style block itself does not prematurely close before our selector finishes.
        var styleStart = injected.IndexOf("<style", StringComparison.OrdinalIgnoreCase);
        var styleEnd = injected.IndexOf("</style>", StringComparison.OrdinalIgnoreCase);
        Assert.True(styleStart >= 0 && styleEnd > styleStart);
        var styleInner = injected.Substring(styleStart + "<style>".Length, styleEnd - (styleStart + "<style>".Length));
        Assert.DoesNotContain("<script", styleInner, StringComparison.OrdinalIgnoreCase);
    }

    // ── 4. DualScoringEngine Negative-First Scan ───────────────────────────

    [Fact]
    public void DualScoringEngine_Scans_NegativeFirst_Defeating_PositiveKeywordStuffing()
    {
        var engine = new DualScoringEngine(new[] { "explicit_one", "explicit_two", "explicit_three" });

        // Attacker stuffs 4 positive terms (+40 >= PositiveAllowThreshold 30) ahead of explicit content.
        const string stuffedPage = "torah shabbat mitzvah chumash explicit_one explicit_two explicit_three";
        var verdict = engine.Scan(stuffedPage);

        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.Negative >= DualScoringEngine.NegativeBlockThreshold);
    }

    [Fact]
    public void DualScoringEngine_BenignPositiveText_StillAllows()
    {
        var engine = new DualScoringEngine(new[] { "explicit_one", "explicit_two", "explicit_three" });
        var verdict = engine.Scan("torah shabbat mitzvah halacha");
        Assert.Equal(DualScoringEngine.Verdict.Allow, verdict.Verdict);
    }

    // ── 5. LoopbackConfigApi Hardening (Auth + Reject "failsafe": "open") ──

    [Fact]
    public void LoopbackConfigApi_ApplyConfig_Rejects_FailsafeOpen_And_Accepts_Closed()
    {
        var cfgPath = Path.Combine(_tempDir, "dynamic-filtering.json");
        var tokenPath = Path.Combine(_tempDir, "ui-session-apply.token");
        var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = 0, ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: tokenPath);

        const string openPayload = """
            {
              "intensity": 50,
              "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024 },
              "failsafe": "open"
            }
            """;

        var (openOk, openError) = api.ApplyConfig(openPayload);
        Assert.False(openOk, "LoopbackConfigApi must reject failsafe='open' (fail-closed charter)");
        Assert.False(string.IsNullOrWhiteSpace(openError));
        Assert.False(File.Exists(cfgPath));

        const string closedPayload = """
            {
              "intensity": 65,
              "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024 },
              "failsafe": "closed"
            }
            """;

        var (closedOk, closedError) = api.ApplyConfig(closedPayload);
        Assert.True(closedOk, closedError);
        Assert.True(File.Exists(cfgPath));
    }

    [Fact]
    public async Task LoopbackConfigApi_Rejects_Unauthenticated_Put_Request()
    {
        var port = GetFreeLoopbackPort();
        var cfgPath = Path.Combine(_tempDir, "auth-test-config.json");
        var tokenPath = Path.Combine(_tempDir, "ui-session-auth.token");
        var api = new LoopbackConfigApi(
            Options.Create(new ConfigApiOptions { Port = port, ConfigFilePath = cfgPath }),
            NullLogger<LoopbackConfigApi>.Instance,
            tokenFilePath: tokenPath);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await api.StartAsync(cts.Token);
        try
        {
            await Task.Delay(50, cts.Token);

            const string body = """{"intensity":50,"resources":{"historyMb":32,"scoreCacheMb":64,"whitelistKb":256,"blacklistKb":1024},"failsafe":"closed"}""";
            var rawRequest =
                $"PUT /api/config HTTP/1.1\r\n" +
                $"Host: 127.0.0.1:{port}\r\n" +
                $"Content-Type: application/json\r\n" +
                $"Content-Length: {Encoding.UTF8.GetByteCount(body)}\r\n" +
                $"Connection: close\r\n\r\n" +
                body;

            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port, cts.Token);
            await using var stream = client.GetStream();
            var reqBytes = Encoding.UTF8.GetBytes(rawRequest);
            await stream.WriteAsync(reqBytes, cts.Token);
            await stream.FlushAsync(cts.Token);

            using var reader = new StreamReader(stream, Encoding.UTF8);
            var statusLine = await reader.ReadLineAsync(cts.Token);

            Assert.NotNull(statusLine);
            Assert.True(
                statusLine!.Contains("401", StringComparison.Ordinal) ||
                statusLine.Contains("403", StringComparison.Ordinal),
                $"Expected 401 Unauthorized or 403 Forbidden for unauthenticated PUT, got: {statusLine}");
            Assert.False(File.Exists(cfgPath), "Unauthenticated PUT must not write config file");
        }
        finally
        {
            await api.StopAsync(CancellationToken.None);
        }
    }

    private static int GetFreeLoopbackPort()
    {
        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
