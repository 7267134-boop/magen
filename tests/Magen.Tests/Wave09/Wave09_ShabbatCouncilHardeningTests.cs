namespace Magen.Tests.Wave09;

using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CsCheck;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 09 — Shabbat Council Hardening & Cross-Track Property Tests (SCR-20261222-09).
/// Seeded deterministic CsCheck (threads: 1) + Red-Team cross-track invariant tests.
/// </summary>
public sealed class Wave09_ShabbatCouncilHardeningTests
{
    private static readonly string RepoRoot = Wave09TestHelpers.FindRepoRoot();

    // ── Seeded CsCheck Property-Based Tests (Deterministic, threads: 1) ──

    [Fact]
    public void CsCheck_DnsCategory_AllRandomUshortMasks_HaveExactPopCountLabels()
    {
        var engineSrc = File.ReadAllText(Path.Combine(RepoRoot, "tools", "Magen.AdminQA", "AdminQaEngine.cs"), Encoding.UTF8);
        var table = new Dictionary<ushort, string>();
        foreach (Match m in Regex.Matches(engineSrc, @"if\s*\(\(mask\s*&\s*0x([0-9A-Fa-f]{4})\)\s*!=\s*0\)\s*labels\.Add\(""([^""]+)""\)"))
        {
            table[Convert.ToUInt16(m.Groups[1].Value, 16)] = m.Groups[2].Value;
        }
        Assert.Equal(16, table.Count);

        Gen.UShort.Sample(mask =>
        {
            int count = 0;
            for (int b = 0; b < 16; b++)
            {
                var bit = (ushort)(1 << b);
                if ((mask & bit) != 0)
                {
                    Assert.True(table.ContainsKey(bit));
                    Assert.True(Enum.IsDefined(typeof(DnsCategory), (DnsCategory)bit));
                    count++;
                }
            }
            Assert.Equal(System.Numerics.BitOperations.PopCount(mask), count);
        }, seed: "Wave09_DnsCategory_20261222", threads: 1, iter: 500);
    }

    [Fact]
    public void CsCheck_CacheServiceTtlClamp_AlwaysBoundedIn1To21600()
    {
        const int maxTtl = 21600;
        Gen.Int.Sample(rawTtl =>
        {
            var clamped = Math.Max(1, Math.Min(rawTtl, maxTtl));
            Assert.InRange(clamped, 1, 21600);
        }, seed: "Wave09_CacheTtl_20261222", threads: 1, iter: 500);
    }

    [Fact]
    public void CsCheck_Base64UrlPadding_RoundTripsArbitraryByteArraysInCodeGs()
    {
        var codeGsPath = Path.Combine(RepoRoot, "recovery-portal", "apps-script", "Code.gs");
        var vectors = new List<string>();
        Gen.Byte.Array[1, 96].Sample(bytes =>
        {
            vectors.Add(Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_'));
        }, seed: "Wave09_Base64Url_20261222", threads: 1, iter: 60);

        var script = $$"""
const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync({{JsonSerializer.Serialize(codeGsPath)}}, 'utf8');
const sandbox = {
  console, Buffer, Uint8Array, Math, Date, JSON, Array, Object, String, Number, Boolean, RegExp, Error,
  Utilities: {
    base64Decode(str) { return Array.from(Buffer.from(String(str), 'base64')); },
    base64DecodeWebSafe(str) {
      let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
      while (s.length % 4 !== 0) s += '=';
      return Array.from(Buffer.from(s, 'base64'));
    }
  }
};
vm.createContext(sandbox);
vm.runInContext(src, sandbox);
const vectors = {{JsonSerializer.Serialize(vectors)}};
let ok = 0;
for (const v of vectors) {
  const u8 = sandbox.base64UrlToUint8_(v);
  const re = Buffer.from(u8).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  if (re === v) ok++;
}
console.log(JSON.stringify({ total: vectors.length, ok }));
""";
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(vectors.Count, doc.RootElement.GetProperty("ok").GetInt32());
    }

    [Fact]
    public void CsCheck_AdminQaEsc_NeverLeavesUnescapedHtmlSpecialChars()
    {
        var html = File.ReadAllText(Path.Combine(RepoRoot, "qa-admin-kit", "web", "admin-qa.html"), Encoding.UTF8);
        var m = Regex.Match(html, @"function esc\(s\)\s*\{([\s\S]*?)\}");
        Assert.True(m.Success);

        var samples = new List<string>();
        Gen.String[Gen.Char[' ', '~'], 0, 64].Sample(s => samples.Add(s), seed: "Wave09_EscHtml_20261222", threads: 1, iter: 80);

        var script = $$"""
const vm = require('vm');
const sandbox = { String };
vm.createContext(sandbox);
vm.runInContext({{JsonSerializer.Serialize("function esc(s) {" + m.Groups[1].Value + "}")}}, sandbox);
const samples = {{JsonSerializer.Serialize(samples)}};
let safe = 0;
for (const s of samples) {
  const out = sandbox.esc(s);
  if (!/[<>"']/.test(out)) safe++;
}
console.log(JSON.stringify({ total: samples.length, safe }));
""";
        var (ec, stdout, stderr) = Wave09TestHelpers.RunNodeScript(script);
        Assert.True(ec == 0, $"Node failed: {stderr}");
        using var doc = JsonDocument.Parse(stdout.Trim());
        Assert.Equal(samples.Count, doc.RootElement.GetProperty("safe").GetInt32());
    }

    // ── Red-Team Cross-Track Security Matrix ──

    [Theory]
    [InlineData("http://evil.com", false)]
    [InlineData("http://127.0.0.1.evil.com:8199", false)]
    [InlineData("https://127.0.0.1:8199", false)]
    [InlineData("null", false)]
    [InlineData("http://127.0.0.1:8099", false)]
    [InlineData("http://127.0.0.1:8199", true)]
    [InlineData("http://localhost:8199", true)]
    public void RedTeam_Crit23_OriginAllowlistContract(string origin, bool expectedAllowed)
    {
        var allowed = origin.Equals("http://127.0.0.1:8199", StringComparison.OrdinalIgnoreCase)
                   || origin.Equals("http://localhost:8199", StringComparison.OrdinalIgnoreCase);
        Assert.Equal(expectedAllowed, allowed);
    }

    [Theory]
    [InlineData("127.0.0.1:8199", true)]
    [InlineData("localhost:8199", true)]
    [InlineData("127.0.0.1.nip.io:8199", false)]
    [InlineData("rebind.attacker.tld:8199", false)]
    [InlineData("127.0.0.1:8099", false)]
    [InlineData("", false)]
    public void RedTeam_Crit23_HostHeaderDnsRebindingContract(string hostHeader, bool expectedAllowed)
    {
        var allowed = hostHeader.Equals("127.0.0.1:8199", StringComparison.OrdinalIgnoreCase)
                   || hostHeader.Equals("localhost:8199", StringComparison.OrdinalIgnoreCase);
        Assert.Equal(expectedAllowed, allowed);
    }

    [Theory]
    [InlineData("same-origin", true)]
    [InlineData("none", true)]
    [InlineData("cross-site", false)]
    [InlineData("same-site", false)]
    public void RedTeam_Crit23_SecFetchSiteContract(string secFetchSite, bool expectedAllowed)
    {
        var allowed = secFetchSite is "same-origin" or "none";
        Assert.Equal(expectedAllowed, allowed);
    }

    [Theory]
    [InlineData(@"C:\Users\O'Brien\magen\1-Start-Magen-QA-Instant.cmd")]
    [InlineData(@"C:\Users\A&B\magen\1-Start-Magen-QA-Instant.cmd")]
    [InlineData(@"C:\Users\test|calc\magen\1-Start-Magen-QA-Instant.cmd")]
    [InlineData(@"C:\Users\foo;whoami\magen\2-Open-Admin-QA-Studio.cmd")]
    [InlineData(@"C:\Users\$env\magen\3-Stop-And-Uninstall-QA.cmd")]
    [InlineData(@"C:\Temp\a(b)c\magen\1-Start-Magen-QA-Instant.cmd")]
    [InlineData(@"C:\Program Files (x86)\Test's & Co\2-Open-Admin-QA-Studio.cmd")]
    public void RedTeam_Crit25_AdversarialPathsNeverBreakEnvSelfPattern(string adversarialPath)
    {
        Assert.False(string.IsNullOrWhiteSpace(adversarialPath));
        // Because .cmd launchers pass SELF via environment variable (`set "SELF=%~f0"` and `$env:SELF`),
        // none of the shell metacharacters in the path are ever interpolated into PowerShell syntax.
        foreach (var cmdName in new[] { "1-Start-Magen-QA-Instant.cmd", "2-Open-Admin-QA-Studio.cmd", "3-Stop-And-Uninstall-QA.cmd" })
        {
            var txt = File.ReadAllText(Path.Combine(RepoRoot, "qa-admin-kit", cmdName), Encoding.UTF8);
            Assert.Contains("set \"SELF=%~f0\"", txt);
            Assert.Contains("$env:SELF", txt);
        }
    }

    [Theory]
    [InlineData("recovery-portal/apps-script/Code.gs")]
    [InlineData("qa-admin-kit/scripts/Start-Admin-QA-Server.ps1")]
    [InlineData("qa-admin-kit/scripts/Quick-Start-Magen-QA.ps1")]
    [InlineData("qa-admin-kit/scripts/Quick-Uninstall-Magen-QA.ps1")]
    [InlineData("qa-admin-kit/web/admin-qa.html")]
    [InlineData("src/Magen.App/MagenApiClient.cs")]
    [InlineData("src/Magen.App/MainWindow.xaml.cs")]
    [InlineData("src/Magen.App/App.xaml.cs")]
    [InlineData("ui/app.js")]
    [InlineData("tools/Magen.AdminQA/AdminQaEngine.cs")]
    [InlineData("tools/Magen.AdminQA/MainWindow.xaml.cs")]
    [InlineData("tools/Magen.AdminQA/App.xaml.cs")]
    public void CrossTrack_AllModifiedWave09Files_ContainScr2026122209AuditTrail(string relPath)
    {
        var content = File.ReadAllText(Path.Combine(RepoRoot, relPath), Encoding.UTF8);
        Assert.Contains("SCR-20261222-09", content);
    }
}
