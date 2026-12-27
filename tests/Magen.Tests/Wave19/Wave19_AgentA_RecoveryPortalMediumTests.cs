using System.Diagnostics;
using System.IO;
using System.Text.Json;
using Xunit;

namespace Magen.Tests.Wave19;

/// <summary>
/// Wave 19 Agent A (SCR-20261226-19): Recovery Portal From:/Nonce, HTML safety &amp; version.json.
/// Covers MED-113, MED-114, MED-122.
/// </summary>
public sealed class Wave19_AgentA_RecoveryPortalMediumTests
{
    private static string RepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "src", "Magen.sln")))
                return dir;
            dir = Directory.GetParent(dir)?.FullName;
        }
        throw new DirectoryNotFoundException("Could not locate Magen repo root.");
    }

    [Fact]
    public void MED113_CodeGs_ExtractEmailAddress_HandlesSpoofingQuotesCommentsAndMultiAddr()
    {
        var codeGsPath = Path.Combine(RepoRoot(), "recovery-portal", "apps-script", "Code.gs");
        var codeGs = File.ReadAllText(codeGsPath);

        string script = @"
const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync(process.argv[1], 'utf8');
const ctx = {
  PropertiesService: { getScriptProperties: () => ({ getProperty: () => null, setProperty: () => {}, deleteProperty: () => {} }) },
  CacheService: { getScriptCache: () => ({ get: () => null, put: () => {} }) },
  LockService: { getScriptLock: () => ({ tryLock: () => true, releaseLock: () => {} }) },
  Utilities: { base64Decode: () => [], base64EncodeWebSafe: () => '', computeDigest: () => [], computeRsaSha256Signature: () => [], DigestAlgorithm: { SHA_256: 'SHA_256' }, Charset: { UTF_8: 'UTF_8' } },
  ContentService: { createTextOutput: () => ({ setMimeType: () => {} }), MimeType: { JSON: 'JSON' } },
  GmailApp: { search: () => [] },
  MailApp: { sendEmail: () => {} },
  UrlFetchApp: { fetch: () => ({ getContentText: () => '{}' }) }
};
vm.createContext(ctx);
vm.runInContext(src, ctx);
const cases = [
  ['""x <trustee@org.il>"" <attacker@evil.com>', 'attacker@evil.com'],
  ['""Trustee, Name"" <trustee@org.il>', 'trustee@org.il'],
  ['attacker@evil.com (<trustee@org.il>)', 'attacker@evil.com'],
  ['a@b.com, c@d.com', ''],
  ['simple@domain.co.il', 'simple@domain.co.il'],
  ['<UPPER@Domain.COM>', 'upper@domain.com'],
  ['""spoof <victim@org>""', ''],
  ['bad addr@evil.com', '']
];
for (const [inp, exp] of cases) {
  const got = ctx.extractEmailAddress_(inp);
  if (got !== exp) {
    console.error('MISMATCH:', JSON.stringify(inp), 'expected', JSON.stringify(exp), 'got', JSON.stringify(got));
    process.exit(1);
  }
}
console.log('OK:' + cases.length);
";
        var psi = new ProcessStartInfo("node")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        psi.ArgumentList.Add("-e");
        psi.ArgumentList.Add(script);
        psi.ArgumentList.Add(codeGsPath);
        using var proc = Process.Start(psi)!;
        string stdout = proc.StandardOutput.ReadToEnd();
        string stderr = proc.StandardError.ReadToEnd();
        proc.WaitForExit(10_000);
        Assert.True(proc.ExitCode == 0, $"node failed: {stdout} {stderr}");
        Assert.Contains("OK:8", stdout);
        Assert.Contains("processRecoveryRequest_(challengeCode, senderEmail, '', '', false)", codeGs);
        Assert.Contains("/MAGEN-R2\\.[A-Za-z0-9_-]{80,}/g", codeGs);
    }

    [Fact]
    public void MED114_RecoveryPortalIndex_HasCspNoReferrerTimeoutAndUnencodedMailtoAt()
    {
        var html = File.ReadAllText(Path.Combine(RepoRoot(), "recovery-portal", "index.html"));
        Assert.Contains("Content-Security-Policy", html);
        Assert.Contains("no-referrer", html);
        Assert.Contains("AbortController", html);
        Assert.Contains("if (!resp.ok)", html);
        Assert.Contains("mailto:\" + safeInbox", html);
        Assert.DoesNotContain("encodeURIComponent(RECOVERY_INBOX_EMAIL)", html);
        Assert.Contains("MAGEN-R2.", html);
        Assert.Contains("turnstileToken", html);
        Assert.Contains("deviceProof", html);
    }

    [Fact]
    public void MED122_VersionJsonAndMagenAdminQaIss_ShareCanonicalRepoUrl()
    {
        var versionText = File.ReadAllText(Path.Combine(RepoRoot(), "recovery-portal", "version.json"));
        using var doc = JsonDocument.Parse(versionText);
        var downloadUrl = doc.RootElement.GetProperty("downloadUrl").GetString();
        Assert.NotNull(downloadUrl);
        Assert.StartsWith("https://github.com/7267134-boop/magen/", downloadUrl);
        Assert.Equal("ci-release-artifact", doc.RootElement.GetProperty("sha256Source").GetString());

        var iss = File.ReadAllText(Path.Combine(RepoRoot(), "tools", "Magen.AdminQA", "MagenAdminQA.iss"));
        Assert.Contains("https://github.com/7267134-boop/magen", iss);
        Assert.DoesNotContain("github.com/magen-project/magen", iss);
        Assert.Contains("[UninstallDelete]", iss);
        Assert.Contains("Magen.AdminQA.exe", iss);
    }
}
