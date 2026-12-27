using System.Diagnostics;
using System.IO;
using Xunit;

namespace Magen.Tests.Wave19;

/// <summary>
/// Wave 19 Agent B (SCR-20261226-19): qa-admin-kit PowerShell &amp; admin-qa.html hardening.
/// Covers MED-102, 103, 106, 112, 115, 116, 117, 118, 119, 120.
/// </summary>
public sealed class Wave19_AgentB_QaAdminKitMediumTests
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
    public void MED102_QuickStart_TreatsAlreadyConfiguredAsNonFatalAndBypassesProxy()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "qa-admin-kit", "scripts", "Quick-Start-Magen-QA.ps1"));
        Assert.Contains("already configured", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("$req.Proxy = $null", text);
        Assert.Contains("UTF8Encoding", text);
    }

    [Fact]
    public void MED103_106_112_115_116_117_118_StartAdminQaServer_ContractsAreEnforced()
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot(), "qa-admin-kit", "scripts", "Start-Admin-QA-Server.ps1"));
        // MED-103: uses ?n= matching LoopbackConfigApi
        Assert.Contains("/api/audit/chain?n=", text);
        Assert.Contains("/api/audit/recent?n=", text);
        Assert.DoesNotContain("/api/audit/chain?limit=", text);
        Assert.DoesNotContain("/api/audit/recent?limit=", text);
        // MED-106: bounded request reader
        Assert.Contains("function Read-BoundedRequestBody", text);
        // MED-112: guarded Send-HttpResponse
        Assert.Contains("Client reset or closed connection mid-response", text);
        // MED-115: UTF-8 no-BOM atomic write
        Assert.Contains("UTF8Encoding]::new($false)", text);
        Assert.Contains("Add-Member -NotePropertyName 'Interception'", text);
        // MED-116: ProxyOverride + WinINet refresh
        Assert.Contains("ProxyOverride", text);
        Assert.Contains("Invoke-WinInetProxyRefresh", text);
        Assert.Contains("InternetSetOption", text);
        // MED-117: explicit 401/403 check in T08
        Assert.Contains("$sc -in @(401, 403)", text);
        Assert.DoesNotContain("Invoke-LiveProxyProbe 'http://127.0.0.1:8099/api/status'", text);
        // MED-118: Punycode + txId check
        Assert.Contains("IdnMapping", text);
        Assert.Contains("DNS Transaction ID mismatch", text);
    }

    [Fact]
    public void MED119_120_AdminQaHtml_EscapesDynamicFieldsAndCatchesFetchErrors()
    {
        var html = File.ReadAllText(Path.Combine(RepoRoot(), "qa-admin-kit", "web", "admin-qa.html"));
        Assert.Contains("function esc(s)", html);
        Assert.Contains("${esc(p.pid)}", html);
        Assert.Contains("${esc(p.ramMb)}", html);
        Assert.Contains("${esc(m.sizeMb)}", html);
        Assert.Contains("${esc(s?.p50Ms ?? '-')}", html);
        Assert.Contains("Number(d.totalDomains ?? 0).toLocaleString()", html);
        Assert.Contains("d.dnsBlocked53353 || d.dnsBlocked53", html);
        Assert.Contains("} catch (err) {", html);
        Assert.Contains("onclick=\"exportQaReport()\"", html);
    }

    [Fact]
    public void AdminQaHtml_ScriptSyntaxValidUnderNode()
    {
        var html = File.ReadAllText(Path.Combine(RepoRoot(), "qa-admin-kit", "web", "admin-qa.html"));
        int start = html.LastIndexOf("<script>", StringComparison.OrdinalIgnoreCase);
        int end = html.LastIndexOf("</script>", StringComparison.OrdinalIgnoreCase);
        Assert.True(start >= 0 && end > start);
        string js = html.Substring(start + 8, end - (start + 8));

        var tmp = Path.Combine(Path.GetTempPath(), $"magen-admin-qa-{Guid.NewGuid():N}.js");
        File.WriteAllText(tmp, js);
        try
        {
            var psi = new ProcessStartInfo("node")
            {
                RedirectStandardError = true,
                UseShellExecute = false
            };
            psi.ArgumentList.Add("--check");
            psi.ArgumentList.Add(tmp);
            using var proc = Process.Start(psi)!;
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(10_000);
            Assert.True(proc.ExitCode == 0, $"node --check failed: {stderr}");
        }
        finally
        {
            File.Delete(tmp);
        }
    }
}
