using System.IO;
using System.Text.RegularExpressions;
using Xunit;

namespace Magen.Tests.Wave19;

/// <summary>
/// Wave 19 Agent D (SCR-20261226-19): Magen.AdminQA WPF Engine, Async IO, CRLF rejection, JsonNode &amp; Dark Theme.
/// Verified via source-level contracts since Magen.Tests does not reference the standalone Magen.AdminQA executable.
/// Covers MED-104..106, 110, 111, 115, 118, 121.
/// </summary>
public sealed class Wave19_AgentD_AdminQaWpfMediumTests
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
    public void MED118_AdminQaEngine_NormalizesHostsRejectsCrlfAndValidatesDnsLabels()
    {
        var engineCs = File.ReadAllText(Path.Combine(RepoRoot(), "tools", "Magen.AdminQA", "AdminQaEngine.cs"));

        Assert.Contains("internal static string? NormalizeProbeHost(string? rawHost)", engineCs);
        Assert.Contains(@"if (ch is '\r' or '\n' or '\t' || char.IsControl(ch) || char.IsWhiteSpace(ch))", engineCs);
        Assert.Contains("var ascii = idn.GetAscii(s);", engineCs);
        Assert.Contains("if (lbl.Length is < 1 or > 63) return null;", engineCs);
        Assert.Contains("CONNECT {cleanHost}:{targetPort} HTTP/1.1", engineCs);
        Assert.DoesNotContain("CONNECT {host}:{targetPort} HTTP/1.1", engineCs);
        Assert.Contains("if (n <= 0)", engineCs);
        Assert.Contains("checked((byte)label.Length)", engineCs);
    }

    [Fact]
    public void MED104_105_106_110_111_115_121_AdminQaSourceAndThemeContracts()
    {
        var appXaml = File.ReadAllText(Path.Combine(RepoRoot(), "tools", "Magen.AdminQA", "App.xaml"));
        var engineCs = File.ReadAllText(Path.Combine(RepoRoot(), "tools", "Magen.AdminQA", "AdminQaEngine.cs"));
        var winCs = File.ReadAllText(Path.Combine(RepoRoot(), "tools", "Magen.AdminQA", "MainWindow.xaml.cs"));

        // MED-121: ComboBox Foreground is light (#F8FAFC), not dark-on-dark (#0F172A)
        Assert.DoesNotContain("Property=\"Foreground\" Value=\"#0F172A\"", appXaml);
        Assert.Contains("TargetType=\"DataGridColumnHeader\"", appXaml);
        Assert.Contains("TargetType=\"ComboBoxItem\"", appXaml);
        Assert.Contains("TargetType=\"PasswordBox\"", appXaml);

        // MED-104: Thread-safe _authLock, 5s pipe timeout, CTS & BeginInvoke & preserve DPAPI password
        Assert.Contains("_authLock", engineCs);
        Assert.Contains("pipeTimeoutCts", engineCs);
        Assert.Contains("GetActiveUnlockToken()", engineCs);
        Assert.Contains("_windowCts.Cancel()", winCs);
        Assert.Contains("Dispatcher.BeginInvoke", winCs);
        Assert.Contains("if (!string.IsNullOrWhiteSpace(enteredPwd))", winCs);

        // MED-105: tail read on magen-core.log
        Assert.Contains("maxTailBytes", engineCs);

        // MED-106: bounded reads & checked pixel math
        Assert.Contains("MaxQaImageBytes", engineCs);
        Assert.Contains("checked((long)h * stride)", engineCs);

        // MED-110: local pixel preview clearly labeled + canonical curve exponent
        Assert.Contains("Math.Pow(k, 0.90)", engineCs);
        Assert.Contains("תצוגה מקדימה מקומית", engineCs);

        // MED-111: ReadToEndAsync uses tCts.Token
        Assert.Contains("ReadToEndAsync(tCts.Token)", engineCs);

        // MED-115: atomic File.Move & JsonDocument check
        Assert.Contains("File.Move(tmpPath, path, overwrite: true)", engineCs);
        Assert.Contains("GetProperty(\"valid\"", engineCs);
        Assert.Matches(@"new UTF8Encoding\(encoderShouldEmitUTF8Identifier:\s*false\)", engineCs);

        // Preserve Wave01 lock
        Assert.DoesNotContain("magen-csrf", engineCs);
        Assert.Contains("GET_UI_SESSION_TOKEN", engineCs);
    }
}
