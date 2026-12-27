namespace Magen.Tests.Wave09;

using System.Diagnostics;
using System.Text;

/// <summary>
/// Shared deterministic test helpers for Wave 09 (SCR-20261222-09).
/// </summary>
internal static class Wave09TestHelpers
{
    public static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Magen.sln")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Could not locate Magen repository root (src/Magen.sln).");
    }

    public static (int ExitCode, string StdOut, string StdErr) RunNodeScript(string scriptContent, int timeoutMs = 15_000)
    {
        var tmpFile = Path.Combine(Path.GetTempPath(), $"magen_w09_{Guid.NewGuid():N}.cjs");
        try
        {
            File.WriteAllText(tmpFile, scriptContent, new UTF8Encoding(false));
            var psi = new ProcessStartInfo
            {
                FileName = "node",
                Arguments = $"\"{tmpFile}\"",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start node process.");
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                throw new TimeoutException($"Node.js script exceeded {timeoutMs}ms timeout.");
            }
            return (proc.ExitCode, stdoutTask.GetAwaiter().GetResult(), stderrTask.GetAwaiter().GetResult());
        }
        finally
        {
            try { if (File.Exists(tmpFile)) File.Delete(tmpFile); } catch { }
        }
    }

    public static string JsEscape(string s) =>
        s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n");
}
