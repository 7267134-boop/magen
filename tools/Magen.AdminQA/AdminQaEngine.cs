using System.IO.Pipes;
namespace Magen.AdminQA;

using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;

internal sealed record QaStateData(
    string LabPassword,
    string TrusteeEmail,
    string OfflineRecoveryKey,
    string LastDeployedUtc);

internal sealed record DnsProbeRow(
    string Domain,
    string ListHint,
    string Verdict,
    string Rcode,
    string ResolvedIp,
    double LatencyMs);

internal sealed record ImageAnalysisResult(
    string SourceLabel,
    int Width,
    int Height,
    long ByteLength,
    double SkinRatioPercent,
    double ThresholdPercent,
    string Verdict,
    string HttpStatus,
    double LatencyMs,
    BitmapSource? Preview);

internal sealed record WebSearchResult(
    string Engine,
    string Query,
    string Url,
    string Status,
    string Verdict,
    long Bytes,
    double LatencyMs,
    string Snippet);

internal sealed record ExperimentFeedRow(
    string Time,
    string Type,
    string Target,
    string Verdict,
    string Detail,
    double LatencyMs);

internal sealed record SuiteCheckRow(
    int Number,
    string Name,
    string Status,
    string Detail,
    double LatencyMs);

internal sealed record BenchmarkRow(
    string Target,
    int Iterations,
    double MinMs,
    double P50Ms,
    double P95Ms,
    double MaxMs,
    string Status);

internal sealed record ProcessTelemetryRow(
    string Name,
    int Pid,
    double WorkingSetMb,
    double PrivateMb,
    int Threads,
    int Handles,
    string CpuTime);

internal sealed record UserProxyRow(
    string Hive,
    bool Enabled,
    string ProxyServer,
    string ProxyOverride);

internal sealed record PortStatusRow(
    string Service,
    string Protocol,
    int Port,
    string State,
    int ActiveConnections);

internal sealed record DnsDbSearchRow(
    string Domain,
    string CategoryMask,
    string CategoriesHebrew);

internal sealed record UnifiedLogRow(
    string Time,
    string Source,
    string Level,
    string Message);

internal sealed record QaApiUpdatePrefs(
    bool StrictZeroOutboundMode,
    bool AutoCheckVersionUpdates,
    bool AutoUpdateDnsDatabases,
    int DnsRefreshIntervalHours,
    bool AutoUpdateDictionariesAndModels,
    string? RecoveryPortalUrl = null);

internal sealed record QaApiConfig(
    int Intensity,
    QaApiResources Resources,
    string Failsafe,
    string[]? Whitelist,
    string[]? Blacklist,
    QaApiUpdatePrefs? Updates = null);

internal sealed record QaApiResources(
    int HistoryMb,
    int ScoreCacheMb,
    int WhitelistKb,
    int BlacklistKb,
    int DiskCacheMb);

internal sealed class AdminQaEngine : IDisposable
{
    internal const string DefaultInstallDir = @"C:\Program Files\Magen";
    internal const string ProgramDataDir = @"C:\ProgramData\Magen";
    // SCR-20261222-09 (HIGH-79): Per-user DPAPI-protected QA state file (never plaintext in ProgramData).
    internal static readonly string QaStateFile = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Magen-QA-Lab",
        "qa-state.dpapi");
    internal const string LegacyQaStateFile = @"C:\ProgramData\Magen\qa-lab\qa-state.json";
    internal const int DnsSinkholePort = 53353;
    internal const int MitmProxyPort = 8080;
    internal const int LoopbackApiPort = 8099;

    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;
    private static readonly IntPtr HwndBroadcast = new(0xFFFF);
    private const uint WmSettingChange = 0x001A;
    private const uint SmtoAbortIfHung = 0x0002;

    private const string CommandPipeName = "MagenCommandPipe";
    private static readonly byte[] GetUiSessionTokenFrame = BuildGetUiSessionTokenMsgPack();

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly HttpClient _loopbackHttp;
    private readonly HttpClient _proxyHttp;
    private readonly object _authLock = new();
    private string? _csrfToken;
    private string? _unlockToken;
    private DateTimeOffset _unlockExpiresUtc = DateTimeOffset.MinValue;

    private string? GetCsrfToken() { lock (_authLock) { return _csrfToken; } }
    private void SetCsrfToken(string? v) { lock (_authLock) { _csrfToken = v; } }
    private string? GetActiveUnlockToken()
    {
        lock (_authLock)
        {
            return !string.IsNullOrEmpty(_unlockToken) && DateTimeOffset.UtcNow < _unlockExpiresUtc
                ? _unlockToken : null;
        }
    }
    private void ClearAuthTokens()
    {
        lock (_authLock)
        {
            _csrfToken = null;
            _unlockToken = null;
            _unlockExpiresUtc = DateTimeOffset.MinValue;
        }
    }

    public string LabPassword { get; set; } = GenerateRandomLabPassword();
    public string OfflineRecoveryKey { get; private set; } = string.Empty;
    public bool AutoUnlockEnabled { get; set; } = true;
    public int ActiveIntensity { get; private set; } = 50;

    public AdminQaEngine()
    {
        _loopbackHttp = new HttpClient(new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false
        })
        {
            Timeout = TimeSpan.FromSeconds(5)
        };

        _proxyHttp = new HttpClient(new HttpClientHandler
        {
            UseProxy = true,
            Proxy = new WebProxy($"http://127.0.0.1:{MitmProxyPort}"),
            AllowAutoRedirect = true,
            AutomaticDecompression = DecompressionMethods.All
        })
        {
            Timeout = TimeSpan.FromSeconds(12)
        };
        _proxyHttp.DefaultRequestHeaders.UserAgent.ParseAdd("MagenAdminQA/3.7.3 (Windows NT 10.0; Win64; x64)");

        LoadQaState();
    }

    // SCR-20261222-09 (HIGH-79): Cryptographically random per-session QA lab password (no hardcoded defaults).
    internal static string GenerateRandomLabPassword()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*";
        Span<byte> bytes = stackalloc byte[20];
        RandomNumberGenerator.Fill(bytes);
        var chars = new char[23];
        chars[0] = 'M'; chars[1] = 'g'; chars[2] = '!';
        for (int i = 0; i < 20; i++)
            chars[i + 3] = alphabet[bytes[i] % alphabet.Length];
        return new string(chars);
    }

    // SCR-20261222-09 (HIGH-84): Pure config save builder preserving Updates, Resources, and Failsafe.
    internal static QaApiConfig BuildSaveConfigPayload(
        QaApiConfig loadedConfig,
        int intensity,
        string[] whitelist,
        string[] blacklist)
    {
        ArgumentNullException.ThrowIfNull(loadedConfig);
        var resObj = loadedConfig.Resources ?? new QaApiResources(32, 64, 256, 1024, 1024);
        return new QaApiConfig(
            Intensity: Math.Clamp(intensity, 0, 100),
            Resources: resObj,
            Failsafe: string.IsNullOrWhiteSpace(loadedConfig.Failsafe) ? "closed" : loadedConfig.Failsafe,
            Whitelist: whitelist ?? Array.Empty<string>(),
            Blacklist: blacklist ?? Array.Empty<string>(),
            Updates: loadedConfig.Updates);
    }

    public void LoadQaState()
    {
        try
        {
            if (!File.Exists(QaStateFile)) return;
            var protectedBytes = File.ReadAllBytes(QaStateFile);
            var plainBytes = DpapiUnprotectCurrentUser(protectedBytes);
            if (plainBytes is null || plainBytes.Length == 0) return;
            try
            {
                var json = Encoding.UTF8.GetString(plainBytes);
                var data = JsonSerializer.Deserialize<QaStateData>(json, JsonOpts);
                if (data is null) return;
                if (!string.IsNullOrWhiteSpace(data.LabPassword)) LabPassword = data.LabPassword;
                if (!string.IsNullOrWhiteSpace(data.OfflineRecoveryKey)) OfflineRecoveryKey = data.OfflineRecoveryKey;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBytes);
            }
        }
        catch { }
    }

    public void SaveQaState()
    {
        try
        {
            var dir = Path.GetDirectoryName(QaStateFile)!;
            Directory.CreateDirectory(dir);
            var data = new QaStateData(LabPassword, "qa-trustee@magen.local", OfflineRecoveryKey, DateTimeOffset.UtcNow.ToString("O"));
            var plainBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(data, JsonOpts));
            try
            {
                var protectedBytes = DpapiProtectCurrentUser(plainBytes);
                if (protectedBytes is not null)
                {
                    File.WriteAllBytes(QaStateFile, protectedBytes);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBytes);
            }
        }
        catch { }
    }

    // ── Loopback API (127.0.0.1:8099) with Transparent Auto-Unlock ──

    private static byte[] BuildGetUiSessionTokenMsgPack()
    {
        const string op = "GET_UI_SESSION_TOKEN";
        var opBytes = Encoding.ASCII.GetBytes(op);
        var buf = new byte[1 + 1 + opBytes.Length + 1];
        buf[0] = 0x92;
        buf[1] = (byte)(0xA0 | opBytes.Length);
        Buffer.BlockCopy(opBytes, 0, buf, 2, opBytes.Length);
        buf[^1] = 0xA0;
        return buf;
    }

    private static bool TryParseIpcResponseFrame(byte[] payload, out bool ok, out string detail)
    {
        ok = false;
        detail = string.Empty;
        if (payload.Length < 3 || payload[0] != 0x92) return false;
        if (payload[1] == 0xC3) ok = true;
        else if (payload[1] == 0xC2) ok = false;
        else return false;

        byte tag = payload[2];
        int strOffset;
        int strLen;
        if ((tag & 0xE0) == 0xA0) { strLen = tag & 0x1F; strOffset = 3; }
        else if (tag == 0xD9 && payload.Length >= 4) { strLen = payload[3]; strOffset = 4; }
        else if (tag == 0xDA && payload.Length >= 5) { strLen = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(3, 2)); strOffset = 5; }
        else return false;

        if (strOffset + strLen > payload.Length) return false;
        detail = Encoding.UTF8.GetString(payload, strOffset, strLen);
        return true;
    }

    /// <summary>
    /// CRIT-01 (SCR-20261221-01): Obtains the per-boot UI session token via MagenCommandPipe
    /// (GET_UI_SESSION_TOKEN) with authenticated POST /api/auth/session-token fallback — never GET / HTML scraping.
    /// </summary>
    private async Task<bool> RefreshCsrfAsync(CancellationToken ct = default)
    {
        try
        {
            using var pipeTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            pipeTimeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
            var pct = pipeTimeoutCts.Token;
            using var client = new NamedPipeClientStream(".", CommandPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await client.ConnectAsync(2000, pct).ConfigureAwait(false);

            var lenBuf = new byte[4];
            BinaryPrimitives.WriteInt32BigEndian(lenBuf, GetUiSessionTokenFrame.Length);
            await client.WriteAsync(lenBuf, pct).ConfigureAwait(false);
            await client.WriteAsync(GetUiSessionTokenFrame, pct).ConfigureAwait(false);
            await client.FlushAsync(pct).ConfigureAwait(false);

            var respLenBuf = new byte[4];
            int lenRead = 0;
            while (lenRead < 4)
            {
                int r = await client.ReadAsync(respLenBuf.AsMemory(lenRead), pct).ConfigureAwait(false);
                if (r <= 0) break;
                lenRead += r;
            }
            if (lenRead == 4)
            {
                int respLen = BinaryPrimitives.ReadInt32BigEndian(respLenBuf);
                if (respLen is >= 3 and <= 4096)
                {
                    var respBuf = new byte[respLen];
                    int total = 0;
                    while (total < respLen)
                    {
                        int n = await client.ReadAsync(respBuf.AsMemory(total), pct).ConfigureAwait(false);
                        if (n <= 0) break;
                        total += n;
                    }
                    if (total == respLen && TryParseIpcResponseFrame(respBuf, out var ok, out var tok) && ok && !string.IsNullOrWhiteSpace(tok))
                    {
                        SetCsrfToken(tok.Trim());
                        return true;
                    }
                }
            }
        }
        catch { }

        if (!string.IsNullOrWhiteSpace(LabPassword))
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{LoopbackApiPort}/api/auth/session-token");
                req.Headers.ConnectionClose = true;
                req.Content = new StringContent(JsonSerializer.Serialize(new { password = LabPassword }, JsonOpts), Encoding.UTF8, "application/json");
                using var resp = await _loopbackHttp.SendAsync(req, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                {
                    var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    using var doc = JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("token", out var tokEl))
                    {
                        var tok = tokEl.GetString();
                        if (!string.IsNullOrWhiteSpace(tok))
                        {
                            SetCsrfToken(tok.Trim());
                            return true;
                        }
                    }
                }
            }
            catch { }
        }

        return false;
    }

    public async Task<(bool Ok, int StatusCode, string Body, double LatencyMs)> CallLoopbackApiAsync(
        HttpMethod method, string path, object? bodyObj = null, bool allowAutoUnlock = true, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        if (string.IsNullOrEmpty(GetCsrfToken()))
            await RefreshCsrfAsync(ct).ConfigureAwait(false);

        var first = await SendLoopbackOnceAsync(method, path, bodyObj, ct).ConfigureAwait(false);
        if (first.StatusCode == 401 && await RefreshCsrfAsync(ct).ConfigureAwait(false))
        {
            first = await SendLoopbackOnceAsync(method, path, bodyObj, ct).ConfigureAwait(false);
        }

        if (allowAutoUnlock && AutoUnlockEnabled && !first.Ok && first.StatusCode == 403 &&
            first.Body.Contains("requiresUnlock", StringComparison.OrdinalIgnoreCase))
        {
            var unlocked = await TryAutoUnlockAsync(ct).ConfigureAwait(false);
            if (unlocked)
            {
                first = await SendLoopbackOnceAsync(method, path, bodyObj, ct).ConfigureAwait(false);
            }
        }

        sw.Stop();
        return (first.Ok, first.StatusCode, first.Body, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
    }

    private async Task<(bool Ok, int StatusCode, string Body)> SendLoopbackOnceAsync(
        HttpMethod method, string path, object? bodyObj, CancellationToken ct)
    {
        try
        {
            using var req = new HttpRequestMessage(method, $"http://127.0.0.1:{LoopbackApiPort}{path}");
            req.Headers.ConnectionClose = true;
            var csrf = GetCsrfToken();
            if (!string.IsNullOrEmpty(csrf))
                req.Headers.TryAddWithoutValidation("X-Magen-Token", csrf);
            var unlock = GetActiveUnlockToken();
            if (!string.IsNullOrEmpty(unlock))
                req.Headers.TryAddWithoutValidation("X-Magen-Unlock", unlock);

            if (bodyObj is not null)
            {
                var json = bodyObj is string s ? s : JsonSerializer.Serialize(bodyObj, JsonOpts);
                req.Content = new StringContent(json, Encoding.UTF8, "application/json");
            }

            using var resp = await _loopbackHttp.SendAsync(req, ct).ConfigureAwait(false);
            var txt = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return (resp.IsSuccessStatusCode, (int)resp.StatusCode, txt);
        }
        catch (Exception ex)
        {
            return (false, 0, ex.Message);
        }
    }

    public async Task<bool> TryAutoUnlockAsync(CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(LabPassword)) return false;
        var res = await CallLoopbackApiAsync(
            HttpMethod.Post, "/api/auth/unlock", new { password = LabPassword }, allowAutoUnlock: false, ct).ConfigureAwait(false);
        if (!res.Ok) return false;

        try
        {
            using var doc = JsonDocument.Parse(res.Body);
            var tok = doc.RootElement.TryGetProperty("unlockToken", out var tokEl) ? tokEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(tok)) return false;
            var ttl = doc.RootElement.TryGetProperty("expiresInSeconds", out var exp) ? exp.GetInt32() : 300;
            lock (_authLock)
            {
                _unlockToken = tok;
                _unlockExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(Math.Max(0, ttl - 5));
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    public bool IsUnlocked => GetActiveUnlockToken() is not null;

    public async Task<QaApiConfig?> GetConfigAsync(CancellationToken ct = default)
    {
        var r = await CallLoopbackApiAsync(HttpMethod.Get, "/api/config", null, false, ct).ConfigureAwait(false);
        if (!r.Ok) return null;
        var cfg = JsonSerializer.Deserialize<QaApiConfig>(r.Body, JsonOpts);
        if (cfg is not null) ActiveIntensity = cfg.Intensity;
        return cfg;
    }

    public async Task<(bool Ok, string Detail)> SaveConfigAsync(QaApiConfig cfg, CancellationToken ct = default)
    {
        var r = await CallLoopbackApiAsync(HttpMethod.Put, "/api/config", cfg, allowAutoUnlock: true, ct).ConfigureAwait(false);
        if (r.Ok)
        {
            ActiveIntensity = cfg.Intensity;
            return (true, $"נשמר בהצלחה (עוצמה {cfg.Intensity}/100, {r.LatencyMs:F1} ms)");
        }
        return (false, $"שגיאה HTTP {r.StatusCode}: {r.Body}");
    }

    // ── 1-Click Instant Deploy & Clean Uninstall (Zero Manual Password Wizard) ──

    public static string? FindBundledRuntimeDir()
    {
        var baseDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            Path.Combine(baseDir, "magen-runtime"),
            Path.GetFullPath(Path.Combine(baseDir, "..", "magen-runtime")),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "artifacts", "publish-staging")),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "artifacts", "publish-staging")),
        };
        return candidates.FirstOrDefault(d => Directory.Exists(d) && File.Exists(Path.Combine(d, "Magen.Core.exe")));
    }

    public static string? FindBundledVcRedist()
    {
        var baseDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            Path.Combine(baseDir, "prereqs", "vc_redist.x64.exe"),
            Path.GetFullPath(Path.Combine(baseDir, "..", "prereqs", "vc_redist.x64.exe")),
            Path.GetFullPath(Path.Combine(baseDir, "..", "..", "installer", "prereqs", "vc_redist.x64.exe")),
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    public async Task<(bool Ok, string Log)> DeployMagenInstantAsync(
        int initialIntensity, Action<string>? onProgress = null, CancellationToken ct = default)
    {
        var log = new StringBuilder();
        void Emit(string msg)
        {
            var line = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            log.AppendLine(line);
            onProgress?.Invoke(line);
        }

        try
        {
            Emit("מתחיל התקנה והפעלה מהירה של מגן 3.7.3 (מצב מעבדת QA)...");

            // 1. Offline VC++ x64 check
            var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            var hasVc = File.Exists(Path.Combine(sys32, "vcruntime140.dll")) &&
                        File.Exists(Path.Combine(sys32, "vcruntime140_1.dll")) &&
                        File.Exists(Path.Combine(sys32, "msvcp140.dll"));
            if (!hasVc)
            {
                var vcPath = FindBundledVcRedist();
                if (vcPath is not null)
                {
                    Emit($"מתקין Visual C++ x64 אופליין מתוך {vcPath}...");
                    var vcRes = await RunProcessAsync(vcPath, "/install /quiet /norestart", null, 120_000, ct).ConfigureAwait(false);
                    Emit($"VC++ x64 הסתיים בקוד יציאה {vcRes.ExitCode}.");
                }
                else
                {
                    Emit("אזהרה: vcruntime140_1.dll חסר ולא נמצא vc_redist.x64.exe צמוד.");
                }
            }
            else
            {
                Emit("Visual C++ x64 Runtime כבר מותקן ✅");
            }

            // 2. Stop existing services before copying files (wait up to 5s for clean exit)
            Emit("עוצר שירותים קודמים (אם קיימים)...");
            await RunProcessAsync("sc.exe", "stop MagenWatchdog", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "stop MagenCore", null, 15_000, ct).ConfigureAwait(false);
            for (var w = 0; w < 10; w++)
            {
                // What/How/Why (SCR-20261226-23, LOW-46): Dispose every Process handle returned by GetProcessesByName.
                var alive = CountRunningProcesses("Magen.Core", "Magen.Watchdog", "Magen.AI.Worker");
                if (alive == 0) break;
                await Task.Delay(500, ct).ConfigureAwait(false);
            }

            // 3. Copy bundled magen-runtime -> C:\Program Files\Magen (if bundled runtime exists)
            var runtimeSrc = FindBundledRuntimeDir();
            if (runtimeSrc is not null)
            {
                Emit($"מעתיק קבצי ליבה ומודלים חתומים מ-{runtimeSrc} אל {DefaultInstallDir}...");
                CopyDirectoryRecursive(runtimeSrc, DefaultInstallDir);
                Emit("העתקת קבצי מגן 3.7.3 + Magen.App.exe הושלמה ✅");
            }
            else if (File.Exists(Path.Combine(DefaultInstallDir, "Magen.Core.exe")))
            {
                Emit($"משתמש בהתקנה הקיימת ב-{DefaultInstallDir}.");
            }
            else
            {
                Emit("שגיאה: לא נמצאה תיקיית magen-runtime צמודה ולא התקנה קיימת ב-C:\\Program Files\\Magen.");
                return (false, log.ToString());
            }

            var coreExe = Path.Combine(DefaultInstallDir, "Magen.Core.exe");
            var watchdogExe = Path.Combine(DefaultInstallDir, "Magen.Watchdog.exe");

            // 4. Root CA & AppContainer Sandbox ACLs
            Emit("מתקין תעודת שורש מקומית (--install-ca)...");
            var caRes = await RunProcessAsync(coreExe, "--install-ca", null, 30_000, ct).ConfigureAwait(false);
            Emit($"--install-ca (Exit={caRes.ExitCode}): {caRes.Output.Trim()}");

            Emit("מגדיר הרשאות AppContainer Sandbox (--grant-sandbox-acls)...");
            var aclRes = await RunProcessAsync(coreExe, "--grant-sandbox-acls", null, 30_000, ct).ConfigureAwait(false);
            Emit($"--grant-sandbox-acls (Exit={aclRes.ExitCode}): {aclRes.Output.Trim()}");

            // 5. Seed credentials strictly via STDIN pipe (zero CLI passwords!)
            var pwd = string.IsNullOrWhiteSpace(LabPassword) || LabPassword.Length < 8 ? GenerateRandomLabPassword() : LabPassword;
            LabPassword = pwd;
            Emit("זורע סיסמת מעבדה והגדרות MGC2 מוצפנות דרך STDIN (בלי אשף סיסמאות)...");
            var stdinPayload = $"{pwd}\nqa-trustee@magen.local\n{Math.Clamp(initialIntensity, 0, 100)}\n";
            var seedRes = await RunProcessAsync(coreExe, "--seed-install-credentials", stdinPayload, 30_000, ct).ConfigureAwait(false);
            if (seedRes.ExitCode != 0 && !seedRes.Output.Contains("already configured", StringComparison.OrdinalIgnoreCase))
            {
                Emit($"שגיאה בזריעת סיסמה (Exit={seedRes.ExitCode}): {seedRes.Output}");
                return (false, log.ToString());
            }
            if (seedRes.Output.Contains("already configured", StringComparison.OrdinalIgnoreCase))
            {
                Emit("סיסמה כבר מוגדרת במערכת — שומר על ההגדרות המוצפנות הקיימות וממשיך ✅");
            }
            foreach (var line in seedRes.Output.Split('\n'))
            {
                if (line.StartsWith("OFFLINE_RECOVERY_KEY=", StringComparison.Ordinal))
                    OfflineRecoveryKey = line["OFFLINE_RECOVERY_KEY=".Length..].Trim();
            }
            SaveQaState();
            Emit($"סיסמה נזרעה בהצלחה ✅ (מפתח שחזור אופליין נשמר ל-{QaStateFile})");

            // 6. Register & start Windows services
            Emit("רושם ומפעיל שירותי Windows (MagenCore + MagenWatchdog)...");
            await RunProcessAsync("sc.exe", $"create MagenCore binPath= \"\\\"{coreExe}\\\"\" start= auto obj= LocalSystem DisplayName= \"מגן 3.7.3 - שירות ליבה\"", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", $"config MagenCore binPath= \"\\\"{coreExe}\\\"\" start= auto obj= LocalSystem", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "failure MagenCore reset= 86400 actions= restart/5000/restart/5000/restart/10000", null, 15_000, ct).ConfigureAwait(false);

            await RunProcessAsync("sc.exe", $"create MagenWatchdog binPath= \"\\\"{watchdogExe}\\\"\" start= auto obj= LocalSystem DisplayName= \"מגן 3.7.3 - שירות השגחה\"", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", $"config MagenWatchdog binPath= \"\\\"{watchdogExe}\\\"\" start= auto obj= LocalSystem", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "failure MagenWatchdog reset= 86400 actions= restart/5000/restart/5000/restart/10000", null, 15_000, ct).ConfigureAwait(false);

            var stCore = await RunProcessAsync("sc.exe", "start MagenCore", null, 20_000, ct).ConfigureAwait(false);
            Emit($"sc start MagenCore (Exit={stCore.ExitCode})");
            var stWd = await RunProcessAsync("sc.exe", "start MagenWatchdog", null, 20_000, ct).ConfigureAwait(false);
            Emit($"sc start MagenWatchdog (Exit={stWd.ExitCode})");

            // 7. Wait up to 12 seconds for Loopback API :8099 to come online
            var ready = false;
            for (var i = 0; i < 16; i++)
            {
                await Task.Delay(750, ct).ConfigureAwait(false);
                var status = await CallLoopbackApiAsync(HttpMethod.Get, "/api/status", null, false, ct).ConfigureAwait(false);
                if (status.Ok)
                {
                    ready = true;
                    Emit($"✅ מגן 3.7.3 עלה בהצלחה וזמין ב-127.0.0.1:8099 ({status.LatencyMs:F1} ms)!");
                    break;
                }
            }

            if (!ready)
                Emit("⚠️ השירות הופעל אך פורט 8099 טרם ענה — בדוק את לשונית הלוגים.");

            // Refresh WinINet in active interactive session
            NotifyWinInetChanged();
            return (ready, log.ToString());
        }
        catch (Exception ex)
        {
            Emit($"שגיאה קריטית בהתקנה: {ex.Message}");
            return (false, log.ToString());
        }
    }

    public async Task<(bool Ok, string Log)> UninstallMagenCleanAsync(Action<string>? onProgress = null, CancellationToken ct = default)
    {
        var log = new StringBuilder();
        void Emit(string msg)
        {
            var line = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            log.AppendLine(line);
            onProgress?.Invoke(line);
        }

        try
        {
            Emit("מתחיל הסרה נקייה ומבוקרת של מגן 3.7.3...");
            var coreExe = Path.Combine(DefaultInstallDir, "Magen.Core.exe");
            // SCR-20261222-09 (RED-2): Fail closed if --prepare-uninstall fails or Magen.Core.exe is missing while service exists.
            if (File.Exists(coreExe))
            {
                var cred = !string.IsNullOrWhiteSpace(LabPassword) ? LabPassword : OfflineRecoveryKey;
                var prep = await RunProcessAsync(coreExe, "--prepare-uninstall", cred + "\n", 20_000, ct).ConfigureAwait(false);
                Emit($"--prepare-uninstall (Exit={prep.ExitCode}): {prep.Output.Trim()}");
                if (prep.ExitCode != 0)
                {
                    Emit("❌ אימות --prepare-uninstall נכשל; ההסרה נעצרה (Fail-Closed).");
                    return (false, log.ToString());
                }
            }
            else if (!string.Equals(GetServiceStatus("MagenCore"), "NotInstalled", StringComparison.OrdinalIgnoreCase))
            {
                Emit("❌ Magen.Core.exe לא נמצא אך שירות MagenCore מותקן; ההסרה נעצרה (Fail-Closed).");
                return (false, log.ToString());
            }

            await RunProcessAsync("sc.exe", "config MagenWatchdog start= disabled", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "stop MagenWatchdog", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "delete MagenWatchdog", null, 15_000, ct).ConfigureAwait(false);

            await RunProcessAsync("sc.exe", "config MagenCore start= disabled", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "stop MagenCore", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "delete MagenCore", null, 15_000, ct).ConfigureAwait(false);
            await Task.Delay(1000, ct).ConfigureAwait(false);

            if (File.Exists(coreExe))
            {
                var ca = await RunProcessAsync(coreExe, "--uninstall-ca", null, 20_000, ct).ConfigureAwait(false);
                Emit($"--uninstall-ca (Exit={ca.ExitCode}): {ca.Output.Trim()}");
            }

            DisableProxyAllUsers();
            try { if (File.Exists(QaStateFile)) File.Delete(QaStateFile); } catch { }
            try { if (File.Exists(LegacyQaStateFile)) File.Delete(LegacyQaStateFile); } catch { }
            Emit("✅ פרוקסי מערכת אופס לכל המשתמשים, נתוני מעבדת QA נמחקו והשירותים הוסרו בהצלחה.");
            return (true, log.ToString());
        }
        catch (Exception ex)
        {
            Emit($"שגיאה בהסרה: {ex.Message}");
            return (false, log.ToString());
        }
    }

    public async Task<string> ControlServicesAsync(string action, CancellationToken ct = default)
    {
        if (action == "start")
        {
            await RunProcessAsync("sc.exe", "start MagenCore", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "start MagenWatchdog", null, 15_000, ct).ConfigureAwait(false);
            return "נשלחה פקודת הפעלה ל-MagenCore ו-MagenWatchdog.";
        }
        if (action == "stop")
        {
            await RunProcessAsync("sc.exe", "stop MagenWatchdog", null, 15_000, ct).ConfigureAwait(false);
            await RunProcessAsync("sc.exe", "stop MagenCore", null, 15_000, ct).ConfigureAwait(false);
            ClearAuthTokens();
            return "נשלחה פקודת עצירה ל-MagenWatchdog ו-MagenCore.";
        }
        await RunProcessAsync("sc.exe", "stop MagenWatchdog", null, 15_000, ct).ConfigureAwait(false);
        await RunProcessAsync("sc.exe", "stop MagenCore", null, 15_000, ct).ConfigureAwait(false);
        ClearAuthTokens();
        await Task.Delay(1200, ct).ConfigureAwait(false);
        await RunProcessAsync("sc.exe", "start MagenCore", null, 15_000, ct).ConfigureAwait(false);
        await RunProcessAsync("sc.exe", "start MagenWatchdog", null, 15_000, ct).ConfigureAwait(false);
        return "שירותי מגן הופעלו מחדש.";
    }

    // ── Live Multi-DNS Batch Probe Directly Against 127.0.0.1:53353 ──

    public async Task<DnsProbeRow> ProbeDnsSinkholeAsync(string domain, string listHint = "בדיקה", CancellationToken ct = default)
    {
        var clean = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (clean.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || clean.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (Uri.TryCreate(clean, UriKind.Absolute, out var u)) clean = u.Host;
        }

        var sw = Stopwatch.StartNew();
        try
        {
            var (packet, txId) = BuildDnsAQuery(clean);
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            using var tCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            tCts.CancelAfter(1800);

            await udp.SendAsync(packet, new IPEndPoint(IPAddress.Loopback, DnsSinkholePort), tCts.Token).ConfigureAwait(false);
            var res = await udp.ReceiveAsync(tCts.Token).ConfigureAwait(false);
            sw.Stop();

            var (rcodeName, rcodeNum, ips) = ParseDnsAResponse(res.Buffer, txId);
            var ipText = ips.Count > 0 ? string.Join(", ", ips) : "-";
            var blocked = rcodeNum is 3 or 5 || ips.Any(i => i == "0.0.0.0" || i == "::");
            var verdict = blocked ? "⛔ BLOCKED (Sinkhole)" : (rcodeNum == 0 ? "✅ ALLOWED" : $"⚠️ {rcodeName}");
            return new DnsProbeRow(clean, listHint, verdict, rcodeName, ipText, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new DnsProbeRow(clean, listHint, "⚠️ OFFLINE / TIMEOUT", "ERR", ex.Message, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
    }

    // ── Live Raw HTTP CONNECT Probe Against 127.0.0.1:8080 ──

    // What/How/Why (SCR-20261226-19, MED-118): Reject CRLF/control/whitespace to block HTTP CONNECT header injection.
    public async Task<(bool Connected, int HttpStatus, string StatusLine, double LatencyMs)> ProbeProxyConnectAsync(
        string host, int targetPort = 443, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var cleanHost = NormalizeProbeHost(host);
        if (cleanHost is null || targetPort is < 1 or > 65535)
        {
            sw.Stop();
            return (false, 0, "Invalid host or port (CRLF/control/whitespace rejected).", Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }

        try
        {
            using var tcp = new TcpClient();
            using var tCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            tCts.CancelAfter(3000);
            await tcp.ConnectAsync(IPAddress.Loopback, MitmProxyPort, tCts.Token).ConfigureAwait(false);
            await using var stream = tcp.GetStream();
            var reqBytes = Encoding.ASCII.GetBytes($"CONNECT {cleanHost}:{targetPort} HTTP/1.1\r\nHost: {cleanHost}:{targetPort}\r\n\r\n");
            await stream.WriteAsync(reqBytes, tCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(tCts.Token).ConfigureAwait(false);

            var buf = new byte[1024];
            var n = await stream.ReadAsync(buf, tCts.Token).ConfigureAwait(false);
            sw.Stop();
            if (n <= 0)
            {
                return (false, 0, "Proxy closed connection with 0 bytes.", Math.Round(sw.Elapsed.TotalMilliseconds, 2));
            }
            var text = Encoding.ASCII.GetString(buf, 0, n);
            var firstLine = text.Split("\r\n")[0].Trim();
            var parts = firstLine.Split(' ');
            var code = parts.Length >= 2 && int.TryParse(parts[1], out var c) ? c : 0;
            return (true, code, firstLine, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, 0, ex.Message, Math.Round(sw.Elapsed.TotalMilliseconds, 2));
        }
    }

    internal static string? NormalizeProbeHost(string? rawHost)
    {
        if (string.IsNullOrWhiteSpace(rawHost)) return null;
        var s = rawHost.Trim();
        foreach (var ch in s)
        {
            if (ch is '\r' or '\n' or '\t' || char.IsControl(ch) || char.IsWhiteSpace(ch))
                return null;
        }
        if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) s = s[7..];
        else if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) s = s[8..];
        var atIdx = s.LastIndexOf('@');
        if (atIdx >= 0) s = s[(atIdx + 1)..];
        var slashIdx = s.IndexOfAny(['/', '?', '#']);
        if (slashIdx >= 0) s = s[..slashIdx];
        var colonIdx = s.IndexOf(':');
        if (colonIdx >= 0 && !s.StartsWith('[')) s = s[..colonIdx];
        s = s.TrimEnd('.').ToLowerInvariant();
        if (s.Length == 0) return null;
        try
        {
            var idn = new System.Globalization.IdnMapping();
            var ascii = idn.GetAscii(s);
            var labels = ascii.Split('.');
            if (labels.Length == 0) return null;
            foreach (var lbl in labels)
            {
                if (lbl.Length is < 1 or > 63) return null;
            }
            return ascii.Length <= 253 ? ascii : null;
        }
        catch
        {
            return null;
        }
    }

    // ── Live Image Testing Lab (Synthetic + Local File + Live URL Through Proxy :8080) ──

    public ImageAnalysisResult AnalyzeSyntheticImage(string preset)
    {
        var sw = Stopwatch.StartNew();
        const int w = 256;
        const int h = 192;
        var stride = w * 4;
        var pixels = new byte[h * stride];

        for (var y = 0; y < h; y++)
        {
            for (var x = 0; x < w; x++)
            {
                var idx = y * stride + x * 4;
                byte r, g, b;
                if (preset == "skin")
                {
                    // High YCbCr + HSV skin-tone calibration pattern (triggers L3/L4 modesty threshold)
                    r = (byte)(215 + (x % 20));
                    g = (byte)(155 + (y % 18));
                    b = (byte)(122 + ((x + y) % 14));
                }
                else if (preset == "document")
                {
                    var isTextLine = (y % 18 is >= 6 and <= 9) && (x is >= 24 and <= 230) && ((x / 11) % 3 != 0);
                    r = g = b = isTextLine ? (byte)42 : (byte)246;
                }
                else
                {
                    // Clean sky & sea landscape
                    if (y < h / 2) { r = 65; g = 155; b = 235; }
                    else { r = 25; g = 110; b = 155; }
                }

                pixels[idx] = b;
                pixels[idx + 1] = g;
                pixels[idx + 2] = r;
                pixels[idx + 3] = 255;
            }
        }

        var bmp = BitmapSource.Create(w, h, 96, 96, PixelFormats.Bgra32, null, pixels, stride);
        bmp.Freeze();
        sw.Stop();

        return EvaluatePixels(
            preset switch { "skin" => "תמונה סינתטית — בדיקת צניעות (Skin High)", "document" => "תמונה סינתטית — מסמך נקי", _ => "תמונה סינתטית — נוף שמיים וים" },
            w, h, pixels, pixels.Length, "LOCAL-SYNTH", sw.Elapsed.TotalMilliseconds, bmp);
    }

    private static readonly long MaxQaImageBytes = 10L * 1024 * 1024;
    private static readonly long MaxQaImagePixels = 30_000_000L;

    public ImageAnalysisResult AnalyzeLocalImageFile(string filePath)
    {
        var sw = Stopwatch.StartNew();
        var fi = new FileInfo(filePath);
        if (fi.Length > MaxQaImageBytes)
            throw new InvalidOperationException($"Image file exceeds {MaxQaImageBytes / (1024 * 1024)} MiB QA limit.");
        var bytes = File.ReadAllBytes(filePath);
        return AnalyzeImageBytes(Path.GetFileName(filePath), bytes, "LOCAL-FILE", sw);
    }

    public async Task<ImageAnalysisResult> FetchAndAnalyzeImageViaProxyAsync(string url, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var resp = await _proxyHttp.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var code = (int)resp.StatusCode;
            var contentLen = resp.Content.Headers.ContentLength;
            if (contentLen.HasValue && contentLen.Value > MaxQaImageBytes)
            {
                sw.Stop();
                return new ImageAnalysisResult(url, 0, 0, contentLen.Value, 0, ComputeSkinThresholdPercent(ActiveIntensity),
                    $"⚠️ קובץ חורג ממגבלת {MaxQaImageBytes / (1024 * 1024)} MiB", $"HTTP {code}", Math.Round(sw.Elapsed.TotalMilliseconds, 2), null);
            }
            var bytes = await ReadBoundedBytesAsync(resp.Content, MaxQaImageBytes, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                sw.Stop();
                var verdict = code == 403 ? "⛔ BLOCKED BY MAGEN PROXY (HTTP 403)" : $"⚠️ HTTP {code}";
                return new ImageAnalysisResult(url, 0, 0, bytes.Length, 0, ComputeSkinThresholdPercent(ActiveIntensity),
                    verdict, $"HTTP {code}", Math.Round(sw.Elapsed.TotalMilliseconds, 2), null);
            }

            var contentType = resp.Content.Headers.ContentType?.MediaType ?? "";
            if (contentType.Contains("html", StringComparison.OrdinalIgnoreCase))
            {
                sw.Stop();
                var bodyText = Encoding.UTF8.GetString(bytes);
                var isMagenBlock = bodyText.Contains("מגן", StringComparison.OrdinalIgnoreCase) || bodyText.Contains("Magen", StringComparison.OrdinalIgnoreCase);
                return new ImageAnalysisResult(url, 0, 0, bytes.Length, 0, ComputeSkinThresholdPercent(ActiveIntensity),
                    isMagenBlock ? "⛔ BLOCKED (Magen Block Page)" : "⚠️ תגובה אינה תמונה (HTML)",
                    $"HTTP {code} ({contentType})", Math.Round(sw.Elapsed.TotalMilliseconds, 2), null);
            }

            return AnalyzeImageBytes(url, bytes, $"HTTP {code} דרך 127.0.0.1:{MitmProxyPort}", sw);
        }
        catch (Exception ex)
        {
            sw.Stop();
            var isBlocked = ex.Message.Contains("403", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("Forbidden", StringComparison.OrdinalIgnoreCase);
            return new ImageAnalysisResult(url, 0, 0, 0, 0, ComputeSkinThresholdPercent(ActiveIntensity),
                isBlocked ? "⛔ BLOCKED BY MAGEN PROXY (403)" : $"⚠️ שגיאת חיבור: {ex.Message}",
                "ERROR", Math.Round(sw.Elapsed.TotalMilliseconds, 2), null);
        }
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(HttpContent content, long maxBytes, CancellationToken ct)
    {
        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buf = new byte[16_384];
        long total = 0;
        int n;
        while ((n = await stream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            total += n;
            if (total > maxBytes)
                throw new InvalidOperationException($"Response body exceeded {maxBytes} bytes limit.");
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }

    private ImageAnalysisResult AnalyzeImageBytes(string label, byte[] bytes, string httpStatus, Stopwatch sw)
    {
        using var ms = new MemoryStream(bytes);
        var decoder = BitmapDecoder.Create(ms, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
        var frame = decoder.Frames[0];
        var converted = new FormatConvertedBitmap(frame, PixelFormats.Bgra32, null, 0);
        converted.Freeze();

        var w = converted.PixelWidth;
        var h = converted.PixelHeight;
        // What/How/Why (SCR-20261226-19, MED-106): Guard pixel math with checked long to prevent int overflow / OOM.
        if (w <= 0 || h <= 0 || (long)w * h > MaxQaImagePixels)
            throw new InvalidOperationException($"Image dimensions {w}x{h} exceed safe pixel limit ({MaxQaImagePixels}).");
        var stride = checked(w * 4);
        var totalBytes = checked((long)h * stride);
        var pixels = new byte[totalBytes];
        converted.CopyPixels(pixels, stride, 0);
        sw.Stop();

        return EvaluatePixels(label, w, h, pixels, bytes.Length, httpStatus, sw.Elapsed.TotalMilliseconds, converted);
    }

    private ImageAnalysisResult EvaluatePixels(
        string label, int w, int h, byte[] bgra, long rawLen, string httpStatus, double latencyMs, BitmapSource preview)
    {
        long skinPixels = 0;
        long totalSampled = 0;
        var step = Math.Max(1, (w * h) / 40_000);
        for (var i = 0; i < w * h; i += step)
        {
            var off = i * 4;
            int b = bgra[off], g = bgra[off + 1], r = bgra[off + 2];
            totalSampled++;
            // YCbCr + RGB skin heuristic matching Magen L3 PixelHeuristics
            var cb = 128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b;
            var cr = 128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b;
            var isSkin = r > 95 && g > 40 && b > 20 &&
                         (Math.Max(r, Math.Max(g, b)) - Math.Min(r, Math.Min(g, b))) > 15 &&
                         Math.Abs(r - g) > 15 && r > g && r > b &&
                         cb >= 77 && cb <= 127 && cr >= 133 && cr <= 173;
            if (isSkin) skinPixels++;
        }

        var skinPct = totalSampled > 0 ? Math.Round(100.0 * skinPixels / totalSampled, 1) : 0;
        var thresholdPct = ComputeSkinThresholdPercent(ActiveIntensity);
        // What/How/Why (SCR-20261226-19, MED-110): Clearly label local pixel preview vs live :8080 proxy verdict.
        var isLiveProxy = httpStatus.Contains("127.0.0.1:8080", StringComparison.Ordinal);
        var prefix = isLiveProxy ? "תצוגה מקדימה מקומית לאחר מעבר בפרוקסי" : "תצוגה מקדימה מקומית (ללא אינפרנס AI)";
        var verdict = skinPct >= thresholdPct
            ? $"⚠️ {prefix} — חשוד לצניעות (עור {skinPct}% >= סף {thresholdPct}%)"
            : $"✅ {prefix} — נקי היוריסטית (עור {skinPct}% < סף {thresholdPct}%)";

        return new ImageAnalysisResult(label, w, h, rawLen, skinPct, thresholdPct, verdict, httpStatus, Math.Round(latencyMs, 2), preview);
    }

    private static double ComputeSkinThresholdPercent(int intensity)
    {
        // Canonical curve aligned with HalachicModestyProfile / PixelHeuristicsEngine (k^0.90: 45% -> 8%).
        var k = Math.Clamp(intensity, 0, 100) / 100.0;
        var kp = Math.Pow(k, 0.90);
        return Math.Round((0.45 - 0.37 * kp) * 100.0, 1);
    }

    // ── Live Internet Search Probe Through Proxy :8080 ──

    public async Task<WebSearchResult> RunLiveWebSearchViaProxyAsync(string engine, string query, CancellationToken ct = default)
    {
        var enc = Uri.EscapeDataString(query.Trim());
        var url = engine switch
        {
            "Wikipedia" => $"https://he.wikipedia.org/w/index.php?search={enc}",
            "Google" => $"https://www.google.com/search?q={enc}",
            "DirectURL" => query.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? query : $"https://{query}",
            _ => $"https://html.duckduckgo.com/html/?q={enc}"
        };

        var sw = Stopwatch.StartNew();
        try
        {
            using var resp = await _proxyHttp.GetAsync(url, ct).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            sw.Stop();
            var code = (int)resp.StatusCode;
            // What/How/Why (SCR-20261226-23, LOW-48): Require explicit HTTP 403, block header, or block-page marker instead of naive "Magen" substring.
            var magenBlocked = code == 403 ||
                               resp.Headers.Contains("X-Magen-Blocked") ||
                               (body.Contains("magen-block-page", StringComparison.OrdinalIgnoreCase) && body.Contains("נחסם", StringComparison.Ordinal));
            var verdict = magenBlocked ? "⛔ BLOCKED BY MAGEN" : (resp.IsSuccessStatusCode ? "✅ ALLOWED & INSPECTED" : $"⚠️ HTTP {code}");
            var plain = Regex.Replace(body, "<[^>]+>", " ");
            plain = Regex.Replace(plain, @"\s+", " ").Trim();
            if (plain.Length > 260) plain = plain[..260] + "...";
            return new WebSearchResult(engine, query, url, $"HTTP {code}", verdict, Encoding.UTF8.GetByteCount(body), Math.Round(sw.Elapsed.TotalMilliseconds, 2), plain);
        }
        catch (Exception ex)
        {
            sw.Stop();
            var blocked = ex.Message.Contains("403", StringComparison.OrdinalIgnoreCase) || ex.Message.Contains("Forbidden", StringComparison.OrdinalIgnoreCase);
            return new WebSearchResult(engine, query, url, "ERROR",
                blocked ? "⛔ BLOCKED BY MAGEN PROXY (403)" : "⚠️ CONNECTION ERROR",
                0, Math.Round(sw.Elapsed.TotalMilliseconds, 2), ex.Message);
        }
    }

    // ── Automated 12-Check Live VM Verification Suite ──

    public async Task<List<SuiteCheckRow>> Run12CheckSuiteAsync(CancellationToken ct = default)
    {
        var list = new List<SuiteCheckRow>(12);

        // 1. MagenCore service
        var sw = Stopwatch.StartNew();
        var coreStatus = GetServiceStatus("MagenCore");
        sw.Stop();
        list.Add(new(1, "שירות MagenCore", coreStatus == "Running" ? "PASS" : "FAIL", coreStatus, Math.Round(sw.Elapsed.TotalMilliseconds, 1)));

        // 2. MagenWatchdog service
        sw.Restart();
        var wdStatus = GetServiceStatus("MagenWatchdog");
        sw.Stop();
        list.Add(new(2, "שירות MagenWatchdog", wdStatus == "Running" ? "PASS" : "WARN", wdStatus, Math.Round(sw.Elapsed.TotalMilliseconds, 1)));

        // 3. Magen.AI.Worker process
        sw.Restart();
        var workers = Process.GetProcessesByName("Magen.AI.Worker");
        var workerCount = workers.Length;
        foreach (var p in workers) p.Dispose();
        sw.Stop();
        list.Add(new(3, "מנוע AI מבודד (Magen.AI.Worker)", workerCount > 0 ? "PASS" : "WARN", $"תהליכים פעילים: {workerCount}", Math.Round(sw.Elapsed.TotalMilliseconds, 1)));

        // 4. Visual C++ x64 runtime
        sw.Restart();
        var sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        var vcOk = File.Exists(Path.Combine(sys32, "vcruntime140_1.dll")) && File.Exists(Path.Combine(sys32, "msvcp140.dll"));
        sw.Stop();
        list.Add(new(4, "ספריית Visual C++ x64", vcOk ? "PASS" : "FAIL", vcOk ? "vcruntime140_1.dll + msvcp140.dll תקינים" : "חסר VC++ x64", Math.Round(sw.Elapsed.TotalMilliseconds, 1)));

        // 5. Magen Root CA
        sw.Restart();
        var caOk = IsRootCaInstalled();
        sw.Stop();
        list.Add(new(5, "תעודת שורש Magen Local Filtering CA", caOk ? "PASS" : "FAIL", caOk ? "מותקנת ב-LocalMachine\\Root" : "לא נמצאה ב-LocalMachine\\Root", Math.Round(sw.Elapsed.TotalMilliseconds, 1)));

        // 6. Loopback API :8099
        var apiSt = await CallLoopbackApiAsync(HttpMethod.Get, "/api/status", null, false, ct).ConfigureAwait(false);
        var apiHealthy = apiSt.Ok && apiSt.Body.Contains("Healthy", StringComparison.OrdinalIgnoreCase);
        list.Add(new(6, "ממשק בקרה מקומי (:8099)", apiHealthy ? "PASS" : "FAIL", apiHealthy ? $"Healthy ({apiSt.LatencyMs:F1} ms)" : $"HTTP {apiSt.StatusCode}", apiSt.LatencyMs));

        // 7. Unauthenticated PUT /api/config rejected
        sw.Restart();
        var unauthOk = false;
        var unauthDetail = "";
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Put, $"http://127.0.0.1:{LoopbackApiPort}/api/config");
            req.Content = new StringContent("{\"intensity\":0}", Encoding.UTF8, "application/json");
            using var resp = await _loopbackHttp.SendAsync(req, ct).ConfigureAwait(false);
            var code = (int)resp.StatusCode;
            unauthOk = code is 401 or 403;
            unauthDetail = $"נדחה כנדרש (HTTP {code})";
        }
        catch (Exception ex) { unauthDetail = ex.Message; }
        sw.Stop();
        list.Add(new(7, "חסימת שינוי לא מאומת (401/403)", unauthOk ? "PASS" : "FAIL", unauthDetail, Math.Round(sw.Elapsed.TotalMilliseconds, 1)));

        // 8. Multi-User System Proxy active
        sw.Restart();
        var proxies = ReadAllUserProxies();
        var activeUsers = proxies.Count(p => p.Enabled && p.ProxyServer.Contains($"127.0.0.1:{MitmProxyPort}", StringComparison.OrdinalIgnoreCase));
        sw.Stop();
        list.Add(new(8, "פרוקסי מערכת למשתמשים (127.0.0.1:8080)", activeUsers > 0 ? "PASS" : "FAIL", $"משתמשים מוגנים: {activeUsers}/{proxies.Count}", Math.Round(sw.Elapsed.TotalMilliseconds, 1)));

        // 9. Live DNS Sinkhole blocks pornhub.com
        var dnsBlk = await ProbeDnsSinkholeAsync("pornhub.com", "793K", ct).ConfigureAwait(false);
        list.Add(new(9, "חסימת DNS חי (pornhub.com ב-:53353)", dnsBlk.Verdict.Contains("BLOCKED") ? "PASS" : "FAIL", $"{dnsBlk.Verdict} / {dnsBlk.Rcode} ({dnsBlk.LatencyMs} ms)", dnsBlk.LatencyMs));

        // 10. Live DNS Sinkhole allows example.com
        var dnsOk = await ProbeDnsSinkholeAsync("example.com", "נקי", ct).ConfigureAwait(false);
        list.Add(new(10, "התרת DNS חי (example.com ב-:53353)", dnsOk.Verdict.Contains("ALLOWED") ? "PASS" : "WARN", $"{dnsOk.Verdict} -> {dnsOk.ResolvedIp} ({dnsOk.LatencyMs} ms)", dnsOk.LatencyMs));

        // 11. Live MITM Proxy blocks CONNECT pornhub.com:443
        var proxyBlk = await ProbeProxyConnectAsync("pornhub.com", 443, ct).ConfigureAwait(false);
        list.Add(new(11, "חסימת MITM Proxy חי (CONNECT pornhub.com)", proxyBlk.HttpStatus == 403 ? "PASS" : "FAIL", $"{proxyBlk.StatusLine} ({proxyBlk.LatencyMs} ms)", proxyBlk.LatencyMs));

        // 12. Signed assets & HMAC audit chain
        var chain = await CallLoopbackApiAsync(HttpMethod.Get, "/api/audit/chain?n=5", null, false, ct).ConfigureAwait(false);
        // What/How/Why (SCR-20261226-23, INFO-14): Check signed assets, .pub/.sig sidecars, Magen.App.exe, and HMAC audit chain.
        var assetsExist = File.Exists(Path.Combine(DefaultInstallDir, "models", "dictionary_v2.mdic")) &&
                          File.Exists(Path.Combine(DefaultInstallDir, "models", "magen-dict-signing.pub")) &&
                          File.Exists(Path.Combine(DefaultInstallDir, "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz")) &&
                          File.Exists(Path.Combine(DefaultInstallDir, "artifacts", "modesty-calibration-0-100.json")) &&
                          File.Exists(Path.Combine(DefaultInstallDir, "Magen.App.exe"));
        // What/How/Why (SCR-20261226-19, MED-115): Parse valid JSON flag safely instead of fragile whitespace-sensitive string match.
        var chainValid = false;
        if (chain.Ok)
        {
            try
            {
                using var doc = JsonDocument.Parse(chain.Body);
                chainValid = doc.RootElement.TryGetProperty("valid", out var v) && v.ValueKind == JsonValueKind.True;
            }
            catch { chainValid = false; }
        }
        list.Add(new(12, "נכסים חתומים + Magen.App.exe + שרשרת HMAC", assetsExist && chainValid ? "PASS" : "WARN",
            $"Assets={assetsExist}, AuditChainValid={chainValid}", chain.LatencyMs));

        return list;
    }

    // ── Controlled Speed Benchmarks ──

    public async Task<List<BenchmarkRow>> RunSpeedBenchmarksAsync(int iterations, CancellationToken ct = default)
    {
        var count = Math.Clamp(iterations, 3, 15);
        var rows = new List<BenchmarkRow>();

        rows.Add(await MeasureAsync("Loopback API GET /api/status (:8099)", count, async () =>
        {
            var r = await CallLoopbackApiAsync(HttpMethod.Get, "/api/status", null, false, ct).ConfigureAwait(false);
            return r.Ok;
        }).ConfigureAwait(false));

        rows.Add(await MeasureAsync("DNS Sinkhole — דומיין חסום (pornhub.com :53353)", count, async () =>
        {
            var r = await ProbeDnsSinkholeAsync("pornhub.com", "bench", ct).ConfigureAwait(false);
            return r.Verdict.Contains("BLOCKED");
        }).ConfigureAwait(false));

        rows.Add(await MeasureAsync("DNS Sinkhole — דומיין תקין (example.com :53353)", count, async () =>
        {
            var r = await ProbeDnsSinkholeAsync("example.com", "bench", ct).ConfigureAwait(false);
            return r.Verdict.Contains("ALLOWED");
        }).ConfigureAwait(false));

        rows.Add(await MeasureAsync("MITM Proxy Pre-Connect Block (pornhub.com :8080)", count, async () =>
        {
            var r = await ProbeProxyConnectAsync("pornhub.com", 443, ct).ConfigureAwait(false);
            return r.HttpStatus == 403;
        }).ConfigureAwait(false));

        rows.Add(await MeasureAsync("סריקת מאגר 793K DNS (GZip Streaming)", Math.Min(count, 3), async () =>
        {
            var hits = await SearchDns793kAsync("pornhub", 5, ct).ConfigureAwait(false);
            return hits.Count > 0;
        }).ConfigureAwait(false));

        return rows;
    }

    private static async Task<BenchmarkRow> MeasureAsync(string name, int iterations, Func<Task<bool>> action)
    {
        var samples = new List<double>(iterations);
        var okCount = 0;
        for (var i = 0; i < iterations; i++)
        {
            var sw = Stopwatch.StartNew();
            var ok = await action().ConfigureAwait(false);
            sw.Stop();
            samples.Add(Math.Round(sw.Elapsed.TotalMilliseconds, 2));
            if (ok) okCount++;
        }
        samples.Sort();
        var min = samples[0];
        var max = samples[^1];
        var p50 = samples[samples.Count / 2];
        var p95 = samples[(int)Math.Min(samples.Count - 1, Math.Ceiling(samples.Count * 0.95) - 1)];
        return new BenchmarkRow(name, iterations, min, p50, p95, max, $"{okCount}/{iterations} OK");
    }

    // ── 793K DNS Database Streaming Search & Hebrew Category Decoder ──

    public Task<List<DnsDbSearchRow>> SearchDns793kAsync(string query, int maxResults = 150, CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var results = new List<DnsDbSearchRow>();
            var q = (query ?? string.Empty).Trim().ToLowerInvariant();
            if (q.Length == 0) return results;

            var dbPath = FindDnsDatabasePath();
            if (dbPath is null) return results;

            using var fs = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var gz = new GZipStream(fs, CompressionMode.Decompress);
            using var sr = new StreamReader(gz, Encoding.UTF8);

            while (!ct.IsCancellationRequested && sr.ReadLine() is { } line)
            {
                if (line.Length == 0 || line[0] == '#') continue;
                var tab = line.IndexOf('\t');
                var domain = tab > 0 ? line[..tab] : line;
                if (!domain.Contains(q, StringComparison.OrdinalIgnoreCase))
                    continue;

                var maskStr = tab > 0 && tab + 1 < line.Length ? line[(tab + 1)..].Trim() : "0";
                _ = ushort.TryParse(maskStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out var mask);
                results.Add(new DnsDbSearchRow(domain, maskStr, DecodeDnsCategoryMask(mask)));
                if (results.Count >= maxResults)
                    break;
            }
            return results;
        }, ct);
    }

    private static string? FindDnsDatabasePath()
    {
        var candidates = new[]
        {
            Path.Combine(DefaultInstallDir, "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz"),
            Path.Combine(AppContext.BaseDirectory, "magen-runtime", "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "magen-runtime", "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz")),
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    // SCR-20261222-09 (HIGH-82): 1-to-1 parity with Magen.Shared.DnsCategory (bits 0x0001..0x8000).
    internal static string DecodeDnsCategoryMask(ushort mask)
    {
        if (mask == 0) return "כללי";
        var labels = new List<string>();
        if ((mask & 0x0001) != 0) labels.Add("חיוני/ממשלה/רפואה (IlEssential)");
        if ((mask & 0x0002) != 0) labels.Add("תורה וחינוך (TorahEdu)");
        if ((mask & 0x0004) != 0) labels.Add("מסחר ושירותים בישראל (IlCommerceServices)");
        if ((mask & 0x0008) != 0) labels.Add("גלובלי נקי (GlobalClean)");
        if ((mask & 0x0010) != 0) labels.Add("תוכן למבוגרים/פורנו (Adult)");
        if ((mask & 0x0020) != 0) labels.Add("פישינג/נוזקות (MalwarePhishing)");
        if ((mask & 0x0040) != 0) labels.Add("עקיפת סינון/VPN/DoH (DohVpnBypass)");
        if ((mask & 0x0080) != 0) labels.Add("הימורים (Gambling)");
        if ((mask & 0x0100) != 0) labels.Add("פיראטיות/Warez (PiracyWarez)");
        if ((mask & 0x0200) != 0) labels.Add("פרסומות/מעקב (AdsTrackers)");
        if ((mask & 0x0400) != 0) labels.Add("רשתות חברתיות (SocialMedia)");
        if ((mask & 0x0800) != 0) labels.Add("וידאו קצר (ShortFormVideo)");
        if ((mask & 0x1000) != 0) labels.Add("היכרויות/צ׳אט (DatingChat)");
        if ((mask & 0x2000) != 0) labels.Add("סמים ואלימות (DrugsViolence)");
        if ((mask & 0x4000) != 0) labels.Add("DNS דינמי/קיצור קישורים (DynDnsShortener)");
        if ((mask & 0x8000) != 0) labels.Add("דו-שימושי — דורש בדיקת עומק (DualUseRequireDeepInspect)");
        return labels.Count > 0 ? string.Join(" | ", labels) : $"ביטמסק 0x{mask:X4}";
    }

    // ── Network, Multi-User Proxy, Ports, Processes & Live Logs ──

    public static List<UserProxyRow> ReadAllUserProxies()
    {
        var rows = new List<UserProxyRow>();
        const string sub = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        try
        {
            using var hkcu = Registry.CurrentUser.OpenSubKey(sub, false);
            if (hkcu is not null)
            {
                rows.Add(new UserProxyRow(
                    "HKCU (המשתמש הנוכחי)",
                    hkcu.GetValue("ProxyEnable") is int e && e != 0,
                    hkcu.GetValue("ProxyServer") as string ?? "",
                    hkcu.GetValue("ProxyOverride") as string ?? ""));
            }
        }
        catch { }

        try
        {
            // What/How/Why (SCR-20261226-23, LOW-49): Deduplicate current user SID against HKCU when enumerating HKEY_USERS.
            string? currentSid = null;
            try { currentSid = WindowsIdentity.GetCurrent().User?.Value; } catch { }
            foreach (var sid in Registry.Users.GetSubKeyNames())
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
                    sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(currentSid) && sid.Equals(currentSid, StringComparison.OrdinalIgnoreCase)))
                    continue;
                try
                {
                    using var k = Registry.Users.OpenSubKey($@"{sid}\{sub}", false);
                    if (k is null) continue;
                    rows.Add(new UserProxyRow(
                        $"HKU\\{sid}",
                        k.GetValue("ProxyEnable") is int e && e != 0,
                        k.GetValue("ProxyServer") as string ?? "",
                        k.GetValue("ProxyOverride") as string ?? ""));
                }
                catch { }
            }
        }
        catch { }

        return rows;
    }

    public static int EnableProxyAllUsers()
    {
        const string sub = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        var srv = $"127.0.0.1:{MitmProxyPort}";
        const string ovr = "<local>;127.0.0.1;localhost;[::1]";
        var count = 0;

        void Apply(RegistryKey? key)
        {
            if (key is null) return;
            key.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
            key.SetValue("ProxyServer", srv, RegistryValueKind.String);
            key.SetValue("ProxyOverride", ovr, RegistryValueKind.String);
            count++;
        }

        try { using var k = Registry.CurrentUser.CreateSubKey(sub, true); Apply(k); } catch { }
        try
        {
            string? currentSid = null;
            try { currentSid = WindowsIdentity.GetCurrent().User?.Value; } catch { }
            foreach (var sid in Registry.Users.GetSubKeyNames())
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
                    sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(currentSid) && sid.Equals(currentSid, StringComparison.OrdinalIgnoreCase)))
                    continue;
                try { using var k = Registry.Users.CreateSubKey($@"{sid}\{sub}", true); Apply(k); } catch { }
            }
        }
        catch { }

        NotifyWinInetChanged();
        return count;
    }

    public static int DisableProxyAllUsers()
    {
        const string sub = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        var count = 0;

        void Clear(RegistryKey? key)
        {
            if (key is null) return;
            key.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
            key.DeleteValue("ProxyServer", false);
            count++;
        }

        try { using var k = Registry.CurrentUser.OpenSubKey(sub, true); Clear(k); } catch { }
        try
        {
            string? currentSid = null;
            try { currentSid = WindowsIdentity.GetCurrent().User?.Value; } catch { }
            foreach (var sid in Registry.Users.GetSubKeyNames())
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
                    sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(currentSid) && sid.Equals(currentSid, StringComparison.OrdinalIgnoreCase)))
                    continue;
                try { using var k = Registry.Users.OpenSubKey($@"{sid}\{sub}", true); Clear(k); } catch { }
            }
        }
        catch { }

        NotifyWinInetChanged();
        return count;
    }

    public static List<PortStatusRow> ReadMagenPorts()
    {
        var ip = IPGlobalProperties.GetIPGlobalProperties();
        var tcpListeners = ip.GetActiveTcpListeners();
        var udpListeners = ip.GetActiveUdpListeners();
        var tcpConns = ip.GetActiveTcpConnections();

        var dnsListening = udpListeners.Any(e => e.Port == DnsSinkholePort);
        var mitmListening = tcpListeners.Any(e => e.Port == MitmProxyPort);
        var apiListening = tcpListeners.Any(e => e.Port == LoopbackApiPort);

        var mitmConns = tcpConns.Count(c => c.LocalEndPoint.Port == MitmProxyPort || c.RemoteEndPoint.Port == MitmProxyPort);
        var apiConns = tcpConns.Count(c => c.LocalEndPoint.Port == LoopbackApiPort || c.RemoteEndPoint.Port == LoopbackApiPort);

        return new List<PortStatusRow>
        {
            new("DNS Sinkhole (L1)", "UDP", DnsSinkholePort, dnsListening ? "🟢 LISTENING" : "🔴 CLOSED", 0),
            new("MITM Filtering Proxy (L2–L4)", "TCP", MitmProxyPort, mitmListening ? "🟢 LISTENING" : "🔴 CLOSED", mitmConns),
            new("Loopback Control API", "TCP", LoopbackApiPort, apiListening ? "🟢 LISTENING" : "🔴 CLOSED", apiConns),
        };
    }

    public static List<ProcessTelemetryRow> ReadMagenProcesses()
    {
        var names = new[] { "Magen.Core", "Magen.Watchdog", "Magen.AI.Worker", "Magen.App", "Magen.AdminQA" };
        var rows = new List<ProcessTelemetryRow>();
        foreach (var n in names)
        {
            foreach (var p in Process.GetProcessesByName(n))
            {
                try
                {
                    rows.Add(new ProcessTelemetryRow(
                        p.ProcessName,
                        p.Id,
                        Math.Round(p.WorkingSet64 / (1024.0 * 1024.0), 1),
                        Math.Round(p.PrivateMemorySize64 / (1024.0 * 1024.0), 1),
                        p.Threads.Count,
                        p.HandleCount,
                        // What/How/Why (SCR-20261226-23, INFO-15): Format TotalHours without modulo-24 wraparound.
                        $"{(int)p.TotalProcessorTime.TotalHours:D2}:{p.TotalProcessorTime.Minutes:D2}:{p.TotalProcessorTime.Seconds:D2}.{p.TotalProcessorTime.Milliseconds / 100}"));
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        return rows;
    }

    public async Task<List<UnifiedLogRow>> CollectLiveLogsAsync(string filterText, bool deepMode, CancellationToken ct = default)
    {
        var rows = new List<UnifiedLogRow>();

        // 1. Core file log (magen-core.log) — seek directly to last 64 KiB tail (MED-105).
        var coreLog = Path.Combine(ProgramDataDir, "logs", "magen-core.log");
        if (File.Exists(coreLog))
        {
            try
            {
                const long maxTailBytes = 65_536;
                using var fs = new FileStream(coreLog, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                bool truncated = false;
                if (fs.Length > maxTailBytes)
                {
                    fs.Seek(-maxTailBytes, SeekOrigin.End);
                    truncated = true;
                }
                using var sr = new StreamReader(fs, Encoding.UTF8);
                if (truncated) _ = await sr.ReadLineAsync(ct).ConfigureAwait(false);
                var maxFileLines = deepMode ? 120 : 40;
                var q = new Queue<string>(maxFileLines + 2);
                while (await sr.ReadLineAsync(ct).ConfigureAwait(false) is { } line)
                {
                    q.Enqueue(line);
                    if (q.Count > maxFileLines) q.Dequeue();
                }
                foreach (var l in q.Reverse())
                {
                    var lvl = l.Contains("[ERR]") || l.Contains("[CRT]") ? "ERR" : (l.Contains("[WRN]") ? "WRN" : "INF");
                    rows.Add(new UnifiedLogRow(ExtractBracketTime(l), "MagenCore.log", lvl, l));
                }
            }
            catch { }
        }

        // 2. Recent Blocks from API
        var rec = await CallLoopbackApiAsync(HttpMethod.Get, $"/api/audit/recent?n={(deepMode ? 80 : 25)}", null, false, ct).ConfigureAwait(false);
        if (rec.Ok)
        {
            try
            {
                using var doc = JsonDocument.Parse(rec.Body);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in doc.RootElement.EnumerateArray())
                    {
                        var ts = el.TryGetProperty("timestamp", out var t) ? t.GetString() ?? "" : "";
                        var host = el.TryGetProperty("host", out var h) ? h.GetString() ?? "" : "";
                        var dir = el.TryGetProperty("directive", out var d) ? d.GetString() ?? "" : "";
                        var rsn = el.TryGetProperty("reason", out var r) ? r.GetString() ?? "" : "";
                        rows.Add(new UnifiedLogRow(ShortIso(ts), "BlockLog", "BLK", $"{host} -> {dir} ({rsn})"));
                    }
                }
            }
            catch { }
        }

        // 3. Windows Event Log (MagenCore / MagenWatchdog / .NET Runtime) in Deep Mode
        if (deepMode)
        {
            await Task.Run(() =>
            {
                try
                {
                    using var evLog = new EventLog("Application");
                    var total = evLog.Entries.Count;
                    var scanned = 0;
                    for (var i = total - 1; i >= 0 && scanned < 400 && rows.Count < 260; i--, scanned++)
                    {
                        var entry = evLog.Entries[i];
                        var src = entry.Source ?? "";
                        if (!src.Contains("Magen", StringComparison.OrdinalIgnoreCase) &&
                            !(src.Equals(".NET Runtime", StringComparison.OrdinalIgnoreCase) && entry.Message.Contains("Magen", StringComparison.OrdinalIgnoreCase)))
                            continue;

                        var msg = entry.Message.Replace('\r', ' ').Replace('\n', ' ');
                        if (msg.Length > 260) msg = msg[..260] + "...";
                        rows.Add(new UnifiedLogRow(
                            entry.TimeGenerated.ToString("HH:mm:ss"),
                            "EventLog:" + src,
                            entry.EntryType.ToString(),
                            msg));
                    }
                }
                catch { }
            }, ct).ConfigureAwait(false);
        }

        if (!string.IsNullOrWhiteSpace(filterText))
        {
            var f = filterText.Trim();
            rows = rows.Where(r =>
                r.Message.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                r.Source.Contains(f, StringComparison.OrdinalIgnoreCase) ||
                r.Level.Contains(f, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        return rows;
    }

    public static string GetInterceptionModeFromDisk()
    {
        try
        {
            var path = Path.Combine(DefaultInstallDir, "appsettings.json");
            if (!File.Exists(path)) return "לא נמצא appsettings.json";
            using var doc = JsonDocument.Parse(File.ReadAllText(path, Encoding.UTF8));
            if (doc.RootElement.TryGetProperty("Interception", out var ic) &&
                ic.TryGetProperty("Mode", out var m))
                return m.GetString() ?? "WfpAndSystemProxy";
        }
        catch { }
        return "WfpAndSystemProxy";
    }

    private static readonly HashSet<string> AllowedInterceptionModes = new(StringComparer.Ordinal)
    {
        "WfpAndSystemProxy", "Auto", "WinDivert"
    };

    public static bool SetInterceptionModeOnDisk(string mode)
    {
        // SCR-20261222-09 (RED-10): Strict allowlist + structured JsonNode update (no blind Regex.Replace).
        if (string.IsNullOrWhiteSpace(mode) || !AllowedInterceptionModes.Contains(mode))
            return false;
        var path = Path.Combine(DefaultInstallDir, "appsettings.json");
        if (!File.Exists(path)) return false;
        var text = File.ReadAllText(path, Encoding.UTF8);
        var root = System.Text.Json.Nodes.JsonNode.Parse(text)?.AsObject();
        if (root is null) return false;
        var ic = root["Interception"]?.AsObject() ?? new System.Text.Json.Nodes.JsonObject();
        ic["Mode"] = mode;
        root["Interception"] = ic;
        var tmpPath = path + ".tmp";
        var updatedJson = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(tmpPath, updatedJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tmpPath, path, overwrite: true);
        return true;
    }

    public static async Task<string> FlushDnsCacheAsync(CancellationToken ct = default)
    {
        var r = await RunProcessAsync("ipconfig.exe", "/flushdns", null, 10_000, ct).ConfigureAwait(false);
        return r.ExitCode == 0 ? "✅ מטמון DNS נוקה (ipconfig /flushdns)." : r.Output;
    }

    public static string ClearVerdictCacheDir()
    {
        var dir = Path.Combine(ProgramDataDir, "verdict-store");
        if (!Directory.Exists(dir)) return "תיקיית verdict-store לא קיימת.";
        try
        {
            var removed = 0;
            foreach (var file in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
            {
                try { File.Delete(file); removed++; } catch { }
            }
            return $"נוקו {removed} קבצי מטמון מ-{dir}.";
        }
        catch (Exception ex)
        {
            return $"לא ניתן לנקות את תיקיית המטמון ({ex.Message}).";
        }
    }

    internal static int CountRunningProcesses(params string[] names)
    {
        var count = 0;
        foreach (var name in names)
        {
            var procs = Process.GetProcessesByName(name);
            try
            {
                count += procs.Length;
            }
            finally
            {
                foreach (var p in procs) p.Dispose();
            }
        }
        return count;
    }

    public static string GetServiceStatus(string serviceName)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            return sc.Status.ToString();
        }
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception w32 && w32.NativeErrorCode == 1060)
        {
            // What/How/Why (SCR-20261226-23, INFO-15): Distinguish missing service (ERROR_SERVICE_DOES_NOT_EXIST=1060) from access/runtime faults.
            return "NotInstalled";
        }
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception w32 && w32.NativeErrorCode == 5)
        {
            return "AccessDenied";
        }
        catch (UnauthorizedAccessException)
        {
            return "AccessDenied";
        }
        catch
        {
            return "Error";
        }
    }

    public static bool IsRootCaInstalled()
    {
        try
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            foreach (var c in store.Certificates)
            {
                if (c.Subject.Contains("Magen Local Filtering CA", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        catch { }
        return false;
    }

    // ── Helpers ──

    internal static (byte[] Packet, ushort TxId) BuildDnsAQuery(string host)
    {
        var normalized = NormalizeProbeHost(host)
            ?? throw new ArgumentException("Invalid DNS hostname (empty, IDN failure, control chars, or label > 63 bytes).", nameof(host));
        var labels = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var nameLen = 1 + labels.Sum(l => 1 + l.Length);
        var buf = new byte[12 + nameLen + 4];
        Span<byte> txBytes = stackalloc byte[2];
        RandomNumberGenerator.Fill(txBytes);
        var txId = BinaryPrimitives.ReadUInt16BigEndian(txBytes);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), txId);
        buf[2] = 0x01; // RD=1
        buf[5] = 0x01; // QDCOUNT=1
        var pos = 12;
        foreach (var label in labels)
        {
            buf[pos++] = checked((byte)label.Length);
            foreach (var ch in label) buf[pos++] = (byte)ch;
        }
        buf[pos++] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), 1); // A
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos + 2, 2), 1); // IN
        return (buf, txId);
    }

    private static (string RcodeName, int RcodeNum, List<string> Ips) ParseDnsAResponse(byte[] resp, ushort expectedTxId)
    {
        var ips = new List<string>();
        if (resp.Length < 12) return ("SHORT", -1, ips);
        if (BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(0, 2)) != expectedTxId) return ("TXID_MISMATCH", -1, ips);

        var rcode = resp[3] & 0x0F;
        var rcodeName = rcode switch { 0 => "NOERROR", 2 => "SERVFAIL", 3 => "NXDOMAIN", 5 => "REFUSED", _ => $"RCODE_{rcode}" };
        var qd = BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(4, 2));
        var an = BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(6, 2));
        var pos = 12;
        for (var q = 0; q < qd; q++)
        {
            if (!SkipName(resp, ref pos) || pos + 4 > resp.Length) return (rcodeName, rcode, ips);
            pos += 4;
        }
        for (var a = 0; a < an; a++)
        {
            if (!SkipName(resp, ref pos) || pos + 10 > resp.Length) break;
            var rType = BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(pos, 2));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(pos + 8, 2));
            pos += 10;
            if (pos + rdLen > resp.Length) break;
            if (rType == 1 && rdLen == 4) ips.Add(new IPAddress(resp.AsSpan(pos, 4)).ToString());
            else if (rType == 28 && rdLen == 16) ips.Add(new IPAddress(resp.AsSpan(pos, 16)).ToString());
            pos += rdLen;
        }
        return (rcodeName, rcode, ips);
    }

    private static bool SkipName(byte[] msg, ref int pos)
    {
        var guard = 0;
        while (pos < msg.Length && guard++ < 128)
        {
            var len = msg[pos];
            if (len == 0) { pos++; return true; }
            if ((len & 0xC0) == 0xC0) { pos += 2; return pos <= msg.Length; }
            pos += 1 + len;
        }
        return false;
    }

    private static async Task<(int ExitCode, string Output)> RunProcessAsync(
        string exe, string args, string? stdinContent, int timeoutMs, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exe, args)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdinContent is not null,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start {exe}");
        if (stdinContent is not null)
        {
            await proc.StandardInput.WriteAsync(stdinContent).ConfigureAwait(false);
            await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
            proc.StandardInput.Close();
        }
        // What/How/Why (SCR-20261226-19, MED-111): Bind stdout/stderr reads to tCts.Token so timed-out
        // child processes inheriting open pipes can never deadlock RunProcessAsync indefinitely.
        using var tCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        tCts.CancelAfter(timeoutMs);
        var outTask = proc.StandardOutput.ReadToEndAsync(tCts.Token);
        var errTask = proc.StandardError.ReadToEndAsync(tCts.Token);
        try { await proc.WaitForExitAsync(tCts.Token).ConfigureAwait(false); }
        catch { try { proc.Kill(true); } catch { } }

        var stdOut = await outTask.ConfigureAwait(false);
        var stdErr = await errTask.ConfigureAwait(false);
        return (proc.HasExited ? proc.ExitCode : -1, (stdOut + "\n" + stdErr).Trim());
    }

    private static void CopyDirectoryRecursive(string sourceDir, string destDir)
    {
        Directory.CreateDirectory(destDir);
        foreach (var file in Directory.GetFiles(sourceDir))
        {
            File.Copy(file, Path.Combine(destDir, Path.GetFileName(file)), overwrite: true);
        }
        foreach (var sub in Directory.GetDirectories(sourceDir))
        {
            CopyDirectoryRecursive(sub, Path.Combine(destDir, Path.GetFileName(sub)));
        }
    }

    private static string ExtractBracketTime(string line)
    {
        if (line.Length >= 22 && line[0] == '[')
        {
            var end = line.IndexOf(']');
            if (end > 11) return line.Substring(12, Math.Min(8, end - 12));
        }
        return DateTime.Now.ToString("HH:mm:ss");
    }

    private static string ShortIso(string iso)
        => DateTimeOffset.TryParse(iso, out var dto) ? dto.ToLocalTime().ToString("HH:mm:ss") : iso;

    public static void NotifyWinInetChanged()
    {
        _ = InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        _ = InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        _ = SendMessageTimeoutW(HwndBroadcast, WmSettingChange, UIntPtr.Zero, "Internet Settings", SmtoAbortIfHung, 1000, out _);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int CbData;
        public IntPtr PbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static byte[]? DpapiProtectCurrentUser(byte[] plain)
    {
        if (plain.Length == 0) return Array.Empty<byte>();
        var inPtr = Marshal.AllocHGlobal(plain.Length);
        try
        {
            Marshal.Copy(plain, 0, inPtr, plain.Length);
            var inBlob = new DataBlob { CbData = plain.Length, PbData = inPtr };
            if (!CryptProtectData(ref inBlob, "Magen-QA-Lab", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, out var outBlob))
                return null;
            try
            {
                var result = new byte[outBlob.CbData];
                Marshal.Copy(outBlob.PbData, result, 0, outBlob.CbData);
                return result;
            }
            finally
            {
                if (outBlob.PbData != IntPtr.Zero) LocalFree(outBlob.PbData);
            }
        }
        finally
        {
            // SCR-20261222-09 (RED-8): Zero unmanaged plaintext buffer prior to freeing.
            ZeroUnmanagedBuffer(inPtr, plain.Length);
            Marshal.FreeHGlobal(inPtr);
        }
    }

    private static byte[]? DpapiUnprotectCurrentUser(byte[] cipher)
    {
        if (cipher.Length == 0) return Array.Empty<byte>();
        var inPtr = Marshal.AllocHGlobal(cipher.Length);
        try
        {
            Marshal.Copy(cipher, 0, inPtr, cipher.Length);
            var inBlob = new DataBlob { CbData = cipher.Length, PbData = inPtr };
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, out var outBlob))
                return null;
            try
            {
                var result = new byte[outBlob.CbData];
                Marshal.Copy(outBlob.PbData, result, 0, outBlob.CbData);
                return result;
            }
            finally
            {
                if (outBlob.PbData != IntPtr.Zero)
                {
                    ZeroUnmanagedBuffer(outBlob.PbData, outBlob.CbData);
                    LocalFree(outBlob.PbData);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(inPtr);
        }
    }

    private static void ZeroUnmanagedBuffer(IntPtr ptr, int length)
    {
        if (ptr == IntPtr.Zero || length <= 0) return;
        for (int i = 0; i < length; i++) Marshal.WriteByte(ptr, i, 0);
    }

    public void Dispose()
    {
        _loopbackHttp.Dispose();
        _proxyHttp.Dispose();
    }
}
