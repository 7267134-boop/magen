namespace Magen.App;

using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

internal sealed record MagenStatusDto(
    string Status,
    string Version,
    string InterceptionMode,
    bool ConfigEncrypted,
    bool HasPassword,
    string RecoveryProtocol,
    bool AuditChainValid,
    int AuditChainCount,
    string? AuditChainError);

internal sealed record ResourceLimitsDto(
    int HistoryMb,
    int ScoreCacheMb,
    int WhitelistKb,
    int BlacklistKb,
    int DiskCacheMb);

internal sealed record UpdatePrefsDto(
    bool StrictZeroOutboundMode,
    bool AutoCheckVersionUpdates,
    bool AutoUpdateDnsDatabases,
    int DnsRefreshIntervalHours,
    bool AutoUpdateDictionariesAndModels,
    string? RecoveryPortalUrl);

internal sealed record DashboardConfigDto(
    int Intensity,
    ResourceLimitsDto Resources,
    string Failsafe,
    string[]? Whitelist,
    string[]? Blacklist,
    UpdatePrefsDto? Updates);

internal sealed record RecentBlockRow(
    string Timestamp,
    string Host,
    string Directive,
    string Reason);

internal sealed record AuditChainRow(
    long Sequence,
    string Timestamp,
    string Category,
    string EventName,
    string Detail);

internal sealed record AuthStatusDto(
    bool HasPassword,
    string? MaskedRecoveryEmail,
    bool IsLockedOut,
    int LockoutRemainingSeconds,
    bool RecoveryConfigured,
    bool ConfigEncrypted);

internal sealed record ApiCallResult(bool Ok, int StatusCode, string Body, bool RequiresUnlock = false, string? Error = null);

/// <summary>
/// Direct loopback client to MagenCore's LoopbackConfigApi (127.0.0.1:8099).
/// Always bypasses system proxy (UseProxy = false) so local control traffic never loops.
/// </summary>
internal sealed class MagenApiClient : IDisposable
{
    private static readonly string BaseUrl = "http://127.0.0.1:8099";
    private static readonly int RequestTimeoutSeconds = 5;
    private static readonly int InternetOptionSettingsChanged = 39;
    private static readonly int InternetOptionRefresh = 37;

    private static readonly Regex CsrfRegex = new(
        "name=\"magen-csrf\"\\s+content=\"([^\"]+)\"",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly HttpClient _http;
    private string? _csrfToken;
    private string? _unlockToken;
    private DateTimeOffset _unlockExpiresUtc = DateTimeOffset.MinValue;

    public MagenApiClient()
    {
        var handler = new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false
        };
        _http = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(RequestTimeoutSeconds)
        };
    }

    public bool IsUnlocked =>
        !string.IsNullOrEmpty(_unlockToken) && DateTimeOffset.UtcNow < _unlockExpiresUtc;

    public int UnlockRemainingSeconds =>
        IsUnlocked ? Math.Max(0, (int)(_unlockExpiresUtc - DateTimeOffset.UtcNow).TotalSeconds) : 0;

    public void LockSession()
    {
        _unlockToken = null;
        _unlockExpiresUtc = DateTimeOffset.MinValue;
    }

    public async Task<bool> RefreshCsrfTokenAsync(CancellationToken ct = default)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, BaseUrl + "/");
            req.Headers.ConnectionClose = true;
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return false;

            var html = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var match = CsrfRegex.Match(html);
            if (!match.Success)
                return false;

            _csrfToken = match.Groups[1].Value;
            return true;
        }
        catch
        {
            return false;
        }
    }

    public async Task<ApiCallResult> SendJsonAsync(
        HttpMethod method, string path, object? payload = null, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_csrfToken))
        {
            var gotToken = await RefreshCsrfTokenAsync(ct).ConfigureAwait(false);
            if (!gotToken)
                return new ApiCallResult(false, 0, string.Empty, Error: "שירות מגן אינו זמין בפורט 8099.");
        }

        var first = await SendOnceAsync(method, path, payload, ct).ConfigureAwait(false);
        if (first.StatusCode == 401)
        {
            // MagenCore likely restarted with a fresh per-boot token -> re-fetch once.
            if (await RefreshCsrfTokenAsync(ct).ConfigureAwait(false))
                return await SendOnceAsync(method, path, payload, ct).ConfigureAwait(false);
        }

        return first;
    }

    private async Task<ApiCallResult> SendOnceAsync(
        HttpMethod method, string path, object? payload, CancellationToken ct)
    {
        try
        {
            using var req = new HttpRequestMessage(method, BaseUrl + path);
            req.Headers.ConnectionClose = true;
            if (!string.IsNullOrEmpty(_csrfToken))
                req.Headers.TryAddWithoutValidation("X-Magen-Token", _csrfToken);
            if (IsUnlocked && !string.IsNullOrEmpty(_unlockToken))
                req.Headers.TryAddWithoutValidation("X-Magen-Unlock", _unlockToken);

            if (payload is not null)
            {
                var json = payload is string s ? s : JsonSerializer.Serialize(payload, JsonOpts);
                req.Content = new StringContent(json, Encoding.UTF8, "application/json");
            }

            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var code = (int)resp.StatusCode;

            if (resp.IsSuccessStatusCode)
                return new ApiCallResult(true, code, body);

            var requiresUnlock = false;
            string? errMsg = null;
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("requiresUnlock", out var ru) && ru.ValueKind == JsonValueKind.True)
                    requiresUnlock = true;
                if (doc.RootElement.TryGetProperty("error", out var er) && er.ValueKind == JsonValueKind.String)
                    errMsg = er.GetString();
            }
            catch
            {
                // Keep raw body fallback
            }

            return new ApiCallResult(false, code, body, requiresUnlock, errMsg ?? $"HTTP {code}");
        }
        catch (Exception ex)
        {
            return new ApiCallResult(false, 0, string.Empty, Error: ex.Message);
        }
    }

    public async Task<MagenStatusDto?> GetStatusAsync(CancellationToken ct = default)
    {
        var r = await SendJsonAsync(HttpMethod.Get, "/api/status", null, ct).ConfigureAwait(false);
        if (!r.Ok) return null;
        return JsonSerializer.Deserialize<MagenStatusDto>(r.Body, JsonOpts);
    }

    public async Task<DashboardConfigDto?> GetConfigAsync(CancellationToken ct = default)
    {
        var r = await SendJsonAsync(HttpMethod.Get, "/api/config", null, ct).ConfigureAwait(false);
        if (!r.Ok) return null;
        return JsonSerializer.Deserialize<DashboardConfigDto>(r.Body, JsonOpts);
    }

    public Task<ApiCallResult> SaveConfigAsync(DashboardConfigDto cfg, CancellationToken ct = default)
        => SendJsonAsync(HttpMethod.Put, "/api/config", cfg, ct);

    public async Task<ApiCallResult> UnlockAsync(string password, CancellationToken ct = default)
    {
        var r = await SendJsonAsync(HttpMethod.Post, "/api/auth/unlock", new { password }, ct).ConfigureAwait(false);
        if (r.Ok)
        {
            try
            {
                using var doc = JsonDocument.Parse(r.Body);
                if (doc.RootElement.TryGetProperty("unlockToken", out var tok))
                    _unlockToken = tok.GetString();
                var ttl = doc.RootElement.TryGetProperty("expiresInSeconds", out var exp) ? exp.GetInt32() : 300;
                _unlockExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(ttl);
            }
            catch
            {
                // Ignore parse glitch
            }
        }
        return r;
    }

    public async Task<AuthStatusDto?> GetAuthStatusAsync(CancellationToken ct = default)
    {
        var r = await SendJsonAsync(HttpMethod.Get, "/api/auth/status", null, ct).ConfigureAwait(false);
        if (!r.Ok) return null;
        return JsonSerializer.Deserialize<AuthStatusDto>(r.Body, JsonOpts);
    }

    public async Task<List<RecentBlockRow>> GetRecentBlocksAsync(int limit = 100, CancellationToken ct = default)
    {
        var rows = new List<RecentBlockRow>();
        var r = await SendJsonAsync(HttpMethod.Get, $"/api/audit/recent?n={limit}", null, ct).ConfigureAwait(false);
        if (!r.Ok) return rows;

        try
        {
            using var doc = JsonDocument.Parse(r.Body);
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return rows;
            foreach (var item in doc.RootElement.EnumerateArray())
            {
                var ts = item.TryGetProperty("timestamp", out var t) ? t.GetString() ?? "" : "";
                var host = item.TryGetProperty("host", out var h) ? h.GetString() ?? "" : "";
                var dir = item.TryGetProperty("directive", out var d) ? d.GetString() ?? "" : "";
                var reason = item.TryGetProperty("reason", out var rs) ? rs.GetString() ?? "" : "";
                rows.Add(new RecentBlockRow(FormatShortTime(ts), host, dir, reason));
            }
        }
        catch { }
        return rows;
    }

    public async Task<(bool Valid, int Total, List<AuditChainRow> Rows)> GetAuditChainAsync(int limit = 100, CancellationToken ct = default)
    {
        var rows = new List<AuditChainRow>();
        var r = await SendJsonAsync(HttpMethod.Get, $"/api/audit/chain?n={limit}", null, ct).ConfigureAwait(false);
        if (!r.Ok) return (false, 0, rows);

        try
        {
            using var doc = JsonDocument.Parse(r.Body);
            var valid = doc.RootElement.TryGetProperty("valid", out var v) && v.GetBoolean();
            var total = doc.RootElement.TryGetProperty("totalCount", out var tc) ? tc.GetInt32() : 0;
            if (doc.RootElement.TryGetProperty("entries", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in arr.EnumerateArray())
                {
                    var seq = item.TryGetProperty("sequence", out var sq) ? sq.GetInt64() : 0;
                    var ts = item.TryGetProperty("timestampUtc", out var t) ? t.GetString() ?? "" : "";
                    var cat = item.TryGetProperty("category", out var c) ? c.GetString() ?? "" : "";
                    var ev = item.TryGetProperty("event", out var e) ? e.GetString() ?? "" :
                             (item.TryGetProperty("eventType", out var et) ? et.GetString() ?? "" : "");
                    var det = item.TryGetProperty("detail", out var d) ? d.GetString() ?? "" : "";
                    rows.Add(new AuditChainRow(seq, FormatShortTime(ts), cat, ev, det));
                }
            }
            return (valid, total, rows);
        }
        catch
        {
            return (false, 0, rows);
        }
    }

    public Task<ApiCallResult> DryRunAsync(string url, string sample, CancellationToken ct = default)
        => SendJsonAsync(HttpMethod.Post, "/api/diagnostics/dry-run", new { url, sample }, ct);

    public Task<ApiCallResult> ChangePasswordAsync(string currentPassword, string newPassword, string? recoveryEmail, CancellationToken ct = default)
        => SendJsonAsync(HttpMethod.Post, "/api/auth/change-password", new { currentPassword, newPassword, recoveryEmail }, ct);

    public Task<ApiCallResult> IssueRecoveryChallengeAsync(CancellationToken ct = default)
        => SendJsonAsync(HttpMethod.Post, "/api/auth/recovery/challenge", new { }, ct);

    public Task<ApiCallResult> VerifyRecoveryTokenAsync(string challengeCode, string resetToken, string newPassword, CancellationToken ct = default)
        => SendJsonAsync(HttpMethod.Post, "/api/auth/recovery/verify", new { challengeCode, resetToken, newPassword }, ct);

    public Task<ApiCallResult> ResetWithOfflineKeyAsync(string offlineRecoveryKey, string newPassword, CancellationToken ct = default)
        => SendJsonAsync(HttpMethod.Post, "/api/auth/recovery/offline-key", new { offlineRecoveryKey, newPassword }, ct);

    public static string QueryServiceState(string serviceName)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            return sc.Status switch
            {
                ServiceControllerStatus.Running => "פעיל",
                ServiceControllerStatus.StartPending => "מופעל...",
                ServiceControllerStatus.Stopped => "כבוי",
                ServiceControllerStatus.StopPending => "נעצר...",
                _ => sc.Status.ToString()
            };
        }
        catch
        {
            return "לא מותקן";
        }
    }

    public static (bool Enabled, string Server) ReadCurrentUserProxy()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: false);
            if (key is null) return (false, string.Empty);
            var enabled = key.GetValue("ProxyEnable") is int v && v != 0;
            var server = key.GetValue("ProxyServer") as string ?? string.Empty;
            return (enabled, server);
        }
        catch
        {
            return (false, string.Empty);
        }
    }

    public static void NotifyCurrentSessionWinInet()
    {
        try
        {
            _ = InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
            _ = InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        }
        catch
        {
            // Best-effort refresh inside user interactive session.
        }
    }

    public static string ReadCoreLogTail(int maxLines = 80)
    {
        var logPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "logs", "magen-core.log");
        if (!File.Exists(logPath))
            return "קובץ יומן עדיין לא נוצר (" + logPath + ").";

        try
        {
            using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sr = new StreamReader(fs, Encoding.UTF8);
            var queue = new Queue<string>(maxLines + 2);
            while (sr.ReadLine() is { } line)
            {
                queue.Enqueue(line);
                if (queue.Count > maxLines)
                    queue.Dequeue();
            }
            return string.Join(Environment.NewLine, queue);
        }
        catch (Exception ex)
        {
            return "לא ניתן לקרוא את קובץ היומן: " + ex.Message;
        }
    }

    private static string FormatShortTime(string iso)
    {
        if (DateTimeOffset.TryParse(iso, out var dto))
            return dto.ToLocalTime().ToString("dd/MM HH:mm:ss");
        return iso;
    }

    [DllImport("wininet.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    public void Dispose() => _http.Dispose();
}
