namespace Magen.App;

using System.ComponentModel;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Buffers.Binary;
using System.IO.Pipes;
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

    private const string CommandPipeName = "MagenCommandPipe";
    private static readonly byte[] GetUiSessionTokenFrame = BuildGetUiSessionTokenMsgPack();

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly HttpClient _http;
    // What/How/Why (SCR-20261226-19, MED-104): Synchronize mutable token/expiry state (16-byte DateTimeOffset!)
    // so concurrent UI & thread-pool reads/writes can never tear or leak stale unlock sessions.
    private readonly object _authLock = new();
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

    public bool IsUnlocked
    {
        get
        {
            lock (_authLock)
            {
                return !string.IsNullOrEmpty(_unlockToken) && DateTimeOffset.UtcNow < _unlockExpiresUtc;
            }
        }
    }

    public int UnlockRemainingSeconds
    {
        get
        {
            lock (_authLock)
            {
                if (string.IsNullOrEmpty(_unlockToken) || DateTimeOffset.UtcNow >= _unlockExpiresUtc)
                    return 0;
                return Math.Max(0, (int)(_unlockExpiresUtc - DateTimeOffset.UtcNow).TotalSeconds);
            }
        }
    }

    public void LockSession()
    {
        lock (_authLock)
        {
            _unlockToken = null;
            _unlockExpiresUtc = DateTimeOffset.MinValue;
        }
    }

    private string? GetCsrfToken()
    {
        lock (_authLock) { return _csrfToken; }
    }

    private void SetCsrfToken(string? token)
    {
        lock (_authLock) { _csrfToken = token; }
    }

    private string? GetActiveUnlockToken()
    {
        lock (_authLock)
        {
            if (string.IsNullOrEmpty(_unlockToken) || DateTimeOffset.UtcNow >= _unlockExpiresUtc)
                return null;
            return _unlockToken;
        }
    }

    private static byte[] BuildGetUiSessionTokenMsgPack()
    {
        // MessagePack 2-element array: ["GET_UI_SESSION_TOKEN", ""] matching Magen.Core.CommandFrame
        const string op = "GET_UI_SESSION_TOKEN";
        var opBytes = Encoding.ASCII.GetBytes(op);
        var buf = new byte[1 + 1 + opBytes.Length + 1];
        buf[0] = 0x92; // fixarray(2)
        buf[1] = (byte)(0xA0 | opBytes.Length); // fixstr(20)
        Buffer.BlockCopy(opBytes, 0, buf, 2, opBytes.Length);
        buf[^1] = 0xA0; // fixstr(0) empty password
        return buf;
    }

    private static bool TryParseIpcResponseFrame(byte[] payload, out bool ok, out string detail)
    {
        ok = false;
        detail = string.Empty;
        if (payload.Length < 3 || payload[0] != 0x92)
            return false;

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

        if (strOffset + strLen > payload.Length)
            return false;
        detail = Encoding.UTF8.GetString(payload, strOffset, strLen);
        return true;
    }

    /// <summary>
    /// CRIT-01 (SCR-20261221-01): Obtains the per-boot UI session token via the ACL-protected
    /// MagenCommandPipe (GET_UI_SESSION_TOKEN), never by scraping unauthenticated GET / HTML.
    /// </summary>
    public async Task<bool> RefreshCsrfTokenAsync(CancellationToken ct = default)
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
                if (r <= 0) return false;
                lenRead += r;
            }

            int respLen = BinaryPrimitives.ReadInt32BigEndian(respLenBuf);
            if (respLen is < 3 or > 4096) return false;

            var respBuf = new byte[respLen];
            int total = 0;
            while (total < respLen)
            {
                int n = await client.ReadAsync(respBuf.AsMemory(total), pct).ConfigureAwait(false);
                if (n <= 0) break;
                total += n;
            }

            if (total == respLen && TryParseIpcResponseFrame(respBuf, out var ok, out var token) && ok && !string.IsNullOrWhiteSpace(token))
            {
                SetCsrfToken(token.Trim());
                return true;
            }
        }
        catch
        {
            // Fall through to optional local token file check if elevated as SYSTEM.
        }

        try
        {
            var tokenPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Magen", "state", "ui-session.token");
            if (File.Exists(tokenPath))
            {
                var tok = (await File.ReadAllTextAsync(tokenPath, ct).ConfigureAwait(false)).Trim();
                if (!string.IsNullOrEmpty(tok))
                {
                    SetCsrfToken(tok);
                    return true;
                }
            }
        }
        catch
        {
        }

        return false;
    }

    /// <summary>
    /// CRIT-01 fallback: bootstraps a session token directly with the admin password via POST /api/auth/session-token.
    /// </summary>
    public async Task<bool> AuthenticateSessionWithPasswordAsync(string password, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(password)) return false;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, BaseUrl + "/api/auth/session-token");
            req.Headers.ConnectionClose = true;
            req.Content = new StringContent(JsonSerializer.Serialize(new { password }, JsonOpts), Encoding.UTF8, "application/json");
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return false;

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
        catch
        {
        }
        return false;
    }

    public async Task<ApiCallResult> SendJsonAsync(
        HttpMethod method, string path, object? payload = null, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(GetCsrfToken()))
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
            var csrf = GetCsrfToken();
            if (!string.IsNullOrEmpty(csrf))
                req.Headers.TryAddWithoutValidation("X-Magen-Token", csrf);
            var unlock = GetActiveUnlockToken();
            if (!string.IsNullOrEmpty(unlock))
                req.Headers.TryAddWithoutValidation("X-Magen-Unlock", unlock);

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
        // What/How/Why (SCR-20261226-19, MED-104/MED-109): Fallback to password-bootstrapped session token
        // when the named pipe is inaccessible (non-admin interactive desktop user).
        if (string.IsNullOrEmpty(GetCsrfToken()) && !await RefreshCsrfTokenAsync(ct).ConfigureAwait(false))
        {
            await AuthenticateSessionWithPasswordAsync(password, ct).ConfigureAwait(false);
        }

        var r = await SendJsonAsync(HttpMethod.Post, "/api/auth/unlock", new { password }, ct).ConfigureAwait(false);
        if (r.Ok)
        {
            try
            {
                using var doc = JsonDocument.Parse(r.Body);
                var tok = doc.RootElement.TryGetProperty("unlockToken", out var tokEl) ? tokEl.GetString() : null;
                if (!string.IsNullOrWhiteSpace(tok))
                {
                    var ttl = doc.RootElement.TryGetProperty("expiresInSeconds", out var exp) ? exp.GetInt32() : 300;
                    var safeTtl = Math.Max(0, ttl - 5);
                    lock (_authLock)
                    {
                        _unlockToken = tok;
                        _unlockExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(safeTtl);
                    }
                }
            }
            catch
            {
                // Keep session locked on malformed unlock JSON.
            }
        }
        return r;
    }

    public Task<ApiCallResult> SetupPasswordAsync(string password, string recoveryEmail, CancellationToken ct = default)
        => SendJsonAsync(HttpMethod.Post, "/api/auth/setup", new { password, recoveryEmail }, ct);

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
                var ts = item.TryGetProperty("timestamp", out var t) ? t.GetString() ?? "" :
                         (item.TryGetProperty("timestampUtc", out var tu) ? tu.GetString() ?? "" : "");
                var host = item.TryGetProperty("host", out var h) ? h.GetString() ?? "" : "";
                var dir = item.TryGetProperty("directive", out var d) ? d.GetString() ?? "" :
                          (item.TryGetProperty("action", out var a) ? a.GetString() ?? "" : "");
                var reason = item.TryGetProperty("reason", out var rs) ? rs.GetString() ?? "" : "";
                rows.Add(new RecentBlockRow(FormatShortTime(ts), host, dir, reason));
            }
        }
        catch { }
        return rows;
    }

    public async Task<(bool Valid, int Total, List<AuditChainRow> Rows)> GetAuditChainAsync(int limit = 100, CancellationToken ct = default)
    {
        var r = await SendJsonAsync(HttpMethod.Get, $"/api/audit/chain?n={limit}", null, ct).ConfigureAwait(false);
        if (!r.Ok) return (false, 0, new List<AuditChainRow>());
        return ParseAuditChainJson(r.Body);
    }

    // SCR-20261222-09 (HIGH-83): Pure audit-chain JSON parser matching TamperEvidentAuditChain.AuditEntry ("seq" & "action")
    // with backwards-compatible fallbacks ("sequence", "event", "eventType").
    internal static (bool Valid, int Total, List<AuditChainRow> Rows) ParseAuditChainJson(string json)
    {
        var rows = new List<AuditChainRow>();
        if (string.IsNullOrWhiteSpace(json)) return (false, 0, rows);

        try
        {
            using var doc = JsonDocument.Parse(json);
            var valid = doc.RootElement.TryGetProperty("valid", out var v) && v.ValueKind == JsonValueKind.True;
            var total = doc.RootElement.TryGetProperty("totalCount", out var tc) && tc.ValueKind == JsonValueKind.Number
                ? tc.GetInt32()
                : 0;
            if (doc.RootElement.TryGetProperty("entries", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in arr.EnumerateArray())
                {
                    long seq = 0;
                    if (item.TryGetProperty("seq", out var sqNew) && sqNew.ValueKind == JsonValueKind.Number)
                        seq = sqNew.GetInt64();
                    else if (item.TryGetProperty("sequence", out var sqOld) && sqOld.ValueKind == JsonValueKind.Number)
                        seq = sqOld.GetInt64();

                    var ts = item.TryGetProperty("timestampUtc", out var t) ? t.GetString() ?? "" : "";
                    var cat = item.TryGetProperty("category", out var c) ? c.GetString() ?? "" : "";
                    var ev = item.TryGetProperty("action", out var act) ? act.GetString() ?? "" :
                             (item.TryGetProperty("event", out var e) ? e.GetString() ?? "" :
                             (item.TryGetProperty("eventType", out var et) ? et.GetString() ?? "" : ""));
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
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception w32 && w32.NativeErrorCode == 1060)
        {
            // What/How/Why (SCR-20261226-23, INFO-15): Distinguish missing service from access denied or SCM faults.
            return "לא מותקן";
        }
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception w32 && w32.NativeErrorCode == 5)
        {
            return "אין הרשאה";
        }
        catch (UnauthorizedAccessException)
        {
            return "אין הרשאה";
        }
        catch
        {
            return "שגיאה";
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
            // What/How/Why (SCR-20261226-19, MED-105): Seek directly to the last 64 KiB tail instead
            // of streaming multi-MB magen-core.log from byte 0 on every UI refresh tick.
            long maxTailBytes = 65_536;
            using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            bool truncated = false;
            if (fs.Length > maxTailBytes)
            {
                fs.Seek(-maxTailBytes, SeekOrigin.End);
                truncated = true;
            }
            using var sr = new StreamReader(fs, Encoding.UTF8);
            if (truncated)
            {
                _ = sr.ReadLine(); // Discard partial leading line
            }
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
