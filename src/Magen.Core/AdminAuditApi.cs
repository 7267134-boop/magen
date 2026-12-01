namespace Magen.Core;

using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// LOCAL ADMIN AUDIT API (v2.6.2 Hardened).
/// Named-pipe JSON endpoint ("MagenAuditPipe") — one-shot request/reply per connection.
/// Fixes:
/// • Pipe ACL applied atomically at creation via NamedPipeServerStreamAcl.Create (zero TOCTOU).
/// • Strict 4KB (4096 bytes) request line-length cap prevents memory DoS.
/// • Thread-local authorization result (removes mutable instance field).
/// • Bounded 5s CancellationToken enforced on BOTH pipe reads AND writes (CORE-15).
/// </summary>
internal sealed class AdminAuditApi : BackgroundService
{
    public const string AuditPipeName = "MagenAuditPipe";
    public const int MaxRequestLineBytes = 4096;

    private static readonly JsonSerializerOptions JsonOpts =
        new(JsonSerializerDefaults.Web);

    private readonly VisitHistoryCache _history;
    private readonly ILogger<AdminAuditApi> _logger;
    private readonly TamperEvidentAuditChain? _auditChain;

    public AdminAuditApi(
        VisitHistoryCache history,
        ILogger<AdminAuditApi> logger,
        TamperEvidentAuditChain? auditChain = null)
        => (_history, _logger, _auditChain) = (history, logger, auditChain);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = CreateSecuredServer();
                await server.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);
                await ServeOneAsync(server, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "audit API cycle failed.");
                try { await Task.Delay(1000, stoppingToken).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
            finally
            {
                if (server is not null)
                    await server.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>Kernel ACL applied atomically at creation time (zero TOCTOU).</summary>
    internal static NamedPipeServerStream CreateSecuredServer()
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));

        return NamedPipeServerStreamAcl.Create(
            pipeName: AuditPipeName,
            direction: PipeDirection.InOut,
            maxNumberOfServerInstances: 1,
            transmissionMode: PipeTransmissionMode.Byte,
            options: PipeOptions.Asynchronous,
            inBufferSize: 0,
            outBufferSize: 0,
            pipeSecurity: sec);
    }

    /// <summary>
    /// Serves one bounded audit request over the named pipe.
    /// </summary>
    /// <remarks>
    /// What/How/Why (CORE-15): Writes UTF-8 responses via PipeStream.WriteAsync/FlushAsync with ioCts.Token
    /// so a slow or non-reading client cannot wedge the single-instance audit pipe indefinitely.
    /// </remarks>
    internal async Task ServeOneAsync(NamedPipeServerStream server, CancellationToken ct)
    {
        using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        ioCts.CancelAfter(TimeSpan.FromSeconds(5));
        var ioCt = ioCts.Token;

        var (line, tooLarge) = await ReadBoundedLineAsync(server, MaxRequestLineBytes, ioCt)
            .ConfigureAwait(false);

        if (!IsAuthorizedCaller(server))
        {
            await WriteUtf8Async(server, "{\"error\":\"forbidden\"}", ioCt).ConfigureAwait(false);
            MagenTelemetry.Tamper("audit-api non-admin client rejected");
            return;
        }

        if (tooLarge)
        {
            await WriteUtf8Async(server, "{\"error\":\"request_too_large\"}", ioCt).ConfigureAwait(false);
            return;
        }

        var request = line?.Trim().ToLowerInvariant();
        var n = 50; // default page size
        if (request is not null &&
            request.StartsWith("recent", StringComparison.Ordinal))
        {
            foreach (var part in request.Split(' ', '?', '&'))
            {
                if (part.StartsWith("n=", StringComparison.Ordinal) &&
                    int.TryParse(part[2..], out var parsed) &&
                    parsed is > 0 and <= 500)
                {
                    n = parsed;
                }
            }
        }

        var payload = BuildRecentJson(
            _history.RecentBlocked(n, DateTime.UtcNow.Ticks));
        await WriteUtf8Async(server, payload, ioCt).ConfigureAwait(false);
    }

    private static async Task WriteUtf8Async(Stream stream, string text, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Reads a single UTF-8 line via buffered chunk reads capped at maxBytes (4KB, BUG-18).</summary>
    internal static async Task<(string? Line, bool TooLarge)> ReadBoundedLineAsync(
        Stream stream, int maxBytes, CancellationToken ct)
    {
        var buffer = new byte[maxBytes + 1];
        var count = 0;

        while (true)
        {
            var remaining = buffer.Length - count;
            if (remaining <= 0)
                return (null, true);

            var n = await stream.ReadAsync(buffer.AsMemory(count, remaining), ct).ConfigureAwait(false);
            if (n <= 0)
            {
                if (count > maxBytes)
                    return (null, true);
                return (count == 0 ? null : Encoding.UTF8.GetString(buffer, 0, count), false);
            }

            var nlIdx = Array.IndexOf(buffer, (byte)'\n', count, n);
            if (nlIdx >= 0)
            {
                var lineLen = nlIdx;
                if (lineLen > maxBytes)
                    return (null, true);
                if (lineLen > 0 && buffer[lineLen - 1] == (byte)'\r')
                    lineLen--;
                return (Encoding.UTF8.GetString(buffer, 0, lineLen), false);
            }

            count += n;
            if (count > maxBytes)
                return (null, true);
        }
    }

    /// <summary>Impersonated identity check: SYSTEM or Administrators only.</summary>
    internal bool IsAuthorizedCaller(NamedPipeServerStream server)
    {
        var authorized = false;
        try
        {
            server.RunAsClient(() =>
            {
                using var id = WindowsIdentity.GetCurrent();
                authorized = id.IsSystem ||
                    new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            });
        }
        catch (UnauthorizedAccessException)
        {
            authorized = false;
        }
        return authorized;
    }

    /// <summary>Tamper-evident HMAC-SHA256 chained audit projection (QA-07 [R07-P2-01]).</summary>
    public string BuildSignedAuditJson(int limit = 100)
    {
        if (_auditChain is null)
            return JsonSerializer.Serialize(new { valid = true, totalCount = 0, entries = Array.Empty<object>() }, JsonOpts);
        var (valid, count, err) = _auditChain.VerifyChain();
        return JsonSerializer.Serialize(new
        {
            valid,
            totalCount = count,
            error = err,
            entries = _auditChain.GetRecent(limit)
        }, JsonOpts);
    }

    /// <summary>Stable wire projection for the React UI broker.</summary>
    public static string BuildRecentJson(
        IReadOnlyList<VisitHistoryCache.BlockedDomainView> rows)
    {
        var items = rows.Select(r => new
        {
            host = r.Host,
            directive = r.Directive,
            reason = r.Reason,
            timestampUtc = r.TimestampUtc.UtcDateTime.ToString("O"),
        });
        return JsonSerializer.Serialize(items, JsonOpts);
    }
}
