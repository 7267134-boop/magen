namespace Magen.Core;

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

/// <summary>
/// Tamper-evident rolling HMAC-SHA256 audit chain for Magen 3.2 Unified.
/// </summary>
/// <remarks>
/// What: Records up to 500 security/admin events (unlock attempts, policy changes,
/// tamper alerts, recovery actions) where each entry carries PrevHash + HmacSha256.
/// How: Uses an HKDF-derived audit key (domain "magen-audit-hmac-v2") separate from
/// MGC2 config encryption and password verification keys, with optional atomic persistence.
/// Why (QA-07 [R07-P1-01], [R07-P2-01]): Allows parents/trustees to detect unauthorized
/// tampering, failed unlock brute-force, or log truncation even across machine reboots.
/// </remarks>
internal sealed class TamperEvidentAuditChain
{
    private static readonly int MaxEntries = 500;
    private static readonly string GenesisHash = new('0', 64);
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    internal sealed record AuditEntry(
        long Seq,
        string TimestampUtc,
        string Category,
        string Action,
        string Detail,
        string PrevHash,
        string HmacSha256);

    private readonly object _gate = new();
    private readonly List<AuditEntry> _entries = new();
    private readonly byte[] _hmacKey32;
    private readonly string? _persistPath;
    private long _nextSeq = 1;
    private string _lastHash = GenesisHash;

    public TamperEvidentAuditChain(byte[]? hmacKey32 = null, string? persistPath = null)
    {
        _hmacKey32 = hmacKey32 is { Length: 32 }
            ? (byte[])hmacKey32.Clone()
            : RandomNumberGenerator.GetBytes(32);
        _persistPath = persistPath;
        TryLoadFromDisk();
    }

    public AuditEntry Append(string category, string action, string detail)
    {
        lock (_gate)
        {
            var seq = _nextSeq++;
            var ts = DateTimeOffset.UtcNow.UtcDateTime.ToString("O");
            var prev = _lastHash;
            var mac = ComputeMac(seq, ts, category, action, detail, prev);
            var entry = new AuditEntry(seq, ts, category, action, detail, prev, mac);

            _entries.Add(entry);
            if (_entries.Count > MaxEntries)
                _entries.RemoveAt(0);
            _lastHash = mac;

            TryPersistToDisk();
            return entry;
        }
    }

    public IReadOnlyList<AuditEntry> GetRecent(int limit = 100)
    {
        var clamped = Math.Clamp(limit, 1, MaxEntries);
        lock (_gate)
        {
            if (_entries.Count <= clamped)
                return _entries.AsEnumerable().Reverse().ToList();
            return _entries.Skip(_entries.Count - clamped).Reverse().ToList();
        }
    }

    public (bool Valid, int Count, string? FailureReason) VerifyChain()
    {
        lock (_gate)
        {
            if (_entries.Count == 0)
                return (true, 0, null);

            string? expectedPrev = null;
            for (var i = 0; i < _entries.Count; i++)
            {
                var e = _entries[i];
                if (expectedPrev is not null && !string.Equals(e.PrevHash, expectedPrev, StringComparison.Ordinal))
                    return (false, _entries.Count, $"Chain break at seq={e.Seq}");

                var recomputed = ComputeMac(e.Seq, e.TimestampUtc, e.Category, e.Action, e.Detail, e.PrevHash);
                if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(recomputed),
                    Encoding.ASCII.GetBytes(e.HmacSha256)))
                {
                    return (false, _entries.Count, $"Invalid HMAC at seq={e.Seq}");
                }

                expectedPrev = e.HmacSha256;
            }

            return (true, _entries.Count, null);
        }
    }

    private string ComputeMac(long seq, string ts, string category, string action, string detail, string prevHash)
    {
        var canonical = $"{seq}|{ts}|{category}|{action}|{detail}|{prevHash}";
        var hash = HMACSHA256.HashData(_hmacKey32, Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private void TryLoadFromDisk()
    {
        if (string.IsNullOrWhiteSpace(_persistPath) || !File.Exists(_persistPath))
            return;

        try
        {
            foreach (var line in File.ReadLines(_persistPath))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var entry = JsonSerializer.Deserialize<AuditEntry>(line, JsonOpts);
                if (entry is null) continue;
                _entries.Add(entry);
                _nextSeq = Math.Max(_nextSeq, entry.Seq + 1);
                _lastHash = entry.HmacSha256;
            }

            while (_entries.Count > MaxEntries)
                _entries.RemoveAt(0);
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // Keep empty in-memory chain if file is unreadable.
        }
    }

    private void TryPersistToDisk()
    {
        if (string.IsNullOrWhiteSpace(_persistPath))
            return;

        try
        {
            var dir = Path.GetDirectoryName(_persistPath);
            if (!string.IsNullOrWhiteSpace(dir))
                SecureDirectoryAcl.EnsureSystemOnlyDirectory(dir);

            var tmp = $"{_persistPath}.{Guid.NewGuid():N}.tmp";
            var sb = new StringBuilder(_entries.Count * 160);
            foreach (var e in _entries)
                sb.AppendLine(JsonSerializer.Serialize(e, JsonOpts));
            File.WriteAllText(tmp, sb.ToString(), new UTF8Encoding(false));
            if (File.Exists(_persistPath))
                File.Replace(tmp, _persistPath, null);
            else
                File.Move(tmp, _persistPath);
            SecureDirectoryAcl.EnsureSystemOnlyFile(_persistPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort persistence.
        }
    }
}
