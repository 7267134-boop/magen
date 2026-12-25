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
    private string? _loadFailureReason;
    private string? _headMismatchReason;
    private bool _diskCorrupted;

    internal bool IsDiskCorrupted
    {
        get { lock (_gate) return _diskCorrupted; }
    }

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

            // Never clobber genuinely corrupted/deleted on-disk tamper evidence when reloading detected disk corruption.
            if (!_diskCorrupted)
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
            if (_loadFailureReason is not null)
                return (false, _entries.Count, _loadFailureReason);

            if (_entries.Count == 0)
                return (true, 0, null);

            if (_entries[0].Seq > 1 && _entries.Count < MaxEntries)
                return (false, _entries.Count, $"Chain break: head truncation at seq={_entries[0].Seq}");

            string? expectedPrev = null;
            for (var i = 0; i < _entries.Count; i++)
            {
                var e = _entries[i];
                if (i == 0 && e.Seq == 1 && !string.Equals(e.PrevHash, GenesisHash, StringComparison.Ordinal))
                    return (false, _entries.Count, $"Chain break at seq={e.Seq}");

                if (i > 0 && e.Seq != _entries[i - 1].Seq + 1)
                    return (false, _entries.Count, $"Chain break: sequence gap at seq={e.Seq}");

                if (expectedPrev is not null && !string.Equals(e.PrevHash, expectedPrev, StringComparison.Ordinal))
                    return (false, _entries.Count, $"Chain break at seq={e.Seq}");

                var recomputed = ComputeMac(e.Seq, e.TimestampUtc, e.Category, e.Action, e.Detail, e.PrevHash);
                var expectedBytes = Encoding.ASCII.GetBytes(recomputed);
                var actualBytes = Encoding.ASCII.GetBytes(e.HmacSha256 ?? string.Empty);
                if (expectedBytes.Length != actualBytes.Length ||
                    !CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
                {
                    return (false, _entries.Count, $"Invalid HMAC at seq={e.Seq}");
                }

                expectedPrev = e.HmacSha256;
            }

            if (_headMismatchReason is not null)
                return (false, _entries.Count, _headMismatchReason);

            return (true, _entries.Count, null);
        }
    }

    private string ComputeMac(long seq, string ts, string category, string action, string detail, string prevHash)
    {
        // Wave43 G2: Length-prefixed canonical encoding prevents '|' field-boundary smuggling collisions.
        ts ??= string.Empty;
        category ??= string.Empty;
        action ??= string.Empty;
        detail ??= string.Empty;
        prevHash ??= string.Empty;
        var canonical = $"{seq}|v2|{ts.Length}:{ts}|{category.Length}:{category}|{action.Length}:{action}|{detail.Length}:{detail}|{prevHash}";
        var hash = HMACSHA256.HashData(_hmacKey32, Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private string ComputeHeadAnchorMac(long seq, string lastHash)
    {
        var canonical = $"head|v2|{seq}|{lastHash}";
        var hash = HMACSHA256.HashData(_hmacKey32, Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private void TryLoadFromDisk()
    {
        if (string.IsNullOrWhiteSpace(_persistPath))
            return;

        var headPath = _persistPath + ".head";
        bool hasMain = File.Exists(_persistPath);
        bool hasHead = File.Exists(headPath);

        if (hasMain)
        {
            try
            {
                foreach (var line in File.ReadLines(_persistPath))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    var entry = JsonSerializer.Deserialize<AuditEntry>(line, JsonOpts);
                    if (entry is null)
                    {
                        _diskCorrupted = true;
                        _loadFailureReason = "Corrupt null audit entry on disk";
                        return;
                    }
                    _entries.Add(entry);
                    _nextSeq = Math.Max(_nextSeq, entry.Seq + 1);
                    _lastHash = entry.HmacSha256;
                }

                while (_entries.Count > MaxEntries)
                    _entries.RemoveAt(0);
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
            {
                // Wave43 G2: Record tamper/corruption instead of silently clearing to valid empty state.
                _diskCorrupted = true;
                _loadFailureReason = $"Corrupt audit log on disk: {ex.GetType().Name}";
                return;
            }
        }

        if (hasHead)
        {
            try
            {
                var headText = File.ReadAllText(headPath, Encoding.UTF8).Trim();
                var parts = headText.Split('|');
                if (parts.Length != 3 || !long.TryParse(parts[0], out var headSeq))
                {
                    _diskCorrupted = true;
                    _loadFailureReason = "Corrupt audit head anchor";
                    return;
                }

                var expectedAnchorMac = ComputeHeadAnchorMac(headSeq, parts[1]);
                var expBytes = Encoding.ASCII.GetBytes(expectedAnchorMac);
                var actBytes = Encoding.ASCII.GetBytes(parts[2]);
                if (expBytes.Length != actBytes.Length || !CryptographicOperations.FixedTimeEquals(expBytes, actBytes))
                {
                    _diskCorrupted = true;
                    _loadFailureReason = "Invalid HMAC on audit head anchor";
                    return;
                }

                if (_entries.Count == 0)
                {
                    _diskCorrupted = true;
                    _loadFailureReason = $"Audit log truncated or deleted (expected head seq={headSeq})";
                    return;
                }

                var tail = _entries[^1];
                if (tail.Seq != headSeq || !string.Equals(tail.HmacSha256, parts[1], StringComparison.Ordinal))
                {
                    // What/How/Why (SCR-20261222-11, MED-18):
                    // Set _diskCorrupted = true on head-to-tail mismatch so subsequent Append() calls
                    // NEVER overwrite the on-disk tamper evidence with a freshly signed .head file.
                    _diskCorrupted = true;
                    _headMismatchReason = $"Chain break: audit head anchor mismatch (expected seq={headSeq}, got seq={tail.Seq})";
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _diskCorrupted = true;
                _loadFailureReason = $"Unreadable audit head anchor: {ex.GetType().Name}";
            }
        }
        else if (hasMain && _entries.Count > 0)
        {
            // What/How/Why (SCR-20261222-11, MED-18):
            // Deleting .head while the main log exists is a truncation-hiding attack; flag _diskCorrupted
            // so the next Append() cannot silently mint a fresh .head anchor.
            _diskCorrupted = true;
            _loadFailureReason = "Missing audit head anchor for existing audit log";
        }

        // What/How/Why (SCR-20261222-11, MED-18):
        // Verify loaded chain entries immediately on load; if any entry was modified or dropped on disk,
        // latch _diskCorrupted = true so subsequent Append() calls preserve forensic evidence.
        if (!_diskCorrupted && _entries.Count > 0)
        {
            var (valid, _, _) = VerifyChain();
            if (!valid)
                _diskCorrupted = true;
        }
    }

    private void TryPersistToDisk()
    {
        if (string.IsNullOrWhiteSpace(_persistPath))
            return;

        string? tmp = null;
        string? headTmp = null;
        try
        {
            var dir = Path.GetDirectoryName(_persistPath);
            if (!string.IsNullOrWhiteSpace(dir))
                SecureDirectoryAcl.EnsureSystemOnlyDirectory(dir);

            // What/How/Why (SCR-20261222-11, MED-18):
            // Stage and durability-flush BOTH temp files (main log + .head anchor) BEFORE committing either
            // via atomic Replace/Move so partial-write crashes cannot corrupt either artifact.
            var utf8NoBom = new UTF8Encoding(false);
            tmp = $"{_persistPath}.{Guid.NewGuid():N}.tmp";
            var sb = new StringBuilder(_entries.Count * 160);
            foreach (var e in _entries)
                sb.AppendLine(JsonSerializer.Serialize(e, JsonOpts));
            WriteAllTextDurable(tmp, sb.ToString(), utf8NoBom);

            string? headPath = null;
            if (_entries.Count > 0)
            {
                var tail = _entries[^1];
                headPath = _persistPath + ".head";
                headTmp = $"{headPath}.{Guid.NewGuid():N}.tmp";
                var headContent = $"{tail.Seq}|{tail.HmacSha256}|{ComputeHeadAnchorMac(tail.Seq, tail.HmacSha256)}";
                WriteAllTextDurable(headTmp, headContent, utf8NoBom);
            }

            if (File.Exists(_persistPath))
                File.Replace(tmp, _persistPath, null);
            else
                File.Move(tmp, _persistPath, overwrite: true);
            SecureDirectoryAcl.EnsureSystemOnlyFile(_persistPath);

            if (headPath is not null && headTmp is not null)
            {
                if (File.Exists(headPath))
                    File.Replace(headTmp, headPath, null);
                else
                    File.Move(headTmp, headPath, overwrite: true);
                SecureDirectoryAcl.EnsureSystemOnlyFile(headPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort persistence.
        }
        finally
        {
            if (tmp is not null) try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            if (headTmp is not null) try { if (File.Exists(headTmp)) File.Delete(headTmp); } catch { }
        }
    }

    private static void WriteAllTextDurable(string path, string content, Encoding encoding)
    {
        var bytes = encoding.GetBytes(content);
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
        fs.Write(bytes, 0, bytes.Length);
        fs.Flush(flushToDisk: true);
    }
}
