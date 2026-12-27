namespace Magen.FastPath;

using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

/// <summary>
/// DYNAMIC STATE PERSISTENCE ⟲ (Magen 2.6.2 Encrypted At-Rest Upgrade).
/// Iron Documentation Rule (What/How/Why):
/// - What: Persists the user's personal Whitelist/Blacklist atomically with AES-256-GCM authenticated
///   encryption (magic header "MGD2" + 12B nonce + 16B tag + ciphertext) and seamless legacy JSON migration.
/// - How: Uses native .NET 10 AesGcm with a 256-bit key sealed by CacheKeyHierarchy (Windows DPAPI
///   LocalMachine) or an explicitly supplied 32-byte key in tests. Never writes plaintext domains to disk.
/// - Why: Ensures personal whitelist/blacklist entries cannot be read or tampered with offline.
/// </summary>
internal sealed class DynamicStatePersistence
{
    public const int CurrentSchemaVersion = 2;
    public static readonly TimeSpan MigrationDefaultTtl = TimeSpan.FromDays(365);

    private static readonly byte[] MagicHeader = "MGD2"u8.ToArray();
    private static readonly byte[] AadBytes = "magen:v2.6.2:dynamic-state:v2"u8.ToArray();
    private const int NonceBytes = 12;
    private const int TagBytes = 16;

    internal sealed record StoredEntry(
        string Domain, bool IsBlock, int Priority, string Source,
        long AddedUtcTicks, long ExpiresUtcTicks, string Reason);

    internal sealed record StateSnapshot(
        int SchemaVersion,
        IReadOnlyList<StoredEntry> Whitelist,
        IReadOnlyList<StoredEntry> Blacklist);

    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    private readonly string _path;
    private readonly Func<long> _nowTicks;
    private readonly byte[]? _encryptionKey32;
    public long LastLoadFaults { get; private set; }
    public bool IsEncryptionEnabled => _encryptionKey32 is not null;

    /// <summary>
    /// Initializes dynamic list persistence with AES-256-GCM encryption enabled by default (STOR-11).
    /// What/How/Why: Defaults useMachineSealedKey=true so production never writes plaintext domains to disk.
    /// </summary>
    public DynamicStatePersistence(
        string path,
        Func<long>? nowTicks = null,
        byte[]? encryptionKey32 = null,
        bool useMachineSealedKey = true)
    {
        _path = path ?? throw new ArgumentNullException(nameof(path));
        _nowTicks = nowTicks ?? (() => DateTime.UtcNow.Ticks);
        if (encryptionKey32 is not null)
        {
            if (encryptionKey32.Length != 32)
                throw new ArgumentException("Encryption key must be exactly 32 bytes (AES-256).", nameof(encryptionKey32));
            _encryptionKey32 = (byte[])encryptionKey32.Clone();
        }
        else if (useMachineSealedKey)
        {
            var keyDir = Path.GetDirectoryName(Path.GetFullPath(_path));
            CacheKeyHierarchy hierarchy;
            try
            {
                hierarchy = new CacheKeyHierarchy(keyDirectory: keyDir);
            }
            catch (UnauthorizedAccessException) when (!OperatingSystem.IsWindows())
            {
                hierarchy = new CacheKeyHierarchy(keyDirectory: Path.Combine(Path.GetTempPath(), "Magen", "keys"));
            }
            using (hierarchy)
            {
                _encryptionKey32 = new byte[32];
                hierarchy.DeriveShardKey(shardId: 0xFF01, policyEpoch: 1, _encryptionKey32);
            }
        }
    }

    /// <summary>Atomically persists live entries (AES-256-GCM encrypted when key is configured).</summary>
    public long Save(DynamicListStore store)
    {
        var now = _nowTicks();
        var snapshot = new StateSnapshot(
            CurrentSchemaVersion,
            Project(store.Export(ListKind.Whitelist, now)),
            Project(store.Export(ListKind.Blacklist, now)));

        var dir = Path.GetDirectoryName(Path.GetFullPath(_path));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = _path + $".{Guid.NewGuid():N}.tmp";

        var plainBytes = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOpts);
        var diskBytes = _encryptionKey32 is not null ? EncryptEnvelope(plainBytes, _encryptionKey32) : plainBytes;

        try
        {
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(diskBytes, 0, diskBytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tmp, _path, overwrite: true);
            return diskBytes.Length;
        }
        catch
        {
            try { File.Delete(tmp); } catch (Exception) { }
            throw;
        }
    }

    /// <summary>
    /// Loads + applies the CURRENT-schema snapshot into the store (supports both MGD2 AES-256-GCM
    /// encrypted envelopes and transparent migration from legacy plaintext JSON). NEVER THROWS.
    /// </summary>
    public int Load(DynamicListStore store)
    {
        LastLoadFaults = 0;
        if (!File.Exists(_path)) return 0;

        StateSnapshot? snap;
        try
        {
            var raw = File.ReadAllBytes(_path);
            byte[] jsonBytes;
            if (HasMagicHeader(raw))
            {
                if (_encryptionKey32 is null) return Fault();
                jsonBytes = DecryptEnvelope(raw, _encryptionKey32);
            }
            else
            {
                // STOR-12: Strictly reject unauthenticated plaintext downgrade when encryption is enabled.
                if (_encryptionKey32 is not null) return Fault();
                jsonBytes = raw;
            }
            snap = JsonSerializer.Deserialize<StateSnapshot>(jsonBytes, JsonOpts);
        }
        catch (Exception ex) when (ex is JsonException or IOException
                                        or UnauthorizedAccessException or CryptographicException)
        { return Fault(); }

        if (snap is null || snap.SchemaVersion != CurrentSchemaVersion)
            return Fault();

        return Apply(store, snap.Whitelist, snap.Blacklist);
    }

    /// <summary>Migrates a legacy schema-1 JSON snapshot into the store.</summary>
    public int LoadOrMigrate(DynamicListStore store)
    {
        LastLoadFaults = 0;
        if (!File.Exists(_path)) return 0;

        try
        {
            var raw = File.ReadAllBytes(_path);
            bool isEncrypted = HasMagicHeader(raw);
            var jsonBytes = isEncrypted
                ? (_encryptionKey32 is not null ? DecryptEnvelope(raw, _encryptionKey32) : throw new CryptographicException("Missing key"))
                : raw;

            try
            {
                using var doc = JsonDocument.Parse(jsonBytes);
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object) return Fault();

                if (!root.TryGetProperty("SchemaVersion", out var v) ||
                    v.ValueKind != JsonValueKind.Number ||
                    !v.TryGetInt32(out var schemaVer))
                    return Fault();

                if (schemaVer == CurrentSchemaVersion)
                {
                    if (_encryptionKey32 is not null && !isEncrypted) return Fault();
                    var snap = root.Deserialize<StateSnapshot>(JsonOpts);
                    return snap is null ? Fault() : Apply(store, snap.Whitelist, snap.Blacklist);
                }

                if (schemaVer == 1)
                {
                    if (_encryptionKey32 is not null && !isEncrypted) return Fault();
                    var now = _nowTicks();
                    var exp = now + MigrationDefaultTtl.Ticks;
                    int count = 0;
                    if (root.TryGetProperty("Whitelist", out var wl) && wl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var el in wl.EnumerateArray())
                        {
                            if (el.ValueKind != JsonValueKind.String) continue;
                            var d = el.GetString();
                            if (!string.IsNullOrWhiteSpace(d) &&
                                store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry(
                                    d, false, DynamicListStore.PriorityUser, "migrated-v1",
                                    new DateTimeOffset(now, TimeSpan.Zero), new DateTimeOffset(exp, TimeSpan.Zero), "v1-migration"), now))
                            {
                                count++;
                            }
                        }
                    }
                    if (root.TryGetProperty("Blacklist", out var bl) && bl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var el in bl.EnumerateArray())
                        {
                            if (el.ValueKind != JsonValueKind.String) continue;
                            var d = el.GetString();
                            if (!string.IsNullOrWhiteSpace(d) &&
                                store.Add(ListKind.Blacklist, new DynamicListStore.DynamicEntry(
                                    d, true, DynamicListStore.PriorityUser, "migrated-v1",
                                    new DateTimeOffset(now, TimeSpan.Zero), new DateTimeOffset(exp, TimeSpan.Zero), "v1-migration"), now))
                            {
                                count++;
                            }
                        }
                    }
                    return count;
                }
                return Fault();
            }
            finally
            {
                // LOW-37 (SCR-20261226-22): Zero decrypted plaintext JSON buffer before GC release.
                if (isEncrypted)
                    CryptographicOperations.ZeroMemory(jsonBytes);
            }
        }
        catch (Exception ex) when (ex is JsonException or IOException
                                        or UnauthorizedAccessException or CryptographicException)
        { return Fault(); }
    }

    private static bool HasMagicHeader(byte[] raw) =>
        raw.Length >= MagicHeader.Length + NonceBytes + TagBytes &&
        raw[0] == MagicHeader[0] && raw[1] == MagicHeader[1] &&
        raw[2] == MagicHeader[2] && raw[3] == MagicHeader[3];

    private static byte[] EncryptEnvelope(byte[] plaintext, byte[] key32)
    {
        var nonce = new byte[NonceBytes];
        RandomNumberGenerator.Fill(nonce);
        var tag = new byte[TagBytes];
        var ciphertext = new byte[plaintext.Length];
        using var aes = new AesGcm(key32, TagBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, AadBytes);

        var output = new byte[MagicHeader.Length + NonceBytes + TagBytes + ciphertext.Length];
        Buffer.BlockCopy(MagicHeader, 0, output, 0, MagicHeader.Length);
        Buffer.BlockCopy(nonce, 0, output, MagicHeader.Length, NonceBytes);
        Buffer.BlockCopy(tag, 0, output, MagicHeader.Length + NonceBytes, TagBytes);
        Buffer.BlockCopy(ciphertext, 0, output, MagicHeader.Length + NonceBytes + TagBytes, ciphertext.Length);
        return output;
    }

    private static byte[] DecryptEnvelope(byte[] envelope, byte[] key32)
    {
        var nonce = envelope.AsSpan(MagicHeader.Length, NonceBytes);
        var tag = envelope.AsSpan(MagicHeader.Length + NonceBytes, TagBytes);
        var ciphertext = envelope.AsSpan(MagicHeader.Length + NonceBytes + TagBytes);
        var plaintext = new byte[ciphertext.Length];
        using var aes = new AesGcm(key32, TagBytes);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, AadBytes);
        return plaintext;
    }

    public int LoadLegacyV1(DynamicListStore store)
    {
        if (!File.Exists(_path)) return 0;

        // SCR-20261213-01 (F-032 / STOR-12): Never downgrade to unauthenticated plaintext JSON
        // when AES-256-GCM encryption is configured.
        if (_encryptionKey32 is not null)
            return Fault();

        try
        {
            using var fs = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var doc = JsonDocument.Parse(fs);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return Fault();

            var now = _nowTicks();
            var nowUtc = new DateTimeOffset(now, TimeSpan.Zero);
            var expiresUtc = nowUtc + MigrationDefaultTtl;
            var restored = 0;

            foreach (var (kind, prop) in new[]
                     { (ListKind.Whitelist, "whitelist"), (ListKind.Blacklist, "blacklist") })
            {
                if (root.TryGetProperty(prop, out var arr) && arr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var d in arr.EnumerateArray())
                    {
                        if (d.ValueKind != JsonValueKind.String) continue;
                        var domain = d.GetString();
                        if (string.IsNullOrWhiteSpace(domain)) continue;

                        if (store.Add(kind, new DynamicListStore.DynamicEntry(
                                domain.Trim(), kind == ListKind.Blacklist,
                                DynamicListStore.PriorityUser, "migrated-v1",
                                nowUtc,
                                expiresUtc,
                                "v1 migration"), now))
                        {
                            restored++;
                        }
                    }
                }
            }

            return restored;
        }
        catch (Exception ex) when (ex is JsonException or IOException
                                        or UnauthorizedAccessException)
        { return Fault(); }
    }

    // ── internals ──

    
    private int Apply(DynamicListStore store, IReadOnlyList<StoredEntry>? wl, IReadOnlyList<StoredEntry>? bl)
    {
        var now = _nowTicks();
        int count = 0;
        if (wl is not null)
        {
            foreach (var e in wl)
            {
                if (string.IsNullOrWhiteSpace(e.Domain)) continue;
                if (!IsValidTicks(e.AddedUtcTicks) || !IsValidTicks(e.ExpiresUtcTicks)) continue;
                if (store.Add(ListKind.Whitelist, new DynamicListStore.DynamicEntry(
                    e.Domain, false, e.Priority, e.Source ?? string.Empty,
                    new DateTimeOffset(e.AddedUtcTicks, TimeSpan.Zero),
                    new DateTimeOffset(e.ExpiresUtcTicks, TimeSpan.Zero), e.Reason ?? string.Empty), now))
                {
                    count++;
                }
            }
        }
        if (bl is not null)
        {
            foreach (var e in bl)
            {
                if (string.IsNullOrWhiteSpace(e.Domain)) continue;
                if (!IsValidTicks(e.AddedUtcTicks) || !IsValidTicks(e.ExpiresUtcTicks)) continue;
                if (store.Add(ListKind.Blacklist, new DynamicListStore.DynamicEntry(
                    e.Domain, true, e.Priority, e.Source ?? string.Empty,
                    new DateTimeOffset(e.AddedUtcTicks, TimeSpan.Zero),
                    new DateTimeOffset(e.ExpiresUtcTicks, TimeSpan.Zero), e.Reason ?? string.Empty), now))
                {
                    count++;
                }
            }
        }
        return count;
    }

    private static List<StoredEntry> Project(IReadOnlyList<DynamicListStore.DynamicEntry> entries)
    {
        var list = new List<StoredEntry>(entries.Count);
        foreach (var e in entries)
        {
            list.Add(new StoredEntry(
                e.Domain, e.IsBlock, e.Priority, e.Source,
                e.AddedUtc.UtcTicks, e.ExpiresUtc.UtcTicks, e.Reason));
        }
        return list;
    }

    private static bool IsValidTicks(long ticks) =>
        ticks >= DateTimeOffset.MinValue.Ticks && ticks <= DateTimeOffset.MaxValue.Ticks;

    private int Fault()
    {
        LastLoadFaults++;
        return 0;
    }
}
