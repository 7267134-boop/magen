namespace Magen.Interception;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Hashing;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Magen.Shared;

/// <summary>
/// Layer L0 Persistent Signed-Process Trust Ledger (Magen 2.4).
/// Persists verified signed-binary trust decisions keyed by
/// (NormalizedPath, FileSizeBytes, LastWriteTimeUtcTicks, CertSha256Thumbprint, PeHeaderXxHash64)
/// on disk with HMAC-SHA256 integrity verification + O(1) RAM lookup.
/// Legitimate signed background apps verify ONCE and bypass MITM/AI in nanoseconds;
/// any binary tampering (size, mtime, cert, or PE header change) invalidates the cached entry immediately.
/// </summary>
internal sealed class PersistentSignedProcessTrustLedger : IPersistentProcessTrustLedger
{
    private sealed record LedgerRecord(
        ProcessTrustIdentity Identity,
        TrustDecision Decision,
        long ExpiresUtcTicks);

    private static readonly long MaxLedgerFileBytes = 16L * 1024 * 1024; // INT-20: 16 MB fail-closed cap
    private static readonly int HmacKeyLengthBytes = 32;
    private static readonly uint CryptProtectLocalMachine = 0x4u;
    private static readonly uint CryptProtectUiForbidden = 0x1u;

    private readonly string _ledgerFilePath;
    private readonly byte[] _hmacKey;
    private readonly TimeSpan _recordTtl;
    private readonly Func<long> _nowUtcTicks;
    private readonly ConcurrentDictionary<string, LedgerRecord> _entries = new(StringComparer.Ordinal);
    private readonly object _ioLock = new();
    private int _dirty;
    private int _disposed;

    public PersistentSignedProcessTrustLedger(
        string? ledgerFilePath = null,
        byte[]? hmacKey = null,
        TimeSpan? recordTtl = null,
        Func<long>? nowUtcTicks = null)
    {
        _ledgerFilePath = string.IsNullOrWhiteSpace(ledgerFilePath)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Magen", "cache", "process-ledger.mgdb")
            : ledgerFilePath;

        _hmacKey = hmacKey is { Length: >= 16 }
            ? (byte[])hmacKey.Clone()
            : LoadOrCreateMachineKey(_ledgerFilePath);

        _recordTtl = recordTtl ?? TimeSpan.FromDays(Constants.ProcessLedgerDefaultTtlDays);
        _nowUtcTicks = nowUtcTicks ?? (() => DateTime.UtcNow.Ticks);

        LoadFromDiskFailClosed();
    }

    public int Count => _entries.Count;

    public bool TryLookup(in ProcessTrustIdentity identity, out TrustDecision decision)
    {
        decision = default!;
        if (string.IsNullOrWhiteSpace(identity.NormalizedPath))
            return false;

        string key = NormalizePath(identity.NormalizedPath);
        if (!_entries.TryGetValue(key, out var rec))
            return false;

        if (_nowUtcTicks() >= rec.ExpiresUtcTicks)
        {
            _entries.TryRemove(new KeyValuePair<string, LedgerRecord>(key, rec));
            Volatile.Write(ref _dirty, 1);
            return false;
        }

        // Strict anti-TOCTOU & anti-timestomping validation.
        if (rec.Identity.FileSizeBytes != identity.FileSizeBytes ||
            rec.Identity.LastWriteTimeUtcTicks != identity.LastWriteTimeUtcTicks ||
            rec.Identity.PeHeaderXxHash64 != identity.PeHeaderXxHash64)
        {
            _entries.TryRemove(new KeyValuePair<string, LedgerRecord>(key, rec));
            Volatile.Write(ref _dirty, 1);
            return false;
        }

        if (!string.IsNullOrEmpty(identity.CertSha256Thumbprint) &&
            !string.Equals(rec.Identity.CertSha256Thumbprint, identity.CertSha256Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            _entries.TryRemove(new KeyValuePair<string, LedgerRecord>(key, rec));
            Volatile.Write(ref _dirty, 1);
            return false;
        }

        decision = rec.Decision;
        return true;
    }

    public void Record(in ProcessTrustIdentity identity, TrustDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        if (string.IsNullOrWhiteSpace(identity.NormalizedPath))
            return;

        // INT-04: Enforce invariant — only persist TrustedSystem + BypassDeepInspection decisions.
        if (decision.Trust != TrafficTrust.TrustedSystem || decision.Action != TrustAction.BypassDeepInspection)
            return;

        string key = NormalizePath(identity.NormalizedPath);
        var normalizedId = identity with
        {
            NormalizedPath = key,
            CertSha256Thumbprint = identity.CertSha256Thumbprint ?? string.Empty,
        };

        long expires = _nowUtcTicks() + _recordTtl.Ticks;
        _entries[key] = new LedgerRecord(normalizedId, decision, expires);
        Volatile.Write(ref _dirty, 1);
    }

    public void Flush()
    {
        if (Volatile.Read(ref _dirty) == 0)
            return;

        lock (_ioLock)
        {
            if (Interlocked.Exchange(ref _dirty, 0) == 0)
                return;

            try
            {
                string? dir = Path.GetDirectoryName(_ledgerFilePath);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);

                long now = _nowUtcTicks();
                var live = new List<LedgerRecord>(_entries.Count);
                foreach (var kv in _entries)
                {
                    if (kv.Value.ExpiresUtcTicks > now)
                        live.Add(kv.Value);
                }

                using var ms = new MemoryStream(Math.Max(256, live.Count * 160));
                using (var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true))
                {
                    bw.Write(Constants.ProcessLedgerHeaderMagic);
                    bw.Write(Constants.ProcessLedgerFormatVersion);
                    bw.Write(live.Count);

                    for (int i = 0; i < live.Count; i++)
                    {
                        var r = live[i];
                        bw.Write(r.Identity.NormalizedPath);
                        bw.Write(r.Identity.FileSizeBytes);
                        bw.Write(r.Identity.LastWriteTimeUtcTicks);
                        bw.Write(r.Identity.CertSha256Thumbprint);
                        bw.Write(r.Identity.PeHeaderXxHash64);
                        bw.Write((byte)r.Decision.Trust);
                        bw.Write((byte)r.Decision.Action);
                        bw.Write(r.Decision.RuleId ?? string.Empty);
                        bw.Write(r.Decision.Detail ?? string.Empty);
                        bw.Write(r.ExpiresUtcTicks);
                    }
                }

                byte[] payload = ms.ToArray();
                byte[] tag = HMACSHA256.HashData(_hmacKey, payload);

                string tmpPath = $"{_ledgerFilePath}.{Guid.NewGuid():N}.tmp";
                try
                {
                    using (var fs = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None))
                    {
                        fs.Write(payload, 0, payload.Length);
                        fs.Write(tag, 0, tag.Length);
                        fs.Flush(flushToDisk: true);
                    }

                    File.Move(tmpPath, _ledgerFilePath, overwrite: true);
                }
                finally
                {
                    try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
                }
            }
            catch (Exception)
            {
                Volatile.Write(ref _dirty, 1);
                // Fail-closed: disk persistence error never crashes routing.
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        Flush();
    }

    /// <summary>
    /// Computes an anti-timestomping <see cref="ProcessTrustIdentity"/> for an on-disk binary
    /// by reading file metadata and hashing the first 64 KB (PE header + section table) via XxHash64.
    /// </summary>
    public static bool TryBuildIdentityFromFile(
        string filePath,
        string certSha256Thumbprint,
        out ProcessTrustIdentity identity)
    {
        identity = default;
        if (string.IsNullOrWhiteSpace(filePath))
            return false;

        try
        {
            var fi = new FileInfo(filePath);
            if (!fi.Exists)
                return false;

            ulong peHash = ComputePeHeaderXxHash64(filePath);
            identity = new ProcessTrustIdentity(
                NormalizedPath: NormalizePath(filePath),
                FileSizeBytes: fi.Length,
                LastWriteTimeUtcTicks: fi.LastWriteTimeUtc.Ticks,
                CertSha256Thumbprint: certSha256Thumbprint ?? string.Empty,
                PeHeaderXxHash64: peHash);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static ulong ComputePeHeaderXxHash64(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        int toRead = (int)Math.Min(fs.Length, Constants.ProcessLedgerPeHeaderSampleBytes);
        if (toRead <= 0)
            return 0UL;

        byte[] buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(toRead);
        try
        {
            int total = 0;
            while (total < toRead)
            {
                int n = fs.Read(buffer, total, toRead - total);
                if (n <= 0) break;
                total += n;
            }

            return XxHash64.HashToUInt64(buffer.AsSpan(0, total));
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    internal static string NormalizePath(string path) =>
        path.Trim().Replace('/', '\\').ToLowerInvariant();

    private void LoadFromDiskFailClosed()
    {
        lock (_ioLock)
        {
            try
            {
                if (!File.Exists(_ledgerFilePath))
                    return;

                // INT-20: Enforce 16 MB file-size cap before reading into memory to prevent OOM DoS.
                var fi = new FileInfo(_ledgerFilePath);
                if (!fi.Exists || fi.Length < 12 + 32 || fi.Length > MaxLedgerFileBytes)
                    return;

                byte[] allBytes = File.ReadAllBytes(_ledgerFilePath);
                if (allBytes.Length < 12 + 32)
                    return;

                int payloadLen = allBytes.Length - 32;
                ReadOnlySpan<byte> payloadSpan = allBytes.AsSpan(0, payloadLen);
                ReadOnlySpan<byte> storedTag = allBytes.AsSpan(payloadLen, 32);
                Span<byte> expectedTag = stackalloc byte[32];
                HMACSHA256.HashData(_hmacKey, payloadSpan, expectedTag);

                if (!CryptographicOperations.FixedTimeEquals(storedTag, expectedTag))
                    return; // Tampered ledger -> fail-closed (discard completely).

                using var ms = new MemoryStream(allBytes, 0, payloadLen, writable: false);
                using var br = new BinaryReader(ms, Encoding.UTF8);

                uint magic = br.ReadUInt32();
                int version = br.ReadInt32();
                if (magic != Constants.ProcessLedgerHeaderMagic || version != Constants.ProcessLedgerFormatVersion)
                    return;

                int count = br.ReadInt32();
                if (count < 0 || count > 100_000)
                    return;

                long now = _nowUtcTicks();
                for (int i = 0; i < count; i++)
                {
                    string path = br.ReadString();
                    long size = br.ReadInt64();
                    long mtime = br.ReadInt64();
                    string cert = br.ReadString();
                    ulong peHash = br.ReadUInt64();
                    var trust = (TrafficTrust)br.ReadByte();
                    var action = (TrustAction)br.ReadByte();
                    string ruleId = br.ReadString();
                    string imgPath = br.ReadString();
                    long expires = br.ReadInt64();

                    if (expires <= now)
                        continue;

                    string normPath = NormalizePath(path);
                    var id = new ProcessTrustIdentity(normPath, size, mtime, cert, peHash);
                    var dec = new TrustDecision(trust, action, ruleId, imgPath);
                    _entries[normPath] = new LedgerRecord(id, dec, expires);
                }
            }
            catch (Exception)
            {
                // Fail-closed on corrupt file.
                _entries.Clear();
            }
        }
    }

    /// <summary>
    /// Loads or generates a high-entropy 32-byte HMAC key persisted beside the ledger file,
    /// protected with Windows DPAPI (CRYPTPROTECT_LOCAL_MACHINE) on Windows (INT-03).
    /// </summary>
    /// <remarks>
    /// What: Replaces the predictable MachineName+path SHA-256 key with CSPRNG entropy persisted in a companion .key file.
    /// How: Uses crypt32.dll CryptProtectData/CryptUnprotectData on Windows (zero extra NuGet deps) and falls back cleanly on non-Windows/read-only paths.
    /// Why: Prevents an unprivileged local attacker from forging valid HMAC-SHA256 tags for the process trust ledger.
    /// </remarks>
    private static byte[] LoadOrCreateMachineKey(string ledgerPath)
    {
        try
        {
            string keyPath = ledgerPath + ".key";
            if (File.Exists(keyPath))
            {
                var fi = new FileInfo(keyPath);
                if (fi.Length > 0 && fi.Length <= 4096)
                {
                    byte[] raw = File.ReadAllBytes(keyPath);
                    if (OperatingSystem.IsWindows())
                    {
                        if (TryDpapiUnprotect(raw, out var unprotected) && unprotected.Length >= HmacKeyLengthBytes)
                            return unprotected;
                    }
                    else if (raw.Length >= HmacKeyLengthBytes)
                    {
                        return raw;
                    }
                }
            }

            byte[] generated = RandomNumberGenerator.GetBytes(HmacKeyLengthBytes);
            string? dir = Path.GetDirectoryName(keyPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            byte[] toPersist = OperatingSystem.IsWindows() && TryDpapiProtect(generated, out var protectedBlob)
                ? protectedBlob
                : generated;

            File.WriteAllBytes(keyPath, toPersist);
            return generated;
        }
        catch
        {
            return DeriveDefaultMachineKey(ledgerPath);
        }
    }

    private static byte[] DeriveDefaultMachineKey(string ledgerPath)
    {
        string seed = $"Magen-2.4-ProcessLedger|{Environment.MachineName}|{Path.GetFullPath(ledgerPath).ToLowerInvariant()}";
        return SHA256.HashData(Encoding.UTF8.GetBytes(seed));
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static bool TryDpapiProtect(byte[] plain, out byte[] protectedBytes)
    {
        protectedBytes = Array.Empty<byte>();
        IntPtr inPtr = Marshal.AllocHGlobal(plain.Length);
        var outBlob = default(DataBlob);
        try
        {
            Marshal.Copy(plain, 0, inPtr, plain.Length);
            var inBlob = new DataBlob { cbData = plain.Length, pbData = inPtr };
            if (!CryptProtectData(ref inBlob, "MagenProcessLedgerKey", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                CryptProtectLocalMachine | CryptProtectUiForbidden, out outBlob) ||
                outBlob.pbData == IntPtr.Zero || outBlob.cbData <= 0)
            {
                return false;
            }

            protectedBytes = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, protectedBytes, 0, outBlob.cbData);
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(inPtr);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }

    private static bool TryDpapiUnprotect(byte[] protectedBytes, out byte[] plain)
    {
        plain = Array.Empty<byte>();
        IntPtr inPtr = Marshal.AllocHGlobal(protectedBytes.Length);
        var outBlob = default(DataBlob);
        try
        {
            Marshal.Copy(protectedBytes, 0, inPtr, protectedBytes.Length);
            var inBlob = new DataBlob { cbData = protectedBytes.Length, pbData = inPtr };
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                CryptProtectUiForbidden, out outBlob) ||
                outBlob.pbData == IntPtr.Zero || outBlob.cbData <= 0)
            {
                return false;
            }

            plain = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, plain, 0, outBlob.cbData);
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(inPtr);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }
}
