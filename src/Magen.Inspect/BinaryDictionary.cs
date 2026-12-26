namespace Magen.Inspect;

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// What:
///   Memory-mapped binary dictionary supporting legacy MDIC v1, hardened MDIC v2, and MDIC v3
///   (4 severity tiers 0..3, script/boundary flags WholeWordOnly/PrefixAllowed, SHA256-CTR
///   payload obfuscation, and RFC 8032 Ed25519 cryptographic signature verification).
/// How:
///   - Reads MDIC v2/v3 16-byte LE header (Magic, Version=2|3, Flags, EntryCount, PayloadByteLen),
///     verifies the 64-byte Ed25519 signature trailer over [Header || ObfuscatedPayload] when
///     present/required, unmasks the SHA256-CTR stream in a pooled buffer, and parses each
///     (ushort ByteLen, byte SeverityTier, byte ScriptAndFlags, UTF-8 pattern) record.
///   - Retains full MDIC v1 read/compile compatibility for legacy unit tests while surfacing
///     typed <see cref="DictionaryEntry"/> records, <see cref="AllowlistTerms"/> (Severity=0),
///     <see cref="SeverityByTerm"/> (Severity=1..3), and <see cref="FlagsByTerm"/>.
/// Why:
///   Resolves QA Report 14 [R14-P0-01]/[R14-P0-02] and Magen 3.3 MDIC v3.1 upgrade: preserves
///   severity tiers 0..3, WholeWordOnly/PrefixAllowed flags, and Torah/Medical allowlists on disk,
///   deduplicates with Allowlist(0)-first then Max(1..3), and enforces tamper-evident Ed25519 integrity.
/// </summary>
internal sealed class BinaryDictionary : IDisposable
{
    public const int MagicValue = ('M' << 24) | ('D' << 16) | ('I' << 8) | 'C';
    public const int SupportedVersion = 1;
    public const int Version2 = 2;
    public const int Version3 = 3;
    private static readonly ushort VersionV2 = 2;
    private static readonly ushort VersionV3 = 3;
    private static readonly int HeaderSizeV1 = 12;
    private static readonly int HeaderSizeV2 = 16;
    private static readonly int Ed25519SignatureLength = 64;
    private static readonly int MaxTermCountCap = 2_000_000;
    private static readonly int MaxPatternByteCap = 256;
    private static readonly ushort FlagObfuscated = 0x0001;
    private static readonly ushort FlagSignedEd25519 = 0x0002;
    private static readonly byte[] ObfDomainTag = Encoding.ASCII.GetBytes("MAGEN-MDIC-V2-OBF");

    // RFC 8410 Ed25519 SPKI DER 12-byte prefix + pinned Magen 3.2 dictionary signing key.
    private static readonly byte[] Ed25519SpkiPrefix =
    {
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    // Matches models/magen-dict-signing.pub compiled by tools/compile_dictionary.py.
    private static readonly byte[] DefaultDictionaryPublicKey32 =
        Convert.FromBase64String("kVTPe7YOqjh/lACbCeefvIO2PztYN+2cEvPDSoh5kss=");

    internal readonly record struct DictionaryEntry(
        string Term,
        byte Severity,
        byte ScriptAndFlags)
    {
        public byte Script => (byte)(ScriptAndFlags & 0x07);
        public bool WholeWordOnly => (ScriptAndFlags & 0x10) != 0;
        public bool PrefixAllowed => (ScriptAndFlags & 0x20) != 0;
    }

    private readonly string[] _terms;
    private readonly DictionaryEntry[] _entries;
    private readonly string[] _allowlistTerms;
    private readonly Dictionary<string, int> _severityByTerm;
    private readonly Dictionary<string, byte> _flagsByTerm;
    private readonly Dictionary<string, DictionaryEntry> _entriesByTerm;

    public int Count => _terms.Length;
    public int FormatVersion { get; }
    public bool SignatureVerified { get; }
    public IReadOnlyList<string> Terms => _terms;
    public IReadOnlyList<DictionaryEntry> Entries => _entries;
    public IReadOnlyList<string> AllowlistTerms => _allowlistTerms;
    public IReadOnlyDictionary<string, int> SeverityByTerm => _severityByTerm;
    public IReadOnlyDictionary<string, byte> FlagsByTerm => _flagsByTerm;
    public IReadOnlyDictionary<string, DictionaryEntry> EntriesByTerm => _entriesByTerm;

    private BinaryDictionary(
        string[] terms,
        DictionaryEntry[] entries,
        string[] allowlistTerms,
        Dictionary<string, int> severityByTerm,
        Dictionary<string, byte> flagsByTerm,
        Dictionary<string, DictionaryEntry> entriesByTerm,
        int formatVersion,
        bool signatureVerified)
    {
        _terms = terms;
        _entries = entries;
        _allowlistTerms = allowlistTerms;
        _severityByTerm = severityByTerm;
        _flagsByTerm = flagsByTerm;
        _entriesByTerm = entriesByTerm;
        FormatVersion = formatVersion;
        SignatureVerified = signatureVerified;
    }

    // [SCR-20261222-06 / HIGH-60]
    // What: Enforce pinned Ed25519 key precedence and optional legacy v1 rejection in BinaryDictionary.Open,
    //       and expose OpenTrusted() for fail-closed production dictionary loading.
    // How: Prefer explicit publicKey32 or embedded DefaultDictionaryPublicKey32 over any sidecar .pub file;
    //      reject unsigned MDIC v1 when requireSignatureForV2 or rejectV1 is true.
    // Why: Previously a sidecar .pub file overrode DefaultDictionaryPublicKey32 and MDIC v1 bypassed
    //      signature enforcement, enabling full dictionary forgery via untrusted files on disk.
    internal static BinaryDictionary OpenTrusted(string path, byte[]? pinnedPublicKey32 = null)
        => Open(
            path,
            publicKey32: pinnedPublicKey32 ?? DefaultDictionaryPublicKey32,
            requireSignatureForV2: true,
            allowSidecarPublicKey: false,
            rejectV1: true);

    public static BinaryDictionary Open(
        string path,
        byte[]? publicKey32 = null,
        bool requireSignatureForV2 = false,
        bool allowSidecarPublicKey = false,
        bool rejectV1 = false)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists)
            throw new FileNotFoundException("Binary dictionary file not found.", path);
        if (fi.Length < HeaderSizeV2)
            throw new InvalidDataException("Dictionary file is truncated (smaller than header).");

        // Peek magic & version from first 8 bytes
        byte[] headerPeek = new byte[8];
        using (var peekFs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (peekFs.Read(headerPeek, 0, 8) != 8)
                throw new InvalidDataException("Dictionary header is truncated.");
        }

        int magic = BinaryPrimitives.ReadInt32LittleEndian(headerPeek.AsSpan(0, 4));
        if (magic != MagicValue)
            throw new InvalidDataException("Bad dictionary magic.");

        ushort versionLo = BinaryPrimitives.ReadUInt16LittleEndian(headerPeek.AsSpan(4, 2));
        int versionInt = BinaryPrimitives.ReadInt32LittleEndian(headerPeek.AsSpan(4, 4));

        if (versionLo == VersionV2 || versionLo == VersionV3)
        {
            // Rule 10 / HIGH-60: Never allow an untrusted sidecar .pub file to override the pinned embedded key.
            byte[]? resolvedKey = publicKey32
                ?? DefaultDictionaryPublicKey32
                ?? (allowSidecarPublicKey ? TryLoadSidecarPublicKey(path) : null);
            return OpenV2OrV3(path, resolvedKey, requireSignatureForV2, versionLo);
        }

        if (versionInt == SupportedVersion)
        {
            if (requireSignatureForV2 || rejectV1)
                throw new InvalidDataException("Legacy unsigned MDIC v1 dictionary rejected by Ed25519 signature policy.");
            return OpenV1(path, fi.Length);
        }

        throw new InvalidDataException($"Unsupported dictionary version: {versionInt} (expected 1, 2, or 3).");
    }

    private static BinaryDictionary OpenV2OrV3(string path, byte[]? publicKey32, bool requireSignature, ushort expectedVersion)
    {
        byte[] rawFile = File.ReadAllBytes(path);
        if (rawFile.Length < HeaderSizeV2)
            throw new InvalidDataException($"MDIC v{expectedVersion} file is truncated.");

        ReadOnlySpan<byte> header = rawFile.AsSpan(0, HeaderSizeV2);
        int magic = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(0, 4));
        ushort version = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(4, 2));
        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(header.Slice(6, 2));
        uint entryCountU = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(8, 4));
        uint payloadLenU = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(12, 4));

        if (magic != MagicValue || (version != VersionV2 && version != VersionV3))
            throw new InvalidDataException($"Invalid MDIC v{expectedVersion} header.");
        if (entryCountU > (uint)MaxTermCountCap)
            throw new InvalidDataException($"Invalid MDIC v{version} entry count: {entryCountU}.");

        bool isObfuscated = (flags & FlagObfuscated) != 0;
        bool isSigned = (flags & FlagSignedEd25519) != 0;

        if (requireSignature && !isSigned)
            throw new InvalidDataException($"MDIC v{version} dictionary is unsigned while signature verification is required.");

        long expectedLen = HeaderSizeV2 + (long)payloadLenU + (isSigned ? Ed25519SignatureLength : 0L);
        if (rawFile.Length != expectedLen)
            throw new InvalidDataException($"MDIC v{version} length mismatch: expected {expectedLen}, got {rawFile.Length}.");

        bool sigVerified = false;
        if (isSigned)
        {
            if (publicKey32 is null || publicKey32.Length != 32)
                throw new InvalidDataException($"MDIC v{version} signature present but valid 32-byte Ed25519 public key was not provided.");

            int signedLen = HeaderSizeV2 + (int)payloadLenU;
            byte[] sigBytes = rawFile.AsSpan(signedLen, Ed25519SignatureLength).ToArray();
            byte[] signedRegion = rawFile.AsSpan(0, signedLen).ToArray();

            if (!DictionaryEd25519Verifier.Verify(publicKey32, sigBytes, signedRegion))
                throw new InvalidDataException($"MDIC v{version} Ed25519 signature verification FAILED — refusing tampered dictionary.");

            sigVerified = true;
        }

        int payloadLen = (int)payloadLenU;
        byte[] payloadBuf = ArrayPool<byte>.Shared.Rent(Math.Max(1, payloadLen));
        try
        {
            rawFile.AsSpan(HeaderSizeV2, payloadLen).CopyTo(payloadBuf);
            if (isObfuscated)
            {
                ApplySha256CtrXor(payloadBuf.AsSpan(0, payloadLen), header);
            }

            int count = (int)entryCountU;
            var entries = new DictionaryEntry[count];
            var flaggedTerms = new List<string>(count);
            var allowTerms = new List<string>();
            var sevMap = new Dictionary<string, int>(count, StringComparer.OrdinalIgnoreCase);
            var flagsMap = new Dictionary<string, byte>(count, StringComparer.OrdinalIgnoreCase);
            var entryMap = new Dictionary<string, DictionaryEntry>(count, StringComparer.OrdinalIgnoreCase);

            int offset = 0;
            ReadOnlySpan<byte> payload = payloadBuf.AsSpan(0, payloadLen);
            for (int i = 0; i < count; i++)
            {
                if (offset + 4 > payloadLen)
                    throw new InvalidDataException($"MDIC v{version} record {i} header truncated.");

                ushort byteLen = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(offset, 2));
                byte severity = payload[offset + 2];
                byte scriptAndFlags = payload[offset + 3];
                offset += 4;

                if (byteLen > MaxPatternByteCap || offset + byteLen > payloadLen)
                    throw new InvalidDataException($"MDIC v{version} record {i} length ({byteLen}) out of bounds.");
                if (severity > 3)
                    throw new InvalidDataException($"MDIC v{version} record {i} invalid severity tier: {severity}.");

                string term = byteLen == 0 ? string.Empty : Encoding.UTF8.GetString(payload.Slice(offset, byteLen));
                offset += byteLen;

                var entry = new DictionaryEntry(term, severity, scriptAndFlags);
                entries[i] = entry;
                if (term.Length == 0)
                    continue;

                flagsMap[term] = scriptAndFlags;
                entryMap[term] = entry;

                if (severity == 0)
                {
                    allowTerms.Add(term);
                }
                else
                {
                    flaggedTerms.Add(term);
                    sevMap[term] = severity;
                }
            }

            if (offset != payloadLen)
                throw new InvalidDataException($"MDIC v{version} payload trailing bytes: parsed {offset} != {payloadLen}.");

            return new BinaryDictionary(
                flaggedTerms.ToArray(),
                entries,
                allowTerms.ToArray(),
                sevMap,
                flagsMap,
                entryMap,
                formatVersion: version,
                signatureVerified: sigVerified);
        }
        finally
        {
            // LOW-40 (SCR-20261226-22): Clear rented payload buffer before returning to ArrayPool.
            ArrayPool<byte>.Shared.Return(payloadBuf, clearArray: true);
        }
    }

    private static BinaryDictionary OpenV1(string path, long fileLength)
    {
        using var mmf = MemoryMappedFile.CreateFromFile(path, FileMode.Open, null, 0, MemoryMappedFileAccess.Read);
        using var acc = mmf.CreateViewAccessor(0, fileLength, MemoryMappedFileAccess.Read);

        if (fileLength < HeaderSizeV1 + 4)
            throw new InvalidDataException("Dictionary file is truncated (smaller than header).");

        var count = acc.ReadInt32(8);
        if (count < 0 || count > MaxTermCountCap)
            throw new InvalidDataException($"Invalid dictionary term count: {count} (must be 0..{MaxTermCountCap}).");

        var offsetTableBytes = 4L * ((long)count + 1L);
        if (HeaderSizeV1 + offsetTableBytes > fileLength)
            throw new InvalidDataException(
                $"Dictionary offset table ({HeaderSizeV1 + offsetTableBytes} bytes) exceeds file length ({fileLength} bytes).");

        var blobStart = HeaderSizeV1 + offsetTableBytes;
        var blobMaxLen = fileLength - blobStart;

        var totalBlobBytes = acc.ReadUInt32(HeaderSizeV1 + 4L * count);
        if (totalBlobBytes > blobMaxLen)
            throw new InvalidDataException(
                $"Dictionary sentinel offset ({totalBlobBytes}) exceeds blob size ({blobMaxLen}).");

        var terms = new string[count];
        var entries = new DictionaryEntry[count];
        var sevMap = new Dictionary<string, int>(count, StringComparer.OrdinalIgnoreCase);
        var flagsMap = new Dictionary<string, byte>(count, StringComparer.OrdinalIgnoreCase);
        var entryMap = new Dictionary<string, DictionaryEntry>(count, StringComparer.OrdinalIgnoreCase);

        byte[] scratch = ArrayPool<byte>.Shared.Rent(MaxPatternByteCap);
        try
        {
            for (var i = 0; i < count; i++)
            {
                var start = acc.ReadUInt32(HeaderSizeV1 + 4L * i);
                var end = acc.ReadUInt32(HeaderSizeV1 + 4L * (i + 1));

                if (end < start)
                    throw new InvalidDataException($"Corrupt dictionary offsets at index {i}: end ({end}) < start ({start}).");
                if (end > blobMaxLen)
                    throw new InvalidDataException($"Dictionary term offset at index {i} ({end}) exceeds file bounds ({blobMaxLen}).");

                var lenLong = (long)end - start;
                if (lenLong > MaxPatternByteCap)
                    throw new InvalidDataException($"Dictionary term length at index {i} ({lenLong} bytes) exceeds {MaxPatternByteCap}-byte safety cap.");

                var len = (int)lenLong;
                string term;
                if (len == 0)
                {
                    term = string.Empty;
                }
                else
                {
                    if (scratch.Length < len)
                    {
                        ArrayPool<byte>.Shared.Return(scratch);
                        scratch = ArrayPool<byte>.Shared.Rent(len);
                    }
                    acc.ReadArray(blobStart + start, scratch, 0, len);
                    term = Encoding.UTF8.GetString(scratch, 0, len);
                }

                terms[i] = term;
                var entry = new DictionaryEntry(term, Severity: 2, ScriptAndFlags: 0x10);
                entries[i] = entry;
                if (term.Length > 0)
                {
                    sevMap[term] = 2;
                    flagsMap[term] = 0x10;
                    entryMap[term] = entry;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(scratch);
        }

        return new BinaryDictionary(
            terms,
            entries,
            Array.Empty<string>(),
            sevMap,
            flagsMap,
            entryMap,
            formatVersion: SupportedVersion,
            signatureVerified: false);
    }

    /// <summary>Legacy MDIC v1 compiler preserved for backward compatibility with existing tests.</summary>
    public static void Compile(string path, IEnumerable<string> rawTerms)
    {
        var terms = rawTerms
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Select(t => t.Trim())
            .Where(t => t.Length is >= 2 and <= 64)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(t => t, StringComparer.Ordinal)
            .ToArray();

        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write);
        using var w = new BinaryWriter(fs);
        w.Write(MagicValue);
        w.Write(SupportedVersion);
        w.Write(terms.Length);

        var pos = 0L;
        foreach (var t in terms)
        {
            w.Write(checked((uint)pos));
            pos += Encoding.UTF8.GetByteCount(t);
        }
        w.Write(checked((uint)pos));

        foreach (var t in terms)
            w.Write(Encoding.UTF8.GetBytes(t));
        w.Flush();
    }

    /// <summary>Compiles an MDIC v2 binary dictionary (obfuscated, with optional 64-byte Ed25519 signature).</summary>
    public static void CompileV2(
        string path,
        IEnumerable<DictionaryEntry> rawEntries,
        bool obfuscate = true,
        Func<byte[], byte[]>? ed25519Signer = null)
        => CompileVersioned(path, rawEntries, VersionV2, obfuscate, ed25519Signer);

    /// <summary>Compiles an MDIC v3 binary dictionary preserving WholeWordOnly/PrefixAllowed flags and dedup rules.</summary>
    public static void CompileV3(
        string path,
        IEnumerable<DictionaryEntry> rawEntries,
        bool obfuscate = true,
        Func<byte[], byte[]>? ed25519Signer = null)
        => CompileVersioned(path, rawEntries, VersionV3, obfuscate, ed25519Signer);

    private static void CompileVersioned(
        string path,
        IEnumerable<DictionaryEntry> rawEntries,
        ushort targetVersion,
        bool obfuscate,
        Func<byte[], byte[]>? ed25519Signer)
    {
        // Dedup policy: Severity == 0 (Allowlist) ALWAYS takes precedence;
        // among flagged severities 1..3, take MAX severity while preserving WholeWordOnly/PrefixAllowed flags.
        var entries = rawEntries
            .Where(e => !string.IsNullOrWhiteSpace(e.Term))
            .Select(e => e with { Term = e.Term.Trim(), Severity = (byte)Math.Clamp((int)e.Severity, 0, 3) })
            .Where(e => e.Term.Length is >= 2 and <= 64)
            .GroupBy(e => e.Term, StringComparer.OrdinalIgnoreCase)
            .Select(DeduplicateGroup)
            .OrderBy(e => e.Term, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        using var payloadStream = new MemoryStream(entries.Length * 16);
        Span<byte> recHdr = stackalloc byte[4];
        int writtenCount = 0;
        foreach (var e in entries)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(e.Term);
            if (utf8.Length > MaxPatternByteCap) continue;
            BinaryPrimitives.WriteUInt16LittleEndian(recHdr.Slice(0, 2), (ushort)utf8.Length);
            recHdr[2] = e.Severity;
            recHdr[3] = e.ScriptAndFlags;
            payloadStream.Write(recHdr);
            payloadStream.Write(utf8);
            writtenCount++;
        }

        byte[] payload = payloadStream.ToArray();
        ushort flags = 0;
        if (obfuscate) flags |= FlagObfuscated;
        if (ed25519Signer is not null) flags |= FlagSignedEd25519;

        byte[] header16 = new byte[HeaderSizeV2];
        BinaryPrimitives.WriteInt32LittleEndian(header16.AsSpan(0, 4), MagicValue);
        BinaryPrimitives.WriteUInt16LittleEndian(header16.AsSpan(4, 2), targetVersion);
        BinaryPrimitives.WriteUInt16LittleEndian(header16.AsSpan(6, 2), flags);
        BinaryPrimitives.WriteUInt32LittleEndian(header16.AsSpan(8, 4), (uint)writtenCount);
        BinaryPrimitives.WriteUInt32LittleEndian(header16.AsSpan(12, 4), (uint)payload.Length);

        if (obfuscate)
            ApplySha256CtrXor(payload, header16);

        byte[] signedRegion = new byte[HeaderSizeV2 + payload.Length];
        header16.CopyTo(signedRegion, 0);
        payload.CopyTo(signedRegion, HeaderSizeV2);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path)) ?? ".");
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write);
        fs.Write(signedRegion);
        if (ed25519Signer is not null)
        {
            byte[] sig = ed25519Signer(signedRegion);
            if (sig.Length != Ed25519SignatureLength)
                throw new InvalidOperationException("Ed25519 signer must return exactly 64 bytes.");
            fs.Write(sig);
        }
        fs.Flush();
    }

    private static DictionaryEntry DeduplicateGroup(IGrouping<string, DictionaryEntry> group)
    {
        bool hasAllow = false;
        DictionaryEntry bestAllow = default;
        byte allowFlags = 0;

        byte maxSev = 0;
        DictionaryEntry bestFlagged = default;
        byte flaggedFlags = 0;

        foreach (var item in group)
        {
            if (item.Severity == 0)
            {
                if (!hasAllow)
                {
                    hasAllow = true;
                    bestAllow = item;
                }
                allowFlags |= item.ScriptAndFlags;
            }
            else if (item.Severity > maxSev)
            {
                maxSev = item.Severity;
                bestFlagged = item;
                flaggedFlags = item.ScriptAndFlags;
            }
            else if (item.Severity == maxSev)
            {
                flaggedFlags |= item.ScriptAndFlags;
            }
        }

        if (hasAllow)
            return bestAllow with { ScriptAndFlags = allowFlags };

        return bestFlagged with { ScriptAndFlags = flaggedFlags };
    }

    private static void ApplySha256CtrXor(Span<byte> data, ReadOnlySpan<byte> header16)
    {
        Span<byte> input = stackalloc byte[ObfDomainTag.Length + HeaderSizeV2 + 4];
        ObfDomainTag.CopyTo(input);
        header16.CopyTo(input.Slice(ObfDomainTag.Length, HeaderSizeV2));
        Span<byte> keystream = stackalloc byte[32];

        int pos = 0;
        uint blockIdx = 0;
        while (pos < data.Length)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(input.Slice(ObfDomainTag.Length + HeaderSizeV2, 4), blockIdx);
            SHA256.HashData(input, keystream);
            int take = Math.Min(32, data.Length - pos);
            for (int j = 0; j < take; j++)
                data[pos + j] ^= keystream[j];
            pos += take;
            blockIdx++;
        }
    }

    internal static byte[]? TryLoadSidecarPublicKey(string dictPath)
    {
        string? dir = Path.GetDirectoryName(dictPath);
        if (string.IsNullOrEmpty(dir)) return null;

        string[] candidates =
        {
            dictPath + ".pub",
            Path.Combine(dir, "magen-dict-signing.pub"),
            Path.Combine(dir, "magen-model-signing.pub"),
        };

        foreach (var cand in candidates)
        {
            if (!File.Exists(cand)) continue;
            try
            {
                byte[] raw = File.ReadAllBytes(cand);
                if (TryParsePublicKeyBytes(raw, out var key32))
                    return key32;
            }
            catch (Exception)
            {
                // Ignore unreadable candidate and try next.
            }
        }
        return null;
    }

    internal static bool TryParsePublicKeyBytes(byte[] raw, out byte[] publicKey32)
    {
        publicKey32 = Array.Empty<byte>();
        if (raw.Length == 32)
        {
            publicKey32 = raw;
            return true;
        }
        if (raw.Length == 44 && raw.AsSpan(0, 12).SequenceEqual(Ed25519SpkiPrefix))
        {
            publicKey32 = raw.AsSpan(12, 32).ToArray();
            return true;
        }

        string text = Encoding.ASCII.GetString(raw).Trim();
        if (text.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal))
        {
            var sb = new StringBuilder(64);
            foreach (var line in text.Split('\n'))
            {
                var l = line.Trim();
                if (l.StartsWith("-----", StringComparison.Ordinal) || l.Length == 0) continue;
                sb.Append(l);
            }
            try
            {
                byte[] der = Convert.FromBase64String(sb.ToString());
                if (der.Length == 44 && der.AsSpan(0, 12).SequenceEqual(Ed25519SpkiPrefix))
                {
                    publicKey32 = der.AsSpan(12, 32).ToArray();
                    return true;
                }
            }
            catch (FormatException)
            {
                return false;
            }
        }
        return false;
    }

    public void Dispose()
    {
        // All OS handles are eagerly closed upon Open() completion.
    }

    /// <summary>
    /// Zero-dependency RFC 8032 Ed25519 signature verifier with small-order public key rejection
    /// (aligned with Magen.AI.Worker.ModelIntegrity.Ed25519Verifier while respecting Rule1_DependencyDAG).
    /// </summary>
    internal static class DictionaryEd25519Verifier
    {
        private static readonly BigInteger P = (BigInteger.One << 255) - 19;
        private static readonly BigInteger L =
            (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        private static readonly BigInteger D =
            BigInteger.Parse("37095705934669439343138083508754565189542113879843219016388785533085940283555");
        private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);
        private static readonly BigInteger ExpP5Over8 = (P - 5) / 8;

        private static readonly Point BasePoint = new(
            BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202"),
            BigInteger.Parse("46316835694926478169428394003475163141307993866256225615783033603165251855960"),
            BigInteger.One,
            Mod(BigInteger.Parse("15112221349535400772501151409588531511454012693041857206046113283949847762202") *
                BigInteger.Parse("46316835694926478169428394003475163141307993866256225615783033603165251855960")));

        private static readonly Point Identity = new(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);

        private readonly record struct Point(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

        public static bool Verify(byte[] publicKey, byte[] signature, byte[] message)
        {
            if (publicKey.Length != 32 || signature.Length != 64)
                return false;
            if (!TryDecodePoint(publicKey, out var a))
                return false;
            if (IsSmallOrder(a))
                return false;

            var rBytes = signature.AsSpan(0, 32);
            var sBytes = signature.AsSpan(32, 32);
            if (!TryDecodePoint(rBytes, out var r))
                return false;

            var s = new BigInteger(sBytes, isUnsigned: true, isBigEndian: false);
            if (s >= L)
                return false;

            byte[] hDigest;
            using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
            {
                sha.AppendData(rBytes);
                sha.AppendData(publicKey);
                sha.AppendData(message);
                hDigest = sha.GetHashAndReset();
            }

            var h = new BigInteger(hDigest, isUnsigned: true, isBigEndian: false) % L;
            var lhs = ScalarMul(BasePoint, s);
            var rhs = Add(r, ScalarMul(a, h));
            return PointsEqual(lhs, rhs);
        }

        private static bool IsSmallOrder(in Point pt)
        {
            var p2 = Add(pt, pt);
            var p4 = Add(p2, p2);
            var p8 = Add(p4, p4);
            return PointsEqual(p8, Identity);
        }

        private static BigInteger Mod(BigInteger v)
        {
            var r = v % P;
            return r.Sign < 0 ? r + P : r;
        }

        private static bool TryDecodePoint(ReadOnlySpan<byte> enc, out Point pt)
        {
            pt = Identity;
            Span<byte> yBuf = stackalloc byte[32];
            enc.CopyTo(yBuf);
            var sign = (yBuf[31] >> 7) & 1;
            yBuf[31] &= 0x7F;

            var y = new BigInteger(yBuf, isUnsigned: true, isBigEndian: false);
            if (y >= P) return false;

            var y2 = Mod(y * y);
            var u = Mod(y2 - 1);
            var v = Mod(D * y2 + 1);
            var v3 = Mod(v * v * v);
            var v7 = Mod(v3 * v3 * v);
            var x = Mod(u * v3 * BigInteger.ModPow(Mod(u * v7), ExpP5Over8, P));

            var vx2 = Mod(v * x * x);
            if (vx2 != u)
            {
                if (vx2 != Mod(-u))
                    return false;
                x = Mod(x * SqrtM1);
            }

            if (x.IsZero && sign == 1)
                return false;

            if (((x & 1) == BigInteger.One) != (sign == 1))
                x = P - x;

            pt = new Point(x, y, BigInteger.One, Mod(x * y));
            return true;
        }

        private static Point Add(in Point p1, in Point p2)
        {
            var a = Mod((p1.Y - p1.X) * (p2.Y - p2.X));
            var b = Mod((p1.Y + p1.X) * (p2.Y + p2.X));
            var c = Mod(2 * D * p1.T * p2.T);
            var d = Mod(2 * p1.Z * p2.Z);
            var e = Mod(b - a);
            var f = Mod(d - c);
            var g = Mod(d + c);
            var h = Mod(b + a);
            return new Point(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
        }

        private static Point ScalarMul(Point p, BigInteger k)
        {
            var result = Identity;
            var addend = p;
            while (k > 0)
            {
                if (!k.IsEven)
                    result = Add(result, addend);
                addend = Add(addend, addend);
                k >>= 1;
            }
            return result;
        }

        private static bool PointsEqual(in Point p1, in Point p2)
            => Mod(p1.X * p2.Z - p2.X * p1.Z).IsZero
            && Mod(p1.Y * p2.Z - p2.Y * p1.Z).IsZero;
    }
}
