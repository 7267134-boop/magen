namespace Magen.Inspect.MitmProxy;

using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

/// <summary>
/// Parses TLS ClientHello to extract Server Name Indication (PROMPT 3C; Magen 2.1 QA-Verified + Security Hardened).
/// Supports multi-read peeking up to 16 KB + 5-byte TLS record header so Chrome/Edge TLS 1.3
/// Post-Quantum ClientHellos (e.g., X25519MLKEM768 key shares > 2 KB) extract SNI reliably.
/// Zero-allocation span-based parser with RFC 6066 / RFC 8446 anti-spoofing validation:
/// • Validates TLS record legacy version (0x0300..0x0304), record length (<= 16384), and handshake bounds.
/// • Rejects duplicate SNI (0x0000) extensions and duplicate host_name (0x00) entries (RFC 6066 §3).
/// • Rejects trailing garbage inside server_name_list, invalid DNS label syntax, and literal IP addresses in SNI.
/// • Exposes TryExtractSniStrict so callers can fail-closed on spoofed/malformed ClientHellos.
/// </summary>
internal static class SniExtractor
{
    private const int TlsRecordHeaderLength = 5;
    private const int MaxTlsRecordPayload = 16 * 1024;
    private const byte TlsHandshakeContentType = 0x16;
    public const ushort TlsExtensionEch = 0xFE0D;

    /// <summary>Detects TLS 1.3 Encrypted Client Hello (ECH, extension 0xFE0D) including across fragmented TLS records.</summary>
    public static bool HasEchExtension(ReadOnlySpan<byte> clientHello)
    {
        TryExtractSniStrict(clientHello, out _, out _, out bool hasEch);
        if (hasEch)
            return true;

        // INFO-01 (SCR-20261226-21): Strict TLS record + handshake length bounds on synthetic fallback scan.
        if (clientHello.Length < 48 || clientHello[0] != TlsHandshakeContentType)
            return false;
        int recordLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(3, 2));
        if (recordLen > MaxTlsRecordPayload)
            return false;
        int recordEnd = recordLen > 0
            ? Math.Min(clientHello.Length, TlsRecordHeaderLength + recordLen)
            : clientHello.Length;
        if (recordEnd < 48 || (recordLen > 0 && clientHello[TlsRecordHeaderLength] != 0x01))
            return false;
        int handshakeLen = (clientHello[6] << 16) | (clientHello[7] << 8) | clientHello[8];
        int handshakeEnd = (recordLen > 0 && handshakeLen > 0)
            ? Math.Min(recordEnd, TlsRecordHeaderLength + 4 + handshakeLen)
            : recordEnd;
        int pos = 43;
        if (pos >= handshakeEnd) return false;
        int sessionIdLen = clientHello[pos++];
        if (pos + sessionIdLen > handshakeEnd) return false;
        pos += sessionIdLen;
        if (pos + 2 > handshakeEnd) return false;
        int cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos, 2));
        pos += 2;
        if (pos + cipherSuitesLen > handshakeEnd) return false;
        pos += cipherSuitesLen;
        if (pos >= handshakeEnd) return false;
        int compLen = clientHello[pos++];
        if (pos + compLen > handshakeEnd) return false;
        pos += compLen;
        if (pos + 2 > handshakeEnd) return false;
        int extLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos, 2));
        pos += 2;
        int extEnd = Math.Min(handshakeEnd, pos + extLen);
        while (pos + 4 <= extEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos, 2));
            ushort len = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos + 2, 2));
            if (pos + 4 + len > extEnd)
                return false;
            if (extType == TlsExtensionEch)
                return true;
            pos += 4 + len;
        }
        return false;
    }

    /// <summary>Maximum ClientHello peek buffer (5-byte TLS record header + 16 KB max TLS record payload).</summary>
    public const int MaxPeekBytes = TlsRecordHeaderLength + MaxTlsRecordPayload;

    /// <summary>
    /// Reads the initial client bytes from <paramref name="client"/>.
    /// If the first byte is not 0x16 (TLS Handshake), returns immediately (e.g. plain HTTP/80).
    /// If it is 0x16, loops until the full TLS ClientHello record length (up to MaxPeekBytes) is buffered
    /// so fragmented or Post-Quantum ClientHellos (>2 KB) are parsed completely.
    /// </summary>
    public static async Task<(byte[] Buffer, int Length)> PeekClientHelloAsync(
        Socket client, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(MaxPeekBytes);
        try
        {
            return await PeekClientHelloCoreAsync(client, buffer, ct).ConfigureAwait(false);
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(buffer);
            throw;
        }
    }

    /// <summary>Maximum number of fragmented TLS handshake records buffered during ClientHello peek (HIGH-12).</summary>
    internal const int MaxFragmentedHandshakeRecords = 64;

    /// <summary>
    /// Stream-based ClientHello peek seam sharing the exact production reassembly logic with
    /// <see cref="PeekClientHelloAsync(Socket, CancellationToken)"/> (SCR-20261221-04 / HIGH-12).
    /// </summary>
    internal static async Task<(byte[] Buffer, int Length)> PeekClientHelloFromStreamAsync(
        Stream stream, CancellationToken ct)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(MaxPeekBytes);
        try
        {
            return await PeekClientHelloCoreAsync(
                (mem, token) => stream.ReadAsync(mem, token), buffer, ct).ConfigureAwait(false);
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(buffer);
            throw;
        }
    }

    private static Task<(byte[] Buffer, int Length)> PeekClientHelloCoreAsync(
        Socket client, byte[] buffer, CancellationToken ct)
        => PeekClientHelloCoreAsync(
            (mem, token) => client.ReceiveAsync(mem, SocketFlags.None, token), buffer, ct);

    /// <summary>
    /// SCR-20261221-04 / HIGH-12: Reassembles fragmented TLS ClientHello records even when the
    /// initial TLS record carries only 1–3 handshake bytes (anti-DPI record splitting), while
    /// preserving the exact raw wire bytes in <paramref name="buffer"/> for verbatim replay.
    /// Bounded by <see cref="MaxPeekBytes"/> and <see cref="MaxFragmentedHandshakeRecords"/>.
    /// </summary>
    private static async Task<(byte[] Buffer, int Length)> PeekClientHelloCoreAsync(
        Func<Memory<byte>, CancellationToken, ValueTask<int>> receiveAsync,
        byte[] buffer,
        CancellationToken ct)
    {
        var totalRead = await receiveAsync(buffer.AsMemory(0, MaxPeekBytes), ct)
            .ConfigureAwait(false);
        if (totalRead <= 0)
            return (buffer, 0);

        // Non-TLS traffic (e.g., plain HTTP/80) — do not block waiting for a TLS record.
        if (buffer[0] != TlsHandshakeContentType)
            return (buffer, totalRead);

        // Ensure the 5-byte TLS record header is fully buffered before reading record length.
        while (totalRead < TlsRecordHeaderLength)
        {
            var n = await receiveAsync(buffer.AsMemory(totalRead, MaxPeekBytes - totalRead), ct)
                .ConfigureAwait(false);
            if (n <= 0)
                return (buffer, totalRead);
            totalRead += n;
        }

        // Fail-closed immediately on invalid TLS record legacy version.
        if (buffer[1] != 0x03 || buffer[2] > 0x04)
            return (buffer, totalRead);

        var recordLength = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(3, 2));
        if (recordLength == 0 || recordLength > MaxTlsRecordPayload)
            return (buffer, totalRead);

        var targetLength = Math.Min(TlsRecordHeaderLength + recordLength, MaxPeekBytes);

        // Multi-read loop until the first TLS record (capped at MaxPeekBytes) is buffered.
        while (totalRead < targetLength)
        {
            var n = await receiveAsync(buffer.AsMemory(totalRead, targetLength - totalRead), ct)
                .ConfigureAwait(false);
            if (n <= 0)
                return (buffer, totalRead);
            totalRead += n;
        }

        // Accumulate the 4-byte TLS Handshake header (msg_type[1] + length[3]) across records
        // so 1–3 byte initial records (anti-DPI splitting) never misread subsequent record headers.
        byte hs0 = 0, hs1 = 0, hs2 = 0, hs3 = 0;
        int hsHeaderBytes = 0;

        int firstPayloadAvail = Math.Min(recordLength, Math.Max(0, totalRead - TlsRecordHeaderLength));
        for (int i = 0; i < firstPayloadAvail && hsHeaderBytes < 4; i++)
        {
            byte b = buffer[TlsRecordHeaderLength + i];
            switch (hsHeaderBytes)
            {
                case 0: hs0 = b; break;
                case 1: hs1 = b; break;
                case 2: hs2 = b; break;
                case 3: hs3 = b; break;
            }
            hsHeaderBytes++;
        }

        // If we already have the handshake type byte and it is NOT ClientHello (0x01), stop immediately.
        if (hsHeaderBytes >= 1 && hs0 != 0x01)
            return (buffer, totalRead);

        int neededPayload = 0;
        if (hsHeaderBytes == 4)
        {
            int handshakeLen = (hs1 << 16) | (hs2 << 8) | hs3;
            neededPayload = 4 + handshakeLen;
            if (neededPayload > MaxTlsRecordPayload)
                return (buffer, totalRead);
        }

        int offset = TlsRecordHeaderLength + recordLength;
        int collectedPayload = recordLength;
        int recordCount = 1;

        while ((hsHeaderBytes < 4 || collectedPayload < neededPayload) &&
               totalRead < MaxPeekBytes &&
               recordCount < MaxFragmentedHandshakeRecords)
        {
            while (totalRead < offset + TlsRecordHeaderLength && totalRead < MaxPeekBytes)
            {
                var n = await receiveAsync(buffer.AsMemory(totalRead, MaxPeekBytes - totalRead), ct)
                    .ConfigureAwait(false);
                if (n <= 0) return (buffer, totalRead);
                totalRead += n;
            }
            if (totalRead < offset + TlsRecordHeaderLength)
                break;

            // Fail-closed on non-handshake or invalid-version subsequent record headers.
            if (buffer[offset] != TlsHandshakeContentType ||
                buffer[offset + 1] != 0x03 ||
                buffer[offset + 2] > 0x04)
                break;

            int nextRecLen = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(offset + 3, 2));
            if (nextRecLen == 0 || nextRecLen > MaxTlsRecordPayload)
                break;

            int nextEnd = Math.Min(offset + TlsRecordHeaderLength + nextRecLen, MaxPeekBytes);
            while (totalRead < nextEnd)
            {
                var n = await receiveAsync(buffer.AsMemory(totalRead, nextEnd - totalRead), ct)
                    .ConfigureAwait(false);
                if (n <= 0) return (buffer, totalRead);
                totalRead += n;
            }

            int payloadStart = offset + TlsRecordHeaderLength;
            int payloadAvail = Math.Min(nextRecLen, Math.Max(0, totalRead - payloadStart));
            for (int i = 0; i < payloadAvail && hsHeaderBytes < 4; i++)
            {
                byte b = buffer[payloadStart + i];
                switch (hsHeaderBytes)
                {
                    case 0: hs0 = b; break;
                    case 1: hs1 = b; break;
                    case 2: hs2 = b; break;
                    case 3: hs3 = b; break;
                }
                hsHeaderBytes++;
            }

            if (hsHeaderBytes >= 1 && hs0 != 0x01)
                return (buffer, totalRead);

            if (hsHeaderBytes == 4 && neededPayload == 0)
            {
                int handshakeLen = (hs1 << 16) | (hs2 << 8) | hs3;
                neededPayload = 4 + handshakeLen;
                if (neededPayload > MaxTlsRecordPayload)
                    return (buffer, totalRead);
            }

            collectedPayload += nextRecLen;
            recordCount++;
            offset = nextEnd;
        }

        return (buffer, totalRead);
    }

    /// <summary>
    /// Extracts the TLS SNI hostname from a buffered ClientHello record, or null if absent/malformed.
    /// </summary>
    public static string? ExtractSni(ReadOnlySpan<byte> clientHello)
    {
        return TryExtractSniStrict(clientHello, out var sni, out _) ? sni : null;
    }

    /// <summary>
    /// Strictly parses a TLS ClientHello SNI extension, distinguishing between:
    /// • Valid SNI extracted (returns true, sni != null, isMalformed = false)
    /// • Valid ClientHello with no SNI extension (returns true, sni = null, isMalformed = false)
    /// • Malformed or spoofed ClientHello / SNI (returns false, sni = null, isMalformed = true)
    /// </summary>
    /// <remarks>
    /// MITM-07 (What/How/Why): Delegates to <see cref="TryExtractSniStrictCore"/> with single-pass
    /// bounded fragment reassembly (<c>allowReassembly: false</c> on the reassembled buffer) to
    /// guarantee infinite recursion / StackOverflowException is impossible on adversarial TLS records.
    /// </remarks>
    public static bool TryExtractSniStrict(
        ReadOnlySpan<byte> clientHello, out string? sni, out bool isMalformed)
        => TryExtractSniStrictCore(clientHello, allowReassembly: true, out sni, out isMalformed, out _);

    public static bool TryExtractSniStrict(
        ReadOnlySpan<byte> clientHello, out string? sni, out bool isMalformed, out bool hasEch)
        => TryExtractSniStrictCore(clientHello, allowReassembly: true, out sni, out isMalformed, out hasEch);

    private static bool TryExtractSniStrictCore(
        ReadOnlySpan<byte> clientHello, bool allowReassembly, out string? sni, out bool isMalformed, out bool hasEch)
    {
        sni = null;
        isMalformed = false;
        hasEch = false;

        // Guard: minimum viable ClientHello frame (5B record + 4B handshake + 2B version + 32B random = 43B).
        if (clientHello.Length < 43)
        {
            isMalformed = true;
            return false;
        }

        if (clientHello[0] != TlsHandshakeContentType)
        {
            isMalformed = true;
            return false;
        }

        // Validate TLS legacy record version (SSL 3.0 / TLS 1.0..1.3 -> 0x0300..0x0304).
        if (clientHello[1] != 0x03 || clientHello[2] > 0x04)
        {
            isMalformed = true;
            return false;
        }

        var recordLength = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(3, 2));
        if (recordLength == 0 || recordLength > MaxTlsRecordPayload)
        {
            isMalformed = true;
            return false;
        }

        var recordEnd = Math.Min(clientHello.Length, TlsRecordHeaderLength + recordLength);

        // Wave43 C1: Reassemble multi-record fragmented ClientHello BEFORE checking recordEnd < 43
        // so small first TLS records (e.g., 1-byte or 10-byte initial fragments) are reassembled cleanly.
        bool needsSmallFirstRecordReassembly = allowReassembly && recordEnd < 43 && clientHello.Length > TlsRecordHeaderLength + recordLength;
        bool needsHandshakeReassembly = false;
        int handshakeLen = 0;
        if (!needsSmallFirstRecordReassembly)
        {
            if (recordEnd < 43)
            {
                isMalformed = true;
                return false;
            }
            if (clientHello[5] != 0x01) // HandshakeType != ClientHello
            {
                isMalformed = true;
                return false;
            }
            handshakeLen = (clientHello[6] << 16) | (clientHello[7] << 8) | clientHello[8];
            needsHandshakeReassembly = allowReassembly && handshakeLen > recordLength - 4 && clientHello.Length > TlsRecordHeaderLength + recordLength;
        }

        if (needsSmallFirstRecordReassembly || needsHandshakeReassembly)
        {
            int maxWrite = needsHandshakeReassembly ? Math.Min(MaxPeekBytes, 9 + handshakeLen) : MaxPeekBytes;
            byte[] rented = ArrayPool<byte>.Shared.Rent(maxWrite);
            try
            {
                int firstCopy = Math.Min(recordEnd, maxWrite);
                clientHello.Slice(0, firstCopy).CopyTo(rented);
                int written = firstCopy;
                int srcOff = TlsRecordHeaderLength + recordLength;
                while (srcOff + TlsRecordHeaderLength <= clientHello.Length && written < maxWrite)
                {
                    if (clientHello[srcOff] != TlsHandshakeContentType) break;
                    if (clientHello[srcOff + 1] != 0x03 || clientHello[srcOff + 2] > 0x04)
                    {
                        isMalformed = true;
                        return false;
                    }
                    int segLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(srcOff + 3, 2));
                    if (segLen <= 0 || segLen > MaxTlsRecordPayload)
                    {
                        isMalformed = true;
                        return false;
                    }
                    srcOff += TlsRecordHeaderLength;
                    int avail = Math.Min(segLen, Math.Min(clientHello.Length - srcOff, maxWrite - written));
                    if (avail <= 0) break;
                    clientHello.Slice(srcOff, avail).CopyTo(rented.AsSpan(written, avail));
                    written += avail;
                    srcOff += segLen;
                }
                int combinedRecLen = Math.Min(MaxTlsRecordPayload, Math.Max(0, written - TlsRecordHeaderLength));
                BinaryPrimitives.WriteUInt16BigEndian(rented.AsSpan(3, 2), (ushort)combinedRecLen);
                return TryExtractSniStrictCore(rented.AsSpan(0, written), allowReassembly: false, out sni, out isMalformed, out hasEch);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        if (9 + handshakeLen > recordEnd)
        {
            isMalformed = true;
            return false;
        }
        var handshakeEnd = 9 + handshakeLen;
        if (handshakeEnd < 43)
        {
            isMalformed = true;
            return false;
        }

        var pos = 43; // past fixed header (5 record + 4 handshake + 2 version + 32 random)

        // Session ID
        if (pos + 1 > handshakeEnd) { isMalformed = true; return false; }
        var sidLen = clientHello[pos];
        pos += 1 + sidLen;

        // Cipher suites
        if (pos + 2 > handshakeEnd) { isMalformed = true; return false; }
        var csLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos, 2));
        if (csLen == 0 || (csLen & 1) != 0) { isMalformed = true; return false; }
        pos += 2 + csLen;

        // Compression methods
        if (pos + 1 > handshakeEnd) { isMalformed = true; return false; }
        var compLen = clientHello[pos];
        if (compLen == 0) { isMalformed = true; return false; }
        pos += 1 + compLen;

        // No extensions section present (valid TLS 1.2 without SNI).
        if (pos == handshakeEnd)
            return true;

        // Extensions length
        if (pos + 2 > handshakeEnd) { isMalformed = true; return false; }
        var extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos, 2));
        pos += 2;

        if (pos + extTotalLen > handshakeEnd)
        {
            isMalformed = true;
            return false;
        }

        var extEnd = pos + extTotalLen;
        var seenSniExtension = false;
        string? extractedHost = null;

        // Walk ALL extensions to detect duplicate SNI (0x0000) spoofing (RFC 6066 §3 / RFC 8446 §4.2).
        while (pos < extEnd)
        {
            if (pos + 4 > extEnd)
            {
                isMalformed = true;
                return false;
            }

            var extType = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos, 2));
            var extLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos + 2, 2));
            pos += 4;

            if (pos + extLen > extEnd)
            {
                isMalformed = true;
                return false;
            }

            if (extType == TlsExtensionEch)
            {
                hasEch = true;
            }
            else if (extType == 0x0000)
            {
                if (seenSniExtension)
                {
                    // Duplicate SNI extension -> spoofing attempt (fail-closed).
                    isMalformed = true;
                    return false;
                }
                seenSniExtension = true;

                if (extLen < 5)
                {
                    isMalformed = true;
                    return false;
                }

                // server_name_list: list_len(2) + entries[name_type(1) + len(2) + hostname]
                var listLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(pos, 2));
                if (listLen == 0 || listLen != extLen - 2)
                {
                    // Trailing or truncated bytes inside SNI extension -> malformed/spoofed.
                    isMalformed = true;
                    return false;
                }

                var listPos = pos + 2;
                var listEnd = listPos + listLen;

                while (listPos < listEnd)
                {
                    if (listPos + 3 > listEnd)
                    {
                        isMalformed = true;
                        return false;
                    }

                    var nameType = clientHello[listPos];
                    var nameLen = BinaryPrimitives.ReadUInt16BigEndian(clientHello.Slice(listPos + 1, 2));
                    listPos += 3;

                    if (listPos + nameLen > listEnd)
                    {
                        isMalformed = true;
                        return false;
                    }

                    if (nameType == 0x00) // RFC 6066 host_name
                    {
                        if (extractedHost is not null)
                        {
                            // RFC 6066 §3 forbids multiple host_name entries -> spoofing attempt.
                            isMalformed = true;
                            return false;
                        }

                        if (nameLen == 0 || nameLen > 253)
                        {
                            isMalformed = true;
                            return false;
                        }

                        var hostBytes = clientHello.Slice(listPos, nameLen);
                        if (!IsValidHostNameBytes(hostBytes))
                        {
                            isMalformed = true;
                            return false;
                        }

                        var candidate = Encoding.ASCII.GetString(hostBytes);
                        // RFC 6066 §3: Literal IPv4 and IPv6 addresses are not permitted in HostName.
                        // Fast-path: skip IPAddress.TryParse when hostBytes contains any non-hex ASCII letter or '-'.
                        if (CouldBeIpLiteral(hostBytes) && IPAddress.TryParse(candidate, out _))
                        {
                            isMalformed = true;
                            return false;
                        }

                        extractedHost = candidate;
                    }

                    listPos += nameLen;
                }
            }

            pos += extLen;
        }

        sni = extractedHost;
        return true;
    }

    /// <summary>
    /// Strictly validates RFC 6066 / RFC 1035 DNS hostname bytes:
    /// ASCII labels of [A-Za-z0-9-] (1..63 chars each, cannot start or end with '-'),
    /// separated by '.', with no leading/trailing dot, empty labels, control chars, or URL delimiters.
    /// </summary>
    private static bool IsValidHostNameBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty || bytes.Length > 253)
            return false;

        if (bytes[0] == (byte)'.' || bytes[^1] == (byte)'.')
            return false;

        var labelLen = 0;
        var prevChar = (byte)0;

        for (var i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            if (b == (byte)'.')
            {
                if (labelLen == 0 || labelLen > 63 || prevChar == (byte)'-')
                    return false;
                labelLen = 0;
                prevChar = b;
                continue;
            }

            var isAlphaNum = (b is >= (byte)'a' and <= (byte)'z') ||
                             (b is >= (byte)'A' and <= (byte)'Z') ||
                             (b is >= (byte)'0' and <= (byte)'9');
            var isHyphen = b == (byte)'-';

            if (!isAlphaNum && !isHyphen)
                return false;

            if (labelLen == 0 && isHyphen)
                return false;

            labelLen++;
            if (labelLen > 63)
                return false;

            prevChar = b;
        }

        return labelLen > 0 && labelLen <= 63 && prevChar != (byte)'-';
    }

    private static bool CouldBeIpLiteral(ReadOnlySpan<byte> hostBytes)
    {
        for (int i = 0; i < hostBytes.Length; i++)
        {
            byte b = hostBytes[i];
            if ((b is >= (byte)'g' and <= (byte)'w') || (b is >= (byte)'y' and <= (byte)'z') ||
                (b is >= (byte)'G' and <= (byte)'W') || (b is >= (byte)'Y' and <= (byte)'Z') ||
                b == (byte)'-')
            {
                return false;
            }
        }
        return true;
    }
}
