namespace Magen.Interception;

using Magen.Shared;

/// <summary>
/// Zero-allocation IPv4/IPv6 + TCP/UDP header parser
/// (docs/module-1-interception/network-packet-router.md).
/// Pure function over a byte span — NO WinDivert dependency => fully unit-testable.
///
/// Byte-order contract (02.2): every multi-byte field is read from the wire in
/// NETWORK order and converted to host order exactly once, here at the property boundary.
/// </summary>
internal readonly struct PacketView
{
    private readonly ReadOnlyMemory<byte> _buffer;

    public PacketView(ReadOnlyMemory<byte> buffer) => _buffer = buffer;

    public bool IsIPv4 => Length >= 20 && Version == 4;
    public bool IsIPv6 => Length >= 40 && Version == 6;
    public int Length => _buffer.Length;
    public int Version => Length < 1 ? 0 : (_buffer.Span[0] >> 4);

    /// <summary>IPv4 protocol / IPv6 next-header byte. 6=TCP, 17=UDP.</summary>
    public byte Protocol => IsIPv4 ? _buffer.Span[9] : IsIPv6 ? _buffer.Span[6] : (byte)0;

    public bool IsTcp => Protocol == FlowInfo.ProtoTcp;
    public bool IsUdp => Protocol == FlowInfo.ProtoUdp;

    /// <summary>
    /// IPv4 header length in bytes (IHL field * 4), validated to be >= 20 and within buffer bounds.
    /// Fixed 40 for valid IPv6; 0 for malformed or truncated headers.
    /// </summary>
    public int HeaderLength
    {
        get
        {
            if (IsIPv4)
            {
                var ihl = (_buffer.Span[0] & 0x0F) * 4;
                return ihl >= 20 && ihl <= _buffer.Length ? ihl : 0;
            }

            return IsIPv6 ? 40 : 0;
        }
    }

    /// <summary>True when the IP header length meets protocol minimums (IPv4 ihl >= 20, IPv6 == 40).</summary>
    public bool HasValidHeaderLength => IsIPv4 ? HeaderLength >= 20 : IsIPv6 && HeaderLength == 40;

    // ── L4 accessors (offset into the transport header) ─────────────

    private ReadOnlySpan<byte> Transport => _buffer.Span[HeaderLength..];

    public ushort SourcePort => IsUdpOrTcpAvailable() ? Transport[..2].ReadUInt16BigEndian() : (ushort)0;
    public ushort DestPort => IsUdpOrTcpAvailable() ? Transport.Slice(2, 2).ReadUInt16BigEndian() : (ushort)0;

    private bool IsUdpOrTcpAvailable() =>
        HasValidHeaderLength && (IsTcp || IsUdp) && _buffer.Length >= HeaderLength + 4;

    /// <summary>IPv4 destination address as uint in HOST byte order (table-key style NatKey).</summary>
    public uint DestIpv4HostOrder()
        => IsIPv4 && HasValidHeaderLength && Length >= 20
            ? _buffer.Span.Slice(16, 4).ReadUInt32BigEndian()
            : 0;

    public uint SourceIpv4HostOrder()
        => IsIPv4 && HasValidHeaderLength && Length >= 20
            ? _buffer.Span.Slice(12, 4).ReadUInt32BigEndian()
            : 0;

    /// <summary>
    /// RFC 1624 incremental 16-bit one's-complement checksum update after mutating a 16-bit word:
    /// HC' = ~(~HC + ~m + m').
    /// </summary>
    public static ushort UpdateChecksum(ushort oldChecksum, ushort oldValue, ushort newValue)
    {
        uint sum = (uint)(~oldChecksum & 0xFFFF)
                 + (uint)(~oldValue & 0xFFFF)
                 + (uint)newValue;
        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)(~sum & 0xFFFF);
    }
}

internal static class BinaryPrimitivesCompat
{
    /// <summary>Big-endian uint16 read (network order) without System.Buffers dependency duplication.</summary>
    public static ushort ReadUInt16BigEndian(this ReadOnlySpan<byte> span)
        => (ushort)((span[0] << 8) | span[1]);

    public static uint ReadUInt32BigEndian(this ReadOnlySpan<byte> span)
        => ((uint)span[0] << 24) | ((uint)span[1] << 16) | ((uint)span[2] << 8) | span[3];
}
