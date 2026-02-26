namespace Magen.CoreService.Network;

using System;
using System.Net;

/// <summary>
/// A high-performance struct representing the connection 5-tuple.
/// Designed specifically to act as a fast, allocation-free key in our correlation dictionary.
/// </summary>
public readonly struct NetworkTuple : IEquatable<NetworkTuple>
{
    public readonly uint SourceAddress;
    public readonly uint DestinationAddress;
    public readonly ushort SourcePort;
    public readonly ushort DestinationPort;
    public readonly byte Protocol;
    
    // Using explicit struct layout for IPv6 support would require larger footprint,
    // so for Phase 2 we assume IPv4. IPv6 support entails a 16-byte array or multiple uints.

    public NetworkTuple(uint srcAddr, uint dstAddr, ushort srcPort, ushort dstPort, byte protocol)
    {
        SourceAddress = srcAddr;
        DestinationAddress = dstAddr;
        SourcePort = srcPort;
        DestinationPort = dstPort;
        Protocol = protocol;
    }

    public bool Equals(NetworkTuple other)
    {
        return SourceAddress == other.SourceAddress &&
               DestinationAddress == other.DestinationAddress &&
               SourcePort == other.SourcePort &&
               DestinationPort == other.DestinationPort &&
               Protocol == other.Protocol;
    }

    public override bool Equals(object? obj) => obj is NetworkTuple other && Equals(other);

    public override int GetHashCode()
    {
        // unchecked allows safe overflow
        unchecked
        {
            int hash = 17;
            hash = hash * 31 + SourceAddress.GetHashCode();
            hash = hash * 31 + DestinationAddress.GetHashCode();
            hash = hash * 31 + SourcePort.GetHashCode();
            hash = hash * 31 + DestinationPort.GetHashCode();
            hash = hash * 31 + Protocol.GetHashCode();
            return hash;
        }
    }

    public override string ToString()
    {
        return $"{new IPAddress(SourceAddress)}:{SourcePort} -> {new IPAddress(DestinationAddress)}:{DestinationPort} [Proto: {Protocol}]";
    }
}
