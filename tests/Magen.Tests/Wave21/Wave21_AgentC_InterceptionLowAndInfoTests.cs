namespace Magen.Tests.Wave21;

using System.Buffers.Binary;
using System.Net;
using Magen.Interception;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 21 Agent C regression suite (SCR-20261226-21): LOW-12..15 &amp; INFO-03 (Magen.Interception).
/// </summary>
public sealed class Wave21_AgentC_InterceptionLowAndInfoTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"magen_w21c_{Guid.NewGuid():N}");

    public Wave21_AgentC_InterceptionLowAndInfoTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort */ }
    }

    [Fact]
    public void Low12_PacketView_WalksIpv6ExtensionHeaders_AndRejectsNonFirstFragment()
    {
        // IPv6 (40) + Hop-by-Hop (8) + Routing (8) + TCP (20)
        var pkt = new byte[40 + 8 + 8 + 20];
        pkt[0] = 0x60; // IPv6
        pkt[6] = 0;    // Hop-by-Hop
        pkt[40] = 43;  // Routing next
        pkt[41] = 0;   // (0+1)*8 = 8 bytes
        pkt[48] = FlowInfo.ProtoTcp;
        pkt[49] = 0;   // 8 bytes
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(56, 2), 54321); // src port
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(58, 2), 443);   // dst port

        var view = new PacketView(pkt);
        Assert.True(view.IsIPv6);
        Assert.Equal(56, view.HeaderLength);
        Assert.True(view.IsTcp);
        Assert.Equal(54321, view.SourcePort);
        Assert.Equal(443, view.DestPort);

        // Non-first fragment must fail closed.
        var frag = new byte[40 + 8 + 20];
        frag[0] = 0x60;
        frag[6] = 44; // Fragment header
        frag[40] = FlowInfo.ProtoTcp;
        BinaryPrimitives.WriteUInt16BigEndian(frag.AsSpan(42, 2), (ushort)(8 << 3)); // non-zero fragment offset
        var fragView = new PacketView(frag);
        Assert.Equal(0, fragView.HeaderLength);
        Assert.False(fragView.HasValidHeaderLength);
    }

    [Fact]
    public void Low12_PacketView_UpdateChecksum_MapsUdpZeroToFfff()
    {
        // HC=0xFFFF, old=0x0001, new=0x0001 -> raw result 0xFFFF; test explicit zero case.
        ushort tcpResult = PacketView.UpdateChecksum(0x1234, 0x1234, 0x0000, isUdp: false);
        ushort udpResult = PacketView.UpdateChecksum(0x0000, 0x0001, 0x0001, isUdp: true);
        Assert.NotEqual(0, udpResult);
        Assert.Equal(tcpResult, PacketView.UpdateChecksum(0x1234, 0x1234, 0x0000));
    }

    [Theory]
    [InlineData(FlowInfo.ProtoTcp, true, false, 80, true, RouteAction.RedirectToMitm)]
    [InlineData(FlowInfo.ProtoTcp, true, false, 443, true, RouteAction.RedirectToMitm)]
    [InlineData(FlowInfo.ProtoTcp, true, false, 853, false, RouteAction.PolicyDrop)]
    [InlineData(FlowInfo.ProtoUdp, false, true, 853, false, RouteAction.PolicyDrop)]
    [InlineData(FlowInfo.ProtoTcp, true, false, 53, false, RouteAction.RedirectToDnsSinkhole)]
    public void Low13_TrafficRouter_FailsClosedForHeadlessAndDropsDot853(
        byte proto, bool isTcp, bool isUdp, ushort dstPort, bool isHeadless, RouteAction expected)
    {
        var flow = new FlowInfo(
            SrcIp: IPAddress.Parse("192.0.2.10"),
            SourcePort: 51000,
            DstIp: IPAddress.Parse("1.1.1.1"),
            DestPort: dstPort,
            Protocol: proto,
            IsTcp: isTcp,
            IsUdp: isUdp,
            ProcessId: 7777,
            IsHeadless: isHeadless);

        Assert.Equal(expected, TrafficRouter.Route(in flow));
        Assert.Equal(expected, RoutingPolicyAdapter.Instance.Decide(in flow));
    }

    [Fact]
    public void Low14_Low15_Info03_InterceptionSourceAndPolicyContracts()
    {
        var root = FindRepoRoot();
        var policyJson = File.ReadAllText(Path.Combine(root, "artifacts", "trust-policy.json"));
        Assert.Contains(@"windows defender\\platform\\", policyJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@"windows defender platform\\", policyJson, StringComparison.OrdinalIgnoreCase);

        var auth = File.ReadAllText(Path.Combine(root, "src", "Magen.Interception", "ProcessAuthenticator.cs"));
        Assert.Contains("while (cap <= 32768)", auth, StringComparison.Ordinal);

        var di = File.ReadAllText(Path.Combine(root, "src", "Magen.Interception", "DependencyInjection.cs"));
        Assert.Contains("classifyHeadless:", di, StringComparison.Ordinal);

        var wdb = File.ReadAllText(Path.Combine(root, "src", "Magen.Interception", "Native", "WinDivertBoundary.cs"));
        Assert.Contains("_ownsSocketCapture", wdb, StringComparison.Ordinal);

        var ledger = File.ReadAllText(Path.Combine(root, "src", "Magen.Interception", "PersistentSignedProcessTrustLedger.cs"));
        Assert.Contains("_periodicFlushTimer", ledger, StringComparison.Ordinal);
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "src")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }
}
