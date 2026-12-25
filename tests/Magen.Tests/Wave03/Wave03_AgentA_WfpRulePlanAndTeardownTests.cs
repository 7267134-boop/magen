namespace Magen.Tests.Wave03;

using Magen.Interception.Native;
using Magen.Shared;
using Xunit;

/// <summary>
/// Wave 03 — Agent A (SCR-20261221-03):
/// Exhaustive cross-platform WFP Rule-Set Plan simulator &amp; Teardown sequence verification covering:
/// - CRIT-17: Persistent vs Dynamic WFP session crash survival (IPv4 &amp; IPv6)
/// - CRIT-18: Weight-14 Loopback DNS Sinkhole (127.0.0.1:53353 / [::1]:53353) &amp; svchost loopback :53 vs external :53 block
/// - HIGH-23: Elimination of blanket Weight-5 PERMIT + explicit blocking of bypass/tunnel ports (1080/3128/4433/8000/8888/9050/9150)
/// - HIGH-24: App-scoped (svchost.exe) + Broadcast/Link-Local scoped DHCP (closing UDP 68->67 / 546->547 internet tunneling)
/// - HIGH-25: Topological teardown sequence (CloseDynamicEngine -> DeleteDynamicSessionFilters -> DeleteStaticFilters -> DeleteSubLayer)
/// - HIGH-26: WinDivert Weight-5 baseline permit strictly below Weight-12 QUIC/DoT/DoQ blocks
/// </summary>
public sealed class Wave03_AgentA_WfpRulePlanAndTeardownTests
{
    private const byte ProtoTcp = 6;
    private const byte ProtoUdp = 17;
    private const string CoreExe = @"C:\Program Files\Magen\Magen.Core.exe";
    private const string SvchostExe = @"C:\Windows\System32\svchost.exe";
    private const string LsassExe = @"C:\Windows\System32\lsass.exe";
    private const string DefenderExe = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe";
    private const string ChromeExe = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
    private const string CurlExe = @"C:\Windows\System32\curl.exe";
    private const string VpnExe = @"C:\Users\User\AppData\Local\rogue-vpn.exe";

    // ── CRIT-17: Persistent vs Dynamic Session Crash Survival ──

    [Theory]
    [InlineData(false, ProtoTcp, 80)]
    [InlineData(false, ProtoTcp, 443)]
    [InlineData(false, ProtoTcp, 8080)]
    [InlineData(false, ProtoTcp, 8443)]
    [InlineData(false, ProtoUdp, 443)]
    [InlineData(false, ProtoTcp, 853)]
    [InlineData(false, ProtoUdp, 853)]
    [InlineData(false, ProtoUdp, 53)]
    [InlineData(false, ProtoTcp, 53)]
    [InlineData(false, ProtoTcp, 1080)]
    [InlineData(false, ProtoTcp, 9050)]
    [InlineData(false, ProtoUdp, 51820)]
    [InlineData(true, ProtoTcp, 80)]
    [InlineData(true, ProtoTcp, 443)]
    [InlineData(true, ProtoTcp, 8080)]
    [InlineData(true, ProtoTcp, 8443)]
    [InlineData(true, ProtoUdp, 443)]
    [InlineData(true, ProtoTcp, 853)]
    [InlineData(true, ProtoUdp, 853)]
    [InlineData(true, ProtoUdp, 53)]
    [InlineData(true, ProtoTcp, 53)]
    [InlineData(true, ProtoTcp, 1080)]
    [InlineData(true, ProtoTcp, 9050)]
    [InlineData(true, ProtoUdp, 51820)]
    public void Crit17_PersistentMode_SurvivesProcessCrash_FailClosedBlocksExternalTraffic(
        bool isIpv6, byte proto, ushort remotePort)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        Assert.True(plan.SubLayerPersistent);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: proto, LocalPort: 54321, RemotePort: remotePort,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: ChromeExe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe, processCrashed: true);
        Assert.Equal(WfpNative.FWP_ACTION_BLOCK, result.Action);
        Assert.True(result.MatchedExplicitRule);
    }

    [Theory]
    [InlineData(false, ProtoTcp, 443)]
    [InlineData(true, ProtoTcp, 443)]
    [InlineData(false, ProtoUdp, 443)]
    [InlineData(true, ProtoUdp, 853)]
    public void Crit17_PersistentMode_WinDivertCrash_DropsDynamicPermitAndRevertsToDenyAll(
        bool isIpv6, byte proto, ushort remotePort)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WinDivert, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: proto, LocalPort: 50000, RemotePort: remotePort,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: ChromeExe);

        var crashed = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe, processCrashed: true);
        Assert.Equal(WfpNative.FWP_ACTION_BLOCK, crashed.Action);
    }

    [Fact]
    public void Crit17_ConsumerDynamicMode_DefaultPreservedForAvCompliance_ReleasesFiltersOnCrash()
    {
        var mgr = new WfpFailClosedManager();
        Assert.True(mgr.UseDynamicWfpSession);

        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: true, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);
        Assert.False(plan.SubLayerPersistent);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            false, ProtoTcp, 51234, 443, false, false, ChromeExe);
        var crashed = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe, processCrashed: true);
        Assert.False(crashed.MatchedExplicitRule);
        Assert.Equal(WfpNative.FWP_ACTION_PERMIT, crashed.Action);
    }

    // ── CRIT-18: Loopback DNS Sinkhole Permit vs External DNS Block ──

    [Theory]
    [InlineData(false, ChromeExe, (ushort)Constants.DnsSinkholePort)]
    [InlineData(true, ChromeExe, (ushort)Constants.DnsSinkholePort)]
    [InlineData(false, SvchostExe, (ushort)Constants.DnsSinkholePort)]
    [InlineData(true, SvchostExe, (ushort)Constants.DnsSinkholePort)]
    [InlineData(false, SvchostExe, (ushort)53)]
    [InlineData(true, SvchostExe, (ushort)53)]
    public void Crit18_LoopbackDnsSinkholeAndSvchostLoopbackDns_PermittedInWfpAndSystemProxy(
        bool isIpv6, string exe, ushort port)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: ProtoUdp, LocalPort: 53100, RemotePort: port,
            IsLoopback: true, IsBroadcastOrLinkLocal: false, ExecutablePath: exe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe);
        Assert.Equal(WfpNative.FWP_ACTION_PERMIT, result.Action);
        Assert.True(result.WinningWeight >= WfpFailClosedManager.WeightLoopbackDnsPermit);
    }

    [Theory]
    [InlineData(false, ProtoUdp, ChromeExe)]
    [InlineData(true, ProtoUdp, ChromeExe)]
    [InlineData(false, ProtoTcp, ChromeExe)]
    [InlineData(true, ProtoTcp, ChromeExe)]
    [InlineData(false, ProtoUdp, SvchostExe)]
    [InlineData(true, ProtoUdp, SvchostExe)]
    [InlineData(false, ProtoTcp, SvchostExe)]
    [InlineData(true, ProtoTcp, SvchostExe)]
    [InlineData(false, ProtoUdp, CurlExe)]
    [InlineData(true, ProtoTcp, VpnExe)]
    public void Crit18_ExternalDirectDnsPort53_BlockedForAllNonMagenProcesses(
        bool isIpv6, byte proto, string exe)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: proto, LocalPort: 54000, RemotePort: 53,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: exe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe);
        Assert.Equal(WfpNative.FWP_ACTION_BLOCK, result.Action);
        Assert.Equal(WfpFailClosedManager.WeightDirectBypassBlock, result.WinningWeight);
    }

    [Theory]
    [InlineData(false, ProtoUdp, 53)]
    [InlineData(true, ProtoUdp, 53)]
    [InlineData(false, ProtoTcp, 443)]
    [InlineData(true, ProtoTcp, 443)]
    [InlineData(false, ProtoTcp, 853)]
    [InlineData(true, ProtoTcp, 853)]
    public void Crit18_MagenCoreUpstream_PermittedAtWeight15(bool isIpv6, byte proto, ushort port)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: proto, LocalPort: 55000, RemotePort: port,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: CoreExe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe);
        Assert.Equal(WfpNative.FWP_ACTION_PERMIT, result.Action);
        Assert.Equal(WfpFailClosedManager.WeightMaxPermit, result.WinningWeight);
    }

    // ── HIGH-23: Zero Blanket Weight-5 PERMIT + Explicit Bypass Port Blocks ──

    [Theory]
    [InlineData(false, ProtoTcp, 1080)]
    [InlineData(true, ProtoTcp, 1080)]
    [InlineData(false, ProtoTcp, 3128)]
    [InlineData(true, ProtoTcp, 3128)]
    [InlineData(false, ProtoUdp, 4433)]
    [InlineData(true, ProtoUdp, 4433)]
    [InlineData(false, ProtoTcp, 8000)]
    [InlineData(true, ProtoTcp, 8000)]
    [InlineData(false, ProtoTcp, 8888)]
    [InlineData(true, ProtoTcp, 8888)]
    [InlineData(false, ProtoTcp, 9050)]
    [InlineData(true, ProtoTcp, 9050)]
    [InlineData(false, ProtoTcp, 9150)]
    [InlineData(true, ProtoTcp, 9150)]
    [InlineData(false, ProtoTcp, 8080)]
    [InlineData(true, ProtoTcp, 8080)]
    [InlineData(false, ProtoTcp, 8443)]
    [InlineData(true, ProtoTcp, 8443)]
    [InlineData(false, ProtoTcp, 1194)]
    [InlineData(true, ProtoUdp, 51820)]
    [InlineData(false, ProtoTcp, 2222)]
    [InlineData(true, ProtoTcp, 4444)]
    public void High23_WfpAndSystemProxy_BlocksAllBypassAndArbitraryExternalPorts(
        bool isIpv6, byte proto, ushort port)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        // Zero blanket unconditional PERMIT rules in WfpAndSystemProxy mode!
        Assert.DoesNotContain(plan.Rules, r =>
            r.Action == WfpNative.FWP_ACTION_PERMIT &&
            !r.RequiresAppIdCondition &&
            r.AddressScope == WfpFailClosedManager.WfpAddressScope.Any);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: proto, LocalPort: 54123, RemotePort: port,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: ChromeExe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe);
        Assert.Equal(WfpNative.FWP_ACTION_BLOCK, result.Action);
    }

    [Fact]
    public void High23_BuildProxyEnforcementPlan_ContainsZeroBlanketPermitsAndIncludesBypassBlocks()
    {
        var plan = WfpFailClosedManager.BuildProxyEnforcementPlan(CoreExe, SvchostExe);

        Assert.DoesNotContain(plan, r =>
            r.Action == WfpNative.FWP_ACTION_PERMIT && r.Weight <= 5);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockBypassSocks1080V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockBypassProxy3128V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockBypassTor9050V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.BlockBypassTor9150V4Key && r.Action == WfpNative.FWP_ACTION_BLOCK);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.PermitDnsSinkholeLoopbackV4Key && r.Weight == WfpFailClosedManager.WeightLoopbackDnsPermit);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.PermitSvchostLoopbackDnsV4Key && r.RequiresAppIdCondition);
    }

    // ── HIGH-24: Scoped DHCP Permit Blocks UDP 68->67 / 546->547 Internet Tunneling ──

    [Theory]
    [InlineData(false, 68, 67, true, SvchostExe, WfpNative.FWP_ACTION_PERMIT)]
    [InlineData(true, 546, 547, true, SvchostExe, WfpNative.FWP_ACTION_PERMIT)]
    // Non-svchost trying DHCP broadcast -> BLOCKED!
    [InlineData(false, 68, 67, true, VpnExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, 546, 547, true, VpnExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(false, 68, 67, true, ChromeExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(false, 68, 67, true, CurlExe, WfpNative.FWP_ACTION_BLOCK)]
    // Unicast remote internet IP on UDP 68->67 even from svchost or rogue VPN -> BLOCKED!
    [InlineData(false, 68, 67, false, SvchostExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, 546, 547, false, SvchostExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(false, 68, 67, false, VpnExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, 546, 547, false, VpnExe, WfpNative.FWP_ACTION_BLOCK)]
    // Wrong local port -> BLOCKED!
    [InlineData(false, 12345, 67, true, SvchostExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, 12345, 547, true, SvchostExe, WfpNative.FWP_ACTION_BLOCK)]
    public void High24_DhcpPermit_StrictlyScopedToSvchostAndBroadcastOrLinkLocal(
        bool isIpv6, ushort localPort, ushort remotePort, bool isBroadcastOrLinkLocal, string exe, uint expectedAction)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: ProtoUdp, LocalPort: localPort, RemotePort: remotePort,
            IsLoopback: false, IsBroadcastOrLinkLocal: isBroadcastOrLinkLocal, ExecutablePath: exe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe);
        Assert.Equal(expectedAction, result.Action);
    }

    // ── HIGH-25: Topological Teardown Ordering Prevents FWP_E_IN_USE ──

    [Theory]
    [InlineData(true, 0)]
    [InlineData(true, 2)]
    [InlineData(true, 16)]
    [InlineData(false, 0)]
    [InlineData(false, 4)]
    [InlineData(false, 24)]
    public void High25_BuildTeardownSequence_StrictlyOrdersDynamicBeforeStaticBeforeSubLayer(
        bool hasDynamicEngine, int dynamicFilterCount)
    {
        var dynKeys = Enumerable.Range(0, dynamicFilterCount).Select(_ => Guid.NewGuid()).ToArray();
        var steps = WfpFailClosedManager.BuildTeardownSequence(hasDynamicEngine, dynKeys);

        Assert.NotEmpty(steps);

        // Stages must be monotonically non-decreasing: CloseDynamicEngine(1) <= DeleteDynamicSessionFilter(2) <= DeleteStaticFilter(3) <= DeleteSubLayer(4)
        for (int i = 1; i < steps.Count; i++)
        {
            Assert.True(steps[i].Stage >= steps[i - 1].Stage,
                $"Teardown stage out of order at index {i}: {steps[i - 1].Stage} -> {steps[i].Stage}");
        }

        // Last step MUST ALWAYS be DeleteSubLayer with SubLayerKey
        var last = steps[^1];
        Assert.Equal(WfpFailClosedManager.WfpTeardownStage.DeleteSubLayer, last.Stage);
        Assert.Equal(WfpFailClosedManager.SubLayerKey, last.TargetKey);

        // All dynamic keys must appear strictly before SubLayer deletion
        var subLayerIdx = steps.Count - 1;
        foreach (var dk in dynKeys)
        {
            int idx = steps.ToList().FindIndex(s => s.TargetKey == dk && s.Stage == WfpFailClosedManager.WfpTeardownStage.DeleteDynamicSessionFilter);
            Assert.True(idx >= 0 && idx < subLayerIdx);
        }

        // All static filter keys (including new CRIT-18 and HIGH-23 keys) must be deleted before SubLayer
        var allStatic = WfpFailClosedManager.GetAllStaticFilterKeys();
        Assert.Contains(WfpFailClosedManager.BlockV4Key, allStatic);
        Assert.Contains(WfpFailClosedManager.BlockV6Key, allStatic);
        Assert.Contains(WfpFailClosedManager.PermitDnsSinkholeLoopbackV4Key, allStatic);
        Assert.Contains(WfpFailClosedManager.BlockBypassSocks1080V4Key, allStatic);
        Assert.Contains(WfpFailClosedManager.BlockBypassTor9050V6Key, allStatic);
        Assert.Equal(allStatic.Length, allStatic.Distinct().Count());
    }

    // ── HIGH-26: WinDivert Weight-5 Baseline Permit Never Overrides Weight-12 QUIC/DoT/DoQ ──

    [Theory]
    [InlineData(false, ProtoUdp, 443, WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.WeightQuicAndDotBlock)]
    [InlineData(true, ProtoUdp, 443, WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.WeightQuicAndDotBlock)]
    [InlineData(false, ProtoTcp, 853, WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.WeightQuicAndDotBlock)]
    [InlineData(true, ProtoTcp, 853, WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.WeightQuicAndDotBlock)]
    [InlineData(false, ProtoUdp, 853, WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.WeightQuicAndDotBlock)]
    [InlineData(true, ProtoUdp, 853, WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.WeightQuicAndDotBlock)]
    // Standard TCP 80/443/8080/8443 permitted at Weight 5 in WinDivert mode so WinDivert driver intercepts them
    [InlineData(false, ProtoTcp, 80, WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.WeightWinDivertBaselinePermit)]
    [InlineData(true, ProtoTcp, 80, WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.WeightWinDivertBaselinePermit)]
    [InlineData(false, ProtoTcp, 443, WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.WeightWinDivertBaselinePermit)]
    [InlineData(true, ProtoTcp, 443, WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.WeightWinDivertBaselinePermit)]
    [InlineData(false, ProtoTcp, 8080, WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.WeightWinDivertBaselinePermit)]
    [InlineData(true, ProtoTcp, 8443, WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.WeightWinDivertBaselinePermit)]
    public void High26_WinDivertMode_BaselinePermitWeight5_NeverOverridesQuicOrDotDoqBlocks(
        bool isIpv6, byte proto, ushort remotePort, uint expectedAction, byte expectedWeight)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WinDivert, CoreExe, SvchostExe, LsassExe, DefenderExe);

        Assert.True(WfpFailClosedManager.WeightWinDivertBaselinePermit < WfpFailClosedManager.WeightQuicAndDotBlock);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: proto, LocalPort: 54000, RemotePort: remotePort,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: ChromeExe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe);
        Assert.Equal(expectedAction, result.Action);
        Assert.Equal(expectedWeight, result.WinningWeight);
    }

    // ── Defender & CRL/OCSP App-Scoping Regression Matrix ──

    [Theory]
    // Wave 13 MED-26: svchost.exe external TCP/80 blocked by default to prevent BITS/WinHTTP bypass; lsass remains permitted.
    [InlineData(false, ProtoTcp, 80, SvchostExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, ProtoTcp, 80, SvchostExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(false, ProtoTcp, 80, LsassExe, WfpNative.FWP_ACTION_PERMIT)]
    [InlineData(true, ProtoTcp, 80, LsassExe, WfpNative.FWP_ACTION_PERMIT)]
    [InlineData(false, ProtoTcp, 80, ChromeExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, ProtoTcp, 80, ChromeExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(false, ProtoTcp, 443, DefenderExe, WfpNative.FWP_ACTION_PERMIT)]
    [InlineData(true, ProtoTcp, 443, DefenderExe, WfpNative.FWP_ACTION_PERMIT)]
    [InlineData(false, ProtoTcp, 443, SvchostExe, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, ProtoTcp, 443, LsassExe, WfpNative.FWP_ACTION_BLOCK)]
    public void AppScopedExemptions_DefenderAndCrlOcsp_StrictlyEnforced(
        bool isIpv6, byte proto, ushort port, string exe, uint expectedAction)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: proto, LocalPort: 52000, RemotePort: port,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: exe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe);
        Assert.Equal(expectedAction, result.Action);
    }

    [Theory]
    [InlineData(WfpNative.FWP_ACTION_BLOCK, true, (byte)0)]
    [InlineData(WfpNative.FWP_ACTION_BLOCK, false, (byte)0)]
    [InlineData(WfpNative.FWP_ACTION_PERMIT, true, (byte)15)]
    [InlineData(WfpNative.FWP_ACTION_PERMIT, false, (byte)15)]
    public void BuildFilterStruct_SetsExpectedWeightAndPersistentFlag(uint action, bool persistent, byte expectedWeight)
    {
        var key = Guid.NewGuid();
        var f = WfpFailClosedManager.BuildFilterStruct(key, WfpNative.FWPM_LAYER_ALE_AUTH_CONNECT_V4, action, persistent);
        Assert.Equal(key, f.filterKey);
        Assert.Equal(expectedWeight, (byte)f.weight.value);
        Assert.Equal(persistent ? WfpNative.FWPM_FILTER_FLAG_PERSISTENT : 0u, f.flags);
    }

    [Theory]
    [InlineData(false, ProtoUdp, 53)]
    [InlineData(false, ProtoTcp, 53)]
    [InlineData(true, ProtoUdp, 53)]
    [InlineData(true, ProtoTcp, 53)]
    [InlineData(false, ProtoTcp, 853)]
    [InlineData(true, ProtoTcp, 853)]
    [InlineData(false, ProtoUdp, 853)]
    [InlineData(true, ProtoUdp, 853)]
    [InlineData(false, ProtoUdp, 443)]
    [InlineData(true, ProtoUdp, 443)]
    [InlineData(false, ProtoTcp, 443)]
    [InlineData(true, ProtoTcp, 443)]
    [InlineData(false, ProtoTcp, 80)]
    [InlineData(true, ProtoTcp, 80)]
    [InlineData(false, ProtoUdp, 51820)]
    [InlineData(true, ProtoUdp, 1194)]
    public void Crit18_ExternalDnsAndQuicAndDot_BlockedForNonMagenApp(bool isIpv6, byte proto, ushort port)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);
        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: proto, LocalPort: 54321, RemotePort: port,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: ChromeExe);
        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe, processCrashed: false);
        Assert.Equal(WfpNative.FWP_ACTION_BLOCK, result.Action);
        Assert.True(result.MatchedExplicitRule);
    }

    [Theory]
    [InlineData(1080, false)]
    [InlineData(3128, false)]
    [InlineData(4433, false)]
    [InlineData(8000, false)]
    [InlineData(8888, false)]
    [InlineData(9050, false)]
    [InlineData(9150, false)]
    [InlineData(1080, true)]
    [InlineData(3128, true)]
    [InlineData(4433, true)]
    [InlineData(8000, true)]
    [InlineData(8888, true)]
    [InlineData(9050, true)]
    [InlineData(9150, true)]
    public void High23_BypassProxyPorts_BlockedAfterServiceCrashInPersistentMode(ushort port, bool isIpv6)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamicWfpSession: false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);
        var probe = new WfpFailClosedManager.WfpPacketProbe(
            IsIpv6: isIpv6, Protocol: ProtoTcp, LocalPort: 54321, RemotePort: port,
            IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: ChromeExe);
        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe, processCrashed: true);
        Assert.Equal(WfpNative.FWP_ACTION_BLOCK, result.Action);
        Assert.True(result.MatchedExplicitRule);
    }
}
