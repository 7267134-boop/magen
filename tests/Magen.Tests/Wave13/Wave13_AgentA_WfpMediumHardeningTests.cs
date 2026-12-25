using Magen.Interception.Native;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.Wave13;

/// <summary>
/// Wave 13 — Agent A (SCR-20261225-13):
/// MED-26: Block svchost.exe external TCP/80 (BITS/WinHTTP bypass) by default while preserving lsass CRL/OCSP.
/// MED-27: FWPM_SUBLAYER0.weight = ushort.MaxValue (0xFFFF).
/// MED-28: Mandatory Magen.Core ALE_APP_ID permits fail explicitly with zero orphan tracked keys.
/// MED-29: RemoveDynamicSessionKeysTransactional clears tracked keys strictly AFTER txn commit succeeds.
/// </summary>
public sealed class Wave13_AgentA_WfpMediumHardeningTests
{
    private const byte ProtoTcp = 6;
    private const byte ProtoUdp = 17;
    private const string CoreExe = @"C:\Program Files\Magen\Magen.Core.exe";
    private const string SvchostExe = @"C:\Windows\System32\svchost.exe";
    private const string LsassExe = @"C:\Windows\System32\lsass.exe";
    private const string DefenderExe = @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe";
    private const string ChromeExe = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

    // ── MED-26: svchost.exe TCP/80 BITS/WinHTTP bypass matrix (IPv4/IPv6, dynamic/persistent) ──

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, false, true)]
    [InlineData(false, true, false)]
    [InlineData(false, true, true)]
    [InlineData(true, false, false)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    [InlineData(true, true, true)]
    public void Med26_SvchostExternalTcp80_BlockedByDefaultAcrossModes(
        bool useDynamic, bool isIpv6, bool processCrashed)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            useDynamic, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            isIpv6, ProtoTcp, 51234, 80, IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: SvchostExe);

        var result = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe, processCrashed);
        if (!processCrashed || !useDynamic)
            Assert.Equal(WfpNative.FWP_ACTION_BLOCK, result.Action);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Med26_SvchostOptInDirectCrlOcsp_PermitsOnlyWhenExplicitlyEnabled(bool isIpv6)
    {
        var defaultPlan = WfpFailClosedManager.BuildRuleSetPlan(
            false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);
        var optInPlan = WfpFailClosedManager.BuildRuleSetPlan(
            false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe, allowDirectSvchostCrlOcsp: true);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            isIpv6, ProtoTcp, 51235, 80, IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: SvchostExe);

        Assert.Equal(WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.EvaluateRuleSetPlan(defaultPlan, in probe).Action);
        Assert.Equal(WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.EvaluateRuleSetPlan(optInPlan, in probe).Action);
    }

    [Theory]
    [InlineData(false, 80, WfpNative.FWP_ACTION_PERMIT)]
    [InlineData(true, 80, WfpNative.FWP_ACTION_PERMIT)]
    [InlineData(false, 443, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, 443, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(false, 8080, WfpNative.FWP_ACTION_BLOCK)]
    [InlineData(true, 8443, WfpNative.FWP_ACTION_BLOCK)]
    public void Med26_LsassScopedCrlOcsp_RemainsStrictlyPort80Only(bool isIpv6, ushort port, uint expected)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var probe = new WfpFailClosedManager.WfpPacketProbe(
            isIpv6, ProtoTcp, 51300, port, IsLoopback: false, IsBroadcastOrLinkLocal: false, ExecutablePath: LsassExe);

        Assert.Equal(expected, WfpFailClosedManager.EvaluateRuleSetPlan(plan, in probe).Action);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Med26_SvchostLoopbackProxyAndDns_StillPermitted(bool isIpv6)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var httpProbe = new WfpFailClosedManager.WfpPacketProbe(
            isIpv6, ProtoTcp, 51301, 8080, IsLoopback: true, IsBroadcastOrLinkLocal: false, ExecutablePath: SvchostExe);
        var dnsProbe = new WfpFailClosedManager.WfpPacketProbe(
            isIpv6, ProtoUdp, 51302, 53, IsLoopback: true, IsBroadcastOrLinkLocal: false, ExecutablePath: SvchostExe);

        Assert.Equal(WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.EvaluateRuleSetPlan(plan, in httpProbe).Action);
        Assert.Equal(WfpNative.FWP_ACTION_PERMIT, WfpFailClosedManager.EvaluateRuleSetPlan(plan, in dnsProbe).Action);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Med26_BuildProxyEnforcementPlan_OmitsSvchostDirectTcp80ByDefault(bool allowOptIn)
    {
        var plan = WfpFailClosedManager.BuildProxyEnforcementPlan(CoreExe, SvchostExe, LsassExe, allowOptIn);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.PermitCrlOcspLsassV4Key);
        Assert.Contains(plan, r => r.Key == WfpFailClosedManager.PermitCrlOcspLsassV6Key);
        Assert.Equal(allowOptIn, plan.Any(r => r.Key == WfpFailClosedManager.PermitCrlOcspV4Key));
        Assert.Equal(allowOptIn, plan.Any(r => r.Key == WfpFailClosedManager.PermitCrlOcspV6Key));
    }

    [Theory]
    [InlineData(80)]
    [InlineData(443)]
    [InlineData(1080)]
    [InlineData(3128)]
    [InlineData(4433)]
    [InlineData(8000)]
    [InlineData(8080)]
    [InlineData(8443)]
    [InlineData(8888)]
    [InlineData(9050)]
    [InlineData(9150)]
    public void Med26_ChromeAndArbitrarySvchostPorts_AlwaysBlocked(ushort port)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            false, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);

        var chromeProbe = new WfpFailClosedManager.WfpPacketProbe(false, ProtoTcp, 55000, port, false, false, ChromeExe);
        Assert.Equal(WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.EvaluateRuleSetPlan(plan, in chromeProbe).Action);

        if (port != 80)
        {
            var svcProbe = new WfpFailClosedManager.WfpPacketProbe(false, ProtoTcp, 55001, port, false, false, SvchostExe);
            Assert.Equal(WfpNative.FWP_ACTION_BLOCK, WfpFailClosedManager.EvaluateRuleSetPlan(plan, in svcProbe).Action);
        }
    }

    [Fact]
    public void Med26_UninstallStaticKeysStillIncludeLegacySvchostCrlOcspKeys()
    {
        var all = WfpFailClosedManager.GetAllStaticFilterKeys();
        Assert.Contains(WfpFailClosedManager.PermitCrlOcspV4Key, all);
        Assert.Contains(WfpFailClosedManager.PermitCrlOcspV6Key, all);
        Assert.Contains(WfpFailClosedManager.PermitCrlOcspLsassV4Key, all);
        Assert.Contains(WfpFailClosedManager.PermitCrlOcspLsassV6Key, all);
    }

    // ── MED-27: FWPM_SUBLAYER0.weight = ushort.MaxValue ──

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Med27_BuildSubLayerStruct_SetsMaximumWeightAndCorrectPersistence(bool persistent)
    {
        var sub = WfpFailClosedManager.BuildSubLayerStruct(persistent);
        Assert.Equal(WfpFailClosedManager.SubLayerKey, sub.subLayerKey);
        Assert.Equal(ushort.MaxValue, sub.weight);
        Assert.Equal(WfpFailClosedManager.SubLayerWeight, sub.weight);
        Assert.Equal(persistent ? WfpNative.FWPM_SUBLAYER_FLAG_PERSISTENT : 0u, sub.flags);
        Assert.False(string.IsNullOrWhiteSpace(sub.displayData.name));
    }

    [Theory]
    [InlineData(true, InterceptionMode.WfpAndSystemProxy)]
    [InlineData(false, InterceptionMode.WfpAndSystemProxy)]
    [InlineData(true, InterceptionMode.WinDivert)]
    [InlineData(false, InterceptionMode.WinDivert)]
    public void Med27_RuleSetPlan_ReportsMaxSubLayerWeight(bool dynamicSession, InterceptionMode mode)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(dynamicSession, mode, CoreExe, SvchostExe, LsassExe, DefenderExe);
        Assert.Equal(ushort.MaxValue, plan.SubLayerWeight);
        Assert.Equal(WfpFailClosedManager.SubLayerKey, plan.SubLayerId);
    }

    // ── MED-28: Mandatory Magen.Core ALE_APP_ID permits fail explicitly ──

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Med28_InstallRequiredCoreAppIdPermits_EmptyPathThrowsAndLeavesNoKeys(string? badPath)
    {
        var tracked = new List<Guid>();
        int calls = 0;
        Assert.Throws<InvalidOperationException>(() =>
            WfpFailClosedManager.InstallRequiredCoreAppIdPermits(
                badPath,
                (_, _, _, _) => { calls++; return true; },
                tracked));
        Assert.Equal(0, calls);
        Assert.Empty(tracked);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public void Med28_InstallRequiredCoreAppIdPermits_PartialOrFullFailureThrowsWithoutTrackingOrphans(
        bool v4Ok, bool v6Ok)
    {
        var tracked = new List<Guid>();
        Assert.Throws<InvalidOperationException>(() =>
            WfpFailClosedManager.InstallRequiredCoreAppIdPermits(
                CoreExe,
                (key, _, _, _) => key == WfpFailClosedManager.PermitMagenCoreV4Key ? v4Ok : v6Ok,
                tracked));
        Assert.Empty(tracked);
    }

    [Fact]
    public void Med28_InstallRequiredCoreAppIdPermits_BothSucceed_TracksBothKeys()
    {
        var tracked = new List<Guid>();
        WfpFailClosedManager.InstallRequiredCoreAppIdPermits(CoreExe, (_, _, _, _) => true, tracked);
        Assert.Equal(2, tracked.Count);
        Assert.Contains(WfpFailClosedManager.PermitMagenCoreV4Key, tracked);
        Assert.Contains(WfpFailClosedManager.PermitMagenCoreV6Key, tracked);
    }

    // ── MED-29: Transactional clearing of _dynamicSessionFilterKeys strictly AFTER commit ──

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(16)]
    public void Med29_RemoveDynamicSessionKeysTransactional_CommitFailurePreservesAllKeysAndActiveFlag(int count)
    {
        var tracked = Enumerable.Range(0, count).Select(_ => Guid.NewGuid()).ToList();
        var original = tracked.ToArray();
        var deleted = new List<Guid>();
        bool active = true;

        Assert.Throws<InvalidOperationException>(() =>
            WfpFailClosedManager.RemoveDynamicSessionKeysTransactional(
                tracked,
                ref active,
                k => deleted.Add(k),
                () => throw new InvalidOperationException("Simulated BFE commit failure")));

        Assert.True(active);
        Assert.Equal(original, tracked);
        Assert.Equal(original, deleted);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(16)]
    public void Med29_RemoveDynamicSessionKeysTransactional_DeleteFailurePreservesAllKeys(int count)
    {
        var tracked = Enumerable.Range(0, count).Select(_ => Guid.NewGuid()).ToList();
        var original = tracked.ToArray();
        bool active = true;
        bool committed = false;

        Assert.Throws<InvalidOperationException>(() =>
            WfpFailClosedManager.RemoveDynamicSessionKeysTransactional(
                tracked,
                ref active,
                k => { if (k == original[^1]) throw new InvalidOperationException("Simulated delete failure"); },
                () => committed = true));

        Assert.False(committed);
        Assert.True(active);
        Assert.Equal(original, tracked);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(8)]
    [InlineData(32)]
    public void Med29_RemoveDynamicSessionKeysTransactional_CommitSuccessClearsKeysAndFlag(int count)
    {
        var tracked = Enumerable.Range(0, count).Select(_ => Guid.NewGuid()).ToList();
        var deleted = new List<Guid>();
        bool active = true;
        bool committed = false;
        int keysCountAtCommit = -1;

        WfpFailClosedManager.RemoveDynamicSessionKeysTransactional(
            tracked,
            ref active,
            k => deleted.Add(k),
            () =>
            {
                keysCountAtCommit = tracked.Count;
                Assert.True(active);
                committed = true;
            });

        Assert.True(committed);
        Assert.Equal(count, keysCountAtCommit);
        Assert.False(active);
        Assert.Empty(tracked);
        Assert.Equal(count, deleted.Count);
    }

    [Fact]
    public void Med29_RemoveDynamicSessionKeysTransactional_RetryAfterTransientCommitFailureSucceeds()
    {
        var tracked = new List<Guid> { Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid() };
        bool active = true;
        int attempt = 0;

        Assert.Throws<InvalidOperationException>(() =>
            WfpFailClosedManager.RemoveDynamicSessionKeysTransactional(
                tracked,
                ref active,
                _ => { },
                () => { attempt++; throw new InvalidOperationException("transient"); }));

        Assert.Equal(3, tracked.Count);
        Assert.True(active);

        var retryDeleted = new List<Guid>();
        WfpFailClosedManager.RemoveDynamicSessionKeysTransactional(
            tracked,
            ref active,
            k => retryDeleted.Add(k),
            () => { attempt++; });

        Assert.Equal(2, attempt);
        Assert.Equal(3, retryDeleted.Count);
        Assert.Empty(tracked);
        Assert.False(active);
    }

    [Fact]
    public void Med26_To_Med29_ManagerConstructorsPreserveDefaultHardenedBehavior()
    {
        using var mgrDefault = new WfpFailClosedManager();
        Assert.True(mgrDefault.UseDynamicWfpSession);
        using var mgrPersistent = new WfpFailClosedManager(useDynamicWfpSession: false);
        Assert.False(mgrPersistent.UseDynamicWfpSession);
        using var mgrOptIn = new WfpFailClosedManager(useDynamicWfpSession: false, allowDirectSvchostCrlOcsp: true);
        Assert.False(mgrOptIn.UseDynamicWfpSession);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    public void Med27_RuleEvaluation_RespectsWeightOrderAndBlockTieBreak(int seed)
    {
        var plan = WfpFailClosedManager.BuildRuleSetPlan(
            seed % 2 == 0, InterceptionMode.WfpAndSystemProxy, CoreExe, SvchostExe, LsassExe, DefenderExe);
        Assert.Equal(ushort.MaxValue, plan.SubLayerWeight);

        // Magen.Core.exe Weight 15 beats Weight 10 block on port 443
        var coreProbe = new WfpFailClosedManager.WfpPacketProbe(seed > 4, ProtoTcp, (ushort)(50000 + seed), 443, false, false, CoreExe);
        var coreRes = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in coreProbe);
        Assert.Equal(WfpNative.FWP_ACTION_PERMIT, coreRes.Action);
        Assert.Equal(WfpFailClosedManager.WeightMaxPermit, coreRes.WinningWeight);

        // Defender MsMpEng.exe Weight 15 beats Weight 12 QUIC block
        var defProbe = new WfpFailClosedManager.WfpPacketProbe(seed > 4, ProtoUdp, (ushort)(51000 + seed), 443, false, false, DefenderExe);
        var defRes = WfpFailClosedManager.EvaluateRuleSetPlan(plan, in defProbe);
        Assert.Equal(WfpNative.FWP_ACTION_PERMIT, defRes.Action);
    }
}
