using Magen.Interception;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Magen.Tests.Wave13;

/// <summary>
/// Wave 13 — Agent B (SCR-20261225-13):
/// MED-30: Session 0-aware WinINet refresh plan targeting all active interactive user sessions.
/// MED-31: Crash-safe disk persistence of original proxy snapshot + full ProxyOverride/ProxyServer cleanup.
/// MED-32: Partial failure rollback in Enable() + Disable() recovery whenever snapshots or backup exist.
/// </summary>
public sealed class Wave13_AgentB_SystemProxyCrashRecoveryTests : IDisposable
{
    private readonly string _tempDir;

    public Wave13_AgentB_SystemProxyCrashRecoveryTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen-w13b-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private sealed class FakeProxyRegistryBackend : SystemProxyConfigurer.IProxyRegistryBackend
    {
        public Dictionary<string, SystemProxyConfigurer.ProxySnapshot> Hives { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? ThrowOnWriteHive { get; set; }
        public int NotifyCount { get; private set; }
        public List<SystemProxyConfigurer.WinInetNotificationPlan> Notifications { get; } = new();
        public List<string> WrittenHives { get; } = new();
        public List<string> RestoredHives { get; } = new();

        public IReadOnlyList<string> EnumerateHiveIds() => Hives.Keys.ToArray();

        public SystemProxyConfigurer.ProxySnapshot? Read(string hiveId) =>
            Hives.TryGetValue(hiveId, out var snap) ? snap : null;

        public void Write(string hiveId, SystemProxyConfigurer.HardenedProxyRegistryPlan plan)
        {
            if (string.Equals(hiveId, ThrowOnWriteHive, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException($"Simulated hive write failure on {hiveId}");
            WrittenHives.Add(hiveId);
            Hives[hiveId] = new SystemProxyConfigurer.ProxySnapshot(
                plan.ProxyEnable,
                plan.ProxyServer,
                plan.ProxyOverride,
                plan.ClearAutoConfigUrl ? null : Read(hiveId)?.AutoConfigUrl,
                plan.AutoDetect);
        }

        public void Restore(string hiveId, SystemProxyConfigurer.ProxySnapshot restored)
        {
            RestoredHives.Add(hiveId);
            Hives[hiveId] = restored;
        }

        public void Notify(SystemProxyConfigurer.WinInetNotificationPlan plan)
        {
            NotifyCount++;
            Notifications.Add(plan);
        }
    }

    // ── MED-30: Session 0-aware WinINet notification planning ──

    [Theory]
    [InlineData(0, new uint[] { }, false, false, 0)]
    [InlineData(0, new uint[] { 0 }, false, false, 0)]
    [InlineData(0, new uint[] { 1 }, false, true, 1)]
    [InlineData(0, new uint[] { 1, 2, 3 }, false, true, 3)]
    [InlineData(0, new uint[] { 0, 1, 1, 2, 2, 0 }, false, true, 2)]
    [InlineData(1, new uint[] { 1 }, true, false, 1)]
    [InlineData(2, new uint[] { 1, 2, 3 }, true, false, 3)]
    [InlineData(5, new uint[] { 0, 5 }, true, false, 1)]
    public void Med30_BuildWinInetNotificationPlan_HandlesSession0AndInteractiveSessions(
        int currentSession, uint[] sessions, bool expectedDirect, bool expectedPerSession, int expectedCount)
    {
        var plan = SystemProxyConfigurer.BuildWinInetNotificationPlan(currentSession, sessions);
        Assert.Equal(currentSession == 0, plan.RunningInSession0);
        Assert.Equal(expectedDirect, plan.DirectWinInetBroadcast);
        Assert.Equal(expectedPerSession, plan.RequiresPerSessionRefresh);
        Assert.Equal(expectedCount, plan.TargetInteractiveSessionIds.Count);
        Assert.DoesNotContain(0u, plan.TargetInteractiveSessionIds);
    }

    [Fact]
    public void Med30_BuildWinInetNotificationPlan_NullSessions_HandledSafely()
    {
        var plan0 = SystemProxyConfigurer.BuildWinInetNotificationPlan(0, null);
        Assert.True(plan0.RunningInSession0);
        Assert.False(plan0.RequiresPerSessionRefresh);
        Assert.Empty(plan0.TargetInteractiveSessionIds);

        var plan1 = SystemProxyConfigurer.BuildWinInetNotificationPlan(1, null);
        Assert.False(plan1.RunningInSession0);
        Assert.True(plan1.DirectWinInetBroadcast);
    }

    // ── MED-31: Crash-safe disk backup & full ProxyOverride/ProxyServer cleanup ──

    [Fact]
    public void Med31_PersistAndLoadSnapshots_RoundTripsCorporateProxyAndPacSettings()
    {
        string backupPath = Path.Combine(_tempDir, "nested", "proxy-backup.json");
        var original = new Dictionary<string, SystemProxyConfigurer.ProxySnapshot>(StringComparer.OrdinalIgnoreCase)
        {
            [@"HKU\S-1-5-21-111-222-333-1001"] = new(1, "corp-proxy.internal:3128", "*.corp.local", "http://corp/pac.js", 1),
            [@"HKU\S-1-12-1-444-555-666-777"] = new(0, null, "<local>", null, 0),
        };

        SystemProxyConfigurer.PersistSnapshotsToDisk(backupPath, original);
        Assert.True(File.Exists(backupPath));

        var loaded = SystemProxyConfigurer.LoadSnapshotsFromDisk(backupPath);
        Assert.Equal(2, loaded.Count);
        var corp = loaded[@"HKU\S-1-5-21-111-222-333-1001"];
        Assert.Equal(1, corp.ProxyEnable);
        Assert.Equal("corp-proxy.internal:3128", corp.ProxyServer);
        Assert.Equal("*.corp.local", corp.ProxyOverride);
        Assert.Equal("http://corp/pac.js", corp.AutoConfigUrl);
        Assert.Equal(1, corp.AutoDetect);
    }

    [Theory]
    [InlineData("{corrupt-json")]
    [InlineData("null")]
    [InlineData("")]
    public void Med31_LoadSnapshotsFromDisk_CorruptOrEmptyFile_ReturnsEmptySafely(string content)
    {
        string backupPath = Path.Combine(_tempDir, $"corrupt-{Guid.NewGuid():N}.json");
        File.WriteAllText(backupPath, content);
        var loaded = SystemProxyConfigurer.LoadSnapshotsFromDisk(backupPath);
        Assert.Empty(loaded);
    }

    [Theory]
    [InlineData("127.0.0.1:8080", "<local>;127.0.0.1;localhost;[::1]", null)]
    [InlineData("127.0.0.1:8080", "", null)]
    [InlineData("127.0.0.1:8080", null, null)]
    [InlineData("http=127.0.0.1:8080;https=127.0.0.1:8080", "<local>;127.0.0.1;localhost;[::1]", null)]
    [InlineData("127.0.0.1:8080", "*.custom-corp.local", "*.custom-corp.local")]
    public void Med31_ComputeRestoreValues_SelfLoopbackCleansMagenOverrideOnly(
        string server, string? origOverride, string? expectedOverride)
    {
        var snap = new SystemProxyConfigurer.ProxySnapshot(1, server, origOverride, null, 0);
        var restored = SystemProxyConfigurer.ComputeRestoreValues(snap, "127.0.0.1:8080");
        Assert.Equal(0, restored.ProxyEnable);
        Assert.Null(restored.ProxyServer);
        Assert.Equal(expectedOverride, restored.ProxyOverride);
    }

    [Fact]
    public void Med31_CrashRecovery_RestartLoadsOriginalCorporateProxyInsteadOfOverwritingWithLoopback()
    {
        string backupPath = Path.Combine(_tempDir, "crash-recovery.json");
        var backend = new FakeProxyRegistryBackend();
        const string hive = @"HKU\S-1-5-21-1000-2000-3000-1001";
        var originalCorp = new SystemProxyConfigurer.ProxySnapshot(1, "corp.local:3128", "*.corp.local", "http://corp/wpad.dat", 1);
        backend.Hives[hive] = originalCorp;

        // First instance enables proxy and "crashes" without calling Disable()
        var instance1 = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance, 8080, null, null, backupPath, null, backend);
        Assert.True(instance1.Enable());
        Assert.Equal("127.0.0.1:8080", backend.Hives[hive].ProxyServer);
        Assert.True(File.Exists(backupPath));

        // Second instance starts after simulated crash while registry still points to 127.0.0.1:8080
        using var instance2 = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance, 8080, null, null, backupPath, null, backend);
        Assert.True(instance2.Enable());
        instance2.Disable();

        Assert.Equal(originalCorp, backend.Hives[hive]);
        Assert.False(File.Exists(backupPath));
    }

    // ── MED-32: Partial failure rollback & Disable() recovery ──

    [Fact]
    public void Med32_Enable_PartialFailureOnSecondHive_RollsBackFirstHiveAndLeavesInactive()
    {
        string backupPath = Path.Combine(_tempDir, "partial-rollback.json");
        var backend = new FakeProxyRegistryBackend();
        const string hive1 = @"HKU\S-1-5-21-1-2-3-1001";
        const string hive2 = @"HKU\S-1-12-1-4-5-6-1002";
        var snap1 = new SystemProxyConfigurer.ProxySnapshot(1, "proxy1.corp:3128", "*.corp", "http://pac1", 1);
        var snap2 = new SystemProxyConfigurer.ProxySnapshot(0, null, null, null, 0);
        backend.Hives[hive1] = snap1;
        backend.Hives[hive2] = snap2;
        backend.ThrowOnWriteHive = hive2;

        using var cfg = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance, 8080, null, null, backupPath, null, backend);
        Assert.False(cfg.Enable());
        Assert.False(cfg.IsActive);
        Assert.Contains(hive1, backend.WrittenHives);
        Assert.Contains(hive1, backend.RestoredHives);
        Assert.Equal(snap1, backend.Hives[hive1]);
        Assert.Equal(snap2, backend.Hives[hive2]);

        // Disable() must still succeed and clean up backup even though IsActive==false!
        cfg.Disable();
        Assert.False(File.Exists(backupPath));
    }

    [Fact]
    public void Med32_Disable_WithPersistedBackupAndInactiveInstance_RestoresOriginalProxyAndDeletesBackup()
    {
        string backupPath = Path.Combine(_tempDir, "orphan-backup.json");
        var backend = new FakeProxyRegistryBackend();
        const string hive = @"HKU\S-1-5-21-9-8-7-1005";
        var orig = new SystemProxyConfigurer.ProxySnapshot(1, "org-proxy:8888", "*.org", null, 0);
        backend.Hives[hive] = new SystemProxyConfigurer.ProxySnapshot(1, "127.0.0.1:8080", SystemProxyConfigurer.DefaultProxyOverride, null, 0);
        SystemProxyConfigurer.PersistSnapshotsToDisk(backupPath, new Dictionary<string, SystemProxyConfigurer.ProxySnapshot> { [hive] = orig });

        using var cfg = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance, 8080, null, null, backupPath, null, backend);
        Assert.False(cfg.IsActive);
        cfg.Disable();

        Assert.Equal(orig, backend.Hives[hive]);
        Assert.False(File.Exists(backupPath));
        Assert.True(backend.NotifyCount >= 1);
    }

    [Theory]
    [InlineData(8080)]
    [InlineData(8081)]
    [InlineData(8888)]
    [InlineData(9090)]
    public void Med31_FullEnableDisableCycle_RestoresCleanStateAcrossMultiplePorts(int port)
    {
        string backupPath = Path.Combine(_tempDir, $"cycle-{port}.json");
        var backend = new FakeProxyRegistryBackend();
        const string hive = @"HKU\S-1-5-21-5-5-5-1001";
        var orig = new SystemProxyConfigurer.ProxySnapshot(0, null, null, null, null);
        backend.Hives[hive] = orig;

        using var cfg = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance, port, null, null, backupPath, null, backend);
        Assert.True(cfg.Enable());
        Assert.True(cfg.IsActive);
        Assert.Equal($"127.0.0.1:{port}", backend.Hives[hive].ProxyServer);
        Assert.Equal(1, backend.Hives[hive].ProxyEnable);
        Assert.Equal(0, backend.Hives[hive].AutoDetect);

        cfg.Disable();
        Assert.False(cfg.IsActive);
        Assert.Equal(orig, backend.Hives[hive]);
        Assert.False(File.Exists(backupPath));
    }

    [Theory]
    [InlineData("S-1-5-21-123456789-234567890-345678901-1001", true)]
    [InlineData("S-1-12-1-123456789-234567890-345678901-2002", true)]
    [InlineData("S-1-5-18", false)]
    [InlineData("S-1-5-19", false)]
    [InlineData("S-1-5-20", false)]
    [InlineData(".DEFAULT", false)]
    [InlineData("S-1-5-21-123-456-789-1001_Classes", false)]
    public void Med30_IsInteractiveUserSid_FiltersStrictly(string sid, bool expected)
    {
        Assert.Equal(expected, SystemProxyConfigurer.IsInteractiveUserSid(sid));
    }

    [Fact]
    public void Med32_EnableIdempotentAndSessionNotifyCallbackInvoked()
    {
        string backupPath = Path.Combine(_tempDir, "idempotent.json");
        var backend = new FakeProxyRegistryBackend();
        backend.Hives[@"HKU\S-1-5-21-1-1-1-1001"] = new(0, null, null, null, null);
        int callbackCount = 0;

        using var cfg = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance, 8080, null, null, backupPath, _ => callbackCount++, backend);

        Assert.True(cfg.Enable());
        Assert.True(cfg.Enable()); // idempotent
        Assert.Equal(1, callbackCount);
        Assert.Equal(1, backend.NotifyCount);

        cfg.Disable();
        cfg.Disable(); // idempotent
        Assert.Equal(2, callbackCount);
    }

    [Theory]
    [InlineData(1, 0)]
    [InlineData(2, 1)]
    [InlineData(3, 2)]
    [InlineData(4, 3)]
    public void Med32_PartialFailureOnNthHive_RollsBackAllPriorHives(int totalHives, int failIndex)
    {
        string backupPath = Path.Combine(_tempDir, $"fail-{totalHives}-{failIndex}.json");
        var backend = new FakeProxyRegistryBackend();
        var originalStates = new Dictionary<string, SystemProxyConfigurer.ProxySnapshot>();
        for (int i = 0; i < totalHives; i++)
        {
            string h = $@"HKU\S-1-5-21-10-20-30-{1000 + i}";
            var s = new SystemProxyConfigurer.ProxySnapshot(i % 2, i % 2 == 1 ? $"p{i}:3128" : null, $"*.d{i}", null, i % 2);
            backend.Hives[h] = s;
            originalStates[h] = s;
            if (i == failIndex)
                backend.ThrowOnWriteHive = h;
        }

        using var cfg = new SystemProxyConfigurer(
            NullLogger<SystemProxyConfigurer>.Instance, 8080, null, null, backupPath, null, backend);
        Assert.False(cfg.Enable());
        Assert.False(cfg.IsActive);

        foreach (var kv in originalStates)
            Assert.Equal(kv.Value, backend.Hives[kv.Key]);
    }
}
