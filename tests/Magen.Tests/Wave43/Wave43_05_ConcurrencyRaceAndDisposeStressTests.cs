using System.Net;
using System.Security.Cryptography;
using System.Text;
using Magen.AI;
using Magen.Core;
using Magen.FastPath;
using Magen.Interception;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace Magen.Tests.Wave43;

/// <summary>
/// Wave 43 — Suite 05: Concurrency, Race Conditions, TOCTOU &amp; Concurrent Dispose Stress Tests.
/// </summary>
public sealed class Wave43_05_ConcurrencyRaceAndDisposeStressTests
{
    [Fact]
    public async Task Wave43_05_01_RsaRecoveryChallengeVerifier_32ThreadRace_StrictlySingleWinner()
    {
        using var rsa = RSA.Create(2048);
        string pubPem = rsa.ExportSubjectPublicKeyInfoPem();
        var verifier = new RsaRecoveryChallengeVerifier(pubPem);
        string email = "trustee@example.com";
        string emailHash = DpapiMachineSecretStore.HashEmailHex(email);
        var ct = TestContext.Current.CancellationToken;

        for (int round = 0; round < 10; round++)
        {
            string challenge = verifier.IssueChallengeV2(email, "dev-01");
            byte[] sig = rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            string sigB64 = Convert.ToBase64String(sig);

            int winners = 0;
            using var startGate = new ManualResetEventSlim(false);
            var tasks = Enumerable.Range(0, 32).Select(_ => Task.Run(() =>
            {
                startGate.Wait(ct);
                if (verifier.VerifySignedResetToken(challenge, sigB64, emailHash))
                    Interlocked.Increment(ref winners);
            }, ct)).ToArray();

            startGate.Set();
            await Task.WhenAll(tasks);

            Assert.Equal(1, winners);
        }
    }

    [Fact]
    public void Wave43_05_02_ProcessCorrelationTable_Ipv6FloodCapacityAndMonotonicTicks()
    {
        using var table = new ProcessCorrelationTable(capacity: 64, ttl: TimeSpan.FromSeconds(30), sweepInterval: Timeout.InfiniteTimeSpan);
        long t0 = DateTimeOffset.UtcNow.UtcTicks;

        Parallel.For(0, 1_500, i =>
        {
            var addr = IPAddress.Parse($"2001:db8::{(i % 65000):x}");
            table.OnConnectV6((uint)(i + 1), addr, (ushort)(10000 + (i % 50000)), FlowInfo.ProtoTcp, t0 + i);
        });

        Assert.True(table.Count <= 256, $"Expected bounded IPv6 correlation table, got Count={table.Count}.");

        // Monotonic LastSeenTicks: stale earlier lookup must not move timestamp backward
        var targetIp = IPAddress.Parse("2001:db8::abcd");
        table.OnConnectV6(999, targetIp, 44444, FlowInfo.ProtoTcp, t0 + 10_000);
        Assert.True(table.TryGetV6(targetIp, 44444, FlowInfo.ProtoTcp, t0 + 20_000, out uint pid, out _));
        Assert.Equal(999u, pid);
        // Out-of-order earlier tick still succeeds and must not expire prematurely
        Assert.True(table.TryGetV6(targetIp, 44444, FlowInfo.ProtoTcp, t0 + 15_000, out pid, out _));
        Assert.Equal(999u, pid);
    }

    [Fact]
    public void Wave43_05_03_AdmissionControl_CasLoop_NeverExceedsMaxInFlightUnder32Threads()
    {
        const int maxInFlight = 4;
        var admission = new AdmissionControl(maxInFlight: maxInFlight);
        int maxObserved = 0;
        int minObserved = 0;

        Parallel.For(0, 32, _ =>
        {
            for (int iter = 0; iter < 500; iter++)
            {
                var dec = admission.Decide(pageProbability: 0.50, elementType: "img", headless: false);
                int cur = admission.InFlight;
                int prevMax;
                do { prevMax = Volatile.Read(ref maxObserved); }
                while (cur > prevMax && Interlocked.CompareExchange(ref maxObserved, cur, prevMax) != prevMax);

                int prevMin;
                do { prevMin = Volatile.Read(ref minObserved); }
                while (cur < prevMin && Interlocked.CompareExchange(ref minObserved, cur, prevMin) != prevMin);

                if (dec.Kind == AdmissionKind.Escalate)
                    admission.Release();
            }
        });

        Assert.True(maxObserved <= maxInFlight, $"AdmissionControl transiently exceeded maxInFlight: observed {maxObserved} > {maxInFlight}.");
        Assert.True(minObserved >= 0, $"AdmissionControl underflowed below 0: {minObserved}.");
        Assert.Equal(0, admission.InFlight);
    }

    [Fact]
    public async Task Wave43_05_04_RingBufferChannel_ConcurrentInferAndDispose_NeverStrandsCallers()
    {
        var ct = TestContext.Current.CancellationToken;
        var channel = new RingBufferChannel(capacity: 16, slowPathBudgetMs: 5_000);
        var tasks = new List<Task<UnifiedVerdict?>>();

        for (int i = 0; i < 16; i++)
        {
            var job = FilteringContextObject.Create((uint)(i + 1), $"https://example.com/{i}", isHeadless: false);
            tasks.Add(Task.Run(async () =>
            {
                try { return await channel.InferAsync(job, ct).ConfigureAwait(false); }
                catch (ObjectDisposedException) { return null; }
            }, ct));
        }

        await Task.Delay(20, ct);
        channel.Dispose();

        var allDone = Task.WhenAll(tasks);
        var completed = await Task.WhenAny(allDone, Task.Delay(TimeSpan.FromSeconds(2), ct));
        Assert.Same(allDone, completed);
    }

    [Fact]
    public void Wave43_05_05_PersistentSignedProcessTrustLedger_ConcurrentRecordLookupFlush_LeavesNoOrphanTmp()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_ledger_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        string ledgerPath = Path.Combine(dir, "process-ledger.mgdb");
        try
        {
            var key = RandomNumberGenerator.GetBytes(32);
            using var ledger = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: key);

            Parallel.For(0, 200, i =>
            {
                var id = new ProcessTrustIdentity($"c:\\app\\bin_{i % 20}.exe", 4096 + i, 123456789L + i, "AABBCC", (ulong)(1000 + i));
                var dec = new TrustDecision(TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection, "R1", "ok");
                ledger.Record(in id, dec);
                ledger.TryLookup(in id, out _);
                if (i % 25 == 0) ledger.Flush();
            });

            ledger.Flush();
            var leftoverTmp = Directory.GetFiles(dir, "*.tmp");
            Assert.Empty(leftoverTmp);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Wave43_05_06_RsaRecoveryChallengeVerifier_24ThreadConcurrentBadSig_Enforces5AttemptCap()
    {
        using var rsa = RSA.Create(2048);
        var verifier = new RsaRecoveryChallengeVerifier(rsa.ExportSubjectPublicKeyInfoPem());
        string email = "trustee@example.com";
        string emailHash = DpapiMachineSecretStore.HashEmailHex(email);
        var ct = TestContext.Current.CancellationToken;

        string challenge = verifier.IssueChallengeV2(email, "dev-02");
        string badSigB64 = Convert.ToBase64String(new byte[256]);
        string validSigB64 = Convert.ToBase64String(
            rsa.SignData(Encoding.UTF8.GetBytes(challenge), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        using var gate = new ManualResetEventSlim(false);
        var badResults = new bool[24];
        var tasks = Enumerable.Range(0, 24).Select(idx => Task.Run(() =>
        {
            gate.Wait(ct);
            badResults[idx] = verifier.VerifySignedResetToken(challenge, badSigB64, emailHash);
        }, ct)).ToArray();

        gate.Set();
        await Task.WhenAll(tasks);

        Assert.All(badResults, r => Assert.False(r));
        // Challenge must now be burned by MaxAttemptsPerChallenge (5), so even a valid signature fails
        Assert.False(verifier.VerifySignedResetToken(challenge, validSigB64, emailHash));
    }

    [Fact]
    public async Task Wave43_05_07_PersistentSignedProcessTrustLedger_ConcurrentRecordAndFlush_100PercentReloadSurvival()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_reload_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        string ledgerPath = Path.Combine(dir, "process-ledger.mgdb");
        var ct = TestContext.Current.CancellationToken;
        try
        {
            byte[] key = RandomNumberGenerator.GetBytes(32);
            var identities = Enumerable.Range(0, 100)
                .Select(i => new ProcessTrustIdentity($"c:\\app\\svc_{i}.exe", 10_000 + i, 987654321L + i, $"CERT{i:X4}", (ulong)(5000 + i)))
                .ToArray();

            using (var ledger = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: key))
            {
                int writerDone = 0;
                var flusher = Task.Run(() =>
                {
                    while (Volatile.Read(ref writerDone) == 0)
                    {
                        ledger.Flush();
                        Thread.Sleep(1);
                    }
                }, ct);

                Parallel.For(0, identities.Length, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, i =>
                {
                    var dec = new TrustDecision(TrafficTrust.TrustedSystem, TrustAction.BypassDeepInspection, $"R{i}", "ok");
                    ledger.Record(in identities[i], dec);
                });

                Volatile.Write(ref writerDone, 1);
                await flusher;
                ledger.Flush();
            }

            using var reloaded = new PersistentSignedProcessTrustLedger(ledgerPath, hmacKey: key);
            for (int i = 0; i < identities.Length; i++)
            {
                Assert.True(reloaded.TryLookup(in identities[i], out _),
                    $"Identity #{i} lost across concurrent Record + Flush reload.");
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Wave43_05_08_LoopbackConfigApi_ConcurrentApplyConfig_ZeroTransientBlacklistFailOpen()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"magen_w43_cfg_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var ct = TestContext.Current.CancellationToken;
        try
        {
            var profile = IntensityProfile.FromIntensity(50.0);
            var gov = new ResourceGovernor(profile);
            using var dynamicLists = new DynamicListStore(gov);
            var opts = Options.Create(new ConfigApiOptions
            {
                Port = 18992,
                ConfigFilePath = Path.Combine(dir, "dynamic-filtering.json"),
                MaxBodyBytes = 64 * 1024
            });

            using var api = new LoopbackConfigApi(
                opts,
                NullLogger<LoopbackConfigApi>.Instance,
                dynamicLists: dynamicLists,
                governor: gov,
                tokenFilePath: Path.Combine(dir, "ui.token"));

            string MakeCfg(int round) => $$"""
                {
                  "intensity": 50,
                  "resources": { "historyMb": 32, "scoreCacheMb": 64, "whitelistKb": 256, "blacklistKb": 1024, "diskCacheMb": 512 },
                  "failsafe": "closed",
                  "whitelist": ["safe-{{round}}.example.org"],
                  "blacklist": ["blocked.evil.test", "rot-{{round}}.evil.test"]
                }
                """;

            var (ok0, err0) = api.ApplyConfig(MakeCfg(0));
            Assert.True(ok0, err0);

            int stop = 0;
            int failOpenObserved = 0;
            var readers = Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
            {
                while (Volatile.Read(ref stop) == 0)
                {
                    var v = dynamicLists.Resolve("blocked.evil.test", DateTimeOffset.UtcNow.UtcTicks);
                    if (v != VerdictKind.Block)
                        Interlocked.Increment(ref failOpenObserved);
                }
            }, ct)).ToArray();

            for (int r = 1; r <= 25; r++)
            {
                var (ok, err) = api.ApplyConfig(MakeCfg(r));
                Assert.True(ok, err);
            }

            Volatile.Write(ref stop, 1);
            await Task.WhenAll(readers);
            Assert.Equal(0, failOpenObserved);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}
