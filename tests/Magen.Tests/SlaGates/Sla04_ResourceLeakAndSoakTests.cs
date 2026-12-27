extern alias aiworker;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Magen.AI.Ipc;
using Magen.Core;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Inspect.MitmProxy;
using Magen.Shared;
using Xunit;
using WorkerMainType = aiworker::Magen.AI.Worker.WorkerMain;

namespace Magen.Tests.SlaGates;

[CollectionDefinition("SlaGatesSequential", DisableParallelization = true)]
public sealed class SlaGatesSequentialCollection { }

/// <summary>
/// 6-Pillar SLA — Pillar D: Resource Envelope, Anti-Leak Soak, MMF Slot Reclamation,
/// and Watchdog Recovery (&lt;= 5,000 ms).
/// Marked with Category=SlaSoak so ubuntu-latest fast gate skips soak while windows-latest runs it fully.
/// </summary>
[Collection("SlaGatesSequential")]
[Trait("Category", "SlaGate")]
[Trait("Category", "SlaSoak")]
[Trait("SlaPillar", "ResourceSoak")]
public sealed class Sla04_ResourceLeakAndSoakTests
{
    private readonly ITestOutputHelper _output;

    public Sla04_ResourceLeakAndSoakTests(ITestOutputHelper output) => _output = output;

    private void Metric(string name, string value, string threshold, bool pass) =>
        _output.WriteLine($"SLA_METRIC|ResourceSoak|{name}|{value}|{threshold}|{(pass ? "PASS" : "FAIL")}");

    [Fact]
    public async Task Sla04_BurstAndSustainedLoopbackSoak_BoundedMemoryGrowthAndZeroSocketLeaks()
    {
        var ct = TestContext.Current.CancellationToken;
        byte[] body = Encoding.UTF8.GetBytes("<html><body><p>Clean soak payload for Magen SLA memory stability test.</p></body></html>");
        byte[] rawResp = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n")
            .Concat(body).ToArray();

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start(256);
        int upstreamPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var serverCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var serverTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                TcpClient sc;
                try { sc = await listener.AcceptTcpClientAsync(serverCts.Token).ConfigureAwait(false); }
                catch { break; }
                _ = Task.Run(async () =>
                {
                    using (sc)
                    using (var s = sc.GetStream())
                    {
                        var buf = new byte[2048];
                        try
                        {
                            _ = await s.ReadAsync(buf, serverCts.Token).ConfigureAwait(false);
                            await s.WriteAsync(rawResp, serverCts.Token).ConfigureAwait(false);
                            await s.FlushAsync(serverCts.Token).ConfigureAwait(false);
                        }
                        catch { }
                    }
                });
            }
        }, serverCts.Token);

        using var ca = new CertificateAuthority(autoInstallRootCaAtRuntime: false);
        var domFilter = new DomTreeSurgicalFilter();
        var textEngine = new TextScoringEngine(["forbiddenalpha", "forbiddenbeta"]);
        string[] blocked = Enumerable.Range(0, 200).Select(i => $"soakbad{i}.test").ToArray();
        var rules = new RadixRuleSet();
        foreach (var b in blocked) rules.Block(b);
        using var fastPath = new DomainVerdictEngine(BinaryFuseFilter.Create(blocked), rules);
        using var proxy = new MitmProxyCore(
            ca, textEngine, logger: null,
            domFilter: domFilter, fastPathEngine: fastPath,
            listenPort: 0, allowLoopbackUpstreamForTesting: true);
        proxy.Start();

        try
        {
            // Warmup phase at identical concurrency (stabilizes JIT, ThreadPool/IOCP, pools, and leaf/cache allocations)
            await RunSoakBatchAsync(proxy.BoundPort, upstreamPort, requests: 200, concurrency: 20, fastPath, domFilter, ct);
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();

            using var proc = Process.GetCurrentProcess();
            proc.Refresh();
            long heapBefore = GC.GetTotalMemory(forceFullCollection: true);
            double wsBeforeMb = proc.WorkingSet64 / (1024.0 * 1024.0);
            double privBeforeMb = proc.PrivateMemorySize64 / (1024.0 * 1024.0);
            int handlesBefore = proc.HandleCount;

            // Sustained multi-wave soak: 1,500 loopback requests + 20,000 FastPath/DOM ops
            const int totalWaves = 5;
            const int reqPerWave = 300;
            int totalOk = 0;
            for (int w = 0; w < totalWaves; w++)
            {
                totalOk += await RunSoakBatchAsync(proxy.BoundPort, upstreamPort, reqPerWave, concurrency: 20, fastPath, domFilter, ct);
                for (int k = 0; k < 4_000; k++)
                {
                    _ = fastPath.EvaluateDomain(k % 2 == 0 ? "soakbad42.test" : "clean.example.test");
                }
            }

            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            int handlesAfter = int.MaxValue;
            for (int s = 0; s < 3; s++)
            {
                if (s > 0) await Task.Delay(100, ct);
                proc.Refresh();
                int sample = proc.HandleCount;
                if (sample < handlesAfter) handlesAfter = sample;
            }
            proc.Refresh();

            long heapAfter = GC.GetTotalMemory(forceFullCollection: true);
            double wsAfterMb = proc.WorkingSet64 / (1024.0 * 1024.0);
            double privAfterMb = proc.PrivateMemorySize64 / (1024.0 * 1024.0);

            double heapDeltaMb = (heapAfter - heapBefore) / (1024.0 * 1024.0);
            double privDeltaMb = privAfterMb - privBeforeMb;
            double privDeltaPct = privBeforeMb > 0 ? (privDeltaMb * 100.0 / privBeforeMb) : 0.0;
            int handleDelta = handlesAfter - handlesBefore;

            bool okWs = wsAfterMb <= 768.0;
            bool okHeap = heapDeltaMb <= 32.0;
            bool okPriv = privDeltaMb <= 32.0 || privDeltaPct <= 15.0;
            bool okHandles = handleDelta <= 30;
            bool okDelivery = totalOk == totalWaves * reqPerWave;

            Metric("soak_working_set_mb", $"{wsAfterMb:F1} MB (before {wsBeforeMb:F1} MB)", "<= 768.0 MB", okWs);
            Metric("soak_managed_heap_delta", $"{heapDeltaMb:F2} MB", "<= 32.0 MB", okHeap);
            Metric("soak_private_bytes_delta", $"{privDeltaMb:F2} MB ({privDeltaPct:F1}%)", "<= 32 MB or <= 15%", okPriv);
            Metric("soak_handle_delta", $"{handleDelta} ({handlesBefore}->{handlesAfter})", "<= +30", okHandles);
            Metric("soak_delivery", $"{totalOk}/{totalWaves * reqPerWave}", "100.00%", okDelivery);

            Assert.True(okWs, $"Working Set {wsAfterMb:F1} MB > 768 MB.");
            Assert.True(okHeap, $"Managed heap grew by {heapDeltaMb:F2} MB > 32 MB.");
            Assert.True(okPriv, $"Private memory grew by {privDeltaMb:F2} MB ({privDeltaPct:F1}%).");
            Assert.True(okHandles, $"Handle count grew by {handleDelta} > 30.");
            Assert.Equal(totalWaves * reqPerWave, totalOk);
        }
        finally
        {
            serverCts.Cancel();
            listener.Stop();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1), ct); } catch { }
        }
    }

    private static async Task<int> RunSoakBatchAsync(
        int proxyPort, int upstreamPort, int requests, int concurrency,
        DomainVerdictEngine fastPath, DomTreeSurgicalFilter domFilter, CancellationToken ct)
    {
        int ok = 0;
        int remaining = requests;
        var snap = UnifiedPolicySnapshot.Create(50);
        var reqBytes = Encoding.ASCII.GetBytes(
            $"GET http://127.0.0.1:{upstreamPort}/soak HTTP/1.1\r\nHost: 127.0.0.1:{upstreamPort}\r\nConnection: close\r\n\r\n");

        var workers = Enumerable.Range(0, concurrency).Select(workerId => Task.Run(async () =>
        {
            _ = workerId;
            var buf = new byte[4096];
            while (Interlocked.Decrement(ref remaining) >= 0)
            {
                using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                rCts.CancelAfter(TimeSpan.FromSeconds(10));
                using var client = new TcpClient { NoDelay = true };
                await client.ConnectAsync(IPAddress.Loopback, proxyPort, rCts.Token).ConfigureAwait(false);
                await using var ns = client.GetStream();
                await ns.WriteAsync(reqBytes, rCts.Token).ConfigureAwait(false);
                await ns.FlushAsync(rCts.Token).ConfigureAwait(false);
                int total = 0;
                while (true)
                {
                    int n = await ns.ReadAsync(buf, rCts.Token).ConfigureAwait(false);
                    if (n <= 0) break;
                    total += n;
                }
                if (total > 0) Interlocked.Increment(ref ok);
                _ = fastPath.EvaluateDomain("soak.example.test");
                _ = domFilter.FilterHtml("<p>ok</p>", snap);
            }
        }, ct)).ToArray();

        await Task.WhenAll(workers);
        return ok;
    }

    [Fact]
    public void Sla04_MmfRingChaosAndWatchdogRecovery_ZeroSlotLeakAndSub5sRecovery()
    {
        const int slots = 16;
        string tempDir = Path.Combine(Path.GetTempPath(), $"magen-sla04-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            long totalBytes = RingProtocol.TotalBytes(slots);
            string ringPath = Path.Combine(tempDir, "ring.bin");
            using (var fs = new FileStream(ringPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite))
                fs.SetLength(totalBytes);
            using var mmf = MemoryMappedFile.CreateFromFile(ringPath, FileMode.Open, null, totalBytes, MemoryMappedFileAccess.ReadWrite);
            using var acc = mmf.CreateViewAccessor(0, totalBytes, MemoryMappedFileAccess.ReadWrite);
            RingProtocol.EnsureHeader(acc, slots);

            for (int round = 0; round < 50; round++)
            {
                for (int s = 0; s < slots; s++)
                {
                    Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, s, (int)SlotStatus.Empty, (int)SlotStatus.Filled));
                }
                for (int s = 0; s < slots; s++)
                {
                    int claimed = WorkerMainType.FindAndClaimFilledSlot(acc, slots);
                    Assert.InRange(claimed, 0, slots - 1);
                    Assert.True(NativeRingAtomics.TryCompareExchangeStatus(acc, claimed, (int)SlotStatus.Processing, (int)SlotStatus.Empty));
                }
                Assert.Equal(-1, WorkerMainType.FindAndClaimFilledSlot(acc, slots));
            }

            // Watchdog recovery contract
            var arbiter = new WatchdogArbiter();
            var now = DateTimeOffset.UtcNow;
            var sw = Stopwatch.StartNew();
            Assert.True(arbiter.OnServiceDied(now));
            TimeSpan backoff = arbiter.GetNextBackoffDelay();
            Assert.True(backoff <= TimeSpan.FromSeconds(5), $"Initial Watchdog backoff {backoff.TotalMilliseconds}ms > 5,000ms.");
            arbiter.OnHealthyHeartbeat(now.AddMilliseconds(500));
            sw.Stop();

            // Resource governor pressure classification
            var normal = SystemResourceGovernor.ClassifyPressure(false, 100, false, 20.0, 40.0, 0);
            var overloaded = SystemResourceGovernor.ClassifyPressure(true, 10, true, 95.0, 92.0, 64);
            Assert.True(overloaded >= normal);

            Metric("mmf_ring_soak_slots", "800/800 cycles, 0 leaked slots", "0 leaks", true);
            Metric("watchdog_recovery_backoff_ms", $"{backoff.TotalMilliseconds:F0} ms (exec {sw.ElapsedMilliseconds}ms)", "<= 5000 ms", backoff.TotalMilliseconds <= 5000);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
