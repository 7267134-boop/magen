using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using Magen.FastPath;
using Magen.Shared;
using Xunit;

namespace Magen.Tests.OptRounds.Round4.Suite_R4_02_DomainEngineRadixAndBinaryFuseAdversarial;

public sealed class Suite_R4_02_DomainEngineRadixAndBinaryFuseAdversarialTests
{
    private static readonly string TelemetryPath = Path.Combine(
        Path.GetTempPath(), "magen_r4_02_telemetry.jsonl");

    private static void RecordTelemetry(string test, string metric, double value, string unit)
    {
        try { File.AppendAllText(TelemetryPath, $"{{\"test\":\"{test}\",\"metric\":\"{metric}\",\"value\":{value:F4},\"unit\":\"{unit}\"}}\n"); }
        catch { }
    }

    public static IEnumerable<object[]> DeepSubdomainCases()
    {
        for (int i = 0; i < 100; i++)
        {
            string host = $"a{i}.b{i % 7}.c{i % 5}.d{i % 3}.TARGET-{i % 10}.EXAMPLE.ORG.";
            yield return new object[] { i, host, (i % 10) < 5 };
        }
    }

    [Theory]
    [MemberData(nameof(DeepSubdomainCases))]
    public void R4_02_RadixRuleSet_DeepSubdomainsCaseAndTrailingDotNormalization(int idx, string host, bool shouldBlock)
    {
        var radix = new RadixRuleSet();
        for (int k = 0; k < 5; k++)
            radix.Block($"target-{k}.example.org");
        
        var v = radix.Evaluate(host);
        if (shouldBlock)
            Assert.Equal(VerdictKind.Block, v);
        else
            Assert.NotEqual(VerdictKind.Block, v);
        Assert.True(idx >= 0);
    }

    public static IEnumerable<object[]> BloomEdgeCases()
    {
        for (int i = 0; i < 100; i++)
        {
            string d = $"SUB-{i:D3}.CDN.EXAMPLE.COM";
            yield return new object[] { i, d, d.ToLowerInvariant() + "." };
        }
    }

    [Theory]
    [MemberData(nameof(BloomEdgeCases))]
    public void R4_02_BloomFilter_SpanAndStringTrailingDotCaseParity(int idx, string upperNoDot, string lowerWithDot)
    {
        var bloom = new BloomFilter(4096);
        bloom.Add(upperNoDot);
        Assert.True(bloom.MayContain(upperNoDot));
        Assert.True(bloom.MayContain(lowerWithDot));
        Assert.True(bloom.MayContain(upperNoDot.AsSpan()));
        Assert.True(bloom.MayContain(lowerWithDot.AsSpan()));
        Assert.True(idx >= 0);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(2000)]
    [InlineData(5000)]
    [InlineData(10000)]
    [InlineData(20000)]
    public void R4_02_Benchmark_BinaryFuse8_ZeroAllocLookup(int n)
    {
        var keys = new string[n];
        for (int i = 0; i < n; i++)
            keys[i] = $"domain-{i:D6}.example.org";
        var filter = BinaryFuseFilter.Create(keys);

        for (int w = 0; w < 200; w++) _ = filter.MayContain(keys[w % n]);

        int iters = 100_000;
        double nsPerOp = double.MaxValue;
        double bPerOp = double.MaxValue;
        for (int trial = 0; trial < 3; trial++)
        {
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            int hits = 0;
            for (int i = 0; i < iters; i++)
                if (filter.MayContain(keys[i % n])) hits++;
            long t1 = Stopwatch.GetTimestamp();
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            Assert.Equal(iters, hits);
            double trialNs = ((t1 - t0) / (double)Stopwatch.Frequency) * 1e9 / iters;
            double trialBPerOp = Math.Max(0L, a1 - a0) / (double)iters;
            if (trialNs < nsPerOp) nsPerOp = trialNs;
            if (trialBPerOp < bPerOp) bPerOp = trialBPerOp;
            if (bPerOp == 0.0) break;
        }

        RecordTelemetry($"R4_02_BinFuse8_{n}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R4_02_BinFuse8_{n}", "alloc_b_per_op", bPerOp, "B/op");
        Assert.True(bPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bPerOp:F3} B/op");
    }

    [Theory]
    [InlineData(100)]
    [InlineData(500)]
    [InlineData(1000)]
    [InlineData(2500)]
    [InlineData(5000)]
    public void R4_02_Benchmark_RadixRuleSet_ZeroAllocLookup(int ruleCount)
    {
        var radix = new RadixRuleSet();
        for (int i = 0; i < ruleCount; i++)
            radix.Block($"blocked-{i:D5}.example.net");
        
        string hitHost = $"sub.blocked-{ruleCount / 2:D5}.example.net";
        string missHost = "sub.clean-academic-site.edu";

        for (int w = 0; w < 200; w++)
        {
            radix.EvaluateNormalized(hitHost.AsSpan());
            radix.EvaluateNormalized(missHost.AsSpan());
        }

        int iters = 50_000;
        double nsPerOp = double.MaxValue;
        double bPerOp = double.MaxValue;
        for (int trial = 0; trial < 3; trial++)
        {
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            long t0 = Stopwatch.GetTimestamp();
            int hits = 0;
            for (int i = 0; i < iters; i++)
            {
                if (radix.EvaluateNormalized((i & 1) == 0 ? hitHost.AsSpan() : missHost.AsSpan()) == VerdictKind.Block)
                    hits++;
            }
            long t1 = Stopwatch.GetTimestamp();
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            Assert.Equal(iters / 2, hits);
            double trialNs = ((t1 - t0) / (double)Stopwatch.Frequency) * 1e9 / iters;
            double trialBPerOp = Math.Max(0L, a1 - a0) / (double)iters;
            if (trialNs < nsPerOp) nsPerOp = trialNs;
            if (trialBPerOp < bPerOp) bPerOp = trialBPerOp;
            if (bPerOp == 0.0) break;
        }

        RecordTelemetry($"R4_02_Radix_{ruleCount}", "ns_per_op", nsPerOp, "ns");
        RecordTelemetry($"R4_02_Radix_{ruleCount}", "alloc_b_per_op", bPerOp, "B/op");
        Assert.True(bPerOp < 1.0, $"Expected < 1.0 B/op (zero per-op managed alloc; tolerates CI GC flush noise), got {bPerOp:F3} B/op");
    }
}
