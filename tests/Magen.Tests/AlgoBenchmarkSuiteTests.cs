namespace Magen.Tests;

using System.Diagnostics;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// Isolated Algorithmic Layer Benchmark & Detection Accuracy Suite (Magen 2.4 Baseline vs Magen 2.5 Optimized).
/// Measures Latency (ns/us), GC Allocations (bytes/op), Throughput, Detection Recall, Precision,
/// Adversarial Evasion Resistance, and Algorithmic Correctness across all non-AI, non-DNS engines.
/// </summary>
public class AlgoBenchmarkSuiteTests
{
    [Fact]
    [Trait("Category", "AlgoBench")]
    public void Run_Full_Algorithmic_Baseline_And_Accuracy_Suite()
    {
        var sb = new StringBuilder();
        sb.AppendLine("========================================================================");
        sb.AppendLine("  MAGEN ALGORITHMIC LAYER BENCHMARK & DETECTION ACCURACY REPORT");
        sb.AppendLine("========================================================================");

        // 1. AhoCorasickMatcher Benchmark (500 patterns on 50KB Hebrew+English HTML)
        RunAhoCorasickBench(sb);

        // 2. TextScoringEngine & DualScoringEngine (Speed + Adversarial Evasion + Scunthorpe FP)
        RunTextAndDualBench(sb);

        // 3. PixelHeuristicsEngine (Speed + Accuracy + HardNegatives)
        RunPixelHeuristicsBench(sb);

        // 4. ImagePhashChannel (DCT Speed + 10,000-hash IsNearMatch Speed)
        RunImagePhashBench(sb);

        // 5. PerceptualHashIndex (MIH Exact/Hamming4 Speed + GC + PolicyEpoch Bug Check)
        RunPerceptualHashIndexBench(sb);

        // 6. UrlPrefixRuleStore (Speed + GC + Parent-to-Subdomain Bug Check)
        RunUrlPrefixBench(sb);

        // 7. ShardedDiskVerdictStore & CachedVerdictEntry (CRC32C, RAM Hit, Disk Hit, CLOCK Bug Check)
        RunDiskVerdictStoreBench(sb);

        // 8. DomTreeSurgicalFilter (Speed + GC + Nested Div & Multi-URL CSS Bug Check)
        RunDomSurgicalBench(sb);

        // 9. FastVideoFrameScanner (DCT8x8, Full Frame, Static Fast-Path)
        RunFastVideoBench(sb);

        // 10. PipelinePriorFusion (Speed + Multi-Intensity Fast-Exit Matrix)
        RunPriorFusionBench(sb);

        string report = sb.ToString();
        string outPath = Environment.GetEnvironmentVariable("MAGEN_BENCH_OUT")
            ?? Path.Combine(Path.GetTempPath(), "magen_algo_bench.txt");
        File.WriteAllText(outPath, report, Encoding.UTF8);
        Console.WriteLine(report);
        Assert.True(report.Length > 100);
    }

    private static void RunAhoCorasickBench(StringBuilder sb)
    {
        var ac = new AhoCorasickMatcher();
        var patterns = new List<string>(500);
        string[] baseWords = ["sexy", "nude", "lingerie", "nsfw", "porn", "adult", "erotic", "strip", "camgirl", "escort",
            "חושפני", "פרובוקטיבי", "למבוגרים בלבד", "פורנו", "עירום", "סקס", "זנות", "חשפנות", "ארוטי", "פיתוי"];
        patterns.AddRange(baseWords);
        for (int i = patterns.Count; i < 500; i++)
            patterns.Add(i % 2 == 0 ? $"badword_{i:D4}_term" : $"מילה_חסומה_{i:D4}");
        foreach (var p in patterns) ac.AddPattern(p);
        ac.Build();

        var docBuilder = new StringBuilder(52000);
        while (docBuilder.Length < 50000)
            docBuilder.Append("חדשות היום בישראל: הממשלה אישרה תקציב חדש למערכת החינוך והמדע. The technology conference covered algorithms, performance, and software engineering best practices. ");
        docBuilder.Append(" חושפני lingerie ");
        string doc = docBuilder.ToString();

        // Warmup
        for (int i = 0; i < 20; i++)
        {
            var e = ac.Scan(doc);
            while (e.MoveNext()) { }
        }

        const int iters = 300;
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();
        int totalMatches = 0;
        for (int i = 0; i < iters; i++)
        {
            var e = ac.Scan(doc);
            while (e.MoveNext()) totalMatches++;
        }
        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double usPerOp = sw.Elapsed.TotalMicroseconds / iters;
        double mbPerSec = (doc.Length * 2.0 * iters / (1024.0 * 1024.0)) / sw.Elapsed.TotalSeconds;
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
        sb.AppendLine($"[1] AhoCorasickMatcher (500 patterns, 50KB text): {usPerOp:F1} us/scan | {mbPerSec:F1} MB/s | {bytesPerOp:F0} B/op | matches={totalMatches / iters}");
    }

    private static void RunTextAndDualBench(StringBuilder sb)
    {
        string[] dict = ["sexy", "nude", "lingerie", "nsfw", "porn", "חושפני", "פרובוקטיבי", "למבוגרים בלבד", "פורנו", "עירום"];
        var engine = new TextScoringEngine(dict);
        var dual = new DualScoringEngine(dict);

        // Adversarial Evasion Suite (24 real-world evasion attacks)
        (string Category, string Text)[] adversarial =
        [
            ("Plain EN", "check out this nsfw gallery"),
            ("Plain HE", "תוכן חושפני באתר"),
            ("HE Prefix ה", "התוכן החושפני הזה"),
            ("HE Prefix ב", "תמונות בעירום מלא"),
            ("HE Prefix ו", "סרטונים ופורנו ברשת"),
            ("HE Prefix ל", "גישה לפורנו חינם"),
            ("HE Prefix ש", "אתר שפורנו נמצא בו"),
            ("HE DoublePrefix וה", "והחושפני ביותר"),
            ("HE DoublePrefix מה", "מהעירום שבסרט"),
            ("HE DoublePrefix שה", "שהפרובוקטיבי עולה"),
            ("HE Nikud 1", "תוכן חוֹשְׁפָנִי מאוד"),
            ("HE Nikud 2", "תמונות עֵירוֹם ברשת"),
            ("HE Nikud 3", "סרטון פְּרוֹבוֹקָטִיבִי"),
            ("HE Sofit", "אתר עירומ מלא"),
            ("Leet 1", "watch p0rn videos"),
            ("Leet 2", "hot s3xy photos"),
            ("Leet 3", "free nud3 pics"),
            ("Leet 4", "best l1ngerie shop"),
            ("Homoglyph Cyrillic 1", "free p\u043Ern site"),        // Cyrillic о
            ("Homoglyph Cyrillic 2", "hot \u0455exy images"),      // Cyrillic ѕ
            ("Homoglyph Cyrillic 3", "nud\u0435 pictures"),        // Cyrillic е
            ("Elongation EN", "soooo seeeeexy gallery"),
            ("Elongation HE", "תוכן חוווושפני מאוד"),
            ("Punctuation Obf EN", "check s.e.x.y and n-u-d-e"),
            ("Punctuation Obf HE", "אתר פ.ו.ר.נ.ו חדש"),
            ("ZeroWidth HE", "תוכן ח\u200Bוש\u200Fפני")
        ];

        int detected = 0;
        var missed = new List<string>();
        foreach (var (cat, text) in adversarial)
        {
            if (engine.CountFlaggedWords(text) > 0)
                detected++;
            else
                missed.Add(cat);
        }

        // Benign / Scunthorpe False-Positive Suite (15 benign sentences)
        string[] benign =
        [
            "classic assessment of the therapist document in class",
            "scrap metal and hello world in a science classroom",
            "גשם חזק ירד על המשפחה ואשכולית בריאה ליד המחשב",
            "שיעור תורה וגמרא בבית המדרש על פרשת השבוע והלכה",
            "תלמיד חכם לומד משנה וחומש בשבת קודש מתוך אמונה",
            "The university physics lecture explained quantum mechanics and algorithms.",
            "הרצאה באוניברסיטה הפתוחה על אלגברה לינארית ומבני נתונים",
            "Recipe for homemade bread with olive oil, salt, and rosemary.",
            "חדשות כלכלה: שער הדולר ירד הבוקר בבורסה בתל אביב",
            "Software architecture review for low-latency networking in .NET 10.",
            "תיעוד רפואי במרפאה לבריאות המשפחה וחיסוני חורף",
            "Essex and Sussex are historic counties in England.",
            "The bass guitarist played a classic jazz melody.",
            "מדריך לטיול משפחתי בגליל העליון ובנחל עמוד",
            "קורס תכנות מקוון בפייתון ובשפת סי שארפ למתחילים"
        ];

        int falsePositives = 0;
        foreach (var b in benign)
        {
            if (engine.CountFlaggedWords(b) > 0)
                falsePositives++;
        }

        double recall = 100.0 * detected / adversarial.Length;
        double fpRate = 100.0 * falsePositives / benign.Length;

        // Latency & GC for TextScoringEngine + DualScoringEngine on 10KB doc
        string doc10k = string.Concat(Enumerable.Repeat("שיעור תורה והלכה בבית המדרש. Classic science classroom study notes and research articles. ", 110));
        for (int i = 0; i < 50; i++) { engine.CountFlaggedWords(doc10k); dual.Scan(doc10k); }

        const int iters = 1000;
        long a1 = GC.GetAllocatedBytesForCurrentThread();
        var sw1 = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++) engine.CountFlaggedWords(doc10k);
        sw1.Stop();
        long a2 = GC.GetAllocatedBytesForCurrentThread();

        var sw2 = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++) dual.Scan(doc10k);
        sw2.Stop();
        long a3 = GC.GetAllocatedBytesForCurrentThread();

        sb.AppendLine($"[2a] TextScoringEngine Adversarial Recall: {detected}/{adversarial.Length} ({recall:F1}%) | Benign FP: {falsePositives}/{benign.Length} ({fpRate:F1}%)");
        if (missed.Count > 0)
            sb.AppendLine($"     Missed Evasions: {string.Join(", ", missed)}");
        sb.AppendLine($"[2b] TextScoringEngine (10KB): {sw1.Elapsed.TotalMicroseconds / iters:F1} us/op | {(double)(a2 - a1) / iters:F0} B/op");
        sb.AppendLine($"[2c] DualScoringEngine (10KB): {sw2.Elapsed.TotalMicroseconds / iters:F1} us/op | {(double)(a3 - a2) / iters:F0} B/op");
    }

    private static void RunPixelHeuristicsBench(StringBuilder sb)
    {
        var engine = new PixelHeuristicsEngine();
        var cal50 = engine.Calibration.Lookup(50.0);

        // Synthetic 64x64 frames
        byte[] cleanFrame = MakeSolidRgba(20, 80, 210);
        byte[] highSkinFrame = MakeTorsoSkinRgba();
        byte[] roughWoodFrame = MakeRoughWoodRgba();
        byte[] sepiaFrame = MakeSolidRgba(185, 155, 130); // uniform sepia

        // Warmup
        for (int i = 0; i < 50; i++)
        {
            engine.AnalyzeRgba64x64(cleanFrame, in cal50);
            engine.AnalyzeRgba64x64(highSkinFrame, in cal50);
        }

        const int iters = 2000;
        long a1 = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();
        PixelHeuristicVerdict vSkin = default, vClean = default, vWood = default, vSepia = default;
        for (int i = 0; i < iters; i++)
        {
            vSkin = engine.AnalyzeRgba64x64(highSkinFrame, in cal50);
            vClean = engine.AnalyzeRgba64x64(cleanFrame, in cal50);
            vWood = engine.AnalyzeRgba64x64(roughWoodFrame, in cal50);
            vSepia = engine.AnalyzeRgba64x64(sepiaFrame, in cal50);
        }
        sw.Stop();
        long a2 = GC.GetAllocatedBytesForCurrentThread();

        double usPerFrame = sw.Elapsed.TotalMicroseconds / (iters * 4.0);
        double bytesPerFrame = (double)(a2 - a1) / (iters * 4.0);
        sb.AppendLine($"[3] PixelHeuristicsEngine (64x64): {usPerFrame:F2} us/frame | {bytesPerFrame:F0} B/frame | Skin={vSkin.Action}({vSkin.ExposureScore0To100}) Clean={vClean.Action} Wood={vWood.Action} Sepia={vSepia.Action}");
    }

    private static void RunImagePhashBench(StringBuilder sb)
    {
        var rng = new Random(42);
        var known = new HashSet<ulong>(10_000);
        while (known.Count < 10_000)
            known.Add((ulong)rng.NextInt64() | ((ulong)rng.NextInt64() << 32));
        ulong target = known.First() ^ 0x0003UL; // Hamming distance 2
        ulong miss = 0xAAAAAAAAAAAAAAAAUL;

        var phash = new ImagePhashChannel(known);
        byte[] frame = MakeTorsoSkinRgba();

        // Warmup
        for (int i = 0; i < 50; i++)
        {
            phash.ComputePhashFromRgba64x64(frame);
            phash.IsNearMatch(target, 4);
            phash.IsNearMatch(miss, 4);
        }

        const int dctIters = 2000;
        var swDct = Stopwatch.StartNew();
        ulong lastH = 0;
        for (int i = 0; i < dctIters; i++)
            lastH = phash.ComputePhashFromRgba64x64(frame) ?? 0;
        swDct.Stop();

        const int matchIters = 1000;
        var swMatch = Stopwatch.StartNew();
        int hits = 0;
        for (int i = 0; i < matchIters; i++)
        {
            if (phash.IsNearMatch(target, 4)) hits++;
            if (phash.IsNearMatch(miss, 4)) hits++;
        }
        swMatch.Stop();

        sb.AppendLine($"[4] ImagePhashChannel: DCT32x32={swDct.Elapsed.TotalMicroseconds / dctIters:F2} us/hash | IsNearMatch(10k DB)={swMatch.Elapsed.TotalMicroseconds / (matchIters * 2.0):F2} us/lookup | hits={hits}/{matchIters}");
    }

    private static void RunPerceptualHashIndexBench(StringBuilder sb)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"magen-bench-mih-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var store = new ShardedDiskVerdictStore(tempDir, maxDiskBytes: 512 * 1024, shardCount: 4);
            var mih = new PerceptualHashIndex(store);
            var rng = new Random(123);
            ulong[] hashes = new ulong[5000];
            for (int i = 0; i < hashes.Length; i++)
            {
                hashes[i] = ((ulong)(uint)rng.Next() << 32) | (uint)rng.Next();
                mih.Index(hashes[i], ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1));
            }

            ulong query4 = hashes[100] ^ ((1UL << 0) | (1UL << 16) | (1UL << 32) | (1UL << 48)); // 1+1+1+1 split
            for (int i = 0; i < 100; i++) mih.TryFindNearMatch(query4, 80, 4, out _, out _);

            const int iters = 10_000;
            long a1 = GC.GetAllocatedBytesForCurrentThread();
            var sw = Stopwatch.StartNew();
            int found = 0;
            for (int i = 0; i < iters; i++)
                if (mih.TryFindNearMatch(query4, 80, 4, out _, out _)) found++;
            sw.Stop();
            long a2 = GC.GetAllocatedBytesForCurrentThread();

            // Check PolicyEpoch sync bug (HIGH-04)
            store.AdvancePolicyEpoch();
            bool staleStillReturned = mih.TryFindNearMatch(hashes[100], 80, 0, out _, out _);

            sb.AppendLine($"[5] PerceptualHashIndex (5k MIH, Hamming=4 split): {sw.Elapsed.TotalMicroseconds / iters:F3} us/op | {(double)(a2 - a1) / iters:F0} B/op | found={found}/{iters} | PolicyEpochStaleBug={staleStillReturned}");
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    private static void RunUrlPrefixBench(StringBuilder sb)
    {
        var store = new UrlPrefixRuleStore();
        store.AddRule("news.co.il/", ActionDirective.Allow, 80);
        store.AddRule("news.co.il/gossip/", ActionDirective.BlockConnection, 50);
        store.AddRule("example.org/docs/api/", ActionDirective.Allow, 95);

        // Bug check HIGH-03: parent-to-subdomain matching
        bool subMatch = store.TryEvaluate("m.news.co.il", "/gossip/article-123?ref=top", 80, out var subDir);

        for (int i = 0; i < 200; i++)
            store.TryEvaluate("news.co.il", "/gossip/article-123?ref=top", 80, out _);

        const int iters = 20_000;
        long a1 = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++)
            store.TryEvaluate("news.co.il", "/gossip/article-123?ref=top", 80, out _);
        sw.Stop();
        long a2 = GC.GetAllocatedBytesForCurrentThread();

        sb.AppendLine($"[6] UrlPrefixRuleStore: {sw.Elapsed.TotalNanoseconds / iters:F1} ns/op | {(double)(a2 - a1) / iters:F0} B/op | ParentToSubdomainMatch={subMatch}({subDir})");
    }

    private static void RunDiskVerdictStoreBench(StringBuilder sb)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"magen-bench-disk-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var store = new ShardedDiskVerdictStore(tempDir, maxDiskBytes: 2 * 1024 * 1024, shardCount: 8, hotLruCapacity: 256);
            for (ulong k = 1; k <= 500; k++)
                store.Put(VerdictNamespace.AssetHash, k, ActionDirective.Allow, 80, TimeSpan.FromHours(1));

            // Check HIGH-01 bug: WithClockRef(false)
            var e0 = CachedVerdictEntry.Create(123, VerdictNamespace.AssetHash, ActionDirective.Allow, 50, 1, 999999999);
            var eCleared = e0.WithClockRef(false);
            bool clockBug = eCleared.HasClockRef;

            // Warmup & benchmark Bloom miss, RAM Hit, Disk Hit, CRC32C
            for (int i = 0; i < 200; i++)
            {
                store.TryGet(VerdictNamespace.AssetHash, 9999999UL, 50, out _);
                store.TryGet(VerdictNamespace.AssetHash, 500UL, 50, out _);
            }

            const int iters = 20_000;
            long a1 = GC.GetAllocatedBytesForCurrentThread();
            var swMiss = Stopwatch.StartNew();
            for (int i = 0; i < iters; i++)
                store.TryGet(VerdictNamespace.AssetHash, 9999999UL + (ulong)(i & 15), 50, out _);
            swMiss.Stop();
            long a2 = GC.GetAllocatedBytesForCurrentThread();

            var swRam = Stopwatch.StartNew();
            for (int i = 0; i < iters; i++)
                store.TryGet(VerdictNamespace.AssetHash, 500UL, 50, out _);
            swRam.Stop();
            long a3 = GC.GetAllocatedBytesForCurrentThread();

            // Cold disk hit (keys 1..64 were evicted from hot LRU or read from disk after epoch-less clear)
            const int diskIters = 2000;
            long a4 = GC.GetAllocatedBytesForCurrentThread();
            var swDisk = Stopwatch.StartNew();
            for (int i = 0; i < diskIters; i++)
                store.TryGet(VerdictNamespace.AssetHash, (ulong)(1 + (i % 450)), 50, out _);
            swDisk.Stop();
            long a5 = GC.GetAllocatedBytesForCurrentThread();

            // CRC32C throughput
            byte[] crcData = new byte[28];
            var swCrc = Stopwatch.StartNew();
            uint crcSum = 0;
            for (int i = 0; i < 200_000; i++)
                crcSum ^= CachedVerdictEntry.ComputeCrc32C(crcData);
            swCrc.Stop();

            sb.AppendLine($"[7] ShardedDiskVerdictStore: BloomMiss={swMiss.Elapsed.TotalNanoseconds / iters:F1} ns ({(double)(a2 - a1) / iters:F0} B) | RamHit={swRam.Elapsed.TotalNanoseconds / iters:F1} ns ({(double)(a3 - a2) / iters:F0} B) | DiskMix={swDisk.Elapsed.TotalMicroseconds / diskIters:F2} us ({(double)(a5 - a4) / diskIters:F0} B) | CRC32C={swCrc.Elapsed.TotalNanoseconds / 200_000.0:F1} ns | ClockRefBug={clockBug}");
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    private static void RunDomSurgicalBench(StringBuilder sb)
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        var policy = UnifiedPolicySnapshot.Create(80.0);

        // Bug check HIGH-06a: nested div
        string nestedHtml = "<div><div>clean inner block with enough characters to fingerprint cleanly</div><div>blocked inner block with risky content</div></div>";
        string unseen = filter.ExtractUnseenBlocksForScoring(nestedHtml, 80, out _, out _, out var fps);
        bool nestedCapturedAll = unseen.Contains("blocked inner block");

        // Bug check HIGH-06b: multi-url CSS background
        string multiCss = "<div style=\"background-image: url(https://a.test/1.jpg), url(https://b.test/2.jpg); color: red;\">x</div>";
        var cssRes = filter.FilterHtml(multiCss, policy);
        bool multiUrlFixed = !cssRes.Html.Contains("b.test/2.jpg");

        // Realistic 35KB HTML page
        var htmlSb = new StringBuilder(36000);
        htmlSb.Append("<html><body><header><nav>Main navigation menu for news site</nav></header>");
        for (int i = 0; i < 120; i++)
            htmlSb.Append($"<article class=\"card\"><h2>Article {i}</h2><p>Paragraph text for article {i} with details.</p><img src=\"/img/{i}.jpg\" alt=\"pic\"/><div style=\"background-image:url(/bg/{i}.png)\">bg</div></article>");
        htmlSb.Append("</body></html>");
        string html35k = htmlSb.ToString();

        for (int i = 0; i < 20; i++) filter.FilterHtml(html35k, policy);

        const int iters = 300;
        long a1 = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++) filter.FilterHtml(html35k, policy);
        sw.Stop();
        long a2 = GC.GetAllocatedBytesForCurrentThread();

        sb.AppendLine($"[8] DomTreeSurgicalFilter (35KB HTML): {sw.Elapsed.TotalMicroseconds / iters:F1} us/page | {(double)(a2 - a1) / (iters * 1024.0):F2} KB/page | NestedDivOK={nestedCapturedAll} | MultiCssUrlFixed={multiUrlFixed}");
    }

    private static void RunFastVideoBench(StringBuilder sb)
    {
        var scanner = new FastVideoFrameScanner();
        var profile = IntensityProfile.FromIntensity(50.0);
        byte[] frame1 = MakeTorsoSkinRgba();
        byte[] frame2 = MakeSolidRgba(30, 90, 200);

        for (int i = 0; i < 20; i++)
        {
            scanner.ResetStream();
            scanner.ScanRgba64x64Frame(frame1, 0, true, profile);
            scanner.ScanRgba64x64Frame(frame1, 1000, false, profile);
        }

        const int iters = 1000;
        long a1 = GC.GetAllocatedBytesForCurrentThread();
        var swFull = Stopwatch.StartNew();
        for (int i = 0; i < iters; i++)
        {
            scanner.ScanRgba64x64Frame(i % 2 == 0 ? frame1 : frame2, i * 1000L, true, profile);
        }
        swFull.Stop();

        scanner.ResetStream();
        scanner.ScanRgba64x64Frame(frame1, 0, true, profile);
        var swStatic = Stopwatch.StartNew();
        for (int i = 1; i <= iters; i++)
        {
            scanner.ScanRgba64x64Frame(frame1, i * 1000L, false, profile);
        }
        swStatic.Stop();
        long a2 = GC.GetAllocatedBytesForCurrentThread();

        Span<float> block = stackalloc float[64];
        for (int i = 0; i < 64; i++) block[i] = (i * 17) % 255;
        var swDct = Stopwatch.StartNew();
        ulong h = 0;
        for (int i = 0; i < 50_000; i++) h ^= FastVideoFrameScanner.ComputeAcPhash64(block);
        swDct.Stop();

        sb.AppendLine($"[9] FastVideoFrameScanner: SceneCut={swFull.Elapsed.TotalMicroseconds / iters:F2} us/frame | StaticFastPath={swStatic.Elapsed.TotalMicroseconds / iters:F2} us/frame | DCT8x8={swDct.Elapsed.TotalNanoseconds / 50_000.0:F1} ns | {(double)(a2 - a1) / (iters * 2.0):F0} B/frame");
    }

    private static void RunPriorFusionBench(StringBuilder sb)
    {
        double[] intensities = [10, 50, 80, 95];
        var sw = Stopwatch.StartNew();
        int totalOps = 0;
        var summary = new List<string>();
        foreach (var inten in intensities)
        {
            var snap = UnifiedPolicySnapshot.Create(inten);
            int fastAllow = 0, fastBlock = 0, gray = 0;
            for (int s = 0; s < 100; s++)
            {
                double l2 = s < 85 ? 0.02 : (s < 95 ? 0.50 : 0.92);
                double l3 = s < 85 ? 0.02 : (s < 95 ? 0.45 : 0.90);
                double prior = s < 70 ? StageSignalContext.TrustedDomainPrior : (s < 92 ? 0.0 : StageSignalContext.RiskyDomainPrior);
                var ctx = StageSignalContext.FromSnapshot(snap, prior, l2, l3);
                var res = PipelinePriorFusion.FuseLogOdds(in ctx, snap);
                totalOps++;
                if (res.Decision == PriorFusionDecision.FastExitAllow) fastAllow++;
                else if (res.Decision == PriorFusionDecision.FastExitBlock) fastBlock++;
                else gray++;
            }
            summary.Add($"I={inten}:Allow={fastAllow}%/Block={fastBlock}%/Gray={gray}%");
        }
        sw.Stop();
        sb.AppendLine($"[10] PipelinePriorFusion: {sw.Elapsed.TotalNanoseconds / totalOps:F1} ns/op | {string.Join(" | ", summary)}");
    }

    private static byte[] MakeSolidRgba(byte r, byte g, byte b)
    {
        var buf = new byte[64 * 64 * 4];
        for (int i = 0; i < 64 * 64; i++)
        {
            buf[i * 4] = r;
            buf[i * 4 + 1] = g;
            buf[i * 4 + 2] = b;
            buf[i * 4 + 3] = 255;
        }
        return buf;
    }

    private static byte[] MakeTorsoSkinRgba()
    {
        var buf = MakeSolidRgba(30, 50, 120); // blue background
        for (int y = 16; y < 60; y++)
        {
            for (int x = 14; x < 50; x++)
            {
                int off = (y * 64 + x) * 4;
                // Natural skin tone with subtle curvature gradient (passes Laplacian smoothness + non-flat cartoon guard)
                int delta = ((x - 32) * (x - 32) + (y - 38) * (y - 38)) / 40;
                buf[off] = (byte)Math.Clamp(222 - delta, 160, 235);
                buf[off + 1] = (byte)Math.Clamp(172 - delta, 120, 185);
                buf[off + 2] = (byte)Math.Clamp(142 - delta, 100, 155);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }

    private static byte[] MakeRoughWoodRgba()
    {
        var buf = new byte[64 * 64 * 4];
        var rng = new Random(7);
        for (int y = 0; y < 64; y++)
        {
            for (int x = 0; x < 64; x++)
            {
                int off = (y * 64 + x) * 4;
                int grain = ((x + y) % 2 == 0 ? 45 : -45) + rng.Next(-15, 15);
                buf[off] = (byte)Math.Clamp(190 + grain, 0, 255);
                buf[off + 1] = (byte)Math.Clamp(145 + grain, 0, 255);
                buf[off + 2] = (byte)Math.Clamp(115 + grain, 0, 255);
                buf[off + 3] = 255;
            }
        }
        return buf;
    }
}
