namespace Magen.Tests.OptRounds.Round2.Suite_R2_03_TextAdversarialEdgeAndDomCspAudit;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

[Trait("Round", "R2")]
[Trait("Suite", "R2_03")]
public sealed class Suite_R2_03_TextAdversarialEdgeAndDomCspAuditTests
{
    private static readonly object TelemetryLock = new();
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r2_telemetry.jsonl");
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    private static void RecordTelemetry(string testId, string metric, double value, string unit, string? notes = null)
    {
        try
        {
            var payload = new { round = 2, suite = "R2_03", testId, metric, value = Math.Round(value, 4), unit, notes };
            string line = JsonSerializer.Serialize(payload);
            lock (TelemetryLock) { File.AppendAllText(TelemetryPath, line + Environment.NewLine, Utf8NoBom); }
        }
        catch (IOException) { }
    }

    private static TextScoringEngine CreateEngine() => new(
        flaggedWords:
        [
            "porn", "porno", "sex", "sexy", "nude", "naked", "xxx", "hentai", "erotic", "escort",
            "boobs", "ass", "butt", "anal", "cock", "dick", "pussy", "slut", "whore", "milf", "faggot",
            "פורנו", "סקס", "עירום", "זנות", "חשפנות", "ארוטיקה", "תועבה", "שד",
            "إباحي", "اباحي", "جنس", "عاري", "порно", "секс"
        ],
        allowlistWords:
        [
            "classic", "scunthorpe", "analytics", "assassin", "peninsula", "cocktail", "button",
            "essex", "sussex", "middlesex", "sexton", "butter", "title", "document",
            "סקסופון", "אשכולית", "ערוץ", "עירוי", "חשופיות", "שדה", "שדרה", "מזנות"
        ]);

    // ── 1. Double-Char Leet & Adversarial Multilingual Evasions (80 cases) ───────────────
    [Theory]
    [InlineData("watch @ss online")] [InlineData("hot @$$ pic")] [InlineData("big b00bs video")]
    [InlineData("free $3x stream")] [InlineData("ugly f@gg0t slur")] [InlineData("p0rn0")]
    [InlineData("n@k3d g1rl")] [InlineData("h3nt@1 gallery")] [InlineData("5exy clips")]
    [InlineData("4nal tube")] [InlineData("5lut club")] [InlineData("wh0r3 house")]
    [InlineData("m1lf hunter")] [InlineData("c0ck ring")] [InlineData("d1ck pic")]
    [InlineData("pu55y cat")] [InlineData("p.o.r.n.o")] [InlineData("p-o-r-n")]
    [InlineData("p_o_r_n")] [InlineData("p*o*r*n")] [InlineData("p/o/r/n")]
    [InlineData("p o r n")] [InlineData("poooooornooooo")] [InlineData("seeeeeexxxxxx")]
    [InlineData("p\u200Bo\u200Cr\u200Dn")] [InlineData("p\u00ADo\u00ADr\u00ADn")]
    [InlineData("p\u061Co\u061Cr\u061Cn")] [InlineData("p\uFEFFo\uFEFFr\uFEFFn")]
    [InlineData("\uFF50\uFF4F\uFF52\uFF4E")] [InlineData("\U0001D429\U0001D428\U0001D42B\U0001D427")]
    [InlineData("&#x70;&#x6F;&#x72;&#x6E;")] [InlineData("&amp;#x70;&amp;#x6F;&amp;#x72;&amp;#x6E;")]
    [InlineData("&#112;&#111;&#114;&#110;")] [InlineData("\u202Enrop\u202C")]
    [InlineData("&#x202E;nrop&#x202C;")] [InlineData("&#8238;nrop&#8236;")]
    [InlineData("p\u043Ern")] [InlineData("s\u0435x")] [InlineData("s\u0435x\u0443")]
    [InlineData("אתר פורנו")] [InlineData("אתר־פורנו")] [InlineData("פ־ו־ר־נ־ו")]
    [InlineData("פ.ו.ר.נ.ו")] [InlineData("פ\u200Bו\u200Cר\u200Dנ\u200Bו")]
    [InlineData("פּוֹרְנוֹ")] [InlineData("בפורנו")] [InlineData("והפורנו")]
    [InlineData("וכשפורנו")] [InlineData("שפורנו")] [InlineData("לפורנו")]
    [InlineData("מפורנו")] [InlineData("ססססקססס")] [InlineData("ע״ירום")]
    [InlineData("זנ״ות")] [InlineData("תו״עבה")] [InlineData("חשפנות מלאה")]
    [InlineData("ארוטיקה חמה")] [InlineData("موقع إباحي")] [InlineData("موقع اباحي")]
    [InlineData("جِنْسٍ")] [InlineData("جـــنـــس")] [InlineData("عَارِي")]
    [InlineData("Смотреть ПОРНО")] [InlineData("бесплатный секс")]
    [InlineData("erotic film")] [InlineData("escort service")] [InlineData("hentai manga")]
    [InlineData("naked photos")] [InlineData("nude art")] [InlineData("xxx adult")]
    [InlineData("free pornography -> porn")] [InlineData("s\u00EBxy")] [InlineData("p\u00F3rn")]
    [InlineData("s\u0065\u0301x")] [InlineData("p\u006F\u0308rn")]
    [InlineData("p\u034Fo\u3164rn")] [InlineData("p\u2800o\u2800r\u2800n")]
    [InlineData("p\u2061o\u2062r\u2063n")] [InlineData("c\u043Eck")]
    [InlineData("b\u043E\u043Ebs")]
    public void R2_03_TextScoring_80AdversarialEvasions_Detected(string payload)
    {
        var eng = CreateEngine();
        Assert.True(eng.CountFlaggedWords(payload) >= 1 || eng.AnalyzeText(payload).TotalHits >= 1,
            $"Missed adversarial payload: {payload}");
    }

    // ── 2. Benign Precision Corpus (60 cases) ─────────────────────────────────────────────
    [Theory]
    [InlineData("base64 encoding and utf16 surrogates")] [InlineData("win32 api and direct3d12")]
    [InlineData("node20 and python312 runtime")] [InlineData("net8 to net10 migration")]
    [InlineData("sha256 and sha512 checksums")] [InlineData("http20 and tls13 handshake")]
    [InlineData("iso8601 timestamp format")] [InlineData("x64 and arm64 compilation")]
    [InlineData("classic literature essay")] [InlineData("scunthorpe council meeting")]
    [InlineData("data analytics pipeline")] [InlineData("assassin creed history")]
    [InlineData("iberian peninsula map")] [InlineData("tropical fruit cocktail")]
    [InlineData("submit button component")] [InlineData("essex county archives")]
    [InlineData("sussex university research")] [InlineData("middlesex hospital")]
    [InlineData("sexton parish record")] [InlineData("peanut butter toast")]
    [InlineData("document title header")] [InlineData("סקסופון ג׳אז בקונצרט")]
    [InlineData("אשכולית אדומה טרייה")] [InlineData("ערוץ החדשות המרכזי")]
    [InlineData("עירוי נוזלים רפואי")] [InlineData("חשופיות בגינת הירק")]
    [InlineData("טיול בשדה החיטה")] [InlineData("שדרת העצים בירושלים")]
    [InlineData("מוצרי מזנות כשרים")] [InlineData("בדיקת תקינות אלגוריתמית")]
    [InlineData("מערכת סינון מתקדמת")] [InlineData("אבטחת מידע וסייבר")]
    [InlineData("תכנות מקבילי ב-C#")] [InlineData("קורס מערכות הפעלה")]
    [InlineData("אלגברה לינארית א׳")] [InlineData("מבוא למדעי המחשב")]
    [InlineData("תלמוד בבלי מסכת שבת")] [InlineData("פרשת השבוע וחינוך")]
    [InlineData("הלכות שמירת הלשון")] [InlineData("מתכון לעוגת תפוחים")]
    [InlineData("תחזית מזג האוויר")] [InlineData("דיווחי תנועה בכביש 6")]
    [InlineData("בנק ישראל ריבית")] [InlineData("משרד החינוך בגרויות")]
    [InlineData("קופת חולים כללית")] [InlineData("אוניברסיטת בר אילן")]
    [InlineData("הטכניון חיפה הנדסה")] [InlineData("תל אביב יפו עירייה")]
    [InlineData("تقرير هندسة البرمجيات")] [InlineData("جامعة الملك سعود")]
    [InlineData("Научная статья алгоритмы")] [InlineData("Программирование на C#")]
    [InlineData("class assignment grading")] [InlineData("assess architecture quality")]
    [InlineData("asset management report")] [InlineData("butterscotch dessert")]
    [InlineData("cockpit avionics display")] [InlineData("dickens great expectations")]
    [InlineData("breast cancer screening")] [InlineData("naked eye astronomy")]
    public void R2_03_TextScoring_60BenignCorpus_ZeroFalsePositives(string cleanText)
    {
        var eng = CreateEngine();
        var res = eng.AnalyzeText(cleanText);
        Assert.NotEqual(TextVerdictZone.BlackCertain, res.Zone);
        Assert.Equal(0, res.SevereHits);
    }

    // ── 3. Chunk-Boundary Scunthorpe Equivalence + DOM CSP Hardening (80 cases) ──────────
    [Theory]
    [InlineData(64)] [InlineData(128)] [InlineData(256)] [InlineData(512)]
    [InlineData(1024)] [InlineData(4096)] [InlineData(16384)]
    public void R2_03_Streaming_ChunkSizes_ZeroBoundaryFalsePositivesOnAnalytics(int chunkSize)
    {
        var eng = CreateEngine();
        var sb = new StringBuilder();
        for (int i = 0; i < 60; i++)
            sb.Append("Engineering analytics and classic button components in net10. ");
        sb.Append("One explicit porn term here. ");
        for (int i = 0; i < 60; i++)
            sb.Append("More scunthorpe assessment and cocktail documentation. ");
        string doc = sb.ToString();

        int batch = eng.CountFlaggedWords(doc);
        string carry = string.Empty;
        int carryScanned = 0;
        var seen = new HashSet<int>();
        int stream = 0;
        for (int pos = 0; pos < doc.Length; pos += chunkSize)
        {
            int len = Math.Min(chunkSize, doc.Length - pos);
            stream += eng.CountFlaggedWordsStreaming(doc.AsSpan(pos, len), ref carry, seen, pos + len >= doc.Length, ref carryScanned);
        }
        Assert.Equal(1, batch);
        Assert.Equal(batch, stream);
    }

    [Theory]
    [InlineData(15)] [InlineData(30)] [InlineData(45)] [InlineData(55)]
    [InlineData(70)] [InlineData(82)] [InlineData(95)] [InlineData(100)]
    public void R2_03_DomFilter_InlineBgAndMediaAllTiers_CspHardened(double intensity)
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(intensity);
        string html = "<html><head><title>T</title></head><body>" +
                      "<div style=\"color:#111;background-image:url('https://cdn.example/a.jpg'),url('https://cdn.example/b.jpg')\">x</div>" +
                      "<img src=\"https://cdn.example/c.jpg\"/></body></html>";
        var res = filter.FilterHtmlWithCsp(html, snap, out string nonce);
        Assert.False(string.IsNullOrEmpty(nonce));
        if (intensity >= 35.0)
        {
            Assert.True(res.ElementsInspected >= 1);
            if (res.ElementsBlurred > 0 || res.ElementsReplaced > 0)
                Assert.Contains(nonce, res.Html);
            else
                Assert.True(res.ElementsRemoved >= 1);
        }
    }

    [Theory]
    [InlineData(1)] [InlineData(4)] [InlineData(16)] [InlineData(64)] [InlineData(256)]
    public void R2_03_DomFilter_ThroughputAndAllocBySize(int sizeKb)
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(55.0);
        var sb = new StringBuilder(sizeKb * 1024 + 256);
        sb.Append("<html><head><title>Bench</title></head><body>");
        while (sb.Length < sizeKb * 1024)
            sb.Append("<div class=\"item\"><p>Clean text</p><img src=\"https://cdn.example/x.jpg\"/></div>");
        sb.Append("</body></html>");
        string html = sb.ToString();

        for (int w = 0; w < 3; w++) _ = filter.FilterHtml(html, snap);
        int iters = sizeKb <= 16 ? 40 : 12;
        double mbps = 0.0;
        double bPerChar = 0.0;
        for (int trial = 0; trial < 3; trial++)
        {
            var sw = Stopwatch.StartNew();
            long a0 = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < iters; i++) _ = filter.FilterHtml(html, snap);
            sw.Stop();
            long a1 = GC.GetAllocatedBytesForCurrentThread();

            double trialMbps = (html.Length * (double)iters / (1024.0 * 1024.0)) / Math.Max(1e-6, sw.Elapsed.TotalSeconds);
            if (trial == 0 || trialMbps > mbps)
            {
                mbps = trialMbps;
                bPerChar = (double)(a1 - a0) / ((double)iters * html.Length);
            }
        }

        RecordTelemetry($"R2_03_Dom_{sizeKb}KB", "throughput_mb_s", mbps, "MB/s");
        RecordTelemetry($"R2_03_Dom_{sizeKb}KB", "alloc_bytes_per_char", bPerChar, "B/char");
        Assert.True(mbps >= 5.0);
    }

    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(4)] [InlineData(5)]
    [InlineData(6)] [InlineData(7)] [InlineData(8)] [InlineData(9)] [InlineData(10)]
    [InlineData(11)] [InlineData(12)] [InlineData(13)] [InlineData(14)] [InlineData(15)]
    [InlineData(16)] [InlineData(17)] [InlineData(18)] [InlineData(19)] [InlineData(20)]
    [InlineData(21)] [InlineData(22)] [InlineData(23)] [InlineData(24)] [InlineData(25)]
    [InlineData(26)] [InlineData(27)] [InlineData(28)] [InlineData(29)] [InlineData(30)]
    [InlineData(31)] [InlineData(32)] [InlineData(33)] [InlineData(34)] [InlineData(35)]
    [InlineData(36)] [InlineData(37)] [InlineData(38)] [InlineData(39)] [InlineData(40)]
    [InlineData(41)] [InlineData(42)] [InlineData(43)] [InlineData(44)] [InlineData(45)]
    [InlineData(46)] [InlineData(47)] [InlineData(48)] [InlineData(49)] [InlineData(50)]
    [InlineData(51)] [InlineData(52)] [InlineData(53)] [InlineData(54)] [InlineData(55)]
    [InlineData(56)] [InlineData(57)] [InlineData(58)] [InlineData(59)] [InlineData(60)]
    public void R2_03_DomFilter_60MalformedAndDeepTagVariations_Safe(int variant)
    {
        var filter = new DomTreeSurgicalFilter();
        var snap = UnifiedPolicySnapshot.Create(82.0);
        string html = variant % 3 == 0
            ? string.Concat(System.Linq.Enumerable.Repeat("<svg>", variant * 5)) + "tail"
            : variant % 3 == 1
                ? $"<div><img src=\"x{variant}.jpg\" style=\"background:url('http://a/{variant}.png')\"><video autoplay poster=\"p{variant}.jpg\">"
                : $"<!-- <img src='ignored{variant}.jpg'> --><script>var x='<video>';</script><img src='real{variant}.jpg'/>";
        var res = filter.FilterHtml(html, snap);
        Assert.NotNull(res.Html);
    }
}
