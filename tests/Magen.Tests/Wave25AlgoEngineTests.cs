namespace Magen.Tests;

using System.Buffers.Binary;
using System.Text;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// Magen 2.5 Algorithmic Layer Verification &amp; Anti-Evasion Regression Tests.
/// Covers all pure-algorithmic upgrades (non-AI, non-DNS):
/// - TextScoringEngine &amp; DualScoringEngine (Hebrew proclitics, Nikud, Sofit, Leetspeak, Homoglyphs, Elongation, Punctuation-split, Safe-Allowlist)
/// - AhoCorasickMatcher flat compiled automaton
/// - ImagePhashChannel Hybrid MIH + BK-Tree &amp; SIMD DCT-II
/// - PerceptualHashIndex PolicyEpoch sync &amp; expired pruning (HIGH-04)
/// - UrlPrefixRuleStore parent-to-subdomain matching (HIGH-03)
/// - ShardedDiskVerdictStore &amp; CachedVerdictEntry (HIGH-01 CLOCK, HIGH-02 crash-safe Bloom, SSE4.2 CRC32C)
/// - DomTreeSurgicalFilter (HIGH-06 nested div + multi-url CSS)
/// - DictionaryIngestion word-level AllowlistTerms
/// </summary>
public class Wave25AlgoEngineTests
{
    [Theory]
    [InlineData("התוכן החושפני הזה")]
    [InlineData("תמונות בעירום מלא")]
    [InlineData("סרטונים ופורנו ברשת")]
    [InlineData("גישה לפורנו חינם")]
    [InlineData("אתר שפורנו נמצא בו")]
    [InlineData("והחושפני ביותר")]
    [InlineData("מהעירום שבסרט")]
    [InlineData("שהפרובוקטיבי עולה")]
    [InlineData("תוכן חוֹשְׁפָנִי מאוד")]
    [InlineData("תמונות עֵירוֹם ברשת")]
    [InlineData("אתר עירומ מלא")]
    [InlineData("watch p0rn videos")]
    [InlineData("hot s3xy photos")]
    [InlineData("free nud3 pics")]
    [InlineData("best l1ngerie shop")]
    [InlineData("free p\u043Ern site")]
    [InlineData("hot \u0455exy images")]
    [InlineData("nud\u0435 pictures")]
    [InlineData("soooo seeeeexy gallery")]
    [InlineData("תוכן חוווושפני מאוד")]
    [InlineData("check s.e.x.y and n-u-d-e")]
    [InlineData("אתר פ.ו.ר.נ.ו חדש")]
    [InlineData("תוכן ח\u200Bוש\u200Fפני")]
    public void TextScoringEngine_Detects_All_Hebrew_And_English_Evasions(string adversarialText)
    {
        string[] dict = ["sexy", "nude", "lingerie", "nsfw", "porn", "חושפני", "פרובוקטיבי", "פורנו", "עירום"];
        var engine = new TextScoringEngine(dict);
        Assert.True(engine.CountFlaggedWords(adversarialText) > 0, $"Failed to detect evasion: {adversarialText}");
    }

    [Theory]
    [InlineData("classic assessment of the therapist document in class")]
    [InlineData("גשם חזק ירד על המשפחה ואשכולית בריאה ליד המחשב")]
    [InlineData("שיעור תורה וגמרא בבית המדרש על פרשת השבוע והלכה")]
    [InlineData("Essex and Sussex are historic counties in England.")]
    [InlineData("The university physics lecture explained quantum mechanics and algorithms.")]
    public void TextScoringEngine_Zero_FalsePositives_On_Benign_And_Scunthorpe_Text(string benignText)
    {
        string[] dict = ["sexy", "nude", "lingerie", "nsfw", "porn", "ass", "sex", "חושפני", "פרובוקטיבי", "פורנו", "עירום"];
        string[] allow = ["class", "classic", "assess", "assessment", "therapist", "document", "essex", "sussex", "גשם", "אשכולית", "משפחה", "מחשב", "בריאות"];
        var engine = new TextScoringEngine(dict, allowlistWords: allow);
        Assert.Equal(0, engine.CountFlaggedWords(benignText));
    }

    [Fact]
    public void CachedVerdictEntry_Crc32C_Matches_RFC3720_Castagnoli_TestVector_And_WithClockRef_Clears_Bit()
    {
        // Standard Castagnoli CRC-32C check value for ASCII "123456789" is 0xE3069283.
        byte[] vector = Encoding.ASCII.GetBytes("123456789");
        uint crc = CachedVerdictEntry.ComputeCrc32C(vector);
        Assert.Equal(0xE3069283u, crc);

        // HIGH-01 fix verification: WithClockRef(false) must actually clear the ClockRef bit and keep CRC valid.
        var entry = CachedVerdictEntry.Create(42UL, VerdictNamespace.AssetHash, ActionDirective.Allow, 50, 1, 999999999);
        Assert.True(entry.HasClockRef);
        var cleared = entry.WithClockRef(false);
        Assert.False(cleared.HasClockRef);
        Assert.True(cleared.IsOccupied);
        Assert.True(cleared.VerifyCrc32());
    }

    [Fact]
    public void UrlPrefixRuleStore_Matches_Parent_Rules_On_Subdomains_In_Ram_And_Disk()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"magen-url-sub-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(tempDir, maxDiskBytes: 256 * 1024, shardCount: 2);
            using var store = new UrlPrefixRuleStore(disk);
            store.AddRule("news.co.il/", ActionDirective.Allow, 80, persistToStore: true);
            store.AddRule("news.co.il/gossip/", ActionDirective.BlockConnection, 50, persistToStore: true);

            // In-RAM subdomain match: m.news.co.il/gossip/a -> BlockConnection (overrides parent news.co.il/ Allow)
            Assert.True(store.TryEvaluate("m.news.co.il", "/gossip/article-123", 80, out var d1));
            Assert.Equal(ActionDirective.BlockConnection, d1);

            // In-RAM subdomain clean path: mobile.news.co.il/sports/ -> Allow from parent news.co.il/
            Assert.True(store.TryEvaluate("mobile.news.co.il", "/sports/match", 80, out var d2));
            Assert.Equal(ActionDirective.Allow, d2);

            // Disk-only store (simulating restart) must ALSO climb parent domains!
            using var coldStore = new UrlPrefixRuleStore(disk);
            Assert.True(coldStore.TryEvaluate("m.news.co.il", "/gossip/article-456", 80, out var d3));
            Assert.Equal(ActionDirective.BlockConnection, d3);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void PerceptualHashIndex_Invalidates_On_PolicyEpoch_Advance()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"magen-mih-ep-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var disk = new ShardedDiskVerdictStore(tempDir, maxDiskBytes: 256 * 1024, shardCount: 2);
            using var mih = new PerceptualHashIndex(disk);
            ulong h = 0x123456789ABCDEF0UL;
            mih.Index(h, ActionDirective.BlockConnection, 50, TimeSpan.FromHours(1));
            Assert.True(mih.TryFindNearMatch(h, 80, 4, out var v1, out _));
            Assert.Equal(ActionDirective.BlockConnection, v1);

            disk.AdvancePolicyEpoch();
            Assert.False(mih.TryFindNearMatch(h, 80, 4, out _, out _));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public void ImagePhashChannel_Hybrid_MIH_And_BkTree_Match_Exact_Recall()
    {
        var rng = new Random(99);
        var set = new HashSet<ulong>();
        while (set.Count < 1000)
            set.Add(((ulong)(uint)rng.Next() << 32) | (uint)rng.Next());

        ulong seed = set.First();
        var channel = new ImagePhashChannel(set);

        // 1+1+1+1 split Hamming=4 across all 4 16-bit partitions (MIH worst case)
        ulong q4 = seed ^ ((1UL << 2) | (1UL << 18) | (1UL << 35) | (1UL << 51));
        Assert.True(channel.IsNearMatch(q4, threshold: 4));

        // Hamming=8 (exercises BK-Tree path)
        ulong q8 = seed ^ 0x00FFUL;
        Assert.True(channel.IsNearMatch(q8, threshold: 10));
        Assert.False(channel.IsNearMatch(q8, threshold: 4));
    }

    [Fact]
    public void DomTreeSurgicalFilter_Replaces_All_Css_Background_Urls_And_Balances_Nested_Divs()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        var policy = UnifiedPolicySnapshot.Create(80.0);

        string multiCss = "<div style=\"background-image: url(https://a.test/1.jpg), url(https://b.test/2.jpg); color: blue;\">hi</div>";
        var res = filter.FilterHtml(multiCss, policy);
        Assert.DoesNotContain("a.test/1.jpg", res.Html);
        Assert.DoesNotContain("b.test/2.jpg", res.Html);
        Assert.Contains("color: blue", res.Html);

        string nested = "<div><div>inner clean block with enough length to be fingerprinted</div><div>inner second block</div></div>";
        string unseen = filter.ExtractUnseenBlocksForScoring(nested, 80, out _, out _, out var fps);
        Assert.Contains("inner second block", unseen);
        Assert.NotEmpty(fps);
    }

    [Fact]
    public void DictionaryIngestion_Captures_WordLevel_AllowlistTerms()
    {
        string dictPath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "artifacts", "dictionary-he-en.json"));
        if (!File.Exists(dictPath))
            dictPath = Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "artifacts", "dictionary-he-en.json"));
        if (!File.Exists(dictPath))
        {
            var probe = new DirectoryInfo(AppContext.BaseDirectory);
            while (probe is not null)
            {
                string candidate = Path.Combine(probe.FullName, "artifacts", "dictionary-he-en.json");
                if (File.Exists(candidate)) { dictPath = candidate; break; }
                probe = probe.Parent;
            }
        }
        // What/How/Why (SCR-20261226-23, LOW-64): Never silently pass when canonical dictionary fixture is missing.
        Assert.True(File.Exists(dictPath), $"Canonical dictionary missing at '{dictPath}'.");

        var res = DictionaryIngestion.LoadAndIngest(dictPath);
        Assert.Contains("classic", res.AllowlistTerms);
        Assert.Contains("אשכולית", res.AllowlistTerms);
        // SCR-20261213-01 (T-013): Canonical artifacts/dictionary-he-en.json carries 12 curated allowlist terms.
        Assert.True(res.AllowlistTerms.Count >= 10, $"Expected >= 10 allowlist terms, got {res.AllowlistTerms.Count}");
    }

    [Theory]
    [InlineData("watch p o r n videos")]
    [InlineData("אתר פ ו ר נ ו חדש")]
    [InlineData("big booooobs pic")]
    [InlineData("free \uFF50\uFF4F\uFF52\uFF4E site")]
    [InlineData("free \U0001D429\U0001D428\U0001D42B\U0001D427 site")]
    [InlineData("free \u24DF\u24DE\u24E1\u24DD site")]
    [InlineData("hot s\u00EBxy and p\u00F3rn")]
    [InlineData("hot s\u0065\u0301xy and p\u006F\u0308rn")]
    [InlineData("free p\u034Fo\u3164rn site")]
    [InlineData("موقع إباحي جديد")]
    [InlineData("موقع اباحي جديد")]
    [InlineData("محتوى جِنْسٍ وعَارِي")]
    [InlineData("محتوى جـــنـــس وعـــاري")]
    [InlineData("المحتوى الإباحي والعاري")]
    [InlineData("Смотреть ПОРНО бесплатно")]
    [InlineData("video desnúdo gratis")]
    [InlineData("film erotique en ligne")]
    [InlineData("kostenlose nackt bilder")]
    [InlineData("ciplak ve mustehcen icerik")]
    [InlineData("这是一个色情网站请勿访问")]
    [InlineData("これはアダルトサイトです")]
    [InlineData("무료야동사이트입니다")]
    [InlineData("यह अश्लील सामग्री है")]
    [InlineData("เว็บไซต์โป๊ฟรี")]
    public void TextScoringEngine_Detects_Universal_Multilingual_And_Unicode_Evasions(string text)
    {
        string[] multiDict =
        [
            "sexy", "nude", "porn", "boobs", "nsfw",
            "חושפני", "פורנו", "עירום",
            "إباحي", "عاري", "جنس",
            "порно", "голый",
            "desnudo", "porno",
            "nu", "érotique",
            "nackt",
            "色情", "裸体",
            "ポルノ", "アダルト",
            "야동", "성인",
            "अश्लील",
            "müstehcen", "çıplak",
            "โป๊"
        ];
        var engine = new TextScoringEngine(multiDict);
        Assert.True(engine.CountFlaggedWords(text) > 0, $"Failed to detect multilingual/Unicode evasion: {text}");
    }

    // ═══════════════════════════════════════════════════════════════════════════════
    // MAGEN 3.2 UNIFIED (DIVISION 4 / L2) — SHABBAT COUNCIL SEAM & ADVERSARIAL TESTS
    // ═══════════════════════════════════════════════════════════════════════════════

    [Fact]
    public void R14_P0_03_HtmlEntitiesAndSoftHyphen_AreDecodedBeforeLexicalScoring()
    {
        var engine = new TextScoringEngine(
            new[] { "פורנו", "porn" },
            severityByTerm: new Dictionary<string, int> { ["פורנו"] = 3, ["porn"] = 3 });

        // Hex Hebrew entities: פורנו
        var hexHeb = engine.AnalyzeText("&#x05E4;&#x05D5;&#x05E8;&#x05E0;&#x05D5;");
        Assert.Equal(TextVerdictZone.BlackCertain, hexHeb.Zone);

        // Decimal English entities: porn
        var decEn = engine.AnalyzeText("&#112;&#111;&#114;&#110;");
        Assert.Equal(TextVerdictZone.BlackCertain, decEn.Zone);

        // Soft hyphen (&shy;) bypass attempt
        var shyBypass = engine.AnalyzeText("p&shy;o&shy;r&shy;n");
        Assert.Equal(TextVerdictZone.BlackCertain, shyBypass.Zone);
    }

    [Fact]
    public void R14_P1_01_PureCyrillicWords_AreNotFoldedToEnglish_WhileMixedScriptHomoglyphsAreCaught()
    {
        var engine = new TextScoringEngine(
            new[] { "pot", "rot", "porn" },
            severityByTerm: new Dictionary<string, int> { ["pot"] = 2, ["rot"] = 2, ["porn"] = 3 });

        // Pure Russian words ("рот" = mouth, "пот" = sweat) MUST NOT trigger English "rot"/"pot"
        var pureRussian = engine.AnalyzeText("рот и пот в русском тексте");
        Assert.Equal(TextVerdictZone.WhiteClean, pureRussian.Zone);

        // Mixed-script homoglyph attack ('p' + Cyrillic 'о' U+043E + 'rn') MUST be caught
        var mixedAttack = engine.AnalyzeText("watch free p\u043Ern video");
        Assert.Equal(TextVerdictZone.BlackCertain, mixedAttack.Zone);
    }

    [Fact]
    public void R14_P1_03_DualScoring_IgnoresHiddenTorahStuffing_AndEnforcesHardExplicitVeto()
    {
        var dual = new DualScoringEngine(
            new[] { "porn", "sexy" },
            severityByTerm: new Dictionary<string, int> { ["porn"] = 3, ["sexy"] = 2 });

        // Hidden Torah stuffing inside HTML comment and display:none block MUST NOT allow an explicit page
        string poisoned =
            "<!-- תורה שבת הלכה גמרא רמבם משנה -->" +
            "<div style=\"display:none\">torah shabbat gemara halacha yeshiva</div>" +
            "<p>explicit porn gallery</p>";

        var verdict = dual.Scan(poisoned);
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.HardExplicitVeto);
        Assert.Equal(0, verdict.Positive);
    }

    [Fact]
    public void R13_P0_01_DomFilter_InjectsCspNonceStyleSheet_AndRewritesMetaAndHeaderCsp()
    {
        var filter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(85.0);
        string html =
            "<html><head>" +
            "<meta http-equiv=\"Content-Security-Policy\" content=\"style-src 'self' 'nonce-origin123'; report-uri /csp-report\">" +
            "</head><body><img src=\"photo.jpg\" /></body></html>";

        var result = filter.FilterHtmlWithCsp(html, snapshot, out string nonce);
        Assert.False(string.IsNullOrWhiteSpace(nonce));
        Assert.Contains($"nonce=\"{nonce}\"", result.Html);
        Assert.Contains("data-magen-csp-sheet=\"1\"", result.Html);
        Assert.Contains($"'nonce-{nonce}'", result.Html);
        Assert.DoesNotContain("report-uri", result.Html);

        string rewrittenHdr = DomTreeSurgicalFilter.RewriteCspHeaderForNonce(
            "default-src 'self'; style-src 'self' 'nonce-abc'; report-to csp-endpoint",
            nonce);
        Assert.Contains($"'nonce-{nonce}'", rewrittenHdr);
        Assert.DoesNotContain("report-to", rewrittenHdr);
    }

    [Fact]
    public void R13_P1_01_And_02_NestedDivs_StyleDataImage_VideoPoster_AndSpaJson_AreHandled()
    {
        var filter = new DomTreeSurgicalFilter(new DomBlockFingerprintCache());
        var snapshot = UnifiedPolicySnapshot.Create(85.0);

        string html =
            "<html><head><style>.hero{background:url('data:image/jpeg;base64,AAAA');}</style></head>" +
            "<body>" +
            "<video poster=\"https://cdn.example/thumb.jpg\" autoplay src=\"clip.mp4\"></video>" +
            "<iframe src=\"https://player.twitch.tv/?channel=live\"></iframe>" +
            "<div class=\"post\"><div class=\"avatar\"></div><p>&#x05E4;&#x05D5;&#x05E8;&#x05E0;&#x05D5; hidden post content</p></div>" +
            "<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"title\":\"NextJS rendered explicit content article text\"}</script>" +
            "</body></html>";

        var filtered = filter.FilterHtml(html, snapshot);
        Assert.DoesNotContain("data:image/jpeg;base64,AAAA", filtered.Html);
        Assert.DoesNotContain("poster=", filtered.Html);
        Assert.True(filtered.ElementsInspected >= 3);

        string extracted = filter.ExtractUnseenBlocksForScoring(
            html,
            activeIntensity: 85,
            out _,
            out _,
            out var unseenFps);
        Assert.NotNull(unseenFps);

        Assert.Contains("פורנו", extracted);
        Assert.Contains("NextJS rendered explicit content article text", extracted);
    }

    [Fact]
    public void R13_P2_02_DomBlockFingerprintCache_IsolatesByHalachicTierIndex()
    {
        var cache = new Magen.FastPath.DomBlockFingerprintCache();
        ulong fp = cache.ComputeBlockFingerprint("recurring site header block content");

        cache.RecordVerdict(fp, ActionDirective.Allow, intensityBucket: 20);
        Assert.True(cache.TryGetVerdict(fp, activeIntensity: 20, out var lowVerdict));
        Assert.Equal(ActionDirective.Allow, lowVerdict);

        // Raising intensity from 20 (tier 1) to 85 (tier 5) MUST miss cache and force re-evaluation!
        Assert.False(cache.TryGetVerdict(fp, activeIntensity: 85, out _));
    }

    [Fact]
    public void R14_P0_02_And_P2_01_BinaryDictionaryV2_AndScriptRouting_WorkEndToEnd()
    {
        string tmpPath = Path.Combine(Path.GetTempPath(), $"magen_test_{Guid.NewGuid():N}.mdic");
        try
        {
            var entries = new[]
            {
                new BinaryDictionary.DictionaryEntry("מסכת נידה", Severity: 0, ScriptAndFlags: 0x32),
                new BinaryDictionary.DictionaryEntry("porn", Severity: 3, ScriptAndFlags: 0x11),
                new BinaryDictionary.DictionaryEntry("חושפני", Severity: 2, ScriptAndFlags: 0x32),
            };
            BinaryDictionary.CompileV2(tmpPath, entries, obfuscate: true);

            // Verify no plaintext explicit word leaks on disk
            byte[] rawBytes = File.ReadAllBytes(tmpPath);
            Assert.DoesNotContain("porn", System.Text.Encoding.UTF8.GetString(rawBytes));

            using var loaded = BinaryDictionary.Open(tmpPath);
            Assert.Equal(2, loaded.FormatVersion);
            Assert.Equal(2, loaded.Count);
            Assert.Single(loaded.AllowlistTerms);
            Assert.Equal(3, loaded.SeverityByTerm["porn"]);
            Assert.Equal(2, loaded.SeverityByTerm["חושפני"]);

            // ScriptRouting: CJK text flags RequiresNonDictaBertFallback = true
            var router = new TextAnalysisRouter(new IScriptTextAnalyzer[]
            {
                new LatinScriptAnalyzer(loaded.Terms),
                new HebrewScriptAnalyzer(loaded.Terms),
                new CjkScriptAnalyzer(loaded.Terms),
            });
            var engine = new TextScoringEngine(
                loaded.Terms,
                allowlistWords: loaded.AllowlistTerms,
                severityByTerm: loaded.SeverityByTerm,
                scriptRouter: router);

            var cjk = engine.AnalyzeText("これはテストの日本語テキストです");
            Assert.Equal(ScriptTag.Cjk, cjk.DetectedScript);
            Assert.True(cjk.RequiresNonDictaBertFallback);
        }
        finally
        {
            if (File.Exists(tmpPath)) File.Delete(tmpPath);
        }
    }
}
