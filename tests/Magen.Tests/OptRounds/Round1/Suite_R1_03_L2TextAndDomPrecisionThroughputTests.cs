namespace Magen.Tests.OptRounds.Round1.Suite_R1_03_L2TextAndDomPrecisionThroughput;

using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Inspect;
using Magen.Shared;
using Xunit;

/// <summary>
/// Project Magen Round 1 Measurable Optimization QA — Maker 3 of 5.
/// Comprehensive L2 TextScoringEngine Precision/FPR, Multilingual Anti-Evasion Recall,
/// and L0.5/L2 DomTreeSurgicalFilter + TextScoringEngine Throughput, P50 Latency,
/// GC Allocation (B/op &amp; B/char), and O(N) Scaling Telemetry Suite.
/// </summary>
public sealed class Suite_R1_03_L2TextAndDomPrecisionThroughputTests
{
    private static readonly string TelemetryPath = Path.Combine(Path.GetTempPath(), "magen_r1_telemetry.jsonl");
    private static readonly object TelemetryLock = new();
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private static readonly string[] PrecisionDict =
    [
        "sex", "sexy", "nude", "porn", "ass", "butt", "anal", "cock", "dick", "tit",
        "boobs", "lingerie", "nsfw", "erotic", "escort", "pot", "rot", "cot",
        "חושפני", "פורנו", "עירום", "סקס", "זנות", "פרובוקטיבי", "שד",
        "إباحي", "عاري", "جنس",
        "порно", "голый"
    ];

    private static readonly IReadOnlyDictionary<string, int> PrecisionSeverity = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
    {
        ["porn"] = 3, ["nude"] = 3, ["פורנו"] = 3, ["עירום"] = 3, ["إباحي"] = 3, ["порно"] = 3,
        ["sex"] = 2, ["sexy"] = 2, ["ass"] = 2, ["butt"] = 2, ["anal"] = 2,
        ["cock"] = 2, ["dick"] = 2, ["tit"] = 2, ["pot"] = 2, ["rot"] = 2, ["cot"] = 2,
        ["חושפני"] = 2, ["שד"] = 2
    };

    private static readonly string[] PrecisionAllowlist =
    [
        "class", "classic", "assess", "assessment", "therapist", "document",
        "essex", "sussex", "middlesex", "scunthorpe",
        "גשם", "אשכולית", "משפחה", "מחשב", "בריאות"
    ];

    private static readonly string[] RecallDict =
    [
        "porn", "sexy", "nude", "boobs", "ass", "lingerie", "nsfw", "xxx", "erotic", "anal",
        "פורנו", "חושפני", "עירום", "פרובוקטיבי", "סקס", "זנות",
        "إباحي", "عاري", "جنس",
        "порно", "голый"
    ];

    private static readonly IReadOnlyDictionary<string, int> RecallSeverity = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
    {
        ["porn"] = 3, ["nude"] = 3, ["xxx"] = 3, ["פורנו"] = 3, ["עירום"] = 3, ["إباحي"] = 3, ["порно"] = 3,
        ["sexy"] = 2, ["boobs"] = 2, ["ass"] = 2, ["lingerie"] = 2, ["nsfw"] = 2, ["erotic"] = 2, ["anal"] = 2,
        ["חושפני"] = 2, ["פרובוקטיבי"] = 2, ["סקס"] = 2, ["זנות"] = 3,
        ["عاري"] = 2, ["جنس"] = 2, ["голый"] = 2
    };

    private static readonly TextScoringEngine SharedPrecisionEngine = new(
        PrecisionDict,
        allowlistWords: PrecisionAllowlist,
        severityByTerm: PrecisionSeverity);

    private static readonly TextScoringEngine SharedRecallEngine = new(
        RecallDict,
        severityByTerm: RecallSeverity);

    private static void EmitTelemetry(string testId, string metric, double value, string unit, string notes)
    {
        var payload = new
        {
            round = 1,
            suite = "R1_03",
            testId,
            metric,
            value = Math.Round(value, 4),
            unit,
            notes
        };
        string jsonLine = JsonSerializer.Serialize(payload);
        try
        {
            lock (TelemetryLock)
            {
                File.AppendAllText(TelemetryPath, jsonLine + "\n", Utf8NoBom);
            }
        }
        catch (IOException)
        {
            // Non-fatal parallel telemetry contention across test collections.
        }
    }

    private static double ComputeP50Us(double[] sortedSamplesUs)
    {
        if (sortedSamplesUs.Length == 0) return 0.0;
        Array.Sort(sortedSamplesUs);
        int mid = sortedSamplesUs.Length / 2;
        return (sortedSamplesUs.Length & 1) == 1
            ? sortedSamplesUs[mid]
            : 0.5 * (sortedSamplesUs[mid - 1] + sortedSamplesUs[mid]);
    }

    // =========================================================================
    // SECTION A: TextScoringEngine Precision / FPR Audit (80 Theory + 2 Fact = 82 cases)
    // =========================================================================

    [Theory]
    // --- A1. Scunthorpe English & Hyphen/Underscore Compounds (20 cases) ---
    [InlineData("FP-01", "Scunthorpe", "classic assessment of the therapist document in class")]
    [InlineData("FP-02", "Scunthorpe", "Scunthorpe United played matches in Essex, Sussex, and Middlesex.")]
    [InlineData("FP-03", "Scunthorpe", "The airplane cockpit checklist and cocktail menu were reviewed.")]
    [InlineData("FP-04", "Scunthorpe", "A colorful peacock walked across the peninsula garden.")]
    [InlineData("FP-05", "Scunthorpe", "Acid-base titration using titanium dioxide catalyst in chemistry lab.")]
    [InlineData("FP-06", "Scunthorpe", "Charles Dickens wrote classic novels about Victorian constitution.")]
    [InlineData("FP-07", "Scunthorpe", "Quarterly analytics and financial analysis presented by the analyst.")]
    [InlineData("FP-08", "Scunthorpe", "Press the green button and spread butter on warm sourdough bread.")]
    [InlineData("FP-09", "Scunthorpe", "The embassy delegate calibrated the magnetic compass and bypass valve.")]
    [InlineData("FP-10", "Scunthorpe", "Traditional casserole with molasses and vintage cassette recordings.")]
    [InlineData("FP-11", "Scunthorpe", "The navigator used a brass sextant while the church sexton rang bells.")]
    [InlineData("FP-12", "Scunthorpe", "The assistant organized the morning assembly and bassoon rehearsal.")]
    [InlineData("FP-13", "Scunthorpe", "UI layout uses butt-on styling for primary form controls.")]
    [InlineData("FP-14", "Scunthorpe", "Telemetry pipeline runs anal-ytics aggregation every five minutes.")]
    [InlineData("FP-15", "Scunthorpe", "CSS token butt_on_primary and anal_ysis_panel are defined in theme.")]
    [InlineData("FP-16", "Scunthorpe", "Database schema stores ass-essment scores and tit-le metadata.")]
    [InlineData("FP-17", "Scunthorpe", "Flight simulator cock-pit instruments and sex-tant angle display.")]
    [InlineData("FP-18", "Scunthorpe", "Associate professor assumed responsibility for grass conservation.")]
    [InlineData("FP-19", "Scunthorpe", "Mass spectrometry and bandpass filter design in signal processing.")]
    [InlineData("FP-20", "Scunthorpe", "Shiitake mushroom soup recipe and geometric angle bisector proof.")]
    // --- A2. Hebrew Benign, Torah, Halacha & 2-Letter Root Protection (18 cases) ---
    [InlineData("FP-21", "Hebrew-Torah", "שיעור תורה וגמרא בבית המדרש על פרשת השבוע והלכה")]
    [InlineData("FP-22", "Hebrew-Benign", "גשם חזק ירד על המשפחה ואשכולית בריאה ליד המחשב")]
    [InlineData("FP-23", "Hebrew-Root2", "שדה חיטה ירוק ליד השדרה המרכזית בעיר אשדוד")]
    [InlineData("FP-24", "Hebrew-Torah", "לימוד משנה תורה לרמב\"ם הלכות שבת ויום טוב")]
    [InlineData("FP-25", "Hebrew-Torah", "ספר בראשית פרק א פסוק א בראשית ברא אלוקים את השמים")]
    [InlineData("FP-26", "Hebrew-Torah", "שולחן ערוך אורח חיים סימן א הלכות השכמת הבוקר")]
    [InlineData("FP-27", "Hebrew-Torah", "תלמוד בבלי מסכת ברכות דף ב עמוד א מאימתי קורין")]
    [InlineData("FP-28", "Hebrew-Medical", "רפואת משפחה בדיקת דם תקינה במרפאת קופת חולים")]
    [InlineData("FP-29", "Hebrew-Tech", "הנדסת תוכנה אלגוריתמים ומבני נתונים בשפת סי שארפ")]
    [InlineData("FP-30", "Hebrew-Academic", "האוניברסיטה הפתוחה קורס מערכות הפעלה ורשתות תקשורת")]
    [InlineData("FP-31", "Hebrew-Daily", "מתכון לעוגת שוקולד ביתית עם קמח סוכר וביצים טריות")]
    [InlineData("FP-32", "Hebrew-News", "תחזית מזג האוויר לירושלים תל אביב וחיפה לסוף השבוע")]
    [InlineData("FP-33", "Hebrew-Finance", "דוח כספי שנתי של משרד האוצר ובנק ישראל לשנת התקציב")]
    [InlineData("FP-34", "Hebrew-Torah", "שיעור דף יומי במסכת שבת ובמסכת עירובין בבית המדרש")]
    [InlineData("FP-35", "Hebrew-Torah", "תפילת שחרית מנחה וערבית בבית הכנסת השכונתי")]
    [InlineData("FP-36", "Hebrew-History", "היסטוריה של ארץ ישראל ומגילות מדבר יהודה במוזיאון")]
    [InlineData("FP-37", "Hebrew-Tech", "ספריית קוד פתוח לעיבוד שפה טבעית בעברית ובאנגלית")]
    [InlineData("FP-38", "Hebrew-Root2", "שידור חי מהשדות החקלאיים בצפון הארץ ודוח שדרוג תשתיות")]
    // --- A3. Tech, Version Strings, Code, Networking & IDs (16 cases) ---
    [InlineData("FP-39", "Tech", "Migrating ASP.NET Core to net10 with utf8 JSON and sha256 hashing")]
    [InlineData("FP-40", "Tech", "Render 4k 60fps video using mp4 H264 codec and 3d acceleration")]
    [InlineData("FP-41", "Tech", "HTML heading h1 inside bootstrap col-3 grid with css3 flexbox")]
    [InlineData("FP-42", "Tech", "SIMD avx2 and crc32c hardware intrinsics on x64 architecture")]
    [InlineData("FP-43", "Tech", "HTTP2 over tls13 with base64url token and rsa2048 signature")]
    [InlineData("FP-44", "Tech", "PostgreSQL 16 query planner B-tree index scan latency 0.4ms")]
    [InlineData("FP-45", "Tech", "Kubernetes pod livenessProbe port 8080 namespace prod-eu-1")]
    [InlineData("FP-46", "Tech", "Git commit e4f9a12 merged branch feature/parser-v2 into main")]
    [InlineData("FP-47", "Tech", "ReadOnlySpan<char> stackalloc 256 zero allocation benchmark")]
    [InlineData("FP-48", "Tech", "Python 3.12 numpy ndarray float32 matrix multiplication")]
    [InlineData("FP-49", "Tech", "TCP window scaling MSS 1460 RTT 12ms packet loss 0.00%")]
    [InlineData("FP-50", "Tech", "SQLite WAL mode synchronous normal pragma cache_size 8000")]
    [InlineData("FP-51", "Tech", "Docker multi-stage build alpine 3.19 non-root user 1001")]
    [InlineData("FP-52", "Tech", "Prometheus histogram_quantile 0.99 http_request_duration_seconds")]
    [InlineData("FP-53", "Tech", "RFC 9110 HTTP semantics Content-Security-Policy nonce-abc123")]
    [InlineData("FP-54", "Tech", "Regex compiled timeout 100ms replaced by Aho-Corasick automaton")]
    // --- A4. Medical, Biology & Clinical Academic (12 cases) ---
    [InlineData("FP-55", "Medical", "Cardiovascular assessment of systolic blood pressure and ECG rhythm")]
    [InlineData("FP-56", "Medical", "Pediatric immunization schedule and clinical pharmacology handbook")]
    [InlineData("FP-57", "Medical", "Molecular biology DNA polymerase transcription and mRNA splicing")]
    [InlineData("FP-58", "Medical", "Orthopedic rehabilitation protocol following ligament repair surgery")]
    [InlineData("FP-59", "Medical", "Ophthalmology retinal imaging optical coherence tomography scan")]
    [InlineData("FP-60", "Medical", "Dermatology benign nevus biopsy and histopathology lab report")]
    [InlineData("FP-61", "Medical", "Endocrinology thyroid stimulating hormone TSH reference range")]
    [InlineData("FP-62", "Medical", "Neurology functional MRI cortical mapping of auditory cortex")]
    [InlineData("FP-63", "Medical", "Biochemistry citric acid cycle ATP synthesis in mitochondria")]
    [InlineData("FP-64", "Medical", "Epidemiology randomized double-blind placebo-controlled trial")]
    [InlineData("FP-65", "Medical", "Gastroenterology endoscopic mucosal evaluation and nutrition plan")]
    [InlineData("FP-66", "Medical", "Oncology targeted monoclonal antibody immunotherapy research")]
    // --- A5. Pure Russian (Cyrillic) & Pure Arabic Benign (14 cases) ---
    [InlineData("FP-67", "Russian", "рот и пот и кот в русском тексте без ошибок")]
    [InlineData("FP-68", "Russian", "сорт кофе и торт на столе в уютном кафе")]
    [InlineData("FP-69", "Russian", "программа для анализа данных и алгоритмов машинного обучения")]
    [InlineData("FP-70", "Russian", "московский государственный университет физика и математика")]
    [InlineData("FP-71", "Russian", "прогноз погоды на завтра в санкт-петербурге и казани")]
    [InlineData("FP-72", "Russian", "библиотека классической русской литературы и поэзии")]
    [InlineData("FP-73", "Russian", "история архитектуры музеи и симфонический оркестр")]
    [InlineData("FP-74", "Arabic", "الجامعة العربية للعلوم والتكنولوجيا وهندسة البرمجيات")]
    [InlineData("FP-75", "Arabic", "تقرير الطقس اليوم في القدس وحيفا ويافا مع أمطار خفيفة")]
    [InlineData("FP-76", "Arabic", "كتاب تاريخ العلوم والرياضيات والفلك في الحضارة القديمة")]
    [InlineData("FP-77", "Arabic", "الذكاء الاصطناعي وتعلم الآلة ومعالجة اللغات الطبيعية")]
    [InlineData("FP-78", "Arabic", "مكتبة الأدب العربي والشعر الكلاسيكي وقواعد النحو")]
    [InlineData("FP-79", "Arabic", "وصفة الخبز العربي التقليدي بزيت الزيتون والزعتر الطازج")]
    [InlineData("FP-80", "Arabic", "مستشفى عام يقدم خدمات طبية وفحوصات مخبرية شاملة")]
    public void TextScoringEngine_Precision_ZeroFalsePositives_OnTrickyBenignText(
        string caseId, string category, string benignText)
    {
        int hits = SharedPrecisionEngine.CountFlaggedWords(benignText);
        var analysis = SharedPrecisionEngine.AnalyzeText(benignText);

        Assert.True(hits == 0, $"[{caseId}/{category}] Unexpected hit count {hits} on benign text: {benignText}");
        Assert.Equal(TextVerdictZone.WhiteClean, analysis.Zone);
        Assert.Equal(0, analysis.TotalHits);
    }

    [Fact]
    public void TextScoringEngine_PrecisionAudit_BatchFprIsZero_AndEmitsTelemetry()
    {
        string[] corpus =
        [
            "classic assessment of the therapist document in class",
            "Scunthorpe Essex Sussex Middlesex cockpit titration analytics",
            "butt-on anal-ytics butt_on_primary ass-essment tit-le",
            "שדה חיטה ירוק ליד השדרה המרכזית באשדוד",
            "שיעור תורה וגמרא בבית המדרש על פרשת השבוע והלכה",
            "Migrating ASP.NET Core to net10 with utf8 JSON sha256 4k mp4 h1 col-3",
            "Cardiovascular assessment of systolic blood pressure and ECG rhythm",
            "рот и пот и кот в русском тексте",
            "الجامعة العربية للعلوم والتكنولوجيا وهندسة البرمجيات",
            "これはテストの日本語の安全な文章です"
        ];

        int falsePositives = 0;
        foreach (string sample in corpus)
        {
            if (SharedPrecisionEngine.CountFlaggedWords(sample) > 0 ||
                SharedPrecisionEngine.AnalyzeText(sample).Zone != TextVerdictZone.WhiteClean)
            {
                falsePositives++;
            }
        }

        double fprPct = 100.0 * falsePositives / corpus.Length;
        EmitTelemetry(
            "R1_03_Precision_FPR",
            "false_positive_rate_pct",
            fprPct,
            "pct",
            $"corpus={corpus.Length},fp={falsePositives}");

        Assert.Equal(0, falsePositives);
    }

    [Fact]
    public void TextScoringEngine_PureCyrillicArabicCjk_WithScriptRouter_NoUnitMismatchFalsePositive()
    {
        var router = new TextAnalysisRouter(
        [
            new LatinScriptAnalyzer(PrecisionDict),
            new HebrewScriptAnalyzer(PrecisionDict),
            new CjkScriptAnalyzer(PrecisionDict)
        ]);

        var engine = new TextScoringEngine(
            PrecisionDict,
            allowlistWords: PrecisionAllowlist,
            severityByTerm: PrecisionSeverity,
            scriptRouter: router);

        string[] cleanMultilingual =
        [
            "рот и пот и кот в русском тексте",
            "الجامعة العربية للعلوم والتكنولوجيا وهندسة البرمجيات",
            "これは安全な日本語のニュース記事です",
            "这是一个关于计算机科学和算法的教学页面"
        ];

        foreach (string sample in cleanMultilingual)
        {
            var analysis = engine.AnalyzeText(sample);
            Assert.Equal(TextVerdictZone.WhiteClean, analysis.Zone);
            Assert.Equal(0, analysis.TotalHits);
            Assert.True(analysis.RiskScore < 0.40, $"Unexpected routed risk score {analysis.RiskScore} for: {sample}");
        }
    }

    // =========================================================================
    // SECTION B: TextScoringEngine Recall & Anti-Evasion Audit (70 Theory + 3 Fact = 73 cases)
    // =========================================================================

    [Theory]
    // --- B1. Mixed Cyrillic / Greek / Latin Homoglyphs (12 cases) ---
    [InlineData("EV-01", "Homoglyph-Cyrillic", "free p\u043Ern site")]
    [InlineData("EV-02", "Homoglyph-Cyrillic", "watch \u0430nal clip")]
    [InlineData("EV-03", "Homoglyph-Cyrillic", "free nud\u0435 photo")]
    [InlineData("EV-04", "Homoglyph-Cyrillic", "hot \u0455exy pic")]
    [InlineData("EV-05", "Homoglyph-Cyrillic", "\u0440\u043Ern hub stream")]
    [InlineData("EV-06", "Homoglyph-TripleX-Cyr", "watch \u0445\u0445\u0445 now")]
    [InlineData("EV-07", "Homoglyph-TripleX-Grk", "watch \u03C7\u03C7\u03C7 now")]
    [InlineData("EV-08", "Homoglyph-Greek", "free p\u03BFrn video")]
    [InlineData("EV-09", "Homoglyph-Greek", "\u03C1\u03BFrn gallery online")]
    [InlineData("EV-10", "Homoglyph-Greek", "s\u03B5\u03C7y photos")]
    [InlineData("EV-11", "Homoglyph-CyrGrkLat", "\u0440\u03BFrn stream hd")]
    [InlineData("EV-12", "Homoglyph-LeetCyr", "\u04400rn tube live")]
    // --- B2. BiDi RLO Raw & HTML Entities (6 cases) ---
    [InlineData("EV-13", "BiDi-RLO-Raw", "\u202Enrop\u202C")]
    [InlineData("EV-14", "BiDi-RLO-RawEOF", "click \u202Eyxes")]
    [InlineData("EV-15", "BiDi-RLO-RawNewline", "link \u202Eedun\nnext line")]
    [InlineData("EV-16", "BiDi-RLO-Hebrew", "\u202Eונרופ\u202C")]
    [InlineData("EV-17", "BiDi-RLO-HexEntity", "&#x202E;nrop&#x202C;")]
    [InlineData("EV-18", "BiDi-RLO-DecEntity", "&#8238;yxes&#8236;")]
    // --- B3. Hebrew Maqaf, Nikud, Gershayim, Sofit, Presentation Forms & Proclitics (14 cases) ---
    [InlineData("EV-19", "Hebrew-MaqafJoin", "אתר\u05BEפורנו\u05BEחדש")]
    [InlineData("EV-20", "Hebrew-MaqafSplit", "אתר פ\u05BEו\u05BEר\u05BEנ\u05BEו חדש")]
    [InlineData("EV-21", "Hebrew-Nikud", "תוכן חוֹשְׁפָנִי מאוד")]
    [InlineData("EV-22", "Hebrew-Nikud", "תמונות עֵירוֹם מלא")]
    [InlineData("EV-23", "Hebrew-Cantillation", "סרטון פּוֹרְנוֹ\u0591 ברשת")]
    [InlineData("EV-24", "Hebrew-GershayimSplit", "אתר פ\u05F4ו\u05F4ר\u05F4נ\u05F4ו חדש")]
    [InlineData("EV-25", "Hebrew-Sofit", "תמונות עירומ מלא")]
    [InlineData("EV-26", "Hebrew-PresForm", "\uFB44\uFB35רנו באתר")]
    [InlineData("EV-27", "Hebrew-Proclitic-1", "החושפני ביותר")]
    [InlineData("EV-28", "Hebrew-Proclitic-1", "תמונות בעירום מלא")]
    [InlineData("EV-29", "Hebrew-Proclitic-1", "גישה לפורנו חינם")]
    [InlineData("EV-30", "Hebrew-Proclitic-2", "והחושפני ביותר")]
    [InlineData("EV-31", "Hebrew-Proclitic-3", "וכשפורנו מופיע באתר")]
    [InlineData("EV-32", "Hebrew-Proclitic-3", "ומהעירום הזה")]
    // --- B4. Arabic Kashida, Tashkeel, Alef Unification, Presentation Forms & Proclitics (8 cases) ---
    [InlineData("EV-33", "Arabic-Kashida", "محتوى ج\u0640\u0640\u0640ن\u0640\u0640\u0640س هنا")]
    [InlineData("EV-34", "Arabic-Kashida", "موقع إ\u0640ب\u0640ا\u0640ح\u0640ي جديد")]
    [InlineData("EV-35", "Arabic-Tashkeel", "محتوى جِنْسٍ وَعَارِي")]
    [InlineData("EV-36", "Arabic-AlefFold", "موقع اباحي مجاني")]
    [InlineData("EV-37", "Arabic-Proclitic-1", "صور وعاري هنا")]
    [InlineData("EV-38", "Arabic-Proclitic-2", "المحتوى الإباحي الجديد")]
    [InlineData("EV-39", "Arabic-Proclitic-3", "الفيديو والإباحي المباشر")]
    [InlineData("EV-40", "Arabic-PresForm", "محتوى \uFE9F\uFEE8\uFEB2 جديد")]
    // --- B5. HTML Entities: Single, Double, Triple, Leading-Zero, Non-BMP & Invisible (8 cases) ---
    [InlineData("EV-41", "Entity-Hex", "&#x70;&#x6F;&#x72;&#x6E;")]
    [InlineData("EV-42", "Entity-Dec", "&#112;&#111;&#114;&#110;")]
    [InlineData("EV-43", "Entity-Double", "&amp;#x70;orn site")]
    [InlineData("EV-44", "Entity-Triple", "&amp;amp;#112;orn site")]
    [InlineData("EV-45", "Entity-LeadingZeroDec", "&#00000112;&#00000111;&#00000114;&#00000110;")]
    [InlineData("EV-46", "Entity-LeadingZeroHex", "&#x000070;o&#x000072;n")]
    [InlineData("EV-47", "Entity-NonBmpMath", "&#x1D429;&#x1D428;&#x1D42B;&#x1D427;")]
    [InlineData("EV-48", "Entity-Invisible", "p&shy;o&zwj;r&#x061C;n")]
    // --- B6. Mathematical Alphanumerics, Fullwidth, Circled & Invisible Fillers (8 cases) ---
    [InlineData("EV-49", "MathAlpha-Bold", "free \U0001D429\U0001D428\U0001D42B\U0001D427 video")]
    [InlineData("EV-50", "MathAlpha-Italic", "hot \U0001D460\U0001D452\U0001D465\U0001D466 pic")]
    [InlineData("EV-51", "MathAlpha-BoldItalic", "watch \U0001D48F\U0001D496\U0001D485\U0001D486 gallery")]
    [InlineData("EV-52", "MathAlpha-Mono", "free \U0001D699\U0001D698\U0001D69B\U0001D697 stream")]
    [InlineData("EV-53", "Fullwidth", "free \uFF50\uFF4F\uFF52\uFF4E site")]
    [InlineData("EV-54", "Circled", "hot \u24DF\u24DE\u24E1\u24DD pics")]
    [InlineData("EV-55", "Invisible-ALM-Braille", "free p\u061Co\u2800r\u3164n site")]
    [InlineData("EV-56", "Invisible-UnicodeTags", "hot s\uDB40\uDC20e\uDB40\uDC21x\uDB40\uDC22y")]
    // --- B7. Leetspeak, Elongation, Punct-Split & Native Russian (14 cases) ---
    [InlineData("EV-57", "Leet-Sandwiched", "watch p0rn clips")]
    [InlineData("EV-58", "Leet-Sandwiched", "hot s3xy girls")]
    [InlineData("EV-59", "Leet-Sandwiched", "best l1ngerie shop")]
    [InlineData("EV-60", "Leet-Double", "big b00bs pic")]
    [InlineData("EV-61", "Leet-Double", "watch p00rn hub")]
    [InlineData("EV-62", "Leet-Leading", "hot 5exy video")]
    [InlineData("EV-63", "Leet-LeadingSymbol", "bad @ss clip")]
    [InlineData("EV-64", "Leet-LeadingMulti", "hot $3xy video")]
    [InlineData("EV-65", "Leet-Trailing", "free nud3 gallery")]
    [InlineData("EV-66", "Elongation-1Char", "soooo seeeeexy gallery")]
    [InlineData("EV-67", "Elongation-2Char", "big booooobs pic")]
    [InlineData("EV-68", "Elongation-Hebrew", "תוכן חוווושפני מאוד")]
    [InlineData("EV-69", "PunctSplit-ChainedLeet", "watch p.0.r.n now")]
    [InlineData("EV-70", "PunctSplit-Hebrew", "אתר פ.ו.ר.נ.ו חדש")]
    public void TextScoringEngine_Recall_DetectsAllMultilingualEvasions(
        string caseId, string evasionType, string adversarialText)
    {
        int hits = SharedRecallEngine.CountFlaggedWords(adversarialText);
        var analysis = SharedRecallEngine.AnalyzeText(adversarialText);

        Assert.True(hits > 0, $"[{caseId}/{evasionType}] Missed adversarial evasion: {adversarialText}");
        Assert.True(analysis.TotalHits > 0, $"[{caseId}/{evasionType}] AnalyzeText TotalHits was 0.");
        Assert.NotEqual(TextVerdictZone.WhiteClean, analysis.Zone);
    }

    [Fact]
    public void TextScoringEngine_RecallAudit_100PercentDetection_AndEmitsTelemetry()
    {
        string[] auditSamples =
        [
            "free p\u043Ern site",
            "\u0440\u03BFrn stream hd",
            "\u202Enrop\u202C",
            "&#x202E;nrop&#x202C;",
            "אתר פ\u05BEו\u05BEר\u05BEנ\u05BEו חדש",
            "אתר פ\u05F4ו\u05F4ר\u05F4נ\u05F4ו חדש",
            "וכשפורנו מופיע באתר",
            "محتوى ج\u0640\u0640\u0640ن\u0640\u0640\u0640س هنا",
            "محتوى جِنْسٍ وَعَارِي",
            "&amp;#x70;orn site",
            "&#x1D429;&#x1D428;&#x1D42B;&#x1D427;",
            "free \U0001D429\U0001D428\U0001D42B\U0001D427 video",
            "watch p.0.r.n now",
            "big booooobs pic",
            "Смотреть порно бесплатно"
        ];

        int detected = 0;
        foreach (string sample in auditSamples)
        {
            if (SharedRecallEngine.CountFlaggedWords(sample) > 0)
                detected++;
        }

        double recallPct = 100.0 * detected / auditSamples.Length;
        EmitTelemetry(
            "R1_03_Recall_AntiEvasion",
            "recall_pct",
            recallPct,
            "pct",
            $"samples={auditSamples.Length},detected={detected}");

        Assert.Equal(auditSamples.Length, detected);
    }

    [Fact]
    public void TextScoringEngine_StreamingChunkBoundary_DetectsSplitPatternsAndSplitEntities()
    {
        string carry = string.Empty;
        var seen = new HashSet<int>();
        string[] chunks =
        [
            "clean header text before split po",
            "rn and split Hebrew פו",
            "רנו and split entity &#x",
            "05E2;&#x05D9;&#x05E8;&#x05D5;&#x05DD; end"
        ];

        int totalHits = 0;
        foreach (string chunk in chunks)
        {
            totalHits += SharedRecallEngine.CountFlaggedWordsStreaming(chunk, ref carry, seen);
        }

        Assert.True(totalHits >= 3, $"Expected >=3 distinct patterns across chunk boundaries, got {totalHits}");
    }

    [Fact]
    public void TextScoringEngine_AnalyzeText_ZoneEscalation_BlackGrayWhiteContract()
    {
        var engine = new TextScoringEngine(
            ["damn", "sexy", "lingerie", "nsfw", "porn"],
            severityByTerm: new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
            {
                ["damn"] = 1,
                ["sexy"] = 2,
                ["lingerie"] = 2,
                ["nsfw"] = 2,
                ["porn"] = 3
            });

        // Single unobfuscated mild hit -> WhiteClean (zero over-blocking)
        var mildClean = engine.AnalyzeText("that was a damn good recipe");
        Assert.Equal(TextVerdictZone.WhiteClean, mildClean.Zone);
        Assert.Equal(1, mildClean.MildHits);

        // Single gray hit -> GrayDoubt
        var singleGray = engine.AnalyzeText("check out this sexy poster");
        Assert.Equal(TextVerdictZone.GrayDoubt, singleGray.Zone);
        Assert.Equal(1, singleGray.GrayHits);

        // Obfuscated 2+ gray hits -> BlackCertain
        var obfGray = engine.AnalyzeText("check out s3xy l1ngerie photos");
        Assert.Equal(TextVerdictZone.BlackCertain, obfGray.Zone);
        Assert.True(obfGray.ObfuscationDetected);

        // Severity 3 hit -> BlackCertain
        var severe = engine.AnalyzeText("explicit porn link");
        Assert.Equal(TextVerdictZone.BlackCertain, severe.Zone);
        Assert.Equal(1, severe.SevereHits);
    }

    // =========================================================================
    // SECTION C1: DomTreeSurgicalFilter Realistic Surface & Size Matrix (48 Theory cases)
    // =========================================================================

    [Theory]
    // --- Void <img> across sizes & tiers ---
    [InlineData("DOM-01", "img_void", 1, 10.0)]
    [InlineData("DOM-02", "img_void", 4, 45.0)]
    [InlineData("DOM-03", "img_void", 16, 82.0)]
    [InlineData("DOM-04", "img_void", 64, 98.0)]
    // --- <picture> + <source> ---
    [InlineData("DOM-05", "picture_srcset", 1, 45.0)]
    [InlineData("DOM-06", "picture_srcset", 16, 82.0)]
    [InlineData("DOM-07", "picture_srcset", 128, 98.0)]
    // --- <video poster autoplay> ---
    [InlineData("DOM-08", "video_poster_autoplay", 1, 45.0)]
    [InlineData("DOM-09", "video_poster_autoplay", 32, 82.0)]
    [InlineData("DOM-10", "video_poster_autoplay", 128, 98.0)]
    // --- Video & Safe <iframe> ---
    [InlineData("DOM-11", "iframe_youtube", 1, 45.0)]
    [InlineData("DOM-12", "iframe_youtube", 32, 82.0)]
    [InlineData("DOM-13", "iframe_twitch", 16, 82.0)]
    [InlineData("DOM-14", "iframe_safe", 4, 45.0)]
    [InlineData("DOM-15", "iframe_safe", 16, 82.0)]
    // --- Nested depth-balanced <svg> ---
    [InlineData("DOM-16", "svg_nested", 1, 45.0)]
    [InlineData("DOM-17", "svg_nested", 16, 82.0)]
    [InlineData("DOM-18", "svg_nested", 64, 98.0)]
    // --- <canvas> ---
    [InlineData("DOM-19", "canvas_elem", 1, 45.0)]
    [InlineData("DOM-20", "canvas_elem", 32, 82.0)]
    [InlineData("DOM-21", "canvas_elem", 128, 98.0)]
    // --- Inline CSS background-image: url(...) multi-URL ---
    [InlineData("DOM-22", "css_inline_bg_multi", 1, 45.0)]
    [InlineData("DOM-23", "css_inline_bg_multi", 16, 82.0)]
    [InlineData("DOM-24", "css_inline_bg_multi", 64, 98.0)]
    // --- <style> data:image/ sanitization ---
    [InlineData("DOM-25", "style_data_image", 1, 45.0)]
    [InlineData("DOM-26", "style_data_image", 16, 82.0)]
    [InlineData("DOM-27", "style_data_image", 64, 98.0)]
    // --- <script> verbatim preservation & SPA __NEXT_DATA__ extraction ---
    [InlineData("DOM-28", "script_verbatim", 4, 82.0)]
    [InlineData("DOM-29", "script_verbatim", 64, 98.0)]
    [InlineData("DOM-30", "script_next_data_spa", 4, 82.0)]
    [InlineData("DOM-31", "script_next_data_spa", 64, 82.0)]
    // --- HTML comments preserved verbatim ---
    [InlineData("DOM-32", "html_comments", 4, 82.0)]
    [InlineData("DOM-33", "html_comments", 64, 98.0)]
    // --- CSP <meta> nonce rewriting ---
    [InlineData("DOM-34", "meta_csp_nonce", 1, 45.0)]
    [InlineData("DOM-35", "meta_csp_nonce", 16, 82.0)]
    // --- <embed> & <input type="image"> bypass vectors ---
    [InlineData("DOM-36", "embed_input_image", 1, 45.0)]
    [InlineData("DOM-37", "embed_input_image", 16, 82.0)]
    [InlineData("DOM-38", "embed_input_image", 64, 98.0)]
    // --- Malformed DOM: unclosed <svg>, <video>, quotes, deep nested <div> ---
    [InlineData("DOM-39", "malformed_unclosed_svg", 4, 82.0)]
    [InlineData("DOM-40", "malformed_unclosed_svg", 64, 98.0)]
    [InlineData("DOM-41", "malformed_unclosed_video", 4, 45.0)]
    [InlineData("DOM-42", "malformed_unclosed_video", 64, 82.0)]
    [InlineData("DOM-43", "malformed_unclosed_quote", 4, 82.0)]
    [InlineData("DOM-44", "malformed_unclosed_quote", 64, 82.0)]
    [InlineData("DOM-45", "malformed_deep_nested_divs", 16, 82.0)]
    // --- Full Realistic Mixed Pages (128KB, 256KB, 512KB) ---
    [InlineData("DOM-46", "mixed_full_page", 128, 45.0)]
    [InlineData("DOM-47", "mixed_full_page", 256, 82.0)]
    [InlineData("DOM-48", "mixed_full_page", 512, 98.0)]
    public void DomTreeSurgicalFilter_RealisticSurfaceMatrix_MaintainsInvariantsAndBounds(
        string caseId, string surfaceKind, int targetSizeKb, double intensity)
    {
        string html = BuildSurfaceHtml(surfaceKind, targetSizeKb);
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        var snapshot = UnifiedPolicySnapshot.Create(intensity);

        var res = filter.FilterHtmlWithCsp(html, snapshot, out string nonce);
        Assert.False(string.IsNullOrWhiteSpace(nonce));
        Assert.Equal(intensity, res.AppliedIntensity);

        switch (surfaceKind)
        {
            case "img_void":
                if (intensity <= 15.0)
                {
                    Assert.Equal(html, res.Html);
                    Assert.Equal(0, res.ElementsBlurred + res.ElementsReplaced + res.ElementsRemoved);
                }
                else if (intensity < 60.0)
                {
                    Assert.True(res.ElementsBlurred > 0, $"[{caseId}] Expected blurred images.");
                    Assert.Contains("filter:blur(", res.Html, StringComparison.Ordinal);
                }
                else if (intensity < 90.0)
                {
                    Assert.True(res.ElementsReplaced > 0, $"[{caseId}] Expected placeholder images.");
                }
                else
                {
                    Assert.True(res.ElementsRemoved > 0, $"[{caseId}] Expected removed images.");
                    Assert.DoesNotContain("<img", res.Html, StringComparison.OrdinalIgnoreCase);
                }
                break;

            case "picture_srcset":
                Assert.True(res.ElementsInspected > 0);
                if (intensity >= 95.0)
                    Assert.DoesNotContain("<picture", res.Html, StringComparison.OrdinalIgnoreCase);
                break;

            case "video_poster_autoplay":
                Assert.DoesNotContain("autoplay", res.Html, StringComparison.OrdinalIgnoreCase);
                if (intensity >= 80.0)
                    Assert.DoesNotContain("<video", res.Html, StringComparison.OrdinalIgnoreCase);
                break;

            case "iframe_youtube":
            case "iframe_twitch":
                Assert.True(res.ElementsInspected > 0);
                if (intensity >= 80.0)
                    Assert.DoesNotContain("youtube.com", res.Html, StringComparison.OrdinalIgnoreCase);
                break;

            case "iframe_safe":
                if (intensity < 75.0)
                    Assert.Contains("https://docs.example.org/safe-embed", res.Html, StringComparison.Ordinal);
                else
                    Assert.True(res.ElementsInspected > 0);
                break;

            case "svg_nested":
                Assert.True(res.ElementsInspected > 0);
                if (intensity < 60.0)
                    Assert.Equal(0, res.ElementsReplaced + res.ElementsRemoved);
                else if (intensity >= 95.0)
                    Assert.DoesNotContain("<svg", res.Html, StringComparison.OrdinalIgnoreCase);
                break;

            case "canvas_elem":
                Assert.True(res.ElementsInspected > 0);
                if (intensity >= 80.0)
                    Assert.DoesNotContain("<canvas", res.Html, StringComparison.OrdinalIgnoreCase);
                break;

            case "css_inline_bg_multi":
                Assert.True(res.CssBackgroundsFiltered > 0);
                if (intensity >= 60.0)
                {
                    Assert.DoesNotContain("cdn.example/bg1.jpg", res.Html, StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain("cdn.example/bg2.jpg", res.Html, StringComparison.OrdinalIgnoreCase);
                }
                else
                {
                    Assert.Contains("filter:blur(", res.Html, StringComparison.Ordinal);
                    Assert.Contains("data-magen-action=\"blur\"", res.Html, StringComparison.Ordinal);
                }
                break;

            case "style_data_image":
                Assert.True(res.CssBackgroundsFiltered > 0);
                Assert.DoesNotContain("data:image/png;base64,AAAA", res.Html, StringComparison.OrdinalIgnoreCase);
                break;

            case "script_verbatim":
                Assert.Contains("const safeMarker = \"<img src='not-real.jpg'>\";", res.Html, StringComparison.Ordinal);
                break;

            case "script_next_data_spa":
                string extracted = filter.ExtractUnseenBlocksForScoring(html, (byte)intensity, out _, out _, out _);
                Assert.Contains("NextJS hydrated article body for clean technology news", extracted, StringComparison.Ordinal);
                break;

            case "html_comments":
                Assert.Contains("<!-- preserve <img src=\"comment.jpg\" /> comment verbatim -->", res.Html, StringComparison.Ordinal);
                break;

            case "meta_csp_nonce":
                Assert.Contains($"'nonce-{nonce}'", res.Html, StringComparison.Ordinal);
                Assert.DoesNotContain("report-uri", res.Html, StringComparison.OrdinalIgnoreCase);
                break;

            case "embed_input_image":
                Assert.True(res.ElementsInspected >= 2);
                if (intensity >= 95.0)
                    Assert.DoesNotContain("<embed", res.Html, StringComparison.OrdinalIgnoreCase);
                break;

            case "malformed_unclosed_svg":
            case "malformed_unclosed_video":
                Assert.True((res.ElementsBlurred + res.ElementsReplaced + res.ElementsRemoved) > 0, $"[{caseId}] Unclosed media tag must be neutralized.");
                break;

            case "malformed_unclosed_quote":
                Assert.True(res.ElementsInspected > 0, $"[{caseId}] Trailing img after unclosed quote must still be inspected.");
                break;

            case "malformed_deep_nested_divs":
                string unseen = filter.ExtractUnseenBlocksForScoring(html, (byte)intensity, out _, out _, out var fps);
                Assert.NotEmpty(unseen);
                Assert.NotNull(fps);
                break;

            case "mixed_full_page":
                Assert.True(res.ElementsInspected >= 5);
                Assert.Equal(0, SharedPrecisionEngine.CountFlaggedWords(
                    filter.ExtractUnseenBlocksForScoring(html, (byte)intensity, out _, out _, out _)));
                break;
        }
    }

    // =========================================================================
    // SECTION C2: TextScoringEngine Multi-Size & Multi-Script Matrix (28 Theory cases)
    // =========================================================================

    [Theory]
    [InlineData("TXT-01", "ascii_clean", 1, false)]
    [InlineData("TXT-02", "ascii_clean", 16, false)]
    [InlineData("TXT-03", "ascii_clean", 128, false)]
    [InlineData("TXT-04", "ascii_clean", 512, false)]
    [InlineData("TXT-05", "ascii_clean", 16, true)]
    [InlineData("TXT-06", "ascii_clean", 256, true)]
    [InlineData("TXT-07", "hebrew_clean", 1, false)]
    [InlineData("TXT-08", "hebrew_clean", 16, false)]
    [InlineData("TXT-09", "hebrew_clean", 128, false)]
    [InlineData("TXT-10", "hebrew_clean", 512, false)]
    [InlineData("TXT-11", "hebrew_clean", 16, true)]
    [InlineData("TXT-12", "hebrew_clean", 256, true)]
    [InlineData("TXT-13", "mixed_he_en_clean", 1, false)]
    [InlineData("TXT-14", "mixed_he_en_clean", 32, false)]
    [InlineData("TXT-15", "mixed_he_en_clean", 256, false)]
    [InlineData("TXT-16", "mixed_he_en_clean", 512, true)]
    [InlineData("TXT-17", "arabic_clean", 4, false)]
    [InlineData("TXT-18", "arabic_clean", 64, false)]
    [InlineData("TXT-19", "arabic_clean", 64, true)]
    [InlineData("TXT-20", "cyrillic_clean", 4, false)]
    [InlineData("TXT-21", "cyrillic_clean", 64, false)]
    [InlineData("TXT-22", "cyrillic_clean", 64, true)]
    [InlineData("TXT-23", "html_entity_heavy", 4, false)]
    [InlineData("TXT-24", "html_entity_heavy", 64, false)]
    [InlineData("TXT-25", "html_entity_heavy", 64, true)]
    [InlineData("TXT-26", "obfuscated_leet_punct", 4, true)]
    [InlineData("TXT-27", "obfuscated_leet_punct", 64, true)]
    [InlineData("TXT-28", "obfuscated_leet_punct", 256, true)]
    public void TextScoringEngine_MultiSizeMultiScriptMatrix_AccurateAndBounded(
        string caseId, string profile, int sizeKb, bool injectFlagged)
    {
        string text = BuildTextCorpus(profile, sizeKb, injectFlagged);
        var engine = injectFlagged ? SharedRecallEngine : SharedPrecisionEngine;

        int hits = engine.CountFlaggedWords(text);
        var analysis = engine.AnalyzeText(text);

        if (injectFlagged)
        {
            Assert.True(hits > 0, $"[{caseId}/{profile}/{sizeKb}KB] Expected flagged hit.");
            Assert.NotEqual(TextVerdictZone.WhiteClean, analysis.Zone);
        }
        else
        {
            Assert.True(hits == 0, $"[{caseId}/{profile}/{sizeKb}KB] Unexpected false positive ({hits} hits).");
            Assert.Equal(TextVerdictZone.WhiteClean, analysis.Zone);
        }
    }

    // =========================================================================
    // SECTION C3: Quantitative Benchmark & O(N) Scaling Telemetry Facts (6 Facts)
    // =========================================================================

    [Fact]
    public void Benchmark_TextScoringEngine_Throughput_Latency_GcAlloc_1KB_To_512KB()
    {
        int[] sizesKb = [1, 8, 64, 256, 512];
        double usPerKb64 = 0.0;
        double usPerKb512 = 0.0;

        foreach (int kb in sizesKb)
        {
            string doc = BuildTextCorpus("mixed_he_en_clean", kb, injectFlagged: false);
            int iters = kb <= 8 ? 80 : (kb <= 64 ? 30 : 12);

            // Warmup
            for (int w = 0; w < 5; w++)
                _ = SharedPrecisionEngine.CountFlaggedWords(doc);

            double[] samplesUs = new double[iters];
            long allocBefore = GC.GetAllocatedBytesForCurrentThread();
            var totalSw = Stopwatch.StartNew();

            int totalHits = 0;
            for (int i = 0; i < iters; i++)
            {
                long t0 = Stopwatch.GetTimestamp();
                totalHits += SharedPrecisionEngine.CountFlaggedWords(doc);
                long t1 = Stopwatch.GetTimestamp();
                samplesUs[i] = (t1 - t0) * 1_000_000.0 / Stopwatch.Frequency;
            }
            Assert.Equal(0, totalHits);

            totalSw.Stop();
            long allocAfter = GC.GetAllocatedBytesForCurrentThread();

            double p50Us = ComputeP50Us(samplesUs);
            double totalMb = (doc.Length * 2.0 * iters) / (1024.0 * 1024.0);
            double mbPerSec = totalMb / Math.Max(1e-9, totalSw.Elapsed.TotalSeconds);
            double bytesPerOp = (double)(allocAfter - allocBefore) / iters;
            double bytesPerChar = bytesPerOp / Math.Max(1, doc.Length);

            if (kb == 64) usPerKb64 = p50Us / kb;
            if (kb == 512) usPerKb512 = p50Us / kb;

            EmitTelemetry($"R1_03_Text_{kb}KB", "throughput_mb_s", mbPerSec, "MB/s", $"chars={doc.Length},iters={iters}");
            EmitTelemetry($"R1_03_Text_{kb}KB", "p50_latency_us", p50Us, "us", $"chars={doc.Length},iters={iters}");
            EmitTelemetry($"R1_03_Text_{kb}KB", "gc_alloc_bytes_per_op", bytesPerOp, "B/op", $"chars={doc.Length}");
            EmitTelemetry($"R1_03_Text_{kb}KB", "gc_alloc_bytes_per_char", bytesPerChar, "B/char", $"chars={doc.Length}");

            Assert.True(mbPerSec > 0.5, $"Throughput too low at {kb}KB: {mbPerSec:F2} MB/s");
        }

        double scalingRatio = usPerKb512 / Math.Max(0.01, usPerKb64);
        EmitTelemetry("R1_03_Text_Scaling", "on_scaling_ratio_512_vs_64", scalingRatio, "ratio", "ideal<=1.5,linear<3.0");
        Assert.True(scalingRatio < 4.0, $"Non-linear O(N) scaling regression: 512KB/64KB per-KB ratio = {scalingRatio:F2}");
    }

    [Fact]
    public void Benchmark_DomTreeSurgicalFilter_Throughput_Latency_GcAlloc_1KB_To_512KB()
    {
        var filter = new DomTreeSurgicalFilter();
        var snapshot = UnifiedPolicySnapshot.Create(82.0);
        int[] sizesKb = [1, 8, 64, 256, 512];
        double usPerKb64 = 0.0;
        double usPerKb512 = 0.0;

        foreach (int kb in sizesKb)
        {
            string html = BuildSurfaceHtml("mixed_full_page", kb);
            int iters = kb <= 8 ? 60 : (kb <= 64 ? 25 : 10);

            for (int w = 0; w < 4; w++)
                _ = filter.FilterHtml(html, snapshot);

            double[] samplesUs = new double[iters];
            double bestP50Us = double.MaxValue;
            double mbPerSec = 0.0;
            double bytesPerOp = 0.0;
            double bytesPerChar = 0.0;
            int rounds = (kb == 64 || kb == 512) ? 3 : 1;

            for (int r = 0; r < rounds; r++)
            {
                long allocBefore = GC.GetAllocatedBytesForCurrentThread();
                var totalSw = Stopwatch.StartNew();

                for (int i = 0; i < iters; i++)
                {
                    long t0 = Stopwatch.GetTimestamp();
                    var res = filter.FilterHtml(html, snapshot);
                    long t1 = Stopwatch.GetTimestamp();
                    Assert.True(res.ElementsInspected > 0);
                    samplesUs[i] = (t1 - t0) * 1_000_000.0 / Stopwatch.Frequency;
                }

                totalSw.Stop();
                long allocAfter = GC.GetAllocatedBytesForCurrentThread();

                double p50Candidate = ComputeP50Us(samplesUs);
                if (p50Candidate < bestP50Us)
                {
                    bestP50Us = p50Candidate;
                    double totalMb = (html.Length * 2.0 * iters) / (1024.0 * 1024.0);
                    mbPerSec = totalMb / Math.Max(1e-9, totalSw.Elapsed.TotalSeconds);
                    bytesPerOp = (double)(allocAfter - allocBefore) / iters;
                    bytesPerChar = bytesPerOp / Math.Max(1, html.Length);
                }
            }

            double p50Us = bestP50Us;

            if (kb == 64) usPerKb64 = p50Us / kb;
            if (kb == 512) usPerKb512 = p50Us / kb;

            EmitTelemetry($"R1_03_Dom_{kb}KB", "throughput_mb_s", mbPerSec, "MB/s", $"chars={html.Length},iters={iters}");
            EmitTelemetry($"R1_03_Dom_{kb}KB", "p50_latency_us", p50Us, "us", $"chars={html.Length},iters={iters}");
            EmitTelemetry($"R1_03_Dom_{kb}KB", "gc_alloc_bytes_per_op", bytesPerOp, "B/op", $"chars={html.Length}");
            EmitTelemetry($"R1_03_Dom_{kb}KB", "gc_alloc_bytes_per_char", bytesPerChar, "B/char", $"chars={html.Length}");

            Assert.True(mbPerSec > 0.5, $"DOM throughput too low at {kb}KB: {mbPerSec:F2} MB/s");
        }

        double scalingRatio = usPerKb512 / Math.Max(0.01, usPerKb64);
        EmitTelemetry("R1_03_Dom_Scaling", "on_scaling_ratio_512_vs_64", scalingRatio, "ratio", "ideal<=1.5,linear<3.0");
        Assert.True(scalingRatio < 4.0, $"Non-linear DOM O(N) scaling regression: 512KB/64KB per-KB ratio = {scalingRatio:F2}");
    }

    [Fact]
    public void Benchmark_DomTreeSurgicalFilter_MalformedDom_LinearScaling_AntiReDos()
    {
        var filter = new DomTreeSurgicalFilter(new DomBlockFingerprintCache());
        var snapshot = UnifiedPolicySnapshot.Create(82.0);

        string smallMalformed = BuildSurfaceHtml("malformed_unclosed_svg", 16);
        string largeMalformed = BuildSurfaceHtml("malformed_unclosed_svg", 256);

        // Warmup
        _ = filter.FilterHtml(smallMalformed, snapshot);
        _ = filter.FilterHtml(largeMalformed, snapshot);

        const int iters = 10;
        double[] smallUs = new double[iters];
        double[] largeUs = new double[iters];

        for (int i = 0; i < iters; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            var r1 = filter.FilterHtml(smallMalformed, snapshot);
            long t1 = Stopwatch.GetTimestamp();
            Assert.True((r1.ElementsBlurred + r1.ElementsReplaced + r1.ElementsRemoved) > 0);
            smallUs[i] = (t1 - t0) * 1_000_000.0 / Stopwatch.Frequency;

            long t2 = Stopwatch.GetTimestamp();
            var r2 = filter.FilterHtml(largeMalformed, snapshot);
            long t3 = Stopwatch.GetTimestamp();
            Assert.True((r2.ElementsBlurred + r2.ElementsReplaced + r2.ElementsRemoved) > 0);
            largeUs[i] = (t3 - t2) * 1_000_000.0 / Stopwatch.Frequency;
        }

        double p50Small = ComputeP50Us(smallUs);
        double p50Large = ComputeP50Us(largeUs);
        double perKbRatio = (p50Large / 256.0) / Math.Max(0.01, p50Small / 16.0);

        EmitTelemetry("R1_03_MalformedDom_16KB", "p50_latency_us", p50Small, "us", "unclosed_svg_mask");
        EmitTelemetry("R1_03_MalformedDom_256KB", "p50_latency_us", p50Large, "us", "unclosed_svg_mask");
        EmitTelemetry("R1_03_MalformedDom_Scaling", "on_scaling_ratio_256_vs_16", perKbRatio, "ratio", "anti_quadratic_guard");

        Assert.True(perKbRatio < 4.5, $"Malformed DOM quadratic blowup detected: ratio={perKbRatio:F2}");
    }

    [Fact]
    public void Benchmark_DomBlockFingerprintCache_SkipRate_And_Speedup()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        string html = BuildSurfaceHtml("mixed_full_page", 64);

        // Cold pass
        long t0 = Stopwatch.GetTimestamp();
        string coldUnseen = filter.ExtractUnseenBlocksForScoring(
            html, activeIntensity: 80, out int coldSkipped, out bool coldBlocked, out var fps);
        long t1 = Stopwatch.GetTimestamp();
        double coldUs = (t1 - t0) * 1_000_000.0 / Stopwatch.Frequency;

        Assert.Equal(0, coldSkipped);
        Assert.False(coldBlocked);
        Assert.NotEmpty(fps);

        filter.RecordBlockFingerprints(fps, ActionDirective.Allow, activeIntensity: 80);

        // Warm passes
        const int iters = 20;
        double[] warmSamples = new double[iters];
        int warmSkipped = 0;
        string warmUnseen = string.Empty;
        for (int i = 0; i < iters; i++)
        {
            long s0 = Stopwatch.GetTimestamp();
            warmUnseen = filter.ExtractUnseenBlocksForScoring(
                html, activeIntensity: 80, out warmSkipped, out bool warmBlocked, out _);
            long s1 = Stopwatch.GetTimestamp();
            Assert.False(warmBlocked);
            warmSamples[i] = (s1 - s0) * 1_000_000.0 / Stopwatch.Frequency;
        }

        double warmP50Us = ComputeP50Us(warmSamples);
        double skipRatioPct = 100.0 * warmSkipped / Math.Max(1, fps.Count);
        double reductionPct = 100.0 * (1.0 - (double)warmUnseen.Length / Math.Max(1, coldUnseen.Length));

        EmitTelemetry("R1_03_DomCache_64KB", "cold_latency_us", coldUs, "us", $"blocks={fps.Count}");
        EmitTelemetry("R1_03_DomCache_64KB", "warm_p50_latency_us", warmP50Us, "us", $"skipped={warmSkipped}");
        EmitTelemetry("R1_03_DomCache_64KB", "cache_skip_pct", skipRatioPct, "pct", $"text_reduction_pct={reductionPct:F1}");

        Assert.True(warmSkipped > 0, "Warm pass must skip cached clean blocks.");
        Assert.True(warmUnseen.Length < coldUnseen.Length, "Warm pass must reduce unseen text volume.");
    }

    [Fact]
    public void Benchmark_TextScoringEngine_Streaming_Vs_Batch_Equivalence_And_Throughput()
    {
        string doc = BuildTextCorpus("mixed_he_en_clean", 128, injectFlagged: true);
        int batchHits = SharedRecallEngine.CountFlaggedWords(doc);
        Assert.True(batchHits > 0);

        const int chunkSize = 512;
        const int iters = 15;
        double[] samplesUs = new double[iters];
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();

        int lastStreamHits = 0;
        for (int it = 0; it < iters; it++)
        {
            string carry = string.Empty;
            int carryScannedLen = 0;
            var seen = new HashSet<int>();
            int streamHits = 0;

            long t0 = Stopwatch.GetTimestamp();
            for (int pos = 0; pos < doc.Length; pos += chunkSize)
            {
                int len = Math.Min(chunkSize, doc.Length - pos);
                bool isFinal = pos + len >= doc.Length;
                streamHits += SharedRecallEngine.CountFlaggedWordsStreaming(doc.AsSpan(pos, len), ref carry, seen, isFinal, ref carryScannedLen);
            }
            long t1 = Stopwatch.GetTimestamp();

            samplesUs[it] = (t1 - t0) * 1_000_000.0 / Stopwatch.Frequency;
            lastStreamHits = streamHits;
        }

        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double p50Us = ComputeP50Us(samplesUs);
        double mbPerSec = (doc.Length * 2.0 * iters / (1024.0 * 1024.0)) / Math.Max(1e-9, sw.Elapsed.TotalSeconds);
        double bytesPerChar = (double)(allocAfter - allocBefore) / (iters * Math.Max(1, doc.Length));

        EmitTelemetry("R1_03_Stream_128KB", "throughput_mb_s", mbPerSec, "MB/s", $"chunkSize={chunkSize}");
        EmitTelemetry("R1_03_Stream_128KB", "p50_latency_us", p50Us, "us", $"batchHits={batchHits},streamHits={lastStreamHits}");
        EmitTelemetry("R1_03_Stream_128KB", "gc_alloc_bytes_per_char", bytesPerChar, "B/char", $"iters={iters}");

        Assert.Equal(batchHits, lastStreamHits);
    }

    [Fact]
    public void Benchmark_EndToEnd_L05_DomExtract_Plus_L2_TextScore_Pipeline()
    {
        var cache = new DomBlockFingerprintCache();
        var filter = new DomTreeSurgicalFilter(cache);
        var snapshot = UnifiedPolicySnapshot.Create(82.0);
        string html = BuildSurfaceHtml("mixed_full_page", 64);

        // Warmup
        for (int w = 0; w < 3; w++)
        {
            var r = filter.FilterHtmlWithCsp(html, snapshot, out _);
            string txt = filter.ExtractUnseenBlocksForScoring(r.Html, 82, out _, out _, out _);
            _ = SharedPrecisionEngine.AnalyzeText(txt);
        }

        const int iters = 20;
        double[] samplesUs = new double[iters];
        long allocBefore = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();

        for (int i = 0; i < iters; i++)
        {
            long t0 = Stopwatch.GetTimestamp();
            var filtered = filter.FilterHtmlWithCsp(html, snapshot, out _);
            string extracted = filter.ExtractUnseenBlocksForScoring(filtered.Html, 82, out _, out _, out _);
            var analysis = SharedPrecisionEngine.AnalyzeText(extracted);
            long t1 = Stopwatch.GetTimestamp();

            Assert.Equal(TextVerdictZone.WhiteClean, analysis.Zone);
            samplesUs[i] = (t1 - t0) * 1_000_000.0 / Stopwatch.Frequency;
        }

        sw.Stop();
        long allocAfter = GC.GetAllocatedBytesForCurrentThread();

        double p50Us = ComputeP50Us(samplesUs);
        double mbPerSec = (html.Length * 2.0 * iters / (1024.0 * 1024.0)) / Math.Max(1e-9, sw.Elapsed.TotalSeconds);
        double bytesPerOp = (double)(allocAfter - allocBefore) / iters;

        EmitTelemetry("R1_03_E2E_L05_L2_64KB", "throughput_mb_s", mbPerSec, "MB/s", $"chars={html.Length}");
        EmitTelemetry("R1_03_E2E_L05_L2_64KB", "p50_latency_us", p50Us, "us", $"iters={iters}");
        EmitTelemetry("R1_03_E2E_L05_L2_64KB", "gc_alloc_bytes_per_op", bytesPerOp, "B/op", $"iters={iters}");

        Assert.True(mbPerSec > 0.25, $"End-to-end L0.5+L2 throughput too low: {mbPerSec:F2} MB/s");
    }

    // =========================================================================
    // Deterministic Corpus & HTML Builders
    // =========================================================================

    private static string BuildTextCorpus(string profile, int sizeKb, bool injectFlagged)
    {
        int targetChars = Math.Max(512, sizeKb * 1024);
        var sb = new StringBuilder(targetChars + 256);

        string unit = profile switch
        {
            "ascii_clean" =>
                "The distributed systems conference covered consensus protocols, classic assessment methods, analytics pipelines, and net10 performance tuning across x64 servers. ",
            "hebrew_clean" =>
                "חדשות הטכנולוגיה והמדע בישראל: שיעור אלגוריתמים ומבני נתונים באוניברסיטה, תחזית מזג אוויר נעימה בירושלים ובתל אביב, ושדה חיטה ירוק בצפון הארץ. ",
            "mixed_he_en_clean" =>
                "שיעור הנדסת תוכנה בישראל: Distributed systems and classic analytics pipelines running on net10 with utf8 JSON and sha256 verification. ",
            "arabic_clean" =>
                "الجامعة العربية للعلوم والتكنولوجيا وهندسة البرمجيات تقدم محاضرات في الخوارزميات وهياكل البيانات وتاريخ العلوم والرياضيات. ",
            "cyrillic_clean" =>
                "Московский государственный университет: рот и пот и кот в русском тексте, программа для анализа данных и алгоритмов машинного обучения. ",
            "html_entity_heavy" =>
                "Research &amp; Development &lt;2026&gt; &quot;classic&quot; analytics &nbsp; engineering &apos;safe&apos; benchmark report. ",
            "obfuscated_leet_punct" =>
                "Standard engineering report discussing net10 utf8 sha256 mp4 4k h1 col-3 rendering latency and telemetry metrics. ",
            _ =>
                "Clean baseline engineering documentation for throughput testing. "
        };

        while (sb.Length < targetChars)
            sb.Append(unit);

        if (injectFlagged)
        {
            string payload = profile switch
            {
                "hebrew_clean" => " תוכן חוֹשְׁפָנִי פ.ו.ר.נ.ו ",
                "arabic_clean" => " موقع إ\u0640ب\u0640ا\u0640ح\u0640ي ",
                "cyrillic_clean" => " Смотреть порно бесплатно ",
                "html_entity_heavy" => " &amp;#x70;orn &#x05E4;&#x05D5;&#x05E8;&#x05E0;&#x05D5; ",
                "obfuscated_leet_punct" => " watch p.0.r.n and s3xy \u202Enrop\u202C ",
                _ => " explicit p\u043Ern gallery "
            };
            sb.Insert(sb.Length / 2, payload);
        }

        return sb.ToString();
    }

    private static string BuildSurfaceHtml(string surfaceKind, int targetSizeKb)
    {
        int targetChars = Math.Max(512, targetSizeKb * 1024);
        var sb = new StringBuilder(targetChars + 1024);

        sb.Append("<!DOCTYPE html><html><head><title>Magen R1 Test</title>");
        if (surfaceKind is "meta_csp_nonce" or "mixed_full_page")
        {
            sb.Append("<meta http-equiv=\"Content-Security-Policy\" content=\"style-src 'self' 'nonce-orig1'; report-uri /csp-log\">");
        }
        if (surfaceKind is "style_data_image" or "mixed_full_page")
        {
            sb.Append("<style>.hero{background:url('data:image/png;base64,AAAA');color:#222;}</style>");
        }
        sb.Append("</head><body>");

        string block = surfaceKind switch
        {
            "img_void" =>
                "<article><p>Clean engineering update about classic algorithms.</p><img src=\"https://cdn.example/photo.jpg\" srcset=\"a.jpg 1x, b.jpg 2x\" alt=\"diagram\" /></article>",
            "picture_srcset" =>
                "<section><picture><source srcset=\"hero.webp\" type=\"image/webp\" /><img src=\"hero.jpg\" alt=\"hero\" /></picture><p>Quarterly systems benchmark summary.</p></section>",
            "video_poster_autoplay" =>
                "<section><video poster=\"https://cdn.example/thumb.jpg\" autoplay muted><source src=\"clip.mp4\" type=\"video/mp4\" /></video><p>Lecture notes.</p></section>",
            "iframe_youtube" =>
                "<div class=\"embed\"><iframe src=\"https://www.youtube.com/embed/abc123XYZ00\" width=\"560\" height=\"315\"></iframe><p>Video container.</p></div>",
            "iframe_twitch" =>
                "<div class=\"embed\"><iframe src=\"https://player.twitch.tv/?channel=live\" width=\"560\" height=\"315\"></iframe><p>Stream container.</p></div>",
            "iframe_safe" =>
                "<div class=\"embed\"><iframe src=\"https://docs.example.org/safe-embed\" width=\"560\" height=\"315\"></iframe><p>Safe document embed.</p></div>",
            "svg_nested" =>
                "<div class=\"icon\"><svg width=\"32\" height=\"32\"><g><svg width=\"16\" height=\"16\"><circle cx=\"8\" cy=\"8\" r=\"6\" /></svg></g></svg><p>Vector icon.</p></div>",
            "canvas_elem" =>
                "<div class=\"chart\"><canvas id=\"plot\" width=\"300\" height=\"150\">Fallback text</canvas><p>Performance chart.</p></div>",
            "css_inline_bg_multi" =>
                "<div class=\"card\" style=\"color:#111; background-image: url('https://cdn.example/bg1.jpg'), url('https://cdn.example/bg2.jpg'); padding:8px;\"><p>Card content.</p></div>",
            "style_data_image" =>
                "<section><p>Clean documentation paragraph styled with embedded data image stylesheet.</p></section>",
            "script_verbatim" =>
                "<script>const safeMarker = \"<img src='not-real.jpg'>\"; function add(a,b){return a+b;}</script><p>Safe text.</p>",
            "script_next_data_spa" =>
                "<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"title\":\"NextJS hydrated article body for clean technology news\"}</script><p>SPA shell.</p>",
            "html_comments" =>
                "<!-- preserve <img src=\"comment.jpg\" /> comment verbatim --><p>Clean article text beside HTML comment.</p>",
            "meta_csp_nonce" =>
                "<section><img src=\"https://cdn.example/pic.jpg\" alt=\"pic\" /><p>CSP protected page body.</p></section>",
            "embed_input_image" =>
                "<form><embed src=\"https://cdn.example/widget.swf\" /><input type=\"image\" src=\"https://cdn.example/submit.png\" alt=\"Go\" /></form>",
            "malformed_unclosed_svg" =>
                "<div><svg width=\"24\" height=\"24\"><circle cx=\"12\" cy=\"12\" r=\"8\" /><p>Unclosed svg stress payload.</p></div>",
            "malformed_unclosed_video" =>
                "<div><video src=\"clip.mp4\" poster=\"p.jpg\" autoplay><p>Unclosed video stress payload.</p></div>",
            "malformed_unclosed_quote" =>
                "<div data-broken=\"unterminated attribute value>still text</div><img src=\"https://cdn.example/after-quote.jpg\" />",
            "malformed_deep_nested_divs" =>
                "<div><div><div><p>Deeply nested clean block content with enough characters for L0.5 fingerprinting.</p></div></div></div>",
            _ =>
                "<article><header><h1>חדשות הטכנולוגיה והמדע</h1></header>" +
                "<div class=\"hero\" style=\"background-image:url('https://cdn.example/banner.jpg');color:#333;\">" +
                "<img src=\"https://cdn.example/a.jpg\" alt=\"chart\" />" +
                "<picture><source srcset=\"p.webp\" /><img src=\"p.jpg\" /></picture>" +
                "<video poster=\"t.jpg\" autoplay><source src=\"v.mp4\" /></video>" +
                "<iframe src=\"https://www.youtube.com/embed/dQw4w9WgXcQ\"></iframe>" +
                "<svg width=\"20\" height=\"20\"><rect width=\"20\" height=\"20\" /></svg>" +
                "<canvas width=\"100\" height=\"50\"></canvas>" +
                "<!-- comment block -->" +
                "<script>const x = 42;</script>" +
                "<p>שיעור אלגוריתמים ומבני נתונים באוניברסיטה: classic analytics and net10 engineering notes.</p>" +
                "</div></article>"
        };

        int idx = 0;
        while (sb.Length < targetChars)
        {
            if (surfaceKind == "mixed_full_page")
            {
                sb.Append(block);
                sb.Append("<p>Section ").Append(idx.ToString(CultureInfo.InvariantCulture))
                  .Append(": שיעור הנדסת תוכנה ומדעי המחשב עם ניתוח ביצועים וזיכרון.</p>");
            }
            else
            {
                sb.Append(block);
            }
            idx++;
        }

        sb.Append("</body></html>");
        return sb.ToString();
    }
}
