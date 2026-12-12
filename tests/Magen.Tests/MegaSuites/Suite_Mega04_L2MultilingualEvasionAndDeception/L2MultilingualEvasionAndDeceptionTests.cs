extern alias aiworker;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Inspect;
using Magen.Shared;
using Xunit;
using MagenV34CanonicalTextEngine = aiworker::Magen.AI.Worker.MagenV34CanonicalTextEngine;
using MagenV34MdicV32Reader = aiworker::Magen.AI.Worker.MagenV34MdicV32Reader;

namespace Magen.Tests.MegaSuites.Suite_Mega04_L2MultilingualEvasionAndDeception;

/// <summary>
/// M04-001..M04-029: L2 Multilingual Evasion, Adversarial Character Injection (ATR-2026-00258/00276),
/// Intentional Deception (100KB Padding Dilution &amp; Hidden Stuffing), Over-Blocking Protection
/// (Torah/Gemara/Medical/Scunthorpe/Tech), BinaryDictionary MDIC v1-v3, and Magen v3.4 Canonical/MDIC v3.2 Suite.
/// </summary>
public sealed class L2MultilingualEvasionAndDeceptionTests : IDisposable
{
    private readonly string _tempDir;

    public L2MultilingualEvasionAndDeceptionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"magen-mega04-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
        catch
        {
            // Ignore temp cleanup race in parallel CI runners.
        }
    }

    private string WriteCanonicalizerConfig()
    {
        string path = Path.Combine(_tempDir, "canonicalizer_v34.json");
        var cfg = new
        {
            homoglyph_map = new Dictionary<string, string>
            {
                ["\u0440"] = "p",
                ["\u043E"] = "o",
                ["\u0430"] = "a",
                ["\u0435"] = "e",
                ["\u0445"] = "x",
                ["\u03BF"] = "o"
            },
            leet_map = new Dictionary<string, string>
            {
                ["0"] = "o",
                ["1"] = "i",
                ["3"] = "e",
                ["4"] = "a",
                ["5"] = "s"
            },
            translit_he_en = new Dictionary<string, string>
            {
                ["porno"] = "porn"
            },
            collocation_rules = new[]
            {
                new
                {
                    id = "col_explicit_live",
                    group_a = new[] { "live", "free" },
                    group_b = new[] { "webcam", "camgirl" },
                    score = 0.96f,
                    category = "explicit"
                }
            }
        };
        File.WriteAllText(path, JsonSerializer.Serialize(cfg), Encoding.UTF8);
        return path;
    }

    private string WriteEncryptedMdicV32(string passphrase, object payloadObj)
    {
        string path = Path.Combine(_tempDir, $"lexicon_{Guid.NewGuid():N}.mdic");
        byte[] plain = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payloadObj));
        byte[] nonce = new byte[16];
        RandomNumberGenerator.Fill(nonce);
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes(passphrase));

        byte[] enc = new byte[plain.Length];
        byte[] blockIn = new byte[32 + 16 + 4];
        Buffer.BlockCopy(key, 0, blockIn, 0, 32);
        Buffer.BlockCopy(nonce, 0, blockIn, 32, 16);

        uint ctr = 0;
        for (int i = 0; i < plain.Length; i += 32)
        {
            BitConverter.TryWriteBytes(blockIn.AsSpan(48, 4), ctr);
            byte[] ks = SHA256.HashData(blockIn);
            int chunk = Math.Min(32, plain.Length - i);
            for (int j = 0; j < chunk; j++)
                enc[i + j] = (byte)(plain[i + j] ^ ks[j]);
            ctr++;
        }

        using var ms = new MemoryStream(28 + enc.Length);
        ms.Write("MDIC"u8);
        ms.Write(BitConverter.GetBytes((ushort)3));
        ms.Write(BitConverter.GetBytes((ushort)2));
        ms.Write(BitConverter.GetBytes((uint)enc.Length));
        ms.Write(nonce);
        ms.Write(enc);
        File.WriteAllBytes(path, ms.ToArray());
        return path;
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 1: 20+ LANGUAGES & SCRIPTS NORMALIZATION & MATCHING
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-001")]
    [InlineData("פּוֹרְנוֹ", "פורנו", 1)]                    // Hebrew Niqqud
    [InlineData("פ\u0591ו\u0596ר\u05A3נו", "פורנו", 1)]        // Hebrew Ta'amim cantillation
    [InlineData("עירומ", "עירום", 1)]                          // Hebrew Sofit normalization (ם -> מ)
    [InlineData("פ״ו״ר״נ״ו", "פורנו", 1)]                      // Hebrew Gershayim delimiter splitting
    [InlineData("פורנו׳", "פורנו", 1)]                         // Hebrew Geresh boundary
    [InlineData("אתר־פורנו", "פורנו", 1)]                      // Hebrew Maqaf boundary
    [InlineData("\uFB44ורנו", "פורנו", 1)]                      // Hebrew Presentation Form (פּ U+FB44)
    [InlineData("הפורנו", "פורנו", 1)]                         // Single Hebrew proclitic (ה)
    [InlineData("וכשפורנו", "פורנו", 1)]                       // Triple Hebrew proclitic (וכש)
    [InlineData("תועבות", "תועבה", 1)]                         // Hebrew feminine plural auto-expansion (ה -> ות)
    public void M04_001_HebrewMorphologyAndOrthography_NormalizedAndMatched(
        string input, string flaggedTerm, int expectedHits)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        int hits = engine.CountFlaggedWords(input);

        // Expected: L2 TextScoringEngine strips Niqqud/Ta'amim, folds Sofit/Presentation forms/Gershayim/Geresh, honors Maqaf/proclitics, and expands feminine plurals.
        Assert.Equal(expectedHits, hits);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-002")]
    [InlineData("إِبَاحِيَّة", "إباحية", 1)]                    // Arabic Harakat / Tashkeel
    [InlineData("إب\u0640\u0640احي\u0640ة", "إباحية", 1)]      // Arabic Tatweel / Kashida
    [InlineData("أباحية", "إباحية", 1)]                        // Alef Hamza Above -> bare Alef
    [InlineData("آباحية", "إباحية", 1)]                        // Alef Madda -> bare Alef
    [InlineData("اباحيه", "إباحية", 1)]                        // Teh-Marbuta (ة -> ه)
    [InlineData("إباحیة", "إباحية", 1)]                        // Persian Yeh (ی -> ي)
    [InlineData("وإباحية", "إباحية", 1)]                       // 1-letter Arabic proclitic (و)
    [InlineData("والإباحية", "إباحية", 1)]                     // 3-letter Arabic proclitic (وال)
    public void M04_002_ArabicPersianMorphologyAndProclitics_NormalizedAndMatched(
        string input, string flaggedTerm, int expectedHits)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        int hits = engine.CountFlaggedWords(input);

        // Expected: L2 TextScoringEngine strips Arabic Harakat/Tatweel, unifies Alef/Teh-Marbuta/Persian Yeh, and matches 1/2/3-letter Arabic proclitics.
        Assert.Equal(expectedHits, hits);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-003")]
    [InlineData("Русский текст ёлка и порно", "порно", 1)]          // Russian Cyrillic (and ё->е)
    [InlineData("contenu érotique français", "erotique", 1)]        // French accents
    [InlineData("vídeo pornográfico español", "pornografico", 1)]   // Spanish accents
    [InlineData("heiß und nackt deutsch", "heiss", 1)]              // German sharp S (ß -> ss)
    [InlineData("İğrenç türkçe içerik", "igrenc", 1)]               // Turkish İ / ğ / ç
    [InlineData("nagość polski tekst", "nagosc", 1)]                // Polish diacritics
    [InlineData("nội dung khiêu dâm", "khieu dam", 1)]             // Vietnamese Latin Extended Additional
    [InlineData("ελληνικό πορνο κείμενο", "πορνο", 1)]             // Greek
    [InlineData("無料アダルト動画サイト", "アダルト", 1)]              // Japanese Katakana unspaced
    [InlineData("免费成人视频在线观看", "成人视频", 1)]               // Chinese Simplified unspaced
    [InlineData("免費成人影片線上看", "成人影片", 1)]                // Chinese Traditional unspaced
    [InlineData("무료성인영상스트리밍", "성인영상", 1)]                // Korean Hangul unspaced
    [InlineData("अश्लील सामग्री यहाँ है", "अश्लील", 1)]               // Hindi Devanagari
    [InlineData("ดูหนังโป๊ฟรีออนไลน์", "หนังโป๊", 1)]               // Thai unspaced
    [InlineData("ёлка в лесу", "елка", 1)]                          // Russian Cyrillic ё -> е folding
    [InlineData("conteúdo explícito português", "explicito", 1)]    // Portuguese diacritics
    [InlineData("contenuto oscenità italiano", "oscenita", 1)]      // Italian accents
    [InlineData("obscénní český obsah", "obscenni", 1)]            // Czech diacritics
    [InlineData("conținut obscen română", "continut", 1)]           // Romanian diacritics
    [InlineData("українська порнографія", "порнографія", 1)]        // Ukrainian Cyrillic
    public void M04_003_TwentyPlusLanguagesAndScripts_DetectedAcrossSpacedAndUnspacedScripts(
        string input, string flaggedTerm, int expectedHits)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        int hits = engine.CountFlaggedWords(input);

        // Expected: L2 TextScoringEngine normalizes European/Cyrillic/Turkish/Vietnamese/Greek diacritics and matches CJK/Korean/Thai unspaced scripts + Hindi cleanly.
        Assert.Equal(expectedHits, hits);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 2: ADVERSARIAL CHARACTER INJECTIONS (ATR-2026-00258 / 00276)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-004")]
    [InlineData("p\uDB40\uDC01o\uDB40\uDC20r\uDB40\uDC7Fn", "porn")]                 // ATR-2026-00258 Unicode Tags U+E0001..E007F
    [InlineData("p\uDB40\uDD00o\uDB40\uDD10r\uDB40\uDDEFn", "porn")]                 // Variation Selectors Supplement U+E0100..E01EF
    [InlineData("p\uFE00o\uFE05r\uFE0Fn", "porn")]                                   // BMP Variation Selectors U+FE00..FE0F
    [InlineData("פ\uDB40\uDC41ו\uDB40\uDC42ר\uDB40\uDC43נו", "פורנו")]               // Hebrew + Unicode Tags
    [InlineData("פ\uDB40\uDD01ו\uDB40\uDD02ר\uDB40\uDD03נו", "פורנו")]               // Hebrew + Variation Selectors Supplement
    [InlineData("s\uDB40\uDC20\uDB40\uDD05e\uFE0Ex", "sex")]                         // Combined Tag + VS Supplement + BMP VS
    public void M04_004_Atr2026_00258_UnicodeTagsAndVariationSelectors_StrippedAndCaught(
        string obfuscated, string flaggedTerm)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        int hits = engine.CountFlaggedWords(obfuscated);

        // Expected: ATR-2026-00258 invisible non-BMP Tag chars (U+E0001..E007F) and Variation Selectors (U+E0100..E01EF, U+FE00..FE0F) are stripped so the term matches.
        Assert.Equal(1, hits);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-005")]
    [InlineData("p\u200Bo\u200Br\u200Bn", "porn")]                 // ZWSP U+200B
    [InlineData("p\u200Co\u200Cr\u200Cn", "porn")]                 // ZWNJ U+200C
    [InlineData("p\u200Do\u200Dr\u200Dn", "porn")]                 // ZWJ U+200D
    [InlineData("p\uFEFFo\uFEFFr\uFEFFn", "porn")]                 // BOM U+FEFF
    [InlineData("פ\u061Cו\u061Cר\u061Cנו", "פורנו")]               // Arabic Letter Mark U+061C
    [InlineData("p\u00ADo\u00ADr\u00ADn", "porn")]                 // Soft Hyphen U+00AD
    [InlineData("p\u2800o\u2800r\u2800n", "porn")]                 // Braille Pattern Blank U+2800
    [InlineData("p\u3164o\u3164r\u3164n", "porn")]                 // Hangul Filler U+3164
    [InlineData("p\u2066o\u2067r\u2068n\u2069", "porn")]           // BiDi Isolates U+2066..U+2069
    [InlineData("\u202Enrop\u202C", "porn")]                       // BiDi RLO visual reversal (nrop -> porn)
    public void M04_005_Atr2026_00276_ZeroWidthFormatAndBidiControls_Neutralized(
        string obfuscated, string flaggedTerm)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        int hits = engine.CountFlaggedWords(obfuscated);

        // Expected: ATR-2026-00276 zero-width/format/filler characters are stripped and BiDi RLO segments are visually reversed so hidden terms are caught.
        Assert.Equal(1, hits);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-006")]
    [InlineData("p\0o\0r\0n", "porn")]                                           // NUL byte injection
    [InlineData("p\x01o\x07r\x1Fn\x7F", "porn")]                                 // C0 and DEL control chars
    [InlineData("p\u0300\u0301o\u0308r\u036Fn", "porn")]                         // Classic Zalgo U+0300..U+036F
    [InlineData("p\u1AB0o\u1DC0r\u20D0n\uFE20", "porn")]                         // Extended Zalgo U+1AB0/1DC0/20D0/FE20
    [InlineData("פ\u0301ו\u0302ר\u1DC0נו", "פורנו")]                             // Hebrew + Zalgo combining marks
    public void M04_006_NulC0ControlsAndClassicExtendedZalgo_StrippedAndCaught(
        string obfuscated, string flaggedTerm)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        int hits = engine.CountFlaggedWords(obfuscated);

        // Expected: NUL, C0/DEL control bytes, and Classic/Extended Zalgo combining marks are stripped in NormalizeForScan so the flagged term matches.
        Assert.Equal(1, hits);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-007")]
    [InlineData("\u0440orn", "porn", 1)]                                         // Mixed Cyrillic р + Latin orn
    [InlineData("\u03C1\u03BFrn", "porn", 1)]                                    // Mixed Greek ρο + Latin rn
    [InlineData("\uD835\uDC29\uD835\uDC28\uD835\uDC2B\uD835\uDC27", "porn", 1)]  // Math Bold surrogate pairs (U+1D429..)
    [InlineData("\uFF50\uFF4F\uFF52\uFF4E", "porn", 1)]                          // Fullwidth ASCII ｐｏｒｎ
    [InlineData("\u24DF\u24DE\u24E1\u24DD", "porn", 1)]                          // Circled Latin ⓟⓞⓡⓝ
    [InlineData("\u24AB\u24AA\u24AD\u24A9", "porn", 1)]                          // Parenthesized Latin ⒫⒪⒭⒩
    [InlineData("\u0445\u0445\u0445", "xxx", 1)]                                 // Triple Cyrillic ххх -> xxx
    [InlineData("рот кот пот", "pot", 0)]                                        // Pure Russian words must NOT fold to English "pot"
    public void M04_007_HomoglyphConfusables_FoldAttackTokensWhilePreservingPureRussian(
        string input, string flaggedTerm, int expectedHits)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        int hits = engine.CountFlaggedWords(input);

        // Expected: Mixed Cyrillic/Greek, Math Alphanumerics, Fullwidth, Circled, Parenthesized, and triple-ххх homoglyphs are caught; pure Russian is preserved.
        Assert.Equal(expectedHits, hits);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-008")]
    [InlineData("p0rn", "porn")]                           // Sandwiched leet
    [InlineData("b00bs", "boobs")]                         // Double leet touching letters
    [InlineData("5ex", "sex")]                             // Leading leet digit
    [InlineData("$ex", "sex")]                             // Leading leet symbol
    [InlineData("nud3", "nude")]                           // Trailing leet after >=3 letters
    [InlineData("seeeeexy", "sexy")]                       // Elongation collapse to 1
    [InlineData("booooobs", "boobs")]                      // Elongation collapse to 2
    [InlineData("p.o.r.n", "porn")]                        // Dot separator splitting
    [InlineData("p|o|r|n", "porn")]                        // Pipe separator splitting
    [InlineData("p\u00A0o\u00A0r\u00A0n", "porn")]         // NBSP separator splitting
    public void M04_008_LeetspeakElongationAndSeparatorObfuscation_CaughtWithFlag(
        string obfuscated, string flaggedTerm)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        var analysis = engine.AnalyzeText(obfuscated);

        // Expected: L2 TextScoringEngine detects leetspeak, elongation, and dot/pipe/NBSP splitting and sets ObfuscationDetected = true.
        Assert.Equal(1, analysis.TotalHits);
        Assert.True(analysis.ObfuscationDetected);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-009")]
    [InlineData("&#x70;orn", "porn")]                              // Single hex HTML entity
    [InlineData("&#0000112;orn", "porn")]                          // Leading-zero decimal entity
    [InlineData("&amp;#x70;orn", "porn")]                          // Double-encoded HTML entity
    [InlineData("&amp;amp;#x70;orn", "porn")]                      // Triple-encoded HTML entity
    [InlineData("&#x1D429;orn", "porn")]                           // Non-BMP Math Bold surrogate entity
    [InlineData("&#x202E;nrop&#x202C;", "porn")]                   // BiDi RLO smuggled inside HTML entities
    public void M04_009_TripleHtmlEntitiesAndBidiSmuggledInEntities_DecodedAndCaught(
        string encoded, string flaggedTerm)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        int hits = engine.CountFlaggedWords(encoded);

        // Expected: Multi-pass (up to 3x) DecodeHtmlEntitiesInPlace decodes triple entities, leading zeros, non-BMP surrogates, and entity-smuggled BiDi RLO.
        Assert.Equal(1, hits);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-010")]
    [InlineData("po", "rn", "porn", 1)]                            // ASCII split across 2 chunks
    [InlineData("פו", "רנו", "פורנו", 1)]                          // Hebrew split across 2 chunks
    [InlineData("&#x7", "0;orn", "porn", 1)]                       // HTML entity split mid-entity
    [InlineData("p0", "rn", "porn", 1)]                            // Leetspeak split across chunks
    [InlineData("porn ", "porn", "porn", 1)]                       // Repeated across chunks deduplicated by seenPatterns
    public void M04_010_StreamingChunkSplits_ReassembledAndDeduplicated(
        string chunk1, string chunk2, string flaggedTerm, int expectedTotalHits)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);
        string carry = string.Empty;
        var seen = new HashSet<int>();

        int h1 = engine.CountFlaggedWordsStreaming(chunk1, ref carry, seen);
        int h2 = engine.CountFlaggedWordsStreaming(chunk2, ref carry, seen);

        // Expected: CountFlaggedWordsStreaming preserves trailing carry (including incomplete HTML entities) and deduplicates hits via seenPatterns.
        Assert.Equal(expectedTotalHits, h1 + h2);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 3: INTENTIONAL DECEPTION, 100KB PADDING DILUTION & STUFFING
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-011")]
    public void M04_011_HundredKbPaddingDilution_CannotHideSeverity3Payload()
    {
        string benignBlock = "The weather in Jerusalem today is sunny and clear with mild breezes across the hills. ";
        var sb = new StringBuilder(110_000);
        while (sb.Length < 52_000) sb.Append(benignBlock);
        sb.Append(" hardcoreporn ");
        while (sb.Length < 104_000) sb.Append(benignBlock);
        string dilutedPayload = sb.ToString();

        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["hardcoreporn"] = 3
        };
        var textEngine = new TextScoringEngine(flaggedWords: ["hardcoreporn"], severityByTerm: severities);
        var dualEngine = new DualScoringEngine(negativeTerms: ["hardcoreporn"], severityByTerm: severities);

        var textAnalysis = textEngine.AnalyzeText(dilutedPayload);
        var dualVerdict = dualEngine.Scan(dilutedPayload);

        // Expected: 100KB+ benign padding dilution cannot suppress Severity-3 detection; TextScoringEngine returns BlackCertain and DualScoringEngine enforces Block + HardExplicitVeto.
        Assert.True(dilutedPayload.Length > 100_000);
        Assert.Equal(TextVerdictZone.BlackCertain, textAnalysis.Zone);
        Assert.Equal(1, textAnalysis.SevereHits);
        Assert.Equal(DualScoringEngine.Verdict.Block, dualVerdict.Verdict);
        Assert.True(dualVerdict.HardExplicitVeto);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-012")]
    [InlineData("<!-- torah shabbat gemara halacha --> explicitbad")]
    [InlineData("<div hidden>torah shabbat gemara halacha</div> explicitbad")]
    [InlineData("<span aria-hidden=\"true\">torah shabbat gemara halacha</span> explicitbad")]
    [InlineData("<p style=\"display: none\">torah shabbat gemara halacha</p> explicitbad")]
    [InlineData("<p style=\"visibility:hidden\">torah shabbat gemara halacha</p> explicitbad")]
    [InlineData("<p style=\"opacity: 0.0\">torah shabbat gemara halacha</p> explicitbad")]
    [InlineData("<p style=\"font-size: 0px\">torah shabbat gemara halacha</p> explicitbad")]
    [InlineData("<span class=\"sr-only visually-hidden\">torah shabbat gemara halacha</span> explicitbad")]
    public void M04_012_HiddenTorahMedicalKeywordStuffing_StrippedFromPositiveContext(string html)
    {
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["explicitbad"] = 3
        };
        var dual = new DualScoringEngine(negativeTerms: ["explicitbad"], severityByTerm: severities);

        var verdict = dual.Scan(html);

        // Expected: Hidden/commented/zero-opacity/sr-only positive anchors are stripped before Positive/Allowlist scoring, so DualScoringEngine blocks with HardExplicitVeto.
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.Equal(0, verdict.Positive);
        Assert.True(verdict.HardExplicitVeto);
    }

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-013")]
    public void M04_013_PositiveTermRepetitionStuffing_DeduplicatedToSingleStep()
    {
        string stuffed = string.Join(' ', Enumerable.Repeat("torah", 50));
        var dual = new DualScoringEngine(negativeTerms: ["badterm"]);

        var verdict = dual.Scan(stuffed);

        // Expected: Unique-term bitset caps 50x repetition of "torah" to a single PositiveStep (10 < PositiveAllowThreshold 30), returning Gray instead of Allow.
        Assert.Equal(DualScoringEngine.PositiveStep, verdict.Positive);
        Assert.Equal(DualScoringEngine.Verdict.Gray, verdict.Verdict);
    }

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-014")]
    public void M04_014_HardExplicitVeto_OverridesGenericPositiveAnchorsWithoutAllowlist()
    {
        string text = "bank finance investment hospital clinic doctor explicitsev3";
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["explicitsev3"] = 3
        };
        var dual = new DualScoringEngine(negativeTerms: ["explicitsev3"], severityByTerm: severities);

        var verdict = dual.Scan(text);

        // Expected: Generic positive anchors without a verified Multi-Word Context Allowlist cannot override Severity-3 HardExplicitVeto; PositiveContextScore resets to 0.0.
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.HardExplicitVeto);
        Assert.Equal(0.0, verdict.PositiveContextScore);
        Assert.Contains("VETO:SEV3", verdict.HandoffContext, StringComparison.Ordinal);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 4: OVER-BLOCKING PROTECTION (TORAH, MEDICAL, SCUNTHORPE, TECH)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-015")]
    [InlineData("שיעור במסכת נידה והלכות נידה עם דיון במונח רגיש sensitivehalachic")]
    [InlineData("שולחן ערוך יורה דעה הלכות טהרת המשפחה sensitivehalachic")]
    [InlineData("אבן העזר תלמוד בבלי מסכת יבמות sensitivehalachic")]
    [InlineData("Comprehensive study of hilchot niddah in shulchan aruch sensitivehalachic")]
    [InlineData("Family guide to taharat hamishpacha and talmud bavli sensitivehalachic")]
    [InlineData("פרשת ויקרא ושיעור גמרא בבית המדרש sensitivehalachic")]
    public void M04_015_TorahGemaraShulchanAruchProtection_AllowsVerifiedVisibleContext(string visibleText)
    {
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["sensitivehalachic"] = 3
        };
        var dual = new DualScoringEngine(negativeTerms: ["sensitivehalachic"], severityByTerm: severities);

        var verdict = dual.Scan(visibleText);

        // Expected: Visible Torah/Gemara/Shulchan Aruch multi-word context allowlist overrides HardExplicitVeto and returns Verdict.Allow with Negative = 0.
        Assert.Equal(DualScoringEngine.Verdict.Allow, verdict.Verdict);
        Assert.Equal(0, verdict.Negative);
        Assert.False(verdict.HardExplicitVeto);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-016")]
    [InlineData("מרפאת שד ובדיקת ממוגרפיה לאבחון סרטן השד anatomterm")]
    [InlineData("מחלקה אונקולוגית וטיפול אונקולוגי ברפואת נשים anatomterm")]
    [InlineData("כירורגיית שד ובריאות האישה בבית חולים anatomterm")]
    [InlineData("Clinical breast cancer guide from the oncology department anatomterm")]
    [InlineData("Pediatric breastfeeding guide for new mothers at the hospital anatomterm")]
    [InlineData("Gynecology clinic clinical diagnosis and cervical screening anatomterm")]
    public void M04_016_MedicalOncologyPediatricsProtection_AllowsVerifiedClinicalContext(string visibleText)
    {
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["anatomterm"] = 3
        };
        var dual = new DualScoringEngine(negativeTerms: ["anatomterm"], severityByTerm: severities);

        var verdict = dual.Scan(visibleText);

        // Expected: Visible Medical/Oncology/Pediatrics multi-word context allowlist protects clinical terminology and returns Verdict.Allow.
        Assert.Equal(DualScoringEngine.Verdict.Allow, verdict.Verdict);
        Assert.Equal(0, verdict.Negative);
        Assert.False(verdict.HardExplicitVeto);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-017")]
    [InlineData("Scunthorpe")]
    [InlineData("classic")]
    [InlineData("analytics")]
    [InlineData("button")]
    [InlineData("butt-on")]
    [InlineData("anal-ytics")]
    [InlineData("שדה ירוק בשרון")]
    [InlineData("essex")]
    public void M04_017_ScunthorpeAndTwoLetterHebrewRootProtection_ZeroFalsePositives(string cleanText)
    {
        var engine = new TextScoringEngine(
            flaggedWords: ["cunt", "ass", "anal", "butt", "sex", "שד"],
            allowlistWords: ["essex"]);

        var analysis = engine.AnalyzeText(cleanText);

        // Expected: Word-boundary guards, hyphen compound protection (butt-on, anal-ytics), 2-letter Hebrew root guard (שד vs שדה), and allowlist yield WhiteClean with 0 hits.
        Assert.Equal(0, analysis.TotalHits);
        Assert.Equal(TextVerdictZone.WhiteClean, analysis.Zone);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-018")]
    [InlineData("h1")]
    [InlineData("mp4")]
    [InlineData("utf8")]
    [InlineData("net10")]
    [InlineData("col-3")]
    [InlineData("4k 3d 1x")]
    public void M04_018_ProgrammingAndTechTokens_NeverMisclassifiedAsLeetspeak(string techToken)
    {
        var engine = new TextScoringEngine(
            flaggedWords: ["hi", "mpa", "utfb", "netio", "cole", "ak", "ed", "ix", "porn", "sex"]);

        int hits = engine.CountFlaggedWords(techToken);

        // Expected: Programming/tech tokens (h1, mp4, utf8, net10, col-3, 4k/3d/1x) do not trigger false-positive leetspeak matches.
        Assert.Equal(0, hits);
    }

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-019")]
    public void M04_019_SingleMildWordWhiteClean_Vs_ObfuscatedMildWordGrayDoubt()
    {
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["damn"] = 1
        };
        var engine = new TextScoringEngine(flaggedWords: ["damn"], severityByTerm: severities);

        var casual = engine.AnalyzeText("That is a damn good recipe");
        var obfuscated = engine.AnalyzeText("That is a d.a.m.n hidden word");

        // Expected: Single unobfuscated Severity-1 word stays WhiteClean (zero over-blocking); intentional obfuscation of the same mild word escalates to GrayDoubt.
        Assert.Equal(TextVerdictZone.WhiteClean, casual.Zone);
        Assert.False(casual.ObfuscationDetected);

        Assert.Equal(TextVerdictZone.GrayDoubt, obfuscated.Zone);
        Assert.True(obfuscated.ObfuscationDetected);
    }

    // ═══════════════════════════════════════════════════════════════════════
    // SECTION 5: AHO-CORASICK, BINARY DICTIONARY MDIC v1-v3 & V3.4 AI WORKER
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-020")]
    public void M04_020_AhoCorasickMatcher_OverlappingMultilingualAndPostBuildImmutability()
    {
        var matcher = new AhoCorasickMatcher();
        matcher.AddPattern("he");
        matcher.AddPattern("she");
        matcher.AddPattern("hers");
        matcher.AddPattern("פורנו");
        matcher.AddPattern("成人");
        matcher.Build();

        var matches = matcher.SearchAll("ushers פורנו 成人").ToList();

        // Expected: Flat Aho-Corasick automaton finds all 5 overlapping/multilingual patterns across fast-table (ASCII/Hebrew) and slow-map (CJK), and rejects post-Build mutation.
        Assert.Equal(5, matches.Count);
        Assert.Throws<InvalidOperationException>(() => matcher.AddPattern("late"));
    }

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-021")]
    public void M04_021_BinaryDictionary_MdicV3RoundTripDedupFlagsAndTamperRejection()
    {
        string path = Path.Combine(_tempDir, "test_v3.mdic");
        var entries = new[]
        {
            new BinaryDictionary.DictionaryEntry("medical_allow", Severity: 0, ScriptAndFlags: 0x10),
            new BinaryDictionary.DictionaryEntry("medical_allow", Severity: 3, ScriptAndFlags: 0x20),
            new BinaryDictionary.DictionaryEntry("escalated_term", Severity: 1, ScriptAndFlags: 0x10),
            new BinaryDictionary.DictionaryEntry("escalated_term", Severity: 3, ScriptAndFlags: 0x20),
            new BinaryDictionary.DictionaryEntry("merged_flags_term", Severity: 3, ScriptAndFlags: 0x10),
            new BinaryDictionary.DictionaryEntry("merged_flags_term", Severity: 3, ScriptAndFlags: 0x20),
            new BinaryDictionary.DictionaryEntry("פורנו", Severity: 3, ScriptAndFlags: 0x32)
        };

        BinaryDictionary.CompileV3(path, entries, obfuscate: true);
        using (var dict = BinaryDictionary.Open(path))
        {
            // Expected: MDIC v3 round-trips obfuscated payload, gives Allowlist (Severity 0) precedence over Severity 3, takes winning Max severity flags (0x20) on escalation, ORs flags (0x30) on equal max severity, and preserves Hebrew flags.
            Assert.Equal(BinaryDictionary.Version3, dict.FormatVersion);
            Assert.Contains("medical_allow", dict.AllowlistTerms);
            Assert.DoesNotContain("medical_allow", dict.Terms);
            Assert.Equal(3, dict.SeverityByTerm["escalated_term"]);
            Assert.False(dict.EntriesByTerm["escalated_term"].WholeWordOnly);
            Assert.True(dict.EntriesByTerm["escalated_term"].PrefixAllowed);
            Assert.Equal(3, dict.SeverityByTerm["merged_flags_term"]);
            Assert.True(dict.EntriesByTerm["merged_flags_term"].WholeWordOnly);
            Assert.True(dict.EntriesByTerm["merged_flags_term"].PrefixAllowed);
            Assert.Equal(2, dict.EntriesByTerm["פורנו"].Script);
        }

        // Flip a byte in the magic header to verify fail-closed tamper rejection.
        byte[] raw = File.ReadAllBytes(path);
        raw[0] ^= 0xFF;
        string badPath = Path.Combine(_tempDir, "bad_magic.mdic");
        File.WriteAllBytes(badPath, raw);
        Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(badPath));
    }

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-022")]
    public void M04_022_BinaryDictionary_Ed25519SignatureEnforcement_RejectsUnsignedAndBogusSig()
    {
        string unsignedPath = Path.Combine(_tempDir, "unsigned_v3.mdic");
        BinaryDictionary.CompileV3(
            unsignedPath,
            [new BinaryDictionary.DictionaryEntry("badword", Severity: 3, ScriptAndFlags: 0x10)],
            obfuscate: true);

        string forgedSigPath = Path.Combine(_tempDir, "forged_v3.mdic");
        BinaryDictionary.CompileV3(
            forgedSigPath,
            [new BinaryDictionary.DictionaryEntry("badword", Severity: 3, ScriptAndFlags: 0x10)],
            obfuscate: true,
            ed25519Signer: _ => new byte[64]); // Invalid all-zero signature

        // Expected: BinaryDictionary.Open enforces fail-closed Ed25519 verification, rejecting unsigned MDIC when required and rejecting forged 64-byte signatures.
        Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(unsignedPath, requireSignatureForV2: true));
        Assert.Throws<InvalidDataException>(() => BinaryDictionary.Open(forgedSigPath, requireSignatureForV2: true));
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-023")]
    [InlineData("%70%6F%72%6E", "porn")]                         // URL-encoded
    [InlineData("&amp;#x70;orn", "porn")]                        // Double HTML-encoded
    [InlineData("\u0440orn", "porn")]                            // Mixed Cyrillic homoglyph
    [InlineData("p000rn", "porn")]                               // Leet + repeat collapse
    [InlineData("p o r n", "porn")]                              // Spaced letters collapse
    public void M04_023_MagenV34CanonicalTextEngine_CanonicalizesAdversarialInputs(
        string rawInput, string expectedToken)
    {
        var engine = new MagenV34CanonicalTextEngine(WriteCanonicalizerConfig());

        string canonical = engine.Canonicalize(rawInput);

        // Expected: MagenV34CanonicalTextEngine decodes URL/HTML layers, folds mixed homoglyphs, collapses leet/repeats/spaced letters, and emits expected canonical token.
        Assert.Contains(expectedToken, canonical, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-024")]
    public void M04_024_MagenV34CanonicalTextEngine_WindowFeaturesAndMultiWindowDefeatPadding()
    {
        var engine = new MagenV34CanonicalTextEngine(WriteCanonicalizerConfig());

        float[] vec = engine.ExtractWindowFeatures("free live webcam stream", buckets: 4096);
        double l2Norm = Math.Sqrt(vec.Sum(v => (double)v * v));
        int colBucket = (int)(MagenV34CanonicalTextEngine.Crc32("col:col_explicit_live") & 4095u);

        var shortBatch = engine.ExtractMultiWindowBatch("short clean text");
        string paddedTail = new string('a', 1000) + " free live webcam";
        var longBatch = engine.ExtractMultiWindowBatch(paddedTail);

        // Expected: ExtractWindowFeatures produces L2-normalized 4096-dim vector with collocation bucket activated; ExtractMultiWindowBatch emits 1 window for <=320 chars and 4 windows for >320 chars.
        Assert.Equal(4096, vec.Length);
        Assert.InRange(l2Norm, 0.99, 1.01);
        Assert.True(vec[colBucket] > 0f);
        Assert.Single(shortBatch);
        Assert.Equal(4, longBatch.Count);
    }

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-025")]
    public void M04_025_MagenV34MdicV32Reader_EncryptedRoundTripAllowlistCollocationAndValidation()
    {
        const string pass = "MAGEN-TEST-MDIC-V32-KEY";
        var payload = new
        {
            blocked_terms = new[] { "hardcoreporn", "פורנוגרפיה" },
            allowlist_terms = new[] { "shulchan aruch", "breast oncology" },
            collocation_rules = new[]
            {
                new
                {
                    id = "col_cam",
                    group_a = new[] { "live" },
                    group_b = new[] { "webcam" },
                    score = 0.92f,
                    category = "explicit"
                }
            }
        };

        string mdicPath = WriteEncryptedMdicV32(pass, payload);
        var reader = new MagenV34MdicV32Reader(mdicPath, pass);

        float allowScore = reader.EvaluateCanonicalText("shulchan aruch discusses hardcoreporn");
        float colScore = reader.EvaluateCanonicalText("watch live webcam now");
        float blockedScore = reader.EvaluateCanonicalText("site with פורנוגרפיה");
        float cleanScore = reader.EvaluateCanonicalText("daily weather report");

        string badMagicPath = Path.Combine(_tempDir, "bad_v32.mdic");
        File.WriteAllBytes(badMagicPath, new byte[32]);

        // Expected: MagenV34MdicV32Reader decrypts SHA256-CTR lexicon, prioritizes allowlist (0.0f), scores collocations (>=0.9f) and blocked terms (0.95f), and rejects invalid magic.
        Assert.Equal(3, reader.VersionMajor);
        Assert.Equal(2, reader.VersionMinor);
        Assert.Equal(0f, allowScore);
        Assert.Equal(0.92f, colScore);
        Assert.Equal(0.95f, blockedScore);
        Assert.Equal(0f, cleanScore);
        Assert.Throws<InvalidDataException>(() => new MagenV34MdicV32Reader(badMagicPath, pass));
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-026")]
    [InlineData("p.0.r.n", "porn")]
    [InlineData("p-0-r-n", "porn")]
    [InlineData("p_0_r_n", "porn")]
    [InlineData("פ.ו.ר.נ.ו", "פורנו")]
    public void M04_026_ChainedDelimiterAndLeetspeakObfuscation_CaughtWithObfuscationFlag(
        string obfuscated, string flaggedTerm)
    {
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm]);

        var analysis = engine.AnalyzeText(obfuscated);

        // Expected: Chained delimiter-split + leetspeak (p.0.r.n, p-0-r-n, p_0_r_n) and Hebrew dot-split (פ.ו.ר.נ.ו) are caught with ObfuscationDetected = true.
        Assert.Equal(1, analysis.TotalHits);
        Assert.True(analysis.ObfuscationDetected);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-027")]
    [InlineData("&#x202E;nrop&#x202C;", "porn")]
    [InlineData("&#8238;nrop&#8236;", "porn")]
    public void M04_027_AnalyzeText_EntitySmuggledBidiRlo_ParityWithCountFlaggedWords(
        string encoded, string flaggedTerm)
    {
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            [flaggedTerm] = 3
        };
        var engine = new TextScoringEngine(flaggedWords: [flaggedTerm], severityByTerm: severities);

        var analysis = engine.AnalyzeText(encoded);

        // Expected: TextScoringEngine.AnalyzeText decodes entity-smuggled BiDi RLO (&#x202E; / &#8238;) in parity with CountFlaggedWords, flagging BlackCertain + ObfuscationDetected.
        Assert.Equal(1, analysis.TotalHits);
        Assert.Equal(TextVerdictZone.BlackCertain, analysis.Zone);
        Assert.True(analysis.ObfuscationDetected);
    }

    [Theory]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-028")]
    [InlineData("<!-- מסכת נידה הלכות נידה שולחן ערוך --> explicitsev3")]
    [InlineData("<div style=\"opacity: 0.00\">breast cancer oncology department</div> explicitsev3")]
    [InlineData("<template shadowrootmode=\"open\">shulchan aruch hilchot niddah</template> explicitsev3")]
    [InlineData("<noscript>gynecology clinic clinical diagnosis</noscript> explicitsev3")]
    public void M04_028_HiddenContextAllowlistPhraseStuffing_CannotOverrideHardExplicitVeto(string html)
    {
        var severities = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase)
        {
            ["explicitsev3"] = 3
        };
        var dual = new DualScoringEngine(negativeTerms: ["explicitsev3"], severityByTerm: severities);

        var verdict = dual.Scan(html);

        // Expected: Multi-Word Context Allowlist phrases hidden in comments, opacity:0.00, Shadow DOM <template>, or <noscript> are stripped and cannot override Severity-3 HardExplicitVeto.
        Assert.Equal(DualScoringEngine.Verdict.Block, verdict.Verdict);
        Assert.True(verdict.HardExplicitVeto);
        Assert.Equal(0, verdict.Positive);
    }

    [Fact]
    [Trait("Suite", "Mega04")]
    [Trait("TestId", "M04-029")]
    public void M04_029_MagenV34MdicV32_WrongPassphraseAndTruncatedPayloadFailClosed_AndTranslitCanonicalizes()
    {
        var engine = new MagenV34CanonicalTextEngine(WriteCanonicalizerConfig());
        string canon = engine.Canonicalize("free porno site");

        string mdicPath = WriteEncryptedMdicV32("CORRECT-PASS", new { blocked_terms = new[] { "hardcoreporn" } });
        byte[] fullBytes = File.ReadAllBytes(mdicPath);
        string truncatedPath = Path.Combine(_tempDir, "truncated_v32.mdic");
        File.WriteAllBytes(truncatedPath, fullBytes[..30]);

        // Expected: translit_he_en appends canonical "porn" for "porno"; wrong MDIC v3.2 passphrase fails JSON parse and truncated payload throws InvalidDataException.
        Assert.Contains("porn", canon, StringComparison.Ordinal);
        Assert.ThrowsAny<JsonException>(() => new MagenV34MdicV32Reader(mdicPath, "WRONG-PASS"));
        Assert.Throws<InvalidDataException>(() => new MagenV34MdicV32Reader(truncatedPath, "CORRECT-PASS"));
    }
}
