namespace Magen.FastPath;

using System.Globalization;
using System.Net;
using Magen.Shared;

/// <summary>
/// ZERO-DAY DNS HEURISTIC ANALYZER (Magen 3.2 Hardened — Scunthorpe-Safe Token Boundary Matching).
/// Runs in sub-microsecond time ONLY for unknown domains that missed static/categorized lists.
/// Defends against brand-new clones, DGA botnets, explicit TLDs, and IDN/Punycode homographs.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Fixes [R10-P1-01] (Scunthorpe Problem) where substring Contains() matched short tokens like
///   "horny" inside benign words like "thorny-problems.org".
/// - How: Splits domain labels on real separators ('.' and '-') in zero-allocation Span&lt;char&gt; loops.
///   Short tokens (&lt;= 5 chars) require exact whole-token equality; free substring match is permitted
///   ONLY for unambiguous long tokens (&gt;= 7 chars such as "pornhub", "xvideos", "onlyfans", "chaturbate").
/// - Why: Eliminates false-positive blocking of benign academic, medical, and technical domains while
///   preserving zero-day detection of adult/gambling/bypass clones.
/// </remarks>
internal static class DnsHeuristicAnalyzer
{
    private static readonly IdnMapping Idn = new();

    private static readonly string[] ExplicitAdultTlds =
    [
        ".xxx", ".porn", ".adult", ".sex", ".sexy"
    ];

    // Magen 3.3 P0 fix: Ambiguous TLDs (.tube, .cam, .cams) emit a Soft Prior (VerdictKind.Unclear + elevated risk)
    // instead of Hard Block so legitimate tech/video/camera domains are inspected by L2-L4 rather than false-blocked.
    private static readonly string[] SoftPriorAdultTlds =
    [
        ".tube", ".cam", ".cams"
    ];

    private static readonly string[] SoftPriorAdultTokens =
    [
        "livecam"
    ];

    private static readonly string[] ExplicitGamblingTlds =
    [
        ".casino", ".bet", ".poker", ".bingo", ".lotto"
    ];

    private static readonly string[] AbusedCheapTlds =
    [
        ".top", ".xyz", ".click", ".gq", ".tk", ".ml", ".cf", ".ga", ".buzz", ".icu", ".cfd", ".sbs"
    ];

    // Exact-token-only adult words (<= 6 chars): MUST match a full dot/hyphen-delimited token!
    // Prevents "horny" matching "thorny-problems.org" or "porno" matching innocent substrings.
    private static readonly string[] ExactTokenAdultWords =
    [
        "xnxx", "tube8", "cam4", "hentai", "rule34", "porno", "horny", "sexil", "pornil", "xxx", "escort", "escorts"
    ];

    // Unambiguous long adult substrings (>= 7 chars): zero benign English/Hebrew superstrings.
    private static readonly string[] LongSubstringAdultTokens =
    [
        "pornhub", "xvideos", "xhamster", "redtube", "youporn", "spankbang",
        "chaturbate", "stripchat", "bongacams", "livejasmin", "onlyfans",
        "brazzers", "bangbros", "naughtyamerica", "sexvideo", "sexcam",
        "escortil", "milfporn", "hardcoreporn", "freeporn",
        "gayporn", "analporn"
    ];

    private static readonly string[] ExactTokenGamblingWords =
    [
        "bet365", "1xbet", "betway", "unibet", "bwin"
    ];

    private static readonly string[] LongSubstringGamblingTokens =
    [
        "888casino", "pokerstars", "betfair", "williamhill", "draftkings", "fanduel",
        "onlinecasino", "freespins", "slotsonline", "livecasino", "casinobonus",
        "sportbet", "bettingonline", "himurim"
    ];

    private static readonly string[] LongSubstringBypassTokens =
    [
        "unblockproxy", "hideproxy", "croxyproxy", "blockaway", "plainproxies",
        "webproxy", "freevpn", "doh-resolver", "dns-over-https", "torproxy"
    ];

    private static readonly HashSet<string> KnownDohEndpoints = new(StringComparer.Ordinal)
    {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "2606:4700:4700::1111", "2606:4700:4700::1001",
        "2001:4860:4860::8888", "2001:4860:4860::8844",
        "2620:fe::fe", "2620:fe::9",
        "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
        "dns.quad9.net", "doh.opendns.com", "doh.cleanbrowsing.org", "dns.adguard.com", "dns.nextdns.io"
    };

    private static readonly string[] SensitiveBrands =
    [
        "google", "paypal", "microsoft", "apple", "leumi", "hapoalim",
        "discount", "clalit", "maccabi", "gov", "btl", "taxes", "whatsapp", "bank"
    ];

    public static DnsDecision Analyze(string canonical, double intensity)
    {
        if (string.IsNullOrEmpty(canonical) || canonical.Length < 4)
            return DnsDecision.Unclear;

        // 0. IP-literal & Known Public DoH bypass endpoints (exact + subdomain suffix match).
        if (IsKnownDohEndpoint(canonical))
        {
            return new DnsDecision(
                VerdictKind.Block,
                DnsCategory.DohVpnBypass,
                $"doh-endpoint:{canonical}",
                DnsDecisionSource.HeuristicAnalyzer,
                0.98);
        }

        if (IsIpLiteral(canonical) && intensity >= 45.0)
        {
            return new DnsDecision(
                VerdictKind.Block,
                DnsCategory.DohVpnBypass,
                "ip-literal-bypass",
                DnsDecisionSource.HeuristicAnalyzer,
                0.91);
        }

        // 1. Explicit Adult TLDs — ALWAYS BLOCK (0..100).
        for (var i = 0; i < ExplicitAdultTlds.Length; i++)
        {
            if (canonical.EndsWith(ExplicitAdultTlds[i], StringComparison.Ordinal))
            {
                return new DnsDecision(
                    VerdictKind.Block,
                    DnsCategory.Adult,
                    $"tld:{ExplicitAdultTlds[i]}",
                    DnsDecisionSource.HeuristicAnalyzer,
                    0.98);
            }
        }

        // 2. Explicit Gambling TLDs — BLOCK at intensity >= 15.
        if (intensity >= 15.0)
        {
            for (var i = 0; i < ExplicitGamblingTlds.Length; i++)
            {
                if (canonical.EndsWith(ExplicitGamblingTlds[i], StringComparison.Ordinal))
                {
                    return new DnsDecision(
                        VerdictKind.Block,
                        DnsCategory.Gambling,
                        $"tld:{ExplicitGamblingTlds[i]}",
                        DnsDecisionSource.HeuristicAnalyzer,
                        0.95);
                }
            }
        }

        // 3. Scunthorpe-Safe Zero-Day Lexical Detection ([R10-P1-01]):
        //    a) Short tokens require whole dot/hyphen-delimited label token equality.
        //    b) Long unambiguous tokens (>= 7 chars) allow substring matching.
        ReadOnlySpan<char> span = canonical.AsSpan();
        if (TryMatchExactToken(span, ExactTokenAdultWords, out var matchedAdultExact))
        {
            return new DnsDecision(
                VerdictKind.Block,
                DnsCategory.Adult,
                $"lex-adult-tok:{matchedAdultExact}",
                DnsDecisionSource.HeuristicAnalyzer,
                0.96);
        }

        for (var i = 0; i < LongSubstringAdultTokens.Length; i++)
        {
            if (canonical.Contains(LongSubstringAdultTokens[i], StringComparison.Ordinal))
            {
                return new DnsDecision(
                    VerdictKind.Block,
                    DnsCategory.Adult,
                    $"lex-adult:{LongSubstringAdultTokens[i]}",
                    DnsDecisionSource.HeuristicAnalyzer,
                    0.96);
            }
        }

        if (intensity >= 15.0)
        {
            if (TryMatchExactToken(span, ExactTokenGamblingWords, out var matchedGambleExact))
            {
                return new DnsDecision(
                    VerdictKind.Block,
                    DnsCategory.Gambling,
                    $"lex-gambling-tok:{matchedGambleExact}",
                    DnsDecisionSource.HeuristicAnalyzer,
                    0.92);
            }

            for (var i = 0; i < LongSubstringGamblingTokens.Length; i++)
            {
                if (canonical.Contains(LongSubstringGamblingTokens[i], StringComparison.Ordinal))
                {
                    return new DnsDecision(
                        VerdictKind.Block,
                        DnsCategory.Gambling,
                        $"lex-gambling:{LongSubstringGamblingTokens[i]}",
                        DnsDecisionSource.HeuristicAnalyzer,
                        0.92);
                }
            }
        }

        for (var i = 0; i < LongSubstringBypassTokens.Length; i++)
        {
            if (canonical.Contains(LongSubstringBypassTokens[i], StringComparison.Ordinal))
            {
                return new DnsDecision(
                    VerdictKind.Block,
                    DnsCategory.DohVpnBypass,
                    $"lex-bypass:{LongSubstringBypassTokens[i]}",
                    DnsDecisionSource.HeuristicAnalyzer,
                    0.94);
            }
        }

        // 4. IDN / Punycode (xn--) & raw Unicode mixed-script homograph spoofing detection.
        // SCR-20261222-08 / HIGH-55 Round-2: Use SIMD Ascii.IsValid so raw non-ASCII Unicode hosts
        // (e.g. from HTTP Host/URL) cannot bypass CheckIdnHomograph while keeping ASCII hot path zero-alloc.
        if (canonical.Contains("xn--", StringComparison.Ordinal) || !System.Text.Ascii.IsValid(canonical))
        {
            var homograph = CheckIdnHomograph(canonical);
            if (homograph.Verdict == VerdictKind.Block)
                return homograph;
        }

        // 4b. Subdomain DGA & Hex/Base32 DNS tunneling check (intensity >= 45).
        if (intensity >= 45.0 && IsHighEntropySubdomain(span, out var tunnelReason))
        {
            return new DnsDecision(
                VerdictKind.Block,
                DnsCategory.MalwarePhishing,
                tunnelReason,
                DnsDecisionSource.HeuristicAnalyzer,
                0.90);
        }

        // 5. DGA Shannon-entropy + structural anomaly check (intensity >= 45).
        if (intensity >= 45.0)
        {
            var sld = ExtractSecondLevelLabel(span);
            if (sld.Length >= 12)
            {
                var entropy = ComputeShannonEntropy(sld);
                var digitCount = 0;
                var vowelCount = 0;
                var maxConsonantRun = 0;
                var curConsonantRun = 0;

                for (var i = 0; i < sld.Length; i++)
                {
                    var c = sld[i];
                    if (c is >= '0' and <= '9')
                    {
                        digitCount++;
                        curConsonantRun = 0;
                    }
                    else if (c is 'a' or 'e' or 'i' or 'o' or 'u' or 'y')
                    {
                        vowelCount++;
                        curConsonantRun = 0;
                    }
                    else if (c is >= 'a' and <= 'z')
                    {
                        curConsonantRun++;
                        if (curConsonantRun > maxConsonantRun)
                            maxConsonantRun = curConsonantRun;
                    }
                    else
                    {
                        curConsonantRun = 0;
                    }
                }

                var hasAbusedTld = EndsWithAny(canonical, AbusedCheapTlds);
                var vowelRatio = (double)vowelCount / sld.Length;
                var digitRatio = (double)digitCount / sld.Length;

                var dgaScore = 0.0;
                if (entropy >= 3.85 && sld.Length >= 14) dgaScore += 0.45;
                if (maxConsonantRun >= 6) dgaScore += 0.30;
                if (vowelRatio < 0.12 && sld.Length >= 14) dgaScore += 0.25;
                if (digitRatio >= 0.30 && entropy >= 3.5) dgaScore += 0.25;
                if (hasAbusedTld) dgaScore += 0.25;

                var threshold = intensity >= 75.0 ? 0.75 : 0.90;
                if (dgaScore >= threshold)
                {
                    return new DnsDecision(
                        VerdictKind.Block,
                        DnsCategory.MalwarePhishing,
                        $"dga:H={entropy:F2},cr={maxConsonantRun}",
                        DnsDecisionSource.HeuristicAnalyzer,
                        Math.Min(0.99, dgaScore));
                }
            }
        }

        // 6. Soft-Prior Ambiguous Adult TLDs & Tokens (.tube, .cam, .cams, livecam):
        //    Return VerdictKind.Unclear with elevated prior risk (0.62) for downstream Bayesian fusion.
        for (var i = 0; i < SoftPriorAdultTlds.Length; i++)
        {
            if (canonical.EndsWith(SoftPriorAdultTlds[i], StringComparison.Ordinal))
            {
                return new DnsDecision(
                    VerdictKind.Unclear,
                    DnsCategory.Adult,
                    $"soft-prior-tld:{SoftPriorAdultTlds[i]}",
                    DnsDecisionSource.HeuristicAnalyzer,
                    0.62);
            }
        }

        for (var i = 0; i < SoftPriorAdultTokens.Length; i++)
        {
            if (canonical.Contains(SoftPriorAdultTokens[i], StringComparison.Ordinal))
            {
                return new DnsDecision(
                    VerdictKind.Unclear,
                    DnsCategory.Adult,
                    $"soft-prior-lex:{SoftPriorAdultTokens[i]}",
                    DnsDecisionSource.HeuristicAnalyzer,
                    0.62);
            }
        }

        return DnsDecision.Unclear;
    }

    /// <summary>
    /// Zero-allocation token-boundary matcher splitting domain labels ONLY on '.' and '-'.
    /// </summary>
    internal static bool TryMatchExactToken(ReadOnlySpan<char> canonical, string[] exactTokens, out string matched)
    {
        matched = string.Empty;
        int cursor = 0;
        while (cursor < canonical.Length)
        {
            while (cursor < canonical.Length && (canonical[cursor] == '.' || canonical[cursor] == '-'))
                cursor++;
            if (cursor >= canonical.Length)
                break;

            int start = cursor;
            while (cursor < canonical.Length && canonical[cursor] != '.' && canonical[cursor] != '-')
                cursor++;

            ReadOnlySpan<char> token = canonical[start..cursor];
            for (int i = 0; i < exactTokens.Length; i++)
            {
                if (token.Equals(exactTokens[i].AsSpan(), StringComparison.Ordinal))
                {
                    matched = exactTokens[i];
                    return true;
                }
            }
        }
        return false;
    }

    /// <summary>
    /// SCR-20261222-08 / HIGH-55 (What/How/Why):
    /// - What: Per-label isolated IDN punycode decoding and expanded Unicode script homograph detection.
    /// - How: Splits canonical on '.' first and decodes each label independently so an adjacent malformed
    ///   xn-- label cannot throw and abort inspection of sibling labels; flags undecodable xn-- labels fail-closed
    ///   and detects Cyrillic (including Supplement U+0500-U+052F &amp; Extended), Greek (+Extended), Armenian,
    ///   Cherokee, and Latin Extended confusables.
    /// - Why: Closes HIGH-55 IDN homograph bypasses via malformed neighbor labels and missing Unicode blocks.
    /// </summary>
    private static DnsDecision CheckIdnHomograph(string canonical)
    {
        // SCR-20261222-08 / HIGH-55 Round-2 (P3 + FINDING-R5):
        // Zero-alloc ReadOnlySpan<char> label iteration for ASCII hot path; explicit bare "xn--" rejection;
        // evaluate FoldConfusables even when lHeb is paired with lLatinExt to close Hebrew+LatinExt bypass.
        ReadOnlySpan<char> remaining = canonical.AsSpan();
        bool hasMalformedPunycode = false;

        while (!remaining.IsEmpty)
        {
            int dot = remaining.IndexOf('.');
            ReadOnlySpan<char> rawLabel;
            if (dot >= 0)
            {
                rawLabel = remaining[..dot];
                remaining = remaining[(dot + 1)..];
            }
            else
            {
                rawLabel = remaining;
                remaining = ReadOnlySpan<char>.Empty;
            }

            if (rawLabel.IsEmpty)
                continue;

            ReadOnlySpan<char> labelSpan = rawLabel;
            string? decodedLabel = null;
            if (rawLabel.StartsWith("xn--", StringComparison.OrdinalIgnoreCase))
            {
                if (rawLabel.Length == 4)
                {
                    hasMalformedPunycode = true;
                    continue;
                }
                try
                {
                    decodedLabel = Idn.GetUnicode(rawLabel.ToString());
                    labelSpan = decodedLabel.AsSpan();
                }
                catch (ArgumentException)
                {
                    hasMalformedPunycode = true;
                    continue;
                }
            }

            var lLatin = false;
            var lLatinExt = false;
            var lCyr = false;
            var lGrk = false;
            var lArm = false;
            var lCher = false;
            var lHeb = false;

            for (int ci = 0; ci < labelSpan.Length; ci++)
            {
                char c = labelSpan[ci];
                if (c is >= 'a' and <= 'z') lLatin = true;
                else if (c is (>= '\u00C0' and <= '\u02AF') or (>= '\u1D00' and <= '\u1DBF') or (>= '\u1E00' and <= '\u1EFF')) lLatinExt = true;
                else if (c is (>= '\u0400' and <= '\u052F') or (>= '\u1C80' and <= '\u1C8F') or (>= '\u2DE0' and <= '\u2DFF') or (>= '\uA640' and <= '\uA69F')) lCyr = true;
                else if (c is (>= '\u0370' and <= '\u03FF') or (>= '\u1F00' and <= '\u1FFF')) lGrk = true;
                else if (c is >= '\u0530' and <= '\u058F') lArm = true;
                else if (c is (>= '\u13A0' and <= '\u13FF') or (>= '\uAB70' and <= '\uABBF')) lCher = true;
                else if (c is >= '\u0590' and <= '\u05FF') lHeb = true;
            }

            int spoofScriptCount = (lCyr ? 1 : 0) + (lGrk ? 1 : 0) + (lArm ? 1 : 0) + (lCher ? 1 : 0);
            bool hasSpoofScript = spoofScriptCount > 0;

            if ((lLatin && hasSpoofScript) ||
                (lLatinExt && hasSpoofScript) ||
                (lHeb && hasSpoofScript) ||
                spoofScriptCount >= 2)
            {
                return new DnsDecision(
                    VerdictKind.Block,
                    DnsCategory.MalwarePhishing,
                    "idn:mixed-script-homograph",
                    DnsDecisionSource.HeuristicAnalyzer,
                    0.97);
            }

            if (hasSpoofScript || lLatinExt)
            {
                var labelSkeleton = FoldConfusables(decodedLabel ?? labelSpan.ToString());
                for (var i = 0; i < SensitiveBrands.Length; i++)
                {
                    if (labelSkeleton.Contains(SensitiveBrands[i], StringComparison.Ordinal))
                    {
                        return new DnsDecision(
                            VerdictKind.Block,
                            DnsCategory.MalwarePhishing,
                            $"idn:confusable-brand:{SensitiveBrands[i]}",
                            DnsDecisionSource.HeuristicAnalyzer,
                            0.95);
                    }
                }
            }
        }

        if (hasMalformedPunycode)
        {
            return new DnsDecision(
                VerdictKind.Block,
                DnsCategory.MalwarePhishing,
                "idn:malformed-punycode",
                DnsDecisionSource.HeuristicAnalyzer,
                0.92);
        }

        return DnsDecision.Unclear;
    }

    private static string FoldConfusables(string unicode)
    {
        Span<char> buf = unicode.Length <= 256 ? stackalloc char[unicode.Length] : new char[unicode.Length];
        for (var i = 0; i < unicode.Length; i++)
        {
            buf[i] = unicode[i] switch
            {
                // Cyrillic, Greek, Armenian, Cherokee & Latin-Extended confusables (SCR-20261222-08 / HIGH-55)
                '\u0430' or '\u03B1' or '\u0561' or '\u13AA' or '\u0251' or '\u00E0' or '\u00E1' or '\u00E2' or '\u00E3' or '\u00E4' or '\u00E5' => 'a',
                '\u0432' or '\u13CF' or '\u13F4' => 'b',
                '\u0441' or '\u03F2' or '\u13DF' or '\u00E7' => 'c',
                '\u0501' or '\u13A0' => 'd',
                '\u0435' or '\u0454' or '\u03B5' or '\u13AC' or '\u00E8' or '\u00E9' or '\u00EA' or '\u00EB' => 'e',
                '\u0584' or '\u0192' => 'f',
                '\u0573' or '\u0581' or '\u13BE' or '\u13C0' or '\u0261' => 'g',
                '\u04BB' or '\u043D' or '\u0570' or '\u13BB' or '\u13C2' => 'h',
                '\u0456' or '\u0457' or '\u03B9' or '\u0131' or '\u00EC' or '\u00ED' or '\u00EE' or '\u00EF' => 'i',
                '\u0458' or '\u0575' or '\u13AB' => 'j',
                '\u043A' or '\u03BA' or '\u13E6' => 'k',
                '\u04CF' or '\u04C0' or '\u13DD' or '\u13DE' or '\u0142' => 'l',
                '\u043C' or '\u13B7' or '\u026F' => 'm',
                '\u043F' or '\u0578' or '\u057C' or '\u00F1' => 'n',
                '\u043E' or '\u03BF' or '\u0585' or '\u00F2' or '\u00F3' or '\u00F4' or '\u00F5' or '\u00F6' or '\u014D' or '\u014F' => 'o',
                '\u0440' or '\u03C1' or '\u13E2' => 'p',
                '\u051B' or '\u0563' => 'q',
                '\u0433' or '\u044F' or '\u13A1' => 'r',
                '\u0455' or '\u13DA' or '\u13DC' => 's',
                '\u0442' or '\u03C4' or '\u13A2' => 't',
                '\u03C5' or '\u057D' or '\u057A' or '\u00F9' or '\u00FA' or '\u00FB' or '\u00FC' => 'u',
                '\u03BD' or '\u13DB' => 'v',
                '\u03C9' or '\u051D' or '\u13B3' => 'w',
                '\u0445' or '\u03C7' => 'x',
                '\u0443' or '\u13A9' or '\u00FD' or '\u00FF' => 'y',
                '\u13C3' => 'z',
                var c => c
            };
        }
        return new string(buf);
    }

    internal static ReadOnlySpan<char> ExtractSecondLevelLabel(ReadOnlySpan<char> canonical)
    {
        var lastDot = canonical.LastIndexOf('.');
        if (lastDot <= 0) return ReadOnlySpan<char>.Empty;

        var withoutTld = canonical[..lastDot];
        var prevDot = withoutTld.LastIndexOf('.');
        if (prevDot < 0) return withoutTld;

        var secondLabel = withoutTld[(prevDot + 1)..];
        if (canonical.Length - lastDot - 1 == 2 &&
            secondLabel.Length <= 3 &&
            prevDot > 0)
        {
            var beforeSecond = withoutTld[..prevDot];
            var thirdDot = beforeSecond.LastIndexOf('.');
            return thirdDot >= 0 ? beforeSecond[(thirdDot + 1)..] : beforeSecond;
        }

        return secondLabel;
    }

    internal static double ComputeShannonEntropy(ReadOnlySpan<char> label)
    {
        if (label.IsEmpty) return 0.0;
        Span<int> freq = stackalloc int[128];
        for (var i = 0; i < label.Length; i++)
        {
            var c = label[i];
            if (c < 128) freq[c]++;
        }

        double entropy = 0.0;
        double invLen = 1.0 / label.Length;
        for (var i = 0; i < 128; i++)
        {
            if (freq[i] == 0) continue;
            double p = freq[i] * invLen;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static bool EndsWithAny(string canonical, string[] suffixes)
    {
        for (var i = 0; i < suffixes.Length; i++)
        {
            if (canonical.EndsWith(suffixes[i], StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static bool IsKnownDohEndpoint(string canonical)
    {
        if (KnownDohEndpoints.Contains(canonical))
            return true;
        string trimmedIp = canonical.Length >= 2 && canonical[0] == '[' && canonical[^1] == ']' ? canonical[1..^1] : canonical;
        if (IPAddress.TryParse(trimmedIp, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
                ip = ip.MapToIPv4();
            if (KnownDohEndpoints.Contains(ip.ToString()))
                return true;
        }
        int dot = canonical.IndexOf('.');
        int hops = 0;
        while (dot > 0 && dot + 1 < canonical.Length && hops++ < 12)
        {
            string suffix = canonical[(dot + 1)..];
            if (KnownDohEndpoints.Contains(suffix))
                return true;
            int next = suffix.IndexOf('.');
            if (next < 0) break;
            dot = dot + 1 + next;
        }
        return false;
    }

    private static bool IsIpLiteral(string host)
    {
        if (host.Length < 2)
            return false;
        string trimmed = host.Length >= 2 && host[0] == '[' && host[^1] == ']' ? host[1..^1] : host;
        if (!IPAddress.TryParse(trimmed, out var ip))
            return false;
        if (ip.IsIPv4MappedToIPv6)
            ip = ip.MapToIPv4();
        // Allow local loopback, IPv6 link-local/ULA, and RFC1918 private LAN addresses.
        if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal)
            return false;
        byte[] bytes = ip.GetAddressBytes();
        if (bytes.Length == 16 && (bytes[0] & 0xFE) == 0xFC)
            return false; // IPv6 ULA fc00::/7
        if (bytes.Length == 4 &&
            (bytes[0] == 10 ||
             (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
             (bytes[0] == 192 && bytes[1] == 168)))
            return false;
        return true;
    }

    private static bool IsHighEntropySubdomain(ReadOnlySpan<char> canonical, out string reason)
    {
        reason = string.Empty;
        // Inspect ALL subdomain labels (not just the leftmost label) so prefixing "a." cannot hide tunneling.
        int lastDot = canonical.LastIndexOf('.');
        if (lastDot <= 0) return false;
        int sldDot = canonical[..lastDot].LastIndexOf('.');
        if (sldDot <= 0) return false; // Only 2 labels (no subdomain)

        ReadOnlySpan<char> subPart = canonical[..sldDot];
        int cursor = 0;
        while (cursor < subPart.Length)
        {
            int relDot = subPart[cursor..].IndexOf('.');
            ReadOnlySpan<char> sub = relDot < 0 ? subPart[cursor..] : subPart.Slice(cursor, relDot);
            cursor = relDot < 0 ? subPart.Length : cursor + relDot + 1;

            if (sub.Length < 24)
                continue;

            bool allHex = true;
            for (int i = 0; i < sub.Length; i++)
            {
                char c = sub[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                {
                    allHex = false;
                    break;
                }
            }
            if (allHex)
            {
                reason = "HexTunnel:subdomain";
                return true;
            }
            if (sub.Length >= 28 && ComputeShannonEntropy(sub) >= 4.15)
            {
                reason = "SubdomainDga:high-entropy";
                return true;
            }
        }
        return false;
    }
}
