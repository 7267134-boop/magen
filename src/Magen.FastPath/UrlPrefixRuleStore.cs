namespace Magen.FastPath;

using Magen.Shared;

/// <summary>
/// Layer L0.5 Bidirectional (Allow + Block) URL-Path / Prefix Radix Matcher (Magen 3.2 Hardened).
/// Matches reversed-host + path-segment prefixes in O(depth) with ZERO heap allocations on TryEvaluate:
/// - Parent-domain inheritance for sub-path rules ([R09-P1-01] / HIGH-03): a rule on
///   "example.com/explicit-gallery/" properly matches "cdn.example.com/explicit-gallery/img.jpg".
/// - Longest-prefix specificity (host depth + path depth): more specific subdomain or deeper path wins.
/// - Deny-bias at equal specificity (Block wins over Allow on same prefix).
/// - Intensity Monotonicity (Allow@I covers active &lt;= I; Block@I covers active &gt;= I).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Fixes HIGH-03 ([R09-P1-01]) where TryEvaluate only checked parent-domain root ("/") rules
///   and missed parent-domain sub-path rules on subdomains, and eliminates per-lookup string allocations.
/// - How: Walks reversed host labels directly over ReadOnlySpan&lt;char&gt; using Dictionary.GetAlternateLookup,
///   and at every matched parent-domain node containing a "/" sentinel child, descends the path-segment
///   sub-trie over normalized ReadOnlySpan&lt;char&gt; path segments with stackalloc char[512].
/// - Why: Closes subdomain bypasses (e.g. m.example.com/explicit/ bypassing example.com/explicit/) and
///   reduces hot-path GC allocations from ~578 B/call to 0 B/call.
/// </remarks>
internal sealed class UrlPrefixRuleStore : IUrlPrefixRuleStore, IDisposable
{
    private static readonly int StackBufferChars = 512;
    private static readonly int MaxTrieNodes = 65_536;
    private static readonly int MaxHostLabels = 16;
    private static readonly int MaxPathSegments = 32;
    private static readonly int MaxPersistedSuffixHops = 16;

    // Two-label Public Suffixes (e.g. .co.il, .ac.il, .gov.il) where rules MUST require >= 3 labels
    // so a rule can never match or be registered on a bare public suffix.
    private static readonly HashSet<string> TwoLabelPublicSuffixes = new(StringComparer.Ordinal)
    {
        "co.il", "ac.il", "gov.il", "org.il", "net.il", "muni.il", "k12.il", "idf.il",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "com.br", "co.jp"
    };

    private sealed class RuleEntry
    {
        public ActionDirective Directive;
        public byte IntensityBucket;
    }

    private sealed class TrieNode
    {
        public Dictionary<string, TrieNode>? Children;
        public RuleEntry? AllowRule;
        public RuleEntry? BlockRule;
    }

    private readonly TrieNode _root = new();
    private readonly ReaderWriterLockSlim _lock = new(LockRecursionPolicy.NoRecursion);
    private readonly IShardedVerdictStore? _verdictStore;
    private int _nodeCount;
    private int _disposed;

    internal int NodeCount => System.Threading.Volatile.Read(ref _nodeCount);

    public UrlPrefixRuleStore(IShardedVerdictStore? verdictStore = null)
    {
        _verdictStore = verdictStore;
    }

    public void AddRule(
        string hostAndPathPrefix,
        ActionDirective directive,
        byte intensityBucket = 50,
        bool persistToStore = false)
    {
        if (!TryParseHostAndPath(hostAndPathPrefix, out string host, out string path))
            return;

        // Public Suffix protection: refuse rules on bare TLDs or 2-label public suffixes (.co.il, .ac.il, .gov.il).
        if (IsBarePublicSuffix(host.AsSpan()))
            return;

        byte clampedIntensity = intensityBucket > 100 ? (byte)100 : intensityBucket;
        var tokens = BuildKeyTokens(host, path);
        if (tokens.Count == 0)
            return;

        _lock.EnterWriteLock();
        try
        {
            var node = _root;
            for (int i = 0; i < tokens.Count; i++)
            {
                node.Children ??= new Dictionary<string, TrieNode>(StringComparer.Ordinal);
                if (!node.Children.TryGetValue(tokens[i], out var next))
                {
                    if (_nodeCount >= MaxTrieNodes)
                        return; // Cap trie memory growth under adversarial rule floods
                    next = new TrieNode();
                    node.Children[tokens[i]] = next;
                    _nodeCount++;
                }
                node = next;
            }

            if (directive == ActionDirective.Allow)
            {
                node.AllowRule = new RuleEntry { Directive = ActionDirective.Allow, IntensityBucket = clampedIntensity };
            }
            else
            {
                node.BlockRule = new RuleEntry { Directive = directive, IntensityBucket = clampedIntensity };
            }
        }
        finally
        {
            _lock.ExitWriteLock();
        }

        if (persistToStore && _verdictStore is not null)
        {
            // SCR-20261213-01 (F-029) & SCR-20261226-17 (MED-73): Isolate explicit persisted prefix rules
            // from cache entries AND separate block/allow namespaces so Allow can never overwrite Block.
            string keyPrefix = directive == ActionDirective.Allow ? "rule:allow:" : "rule:block:";
            string canonicalPrefix = keyPrefix + BuildCanonicalPrefixKey(host, path);
            var (lo, hi) = _verdictStore.ComputeBlindKey(VerdictNamespace.UrlPrefix, canonicalPrefix);
            if (lo != 0UL)
            {
                TimeSpan ttl = directive == ActionDirective.Allow
                    ? Constants.DiskCacheTtlDomainAllow
                    : Constants.DiskCacheTtlDomainBlock;
                _verdictStore.Put(VerdictNamespace.UrlPrefix, lo, directive, clampedIntensity, ttl, secondaryHash64: hi);
            }
        }
    }

    public bool TryEvaluateUrl(string url, byte activeIntensity, out ActionDirective directive)
    {
        directive = ActionDirective.Allow;
        if (!TryParseHostAndPath(url, out string host, out string path))
            return false;

        return TryEvaluate(host, path, activeIntensity, out directive);
    }

    public bool TryEvaluate(string host, string pathAndQuery, byte activeIntensity, out ActionDirective directive)
    {
        directive = ActionDirective.Allow;
        if (string.IsNullOrWhiteSpace(host))
            return false;

        // Zero-allocation span normalization on the hot path.
        Span<char> hostBuf = stackalloc char[StackBufferChars];
        if (!TryNormalizeHostSpan(host.AsSpan(), hostBuf, out int hostLen))
        {
            string fallbackHost = NormalizeHost(host);
            if (fallbackHost.Length == 0) return false;
            return TryEvaluateNormalized(fallbackHost.AsSpan(), NormalizePath(pathAndQuery).AsSpan(), activeIntensity, out directive);
        }

        Span<char> pathBuf = stackalloc char[StackBufferChars];
        if (!TryNormalizePathSpan(pathAndQuery.AsSpan(), pathBuf, out int pathLen))
        {
            return TryEvaluateNormalized(hostBuf[..hostLen], NormalizePath(pathAndQuery).AsSpan(), activeIntensity, out directive);
        }

        return TryEvaluateNormalized(hostBuf[..hostLen], pathBuf[..pathLen], activeIntensity, out directive);
    }

    private bool TryEvaluateNormalized(
        ReadOnlySpan<char> normHost,
        ReadOnlySpan<char> normPath,
        byte activeIntensity,
        out ActionDirective directive)
    {
        directive = ActionDirective.Allow;
        if (normHost.IsEmpty)
            return false;

        bool matched = false;
        ActionDirective bestDirective = ActionDirective.Allow;
        int bestSpecificity = -1; // (pathDepth * 1024) + hostDepth: deeper path on parent ALWAYS beats root Allow on subdomain!
        int minRuleDepth = GetMinRuleLabelDepth(normHost);

        _lock.EnterReadLock();
        try
        {
            var node = _root;
            int hostEnd = normHost.Length;
            int labelDepth = 0;

            // Walk reversed host labels right-to-left: e.g. "il" -> "co" -> "news" -> "m"
            while (hostEnd > 0)
            {
                int dotIdx = normHost[..hostEnd].LastIndexOf('.');
                ReadOnlySpan<char> label = dotIdx >= 0
                    ? normHost.Slice(dotIdx + 1, hostEnd - dotIdx - 1)
                    : normHost[..hostEnd];

                hostEnd = dotIdx;
                if (label.IsEmpty)
                    continue;

                if (node.Children is null)
                    break;

                var altLookup = node.Children.GetAlternateLookup<ReadOnlySpan<char>>();
                if (!altLookup.TryGetValue(label, out var next))
                    break;

                node = next;
                labelDepth++;

                // HIGH-03 + Magen 3.3 Public Suffix protection:
                // Only evaluate path sub-tries at registrable domain depth (labelDepth >= 3 for *.co.il/*.ac.il/*.gov.il, >= 2 otherwise).
                if (labelDepth >= minRuleDepth &&
                    node.Children is not null &&
                    node.Children.TryGetValue("/", out var pathRoot))
                {
                    EvaluatePathSubTrie(
                        pathRoot,
                        normPath,
                        labelDepth,
                        activeIntensity,
                        ref matched,
                        ref bestDirective,
                        ref bestSpecificity);
                }
            }
        }
        finally
        {
            _lock.ExitReadLock();
        }

        if (matched)
        {
            directive = bestDirective;
            return true;
        }

        // 2. Fallback to L0.5 ShardedDiskVerdictStore (longest path prefix -> host root).
        if (_verdictStore is not null)
        {
            if (TryLookupPersistedPrefixes(new string(normHost), new string(normPath), activeIntensity, out directive))
                return true;
        }

        return false;
    }

    private static void EvaluatePathSubTrie(
        TrieNode pathRoot,
        ReadOnlySpan<char> normPath,
        int hostDepth,
        byte activeIntensity,
        ref bool matched,
        ref ActionDirective bestDirective,
        ref int bestSpecificity)
    {
        // Depth 0 = host root ("/"): pathDepth = 0 -> specificity = hostDepth
        if (TryPickNodeRule(pathRoot, activeIntensity, out var rootCandidate))
        {
            int spec = hostDepth;
            if (spec > bestSpecificity || (spec == bestSpecificity && rootCandidate != ActionDirective.Allow))
            {
                matched = true;
                bestDirective = rootCandidate;
                bestSpecificity = spec;
            }
        }

        var curr = pathRoot;
        int cursor = 0;
        int pathDepth = 0;

        while (cursor < normPath.Length)
        {
            while (cursor < normPath.Length && normPath[cursor] == '/')
                cursor++;
            if (cursor >= normPath.Length)
                break;

            int segStart = cursor;
            while (cursor < normPath.Length && normPath[cursor] != '/')
                cursor++;

            ReadOnlySpan<char> seg = normPath[segStart..cursor];
            if (seg.IsEmpty || curr.Children is null)
                break;

            var altLookup = curr.Children.GetAlternateLookup<ReadOnlySpan<char>>();
            if (!altLookup.TryGetValue(seg, out var next))
                break;

            curr = next;
            pathDepth++;

            if (TryPickNodeRule(curr, activeIntensity, out var segCandidate))
            {
                // Magen 3.3 P0 fix: pathDepth * 1024 + hostDepth guarantees a deeper path Block on a parent
                // domain ALWAYS beats a shallow root Allow on a subdomain; exact tie breaks via Deny-Bias.
                int spec = pathDepth * 1024 + hostDepth;
                if (spec > bestSpecificity || (spec == bestSpecificity && segCandidate != ActionDirective.Allow))
                {
                    matched = true;
                    bestDirective = segCandidate;
                    bestSpecificity = spec;
                }
            }
        }
    }

    private bool TryLookupPersistedPrefixes(
        string normHost,
        string normPath,
        byte activeIntensity,
        out ActionDirective directive)
    {
        directive = ActionDirective.Allow;
        if (_verdictStore is null)
            return false;

        var pathSegs = SplitPathSegments(normPath);

        // SCR-20261226-17 (MED-73): Honor full MaxPathSegments depth and check block keys before allow keys.
        int maxDepth = Math.Min(pathSegs.Count, MaxPathSegments);
        // Check deeper path prefixes across host hierarchy BEFORE shallower/root prefixes,
        // and never walk onto a bare Public Suffix (.co.il, .ac.il, .gov.il).
        for (int depth = maxDepth; depth >= 0; depth--)
        {
            string candidateHost = normHost;
            int suffixHops = 0;
            while (suffixHops++ < MaxPersistedSuffixHops && candidateHost.Contains('.') && !IsBarePublicSuffix(candidateHost.AsSpan()))
            {
                string suffixBody = depth == 0
                    ? candidateHost + "/"
                    : candidateHost + "/" + string.Join('/', pathSegs.Take(depth)) + "/";

                var (blo, bhi) = _verdictStore!.ComputeBlindKey(VerdictNamespace.UrlPrefix, "rule:block:" + suffixBody);
                if (blo != 0UL &&
                    _verdictStore.TryGet(VerdictNamespace.UrlPrefix, blo, activeIntensity, out var blockEntry, secondaryHash64: bhi) &&
                    !blockEntry.IsGraylist &&
                    blockEntry.Directive != ActionDirective.Allow)
                {
                    directive = blockEntry.Directive;
                    return true;
                }

                var (alo, ahi) = _verdictStore.ComputeBlindKey(VerdictNamespace.UrlPrefix, "rule:allow:" + suffixBody);
                if (alo != 0UL &&
                    _verdictStore.TryGet(VerdictNamespace.UrlPrefix, alo, activeIntensity, out var allowEntry, secondaryHash64: ahi) &&
                    !allowEntry.IsGraylist &&
                    allowEntry.Directive == ActionDirective.Allow)
                {
                    directive = ActionDirective.Allow;
                    return true;
                }

                // Legacy single-key fallback for pre-Wave-17 persisted rules.
                var (lo, hi) = _verdictStore.ComputeBlindKey(VerdictNamespace.UrlPrefix, "rule:" + suffixBody);
                if (lo != 0UL &&
                    _verdictStore.TryGet(VerdictNamespace.UrlPrefix, lo, activeIntensity, out var entry, secondaryHash64: hi) &&
                    !entry.IsGraylist)
                {
                    directive = entry.Directive;
                    return true;
                }
                int dot = candidateHost.IndexOf('.');
                if (dot < 0 || dot + 1 >= candidateHost.Length) break;
                candidateHost = candidateHost[(dot + 1)..];
            }
        }

        return false;
    }

    private static bool TryPickNodeRule(TrieNode node, byte activeIntensity, out ActionDirective directive)
    {
        if (node.BlockRule is not null && activeIntensity >= node.BlockRule.IntensityBucket)
        {
            directive = node.BlockRule.Directive;
            return true;
        }

        if (node.AllowRule is not null && activeIntensity <= node.AllowRule.IntensityBucket)
        {
            directive = ActionDirective.Allow;
            return true;
        }

        directive = ActionDirective.Allow;
        return false;
    }

    private static bool TryNormalizeHostSpan(ReadOnlySpan<char> rawHost, Span<char> dest, out int written)
    {
        written = 0;
        ReadOnlySpan<char> h = rawHost.Trim();
        if (h.IsEmpty) return false;

        int colon = h.LastIndexOf(':');
        if (colon > 0 && h[0] != '[' && h.IndexOf(':') == colon)
            h = h[..colon];

        h = h.TrimEnd('.');
        if (h.IsEmpty) return false;

        // Non-ASCII IDN falls back to DomainVerdictEngine.Normalize(string) for Punycode.
        for (int i = 0; i < h.Length; i++)
        {
            if (h[i] >= 0x80)
                return false;
        }

        if (h.Length > 4 &&
            (h[0] is 'w' or 'W') && (h[1] is 'w' or 'W') && (h[2] is 'w' or 'W') && h[3] == '.')
        {
            h = h[4..];
        }

        if (h.Length > dest.Length)
            return false;

        for (int i = 0; i < h.Length; i++)
            dest[i] = char.ToLowerInvariant(h[i]);

        written = h.Length;
        return true;
    }

    private static bool TryNormalizePathSpan(ReadOnlySpan<char> rawPath, Span<char> dest, out int written)
    {
        written = 0;
        ReadOnlySpan<char> p = rawPath.Trim();
        if (p.IsEmpty)
        {
            dest[0] = '/';
            written = 1;
            return true;
        }

        int q = p.IndexOfAny('?', '#');
        if (q >= 0) p = p[..q];

        // Fall back to full NormalizePath for percent-encoded, backslash, or dot-segment traversal paths.
        if (p.IndexOfAny('%', '\\') >= 0 || p.Contains("/.", StringComparison.Ordinal) || p.StartsWith(".", StringComparison.Ordinal))
            return false;

        int pos = 0;
        if (p.IsEmpty || p[0] != '/')
        {
            if (pos >= dest.Length) return false;
            dest[pos++] = '/';
        }

        if (pos + p.Length > dest.Length)
            return false;

        for (int i = 0; i < p.Length; i++)
            dest[pos++] = char.ToLowerInvariant(p[i]);

        written = pos;
        return true;
    }

    private static bool TryParseHostAndPath(string input, out string host, out string path)
    {
        host = string.Empty;
        path = "/";
        if (string.IsNullOrWhiteSpace(input))
            return false;

        string trimmed = input.Trim();
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
                return false;
            host = NormalizeHost(uri.Host);
            path = NormalizePath(uri.AbsolutePath);
            return host.Length > 0;
        }

        // SCR-20261226-17 (MED-77): Strip ?query/#fragment and userinfo@ before splitting host and path.
        int delimIdx = trimmed.IndexOfAny('/', '?', '#');
        string authority = delimIdx < 0 ? trimmed : trimmed[..delimIdx];
        string rawPath = delimIdx >= 0 && trimmed[delimIdx] == '/' ? trimmed[delimIdx..] : "/";
        int atIdx = authority.LastIndexOf('@');
        if (atIdx >= 0)
            authority = authority[(atIdx + 1)..];

        host = NormalizeHost(authority);
        path = NormalizePath(rawPath);
        return host.Length > 0;
    }

    private static string NormalizeHost(string rawHost)
    {
        if (string.IsNullOrWhiteSpace(rawHost))
            return string.Empty;

        string h = rawHost.Trim();
        int colon = h.LastIndexOf(':');
        if (colon > 0 && !h.StartsWith('[') && h.IndexOf(':') == colon)
            h = h[..colon];
        return DomainVerdictEngine.Normalize(h);
    }

    internal static bool IsBarePublicSuffix(ReadOnlySpan<char> normHost)
    {
        if (normHost.IsEmpty)
            return true;

        int firstDot = normHost.IndexOf('.');
        if (firstDot < 0)
            return true; // Bare TLD or single label

        // Check if entire host is a 2-label public suffix (e.g. "co.il", "ac.il", "gov.il").
        if (normHost[(firstDot + 1)..].IndexOf('.') < 0)
        {
            var alt = TwoLabelPublicSuffixes.GetAlternateLookup<ReadOnlySpan<char>>();
            return alt.Contains(normHost);
        }

        return false;
    }

    internal static int GetMinRuleLabelDepth(ReadOnlySpan<char> normHost)
    {
        int lastDot = normHost.LastIndexOf('.');
        if (lastDot <= 0)
            return 2;

        int prevDot = normHost[..lastDot].LastIndexOf('.');
        ReadOnlySpan<char> lastTwo = prevDot >= 0 ? normHost[(prevDot + 1)..] : normHost;
        var alt = TwoLabelPublicSuffixes.GetAlternateLookup<ReadOnlySpan<char>>();
        return alt.Contains(lastTwo) ? 3 : 2;
    }

    internal static string NormalizePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            return "/";

        string p = rawPath.Trim();
        int q = p.IndexOfAny(['?', '#']);
        if (q >= 0)
            p = p[..q];

        // Iterative percent-decoding (up to 3 passes) to defeat double/triple encoding (%252e%252e%252f).
        for (int pass = 0; pass < 3 && p.Contains('%', StringComparison.Ordinal); pass++)
        {
            string decoded = DecodePercentSafe(p);
            if (string.Equals(decoded, p, StringComparison.Ordinal))
                break;
            p = decoded;
        }

        // Normalize backslashes to forward slashes before dot-segment resolution.
        if (p.Contains('\\', StringComparison.Ordinal))
            p = p.Replace('\\', '/');

        // RFC 3986 §2.2: Percent-decoded %3F ('?') and %23 ('#') are literal path chars, not delimiters.

        // Resolve path traversal segments ("/./", "/../", repeated slashes).
        string[] rawSegs = p.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var resolved = new List<string>(rawSegs.Length);
        for (int i = 0; i < rawSegs.Length; i++)
        {
            string seg = rawSegs[i];
            if (seg == ".")
                continue;
            if (seg == "..")
            {
                if (resolved.Count > 0)
                    resolved.RemoveAt(resolved.Count - 1);
                continue;
            }
            resolved.Add(seg.ToLowerInvariant());
        }

        return resolved.Count == 0
            ? "/"
            : "/" + string.Join('/', resolved);
    }

    private static string DecodePercentSafe(string input)
    {
        var sb = new System.Text.StringBuilder(input.Length);
        Span<byte> utf8Seq = stackalloc byte[4];
        Span<char> utf16Buf = stackalloc char[2];
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] == '%' && i + 2 < input.Length &&
                TryHexVal(input[i + 1], out int hi) &&
                TryHexVal(input[i + 2], out int lo))
            {
                int first = (hi << 4) | lo;
                if (first < 0x80)
                {
                    if (first is >= 0x20 and <= 0x7E)
                    {
                        sb.Append((char)first);
                        i += 2;
                        continue;
                    }
                }
                else
                {
                    int seqLen = first switch
                    {
                        >= 0xC2 and <= 0xDF => 2,
                        >= 0xE0 and <= 0xEF => 3,
                        >= 0xF0 and <= 0xF4 => 4,
                        _ => 0
                    };

                    if (seqLen > 0 && i + seqLen * 3 <= input.Length)
                    {
                        utf8Seq[0] = (byte)first;
                        bool validCont = true;
                        for (int k = 1; k < seqLen; k++)
                        {
                            int off = i + k * 3;
                            if (input[off] != '%' ||
                                !TryHexVal(input[off + 1], out int chi) ||
                                !TryHexVal(input[off + 2], out int clo))
                            {
                                validCont = false;
                                break;
                            }
                            byte cb = (byte)((chi << 4) | clo);
                            if ((cb & 0xC0) != 0x80)
                            {
                                validCont = false;
                                break;
                            }
                            utf8Seq[k] = cb;
                        }

                        if (validCont &&
                            System.Text.Rune.DecodeFromUtf8(utf8Seq.Slice(0, seqLen), out var rune, out int consumed) == System.Buffers.OperationStatus.Done &&
                            consumed == seqLen)
                        {
                            int written = rune.EncodeToUtf16(utf16Buf);
                            sb.Append(utf16Buf.Slice(0, written));
                            i += seqLen * 3 - 1;
                            continue;
                        }
                    }
                }
            }
            sb.Append(input[i]);
        }
        return sb.ToString();
    }

    private static bool TryHexVal(char c, out int val)
    {
        if (c is >= '0' and <= '9') { val = c - '0'; return true; }
        if (c is >= 'a' and <= 'f') { val = c - 'a' + 10; return true; }
        if (c is >= 'A' and <= 'F') { val = c - 'A' + 10; return true; }
        val = 0;
        return false;
    }

    private static List<string> BuildKeyTokens(string normHost, string normPath)
    {
        var tokens = new List<string>(8);
        string[] labels = normHost.Split('.', StringSplitOptions.RemoveEmptyEntries);
        int labelLimit = Math.Min(labels.Length, MaxHostLabels);
        for (int i = labels.Length - 1; i >= labels.Length - labelLimit; i--)
            tokens.Add(labels[i]);

        tokens.Add("/");

        var segs = SplitPathSegments(normPath);
        int segLimit = Math.Min(segs.Count, MaxPathSegments);
        for (int i = 0; i < segLimit; i++)
            tokens.Add(segs[i]);

        return tokens;
    }

    private static List<string> SplitPathSegments(string normPath)
    {
        var list = new List<string>(4);
        string[] parts = normPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
            list.Add(parts[i]);
        return list;
    }

    private static string BuildCanonicalPrefixKey(string normHost, string normPath)
    {
        var segs = SplitPathSegments(normPath);
        return segs.Count == 0
            ? normHost + "/"
            : normHost + "/" + string.Join('/', segs) + "/";
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _lock.Dispose();
    }
}
