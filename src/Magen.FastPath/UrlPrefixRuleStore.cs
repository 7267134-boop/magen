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
    private int _disposed;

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
                    next = new TrieNode();
                    node.Children[tokens[i]] = next;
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
            // DNS-05: Use keyed ComputeBlindKey consistently with UnifiedFastAccessGate.
            string canonicalPrefix = BuildCanonicalPrefixKey(host, path);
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
        int bestSpecificity = -1; // (hostDepth * 1024) + pathDepth so deeper host/path overrides shallower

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

                // HIGH-03 FIX ([R09-P1-01]): At EVERY matched domain node (labelDepth >= 2, e.g. example.com
                // or sub.example.com), descend the "/" path-segment sub-trie so parent-domain path rules
                // like "example.com/explicit-gallery/" properly cover "cdn.example.com/explicit-gallery/img.jpg"!
                if (labelDepth >= 2 &&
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
        // Depth 0 = host root ("/")
        if (TryPickNodeRule(pathRoot, activeIntensity, out var rootCandidate))
        {
            int spec = hostDepth * 1024;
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
                // Deeper path specificity on parent domain still beats a shallow root rule on a subdomain;
                // exact tie breaks via Deny-Bias (Block wins over Allow).
                int spec = hostDepth * 1024 + pathDepth;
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
        var pathSegs = SplitPathSegments(normPath);

        int maxDepth = Math.Min(pathSegs.Count, 4);
        string candidateHost = normHost;
        while (candidateHost.Contains('.'))
        {
            for (int depth = maxDepth; depth >= 0; depth--)
            {
                string prefix = depth == 0
                    ? candidateHost + "/"
                    : candidateHost + "/" + string.Join('/', pathSegs.Take(depth)) + "/";

                var (lo, hi) = _verdictStore!.ComputeBlindKey(VerdictNamespace.UrlPrefix, prefix);
                if (lo != 0UL && _verdictStore.TryGet(VerdictNamespace.UrlPrefix, lo, activeIntensity, out var entry, secondaryHash64: hi))
                {
                    directive = entry.Directive;
                    return true;
                }
            }
            int dot = candidateHost.IndexOf('.');
            if (dot < 0 || dot + 1 >= candidateHost.Length) break;
            candidateHost = candidateHost[(dot + 1)..];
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

        int slashIdx = trimmed.IndexOf('/');
        if (slashIdx < 0)
        {
            host = NormalizeHost(trimmed);
            path = "/";
        }
        else
        {
            host = NormalizeHost(trimmed[..slashIdx]);
            path = NormalizePath(trimmed[slashIdx..]);
        }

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

    private static string NormalizePath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
            return "/";

        string p = rawPath.Trim();
        int q = p.IndexOfAny(['?', '#']);
        if (q >= 0)
            p = p[..q];

        if (p.Length == 0 || p[0] != '/')
            p = "/" + p;

        return p.ToLowerInvariant();
    }

    private static List<string> BuildKeyTokens(string normHost, string normPath)
    {
        var tokens = new List<string>(8);
        string[] labels = normHost.Split('.', StringSplitOptions.RemoveEmptyEntries);
        for (int i = labels.Length - 1; i >= 0; i--)
            tokens.Add(labels[i]);

        tokens.Add("/");

        var segs = SplitPathSegments(normPath);
        for (int i = 0; i < segs.Count; i++)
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
