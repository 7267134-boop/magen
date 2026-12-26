namespace Magen.FastPath;

using Magen.Shared;

/// <summary>
/// Authoritative suffix/wildcard matcher ⟲ (docs/module-2-fastpath/radix-suffix-rules.md).
/// Reversed-label trie: "a.b.example.com" stored as com→example→b→a.
/// Decision order (longest-match precedence, BUG-21):
///   1. Deepest matching rule on path wins (explicit subdomain Block overrides parent Allow,
///      and explicit subdomain Allow overrides parent Block).
///   2. Same-node tie (both Allow and Block on exact same domain): Block wins (fail-closed; INFO-09).
///   3. Otherwise ⇒ UNCLEAR.
/// Zero-allocation ReadOnlySpan&lt;char&gt; lookup via Dictionary.GetAlternateLookup (PERF-05).
/// </summary>
internal sealed class RadixRuleSet : IDisposable
{
    private sealed class Node
    {
        public Dictionary<string, Node> Children { get; }
        public bool BlocksHere;
        public bool AllowsHere;

        public Node() => Children = new(StringComparer.Ordinal);

        public Node CloneShallow() => new(new Dictionary<string, Node>(Children, StringComparer.Ordinal), BlocksHere, AllowsHere);

        private Node(Dictionary<string, Node> children, bool blocksHere, bool allowsHere)
        {
            Children = children;
            BlocksHere = blocksHere;
            AllowsHere = allowsHere;
        }
    }

    private readonly object _writeLock = new();
    private Node _root = new();
    private int _blockRules;
    private int _allowRules;

    public int BlockRules => Volatile.Read(ref _blockRules);
    public int AllowRules => Volatile.Read(ref _allowRules);

    /// <summary>Adds a block rule for the exact domain and all subdomains.</summary>
    public void Block(string domain) => Add(domain, blocksHere: true);

    /// <summary>Adds a whitelist rule for the exact domain and subdomains unless overridden deeper.</summary>
    public void Allow(string domain) => Add(domain, blocksHere: false);

    /// <summary>Bulk rebuild then publish atomically (update protocol, doc 03.6).</summary>
    public void Publish(RadixRuleSet newGeneration)
    {
        ArgumentNullException.ThrowIfNull(newGeneration);
        if (ReferenceEquals(this, newGeneration)) return;

        Node nextRoot;
        int nextBlock;
        int nextAllow;
        lock (newGeneration._writeLock)
        {
            nextRoot = Volatile.Read(ref newGeneration._root);
            nextBlock = Volatile.Read(ref newGeneration._blockRules);
            nextAllow = Volatile.Read(ref newGeneration._allowRules);
        }

        lock (_writeLock)
        {
            Volatile.Write(ref _blockRules, nextBlock);
            Volatile.Write(ref _allowRules, nextAllow);
            Volatile.Write(ref _root, nextRoot);
        }
    }

    private void Add(string domain, bool blocksHere)
    {
        var labels = ReverseLabels(domain);
        if (labels.Length == 0) return;

        lock (_writeLock)
        {
            // Copy-on-write path cloning so lock-free Volatile.Read readers never observe mutating Dictionaries.
            var newRoot = _root.CloneShallow();
            var node = newRoot;
            foreach (var label in labels)
            {
                var next = node.Children.TryGetValue(label, out var existing)
                    ? existing.CloneShallow()
                    : new Node();
                node.Children[label] = next;
                node = next;
            }

            if (blocksHere)
            {
                if (!node.BlocksHere) Interlocked.Increment(ref _blockRules);
                node.BlocksHere = true;
            }
            else
            {
                if (!node.AllowsHere) Interlocked.Increment(ref _allowRules);
                node.AllowsHere = true;
            }

            Volatile.Write(ref _root, newRoot);
        }
    }

    /// <summary>
    /// Longest-suffix match walk over reversed labels with zero heap allocations on
    /// already-normalized domains (BUG-21 + PERF-05).
    /// </summary>
    public VerdictKind Evaluate(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain))
            return VerdictKind.Unclear;

        var normalized = DomainVerdictEngine.Normalize(domain);
        return normalized.Length == 0 ? VerdictKind.Unclear : EvaluateNormalized(normalized.AsSpan());
    }

    public VerdictKind EvaluateNormalized(ReadOnlySpan<char> span)
    {
        if (span.IsEmpty)
            return VerdictKind.Unclear;

        var deepestVerdict = VerdictKind.Unclear;
        var node = Volatile.Read(ref _root);
        // Deny-Bias: Block beats Allow on equal specificity.
        if (node.BlocksHere) deepestVerdict = VerdictKind.Block;
        else if (node.AllowsHere) deepestVerdict = VerdictKind.Allow;

        var end = span.Length;
        while (end > 0)
        {
            var dot = span[..end].LastIndexOf('.');
            var label = dot >= 0 ? span[(dot + 1)..end] : span[..end];
            end = dot >= 0 ? dot : 0;

            if (label.IsEmpty)
                continue;

            var lookup = node.Children.GetAlternateLookup<ReadOnlySpan<char>>();
            if (!lookup.TryGetValue(label, out var child))
                break;

            node = child;
            // Longest-match precedence: deeper explicit rule overrides shallower rule;
            // same-depth tie enforces Deny-Bias (Block beats Allow).
            bool matchedBlock = node.BlocksHere;
            if (matchedBlock)
                deepestVerdict = VerdictKind.Block;
            else if (node.AllowsHere)
                deepestVerdict = VerdictKind.Allow;
        }

        return deepestVerdict;
    }

    private static string[] ReverseLabels(string domain)
    {
        // Consistent with DomainVerdictEngine.Normalize: lowercase, trim trailing dot, strip leading www.
        var d = DomainVerdictEngine.Normalize(domain);
        if (d.Length == 0) return Array.Empty<string>();

        var parts = d.Split('.', StringSplitOptions.RemoveEmptyEntries);
        Array.Reverse(parts);
        return parts;
    }

    public void Dispose() { }
}
