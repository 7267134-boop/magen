namespace Magen.FastPath;

using Magen.Shared;

/// <summary>
/// Authoritative suffix/wildcard matcher ⟲ (docs/module-2-fastpath/radix-suffix-rules.md).
/// Reversed-label trie: "a.b.example.com" stored as com→example→b→a.
/// Decision order (longest-match precedence, BUG-21):
///   1. Deepest matching rule on path wins (explicit subdomain Block overrides parent Allow,
///      and explicit subdomain Allow overrides parent Block).
///   2. Same-node tie (both Allow and Block on exact same domain): Allow wins.
///   3. Otherwise ⇒ UNCLEAR.
/// Zero-allocation ReadOnlySpan&lt;char&gt; lookup via Dictionary.GetAlternateLookup (PERF-05).
/// </summary>
internal sealed class RadixRuleSet : IDisposable
{
    private sealed class Node
    {
        public Dictionary<string, Node> Children { get; } = new(StringComparer.Ordinal);
        public bool BlocksHere;
        public bool AllowsHere;
    }

    private readonly ReaderWriterLockSlim _rwLock = new(LockRecursionPolicy.NoRecursion);
    private Node _root = new();
    private int _blockRules;
    private int _allowRules;

    public int BlockRules
    {
        get
        {
            _rwLock.EnterReadLock();
            try { return _blockRules; }
            finally { _rwLock.ExitReadLock(); }
        }
    }

    public int AllowRules
    {
        get
        {
            _rwLock.EnterReadLock();
            try { return _allowRules; }
            finally { _rwLock.ExitReadLock(); }
        }
    }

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

        newGeneration._rwLock.EnterReadLock();
        try
        {
            nextRoot = newGeneration._root;
            nextBlock = newGeneration._blockRules;
            nextAllow = newGeneration._allowRules;
        }
        finally
        {
            newGeneration._rwLock.ExitReadLock();
        }

        _rwLock.EnterWriteLock();
        try
        {
            _root = nextRoot;
            _blockRules = nextBlock;
            _allowRules = nextAllow;
        }
        finally
        {
            _rwLock.ExitWriteLock();
        }
    }

    private void Add(string domain, bool blocksHere)
    {
        var labels = ReverseLabels(domain);
        if (labels.Length == 0) return;

        _rwLock.EnterWriteLock();
        try
        {
            var node = _root;
            foreach (var label in labels)
            {
                if (!node.Children.TryGetValue(label, out var child))
                {
                    child = new Node();
                    node.Children[label] = child;
                }
                node = child;
            }

            if (blocksHere)
            {
                if (!node.BlocksHere) _blockRules++;
                node.BlocksHere = true;
            }
            else
            {
                if (!node.AllowsHere) _allowRules++;
                node.AllowsHere = true;
            }
        }
        finally
        {
            _rwLock.ExitWriteLock();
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
        if (normalized.Length == 0)
            return VerdictKind.Unclear;

        var span = normalized.AsSpan();
        var deepestVerdict = VerdictKind.Unclear;

        _rwLock.EnterReadLock();
        try
        {
            var node = _root;
            if (node.AllowsHere) deepestVerdict = VerdictKind.Allow;
            else if (node.BlocksHere) deepestVerdict = VerdictKind.Block;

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
                // same-depth tie preserves Allow precedence.
                if (node.AllowsHere)
                    deepestVerdict = VerdictKind.Allow;
                else if (node.BlocksHere)
                    deepestVerdict = VerdictKind.Block;
            }
        }
        finally
        {
            _rwLock.ExitReadLock();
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

    public void Dispose() => _rwLock.Dispose();
}
