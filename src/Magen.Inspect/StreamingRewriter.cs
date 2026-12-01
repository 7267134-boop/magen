namespace Magen.Inspect;

using System;
using System.Collections.Generic;

/// <summary>
/// What:
///   Archived legacy streaming HTML rewriter compatibility shim (Magen 3.2 Unified — QA Report 13 [R13-P2-01]).
///   Full legacy implementation archived at <c>docs/archive/legacy-l2/StreamingRewriter.legacy.cs</c>.
/// How:
///   In Magen 3.2 Unified, all surgical DOM rewriting is handled exclusively by
///   <see cref="DomTreeSurgicalFilter"/>. This minimal pass-through shim keeps
///   <c>HtmlBodyInspector</c> and regression tests compiling cleanly without CS0618 warnings.
/// Why:
///   Eliminates 494 lines of unused streaming parser code while preserving cross-division build stability.
/// </summary>
internal sealed class StreamingRewriter
{
    private readonly HashSet<string> _targets;

    public StreamingRewriter(IEnumerable<string>? targetMagenIds)
    {
        _targets = targetMagenIds is null
            ? new HashSet<string>(StringComparer.Ordinal)
            : new HashSet<string>(targetMagenIds, StringComparer.Ordinal);
    }

    public bool HasTargets => _targets.Count > 0;

    public string ProcessChunk(string chunk) => chunk ?? string.Empty;

    public byte[] ProcessChunk(ReadOnlySpan<byte> utf8Chunk) => utf8Chunk.ToArray();

    public string Flush() => string.Empty;

    public byte[] FlushBytes() => Array.Empty<byte>();
}
