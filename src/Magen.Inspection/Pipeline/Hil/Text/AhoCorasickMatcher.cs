namespace Magen.Inspection.Pipeline.Hil.Text;

using System;
using Magen.Shared.Inspection;
using Magen.Shared.Inspection.Models;
using System.Collections.Generic;
using System.IO;

/// <summary>
/// High-performance multi-pattern string matcher based on the Aho-Corasick
/// algorithm with a flat goto-array backing structure.
///
/// <para>
/// Each state's transitions are stored in a flat <c>Dictionary&lt;char, int&gt;</c>
/// within a contiguous array, providing O(1) amortised transition lookups
/// with excellent data locality.  Failure links enable the automaton to
/// resume matching without ever re-scanning a character.
/// </para>
///
/// <para>
/// <b>Complexity:</b> O(n + m + z) where n = text length, m = total pattern
/// length, z = number of matches found.  No back-tracking ever occurs.
/// </para>
///
/// <para>
/// The matcher is built once via <see cref="Build"/> (or loaded from disk via
/// <see cref="LoadFromFile"/>), then reused for every incoming DOM text-node.
/// Pattern data (word-lists, blacklists) is NOT baked in ג€” it is supplied
/// externally at build time or loaded from a pre-compiled binary file.
/// </para>
/// </summary>
internal sealed class AhoCorasickMatcher : IDisposable
{
    // ג”€ג”€ Core automaton storage ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
    // Each state is an index (0 = root).  _goto[state] maps char ג†’ next state.
    // _fail[state] points to the longest proper suffix state on mismatch.
    // _output[state] lists pattern indices that complete at this state.

    private Dictionary<char, int>[] _goto = Array.Empty<Dictionary<char, int>>();
    private int[] _fail = Array.Empty<int>();
    private List<int>?[] _output = Array.Empty<List<int>?>();

    private string[] _patterns = Array.Empty<string>();

    /// <summary>Number of patterns loaded into the automaton.</summary>
    public int PatternCount => _patterns.Length;

    /// <summary>Whether the automaton has been built/loaded and is ready.</summary>
    public bool IsReady => _goto.Length > 0;

    // ג”€ג”€ Build from patterns ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Builds the complete Aho-Corasick DFA from a list of patterns.
    /// This is the offline (pre-processing) step ג€” expected to run once
    /// at service start-up, not on the hot-path.
    /// </summary>
    public void Build(IReadOnlyList<string> patterns)
    {
        if (patterns == null || patterns.Count == 0)
            return;

        _patterns = new string[patterns.Count];
        for (int i = 0; i < patterns.Count; i++)
            _patterns[i] = patterns[i];

        // ג”€ג”€ Step 1: Build the Trie (goto function) ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        var gotoList = new List<Dictionary<char, int>> { new() }; // state 0 = root
        var outputList = new List<List<int>?> { null };            // no output at root

        for (int pi = 0; pi < patterns.Count; pi++)
        {
            int state = 0;
            foreach (char c in patterns[pi])
            {
                if (!gotoList[state].TryGetValue(c, out int next))
                {
                    next = gotoList.Count;
                    gotoList.Add(new Dictionary<char, int>());
                    outputList.Add(null);
                    gotoList[state][c] = next;
                }
                state = next;
            }

            // Mark this state as an output for pattern pi
            outputList[state] ??= new List<int>();
            outputList[state]!.Add(pi);
        }

        int stateCount = gotoList.Count;

        // ג”€ג”€ Step 2: Compute failure links via BFS ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        var fail = new int[stateCount]; // fail[0] = 0 (root fails to itself)
        var queue = new Queue<int>();

        // Depth-1 states: all fail to root
        foreach (var (_, child) in gotoList[0])
        {
            fail[child] = 0;
            queue.Enqueue(child);
        }

        while (queue.Count > 0)
        {
            int r = queue.Dequeue();
            foreach (var (c, s) in gotoList[r])
            {
                queue.Enqueue(s);

                // Walk up failure chain from parent to find the longest suffix match
                int fallback = fail[r];
                while (fallback != 0 && !gotoList[fallback].ContainsKey(c))
                    fallback = fail[fallback];

                fail[s] = gotoList[fallback].TryGetValue(c, out int fb) && fb != s ? fb : 0;

                // Merge output: if the failure state has outputs, inherit them
                if (outputList[fail[s]] != null)
                {
                    outputList[s] ??= new List<int>();
                    outputList[s]!.AddRange(outputList[fail[s]]!);
                }
            }
        }

        // ג”€ג”€ Step 3: Store as flat arrays ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€
        _goto = gotoList.ToArray();
        _fail = fail;
        _output = outputList.ToArray();
    }

    // ג”€ג”€ Search ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Scans <paramref name="text"/> in a single linear pass and returns all
    /// pattern matches with their positions.
    /// </summary>
    public List<AcMatch> Search(ReadOnlySpan<char> text)
    {
        var results = new List<AcMatch>();
        if (!IsReady) return results;

        int state = 0;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];

            // Follow failure links until we find a valid transition or reach root
            while (state != 0 && !_goto[state].ContainsKey(c))
                state = _fail[state];

            if (_goto[state].TryGetValue(c, out int next))
                state = next;
            // else state remains 0 (root) ג€” no transition from root either

            // Emit any outputs at this state
            var outputs = _output[state];
            if (outputs != null)
            {
                foreach (int patIdx in outputs)
                {
                    results.Add(new AcMatch
                    {
                        PatternIndex = patIdx,
                        Position = i - _patterns[patIdx].Length + 1,
                        Pattern = _patterns[patIdx]
                    });
                }
            }
        }

        return results;
    }

    // ג”€ג”€ Persistence ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€ג”€

    /// <summary>
    /// Saves the compiled automaton to a binary file for fast re-loading.
    /// </summary>
    public void SaveToFile(string path)
    {
        using var fs = File.Create(path);
        using var bw = new BinaryWriter(fs);

        int stateCount = _goto.Length;
        bw.Write(stateCount);
        bw.Write(_patterns.Length);

        // Patterns
        foreach (string p in _patterns) bw.Write(p);

        // Goto transitions
        for (int s = 0; s < stateCount; s++)
        {
            bw.Write(_goto[s].Count);
            foreach (var (c, target) in _goto[s])
            {
                bw.Write(c);
                bw.Write(target);
            }
        }

        // Failure links
        foreach (int f in _fail) bw.Write(f);

        // Output table
        for (int s = 0; s < stateCount; s++)
        {
            var list = _output[s];
            bw.Write(list?.Count ?? 0);
            if (list != null)
            {
                foreach (int idx in list) bw.Write(idx);
            }
        }
    }

    /// <summary>
    /// Loads a pre-compiled automaton from a binary file.
    /// </summary>
    public void LoadFromFile(string path)
    {
        using var fs = File.OpenRead(path);
        using var br = new BinaryReader(fs);

        int stateCount = br.ReadInt32();
        int patLen = br.ReadInt32();

        _patterns = new string[patLen];
        for (int i = 0; i < patLen; i++)
            _patterns[i] = br.ReadString();

        _goto = new Dictionary<char, int>[stateCount];
        for (int s = 0; s < stateCount; s++)
        {
            int transCount = br.ReadInt32();
            _goto[s] = new Dictionary<char, int>(transCount);
            for (int t = 0; t < transCount; t++)
            {
                char c = br.ReadChar();
                int target = br.ReadInt32();
                _goto[s][c] = target;
            }
        }

        _fail = new int[stateCount];
        for (int i = 0; i < stateCount; i++)
            _fail[i] = br.ReadInt32();

        _output = new List<int>?[stateCount];
        for (int s = 0; s < stateCount; s++)
        {
            int cnt = br.ReadInt32();
            if (cnt > 0)
            {
                _output[s] = new List<int>(cnt);
                for (int j = 0; j < cnt; j++)
                    _output[s]!.Add(br.ReadInt32());
            }
        }
    }

    public void Dispose()
    {
        // No unmanaged resources in the flat-array implementation.
    }
}

/// <summary>
/// A single match returned by <see cref="AhoCorasickMatcher.Search"/>.
/// </summary>
public readonly struct AcMatch
{
    /// <summary>Index into the original pattern list.</summary>
    public int PatternIndex { get; init; }

    /// <summary>Character position in the input text where the match starts.</summary>
    public int Position { get; init; }

    /// <summary>The matched pattern string.</summary>
    public string Pattern { get; init; }
}

