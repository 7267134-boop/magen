namespace Magen.FastPath;

using System.Buffers;
using System.Diagnostics;
using System.IO.Compression;
using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Magen.Shared;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// DNS BLACKLIST INGESTION ⟲ (docs/module-2-fastpath/blocklist-ingestion.md 03.3).
/// Fetches industry-standard community sources, parses with ZERO per-line
/// allocations (PipeReader + Decoder + ReadOnlySpan&lt;char&gt; + HashSet alternate
/// lookup), deduplicates across sources, and publishes an immutable
/// <see cref="BinaryFuseFilter"/> via atomic reference swap into
/// <see cref="DnsBlocklistProvider"/> (the DI IMembershipFilter singleton).
///
/// FAIL-CLOSED ⟲ mandate: the local gzip cache is loaded SYNCHRONOUSLY at boot
/// BEFORE any network attempt, so protection from the last known good list is
/// instantaneous and independent of upstream reachability. A fully failed
/// refresh keeps the current filter untouched — never empties protection.
///
/// Sources: OISD Big (dnsmasq) · StevenBlack (base / porn variants) · UT1 adult +
/// gambling (tar.gz — minimal streaming TAR reader included).
/// </summary>
internal enum DnsSourceFormat { HostsOrPlain, TarGzOfPlain }

internal sealed record DnsSourceDefinition(string Name, string Url, DnsSourceFormat Format);

internal static class DnsSourceCatalog
{
    public const int DefaultRefreshHours = 24;
    public const int MaxCompressedBytesPerSource = 256 * 1024 * 1024;
    public const long MaxDecompressedBytesPerSource = 1024L * 1024 * 1024; // 1 GiB gzip-bomb cap
    public const int MaxTotalDomains = 8_000_000;

    public static readonly DnsSourceDefinition[] Defaults =
    [
        new("OISD.Big",
            "https://big.oisd.nl/dnsmasq",
            DnsSourceFormat.HostsOrPlain),
        new("StevenBlack.Base",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            DnsSourceFormat.HostsOrPlain),
        new("StevenBlack.Porn",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts",
            DnsSourceFormat.HostsOrPlain),
        new("UT1.Adult",
            "https://dsi.ut-capitole.fr/blacklists/download/adult.tar.gz",
            DnsSourceFormat.TarGzOfPlain),
        new("UT1.Gambling",
            "https://dsi.ut-capitole.fr/blacklists/download/gambling.tar.gz",
            DnsSourceFormat.TarGzOfPlain),
        new("OISD.Nsfw",
            "https://nsfw.oisd.nl/dnsmasq",
            DnsSourceFormat.HostsOrPlain),
        new("HaGeZi.Nsfw",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
            DnsSourceFormat.HostsOrPlain),
        new("HaGeZi.DohVpnProxyBypass",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-vpn-proxy-bypass-onlydomains.txt",
            DnsSourceFormat.HostsOrPlain),
        new("HaGeZi.Gambling",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling-onlydomains.txt",
            DnsSourceFormat.HostsOrPlain),
        new("HaGeZi.ThreatIntel",
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
            DnsSourceFormat.HostsOrPlain),
    ];
}

/// <summary>
/// DI singleton that IS the fast-path membership filter. Holds a volatile
/// reference to an immutable <see cref="BinaryFuseFilter"/>; refreshes publish
/// a NEW filter and swap the reference atomically ⟲ — in-flight verdicts keep
/// their snapshot and the query path stays lock-free.
/// </summary>
internal sealed class DnsBlocklistProvider : IMembershipFilter
{
    private volatile IMembershipFilter _current =
        BinaryFuseFilter.Create(null);

    /// <summary>Publishes a freshly built filter (atomic pointer swap).</summary>
    public void Swap(IMembershipFilter filter)
        => _current = filter ?? throw new ArgumentNullException(nameof(filter));

    /// <summary>Query path ⟲ zero allocation, three array probes inside.</summary>
    public bool MayContain(string key) => _current.MayContain(key);

    /// <summary>Two-stage exact confirmation (BinaryFuse16 + exact 64-bit hash verification, 1C-BUG-08).</summary>
    public bool ContainsConfirmed(string key) =>
        _current is BinaryFuseFilter bf ? bf.ContainsConfirmed(key) : _current.MayContain(key);

    /// <summary>Zero-allocation exact confirmation for pre-normalized domain spans (DNS-04).</summary>
    public bool ContainsConfirmed(ReadOnlySpan<char> normalizedKey) =>
        _current is BinaryFuseFilter bf
            ? bf.ContainsConfirmed(normalizedKey)
            : _current.MayContain(new string(normalizedKey));

    /// <summary>Forwards to the live snapshot (dynamic additions are rare).</summary>
    public void Add(string key) => _current.Add(key);

    public int Count => _current.Count;
}

/// <summary>
/// Background fetcher ⟲: cache-first boot → immediate network attempt →
/// periodic refresh (24h default, jittered). All work is cancellation-aware;
/// a refresh failure NEVER degrades the running filter (fail-closed ⟲).
/// </summary>
internal sealed class DnsSourceFetcher : BackgroundService
{
    public const string CacheFileName = "dns-blocklist-cache.txt.gz";
    public const string ManifestFileName = "dns-blocklist-manifest.json";
    private const int FetchTimeoutMinutes = 10;
    private const int JitterSeconds = 600;
    private const int CacheWriteBufferBytes = 64 * 1024;

    private static readonly int MaxRedirects = 5;
    private static readonly JsonSerializerOptions ManifestJsonOptions =
        new(JsonSerializerDefaults.Web);

    private readonly HttpClient _http;
    private readonly DnsBlocklistProvider _provider;
    private readonly IngestionOptions _options;
    private readonly ILogger<DnsSourceFetcher> _logger;
    private readonly DomainVerdictEngine? _engine;
    private readonly RuntimeUpdatePolicyGate? _updateGate;
    private readonly CategorizedDnsIndexProvider? _categorizedProvider;
    private readonly string _cacheDir;
    private volatile DnsFetchReport _lastReport =
        new(0, 0, Array.Empty<DnsSourceResult>(), DateTimeOffset.MinValue, false);
    private readonly TaskCompletionSource<int> _initialCacheLoaded =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _cacheLoadedFlag;

    public DnsSourceFetcher(
        DnsBlocklistProvider provider,
        IOptions<IngestionOptions> options,
        ILogger<DnsSourceFetcher> logger,
        DomainVerdictEngine? engine = null,
        RuntimeUpdatePolicyGate? updateGate = null,
        CategorizedDnsIndexProvider? categorizedProvider = null)
    {
        _provider = provider ?? throw new ArgumentNullException(nameof(provider));
        _options = (options ?? throw new ArgumentNullException(nameof(options))).Value;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _engine = engine;
        _updateGate = updateGate;
        _categorizedProvider = categorizedProvider;
        _http = CreateClient(_updateGate);
        _cacheDir = string.IsNullOrWhiteSpace(_options.CacheDirectory)
            ? Path.Combine(Environment.GetFolderPath(
                    Environment.SpecialFolder.CommonApplicationData),
                "Magen", "blocklists")
            : _options.CacheDirectory;
    }

    /// <summary>Telemetry for UI / audit ⟲ (volatile for cross-thread visibility).</summary>
    public DnsFetchReport LastReport => _lastReport;

    /// <summary>Completes once the local gzip DNS cache has finished loading at boot (1C-BUG-09).</summary>
    public Task<int> InitialCacheLoaded => _initialCacheLoaded.Task;

    /// <summary>
    /// FAIL-CLOSED BOOT PATH (1C-BUG-09): awaits local gzip cache load inside StartAsync
    /// BEFORE host startup proceeds to open WFP permits and serve DNS queries.
    /// </summary>
    public override async Task StartAsync(CancellationToken cancellationToken)
    {
        await EnsureInitialCacheLoadedAsync(cancellationToken).ConfigureAwait(false);
        await base.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    internal async Task<int> EnsureInitialCacheLoadedAsync(CancellationToken ct)
    {
        if (Interlocked.Exchange(ref _cacheLoadedFlag, 1) != 0)
            return await _initialCacheLoaded.Task.ConfigureAwait(false);

        try
        {
            var cached = await LoadCacheAsync(ct).ConfigureAwait(false);
            var catCount = 0;
            if (_categorizedProvider is not null)
            {
                // SCR-20261226-16 (MED-69): Try all signed seed candidates in priority order so an
                // unsigned or tampered file in CWD/cache never shadows the valid signed bundled seed.
                var candidates = EnumerateBundledSeedCandidates();
                for (int i = 0; i < candidates.Count; i++)
                {
                    var seedPath = candidates[i];
                    catCount = await LoadCategorizedTsvGzAsync(seedPath, ct, requireSignature: true).ConfigureAwait(false);
                    if (catCount > 0)
                    {
                        _logger.LogInformation("Signed categorized DNS seed restored before WFP permits: {N} domains from {Path}.", catCount, seedPath);
                        break;
                    }
                    _logger.LogWarning("Signed DNS seed candidate failed verification or was empty ({Path}); trying next candidate.", seedPath);
                }
            }
            var total = Math.Max(cached, catCount);
            if (cached > 0)
                _logger.LogInformation("DNS blocklist cache restored synchronously before WFP permits: {N} domains.", cached);
            _initialCacheLoaded.TrySetResult(total);
            return total;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Initial DNS cache restore failed; continuing with fail-closed startup.");
            _initialCacheLoaded.TrySetResult(0);
            return 0;
        }
    }

    /// <summary>
    /// Resolves the bundled Magen signed categorized DNS seed (prefers explicit config and v3.2,
    /// then dynamically discovers the highest-versioned signed <c>magen-dns-v*-categorized.tsv.gz</c>,
    /// falling back to v2.5). Always resolves relative paths against <see cref="AppContext.BaseDirectory"/>
    /// so Windows Services (CWD=System32) always find bundled seeds.
    /// </summary>
    internal string? ResolveBundledSeedPath()
    {
        var candidates = EnumerateBundledSeedCandidates();
        return candidates.Count > 0 ? candidates[0] : null;
    }

    /// <summary>
    /// SCR-20261226-16 (MED-69): Enumerates ONLY seed candidates that carry a <c>.sig</c> sidecar,
    /// deduplicated in strict priority order (explicit config -> bundled v3.2 -> CWD v3.2 -> cache v3.2
    /// -> bundled v2.5 -> versioned scan descending, preferring <see cref="AppContext.BaseDirectory"/> on ties).
    /// </summary>
    internal IReadOnlyList<string> EnumerateBundledSeedCandidates()
    {
        var ordered = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddSignedCandidate(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            if (!File.Exists(path) || !File.Exists(path + ".sig")) return;
            string full;
            try { full = Path.GetFullPath(path); }
            catch { return; }
            if (seen.Add(full))
                ordered.Add(full);
        }

        if (!string.IsNullOrWhiteSpace(_options.BundledDnsSeedPath))
        {
            TryAddSignedCandidate(_options.BundledDnsSeedPath);
            if (!Path.IsPathRooted(_options.BundledDnsSeedPath))
                TryAddSignedCandidate(Path.Combine(AppContext.BaseDirectory, _options.BundledDnsSeedPath));
        }

        TryAddSignedCandidate(Path.Combine(AppContext.BaseDirectory, "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz"));
        TryAddSignedCandidate(Path.Combine(Directory.GetCurrentDirectory(), "artifacts", "dns", "magen-dns-v3.2-categorized.tsv.gz"));
        TryAddSignedCandidate(Path.Combine(_cacheDir, "magen-dns-v3.2-categorized.tsv.gz"));
        TryAddSignedCandidate(Path.Combine(AppContext.BaseDirectory, "artifacts", "dns", "magen-dns-v2.5-categorized.tsv.gz"));

        string[] searchDirs =
        [
            Path.Combine(AppContext.BaseDirectory, "artifacts", "dns"),
            _cacheDir,
            Path.Combine(Directory.GetCurrentDirectory(), "artifacts", "dns"),
        ];
        foreach (var path in DiscoverSignedVersionedDnsSeeds(searchDirs))
            TryAddSignedCandidate(path);

        return ordered;
    }

    internal static IReadOnlyList<string> DiscoverSignedVersionedDnsSeeds(IEnumerable<string> searchDirs)
    {
        var matches = new List<(Version Ver, bool IsBaseDir, string Path)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var baseDir = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "artifacts", "dns"));

        foreach (var dir in searchDirs)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            try
            {
                foreach (var file in Directory.EnumerateFiles(dir, "magen-dns-v*-categorized.tsv.gz", SearchOption.TopDirectoryOnly))
                {
                    var full = Path.GetFullPath(file);
                    if (!seen.Add(full)) continue;
                    if (!File.Exists(full + ".sig")) continue;
                    var ver = ParseDnsSeedVersion(Path.GetFileName(full));
                    bool isBase = full.StartsWith(baseDir, StringComparison.OrdinalIgnoreCase);
                    matches.Add((ver, isBase, full));
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        matches.Sort((a, b) =>
        {
            int verCmp = b.Ver.CompareTo(a.Ver);
            if (verCmp != 0) return verCmp;
            int baseCmp = b.IsBaseDir.CompareTo(a.IsBaseDir);
            if (baseCmp != 0) return baseCmp;
            return string.Compare(b.Path, a.Path, StringComparison.OrdinalIgnoreCase);
        });
        return matches.Select(static m => m.Path).ToList();
    }

    internal static string? DiscoverBestVersionedDnsSeed(IEnumerable<string> searchDirs)
    {
        var matches = new List<(bool HasSig, Version Ver, string Path)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var dir in searchDirs)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            try
            {
                foreach (var file in Directory.EnumerateFiles(dir, "magen-dns-v*-categorized.tsv.gz", SearchOption.TopDirectoryOnly))
                {
                    var full = Path.GetFullPath(file);
                    if (!seen.Add(full)) continue;
                    var hasSig = File.Exists(full + ".sig");
                    var ver = ParseDnsSeedVersion(Path.GetFileName(full));
                    matches.Add((hasSig, ver, full));
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        if (matches.Count == 0)
            return null;

        matches.Sort((a, b) =>
        {
            int sigCmp = b.HasSig.CompareTo(a.HasSig);
            if (sigCmp != 0) return sigCmp;
            int verCmp = b.Ver.CompareTo(a.Ver);
            if (verCmp != 0) return verCmp;
            return string.Compare(b.Path, a.Path, StringComparison.OrdinalIgnoreCase);
        });
        return matches[0].Path;
    }

    private static Version ParseDnsSeedVersion(string fileName)
    {
        // Expected pattern: magen-dns-v<major>.<minor>[.<patch>]-categorized.tsv.gz
        const string prefix = "magen-dns-v";
        const string suffix = "-categorized.tsv.gz";
        if (fileName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            fileName.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
        {
            var token = fileName.Substring(prefix.Length, fileName.Length - prefix.Length - suffix.Length);
            if (Version.TryParse(token, out var parsed))
                return parsed;
            if (int.TryParse(token, out var major) && major >= 0)
                return new Version(major, 0);
        }
        return new Version(0, 0);
    }

    /// <summary>
    /// Loads a categorized TSV.GZ DNS dataset after verifying its RFC 8032 Ed25519 signature ([R10-P2-01])
    /// and publishes it via atomic pointer swap into CategorizedDnsIndexProvider.
    /// </summary>
    /// <summary>
    /// SCR-20261222-08 / HIGH-52 (What/How/Why):
    /// - What: Single-pass bounded atomic read + Ed25519 verification + LimitedStream gzip-bomb cap + MaxTotalDomains cap.
    /// - How: Reads compressed archive ONCE via DnsEd25519Verifier.TryReadAndVerifyFile (or TryReadBoundedFile when
    ///   requireSignature=false), decompresses directly from the verified in-memory MemoryStream through LimitedStream
    ///   (hard cap maxDecompressedBytes), and enforces maxDomains without ever re-opening path on disk.
    /// - Why: Eliminates TOCTOU file-swap window between verification and decompression, and prevents gzip-bomb/OOM crashes.
    /// </summary>
    internal async Task<int> LoadCategorizedTsvGzAsync(
        string path,
        CancellationToken ct,
        bool requireSignature = true,
        byte[]? publicKeyOverride32 = null,
        long? maxCompressedBytes = null,
        long maxDecompressedBytes = DnsSourceCatalog.MaxDecompressedBytesPerSource,
        int maxDomains = DnsSourceCatalog.MaxTotalDomains)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return 0;

        long effectiveMaxCompressed = maxCompressedBytes ?? DnsEd25519Verifier.DefaultMaxSignedFileBytes;
        byte[] verifiedCompressedBytes;
        if (requireSignature)
        {
            if (!DnsEd25519Verifier.TryReadAndVerifyFile(
                    path,
                    out verifiedCompressedBytes,
                    path + ".sig",
                    publicKeyOverride32,
                    effectiveMaxCompressed))
            {
                _logger.LogError("Rejected DNS categorized dataset {Path}: Ed25519 signature verification or size bound failed.", path);
                return 0;
            }
        }
        else if (!DnsEd25519Verifier.TryReadBoundedFile(path, effectiveMaxCompressed, out verifiedCompressedBytes))
        {
            _logger.LogError("Rejected DNS categorized dataset {Path}: compressed size exceeded cap ({MaxBytes}).", path, effectiveMaxCompressed);
            return 0;
        }

        int domainCap = Math.Max(1, maxDomains);
        var merged = new Dictionary<ulong, ushort>(Math.Min(65536, domainCap));
        int loaded = 0;

        try
        {
            await using var ms = new MemoryStream(verifiedCompressedBytes, writable: false);
            await using var gz = new GZipStream(ms, CompressionMode.Decompress);
            await using var limited = new LimitedStream(gz, Math.Max(1L, maxDecompressedBytes));
            using var reader = new StreamReader(limited, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 65536);

            string? line;
            char[] lowerBuf = new char[256];
            while ((line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) is not null)
            {
                if (line.Length == 0 || line[0] == '#')
                    continue;
                int tab = line.IndexOf('\t');
                if (tab <= 0 || tab + 1 >= line.Length)
                    continue;

                ReadOnlySpan<char> rawDom = line.AsSpan(0, tab).Trim().TrimEnd('.');
                if (rawDom.IsEmpty)
                    continue;
                if (!ushort.TryParse(line.AsSpan(tab + 1).Trim(), out ushort mask) || mask == 0)
                    continue;

                // Zero-allocation ASCII lowercasing on stackalloc char[256] (MICRO-OPT-03)
                ulong hash;
                if (rawDom.Length <= 256 && Ascii.IsValid(rawDom))
                {
                    Span<char> lower = lowerBuf.AsSpan(0, rawDom.Length);
                    for (int i = 0; i < rawDom.Length; i++)
                        lower[i] = char.ToLowerInvariant(rawDom[i]);
                    ReadOnlySpan<char> canon = lower.Length > 4 && lower.StartsWith("www.", StringComparison.Ordinal)
                        ? lower[4..]
                        : lower;
                    hash = CategorizedDomainIndex.HashSpan(canon);
                }
                else
                {
                    var canonStr = DomainVerdictEngine.Normalize(new string(rawDom));
                    if (canonStr.Length == 0) continue;
                    hash = CategorizedDomainIndex.HashSpan(canonStr.AsSpan());
                }

                if (merged.TryGetValue(hash, out ushort existing))
                {
                    merged[hash] = (ushort)(existing | mask);
                }
                else
                {
                    // SCR-20261222-08 / HIGH-52 Round-2 (FINDING-R4): Fail-closed on exceeding maxDomains cap
                    // rather than silently truncating and swapping in a partial index (which could drop blocked entries).
                    if (merged.Count >= domainCap)
                    {
                        _logger.LogError(
                            "Rejected DNS categorized dataset {Path}: unique domain count exceeded hard cap ({Cap}).",
                            path, domainCap);
                        return 0;
                    }
                    merged[hash] = mask;
                }
                loaded++;
            }
        }
        catch (IOException ex)
        {
            _logger.LogError(ex, "Rejected DNS categorized dataset {Path}: decompressed size cap or stream integrity violation.", path);
            return 0;
        }
        catch (InvalidDataException ex)
        {
            _logger.LogError(ex, "Rejected DNS categorized dataset {Path}: invalid gzip payload.", path);
            return 0;
        }

        if (merged.Count > 0 && _categorizedProvider is not null)
        {
            var nextIdx = CategorizedDomainIndex.BuildFromHashMap(merged);
            _categorizedProvider.Swap(nextIdx);
            _engine?.AdvancePolicyEpoch();
            return nextIdx.Count;
        }

        return loaded;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await EnsureInitialCacheLoadedAsync(stoppingToken).ConfigureAwait(false);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (_updateGate is null || !_updateGate.IsDnsAutoUpdateAllowed)
                {
                    _logger.LogInformation(
                        "DNS auto-update skipped by user privacy/update policy (GatePresent={HasGate}, StrictZeroOutbound={Zero}, AutoUpdateDns={Dns}).",
                        _updateGate is not null, _updateGate?.StrictZeroOutboundMode ?? true, _updateGate?.IsDnsAutoUpdateAllowed ?? false);
                }
                else
                {
                    await RefreshOnceAsync(stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex) // never fatal ⟲
            {
                _logger.LogWarning(ex,
                    "DNS source refresh failed entirely; keeping current filter ({Count} domains).",
                    _provider.Count);
            }

            await DelayUntilNextRefresh(stoppingToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// One full cycle: fetch every source → dedup → build → swap → cache.
    /// Enforces RuntimeUpdatePolicyGate (DNS-01) and partial-outage shrink guard (DNS-02).
    /// </summary>
    internal async Task<DnsFetchReport> RefreshOnceAsync(CancellationToken ct)
    {
        if (_updateGate is null || !_updateGate.IsDnsAutoUpdateAllowed)
        {
            var skipped = new DnsFetchReport(0, 0, Array.Empty<DnsSourceResult>(), DateTimeOffset.UtcNow, Succeeded: false);
            _lastReport = skipped;
            return skipped;
        }

        var sw = Stopwatch.StartNew();
        var results = new List<DnsSourceResult>();
        var set = DomainDedupSet.Create(DnsSourceCatalog.MaxTotalDomains);

        foreach (var source in ResolveSources())
        {
            ct.ThrowIfCancellationRequested();
            if (!_updateGate.IsDnsAutoUpdateAllowed)
            {
                _logger.LogInformation("DNS refresh aborted mid-cycle by RuntimeUpdatePolicyGate.");
                break;
            }
            if (set.IsFull)
            {
                _logger.LogWarning(
                    "DNS blocklist reached MaxTotalDomains ({Max}); skipping remaining source {Name}.",
                    DnsSourceCatalog.MaxTotalDomains, source.Name);
                results.Add(new DnsSourceResult(source.Name, 0, 0, 0, Ok: false,
                    Error: $"skipped: MaxTotalDomains ({DnsSourceCatalog.MaxTotalDomains}) reached"));
                continue;
            }

            results.Add(await FetchSourceAsync(source, set, ct).ConfigureAwait(false));
        }

        sw.Stop();
        var total = set.Count;
        var report = new DnsFetchReport(total, (int)sw.Elapsed.TotalSeconds,
            results.ToArray(), DateTimeOffset.UtcNow, Succeeded: total > 0);
        _lastReport = report;

        if (total == 0)
        {
            // Fail-closed ⟲: nothing fetched ⇒ keep whatever is running.
            _logger.LogError("All DNS sources failed; filter unchanged ({Count} domains).",
                _provider.Count);
            return report;
        }

        // DNS-02: Guard against partial-outage shrink wiping an active full blocklist.
        bool anyFailed = results.Any(static r => !r.Ok);
        int previousCount = _provider.Count;
        if (anyFailed && previousCount > 0 && total < previousCount / 2)
        {
            _logger.LogError(
                "Partial DNS refresh yielded {Total} domains (<50% of active {Prev}) with failed sources; keeping existing filter and cache (fail-closed).",
                total, previousCount);
            var failedReport = report with { Succeeded = false };
            _lastReport = failedReport;
            return failedReport;
        }

        // Release dedup hash table before building BinaryFuseFilter to cut peak RAM.
        set.TrimDedupIndex();

        // Build OFF the query path's old snapshot; swap only after success.
        _provider.Swap(BinaryFuseFilter.CreateFromNormalizedUnique(set.Domains));
        _engine?.AdvancePolicyEpoch();
        _logger.LogInformation(
            "DNS blocklist refreshed: {Unique} unique domains from {Ok}/{All} sources.",
            total, results.Count(static r => r.Domains > 0), results.Count);

        await SaveCacheAsync(set, report, ct).ConfigureAwait(false);
        return report;
    }

    internal IEnumerable<DnsSourceDefinition> ResolveSources()
    {
        // Config URLs (installer/deploy-injected) run FIRST ⟲ precedence,
        // gated by HTTPS + non-private-IP SSRF validation.
        if (_options.BlocklistUrls is not null)
        {
            foreach (var rawUrl in _options.BlocklistUrls)
            {
                if (!ValidateBlocklistUrl(rawUrl, out _, out var reason))
                {
                    _logger.LogWarning("Rejected disallowed BlocklistUrl '{Url}': {Reason}",
                        rawUrl, reason);
                    continue;
                }

                var format = rawUrl.TrimEnd().EndsWith(".tar.gz", StringComparison.OrdinalIgnoreCase) ||
                             rawUrl.TrimEnd().EndsWith(".tgz", StringComparison.OrdinalIgnoreCase)
                    ? DnsSourceFormat.TarGzOfPlain
                    : DnsSourceFormat.HostsOrPlain;
                yield return new DnsSourceDefinition($"Config:{rawUrl}", rawUrl, format);
            }
        }

        foreach (var def in DnsSourceCatalog.Defaults)
            yield return def;
    }

    /// <summary>
    /// Enforces HTTPS-only and blocks localhost / private / link-local / metadata IPs (SSRF guard).
    /// </summary>
    internal static bool ValidateBlocklistUrl(string? url, out Uri? uri, out string? error)
    {
        uri = null;
        error = null;

        if (string.IsNullOrWhiteSpace(url))
        {
            error = "URL is empty.";
            return false;
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var parsed))
        {
            error = "URL is not a valid absolute URI.";
            return false;
        }

        if (!string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            error = $"Only HTTPS URLs are permitted (got '{parsed.Scheme}').";
            return false;
        }

        var host = parsed.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host))
        {
            error = "URL host is empty.";
            return false;
        }

        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase))
        {
            error = $"Host '{host}' targets a local/internal domain.";
            return false;
        }

        if (IPAddress.TryParse(host, out var ip) && IsBlockedIpAddress(ip))
        {
            error = $"IP address '{ip}' is private, loopback, or link-local (SSRF blocked).";
            return false;
        }

        uri = parsed;
        return true;
    }

    internal static bool IsBlockedIpAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        if (IPAddress.IsLoopback(address) ||
            address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast) ||
            address.Equals(IPAddress.None))
            return true;

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (!address.TryWriteBytes(b, out _)) return true;
            if (b[0] == 0) return true;                                  // 0.0.0.0/8
            if (b[0] == 10) return true;                                 // 10.0.0.0/8 (RFC 1918)
            if (b[0] == 127) return true;                                // 127.0.0.0/8 (Loopback)
            if (b[0] == 169 && b[1] == 254) return true;                 // 169.254.0.0/16 (Link-local / IMDS)
            if (b[0] == 172 && b[1] is >= 16 and <= 31) return true;     // 172.16.0.0/12 (RFC 1918)
            if (b[0] == 192 && b[1] == 168) return true;                 // 192.168.0.0/16 (RFC 1918)
            if (b[0] == 100 && b[1] is >= 64 and <= 127) return true;    // 100.64.0.0/10 (CGNAT)
            // LOW-23 (SCR-20261226-22): Block RFC 5737 TEST-NET and RFC 2544 benchmarking ranges in SSRF guard.
            if (b[0] == 192 && b[1] == 0 && b[2] == 2) return true;      // 192.0.2.0/24 (TEST-NET-1)
            if (b[0] == 198 && b[1] is 18 or 19) return true;            // 198.18.0.0/15 (RFC 2544)
            if (b[0] == 198 && b[1] == 51 && b[2] == 100) return true;   // 198.51.100.0/24 (TEST-NET-2)
            if (b[0] == 203 && b[1] == 0 && b[2] == 113) return true;    // 203.0.113.0/24 (TEST-NET-3)
            if (b[0] >= 224) return true;                                // Multicast & Reserved
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal ||
                address.IsIPv6Multicast || address.IsIPv6Teredo)
                return true;

            Span<byte> b = stackalloc byte[16];
            if (!address.TryWriteBytes(b, out _)) return true;
            if ((b[0] & 0xFE) == 0xFC) return true;                      // fc00::/7 (ULA)
            // LOW-23 (SCR-20261226-22): Block IPv6 transition prefixes (::/96, 64:ff9b::/96, 2002::/16).
            bool isCompat = true;
            for (int i = 0; i < 12; i++) { if (b[i] != 0) { isCompat = false; break; } }
            if (isCompat) return true;
            if (b[0] == 0x20 && b[1] == 0x02) return true;               // 2002::/16 (6to4)
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B &&
                b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
            {
                return true;                                             // 64:ff9b::/96 (NAT64)
            }
            return false;
        }

        return true;
    }

    private async Task DelayUntilNextRefresh(CancellationToken ct)
    {
        var jitter = Random.Shared.Next(JitterSeconds); // thundering-herd guard
        // DNS-01 + LOW-29 (SCR-20261226-22): Wake promptly (<= 60s slices) when user enables auto-update instead of sleeping 168h.
        var hours = Math.Clamp(_updateGate?.DnsRefreshIntervalHours ?? DnsSourceCatalog.DefaultRefreshHours, 6, 168);
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromHours(hours) + TimeSpan.FromSeconds(jitter);
        bool wasAllowed = _updateGate?.IsDnsAutoUpdateAllowed ?? false;
        while (!ct.IsCancellationRequested)
        {
            var remaining = deadline - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero)
                break;
            var slice = remaining > TimeSpan.FromSeconds(60) ? TimeSpan.FromSeconds(60) : remaining;
            await Task.Delay(slice, ct).ConfigureAwait(false);
            bool nowAllowed = _updateGate?.IsDnsAutoUpdateAllowed ?? false;
            if (!wasAllowed && nowAllowed)
                break;
            wasAllowed = nowAllowed;
        }
    }

    public override void Dispose()
    {
        _http.Dispose();
        base.Dispose();
    }

    private static HttpClient CreateClient(RuntimeUpdatePolicyGate? updateGate) => new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false, // DNS-03: Manually validate every redirect hop before connecting.
        AutomaticDecompression = DecompressionMethods.All,
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        ConnectTimeout = TimeSpan.FromSeconds(15),
        MaxConnectionsPerServer = 4,
        // SSRF & Zero-Outbound defense-in-depth (DNS-01): gate before DNS resolution and socket connect.
        ConnectCallback = async (context, ct) =>
        {
            if (updateGate is null || !updateGate.IsDnsAutoUpdateAllowed)
                throw new OperationCanceledException("Outbound DNS blocklist fetch blocked by RuntimeUpdatePolicyGate.");

            var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct)
                .ConfigureAwait(false);

            IPAddress? selected = null;
            foreach (var ip in addresses)
            {
                if (IsBlockedIpAddress(ip))
                    throw new InvalidOperationException(
                        $"SSRF guard blocked connection to private/reserved IP {ip} for host '{context.DnsEndPoint.Host}'.");
                selected ??= ip;
            }

            if (selected is null)
                throw new SocketException((int)SocketError.HostNotFound);

            var socket = new Socket(selected.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true
            };
            try
            {
                await socket.ConnectAsync(selected, context.DnsEndPoint.Port, ct)
                    .ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
    });

    private async Task<DnsSourceResult> FetchSourceAsync(DnsSourceDefinition source,
        DomainDedupSet set, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            if (!ValidateBlocklistUrl(source.Url, out var validatedUri, out var reason))
                return Fail(source.Name, sw, $"invalid url: {reason}");

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromMinutes(FetchTimeoutMinutes));

            // DNS-03: Manually follow up to MaxRedirects HTTPS-only, SSRF-validated hops.
            var currentUri = validatedUri!;
            HttpResponseMessage? response = null;
            try
            {
                for (int hop = 0; hop <= MaxRedirects; hop++)
                {
                    response = await _http.GetAsync(currentUri,
                        HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                        .ConfigureAwait(false);

                    int status = (int)response.StatusCode;
                    if (status is 301 or 302 or 303 or 307 or 308)
                    {
                        var location = response.Headers.Location;
                        response.Dispose();
                        response = null;

                        if (location is null)
                            throw new InvalidOperationException("Redirect response missing Location header.");
                        if (hop == MaxRedirects)
                            throw new InvalidOperationException($"Exceeded maximum redirect hops ({MaxRedirects}).");

                        var nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                        if (!ValidateBlocklistUrl(nextUri.AbsoluteUri, out var validatedNext, out var redirErr))
                            throw new InvalidOperationException($"Blocked disallowed redirect target '{nextUri}': {redirErr}");

                        currentUri = validatedNext!;
                        continue;
                    }

                    break;
                }

                if (response is null)
                    throw new InvalidOperationException("No HTTP response received.");

                if (response.RequestMessage?.RequestUri is { } finalUri &&
                    !string.Equals(finalUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException($"Redirect downgraded scheme to '{finalUri.Scheme}'.");

                response.EnsureSuccessStatusCode();

            var contentLen = response.Content.Headers.ContentLength;
            if (contentLen is > 0 &&
                contentLen.Value > DnsSourceCatalog.MaxCompressedBytesPerSource)
                throw new IOException($"source too large: {contentLen}");

            await using var stream = await response.Content
                .ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            var limited = new LimitedStream(stream, DnsSourceCatalog.MaxCompressedBytesPerSource);

            var before = set.Count;
            var lines = source.Format == DnsSourceFormat.TarGzOfPlain
                ? await IngestTarGzAsync(limited, source.Name, set, timeout.Token)
                    .ConfigureAwait(false)
                : await IngestStreamAsync(limited, source.Name, set,
                    detectGzip: true, timeout.Token).ConfigureAwait(false);

            sw.Stop();
            _logger.LogInformation("DNS source {Name}: {Domains} new domains.",
                source.Name, set.Count - before);
            return new DnsSourceResult(source.Name, set.Count - before, (int)Math.Min(int.MaxValue, lines),
                (int)sw.Elapsed.TotalMilliseconds, Ok: true, Error: null);
            }
            finally
            {
                response?.Dispose();
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return Fail(source.Name, sw, "timeout");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // One dead source must not sink the refresh ⟲ partial success wins.
            _logger.LogWarning(ex, "DNS source {Name} failed.", source.Name);
            return Fail(source.Name, sw, ex.Message);
        }

        static DnsSourceResult Fail(string name, Stopwatch sw, string error) =>
            new(name, 0, 0, (int)sw.Elapsed.TotalMilliseconds, Ok: false, error);
    }

    /// <summary>UT1 ships tar.gz archives ⟲ minimal streaming TAR reader:
    /// walks 512-byte headers, drains every entry body through the parser,
    /// never materializes an archive member in memory. Guarded against gzip/tar bombs.</summary>
    private static async Task<long> IngestTarGzAsync(Stream gzStream,
        string sourceName, DomainDedupSet set, CancellationToken ct)
    {
        // Sniff gzip magic bytes (0x1F 0x8B) so archives remain readable even if
        // SocketsHttpHandler.AutomaticDecompression already decompressed Content-Encoding: gzip.
        var magic = new byte[2];
        var first = await ReadUpToAsync(gzStream, magic, ct).ConfigureAwait(false);
        var replay = new PrependStream(gzStream, magic, first);
        await using Stream decompressed = (first == 2 && magic[0] == 0x1F && magic[1] == 0x8B)
            ? new GZipStream(replay, CompressionMode.Decompress)
            : replay;
        // Cap total decompressed bytes to neutralize gzip bombs.
        await using var gzip = new LimitedStream(decompressed, DnsSourceCatalog.MaxDecompressedBytesPerSource);
        var header = new byte[TarHeaderSize];
        long totalLines = 0;

        while (await ReadExactAsync(gzip, header, ct).ConfigureAwait(false))
        {
            if (IsAllZero(header)) // end-of-archive
                break;

            var size = ParseOctal(header.AsSpan(124, 12));
            if (size < 0 || size > DnsSourceCatalog.MaxDecompressedBytesPerSource)
                throw new IOException($"TAR member size {size} exceeds decompressed limit.");

            var typeFlag = (char)header[156];
            var consumed = 0L;

            if (typeFlag is '0' or '\0' && size > 0 && !set.IsFull) // regular file
            {
                var body = new BoundedStream(gzip, size);
                await using (body.ConfigureAwait(false))
                {
                    totalLines += await IngestStreamAsync(body, sourceName,
                        set, detectGzip: false, ct).ConfigureAwait(false);
                    consumed += size - body.Remaining;
                }
            }

            // Drain remainder (pax headers / non-regular bodies / unread tail) + 512 pad ⟲.
            var leftover = size - consumed;
            while (leftover > 0)
            {
                var chunk = (int)Math.Min(leftover, TarHeaderSize);
                var got = await gzip.ReadAsync(header.AsMemory(0, chunk), ct)
                    .ConfigureAwait(false);
                if (got == 0) break; // truncated ⟲
                leftover -= got;
            }
            var pad = (int)((TarHeaderSize - size % TarHeaderSize) % TarHeaderSize);
            if (pad != 0)
                await DrainExactAsync(gzip, pad, header, ct).ConfigureAwait(false);
        }
        return totalLines;
    }

    /// <summary>
    /// Streams ANY source through PipeReader ⟲. Gzip is sniffed by magic
    /// bytes (0x1F 0x8B) so plain/hosts/dnsmasq/gz all take one code path.
    /// Lines are decoded UTF-8 incrementally into a single bounded char buffer —
    /// ZERO per-line string allocations; strings exist only for NEW unique domains.
    /// </summary>
    private static async Task<long> IngestStreamAsync(Stream stream,
        string sourceName, DomainDedupSet set, bool detectGzip,
        CancellationToken ct)
    {
        Stream inner = stream;
        if (detectGzip)
        {
            var magic = new byte[2];
            var first = await ReadUpToAsync(stream, magic, ct).ConfigureAwait(false);
            var replay = new PrependStream(stream, magic, first);
            if (first == 2 && magic[0] == 0x1F && magic[1] == 0x8B)
            {
                inner = new LimitedStream(
                    new GZipStream(replay, CompressionMode.Decompress),
                    DnsSourceCatalog.MaxDecompressedBytesPerSource);
            }
            else
            {
                inner = replay;
            }
        }

        await using (inner.ConfigureAwait(false))
        {
            var parser = new SpanLineParser(set);
            var reader = PipeReader.Create(inner,
                new StreamPipeReaderOptions(bufferSize: 1 << 16,
                    minimumReadSize: 1 << 12,
                    leaveOpen: true));
            long lines = 0;

            while (!set.IsFull)
            {
                var result = await reader.ReadAsync(ct).ConfigureAwait(false);
                var buffer = result.Buffer;
                if (!buffer.IsEmpty)
                    lines += parser.Consume(ref buffer);

                reader.AdvanceTo(buffer.Start, buffer.End);
                if (result.IsCompleted) break;
            }

            await reader.CompleteAsync().ConfigureAwait(false);
            if (!set.IsFull)
                parser.FlushTail();
            return lines;
        }
    }

    private static async Task<int> ReadUpToAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        var total = 0;
        while (total < buf.Length)
        {
            var n = await s.ReadAsync(buf.AsMemory(total), ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    // ────────────────────────── CACHE (fail-closed ⟲) ────────────────────
    private static void AtomicReplaceWithBackup(string tempPath, string destPath, string bakPath)
    {
        if (File.Exists(destPath))
            File.Replace(tempPath, destPath, bakPath, ignoreMetadataErrors: true);
        else
            File.Move(tempPath, destPath, overwrite: true);
    }

    private async Task<bool> TryVerifyCachePairAsync(string cachePath, string manifestPath, CancellationToken ct)
    {
        if (!File.Exists(cachePath) || !File.Exists(manifestPath))
            return false;

        try
        {
            var manifest = JsonSerializer.Deserialize<DnsCacheManifest>(
                await File.ReadAllTextAsync(manifestPath, ct).ConfigureAwait(false),
                ManifestJsonOptions);
            if (manifest is null || string.IsNullOrWhiteSpace(manifest.ContentSha256))
                return false;

            var actualSha = await Sha256FileAsync(cachePath, ct).ConfigureAwait(false);
            return string.Equals(manifest.ContentSha256, actualSha, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }

    internal async Task<int> LoadCacheAsync(CancellationToken ct)
    {
        try
        {
            Directory.CreateDirectory(_cacheDir);
            var final = Path.Combine(_cacheDir, CacheFileName);
            var manifestFinal = Path.Combine(_cacheDir, ManifestFileName);
            var cacheBak = final + ".bak";
            var manifestBak = manifestFinal + ".bak";
            var manifestTemp = manifestFinal + ".tmp";

            // SCR-20261226-16 (MED-65): Verify live pair first; recover cleanly from crash-mid-swap
            // via staged manifest .tmp or .bak pair before failing closed to empty.
            string? selectedCache = null;
            if (await TryVerifyCachePairAsync(final, manifestFinal, ct).ConfigureAwait(false))
            {
                selectedCache = final;
            }
            else if (await TryVerifyCachePairAsync(final, manifestTemp, ct).ConfigureAwait(false))
            {
                _logger.LogWarning("DNS cache recovered from mid-swap staged manifest ({Temp}).", manifestTemp);
                AtomicReplaceWithBackup(manifestTemp, manifestFinal, manifestBak);
                selectedCache = final;
            }
            else if (await TryVerifyCachePairAsync(cacheBak, manifestFinal, ct).ConfigureAwait(false))
            {
                _logger.LogWarning("DNS cache recovered by rolling back to backup cache ({Bak}).", cacheBak);
                var restoreTmp = final + ".restore.tmp";
                File.Copy(cacheBak, restoreTmp, overwrite: true);
                File.Move(restoreTmp, final, overwrite: true);
                selectedCache = final;
            }
            else if (await TryVerifyCachePairAsync(cacheBak, manifestBak, ct).ConfigureAwait(false))
            {
                _logger.LogWarning("DNS cache recovered from full .bak pair.");
                var restoreCacheTmp = final + ".restore.tmp";
                var restoreManTmp = manifestFinal + ".restore.tmp";
                File.Copy(cacheBak, restoreCacheTmp, overwrite: true);
                File.Copy(manifestBak, restoreManTmp, overwrite: true);
                File.Move(restoreCacheTmp, final, overwrite: true);
                File.Move(restoreManTmp, manifestFinal, overwrite: true);
                selectedCache = final;
            }
            else
            {
                if (File.Exists(final) || File.Exists(manifestFinal))
                    _logger.LogError("DNS cache integrity check FAILED across live and backup pairs — ignoring cache.");
                return 0;
            }

            var set = DomainDedupSet.Create(DnsSourceCatalog.MaxTotalDomains);
            await using var file = new FileStream(selectedCache, FileMode.Open,
                FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
            await using var gzip = new GZipStream(file, CompressionMode.Decompress);
            await using var limited = new LimitedStream(gzip, DnsSourceCatalog.MaxDecompressedBytesPerSource);
            await IngestStreamAsync(limited, "cache", set,
                detectGzip: false, ct).ConfigureAwait(false);

            if (set.Count > 0)
            {
                set.TrimDedupIndex();
                _provider.Swap(BinaryFuseFilter.CreateFromNormalizedUnique(set.Domains));
                _engine?.AdvancePolicyEpoch();
            }
            return set.Count;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Corrupt/unreadable cache ⇒ start from empty filter, never crash ⟲.
            _logger.LogWarning(ex, "DNS blocklist cache unreadable; starting empty.");
            return 0;
        }
    }

    internal async Task SaveCacheAsync(DomainDedupSet set, DnsFetchReport report,
        CancellationToken ct)
    {
        byte[]? rented = null;
        try
        {
            Directory.CreateDirectory(_cacheDir);
            var final = Path.Combine(_cacheDir, CacheFileName);
            var temp = final + ".tmp";
            string sha;

            rented = ArrayPool<byte>.Shared.Rent(CacheWriteBufferBytes);

            // CRITICAL: Dispose GZipStream BEFORE CryptoStream.FlushFinalBlockAsync so the
            // 8-byte gzip CRC32/ISIZE trailer is hashed into SHA-256 and matches on LoadCacheAsync.
            await using (var file = new FileStream(temp, FileMode.Create,
                FileAccess.Write, FileShare.None, 1 << 16, useAsync: true))
            using (var sha256 = SHA256.Create())
            await using (var crypto = new CryptoStream(file, sha256,
                CryptoStreamMode.Write, leaveOpen: true))
            {
                await using (var gzip = new GZipStream(crypto,
                    CompressionLevel.SmallestSize, leaveOpen: true))
                {
                    var offset = 0;
                    var domains = set.Domains;
                    for (var i = 0; i < domains.Count; i++)
                    {
                        var domain = domains[i];
                        var maxBytes = Encoding.UTF8.GetMaxByteCount(domain.Length) + 1;
                        if (offset + maxBytes > rented.Length)
                        {
                            if (offset > 0)
                            {
                                await gzip.WriteAsync(rented.AsMemory(0, offset), ct).ConfigureAwait(false);
                                offset = 0;
                            }
                            if (maxBytes > rented.Length)
                            {
                                // LOW-28 (SCR-20261226-22): Clear reference before Rent() so OOM cannot double-return in finally.
                                var oldBuf = rented;
                                rented = null;
                                ArrayPool<byte>.Shared.Return(oldBuf);
                                rented = ArrayPool<byte>.Shared.Rent(maxBytes);
                            }
                        }

                        var written = Encoding.UTF8.GetBytes(domain.AsSpan(), rented.AsSpan(offset));
                        offset += written;
                        rented[offset++] = (byte)'\n';
                    }

                    if (offset > 0)
                        await gzip.WriteAsync(rented.AsMemory(0, offset), ct).ConfigureAwait(false);
                } // gzip disposed → trailer flushed through crypto into file

                await crypto.FlushFinalBlockAsync(ct).ConfigureAwait(false);
                file.Flush(flushToDisk: true);
                sha = Convert.ToHexString(sha256.Hash!);
            }

            // SCR-20261226-16 (MED-65): Stage and fsync BOTH temp files BEFORE replacing either live file,
            // preserving .bak backups for crash recovery in LoadCacheAsync.
            var manifest = new DnsCacheManifest(
                DateTimeOffset.UtcNow.UtcTicks, sha, report.UniqueDomains,
                report.Results.Where(static r => r.Ok).Select(static r => r.Name).ToArray());
            var manifestFinal = Path.Combine(_cacheDir, ManifestFileName);
            var manifestTemp = manifestFinal + ".tmp";
            var cacheBak = final + ".bak";
            var manifestBak = manifestFinal + ".bak";
            var manifestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(manifest, ManifestJsonOptions));
            await using (var mfs = new FileStream(manifestTemp, FileMode.Create, FileAccess.Write, FileShare.None, 4096, useAsync: true))
            {
                await mfs.WriteAsync(manifestBytes, ct).ConfigureAwait(false);
                mfs.Flush(flushToDisk: true);
            }

            AtomicReplaceWithBackup(temp, final, cacheBak);
            AtomicReplaceWithBackup(manifestTemp, manifestFinal, manifestBak);

            _logger.LogInformation("DNS blocklist cache saved ({Domains} domains).",
                report.UniqueDomains);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Cache write failure is non-fatal ⟲ current filter already live.
            _logger.LogWarning(ex, "Failed to persist DNS blocklist cache.");
        }
        finally
        {
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }

    // ─────────────────────────── TAR / IO helpers ⟲ ──────────────────────
    private const int TarHeaderSize = 512;

    private static async Task<bool> ReadExactAsync(Stream s, byte[] buf,
        CancellationToken ct)
    {
        var off = 0;
        while (off < buf.Length)
        {
            var n = await s.ReadAsync(buf.AsMemory(off), ct).ConfigureAwait(false);
            if (n == 0) return false; // EOF (clean or truncated) ⇒ stop reading, never loop!
            off += n;
        }
        return true;
    }

    private static long ParseOctal(ReadOnlySpan<byte> span)
    {
        // LOW-31 (SCR-20261226-22): Support GNU TAR base-256 binary sizes (MSB 0x80 set).
        if (!span.IsEmpty && (span[0] & 0x80) != 0)
        {
            if ((span[0] & 0x40) != 0)
                return 0;
            long b256 = span[0] & 0x3F;
            for (int i = 1; i < span.Length; i++)
            {
                if (b256 > (long.MaxValue >> 8))
                    return long.MaxValue;
                b256 = (b256 << 8) | span[i];
            }
            return b256;
        }

        long value = 0;
        foreach (var b in span)
        {
            if (b is (byte)' ' or 0) continue; // space/NUL padded
            if (b is < (byte)'0' or > (byte)'7') break;
            value = (value << 3) | (long)(b - (byte)'0');
        }
        return value;
    }

    private static bool IsAllZero(ReadOnlySpan<byte> buf)
    {
        foreach (var b in buf)
            if (b != 0) return false;
        return true;
    }

    private static async Task<string> Sha256FileAsync(string path,
        CancellationToken ct)
    {
        await using var fs = File.OpenRead(path);
        return Convert.ToHexString(
            await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false));
    }

    /// <summary>Reads-and-discards an exact byte count ⟲ tar padding.</summary>
    private static async Task DrainExactAsync(Stream s, int count,
        byte[] scratch, CancellationToken ct)
    {
        while (count > 0)
        {
            var n = await s.ReadAsync(scratch.AsMemory(0,
                Math.Min(count, scratch.Length)), ct).ConfigureAwait(false);
            if (n == 0) return; // truncated ⟲ tolerate
            count -= n;
        }
    }
}

// ═══════════════ ALLOCATION-FREE LINE PARSING ⟲ (03.3 mandate) ════════════

/// <summary>
/// Incremental UTF-8 → char line splitter. Decodes PipeReader segments via a
/// stateful <see cref="Decoder"/> (multibyte-safe across reads) into ONE
/// bounded reusable buffer (capped at <see cref="MaxLineChars"/> to prevent OOM
/// on malformed single-line inputs); per-line work is pure ReadOnlySpan&lt;char&gt;.
/// A string is allocated ONLY when a normalized domain is genuinely new.
/// Supports hosts, plain domain, ABP (<c>||domain^</c>), and dnsmasq (<c>address=/domain/</c>).
/// </summary>
internal sealed class SpanLineParser
{
    public const int MinDomainLength = 3;
    public const int MaxDomainLength = 253;
    public const int MaxLineChars = 4096;

    private readonly DomainDedupSet _set;
    private readonly char[] _buf = new char[MaxLineChars];
    private int _len;
    private readonly Decoder _decoder = Encoding.UTF8.GetDecoder();

    public SpanLineParser(DomainDedupSet set) => _set = set;

    /// <summary>Consumes every COMPLETE line from the sequence ⟲.</summary>
    public long Consume(ref ReadOnlySequence<byte> buffer)
    {
        long lines = 0;
        while (!_set.IsFull)
        {
            var nl = buffer.PositionOf((byte)'\n');
            if (nl is null)
            {
                // Decode complete chars; partial multibyte tail stays in Decoder.
                // Advance buffer to End so PipeReader does not replay already-decoded bytes.
                foreach (var seg in buffer)
                    DecodeSegment(seg.Span, flush: false);
                buffer = buffer.Slice(buffer.End);
                return lines; // need more bytes ⟲
            }

            foreach (var seg in buffer.Slice(0, nl.Value))
                DecodeSegment(seg.Span, flush: false);
            DecodeSegment(ReadOnlySpan<byte>.Empty, flush: true);
            ProcessBufferedLine();
            lines++;
            buffer = buffer.Slice(buffer.GetPosition(1, nl.Value));
        }

        return lines;
    }

    /// <summary>Final unterminated line at EOF ⟲.</summary>
    public void FlushTail()
    {
        DecodeSegment(ReadOnlySpan<byte>.Empty, flush: true);
        if (_len <= 0) return;
        ProcessBufferedLine();
        _len = 0;
    }

    private void DecodeSegment(ReadOnlySpan<byte> src, bool flush)
    {
        if (src.IsEmpty)
        {
            if (flush)
            {
                if (_len < MaxLineChars)
                {
                    _decoder.Convert(ReadOnlySpan<byte>.Empty, _buf.AsSpan(_len),
                        flush: true, out _, out var chars, out _);
                    _len += chars;
                }
                else
                {
                    Span<char> discard = stackalloc char[16];
                    _decoder.Convert(ReadOnlySpan<byte>.Empty, discard,
                        flush: true, out _, out _, out _);
                }
            }
            return;
        }

        Span<char> discardTail = stackalloc char[64];
        while (!src.IsEmpty)
        {
            if (_len >= MaxLineChars)
            {
                // Discard excess tail of oversized lines without growing heap buffer.
                _decoder.Convert(src, discardTail, flush, out var usedD, out var charsD, out _);
                if (usedD == 0 && charsD == 0) return;
                src = src[usedD..];
                continue;
            }

            _decoder.Convert(src, _buf.AsSpan(_len),
                flush, out var used, out var chars, out _);
            _len += chars;
            if (used == 0 && chars == 0) return; // corrupt tail ⟲ drop
            src = src[used..];
        }
    }

    // ─────────────────────────── line processing ⟲ ────────────────────────
    private void ProcessBufferedLine()
    {
        var line = new ReadOnlySpan<char>(_buf, 0, _len).Trim();
        _len = 0;

        // Strip inline '#' comments before parsing tokens.
        var hash = line.IndexOf('#');
        if (hash >= 0) line = line[..hash].Trim();

        if (line.IsEmpty) return;
        if (line.StartsWith("@@", StringComparison.Ordinal)) return;

        if (line.StartsWith("address=/", StringComparison.OrdinalIgnoreCase) ||
            line.StartsWith("server=/", StringComparison.OrdinalIgnoreCase))
        {
            // dnsmasq format (OISD.Big): "address=/domain.com/" or "address=/domain.com/0.0.0.0"
            var firstSlash = line.IndexOf('/');
            var rest = line[(firstSlash + 1)..];
            var nextSlash = rest.IndexOf('/');
            line = nextSlash >= 0 ? rest[..nextSlash] : rest;
        }
        else if (line.StartsWith("||", StringComparison.Ordinal)) // ABP netloc rule
        {
            line = line[2..];
            var stop = line.IndexOfAny('^', '$');
            if (stop >= 0) line = line[..stop];
        }
        else
        {
            // DNS-09: Support multi-domain hosts lines ("0.0.0.0 a.com b.com") as well as plain domain-per-line.
            var firstWs = line.IndexOfAny(' ', '\t');
            if (firstWs >= 0)
            {
                var firstToken = line[..firstWs];
                if (IPAddress.TryParse(firstToken, out _))
                {
                    var rest = line[(firstWs + 1)..];
                    while (!rest.IsEmpty)
                    {
                        rest = rest.TrimStart(" \t");
                        if (rest.IsEmpty) break;
                        var nextWs = rest.IndexOfAny(' ', '\t');
                        var tok = nextWs >= 0 ? rest[..nextWs] : rest;
                        NormalizeAndAdd(tok);
                        rest = nextWs >= 0 ? rest[(nextWs + 1)..] : ReadOnlySpan<char>.Empty;
                    }
                    return;
                }
                var lastWs = line.LastIndexOfAny(' ', '\t');
                line = line[(lastWs + 1)..].TrimEnd();
            }
        }

        NormalizeAndAdd(line);
    }

    /// <summary>Mirrors DomainVerdictEngine.Normalize exactly ⟲ as a span,
    /// rejecting anything that could never match a canonical query key.
    /// Raw non-ASCII (unpunycoded IDN) is rejected ⟲: sources ship punycode.</summary>
    private void NormalizeAndAdd(ReadOnlySpan<char> raw)
    {
        if (raw.Length is < MinDomainLength or > MaxDomainLength) return;

        Span<char> norm = stackalloc char[MaxDomainLength + 1];
        var n = 0;

        // SCR-20261226-16 (MED-71): Strip leading wildcard prefix ("*.domain.com") instead of dropping it.
        while (raw.Length >= 2 && raw[0] == '*' && raw[1] == '.')
            raw = raw[2..];

        // Strip leading dots/hyphens before checking "www." (e.g. dnsmasq "address=/.www.example.com/").
        while (!raw.IsEmpty && raw[0] is '.' or '-')
            raw = raw[1..];

        // Leading "www." strip ⟲ canonical both ways per ingestion rule.
        if (raw.Length > 4 &&
            raw.Slice(0, 4).Equals("www.", StringComparison.OrdinalIgnoreCase))
            raw = raw[4..];

        foreach (var ch0 in raw)
        {
            var ch = ch0 is >= 'A' and <= 'Z' ? (char)(ch0 + 32) : ch0;
            var ok = ch is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '.';
            if (!ok || n >= norm.Length) return; // junk / raw IDN / URL chars ⟲
            if (ch == '.' && n > 0 && norm[n - 1] == '.') return;
            norm[n++] = ch;
        }

        while (n > 0 && norm[n - 1] is '.' or '-') n--; // trailing junk ⟲
        var start = 0;
        while (start < n && norm[start] is '.' or '-') start++;

        var final = norm.Slice(start, n - start);
        if (final.Length < MinDomainLength) return;
        if (!final.Contains('.')) return; // TLD-less junk ⟲

        // SCR-20261226-16 (MED-71): Exclude IP literals (e.g., "0.0.0.0 0.0.0.0") and localhost aliases.
        if (IPAddress.TryParse(final, out _)) return;
        if (final.Equals("localhost", StringComparison.Ordinal) ||
            final.StartsWith("localhost.", StringComparison.Ordinal) ||
            final.EndsWith(".localhost", StringComparison.Ordinal) ||
            final.Equals("localdomain", StringComparison.Ordinal) ||
            final.EndsWith(".localdomain", StringComparison.Ordinal) ||
            final.Equals("ip6-localhost", StringComparison.Ordinal) ||
            final.Equals("ip6-loopback", StringComparison.Ordinal))
            return;

        _set.Add(final); // allocs only if NEW ⟲
    }
}

/// <summary>
/// Cross-source deduplication core ⟲. Membership tests run on a combined
/// 128-bit XxHash64‖XxHash3 fingerprint and enforce <see cref="DnsSourceCatalog.MaxTotalDomains"/>.
/// </summary>
internal sealed class DomainDedupSet
{
    public const int InitialCapacity = 1 << 12;

    private readonly HashSet<(ulong H1, ulong H2)> _seen = new(InitialCapacity);
    private readonly List<string> _domains = new(InitialCapacity);
    private readonly int _maxDomains;

    private DomainDedupSet(int maxDomains) => _maxDomains = Math.Max(1, maxDomains);

    /// <summary>Unique canonical domains, insertion-ordered ⟲.</summary>
    public IReadOnlyList<string> Domains => _domains;

    public int Count => _domains.Count;

    public bool IsFull => _domains.Count >= _maxDomains;

    public static DomainDedupSet Create(int maxDomains = DnsSourceCatalog.MaxTotalDomains) =>
        new(maxDomains);

    /// <summary>Adds the span; allocates the backing string ONLY on first sight ⟲.</summary>
    public bool Add(ReadOnlySpan<char> domain)
    {
        if (_domains.Count >= _maxDomains) return false;

        var bytes = System.Runtime.InteropServices.MemoryMarshal.AsBytes(domain);
        var fp = (System.IO.Hashing.XxHash64.HashToUInt64(bytes),
                  System.IO.Hashing.XxHash3.HashToUInt64(bytes));
        if (!_seen.Add(fp)) return false; // duplicate ⟲
        _domains.Add(new string(domain));
        return true;
    }

    /// <summary>Releases the dedup hash table after ingestion to lower peak RAM during filter build.</summary>
    public void TrimDedupIndex()
    {
        _seen.Clear();
        _seen.TrimExcess();
    }
}

// ═══════════════════════ BOUNDED STREAM WRAPPERS ⟲ ════════════════════════

/// <summary>Hard download/decompression cap ⟲: throws the moment a source exceeds budget.</summary>
internal sealed class LimitedStream : Stream
{
    private readonly Stream _inner;
    private readonly bool _leaveOpen;
    private readonly byte[] _probe = new byte[1];
    private long _read;

    public LimitedStream(Stream inner, long limit, bool leaveOpen = false)
        => (_inner, Limit, _leaveOpen) = (inner, limit, leaveOpen);

    private long Limit { get; }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => _read; set => throw new NotSupportedException(); }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer,
        CancellationToken ct = default)
    {
        if (_read >= Limit)
        {
            // Probe 1 byte so a stream whose exact length equals Limit returns clean EOF (0).
            var extra = await _inner.ReadAsync(_probe.AsMemory(), ct).ConfigureAwait(false);
            if (extra == 0) return 0;
            throw new IOException("blocklist source exceeded size cap");
        }
        if (buffer.Length > Limit - _read) buffer = buffer[..(int)(Limit - _read)];
        var n = await _inner.ReadAsync(buffer, ct).ConfigureAwait(false);
        _read += n;
        return n;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count,
        CancellationToken ct) =>
        ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override void Flush() { }
    public override long Seek(long o, SeekOrigin d) => throw new NotSupportedException();
    public override void SetLength(long v) => throw new NotSupportedException();
    public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    public override int Read(byte[] b, int o, int c) =>
        Read(b.AsSpan(o, c));

    public override int Read(Span<byte> buffer)
    {
        if (buffer.IsEmpty) return 0;
        if (_read >= Limit)
        {
            if (_inner.Read(_probe.AsSpan(0, 1)) == 0) return 0;
            throw new IOException("blocklist source exceeded size cap");
        }
        if (buffer.Length > Limit - _read) buffer = buffer[..(int)(Limit - _read)];
        var n = _inner.Read(buffer);
        _read += n;
        return n;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_leaveOpen)
            _inner.Dispose();
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (!_leaveOpen)
            await _inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>Exposes exactly <c>size</c> bytes of the parent ⟲ one tar entry.</summary>
internal sealed class BoundedStream : Stream
{
    private readonly Stream _inner;
    private long _remaining;

    public BoundedStream(Stream inner, long size)
        => (_inner, _remaining) = (inner, size);

    public long Remaining => _remaining;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => 0; set => throw new NotSupportedException(); }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer,
        CancellationToken ct = default)
    {
        if (_remaining <= 0) return 0;
        if (buffer.Length > _remaining) buffer = buffer[..(int)_remaining];
        var n = await _inner.ReadAsync(buffer, ct).ConfigureAwait(false);
        _remaining -= n;
        return n;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count,
        CancellationToken ct) =>
        ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override void Flush() { }
    public override long Seek(long o, SeekOrigin d) => throw new NotSupportedException();
    public override void SetLength(long v) => throw new NotSupportedException();
    public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    public override int Read(byte[] b, int o, int c) =>
        throw new NotSupportedException();
}

/// <summary>Replays probe bytes consumed during gzip sniffing ⟲ no data loss, async-native.</summary>
internal sealed class PrependStream : Stream
{
    private readonly Stream _inner;
    private readonly byte[] _head;
    private readonly int _length;
    private int _pos;

    public PrependStream(Stream inner, byte[] head, int length)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _head = head ?? throw new ArgumentNullException(nameof(head));
        _length = Math.Clamp(length, 0, head.Length);
        _pos = 0;
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => 0; set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_pos < _length)
        {
            var n = Math.Min(count, _length - _pos);
            Array.Copy(_head, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }

        return _inner.Read(buffer, offset, count);
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (_pos < _length)
        {
            var n = Math.Min(buffer.Length, _length - _pos);
            _head.AsSpan(_pos, n).CopyTo(buffer.Span);
            _pos += n;
            return ValueTask.FromResult(n);
        }

        return _inner.ReadAsync(buffer, ct);
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count,
        CancellationToken ct) =>
        ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();

    public override void Flush() { }
    public override long Seek(long o, SeekOrigin d) => throw new NotSupportedException();
    public override void SetLength(long v) => throw new NotSupportedException();
    public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
}

// ═══════════════════════ TELEMETRY RECORDS ⟲ ══════════════════════════════

/// <summary>Per-source outcome for UI / audit trail ⟲.</summary>
internal sealed record DnsSourceResult(
    string Name, int Domains, int LinesProcessed, int ElapsedMs,
    bool Ok, string? Error);

/// <summary>Whole-refresh report ⟲ exposed as DnsSourceFetcher.LastReport.</summary>
internal sealed record DnsFetchReport(
    int UniqueDomains, int ElapsedSeconds, DnsSourceResult[] Results,
    DateTimeOffset CompletedUtc, bool Succeeded);

/// <summary>Cache sidecar ⟲ integrity gate for fail-closed boot.</summary>
internal sealed record DnsCacheManifest(
    long SavedUtcTicks, string ContentSha256, int Domains, string[] Sources);
