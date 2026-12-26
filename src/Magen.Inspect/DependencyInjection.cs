namespace Magen.Inspect;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

/// <summary>DI surface for Module 3 ⟲ legacy + Magen 2.1 v3 zero-AI inspection stack.</summary>
public static class DependencyInjection
{
    /// <summary>
    /// [R14-P0-02 / Wave 44] Unified MDIC v2/v3 dictionary search paths (AppContext.BaseDirectory canonical
    /// install paths first so Windows Services with CWD=System32 always locate bundled dictionaries, followed
    /// by v3.6-production lexicon, ProgramData, and legacy fallbacks).
    /// </summary>
    // [SCR-20261222-06 / HIGH-60]
    // What: Restrict default dictionary search paths to trusted absolute install / ProgramData directories.
    // How: Removed all CWD-relative paths ("models/", "artifacts/", "bundles/") so an unprivileged working
    //      directory cannot plant a forged dictionary ahead of the signed install-directory bundle.
    // Why: Prevents CWD-hijacking and enforces pinned Ed25519 verification on production dictionaries.
    internal static readonly string[] DictionarySearchPaths =
    {
        Path.Combine(AppContext.BaseDirectory, "models", "dictionary_v2.mdic"),
        Path.Combine(AppContext.BaseDirectory, "models", "v3.6-production", "magen-lexicon-v3.2.mdic"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "models", "dictionary_v2.mdic"),
        Path.Combine(AppContext.BaseDirectory, "artifacts", "models", "dictionary_v2.mdic"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "dictionaries", "flagged.dat"),
    };

    /// <summary>
    /// [Wave 44] Default search paths for the 101-point Halachic modesty calibration curve,
    /// including AppContext.BaseDirectory\artifacts\ for Windows Service deployments (CWD=System32).
    /// </summary>
    private static readonly string[] CalibrationSearchPaths =
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "calibration", "modesty-calibration-0-100.json"),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Magen", "config", "modesty-calibration-0-100.json"),
        Path.Combine(AppContext.BaseDirectory, "artifacts", "modesty-calibration-0-100.json"),
        Path.Combine(AppContext.BaseDirectory, "artifacts", "calibration", "modesty-calibration-0-100.json"),
        Path.Combine(AppContext.BaseDirectory, "models", "v3.6-production", "modesty-calibration-0-100-v4.5.json"),
        Path.Combine("artifacts", "modesty-calibration-0-100.json"),
        Path.Combine("artifacts", "calibration", "modesty-calibration-0-100.json"),
        "modesty-calibration-0-100.json",
    };

    /// <summary>
    /// Backward-compatible v2.1 registration entry point wiring all legacy and v3 inspection services.
    /// </summary>
    public static IServiceCollection AddMagenInspection(
        this IServiceCollection services,
        string? dictionaryPath = null) =>
        AddMagenInspection(
            services,
            dictionaryPath: dictionaryPath,
            calibrationPath: null,
            defaultIntensity: 50.0,
            videoScannerOptions: null,
            videoExtractorOptions: null);

    /// <summary>
    /// Full Magen 2.1 v3 DI registration wiring the Halachic policy binder (0..100),
    /// calibrated PixelHeuristicsEngine, FastVideoFrameScanner, VideoStreamExtractor,
    /// MagenInspectV3Bridge (IFastVideoFrameScannerSink), and all existing Magen.Inspect services.
    /// </summary>
    internal static IServiceCollection AddMagenInspection(
        this IServiceCollection services,
        string? dictionaryPath,
        string? calibrationPath,
        double defaultIntensity = 50.0,
        VideoScannerOptions? videoScannerOptions = null,
        VideoExtractorOptions? videoExtractorOptions = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        // [R14-P0-01/02] Load MDIC v2 signed dictionary with severity tiers 0..3 & health telemetry.
        var dictLoad = LoadConfiguredDictionaryV2(dictionaryPath);
        var flaggedTerms = dictLoad.FlaggedTerms;
        services.AddSingleton(dictLoad.Health);

        // Resolve optional calibration JSON once so HalachicModestyPolicyBinder and
        // ModestyCalibrationTable share the exact same 0..100 calibration source.
        var resolvedCalibrationPath = ResolveCalibrationPath(calibrationPath);
        var effectiveIntensity = double.IsNaN(defaultIntensity)
            ? 50.0
            : Math.Clamp(defaultIntensity, HalachicModestyProfile.MinIntensity, HalachicModestyProfile.MaxIntensity);

        var policyBinder = LoadPolicyBinder(resolvedCalibrationPath);
        HalachicModestyPolicyBinder.ConfigureDefault(policyBinder);

        var calibrationTable = ModestyCalibrationTable.LoadOrDefault(resolvedCalibrationPath);
        var effectiveScannerOptions = videoScannerOptions ?? VideoScannerOptions.Default;
        var effectiveExtractorOptions = videoExtractorOptions ?? new VideoExtractorOptions();
        effectiveExtractorOptions.Validate();

        // ── Halachic 0..100 Policy Binder & Active Profile ──
        // Note: HalachicModestyProfile is a readonly record struct (value type), so register
        // via non-generic AddSingleton(Type, Func<IServiceProvider, object>) to avoid CS0452.
        services.AddSingleton(policyBinder);
        services.AddSingleton(
            typeof(HalachicModestyProfile),
            sp => (object)sp.GetRequiredService<HalachicModestyPolicyBinder>().Resolve(effectiveIntensity));
        services.AddSingleton<Func<double, HalachicModestyProfile>>(
            sp => sp.GetRequiredService<HalachicModestyPolicyBinder>().Resolve);

        // W3-CRIT-02 fix: ensure live Func<UnifiedPolicySnapshot> is always registered even if
        // AddMagenInspection is invoked before or without AddMagenCore.
        services.TryAddSingleton<Func<UnifiedPolicySnapshot>>(sp =>
        {
            var provider = sp.GetService<IUnifiedPolicyProvider>();
            return provider is not null
                ? () => provider.Current
                : () => UnifiedPolicySnapshot.Create(effectiveIntensity);
        });

        // ── Script-aware text tokenizers & analyzers (Latin, Hebrew, Arabic, Cyrillic, Greek, CJK) + router (MED-87) ──
        services.AddSingleton<IScriptTextAnalyzer>(_ => new LatinScriptAnalyzer(flaggedTerms));
        services.AddSingleton<IScriptTextAnalyzer>(_ => new HebrewScriptAnalyzer(flaggedTerms));
        services.AddSingleton<IScriptTextAnalyzer>(_ => new ArabicScriptAnalyzer(flaggedTerms));
        services.AddSingleton<IScriptTextAnalyzer>(_ => new CyrillicScriptAnalyzer(flaggedTerms));
        services.AddSingleton<IScriptTextAnalyzer>(_ => new GreekScriptAnalyzer(flaggedTerms));
        services.AddSingleton<IScriptTextAnalyzer>(_ => new CjkScriptAnalyzer(flaggedTerms));
        services.AddSingleton<TextAnalysisRouter>();

        // ── Scoring + enforcement internals loaded from configured MDIC v2 dictionary ──
        services.AddSingleton(sp => new TextScoringEngine(
            flaggedTerms,
            sp.GetService<FilteringThresholds>(),
            dictLoad.AllowlistTerms,
            dictLoad.SeverityByTerm,
            sp.GetService<TextAnalysisRouter>(),
            dictionaryLoadedOverride: dictLoad.Health.DictionaryLoaded));
        // SCR-20261213-01 (F-050): Wire AllowlistTerms so DualScoringEngine preserves benign-context allowlist terms.
        services.AddSingleton(_ => new DualScoringEngine(flaggedTerms, dictLoad.SeverityByTerm, dictLoad.AllowlistTerms));
        services.AddSingleton<CssInjector>();
        services.AddSingleton<DomTreeSurgicalFilter>(sp =>
            new DomTreeSurgicalFilter(sp.GetService<IDomBlockFingerprintCache>()));

        // ── Streaming pipeline orchestrator ⟲ §3 IPipelineOrchestrator ──
        services.AddSingleton<IPipelineOrchestrator>(sp => new InspectionPipelineOrchestrator(
            sp.GetRequiredService<TextScoringEngine>(),
            sp.GetService<FilteringThresholds>(),
            sp.GetService<IDnsFeedbackReporter>(),
            sp.GetService<DualScoringEngine>(),
            new LazyAiInferenceChannel(sp),
            sp.GetService<Func<UnifiedPolicySnapshot>>(),
            sp.GetService<IUnifiedFastAccessGate>()));

        // ── Image perceptual-hash channel ⟲ content-type gate target (PROMPT 7B) ──
        services.AddSingleton<ImagePhashChannel>();

        // ── Visual funnel STAGE 2 (v3) ⟲ calibrated heuristic pixel analysis ──
        services.AddSingleton(calibrationTable);
        services.AddSingleton(sp => new PixelHeuristicsEngine(
            sp.GetRequiredService<ModestyCalibrationTable>()));
        // SCR-20261213-01 (F-049): Register SkiaSharp RGB384 seam so Magen.AI can auto-convert >515 KB images.
        services.AddSingleton<IRgb384ImageDecoder, PixelHeuristicsRgb384Decoder>();

        // ── Visual funnel STAGE 2 (v3) ⟲ zero-AI real-time video scanner & extractor ──
        // VideoScannerOptions is a readonly record struct (value type) -> non-generic registration.
        services.AddSingleton(typeof(VideoScannerOptions), (object)effectiveScannerOptions);
        services.AddSingleton(effectiveExtractorOptions);
        services.AddSingleton(sp => new VideoStreamExtractor(
            sp.GetRequiredService<VideoExtractorOptions>()));

        // FastVideoFrameScanner & MagenInspectV3Bridge hold per-stream temporal/pHash state,
        // so register as Transient to guarantee clean per-stream isolation and disposal.
        services.AddTransient(sp => new FastVideoFrameScanner(
            sp.GetRequiredService<PixelHeuristicsEngine>(),
            effectiveScannerOptions));
        services.AddTransient(sp =>
        {
            // INSP-16: Read live policy intensity rather than stale startup default.
            var liveIntensity = sp.GetService<Func<UnifiedPolicySnapshot>>()?.Invoke().Intensity ?? effectiveIntensity;
            return new MagenInspectV3Bridge(
                sp.GetRequiredService<VideoStreamExtractor>(),
                sp.GetRequiredService<FastVideoFrameScanner>(),
                sp.GetRequiredService<HalachicModestyPolicyBinder>(),
                sp.GetRequiredService<HalachicModestyPolicyBinder>().Resolve(liveIntensity));
        });
        services.AddTransient<IFastVideoFrameScannerSink>(sp =>
            sp.GetRequiredService<MagenInspectV3Bridge>());

        // ── Local CA + MITM listener lifecycle (PROMPT 3B/3A) — driven by Worker ──
        // QA-v2.1 FIX: wire ALL optional Magen 2.1 dependencies (ReverseNatTable,
        // IPipelineOrchestrator, ImagePhashChannel, PixelHeuristicsEngine, CoreCounters)
        // via GetService so production hosts get full inspection/NAT/telemetry while
        // isolated unit-test containers still boot cleanly.
        services.AddSingleton<MitmProxy.CertificateAuthority>(sp =>
            new MitmProxy.CertificateAuthority(
                sp.GetService<SecurityHardeningOptions>()?.AutoInstallRootCaAtRuntime
                    ?? MitmProxy.CertificateAuthority.DefaultAutoInstallRootCaAtRuntime));
        services.AddSingleton<MitmProxy.MitmProxyCore>(sp =>
            new MitmProxy.MitmProxyCore(
                sp.GetRequiredService<MitmProxy.CertificateAuthority>(),
                sp.GetRequiredService<TextScoringEngine>(),
                sp.GetService<Microsoft.Extensions.Logging.ILogger<MitmProxy.MitmProxyCore>>(),
                sp.GetService<IReverseNatTable>(),
                sp.GetService<IPipelineOrchestrator>(),
                sp.GetService<ImagePhashChannel>(),
                sp.GetService<PixelHeuristicsEngine>(),
                sp.GetService<CoreCounters>(),
                sniBypassDomains: null,
                domFilter: sp.GetService<DomTreeSurgicalFilter>(),
                cssInjector: sp.GetService<CssInjector>(),
                dualScoring: sp.GetService<DualScoringEngine>(),
                textRouter: sp.GetService<TextAnalysisRouter>(),
                // SCR-20261225-15 (MED-83): Construct per-stream bridge directly so Root IServiceProvider
                // never tracks Transient IDisposable instances until service shutdown (unbounded memory leak).
                videoBridgeFactory: () =>
                {
                    var liveIntensity = sp.GetService<Func<UnifiedPolicySnapshot>>()?.Invoke().Intensity ?? effectiveIntensity;
                    var binder = sp.GetRequiredService<HalachicModestyPolicyBinder>();
                    var scanner = new FastVideoFrameScanner(
                        sp.GetRequiredService<PixelHeuristicsEngine>(),
                        effectiveScannerOptions);
                    return new MagenInspectV3Bridge(
                        sp.GetRequiredService<VideoStreamExtractor>(),
                        scanner,
                        binder,
                        binder.Resolve(liveIntensity));
                },
                policyProvider: sp.GetService<Func<UnifiedPolicySnapshot>>(),
                aiChannel: new LazyAiInferenceChannel(sp),
                verdictStore: sp.GetService<IShardedVerdictStore>(),
                urlPrefixRules: sp.GetService<IUrlPrefixRuleStore>(),
                perceptualHashIndex: sp.GetService<IPerceptualHashIndex>(),
                domBlockCache: sp.GetService<IDomBlockFingerprintCache>(),
                fastPathEngine: sp.GetService<IFastPathEngine>(),
                fastAccessGate: sp.GetService<IUnifiedFastAccessGate>(),
                protectedConfigApiPort: sp.GetService<ConfigApiOptions>()?.Port));

        return services;
    }

    internal sealed record DictionaryHealthStatus(
        bool DictionaryLoaded,
        int FlaggedEntryCount,
        int AllowlistEntryCount,
        int FormatVersion,
        bool SignatureVerified,
        string? LoadedPath,
        string? FailureReason);

    private readonly record struct LoadedDictionaryPayload(
        IReadOnlyList<string> FlaggedTerms,
        IReadOnlyList<string> AllowlistTerms,
        IReadOnlyDictionary<string, int> SeverityByTerm,
        DictionaryHealthStatus Health);

    internal static IEnumerable<string> EnumerateVersionedCandidates(
        IEnumerable<string> directories,
        string[] patterns)
    {
        var discovered = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var dir in directories)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            foreach (var pattern in patterns)
            {
                try
                {
                    foreach (var file in Directory.EnumerateFiles(dir, pattern, SearchOption.TopDirectoryOnly))
                    {
                        var full = Path.GetFullPath(file);
                        if (seen.Add(full))
                            discovered.Add(full);
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        // Prefer highest filename/version descending (e.g., v3.2 > v2, v4.7 > v4.5)
        discovered.Sort((a, b) => string.Compare(Path.GetFileName(b), Path.GetFileName(a), StringComparison.OrdinalIgnoreCase));
        return discovered;
    }

    private static LoadedDictionaryPayload LoadConfiguredDictionaryV2(string? explicitPath)
    {
        var fallbackDirs = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "models"),
            Path.Combine(AppContext.BaseDirectory, "models", "v3.6-production"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Magen", "models"),
        };

        var baseCandidates = string.IsNullOrWhiteSpace(explicitPath)
            ? DictionarySearchPaths
            : new[] { explicitPath, Path.Combine(AppContext.BaseDirectory, explicitPath) }.Concat(DictionarySearchPaths);

        var candidates = baseCandidates.Concat(
            EnumerateVersionedCandidates(fallbackDirs, new[] { "dictionary_v*.mdic", "magen-lexicon-v*.mdic", "*.mdic" }));

        string? lastError = null;
        var tried = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in candidates)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) continue;
            var full = Path.GetFullPath(path);
            if (!tried.Add(full)) continue;
            try
            {
                // [SCR-20261222-06 / HIGH-60] Require pinned Ed25519 signature & reject unsigned v1/v2/v3.
                using var dict = BinaryDictionary.OpenTrusted(full);
                if (dict.FormatVersion < 2 || !dict.SignatureVerified)
                {
                    lastError = $"Dictionary '{full}' failed Ed25519 signature verification (v{dict.FormatVersion}).";
                    continue;
                }
                if (dict.Count == 0)
                {
                    lastError = $"Dictionary '{full}' loaded with 0 flagged terms.";
                    continue;
                }

                var health = new DictionaryHealthStatus(
                    DictionaryLoaded: true,
                    FlaggedEntryCount: dict.Count,
                    AllowlistEntryCount: dict.AllowlistTerms.Count,
                    FormatVersion: dict.FormatVersion,
                    SignatureVerified: dict.SignatureVerified,
                    LoadedPath: full,
                    FailureReason: null);

                return new LoadedDictionaryPayload(
                    dict.Terms.ToArray(),
                    dict.AllowlistTerms.ToArray(),
                    new Dictionary<string, int>(dict.SeverityByTerm, StringComparer.OrdinalIgnoreCase),
                    health);
            }
            catch (Exception ex)
            {
                lastError = $"Failed to load dictionary '{full}': {ex.Message}";
            }
        }

        return new LoadedDictionaryPayload(
            Array.Empty<string>(),
            Array.Empty<string>(),
            new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase),
            new DictionaryHealthStatus(
                DictionaryLoaded: false,
                FlaggedEntryCount: 0,
                AllowlistEntryCount: 0,
                FormatVersion: 0,
                SignatureVerified: false,
                LoadedPath: null,
                FailureReason: lastError ?? "No dictionary_v2.mdic found in configured search paths."));
    }

    internal static string? ResolveCalibrationPath(string? explicitPath)
    {
        var baseCandidates = string.IsNullOrWhiteSpace(explicitPath)
            ? CalibrationSearchPaths
            : new[] { explicitPath, Path.Combine(AppContext.BaseDirectory, explicitPath) }.Concat(CalibrationSearchPaths);

        foreach (var path in baseCandidates)
        {
            if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
            {
                return path;
            }
        }

        // Wave 44: Versioned fallback discovery if exact modesty-calibration-0-100.json is absent.
        var fallbackDirs = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Magen", "calibration"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Magen", "config"),
            Path.Combine(AppContext.BaseDirectory, "artifacts"),
            Path.Combine(AppContext.BaseDirectory, "models", "v3.6-production"),
            Path.Combine("artifacts"),
        };

        foreach (var candidate in EnumerateVersionedCandidates(fallbackDirs, new[] { "modesty-calibration-0-100*.json" }))
        {
            if (File.Exists(candidate))
                return candidate;
        }

        return null;
    }

    private static HalachicModestyPolicyBinder LoadPolicyBinder(string? calibrationPath)
    {
        if (string.IsNullOrWhiteSpace(calibrationPath))
        {
            return HalachicModestyPolicyBinder.CreateEmbeddedFallback();
        }

        return HalachicModestyPolicyBinder.LoadFromFile(calibrationPath, out _);
    }

    /// <remarks>
    /// INSP-16 (What/How/Why): Uses thread-safe <see cref="Lazy{T}"/> with ExecutionAndPublication
    /// so concurrent cold-start requests never observe a half-initialized null channel.
    /// </remarks>
    private sealed class LazyAiInferenceChannel(IServiceProvider sp) : IAiInferenceChannel
    {
        private readonly Lazy<IAiInferenceChannel?> _inner = new(
            () =>
            {
                try { return sp.GetService<IAiInferenceChannel>(); }
                catch { return null; }
            },
            System.Threading.LazyThreadSafetyMode.ExecutionAndPublication);

        private IAiInferenceChannel? ResolveInner() => _inner.Value;

        public Task<UnifiedVerdict?> InferAsync(FilteringContextObject job, CancellationToken ct)
        {
            var inner = ResolveInner();
            return inner is null ? Task.FromResult<UnifiedVerdict?>(null) : inner.InferAsync(job, ct);
        }

        public Task<UnifiedVerdict?> InferJobAsync(AiInspectionJob job, CancellationToken ct)
        {
            var inner = ResolveInner();
            return inner is null ? Task.FromResult<UnifiedVerdict?>(null) : inner.InferJobAsync(job, ct);
        }

        public Task<UnifiedVerdict?> InferImageAsync(
            Guid requestId,
            ReadOnlyMemory<byte> imageBytes,
            CancellationToken ct,
            float priorLogOdds = 0f,
            float blockThreshold = 0.5f)
        {
            var inner = ResolveInner();
            return inner is null
                ? Task.FromResult<UnifiedVerdict?>(null)
                : inner.InferImageAsync(requestId, imageBytes, ct, priorLogOdds, blockThreshold);
        }

        public Task<UnifiedVerdict?> InferImageAsync(
            Guid requestId,
            ReadOnlyMemory<byte> imageBytes,
            CancellationToken ct,
            float priorLogOdds,
            float blockThreshold,
            int intensity)
        {
            var inner = ResolveInner();
            return inner is null
                ? Task.FromResult<UnifiedVerdict?>(null)
                : inner.InferImageAsync(requestId, imageBytes, ct, priorLogOdds, blockThreshold, intensity);
        }

        public Task<UnifiedVerdict?> InferRgb384Async(
            Guid requestId,
            ReadOnlyMemory<byte> rgb384Bytes,
            CancellationToken ct,
            float priorLogOdds = 0f,
            float blockThreshold = 0.5f,
            int intensity = 50)
        {
            var inner = ResolveInner();
            return inner is null
                ? Task.FromResult<UnifiedVerdict?>(null)
                : inner.InferRgb384Async(requestId, rgb384Bytes, ct, priorLogOdds, blockThreshold, intensity);
        }

        public Task<UnifiedVerdict?> InferVideoKeyframeAsync(
            Guid requestId,
            ReadOnlyMemory<byte> extradataAndIdrNalu,
            ushort codecTag,
            ushort extradataLength,
            CancellationToken ct,
            float priorLogOdds = 0f,
            float blockThreshold = 0.5f,
            int intensity = 50)
        {
            var inner = ResolveInner();
            return inner is null
                ? Task.FromResult<UnifiedVerdict?>(null)
                : inner.InferVideoKeyframeAsync(
                    requestId, extradataAndIdrNalu, codecTag, extradataLength,
                    ct, priorLogOdds, blockThreshold, intensity);
        }
    }

    /// <summary>
    /// Internal SkiaSharp-backed <see cref="IRgb384ImageDecoder"/> registered by Magen.Inspect
    /// so Magen.AI can auto-convert &gt;504 KB images to 384x384 RGB without a direct DAG dependency.
    /// </summary>
    private sealed class PixelHeuristicsRgb384Decoder : IRgb384ImageDecoder
    {
        public bool TryDecodeToRgb384(ReadOnlySpan<byte> compressedImageBytes, Span<byte> destinationRgb384)
            => PixelHeuristicsEngine.TryDecodeToRgb384x384(compressedImageBytes, destinationRgb384);
    }
}
