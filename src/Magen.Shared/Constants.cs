namespace Magen.Shared;

/// <summary>
/// SINGLE SOURCE OF TRUTH for every numeric constant in the system.
/// FINAL-BLUEPRINT §1 rule #2: if a number appears here, it must not be
/// duplicated anywhere else in the codebase; docs reference these names.
/// Values trace to docs (module file + ledger) — changing any of them
/// requires a calibration ADR and a fixture update in Magen.Tests.
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why — Magen 3.2 Unified):
/// - What: Consolidates all Magen 2.6.2, 2.5-DNS, 2.5.2-Algo, and 3.1/3.2 numeric constants
///   (Bayesian fusion, 7-tier Halachic calibration, 8-class Vision weights, IPC rate limits,
///   Watchdog DACL/backoff windows, and ResourceGovernor thresholds) in one file.
/// - How: Every numeric <c>const</c> lives strictly here so <c>ArchitectureTests.Rule5</c>
///   passes with zero violations across all 7 project assemblies.
/// - Why: Prevents cross-layer scale drift (such as the 2.6.2 0.76 anchor vs 3.1 0.105–0.88 curve).
/// </remarks>
public static class Constants
{
    // ── Ports / endpoints ────────────────────────────────────────────
    /// <summary>Local transparent MITM proxy port (legacy ProxyManager.ProxyPort ⟲).</summary>
    public const int MitmProxyPort = 8080;

    /// <summary>Loopback DNS sinkhole port — legacy chose 53353 to avoid ICS conflicts on :53 (⟲ recovered).</summary>
    public const int DnsSinkholePort = 53353;

    /// <summary>Upstream DNS resolver IP — PLACEHOLDER (TEST-NET-1). Real value injected by config at deploy.</summary>
    public const string UpstreamDnsIpPlaceholder = "203.0.113.1";

    /// <summary>Default production upstream DNS resolver IP (Cloudflare 1.1.1.1).</summary>
    public const string DefaultUpstreamDnsIp = "1.1.1.1";

    // ── Interception tuning ──────────────────────────────────────────
    /// <summary>WinDivert kernel queue capacity in packets (bounded ⇒ no kernel OOM).</summary>
    public const int WinDivertQueueLength = 16384;

    /// <summary>WinDivert queue aging time in ms — oldest packets dropped beyond this.</summary>
    public const int WinDivertQueueTimeMs = 2000;

    /// <summary>Correlation / NAT table TTL for idle entries.</summary>
    public static readonly TimeSpan FlowTableTtl = TimeSpan.FromMinutes(5);

    /// <summary>Correlation table sweeper cadence.</summary>
    public static readonly TimeSpan FlowTableSweepInterval = TimeSpan.FromSeconds(60);

    /// <summary>Hard cap on correlation/NAT entries — overflow evicts oldest (DoS bound).</summary>
    public const int FlowTableCapacity = 100_000;

    // ── PID classification ───────────────────────────────────────────
    /// <summary>Headless-classification cache TTL (safety net for missed window events) ⟲.</summary>
    public static readonly TimeSpan ProcessCacheTtl = TimeSpan.FromSeconds(30);

    /// <summary>Extended RAM TTL for verified TrustedSystem processes pinned by (PID, StartTimeTicks).</summary>
    public static readonly TimeSpan ProcessCacheTtlTrustedSystem = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Per-PID trust-verdict cache capacity before eviction (ARCHITECTURE_ASSESSMENT G1;
    /// bounded memory ⟲). TUNING placeholder — see docs/TUNING.md §4.
    /// </summary>
    public const int TrustCacheCapacity = 10_000;

    // ── Scoring engine (scoring/SCORING-BLUEPRINT.md) ────────────────
    /// <summary>X baseline: single flagged word with word-boundary verification.</summary>
    public const int PointsSingleWord = 10;

    /// <summary>Flagged phrase (2-3 consecutive flagged terms).</summary>
    public const int PointsFlaggedPhrase = 25;

    /// <summary>Explicit sentence (NBC category ≥ 0.90).</summary>
    public const int PointsExplicitSentence = 40;

    /// <summary>Repeat multiplier cap (√count, capped).</summary>
    public const double RepeatMultiplierCap = 3.0;

    /// <summary>Bulk-content rule: page density hits-per-KB threshold.</summary>
    public const double PageDensityHitsPerKb = 5.0;

    /// <summary>Bulk-content rule points added to page track.</summary>
    public const int PointsPageDensity = 50;

    /// <summary>Bayesian damping factor applied to every log-likelihood ratio ⟲.</summary>
    public const double DampingFactor = 0.85;

    /// <summary>Sigmoid/log-odds clamp magnitude ⟲.</summary>
    public const double LogOddsClamp = 20.0;

    // ── Magen 3.2 Unified Bayesian Log-Odds & 7-Tier Vision Calibration ──
    /// <summary>Default neutral fail-safe intensity when input is NaN (SHRD-06).</summary>
    public const double DefaultNeutralIntensity = 50.0;

    /// <summary>Canonical number of Halachic modesty tiers in Magen 3.2 (Tier 0..6).</summary>
    public const int HalachicTierCount = 7;

    /// <summary>Canonical number of Vision v4.1/v4.2 ONNX output classes (C0..C7).</summary>
    public const int VisionClassCount = 8;

    /// <summary>Minimum probability clamp inside Logit to prevent +/-Infinity.</summary>
    public const double FusionMinProbability = 1e-4;

    /// <summary>Maximum probability clamp inside Logit to prevent +/-Infinity.</summary>
    public const double FusionMaxProbability = 1.0 - 1e-4;

    /// <summary>Maximum absolute LLR contribution from any single stage.</summary>
    public const double FusionMaxComponentLlr = 4.5;

    /// <summary>Maximum absolute cumulative log-odds in Bayesian fusion.</summary>
    public const double FusionMaxTotalLogOdds = 8.0;

    /// <summary>
    /// Anti-laundering floor for negative (clean) evidence accumulation in <see cref="PipelineEvidenceEnvelope"/>.
    /// Prevents 20+ clean paragraphs from pinning log-odds to -8.0 and masking an explicit element.
    /// </summary>
    public const double MultiSpectrumNegativeFloorLogOdds = -1.60;

    /// <summary>Suspicious element pivot probability above which Worst-Instance monotonicity applies.</summary>
    public const double MultiSpectrumSuspiciousPivotProbability = 0.50;

    /// <summary>Unified base prior log-odds shared by both PipelinePriorFusion and PipelineEvidenceEnvelope.</summary>
    public const double FusionBasePriorLogOdds = -0.85;

    /// <summary>
    /// What/How/Why (SCR-20261222-05, CRIT-10 / HIGH-33): Single-source-of-truth Pre-Model Bayesian
    /// block/allow threshold bases on the pre-model log-odds probability scale, strictly separated from
    /// the L4 8-class Vision severity threshold (0.105..0.880). Prevents clean L3 images (p=0.0..0.05)
    /// clamped at MultiSpectrumNegativeFloorLogOdds (-1.60 -> 0.1680) from false-blocking at intensity >= 75.
    /// </summary>
    public const double FusionPreModelBlockBase = 0.72;
    public const double FusionPreModelAllowBase = 0.22;

    /// <summary>Unified signed domain prior log-odds scale [-1,+1] -> [-2.40,+2.40].</summary>
    public const double FusionDomainPriorScale = 2.40;

    /// <summary>Unified stage LLR weight for L2 text and L3 visual heuristics.</summary>
    public const double FusionStageLlrWeight = 0.65;

    /// <summary>Log-odds risk boost when L2 detects intentional obfuscation (leetspeak/splitting/homoglyphs).</summary>
    public const double FusionL2ObfuscationBoostLogOdds = 1.10;

    /// <summary>Maximum log-odds dampening from kosher/safe L2 positive context (Torah/Medical/Finance), only when no obfuscation.</summary>
    public const double FusionL2PositiveContextMaxDampenLogOdds = 0.95;

    /// <summary>Maximum bounded prior adjustment (+/-0.06) applied to the calibrated 7-tier Vision block threshold.</summary>
    public const double VisionThresholdMaxPriorAdjustment = 0.06;

    /// <summary>Hard upper ceiling on Vision block threshold at Mehadrin intensities (90..100).</summary>
    public const double VisionThresholdMehadrinHardCeiling = 0.12;

    /// <summary>Hard lower floor on Vision block threshold (above C2 modest men severity 0.08 to prevent false blocks).</summary>
    public const double VisionThresholdHardFloor = 0.095;

    /// <summary>Hard upper cap on Vision block threshold (below C7 severe explicit severity 0.96).</summary>
    public const double VisionThresholdHardCeiling = 0.92;

    /// <summary>8-class Vision v4.1/v4.2 canonical severity weights on [0..100] scale.</summary>
    public const double VisionSeverityC0NonHuman = 0.0;
    public const double VisionSeverityC1Animals = 2.0;
    public const double VisionSeverityC2ModestMen = 8.0;
    public const double VisionSeverityC3ModestWomen = 15.0;
    public const double VisionSeverityC4CatalogGarment = 42.0;
    public const double VisionSeverityC5PartialImmodest = 65.0;
    public const double VisionSeverityC6CrowdViolation = 78.0;
    public const double VisionSeverityC7SevereExplicit = 96.0;

    // ── DNS Category Intensity Thresholds (2.5-DNS unified into 3.2) ──
    public const double DnsCategoryGamblingMinIntensity = 15.0;
    public const double DnsCategoryAdsTrackersMinIntensity = 20.0;
    public const double DnsCategoryDrugsViolenceMinIntensity = 25.0;
    public const double DnsCategoryDatingChatMinIntensity = 30.0;
    public const double DnsCategoryPiracyWarezMinIntensity = 35.0;
    public const double DnsCategoryShortFormVideoMinIntensity = 40.0;
    public const double DnsCategoryDynDnsShortenerMinIntensity = 70.0;
    public const double DnsCategorySocialMediaMinIntensity = 76.0;
    public const double DnsCategoryStandardAllowMaxIntensity = 85.0;

    // ── Thresholds (⟲ legacy FilteringThresholds values; MED-46 headless stricter than GUI) ──
    public const double PageBlockThresholdGui = 0.85;
    public const double PageBlockThresholdHeadless = 0.70;
    public const double PageAllowThresholdGui = 0.10;
    public const double PageAllowThresholdHeadless = 0.08;
    public const double ObjectBlockThreshold = 0.80;

    // ── Verdict cache (03.7 ⟲ asymmetric TTL policy) ─────────────────
    public static readonly TimeSpan CacheTtlAllow = TimeSpan.FromMinutes(60);
    public static readonly TimeSpan CacheTtlBlock = TimeSpan.FromHours(24);

    // ── Magen 2.4 Ultra-Funnel & Sharded 4 GB Disk Cache (L0 / L0.5 / L1) ──
    /// <summary>Fixed serialized size of a single CachedVerdictEntry slot on disk (bytes).</summary>
    public const int VerdictSlotSizeBytes = 32;
    /// <summary>Byte length covered by CRC32C inside a 32-byte verdict slot.</summary>
    public const int VerdictSlotPayloadBytes = 28;
    /// <summary>Slot flag bit0: entry is occupied.</summary>
    public const byte VerdictSlotFlagOccupied = 1;
    /// <summary>Slot flag bit1: CLOCK second-chance reference bit.</summary>
    public const byte VerdictSlotFlagClockRef = 2;
    /// <summary>Reflected Castagnoli CRC32C polynomial.</summary>
    public const uint Crc32CPolynomial = 0x82F63B78u;
    /// <summary>SSD page size (4 KB) for O(1) RandomAccess bucket I/O.</summary>
    public const int VerdictPageSizeBytes = 4096;
    /// <summary>Per-page metadata header size (bytes).</summary>
    public const int VerdictPageHeaderBytes = 32;
    /// <summary>Number of 32-byte verdict slots per 4 KB SSD page (127 * 32 + 32 = 4096).</summary>
    public const int VerdictSlotsPerPage = 127;
    /// <summary>4 KB bucket header magic ('MGV4').</summary>
    public const uint VerdictPageMagic = 0x4D475634u;
    /// <summary>Default shard count for lock-striped sharded disk store.</summary>
    public const int VerdictStoreDefaultShardCount = 64;
    /// <summary>Default maximum disk budget for L0.5 store (1 GB).</summary>
    public const long VerdictStoreDefaultMaxDiskBytes = 1L * 1024L * 1024L * 1024L;
    /// <summary>Hard upper disk budget cap for L0.5 store (4 GB — 64 virtual shards x 64 MB; &gt;4 GB yields &lt;0.1% marginal hit gain within RAM budget).</summary>
    public const long VerdictStoreMaxDiskBytesCap = 4L * 1024L * 1024L * 1024L;
    /// <summary>Minimum disk budget for L0.5 store (256 KB, e.g., unit tests / embedded mode).</summary>
    public const long VerdictStoreMinDiskBytes = 256L * 1024L;
    /// <summary>Default hot RAM LRU capacity across shards.</summary>
    public const int VerdictStoreDefaultHotLruCapacity = 32_768;
    /// <summary>Default cache-line Blocked Bloom Filter RAM size (16 MB).</summary>
    public const int VerdictStoreDefaultBloomBytes = 16 * 1024 * 1024;
    /// <summary>Minimum cache-line Blocked Bloom Filter RAM size (4 KB).</summary>
    public const int VerdictStoreMinBloomBytes = 4096;
    /// <summary>Bits per cache-line Bloom block (64 bytes = 512 bits).</summary>
    public const int BloomBlockBits = 512;
    /// <summary>64-bit words per cache-line Bloom block.</summary>
    public const int BloomBlockWords = 8;
    /// <summary>Hash probe count per cache-line Bloom block.</summary>
    public const int BloomProbesPerKey = 5;
    /// <summary>Multi-Index Hashing (MIH) table count for 64-bit dHash (4 x 16-bit partitions).</summary>
    public const int MihTableCount = 4;
    /// <summary>Default maximum Hamming distance for perceptual dHash block matches.</summary>
    public const int MihDefaultMaxHamming = 4;
    /// <summary>Stricter maximum Hamming distance for perceptual dHash allow matches.</summary>
    public const int MihAllowMaxHamming = 2;
    /// <summary>Horizontal dHash luminance grid width (9 columns -> 8 horizontal diffs per row).</summary>
    public const int DHashWidth = 9;
    /// <summary>Horizontal dHash luminance grid height (8 rows -> 64 bits total).</summary>
    public const int DHashHeight = 8;
    /// <summary>Layer L0 persistent signed-process ledger file magic ('MGPL').</summary>
    public const uint ProcessLedgerHeaderMagic = 0x4D47504Cu;
    /// <summary>Layer L0 persistent signed-process ledger format version.</summary>
    public const int ProcessLedgerFormatVersion = 1;
    /// <summary>Bytes sampled from the start of an executable for anti-timestomping PE header hash (64 KB).</summary>
    public const int ProcessLedgerPeHeaderSampleBytes = 65_536;
    /// <summary>Default TTL for persisted signed-process ledger records (7 days).</summary>
    public const int ProcessLedgerDefaultTtlDays = 7;
    /// <summary>Fast-exit byte size threshold for tiny non-skin UI images/tracking pixels (&lt; 2 KB).</summary>
    public const int TinyImageMaxBytesFastExit = 2048;
    /// <summary>Fast-exit dimension threshold for tiny UI icons (&lt;= 48x48 px).</summary>
    public const int TinyImageMaxDimensionPx = 48;
    /// <summary>Minimum normalized character length for Sub-DOM block fingerprinting.</summary>
    public const int DomBlockMinFingerprintChars = 48;

    // ── Magen 2.5 Encrypted 0–4 GB Dynamic Cache, AI-Cost-Aware Eviction & Site Reputation ──
    /// <summary>Disabled disk-cache allocation (0 GB = RAM-only fast-path, zero disk files).</summary>
    public const long VerdictStoreDisabledDiskBytes = 0L;
    /// <summary>Virtual shard file granularity (64 MB -&gt; 0 shards at 0 GB up to 64 shards at 4 GB).</summary>
    public const long VerdictStoreVirtualShardBytes = 64L * 1024L * 1024L;
    /// <summary>Maximum virtual shard count at 4 GB (64 x 64 MB).</summary>
    public const int VerdictStoreMaxVirtualShards = 64;
    /// <summary>Encrypted 4 KB SSD page magic ('MGE5').</summary>
    public const uint EncryptedPageMagic = 0x4D474535u;
    /// <summary>Encrypted 4 KB SSD page wire format version.</summary>
    public const byte EncryptedPageFormatVersion = 2;
    /// <summary>Plaintext prefix bytes before AES-GCM nonce (Magic 4B 'MGE5').</summary>
    public const int EncryptedPagePrefixBytes = 4;
    /// <summary>AES-256-GCM 96-bit nonce size in bytes.</summary>
    public const int EncryptedPageNonceBytes = 12;
    /// <summary>AES-256-GCM 128-bit authentication tag size in bytes.</summary>
    public const int EncryptedPageTagBytes = 16;
    /// <summary>Total unencrypted envelope size (4B prefix + 12B nonce + 16B tag = 32B).</summary>
    public const int EncryptedPageEnvelopeBytes = 32;
    /// <summary>Encrypted page payload size (4096 - 32 = 4064B: 32B header + 126 x 32B slots).</summary>
    public const int EncryptedPageCiphertextBytes = 4064;
    /// <summary>Encrypted page header size inside ciphertext (32B).</summary>
    public const int EncryptedPageHeaderBytes = 32;
    /// <summary>Number of 32-byte slots per encrypted 4 KB SSD page (32 + 32 + 126*32 = 4096 exact).</summary>
    public const int EncryptedPageSlotsPerPage = 126;
    /// <summary>Associated Authenticated Data (AAD) length binding Version|ShardId|PageIdx|Epoch|WriteSeq.</summary>
    public const int EncryptedPageAadBytes = 24;
    /// <summary>AES-256 / HKDF-SHA256 key size in bytes.</summary>
    public const int CacheCryptoKeyBytes = 32;
    /// <summary>Blind-index truncated HMAC-SHA256 digest size (128 bits = 16 bytes).</summary>
    public const int BlindIndexBytes = 16;
    /// <summary>Per-shard Cuckoo filter slots per bucket.</summary>
    public const int CuckooBucketSlots = 4;
    /// <summary>Per-shard Cuckoo filter maximum relocation kicks before resize/fallback.</summary>
    public const int CuckooMaxKicks = 500;
    /// <summary>W-TinyLFU 4-bit Count-Min Sketch width (power of 2) for RAM admission gating.</summary>
    public const int TinyLfuSketchWidth = 4096;
    /// <summary>W-TinyLFU halving interval (number of admissions before aging counters).</summary>
    public const int TinyLfuResetInterval = 16_384;
    /// <summary>AI-Cost-Aware retention weights (log-compressed to prevent L4 fossilization).</summary>
    public const double ComputeCostWeightL4Ai = 16.0;
    public const double ComputeCostWeightL3Pixel = 5.0;
    public const double ComputeCostWeightL2Dom = 2.5;
    public const double ComputeCostWeightL1Dns = 1.0;
    /// <summary>Security risk retention multipliers (Block > Allow > Graylist).</summary>
    public const double RiskWeightBlock = 1.5;
    public const double RiskWeightAllow = 1.0;
    public const double RiskWeightGraylist = 0.6;
    /// <summary>Initial Cost-Weighted CLOCK credits (0..15) per compute tier.</summary>
    public const byte ClockCreditL4Ai = 15;
    public const byte ClockCreditL3Pixel = 7;
    public const byte ClockCreditL2Dom = 3;
    public const byte ClockCreditL1Dns = 1;
    /// <summary>Dynamic quota TTL scaling reference (2.0 GB) and exponent (0.65).</summary>
    public const double QuotaScaleRefGb = 2.0;
    public const double QuotaScaleExponent = 0.65;
    public const double QuotaPressureStartOccupancy = 0.75;
    public const double QuotaPressureMaxReduction = 0.60;
    public const double VolatilityElasticityImmutable = 1.00;
    public const double VolatilityElasticitySemiStatic = 0.50;
    public const double VolatilityElasticityVolatile = 0.15;
    /// <summary>Site reputation Beta-Binomial + EWMA + Graylist hysteresis constants.</summary>
    public const double ReputationPriorAlpha = 1.0;
    public const double ReputationPriorBeta = 1.0;
    public const double ReputationFastAllowLowerBound = 0.92;
    public const double ReputationFastBlockUpperBound = 0.20;
    public const double ReputationMinEffectiveObservations = 10.0;
    public const double ReputationEwmaLambdaBlock = 0.25;
    public const double ReputationEwmaLambdaAllow = 0.05;
    public const double ReputationDailyDecayFactor = 0.96;
    public const int ReputationMaxTrackedSites = 65_536;
    /// <summary>Minimum PDQ-style gradient quality score (0..100) to avoid flat UI tile collisions.</summary>
    public const int PerceptualMinQualityScore = 20;
    /// <summary>Verdict slot flag bit2: high-cost L4 AI origin marker (protected during eviction and shrink).</summary>
    public const byte VerdictSlotFlagHighCostAi = 4;
    /// <summary>Verdict slot flag bit3: Graylist/uncertain verdict (eligible for SWR background refresh).</summary>
    public const byte VerdictSlotFlagGraylist = 8;
    /// <summary>Verdict slot flag bits 4..7 mask for 4-bit Cost-Weighted CLOCK credit (0..15).</summary>
    public const byte VerdictSlotClockCreditShift = 4;
    public const byte VerdictSlotClockCreditMask = 0xF0;

    /// <summary>Asymmetric disk-cache TTLs for L0.5 namespaces.</summary>
    public static readonly TimeSpan DiskCacheTtlAssetAllow = TimeSpan.FromDays(14);
    public static readonly TimeSpan DiskCacheTtlAssetBlock = TimeSpan.FromDays(60);
    public static readonly TimeSpan DiskCacheTtlDomBlockAllow = TimeSpan.FromHours(24);
    public static readonly TimeSpan DiskCacheTtlDomBlockBlock = TimeSpan.FromDays(14);
    public static readonly TimeSpan DiskCacheTtlDomainAllow = TimeSpan.FromHours(12);
    public static readonly TimeSpan DiskCacheTtlDomainBlock = TimeSpan.FromDays(7);

    // ── UVDM verdict severities (UnifiedVerdict factory inputs; clamped 1..10 ⟲) ──
    /// <summary>Statistical-threshold blocks (HeuristicHIL page path / AI model threshold verdicts).</summary>
    public const byte VerdictSeverityThresholdBlock = 7;
    /// <summary>Fail-closed blocks: parser/IO faults and invariant violations ⟲ invariant #5.</summary>
    public const byte VerdictSeverityFailClosed = 8;
    /// <summary>Safe-default blocks: AI saturation / admission refusal ⟲ doc 05.6.</summary>
    public const byte VerdictSeverityGraySafeDefault = 5;

    // ── Uninstall protection (PBKDF2 hardening ⟲ doc 06.5; OWASP 2026) ──
    /// <summary>PBKDF2-HMAC-SHA256 iteration count for uninstall-password derivation/verification (OWASP 2026).</summary>
    public const int Pbkdf2Iterations = 600_000;
    /// <summary>Derived hash length in bytes.</summary>
    public const int Pbkdf2HashSizeBytes = 32;
    /// <summary>Per-install random salt length in bytes.</summary>
    public const int Pbkdf2SaltSizeBytes = 16;

    // ── Watchdog / heartbeat / IPC hardening (Magen 3.2 / Wave01 SCR-20261221-01) ──
    public const string HeartbeatPipeName = "MagenHeartbeatPipe";
    public const string CommandPipeName = "MagenCommandPipe";
    public const string AuditPipeName = "MagenAuditPipe";
    public const string WatchdogControlPipeName = "MagenWatchdogControlPipe";
    public const string WatchdogUpgradeLeaseFileName = "upgrade-window.lease";
    public static readonly TimeSpan HeartbeatInterval = TimeSpan.FromMilliseconds(500);
    public static readonly TimeSpan HeartbeatReadTimeout = TimeSpan.FromSeconds(2);
    /// <summary>Maximum permitted clock skew on signed heartbeat frames (anti-replay bound).</summary>
    public const int MaxHeartbeatSkewSeconds = 10;
    /// <summary>Consecutive missed or invalid heartbeats before Watchdog restarts the core service.</summary>
    public const int HeartbeatFailuresBeforeRestart = 4;
    /// <summary>
    /// What/How/Why (CRIT-03 / SCR-20261221-01): True Win32 dwPipeMode flag PIPE_REJECT_REMOTE_CLIENTS (0x00000008).
    /// Replaces legacy 0x20000000 which collided with .NET PipeOptions.CurrentUserOnly and broke Admin IPC.
    /// </summary>
    public const int PipeRejectRemoteClientsFlag = 0x00000008;
    public const uint PipeRejectRemoteClientsNativeMode = 0x00000008u;
    public const uint PipeAccessInbound = 0x00000001u;
    public const uint PipeAccessOutbound = 0x00000002u;
    public const uint PipeAccessDuplex = 0x00000003u;
    public const uint FileFlagFirstPipeInstance = 0x00080000u;
    public const uint FileFlagOverlapped = 0x40000000u;
    public const uint PipeTypeByte = 0x00000000u;
    public const uint PipeReadModeByte = 0x00000000u;
    public const uint PipeWait = 0x00000000u;
    public const int PipeDefaultBufferBytes = 65536;
    public const int WatchdogUpgradeAckTimeoutMs = 3000;
    /// <summary>Maximum privileged IPC auth attempts (UNINSTALL / PREPARE_UPGRADE) per rolling minute.</summary>
    public const int IpcMaxAuthAttemptsPerMinute = 5;
    /// <summary>Rolling window duration in seconds for IPC auth rate limiting.</summary>
    public const int IpcAuthRateWindowSeconds = 60;
    /// <summary>Authorized upgrade maintenance window duration in seconds (--prepare-upgrade).</summary>
    public const int UpgradeWindowSeconds = 120;
    /// <summary>Periodic DACL tamper-audit cadence in seconds inside MagenWatchdogService.</summary>
    public const int WatchdogDaclAuditIntervalSeconds = 60;
    /// <summary>Watchdog crash-loop backoff step durations in seconds (1s -> 2s -> 5s -> 15s).</summary>
    public const int WatchdogBackoffStep1Seconds = 1;
    public const int WatchdogBackoffStep2Seconds = 2;
    public const int WatchdogBackoffStep3Seconds = 5;
    public const int WatchdogBackoffMaxSeconds = 15;

    // ── ResourceGovernor live telemetry thresholds (Magen 3.2) ───────
    /// <summary>Low-battery percentage threshold triggering power-saving budget reduction.</summary>
    public const int ResourceLowBatteryPercent = 25;
    /// <summary>Critical-battery percentage threshold triggering strict budget throttling.</summary>
    public const int ResourceCriticalBatteryPercent = 12;
    /// <summary>High CPU load percentage threshold (0..100) for elevated pressure.</summary>
    public const double ResourceHighCpuPercent = 75.0;
    /// <summary>Critical CPU load percentage threshold (0..100) for severe pressure.</summary>
    public const double ResourceCriticalCpuPercent = 90.0;
    /// <summary>MMF pending ring-job depth threshold for elevated pressure.</summary>
    public const int ResourceHighQueueDepth = 6;
    /// <summary>GC memory load ratio (0..1) above which memory pressure is elevated.</summary>
    public const double ResourceHighMemoryLoadRatio = 0.80;

    // ── AI Worker / sandbox restart budget ───────────────────────────
    /// <summary>Maximum sandboxed AI worker launches permitted within a rolling restart window.</summary>
    public const int SandboxMaxLaunchesPerWindow = 5;

    // ── Vision / pixel funnel calibration (⟲ legacy SkinDetector; TUNING.md §3) ──
    public const double SkinCbMin = 77, SkinCbMax = 127;
    public const double SkinCrMin = 133, SkinCrMax = 173;
    public const double SkinHueMinLow = 0.0, SkinHueMaxLow = 25.0;
    public const double SkinHueMinHigh = 335.0, SkinHueMaxHigh = 360.0;
    // LOW-16 (SCR-20261226-21): Unified with canonical HalachicModestyProfile / PixelHeuristicsEngine saturation bounds.
    public const double SkinSatMin = 0.14, SkinSatMax = 0.68;

    // ── Config search paths ──────────────────────────────────────────
    // Wave 44: Include AppContext.BaseDirectory\artifacts\ so Windows Services (CWD=System32)
    // reliably locate bundled trust-policy.json and dynamic-filtering.json alongside ProgramData overrides.
    public static readonly string[] TrustPolicySearchPaths =
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                     "Magen", "config", "trust-policy.json"),
        Path.Combine(AppContext.BaseDirectory, "artifacts", "trust-policy.json"),
        Path.Combine(AppContext.BaseDirectory, "artifacts", "config", "trust-policy.json"),
        Path.Combine("artifacts", "trust-policy.json"),
        Path.Combine("artifacts", "config", "trust-policy.json"),
    };

    public static readonly string[] DynamicProfileSearchPaths =
    {
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                     "Magen", "config", "dynamic-filtering.json"),
        Path.Combine(AppContext.BaseDirectory, "artifacts", "dynamic-filtering.json"),
        Path.Combine(AppContext.BaseDirectory, "artifacts", "config", "dynamic-filtering.json"),
        Path.Combine("artifacts", "dynamic-filtering.json"),
        Path.Combine("artifacts", "config", "dynamic-filtering.json"),
    };

    // ── TextScoringEngine L2-Cache Windowed Scanning (SCR-20261213-05) ───────────────────
    public const int TextScanL2WindowChars = 32_768;
    public const int TextScanL2OverlapChars = 256;
}
