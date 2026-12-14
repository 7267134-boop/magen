# Magen v3.7.3 — Wave 43 Chaos, Concurrency, Evasion, Flood & Self-Defense Hardening Report

- **Baseline Commit:** `d002e309a97309a6e8c77fb0b09ae68cf3838f17` (`main`, rollback tag `pre-wave43-merge`)
- **Date:** 2026-12-14
- **Build Target:** `.NET 10` (`net10.0-windows` / `net10.0`, `LangVersion 14`, `TreatWarningsAsErrors=true`)
- **Production Hardening Scope:** **35 production files** across `Magen.Inspect`, `Magen.FastPath`, `Magen.Interception`, `Magen.AI`, and `Magen.Core` (31 external council patch files with 12 patch bugs fixed + 4 previously untouched core store/interception files: `DynamicListStore.cs`, `ShardedDiskVerdictStore.cs`, `PerceptualHashIndex.cs`, `WinDivertBoundary.cs`).

## 1. 4-Expert Shabbat Council Audit Scope
Four independent read-only deep audits were conducted in parallel across the entire Magen codebase:
1. **Concurrency, Races & TOCTOU:** `UninstallProtection`, `LoopbackConfigApi`, `ProcessCorrelationTable`, `PersistentSignedProcessTrustLedger`, `AdmissionControl`, `RingBufferChannel`, `IpcCommandListener`, `MmfRingBufferChannel`, `ShardedDiskVerdictStore`, `WinDivertBoundary`.
2. **Self-Defense, Shutdown, Audit & Fail-Closed:** `TamperEvidentAuditChain`, `ServiceSecurity`, `MultimodalRouter` + `Magen.AI/DependencyInjection`, `WatchdogArbiter`, `Worker`, `SystemProxyConfigurer`.
3. **Evasion, Smuggling & Protocol Hardening:** `TextScoringEngine`, `DualScoringEngine`, `DomTreeSurgicalFilter`, `Http11Filter`, `SniExtractor`, `KestrelMitmProxy`, `DomainVerdictEngine`, `UrlPrefixRuleStore`, `DnsHeuristicAnalyzer`, `DnsSinkholeResponder`, `MagenInspectV3Bridge`, `VideoStreamExtractor`.
4. **Data Flooding, O(N²) CPU DoS & Memory Caps:** `TextScoringEngine`, `DomTreeSurgicalFilter`, `SiteReputationStore`, `DynamicListStore`, `PerceptualHashIndex`, `ShardedDiskVerdictStore`, `VisitHistoryCache`, `VerdictCache`, `DomBlockFingerprintCache`, `UrlPrefixRuleStore`, `ProcessCorrelationTable`, `MmfRingBufferChannel`.

## 2. Production Fixes (35 Files: 31 Patch Files Remediated + 4 Untouched Core Files)
### Stage A–B: Text, BiDi, DOM, CSS & HTTP/1.1 Smuggling
- **`TextScoringEngine.cs`**: Eliminated O(N²) digit-run blowups in `NormalizeForScan` and `BuildCollapsedLeetSpan` via single-pass O(N) run caching; windowed `AnalyzeText` and `CountFlaggedWords` to eliminate LOH spikes; fixed multi-byte UTF-8 percent decoding via per-codepoint `Rune.DecodeFromUtf8` (defeating trailing `%FF` word-poisoning & >64B mid-codepoint split) + `out bool decodedWordChar` (preventing benign `%20` from causing `WhiteClean -> GrayDoubt` false positives); added `U+202D` (LRO) to `BuildBidiRloVisualOrder`; capped Arabic ligature expansion (4x) and guarded `FoldNonAsciiChar`; switched streaming/BiDi paths to `ComputeNormBufferCapacity`.
- **`DualScoringEngine.cs`**: Supported HTML5 abrupt/bang comment closing (`<!-->`, `<!--->`, `--!>`), bogus quote comments (`<!'>`, `<?'>`, `</'>`), raw-text end tags (`</script/>`, `</style/>`, `</script x>`), stripped CSS `/*...*/` comments in `IsHiddenElementTag`, and enforced fail-closed depth > 64 nesting cap.
- **`DomTreeSurgicalFilter.cs`**: Eliminated 3 independent O(N²) CPU hangs (`AppendSanitizedStyleBlock`, `TryMatchRawTextElement`, `FindBalancedClosingTagEnd`); handled HTML5 abrupt/bogus comments and `<svg>` `Allow` still inspecting nested `<image>`/`<foreignObject><img ...>`/`<style>`; bounded `AppendSanitizedStyleBlock` on `<` so unterminated `@import`/`data:image/`/`image-set(` never swallow `</style>`; matched exact `data-magen-filtered` & `content=` attributes; closed unclosed `/*` in `WriteBlurredElement`; capped unseen block fingerprints (`2048`).
- **`Http11Filter.cs`**: Enforced 64 KB header block & 256-line caps; rejected C0/DEL control bytes, empty `Host`, trailing-comma `Content-Length`, and trimmed HTTP/1.0 + `Transfer-Encoding`; added `checked` overflow guard in `TryParseContentRangeStart`; added `Phase.SizeBws` (`"5 garbage\r\n"`) and `Phase.Trailer` NUL/bare-LF checks in `ChunkedDecoder`; percent-decoded `/dns-query` DoH paths; preserved safety-cap exceptions on zlib bombs without raw deflate fallback.

### Stage C: TLS SNI/ECH, Domain Normalization, URL Trie & DNS
- **`SniExtractor.cs` & `KestrelMitmProxy.cs`**: Reassembled fragmented ClientHello records even when first TLS record < 43 bytes; set `isMalformed = true` when `9 + handshakeLen > recordEnd`; exposed 4-arg `TryExtractSniStrict(..., out bool hasEch)` and preserved minimal single-record `HasEchExtension` fallback; fail-closed on ECH and capped SVG base64 extraction (8).
- **`DomainVerdictEngine.cs`**: Normalized UTS-46 ideographic dots (`\u3002`, `\uFF0E`, `\uFF61`) before trimming, enforced RFC 1035 255-octet cap in both fast-path and slow-path, and fixed span-safe `IndexOfAny`.
- **`UrlPrefixRuleStore.cs`**: Bounded trie growth (`MaxTrieNodes = 65_536`), fixed per-codepoint `Rune.DecodeFromUtf8` percent decoding, and preserved literal `%3F`/`%23`.
- **`DnsHeuristicAnalyzer.cs` & `DnsSinkholeResponder.cs`**: Added IPv6 DoH endpoints and bracketed / IPv4-mapped `::ffff:` parsing in `IsKnownDohEndpoint`, detected DoH provider subdomains, evaluated all-label entropy, added `QTypeDname = 39`, and failed closed on truncated DNS answer packets in `TryExtractAnswerCnames`.

### Stage D–E: Media Fail-Closed & Cache Flood Caps (Including 4 Untouched Core Stores)
- **`MagenInspectV3Bridge.cs` & `VideoStreamExtractor.cs`**: Failed closed on `IsEncryptedOrDrmProtected` and strict-profile `MalformedHeader`/`TimedOut`; guarded `InsideCovr` metadata; fixed `effectiveCap` so `covr` preceding `mdat` never starves `mdat` keyframes when `MaxFramesPerStream == 1`; made `VideoResourceSessionCache` sticky blocks atomic and non-downgradeable.
- **`SiteReputationStore.cs`**: Enforced bounded batch eviction while protecting `FastBlock` entries over Graylist; initialized `LastUpdatedUnixSeconds = now` on propagated `hostState`; guarded root `AlphaSafe` increment with `isFreshSafeSample`.
- **`DynamicListStore.cs`**: Clamped `Reason` to `512` chars and prevented `EvictLowestLocked` from evicting live higher-priority (`PriorityAdmin`) entries under `PriorityUser` floods.
- **`ShardedDiskVerdictStore.cs`**: Serialized `HotLru` and `_ramOnlyMap` updates (`_hotSync`, `_ramOnlySync`), fixed `allowOverwriteBlock` + protected AI/Block entries in 0 GB RAM-only mode using `IsHighCostAi || Directive != ActionDirective.Allow`, moved `PutHot` inside `shard.Lock`, read `epoch` inside `_topologyLock` read lock, moved `SaveMetadataEpoch(next)` inside `_topologyLock` write lock (matching `Dispose()` lock order), tracked per-shard `_epochWrittenBitmap` across `AdvancePolicyEpoch()` so prior-epoch pages do not trigger false `TamperDetectedCount` alarms on overwrite, and handled concurrent `ObjectDisposedException` cleanly.
- **`PerceptualHashIndex.cs`**: Verified `capturedEpoch == _verdictStore.CurrentPolicyEpoch` before disk `Put`, and added 64-probe slot protection so `Allow` wrap floods never evict live non-`Allow` entries (`BlockConnection`/`RemoveNode`/`BlurNode`).
- **`VisitHistoryCache.cs`, `VerdictCache.cs`, `DomBlockFingerprintCache.cs`, `MmfRingBufferChannel.cs`**: Decoupled CLOCK second-chance credit from `VisitCount`; wired `HitCount` increment on `VerdictCache.TryGet`; enforced hard RAM ceiling `cap + cap/4` in `DomBlockFingerprintCache`; replaced throwing encoder in `EncodeUtf8Bounded` with non-throwing `Utf8.FromUtf16`.

### Stage F: Concurrency, Race Conditions & Safe Dispose
- **`UninstallProtection.cs`**: Locked `SavePassword`, `ChangePassword`, `SaveRecoveryEmail`, and `GenerateAndSaveOfflineRecoveryKey` under `_lockoutGate`; fail-closed `HasPassword` (`||`); added monotonic `_lastSeenUtcWatermark` & `LastSeenUtc` clock-rollback guard + corrupt lockout auto-repair; unified `RsaRecoveryChallengeVerifier` into per-record-locked single-winner atomic state with 5-attempt burnout; used `File.Move(..., overwrite: true)`.
- **`LoopbackConfigApi.cs`**: Serialized `LoadConfigJson()` and `PUT /api/config` under `_writeLock`; tracked `_activeHandlers` safely with `TaskCompletionSource` + linked `_shutdownCts` drain before `base.StopAsync`; guarded `_connGate.Wait(0)` against dispose; failed closed to `TamperFallback` (`Intensity = 100`) on `IOException`/`UnauthorizedAccessException` when seeded or persisted; hardened `RequiresPasswordUnlock` (`Updates == null`, `recoveryPortalUrl: null`, `AutoUpdateDnsDatabases: true -> false`); added new whitelist/blacklist rules before removing stale ones; rejected `Transfer-Encoding`/duplicate headers (`400`) and `Sec-Fetch-Site: cross-site` (`403`); capped `_unlockSessions` (64) and cleared on credential rotation.
- **`ProcessCorrelationTable.cs`**, **`PersistentSignedProcessTrustLedger.cs`**, **`AdmissionControl.cs`**, **`RingBufferChannel.cs`**, **`IpcCommandListener.cs`**, **`MmfRingBufferChannel.cs`**, **`WinDivertBoundary.cs`**: Monotonic CAS ticks & bounded IPv6 eviction; atomic `_dirty` `Interlocked.Exchange` before snapshotting in `Flush()`; lock-free CAS admission loops; post-`TryAdd` `_disposed` check; null frame guard, single-flight `_uninstalling` CAS, 250ms backoff; `_activeOps` ref-counting on `Dispose()`; moved `_systemProxyConfigurer?.Disable()` inside `lock (_lifecycleLock)` in `WinDivertBoundary.StopAsync`.

### Stage G: Self-Defense, Audit Chain, Watchdog & Shutdown
- **`TamperEvidentAuditChain.cs`**: Length-prefixed HMAC v2 preventing `|` field-boundary collisions; `.head` HMAC anchor detecting log deletion/truncation; `_diskCorrupted` guard preserving genuine disk tamper evidence when `Append()` follows corruption while allowing simulated wrong-key writes; `"Chain break:"` head truncation & `Seq` continuity diagnostics in `VerifyChain()`; temp-file cleanup in `finally`.
- **`ServiceSecurity.cs`**: Hardened `IsHardenedSddl` ordered ACE parser against Allow-before-Deny bypasses, missing `D:P`, hex access masks (`0x...`), broad SIDs (`WD`/`AU`/`IU`), Inherit-Only (`IO`) flags, and 7-field `XA` callback ACEs.
- **`MultimodalRouter.cs` & `Magen.AI/DependencyInjection.cs`**: Added `failClosedOnUnavailable` and `failClosedOnTimeout` (wired `true` in production DI).
- **`WatchdogArbiter.cs`**: Monotonic `_maxSeenUtc` high-watermark preventing clock-rollback extension of upgrade windows/lockdowns.
- **`Worker.cs` & `SystemProxyConfigurer.cs`**: `_permitGate` + `_stopped` blocking `OpenDynamicPermits` after `StopAsync` begins; self-loopback guard in `RestoreWindowsSystemProxyLocked`.

## 3. Expanded Wave 43 Test Suites (6 Classes, 54 Tests) & 12-Shard Windows CI Matrix
1. `Wave43_01_TextBiDiAndOnFloodHardeningTests` (7 tests)
2. `Wave43_02_DomCssAndHttpSmugglingTests` (11 tests)
3. `Wave43_03_TlsSniEchDnsAndUrlHardeningTests` (8 tests)
4. `Wave43_04_VideoSvgAndCacheFloodCapsTests` (10 tests)
5. `Wave43_05_ConcurrencyRaceAndDisposeStressTests` (8 tests)
6. `Wave43_06_SelfDefenseAuditWatchdogAndShutdownTests` (10 tests)

Wait-free parallel verification via `.github/workflows/magen-parallel-edge-matrix.yml` (12 Shards):
- **Shard 11 (`wave43-adversarial-text-dom-http-tls`, 1x)**: `Wave43_01`, `Wave43_02`, `Wave43_03` (26 tests).
- **Shard 12 (`wave43-flood-concurrency-selfdefense-3x-soak`, 3x repeat)**: `Wave43_04`, `Wave43_05`, `Wave43_06` (28 tests x 3 = 84 test executions).
- Executed 100% on Windows GitHub Actions (`net10.0-windows`, `Release | x64`, `TreatWarningsAsErrors=true`) — zero local binary execution per strict policy.
