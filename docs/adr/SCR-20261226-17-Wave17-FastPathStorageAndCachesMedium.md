# SCR-20261226-17 — Wave 17: `Magen.FastPath` Storage & Caches MEDIUM Remediation (`MED-72..MED-82`)

- **Date:** 2026-12-26
- **Branch:** `ci/wave12-v3-and-sla-gates`
- **Scope:** 11 MEDIUM findings (`MED-72..MED-82`) across `Magen.FastPath` storage, caches, lists, and ingestion.

## Summary of Fixes (What / How / Why)

### Agent A — `ShardedDiskVerdictStore.cs` & `CacheKeyHierarchy.cs` (`MED-74`, `MED-75`, `MED-78`)
- **`MED-74`**: Indexed all current-epoch slots (including expired ones) in `RebuildCuckooFiltersFromExistingShardsLocked` and guarded `staleSlotComposite` deletion on `existing.PolicyEpoch == epoch`, guaranteeing 1:1 Cuckoo add/delete parity and eliminating false negatives on live colliding fingerprints.
- **`MED-75`**: Added retry/backoff (`FileShare.ReadWrite | FileShare.Delete`) in `CacheKeyHierarchy.LoadOrCreateSealedBlob`; persistent `IOException`/`UnauthorizedAccessException` now fails closed without overwriting the existing master key, while genuine corruption (`CryptographicException`) regenerates atomically with `Flush(true)`.
- **`MED-78`**: Upgraded `store_meta.mgdb` to v2 (`Magic | Epoch | ShardCount | PagesPerShard` + HMAC) with backward-compatible loading. On quota/shard-count changes across restarts or `ResizeQuotaBytes`, live protected verdicts are harvested, old shards are deleted/truncated, and migrated cleanly to the new geometry.

### Agent B — `PerceptualHashIndex.cs` & `UnifiedFastAccessGate.cs` (`MED-72`, `MED-76`)
- **`MED-72`**: Synchronized `_lastEpoch` and reset stale rings in both `TryFindNearMatch` (falling through directly to `_verdictStore.TryGet`) and `SaveEncryptedSnapshot` (preventing obsolete-epoch snapshots).
- **`MED-76`**: Extended `UnifiedFastAccessGate.TryNormalizeUrlCacheKey` to decode `%2F`/`%2f` and double-encoded `%25XX` (single extra pass), strip RFC 3986 path matrix parameters (`;...`), and compute `isRootPath` from the canonicalized URL key.

### Agent C — `UrlPrefixRuleStore.cs`, `BloomFilter.cs`, `VerdictCache.cs` (`MED-73`, `MED-77`, `MED-79`)
- **`MED-73`**: Separated persisted prefix keys into `"rule:block:"` and `"rule:allow:"` (block checked first for Deny-Bias, with legacy `"rule:"` fallback) and lifted persisted lookup depth from `4` to `MaxPathSegments` (`32`).
- **`MED-77`**: Stripped `?query`/`#fragment` and `userinfo@` before splitting host/path on scheme-less inputs in `UrlPrefixRuleStore.TryParseHostAndPath`.
- **`MED-79`**: Aligned `BloomFilter` (domain keys, while keeping phrase keys with spaces/`_` intact) and `VerdictCache.NormalizeHost` with `DomainVerdictEngine.Normalize`.

### Agent D — `DynamicListStore.cs`, `DictionaryIngestion.cs`, `StaticListLoader.cs` (`MED-80`, `MED-81`, `MED-82`)
- **`MED-80`**: Rejected bare TLDs/public suffixes in `DynamicListStore.Add` and `WalkParentDomains`, prevented lower-priority entries from overwriting live higher-priority entries (`PriorityAdmin`), and pre-checked total reclaimable bytes before removing/evicting anything.
- **`MED-81`**: Made `DictionaryIngestion` `DefaultAction` case-insensitive with loud `InvalidDataException` on unknown values, and validated domain syntax (`TryExtractValidDomainRule`) before promoting Allow terms to `RadixRuleSet`.
- **`MED-82`**: Wrapped `StaticListLoader` per-file reads against `IOException`/`UnauthorizedAccessException`, skipped `@@` exceptions, unwrapped dnsmasq/Adblock/wildcard syntax, ingested all tokens on multi-domain plain lines, and rejected IPs, `localhost*`, and bare public suffixes.

## Tests Added
- `tests/Magen.Tests/Wave17/Wave17_AgentA_ShardedStoreAndKeyHierarchyTests.cs`
- `tests/Magen.Tests/Wave17/Wave17_AgentB_PhashEpochAndUrlCanonTests.cs`
- `tests/Magen.Tests/Wave17/Wave17_AgentC_UrlPrefixBloomVerdictTests.cs`
- `tests/Magen.Tests/Wave17/Wave17_AgentD_ListStoresAndIngestionTests.cs`
