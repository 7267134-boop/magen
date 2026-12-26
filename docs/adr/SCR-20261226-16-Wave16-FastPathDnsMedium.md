# SCR-20261226-16 — Wave 16: `Magen.FastPath` DNS MEDIUM Remediation (`MED-61..MED-71`), YOLO11n `.sig`, & Docs/Diagrams Sync

- **Date:** 2026-12-26
- **Branch:** `ci/wave12-v3-and-sla-gates`
- **Scope:** 11 MEDIUM findings (`MED-61..MED-71`) across `Magen.Shared`, `Magen.FastPath`, and `Magen.Inspect`, plus hidden production bug fix (`yolo11n_person1c_roi_320_int8.onnx.sig`) and full synchronization of `docs/system_design.md` (6 Mermaid diagrams), `README.md`, and `docs/adr/INDEX.md`.

## Summary of Fixes (What / How / Why)

### Unified Shared Lists (`src/Magen.Shared/SharedDomainLists.cs`)
- Added `SharedDomainLists` with `FrozenSet<string>` + `AlternateLookup<ReadOnlySpan<char>>` for zero-allocation hierarchical lookups across `Magen.FastPath` and `Magen.Inspect`:
  - `KnownDohEndpoints` (80+ IPv4, IPv6, and hostnames) + `IsKnownDohEndpoint`.
  - `MultiTenantCloudSuffixes` (65+ shared cloud/CDN/hosting suffixes) + `IsMultiTenantCloudSuffix`.

### Agent A — `DnsSinkholeResponder.cs` (`MED-61`, `MED-63`, `MED-70`)
- **`MED-61`**: Updated `ReadCompressedWireName(packet, startOffset, rdataEnd)` and passed `rdataEnd: offset + rdLen` from `TryExtractAnswerCnames`. Enforced `limit` before jumping, rejected pointers `< MinHeaderBytes` (12B header), and rejected forward/cyclic pointers (`ptr >= pos`).
- **`MED-63`**: Added optional `listenPort` parameter, IPv6 `[::1]` UDP listener, IPv4/IPv6 TCP listeners (RFC 1035 §4.2.2 2-byte BE length framing, 5s timeout, `_tcpSlots` gate), `InboundDatagram` socket-matched replies, and upstream TCP fallback (`QueryUpstreamTcpAsync`) when `TC=1` (failing closed to sinkhole if TCP retry fails).
- **`MED-70`**: Rejected inbound `QR!=0` / `Opcode!=0` / `QDCOUNT!=1`, and added `IsValidUpstreamResponse` enforcing matching TXID, `QR=1`, `Opcode=0`, `QDCOUNT==1` unconditionally, matching `QNAME`, `QTYPE`, and `QCLASS` on both UDP and TCP upstream responses.

### Agent B — `DnsSourceFetcher.cs` (`MED-65`, `MED-69`, `MED-71`)
- **`MED-65`**: Made `SaveCacheAsync` and `LoadCacheAsync` `internal`. Staged and flushed (`Flush(true)`) BOTH `.tmp` files before swapping via `AtomicReplaceWithBackup` (`File.Replace` with `.bak`). On startup, verified/recovered across `(live, live)` → `(live, manifest.tmp)` → `(cache.bak, live)` → `(cache.bak, manifest.bak)` before failing closed.
- **`MED-69`**: Added `EnumerateBundledSeedCandidates()` and `DiscoverSignedVersionedDnsSeeds()`, requiring `.sig` presence on every candidate and iterating in priority order inside `EnsureInitialCacheLoadedAsync` so unsigned/corrupt CWD/cache seeds never shadow a valid signed bundled seed.
- **`MED-71`**: Updated `SpanLineParser.NormalizeAndAdd` to strip leading `*.` wildcard prefixes and reject IPv4/IPv6 literals plus `localhost`, `localhost.*`, `*.localhost`, `localdomain`, `*.localdomain`, `ip6-localhost`, and `ip6-loopback`.

### Agent C — `DnsHeuristicAnalyzer.cs`, `DomainVerdictEngine.cs`, `KestrelMitmProxy.cs` (`MED-62`, `MED-67`, `MED-68`)
- **`MED-62`**: Replaced duplicate `KnownDohEndpoints` and `BlockedDohHosts` with `SharedDomainLists.IsKnownDohEndpoint`. All known DoH hostnames and IP literals hard-block at intensities `0..100`; non-DoH public IP literals emit a soft prior (`0.55`, `"ip-literal-soft-prior"`) below `45.0` and hard-block at `>= 45.0`.
- **`MED-67`**: Called `_cache.InvalidateHost(canonical)` unconditionally in `DomainVerdictEngine.RecordLearnedVerdict` before checking `_diskVerdictStore is null`.
- **`MED-68`**: Rejected leading dots and consecutive `..` in both fast and slow paths of `DomainVerdictEngine.Normalize`, returned `string.Empty` (Fail-Closed) on `Idn.GetAscii` `ArgumentException`, and re-validated ASCII-only / no control chars / length `<= 255`.

### Agent D — `CategorizedDomainIndex.cs`, `DnsAdaptiveLearningEngine.cs`, `SiteReputationStore.cs`, `DnsFeedbackCache.cs`, `DependencyInjection.cs` (`MED-64`, `MED-66`)
- **`MED-64`**: Delegated all multi-tenant checks to `SharedDomainLists.IsMultiTenantCloudSuffix`. In `CategorizedDomainIndex.TryLookupWithSuffixes`, isolated regional/nested multi-tenant cloud suffixes (e.g., `s3.eu-central-1.amazonaws.com`) from inheriting cross-tenant blocks while still walking up multi-tenant ancestors solely for `DualUseRequireDeepInspect`.
- **`MED-66`**: Made `DnsFeedbackCache` implement `IDisposable` and subscribe to `IUnifiedPolicyProvider.PolicyChanged` (wired in `DependencyInjection.cs`; standalone fallback in `DnsSinkholeResponder.OnPolicyChanged`). Used atomic `_map.AddOrUpdate` so a single `Allow` never overwrites a live unexpired `Block`.

### Hidden Production Bug Fix — `yolo11n_person1c_roi_320_int8.onnx.sig`
- Following Wave 15 (`MED-57`), YOLO loading requires verified Ed25519 signatures via `ModelIntegrity.TryLoadVerifiedModel`, yet `models/v3.6-production/yolo11n_person1c_roi_320_int8.onnx` lacked a `.sig` sidecar.
- Signed authentically with the Release Ed25519 key (`A73E34018DD375D56AE7EB0C74317DA626E71F7D654149C86162F0A6B1BCFDC3`, SHA-256 `e734233df0046fb9f5dced23a1a3bb5b37922f570178fb281ec7d0c6bcd381f6`), verified positive and negative (1-bit flip), and immediately zero-wiped and deleted the scratch key.

## Tests Added
- `tests/Magen.Tests/Wave16/Wave16_AgentA_DnsWireAndTcpFallbackTests.cs`
- `tests/Magen.Tests/Wave16/Wave16_AgentB_DnsFetcherAtomicAndParserTests.cs`
- `tests/Magen.Tests/Wave16/Wave16_AgentC_VerdictEngineAndHeuristicsTests.cs`
- `tests/Magen.Tests/Wave16/Wave16_AgentD_CloudSuffixesAndFeedbackCacheTests.cs` (includes Ed25519 verification of `yolo11n_person1c_roi_320_int8.onnx.sig`)

## Documentation & Diagram Sync
- Updated all 6 Mermaid diagrams in `docs/system_design.md` and stats/links in `README.md` to match the live `11`-project, `212 + 62`-test-file, `11`-workflow v3.7.3 Wave 16 state.
- Added `docs/adr/INDEX.md`, fixed wildcard filenames in `docs/adr/SCR-20261225-15-Wave15-WorkerInspectTextDomMedium.md`, and updated `docs/DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md`.
