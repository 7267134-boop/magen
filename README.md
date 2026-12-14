# Magen 3.7.3 Unified — Local Fail-Closed Content Protection Engine (`.NET 10 LTS` / `C# 14`)

**Magen 3.7.3** (`.NET 10.0` / `C# 14`, `Release x64`, `0 Warnings`, `0 Errors`, `AV-Safe`) is a local, zero-telemetry, Fail-Closed content-filtering engine for Windows 11 x64 with 7-tier Halachic modesty calibration (`0..100`), encrypted `MGC2`/`MGD2` storage, AppContainer-isolated ONNX AI inference, and `MAGEN-R2` Zero-Knowledge RSA-2048 recovery.

## System Architecture & Diagrams
- **Canonical Architecture & Verified Mermaid Diagrams (6 Diagrams):** [`docs/system_design.md`](docs/system_design.md)
- **Iron Documentation & Governance Rule (`Rule0`–`Rule12`):** [`docs/IRON-DOCUMENTATION-RULE.md`](docs/IRON-DOCUMENTATION-RULE.md)
- **Latest Shabbat Council QA & Hardening Record:** [`docs/adr/SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md`](docs/adr/SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md)
- **Release Changelog (`v3.2` → `v3.7.3`):** [`docs/changelog/v3.7.3-drive-sync.md`](docs/changelog/v3.7.3-drive-sync.md)

## Architecture Summary (9 Projects, 6-Layer Fail-Closed Funnel)
1. **L0 Interception & Process Trust (`Magen.Interception`):** Driverless `WfpAndSystemProxy` default (AV-safe, dynamic WFP session, Defender & CRL/OCSP exemptions, QUIC/DoT/DoQ block) + optional `WinDivert` kernel path with 16-byte unrolled RFC 1071 `PacketOps`, PID-guarded `SocketContextCapture`, and `PersistentSignedProcessTrustLedger`.
2. **L0.5 / L1 Fast-Path & 793K DNS Ultra-Gate (`Magen.FastPath`):** Signed `793,174`-domain `CategorizedDomainIndex` (`BinaryFuse16` + 16-bit `DnsCategory` + `DualUseRequireDeepInspect 0x8000`), `RadixRuleSet`, isolated `UrlPrefixRuleStore`, `0..4 GB` AES-256-GCM `ShardedDiskVerdictStore` with `PerShardCuckooFilter` and W-TinyLFU, `SiteReputationStore`, and `PerceptualHashIndex` (4×16-bit MIH).
3. **L1.5 / L2 MITM Proxy, Text & Surgical DOM (`Magen.Inspect`):** `MitmProxyCore` (`127.0.0.1:8080`, ECDSA P-256 leaf CA), RFC 9112 `Http11` framing & `ChunkedDecoder`, `SniExtractor` IP-literal fast-path, `TextScoringEngine` (`O(1)` Hebrew & homoglyph fast-paths, MDIC v2/v3), `DualScoringEngine`, and `DomTreeSurgicalFilter` (CSP nonce + safe surgical blur/hide).
4. **L3 Visual Heuristics, AVX2 pHash & Video (`Magen.Inspect`):** `ImagePhashChannel` (`Vector256` 8×8 DCT-II, mirror-invariant pHash), `PixelHeuristicsEngine` (Fitzpatrick I–VI, 7-tier calibration, animated frame compositing), `VideoStreamExtractor` (MP4/WebM/TS/HLS/DASH + HTTP 206 `VideoResourceSessionCache`), and `FastVideoFrameScanner` + 1 MB mid-stream re-probe.
5. **L4 Bayesian Fusion & AppContainer AI Worker (`Magen.Shared`, `Magen.AI`, `Magen.AI.Worker`):** 5-band `MultiSpectrumPipeline` & `PipelinePriorFusion`, lock-free `MmfRingBufferChannel` (`RingProtocol` v2 `MGN2`, 16 × 512 KB slots), `AppContainer` (`MagenAiSandbox`, 0 capabilities), Ed25519-verified ONNX Runtime inference (`vision_mobilenetv3_v4_1_qa_int8.onnx` + `text_dictabert_int8.onnx`, with next-gen `v3.6`/`v4.7` models staged in `models/v3.6-production/`).
6. **Control Plane, Self-Protection & Recovery (`Magen.Core`, `Magen.Watchdog`, `ui/`, `recovery-portal/`):** `LoopbackConfigApi` (`127.0.0.1:8099`, `MGC2` AES-256-GCM config, `TamperEvidentAuditChain`), Control Studio UI (`ui/app.js` 7-tier calibration curve), `MAGEN-R2` Zero-Knowledge RSA-OAEP/RSA-SHA256 recovery + offline backup keys, and mutual `MagenCore` ↔ `MagenWatchdog` supervision.

## Documentation & Catalog Index
- **System Design & Mermaid Diagrams:** [`docs/system_design.md`](docs/system_design.md)
- **Hebrew Engineering Book (Chapters `00`–`15`):** [`docs/hebrew-book/00-Master-Architecture-Overview-HE.md`](docs/hebrew-book/00-Master-Architecture-Overview-HE.md)
- **Historical File Catalogs (v2.6.2 baseline):**
  - Part 1 (Core, FastPath, Shared): [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART1-CORE-FASTPATH-SHARED-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART1-CORE-FASTPATH-SHARED-HE.md)
  - Part 2 (Inspect, AI, Interception, Watchdog): [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART2-INSPECT-AI-INTERCEPTION-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART2-INSPECT-AI-INTERCEPTION-HE.md)
  - Part 3 (UI, Recovery, Installer, Tests): [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART3-UI-RECOVERY-INFRA-TESTS-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART3-UI-RECOVERY-INFRA-TESTS-HE.md)
- **Architecture Decision Records (ADRs):** [`docs/adr/SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md`](docs/adr/SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md) · [`docs/adr/SCR-20261129-01-Governance-Iron-Rules-And-Unified-Trunk.md`](docs/adr/SCR-20261129-01-Governance-Iron-Rules-And-Unified-Trunk.md) · [`docs/MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md`](docs/MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md) · [`recovery-portal/README.md`](recovery-portal/README.md)

## Build & CI Verification
```powershell
# Reassemble DictaBERT INT8 model from 24 chunks (required before local publish/runtime):
.\src\Magen.AI.Worker\models\reassemble_model.ps1

# Build & run full test suite (91 active xUnit v3 test files, 6,370+ verified tests, Rule0–Rule12):
dotnet build src/Magen.sln -c Release -p:Platform=x64
dotnet test tests/Magen.Tests/Magen.Tests.csproj -c Release -p:Platform=x64
```
- **Repository:** `447+` tracked files (`9` projects in `src/Magen.sln`, `91` active test files in `tests/Magen.Tests/`)
- **Build Gate:** `0 Warnings, 0 Errors` (`TreatWarningsAsErrors=true`, `Version=3.7.3`)
- **CI Pipeline:** [`.github/workflows/magen-windows-ci.yml`](.github/workflows/magen-windows-ci.yml) (`windows-latest`, `.NET 10`, DictaBERT chunk reassembly, full xUnit v3 + `ArchitectureTests` `Rule0`–`Rule12` + `Wave24AvComplianceTests` + `build.ps1 publish`)


## Live Release Status — Magen v3.7.3 (`3ab1900` + `SCR-20261214-17`)
- **Tracked Files:** 469+ | **CI Green Gate:** 8,379/8,379 xUnit tests PASS (Windows CI Run #11) + 1,050 Algorithmic Convergence Tests (`Wave41`)
- **GitHub Actions Workflows:** 7 active workflows (Windows CI, Windows OS Matrix 2022/2025, Hardware Limits 1/2/4 Cores, Vision/Text/Media Gate, Security Gate, Nightly Soak, Vision v5 Calibration)
- **DNS Sources:** 10 verified feeds (793K+ domains, Ed25519 signed) | **Compression:** Zstd (`ZstdSharp.Port`), Brotli, Gzip, Deflate
- **Canonical v3.7.3 Specs:**
  - [Algorithmic Pre-AI Layer Spec (HE)](docs/ALGORITHMIC-LAYER-SPEC-HE.md)
  - [Databases, Caches & Eviction Architecture (HE)](docs/DB-CACHE-EVICTION-SPEC-HE.md)
  - [Stage-by-Stage Pipeline I/O Contracts (HE)](docs/STAGE-IO-CONTRACTS-HE.md)
  - [Drive <-> GitHub Sync & CI Runbook (HE)](docs/DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md)
