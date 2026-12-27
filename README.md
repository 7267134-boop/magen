# Magen 3.7.3 Unified — Local Fail-Closed Content Protection Engine (`.NET 10 LTS` / `C# 14`)

**Magen 3.7.3** (`.NET 10.0` / `C# 14`, `Release x64`, `0 Warnings`, `0 Errors`, `AV-Safe`) is a local, zero-telemetry, Fail-Closed content-filtering engine for Windows 11 x64 with 7-tier Halachic modesty calibration (`0..100`), encrypted `MGC2`/`MGD2` storage, AppContainer-isolated ONNX AI inference, and `MAGEN-R2` Zero-Knowledge RSA-2048 recovery.

> **Iron Host-Safety Notice:** On developer hosts, run **Dry-Run & Build-Only** (`dotnet restore` / `dotnet build`). All test execution, simulations, soak suites, and installers run exclusively inside GitHub Actions CI.

## System Architecture, Diagrams & Governance
- **Canonical Architecture & Verified Mermaid Diagrams (6 Diagrams):** [`docs/system_design.md`](docs/system_design.md)
- **Master ADR Index (`SCR-20261129-01` → `SCR-20261226-23`):** [`docs/adr/INDEX.md`](docs/adr/INDEX.md)
- **Iron Documentation & Governance Rule (`Rule0`–`Rule13`):** [`docs/IRON-DOCUMENTATION-RULE.md`](docs/IRON-DOCUMENTATION-RULE.md)
- **Latest Wave ADR (Wave 23 — `LOW-46..66`, `INFO-11..16`, 347/347 Closed!):** [`docs/adr/SCR-20261226-23-wave23-final-low-info-and-release-gate.md`](docs/adr/SCR-20261226-23-wave23-final-low-info-and-release-gate.md)
- **Drive ↔ GitHub Sync & 11-Workflow CI Runbook (HE):** [`docs/DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md`](docs/DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md)
- **Complete End-to-End Remediation & CI/CD Journey (HE):** [`docs/MAGEN-v3.7.3-COMPLETE-REMEDIATION-AND-CICD-JOURNEY-HE.md`](docs/MAGEN-v3.7.3-COMPLETE-REMEDIATION-AND-CICD-JOURNEY-HE.md)
- **Release Changelog (`v3.2` → `v3.7.3`):** [`docs/changelog/v3.7.3-drive-sync.md`](docs/changelog/v3.7.3-drive-sync.md)

## Architecture Summary (12 Projects, 6-Layer Fail-Closed Funnel)
1. **L0 Interception & Process Trust (`Magen.Interception`):** Driverless `WfpAndSystemProxy` default (AV-safe, dynamic WFP session, Defender & CRL/OCSP exemptions, QUIC/DoT/DoQ block) + optional `WinDivert` kernel path with 16-byte unrolled RFC 1071 `PacketOps`, PID-guarded `SocketContextCapture`, and `PersistentSignedProcessTrustLedger`.
2. **L0.5 / L1 Fast-Path & 793K DNS Ultra-Gate (`Magen.FastPath` + `Magen.Shared.SharedDomainLists`):** IPv4/IPv6 (`127.0.0.1` & `[::1]`) UDP+TCP DNS Sinkhole with upstream `TC=1` TCP fallback, strict RFC 1035 wire/header validation (`QR=0`, `Opcode=0`, `QDCOUNT=1`, `rdLen` bounds), atomic `.tmp`/`.bak` cache recovery, unified DoH & multi-tenant cloud suffix lists, signed `793,174`-domain `CategorizedDomainIndex` (`BinaryFuse16`), `RadixRuleSet`, isolated `UrlPrefixRuleStore`, `0..4 GB` AES-256-GCM `ShardedDiskVerdictStore`, `SiteReputationStore`, and `PerceptualHashIndex` (4×16-bit MIH).
3. **L1.5 / L2 MITM Proxy, Text & Surgical DOM (`Magen.Inspect`):** `MitmProxyCore` (`127.0.0.1:8080`, ECDSA P-256 leaf CA, unified DoH blocklist), RFC 9112 `Http11` framing & `ChunkedDecoder`, `SniExtractor`, 2-pass `TextScoringEngine` (`FormKC`, LRO LTR, depunct+leet), `ScriptRouting` (Hebrew/Latin/Arabic/Cyrillic/Greek), `DualScoringEngine`, and `DomTreeSurgicalFilter` (CSP nonce + SPA JSON value filter).
4. **L3 Visual Heuristics, AVX2 pHash & Video (`Magen.Inspect`):** `ImagePhashChannel` (`Vector256` 8×8 DCT-II, mirror-invariant pHash), `PixelHeuristicsEngine` (Fitzpatrick I–VI, 7-tier calibration), `VideoStreamExtractor` (MP4/WebM/TS/HLS/DASH + HTTP 206 `VideoResourceSessionCache`), `MagenInspectV3Bridge` (ref-counted gate & timestamp clamping), and `FastVideoFrameScanner`.
5. **L4 Bayesian Fusion & AppContainer AI Worker (`Magen.Shared`, `Magen.AI`, `Magen.AI.Worker`):** 5-band `MultiSpectrumPipeline` & `PipelinePriorFusion`, lock-free `MmfRingBufferChannel` (`RingProtocol` v2 `MGN2`, 16 × 512 KB slots), `AppContainer` (`MagenAiSandbox`, 0 capabilities), and Ed25519-verified ONNX Runtime inference (`magen-vision-v7.0-ultra-int8-fast.onnx`, `vision_mobilenetv3_v4_1_qa_int8.onnx`, `yolo11n_person1c_roi_320_int8.onnx`, `text_dictabert_int8.onnx`, `models-manifest.json`, and `modesty-calibration-0-100.json` — all `.sha256` + `.sig` verified Fail-Closed under `MED-24`).
6. **Control Plane, Desktop WPF Studio, Self-Protection & Recovery (`Magen.Core`, `Magen.Watchdog`, `Magen.App`, `Magen.AdminQA`, `ui/`, `recovery-portal/`):** `LoopbackConfigApi` (`127.0.0.1:8099`, `MGC2` AES-256-GCM config, `TamperEvidentAuditChain`), `Magen.App` WPF Studio + `Magen.AdminQA` Live QA Diagnostics Studio + Web UI (`ui/app.js` 7-tier curve), `MAGEN-R2` Zero-Knowledge RSA-OAEP/RSA-SHA256 recovery + offline backup keys, and mutual `MagenCore` ↔ `MagenWatchdog` supervision.

## Documentation & Catalog Index
- **System Design & Mermaid Diagrams:** [`docs/system_design.md`](docs/system_design.md)
- **Hebrew Engineering Book (Chapters `00`–`15`):** [`docs/hebrew-book/00-Master-Architecture-Overview-HE.md`](docs/hebrew-book/00-Master-Architecture-Overview-HE.md)
- **Canonical v3.7.3 Specs:**
  - [Algorithmic Pre-AI Layer Spec (HE)](docs/ALGORITHMIC-LAYER-SPEC-HE.md)
  - [Databases, Caches & Eviction Architecture (HE)](docs/DB-CACHE-EVICTION-SPEC-HE.md)
  - [Stage-by-Stage Pipeline I/O Contracts (HE)](docs/STAGE-IO-CONTRACTS-HE.md)
  - [Drive ↔ GitHub Sync & CI Runbook (HE)](docs/DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md)
- **Historical File Catalogs (v2.6.2 baseline):**
  - Part 1 (Core, FastPath, Shared): [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART1-CORE-FASTPATH-SHARED-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART1-CORE-FASTPATH-SHARED-HE.md)
  - Part 2 (Inspect, AI, Interception, Watchdog): [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART2-INSPECT-AI-INTERCEPTION-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART2-INSPECT-AI-INTERCEPTION-HE.md)
  - Part 3 (UI, Recovery, Installer, Tests): [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART3-UI-RECOVERY-INFRA-TESTS-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART3-UI-RECOVERY-INFRA-TESTS-HE.md)

## Build & CI Verification
```powershell
# Reassemble DictaBERT INT8 model from 24 chunks (CI / staging):
.\src\Magen.AI.Worker\models\reassemble_model.ps1

# Local Build-Only dry run (isolated, zero local execution):
dotnet restore .\src\Magen.sln
dotnet build .\src\Magen.sln -c Release -p:Platform=x64 -p:TreatWarningsAsErrors=true --no-restore --disable-build-servers /nodeReuse:false

# Cloud CI Execution (xUnit.net v3 / Microsoft Testing Platform):
dotnet exec tests/Magen.Tests/bin/x64/Release/net10.0-windows/Magen.Tests.dll -noLogo -noColor -failSkips
```

## Live Release Status — Magen v3.7.3 (`main` ← PR #1 `ci/wave12-v3-and-sla-gates`)
- **Solution Scope:** `12` projects in `src/Magen.sln` (including `tools/Magen.AdminQA`), `238` active `.cs` files in `tests/Magen.Tests/`, `57` active `.cs` files in `tests/ValidationLabs_Staged/`
- **Build Gate:** `0 Warnings, 0 Errors` (`TreatWarningsAsErrors=true`, `Version=3.7.3`)
- **CI Pipeline:** `11/11` hardened GitHub Actions workflows GREEN (including `magen-sla-performance-and-delivery-gate.yml` 6-Pillar SLA Gate), **`15,152/15,152`** passing xUnit v3 tests (`0 Failed, 0 Skipped` across `windows-latest`, `windows-2022`, and `windows-2025`), **`0` CodeQL alerts**, `MED-24` closed (`fail_on_unsigned_calibration: true`).
- **Completed Hardening Waves:** Waves `01–23` (**347/347 findings closed — `0 CRIT, 0 HIGH, 0 MED, 0 LOW, 0 INFO`**) + `MED-24` + `yolo11n` `.sig` + `Rule13` anti-tautology gate + Python calibration/parity/hygiene pytest suite.
