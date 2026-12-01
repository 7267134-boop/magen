# Magen 2.6.2 Hardened — Zero-Knowledge RSA-2048 Recovery, AES-256-GCM Encrypted Config & Cache (0–4 GB), Multi-Spectrum Pipeline & Zero-Outbound Control

**Magen 2.6.2 Hardened** (`.NET 10.0` / `C# 14`, `Release x64`, `0 Warnings`, `0 Errors`, `AV-Safe`) is a local, zero-telemetry, Fail-Closed content-filtering engine for Windows 11 x64.

## Iron Documentation Rule (כלל ברזל לתיעוד)
> **MANDATORY ACROSS ALL MODULES, UPGRADES, AND FUTURE SESSIONS:**
> Every engineering action, upgrade, bug fix, and architectural decision MUST be thoroughly documented with **What was done, How it works, and Why it was chosen** (including trade-offs, benchmarks, and invariants) — both inside code (`<summary>` / `<remarks>` XML docs) and in `docs/`. See [`docs/IRON-DOCUMENTATION-RULE.md`](docs/IRON-DOCUMENTATION-RULE.md).

## What's New in Magen 2.6.2 Hardened (Full Stack Summary)
1. **Zero-Knowledge RSA-2048 Password Recovery (`MAGEN-R1`) & Offline Backup Key (`UninstallProtection.cs`, `LoopbackConfigApi.cs`, `recovery-portal/`)**:
   - Local-only PBKDF2-SHA256 (`600,000` iterations) + DPAPI `LocalMachine` secret storage with persisted exponential backoff lockout, Change Password flow, and single-use 20-char Base32 offline recovery key (`MAGEN-XXXX-XXXX-XXXX-XXXX`).
   - Zero-budget (`$0`) online recovery via static Cloudflare Pages (`recovery-portal/index.html`) + Google Apps Script RSA-SHA256 signer (`recovery-portal/apps-script/Code.gs`, hardened against `Reply-To` spoofing, `NaN` expiry, and nonce replay). Magen verifies signatures natively via `.NET 10` `RSA.ImportFromPem` (`>= 2048` bits, loaded from SYSTEM-only `%ProgramData%\Magen\secrets\recovery_public.pem`).
2. **AES-256-GCM Encrypted Personal Lists (`MGD2`) & Config (`MGC2`) + Live `RuntimeUpdatePolicyGate` (`DynamicStatePersistence.cs`, `LoopbackConfigApi.cs`, `MagenOptions.cs`, `DnsSourceFetcher.cs`)**:
   - Personal whitelists/blacklists (`MGD2`) and dashboard configuration (`MGC2`) are authenticated-encrypted at rest via DPAPI-wrapped 256-bit machine keys, with tamper detection and fail-closed rollback protection.
   - `RuntimeUpdatePolicyGate` provides an atomic (`GateState` volatile swap) live privacy gate for **Strict Zero-Outbound Mode**, DNS refresh cadence (`6..168h`), and version/model update toggles — hydrated automatically on service boot and enforced inside `DnsSourceFetcher`'s socket `ConnectCallback`.
3. **5-Band Multi-Spectrum Bidirectional Pipeline (`MultiSpectrumPipeline.cs`, `PipelinePriorFusion.cs`, `InspectionPipelineOrchestrator.cs`, `KestrelMitmProxy.cs`)**:
   - Continuous 5-band risk spectrum (`GreenClean`, `TealLowRisk`, `AmberSuspicious`, `OrangeHighSuspicion`, `RedConfirmedBlock`) with `ProbabilityToSignedPrior`, strictly monotonic `±20` `Sigmoid`, and NaN fail-safe escalation (`OrangeHighSuspicion`).
   - Calibrated via 100,000-request Monte-Carlo (`tools/calibrate_multispectrum_pipeline.py`): **`100.00%` Recall**, **`0.000%` FPR**, **`0.61%` L4 AI escalation** (`74×` fewer AI calls), **`0.654 ms/req`** (`46.5×` faster).
4. **Scientific Disk Saturation Cap: `0 MB` (RAM-Only) to `4 GB` Hard Cap, `1 GB` Recommended Default (`Constants.cs`, `ShardedDiskVerdictStore.cs`)**:
   - Page-level `AES-256-GCM` + 24-byte AAD + `HMAC-SHA256-128` Blind Indexing (`54.18 B/item` blended, `19.82M` live items/GiB; `83.94%` hit-rate at `1 GB`, `84.00%` saturation wall at `4 GB`). Hardened in Stage 2 with CSPRNG session-prefix nonces, atomic `CipherHolder`, and Cuckoo multiset semantics.
5. **Hardened End-User Control UI (`ui/index.html`) & Full 3-Stage QA/Devil's Advocate Audit**:
   - `ui/index.html` includes full Password Setup, Change Password, `MAGEN-R1` Recovery, Offline Key Reset, Update/Zero-Outbound Privacy Gate controls, live `GET /api/config` + `GET /api/auth/status` hydration, and XSS-safe DOM rendering.
   - Completed a 3-stage audit across all 196 repository files (10 Stage 1 QA agents → 4 Stage 2 Devil's Advocate reviewers → vetted hardening across 75+ files + `Wave28ComprehensiveQaHardeningTests.cs`).

## Complete Documentation & File Catalog (Magen 2.6.2 Hardened)
- **Master QA, Devil's Advocate & Hardening Report:** [`docs/MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md`](docs/MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md)
- **Complete File Catalog — Part 1 (Core, Watchdog, FastPath):** [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART1-CORE-WATCHDOG-FASTPATH-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART1-CORE-WATCHDOG-FASTPATH-HE.md)
- **Complete File Catalog — Part 2 (Inspect, Shared, AI, AI.Worker, Interception):** [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART2-INSPECT-SHARED-AI-INTERCEPTION-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART2-INSPECT-SHARED-AI-INTERCEPTION-HE.md)
- **Complete File Catalog — Part 3 (UI, Recovery Portal, Installer, Tools, Training, Artifacts, Docs, Tests, Root):** [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART3-UI-RECOVERY-INFRA-TESTS-HE.md`](docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART3-UI-RECOVERY-INFRA-TESTS-HE.md)
- **Architecture Decision Records (ADRs):** [`docs/MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md`](docs/MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md) · [`docs/MAGEN-2.5-ARCHITECTURE-ADR-HE.md`](docs/MAGEN-2.5-ARCHITECTURE-ADR-HE.md) *(superseded on 0–20 GB cap)* · [`recovery-portal/README.md`](recovery-portal/README.md)

## Build & Verification
```powershell
dotnet build src/Magen.sln -c Release -p:Platform=x64
dotnet test tests/Magen.Tests/Magen.Tests.csproj -c Release -p:Platform=x64
```
- **Build**: `0 Warnings, 0 Errors` (`TreatWarningsAsErrors=true`, `Version=2.6.2`)
- **Tests**: Full xUnit v3 + `ArchitectureTests` (5/5 rules) + `Wave24AvComplianceTests` + `Wave27` + `Wave28ComprehensiveQaHardeningTests` (including `CsCheck` property/fuzz tests).
