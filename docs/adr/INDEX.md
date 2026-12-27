# Master Architecture Decision Records (ADR) Index — Magen v3.7.3

> **Policy:** `docs/adr/` is strictly **Append-Only**. Do not rewrite or delete signed records.

| Record | Scope / Wave | Status | File |
| :--- | :--- | :---: | :--- |
| `SCR-20261129-01` | Governance Iron Rules (`Rule0`–`Rule12`) & Unified Trunk | DONE | [`SCR-20261129-01-Governance-Iron-Rules-And-Unified-Trunk.md`](SCR-20261129-01-Governance-Iron-Rules-And-Unified-Trunk.md) |
| `SCR-20261213-01` | v3.7.3 Comprehensive QA Hardening & CI Green Gate | DONE | [`SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md`](SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md) |
| `SCR-20261221-01` | Wave 01 — `Magen.Core` & `Magen.Watchdog` Critical/High Remediation | DONE | [`SCR-20261221-01-Wave01-CoreWatchdogRemediation.md`](SCR-20261221-01-Wave01-CoreWatchdogRemediation.md) |
| `SCR-20261221-02` | Wave 02 — `Magen.AI`, Sandbox, COM & Calibration Remediation | DONE | [`SCR-20261221-02-Wave02-AiSandboxComCalibrationRemediation.md`](SCR-20261221-02-Wave02-AiSandboxComCalibrationRemediation.md) |
| `SCR-20261221-03` | Wave 03 — `Magen.Interception` WFP, WinDivert & Trust Remediation | DONE | [`SCR-20261221-03-Wave03-InterceptionWfpWinDivertTrustRemediation.md`](SCR-20261221-03-Wave03-InterceptionWfpWinDivertTrustRemediation.md) |
| `Waves 04–12 v3` | Consolidated Hardening + 11 Hardened Workflows + 6-Pillar SLA (`Sla01..Sla05`) | DONE (11/11 CI GREEN) | [`../DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md`](../DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md) |
| `SCR-20261225-13` | Wave 13 — `Magen.Interception` & `Magen.Shared` MEDIUM (`MED-26..MED-39`) + `MED-24` Ed25519 Re-Sign | DONE (11/11 CI GREEN) | [`SCR-20261225-13-Wave13-InterceptionMediumAndMed24SignOff.md`](SCR-20261225-13-Wave13-InterceptionMediumAndMed24SignOff.md) |
| `SCR-20261225-14` | Wave 14 — `Magen.Shared`, `Magen.AI`, `Magen.Inspect` MEDIUM (`MED-40..MED-53`) | DONE (11/11 CI GREEN) | [`SCR-20261225-14-Wave14-SharedMmfAdmissionAndFusionMedium.md`](SCR-20261225-14-Wave14-SharedMmfAdmissionAndFusionMedium.md) |
| `SCR-20261225-15` | Wave 15 — `Magen.AI.Worker` & `Magen.Inspect` MEDIUM (`MED-54..MED-60, MED-83..MED-88`) + `models-manifest.json` Re-Sign | DONE (11/11 CI GREEN) | [`SCR-20261225-15-Wave15-WorkerInspectTextDomMedium.md`](SCR-20261225-15-Wave15-WorkerInspectTextDomMedium.md) |
| `SCR-20261226-16` | Wave 16 — `Magen.FastPath` DNS MEDIUM (`MED-61..MED-71`), `SharedDomainLists`, YOLO11n `.sig`, & Docs/Diagrams Sync | DONE (11/11 CI GREEN) | [`SCR-20261226-16-Wave16-FastPathDnsMedium.md`](SCR-20261226-16-Wave16-FastPathDnsMedium.md) |
| `SCR-20261226-17` | Wave 17 — `Magen.FastPath` Storage & Caches MEDIUM (`MED-72..MED-82`) | DONE (11/11 CI GREEN) | [`SCR-20261226-17-Wave17-FastPathStorageAndCachesMedium.md`](SCR-20261226-17-Wave17-FastPathStorageAndCachesMedium.md) |
| `SCR-20261226-18` | Wave 18 — `Magen.Inspect` Media & Video Parsers MEDIUM (`MED-89..MED-101`) | DONE (11/11 CI GREEN) | [`SCR-20261226-18-Wave18-InspectMediaAndVideoMedium.md`](SCR-20261226-18-Wave18-InspectMediaAndVideoMedium.md) |
| `SCR-20261226-19` | Wave 19 — UI, WPF Apps, Admin QA Studio & Recovery Portal MEDIUM (`MED-102..MED-122`) | DONE (11/11 CI GREEN) | [`SCR-20261226-19-Wave19-UiWpfQaAndRecoveryPortalMedium.md`](SCR-20261226-19-Wave19-UiWpfQaAndRecoveryPortalMedium.md) |
| `SCR-20261226-20` | Wave 20 — Installers, CI, Python ML/QA, Annotator, Golden Parity & ArchitectureTests MEDIUM (`MED-123..MED-141` — 100% MEDIUM CLOSED!) | DONE (11/11 CI GREEN) | [`SCR-20261226-20-Wave20-InstallersCiPythonAndArchGateMedium.md`](SCR-20261226-20-Wave20-InstallersCiPythonAndArchGateMedium.md) |
| `SCR-20261226-21` | Wave 21 — MITM, Core, Interception, Shared, AI & Worker LOW+INFO (`LOW-01..22`, `INFO-01..06`) | DONE (11/11 CI GREEN) | [`SCR-20261226-21-Wave21-MitmCoreInterceptionAiLowAndInfo.md`](SCR-20261226-21-Wave21-MitmCoreInterceptionAiLowAndInfo.md) |
| `SCR-20261226-22` | Wave 22 — FastPath DNS/Storage & Inspect Text/Media LOW+INFO (`LOW-23..45`, `INFO-07..10`) | DONE (11/11 CI GREEN) | [`SCR-20261226-22-Wave22-FastPathAndInspectLowAndInfo.md`](SCR-20261226-22-Wave22-FastPathAndInspectLowAndInfo.md) |
| `SCR-20261226-23` | Wave 23 — Final QA/UI/WPF/CI/Scripts/Python/Archival LOW+INFO (`LOW-46..66`, `INFO-11..16` — **347/347 CLOSED!**) | DONE (11/11 CI GREEN · 347/347) | [`SCR-20261226-23-wave23-final-low-info-and-release-gate.md`](SCR-20261226-23-wave23-final-low-info-and-release-gate.md) |
