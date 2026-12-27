# SCR-20261226-20 — Wave 20: Installers, CI, Python ML/QA, Annotator, Golden Parity & ArchitectureTests MEDIUM (`MED-123..MED-141`)

- **Date:** 2026-12-26
- **Status:** Implemented — **100% of MEDIUM bugs (`MED-01..MED-141`) closed!**
- **Scope:** 19 MEDIUM bugs closing Stage B (`0 CRIT, 0 HIGH, 0 MED`).

## Summary of Fixes
- **Installers & Packaging (`MED-123..126, 128, 129`):**
  - `Verify-MagenVM.ps1` & `Check-MagenInstalled.ps1`: Explicit HTTP `401/403` check (no false-PASS on offline/timeout/5xx), real xUnit v3 execution (`dotnet exec Magen.Tests.dll -result-junit`) validating `>= $ExpectedMinXunitTests`, complete core asset checklist.
  - `MagenSetup.iss` & `Magen.wxs`: Bounded `StopServiceAndWait` + `Magen.AI.Worker.exe` stop, registry/AppContainer/`ProgramData\Magen\secrets` uninstall cleanup, `Magen.App.exe` + `dictionary-he-en.json` + `Check-MagenInstalled.ps1` + `Bitness="always64"`, MajorUpgrade conditions (`WIX_UPGRADE_DETECTED`), `Magen 3.7.3` branding.
  - `Merge-And-Build-Magen-Final.ps1`: Fixed `src/` paths & `-CleanOutput` safety guards.
  - `Install-RootCA.ps1`: UTC timestamps, `rsaKey.Dispose()`, PS 5.1 safe `ErrorActionPreference = 'Continue'` around native `icacls`/`takeown`, and `certutil` fallback for SYSTEM-ACL'd CNG keys.
- **Runner Config, CI, Tautologies, 7-Tier Default & `Rule5` (`MED-127, 130, 134, 135, 141`):**
  - Removed conflicting `Microsoft.Testing.Platform` runner block from `global.json`; added `-p:Platform=x64` in `tools/run_tests.ps1`.
  - Least-privilege `permissions: contents: read` in `magen-windows-ci.yml`, `24/24` asset wording, Authenticode gate for QA release installer, real SHA-256 stamping into staged `version.json`.
  - Replaced `x || !x` & `>= 0` tautologies in `Wave28ComprehensiveQaHardeningTests.cs` and `Lab07` test; added permanent `Rule13_ZeroTautologyAssertionsInTests`.
  - Aligned `ModestyCalibrationTable.Default` to canonical 7 Halachic tiers (`0..14`..`90..100`) and fail-closed `NaN -> 50.0`, updating both coupled test files.
  - Removed 5 stale entries from `ConstWhitelist` and added anti-stale ratchet enforcement in `Rule5`.
- **Python Tooling, Annotator & Golden Parity (`MED-131..133, 136..140`):**
  - Fixed `fit_calibration` BCE loss against `y_tr` + safe-bias anchoring + `magen-modesty-calibration/2` schema export.
  - Fixed `magen_1000_qa_suite.py` / `magen_1060_qa_v7_live.py` portable paths, real corrupt-video checks, strict Zero-Relaxation Lock (`>= 0.0`), and real brace balancer.
  - Aligned `prepare_dataset.py` `normalize_text` with `WordPieceTokenizer.CleanAndNormalizeText` (NFKC + Niqqud + zero-width stripping).
  - Encrypted/ACL-hardened `generate_recovery_keypair.py` + `.gitignore` entries.
  - Fixed SQLite Undo (`get_class_label` / `clear_class_label`) and Numpad fallback in `magen_annotator`.
  - Added C# & pytest golden parity suites and wired `pytest tests/python/` into `magen-vision-v5-eval-and-calibration.yml`.
