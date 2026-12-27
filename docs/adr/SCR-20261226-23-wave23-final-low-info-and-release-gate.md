# SCR-20261226-23 — Wave 23: Final LOW & INFO Remediation (`LOW-46..66`, `INFO-11..16`) & Release Gate (347/347 Closed)

- **Date:** 2026-12-26
- **Branch:** `ci/wave12-v3-and-sla-gates`
- **Status:** DONE — 11/11 GitHub Actions Workflows GREEN (`15,152/15,152` PASS) + `0` CodeQL Alerts
- **Scope:** 27 Wave 23 items (`LOW-46..LOW-66`, `INFO-11..INFO-16`) + Wave 21/22 CI alignments (`M07_108`, `ADV_PR_018`, `M02_044`, `M02_067`, `M08-046`, `M08-048`, `Rule5` stale whitelist `VisionRulesEngine.cs`).

## Summary of Changes

### Agent A — QA Admin Kit & Recovery Portal
- **`LOW-46` (PS):** Deterministic `Dispose()` for `MemoryStream`/`Bitmap`/response streams in `qa-admin-kit/scripts/Start-Admin-QA-Server.ps1`.
- **`LOW-47`:** Guarded `$p.CPU` null in `Get-SystemHealthSnapshot` and preserved embedded per-line timestamps in disk log ingestion (falling back to file `LastWriteTime` only when absent).
- **`LOW-48` (PS):** Replaced raw substring checks on `sni-bypass-il.json` with structured JSON domain/suffix matching, honored `ProtectedAllowMask` (`0x000F`) precedence before `BLOCK (L1 DNS)`, and tightened image probe block detection to HTTP 403/451, `X-Magen-Blocked`, or explicit block-page markers.
- **`LOW-49` (PS):** Enumerated `Registry::HKEY_USERS\S-1-5-21-*` deduplicating the current user SID against `HKCU` in `Get-NetworkAndTrafficSnapshot` (`allUserProxies`).
- **`LOW-50`:** Eliminated duplicate `autoLogTimer` `setInterval` leak in `qa-admin-kit/web/admin-qa.html` (single `globalLiveTimer` ticker).
- **`LOW-51` (QA/Portal):** Added `dir="ltr"` to `#wlBox`, `#blBox`, `#expUrl`, `#probeTarget`, `#dnsQuery`, `#offlineKeyBox`, and `recovery-portal/index.html` `#challenge`.
- **`LOW-54`:** Added missing VC++ runtime `Write-Warning` branch in `Quick-Start-Magen-QA.ps1` and respected explicit `-InstallDir` via `$PSBoundParameters.ContainsKey('InstallDir')` in `Quick-Uninstall-Magen-QA.ps1`.
- **`LOW-55` (QA):** Changed `#diskMb` `step="128"` → `step="1"` and converted `copyOfflineKey()` to `async/await` with `try/catch`.
- **`LOW-56`:** Added early `break` once `$Limit` is reached on empty DNS search and selected longest (most specific) parent domain match in `Search-DnsDatabase`.
- **`INFO-13` (QA):** Replaced raw markdown backticks in HTML headings/labels with proper `<code>...</code>` tags.
- **`INFO-16`:** Replaced constant-time claims on JS `BigInt` modular exponentiation in `recovery-portal/apps-script/Code.gs` with accurate documentation noting V8 `BigInt` is not hardware constant-time, and converted OAEP padding validation to branch-minimized uniform-scan arithmetic.

### Agent B — `Magen.App`, `Magen.AdminQA`, Web UI & Solution
- **`LOW-46` (C#):** Added `CountRunningProcesses(...)` helper disposing every `Process` handle returned by `GetProcessesByName`.
- **`LOW-48` (C#):** Tightened `RunLiveWebSearchViaProxyAsync` block detection to HTTP 403, `X-Magen-Blocked`, or explicit `magen-block-page` marker.
- **`LOW-49` (C#):** Deduplicated current user SID (`WindowsIdentity.GetCurrent().User?.Value`) across `ReadAllUserProxies`, `EnableProxyAllUsers`, and `DisableProxyAllUsers`.
- **`LOW-51` (UI):** Added `dir="ltr"` to `#intensitySlider`, `#curveSvg`, and URL/domain/token/email inputs in `ui/index.html`, and aligned SVG labels with `text-anchor="start"`/`"end"` in `ui/app.js`.
- **`LOW-52`:** Updated `UnlockDialog.xaml` to `SizeToContent="Height" MinHeight="250"`, replaced English `"OR"` with Hebrew `"או"`, added `VerticalScrollBarVisibility="Auto"` to multi-line WPF text boxes in both `Magen.App` and `Magen.AdminQA`.
- **`LOW-53`:** Eliminated double startup config load and added `_refreshPending`/`_pollPending` queuing so explicit refreshes overlapping background ticks are never silently dropped.
- **`LOW-55` (App/UI):** Rejected whitespace-only passwords in `Magen.App` setup/change/recovery flows, changed `#diskCacheSlider` `step="1"`, added `isSavingConfig` double-submit guard, and added document-level `Escape` handling for `#unlockModal`.
- **`LOW-57` & `LOW-60`:** Added `tools/Magen.AdminQA/Magen.AdminQA.csproj` to `src/Magen.sln` (12 projects total) and added `{commonappdata}\Magen\qa-lab` and `{commonappdata}\Magen-QA-Lab` to `[UninstallDelete]` in `MagenAdminQA.iss`.
- **`INFO-14` & `INFO-15`:** Aligned Check-12 signed-asset checks (incl. `magen-dict-signing.pub` and `modesty-calibration-0-100.json`), reused frozen `SolidColorBrush` instances, replaced hardcoded `C:\ProgramData\...` label with `%ProgramData%`, formatted `TotalProcessorTime` with `TotalHours` (no 24h wrap), and mapped SCM exceptions by Win32 error (`1060` → NotInstalled, `5` → AccessDenied, else Error).

### Agent C — CI Workflows, Scripts, Manifests & Install Docs
- **`LOW-58`:** Added exact 24-chunk, `165,346,425`-byte, and SHA-256 (`0eeb9069...`) verification to `magen-nightly-soak-and-packaging.yml`, `magen-parallel-edge-matrix.yml`, and `magen-vision-text-media-gate.yml`, and fixed Nightly summary `23/23` → `24/24 Publish Staging`.
- **`LOW-59`:** Updated `models-chunks/dictabert/reassemble_v2.ps1` default output to `src\Magen.AI.Worker\models\text_dictabert_int8.onnx` (with `-OutputPath` override).
- **`LOW-61`:** Guarded 64-core bit-shift overflow in `scripts/Measure-MagenHardwareLimits.ps1` and fixed `-ConfirmDelete` → `-Execute` comment in `scripts/Clean-DriveHygiene.ps1`.
- **`LOW-62`:** Changed missing Root CA in `installer/Check-MagenInstalled.ps1` from `WARN` to `FAIL` and expanded `$coreFiles` to verify `.sig`/`.pub` sidecars matching `build.ps1`.
- **`LOW-63`:** Pinned exact verified Python package versions in `.github/workflows/magen-vision-v5-eval-and-calibration.yml`.
- **`INFO-11`:** Bumped `app.manifest` versions from `2.6.2.0` → `3.7.3.0` (`Magen.Core`, `Magen.Watchdog`, `Magen.AI.Worker`) and updated banners in `src/Directory.Build.props`, `build.ps1`, and `scripts/Bootstrap-Magen.ps1`.
- **`INFO-12`:** Updated `installer/README-Sandbox-HE.md` with CSRF `X-Magen-Token` note and expected `401 Unauthorized` behavior for unauthenticated `/api/status`.

### Agent D — Test Hygiene, Python Cleanup & Archival Documentation
- **`LOW-64`:** Removed silent early return in `Wave25AlgoEngineTests`, expanded `Wave35` to assert Vision v7.0 and YOLO-1C ladders, and updated `Wave38` v7.0 naming/fixture.
- **`LOW-65`:** Replaced `os._exit(0)` with clean `return 0` (after flushing buffers) across all 5 training scripts; allowed single-character CJK explicit terms in `tools/compile_dictionary.py`; removed erroneous `"026.cake"` and `"014.blimp"` from `CALTECH256_HUMAN_CATS`/`EXACT`; replaced `O(N^2)` clustering in `magen_annotator/dataset_store_v4_2.py` with `O(N)` SHA/group hash maps + 9-band pigeonhole pHash bucketing (`[8,7,7,7,7,7,7,7,7]`, exact equivalence tested in `tests/python/test_wave23_python_hygiene.py`).
- **`LOW-66`:** Retained `MagenV34*`/`MagenV35*` classes (actively used by `VisionScorers.cs`, `WorkerLoop.cs`, and `Wave06` tests) and Node.js 24 in `magen-windows-ci.yml` (actively used by `Wave09` V8 contract tests), adding explicit archival vs active `<remarks>` and workflow documentation.

### Wave 21/22 CI Alignments
- Updated `M07_108` (`OfflineChallengeResponseVerifier` not registered unkeyed per `LOW-11`), `ADV_PR_018`, `M02_044`, `M02_067`, `M08-046`, and `M08-048` (`853 → PolicyDrop`, `IsHeadless → RedirectToMitm` per `LOW-13`).
- Removed stale `VisionRulesEngine.cs` entry from `ArchitectureTests.ConstWhitelist` (`Rule5`).

### Post-Wave-23 Full-Suite CI Closure Addendum
- **P0 OOV Infinite Loop Fix (`WordPieceTokenizer.WordPieceSpanToIds`):** Fixed `out foundId` being overwritten from `-1` to `0` (`default(int)`) when `spanLookup.TryGetValue` returned `false`, which caused `if (foundId < 0)` to evaluate `false` and loop forever on any out-of-vocabulary token (including non-BMP emoji in `Wave15_AgentA.Med55`). Switched to explicit `bool found` + `out int candidateId`.
- **`TextScoringEngine` (`MED-86`):** Stripped closing `\u202C` (PDF) and `\u2069` (PDI) after LRO `\u202D` in `BuildBidiRloVisualOrder`; widened Latin accented named-entity length gate from `>= 5` to `>= 4` so 4-letter umlaut entities (`&uuml;`, `&auml;`, `&ouml;`, etc.) decode properly; extended `NormalizeForScan` `hasPunctSplit` detection to repeated non-space delimiters (`p..o..r..n`) and 2-char non-space split pairs (`po.rn`, `se-xy`).
- **`DnsSinkholeResponder` (`MED-70` / `Wave08_AgentA`):** Preserved strict `QR==0, Opcode==0, QDCOUNT==1` enforcement in `ParseQueryDomain` and exposed `internal static ParseQuestionDomain` for inspecting echoed QNAMEs in DNS response packets.
- **`ui/app.js` (`LOW-55` / `Wave09_AgentC`):** Guarded `document.addEventListener("keydown", ...)` with `typeof document.addEventListener === "function"` for lightweight Node.js DOM mocks.
- **Test Harness Fixes:** Scoped `FileStream` closure before `File.ReadAllBytes` in `Wave16_AgentB.WriteGzipAndSha`; fixed swapped `(activeIntensity, maxHammingDistance)` arguments in `Wave17_AgentB`; matched `:sandbox-idr` suffix and `IsSyncKeyframe` in `Wave18_AgentA`; used shaded realistic skin patches in `Wave18_AgentB.MED95`; scoped `ConstWhitelist` check in `Wave20_AgentB.MED141`; initialized `IntensityProfile.FromIntensity(50)` + `governor` in `Wave21_AgentB.Low09`; asserted exact sorted frame indices `[0, 1, 25, 50, 74, 99]` in `Wave22_AgentD.Low42`.
- **Watchdog Cancellation Race Fix (`MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync`):** Added `ct.ThrowIfCancellationRequested()` on entry and immediately after both the `StartPending` and `stopGrace` polling loops so cancellation always throws `OperationCanceledException` instead of silently returning `false` on busy runners (`Wave11.Med19`).
- **CI Process Isolation & Determinism (`magen-windows-os-matrix.yml`, `magen-windows-ci.yml`, `Wave08.R2_07_HIGH53`, `Suite_R3_03`):** Executed `Category=SlaSoak` in a dedicated fresh OS process after the main full suite (preserving the strict `768 MB` Working Set ceiling and 0 skipped tests); switched `R2_07_HIGH53`'s mock IPv6 UDP server to a `TaskCreationOptions.LongRunning` thread with explicit `serverReady` barrier; expanded `R3_03` Aho-Corasick warmup to 35 iterations across 3 best-of-3 rounds while preserving the strict `< 1.0 B/op` zero-allocation gate.
- **CodeQL PR Alert Cleanup & Full Documentation Sync:** Cleared both high-severity CodeQL PR #1 findings — explicit non-sensitive trace reason mapping in `WinDivertBoundary.cs:692` (`cs/cleartext-storage-of-sensitive-information` false positive) and `Assert.Contains("200", ...)` in `Sla01_LoopbackTrafficDeliveryTests.cs:593` (`cs/user-controlled-bypass`). Synchronized `docs/system_design.md` (12 projects, 6 verified Mermaid diagrams), `README.md`, `docs/adr/INDEX.md`, `docs/changelog/v3.7.3-drive-sync.md`, `docs/DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md`, and created the master end-to-end report [`docs/MAGEN-v3.7.3-COMPLETE-REMEDIATION-AND-CICD-JOURNEY-HE.md`](../MAGEN-v3.7.3-COMPLETE-REMEDIATION-AND-CICD-JOURNEY-HE.md).
