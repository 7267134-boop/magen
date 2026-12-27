# נוהל סנכרון Single Source of Truth (GitHub <-> Drive), 11 GitHub Actions Workflows ושערי 6-Pillar SLA — Magen v3.7.3

## 1. מקור אמת יחיד (SSOT) ובטיחות מחשב מקומי
- **GitHub (`7267134-boop/magen`):** מקור האמת היחיד לקוד, בדיקות ו-CI. עבודת איחוד מתבצעת על ענפי CI/PR מבודדים (למשל `ci/wave12-v3-and-sla-gates`) ולא ישירות על `main`.
- **כלל ברזל מקומי (Dry-Run & Build-Only בלבד):** כל הרצת טסטים, סימולציות או בינאריים מתבצעת אך ורק ב-GitHub Actions בענן.
- **סקריפטי AutoSync מוקשחים (`scripts/`):**
  - `scripts/Run-Magen-AutoSync.cmd` — מקודד UTF-8 (`chcp 65001`), מסיר `\` נגרר מ-`%~dp0`, מעדיף `pwsh.exe` עם Fallback ל-`powershell.exe`, ומחזיר `exit /b %EXIT_CODE%`.
  - `scripts/Magen-AutoSync-And-WatchCI.ps1` — תומך ב-`*.patch` ו-`*.patch.raw`, מאמת SHA-256 חובה, מפעיל `git -c core.autocrlf=false -c core.longpaths=true apply --check --whitespace=error`, מוסיף קבצים במפורש מ-`git apply --numstat` (ללא `git add -A`), פותח ענף `ci/consolidate-*` ו-PR, מאמת Build-Only/AST, ומנטר את כל ריצות ה-Workflows של ה-`head_sha`.

## 2. 11 GitHub Actions Workflows פעילים
1. `magen-windows-ci.yml` — בנייה (`Release|x64`, `TreatWarningsAsErrors`), חיבור מלא של `$env:TEST_SCOPE` (`all`, `core-and-windows-native`, `sla-gates`, `build-only`), איחוד DictaBERT v2 INT8 ONNX (`0eeb9069...`), Publish Staging, מתקיני Inno Setup (שער חתימה `HIGH-91`), ובדיקת Smoke חיה.
2. `magen-comprehensive-security-quality-gate.yml` — 5 Jobs: אבטחה סטטית (`EnableWindowsTargeting=true` על Ubuntu), שלמות כיול (`MED-24` Fail-Closed), רגרסיית גלים 04/10/11/12/CrossWave + 3x Flake Guard, יעילות/תקרת 4 MB, ודוח סיכום.
3. `magen-sla-performance-and-delivery-gate.yml` *(חדש — Workflow 11)* — שערי 6-Pillar SLA כמותיים (`sla-fast-ubuntu` ו-`sla-full-windows`) עם הפקת `sla-*-report.json` ו-Summary Markdown.
4. `magen-windows-os-matrix.yml` — מטריצת `windows-2022` ו-`windows-2025` (push, PR, ו-schedule) עם אימות SHA-256 של DictaBERT ואכיפת `total > 0`.
5. `magen-parallel-edge-matrix.yml` — 12 Shards מקביליים לכיסוי עומק ו-3x Soak.
6. `magen-merged-pipeline-windows-gate.yml` — אימות ONNX חתומים, חוקי ארכיטקטורה ו-SCR-16/17.
7. `magen-hardware-limits-benchmark.yml` — בדיקות קצה CPU/RAM ב-1, 2 ו-4 ליבות (`windows-2022/2025`).
8. `magen-vision-text-media-gate.yml` — שער איכות ראייה, טקסט, מדיה וכיול 0–100.
9. `magen-security-access-control-gate.yml` — שער אבטחה, בקרת גישה, Fail-Closed וארכיטקטורה.
10. `magen-nightly-soak-and-packaging.yml` — בדיקות עומס Soak ליליות (3x) ואריזה.
11. `magen-vision-v5-eval-and-calibration.yml` — שער כיול ONNX אדברסריאלי (`timeout-minutes: 30`).

## 3. חבילת שערי SLA (`tests/Magen.Tests/SlaGates/`)
- `Sla01_LoopbackTrafficDeliveryTests.cs` (`Delivery`) — Loopback HTTP/HTTPS delivery `>= 99.90%`, burst CONNECT `>= 99.5%`, HTTP 206 Range 100% SHA-256, DNS `>= 99.95%`, ו-0 תקיעות.
- `Sla02_MultiLayerLatencyAndFallbackTests.cs` (`LatencyFallback`) — `p50/p95/p99` לכל שכבות FastPath/DNS/DOM/Media, `+Δ` תקורת Proxy, ו-AI Worker Fallback `<= 1,500 ms`.
- `Sla03_FilteringAccuracyAndAntiBypassTests.cs` (`AccuracyAntiBypass`) — Golden Corpus (Precision/Recall/FPR), עקיפות Unicode/Punycode/DoH/ECH/Smuggling/4MB Bomb, ושער Ed25519 Fail-Closed.
- `Sla04_ResourceLeakAndSoakTests.cs` (`ResourceSoak`, `Category=SlaSoak`) — עומס Loopback + MMF Ring + התאוששות Watchdog.
- `Sla05_WindowsNativeEnforcementTests.cs` (`NativeEnforcement`, `Platform=WindowsOnly`) — חוזי WFP, SystemProxy/Entra ID SID, ServiceSecurity SDDL, WinDivert Filter, ואימות מודלים חתומים.

## 4. סגירת `MED-24` (חתימת Release Ed25519)
- הקובץ `artifacts/modesty-calibration-0-100.json` נחתם מחדש ב-PureEd25519 עם המפתח התואם ל-`PinnedReleasePublicKeys32[0]`, ועדכנו `.sig` ו-`.sha256` (`33d0e071...`).
- שער `calibration-integrity-gate` ב-`magen-comprehensive-security-quality-gate.yml` הוקשח ל-`fail_on_unsigned_calibration: true` ללא מעקפים.

## 5. תיקוני איחוד ו-CI לאחר ריצת PR #1
- תוקן נתיב ה-Chunks של DictaBERT ב-`src/Magen.AI.Worker/models/reassemble_model.ps1` (`..\..\..\models-chunks\dictabert`).
- `magen-comprehensive-security-quality-gate.yml`: הודק Regex של Private Key Material (מניעת False Positive על בונה PEM ב-`Code.gs`), הוסף שלב Reassemble ואימות SHA-256 של `text_dictabert_int8.onnx`, והומר מ-VSTest `dotnet test --filter` ל-xUnit v3 `dotnet exec Magen.Tests.dll` (תואם `global.json` MTP).
- `src/Magen.Inspect/MitmProxy/KestrelMitmProxy.cs`: כשקובץ HTML דחוס נכנס ל-`MaxHtmlBufferBytes` אך התוכן הפרוש חורג מהתקרה (וללא `useDomFilter`), מתבצע מעבר נקי ל-`StreamDecompressAndInspectOverflowHtmlAsync` (תקרת פצצת דחיסה 32 MB נשארת פעילה).
- `src/Magen.Core/Program.cs`: בדיקת `store.HasPassword()` ב-`SeedInstallCredentialsFromStdinAsync` הוזזה לפני ולידציית האימייל/עוצמה כדי לחסום דריסה גם עם אימייל לא תקין (קוד יציאה `1`).
- `src/Magen.Inspect/MitmProxy/CertificateAuthority.cs`: `SetOwner(LocalSystemSid)` מופעל רק תחת `LocalSystem` למניעת `InvalidOperationException` תחת Admin שאינו `SYSTEM`, ונוסף ניקוי/Dispose בטוח בכישלון `EnsureRootCa`.
- `Sla02`/`Sla04`: מיחזור חיבור Keep-Alive כל 50 בקשות מתחת לתקרת ה-100 של הפרוקסי, ובידוד `SlaGatesSequential` + Warmup במקביליות זהה (20) ו-3 דגימות Handle לאחר GC (ללא הנמכת ספי SLA).
- עודכנו טסטים ישנים שנכתבו לפני גלים 05/06/08/12 (`CrossWave_01`, `Wave01_RedTeam`, `Suite_R1_01`, `Wave2A`, `Wave24`, `Suite_R1_03`, `Suite_R1_04`, `Wave3HotfixRegressionTests.W3_Med01`).

## 6. גל 13 (`SCR-20261225-13`, `MED-26..MED-39`)
- בוצע תיקון מלא של 14 ממצאי `MEDIUM` ב-`Magen.Interception` ו-`Magen.Shared` (WFP, SystemProxy, WinDivert/NAT, ProcessAuthenticator/Correlation) בצירוף 4 חבילות בדיקה חדשות תחת `tests/Magen.Tests/Wave13/`.
- אומת **11/11 GitHub Actions Workflows GREEN** בקומיט `fa70b66d2bb876b2285c102892ac6ed971969a60` (כולל `MED-24` Ed25519 Re-Sign ו-`fail_on_unsigned_calibration: true`).

## 7. גל 14 (`SCR-20261225-14`, `MED-40..MED-53`)
- בוצע תיקון מלא של 14 ממצאי `MEDIUM` ב-`Magen.AI`, `Magen.Shared` ו-`Magen.Inspect` (`MmfRingBufferChannel`, `SandboxLauncher`, `AdmissionControl`, `MultimodalRouter`, `HalachicModestyProfile`, `UnifiedPolicySnapshot`, `Constants`, `DnsCategory`, `PipelinePriorFusion`, `Pipeline.Runner`, `PixelHeuristicsEngine`) בצירוף 4 חבילות בדיקה חדשות תחת `tests/Magen.Tests/Wave14/`.
- פירוט מלא: `docs/adr/SCR-20261225-14-Wave14-SharedMmfAdmissionAndFusionMedium.md`.
- אומת **11/11 GitHub Actions Workflows GREEN** בקומיט `3d32d808c4da84a01ddbbb93b047e0ba7e5f6832`.

## 8. גל 15 (`SCR-20261225-15`, `MED-54..MED-60, MED-83..MED-88`)
- בוצע תיקון מלא של 13 ממצאי `MEDIUM` ב-`Magen.AI.Worker`, `Magen.Inspect` ו-`Magen.Shared`, כולל חתימה מחדש ב-Ed25519 על `src/Magen.AI.Worker/models/models-manifest.json` (SHA-256 `553be8e2...`, המפתח נמחק ונמחק-אפסים מיד), תיקון 2-pass `BuildDepunctuatedSpan` (`db2aa8a`), ו-4 חבילות בדיקה חדשות תחת `tests/Magen.Tests/Wave15/`.
- פירוט מלא: `docs/adr/SCR-20261225-15-Wave15-WorkerInspectTextDomMedium.md`.

## 9. גל 16 (`SCR-20261226-16`, `MED-61..MED-71`), חתימת `yolo11n` וסנכרון תיעוד/דיאגרמות
- בוצע תיקון מלא של 11 ממצאי `MEDIUM` בשכבת DNS (`Magen.FastPath` + `Magen.Shared.SharedDomainLists` + `KestrelMitmProxy.IsBlockedDohHost`): גבולות `rdLen`/כותרת 12B ב-`ReadCompressedWireName`, מאזיני IPv6 `[::1]` UDP ו-IPv4/IPv6 TCP + fallback ל-TCP ב-`TC=1`, דחיית `QR!=0`/`Opcode!=0` ואימות `QDCOUNT==1`/`QTYPE`/`QCLASS`, החלפה אטומית מבוססת `.tmp`/`.bak` ב-`DnsSourceFetcher`, דרישת `.sig` ל-seed candidates, הסרת `*.` וסינון IP/`localhost*`, איחוד DoH ו-`MultiTenantCloudSuffixes`, פינוי `VerdictCache` ב-`RecordLearnedVerdict`, Fail-Closed ב-`DomainVerdictEngine.Normalize`, והגנת `Block` חי + חיבור `PolicyChanged` ב-`DnsFeedbackCache`.
- נסגר באג ייצור נסתר: `models/v3.6-production/yolo11n_person1c_roi_320_int8.onnx` נחתם מחדש ב-Ed25519 (`.sig` באורך 64 בתים מול `PinnedReleasePublicKeys32[0]`, מפתח ה-scratch אופס ונמחק מיד).
- רועננו כל 6 דיאגרמות Mermaid ב-`docs/system_design.md`, `README.md`, ונוסף `docs/adr/INDEX.md`.
- פירוט מלא: `docs/adr/SCR-20261226-16-Wave16-FastPathDnsMedium.md`.

## 10. גל 17 (`SCR-20261226-17`, `MED-72..MED-82`)
- בוצע תיקון מלא של 11 ממצאי `MEDIUM` בשכבת האחסון והמטמונים ב-`Magen.FastPath` (`ShardedDiskVerdictStore`, `CacheKeyHierarchy`, `PerceptualHashIndex`, `UnifiedFastAccessGate`, `UrlPrefixRuleStore`, `BloomFilter`, `VerdictCache`, `DynamicListStore`, `DictionaryIngestion`, `StaticListLoader`), בצירוף 4 חבילות בדיקה חדשות תחת `tests/Magen.Tests/Wave17/`.
- פירוט מלא: `docs/adr/SCR-20261226-17-Wave17-FastPathStorageAndCachesMedium.md`.

### גל 18 (`SCR-20261226-18`, `MED-89..MED-101`)
- תוקנו 13 באגי MEDIUM ב-`Magen.Inspect` (`VideoStreamExtractor`, `PixelHeuristicsEngine`, `ImagePhashChannel`, `FastVideoFrameScanner`) + 4 קובצי טסט תחת `tests/Magen.Tests/Wave18/`.
- פירוט מלא: `docs/adr/SCR-20261226-18-Wave18-InspectMediaAndVideoMedium.md`.

### גל 19 (`SCR-20261226-19`, `MED-102..MED-122`)
- תוקנו 21 באגי MEDIUM ב-`recovery-portal/`, `qa-admin-kit/`, `src/Magen.App/`, `ui/`, ו-`tools/Magen.AdminQA/` + 4 קובצי טסט תחת `tests/Magen.Tests/Wave19/` + יישור טסט `VerdictCache_BuildKey` ל-`MED-79`.
- פירוט מלא: `docs/adr/SCR-20261226-19-Wave19-UiWpfQaAndRecoveryPortalMedium.md`.

### גל 20 (`SCR-20261226-20`, `MED-123..MED-141` — סגירת 100% מכלל באגי MEDIUM!)
- תוקנו 19 באגי MEDIUM אחרונים במתקינים, CI, `global.json`, `ModestyCalibrationTable` (7 דרגות קנוניות + `NaN -> 50.0`), `ArchitectureTests` (`Rule5` + `Rule13` anti-tautology), כלי Python/QA, `magen_annotator` Undo, ו-`golden_parity` + בדיקות C# ו-pytest.
- פירוט מלא: `docs/adr/SCR-20261226-20-Wave20-InstallersCiPythonAndArchGateMedium.md`.

### גלים 21–22 (`SCR-20261226-21`, `SCR-20261226-22`)
- **גל 21 (`92e1f5b`):** תוקנו 28 פריטי `LOW-01..22` ו-`INFO-01..06` ב-MITM Proxy, Core, Interception, Shared, AI ו-Worker + הסרת נתיבי Holdout קשיחים ב-`magen_1060_qa_v7_live.py`.
- **גל 22 (`9424235`):** תוקנו 27 פריטי `LOW-23..45` ו-`INFO-07..10` ב-`Magen.FastPath` (DNS + Storage/Caches) וב-`Magen.Inspect` (Text/DOM/Video/Pixel/VisionRules). שער **6-Pillar SLA** עבר בירוק מלא (`52011656080`).

### גל 23 (`SCR-20261226-23`, `LOW-46..66`, `INFO-11..16` — סגירת **347/347**!)
- תוקנו 27 פריטי `LOW`/`INFO` האחרונים ב-`qa-admin-kit`, `recovery-portal`, `src/Magen.App`, `tools/Magen.AdminQA` (צורף ל-`src/Magen.sln`), `ui/`, 4 Workflows (DictaBERT 24/24 + SHA-256 + Python pinned deps), סקריפטי תשתית/התקנה, `app.manifest` (`3.7.3.0`), `Wave25/35/38`, 5 סקריפטי אימון Python (ללא `os._exit`), אשכולות `O(N)` pHash pigeonhole ב-`dataset_store_v4_2.py`, ותיעוד ארכיוני/פעיל של מנועי v3.4/v3.5 ו-Node.js 24.
- יושרו טסטי `LOW-11`/`LOW-13` (`M07_108`, `ADV_PR_018`, `M02_044`, `M02_067`, `M08-046/048`) והוסר `VisionRulesEngine.cs` המיושן מ-`ConstWhitelist` (`Rule5`).
- פירוט מלא: `docs/adr/SCR-20261226-23-wave23-final-low-info-and-release-gate.md`.

## 11. סגירה סופית, 11/11 CI GREEN, 0 התראות CodeQL ומיזוג ל-`main`
- **אימות ענן סופי (`bff1c60`):** `11/11` GitHub Actions Workflows עברו **100% ירוק (`success`)**, כולל `15,152/15,152` טסטי xUnit v3 (`0 Failed, 0 Skipped, 0 Errors`) בכל סביבות Windows (`windows-latest`, `windows-2022`, `windows-2025`).
- **תיקוני שורש בסבב הסגירה:** תוקנה לולאת `P0` אינסופית ב-`WordPieceTokenizer.WordPieceSpanToIds` (`out foundId` אופס ל-`0` ב-OOV), מרוץ ביטול ב-`MagenWatchdogService.EvaluateScmGracefulStopStateMachineAsync`, 3 באגי `TextScoringEngine` (`MED-86`), `DnsSinkholeResponder.ParseQuestionDomain`, Guard ב-`ui/app.js`, בידוד תהליך ייעודי ל-`Category=SlaSoak` ב-`OS Matrix` וב-`Windows CI` (ללא הורדת סף `768 MB`), ותיקוני יציבות ב-`Wave08/16/17/18/20/21/22` ו-`R3_03`.
- **ניקוי CodeQL:** נסגרו 2 התראות High ב-PR #1 (`WinDivertBoundary.cs:692` ו-`Sla01_LoopbackTrafficDeliveryTests.cs:593`) — `0` התראות פתוחות לפני המיזוג ל-`main`.
- **Google Drive SSOT:**
  - `Magen-v3.7.3-Wave23-Remediation.patch` (`497,442 B`, SHA-256 `e7d4f85742aaf7fcc54557ed88089a71c845336018366520f28900a71ec97e4c`) — ID `1fc5NnNc372Dt_wiA3SPn4mWn-HCo3KOt`
  - `.sha256` — ID `1Ywlc2HvHNmQG8PfjVqXlXmiAubdTp_K7`
  - `MAGEN-3.7.3-MASTER-BUG-FIX-PLAYBOOK-HE` (`1aPLJda52oNi7Ch7xXBQ_5JkEAemiZRwOIsyarGI-Wqc`) — 44/44 תאים עודכנו ל-`DONE ✅` (`347/347`).
  - `00-MASTER-TASK-LOG-AND-EXECUTION-HISTORY-HE` (`1Alnwh0pOd59InD_JJ0gURyNafUhntdr6Q9Kue5-T8t4`) — רשומת סגירה סופית נוספה.
- **דוח מסע מלא בעברית (כל 6 המסלולים):** [`docs/MAGEN-v3.7.3-COMPLETE-REMEDIATION-AND-CICD-JOURNEY-HE.md`](MAGEN-v3.7.3-COMPLETE-REMEDIATION-AND-CICD-JOURNEY-HE.md).
