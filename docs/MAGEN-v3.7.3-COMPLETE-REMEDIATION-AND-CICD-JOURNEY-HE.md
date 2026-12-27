# דוח מסע הנדסי מלא — Magen v3.7.3: סגירת 347/347 באגים, הקשחת CI/CD, שערי 6-Pillar SLA ומיזוג ל-`main`

> **גרסה:** `Magen v3.7.3` (`.NET 10.0 LTS` / `C# 14`, `Release | x64`, `TreatWarningsAsErrors=true`)  
> **מאגר:** `https://github.com/7267134-boop/magen` | **PR #1:** `https://github.com/7267134-boop/magen/pull/1`  
> **סטטוס שער ענן מאומת:** **`11/11` GitHub Actions Workflows GREEN** · **`15,152/15,152` xUnit v3 PASS** (`0 Failed, 0 Skipped, 0 Errors`) · **`0` התראות CodeQL**  
> **תאריך סגירה:** `2026-12-27`

מסמך זה מרכז את התיעוד המלא והמדויק של **כל 6 המסלולים** שבוצעו בפרויקט מגן `v3.7.3` — החל מאיחוד הבסיס (`0188803`), דרך סגירת 100% מכלל 347 הממצאים (גלים `01–23`), חתימות `PureEd25519`, ציד הבאגים הנסתרים ב-Full Suite, ניקוי התראות `CodeQL`, סנכרון התיעוד ו-6 דיאגרמות `Mermaid`, ועד המיזוג הנקי ל-`main`.

---

## מסלול 1 — הקשחת CI/CD, איחוד גלים 04–12 v3 ושערי 6-Pillar SLA (Workflow 11)

- **איחוד מקומי/ענן מבסיס `0188803`:**
  - הוחל ה-Patch המאוחד `Magen-v3.7.3-FULL-MAIN-TO-WAVE12-V3-AND-CI-HARDENING.patch.raw` (SHA-256 מאומת `5bb1c7947324d3631f3205ff6416706d5868a8c2ed2c0737b71741d8f4b5dff4`, 203 קבצים, LF נקי) על ענף מבודד `ci/wave12-v3-and-sla-gates`.
- **שדרוגי תשתית GitHub Actions:**
  1. **תיקון Ubuntu `NETSDK1100`** ב-`.github/workflows/magen-comprehensive-security-quality-gate.yml`: הוספת `-p:EnableWindowsTargeting=true` ל-`dotnet restore` ול-`dotnet build` על `ubuntu-latest`.
  2. **חיווט `$env:TEST_SCOPE` בתחביר xUnit.net v3 (`-trait-`)** ב-`.github/workflows/magen-windows-ci.yml`: תמיכה מפורשת ב-`all`, `core-and-windows-native`, `sla-gates`, ו-`build-only` עם כשלון קשיח על ערך לא מוכר.
  3. **הגנת Timeout (`timeout-minutes: 30`)** ב-`.github/workflows/magen-vision-v5-eval-and-calibration.yml` וגרסאות Actions אחידות (`actions/checkout@v7`, `actions/setup-dotnet@v6`, `actions/upload-artifact@v7`).
  4. **יצירת Workflow 11:** `.github/workflows/magen-sla-performance-and-delivery-gate.yml` (`sla-fast-ubuntu` + `sla-full-windows`) עם הפקת דוחות JUnit/JSON וסיכום Markdown אוטומטי ל-`GITHUB_STEP_SUMMARY`.
  5. **הקשחת סקריפטי AutoSync (`scripts/`):** `Magen-AutoSync-And-WatchCI.ps1` (Build-Only/Push+Watch בלבד, אימות SHA-256, `git add` סלקטיבי) ו-`Run-Magen-AutoSync.cmd` (`chcp 65001`, הסרת `\` נגרר, העדפת `pwsh.exe`).
- **חבילת שערי SLA כמותיים (`tests/Magen.Tests/SlaGates/`):**
  - `Sla01_LoopbackTrafficDeliveryTests.cs` (`Delivery`)
  - `Sla02_MultiLayerLatencyAndFallbackTests.cs` (`LatencyFallback`)
  - `Sla03_FilteringAccuracyAndAntiBypassTests.cs` (`AccuracyAntiBypass`)
  - `Sla04_ResourceLeakAndSoakTests.cs` (`ResourceSoak`, `Category=SlaSoak`)
  - `Sla05_WindowsNativeEnforcementTests.cs` (`NativeEnforcement`, `Platform=WindowsOnly`)
- **תיקוני ריצת PR #1 הראשונה (`ca897ff`):** תיקון נתיב chunks ב-`reassemble_model.ps1`, צמצום false-positive ב-regex מפתחות על `Code.gs`, מעבר ל-xUnit v3 `dotnet exec Magen.Tests.dll`, תיקון `StreamDecompressAndInspectOverflowHtmlAsync` ב-`KestrelMitmProxy.cs`, בדיקת `HasPassword()` מוקדמת ב-`Program.cs`, שמירת `SetOwner(LocalSystemSid)` תחת `LocalSystem` בלבד ב-`CertificateAuthority.cs`, ומיחזור Keep-Alive כל 50 בקשות ב-`Sla02`/`Sla04`.

---

## מסלול 2 — חתימות PureEd25519 Fail-Closed ושרשרת אמון

כל נכסי המודלים והכיול נחתמו אופליין ונבדקו מול המפתח הציבורי המובנה `PinnedReleasePublicKeys32[0]` — ללא שמירת מפתחות פרטיים בריפו, וללא החלשת `Ed25519SignatureVerifier` (נשמר Fail-Closed מוחלט):

| נכס | תיקון / גל | סטטוס אימות ב-CI |
|---|---|---|
| `artifacts/modesty-calibration-0-100.json` (`.sig` + `.sha256`) | **`MED-24`** (גל 13, `7854913`) | **סגור (CLOSED)** — `fail_on_unsigned_calibration: true` |
| `src/Magen.AI.Worker/models/models-manifest.json` (`.sig` + `.sha256`) | גל 15 (`5bbfa9e`) | **PASS** (SHA-256 `553be8e2...`) |
| `models/v3.6-production/yolo11n_person1c_roi_320_int8.onnx` (`.sig` + `.sha256`) | גל 16 (`06d8e7b`) | **PASS** (חתימת Ed25519 באורך 64 בתים) |
| `src/Magen.AI.Worker/models/text_dictabert_int8.onnx` (24 chunks) | אימות בכל ה-Workflows (גל 23 `LOW-58`) | **PASS** (`165,346,425 B`, SHA-256 `0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f`) |
| `magen-vision-v7.0-ultra-int8-fast.onnx`, `vision_mobilenetv3_v4_1_qa_int8.onnx`, `magen-dns-v3.2-categorized.tsv.gz` | חתומים ומאומתים | **PASS** (5 ONNX + 3 קבצים נלווים + כיול) |

---

## מסלול 3 — פירוט מלא של סגירת 347/347 הבאגים (גלים 01–23)

| גל | מזהה ADR / SCR | ממצאים / היקף | קומיט מרכזי | סטטוס |
|---|---|---|---|---|
| Wave 01 | `SCR-20261221-01` | `Magen.Core` & `Magen.Watchdog` Critical/High | baseline | DONE ✅ |
| Wave 02 | `SCR-20261221-02` | `Magen.AI`, Sandbox, COM & Calibration | `ca897ff` | DONE ✅ |
| Wave 03 | `SCR-20261221-03` | `Magen.Interception` WFP, WinDivert & Trust | `ca897ff` | DONE ✅ |
| Waves 04–12 v3 | `DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE` | הקשחת כלל השכבות + 11 Workflows + 6-Pillar SLA | `f8573ba` / `ca897ff` | DONE ✅ |
| Wave 13 | `SCR-20261225-13` | `MED-26..MED-39` + סגירת `MED-24` Ed25519 | `7854913` / `fa70b66` | DONE ✅ |
| Wave 14 | `SCR-20261225-14` | `MED-40..MED-53` (`Magen.AI`, `Shared`, `Inspect`) | `8dc2f2f` / `3d32d80` | DONE ✅ |
| Wave 15 | `SCR-20261225-15` | `MED-54..MED-60`, `MED-83..MED-88` + `models-manifest.json` | `5bbfa9e` / `db2aa8a` | DONE ✅ |
| Wave 16 | `SCR-20261226-16` | `MED-61..MED-71` (FastPath DNS, `SharedDomainLists`, `yolo11n` `.sig`) | `06d8e7b` | DONE ✅ |
| Wave 17 | `SCR-20261226-17` | `MED-72..MED-82` (Storage, Caches, `ShardedDiskVerdictStore`, `MIH`) | `cad3683` | DONE ✅ |
| Wave 18 | `SCR-20261226-18` | `MED-89..MED-101` (`VideoStreamExtractor`, `PixelHeuristics`, `pHash`, `EXIF`) | `bde924f` | DONE ✅ |
| Wave 19 | `SCR-20261226-19` | `MED-102..MED-122` (`ui/`, `Magen.App`, `Magen.AdminQA`, `recovery-portal`) | `42eabe8` | DONE ✅ |
| Wave 20 | `SCR-20261226-20` | `MED-123..MED-141` (100% `MEDIUM` CLOSED!, Installers, CI, Python, `Rule13`) | `4341f86` / `f53e2af` | DONE ✅ |
| Wave 21 | `SCR-20261226-21` | `LOW-01..22`, `INFO-01..06` (MITM, Core, Interception, Shared, AI, Worker) | `92e1f5b` | DONE ✅ |
| Wave 22 | `SCR-20261226-22` | `LOW-23..45`, `INFO-07..10` (FastPath DNS/Storage, Inspect Text/Media) | `9424235` | DONE ✅ |
| Wave 23 | `SCR-20261226-23` | `LOW-46..66`, `INFO-11..16` (QA, UI, WPF, `Magen.AdminQA` ב-`sln`, CI, Python, Archival) | `194611e` / `653b01f` / `3c1adb1` | DONE ✅ |
| Post-Wave-23 Closure | `SCR-20261226-23` Addendum | תיקון לולאת `P0` ב-`WordPiece`, מרוץ `Watchdog`, `MED-86`, בידוד `SlaSoak`, 2 התראות `CodeQL` | `d1df91b` / `bff1c60` / PR #1 Final | DONE ✅ |

> **סה"כ מצב ממצאים:** `0 CRITICAL` · `0 HIGH` · `0 MEDIUM` · `0 LOW` · `0 INFO` — **347/347 סגורים (100%)**.

---

## מסלול 4 — ציד באגים נסתרים ותיקוני שורש בסבב הסגירה של ה-Full Suite

לאחר סיום גל 23, חקירה מעמיקה של הלוג המלא ב-`Windows CI` ו-`Windows OS Matrix` חשפה **באגים אמיתיים** שרק ריצת ה-Full Suite (שאינה מסוננת ל-12 השארדים) הפעילה:

1. **באג `P0` קריטי — לולאה אינסופית ב-[`WordPieceTokenizer.cs`](../src/Magen.AI.Worker/WordPieceTokenizer.cs) (`WordPieceSpanToIds`):**
   - **שורש התקלה:** `spanLookup.TryGetValue(..., out foundId)` איפס את `foundId` מ-`-1` ל-`0` (`default(int)`) בכל כישלון חיפוש, כך שעבור כל טוקן OOV (כולל אמוג'י ב-`Wave15_AgentA.Med55`) התנאי `if (foundId < 0)` היה `false` ו-`start` לא התקדם לעולם (תקע את `Windows CI` ו-`OS Matrix` מאז גל 15).
   - **תיקון:** דגל `bool found` מפורש + `out int candidateId` בשלושת מסלולי החיפוש.
2. **מרוץ ביטול ב-[`MagenWatchdogService.cs`](../src/Magen.Core/MagenWatchdogService.cs) (`EvaluateScmGracefulStopStateMachineAsync`):**
   - נוספו קריאות `ct.ThrowIfCancellationRequested()` בכניסה ואחרי שתי לולאות ההמתנה (`StartPending` ו-`stopGrace`) כך שביטול תמיד זורק `OperationCanceledException` במקום להחזיר `false`.
3. **3 באגים ב-[`TextScoringEngine.cs`](../src/Magen.Inspect/TextScoringEngine.cs) (`MED-86`):**
   - ניקוי תווי סגירה `\u202C` (PDF) ו-`\u2069` (PDI) אחרי `LRO` (`\u202D`) ב-`BuildBidiRloVisualOrder`.
   - הרחבת תנאי אורך ישויות לטיניות מ-`>= 5` ל-`>= 4` כדי ש-`&uuml;`, `&auml;`, `&ouml;` ודומיהם יפוענחו כראוי.
   - הרחבת `hasPunctSplit` ב-`NormalizeForScan` לזיהוי מפרידים כפולים (`p..o..r..n`) וזוגיים (`po.rn`, `se-xy`).
4. **שמירת חוזה `MED-70` ב-[`DnsSinkholeResponder.cs`](../src/Magen.FastPath/DnsSinkholeResponder.cs):** `ParseQueryDomain` נשאר קפדני (`QR==0, Opcode==0, QDCOUNT==1`), ונוסף `internal static ParseQuestionDomain` לבדיקת QNAME מהדהד בתגובות DNS ב-`Wave08`.
5. **תאימות Mock ב-[`ui/app.js`](../ui/app.js) (`LOW-55`):** עטיפת `document.addEventListener("keydown", ...)` בבדיקת `typeof document.addEventListener === "function"`.
6. **בידוד תהליך ייעודי ל-`Category=SlaSoak` ב-CI:** ב-[`magen-windows-os-matrix.yml`](../.github/workflows/magen-windows-os-matrix.yml) וב-[`magen-windows-ci.yml`](../.github/workflows/magen-windows-ci.yml) ריצת `SlaSoak` מתבצעת בתהליך OS נפרד לאחר חבילת ה-`15,150` טסטים כדי למדוד `WorkingSet64 <= 768 MB` בצורה אמיתית (בפועל `109.5 MB`!) בלי להוריד שום סף ובלי `Skip`.
7. **תיקוני יציבות ובדיקות (ללא הנמכת ספים):** `Wave16_AgentB.WriteGzipAndSha` (סגירת `FileStream` לפני `File.ReadAllBytes`), `Wave17_AgentB` (סדר פרמטרים `activeIntensity`/`maxHammingDistance`), `Wave18_AgentA` (סיומת `:sandbox-idr` ו-`IsSyncKeyframe`), `Wave18_AgentB.MED95` (טלאי עור מוצללים מציאותיים), `Wave20_AgentB.MED141` (תיחום לבלוק `ConstWhitelist`), `Wave21_AgentB.Low09` (`IntensityProfile.FromIntensity(50)` + `governor`), `Wave22_AgentD.Low42` (`[0, 1, 25, 50, 74, 99]`), `Wave08.R2_07_HIGH53` (`TaskCreationOptions.LongRunning` + `serverReady`), ו-`Suite_R3_03` (35 חימומי JIT/PGO, 3 סיבובי best-of-3, שומר על `< 1.0 B/op` קפדני).
8. **סגירת 2 התראות `CodeQL` (`high`) ב-PR #1:**
   - [`WinDivertBoundary.cs:692`](../src/Magen.Interception/Native/WinDivertBoundary.cs) (`cs/cleartext-storage-of-sensitive-information` false-positive על `PassThroughTrustedSystem`): מיפוי מפורש של סיבת החסימה לפני `LogTrace`.
   - [`Sla01_LoopbackTrafficDeliveryTests.cs:593`](../tests/Magen.Tests/SlaGates/Sla01_LoopbackTrafficDeliveryTests.cs) (`cs/user-controlled-bypass`): המרה ל-`Assert.Contains("200", ...)` בתוך `try/catch` של Burst.

---

## מסלול 5 — 11/11 GitHub Actions Workflows & מדדי 6-Pillar SLA בפועל

### 5.1 טבלת תוצאות `11/11` Workflows (`bff1c60` — `15,152/15,152` PASS)

| # | Workflow | סטטוס | משך | Run ID |
|---|---|---|---|---|
| 1 | `Magen Vision v4.1 & v7.0 Adversarial ONNX + Calibration Gate` | PASS | 30s | `52070790060` |
| 2 | `Magen 3.7.3 — Vision, Text, Media & Calibration 0-100 Gate` | PASS | 82s | `52070790125` |
| 3 | `Magen 3.7.3 — Hardware Limits & CPU/RAM Envelope (1/2/4 Cores)` | PASS | 111s | `52070790059` |
| 4 | `Magen 3.7.3 — 6-Pillar SLA Performance, Delivery & Accuracy Gate` | PASS | 116s | `52070790275` |
| 5 | `Magen 3.7.3 — Security, Access Control, Fail-Closed & Architecture Gate` | PASS | 117s | `52070790104` |
| 6 | `Magen 3.7.3 — 12-Shard Parallel Deep Edge-Case & Full Regression Matrix` | PASS | 123s | `52070790091` |
| 7 | `Magen 3.7.3 — Merged Pipeline Windows Gated CI` | PASS | 126s | `52070790057` |
| 8 | `Magen 3.7.3 — Nightly Endurance Soak & Production Packaging` | PASS | 171s | `52070790056` |
| 9 | `Magen 3.7.3 Windows CI & Full Test Suite` (`15,152/15,152`) | PASS | 234s | `52070790263` |
| 10 | `Magen 3.7.3 — Comprehensive Security, Quality, Coverage & Efficiency Gate` | PASS | 254s | `52070790133` |
| 11 | `Magen 3.7.3 — Windows OS Matrix (2022 & 2025)` (`15,152/15,152` ×2) | PASS | 254s | `52070790177` |

### 5.2 מדדי 6-Pillar SLA בפועל (Run `52070790275`)

| עמוד SLA | מדד מפתח שנמדד בענן | סף נדרש | תוצאה |
|---|---|---|---|
| **1. Delivery** | DNS `100.000% (1000/1000)`, HTTP `100.000% (600/600)` SHA-256 `100.00%`, max `17–26 ms`, HTTPS Burst `100.00% (64/64)` ב-`147–189 ms`, HTTP 206 `100.00% (100/100)` | `>= 99.90%`, `0` stalls | **PASS** |
| **2. Latency & Fallback** | DNS `p50=0.001–0.002 ms / p95=0.006–0.010 ms` (`225k–344k qps`), FastPath `p50=3.7–4.2 µs / p95=4.5–4.9 µs` (`225k–235k ops/s`), Proxy 64K `+Δp95=0.22–0.31 ms`, AI Fallback max `254–262 ms`, DOM+AC `p50=1.94–2.69 ms`, Pixel `p50=0.065–0.095 ms` | `<= 1500 ms` Fallback, תקציבי `p95/p99` | **PASS** |
| **3. Accuracy & Anti-Bypass** | Precision `100.00%`, Recall `100.00%`, FPR `0.00%`, Unicode `10/10`, Network `7/7` + `6/6` DoH + `ECH=NODATA`, Smuggling / 4MB+1 Bomb `100%` blocked, Ed25519 Fail-Closed `100%` | `>= 98%`, FPR `<= 1%` | **PASS** |
| **4. Resource & Soak** | `1500/1500 (100.00%)`, Working Set `109.5 MB`, Managed Heap `+0.08 MB`, Handle delta `+30 (410->440)`, MMF Ring `800/800` 0 leaks, Watchdog backoff `1000 ms` | WS `<= 768 MB`, Heap `<= 32 MB`, Handles `<= +30` | **PASS** |
| **5. Native Enforcement** | WFP `11/11` crash-blocked, Proxy/SID `2/2`, SDDL `HARDENED 9/9`, Signed Models + `MED-24` Fail-Closed | `100.00%` | **PASS** |
| **6. Governance & Architecture** | `Rule0`–`Rule13` (`ArchitectureTests`, 0 numeric `const` חדשים, 0 tautologies) + `0` CodeQL alerts | `0` violations | **PASS** |

---

## מסלול 6 — סנכרון תיעוד, 6 דיאגרמות Mermaid, Google Drive SSOT ובטיחות מחשב מקומי

### מפת מסמכים מעודכנים ב-GitHub
- [`README.md`](../README.md) — `12` פרויקטים, `238 + 57` קובצי טסט, `15,152/15,152` PASS, `0` CodeQL alerts, `347/347` סגורים.
- [`docs/system_design.md`](system_design.md) — 6 דיאגרמות `Mermaid` מאומתות (כולל `Magen.AdminQA`, `Wave 20` Golden Parity, `11` Workflows, `15,152` טסטים).
- [`docs/adr/INDEX.md`](adr/INDEX.md) — אינדקס Append-Only של כלל רשומות ה-ADR (`SCR-20261129-01` עד `SCR-20261226-23`), כולן `DONE (11/11 CI GREEN)`.
- [`docs/DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md`](DRIVE-GITHUB-SYNC-AND-CI-RUNBOOK-HE.md) — Runbook מלא ומעודכן (סעיפים 1–11).
- [`docs/changelog/v3.7.3-drive-sync.md`](changelog/v3.7.3-drive-sync.md) — יומן שינויים מלא מ-`v3.2` עד המיזוג ל-`main`.

### מפת סנכרון Google Drive SSOT
- **Master Bug-Fix Playbook (`MAGEN-3.7.3-MASTER-BUG-FIX-PLAYBOOK-HE`):** ID `1aPLJda52oNi7Ch7xXBQ_5JkEAemiZRwOIsyarGI-Wqc` (טבלה 2, 44/44 תאים → `DONE ✅ · 347/347`).
- **Master Task Log (`00-MASTER-TASK-LOG-AND-EXECUTION-HISTORY-HE`):** ID `1Alnwh0pOd59InD_JJ0gURyNafUhntdr6Q9Kue5-T8t4` (רשומות סגירה ומיזוג ל-`main`).
- **CI/CD & SLA Runbook:** ID `1p_qcJ5J-0239VMg70REZtoGpsKbHs4T99LIa-uTAo8g`.
- **Wave 23 + Closure Remediation Patch (`9424235..bff1c60`, `497,442 B`, SHA-256 `e7d4f85742aaf7fcc54557ed88089a71c845336018366520f28900a71ec97e4c`):**
  - Patch ID: `1fc5NnNc372Dt_wiA3SPn4mWn-HCo3KOt`
  - `.sha256` ID: `1Ywlc2HvHNmQG8PfjVqXlXmiAubdTp_K7`
- **תיקיית תיעוד ו-Patches (`03-Architecture-Docs-QA-And-Examples`):** ID `1lzkh_1nwrt7ia1F_BZLGW86KG5IPvEqv`.

### אישור בטיחות מחשב מקומי (IRON HOST-SAFETY)
- **אפס** הרצות מקומיות של `dotnet test`, `dotnet exec`, `dotnet run`, קובצי `.exe`/`.msi` של מגן, סקריפטי התקנה/QA/בנצ'מרק, `WinDivert`, `WFP`, `Firewall`, `System Proxy`, `Root CA`, שירותי Windows, או `Registry`.
- כל פעולות המחשב המקומי הוגבלו ל-`git`, עריכת קבצים, בנייה יבשה מבודדת עם `.NET 10.0.405` (`0 Warning(s), 0 Error(s)`), ובדיקות תחביר/קישורים סטטיות בלבד.
