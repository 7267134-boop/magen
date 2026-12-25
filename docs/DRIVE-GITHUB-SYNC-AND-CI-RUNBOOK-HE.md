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

## 4. חוסם שחרור פתוח (`MED-24`)
- `artifacts/modesty-calibration-0-100.json` נשמר ללא חתימה מחדש מול `.sig`/`.sha256`.
- `Ed25519SignatureVerifier` נשמר במצב **Fail-Closed** מחמיר (`fail_on_unsigned_calibration: false` עם אזהרה ב-CI עד לחתימה מחדש אופליין עם המפתח הפרטי).
