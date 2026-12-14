# נוהל סנכרון Single Source of Truth (GitHub <-> Drive) ו-7 GitHub Actions Workflows — Magen v3.7.3

## 1. מקור אמת יחיד (SSOT)
- **GitHub `main` (`7267134-boop/magen`):** מקור האמת היחיד לקוד, בדיקות ו-CI (`3ab1900`, 469 קבצים, 8,379 טסטים).
- **אופציית סנכרון מועדפת (Option A):** `Run-Magen-AutoSync.cmd` -> `Magen-AutoSync-And-WatchCI.ps1` המחילה `.patch` נקי מתיקייה `03`, מריצה `git apply --check`, דוחפת ל-`main` ומנטרת CI.
- **הפרדת עבודה מקבילית:** פאץ' Vision AI (`SCR-20261214-16`) מבודד ל-`src/Magen.AI.Worker/` ו-`Wave34/37-40`; פאץ' השכבה האלגוריתמית (`SCR-20261214-17`) מבודד ל-`Magen.FastPath`, `Magen.Inspect`, `Magen.Shared`, `Magen.AI`, `docs/` ו-`Wave41`.

## 2. 7 GitHub Actions Workflows פעילים
1. `magen-windows-ci.yml` — בנייה (`Release|x64`, `TreatWarningsAsErrors`), הרצת כל xUnit, 20/20 Publish Staging ובניית Inno Setup.
2. `magen-windows-os-matrix.yml` — מטריצת `windows-2022` ו-`windows-2025`.
3. `magen-hardware-limits-benchmark.yml` — בדיקות קצה CPU/RAM ב-1, 2 ו-4 ליבות.
4. `magen-vision-text-media-gate.yml` — שער איכות ראייה, טקסט, מדיה וכיול 0–100.
5. `magen-security-access-control-gate.yml` — שער אבטחה, Fail-Closed וארכיטקטורה.
6. `magen-nightly-soak-and-packaging.yml` — בדיקות עומס Soak ליליות ואריזה.
7. `magen-vision-v5-eval-and-calibration.yml` — שער כיול ONNX אדברסריאלי.
