# פסק מועצת השבת הרשמי — `SCR-20261129-01`

**פרויקט:** `Magen-3.2-Unified-Production` | **משימה:** משימה 1 (ארכיטקטורת איכות, חוקי ברזל וסקילים) | **תאריך:** 2026-11-29 | **סטטוס:** חתום ומוסכם ב-100% (5/5 פרסונות)

## 1. הכרעה מחייבת (What)
1. הקמת ספריית הסקילים הגלובלית `Global-Agent-Skills-And-Iron-Rules/` ב-3 מיקומים מסונכרנים (Byte-for-Byte): שורש Google Drive (`1b1GgOTp5cIjhEkZpMJq74Lf3vHVzIiox`), תיקיית `magen` (`15u-ZpRhWYhmqK9uHBgl7KJwnagGyjOLl`), ובתוך `Magen-3.2-Unified-Production/.agent/skills/`.
2. הקמת הגזע הקנוני המאוחד `Magen-3.2-Unified-Production` (`1Kl6KQscOCl-CdLZ63x637hiZacgxRhFc`) על בסיס העץ הנקי של `2.6.2-Hardened` (201 קבצים) מבלי למחוק שום תיקייה היסטורית, בתוספת `FILE-OWNERSHIP-MANIFEST.md` (נעול 1:1 למסמך 25) ו-`TRUNK_MANIFEST.json`.
3. הרחבת `tests/Magen.Tests/ArchitectureTests.cs` עם `RepoSourceCache`, `MagenBaselineRatchet` + `Rule0_ZeroRemainingMagen32BaselineDebt`, ו-5 חוקי ברזל אוטומטיים חדשים: `Rule6_ZeroProductionStubs`, `Rule7_MandatorySystemOnlyDirectoryAcls`, `Rule8_TierCountAndCalibrationSync`, `Rule9_InstallerAndProdConfigPathIntegrity`, `Rule10_SignedModelsOnlyInRelease`.
4. הרחבת `docs/IRON-DOCUMENTATION-RULE.md` לשילוב `What / How / Why`, קישור חובה לפסק `SCR-*`, וחוקי `Rule6`–`Rule10`.

## 2. הכרעות בקונפליקטים מרכזיים (Why)
- **`Rule7` מול `Wave24AvComplianceTests`:** הפרדה קשיחה — הקשחת ACL (`SetAccessRuleProtection(true, false)`, `SYSTEM`-only) מתבצעת ב-`installer/` בזמן ההתקנה, ובזמן ריצה מבוצעת ביקורת Read-Only Audit בלבד; אפס קריאות ל-`SetServiceObjectSecurity` בקוד ריצה.
- **מניעת False Positives ב-`2.6.2` בלי לעוור את השער:** אימוץ `MagenBaselineRatchet` דו-כיווני (בלי `[Fact(Skip)]`): כל הפרה חדשה מכשילה Build מיד, כל חוב שתוקן מחייב הסרה מהבייסליין (Anti-Stale), ובשער הסגירה `MAGEN_STRICT_GATE=1` חוק `Rule0` דורש `0` חוב.
- **נעילת שמות פרויקטים אמיתיים:** `FILE-OWNERSHIP-MANIFEST.md` נעול ל-8 פרויקטי העץ האמיתי של `2.6.2-Hardened` ולמסמך 25.

## 3. חתימות מועצת השבת (5/5 — 100% קונצנזוס)
- **החשדן הקיצוני (Adversary):** `APPROVED` — `SCR-20261129-01`
- **הספקן ההנדסי (Critic):** `APPROVED` — `SCR-20261129-01`
- **המקבל והבונה (Builder):** `APPROVED` — `SCR-20261129-01`
- **המשפר לעומק (Deep Optimizer):** `APPROVED` — `SCR-20261129-01`
- **יו"ר מועצת השבת (Chair & Arbiter):** `BINDING` — `SCR-20261129-01`
