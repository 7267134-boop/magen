# יומן שינויים — משימה 1 (`Task 1`: ממשל, חוקי ברזל, סקילים והקמת גזע 3.2)

- **פסק מועצת השבת:** `SCR-20261129-01` (`docs/adr/SCR-20261129-01-Governance-Iron-Rules-And-Unified-Trunk.md`)
- **תאריך:** 2026-11-29

## מה בוצע (What)
- הוקמה ספריית הסקילים הגלובלית `Global-Agent-Skills-And-Iron-Rules` בשורש Google Drive, בתיקיית `magen`, ובתוך `.agent/skills/` עם 3 סקילים: `shabbat-council-deliberation/SKILL.md`, `seam-first-zero-stub-qa/SKILL.md`, `drive-canonical-trunk-governance/SKILL.md`.
- הוקמה תיקיית הגזע הקנוני `Magen-3.2-Unified-Production` על בסיס העץ הנקי של `2.6.2-Hardened` (201 קבצים) + `FILE-OWNERSHIP-MANIFEST.md` + `TRUNK_MANIFEST.json`.
- הורחבו `tests/Magen.Tests/ArchitectureTests.cs` (`RepoSourceCache`, `MagenBaselineRatchet`, `Rule0`, `Rule6`–`Rule10`) ו-`docs/IRON-DOCUMENTATION-RULE.md`.

## איך זה עובד (How)
- `ArchitectureTests.cs` טוען את קובצי `src/**/*.cs` פעם אחת (`RepoSourceCache`), מנקה הערות ובלוקי `#if DEBUG` ל-`ReleaseCodeOnly`, ואוכף סטטית (חוצה-פלטפורמות, `< 50ms`, אפס Win32) את `Rule6`–`Rule10` באמצעות `MagenBaselineRatchet` דו-כיווני (חסימת רגרסיה + Anti-Stale + `MAGEN_STRICT_GATE=1`).

## למה נבחרה הדרך הזו (Why)
- לעקור לצמיתות את 5 כשלי השורש שהתגלו בביקורת ה-QA (עיוורון תפרים, הטיית אישור של סוכן יחיד, Stubs שקטים בייצור, פיצול ענפים בדרייב וסחיפת חוזים/סולמות) מבלי לשבור את `Rule1`–`Rule5` או את `Wave24AvComplianceTests`.
