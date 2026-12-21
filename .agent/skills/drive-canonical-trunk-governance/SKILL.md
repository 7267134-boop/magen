---
name: drive-canonical-trunk-governance
description: חוק הגזע הקנוני היחיד והפרדת 3 התיקיות (01/02/03) ב-Google Drive, חוק אפס-מחיקה וארכוב חובה, איסור מיזוג/אריזה ללא dotnet build משותף, ושמירת קובצי SKILL.md טקסטואליים גולמיים עם YAML Frontmatter תקני.
---

# Drive Canonical Trunk Governance (ממשל הגזע הקנוני והפרדת 3 התיקיות ב-Google Drive — גרסה 3.2 מוקשחת)

## סף כניסה (Triggers)
- כל יצירה, עריכה, העלאה, העברה או עדכון של קובץ או תיקייה ב-Google Drive תחת פרויקט `magen` (`1ukFHwpE_30ffW4qGW7fFeHuxhzAy0LQ4`), תיקיות `Global-Agent-Skills-And-Iron-Rules`, או כל פרויקט מנוהל אחר.

## חובה (Mandatory)
1. **הפרדת 3 התיקיות הקנוניות בדיוק בשורש הפרויקט (אפס תיקייה רביעית מתחרה!):**
   - `01-Production-Final-Release` — **קבצי ייצור סופיים, ממוזגים ומאומתים בלבד** + `PRODUCTION-MANIFEST.json` (`0` README, `0` בדיקות/פיגומים, `0` מודלי `*_starter.onnx`, `0` גרסאות עבר).
   - `02-Archive-Previous-Versions-And-Sources` — כל גרסאות העבר (`Archive-vX.Y-YYYY-MM-DD`), עצי המקור, תיקיות ה-Staging של הסוכנים, והבדיקות.
   - `03-Architecture-Docs-QA-And-Examples` — כל התיעוד המלא (כולל `Hebrew-Documentation` המלא ב-`150–350` שורות למדריך), דוחות QA, ארכיטקטורה ו-`Global-Agent-Skills-And-Iron-Rules`.
2. **חוק אפס-מחיקה וארכוב חובה (Zero-Deletion Archive Rule):**
   - בכל החלפה או שדרוג קובץ ב-`01` או ב-`03/Hebrew-Documentation`: אסור למחוק את הגרסה הישנה ואסור להשאיר אותה לצד החדשה — **חובה להעביר אותה מיד לתת-תיקיית ארכיון מתוארכת תחת `02-Archive`** לפני שמירת הגרסה החדשה!
3. **שער מיזוג וקומפילציה משותף לפני קידום ל-`01` (Zero Premature Packaging / Zero Split Trunk):**
   - אסור לארוז את `01-Production-Final-Release` עם סעיפי `"pendingExternalIntegration"` או לפני שכל החטיבות מוזגו לעץ מאוחד אחד ועברו **`dotnet build` ו-`dotnet test` משותף וירוק ב-100%**.
   - **Pre-Commit Re-Read (Optimistic Concurrency & 3-Way Merge):** שנייה לפני קידום ל-`01`, קוראים מחדש את `PRODUCTION-MANIFEST.json` ו-`modifiedTime`. בזיהוי שינוי מקבילי — עצירה, מיזוג תלת-כיווני (`3-Way Merge`), ו-QA מחדש (אפס דריסה עיוורת!).
4. **נעילת בעלות קבצים ומגירות תיעוד מבודדות:**
   - אימות בעלות מול `FILE-OWNERSHIP-MANIFEST.md`; שינוי בקובץ שבבעלות משימה אחרת אך ורק דרך `docs/adr/CCR-T<From>-to-T<To>.md`.
   - עדכון לפי `file_id` בלבד למניעת כפילויות שמות ב-Drive.
5. **שמירת קובצי `SKILL.md` כ-Markdown טקסטואלי גולמי (`text/markdown`) עם YAML Frontmatter תקני (`[R2-P1-04]`):**
   - בכל תיקיית סקיל תחת `Global-Agent-Skills-And-Iron-Rules` (הן בפרויקט והן בשורש הדרייב), חובה לשמור קובץ `SKILL.md` גולמי מסוג `text/markdown` הפותח בכותרת YAML תקנית (`---\nname: <id>\ndescription: <text>\n---`) — לצד עותק Google Doc לקריאה נוחה אם נדרש, אך **לעולם לא Google Doc בלבד ששובר את ה-YAML Frontmatter**!

## איסורים מוחלטים (Iron Prohibitions — הקשחת סבב ב' `[R2-P1-04]`)
1. **איסור פיצול עץ הייצור (`Zero Split Trunk`):** אסור ליצור תיקייה רביעית בשורש הפרויקט (כגון `Magen-3.2-Unified-Production`, `Magen-3.2-Fixed`, `v2_final`) המתחרה ב-`01-Production-Final-Release`.
2. **איסור אריזה ללא `dotnet build` משותף:** אסור לקדם ל-`01-Production` ארכיון קוד שלא קומפל ונבדק במלואו יחד עם כל החטיבות הממוזגות.
3. **איסור קיצורי-דרך שקטים, בדיקות חלולות ומדריכי שלד:** אסור להעלות ל-`03/Hebrew-Documentation` קובצי שלד זעירים (< 150 שורות) או לשמור קובצי `SKILL.md` ללא YAML Frontmatter תקין.
4. **איסור מחיקת היסטוריה, דוחות QA או פסקי `SCR-*`:** כל פריט שהוחלף עובר אך ורק ל-`02-Archive`.

## תבנית פלט מחייבת — קבלת ממשל גזע
```markdown
# Trunk Governance Receipt — Magen 3.2 Unified | Task N
- **3 Canonical Root Folders Verified:** `01-Production-Final-Release` | `02-Archive-Previous-Versions-And-Sources` | `03-Architecture-Docs-QA-And-Examples` (`0` Duplicate Root Trunks)
- **Post-Merge Build & QA Gate:** `dotnet build` + `dotnet test` PASSED on Unified Tree (או `Docs/Skills Governance Only`)
- **קבצים שנוצרו/עודכנו/אורכבו (עם `file_id`):** [רשימת קבצים, `file_id`, ומיקום ארכוב קבצים ישנים ב-`02-Archive`]
- **אימות YAML Frontmatter לסקילים:** `PASS (Raw text/markdown SKILL.md synced in both Global-Agent-Skills-And-Iron-Rules folders)`
```

## הרחבת Wave 0 — סנכרון טבלת מעקב Playbook, העלאת `.patch` + `.sha256` ו-APPEND ליומן-העל
- **עדכון טבלת המעקב בסיום כל גל:** חובה לעדכן את שורת הגל בטבלת המעקב (פרק 2 של `MAGEN-3.7.3-MASTER-BUG-FIX-PLAYBOOK-HE.md`) ל-`DONE ✅` בצירוף מזהה ה-`SCR-*` ומזהה ה-`Patch` ב-Drive.
- **העלאת ארטיפקטי גל לתיקייה `03` (`1lzkh_1nwrt7ia1F_BZLGW86KG5IPvEqv`):** חובה להעלות `Magen-v3.7.3-Wave<NN>-Remediation.patch` + `.sha256` לאחר אימות `git apply --check` על בסיס נקי.
- **חובת APPEND ליומן-העל (`1Alnwh0pOd59InD_JJ0gURyNafUhntdr6Q9Kue5-T8t4`):** הוספת רשומה מתוארכת ומדויקת (0 דריסה של היסטוריה קודמת) בסיום כל גל, וציון מפורש של ה-Workflows הנדרשים ב-GitHub Actions `windows-latest`.
