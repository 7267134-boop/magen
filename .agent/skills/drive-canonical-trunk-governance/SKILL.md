---
name: drive-canonical-trunk-governance
description: חוק הגזע הקנוני היחיד ב-Google Drive (`Magen-3.2-Unified-Production`), נעילת בעלות קבצים בין משימות מקביליות ומניעת פיצול ענפים וכפילויות.
---

# Drive Canonical Trunk Governance (ממשל הגזע הקנוני היחיד ב-Google Drive)

## סף כניסה (Triggers)
- כל יצירה, עריכה, העלאה, העברה או עדכון של קובץ או תיקייה ב-Google Drive תחת פרויקט `magen` (`1ukFHwpE_30ffW4qGW7fFeHuxhzAy0LQ4`) או בכל פרויקט מנוהל.

## חובה (Mandatory)
1. **גזע קנוני יחיד (`Single Canonical Trunk`):** כל הפיתוח הפעיל מתבצע אך ורק בתוך `Magen-3.2-Unified-Production/` (Folder ID נעול ב-`TRUNK_MANIFEST.json`). כל הענפים ההיסטוריים (`2.6.2-Hardened`, `2.5-*`, `3.1`, `2.1`, `2.0`) נשמרים כ-**Read-Only Archive** ואסור למחוק אותם או לפתח בתוכם.
2. **נעילת בעלות קבצים (`File Ownership Lock`):** לפני כל כתיבה חובה לאמת מול `FILE-OWNERSHIP-MANIFEST.md` שהמשימה הפעילה (`Task 1`–`Task 8`) היא הבעלים הבלעדי של כל קובץ שנערך.
3. **עדכון לפי `file_id` בלבד (`Optimistic Locking`):** מאחר ש-Drive API מאפשר כפילות שמות באותה תיקייה, חובה לעדכן קבצים קיימים לפי `file_id` מ-`TRUNK_MANIFEST.json` (לא ליצור קובץ כפול באותו שם), ולוודא שהקובץ לא שונה במקביל ע"י משימה אחרת.
4. **מגירת תיעוד מבודדת ופרוטוקול CCR:**
   - כל משימה מתעדת את שינוייה אך ורק ב-`docs/changelog/task-0N.md` (ללא דריסה מקבילית של `CHANGELOG.md`).
   - שינוי בקובץ שבבעלות משימה אחרת מבוצע אך ורק דרך בקשת `CCR` ב-`docs/adr/CCR-T<From>-to-T<To>.md` באישור בעל הקובץ ומועצת השבת.

## איסור מוחלט (Prohibitions)
- העתקת תיקיית ענף שלמה ויצירת ענף מתחרה (כגון `Magen-3.2-Task3-Copy`, `Magen-3.2-Fixed`, `v2_final`).
- עריכת קובץ השייך למשימה אחרת ב-`FILE-OWNERSHIP-MANIFEST.md` ללא `CCR` חתום.
- מחיקת תיקיות היסטוריות, דוחות QA, פסקי `docs/adr/SCR-*` או מניפסטים.

## תבנית פלט מחייבת — קבלת ממשל גזע
```markdown
# Trunk Governance Receipt — Magen-3.2-Unified-Production | Task N
- **Canonical Trunk Folder ID:** `1Kl6KQscOCl-CdLZ63x637hiZacgxRhFc`
- **קבצים שנוצרו/עודכנו (עם אימות בעלות):** [נתיב + `file_id` + התאמה ל-`FILE-OWNERSHIP-MANIFEST.md`]
- **בדיקת כפילויות ב-Drive:** `CLEAN (0 Duplicate Branches / 0 Cross-Task Writes)`
- **מגירת תיעוד:** `docs/changelog/task-0N.md` + קישור ל-`SCR-*`
```
