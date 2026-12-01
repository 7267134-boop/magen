---
name: seam-first-zero-stub-qa
description: שער QA מחייב של אפס-Stubs בייצור, בדיקות תפרים מקצה-לקצה בגודל עולם-אמיתי ללא Mocks, ואימות חתימות/מתקינים/ACL לפני כל מסירה.
---

# Seam-First & Zero-Stub QA Gate (תפר-תחילה ואפס דמה בייצור)

## סף כניסה (Triggers)
- לפני סגירת כל משימת קוד (Tasks 1–8), כל שינוי במודלי ONNX/מילונים/קונפיגורציה, כל שינוי במתקיני WiX/Inno, או כל מיזוג לגזע `Magen-3.2-Unified-Production`.

## חובה (Mandatory)
1. **אימות תפרים תחילה (Seam-First E2E, ללא Mocks):** כל שינוי חייב לכלול בדיקת זרימה חיה בין שכבות עם קלט עולם-אמיתי — תמונות `> 1 MB` (מעבר ל-`64 KB` ב-MMF), תוכן דף מלא (לא רק URL) ל-DictaBERT, פריימי וידאו אמיתיים (לא אפור אחיד `128`), כותרת `CSP` קשיחה, ומפתח מטמון השומר `?query`.
2. **בדיקת רגישות התנהגותית ו-Fail-Closed:** הזנת זוג קלטים מנוגדים (Clean מול Block) ואימות פער ציונים מובהק (`|scoreA - scoreB| >= delta`), לצד הזרקת תקלה (מודל פגום/Timeout) ואימות החזרת **Fail-Closed** (לעולם לא `Allow`).
3. **אפס Stubs ואפס מילוי דמה בייצור:** אכיפה אוטומטית ב-`ArchitectureTests.cs` (`Rule6`–`Rule10` + `MagenBaselineRatchet`) עם `0` בדיקות `[Fact(Skip = ...)]`.
4. **אימות ארטיפקטים, חתימות ומתקינים:**
   - לכל `.onnx` קיימים `.sha256` (64 hex) ו-`.sig` (`>= 64 B`); אימות חתימה מהזיכרון מול Pinned Public Key ללא `#if DEBUG`.
   - כל נתיב ב-`Magen.wxs`, `MagenSetup.iss` ו-`appsettings.prod.json` קיים בפועל ומשתמש ב-`bin\x64\Release` / `win-x64`.
   - הרשאות ACL מוקשחות בזמן התקנה (`SetAccessRuleProtection(true, false)`, `SYSTEM`-only) + Read-Only Audit בריצה (אפס `SetServiceObjectSecurity`).

## איסור מוחלט (Prohibitions)
- השארת `Fill(128)`, `Enumerable.Repeat((byte)128)`, `NotImplementedException`, `return Task.FromResult(0f)`, מילון ריק `[]`, או `catch` שמחזיר `Allow` בקוד ייצור.
- הוספת `[Fact(Skip = "...")]` או הרחבת רשימות החרגה ב-`ArchitectureTests.cs` ללא פסק מועצת השבת.
- דיווח `PASS` על בסיס Mocks בלבד או קלטים זעירים (`16x16` / `1 KB`).

## תבנית פלט מחייבת — דוח שער QA
```markdown
# Seam-First QA Gate — Task N | סטטוס: PASS / BLOCKED
| תפר (Seam) | קלט עולם-אמיתי | תוצאה | ראיה / מדד |
| :--- | :--- | :---: | :--- |
| [לדוגמה: Orchestrator → MMF → Worker] | [תמונת 2MB PNG + גוף HTML] | PASS/FAIL | [פלט בדיקה + p50/p95] |
- **Zero-Stub & Ratchet (`Rule0`, `Rule6`–`Rule10`):** `0 Regressions | 0 Skipped | 0 Prod Stubs`
- **חתימות ו-SHA-256:** [רשימת קבצי ONNX/MDIC וגיבובים או `N/A`]
- **מגבלות פתוחות (`Known Limits`):** `None` (או פירוט שקוף)
```
