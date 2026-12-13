# כלל ברזל לתיעוד, ממשל ואכיפה ארכיטקטונית (Iron Documentation & Governance Rule — Magen 3.7.3)

> **חובה הנדסית מחייבת בכל פעולה, שדרוג, תיקון באג או החלטה ארכיטקטונית — בפרויקט מגן (`Magen v3.7.3`) ובכל פרויקט אחר.**
> **עוגן סמכות:** פסק מועצת השבת `SCR-20261129-01` (`docs/adr/SCR-20261129-01-Governance-Iron-Rules-And-Unified-Trunk.md`), פסק `SCR-20261213-01` (`docs/adr/SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md`), ומפת הארכיטקטורה [`docs/system_design.md`](system_design.md).

## 1. העיקרון המחייב — `What / How / Why` + פסק מועצת השבת
אין לבצע שום שינוי קוד, שדרוג אלגוריתמי, שינוי תצורה, עריכת מתקין או הרצת QA ללא השלמת 3 הגלים של מועצת השבת (`shabbat-council-deliberation/SKILL.md`) ותיעוד מלא של ארבעת הממדים:
1. **מה בוצע (What):** אילו קבצים, ממשקים, מבני נתונים או פרמטרים נוספו/שונו (כולל אימות בעלות ב-`FILE-OWNERSHIP-MANIFEST.md`).
2. **איך זה עובד (How):** המבנה הפנימי, סיבוכיות הזמן והזיכרון (`0` הקצאות ב-Hot Path), חוזי התפרים מול השכבות השכנות, ואינווריאנטים של מקביליות ואבטחה (`Fail-Closed`).
3. **למה נבחרה הדרך הזו (Why):** החלופות שנבחנו ונפסלו (עם מספרים/ראיות), ואיזה איום או צוואר בקבוק הפתרון פותר.
4. **קישור לפסק מועצת השבת (`SCR-*`):** הפניה מפורשת למזהה פסק מועצת השבת החתום ב-`docs/adr/SCR-YYYYMMDD-NN-*.md`.

## 2. שבעת חוקי הברזל האוטומטיים ב-Build (`ArchitectureTests.cs` — `Rule0`, `Rule6`–`Rule12`)
בנוסף לחוקים הקיימים (`Rule1` DAG, `Rule2` Internal Modules, `Rule3` Unsafe Isolation, `Rule4` Shared Interfaces, `Rule5` Constants.cs) ול-`Wave24AvComplianceTests`, נאכפים אוטומטית ב-`dotnet test` החוקים הבאים:

| חוק | שם החוק | מה נחסם אוטומטית ב-Build |
| :--- | :--- | :--- |
| **`Rule0`** | `Rule0_ZeroRemainingMagen32BaselineDebt` | בשער `Magen32-Target` / `MAGEN_STRICT_GATE=1` דורש `0` רשומות חוב פתוחות ב-`MagenBaselineRatchet.KnownDebt`. |
| **`Rule6`** | `Rule6_ZeroProductionStubs` | חוסם ב-`ReleaseCodeOnly` מילוי אפור (`Fill(128)` / `Enumerable.Repeat((byte)128)`), `NotImplementedException`, `Task.FromResult(0f)`, `TODO` דמה, בלוקי `catch` שמחזירים `Allow`, קטגוריות ריקות `[]` ב-`dictionary-he-en.json`, ובדיקות `[Fact(Skip = ...)]` ב-`ArchitectureTests.cs`. |
| **`Rule7`** | `Rule7_MandatorySystemOnlyDirectoryAcls` | מחייב הגנת ACL קשיחה (`SetAccessRuleProtection(true, false)`, `LocalSystemSid` FullControl) ללא כתיבה ל-`Users`/`Everyone` וללא קריאת `X-Magen-Token`/מפתחות ל-`Administrators`, **תוך שמירה על `Wave24AvComplianceTests`** (אפס `SetServiceObjectSecurity` או `sc sdset` בקוד ריצה). |
| **`Rule8`** | `Rule8_TierCountAndCalibrationSync` | אוכף סנכרון חוזי יחיד בין מספר הדרגות ב-C# (`HalachicModestyProfile` / `IntensityProfile`), ב-JSON (`artifacts/modesty-calibration-0-100.json`), וב-UI (`ui/index.html` ו-`ui/app.js`). |
| **`Rule9`** | `Rule9_InstallerAndProdConfigPathIntegrity` | חוסם נתיבי `bin\Release` שאינם `x64`/`win-x64` ב-`Magen.wxs` ו-`MagenSetup.iss`, חוסם הפניות לקבצים חסרים (כגון `flagged.dat`), ומוודא שכל נכס סטטי ב-`installer/` קיים בפועל בעץ המאגר. |
| **`Rule10`** | `Rule10_SignedModelsOnlyInRelease` | מחייב שלכל `*.onnx` ב-`src/Magen.AI.Worker/models/` יהיו `.sha256` (64 hex) ו-`.sig` (`>= 64 B`), וחוסם מעקפי חתימה (`AllowUnsigned`, `SkipSignatureVerification`) או fallback שקט ב-`ModelIntegrity.cs`/`WorkerLoop.cs` ב-`ReleaseCodeOnly`. |
| **`Rule11`** | `Rule11_NoHollowSeamTests` | אוכף שכל קובץ `*Seam*Tests.cs` מתייחס ומפעיל לפחות 2 מחלקות ייצור אמיתיות (`Magen.*`), למניעת טסטי תפר חלולים. |
| **`Rule12`** | `Rule12_CrossProjectRingProtocolParity` | מאמת סנכרון חוזי מלא של `RingProtocol.cs` ו-`NativeRingAtomics.cs` (524,288 B, `OffResultJobTag`, `TryCommitVerdictV2`, `Rgb384`, `VideoKeyframe`) בין `Magen.AI` ל-`Magen.AI.Worker`. |

## 3. היכן חובה לתעד בכל משימה (`Tasks 1–8`)
- **בתוך הקוד:** הערות XML `<summary>` ו-`<remarks>` הכוללות `What / How / Why` ומזהה `SCR-*` על כל מחלקה ומתודה שנוספו או שונו.
- **במגירת המשימה (`docs/changelog/task-0N.md`):** כל משימה כותבת אך ורק למגירה שלה למניעת דריסה מקבילית ב-Drive; משימה 8 מאחדת בסיום ל-`CHANGELOG.md`.
- **בתיקיית ההחלטות (`docs/adr/`):** שמירת פסק מועצת השבת (`SCR-YYYYMMDD-NN-*.md`) וכל בקשת שינוי חוצת-משימות (`CCR-T<From>-to-T<To>-*.md`).
- **בדוח QA ובמסמכי Google Drive:** צירוף טבלת Seam-First QA Gate, מדדי ביצועים (`p50/p95/p99`), גיבובי `SHA-256` למודלים/בינאריים, ופירוט שקוף של `Known Limits`.
