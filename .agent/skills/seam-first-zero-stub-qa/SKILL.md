---
name: seam-first-zero-stub-qa
description: שער QA מחייב של אפס-Stubs בייצור, איסור מוחלט על בדיקות חלולות (Hollow Tests) וקיצורי-דרך שקטים בפלטפורמה, חובת dotnet build ו-dotnet test משותף לאחר מיזוג, ואימות חתימות/מתקינים/ACL לפני כל מסירה.
---

# Seam-First & Zero-Stub QA Gate (תפר-תחילה, אפס דמה ואפס בדיקות חלולות — גרסה 3.2 מוקשחת)

## סף כניסה (Triggers)
- לפני סגירת כל משימת קוד, כל שינוי במודלי ONNX / מילונים / קונפיגורציה, כל שינוי במתקיני WiX / Inno, כל עדכון תיעוד הנדסי, או כל מיזוג לגזע הייצור.

## חובה (Mandatory)
1. **אימות תפרים תחילה (Seam-First E2E, ללא Mocks וללא Hollow Tests):**
   - כל בדיקת תפר חייבת להפעיל בפועל את **מחלקות הייצור האמיתיות** (`KestrelMitmProxy`, `DomTreeSurgicalFilter`, `MmfRingBufferChannel`, `WorkerLoop`, `UnifiedFastAccessGate`, `UninstallProtection`) עם קלט עולם-אמיתי:
     - תמונות בגודל `> 1 MB` (מעבר לסף `64 KB` / `504 KB` -> המרה ל-`RGB384` `442,368 B` ב-`RingProtocol v2`).
     - גוף טקסט מלא ב-`InferenceJob.TextSample` (לא `Url`) ל-DictaBERT עם `EffectiveBlockThreshold` ו-`ActiveIntensity` אמיתיים.
     - פריימי וידאו אמיתיים המפוענחים ב-Worker (לא `Fill(128)` ולא `Clear()`).
     - כותרת `Content-Security-Policy` קשיחה המאומתת מול הזרקת `<style nonce="...">` + `RewriteCspHeaderForNonce`.
     - מפתח מטמון המשמר פרמטרי `?query` סמנטיים.
2. **שער קומפילציה משותף לאחר מיזוג (Mandatory Post-Merge `dotnet build` + `dotnet test`):**
   - אסור לדווח `PASS` על בסיס בנייה חלקית של חטיבה בודדת או סביבה ללא `.NET 10 SDK`.
   - כל מיזוג בין ענפים/חטיבות חייב לעבור `dotnet build src/Magen.sln -c Release -p:Platform=x64` (`0` שגיאות) ו-`dotnet test` (`0` כשלונות, `0` Skipped) **על העץ המאוחד המלא** לפני אריזה או העלאה ל-`01-Production-Final-Release`.
3. **בדיקת רגישות התנהגותית ו-Fail-Closed:**
   - הזנת זוג קלטים מנוגדים (`Clean` מול `Block`) ואימות פער ציונים מובהק (`|scoreA - scoreB| >= delta`), לצד הזרקת תקלה (מודל פגום / חתימה שבורה / Timeout) ואימות החזרת `Fail-Closed` (לעולם לא `Allow`).
4. **אפס Stubs ואפס מילוי דמה בייצור (`Rule6`–`Rule10` + `MagenBaselineRatchet`):**
   - אכיפה אוטומטית ב-`ArchitectureTests.cs` (כולל `Rule9_NoHollowE2ETests`) עם `0` בדיקות `[Fact(Skip = ...)]`.
5. **אימות ארטיפקטים, חתימות, מתקינים ותיעוד מלא:**
   - לכל `.onnx` ו-`.mdic` קיימים `.sha256` (64 hex) ו-`.sig` (Ed25519 `>= 64 B`); אימות חתימה מהזיכרון מול Pinned Public Key ללא `#if DEBUG`.
   - אפס מודלי `*_starter.onnx` בחבילת הייצור (`01-Production`).
   - כל נתיב ב-`Magen.wxs`, `MagenSetup.iss` ו-`appsettings.prod.json` קיים בפועל ב-`artifacts\publish-staging\`.
   - הרשאות ACL מוקשחות בזמן התקנה (`SetAccessRuleProtection(true, false)`, `SYSTEM`-only) + Read-Only Audit בריצה (אפס `SetServiceObjectSecurity`).
   - כל מדריך הנדסי ב-`Hebrew-Documentation` חייב להכיל `150–350` שורות אמיתיות המבוססות על הקוד החי (אפס קובצי שלד של 400 בתים).

## איסורים מוחלטים (Iron Prohibitions — הקשחת סבב ב' `[R2-P1-02]` / `[R2-P1-04]`)
1. **איסור בדיקות חלולות (Zero Hollow Tests):** אסור בתכלית האיסור לכתוב בדיקת E2E עם שם ייצורי שבודקת בפועל מערך מקומי או פונקציית עזר פרטית בטסט מבלי לקרוא למחלקת הייצור האמיתית, ואסור לדווח פלט מסוף שלא הורץ בפועל.
2. **איסור קיצורי-דרך שקטים בפלטפורמה (Zero Silent Platform Shortcuts):** אסור לעקוף מגבלת פלטפורמה באמצעות `verifiedEmail = emailHint`, בדיקת regex אורך במקום פענוח `RSA-OAEP`, `rgb64.Fill(128)`, `rgb64.Clear()`, `NotImplementedException`, `return Task.FromResult(0f)`, מילון ריק `[]`, או `catch` שמחזיר `Allow`.
3. **איסור קידום ללא `dotnet build` משותף:** אסור לארוז או להעלות ל-`01-Production` קוד ממוזג שלא עבר קומפילציה מלאה ו-`dotnet test` ירוק על העץ המאוחד.
4. **איסור `[Fact(Skip = "...")]`** או הרחבת רשימות החרגה ב-`ArchitectureTests.cs` ללא פסק מועצת השבת חתום (5/5).

## תבנית פלט מחייבת — דוח שער QA
```markdown
# Seam-First QA Gate — Task N | סטטוס: PASS / BLOCKED
| תפר (Seam) | מחלקות ייצור שהופעלו בפועל | קלט עולם-אמיתי | תוצאה | ראיה / מדד |
| :--- | :--- | :--- | :---: | :--- |
| [לדוגמה: Orchestrator -> MMF -> Worker] | [`MmfRingBufferChannel`, `WorkerLoop`, `OnnxVisionScorer`] | [תמונת 2MB PNG + גוף HTML] | PASS/FAIL | [פלט `dotnet test` אמיתי + p50/p95] |
- **Post-Merge Build Gate (`dotnet build -c Release -p:Platform=x64`):** `0 Errors | 0 Critical Warnings`
- **Zero-Stub, Zero-Hollow & Ratchet (`Rule0`–`Rule10`):** `0 Regressions | 0 Skipped | 0 Prod Stubs | 0 Hollow Tests`
- **חתימות ו-SHA-256:** [רשימת קבצי ONNX/MDIC/DNS וגיבובים או `N/A`]
- **מגבלות פתוחות (`Known Limits`):** `None` (או פירוט שקוף — אפס קיצורי-דרך שקטים!)
```

## הרחבת Wave 0 — שער 1,000+ טסטים אמיתיים בכל גל ואימות Cross-Runtime ב-Linux + Windows CI
- **רף 1,000+ טסטים אמיתיים בכל גל (`>= 1,000 Passed, 0 Failed, 0 Skipped`):** שילוב טסטי רגרסיה וארכיטקטורה קבועים (`ArchitectureTests`, `MegaSuites`, `ValidationLabs`, וכל טסטי הגלים הקודמים) + **300–450+ טסטים ייחודיים חדשים** בגל (שחזור באג ישיר, מטריצות תקיפה, `CsCheck` Fuzzing דטרמיניסטי, מקביליות/כאוס, ותפרי ABI/Plan-Builders ל-Windows מתוך Linux).
- **חסימת טאוטולוגיות ב-C# וב-Python:** איסור מוחלט על `Assert.True(true)`, `Assert.True(x || !x)`, `assert True`, לולאות סרק חוזרות על אותו קלט, או `[Fact(Skip = ...)]`.
- **אימות חי ב-Linux + גשר Windows CI:** הרצת `dotnet build/test` (`Release|x64`, `EnableWindowsTargeting=true`, `TreatWarningsAsErrors=true`, `-m:2 --disable-build-servers`), `libSkiaSharp.so` / `libonnxruntime.so`, `Node.js`, `pytest`, וייצוא `.patch` + `.sha256` מאומת ב-`git apply --check` לאימות Windows CI.
- **לולאת התכנסות:** `Fix -> Build -> 1,000+ Tests -> Red-Team Audit` חוזרת עד 100% ירוק דטרמיניסטי.
