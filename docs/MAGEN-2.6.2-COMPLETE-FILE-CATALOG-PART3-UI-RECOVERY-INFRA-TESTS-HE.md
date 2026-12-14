> **[HISTORICAL / SUPERSEDED BY Magen v3.7.3]** מסמך זה נשמר לארכיון היסטורי (כלל Zero-Deletion). לתיעוד העדכני של `v3.7.3` עיין ב-`docs/system_design.md`, `docs/ALGORITHMIC-LAYER-SPEC-HE.md`, `docs/DB-CACHE-EVICTION-SPEC-HE.md` ו-`docs/STAGE-IO-CONTRACTS-HE.md`.

# קטלוג קבצים מלא — מגן 2.6.2 Hardened (חלק 3 מתוך 3): ממשק משתמש, פורטל שחזור, מתקינים, כלים, אימון, ארטיפקטים, תיעוד, בדיקות ובנייה

- **גרסה:** Magen 2.6.2 Hardened (`.NET 10.0` / `C# 14` / `Release x64` / `AV-Safe`)
- **תאריך:** 29 בנובמבר 2026
- **היקף חלק 3:** **61 קבצים** (`ui/*`, `recovery-portal/*`, `installer/*`, `scripts/*`, `tools/*`, `training/*`, `artifacts/*`, `docs/*`, `tests/Magen.Tests/*` כולל `Wave28ComprehensiveQaHardeningTests.cs`, וקובצי השורש והבנייה).
- **כלל ברזל לתיעוד (`docs/IRON-DOCUMENTATION-RULE.md`):** כל קובץ מתועד בשתי שכבות משלימות — **(1) מפרט טכני רשמי** (תפקיד, חוזים, תלויות, והקשחות שלב 2) ו-**(2) הסבר בשפה פשוטה בעברית** המיועד לבעל המערכת ולסקירה מהירה.

---

## ניווט בקטלוג המלא ובדוח האיכות
- **חלק 1 (Core, Watchdog, FastPath):** `docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART1-CORE-WATCHDOG-FASTPATH-HE.md`
- **חלק 2 (Inspect, Shared, AI, AI.Worker, Interception):** `docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART2-INSPECT-SHARED-AI-INTERCEPTION-HE.md`
- **חלק 3 (UI, Recovery, Infra, Tools, Training, Artifacts, Docs, Tests, Root):** מסמך זה (61 קבצים)
- **דוח-העל QA + איפכא מסתברא + הקשחה:** [`docs/MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md`](MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md)

---

## 1. ממשק משתמש (`ui/*` — 4 קבצים)

### 1. `ui/index.html` (439 LOC | 26.6 KB)
- **מפרט טכני רשמי:** דף לוח הבקרה הראשי של Magen 2.6.2 (HTML5/CSS3/JS ללא תלויות חיצוניות, RTL/LTR). מתקשר מול `LoopbackConfigApi` (`http://127.0.0.1:8099`) באמצעות `Authorization: Bearer` ו-`X-Magen-Token`. כולל מחוון עוצמה הלכתית (0–100) + תצוגת 5 רצועות (`RiskSpectrumBand`), מחוון קש מוצפן `0 MB – 4 GB` (`QUOTA_STEPS` מסונכרן ל-`value="5"` = 1 GB), עורך רשימות היתר/חסימה, פאנל סיסמה ושחזור RSA-2048 (`MAGEN-R1`) + מפתח אופליין, ופאנל מדיניות עדכונים ו-`StrictZeroOutboundMode`. **הקשחות שלב 2 (`INFRA-02/03/09/10/11`):** הושלמו כל 14 רכיבי ה-DOM החסרים של `/api/auth/*` ופאנל `updates`, הוחלף `innerHTML` ב-`createTextNode`/`createElement` למניעת DOM XSS, נוסף `loadConfigFromEngine()` לטעינת מצב קיים (`GET /api/config` + `GET /api/auth/status`), אומת `https://` על `recoveryPortalUrl`, וסונכרן `quotaSlider`.
- **הסבר בשפה פשוטה:** זהו מסך ההגדרות המרכזי שהמשתמש פותח בדפדפן כדי לשלוט במגן: לבחור רמת צניעות, לקבוע כמה מקום הקש המוצפן תופס בדיסק (0 עד 4 גיגה), להוסיף אתרים מותרים/חסומים, להגדיר או לשחזר סיסמת הסרה, ולנעול עדכונים חיצוניים ("מצב אפס יציאה לרשת").

### 2. `ui/app.js` (1,020 LOC | 37.8 KB)
- **מפרט טכני רשמי:** קובץ הלוגיקה ההיסטורי מגרסה Magen 2.1 (עקומת 6 רמות הלכתיות ב-SVG, שאילתות `/api/config` ו-`/api/audit/recent`, Backoff מעריכי ו-`sanitizeDomain`). כיום אינו נטען ע"י `ui/index.html` (נשמר לתאימות לאחור ולבדיקות תחביר `node --check ui/app.js`; איחוד או הסרה נדחו ל-v2.7 לפי החלטת `INFRA-09`).
- **הסבר בשפה פשוטה:** קובץ ה-JavaScript של ממשק המשתמש הישן מגרסה 2.1. הממשק החדש (`index.html`) עובד עצמאית בלעדיו, והקובץ נשמר בינתיים כגיבוי היסטורי.

### 3. `ui/styles.css` (1,515 LOC | 32.9 KB)
- **מפרט טכני רשמי:** גיליון העיצוב הכהה ההיסטורי של ממשק Magen 2.1 (RTL). מנותק כיום מ-`ui/index.html` (שמכיל CSS בהיר משובץ); נשמר לתאימות ונדחה לניקוי ב-v2.7 (`INFRA-09`).
- **הסבר בשפה פשוטה:** קובץ העיצוב (צבעים ופונטים) של לוח הבקרה הישן מגרסה 2.1, שאינו בשימוש פעיל כיום.

### 4. `ui/magen-shield.svg` (104 LOC | 3.7 KB)
- **מפרט טכני רשמי:** סמליל וקטורי SVG (`image/svg+xml`) המשמש כ-`favicon` של `ui/index.html` וכאייקון המותג של מגן.
- **הסבר בשפה פשוטה:** האייקון של סמל המגן שמופיע בלשונית הדפדפן של לוח הבקרה.

---

## 2. פורטל שחזור סיסמה ועדכונים (`recovery-portal/*` — 4 קבצים)

### 5. `recovery-portal/README.md` (29 LOC | 2.4 KB)
- **מפרט טכני רשמי:** מדריך פריסה תלת-שלבי בעברית להקמת מערך השחזור חינמי (`$0`): (1) הפקת זוג מפתחות RSA-2048 (`tools/generate_recovery_keypair.py`), (2) פריסת `Code.gs` ב-Google Apps Script עם `MAGEN_RSA_PRIVATE_KEY_PEM` ב-Script Properties, (3) פריסת האתר הסטטי ב-Cloudflare Pages.
- **הסבר בשפה פשוטה:** הוראות התקנה קצרות בעברית שמסבירות איך להעלות לאוויר את אתר שחזור הסיסמה החינמי (אפס עלות חודשית ואפס שמירת מידע אישי בענן).

### 6. `recovery-portal/index.html` (177 LOC | 8.9 KB)
- **מפרט טכני רשמי:** אתר סטטי ל-Cloudflare Pages לשחזור סיסמה בארכיטקטורת Zero-Knowledge (`MAGEN-R1`). מפענח קוד אתגר מקומית בדפדפן, מאמת `SHA-256(email)[0..16]` דרך Web Crypto API, ושולח `POST` (`text/plain` למניעת CORS preflight) ל-Google Apps Script Web App; כולל חלופת `mailto:`. מזהה אוטומטית תבנית `REPLACE_WITH_YOUR_DEPLOYMENT_ID` (`INFRA-12` אושר כתבנית מכוונת). **הקשחות שלב 2 (`INFRA-08`):** נוספה ולידציית `Number.isInteger(expUnix)`, תקרת TTL של 1,200 שניות, ו-Regex קשיח ל-`nonce` ו-`emailHash16`.
- **הסבר בשפה פשוטה:** דף האינטרנט שאליו נכנסים כששוכחים סיסמה: מזינים את המייל ואת קוד האתגר שמגן ייצר, הדף מוודא שהמייל מתאים לקוד, ומבקש משרת המייל לשלוח קוד איפוס חתום.

### 7. `recovery-portal/version.json` (7 LOC | 388 B)
- **מפרט טכני רשמי:** מניפסט JSON סטטי לבדיקת גרסה חדשה (`latestVersion: "2.6.2"`, `downloadUrl`, `sha256`, `notesHe`) המתארח לצד פורטל השחזור ונצרך רק כאשר `RuntimeUpdatePolicyGate.AutoCheckVersionUpdates == true`.
- **הסבר בשפה פשוטה:** קובץ קטן שמכריז מהי הגרסה העדכנית ביותר של מגן ומאיפה להוריד אותה (יחד עם חתימת SHA-256 לאימות).

### 8. `recovery-portal/apps-script/Code.gs` (196 LOC | 8.3 KB)
- **מפרט טכני רשמי:** שרת Google Apps Script חינמי החותם על קודי אתגר `MAGEN-R1` ב-RSA-2048 SHA-256 (`Utilities.computeRsaSha256Signature`, תואם 100% ל-.NET 10 PKCS#1 v1.5) בשני מצבים: Web App (`doPost`) ומאזין תיבת Gmail (`pollRecoveryInbox` כל 5 דקות), עם Rate-Limit ב-`CacheService` (3 בקשות ל-15 דקות). **הקשחות שלב 2 (`INFRA-07/08/20`):** הוחלף `msg.reply(...)` ב-`MailApp.sendEmail({ to: sender, ... })` למניעת התקפת זיוף `Reply-To`; נחסם באג `NaN` ב-`expUnix`; נוספה תקרת TTL (`nowSec + 1200`), אימות Regex ו-Deduplication של `nonce` ב-`CacheService`; והוסתרו הודעות שגיאה פנימיות ב-`doPost`.
- **הסבר בשפה פשוטה:** הקוד שרץ חינם בחשבון ה-Google של בעל המערכת, חותם דיגיטלית על בקשות איפוס סיסמה עם המפתח הפרטי הסודי, ושולח את קוד האיפוס ישירות לכתובת המייל המאומתת של המשתמש.

---

## 3. מתקינים והגדרות ייצור (`installer/*` — 5 קבצים)

### 9. `installer/Install-RootCA.ps1` (308 LOC | 12.7 KB)
- **מפרט טכני רשמי:** סקריפט PowerShell עזר להתקנה והסרה של תעודת השורש המקומית (`RSA-4096`, CNG) ב-`LocalMachine\My` ו-`LocalMachine\Root` עם נעילת ACL ל-`LocalSystem` בלבד באמצעות Well-Known SIDs (ללא תלות בשפת Windows). בגרסה 2.4+ הוחלף בפועל בפעולות CLI החתומות `Magen.Core.exe --install-ca / --uninstall-ca` למניעת התראות AV.
- **הסבר בשפה פשוטה:** סקריפט עזר ל-Windows שמתקין או מסיר את תעודת האבטחה המקומית של מגן כדי שהסינון יוכל לבדוק תעבורת HTTPS בצורה מאובטחת.

### 10. `installer/Magen.wxs` (347 LOC | 17.1 KB)
- **מפרט טכני רשמי:** קובץ WiX v4/v7 לבניית חבילת התקנה ארגונית `MSI` (`MagenCore`, `MagenWatchdog`, `Magen.AI.Worker`, נכסי `ui/`, מודלים, ארטיפקטים, הרשאות `ProgramData`, ו-Custom Actions ל-`--install-ca` ו-`--verify-uninstall`). תועדו נתיבים יחסיים ועדכוני גרסה (`INFRA-05/10`) ליישור מול מבנה `artifacts/` וגרסה `2.6.2`.
- **הסבר בשפה פשוטה:** "מתכון הבנייה" ליצירת קובץ התקנה מסוג MSI ל-Windows (מתאים בעיקר להתקנות מנוהלות וארגוניות).

### 11. `installer/MagenSetup.iss` (322 LOC | 16.8 KB)
- **מפרט טכני רשמי:** סקריפט Inno Setup 7 לבניית אשף התקנה `EXE` דו-לשוני (עברית/אנגלית) כולל רישום שירותי Windows עם Failure Recovery, קיצורי דרך ללוח הבקרה, הקמת סיסמה (`--set-uninstall-password`), ושער הסרה מאומת (`--verify-uninstall`). תועדו התאמות נתיבים וגרסה (`INFRA-05/10`).
- **הסבר בשפה פשוטה:** קובץ ההגדרה שיוצר את קובץ ההתקנה הרגיל (`MagenSetup.exe`) שהמשתמש הביתי מריץ כדי להתקין את מגן בלחיצת כפתור.

### 12. `installer/Verify-MagenVM.ps1` (708 LOC | 34.9 KB)
- **מפרט טכני רשמי:** סקריפט QA מקצה לקצה בן 8 שלבים למכונה וירטואלית Windows 11: בנייה, הרצת xUnit, אימות שירותים/SDDL, WFP, DNS Sinkhole, החרגות SNI, Loopback API, ובדיקת קודי היציאה `0/1/2/3` של `--verify-uninstall`. תועדו 4 התאמות נדרשות ל-2.6.2 (`INFRA-13`: נתיב `src\Magen.sln`, דומיינים חשופים ב-`sni-bypass-il.json`, ומדיניות AV-Safe).
- **הסבר בשפה פשוטה:** סקריפט בדיקה אוטומטי מקיף שמריצים על מחשב Windows 11 נקי כדי לוודא שכל רכיבי מגן עובדים יחד לפני שחרור גרסה.

### 13. `installer/appsettings.prod.json` (40 LOC | 979 B)
- **מפרט טכני רשמי:** קובץ התצורה הסטטי לייצור של `MagenCore` (`Dns: 1.1.1.1:53`, `Ingestion`, `AiWorker`, `ConfigApi: 8099`, `Interception: WfpAndSystemProxy` + `UseDynamicWfpSession: true`, `SecurityHardening` כבוי כברירת מחדל לציות AV-Safe).
- **הסבר בשפה פשוטה:** קובץ ברירות המחדל הרשמי שנארז בתוך ההתקנה ומגדיר לשירות איך לעבוד בסביבת ייצור (שקט מול אנטי-וירוס וללא דרייברים חיצוניים).

---

## 4. סקריפטי סביבה ותחזוקה (`scripts/*` — 2 קבצים)

### 14. `scripts/Bootstrap-Magen.ps1` (257 LOC | 11.2 KB)
- **מפרט טכני רשמי:** סקריפט הקמת סביבת פיתוח/בדיקה במכונה וירטואלית (בדיקת .NET SDK, אימות SHA-256 ל-WinDivert אופציונלי, יצירת תיקיות, והרצת `dotnet build`/`test`). כעת תואם שוב לאחר תיקון `global.json` (`INFRA-04`).
- **הסבר בשפה פשוטה:** סקריפט שמכין מחשב פיתוח או מכונת בדיקה להרצת ובניית מגן מאפס.

### 15. `scripts/Clean-DriveHygiene.ps1` (177 LOC | 6.1 KB)
- **מפרט טכני רשמי:** כלי ניקוי בטוח (ברירת מחדל Dry-Run בלבד) להסרת תיקיות `bin`/`obj`/`.venv` וקובצי שכפול של Google Drive לפני אריזת ארכיון.
- **הסבר בשפה פשוטה:** סקריפט ניקיון שמוחק קבצים זמניים מיותרים לפני יצירת קובץ ZIP נקי לגיבוי או להפצה.

---

## 5. כלי כיול, מילון, מפתחות ובדיקות (`tools/*` — 5 קבצים)

### 16. `tools/calibrate_multispectrum_pipeline.py` (164 LOC | 7.1 KB)
- **מפרט טכני רשמי:** סימולטור Monte-Carlo (100,000 בקשות) המדמה את הפייפליין הרב-צבעי (5 רצועות) לעומת הפייפליין הבינארי הישן ומוכיח `100.00%` Recall, `0.000%` FPR, ירידה של `74×` בקריאות L4 AI ושיפור של `46.5×` בזמן ממוצע.
- **הסבר בשפה פשוטה:** תוכנית פייתון שמריצה 100 אלף בקשות גלישה מדומות כדי להוכיח מתמטית שמנוע 5 הרצועות גם מהיר בהרבה וגם לא מפספס תוכן בעייתי.

### 17. `tools/compile_dictionary.py` (236 LOC | 8.0 KB)
- **מפרט טכני רשמי:** כלי הידור מילוני מילים (LDNOOBW) לקובץ בינארי דחוס בפורמט `MDIC` (`dictionary.dat`) הנטען ע"י `BinaryDictionary.cs` ב-`Magen.Inspect`, כולל נרמול וייצוא JSON אופציונלי.
- **הסבר בשפה פשוטה:** כלי שהופך רשימות מילים רגילות לקובץ בינארי מהיר (`dictionary.dat`) שמגן סורק בתוך אלפיות שנייה.

### 18. `tools/generate_recovery_keypair.py` (41 LOC | 1.7 KB)
- **מפרט טכני רשמי:** סקריפט פייתון (`cryptography`) המפיק זוג מפתחות RSA-2048 (`recovery_private.pem` בפורמט PKCS#8 ל-Apps Script ו-`recovery_public.pem` בפורמט SPKI ל-Magen). **הקשחת שלב 2 (`INFRA-16`):** נוספה הגבלת הרשאות `0o600` על המפתח הפרטי ב-POSIX ועודכנה ההנחיה ליעד המאובטח `%ProgramData%\Magen\secrets\recovery_public.pem` (בהתאם ל-`CORE-03`).
- **הסבר בשפה פשוטה:** סקריפט קצר שמייצר את צמד המפתחות הסודיים (ציבורי ופרטי) למנגנון שחזור הסיסמה.

### 19. `tools/parse_results.py` (301 LOC | 10.8 KB)
- **מפרט טכני רשמי:** מנתח קובצי תוצאות `.trx` של xUnit ו-CSV של בנצ'מרקים ומפיק דוחות `report.json` ו-`report.md` עם שערי SLA. **הקשחת שלב 2 (`INFRA-15`):** מתייחס כעת ל-`total == 0` ככישלון (`FAIL (NO TESTS EXECUTED)`, קוד יציאה `1`) למניעת דיווח "ירוק שקרי" ב-CI.
- **הסבר בשפה פשוטה:** כלי שקורא את תוצאות הבדיקות האוטומטיות ומכין דוח סיכום ברור (ולא נותן "עבר" אם לא רצו בדיקות).

### 20. `tools/run_tests.ps1` (85 LOC | 3.0 KB)
- **מפרט טכני רשמי:** עטיפת PowerShell להרצת `tests/Magen.Tests/Magen.Tests.csproj` עם ייצוא TRX וניקוי תהליכי `testhost` תקועים. תקין שוב לאחר תיקון `global.json` (`INFRA-04`).
- **הסבר בשפה פשוטה:** סקריפט שמריץ את כל הבדיקות האוטומטיות בלחיצה אחת ושומר את התוצאות לקובץ.

---

## 6. צינור אימון וייצוא מודלי AI (`training/*` — 4 קבצים)

### 21. `training/export_onnx.py` (219 LOC | 7.4 KB)
- **מפרט טכני רשמי:** כלי ייצוא מודל טקסט מ-PyTorch/Transformers ל-ONNX (`optimum`), קוונטיזציית `INT8`, העתקת טוקנייזר, בדיקת עשן ב-ONNX Runtime, וכתיבת קובץ `.sha256` תואם ל-`ModelIntegrity.cs`.
- **הסבר בשפה פשוטה:** סקריפט שמכווץ את מודל הבינה המלאכותית לגרסה קטנה ומהירה (`ONNX INT8`) שתרוץ על מעבד ביתי רגיל.

### 22. `training/prepare_dataset.py` (208 LOC | 7.5 KB)
- **מפרט טכני רשמי:** סקריפט הכנת מערך נתונים מאוזן (CSV/JSONL) עם נרמול טקסט ופיצול שכבתי (Stratified Split) ל-`train.jsonl` ו-`val.jsonl`.
- **הסבר בשפה פשוטה:** מנקה ומחלק דוגמאות טקסט לאימון ובחינה של מודל ה-AI בצורה הוגנת ומאוזנת.

### 23. `training/pyproject.toml` (30 LOC | 663 B)
- **מפרט טכני רשמי:** מניפסט תלויות Python לצינור האימון (`torch`, `transformers`, `onnxruntime`, `optimum`, `ruff`).
- **הסבר בשפה פשוטה:** רשימת חבילות הפייתון הנדרשות כדי להריץ את סקריפטי אימון המודל.

### 24. `training/train_text_classifier.py` (216 LOC | 6.9 KB)
- **מפרט טכני רשמי:** סקריפט Fine-Tuning ל-`dicta-il/dictabert` (או מודל רב-לשוני) לסיווג טקסט עברי/אנגלי עם שערי איכות (Accuracy/F1) לפני ייצוא.
- **הסבר בשפה פשוטה:** הסקריפט שמאמן את המודל העברי (DictaBERT) לזהות טקסט בעייתי בצורה מדויקת.

---

## 7. ארטיפקטים ומאגרי נתונים (`artifacts/*` — 5 קבצים)

### 25. `artifacts/dictionary-he-en.json` (136 LOC | 3.6 KB)
- **מפרט טכני רשמי:** מילון פיתוח/התחלה בעברית ואנגלית בסכמת `magen-dictionary/1` (משמש בסיס לפיתוח ובדיקות עד להזרקת חבילת מילון חתומה).
- **הסבר בשפה פשוטה:** קובץ מילון בסיסי בעברית ובאנגלית לזיהוי מילים חריגות בטקסט.

### 26. `artifacts/dynamic-filtering.json` (19 LOC | 995 B)
- **מפרט טכני רשמי:** תבנית זרע (Seed) בסכמת `magen-dynamic-profile/1` (`intensity: 50`, `storage_overrides`) הנטענת ע"י `DynamicProfileLoader.cs` כאשר לא קיים קובץ משתמש ב-`ProgramData`.
- **הסבר בשפה פשוטה:** קובץ הגדרות ברירת המחדל ההתחלתי של עוצמת הסינון (רמה 50 — מאוזן).

### 27. `artifacts/sni-bypass-il.json` (82 LOC | 2.3 KB)
- **מפרט טכני רשמי:** רשימת החרגות SNI בסכמת `magen-sni-bypass/1` הכוללת בנקים ישראליים, אתרי `.gov.il`, קופות חולים ובתי חולים (דומיינים בסיסיים עם `allowSubdomains: true`), נצרכת ע"י `SniBypassList` ב-`Magen.Inspect`.
- **הסבר בשפה פשוטה:** רשימת אתרים רגישים בישראל (בנקים, ממשלה, קופות חולים) שמגן מעביר ישירות בלי לפתוח את ההצפנה שלהם, לשמירה על פרטיות ואמינות.

### 28. `artifacts/trust-policy.json` (70 LOC | 2.5 KB)
- **מפרט טכני רשמי:** מסמך מדיניות אמון לתהליכים בסכמת `magen-trust-policy/2` הנטען ע"י `TrustPolicyLoader.Load` (`Pipeline.cs`): מפריד בין רכיבי Windows חתומים (`TrustedSystem`, דורש חתימה דיגיטלית) לבין דפדפנים (`UntrustedWeb` — בדיקה מלאה תמיד).
- **הסבר בשפה פשוטה:** קובץ החוקים שקובע אילו תוכנות מערכת של Windows (כמו עדכוני מערכת) מאומתות ומדלגות על בדיקה כבדה, בעוד דפדפנים נבדקים תמיד במלואם.

### 29. `artifacts/dns/magen-dns-341k-v2.2.tar.gz` (בינארי | 2.22 MB)
- **מפרט טכני רשמי:** ארכיון gzip-tar מאומת המכיל 3 קבצים: `magen-dns-blocklist-v2.2.txt` (5.94 MB), `magen-dns-whitelist-v2.2.txt` (332 KB), ו-`magen-dns-classified-summary.json` (9.75 KB) — סה"כ ~341 אלף דומיינים מסווגים לשימוש מקומי/אופליין.
- **הסבר בשפה פשוטה:** מאגר דחוס של כ-341 אלף כתובות אתרים (חסומים ומותרים) שמגן יכול לעבוד איתו במהירות גם בלי חיבור אינטרנט.

---

## 8. תיעוד קיים במאגר (`docs/*` — 3 קבצים קיימים + 4 מסמכי v2.6.2 Hardened)

### 30. `docs/IRON-DOCUMENTATION-RULE.md` (14 LOC | 1.6 KB)
- **מפרט טכני רשמי:** אמנת הממשל המחייבת תיעוד **מה (What) / איך (How) / למה (Why)** בכל שינוי קוד, XML docs, `README.md`, ADRs ודוחות QA.
- **הסבר בשפה פשוטה:** מסמך "כלל הברזל" שמחייב לתעד בצורה מסודרת כל פעולה והחלטה בפרויקט.

### 31. `docs/MAGEN-2.5-ARCHITECTURE-ADR-HE.md` (22 LOC | 3.6 KB)
- **מפרט טכני רשמי:** מסמך החלטות ארכיטקטורה היסטורי של מגן 2.5.0 (Phase 1 Unified Fast-Access Gate, הצפנת דפי AES-256-GCM, Blind Indexing ופינוי מודע-עלות AI). **עודכן בשלב 3 (`TESTDOC-14`):** נוספה כותרת אזהרה עליונה המציינת כי תקרת הדיסק `0–20 GB` הוחלפה (`SUPERSEDED`) בתקרת `0–4 GB` של גרסאות 2.6.1/2.6.2.
- **הסבר בשפה פשוטה:** מסמך הארכיטקטורה ההיסטורי של גרסה 2.5, עם הערת עדכון ברורה בראשו שמפנה לטווח ה-4 GB העדכני.

### 32. `docs/MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md` (43 LOC | 6.6 KB)
- **מפרט טכני רשמי:** מסמך ADR של מגן 2.6.1 המתעד את הפייפליין הרב-צבעי (5 רצועות), תיקון `ProbabilityToSignedPrior`, הוכחת הרוויה המדעית של `0–4 GB` (Zipf $\alpha=0.80$), ותוצאות סימולציית Monte-Carlo. **עודכן בשלב 3 (`TESTDOC-16`):** הוסרה ההפניה לקובץ רפאים (`Magen-2.6-Dev-QA-Control-Studio.html`) ונוספה הפניה למסמכי 2.6.2 Hardened.
- **הסבר בשפה פשוטה:** מסמך ההסבר המדעי של מנוע 5 הצבעים וגג ה-4 גיגה של הקש, מעודכן ללא קישורים שבורים.

---

## 9. חבילת הבדיקות האוטומטיות (`tests/Magen.Tests/*` — 23 קבצים)

### 33. `tests/Magen.Tests/Magen.Tests.csproj` (44 LOC | 2.3 KB)
- **מפרט טכני רשמי:** פרויקט הבדיקות המאוחד (`net10.0-windows`, `x64`, `C# 14`, `TreatWarningsAsErrors=true`, `OutputType=Exe`) המפנה לכל 8 פרויקטי המקור (`Magen.AI.Worker` תחת extern alias `aiworker`), `xunit.v3 4.0.3`, `xunit.runner.visualstudio 3.0.2`, `CsCheck 4.1.0`, `TngTech.ArchUnitNET 0.13.4` ו-`ProtectedData 10.0.0`.
- **הסבר בשפה פשוטה:** קובץ ההגדרה המרכזי שמחבר את כל מודולי מגן לפרויקט בדיקות אוטומטיות אחד.

### 34. `tests/Magen.Tests/AiModuleTests.cs` (136 LOC | 12 בדיקות)
- **מפרט טכני רשמי:** בדיקות יחידה לטבלת האמת של `AdmissionControl` (יציאה דטרמיניסטית, סינון מחלקות אלמנטים, אזור אפור, `SafeDefaultBlock` בעומס יתר, היסט Headless) ולמנועי `TextEngine`/`ImageEngine`/`VideoEngine`.
- **הסבר בשפה פשוטה:** מוודא ששער הכניסה ל-AI מחליט נכון מתי לשלוח תוכן לבדיקה כבדה ומתי לחסום בבטחה בעומס.

### 35. `tests/Magen.Tests/ArchitectureTests.cs` (288 LOC | 17 מקרים)
- **מפרט טכני רשמי:** אוכף 5 חוקי ברזל ארכיטקטוניים בזמן CI באמצעות `ArchUnitNET` ו-Reflection: (1) בידוד תלויות בין מודולים, (2) מחלקות פנימיות בלבד מחוץ ל-DI/MessagePack, (3) `unsafe` רק תחת `Native`, (4) ממשקים ציבוריים רק ב-`Magen.Shared`, (5) קבועים מספריים רק ב-`Constants.cs` (+ Whitelist).
- **הסבר בשפה פשוטה:** "שוטר הארכיטקטורה" שמוודא שאף מפתח לא שובר את גבולות הבידוד והאבטחה של הפרויקט.

### 36. `tests/Magen.Tests/AuditRemediationTests.cs` (246 LOC | 11 בדיקות)
- **מפרט טכני רשמי:** בדיקות רגרסיה (חלק א') לממצאי ביקורת אבטחה: `ModelIntegrity.TryVerify` (SHA-256 + Ed25519), חפיפת גבול חבילות ב-`TextScoringEngine.CountFlaggedWordsStreaming` (אנגלית ועברית), `MutualSupervisionPolicy`, ו-`SandboxRestartPolicy`.
- **הסבר בשפה פשוטה:** מוודא שמודלי AI מאומתים בחתימה קריפטוגרפית ושמילים חסומות שמתפצלות בין חבילות רשת עדיין מזוהות.

### 37. `tests/Magen.Tests/AuditRemediationTests.PartB.cs` (129 LOC | 3 בדיקות, Windows-native)
- **מפרט טכני רשמי:** בדיקות רגרסיה (חלק ב') ל-`MmfRingBufferChannel`: זיכרון משותף (`MemoryMappedFile`) + אירועי השלמה (`EventWaitHandle`), פסיקות מאוחרות בחלון חסד, ופינוי תאים ישנים (מעודכן להחתמת `OffResultJobTag` בעקבות `AI-02`).
- **הסבר בשפה פשוטה:** בודק את ערוץ התקשורת המהיר בזיכרון בין הליבה לתהליך ה-AI המבודד ב-Windows.

### 38. `tests/Magen.Tests/CompositionRootDiTests.cs` (126 LOC | 7 מקרים)
- **מפרט טכני רשמי:** בונה מיכלי DI אמיתיים (`ValidateOnBuild=true`, `ValidateScopes=true`) הזהים ל-`Magen.Core/Program.cs` ו-`Magen.Watchdog/Program.cs` ובודק ולידציית `DnsOptions.IsValid()`.
- **הסבר בשפה פשוטה:** מוודא שכל החיבורים הפנימיים בין רכיבי המערכת שלמים ותקינים בהפעלה.

### 39. `tests/Magen.Tests/CoreModuleTests.cs` (223 LOC | 19 מקרים)
- **מפרט טכני רשמי:** בדיקות למודול 5 (`Magen.Core`): קידוד/פענוח `HeartbeatCodec`, אימות PBKDF2-SHA256 ב-`UninstallVerifier`, ומסגור MessagePack מאובטח (`64 KB` תקרה, דחיית פקודות לא מוכרות והגנת הסרה) ב-`IpcCommandListener`.
- **הסבר בשפה פשוטה:** בודק את "פעימות הלב" לשומר הראש, את אימות סיסמת ההסרה, ואת ערוץ הפקודות הפנימי.

### 40. `tests/Magen.Tests/FinalSecurityRegressionTests.cs` (504 LOC | 14 מקרים)
- **מפרט טכני רשמי:** חבילת רגרסיית אבטחה: דחיית מפתחות Ed25519 חלשים/פגומים, נעילת Backoff ב-`DpapiMachineSecretStore`, קודי יציאה של `--verify-uninstall`, בדיקות TCP חיות ל-`LoopbackConfigApi` (CORS, `X-Magen-Token`, `/api/audit/recent`, וסירוב ל-`failsafe: "open"`).
- **הסבר בשפה פשוטה:** בודק הגנות נגד ניסיונות פריצה, ניחוש סיסמאות, גישה זרה ל-API המקומי וניסיונות לכבות את מצב Fail-Closed.

### 41. `tests/Magen.Tests/Http11MitmRegressionTests.cs` (146 LOC | 5 בדיקות)
- **מפרט טכני רשמי:** בדיקות למסגור HTTP/1.1: אי-כפילות `\r\n` בכותרות משוכתבות, שימור UTF-8 עברי ב-`ChunkedDecoder` חתוך באמצע תו, וסף חסימה ב-`HtmlBodyInspector`.
- **הסבר בשפה פשוטה:** מוודא שהמתווך המקומי לא מקלקל עברית באתרים וחוסם דפים בעייתיים בדיוק רב.

### 42. `tests/Magen.Tests/InterceptionWireTests.cs` (244 LOC | 15 מקרים)
- **מפרט טכני רשמי:** בדיקות רשת ברמת הפרוטוקול וה-ABI: `PacketOps.ApplyOutboundNat` (`127.0.0.1`), Checksum לפי RFC-1071 (IPv4/TCP/UDP), `Marshal.SizeOf<WindivertAddress>() == 80`, וניתוב `TrafficRouter` ל-DNS/DoT/QUIC/IPv6.
- **הסבר בשפה פשוטה:** בודק שהפניית חבילות הרשת והחישובים הבינאריים שלהן מדויקים עד הבית האחרון.

### 43. `tests/Magen.Tests/Magen22UnifiedAndDomTests.cs` (434 LOC | 11 בדיקות)
- **מפרט טכני רשמי:** בדיקות מגן 2.2: הפצת מדיניות מונוטונית 0–100 ב-`UnifiedPolicyCoordinator`, סינון כירורגי ב-`DomTreeSurgicalFilter` על 7 רכיבי מדיה, 4 שומרי Hard-Negative ב-`PixelHeuristicsEngine`, זיהוי HLS/DASH ב-`VideoStreamExtractor`, ואימות Ed25519 על `vocab.txt`.
- **הסבר בשפה פשוטה:** מוודא ששינוי מחוון הצניעות משפיע על כל המערכת, שמדיה בעייתית מטושטשת/מוסרת נקודתית, ושאין חסימות שווא על איורים ופורטרטים.

### 44. `tests/Magen.Tests/ModestyCalibrationAndVideoTests.cs` (609 LOC | 30 מקרים)
- **מפרט טכני רשמי:** בדיקות טבלת הכיול ההלכתית (101 נקודות ו-6 רמות), דחיית מרקמי עץ/חול/לבנים (`Laplacian`), סורק הווידאו `FastVideoFrameScanner` ו-`TemporalSkinAccumulator`, ונרמול וקטורי טקסט ב-`OnnxTextScorer` (הערה: 3 בדיקות WordPiece כאן בודקות עותק ייחוס; הייצור נבדק ישירות ב-`Wave2B` ו-`Wave28`).
- **הסבר בשפה פשוטה:** בודק את עקומת הצניעות ההלכתית (0–100) ואת אלגוריתם זיהוי העור והווידאו.

### 45. `tests/Magen.Tests/SecurityRegressionTests.cs` (254 LOC | 11 מקרים)
- **מפרט טכני רשמי:** בדיקות נעילת אבטחה: `ServiceSecurity.BuildHardenedSddl`, `TrustPolicyLoader` Fail-Closed על ערכי `grantedTrust` שגויים, הגנת XSS ב-`CssInjector`, `DualScoringEngine` נגד הצפת מילים חיוביות, ודחיית `PUT` לא מאומת.
- **הסבר בשפה פשוטה:** נועל הגנות אבטחה מרכזיות כדי ששדרוגים עתידיים לא יחזירו פרצות שתוקנו.

### 46. `tests/Magen.Tests/VisionScorerContractTests.cs` (232 LOC | 11 מקרים, Windows-native)
- **מפרט טכני רשמי:** בדיקות חוזה התוויות של `OnnxVisionScorer` (`0..2` Allow; `3..4`/Unknown Block) מול מודל ONNX סינתטי, ו-Fail-Closed של `HeuristicVisionScorer` על תמונות פגומות.
- **הסבר בשפה פשוטה:** מוודא שמנוע הראייה מזהה נכון תוויות מותרות וחסומות וחוסם בבטחה קובצי תמונה פגומים.

### 47. `tests/Magen.Tests/Wave24AvComplianceTests.cs` (272 LOC | 13 מקרים)
- **מפרט טכני רשמי:** 11 בדיקות תאימות לאנטי-וירוס ו-Windows Defender: ברירת מחדל `WfpAndSystemProxy` ללא דרייבר, DACL אופציונלי בלבד, אפס `CREATE_SUSPENDED`/`ResumeThread`, חריגי Defender/CRL-OCSP, גרסאות `Directory.Build.props` (`2.6.2`) ומניפסטים, ואפס מחרוזות חשודות ב-`src/`.
- **הסבר בשפה פשוטה:** מבטיח שהתוכנה תישאר נקייה לחלוטין מהתראות שווא של Windows Defender ואנטי-וירוסים.

### 48. `tests/Magen.Tests/Wave24UltraFunnelTests.cs` (530 LOC | 10 מקרים)
- **מפרט טכני רשמי:** בדיקות שכבת Ultra-Funnel: `ShardedDiskVerdictStore` (CRC32C, PolicyEpoch, מונוטוניות עוצמה), `UrlPrefixRuleStore`, `PerceptualHashIndex` (dHash + MIH), `PersistentSignedProcessTrustLedger` (anti-TOCTOU), `DomainVerdictEngine`, ו-`PipelinePriorFusion`.
- **הסבר בשפה פשוטה:** בודק את כל מנגנוני ההאצה והמטמון שהופכים את מגן למהיר במיוחד.

### 49. `tests/Magen.Tests/Wave25EncryptedAiCacheTests.cs` (461 LOC | 11 בדיקות)
- **מפרט טכני רשמי:** בדיקות הקש המוצפן: AES-256-GCM פר-דף וזיהוי שינוי של בית בודד, Blind Indexing (`HMAC-SHA256-128`), מצב `0 GB` ללא קבצים, `ResizeQuotaBytes` חי וגג `4 GB` (`4096 MB`), פינוי מודע-עלות AI, `PerShardCuckooFilter`, ו-`SiteReputationStore`.
- **הסבר בשפה פשוטה:** מוודא שהקש בדיסק מוצפן היטב, שאי אפשר לשחזר ממנו היסטוריית גלישה, ושגג ה-4 גיגה נאכף.

### 50. `tests/Magen.Tests/Wave26MultiSpectrumPipelineTests.cs` (118 LOC | 5 בדיקות)
- **מפרט טכני רשמי:** בדיקות הפייפליין הרב-צבעי: `ProbabilityToSignedPrior`, העלאה/הורדה דו-כיוונית ב-`PipelineEvidenceEnvelope`, חסימה מהירה בהצלבת חשדות (`RedConfirmedBlock`), שימור סריקת מדיה ב-`TealLowRisk`, ופליטת רצועות ב-`UnifiedFastAccessGate`.
- **הסבר בשפה פשוטה:** בודק שמנוע 5 הצבעים משנה רמות חשד בצורה חכמה לשני הכיוונים.

### 51. `tests/Magen.Tests/Wave27SecurityRecoveryAndUpdatesTests.cs` (214 LOC | 4 בדיקות)
- **מפרט טכני רשמי:** בדיקות גל 27 (2.6.2): הקמת והחלפת סיסמה + מפתח אופליין, שחזור RSA-2048 (`MAGEN-R1`) חד-פעמי נגד Replay/Tamper/Expiry, הצפנת רשימות `MGD2` והגדרות `MGC2`, ו-`RuntimeUpdatePolicyGate` (`StrictZeroOutboundMode`).
- **הסבר בשפה פשוטה:** בודק את מערכת הסיסמה, שחזור ה-RSA, ההצפנה של הרשימות האישיות ומתג אפס-יציאה-לרשת.

### 52. `tests/Magen.Tests/Wave2ARegressionTests.cs` (241 LOC | 8 בדיקות)
- **מפרט טכני רשמי:** רגרסיות גל 2A: גודל `FWPM_FILTER0 == 200`, עקיפה עצמית (`SelfPid`), `ReverseNatTable`, פיצול IPv4, `PipelinePriorFusion`, שימור `<script>`/`<svg>` ב-DOM, WebSocket/gzip, וניקוי תווים בלתי נראים בעברית.
- **הסבר בשפה פשוטה:** מוודא שתאימות מול Windows, WebSocket, דחיסת gzip ועברית נשמרת בלי תקלות.

### 53. `tests/Magen.Tests/Wave2BRegressionTests.cs` (358 LOC | 12 בדיקות)
- **מפרט טכני רשמי:** רגרסיות גל 2B: הפצת מדיניות חיה ל-DNS/AI, אפס אזעקות שווא ב-`BinaryFuseFilter`, `RadixRuleSet`, אטומיות `NativeRingAtomics`, בדיקת `WordPieceTokenizer` אמיתי, `MultimodalRouter`, מניעת Path Traversal במודלים, והגבלת שורות ב-`AdminAuditApi`.
- **הסבר בשפה פשוטה:** בודק שהעדכונים החיים, פילטר הדומיינים, טוקנייזר העברית והגנת הנתיבים עובדים ללא רבב.

### 54. `tests/Magen.Tests/Wave3HotfixRegressionTests.cs` (363 LOC | 8 בדיקות)
- **מפרט טכני רשמי:** רגרסיות גל 3.5: מסנן `WinDivertBoundary`, שימור `IfIdx`/`SubIfIdx` ב-NAT, חסימת עקיפת TCP/53, החזרת `ArrayPool` אידמפוטנטית, הזרמת HTML דחוס >4 MB, שימור `103 Early Hints`, והסלמת תמונות אפורות ל-`InferImageAsync`.
- **הסבר בשפה פשוטה:** נועל 7 תיקוני חירום חשובים בתקשורת רשת, זיכרון והזרמת דפים גדולים.

### 55. `tests/Magen.Tests/Wave28ComprehensiveQaHardeningTests.cs` (קובץ הבדיקות החדש של שלב 2 — Wave 28)
- **מפרט טכני רשמי:** חבילת בדיקות ההקשחה המקיפה שנבנתה בעקבות ביקורת שלב 1 ושלב 2 (`da_01`–`da_04`): מכסה TCP חי ל-`/api/auth/*` (`CORE-01`/`INFRA-01`), מניעת Torn Reads ב-`RuntimeUpdatePolicyGate` (`SHRD-03`), מונוטוניות `Sigmoid` ב-`±20` ו-NaN Fail-Safe (`SHRD-01`/`SHRD-06`), `FWP_BYTE_BLOB_TYPE == 12` ומשקל דינמי `0` ב-WFP (`INT-01`/`INT-02`), דחיית פרגמנטים ב-`PacketOps` (`INT-09`/`INT-10`), `PolicyBlocked` לפני פנקס תהליכים (`INT-04`), חסימת `resultTag == 0` ו-`Enum.IsDefined` בטוח (`AI-02`/`AI-08`), אי-רעילת קש L0.5 בשגיאת AI ו-`SniExtractor` ללא רקורסיה (`MITM-04`/`MITM-07`), עומס מקבילי ו-`CsCheck` Fuzzing (`TESTDOC-04`/`05`/`06`).
- **הסבר בשפה פשוטה:** חבילת הבדיקות החדשה שנועלת את כל עשרות התיקונים שבוצעו בסבב ההקשחה של מגן 2.6.2 כדי שבאף גרסה עתידית הם לא יחזרו.

---

## 10. קובצי שורש, בנייה ופתרון (`Root & Build` — 6 קבצים)

### 56. `build.ps1` (233 LOC | 9.9 KB)
- **מפרט טכני רשמי:** סקריפט הבנייה, הבדיקה, הפרסום והחתימה הראשי (`Release|x64`) עם הגנת `-VMOnly`, בידוד משתני סביבה של .NET 10, וחתימת Authenticode/TrustedSigning אך ורק על קובצי `Magen*.exe`/`Magen*.dll` (ללא דריסת חתימות Microsoft/צד ג').
- **הסבר בשפה פשוטה:** סקריפט הבנייה הראשי שמהדר את כל הפרויקט, מריץ בדיקות וחותם דיגיטלית על הקבצים.

### 57. `Merge-And-Build-Magen-Final.ps1` (925 LOC | 37.6 KB)
- **מפרט טכני רשמי:** סקריפט מיזוג שכבות היסטורי מגרסה Magen 2.1 (אימות SHA-256 ומיזוג תיקיות Drive). אינו בשימוש ב-v2.6.2 (מסומן להשהיה/ארכיון לפי `INFRA-17`).
- **הסבר בשפה פשוטה:** סקריפט ישן מתקופת גרסה 2.1 ששימש למיזוג קבצים מ-Google Drive; לא נדרש כיום.

### 58. `global.json` (7 LOC | 111 B)
- **מפרט טכני רשמי:** מקבע `.NET SDK 10.0.100` (`rollForward: latestFeature`, `allowPrerelease: false`). **הקשחת שלב 2 (`INFRA-04`):** הוסר בלוק `"test": { "runner": "Microsoft.Testing.Platform" }` כך ש-`dotnet test` יעבוד חלק בכל סקריפטי ה-CI עם VSTest + `xunit.runner.visualstudio`.
- **הסבר בשפה פשוטה:** מגדיר למערכת הבנייה לעבוד עם .NET 10 בצורה עקבית ותקינה מול מריץ הבדיקות.

### 59. `README.md` (קובץ השער הראשי)
- **מפרט טכני רשמי:** דף הכניסה של המאגר. **עודכן בשלב 3 (`TESTDOC-15/16/17`):** מציג את Magen 2.6.2 Hardened, כלל הברזל לתיעוד, מנוע 5 הרצועות, גג 0–4 GB, שחזור RSA-2048 (`MAGEN-R1`), הצפנת `MGD2`/`MGC2`, `RuntimeUpdatePolicyGate`, הוראות בנייה/בדיקה, וקישורים מלאים לקטלוגים (חלקים 1–3) ולדוח ה-QA/DA (ללא קישור הרפאים הישן).
- **הסבר בשפה פשוטה:** דף הפתיחה של הפרויקט שנותן תמונת מצב עדכנית ומלאה של מגן 2.6.2 וקישורים לכל המסמכים.

### 60. `src/Directory.Build.props` (28 LOC | 1.4 KB)
- **מפרט טכני רשמי:** הגדרות MSBuild משותפות לכל פרויקטי `src/`: `net10.0-windows`, `LangVersion 14`, `x64`, `TreatWarningsAsErrors=true`, ללא `AllowUnsafeBlocks` גלובלי. **הקשחת שלב 2 (`INFRA-10`/`TESTDOC-13`):** הגרסה הועלתה מ-`2.6.0` ל-`2.6.2` (`AssemblyVersion`/`FileVersion: 2.6.2.0`).
- **הסבר בשפה פשוטה:** קובץ ההגדרות האחיד שמכתיב גרסה `2.6.2` וכללי איכות מחמירים (אפס אזהרות) לכל מודולי הקוד.

### 61. `src/Magen.sln` (68 LOC | 4.6 KB)
- **מפרט טכני רשמי:** קובץ ה-Solution של Visual Studio המאגד את כל 9 הפרויקטים (`Magen.Shared`, `Magen.Interception`, `Magen.FastPath`, `Magen.Inspect`, `Magen.AI`, `Magen.AI.Worker`, `Magen.Core`, `Magen.Watchdog`, `Magen.Tests`) בתצורות `Debug|x64` ו-`Release|x64`.
- **הסבר בשפה פשוטה:** קובץ הפתרון הראשי שפותחים ב-Visual Studio או בונים דרך `dotnet` כדי לנהל את כל הפרויקטים יחד.
