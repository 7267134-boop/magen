> **[HISTORICAL / SUPERSEDED BY Magen v3.7.3]** מסמך זה נשמר לארכיון היסטורי (כלל Zero-Deletion). לתיעוד העדכני של `v3.7.3` עיין ב-`docs/system_design.md`, `docs/ALGORITHMIC-LAYER-SPEC-HE.md`, `docs/DB-CACHE-EVICTION-SPEC-HE.md` ו-`docs/STAGE-IO-CONTRACTS-HE.md`.

# דוח-העל: ביקורת QA, איפכא מסתברא (Devil's Advocate) והקשחת Magen 2.6.2 Hardened

- **גרסה מוסמכת:** Magen 2.6.2 Hardened (`.NET 10.0` / `C# 14` / `Release x64` / `AV-Safe`)
- **תאריך:** 29 בנובמבר 2026
- **ציות לכלל הברזל לתיעוד (`docs/IRON-DOCUMENTATION-RULE.md`):** מסמך זה מתעד את **מה (What)** נמצא ותוקן, **איך (How)** נבנו ההגנות והבדיקות, ו-**למה (Why)** חלק מההצעות אושרו, צומצמו, נדחו או נפסלו — בשפה טכנית מדויקת לצד הסבר בהיר בעברית.

---

## 1. תקציר מנהלים (בשפה פשוטה וטכנית)

במסגרת ההכנה לשחרור **Magen 2.6.2 Hardened** הופעל תהליך ביקורת תלת-שלבי חסר-תקדים על **100% מקובצי המאגר (196 קבצים)**:
1. **שלב 1 — נחיל ביקורת של 10 סוכני QA בקריאה-בלבד:** עברו שורה-אחר-שורה על כל 196 הקבצים במאגר (קוד, מתקינים, UI, פורטל שחזור, סקריפטים, בדיקות ותיעוד) והעלו **~210 ממצאים גולמיים** (ללא סינון מוקדם).
2. **שלב 2 — בקרת "איפכא מסתברא" (4 סוקרי Devil's Advocate) + מימוש מבוקר:** 4 סוקרים ספקניים בדקו כל ממצא מול הקוד האמיתי, מול חוקי `ArchitectureTests.cs` (בפרט Rule 3 ו-Rule 5), מול `Wave24AvComplianceTests.cs`, ומול הבדיקות הקיימות. רק ממצאים מאומתים (`APPROVE` / `APPROVE-SCOPED`) מומשו — **מעל 75 קבצים הוקשחו בפועל**, תוך **דחייה אקטיבית של הצעות שהיו שוברות בדיקות, תאימות AV או את ארכיטקטורת המקור**.
3. **שלב 3 — תיעוד מלא (כלל הברזל):** נוצר קטלוג מלא קובץ-אחר-קובץ (חלקים 1–3) עם מפרט טכני והסבר בעברית פשוטה, עודכנו `README.md` וה-ADRs, וננעל דוח זה.

---

## 2. שלב 1 — סקירת נחיל 10 סוכני ה-QA (196 קבצים, ~210 ממצאים)

| # | צוות ביקורת שלב 1 | תחום כיסוי | קידומת ממצאים | עיקרי הממצאים הגולמיים |
| :---: | --- | --- | :---: | --- |
| 1 | `01_core_watchdog_qa` | `Magen.Core` + `Magen.Watchdog` (19 קבצים) | `CORE-01..20` | ניתוב `/api/auth/*` תקוע בתוך `OPTIONS` (404 חי); הצפנת `MGC2` לא מחוברת ב-DI; `recovery_public.pem` בתיקייה לא מוגנת; timeout של 5s הורג את לולאת ה-IPC; Watchdog reset של 6 הפעלות. |
| 2 | `02_fastpath_storage_qa` | `Magen.FastPath` Storage & Crypto | `STOR-01..34` | שימוש חוזר ב-Nonce ב-AES-GCM; מירוץ `ObjectDisposedException` ב-`AesGcm`; שאריות Shards בכיווץ; `DynamicStatePersistence` ברירת מחדל plaintext; דליפת תור ב-LRU וגלישת `int` ב-`PerceptualHashIndex`. |
| 3 | `03_fastpath_dns_updates_qa` | `Magen.FastPath` DNS & Updates | `DNS-01..15` | עקיפת `StrictZeroOutboundMode` בהפעלה; דריסת רשימה מלאה בכשל חלקי; הפניות HTTPS→HTTP אוטומטיות; חוסר חיפוש Suffix לתת-דומיינים ב-BinaryFuse; אי-התאמת מפתח BlindKey ב-L0.5; הרעלת UDP TXID. |
| 4 | `04_inspect_mitm_qa` | `Magen.Inspect/MitmProxy/*` | `MITM-01..30` | הברחת Chunked ב-Keep-Alive; `ReadWithTimeoutAsync` ללא timeout אסינכרוני אמיתי; עקיפת `Content-Type` בתת-מחרוזת; הרעלת קש L0.5 בשגיאת AI; רקורסיה אינסופית ב-`SniExtractor`. |
| 5 | `05_inspect_engines_qa` | `Magen.Inspect` Engines/DOM/Video | `INSP-01..18` | עקיפת CSS `data:image;base64` ב-DOM; גלישת `long` ב-MP4 `mdat`; $O(n^2)$ DoS בתגיות לא סגורות; ניקוד עברי ו-BiDi ב-`TextScoringEngine`; OOM בתמונות ענק; חוסר נעילת `_scanGate` ב-`MagenInspectV3Bridge`. |
| 6 | `06_shared_math_contracts_qa` | `Magen.Shared` (19 קבצים) | `SHRD-01..18` | זליגת `NaN` ב-`Sigmoid`/`Logit` (נפילה ל-`GreenClean`) ואי-מונוטוניות ב-`±20`; חסימה קשיחה בלתי נגישה (`0.98 < 0.99`); Torn Reads ב-`RuntimeUpdatePolicyGate`; יציאת `null` מ-`try/catch` ב-`PipelineRunner`; תיעוד 4GB/20GB ישן. |
| 7 | `07_ai_worker_ipc_qa` | `Magen.AI` + `Magen.AI.Worker` | `AI-01..15` | נפילה שקטה ל-`HashBaselineScorer` במודל מושחת; מירוץ Commit ו-`ResultJobTag == 0`; דליפת Handle ב-MMF; הזרקת ארגומנט `RingName` וחוסר Job Object; קריסת `Enum.IsDefined` על `int`/`byte` ב-`ReadResult`. |
| 8 | `08_interception_native_qa` | `Magen.Interception` + `Native/*` | `INT-01..20` | קבוע Win32 שגוי `FWP_BYTE_BLOB_TYPE = 6` במקום `12`; מסנן DENY-ALL דינמי במשקל `15` במקום `0`; מפתח HMAC צפוי בפנקס התהליכים; `PolicyBlocked` אחרי הפנקס; פרגמנטים ב-IPv4/IPv6. |
| 9 | `09_ui_recovery_infra_qa` | `ui/`, `recovery-portal/`, `installer/`, `tools/`, `training/`, `scripts/`, `artifacts/` (34 קבצים) | `INFRA-01..20` | 14 רכיבי HTML חסרים ב-`ui/index.html`; DOM XSS ב-`innerHTML`; `global.json` MTP שובר `dotnet test`; זיוף `Reply-To` ב-`Code.gs`; באג `NaN` בתוקף בפורטל; 0 בדיקות = `PASS` ב-`parse_results.py`. |
| 10 | `10_tests_docs_audit_qa` | `tests/Magen.Tests/*` (22) + `docs/` + `README.md` | `TESTDOC-01..20` | בדיקות WordPiece בודקות עותק פרטי; `Wave27` לא בודק נעילת סיסמה; 0 שימוש ב-`CsCheck`; סחף גרסאות (`2.5.0`/`2.6.0`/`2.6.1`/`2.6.2`); קובץ רפאים `Control-Studio.html`; חוסר קטלוג קבצים. |

---

## 3. שלב 2 — בקרת "איפכא מסתברא" (Devil's Advocate) — מה אושר, מה צומצם, מה נדחה ולמה

### למה הופעלה בקרת "איפכא מסתברא"? (Why)
סוקרים אוטומטיים נוטים לעיתים להציע תיקונים אגרסיביים שעלולים **לשבור בדיקות קיימות, להפר כללי AV-Safe, לשבור תאימות לאחור, או לפגוע באתרים לגיטימיים (Over-Blocking)**. ארבעת סוקרי ה-DA (`da_01`–`da_04`) בדקו כל ממצא מול הקוד והטסטים והכריעו:

### א. החלטות מפתח שבהן ה-DA בלם הצעות מסוכנות (`REJECT` / `DEFER` / `SCOPED`)
1. **נדחה `CREATE_SUSPENDED` / `ResumeThread` ב-`SandboxLauncher.cs` (`AI-04`):** סוכן שלב 1 הציע להפעיל את תהליך ה-AI מושהה כדי לחבר Job Object. סוקר `da_04` עצר זאת כי `Wave24AvComplianceTests.cs:104-105` **אוסר במפורש** תבנית זו (זיהוי שווא של Process Hollowing באנטי-וירוסים). **הפתרון שאושר:** שיוך Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) מיד לאחר `CreateProcessW`, ללא `CREATE_SUSPENDED`.
2. **נדחתה העלאת `DiskCacheMb` ל-20 GB (`CORE-13` / `SHRD-05`):** סוכן שלב 1 חשב שגג `4096 MB` הוא באג. סוקרי `da_01` ו-`da_03` הוכיחו מול `Constants.cs:114` ו-`Wave25EncryptedAiCacheTests.cs:199` ש-**4 GB הוא גג הרוויה המדעי המכוון של מגן 2.6.1/2.6.2**, ותיקנו רק את הערות ה-XML הישנות (`20 GB -> 4 GB`).
3. **נדחה שינוי חתימת `UninstallVerifier.SeedPassword` (`CORE-12`):** הפיכת `protect` לפרמטר חובה הייתה שוברת מיידית 4 בדיקות קיימות ב-`CoreModuleTests.cs:53,60,70,77`.
4. **נדחתה המצאת מודל `text_dictabert_int8.onnx` (`AI-01`) ונדחה פענוח וידאו FFmpeg ב-2.6.2 (`INSP-02`):** אלו משימות אריזה/ארכיטקטורה ל-v2.7/v3.0; בשלב 2 תוקן מנגנון ה-Fail-Closed במודל מושחת (`FailClosedPayloadScorer`) מבלי לשבור הזרמת וידאו לגיטימית.
5. **נדחתה חסימה גורפת של תמונות/HTML מעל 4 MB (`MITM-04`) והסרת היתרי CRL/OCSP ב-WFP (`INT-05`):** חסימת תמונות >4 MB הייתה שוברת אתרי חדשות/צילום לגיטימיים, והסרת CRL/OCSP הייתה פוגעת ב-Windows Defender ובאימות תעודות.
6. **נדחתה הטמעת מפתח RSA קבוע אחד בקוד (`CORE-03`) ודגל `INFRA-12`:** ארכיטקטורת השחזור של מגן 2.6.2 היא Self-Hosted חינמית שבה כל מפעיל יוצר מפתח משלו; לכן הפתרון המדויק היה העברת `recovery_public.pem` לתיקיית `secrets\` (הרשאות SYSTEM בלבד) + אכיפת `KeySize >= 2048`.
7. **אכיפת `ArchitectureTests` Rule 3 ו-Rule 5:** בכל 75+ הקבצים שתוקנו לא נוסף אף `const` מספרי מחוץ ל-`Constants.cs` (ולא נכתבה המילה `unsafe` מחוץ ל-`Native`).

### ב. עיקרי ההקשחות שאושרו ומומשו בפועל בשלב 2 (`impl_01` – `impl_04`)
- **ליבה, אימות, UI ושחזור (`impl_01` — 16 קבצים):**
  - תיקון קריטי `CORE-01`/`INFRA-01`: העברת `/api/auth/*` אל מחוץ ל-`OPTIONS` אל שלב 6 המאומת ב-`LoopbackConfigApi.cs`.
  - חיבור מפתח הצפנה `MGC2` (עטוף DPAPI) ב-DI, תפיסת `CryptographicException`, טעינת הגדרות אוטומטית בהפעלה (`HydratePersistedConfig`), והסרת דומיינים שנמחקו מ-`DynamicListStore` (`CORE-02/06`).
  - אימות מפתח RSA-2048 פעם אחת בבנאי, קשירת `expectedEmailHashHex`, תקרת 32 אתגרים, וחד-פעמיות מפתח אופליין (`CORE-03/07/08/11`).
  - תיקון לולאת `IpcCommandListener` (מניעת קריסה ב-timeout של 5s ו-`try/catch` סביב `ServiceSecurity.Restore`), תיקון `ReadLineAsync` ב-`MagenWatchdogService`, ונעילה + probe יחיד ב-`WatchdogArbiter` (`CORE-04/09/10/14`).
  - השלמת 14 רכיבי ה-DOM + פאנל עדכונים ב-`ui/index.html`, חיסול DOM XSS (`innerHTML -> createTextNode`), והקשחת `Code.gs` נגד זיוף `Reply-To` ובאג `NaN` (`INFRA-02/03/07/08/20`).
  - הסרת MTP מ-`global.json`, הקשחת `parse_results.py` ו-`generate_recovery_keypair.py`, ועדכון גרסה אחיד ל-`2.6.2` (`INFRA-04/10/15/16`).
- **מטמון מוצפן, אחסון ו-DNS (`impl_02` — 20 קבצים ב-`Magen.FastPath`):**
  - חיסול שימוש חוזר ב-Nonce (קידומת CSPRNG 64-bit + מונה 32-bit), `CipherHolder` אטומי למניעת `ObjectDisposedException`, מחיקת Shards עודפים ב-Resize, חסימת Downgrade ל-v4/plaintext, וניתוב `PutCostAware` ל-Hot LRU (`STOR-01..06/11/12/16/17/21/22/27`).
  - אכיפת `RuntimeUpdatePolicyGate` גם ב-`ConnectCallback` וב-`DelayUntilNextRefresh`, הגנת כיווץ חלקי >50%, חסימת הפניות HTTPS→HTTP, הליכת Suffix ב-`BinaryFuseFilter` באפס הקצאות, אחידות `ComputeBlindKey`, קדימות `L1_DnsBlock`, וניקוי דטגרמות UDP ישנות (`DNS-01..14`).
- **מתמטיקה משותפת, MITM וסינון תוכן (`impl_03` — 11 קבצים ב-`Magen.Shared` + 13 קבצים ב-`Magen.Inspect`):**
  - מונוטוניות מלאה של `Sigmoid` ב-`±20`, חסימת זליגת `NaN` ל-`GreenClean` (מעבר בטוח ל-`OrangeHighSuspicion`), מניעת Torn Reads ב-`RuntimeUpdatePolicyGate` דרך `GateState` אטומי, ותפיסת `null`/timeout פנימי כ-Fail-Closed ב-`PipelineRunner` (`SHRD-01..12`).
  - מניעת הברחת Chunked (`bytesConsumed`), timeout אסינכרוני אמיתי ב-`KestrelMitmProxy`, התאמת `Content-Type` מדויקת, מניעת הרעלת קש L0.5 בשגיאת AI, חיסול רקורסיה אינסופית ב-`SniExtractor`, והקשחות DOM/CSS/MP4/Niqqud/SKBitmap OOM/V3Bridge (`MITM-01..08/10/16/17/18`, `INSP-01/03..11/16/17`).
- **AI, Worker ויירוט רשת Native (`impl_04` — 22 קבצים ב-`Magen.AI*` ו-`Magen.Interception`):**
  - תיקון ABI קריטי `FWP_BYTE_BLOB_TYPE = 12` (במקום `6`) ומשקל `0` למסנן DENY-ALL דינמי (`INT-01/02`), מפתח DPAPI לפנקס תהליכים, העברת `PolicyBlocked` לפני הפנקס, זיהוי דפדפן משונה-שם (`OriginalFilename`), ודחיית פרגמנטים ב-IPv4/IPv6 (`INT-03..14/16..20`).
  - `SlotStatus.Committing = 4`, חסימת `ResultJobTag == 0`, תיקון קריסת `Enum.IsDefined` ב-`ReadResult`, מפתח Ed25519 מוצמד ב-Release, Job Object ללא `CREATE_SUSPENDED`, ו-`FailClosedPayloadScorer` במודל מושחת (`AI-01..05/07..14`).

---

## 4. הערת ארכיטקטורה: ענפי מחקר מקבילים ב-Google Drive (טרם מוזגו ל-2.6.2)

במהלך המיפוי אותרו ב-Google Drive שלושה ענפי מחקר ופיתוח מקבילים שפותחו לצד ענף הייצור אך **טרם מוזגו** לקוד של **Magen 2.6.2 Hardened**:
1. **`2.5-DNS-Ultra-Gate`** — עבודת מחקר והאצה לשער DNS מתקדם (אופטימיזציות נוספות ברמת FastPath).
2. **`2.5.2-Algorithmic`** — שיפורים אלגוריתמיים ניסיוניים בניקוד/מטמון.
3. **`2.5-AI-Vision-v3`** — ארכיטקטורת הדור הבא של סיווג הראייה (Vision v3).

**החלטה מתועדת (Why):** כדי לשמור על יציבות מוחלטת (`0 Warnings`, `0 Errors`, `5/5 ArchitectureTests`, תאימות AV-Safe), ענפים אלה **לא מוזגו** בסבב ההקשחה של 2.6.2 וייבחנו למיזוג מסודר רק לאחר אימות ייעודי בגרסאות `v2.7` / `v3.0`.

---

## 5. מפת התיעוד המלאה (Stage 3 Documentation Index)

| מסמך | תוכן והיקף |
| --- | --- |
| [`README.md`](../README.md) | דף השער העדכני של Magen 2.6.2 Hardened, הוראות בנייה/בדיקה ואינדקס מהיר. |
| [`docs/IRON-DOCUMENTATION-RULE.md`](IRON-DOCUMENTATION-RULE.md) | כלל הברזל לתיעוד (What / How / Why) המחייב בכל שינוי. |
| [`docs/MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md`](MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md) | **מסמך זה** — דוח-העל של שלבים 1–3, החלטות איפכא מסתברא וענפי Drive מקבילים. |
| `docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART1-CORE-WATCHDOG-FASTPATH-HE.md` | קטלוג מלא (חלק 1): `Magen.Core`, `Magen.Watchdog`, `Magen.FastPath`. |
| `docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART2-INSPECT-SHARED-AI-INTERCEPTION-HE.md` | קטלוג מלא (חלק 2): `Magen.Inspect`, `Magen.Shared`, `Magen.AI`, `Magen.AI.Worker`, `Magen.Interception`. |
| [`docs/MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART3-UI-RECOVERY-INFRA-TESTS-HE.md`](MAGEN-2.6.2-COMPLETE-FILE-CATALOG-PART3-UI-RECOVERY-INFRA-TESTS-HE.md) | קטלוג מלא (חלק 3): `ui/`, `recovery-portal/`, `installer/`, `scripts/`, `tools/`, `training/`, `artifacts/`, `docs/`, `tests/Magen.Tests/` (61 קבצים). |
| [`docs/MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md`](MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md) | ADR של הפייפליין הרב-צבעי (5 רצועות) וגג הרוויה המדעי `0–4 GB`. |
| [`docs/MAGEN-2.5-ARCHITECTURE-ADR-HE.md`](MAGEN-2.5-ARCHITECTURE-ADR-HE.md) | ADR היסטורי של מגן 2.5 (מסומן `SUPERSEDED` לעניין גג 20 GB). |
