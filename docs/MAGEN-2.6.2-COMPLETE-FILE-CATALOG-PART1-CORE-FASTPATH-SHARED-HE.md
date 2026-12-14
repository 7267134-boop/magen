> **[HISTORICAL / SUPERSEDED BY Magen v3.7.3]** מסמך זה נשמר לארכיון היסטורי (כלל Zero-Deletion). לתיעוד העדכני של `v3.7.3` עיין ב-`docs/system_design.md`, `docs/ALGORITHMIC-LAYER-SPEC-HE.md`, `docs/DB-CACHE-EVICTION-SPEC-HE.md` ו-`docs/STAGE-IO-CONTRACTS-HE.md`.

# קטלוג תיעוד מלא — Magen 2.6.2 (חלק 1: Core, Watchdog, FastPath, Shared)

- **גרסה:** Magen 2.6.2 (לאחר הקשחת אבטחה ואיכות — QA שלב 1 + שלב 2)
- **היקף חלק 1:** **64 קבצים** בארבעת מודולי הליבה והתשתית:
  1. `src/Magen.Core/` — **16 קבצים** (ליבת השירות, הגנת הסרה, שחזור סיסמה, API מקומי, IPC ופיקוח)
  2. `src/Magen.Watchdog/` — **3 קבצים** (תהליך השגחה עצמאי לשמירה על רציפות ההגנה)
  3. `src/Magen.FastPath/` — **26 קבצים** (שכבת המהירות L0.5/L1: מטמון דיסק מוצפן, DNS, רשימות דינמיות, מוניטין ושער כניסה מאוחד)
  4. `src/Magen.Shared/` — **19 קבצים** (חוזי ממשקים, מתמטיקה בייסיאנית, מודל הצניעות ההלכתי, מדיניות אחידה וקבועים)
- **כלל התיעוד הברזל (Iron Documentation Rule):** לכל קובץ מופיעים שני רבדים משלימים — **תיעוד טכני רשמי** (מה הקובץ מכיל, איך הוא עובד, אלגוריתמים/הצפנה ותיקוני QA שלב 2 שיושמו בו) ו**הסבר בעברית פשוטה** (מה התפקיד שלו בשפה יומיומית ומה משיגים בזכותו).

---

## תוכן עניינים מהיר

1. [מודול 1: `src/Magen.Core/` (קבצים 1–16)](#מודול-1-srcmagencore-16-קבצים)
2. [מודול 2: `src/Magen.Watchdog/` (קבצים 17–19)](#מודול-2-srcmagenwatchdog-3-קבצים)
3. [מודול 3: `src/Magen.FastPath/` (קבצים 20–45)](#מודול-3-srcmagenfastpath-26-קבצים)
4. [מודול 4: `src/Magen.Shared/` (קבצים 46–64)](#מודול-4-srcmagenshared-19-קבצים)

---

## מודול 1: `src/Magen.Core/` (16 קבצים)

### 1. `src/Magen.Core/AdminAuditApi.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/AdminAuditApi.cs` (215 LOC)
  - **מחלקות ומתודות מרכזיות:** `AdminAuditApi` (`BackgroundService`), `CreateSecuredServer`, `ServeOneAsync`, `ReadBoundedLineAsync`, `WriteUtf8Async`.
  - **שכבה ארכיטקטונית:** Control Plane / Admin Telemetry IPC (שכבת ניהול וביקורת מקומית).
  - **מבני נתונים, אבטחה ואלגוריתמים:** שרת Windows Named Pipe (`MagenAuditPipe`) עם `PipeSecurity` המוגבל ל-`LocalSystem` ול-`BuiltinAdministrators`, אימות התחזות לקוח באמצעות `RunAsClient`, קורא שורות מוגבל ל-4 KB למניעת DoS, והחזרת רשימת דומיינים שנחסמו לאחרונה בפורמט JSON מתוך `VisitHistoryCache`.
  - **תיקוני QA שלב 2 שיושמו:** `CORE-15` — החלפת `StreamWriter.WriteAsync` ללא ביטול ב-`WriteUtf8Async(server, ..., ioCt)` המעביר `ioCts.Token` (פסק זמן 5 שניות) גם לכתיבה וגם ל-`FlushAsync`, למניעת תקיעה של שרת ה-Pipe מול לקוח איטי.
- **הסבר בעברית פשוטה:**
  הקובץ הזה מפעיל "חלון הצצה" מאובטח שמאפשר למנהל המחשב לראות אילו אתרים נחסמו לאחרונה. הוא בודק שמי שפונה אליו באמת מורשה, ומחזיר לו רשימה מסודרת של החסימות האחרונות בצורה מהירה ובטוחה. בזכותו אפשר להבין בקלות מה נחסם ומתי, בלי לחשוף מידע רגיש למשתמשים לא מורשים.

### 2. `src/Magen.Core/DependencyInjection.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/DependencyInjection.cs` (43 LOC)
  - **מחלקות ומתודות מרכזיות:** `DependencyInjection.AddMagenCore(IServiceCollection)`.
  - **שכבה ארכיטקטונית:** Composition Root / Dependency Injection.
  - **מבני נתונים, אבטחה ואלגוריתמים:** רישום שירותי הליבה ב-DI של .NET: `UnifiedPolicyCoordinator`, `DpapiMachineSecretStore`, `RsaRecoveryChallengeVerifier`, `OfflineChallengeResponseVerifier`, `IpcCommandListener`, `Worker`, `HeartbeatEmitterService`, ו-`AdminAuditApi`.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  הקובץ הזה משמש כ"מרכזיית החיבורים" של שירות הליבה. הוא אומר למערכת אילו רכיבים להפעיל ואיך לחבר ביניהם אוטומטית כשהתוכנה עולה. בזכותו כל חלקי הליבה מקבלים את הכלים שהם צריכים בצורה מסודרת ואחידה.

### 3. `src/Magen.Core/Heartbeat.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/Heartbeat.cs` (58 LOC)
  - **מחלקות ומתודות מרכזיות:** `HeartbeatCodec` (`Encode`, `TryDecode` עם וללא `PID`).
  - **שכבה ארכיטקטונית:** Supervision Wire Protocol (פרוטוקול דופק בין-תהליכי).
  - **מבני נתונים, אבטחה ואלגוריתמים:** מקודד ומפענח טהור ללא מצב (stateless) של מסגרות `HEARTBEAT|{ISO-8601 UTC}[|{PID}]` ב-`CultureInfo.InvariantCulture` למניעת שגיאות תרבות/תאריך.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  הקובץ הזה מתרגם הודעות קצרות של "אני חי ועובד" (פעימות לב) שעוברות בין השירות הראשי לשירות ההשגחה. הוא אורז בכל הודעה את השעה המדויקת ואת מספר התהליך, ומפענח אותן בצד השני. כך המערכת יודעת בוודאות שהגנת הסינון פעילה ולא נתקעה.

### 4. `src/Magen.Core/HeartbeatEmitterService.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/HeartbeatEmitterService.cs` (169 LOC)
  - **מחלקות ומתודות מרכזיות:** `HeartbeatEmitterService` (`BackgroundService`), `MutualSupervisionPolicy`.
  - **שכבה ארכיטקטונית:** Mutual Supervision / Reliability Layer (צד `MagenCore`).
  - **מבני נתונים, אבטחה ואלגוריתמים:** משדר הודעות דופק דרך Named Pipe (`MagenHeartbeatPipe`) כל 500ms לשירות `MagenWatchdog`, ומפעיל מדיניות פיקוח הדדי (`MutualSupervisionPolicy`) שמפעילה מחדש את `MagenWatchdog` דרך Windows SCM לאחר רצף כשלי חיבור.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  הרכיב הזה רץ בתוך השירות הראשי ושולח כל חצי שנייה אות חיים לשירות ההשגחה (ה-Watchdog). אם הוא מגלה ששירות ההשגחה עצמו נסגר או לא עונה, הוא מרים אותו מחדש אוטומטית. כך נוצרת שמירה הדדית שמקשה מאוד על כיבוי לא מורשה של ההגנה.

### 5. `src/Magen.Core/IpcCommandListener.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/IpcCommandListener.cs` (334 LOC)
  - **מחלקות ומתודות מרכזיות:** `IpcCommandListener` (`BackgroundService`), `CommandFrame`, `ResponseFrame`, `DispatchInternalAsync`, `StopServiceQuietly`.
  - **שכבה ארכיטקטונית:** Control Plane / Authenticated Administrative IPC.
  - **מבני נתונים, אבטחה ואלגוריתמים:** שרת Named Pipe (`MagenCommandPipe`) עם מסגור אורך 4 בתים Big-Endian ו-MessagePack (`MessagePackSecurity.UntrustedData`). תומך בפקודות `STATUS` ו-`UNINSTALL` מאומתת-סיסמה (שחזור DACL, עצירת `MagenWatchdog`, ניקוי חוקי WFP ועצירת האפליקציה).
  - **תיקוני QA שלב 2 שיושמו:** `CORE-04`, `CORE-14` — פיצול `catch (OperationCanceledException)` כך שפסק זמן של לקוח לא שובר את לולאת השרת לצמיתות; הקצאת `writeCts` רענן (5 שניות) לכתיבת תשובת `UNINSTALLING` והבטחת `_lifetime.StopApplication()` ב-`finally`; עטיפת `ServiceSecurity.Restore("MagenCore")` ב-`try/catch` כדי שגם במצב אינטראקטיבי ניקוי WFP תמיד ירוץ.
- **הסבר בעברית פשוטה:**
  הקובץ הזה מאזין לפקודות ניהול פנימיות שמגיעות לתוכנה — כמו בדיקת מצב המערכת או בקשה להסרה מסודרת עם סיסמה. כשמגיעה בקשת הסרה מאושרת, הוא מכבה בצורה נקייה את כל חסימות הרשת ואת שירות ההשגחה כדי שהאינטרנט לא ייתקע. בזכותו ההסרה המורשית חלקה ובטוחה, והסרה לא מורשית נחסמת.

### 6. `src/Magen.Core/LoopbackConfigApi.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/LoopbackConfigApi.cs` (1,063 LOC)
  - **מחלקות ומתודות מרכזיות:** `LoopbackConfigApi` (`BackgroundService`), `UpdatePreferences`, `DashboardConfig`, `ResourceLimits`, `SetupPasswordRequest`, `ChangePasswordRequest`, `VerifyRecoveryRequest`, `OfflineKeyResetRequest`, `HandleAsync`, `HandleAuthRoute`, `ApplyConfig`, `HydratePersistedConfig`, `LoadConfigJson`.
  - **שכבה ארכיטקטונית:** Control Plane / Local Management HTTP API (`127.0.0.1:8099`).
  - **מבני נתונים, אבטחה ואלגוריתמים:** שרת HTTP/1.1 גולמי על TCP מקומי בלבד (`IPAddress.Loopback`), אימות Bearer / `X-Magen-Token` אקראי לכל אתחול, בקרת CORS/Origin, שמירת הגדרות מוצפנות בפורמט `MGC2` (AES-256-GCM עם מפתח 32 בתים עטוף DPAPI), ניהול רשימות לבנות/שחורות, מדיניות עדכונים ו-Zero-Outbound, ונתיבי `/api/auth/*` להגדרת/שינוי סיסמה ושחזור RSA-2048 MAGEN-R1.
  - **תיקוני QA שלב 2 שיושמו:** `CORE-01`/`INFRA-01` (העברת `/api/auth/*` מתוך ענף `OPTIONS` אל שלב 6 לאחר אימות), `CORE-02` (חיבור `TryGetOrCreateConfigEncryptionKey32()` ב-DI וטיפול ב-`CryptographicException`/`UnauthorizedAccessException` עם טלמטריית `Tamper`), `CORE-06` (`HydratePersistedConfig()` באתחול ופינוי רשומות `"ui-config"` ישנות מ-`DynamicListStore` לפני הזנה מחדש), `CORE-07`/`CORE-08` (אכיפת נעילת ניסיונות 429 ואימות `expectedEmailHashHex` ב-`/api/auth/recovery/verify`), `CORE-13` (אימות `https://` ל-`RecoveryPortalUrl`, דחיית `Content-Length` פגום ב-400, תיקון הערת 20 GB ל-4 GB), `CORE-18` (תפיסת `SocketException`, הוספת הודעות 409/429/503, ושחרור `_connGate` ב-`Dispose`).
- **הסבר בעברית פשוטה:**
  הקובץ הזה הוא השרת המקומי הפנימי שמחבר בין מסך ההגדרות של המשתמש לבין מנוע הסינון. דרכו המשתמש משנה את רמת הצניעות, מוסיף או מסיר אתרים מהרשימה הלבנה והשחורה, מפעיל מצב פרטיות מלא (Zero-Outbound), ומנהל את הסיסמה ושחזור הסיסמה — הכול מקומית במחשב ובצורה מוצפנת.

### 7. `src/Magen.Core/Magen.Core.csproj`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/Magen.Core.csproj` (31 LOC)
  - **תפקיד טכני:** קובץ פרויקט MSBuild עבור `Magen.Core.exe` (`net10.0-windows`, `win-x64`), המגדיר תלויות בכל מודולי האחות (`Magen.Shared`, `Magen.FastPath`, `Magen.Inspect`, `Magen.Interception`, `Magen.AI`), חבילות `Microsoft.Extensions.Hosting.WindowsServices`, `System.Security.Cryptography.ProtectedData`, `System.ServiceProcess.ServiceController`, `MessagePack 3.1.12`, והרשאות `InternalsVisibleTo` לבדיקות ול-`Magen.Watchdog`.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  זהו קובץ ה"מתכון" לבניית התוכנה הראשית של מגן. הוא מגדיר למערכת הבנייה אילו ספריות ורכיבים לחבר יחד כדי ליצור את קובץ ההרצה `Magen.Core.exe` עבור Windows.

### 8. `src/Magen.Core/MagenWatchdogService.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/MagenWatchdogService.cs` (366 LOC)
  - **מחלקות ומתודות מרכזיות:** `MagenWatchdogService` (`BackgroundService`), `ExecuteAsync`, `OnSilenceAsync`, `TryStopAndRestartCoreAsync`.
  - **שכבה ארכיטקטונית:** Supervision / High-Availability Guardian (מתארח ב-`Magen.Watchdog.exe`).
  - **מבני נתונים, אבטחה ואלגוריתמים:** שרת Named Pipe (`MagenHeartbeatPipe`) המאמת חותמת זמן ו-PID של פעימות הלב מ-`MagenCore`. במקרה של שתיקה מעל `HeartbeatReadTimeout`, מתייעץ עם `WatchdogArbiter`, מבצע עצירת SCM מסודרת, הריגת תהליך מאומת-נתיב כמוצא אחרון, והפעלה מחדש דרך Windows SCM.
  - **תיקוני QA שלב 2 שיושמו:** `CORE-09` — החלפת `reader.ReadLineAsync(ct).AsTask().WaitAsync(...)` ב-`CancellationTokenSource` מקושר לכל קריאה (`readCts`) למניעת דליפת משימות I/O ו-unobserved task exceptions בפסק זמן.
- **הסבר בעברית פשוטה:**
  זהו "כלב השמירה" שמאזין כל הזמן לדופק של השירות הראשי. אם השירות הראשי קורס, נתקע או שמישהו מנסה לסגור אותו, ה-Watchdog מזהה את השתיקה תוך שניות ומפעיל אותו מחדש אוטומטית כדי שההגנה לא תיפסק.

### 9. `src/Magen.Core/Phase4Envelope.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/Phase4Envelope.cs` (22 LOC)
  - **מחלקות ומתודות מרכזיות:** `Phase4Envelope.AddMagenEnvelope(IServiceCollection)`.
  - **שכבה ארכיטקטונית:** Legacy Internal DI Helper (תשתית רישום היסטורית משלב 4).
  - **מבני נתונים, אבטחה ואלגוריתמים:** תוסף DI פנימי ישן הרושם תת-קבוצה של שירותי פיקוח (`Worker`, `IpcCommandListener`, `HeartbeatEmitterService`). הוחלף בפועל על ידי `DependencyInjection.AddMagenCore`.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים (נדחה במכוון כקוד פנימי לא מזיק לשימור תאימות).
- **הסבר בעברית פשוטה:**
  זהו קובץ עזר ישן מתקופת הפיתוח המוקדמת שחיבר חלק משירותי ההשגחה. כיום קובץ `DependencyInjection.cs` עושה את העבודה המלאה במקומו, והקובץ הזה נשאר רק לתאימות פנימית.

### 10. `src/Magen.Core/Program.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/Program.cs` (209 LOC)
  - **מחלקות ומתודות מרכזיות:** `Program` (`Main`, `HandleSetUninstallPassword`, `HandleVerifyUninstall`, `HandleInstallCa`, `HandleUninstallCa`, `ReadMaskedPassword`).
  - **שכבה ארכיטקטונית:** Entry Point & Host Bootstrapper (`Magen.Core.exe`).
  - **מבני נתונים, אבטחה ואלגוריתמים:** מנתב פקודות CLI אינטראקטיביות (`--set-uninstall-password`, `--verify-uninstall`, `--install-ca`, `--uninstall-ca`) או בונה ומריץ את ה-Generic Host כשירות Windows (`UseWindowsService`) עם כל מודולי מגן (`AddMagenFastPath`, `AddMagenInspect`, `AddMagenInterception`, `AddMagenAi`, `AddMagenCore`) ו-`LoopbackConfigApi`.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים ישירים בקובץ (סנכרון הרשאות CLI בוצע ב-`UninstallProtection.cs` ו-`Worker.cs` במסגרת `CORE-05`).
- **הסבר בעברית פשוטה:**
  זוהי "דלת הכניסה" של כל תוכנת מגן. כשמפעילים אותה משורת הפקודה (למשל בזמן ההתקנה כדי להגדיר סיסמה או להתקין תעודת אבטחה) היא מבצעת את הפעולה ומסתיימת, ובהפעלה רגילה היא מרימה את כל שירות ההגנה ברקע.

### 11. `src/Magen.Core/ServiceSecurity.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/ServiceSecurity.cs` (126 LOC)
  - **מחלקות ומתודות מרכזיות:** `ServiceSecurity` (`BuildHardenedSddl`, `Apply`, `Restore`).
  - **שכבה ארכיטקטונית:** OS Hardening / Windows SCM Access Control.
  - **מבני נתונים, אבטחה ואלגוריתמים:** שימוש ב-P/Invoke ל-`advapi32.dll` (`OpenSCManager`, `OpenService`, `SetServiceObjectSecurity`, `ConvertStringSecurityDescriptorToSecurityDescriptor`) להקשחה אופציונלית (opt-in) של DACL השירות ב-Windows כך שמשתמשים ומנהלים מקומיים לא יוכלו לעצור או למחוק את השירות, ופונקציית `Restore` לשחזור הרשאות בעת הסרה מורשית.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים ישירים (קריאת `Restore` הוגנה ב-`IpcCommandListener.cs` במסגרת `CORE-14`).
- **הסבר בעברית פשוטה:**
  הקובץ הזה משמש כ"מנעול" אופציונלי על שירות ה-Windows של מגן. כאשר ההקשחה מופעלת, הוא מונע ממשתמשים לעצור או למחוק את השירות ממנהל המשימות או ממסך השירותים, ומשחרר את הנעילה רק כשמתבצעת הסרה מורשית עם סיסמה.

### 12. `src/Magen.Core/UninstallProtection.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/UninstallProtection.cs` (822 LOC)
  - **מחלקות ומתודות מרכזיות:** `UninstallVerifier`, `DpapiMachineSecretStore` (`SetupPassword`, `SavePassword`, `VerifyPassword`, `ChangePassword`, `VerifyOfflineRecoveryKeyAndResetPassword`, `TryGetOrCreateConfigEncryptionKey32`, `LockDownDirectory`), `LockoutState`, `OfflineChallengeResponseVerifier`, `RsaRecoveryChallengeVerifier` (`IssueChallenge`, `VerifySignedResetToken`).
  - **שכבה ארכיטקטונית:** Security / Authentication & Zero-Knowledge Password Recovery.
  - **מבני נתונים, אבטחה ואלגוריתמים:** גיבוב סיסמאות PBKDF2-SHA256 ב-600,000 איטרציות עם השוואה בזמן קבוע (`FixedTimeEquals`), הצפנת סודות ב-Windows DPAPI (`DataProtectionScope.LocalMachine`), נעילה אקספוננציאלית מתגברת על ניסיונות שגויים, מפתח שחזור חד-פעמי לא-מקוון (24 תווים), ומנגנון שחזור Zero-Knowledge מבוסס חתימת RSA-2048 (`MAGEN-R1`).
  - **תיקוני QA שלב 2 שיושמו:** `CORE-02` (`TryGetOrCreateConfigEncryptionKey32()` למפתח AES-256 של `MGC2`), `CORE-03` (העברת `recovery_public.pem` לתיקיית `%ProgramData%\Magen\secrets` המוגנת ל-SYSTEM ואימות קשיח `rsa.KeySize >= 2048` באתחול), `CORE-05` (התאמת `LockDownDirectory` למצב אינטראקטיבי מול `LocalSystem`), `CORE-07` (הגבלת אתגרים פתוחים ל-32 ואיחוד אטומי של `HasPassword()` ב-`SetupPassword`), `CORE-08` (אימות `expectedEmailHashHex` בשחזור RSA), `CORE-11` (מחיקת מפתח השחזור הלא-מקוון מיד לאחר שימוש חד-פעמי).
- **הסבר בעברית פשוטה:**
  זהו ה"כספת" של סיסמת ההסרה והשחזור במגן. הוא שומר את הסיסמה בצורה מוצפנת שאי אפשר לקרוא, נועל זמנית ניסיונות ניחוש חוזרים, ומאפשר לשחזר סיסמה שנשכחה באמצעות מפתח גיבוי חד-פעמי או דרך פורטל השחזור החתום (MAGEN-R1) בלי שהשרת החיצוני יודע את הסיסמה שלך.

### 13. `src/Magen.Core/WatchdogArbiter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/WatchdogArbiter.cs` (103 LOC)
  - **מחלקות ומתודות מרכזיות:** `WatchdogArbiter` (`OnServiceDied`, `OnHealthyHeartbeat`, `InLockdown`, `LockdownUntil`).
  - **שכבה ארכיטקטונית:** Supervision / Fault Tolerance Policy.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מנהל תקציב הפעלות מחדש בחלון מתגלגל (עד 5 הפעלות בדקה). בחריגה מתקציב, נכנס למצב נעילה (Lockdown) למשך 30 שניות תוך השארת חוקי WFP Fail-Closed פעילים, ולאחר ההמתנה מתיר ניסיון התאוששות בודד.
  - **תיקוני QA שלב 2 שיושמו:** `CORE-10` — סנכרון קריאות `InLockdown` ו-`LockdownUntil` תחת `lock (_gate)`, ומילוי התור ב-`BudgetMaxRestarts` רשומות בתום תקופת ההמתנה כך שמותר בדיוק ניסיון גישוש (probe) אחד ולא 6 הפעלות רצופות.
- **הסבר בעברית פשוטה:**
  הקובץ הזה הוא ה"שופט" שמונע לולאת קריסות אינסופית. אם השירות הראשי קורס שוב ושוב בתוך דקה, השופט עוצר ל-30 שניות כדי לא להעמיס על המחשב, ואז נותן ניסיון הפעלה מבוקר אחד — תוך כדי שההגנה ברשת נשארת סגורה ובטוחה.

### 14. `src/Magen.Core/Worker.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/Worker.cs` (193 LOC)
  - **מחלקות ומתודות מרכזיות:** `ICoreMetricsSink`, `Worker` (`IHostedService` — `StartAsync`, `StopAsync`, `MarkAuthorizedUninstall`).
  - **שכבה ארכיטקטונית:** Core Service Lifecycle Orchestrator.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מנצח על הפעלה קשיחה ב-5 שלבים (Fail-Closed): (1) נעילת WFP deny-all והקשחת סודות, (2) פתיחת IPC, (3) הפעלת DNS Sinkhole ו-MITM Proxy, (4) הפעלת יירוט תעבורה, (5) פתיחת הרשאות WFP מותרות — וכיבוי בסדר הפוך מדויק.
  - **תיקוני QA שלב 2 שיושמו:** `CORE-17` (הפרדת `_mitmProxy.Stop()` ו-`await _sinkhole.DisposeAsync()` לבלוקי `try/catch` עצמאיים למניעת דליפת משאבים בכיבוי) ו-`CORE-05` (הפעלה מחדש של `DpapiMachineSecretStore.LockDownDirectory` בשלב 1 כשהשירות רץ כ-`LocalSystem`).
- **הסבר בעברית פשוטה:**
  הקובץ הזה הוא "המנצח על התזמורת" של הפעלת התוכנה וכיבויה. בהפעלה הוא דואג שקודם כל הרשת תהיה מוגנת ורק אחר כך נפתחת הגלישה, ובכיבוי הוא סוגר כל רכיב בסדר מסודר כדי שלא יהיו דליפות או קריסות.

### 15. `src/Magen.Core/app.manifest`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/app.manifest` (18 LOC)
  - **תפקיד טכני:** קובץ Win32 Application Manifest ל-`Magen.Core.exe` המגדיר `requestedExecutionLevel level="asInvoker"`, תאימות Windows 10/11 וגרסת זהות אסמבלי `2.6.2.0`.
  - **תיקוני QA שלב 2 שיושמו:** `CORE-19`/`INFRA-10` — עדכון `assemblyIdentity version` מ-`2.4.0.0` ל-`2.6.2.0`.
- **הסבר בעברית פשוטה:**
  זוהי "תעודת הזהות" שמערכת ההפעלה Windows קוראת לפני שהיא מפעילה את התוכנה. היא מודיעה ל-Windows שהתוכנה תואמת ל-Windows 10/11 ושומרת על תצורה נקייה שמונעת התראות שווא.

### 16. `src/Magen.Core/appsettings.json`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Core/appsettings.json` (32 LOC)
  - **תפקיד טכני:** קובץ הגדרות ברירת המחדל לריצה עבור `Dns`, `Ingestion`, `AiWorker`, `ConfigApi` (פורט `8099`, `MaxBodyBytes: 65536`), `Interception` (`WfpAndSystemProxy`), ו-`SecurityHardening`.
  - **תיקוני QA שלב 2 שיושמו:** `CORE-13` — העלאת `ConfigApi:MaxBodyBytes` מ-`8192` ל-`65536` לתמיכה ברשימות אישיות של עד 250 דומיינים.
- **הסבר בעברית פשוטה:**
  זהו קובץ ברירות המחדל של התוכנה — איזה פורט משמש את הממשק, איך מתבצע יירוט התעבורה ואיפה נמצאים רכיבי ה-AI. הוא מאפשר לתוכנה לעלות בצורה מסודרת כבר מההפעלה הראשונה.

---

## מודול 2: `src/Magen.Watchdog/` (3 קבצים)

### 17. `src/Magen.Watchdog/Magen.Watchdog.csproj`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Watchdog/Magen.Watchdog.csproj` (16 LOC)
  - **תפקיד טכני:** קובץ פרויקט MSBuild עבור `Magen.Watchdog.exe` (`net10.0-windows`, `win-x64`) המקשר לפרויקט `Magen.Core` ולחבילת `Microsoft.Extensions.Hosting.WindowsServices`.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  זהו קובץ הבנייה של תהליך ההשגחה הנפרד (`Magen.Watchdog.exe`). הוא מחבר את ה-Watchdog לקוד הפיקוח ב-`Magen.Core` כדי שיוכל לרוץ כשירות Windows עצמאי.

### 18. `src/Magen.Watchdog/Program.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Watchdog/Program.cs` (44 LOC)
  - **תפקיד טכני:** נקודת הכניסה של `Magen.Watchdog.exe`: טוען `SecurityHardeningOptions`, מחיל הקשחת SDDL על השירות רק אם הוגדר opt-in, ומריץ את `MagenWatchdogService` כ-Windows Service נפרד.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  זוהי נקודת ההתחלה של שירות ההשגחה הנפרד. הוא עולה כחצי-אח עצמאי של התוכנה הראשית ותפקידו היחיד הוא להריץ את ה-Watchdog כדי לוודא שמגן תמיד פועל.

### 19. `src/Magen.Watchdog/app.manifest`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Watchdog/app.manifest` (18 LOC)
  - **תפקיד טכני:** קובץ Win32 Application Manifest ל-`Magen.Watchdog.exe` (`asInvoker`, תאימות Windows 10/11, גרסה `2.6.2.0`).
  - **תיקוני QA שלב 2 שיושמו:** `CORE-19`/`INFRA-10` — עדכון `assemblyIdentity version` מ-`2.4.0.0` ל-`2.6.2.0`.
- **הסבר בעברית פשוטה:**
  תעודת הזהות של תהליך ה-Watchdog מול Windows, המגדירה תאימות לגרסאות Windows המודרניות ולגרסת מגן 2.6.2.

---

## מודול 3: `src/Magen.FastPath/` (26 קבצים)

### 20. `src/Magen.FastPath/BinaryFuseFilter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/BinaryFuseFilter.cs` (405 LOC)
  - **מחלקות ומתודות מרכזיות:** `BinaryFuseFilter` (`Create`, `CreateFromNormalizedUnique`, `MayContain`, `ContainsConfirmed(string)`, `ContainsConfirmed(ReadOnlySpan<char>)`, `NormalizeKey`).
  - **שכבה ארכיטקטונית:** Layer L1 Static Membership Filter.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מסנן Binary Fuse תלת-ממדי 16-ביט (Graf & Lemire) עם חוצצי peeling מ-`ArrayPool`, טבלת גיבובים 64-ביט ממוינת לאימות מדויק (0% חיובי שווא), וגיבוי אוטומטי ל-`BloomFilter`.
  - **תיקוני QA שלב 2 שיושמו:** `DNS-04` — הוספת `ContainsConfirmed(ReadOnlySpan<char>)` ו-`HashNormalizedKey(ReadOnlySpan<char>)` ללא הקצאות זיכרון (עם גיבוי `ArrayPool` למפתחות ארוכים) לתמיכה בבדיקת תתי-דומיינים במהירות ננו-שניות.
- **הסבר בעברית פשוטה:**
  זהו מבנה זיכרון דחוס ומהיר במיוחד שמחזיק מאות אלפי כתובות של אתרים חסומים בכמה מגה-בייטים בודדים. הוא מאפשר לבדוק בתוך ננו-שניות אם אתר נמצא ברשימה השחורה, ובנוסף מוודא את התוצאה במדויק כדי לא לחסום אף אתר תקין בטעות.

### 21. `src/Magen.FastPath/BloomFilter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/BloomFilter.cs` (94 LOC)
  - **מחלקות ומתודות מרכזיות:** `IMembershipFilter`, `BloomFilter` (`Add`, `MayContain`, `Count`).
  - **שכבה ארכיטקטונית:** Layer L1 Probabilistic Membership Filter.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מסנן Bloom חסר-נעילות עם Kirsch–Mitzenmacher double hashing (`XxHash64` + `XxHash3`) ועדכוני ביטים אטומיים באמצעות `Interlocked.Or`.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-24` — דחיית ערכי `falsePositiveRate` לא-סופיים (`!double.IsFinite`, חסימת `NaN`) וחישוב גודל מערך `_bits` ב-64-ביט `((long)_bitCount + 63L) / 64L` למניעת גלישת `int`.
- **הסבר בעברית פשוטה:**
  מסנן מהיר שמסוגל לענות מיד "המילה או האתר הזה בוודאות לא ברשימה", ובכך חוסך חיפושים כבדים. הוא משמש גם כגיבוי בטוח למסנן ה-Binary Fuse וגם כבדיקה ראשונית מהירה למילים אסורות.

### 22. `src/Magen.FastPath/CacheKeyHierarchy.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/CacheKeyHierarchy.cs` (215 LOC)
  - **מחלקות ומתודות מרכזיות:** `CacheKeyHierarchy` (`DeriveShardKey`, `ComputeBlindIndex`, `ComputeManifestMac`, `VerifyManifestMac`, `Dispose`).
  - **שכבה ארכיטקטונית:** Layer L0.5 Cryptographic Key Management.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מנהל מפתח אב (KEK) 256-ביט העטוף ב-Windows DPAPI (`LocalMachine`), גוזר מפתחות נפרדים לכל שארד ותקופת מדיניות (Epoch) באמצעות RFC 5869 HKDF-SHA256, ומייצר אינדקסים עיוורים HMAC-SHA256-128 וחתימות MAC למניפסט.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים ישירים בסבב QA שלב 2 (פריטי הקשחה משניים נדחו במכוון בהתאם להחלטות DA).
- **הסבר בעברית פשוטה:**
  הקובץ הזה הוא "מנהל המפתחות" של מטמון הדיסק המוצפן. הוא יוצר מפתח הצפנה נפרד לכל חלק בדיסק וגם הופך שמות אתרים למזהים מוצפנים ("אינדקס עיוור"), כך שגם אם מישהו יפתח את קבצי המטמון בדיסק הוא לא יוכל לראות באילו אתרים גלשת.

### 23. `src/Magen.FastPath/DependencyInjection.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DependencyInjection.cs` (127 LOC)
  - **מחלקות ומתודות מרכזיות:** `DependencyInjection.AddMagenFastPath(IServiceCollection, IConfiguration)`.
  - **שכבה ארכיטקטונית:** Composition Root / FastPath Module DI.
  - **מבני נתונים, אבטחה ואלגוריתמים:** רושם את `DnsOptions`, `IngestionOptions`, `DiskCacheOptions`, `ShardedDiskVerdictStore`, `DynamicListStore`, `DynamicStatePersistence`, `DynamicStateHost`, `SiteReputationStore`, `UrlPrefixRuleStore`, `DomBlockFingerprintCache`, `DnsBlocklistProvider`, `DnsSourceFetcher`, `DomainVerdictEngine`, `UnifiedFastAccessGate`, ו-`DnsSinkholeResponder`.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-11` (העברת `useMachineSealedKey: true` במפורש ל-`DynamicStatePersistence` להצפנת רשימות אישיות בייצור) ו-`DNS-01` (`services.TryAddSingleton<RuntimeUpdatePolicyGate>()` כדי של-`DnsSourceFetcher` תמיד יהיה שער Zero-Outbound פעיל).
- **הסבר בעברית פשוטה:**
  מרכזיית החיבורים של שכבת המהירות (`FastPath`). היא מחברת את מטמון הדיסק, מנוע ה-DNS, מוניטין האתרים ושער הפרטיות כך שכולם יעבדו יחד מרגע עליית המערכת.

### 24. `src/Magen.FastPath/DictionaryIngestion.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DictionaryIngestion.cs` (115 LOC)
  - **מחלקות ומתודות מרכזיות:** `DictionaryTerm`, `DictionaryCategoryDto`, `DictionaryDocument`, `DictionaryIngestionResult`, `DictionaryIngestion`.
  - **שכבה ארכיטקטונית:** Layer L1/L2 Dictionary Loader.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מפרסר קבצי מילון JSON (`dictionary-dev.json`) למסנן `BloomFilter` (מונחי חסימה), `RadixRuleSet` (היתרי דומיינים), וטבלאות ניקוד/חומרה (`ScoreTerms`, `SeverityByTerm`) תוך דילוג על ערכי `PLACEHOLDER`.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  הקובץ הזה קורא את קובץ המילון של מילים וביטויים מסוכנים מהדיסק, ומסדר אותם במבני חיפוש מהירים כדי שמנוע הסינון יוכל לזהות אותם מיד במהלך הגלישה.

### 25. `src/Magen.FastPath/DnsFeedbackCache.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DnsFeedbackCache.cs` (134 LOC)
  - **מחלקות ומתודות מרכזיות:** `DnsFeedbackCache` (`TryGet`, `Report`, `TrimExpiredThenOldest`).
  - **שכבה ארכיטקטונית:** Layer L1 Learned Feedback Cache.
  - **מבני נתונים, אבטחה ואלגוריתמים:** `ConcurrentDictionary` חסום ל-50,000 רשומות השומר החלטות שנלמדו מהפרוקסי ומנוע ה-AI עם תוקף א-סימטרי (`Block = 24h`, `Allow = 1h`) ופינוי מדורג.
  - **תיקוני QA שלב 2 שיושמו:** `DNS-14` — החלפת `_map.TryRemove(canonical, out _)` ב-`TryGet` בהסרה אטומית מותנית-ערך (`new KeyValuePair<string, Entry>(canonical, e)`) למניעת מחיקת רשומה חדשה שנוספה במקביל.
- **הסבר בעברית פשוטה:**
  זהו ה"זיכרון לטווח קצר" של שרת ה-DNS המקומי. אם הפרוקסי או ה-AI כבר בדקו אתר והחליטו שהוא חסום או נקי, המטמון הזה זוכר זאת כדי שבפעם הבאה ה-DNS יענה מיד בלי בדיקה כבדה חוזרת.

### 26. `src/Magen.FastPath/DnsSinkholeResponder.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DnsSinkholeResponder.cs` (580 LOC)
  - **מחלקות ומתודות מרכזיות:** `DnsSinkholeResponder` (`IDnsSinkhole`, `IDnsFeedbackReporter`), `HandleQueryAsync`, `ForwardToUpstreamAsync`, `ParseQueryDomain`, `CreateSinkholeResponse`, `BuildAnswer`, `BuildNxDomain`.
  - **שכבה ארכיטקטונית:** Layer L1 Local DNS Sinkhole (`127.0.0.1:53353`).
  - **מבני נתונים, אבטחה ואלגוריתמים:** מאזין UDP מקומי המפענח חבילות DNS גולמיות, בודק `DynamicListStore` → `DomainVerdictEngine` → `DnsFeedbackCache`, מחזיר `0.0.0.0`/`::`/NXDOMAIN לדומיינים חסומים, ומעביר שאילתות מותרות לשרת DNS חיצוני דרך מאגר `UdpClient` עם אימות TXID/QR/QNAME.
  - **תיקוני QA שלב 2 שיושמו:** `DNS-07` (ניקוז חבילות UDP ישנות לפני שליחה, לולאת קריאה עד להתאמת TXID/QR או timeout, ו-`Interlocked.Increment` אטומי למונה המאגר) ו-`DNS-08` (דרישת `respQdCount == 1` כאשר `respAnCount > 0`, ושימור דגלי `OPCODE` ו-`RD` מהבקשה ב-`BuildAnswer`/`BuildNxDomain`).
- **הסבר בעברית פשוטה:**
  זהו "שוער הכתובות" (DNS) של המחשב. כל פעם שהדפדפן שואל "מה הכתובת של אתר X?", השוער בודק אם האתר חסום — אם כן הוא עוצר אותו מיד במקום, ואם לא הוא מביא את הכתובת האמיתית מהאינטרנט בצורה מאובטחת.

### 27. `src/Magen.FastPath/DnsSourceFetcher.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DnsSourceFetcher.cs` (1,313 LOC)
  - **מחלקות ומתודות מרכזיות:** `DnsSourceFormat`, `DnsSourceDefinition`, `DnsSourceCatalog`, `DnsBlocklistProvider`, `DnsSourceFetcher` (`BackgroundService`), `SpanLineParser`, `DomainDedupSet`, `LimitedStream`.
  - **שכבה ארכיטקטונית:** Layer L1 Threat-Intelligence & Blocklist Ingestion.
  - **מבני נתונים, אבטחה ואלגוריתמים:** טוען מטמון gzip מקומי בעלייה, מוריד רשימות חסימה (OISD, StevenBlack, UT1 `tar.gz`) ב-HTTPS עם הגנת SSRF ב-`ConnectCallback`, מפרסר באמצעות `PipeReader` + `SpanLineParser` ללא הקצאות, מסיר כפילויות עם XxHash 128-ביט, מחליף אטומית את `BinaryFuseFilter`, ושומר מטמון + מניפסט SHA-256.
  - **תיקוני QA שלב 2 שיושמו:** `DNS-01` (החלפת `HttpClient` סטטי במופע `_http` עם חסימת `ConnectCallback` כש-Zero-Outbound פעיל, בדיקות שער לפני כל מקור, וכיבוד `DnsRefreshIntervalHours`), `DNS-02` (הגנת כשל חלקי שמונעת דריסת רשימה מלאה ברשימה חלקית <50%), `DNS-03` (`AllowAutoRedirect = false` ולולאת הפניות ידנית מוגבלת ל-5 קפיצות עם `ValidateBlocklistUrl`), `DNS-04` (`ContainsConfirmed(ReadOnlySpan<char>)`), `DNS-09` (`Flush(flushToDisk: true)` לשמירת מטמון/מניפסט וקליטת כל הדומיינים בשורות hosts מרובות-דומיינים).
- **הסבר בעברית פשוטה:**
  שירות הרקע שאחראי לשמור על רשימות החסימה מעודכנות. הוא טוען את הרשימה השמורה מיד כשהמחשב נדלק, ורק אם המשתמש אישר עדכונים (ולא הפעיל מצב Zero-Outbound) הוא מוריד עדכונים מאובטחים ומחליף את הרשימה בצורה בטוחה בלי לאבד הגנה במקרה של תקלת רשת.

### 28. `src/Magen.FastPath/DomBlockFingerprintCache.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DomBlockFingerprintCache.cs` (152 LOC)
  - **מחלקות ומתודות מרכזיות:** `DomBlockFingerprintCache` (`IDomBlockFingerprintCache` — `ComputeBlockFingerprint`, `TryLookup`, `Record`).
  - **שכבה ארכיטקטונית:** Layer L0.5 Sub-DOM Block Deduplication Cache.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מחשב טביעת אצבע `XxHash64` מנורמלת לבלוקי HTML/טקסט חוזרים (כותרות, תפריטים, פוטרים) ושומר החלטות ב-`IShardedVerdictStore` או ב-`ConcurrentDictionary` כגיבוי RAM.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים ישירים (תכנון מחדש של פינוי נדחה במכוון לפי DA).
- **הסבר בעברית פשוטה:**
  באתרי אינטרנט רבים אותם תפריטים וכותרות חוזרים בכל עמוד מחדש. הקובץ הזה יוצר להם "טביעת אצבע" ושומר את תוצאת הבדיקה שלהם, כדי שמגן לא יבזבז זמן ומעבד על בדיקה חוזרת של אותו קטע טקסט נקי.

### 29. `src/Magen.FastPath/DomainVerdictEngine.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DomainVerdictEngine.cs` (347 LOC)
  - **מחלקות ומתודות מרכזיות:** `DomainVerdictEngine` (`IFastPathEngine` — `EvaluateDomain`, `EvaluateStaticOnly`, `RecordLearnedVerdict`, `Normalize`, `ContainsConfirmedOrParentSuffix`).
  - **שכבה ארכיטקטונית:** Layer L1 Core Domain Decision Engine.
  - **מבני נתונים, אבטחה ואלגוריתמים:** סדר עדיפויות דטרמיניסטי: `DynamicListStore` → `VerdictCache` → `RadixRuleSet` → `BinaryFuseFilter` (שחור) → `BinaryFuseFilter` (לבן) → `ShardedDiskVerdictStore` → מדיניות DNS מתוך `UnifiedPolicySnapshot` (סרטונים קצרים, CDN מדיה לא מאומת, מצב רשימה לבנה בלבד).
  - **תיקוני QA שלב 2 שיושמו:** `DNS-04` (הוספת סריקת סיומות הורה `ContainsConfirmedOrParentSuffix` ללא הקצאות כדי שכל תת-דומיין של אתר חסום ייחסם), `DNS-05` (מעבר ל-`ComputeBlindKey(VerdictNamespace.Domain, canonical)` עם `secondaryHash64: hi` לסנכרון מלא עם `UnifiedFastAccessGate`), `DNS-10` (תיקון מיפוי `RemoveNode`/`BlurNode` ל-`Block` והוספת נרמול IDN/Punycode דרך `IdnMapping.GetAscii`).
- **הסבר בעברית פשוטה:**
  זהו ה"שופט הראשי" של שמות הדומיינים. הוא מקבל כתובת אתר ובודק אותה לפי סדר ברור — קודם הרשימה האישית שלך, אחר כך המטמון ורשימות החסימה הענקיות (כולל כל תתי-הדומיינים), ורק בסוף חוקי המדיניות — כדי לתת תשובה מיידית ומדויקת.

### 30. `src/Magen.FastPath/DynamicListStore.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DynamicListStore.cs` (328 LOC)
  - **מחלקות ומתודות מרכזיות:** `ListKind`, `DynamicListStore` (`Add`, `Remove`, `Evaluate`, `Export`, `Dispose`), `DynamicEntry`.
  - **שכבה ארכיטקטונית:** Layer L1 Dynamic User/Cloud/Admin Lists.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מאגר בזיכרון מוגן ב-`ReaderWriterLockSlim` עם סולם עדיפויות (Admin > Cloud > User; בחפיפה — חסימה גוברת על היתר), תוקף TTL לכל רשומה, ואכיפת תקציב זיכרון מול `ResourceGovernor`.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-17` — בדיקה מוקדמת של `(long)bytes + ResourceGovernor.EntryOverheadBytes > _governor.Budget(ns)` לפני הסרת ערך קיים או פינוי רשומות, ושחזור הערך הקודם אם ההקצאה נכשלה, למניעת מחיקת הרשימה השחורה כולה.
- **הסבר בעברית פשוטה:**
  הקובץ הזה מנהל בזיכרון את הרשימה הלבנה והשחורה הדינמיות (של המשתמש, הענן והמנהל). הוא יודע להכריע מי קודם למי במקרה של סתירה (חוק מנהל גובר, וחסימה גוברת בתיקו) ולשמור שהרשימות לא יחרגו מתקציב הזיכרון.

### 31. `src/Magen.FastPath/DynamicProfileLoader.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DynamicProfileLoader.cs` (165 LOC)
  - **מחלקות ומתודות מרכזיות:** `DynamicProfileLoader` (`DefaultIntensity`, `Load`, `Parse`, `HasExactSchemaTag`).
  - **שכבה ארכיטקטונית:** Configuration / Profile Loader.
  - **מבני נתונים, אבטחה ואלגוריתמים:** טוען קובץ `DynamicProfileConfig` מנתיבי חיפוש מוגדרים, מאמת תגית סכימה `magen-dynamic-profile/1`, מבצע מיגרציה מגרסה 1, ונופל בבטחה לברירת מחדל (`Intensity = 50`) בכל שגיאה.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-20` — הוספת `HasExactSchemaTag` למניעת התאמות חלקיות (`/10`, `/12`), אימות `double.IsFinite(intensity)`, פתיחת קובץ עם `FileShare.ReadWrite | FileShare.Delete`, והרחבת תפיסת חריגות (`NotSupportedException`, `SecurityException`, `ArgumentException`).
- **הסבר בעברית פשוטה:**
  הקובץ הזה טוען את קובץ הפרופיל האישי שמגדיר את עוצמת הסינון והגדרות הזיכרון. אם הקובץ חסר או פגום, הוא לא קורס אלא חוזר אוטומטית לרמת ברירת מחדל מאוזנת ובטוחה (50).

### 32. `src/Magen.FastPath/DynamicStateHost.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DynamicStateHost.cs` (157 LOC)
  - **מחלקות ומתודות מרכזיות:** `DynamicStateHost` (`IHostedService`, `IDisposable` — `StartAsync`, `StopAsync`, `SaveCoreLocked`).
  - **שכבה ארכיטקטונית:** Persistence Lifecycle Host.
  - **מבני נתונים, אבטחה ואלגוריתמים:** טוען את `DynamicListStore` מהדיסק בעלייה, מפעיל טיימר שמירה מחזורי כל 5 דקות, ומבצע שמירה סופית מסונכרנת בעת כיבוי השירות.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-16` & `STOR-12` — הוספת דגל `_startupLoadFaulted` המונע דריסת קובץ קיים בדיסק בתמונת מצב ריקה אחרי תקלת טעינה זמנית בעלייה, ושמירה מיידית בפורמט `MGD2` מוצפן מיד לאחר מיגרציה מוצלחת מגרסה 1.
- **הסבר בעברית פשוטה:**
  שירות רקע שדואג לשמירה אוטומטית של הרשימות הלבנות והשחורות שלך. הוא טוען אותן כשהמחשב נדלק, שומר אותן כל 5 דקות ובעת כיבוי, ומוודא שתקלה זמנית בטעינה לעולם לא תמחק לך את הרשימות השמורות.

### 33. `src/Magen.FastPath/DynamicStatePersistence.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/DynamicStatePersistence.cs` (368 LOC)
  - **מחלקות ומתודות מרכזיות:** `DynamicStatePersistence` (`Save`, `Load`, `LoadOrMigrate`, `LoadLegacyV1`, `Apply`), `StoredEntry`, `StateSnapshot`.
  - **שכבה ארכיטקטונית:** Encrypted Persistence Layer (`MGD2` AES-256-GCM).
  - **מבני נתונים, אבטחה ואלגוריתמים:** שומר וטוען תמונות מצב של `DynamicListStore` באופן אטומי בדיסק במעטפת `MGD2` מוצפנת ב-AES-256-GCM עם מפתח מכונה עטוף DPAPI, ותומך במיגרציה מבוקרת מגרסה 1.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-11` (הפיכת ברירת המחדל ל-`useMachineSealedKey = true`), `STOR-12` (דחיית JSON גלוי לא-מאומת ב-`Load()` ודחיית `SchemaVersion == 2` גלוי ב-`LoadOrMigrate()` כשההצפנה פעילה, תוך הגבלת מיגרציית v1 ל-`PriorityUser`), `STOR-14` (`fs.Flush(flushToDisk: true)` לפני `File.Move` וניקוי `.tmp` בשגיאה), `STOR-15` (בדיקות `JsonValueKind`/`TryGetInt32`, אימות טווח `IsValidTicks`, וספירת רשומות רק כשהן התקבלו בפועל ב-`store.Add`).
- **הסבר בעברית פשוטה:**
  הקובץ הזה שומר בדיסק את הרשימה הלבנה והשחורה האישית שלך בצורה מוצפנת (AES-256-GCM) ואטומית. הוא מוודא שאף אחד לא יוכל לקרוא את הרשימות שלך או לערוך את הקובץ ידנית כדי לעקוף את הסינון, וגם שומר שהקובץ לא יישחת בהפסקת חשמל.

### 34. `src/Magen.FastPath/Magen.FastPath.csproj`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/Magen.FastPath.csproj` (21 LOC)
  - **תפקיד טכני:** קובץ פרויקט MSBuild עבור ספריית `Magen.FastPath` (`net10.0`), המקשר ל-`Magen.Shared`, חושף `InternalsVisibleTo` ל-`Magen.Tests` ול-`Magen.Core`, וכולל חבילות `Microsoft.Extensions.*`, `System.IO.Hashing` ו-`System.Security.Cryptography.ProtectedData`.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  קובץ ההגדרות שבונה את מודול המהירות (`Magen.FastPath`) ומגדיר את הספריות והחבילות שהוא נשען עליהן.

### 35. `src/Magen.FastPath/PerShardCuckooFilter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/PerShardCuckooFilter.cs` (212 LOC)
  - **מחלקות ומתודות מרכזיות:** `PerShardCuckooFilter` (`MayContain`, `Add`, `Delete`, `Clear`).
  - **שכבה ארכיטקטונית:** Layer L0.5 Per-Shard Disk Membership Index.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מסנן Cuckoo עם 4 תאים בדלי וטביעות אצבע 16-ביט לכל שארד בדיסק, המספק בדיקה והסרה ב-O(1) עם מצב רוויה (saturation fallback) למניעת שלילי שווא.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-06` — הסרת החזרה מוקדמת (`BucketContains`) ב-`Add(ulong key)` כך שכל מפתח שונה המתנגש באותה טביעת אצבע יקבל תא נפרד (סמנטיקת multiset תקנית), ומונע שלילי שווא בעת `Delete()` של מפתח אחר.
- **הסבר בעברית פשוטה:**
  לכל חלק (Shard) במטמון הדיסק יש "אינדקס מהיר" בזיכרון שמספר תוך רגע אם פריט מסוים נמצא בדיסק או לא. בניגוד למסנן Bloom רגיל, מסנן Cuckoo יודע גם למחוק פריטים שפונו, ובכך חוסך פניות מיותרות לדיסק.

### 36. `src/Magen.FastPath/PerceptualHashIndex.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/PerceptualHashIndex.cs` (423 LOC)
  - **מחלקות ומתודות מרכזיות:** `PerceptualHashIndex` (`IPerceptualHashIndex`, `IDisposable` — `ComputeDHash64FromGrayscale`, `ComputeDHash64FromRgba`, `ComputeQualityScoreFromRgba`, `Index`, `TryFindNearMatch`).
  - **שכבה ארכיטקטונית:** Layer L0.5b Visual Near-Duplicate Cache (MIH).
  - **מבני נתונים, אבטחה ואלגוריתמים:** חישוב dHash אופקי 64-ביט, ציון איכות גרדיאנט בסגנון PDQ, ואינדוקס Multi-Index Hashing (4×16-ביט) לחיפוש תמונות דומות עד מרחק המינג 4 עם גיבוי לדיסק.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-21` (המרת בדיקות גבולות `width * height * 4` לחשבון `long` 64-ביט למניעת גלישת `int` ו-DoS מתמונות פגומות) ו-`STOR-22` (הגבלת `MaxEntries = 50_000`, מימוש `IDisposable` ל-`_lock`, חישוב `uint expiry` רווי ב-`ulong`, ניקוי אוטומטי בשינוי `CurrentPolicyEpoch`, וגיזום פגי תוקף בהגעה לקיבולת).
- **הסבר בעברית פשוטה:**
  הקובץ הזה יוצר "טביעת אצבע חזותית" לכל תמונה ומחפש במהירות אם כבר ראינו תמונה זהה או כמעט זהה (גם אם קצת שינו לה גודל או דחיסה). כך מגן חוסם מיד תמונות בעייתיות שכבר זוהו בעבר בלי להפעיל שוב את מודל ה-AI.

### 37. `src/Magen.FastPath/RadixRuleSet.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/RadixRuleSet.cs` (192 LOC)
  - **מחלקות ומתודות מרכזיות:** `RadixRuleSet` (`AddAllow`, `AddBlock`, `Publish`, `Evaluate`).
  - **שכבה ארכיטקטונית:** Layer L1 Domain Suffix Rule Engine.
  - **מבני נתונים, אבטחה ואלגוריתמים:** עץ חיפוש (Trie) לפי תוויות דומיין בסדר הפוך (`il -> co -> example`) מוגן ב-`ReaderWriterLockSlim` עם החלפת דור אטומית (`Publish`) וחיפוש ללא הקצאות זיכרון באמצעות `Dictionary.GetAlternateLookup<ReadOnlySpan<char>>`.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים ישירים (התנהגות tie-break נשמרה במכוון לפי החלטת DA).
- **הסבר בעברית פשוטה:**
  זהו עץ חיפוש חכם לחוקי דומיינים ותתי-דומיינים. הוא מאפשר להגדיר חוק כללי לאתר שלם (או לסיומת) וחוק ספציפי יותר לתת-דומיין מסוים, ולמצוא את הכלל המדויק ביותר במהירות שיא בלי ליצור עומס זיכרון.

### 38. `src/Magen.FastPath/ResourceGovernor.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/ResourceGovernor.cs` (116 LOC)
  - **מחלקות ומתודות מרכזיות:** `CacheNamespace`, `ResourceGovernor` (`UpdateBudgets`, `TryReserveAndCommit`, `TryReserve`, `Commit`, `Release`, `Used`, `Budget`), `NamespaceState`.
  - **שכבה ארכיטקטונית:** Memory Budget & Resource Governance.
  - **מבני נתונים, אבטחה ואלגוריתמים:** אוכף תקציבי RAM נפרדים לכל מרחב מטמון (`VisitHistory`, `DynamicWhitelist`, `DynamicBlacklist`, `ScoreCache`) בתוספת 96 בתים תקורת מבנה לרשומה, עם תמיכה בעדכון תקציב חי.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-26` — קידום משתנה `cost` ל-`long` בכל המתודות ובדיקת `cost > st.BudgetBytes - st.UsedBytes` למניעת גלישת 32/64-ביט.
- **הסבר בעברית פשוטה:**
  הקובץ הזה הוא "מנהל התקציב" של הזיכרון (RAM) במגן. הוא מוודא שכל מטמון (היסטוריה, רשימה לבנה, רשימה שחורה וציונים) נשאר במסגרת הזיכרון שהוקצתה לו כדי שמגן תמיד יהיה קל ומהיר על המחשב.

### 39. `src/Magen.FastPath/ShardedDiskVerdictStore.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/ShardedDiskVerdictStore.cs` (1,446 LOC)
  - **מחלקות ומתודות מרכזיות:** `ShardedDiskVerdictStore` (`IShardedVerdictStore`, `IDisposable` — `TryGet`, `Put`, `PutCostAware`, `AdvancePolicyEpoch`, `ResizeQuotaBytes`, `ComputeBlindKey`, `Flush`, `Dispose`).
  - **שכבה ארכיטקטונית:** Layer L0.5 Encrypted Sharded Disk Verdict Store (0–4 GB, עד 64 שארדים).
  - **מבני נתונים, אבטחה ואלגוריתמים:** מאגר דפי 4 KB מוצפנים ב-AES-256-GCM (עם AAD 24 בתים ו-CRC32C), מסנן Cuckoo לכל שארד, שער קבלה W-TinyLFU, פינוי CLOCK מודע-עלות AI (הגנה על החלטות L4 ONNX), ומטמון Hot LRU בזיכרון.
  - **תיקוני QA שלב 2 שיושמו:** `STOR-01` (החלפת Nonce דטרמיניסטי בקידומת CSPRNG 64-ביט + מונה מונוטוני 32-ביט למניעת שימוש חוזר ב-`(Key, Nonce)`), `STOR-02` (`CipherHolder` בלתי-משתנה עם `Volatile.Write` ופינוי מבוקר תחת WriteLock בלבד), `STOR-03` (מחיקת שארדים עודפים בכל שינוי טופולוגיה ב-`ResizeQuotaBytes`), `STOR-04` (חסימת שנמוך v4 במצב מוצפן, מחיקת שארדים בחבלה, `FlushToDisk` ו-`fsync` ל-`store_meta.mgdb`), `STOR-05` (`PutRamOrShardHot` לניתוב רשומות probation למטמון ה-Hot כדי ש-`TryGet` ימצא אותן), `STOR-06` (הוספה ל-Cuckoo רק במפתח חדש), `STOR-09` (מניעת כפילויות ב-`HotOrder`), `STOR-10` (חישוב `expiry` רווי ב-`ulong` והגנות `ObjectDisposedException`), `STOR-27` (בדיקת Cuckoo לפני השאלת חוצצי 4 KB וניקוי `plainBuf` בהחזרה ל-`ArrayPool`).
- **הסבר בעברית פשוטה:**
  זהו מאגר הדיסק המוצפן והמהיר של מגן (עד 4 GB, מחולק לעד 64 חלקים). הוא שומר החלטות סינון קודמות — ובעיקר תוצאות AI יקרות — בתוך דפים מוצפנים כך שבפעם הבאה שתגלוש לאותו אתר או תמונה, מגן יענה מיד בלי להמתין לבדיקת AI מחדש, ותוך שמירה מוחלטת על פרטיותך.

### 40. `src/Magen.FastPath/SiteReputationStore.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/SiteReputationStore.cs` (301 LOC)
  - **מחלקות ומתודות מרכזיות:** `SiteReputationStore` (`ISiteReputationStore` — `GetReputation`, `RecordObservation`, `GetIdleRevalidationCandidates`).
  - **שכבה ארכיטקטונית:** Layer L0.5 / L1 Continuous Site Reputation Engine.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מודל Beta-Binomial עם רווחי סמך 95% לכל `(host, top-level-path)`, דעיכה מעריכית יומית (`0.96^days`), ממוצע EWMA א-סימטרי, והיסטרזיס תלת-מצבי (`FastAllow` / `Graylist` / `FastBlock`).
  - **תיקוני QA שלב 2 שיושמו:** `DNS-11` — חישוב מחדש של `state.State` בחזרה ל-`Graylist` בתוך `ApplyTimeDecayLocked` כשראיות ישנות דועכות מתחת לספי ההיסטרזיס, וסנכרון `LastUpdatedUnixSeconds` ב-`Volatile.Read`/`Volatile.Write`.
- **הסבר בעברית פשוטה:**
  הקובץ הזה בונה "מוניטין" חכם לכל אתר ומדור לאורך זמן. אתר שהיה נקי בעקביות מקבל אמון גבוה יותר, אתר שהציג תוכן בעייתי מקבל ציון סיכון גבוה, וציונים ישנים דועכים בהדרגה כדי שהמערכת תבדוק אתרים מחדש אם הם משתנים.

### 41. `src/Magen.FastPath/StaticListLoader.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/StaticListLoader.cs` (71 LOC)
  - **מחלקות ומתודות מרכזיות:** `StaticListLoader`, `LoadResult`.
  - **שכבה ארכיטקטונית:** Layer L1 Static File Ingestion.
  - **מבני נתונים, אבטחה ואלגוריתמים:** קורא קבצי רשימות טקסט מקומיים (בפורמט hosts או דומיין בשורה), מנקה הערות `#`, מנרמל דומיינים ומפריד לרשימות חסימה מול היתר.
  - **תיקוני QA שלב 2 שיושמו:** `DNS-13` — הגבלת זיהוי `"white"` לשם הקובץ בלבד (`Path.GetFileName(path)`) כדי שנתיב תיקייה שמכיל `"white"` לא יהפוך רשימה שחורה ללבנה, וקליטת כל הדומיינים בשורות hosts מרובות-דומיינים באמצעות `IPAddress.TryParse`.
- **הסבר בעברית פשוטה:**
  רכיב פשוט שטוען קבצי טקסט מקומיים של אתרים חסומים או מותרים, מנקה מהם הערות ורווחים מיותרים, ומעביר אותם בצורה בטוחה למנוע הסינון.

### 42. `src/Magen.FastPath/UnifiedFastAccessGate.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/UnifiedFastAccessGate.cs` (320 LOC)
  - **מחלקות ומתודות מרכזיות:** `UnifiedFastAccessGate` (`IUnifiedFastAccessGate` — `EvaluateDomainFast`, `EvaluateUrlFast`, `RecordVerdictFeedback`, `EvaluateDomainFastCore`).
  - **שכבה ארכיטקטונית:** Phase 1 Unified Fast-Access Gate (L0.5 + L1 Orchestrator).
  - **מבני נתונים, אבטחה ואלגוריתמים:** משלב בדיקת L1 DNS, חוקי `UrlPrefixRuleStore`, מטמון דיסק מוצפן `ShardedDiskVerdictStore` (באינדקס עיוור), ומוניטין מתמשך `SiteReputationStore` להחלטת מיקרו-שנייה אחת (`FastAccessDecision`) עם משוב חוזר מ-AI/פרוקסי.
  - **תיקוני QA שלב 2 שיושמו:** `DNS-06` — הערכת `_dnsEngine.EvaluateDomain(canonicalHost)` בראש `EvaluateUrlFast` כדי שחסימות DNS/Admin תמיד יגברו על היתר במטמון או בחוקי נתיב (ללא כפל בדיקה באמצעות `EvaluateDomainFastCore`), והגבלת קידום `FastAllow` לרמת דומיין מלא לנתיב שורש (`"/"`) בלבד.
- **הסבר בעברית פשוטה:**
  זוהי "עמדת הבידוק המהירה" שמאחדת במקום אחד את כל שכבות המהירות — DNS, חוקי כתובות, מטמון הדיסק המוצפן ומוניטין האתר. בתוך חלקיק שנייה היא מחליטה אם לחסום מיד, לאפשר מיד, או להעביר לבדיקת עומק עם ציון רקע מדויק.

### 43. `src/Magen.FastPath/UrlPrefixRuleStore.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/UrlPrefixRuleStore.cs` (336 LOC)
  - **מחלקות ומתודות מרכזיות:** `UrlPrefixRuleStore` (`IUrlPrefixRuleStore`, `IDisposable` — `AddRule`, `TryEvaluateUrl`, `TryEvaluate`, `NormalizeHost`).
  - **שכבה ארכיטקטונית:** Layer L0.5 / L1 URL-Prefix Policy Store.
  - **מבני נתונים, אבטחה ואלגוריתמים:** עץ Radix לפי דומיין הפוך + מקטעי נתיב (`path`), התאמת קידומת ארוכה ביותר, הטיית חסימה (deny-bias) בספציפיות זהה, מונוטוניות עוצמה (`Allow@I`/`Block@I`), וגיבוי ל-`IShardedVerdictStore`.
  - **תיקוני QA שלב 2 שיושמו:** `DNS-05` (מעבר ל-`ComputeBlindKey(VerdictNamespace.UrlPrefix, ...)` עם `secondaryHash64: hi` לתאימות מלאה עם `UnifiedFastAccessGate`) ו-`DNS-12` (מימוש `IDisposable` לשחרור `_lock`, ותיקון `NormalizeHost` כך שכתובות IPv6 גולמיות לא ייקטעו).
- **הסבר בעברית פשוטה:**
  מאפשר להגדיר חוקים עדינים לפי כתובת פנימית בתוך אתר — למשל לאפשר אתר חדשות גדול אבל לחסום רק מדור ספציפי בתוכו. במקרה של התנגשות בין שני חוקים, החוק הספציפי יותר (או המחמיר יותר) מנצח.

### 44. `src/Magen.FastPath/VerdictCache.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/VerdictCache.cs` (271 LOC)
  - **מחלקות ומתודות מרכזיות:** `VerdictCache` (`IDisposable` — `BuildKey`, `TryGet`, `Store`, `EvictExpired`, `InvalidateHost`, `Clear`).
  - **שכבה ארכיטקטונית:** Layer L1/L3 In-Memory Verdict Cache.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מטמון זיכרון לפי `(Epoch, IsHeadless, Host, ContentHash)` עם תוקף א-סימטרי (חסימות נשמרות יותר מהתרים), פינוי מבוסס ערימת מינימום (`PriorityQueue`) לפי תפוגה, ופסילה מיידית לפי דומיין.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים ישירים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  מטמון זיכרון מהיר ששומר את תוצאות הבדיקה של דומיינים ותכנים שכבר נבדקו, מפנה אוטומטית רשומות שפג תוקפן, ויודע לנקות מיד את הזיכרון של אתר מסוים אם המשתמש שינה עליו הגדרה.

### 45. `src/Magen.FastPath/VisitHistoryCache.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.FastPath/VisitHistoryCache.cs` (418 LOC)
  - **מחלקות ומתודות מרכזיות:** `VisitHistoryCache`, `BlockedDomainView`, `VisitRecord` (`EstimateBytes`).
  - **שכבה ארכיטקטונית:** Layer L1/Admin Visit Summary Cache.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מטמון היסטוריית ביקורים מוגבל-תקציב מול `ResourceGovernor` לפי `(Epoch, Host)` עם פינוי ערימת מינימום ותצוגת `RecentBlocked` לממשק הניהול (`AdminAuditApi` ו-`LoopbackConfigApi`).
  - **תיקוני QA שלב 2 שיושמו:** `STOR-25` — חישוב `VisitRecord.EstimateBytes` ב-`long` (מוגבל ל-`int.MaxValue`) ובדיקה מוקדמת של תקציב המרחב לפני שחרור או פינוי רשומות בעת עדכון (upsert).
- **הסבר בעברית פשוטה:**
  שומר תקציר קצר של האתרים שביקרת בהם והאם נחסמו או אושרו, במסגרת מגבלת זיכרון קשיחה. הוא גם מאיץ ביקורים חוזרים וגם מספק למסך ההגדרות את רשימת החסימות האחרונות.

---

## מודול 4: `src/Magen.Shared/` (19 קבצים)

### 46. `src/Magen.Shared/Constants.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/Constants.cs` (309 LOC)
  - **מחלקות ומתודות מרכזיות:** `Constants` (מקור האמת היחיד לכל הקבועים הנומריים, פורטים, זמנים, הצפנה, ספי עור ומטמון דיסק לפי כלל ארכיטקטורה #5).
  - **שכבה ארכיטקטונית:** Shared Foundation / Single Source of Truth.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מרכז ערכים כמו `MitmProxyPort`, `VerdictStoreDefaultMaxDiskBytes` (1 GB), `VerdictStoreMaxDiskBytesCap` (4 GB), `VerdictStoreMaxVirtualShards` (64), זמני תוקף TTL, קבועי `HeartbeatReadTimeout`, ונתיבי חיפוש תצורה.
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-05` — יישור הערות XML docs לערכים האמיתיים (`1 GB default / 4 GB cap / 64 virtual shards`) ו-escaping תקין של `<0.1%` ו-`->` ללא שינוי קבועים מוגני-בדיקות.
- **הסבר בעברית פשוטה:**
  זהו "ספר המספרים המרכזי" של כל מגן. כל פורט רשת, זמן המתנה, גבול זיכרון וסף סינון מוגדרים כאן במקום אחד מסודר כדי שכל חלקי התוכנה ידברו בדיוק באותה שפה.

### 47. `src/Magen.Shared/Contracts.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/Contracts.cs` (335 LOC)
  - **מחלקות ומתודות מרכזיות:** `ActionDirective`, `SourceLayer`, `BorderlinePolicy`, `ReasonCode`, `RouteAction`, `VerdictKind`, `FlowInfo` (IPv4/IPv6), ו-9 ממשקי ליבה (`IInterceptionEngine`, `IRoutingPolicy`, `IFastPathEngine`, `IDnsSinkhole`, `IDnsFeedbackReporter`, `IPipelineOrchestrator`, `IAiInferenceChannel`, וכו').
  - **שכבה ארכיטקטונית:** Cross-Module Public Contracts.
  - **מבני נתונים, אבטחה ואלגוריתמים:** חוזים קפואים (immutable/frozen) המקשרים בין כל 6 הפרויקטים של מגן בלי תלויות מעגליות.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  הקובץ הזה הוא "השפה המשותפת" של כל מודולי המערכת. הוא מגדיר איך נראית החלטת חסימה או אישור, איך מתארים חיבור רשת, ומה כל רכיב במערכת מתחייב לספק לרכיבים האחרים.

### 48. `src/Magen.Shared/CoreCounters.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/CoreCounters.cs` (23 LOC)
  - **מחלקות ומתודות מרכזיות:** `CoreCounters` (`FlowsProcessed`, `AiJobsCompleted`, `IncrementFlow`, `IncrementAiJob`).
  - **שכבה ארכיטקטונית:** Shared Telemetry / Lock-Free Counters.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מוני `long` נטולי נעילות המשתמשים ב-`Interlocked.Increment` ו-`Volatile.Read`, הנחשפים לפקודת `STATUS` ב-IPC.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  מונה פשוט ומהיר שסופר כמה חיבורי רשת וכמה בדיקות AI עברו במערכת מאז ההפעלה, בלי להאט את התוכנה, כדי שנוכל לראות מצב פעילות תקין בסטטוס המערכת.

### 49. `src/Magen.Shared/HalachicModestyProfile.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/HalachicModestyProfile.cs` (989 LOC)
  - **מחלקות ומתודות מרכזיות:** `HalachicTier` (`BasicSafe`..`MehadrinAbsolute`), `HumanPresencePolicy`, `HalachicCalibrationLoadStatus`, `HalachicTierDescriptor`, `PixelHeuristicThresholds`, `HalachicVideoSamplingPolicy`, `HalachicCalibrationMetrics`, `HalachicModestyProfile`, `HalachicModestyPolicyBinder` (`Resolve`, `ClampIntensity`, `BuildFromDocument`).
  - **שכבה ארכיטקטונית:** Policy & Halachic Modesty Calibration Model.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מודל 6 רמות צניעות על סקאלת 0–100 עם טבלת כיול של 101 נקודות (מטעינת JSON או נוסחה אנליטית מובנית) ואינטרפולציה ליניארית ללא הקצאות (`Resolve(double)`).
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-06` (החלפת ברירת מחדל של `double.NaN` ב-`ClampIntensity` מ-`0.0` ל-`50.0` Fail-Safe) ו-`SHRD-09` (הוספת בדיקת `bool[] seenTier` ב-`BuildFromDocument` למניעת כפילות רמות והשארת רמה ריקה בקובץ כיול פגום).
- **הסבר בעברית פשוטה:**
  זהו המנוע המתמטי של 6 רמות הצניעות במגן (מבסיסי ועד מהדרין מוחלט). כשאתה מזיז את המחוון בין 0 ל-100, הקובץ הזה מתרגם את המספר הזה בצורה חלקה ומדויקת לכל ספי התמונות, הווידאו והטקסט.

### 50. `src/Magen.Shared/IntensityProfile.Config.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/IntensityProfile.Config.cs` (79 LOC)
  - **מחלקות ומתודות מרכזיות:** `DynamicProfileConfig` (`ApplyTo`, `MigrateFromV1`).
  - **שכבה ארכיטקטונית:** Policy Configuration DTO (`magen-dynamic-profile/1`).
  - **מבני נתונים, אבטחה ואלגוריתמים:** DTO להגדרות עקיפת נפחי זיכרון ותוקף שמירה עם הצמדה לטווחים בטוחים (clamping) והמרה מגרסה 1.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  מייצג את ההגדרות המתקדמות של נפחי הזיכרון ושמירת ההיסטוריה שאפשר לשנות בקובץ הפרופיל, ומוודא שכל מספר נשאר בתוך גבולות בטוחים.

### 51. `src/Magen.Shared/IntensityProfile.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/IntensityProfile.cs` (99 LOC)
  - **מחלקות ומתודות מרכזיות:** `IntensityProfile` (`FromIntensity`, `ToFilteringThresholds`).
  - **שכבה ארכיטקטונית:** Continuous Filtering Intensity Model.
  - **מבני נתונים, אבטחה ואלגוריתמים:** גוזר מעוצמה רציפה 0..100 את ספי החסימה/התרה לדף ולאובייקטים, מקביליות AI, תקציב זמן נתיב איטי, מספר פריימי וידאו וערכי שמירה.
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-06` — שינוי נפילת `double.IsNaN(intensity)` ב-`FromIntensity` מ-`0.0` (הכי מקל) ל-`50.0` (ברירת מחדל ניטרלית ובטוחה).
- **הסבר בעברית פשוטה:**
  ממיר מספר אחד של עוצמת סינון (0 עד 100) לחבילה שלמה של החלטות עבודה — כמה מחמיר להיות, כמה זמן לתת ל-AI לחשוב, וכמה תמונות לדגום מכל סרטון.

### 52. `src/Magen.Shared/Magen.Shared.csproj`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/Magen.Shared.csproj` (20 LOC)
  - **תפקיד טכני:** קובץ פרויקט MSBuild עבור ספריית התשתית `Magen.Shared` (`net10.0`), כולל `System.IO.Hashing 10.0.0` ו-8 הגדרות `InternalsVisibleTo` למודולי מגן ולבדיקות.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  קובץ הבנייה של הספרייה המשותפת שעליה נשענים כל שאר חלקי מערכת מגן.

### 53. `src/Magen.Shared/MagenEtwSource.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/MagenEtwSource.cs` (136 LOC)
  - **מחלקות ומתודות מרכזיות:** `MagenEtwSource` (`EventSource` בשם `Magen-Core-Telemetry`), `Keywords`, `MagenTelemetry` (`Block`, `AiFault`, `Tamper`, וכו').
  - **שכבה ארכיטקטונית:** Observability / Windows ETW Structured Security Telemetry.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מקור אירועי ETW מובנה עם 5 אירועי אבטחה ומחזור חיים ללא חשיפת תוכן גלישה אישי (Zero-PII).
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  יומן אירועים מובנה לתוך מערכת הניטור של Windows (ETW) שמתעד תקלות, חסימות או ניסיונות חבלה בקבצי האבטחה — בלי לשמור או לחשוף את תוכן הגלישה הפרטי שלך.

### 54. `src/Magen.Shared/MagenOptions.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/MagenOptions.cs` (294 LOC)
  - **מחלקות ומתודות מרכזיות:** `DnsOptions`, `IngestionOptions`, `AiWorkerOptions`, `ConfigApiOptions`, `InterceptionOptions`, `SecurityHardeningOptions`, `DiskCacheOptions`, `RuntimeUpdatePolicyGate` (`Apply`, `IsDnsAutoUpdateAllowed`, `StrictZeroOutboundMode`, `RecoveryPortalUrl`).
  - **שכבה ארכיטקטונית:** Configuration Contracts & Zero-Outbound Runtime Policy Gate.
  - **מבני נתונים, אבטחה ואלגוריתמים:** חוזי Options-pattern של .NET ושער מדיניות עדכונים חי השולט ב-Zero-Outbound, עדכוני DNS, בדיקות גרסה וכתובת פורטל השחזור.
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-03` (החלפת 6 שדות `volatile` נפרדים ב-`record GateState` בלתי-משתנה המוחלף אטומית ב-`Volatile.Read`/`Volatile.Write` למניעת קריאות קרועות, ואימות `RecoveryPortalUrl` כ-`https://` מוחלט בלבד) ו-`SHRD-05` (יישור תיעוד `DiskCacheOptions` ל-`1 GB default / 4 GB cap / 64 shards` ותיקון שגיאות XML).
- **הסבר בעברית פשוטה:**
  מגדיר את כל קבוצות ההגדרות של המערכת (DNS, AI, מטמון דיסק, אבטחה), ומחזיק את ה"מתג הראשי" של מצב הפרטיות המוחלט (Zero-Outbound) שמאפשר לכבות או להדליק עדכונים חיצוניים בצורה מיידית ואטומית.

### 55. `src/Magen.Shared/Models.Scoring.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/Models.Scoring.cs` (107 LOC)
  - **מחלקות ומתודות מרכזיות:** `ObjectScore`, `ScoringContext` (`Sigmoid`), `StageCompletion`, `UnifiedVerdict` (`CreateAllow`, `CreateBlock`, `CreateSurgical`).
  - **שכבה ארכיטקטונית:** Bayesian Scoring Models & UVDM v2 Terminal Verdict.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מצב ניקוד דו-מסלולי (דף שלם + אלמנטים בודדים), פונקציית סיגמואיד חסומה ל-`[-20, +20]`, ופסק דין סופי בלתי-משתנה.
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-01` — הצמדת קלט `ScoringContext.Sigmoid` ל-`[-ClampMagnitude, ClampMagnitude]` לפני `1.0 / (1.0 + Math.Exp(-x))` לביטול קפיצה לא-מונוטונית ב-`±20` ושמירת `NaN -> 0.5`.
- **הסבר בעברית פשוטה:**
  מגדיר איך מחשבים ושומרים את ציון הסיכון של עמוד שלם ושל כל תמונה או רכיב בתוכו, ואיך נראה "פסק הדין הסופי" שמכריע אם להציג, לטשטש או לחסום.

### 56. `src/Magen.Shared/Models.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/Models.cs` (70 LOC)
  - **מחלקות ומתודות מרכזיות:** `FilteringContextObject` (FCO), `ObjectEvidence`, `StageResult` (`CreateFailClosed`), `FilteringThresholds`.
  - **שכבה ארכיטקטונית:** Core Pipeline Data Models.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מודלי הנתונים הבסיסיים שעוברים לאורך הצינור — פרטי הבקשה (`PID`, `URL`, `IsHeadless`), ראיות לכל אובייקט, תוצאת שלב עם מפעל `CreateFailClosed`, וספי הכרעה.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  "התיק האישי" של כל בקשת גלישה שעוברת במערכת — מה הכתובת, איזו תוכנה ביקשה אותה, אילו ראיות נאספו בדרך ומהם ספי ההחלטה.

### 57. `src/Magen.Shared/MultiSpectrumPipeline.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/MultiSpectrumPipeline.cs` (185 LOC)
  - **מחלקות ומתודות מרכזיות:** `RiskSpectrumBand` (`GreenClean`..`RedConfirmedBlock`), `AdaptiveStageBudget`, `StageEvidenceContribution`, `PipelineEvidenceEnvelope` (`ProbabilityToSignedPrior`, `ApplyStageEvidence`, `ToStageSignalContext`).
  - **שכבה ארכיטקטונית:** Magen 2.6 5-Band Multi-Spectrum Bayesian Envelope.
  - **מבני נתונים, אבטחה ואלגוריתמים:** צבירה רציפה של log-odds מרוסנים וחסומים across שכבות L0–L4, סיווג ל-5 רמות צבע (ירוק עד אדום), ועדכון תקציב השלבים הבאים בזמן אמת (חוסך קריאות AI מיותרות).
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-02` — הרחבת הצמדת `initialPriorProbability` ל-`[0.005, 0.995]` כך ש-`1.0` ממופה ל-`_signedDomainPrior = 0.99` ומפעיל חסימה קשיחה דטרמיניסטית, וצבירת `_l2Score`/`_l3Score` באמצעות `Math.Max` כך שאלמנט נקי בהמשך העמוד לעולם לא ידרוס ציון סיכון גבוה שכבר נמצא.
- **הסבר בעברית פשוטה:**
  זוהי "מעטפת הראיות הרב-צבעית" של מגן (מירוק נקי ועד אדום חסום). במקום החלטה עיוורת של "שחור או לבן", היא צוברת ראיות מכל שכבה בדרך ומתאימה בזמן אמת כמה עמוק צריך לבדוק — וכך משיגה גם דיוק גבוה וגם מהירות גבוהה.

### 58. `src/Magen.Shared/Pipeline.Runner.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/Pipeline.Runner.cs` (228 LOC)
  - **מחלקות ומתודות מרכזיות:** `PipelineContext` (`ApplyLikelihood`, `BorderlinePolicy`), `PipelineRunner` (`Run`).
  - **שכבה ארכיטקטונית:** Staged Pipeline Execution Engine.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מריץ שלבי `IPipelineStage` לפי סדר עולה, תומך בקיצור דרך (short-circuit), מעדכן יחסי סבירות בייסיאניים מרוסנים, ממיר כל תקלה לחסימה בטוחה (Fail-Closed), ומכריע באזור האפור לפי `BorderlinePolicy`.
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-04` — סינון שלבים `null` בבנאי, הגנת `stage.Process(ctx, ct) ?? StageOutcome.FailClosed(stage.Name)` בתוך `try`, והגבלת זריקת `OperationCanceledException` ל-`when (ct.IsCancellationRequested)` בלבד כך שפסק זמן פנימי של שלב הופך לחסימה בטוחה (Fail-Closed) ולא לקריסה.
- **הסבר בעברית פשוטה:**
  זהו "פס הייצור" שמריץ את שלבי הבדיקה אחד אחרי השני לפי הסדר. אם שלב מוקדם כבר בטוח בתשובה הוא עוצר מיד וחוסך זמן, ואם קורה איזה כשל או פסק זמן פנימי באמצע — הוא הופך אותו אוטומטית לחסימה בטוחה.

### 59. `src/Magen.Shared/Pipeline.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/Pipeline.cs` (136 LOC)
  - **מחלקות ומתודות מרכזיות:** `IPipelineStage`, `StageOutcomeKind`, `StageOutcome`, `TrustPolicyLoader` (`Load`).
  - **שכבה ארכיטקטונית:** Pipeline Stage Contract & Trust Policy Loader.
  - **מבני נתונים, אבטחה ואלגוריתמים:** ממשק שלב בצינור, טיפוסי תוצאות (`Continue`, `TerminalAllow`, `TerminalBlock`, `FailClosed`), וטוען קובץ `trust-policy.json` הנופל בבטחה ל-`AllInspect`.
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-12` — דחיית ערכי `matchType` לא מוכרים ותבניות `pattern` ריקות/רווחים בלבד ב-`TrustPolicyLoader.Load` למניעת כלל שגוי שפוטר את כל התוכנות במחשב מבדיקה.
- **הסבר בעברית פשוטה:**
  מגדיר איך בנוי כל "תחנה" (שלב) בצינור הסינון, וטוען מקובץ JSON את רשימת הכללים של תוכנות המערכת המאושרות — תוך וידוא שכלל פגום או ריק לעולם לא יפתח פרצה.

### 60. `src/Magen.Shared/PipelinePriorFusion.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/PipelinePriorFusion.cs` (304 LOC)
  - **מחלקות ומתודות מרכזיות:** `PriorFusionDecision`, `PriorFusionResult`, `PipelinePriorFusion` (`ComputeEffectiveThreshold`, `FuseLogOdds`, `Logit`, `Sigmoid`, `ClassifySpectrumBand`, `ComputeAdaptiveBudget`).
  - **שכבה ארכיטקטונית:** Cross-Stage Bayesian Log-Odds Fusion Math.
  - **מבני נתונים, אבטחה ואלגוריתמים:** ממזג אותות מ-L1 (מוניטין דומיין), L2 (טקסט/DOM), L3 (פיקסלים/וידאו) ורגישות המדיניות במרחב log-odds, מחשב ספי חסימה/התרה דינמיים, וממפה ל-5 רמות `RiskSpectrumBand`.
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-01` & `SHRD-08` — הגנות `NaN` ב-`Logit` (`0.0`) וב-`Sigmoid` (`0.5`), הצמדת קלט `Sigmoid` ל-`[-20, 20]` למונוטוניות מוחלטת ללא קפיצות, נפילה בטוחה ל-`OrangeHighSuspicion` ב-`ClassifySpectrumBand` על ערכים לא-סופיים, והגנות `double.IsFinite` על שדות `StageSignalContext`.
- **הסבר בעברית פשוטה:**
  זהו ה"מחשבון ההסתברותי" שמחבר יחד את כל הרמזים מכל השכבות (דומיין, טקסט, תמונה ורמת הצניעות שבחרת) למספר סיכון אחד מאוחד ואמין, ומוודא שגם ערכים חריגים לעולם לא יגרמו לשחרור בטעות.

### 61. `src/Magen.Shared/StageSignalContext.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/StageSignalContext.cs` (117 LOC)
  - **מחלקות ומתודות מרכזיות:** `StageSignalContext` (`readonly record struct` — `Neutral`, `FromSnapshot`, `WithL2TextRisk`, `WithL3VisualRisk`, `WithDomainPrior`, קבועי `TrustedDomainPrior`, `NeutralDomainPrior`, `RiskyDomainPrior`, `HardBlockDomainPrior`).
  - **שכבה ארכיטקטונית:** Immutable Cross-Stage Signal Carrier.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מבנה ערך קל ובלתי-משתנה המצמיד ומעביר את אותות הסיכון מ-L1/L2/L3 ורגישות המדיניות (`0..1`) אל מנוע ההיתוך וה-AI.
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים ישירים בקובץ (הגנות ה-`IsFinite` הוספו ב-`PipelinePriorFusion.cs` במסגרת `SHRD-08`).
- **הסבר בעברית פשוטה:**
  "פתק קטן וקבוע" שעובר משלב לשלב בצינור הסינון ומעביר איתו את ציוני הסיכון של האתר, הטקסט, התמונה ורמת הרגישות שהגדרת — בלי לבזבז זיכרון.

### 62. `src/Magen.Shared/TrustModel.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/TrustModel.cs` (96 LOC)
  - **מחלקות ומתודות מרכזיות:** `TrafficTrust`, `TrustAction`, `TrustDecision`, `IProcessReputationProvider`, `TrustRule`, `TrustRuleMatchType`, `TrustPolicyDocument` (`AllInspect`).
  - **שכבה ארכיטקטונית:** Process Reputation & Positive-Evidence Trust Model.
  - **מבני נתונים, אבטחה ואלגוריתמים:** היררכיית אמון לתהליכים המבוססת על ראיות חיוביות בלבד (חתימה דיגיטלית/נתיב מאומת), כאשר ברירת המחדל היא בדיקה מלאה (`AllInspect`).
  - **תיקוני QA שלב 2 שיושמו:** ללא שינויים נדרשים בסבב QA שלב 2.
- **הסבר בעברית פשוטה:**
  מגדיר את כללי האמון בתוכנות שרצות על המחשב. כברירת מחדל כל תוכנה עוברת סינון מלא, ורק תהליכי מערכת חתומים ומאומתים במפורש יכולים לקבל פטור מבוקר.

### 63. `src/Magen.Shared/UltraFunnelContracts.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/UltraFunnelContracts.cs` (642 LOC)
  - **מחלקות ומתודות מרכזיות:** `InterceptionMode`, `VerdictNamespace`, `ComputeCostTier`, `ContentVolatility`, `SiteReputationState`, `SiteReputationSnapshot`, `FastAccessDecision`, `CachedVerdictEntry` (סריאליזציית 32 בתים עם CRC32C), ו-7 ממשקי מאגרים (`IShardedVerdictStore`, `IPerceptualHashIndex`, `ISiteReputationStore`, `IUrlPrefixRuleStore`, `IDomBlockFingerprintCache`, `IUnifiedFastAccessGate`, `ISignedProcessRegistry`).
  - **שכבה ארכיטקטונית:** Layer L0 / L0.5 Ultra-Funnel Contracts.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מגדיר את הפורמט הבינארי הדחוס של רשומת מטמון דיסק (32 בתים כולל אימות CRC32C), רמות עלות חישוב (L1–L4), וממשקי שכבת המהירות.
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-11` — דחיית רשומות עם `intensity > 100` בתוך `CachedVerdictEntry.TryRead` למניעת אי-התאמת CRC לאחר clamping.
- **הסבר בעברית פשוטה:**
  מרכז את כל החוזים ומבני הנתונים של "משפך המהירות" (Ultra-Funnel) — המטמון המוצפן בדיסק, מוניטין האתרים, טביעות האצבע של תמונות ובדיקות תקינות הנתונים (CRC32C) שמונעות שימוש בנתונים פגומים.

### 64. `src/Magen.Shared/UnifiedPolicySnapshot.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **נתיב וגודל:** `src/Magen.Shared/UnifiedPolicySnapshot.cs` (319 LOC)
  - **מחלקות ומתודות מרכזיות:** `DomElementAction`, `DomElementPolicy`, `DnsFilteringPolicy`, `AiEscalationPolicy`, `UnifiedPolicySnapshot` (`FromIntensity`), `IUnifiedPolicyProvider`, `UnifiedPolicyCoordinator` (`Current`, `UpdateIntensity`, `PolicyChanged`).
  - **שכבה ארכיטקטונית:** Atomic Unified Policy Snapshot & Lock-Free Coordinator.
  - **מבני נתונים, אבטחה ואלגוריתמים:** מאחד את מדיניות ה-DNS, ה-DOM, הפיקסלים, הווידאו וה-AI לתמונת מצב אטומית אחת בלתי-משתנה הנגזרת מעוצמת 0..100, עם קריאת `Current` חסרת נעילות (`Volatile.Read`).
  - **תיקוני QA שלב 2 שיושמו:** `SHRD-10` — סריאליזציית `UnifiedPolicyCoordinator.UpdateIntensity` תחת `Lock _updateLock` ובידוד `try/catch` לכל מאזין ב-`PolicyChanged` למניעת קבלת עדכונים שלא בסדר כרונולוגי, תוך שמירת `Current` נטול נעילות לחלוטין.
- **הסבר בעברית פשוטה:**
  זהו "צילום המצב האחיד" של כל מדיניות הסינון במערכת. כשאתה משנה את רמת הצניעות בממשק, הקובץ הזה מחליף את כל ההגדרות (DNS, דפי HTML, תמונות, וידאו ו-AI) בבת אחת בצורה חלקה ומסודרת, כך שכל המערכת מתעדכנת יחד באותו רגע.
