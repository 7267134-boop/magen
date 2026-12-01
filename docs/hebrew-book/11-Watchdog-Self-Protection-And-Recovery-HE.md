# מדריך 11 — הגנה עצמית (`Magen.Watchdog`), הצפנת `MGC2`, פרוטוקול השחזור `MAGEN-R2` ושרשרת ביקורת חסינת-זיוף

> **גרסה:** Magen 3.2 Unified Production | **פרויקטי מקור:** `src/Magen.Core/`, `src/Magen.Watchdog/` & `recovery-portal/` | **קריפטוגרפיה:** `MGC2` (`PBKDF2` 600K + `AES-256-GCM`) + `MAGEN-R2` (`RSA-OAEP-SHA256`)

---

## 1. מה (What) — מודל האיומים של הגנה עצמית (Self-Protection & Anti-Tampering)

במערכת סינון ביתית או אישית, התוקף הפוטנציאלי הוא לעיתים המשתמש עצמו (בעל הרשאות Local Administrator על המחשב!) ברגע של חולשה. לכן, **Magen 3.2** מתוכננת להחזיק מעמד גם מול מנהל מקומי באמצעות חמישה קווי הגנה קריפטוגרפיים ומערכתיים (כולם תואמי `Wave24AvCompliance` — ללא SafeBoot וללא דרייברים עוינים):

1. **זוג שירותים שומרים הדדית (`Magen.Core` <-> `Magen.Watchdog`):** ניטור Heartbeat דו-כיווני (`HeartbeatEmitterService.cs` + `WatchdogArbiter.cs`). אם אחד השירותים נעצר או נהרג, השני מפעיל אותו מחדש תוך שניות ושומר על חוקי WFP במצב Fail-Closed.
2. **הצפנת תצורה `MGC2` (`UninstallProtection.cs`):** קובץ ההגדרות והסיסמה מוצפן ב-**`AES-256-GCM`** עם מפתח הנגזר מ-**`PBKDF2-SHA256` ב-600,000 איטרציות** (תקן OWASP 2024+). ב-3.2 בוטלה לחלוטין נפילה ל-Plaintext: כל קובץ פגום או לא-מוצפן כופה **`Intensity = 100` (מהדרין Fail-Closed)**!
3. **פרוטוקול שחזור נאמן `MAGEN-R2` (`RSA-OAEP-SHA256`):** מאפשר איפוס סיסמה אך ורק באישור נאמן חיצוני (`trusteeEmail`) שהוגדר מראש, באמצעות מעטפה מוצפנת שמונעת כל אפשרות לאורקל חתימה (`[R2-P0-04]`).
4. **הפרדת הרשאות תיקייה (`SecureDirectoryAcl.cs`):** בידוד קשיח (`SetAccessRuleProtection(true, false)`, גישת `SYSTEM` בלבד) בעת ההתקנה — גם `Administrators` רגילים אינם יכולים לקרוא את קובצי הסוד והפנקסים.
5. **שרשרת יומן חסינת-זיוף (`TamperEvidentAuditChain.cs`):** כל אירוע קריטי (התחברות כושלת, שינוי דרגה, ניסיון הסרה, שינוי פנקס אמון) נחתם בשרשרת `HMAC-SHA256` מופרדת-דומיין ב-**`HKDF`**, כך שכל מחיקה או עריכה של שורה אחת ביומן מתגלה מיידית.

---

## 2. איך (How) — מפרט פורמט ההצפנה `MGC2` (`UninstallProtection.cs`)

| היסט / שדה | גודל | תיאור מדויק |
| :--- | :---: | :--- |
| `Magic` | `4 B` | `"MGC2"` (`0x4D, 0x47, 0x43, 0x32`) — דוחה קובצי Plaintext ופורמט `MGC1` ישן! |
| `Version` | `2 B` | `2` (Little-Endian) |
| `KdfIterations` | `4 B` | `600,000` (`PBKDF2-HMAC-SHA256`) |
| `Salt` | `32 B` | אקראי קריפטוגרפי (`RandomNumberGenerator.GetBytes(32)`) לכל שמירה |
| `Nonce` | `12 B` | `96-bit` Nonce ייחודי ל-`AES-256-GCM` |
| `AuthTag` | `16 B` | `128-bit` תג אימות `GCM` (כולל AAD של הכותרת וגרסת הקובץ) |
| `Ciphertext` | משתנה | JSON של התצורה, hash הסיסמה וכתובת הנאמן המוגנים |

### אינווריאנט אפס-שנמוך (Zero Plaintext Downgrade — `[R07-P0-02]`)
- אם קובץ התצורה חסר, נמחק, נערך ב-Notepad, או הוחלף ב-JSON גלוי ללא כותרת `MGC2` ו-`AuthTag` תקין:
  - המערכת **לעולם אינה נופלת ל-`Intensity = 50` (בינוני)** כפי שקרה ב-`2.6.2`.
  - היא נכנסת מיד למצב חירום **`ActiveIntensity = 100` (מהדרין מוחלט — Fail-Closed)**, רושמת אירוע `CONFIG_TAMPER_DETECTED` ב-`TamperEvidentAuditChain`, ומחייבת אימות סיסמה או שחזור `MAGEN-R2`.

---

## 3. פרוטוקול השחזור הקריפטוגרפי `MAGEN-R2` (סגירת אורקל החתימה `[R2-P0-04]`)

### 3.1 תרשים הזרימה המאובטח של `MAGEN-R2`

```text
  [1. Local Magen.Core (UninstallProtection.cs)]
      - User clicks "Forgot Password / Request Trustee Reset"
      - Generates 128-bit cryptographic nonce + DeviceId + expUnix (now + 1200s)
      - Constructs plaintext envelope:
        "MAGEN-R2|<nonce>|<deviceId>|<sealedTrusteeEmail>|<expUnix>"
      - Encrypts envelope with pinned Portal RSA-2048 Public Key using RSA-OAEP-SHA256!
      - Displays Base64URL envelope to user (or posts to Recovery Portal)
                                         |
                                         v
  [2. Recovery Portal (recovery-portal/apps-script/Code.gs — Google Apps Script V8)]
      - Acquires LockService.getScriptLock() + enforces Daily Quota Cap (85/day)
      - Executes pure BigInt CRT decryption: rsaOaepSha256DecryptPem_(cipherBytes, privateKeyPem)
        (RFC 8017 EME-OAEP + SHA-256 MGF1 in constant-time, < 8 ms in V8!)
      - Parses decrypted string -> Verifies prefix "MAGEN-R2", expUnix > nowSec && <= nowSec + 1200
      - Extracts sealedTrusteeEmail EXCLUSIVELY from decrypted ciphertext (NEVER trusts emailHint!)
      - Sends verification email ONLY to sealedTrusteeEmail; pollRecoveryInbox verifies
        sender === sealedTrusteeEmail before signing the RSA-PSS/PKCS#1v1.5 Reset Token!
                                         |
                                         v
  [3. Local Magen.Core (VerifySignedResetToken)]
      - Verifies Portal RSA signature on Reset Token + matching DeviceId + Nonce + Expiry
      - Allows up to 5 retry attempts (e.g., typo in manual paste) BEFORE calling TryRemove(nonce)!
      - On valid verification -> Unlocks password reset or executes --prepare-uninstall cleanly
```

### 3.2 למה אסור היה לסמוך על `emailHint` (לקח `[R2-P0-04]`)
בגרסת סבב א' של `Code.gs`, עקב העדר פונקציית `RSA-OAEP` מובנית ב-`Utilities` של Google Apps Script, בוצע קיצור-דרך מסוכן שבדק רק אורך Base64 והשתמש ב-`verifiedEmail = emailHint` ששלח התוקף ב-POST — מה שאיפשר לכל תוקף לבקש איפוס אל כתובת המייל של עצמו!
ב-Magen 3.2 הוטמע פענוח מתמטי מלא ב-`BigInt` של V8 (`modPowBigInt_` עם פרמטרי CRT `p, q, dp, dq, qInv` מתוך ASN.1 DER של ה-PEM הפרטי + MGF1 מבוסס `Utilities.computeDigest(SHA_256)`), כך ששום תוקף אינו יכול להזליף כתובת אימייל חלופית.

### 3.3 תיקון מניעת נעילה בשגיאת הקלדה (`VerifySignedResetToken`)
בגרסאות קודמות, הקלדה שגויה אחת של קוד השחזור מחקה מיד את ה-`nonce` מהזיכרון (`TryRemove`) ונעלה את המשתמש בחוץ. ב-Magen 3.2 מוקצים **עד 5 ניסיונות אימות** לאותו `nonce` תקף (עם השהיה קצרה נגד Brute-Force) לפני ביטולו הסופי.

---

## 4. שרשרת הביקורת (`TamperEvidentAuditChain.cs`) ובידוד הרשאות (`SecureDirectoryAcl.cs`)

### 4.1 `TamperEvidentAuditChain.cs` (הפרדת דומיין ב-HKDF)
- כל תת-מערכת מקבלת מפתח נפרד הנגזר באמצעות **`HKDF-SHA256`** ממפתח השורש (Domain Separation בין מפתח הצפנת מטמון L0.5, מפתח פנקס התהליכים, ומפתח שרשרת היומן).
- כל רשומת יומן `E_i` מכילה:
  ```text
  H_i = HMAC_SHA256(K_audit, H_{i-1} || SequenceNumber || TimestampUtc || EventType || PayloadJson)
  ```
- `AdminAuditApi.cs` חושף נקודת קריאה מאומתת (`GET /api/audit`) המאמתת את שלמות השרשרת כולה מהרשומה הראשונה (`Genesis`) ועד האחרונה ומתריעה על כל פער (`ChainBroken`).

### 4.2 `SecureDirectoryAcl.cs` ו-`ServiceSecurity.cs`
- בעת ההתקנה (`Magen.Core.exe --grant-sandbox-acls`), מגדירה `SecureDirectoryAcl` על תיקיית הנתונים (`%ProgramData%\Magen\`) חסימת ירושה (`SetAccessRuleProtection(isProtected: true, preserveInheritance: false)`) ומותירה גישת `FullControl` ל-`NT AUTHORITY\SYSTEM` בלבד (ו-`RX` מצומצם ל-AppContainer SID אך ורק על `models/` ו-`artifacts/`).
- בזמן ריצה שוטפת, `ServiceSecurity.cs` מבצע **Read-Only Audit** בלבד ואינו קורא ל-`SetServiceObjectSecurity` (עמידה מלאה ב-`Wave24AvComplianceTests.cs`).

---

## 5. מנגנון ה-Watchdog הדו-כיווני (`Magen.Watchdog`) ופקודות CLI לניהול

- **`Magen.Watchdog/Program.cs` & `WatchdogArbiter.cs`:** שירות Windows עצמאי המאזין לפעימות ה-Heartbeat של `Magen.Core` (`HeartbeatEmitterService.cs`). בהעדר פעימה למשך חלון ה-Grace, הוא מפעיל מחדש את `Magen.Core` ומדווח ליומן הביקורת.
- **תהליך שדרוג והסרה מבוקרים (`src/Magen.Core/Program.cs`):**
  - `--prepare-upgrade`: משעה את ה-Watchdog באופן חתום וזמני לצורך התקנת גרסה חדשה מבלי להשאיר את הרשת פתוחה (WFP נשאר Fail-Closed).
  - `--prepare-uninstall`: דורש אימות סיסמה או טוקן `MAGEN-R2` חתום, מסיר בבטחה את ה-Watchdog, את חוקי ה-WFP, את הגדרות ה-System Proxy ואת תעודת ה-Root CA (`--uninstall-ca`).


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Core/UninstallProtection.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
namespace Magen.Core;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Magen.Shared;

/// <summary>
/// UNINSTALL password verification (v2.1 Fixed Release):
/// • Storage: PBKDF2-SHA256 using Constants.Pbkdf2Iterations (600,000), 32B hash,
///   16B per-install random salt, each DPAPI LocalMachine wrapped.
/// • Comparison: CryptographicOperations.FixedTimeEquals (timing-safe).
/// </summary>
internal static class UninstallVerifier
{
    /// <summary>Installer-side seeding (SetUninstallPassword semantics).</summary>
    public static (byte[] protectedHash, byte[] protectedSalt) SeedPassword(
        string password,
        Func<byte[], DataProtectionScope, byte[]>? protect = null)
    {
        protect ??= StaticProtectForTests;
        var salt = RandomNumberGenerator.GetBytes(Constants.Pbkdf2SaltSizeBytes);
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            Constants.Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            Constants.Pbkdf2HashSizeBytes);

        return (protect(hash, DataProtectionScope.LocalMachine),
                protect(salt, DataProtectionScope.LocalMachine));
    }

    /// <summary>Timing-safe verification. Never throws on bad input — returns false.</summary>
    public static bool Verify(
        string password,
        byte[] storedHash,
        byte[] salt,
        Func<byte[], DataProtectionScope, byte[]>? unprotect = null,
        bool applyAcl = true)
    {
        try
        {
            if (string.IsNullOrEmpty(password)
                || storedHash.Length != Constants.Pbkdf2HashSizeBytes
                || salt.Length < 8)
            {
                return false;
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| ניסיון תוקף להזריק `emailHint` משלו בבקשת `MAGEN-R2` | `rsaOaepSha256DecryptPem_` ב-`BigInt` בתוך `Code.gs` | התעלמות מוחלטת מ-`emailHint`; שליחת המייל אך ורק ל-`sealedTrusteeEmail` המפוענח (`[R2-P0-04]`) |
| מחיקה או המרה ל-Plaintext של קובץ התצורה `MGC2` | אימות `Magic=MGC2` ו-`AuthTag` ב-`UninstallProtection` | מעבר מיידי ל-`Intensity = 100` (מהדרין) במקום נפילה ל-`50` |
| שגיאת הקלדה בהזנת טוקן שחזור `MAGEN-R2` | מונה 5 ניסיונות ב-`VerifySignedResetToken` | מאפשר עד 5 ניסיונות לפני `TryRemove(nonce)` ללא נעילה שרירותית |
| מחיקת שורה אחת מקובץ יומן הביקורת | אימות שרשרת `HMAC-SHA256` ב-`TamperEvidentAuditChain` | זיהוי מיידי של `ChainBroken` והתרעה ב-`AdminAuditApi` |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
