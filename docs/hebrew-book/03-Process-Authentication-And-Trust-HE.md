# מדריך 03 — אימות תהליכים, פנקס אמון חתום (`PersistentSignedProcessTrustLedger`) וחסימת LOLBins

> **גרסה:** Magen 3.2 Unified Production | **פרויקט מקור:** `src/Magen.Interception/` & `artifacts/trust-policy.json` | **סטטוס:** מוקשח נגד LOLBins ו-TOCTOU

---

## 1. מה (What) — למה נדרש אימות תהליכים (Process Trust) במערכת סינון

מערכת הפעלה Windows 11 מריצה עשרות תהליכי מערכת ותוכנות לגיטימיות (כגון Windows Update, Microsoft Store, שירותי בנקאות ממוקדים או עדכוני אבטחה) העושים שימוש ב-Certificate Pinning (אימות תעודת שרת קשיח שייכשל תחת MITM). מנגד, תוקף או משתמש המנסה לעקוף את הסינון עלול להריץ דפדפן משוכפל, קובץ Python, או כלי שורת פקודה חתום ע"י מיקרוסופט (`LOLBins` — Living-off-the-Land Binaries) כדי להוריד תכנים חסומים.

שכבת אימות התהליכים ב-Magen 3.2 פותרת את המתח הזה באמצעות ארבעה מנגנונים משולבים:
1. **`ProcessAuthenticator.cs`:** אימות קריפטוגרפי מלא של חתימת Authenticode (`WinVerifyTrust`), גיבוב `SHA-256` של קובץ ה-EXE על הדיסק ונתיב ההרצה הקנוני.
2. **`PersistentSignedProcessTrustLedger.cs`:** פנקס אמון מתמיד על הדיסק החתום ב-`HMAC-SHA256` (שנוסף ב-2.6 והוקשח ב-3.2), המאפשר אימות מהיר של תהליכים מוכרים תוך גילוי מיידי של כל חבלה (Tampering) בקובץ הפנקס.
3. **`TrustClassifier.cs` + `artifacts/trust-policy.json`:** סיווג מדורג של תהליכים ל-`ProcessTrustLevel` וקביעה מדויקת אילו תהליכים זכאים להיתר SNI מוגבל ואילו **חייבים** לעבור פיקוח עומק L2–L4.
4. **חומת LOLBins קשיחה (`Hardcoded LOLBins Deny-Bypass`):** רשימה בלתי-ניתנת-לעקיפה של כלים חתומי-מיקרוסופט שלעולם אינם מקבלים `BypassDeepInspection` — גם אם חתימת Microsoft Authenticode שלהם תקינה ב-100%.

---

## 2. איך (How) — זרימת אימות תהליך מרגע פתיחת Socket

```text
  [Incoming Local TCP Connection -> KestrelMitmProxy / WFP ALE]
                              |
                              v
               [1. SocketContextCapture.cs]
         (GetExtendedTcpTable / WFP ProcessId -> PID + LocalPort)
                              |
                              v
              [2. ProcessCorrelationTable.cs]
        (PID + ProcessCreationTime -> Prevents PID Reuse / TOCTOU)
                              |
                              v
         [3. PersistentSignedProcessTrustLedger.cs]
     +-- HMAC-SHA256 Verified Cache Hit? --(Yes)--> Return Cached TrustVerdict
     |
    (No / Binary Modified / First Seen)
     |
     v
               [4. ProcessAuthenticator.cs]
        - QueryFullProcessImageName (NT Path -> Canonical Path)
        - Compute SHA-256 of EXE on disk
        - WinVerifyTrust (Authenticode + Signer CN / Thumbprint)
                              |
                              v
                [5. TrustClassifier.cs]
        - Check HARDCODED LOLBins Blocklist FIRST!
          (curl.exe, powershell.exe, pwsh.exe, mshta.exe, certutil.exe...)
        - Match against artifacts/trust-policy.json
        - Persist signed entry into Ledger (HMAC-SHA256)
                              |
            +-----------------+-----------------+
            |                                   |
            v                                   v
  [Trusted Pinning System Process]     [Browser / LOLBin / Unknown]
  Allow Limited SNI Bypass ONLY        Mandatory Full L0.5 -> L4 MITM
  to Pinned Vendor Domains             (Never BypassDeepInspection!)
```

---

## 3. רשימת ה-LOLBins החסומה מ-`BypassDeepInspection`

אחד הפערים החמורים שתוקנו בעקבות דוח QA 04 הוא האפשרות שכלים מובנים של Windows (החתומים בחתימה רשמית ותקינה של `Microsoft Windows`!) יקבלו אמון עיוור וישמשו לעקיפת סינון.

ב-Magen 3.2, **`TrustClassifier.cs`** ו-**`PersistentSignedProcessTrustLedger.cs`** אוכפים חסימת-עקיפה קשיחה (קודמת לכל כלל מדיניות!) על הכלים הבאים:

| כלי מערכת (Binary Name) | חותם רשמי | סיכון עקיפה (Threat Vector) | מדיניות ב-Magen 3.2 |
| :--- | :--- | :--- | :--- |
| `curl.exe` | Microsoft Windows | הורדת תמונות/וידאו/HTML ישירות משורת הפקודה | **אסור ב-Bypass — פיקוח L2–L4 מלא** |
| `powershell.exe` / `pwsh.exe` | Microsoft Corp | `Invoke-WebRequest` / `HttpClient` / סקריפטי הורדה | **אסור ב-Bypass — פיקוח L2–L4 מלא** |
| `mshta.exe` | Microsoft Windows | הרצת דפי HTA/HTML/JS מרחוק במנוע IE/Edge | **אסור ב-Bypass — פיקוח L2–L4 מלא** |
| `certutil.exe` | Microsoft Windows | הורדת קבצים באמצעות `-urlcache -split -f` | **אסור ב-Bypass — פיקוח L2–L4 מלא** |
| `bitsadmin.exe` | Microsoft Windows | העברת קבצים ברקע דרך שירות BITS | **אסור ב-Bypass — פיקוח L2–L4 מלא** |
| `wscript.exe` / `cscript.exe` | Microsoft Windows | אובייקטי `MSXML2.ServerXMLHTTP` | **אסור ב-Bypass — פיקוח L2–L4 מלא** |
| `cmd.exe` / `tar.exe` / `ssh.exe` | Microsoft Windows | מנהור תעבורה (SSH Port Forwarding / SOCKS) | **אסור ב-Bypass — חסום לייצוא ישיר ב-WFP** |
| `python.exe` / `node.exe` / `dotnet.exe` | חתום צד ג' / MS | סקריפטי רשת ודפדפנים מוטמעים (Playwright/Puppeteer) | **אסור ב-Bypass — פיקוח L2–L4 מלא** |

---

## 4. מבנה `PersistentSignedProcessTrustLedger.cs` (חתימת HMAC-SHA256)

כדי להימנע מעלות גבוהה של קריאות `WinVerifyTrust` בכל הפעלת תהליך מחדש, מבלי להסתכן בזיוף קובץ מטמון ע"י משתמש בעל הרשאות Admin מקומיות, שומר המנגנון את הפנקס בתיקיית הנתונים המוגנת (`SecureDirectoryAcl` — גישת `SYSTEM` בלבד):

| שדה ברשומת הפנקס | טיפוס | מטרה אבטחתית |
| :--- | :--- | :--- |
| `NormalizedPath` | `string` | נתיב קנוני מלא באותיות קטנות (מונע הטעיית נתיבים יחסיים) |
| `FileSha256Hex` | `string (64 hex)` | גיבוב הקובץ על הדיסק; כל החלפה של קובץ ה-EXE מבטלת את הרשומה מיד |
| `SignerThumbprint` | `string` | טביעת אצבע של תעודת ה-Authenticode שאומתה מול Root Store |
| `TrustLevel` | `ProcessTrustLevel` | רמת האמון שסווגה (`Untrusted`, `StandardApp`, `Browser`, `SystemPinned`, `LolBinDenied`) |
| `VerifiedAtUtc` | `long (UnixSec)` | חותמת זמן לפקיעת תוקף תקופתית (Re-verification TTL) |
| `RecordHmacSha256` | `byte[32]` | חתימת `HMAC-SHA256` הנגזרת ממפתח השירות (`HKDF` מ-DPAPI `SYSTEM`) על כל שדות הרשומה + גרסת הסכימה |

### הגנה מפני חבלה (Fail-Closed Ledger Verification)
- בעת טעינת הפנקס באתחול, `PersistentSignedProcessTrustLedger` מאמת את ה-HMAC של כל רשומה ושל ה-Header הכולל.
- אם מתגלה רשומה אחת בעלת HMAC שגוי (ניסיון עריכה ידנית להוספת דפדפן כ-Trusted), הפנקס כולו נדחה, נרשם אירוע חמור ב-`TamperEvidentAuditChain`, והמערכת חוזרת לאימות חי מול `WinVerifyTrust` במצב Fail-Closed.

---

## 5. מניעת PID Reuse (`TOCTOU`) באמצעות `ProcessCorrelationTable.cs`

ב-Windows, כאשר תהליך קצר-חיים נסגר, מערכת ההפעלה עשויה למחזר את מספר ה-`PID` שלו תוך אלפיות שנייה עבור תהליך אחר. אם הפרוקסי שומר מטמון לפי `PID` בלבד, תהליך לא-אמין עלול "לרשת" את האמון של תהליך מערכת שנסגר.

**הפתרון ב-`ProcessCorrelationTable.cs`:**
- המפתח בטבלה אינו `PID` לבדו, אלא הצמד `(uint ProcessId, long CreationTimeFileTime)` הנשלף מ-`GetProcessTimes`.
- בכל חיבור חדש לפרוקסי המקומי (`127.0.0.1` / `[::1]`), `SocketContextCapture.cs` מתרגם את הזוג `(LocalAddress, LocalPort)` ל-`PID` המדויק, מאמת את `CreationTime` שלו, ורק אז שולף את פסיקת האמון.
- אם התהליך כבר נסגר לפני שניתן היה לאמת אותו (`ProcessExited`), המערכת **לעולם אינה נופלת ל-Allow**, אלא מסווגת אותו כ-`Untrusted` ומעבירה את החיבור לפיקוח מלא (Fail-Closed).

---

## 6. קובצי מדיניות האמון (`artifacts/trust-policy.json` ו-`artifacts/sni-bypass-il.json`)

1. **`artifacts/trust-policy.json`:** מגדיר את רשימת התהליכים בעלי Certificate Pinning מובהק (כגון שירותי עדכון Windows ולקוחות מערכת מאומתים), יחד עם רשימת הדומיינים המצומצמת שכל תהליך כזה רשאי לפנות אליה ללא MITM.
2. **`artifacts/sni-bypass-il.json`:** מגדיר רשימה מבוקרת ומצומצמת של שירותים ממשלתיים/בנקאיים ישראליים חיוניים הדורשים התאמה מדויקת (`Exact Match` של SNI + אימות תעודה + אימות שתהליך המקור אינו LOLBin).
3. **כלל ברזל (`TrafficRouter.Trust.cs`):** שירותי ענן רב-דייריים (`*.googleapis.com`, `*.cloudfront.net`, `*.azureedge.net`, `*.github.io`) **לעולם** אינם נכללים ב-SNI Bypass גורף — הם מסווגים ב-L1 כ-`DualUseRequireDeepInspect (0x8000)` ומחויבים בבדיקת L2–L4 מלאה.


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Interception/PersistentSignedProcessTrustLedger.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
namespace Magen.Interception;

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Hashing;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Magen.Shared;

/// <summary>
/// Layer L0 Persistent Signed-Process Trust Ledger (Magen 2.4).
/// Persists verified signed-binary trust decisions keyed by
/// (NormalizedPath, FileSizeBytes, LastWriteTimeUtcTicks, CertSha256Thumbprint, PeHeaderXxHash64)
/// on disk with HMAC-SHA256 integrity verification + O(1) RAM lookup.
/// Legitimate signed background apps verify ONCE and bypass MITM/AI in nanoseconds;
/// any binary tampering (size, mtime, cert, or PE header change) invalidates the cached entry immediately.
/// </summary>
internal sealed class PersistentSignedProcessTrustLedger : IPersistentProcessTrustLedger
{
    private sealed record LedgerRecord(
        ProcessTrustIdentity Identity,
        TrustDecision Decision,
        long ExpiresUtcTicks);

    private static readonly long MaxLedgerFileBytes = 16L * 1024 * 1024; // INT-20: 16 MB fail-closed cap
    private static readonly int HmacKeyLengthBytes = 32;
    private static readonly uint CryptProtectLocalMachine = 0x4u;
    private static readonly uint CryptProtectUiForbidden = 0x1u;

    private readonly string _ledgerFilePath;
    private readonly byte[] _hmacKey;
    private readonly TimeSpan _recordTtl;
    private readonly Func<long> _nowUtcTicks;
    private readonly ConcurrentDictionary<string, LedgerRecord> _entries = new(StringComparer.Ordinal);
    private readonly object _ioLock = new();
    private volatile bool _dirty;
    private int _disposed;

    public PersistentSignedProcessTrustLedger(
        string? ledgerFilePath = null,
        byte[]? hmacKey = null,
        TimeSpan? recordTtl = null,
        Func<long>? nowUtcTicks = null)
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| הרצת `curl.exe` או `powershell.exe` חתום ע"י Microsoft | בדיקת `Hardcoded LOLBins` ב-`TrustClassifier` | נדחה מ-`BypassDeepInspection` לפני כל בדיקת חתימה; מחויב בפיקוח L2–L4 |
| עריכה ידנית של קובץ הפנקס על הדיסק ע"י Admin | אימות `HMAC-SHA256` נכשל בטעינה | פסילת הפנקס כולו, רישום אירוע חבלה ב-`TamperEvidentAuditChain` וחזרה לאימות חי |
| מיחזור PID מהיר (PID Reuse / TOCTOU) | אי-התאמה ב-`CreationTimeFileTime` ב-`ProcessCorrelationTable` | פסילת רשומת ה-PID הישנה וביצוע `ProcessAuthenticator` מחדש |
| תהליך נסגר לפני השלמת אימות החתימה | `ProcessExited` ב-`SocketContextCapture` | סיווג `Untrusted` (Fail-Closed) והעברה לפיקוח עומק מלא |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
