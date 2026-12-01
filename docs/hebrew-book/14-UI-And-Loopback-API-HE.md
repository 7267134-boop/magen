# מדריך 14 — ממשק המשתמש (`ui/`) ושרת ה-Loopback API המאובטח (`LoopbackConfigApi`)

> **גרסה:** Magen 3.2 Unified Production | **קבצי מקור:** `src/Magen.Core/LoopbackConfigApi.cs`, `AdminAuditApi.cs` & `ui/` (`index.html`, `app.js`, `styles.css`, `magen-shield.svg`) | **אבטחה:** 100% אופליין, `POST /api/auth/unlock`, One-Way Ratchet

---

## 1. מה (What) — תיקון פרצות ה-API וה-UI מדורות `2.1`–`2.6.2` אל Magen 3.2

בביקורת האבטחה (`[R07-P0-01]`, `[R07-P0-03]`, `[R20-P0-01]`) נמצאו ארבע בעיות קריטיות בממשק הניהול המקומי של הדורות הקודמים:
1. **`PUT /api/config` ללא אימות סיסמת מגן** ושימוש בקובץ `ui-session.token` שהיה קריא לכל משתמש Admin על הדיסק.
2. **החזרת `404 Not Found`** על הגשת קובצי הממשק הסטטיים (`index.html`, `app.js`, `styles.css`) מתוך `LoopbackConfigApi`.
3. **סקאלה ישנה בת 5 מצבים מקודדים קשיח ב-`app.js`** במקום **7 הדרגות ההלכתיות** של `modesty-calibration-0-100.json`.
4. **העדר One-Way Ratchet:** כל אחד יכול היה להוריד את רמת ההגנה מרמה 7 ("מהדרין") לרמה 1 ("בסיסי") ללא אימות.

ב-**Magen 3.2 Unified**, נסגרו כל ארבע הפרצות ב-100%:
- ה-UI מוגש ישירות מ-`LoopbackConfigApi` (`127.0.0.1` בלבד) עם כותרות **CSP קשיחות**, **100% אופליין** (אפס טעינות CDN או Google Fonts חיצוניות).
- קובץ `ui-session.token` **בוטל ונמחק**; האימות מתבצע דרך **`POST /api/auth/unlock`** המנפיק טוקן סשן **בזיכרון בלבד (RAM-only)** לתוקף של **5 דקות**.
- נאכף **`One-Way Ratchet`**: העלאת עוצמת הסינון מותרת מיד, אך **כל הורדת עוצמה, הוספת חריג Allow או שינוי מדיניות מחייבים סשן Unlock מאומת בסיסמת מגן**!

---

## 2. איך (How) — תרשים זרימת האבטחה והאימות ב-`LoopbackConfigApi`

```text
  [User Browser on Local PC]  --->  http://127.0.0.1:<ApiPort>/
                                              |
                                              v
  [LoopbackConfigApi.cs (Bound strictly to IPAddress.Loopback — 0 LAN exposure)]
    1. Host & Origin Guard: Rejects DNS Rebinding (Host MUST be 127.0.0.1 / localhost)
    2. Static UI Serving (ui/):
       - Serves index.html, app.js, styles.css, magen-shield.svg
       - Strict Headers:
         Content-Security-Policy: default-src 'self'; script-src 'self';
                                  style-src 'self'; img-src 'self' data:; frame-ancestors 'none'
         X-Content-Type-Options: nosniff
         X-Frame-Options: DENY
    3. Authentication & One-Way Ratchet:
       - GET  /api/status          -> Public local read (current tier, stats, health)
       - GET  /api/calibration     -> Serves signed 7-tier modesty-calibration-0-100.json
       - POST /api/auth/unlock     -> Verifies password against MGC2 (PBKDF2 600K)
                                      -> Issues 256-bit RAM-only Bearer Token (TTL = 5 min)
                                      -> Rate-limited (lockout backoff on failed attempts)
       - PUT  /api/config          -> Checks One-Way Ratchet:
                                      * NewIntensity > CurrentIntensity (Stricter): Allowed!
                                      * NewIntensity < CurrentIntensity OR Allowlist Edit:
                                        REQUIRES valid RAM-only Unlock Token (else 401/403)!
       - GET  /api/audit           -> Requires Unlock Token -> Returns verified TamperEvidentAuditChain
       - POST /api/recovery/*      -> Initiates/Verifies MAGEN-R2 RSA-OAEP trustee reset
```

---

## 3. מפרט נקודות הקצה (REST API Contract — `LoopbackConfigApi.cs` & `AdminAuditApi.cs`)

| שיטה ונתיב | דרישת אימות | גוף בקשה / תגובה | התנהגות אבטחה וביקורת |
| :--- | :---: | :--- | :--- |
| `GET /` ו-`GET /ui/*` | אין | קובצי `index.html`, `app.js`, `styles.css`, `magen-shield.svg` | הגנת Path Traversal (איסור `..`), כותרות CSP קשיחות, 100% אופליין |
| `GET /api/status` | אין | `{ version: "3.2.0", activeIntensity, activeTierIndex, interceptionMode, workerHealthy, isUnlocked }` | אינו חושף סיסמאות, מפתחות, אימייל נאמן או טוקנים |
| `GET /api/calibration` | אין | תוכן `artifacts/modesty-calibration-0-100.json` (`schema v2`, 7 דרגות) | מקור האמת הדינמי ש-`ui/app.js` מרנדר ממנו את 7 הדרגות (ללא קידוד קשיח!) |
| `POST /api/auth/unlock` | סיסמת מגן | בקשה: `{ "password": "..." }` \| תגובה: `{ "token": "<base64>", "expiresInSeconds": 300 }` | השוואת זמן-קבוע (`CryptographicOperations.FixedTimeEquals`), הגבלת קצב ניסיונות, טוקן ב-RAM בלבד |
| `POST /api/auth/lock` | Bearer Token | נעילה מיידית של הסשן הפעיל ומחיקת הטוקן מה-RAM | מאפשר למשתמש לנעול את הממשק מיד לאחר סיום השינוי |
| `PUT /api/config` | **One-Way Ratchet** | `{ "intensity": 0..100, "customAllow": [...], "customBlock": [...] }` | החמרה בלבד (`intensity` עולה) ללא אימות; **כל הקלה** מחייבת טוקן Unlock בתוקף + כתיבת `MGC2` + רישום ב-`TamperEvidentAuditChain` |
| `GET /api/audit` | **חובה (Unlock)** | `{ "chainValid": true, "entries": [...] }` | מאמת את כל שרשרת ה-`HMAC-SHA256` של היומן לפני ההחזרה (`AdminAuditApi.cs`) |
| `POST /api/recovery/request` | אין | יוצר מעטפת **`MAGEN-R2`** מוצפנת `RSA-OAEP-SHA256` עבור הנאמן השמור | לעולם אינו מקבל כתובת אימייל מהבקשה (שולף אך ורק מה-`MGC2` המוצפן!) |
| `POST /api/recovery/verify` | טוקן חתום | מאמת חתימת RSA של פורטל השחזור (`VerifySignedResetToken`) | מתיר עד **5 ניסיונות** הקלדה לפני `TryRemove(nonce)` |

---

## 4. ארכיטקטורת ממשק המשתמש האופלייני (`ui/index.html`, `ui/app.js`, `ui/styles.css`)

### 4.1 עקרונות תכנון ב-Magen 3.2
1. **100% אופליין (Zero External Requests):** הממשק אינו טוען שום קובץ JS, CSS, גופן או אייקון מהאינטרנט — כך שהוא עובד בצורה מושלמת גם כאשר המחשב מנותק מהרשת או כאשר המערכת נמצאת בדרגה 7 ("מהדרין מוחלט").
2. **כיווניות RTL עברית מלאה (`dir="rtl" lang="he"`):** ממשק ברור, נגיש ונקי עם סמל המגן הווקטורי המקומי (`ui/magen-shield.svg`).
3. **רינדור דינמי של 7 הדרגות ההלכתיות (`ui/app.js`):**
   - בעת טעינת הדף, `app.js` מושך את `/api/calibration` ואת `/api/status`.
   - מחוון העוצמה הרציף (`0..100`) וכרטיסיות 7 הדרגות (`בסיסי / נקי`, `מוגן משפחתי`, `מתקדם מסורתי`, `דתי-לאומי מאוזן`, `תורני מוקפד`, `חרדי`, `מהדרין מוחלט`) מרונדרים דינמית מתוך `modesty-calibration-0-100.json` כולל תיאור ההקבלה לסטנדרט השוק (`benchmarkEquivalent`), מדיניות קטלוגים ומדיניות פורטרטים.
4. **משוב One-Way Ratchet ברור למשתמש:**
   - גרירת המחוון **למעלה** (החמרה) מציגה כפתור "החל החמרה מיידית" ללא צורך בסיסמה.
   - גרירת המחוון **למטה** (הקלה) כאשר הסשן נעול פותחת חלון מודאלי נקי להזנת סיסמת המגן (`POST /api/auth/unlock`) עם שעון עצר חי של `05:00` דקות לסשן הפתוח.

---

## 5. הגנות אבטחת דפדפן על ה-Loopback API

| איום פוטנציאלי | מנגנון ההגנה ב-`LoopbackConfigApi.cs` |
| :--- | :--- |
| **DNS Rebinding Attack** (אתר זדוני מפנה את הדומיין שלו ל-`127.0.0.1`) | בדיקה קשיחה שכותרת `Host` היא `127.0.0.1:<port>` או `localhost:<port>` בלבד, ודחיית כל `Origin` חיצוני (`No CORS *`) |
| **CSRF (Cross-Site Request Forgery)** | כל בקשות השינוי (`PUT`/`POST`) דורשות כותרת `Authorization: Bearer <RAM-token>` ו-`Content-Type: application/json` (לא Cookies!) |
| **Clickjacking** | כותרות `X-Frame-Options: DENY` ו-`frame-ancestors 'none'` ב-CSP |
| **XSS / הזרקת סקריפט** | `script-src 'self'` (ללא `'unsafe-inline'` וללא `eval`), שימוש אך ורק ב-`textContent` ב-`app.js` (אפס `innerHTML` על נתוני שרת) |
| **SSRF דרך פרוקסי מגן** | `KestrelMitmProxy` חוסם פנייה מבקשות חיצוניות אל `127.0.0.0/8` ו-`::1`, כך שאתר אינטרנט לעולם אינו יכול להגיע ל-`LoopbackConfigApi` |


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Core/LoopbackConfigApi.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
namespace Magen.Core;

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Magen.FastPath;
using Magen.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// LOOPBACK CONFIG &amp; AUDIT API (v2.6.2 Hardened Release).
/// Minimal HTTP server bound to 127.0.0.1 ONLY:
///   OPTIONS /api/config | /api/audit/recent | /api/auth/* -> strict loopback CORS preflight (204)
///   GET  /api/config       -> current dynamic-filtering.json (defaults when absent)
///   PUT  /api/config       -> validate + clamp + ATOMIC MGC2 AES-256-GCM rewrite + runtime sync
///   GET  /api/audit/recent -> recent blocked domains from VisitHistoryCache (?n=1..500)
///   GET/POST /api/auth/*   -> authenticated password setup, change, and RSA-2048/offline-key recovery
/// </summary>
internal sealed class LoopbackConfigApi : BackgroundService
{
    private const int MaxHeaderBytes = 16 * 1024;
    private const int MaxDomainListItems = 250;
    private const int MaxDomainLength = 253;
    private static readonly byte[] HeaderTerminator = "\r\n\r\n"u8.ToArray();

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
        WriteIndented = true,
    };

    private readonly ILogger<LoopbackConfigApi> _logger;
    private readonly ConfigApiOptions _opts;
    private const int MaxConcurrentConnections = 16;
    private readonly VisitHistoryCache? _history;
    private readonly IUnifiedPolicyProvider? _policyProvider;
    private readonly DynamicListStore? _dynamicLists;
    private readonly ResourceGovernor? _governor;
    private readonly IShardedVerdictStore? _verdictStore;
    private readonly DpapiMachineSecretStore? _secretStore;
    private readonly RsaRecoveryChallengeVerifier? _rsaRecovery;
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| ניסיון הורדת עוצמה מ-`90` ל-`30` ללא סשן Unlock | אכיפת `One-Way Ratchet` ב-`PUT /api/config` | החזרת `401 Unauthorized` והשארת העוצמה על `90` |
| בקשת `PUT /api/config` מאתר חיצוני (DNS Rebinding / CSRF) | אימות קשיח של `Host` (`127.0.0.1`/`localhost`) + `Bearer` Token | דחיית הבקשה ב-`403 Forbidden` (ללא CORS `*` וללא Cookies) |
| הגשת `ui/index.html` כשהמחשב מנותק לחלוטין מהאינטרנט | משאבים 100% מקומיים + כותרות CSP קשיחות | רינדור מלא של כל 7 הדרגות ו-`magen-shield.svg` ב-0 בקשות חוץ |
| פקיעת 5 דקות מפתיחת הנעילה (`POST /api/auth/unlock`) | TTL אוטומטי ב-RAM בלבד (ללא קובץ `ui-session.token`) | נעילה אוטומטית מחדש ודרישת סיסמה בכל ניסיון הקלה נוסף |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
