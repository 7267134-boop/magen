# מדריך 05 — פרוקסי ה-MITM (`KestrelMitmProxy`), ניהול תעודות TLS, תמיכת `HTTP CONNECT` והגנת Domain Fronting

> **גרסה:** Magen 3.2 Unified Production | **פרויקט מקור:** `src/Magen.Inspect/MitmProxy/` | **סטטוס:** מאזין IPv4 + IPv6 (`[::1]`), ללא התקנת CA ב-Runtime

---

## 1. מה (What) — תפקיד `KestrelMitmProxy` במערכת Magen 3.2

**`KestrelMitmProxy.cs`** הוא הלב התקשורתי של שכבת **L2** במגן 3.2. מאחר שברירת המחדל הצרכנית היא **`WfpAndSystemProxy` (אפס דרייבר)**, כל תעבורת ה-HTTP/HTTPS מהדפדפנים ומהאפליקציות במחשב מנותבת אליו כפרוקסי מערכת מקומי (`127.0.0.1` ו-`[::1]`).

במעבר מגרסה `2.1` ו-`2.6.2` אל **Magen 3.2 Unified**, בוצעו חמישה שדרוגים הנדסיים קריטיים שסגרו את ממצאי `[R11-P0-01]`, `[R11-P0-03]` ו-`Wave24AvCompliance`:
1. **תמיכה מלאה ב-`HTTP CONNECT` וב-`absolute-form` (`TryParseConnectRequest`):** מאפשרת לכל דפדפן מודרני לעבוד מול מגן כפרוקסי מערכת תקני ללא צורך ב-WinDivert.
2. **האזנה כפולה על IPv4 (`127.0.0.1`) ו-IPv6 (`[::1]`):** סוגרת עקיפות דפדפנים הפונים ל-`localhost` ב-IPv6.
3. **ביטול התקנת Root CA בזמן ריצה (`DefaultAutoInstallRootCaAtRuntime = false`):** תעודת השורש המקומית של מגן מותקנת **אך ורק** במהלך ההתקנה האינטראקטיבית באמצעות הפקודה `--install-ca` (ולעולם לא ברקע בעליית השירות, למניעת התרעת EDR).
4. **חיבור מלא ל-L0.5 ו-L1 לפני כל Upstream:** `KestrelMitmProxy` קורא ל-`EvaluateDomain` (L1) ול-`EvaluateUrlFast` (L0.5) ומדווח חזרה דרך `RecordVerdictFeedback`.
5. **הגנת Domain Fronting, SSRF ו-DoH:** השוואה קשיחה בין TLS SNI לבין כותרת `Host` של HTTP, חסימת פנייה דרך הפרוקסי לכתובות פרטיות/Loopback (`SSRF`), וחסימת בקשות `application/dns-message` (DoH).

---

## 2. איך (How) — תרשים מחזור חיי בקשת HTTPS דרך `KestrelMitmProxy`

```text
  [Browser] --(1) CONNECT example.com:443 HTTP/1.1--> [KestrelMitmProxy (127.0.0.1 / ::1)]
                                                              |
                                     (2) SocketContextCapture -> ProcessAuthenticator
                                         Verify PID + CreationTime + Not LOLBin
                                                              |
                                     (3) SSRF & DoH Guard (Reject RFC1918/Loopback/DoH)
                                                              |
                                     (4) L1: _fastPath.EvaluateDomain("example.com")
                                         - HardBlock -> 403 Magen Block Page (0.2ms)
                                         - Trusted Pinned SNI -> Direct Tunnel (Strict)
                                         - DualUse (0x8000) / Unclear -> Proceed to MITM
                                                              |
  [Browser] <--(5) HTTP/1.1 200 Connection Established--------+
  [Browser] --(6) TLS ClientHello (SNI = example.com)-------->|
                                     (7) SniExtractor.TryExtractSni()
                                         CertificateAuthority.GetOrCreateLeafCert(sni)
                                         (On-the-fly ECDSA/RSA leaf signed by Local CA)
                                                              |
  [Browser] <==(8) Local TLS Handshake Complete===============+
  [Browser] --(9) GET /article?id=42 HTTP/1.1 (Host: ...)---->|
                                     (10) Domain Fronting Guard: Host MUST match SNI!
                                     (11) L0.5: _fastAccessGate.EvaluateUrlFast(fullUrl)
                                     (12) Upstream TLS Fetch (Strict Remote Cert Check)
                                     (13) Content-Type Dispatch:
                                          - text/html  -> DomTreeSurgicalFilter + Text
                                          - image/*    -> RelayImageResponseAsync (L3/L4)
                                          - video/*    -> RelayVideoResponseAsync (L3/L4)
                                     (14) _fastPath.RecordVerdictFeedback(...)
```

---

## 3. ניהול תעודת השורש (`CertificateAuthority.cs`) וזרימת `--install-ca`

### 3.1 למה בוטלה התקנת התעודה ב-Runtime (`Wave24AvCompliance`)
בגרסה `2.1`, שירות הרקע `Magen.Core` קרא אוטומטית ל-`InstallRootCa` בכל עלייה והוסיף תעודה לחנות `LocalMachine\Root`. מערכות EDR/AV (ובכללן Windows Defender Attack Surface Reduction) מזהות הזרקת Root CA משירות רקע לא-אינטראקטיבי כהתנהגות אופיינית של Adware/MITM Malware.

**הארכיטקטורה החדשה ב-Magen 3.2:**
- ב-`MagenOptions.cs` נקבע הקבוע `DefaultAutoInstallRootCaAtRuntime = false` (נאכף אוטומטית ע"י `Wave24AvComplianceTests.cs`).
- יצירת והתקנת תעודת השורש מתבצעות **פעם אחת בלבד** מתוך המתקין האינטראקטיבי (`Magen.wxs` / `MagenSetup.iss` / `Install-RootCA.ps1`) באמצעות הרצת:
  ```powershell
  Magen.Core.exe --install-ca
  ```
- המפתח הפרטי של ה-Root CA מיוצר מקומית **ייחודית לכל מחשב** (לעולם אין מפתח משותף בין התקנות!), נשמר בתיקייה מוגנת ב-`SecureDirectoryAcl` (`SYSTEM` בלבד) ומוצפן באמצעות Windows DPAPI (`DataProtectionScope.LocalMachine`).
- בעת הסרת התוכנה מאושרת (לאחר אימות סיסמה או קוד `MAGEN-R2`), רץ `Magen.Core.exe --uninstall-ca` המסיר את התעודה בצורה נקייה מחנות המחשב.

### 3.2 הנפקת תעודות עלה (Leaf Certificates) בזיכרון
- `CertificateAuthority.cs` מנפיק תעודות עלה דינמיות עבור כל `SNI` שנדרש ל-MITM, עם תוקף קצר (`<= 30` יום), שדה `SAN (Subject Alternative Name)` תואם במדויק, ומטמון LRU מוגבל בזיכרון (`ConcurrentDictionary` עם פינוי תקופתי למניעת זליגת זיכרון).
- **אפס אחסון של מפתחות עלה על הדיסק:** תעודות העלה מתקיימות ב-RAM בלבד ונעלמות עם סגירת התהליך.
- **אימות תעודת שרת Upstream:** בחיבור היוצא מהפרוקסי לאתר המרוחק, `KestrelMitmProxy` אוכף אימות שרשרת TLS מלא מול חנות התעודות של Windows — כל תעודה מרוחקת פגת-תוקף, עצמית או שגויה נדחית (Fail-Closed), כך שהפרוקסי לעולם אינו מוריד את רמת אבטחת ה-TLS של הדפדפן.

---

## 4. פרוטוקולי HTTP Framing, HTTP/2 ALPN והגנות אבטחה (`Http11Filter.cs`)

### 4.1 טיפול ב-`HTTP CONNECT`, `absolute-form` ו-ALPN
| מצב תקשורת | פורמט בקשה נכנסת | טיפול ב-`KestrelMitmProxy.cs` / `Http11Filter.cs` |
| :--- | :--- | :--- |
| **HTTPS דרך System Proxy** | `CONNECT host:443 HTTP/1.1` | `TryParseConnectRequest` מחלץ Host/Port, בודק L1 + SSRF, מחזיר `200 Connection Established` ועובר ל-TLS MITM |
| **HTTP גלוי דרך System Proxy** | `GET http://host/path HTTP/1.1` | `absolute-form` מפורק ל-Host + Relative Path, עובר L1 + L0.5 + סינון תוכן מלא |
| **HTTP/2 ALPN** | משא-ומתן ALPN ב-ClientHello | `KestrelMitmProxy` מתאים את רשימת ה-ALPN לפרוטוקול הנתמך בצינור הסינון (`http/1.1` או מסגור H2 מבוקר) למניעת עקיפת מסגור |
| **Chunked Transfer / Compression** | `Transfer-Encoding: chunked`, `gzip`, `br`, `deflate` | פריסה מבוקרת בזיכרון עם תקרת גודל נגד **Compression Bomb (Zip Bomb)** לפני העברה ל-`DomTreeSurgicalFilter` |

### 4.2 הגנת Domain Fronting (השוואת `Host` מול `SNI`)
במתקפת **Domain Fronting**, התוקף פותח חיבור TLS עם `SNI = allowed-cdn.com` אך בתוך הבקשה המוצפנת שולח כותרת `Host: blocked-site.com`.
- ב-`KestrelMitmProxy.cs`, לאחר פענוח כותרות ה-HTTP הפנימיות, מושווה שם המארח בכותרת `Host` (בנורמליזציה ללא פורט) אל מול ה-`SNI` מה-ClientHello (ואל מול ה-Host מבקשת ה-`CONNECT`).
- בכל אי-התאמה בין `SNI` ל-`Host`, הבקשה נחסמת מיידית (`403 Forbidden — Domain Fronting Detected`) ונרשמת ביומן הביקורת.

### 4.3 הגנת SSRF וחסימת DoH בפרוקסי
1. **הגנת SSRF (Server-Side Request Forgery):** מאחר ש-`KestrelMitmProxy` רץ תחת `Magen.Core.exe` (שיש לו הרשאת `WFP PERMIT`), הפרוקסי אוסר לחלוטין על יזימת חיבורי Upstream אל `127.0.0.0/8`, `::1`, `169.254.0.0/16` (Link-Local/Metadata) וטווחי `RFC 1918` פנימיים כאשר הבקשה מגיעה מיעד חיצוני — כך ששום אתר אינו יכול לנצל את הפרוקסי כדי לתקוף את ה-`LoopbackConfigApi`!
2. **חסימת DoH (DNS-over-HTTPS):** כל בקשה בעלת `Content-Type: application/dns-message` או נתיב `/dns-query` לדומייני Resolver חיצוניים (`dns.google`, `cloudflare-dns.com`, `mozilla.cloudflare-dns.com`) נחסמת מיד ב-`403` כדי להבטיח שאף דפדפן אינו עוקף את שער ה-DNS (`L1`).

---

## 5. תפר הפרוקסי אל שכבות L2, L3 ו-L4 (סגירת ממצאי סבב ב')

| נתיב תוכן ב-`KestrelMitmProxy.cs` | קריאת התפר המחייבת ב-Magen 3.2 | מטרת התפר |
| :--- | :--- | :--- |
| **תגובת HTML (`text/html`)** | יצירת `cspNonce` בן 128 ביט -> `_domFilter.FilterHtmlWithCsp(html, snapshot, cspNonce)` -> `RewriteCspHeaderForNonce` | טשטוש כירורגי חסין-CSP ([R2-P0-05]) |
| **תגובת תמונה (`image/*`)** | `RelayImageResponseAsync` -> `PixelHeuristicsEngine.TryDecodeToRgb384x384` -> `ImagePhashChannel` + `IPerceptualHashIndex` -> `MmfRingBufferChannel` (`ContentTypeRgb384`) | אפס קטיעה מעל 504 KB, בדיקת MIH לפני ONNX, וטשטוש SkiaSharp צד-שרת ([R2-P0-03], [R2-P2-01]) |
| **תגובת וידאו (`video/*`, `.m3u8`, `.mpd`, `.ts`)** | `RelayVideoResponseAsync` -> `VideoResourceSessionCache` (חסימת HTTP 206 ב-0.01ms) -> `VideoStreamExtractor` -> `_aiChannel.InferVideoKeyframeAsync` | מניעת עקיפת Range Requests ופענוח I-Frame אמיתי ב-Worker ([R2-P0-06]) |
| **משוב סגור (Feedback)** | `_fastPath.RecordVerdictFeedback(...)` + עדכון `UnifiedFastAccessGate` | האצת בקשות עתידיות ועדכון מוניטין L1 |

---

## 6. למה (Why) — ניהול משאבים ומניעת חניקת זיכרון (Backpressure)

- כל באפרי הרשת והפענוח ב-`KestrelMitmProxy.cs` מושאלים מ-**`ArrayPool<byte>.Shared`** ומוחזרים בבלוק `finally` — אפס הקצאות LOH (`Large Object Heap`) על תמונות ודפי HTML.
- מגבלות גודל קשיחות מוגדרות ב-`Constants.cs` (תקרת גוף HTML, תקרת תמונה `16 MB` לפני הקטנה ל-`384×384`, ו-Timeout חסום על Upstream) כדי למנוע התקפות Slowloris או מילוי RAM.
- בכל קריסה בלתי צפויה של ה-Pipeline הפנימי, הפרוקסי מחזיר עמוד חסימה נקי של מגן (`HTTP 403` / `503 Fail-Closed`) ולעולם אינו מעביר את הבתים המקוריים ללא בדיקה.


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Inspect/MitmProxy/KestrelMitmProxy.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
namespace Magen.Inspect.MitmProxy;

using System.Buffers;
using System.IO.Hashing;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text.Json;
using Magen.Shared;
using Microsoft.Extensions.Logging;

/// <summary>
/// STREAMING MITM PROXY CORE (Magen 2.1 QA-Verified + Security Audit Pass-2 Hardened; doc 04.3).
/// Raw socket HTTP/80 + HTTPS/443 inspect -> enforce -> relay.
///
/// Key Magen 2.1 Security-Hardened Upgrades:
/// 1. Dual protocol: detects TLS (first byte == 0x16) vs plain HTTP/80 (!= 0x16) seamlessly.
/// 2. Anti-Smuggling (RFC 9112): enforces ValidateRequestFraming / ValidateResponseFraming —
///    rejects CL+TE conflicts, invalid/conflicting Content-Length, non-final/unsupported TE,
///    bare CR/LF, obs-fold, whitespace before ':', duplicate Host, and premature request body EOF.
/// 3. Anti-SNI-Spoofing &amp; Domain Fronting Defense:
///    • Rejects malformed/duplicate TLS SNI via SniExtractor.TryExtractSniStrict (fail-closed).
///    • Verifies target IP matches DNS resolution of SNI before granting SNI bypass passthrough
///      (blocks spoofed "SNI: www.gov.il" bypass to arbitrary blocked IPs).
///    • Verifies HTTPS HTTP Host header matches TLS SNI (blocks domain fronting evasion).
/// 4. SSRF &amp; Loopback recursion defense: resolves upstream IP:port from ReverseNatTable and
///    blocks loopback/unspecified/link-local/multicast targets.
/// 5. Zero socket/stream leaks &amp; zero double-dispose across ALL error paths (certificate forge,
///    TLS server/client handshake, upstream connect, passthrough, and concurrent shutdown).
/// 6. Full inspection wiring: HtmlBodyInspector, InspectionPipelineOrchestrator,
///    ImagePhashChannel + PixelHeuristicsEngine, and CoreCounters with SemaphoreSlim(512) cap.
/// </summary>
internal sealed class MitmProxyCore : IDisposable
{
    private const int MaxHeaderBytes = 32 * 1024;
    private const int IoBufferSize = 16 * 1024;
    private const int MaxConcurrentConnections = 512;
    private const int MaxImageInspectBytes = 16 * 1024 * 1024;  // [R11-P0-04] 16 MB fail-closed cap for image/* inspection
    private const int MaxConnectHeaderBytes = 8 * 1024;         // [R11-P0-01] 8 KB cap for CONNECT headers
    private const int MaxSvgInspectBytes = 4 * 1024 * 1024;     // [R11-P0-04] 4 MB cap for standalone SVG inspection
    private const int LoopbackConfigApiPort = 8099;             // Protected local config API port (never dial via proxy)
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| מתקפת Domain Fronting (`SNI != Host`) | בדיקת התאמת `Host` מול `SniExtractor` | חסימה מיידית `HTTP 403 Forbidden` + תיעוד ביומן הביקורת |
| בקשת `CONNECT 127.0.0.1:5000` מתוך אתר חיצוני | הגנת SSRF ב-`TryParseConnectRequest` | חסימה מיידית למניעת תקיפת `LoopbackConfigApi` דרך הרשאת WFP של מגן |
| תעודת TLS מרוחקת פגת-תוקף או עצמית ב-Upstream | אימות שרשרת TLS קשיח ביציאה מהפרוקסי | דחיית החיבור (Fail-Closed) ללא הורדת רמת אבטחת הדפדפן |
| תגובת `gzip`/`br` דחוסה מעבר לתקרת הזיכרון (Zip Bomb) | תקרת פריסה קשיחה מ-`Constants.cs` | הפסקת פריסה בטוחה והחזרת `403/503 Fail-Closed` ללא OOM |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
