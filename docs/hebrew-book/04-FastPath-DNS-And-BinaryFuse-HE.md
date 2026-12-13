# מדריך 04 — שכבות L0.5 ו-L1: מטמון מוצפן מבוזר (`UnifiedFastAccessGate`) ושער ה-DNS המקוטלג בן 793K הדומיינים

> **גרסה:** Magen 3.2 Unified Production | **פרויקט מקור:** `src/Magen.FastPath/` & `artifacts/dns/` | **ביצועים:** `< 0.1 ms` (L0.5), `< 0.2 ms` (L1)

---

## 1. מה (What) — פיצול `Magen.FastPath` לשתי שכבות הגנה מהירות

בגרסת `Magen 2.1` הישנה, שכבת `FastPath` כללה מסנן `BinaryFuseFilter` בסיסי ו-`DnsSinkholeResponder` שטוח בלבד. ב-**Magen 3.2 Unified**, הורחב הפרויקט לארכיטקטורה דו-שכבתית מתקדמת הפועלת בתת-מילישנייה לפני כל פענוח TLS או הרצת מודל AI:

1. **שכבה L0.5 — שער הגישה המהיר המוצפן (`UnifiedFastAccessGate`):**
   - מאחסן פסיקות קודמות (URL, דומיין, טביעת DOM ו-pHash של תמונות) ב-**`ShardedDiskVerdictStore`** המוצפן ב-**`AES-256-GCM`** עם מסנני **`PerShardCuckooFilter`** בזיכרון.
   - משמר פרמטרי `?query` סמנטיים (`CacheKeyHierarchy`) ומגביל תוצאות חיפוש דינמיות ל-TTL של `60` שניות (`[R09-P0-01]`).
   - מפעיל אינדקס **`PerceptualHashIndex`** (Multi-Index Hashing ב-4 חלונות של 16 ביט) לחסימת תמונות פסולות חוזרות במרחק המינג `<= 4` (כולל שיקוף אופקי).
2. **שכבה L1 — שער ה-DNS המקוטלג (`CategorizedDomainIndex` + `DomainVerdictEngine`):**
   - מאגר חתום של **`793,174` דומיינים מסווגים** (`artifacts/dns/magen-dns-v3.2-categorized.tsv.gz` + `.sig` + `.pub`).
   - מפת סיביות בת **16 קטגוריות (`DnsCategory`)** כולל הדגל הקריטי **`DualUseRequireDeepInspect (0x8000)`** המונע היתר גורף לדומייני ענן רב-דייריים (`[R10-P0-01]`).
   - מנוע מוניטין דינמי (**`SiteReputationStore`**) ומנוע למידה מסתגלת (**`DnsAdaptiveLearningEngine`**) המזין את ה-`L1PriorRisk` אל תוך ה-`PipelinePriorFusion`.

---

## 2. איך (How) — תרשים זרימת הנתונים בשכבות L0.5 ו-L1

```text
           [Incoming Request: Domain + Full URL (with ?query) + ActiveIntensity]
                                            |
                                            v
+======================================================================================+
|  LAYER L0.5: UnifiedFastAccessGate (< 0.1 ms)                                        |
|  1. CacheKeyHierarchy: Normalize(Span<char>) -> Keep semantic ?query (q, v, id...)   |
|  2. PerShardCuckooFilter (in-RAM negative filter, 0 disk I/O on miss)                |
|  3. ShardedDiskVerdictStore (AES-256-GCM encrypted shards, HKDF per-shard key)       |
|  4. Dynamic Search TTL Guard: search/feed URLs capped at 60s TTL                     |
|  5. DomBlockFingerprintCache & PerceptualHashIndex (MIH 4x16-bit, Hamming <= 4)      |
+======================================================================================+
                     | (Cache Hit: Fresh & Intensity-Compatible)    | (Cache Miss)
                     v                                              v
         [Immediate Allow / Block]       +=============================================+
                                         |  LAYER L1: DomainVerdictEngine (< 0.2 ms)   |
                                         |  1. VerdictCache (Hot RAM LRU)              |
                                         |  2. RadixRuleSet (User/Admin Explicit Rules)|
                                         |  3. UrlPrefixRuleStore (Subdomain Trie)     |
                                         |  4. CategorizedDomainIndex (793,174 rows)   |
                                         |     - Exact Match + Parent Suffix Walk      |
                                         |     - Multi-Tenant Cloud Suffix Guard:      |
                                         |       ONLY DualUseRequireDeepInspect 0x8000 |
                                         |       propagates (NEVER blanket Allow!)     |
                                         |  5. SiteReputationStore + DnsHeuristic      |
                                         +=============================================+
                                            /                 |                 \
                                  (Hard Block)       (DualUse / Unclear)     (Protected Allow)
                                       /                      |                       \
                                      v                       v                        v
                            [DNS Sinkhole / 403]    [Mandatory L2-L4 MITM]    [Fast Allow + Prior]
                                                    + L1 Prior Log-Odds
```

---

## 3. שכבה L0.5 — `ShardedDiskVerdictStore`, `PerShardCuckooFilter` ושימור `?query`

### 3.1 למה אסור היה למחוק את `?query` (סגירת `[R09-P0-01]`)
בגרסאות מוקדמות, נרמול מפתח המטמון השמיט את מחרוזת ה-Query (`?q=...`, `?v=...`). התוצאה הייתה פרצת אבטחה קטלנית: ביקור אחד ב-`https://example.com/search?q=torah` נשמר כ-`Allow` תחת המפתח `example.com/search`, ומיד לאחריו חיפוש אסור `https://example.com/search?q=explicit` קיבל `Allow` מיידי מהמטמון!

**התיקון המלא ב-`CacheKeyHierarchy.cs` וב-`UnifiedFastAccessGate.cs`:**
- נרמול המפתח עובד על `ReadOnlySpan<char>` ב-`stackalloc` (ללא הקצאות `string` מיותרות ב-Hot Path).
- פרמטרי מעקב שיווקיים בלבד (`utm_*`, `fbclid`, `gclid`) מנוקים, בעוד שכל פרמטר סמנטי (`q`, `query`, `search`, `v`, `id`, `page`, `tag`, `p`) **נשמר במלואו** כחלק מגיבוב המפתח.
- עמודים דינמיים (חיפוש, פיד, דף בית של פורטל) מקבלים **TTL מרבי של 60 שניות** בלבד, ואינם נשמרים במטמון לטווח ארוך.
- כל רשומת מטמון קשורה ל-`IntensityBucket` (דרגה `1..7`): העלאת עוצמת הסינון פוסלת מיד היתרים שנשמרו בדרגה נמוכה יותר (Fail-Closed).

### 3.2 מבנה ההצפנה של `ShardedDiskVerdictStore.cs`
כדי למנוע ממשתמש מקומי לקרוא היסטוריית אתרים מתוך קובץ המטמון או להזריק רשומת `Allow` מזויפת לדיסק:
- המטמון מחולק ל-**Shards** קבועים לפי גיבוב `XxHash64` של מפתח הנורמליזציה.
- כל Shard מוצפן ב-**`AES-256-GCM`** עם `Nonce` ייחודי בן 96 ביט ותג אימות `Tag` בן 128 ביט (`AAD` הכולל את מספר ה-Shard וגרסת הסכימה).
- מפתח ההצפנה נגזר באמצעות `HKDF-SHA256` ממפתח המאסטר המוגן ב-DPAPI (`LocalMachine / SYSTEM`).
- מול כל Shard יושב בזיכרון **`PerShardCuckooFilter`** המאפשר זיהוי `Cache Miss` תוך `~40 ns` ללא שום קריאת דיסק.

---

## 4. שכבה L1 — אינדקס `793,174` הדומיינים ודגל `DualUseRequireDeepInspect`

### 4.1 פירוט קובץ הנתונים החתום (`magen-dns-v3.2-categorized.tsv.gz`)
- **גודל מאגר מאומת:** `793,174` דומיינים מסווגים לאחר ניקוי ואימות אמפירי בחטיבה 3.
- **חתימה קריפטוגרפית:** מלווה בקובצי `.sig` (Ed25519) ו-`.pub` הנבדקים בעלייה לפני בניית האינדקס בזיכרון.
- **תיקון סיווג ענן ואתרים ישראליים (`[R10-P0-01]`):**
  - הוסרו **55 דומייני ענן רב-דייריים** (`googleapis.com`, `cloudfront.net`, `azureedge.net`, `amazonaws.com`, `github.io`, `netlify.app` ועוד) מסיווג `IlEssential` (שבעבר העניק להם היתר עיוור!), והועברו לדגל **`DualUseRequireDeepInspect (0x8000)`**.
  - תוקנו חסימות-שווא (False Positives) על אתרי חדשות וצרכנות ישראליים לגיטימיים (`13news.co.il`, `carrefourclub.co.il`).

### 4.2 מפת 16 סיביות הקטגוריות (`DnsCategory` — מאומתת מול `src/Magen.Shared/DnsCategory.cs`)

| ביט (Hex) | שם קטגוריה (`DnsCategory`) | התנהגות ב-`DnsCategoryPolicy.Evaluate` |
| :---: | :--- | :--- |
| `0x0001` | `IlEssential` | אתרי ממשלה, קופות חולים, בתי חולים, בנקים וחירום (`0..100` **ALWAYS ALLOW** — 0 דומייני ענן!) |
| `0x0002` | `TorahEdu` | תורה, הלכה, מוסדות לימוד, אוניברסיטאות ישראליות ואקדמיה (`0..100` **ALWAYS ALLOW**) |
| `0x0004` | `IlCommerceServices` | מסחר, חדשות, תעסוקה, טכנולוגיה ושירותים ישראליים נקיים (`0..85 ALLOW`, `86..100 INSPECT`) |
| `0x0008` | `GlobalClean` | תשתית גלובלית נקייה ותשתיות OS/PKI מאומתות (`0..85 ALLOW`, `86..100 INSPECT`) |
| `0x0010` | `Adult` | **Hard Block** אוניברסלי — תוכן מבוגרים / NSFW (`0..100 BLOCK`) |
| `0x0020` | `MalwarePhishing` | **Hard Block** אוניברסלי — נוזקות, פישינג, C2 והונאות (`0..100 BLOCK`) |
| `0x0040` | `DohVpnBypass` | **Hard Block** אוניברסלי — DoH/DoT/DoQ, VPN, Tor ועקיפות Proxy (`0..100 BLOCK`) |
| `0x0080` | `Gambling` | הימורים מקוונים, קזינו ופוקר (`15..100 BLOCK`) |
| `0x0100` | `PiracyWarez` | פיראטיות, טורנטים וסטרימינג לא-חוקי (`35..100 BLOCK`) |
| `0x0200` | `AdsTrackers` | פרסומות, חלונות קופצים ועוקבים כולל EasyList Hebrew (`20..100 BLOCK`) |
| `0x0400` | `SocialMedia` | רשתות חברתיות (`0..75 INSPECT`, `76..100 BLOCK`) |
| `0x0800` | `ShortFormVideo` | וידאו קצר וסטרימינג לא מאומת (מדורג מ-`Intensity >= 40`) |
| `0x1000` | `DatingChat` | היכרויות וצ'אט אקראי (`30..100 BLOCK` — מיושר לדרגה 3) |
| `0x2000` | `DrugsViolence` | סמים, נשק ואלימות (`25..100 BLOCK`) |
| `0x4000` | `DynDnsShortener` | DynDNS מנוצל ומקצרי קישורים (`70..100 BLOCK`) |
| `0x8000` | `DualUseRequireDeepInspect` | **פלטפורמות UGC/ענן/חיפוש גלובליות (`0..85 UNCLEAR` → MITM L2–L4 מלא; `86..100` או `WhitelistOnly` → `BLOCK`)** |

### 4.3 אלגוריתם ירושת סיומת רב-דיירי (`CategorizedDomainIndex.cs`)

כאשר נבדק תת-דומיין כגון `evil-bucket.s3.amazonaws.com`:
1. המנוע מבצע קודם `TryGetExact` על הדומיין המלא (ב-`O(1)` באמצעות מערך גיבוב דחוס).
2. אם אין התאמה מדויקת, הוא מטפס במעלה ההורים (`s3.amazonaws.com` -> `amazonaws.com`).
3. **כלל הגנת ענן רב-דיירי:** אם דומיין ההורה הוא סיומת ענן משותפת (`Multi-tenant cloud suffix`), המנוע **לעולם אינו מוריש `ProtectedAllowMask`**, אלא מוריש **אך ורק** את הדגל `DualUseRequireDeepInspect (0x8000)` כדי להכריח פיקוח L2–L4 מלא על תת-הדומיין!
4. מנגד, דגלי `HardBlockMask` (כגון אתר מבוגרים ראשי) כן מועברים בירושה לכל תתי-הדומיין שלו.

---

## 5. `UrlPrefixRuleStore`, `SiteReputationStore` ו-`DnsAdaptiveLearningEngine`

### 5.1 עץ ה-Trie של קידומות URL (`UrlPrefixRuleStore.cs`)
- תוקן ממצא `HIGH-03` / `[R09-P1-01]`: כעת כלל על `example.com/ads` תופס גם תתי-דומיין `sub.example.com/ads` באמצעות הפיכת רכיבי הדומיין (`com.example.sub`) בתוך עץ ה-Trie, תוך עבודה על `ReadOnlySpan<char>` ללא הקצאת מחרוזות בערימה.

### 5.2 משוב סגור (Closed-Loop Feedback) בין L2–L4 לבין L1
כאשר שכבות L2–L4 ב-`KestrelMitmProxy` מכריעות על עמוד או תמונה, הן מדווחות חזרה אל `DomainVerdictEngine.RecordVerdictFeedback(...)`:
- **`SiteReputationStore.cs`:** מעדכן ממוצע נע משוקלל (EWMA) של שיעור החסימות בדומיין. דומיין שמתחיל לחשוף תכנים פוגעניים מקבל `L1PriorRisk` גבוה יותר, שמקשיח את ספי L2–L4 עבור הבקשות הבאות.
- **`DnsAdaptiveLearningEngine.cs`:** מזהה דומיינים עוינים חדשים (DGA / מראות חדשות) ומקדם אותם זמנית למטמון החסימה המהיר תחת פיקוח `ResourceGovernor.cs` למניעת זליגת זיכרון.

### 5.3 `BinaryFuseFilter.cs` ו-`DnsSinkholeResponder.cs`
- `BinaryFuseFilter` (8-bit / 16-bit) משמש כמסנן ממברשיפ דחוס במיוחד (~9 ביט לרשומה, אפס False Negatives) עבור רשימות חסימה סטטיות ענקיות.
- `DnsSinkholeResponder` משיב `0.0.0.0` / `::` (או `NXDOMAIN` לפי מדיניות) על שאילתות DNS לדומיינים ב-`HardBlockMask`, ומונע אף פתיחת Handshake TCP אל שרתים חסומים.


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.FastPath/CategorizedDomainIndex.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
namespace Magen.FastPath;

using System.Buffers;
using System.IO.Hashing;
using System.Runtime.CompilerServices;
using System.Text;
using Magen.Shared;

/// <summary>
/// MAGEN 3.2 CATEGORIZED BINARY FUSE-16 INDEX WITH ZERO-ALLOCATION PARENT-SUFFIX WALKING.
/// Combines:
///   1. O(1) 3-probe BinaryFuse16 pre-filter (rejects 99.9985% of non-members in ~4 ns).
///   2. Parallel sorted (ulong[] exactHashes, ushort[] categoryMasks) for ZERO false positives
///      and exact 16-bit <see cref="DnsCategory"/> retrieval (including DualUseRequireDeepInspect 0x8000).
///   3. Zero-allocation <see cref="ReadOnlySpan{T}"/> parent-domain suffix walking guarded against
///      both country-code public suffixes (.co.il, .org.il, .co.uk) AND multi-tenant cloud suffixes
///      (github.io, pages.dev, amazonaws.com, cloudfront.net, vercel.app, netlify.app, etc.).
/// </summary>
/// <remarks>
/// Iron Documentation Rule (What/How/Why):
/// - What: Imports CategorizedDomainIndex from 2.5-DNS into Magen 3.2 Unified and extends the
///   suffix-walk boundary with multi-tenant cloud/shared-hosting suffixes ([R10-P0-01], [R10-P0-03]).
/// - How: Adds MultiTenantCloudSuffixes to the parent-walk stop guard so a block on one tenant
///   cannot propagate onto shared cloud suffixes while still allowing exact DualUseRequireDeepInspect matches.
/// - Why: Prevents over-blocking shared cloud platforms while preserving zero-allocation O(1) lookups.
/// </remarks>
internal sealed class CategorizedDomainIndex
{
    private static readonly int MaxSeedRetries = 16;

    // Common two-label public suffixes where walking further up would match an entire country TLD.
    private static readonly HashSet<string> TwoLabelPublicSuffixes = new(StringComparer.Ordinal)
    {
        "co.il", "org.il", "net.il", "ac.il", "k12.il", "gov.il", "muni.il", "idf.il",
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "com.br", "org.br", "gov.br", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.cn", "net.cn", "org.cn", "com.tr", "com.mx", "com.ar", "com.ua",
        "co.nz", "co.za", "co.kr", "co.in", "com.sg", "com.hk", "com.tw", "com.pl",
        "com.es", "com.fr", "com.de", "co.id", "com.my", "com.vn", "com.ph", "com.sa",
    };

    // Multi-tenant cloud/hosting suffixes: never inherit a HardBlock/Allow across unrelated tenants,
    // though DualUseRequireDeepInspect (0x8000) on the suffix itself IS propagated to enforce MITM inspection.
    private static readonly HashSet<string> MultiTenantCloudSuffixes = new(StringComparer.Ordinal)
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| חיפוש שני באותו דף עם `?q=explicit` אחרי `?q=torah` | שימור פרמטרי Query סמנטיים ב-`CacheKeyHierarchy` | מפתחות מטמון נפרדים + TTL מרבי של `60s` לדפי חיפוש — אפס דליפת Allow |
| תת-דומיין פוגעני תחת `*.s3.amazonaws.com` | כלל Multi-Tenant Cloud Suffix ב-`CategorizedDomainIndex` | לעולם אינו יורש `ProtectedAllowMask`; יורש רק `DualUseRequireDeepInspect (0x8000)` |
| החלפת קובץ `magen-dns-v3.2-categorized.tsv.gz` בקובץ מזויף | אימות חתימת Ed25519 (`.sig` מול `.pub`) | דחיית הקובץ ודיווח כשל שלמות במצב Fail-Closed |
| העלאת עוצמת הסינון ב-UI מדרגה 2 לדרגה 6 | `IntensityBucket` כחלק ממפתח המטמון ב-L0.5 | פסילה מיידית של היתרי עבר מדרגה 2 ואכיפת בדיקה מחדש לפי דרגה 6 |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
