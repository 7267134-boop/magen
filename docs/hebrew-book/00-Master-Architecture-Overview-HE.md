# מדריך 00 — סקירת ארכיטקטורת-העל של מערכת מגן 3.7.3 המאוחדת (Magen 3.7.3 Unified)

> **גרסה:** Magen 3.7.3 Unified Production | **סטטוס:** מאומת ע"י מועצת השבת ([SCR-20261213-01](../adr/SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md)) | **תרשימי Mermaid מאומתים מהקוד (6 תרשימים):** [`docs/system_design.md`](../system_design.md) | **חוקים וטסטים:** `Rule0`–`Rule12` + `Wave24AvComplianceTests` (`91` קובצי טסט פעילים, `6,370+` טסטים מאומתים).

---

## 1. מה (What) — תכלית המערכת ועקרונות היסוד של Magen 3.2

**מגן 3.2 המאוחדת (Magen 3.2 Unified)** היא מערכת סינון צניעות, תכנים פוגעניים ואבטחת גלישה מקומית (100% On-Device, ללא שרת ענן חיצוני וללא דליפת היסטוריית גלישה) עבור מערכת ההפעלה Windows 11 x64 (`.NET 10`). המערכת פועלת לפי עקרון **כשל-סגור מוחלט (Fail-Closed)**: כל חריגה, קריסת תהליך, חתימה קריפטוגרפית שבורה, timeout בערוץ ה-IPC או ניסיון עקיפה גורמים לחסימה אוטומטית ולא להעברה שקטה (אפס Fail-Open).

במעבר מגרסה `2.1` המיושנת לגרסה `3.2 Unified`, הוחלפה ארכיטקטורת המשפך הנוקשה בת 4 השכבות בארכיטקטורת **משפך רב-ספקטרומי בן 6 שכבות (`L0 -> L0.5 -> L1 -> L2 -> L3 -> L4`)** המבוססת על:
1. **אפס דרייבר קרנל כברירת מחדל צרכנית (`Zero-Driver Consumer Default`):** יירוט תעבורה באמצעות `WfpAndSystemProxy` (Windows Filtering Platform + פרוקסי מערכת HTTP CONNECT + חסימת UDP/443 QUIC), בעוד `WinDivertOptIn` נשמר אך ורק כמצב ארגוני אופציונלי מבוקר.
2. **שכבת L0.5 מוצפנת ומהירה (`UnifiedFastAccessGate`):** מטמון פסיקות מבוזר על דיסק (`ShardedDiskVerdictStore` מוצפן ב-AES-256-GCM), מסנני `PerShardCuckooFilter` ואינדקס `PerceptualHashIndex` (MIH) לחסימה תת-מילישנייתית של תכנים חוזרים.
3. **שער DNS מקוטלג בן 793,174 דומיינים (`CategorizedDomainIndex`):** סיביות 16-ביט (`DnsCategory`) כולל הדגל הקריטי `DualUseRequireDeepInspect (0x8000)` המונע היתר גורף לפלטפורמות ענן ומדיה דו-שימושיות.
4. **צינור היתוך בייסיאני מאוחד (`MultiSpectrumPipeline` + `PipelinePriorFusion`):** איחוד אותות מכל השכבות במרחב ה-Log-Odds עם מנגנון אנטי-הלבנה (`-1.60` הגבלת ריכוך ו-`+1.10` קנס ערפול) והתאמה מתמטית מלאה (`56/56`) של **7 הדרגות ההלכתיות (0–100) מול 8 מחלקות Vision v4.1/v4.2**.
5. **ארגז חול מבודד לבינה מלאכותית (`Magen.AI.Worker` ב-AppContainer):** תקשורת זיכרון משותף ב-`RingProtocol v2` (`8 MB` = `16` סלוטים × `512 KB`), מודלי ONNX חתומים ב-Ed25519 (Vision 128×128 עם 8 מחלקות + DictaBERT INT8 לטקסט עברי/אנגלי).
6. **הגנה עצמית, שחזור `MAGEN-R2` וממשק 7 דרגות מאובטח:** אימות `POST /api/auth/unlock` עם נעילת One-Way Ratchet, הצפנת `MGC2` (`PBKDF2-SHA256` 600,000 איטרציות + `AES-256-GCM`), מעטפות שחזור `MAGEN-R2` מוצפנות `RSA-OAEP-SHA256`, ושרשרת יומן חסינת-זיוף (`TamperEvidentAuditChain`).

---

## 2. איך (How) — תרשים זרימת הנתונים המלא (6 שכבות המשפך)

```text
+======================================================================================+
|                           Magen 3.2 Unified — 6-Stage Funnel                         |
+======================================================================================+
|  [Browser / App on Windows 11 x64]                                                   |
|         |  (UDP/443 QUIC Blocked by WFP -> Forced TCP/TLS via Loopback Proxy)        |
|         v                                                                            |
|  [L0: Magen.Interception]                                                            |
|    - WfpFailClosedManager + SystemProxyConfigurer (Zero-Driver Default)              |
|    - ProcessAuthenticator + PersistentSignedProcessTrustLedger (HMAC-SHA256)         |
|    - LOLBins Guard (curl/powershell/mshta/certutil NEVER bypass inspection)          |
|         |                                                                            |
|         v                                                                            |
|  [L0.5: Magen.FastPath — UnifiedFastAccessGate (< 0.1 ms)]                           |
|    - ShardedDiskVerdictStore (AES-256-GCM) + PerShardCuckooFilter                    |
|    - CacheKeyHierarchy (preserves semantic ?query params; 60s dynamic TTL)           |
|    - PerceptualHashIndex (4x16-bit MIH, Hamming <= 4, Mirror-Invariant)              |
|         | (Cache Miss / Gray)                                                        |
|         v                                                                            |
|  [L1: Magen.FastPath — DomainVerdictEngine & CategorizedDomainIndex (< 0.2 ms)]      |
|    - 793,174 Signed Categorized Domains (16-bit DnsCategory bitmask)                 |
|    - DualUseRequireDeepInspect (0x8000) -> Mandatory Unclear -> Force L2-L4 MITM     |
|    - SiteReputationStore + DnsAdaptiveLearningEngine -> emits L1 Prior Log-Odds      |
|         | (Unclear / Dual-Use / Gray)                                                |
|         v                                                                            |
|  [L2: Magen.Inspect — KestrelMitmProxy + DOM + Text (< 2 ms)]                        |
|    - HTTP CONNECT + TLS SNI/Host Domain-Fronting Guard + IPv4/IPv6 [::1]             |
|    - DomTreeSurgicalFilter (FilterHtmlWithCsp + 128-bit Nonce + Balanced Tags)       |
|    - TextScoringEngine (NFKD + Homoglyphs + HTML Entities + Aho-Corasick + MDIC v2)  |
|    - MultiSpectrumPipeline -> PipelinePriorFusion (Bayesian Log-Odds Fusion)         |
|         | (Media / Gray-Band Text)                                                   |
|         v                                                                            |
|  [L3: Magen.Inspect — PixelHeuristics + AVX2 pHash + Video (< 3 ms)]                 |
|    - PixelHeuristicsEngine (single SkiaSharp decode -> 384x384 RGB buffer)           |
|    - ImagePhashChannel (AVX2 Vector256 DCT + Mirror-Invariant 64-bit pHash)          |
|    - VideoStreamExtractor (MP4/WebM/MPEG-TS IDR NALU + VideoResourceSessionCache)    |
|         | (EscalateGrayBand -> Zero-Copy Shared Memory)                              |
|         v                                                                            |
|  [L4: Magen.AI -> RingProtocol v2 (8 MB MMF) -> Magen.AI.Worker (AppContainer)]      |
|    - 16 Slots x 512 KB (128 B Cache-Line Header | 8 KB UTF-8 | 432 KB RGB384/NALU)   |
|    - ModelIntegrity (Ed25519 + SHA-256) -> Vision v4.1 (128x128, 8 Classes)          |
|    - DictaBERT INT8 (512 tokens) + MediaFoundationKeyframeDecoder (H.264/HEVC)       |
|    - EvaluateVisionClassVector (7 Halachic Tiers x 8 Classes) -> Verdict + Feedback  |
+======================================================================================+
|  [Magen.Core & Magen.Watchdog — Self-Protection, Loopback API & Recovery]            |
|    - LoopbackConfigApi (/api/auth/unlock, 5-min session, One-Way Ratchet, 7-tier UI) |
|    - UninstallProtection (MGC2 AES-GCM + MAGEN-R2 RSA-OAEP) + TamperEvidentAuditChain|
+======================================================================================+
```

---

## 3. מפת המודולים והפרויקטים ב-Solution (`src/Magen.sln`)

| פרויקט ב-`src/` | שכבה | תפקיד הנדסי מרכזי ב-Magen 3.2 | מחלקות ליבה מרכזיות |
| :--- | :---: | :--- | :--- |
| **`Magen.Shared`** | רוחבית | חוזים, קבועים (`Rule5`), היתוך בייסיאני וכיול 7 דרגות | `Constants`, `MultiSpectrumPipeline`, `PipelinePriorFusion`, `UnifiedPolicySnapshot`, `HalachicModestyProfile` |
| **`Magen.Interception`** | L0 | יירוט אפס-דרייבר (WFP + System Proxy) ואימות תהליכים | `WfpFailClosedManager`, `SystemProxyConfigurer`, `ProcessAuthenticator`, `PersistentSignedProcessTrustLedger`, `TrafficRouter` |
| **`Magen.FastPath`** | L0.5 / L1 | מטמון מוצפן מבוזר, אינדקס 793K דומיינים ו-MIH pHash | `UnifiedFastAccessGate`, `ShardedDiskVerdictStore`, `CategorizedDomainIndex`, `DomainVerdictEngine`, `PerceptualHashIndex`, `UrlPrefixRuleStore` |
| **`Magen.Inspect`** | L2 / L3 | פרוקסי MITM, סינון DOM עם CSP Nonce, טקסט `MDIC v2`, פיקסלים ווידאו | `KestrelMitmProxy`, `DomTreeSurgicalFilter`, `TextScoringEngine`, `BinaryDictionary`, `PixelHeuristicsEngine`, `ImagePhashChannel`, `VideoStreamExtractor` |
| **`Magen.AI`** | L3→L4 | ניהול ארגז החול, ערוץ זיכרון משותף `RingProtocol v2` וניתוב מולטי-מודאלי | `RingProtocol`, `MmfRingBufferChannel`, `NativeRingAtomics`, `SandboxLauncher`, `AdmissionControl`, `MultimodalRouter` |
| **`Magen.AI.Worker`** | L4 | תהליך AppContainer מבודד להסקת ONNX (Vision + DictaBERT) ופענוח I-Frame | `WorkerLoop`, `VisionScorers`, `ModelIntegrity`, `WordPieceTokenizer`, `MediaFoundationKeyframeDecoder` |
| **`Magen.Core`** | ניהול | שירות Windows ראשי, Loopback API מאובטח, הצפנת `MGC2` ושרשרת ביקורת | `Program`, `Worker`, `LoopbackConfigApi`, `UninstallProtection`, `TamperEvidentAuditChain`, `SecureDirectoryAcl`, `AdminAuditApi` |
| **`Magen.Watchdog`** | הגנה | תהליך משגיח עצמאי לניטור Heartbeat, מניעת סגירה עוינת ושחזור Fail-Closed | `Program`, `WatchdogArbiter`, `MagenWatchdogService` |

---

## 4. למה (Why) — השוואת Magen 2.1 מול Magen 3.2 Unified

| היבט הנדסי | Magen 2.1 (מיושן — בארכיון) | Magen 3.2 Unified (ייצור נוכחי) | הסיבה הארכיטקטונית לשינוי |
| :--- | :--- | :--- | :--- |
| **ברירת מחדל ליירוט** | דרייבר `WinDivert64.sys` + רישום `SafeBoot\Network` | `WfpAndSystemProxy` אפס-דרייבר + חסימת UDP/443 QUIC | מניעת התרעות AV/EDR (`Wave24AvComplianceTests`) ואי-תלות בדרייבר צד ג' חתום EV |
| **התקנת תעודת שורש (CA)** | אוטומטית בזמן עליית השירות (`Runtime`) | אך ורק במתקין האינטראקטיבי (`--install-ca`) | זיהוי EDR של הזרקת Root CA מתוך שירות רקע |
| **החלטת סינון בין שכבות** | ספים נפרדים קשיחים ללא קשר בין שכבות | היתוך `Log-Odds` בייסיאני (`PipelinePriorFusion`) | מניעת התנגשות ספים (`0.76` ישן) ומניעת הלבנת עמודים (Anti-Whitewashing) |
| **מאגר DNS ודומיינים** | רשימה שטוחה + `BinaryFuseFilter` בלבד | `793,174` דומיינים ב-16 קטגוריות + `DualUseRequireDeepInspect` | סגירת פרצת אתרי ענן ופורטלים דו-שימושיים ללא חסימת אתרים חיוניים |
| **טבעת IPC ל-AI** | `RingProtocol v1`: סלוטים של `64 KB` (קטיעת תמונות) | `RingProtocol v2`: `8 MB` (`16 × 512 KB`, `432 KB` RGB384 + `8 KB` טקסט) | 0% קטיעת תמונות Web אמיתיות (`2 MB+`), חיסכון 50% בפענוח, ושליחת טקסט מלא ל-DictaBERT |
| **מודל Vision וכיול** | 64×64, 5 מחלקות, 6 דרגות (`schema v1`) | 128×128, 8 מחלקות (`Vision v4.1/4.2`), 7 דרגות הלכתיות (`schema v2`) | אכיפת "אדם אחד לא צנוע בקהל של 50" (`Worst-Instance Severity`) ב-`56/56` התאמות |
| **ממשל קבצים ב-Drive** | ערבוב גרסאות ושאריות בתיקייה אחת | הפרדת 3 תיקיות קנוניות (`01` ייצור, `02` ארכיון/Staging, `03` תיעוד/QA) | אפס דריסה עיוורת, מעקב `PRODUCTION-MANIFEST.json` ואפס מחיקת היסטוריה |

---

## 5. מפת סדרת 16 המדריכים ההנדסיים (אינדקס הספר המאוחד)

| מס' | קובץ מדריך | תחום הנדסי מכוסה |
| :-: | :--- | :--- |
| `00` | `00-Master-Architecture-Overview-HE.md` | סקירת-על, 6 שכבות המשפך, מפת פרויקטים והשוואת דורות |
| `01` | `01-Shared-Contracts-And-Policy-HE.md` | חוזי `Magen.Shared`, `Constants.cs`, מתמטיקת Log-Odds ו-`UnifiedPolicySnapshot` |
| `02` | `02-Kernel-Interception-WFP-WinDivert-HE.md` | יירוט אפס-דרייבר `WfpAndSystemProxy`, חסימת QUIC, `Wave24AvCompliance` ו-`WinDivertOptIn` |
| `03` | `03-Process-Authentication-And-Trust-HE.md` | אימות תהליכים, `PersistentSignedProcessTrustLedger` (HMAC) וחסימת LOLBins |
| `04` | `04-FastPath-DNS-And-BinaryFuse-HE.md` | שכבות L0.5 ו-L1: `ShardedDiskVerdictStore`, אינדקס `793K`, `DualUseRequireDeepInspect` |
| `05` | `05-MITM-Proxy-TLS-And-HTTP-Framing-HE.md` | `KestrelMitmProxy`, `HTTP CONNECT`, הגנת Domain Fronting/SSRF וזרימת `--install-ca` |
| `06` | `06-HTML-DOM-Surgical-Filtering-HE.md` | `DomTreeSurgicalFilter`, טשטוש מוגן CSP Nonce, תגיות מאוזנות והוצאת קוד מת |
| `07` | `07-Text-Scoring-And-Dictionaries-HE.md` | מנוע טקסט אוניברסלי (NFKD, הומוגליפים, Aho-Corasick) ומילון חתום `MDIC v2` |
| `08` | `08-Pixel-Heuristics-And-pHash-HE.md` | היוריסטיקות YCbCr/384×384, `ImagePhashChannel` ב-AVX2 ואינדקס MIH חסין-שיקוף |
| `09` | `09-Video-Stream-Inspection-HE.md` | חילוץ I-Frames (MP4/WebM/MPEG-TS), `VideoResourceSessionCache` ו-Media Foundation |
| `10` | `10-AI-Sandbox-And-MMF-IPC-HE.md` | `RingProtocol v2` (`8 MB`), `MmfRingBufferChannel`, AppContainer ו-`ModelIntegrity` |
| `11` | `11-Watchdog-Self-Protection-And-Recovery-HE.md` | `MGC2` (`PBKDF2` 600K), `MAGEN-R2` (`RSA-OAEP-SHA256`), `TamperEvidentAuditChain` ו-Watchdog |
| `12` | `12-Build-Installer-And-Deployment-HE.md` | `build.ps1` (`publish-staging`), `Magen.wxs`, `MagenSetup.iss`, `--seed-install-credentials` |
| `13` | `13-Testing-QA-And-Benchmarks-HE.md` | מטריצת 366+ בדיקות, `ArchitectureTests` (Rule0–10), `Wave24`, איסור Hollow Tests וביצועים |
| `14` | `14-UI-And-Loopback-API-HE.md` | `LoopbackConfigApi`, `/api/auth/unlock`, One-Way Ratchet, CSP וממשק 7 הדרגות האופלייני |
| `15` | `15-Modesty-Calibration-0-100-HE.md` | סכימת `magen-modesty-calibration/2`: מטריצת 7 דרגות × 8 מחלקות Vision ו-Crowd Tiling |

---

## 6. חוקי הברזל הארכיטקטוניים הנאכפים אוטומטית

כל מפתח או סוכן AI הפועל בקוד `Magen 3.2` כפוף לאכיפה סטטית ב-`tests/Magen.Tests/ArchitectureTests.cs` וב-`Wave24AvComplianceTests.cs`:
1. **אפס קבועי קסם (`Rule5`):** כל סף, גודל באפר או היסט בינארי חייב לשבת ב-`Magen.Shared/Constants.cs` או כ-`static readonly` מוצהר בפרוטוקול.
2. **בידוד `unsafe` (`Rule3_UnsafeIsolation`):** קוד `unsafe` מותר אך ורק בתיקיות `Native/` או `Ipc/` מאושרות.
3. **אפס דמה בייצור (`Rule6_ZeroProductionStubs`):** אסור להשאיר `NotImplementedException`, `Fill(128)`, `Clear()` כתחליף פענוח, או מילונים ריקים בקוד ייצור.
4. **מודלים חתומים בלבד ב-Release (`Rule10_SignedModelsOnlyInRelease`):** כל קובץ `.onnx` או `.mdic` חייב חתימת Ed25519 תקינה ו-`.sha256` מאומת מהזיכרון.
5. **אפס רגרסיית AV (`Wave24AvCompliance`):** אפס נגיעה ב-`SafeBoot`, אפס התקנת Root CA ב-Runtime, אפס קריאות `SetServiceObjectSecurity` בריצה שוטפת.
6. **שער קומפילציה משותף (`Post-Merge Build Gate`):** אין לקדם שום חבילה ל-`01-Production-Final-Release` לפני ריצת `dotnet build -c Release -p:Platform=x64` ו-`dotnet test` ירוקה ב-100% על העץ המאוחד המלא.


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Shared/MultiSpectrumPipeline.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
namespace Magen.Shared;

/// <summary>
/// Five-band Multi-Spectrum risk classification for Magen 3.2 Unified ("רב-צבעי" — non-binary pipeline).
/// Replaces coarse Allow/Block binary decisions with calibrated continuous risk bands that modulate
/// downstream suspicion, threshold strictness, surgical DOM filtering, and L4 AI escalation.
/// </summary>
public enum RiskSpectrumBand : byte
{
    /// <summary>Green (Clean): high-confidence benign content — Fast-Exit Allow, skips L3/L4.</summary>
    GreenClean = 0,
    /// <summary>Teal (Low-Risk): benign text/HTML — skips L4 Text AI while still allowing lightweight L3 media checks.</summary>
    TealLowRisk = 1,
    /// <summary>Amber (Suspicious Gray): surgical DOM/object inspection (Blur/Remove risky elements), -12% pixel threshold.</summary>
    AmberSuspicious = 2,
    /// <summary>Orange (High-Suspicion): tightened L2/L3 thresholds (-25%), +50% video sampling, immediate L4 AI escalation with prior.</summary>
    OrangeHighSuspicion = 3,
    /// <summary>Red (Confirmed Risk): corroborated multi-stage suspicion or hard block — immediate BlockConnection (0 ms AI).</summary>
    RedConfirmedBlock = 4,
}

/// <summary>
/// Adaptive downstream thresholds and compute-budget multipliers derived from the current <see cref="RiskSpectrumBand"/>.
/// </summary>
public readonly record struct AdaptiveStageBudget(
    RiskSpectrumBand Band,
    double PixelThresholdMultiplier,
    double VideoFrameSampleMultiplier,
    bool SkipL4TextAi,
    bool SkipL3MediaScan,
    bool RequireSurgicalDomFilter);
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| קריסת תהליך `Magen.AI.Worker` באמצע סריקה | Timeout ב-`RingProtocol v2` (`RingStatusCode.Timeout`) | Fail-Closed (חסימת האלמנט) + הפעלה מחדש אוטומטית של ה-AppContainer ע"י `SandboxLauncherHostedService` |
| זיהוי חבלה בקובץ תצורה `MGC2` | חתימת `AES-256-GCM` נכשלת ב-`UninstallProtection` | מעבר מיידי ל-`ActiveIntensity = 100` (מהדרין) + רישום ב-`TamperEvidentAuditChain` |
| ניסיון עקיפה דרך UDP/443 (QUIC) | חוק WFP `Weight=10` ב-`WfpFailClosedManager` | חסימת פקטת UDP -> הדפדפן נסוג ל-TCP/443 דרך `KestrelMitmProxy` |
| פנייה לדומיין ענן דו-שימושי (`*.cloudfront.net`) | דגל `DualUseRequireDeepInspect (0x8000)` ב-L1 | החזרת `Unclear` מפורש -> אכיפת פיקוח MITM מלא ב-L2–L4 |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
