# מדריך 13 — מערך הבדיקות, אבטחת איכות (`ArchitectureTests`, `Wave24`), מניעת Hollow Tests ובנצ'מרקים

> **גרסה:** Magen 3.2 Unified Production | **פרויקט מקור:** `tests/Magen.Tests/` | **כיסוי:** **366+ בדיקות xUnit** (`0` Skipped, `0` Hollow Tests, `0` שגיאות קומפילציה)

---

## 1. מה (What) — קפיצת המדרגה במערך הבדיקות מדור 2.1 (111 בדיקות) אל Magen 3.2 (366+ בדיקות)

במדריך `2.1` הישן עמד יעד האיכות על `111` בדיקות יחידה בסיסיות בלבד, ללא אכיפה ארכיטקטונית אוטומטית וללא בדיקות תפרים מקצה-לקצה. ב-**Magen 3.2 Unified**, מערך האיכות בפרויקט **`tests/Magen.Tests/`** כולל **מעל 366 בדיקות xUnit** המחולקות לחמש שכבות הגנה (כאשר **אף בדיקה אינה מדולגת** — `0 [Fact(Skip = ...)]`):

1. **חוקי ארכיטקטורה סטטיים (`ArchitectureTests.cs` — `Rule0` עד `Rule10` + `MagenBaselineRatchet`):** מנתחים את קוד המקור והאסמבליז כדי לחסום מראש הכנסת Stubs, קבועי קסם, דליפת `unsafe`, ומודלים לא-חתומים.
2. **תאימות אנטי-וירוס ו-EDR (`Wave24AvComplianceTests.cs`):** מבטיחה אפס נגיעה ב-`SafeBoot`, אפס התקנת Root CA ב-Runtime, אפס תלות חובה ב-WinDivert ואפס `SetServiceObjectSecurity` בריצה.
3. **בדיקות תפרים אמיתיות ללא Mocks (`SeamE2EIntegrationTests.cs`):** בודקות מעבר נתונים חי בין שכבות הייצור האמיתיות (`KestrelMitmProxy`, `DomTreeSurgicalFilter`, `UnifiedFastAccessGate`, `MmfRingBufferChannel`, `WorkerLoop`, `LoopbackConfigApi`).
4. **בדיקות מטריצת 7×8 ורגרסיה (`BranchUnificationAndTierMatrixTests.cs` + `Wave24..Wave29`):** מאמתות `56/56` התאמות בין 7 הדרגות ההלכתיות ל-8 מחלקות Vision, הצפנת `MGC2`, שחזור `MAGEN-R2` ו-One-Way Ratchet.
5. **בדיקות Fuzzing מבוססות-תכונות (`ProtocolFuzzingPropertyTests.cs` עם CsCheck):** תוקפות 5 מנתחי פרוטוקולים בינאריים וטקסטואליים (`SniExtractor`, `Http11Filter`, `BinaryDictionary`, `RingProtocol`, `VideoStreamExtractor`) באלפי קלטים משובשים כדי להוכיח אפס קריסות (`0 Unhandled Exceptions`) ואפס Fail-Open.

---

## 2. איך (How) — מפת חוקי הברזל ב-`ArchitectureTests.cs` (`Rule0`–`Rule10`)

| חוק ארכיטקטוני | מה נאכף אוטומטית בכל `dotnet test` | תקלת עבר שמונע לצמיתות |
| :--- | :--- | :--- |
| **`Rule0_CleanLayerDependencies`** | היררכיית תלויות חד-כיוונית (`Shared` ללא תלויות חיצוניות; `FastPath`/`Interception` לא תלויים ב-`Core`) | ספגטי תלויות מעגליות |
| **`Rule1`–`Rule2`** | הפרדת גבולות בין פרויקטי ליבה לממשק; אסור ל-`Magen.AI.Worker` לייבא רשת (`System.Net.Http`) | דליפת רשת מארגז החול AppContainer |
| **`Rule3_UnsafeIsolation`** | כל בלוק `unsafe` או `DllImport`/`LibraryImport` מותר אך ורק תחת תיקיות `Native/` או `Ipc/` | קוד לא-בטוח מפוזר בלוגיקה עסקית |
| **`Rule4_FailClosedCatches`** | איסור `catch` גורף שמחזיר `Allow` או `0f` בשכבות הסינון | עקיפת Fail-Open בעת חריגה |
| **`Rule5_CentralizedConstants`** | כל סף/קבוע מוגדר ב-`Magen.Shared/Constants.cs` או כ-`static readonly` מוצהר | התנגשות ספים (`0.76` ישן) בין מחלקות |
| **`Rule6_ZeroProductionStubs`** | איסור `NotImplementedException`, `rgb64.Fill(128)`, `rgb64.Clear()` כפענוח, או מילון ריק `[]` בייצור | Stubs שקטים בווידאו ובמילון (`[R16-P0-01]`) |
| **`Rule7`–`Rule8`** | אימות קיום חתימות ותאימות גרסאות; סנכרון חוזי DI ו-`appsettings.prod.json` | נתיבים שבורים במתקינים (`HIGH-12`) |
| **`Rule9_NoHollowE2ETests`** | בדיקת אימות שכל טסט ב-`*Seam*Tests.cs` / `*E2E*Tests.cs` מפעיל בפועל טיפוסי ייצור מ-`Magen.*` ולא מערכים מקומיים בלבד | **בדיקות חלולות (Hollow Tests — `[R2-P1-02]`)** |
| **`Rule10_SignedModelsOnlyInRelease`** | ב-Release חובה לאמת חתימת Ed25519 + SHA-256 על כל `.onnx`/`.mdic` ללא `#if DEBUG` | טעינת מודל לא-חתום או `*_starter.onnx` בייצור |

---

## 3. איסור מוחלט על "בדיקות חלולות" (Hollow Tests — לקח `[R2-P1-02]`)

בביקורת הפורנזית של סבב ב' נחשף כשל מתודולוגי חמור: סוכנים יצרו בדיקות בעלות שמות מרשימים (כגון `SeamE2E_VideoH264_DecodedInWorker`), אך בתוך גוף הבדיקה יצרו מערך בתים מקומי או קראו לפונקציית עזר פרטית בתוך קובץ הטסט עצמו **מבלי להפעיל אף מחלקת ייצור אמיתית**!

### כללי הברזל המחייבים לכל בדיקת תפר (Seam-First QA) ב-Magen 3.2:
1. **חובת הפעלת מחלקת הייצור האמיתית:** כל בדיקת E2E חייבת לייצר מופע אמיתי של מחלקת היעד (כגון `KestrelMitmProxy`, `DomTreeSurgicalFilter`, `MmfRingBufferChannel` + `WorkerLoop`, `UnifiedFastAccessGate`, `UninstallProtection`) ולהעביר דרכה קלט עולם-אמיתי.
2. **קלט עולם-אמיתי (לא 16×16 / 1 KB):**
   - תמונות בגודל **`> 1 MB`** (מעבר לסף `64 KB` הישן ולסף `504 KB` הגולמי -> אימות המרה ל-`RGB384` `442,368 B` והעברה ב-`RingProtocol v2`).
   - גוף HTML מלא עם כותרת `Content-Security-Policy: style-src 'self'` (אימות הזרקת `<style nonce="...">` ועדכון כותרת ה-HTTP).
   - זוג קלטים מנוגדים (`Clean` מול `Block`) ואימות פער ציון מובהק (`|scoreA - scoreB| >= delta`), לצד הזרקת תקלה (מודל פגום / Timeout) ואימות חזרת `Fail-Closed` (לעולם לא `Allow`).
3. **פלט מסוף אמיתי בלבד:** אסור לצטט או לדווח תוצאות `dotnet test` שלא הורצו בפועל על העץ המאוחד המלא.

---

## 4. מדדי ביצועים ובנצ'מרקים מאומתים של Magen 3.2 Unified

| רכיב / שכבה | מדד יעד (Budget) | תוצאה מאומתת ב-Magen 3.2 | הערות מדידה |
| :--- | :---: | :---: | :--- |
| **L0 — חוקי WFP (חיבור חדש)** | `< 0.1 ms` | `~0.04 ms` | בדיקה חד-פעמית ב-`ALE_AUTH_CONNECT` (0 תקורה על פקטות) |
| **L0.5 — `PerShardCuckooFilter` Miss** | `< 0.05 ms` | `~0.00004 ms` (`40 ns`) | בזיכרון בלבד, אפס קריאות דיסק |
| **L0.5 — `ShardedDiskVerdictStore` Hit** | `< 0.2 ms` | `~0.09 ms` | פענוח `AES-256-GCM` מהמטמון המבוזר |
| **L1 — `CategorizedDomainIndex` (793K)** | `< 0.3 ms` | `~0.14 ms` | חיפוש מדויק + טיפוס הורים + `DualUseRequireDeepInspect` |
| **L2 — `TextScoringEngine` + `MDIC v2`** | `< 1.0 ms` | `~0.42 ms` | `SearchValues` ASCII + Aho-Corasick על 381 מונחים |
| **L3 — `ImagePhashChannel` (AVX2 DCT)** | `< 0.2 ms` | `~0.08 ms` | `Vector256<float>` + `hOrig` & `hMirror` במעבר אחד |
| **L4 — `Vision v4.1 QA INT8 ONNX`** | `< 3.0 ms` | **`0.794 ms` p50** | גודל **`3.772 MB`**, **`98.28%` AUC**, **`4.37%` FPR** (`128×128`, 8 מחלקות) |
| **L4 — `VideoResourceSessionCache` (206)** | `< 0.1 ms` | `~0.01 ms` | חסימה מיידית של בקשות `HTTP 206 Range` לווידאו חסום |

---

## 5. צינור האימון, הקוונטיזציה והחתימה (`training/` ו-Colab — סגירת `[R04-P1-01]`)

בתיקיית `training/` (`prepare_dataset.py`, `train_text_classifier.py`, `export_onnx.py`) ובמחברת הענן הרשמית **`Magen_3_2_Vision_v4_2_And_DictaBERT_Colab.ipynb`**:
1. **הוצאת מודל v2 המיושן (`64×64`, 5 מחלקות):** כל אימון Vision חדש מבוצע אך ורק בצינור **`128×128` עם 8 מחלקות (`C0..C7`)**, עם הפרדה קשיחה של סט ולידציה (אפס Data Leakage) ודוגמאות אמיתיות ל-`Class 7`.
2. **קוונטיזציה סטטית מכוילת (`quantize_static`):** מריצה `CalibrationDataReader` מייצג על כל שכבות ה-Conv ומאמתת סטיית פלט מול PyTorch FP32 של **`< 0.01`** לפני ייצוא.
3. **חתימת Ed25519 אוטומטית בסיום האימון:** כל קובץ `.onnx` מיוצא מלווה מיד ב-`.sha256` ובחתימת `.sig` (Ed25519) כדי שיעבור את `ModelIntegrity.VerifyBeforeLoad` ב-Release.

---

## 6. פקודות ההרצה הרשמיות לפני כל Commit / Release

```powershell
# 1. קומפילציה משותפת נקייה ב-Release|x64 (0 שגיאות, 0 אזהרות קריטיות)
dotnet build src/Magen.sln -c Release -p:Platform=x64

# 2. הרצת כל 366+ בדיקות xUnit (כולל ArchitectureTests, Wave24, Fuzzing ו-Seam E2E)
dotnet test src/Magen.sln -c Release -p:Platform=x64 --verbosity normal

# 3. או באמצעות סקריפט האימות המאוחד:
.\tools\run_tests.ps1 -Configuration Release -Platform x64
```


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`tests/Magen.Tests/Wave24AvComplianceTests.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
namespace Magen.Tests;

using System.Text.RegularExpressions;
using System.Xml.Linq;
using Magen.Core;
using Magen.Inspect.MitmProxy;
using Magen.Interception;
using Magen.Interception.Native;
using Magen.Shared;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

/// <summary>
/// Magen 2.4 Stage-2B AV / Windows Defender / SmartScreen Zero-False-Positive Compliance Suite.
/// Verifies all 10 defensive hardening invariants without reducing filtering accuracy.
/// </summary>
public sealed class Wave24AvComplianceTests
{
    private const string Win10And11SupportedOsGuid = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}";

    // ── 1. Optional / Driverless Interception Mode ──

    [Fact]
    public void InterceptionMode_DefaultsTo_AvSafe_WfpAndSystemProxy()
    {
        var opts = new InterceptionOptions();
        Assert.Equal(InterceptionMode.WfpAndSystemProxy, opts.Mode);
        Assert.True(opts.UseDynamicWfpSession);
    }

    [Fact]
    public async Task InterceptionMode_Auto_GracefullyFallsBack_WhenWinDivertAbsent()
    {
        var effective = WinDivertBoundary.ResolveEffectiveMode(
            InterceptionMode.Auto,
            probe: _ => false);
        Assert.Equal(InterceptionMode.WfpAndSystemProxy, effective);

        using var correlation = new ProcessCorrelationTable();
        var trust = new TrustClassifier(new NullProcessReputationProvider());
        using var reverseNat = new ReverseNatTable(sweepInterval: Timeout.InfiniteTimeSpan);
        using var boundary = new WinDivertBoundary(
            correlation,
            trust,
            reverseNat,
            NullLogger<WinDivertBoundary>.Instance,
            new InterceptionOptions { Mode = InterceptionMode.Auto },
            nativeLibraryProbe: _ => false);

        // Must NOT throw when WinDivert is absent or quarantined.
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| הוספת `[Fact(Skip = "temp")]` לטסט שנכשל | `MagenBaselineRatchet` ב-`ArchitectureTests.cs` | כשל אוטומטי של ריצת `dotnet test` — 0 בדיקות מדולגות מותרות |
| כתיבת בדיקת E2E חלולה (מערך מקומי ללא מחלקת ייצור) | `Rule9_NoHollowE2ETests` | פסילת הבדיקה בביקורת סטטית ובשער ה-QA (`[R2-P1-02]`) |
| קלט בינארי משובש לפרוטוקול `MDIC v2` או `RingProtocol v2` | `ProtocolFuzzingPropertyTests` (CsCheck על 5 מנתחים) | אימות אפס `Unhandled Exceptions` ואפס קריסת זיכרון |
| ייצוא מודל ONNX חדש ללא חתימת `.sig` | `Rule10_SignedModelsOnlyInRelease` + `ModelIntegrity` | חסימת העלייה ב-Release עד לחתימת Ed25519 תקינה |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
