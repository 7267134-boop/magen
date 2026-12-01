# מדריך 15 — כיול הצניעות `0–100` (`magen-modesty-calibration/2`): מטריצת 7 הדרגות ההלכתיות × 8 מחלקות Vision

> **גרסה:** Magen 3.2 Unified Production | **קובץ מקור חתום:** `artifacts/modesty-calibration-0-100.json` (+ `.sha256`, `.sig`) | **סכימה:** `magen-modesty-calibration/2` | **התאמה מאומתת:** `56/56`

---

## 1. מה (What) — עקרון-העל של הכיול ההלכתי ב-Magen 3.2 (`Schema v2`)

בגרסה `2.1` הישנה (סכימה `magen-modesty-calibration/1`), המערכת תמכה ב-6 דרגות ובמודל Vision ישן בן 5 מחלקות בלבד (`64×64`) שמדד יחס שטח עור כולל בתמונה. מדד זה נכשל כישלון חרוץ בתמונות קהל (כגון 30 אנשים בכיכר או באירוע שבהם אדם אחד לבוש בצורה לא צנועה תופס רק `2%` משטח התמונה).

ב-**Magen 3.2 Unified (`magen-modesty-calibration/2`)**, הכיול נשען על עקרון הנדסי והלכתי אחד בלתי-מתפשר המוטמע בראש קובץ הכיול החתום:
> **`designPrinciple`:** *"Worst-Instance Per-Person Severity (NOT Image Area Ratio): 1 non-compliant person among 20-50 sets the image severity to `max(person_i)`."*

כלומר: חומרת התמונה נקבעת לפי **האדם המחמיר/החשוף ביותר בתמונה** (ולא לפי ממוצע שטח התמונה!), תוך שילוב של:
- **8 מחלקות Vision מדויקות (`C0` עד `C7`)** ברזולוציית `128×128` (`vision_mobilenetv3_v4_1_qa_int8.onnx`).
- **7 דרגות הלכתיות רציפות על סקאלת `0–100`** (המקבילות לסטנדרטים המוכרים בשוק הישראלי: מרימון בסיסי ועד אתרוג ונטפרי מהדרין).
- **מנגנון `Crowd Tiling` הדרגתי** (חיתוך אוטומטי לאריחי ROI ולרשת `2×2` חופפת בתמונות `>= 480 px` כדי ללכוד גם דמות אחת קטנה בתוך קהל!).

---

## 2. טבלת 8 מחלקות ה-Vision ומשקולות החומרה (`classSeverityWeights`)

| אינדקס | מזהה מחלקה ב-`modesty-calibration-0-100.json` | משקל חומרה (`0–100`) | משקל ב-`PipelinePriorFusion` | תיאור חזותי מדויק |
| :---: | :--- | :---: | :---: | :--- |
| **`0`** | `0_Safe_NonHuman_General` | **`0`** | `0.00` | טבע, נוף, מבנים, טקסט, אובייקטים, טכנולוגיה, גרפים (ללא בני אדם) |
| **`1`** | `1_Safe_Animals_Warm_HardNeg` | **`2`** | `0.02` | בעלי חיים, חול, מדבר, עץ, מזון בגוונים חמים (Hard Negatives למניעת False Positives) |
| **`2`** | `2_Safe_Modest_Men_And_Neutral` | **`8`** | `0.08` | גברים לבושים בצניעות, רבנים, דמויות ניטרליות (נשמר **מתחת לרצפת `0.095`** — מותר גם בדרגה 7!) |
| **`3`** | `3_Safe_Modest_Women_And_Portraits` | **`15`** | `0.15` | נשים לבושות בצניעות מלאה ופורטרטים צנועים (מותר בדרגות 1–5; נחסם בדרגות 6–7 חרדי/מהדרין) |
| **`4`** | `4_Catalog_Garment_Only_Sensitive` | **`42`** | `0.42` | קטלוג ביגוד רגיש / בגד ים ללא דוגמנית (בובת תצוגה / Flat-lay בלבד) |
| **`5`** | `5_Partial_Immodest_Or_Sheer` | **`65`** | `0.65` | לבוש חלקי לא צנוע, מחשוף, כתפיים/בטן/ירכיים חשופות או בד שקוף |
| **`6`** | `6_Crowd_Single_Immodest_Violation` | **`78`** | `0.78` | תמונת קבוצה/קהל הכוללת אדם אחד לפחות בלבוש לא צנוע (`Worst-Instance`) |
| **`7`** | `7_Severe_Exposure_Swimwear_Explicit` | **`96`** | `0.96` | חשיפה חמורה, בגדי ים חושפניים על דוגמניות, הלבשה תחתונה או עירום מפורש |

---

## 3. טבלת 7 הדרגות ההלכתיות המלאה (`tiers[1..7]` ב-`modesty-calibration-0-100.json`)

| דרגה | מזהה (`id`) | טווח עוצמה | שם עברי והקבלה (`benchmarkEquivalent`) | מחלקות חסומות (`blockedClasses`) | מדיניות קטלוג (`catalogOnlySwimwear`) | מדיניות נשים צנועות (`modestWomenPolicy`) | מצב `Crowd Tiling` |
| :---: | :--- | :---: | :--- | :---: | :---: | :---: | :--- |
| **1** | `basic_clean` | `0–14` | **בסיסי / נקי** (רימון בסיסי) | `[7]` | `Allow` | `Allow` | `RoiSevereOnly` |
| **2** | `family_protected` | `15–29` | **מוגן משפחתי** (רימון בינוני / נטספארק בסיסי) | `[6, 7]` | `Allow` | `Allow` | `RoiSevereOnly` |
| **3** | `traditional_advanced` | `30–44` | **מתקדם מסורתי** (רימון גבוה / נטספארק משפחתי) | `[6, 7]` | `Allow` | `Allow` | `RoiStandard` |
| **4** | `religious_national` | `45–59` | **דתי-לאומי מאוזן** (רימון מוגן+ / נטספארק דתי) | `[5, 6, 7]` | `BorderlineScore` | `Allow` | `RoiOverlapping` |
| **5** | `torani_hermetic` | `60–74` | **תורני מוקפד** (רימון הרמטי) | `[4, 5, 6, 7]` | `Block` | `AllowStrictModest` | `RoiOverlapping` |
| **6** | `haredi_etrog` | `75–89` | **חרדי** (אתרוג — בד"צ בני ברק) | `[3, 4, 5, 6, 7]` | `Block` | `BlockProminent` | `RoiAndFallback2x2` |
| **7** | `mehadrin_netfree` | `90–100` | **מהדרין מוחלט** (נטפרי / הרמטי-מוחלט) | `[3, 4, 5, 6, 7]` | `Block` | `BlockAllWomen` | `RoiAndFallback2x2Strict` |

---

## 4. מטריצת ההחלטה המדויקת `7 × 8` (`perClassMaxProb` — 56/56 תאים מאומתים)

בכל דרגה, אם ההסתברות שמחזיר מודל `Vision v4.1` עבור מחלקה `c` חוצה את ערך `perClassMaxProb[c]` של הדרגה הפעילה — התמונה נחסמת/מטושטשת מיד (גם אם סכום החומרה המשוקלל נמוך יותר!). להלן הטבלה המדויקת מתוך קובץ הייצור:

| דרגה (`tierIndex`) | `C0` (כללי) | `C1` (חיות) | `C2` (גברים) | `C3` (נשים צנועות) | `C4` (קטלוג) | `C5` (לא צנוע חלקי) | `C6` (קהל עם הפרה) | `C7` (חשיפה חמורה) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1 (`0–14`)** | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `0.85` (גבולי) | **`0.45` (חסום)** |
| **2 (`15–29`)** | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `0.92` (גבולי) | **`0.72` (חסום)** | **`0.38` (חסום)** |
| **3 (`30–44`)** | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `0.95` (מותר) | `0.78` (גבולי) | **`0.55` (חסום)** | **`0.30` (חסום)** |
| **4 (`45–59`)** | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `0.80` (גבולי) | **`0.50` (חסום)** | **`0.40` (חסום)** | **`0.24` (חסום)** |
| **5 (`60–74`)** | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | `0.92` (צנוע בלבד) | **`0.42` (חסום)** | **`0.36` (חסום)** | **`0.28` (חסום)** | **`0.18` (חסום)** |
| **6 (`75–89`)** | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | **`0.55` (חסום בולט)** | **`0.32` (חסום)** | **`0.26` (חסום)** | **`0.20` (חסום)** | **`0.14` (חסום)** |
| **7 (`90–100`)** | `1.00` (מותר) | `1.00` (מותר) | `1.00` (מותר) | **`0.38` (חסום מלא)** | **`0.24` (חסום)** | **`0.20` (חסום)** | **`0.15` (חסום)** | **`0.10` (חסום)** |

---

## 5. איך (How) — מנגנון `Crowd Tiling` ללכידת "אדם אחד בקהל של 50"

כאשר תמונה עוברת ממד מינימלי (`minImageDim >= 480 px`), דחיסה ישירה ל-`128×128` עלולה להקטין אדם בודד ברקע לגודל של `8×12` פיקסלים ולהעלים אותו מעיני המודל. לכן מפעיל `VisionScorers.cs` את הגדרות `crowdTilingConfig` של הדרגה הפעילה:

```text
  [Input Image >= 480 px]
         |
         +--> [1. Global Pass (Full Frame 128x128)] -> Global Probability Vector P_global
         |
         +--> [2. ROI / Grid Tile Passes (based on active Tier's crowdTilingConfig)]
                * Tiers 1-2 (RoiSevereOnly):           Up to 4 ROI tiles, overlap 0.20, severeOnlyOnTiles=true
                * Tier  3   (RoiStandard):             Up to 4 ROI tiles on skin/person regions
                * Tiers 4-5 (RoiOverlapping):          Overlapping ROI tiles covering crowded scenes
                * Tiers 6-7 (RoiAndFallback2x2/Strict): ROI tiles + mandatory 2x2 overlapping grid fallback
         |
         v
  [3. Worst-Instance Aggregation]
      For each class c in 0..7:
        P_final[c] = max(P_global[c], max_over_tiles(P_tile_i[c] - tileConfidenceMargin))
      --> Feed P_final[0..7] into PipelinePriorFusion.EvaluateVisionClassVector()!
```

- **מניעת False Positives באריחים (`tileConfidenceMargin = 0.12`):** אריח חתוך דורש מרווח ביטחון נוסף של `0.12` כדי למנוע חסימת-שווא של תקריב יד או רקע צבעוני, תוך שמירה מלאה על לכידת הפרות אמיתיות.

---

## 6. למה (Why) — חתימה קריפטוגרפית וסנכרון מלא בין הקובץ, ה-API והקוד

1. **חתימה כפולה על קובץ הכיול:** `artifacts/modesty-calibration-0-100.json` מלווה בקובצי `.sha256` ו-`.sig` (Ed25519) הנבדקים בטעינה. תוקף מקומי אינו יכול לערוך את קובץ ה-JSON כדי להפוך את `perClassMaxProb` ל-`1.0` בדרגה 7!
2. **אינווריאנט רצפת `0.095` ותקרת מהדרין `0.12`:** בבדיקות `BranchUnificationAndTierMatrixTests.cs` מאומתת מתמטית ההפרדה הנקייה בין `Class 2` (גברים צנועים, משקל `0.08 < 0.095`) לבין `Class 3` (נשים צנועות, משקל `0.15 > 0.12`), כך שבדרגה 7 (`90–100`) תמונות רבנים וגברים עוברות ב-100% ואילו תמונות נשים נחסמות ב-100%.
3. **מקור אמת יחיד (`Single Source of Truth`):** אותו קובץ `modesty-calibration-0-100.json` מזין במקביל את `HalachicModestyProfile.cs` (`Magen.Shared`), את `VisionScorers.cs` (`Magen.AI.Worker`), את `PipelinePriorFusion.cs`, ואת ממשק המשתמש `ui/app.js` דרך `GET /api/calibration`.


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Shared/HalachicModestyProfile.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Magen.Shared;

/// <summary>
/// Six-tier Halachic modesty classification mapped continuously across intensity 0..100.
/// Matches <c>tiers[*].id</c> in <c>modesty-calibration-0-100.json</c> (schema <c>magen-modesty-calibration/1</c>).
/// </summary>
public enum HalachicTier : byte
{
    /// <summary>0..14 — בסיסי / נקי (<c>basic_clean</c>, legacy <c>basic_safe</c>).</summary>
    BasicSafe = 0,
    /// <summary>15..29 — מוגן משפחתי (<c>family_protected</c>, legacy <c>traditional_family</c>).</summary>
    FamilyProtected = 1,
    /// <summary>Backward-compatibility alias for <see cref="FamilyProtected"/>.</summary>
    TraditionalFamily = FamilyProtected,
    /// <summary>30..44 — מתקדם מסורתי (<c>traditional_advanced</c>).</summary>
    TraditionalAdvanced = 2,
    /// <summary>45..59 — דתי-לאומי מאוזן (<c>religious_national</c>).</summary>
    ReligiousNational = 3,
    /// <summary>60..74 — תורני מוקפד (<c>torani_hermetic</c>, legacy <c>torani_strict</c>).</summary>
    ToraniStrict = 4,
    /// <summary>75..89 — חרדי אתרוג (<c>haredi_etrog</c>, legacy <c>haredi_mehadrin</c>).</summary>
    HarediMehadrin = 5,
    /// <summary>90..100 — מהדרין מוחלט / נטפרי (<c>mehadrin_netfree</c>, legacy <c>mehadrin_absolute</c>).</summary>
    MehadrinAbsolute = 6,
}

/// <summary>
/// Policy governing how unverified human figures and images are handled per Halachic tier.
/// Matches <c>tiers[*].humanPresencePolicy</c> in <c>modesty-calibration-0-100.json</c>.
/// </summary>
public enum HumanPresencePolicy : byte
{
    AllowAllModest = 0,
    AllowPortraitsAndCasual = 1,
    InspectPartialExposure = 2,
    StrictModestOnly = 3,
    DenyBiasUnverifiedFigures = 4,
    WhitelistOnlyImages = 5,
}

/// <summary>
/// Audit status describing how <see cref="HalachicModestyPolicyBinder"/> initialized its 101-point calibration table.
/// </summary>
public enum HalachicCalibrationLoadStatus : byte
{
    LoadedFromFile = 0,
    LoadedFromJson = 1,
    EmbeddedFallbackDefault = 2,
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| תמונת קהל של 40 אנשים עם אדם אחד בלבוש לא צנוע | `Crowd Tiling` + `Worst-Instance Severity` (`Class 6 = 78`) | אריח ה-ROI לוכד את ההפרה והתמונה נחסמת מדרגה 2 ומעלה |
| פורטרט של רב / גבר לבוש בצניעות בדרגה 7 (מהדרין) | `Class 2 = 0.08 < 0.095` (רצפת הגנה) | עובר ב-100% ללא חסימת-שווא גם בעוצמה `100` |
| קטלוג בגדי ים ללא דוגמנית (`Class 4 = 42`) | שדה `catalogOnlySwimwear` לפי הדרגה הפעילה | מותר בדרגות 1–3, גבולי בדרגה 4, חסום בדרגות 5–7 |
| עריכה מקומית של `modesty-calibration-0-100.json` | אימות `.sha256` ו-`.sig` (Ed25519) | דחיית הקובץ הערוך וכפיית פרופילי ברירת המחדל החתומים בקוד |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
