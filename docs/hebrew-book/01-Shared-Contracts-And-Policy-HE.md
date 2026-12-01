# מדריך 01 — חוזים משותפים, מדיניות מאוחדת ומתמטיקת ה-Log-Odds הבייסיאנית (`Magen.Shared`)

> **גרסה:** Magen 3.2 Unified Production | **פרויקט מקור:** `src/Magen.Shared/` | **סטטוס:** מאומת 56/56 מול `modesty-calibration-0-100.json`

---

## 1. מה (What) — תפקיד שכבת `Magen.Shared`

פרויקט **`Magen.Shared`** הוא שכבת החוזים האפס-תלויות (Zero External Dependencies) שכל יתר הפרויקטים ב-Solution (`Interception`, `FastPath`, `Inspect`, `AI`, `AI.Worker`, `Core`, `Watchdog`) תלויים בה. ב-Magen 3.2 עברה שכבה זו איחוד מתמטי וארכיטקטוני יסודי שסגר שלוש תקלות שורש מדורות `2.1`–`2.6.2`:
1. **איחוד קבועים מרכזי (`Constants.cs`):** מניעת פיזור של ספים, קצבי timeout ומשקולות בקבצים מנותקים — נאכף אוטומטית על ידי `ArchitectureTests.Rule5`.
2. **תיקון התנגשות הספים הבייסיאנית (`[R02-P0-01]` ו-`[R02-P0-02]`):** ביטול עוגן ה-`0.76` המיושן שחסם את אכיפת מודל Vision 3.1/4.1, וחיבור ישיר של `PipelinePriorFusion` לעקומת 7 הדרגות ההלכתיות × 8 מחלקות Vision.
3. **הגנת אנטי-הלבנה (`Anti-Whitewashing`):** הוספת `L2PositiveContextScore` ו-`HasL2ObfuscationWarning` לתוך `StageSignalContext` כדי שמאמר תורני או רפואי לגיטימי לא ייחסם לחינם, אך דף פוגעני שמזריק מילות כשרות מזויפות או ערפול Unicode לא יוכל "להלבין" את עצמו.

---

## 2. איך (How) — מפת המחלקות והחוזים ב-`src/Magen.Shared/`

| קובץ מקור | טיפוסים / מחלקות עיקריות | תפקיד מדויק ב-Magen 3.2 |
| :--- | :--- | :--- |
| `Constants.cs` | `Constants` | מקור האמת היחיד לכל המשקולות, הספים, קבועי ה-Log-Odds, מגבלות זיכרון ומשקולות 8 מחלקות Vision (`VisionSeverityC0NonHuman=0` עד `VisionSeverityC7SevereExplicit=96`) |
| `StageSignalContext.cs` | `StageSignalContext` | מבנה `struct` אפס-הקצאות הנושא את האותות המצטברים מ-L1, L2 ו-L3 לאורך חיי הבקשה |
| `PipelinePriorFusion.cs` | `PipelinePriorFusion`, `PriorFusionDecision`, `PriorFusionResult`, `VisionClassEvaluation` | מנוע ההיתוך הבייסיאני ב-Log-Odds ופונקציית `EvaluateVisionClassVector` |
| `MultiSpectrumPipeline.cs` | `MultiSpectrumPipeline` | מתאם ההרצה הרב-ספקטרומי המפעיל החלטות Fast-Exit Allow, EscalateGrayBand ו-Fast-Exit Block |
| `UnifiedPolicySnapshot.cs` | `UnifiedPolicySnapshot` | צילום מצב בלתי-משתנה (`immutable`) של המדיניות הפעילה, כולל `ActiveIntensity` (`0..100`), דרגה `1..7` ו-`VisionModelBlockThreshold0To1` |
| `HalachicModestyProfile.cs` | `HalachicModestyProfile`, `ModestyTierDefinition` | מיפוי 7 הדרגות ההלכתיות, `blockedClasses`, `perClassMaxProb`, `catalogOnlySwimwear`, `modestWomenPolicy` ו-`crowdTilingConfig` |
| `IntensityProfile.cs` / `.Config.cs` | `IntensityProfile` | גזירת פרמטרים תפעוליים (ספי טקסט, אגרסיביות DOM, סינון וידאו ורשתות חברתיות) מעוצמת המשתמש `0..100` |
| `Contracts.cs` | `InferenceJob`, `InferenceResult`, `IFastPathEngine`, `IAiChannel` | חוזי תקשורת בין השכבות; ב-3.2 הופרדו `Url` ו-`TextSample` ונוסף `EffectiveBlockThreshold` |
| `UltraFunnelContracts.cs` | `DnsDecision`, `DnsDecisionSource`, `VerdictKind` | חוזי הכרעה מוסברים (Explainable Verdicts) עבור שכבות L0.5 ו-L1 |
| `TrustModel.cs` | `ProcessTrustLevel`, `TrustVerdict` | סיווג רמת אמון של תהליכים ודגלי `BypassDeepInspection` (לעולם לא ל-LOLBins) |

---

## 3. המתמטיקה המדויקת של היתוך ה-Log-Odds (`PipelinePriorFusion.cs`)

### 3.1 המרה למרחב Log-Odds (Logit / Sigmoid)

במקום לבצע ממוצע אריתמטי שבור בין הסתברויות (שגורם להטיות קיצוניות בקצוות `0.01` ו-`0.99`), כל הסתברות `p` הנמצאת בטווח החסום `[0.001, 0.999]` מומרת למרחב הלוגריתמי של יחס הסיכויים:

$$\operatorname{logit}(p) = \ln\left(\frac{p}{1 - p}\right), \qquad \sigma(z) = \frac{1}{1 + e^{-z}}$$

### 3.2 משוואת היתוך האותות הטרום-מודלי (L1 + L2 + L3)

עבור בקשה עם הקשר `StageSignalContext ctx`:
- `L1PriorRisk` — ציון הסיכון ההיסטורי/קטגוריאלי מהדומיין ומהמוניטין (`SiteReputationStore` + `CategorizedDomainIndex`).
- `L2TextRisk` — ציון מנוע הטקסט וה-DOM (`TextScoringEngine` + `MDIC v2`).
- `L2PositiveContextScore` — ציון הקשר חיובי (תורה, רפואה, אקדמיה, מילון היתר `Severity=0`).
- `HasL2ObfuscationWarning` — דגל בוליאני המצביע על ניסיון ערפול (הומוגליפים קיריליים/יווניים, תווי Zero-Width, קידוד HTML Entities חשוד).
- `L3VisualHeuristicRisk` — ציון היוריסטיקת עור/צבע ו-pHash.

הנוסחה המאוחדת במרחב ה-Log-Odds:

$$Z_{\text{fused}} = w_1 \cdot \operatorname{logit}(p_{L1}) + w_2 \cdot \operatorname{logit}(p_{L2}) + w_3 \cdot \operatorname{logit}(p_{L3}) + \Delta_{\text{obf}} - \Delta_{\text{pos}}$$

כאשר:
1. **קנס ערפול (`Obfuscation Boost`):** אם `HasL2ObfuscationWarning == true`, מוסף קבוע חיובי של **`+1.10` ב-Log-Odds** (`Δ_obf = +1.10`), ובמקביל **מבוטל לחלוטין** ריכוך ההקשר החיובי (`Δ_pos = 0`).
2. **הגנת אנטי-הלבנה (`Anti-Whitewashing Clamp`):** גם כאשר `HasL2ObfuscationWarning == false` והדף מכיל מונחי קודש/רפואה רבים, ההקלה המקסימלית שמעניק `L2PositiveContextScore` חסומה קשיחית ברצפת **`-1.60` ב-Log-Odds**. בכך נמנעת מתקפת "הצפת פסוקים" שבה עמוד פוגעני מדביק טקסט תורני נסתר כדי להוריד את הציון מתחת לסף.
3. **חסימת סף אפקטיבי (`ComputeEffectiveThreshold`):** הסף האפקטיבי חסום תמיד לטווח `[MinThreshold = 0.05, MaxThreshold = 0.95]` (`DefaultPreModelBlockBase = 0.72`, `DefaultPreModelAllowBase = 0.22`).

### 3.3 תרשים קבלת ההחלטות התלת-מצבית (`PriorFusionDecision`)

```text
           [L1 Prior] + [L2 Text/DOM/Pos/Obf] + [L3 Heuristics]
                                   |
                                   v
                      PipelinePriorFusion.Fuse()
                     /             |             \
    P <= EffectiveAllow     EffectiveAllow < P     P >= EffectiveBlock
         Threshold          < EffectiveBlock            Threshold
           /                       |                       \
          v                        v                        v
  [FastExitAllow]         [EscalateGrayBand]        [FastExitBlock]
  היתר מיידי (<1ms)      שליחה ל-L4 ONNX Worker     חסימה מיידית (<1ms)
  ללא הפעלת AI            (RingProtocol v2)          + משוב ל-L0.5 Cache
```

---

## 4. כיול סף ה-Vision הישיר ל-7 הדרגות (`ComputeVisionBlockThreshold` ו-`EvaluateVisionClassVector`)

אחת ההישגים המרכזיים של Magen 3.2 היא סגירת הפער המתמטי מול מודל `Vision v4.1/v4.2` בעל 8 המחלקות:

| פרמטר ב-`PipelinePriorFusion` | ערך / נוסחה ב-3.2 | משמעות הנדסית |
| :--- | :--- | :--- |
| **עקומת סף בסיסית (`VisionModelBlockThreshold0To1`)** | מונוטונית יורדת מ-`0.880` (דרגה 1) עד `0.105` (דרגה 7) | ככל שעוצמת הסינון עולה (`0 -> 100`), הסף יורד באופן מונוטוני קשיח |
| **מודולציית Prior חסומה** | `±0.06` לכל היותר | אותות L1/L2 יכולים להחמיר או לרכך את סף ה-Vision בעד `0.06` בלבד — לעולם אינם מנטרלים חסימת מחלקה אסורה |
| **תקרת מהדרין קשיחה (`Mehadrin Ceiling`)** | `<= 0.12` בעוצמות `90..100` | מבטיחה שבדרגת מהדרין (דרגה 7) גם `Class 3` (`0.15`) תיחסם ב-100% |
| **רצפת הגנה קשיחה (`Hard Floor`)** | `>= 0.095` | יושבת בדיוק מעל משקל `Class 2` (גברים לבושים בצניעות = `0.08`) כדי למנוע חסימת-שווא של פורטרטי רבנים וגברים גם במהדרין |
| **וקטור משקולות 8 מחלקות (`ClassSeverity0To1`)** | `[0.00, 0.02, 0.08, 0.15, 0.42, 0.65, 0.78, 0.96]` | משקף חומרת `Worst-Instance Per-Person` (אדם אחד לא צנוע בקהל = `0.78`) |

### דוגמת חוזה `EvaluateVisionClassVector` בקוד האמיתי

```csharp
// מתוך src/Magen.Shared/PipelinePriorFusion.cs
public static VisionClassEvaluation EvaluateVisionClassVector(
    ReadOnlySpan<float> classProbabilities,
    in UnifiedPolicySnapshot policy,
    in StageSignalContext ctx)
{
    // 1. אימות אורך וקטור (8 מחלקות בדיוק: C0..C7) — Fail-Closed בכל סטייה.
    // 2. בדיקת חציית perClassMaxProb[c] עבור כל מחלקה חסומה בדרגה הפעילה (tierIndex 1..7).
    // 3. חישוב WeightedSeverity0To1 = sum(p[c] * ClassSeverity0To1[c]) והשוואה מול ComputeVisionBlockThreshold.
    // 4. אכיפת מדיניות catalogOnlySwimwear ו-modestWomenPolicy של הדרגה.
}
```

---

## 5. חוזי `Contracts.cs` המעודכנים (סגירת `[R17-P0-02]` ו-`[R2-P0-03]`)

בגרסאות `2.1`–`2.6.2` הועבר לערוץ ה-AI שדה `Url` יחיד, מה שגרם ל-DictaBERT לקבל את כתובת ה-URL במקום את גוף הטקסט של העמוד, תוך קיבוע סף `0.5f` ועוצמה `50`. ב-Magen 3.2 עודכן החוזה `InferenceJob`:

| שדה ב-`InferenceJob` | טיפוס | שימוש ב-Magen 3.2 |
| :--- | :--- | :--- |
| `JobId` | `Guid` | מזהה ייחודי לתיוג הבקשה ומניעת התנגשות תוצאות ב-`RingProtocol v2` (`OffResultJobTag`) |
| `Url` | `string` | כתובת ה-URL המקורית לרישום ביומן ולעדכון מוניטין הדומיין (אינה נדרסת עוד!) |
| `TextSample` | `string` | דגימת גוף הטקסט המנוקה (עד `8,192 B` UTF-8 / 512 טוקנים) הנשלחת ל-DictaBERT |
| `MediaPayload` | `ReadOnlyMemory<byte>` | באפר `RGB384` (`442,368 B`), תמונה דחוסה או `[Extradata + IDR NALU]` לווידאו |
| `ActiveIntensity` | `int` (`0..100`) | עוצמת הצניעות האמיתית של המשתמש לגזירת `tierIndex` (`1..7`) בתוך ה-Worker |
| `EffectiveBlockThreshold` | `float` | הסף המכויל מ-`PipelinePriorFusion` (מחליף את ה-`0.5f` המקובע הישן) |
| `PriorLogOdds` | `float` | ערך ה-Log-Odds המצטבר משכבות L1–L3 לצורך החלטה משולבת ב-L4 |

---

## 6. למה (Why) — אינווריאנטים שנאכפים ב-`ArchitectureTests`

1. **`Rule5_CentralizedConstants`:** בדיקת Roslyn/Syntax הסורקת את הקוד ומוודאת שספים, משקולות וקבועי פרוטוקול אינם משוכפלים כ-magic numbers במחלקות הלוגיקה אלא נמשכים מ-`Constants.cs` או מ-`static readonly` מוצהר.
2. **בדיקות התאמה `56/56` (`BranchUnificationAndTierMatrixTests.cs`):** בודקות אוטומטית את כל 7 הדרגות ההלכתיות מול כל 8 מחלקות ה-Vision (`7 × 8 = 56` תאים) ומוודאות אפס פערים ואפס רגרסיות בין `modesty-calibration-0-100.json` לבין `PipelinePriorFusion.cs`.
3. **בלתי-משתנות של `UnifiedPolicySnapshot`:** שינוי עוצמה דרך ה-UI יוצר מופע `UnifiedPolicySnapshot` חדש ומחליף אותו אטומית (`Volatile.Write`), כך שבקשות פעילות במקביל לעולם אינן רואות מדיניות חצי-מעודכנת (Torn Read).


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Shared/PipelinePriorFusion.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
///   4. <see cref="EvaluateVisionClassVector"/> evaluates full 8-class probability vectors against
///      per-tier blockedClasses / catalogOnlySwimwear / modestWomenPolicy with 56/56 exact alignment.
/// - Why: Ensures 100% alignment across all 7 Halachic tiers (0, 20, 40, 60, 75, 90, 100) and all
///   8 Vision classes (C0..C7) while preventing false-negative leaks and false-positive over-blocking.
/// </remarks>
public static class PipelinePriorFusion
{
    private static readonly double MinThreshold = 0.05;
    private static readonly double MaxThreshold = 0.95;
    private static readonly double NeutralSignalRef = 0.50;
    private static readonly double DefaultPreModelBlockBase = 0.72;
    private static readonly double DefaultPreModelAllowBase = 0.22;

    private static readonly double[] ClassSeverity0To1 =
    [
        Constants.VisionSeverityC0NonHuman / 100.0,
        Constants.VisionSeverityC1Animals / 100.0,
        Constants.VisionSeverityC2ModestMen / 100.0,
        Constants.VisionSeverityC3ModestWomen / 100.0,
        Constants.VisionSeverityC4CatalogGarment / 100.0,
        Constants.VisionSeverityC5PartialImmodest / 100.0,
        Constants.VisionSeverityC6CrowdViolation / 100.0,
        Constants.VisionSeverityC7SevereExplicit / 100.0,
    ];

    /// <summary>
    /// Computes the dynamically adjusted pre-model threshold in [0.05, 0.95] using clamped log-odds shifting.
    /// </summary>
    public static double ComputeEffectiveThreshold(double baseThreshold, in StageSignalContext ctx)
    {
        double clampedBase = !double.IsFinite(baseThreshold)
            ? 0.65
            : Math.Clamp(baseThreshold, MinThreshold, MaxThreshold);

        double baseLogit = Logit(clampedBase);

        double safeDomainPrior = double.IsFinite(ctx.DomainReputationPrior) ? ctx.DomainReputationPrior : 0.0;
        double safePolicySensitivity = double.IsFinite(ctx.PolicySensitivity) ? Math.Clamp(ctx.PolicySensitivity, 0.0, 1.0) : 0.50;

        double domainShift = -Math.Clamp(safeDomainPrior * 1.65, -2.0, 2.5);

        double l2Shift = 0.0;
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| קלט `NaN` או `Infinity` באחד מאותות השכבות | בדיקת `!double.IsFinite(...)` ב-`ComputeEffectiveThreshold` | נסיגה בטוחה לערך ברירת מחדל חסום ב-`[0.05, 0.95]` ללא חריגה |
| מתקפת הלבנת עמוד (הזרקת פסוקים + תוכן פוגעני) | `L2PositiveContextScore` גבוה לצד `HasL2ObfuscationWarning` או `L2TextRisk` | ריכוך חיובי חסום קשיחית ב-`-1.60` ומבוטל לחלוטין בזיהוי ערפול (`+1.10`) |
| וקטור Vision שגוי (אורך != 8) | אימות אורך ב-`EvaluateVisionClassVector` | החזרת `ShouldBlock = true` (Fail-Closed) ודיווח אנומליה |
| גבר לבוש בצניעות (`Class 2 = 0.08`) בדרגה 7 (מהדרין) | רצפת `0.095` מול תקרת מהדרין `0.12` | עובר ב-100% (`0.08 < 0.095`) בעוד `Class 3` (`0.15 > 0.12`) נחסם |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
