> **[HISTORICAL / SUPERSEDED BY Magen v3.7.3]** מסמך זה נשמר לארכיון היסטורי (כלל Zero-Deletion). לתיעוד העדכני של `v3.7.3` עיין ב-`docs/system_design.md`, `docs/ALGORITHMIC-LAYER-SPEC-HE.md`, `docs/DB-CACHE-EVICTION-SPEC-HE.md` ו-`docs/STAGE-IO-CONTRACTS-HE.md`.

# קטלוג קבצים מלא — מגן 2.6.2 (חלק 2: Inspect, AI, AI.Worker, Interception — כל 72 הקבצים)

> **מטרת המסמך (כלל הברזל לתיעוד — מה, איך ולמה):** מסמך זה מספק תיעוד מלא, רשמי ומעודכן לאחר סבב ההקשחה והתיקונים של **Stage 2 QA Hardening** עבור כל **72 הקבצים** בארבעת הפרויקטים המבצעיים של ליבת הסינון, הבינה המלאכותית והיירוט במגן 2.6.2. עבור כל קובץ מוצגים: (1) **תיעוד טכני רשמי** (נתיב מדויק, שכבה ארכיטקטונית, מחלקות ושיטות מפתח, עקרונות אבטחה ותיקוני Stage 2 שיושמו), ו-(2) **הסבר בעברית פשוטה** המסביר ב-2–3 משפטים ברורים מה תפקיד הקובץ ומה הוא משיג עבור המשתמש.

## סיכום מבנה הקטלוג (72 קבצים)

| חלק | תיקיית פרויקט | מספר קבצים | קבצים שהוקשחו ב-Stage 2 | תפקיד השכבה במערכת |
|---|---|---:|---:|---|
| 1 | `src/Magen.Inspect/` (כולל `MitmProxy/`) | 21 | 13 | פרוקסי MITM (HTTP/HTTPS), תעודות CA, פירוק HTTP/1.1, סינון DOM/CSS, מנועי טקסט, פיקסלים, pHash ווידאו |
| 2 | `src/Magen.AI/` (כולל `Ipc/`) | 11 | 8 | בקרת כניסה ל-AI, ניתוב רב-ערוצי, ערוץ זיכרון משותף (MMF Ring Buffer), ושיגור/פיקוח AppContainer |
| 3 | `src/Magen.AI.Worker/` (כולל `models/*`) | 23 | 5 | תהליך העבודה המבודד ב-AppContainer, אימות חתימות Ed25519/SHA-256, מנועי ONNX לטקסט וראייה, ומודלים חתומים |
| 4 | `src/Magen.Interception/` (כולל `Native/`) | 17 | 9 | יירוט רשת (WFP / WinDivert), ניתוב ו-NAT, זיהוי תהליכים, אימות Authenticode, וספר אמון מוצפן |
| **סה״כ** | **4 פרויקטים** | **72** | **35** | **מלכידת החבילה ברשת ועד להכרעת AI מבודדת ובטוחה (Fail-Closed)** |

---

## חלק 1: `src/Magen.Inspect/` (21 קבצים — כולל `MitmProxy/`)

### 1. `src/Magen.Inspect/AhoCorasickMatcher.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 157 שורות (`5,149` בתים) | **שכבה ארכיטקטונית:** L2 Fast-Path Text Matching (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `AhoCorasickMatcher`, `AddPattern`, `Build`, `Scan`, `SearchAll`, `AcMatch`, והמבנה ללא-הקצאות `ref struct AcMatchEnumerator`.
  - **עקרונות אבטחה וביצועים:** מממש אוטומט Aho-Corasick בלתי תלוי באותיות רישיות (Case-Insensitive) עם קישורי כישלון ופלט (BFS Failure/Output Links) לסריקת אלפי ביטויים במקביל בזמן ליניארי $O(n + z)$ וללא הקצאות זיכרון בערימה בזמן הסריקה.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2 (קוד יציב ועומד בדרישות; `INSP-17` תועד לשיפור אופציונלי עתידי).
- **הסבר בעברית פשוטה:**
  קובץ זה הוא מנוע חיפוש המילים המהיר של מגן. במקום לחפש כל מילה אסורה בנפרד בטקסט של דף אינטרנט, הוא סורק את הדף במעבר אחד בלבד ומוצא מיד את כל המילים הבעייתיות בבת אחת. כך מתקבל סינון טקסט מהיר מאוד שאינו מאט את הגלישה.

### 2. `src/Magen.Inspect/BinaryDictionary.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 146 שורות (`5,771` בתים) | **שכבה ארכיטקטונית:** L2 Dictionary Storage (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `BinaryDictionary` (`IDisposable`), `Open`, `Compile`, `Terms`, `Count`, קבועי פורמט `MDIC` v1 (`MagicValue = 0x4D444943`).
  - **עקרונות אבטחה וביצועים:** טוען קובץ מילון בינארי (`flagged.dat` / `dictionary.dat`) באמצעות `MemoryMappedFile`, מאמת Magic/גרסה/היסטים, מממש מערך `string[]` בזיכרון וסוגר מיד את אחיזת מערכת ההפעלה בקובץ למניעת נעילת קבצים.
  - **תיקוני Stage 2 QA Hardening (`INSP-17`):** נוספו תקרות בטיחות קשיחות ב-`BinaryDictionary.Open` — דחיית קבצים עם `count > 2_000_000` או אורך מילה בודדת `lenLong > 256` בתים למניעת הקצאת LOH מופרזת מקובץ פגום.
- **הסבר בעברית פשוטה:**
  קובץ זה אחראי על קריאה וכתיבה של קובץ המילון הדחוס שמכיל את המילים לסינון. הוא פותח את הקובץ בצורה מהירה ובטוחה, בודק שהוא לא פגום או מנופח באופן חשוד, טוען את המילים לזיכרון ומשחרר מיד את הקובץ בדיסק. כך המנוע מוכן לסריקה מהירה כבר מרגע ההפעלה.

### 3. `src/Magen.Inspect/CssInjector.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 133 שורות (`5,960` בתים) | **שכבה ארכיטקטונית:** L3 Surgical DOM/CSS Enforcement (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `CssInjector`, `HideMode` (`Blur` / `LegacyDisplayNone`), `GenerateSurgicalOverride`, `EscapeCss`, `InjectIntoHtml`.
  - **עקרונות אבטחה וביצועים:** מייצר כללי CSS כירורגיים (`filter: blur(24px)` או `display: none`) וסקריפט `MutationObserver` להגנה באתרי SPA עבור מזהי `data-magen-id`, תוך מילוט מזהי CSS (`EscapeCss`) למניעת הזרקת CSS.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד ב-Stage 2 (`MITM-09`, `MITM-22`, `MITM-23` נדחו/תועדו לסבב עתידי).
- **הסבר בעברית פשוטה:**
  קובץ זה יודע להזריק לדף האינטרנט הוראות עיצוב (CSS) וסקריפט קטן שמטשטשים או מסתירים אזורים ספציפיים שנחסמו בדף. הוא גם עוקב אחרי אלמנטים חדשים שנטענים תוך כדי גלילה באתרים מודרניים. בזכותו אפשר להסתיר רק תמונה או חלק בעייתי בלי לחסום את כל האתר.

### 4. `src/Magen.Inspect/DependencyInjection.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 278 שורות (`13,389` בתים) | **שכבה ארכיטקטונית:** Composition Root / DI (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `DependencyInjection.AddMagenInspection`, `LazyAiInferenceChannel`, נתיבי חיפוש ל-`flagged.dat` ו-`modesty-calibration-0-100.json`.
  - **עקרונות אבטחה וביצועים:** מחבר את מילון המילים, טבלת הכיול ההלכתית (0–100), מנתחי השפות, `TextScoringEngine`, `DualScoringEngine`, `DomTreeSurgicalFilter`, `IPipelineOrchestrator`, `ImagePhashChannel`, `PixelHeuristicsEngine`, `VideoStreamExtractor`, `FastVideoFrameScanner`, `MagenInspectV3Bridge` ו-`MitmProxyCore`.
  - **תיקוני Stage 2 QA Hardening (`INSP-16`):** הוחלף דגל `_resolved`/`_inner` הפגיע למרוץ תהליכונים ב-`LazyAiInferenceChannel` ב-`Lazy<IAiInferenceChannel?>` בטוח לריבוי תהליכונים (`ExecutionAndPublication`); בנוסף, מפעל ה-`MagenInspectV3Bridge` הזמני מושך כעת את רמת ההקפדה העדכנית בזמן אמת מ-`Func<UnifiedPolicySnapshot>` במקום ערך סטטי מההפעלה.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "לוח החיבורים" שמחבר את כל מנועי הבדיקה של מגן זה לזה בעת עליית התוכנה. הוא טוען את המילון ואת טבלת הכיול ודואג שכל רכיב יקבל את ההגדרות העדכניות ביותר שהמשתמש בחר. בזכותו כל שינוי ברמת הסינון מתעדכן מיד בכל מנועי התמונה והווידאו.

### 5. `src/Magen.Inspect/DomTreeSurgicalFilter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 1,257 שורות (`46,236` בתים) | **שכבה ארכיטקטונית:** L3 Surgical HTML/DOM Filtering (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `DomTreeSurgicalFilter`, `FilterHtml`, `ExtractUnseenBlocksForScoring`, `IndexOfCssDeclEnd`, `IndexOfStyleAttr`, `FindTagCloseQuoteAware`, `WriteCssBgReplacedWithNone`, `WriteBlurredElement`.
  - **עקרונות אבטחה וביצועים:** מנתח HTML במעבר יחיד מבוסס `ReadOnlySpan<char>` ו-`ArrayPool<char>` לטיפול כירורגי ב-`<img>`, `<svg>`, `<picture>`, `<video>`, `<iframe>`, `<canvas>`, `<source>` ותמונות רקע ב-CSS, וכן זיהוי בלוקי DOM שכבר נבדקו (L0.5).
  - **תיקוני Stage 2 QA Hardening (`INSP-01`, `INSP-06`, `INSP-07`):** נוסף מפרק הצהרות CSS מודע למירכאות וסוגריים (`IndexOfCssDeclEnd`) הסוגר עקיפת `;base64` ב-`data:` URI; `WriteCssBgReplacedWithNone` מנטרל כעת את כל מופעי `url(...)` בלולאה; נוספה תמיכה ב-`style=` ללא מירכאות וב-`!important` לכללי `filter:blur(...)`; הוגבלה סריקת מירכאות פתוחות ל-4,096 תווים עם נסיגה בטוחה ל-`>`; הוחל `BlurCss` על תגיות מדיה פתוחות; ונוספה מסיכת ביטים `unclosedTagMask` המבטלת סריקת $O(n^2)$ עוינת.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "המנתח הכירורגי" של דפי האינטרנט. הוא עובר על קוד ה-HTML של הדף ומטשטש, מחליף או מסיר תמונות, סרטונים, גרפיקות ורקעים לפי רמת הצניעות שנבחרה, תוך דילוג על חלקים נקיים שכבר נבדקו. כך אפשר לגלוש באתרים רגילים תוך חסימה מדויקת רק של רכיבי מדיה לא ראויים.

### 6. `src/Magen.Inspect/DualScoringEngine.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 131 שורות (`4,868` בתים) | **שכבה ארכיטקטונית:** L2.5 Gray-Band Text Resolution (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `DualScoringEngine`, `Scan`, `DualVerdict`, `PayloadDeconstructor.Classify`.
  - **עקרונות אבטחה וביצועים:** מריץ שני אוטומטי Aho-Corasick מקבילים — ניקוד שלילי למילות סיכון (`+15`, חסימה ב-`45`) מול ניקוד חיובי ל-26 מונחי תורה ולימוד (`+10`, אישור ב-`30` רק כאשר הניקוד השלילי הוא `0`) — לצד סיווג סוגי MIME של HTTP.
  - **סטטוס Stage 2 QA Hardening:** ללא עריכה ישירה בקובץ (`INSP-14` תועד), אך ב-`InspectionPipelineOrchestrator.cs` (`INSP-04`) הוקשח השימוש בו כך שאישור חיובי לא יוכל לעקוף ממצאים שליליים (`totalHits > 0`) או סיכון דומיין גבוה (`rawProb >= 0.70`).
- **הסבר בעברית פשוטה:**
  קובץ זה מאזן בין מילים חשודות לבין מילים חיוביות של תורה ולימוד כאשר דף נמצא ב"אזור האפור". הוא עוזר למערכת להכריע במהירות שמאמר לימודי או תורני הוא נקי, מבלי להפעיל את מנוע הבינה המלאכותית הכבד. כך נחסך זמן ונמנעות חסימות שווא באתרי תוכן איכותיים.

### 7. `src/Magen.Inspect/FastVideoFrameScanner.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 591 שורות (`23,316` בתים) | **שכבה ארכיטקטונית:** L3 Real-Time Video Heuristics (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `FastVideoFrameScanner`, `TemporalSkinAccumulator`, `ScanFrame`, `ShouldSampleFrame`, `ComputeAcPhash64`, `NotifySceneCut`.
  - **עקרונות אבטחה וביצועים:** סורק פריימי וידאו (64×64 RGBA) ללא AI בקצב דגימה מסתגל (1–4 FPS), מזהה חיתוכי סצנה ופריימים סטטיים באמצעות היסטוגרמת בהירות L1 ו-pHash לחיסכון במעבד, וצובר ניקוד לאורך זמן (Sliding Window + EMA + Burst Counter) למניעת חסימות שווא מפריים יחיד.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד ב-Stage 2 (`INSP-12` תועד לסבב עתידי).
- **הסבר בעברית פשוטה:**
  קובץ זה בודק תמונות מתוך סרטוני וידאו בזמן אמת כדי לזהות תוכן לא צנוע. הוא חכם מספיק לדלג על פריימים כמעט זהים כדי לא להכביד על המחשב, וצובר ראיות לאורך כמה רגעים כדי לא לחסום סרטון תקין בגלל שבריר שנייה מקרי. בזכותו מתבצעת הגנה שוטפת על וידאו בצריכת משאבים נמוכה.

### 8. `src/Magen.Inspect/ImagePhashChannel.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 248 שורות (`9,863` בתים) | **שכבה ארכיטקטונית:** L2.5 Perceptual Image Hashing (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `ImagePhashChannel`, `ComputePhash`, `ComputePhashFromRgba64x64`, `HammingDistance`, `IsNearMatch`, `Decide`.
  - **עקרונות אבטחה וביצועים:** מחשב טביעת אצבע חזותית בת 64 סיביות (32×32 Grayscale → DCT-II 8×8 תדרים נמוכים ללא DC) בעזרת SkiaSharp, המאפשרת לזהות תמונות חסומות ידועות גם לאחר הקטנה או דחיסה מחדש.
  - **תיקוני Stage 2 QA Hardening (`INSP-09`):** נוספה ב-`ComputePhash` תקרת הגנה קשיחה הדוחה הקצאת `SKBitmap` העולה על `8,388,608` פיקסלים (~32 MB RGBA) לאחר `GetScaledDimensions`, למניעת קריסת זיכרון (OOM) מתמונות PNG ענקיות.
- **הסבר בעברית פשוטה:**
  קובץ זה יוצר "טביעת אצבע" דיגיטלית לכל תמונה שנבדקת. בזכות טביעת האצבע הזו, מגן מזהה מיד תמונה שנחסמה בעבר גם אם שינו לה את הגודל או שמרו אותה באיכות שונה, וחוסם אותה מיד בלי לבזבז זמן על סריקה מלאה מחדש. בנוסף הוא מגן על המחשב מפני תמונות ענק שנועדו לסתום את הזיכרון.

### 9. `src/Magen.Inspect/InspectionPipelineOrchestrator.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 358 שורות (`17,011` בתים) | **שכבה ארכיטקטונית:** Central Inspection Pipeline Orchestrator (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `InspectionPipelineOrchestrator` (`IPipelineOrchestrator`), `ProcessAsync`, `ResolveGrayBandAsync`, `ReportFeedback`, `IsMultiTenantHost`.
  - **עקרונות אבטחה וביצועים:** מתזמר את צינור הסינון הרב-שכבתי: שער הגישה המהיר (L0.5/L1), סריקת טקסט בזרם UTF-8 (L2), מעטפת 5 הרצועות (`PipelineEvidenceEnvelope`) ומיזוג Log-Odds (`PipelinePriorFusion`), ניקוד כפול, הסלמה ל-AI (L4), ודיווח משוב למאגר המוניטין וה-DNS.
  - **תיקוני Stage 2 QA Hardening (`INSP-04`, `INSP-05`, `INSP-11`):** ניתוב `L2 Allow` עם סיכון דומיין קודם גבוה (`grayPriorFromGate >= 0.75`) לתוך `ResolveGrayBandAsync`; העברת `totalHits` למניעת עקיפת `DualScoringEngine.Allow` כשיש פגיעות שליליות או סיכון גבוה; כיבוד דגל `envelope.CurrentBudget.SkipL4TextAi`; קיבוע הסתברות Fail-Closed לטווח `[0.5, 1.0]` והחזרת `ReasonCode.FailClosedError` בתקלות AI; ותיקון `ReportFeedback` שיעביר את `verdict.Reason` ו-`verdict.ProbabilityScore` האמיתיים של ההכרעה הסופית.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "המנצח על התזמורת" של תהליך הבדיקה. הוא מקבל את תוכן הדף, בודק קודם במאגרים המהירים, עובר לסריקת טקסט, ואם יש ספק הוא משלב את כל הרמזים ומחליט האם להעביר לבינה המלאכותית או לחסום מיד. בסוף התהליך הוא גם מעדכן את המערכת כדי ללמוד מהתוצאה לפעמים הבאות.

### 10. `src/Magen.Inspect/Magen.Inspect.csproj`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 17 שורות (`649` בתים) | **שכבה ארכיטקטונית:** MSBuild Project Configuration (`Magen.Inspect`).
  - **הגדרות ותלויות מפתח:** פרויקט ספרייה ל-.NET 10 המפנה ל-`Magen.Shared`, `Microsoft.Extensions.DependencyInjection.Abstractions` (10.0.0), `Microsoft.Extensions.Logging.Abstractions` (10.0.0), `SkiaSharp` (4.148.0), ומעניק `InternalsVisibleTo` ל-`Magen.Tests` ול-`Magen.Core`.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "תעודת הזהות" של פרויקט הבדיקה והפרוקסי. הוא מגדיר למערכת הבנייה אילו ספריות חיצוניות (כמו מנוע התמונות SkiaSharp) צריך לחבר אליו, ואילו חלקים אחרים בתוכנה מורשים לעבוד מולו.

### 11. `src/Magen.Inspect/MagenInspectV3Bridge.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 456 שורות (`16,336` בתים) | **שכבה ארכיטקטונית:** L3 Video Pipeline Bridge (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `MagenInspectV3Bridge` (`IFastVideoFrameScannerSink`, `IDisposable`), `ScanStreamAsync`, `ScanBufferedSpan`, `ScanBufferedSpanCore`, `OnFrameExtracted`, `Dispose`.
  - **עקרונות אבטחה וביצועים:** מגשר בין `VideoStreamExtractor` ל-`FastVideoFrameScanner` ללא כתיבה לדיסק, ממיר פריימי 64×64 RGB24 למאגרי RGBA8888 מתוך `ArrayPool<byte>` תחת `HalachicModestyProfile` (0–100).
  - **תיקוני Stage 2 QA Hardening (`INSP-05`, `INSP-10`):** נוספה נעילת `_scanGate.WaitAsync` לעומס `ScanStreamAsync(Stream, CancellationToken)` למניעת שיבוש סריקות מקבילות; נוסף שחרור `_scanGate.Dispose()` ב-`Dispose()`; וב-`ScanBufferedSpanCore` מוחזר כעת `VideoScanDecision.Block` (Fail-Closed) במצבי חריגת DoS מפורשים של מחלץ הווידאו.
- **הסבר בעברית פשוטה:**
  קובץ זה משמש כגשר המקשר בין המודול שמפרק סרטוני וידאו מהרשת לבין הסורק שבודק את התמונות שבתוכם. הכול מתבצע ישירות בזיכרון הפנימי בלי לשמור קבצים בדיסק, ותוך הגנה קפדנית שזרמים מקבילים לא יתערבבו ושסרטונים עוינים ייחסמו.

### 12. `src/Magen.Inspect/MitmProxy/CertificateAuthority.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 648 שורות (`25,354` בתים) | **שכבה ארכיטקטונית:** TLS MITM Certificate Authority (`Magen.Inspect.MitmProxy`).
  - **מחלקות ושיטות מפתח:** `CertificateAuthority` (`IDisposable`), `EnsureRootCa`, `InstallRootCaInteractive`, `FindCaWithPrivateKeyInMyStore`, `TryLockPrivateKeyToSystemOnly`, `GetOrCreateLeafCert`, `CreateSignedLeafCert`.
  - **עקרונות אבטחה וביצועים:** מנהל את תעודת השורש המקומית (`LocalMachine\My` למפתח הפרטי בנעילת SYSTEM ו-`LocalMachine\Root` לתעודה הציבורית בלבד) ומנפיק בזמן אמת תעודות TLS RSA-2048 זמניות לכל דומיין עם מטמון LRU מוגבל (`CacheCap = 5000`) והשהיית שחרור בטוחה (60 שניות).
  - **תיקוני Stage 2 QA Hardening (`MITM-08`, `MITM-10`):** נוסף פרמטר `throwOnStoreFailure` ב-`EnsureRootCa` (מופעל ב-`InstallRootCaInteractive` כך ש-`--install-ca` לא ידווח הצלחה שקרית בכשל); נוספו בדיקות `NotBefore <= DateTime.UtcNow` ו-`X509BasicConstraintsExtension.CertificateAuthority` ב-`FindCaWithPrivateKeyInMyStore`; והוחלף מילון `_hostForgeLocks` הבלתי-מוגבל במערך קבוע של 256 מנעולי `SemaphoreSlim` המנוקים מסודר ב-`Dispose()`.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "רשות האישורים המקומית" של מגן. כדי שניתן יהיה לבדוק אתרים מוצפנים (HTTPS) בלי שהדפדפן יציג שגיאות אבטחה, הוא מנפיק באופן מאובטח תעודת אבטחה מקומית לכל אתר תוך שמירה קפדנית על המפתח הפרטי ברמת המערכת בלבד.

### 13. `src/Magen.Inspect/MitmProxy/Http11Filter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 1,339 שורות (`51,853` בתים) | **שכבה ארכיטקטונית:** HTTP/1.1 Framing, Decompression & Body Inspector (`Magen.Inspect.MitmProxy`).
  - **מחלקות ושיטות מפתח:** `Http11`, `ValidateRequestFraming`, `ValidateResponseFraming`, `ChunkedDecoder`, `HtmlBodyInspector`, `DecompressContentEncoding`, `IsHtmlResponse`, `IsSseResponse`, `IsVideoResponse`, `RewriteRequestHeaders`, `RewriteResponseHeadersForInspection`, `BlockPage`.
  - **עקרונות אבטחה וביצועים:** מנתח HTTP/1.1 מבוסס `ReadOnlySpan<byte>` ללא הקצאות למניעת Request/Response Smuggling, מפענח Chunked ודחיסות, בודק תוכן HTML בזרימת UTF-8, ומחזיר דפי חסימה מעוצבים (`403`/`400`).
  - **תיקוני Stage 2 QA Hardening (`MITM-01`, `MITM-03`, `MITM-05`, `MITM-06`, `MITM-16`):** נוסף `out int bytesConsumed` ב-`ChunkedDecoder.Feed` לחסימת הברחת בתים עוקבים; שוכתבו `IsSseResponse` ו-`IsVideoResponse` לשימוש מדויק ב-`ForEachHeaderField` + `ExtractMediaType` (חוסם עקיפת `Content-Type` מזויף); שודרג `DecompressContentEncoding` לשימוש ב-`ZLibStream` ל-`deflate`, תמיכה בשרשור עד 2 דחיסות, דחיית קידודים לא מוכרים (`NotSupportedException`), ותקרת זיכרון `8 MB`; נדחו ערכי `Transfer-Encoding` שאינם `chunked` גם בתגובות; והוסרה קריאת `EvaluateVerdict(isFinal: true)` מוקדמת בעת פיצול תו UTF-8 בין מנות.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "המכס" של פרוטוקול האינטרנט HTTP. הוא בודק שכל בקשה ותגובה כתובות לפי התקן כדי שאף אתר לא יוכל להבריח תוכן מוסתר, פותח דחיסות (כמו gzip), סורק את טקסט הדף בזמן אמת, ומחזיר דף חסימה ברור אם נמצא תוכן אסור.

### 14. `src/Magen.Inspect/MitmProxy/KestrelMitmProxy.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 2,274 שורות (`101,489` בתים) | **שכבה ארכיטקטונית:** Core Raw-Socket TCP/TLS MITM Proxy (`Magen.Inspect.MitmProxy`).
  - **מחלקות ושיטות מפתח:** `MitmProxyCore`, `SniBypassList`, `ReplayReadStream`, `HandleConnectionAsync`, `RelayHttpAsync`, `RelayResponseAsync`, `RelayImageResponseAsync`, `RelayVideoResponseAsync`, `EscalateGrayImageToAiWithOutcomeAsync`, `VerifySniMatchesTargetIpAsync`, `TunnelBidirectionalAsync`, `ReadWithTimeoutAsync`.
  - **עקרונות אבטחה וביצועים:** ליבת הפרוקסי המאזינה על Loopback לתעבורת HTTP/80 ו-HTTPS/443, מבצעת שליפת יעד דרך `ReverseNatTable`, מעקף SNI בטוח לבנקים/ממשלה/קופות חולים בישראל (`sni-bypass-il.json`), בדיקת עקביות Host מול SNI, מטמון L0.5, והסלמה ל-DOM/פיקסלים/וידאו/AI.
  - **תיקוני Stage 2 QA Hardening (`MITM-01`, `MITM-02`, `MITM-04`, `MITM-17`, `MITM-18`):** שילוב `bytesConsumed` ב-`ForwardChunkedRequestBodyAsync` ובממסרי התגובות לסגירת חיבור מול בתים מוברחים; הסרת תנאי `if (stream.CanTimeout)` השבור ב-`ReadWithTimeoutAsync`/`WriteWithTimeoutAsync` כך שהזמן הקצוב אכן ייאכף אסינכרונית; הוספת `AiImageOutcome { Allow, Block, Error }` ו-`EscalateGrayImageToAiWithOutcomeAsync` למניעת הרעלת מטמון L0.5 ב-`Allow` בעת תקלת AI ואכיפת `DenyBiasOnGrayZone` בתקלות AI/וידאו; קישור CTS ו-`Task.WhenAll` ב-`TunnelBidirectionalAsync`; והגבלת לולאת תגובות ביניים `1xx` לעד 8 תגובות.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא הלב הפועם של מערכת הסינון ברמת הדפדפן. הוא מקבל את כל הגלישה ב-HTTP וב-HTTPS, מעביר ישירות אתרים רגישים כמו בנקים וקופות חולים בלי לגעת בהם, ולגבי שאר האתרים מפענח את התעבורה, מפעיל את כל מנועי הבדיקה של הטקסט, התמונות והווידאו, ומעביר לדפדפן רק תוכן מאושר ובטוח.

### 15. `src/Magen.Inspect/MitmProxy/SniExtractor.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 441 שורות (`17,600` בתים) | **שכבה ארכיטקטונית:** TLS ClientHello SNI Parser (`Magen.Inspect.MitmProxy`).
  - **מחלקות ושיטות מפתח:** `SniExtractor`, `PeekClientHelloAsync`, `TryExtractSniStrict`, `TryExtractSniStrictCore`.
  - **עקרונות אבטחה וביצועים:** קורא ומאחד חבילות `ClientHello` מפוצלות וגדולות (עד 16 KB + 5B, כולל תמיכה ב-PQ TLS 1.3), ושולף את שם הדומיין (SNI) לפי RFC 6066 / RFC 8446 תוך דחייה קשיחה של הרחבות כפולות, כתובות IP מילוליות ושמות דומיין לא תקניים.
  - **תיקוני Stage 2 QA Hardening (`MITM-07`):** הופרד `TryExtractSniStrictCore(..., bool allowReassembly, ...)` עם העברת `allowReassembly: false` בקריאה המאוחדת לחסימה מוחלטת של רקורסיה אינסופית (`StackOverflowException`); הוגבל אורך ההעתקה ל-`Math.Min(MaxPeekBytes, 9 + handshakeLen)` במקום גודל המערך המושאל; ונוסף אימות `segLen > 0 && segLen <= MaxTlsRecordPayload` לכל מקטע.
- **הסבר בעברית פשוטה:**
  קובץ זה מציץ בהודעת הפתיחה של כל חיבור מאובטח (TLS) כדי לגלות לאיזה שם אתר המשתמש מנסה לגלוש עוד לפני שהתקשורת מוצפנת. הוא יודע להתמודד גם עם חיבורים מודרניים גדולים ומפוצלים, ומונע ניסיונות לזייף שם אתר או להפיל את התוכנה באמצעות חבילות מעוותות.

### 16. `src/Magen.Inspect/PixelHeuristicsEngine.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 1,050 שורות (`44,056` בתים) | **שכבה ארכיטקטונית:** L3 Zero-AI Visual Pixel Heuristics (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `PixelHeuristicsEngine`, `ModestyCalibrationTable` (101 נקודות כיול 0–100), `TryDecodeToRgba64x64`, `AnalyzeRgba64x64`, `IsSkinCalibrated`, מאתר כתמי עור רציפים (8-connected BFS), ומסנני מרקם (Laplacian / קריקטורות / ספיה / פורטרט).
  - **עקרונות אבטחה וביצועים:** מנתח תמונות בגודל 64×64 ללא AI על סמך מרחבי צבע BT.601 YCbCr + HSV, גודל כתם עור מרבי ומרקם טבעי, כדי לזהות חשיפה חזותית ולהפחית חסימות שווא על עץ, חול, איורים או פורטרטים.
  - **תיקוני Stage 2 QA Hardening (`INSP-09`):** נוספה ב-`TryDecodeToRgba64x64` דחייה קשיחה של פענוח `SKBitmap` מעל `8,388,608` פיקסלים (~32 MB RGBA) לאחר `GetScaledDimensions`, להגנה מפני פצצות דחיסה (Decompression Bombs) בזיכרון הלא-מנוהל.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא מנוע ניתוח התמונות המהיר שעובד ללא בינה מלאכותית. הוא מקטין כל תמונה לריבוע קטן, מודד גווני עור, גודל אזורים חשופים ומרקם (כדי להבדיל בין אדם לבין רהיט עץ, חול או ציור), ומחזיר ציון צניעות מדויק בהתאם לרמת ההקפדה שבחרתם.

### 17. `src/Magen.Inspect/ScriptRouting.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 420 שורות (`13,926` בתים) | **שכבה ארכיטקטונית:** Multilingual Text Script Analysis (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `ScriptDetector`, `TextAnalysisRouter`, `LatinScriptAnalyzer` (קיפול דיאקריטיקה NFKD), `HebrewScriptAnalyzer` (הסרת ניקוד, אותיות סופיות ותחיליות), `CjkScriptAnalyzer` (Aho-Corasick + n-grams).
  - **עקרונות אבטחה וביצועים:** מזהה את מערכות הכתב בטקסט (עברית, לטינית, CJK או מעורב) ומנתב למנתחי השפה המתאימים לחישוב יחסי נראות (Likelihood Ratios).
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד ב-Stage 2 (`MITM-24`, `MITM-25`, `MITM-28` נדחו/תועדו לסבב עתידי).
- **הסבר בעברית פשוטה:**
  קובץ זה מזהה באיזו שפה כתוב הטקסט בדף — עברית, אנגלית או שפות מזרח אסיה — ומפעיל מנתח מותאם לכל שפה. בעברית, למשל, הוא מנקה ניקוד ומנרמל אותיות סופיות ותחיליות כדי שזיהוי המילים יהיה מדויק ויעיל.

### 18. `src/Magen.Inspect/StreamingRewriter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 494 שורות (`18,172` בתים) | **שכבה ארכיטקטונית:** L3 Streaming HTML Rewriter (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `StreamingRewriter`, `ProcessChunk`, `Flush`, `HasTargets`, מכונות מצבים להערות HTML, תגיות Raw-Text/RCDATA (`script`/`style`/`textarea`/`title`), תגיות Void, ותגיות החצויות בין מנות.
  - **עקרונות אבטחה וביצועים:** מסיר תתי-עצי DOM המסומנים ב-`data-magen-id` תוך כדי זרימה (Streaming) ללא טעינת כל הדף לזיכרון, תוך שמירה על תקינות סקריפטים ותגיות שנחתכות על גבול חבילת TCP.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד ב-Stage 2 (`MITM-11`, `MITM-12`, `MITM-27` תועדו לסבב עתידי).
- **הסבר בעברית פשוטה:**
  קובץ זה משכתב דפי אינטרנט תוך כדי תנועה ומוחק מתוכם אלמנטים שסומנו להסרה, עוד בזמן שהדף יורד מהרשת בחתיכות קטנות. הוא נזהר לא לשבור סקריפטים, הערות או תגיות שנחתכו באמצע, כך שהדף נשאר תקין ונקי.

### 19. `src/Magen.Inspect/TextScoringEngine.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 235 שורות (`8,591` בתים) | **שכבה ארכיטקטונית:** L2 Heuristic Text Scoring (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `TextScoringEngine`, `CountFlaggedWords`, `CountFlaggedWordsStreaming`, `ScoreObject`, `Decide`, `StripInvisible`, `IsInvisible`, `DomMultiplier`, `PointsToProbability`.
  - **עקרונות אבטחה וביצועים:** מסיר תווים שקופים, סופר מילים בעייתיות ייחודיות (במכה אחת או בזרם עם `carry` ו-`seenPatterns`), משקלל מכפילי תגיות DOM ובונוס צפיפות, וממיר לציון הסתברותי להחלטת Allow / Gray / Block.
  - **תיקוני Stage 2 QA Hardening (`INSP-08`):** הורחבה `IsInvisible` להסרת ניקוד עברי (`U+05B0..U+05C7`), טעמי מקרא (`U+0591..U+05AF`), ותווי בקרת כיווניות BiDi (`U+202A..U+202E`, `U+2066..U+2069`, `U+034F`) לחסימת עקיפות טקסט; והוגדל `carry` בסריקה בזרם ל-`MaxPatternLength + 1` לשמירת גבול מילה מדויק.
- **הסבר בעברית פשוטה:**
  קובץ זה נותן ציון מספרי לטקסט של כל דף אינטרנט. הוא מנקה קודם תווים נסתרים וניקוד שעלולים לשמש להסתרת מילים אסורות, סופר מילים בעייתיות לפי החשיבות שלהן בדף, ומחליט אם הדף נקי, חסום או דורש בדיקה מעמיקה יותר.

### 20. `src/Magen.Inspect/VideoStreamExtractor.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 1,530 שורות (`56,779` בתים) | **שכבה ארכיטקטונית:** L3 Zero-Disk Video Container Parser (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `VideoStreamExtractor`, `VideoExtractorOptions`, `PooledVideoFrame`, `ExtractAndScanAsync`, `ParseMp4Container`, `ParseWebmContainer`, `ParseAdaptiveManifestStub`, `ExtractMp4MdatKeyframes`.
  - **עקרונות אבטחה וביצועים:** מפרק בזיכרון בלבד מכלי וידאו MP4/ISOBMFF (`ftyp`/`moov`/`moof`/`mdat`/`covr`) ו-WebM/Matroska (EBML RFC 8794) וכן זיהוי HLS/DASH/MPEG-TS, תחת תקציבי DoS קשיחים (`MaxProbeBytes`, `MaxBoxCount`, `MaxBoxDepth`, `ExtractionTimeout`) ושימוש ב-`ArrayPool<byte>`.
  - **תיקוני Stage 2 QA Hardening (`INSP-03`, `INSP-05`):** הוחלף חישוב `cursor + boxSize` הפגיע לגלישת מספר שלם 64-ביט בחיסור בטוח `long remaining = end - cursor` ב-`ParseMp4Container`; הושווה `(long)nalLen <= _options.MaxBoxSizeBytes` ללא קיצוץ ל-`uint`; וב-`ExtractAndScanAsync` מוחזר כעת `VideoScanDecision.Block` (Fail-Closed) בחריגות DoS (`DoSMaxBoxSizeExceeded`, `DoSMaxBoxCountExceeded`, `DoSMaxDepthExceeded`).
- **הסבר בעברית פשוטה:**
  קובץ זה פותח סרטוני וידאו שמגיעים מהאינטרנט (בפורמטים כמו MP4 ו-WebM) ישירות בתוך הזיכרון בלי לכתוב דבר לדיסק. הוא שולף מהם תמונות מפתח כדי שסורק הפיקסלים יוכל לבדוק אותן, ותוך כדי כך מוגן בקפדנות מפני קבצי וידאו עוינים שמנסים לקריס את התוכנה.

### 21. `src/Magen.Inspect/VisionRulesEngine.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 47 שורות (`1,881` בתים) | **שכבה ארכיטקטונית:** L3/L4 Vision Decision Combiner (`Magen.Inspect`).
  - **מחלקות ושיטות מפתח:** `VisionRulesEngine`, `Combine`, `VisionLabel` (`Face`, `Hand`, `Torso`, `OtherSkin`, `None`), `Verdict`.
  - **עקרונות אבטחה וביצועים:** משלב תוצאות `PixelHeuristicResult` עם תוויות סמנטיות ממודל הראייה (`Face`/`Hand` → אישור, `Torso`/`OtherSkin` ≥ 10% → חסימה, גיבוי ללא AI ≥ 25% → חסימה).
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד ב-Stage 2 (`INSP-15` תועד לסבב עתידי).
- **הסבר בעברית פשוטה:**
  קובץ זה מכיל כללי החלטה פשוטים שמשלבים בין אחוז גוון העור בתמונה לבין מה שהבינה המלאכותית זיהתה בה. כך, למשל, צילום פנים או יד מאושר בקלות, בעוד חשיפת גוף מעל הסף נחסמת מיד.

---

## חלק 2: `src/Magen.AI/` (11 קבצים — כולל `Ipc/`)

### 22. `src/Magen.AI/AdmissionControl.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 124 שורות (`4,933` בתים) | **שכבה ארכיטקטונית:** L4 AI Admission & Backpressure Gate (`Magen.AI`).
  - **מחלקות ושיטות מפתח:** `AdmissionControl`, `Evaluate`, `IsClassEligible`, `AdmissionDecision`, מונה `_inFlight` ללא נעילות עם גיבוי `SafeDefaultBlock`.
  - **עקרונות אבטחה וביצועים:** בודק ספי "אזור אפור" מתוך `IUnifiedPolicyProvider` ומגביל את מספר בקשות ה-AI המקבילות למניעת עומס יתר תוך שמירה על עקרון Fail-Closed.
  - **תיקוני Stage 2 QA Hardening (`AI-14`):** הפיכת `IsClassEligible` לבלתי תלויה באותיות רישיות (`OrdinalIgnoreCase`, בטוחה ל-`null`) כך שגם תגיות כמו `"IMG"` ו-`"IFRAME"` ייבדקו; וטיפול Fail-Closed (`SafeDefault(ReasonCode.FailClosedError)`) כאשר `pageProbability` אינו סופי (`NaN`/`Infinity`).
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "השוער בכניסה" למנוע הבינה המלאכותית. הוא מחליט אילו דפים או תמונות באמת זקוקים לבדיקה עמוקה ומונע הצפה של מנוע ה-AI ביותר מדי בקשות בו-זמנית. אם מתקבל נתון לא תקין או עומס חריג, הוא בוחר בבטחה לחסום במקום להמר.

### 23. `src/Magen.AI/DependencyInjection.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 60 שורות (`2,952` בתים) | **שכבה ארכיטקטונית:** Composition Root / DI (`Magen.AI`).
  - **מחלקות ושיטות מפתח:** `DependencyInjection.AddMagenAI`.
  - **עקרונות אבטחה וביצועים:** רושם במיכל ה-DI את `AdmissionControl`, מנועי הסריקה, `MmfRingBufferChannel` (`IAiInferenceChannel`), `SandboxLauncherHostedService` ו-`MultimodalRouter`.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2.
- **הסבר בעברית פשוטה:**
  קובץ זה מחבר את כל חלקי מערכת הבינה המלאכותית — השוער, ערוץ הזיכרון המשותף, שירות ההשגחה על התהליך המבודד והנתב הרב-ערוצי — לתוך התוכנה הראשית בעת ההפעלה.

### 24. `src/Magen.AI/Engines.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 90 שורות (`4,185` בתים) | **שכבה ארכיטקטונית:** Engine State-Machine Abstractions (`Magen.AI`).
  - **מחלקות ושיטות מפתח:** `ScanEngineBase` (`Empty` → `WeightsLoaded` → `Calibrated` → `Serving`), `TextEngine`, `ImageEngine`, `VideoEngine`.
  - **עקרונות אבטחה וביצועים:** מגדיר מכונת מצבים בסיסית וממשקי שלד לניהול מחזור חיים של מנועי סריקה (טקסט, תמונה, וידאו) וכיול משקולות.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד ב-Stage 2 (`AI-15` תועד כרכיב מורשת שאינו בנתיב הפעיל).
- **הסבר בעברית פשוטה:**
  קובץ זה מגדיר שלד בסיסי ומכונת מצבים לניהול מנועי טקסט, תמונה ווידאו (ממצב ריק ועד למצב עבודה מכויל). הוא משמש כתשתית מודולרית לתיאור מצב הטעינה של המנועים במערכת.

### 25. `src/Magen.AI/Ipc/NativeRingAtomics.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 93 שורות (`3,856` בתים) | **שכבה ארכיטקטונית:** Lock-Free Shared-Memory IPC Atomics (`Magen.AI.Ipc`, מקושר גם ב-`Magen.AI.Worker`).
  - **מחלקות ושיטות מפתח:** `NativeRingAtomics` (`unsafe`), `TryCompareExchangeStatus`, `ReadJobId`, `TryCommitVerdict`.
  - **עקרונות אבטחה וביצועים:** מבצע פעולות אטומיות (`Interlocked.CompareExchange`) ישירות על מצביעי זיכרון משותף (MMF) למניעת התנגשויות בין התהליך הראשי לתהליך ה-Worker המבודד (מותר להשתמש ב-`unsafe` לפי כלל הארכיטקטורה 3 עבור `*Native*`).
  - **תיקוני Stage 2 QA Hardening (`AI-02`):** הוקשחה `TryCommitVerdict` לבצע אימות `JobId`, מעבר אטומי `Processing -> Committing`, אימות חוזר של `JobId` (הגנת ABA), כתיבת שדות ההכרעה + `ResultJobTag` + `Thread.MemoryBarrier()`, ולבסוף מעבר אטומי `Committing -> Complete`.
- **הסבר בעברית פשוטה:**
  קובץ זה מנהל את "לחיצת היד" המדויקת בין התוכנה הראשית לבין תהליך הבינה המלאכותית בתוך הזיכרון המשותף. הוא מבטיח שגם כששני התהליכים עובדים במקביל במהירות גבוהה, תוצאה של בקשה אחת לעולם לא תידרס או תתבלבל עם בקשה אחרת.

### 26. `src/Magen.AI/Ipc/RingProtocol.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 141 שורות (`5,793` בתים) | **שכבה ארכיטקטונית:** Shared-Memory Wire Contract (`Magen.AI.Ipc`, מקור יחיד לשני התהליכים).
  - **מחלקות ושיטות מפתח:** `RingProtocol`, `SlotStatus` (`Empty`, `Filled`, `Processing`, `Complete`, `Committing = 4`), קבועי כותרת 64B ותאים בגודל `65,536B` (`PayloadCapacity = 65,472B`), `ComputeJobTag`, `EnsureHeader`, קריאה/כתיבת סטטוס עם גדרות זיכרון.
  - **עקרונות אבטחה וביצועים:** מבטיח תאימות בינארית מלאה (Single Source of Truth) בין היצרן (`Magen.AI`) לצרכן (`Magen.AI.Worker`) ומספק תג אימות בלתי-אפסי (`ComputeJobTag`) לכל משימה.
  - **תיקוני Stage 2 QA Hardening (`AI-02`):** נוסף מצב `SlotStatus.Committing = 4` להענקת בעלות בלעדית בזמן כתיבת ההכרעה לפני פרסומה כ-`Complete`.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "השפה המשותפת" שבה התוכנה הראשית ותהליך הבינה המלאכותית מדברים זה עם זה דרך הזיכרון. הוא מגדיר בדיוק איפה יושב כל נתון, מה גודל כל תא ומה אומר כל מצב, כך ששני הצדדים מבינים זה את זה בלי טעויות.

### 27. `src/Magen.AI/Magen.AI.csproj`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 19 שורות (`861` בתים) | **שכבה ארכיטקטונית:** MSBuild Project Configuration (`Magen.AI`).
  - **הגדרות ותלויות מפתח:** ספריית .NET 10 עם `<AllowUnsafeBlocks>true</AllowUnsafeBlocks>` (עבור `NativeRingAtomics.cs`), הפניה ל-`Magen.Shared`, חבילות `Microsoft.Extensions.*`, ו-`InternalsVisibleTo(Magen.Tests)`.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2.
- **הסבר בעברית פשוטה:**
  קובץ זה מגדיר את פרויקט הבינה המלאכותית בצד התוכנה הראשית, כולל התלויות שלו וההרשאה הממוקדת לפעולות זיכרון מהירות מול תהליך העבודה המבודד.

### 28. `src/Magen.AI/MmfRingBufferChannel.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 746 שורות (`29,639` בתים) | **שכבה ארכיטקטונית:** Producer-Side Hardened MMF IPC Channel (`Magen.AI`).
  - **מחלקות ושיטות מפתח:** `MmfRingBufferChannel` (`IAiInferenceChannel`, `IDisposable`), `CreateHardenedMmfWindows`, `InferAsync`, `InferImageAsync`, `InferCoreAsync`, `TryClaimSlot`, `ReadResult`, `ReclaimAbandonedSlotsLocked`, `WaitAnyAsync`.
  - **עקרונות אבטחה וביצועים:** יוצר זיכרון משותף (`CreateFileMappingW`) ואירועי סנכרון (`EventWaitHandleAcl`) מוגני DACL (SYSTEM + AppContainer SID בלבד), תופס וממחזר תאים נטושים, מקודד UTF-8 תחום, ומאמת הכרעות בלתי-מהימנות החוזרות מה-Sandbox.
  - **תיקוני Stage 2 QA Hardening (`AI-02`, `AI-05`, `AI-08`, `AI-09`, `AI-10`):** דחיית `resultTag == 0L` ב-`ReadResult` (התאמת `ComputeJobTag` מדויקת) וכלול `SlotStatus.Committing` במיחזור תאים; שחרור `mappingHandle` ב-`finally` ואימות `_acc.Capacity >= totalBytes` והחלת `SetAccessControl` גם כאשר `!createdNew` באירועים; תיקון בדיקת `Enum.IsDefined` בטוחה לטווח byte עבור `ActionDirective` ו-`ReasonCode` (ללא Fail-Open על `RemoveNode`/`BlurNode`); עיטוף `TryClaimSlot()` ב-`try/catch(ObjectDisposedException)`; וקיצוץ `slowPathBudgetMs` לטווח `[10, 60_000]` מ״ש למניעת גלישת ticks.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "מסוע המשלוחים המאובטח" שמעביר בקשות טקסט ותמונות מהתוכנה הראשית אל תהליך הבינה המלאכותית המבודד ומחזיר תשובה תוך אלפיות שנייה. הוא נועל את ההרשאות כך שאף תוכנה אחרת במחשב לא תוכל להציץ או להתערב, ובודק היטב כל תשובה שחוזרת.

### 29. `src/Magen.AI/MultimodalRouter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 319 שורות (`12,345` בתים) | **שכבה ארכיטקטונית:** Multimodal AI Dispatch & Prior Fusion (`Magen.AI`).
  - **מחלקות ושיטות מפתח:** `MultimodalRouter`, `IpcMultimodalAnalyzer`, `AnalyzeAsync` (עומסי 3 ו-4 פרמטרים), מיזוג Log-Odds באמצעות `PipelinePriorFusion`.
  - **עקרונות אבטחה וביצועים:** מרכז את ניתוב המטענים לפי סוג המדיה (טקסט, תמונה, וידאו) אל `IAiInferenceChannel`, משלב הסתברות קודמת ומדיניות חיה (`UnifiedPolicySnapshot`), ומספק נסיגה מבוקרת כשערוץ ה-IPC לא זמין.
  - **תיקוני Stage 2 QA Hardening (`AI-14`):** עודכן העומס בעל 3 הפרמטרים `MultimodalRouter.AnalyzeAsync(modality, payload, ct)` להעביר ישירות ל-`asyncAnalyzer.AnalyzeAsync(payload, ct)` כדי לשמר את ברירת המחדל `StageSignalContext.FromSnapshot` במקום לאפס ל-`Neutral`.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא הנתב שמפנה כל סוג תוכן (טקסט, תמונה או וידאו) אל מנוע הבינה המלאכותית המתאים לו. הוא דואג שהמנוע יקבל גם את ההקשר הקודם ואת רמת הסינון של המשתמש, כדי שההחלטה תהיה אחידה ומדויקת.

### 30. `src/Magen.AI/RingBufferChannel.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 133 שורות (`4,382` בתים) | **שכבה ארכיטקטונית:** In-Memory Managed IPC Seam (`Magen.AI`).
  - **מחלקות ושיטות מפתח:** `RingBufferChannel` (`IAiInferenceChannel`), `InferAsync`, `InferImageAsync`, `InferCoreAsync`, ניהול תאים מנוהל עם `ConcurrentDictionary<Guid, Slot>` ו-`TaskCompletionSource` עם ביטול בזמן קצוב.
  - **עקרונות אבטחה וביצועים:** משמש כתפר בדיקות מנוהל וכחלופה מקומית ללא MMF, המאפשרת הרצת בדיקות יחידה וסימולציות ללא צורך ביצירת תהליך חיצוני.
  - **תיקוני Stage 2 QA Hardening (`AI-14`):** הוחלפה הכנסה דורסת `_slots[requestId] = slot` ב-`_slots.TryAdd(requestId, slot)` והסרה בטוחה לפי זוג מפתח-ערך ב-`finally`, למניעת תקיעת קוראים במקרה של `RequestId` כפול.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא גרסה פנימית בזיכרון של ערוץ התקשורת לבינה המלאכותית, שמשמשת בעיקר לבדיקות אוטומטיות ולעבודה מקומית מהירה. הוא מדמה את אותו מנגנון תורים וזמנים קצובים בלי לפתוח תהליך נפרד במערכת ההפעלה.

### 31. `src/Magen.AI/SandboxLauncher.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 427 שורות (`15,842` בתים) | **שכבה ארכיטקטונית:** Win32 AppContainer Sandbox Launcher (`Magen.AI`).
  - **מחלקות ושיטות מפתח:** `SandboxLauncher` (`IDisposable`), `Launch`, `IsValidRingName`, P/Invoke ל-`CreateAppContainerProfile`, `DeriveAppContainerSidFromAppContainerName`, `InitializeProcThreadAttributeList`, `CreateProcessW`, `CreateJobObjectW`, `AssignProcessToJobObject`.
  - **עקרונות אבטחה וביצועים:** מפעיל את `Magen.AI.Worker.exe` בתוך AppContainer מבודד של Windows (ללא גישה לרשת או לקבצי המשתמש), ותואם מלא לכללי AV-Safe (`Wave24AvComplianceTests`: ללא `CREATE_SUSPENDED` או `ResumeThread`).
  - **תיקוני Stage 2 QA Hardening (`AI-04`):** נוסף אימות `IsValidRingName` (`^[A-Za-z0-9_.\-]{1,64}$`) לפני `CreateProcessW` למניעת הזרקת ארגומנטים; ונוסף שיוך post-create ל-Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) עם שחרור מסודר ב-`Dispose()` כך שתהליך ה-Worker ייסגר אוטומטית אם השירות הראשי ייסגר ולא יישארו תהליכים יתומים.
- **הסבר בעברית פשוטה:**
  קובץ זה מפעיל את מנוע הבינה המלאכותית בתוך "ארגז חול" (AppContainer) מאובטח של Windows. כך גם אם תמונה או טקסט מהאינטרנט מנסים לנצל תקלה במפענח, תהליך ה-AI מבודד לחלוטין מהמחשב ונסגר אוטומטית ברגע שמגן נסגר.

### 32. `src/Magen.AI/SandboxLauncherHostedService.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 230 שורות (`8,714` בתים) | **שכבה ארכיטקטונית:** Worker Process Supervisor (`Magen.AI`).
  - **מחלקות ושיטות מפתח:** `SandboxLauncherHostedService` (`BackgroundService`), `SandboxRestartPolicy`, `IsWorkerHealthy`, `ExecuteAsync`, `StopAsync`.
  - **עקרונות אבטחה וביצועים:** מפקח ברקע על מחזור החיים של `Magen.AI.Worker.exe`, מנהל חלון יציבות של 10 שניות, תקציב אתחולים מתגלגל לדקה, תקופת צינון ונעילה (30 שניות) בקריסות חוזרות, וסגירה נקייה בעצירת השירות.
  - **תיקוני Stage 2 QA Hardening (`AI-12`):** הוחלף `SandboxRestartPolicy.InLockdown` בשדה `private volatile bool _inLockdown` להבטחת נראות זיכרון בטוחה בין תהליכונים בעת קריאת `IsWorkerHealthy`.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "המשגיח" על תהליך הבינה המלאכותית. הוא מפעיל אותו עם עליית המערכת, מפעיל אותו מחדש אם קרס באופן חד-פעמי, ואם יש קריסות חוזרות הוא מפעיל מצב נעילה בטוחה ומעדכן מיד את שאר המערכת.

---

## חלק 3: `src/Magen.AI.Worker/` (23 קבצים — כולל `models/*`)

### 33. `src/Magen.AI.Worker/Magen.AI.Worker.csproj`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 42 שורות (`2,035` בתים) | **שכבה ארכיטקטונית:** MSBuild Worker Executable Project (`Magen.AI.Worker`).
  - **הגדרות ותלויות מפתח:** קובץ הרצה `win-x64` המקשר ישירות את `RingProtocol.cs` ו-`NativeRingAtomics.cs` (מקור יחיד), מפנה לחבילות `Microsoft.ML.OnnxRuntime.DirectML` (1.24.4), `Microsoft.ML.OnnxRuntime.Managed` (1.24.4) ו-`SkiaSharp` (4.148.0), ומעתיק את `models/**` לתיקיית הפלט.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2.
- **הסבר בעברית פשוטה:**
  קובץ זה מגדיר איך לבנות את תוכנת העזר המבודדת שמריצה את הבינה המלאכותית. הוא מחבר אליה את מנוע ה-ONNX, את מפענח התמונות ואת תיקיית המודלים החתומים.

### 34. `src/Magen.AI.Worker/ModelIntegrity.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 634 שורות (`23,075` בתים) | **שכבה ארכיטקטונית:** Cryptographic Model Integrity Gate (`Magen.AI.Worker`).
  - **מחלקות ושיטות מפתח:** `ModelIntegrity`, `TryLoadVerifiedModel`, `TryVerify`, `TryLoadPublicKey`, `TryReadBoundedSmallFile`, `PinnedReleasePublicKey32`, ומאמת RFC 8032 Ed25519 טהור מבוסס `BigInteger` ללא תלויות חיצוניות (כולל בדיקת Small-Order Key).
  - **עקרונות אבטחה וביצועים:** קורא קובץ מודל באחיזת קובץ יחידה (למניעת TOCTOU) עד תקרת 512 MB, מאמת גיבוב SHA-256 וחתימה דיגיטלית Ed25519 לפני ש-ONNX Runtime טוען את המודל.
  - **תיקוני Stage 2 QA Hardening (`AI-03`):** הוטמע מפתח ציבורי Ed25519 מקובע בקוד (`PinnedReleasePublicKey32` מתוך `models/magen-model-signing.pub`) הנאכף בלעדית ב-`#if !DEBUG` (לחסימת השתלת קובץ `.pub` עוין בדיסק תוך שמירת בדיקות יחידה ב-`DEBUG`); והוחלפו קריאות `File.ReadAllBytes` בלתי-מוגבלות על `.pub`/`.sig` בקריאה תחומה `TryReadBoundedSmallFile` עד 4 KB.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "הנוטריון" של מודלי הבינה המלאכותית. לפני שמגן טוען מודל כלשהו, הוא בודק שהקובץ לא שונה ושיש עליו חתימה דיגיטלית מקורית התואמת למפתח הצרוב בתוך התוכנה, כדי שאף גורם זר לא יוכל להחליף את המודל.

### 35. `src/Magen.AI.Worker/Program.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 466 שורות (`18,480` בתים) | **שכבה ארכיטקטונית:** Worker Entry Point & ONNX Text Scorer (`Magen.AI.Worker`).
  - **מחלקות ושיטות מפתח:** נקודת כניסה `WorkerMain.RunAsync`, `InferenceResult`, `IPayloadScorer`, `HashBaselineScorer`, `OnnxTextScorer` (מצב כפול: `HashBagNet` 128-dim ומודל `DictaBERT` עם `WordPieceTokenizer`), `TryDiscoverVocabPath`, `BuildFeatureVector`, `Fnv1a`, `SafeNormalizeFormC`.
  - **עקרונות אבטחה וביצועים:** מפעיל סיווג טקסט מקומי ב-ONNX (עברית ואנגלית) ומוציא הסתברות חסימה מכוילת ללא יציאה לאינטרנט.
  - **תיקוני Stage 2 QA Hardening (`AI-03`, `AI-11`):** הוסר נתיב החיפוש `CommonApplicationData` מתוך `OnnxTextScorer.TryDiscoverVocabPath` לשמירה מלאה על כלא התיקייה `AppContext.BaseDirectory\models`; ונוספה `SafeNormalizeFormC` העמידה לתווי UTF-16 בודדים (Lone Surrogates) בתוך `BuildFeatureVector` ו-`Fnv1a`.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא נקודת ההתחלה של תהליך הבינה המלאכותית ומכיל את מנוע סיווג הטקסט. הוא מקבל קטעי טקסט בעברית ובאנגלית, הופך אותם למספרים שמודל ה-AI מבין, ומחשב את הסיכוי שהתוכן בעייתי.

### 36. `src/Magen.AI.Worker/VisionScorers.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 414 שורות (`15,925` בתים) | **שכבה ארכיטקטונית:** ONNX & Heuristic Vision Inference (`Magen.AI.Worker`).
  - **מחלקות ושיטות מפתח:** `IVisionScorer`, `VisionImageCodec.DecodeAndResize`, `OnnxVisionScorer`, `MapOutputToInferenceResult`, `ExtractLabel`, `HeuristicVisionScorer`.
  - **עקרונות אבטחה וביצועים:** מפענח ומקטין תמונות ל-64×64 NCHW RGB באמצעות SkiaSharp (תחת תקרת פיקסלים), מריץ מודל ראייה ONNX (`vision_mobilenetv3_v2_int8.onnx` / `vision_starter.onnx`) ותומך בפלטי 2-מחלקות, 5-מחלקות או תווית `int64`.
  - **תיקוני Stage 2 QA Hardening (`AI-07`):** שולב `codec.GetScaledDimensions` ב-`VisionImageCodec.DecodeAndResize` לתמונות הגדולות פי >4 מהיעד (מניעת הקצאת 120 MB מיותרת); נחסם Softmax כפול על טנסורי הסתברות מנורמלים ב-2 ו-5 מחלקות; הוקשחה חסימה ב-5 מחלקות כשההסתברות המצרפית (`class3 + class4 >= 0.5f`) גם אם `bestIdx == 0`; ונבדק טווח `v is >= 0 and <= 4` ב-`ExtractLabel` למניעת גלישת `Int64` ל-`0`.
- **הסבר בעברית פשוטה:**
  קובץ זה אחראי על בדיקת תמונות באמצעות בינה מלאכותית. הוא מקטין את התמונה בבטחה בלי לבזבז זיכרון, מריץ עליה את מודל הראייה הממוחשבת, ומתרגם את פלט המודל להחלטה מדויקת האם לאשר או לחסום את התמונה.

### 37. `src/Magen.AI.Worker/WordPieceTokenizer.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 506 שורות (`17,740` בתים) | **שכבה ארכיטקטונית:** Hebrew/English BERT WordPiece Tokenizer (`Magen.AI.Worker`).
  - **מחלקות ושיטות מפתח:** `WordPieceTokenizer`, `Encode`, `WordPieceSplit`, `StripAccents`, `SafeNormalize`, טבלת אוצר מילים מבוססת `FrozenDictionary` עם `GetAlternateLookup<ReadOnlySpan<char>>`.
  - **עקרונות אבטחה וביצועים:** מפרק טקסט עברי ואנגלי לטוקנים מספריים (`[CLS]`, `[SEP]`, `[PAD]`, `[UNK]`) ללא תלויות חיצוניות ובאפס הקצאות מחרוזות מיותרות, כולל ניקוי ניקוד עברי ופיצול תווי CJK.
  - **תיקוני Stage 2 QA Hardening (`AI-11`):** נמנע חיתוך באמצע זוג Surrogate (אימוג׳י/תווים מורחבים) בתוך `WordPieceSplit`; כובד דגל `!_stripHebrewNiqqud` בתוך `StripAccents`; נעטפה `Normalize(...)` ב-`SafeNormalize` לעמידות בפני תווי Surrogate בודדים; ועודכן תיעוד מזהי הטוקנים של DictaBERT (`[UNK]=0, [CLS]=1, [SEP]=2, [PAD]=3, [MASK]=4`).
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "המתרגם" שהופך משפטים בעברית ובאנגלית לרצף של מספרים שמודל ה-DictaBERT יודע לקרוא. הוא מטפל בניקוד, פיסוק ואפילו באימוג׳ים ותווים חריגים בלי לקרוס.

### 38. `src/Magen.AI.Worker/WorkerLoop.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 582 שורות (`21,801` בתים) | **שכבה ארכיטקטונית:** Worker Main IPC Consumer Loop (`Magen.AI.Worker`).
  - **מחלקות ושיטות מפתח:** `OnnxSessionFactory` (DirectML עם נסיגה ל-CPU), `WorkerMain`, `RunAsync`, `CreateTextScorer`, `CreateVisionScorer`, `RunInference`, `FailClosedPayloadScorer`, `FailClosedVisionScorer`, `TryResolveModelPath`.
  - **עקרונות אבטחה וביצועים:** פותח את הזיכרון המשותף מה-AppContainer, אוכף כלא תיקיית מודלים (`TryResolveModelPath`), טוען מודלים מאומתים, שולף משימות אטומית ומפרסם הכרעות דרך `NativeRingAtomics.TryCommitVerdict`.
  - **תיקוני Stage 2 QA Hardening (`AI-01`, `AI-13`):** נוספו `FailClosedPayloadScorer` ו-`FailClosedVisionScorer` המוחזרים אוטומטית כאשר קובץ מודל קיים בדיסק נכשל באימות חתימה/SHA-256 (עוצר לחלוטין שדרוג-לאחור שקט ל-`HashBaselineScorer`/`HeuristicVisionScorer`); ונדחה Fail-Closed כל `contentType` לא מוכר ב-`RunInference`.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא הלולאה המרכזית של תהליך הבינה המלאכותית. הוא מחכה למשימות שמגיעות מהתוכנה הראשית, מריץ את מודל הטקסט או התמונה, ומחזיר את התשובה — ואם יתגלה שקובץ מודל פגום או שונה, הוא עובר מיד למצב חסימה בטוחה במקום להוריד את רמת ההגנה.

### 39. `src/Magen.AI.Worker/app.manifest`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 18 שורות (`777` בתים) | **שכבה ארכיטקטונית:** Windows AppContainer Execution Manifest (`Magen.AI.Worker`).
  - **הגדרות מפתח:** מגדיר `requestedExecutionLevel level="asInvoker"` (הכרחי להרצה בתוך AppContainer ללא בקשת UAC) ומזהי תאימות ל-Windows 10/11.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2 (קובץ תקין לחלוטין).
- **הסבר בעברית פשוטה:**
  קובץ הגדרות מערכת של Windows המצהיר שתהליך הבינה המלאכותית רץ בהרשאות מינימליות בלבד (`asInvoker`), כפי שנדרש כדי לכלוא אותו בבטחה בתוך ארגז החול.

### 40. `src/Magen.AI.Worker/models/magen-model-signing.pub`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 3 שורות (`113` בתים) | **שכבה ארכיטקטונית:** Ed25519 Public Trust Anchor (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** מפתח ציבורי Ed25519 בפורמט PEM SPKI (RFC 8410; SHA-256: `c9444e5b...37af0ec`) המשמש לאימות כל המודלים וקובץ אוצר המילים (ומקובע כעת גם בקוד ב-`ModelIntegrity.PinnedReleasePublicKey32` במסגרת `AI-03`).
  - **סטטוס Stage 2 QA Hardening:** מאומת ומקובע ב-`ModelIntegrity.cs` (`AI-03`).
- **הסבר בעברית פשוטה:**
  קובץ המפתח הציבורי הרשמי שבאמצעותו התוכנה בודקת שכל מודל בינה מלאכותית באמת נוצר ונחתם על ידי פרויקט מגן ולא שונה בדרך.

### 41. `src/Magen.AI.Worker/models/reassemble_model.ps1`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 18 שורות (`840` בתים) | **שכבה ארכיטקטונית:** Model Reassembly Utility Script (`Magen.AI.Worker/models`).
  - **תפקיד:** סקריפט PowerShell לאיחוד חלקים מפוצלים (`text_dictabert_int8.onnx.part*`) בחזרה לקובץ `text_dictabert_int8.onnx` ואימות גיבוב SHA-256.
  - **סטטוס Stage 2 QA Hardening:** ללא עריכה ב-Stage 2 (`AI-15` תועד כהערה לשיפור בדיקת קיום חלקים לפני יצירת קובץ).
- **הסבר בעברית פשוטה:**
  סקריפט עזר קטן שנועד לחבר בחזרה חלקים מפוצלים של מודל הטקסט הגדול (DictaBERT) לקובץ אחד ולוודא שהתוצאה זהה לחתימת ה-SHA-256 המצופה.

### 42. `src/Magen.AI.Worker/models/text_dictabert_int8.onnx.sha256`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** שורה אחת (`91` בתים) | **שכבה ארכיטקטונית:** Model Integrity Hash Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** מניפסט SHA-256 עבור מודל הטקסט העברי המלא `text_dictabert_int8.onnx` (`2834c0868b4f63c1aecd02ed5d5af1e998ec223d07add607d7bdba175afac504`). הערה מ-Stage 1 (`AI-01`): קובץ ה-`.onnx` עצמו אינו ארוז בגיט בשל גודלו, ולכן ה-Worker נופל בצורה בטוחה ל-`text_starter.onnx` כשאינו קיים.
  - **סטטוס Stage 2 QA Hardening:** תועד ונשמר כחלק מחוזה האימות של DictaBERT.
- **הסבר בעברית פשוטה:**
  קובץ קטן שמחזיק את "תעודת הזהות הדיגיטלית" (SHA-256) של מודל הטקסט העברי המתקדם (DictaBERT), כדי לוודא שהקובץ לא נפגם כשהוא מותקן במחשב.

### 43. `src/Magen.AI.Worker/models/text_dictabert_int8.onnx.sig`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 64 בתים (בינארי) | **שכבה ארכיטקטונית:** Ed25519 Signature Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** חתימה דיגיטלית גולמית בת 64 בתים (RFC 8032 Ed25519) המאמתת את מקוריות `text_dictabert_int8.onnx` מול `magen-model-signing.pub`.
  - **סטטוס Stage 2 QA Hardening:** תועד ונשמר ללא שינוי.
- **הסבר בעברית פשוטה:**
  החתימה הדיגיטלית המאובטחת (Ed25519) של מודל הטקסט העברי DictaBERT, המוכיחה שהוא מקורי ורשמי.

### 44. `src/Magen.AI.Worker/models/text_starter.onnx`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** `17,233` בתים (בינארי ONNX) | **שכבה ארכיטקטונית:** Signed Starter Text ONNX Model (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** מודל טקסט קומפקטי (`HashBagNet`, Opset 13, קלט `float32[1, 128]` → פלט `float32[1, 1]`), מאומת ב-SHA-256 ובחתימת Ed25519; משמש כמודל ברירת המחדל הזמין מיד Out-of-the-Box.
  - **סטטוס Stage 2 QA Hardening:** מאומת במלואו (SHA-256 + Ed25519 PASS).
- **הסבר בעברית פשוטה:**
  מודל בינה מלאכותית קל ומהיר לסיווג טקסט שמגיע מובנה בתוך ההתקנה. הוא מאפשר סינון חכם מיד מהרגע הראשון גם בלי להוריד מודל שפה כבד.

### 45. `src/Magen.AI.Worker/models/text_starter.onnx.sha256`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** שורה אחת (`84` בתים) | **שכבה ארכיטקטונית:** Model Integrity Hash Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** גיבוב SHA-256 מאומת עבור `text_starter.onnx` (`85c260a9...f68d18f`).
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  קובץ האימות (SHA-256) שמוודא שמודל הטקסט הבסיסי (`text_starter.onnx`) שלם ולא עבר שינוי.

### 46. `src/Magen.AI.Worker/models/text_starter.onnx.sig`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 64 בתים (בינארי) | **שכבה ארכיטקטונית:** Ed25519 Signature Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** חתימת Ed25519 תקינה בת 64 בתים עבור `text_starter.onnx`.
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  החתימה הדיגיטלית הרשמית שמאשרת שמודל הטקסט הבסיסי בטוח לטעינה.

### 47. `src/Magen.AI.Worker/models/vision_mobilenetv3_v2_int8.onnx`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** `3,810,357` בתים (בינארי ONNX) | **שכבה ארכיטקטונית:** Primary Quantized Vision ONNX Model (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** מודל הראייה הממוחשבת הראשי (MobileNetV3 v2 INT8, Opset 17, 133 צמתים, קלט `float32[1, 3, 64, 64]` → פלט `int64[1]`), מאומת ב-SHA-256 ובחתימת Ed25519.
  - **סטטוס Stage 2 QA Hardening:** מאומת במלואו (SHA-256 + Ed25519 PASS) ומוגן כנגד פלטים חריגים ב-`VisionScorers.cs` (`AI-07`).
- **הסבר בעברית פשוטה:**
  מודל הראייה הממוחשבת המרכזי של מגן (מבוסס MobileNetV3 דחוס ל-INT8). הוא סורק תמונות שנויות במחלוקת במהירות על המעבד או הכרטיס הגרפי ומזהה בצורה מדויקת תוכן לא צנוע.

### 48. `src/Magen.AI.Worker/models/vision_mobilenetv3_v2_int8.onnx.sha256`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** שורה אחת (`98` בתים) | **שכבה ארכיטקטונית:** Model Integrity Hash Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** גיבוב SHA-256 מאומת עבור `vision_mobilenetv3_v2_int8.onnx` (`36295abf...87a3ba8`).
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  קובץ האימות (SHA-256) שמוודא שמודל הראייה הראשי (MobileNetV3) תקין לחלוטין לפני טעינתו.

### 49. `src/Magen.AI.Worker/models/vision_mobilenetv3_v2_int8.onnx.sig`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 64 בתים (בינארי) | **שכבה ארכיטקטונית:** Ed25519 Signature Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** חתימת Ed25519 תקינה בת 64 בתים עבור `vision_mobilenetv3_v2_int8.onnx`.
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  החתימה הדיגיטלית הרשמית שמבטיחה שמודל הראייה הראשי לא זויף ולא הוחלף.

### 50. `src/Magen.AI.Worker/models/vision_starter.onnx`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** `38,794` בתים (בינארי ONNX) | **שכבה ארכיטקטונית:** Fallback Starter Vision ONNX Model (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** מודל ראייה קל (Opset 13, 6 צמתים, קלט `float32[1, 3, 64, 64]` → פלט `int64[1]`) המשמש כגיבוי קומפקטי ולבדיקות מהירות; מאומת ב-SHA-256 וב-Ed25519.
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  מודל ראייה קומפקטי וקל-משקל המשמש כגיבוי מהיר וכמודל בסיסי לבדיקות של מנוע סריקת התמונות.

### 51. `src/Magen.AI.Worker/models/vision_starter.onnx.sha256`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** שורה אחת (`86` בתים) | **שכבה ארכיטקטונית:** Model Integrity Hash Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** גיבוב SHA-256 מאומת עבור `vision_starter.onnx` (`f29373f9...2ad4a5f`).
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  קובץ האימות (SHA-256) עבור מודל הראייה הקל (`vision_starter.onnx`).

### 52. `src/Magen.AI.Worker/models/vision_starter.onnx.sig`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 64 בתים (בינארי) | **שכבה ארכיטקטונית:** Ed25519 Signature Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** חתימת Ed25519 תקינה בת 64 בתים עבור `vision_starter.onnx`.
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  החתימה הדיגיטלית הרשמית שמאשרת את מקוריות מודל הראייה הקל.

### 53. `src/Magen.AI.Worker/models/vocab.txt`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 128,000+ שורות (`1,500,244` בתים, UTF-8) | **שכבה ארכיטקטונית:** DictaBERT WordPiece Vocabulary (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** אוצר המילים המלא של DictaBERT (128K טוקנים בעברית, אנגלית ותתי-מילים; `[UNK]=0, [CLS]=1, [SEP]=2, [PAD]=3, [MASK]=4`), נטען על ידי `WordPieceTokenizer` לאחר אימות SHA-256 ו-Ed25519.
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS) ומיושר מול תיעוד מזהי הטוקנים ב-`WordPieceTokenizer.cs` (`AI-11`).
- **הסבר בעברית פשוטה:**
  מילון הטוקנים העצום (מעל 128 אלף חלקי מילים בעברית ובאנגלית) שמשמש את הטוקנייזר כדי לפרק טקסט ולהזין אותו למודל השפה DictaBERT.

### 54. `src/Magen.AI.Worker/models/vocab.txt.sha256`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** שורה אחת (`76` בתים) | **שכבה ארכיטקטונית:** Vocabulary Integrity Hash Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** גיבוב SHA-256 מאומת עבור `vocab.txt` (`0fb90bfa...b9fa2d0`).
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  קובץ האימות (SHA-256) שמוודא שמילון הטוקנים `vocab.txt` שלם ולא שונה.

### 55. `src/Magen.AI.Worker/models/vocab.txt.sig`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 64 בתים (בינארי) | **שכבה ארכיטקטונית:** Ed25519 Signature Sidecar (`Magen.AI.Worker/models`).
  - **תוכן ותפקיד:** חתימת Ed25519 תקינה בת 64 בתים עבור `vocab.txt`.
  - **סטטוס Stage 2 QA Hardening:** מאומת (PASS).
- **הסבר בעברית פשוטה:**
  החתימה הדיגיטלית הרשמית שמבטיחה שאוצר המילים של מודל הטקסט מקורי ומאומת.

---

## חלק 4: `src/Magen.Interception/` (17 קבצים — כולל `Native/`)

### 56. `src/Magen.Interception/DependencyInjection.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 82 שורות (`4,078` בתים) | **שכבה ארכיטקטונית:** Composition Root / DI (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `DependencyInjection.AddMagenInterception`.
  - **עקרונות אבטחה וביצועים:** המשטח הציבורי היחיד של הפרויקט; רושם את `TrustPolicyDocument`, `PersistentSignedProcessTrustLedger`, `ProcessCorrelationTable`, `AuthenticodeProcessReputationProvider`, `TrustClassifier`, `RoutingPolicyAdapter`, `ReverseNatTable`, `WfpFailClosedManager`, `SocketContextCapture` ו-`WinDivertBoundary`.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2.
- **הסבר בעברית פשוטה:**
  קובץ זה מחבר את כל רכיבי שכבת הרשת והיירוט — חומת האש, זיהוי התהליכים, אימות החתימות והניתוב — אל תוך השירות המרכזי של מגן.

### 57. `src/Magen.Interception/Magen.Interception.csproj`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 16 שורות (`591` בתים) | **שכבה ארכיטקטונית:** MSBuild Project Configuration (`Magen.Interception`).
  - **הגדרות ותלויות מפתח:** ספריית .NET 10 המפנה ל-`Magen.Shared` ולחבילות DI/Logging, ומעניקה `InternalsVisibleTo` ל-`Magen.Tests` ו-`Magen.Core`.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2.
- **הסבר בעברית פשוטה:**
  קובץ ההגדרה של פרויקט שכבת היירוט המפרט את התלויות שלו ואת הרשאות הגישה לליבה ולמערך הבדיקות.

### 58. `src/Magen.Interception/Native/PacketOps.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 411 שורות (`15,956` בתים) | **שכבה ארכיטקטונית:** Managed L3/L4 NAT & Checksum Engine (`Magen.Interception.Native`).
  - **מחלקות ושיטות מפתח:** `PacketOps`, `TryValidateIpv4Transport`, `TryGetIpv6Transport`, `ApplyOutboundNat`, `ApplyInboundReverseNat`, `RecalculateChecksums`, `IsTransportChecksumValid`.
  - **עקרונות אבטחה וביצועים:** מבצע שכתוב כתובות ופורטים (NAT / Reverse-NAT) על חבילות IPv4, מאמת תקינות כותרות IPv4/IPv6 ו-TCP/UDP, ומחשב מחדש סכומי ביקורת לפי RFC 791/793/768/1071 ללא קוד `unsafe`.
  - **תיקוני Stage 2 QA Hardening (`INT-09`, `INT-10`, `INT-17`):** הוגבלה לולאת כותרות הרחבה ב-IPv6 ל-16 איטרציות ונדחו מקטעי IPv6 שאינם ראשונים (`(fragField & 0xFFF8) != 0`); נדחו חבילות IPv4 מפוצלות (`moreFragments == true`) ב-`ApplyOutboundNat` ו-`ApplyInboundReverseNat` למניעת שחתת checksum ופיצול זרימה; ונוסף אימות `TCP DataOffset` (`>= 20 && <= segLen`) ו-`UDP Length` (`>= 8 && <= segLen`) כולל כיבוד `udpLen` בחישוב סכום הביקורת של UDP.
- **הסבר בעברית פשוטה:**
  קובץ זה מטפל בחבילות הרשת הגולמיות: הוא מפנה תעבורה אל הפרוקסי המקומי של מגן ומחזיר תשובות חזרה לדפדפן, תוך חישוב מחדש של סכומי הביקורת כדי שמערכת ההפעלה תקבל אותן. בנוסף הוא חוסם חבילות מפוצלות או מעוותות שמנסות לעקוף את הסינון.

### 59. `src/Magen.Interception/Native/WfpFailClosedManager.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 706 שורות (`29,020` בתים) | **שכבה ארכיטקטונית:** Windows Filtering Platform (WFP) Fail-Closed Controller (`Magen.Interception.Native`).
  - **מחלקות ושיטות מפתח:** `WfpFailClosedManager` (`IDisposable`), `InstallPersistentDenyAll`, `OpenDynamicPermits`, `RemovePermits`, `CleanupPersistentFilters`, `BuildFilterStruct`, `TryAddAppIdPermit`, `TryResolveDefenderExecutablePath`, `WfpTransaction`.
  - **עקרונות אבטחה וביצועים:** מנהל את חומת האש של Windows (WFP) במצב סשן דינמי (ברירת מחדל AV-Safe) או עמיד, מתקין כללי חסימה גורפים (`DENY-ALL`) במשקל `0` והחרגות חיוניות במשקל `15` (Loopback, DHCP, Windows Defender).
  - **תיקוני Stage 2 QA Hardening (`INT-02`, `INT-15`):** חולצה `BuildFilterStruct` הגוזרת משקל (`0` ל-`FWP_ACTION_BLOCK`, `15` ל-`PERMIT`) ושם תצוגה (`"Magen Deny-All"` / `"Magen Permit"`) לפי הפעולה (`action`) ולא לפי `persistent` — תיקון קריטי שפתר שוויון משקלים במצב דינמי; מיון תיקיות Windows Defender לפי `Version.TryParse` מספרי במקום מילוני; הוספת `_lifecycleLock` לסנכרון מחזור החיים; והוספת דגל `_committed` ב-`WfpTransaction.Dispose()` למניעת קריאת Abort מיותרת.
- **הסבר בעברית פשוטה:**
  קובץ זה שולט בחומת האש המובנית של Windows (WFP) כדי לאכוף הגנת Fail-Closed: אם שירות הסינון נעצר או קורס, האינטרנט ננעל אוטומטית (חוץ מתעבורה פנימית, קבלת כתובת רשת ו-Windows Defender) כך שאין דליפת גלישה לא מסוננת.

### 60. `src/Magen.Interception/Native/WfpNative.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 214 שורות (`8,450` בתים) | **שכבה ארכיטקטונית:** WFP P/Invoke & ABI Definitions (`Magen.Interception.Native`).
  - **מחלקות ושיטות מפתח:** `WfpNative`, `WfpEngineHandle` (`SafeHandle`), קבועי `FWP_*`, מזהי GUID של שכבות ותנאים, ומבני ABI תואמי x64 (`FWPM_FILTER0`, `FWPM_SESSION0`, `FWPM_SUBLAYER0`, `FWPM_FILTER_CONDITION0`, `FWP_VALUE0`) מול `Fwpuclnt.dll`.
  - **תיקוני Stage 2 QA Hardening (`INT-01`):** תוקן הקבוע הקריטי `FWP_BYTE_BLOB_TYPE` מ-`6` (`FWP_INT16`) ל-`12` (בהתאם ל-`fwptypes.h` ב-Windows SDK), מה שתיקן את רישום החרגת Windows Defender (`MsMpEng.exe`) ומנע ביטול של כל טרנזקציית הנעילה.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא המתרגם הטכני מול ספריית חומת האש של Windows (`Fwpuclnt.dll`). הוא מגדיר במדויק את מבני הזיכרון והקבועים שהמערכת מצפה לקבל כדי להוסיף ולהסיר כללי חסימה והרשאה.

### 61. `src/Magen.Interception/Native/WinDivertBoundary.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 511 שורות (`20,060` בתים) | **שכבה ארכיטקטונית:** Primary Network Interception & Steering Engine (`Magen.Interception.Native`).
  - **מחלקות ושיטות מפתח:** `WinDivertBoundary`, `StartAsync`, `StopAsync`, `HandlePacket`, `StartWinDivertLocked`, `ActiveMode` (`WfpAndSystemProxy` / `Auto` / `WinDivert`).
  - **עקרונות אבטחה וביצועים:** תומך בברירת המחדל הבטוחה לאנטי-וירוס (`WfpAndSystemProxy` ללא דרייבר קרנל) וכן בלכידת חבילות WinDivert עם NAT/Reverse-NAT, חסימת QUIC/DoT, ומניעת לולאת יירוט עצמי (`SelfPid`).
  - **תיקוני Stage 2 QA Hardening (`INT-12`, `INT-13`, `INT-18`):** הועברו בדיקת הקורלציה ומעקף `SelfPid` אל **מעל** חסימת DoT (TCP/853) כדי שמגן לא יחסום את תעבורת ה-DNS של עצמו; הועבר `pid` אל `UpdateDecision` למניעת דריסת החלטה במיחזור פורט; סומן `_started` כ-`volatile`; ונעטפו ידיות `WinDivertOpen` מיד ב-`WinDivertSafeHandle` למניעת דליפת ידיות קרנל.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא השער הראשי שתופס את תעבורת הרשת של המחשב ומנתב אותה לבדיקה. הוא עובד כברירת מחדל בצורה ידידותית לאנטי-וירוס (באמצעות WFP ופרוקסי מערכת), ותומך גם בלכידת חבילות ישירה דרך WinDivert תוך הקפדה לא לחסום את עצמו.

### 62. `src/Magen.Interception/Native/WinDivertNative.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 166 שורות (`6,641` בתים) | **שכבה ארכיטקטונית:** WinDivert 2.2 P/Invoke & ABI (`Magen.Interception.Native`).
  - **מחלקות ושיטות מפתח:** `WinDivertSafeHandle`, `WinDivertNative` (`WinDivertOpen`, `WinDivertRecv`, `WinDivertSend`, `WinDivertClose`, `WinDivertShutdown`), ומבנה `WindivertAddress` בעל פריסה מפורשת של 80 בתים.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2 (ABI מאומת ותואם WinDivert 2.2).
- **הסבר בעברית פשוטה:**
  קובץ זה מגדיר את הקריאות הישירות ומבנה הכתובת הבינארי (80 בתים) מול דרייבר הרשת WinDivert, עם עטיפת `SafeHandle` שמוודאת שידיות מערכת תמיד נסגרות בצורה נקייה.

### 63. `src/Magen.Interception/NullProcessReputationProvider.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 18 שורות (`745` בתים) | **שכבה ארכיטקטונית:** Fail-Safe Null Reputation Seam (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `NullProcessReputationProvider` (`IProcessReputationProvider`).
  - **עקרונות אבטחה וביצועים:** מחזיר `null` לכל שאילתת מוניטין כך ש-`TrustClassifier` יפעל כברירת מחדל בסינון מלא (Fail-Safe); משמש בעיקר לבדיקות יחידה ולסביבות בסיס.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2.
- **הסבר בעברית פשוטה:**
  קובץ קטן שמשמש כברירת מחדל זהירה (בעיקר בבדיקות): הוא אומר למערכת שאין מידע קודם על אף תוכנה, וכך מבטיח שכל התעבורה עוברת סינון מלא.

### 64. `src/Magen.Interception/PacketView.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 95 שורות (`3,794` בתים) | **שכבה ארכיטקטונית:** Zero-Allocation Packet Header View (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `readonly struct PacketView`, `BinaryPrimitivesCompat`, פירוק כותרות IPv4/IPv6, פורטי L4, כתובות IPv4 בסדר Host, ועדכון checksum מצטבר (RFC 1624).
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד ישירים בקובץ (`INT-17` טופל בשכבת `PacketOps.cs`).
- **הסבר בעברית פשוטה:**
  קובץ זה מאפשר לקרוא במהירות את הכתובות, הפורטים וסוג הפרוטוקול מתוך חבילת רשת בלי להעתיק את הנתונים בזיכרון, מה ששומר על מהירות גלישה גבוהה.

### 65. `src/Magen.Interception/PersistentSignedProcessTrustLedger.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 474 שורות (`17,731` בתים) | **שכבה ארכיטקטונית:** Layer L0 Disk-Backed Process Trust Ledger (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `PersistentSignedProcessTrustLedger` (`IDisposable`), `TryLookup`, `Record`, `Flush`, `LoadFromDiskFailClosed`, `LoadOrCreateMachineKey`, `ComputePeHeaderXxHash64`.
  - **עקרונות אבטחה וביצועים:** שומר בדיסק (`process-ledger.mgdb`) רשומות מאומתות של תהליכי מערכת חתומים עם תג שלמות HMAC-SHA256 ותפוגת TTL להאצת החלטות אמון לאחר אתחול.
  - **תיקוני Stage 2 QA Hardening (`INT-03`, `INT-04`, `INT-20`):** הוחלף המפתח הצפוי שהופק משם המחשב ב-`LoadOrCreateMachineKey` היוצר מפתח אקראי בן 32 בתים (CSPRNG) השמור מוצפן באמצעות Windows DPAPI (`CryptProtectData` עם `CRYPTPROTECT_LOCAL_MACHINE`); נאכף תנאי `TrustedSystem && BypassDeepInspection` בתוך `Record()` למניעת שמירת דפדפנים או תהליכים לא-מהימנים; ונוספה תקרת גודל קובץ של `16 MB` ב-`LoadFromDiskFailClosed()` למניעת OOM.
- **הסבר בעברית פשוטה:**
  קובץ זה מנהל "פנקס אמון" חתום ומוצפן בדיסק שזוכר אילו תוכנות מערכת רשמיות כבר נבדקו ואומתו בעבר, כדי שלא צריך יהיה לאמת אותן מחדש בכל הפעלה. הפנקס מוגן במפתח אקראי המוצפן למחשב עצמו, כך שאף גורם זר לא יכול לזייף בו רשומות.

### 66. `src/Magen.Interception/ProcessAuthenticator.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 602 שורות (`22,958` בתים) | **שכבה ארכיטקטונית:** Authenticode & Windows Catalog Process Verifier (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `AuthenticodeProcessReputationProvider`, `ProcessAuthenticator`, `TryGetProcessIdentityWindows`, `IsPathUnderPrefix`, `ExtractPublisherSafe`, `VerifyCatalogSignedRaw`, קריאות `kernel32` (`OpenProcess`, `QueryFullProcessImageNameW`, `GetProcessTimes`) ו-`wintrust.dll` (`WinVerifyTrust` במצב Cache-Only).
  - **עקרונות אבטחה וביצועים:** מזהה נתיב וזמן התחלה של תהליכים בצורה בטוחה גם מול PPL, ומאמת חתימת Authenticode מוטמעת או חתימת קטלוג Windows בלי לגשת לרשת.
  - **תיקוני Stage 2 QA Hardening (`INT-07`, `INT-08`, `INT-16`):** נוספה `TryGetProcessIdentityWindows` השולפת נתיב וזמן התחלה מתוך אותה ידית `OpenProcess` יחידה (חוסמת TOCTOU של מיחזור PID); נוספה `IsPathUnderPrefix` האוכפת גבול מפריד תיקיות (`\`) כך ש-`System32_evil` לא תתאים ל-`System32`; נורמל נתיב הקובץ לאותיות קטנות במפתח מטמון `FileVerifyKey`; ונעטפה `fs.SafeFileHandle` ב-`DangerousAddRef`/`DangerousRelease` בתוך `VerifyCatalogSignedRaw`.
- **הסבר בעברית פשוטה:**
  קובץ זה בודק את "תעודת הזהות והחתימה הדיגיטלית" של כל תוכנה במחשב שמתחברת לאינטרנט. הוא שולף באטומיות את הנתיב המדויק שלה ומאמת מול Windows האם זו באמת תוכנת מערכת חתומה ורשמית או תוכנה לא מוכרת.

### 67. `src/Magen.Interception/ProcessCorrelationTable.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 348 שורות (`11,948` בתים) | **שכבה ארכיטקטונית:** Flow-to-PID Correlation Store (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `ProcessCorrelationTable` (`IDisposable`), `RegisterFull`, `Remove`, `UpdateDecision`, `TryGetWithDecision`, `TryGetEntryWithWildcardFallback`, `EnqueueBounded`, וטיימר ניקוי TTL תקופתי.
  - **עקרונות אבטחה וביצועים:** ממפה `(srcAddr, srcPort, proto)` למזהה התהליך (`PID`) ולהחלטת האמון שלו בקיבולת תחומה וגישה מהירה מרובת-תהליכונים.
  - **תיקוני Stage 2 QA Hardening (`INT-13`, `INT-14`):** הוגבל תור `_insertionOrder` דרך `EnqueueBounded` לעצירת דליפת הזיכרון ארוכת הטווח; נוסף פרמטר `expectedPid` ב-`UpdateDecision` עם `Volatile.Write(ref entry.HasDecision, true)` ו-`Volatile.Read` ב-`TryGetWithDecision` למניעת דריסת החלטות במיחזור פורטים; ונוסף גיבוי Wildcard UDP `(0u, srcPort, ProtoUdp)` ב-`TryGetEntryWithWildcardFallback`.
- **הסבר בעברית פשוטה:**
  קובץ זה מחזיק טבלה חיה שמתאמת בין כל חיבור רשת לבין התוכנה (PID) שפתחה אותו והאם היא מאושרת או דורשת סינון. הוא מנוקה אוטומטית כדי לא לצבור זיכרון, ומוודא שהחלטה ישנה של תוכנה שנסגרה לעולם לא "תודבק" בטעות לתוכנה חדשה שמשתמשת באותו פורט.

### 68. `src/Magen.Interception/RoutingPolicyAdapter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 29 שורות (`923` בתים) | **שכבה ארכיטקטונית:** Routing Policy Adapter (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `RoutingPolicyAdapter` (`IRoutingPolicy`), `Decide`.
  - **עקרונות אבטחה וביצועים:** מתאם דק המחבר בין `TrustClassifier` לבין `TrafficRouter.RouteWithTrust` לשמירת הפרדת שכבות נקייה.
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד נדרשים ב-Stage 2.
- **הסבר בעברית פשוטה:**
  קובץ חיבור קטן שמעביר את החלטת האמון על התוכנה אל מנוע הניתוב, כדי להחליט בצורה מסודרת מה לעשות עם כל חיבור רשת.

### 69. `src/Magen.Interception/SocketContextCapture.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 276 שורות (`9,946` בתים) | **שכבה ארכיטקטונית:** WinDivert Socket-Layer PID Listener (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `SocketContextCapture` (`IDisposable`), `Start`, `Stop`, `HandleEvent`, רישום אירועי `CONNECT`/`BIND`/`CLOSE` משכבת `WINDIVERT_LAYER_SOCKET` והשלמת `TrustDecision` אסינכרונית ב-ThreadPool.
  - **עקרונות אבטחה וביצועים:** משייך מיידית כל פתיחת סוקט ל-PID מבלי לעכב חבילות רשת, ומעדכן את החלטת האמון ברקע.
  - **סטטוס Stage 2 QA Hardening:** ללא עריכה ישירה בקובץ; הגנת מרוץ `UpdateDecision` וגיבוי UDP Wildcard יושמו בצורה מרכזית ב-`ProcessCorrelationTable.cs` ו-`WinDivertBoundary.cs` (`INT-13`, `INT-14`).
- **הסבר בעברית פשוטה:**
  קובץ זה מאזין ברקע לפתיחה ולסגירה של חיבורי רשת ב-Windows, רושם מיד איזו תוכנה פתחה כל חיבור, ומפעיל בדיקת אמון ברקע בלי לעכב את הגלישה.

### 70. `src/Magen.Interception/TrafficRouter.Trust.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 53 שורות (`2,300` בתים) | **שכבה ארכיטקטונית:** Trust-Aware Traffic Routing Extension (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `TrafficRouter.RouteWithTrust`, `MapFlowTrust`.
  - **עקרונות אבטחה וביצועים:** מרחיב את מנוע הניתוב הבסיסי לשילוב החלטות `SelfPid`, `PolicyBlocked` ו-`TrustedSystem` (מעקף MITM לתהליכי מערכת מאומתים בלבד).
  - **תיקוני Stage 2 QA Hardening (`INT-11`, `INT-19`):** נאכף `RouteAction.RedirectToMitm` עבור תהליכי Headless (שורת פקודה/סקריפטים) ב-HTTP/HTTPS שאין להם `TrustedSystem + BypassDeepInspection` (סוגר עקיפת MITM לכלי CLI); ותוקנה `MapFlowTrust` לשמר את סיווג `TrafficTrust.TrustedSystem` גם בזרימות שאינן MITM.
- **הסבר בעברית פשוטה:**
  קובץ זה משלב את רמת האמון של התוכנה בתוך החלטת הניתוב. הוא מבטיח שרק תוכנות מערכת מאומתות באמת יכולות לעקוף את הסינון, ושכלי שורת פקודה לא מורשים לא יוכלו לעקוף את הפרוקסי.

### 71. `src/Magen.Interception/TrafficRouter.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 280 שורות (`10,109` בתים) | **שכבה ארכיטקטונית:** Pure Outbound Routing Matrix & Reverse-NAT Table (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `TrafficRouter.Route` (Self-PID, חסימת QUIC, הפניית DNS/DoT ל-Sinkhole, הפניית HTTP/HTTPS ל-MITM) ו-`ReverseNatTable` (טבלת LRU ב-$O(1)$ לשחזור היעד המקורי בפרוקסי).
  - **סטטוס Stage 2 QA Hardening:** ללא שינויי קוד ישירים בקובץ (עקיפת Headless נחסמה ב-`TrafficRouter.Trust.cs` במסגרת `INT-11`).
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "שוטר התנועה" של הרשת: הוא קובע לאן כל חבילה יוצאת תישלח (חסימת QUIC, בדיקת DNS או העברה לפרוקסי), ומחזיק טבלה מהירה שזוכרת מאיזה אתר מקורי הגיע כל חיבור כדי להחזיר תשובות למקום הנכון.

### 72. `src/Magen.Interception/TrustClassifier.cs`
- **תיעוד טכני רשמי (Technical Specification):**
  - **גודל:** 322 שורות (`12,826` בתים) | **שכבה ארכיטקטונית:** Layer L0 Process Trust Evaluator (`Magen.Interception`).
  - **מחלקות ושיטות מפתח:** `TrustClassifier`, `Classify`, `Evaluate`, `IsPinnedBrowser`, `PinnedBrowserExecutables`, `MatchesRule`, מטמון RAM לפי `(PID, StartTime)` בקיבולת תחומה, ואינטגרציה עם `PersistentSignedProcessTrustLedger`.
  - **עקרונות אבטחה וביצועים:** מבצע הערכת אמון דו-שלבית (`PolicyBlocked` תחילה, ואז כללי אמון חיוביים), ונועל דפדפנים כ-`UntrustedWeb` (סינון מלא תמיד).
  - **תיקוני Stage 2 QA Hardening (`INT-04`, `INT-06`, `INT-07`, `INT-08`, `INT-13`):** הועבר שלב 1 (`PolicyBlocked`) אל **לפני** שליפת `_processLedger.TryLookup` (כך שמדיניות חסימה תמיד גוברת על ספר האמון); הורחבה `PinnedBrowserExecutables` (`arc.exe`, `tor.exe`, `waterfox.exe`, `librewolf.exe`) ונוספה בדיקת `FileVersionInfo.OriginalFilename` ב-`IsPinnedBrowser` לחסימת עקיפה על ידי שינוי שם קובץ הדפדפן; חוברה `TryGetProcessIdentityWindows` האטומית ב-Windows; הועבר `PathPrefix` ל-`ProcessAuthenticator.IsPathUnderPrefix`; והוגבל `_evictionQueue` לתקרת `2 * TrustCacheCapacity` למניעת דליפת זיכרון.
- **הסבר בעברית פשוטה:**
  קובץ זה הוא "השופט" שמחליט על רמת האמון של כל תוכנה במחשב: אילו תוכנות חסומות לגמרי, אילו דפדפנים חייבים תמיד לעבור סינון מלא (גם אם מישהו שינה להם את שם הקובץ), ואילו רכיבי Windows חתומים ורשמיים יכולים לפעול ישירות.

---

## סיכום בקרת שלמות (Coverage Verification)
- **סך קבצים מתועדים במסמך זה:** **72 מתוך 72** (`Magen.Inspect`: 21, `Magen.AI`: 11, `Magen.AI.Worker`: 23, `Magen.Interception`: 17).
- **סך קבצים שהוקשחו ב-Stage 2 ותועדו במדויק:** **35 קבצים** (`Magen.Inspect`: 13, `Magen.AI`: 8, `Magen.AI.Worker`: 5, `Magen.Interception`: 9).
- **עמידה בכלל הברזל לתיעוד:** כל קובץ כולל תיעוד טכני רשמי מלא (נתיב, גודל, שכבה, מחלקות/שיטות, אבטחה ותיקוני Stage 2) לצד הסבר ידידותי וברור בעברית פשוטה.
