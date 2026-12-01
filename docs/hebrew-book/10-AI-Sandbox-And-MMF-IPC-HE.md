# מדריך 10 — ארגז החול לבינה מלאכותית (`Magen.AI.Worker`), פרוטוקול הזיכרון המשותף `RingProtocol v2` (`8 MB`) ואימות מודלים חתומים

> **גרסה:** Magen 3.2 Unified Production | **פרויקטי מקור:** `src/Magen.AI/` & `src/Magen.AI.Worker/` | **זיכרון משותף:** `8 MB` (`16 × 512 KB`, 0% קטיעה)

---

## 1. מה (What) — למה הבינה המלאכותית רצה ב-AppContainer נפרד ומדוע נולד `RingProtocol v2`

מנוע ההסקה של מגן (`ONNX Runtime` + `SkiaSharp` + `Media Foundation`) מעבד תוכן בלתי-מהימן מהאינטרנט (תמונות, טקסטים, ביטסטרים וידאו). כדי להבטיח שגם באג Zero-Day במפענח תמונה או ב-ONNX Runtime לא יוכל לפגוע במערכת ההפעלה, רץ מנוע ה-AI בתהליך נפרד לחלוטין (**`Magen.AI.Worker.exe`**) תחת **Windows AppContainer Sandbox** (אפס הרשאות רשת, אפס כתיבה לדיסק, הרשאת `RX` בלבד לתיקיית `models/` ו-`artifacts/`).

בגרסה `2.1` הישנה, ערוץ הזיכרון המשותף (`RingProtocol v1`) הקצה סלוטים זעירים של **`64 KB`** בלבד (`65,472 B` מטען). בביקורת QA 17 (`[R17-P0-02]` ו-`[R17-P0-03]`) הוכח כי `64 KB` קוטעים רוב מוחלט של תמונות ה-Web האמיתיות, וכי `MmfRingBufferChannel` שלח את שדה `Url` במקום גוף הטקסט עם סף מקובע `0.5f`.
ב-**Magen 3.2 Unified**, שודרג הערוץ במלואו ל-**`RingProtocol v2` (`8 MB` Arena)** המאפשר העברת **טקסט עמוד מלא (`8 KB`) + תמונת `RGB384` מלאה (`432 KB`) או Keyframe וידאו (`504 KB`)** ב-Zero-Copy ובאפס קטיעה.

---

## 2. איך (How) — מפרט המבנה הבינארי המדויק של `RingProtocol v2` (`src/Magen.AI/Ipc/RingProtocol.cs`)

### 2.1 מבנה הזירה הכללי (`8 MB` = `8,388,672` בתים)
- **שם הזירה (`RingName`):** `"MagenAiRingBuffer"` (עם תמיכה ב-Multi-Ring דרך אירועים פר-טבעת: `{RingName}.JobReady`, `{RingName}.ResultReady`, `{RingName}.Shutdown`, ואירוע השכמה מדויק פר-סלוט `{RingName}.Result.{slot}`).
- **חלוקת הזיכרון:** `HeaderSize (64 B)` + `DefaultSlotCount (16)` × `SlotSize (524,288 B = 512 KB)`.
- **קיבולת גוף הסלוט (`PayloadCapacity`):** `524,288 - 128 = 524,160` בתים.
  - אזור טקסט (`MaxTextPayloadBytes`): עד **`8,192 B`** UTF-8 (מכסה בנוחות 512 טוקנים של DictaBERT).
  - אזור תמונה/וידאו (`MaxMediaPayloadBytes`): עד **`515,968 B`** (מכסה במלואו `Rgb384Bytes = 384 × 384 × 3 = 442,368 B` או `[SPS/PPS + IDR NALU]`).

### 2.2 טבלת כותרת-העל הגלובלית (`Global Header — 64 B`)

| היסט (Bytes) | גודל | טיפוס | שם קבוע ב-`RingProtocol.cs` | ערך / משמעות |
| :---: | :---: | :--- | :--- | :--- |
| `0..3` | `4 B` | `int32` | `OffMagic` | `('M'<<24)\|('G'<<16)\|('N'<<8)\|'2'` (`MGN2`) |
| `4..7` | `4 B` | `int32` | `OffVersion` | `2` (`SchemaVersion = 2`) |
| `8..11` | `4 B` | `int32` | `OffSlotCount` | `16` (`DefaultSlotCount = 16`) |
| `12..15` | `4 B` | `int32` | `OffSlotSize` | `524,288` (`512 KB`) |
| `16..23` | `8 B` | `long` | `OffGeneration` | מונה דור אטומי למניעת ABA בהפעלה מחדש של Worker |
| `24..27` | `4 B` | `int32` | `OffShutdown` | דגל כיבוי מסודר (`0` = פעיל, `1` = כיבוי) |

### 2.3 טבלת כותרת הסלוט המיושרת ל-Cache Line (`SlotHeaderSize = 128 B`)

כדי למנוע **False Sharing** בין ליבת המעבד של היצרן (`Magen.Core`) לבין ליבת הצרכן (`Magen.AI.Worker`), הופרדה כותרת הסלוט לשני קווי מטמון נפרדים בני 64 בתים כ"א:

| קו מטמון | היסט (Bytes) | גודל | טיפוס | שם שדה ב-`RingProtocol.cs` | תפקיד ב-Magen 3.2 |
| :---: | :---: | :---: | :--- | :--- | :--- |
| **CL 0 (בקשה)** | `0..3` | `4 B` | `int` | `OffStatus` | `SlotStatus`: `Empty(0)`, `Filled(1)`, `Processing(2)`, `Complete(3)`, `Committing(4)` |
| **CL 0 (בקשה)** | `4..19` | `16 B` | `Guid` | `OffJobId` | מזהה בקשה ייחודי למניעת התנגשות תוצאות |
| **CL 0 (בקשה)** | `20..23` | `4 B` | `int` | `OffContentType` | `RingJobKind`: `Text(0)`, `RawImage(1)`, `Rgb384(2)`, `Multimodal(3)`, `VideoKeyframeInspect(4)` |
| **CL 0 (בקשה)** | `24..27` | `4 B` | `int` | `OffPayloadLength` | סך הבתים הפעילים בגוף הסלוט |
| **CL 0 (בקשה)** | `28..31` | `4 B` | `int` | `OffTextPayloadLength` | אורך דגימת הטקסט UTF-8 (`0..8,192 B`) |
| **CL 0 (בקשה)** | `32..35` | `4 B` | `int` | `OffMediaPayloadLength` | אורך מטען ה-RGB384 / תמונה / NALU (`0..515,968 B`) |
| **CL 0 (בקשה)** | `36..39` | `4 B` | `int` | `OffIntensity` | עוצמת הצניעות האמיתית של המשתמש (`0..100` -> גוזר `tierIndex 1..7`) |
| **CL 0 (בקשה)** | `40..43` | `4 B` | `float` | `OffPriorLogOdds` | ערך ה-Log-Odds המצטבר משכבות L1–L3 |
| **CL 0 (בקשה)** | `44..47` | `4 B` | `float` | `OffBlockThreshold` | סף החסימה הדינמי המכויל מ-`PipelinePriorFusion` |
| **CL 0 (בקשה)** | `48..49` | `2 B` | `ushort` | `OffMediaWidthOrCodec` | רוחב תמונה או מזהה Codec לווידאו |
| **CL 0 (בקשה)** | `50..51` | `2 B` | `ushort` | `OffMediaHeightOrExtra` | גובה תמונה או אורך `Extradata` (SPS/PPS) |
| **CL 0 (בקשה)** | `52..55` | `4 B` | `uint` | `OffFlags` | דגלי תכונות שמורים (`56..63` ריפוד ל-64 B) |
| **CL 1 (תגובה)** | `64..127` | `64 B` | struct | Response Header (`TryCommitVerdictV2`) | `OffResultJobTag` (אימות התאמת JobId), `RingStatusCode` (`Ok=0..ModelUnavailable=4`), `Verdict`, `Confidence`, וקטור 8 המחלקות / `DominantClassIndex` |

---

## 3. תיקון תפרי L3 <-> L4 (`MmfRingBufferChannel` + `WorkerLoop` + `VisionScorers`)

בהתאם לביקורת סבב ב' (`[R2-P0-01]` ו-`[R2-P0-03]`), ב-Magen 3.2 מתקיימים החוזים המחייבים הבאים ללא כפילויות וללא שגיאות קומפילציה:
1. **הגדרה יחידה של `FailClosedVisionScorer`:** קיימת אך ורק ב-`VisionScorers.cs` (נמחקה הכפילות מ-`WorkerLoop.cs`), ומממשת במלואה את הממשק `IVisionScorer`.
2. **תמיכה מלאה בכל 5 סוגי `RingJobKind` ב-`WorkerLoop.RunInference`:**
   - `Text (0)`: קריאת `OffTextPayloadLength` בתים של גוף הטקסט (לא `Url`!), טוקניזציה ב-`WordPieceTokenizer.cs` והסקה ב-**DictaBERT INT8**.
   - `RawImage (1)` ו-**`Rgb384 (2)`**: קריאת `OffMediaPayloadLength` והפעלה ישירה של `VisionScorers.ScoreRgb384(rgb384Span, effectiveThreshold, tierIndex)` שחוסכת פענוח שני, תוך שימוש ב-`tierIndex` (`1..7`) הנגזר מ-`OffIntensity`!
   - `Multimodal (3)`: הערכת טקסט ותמונה יחד בסלוט אחד (`MultimodalRouter.cs`).
   - `VideoKeyframeInspect (4)`: פענוח `[Extradata + IDR NALU]` באמצעות `MediaFoundationKeyframeDecoder.cs` והעברה ישירה ל-`OnnxVisionScorer`.
3. **התחייבות אטומית `NativeRingAtomics.TryCommitVerdictV2`:** כותבת את `OffResultJobTag` במחסום זיכרון מלא (`MemoryBarrier` / `Interlocked.CompareExchange`) לפני הדלקת אירוע `SlotResultEventName`, כך ש-`MmfRingBufferChannel` לעולם אינו קורא תוצאה ישנה מסלוט שמוחזר.

---

## 4. מודלי ה-ONNX ואימות חתימות קריפטוגרפיות (`ModelIntegrity.cs`)

| מודל ייצור (`models/`) | ארכיטקטורה וקלט | ביצועים ודיוק מאומתים | חתימה ואימות (`Rule10`) |
| :--- | :--- | :--- | :--- |
| **`vision_mobilenetv3_v4_1_qa_int8.onnx`** | MobileNetV3-Small INT8, קלט **`128×128` RGB**, פלט **8 מחלקות (`C0..C7`)** | `3.772 MB`, **`0.794 ms` p50**, **`98.28%` AUC**, `4.37%` FPR | `.sha256` (64 hex) + `.sig` (Ed25519 `>= 64 B`) |
| **`text_dictabert_int8.onnx`** | DictaBERT INT8 (עברית + אנגלית, `vocab.txt`, עד `512` טוקנים) | `~165 MB` (מאוחד מ-24 חלקים ב-`reassemble_model.ps1`) | `.sha256` + `.sig` (Ed25519) |

### מנגנון `ModelIntegrity.VerifyBeforeLoad` (אפס `#if DEBUG`!)
1. לפני טעינת כל מודל ל-`InferenceSession`, המערכת קוראת את קובץ ה-`.onnx` **פעם אחת בלבד למערך בתים בזיכרון** (מניעת מתקפת **TOCTOU** שבה קובץ מוחלף על הדיסק בין האימות לטעינה!).
2. מחשבת `SHA-256` על הבאפר בזיכרון ומאמתת את חתימת ה-**Ed25519** (`.sig`) מול המפתח הציבורי המוצמד (`magen-model-signing.pub`).
3. טוענת את ה-`InferenceSession` ישירות מהבאפר המאומת בזיכרון (`new InferenceSession(verifiedBytes, sessionOptions)`).
4. **אין מודלי Starter בייצור (`[R2-P0-07]`):** מודלי `text_starter.onnx` ו-`vision_starter.onnx` מורשים אך ורק תחת `tests/Magen.Tests/TestAssets/` ולעולם אינם נארזים ב-`01-Production-Final-Release`.

---

## 5. בקרת עומס (`AdmissionControl.cs`) ושיגור AppContainer (`SandboxLauncher.cs`)

- **`SandboxLauncher.cs` & `SandboxLauncherHostedService.cs`:** מפעילים את `Magen.AI.Worker.exe` עם `CreateAppContainerProfile` / `SECURITY_CAPABILITIES` (0 יכולות רשת, 0 גישה לתיקיות משתמש), מגדירים Job Object עם תקרת זיכרון קשיחה, ומפקחים על התרסקויות עם הפעלה מחדש אוטומטית (Backoff).
- **`--grant-sandbox-acls`:** מעניק ל-SID של ה-AppContainer הרשאת קריאה-והרצה (`RX`) בלבד לתיקיית הבסיס של ה-Worker, ל-`models/` ול-`artifacts/`.
- **`AdmissionControl.cs`:** מנהל תור מבוקר ל-16 הסלוטים ב-`RingProtocol v2`. אם כל 16 הסלוטים תפוסים וה-Timeout פג, הערוץ מחזיר **`Fail-Closed (Block)`** (לעולם לא מעביר תמונה לא-בדוקה כ-Allow!).


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.AI/Ipc/RingProtocol.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
    // Per-slot RESPONSE header offsets (Cache Line 1: bytes 64..127).
    public static readonly int OffScore = 64;                  // float (calibrated probability 0..1)
    public static readonly int OffCalibratedLogOddsDelta = 68; // float (single-source Bayesian delta)
    public static readonly int OffPredictedClassBitmask = 72;  // uint (8-class Vision v4.1/4.2 bitmask)
    public static readonly int OffMaxSeverityScore = 76;       // float (0..100 worst-instance severity)
    public static readonly int OffDirective = 80;              // int (ActionDirective)
    public static readonly int OffReason = 84;                 // int (ReasonCode)
    public static readonly int OffStatusCode = 88;             // int (RingStatusCode)
    public static readonly int OffCompleteTicks = 96;          // long (UTC ticks)
    public static readonly int OffResultJobTag = 104;          // long (ABA-safe JobId verification tag)
    // 112..127 reserved response padding.

    // Payload starts at offset 128:
    //   [128 .. 128 + TextPayloadLength)                       -> UTF-8 text sample
    //   [128 + TextPayloadLength .. 128 + TextLen + MediaLen)  -> Media bytes (RGB384 / Raw / Keyframe)
    public static readonly int OffPayload = 128;

    public static long TotalBytes(int slotCount) => (long)HeaderSize + (long)slotCount * SlotSize;

    /// <summary>Computes a deterministic non-zero 64-bit tag from a JobId for cross-request verification.</summary>
    public static long ComputeJobTag(Guid jobId)
    {
        Span<byte> buf = stackalloc byte[16];
        jobId.TryWriteBytes(buf);
        var lo = BinaryPrimitives.ReadInt64LittleEndian(buf[..8]);
        var hi = BinaryPrimitives.ReadInt64LittleEndian(buf[8..]);
        var tag = lo ^ hi;
        return tag == 0 ? 1L : tag;
    }

    /// <summary>Writes/validates the global header. Returns false on schema or slot-count mismatch.</summary>
    public static bool EnsureHeader(MemoryMappedViewAccessor acc, int slotCount)
    {
        Thread.MemoryBarrier();
        var magic = acc.ReadInt32(OffMagic);
        if (magic == Magic)
        {
            return acc.ReadInt32(OffVersion) == SchemaVersion
                && acc.ReadInt32(OffSlotCount) == slotCount
                && acc.ReadInt32(OffSlotSize) == SlotSize;
        }

        acc.Write(OffVersion, SchemaVersion);
        acc.Write(OffSlotCount, slotCount);
        acc.Write(OffSlotSize, SlotSize);
        acc.Write(OffGeneration, 1L);
        acc.Write(OffShutdown, 0);
        for (var i = 0; i < slotCount; i++)
            WriteStatus(acc, i, (int)SlotStatus.Empty);

        // Publish Magic last after full barrier so consumers never observe a half-initialized header.
        Thread.MemoryBarrier();
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| תמונת Web בגודל `3.5 MB` נשלחת לבדיקת AI | המרה מוקדמת ל-`RGB384` (`442,368 B` < `515,968 B`) | מעבר Zero-Copy מלא ב-`RingProtocol v2` עם 0% קטיעה (`[R2-P0-03]`) |
| סלוט מוחזר במהירות תחת עומס מקבילי (ABA Race) | בדיקת `OffResultJobTag` ו-`OffGeneration` ב-`TryCommitVerdictV2` | זיהוי מדויק של בעלות הסלוט ומניעת ערבוב פסיקות בין בקשות |
| כל 16 הסלוטים תפוסים וה-Timeout פג | `AdmissionControl.cs` | החזרת `Fail-Closed (Block)` + שחרור משאבים נקי |
| קובץ `.onnx` שונה על הדיסק לאחר התקנה | אימות Ed25519 + SHA-256 מתוך מערך בתים יחיד ב-RAM (`ModelIntegrity`) | חסימת טעינת המודל ודיווח `ModelUnavailable` -> Fail-Closed |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
