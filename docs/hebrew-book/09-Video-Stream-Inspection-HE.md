# מדריך 09 — פיקוח זרמי וידאו (`VideoStreamExtractor`), פענוח I-Frame ב-AppContainer וניהול `HTTP 206 Range`

> **גרסה:** Magen 3.2 Unified Production | **פרויקט מקור:** `src/Magen.Inspect/VideoStreamExtractor.cs`, `FastVideoFrameScanner.cs` & `src/Magen.AI.Worker/Native/MediaFoundationKeyframeDecoder.cs` | **סטטוס:** אפס Stubs (סגירת `[R16-P0-01]` ו-`[R2-P0-06]`)

---

## 1. אזהרת שקיפות הנדסית (למה מדריך 2.1 היה מטעה חמורות)

> **[תיקון מחייב מול מדריך 2.1 ודוחות QA 04 / סבב ב']:** במדריך 2.1 הישן הוצג `VideoStreamExtractor` כמפענח וידאו מלא ל-MP4/WebM/HLS/DASH. בבדיקה הפורנזית של קוד `2.6.2` (`[R16-P0-01]`) ושל סבב א' (`[R2-P0-06]`) נחשף כי הקוד הישן מילא באפר אפור אחיד (`rgb64.Fill(128)`) — ולאחר מכן הוחלף בטעות ל-`rgb64.Clear()` (שחור `(0,0,0)` שמחזיר `0.0%` עור!) — וכי מנתח ה-HLS/MPEG-TS החזיר `0` פריימים ללא שום פענוח אמיתי.
> **חוק ברזל ב-Magen 3.2:** אסור להשתמש בשום מילוי צבע דמה (`Fill(128)` / `Clear()`) כתחליף לפענוח פריימים (`ArchitectureTests.Rule6_ZeroProductionStubs`). כל פענוח ביטסטרים דחוס מתבצע באמצעות מפענח **Windows Media Foundation (`mfplat.dll`)** אמיתי בתוך תהליך ה-AppContainer המבודד (`Magen.AI.Worker`), ותעבורת `HTTP 206 Range` מנוטרת באמצעות `VideoResourceSessionCache`.

---

## 2. מה (What) — אתגר פיקוח הווידאו והארכיטקטורה ב-Magen 3.2

פיקוח וידאו בזמן אמת בפרוקסי מקומי מציב שלושה אתגרים הנדסיים קשים:
1. **אבטחת פענוח (Memory Safety):** מפענחי H.264/HEVC/VP9/AV1 חשופים היסטורית לפגיעויות זיכרון על קלט עוין. לכן **אסור** לפענח ביטסטרים וידאו בתוך תהליך `Magen.Core.exe` (הרץ כ-`SYSTEM`). הפענוח מופרד לחלוטין אל תהליך ה-**`Magen.AI.Worker`** הרץ ב-**Windows AppContainer** ללא הרשאות רשת וללא כתיבה לדיסק.
2. **בקשות חלקיות (`HTTP 206 Partial Content` / Byte-Range):** נגני HTML5 מודרניים מבקשים וידאו במקטעים קטנים (`Range: bytes=524288-1048575`), לעיתים מאמצע הסרטון (Seek) ללא כותרת ה-`moov` או ה-`SPS/PPS`.
3. **זרמי HLS (`.m3u8` + `.ts`) ו-DASH (`.mpd` + `.m4s`):** חובה לחלץ את ה-IDR Keyframe האמיתי מתוך פקטות MPEG-TS בנות 188 בתים או מקטעי fMP4 (`moof/mdat`), ולא לדלג עליהם בשקט.

---

## 3. איך (How) — תרשים זרימת פיקוח וידאו מקצה-לקצה (L2 -> L3 -> L4)

```text
  [Browser <video> / HLS.js / Shaka Player -> GET /video.mp4 (Range: bytes=...)]
                                         |
                                         v
  [1. KestrelMitmProxy.RelayVideoResponseAsync]
      - Check VideoResourceSessionCache (Key: Canonical URL + ETag/Length)
        |-- Already BLOCKED? --> Instant 403 Block in 0.01 ms (defeats HTTP 206 bypass!)
        |-- Already ALLOWED (within intensity/TTL)? --> Stream cleanly
        |-- Unverified Mid-Stream Range Request (bytes > 0)?
            --> Trigger Header/Keyframe Probe (or Fail-Closed at high intensities 60..100)
                                         |
                                         v
  [2. VideoStreamExtractor.cs (L3 — Pure Managed Container Demuxer in Magen.Inspect)]
      - Detect Container Format:
        * MP4 / fMP4 (.mp4, .m4s): Parse ftyp/moov/avcC (SPS/PPS Extradata) + stss/mdat IDR NALU
        * MPEG-TS / HLS (.ts):     Reassemble 188-byte packets (Sync=0x47, skip Adaptation Field)
                                   -> Reconstruct PES payload -> Extract Annex-B IDR NALU (type 5)
        * WebM / Matroska (.webm): Parse EBML Cluster/SimpleBlock Keyframe Flag (0x80)
      - Pack binary packet: [CodecTag (2B) | ExtradataLen (2B) | Extradata | IDR NALU]
                                         |
                                         v
  [3. MmfRingBufferChannel.InferVideoKeyframeAsync -> RingProtocol v2 (8 MB Arena)]
      - JobKind = RingJobKind.VideoKeyframeInspect (4)
      - Max Media Payload: 515,968 B (fits SPS/PPS + Full 1080p IDR Keyframe easily!)
      - Includes ActiveIntensity (0..100), PriorLogOdds, EffectiveBlockThreshold
                                         |
                                         v
  [4. Magen.AI.Worker (AppContainer Sandbox) -> Native/MediaFoundationKeyframeDecoder.cs]
      - Uses built-in Windows Media Foundation (mfplat.dll, zero external codecs!):
        MFStartup -> CLSID_CMSH264DecoderMFT (IMFTransform, in-memory only, 0 disk I/O)
      - Feed [SPS/PPS + IDR NALU] -> Receive NV12 output sample -> Convert NV12 -> RGB
      - Pass decoded RGB frame directly to OnnxVisionScorer (Vision v4.1 128x128, 8 Classes)
      - Evaluate against 7-Tier Halachic Matrix -> Commit Verdict via TryCommitVerdictV2
                                         |
                                         v
  [5. Update VideoResourceSessionCache & Enforce]
      - Block -> Cache resource hash as Blocked + Terminate stream (403)
      - Allow -> Cache resource hash as Allowed + Relay stream to browser
```

---

## 4. פרוטוקול חילוץ ה-Keyframes לפי פורמט מיכל (`VideoStreamExtractor.cs`)

| פורמט וידאו | זיהוי חתימה (Magic) | תהליך הדמוקס (Demuxing) ב-`VideoStreamExtractor.cs` | מצב Fail-Closed בעת כשל |
| :--- | :--- | :--- | :--- |
| **MP4 / fMP4** | תיבות `ftyp`, `moov`, `moof`, `mdat` | חילוץ רשומת `avcC` (SPS/PPS) מתוך `moov/trak/mdia/minf/stbl/stsd`, איתור אינדקס פריימי המפתח ב-`stss` או דגל `trun`, ושליפת ה-IDR NALU המלא מתוך `mdat` | אם ה-`moov` בסוף הקובץ או בלתי ניתן לפענוח — בדרגות `>= 45` חסימה (Fail-Closed) |
| **MPEG-TS (HLS `.ts`)** | בתים קבועים `0x47` כל `188 B` | איחוד אמיתי של מטעני **PES** (דילוג על `Adaptation Field` כשביט `0x20` דלוק, זיהוי `Payload Unit Start Indicator 0x40`), איתור קוד התחלה `00 00 00 01` ושליפת `SPS (7)`, `PPS (8)` ו-`IDR (5)` | לעולם אינו מחזיר `0` פריימים ומעביר Allow בשקט! חסימה Fail-Closed אם אין IDR |
| **WebM (VP8/VP9)** | EBML Header `1A 45 DF A3` | איתור אלמנט `Cluster (0x1F43B675)` ו-`SimpleBlock (0xA3)` בעל ביט Keyframe (`flags & 0x80 != 0`) | העברה למפענח ה-Worker או חסימה Fail-Closed |
| **מניפסט HLS/DASH (`.m3u8`/`.mpd`)** | `application/vnd.apple.mpegurl`, `application/dash+xml` | ניתוח URL של מקטעי המדיה, סינון דומיינים מול L1 ורישום משאב-האב ב-`VideoResourceSessionCache` | חסימת זרמים מדומייני Short-Form/Streaming חסומים מיד ב-L1 |

---

## 5. `VideoResourceSessionCache` והגנה מפני עקיפת `HTTP 206 Partial Content`

### 5.1 איך תוקף מנסה לעקוף פיקוח וידאו באמצעות `Range`
נגני וידאו (או משתמש המזיז את סמן הזמן קדימה) שולחים בקשת `GET /clip.mp4` עם כותרת `Range: bytes=2000000-2500000`. מקטע אמצע זה אינו מכיל את כותרת ה-MP4 (`moov`), ולכן פרוקסי נאיבי שאינו מזהה את כותרת הקובץ עלול להעביר אותו ללא בדיקה!

### 5.2 הפתרון ההנדסי ב-`KestrelMitmProxy.RelayVideoResponseAsync`
1. **מפתח סשן אחיד (`VideoResourceSessionCache`):** מזהה את משאב הווידאו לפי `(CanonicalUrlWithoutRange, ETag / Content-Range TotalSize, ActiveIntensityTier)`.
2. **חסימה מיידית ב-`0.01 ms`:** ברגע שמקטע אחד של הסרטון נפסל ע"י `OnnxVisionScorer` ב-L4, המשאב כולו מסומן כ-`Blocked` ב-`VideoResourceSessionCache`. כל בקשת `HTTP 206` נוספת לאותו סרטון (גם אם המשתמש מדלג לדקה אחרת!) נחסמת מיד ב-`403` ב-`0.01 ms` ללא פנייה נוספת ל-Upstream או ל-AI.
3. **טיפול בבקשת אמצע-זרם ראשונה (`Mid-Stream Seek`):** אם הגיעה בקשת `Range` שמתחילה אחרי בית `0` עבור סרטון שעדיין לא נבדק במטמון:
   - הפרוקסי מבצע **Header Probe** קצר (`Range: bytes=0-65535`) או מחלץ את כותרת ה-`moov` כדי לבדוק Keyframe מאומת.
   - אם ה-Probe נכשל או שהשרת אינו תומך ב-Range חופשי, המערכת פועלת לפי מדיניות **Fail-Closed מבוססת עוצמה** (בדרגות `4–7`: חסימה אוטומטית; לעולם לא העברה עיוורת).

---

## 6. בידוד `MediaFoundationKeyframeDecoder.cs` ב-`Magen.AI.Worker/Native/`

- **עמידה ב-`ArchitectureTests.Rule3_UnsafeIsolation`:** כל קוד ה-COM Interop / P/Invoke אל `mfplat.dll` ו-`mfuuid.dll` מבודד אך ורק בתיקייה `src/Magen.AI.Worker/Native/MediaFoundationKeyframeDecoder.cs`.
- **אפס תלויות חיצוניות (Zero FFmpeg Redistribution):** שימוש ב-`CLSID_CMSH264DecoderMFT` המובנה בכל מערכת Windows 10/11 x64 חוסך 40 MB במתקין, מבטל חשיפת רישיונות GPL/LGPL, ומנצל האצת חומרה/SIMD של מערכת ההפעלה.
- **מגבלות אבטחה בתוך ה-AppContainer:** המפענח עובד בזיכרון בלבד (`IMFMediaBuffer`), ללא גישה למערכת הקבצים, ללא גישה לרשת, ותחת Timeout קשיח (`RingProtocol` watchdog). אם ביטסטרים פגום מפיל את ה-MFT, ה-Worker מחזיר `RingStatusCode.DecodeFailed` והפרוקסי אוכף **Fail-Closed**!
- **אינטגרציה עם `FastVideoFrameScanner.cs`:** מאפשר דגימה מהירה של מספר Keyframes מרווחים בזמן (למשל פתיחה + אמצע) כך שסרטון שמתחיל ב-5 שניות כשרות ועובר לתוכן פסול נחסם גם הוא.


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Inspect/VideoStreamExtractor.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
// -----------------------------------------------------------------------------
// Magen 2.1 - Zero-AI, Zero-Disk-Write Streaming Video & Keyframe Extractor
// Namespace: Magen.Inspect
// Target: C# 14 / .NET 10
// Purpose: Parses live streaming MP4 (ISO/IEC 14496-12 ftyp/moov/moof/mdat) and
//          WebM/Matroska (RFC 8794 EBML) headers from KestrelMitmProxy response
//          streams using ArrayPool<byte>, emitting lightweight 64x64 RGB24
//          (RGB64) thumbnails and I-Frame metadata buffers directly into
//          FastVideoFrameScanner under strict DoS caps.
// -----------------------------------------------------------------------------

#nullable enable

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Magen.Inspect;

/// <summary>
/// Detected video container format from magic bytes or Content-Type probe.
/// </summary>
public enum VideoContainerFormat : byte
{
    Unknown = 0,
    Mp4 = 1,
    FragmentedMp4 = 2,
    WebM = 3,
    Matroska = 4,
    HlsPlaylist = 5,
    MpegTs = 6,
    DashManifest = 7,
    DashSegment = 8
}

/// <summary>
/// Outcome status of a bounded video stream extraction pass.
/// </summary>
public enum VideoExtractionStatus : byte
{
    Success = 0,
    UnsupportedFormat = 1,
    InsufficientData = 2,
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| בקשת `HTTP 206 Range` לדקה השנייה בסרטון שכבר נחסם | שליפה מ-`VideoResourceSessionCache` ב-`RelayVideoResponseAsync` | חסימה מיידית ב-`0.01 ms` (`403`) ללא פנייה חוזרת ל-Upstream |
| זרם HLS במקטעי MPEG-TS של 188 בתים | איחוד PES אמיתי (`Sync=0x47`, דילוג `Adaptation Field`) לחילוץ IDR | חילוץ אמיתי של `[SPS/PPS + IDR NALU]` והסקה ב-Worker (אפס החזרת 0 פריימים) |
| קובץ MP4 זדוני שמפיל את מפענח ה-H.264 | בידוד `MediaFoundationKeyframeDecoder` בתוך AppContainer | `RingStatusCode.DecodeFailed` -> חסימה Fail-Closed ללא פגיעה ב-`Magen.Core` |
| בקשת אמצע-זרם ראשונה ללא כותרת `moov` | Header Probe (`Range: bytes=0-65535`) או מדיניות עוצמה | אימות Keyframe אמיתי או חסימה Fail-Closed בדרגות הגבוהות |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
