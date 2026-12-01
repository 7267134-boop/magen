# מדריך 07 — מנוע ניקוד הטקסט האוניברסלי (`TextScoringEngine`), Aho-Corasick ומילון `MDIC v2` החתום

> **גרסה:** Magen 3.2 Unified Production | **פרויקט מקור:** `src/Magen.Inspect/` & `models/dictionary_v2.mdic` | **פורמט:** `MDIC v2` (381 מונחים, SHA256-CTR + Ed25519)

---

## 1. מה (What) — שדרוג מנוע הטקסט מדור 2.1 אל Magen 3.2

בגרסת `Magen 2.1`, סינון הטקסט התבסס על התאמת מחרוזות בסיסית בעברית/אנגלית ומילון JSON גלוי שהגיע לעיתים ריק (`[]`, כשל `[R14-P0-01]`). ב-**Magen 3.2 Unified**, הוחלפה השכבה במנוע רב-לשוני חסין-ערפול (`Obfuscation-Resistant`) ובפורמט מילון בינארי חתום קריפטוגרפית (**`MDIC v2`**):

1. **צינור נרמול אוניברסלי (Universal Normalization Pipeline):**
   - **פענוח HTML Entities תחילה** (`&amp;`, `&#x05D0;`, `&#1488;`) לפני כל ניתוח טקסט — מונע עקיפה ע"י קידוד אותיות עבריות/לטיניות כישויות HTML.
   - **פירוק Unicode NFKD** והסרת ניקוד, טעמים, תווי Zero-Width (`U+200B..U+200F`, `U+FEFF`) וסימני כיווניות מלאכותיים.
   - **קיפול הומוגליפים קיריליים ויווניים (`Homoglyph Folding`):** ממפה אותיות דומות ויזואלית (כגון `а` קירילית -> `a` לטינית, `ο` יוונית -> `o`) ומתעד **`HasL2ObfuscationWarning = true`** (המזכה בקנס `+1.10` ב-Log-Odds!).
   - **מסלול מהיר ל-ASCII (`SearchValues<char>`):** כאשר הבלוק הוא ASCII נקי ללא ישויות וללא תווים חריגים, מדלג על הקצאות Unicode כבדות ורץ במהירות SIMD.
2. **אוטומט `AhoCorasickMatcher.cs` עם חומרה מדורגת `0..3`:** סריקה חד-מעברית ב-`O(n + m)` על פני כל המילון בו-זמנית, תוך הבחנה בין מונחי היתר (`Severity = 0` — תורה/רפואה/מדע) לבין מונחי סיכון (`Severity = 1..3`).
3. **מילון בינארי מוסווה וחתום `MDIC v2` (`BinaryDictionary.cs`):** מונע חשיפת מילים גסות בטקסט גלוי (Notepad) באמצעות הצפנת זרם `SHA256-CTR`, ומונע חבלה באמצעות חתימת **RFC 8032 Ed25519** המאומתת מול מפתח ציבורי מוצמד (`Pinned Public Key`).

---

## 2. איך (How) — תרשים זרימת הניקוד הטקסטואלי ב-L2

```text
  [Raw HTML Text / Page Title / URL Path / Alt Text]
                        |
                        v
  [1. HTML Entity Decoder]  (&#x05D0; -> א, &nbsp; -> ' ')
                        |
                        v
  [2. Fast-Path Check (SearchValues<char>)]
     |-- Pure Clean ASCII? --> Lowercase + Collapse Spaces (Zero-Alloc Span)
     |-- Non-ASCII / Mixed? -> Unicode NFKD + Strip Niqqud/Zero-Width
                               + Cyrillic/Greek Homoglyph Folding
                               + Set HasL2ObfuscationWarning if confusables found!
                        |
                        v
  [3. AhoCorasickMatcher (Loaded from Verified MDIC v2 — 381 Terms)]
     +--> Severity 0 (121 Allowlist Terms: Torah/Medical/Academic) -> L2PositiveContextScore
     +--> Severity 1 ( 27 Mild Terms)        -> Soft Risk Signal
     +--> Severity 2 ( 89 Moderate Terms)    -> Medium Risk Signal (Boundary-Checked)
     +--> Severity 3 (144 Severe Explicit)   -> High Risk / Immediate Block Signal
                        |
                        v
  [4. DualScoringEngine + StageSignalContext]
     - Feeds L2TextRisk, L2PositiveContextScore (capped at -1.60 Log-Odds),
       and HasL2ObfuscationWarning (+1.10 Log-Odds, disables positive dampening!)
     - Gray-Band Text -> Escalated to L4 DictaBERT via InferenceJob.TextSample
```

---

## 3. מפרט המבנה הבינארי המדויק של `MDIC v2` (`BinaryDictionary.cs`)

קובץ הייצור **`models/dictionary_v2.mdic`** (`5,890` בתים, `SHA-256: 1e906206bfe1b372a0bb6a8f3bb9f4ca4a1ae0d1f4fc23c768c432dd33b5c532`) בנוי לפי פריסת הבתים הבאה (Little-Endian):

### 3.1 כותרת הקובץ (`HeaderSizeV2 = 16` בתים)

| היסט (Bytes) | גודל | טיפוס | שם שדה | ערך / משמעות בקוד `BinaryDictionary.cs` |
| :---: | :---: | :--- | :--- | :--- |
| `0..3` | `4 B` | `int32` | `MagicValue` | `('M'<<24)\|('D'<<16)\|('I'<<8)\|'C'` (`0x4D444943`) |
| `4..5` | `2 B` | `uint16` | `Version` | `2` (`VersionV2 = 2`; תאימות לאחור ל-`v1` בעלת כותרת `12 B`) |
| `6..7` | `2 B` | `uint16` | `Flags` | `0x0001` (`FlagObfuscated` — SHA256-CTR) \| `0x0002` (`FlagSignedEd25519`) |
| `8..11` | `4 B` | `int32` | `EntryCount` | מספר הרשומות (`381` בגרסה 3.2; חסום ב-`MaxTermCountCap = 2,000,000`) |
| `12..15` | `4 B` | `int32` | `PayloadByteLen` | אורך גוף הרשומות המוסווה בבתים (לפני חתימת ה-Trailer) |

### 3.2 גוף הרשומות המוסווה (`ObfuscatedPayload` — `SHA256-CTR`)
- זרם המיסוך מיוצר באמצעות בלוקי `SHA256(ObfDomainTag || counter_LE)` כאשר `ObfDomainTag = "MAGEN-MDIC-V2-OBF"`.
- לאחר הסרת המיסוך לתוך באפר מושאל מ-`ArrayPool<byte>.Shared`, כל רשומה מורכבת מ:

| שדה ברשומה | גודל | תיאור |
| :--- | :---: | :--- |
| `ByteLen` | `2 B` (`ushort`) | אורך המונח ב-UTF-8 (חסום ב-`MaxPatternByteCap = 256`) |
| `SeverityTier` | `1 B` (`byte`) | `0` = Allowlist (תורה/רפואה), `1` = קל, `2` = בינוני, `3` = חמור/מפורש |
| `ScriptAndFlags` | `1 B` (`byte`) | ביטים `0..2`: `Script` (עברית/אנגלית/אוניברסלי), ביט `4` (`0x10`): `WholeWordOnly`, ביט `5` (`0x20`): `PrefixAllowed` (אותיות יחס בעברית: ב/כ/ל/מ/ו/ה/ש) |
| `Utf8Pattern` | `ByteLen B` | המונח המנורמל בקידוד UTF-8 |

### 3.3 חתימת ה-Trailer הקריפטוגרפית (`64 B` בסוף הקובץ)
- **אלגוריתם:** RFC 8032 **Ed25519** (באמצעות קידומת DER SPKI של 12 בתים `30 2A 30 05 06 03 2B 65 70 03 21 00` ללא שום תלות NuGet חיצונית!).
- **טווח חתימה:** מחושבת על `[Header (16 B) || ObfuscatedPayload (PayloadByteLen B)]`.
- **מפתח ציבורי מוצמד (`DefaultDictionaryPublicKey32`):** `kVTPe7YOqjh/lACbCeefvIO2PztYN+2cEvPDSoh5kss=` (תואם ל-`models/magen-dict-signing.pub` שהופק ע"י `tools/compile_dictionary.py`).
- **מדיניות Fail-Closed:** אם החתימה חסרה או שגויה ב-Release, טעינת המילון נכשלת באופן מפורש והמערכת נכנסת למצב הגנה מחמיר — לעולם אינה רצה עם מילון ריק בשקט!

---

## 4. התפלגות 381 המונחים במילון הייצור (`dictionary_v2.manifest.json`)

| רמת חומרה (`SeverityTier`) | כמות מונחים ב-3.2 | ייעוד ומנגנון התאמה |
| :---: | :---: | :--- |
| **`0` (`0_safe_allowlist`)** | **121** | מונחי תורה, גמרא, הלכה, רפואה ואנטומיה לימודית — מזינים `L2PositiveContextScore` (מונעים False Positives בבעיית Scunthorpe) |
| **`1` (`1_mild`)** | **27** | מונחים גבוליים/מרומזים — תורמים ניקוד רך בלבד, מפעילים הסלמה רק בהצטברות או בדרגות 5–7 |
| **`2` (`2_moderate`)** | **89** | מונחי צניעות בינוניים — נבדקים עם דגל `WholeWordOnly` / `PrefixAllowed` (עברית) |
| **`3` (`3_severe_explicit`)** | **144** | מונחים פוגעניים מפורשים — דוחפים מיד ל-`FastExitBlock` ב-`PipelinePriorFusion` |

---

## 5. תמיכה מורפולוגית בעברית (`PrefixAllowed = 0x20`) ובעיית Scunthorpe

1. **אותיות שימוש בעברית (מש"ה וכל"ב):** בעברית, מונח פוגעני או תורני מופיע לרוב עם תחילית (`ה-`, `ב-`, `ל-`, `מ-`, `כ-`, `ו-`, `ש-`). דגל `PrefixAllowed (0x20)` ב-`DictionaryEntry` מאפשר ל-`AhoCorasickMatcher.cs` להכיר תחילית מש"ה וכל"ב חוקית מבלי להתאים תת-מחרוזת אקראית באמצע מילה תמימה (כגון התאמת רצף אותיות אנגלי בתוך שם עיר לגיטימי — בעיית Scunthorpe).
2. **אינטגרציה עם `DualScoringEngine.cs` ו-DictaBERT:**
   - כאשר `TextScoringEngine` מזהה מקרה מובהק (נקי לחלוטין או חמור מפורש), הבקשה מסיימת ב-`< 0.5 ms` ב-L2.
   - כאשר התוצאה נופלת בתחום האפור (`EscalateGrayBand`), `InspectionPipelineOrchestrator.cs` אורז עד `8,192 B` של גוף הטקסט המנוקה לתוך `InferenceJob.TextSample` (מבלי לדרוס את `Url`) ומעביר ל-**DictaBERT INT8** (`Magen.AI.Worker`) להבנת הקשר סמנטי מלא.

---

## 6. למה (Why) — הידור, בדיקת נתיבי DI ואריזה במתקינים

- **הידור מבוקר:** המילון מהודר מ-`artifacts/dictionary-he-en.json` באמצעות `tools/compile_dictionary.py`, המייצר את `models/dictionary_v2.mdic`, `dictionary_v2.mdic.sha256`, `dictionary_v2.manifest.json` ו-`magen-dict-signing.pub`.
- **סנכרון DI ומתקינים (`[R14-P0-02]`):** ב-`Magen.Inspect/DependencyInjection.cs` וב-`installer/appsettings.prod.json`, נתיב המילון מצביע אחיד ל-`models/dictionary_v2.mdic` (המחליף את הנתיבים המיושנים `bundles/dictionary.dat` ו-`dictionaries/flagged.dat`), ושני המתקינים (`Magen.wxs` ו-`MagenSetup.iss`) אורזים את הקובץ ואת המפתח הציבורי שלו ל-`publish-staging`.


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`src/Magen.Inspect/BinaryDictionary.cs`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```csharp
        string[] terms,
        DictionaryEntry[] entries,
        string[] allowlistTerms,
        Dictionary<string, int> severityByTerm,
        int formatVersion,
        bool signatureVerified)
    {
        _terms = terms;
        _entries = entries;
        _allowlistTerms = allowlistTerms;
        _severityByTerm = severityByTerm;
        FormatVersion = formatVersion;
        SignatureVerified = signatureVerified;
    }

    public static BinaryDictionary Open(string path, byte[]? publicKey32 = null, bool requireSignatureForV2 = false)
    {
        var fi = new FileInfo(path);
        if (!fi.Exists)
            throw new FileNotFoundException("Binary dictionary file not found.", path);
        if (fi.Length < HeaderSizeV2)
            throw new InvalidDataException("Dictionary file is truncated (smaller than header).");

        // Peek magic & version from first 8 bytes
        byte[] headerPeek = new byte[8];
        using (var peekFs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (peekFs.Read(headerPeek, 0, 8) != 8)
                throw new InvalidDataException("Dictionary header is truncated.");
        }

        int magic = BinaryPrimitives.ReadInt32LittleEndian(headerPeek.AsSpan(0, 4));
        if (magic != MagicValue)
            throw new InvalidDataException("Bad dictionary magic.");

        ushort versionLo = BinaryPrimitives.ReadUInt16LittleEndian(headerPeek.AsSpan(4, 2));
        int versionInt = BinaryPrimitives.ReadInt32LittleEndian(headerPeek.AsSpan(4, 4));

        if (versionLo == VersionV2)
        {
            byte[]? resolvedKey = publicKey32 ?? TryLoadSidecarPublicKey(path) ?? DefaultDictionaryPublicKey32;
            return OpenV2(path, resolvedKey, requireSignatureForV2);
        }

        if (versionInt == SupportedVersion)
        {
            return OpenV1(path, fi.Length);
        }
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| מילה אסורה מקודדת כ-HTML Entities (`&#x05D0;...`) | שלב 1: פענוח HTML Entities לפני נרמול וניקוד | פענוח מלא וזיהוי מדויק ב-`AhoCorasickMatcher` |
| שימוש באותיות קיריליות/יווניות או תווי Zero-Width | קיפול הומוגליפים + הסרת `U+200B..U+200F` | זיהוי המילה + הדלקת `HasL2ObfuscationWarning` (`+1.10` Log-Odds וביטול ריכוך) |
| מאמר תורני/רפואי עם מונחי היתר (`Severity = 0`) | 121 מונחי Allowlist במילון `MDIC v2` | חיזוק `L2PositiveContextScore` (חסום ב-`-1.60`) למניעת False Positives |
| חבלה בקובץ `models/dictionary_v2.mdic` | אימות חתימת 64 B Ed25519 מול `DefaultDictionaryPublicKey32` | דחיית הקובץ הפגום במצב Fail-Closed (לעולם לא מילון ריק שקט) |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
