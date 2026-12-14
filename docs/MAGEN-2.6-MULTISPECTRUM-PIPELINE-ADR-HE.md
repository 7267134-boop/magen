> **[HISTORICAL / SUPERSEDED BY Magen v3.7.3]** מסמך זה נשמר לארכיון היסטורי (כלל Zero-Deletion). לתיעוד העדכני של `v3.7.3` עיין ב-`docs/system_design.md`, `docs/ALGORITHMIC-LAYER-SPEC-HE.md`, `docs/DB-CACHE-EVICTION-SPEC-HE.md` ו-`docs/STAGE-IO-CONTRACTS-HE.md`.

# מגן 2.6.1 — מסמך החלטות ארכיטקטורה (ADR): Pipeline רב-צבעי (5 רצועות), גג רוויה מדעי 0–4 GB ומנוע UI משודרג

> **המשך בגרסה 2.6.2 Hardened:** לחידושי אבטחה, שחזור RSA-2048 (`MAGEN-R1`), הצפנת `MGD2`/`MGC2`, `RuntimeUpdatePolicyGate`, דוח ביקורת ה-QA/איפכא מסתברא וקטלוג הקבצים המלא (חלקים 1–3) ראו [`MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md`](MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md) ו-[`README.md`](../README.md).

**גרסה:** Magen 2.6.1 (מורחב ומאומת ב-Magen 2.6.2 Hardened · `.NET 10.0` / `C# 14` / `Release x64`)  
**תאריך:** 29 בנובמבר 2026  
**כלל ברזל לתיעוד:** מתעד במלואו מה בוצע (What), איך זה עובד (How), ולמה נבחרה הדרך הזו (Why) כולל תוצאות סימולציית Monte-Carlo על 100,000 בקשות ואינטגרציית Zipf אמפירית להוכחת גג ה-4 GB.

---

## 1. מה בוצע (What)
- **Pipeline רב-צבעי דו-כיווני (`src/Magen.Shared/MultiSpectrumPipeline.cs`):** הוגדרו 5 רצועות סיכון (`RiskSpectrumBand`: `GreenClean`, `TealLowRisk`, `AmberSuspicious`, `OrangeHighSuspicion`, `RedConfirmedBlock`), תקציב חשדנות אדפטיבי (`AdaptiveStageBudget`), עקבות ראיות (`StageEvidenceContribution`), ומעטפת צינור דו-כיוונית (`PipelineEvidenceEnvelope`).
- **תיקון סקאלת Prior:** תוקן חוסר ההתאמה בין `[0, 1]` לבין `[-1, +1]` באמצעות `ProbabilityToSignedPrior(p) = (p - 0.5) * 2.0` למניעת פירוש שגוי של `0.50` ניטרלי כ-`+0.50` מסוכן.
- **תיקון גג הדיסק המדעי (`Constants.cs`, `LoopbackConfigApi.cs`, `Wave25EncryptedAiCacheTests.cs`):** בוטל הרף השרירותי של `20 GB` והוחלף בטווח המוכח מתמטית: **`0 MB` (RAM-Only) עד `4 GB` (Hard Cap)**, עם ברירת מחדל מומלצת של **`1 GB`** (`VerdictStoreDefaultMaxDiskBytes = 1 GiB`, `VerdictStoreMaxDiskBytesCap = 4 GiB`, `VerdictStoreMaxVirtualShards = 64`).
- **שכתוב מנוע השליטה למשתמש (`ui/index.html`):** שדרוג מלא מגרסה `v2.1` ל-**Magen 2.6.1/2.6.2** (דו-לשוני עברית/אנגלית, סליידר 0–4 GB עם מד Hit-Rate וצריכת RAM בזמן אמת, תצוגת 5 רצועות, בקרי Fail-Closed / AES-GCM / Blind-Index, רשימות היתר/חסימה, וב-2.6.2 גם פאנל סיסמה/שחזור RSA-2048 ובקרת עדכונים/Zero-Outbound).
- **סימולטור כיול מונטה-קרלו (`tools/calibrate_multispectrum_pipeline.py`):** סקריפט כיול והוכחה מדעית המאמת את נוסחאות ה-Log-Odds של 5 הרצועות ואת רווית ה-4 GB על פני 100,000 בקשות.

## 2. איך זה עובד (How)
### א. זרימת 5 הרצועות הדו-כיוונית
כל שלב מעלה או מוריד את ה-Log-Odds המצטבר (`ApplyStageEvidence`) ומעדכן בזמן אמת את רצועת הצבע ואת ספי השלבים הבאים:
- **GreenClean (`P <= 0.16`):** יציאה מהירה Allow, מדלג על L3/L4.
- **TealLowRisk (`0.16 < P <= 0.34`):** מאשר טקסט ללא L4 Text AI, אך **שומר על סריקת מדיה/תמונות ב-L3** למניעת החמצת תמונה בעייתית בדף טקסט נקי (אינווריאנט 100% Risky Recall).
- **AmberSuspicious (`0.34 < P < 0.62`):** סינון DOM/אובייקטים כירורגי (`BlurNode`/`RemoveNode`) והחמרת סף הפיקסלים ב-`-12%`.
- **OrangeHighSuspicion (`0.62 <= P < 0.82`):** החמרת ספי L2/L3 ב-`-25%`, הגדלת דגימת פריימי וידאו ב-`+50%`, והסלמה ל-L4 ONNX AI יחד עם ה-Log-Odds המצטבר.
- **RedConfirmedBlock (`P >= 0.82`):** חסימה מיידית ב-0 ms AI כאשר שלב מוקדם ושלב המשך מצליבים חשד.

### ב. חישוב צפיפות רשומה וגג רוויה של 4 GB
כל עמוד SSD מוצפן ב-`ShardedDiskVerdictStore` גודלו `4,096 B` ומכיל `126` תאים בני `32 B` בעומס `75%` + תקורת MIH של `25%`:
- **עלות אמיתית לרשומה חיה:** `4096 / 126 / 0.75 × 1.25 = 54.18 B/item` → **`19.82 מיליון רשומות חיות בכל 1 GiB`**.
- **אינטגרציית Zipf($\alpha=0.80$) עם חיתוך TTL/Churn ($\lambda=4.5\text{M}$, תקרה תיאורטית 84.0%):**
  - `0 MB`: `0.13M` (RAM) | `26.50%` Hit-Rate | `12.0 MB` RAM
  - `256 MB`: `4.95M` | `80.02%` | `5.53 MB` RAM filter
  - **`1 GB` (ברירת מחדל מומלצת):** `19.82M` | **`83.94%`** (`+0.82%`) | `22.11 MB` RAM filter
  - `2 GB` (משפחה/כבד): `39.64M` | `84.00%` (`+0.06%`) | `44.23 MB` RAM filter
  - **`4 GB` (גג קשיח — קיר הרוויה):** `79.27M` | **`84.00%`** (`+0.00%`) | `88.45 MB` RAM filter
  - `8 GB – 20 GB`: **`+0.00%` שיפור ב-Hit-Rate**, תוך בזבוז של `176.9–442.3 MB` RAM לפילטרי Cuckoo ו-W-TinyLFU.

## 3. למה (Why — ביסוס אמפירי ותוצאות סימולציה)
1. **סימולציית Monte-Carlo (100,000 בקשות, `tools/calibrate_multispectrum_pipeline.py`):**
   - Pipeline בינארי ישן: `45.45%` הסלמה ל-L4 AI ו-`30.420 ms/req`.
   - מגן 2.6 רב-צבעי: **`100.00%` Recall** (`0 FN`), **`0.000%` FPR** (`0 FP`), **`0.61%` L4 AI** (פי 74 פחות קריאות), **`0.654 ms/req`** (פי 46.5 מהיר יותר).
2. **מקורות אמפיריים לביסוס גג ה-4 GB:**
   - נפח גלישה יומי בדסקטופ (~20.1 אתרים/יום, 3.95 עמודים/ביקור, 66–80 בקשות/עמוד): [arXiv:2404.17095v2](https://arxiv.org/html/2404.17095v2), [Search Engine Journal](https://www.searchenginejournal.com/research-trillions-of-site-visits-uncover-seo-insights/399852/), [HTTP Archive Web Almanac 2024](https://almanac.httparchive.org/en/2024/page-weight), [2025](https://almanac.httparchive.org/en/2025/page-weight).
   - התפלגות Zipf ($\alpha \in [0.64, 0.83]$) ותקרת Cacheability/TTL/Link-Rot (~16% לא ניתנים לשמירה, 20% דפים נעלמים תוך שנתיים): [Breslau et al., IEEE INFOCOM 1999](https://pages.cs.wisc.edu/~cao/papers/zipf-implications.html), [HTTP Archive Caching](https://almanac.httparchive.org/en/2019/caching), [Yang et al., USENIX OSDI 2020](https://www.usenix.org/conference/osdi20/presentation/yang), [Pew Research Center 2024](https://www.pewresearch.org/data-labs/2024/05/17/when-online-content-disappears/).
   - עלות RAM של אינדקס באובייקטים קטנים ו-Windows Standby List: [Kangaroo, SOSP 2021](https://www.pdl.cmu.edu/PDL-FTP/NVM/McAllister-SOSP21.pdf), [Microsoft Learn — Cache and Memory Manager](https://learn.microsoft.com/en-us/windows-server/administration/performance-tuning/subsystem/cache-memory-management/).
