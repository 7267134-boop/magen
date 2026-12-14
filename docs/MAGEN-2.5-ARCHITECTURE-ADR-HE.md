> **[HISTORICAL / SUPERSEDED BY Magen v3.7.3]** מסמך זה נשמר לארכיון היסטורי (כלל Zero-Deletion). לתיעוד העדכני של `v3.7.3` עיין ב-`docs/system_design.md`, `docs/ALGORITHMIC-LAYER-SPEC-HE.md`, `docs/DB-CACHE-EVICTION-SPEC-HE.md` ו-`docs/STAGE-IO-CONTRACTS-HE.md`.

> **⚠️ SUPERSEDED BY v2.6.1 / v2.6.2 (0–4 GB Scientific Disk Cap):**
> מסמך זה הינו תיעוד היסטורי של **Magen 2.5.0**. החל מ-**Magen 2.6.1 / 2.6.2 Hardened**, תקרת הדיסק של `0–20 GB` (וברירת מחדל `4 GB`) **הוחלפה** בגג הרוויה המדעי **`0 MB – 4 GB`** עם ברירת מחדל מומלצת של **`1 GB`** (`Constants.VerdictStoreDefaultMaxDiskBytes = 1 GiB`, `Constants.VerdictStoreMaxDiskBytesCap = 4 GiB`, `VerdictStoreMaxVirtualShards = 64`).
> לתיעוד העדכני ראו: [`MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md`](MAGEN-2.6-MULTISPECTRUM-PIPELINE-ADR-HE.md) ו-[`MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md`](MAGEN-2.6.2-QA-DEVILS-ADVOCATE-AND-HARDENING-REPORT-HE.md).

# מגן 2.5 — מסמך החלטות ארכיטקטורה (ADR) ואינטגרציית קש מוצפן דינמי (0–20 GB)

**גרסה:** Magen 2.5.0 (.NET 10.0.404 / C# 14 / Release x64)  
**תאריך:** 29 בנובמבר 2026  
**תאימות ארכיטקטונית:** 5/5 כללי `ArchitectureTests.cs` עוברים ללא שום חריג (0 תלויות חוצות, 0 מחלקות ציבוריות מחוץ ל-DI, 0 מצביעים לא-מנוהלים מחוץ ל-Native, 0 ממשקים מחוץ ל-Shared, 0 קבועים מספריים מחוץ ל-`Constants.cs`).

---

## 1. הטווח המדעי הרלוונטי להקצאת דיסק: 0 GB עד 20 GB (ומדוע >20 GB מיותר)
מחקר הנדסי מבוסס התפלגות Zipf ($\alpha=0.80$) עם חיתוך תפוגה ו-Churn של תוכן אינטרנטי (HTTP Archive 2024, OSDI 2020, Pew 2024, Kangaroo SOSP 2021) קובע:
- **`0 GB` (מושבת — RAM בלבד):** 0 קבצים ו-0 תיקיות על הדיסק; מצב פרטיות מקסימלית, ~26.5% Hit-Rate בזיכרון הנדיף בלבד.
- **`256 MB – 4 GB` (ברירת מחדל מומלצת: 4 GB):** קפיצת Hit-Rate מ-26.5% ל-**82.5%** (98% מהמקסימום התיאורטי), תוך צריכת **<12 MiB RAM** למסנן חזית וסריקת התאוששות של ~1.1 שניות ב-NVMe.
- **`8 GB – 20 GB` (תקרה קשיחה למשתמשי-על ומשפחות):** ממצה את זנב Zipf עד **84.0%** Hit-Rate (~53.7M רשומות מלאות / מאות מיליוני פסיקות קומפקטיות) ועדיין נכנס בתקציב **<64 MiB RAM** למסנני החזית (59.9 MiB).
- **`50 GB – 1 TB` (אזור לא-רלוונטי ומזיק):** תוספת Hit-Rate שולית **<0.1%** (עקב פקיעת TTL, קישורים שנעלמים ושינוי URL-ים של CDN), בעוד שמסנן ה-RAM מתנפח ל-300 MiB–3 GiB, סריקת קריסה נתקעת עד ~5 דקות ב-1 TB, ומתרחש Thrashing של Windows Standby List.

## 2. איחוד שלב הגישה המהירה (Phase 1 Unified Fast-Access Gate)
`UnifiedFastAccessGate` מאחד את **L1 Bidirectional DNS** (`DomainVerdictEngine`), **מוניטין אתרים מתגלגל** (`SiteReputationStore` — Beta-Binomial + EWMA + Graylist), **חוקי תחילית URL** (`UrlPrefixRuleStore` עם תיקון התאמת תת-דומיין) ו-**L0.5 Encrypted Sharded Cache** (`ShardedDiskVerdictStore`) לשלב כניסה יחיד המחובר ישירות ל-`InspectionPipelineOrchestrator` לפני כל הפעלת L2/L3/L4 AI, ומחזיר משוב עם `ComputeCostTier` (`L4OnnxText` / `L4OnnxVision` / `L3PixelVideo` / `L2DomText`).

## 3. הצפנת AES-256-GCM פר-דף, Blind Indexing ופינוי מודע-עלות AI
- **מבנה דף 4,096 בתים מוצפן:** `4B Prefix ('MG', v2, Flags)` + `12B Nonce (Salt||WriteSeq)` + `16B GCM Tag` + `4,064B Ciphertext (32B Header + 126 × 32B CachedVerdictEntry)` עם 24B AAD הקושר `(Version, Flags, ShardId, PageIdx, PolicyEpoch, WriteSeq)`.
- **Blind Indexing (`HMAC-SHA256-128`):** מחליף `XxHash128` לא-ממופתח כדי למנוע התקפות מילון אופליין על היסטוריית הגלישה.
- **פינוי מודע-עלות AI + תיקון `[HIGH-01]` ו-`[HIGH-02]`:** שער `W-TinyLFU` ב-RAM + `PerShardCuckooFilter` עם מחיקה O(1) + פינוי `Cost-Weighted CLOCK + Hyperbolic` המגן על פסיקות L4 ONNX (`W_cost=16.0`, אשראי `15`) מפני דריסה על-ידי L2 זול (`W_cost=2.5`).
