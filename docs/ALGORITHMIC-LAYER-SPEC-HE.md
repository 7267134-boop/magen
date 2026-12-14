# מפרט השכבה האלגוריתמית (Pre-AI Layer — L0.5 עד L3) — Magen v3.7.3 (`SCR-20261214-17`)

## 1. מטרת-העל של השכבה האלגוריתמית
לעצור מקסימום תעבורה (בטוחה מובהקת ב-Early-Allow ומפרה מובהקת ב-Early-Block) בשלבים המהירים והזולים (ננו-שניות עד מיקרו-שניות) **לפני** זליגה למודלי ה-AI הכבדים (`DictaBERT` ו-`Vision ONNX`), תוך שמירה קשיחה על **Zero-FN** (אפס הקלה ברמת ההגנה) ו-**Low-FP** על תוכן לגיטימי (רפואה, תורה, חדשות, אקדמיה, קוד).

## 2. מה השכבה האלגוריתמית קולטת בכל שלב
- **L0.5 Caches & DBs:** עצירה מיידית ב-`<1µs` לדומיינים, URL prefixes, בלוקי DOM ו-pHash מוכרים עם סינכרון `PolicyEpoch` מלא.
- **L1 DNS Heuristics:** BinaryFuse 793K, IP-Literals & DoH bypasses, IDN Mixed-Script Homographs (כולל עברית+קירילית), Subdomain DGA & Hex/Base32 Tunneling, Dual-Use deep-inspect preservation, והגנת `ProtectedAllowMask` ב-`DnsAdaptiveLearningEngine`.
- **L2 Text & Dictionaries:** Aho-Corasick + MDIC v3 + פענוח HTML/URL `%XX`/JSON `\uXXXX`, היפוך BiDi בטוח ל-Surrogates (`RLO`/`RLI`/`RLE`), Leetspeak משולב (`@$$ho1e`, `porn0`, `8->b`), מפרידים מעורבים (`p.o-r_n`), ו-`DualScoringEngine` עם עוגני תורה/רפואה/חדשות/משפט (וחסימת keyword-stuffing).
- **L2 DOM / HTTP / SNI:** ניקוי `<style>` (`url()`, `@import`, `image-set`, `;base64`), חסימת `<meta http-equiv="refresh">`, `FindBalancedClosingTagEnd` מודע למירכאות, חסימת H2C smuggling, תקרת `ZSTD_d_windowLogMax`, וזיהוי ECH (`0xFE0D`) ב-SNI.
- **L3 Pixel Heuristics, pHash & Video:** הפרדת מרחבי `PHash`/`DHash`, PDQ Quality Gate נגד התנגשויות `0UL`, Early-Allow לאריחי צבע אחיד ומסמכי B&W דו-קוטביים, הגנות Zero-FN נגד `flatCartoon` ו-`roughTexture` בקולאז'ים, בדיקת WebP `VP8X` (ביטול 3× decode), ובווידאו: תיקון `CodecTag` ABI (`VP9=3, AV1=4`), טבעת 16 פריימי pHash לדילוג על כפילויות, Terminal Block Latch ו-Flash Pre-Gate.
