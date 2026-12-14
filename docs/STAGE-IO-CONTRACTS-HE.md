# חוזי קלט/פלט בין שלבי הפייפליין (`L0 -> L4 AI`) — Magen v3.7.3 (`SCR-20261214-17`)

## 1. זרימת קלט/פלט מקצה לקצה
1. **L0 Interception (`WFP` / `WinDivert` / `SniExtractor`):** מקבל פאקטים / ClientHello -> פולט `SniResult` (כולל `HasEchExtension`) ומנתב ל-MITM או חסימה.
2. **L0.5 UnifiedFastAccessGate:** מקבל `(host, pathAndQuery, activeIntensity, policyEpoch)` -> בודק `VerdictCache` / `ShardedDiskVerdictStore` / `UrlPrefixRuleStore` / `SiteReputationStore` -> פולט `FastGateDecision` (עם שימור `DualUseRequireDeepInspect`).
3. **L1 DomainVerdictEngine + DnsHeuristicAnalyzer:** מקבל `host` -> בודק `DynamicListStore`, `BinaryFuseFilter` 793K, `CategorizedDomainIndex`, היוריסטיקות DGA/IDN/IP/DoH -> פולט `DomainVerdictResult` כולל `SoftPrior`.
4. **L2 Text & DOM (`DomTreeSurgicalFilter` + `TextScoringEngine` + `DualScoringEngine`):** מקבל זרם HTML/JSON/Text -> מפענח, מנרמל, מסנן DOM כירורגית, מפיק `TextAnalysisResult` ו-`DualScoringVerdict` -> מכריע Early-Allow / Early-Block או דוגם `<= 8,192 B` UTF-8 (Head+Tail) ל-L4 Text AI.
5. **L3 Media (`PixelHeuristicsEngine` + `ImagePhashChannel` + `VideoStreamExtractor` + `FastVideoFrameScanner`):** מקבל תמונה/וידאו -> בודק pHash (`PHash` namespace), מפענח, מחשב עור/טקסטורה/אריחים/דדופליקציית פריימים -> מכריע Early-Allow / Early-Block או מעביר ל-L4 Vision AI (`CodecTag`: `VP9=3, AV1=4`).
6. **L4 AI (`MmfRingBufferChannel` + `MultimodalRouter` + `PipelinePriorFusion`):** ממזג Log-Odds באופן עקבי (כולל סנכרון `fusedLogOdds` אחרי Anti-Laundering), אוכף מונוטוניות של 7 דרגות הצניעות (`ResolveTier`), ומחזיר `UnifiedVerdict` שמוזן חזרה (Write-Back) ל-L0.5/L1.
