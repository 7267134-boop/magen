# מפרט מאגרי הנתונים, הקאשים ואלגוריתמי הפינוי (DB & Cache Architecture) — Magen v3.7.3 (`SCR-20261214-17`)

## 1. מיפוי 11 המאגרים והקאשים
| רכיב | סוג | אלגוריתם פינוי / שליפה | סנכרון `PolicyEpoch` |
|---|---|---|---|
| `VerdictCache` | RAM L0.5 | Expired-First + Scan-Resistant CLOCK-LFU (`HitCount`) | מפתח כולל `Epoch` |
| `DomBlockFingerprintCache` | RAM + Disk | Single-Flight `_trimming`, Value-Matched Remove, Zero-Width Norm | Tier-scoped + `ShardedDiskVerdictStore` |
| `VisitHistoryCache` | RAM | Oversized-Record Pre-Guard + `VisitCount` Second-Chance | מפתח כולל `Epoch` |
| `DnsFeedbackCache` | RAM L1 | Batch Expired-First + `AdvancePolicyEpoch` / `Clear()` | איפוס מלא במעבר `PolicyEpoch` |
| `ShardedDiskVerdictStore` | Disk Sharded (AES-GCM) | AI-Cost-Aware Eviction + Epoch-Safe Clear | `AdvancePolicyEpoch()` מחווט |
| `PerShardCuckooFilter` | Miss-Shield | VictimStash Drain on Delete + 4GB Shard Capacity | איפוס מתואם עם השארד |
| `UrlPrefixRuleStore` | Trie + Disk | `_persistedRuleCount` Fast-Gate (0 HMAC כשאין כללים בדיסק) | חוקים מוגני Epoch |
| `SiteReputationStore` | Sliding Reputation | Host+Prefix Alignment + `LastDecayUnixSeconds` | מתואם עם `UnifiedFastAccessGate` |
| `DynamicListStore` | User Allow/Block | Parent-Domain Suffix Walk (חוסם גם תת-דומיינים) | מקדם `PolicyEpoch` |
| `RadixRuleSet` | Trie Rules | Deny-Bias (Block מנצח Allow באותה ספציפיות) | Immutable snapshot |
| `PerceptualHashIndex` | MIH 4×16-bit | PHash/DHash Namespace Isolation + PDQ Quality Gate | Epoch-aware |
