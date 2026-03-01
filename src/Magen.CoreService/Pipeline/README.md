# Pipeline Module — Coordination and Linkage (Phase 8)

## Purpose

This module implements the **Filtering Pipeline** — the central orchestrator
that bridges the transparent proxy (`ProxyManager`) with the analytical layers
(HIL heuristic sensors and AI inference engines).

## Architecture

```
ProxyManager.OnResponse (HTML payload)
        │
        ▼
  ┌─────────────────────────┐
  │  PipelineManager        │  ← IPipelineOrchestrator
  │  (Orchestrator)         │
  ├─────────────────────────┤
  │ 1. Cache lookup (TTL)   │  ← ITtlCacheManager / PipelineCache
  │ 2. HIL sensor scoring   │  (placeholder — future: real HIL module)
  │ 3. Early Exit check     │  ← IDecisionEngine / BayesianDecisionEngine
  │ 4. AI inference scoring │  (placeholder — future: YOLO NMS-Free)
  │ 5. Final verdict        │
  └────────┬────────────────┘
           │ UVDM (Unified Verdict Data Model)
           ▼
  ProxyManager.EnforceVerdict
    → Allow / Block / RemoveNode / BlurNode
```

## Key Data Structures

| Structure | File | Role |
|-----------|------|------|
| **FCO** (FilteringContextObject) | `Models/FilteringContextObject.cs` | Per-request identity: PID, URL, UUID, prior probability |
| **UVDM** (UnifiedVerdictDataModel) | `Models/UnifiedVerdictDataModel.cs` | Final verdict: action, severity, target DOM nodes |

## Decision Flow

- **Bayesian Score Aggregation** — Each sensor updates the prior probability via odds-form Bayes' rule.
- **Dynamic Threshold Mapping** — The blocking threshold adapts based on context (headless vs UI process).
- **Early Exit** — If the score crosses the threshold after any stage, the pipeline short-circuits immediately.

## Caching (Storage over CPU)

`PipelineCache` uses `IMemoryCache` with TTL-based expiration:

- **Allow** verdicts are cached for **60 minutes**.
- **Block** verdicts are cached for **24 hours**.

## Fail-Open Safety

If the pipeline throws an unhandled exception, `ProxyManager` catches it and
allows the original content through. This prevents analysis bugs from becoming
a denial-of-service on the user's machine.
