# 1. Module/Project Name

Magen Pipeline Module

## 2. Objective

The central orchestrator that bridges the transparent proxy with analytical layers (HIL heuristics and AI inference engines) to determine if HTML content is safe, malicious, or needs surgical modification.

## 3. Architecture Overview

A linear pipeline executed by `PipelineManager`. It invokes distinct `IFilteringStage` implementations in priority order. After each stage, it consults the `StatisticalDecisionEngine` to see if a deterministic verdict allows for an "Early Exit" (saving CPU time).

### HIL Stage — 4-Channel Architecture

The HIL (Heuristic Intermediate Layer) stage is internally organised as a channel-based system with a uniform `IHilChannel` interface:

```
HTML → DomParser → DomNode Tree
                      │
         ┌────────────┼────────────┬────────────┐
         ▼            ▼            ▼            ▼
    Text Channel  Link Channel  Image Channel  Video Channel
    (AC + NBC)    (Bloom + DB)  (pHash + Skin) (SAD + Skin)
         │            │            │            │
         └────────────┴────────────┴────────────┘
                      │
                 HilAggregator
                      │
                  StageResult → DecisionEngine
```

**Channels:**

| Channel | Interface | Heuristics | DOM Elements |
|---------|-----------|------------|-------------|
| Text | `TextAnalyzer : IHilChannel` | Aho-Corasick, Naive Bayes | `p, span, div, h1-h6, li, td, a` (text) |
| Link | `LinkAnalyzer : IHilChannel` | Bloom filter, DB lookup | `a` (href), naked URLs, `iframe/embed/object` (src) |
| Image | `ImageAnalyzer : IHilChannel` | pHash blacklist, Skin density | `img, picture, canvas, svg`, CSS `background-image` |
| Video | `VideoAnalyzer : IHilChannel` | Frame SAD/entropy, Temporal skin | `video, source` |

**Extension point:** Implement `IHilChannel` and register via DI — `HilStage` discovers all channels automatically.

**Shared utilities:**

- `DomCollector` — centralised DOM-tree walking (replaces scattered `Collect*` methods)
- `PixelUtilities` — shared BT.601 greyscale conversion
- `ChannelAnalysisResult` — unified result type for all channels

## 4. Data/Execution Flow

1. Proxy triggers `PipelineManager.ProcessHtmlPayloadAsync` with raw HTML and a `FilteringContextObject` (FCO).
2. TtlCacheManager checks if the SHA256 content hash was previously analyzed.
3. If no cache hit, Bayesian `ScoringContext` is initialized.
4. Stages (DNS reputation → HIL → AI) run sequentially.
5. **HIL Stage internally:**
   a. `DomParser` converts HTML → `DomNode` tree (with geometry, semantics, embed flags, background-image URLs).
   b. Each `IHilChannel` runs its heuristics and returns a `ChannelAnalysisResult`.
   c. `HilAggregator` merges all channel results: multiplicative page LR + Global Safety Score dampening.
6. After each stage, `StatisticalDecisionEngine.ApplyStageResult` updates the Log-Odds score.
7. `EvaluateDecision` determines if a blocking or allowing threshold was decisively crossed.
8. If yes, Early Exit occurs. If no, continues to next stage.
9. If all stages finish without Early Exit, `FinalizeVerdict` forces a decision (Allow, Block, Surgical).
10. Output is a `UnifiedVerdictDataModel` (UVDM) containing directives and node IDs for removal.

## 5. Key Components

- `PipelineManager.cs`: Main orchestrator handling cache and execution loops.
- `StatisticalDecisionEngine.cs`: Mathematical brain applying Bayesian Log-Odds and threshold evaluations.
- `HilStage.cs`: HIL orchestrator — discovers `IHilChannel` implementations via DI.
- `IHilChannel.cs`: Uniform interface for all analysis channels.
- `DomParser.cs`: HIL component using AngleSharp to tokenize HTML into `DomNode` structures.
- `DomCollector.cs`: Centralised DOM-tree walking utilities for all channels.
- `PixelUtilities.cs`: Shared pixel-processing utilities (greyscale conversion).
- `HilAggregator.cs`: Multi-channel evidence merger with Global Safety Score.
- `UnifiedVerdictDataModel.cs`: Standardized output model.
- `FilteringContextObject.cs`: Request metadata container.

## 6. Dependencies

- **External:** `AngleSharp` for robust, spec-compliant HTML parsing without browser overhead.
- **Internal:** Relies on data driven by `ProxyManager` and configurations from `FilteringThresholds`.

## 7. Security Posture

- **Fail-Open Safety:** Unlike network handling, if the pipeline throws an unhandled exception during content analysis, it allows the original content through to prevent catastrophic Denial-of-Service for legitimate browsing.
- **Surgical Defense:** The streaming rewriter only targets attributes with specific `data-magen-id`s, reducing collateral damage.

## 8. Known Limitations/Edge Cases

- Damping Factor math assumes evidence from different stages is partially correlated. Tuning this in `FilteringThresholds` is required.
- Image and Video channels return neutral until pixel/frame sourcing is wired via the proxy integration layer.
- `<canvas>` elements cannot be heuristically analysed from HTML alone — they are flagged for AI stage escalation.
- Depth limit of 256 in `DomParser` mitigates StackOverflow from maliciously nested HTML.

## 9. Configuration/Environment

- `HilConfiguration` centralises all tuning parameters for text (AC/NBC), image (skin/pHash), link (Bloom), and video (SAD/entropy) channels.
- `FilteringThresholds` dictate `PageBlockThreshold` and `PageAllowThreshold`. Headless processes have stricter block thresholds than UI browser processes.
- Memory caching retains "Allow" verdicts for 60 minutes and "Block" for 24 hours.

## 10. Testing/Verification

- `Bayesian Tests`: Validate that multiple low-risk indicators correctly map to an Allow, while a single decisive malware signature triggers an immediate block.
- `Channel Tests`: Verify each `IHilChannel` returns correct `ChannelAnalysisResult` for known inputs.
- `DomCollector Tests`: Verify each `Collect*` method returns exactly the expected node types.
- `Aggregator Tests`: Verify multi-channel merge, safety score dampening, and decisive evidence handling.
