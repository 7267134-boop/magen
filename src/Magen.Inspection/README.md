# Magen.Inspection

Content analysis module — answers the question **"Is this content safe?"**

All implementation classes are `internal`. The only public entry point is:

```csharp
services.AddInspectionModule();
```

## Architecture

```
Magen.Inspection
├── DependencyInjection.cs           ← PUBLIC: registers all services
├── GlobalUsings.cs
└── Pipeline/
    ├── PipelineManager.cs           ← Orchestrator (implements IPipelineOrchestrator)
    ├── StatisticalDecisionEngine.cs  ← Bayesian log-odds engine
    ├── PipelineCache.cs             ← TTL verdict caching
    ├── Hil/                         ← Heuristic Intermediate Layer
    │   ├── HilStage.cs              ← Stage orchestrator (implements IFilteringStage)
    │   ├── DomParser.cs             ← AngleSharp → DomNode tree
    │   ├── HilAggregator.cs         ← Combines channel results
    │   ├── HilConfiguration.cs      ← Channel weights, parameters
    │   ├── DomCollector.cs          ← DOM element collection utils
    │   ├── PixelUtilities.cs        ← BT.601 integer pixel math
    │   ├── Text/                    ← Text analysis channel
    │   │   ├── TextAnalyzer.cs      ← implements IHilChannel
    │   │   ├── AhoCorasickMatcher.cs ← Multi-pattern keyword matching
    │   │   └── NaiveBayesClassifier.cs ← Probabilistic text classification
    │   ├── Link/                    ← Link analysis channel
    │   │   ├── LinkAnalyzer.cs      ← implements IHilChannel
    │   │   └── BloomFilter.cs       ← O(1) negative URL lookup
    │   ├── Vision/                  ← Image analysis channel
    │   │   ├── ImageAnalyzer.cs     ← implements IHilChannel
    │   │   ├── SkinDetector.cs      ← HSV skin-tone pixel analysis
    │   │   └── PerceptualHasher.cs  ← pHash for known-bad image matching
    │   └── Video/                   ← Video analysis channel
    │       ├── VideoAnalyzer.cs     ← implements IHilChannel
    │       └── FrameDifferencer.cs  ← Key-frame extraction
    └── Tdl/                         ← Traffic Decision Layer (enforcement)
        ├── StreamingRewriter.cs     ← PUBLIC: lexical HTML tag stripping
        ├── CssInjector.cs           ← PUBLIC: CSS/JS injection for SPA resilience
        └── ActiveImageReplacer.cs   ← Dynamic image replacement
```

## Dependencies

| Package | Purpose |
|---|---|
| `AngleSharp` | HTML DOM parsing |
| `Microsoft.Extensions.Caching.Memory` | Verdict TTL cache |
| `System.IO.Hashing` | Content hashing (XxHash) |
| **`Magen.Shared`** (project ref) | Interfaces and DTOs |

## Design

- **Stages report EVIDENCE, not DECISIONS.** The `StatisticalDecisionEngine` applies evidence and makes decisions.
- **Dual-track Bayesian scoring** using log-odds for numerical stability (page-level + object-level).
- **Three decision paths:** Decisive Factor → Certainty Threshold → End-of-Funnel.
- **`InternalsVisibleTo`** for `Magen.CoreService` and `Magen.CoreService.Tests`.
