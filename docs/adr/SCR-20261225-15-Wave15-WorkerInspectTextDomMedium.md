# SCR-20261225-15 — Wave 15: `Magen.AI.Worker` & `Magen.Inspect` MEDIUM Remediation (`MED-54..MED-60, MED-83..MED-88`)

- **Date:** 2026-12-26
- **Branch:** `ci/wave12-v3-and-sla-gates`
- **Previous Green Baseline:** Wave 14 (`3d32d808c4da84a01ddbbb93b047e0ba7e5f6832`) — **11/11 GitHub Actions workflows GREEN** (after single `windows-2025` rerun on `51783639525`).
- **Scope:** 13 MEDIUM findings (`MED-54..MED-60`, `MED-83..MED-88`) across `Magen.AI.Worker`, `Magen.Inspect`, and `Magen.Shared`.

## Summary of Fixes (What / How / Why)

### Agent A — Worker Thresholds, Tokenizer & Integrity
- **`MED-54` (`src/Magen.AI.Worker/Program.cs`, `src/Magen.AI.Worker/WorkerLoop.cs`)**: Added threshold-aware `IPayloadScorer.Score(string, float)` implemented by `OnnxTextScorer` so thresholds above `0.5` work dynamically; preserved Vision `ActionDirective.Allow` (e.g., `SevereOnlyOnTiles`) inside `ScoreMultimodalRegion` and `RunInference`.
- **`MED-55` (`src/Magen.AI.Worker/WordPieceTokenizer.cs`, `src/Magen.AI.Worker/Program.cs`)**: Switched `CleanAndNormalizeText` to `NormalizationForm.FormKC`, updated `EncodeToIds` punctuation splitting to `Rune`-aware decoding, and migrated `RunTransformerInference` to pooled `EncodeToIds`.
- **`MED-58` (`src/Magen.AI.Worker/ModelIntegrity.cs`)**: Replaced unbounded `File.ReadLines` in `VerifySha256Sidecar` with `TryReadBoundedSmallFile` (4 KB cap) to prevent OOM.

### Agent B — Vision, YOLO, JPEG Decoder & Manifests
- **`MED-56` (`src/Magen.AI.Worker/VisionScorers.cs`)**: Added dark-background re-compositing on semi-transparent ROI tiles, strong color-cast fallback (`IsStrongColorCastRgb`), and unified `ShouldRunCrowdTiling`.
- **`MED-57` (`src/Magen.AI.Worker/MagenV34YoloAndMediaEngine.cs`)**: Serialized session init/run/`Dispose()` under `_yoloLock`, published `_lazyYoloSession` via `Volatile.Write` after caching metadata, enforced `ModelIntegrity.TryLoadVerifiedModel` on path constructor, and returned `float.NaN` fail-closed on non-finite YOLO confidences (`ExtractMaxPersonConfidence`).
- **`MED-59` (`src/Magen.AI.Worker/MagenV35CanonicalMediaDecoder.cs`)**: Replaced brittle JPEG marker parsing with `TryReadNextJpegSegment` (handling `0xFF` fill, standalone `0x00, 0x01, RST0..7, SOI`, `segLen < 2`, and all ITU-T T.81 SOF markers) and added `long` overflow/bounds checks in `ApplyExifOrientationRgb` and `ConvertCmykToSrgb`.
- **`MED-60` (`reassemble_model.ps1`, `Magen.AI.Worker.csproj`, `MagenOptions.cs`, `src/Magen.Core/appsettings.json`, `models-manifest.json`)**: Deleted corrupt reassembled file on SHA-256 mismatch, checked 64-byte `.sig` sidecar, excluded `reassemble_model.ps1` from worker output, added 6 missing strongly-typed properties to `MagenOptions.cs`, aligned `SlotCount = 16` and asset paths across `MagenOptions` and `src/Magen.Core/appsettings.json`, updated `models-manifest.json` with `magen-vision-v7.0-ultra-int8-fast.onnx`, `yolo11n_person1c_roi_320_int8.onnx`, and updated `modesty-calibration-0-100.json`, and **re-signed `models-manifest.json` with the verified Release Ed25519 key** (`A73E3401...`, key securely zero-wiped and deleted afterward).

### Agent C — Video Bridge, Text Scoring & Script Routing
- **`MED-83` (`src/Magen.Inspect/DependencyInjection.cs`, `src/Magen.Inspect/MagenInspectV3Bridge.cs`)**: Stopped resolving transient `IDisposable` `MagenInspectV3Bridge` from Root `IServiceProvider` in `videoBridgeFactory`, and ref-counted `_activeCalls` before disposing `_scanGate`.
- **`MED-84` (`src/Magen.Inspect/MagenInspectV3Bridge.cs`)**: Hardened `ComputeFrameTimestampMs` with `double` clamping before `long` cast to eliminate wrap-around on malicious MP4 `mvhd` headers.
- **`MED-85` (`src/Magen.Inspect/TextScoringEngine.cs`)**: Removed document-wide `textHasLatin` so pure Russian words (`рот`, `пот`, `кот`) in HTML pages are never folded to English ASCII.
- **`MED-86` (`src/Magen.Inspect/TextScoringEngine.cs`)**: Preserved `\u202D` (LRO) forward LTR order (reversing only `\u202E`/`\u2067`/`\u202B`), enhanced `BuildDepunctuatedSpan` for mixed/repeated/2-char delimiters + complete Depunct+Leet chain (`maxRepeatKeep: 2`, `1->l`), added semicolon-less numeric & Latin accented named HTML entities, and generalized `Cf`/`Mn` stripping.
- **`MED-87` (`src/Magen.Inspect/ScriptRouting.cs`, `src/Magen.Inspect/DependencyInjection.cs`)**: Skipped `<script>`/`<style>`/`<!--` in `ScriptDetector.Detect` up to 64 KB / 512 visible letters, enforced exact 30% secondary ratio (`second * 10 >= bestCount * 3`), added & registered `ArabicScriptAnalyzer`, `CyrillicScriptAnalyzer`, and `GreekScriptAnalyzer`, and added 2/3-word phrase matching in `LatinScriptAnalyzer` and `HebrewScriptAnalyzer`.

### Agent D — DOM Filter
- **`MED-88` (`src/Magen.Inspect/DomTreeSurgicalFilter.cs`)**: Handled comments/`<style>`/nested SPA `<script>` inside `AppendStrippedAndDecodedBlock`, kept quote-aware `>` handling, skipped JSON object keys while extracting short single-word SPA JSON values in `ExtractSpaJsonStrings`, and skipped fingerprinting media-only blocks. Tightened `EnsureCapacity` growth above 512K chars to `+25%`.

## Tests Added / Updated
- Added `tests/Magen.Tests/Wave15/Wave15_AgentA_WorkerTokenizerAndIntegrityTests.cs`, `tests/Magen.Tests/Wave15/Wave15_AgentB_VisionYoloJpegAndManifestTests.cs`, `tests/Magen.Tests/Wave15/Wave15_AgentC_BridgeTextAndScriptRoutingTests.cs`, and `tests/Magen.Tests/Wave15/Wave15_AgentD_DomSpaAndQuotedAttrTests.cs`.
- Updated `tests/Magen.Tests/Wave43/Wave43_01_TextBiDiAndOnFloodHardeningTests.cs` (`MED-86` LRO LTR) and `tests/Magen.Tests/MegaSuites/Suite_Algo04_TextDom/TextDom_MultilingualAndUnicode_Tests.cs` (`MED-87` 30% mixed ratio).
- Post-CI follow-up (`MED-86`): split `BuildDepunctuatedSpan` into primary (`allowMixedSpaceAndPunct: false`) and secondary (`true`) passes inside `ScanObfuscatedVariants` (via `ScanChainedLeetVariant`) so leading space word boundaries (`"a d.a.m.n"`, `"a p.o-r_n"`) are preserved while mixed space+punctuation runs (`"p o.r n"`) still collapse.
