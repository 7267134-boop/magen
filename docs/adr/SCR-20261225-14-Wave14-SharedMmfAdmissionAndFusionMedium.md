# SCR-20261225-14 — Wave 14: `Magen.Shared`, `MmfRingBufferChannel`, `AdmissionControl`, `MultimodalRouter` & `PipelinePriorFusion` MEDIUM Remediation (`MED-40..MED-53`)

- **Date:** 2026-12-25
- **Branch:** `ci/wave12-v3-and-sla-gates`
- **Previous Green Baseline:** Wave 13 + `MED-24` (`fa70b66d2bb876b2285c102892ac6ed971969a60`) — **11/11 GitHub Actions workflows GREEN** (after single transient Shard 02 flake rerun on `51781556279`).
- **Scope:** 14 MEDIUM findings (`MED-40`–`MED-53`) across `Magen.AI`, `Magen.Shared`, and `Magen.Inspect`.

## Summary of Fixes (What / How / Why)

### Agent A — MMF IPC & Sandbox Launcher
- **`MED-40` (`src/Magen.AI/MmfRingBufferChannel.cs`)**: Propagate `OperationCanceledException` when `ct.IsCancellationRequested` (both pre-flight, inside `WaitAnyAsync`, and between slices) instead of returning `null` so graceful shutdown is never misreported as `FailClosedError`.
- **`MED-41` (`src/Magen.AI/MmfRingBufferChannel.cs`)**: Track `slotConsumed`; on timeout/cancellation roll back unclaimed `Filled` slots atomically (`Filled -> Empty`) and clear `_slotSubmittedTicks[slot]` before releasing ownership, preventing 8 consecutive timeouts from wedging the ring for 5 seconds.
- **`MED-42` (`src/Magen.AI/MmfRingBufferChannel.cs`)**: Clear v2 response fields on publish, read `OffStatusCode`, `OffCalibratedLogOddsDelta`, `OffPredictedClassBitmask`, and `OffMaxSeverityScore` in `ReadResult` (exposed via `LastReadV2Metadata`), fail-closed with severity `8` (`Constants.VerdictSeverityFailClosed`) on non-`Ok` status, non-finite floats, out-of-range severity, or contradictory `Allow + FailClosedError`.
- **`MED-51` (`src/Magen.AI/SandboxLauncher.cs`)**: Guard `_disposed` under `_jobLock`, set `lpCurrentDirectory` explicitly via `ResolveWorkerWorkingDirectory` (never inheriting `System32`), terminate `pi.hProcess` fail-closed if `TryAssignWorkerToJobObject` fails, and verify `GetExitCodeProcess` + `GetProcessTimes` creation time via `VerifyProcessIdentity` against PID recycling.

### Agent B — Admission Control & Multimodal Routing
- **`MED-45` (`src/Magen.Shared/UnifiedPolicySnapshot.cs`, `src/Magen.AI/AdmissionControl.cs`)**: Added defaulted `PageBlockThresholdHeadless` to `AiEscalationPolicy` (derived via `Math.Max(0.40, Math.Round(profile.PageBlockThreshold - 0.15, 3))`), wired it in `AdmissionControl.Decide`, and added `AdmissionDecision.FailClosed` returning `prob: 1.0` and severity `8` on non-finite probabilities or thresholds.
- **`MED-50` (`src/Magen.AI/MultimodalRouter.cs`)**: Routed `Modality.Image` and `Modality.Video` through `_channel.InferImageAsync(...)` on custom `IAiInferenceChannel` wrappers instead of passing dummy `"image://payload/..."` strings to `InferAsync`.

### Agent C — Calibration Curve, Thresholds, Concurrency & Validation
- **`MED-43` (`src/Magen.Shared/HalachicModestyProfile.cs`, `src/Magen.Inspect/PixelHeuristicsEngine.cs`)**: Aligned `CreateFallbackWithReason` and `ModestyCalibrationTable.CreateAnalyticalDefault` to the canonical v2 curve (`ComputeCanonicalVisionThreshold0To1 * 100`, `88.0..10.5`) with strictly decreasing `grayCutoff = blockCutoff * 0.58`.
- **`MED-44` (`src/Magen.Shared/HalachicModestyProfile.cs`)**: Preserved `ObjectBlockThreshold` on the `IntensityProfile` `0.80..0.68` scale in `BuildFromDocument` instead of overwriting it with `OnnxBlockProbabilityThreshold` (`0.88..0.105`).
- **`MED-46` (`src/Magen.Shared/Constants.cs`)**: Lowered `Constants.PageAllowThresholdHeadless` from `0.15` to `0.08` (strictly stricter than GUI `0.10`, matching `IntensityProfile.FromIntensity(0)`).
- **`MED-52` (`src/Magen.Shared/UnifiedPolicySnapshot.cs`)**: Released `lock (_updateLock)` before invoking `PolicyChanged` subscribers in `UnifiedPolicyCoordinator.UpdateIntensity` to prevent re-entrant and lock-inversion deadlocks.
- **`MED-53` (`src/Magen.Shared/HalachicModestyProfile.cs`, `src/Magen.Shared/PipelinePriorFusion.cs`)**: Enforced the Mehadrin `0.12` ceiling using `Tier == HalachicTier.MehadrinAbsolute` (covering `[89.5, 90.0)`), preserved loaded `videoSampleFps` during fractional `Resolve(...)` interpolation, and added duplicate-tier, tier-range, `perClassMaxProb`, curve-bound, and `videoSampleFps` (`[0.05, 60.0]`) validation in `BuildFromDocument`.

### Agent D — DNS Policy Precedence, Vision Vector Fusion & Pipeline Runner
- **`MED-47` (`src/Magen.Shared/DnsCategory.cs`)**: Evaluated `HardBlockMask`, all tiered block flags, and `DualUseRequireDeepInspect` before `ProtectedAllowMask`, downgraded mixed `ProtectedAllowMask | AnyBlockOrGrayMask` below block intensity to `Unclear`, and enforced `WhitelistOnlyMode` on `IlCommerceServices | GlobalClean`.
- **`MED-48` (`src/Magen.Shared/PipelinePriorFusion.cs`, `src/Magen.Shared/HalachicModestyProfile.cs`)**: Added canonical 7-tier `GetPerClassMaxProb`, rejected probabilities outside `[0, 1]` fail-closed, broke exact ties toward the higher (more severe) class index, and enforced `perClassMaxProb` for blocked classes.
- **`MED-49` (`src/Magen.Shared/Pipeline.Runner.cs`)**: Evaluated `Risk.ObjectScores >= ctx.Thresholds.ObjectBlock` (and non-finite object scores) before `TerminalAllow`, emitting `UnifiedVerdict.CreateSurgical` while preserving full-connection `BorderlinePolicy.Block` on unresolved AI escalations.

## Tests Added / Updated
- Added `tests/Magen.Tests/Wave14/Wave14_AgentA_MmfV2RecoveryAndSandboxTests.cs`
- Added `tests/Magen.Tests/Wave14/Wave14_AgentB_AdmissionAndRouterTests.cs`
- Added `tests/Magen.Tests/Wave14/Wave14_AgentC_PolicyCurveAndDeadlockTests.cs`
- Added `tests/Magen.Tests/Wave14/Wave14_AgentD_DnsPolicyFusionAndRunnerTests.cs`
- Updated stale pre-Wave-14 assertions in `tests/Magen.Tests/AuditRemediationTests.PartB.cs` (`MED-41`) and `tests/Magen.Tests/Wave2BRegressionTests.cs` (`MED-50`).
