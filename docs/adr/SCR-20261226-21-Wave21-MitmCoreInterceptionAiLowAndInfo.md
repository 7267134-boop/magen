# SCR-20261226-21 — Wave 21: MITM, Core, Interception, Shared, AI & Worker (`LOW-01..22`, `INFO-01..06`)

- **Status:** Accepted & Implemented (28/28 items closed)
- **Date:** 2026-12-26
- **Branch:** `ci/wave12-v3-and-sla-gates`

## Summary
Remediated all 22 LOW and 6 INFO findings across `Magen.Inspect/MitmProxy`, `Magen.Core`, `Magen.Interception`, `Magen.Shared`, `Magen.AI`, and `Magen.AI.Worker`:

- **Agent A (`LOW-01..04`, `INFO-01`):**
  - Removed dead `_cssInjector`/`_dualScoring`/`_textRouter` fields in `MitmProxyCore` while keeping ABI-compatible constructor parameters.
  - Added `Http11.ShouldCloseForClientRequest` so `HTTP/1.0` clients without explicit `Connection: keep-alive` receive `Connection: close`.
  - Added `ObjectDisposedException.ThrowIf` in `MitmProxyCore.Start()`, clean `_cts` reset in `Stop()`, and passed `_videoExtractorOptions` into `VideoStreamExtractor`.
  - Blocked IPv6 transition prefixes (`::/96`, `2002::/16`, `64:ff9b::/96`) in `IsDisallowedUpstreamAddress` and skipped the start line in `TryGetContentEncoding`.
  - Tightened TLS record/handshake bounds in `SniExtractor.HasEchExtension` and added AI fallback when `_pixelHeuristics` is null.
- **Agent B (`LOW-05..11`, `INFO-02`):**
  - Switched `SystemResourceGovernor` CPU delta timing to monotonic `Stopwatch.GetTimestamp()` / `GetElapsedTime()`.
  - Hardened `LoopbackConfigApi.TryReadRequestAsync` (`NumberStyles.None` + `InvariantCulture`, strict remaining `MaxHeaderBytes` read cap, required `Content-Length` on `PUT`/`POST`).
  - Hashed unlock tokens with SHA-256 and verified with `CryptographicOperations.FixedTimeEquals`.
  - Added truncated IPC reply check (`total < respLen`) in `Program.PrepareUpgradeAsync`.
  - Preserved valid persisted domains in `HydratePersistedConfig` via lenient per-entry filtering.
  - Removed dead `unprotect`/`applyAcl` params from `UninstallVerifier.Verify`, fixed `PULONG` P/Invoke type (`out uint`) in `ServiceSecurity.cs`, removed dead unkeyed `OfflineChallengeResponseVerifier` DI registrations, reused a persistent `StreamWriter` in `MagenFileLoggerProvider`, and unified password whitespace handling (`TrimEnd('\r', '\n')`).
- **Agent C (`LOW-12..15`, `INFO-03`):**
  - Walked IPv6 extension headers (bounded, fail-closed on non-first fragment) in `PacketView` and added UDP `0x0000 -> 0xFFFF` handling to `UpdateChecksum`.
  - Made `TrafficRouter.Route` fail-closed for unverified headless HTTP/HTTPS (`RedirectToMitm`) and `PolicyDrop` for DoT/DoQ port `853`.
  - Fixed Windows Defender path in `artifacts/trust-policy.json` (`Windows Defender\Platform\`) and clarified port `8080` vs blocked `8443` docs.
  - Added dynamic buffer expansion in `ProcessAuthenticator.TryQueryFullProcessImageNameWindows`, wired `classifyHeadless` in DI, tracked `_ownsSocketCapture` in `WinDivertBoundary`, and added a 30s periodic flush timer to `PersistentSignedProcessTrustLedger`.
- **Agent D (`LOW-16..22`, `INFO-04..06`):**
  - Aligned `IngestionOptions.DictionaryPath` (`models/dictionary_v2.mdic`), `Constants.SkinSatMin/Max` (`0.14..0.68`), and validated `ringName` in `MmfRingBufferChannel`.
  - Scoped `SandboxLauncher` ACL on `workerDir` to non-recursive and wrapped `WindowsIdentity.GetCurrent()` in `using` inside `MmfRingBufferChannel`.
  - Validated `RingBufferChannel` ctor bounds, synchronized `ScanEngineBase` state transitions, and fixed `SandboxRestartPolicy` off-by-one (`>= 5` lockdown + enqueue recovery attempt).
  - Protected `OnnxVisionScorer` ctor against native leaks and respected `bmp.RowBytes` stride across pixel scans.
  - Checked MediaFoundation `HRESULT` returns and exited both `hvcC` loops on truncation.
  - Kept `WorkerLoop` on its dedicated `LongRunning` OS thread, walked intermediate directories for `ReparsePoint`, gated standalone EventWaitHandle fallback behind opt-in env var, propagated `DecodeFailed` and `ClassBitmask`.
  - Added BMP/TIFF/AVIF detection to `HasEncodedImageMagic`, switched slot wait to `WaitSingleAsync`, enforced `RequireSignature=true` for `TrustedSystem` rules in `TrustPolicyLoader`, updated `Magen.AI.Worker.csproj` & `Constants.cs` comments, removed duplicate XML summary in `VisionScorers.cs`, and aligned `WordPieceTokenizer` fallback token IDs to DictaBERT order.

## Verification
- Regression suites: `tests/Magen.Tests/Wave21/Wave21_AgentA..D_*.cs`.
- Local isolated dry-run build: `dotnet build .\src\Magen.sln -c Release -p:Platform=x64 -p:TreatWarningsAsErrors=true --no-restore --disable-build-servers /nodeReuse:false` (`0 Warning(s), 0 Error(s)`).
- Full test execution deferred strictly to GitHub Actions (Iron Host-Safety).
