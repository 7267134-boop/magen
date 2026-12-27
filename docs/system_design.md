# Project Magen v3.7.3 — System Architecture & Verified Diagrams (`docs/system_design.md`)

> **Release:** `Magen v3.7.3` (`.NET 10.0 LTS` / `C# 14`, `Release | x64`, `TreatWarningsAsErrors=true`)  
> **Governance & ADR Index:** [`docs/adr/INDEX.md`](adr/INDEX.md) · Latest: [`SCR-20261226-23`](adr/SCR-20261226-23-wave23-final-low-info-and-release-gate.md)  
> **Note:** All 6 Mermaid diagrams below are verified directly against the v3.7.3 Wave 23 C# source tree (`12` projects, `238 + 57` test files, `11` GitHub Actions workflows, `347/347` findings closed) and satisfy `.git/hooks/pre-commit`.

---

## 1. Solution ProjectReference DAG (`src/Magen.sln` — 12 Projects)

```mermaid
flowchart TD
    Shared["Magen.Shared (net10.0) — Contracts, SharedDomainLists, Bayesian Math, 7-Tier Policy"]
    Interception["Magen.Interception (net10.0-windows) — WFP, WinDivert, PacketOps, TrustClassifier"]
    FastPath["Magen.FastPath (net10.0-windows) — IPv4/IPv6 UDP+TCP DNS, BinaryFuse, ShardedDiskStore, MIH"]
    Inspect["Magen.Inspect (net10.0-windows) — MitmProxyCore, Http11, DOM, Text, Pixel, Video"]
    AI["Magen.AI (net10.0-windows) — MmfRingBufferChannel, SandboxLauncher, Unsafe Atomics"]
    Worker["Magen.AI.Worker (win-x64, AppContainer) — WorkerLoop, ONNX v4.1/v7.0/YOLO11n/DictaBERT"]
    Core["Magen.Core (win-x64 Service) — Program, Worker, LoopbackConfigApi, Recovery, ACLs"]
    Watchdog["Magen.Watchdog (win-x64 Service) — Mutual Supervision, MagenHeartbeatPipe"]
    App["Magen.App (win-x64 WPF) — Desktop Control Studio & 7-Tier Calibration UI"]
    AdminQA["Magen.AdminQA (win-x64 WPF) — Live QA Admin Studio & Diagnostics"]
    Tests["Magen.Tests (238 active files, MTP xUnit v3, ExternAlias=aiworker)"]
    Labs["Magen.ValidationLabs (57 active files, Staged Integration Labs)"]

    Interception --> Shared
    FastPath --> Shared
    Inspect --> Shared
    AI --> Shared
    Worker --> Shared
    Worker -. "Linked Compile: RingProtocol.cs + NativeRingAtomics.cs" .-> AI

    Core --> Shared
    Core --> Interception
    Core --> FastPath
    Core --> Inspect
    Core --> AI

    Watchdog -->|"InternalsVisibleTo (MagenWatchdogService, WatchdogArbiter, ServiceSecurity)"| Core
    App -->|"Loopback HTTP (127.0.0.1:8099)"| Core
    AdminQA -->|"Loopback HTTP (127.0.0.1:8099)"| Core

    Tests --> Shared
    Tests --> Interception
    Tests --> FastPath
    Tests --> Inspect
    Tests --> AI
    Tests --> Worker
    Tests --> Core
    Tests --> Watchdog
    Tests --> App
    Labs --> Shared
    Labs --> FastPath
    Labs --> Inspect
    Labs --> AI
    Labs --> Core
```

---

## 2. End-to-End 6-Layer Fail-Closed Filtering Funnel (`L0` → `L4`)

```mermaid
flowchart TD
    Start["Outbound Windows 11 x64 Traffic"] --> L0Gate

    subgraph L0["Layer L0 — Interception & Process Trust (Magen.Interception)"]
        L0Gate["WfpFailClosedManager (Base DENY-ALL Weight=0, QUIC/DoT/DoQ Block Weight=12)"]
        L0Gate --> Mode{"Active Interception Mode"}
        Mode -->|"WfpAndSystemProxy (Default)"| SysProxy["SystemProxy -> 127.0.0.1:8080 + WFP Direct-Bypass Block (80/443/8080/8443/53)"]
        Mode -->|"WinDivert (Explicit or Auto)"| WinDivert["WinDivertBoundary + PacketOps (RFC 1071 16B Unrolled) + ReverseNatTable"]
        WinDivert --> Trust["SocketContextCapture (PID-Guarded) -> ProcessCorrelationTable -> TrustClassifier + SignedLedger"]
    end

    SysProxy --> L1DNS["L1 DNS Sinkhole (127.0.0.1 & [::1]:53353 UDP+TCP)"]
    Trust --> L1DNS
    SysProxy --> MITM
    Trust --> MITM

    subgraph L05L1["Layers L0.5 & L1 — Ultra-Fast Lookup Funnel (Magen.FastPath)"]
        L1DNS --> DnsFlow["QR/Opcode/QDCOUNT=1 Guard -> DynamicListStore -> VerdictCache -> RadixRuleSet -> 793K CategorizedDomainIndex -> SharedDomainLists DoH/MultiTenant -> TC=1 TCP Fallback & CNAME Cloaking"]
        DnsFlow -->|"Block"| Sinkhole["Sinkhole 0.0.0.0 / :: / NXDOMAIN"]
        DnsFlow -->|"Allow / Unclear"| FastGate["UnifiedFastAccessGate + Isolated UrlPrefixRuleStore (rule: key prefix)"]
        FastGate --> DiskStore["ShardedDiskVerdictStore (0..4 GB, 64 Shards, Cuckoo + AES-256-GCM + W-TinyLFU)"]
        FastGate --> RepStore["SiteReputationStore (Beta-Binomial + EWMA + SharedDomainLists MultiTenant Guard)"]
    end

    subgraph L15L2["Layers L1.5 & L2 — MITM Proxy, HTTP/1.1, Text & DOM (Magen.Inspect)"]
        MITM["MitmProxyCore (127.0.0.1:8080, 512 Conns, ECDSA P-256 Leaf CA, SharedDomainLists DoH Block)"]
        MITM --> Sni["SniExtractor (RFC 6066, IP-Literal Fast-Path, SNI==Host==CONNECT, SSRF Guard)"]
        Sni --> Http["Http11.ValidateFraming + ChunkedDecoder + De-chunked Magic-Byte Sniffing"]
        Http --> ContentSplit{"Content Type"}
        ContentSplit -->|"HTML / SSE"| HtmlPipe["DomBlockFingerprintCache -> TextScoringEngine (2-Pass Depunct, LRO LTR, ScriptRouting) -> DualScoringEngine -> InspectionPipelineOrchestrator"]
        HtmlPipe --> DomRewrite["DomTreeSurgicalFilter (CSP Nonce + Safe Quoted Blur/Hide + SPA JSON Value Filter)"]
        ContentSplit -->|"Image / SVG"| L3Img
        ContentSplit -->|"Video / 206"| L3Vid
    end

    subgraph L3["Layer L3 — Pixel Heuristics, AVX2 pHash & Video (Magen.Inspect)"]
        L3Img["Decode 64x64 RGBA -> dHash + Mirror-Invariant AVX2 pHash (MIH Hamming<=4) -> PixelHeuristicsEngine (Fitzpatrick I-VI, 7 Tiers)"]
        L3Img -->|"BlurCss (Server-Side SkiaSharp on Decompressed imageSpan)"| ImgOut["Client Response"]
        L3Img -->|"GrayEscalateToAi (IRgb384ImageDecoder for >515 KB)"| L4Bridge
        L3Vid["VideoResourceSessionCache (HTTP 206) -> MagenInspectV3Bridge (Ref-Counted Gate) -> VideoStreamExtractor (MP4/WebM/TS/HLS/DASH) -> FastVideoFrameScanner + 1MB Re-Probe"]
        L3Vid -->|"IDR Keyframe Escalation"| L4Bridge
    end

    subgraph L4["Layer L4 — Bayesian Fusion & AppContainer AI Worker"]
        HtmlPipe -->|"Gray Band / Elevated Prior"| L4Bridge["PipelinePriorFusion + AdmissionControl + MmfRingBufferChannel"]
        L4Bridge --> WorkerProc["Magen.AI.Worker.exe (AppContainer, 0 Capabilities, Job Object)"]
        WorkerProc --> FinalVerdict["Allow / Blur / Block (Strict Fail-Closed on Timeout or Error)"]
    end
```

---

## 3. L4 Shared-Memory IPC Ring Protocol v2 (`MGN2`, 16 × 512 KB Slots)

```mermaid
sequenceDiagram
    autonumber
    participant Core as "Magen.Core / MmfRingBufferChannel"
    participant MMF as "8 MB MMF Arena (MGN2, 16 x 512 KB Slots)"
    participant Evt as "Win32 EventWaitHandles (JobReady / Result.i / Shutdown)"
    participant Worker as "Magen.AI.Worker.exe (AppContainer)"

    Core->>MMF: Acquire _slotClaimLock, select Empty slot
    Core->>MMF: Write Cache Line 0 (JobId, Kind, Lengths, Intensity, Prior, Threshold) + Payload (<=524,160 B)
    Core->>MMF: Thread.MemoryBarrier() + OffStatus = Filled (1)
    Core->>Evt: Set(JobReady)

    Evt-->>Worker: Wake from WaitAny(JobReady, Shutdown)
    Worker->>MMF: Lock-free CAS: Filled (1) -> Processing (2)
    Worker->>Worker: Execute ONNX Text (FormKC/Rune) / Vision (Threshold-Aware + YOLO Lock) / JPEG & MediaFoundation Decode
    Worker->>MMF: Phase 1 (TryCommitVerdictV2): Verify JobId + CAS Processing (2) -> Complete (3)
    Worker->>MMF: Write Cache Line 1 (Score, LogOddsDelta, Bitmask, Directive, StatusCode, ResultJobTag) + Barrier
    Worker->>MMF: Phase 2: CAS Complete (3) -> Committing (4)
    Worker->>Evt: Set(Result.i) + Set(ResultReady)

    Evt-->>Core: ThreadPool.RegisterWaitForSingleObject wakes
    Core->>MMF: Verify JobId + OffResultJobTag (reset to Empty on mismatch)
    Core->>MMF: Reset OffStatus = Empty (0) + release slotActive[i]
```

---

## 4. AI Model & Engine Ed25519 Signing Status (`PinnedReleasePublicKeys32[0]`)

```mermaid
flowchart LR
    subgraph Active["Signed Production Pipeline Assets (Ed25519 Fail-Closed)"]
        WL["WorkerLoop.cs + Program.cs"]
        MI["ModelIntegrity.cs (Bounded 4KB Sidecar + PinnedReleasePublicKeys32)"]
        OTS["OnnxTextScorer (WordPiece FormKC / HashBagNet)"]
        OVS["OnnxVisionScorer (8-class Softmax + Crowd Tiling)"]
        YOLO["MagenV34YoloAndMediaEngine (Lock-Serialized, NaN Fail-Closed)"]
        MFD["MediaFoundationKeyframeDecoder (H.264/HEVC/VP9)"]
        M_V70["magen-vision-v7.0-ultra-int8-fast.onnx (.sha256 + .sig)"]
        M_V41["vision_mobilenetv3_v4_1_qa_int8.onnx (.sha256 + .sig)"]
        M_DB["text_dictabert_int8.onnx (24 chunks reassembled, .sha256 + .sig)"]
        M_YOLO["models/v3.6-production/yolo11n_person1c_roi_320_int8.onnx (.sha256 + .sig)"]
        M_CAL["artifacts/modesty-calibration-0-100.json (MED-24 Signed, .sha256 + .sig)"]
        M_MAN["models-manifest.json (Wave 15 Re-Signed, .sha256 + .sig)"]
        M_DNS["artifacts/dns/magen-dns-v3.2-categorized.tsv.gz (793K, .sha256 + .sig)"]

        WL --> MI
        MI --> OTS
        MI --> OVS
        MI --> YOLO
        MI --> M_CAL
        MI --> M_MAN
        WL --> MFD
        OTS --> M_DB
        OVS --> M_V70
        OVS --> M_V41
        YOLO --> M_YOLO
    end

    subgraph Staged["Staged Next-Gen v3.6/v4.7 Research Artifacts (Signed)"]
        A_V47["magen-vision-v4.7-ultra-fp32.onnx (.sha256 + .ed25519.sig)"]
        A_S4K["student_4096_v2_int8.onnx (.sha256 + .ed25519.sig)"]
        A_META["magen-meta-combiner-v3.6.onnx (.sha256 + .ed25519.sig)"]
        A_DIC32["magen-lexicon-v3.2.mdic (.sha256 + .ed25519.sig)"]
        GP["golden_parity/golden_parity_vision_v47.json"]
    end

    Active -. "Golden Parity Verified (Wave 20)" .-> Staged
```

---

## 5. Control Plane, Self-Protection, Watchdog & `MAGEN-R2` Recovery

```mermaid
flowchart TD
    WPF["Magen.App WPF Control Studio (Win-x64)"] --> API
    UI["Web Control Studio (ui/index.html + ui/app.js — 7-Tier Curve)"] <-->|"Loopback HTTP + X-Magen-Token + X-Magen-Unlock"| API
    API["LoopbackConfigApi (127.0.0.1:8099, MGC2 AES-256-GCM, Lockout-Hardened)"]
    Secrets["DpapiMachineSecretStore (PBKDF2-600K + DPAPI LocalMachine, Fail-Closed HasPassword)"]
    Policy["UnifiedPolicyCoordinator (7 Halachic Tiers, PolicyChanged -> DNS Cache & Feedback Eviction)"]
    Audit["TamperEvidentAuditChain (HMAC-SHA256)"]

    API --> Secrets
    API --> Policy
    API --> Audit

    subgraph Supervision["Mutual Supervision (MagenCore <-> MagenWatchdog)"]
        CoreSvc["MagenCore.exe (HeartbeatEmitterService + IpcCommandListener)"]
        WatchSvc["MagenWatchdog.exe (MagenWatchdogService + TryHardenIfSeededAndEnabled)"]
        CoreSvc -->|"MagenHeartbeatPipe (500ms, SYSTEM-only)"| WatchSvc
        WatchSvc -.->|"SCM Restart (Graded Backoff 1s/2s/5s/15s)"| CoreSvc
        CoreSvc -.->|"SCM Restart after 4 Pipe Failures"| WatchSvc
    end

    subgraph Recovery["Zero-Knowledge Recovery (MAGEN-R2 + Offline Keys)"]
        OffKey["One-Time Offline Recovery Keys (MAGEN-XXXX-...)"]
        Portal["Cloudflare Pages -> Google Apps Script (Code.gs, RSA-OAEP + RSA-SHA256)"]
        Portal --> Trustee["Trustee Email (48h / 72h Delay)"]
        Trustee -->|"Signed Reset Token"| API
        OffKey -->|"POST /api/auth/recovery/offline-key"| API
    end
```

---

## 6. Build, Iron Host-Safety & 11-Workflow GitHub Actions CI/CD Topology

```mermaid
flowchart LR
    Local["Local Dev Host (IRON HOST-SAFETY: Dry-Run dotnet build ONLY, 0 local tests or binaries)"] -->|"git push (ci/wave12-v3-and-sla-gates -> main)"| GitHub["GitHub PR #1 -> main: 7267134-boop/magen"]
    Drive["Google Drive Playbook & Release Keys (Scratch Wipe After Signing)"] -.->|"Offline Sign & Spec Sync"| Local

    subgraph GHA["11 Hardened GitHub Actions Workflows (MTP xUnit v3, 15,152 Tests, 0 CodeQL Alerts)"]
        W1["magen-windows-ci.yml (windows-latest/2025, TEST_SCOPE)"]
        W2["magen-comprehensive-security-quality-gate.yml (5 Jobs, MED-24 fail_on_unsigned=true)"]
        W3["magen-sla-performance-and-delivery-gate.yml (6-Pillar SLA: Ubuntu + Windows)"]
        W4["magen-windows-os-matrix.yml (windows-2022 & windows-2025)"]
        W5["magen-parallel-edge-matrix.yml (12 Shards + 3x Soak)"]
        W6["magen-merged-pipeline-windows-gate.yml (SCR-16/17 + Signed ONNX)"]
        W7["magen-hardware-limits-benchmark.yml (1/2/4 Cores Envelope)"]
        W8["magen-vision-text-media-gate.yml (Vision/Text/Media/Calibration)"]
        W9["magen-security-access-control-gate.yml (Security & Architecture Gate)"]
        W10["magen-nightly-soak-and-packaging.yml (3x Soak + Packaging)"]
        W11["magen-vision-v5-eval-and-calibration.yml (Adversarial ONNX, timeout 30m)"]
    end

    GitHub --> GHA
```
