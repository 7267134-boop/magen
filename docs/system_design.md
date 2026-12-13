# Project Magen v3.7.3 — System Architecture & Verified Diagrams (`docs/system_design.md`)

> **Release:** `Magen v3.7.3` (`.NET 10.0 LTS` / `C# 14`, `Release | x64`, `TreatWarningsAsErrors=true`)  
> **Governance Record:** [SCR-20261213-01](adr/SCR-20261213-01-V373-Comprehensive-QA-Hardening-And-CI-Green-Gate.md)  
> **Note:** All Mermaid diagrams below are verified directly against the v3.7.3 C# source code and satisfy `.git/hooks/pre-commit`.

---

## 1. Solution ProjectReference DAG (`src/Magen.sln` — 9 Projects)

```mermaid
flowchart TD
    Shared["Magen.Shared (net10.0) — Contracts, Bayesian Math, 7-Tier Policy, Options"]
    Interception["Magen.Interception (net10.0-windows) — WFP, WinDivert, PacketOps, TrustClassifier"]
    FastPath["Magen.FastPath (net10.0-windows) — 793K DNS, BinaryFuse, Radix, ShardedDiskStore, MIH"]
    Inspect["Magen.Inspect (net10.0-windows) — MitmProxyCore, Http11, DOM, Text, Pixel, Video"]
    AI["Magen.AI (net10.0-windows) — MmfRingBufferChannel, SandboxLauncher, Unsafe Atomics"]
    Worker["Magen.AI.Worker (win-x64, AppContainer) — WorkerLoop, ONNX Text/Vision, ModelIntegrity"]
    Core["Magen.Core (win-x64 Service) — Program, Worker, LoopbackConfigApi, Recovery, ACLs"]
    Watchdog["Magen.Watchdog (win-x64 Service) — Mutual Supervision, MagenHeartbeatPipe"]
    Tests["Magen.Tests (91 active files, ExternAlias=aiworker)"]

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

    Tests --> Shared
    Tests --> Interception
    Tests --> FastPath
    Tests --> Inspect
    Tests --> AI
    Tests --> Worker
    Tests --> Core
    Tests --> Watchdog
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

    SysProxy --> L1DNS["L1 DNS Sinkhole (127.0.0.1:53353)"]
    Trust --> L1DNS
    SysProxy --> MITM
    Trust --> MITM

    subgraph L05L1["Layers L0.5 & L1 — Ultra-Fast Lookup Funnel (Magen.FastPath)"]
        L1DNS --> DnsFlow["DynamicListStore -> VerdictCache -> RadixRuleSet -> 793K CategorizedDomainIndex (BinaryFuse16) -> Heuristics + CNAME Cloaking"]
        DnsFlow -->|"Block"| Sinkhole["Sinkhole 0.0.0.0 / :: / NXDOMAIN"]
        DnsFlow -->|"Allow / Unclear"| FastGate["UnifiedFastAccessGate + Isolated UrlPrefixRuleStore (rule: key prefix)"]
        FastGate --> DiskStore["ShardedDiskVerdictStore (0..4 GB, 64 Shards, Cuckoo + AES-256-GCM + W-TinyLFU)"]
        FastGate --> RepStore["SiteReputationStore (Beta-Binomial + EWMA + Multi-Tenant Guard)"]
    end

    subgraph L15L2["Layers L1.5 & L2 — MITM Proxy, HTTP/1.1, Text & DOM (Magen.Inspect)"]
        MITM["MitmProxyCore (127.0.0.1:8080, 512 Conns, ECDSA P-256 Leaf CA)"]
        MITM --> Sni["SniExtractor (RFC 6066, IP-Literal Fast-Path, SNI==Host==CONNECT, SSRF Guard)"]
        Sni --> Http["Http11.ValidateFraming + ChunkedDecoder + De-chunked Magic-Byte Sniffing"]
        Http --> ContentSplit{"Content Type"}
        ContentSplit -->|"HTML / SSE"| HtmlPipe["DomBlockFingerprintCache -> TextScoringEngine (O(1) Hebrew/Homoglyphs) -> DualScoringEngine -> InspectionPipelineOrchestrator"]
        HtmlPipe --> DomRewrite["DomTreeSurgicalFilter (CSP Nonce + Safe Quoted Blur/Hide)"]
        ContentSplit -->|"Image / SVG"| L3Img
        ContentSplit -->|"Video / 206"| L3Vid
    end

    subgraph L3["Layer L3 — Pixel Heuristics, AVX2 pHash & Video (Magen.Inspect)"]
        L3Img["Decode 64x64 RGBA -> dHash + Mirror-Invariant AVX2 pHash (MIH Hamming<=4) -> PixelHeuristicsEngine (Fitzpatrick I-VI, 7 Tiers)"]
        L3Img -->|"BlurCss (Server-Side SkiaSharp on Decompressed imageSpan)"| ImgOut["Client Response"]
        L3Img -->|"GrayEscalateToAi (IRgb384ImageDecoder for >515 KB)"| L4Bridge
        L3Vid["VideoResourceSessionCache (HTTP 206) -> MagenInspectV3Bridge -> VideoStreamExtractor (MP4/WebM/TS/HLS/DASH) -> FastVideoFrameScanner + 1MB Re-Probe"]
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
    Worker->>Worker: Execute ONNX Text / Vision / MediaFoundation Keyframe Decode
    Worker->>MMF: Phase 1 (TryCommitVerdictV2): Verify JobId + CAS Processing (2) -> Committing (3)
    Worker->>MMF: Write Cache Line 1 (Score, LogOddsDelta, Bitmask, Directive, StatusCode, ResultJobTag) + Barrier
    Worker->>MMF: Phase 2: CAS Committing (3) -> Complete (4)
    Worker->>Evt: Set(Result.i) + Set(ResultReady)

    Evt-->>Core: ThreadPool.RegisterWaitForSingleObject wakes
    Core->>MMF: Verify JobId + OffResultJobTag (reset to Empty on mismatch)
    Core->>MMF: Reset OffStatus = Empty (0) + release slotActive[i]
```

---

## 4. AI Model & Engine Wiring Status (Active Pipeline vs. Staged v3.6/v4.7)

```mermaid
flowchart LR
    subgraph Active["Active Production Runtime Pipeline (Wired in WorkerLoop)"]
        WL["WorkerLoop.cs + Program.cs"]
        MI["ModelIntegrity.cs (PinnedReleasePublicKey32, *.sha256 + *.sig)"]
        OTS["OnnxTextScorer (WordPiece Transformer / 128-dim HashBagNet)"]
        OVS["OnnxVisionScorer (8-class Softmax + 7-tier ROI Tiling)"]
        MFD["MediaFoundationKeyframeDecoder (H.264/HEVC/VP9)"]
        M_V41["vision_mobilenetv3_v4_1_qa_int8.onnx (Signed)"]
        M_DB["text_dictabert_int8.onnx (24 chunks in models-chunks/dictabert/)"]
        M_DIC2["models/dictionary_v2.mdic ('CIDM' v2.3, Magen.Inspect)"]

        WL --> MI
        MI --> OTS
        MI --> OVS
        WL --> MFD
        OTS --> M_DB
        OVS --> M_V41
    end

    subgraph Staged["Staged Next-Gen v3.4–v3.6 / v4.7 Engines & Models (Awaiting Wiring & Re-Signing)"]
        E_V34["MagenV34CanonicalTextEngine / ManifestValidator / MdicV32Reader / YoloAndMediaEngine"]
        E_V35["MagenV35CanonicalMediaDecoder"]
        A_V47["magen-vision-v4.7-ultra-fp32.onnx (input='image', v4.5 calibration schema)"]
        A_S4K["student_4096_v2_int8.onnx (input='hash_vec' [B,4096])"]
        A_YOLO["yolo11n_person1c_roi_320_int8.onnx (requires .sha256/.sig)"]
        A_META["magen-meta-combiner-v3.6.onnx (ZipMap — requires C# runner)"]
        A_DIC32["magen-lexicon-v3.2.mdic ('MDIC' v3.2)"]
        GP["golden_parity/*.json (Python-to-C# parity vectors)"]
    end

    WL -. "Planned Wave 2 Integration" .-> Staged
```

---

## 5. Control Plane, Self-Protection, Watchdog & MAGEN-R2 Recovery

```mermaid
flowchart TD
    UI["Control Studio UI (ui/index.html + app.js — 7-Tier Curve & Update Preservation)"]
    API["LoopbackConfigApi (127.0.0.1:8099, MGC2 AES-256-GCM, Lockout-Hardened)"]
    Secrets["DpapiMachineSecretStore (PBKDF2-600K + DPAPI LocalMachine, Fail-Closed HasPassword)"]
    Policy["UnifiedPolicyCoordinator (7 Halachic Tiers, 0..100 Curve)"]
    Audit["TamperEvidentAuditChain (HMAC-SHA256)"]

    UI <-->|"Loopback HTTP + X-Magen-Token + X-Magen-Unlock"| API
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

## 6. Build, Sync & GitHub Actions CI/CD Topology

```mermaid
flowchart LR
    Drive["Google Drive Authoritative Release (v3.7.3)"] <-->|"GoogleDriveFS"| LocalRepo["Local Git Repo (main)"]
    LocalRepo -->|"Read-Only Snapshot (Zero Local Execution)"| WSL["WSL2 Ubuntu .NET 10.0.405 Dry Compile + Roslyn Analyzers"]
    LocalRepo -->|"git push (http.sslBackend=openssl)"| GitHub["GitHub: 7267134-boop/magen"]
    GitHub --> GHA["GitHub Actions (windows-latest): Reassemble DictaBERT -> Build -> Magen.Tests.exe -> build.ps1 publish"]
```
