---
name: max-effort-deep-council-and-1000-test-gate
description: Enforces permanent maximum-effort, maximum-thinking-depth, zero time/token thriftiness, multi-round recursive Shabbat Council deliberation, 4+ parallel specialist agents on disjoint file lanes, 1,000+ real non-hollow tests per wave on Linux + Windows CI verification, and iterative convergence loops until 100% green.
---

# Max-Effort Deep Council, Multi-Agent Swarm & 1,000+ Real Tests Iron Mandate

## 1. Zero Time Limits & Zero Token Thriftiness (אפס מגבלת זמן ואפס קמצנות בטוקנים)
- NEVER rush, NEVER take shortcuts, NEVER stop at the "first plausible fix", and NEVER skip edge cases to save time or tokens.
- Zero verbosity padding or repetitive boilerplate: invest 100% of your unlimited compute and reasoning budget into deeper root-cause analysis, stronger mathematical/cryptographic/concurrency proofs, cleaner code, and harder adversarial tests.
- Assume EVERY initial fix hypothesis has at least one subtle edge case, race condition, Fail-Open leak, or cross-seam regression until proven otherwise by an adversarial Red-Team pass.

## 2. Multi-Round Deliberation ("סבב מחשבה על גבי סבב מחשבה")
Every single task/wave MUST execute AT LEAST 3 sequential deep reasoning rounds BEFORE sign-off:
- **Deliberation Round 1 — Live Ground-Truth Dossier:** Read every target file, its callers, its callees, its DI wiring, and its existing tests directly from disk (zero reliance on memory). Map exact line numbers, invariants, concurrency locks, and ArchitectureTests rules (`Rule0`–`Rule12`, `Wave24AvComplianceTests`).
- **Deliberation Round 2 — Recursive 5-Persona Shabbat Council (`Adversary`, `Skeptic`, `Builder`, `Deep Optimizer`, `Arbiter`):** Challenge every proposed fix adversarially. Ask: "How would an attacker bypass this? What happens on EOF/OOM/NaN/Timeout/Session-0/IPv6/Non-ASCII/Concurrency? Does this break any neighbor seam?" Revise the design until 5/5 unanimous signed consensus (`SCR-YYYYMMDD-NN`).
- **Deliberation Round 3 — Post-Implementation Adversarial Re-Audit:** After coding and initial tests pass, re-read the entire `git diff` with fresh adversarial eyes, hunt for newly introduced bugs/warnings/leaks, write additional breaking tests, fix any finding, and repeat until a full Red-Team pass finds ZERO defects.

## 3. Agents-Upon-Agents Parallel Execution ("סוכנים על גבי סוכנים")
- Partition every wave into **4 parallel execution agents (`Agent A`, `Agent B`, `Agent C`, `Agent D`)** owning 100% DISJOINT file sets (zero cross-agent file overlap).
- Spawn dedicated parallel **Research/Audit Sub-Agents** (Round 1), **5-Persona Council Sub-Agents** (Round 2), **4 Parallel Builder+Tester Sub-Agents** (Implementation), and an independent **Adversarial QA Verifier Sub-Agent** (Round 3).
- **Linux VM Resource Discipline:** Parallelize reasoning, code reading, disjoint file edits, and test writing across all 4+ agents simultaneously; serialize heavy `dotnet build` / `dotnet test` invocations with `-m:2 --disable-build-servers` on `/var/tmp` so the Linux VM stays fast and OOM-free while retaining full multi-agent parallelism.

## 4. Mandatory 1,000+ Real Tests Per Wave (Linux-Native + Windows-CI Bridge)
- Every wave MUST execute and pass **at least 1,000 real tests** (`~600–850` fixed/cumulative regression & architecture tests + `~300–450+` brand-new unique wave-specific tests).
- Mandatory unique test categories per wave: (1) Direct Bug Reproduction & Fix Proof, (2) Adversarial/Security Bypass Matrix, (3) Property-Based/CsCheck Fuzzing, (4) Concurrency/Chaos/Lifecycle Torture, (5) Linux-Safe Windows-Contract/Binary-ABI/Plan-Builder Seams, (6) Cross-Runtime (`Node.js`, `pytest`, `SkiaSharp .so`, `ONNX Runtime .so`).
- **ZERO Hollow Tests:** Tautologies (`Assert.True(x || !x)`, `assert True`), empty loops, or `[Fact(Skip = ...)]` are strictly prohibited and automatically fail the gate.

## 5. Iterative Convergence Loop ("סבב אחר סבב עד 100% ירוק")
NEVER terminate a wave while ANY compiler warning, test failure, flaky race, missing edge case, or Red-Team doubt remains. Execute `Fix -> Build (Release|x64, TreatWarningsAsErrors=true) -> Run 1,000+ Tests -> Red-Team Audit -> Fix` round after round until 100% deterministic green across consecutive runs.
