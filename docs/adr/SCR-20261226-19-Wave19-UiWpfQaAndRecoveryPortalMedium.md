# SCR-20261226-19 — Wave 19: UI, WPF Apps, Admin QA Studio & Recovery Portal MEDIUM (`MED-102..MED-122`)

- **Date:** 2026-12-26
- **Status:** Implemented & Dry-Run Build Verified (CI pipelined)
- **Scope:** 21 MEDIUM bugs across `recovery-portal/`, `qa-admin-kit/`, `src/Magen.App/`, `ui/`, and `tools/Magen.AdminQA/`.

## Key Fixes
- **Recovery Portal (`MED-113, MED-114, MED-122`):** RFC 5322 quoted/comment-stripping `extractEmailAddress_`, multi-challenge per-message `try/catch` inbox poll with send-before-commit (`skipSend=false`), CSP + `no-referrer` + `AbortController` + unencoded `@` in `mailto:`, aligned canonical GitHub repo URL between `version.json` and `MagenAdminQA.iss`, and `[UninstallDelete]` cleanup.
- **QA Admin Kit (`MED-102, 103, 106, 112, 115..120`):** Idempotent `"already configured"` handling on SYSTEM-ACL'd `secrets\`, `?n=` audit query param parity, bounded POST reads, guarded `Send-HttpResponse`, atomic UTF-8 no-BOM `appsettings.json` writes, `ProxyOverride` + WinINet `InternetSetOption` refresh, strict `401/403` check in `T08`, Punycode + DNS txId verification, full `esc()` escaping and `try/catch` in `admin-qa.html`.
- **Magen.App & Web UI (`MED-104, 105, 107..109, 119..121`):** Thread-safe `_authLock` & 5s pipe timeout, 64 KiB log tail seek, editable `MAGEN-R2` challenge input, initial `/api/auth/setup` + change-password + offline-key + confirm-password forms, 5-minute TTL unlock session reset & lock button, full `escapeHtml` (`??`, `&#39;`), `try/catch` network handling, `Task.Run` SCM/Registry offload, frozen brushes, and high-contrast dark `DataGridColumnHeader`.
- **Magen.AdminQA (`MED-104..106, 110, 111, 115, 118, 121`):** Fixed dark-on-dark `ComboBox` & added dark `DataGridColumnHeader`, `CancellationTokenSource` & `BeginInvoke`, blank password preservation, CRLF-injection defense & IDN/63B DNS validation, bounded image reads with `checked` pixel math, canonical curve preview labeling, `ReadToEndAsync(tCts.Token)`, atomic `File.Move`, and JSON-parsed audit-chain check.

## Also Included
- Updated `tests/Magen.Tests/OptRounds/Round1/Suite_R1_01_L0L05AllocLatencyAndConcurrencyTests.cs` (`VerdictCache_BuildKey_ProducesDeterministicNormalizedKey`) to match canonical `DomainVerdictEngine.Normalize` `www.` stripping introduced in Wave 17 (`MED-79`).
