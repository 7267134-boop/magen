# פסק מועצת השבת — SCR-20261221-01 (Wave 01: Core Control Plane, Auth, Uninstall & Watchdog Hardening)

- **משימה:** Magen v3.7.3 -> v3.8.0 Zero-Defect — Wave 01 (13 באגים: 4 CRITICAL, 9 HIGH)
- **תאריך:** 2026-12-21
- **סטטוס:** חתום (5/5 — 100% קונצנזוס)
- **בסיס Git מאומת:** `d16ff2db4885375349834bb9eac9359d2e55924f`

---

## 1. תיק ראיות חי (Round 1 Ground-Truth Dossier — מסוכם מ-4 סוכני מחקר מקביליים)
- **Lane A (`CRIT-01, HIGH-14, HIGH-15, HIGH-21a`):** `src/Magen.Core/LoopbackConfigApi.cs` (L43–141, 425–430, 861–929, 958–1009, 1358–1409, 1435–1472), `src/Magen.App/MagenApiClient.cs` (L80–142), `tools/Magen.AdminQA/AdminQaEngine.cs` (L145–238).
- **Lane B (`CRIT-02, HIGH-19, HIGH-20, HIGH-22, HIGH-21b`):** `src/Magen.Core/UninstallProtection.cs` (L115–190, 231–252, 473–615, 730–770), `src/Magen.Core/Program.cs` (L100–172, 273–425), `src/Magen.Core/Worker.cs` (L95–102).
- **Lane C (`CRIT-03, CRIT-04`):** `src/Magen.Shared/Constants.cs` (L347–370), `src/Magen.Core/IpcCommandListener.cs` (L20–389), `src/Magen.Core/MagenWatchdogService.cs` (L50–227), `src/Magen.Watchdog/Program.cs` (L1–50).
- **Lane D (`HIGH-16, HIGH-17, HIGH-18`):** `src/Magen.Core/AdminAuditApi.cs` (L22–235), `src/Magen.Core/ServiceSecurity.cs` (L12–293), `src/Magen.Core/DependencyInjection.cs` (L1–46), `src/Magen.Core/TamperEvidentAuditChain.cs` (L18–282).

---

## 2. הכרעות מחייבות ופתרון קונפליקטים (Round 2 — 5/5 Consensus)

### Lane A — `LoopbackConfigApi` & Client Token Handoff
1. **`CRIT-01` (הסרת הדלפת `SessionToken` מ-`GET /` + מסירת טוקן מאומתת):**
   - `LoopbackConfigApi.TryResolveStaticUiAsset` מפסיק להזריק `<meta name="magen-csrf" content="{SessionToken}">` לתוך `index.html` ומחזיר את הנכס הסטטי הנקי בלבד.
   - `IpcCommandListener` חושף פקודת `GET_UI_SESSION_TOKEN` על `MagenCommandPipe` (מוגן `SYSTEM`+`Administrators` + `PIPE_REJECT_REMOTE_CLIENTS` + `Deny NetworkSid`).
   - `LoopbackConfigApi` מוסיף גם `POST /api/auth/session-token` מאומת סיסמה (המחזיר את הטוקן + `Set-Cookie: magen_session=<token>; HttpOnly; SameSite=Strict; Path=/`) ותומך באימות Cookie `magen_session` לצד `Authorization: Bearer` ו-`X-Magen-Token`.
   - `MagenApiClient.cs` ו-`AdminQaEngine.cs` עוברים לבקשת טוקן דרך `MagenCommandPipe` (`GET_UI_SESSION_TOKEN`) עם fallback ל-`ui-session.token` / `POST /api/auth/session-token` — אפס גירוד מ-`GET /`.
   - `Rule7` נשמר ב-100%: `ui-session.token` נשאר `SYSTEM`-only.
2. **`HIGH-14` (חסימת פינוי `PriorityAdmin` והקטנת `Resources` ללא Unlock):**
   - `RequiresPasswordUnlock` מחייב unlock בכל הקטנה של שדה כלשהו ב-`Resources` (`HistoryMb`, `ScoreCacheMb`, `WhitelistKb`, `BlacklistKb`, `DiskCacheMb`), כולל השמטת `Resources: null`.
   - `SyncRuntimeStores` אוכף רצפת תקציב דינמית שאינה נמוכה מגודל רשומות `PriorityAdmin` הפעילות (`whitelist`/`blacklist`) כדי למנוע פינוי שקט.
3. **`HIGH-15` (סגירת פרצות `Updates` ב-`RequiresPasswordUnlock`):**
   - כל שינוי ב-`StrictZeroOutboundMode` (הן הדלקה והן כיבוי), כל שינוי ב-`DnsRefreshIntervalHours`, כל שינוי ב-`AutoUpdateDnsDatabases`/`AutoCheckVersionUpdates`/`AutoUpdateDictionariesAndModels`/`RecoveryPortalUrl`, וכל השמטה ל-`Updates: null` כאשר ל-`current.Updates` יש ערכים שונים מברירת המחדל — מחייבים password unlock.
4. **`HIGH-21a` (חסימת שנמוך Plaintext בכשל DPAPI):**
   - `LoadConfigJson` דוחה plaintext עם `TamperFallback` (`Intensity = 100`) ורושם אירוע `TAMPER` בכל פעם שמתקיים `_configEncryptionKey32 is not null || (_secretStore is not null && _secretStore.HasPassword())`.
   - מחיקת קונפיג לאחר אתחול (`_secretStore?.HasPassword() == true`) מחזירה `TamperFallback` גם אם `_configEncryptionKey32 is null`.
   - `ApplyConfig` מסרב לכתוב plaintext כאשר `_secretStore?.HasPassword() == true && _configEncryptionKey32 is null`.

### Lane B — `UninstallProtection`, CLI & `Worker`
5. **`HIGH-21b` (מניעת דריסת `config.key.bin` פגום):**
   - ב-`DpapiMachineSecretStore.TryGetOrCreateMasterSecret32`: אם `config.key.bin` קיים ואורך הפענוח שונה מ-32 בתים — רושמים `MagenTelemetry.Tamper("master-secret-corrupt-length")` ומחזירים `null` (Fail-Closed) מבלי לדרוס את הקובץ.
6. **`HIGH-22` (Two-Phase Commit בהרשאת הסרה):**
   - מימוש `TryStageUninstallAuthorization(secret, out authorizedVia, out stageToken)`, `TryCommitUninstallAuthorization(stageToken)`, ו-`TryRollbackUninstallAuthorization(stageToken)`.
   - `TryAuthorizeUninstallCredential` עובר ל-Stage בלבד (אפס סיבוב סיסמה ואפס מחיקת `recovery.key.*` לפני Commit!), תוך מניעת replay כפול של מפתח השחזור בזמן ש-stage פתוח (שומר תאימות מלאה ל-`Wave42_DeepEdgeCasesAndChaosTests`).
7. **`CRIT-02` (תיווך `--prepare-uninstall` ו-`--verify-uninstall` דרך `MagenCommandPipe` ללא החלשת ACL):**
   - `Program.PrepareUninstallAsync` ו-`Program.VerifyUninstallPasswordAsync` מתווכים דרך `MagenCommandPipe` (`PREPARE_UNINSTALL` / `VERIFY_UNINSTALL`) אל `Magen.Core` (SYSTEM), עם fallback Fail-Closed אם ה-Pipe אינו זמין ו-`secrets\` נעול.
   - `Worker.cs` שומר על `LockDownDirectory` (SYSTEM-only, `SetAccessRuleProtection(true, false)`).
8. **`HIGH-19` (חסימת דריסת סיסמה קיימת ואכיפת `MinPasswordLength` ב-CLI):**
   - `SeedInstallCredentialsFromStdinAsync` (ענף ללא `@`) ו-`SeedUninstallPasswordAsync` אוכפים שניהם `store.HasPassword()` (דחייה בקוד יציאה `1` אם כבר קיימת סיסמה) ו-`MinPasswordLength` (`8`, קוד יציאה `2`).
9. **`HIGH-20` (חסינות `--prepare-uninstall` / `ReadMaskedPassword` בהעדר Console Handle ב-MSI):**
   - בדיקת זמינות קונסולה + תפיסת `InvalidOperationException` סביב `Console.ReadKey(intercept: true)` עם fallback בטוח ל-`Console.ReadLine() ?? string.Empty` (ללא קריסה).

### Lane C — Named Pipe Security & Cross-Process Watchdog Upgrade
10. **`CRIT-03` & `HIGH-17` (Win32 `PIPE_REJECT_REMOTE_CLIENTS = 0x00000008` + `Deny NetworkSid S-1-5-2`):**
    - תיקון `Constants.PipeRejectRemoteClientsFlag` ל-`0x00000008` והגדרת כל קבועי Win32 Pipe ב-`src/Magen.Shared/Constants.cs` (עמידה ב-`Rule5`).
    - יצירת `internal static class SecuredNamedPipeFactory` (כולל `NativePipeFlags` ו-`PipeAclBuilder` הטהורים והבדיקים ב-Linux) המשתמש ב-`CreateNamedPipeW` P/Invoke (ללא `unsafe`) עם `PIPE_REJECT_REMOTE_CLIENTS = 0x00000008u`, `FILE_FLAG_OVERLAPPED`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, ו-`PipeSecurity` עם `Deny NetworkSid (S-1-5-2)` בראש ה-DACL — ללא `PipeOptions.CurrentUserOnly` (`0x20000000`) כאשר `Administrators` מורשים!
    - החלה אחידה על כל שרתי ה-Pipe: `MagenCommandPipe`, `MagenAuditPipe`, `MagenHeartbeatPipe`, `MagenWatchdogControlPipe`.
11. **`CRIT-04` (שידור `PREPARE_UPGRADE` חוצה-תהליכים עם ACK ו-Signed Lease):**
    - הוספת `WatchdogUpgradeLease` (חתום HMAC-SHA256 עם `issuedUtc`, `expiresUtc`, `nonce`, ואימות `<= UpgradeWindowSeconds`) + `MagenWatchdogControlPipe` (SYSTEM-only + `PIPE_REJECT_REMOTE_CLIENTS` + `Deny NetworkSid`).
    - `IpcCommandListener` משדר `ENTER_UPGRADE_WINDOW` אל `Magen.Watchdog.exe`, ממתין ל-`ACK`, ורק לאחר ACK מעדכן ומחזיר `Ok = true` (אחרת Fail-Closed `ERR|WATCHDOG_ACK_FAILED`).
    - `MagenWatchdogService` מאזין ל-`MagenWatchdogControlPipe` במקביל ל-Heartbeat וגם טוען Lease חתום תקף ב-`OnSilenceAsync`. `Magen.Watchdog/Program.cs` רושם `DpapiMachineSecretStore`.

### Lane D — Audit Chain Persistence, `AdminAuditPipe` & SDDL Hardening
12. **`HIGH-16` (שמירת `TamperEvidentAuditChain` לדיסק וחיבור DI משותף):**
    - רישום singleton של `TamperEvidentAuditChain` ב-`DependencyInjection.AddMagenCore` עם `persistPath = %ProgramData%\Magen\state\audit-chain.jsonl` ומפתח מ-`DpapiMachineSecretStore.TryGetOrCreateAuditHmacKey32()`.
    - הזרקה משותפת ל-`LoopbackConfigApi` (קונסטרוקטור `[ActivatorUtilitiesConstructor]`) ול-`AdminAuditApi`, כולל תמיכה בבקשת `"AUDIT"` ב-`AdminAuditApi.ServeOneAsync`.
13. **`HIGH-18` (הקשחת `ServiceSecurity.IsHardenedSddl` ל-Fail-Closed מלא):**
    - דחיית כל Allow ACE (`A`/`XA`/`OA`) שאינו `IO` עם הרשאה מסוכנת לכל SID ידוע לא מורשה (`WD`, `AU`, `IU`, `PU`, `SO`, `DA`, `AO`, `BO`, `BG`, `AN`, `LS`, `NS`, `NU`, `SU`, `DG`, `DU`, `EA`, `-512`, `-513`, `-519`) בכל מיקום, ודחיית כל SID מותאם (`S-1-5-21-...`) שמופיע לפני השלמת שני ה-Deny ACEs (`BA`+`BU`) או שאינו תואם ל-`allowedInstallerSid` (או יותר מ-installer SID אחד).
    - Fail-Closed על `rights` token פגום (אורך אי-זוגי, תווים לא חוקיים, hex שבור): `ContainsAnyDangerousRight` מחזיר `true`, `ContainsAllRightTokens` מחזיר `false`.
    - אפס שימוש חדש ב-`SetServiceObjectSecurity` או `sc sdset` (עמידה מלאה ב-`Rule7` ו-`Wave24AvComplianceTests`).

---

## 3. שער קבלה (Acceptance Gates)
- `dotnet build src/Magen.sln -c Release -p:Platform=x64 -p:EnableWindowsTargeting=true -m:2 --disable-build-servers` -> `0 Errors, 0 Warnings`.
- הרצת **>= 1,050 טסטים אמיתיים** (`0 Failed, 0 Skipped`, 0 טסטים חלולים/טאוטולוגיות), כולל 4 קובצי הטסטים החדשים (`Wave01_AgentA..D_*.cs`, ~400+ טסטים ייחודיים).
- ביקורת Red-Team עצמאית על מלוא ה-`git diff` (סבב 3) + תיקון בלולאה עד 0 ממצאים.
- ייצוא `Magen-v3.7.3-Wave01-Remediation.patch` + `.sha256` מאומת ב-`git apply --check`.

---

## 4. חתימות מועצת השבת (5/5 — 100% קונצנזוס)
- **Adversary (החשדן הקיצוני):** APPROVED
- **Skeptic (הספקן ההנדסי):** APPROVED
- **Builder (הבונה):** APPROVED
- **Deep Optimizer (המשפר לעומק):** APPROVED
- **Arbiter (יו"ר המועצה):** BINDING

---

## 5. הקשחת Windows-Native Smoke Test (`CORE-11` + `HIGH-22`)
- **התמדת `StagedUninstallAuth` (`uninstall.stage.bin`, מוצפן DPAPI):** מבטיחה שחסימת Replay של מפתח השחזור החד-פעמי (`CORE-11`) נאכפת גם בין תהליכי CLI נפרדים (`--prepare-uninstall` כפול ב-`LiveSmoke_PrepareReplayKey`), תוך שמירה מלאה על Two-Phase Commit (`HIGH-22`: ללא מחיקת `recovery.key.*` או סיבוב סיסמה לפני Commit, כולל Rollback חוצה-תהליכים).
