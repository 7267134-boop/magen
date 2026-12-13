# פסק מועצת השבת — SCR-20261213-01

- **משימה:** Comprehensive 6-Layer Dry QA, Wave 0 CI Green Gate, Wave 1 Security/Correctness Hardening & Wave 3 Documentation/Mermaid Alignment (`Magen v3.7.3`)
- **סטטוס:** חתום (`5/5 — 100% קונצנזוס`)
- **תאריך:** `2026-12-13`

## 1. הכרעה מחייבת (What)
1. **גל 0 (פתיחת שער ירוק ב-GitHub Actions `windows-latest`):**
   - הגנת `IsRunningAsLocalSystem()` ב-`src/Magen.FastPath/CacheKeyHierarchy.cs` ו-`src/Magen.Core/SecureDirectoryAcl.cs` כך שבייצור (תחת `NT AUTHORITY\SYSTEM`) נשמרת נעילת `SetAccessRuleProtection(true, false)` הרמטית, בעוד בריצת טסטים מקומיים/CI תחת `runneradmin` לא ננעלת תיקיית `%TEMP%` (`T-027`, `T-028`, `T-029`).
   - החלפת כל נתיבי `/tmp/magen_*.jsonl` הקשיחים ל-`Path.Combine(Path.GetTempPath(), ...)` + הגנת `IOException` בכל קובצי `tests/Magen.Tests/` (`T-037`, `T-032`).
   - תיקון 6 טסטי השורש שדולגו בריצת 6,370 ונשברו מול v3.7.3: `AuditRemediationTests.PartB.cs` (`OffResultJobTag`), `Magen22UnifiedAndDomTests.cs` (`GrayEscalateToAi` בספיה), `ModestyCalibrationAndVideoTests.cs` (היסטרזיס scene-cut), `VisionScorerContractTests.cs` (טנזור `float[1,8]` + בדיקת NaN), `FinalSecurityRegressionTests.cs` + `Magen.Core/Program.cs` (`--verify-uninstall` Fail-Closed), `Wave25AlgoEngineTests.cs` (`AllowlistTerms >= 10`).
   - חיזוק טסטים חלולים/טאוטולוגיים (`ADV_E2E_005`, `ADV_E2E_010`, `R3_02_ShouldSampleFrame`) וייצוב ספי `ArrayPool`/תזמון שבירים ב-CI (`R3_02`, `R3_03`, `R4_04`, `Opt01`, `R1_05`).
   - תיקון `build.ps1:266` (`Join-Path $stagingDir '*'`), תיקון `src/Magen.AI.Worker/models/reassemble_model.ps1`, והוספת UTF-8 BOM ל-`installer/Verify-MagenVM.ps1` ו-`scripts/Bootstrap-Magen.ps1`.
2. **גל 1 (תיקוני CRITICAL/HIGH בקוד הייצור, UI ופורטל התאוששות):**
   - `PipelinePriorFusion.cs` + `MultiSpectrumPipeline.cs` (`F-011`, `F-012`): מניעת התנגשות סקאלת Pre-Model מול סף L4 Vision ב-Intensity ≥ 75, ומניעת ספירה כפולה של L2 obfuscation boost.
   - `UltraFunnelContracts.cs` (`F-013`): Clamp של `riskScore` כ-`double` לפני המרה ל-`byte`.
   - `UrlPrefixRuleStore.cs` (`F-029`): בידוד מפתחות כללי Prefix ע"י קידומת `"rule:"` + סינון `IsGraylist`.
   - `DnsSourceFetcher.cs` (`F-031`) ו-`DynamicStatePersistence.cs` (`F-032`): אכיפת `requireSignature: true` וחסימת Plaintext Downgrade ב-`LoadLegacyV1`.
   - `SocketContextCapture.cs` (`F-022`), `WfpFailClosedManager.cs` + `Worker.cs` (`F-023`): מעבר לעומס INT-13 עם `capturedPid` והעברת `activeMode` אל `OpenDynamicPermits`.
   - `DomTreeSurgicalFilter.cs` (`F-047`, `F-048`): הגנה מלולאה אינסופית בתווי מאפיין פגומים + טיפול ב-`style=` ללא מירכאות.
   - `KestrelMitmProxy.cs` (`F-041`, `F-042`): טשטוש SkiaSharp על `imageSpan` המפוענח והסרת header של `chunked` לפני Magic-Byte Sniffing.
   - `Magen.Inspect/DependencyInjection.cs` (`F-049`, `F-050`): רישום `IRgb384ImageDecoder` והעברת `dictLoad.AllowlistTerms` ל-`DualScoringEngine`.
   - `MmfRingBufferChannel.cs` (`F-062`, `F-063`): איפוס Slot ל-`Empty` באי-התאמת `JobId`, חסימת `OffCompleteTicks` עתידי, ומניעת מיחזור מוקדם של `SlotStatus.Committing`.
   - `UninstallProtection.cs` + `Program.cs` + `LoopbackConfigApi.cs` + `Magen.Watchdog/Program.cs` (`F-094`, `F-087`, `F-082`, `F-064`): Fail-Closed ב-`HasPassword()` תחת `UnauthorizedAccessException`, ספירת כישלונות recovery לנעילת brute-force, הגנת `Updates` ב-`RequiresPasswordUnlock`, ו-`TryHardenIfSeededAndEnabled` ב-Watchdog.
   - `ui/app.js` (`F-096`, `F-101`) ו-`recovery-portal/apps-script/Code.gs` (`F-097`): שימור `updates` ב-`PUT /api/config`, ציור עקומת `curve0To100` האמיתית, ומניעת שבירת `pollRecoveryInbox()` תחת `MAGEN_PORTAL_HMAC_SECRET`.
3. **גל 3 (תיעוד, דיאגרמות Mermaid ואיחוד גרסאות ל-`3.7.3`):**
   - יצירת `docs/system_design.md` עם 6 תרשימי Mermaid מאומתים (`F-107`).
   - איחוד גרסה ל-`3.7.3` (`Directory.Build.props`, `Magen.sln`, `Magen.wxs`, `MagenSetup.iss`, `LoopbackConfigApi.cs`, `recovery-portal/version.json` והטסטים התואמים).
   - עדכון `README.md`, `docs/IRON-DOCUMENTATION-RULE.md`, `docs/changelog/v3.7.3-drive-sync.md`, סנכרון `.agent/skills/*` מול `skills/*`, ותיקון טעויות טכניות קריטיות בפרקי הספר העברי.

## 2. מגבלות ידועות ופתוחות לגל 2 (Known Limits)
- **חתימה מחדש של `artifacts/modesty-calibration-0-100.json` (`F-075`/`F-099`) ומודלי `models/v3.6-production/` (`F-074`):** המפתח הפרטי של Ed25519 אינו שמור בריפו (כראוי אבטחתית), ולכן חתימה מחדש וחיווט מלא של מנועי `MagenV34*/V35*` ומודלי `v3.6`/`v4.7` שמורים לגל 2 לאחר החלטת הבעלים.
- **`F-060` (AppContainer Named Object Namespace) ו-`F-061` (Cross-Process `PREPARE_UPGRADE`):** מתועדים וממופים לתיקון ייעודי ב-VM Windows חי עם AppContainer ו-SCM פעיל.
- **`F-081` (`<meta name="magen-csrf">`):** נשמר זמנית לתאימות עם `Wave29Division7SecurityAndPackagingTests.cs:161`; החלפה ל-bootstrap מאובטח מתוכננת לגל 2.

## 3. בדיקות חובה (Acceptance Gates)
- קומפילציית `.NET 10.0.405` (`Release | x64`, `TreatWarningsAsErrors=true`) על כל 9 הפרויקטים ב-WSL2: `0 Errors`, `0 C# Warnings`.
- בדיקת AST ל-PowerShell 5.1 (`Verify-MagenVM.ps1`, `Bootstrap-Magen.ps1`, `reassemble_model.ps1`, `build.ps1`) + בדיקת תחביר `node --check` ל-`ui/app.js` ו-`Code.gs`.
- הרצת `magen-windows-ci.yml` מלאה ב-GitHub Actions (`windows-latest`): כל הטסטים (כולל `ArchitectureTests` `Rule0`–`Rule12`, `Wave24AvComplianceTests`, `MegaSuites`, `OptRounds`) + `build.ps1 publish`.

## 3.5 תיקון פוסט-CI ראשון (`SCR-20261213-02` — ממצאי ריצה #2 על `windows-latest`)
- **ממצא P0 קריטי לייצור ב-Windows (`CertificateAuthority.cs:563`):** ריצת ה-CI החיה על `windows-latest` חשפה כי Windows Schannel (`SslStream.AuthenticateAsServerAsync`) דוחה תעודות עלה הטעונות עם `X509KeyStorageFlags.EphemeralKeySet` (`SEC_E_NO_CREDENTIALS`), וגורם ל-TLS EOF בכל חיבור HTTPS ב-Windows אמיתי (באג שלא התגלה מעולם בלינוקס/OpenSSL). תוקן ע"י שימוש ב-`X509KeyStorageFlags.UserKeySet` (עם fallback ל-`MachineKeySet`) ללא `PersistKeySet` תחת `OperatingSystem.IsWindows()`.
- **התאמת 6 סיבות השורש של 18 הכשלים מתוך 6,816 טסטים:** נעילות קבצים ב-Windows NTFS (`Wave25EncryptedAiCacheTests`, `Wave28ComprehensiveQaHardeningTests`), הגנות Anti-Poisoning ו-Anti-Double-Counting של Magen 3.3 מול טסטי Wave25/Wave2A, דגימת `ts=0ms` ב-`Suite_R3_02`, ורעש GC thread-allocation-context ב-`Suite_R4_05`.

## 3.6 תיקון פוסט-CI שני ואיטום סופי (`SCR-20261213-03` — ממצאי ריצה #3 על `windows-latest` + סריקת מניעת Flakes)
- **ממצא P1 אמיתי בייצור (`src/Magen.FastPath/DnsAdaptiveLearningEngine.cs`):** ריצת CI #3 (`6,813/6,816`) חשפה ש-`IsSharedOrPublicSuffix` החילה התאמת תת-דומיין (`EndsWith(".co.il")`) על סיומות ציבוריות (`co.il`, `co.uk`, `com.au` וכו') בדיוק כמו על שרתי Multi-Tenant (`github.io`), מה שגרם ל-`DnsAdaptiveLearningEngine` לדלג לחלוטין על למידה אדפטיבית ורמזי מוניטין עבור כל דומיין ישראלי (`.co.il`, `.org.il` וכו'). הקבוצה פוצלה ל-`MultiTenantSharedHostSuffixes` (התאמה מלאה + תת-דומיין) ול-`PublicSuffixes` (התאמה מדויקת בלבד) כך שדומיינים רשומים תחת `.co.il` נלמדים ונחסמים כנדרש, בעוד `co.il` עצמו לעולם לא יוסלם. נוספו 5 טענות רגרסיה ב-`Wave25DnsUltraGateTests.cs`.
- **יישור דגלי אותות L2/L3 (`tests/Magen.Tests/Wave2ARegressionTests.cs`):** העברה מפורשת של `hasL2Signal: true, hasL3Signal: true` ל-`cleanCtx`, `riskyCtx`, `grayTrusted` ו-`grayRisky` ב-`PriorFusion_FastExitAllow_FastExitBlock_And_GrayBand_ThresholdShifting`.
- **הקשחת 21 נקודות Zero-Alloc Flake ב-9 חבילות `OptRounds` (`Round1`/`Round3`/`Round4`):** מעבר מ-`Assert.Equal(0.0, ...)` ל-`Assert.True(... < 1.0)` ב-21 נקודות (כולל `Suite_R3_05` שנכשל ב-Run #3 על `0.14 B/op` ועוד 20 נקודות דומות) — מונע נפילות אקראיות מ-GC allocation-context flush ב-CI תוך שמירה על לכידת כל הקצאה אמיתית (`>= 24 B/op`).
- **סנכרון מלא ל-Google Drive (`01`/`02`/`03` + יומן-על):** ארכוב חבילת `2026-12-03` מ-`01` ל-`02`, העלאת חבילת `v3.7.3` + `PRODUCTION-MANIFEST-v3.7.3.json` מעודכנים עם SHA-256 ל-`01`, והעלאת Patch מוכן להחלה (`Magen-v3.7.3-SCR-20261213-03-CI-Green-Gate.patch`) + תעודות QA ל-`03`.

## 4. חתימות (5/5)
`Adversary (APPROVED)` | `Critic (APPROVED)` | `Builder (APPROVED)` | `Deep Optimizer (APPROVED)` | `Arbiter (BINDING)`
