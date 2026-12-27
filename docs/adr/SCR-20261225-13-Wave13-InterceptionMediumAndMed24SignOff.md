# SCR-20261225-13 — סגירת `MED-24` (חתימת Release Ed25519) וגל 13 (`MED-26..MED-39`)

- **תאריך**: 2026-12-25
- **ענף**: `ci/wave12-v3-and-sla-gates`
- **היקף**: סגירת חוסם השחרור `MED-24` + תיקון מלא של כל 14 ממצאי `MEDIUM` בגל 13 ב-`Magen.Interception` ו-`Magen.Shared`.

## 1. סגירת `MED-24` (חתימת Calibration Production)
- קובץ הכיול `artifacts/modesty-calibration-0-100.json` נחתם מחדש ב-PureEd25519 (RFC 8032) באמצעות מפתח השחרור התואם ל-`PinnedReleasePublicKeys32[0]` (אותו מפתח מ-Google Drive, נמחק מיידית מה-scratch לאחר אפוס בתים).
- עודכנו `artifacts/modesty-calibration-0-100.json.sig` (64 בתים) ו-`artifacts/modesty-calibration-0-100.json.sha256` (`33d0e071...`).
- הוקשח שער `calibration-integrity-gate` ב-`magen-comprehensive-security-quality-gate.yml` (`fail_on_unsigned_calibration: true`, הוסר המעקף הזמני `KNOWN_UNRESIGNED`).
- עודכן `Sla05_WindowsNativeEnforcementTests` לאמת התאמה חיובית של חתימת הייצור ודחייה Fail-Closed של היפוך ביט בתוכן ובחתימה.

## 2. גל 13 — תיקוני `MED-26..MED-39`
- **סוכן A (`WfpFailClosedManager.cs`)**:
  - `MED-26`: חסימת יציאת `TCP/80` חיצונית של `svchost.exe` כברירת מחדל (מניעת עקיפת BITS/WinHTTP), תוך שימור `lsass.exe` ו-Loopback Proxy.
  - `MED-27`: הגדרת `FWPM_SUBLAYER0.weight = ushort.MaxValue` (`0xFFFF`).
  - `MED-28`: `InstallRequiredCoreAppIdPermits` זורק חריגה מפורשת בכשל רזולוציה/הוספה של `Magen.Core.exe` ללא רישום מפתחות יתומים.
  - `MED-29`: `RemoveDynamicSessionKeysTransactional` מנקה את `_dynamicSessionFilterKeys` רק לאחר הצלחת `txn.Commit()`.
- **סוכן B (`SystemProxyConfigurer.cs`)**:
  - `MED-30`: `BuildWinInetNotificationPlan` ו-`TryRefreshWinInetInSession` להפצת רענון WinINet מתוך Session 0 אל סשנים אינטראקטיביים פעילים.
  - `MED-31`: שמירה אטומית לדיסק של snapshot מקורי (`proxy-backup.json`) לפני שינוי ראשון וניקוי מלא של `ProxyOverride`/`ProxyServer`.
  - `MED-32`: Rollback מיידי בכשל חלקי ב-`Enable()` ושחזור ב-`Disable()` בכל מצב שבו קיימים snapshots או גיבוי בדיסק.
- **סוכן C (`Contracts.cs`, `PacketOps.cs`, `WinDivertBoundary.cs`, `TrafficRouter.cs`)**:
  - `MED-33`: `WinDivertBoundary.StartAsync` מסמן `_started = _activelyRoutingTraffic` כדי לאפשר Retry לאחר כשל זמני ב-System Proxy.
  - `MED-34`: תיקון המרת IPv4 בין Host Order ל-Network Order (`BinaryPrimitives`) ב-`FlowInfo`.
  - `MED-35`: `TryApplyOutboundNatAndRecord` רושם Reverse-NAT רק לאחר הצלחת `ApplyOutboundNat`, ו-`ClassifyIpv4Fragment` מפיל פרגמנטים חיצוניים Fail-Closed.
  - `MED-36`: `MarkSocketOpen`, sliding TTL (`24h`) ו-LRU שמעדיף פינוי לא-מוצמדים ב-`ReverseNatTable`.
- **סוכן D (`ProcessAuthenticator.cs`, `ProcessCorrelationTable.cs`, `SocketContextCapture.cs`)**:
  - `MED-37`: מפתח קאש SHA-256 + אורך קובץ (עמידות ל-Timestomping), ידית `SafeFileHandle` אחידה ופינוי FIFO חסום במקום `Clear()`.
  - `MED-38`: תמיכת `SysWOW64`/`servicing`/`WinSxS` ואימות שרשרת Root + Code Signing EKU עבור תעודות `CN=Microsoft*`.
  - `MED-39`: `TryRemove(KeyValuePair)` מבוסס ערך ב-`EnsureCapacity` וניקוי מפתח UDP Wildcard (`0.0.0.0` / `::`) ב-`EventSocketClose`.
