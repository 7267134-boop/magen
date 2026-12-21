# פסק מועצת השבת — SCR-20261221-03 (Wave 03 Hardened v2: Interception Layer WFP, SystemProxy, WinDivert, Trust Ledger & LOLBins)

- **משימה:** Magen v3.7.3 -> v3.8.0 Zero-Defect — Wave 03 Hardened v2 (13 באגים: 4 CRITICAL, 9 HIGH + 8 הקשחות Red-Team)
- **תאריך:** 2026-12-21
- **סטטוס:** חתום (5/5 — 100% קונצנזוס)
- **Patch SHA-256 מאומת:** `c9c346f46dffcf0465ad4e9b36c2476603f3bae84329942f5ab963cee34cb556`

---

## 1. מה בוצע (What) ואיך זה עובד (How)

### Lane A — `WfpFailClosedManager.cs`
- **`CRIT-17`:** מעבר לפילטרי WFP עמידים (`Persistent`) למניעת Fail-Open בקריסת תהליך, עם מפתחות WFP דטרמיניסטיים.
- **`CRIT-18`:** היתר DNS מדויק למסלול ה-Sinkhole וחסימת עקיפות QUIC/DoT/DoQ.
- **`HIGH-23`, `HIGH-24`, `HIGH-25`, `HIGH-26`:** ביטול `Weight 5 PERMIT` גורף, הקשחת `AddDhcpPermit` (Fail-Closed ל-`svchost.exe` בלבד), תיקון סדר ה-teardown ב-`CleanupPersistentFilters` למניעת `FWP_E_IN_USE`, ותיקון משקלי היתר במצב WinDivert.

### Lane B — `SystemProxyConfigurer.cs`
- **`HIGH-27` + הקשחות Red-Team:** תמיכת Entra ID / Azure AD (`S-1-12-1-*`), התאמת טוקן מדויקת ומניעת deadlock בהגדרת/שחזור הפרוקסי.

### Lane C — `WinDivertBoundary.cs`, `SocketContextCapture.cs`, `ProcessCorrelationTable.cs`
- **`CRIT-19`, `HIGH-28`, `HIGH-29`, `HIGH-30`:** רישום סינכרוני של self-outbound sockets עם TTL+Evict למניעת לולאת העצמי, תיקון סדר מילות IPv6 של WinDivert 2.2 (LSW-first) + מעבר Extension Headers + `::ffff:127.0.0.0/104`, מימוש TCP/UDP loopback probe עם אימות DNS TxId, והוספת Circuit Breaker ב-WinDivert/SocketCapture.

### Lane D — `TrustClassifier.cs`, `PersistentSignedProcessTrustLedger.cs`, `artifacts/trust-policy.json`
- **`CRIT-20`, `HIGH-31`:** ביטול fallback טקסט גלוי ל-`.key`, הגבלת ACL ל-SYSTEM בלבד, Thumbprint pinning, נרמול `\\?\` ו-NTFS ADS, וסנכרון מלא של 63 חוקי LOLBins (כולל WebView2) ב-`artifacts/trust-policy.json`.

---

## 2. הערות תפרים לגלים הבאים ואימות
- חיווט `RegisterSelfOutboundSocket` מ-`Magen.Core`, ברירת-מחדל `isConsumerDevice`, ומאזין `:53` בצד Core/Proxy מתוכננים לגל 04+.
- כיסוי מלא באמצעות 5 קובצי טסטים חדשים: `Wave03_AgentA..D_*.cs` ו-`Wave03_RedTeam_HardeningV2Tests.cs`.

---

## 3. תיקון תאימות Windows-Native (מאומת על Windows 11 x64 Release)
- **`PersistentSignedProcessTrustLedger.cs`:** ב-`TryApplySystemOnlyDirectoryAcl` ו-`TryApplySystemOnlyFileAcl`, תחת `NT AUTHORITY\SYSTEM` נשמרת נעילת `LocalSystemSid`-ONLY מוחלטת, ובתהליך שאינו `SYSTEM` (כגון ריצת טסטים/CI) מצורף אך ורק ה-SID של הבעלים הנוכחי (`currentId.User`, ללא `Users`/`Everyone`/`Administrators`) למניעת נעילה-עצמית לפני `Flush()`.
- תוצאה על Windows Release x64: `492/492` עברו (`0 Failed, 0 Skipped`).
- **`WinDivertBoundary.ProbeUdpLoopbackAsync`:** שודרג משאילתת `QDCOUNT=0` (שנדחית בשקט ע"י `DnsSinkholeResponder.ParseQueryDomain` וגורמת ל-timeout של 1500ms ולעצירת `OpenDynamicPermits` ב-Phase 5) לשאילתת RFC 1035 תקינה (`QDCOUNT=1`, `probe.magen.local`, `QTYPE=65 HTTPS`) שמקבלת תשובת NODATA מקומית מיידית מ-`DnsSinkholeResponder` ללא תלות ברשת חיצונית גם תחת WFP `DENY-ALL`.
