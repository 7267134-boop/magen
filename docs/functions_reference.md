# רפרנס פונקציות מרכזיות – מערכת Magen

מסמך זה מרכז ומסביר את כל הפונקציות המרכזיות (מתודות חשיבות) בכל אחת מהמחלקות במערכת, בחלוקה לפי פרויקטים וספריות.

---

## 1. Magen.Shared (ספרייה משותפת)

### מחלקת `SecurityDescriptorHelper` (הגנת שירותים)

- **`HardenServiceSecurity(string serviceName)`**: קוראת ל-API של חלונות (`Advapi32.dll`) כדי להוסיף הרשאת ה-Deny ל-Administrators (מונעת `Stop`, `Delete` ו-`Create` של השירות).
- **`RestoreServiceSecurity(string serviceName)`**: מסירה את הגבלת ההרשאה (נקראת אך ורק בעת הסרת התקנה לגיטימית עם סיסמה).
- **`ReadServiceSddl / ApplyServiceSddl`**: פונקציות עזר הפונות למערכת ההפעלה לקריאה וכתיבה של מחרוזות אבטחה (SDDL).

### מחלקת `WmiProcessMonitor` (זיהוי קריסות דינמי)

- **`Start() / Stop()`**: מנוי וביטול מנוי לאירועי WMI בעזרת שאילתת `ManagementEventWatcher` שמאזינה לאירוע `Win32_ProcessStopTrace`.
- **`OnProcessStopped(object sender, EventArrivedEventArgs e)`**: נקראת אוטומטית ברגע שתהליך שהוגדר מראש נופל, ומפעילה אותו מחדש מיידית דרך פקודת רשת (`sc start`).

---

## 2. Magen.WatchdogService (שירות השמירה)

### מחלקת `Worker` (לולאת שירות הרקע)

- **`ExecuteAsync(CancellationToken)`**: נקודת ההתחלה, מפעילה את הרכיבים: מאזין WMI והאזנה ל-Heartbeat מתמשך.
- **`MonitorHeartbeatAsync(CancellationToken)`**: מתחברת כ-Client ל-Named Pipe שה-Core פותח, קוראת את הודעות ה-`HEARTBEAT` ומאפסת טיימר פנימי. אם הטיימר חורג (ה-Core תקוע), היא יוזמת הפעלה מחדש.
- **`RestartCoreService()`**: מוודאת שהתהליך הישן מושמד (קריאה ל-`Process.Kill`) ולאחר מכן מפעילה מחדש באמצעות `sc.exe start MagenCore`.

---

## 3. Magen.CoreService (השירות המרכזי "המוח")

### מחלקת `Worker` (מחזור החיים הרשמי של השירות)

- **`ExecuteAsync(CancellationToken)`**: אחראית להפעיל את הרכיבים על פי סדר קשוח (Phases): קישוח SDDL (קריאה אחת), הפעלת IPC (קוצב לב והאזנת ניהול), נקיטת יוזמה של WFP (חסימת בסיס), הרצת משברי פרוקסי (Web ו-DNS), ולסיום האזנת יירוטים חכמה (WinDivert).
- **`StopAsync(CancellationToken)`**: אחראית על פירוק מסודר של כל המתמשקים. מנקה את ה-`WfpManager` (אשר מסיר את היתרי הרשת ומחזיר את המערכת לאינטרנט חסום), מבטלת WinDivert ומנקה Handles ואובייקטי רישום.

### תיקיית `Wfp` (Windows Filtering Platform)

#### מחלקת `WfpManager`

- **`Initialize()`**: מוסיפה את חוקי החסימה הקבועים (Persistent Block Filters) שפועלים על בסיס GUIDs קבועים. לאחר מכן פותחת את שער המעבר הדינמי (Permit Filters) לניתוב.
- **`BeginTransaction() / CommitTransaction() / AbortTransaction()`**: שימוש בטרנזקציות WFP (יבוא מ-`WfpNative`) כדי להבטיח הוספת חוקים קריטית ללא שיבושים.
- **`AddFilter() / CleanupPersistentFilters()`**: עוזרות לנהל את החוקים, במיוחד בהסרה תקינה בסוף.

### תיקיית `Network` (יירוט והתאמת תהליכים)

#### מחלקת `ContextInterceptor`

- **`Start()`**: פותחת אינטראקציית Socket (דרך WinDivert, ברמת WINDIVERT_LAYER_SOCKET).
- **`CaptureLoop()`**: מאזינה ברקע לפעילות של פתיחת קשר. משתמשת ב-`WinDivertRecv` כדי לחלץ את ה-PID ואז דוגמת מ-`ProcessAnalyzer` ומזריקה את הכל אל `ProcessCorrelationTable`.

#### מחלקת `NetworkInterceptor`

- **`Start()`**: פותחת את פעילות הרשת בפועל ברמת WINDIVERT_LAYER_NETWORK (IPv4/IPv6 הכללי).
- **`CaptureLoop()`**: מקבלת את החבילה. מכאן יש ניתוב חכם.
- **`HandleNetworkPacket()`**:
    1. QUIC Deflection – אם חבילה יוצאת כ-UDP על פורט 443, היא מושמטת ומאלצת את הדפדפן להתחבר ב-TCP מחדש.
    2. DNS Sinkhole – אם זו שאלת DNS (פורט 53), פונקציית העזר `ProxyRouter.MutateUdpToProxy` מזייפת את היעד לכתובת פרוקסי ה-DNS המקומי.
    3. Proxy Redirection (NAT) – מצליבה PID ל-URL מ-`ProcessCorrelationTable`. אם המשתמש הוא מאובטח (לא "מערכת צידית" ללא מסך), היא מזמינה ב-`ProxyRouter` שינויים בפועל ליעד חבילת ה-TCP אל `127.0.0.1:8080`, ושומרת Reverse-NAT כדי לדאוג לחזרת המידע כייאות.
- **`ApplyForwardNat() / PerformReverseNatIfRequired()`**: הפעולות ההופכיות שמאפשרות לתעבורה לחזור למחשב בלי שהדפדפן ישים לב שהתבצע MITM.

#### מחלקת `ProxyRouter`

- **`MutateToProxy() / MutateToClient() / MutateUdpToProxy()`**: פונקציות סטטיות העושות מניפולציה מהירה (ברמת זיכרון Bytes). הן מחליפות כתובות יעד ומקור תוך שימוש ב-`BinaryPrimitives.ReverseEndianness` והנפקת פקודת Checksum מחודש כדי להימנע מפסילת החוקיות של כרטיס הרשת.

#### מחלקת `ProcessCorrelationTable`

- **`RegisterProcess(NetworkTuple, uint, bool)`**: מוסיפה לתוך `ConcurrentDictionary` את הרישום של ה-PID החדש והאם הוא "נסתר" (Headless).
- **`TryGetProcess(NetworkTuple, out uint, out bool)`**: מחזירה O(1) את חתימת התהליך.
- **`EvictStaleEntries()`**: נקראת דרך System.Threading.Timer כדי לנקות את המילון מזיהויים שעברו 60 שניות.

### תיקיית `Proxy` (ניתוח חסימת MITM ו-DNS)

#### מחלקת `ProxyManager`

- **`Start() / Stop()`**: מנהלות את מנוע Titanium.
- **`OnBeforeRequest(object, SessionEventArgs)`**: מבצעת את הפרוטוקול המקצה "Fast-Path". אם סוג התוכן אינו רלוונטי לסינון (לדוגמה קובץ בינארי מעל 15MB) או שהיעד שייך לתהליך מערכת ללא ממשק (Headless), היא מפעילה את `Stream Passthrough` ומוותרת על ניתוח פנימי כדי לשמור על ביצועי מחשב.
- **`OnRequest(object, SessionEventArgs)`**: לוכדת תוכן של דפים רלוונטיים, מפיקה טקסט (לכיוון העתידי של הזרקתו ל-AI חכם מתערב).

#### מחלקת `DnsProxyManager`

- **`ListenLoop()`**: מנהלת שרת UDP עזר שמקבל פניות ספק מזויפות מ-`NetworkInterceptor`.
- **`ParseDnsDomain(byte[])`**: מבצעת פיענוח מהימן לתחביר הבינארי הקיים בחלונות הודעת DNS (ומגינה מקריסות באמצעות Bounds Check).
- **`CreateSinkholeResponse()`**: במידה והאתר נמצא ב-`BlacklistedDomains`, מייצרת כתובת רשת רשמית שמחזירה `0.0.0.0` לחסימת הפעילות של התוכנה הפונה.
- **`ForwardToRealDns()`**: למול אתרים תקינים, יוצרת קליינט UDP חדש והודפת את הבקשה לאינטרנט החופשי חזרה.

### תיקיית `SystemLayer` (חיבור תפעולי חלונות)

#### מחלקת `ProcessAnalyzer`

- **`HasVisibleWindow(uint processId)`**: שולפת מהסל או בודקת מול המערכת. היא עושה שימוש בקריאות Win32 כדי להסיק האם תוכנה מסוימת מקושרת לממשק תצוגה שסביר ויגלש בו בן אדם.
- **`EnumWindowsCallback`**: מופעלת על ידי `EnumWindows` של חלונות לעבור חלון אחר חלון במחשב לפיקוח.

#### מחלקת `HeartbeatEmitter`

- **`EmitterLoopAsync()`**: צינור NamedPipe שמפיץ בקצב קבוע מחרוזת של `HEARTBEAT|[זמן נוכחי]` כעדות חיות עבור ה-WatchdogService.

#### מחלקת `IpcCommandListener`

- **`HandleUninstallAsync()`**: מאזינה ברשת פנימית לקבלת סיסמת ביטול אישור אדמיניסטרטור. מעבירה למבחן `VerifyPassword`. באם הוכחה, היא מתירה בזהירות את הנעילות (SDDL), מוחקת את פילטרי החסימה, סוגרת את ה-Watchdog, ועוצרת בצורה חלקה את שירות הליבה דרך `_appLifetime.StopApplication()`.
