# בדיקת Magen v3.7.3 ב-Windows Sandbox (ללא השפעה על המחשב המארח)

קובץ התבנית [`MagenTest.wsb.template`](MagenTest.wsb.template) מאפשר להריץ את קובץ ההתקנה `MagenSetup-3.7.3-x64.exe` בתוך **Windows Sandbox** מבודד (`ReadOnly=true` על תיקיית המקור, `ProtectedClient=Enable`, ללא Clipboard מהמארח).

## 1. דרישות מקדימות
1. מערכת **Windows 11 Pro / Enterprise / Education** עם **Windows Sandbox** פעיל ב-Windows Features (ב-Windows 11 Home יש להשתמש ב-VM רגיל כגון Hyper-V/VirtualBox).
2. הורדת ה-Artifact `magen-3.7.3-windows-ci-results` מהריצה הירוקה האחרונה של `magen-windows-ci.yml` ב-GitHub Actions.
3. חילוץ `installer-output\MagenSetup-3.7.3-x64.exe` אל `C:\MagenSandboxDrop\` (ומומלץ להעתיק לשם גם את `installer\Verify-MagenVM.ps1`).
4. העתקת `MagenTest.wsb.template` אל `MagenTest.wsb` על שולחן העבודה והרצתו בדאבל-קליק.

## 2. צ'קליסט בדיקה בתוך ה-Sandbox
1. פתח את `MagenDrop` על שולחן העבודה בתוך ה-Sandbox והפעל את `MagenSetup-3.7.3-x64.exe` (אם SmartScreen קופץ עבור בניית CI לא-חתומה ב-EV, לחץ *More info -> Run anyway*).
2. בדוק ששירותי הליבה עלו ושמודל Vision v7.0 החתום נפרס:
   ```powershell
   Get-Service MagenCore, MagenWatchdog
   Get-ChildItem "C:\Program Files\Magen\models\magen-vision-v7.0-ultra-int8-fast.onnx*"
   ```
3. אמת את ממשק הבקרה ואבטחת ה-API (שימו לב: `/api/status` דורש כותרת CSRF `X-Magen-Token` ומחזיר בכוונה `401 Unauthorized` Fail-Closed לבקשות ללא טוקן):
   ```powershell
   # דשבורד ציבורי מקומי (HTTP 200)
   Invoke-WebRequest http://127.0.0.1:8099/ -UseBasicParsing
   # /api/status ללא X-Magen-Token חייב להידחות ב-401 Unauthorized:
   try { Invoke-WebRequest http://127.0.0.1:8099/api/status -UseBasicParsing } catch { $_.Exception.Response.StatusCode }
   # לאחר קבלת sessionToken מ-POST /api/auth/session-token:
   # Invoke-WebRequest http://127.0.0.1:8099/api/status -Headers @{ 'X-Magen-Token' = $token } -UseBasicParsing
   ```
   ופתח בדפדפן את `http://127.0.0.1:8099/`.
4. בדוק התאוששות Watchdog והסרה נקייה דרך *Settings -> Apps* (עם סיסמת ההתקנה / Offline Recovery Key). בסגירת חלון ה-Sandbox הכול נמחק אוטומטית.
5. **הערה:** Windows Sandbox אינו שומר מצב אחרי Restart; לבדיקת עלייה לאחר אתחול מערכת הפעלה (Boot / Fail-Closed), יש לבדוק במכונה וירטואלית (Hyper-V VM עם Checkpoint).
