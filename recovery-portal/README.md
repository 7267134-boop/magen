# פורטל השחזור המאובטח של מגן 3.2 מאוחד (`MAGEN-R2`)

## אזהרת אבטחה קריטית ושינויים מ-2.6.2 (`[R07-P0-05]`)
בגרסה `2.6.2`, פרוטוקול `MAGEN-R1` איפשר לכל גורם שיודע את כתובת ה-`EXEC_URL` לשלוח אתגר שרירותי עם כתובת אימייל משלו ולקבל חתימת RSA-2048 תקפה (Signing Oracle), וכן לרוקן את מכסת 100 המיילים היומית של Gmail בתוך שניות.

ב-**Magen 3.2 Unified** הוטמעו 4 שכבות הגנה מחייבות:
1. **פרוטוקול `MAGEN-R2` (אימייל נאמן מוצפן ב-`RSA-OAEP-SHA256`):** כתובת הנאמן מוצפנת מקומית במפתח הציבורי של שרת השחזור בתוך קוד האתגר עצמו.
2. **נעילה אטומית `LockService.getScriptLock().waitLock(5000)`:** מונעת מרוצי תהליכים (`TOCTOU`) על מוני Rate-Limit ו-Nonce.
3. **הגנת מכסת Gmail יומית (`MAX_DAILY_EMAILS = 85`) ו-Cooldown של 15 דקות לנאמן.**
4. **אימות `MAGEN_PORTAL_HMAC_SECRET`:** הגדרת מפתח HMAC של 256 ביט ב-Script Properties חוסמת לחלוטין בקשות לא מורשות להצפת הפורטל.

## שלבי פריסה
1. הפק זוג מפתחות ומפתח HMAC:
   ```bash
   python3 tools/generate_recovery_keypair.py
   ```
2. העתק את `generated_keys/recovery_public.pem` אל `%ProgramData%\Magen\secrets\recovery_public.pem` (הרשאות `SYSTEM` בלבד).
3. הדבק ב-Google Apps Script -> **Project Settings -> Script Properties**:
   - `MAGEN_RSA_PRIVATE_KEY_PEM` = תוכן `recovery_private.pem`
   - `MAGEN_PORTAL_HMAC_SECRET` = תוכן `portal_hmac_secret.txt`
4. מחק מיד את `recovery_private.pem` ו-`portal_hmac_secret.txt` מהמחשב המקומי.
5. פרוס את `Code.gs` והעדכן את `APPS_SCRIPT_WEBAPP_URL` ב-`recovery-portal/index.html`. להיקפים גבוהים מ-85 שחזורים/יום מומלץ להעביר את אותו ה-Handler ל-Cloudflare Worker + Resend/AWS SES.
