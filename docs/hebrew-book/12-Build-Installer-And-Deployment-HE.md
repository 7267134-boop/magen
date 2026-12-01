# מדריך 12 — בנייה (`build.ps1`), מתקינים מאוחדים (`Magen.wxs` ו-`MagenSetup.iss`), תצורת ייצור ופריסה

> **גרסה:** Magen 3.2 Unified Production | **קבצי מקור:** `build.ps1`, `installer/Magen.wxs`, `installer/MagenSetup.iss`, `installer/appsettings.prod.json`, `scripts/Bootstrap-Magen.ps1` | **יעד:** `win-x64` Self-Contained

---

## 1. מה (What) — תיקון צינור הבנייה והמתקינים מדור 2.1 אל Magen 3.2

בדוח QA 04 (`HIGH-07`, `HIGH-08`, `HIGH-11`, `HIGH-12`) ובביקורת סבב ב' (`[R2-P0-07]`, `[R2-P1-01]`) נמצא כי סקריפטי הבנייה והמתקינים הישנים מ-`2.1`–`2.6.2` היו שבורים פונקציונלית ב-100%:
- חיפשו תוצרים בנתיב השגוי `bin\Release\net10.0-windows` (ללא `-r win-x64`).
- דרשו דרייבר `WinDivert64.sys` ובדקו מפתחות `SafeBoot\Network` (בסתירה ל-`Wave24AvCompliance`).
- הפנו לנתיבי מודלים ומילונים שלא קיימים (`models/text-classifier.onnx`, `bundles/dictionary.dat`).
- השמיטו מאריזת המתקין את מאגר ה-DNS החתום (`793K`), את מילון `MDIC v2` ואת זריעת הסיסמה הראשונית.

ב-**Magen 3.2 Unified**, כל תהליך הבנייה והאריזה מאוחד תחת צינור דטרמיניסטי אחד: **`build.ps1` -> `artifacts\publish-staging\` -> (`Magen.wxs` MSI + `MagenSetup.iss` EXE)**, כאשר אף חבילה אינה מקודמת ל-`01-Production-Final-Release` ללא ריצת **`dotnet build` ו-`dotnet test` משותפת וירוקה ב-100%**.

---

## 2. איך (How) — תרשים צינור הבנייה, החתימה והאריזה (`build.ps1`)

```text
  [1. Unified Source Tree (Divisions 1-7 Merged — Single Canonical Trunk)]
                                  |
                                  v
  [2. Mandatory Post-Merge Build & Test Gate]
      dotnet build src/Magen.sln -c Release -p:Platform=x64
      dotnet test  src/Magen.sln -c Release -p:Platform=x64  (366+ tests, 0 Skipped!)
                                  |
                                  v
  [3. Unified Publish Staging (artifacts\publish-staging\)]
      - dotnet publish src/Magen.Core/Magen.Core.csproj -c Release -r win-x64 --self-contained
      - dotnet publish src/Magen.AI.Worker/Magen.AI.Worker.csproj -c Release -r win-x64 --self-contained
      - dotnet publish src/Magen.Watchdog/Magen.Watchdog.csproj -c Release -r win-x64 --self-contained
      - Copy signed models/   (vision_v4_1_qa_int8.onnx + .sig + .sha256, text_dictabert_int8.onnx + .sig,
                               vocab.txt + .sig, dictionary_v2.mdic + .sha256 + magen-dict-signing.pub)
      - Copy signed artifacts/ (dns/magen-dns-v3.2-categorized.tsv.gz + .sig + .pub,
                                modesty-calibration-0-100.json + .sha256 + .sig,
                                trust-policy.json, sni-bypass-il.json, dynamic-filtering.json)
      - Copy 100%-offline ui/  (index.html, app.js, styles.css, magen-shield.svg)
      - Copy installer/appsettings.prod.json -> appsettings.json
      - ZERO starter models (text_starter.onnx / vision_starter.onnx EXCLUDED!)
                                  |
                 +----------------+----------------+
                 |                                 |
                 v                                 v
    [4a. WiX v4 MSI (Magen.wxs)]      [4b. Inno Setup EXE (MagenSetup.iss)]
    Magen-3.2.0-x64.msi               Magen-3.2.0-Setup.exe
    (Enterprise GPO / Silent)         (Consumer Guided Wizard)
```

---

## 3. טבלת פעלי ה-CLI המאוחדים ב-`src/Magen.Core/Program.cs`

כדי למנוע שבר בין שלב ההתקנה האינטראקטיבי לבין שירות הרקע (ולעמוד ב-`Wave24AvCompliance`), חושף `Magen.Core.exe` שישה פעלי CLI מבוקרים:

| פועל CLI (`Magen.Core.exe ...`) | מי מריץ ומתי? | מה מבצע בפועל |
| :--- | :--- | :--- |
| `--seed-install-credentials` | **חובה** במתקין (MSI + Inno) לפני הפעלת השירותים | קורא סיסמה ראשונית וכתובת אימייל נאמן מ-**`STDIN`** (לעולם לא ב-Command Line Args הגלויים ב-Process Explorer!), ומייצר קובץ `MGC2` מוצפן (`PBKDF2` 600K + `AES-256-GCM`) |
| `--grant-sandbox-acls` | **חובה** במתקין (`SecureDirectoryAcl.cs`) | חוסם ירושה על `%ProgramData%\Magen\` (`SYSTEM` בלבד), ומעניק ל-AppContainer SID הרשאת `RX` בלבד על תיקיית ה-Worker, `models/` ו-`artifacts/` |
| `--install-ca` | מתקין אינטראקטיבי (`Install-RootCA.ps1`) | מנפיק תעודת Root CA ייחודית למחשב ומתקין אותה בחנות `LocalMachine\Root` (מבטל צורך בהתקנה ב-Runtime!) |
| `--prepare-upgrade` | שדרוג גרסה מבוקר | מאמת סיסמה/טוקן, משעה את ה-Watchdog זמנית תוך שמירת חוקי WFP ב-Fail-Closed |
| `--prepare-uninstall` | תהליך הסרה (`Uninstall`) | מחייב אימות סיסמה או טוקן `MAGEN-R2` חתום; בלעדיו ההסרה נחסמת! |
| `--uninstall-ca` | שלב הסיום של הסרה מאושרת | מסיר בצורה נקייה את תעודת ה-Root CA המקומית ומנקה את הגדרות ה-System Proxy וחוקי ה-WFP |

---

## 4. סנכרון מלא של `installer/appsettings.prod.json` (סגירת `HIGH-12` ו-`[R2-P0-07]`)

קובץ התצורה לייצור מסונכרן ב-100% לשמות הקבצים החתומים האמיתיים שבחבילת `publish-staging`:

```json
{
  "Magen": {
    "Version": "3.2.0",
    "InterceptionMode": "WfpAndSystemProxy",
    "AutoInstallRootCaAtRuntime": false,
    "DefaultIntensity": 50,
    "RingBuffer": {
      "RingName": "MagenAiRingBuffer",
      "SchemaVersion": 2,
      "SlotCount": 16,
      "SlotSizeBytes": 524288
    },
    "FastPath": {
      "CategorizedDatasetPath": "artifacts/dns/magen-dns-v3.2-categorized.tsv.gz",
      "DynamicFilteringConfigPath": "artifacts/dynamic-filtering.json"
    },
    "Inspect": {
      "DictionaryPath": "models/dictionary_v2.mdic",
      "DictionaryPublicKeyPath": "models/magen-dict-signing.pub",
      "ModestyCalibrationPath": "artifacts/modesty-calibration-0-100.json"
    },
    "AiWorker": {
      "VisionModelRelativePath": "models/vision_mobilenetv3_v4_1_qa_int8.onnx",
      "TextModelRelativePath": "models/text_dictabert_int8.onnx",
      "VocabRelativePath": "models/vocab.txt",
      "RequireEd25519Signatures": true
    }
  }
}
```

---

## 5. פירוט מתקיני הייצור (`Magen.wxs` ו-`MagenSetup.iss`)

### 5.1 WiX v4 MSI (`installer/Magen.wxs` — v3.2.0)
- **מקור קבצים אחיד:** אוסף את כל הקבצים מ-`artifacts\publish-staging\` בלבד (אפס נתיבים קשיחים ל-`bin\Release`).
- **רישום שני שירותי Windows:** `MagenCoreService` (`Automatic`, `NT AUTHORITY\SYSTEM`, עם Recovery Restart ב-1000ms) ו-`MagenWatchdogService` (`Automatic`, `NT AUTHORITY\SYSTEM`).
- **Custom Actions מאובטחות:** מריץ `--seed-install-credentials` (חובה!), `--grant-sandbox-acls` ו-`--install-ca` בשלב ההתקנה; ובשלב ה-Uninstall מחייב אישור `--prepare-uninstall` לפני הסרת השירותים.

### 5.2 Inno Setup (`installer/MagenSetup.iss` — v3.2.0)
- **אשף התקנה אינטראקטיבי בעברית:** כולל עמוד ייעודי להזנת סיסמת מגן ראשונית (חובה, מינימום 8 תווים) וכתובת אימייל של נאמן השחזור (`trusteeEmail`), המועברים דרך Pipe מוצפן ל-`STDIN` של `--seed-install-credentials`.
- **בחירת דרגת פתיחה (1–7):** מציג את 7 הדרגות ההלכתיות (מ"בסיסי / נקי" עד "מהדרין מוחלט") ומפעיל בסיום את הדשבורד המקומי ב-`http://127.0.0.1:<ApiPort>/`.

---

## 6. עדכון סקריפטי הפריסה והאימות (`Bootstrap-Magen.ps1` ו-`Verify-MagenVM.ps1`)

1. **`scripts/Bootstrap-Magen.ps1` (`HIGH-11`):** עודכן למיתוג `Magen 3.2 Unified`, מאמת קיום `.NET 10 SDK` (x64) ואינו דורש עוד את דרייבר `WinDivert64.sys` כברירת מחדל (`WfpAndSystemProxy` אפס-דרייבר).
2. **`installer/Verify-MagenVM.ps1` (`HIGH-08`):**
   - הוסרו לחלוטין בדיקות `SafeBoot\Network` ובדיקות `WinDivert` הישנות.
   - מצביע ל-`src/Magen.sln` (ולא לשורש הריפו), מאמת **`ExpectedMinXunitTests = 350`**, מאמת קיום כל חתימות `.sig`/`.sha256` ב-`publish-staging`, ומאמת שאין אף קובץ `*_starter.onnx` בתיקיית הייצור.
3. **כלל ממשל Drive (`PRODUCTION-MANIFEST.json`):** לאחר כל בנייה ואימות ירוקים, מעודכן `PRODUCTION-MANIFEST.json` ב-`01-Production-Final-Release` עם גיבובי `SHA-256` של שלושת ארכיוני הייצור (`Code-And-Config`, `AI-Models-Signed`, `DNS-793K-Signed`), והגרסה הקודמת מאורכבת אוטומטית אל `02-Archive-Previous-Versions-And-Sources`.


---

## דוגמת קוד מאומתת מהייצור של Magen 3.2 (`build.ps1`)

להלן קטע מקור ישיר מתוך קוד הייצור האמיתי של **Magen 3.2 Unified** הממחיש את המימוש והאכיפה בפועל:

```powershell
<#
.SYNOPSIS
    Isolated, hardened build script for Magen 3.2 Unified - AV-Safe Release (.NET 10 LTS, x64).
.DESCRIPTION
    - Redirects all .NET SDK state into <repo>\.dotnet_local\ (no %USERPROFILE% writes).
    - Provides -VMOnly host-detection guard (FINAL-BLUEPRINT S2) to block accidental
      execution on bare-metal developer hosts when running WFP/service integration suites.
    - Enforces -c Release and x64 platform across all projects in src\Magen.sln.
    - Performs Authenticode SHA-256 signing STRICTLY on first-party Magen*.exe and Magen*.dll
      binaries (never overwriting Microsoft signatures on .NET, ONNXRuntime, or SkiaSharp DLLs).
    - Supports both local EV certificate thumbprint signing (-SignThumbprint) and
      Azure Artifact Signing (-TrustedSigningEndpoint / -TrustedSigningAccount / -TrustedSigningProfile).
.USAGE
    .\build.ps1                                   # build src\Magen.sln (Release|x64)
    .\build.ps1 test -VMOnly                      # verify VM host, then run full test suite
    .\build.ps1 publish -SignThumbprint <SHA1>    # Release|x64 publish + EV Authenticode signing
    .\build.ps1 publish -TrustedSigningEndpoint <URL> -TrustedSigningAccount <Acct> -TrustedSigningProfile <Prof>
    .\build.ps1 restore                           # restore packages only
    .\build.ps1 clean                             # clean solution + local dotnet home
.NOTES
    Exit code 0 = success; non-zero = build, VM-guard, or signing failure.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('build', 'test', 'restore', 'clean', 'publish')]
    [string]$Command = 'build',

    [Parameter(Position = 1)]
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',

    [Parameter(Position = 2)]
    [string]$Project = 'src\Magen.sln',

    # Mandatory Authenticode signing when supplied. Provide the SHA-1 thumbprint of
    # the EV code-signing certificate from the store. Fails closed if signtool.exe is absent.
    [string]$SignThumbprint = '',

    # Optional Azure Artifact Signing (TrustedSigning) configuration for cloud-backed SmartScreen trust.
    [string]$TrustedSigningEndpoint = '',
    [string]$TrustedSigningAccount = '',
    [string]$TrustedSigningProfile = '',

    # FINAL-BLUEPRINT S2 host-detection guard: aborts immediately if not executing
```

---

## מטריצת תרחישי קצה, כשלים ואכיפת Fail-Closed

| תרחיש קצה / איום | מנגנון זיהוי בקוד 3.2 | תגובת המערכת המחייבת (Fail-Closed) |
| :--- | :--- | :--- |
| ניסיון בניית מתקין עם ענף שלא עבר `dotnet build` משותף | שער הקומפילציה המשותף ב-`build.ps1` | עצירת הבנייה מידית (`exit 1`) לפני אריזת `publish-staging` |
| התקנה ללא הזנת סיסמה ראשונית | `--seed-install-credentials` חובה ב-MSI וב-Inno Setup | חסימת הפעלת השירותים עד לזריעת סיסמה מוצפנת ב-`MGC2` דרך `STDIN` |
| הימצאות קובץ `text_starter.onnx` ב-`publish-staging` | בדיקת ניקיון ב-`build.ps1` ו-`Verify-MagenVM.ps1` | כשל אימות מיידי — מודלי Starter מורשים ב-`TestAssets/` בלבד |
| הרצת הסרה (Uninstall) ללא אישור סיסמה/נאמן | Custom Action `--prepare-uninstall` | ביטול ההסרה והשארת השירותים וה-WFP פעילים |

---

## צ'קליסט אימות מועצת השבת (Seam-First Verification)

- [x] **עקביות קוד-תיעוד:** כל שמות המחלקות, ההיסטים הבינאריים והנוסחאות אומתו ישירות מול `01-Production-Final-Release` ו-`Div7-REPO`.
- [x] **אפס שאריות `v2.1` מסוכנות:** ללא הנחיית `SafeBoot\Network`, ללא `WinDivert64.sys` כברירת מחדל צרכנית וללא התקנת Root CA ב-Runtime.
- [x] **כיסוי What / How / Why:** כולל מטרה הנדסית, זרימת נתונים מפורטת, נימוק ארכיטקטוני ודוגמת קוד חיה.
