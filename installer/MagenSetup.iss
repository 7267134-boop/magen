; ============================================================================
; Magen 3.7.3 Unified — Production Offline Windows Installer (Inno Setup 6/7)
; What/How/Why (Round 2 Hardened Fix 03 + Wave 44 Offline VM Hardening):
;   - Version 3.7.3, reads unified ..\artifacts\publish-staging\ from build.ps1 publish
;   - 100% Offline Self-Contained Installer:
;       * Self-contained .NET 10 win-x64 runtime (ZERO .NET download required)
;       * Optional bundled Microsoft Visual C++ 2015-2022 x64 Redistributable (#ifdef BundleVcRedist)
;         with automatic offline detection & silent install if vcruntime140_1.dll/msvcp140.dll is absent
;       * Compatible with Windows 10 1809+ / Windows 11 / Windows Server 2019-2025 (MinVersion=10.0.17763)
;   - Packages 100% of signed production assets:
;       * artifacts\dns\magen-dns-v3.2-categorized.tsv.gz + .sig + .sha256 + magen-dns-signing.pub
;       * artifacts\modesty-calibration-0-100.json + .sig + .sha256
;       * models\dictionary_v2.mdic + .sha256 + dictionary_v2.manifest.json + magen-dict-signing.pub
;       * models\magen-vision-v7.0-ultra-int8-fast.onnx + vision_mobilenetv3_v4_1_qa_int8.onnx +
;         text_dictabert_int8.onnx + v3.6-production fallback models (all Ed25519 signed)
;   - Mandatory Pascal Script Wizard Page (CredentialsPage) collecting Admin Password
;     (min 8 chars + confirm), Trustee Email (required, validated), and Initial Intensity (0-100).
;   - Pipes the 3 lines to Magen.Core.exe --seed-install-credentials strictly via Windows
;     Anonymous Pipe (CreatePipe + CreateProcessW STARTF_USESTDHANDLES -> STDIN) BEFORE
;     starting MagenCore and MagenWatchdog — ZERO command-line passwords, ZERO temp files,
;     ZERO PowerShell, and displays the generated OFFLINE_RECOVERY_KEY to the user!
;   - Safe uninstall via --prepare-uninstall (password OR offline recovery key)
;   - Installs native Windows Desktop Control Center (Magen.App.exe) with Start Menu & Desktop shortcuts
;   - Full AV/SmartScreen compliance (Compression=lzma2/normal, SolidCompression=no)
; ============================================================================

#ifndef AppVersion
  #define AppVersion "3.7.3"
#endif

#define AppName "Magen 3.7.3 Unified"
#define AppNameHe "מגן 3.7.3 מאוחד"
#define AppPublisher "Magen Security Project"
#define AppURL "https://github.com/magen-project/magen"
#define CoreExe "Magen.Core.exe"
#define WatchdogExe "Magen.Watchdog.exe"
#define WorkerExe "Magen.AI.Worker.exe"
#define AppExe "Magen.App.exe"
#define StagingDir "..\artifacts\publish-staging"

[Setup]
AppId={{7E3F9C2A-5B14-4E8D-9A60-4D4147454E32}
AppName={#AppNameHe}
AppVersion={#AppVersion}
AppVerName={#AppNameHe} ({#AppVersion})
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}
AppUpdatesURL={#AppURL}
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany={#AppPublisher}
VersionInfoDescription=Magen 3.7.3 Unified local content protection and network filtering service
VersionInfoProductName=Magen Content Protection
VersionInfoProductVersion={#AppVersion}

; Windows 10 1809+ / Windows Server 2019-2025 / Windows 11 x64
MinVersion=10.0.17763
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DefaultDirName={autopf}\Magen
DefaultGroupName={#AppNameHe}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=

UninstallDisplayName=הסרת {#AppNameHe}
UninstallDisplayIcon={app}\{#CoreExe}
OutputBaseFilename=MagenSetup-{#AppVersion}-x64
OutputDir=..\installer-output
Compression=lzma2/normal
SolidCompression=no
LZMAUseSeparateProcess=no
WizardStyle=modern
ASLRCompatible=yes
DEPCompatible=yes
CloseApplications=yes
RestartApplications=no
SignTool=magen_sign
SignedUninstaller=yes

[Languages]
Name: "he"; MessagesFile: "compiler:Languages\Hebrew.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
he.StatusVcRedist=מתקין רכיב Visual C++ x64 (אופליין, נדרש למנוע ה-AI)…
he.StatusRootCA=מתקין את תעודת השורש (Magen Local Filtering CA)…
he.StatusSandboxAcl=מגדיר הרשאות AppContainer Sandbox על תיקיית המודלים…
he.StatusCoreSvc=מתקין שירות ליבה (MagenCore)…
he.StatusWatchdogSvc=מתקין שירות השגחה (MagenWatchdog)…
he.StatusStartSvcs=מפעיל את שירותי מגן 3.7.3…
he.RunDashboard=הפעל את תוכנת השליטה והבקרה של מגן 3.7.3 (Magen.App)
he.CredPageTitle=הגדרת סיסמת מגן ונאמן התאוששות (חובה)
he.CredPageSubTitle=נתונים אלו נזרעים באופן מוצפן (DPAPI + MGC2) לפני הפעלת שירותי מגן 3.7.3.
he.CredPageDesc=הזן סיסמת ניהול (לפחות 8 תווים), כתובת אימייל של נאמן לשחזור סיסמה, ועוצמת סינון ראשונית (0-100):
he.CredPasswordLabel=סיסמת ניהול והסרה (מינימום 8 תווים):
he.CredConfirmLabel=אימות סיסמת ניהול:
he.CredEmailLabel=כתובת אימייל הנאמן (לשחזור MAGEN-R2):
he.CredIntensityLabel=עוצמת סינון ראשונית (0 עד 100, מומלץ 50):
he.CredErrPasswordShort=הסיסמה חייבת להכיל לפחות 8 תווים.
he.CredErrPasswordMismatch=הסיסמה ואימות הסיסמה אינם תואמים.
he.CredErrEmailInvalid=יש להזין כתובת אימייל תקינה של נאמן (הכוללת @ ודומיין).
he.CredErrIntensityInvalid=עוצמת הסינון חייבת להיות מספר שלם בין 0 ל-100.
he.CredSeedFailed=שגיאה קריטית בזריעת הסיסמה והגדרות מגן לפני הפעלת השירותים. ההתקנה נעצרה.
he.OfflineKeyTitle=שמור את מפתח השחזור הלא-מקוון (Offline Recovery Key)
he.OfflineKeyBody=שמור את מפתח השחזור הבא במקום בטוח (מפתח זה מוצג פעם אחת בלבד ומאפשר שחזור גם ללא אינטרנט):
he.UninstallAuthInvalid=סיסמת ההסרה שגויה (קוד יציאה 1). ההסרה הופסקה.
he.UninstallAuthEmpty=לא הוזנה סיסמה או שהאימות בוטל (קוד יציאה 2). ההסרה הופסקה.
he.UninstallAuthLockedOut=אימות ההסרה ננעל זמנית עקב ריבוי ניסיונות שגויים (קוד יציאה 3).
he.UninstallVerifierMissing=רכיב אימות ההסרה (Magen.Core.exe) לא נמצא.
en.StatusVcRedist=Installing Visual C++ x64 Runtime (offline, required for ONNX AI)...
en.StatusRootCA=Provisioning Magen Local Filtering CA...
en.StatusSandboxAcl=Granting AppContainer Sandbox Read/Execute ACLs...
en.StatusCoreSvc=Registering MagenCore service...
en.StatusWatchdogSvc=Registering MagenWatchdog service...
en.StatusStartSvcs=Starting Magen 3.7.3 services...
en.RunDashboard=Launch Magen 3.7.3 Desktop Control Center (Magen.App)
en.CredPageTitle=Configure Magen Password & Recovery Trustee (Required)
en.CredPageSubTitle=Credentials are seeded securely via STDIN (DPAPI + MGC2) before Magen 3.7.3 services start.
en.CredPageDesc=Enter an administrator password (at least 8 characters), a valid trustee recovery email, and initial filtering intensity (0-100):
en.CredPasswordLabel=Administrator / Uninstall Password (min 8 chars):
en.CredConfirmLabel=Confirm Password:
en.CredEmailLabel=Trustee Recovery Email (MAGEN-R2):
en.CredIntensityLabel=Initial Filtering Intensity (0-100, default 50):
en.CredErrPasswordShort=Password must be at least 8 characters long.
en.CredErrPasswordMismatch=Password and confirmation do not match.
en.CredErrEmailInvalid=Please enter a valid trustee email address (containing @ and domain).
en.CredErrIntensityInvalid=Initial intensity must be an integer between 0 and 100.
en.CredSeedFailed=Critical failure seeding Magen credentials before service startup. Installation halted.
en.OfflineKeyTitle=Save Your Offline Recovery Key
en.OfflineKeyBody=Store the following Offline Recovery Key in a safe place (shown once; enables offline password recovery):
en.UninstallAuthInvalid=Invalid uninstall password (exit code 1). Uninstall aborted.
en.UninstallAuthEmpty=No password entered or canceled (exit code 2). Uninstall aborted.
en.UninstallAuthLockedOut=Uninstall verification temporarily locked out (exit code 3).
en.UninstallVerifierMissing=Magen.Core.exe not found. Unverified removal blocked.

[Dirs]
Name: "{app}\models"
Name: "{app}\artifacts"
Name: "{app}\artifacts\dns"
Name: "{app}\ui"
Name: "{commonappdata}\Magen"
Name: "{commonappdata}\Magen\config"
Name: "{commonappdata}\Magen\bundles"
Name: "{commonappdata}\Magen\certs"
Name: "{commonappdata}\Magen\logs"

[Files]
; Unified self-contained win-x64 staging directory produced by build.ps1 publish
Source: "{#StagingDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\ui\index.html"; DestDir: "{app}\ui"; Flags: ignoreversion
Source: "..\ui\app.js"; DestDir: "{app}\ui"; Flags: ignoreversion
Source: "..\ui\styles.css"; DestDir: "{app}\ui"; Flags: ignoreversion
Source: "..\ui\magen-shield.svg"; DestDir: "{app}\ui"; Flags: ignoreversion
; Explicit fail-fast packaging of signed dictionary_v2.mdic + public key [R2-P1-01]
Source: "{#StagingDir}\models\dictionary_v2.mdic"; DestDir: "{app}\models"; Flags: ignoreversion
Source: "{#StagingDir}\models\dictionary_v2.mdic.sha256"; DestDir: "{app}\models"; Flags: ignoreversion
Source: "{#StagingDir}\models\dictionary_v2.manifest.json"; DestDir: "{app}\models"; Flags: ignoreversion
Source: "{#StagingDir}\models\magen-dict-signing.pub"; DestDir: "{app}\models"; Flags: ignoreversion
; Explicit fail-fast packaging of signed Vision v7.0 Ultra INT8-Fast + signature + SHA-256 [SCR-20261214-16]
Source: "{#StagingDir}\models\magen-vision-v7.0-ultra-int8-fast.onnx"; DestDir: "{app}\models"; Flags: ignoreversion
Source: "{#StagingDir}\models\magen-vision-v7.0-ultra-int8-fast.onnx.sig"; DestDir: "{app}\models"; Flags: ignoreversion
Source: "{#StagingDir}\models\magen-vision-v7.0-ultra-int8-fast.onnx.sha256"; DestDir: "{app}\models"; Flags: ignoreversion
; Explicit fail-fast packaging of signed 793K DNS v3.2 database + signature + public key [R2-P1-01]
Source: "..\artifacts\dns\magen-dns-v3.2-categorized.tsv.gz"; DestDir: "{app}\artifacts\dns"; Flags: ignoreversion
Source: "..\artifacts\dns\magen-dns-v3.2-categorized.tsv.gz.sig"; DestDir: "{app}\artifacts\dns"; Flags: ignoreversion
Source: "..\artifacts\dns\magen-dns-v3.2-categorized.tsv.gz.sha256"; DestDir: "{app}\artifacts\dns"; Flags: ignoreversion
Source: "..\artifacts\dns\magen-dns-signing.pub"; DestDir: "{app}\artifacts\dns"; Flags: ignoreversion
; Explicit fail-fast packaging of calibration profile + Ed25519 signature + policy files [R2-P1-01]
Source: "..\artifacts\trust-policy.json"; DestDir: "{app}\artifacts"; Flags: ignoreversion
Source: "..\artifacts\sni-bypass-il.json"; DestDir: "{app}\artifacts"; Flags: ignoreversion
Source: "..\artifacts\modesty-calibration-0-100.json"; DestDir: "{app}\artifacts"; Flags: ignoreversion
Source: "..\artifacts\modesty-calibration-0-100.json.sig"; DestDir: "{app}\artifacts"; Flags: ignoreversion
Source: "..\artifacts\modesty-calibration-0-100.json.sha256"; DestDir: "{app}\artifacts"; Flags: ignoreversion
Source: "appsettings.prod.json"; DestDir: "{app}"; DestName: "appsettings.json"; Flags: ignoreversion
; Bundled VM diagnostic verifier & Hebrew quick-start documentation
Source: "Check-MagenInstalled.ps1"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "Verify-MagenVM.ps1"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\EASY-VM-INSTALL-GUIDE-HE.md"; DestDir: "{app}\docs"; Flags: ignoreversion
#ifdef BundleVcRedist
; Bundled official Microsoft Visual C++ 2015-2022 x64 Redistributable (100% offline install when missing)
Source: "prereqs\vc_redist.x64.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall
#endif

[Registry]
Root: HKLM; Subkey: "SOFTWARE\Magen"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekeyifempty
Root: HKLM; Subkey: "SOFTWARE\Magen"; ValueType: string; ValueName: "Version"; ValueData: "{#AppVersion}"
Root: HKLM; Subkey: "SOFTWARE\Magen"; ValueType: string; ValueName: "DataDir"; ValueData: "{commonappdata}\Magen"

[Icons]
Name: "{group}\מגן 3.7.3 — תוכנת שליטה ובקרה"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"
Name: "{commondesktop}\מגן 3.7.3 — תוכנת שליטה ובקרה"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"

[Run]
#ifdef BundleVcRedist
; Step 0: Install bundled offline VC++ 2015-2022 x64 Runtime if missing/outdated on clean VM
Filename: "{tmp}\vc_redist.x64.exe"; Parameters: "/install /quiet /norestart"; Flags: waituntilterminated; StatusMsg: "{cm:StatusVcRedist}"; Check: NeedsVcRedistX64
#endif
; Step 1: Provision Root CA & AppContainer Sandbox ACLs
Filename: "{app}\{#CoreExe}"; Parameters: "--install-ca"; Flags: waituntilterminated; StatusMsg: "{cm:StatusRootCA}"
Filename: "{app}\{#CoreExe}"; Parameters: "--grant-sandbox-acls"; Flags: waituntilterminated; StatusMsg: "{cm:StatusSandboxAcl}"
; Step 2: Register services (NOTE: Mandatory credential seeding runs via Pascal Script STDIN Pipe
;         BEFORE MagenCore and MagenWatchdog are started!)
Filename: "{sys}\sc.exe"; Parameters: "create MagenCore binPath= ""\""{app}\{#CoreExe}\"""" start= auto obj= LocalSystem DisplayName= ""מגן 3.7.3 - שירות ליבה"""; Flags: waituntilterminated; StatusMsg: "{cm:StatusCoreSvc}"; Check: SeedCredentialsViaStdinOnce
Filename: "{sys}\sc.exe"; Parameters: "config MagenCore binPath= ""\""{app}\{#CoreExe}\"""" start= auto obj= LocalSystem DisplayName= ""מגן 3.7.3 - שירות ליבה"""; Flags: waituntilterminated; Check: IsCredentialsSeeded
Filename: "{sys}\sc.exe"; Parameters: "failure MagenCore reset= 86400 actions= restart/5000/restart/5000/restart/10000"; Flags: waituntilterminated; Check: IsCredentialsSeeded
Filename: "{sys}\sc.exe"; Parameters: "create MagenWatchdog binPath= ""\""{app}\{#WatchdogExe}\"""" start= auto obj= LocalSystem DisplayName= ""מגן 3.7.3 - שירות השגחה"""; Flags: waituntilterminated; StatusMsg: "{cm:StatusWatchdogSvc}"; Check: IsCredentialsSeeded
Filename: "{sys}\sc.exe"; Parameters: "config MagenWatchdog binPath= ""\""{app}\{#WatchdogExe}\"""" start= auto obj= LocalSystem DisplayName= ""מגן 3.7.3 - שירות השגחה"""; Flags: waituntilterminated; Check: IsCredentialsSeeded
Filename: "{sys}\sc.exe"; Parameters: "failure MagenWatchdog reset= 86400 actions= restart/5000/restart/5000/restart/10000"; Flags: waituntilterminated; Check: IsCredentialsSeeded
Filename: "{sys}\sc.exe"; Parameters: "start MagenCore"; Flags: waituntilterminated; StatusMsg: "{cm:StatusStartSvcs}"; Check: IsCredentialsSeeded
Filename: "{sys}\sc.exe"; Parameters: "start MagenWatchdog"; Flags: waituntilterminated; Check: IsCredentialsSeeded
Filename: "{app}\{#AppExe}"; Description: "{cm:RunDashboard}"; Flags: postinstall nowait skipifsilent; Check: IsCredentialsSeeded

[UninstallRun]
Filename: "{sys}\sc.exe"; Parameters: "config MagenWatchdog start= disabled"; Flags: waituntilterminated; RunOnceId: "DisableWdog"
Filename: "{sys}\sc.exe"; Parameters: "stop MagenWatchdog"; Flags: waituntilterminated; RunOnceId: "StopWdog"
Filename: "{sys}\sc.exe"; Parameters: "stop MagenCore"; Flags: waituntilterminated; RunOnceId: "StopCore"
Filename: "{sys}\cmd.exe"; Parameters: "/c ""for /l %i in (1,1,15) do (sc query MagenWatchdog | findstr /i STOPPED >nul && sc query MagenCore | findstr /i STOPPED >nul && exit /b 0 || ping -n 2 127.0.0.1 >nul)"""; Flags: waituntilterminated runhidden; RunOnceId: "WaitSvcsStopped"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM Magen.AI.Worker.exe /T"; Flags: waituntilterminated runhidden; RunOnceId: "KillAiWorker"
Filename: "{sys}\sc.exe"; Parameters: "delete MagenWatchdog"; Flags: waituntilterminated; RunOnceId: "DelWdog"
Filename: "{sys}\sc.exe"; Parameters: "config MagenCore start= disabled"; Flags: waituntilterminated; RunOnceId: "DisableCore"
Filename: "{sys}\sc.exe"; Parameters: "delete MagenCore"; Flags: waituntilterminated; RunOnceId: "DelCore"
Filename: "{app}\{#CoreExe}"; Parameters: "--uninstall-ca"; Flags: waituntilterminated; RunOnceId: "RemoveRootCA"
Filename: "{sys}\cmd.exe"; Parameters: "/c ""reg delete HKLM\SOFTWARE\Magen /f >nul 2>&1 & exit /b 0"""; Flags: waituntilterminated runhidden; RunOnceId: "DelMagenRegKey"
Filename: "{sys}\CheckNetIsolation.exe"; Parameters: "LoopbackExempt -d -n=MagenAiSandbox"; Flags: waituntilterminated runhidden; RunOnceId: "CleanSandboxLoopback"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\models"
Type: filesandordirs; Name: "{app}\artifacts"
Type: filesandordirs; Name: "{app}\ui"
Type: filesandordirs; Name: "{app}\docs"
; HIGH-86 (SCR-20261222-10): Clean up secrets/config/cache/logs ONLY after authenticated InitializeUninstall
; so subsequent clean reinstallations can seed fresh credentials without failing on stale uninstall.hash.bin.
Type: filesandordirs; Name: "{commonappdata}\Magen\secrets"
Type: filesandordirs; Name: "{commonappdata}\Magen\config"
Type: filesandordirs; Name: "{commonappdata}\Magen\cache"
Type: filesandordirs; Name: "{commonappdata}\Magen\logs"
Type: filesandordirs; Name: "{commonappdata}\Magen\certs"
Type: filesandordirs; Name: "{commonappdata}\Magen\bundles"

[Code]
type
  TSecurityAttributes = record
    nLength: DWORD;
    lpSecurityDescriptor: Longint;
    bInheritHandle: BOOL;
  end;

  TStartupInfoW = record
    cb: DWORD;
    lpReserved: Longint;
    lpDesktop: Longint;
    lpTitle: Longint;
    dwX: DWORD;
    dwY: DWORD;
    dwXSize: DWORD;
    dwYSize: DWORD;
    dwXCountChars: DWORD;
    dwYCountChars: DWORD;
    dwFillAttribute: DWORD;
    dwFlags: DWORD;
    wShowWindow: Word;
    cbReserved2: Word;
    lpReserved2: Longint;
    hStdInput: THandle;
    hStdOutput: THandle;
    hStdError: THandle;
  end;

  TProcessInformation = record
    hProcess: THandle;
    hThread: THandle;
    dwProcessId: DWORD;
    dwThreadId: DWORD;
  end;

const
  STARTF_USESTDHANDLES = $00000100;
  STARTF_USESHOWWINDOW = $00000001;
  CREATE_NO_WINDOW     = $08000000;
  HANDLE_FLAG_INHERIT  = $00000001;
  INFINITE             = $FFFFFFFF;
  { SW_HIDE is a built-in Inno Setup Pascal Script constant }

function CreatePipe(var hReadPipe, hWritePipe: THandle; var lpPipeAttributes: TSecurityAttributes; nSize: DWORD): BOOL;
  external 'CreatePipe@kernel32.dll stdcall';
function SetHandleInformation(hObject: THandle; dwMask, dwFlags: DWORD): BOOL;
  external 'SetHandleInformation@kernel32.dll stdcall';
function CreateProcessW(lpApplicationName, lpCommandLine: String; lpProcessAttributes, lpThreadAttributes: Longint;
  bInheritHandles: BOOL; dwCreationFlags: DWORD; lpEnvironment: Longint; lpCurrentDirectory: String;
  var lpStartupInfo: TStartupInfoW; var lpProcessInformation: TProcessInformation): BOOL;
  external 'CreateProcessW@kernel32.dll stdcall';
function WriteFile(hFile: THandle; lpBuffer: AnsiString; nNumberOfBytesToWrite: DWORD;
  var lpNumberOfBytesWritten: DWORD; lpOverlapped: Longint): BOOL;
  external 'WriteFile@kernel32.dll stdcall';
function ReadFile(hFile: THandle; lpBuffer: AnsiString; nNumberOfBytesToRead: DWORD;
  var lpNumberOfBytesRead: DWORD; lpOverlapped: Longint): BOOL;
  external 'ReadFile@kernel32.dll stdcall';
function WaitForSingleObject(hHandle: THandle; dwMilliseconds: DWORD): DWORD;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function GetExitCodeProcess(hProcess: THandle; var lpExitCode: DWORD): BOOL;
  external 'GetExitCodeProcess@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';
procedure ExitProcess(uExitCode: UINT);
  external 'ExitProcess@kernel32.dll stdcall';

var
  CredentialsPage: TInputQueryWizardPage;
  CredentialsSeeded: Boolean;
  CredentialsSeedAttempted: Boolean;
  WasAlreadyInstalled: Boolean;

function IsValidEmailBasic(const Email: String): Boolean;
var
  AtPos, DotPos: Integer;
  Trimmed, DomainPart: String;
begin
  Trimmed := Trim(Email);
  AtPos := Pos('@', Trimmed);
  DomainPart := Copy(Trimmed, AtPos + 1, MaxInt);
  DotPos := Pos('.', DomainPart);
  Result := (Length(Trimmed) >= 5) and (AtPos > 1) and (DotPos > 1) and
            (Pos('@', DomainPart) = 0) and (Pos('..', Trimmed) = 0) and
            (Trimmed[Length(Trimmed)] <> '.') and (Pos(' ', Trimmed) = 0);
end;


// HIGH-87 (SCR-20261222-10):
// What: Pre-validate /SILENT and /VERYSILENT credential parameters before file installation begins.
// How:  Checks /PASSWORD= (>=8 chars), /EMAIL= (valid format), and /INTENSITY= (0..100) when WizardSilent.
// Why:  Prevents silent installs from copying files, failing seeding, skipping services, and exiting 0.
function InitializeSetup: Boolean;
var
  SilentPwd, SilentEmail, SilentIntensity: String;
  IntensityVal: Integer;
begin
  // HIGH-86 (SCR-20261222-10): Capture pre-install upgrade state BEFORE [Registry] creates HKLM\SOFTWARE\Magen.
  WasAlreadyInstalled := RegKeyExists(HKLM, 'SOFTWARE\Magen');
  Result := True;
  if WizardSilent then
  begin
    SilentPwd := Trim(ExpandConstant('{param:PASSWORD|}'));
    SilentEmail := Trim(ExpandConstant('{param:EMAIL|}'));
    SilentIntensity := Trim(ExpandConstant('{param:INTENSITY|50}'));
    if (Length(SilentPwd) < 8) and (not WasAlreadyInstalled) then
    begin
      Log('FATAL: /SILENT install requires /PASSWORD=<at least 8 chars> (or existing HKLM\SOFTWARE\Magen upgrade).');
      Result := False;
      Exit;
    end;
    if (SilentEmail <> '') and (not IsValidEmailBasic(SilentEmail)) then
    begin
      Log('FATAL: /SILENT install received invalid /EMAIL= parameter.');
      Result := False;
      Exit;
    end;
    IntensityVal := StrToIntDef(SilentIntensity, -1);
    if (IntensityVal < 0) or (IntensityVal > 100) then
    begin
      Log('FATAL: /SILENT install requires /INTENSITY= between 0 and 100.');
      Result := False;
      Exit;
    end;
  end;
end;

procedure InitializeWizard;
begin
  CredentialsSeeded := False;
  CredentialsSeedAttempted := False;

  CredentialsPage := CreateInputQueryPage(
    wpSelectDir,
    CustomMessage('CredPageTitle'),
    CustomMessage('CredPageSubTitle'),
    CustomMessage('CredPageDesc')
  );
  CredentialsPage.Add(CustomMessage('CredPasswordLabel'), True);
  CredentialsPage.Add(CustomMessage('CredConfirmLabel'), True);
  CredentialsPage.Add(CustomMessage('CredEmailLabel'), False);
  CredentialsPage.Add(CustomMessage('CredIntensityLabel'), False);
  CredentialsPage.Values[3] := '50';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Pwd, ConfirmPwd, Email, IntensityStr: String;
  IntensityVal: Integer;
begin
  Result := True;
  if CurPageID = CredentialsPage.ID then
  begin
    Pwd := Trim(CredentialsPage.Values[0]);
    ConfirmPwd := Trim(CredentialsPage.Values[1]);
    Email := Trim(CredentialsPage.Values[2]);
    IntensityStr := Trim(CredentialsPage.Values[3]);

    if Length(Pwd) < 8 then
    begin
      MsgBox(CustomMessage('CredErrPasswordShort'), mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if Pwd <> ConfirmPwd then
    begin
      MsgBox(CustomMessage('CredErrPasswordMismatch'), mbError, MB_OK);
      Result := False;
      Exit;
    end;
    if not IsValidEmailBasic(Email) then
    begin
      MsgBox(CustomMessage('CredErrEmailInvalid'), mbError, MB_OK);
      Result := False;
      Exit;
    end;
    IntensityVal := StrToIntDef(IntensityStr, -1);
    if (IntensityVal < 0) or (IntensityVal > 100) then
    begin
      MsgBox(CustomMessage('CredErrIntensityInvalid'), mbError, MB_OK);
      Result := False;
      Exit;
    end;
  end;
end;

function RunSeedCredentialsViaStdinPipe(const CoreExePath, Password, TrusteeEmail, Intensity: String; var OfflineKeyOut, ErrorDetailOut: String): Boolean;
var
  SA: TSecurityAttributes;
  hInRead, hInWrite, hOutRead, hOutWrite: THandle;
  SI: TStartupInfoW;
  PI: TProcessInformation;
  CmdLine: String;
  Payload: AnsiString;
  Written, BytesRead, ExitCode: DWORD;
  Chunk: AnsiString;
  StdOutAll: String;
  KeyPos, EndPos: Integer;
begin
  Result := False;
  OfflineKeyOut := '';
  ErrorDetailOut := '';

  SA.nLength := SizeOf(SA);
  SA.lpSecurityDescriptor := 0;
  SA.bInheritHandle := True;

  if not CreatePipe(hInRead, hInWrite, SA, 0) then
  begin
    ErrorDetailOut := 'CreatePipe(STDIN) failed.';
    Exit;
  end;
  if not CreatePipe(hOutRead, hOutWrite, SA, 0) then
  begin
    CloseHandle(hInRead);
    CloseHandle(hInWrite);
    ErrorDetailOut := 'CreatePipe(STDOUT) failed.';
    Exit;
  end;

  // Parent-side pipe ends must NOT be inherited by child process
  SetHandleInformation(hInWrite, HANDLE_FLAG_INHERIT, 0);
  SetHandleInformation(hOutRead, HANDLE_FLAG_INHERIT, 0);

  SI.cb := SizeOf(SI);
  SI.lpReserved := 0;
  SI.lpDesktop := 0;
  SI.lpTitle := 0;
  SI.dwX := 0;
  SI.dwY := 0;
  SI.dwXSize := 0;
  SI.dwYSize := 0;
  SI.dwXCountChars := 0;
  SI.dwYCountChars := 0;
  SI.dwFillAttribute := 0;
  SI.dwFlags := STARTF_USESTDHANDLES or STARTF_USESHOWWINDOW;
  SI.wShowWindow := SW_HIDE;
  SI.cbReserved2 := 0;
  SI.lpReserved2 := 0;
  SI.hStdInput := hInRead;
  SI.hStdOutput := hOutWrite;
  SI.hStdError := hOutWrite;

  // Pass CoreExePath explicitly as lpApplicationName (NEVER '' in Pascal Script, which passes non-NULL empty string!)
  CmdLine := '"' + CoreExePath + '" --seed-install-credentials';
  if CreateProcessW(
       CoreExePath,
       CmdLine,
       0, 0, True, CREATE_NO_WINDOW, 0,
       ExtractFileDir(CoreExePath), SI, PI) then
  begin
    // Close child-side handles in parent process
    CloseHandle(hInRead);
    CloseHandle(hOutWrite);

    // HIGH-88 (SCR-20261222-10):
    // What: Encode the 3-line STDIN credential payload as UTF-8 instead of AnsiString.
    // How:  Utf8Encode preserves Hebrew and arbitrary non-ASCII Unicode passwords byte-for-byte.
    // Why:  AnsiString replaced Hebrew/Unicode characters with '???', corrupting uninstall passwords.
    Payload := Utf8Encode(Password + #13#10 + TrusteeEmail + #13#10 + Intensity + #13#10);
    WriteFile(hInWrite, Payload, Length(Payload), Written, 0);
    // Wipe sensitive payload from memory immediately
    Payload := '';
    CloseHandle(hInWrite);

    // Read STDOUT/STDERR to capture OFFLINE_RECOVERY_KEY=... or diagnostics
    StdOutAll := '';
    SetLength(Chunk, 512);
    while True do
    begin
      BytesRead := 0;
      if not ReadFile(hOutRead, Chunk, 512, BytesRead, 0) then Break;
      if BytesRead = 0 then Break;
      StdOutAll := StdOutAll + Copy(String(Chunk), 1, BytesRead);
    end;
    CloseHandle(hOutRead);

    WaitForSingleObject(PI.hProcess, INFINITE);
    ExitCode := 1;
    GetExitCodeProcess(PI.hProcess, ExitCode);
    CloseHandle(PI.hThread);
    CloseHandle(PI.hProcess);

    if ExitCode = 0 then
    begin
      KeyPos := Pos('OFFLINE_RECOVERY_KEY=', StdOutAll);
      if KeyPos > 0 then
      begin
        OfflineKeyOut := Copy(StdOutAll, KeyPos + Length('OFFLINE_RECOVERY_KEY='), MaxInt);
        EndPos := Pos(#13, OfflineKeyOut);
        if EndPos = 0 then EndPos := Pos(#10, OfflineKeyOut);
        if EndPos > 0 then OfflineKeyOut := Copy(OfflineKeyOut, 1, EndPos - 1);
        OfflineKeyOut := Trim(OfflineKeyOut);
      end;
      Result := True;
    end
    else if (Pos('already configured', LowerCase(StdOutAll)) > 0) and WasAlreadyInstalled then
    begin
      // HIGH-86 (SCR-20261222-10): Allow preserving existing credentials ONLY on verified in-place upgrades
      // where HKLM\SOFTWARE\Magen exists; fresh installs with stale secrets fail closed.
      Result := True;
    end
    else
    begin
      ErrorDetailOut := 'ExitCode=' + IntToStr(ExitCode) + #13#10 + Trim(StdOutAll);
    end;
  end
  else
  begin
    ErrorDetailOut := 'CreateProcessW failed for: ' + CoreExePath;
    CloseHandle(hInRead);
    CloseHandle(hInWrite);
    CloseHandle(hOutRead);
    CloseHandle(hOutWrite);
  end;
end;

function SeedCredentialsViaStdinOnce: Boolean;
var
  CorePath, Pwd, Email, Intensity, OfflineKey, ErrorDetail: String;
begin
  if CredentialsSeedAttempted then
  begin
    Result := CredentialsSeeded;
    Exit;
  end;
  CredentialsSeedAttempted := True;

  CorePath := ExpandConstant('{app}\{#CoreExe}');
  // HIGH-87 (SCR-20261222-10): In /SILENT mode, read /PASSWORD=, /EMAIL=, /INTENSITY= parameters
  // (validated before install in InitializeSetup) so unattended installs can seed cleanly or fail non-zero.
  if WizardSilent then
  begin
    Pwd := Trim(ExpandConstant('{param:PASSWORD|}'));
    Email := Trim(ExpandConstant('{param:EMAIL|}'));
    Intensity := Trim(ExpandConstant('{param:INTENSITY|50}'));
  end
  else
  begin
    Pwd := Trim(CredentialsPage.Values[0]);
    Email := Trim(CredentialsPage.Values[2]);
    Intensity := Trim(CredentialsPage.Values[3]);
  end;

  // Clear password fields from UI immediately
  CredentialsPage.Values[0] := '';
  CredentialsPage.Values[1] := '';

  if RunSeedCredentialsViaStdinPipe(CorePath, Pwd, Email, Intensity, OfflineKey, ErrorDetail) then
  begin
    CredentialsSeeded := True;
    if (OfflineKey <> '') and (not WizardSilent) then
    begin
      MsgBox(CustomMessage('OfflineKeyBody') + #13#10#13#10 + OfflineKey, mbInformation, MB_OK);
    end;
  end
  else
  begin
    CredentialsSeeded := False;
    if WizardSilent then
    begin
      // HIGH-87 (SCR-20261222-10): Fail-Closed in /SILENT mode — never exit 0 with unseeded broken services.
      Log('FATAL: Silent credential seeding failed: ' + ErrorDetail);
      ExitProcess(1);
    end
    else
    begin
      MsgBox(CustomMessage('CredSeedFailed') + #13#10#13#10 + ErrorDetail, mbCriticalError, MB_OK);
    end;
  end;

  Pwd := '';
  Result := CredentialsSeeded;
end;

function IsCredentialsSeeded: Boolean;
begin
  Result := CredentialsSeeded;
end;

function NeedsVcRedistX64: Boolean;
var
  Installed: Cardinal;
  Bld: Cardinal;
begin
  Result := True;
  if not FileExists(ExpandConstant('{sys}\vcruntime140.dll')) then Exit;
  if not FileExists(ExpandConstant('{sys}\vcruntime140_1.dll')) then Exit;
  if not FileExists(ExpandConstant('{sys}\msvcp140.dll')) then Exit;

  if RegQueryDWordValue(HKLM, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', Installed) then
  begin
    if Installed = 1 then
    begin
      if RegQueryDWordValue(HKLM, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Bld', Bld) then
      begin
        if Bld >= 32000 then
          Result := False;
      end;
    end;
  end;
end;

function InitializeUninstall(): Boolean;
var
  CorePath: String;
  ResultCode: Integer;
begin
  Result := False;
  CorePath := ExpandConstant('{app}\{#CoreExe}');
  if not FileExists(CorePath) then
  begin
    MsgBox(CustomMessage('UninstallVerifierMissing'), mbCriticalError, MB_OK);
    Exit;
  end;
  if Exec(CorePath, '--prepare-uninstall', ExpandConstant('{app}'), SW_SHOW, ewWaitUntilTerminated, ResultCode) then
  begin
    if ResultCode = 0 then Result := True
    else if ResultCode = 1 then MsgBox(CustomMessage('UninstallAuthInvalid'), mbError, MB_OK)
    else if ResultCode = 2 then MsgBox(CustomMessage('UninstallAuthEmpty'), mbError, MB_OK)
    else if ResultCode = 3 then MsgBox(CustomMessage('UninstallAuthLockedOut'), mbError, MB_OK);
  end;
end;

procedure StopServiceAndWait(const ServiceName: String; MaxWaitSeconds: Integer);
var
  ResultCode: Integer;
  I: Integer;
  QueryCmd: String;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop ' + ServiceName, '', SW_SHOWMINNOACTIVE, ewWaitUntilTerminated, ResultCode);
  QueryCmd := '/c "sc query ' + ServiceName + ' | findstr /i STOPPED >nul"';
  for I := 1 to MaxWaitSeconds do
  begin
    if Exec(ExpandConstant('{sys}\cmd.exe'), QueryCmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
      Break;
    Sleep(1000);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssInstall then
  begin
    // What/How/Why (SCR-20261226-20, MED-125): Wait for services & Magen.AI.Worker to exit before overwriting binaries.
    StopServiceAndWait('MagenWatchdog', 15);
    StopServiceAndWait('MagenCore', 15);
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM Magen.AI.Worker.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;
