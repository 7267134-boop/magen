; ============================================================================
; Magen 3.7.3 — Standalone Admin & Live QA Testing Studio Offline Installer
; STRICTLY SEPARATE FROM END-USER PRODUCTION (MagenSetup-3.7.3-x64.exe)
; Installs:
;   - Native Windows Desktop App: Magen.AdminQA.exe (Desktop + Start Menu)
;   - Embedded 100% offline magen-runtime\ (Magen.Core, Watchdog, AI.Worker,
;     Magen.App.exe, all signed ONNX models, 793K DNS DB, MDIC dictionary)
;   - Embedded offline Microsoft Visual C++ 2015-2022 x64 Redistributable
;   - Embedded recovery-portal\ and Hebrew QA guide
; ============================================================================

#ifndef AppVersion
  #define AppVersion "3.7.3"
#endif

#define AppNameHe "מגן 3.7.3 — מעבדת מנהל ובדיקות QA"
#define AppPublisher "Magen Security Project"
#define AppURL "https://github.com/7267134-boop/magen"
#define AdminExe "Magen.AdminQA.exe"

[Setup]
AppId={{9A4B2E10-7C31-4F92-8E11-514141444D49}
AppName={#AppNameHe}
AppVersion={#AppVersion}
AppVerName={#AppNameHe} ({#AppVersion})
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
VersionInfoVersion={#AppVersion}.0
VersionInfoCompany={#AppPublisher}
VersionInfoDescription=Magen 3.7.3 Admin and Live QA Testing Desktop Studio (Separate Lab Edition)
VersionInfoProductName=Magen Admin QA Lab
VersionInfoProductVersion={#AppVersion}

MinVersion=10.0.17763
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DefaultDirName={autopf}\Magen-Admin-QA-Lab
DefaultGroupName={#AppNameHe}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=

UninstallDisplayName=הסרת {#AppNameHe}
UninstallDisplayIcon={app}\{#AdminExe}
OutputBaseFilename=MagenAdminQA-Setup-{#AppVersion}-x64
OutputDir=..\..\installer-output\qa-admin-lab
Compression=lzma2/normal
SolidCompression=no
LZMAUseSeparateProcess=no
WizardStyle=modern
ASLRCompatible=yes
DEPCompatible=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "he"; MessagesFile: "compiler:Languages\Hebrew.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
he.LaunchAdminQA=הפעל את תוכנת המנהל ובדיקות ה-QA החיות כעת (Magen.AdminQA)
en.LaunchAdminQA=Launch Magen 3.7.3 Admin & Live QA Studio now (Magen.AdminQA)

[Files]
; Native compiled WPF Admin QA desktop app + self-contained .NET 10 win-x64 runtime
Source: "..\..\artifacts\admin-qa-publish\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; Complete offline Magen 3.7.3 runtime (so 1-click deploy works 100% offline inside any VM)
Source: "..\..\artifacts\publish-staging\*"; DestDir: "{app}\magen-runtime"; Flags: ignoreversion recursesubdirs createallsubdirs
; Offline Microsoft VC++ 2015-2022 x64 Redistributable
#if FileExists("..\..\installer\prereqs\vc_redist.x64.exe")
Source: "..\..\installer\prereqs\vc_redist.x64.exe"; DestDir: "{app}\prereqs"; Flags: ignoreversion
#endif
; Offline Trustee Recovery Portal & QA Guide
Source: "..\..\recovery-portal\*"; DestDir: "{app}\recovery-portal"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\qa-admin-kit\README-QA-ADMIN-LAB-HE.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\מגן 3.7.3 — תוכנת מנהל ובדיקות QA"; Filename: "{app}\{#AdminExe}"; WorkingDir: "{app}"
Name: "{commondesktop}\מגן 3.7.3 — תוכנת מנהל ובדיקות QA"; Filename: "{app}\{#AdminExe}"; WorkingDir: "{app}"

[Run]
Filename: "{app}\{#AdminExe}"; Description: "{cm:LaunchAdminQA}"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\magen-runtime"
Type: filesandordirs; Name: "{app}\prereqs"
Type: filesandordirs; Name: "{app}\recovery-portal"
Type: filesandordirs; Name: "{localappdata}\Magen-QA-Lab"
; What/How/Why (SCR-20261226-23, LOW-57): Also purge any legacy ProgramData QA lab secret directories on uninstall.
Type: filesandordirs; Name: "{commonappdata}\Magen\qa-lab"
Type: filesandordirs; Name: "{commonappdata}\Magen-QA-Lab"
