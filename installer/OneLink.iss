; OneLink RDP installer (Inno Setup 6.3+ or 7).
; Built by build-installer.ps1, which passes /DAppVersion=x.y.z and expects dist\OneLinkRDP.exe.
;
; Installs per user into %LocalAppData%\Programs\OneLink, so:
;   - no admin rights or UAC prompt are needed to install,
;   - the in-app updater can replace OneLinkRDP.exe in place without admin rights.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

#define AppName "OneLink RDP"
#define AppExe "OneLinkRDP.exe"

[Setup]
; Never change AppId: upgrades and uninstall find the existing install by it.
; It must match InstallInfo.InstallerAppId in src\InstallInfo.cs.
AppId={{6F1D3C52-8B7E-4C1A-9E35-2B0D7A4F9C61}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=OneLink
AppPublisherURL=https://github.com/tibrusjer/OneLinkRDP
AppSupportURL=https://github.com/tibrusjer/OneLinkRDP/issues
AppUpdatesURL=https://github.com/tibrusjer/OneLinkRDP/releases
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName={#AppName}
VersionInfoDescription={#AppName} Setup

; Per-user install, no UAC prompt. {autopf} resolves to %LocalAppData%\Programs here.
PrivilegesRequired=lowest
DefaultDirName={autopf}\OneLink
DefaultGroupName={#AppName}
UsePreviousAppDir=yes
; Session recordings (.onelinkrec) open in OneLink's player
ChangesAssociations=yes

; Keep the wizard as short as possible for non-technical users:
; one page with the desktop shortcut choice, then install, then "Open OneLink now".
DisableWelcomePage=yes
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
WizardStyle=modern

ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0

; Close a running OneLink before upgrading, and don't restart it from setup
; (the "Open OneLink now" box on the last page does that).
CloseApplications=yes
RestartApplications=no

UninstallDisplayName={#AppName}
UninstallDisplayIcon={app}\{#AppExe}

OutputDir=..\dist
OutputBaseFilename=OneLinkSetup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Put a OneLink shortcut on my desktop"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\dist\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"; Comment: "Get help or help someone over the internet"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon; Comment: "Get help or help someone over the internet"

[Registry]
; Per-user file association for session recordings (HKCU, so no admin rights)
Root: HKCU; Subkey: "Software\Classes\.onelinkrec"; ValueType: string; ValueName: ""; ValueData: "OneLink.Recording"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\OneLink.Recording"; ValueType: string; ValueName: ""; ValueData: "OneLink session recording"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\OneLink.Recording\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#AppExe},0"
Root: HKCU; Subkey: "Software\Classes\OneLink.Recording\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExe}"" --play ""%1"""

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open OneLink now"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Left behind by the in-app updater.
Type: files; Name: "{app}\{#AppExe}.bak"
Type: files; Name: "{app}\.srdp_update_probe_*"
Type: dirifempty; Name: "{app}"
