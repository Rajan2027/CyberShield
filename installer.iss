; Inno Setup script for the CyberShield Windows installer.
; Build:  ISCC.exe /DAppVersion=1.0.1 installer.iss   (after build_desktop_windows.bat has made dist\CyberShield)
; Result: dist\CyberShield-Setup.exe
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{AC335C6A-AFE8-4765-B595-4EDEB8F77861}
AppName=CyberShield
AppVersion={#AppVersion}
AppVerName=CyberShield {#AppVersion}
AppPublisher=Rajan Kumar
AppCopyright=Copyright (c) 2026 Rajan Kumar
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\CyberShield
DefaultGroupName=CyberShield
DisableProgramGroupPage=yes
LicenseFile=LICENSE
SetupIconFile=desktop\cybershield.ico
UninstallDisplayIcon={app}\CyberShield.exe
UninstallDisplayName=CyberShield
OutputDir=dist
OutputBaseFilename=CyberShield-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; Installs for the current user without an administrator prompt. The wizard offers an all-users install.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
CloseApplications=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "dist\CyberShield\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\CyberShield"; Filename: "{app}\CyberShield.exe"
Name: "{autodesktop}\CyberShield"; Filename: "{app}\CyberShield.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\CyberShield.exe"; Description: "Start CyberShield"; Flags: nowait postinstall skipifsilent

[Code]
// The database, keys and settings live in %LOCALAPPDATA%\CyberShield, outside the install folder.
// Uninstalling keeps them unless the person says otherwise. A silent uninstall keeps them too.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    if MsgBox('Also delete your CyberShield data (database, keys and settings)?' + #13#10 +
              'Choose No to keep it for a later reinstall.', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      DelTree(ExpandConstant('{localappdata}\CyberShield'), True, True, True);
end;
