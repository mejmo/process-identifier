; Windows Process Identifier installer (Inno Setup 6.5+).
; Build: ISCC.exe /DAppVersion=1.2.3 /DPublishDir=..\publish installer\WindowsProcessIdentifier.iss
;
; Unlike HomeFocus this is a per-machine install into Program Files, on purpose: the app always runs as
; administrator, so its executable must live where only administrators can write. In a per-user folder
; any non-elevated program could replace it and gain admin rights the next time it is started.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef AppPublisher
  #define AppPublisher "Windows Process Identifier"
#endif
#ifndef PublishDir
  #define PublishDir "..\publish"
#endif
#define AppExe "WindowsProcessIdentifier.exe"

[Setup]
AppId={{A46C3E91-D165-418F-B9A6-112507C6D748}
AppName=Windows Process Identifier
AppVersion={#AppVersion}
AppVerName=Windows Process Identifier {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL=https://github.com/mejmo/process-identifier
AppSupportURL=https://github.com/mejmo/process-identifier/issues
DefaultDirName={autopf}\Windows Process Identifier
DefaultGroupName=Windows Process Identifier
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
WizardStyle=modern
SetupIconFile=..\Assets\app.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName=Windows Process Identifier
OutputDir=..\dist
OutputBaseFilename=WindowsProcessIdentifier-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
CloseApplications=yes

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
; English by default, Slovak when Windows uses Slovak (needs Inno Setup 6.5+).
Name: "sk"; MessagesFile: "Languages\Slovak.isl"

[CustomMessages]
en.LaunchNow=Launch Windows Process Identifier
sk.LaunchNow=Spustiť Windows Process Identifier

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#PublishDir}\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Windows Process Identifier"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\Windows Process Identifier"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
; The app's manifest requires elevation; shellexec lets Windows show the UAC prompt.
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchNow}"; Flags: nowait postinstall skipifsilent shellexec

[UninstallDelete]
; Admin-only cache of VirusTotal / AI results. Settings with the encrypted API keys in
; %APPDATA%\WindowsProcessIdentifier are kept on purpose.
Type: filesandordirs; Name: "{commonappdata}\WindowsProcessIdentifier"

[Code]
procedure StopApp();
var
  Code: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(500);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopApp();
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  StopApp();
  Result := True;
end;
