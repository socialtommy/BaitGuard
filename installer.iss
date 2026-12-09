; Inno Setup script: builds BaitGuard-Setup.exe from dist\BaitGuard (see .github/workflows/release.yml)
; Version comes from outside: iscc /DAppVersion=1.0.0 installer.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6F3C2A51-9B7E-4D2A-8C1F-BA17C0A4D001}
AppName=BaitGuard
AppVersion={#AppVersion}
AppPublisher=BaitGuard contributors
DefaultDirName={autopf}\BaitGuard
; Folder selectable; setup enforces a folder named BaitGuard and locks it down (see [Code])
DisableDirPage=no
AppendDefaultDirName=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=.
OutputBaseFilename=BaitGuard-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\BaitGuard.exe
SetupIconFile=assets\baitguard.ico
LicenseFile=LICENSE
CloseApplications=no
ShowLanguageDialog=no

[Languages]
; Setup always in English (clear texts, no translation errors); the app itself follows the Windows language
Name: "en"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "dist\BaitGuard\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "sysmon-config.xml"; DestDir: "{app}\sysmon"; Flags: ignoreversion
Source: "tools\install-sysmon.ps1"; DestDir: "{app}\sysmon"; Flags: ignoreversion

[Tasks]
; Sysmon (Microsoft) provides process, network and autostart events: without it only bait monitoring remains
Name: "sysmon"; Description: "{cm:SysmonTask}"

[UninstallDelete]
; downloaded Sysmon files (the running service lives in C:\Windows and stays)
Type: filesandordirs; Name: "{app}\sysmon"

[Registry]
; BaitGuard reads its folder here (HKLM: only admins can redirect it)
Root: HKLM; Subkey: "Software\BaitGuard"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey

[CustomMessages]
SysmonTask=Download and install Microsoft Sysmon (recommended, extends protection; accepts the Sysinternals license)
BadDir=Please choose a folder named "BaitGuard" on a local drive (for example D:\Programs\BaitGuard).%nBaitGuard runs with administrator rights, so its folder is locked down and removed on uninstall.

[Icons]
Name: "{autoprograms}\BaitGuard"; Filename: "{app}\BaitGuard.exe"; Parameters: "--show"

[Run]
; BaitGuard sets up baits, monitoring and autostart itself on first start
; runascurrentuser: setup already runs as admin (otherwise error 740), --show: open the main window right away
Filename: "{app}\BaitGuard.exe"; Parameters: "--show"; Flags: nowait postinstall runascurrentuser; Description: "{cm:LaunchProgram,BaitGuard}"

[Code]
// Stop the running BaitGuard cleanly, otherwise its files are locked (taskkill lives in System32:
// BaitGuard does not take it for an attack). clean_exit = no "was killed" alarm.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var R: Integer;
begin
  SaveStringToFile(ExpandConstant('{commonappdata}\BaitGuard\clean_exit'), '', False);
  // otherwise the task restarts the old version every minute while the files are being copied
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/change /tn BaitGuard /disable', '', SW_HIDE, ewWaitUntilTerminated, R);
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/end /tn BaitGuard', '', SW_HIDE, ewWaitUntilTerminated, R);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM BaitGuard.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
  Result := '';
end;

function SetWindowPos(hWnd: HWND; hWndInsertAfter: LongInt; X, Y, cx, cy: Integer; uFlags: Cardinal): BOOL;
  external 'SetWindowPos@user32.dll stdcall';
function SetForegroundWindow(hWnd: HWND): BOOL; external 'SetForegroundWindow@user32.dll stdcall';

// As long as input is needed, setup stays on top of everything (even fullscreen games).
// While the files are being copied, it may go to the back.
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpInstalling then
    SetWindowPos(WizardForm.Handle, -2, 0, 0, 0, 0, 3)  // HWND_NOTOPMOST, SWP_NOSIZE or SWP_NOMOVE
  else
  begin
    SetWindowPos(WizardForm.Handle, -1, 0, 0, 0, 0, 3);  // HWND_TOPMOST
    SetForegroundWindow(WizardForm.Handle);
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var D: String;
begin
  Result := True;
  if CurPageID = wpSelectDir then
  begin
    D := RemoveBackslash(WizardDirValue);
    // only X:\...\BaitGuard: never a drive root, a network path or a foreign folder (gets locked down/deleted)
    if (Length(D) < 4) or (Copy(D, 2, 2) <> ':\') or (CompareText(ExtractFileName(D), 'BaitGuard') <> 0) then
    begin
      MsgBox(CustomMessage('BadDir'), mbError, MB_OK);
      Result := False;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var R: Integer;
begin
  // even if "Start BaitGuard" is unchecked: autostart back on (new install: the task does not exist yet)
  if CurStep = ssPostInstall then
  begin
    // Lock down the folder: only admins/SYSTEM write, users read and run (like Program Files).
    // Otherwise malware without admin rights could swap BaitGuard.exe, which starts with admin rights.
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + ExpandConstant('{app}') + '" /setowner *S-1-5-32-544 /T /C /Q', '', SW_HIDE, ewWaitUntilTerminated, R);
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + ExpandConstant('{app}') + '" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /C /Q', '', SW_HIDE, ewWaitUntilTerminated, R);
    // Files in it: remove own rights, inherit only from the folder (OI/CI rights directly on files = nobody may run)
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + ExpandConstant('{app}') + '\*" /reset /T /C /Q', '', SW_HIDE, ewWaitUntilTerminated, R);
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/change /tn BaitGuard /enable', '', SW_HIDE, ewWaitUntilTerminated, R);
    // before starting BaitGuard: it subscribes to Sysmon at startup
    if WizardIsTaskSelected('sysmon') then
    begin
      WizardForm.StatusLabel.Caption := 'Sysmon ...';
      try
        DownloadTemporaryFile('https://download.sysinternals.com/files/Sysmon.zip', 'Sysmon.zip', '', nil);
        FileCopy(ExpandConstant('{tmp}\Sysmon.zip'), ExpandConstant('{app}\sysmon\Sysmon.zip'), False);
      except
        Log('Sysmon download failed: ' + GetExceptionMessage);  // offline: BaitGuard also runs without it
      end;
      Exec(ExpandConstant('{sys}\WindowsPowerShell1.0\powershell.exe'),
        '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\sysmon\install-sysmon.ps1') +
        '" -Dir "' + ExpandConstant('{app}\sysmon') + '"', '', SW_HIDE, ewWaitUntilTerminated, R);
    end;
    // Start protection now: it boots while the finish page is shown - "Finish" (--show)
    // then only has to show the ready window instead of waiting 5-10 s for a cold start
    if not Exec(ExpandConstant('{sys}\schtasks.exe'), '/run /tn BaitGuard', '', SW_HIDE, ewWaitUntilTerminated, R) or (R <> 0) then
      Exec(ExpandConstant('{app}\BaitGuard.exe'), '', ExpandConstant('{app}'), SW_SHOWNORMAL, ewNoWait, R);
  end;
end;

[UninstallRun]
; Remove baits, delete autostart, stop the running instance - before the files are gone
Filename: "{app}\BaitGuard.exe"; Parameters: "--uninstall"; Flags: waituntilterminated; RunOnceId: "RemoveBaits"
