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
; files still locked after PrepareToInstall (e.g. a manual /VERYSILENT over the running app): Restart Manager closes the holder
CloseApplications=force
RestartApplications=no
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
; leftovers written at runtime (the folder is BaitGuard-only: Program Files\BaitGuard or X:\BaitGuard)
Type: filesandordirs; Name: "{app}"
; window profile (WebView2 runs as the user, so it lives in the user profile)
Type: filesandordirs; Name: "{localappdata}\BaitGuardUI"

[Registry]
; BaitGuard reads its folder here (HKLM: only admins can redirect it)
Root: HKLM; Subkey: "Software\BaitGuard"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey

[CustomMessages]
SysmonTask=Download and install Microsoft Sysmon (recommended, extends protection; accepts the Sysinternals license)
BadDir=Please install into the suggested Program Files folder, or into a folder named "BaitGuard" directly on a drive (for example D:\BaitGuard).%nBaitGuard runs with administrator rights, so its folder is locked down and removed on uninstall.

[Icons]
Name: "{autoprograms}\BaitGuard"; Filename: "{app}\BaitGuard.exe"; Parameters: "--show"

[Run]
; BaitGuard sets up baits, monitoring and autostart itself on first start
; runascurrentuser: setup already runs as admin (otherwise error 740), --show: open the main window right away
Filename: "{app}\BaitGuard.exe"; Parameters: "--show"; Flags: nowait postinstall runascurrentuser skipifsilent; Description: "{cm:LaunchProgram,BaitGuard}"

[Code]
// Stop the running BaitGuard cleanly, otherwise its files are locked (taskkill lives in System32:
// BaitGuard does not take it for an attack). clean_exit = no "was killed" alarm.
var Stopped, Done: Boolean;  // old BaitGuard stopped / new version installed

function PrepareToInstall(var NeedsRestart: Boolean): String;
var R, I: Integer;
begin
  Stopped := True;
  // the watch service would restart BaitGuard at once and lock its files
  // clean_exit first: from 1.0.21 the watch service only stops when this is announced
  SaveStringToFile(ExpandConstant('{commonappdata}\BaitGuard\clean_exit'), 'setup', False);
  Sleep(1000); // the service accepts "stop" only after it has seen clean_exit
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop BaitGuardWatch', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(1500);
  // otherwise the task restarts the old version every minute while the files are being copied
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/change /tn BaitGuard /disable', '', SW_HIDE, ewWaitUntilTerminated, R);
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/end /tn BaitGuard', '', SW_HIDE, ewWaitUntilTerminated, R);
  // taskkill returns before the process is gone: retry and wait (max ~10 s) so the files are free
  for I := 1 to 20 do
  begin
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM BaitGuard.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
    if R = 128 then Break;  // 128 = no such process
    Sleep(500);
  end;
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
    // only Program Files\BaitGuard or X:\BaitGuard: under a folder users can write to, malware could rename
    // the locked folder and plant its own BaitGuard.exe, which the task then starts with admin rights
    if not ((CompareText(D, ExpandConstant('{autopf}\BaitGuard')) = 0) or
            ((Length(D) = 12) and (Copy(D, 2, 2) = ':\') and (CompareText(Copy(D, 4, 9), 'BaitGuard') = 0))) then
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
    Done := True;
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
      Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
        '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\sysmon\install-sysmon.ps1') +
        '" -Dir "' + ExpandConstant('{app}\sysmon') + '"', '', SW_HIDE, ewWaitUntilTerminated, R);
    end;
    // Start protection now: it boots while the finish page is shown - "Finish" (--show)
    // then only has to show the ready window instead of waiting 5-10 s for a cold start
    if not Exec(ExpandConstant('{sys}\schtasks.exe'), '/run /tn BaitGuard', '', SW_HIDE, ewWaitUntilTerminated, R) or (R <> 0) then
      Exec(ExpandConstant('{app}\BaitGuard.exe'), '', ExpandConstant('{app}'), SW_SHOWNORMAL, ewNoWait, R);
    // the watch service was stopped in PrepareToInstall: start it now, not only when BaitGuard gets to it
    Exec(ExpandConstant('{sys}\sc.exe'), 'start BaitGuardWatch', '', SW_HIDE, ewWaitUntilTerminated, R);
  end;
end;

// Setup cancelled or failed after the old version was stopped: never leave the PC without protection
procedure DeinitializeSetup();
var R: Integer;
begin
  if Stopped and not Done then
  begin
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/change /tn BaitGuard /enable', '', SW_HIDE, ewWaitUntilTerminated, R);
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/run /tn BaitGuard', '', SW_HIDE, ewWaitUntilTerminated, R);
    Exec(ExpandConstant('{sys}\sc.exe'), 'start BaitGuardWatch', '', SW_HIDE, ewWaitUntilTerminated, R);
  end;
end;

[UninstallRun]
; Remove baits, delete autostart, stop the running instance - before the files are gone
Filename: "{app}\BaitGuard.exe"; Parameters: "--uninstall"; Flags: waituntilterminated; RunOnceId: "RemoveBaits"
