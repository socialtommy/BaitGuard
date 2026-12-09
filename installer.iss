; Inno-Setup-Skript: baut BaitGuard-Setup.exe aus dist\BaitGuard (siehe .github/workflows/release.yml)
; Version kommt von aussen: iscc /DAppVersion=1.0.0 installer.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6F3C2A51-9B7E-4D2A-8C1F-BA17C0A4D001}
AppName=BaitGuard
AppVersion={#AppVersion}
AppPublisher=BaitGuard contributors
DefaultDirName={autopf}\BaitGuard
; Ordner waehlbar; das Setup erzwingt einen Ordner namens BaitGuard und riegelt ihn ab (siehe [Code])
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
ShowLanguageDialog=auto

[Languages]
; gleiche 10 Sprachen wie das Programm; Setup waehlt automatisch die Windows-Sprache
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "de"; MessagesFile: "compiler:Languages\German.isl"
Name: "es"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"
Name: "it"; MessagesFile: "compiler:Languages\Italian.isl"
Name: "nl"; MessagesFile: "compiler:Languages\Dutch.isl"
Name: "pt"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"
Name: "pl"; MessagesFile: "compiler:Languages\Polish.isl"
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[Files]
Source: "dist\BaitGuard\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
Source: "sysmon-config.xml"; DestDir: "{app}\sysmon"; Flags: ignoreversion
Source: "tools\install-sysmon.ps1"; DestDir: "{app}\sysmon"; Flags: ignoreversion

[Tasks]
; Sysmon (Microsoft) liefert Prozess-, Netz- und Autostart-Ereignisse: ohne bleibt nur die Koeder-Ueberwachung
Name: "sysmon"; Description: "{cm:SysmonTask}"

[UninstallDelete]
; heruntergeladene Sysmon-Dateien (der laufende Dienst liegt in C:\Windows und bleibt)
Type: filesandordirs; Name: "{app}\sysmon"

[Registry]
; BaitGuard liest hier seinen Ordner (HKLM: nur Admins koennen ihn umbiegen)
Root: HKLM; Subkey: "Software\BaitGuard"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey

[CustomMessages]
SysmonTask=Download and install Microsoft Sysmon (recommended, extends protection; accepts the Sysinternals license)
de.SysmonTask=Microsoft Sysmon herunterladen und installieren (empfohlen, erweitert den Schutz; stimmt der Sysinternals-Lizenz zu)
BadDir=Please choose a folder named "BaitGuard" on a local drive (for example D:\Programs\BaitGuard).%nBaitGuard runs with administrator rights, so its folder is locked down and removed on uninstall.
de.BadDir=Bitte einen Ordner namens "BaitGuard" auf einem lokalen Laufwerk waehlen (z. B. D:\Programme\BaitGuard).%nBaitGuard laeuft mit Admin-Rechten, daher wird sein Ordner abgesichert und bei der Deinstallation geloescht.

[Icons]
Name: "{autoprograms}\BaitGuard"; Filename: "{app}\BaitGuard.exe"; Parameters: "--show"

[Run]
; BaitGuard richtet beim ersten Start Koeder, Ueberwachung und Autostart selbst ein
; runascurrentuser: Setup laeuft schon als Admin (sonst Fehler 740), --show: Hauptfenster gleich oeffnen
Filename: "{app}\BaitGuard.exe"; Parameters: "--show"; Flags: nowait postinstall runascurrentuser; Description: "{cm:LaunchProgram,BaitGuard}"

[Code]
// Laufendes BaitGuard sauber beenden, sonst sind seine Dateien gesperrt (taskkill liegt in System32:
// BaitGuard haelt das nicht fuer einen Angriff). clean_exit = kein "wurde abgeschossen"-Alarm.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var R: Integer;
begin
  SaveStringToFile(ExpandConstant('{commonappdata}\BaitGuard\clean_exit'), '', False);
  // Aufgabe startet sonst jede Minute die alte Version neu, waehrend die Dateien kopiert werden
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/change /tn BaitGuard /disable', '', SW_HIDE, ewWaitUntilTerminated, R);
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/end /tn BaitGuard', '', SW_HIDE, ewWaitUntilTerminated, R);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM BaitGuard.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
  Result := '';
end;

function SetWindowPos(hWnd: HWND; hWndInsertAfter: LongInt; X, Y, cx, cy: Integer; uFlags: Cardinal): BOOL;
  external 'SetWindowPos@user32.dll stdcall';
function SetForegroundWindow(hWnd: HWND): BOOL; external 'SetForegroundWindow@user32.dll stdcall';

// Solange eine Eingabe noetig ist, bleibt das Setup vor allem (auch vor Spielen im Vollbild).
// Waehrend die Dateien kopiert werden, darf es nach hinten.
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
    // nur X:\...\BaitGuard: nie eine Laufwerkswurzel, ein Netzpfad oder ein fremder Ordner (wird abgeriegelt/geloescht)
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
  // auch wenn "BaitGuard starten" abgewaehlt ist: Autostart wieder an (Neuinstallation: Aufgabe gibt es noch nicht)
  if CurStep = ssPostInstall then
  begin
    // Ordner abriegeln: nur Admins/SYSTEM schreiben, Benutzer lesen und starten (wie Program Files).
    // Sonst koennte Malware ohne Admin-Rechte BaitGuard.exe tauschen, das mit Admin-Rechten startet.
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + ExpandConstant('{app}') + '" /setowner *S-1-5-32-544 /T /C /Q', '', SW_HIDE, ewWaitUntilTerminated, R);
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + ExpandConstant('{app}') + '" /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /C /Q', '', SW_HIDE, ewWaitUntilTerminated, R);
    // Dateien darin: eigene Rechte weg, nur vom Ordner erben (OI/CI-Rechte direkt auf Dateien = niemand darf starten)
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + ExpandConstant('{app}') + '\*" /reset /T /C /Q', '', SW_HIDE, ewWaitUntilTerminated, R);
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/change /tn BaitGuard /enable', '', SW_HIDE, ewWaitUntilTerminated, R);
    // vor dem Start von BaitGuard: es abonniert Sysmon beim Start
    if WizardIsTaskSelected('sysmon') then
    begin
      WizardForm.StatusLabel.Caption := 'Sysmon ...';
      try
        DownloadTemporaryFile('https://download.sysinternals.com/files/Sysmon.zip', 'Sysmon.zip', '', nil);
        FileCopy(ExpandConstant('{tmp}\Sysmon.zip'), ExpandConstant('{app}\sysmon\Sysmon.zip'), False);
      except
        Log('Sysmon-Download fehlgeschlagen: ' + GetExceptionMessage);  // offline: BaitGuard laeuft auch ohne
      end;
      Exec(ExpandConstant('{sys}\WindowsPowerShell1.0\powershell.exe'),
        '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\sysmon\install-sysmon.ps1') +
        '" -Dir "' + ExpandConstant('{app}\sysmon') + '"', '', SW_HIDE, ewWaitUntilTerminated, R);
    end;
    // Schutz schon jetzt starten: faehrt hoch, waehrend die Fertig-Seite zu sehen ist - "Fertigstellen" (--show)
    // muss dann nur noch das fertige Fenster zeigen statt 5-10 s auf einen Kaltstart zu warten
    if not Exec(ExpandConstant('{sys}\schtasks.exe'), '/run /tn BaitGuard', '', SW_HIDE, ewWaitUntilTerminated, R) or (R <> 0) then
      Exec(ExpandConstant('{app}\BaitGuard.exe'), '', ExpandConstant('{app}'), SW_SHOWNORMAL, ewNoWait, R);
  end;
end;

[UninstallRun]
; Koeder entfernen, Autostart loeschen, laufende Instanz beenden - bevor die Dateien weg sind
Filename: "{app}\BaitGuard.exe"; Parameters: "--uninstall"; Flags: waituntilterminated; RunOnceId: "RemoveBaits"
