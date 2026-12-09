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
DisableDirPage=yes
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

procedure CurStepChanged(CurStep: TSetupStep);
var R: Integer;
begin
  // auch wenn "BaitGuard starten" abgewaehlt ist: Autostart wieder an (Neuinstallation: Aufgabe gibt es noch nicht)
  if CurStep = ssPostInstall then
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/change /tn BaitGuard /enable', '', SW_HIDE, ewWaitUntilTerminated, R);
end;

[UninstallRun]
; Koeder entfernen, Autostart loeschen, laufende Instanz beenden - bevor die Dateien weg sind
Filename: "{app}\BaitGuard.exe"; Parameters: "--uninstall"; Flags: waituntilterminated; RunOnceId: "RemoveBaits"
