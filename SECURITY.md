# Sicherheitslücken melden / Reporting vulnerabilities

Bitte Sicherheitslücken **nicht** als öffentliches Issue melden. Nutze stattdessen auf GitHub
**Security → Report a vulnerability** (private Meldung). Ich antworte so schnell wie möglich.

Please do **not** open a public issue for security problems. Use **Security → Report a vulnerability**
on GitHub to send a private report.

Besonders interessant / especially interesting:

- Wege, BaitGuard ohne Admin-Rechte zu beenden, zu umgehen oder seine Einstellungen zu ändern
- Wege, über BaitGuard (läuft mit Admin-Rechten) eigenen Code mit Admin-Rechten auszuführen
- Köder-Zugriffe, die nicht erkannt werden

## Bekannte Grenzen / Known limits

BaitGuard ist ein Zusatz zu Windows Defender, kein Ersatz. Ehrlich benannt:

- **Echte Passwort-Speicher (Browser, Discord ...) werden nur überwacht, nicht gesperrt.** Windows meldet den Zugriff
  erst *nach* dem Lesen. Eine sehr schnelle Malware kann dort lesen, bevor sie eingefroren wird. **Köder** dagegen sind
  per Zugriffsliste gesperrt: Lesen scheitert sofort, es wird nichts gestohlen.
- **Signiert heißt nicht vertrauenswürdig.** Ein gültig signiertes Programm löst nur eine Warnung aus (damit Spiele und
  Browser nicht ständig blockiert werden). Missbrauchte, signierte Windows-Werkzeuge werden nur über Skript-Erkennung,
  Defender und Sysmon abgedeckt.
- **Zwischenablage- und PowerShell-Erkennung sind Heuristiken** und können getäuscht werden.
- **Angreifer mit Administrator-Rechten sind außerhalb des Schutzmodells.** Wer Admin ist, kann jede Software abschalten.
  BaitGuard meldet Manipulationen (Audit aus, Log gelöscht, Einstellungen geändert) so weit Windows sie protokolliert.
- **Ohne Sysmon** fehlen die Ereignisse für Prozessstart, Rohzugriff und DNS; der Kern (Köder, Audit) funktioniert trotzdem.

Known limits (English): real credential stores are audited, not locked (Windows reports access after the read);
signed ≠ trusted (signed programs only trigger a warning); clipboard and PowerShell detection are heuristics;
an attacker who already has administrator rights is out of scope; without Sysmon, process-start, raw-disk and DNS
events are missing while the core (baits, audit) keeps working.

## Härtung im Programm / Built-in hardening

- Das Fenster darf nur eine feste Liste von Funktionen aufrufen (`expose`), keinen Zugriff auf Python-Interna.
- Datenordner `C:\ProgramData\BaitGuard`: nur Administratoren/SYSTEM. Gehört ein vorhandener Ordner nicht den
  Administratoren, wird sein Inhalt beim Start verworfen.
- Update: SHA-256-Prüfung, unsichere ZIP-Pfade werden abgelehnt, Start über den Explorer (nicht mit Admin-Rechten vererbt).
- `WEBVIEW2_*`-Umgebungsvariablen werden vor dem Start entfernt (sie ließen den Admin-Browser umlenken).
- **Herzschlag gegen Anhalten:** Wird der Prozess angehalten (suspendiert) statt beendet, tickt der Herzschlag nicht
  mehr. Die geplante Minuten-Aufgabe erkennt die hängende Instanz, beendet sie und übernimmt den Schutz. Das schließt
  die Lücke, dass ein Angreifer mit Admin-Rechten BaitGuard lautlos pausiert, ohne einen „beendet"-Alarm auszulösen.
- **Keine Pfade aus Umgebungsvariablen:** Benutzer-Variablen (HKCU\Environment) erbt auch die Admin-Aufgabe.
  `ProgramFiles`, `ProgramData`, `SystemRoot`, `PATH`, `PSModulePath`, `USERPROFILE` und `TEMP` kommen deshalb aus dem
  Kernel bzw. HKLM. Windows-Programme werden mit vollem System32-Pfad gestartet, `cmd` mit `/d` (ohne AutoRun),
  PowerShell nur mit Windows-eigenen Modulen. Das Protokoll öffnet immer im Windows-Editor (keine HKCU-Dateiverknüpfung).
- **Lokale Builds nie ohne UAC:** Ein Build im Benutzerordner wird nicht mehr von BaitGuard (Admin) gestartet, sondern
  über den Explorer mit UAC-Abfrage. Sonst könnte jedes Benutzerprogramm die dortige `.exe` tauschen und Admin werden.
- **Quarantäne gegen Junction-Tricks:** Datei bzw. Zielordner werden beim Verschieben offen gehalten und ihr echter Ort
  geprüft. Ein Ordnertausch gegen eine Junction (z. B. auf `Program Files`) wird abgelehnt.
- **Starter mit einfrieren:** Greift ein Programm einen Köder an, werden auch die Programme eingefroren (bzw. beendet),
  die es gestartet haben – bis zu drei Ebenen, solange sie unsigniert oder Skript-Programme sind. Explorer, Windows und
  verifizierte Apps beenden die Kette. „Fortsetzen" taut alles wieder auf.
- **Admin-Manipulationen werden gemeldet:** Ändert ein fremdes Programm `settings.json` oder `allowed.json`, schreibt
  BaitGuard den eigenen Stand zurück und alarmiert. Hält jemand Sysmon an, gibt es Alarm und das Dashboard zeigt es.
- Ausnahmen für `Program Files` gelten nur für signierte Programme (manche Installer lassen Unterordner beschreibbar).
- **Autostart sofort:** Änderungen an Run-Keys und Autostart-Ordnern meldet Windows sofort (nicht nur alle 30 s).
  Ein Eintrag, der nur kurz beim Herunterfahren existiert, fällt so trotzdem auf.
- **Zwischenablage:** Ein Adress-Tausch ohne Tastatur-/Mauseingabe dazwischen zählt bis 60 s als Diebstahl.
- Signierte Windows-Werkzeuge, die Angreifer missbrauchen (`tar`, `mavinject`, `sudo` …), werden eingefroren.

Weitere bekannte Grenzen: Ein Köder-*Ordner* lässt sich ohne Admin umbenennen (Recht des Elternordners); die Datei
darin bleibt gesperrt und überwacht, BaitGuard legt den Köder neu aus. Reines Umbenennen vieler Dateien (Ransomware)
meldet Windows nicht – die „!"-Köder in Dokumente werden aber zuerst getroffen.

Honest limits for an attacker who already has administrator rights: they can disable the scheduled task, overwrite the
`.exe`, or remove a bait's audit (SACL) and lock (DACL) within the 15-second self-check window. These are inherent to
the Windows privilege model (`WRITE_DAC`/`SeTakeOwnershipPrivilege` require admin) and documented above, not bugs.
