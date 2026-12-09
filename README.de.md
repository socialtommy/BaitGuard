# BaitGuard

**Deutsch** · [English](README.md)

[![Selbsttest](../../actions/workflows/selftest.yml/badge.svg)](../../actions/workflows/selftest.yml)
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4)
![Lizenz MIT](https://img.shields.io/badge/Lizenz-MIT-green)

**Köder-Antivirus für Windows.** BaitGuard legt gefälschte Passwort-Listen, Krypto-Wallets, Browser-Profile und Kontoauszüge als Köder aus. Normale Programme öffnen diese Dateien nie. Fasst ein Programm einen Köder an, friert BaitGuard es sofort ein und fragt dich, was passieren soll. Beim normalen Öffnen von Apps und Spielen meldet es sich nicht.

*Bait-file antivirus for Windows: plants fake password lists, crypto wallets, browser profiles and bank statements. Any process that touches one is frozen instantly. Catches info-stealers and ransomware without nagging you when you open apps or games. The interface follows your Windows language (German, English, Spanish, French, Italian, Dutch, Portuguese, Polish, Turkish, Russian) and has a language menu in the header.*

![Dashboard](docs/dashboard.png)

| Einstellungen | Meldung |
|---|---|
| ![Einstellungen](docs/settings.png) | ![Meldung](docs/alert.png) |

## Download

Fertige Version: [Releases](../../releases) → `BaitGuard-Setup-….exe` herunterladen und ausführen. Auf Wunsch installiert das Setup auch Microsoft [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) mit (Häkchen; Download direkt von Microsoft, Signatur wird geprüft). Deinstallieren geht über Windows-Einstellungen → Apps; dabei werden auch alle Köder entfernt.

Updates: Button „Aktualisieren“ im Dashboard. BaitGuard prüft einmal am Tag, ob es eine neue Version gibt, lädt sie nur nach deinem Klick und vergleicht die Prüfsumme. Ein eigenes Update-Fenster zeigt jeden Schritt; du kannst pausieren oder stoppen (bei „Stoppen“ läuft die alte Version weiter).

Die .exe ist noch nicht signiert. Windows SmartScreen warnt deshalb beim ersten Start („Weitere Informationen“ → „Trotzdem ausführen“). Eine kostenlose Signatur über die [SignPath Foundation](https://signpath.org) ist geplant.

## Was es erkennt

- **Info-Stealer**, die Passwörter, Wallets, Discord-Tokens oder Browser-Daten lesen, kopieren oder hochladen
- **Ransomware**: Köder in „Dokumente“ (`!Kontoauszuege_2025.csv`, `!Passwoerter.kdbx`) werden beim Verschlüsseln meist zuerst angefasst. Zusätzlich (mit Sysmon): Löscht ein nicht signiertes Programm in 20 Sekunden 15 Dokumente oder legt sie als `name.docx.xyz` neu an, wird es eingefroren
- **Quarantäne**: Ein beendetes Programm wird in einen gesperrten Ordner verschoben und kann nicht neu starten. Wiederherstellen per Klick. Windows, Program Files und Skript-Programme (Python, PowerShell) werden nie verschoben
- Verschieben, Umbenennen oder Löschen der Köder, auch über Hardlinks oder Schattenkopien
- Versuche, BaitGuard zu beenden, die Windows-Überwachung abzuschalten oder das Protokoll zu löschen
- Neue Autostart-Einträge, PowerShell-Skripte, die Passwörter stehlen, Zwischenablage-Diebstahl und Verbindungen zu Telegram/Discord-Upload-Diensten (über Sysmon)
- Zugriffe, während BaitGuard nicht lief, werden beim nächsten Start nachgemeldet

## Ruhig beim Spielen

- Harmlose Warnungen (verifizierte Apps, Systemprozesse) kommen als Windows-Benachrichtigung unten rechts, nicht als Fenster. Das Schild bleibt grün.
- **Immer erlauben:** Kennst du eine verifizierte App, klickst du in der Liste einmal auf „Immer erlauben“. Die Ausnahme gilt nur für genau diese Datei (SHA-256). Wird sie ausgetauscht oder aktualisiert, warnt BaitGuard wieder. Nicht signierte Programme lassen sich nie erlauben, sie werden immer eingefroren.
- Ein Fenster gibt es nur, wenn ein Programm eingefroren wurde oder jemand BaitGuard angreift.

## Wie es funktioniert

BaitGuard nutzt die Windows-Ereignisüberwachung (SACL-Audit, Ereignis 4663) und optional Sysmon. Es abonniert diese Ereignisse live. Bei einem Treffer hält es den Prozess an. Optional sperrt es ihm das Internet. Danach entscheidest du: fortsetzen oder beenden.

## Einstellungen

Im Tab **Köder**: eigene Köder anlegen (Vorlage wählen, z. B. Passwort-Liste oder Kontoauszug, Namen ändern, Ordner wählen), Köder verschieben oder löschen. Erlaubt sind nur Ordner im eigenen Benutzerordner (nicht OneDrive), höchstens 30 eigene Köder, und BaitGuard überschreibt nie eine vorhandene Datei. Köder in Programmordnern (Wallets, Browser) bleiben an ihrem Ort, weil Datendiebe genau dort suchen. Gelöschte Standard-Köder lassen sich per Klick zurückholen.

Im Tab **Einstellungen**:

- Reaktion bei Treffer: Einfrieren (empfohlen), Sofort beenden oder Nur warnen
- Internet für eingefrorene Programme sperren
- Einzelne Schutzfunktionen an/aus: Browser-Speicher, Zwischenablage, Autostart, DNS, PowerShell, Ransomware-Verhalten. Das kleine **i** neben einer Überschrift erklärt, was sie bedeutet.
- Defender-Vollscan im Leerlauf alle 7, 14 oder 30 Tage (nie beim Spielen)
- Wöchentlicher Kurzbericht als Benachrichtigung (aus, bis du ihn einschaltest)
- Liste der immer erlaubten Programme (Entfernen per Klick)
- Info-Meldungen im Protokoll an/aus

Sprache: Auswahlmenü oben im Dashboard (im Glas-Stil der App). Deutsch, English, Español, Français, Italiano, Nederlands, Português, Polski, Türkçe, Русский. Das Menü ist immer englisch beschriftet, damit man es auch findet, wenn „Auto“ falsch erkennt. „Automatisch“ nimmt die Sprache von Windows (unbekannte Sprache: Englisch). Gilt sofort für Dashboard, Meldungen und Tray-Menü. Seltene technische Meldungen erscheinen in den neuen Sprachen auf Englisch.

Die Einstellungen liegen in `C:\ProgramData\BaitGuard\settings.json`. Nur Admins können sie ändern.

## Selbst bauen

Voraussetzungen: Windows 10/11, Python 3.10+, Admin-Rechte.

```powershell
pip install -r requirements.txt
python baitguard.py --selftest
python tools/test-languages.py   # optional: prüft alle 10 Sprachen (braucht playwright)
python -m PyInstaller --noconfirm BaitGuard.spec
```

Danach `BaitGuard starten.bat` ausführen. BaitGuard kopiert sich nach `C:\Program Files\BaitGuard` und startet mit Windows.

**Sysmon (empfohlen):** Lade [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) von Microsoft und entpacke es in den Ordner `sysmon\`. `update-und-sysmon.cmd` installiert es mit der mitgelieferten `sysmon-config.xml`.

## Befehle

| Befehl | Zweck |
|---|---|
| `python baitguard.py` | Starten (fragt nach Admin-Rechten) |
| `python baitguard.py --selftest` | Logik prüfen, ohne Admin |
| `python baitguard.py --uninstall` | Köder entfernen |

## Grenzen

- Ein Angreifer mit Admin-Rechten kann BaitGuard beenden oder die Festplatte roh lesen.
- Windows liefert die Ereignisse mit etwa 1 Sekunde Verzögerung.
- Ransomware kann vor dem Köder schon einige Dateien verschlüsseln. Backups bleiben wichtig.
- Ransomware, die Dateien nur umbenennt statt neu anzulegen, erkennen nur die Köder.
- BaitGuard ergänzt Microsoft Defender, es ersetzt ihn nicht.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
