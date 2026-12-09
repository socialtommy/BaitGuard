@echo off
rem Per Doppelklick im Explorer starten (NICHT aus der Claude-App: die leitet AppData um).
net session >nul 2>&1 || (powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b)
set D=%~dp0
set D=%D:~0,-1%
set L=%D%\update.log
echo Start %date% %time% > "%L%"

rem 1. laufendes BaitGuard sauber beenden (clean_exit = kein "wurde abgeschossen"-Alarm),
rem    Waechter-Aufgabe kurz aus, damit sie die alte Version nicht sofort neu startet
echo.> "C:\ProgramData\BaitGuard\clean_exit"
schtasks /change /tn BaitGuard /disable >> "%L%" 2>&1
schtasks /end /tn BaitGuard >> "%L%" 2>&1
taskkill /F /IM BaitGuard.exe >> "%L%" 2>&1
ping -n 3 127.0.0.1 >nul
robocopy "%D%\dist_new\BaitGuard" "%ProgramFiles%\BaitGuard" /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS >> "%L%"
echo ROBOCOPY EXIT %errorlevel% >> "%L%"

rem 3. Sysmon: laeuft er schon, nur Konfiguration erneuern (Deinstallieren + sofort Neuinstallieren
rem    ohne Neustart scheitert an "wevtutil.exe returned failure")
sc query Sysmon64 >nul 2>&1 && (
  "%D%\sysmon\Sysmon64.exe" -c "%D%\sysmon-config.xml" >> "%L%" 2>&1
) || (
  "%D%\sysmon\Sysmon64.exe" -accepteula -i "%D%\sysmon-config.xml" >> "%L%" 2>&1
)
echo SYSMON EXIT %errorlevel% >> "%L%"

rem Eigene System-Haertung (Defender/ASR, Netzwerk, Firewall ...): liegt nicht im Repo
if exist "%D%\lokal-haertung.cmd" call "%D%\lokal-haertung.cmd"

rem 4. Waechter-Aufgabe wieder an und BaitGuard starten (ausserhalb jeder App-Sandbox)
schtasks /change /tn BaitGuard /enable >> "%L%" 2>&1
schtasks /run /tn BaitGuard >> "%L%" 2>&1
icacls "%L%" /grant *S-1-5-32-545:R >nul
