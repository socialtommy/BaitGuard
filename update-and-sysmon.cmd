@echo off
rem Start by double-click in Explorer (NOT from the Claude app: it redirects AppData).
net session >nul 2>&1 || (powershell -NoProfile -Command "Start-Process '%~f0' -Verb RunAs" & exit /b)
set D=%~dp0
set D=%D:~0,-1%
set L=%D%\update.log
echo Start %date% %time% > "%L%"

rem 1. stop the running BaitGuard cleanly (clean_exit = no "was killed" alarm),
rem    watchdog task off briefly so it does not restart the old version right away
echo.> "C:\ProgramData\BaitGuard\clean_exit"
schtasks /change /tn BaitGuard /disable >> "%L%" 2>&1
schtasks /end /tn BaitGuard >> "%L%" 2>&1
taskkill /F /IM BaitGuard.exe >> "%L%" 2>&1
ping -n 3 127.0.0.1 >nul
robocopy "%D%\dist_new\BaitGuard" "%ProgramFiles%\BaitGuard" /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS >> "%L%"
echo ROBOCOPY EXIT %errorlevel% >> "%L%"

rem 3. Sysmon: if it is already running, only renew the configuration (uninstall + immediate reinstall
rem    without reboot fails with "wevtutil.exe returned failure")
sc query Sysmon64 >nul 2>&1 && (
  "%D%\sysmon\Sysmon64.exe" -c "%D%\sysmon-config.xml" >> "%L%" 2>&1
) || (
  "%D%\sysmon\Sysmon64.exe" -accepteula -i "%D%\sysmon-config.xml" >> "%L%" 2>&1
)
echo SYSMON EXIT %errorlevel% >> "%L%"

rem Own system hardening (Defender/ASR, network, firewall ...): not in the repo
if exist "%D%\lokal-haertung.cmd" call "%D%\lokal-haertung.cmd"

rem 4. watchdog task back on and start BaitGuard (outside any app sandbox)
schtasks /change /tn BaitGuard /enable >> "%L%" 2>&1
schtasks /run /tn BaitGuard >> "%L%" 2>&1
icacls "%L%" /grant *S-1-5-32-545:R >nul
