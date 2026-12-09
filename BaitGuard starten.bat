@echo off
rem Erste Installation: startet die gebaute .exe, die sich nach C:\Program Files\BaitGuard kopiert.
if exist "%ProgramFiles%\BaitGuard\BaitGuard.exe" (
  start "" "%ProgramFiles%\BaitGuard\BaitGuard.exe"
) else (
  start "" "%~dp0dist\BaitGuard\BaitGuard.exe"
)
