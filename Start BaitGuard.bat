@echo off
rem First install: starts the built .exe, which copies itself to C:\Program Files\BaitGuard.
if exist "%ProgramFiles%\BaitGuard\BaitGuard.exe" (
  start "" "%ProgramFiles%\BaitGuard\BaitGuard.exe"
) else (
  start "" "%~dp0dist\BaitGuard\BaitGuard.exe"
)
