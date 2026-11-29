@echo off
rem kenshin: read-only check of this PC against the MHLW cybersecurity checklist (changes nothing).
rem Runs kenshin.ps1 with script execution allowed for this one run only.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0kenshin.ps1"
echo.
pause
