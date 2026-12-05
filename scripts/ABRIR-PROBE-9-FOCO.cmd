@echo off
cd /d "%~dp0"
echo FMODD Probe 9: monitorizacao dos 3 offsets durante 300 segundos.
echo Abre primeiro uma partida no relvado do FM24.
"%~dp0FMODD-Probe-9-Focus.exe" --focus-live 300
if errorlevel 1 pause
