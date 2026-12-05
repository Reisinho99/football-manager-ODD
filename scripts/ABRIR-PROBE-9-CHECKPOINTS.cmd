@echo off
cd /d "%~dp0"
echo FMODD Probe 9: correlacao com resultados introduzidos pelo utilizador.
echo Abre primeiro uma partida e pausa o relvado.
"%~dp0FMODD-Probe-9-Focus.exe"
if errorlevel 1 pause
