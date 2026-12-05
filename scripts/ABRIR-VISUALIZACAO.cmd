@echo off
setlocal
cd /d "%~dp0"
echo FMODD - Diagnostico do Objeto de Visualizacao
echo.
echo Abre uma partida FM24 e pausa com o marcador visivel.
pause
"%~dp0FMODD-Viewer-Probe.exe" --checkpoints 3
echo.
echo Envia o ficheiro viewer_probe_*.json em Documentos\FMODD-Live-Diagnostics
pause
