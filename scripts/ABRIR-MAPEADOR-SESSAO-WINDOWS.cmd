@echo off
setlocal
cd /d "%~dp0"
echo FMODD - Mapeador de Sessao FM24 - apenas leitura
echo.
echo Abre uma partida no FM24 antes de continuar.
pause
"%~dp0FMODD-Session-Mapper.exe"
if errorlevel 1 (
  echo.
  echo Falha no diagnostico. Envia a mensagem acima.
) else (
  echo.
  echo Envia o ficheiro session_mapper_*.json da pasta Documentos\FMODD-Live-Diagnostics.
)
pause
