@echo off
cd /d "%~dp0"
if not exist "src\App.ps1" (
  echo.
  echo  Prima estrai TUTTO lo ZIP: tasto destro sul file ZIP, "Estrai tutto".
  echo  Poi apri la cartella estratta e fai doppio clic su AVVIA.bat
  echo.
  pause
  exit /b 1
)
echo Avvio in corso, attendi qualche secondo...
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "src\App.ps1"
if errorlevel 1 (
  echo.
  echo  Il programma non si e' avviato. Su un PC aziendale chiedi al reparto IT.
  pause
)
