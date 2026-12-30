@echo off
rem R85HE Stock Restore - double-click me.
rem Puts exact factory firmware back on an Attack Shark R85HE.
rem Needs Python 3.10+ from python.org (tick "Add to PATH").
cd /d "%~dp0"
set PY=
where py >nul 2>nul && set PY=py -3
if not defined PY (
  where python >nul 2>nul && set PY=python
)
if not defined PY (
  echo Python was not found.
  echo Install Python 3.10 or newer from https://www.python.org/downloads/
  echo During install, tick "Add python.exe to PATH", then run this again.
  pause
  exit /b 1
)
%PY% -c "import hid" >nul 2>nul
if %errorlevel% neq 0 (
  echo Installing the keyboard connection software ^(hidapi^), one time...
  %PY% -m pip install hidapi
  if %errorlevel% neq 0 (
    echo.
    echo hidapi could not be installed - check your internet
    echo connection, then run R85HE-Stock-Restore.bat again.
    echo.
    pause
    exit /b 1
  )
)
%PY% stock_restore.py %*
echo.
pause
