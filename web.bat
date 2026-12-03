@echo off
setlocal
cd /d "%~dp0"

rem Запуск веб-интерфейса тренажёра на Windows.
rem   web.bat                 - http://127.0.0.1:8765 и открыть браузер
rem   web.bat --port 9000     - другой порт
rem   web.bat --no-open       - не открывать браузер

set "PY="
py -3 -c "import sys; assert sys.version_info.major==3 and sys.version_info.minor>=10" >nul 2>nul && set "PY=py -3"
if not defined PY (
  python -c "import sys; assert sys.version_info.major==3 and sys.version_info.minor>=10" >nul 2>nul && set "PY=python"
)

if not defined PY (
  echo.
  echo Python 3.10 or newer was not found.
  echo Install it from https://www.python.org/downloads/
  echo and enable "Add python.exe to PATH" during setup.
  echo.
  pause
  exit /b 1
)

%PY% -u web\server.py %*
if errorlevel 1 (
  echo.
  echo The server stopped with an error.
  pause
)
