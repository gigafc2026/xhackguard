@echo off
REM XHackGuard launcher - double-click to start, or run from a terminal.
setlocal
cd /d "%~dp0"

where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw "%~dp0main.py" %*
    exit /b 0
)

where python >nul 2>nul
if %errorlevel%==0 (
    python "%~dp0main.py" %*
    exit /b %errorlevel%
)

echo Python was not found on PATH.
echo Install Python 3.9 or newer from https://www.python.org/downloads/windows/
echo and tick "Add python.exe to PATH" during setup.
pause
exit /b 1
