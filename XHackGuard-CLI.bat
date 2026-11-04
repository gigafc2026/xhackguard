@echo off
REM XHackGuard CLI launcher - opens a console and passes arguments through.
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if %errorlevel%==0 (
    python "%~dp0main.py" %*
    echo.
    pause
    exit /b %errorlevel%
)

echo Python was not found on PATH.
echo Install Python 3.9 or newer from https://www.python.org/downloads/windows/
pause
exit /b 1
