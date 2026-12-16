@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul || (echo Python 3.9+ is required. & pause & exit /b 1)
python poc_cli.py %*
echo.
pause