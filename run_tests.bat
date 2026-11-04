@echo off
REM Runs the full XHackGuard test suite and reports the result.
setlocal enabledelayedexpansion
cd /d "%~dp0"

set FAILED=0

call :run "self-test (detection smoke)"        "python main.py --self-test"
call :run "end-to-end (scan + exporters)"      "python tests\test_end_to_end.py"
call :run "detection quality (precision)"      "python tests\test_detection_quality.py"
call :run "layout (window renders)"            "python tests\test_layout.py"
call :run "gui smoke (widget tree)"            "python tests\smoke_gui.py"
call :run "performance (large tree)"           "python tests\test_performance.py"

echo.
if %FAILED%==0 (
    echo ==========================================
    echo  ALL TESTS PASSED
    echo ==========================================
    exit /b 0
) else (
    echo ==========================================
    echo  %FAILED% TEST GROUP^(S^) FAILED
    echo ==========================================
    exit /b 1
)

:run
echo.
echo ------------------------------------------
echo  %~1
echo ------------------------------------------
%~2
if errorlevel 1 set /a FAILED+=1
exit /b 0
