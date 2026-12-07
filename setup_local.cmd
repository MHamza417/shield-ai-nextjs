@echo off
cd /d "%~dp0"
python scripts\local.py setup
if errorlevel 1 (
  echo Setup failed. Review the error above.
  pause
  exit /b 1
)
pause
