@echo off
setlocal
set "PYTHON=%~dp0..\.venv312\Scripts\python.exe"
if not exist "%PYTHON%" set "PYTHON=%~dp0..\.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
    echo RansomShield Python environment was not found.
    echo Create .venv312 or .venv and install requirements.txt first.
    pause
    exit /b 1
)
"%PYTHON%" "%~dp0local_windows_agent.py"
if errorlevel 1 pause
