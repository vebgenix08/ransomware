@echo off
setlocal
"%~dp0..\.venv\Scripts\python.exe" "%~dp0local_windows_agent.py"
if errorlevel 1 pause
