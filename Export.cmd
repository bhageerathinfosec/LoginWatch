@echo off
setlocal
cd /d "%~dp0"
".venv\Scripts\python.exe" -B app.py --export
pause
