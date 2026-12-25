@echo off
setlocal
cd /d "%~dp0"
echo Open http://127.0.0.1:5050 in your browser.
".venv\Scripts\python.exe" -B app.py
pause
