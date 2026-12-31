@echo off
cd /d "%~dp0"
if not exist app.py (echo Move this file into the spms folder, next to app.py. & pause & exit /b)
set PY=py
where py >nul 2>nul || set PY=python
%PY% -m pip install -r requirements.txt || (echo Setup failed. Check Python and your internet. & pause & exit /b)
start "" cmd /c "timeout /t 5 >nul & start http://localhost:5000"
%PY% app.py
pause
