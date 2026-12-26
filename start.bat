@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 goto fail
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto fail
start "" http://127.0.0.1:8501
".venv\Scripts\python.exe" -m streamlit run app.py
exit /b
:fail
echo Setup failed. Install Python 3.11 or 3.12 and check package access.
pause
exit /b 1
