@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv
  if errorlevel 1 py -3 -m venv .venv
  if errorlevel 1 goto :error
)
call ".venv\Scripts\activate.bat"
python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 (echo Python 3.10 or newer is required.& pause & exit /b 1)
python -m pip install --upgrade pip
if errorlevel 1 goto :error
python -m pip install -r requirements.txt
if errorlevel 1 goto :error
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-server-header
if errorlevel 1 goto :error
exit /b 0
:error
echo CyberShield could not start. Review the error above.
pause
exit /b 1
