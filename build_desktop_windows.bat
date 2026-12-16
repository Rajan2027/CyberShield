@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv
  if errorlevel 1 py -3 -m venv .venv
  if errorlevel 1 goto :error
)
call ".venv\Scripts\activate.bat"
python -m pip install --upgrade pip
python -m pip install -r requirements-desktop.txt
if errorlevel 1 goto :error
pyinstaller desktop\cybershield.spec --noconfirm --distpath dist --workpath build
if errorlevel 1 goto :error
echo.
powershell -NoProfile -Command "Compress-Archive -Path dist\CyberShield -DestinationPath dist\CyberShield-Windows.zip -Force"
echo Built: dist\CyberShield\CyberShield.exe
echo Share this file: dist\CyberShield-Windows.zip  (unzip anywhere, run CyberShield.exe)
exit /b 0
:error
echo Build failed. Review the error above.
pause
exit /b 1
