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
rem Ship the license texts next to the exe (the LGPL text for psycopg must travel with the build).
copy /y LICENSE dist\CyberShield\ >nul
copy /y NOTICE dist\CyberShield\ >nul
copy /y THIRD_PARTY_NOTICES.md dist\CyberShield\ >nul
xcopy /e /i /y licenses dist\CyberShield\licenses >nul
rem tar writes the zip without the file-lock errors that Compress-Archive can hit while antivirus scans the build.
if exist dist\CyberShield-Windows.zip del /q dist\CyberShield-Windows.zip
tar -a -c -f dist\CyberShield-Windows.zip -C dist CyberShield
if errorlevel 1 goto :error
echo Built: dist\CyberShield\CyberShield.exe
echo Share this file: dist\CyberShield-Windows.zip  (unzip anywhere, run CyberShield.exe)
exit /b 0
:error
echo Build failed. Review the error above.
pause
exit /b 1
