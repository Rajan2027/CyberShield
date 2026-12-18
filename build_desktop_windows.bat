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
rem Optional: build the Setup.exe installer when Inno Setup is installed (winget install JRSoftware.InnoSetup).
set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" goto :noinstaller
"%ISCC%" /Qp installer.iss
if errorlevel 1 goto :error
echo Installer: dist\CyberShield-Setup.exe  (a Next, Next, Finish setup wizard)
goto :done
:noinstaller
echo Inno Setup not found, so no Setup.exe was made. Install it with: winget install JRSoftware.InnoSetup
:done
exit /b 0
:error
echo Build failed. Review the error above.
pause
exit /b 1
