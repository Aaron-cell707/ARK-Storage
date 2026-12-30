@echo off
chcp 65001 >nul
setlocal
set "ROOT=%~dp0"
set "EXE="

if exist "%ROOT%ark-storage.exe" set "EXE=%ROOT%ark-storage.exe"
if not defined EXE if exist "%ROOT%engine\target\x86_64-pc-windows-msvc\release\ark-storage.exe" set "EXE=%ROOT%engine\target\x86_64-pc-windows-msvc\release\ark-storage.exe"
if not defined EXE if exist "%ROOT%engine\target\release\ark-storage.exe" set "EXE=%ROOT%engine\target\release\ark-storage.exe"

if not defined EXE goto :missing

cd /d "%ROOT%"
echo [ARK-Storage] Starting local desktop UI...
echo [ARK-Storage] Close this console window or click Exit in the app to stop.
"%EXE%" ui
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" goto :failed
endlocal
exit /b 0

:missing
echo [ERROR] ark-storage.exe was not found. Searched in order:
echo   1. %ROOT%ark-storage.exe
echo   2. %ROOT%engine\target\x86_64-pc-windows-msvc\release\ark-storage.exe
echo   3. %ROOT%engine\target\release\ark-storage.exe
echo Portable release: keep this script next to ark-storage.exe.
echo Source build: open a terminal in engine\ and run: cargo build --release
pause
endlocal
exit /b 1

:failed
echo.
echo [ERROR] ARK-Storage exited with code %RC%.
pause
endlocal
exit /b %RC%
