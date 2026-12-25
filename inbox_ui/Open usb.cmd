@echo off
cd /d "%~dp0"
set "CASIO_PY=F:\SkydiveLocal\offline-node\.venv\Scripts\python.exe"
if exist "%CASIO_PY%" (
    "%CASIO_PY%" -B launch.py usb
) else (
    python -B launch.py usb
)
if errorlevel 1 pause
