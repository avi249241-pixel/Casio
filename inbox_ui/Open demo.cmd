@echo off
cd /d "%~dp0"
set "CASIO_PY=F:\SkydiveLocal\offline-node\.venv\Scripts\python.exe"
if exist "%CASIO_PY%" (
    "%CASIO_PY%" -B launch.py demo
) else (
    python -B launch.py demo
)
if errorlevel 1 pause
