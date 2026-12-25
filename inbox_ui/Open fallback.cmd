@echo off
cd /d "%~dp0"
set "CASIO_PY=F:\SkydiveLocal\offline-node\.venv\Scripts\python.exe"
if exist "%CASIO_PY%" (
    "%CASIO_PY%" -B launch.py fallback
) else (
    python -B launch.py fallback
)
if errorlevel 1 pause
