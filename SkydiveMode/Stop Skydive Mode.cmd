@echo off
setlocal
call "%~dp0..\Stop Casio.bat" %*
exit /b %ERRORLEVEL%
