@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "PRESET=%~1"
if "%PRESET%"=="" set "PRESET=windows-msvc-release"

set "JOBS=%~2"
if "%JOBS%"=="" set "JOBS=%NUMBER_OF_PROCESSORS%"

call "%SCRIPT_DIR%configure.bat" "%PRESET%"
if errorlevel 1 exit /b %ERRORLEVEL%

call "%SCRIPT_DIR%build.bat" "%PRESET%" "%JOBS%"
if errorlevel 1 exit /b %ERRORLEVEL%

call "%SCRIPT_DIR%test.bat" "%PRESET%" "%JOBS%"
exit /b %ERRORLEVEL%
