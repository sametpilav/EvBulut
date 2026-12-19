@echo off
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "ROOT_DIR=%%~fI"

set "PRESET=%~1"
if "%PRESET%"=="" set "PRESET=windows-msvc-release"

set "JOBS=%~2"
if "%JOBS%"=="" set "JOBS=%NUMBER_OF_PROCESSORS%"
if "%JOBS%"=="" set "JOBS=1"

:: Add Qt bin dir and vcpkg bin dir to PATH so test executables find DLLs
for %%B in ("%ROOT_DIR%\.deps\qt" "C:\Qt") do (
    if exist "%%~B" (
        for /d %%V in ("%%~B\6.8.*") do (
            if exist "%%~V\msvc2022_64\bin" (
                set "PATH=%%~V\msvc2022_64\bin;!PATH!"
            )
        )
    )
)
if exist "%ROOT_DIR%\build\%PRESET%\vcpkg_installed\x64-windows\bin" (
    set "PATH=%ROOT_DIR%\build\%PRESET%\vcpkg_installed\x64-windows\bin;!PATH!"
)

echo [INFO] Running tests for preset "%PRESET%" using %JOBS% parallel jobs...
ctest --preset "%PRESET%" --output-on-failure --parallel "%JOBS%"
exit /b %ERRORLEVEL%
