@echo off
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "ROOT_DIR=%%~fI"

set "PRESET=%~1"
if "%PRESET%"=="" set "PRESET=windows-msvc-release"

:: Locate Visual Studio vcvars64.bat
set "VCVARS="
if exist "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
) else if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
) else if exist "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
) else if exist "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat"
)

if defined VCVARS (
    call "%VCVARS%" >nul
    if errorlevel 1 exit /b 1
) else (
    echo [WARN] vcvars64.bat not found in default locations; relying on current environment.
)

:: Locate vcpkg toolchain
set "TOOLCHAIN_ARG="
if defined VCPKG_ROOT (
    if exist "%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake" (
        set "TOOLCHAIN_ARG=-DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake"
    )
) else if exist "C:\Program Files\Microsoft Visual Studio\18\Community\VC\vcpkg\scripts\buildsystems\vcpkg.cmake" (
    set "TOOLCHAIN_ARG=-DCMAKE_TOOLCHAIN_FILE=C:\Program Files\Microsoft Visual Studio\18\Community\VC\vcpkg\scripts\buildsystems\vcpkg.cmake"
)

:: Locate Qt 6.8 LTS
set "QT_PREFIX="
if defined QTDIR (
    set "QT_PREFIX=%QTDIR%"
) else (
    for %%B in ("%ROOT_DIR%\.deps\qt" "C:\Qt") do (
        if exist "%%~B" (
            for /d %%V in ("%%~B\6.8.*") do (
                if exist "%%~V\msvc2022_64\lib\cmake\Qt6\Qt6Config.cmake" (
                    set "QT_PREFIX=%%~V\msvc2022_64"
                )
            )
        )
    )
)

set "PREFIX_ARG="
if defined QT_PREFIX (
    set "PREFIX_ARG=-DCMAKE_PREFIX_PATH=%QT_PREFIX%"
    echo [INFO] Using Qt6 at: %QT_PREFIX%
) else (
    echo [WARN] Qt 6.8 LTS not auto-detected. Pass CMAKE_PREFIX_PATH or install via aqtinstall.
)

echo [INFO] Configuring EvBulut with preset: %PRESET%
if defined TOOLCHAIN_ARG if defined PREFIX_ARG (
    cmake --preset "%PRESET%" -S "%ROOT_DIR%" "%TOOLCHAIN_ARG%" "%PREFIX_ARG%"
    exit /b %ERRORLEVEL%
)
if defined TOOLCHAIN_ARG (
    cmake --preset "%PRESET%" -S "%ROOT_DIR%" "%TOOLCHAIN_ARG%"
    exit /b %ERRORLEVEL%
)
if defined PREFIX_ARG (
    cmake --preset "%PRESET%" -S "%ROOT_DIR%" "%PREFIX_ARG%"
    exit /b %ERRORLEVEL%
)
cmake --preset "%PRESET%" -S "%ROOT_DIR%"
exit /b %ERRORLEVEL%
