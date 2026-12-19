@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "ROOT_DIR=%%~fI"

set "PRESET=%~1"
if "%PRESET%"=="" set "PRESET=ubuntu-gcc-release"

set "JOBS=%~2"
if "%JOBS%"=="" set "JOBS=%NUMBER_OF_PROCESSORS%"
if "%JOBS%"=="" set "JOBS=1"

set "DOCKER_BUILDKIT=1"
echo [INFO] Building Ubuntu Docker verification image (preset=%PRESET%, jobs=%JOBS%)...
docker build --build-arg PRESET=%PRESET% --build-arg JOBS=%JOBS% -f "%ROOT_DIR%\docker\Dockerfile" -t evbulut-ubuntu-test "%ROOT_DIR%"
if errorlevel 1 exit /b %ERRORLEVEL%

echo [INFO] Running Ubuntu test suite in Docker with %JOBS% parallel jobs...
docker run --rm -e JOBS=%JOBS% evbulut-ubuntu-test
exit /b %ERRORLEVEL%
