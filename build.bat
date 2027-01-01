@echo off
chcp 65001 >nul
setlocal

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo [Ошибка] Не найден vswhere.exe. Установите Visual Studio с компонентом "Разработка классических приложений на C++".
    if /I not "%~1"=="--no-pause" pause
    exit /b 1
)

set "VS_PATH="
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    set "VS_PATH=%%i"
)

if "%VS_PATH%"=="" (
    echo [Ошибка] Не найден установленный MSVC toolchain ^(x64^).
    if /I not "%~1"=="--no-pause" pause
    exit /b 1
)

if not exist "%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat" (
    echo [Ошибка] Не найден vcvars64.bat в "%VS_PATH%".
    if /I not "%~1"=="--no-pause" pause
    exit /b 1
)

call "%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1

where cmake >nul 2>&1
if errorlevel 1 (
    echo [Ошибка] Не найден cmake в PATH после инициализации vcvars64.bat.
    if /I not "%~1"=="--no-pause" pause
    exit /b 1
)

cmake -S "%~dp0." -B "%~dp0build" -A x64
if errorlevel 1 exit /b 1

cmake --build "%~dp0build" --config Release
if errorlevel 1 exit /b 1

echo.
echo Готово:
echo   GUI: %~dp0build\Release\gmod_dll_checker_gui.exe
echo   CLI: %~dp0build\Release\gmod_dll_checker.exe
certutil -hashfile "%~dp0build\Release\gmod_dll_checker_gui.exe" SHA256
certutil -hashfile "%~dp0build\Release\gmod_dll_checker.exe" SHA256
if /I not "%~1"=="--no-pause" pause
