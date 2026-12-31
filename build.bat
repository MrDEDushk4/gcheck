@echo off
chcp 65001 >nul
setlocal

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" (
    echo [Ошибка] Не найден vswhere.exe. Установите Visual Studio с компонентом "Разработка классических приложений на C++".
    pause
    exit /b 1
)

for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    set "VS_PATH=%%i"
)

if "%VS_PATH%"=="" (
    echo [Ошибка] Не найден установленный MSVC toolchain (x64).
    pause
    exit /b 1
)

call "%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1

cmake -S "%~dp0" -B "%~dp0build" -A x64
if errorlevel 1 exit /b 1

cmake --build "%~dp0build" --config Release
if errorlevel 1 exit /b 1

echo.
echo Готово:
echo   GUI: %~dp0build\Release\gmod_dll_checker_gui.exe
echo   CLI: %~dp0build\Release\gmod_dll_checker.exe
pause
