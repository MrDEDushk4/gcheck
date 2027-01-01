cmake_minimum_required(VERSION 3.16)
project(gmod_dll_checker LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT WIN32)
    message(FATAL_ERROR "This project targets Windows only (uses WinAPI / WinVerifyTrust / CNG).")
endif()

set(GMC_CORE_SOURCES
    src/utils.cpp
    src/signature.cpp
    src/scanner.cpp
    src/cheats_db.cpp
    src/forensics.cpp
    src/forensics_extra.cpp
    src/memory_adv.cpp
    src/gmod_checks.cpp
)

set(GMC_CORE_DEFS
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0601
)

set(GMC_CORE_LIBS
    wintrust
    crypt32
    bcrypt
    psapi
    advapi32
    user32
    shell32
    ole32
    version
    winhttp
)

# 1. Консольная версия (CLI)
add_executable(gmod_dll_checker
    src/main.cpp
    ${GMC_CORE_SOURCES}
)

target_include_directories(gmod_dll_checker PRIVATE src)
target_compile_definitions(gmod_dll_checker PRIVATE ${GMC_CORE_DEFS})
target_link_libraries(gmod_dll_checker PRIVATE ${GMC_CORE_LIBS})

# 2. Визуальная оконная версия (Win32 GUI + GDI+ ресурсы)
add_executable(gmod_dll_checker_gui WIN32
    src/gui_main.cpp
    src/launcher_ui.cpp
    src/qr_report.cpp
    src/resources.rc
    ${GMC_CORE_SOURCES}
)

target_include_directories(gmod_dll_checker_gui PRIVATE src)
target_compile_definitions(gmod_dll_checker_gui PRIVATE ${GMC_CORE_DEFS})
target_link_libraries(gmod_dll_checker_gui PRIVATE
    ${GMC_CORE_LIBS}
    comctl32
    comdlg32
    gdi32
    gdiplus
    shlwapi
    winmm
)

if(MSVC)
    foreach(target gmod_dll_checker gmod_dll_checker_gui)
        target_compile_options(${target} PRIVATE
            /W4
            /utf-8
            /EHsc
            /permissive-
            /sdl
            /GS
            /guard:cf
        )
        # Статическая линковка рантайма (/MT), чтобы .exe работал без установки VC++ Redistributable
        set_property(TARGET ${target} PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        # Явные флаги защиты бинарника + ограничение загрузки импортов System32 (0x800) + UAC
        target_link_options(${target} PRIVATE
            "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
            "/guard:cf"
            "/DYNAMICBASE"
            "/HIGHENTROPYVA"
            "/NXCOMPAT"
            "/CETCOMPAT"
            "/DEPENDENTLOADFLAG:0x800"
            "/RELEASE"
            "/Brepro"
            "/PDBALTPATH:%_PDB%"
        )
    endforeach()
endif()
