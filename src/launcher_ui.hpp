#pragma once

#include <windows.h>
#include <cstdint>
#include <string>

namespace gmc {

// Битовая маска разделов для выборочной проверки (по умолчанию включены все)
enum ScanSectionMask : uint32_t {
    SCAN_SEC_GAME_MEM  = 1u << 0,
    SCAN_SEC_GAME_DISK = 1u << 1,
    SCAN_SEC_PROCS     = 1u << 2,
    SCAN_SEC_FILES     = 1u << 3,
    SCAN_SEC_FORENSICS = 1u << 4,
    SCAN_SEC_TAMPER    = 1u << 5,
    SCAN_SEC_BROWSER   = 1u << 6,
    SCAN_SEC_STEAM     = 1u << 7,
    SCAN_SEC_ALL       = 0xFFu
};

struct LauncherSettings {
    bool fullScan = true;               // По умолчанию — полная проверка
    uint32_t selectedMask = SCAN_SEC_ALL;
    std::wstring sessionCode;           // Необязательный код сессии (nonce)
};

// Показывает стартовый экран по макету Figma (node 32:2).
// Возвращает true, если пользователь нажал «НАЧАТЬ ПРОВЕРКУ».
// Возвращает false, если окно закрыли.
bool ShowFigmaLauncher(HINSTANCE hInstance, const std::wstring& exeDir, LauncherSettings& ioSettings);

// Открывает GitHub README.md из фиксированного repo_config.hpp (или локальный README.md, пока URL не задан).
void OpenProjectInfoReadme(HWND owner, const std::wstring& exeDir);

} // namespace gmc
