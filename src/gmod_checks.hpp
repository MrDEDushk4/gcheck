#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace gmc {

struct GmodDeepFinding {
    std::wstring sourceLabel; // "RootDLL", "Data", "Config", "Lua", "Log", "CmdLine"
    std::wstring itemName;
    std::wstring path;
    std::string sha256;
    int riskLevel = 1; // 0=Info, 1=Warn, 2=High
    std::string reason;
};

struct GmodDeepScanResult {
    std::vector<GmodDeepFinding> findings;
    std::vector<std::string> cmdLines;
};

// Глубокая проверка самого Garry's Mod:
// - прокси-DLL в корне GarrysMod\ (version.dll, winmm.dll, d3d9.dll, dxgi.dll и т.д.)
// - конфиги читов в garrysmod\data\
// - подозрительные бинды/квары в garrysmod\cfg\autoexec.cfg и config.cfg
// - подозрительные скрипты в garrysmod\lua\autorun\client\ и lua\includes\modules\
// - следы lua_openscript_cl / require( в garrysmod\console.log и chromium.log
// - параметры запуска запущенного gmod.exe (-insecure, -condebug и др.)
GmodDeepScanResult ScanGmodDeepArtifacts(
    const std::wstring& gameRoot,
    const std::vector<uint32_t>& gmodPids
);

} // namespace gmc
