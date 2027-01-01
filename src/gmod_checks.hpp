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
    std::vector<std::string> warnings;
};

// Глубокая проверка самого Garry's Mod:
// - прокси-DLL в корне GarrysMod\ (version.dll, winmm.dll, d3d9.dll, dxgi.dll и т.д.)
// - конфиги читов в garrysmod\data
// - подозрительные бинды/квары в garrysmod\cfg\*.cfg (autoexec, config, valve.rc, mount.cfg) и gameinfo.txt
// - подозрительные скрипты в garrysmod\lua\ (autorun, includes, menu)
// - следы lua_openscript_cl / require( в garrysmod\console.log и chromium.log
// - параметры запуска запущенного gmod.exe / hl2.exe (-insecure, -condebug, -game, -conlogfile и др.)
GmodDeepScanResult ScanGmodDeepArtifacts(
    const std::wstring& gameRoot,
    const std::vector<uint32_t>& gmodPids
);

} // namespace gmc
