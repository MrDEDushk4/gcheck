#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace gmc {

struct AdvMemFinding {
    std::wstring sourceLabel; // "Thread", "Unlinked", "Handle", "Overlay", "Hook", "Strings"
    std::wstring itemName;
    std::wstring path;
    uintptr_t address = 0;
    uint32_t ownerPid = 0;
    int riskLevel = 2; // 0=Info, 1=Warn, 2=High
    std::string reason;
};

struct AdvMemScanResult {
    size_t threadsChecked = 0;
    size_t unlinkedChecked = 0;
    size_t handlesChecked = 0;
    size_t overlaysChecked = 0;
    size_t hooksChecked = 0;
    size_t stringsRegionsScanned = 0;
    std::vector<AdvMemFinding> findings;
    std::vector<std::string> warnings;
};

// Продвинутый анализ процесса GMod (и внешних процессов/оверлеев):
// 1. ThreadStartAddress в MEM_PRIVATE (ловит manual map даже без MZ/PE)
// 2. Unlinked MEM_IMAGE DLL (скрытые из PEB->Ldr / Toolhelp32)
// 3. Внешние процессы с открытым VM_READ/VM_WRITE хендлом на gmod.exe
// 4. Прозрачные click-through оверлеи поверх окна gmod.exe (external ESP)
// 5. Inline-хуки (detours) в экспортах client.dll / engine.dll / lua_shared.dll / d3d9.dll / dxgi.dll
// 6. Строковые сигнатуры известных читов в MEM_PRIVATE исполняемых регионах
AdvMemScanResult ScanAdvancedProcessMemory(uint32_t gmodPid, uint32_t selfPid);

// Проверка, не подменены ли процессы steam.exe / discord.exe неподписанными копиями
std::vector<AdvMemFinding> VerifySteamAndDiscordProcesses();

} // namespace gmc
