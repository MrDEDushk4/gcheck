#pragma once

#include "signature.hpp"
#include "utils.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace gmc {

enum class RiskLevel {
    Ok,
    Info,
    Warn,
    High
};

enum class LocationCategory {
    GameDir,
    GameLuaBin,
    SteamDir,
    SystemDir,
    UserWritable,
    External
};

struct ProcessInfo {
    uint32_t pid = 0;
    std::wstring exeName;
    std::wstring exePath;
    std::wstring gameRoot;
    bool isWow64 = false;
};

struct ModuleFinding {
    std::wstring name;
    std::wstring path;
    uintptr_t baseAddress = 0;
    uint32_t size = 0;
    LocationCategory category = LocationCategory::External;
    SignatureInfo signature;
    std::string sha256;
    bool whitelisted = false;
    BaselineMatch baselineMatch = BaselineMatch::NotInBaseline;
    RiskLevel risk = RiskLevel::Info;
    std::string reason;
};

struct DiskFinding {
    std::wstring path;
    std::wstring relPath;
    std::wstring relativeGroup;
    SignatureInfo signature;
    std::string sha256;
    bool whitelisted = false;
    BaselineMatch baselineMatch = BaselineMatch::NotInBaseline;
    RiskLevel risk = RiskLevel::Info;
    std::string reason;
};

struct MemoryPeFinding {
    uintptr_t baseAddress = 0;
    size_t regionSize = 0;
    uint32_t protect = 0;
    bool is64BitPe = false;
};

struct MemoryScanResult {
    bool performed = false;
    bool truncated = false;
    std::string error;
    size_t totalPrivateExecRegions = 0;
    std::vector<MemoryPeFinding> peHeaders;
    std::vector<std::string> warnings;
};

// Поиск запущенных процессов Garry's Mod (gmod.exe и hl2.exe из папки GarrysMod)
std::vector<ProcessInfo> FindGmodProcesses(uint32_t explicitPid = 0);

// Проверка всех DLL, загруженных в процесс
std::vector<ModuleFinding> ScanProcessModules(
    const ProcessInfo& proc,
    const std::wstring& steamPath,
    const Whitelist& whitelist,
    const BranchBaseline& baseline,
    const GmodBranchInfo& branchInfo,
    std::string& outError
);

// Проверка папок на диске (garrysmod/lua/bin, bin, bin/win64, garrysmod/bin, garrysmod/bin/win64)
std::vector<DiskFinding> ScanGameDirectories(
    const std::wstring& gameRoot,
    const Whitelist& whitelist,
    const BranchBaseline& baseline,
    const GmodBranchInfo& branchInfo,
    std::vector<std::string>* outWarnings = nullptr
);

// Сбор эталонных хэшей из bin\ и bin\win64\ (без garrysmod\lua\bin!)
std::vector<BaselineEntry> CollectBaselineEntries(
    const std::wstring& gameRoot,
    size_t& outLuaBinCount,
    std::vector<std::string>* outWarnings = nullptr,
    size_t* outFailedCount = nullptr
);

// Эвристический поиск скрытых PE-образов в приватной и отображаемой исполняемой памяти (признак manual map)
MemoryScanResult ScanPrivateExecutableMemory(uint32_t pid);

// Проверка, является ли имя файла известной штатной неподписанной DLL из Garry's Mod (с учётом ветки)
bool IsKnownVanillaUnsignedGmodDll(const std::wstring& relPathLower, const std::string& branch = "");

std::string RiskLevelToString(RiskLevel level);
std::string LocationCategoryToString(LocationCategory cat);

} // namespace gmc
