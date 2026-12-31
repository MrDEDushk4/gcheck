#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace gmc {

// Проверка прав администратора текущего процесса
bool IsProcessElevated();

// Аптайм системы Windows (с момента последней перезагрузки)
uint64_t GetSystemUptimeSeconds();
std::string FormatSystemUptime();

// 1. Следы запуска/удаления читов:
//    BAM, Prefetch, UserAssist (ROT13), MuiCache, AppCompat Compatibility Store, Recent (.lnk), Корзина ($I*)
struct ForensicFinding {
    std::wstring sourceLabel; // "BAM", "Prefetch", "UserAssist", "MuiCache", "CompatStore", "Recent", "Корзина"
    std::wstring itemName;
    std::wstring path;
    std::string timestamp;    // ГГГГ-ММ-ДД ЧЧ:ММ:СС
    int riskLevel = 0;        // 0=Info, 1=Warn, 2=High
    bool fileDeleted = false;
    std::string reason;
};

struct ForensicsScanResult {
    size_t bamEntriesChecked = 0;
    size_t prefetchCount = 0;
    std::string prefetchDirModified;
    size_t userAssistChecked = 0;
    size_t muiCacheChecked = 0;
    size_t compatStoreChecked = 0;
    size_t recentChecked = 0;
    std::vector<ForensicFinding> findings;
    std::vector<std::string> warnings;
};

ForensicsScanResult ScanDeletedCheatArtifacts();

// 2. Анти-очистка и системные признаки обхода проверки:
//    Службы (SysMain, PcaSvc, DPS, EventLog, bam, DiagTrack),
//    Очистка журналов событий (System 104, Security 1102),
//    Недавняя очистка Корзины ($Recycle.Bin),
//    USB-накопители (USBSTOR),
//    Исключения Windows Defender
struct TamperFinding {
    std::wstring sourceLabel; // "Служба", "EventLog", "Корзина", "USB", "Defender"
    std::wstring itemName;
    std::wstring path;
    std::string timestamp;
    int riskLevel = 0;        // 0=Info, 1=Warn, 2=High
    std::string reason;
};

struct TamperScanResult {
    size_t servicesChecked = 0;
    size_t usbDevicesFound = 0;
    size_t defenderExclusionsFound = 0;
    size_t eventClearsFound = 0;
    std::vector<TamperFinding> findings;
    std::vector<std::string> warnings;
};

TamperScanResult ScanSystemAntiTamper();

// 3. Проверка твинков / мультиаккаунтов Steam (<SteamPath>\config\loginusers.vdf)
struct SteamAccountEntry {
    std::string steamId64;
    std::string accountName;
    std::string personaName;
    bool mostRecent = false;
    int64_t timestamp = 0;
    std::string lastLogin;
};

std::vector<SteamAccountEntry> ScanSteamAccounts(const std::wstring& steamPath);

} // namespace gmc
