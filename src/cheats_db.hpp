#pragma once

#include "signature.hpp"
#include "utils.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace gmc {

struct CheatMatchResult {
    std::vector<std::wstring> strongNames;
    std::vector<std::wstring> shortNames;
    std::vector<std::wstring> strongKeywords;
    std::vector<std::wstring> genericKeywords;

    bool HasAny() const {
        return !strongNames.empty() || !shortNames.empty() ||
               !strongKeywords.empty() || !genericKeywords.empty();
    }
    bool HasStrongCheat() const {
        return !strongNames.empty();
    }
    bool HasStrongSignal() const {
        return !strongNames.empty() || !shortNames.empty() || !strongKeywords.empty();
    }
    size_t TotalCount() const {
        return strongNames.size() + shortNames.size() +
               strongKeywords.size() + genericKeywords.size();
    }
    void Deduplicate();
    std::string FormatSummary() const;
};

// Единый источник строковых сигнатур читов для сканера памяти (memory_adv.cpp)
std::vector<std::string> GetStrongMemoryCheatStrings();

// Проверка строки (имени файла, пути или процесса) по встроенной базе читов и ключевых слов
CheatMatchResult MatchCheatIndicators(const std::wstring& text);

// Поиск утилит очистки следов / спуферов / инжекторов (CCleaner, BleachBit, JournalTrace, SDelete, Steam ID Changer и т.д.)
// Возвращает найденный маркер или пустую строку
std::string MatchCleanerOrSpoofer(const std::wstring& text);

// Поиск домена из списка чит-сайтов в произвольном тексте (для DNS, PowerShell, JumpLists, hosts)
std::string FindCheatDomainInText(const std::string& textLower);

// 1. Поиск запущенных процессов-лоадеров / инжекторов по встроенной базе
struct ProcessCheatFinding {
    uint32_t pid = 0;
    std::wstring exeName;
    std::wstring exePath;
    SignatureInfo signature;
    std::string sha256;
    CheatMatchResult matches;
    bool isHigh = false;
    bool isWarn = false;
    std::string reason;
};

std::vector<ProcessCheatFinding> ScanRunningProcessesForCheats(
    uint32_t selfPid,
    const std::vector<uint32_t>& excludePids
);

// 2. Поиск подозрительных файлов и папок в Загрузках, на Рабочем столе и в Temp
struct UserFileFinding {
    std::wstring name;
    std::wstring path;
    std::wstring folderLabel; // "Загрузки", "Рабочий стол", "Temp"
    bool isDirectory = false;
    SignatureInfo signature;
    std::string sha256;
    CheatMatchResult matches;
    int riskLevel = 0; // 0=Info, 1=Warn, 2=High (чтобы не тянуть circular header)
    std::string reason;
};

std::vector<UserFileFinding> ScanUserFoldersForCheats(
    const std::wstring& checkerExeDir,
    std::vector<std::string>* outWarnings = nullptr
);

// 2b. Полная проверка всех локальных и съёмных дисков (C:\, D:\, E:\, ...)
struct DriveScanResult {
    std::vector<std::wstring> drivesScanned;
    size_t entriesVisited = 0;
    bool canceled = false;
    bool truncated = false;
    std::vector<UserFileFinding> findings;
    std::vector<std::string> warnings;
};

DriveScanResult ScanAllDrivesForCheats(
    const std::wstring& checkerExeDir,
    const std::wstring& gameRoot,
    std::atomic<bool>* cancelFlag = nullptr,
    const std::function<void(const std::wstring&)>& onProgress = {}
);

// 3. Проверка истории браузеров по встроенному списку доменов читов
struct BrowserCheatFinding {
    std::wstring browserName;
    std::wstring profileName;
    std::string matchedDomain;
    bool isGeneralSite = false; // например playground.ru — общий игровой сайт
    std::string lastVisit;      // ГГГГ-ММ-ДД ЧЧ:ММ:СС или пусто
    std::string sampleUrl;
    size_t visitCount = 1;
};

struct BrowserDownloadFinding {
    std::wstring browserName;
    std::wstring profileName;
    std::wstring targetPath;
    std::wstring fileName;
    std::string tabUrl;
    std::string matchedDomain;
    bool isGeneralSite = false;
    std::string startTime;
    bool fileDeleted = false;
    int riskLevel = 0; // 0=Info, 1=Warn, 2=High
    std::string reason;
};

struct BrowserScanResult {
    size_t profilesScanned = 0;
    bool usedSqlite = false;
    std::vector<BrowserCheatFinding> findings;
    std::vector<BrowserDownloadFinding> downloads;
    std::vector<std::string> warnings;
    std::vector<std::string> clearedProfiles; // профили с подозрительно малым числом записей (<= 5)
};

BrowserScanResult ScanBrowserHistoryForCheatDomains();

// Удобный доступ к размерам встроенной базы (для отображения в интерфейсе)
size_t GetEmbeddedCheatNamesCount();
size_t GetEmbeddedDomainsCount();
size_t GetEmbeddedKeywordsCount();

} // namespace gmc
