#include "forensics.hpp"
#include "cheats_db.hpp"
#include "utils.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace gmc {

namespace {

namespace fs = std::filesystem;

uint64_t FileTimeToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

uint64_t GetCurrentUtcFileTimeU64() {
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToU64(ft);
}

int64_t MinutesSinceFileTime(uint64_t ftTicks) {
    uint64_t now = GetCurrentUtcFileTimeU64();
    if (ftTicks == 0 || ftTicks > now) {
        return -1;
    }
    return static_cast<int64_t>((now - ftTicks) / 600000000ULL);
}

std::wstring GetWindowsDirPath() {
    wchar_t buf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(buf, MAX_PATH);
    return NormalizePath(len > 0 ? buf : L"C:\\Windows");
}

bool GetPathLastWriteFileTime(const std::wstring& path, uint64_t& outTicks) {
    outTicks = 0;
    WIN32_FILE_ATTRIBUTE_DATA data = {};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        return false;
    }
    outTicks = FileTimeToU64(data.ftLastWriteTime);
    return true;
}

std::wstring Rot13Decode(const std::wstring& input) {
    std::wstring out = input;
    for (wchar_t& ch : out) {
        if (ch >= L'a' && ch <= L'z') {
            ch = static_cast<wchar_t>(L'a' + (ch - L'a' + 13) % 26);
        } else if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(L'A' + (ch - L'A' + 13) % 26);
        }
    }
    return out;
}

std::wstring StripPrefetchHash(const std::wstring& fileName) {
    std::wstring name = fileName;
    if (name.size() > 3 && ToLower(name.substr(name.size() - 3)) == L".pf") {
        name.erase(name.size() - 3);
    }
    size_t dash = name.rfind(L'-');
    if (dash != std::wstring::npos && dash > 0 && name.size() - dash == 9) {
        bool allHex = true;
        for (size_t i = dash + 1; i < name.size(); ++i) {
            wchar_t c = name[i];
            if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F'))) {
                allHex = false;
                break;
            }
        }
        if (allHex) {
            name.erase(dash);
        }
    }
    return name;
}

bool IsInterestingArtifactMatch(const CheatMatchResult& m) {
    return m.HasStrongCheat() || !m.strongKeywords.empty() || !m.shortNames.empty() || m.genericKeywords.size() >= 2;
}

void ScanBamRoot(
    const wchar_t* subKeyPath,
    ForensicsScanResult& res,
    bool& outOpenedAny,
    bool& outAccessDenied
) {
    HKEY root = nullptr;
    LONG openErr = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKeyPath, 0, KEY_READ, &root);
    if (openErr != ERROR_SUCCESS) {
        if (openErr == ERROR_ACCESS_DENIED) outAccessDenied = true;
        return;
    }
    outOpenedAny = true;

    for (DWORD sidIdx = 0;; ++sidIdx) {
        wchar_t sidBuf[256] = {};
        DWORD sidLen = static_cast<DWORD>(std::size(sidBuf));
        if (RegEnumKeyExW(root, sidIdx, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }

        HKEY sidKey = nullptr;
        LONG sidErr = RegOpenKeyExW(root, sidBuf, 0, KEY_READ, &sidKey);
        if (sidErr != ERROR_SUCCESS) {
            if (sidErr == ERROR_ACCESS_DENIED) outAccessDenied = true;
            continue;
        }

        for (DWORD valIdx = 0;; ++valIdx) {
            wchar_t valName[1024] = {};
            DWORD valNameLen = static_cast<DWORD>(std::size(valName));
            DWORD type = 0;
            BYTE data[64] = {};
            DWORD dataLen = sizeof(data);

            LONG r = RegEnumValueW(sidKey, valIdx, valName, &valNameLen, nullptr, &type, data, &dataLen);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS || type != REG_BINARY || dataLen < 8) continue;

            std::wstring rawName(valName, valNameLen);
            if (rawName.find(L'\\') == std::wstring::npos) continue;

            ++res.bamEntriesChecked;

            uint64_t execTime = 0;
            std::memcpy(&execTime, data, sizeof(execTime));

            std::wstring dosPath = NormalizePath(ConvertNtDevicePathToDosPath(rawName));
            fs::path p(dosPath);
            std::wstring fileName = p.filename().wstring();
            std::wstring stem = p.stem().wstring();

            CheatMatchResult m = MatchCheatIndicators(stem);
            std::string cleaner = MatchCleanerOrSpoofer(stem);
            if (!IsInterestingArtifactMatch(m) && cleaner.empty()) continue;

            bool existsOnDisk = FileExists(dosPath);
            int risk = m.HasStrongCheat() ? 2 :
                       (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? (existsOnDisk ? 1 : 2) :
                       (existsOnDisk ? 0 : 1);

            std::string timeStr = FormatFileTimeUtc(execTime);
            ForensicFinding f;
            f.sourceLabel = L"BAM";
            f.itemName = fileName.empty() ? dosPath : fileName;
            f.path = dosPath;
            f.timestamp = timeStr;
            f.riskLevel = risk;
            f.fileDeleted = !existsOnDisk;

            std::ostringstream reason;
            reason << "Запускался в этой сессии";
            if (!timeStr.empty()) reason << " (" << timeStr << ")";
            if (!existsOnDisk) reason << " · УДАЛЁН";
            if (!cleaner.empty()) reason << " · утилита: " << cleaner;
            if (m.HasAny()) reason << " · " << m.FormatSummary();
            f.reason = reason.str();
            res.findings.push_back(std::move(f));
        }
        RegCloseKey(sidKey);
    }
    RegCloseKey(root);
}

void ScanPrefetchFolder(ForensicsScanResult& res) {
    std::wstring prefetchDir = GetWindowsDirPath() + L"\\Prefetch";
    uint64_t dirWriteTicks = 0;
    if (GetPathLastWriteFileTime(prefetchDir, dirWriteTicks)) {
        res.prefetchDirModified = FormatFileTimeUtc(dirWriteTicks);
    }

    WIN32_FIND_DATAW fd = {};
    HANDLE hFind = FindFirstFileW((prefetchDir + L"\\*.pf").c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            res.warnings.push_back("Prefetch требует прав администратора.");
        } else if (err == ERROR_FILE_NOT_FOUND) {
            ForensicFinding f;
            f.sourceLabel = L"Prefetch";
            f.itemName = L"C:\\Windows\\Prefetch";
            f.path = prefetchDir;
            f.timestamp = res.prefetchDirModified;
            f.riskLevel = 1;
            f.reason = "Папка Prefetch пуста (возможна очистка или отключён SysMain)";
            res.findings.push_back(std::move(f));
        }
        return;
    }

    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
        ++res.prefetchCount;

        std::wstring pfName = fd.cFileName;
        std::wstring exeName = StripPrefetchHash(pfName);
        std::wstring stem = fs::path(exeName).stem().wstring();

        CheatMatchResult m = MatchCheatIndicators(stem);
        std::string cleaner = MatchCleanerOrSpoofer(stem);
        if (!IsInterestingArtifactMatch(m) && cleaner.empty()) continue;

        int risk = m.HasStrongCheat() ? 2 :
                   (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? 1 : 0;
        std::string lastRun = FormatFileTimeUtc(FileTimeToU64(fd.ftLastWriteTime));
        std::string firstRun = FormatFileTimeUtc(FileTimeToU64(fd.ftCreationTime));

        ForensicFinding f;
        f.sourceLabel = L"Prefetch";
        f.itemName = exeName;
        f.path = prefetchDir + L"\\" + pfName;
        f.timestamp = lastRun;
        f.riskLevel = risk;

        std::ostringstream reason;
        reason << "След запуска";
        if (!lastRun.empty()) reason << " (посл.: " << lastRun;
        if (!firstRun.empty() && firstRun != lastRun) reason << ", перв.: " << firstRun;
        if (!lastRun.empty()) reason << ")";
        if (!cleaner.empty()) reason << " · утилита: " << cleaner;
        if (m.HasAny()) reason << " · " << m.FormatSummary();
        f.reason = reason.str();
        res.findings.push_back(std::move(f));
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    if (res.prefetchCount > 0 && res.prefetchCount < 15) {
        ForensicFinding f;
        f.sourceLabel = L"Prefetch";
        f.itemName = L"Мало записей Prefetch";
        f.path = prefetchDir;
        f.timestamp = res.prefetchDirModified;
        f.riskLevel = 1;
        f.reason = "Всего файлов .pf: " + std::to_string(res.prefetchCount) + " — возможна недавняя очистка";
        res.findings.push_back(std::move(f));
    }
}

void ScanUserAssist(ForensicsScanResult& res) {
    // HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\<GUID>\Count
    // Работает даже БЕЗ прав администратора!
    HKEY uaRoot = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
                      0, KEY_READ, &uaRoot) != ERROR_SUCCESS) {
        return;
    }

    for (DWORD i = 0;; ++i) {
        wchar_t guidBuf[128] = {};
        DWORD guidLen = static_cast<DWORD>(std::size(guidBuf));
        if (RegEnumKeyExW(uaRoot, i, guidBuf, &guidLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        std::wstring countPath = std::wstring(guidBuf, guidLen) + L"\\Count";
        HKEY countKey = nullptr;
        if (RegOpenKeyExW(uaRoot, countPath.c_str(), 0, KEY_READ, &countKey) != ERROR_SUCCESS) {
            continue;
        }

        for (DWORD v = 0;; ++v) {
            wchar_t valName[1024] = {};
            DWORD valNameLen = static_cast<DWORD>(std::size(valName));
            DWORD type = 0;
            BYTE data[128] = {};
            DWORD dataLen = sizeof(data);
            LONG r = RegEnumValueW(countKey, v, valName, &valNameLen, nullptr, &type, data, &dataLen);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS || type != REG_BINARY) continue;

            std::wstring decoded = Rot13Decode(std::wstring(valName, valNameLen));
            if (decoded.find(L'\\') == std::wstring::npos && decoded.find(L".exe") == std::wstring::npos) {
                continue;
            }
            ++res.userAssistChecked;

            fs::path p(decoded);
            std::wstring fileName = p.filename().wstring();
            std::wstring stem = p.stem().wstring();
            CheatMatchResult m = MatchCheatIndicators(stem);
            std::string cleaner = MatchCleanerOrSpoofer(stem);
            if (!IsInterestingArtifactMatch(m) && cleaner.empty()) continue;

            uint32_t runCount = 0;
            uint64_t lastExec = 0;
            if (dataLen >= 72) {
                std::memcpy(&runCount, data + 4, sizeof(runCount));
                std::memcpy(&lastExec, data + 60, sizeof(lastExec));
            }

            bool isRealPath = (decoded.size() >= 3 && decoded[1] == L':' && decoded[2] == L'\\');
            bool deleted = isRealPath && !FileExists(decoded);
            int risk = m.HasStrongCheat() ? 2 :
                       (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? (deleted ? 2 : 1) :
                       (deleted ? 1 : 0);

            std::string timeStr = FormatFileTimeUtc(lastExec);
            ForensicFinding f;
            f.sourceLabel = L"UserAssist";
            f.itemName = fileName.empty() ? decoded : fileName;
            f.path = decoded;
            f.timestamp = timeStr;
            f.riskLevel = risk;
            f.fileDeleted = deleted;

            std::ostringstream reason;
            reason << "Запускался через Explorer";
            if (runCount > 0) reason << " (" << runCount << " раз)";
            if (!timeStr.empty()) reason << ", посл.: " << timeStr;
            if (deleted) reason << " · УДАЛЁН";
            if (!cleaner.empty()) reason << " · утилита: " << cleaner;
            if (m.HasAny()) reason << " · " << m.FormatSummary();
            f.reason = reason.str();
            res.findings.push_back(std::move(f));
        }
        RegCloseKey(countKey);
    }
    RegCloseKey(uaRoot);
}

void ScanMuiCache(ForensicsScanResult& res) {
    // HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
                      0, KEY_READ, &key) != ERROR_SUCCESS) {
        return;
    }

    for (DWORD i = 0;; ++i) {
        wchar_t valName[1024] = {};
        DWORD valNameLen = static_cast<DWORD>(std::size(valName));
        DWORD type = 0;
        wchar_t valData[512] = {};
        DWORD valDataBytes = sizeof(valData) - sizeof(wchar_t);
        LONG r = RegEnumValueW(key, i, valName, &valNameLen, nullptr, &type,
                               reinterpret_cast<BYTE*>(valData), &valDataBytes);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS || type != REG_SZ) continue;

        std::wstring rawName(valName, valNameLen);
        std::wstring path = rawName;
        for (const wchar_t* suffix : { L".FriendlyAppName", L".ApplicationCompany" }) {
            size_t slen = wcslen(suffix);
            if (path.size() > slen && ToLower(path.substr(path.size() - slen)) == ToLower(suffix)) {
                path.erase(path.size() - slen);
                break;
            }
        }
        if (path.find(L".exe") == std::wstring::npos && path.find(L".EXE") == std::wstring::npos) {
            continue;
        }
        if (rawName.find(L".ApplicationCompany") != std::wstring::npos) {
            continue; // избегаем дубликатов с FriendlyAppName
        }

        ++res.muiCacheChecked;
        std::wstring desc(valData, valDataBytes / sizeof(wchar_t));
        while (!desc.empty() && desc.back() == L'\0') desc.pop_back();

        fs::path p(path);
        std::wstring fileLower = ToLower(p.filename().wstring());
        if (fileLower == L"gmod.exe" || fileLower == L"gmod_win64.exe" ||
            fileLower == L"srcds.exe" || fileLower == L"hl2.exe") {
            continue;
        }
        std::wstring stem = p.stem().wstring();
        CheatMatchResult m = MatchCheatIndicators(stem);
        if (!IsInterestingArtifactMatch(m)) continue;

        bool isRealPath = (path.size() >= 3 && path[1] == L':' && path[2] == L'\\');
        bool deleted = isRealPath && !FileExists(path);
        int risk = m.HasStrongCheat() ? 2 :
                   (!m.strongKeywords.empty() || !m.shortNames.empty()) ? (deleted ? 2 : 1) :
                   (deleted ? 1 : 0);

        ForensicFinding f;
        f.sourceLabel = L"MuiCache";
        f.itemName = p.filename().wstring();
        f.path = path;
        f.riskLevel = risk;
        f.fileDeleted = deleted;

        std::ostringstream reason;
        reason << "След запуска (MuiCache)";
        if (!desc.empty()) reason << " «" << WideToUtf8(desc) << "»";
        if (deleted) reason << " · УДАЛЁН";
        reason << " · " << m.FormatSummary();
        f.reason = reason.str();
        res.findings.push_back(std::move(f));
    }
    RegCloseKey(key);
}

void ScanCompatStore(ForensicsScanResult& res) {
    // HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
                      0, KEY_READ, &key) != ERROR_SUCCESS) {
        return;
    }

    for (DWORD i = 0;; ++i) {
        wchar_t valName[1024] = {};
        DWORD valNameLen = static_cast<DWORD>(std::size(valName));
        DWORD type = 0;
        LONG r = RegEnumValueW(key, i, valName, &valNameLen, nullptr, &type, nullptr, nullptr);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;

        std::wstring path(valName, valNameLen);
        if (path.size() < 4 || path[1] != L':') continue;
        ++res.compatStoreChecked;

        fs::path p(path);
        std::wstring stem = p.stem().wstring();
        CheatMatchResult m = MatchCheatIndicators(stem);
        std::string cleaner = MatchCleanerOrSpoofer(stem);
        if (!IsInterestingArtifactMatch(m) && cleaner.empty()) continue;

        bool deleted = !FileExists(path);
        int risk = m.HasStrongCheat() ? 2 :
                   (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? (deleted ? 2 : 1) :
                   (deleted ? 1 : 0);

        ForensicFinding f;
        f.sourceLabel = L"CompatStore";
        f.itemName = p.filename().wstring();
        f.path = path;
        f.riskLevel = risk;
        f.fileDeleted = deleted;

        std::ostringstream reason;
        reason << "Запускался ранее (PCA Store)";
        if (deleted) reason << " · УДАЛЁН";
        if (!cleaner.empty()) reason << " · утилита: " << cleaner;
        if (m.HasAny()) reason << " · " << m.FormatSummary();
        f.reason = reason.str();
        res.findings.push_back(std::move(f));
    }
    RegCloseKey(key);
}

void ScanRecentLinks(ForensicsScanResult& res) {
    wchar_t appData[MAX_PATH * 2] = {};
    DWORD len = GetEnvironmentVariableW(L"APPDATA", appData, static_cast<DWORD>(std::size(appData)));
    if (len == 0 || len >= std::size(appData)) return;

    std::wstring recentDir = NormalizePath(appData) + L"\\Microsoft\\Windows\\Recent";
    if (!DirectoryExists(recentDir)) return;

    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(recentDir, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) {
            ec.clear();
            continue;
        }
        std::wstring name = entry.path().filename().wstring();
        if (ToLower(entry.path().extension().wstring()) != L".lnk") continue;
        ++res.recentChecked;

        // Имя ярлыка часто вида "exloader.exe.lnk" или "lua_loader.dll.lnk"
        std::wstring innerName = name.substr(0, name.size() - 4);
        std::wstring innerStem = fs::path(innerName).stem().wstring();
        CheatMatchResult m = MatchCheatIndicators(innerStem);
        if (!IsInterestingArtifactMatch(m)) continue;

        uint64_t modTicks = 0;
        GetPathLastWriteFileTime(entry.path().wstring(), modTicks);
        std::string modStr = FormatFileTimeUtc(modTicks);
        int risk = m.HasStrongCheat() ? 2 :
                   (!m.strongKeywords.empty() || !m.shortNames.empty()) ? 1 : 0;

        ForensicFinding f;
        f.sourceLabel = L"Recent";
        f.itemName = innerName;
        f.path = NormalizePath(entry.path().wstring());
        f.timestamp = modStr;
        f.riskLevel = risk;

        std::ostringstream reason;
        reason << "Недавно открывался";
        if (!modStr.empty()) reason << " (" << modStr << ")";
        reason << " · " << m.FormatSummary();
        f.reason = reason.str();
        res.findings.push_back(std::move(f));
    }
}

bool ParseRecycleInfoFile(const std::wstring& infoPath, std::wstring& outOrigPath, uint64_t& outDeleteTime) {
    outOrigPath.clear();
    outDeleteTime = 0;

    HANDLE h = CreateFileW(infoPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    BYTE buf[2048] = {};
    DWORD readBytes = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf), &readBytes, nullptr);
    CloseHandle(h);
    if (!ok || readBytes < 28) return false;

    uint64_t version = 0;
    std::memcpy(&version, buf, sizeof(version));
    std::memcpy(&outDeleteTime, buf + 16, sizeof(outDeleteTime));

    if (version == 2 && readBytes >= 28) {
        uint32_t pathChars = 0;
        std::memcpy(&pathChars, buf + 24, sizeof(pathChars));
        size_t availChars = (readBytes - 28) / sizeof(wchar_t);
        size_t copyChars = std::min<size_t>(pathChars, availChars);
        if (copyChars > 0) {
            outOrigPath.assign(reinterpret_cast<const wchar_t*>(buf + 28), copyChars);
            while (!outOrigPath.empty() && outOrigPath.back() == L'\0') outOrigPath.pop_back();
        }
        return !outOrigPath.empty();
    }
    if (version == 1 && readBytes >= 24) {
        size_t availChars = (readBytes - 24) / sizeof(wchar_t);
        if (availChars > 0) {
            outOrigPath.assign(reinterpret_cast<const wchar_t*>(buf + 24), availChars);
            while (!outOrigPath.empty() && outOrigPath.back() == L'\0') outOrigPath.pop_back();
        }
        return !outOrigPath.empty();
    }
    return false;
}

void ScanRecycleBinFiles(ForensicsScanResult& res) {
    wchar_t drivesBuf[512] = {};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drivesBuf)) - 1, drivesBuf);
    if (len == 0) return;

    std::error_code ec;
    for (const wchar_t* d = drivesBuf; *d != L'\0'; d += wcslen(d) + 1) {
        if (GetDriveTypeW(d) != DRIVE_FIXED) continue;
        std::wstring rbRoot = std::wstring(d) + L"$Recycle.Bin";
        if (!DirectoryExists(rbRoot)) continue;

        for (const auto& sidEntry : fs::directory_iterator(rbRoot, fs::directory_options::skip_permission_denied, ec)) {
            if (!sidEntry.is_directory(ec)) {
                ec.clear();
                continue;
            }
            for (const auto& fEntry : fs::directory_iterator(sidEntry.path(), fs::directory_options::skip_permission_denied, ec)) {
                if (!fEntry.is_regular_file(ec)) {
                    ec.clear();
                    continue;
                }
                std::wstring fName = fEntry.path().filename().wstring();
                if (fName.size() <= 2 || fName[0] != L'$' || (fName[1] != L'I' && fName[1] != L'i')) {
                    continue;
                }
                std::wstring origPath;
                uint64_t delTicks = 0;
                if (!ParseRecycleInfoFile(fEntry.path().wstring(), origPath, delTicks)) continue;

                std::wstring origStem = fs::path(origPath).stem().wstring();
                CheatMatchResult m = MatchCheatIndicators(origStem);
                if (!IsInterestingArtifactMatch(m)) continue;

                int risk = m.HasStrongCheat() ? 2 :
                           (!m.strongKeywords.empty() || !m.shortNames.empty()) ? 1 : 0;
                std::string delStr = FormatFileTimeUtc(delTicks);
                ForensicFinding f;
                f.sourceLabel = L"Корзина";
                f.itemName = fs::path(origPath).filename().wstring();
                f.path = origPath;
                f.timestamp = delStr;
                f.riskLevel = risk;
                f.fileDeleted = true;

                std::ostringstream reason;
                reason << "Удалённый файл в корзине";
                if (!delStr.empty()) reason << " (" << delStr << ")";
                reason << " · " << m.FormatSummary();
                f.reason = reason.str();
                res.findings.push_back(std::move(f));
            }
            ec.clear();
        }
        ec.clear();
    }
}

void CheckCriticalServices(TamperScanResult& res) {
    struct SvcDef {
        const wchar_t* name;
        const wchar_t* desc;
        bool highIfDisabled;
    };
    const SvcDef services[] = {
        { L"SysMain",   L"Prefetch / Superfetch", false },
        { L"PcaSvc",    L"Compatibility Assistant", true },
        { L"DPS",       L"Diagnostic Policy Service", true },
        { L"EventLog",  L"Журнал событий Windows", true },
        { L"bam",       L"Background Activity Moderator", true },
        { L"DiagTrack", L"Телеметрия / диагностика", false }
    };

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        res.warnings.push_back("Не удалось открыть диспетчер служб Windows.");
        return;
    }

    for (const auto& s : services) {
        SC_HANDLE svc = OpenServiceW(scm, s.name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
        if (!svc) {
            svc = OpenServiceW(scm, s.name, SERVICE_QUERY_STATUS);
        }
        if (!svc) continue;
        ++res.servicesChecked;

        SERVICE_STATUS_PROCESS ssp = {};
        DWORD needed = 0;
        bool running = false;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
            running = (ssp.dwCurrentState == SERVICE_RUNNING);
        }

        DWORD startType = SERVICE_AUTO_START;
        BYTE cfgBuf[1024] = {};
        if (QueryServiceConfigW(svc, reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(cfgBuf), sizeof(cfgBuf), &needed)) {
            startType = reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(cfgBuf)->dwStartType;
        }
        CloseServiceHandle(svc);

        if (!running || startType == SERVICE_DISABLED) {
            TamperFinding tf;
            tf.sourceLabel = L"Служба";
            tf.itemName = s.name;
            tf.path = s.desc;
            if (startType == SERVICE_DISABLED) {
                tf.riskLevel = s.highIfDisabled ? 2 : 1;
                tf.reason = "Служба ОТКЛЮЧЕНА (возможна попытка скрыть следы запуска)";
            } else {
                tf.riskLevel = 1;
                tf.reason = "Служба сейчас остановлена";
            }
            res.findings.push_back(std::move(tf));
        }
    }

    CloseServiceHandle(scm);
}

void CheckEventLogClears(TamperScanResult& res) {
    // Динамически грузим wevtapi.dll, чтобы сохранить минимальные зависимости линковки
    HMODULE wevt = LoadLibraryW(L"wevtapi.dll");
    if (!wevt) return;

    using EvtHandle = HANDLE;
    using EvtQueryFn = EvtHandle(WINAPI*)(EvtHandle, LPCWSTR, LPCWSTR, DWORD);
    using EvtNextFn = BOOL(WINAPI*)(EvtHandle, DWORD, EvtHandle*, DWORD, DWORD, PDWORD);
    using EvtRenderFn = BOOL(WINAPI*)(EvtHandle, EvtHandle, DWORD, DWORD, PVOID, PDWORD, PDWORD);
    using EvtCloseFn = BOOL(WINAPI*)(EvtHandle);

    auto pQuery = reinterpret_cast<EvtQueryFn>(GetProcAddress(wevt, "EvtQuery"));
    auto pNext = reinterpret_cast<EvtNextFn>(GetProcAddress(wevt, "EvtNext"));
    auto pRender = reinterpret_cast<EvtRenderFn>(GetProcAddress(wevt, "EvtRender"));
    auto pClose = reinterpret_cast<EvtCloseFn>(GetProcAddress(wevt, "EvtClose"));

    if (!pQuery || !pNext || !pRender || !pClose) {
        FreeLibrary(wevt);
        return;
    }

    constexpr DWORD kEvtQueryChannelPath = 0x1;
    constexpr DWORD kEvtQueryReverseDirection = 0x200;
    constexpr DWORD kEvtRenderEventXml = 1;

    struct LogCheck {
        const wchar_t* channel;
        const wchar_t* query;
        const char* label;
    };
    const LogCheck checks[] = {
        { L"System",   L"*[System[(EventID=104)]]",  "Очищен журнал событий System (EventID 104)" },
        { L"Security", L"*[System[(EventID=1102)]]", "Очищен журнал безопасности Security (EventID 1102)" }
    };

    for (const auto& lc : checks) {
        EvtHandle hRes = pQuery(nullptr, lc.channel, lc.query, kEvtQueryChannelPath | kEvtQueryReverseDirection);
        if (!hRes) {
            if (GetLastError() == ERROR_ACCESS_DENIED) {
                res.warnings.push_back("Журнал " + WideToUtf8(lc.channel) + " требует прав администратора.");
            }
            continue;
        }

        EvtHandle events[5] = {};
        DWORD returned = 0;
        if (pNext(hRes, 5, events, 2000, 0, &returned)) {
            for (DWORD i = 0; i < returned; ++i) {
                DWORD bufUsed = 0, propCount = 0;
                std::wstring xml;
                pRender(nullptr, events[i], kEvtRenderEventXml, 0, nullptr, &bufUsed, &propCount);
                if (bufUsed > 0 && bufUsed < 65536) {
                    xml.resize(bufUsed / sizeof(wchar_t) + 1);
                    if (pRender(nullptr, events[i], kEvtRenderEventXml, bufUsed, &xml[0], &bufUsed, &propCount)) {
                        std::string timeStr;
                        int risk = 2;
                        size_t tPos = xml.find(L"SystemTime='");
                        if (tPos != std::wstring::npos) {
                            tPos += 12;
                            size_t tEnd = xml.find(L'\'', tPos);
                            if (tEnd != std::wstring::npos) {
                                timeStr = WideToUtf8(xml.substr(tPos, std::min<size_t>(19, tEnd - tPos)));
                                // Если очистка старше 24 ч — понижаем риск, чтобы старые события не пугали как свежая очистка
                                if (timeStr.size() >= 10) {
                                    SYSTEMTIME nowSt = {};
                                    GetSystemTime(&nowSt);
                                    int evY = std::atoi(timeStr.substr(0, 4).c_str());
                                    int evM = std::atoi(timeStr.substr(5, 2).c_str());
                                    int evD = std::atoi(timeStr.substr(8, 2).c_str());
                                    int approxDays = (nowSt.wYear - evY) * 365 + (nowSt.wMonth - evM) * 30 + (nowSt.wDay - evD);
                                    if (approxDays > 7) risk = 0;      // старая очистка -> INFO
                                    else if (approxDays > 1) risk = 1; // за последнюю неделю -> WARN
                                }
                                std::replace(timeStr.begin(), timeStr.end(), 'T', ' ');
                            }
                        }
                        ++res.eventClearsFound;
                        TamperFinding tf;
                        tf.sourceLabel = L"EventLog";
                        tf.itemName = lc.channel;
                        tf.timestamp = timeStr;
                        tf.riskLevel = risk;
                        tf.reason = std::string(lc.label) + (timeStr.empty() ? "" : (" (" + timeStr + " UTC)"));
                        res.findings.push_back(std::move(tf));
                    }
                }
                pClose(events[i]);
            }
        }
        pClose(hRes);
    }

    FreeLibrary(wevt);
}

void CheckRecycleBinClearActivity(TamperScanResult& res) {
    wchar_t drivesBuf[512] = {};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drivesBuf)) - 1, drivesBuf);
    if (len == 0) return;

    std::error_code ec;
    for (const wchar_t* d = drivesBuf; *d != L'\0'; d += wcslen(d) + 1) {
        if (GetDriveTypeW(d) != DRIVE_FIXED) continue;
        std::wstring rbRoot = std::wstring(d) + L"$Recycle.Bin";
        if (!DirectoryExists(rbRoot)) continue;

        for (const auto& sidEntry : fs::directory_iterator(rbRoot, fs::directory_options::skip_permission_denied, ec)) {
            if (!sidEntry.is_directory(ec)) {
                ec.clear();
                continue;
            }
            std::wstring sidDir = NormalizePath(sidEntry.path().wstring());
            uint64_t modTicks = 0;
            GetPathLastWriteFileTime(sidDir, modTicks);
            int64_t minsAgo = MinutesSinceFileTime(modTicks);
            std::string modStr = FormatFileTimeUtc(modTicks);

            size_t itemCount = 0;
            for (const auto& fEntry : fs::directory_iterator(sidDir, fs::directory_options::skip_permission_denied, ec)) {
                if (!fEntry.is_regular_file(ec)) {
                    ec.clear();
                    continue;
                }
                if (ToLower(fEntry.path().filename().wstring()) == L"desktop.ini") continue;
                ++itemCount;
            }
            ec.clear();

            if (minsAgo >= 0 && minsAgo <= 60) {
                TamperFinding tf;
                tf.sourceLabel = L"Корзина";
                tf.itemName = std::wstring(d) + L"$Recycle.Bin";
                tf.path = sidDir;
                tf.timestamp = modStr;
                if (itemCount == 0 && minsAgo <= 15) {
                    tf.riskLevel = 2;
                    tf.reason = "Корзина пуста и изменялась " + std::to_string(minsAgo) + " мин назад (очистка перед проверкой!)";
                } else if (itemCount == 0) {
                    tf.riskLevel = 1;
                    tf.reason = "Корзина пуста, изменялась " + std::to_string(minsAgo) + " мин назад";
                } else {
                    tf.riskLevel = (minsAgo <= 15) ? 1 : 0;
                    tf.reason = "Корзина изменялась " + std::to_string(minsAgo) + " мин назад (объектов: " + std::to_string(itemCount) + ")";
                }
                res.findings.push_back(std::move(tf));
            }
        }
        ec.clear();
    }
}

void CheckUsbDevices(TamperScanResult& res) {
    HKEY usbKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", 0, KEY_READ, &usbKey) != ERROR_SUCCESS) {
        return;
    }

    for (DWORD i = 0;; ++i) {
        wchar_t devBuf[512] = {};
        DWORD devLen = static_cast<DWORD>(std::size(devBuf));
        if (RegEnumKeyExW(usbKey, i, devBuf, &devLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
            break;
        }
        HKEY devKey = nullptr;
        if (RegOpenKeyExW(usbKey, devBuf, 0, KEY_READ, &devKey) != ERROR_SUCCESS) {
            continue;
        }
        for (DWORD j = 0;; ++j) {
            wchar_t instBuf[256] = {};
            DWORD instLen = static_cast<DWORD>(std::size(instBuf));
            FILETIME lastWrite = {};
            if (RegEnumKeyExW(devKey, j, instBuf, &instLen, nullptr, nullptr, nullptr, &lastWrite) != ERROR_SUCCESS) {
                break;
            }
            ++res.usbDevicesFound;
            uint64_t ticks = FileTimeToU64(lastWrite);
            int64_t minsAgo = MinutesSinceFileTime(ticks);
            std::string timeStr = FormatFileTimeUtc(ticks);

            // Показываем только недавние USB (≤ 24 ч), чтобы не захламлять отчёт старыми флешками
            if (minsAgo >= 0 && minsAgo <= 1440) {
                TamperFinding tf;
                tf.sourceLabel = L"USB";
                tf.itemName = devBuf;
                tf.path = std::wstring(devBuf) + L"\\" + instBuf;
                tf.timestamp = timeStr;
                tf.riskLevel = (minsAgo <= 30) ? 1 : 0;
                tf.reason = "Подключался USB-накопитель (" + std::to_string(minsAgo) + " мин назад)";
                res.findings.push_back(std::move(tf));
            }
        }
        RegCloseKey(devKey);
    }
    RegCloseKey(usbKey);
}

void CheckDefenderExclusions(TamperScanResult& res) {
    HKEY key = nullptr;
    LONG err = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                             L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
                             0, KEY_READ, &key);
    if (err != ERROR_SUCCESS) {
        if (err == ERROR_ACCESS_DENIED) {
            res.warnings.push_back("Исключения Defender требуют прав администратора.");
        }
        return;
    }

    for (DWORD i = 0;; ++i) {
        wchar_t valName[1024] = {};
        DWORD valNameLen = static_cast<DWORD>(std::size(valName));
        LONG r = RegEnumValueW(key, i, valName, &valNameLen, nullptr, nullptr, nullptr, nullptr);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r != ERROR_SUCCESS) continue;

        std::wstring exPath(valName, valNameLen);
        if (exPath.empty()) continue;
        ++res.defenderExclusionsFound;

        CheatMatchResult m = MatchCheatIndicators(exPath);
        int risk = m.HasStrongCheat() ? 2 : 1;
        TamperFinding tf;
        tf.sourceLabel = L"Defender";
        tf.itemName = fs::path(exPath).filename().wstring();
        if (tf.itemName.empty()) tf.itemName = exPath;
        tf.path = exPath;
        tf.riskLevel = risk;
        tf.reason = "Исключение антивируса Windows Defender";
        if (m.HasAny()) {
            tf.reason += " · " + m.FormatSummary();
        }
        res.findings.push_back(std::move(tf));
    }
    RegCloseKey(key);
}

std::string TrimAsciiLocal(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) ++start;
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) --end;
    return s.substr(start, end - start);
}

bool ExtractQuotedPair(const std::string& line, std::string& outKey, std::string& outVal) {
    size_t q1 = line.find('"');
    if (q1 == std::string::npos) return false;
    size_t q2 = line.find('"', q1 + 1);
    if (q2 == std::string::npos) return false;
    size_t q3 = line.find('"', q2 + 1);
    if (q3 == std::string::npos) return false;
    size_t q4 = line.find('"', q3 + 1);
    if (q4 == std::string::npos) return false;
    outKey = line.substr(q1 + 1, q2 - q1 - 1);
    outVal = line.substr(q3 + 1, q4 - q3 - 1);
    return true;
}

bool ExtractSingleQuoted(const std::string& line, std::string& outKey) {
    size_t q1 = line.find('"');
    if (q1 == std::string::npos) return false;
    size_t q2 = line.find('"', q1 + 1);
    if (q2 == std::string::npos) return false;
    outKey = line.substr(q1 + 1, q2 - q1 - 1);
    return true;
}

} // namespace

bool IsProcessElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev = {};
    DWORD size = 0;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &size);
    CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
}

uint64_t GetSystemUptimeSeconds() {
    return GetTickCount64() / 1000ULL;
}

std::string FormatSystemUptime() {
    uint64_t totalSec = GetSystemUptimeSeconds();
    uint64_t days = totalSec / 86400ULL;
    uint64_t hours = (totalSec % 86400ULL) / 3600ULL;
    uint64_t mins = (totalSec % 3600ULL) / 60ULL;
    std::ostringstream oss;
    if (days > 0) oss << days << " д " << hours << " ч";
    else if (hours > 0) oss << hours << " ч " << mins << " мин";
    else oss << mins << " мин";
    return oss.str();
}

ForensicsScanResult ScanDeletedCheatArtifacts() {
    ForensicsScanResult res;

    bool bamOpened = false;
    bool bamDenied = false;
    ScanBamRoot(L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", res, bamOpened, bamDenied);
    if (!bamOpened) {
        ScanBamRoot(L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings", res, bamOpened, bamDenied);
    }
    if (!bamOpened && bamDenied) {
        res.warnings.push_back("BAM требует прав администратора.");
    }

    ScanPrefetchFolder(res);
    ScanUserAssist(res);
    ScanMuiCache(res);
    ScanCompatStore(res);
    ScanRecentLinks(res);
    ScanRecycleBinFiles(res);

    std::sort(res.findings.begin(), res.findings.end(), [](const ForensicFinding& a, const ForensicFinding& b) {
        if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
        if (a.timestamp != b.timestamp) return a.timestamp > b.timestamp;
        return ToLower(a.itemName) < ToLower(b.itemName);
    });
    return res;
}

TamperScanResult ScanSystemAntiTamper() {
    TamperScanResult res;
    CheckCriticalServices(res);
    CheckEventLogClears(res);
    CheckRecycleBinClearActivity(res);
    CheckUsbDevices(res);
    CheckDefenderExclusions(res);

    std::sort(res.findings.begin(), res.findings.end(), [](const TamperFinding& a, const TamperFinding& b) {
        if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
        if (a.timestamp != b.timestamp) return a.timestamp > b.timestamp;
        return ToLower(a.itemName) < ToLower(b.itemName);
    });
    return res;
}

std::vector<SteamAccountEntry> ScanSteamAccounts(const std::wstring& steamPath) {
    std::vector<SteamAccountEntry> accounts;
    if (steamPath.empty()) return accounts;

    std::ifstream file(NormalizePath(steamPath) + L"\\config\\loginusers.vdf");
    if (!file.is_open()) return accounts;

    int depth = 0;
    std::string prevLine;
    SteamAccountEntry current;
    bool inUserBlock = false;
    std::string line;

    while (std::getline(file, line)) {
        std::string trimmed = TrimAsciiLocal(line);
        if (trimmed.empty()) continue;
        if (trimmed == "{") {
            ++depth;
            if (depth == 2) {
                std::string sid;
                if (ExtractSingleQuoted(prevLine, sid) && sid.size() >= 15) {
                    current = SteamAccountEntry{};
                    current.steamId64 = sid;
                    inUserBlock = true;
                }
            }
            prevLine = trimmed;
            continue;
        }
        if (trimmed == "}") {
            if (depth == 2 && inUserBlock) {
                current.lastLogin = FormatUnixSeconds(current.timestamp);
                accounts.push_back(std::move(current));
                inUserBlock = false;
            }
            if (depth > 0) --depth;
            prevLine = trimmed;
            continue;
        }
        if (depth == 2 && inUserBlock) {
            std::string k, v;
            if (ExtractQuotedPair(trimmed, k, v)) {
                std::string kl = ToLowerAscii(k);
                if (kl == "accountname") current.accountName = v;
                else if (kl == "personaname") current.personaName = v;
                else if (kl == "mostrecent") current.mostRecent = (v == "1");
                else if (kl == "timestamp") current.timestamp = std::strtoll(v.c_str(), nullptr, 10);
            }
        }
        prevLine = trimmed;
    }

    std::sort(accounts.begin(), accounts.end(), [](const SteamAccountEntry& a, const SteamAccountEntry& b) {
        if (a.mostRecent != b.mostRecent) return a.mostRecent > b.mostRecent;
        return a.timestamp > b.timestamp;
    });
    return accounts;
}

} // namespace gmc
