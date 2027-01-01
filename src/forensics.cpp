#include "forensics.hpp"
#include "cheats_db.hpp"
#include "utils.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace gmc {

namespace {

namespace fs = std::filesystem;

constexpr uint64_t kTicksPerMinute = 600000000ULL;
constexpr uint64_t kTicksPerSecond = 10000000ULL;
constexpr uint64_t kMinSaneFileTime = 125911584000000000ULL; // 2000-01-01 00:00:00 UTC
constexpr uint64_t kMaxSaneFileTime = 157469184000000000ULL; // 2100-01-01 00:00:00 UTC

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
    return static_cast<int64_t>((now - ftTicks) / kTicksPerMinute);
}

bool IsAsciiDigitW(wchar_t c) {
    return c >= L'0' && c <= L'9';
}

bool IsDriveLetterW(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

bool IsRealFilesystemPath(const std::wstring& path) {
    if (path.size() >= 3 && IsDriveLetterW(path[0]) && path[1] == L':' && path[2] == L'\\') {
        return true;
    }
    if (path.size() >= 5 && path[0] == L'\\' && path[1] == L'\\' && path[2] != L'\\' && path[2] != L'?') {
        return true;
    }
    return false;
}

std::wstring GetWindowsDirPath() {
    wchar_t buf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(buf, MAX_PATH);
    return NormalizePath((len > 0 && len < MAX_PATH) ? std::wstring(buf, len) : L"C:\\Windows");
}

std::wstring GetKnownFolderPathSafe(REFKNOWNFOLDERID rfid) {
    PWSTR raw = nullptr;
    if (FAILED(SHGetKnownFolderPath(rfid, KF_FLAG_DEFAULT, nullptr, &raw)) || !raw) {
        return {};
    }
    auto guard = MakeScopeExit([raw]() { CoTaskMemFree(raw); });
    return NormalizePath(raw);
}

std::wstring ResolveKnownFolderGuidPrefix(
    const std::wstring& path,
    std::unordered_map<std::wstring, std::wstring>& cache
) {
    if (path.size() <= 38 || path[0] != L'{' || path[37] != L'}' || path[38] != L'\\') {
        return path;
    }
    std::wstring guidStr = ToLower(path.substr(0, 38));
    auto it = cache.find(guidStr);
    if (it != cache.end()) {
        return it->second.empty() ? path : (it->second + path.substr(38));
    }

    KNOWNFOLDERID fid = {};
    std::wstring resolved;
    if (SUCCEEDED(CLSIDFromString(guidStr.c_str(), &fid))) {
        resolved = GetKnownFolderPathSafe(fid);
    }
    cache.emplace(guidStr, resolved);
    return resolved.empty() ? path : (resolved + path.substr(38));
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

bool ParseTwoDigitsW(const std::wstring& s, size_t pos, WORD& outVal) {
    if (pos + 2 > s.size() || !IsAsciiDigitW(s[pos]) || !IsAsciiDigitW(s[pos + 1])) return false;
    outVal = static_cast<WORD>((s[pos] - L'0') * 10 + (s[pos + 1] - L'0'));
    return true;
}

bool ParseFourDigitsW(const std::wstring& s, size_t pos, WORD& outVal) {
    if (pos + 4 > s.size()) return false;
    WORD val = 0;
    for (size_t i = 0; i < 4; ++i) {
        if (!IsAsciiDigitW(s[pos + i])) return false;
        val = static_cast<WORD>(val * 10 + (s[pos + i] - L'0'));
    }
    outVal = val;
    return true;
}

// Строгий разбор ISO-8601 UTC времени (например 2027-01-01T15:30:45.1234567Z) в UTC FILETIME
bool ParseIsoUtcToFileTime(const std::wstring& iso, uint64_t& outTicks) {
    outTicks = 0;
    if (iso.size() < 19) return false;
    if (iso[4] != L'-' || iso[7] != L'-' ||
        (iso[10] != L'T' && iso[10] != L't' && iso[10] != L' ') ||
        iso[13] != L':' || iso[16] != L':') {
        return false;
    }

    SYSTEMTIME st = {};
    if (!ParseFourDigitsW(iso, 0, st.wYear) ||
        !ParseTwoDigitsW(iso, 5, st.wMonth) ||
        !ParseTwoDigitsW(iso, 8, st.wDay) ||
        !ParseTwoDigitsW(iso, 11, st.wHour) ||
        !ParseTwoDigitsW(iso, 14, st.wMinute) ||
        !ParseTwoDigitsW(iso, 17, st.wSecond)) {
        return false;
    }

    if (st.wYear < 1970 || st.wYear > 2100 ||
        st.wMonth < 1 || st.wMonth > 12 ||
        st.wDay < 1 || st.wDay > 31 ||
        st.wHour > 23 || st.wMinute > 59 || st.wSecond > 59) {
        return false;
    }

    size_t pos = 19;
    if (pos < iso.size() && iso[pos] == L'.') {
        ++pos;
        if (pos >= iso.size() || !IsAsciiDigitW(iso[pos])) return false;
        int ms = 0;
        int factor = 100;
        while (pos < iso.size() && IsAsciiDigitW(iso[pos])) {
            if (factor > 0) {
                ms += (iso[pos] - L'0') * factor;
                factor /= 10;
            }
            ++pos;
        }
        st.wMilliseconds = static_cast<WORD>(ms);
    }

    int64_t tzOffsetTicks = 0;
    if (pos < iso.size()) {
        if ((iso[pos] == L'Z' || iso[pos] == L'z') && pos + 1 == iso.size()) {
            // UTC
        } else if ((iso[pos] == L'+' || iso[pos] == L'-') && pos + 6 == iso.size() && iso[pos + 3] == L':') {
            int sign = (iso[pos] == L'+') ? 1 : -1;
            WORD offH = 0, offM = 0;
            if (!ParseTwoDigitsW(iso, pos + 1, offH) || !ParseTwoDigitsW(iso, pos + 4, offM) ||
                offH > 23 || offM > 59) {
                return false;
            }
            tzOffsetTicks = static_cast<int64_t>(sign) *
                            (static_cast<int64_t>(offH) * 60 + static_cast<int64_t>(offM)) *
                            static_cast<int64_t>(kTicksPerMinute);
        } else {
            return false;
        }
    }

    FILETIME ft = {};
    if (!SystemTimeToFileTime(&st, &ft)) {
        return false;
    }
    uint64_t ticks = FileTimeToU64(ft);
    if (tzOffsetTicks > 0) {
        if (ticks < static_cast<uint64_t>(tzOffsetTicks)) return false;
        ticks -= static_cast<uint64_t>(tzOffsetTicks);
    } else if (tzOffsetTicks < 0) {
        ticks += static_cast<uint64_t>(-tzOffsetTicks);
    }
    if (ticks < kMinSaneFileTime || ticks > kMaxSaneFileTime) {
        return false;
    }
    outTicks = ticks;
    return true;
}

// Извлечение значения XML-атрибута (поддержка и одинарных, и двойных кавычек)
std::wstring ExtractXmlAttribute(const std::wstring& xml, const std::wstring& attrName) {
    if (attrName.empty()) return {};
    size_t pos = 0;
    while ((pos = xml.find(attrName, pos)) != std::wstring::npos) {
        bool validStart = (pos > 0 && iswspace(xml[pos - 1]) != 0);
        size_t after = pos + attrName.size();
        if (validStart && after + 1 < xml.size() && xml[after] == L'=' &&
            (xml[after + 1] == L'\'' || xml[after + 1] == L'"')) {
            wchar_t quote = xml[after + 1];
            size_t valStart = after + 2;
            size_t valEnd = xml.find(quote, valStart);
            if (valEnd != std::wstring::npos) {
                return xml.substr(valStart, valEnd - valStart);
            }
            return {};
        }
        pos = after;
    }
    return {};
}

std::wstring UnescapeXmlBasic(std::wstring s) {
    auto replaceAll = [&](const wchar_t* from, const wchar_t* to) {
        size_t flen = wcslen(from);
        size_t tlen = wcslen(to);
        size_t p = 0;
        while ((p = s.find(from, p)) != std::wstring::npos) {
            s.replace(p, flen, to);
            p += tlen;
        }
    };
    replaceAll(L"&lt;", L"<");
    replaceAll(L"&gt;", L">");
    replaceAll(L"&quot;", L"\"");
    replaceAll(L"&apos;", L"'");
    replaceAll(L"&amp;", L"&");
    return s;
}

std::wstring ExtractXmlTagText(const std::wstring& xml, const std::wstring& tagName, size_t startFrom = 0) {
    std::wstring openPrefix = L"<" + tagName;
    std::wstring closeTag = L"</" + tagName + L">";
    size_t pos = startFrom;
    while ((pos = xml.find(openPrefix, pos)) != std::wstring::npos) {
        size_t afterName = pos + openPrefix.size();
        if (afterName >= xml.size()) return {};
        wchar_t next = xml[afterName];
        if (next != L'>' && iswspace(next) == 0 && next != L'/') {
            pos = afterName;
            continue;
        }
        size_t gt = xml.find(L'>', afterName);
        if (gt == std::wstring::npos) return {};
        if (gt > 0 && xml[gt - 1] == L'/') {
            return {};
        }
        size_t endPos = xml.find(closeTag, gt + 1);
        if (endPos == std::wstring::npos) return {};
        return UnescapeXmlBasic(xml.substr(gt + 1, endPos - (gt + 1)));
    }
    return {};
}

// Запрос реального времени загрузки ОС из журнала System (EventID 12 / 6005) для учёта Fast Startup
bool TryQueryLatestBootTimeUtc(uint64_t& outBootTicks) {
    outBootTicks = 0;
    ScopedLibrary wevt(LoadSystemDll(L"wevtapi.dll"));
    if (!wevt) return false;

    using EvtHandle = HANDLE;
    using EvtQueryFn = EvtHandle(WINAPI*)(EvtHandle, LPCWSTR, LPCWSTR, DWORD);
    using EvtNextFn = BOOL(WINAPI*)(EvtHandle, DWORD, EvtHandle*, DWORD, DWORD, PDWORD);
    using EvtRenderFn = BOOL(WINAPI*)(EvtHandle, EvtHandle, DWORD, DWORD, PVOID, PDWORD, PDWORD);
    using EvtCloseFn = BOOL(WINAPI*)(EvtHandle);

    auto pQuery = reinterpret_cast<EvtQueryFn>(GetProcAddress(wevt.Get(), "EvtQuery"));
    auto pNext = reinterpret_cast<EvtNextFn>(GetProcAddress(wevt.Get(), "EvtNext"));
    auto pRender = reinterpret_cast<EvtRenderFn>(GetProcAddress(wevt.Get(), "EvtRender"));
    auto pClose = reinterpret_cast<EvtCloseFn>(GetProcAddress(wevt.Get(), "EvtClose"));
    if (!pQuery || !pNext || !pRender || !pClose) return false;

    constexpr DWORD kEvtQueryChannelPath = 0x1;
    constexpr DWORD kEvtQueryReverseDirection = 0x200;
    constexpr DWORD kEvtRenderEventXml = 1;

    EvtHandle hRes = pQuery(
        nullptr,
        L"System",
        L"*[System[((Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12) or (Provider[@Name='EventLog'] and EventID=6005))]]",
        kEvtQueryChannelPath | kEvtQueryReverseDirection
    );
    if (!hRes) return false;
    auto closeRes = MakeScopeExit([pClose, hRes]() { pClose(hRes); });

    EvtHandle ev = nullptr;
    DWORD returned = 0;
    if (!pNext(hRes, 1, &ev, 1500, 0, &returned) || returned == 0 || !ev) {
        return false;
    }
    auto closeEv = MakeScopeExit([pClose, ev]() { pClose(ev); });

    DWORD bufUsed = 0, propCount = 0;
    pRender(nullptr, ev, kEvtRenderEventXml, 0, nullptr, &bufUsed, &propCount);
    if (bufUsed == 0 || bufUsed >= 65536) return false;

    std::wstring xml(bufUsed / sizeof(wchar_t) + 1, L'\0');
    if (!pRender(nullptr, ev, kEvtRenderEventXml, bufUsed, &xml[0], &bufUsed, &propCount)) {
        return false;
    }
    std::wstring sysTime = ExtractXmlAttribute(xml, L"SystemTime");
    return ParseIsoUtcToFileTime(sysTime, outBootTicks);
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

void ScanBamOrDamRoot(
    const wchar_t* subKeyPath,
    const wchar_t* sourceLabel,
    uint64_t bootTicks,
    bool bootFromEventLog,
    std::unordered_set<std::wstring>& seenEntries,
    ForensicsScanResult& res,
    bool& outOpenedAny,
    bool& outAccessDenied
) {
    ScopedRegKey root;
    LONG openErr = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKeyPath, 0, KEY_READ, root.Put());
    if (openErr != ERROR_SUCCESS) {
        if (openErr == ERROR_ACCESS_DENIED) outAccessDenied = true;
        return;
    }
    outOpenedAny = true;

    const uint64_t nowTicks = GetCurrentUtcFileTimeU64();

    for (DWORD sidIdx = 0;; ++sidIdx) {
        wchar_t sidBuf[256] = {};
        DWORD sidLen = static_cast<DWORD>(std::size(sidBuf));
        LONG enumErr = RegEnumKeyExW(root.Get(), sidIdx, sidBuf, &sidLen, nullptr, nullptr, nullptr, nullptr);
        if (enumErr == ERROR_NO_MORE_ITEMS) break;
        if (enumErr == ERROR_MORE_DATA) continue;
        if (enumErr != ERROR_SUCCESS) break;

        ScopedRegKey sidKey;
        LONG sidErr = RegOpenKeyExW(root.Get(), sidBuf, 0, KEY_READ, sidKey.Put());
        if (sidErr != ERROR_SUCCESS) {
            if (sidErr == ERROR_ACCESS_DENIED) outAccessDenied = true;
            continue;
        }

        for (DWORD valIdx = 0;; ++valIdx) {
            wchar_t valName[2048] = {};
            DWORD valNameLen = static_cast<DWORD>(std::size(valName));
            DWORD type = 0;
            BYTE data[64] = {};
            DWORD dataLen = sizeof(data);

            LONG r = RegEnumValueW(sidKey.Get(), valIdx, valName, &valNameLen, nullptr, &type, data, &dataLen);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r == ERROR_MORE_DATA) continue;
            if (r != ERROR_SUCCESS || type != REG_BINARY || dataLen < 8) continue;

            std::wstring rawName(valName, valNameLen);
            if (rawName.find(L'\\') == std::wstring::npos) continue;

            ++res.bamEntriesChecked;

            uint64_t execTime = 0;
            std::memcpy(&execTime, data, sizeof(execTime));

            std::wstring dosPath = NormalizePath(ConvertNtDevicePathToDosPath(rawName));
            std::wstring dedupKey = ToLower(dosPath) + L"|" + std::to_wstring(execTime);
            if (!seenEntries.insert(dedupKey).second) continue;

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

            std::string timeStr = FormatFileTimeLocal(execTime);
            ForensicFinding f;
            f.sourceLabel = sourceLabel;
            f.itemName = fileName.empty() ? dosPath : fileName;
            f.path = dosPath;
            f.timestamp = timeStr;
            f.riskLevel = risk;
            f.fileDeleted = !existsOnDisk;

            std::ostringstream reason;
            if (execTime == 0) {
                reason << "Запись запуска (время отсутствует)";
            } else if (execTime > nowTicks + 5ULL * kTicksPerMinute) {
                reason << "Запись запуска (время в будущем — возможен перевод часов)";
            } else if (bootTicks > 0 && execTime >= bootTicks) {
                reason << "Запускался в этой сессии";
                if (!bootFromEventLog) {
                    reason << " (ориентир по аптайму; при Fast Startup возможна неточность)";
                }
            } else {
                reason << "Запускался в предыдущей сессии";
            }
            if (!timeStr.empty()) reason << " (" << timeStr << ")";
            if (!existsOnDisk) reason << " · УДАЛЁН";
            if (!cleaner.empty()) reason << " · утилита: " << cleaner;
            if (m.HasAny()) reason << " · " << m.FormatSummary();
            f.reason = reason.str();
            res.findings.push_back(std::move(f));
        }
    }
}

void ScanPrefetchFolder(ForensicsScanResult& res) {
    std::wstring prefetchDir = GetWindowsDirPath() + L"\\Prefetch";
    uint64_t dirWriteTicks = 0;
    if (GetPathLastWriteFileTime(prefetchDir, dirWriteTicks)) {
        res.prefetchDirModified = FormatFileTimeLocal(dirWriteTicks);
    }

    WIN32_FIND_DATAW fd = {};
    UniqueFindHandle hFind(FindFirstFileW((prefetchDir + L"\\*.pf").c_str(), &fd));
    if (!hFind) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            res.warnings.push_back("Prefetch требует прав администратора.");
        } else if (err == ERROR_PATH_NOT_FOUND) {
            res.warnings.push_back("Папка Prefetch не найдена: " + WideToUtf8(prefetchDir));
            ForensicFinding f;
            f.sourceLabel = L"Prefetch";
            f.itemName = prefetchDir;
            f.path = prefetchDir;
            f.timestamp = res.prefetchDirModified;
            f.riskLevel = 1;
            f.reason = "Папка Prefetch отсутствует (ERROR_PATH_NOT_FOUND)";
            res.findings.push_back(std::move(f));
        } else if (err == ERROR_FILE_NOT_FOUND) {
            ForensicFinding f;
            f.sourceLabel = L"Prefetch";
            f.itemName = prefetchDir;
            f.path = prefetchDir;
            f.timestamp = res.prefetchDirModified;
            f.riskLevel = 1;
            f.reason = "Папка Prefetch пуста (возможна очистка или отключён SysMain)";
            res.findings.push_back(std::move(f));
        } else {
            res.warnings.push_back("Не удалось прочитать папку Prefetch (код ошибки " + std::to_string(err) + ").");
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
        std::string lastRun = FormatFileTimeLocal(FileTimeToU64(fd.ftLastWriteTime));
        std::string firstRun = FormatFileTimeLocal(FileTimeToU64(fd.ftCreationTime));

        ForensicFinding f;
        f.sourceLabel = L"Prefetch";
        f.itemName = exeName;
        f.path = prefetchDir + L"\\" + pfName;
        f.timestamp = !lastRun.empty() ? lastRun : firstRun;
        f.riskLevel = risk;

        std::ostringstream reason;
        reason << "След запуска";
        if (!lastRun.empty() || !firstRun.empty()) {
            reason << " (";
            if (!lastRun.empty()) {
                reason << "посл.: " << lastRun;
                if (!firstRun.empty() && firstRun != lastRun) {
                    reason << ", перв.: " << firstRun;
                }
            } else {
                reason << "перв.: " << firstRun;
            }
            reason << ")";
        }
        if (!cleaner.empty()) reason << " · утилита: " << cleaner;
        if (m.HasAny()) reason << " · " << m.FormatSummary();
        f.reason = reason.str();
        res.findings.push_back(std::move(f));
    } while (FindNextFileW(hFind.Get(), &fd));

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
    ScopedRegKey uaRoot;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
                      0, KEY_READ, uaRoot.Put()) != ERROR_SUCCESS) {
        return;
    }

    std::unordered_map<std::wstring, std::wstring> folderGuidCache;

    for (DWORD i = 0;; ++i) {
        wchar_t guidBuf[128] = {};
        DWORD guidLen = static_cast<DWORD>(std::size(guidBuf));
        LONG enumErr = RegEnumKeyExW(uaRoot.Get(), i, guidBuf, &guidLen, nullptr, nullptr, nullptr, nullptr);
        if (enumErr == ERROR_NO_MORE_ITEMS) break;
        if (enumErr == ERROR_MORE_DATA) continue;
        if (enumErr != ERROR_SUCCESS) break;

        std::wstring countPath = std::wstring(guidBuf, guidLen) + L"\\Count";
        ScopedRegKey countKey;
        if (RegOpenKeyExW(uaRoot.Get(), countPath.c_str(), 0, KEY_READ, countKey.Put()) != ERROR_SUCCESS) {
            continue;
        }

        for (DWORD v = 0;; ++v) {
            wchar_t valName[2048] = {};
            DWORD valNameLen = static_cast<DWORD>(std::size(valName));
            DWORD type = 0;
            BYTE data[128] = {};
            DWORD dataLen = sizeof(data);
            LONG r = RegEnumValueW(countKey.Get(), v, valName, &valNameLen, nullptr, &type, data, &dataLen);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r == ERROR_MORE_DATA) continue;
            if (r != ERROR_SUCCESS || type != REG_BINARY) continue;

            std::wstring decoded = Rot13Decode(std::wstring(valName, valNameLen));
            if (decoded.find(L'\\') == std::wstring::npos && !ContainsInsensitive(decoded, L".exe")) {
                continue;
            }
            ++res.userAssistChecked;

            std::wstring resolvedPath = ResolveKnownFolderGuidPrefix(decoded, folderGuidCache);
            fs::path p(resolvedPath);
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

            bool isRealPath = IsRealFilesystemPath(resolvedPath);
            bool deleted = isRealPath && !FileExists(resolvedPath);
            int risk = m.HasStrongCheat() ? 2 :
                       (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? (deleted ? 2 : 1) :
                       (deleted ? 1 : 0);

            std::string timeStr = FormatFileTimeLocal(lastExec);
            ForensicFinding f;
            f.sourceLabel = L"UserAssist";
            f.itemName = fileName.empty() ? resolvedPath : fileName;
            f.path = resolvedPath;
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
    }
}

void ScanMuiCache(ForensicsScanResult& res) {
    // HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache
    ScopedRegKey key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
                      0, KEY_READ, key.Put()) != ERROR_SUCCESS) {
        return;
    }

    const std::wstring kFriendlySuffix = L".friendlyappname";
    const std::wstring kCompanySuffix = L".applicationcompany";

    for (DWORD i = 0;; ++i) {
        wchar_t valName[2048] = {};
        DWORD valNameLen = static_cast<DWORD>(std::size(valName));
        DWORD type = 0;
        wchar_t valData[512] = {};
        DWORD valDataBytes = sizeof(valData) - sizeof(wchar_t);
        LONG r = RegEnumValueW(key.Get(), i, valName, &valNameLen, nullptr, &type,
                               reinterpret_cast<BYTE*>(valData), &valDataBytes);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r == ERROR_MORE_DATA) continue;
        if (r != ERROR_SUCCESS || type != REG_SZ) continue;

        std::wstring rawName(valName, valNameLen);
        std::wstring rawLower = ToLower(rawName);
        if (rawLower.size() > kCompanySuffix.size() &&
            rawLower.compare(rawLower.size() - kCompanySuffix.size(), kCompanySuffix.size(), kCompanySuffix) == 0) {
            continue; // избегаем дубликатов с FriendlyAppName (проверяем только суффикс)
        }

        std::wstring path = rawName;
        if (rawLower.size() > kFriendlySuffix.size() &&
            rawLower.compare(rawLower.size() - kFriendlySuffix.size(), kFriendlySuffix.size(), kFriendlySuffix) == 0) {
            path.erase(path.size() - kFriendlySuffix.size());
        }
        if (!ContainsInsensitive(path, L".exe")) {
            continue;
        }

        ++res.muiCacheChecked;
        std::wstring desc(valData, valDataBytes / sizeof(wchar_t));
        size_t nulPos = desc.find(L'\0');
        if (nulPos != std::wstring::npos) desc.resize(nulPos);

        fs::path p(path);
        std::wstring fileLower = ToLower(p.filename().wstring());
        if (fileLower == L"gmod.exe" || fileLower == L"gmod_win64.exe" ||
            fileLower == L"srcds.exe" || fileLower == L"hl2.exe") {
            continue;
        }
        std::wstring stem = p.stem().wstring();
        std::wstring scanText = desc.empty() ? stem : (stem + L" " + desc);
        CheatMatchResult m = MatchCheatIndicators(scanText);
        std::string cleaner = MatchCleanerOrSpoofer(scanText);
        if (!IsInterestingArtifactMatch(m) && cleaner.empty()) continue;

        bool isRealPath = IsRealFilesystemPath(path);
        bool deleted = isRealPath && !FileExists(path);
        int risk = m.HasStrongCheat() ? 2 :
                   (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? (deleted ? 2 : 1) :
                   (deleted ? 1 : 0);

        ForensicFinding f;
        f.sourceLabel = L"MuiCache";
        f.itemName = p.filename().wstring();
        f.path = path;
        f.riskLevel = risk;
        f.fileDeleted = deleted;

        std::ostringstream reason;
        reason << "След запуска (MuiCache)";
        if (!desc.empty()) reason << " «" << SanitizeSingleLine(WideToUtf8(desc)) << "»";
        if (deleted) reason << " · УДАЛЁН";
        if (!cleaner.empty()) reason << " · утилита: " << cleaner;
        if (m.HasAny()) reason << " · " << m.FormatSummary();
        f.reason = reason.str();
        res.findings.push_back(std::move(f));
    }
}

void ScanCompatStore(ForensicsScanResult& res) {
    // HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store
    ScopedRegKey key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store",
                      0, KEY_READ, key.Put()) != ERROR_SUCCESS) {
        return;
    }

    DWORD valueCount = 0, maxNameLen = 0, maxValLen = 0;
    RegQueryInfoKeyW(key.Get(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                     &valueCount, &maxNameLen, &maxValLen, nullptr, nullptr);
    const size_t nameCap = std::clamp<size_t>(static_cast<size_t>(maxNameLen) + 2, 1024, 4096);
    const size_t dataCap = std::clamp<size_t>(static_cast<size_t>(maxValLen), 128, 4096);
    std::vector<wchar_t> valName(nameCap);
    std::vector<BYTE> valData(dataCap);

    for (DWORD i = 0;; ++i) {
        DWORD valNameLen = static_cast<DWORD>(valName.size());
        DWORD type = 0;
        DWORD dataLen = static_cast<DWORD>(valData.size());
        LONG r = RegEnumValueW(key.Get(), i, valName.data(), &valNameLen, nullptr, &type, valData.data(), &dataLen);
        if (r == ERROR_NO_MORE_ITEMS) break;
        if (r == ERROR_MORE_DATA) continue;
        if (r != ERROR_SUCCESS) continue;

        std::wstring path(valName.data(), valNameLen);
        if (!IsRealFilesystemPath(path)) continue;
        ++res.compatStoreChecked;

        fs::path p(path);
        std::wstring stem = p.stem().wstring();
        CheatMatchResult m = MatchCheatIndicators(stem);
        std::string cleaner = MatchCleanerOrSpoofer(stem);
        if (!IsInterestingArtifactMatch(m) && cleaner.empty()) continue;

        uint64_t runTicks = 0;
        if (type == REG_BINARY && dataLen >= 0x34) {
            uint64_t candidate = 0;
            std::memcpy(&candidate, valData.data() + 0x2C, sizeof(candidate));
            if (candidate >= kMinSaneFileTime && candidate <= kMaxSaneFileTime) {
                runTicks = candidate;
            }
        }
        std::string timeStr = FormatFileTimeLocal(runTicks);

        bool deleted = !FileExists(path);
        int risk = m.HasStrongCheat() ? 2 :
                   (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? (deleted ? 2 : 1) :
                   (deleted ? 1 : 0);

        ForensicFinding f;
        f.sourceLabel = L"CompatStore";
        f.itemName = p.filename().wstring();
        f.path = path;
        f.timestamp = timeStr;
        f.riskLevel = risk;
        f.fileDeleted = deleted;

        std::ostringstream reason;
        reason << "Запускался ранее (PCA Store)";
        if (!timeStr.empty()) reason << " (" << timeStr << ")";
        if (deleted) reason << " · УДАЛЁН";
        if (!cleaner.empty()) reason << " · утилита: " << cleaner;
        if (m.HasAny()) reason << " · " << m.FormatSummary();
        f.reason = reason.str();
        res.findings.push_back(std::move(f));
    }
}

void ScanRecentLinks(ForensicsScanResult& res) {
    std::wstring appData = GetKnownFolderPathSafe(FOLDERID_RoamingAppData);
    if (appData.empty()) return;

    std::wstring recentDir = appData + L"\\Microsoft\\Windows\\Recent";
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
        std::string cleaner = MatchCleanerOrSpoofer(innerStem);
        if (!IsInterestingArtifactMatch(m) && cleaner.empty()) continue;

        uint64_t modTicks = 0;
        GetPathLastWriteFileTime(entry.path().wstring(), modTicks);
        std::string modStr = FormatFileTimeLocal(modTicks);
        int risk = m.HasStrongCheat() ? 2 :
                   (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? 1 : 0;

        ForensicFinding f;
        f.sourceLabel = L"Recent";
        f.itemName = innerName;
        f.path = NormalizePath(entry.path().wstring());
        f.timestamp = modStr;
        f.riskLevel = risk;

        std::ostringstream reason;
        reason << "Недавно открывался";
        if (!modStr.empty()) reason << " (" << modStr << ")";
        if (!cleaner.empty()) reason << " · утилита: " << cleaner;
        if (m.HasAny()) reason << " · " << m.FormatSummary();
        f.reason = reason.str();
        res.findings.push_back(std::move(f));
    }
}

bool ParseRecycleInfoFile(const std::wstring& infoPath, std::wstring& outOrigPath, uint64_t& outDeleteTime) {
    outOrigPath.clear();
    outDeleteTime = 0;

    UniqueHandle h(CreateFileW(infoPath.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h) return false;

    LARGE_INTEGER fileSize = {};
    if (!GetFileSizeEx(h.Get(), &fileSize) || fileSize.QuadPart < 24) {
        return false;
    }
    constexpr LONGLONG kMaxInfoBytes = 64LL * 1024;
    DWORD toRead = static_cast<DWORD>(std::min<LONGLONG>(fileSize.QuadPart, kMaxInfoBytes));

    std::vector<BYTE> buf(toRead);
    DWORD readBytes = 0;
    if (!ReadFile(h.Get(), buf.data(), toRead, &readBytes, nullptr) || readBytes < 24) {
        return false;
    }

    uint64_t version = 0;
    std::memcpy(&version, buf.data(), sizeof(version));
    std::memcpy(&outDeleteTime, buf.data() + 16, sizeof(outDeleteTime));
    if (outDeleteTime < kMinSaneFileTime || outDeleteTime > kMaxSaneFileTime) {
        outDeleteTime = 0;
    }

    if (version == 2 && readBytes >= 28) {
        uint32_t pathChars = 0;
        std::memcpy(&pathChars, buf.data() + 24, sizeof(pathChars));
        size_t availChars = (readBytes - 28) / sizeof(wchar_t);
        size_t copyChars = std::min<size_t>(pathChars, availChars);
        if (copyChars > 0) {
            outOrigPath.resize(copyChars);
            std::memcpy(&outOrigPath[0], buf.data() + 28, copyChars * sizeof(wchar_t));
            size_t nulPos = outOrigPath.find(L'\0');
            if (nulPos != std::wstring::npos) {
                outOrigPath.resize(nulPos);
            }
        }
        return !outOrigPath.empty();
    }
    if (version == 1 && readBytes >= 24) {
        size_t availChars = (readBytes - 24) / sizeof(wchar_t);
        if (availChars > 0) {
            outOrigPath.resize(availChars);
            std::memcpy(&outOrigPath[0], buf.data() + 24, availChars * sizeof(wchar_t));
            size_t nulPos = outOrigPath.find(L'\0');
            if (nulPos != std::wstring::npos) {
                outOrigPath.resize(nulPos);
            }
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
        UINT dtype = GetDriveTypeW(d);
        if (dtype != DRIVE_FIXED && dtype != DRIVE_REMOVABLE) continue;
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
                std::string cleaner = MatchCleanerOrSpoofer(origStem);
                if (!IsInterestingArtifactMatch(m) && cleaner.empty()) continue;

                int risk = m.HasStrongCheat() ? 2 :
                           (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? 1 : 0;
                std::string delStr = FormatFileTimeLocal(delTicks);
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
                if (!cleaner.empty()) reason << " · утилита: " << cleaner;
                if (m.HasAny()) reason << " · " << m.FormatSummary();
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
        { L"DiagTrack", L"Телеметрия / диагностика", false },
        { L"WinDefend", L"Windows Defender Antivirus", false },
        { L"WdNisSvc",  L"Windows Defender Network Inspection", false },
        { L"Dnscache",  L"DNS-клиент / кэш DNS", true },
        { L"Schedule",  L"Планировщик заданий", true }
    };

    UniqueScHandle scm(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            res.warnings.push_back("Диспетчер служб Windows требует прав администратора.");
        } else {
            res.warnings.push_back("Не удалось открыть диспетчер служб Windows (код " + std::to_string(err) + ").");
        }
        return;
    }

    for (const auto& s : services) {
        bool configDenied = false;
        UniqueScHandle svc(OpenServiceW(scm.Get(), s.name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
        if (!svc) {
            DWORD openErr = GetLastError();
            if (openErr == ERROR_ACCESS_DENIED) {
                configDenied = true;
                svc.Reset(OpenServiceW(scm.Get(), s.name, SERVICE_QUERY_STATUS));
            }
            if (!svc) {
                DWORD err2 = GetLastError();
                if (err2 == ERROR_ACCESS_DENIED || openErr == ERROR_ACCESS_DENIED) {
                    res.warnings.push_back("Нет доступа к службе " + WideToUtf8(s.name) + " (ERROR_ACCESS_DENIED).");
                } else if (err2 != ERROR_SERVICE_DOES_NOT_EXIST && openErr != ERROR_SERVICE_DOES_NOT_EXIST) {
                    res.warnings.push_back("Не удалось открыть службу " + WideToUtf8(s.name) +
                                           " (код " + std::to_string(openErr) + ").");
                }
                continue;
            }
        }
        ++res.servicesChecked;

        SERVICE_STATUS_PROCESS ssp = {};
        DWORD needed = 0;
        bool statusOk = QueryServiceStatusEx(
            svc.Get(), SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed
        ) != FALSE;
        bool running = statusOk && (ssp.dwCurrentState == SERVICE_RUNNING);
        if (!statusOk) {
            DWORD stErr = GetLastError();
            res.warnings.push_back("Не удалось получить статус службы " + WideToUtf8(s.name) +
                                   (stErr == ERROR_ACCESS_DENIED ? " (ERROR_ACCESS_DENIED)." :
                                    (" (код " + std::to_string(stErr) + ").")));
        }

        bool configOk = false;
        DWORD startType = 0;
        if (!configDenied) {
            DWORD cfgNeeded = 0;
            BOOL cfgProbe = QueryServiceConfigW(svc.Get(), nullptr, 0, &cfgNeeded);
            DWORD cfgErr = cfgProbe ? ERROR_SUCCESS : GetLastError();
            if (cfgErr == ERROR_INSUFFICIENT_BUFFER && cfgNeeded > 0 && cfgNeeded <= 65536) {
                std::vector<BYTE> cfgBuf(cfgNeeded);
                if (QueryServiceConfigW(svc.Get(),
                                        reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(cfgBuf.data()),
                                        cfgNeeded,
                                        &cfgNeeded)) {
                    startType = reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(cfgBuf.data())->dwStartType;
                    configOk = true;
                } else {
                    cfgErr = GetLastError();
                }
            }
            if (!configOk && cfgErr == ERROR_ACCESS_DENIED) {
                configDenied = true;
            }
        }
        if (configDenied) {
            res.warnings.push_back("Нет доступа к конфигурации службы " + WideToUtf8(s.name) + " (ERROR_ACCESS_DENIED).");
        }

        if ((configOk && startType == SERVICE_DISABLED) || (statusOk && !running)) {
            TamperFinding tf;
            tf.sourceLabel = L"Служба";
            tf.itemName = s.name;
            tf.path = s.desc;
            if (configOk && startType == SERVICE_DISABLED) {
                tf.riskLevel = s.highIfDisabled ? 2 : 1;
                tf.reason = "Служба ОТКЛЮЧЕНА (возможна попытка скрыть следы запуска)";
            } else {
                tf.riskLevel = 1;
                tf.reason = "Служба сейчас остановлена";
            }
            res.findings.push_back(std::move(tf));
        }
    }
}

void CheckEventLogClears(TamperScanResult& res) {
    ScopedLibrary wevt(LoadSystemDll(L"wevtapi.dll"));
    if (!wevt) {
        res.warnings.push_back("Не удалось загрузить системную библиотеку wevtapi.dll.");
        return;
    }

    using EvtHandle = HANDLE;
    using EvtQueryFn = EvtHandle(WINAPI*)(EvtHandle, LPCWSTR, LPCWSTR, DWORD);
    using EvtNextFn = BOOL(WINAPI*)(EvtHandle, DWORD, EvtHandle*, DWORD, DWORD, PDWORD);
    using EvtRenderFn = BOOL(WINAPI*)(EvtHandle, EvtHandle, DWORD, DWORD, PVOID, PDWORD, PDWORD);
    using EvtCloseFn = BOOL(WINAPI*)(EvtHandle);

    auto pQuery = reinterpret_cast<EvtQueryFn>(GetProcAddress(wevt.Get(), "EvtQuery"));
    auto pNext = reinterpret_cast<EvtNextFn>(GetProcAddress(wevt.Get(), "EvtNext"));
    auto pRender = reinterpret_cast<EvtRenderFn>(GetProcAddress(wevt.Get(), "EvtRender"));
    auto pClose = reinterpret_cast<EvtCloseFn>(GetProcAddress(wevt.Get(), "EvtClose"));

    if (!pQuery || !pNext || !pRender || !pClose) {
        res.warnings.push_back("Функции wevtapi.dll недоступны для проверки журналов событий.");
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
        { L"System",   L"*[System[(EventID=104)]]",  "Очищен журнал событий" },
        { L"Security", L"*[System[(EventID=1102)]]", "Очищен журнал безопасности Security (EventID 1102)" }
    };

    const uint64_t nowTicks = GetCurrentUtcFileTimeU64();

    for (const auto& lc : checks) {
        EvtHandle hRes = pQuery(nullptr, lc.channel, lc.query, kEvtQueryChannelPath | kEvtQueryReverseDirection);
        if (!hRes) {
            if (GetLastError() == ERROR_ACCESS_DENIED) {
                res.warnings.push_back("Журнал " + WideToUtf8(lc.channel) + " требует прав администратора.");
            }
            continue;
        }
        auto closeRes = MakeScopeExit([pClose, hRes]() { pClose(hRes); });

        EvtHandle events[5] = {};
        DWORD returned = 0;
        if (!pNext(hRes, 5, events, 2000, 0, &returned)) {
            continue;
        }
        auto closeEvents = MakeScopeExit([pClose, &events, returned]() {
            for (DWORD i = 0; i < returned; ++i) {
                if (events[i]) pClose(events[i]);
            }
        });

        for (DWORD i = 0; i < returned; ++i) {
            if (!events[i]) continue;
            DWORD bufUsed = 0, propCount = 0;
            pRender(nullptr, events[i], kEvtRenderEventXml, 0, nullptr, &bufUsed, &propCount);
            if (bufUsed == 0 || bufUsed >= 65536) continue;

            std::wstring xml(bufUsed / sizeof(wchar_t) + 1, L'\0');
            if (!pRender(nullptr, events[i], kEvtRenderEventXml, bufUsed, &xml[0], &bufUsed, &propCount)) {
                continue;
            }

            std::wstring sysTimeAttr = ExtractXmlAttribute(xml, L"SystemTime");
            uint64_t evTicks = 0;
            bool timeParsed = ParseIsoUtcToFileTime(sysTimeAttr, evTicks);
            std::string timeStr;
            int risk = 1;
            std::string timeNote;

            if (timeParsed) {
                timeStr = FormatFileTimeLocal(evTicks);
                if (evTicks > nowTicks + 5ULL * kTicksPerMinute) {
                    risk = 2;
                    timeNote = "время в будущем — возможен перевод часов";
                } else {
                    uint64_t elapsedMins = (evTicks <= nowTicks) ? ((nowTicks - evTicks) / kTicksPerMinute) : 0;
                    if (elapsedMins <= 1440) risk = 2;
                    else if (elapsedMins <= 7ULL * 1440ULL) risk = 1;
                    else risk = 0;
                }
            } else {
                risk = 1;
                timeNote = "время события не распознано";
            }

            // Для EventID 104 имя очищенного канала находится в <UserData>...<Channel>...</Channel>
            std::wstring clearedChannel = lc.channel;
            size_t userDataPos = xml.find(L"<UserData");
            if (userDataPos != std::wstring::npos) {
                std::wstring target = ExtractXmlTagText(xml, L"Channel", userDataPos);
                if (!target.empty()) {
                    clearedChannel = SanitizeSingleLineW(target);
                }
            } else {
                std::wstring sysChannel = ExtractXmlTagText(xml, L"Channel");
                if (!sysChannel.empty()) {
                    clearedChannel = SanitizeSingleLineW(sysChannel);
                }
            }

            ++res.eventClearsFound;
            TamperFinding tf;
            tf.sourceLabel = L"EventLog";
            tf.itemName = clearedChannel;
            tf.timestamp = timeStr;
            tf.riskLevel = risk;

            std::ostringstream reason;
            if (wcscmp(lc.channel, L"System") == 0) {
                reason << lc.label << " " << SanitizeSingleLine(WideToUtf8(clearedChannel)) << " (EventID 104)";
            } else {
                reason << lc.label;
            }
            if (!timeStr.empty()) reason << " (" << timeStr << ")";
            if (!timeNote.empty()) reason << " · " << timeNote;
            tf.reason = reason.str();
            res.findings.push_back(std::move(tf));
        }
    }
}

void CheckRecycleBinClearActivity(TamperScanResult& res) {
    wchar_t drivesBuf[512] = {};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drivesBuf)) - 1, drivesBuf);
    if (len == 0) return;

    bool corroborated = false;
    for (const auto& existing : res.findings) {
        if ((existing.sourceLabel == L"EventLog" && existing.riskLevel >= 1) ||
            (existing.sourceLabel == L"Служба" && existing.riskLevel >= 2)) {
            corroborated = true;
            break;
        }
    }

    constexpr size_t kMaxRecycleEntries = 5000;
    std::error_code ec;
    for (const wchar_t* d = drivesBuf; *d != L'\0'; d += wcslen(d) + 1) {
        UINT dtype = GetDriveTypeW(d);
        if (dtype != DRIVE_FIXED && dtype != DRIVE_REMOVABLE) continue;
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
            if (minsAgo < 0 || minsAgo > 60) {
                continue;
            }
            std::string modStr = FormatFileTimeLocal(modTicks);

            size_t itemCount = 0;
            bool capped = false;
            for (const auto& fEntry : fs::directory_iterator(sidDir, fs::directory_options::skip_permission_denied, ec)) {
                if (!fEntry.is_regular_file(ec)) {
                    ec.clear();
                    continue;
                }
                if (ToLower(fEntry.path().filename().wstring()) == L"desktop.ini") continue;
                ++itemCount;
                if (itemCount >= kMaxRecycleEntries) {
                    capped = true;
                    break;
                }
            }
            ec.clear();

            TamperFinding tf;
            tf.sourceLabel = L"Корзина";
            tf.itemName = std::wstring(d) + L"$Recycle.Bin";
            tf.path = sidDir;
            tf.timestamp = modStr;
            if (itemCount == 0 && minsAgo <= 15) {
                tf.riskLevel = corroborated ? 2 : 1;
                tf.reason = "Корзина пуста и изменялась " + std::to_string(minsAgo) +
                            (corroborated
                                ? " мин назад (совпадает с другими признаками очистки!)"
                                : " мин назад (само по себе не доказывает очистку перед проверкой)");
            } else if (itemCount == 0) {
                tf.riskLevel = 1;
                tf.reason = "Корзина пуста, изменялась " + std::to_string(minsAgo) + " мин назад";
            } else {
                tf.riskLevel = (minsAgo <= 15) ? 1 : 0;
                tf.reason = "Корзина изменялась " + std::to_string(minsAgo) +
                            " мин назад (объектов: " + std::to_string(itemCount) + (capped ? "+" : "") + ")";
            }
            res.findings.push_back(std::move(tf));
        }
        ec.clear();
    }
}

void CheckUsbDevices(TamperScanResult& res) {
    ScopedRegKey usbKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", 0, KEY_READ, usbKey.Put()) != ERROR_SUCCESS) {
        return;
    }

    for (DWORD i = 0;; ++i) {
        wchar_t devBuf[512] = {};
        DWORD devLen = static_cast<DWORD>(std::size(devBuf));
        LONG devEnumErr = RegEnumKeyExW(usbKey.Get(), i, devBuf, &devLen, nullptr, nullptr, nullptr, nullptr);
        if (devEnumErr == ERROR_NO_MORE_ITEMS) break;
        if (devEnumErr == ERROR_MORE_DATA) continue;
        if (devEnumErr != ERROR_SUCCESS) break;

        ScopedRegKey devKey;
        if (RegOpenKeyExW(usbKey.Get(), devBuf, 0, KEY_READ, devKey.Put()) != ERROR_SUCCESS) {
            continue;
        }
        for (DWORD j = 0;; ++j) {
            wchar_t instBuf[256] = {};
            DWORD instLen = static_cast<DWORD>(std::size(instBuf));
            FILETIME lastWrite = {};
            LONG instEnumErr = RegEnumKeyExW(devKey.Get(), j, instBuf, &instLen, nullptr, nullptr, nullptr, &lastWrite);
            if (instEnumErr == ERROR_NO_MORE_ITEMS) break;
            if (instEnumErr == ERROR_MORE_DATA) continue;
            if (instEnumErr != ERROR_SUCCESS) break;

            ++res.usbDevicesFound;
            uint64_t ticks = FileTimeToU64(lastWrite);
            int64_t minsAgo = MinutesSinceFileTime(ticks);
            std::string timeStr = FormatFileTimeLocal(ticks);

            // Показываем только недавние USB (<= 24 ч), чтобы не захламлять отчёт старыми флешками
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
    }
}

int ClassifyDefenderExclusion(
    const std::wstring& category,
    const std::wstring& value,
    const CheatMatchResult& m,
    const std::string& cleaner,
    std::string& outNote
) {
    outNote.clear();
    std::wstring low = ToLower(value);
    for (wchar_t& ch : low) {
        if (ch == L'/') ch = L'\\';
    }

    if (m.HasStrongCheat() || !cleaner.empty()) {
        outNote = "совпадение с читом/утилитой";
        return 2;
    }

    if (category == L"Extensions") {
        std::wstring ext = low;
        while (!ext.empty() && iswspace(ext.front()) != 0) ext.erase(ext.begin());
        while (!ext.empty() && iswspace(ext.back()) != 0) ext.pop_back();
        if (!ext.empty() && ext.front() != L'.') ext.insert(ext.begin(), L'.');

        static const wchar_t* const kDangerousExts[] = {
            L".exe", L".dll", L".sys", L".asi", L".flt", L".pyd", L".scr",
            L".ps1", L".bat", L".cmd", L".vbs", L".hta", L".js", L".mjs",
            L".lua", L".luac", L".ljbc", L".jar", L".ahk", L".au3", L".py"
        };
        for (const wchar_t* d : kDangerousExts) {
            if (ext == d || ext == L".*") {
                outNote = "опасное расширение";
                return 2;
            }
        }
        outNote = "исключение по расширению";
        return 1;
    }

    // Широкое исключение корня диска или маски "*"
    if (low == L"*" || low == L"*\\*" ||
        (low.size() >= 2 && low.size() <= 3 && IsDriveLetterW(low[0]) && low[1] == L':')) {
        outNote = "исключён целый диск/маска";
        return 2;
    }
    if (low.size() == 4 && IsDriveLetterW(low[0]) && low[1] == L':' && low[2] == L'\\' && low[3] == L'*') {
        outNote = "исключён целый диск/маска";
        return 2;
    }

    if (!m.strongKeywords.empty() || !m.shortNames.empty() || !m.genericKeywords.empty()) {
        outNote = "подозрительное имя";
        return 1;
    }

    static const wchar_t* const kSuspiciousLocations[] = {
        L"\\temp\\", L"\\tmp\\", L"%temp%", L"%tmp%",
        L"\\downloads\\", L"\\desktop\\", L"\\users\\public",
        L"%public%", L"\\programdata\\", L"%programdata%",
        L"\\appdata\\", L"%appdata%", L"%localappdata%",
        L"\\$recycle.bin", L"\\steamapps\\", L"\\garrysmod\\"
    };
    for (const wchar_t* loc : kSuspiciousLocations) {
        if (low.find(loc) != std::wstring::npos) {
            outNote = "временная/пользовательская папка";
            return 1;
        }
    }
    // Также проверяем завершающийся \temp, \downloads, \desktop без финального слеша
    for (const wchar_t* tail : { L"\\temp", L"\\tmp", L"\\downloads", L"\\desktop", L"\\public", L"\\programdata" }) {
        size_t tlen = wcslen(tail);
        if (low.size() >= tlen && low.compare(low.size() - tlen, tlen, tail) == 0) {
            outNote = "временная/пользовательская папка";
            return 1;
        }
    }

    if (category == L"Processes" || category == L"IpAddresses") {
        // Известные инструменты разработки -> Info
        static const wchar_t* const kBenignDevProc[] = {
            L"devenv.exe", L"msbuild.exe", L"cl.exe", L"link.exe", L"cmake.exe",
            L"ninja.exe", L"cargo.exe", L"rustc.exe", L"go.exe", L"node.exe",
            L"java.exe", L"javac.exe", L"gradle", L"dotnet.exe", L"code.exe",
            L"rider64.exe", L"clion64.exe", L"idea64.exe", L"pycharm64.exe",
            L"git.exe", L"docker"
        };
        for (const wchar_t* bp : kBenignDevProc) {
            if (low.find(bp) != std::wstring::npos) {
                outNote = "инструмент разработки";
                return 0;
            }
        }
        outNote = (category == L"Processes") ? "исключённый процесс" : "исключённый IP-адрес";
        return 1;
    }

    // Путь не попал под опасные/временные/чит-паттерны — помечаем Info (0)
    outNote = "не совпадает с опасными/временными путями";
    return 0;
}

void CheckDefenderExclusions(TamperScanResult& res) {
    struct ExRoot {
        const wchar_t* baseKey;
        const char* scopeLabel;
    };
    const ExRoot roots[] = {
        { L"SOFTWARE\\Microsoft\\Windows Defender\\Exclusions",          "" },
        { L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions", " (GPO)" }
    };
    const wchar_t* categories[] = {
        L"Paths",
        L"Extensions",
        L"Processes",
        L"IpAddresses",
        L"TemporaryPaths"
    };

    bool deniedAny = false;
    std::unordered_set<std::wstring> seen;

    for (const auto& root : roots) {
        for (const wchar_t* cat : categories) {
            std::wstring fullSubKey = std::wstring(root.baseKey) + L"\\" + cat;
            ScopedRegKey key;
            LONG err = RegOpenKeyExW(HKEY_LOCAL_MACHINE, fullSubKey.c_str(),
                                     0, KEY_READ | KEY_WOW64_64KEY, key.Put());
            if (err != ERROR_SUCCESS) {
                if (err == ERROR_ACCESS_DENIED) deniedAny = true;
                continue;
            }

            for (DWORD i = 0;; ++i) {
                wchar_t valName[2048] = {};
                DWORD valNameLen = static_cast<DWORD>(std::size(valName));
                LONG r = RegEnumValueW(key.Get(), i, valName, &valNameLen, nullptr, nullptr, nullptr, nullptr);
                if (r == ERROR_NO_MORE_ITEMS) break;
                if (r == ERROR_MORE_DATA) continue;
                if (r != ERROR_SUCCESS) continue;

                std::wstring exVal(valName, valNameLen);
                if (exVal.empty()) continue;

                std::wstring dedupKey = ToLower(std::wstring(cat) + L"|" + exVal);
                if (!seen.insert(dedupKey).second) continue;

                ++res.defenderExclusionsFound;

                CheatMatchResult m = MatchCheatIndicators(exVal);
                std::string cleaner = MatchCleanerOrSpoofer(exVal);
                std::string note;
                int risk = ClassifyDefenderExclusion(cat, exVal, m, cleaner, note);

                TamperFinding tf;
                tf.sourceLabel = L"Defender";
                if (wcscmp(cat, L"Paths") == 0 || wcscmp(cat, L"TemporaryPaths") == 0) {
                    tf.itemName = fs::path(exVal).filename().wstring();
                    if (tf.itemName.empty()) tf.itemName = exVal;
                } else {
                    tf.itemName = std::wstring(cat) + L": " + exVal;
                }
                tf.path = exVal;
                tf.riskLevel = risk;

                std::ostringstream reason;
                reason << "Исключение Defender [" << WideToUtf8(cat) << "]" << root.scopeLabel;
                if (!note.empty()) reason << " · " << note;
                if (!cleaner.empty()) reason << " · утилита: " << cleaner;
                if (m.HasAny()) reason << " · " << m.FormatSummary();
                tf.reason = reason.str();
                res.findings.push_back(std::move(tf));
            }
        }
    }

    // Проверка отключения защиты в реальном времени (DisableRealtimeMonitoring)
    const ExRoot rtpRoots[] = {
        { L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",          "" },
        { L"SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", " (GPO)" }
    };
    bool reportedRtpDisabled = false;
    for (const auto& rtp : rtpRoots) {
        ScopedRegKey key;
        LONG err = RegOpenKeyExW(HKEY_LOCAL_MACHINE, rtp.baseKey, 0, KEY_READ | KEY_WOW64_64KEY, key.Put());
        if (err != ERROR_SUCCESS) {
            if (err == ERROR_ACCESS_DENIED) deniedAny = true;
            continue;
        }
        DWORD type = 0;
        DWORD disabledVal = 0;
        DWORD valSize = sizeof(disabledVal);
        LONG qr = RegQueryValueExW(key.Get(), L"DisableRealtimeMonitoring", nullptr, &type,
                                   reinterpret_cast<LPBYTE>(&disabledVal), &valSize);
        if (qr == ERROR_SUCCESS && type == REG_DWORD && disabledVal != 0 && !reportedRtpDisabled) {
            reportedRtpDisabled = true;
            TamperFinding tf;
            tf.sourceLabel = L"Defender";
            tf.itemName = L"DisableRealtimeMonitoring";
            tf.path = rtp.baseKey;
            tf.riskLevel = 2;
            tf.reason = std::string("Защита в реальном времени Windows Defender ОТКЛЮЧЕНА") + rtp.scopeLabel;
            res.findings.push_back(std::move(tf));
        } else if (qr == ERROR_ACCESS_DENIED) {
            deniedAny = true;
        }
    }

    if (deniedAny) {
        res.warnings.push_back("Часть разделов Windows Defender требует прав администратора.");
    }
}

enum class VdfTokenType {
    String,
    LBrace,
    RBrace
};

struct VdfToken {
    VdfTokenType type = VdfTokenType::String;
    std::string text;
};

std::vector<VdfToken> TokenizeVdf(const std::string& content) {
    std::vector<VdfToken> tokens;
    size_t i = 0;
    const size_t n = content.size();

    while (i < n) {
        unsigned char ch = static_cast<unsigned char>(content[i]);
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            ++i;
            continue;
        }
        // Комментарий // до конца строки
        if (ch == '/' && i + 1 < n && content[i + 1] == '/') {
            i += 2;
            while (i < n && content[i] != '\n') ++i;
            continue;
        }
        if (ch == '{') {
            tokens.push_back({ VdfTokenType::LBrace, "{" });
            ++i;
            continue;
        }
        if (ch == '}') {
            tokens.push_back({ VdfTokenType::RBrace, "}" });
            ++i;
            continue;
        }
        if (ch == '"') {
            ++i;
            std::string val;
            while (i < n) {
                char c = content[i++];
                if (c == '\\' && i < n) {
                    char esc = content[i++];
                    if (esc == '"' || esc == '\\') val.push_back(esc);
                    else if (esc == 'n') val.push_back('\n');
                    else if (esc == 't') val.push_back('\t');
                    else if (esc == 'r') val.push_back('\r');
                    else {
                        val.push_back('\\');
                        val.push_back(esc);
                    }
                } else if (c == '"') {
                    break;
                } else {
                    val.push_back(c);
                }
            }
            tokens.push_back({ VdfTokenType::String, std::move(val) });
            continue;
        }
        // Незакавыченный токен
        std::string val;
        while (i < n) {
            char c = content[i];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '{' || c == '}' || c == '"') break;
            if (c == '/' && i + 1 < n && content[i + 1] == '/') break;
            val.push_back(c);
            ++i;
        }
        if (!val.empty()) {
            tokens.push_back({ VdfTokenType::String, std::move(val) });
        }
    }
    return tokens;
}

bool IsValidSteamId64(const std::string& sid) {
    if (sid.size() != 17) return false;
    for (unsigned char c : sid) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

} // namespace

bool IsProcessElevated() {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) return false;
    UniqueHandle token(rawToken);
    TOKEN_ELEVATION elev = {};
    DWORD size = 0;
    BOOL ok = GetTokenInformation(token.Get(), TokenElevation, &elev, sizeof(elev), &size);
    return ok && elev.TokenIsElevated != 0;
}

uint64_t GetSystemUptimeSeconds() {
    // Примечание: при включённом Windows Fast Startup GetTickCount64() сохраняется между выключениями,
    // поэтому реальное время загрузки сессии дополнительно проверяется по EventID 6005/12.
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

    uint64_t bootTicks = 0;
    bool bootFromEventLog = TryQueryLatestBootTimeUtc(bootTicks);
    if (!bootFromEventLog) {
        uint64_t nowTicks = GetCurrentUtcFileTimeU64();
        uint64_t upTicks = GetTickCount64() * 10000ULL;
        bootTicks = (nowTicks > upTicks) ? (nowTicks - upTicks) : 0;
    }

    bool bamOpened = false;
    bool bamDenied = false;
    std::unordered_set<std::wstring> seenBamDam;
    ScanBamOrDamRoot(L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings", L"BAM",
                     bootTicks, bootFromEventLog, seenBamDam, res, bamOpened, bamDenied);
    if (!bamOpened) {
        ScanBamOrDamRoot(L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings", L"BAM",
                         bootTicks, bootFromEventLog, seenBamDam, res, bamOpened, bamDenied);
    }

    bool damOpened = false;
    bool damDenied = false;
    ScanBamOrDamRoot(L"SYSTEM\\CurrentControlSet\\Services\\dam\\State\\UserSettings", L"DAM",
                     bootTicks, bootFromEventLog, seenBamDam, res, damOpened, damDenied);
    if (!damOpened) {
        ScanBamOrDamRoot(L"SYSTEM\\CurrentControlSet\\Services\\dam\\UserSettings", L"DAM",
                         bootTicks, bootFromEventLog, seenBamDam, res, damOpened, damDenied);
    }

    if (!bamOpened && bamDenied) {
        res.warnings.push_back("BAM требует прав администратора.");
    }
    if (!damOpened && damDenied) {
        res.warnings.push_back("DAM требует прав администратора.");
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

    fs::path vdfPath = fs::path(NormalizePath(steamPath)) / L"config" / L"loginusers.vdf";
    std::ifstream file(vdfPath, std::ios::binary);
    if (!file.is_open()) return accounts;

    file.seekg(0, std::ios::end);
    std::streamoff fileSize = file.tellg();
    constexpr std::streamoff kMaxVdfSize = 2 * 1024 * 1024;
    if (fileSize <= 0 || fileSize > kMaxVdfSize) return accounts;
    file.seekg(0, std::ios::beg);

    std::string content(static_cast<size_t>(fileSize), '\0');
    if (!file.read(&content[0], fileSize)) return accounts;

    // Убираем UTF-8 BOM при наличии
    if (content.size() >= 3 &&
        static_cast<unsigned char>(content[0]) == 0xEF &&
        static_cast<unsigned char>(content[1]) == 0xBB &&
        static_cast<unsigned char>(content[2]) == 0xBF) {
        content.erase(0, 3);
    }

    const std::vector<VdfToken> tokens = TokenizeVdf(content);
    int depth = 0;
    bool inUsersRoot = false;
    bool inUserBlock = false;
    int userBlockDepth = 0;
    std::string lastKey;
    SteamAccountEntry current;

    for (size_t i = 0; i < tokens.size(); ++i) {
        const auto& tok = tokens[i];
        if (tok.type == VdfTokenType::LBrace) {
            ++depth;
            if (depth == 1 && ToLowerAscii(lastKey) == "users") {
                inUsersRoot = true;
            } else if (inUsersRoot && depth == 2 && IsValidSteamId64(lastKey)) {
                current = SteamAccountEntry{};
                current.steamId64 = lastKey;
                inUserBlock = true;
                userBlockDepth = depth;
            }
            lastKey.clear();
            continue;
        }
        if (tok.type == VdfTokenType::RBrace) {
            if (inUserBlock && depth == userBlockDepth) {
                current.lastLogin = FormatUnixSeconds(current.timestamp);
                accounts.push_back(std::move(current));
                inUserBlock = false;
            }
            if (inUsersRoot && depth == 1) {
                inUsersRoot = false;
            }
            if (depth > 0) --depth;
            lastKey.clear();
            continue;
        }

        // String token
        if (inUserBlock && depth == userBlockDepth &&
            i + 1 < tokens.size() && tokens[i + 1].type == VdfTokenType::String) {
            std::string kl = ToLowerAscii(tok.text);
            const std::string& val = tokens[i + 1].text;
            if (kl == "accountname") {
                current.accountName = val;
            } else if (kl == "personaname") {
                current.personaName = val;
            } else if (kl == "mostrecent") {
                current.mostRecent = (val == "1");
            } else if (kl == "timestamp") {
                errno = 0;
                char* endPtr = nullptr;
                long long ts = std::strtoll(val.c_str(), &endPtr, 10);
                if (errno == 0 && endPtr != nullptr && endPtr != val.c_str() && *endPtr == '\0' && ts > 0) {
                    current.timestamp = static_cast<int64_t>(ts);
                }
            }
            ++i;
            lastKey.clear();
        } else {
            lastKey = tok.text;
        }
    }

    std::sort(accounts.begin(), accounts.end(), [](const SteamAccountEntry& a, const SteamAccountEntry& b) {
        if (a.mostRecent != b.mostRecent) return a.mostRecent > b.mostRecent;
        return a.timestamp > b.timestamp;
    });
    return accounts;
}

} // namespace gmc
