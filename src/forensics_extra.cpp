#include "forensics_extra.hpp"
#include "cheats_db.hpp"
#include "signature.hpp"
#include "utils.hpp"

#include <windows.h>
#include <winioctl.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>

namespace gmc {

namespace {

namespace fs = std::filesystem;

uint64_t FtToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

int64_t MinsSinceFt(uint64_t ftTicks) {
    FILETIME nowFt = {};
    GetSystemTimeAsFileTime(&nowFt);
    uint64_t now = FtToU64(nowFt);
    if (ftTicks == 0 || ftTicks > now) return -1;
    return static_cast<int64_t>((now - ftTicks) / 600000000ULL);
}

std::wstring GetWinDir() {
    wchar_t buf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(buf, MAX_PATH);
    return NormalizePath(len > 0 ? buf : L"C:\\Windows");
}

std::wstring GetEnvVar(const wchar_t* name) {
    wchar_t buf[MAX_PATH * 2] = {};
    DWORD len = GetEnvironmentVariableW(name, buf, static_cast<DWORD>(std::size(buf)));
    return (len > 0 && len < std::size(buf)) ? NormalizePath(std::wstring(buf, len)) : L"";
}

bool StrongArtifactHit(const CheatMatchResult& m) {
    return m.HasStrongCheat() || !m.strongKeywords.empty() || !m.shortNames.empty() || m.genericKeywords.size() >= 2;
}

// 1. PCA Logs (Windows 11 22H2+): C:\Windows\appcompat\pca\PcaAppLaunchDic.txt, PcaGeneralDb0.txt, PcaGeneralDb1.txt
void ScanPcaLogs(ExtraForensicsResult& res) {
    std::wstring pcaDir = GetWinDir() + L"\\appcompat\\pca";
    if (!DirectoryExists(pcaDir)) return;

    const wchar_t* files[] = { L"PcaAppLaunchDic.txt", L"PcaGeneralDb0.txt", L"PcaGeneralDb1.txt" };
    for (const wchar_t* fname : files) {
        std::wstring fullPath = pcaDir + L"\\" + fname;
        if (!FileExists(fullPath)) continue;

        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        if (GetFileAttributesExW(fullPath.c_str(), GetFileExInfoStandard, &fad)) {
            if (fad.nFileSizeLow == 0 && fad.nFileSizeHigh == 0) {
                std::string ts = FormatFileTimeUtc(FtToU64(fad.ftLastWriteTime));
                bool recent = IsLocalTimestampWithinMinutes(ts, 7 * 24 * 60);
                bool isMainDic = (ToLower(fname) == L"pcaapplaunchdic.txt");
                TamperFinding tf;
                tf.sourceLabel = L"PCA";
                tf.itemName = fname;
                tf.path = fullPath;
                tf.timestamp = ts;
                tf.riskLevel = (isMainDic || recent) ? 1 : 0;
                tf.reason = (isMainDic || recent)
                    ? "Файл PCA-лога пуст (возможна очистка)"
                    : "Файл PCA-лога пуст (старый/не использовался)";
                res.tamperFindings.push_back(std::move(tf));
                continue;
            }
        }

        std::ifstream f(fullPath, std::ios::binary);
        if (!f.is_open()) continue;

        std::string line;
        while (std::getline(f, line)) {
            if (line.empty()) continue;
            // Формат PcaAppLaunchDic.txt: <Path>|<UTC timestamp>
            // Формат PcaGeneralDb*.txt: <UTC timestamp>|<event>|...|<Path>|...
            std::wstring wline = Utf8ToWide(line);
            size_t pipe = line.find('|');
            if (pipe == std::string::npos) continue;

            ++res.pcaEntriesChecked;
            std::wstring pathCandidate;
            std::string tsStr;

            std::string left = line.substr(0, pipe);
            std::string right = line.substr(pipe + 1);
            if (left.size() >= 3 && left[1] == ':') {
                pathCandidate = NormalizePath(Utf8ToWide(left));
                tsStr = right.size() >= 19 ? right.substr(0, 19) : right;
            } else {
                // Ищем поле с путём диска (X:\...) внутри PcaGeneralDb*
                size_t pStart = 0;
                while ((pStart = line.find(":\\", pStart)) != std::string::npos) {
                    if (pStart >= 1) {
                        size_t endPipe = line.find('|', pStart);
                        std::string seg = (endPipe != std::string::npos)
                            ? line.substr(pStart - 1, endPipe - (pStart - 1))
                            : line.substr(pStart - 1);
                        pathCandidate = NormalizePath(Utf8ToWide(seg));
                        break;
                    }
                    pStart += 2;
                }
                tsStr = left.size() >= 19 ? left.substr(0, 19) : left;
            }
            while (!tsStr.empty() && (tsStr.back() == '\r' || tsStr.back() == '\n')) tsStr.pop_back();
            if (pathCandidate.empty()) continue;

            fs::path p(pathCandidate);
            std::wstring stem = p.stem().wstring();
            CheatMatchResult m = MatchCheatIndicators(stem);
            std::string cleaner = MatchCleanerOrSpoofer(stem);
            if (!StrongArtifactHit(m) && cleaner.empty()) continue;

            bool deleted = !FileExists(pathCandidate);
            int risk = m.HasStrongCheat() ? 2 :
                       (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? (deleted ? 2 : 1) :
                       (deleted ? 1 : 0);

            ForensicFinding ff;
            ff.sourceLabel = L"PCA";
            ff.itemName = p.filename().wstring();
            ff.path = pathCandidate;
            ff.timestamp = tsStr;
            ff.riskLevel = risk;
            ff.fileDeleted = deleted;
            std::ostringstream reason;
            reason << "PCA-лог запуска";
            if (!tsStr.empty()) reason << " (" << tsStr << ")";
            if (deleted) reason << " · УДАЛЁН";
            if (!cleaner.empty()) reason << " · утилита: " << cleaner;
            if (m.HasAny()) reason << " · " << m.FormatSummary();
            ff.reason = reason.str();
            res.launchFindings.push_back(std::move(ff));
        }
    }
}

// 2. История PowerShell (PSReadLine)
void ScanPowerShellHistory(ExtraForensicsResult& res) {
    std::wstring appData = GetEnvVar(L"APPDATA");
    if (appData.empty()) return;
    std::wstring histPath = appData + L"\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
    if (!FileExists(histPath)) return;

    std::ifstream file(histPath);
    if (!file.is_open()) return;

    static const std::vector<std::string> kSuspPs = {
        "wevtutil cl", "clear-eventlog", "usn deletejournal", "clear-recyclebin",
        "disable-realtimemonitoring", "disablerealtimemonitoring", "add-mppreference",
        "set-mppreference", "exclusionpath", "sysmain", "pcasvc", "eventlog",
        "invoke-webrequest", "iwr ", "irm ", "iex ", "curl ", "wget ",
        "downloadfile", "downloadstring", "prefetch"
    };

    std::string line;
    size_t lineNo = 0;
    size_t reported = 0;
    while (std::getline(file, line) && reported < 25) {
        ++lineNo;
        if (line.empty()) continue;
        ++res.psLinesChecked;

        std::string lower = ToLowerAscii(line);
        std::wstring wline = Utf8ToWide(line);
        std::string matched;
        int risk = 0;

        CheatMatchResult m = MatchCheatIndicators(wline);
        std::string dom = FindCheatDomainInText(lower);
        std::string cleaner = MatchCleanerOrSpoofer(wline);

        if (m.HasStrongCheat() || !dom.empty()) {
            risk = 2;
            matched = !dom.empty() ? ("домен: " + dom) : m.FormatSummary();
        } else if (!cleaner.empty()) {
            risk = 1;
            matched = "утилита: " + cleaner;
        } else {
            for (const auto& kw : kSuspPs) {
                if (lower.find(kw) != std::string::npos) {
                    risk = (kw.find("wevtutil") != std::string::npos ||
                            kw.find("usn deletejournal") != std::string::npos ||
                            kw.find("exclusionpath") != std::string::npos ||
                            kw.find("disablerealtimemonitoring") != std::string::npos ||
                            kw.find("clear-recyclebin") != std::string::npos ||
                            kw.find("prefetch") != std::string::npos) ? 2 : 1;
                    matched = kw;
                    break;
                }
            }
        }

        if (!matched.empty()) {
            ++reported;
            ForensicFinding ff;
            ff.sourceLabel = L"PowerShell";
            ff.itemName = L"PSReadLine:" + std::to_wstring(lineNo);
            ff.path = histPath;
            ff.riskLevel = risk;
            ff.reason = "Команда (" + matched + "): " + (line.size() > 140 ? line.substr(0, 140) : line);
            res.launchFindings.push_back(std::move(ff));
        }
    }
}

// 3. RunMRU (Win+R) и TypedPaths (адресная строка Проводника)
void ScanRunMruAndTypedPaths(ExtraForensicsResult& res) {
    auto scanKey = [&](const wchar_t* subKey, const wchar_t* label) {
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, subKey, 0, KEY_READ, &key) != ERROR_SUCCESS) return;
        for (DWORD i = 0;; ++i) {
            wchar_t valName[128] = {};
            DWORD vnLen = static_cast<DWORD>(std::size(valName));
            DWORD type = 0;
            wchar_t valData[1024] = {};
            DWORD vdBytes = sizeof(valData) - sizeof(wchar_t);
            LONG r = RegEnumValueW(key, i, valName, &vnLen, nullptr, &type,
                                   reinterpret_cast<BYTE*>(valData), &vdBytes);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r != ERROR_SUCCESS || type != REG_SZ) continue;
            if (ToLower(std::wstring(valName, vnLen)) == L"mrulist") continue;

            std::wstring text(valData, vdBytes / sizeof(wchar_t));
            while (!text.empty() && text.back() == L'\0') text.pop_back();
            if (text.empty()) continue;
            ++res.runMruChecked;

            std::wstring lower = ToLower(text);
            CheatMatchResult m = MatchCheatIndicators(text);
            std::string cleaner = MatchCleanerOrSpoofer(text);
            std::string dom = FindCheatDomainInText(ToLowerAscii(WideToUtf8(text)));
            bool isSuspCmd = (lower.find(L"prefetch") != std::wstring::npos ||
                              lower.find(L"wevtutil") != std::wstring::npos ||
                              lower.find(L"fsutil") != std::wstring::npos ||
                              lower.find(L"appwiz") != std::wstring::npos ||
                              lower.find(L"eventvwr") != std::wstring::npos);

            if (!StrongArtifactHit(m) && cleaner.empty() && dom.empty() && !isSuspCmd) continue;

            int risk = (m.HasStrongCheat() || !dom.empty()) ? 2 : 1;
            ForensicFinding ff;
            ff.sourceLabel = label;
            ff.itemName = text.size() > 64 ? text.substr(0, 64) : text;
            ff.path = text;
            ff.riskLevel = risk;
            std::ostringstream reason;
            reason << "Вводилось в " << WideToUtf8(label);
            if (!dom.empty()) reason << " · домен: " << dom;
            if (!cleaner.empty()) reason << " · утилита: " << cleaner;
            if (m.HasAny()) reason << " · " << m.FormatSummary();
            ff.reason = reason.str();
            res.launchFindings.push_back(std::move(ff));
        }
        RegCloseKey(key);
    };

    scanKey(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", L"RunMRU");
    scanKey(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", L"TypedPaths");
}

// 4. JumpLists (AutomaticDestinations / CustomDestinations) — поиск сильных названий читов, доменов и утилит
void ScanJumpLists(ExtraForensicsResult& res) {
    std::wstring appData = GetEnvVar(L"APPDATA");
    if (appData.empty()) return;

    static const std::vector<std::string> kStrongAscii = {
        "exechack", "ignitecheat", "gmloader", "exloader", "aoshax",
        "memoriam", "chieftain", "fenixmulti", "propware", "citizenhack",
        "zepamgmod", "nightware", "metamorphosis", "hehe_crasher",
        "execcrack", "steam id changer", "journaltrace", "ccleaner",
        "bleachbit", "extreme injector", "yougame.biz", "brokencore.club",
        "unknowncheats.me", "exechack.cc", "exloader.net"
    };

    const wchar_t* dirs[] = {
        L"\\Microsoft\\Windows\\Recent\\AutomaticDestinations",
        L"\\Microsoft\\Windows\\Recent\\CustomDestinations"
    };
    std::error_code ec;
    size_t reported = 0;

    for (const wchar_t* rel : dirs) {
        std::wstring dir = appData + rel;
        if (!DirectoryExists(dir)) continue;

        for (const auto& entry : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
            if (reported >= 20) break;
            if (!entry.is_regular_file(ec)) {
                ec.clear();
                continue;
            }
            ++res.jumpListsChecked;

            std::ifstream f(entry.path(), std::ios::binary);
            if (!f.is_open()) continue;
            f.seekg(0, std::ios::end);
            std::streamoff sz = f.tellg();
            if (sz <= 0 || sz > 4 * 1024 * 1024) continue;
            f.seekg(0, std::ios::beg);
            std::vector<unsigned char> buf(static_cast<size_t>(sz));
            if (!f.read(reinterpret_cast<char*>(buf.data()), sz)) continue;

            // Собираем как ASCII-строку, так и упрощённый UTF-16LE (каждый второй нулевой байт)
            std::string asciiLow, utf16Low;
            asciiLow.reserve(buf.size());
            utf16Low.reserve(buf.size() / 2);
            for (size_t i = 0; i < buf.size(); ++i) {
                unsigned char c = buf[i];
                if (c >= 32 && c < 127) {
                    asciiLow.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c));
                }
                if (i + 1 < buf.size() && buf[i + 1] == 0 && c >= 32 && c < 127) {
                    utf16Low.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c));
                    ++i;
                }
            }

            for (const auto& needle : kStrongAscii) {
                if (asciiLow.find(needle) != std::string::npos || utf16Low.find(needle) != std::string::npos) {
                    ++reported;
                    WIN32_FILE_ATTRIBUTE_DATA fad = {};
                    std::string ts;
                    if (GetFileAttributesExW(entry.path().c_str(), GetFileExInfoStandard, &fad)) {
                        ts = FormatFileTimeUtc(FtToU64(fad.ftLastWriteTime));
                    }
                    ForensicFinding ff;
                    ff.sourceLabel = L"JumpList";
                    ff.itemName = Utf8ToWide(needle);
                    ff.path = NormalizePath(entry.path().wstring());
                    ff.timestamp = ts;
                    ff.riskLevel = (needle == "ccleaner" || needle == "bleachbit" || needle == "journaltrace") ? 1 : 2;
                    ff.reason = "В JumpList найден след «" + needle + "»";
                    res.launchFindings.push_back(std::move(ff));
                    break;
                }
            }
        }
    }
}

// 5. DNS-кэш Windows (динамическая загрузка dnsapi.dll)
void ScanDnsCache(ExtraForensicsResult& res) {
    struct DNS_CACHE_ENTRY_LOCAL {
        DNS_CACHE_ENTRY_LOCAL* pNext;
        PWSTR pszName;
        WORD wType;
        WORD wDataLength;
        DWORD dwFlags;
    };

    HMODULE dns = LoadLibraryW(L"dnsapi.dll");
    if (!dns) return;
    using DnsGetCacheFn = BOOL(WINAPI*)(DNS_CACHE_ENTRY_LOCAL**);
    using DnsFreeFn = void(WINAPI*)(PVOID, int);
    auto pGet = reinterpret_cast<DnsGetCacheFn>(GetProcAddress(dns, "DnsGetCacheDataTable"));
    auto pFree = reinterpret_cast<DnsFreeFn>(GetProcAddress(dns, "DnsFree"));

    if (!pGet || !pFree) {
        FreeLibrary(dns);
        return;
    }

    DNS_CACHE_ENTRY_LOCAL* head = nullptr;
    if (pGet(&head) && head) {
        std::unordered_set<std::string> seen;
        for (auto* cur = head; cur != nullptr; ) {
            auto* next = cur->pNext;
            if (cur->pszName) {
                ++res.dnsEntriesChecked;
                std::string host = ToLowerAscii(WideToUtf8(cur->pszName));
                std::string dom = FindCheatDomainInText(host);
                if (!dom.empty() && seen.insert(host).second) {
                    ForensicFinding ff;
                    ff.sourceLabel = L"DNS";
                    ff.itemName = cur->pszName;
                    ff.path = cur->pszName;
                    ff.riskLevel = 2;
                    ff.reason = "В DNS-кэше Windows найден домен читов (" + dom + ")";
                    res.launchFindings.push_back(std::move(ff));
                }
                pFree(cur->pszName, 0); // DnsFreeFlat = 0
            }
            pFree(cur, 0);
            cur = next;
        }
    }
    FreeLibrary(dns);
}

// 6. NTFS USN Journal (read-only проверка удалений/переименований и сброса журнала)
void ScanUsnJournal(ExtraForensicsResult& res) {
    wchar_t drivesBuf[512] = {};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drivesBuf)) - 1, drivesBuf);
    if (len == 0) return;

    bool deniedAny = false;
    for (const wchar_t* d = drivesBuf; *d != L'\0'; d += wcslen(d) + 1) {
        if (GetDriveTypeW(d) != DRIVE_FIXED) continue;
        std::wstring volPath = L"\\\\.\\" + std::wstring(1, d[0]) + L":";
        HANDLE hVol = CreateFileW(volPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  nullptr, OPEN_EXISTING, 0, nullptr);
        if (hVol == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_ACCESS_DENIED) deniedAny = true;
            continue;
        }

        USN_JOURNAL_DATA_V0 jd = {};
        DWORD bytesRet = 0;
        if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &bytesRet, nullptr)) {
            DWORD err = GetLastError();
            if (err == ERROR_JOURNAL_NOT_ACTIVE || err == ERROR_JOURNAL_DELETE_IN_PROGRESS) {
                TamperFinding tf;
                tf.sourceLabel = L"USN";
                tf.itemName = d;
                tf.path = volPath;
                tf.riskLevel = 2;
                tf.reason = "USN Journal отключён или удалён на томе " + WideToUtf8(d);
                res.tamperFindings.push_back(std::move(tf));
            }
            CloseHandle(hVol);
            continue;
        }

        // Начинаем читать ближе к концу журнала (последние ~16 МБ) для скорости
        USN approxStart = jd.NextUsn - (16LL * 1024 * 1024);
        if (approxStart < jd.FirstUsn) approxStart = jd.FirstUsn;

        READ_USN_JOURNAL_DATA_V0 rd = {};
        rd.StartUsn = approxStart;
        rd.ReasonMask = USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME |
                        USN_REASON_RENAME_NEW_NAME | USN_REASON_FILE_CREATE;
        rd.ReturnOnlyOnClose = FALSE;
        rd.Timeout = 0;
        rd.BytesToWaitFor = 0;
        rd.UsnJournalID = jd.UsnJournalID;

        std::vector<BYTE> outBuf(256 * 1024);
        size_t recordsOnDrive = 0;
        size_t hitsOnDrive = 0;
        bool checkedFirstTime = false;
        constexpr size_t kMaxRecordsPerDrive = 50000;

        while (recordsOnDrive < kMaxRecordsPerDrive && hitsOnDrive < 25) {
            if (!DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd),
                                 outBuf.data(), static_cast<DWORD>(outBuf.size()), &bytesRet, nullptr) ||
                bytesRet <= sizeof(USN)) {
                break;
            }
            USN nextUsn = *reinterpret_cast<const USN*>(outBuf.data());
            DWORD offset = sizeof(USN);
            while (offset + sizeof(USN_RECORD_V2) <= bytesRet && recordsOnDrive < kMaxRecordsPerDrive) {
                const auto* rec = reinterpret_cast<const USN_RECORD_V2*>(outBuf.data() + offset);
                if (rec->RecordLength == 0 || offset + rec->RecordLength > bytesRet) break;
                offset += rec->RecordLength;

                ++recordsOnDrive;
                ++res.usnRecordsChecked;

                if (!checkedFirstTime) {
                    checkedFirstTime = true;
                    uint64_t ts = static_cast<uint64_t>(rec->TimeStamp.QuadPart);
                    int64_t minsAgo = MinsSinceFt(ts);
                    // Если начало журнала (при его маленьком размере) создано меньше 30 мин назад
                    if (approxStart == jd.FirstUsn && minsAgo >= 0 && minsAgo <= 30 && GetSystemUptimeSeconds() > 1800) {
                        TamperFinding tf;
                        tf.sourceLabel = L"USN";
                        tf.itemName = d;
                        tf.timestamp = FormatFileTimeUtc(ts);
                        tf.riskLevel = 2;
                        tf.reason = "USN Journal очень свежий (" + std::to_string(minsAgo) +
                                    " мин назад при большем аптайме) — возможна очистка журнала!";
                        res.tamperFindings.push_back(std::move(tf));
                    }
                }

                if (rec->FileNameLength == 0) continue;
                std::wstring fname(reinterpret_cast<const wchar_t*>(reinterpret_cast<const BYTE*>(rec) + rec->FileNameOffset),
                                   rec->FileNameLength / sizeof(wchar_t));
                size_t dot = fname.rfind(L'.');
                if (dot == std::wstring::npos) continue;
                std::wstring ext = ToLower(fname.substr(dot));
                if (ext != L".dll" && ext != L".exe" && ext != L".lua" && ext != L".luac" && ext != L".ljbc" &&
                    ext != L".asi" && ext != L".flt" && ext != L".pyd" && ext != L".sys" && ext != L".scr" &&
                    ext != L".ahk" && ext != L".ah2" && ext != L".au3" && ext != L".a3x" &&
                    ext != L".py" && ext != L".pyw" && ext != L".pyc" &&
                    ext != L".js" && ext != L".mjs" && ext != L".ts" && ext != L".ps1" &&
                    ext != L".bat" && ext != L".cmd" && ext != L".vbs" && ext != L".hta" &&
                    ext != L".jar" && ext != L".ct" &&
                    ext != L".zip" && ext != L".rar" && ext != L".7z") {
                    continue;
                }

                std::wstring stem = fname.substr(0, dot);
                CheatMatchResult m = MatchCheatIndicators(stem);
                std::string cleaner = MatchCleanerOrSpoofer(stem);
                if (!StrongArtifactHit(m) && cleaner.empty()) continue;

                ++hitsOnDrive;
                bool isDel = (rec->Reason & USN_REASON_FILE_DELETE) != 0;
                bool isRen = (rec->Reason & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME)) != 0;
                std::string action = isDel ? "УДАЛЁН" : (isRen ? "ПЕРЕИМЕНОВАН" : "СОЗДАН");
                std::string ts = FormatFileTimeUtc(static_cast<uint64_t>(rec->TimeStamp.QuadPart));

                int risk = m.HasStrongCheat() ? 2 : (isDel || isRen || !cleaner.empty()) ? 2 : 1;
                ForensicFinding ff;
                ff.sourceLabel = L"USN";
                ff.itemName = fname;
                ff.path = std::wstring(d) + L"...\\" + fname;
                ff.timestamp = ts;
                ff.riskLevel = risk;
                ff.fileDeleted = isDel;
                std::ostringstream reason;
                reason << "USN: " << action;
                if (!ts.empty()) reason << " (" << ts << ")";
                if (!cleaner.empty()) reason << " · утилита: " << cleaner;
                if (m.HasAny()) reason << " · " << m.FormatSummary();
                ff.reason = reason.str();
                res.launchFindings.push_back(std::move(ff));
            }
            if (nextUsn <= rd.StartUsn) break;
            rd.StartUsn = nextUsn;
        }
        CloseHandle(hVol);
    }

    if (deniedAny && res.usnRecordsChecked == 0) {
        res.warnings.push_back("USN Journal требует прав администратора.");
    }
}

// 7. Проверка файла hosts
void CheckHostsFile(ExtraForensicsResult& res) {
    std::wstring hostsPath = GetWinDir() + L"\\System32\\drivers\\etc\\hosts";
    std::ifstream file(hostsPath);
    if (!file.is_open()) return;

    std::string line;
    size_t lineNo = 0;
    while (std::getline(file, line)) {
        ++lineNo;
        size_t hashPos = line.find('#');
        if (hashPos != std::string::npos) line.erase(hashPos);
        std::string lower = ToLowerAscii(line);
        bool hasContent = lower.find_first_not_of(" \t\r\n") != std::string::npos;
        if (!hasContent) continue;

        std::string dom = FindCheatDomainInText(lower);
        bool mentionsGame = (lower.find("steam") != std::string::npos ||
                             lower.find("valve") != std::string::npos ||
                             lower.find("facepunch") != std::string::npos ||
                             lower.find("garrysmod") != std::string::npos);
        if (!dom.empty() || mentionsGame) {
            TamperFinding tf;
            tf.sourceLabel = L"Hosts";
            tf.itemName = L"hosts:" + std::to_wstring(lineNo);
            tf.path = hostsPath;
            tf.riskLevel = !dom.empty() ? 2 : 1;
            tf.reason = "Подозрительная запись в hosts: " + line;
            res.tamperFindings.push_back(std::move(tf));
        }
    }
}

// 8. Проверка ручной смены системного времени (System EventID 1)
void CheckClockChanges(ExtraForensicsResult& res) {
    HMODULE wevt = LoadLibraryW(L"wevtapi.dll");
    if (!wevt) return;
    using EvtH = HANDLE;
    auto pQuery = reinterpret_cast<EvtH(WINAPI*)(EvtH, LPCWSTR, LPCWSTR, DWORD)>(GetProcAddress(wevt, "EvtQuery"));
    auto pNext = reinterpret_cast<BOOL(WINAPI*)(EvtH, DWORD, EvtH*, DWORD, DWORD, PDWORD)>(GetProcAddress(wevt, "EvtNext"));
    auto pRender = reinterpret_cast<BOOL(WINAPI*)(EvtH, EvtH, DWORD, DWORD, PVOID, PDWORD, PDWORD)>(GetProcAddress(wevt, "EvtRender"));
    auto pClose = reinterpret_cast<BOOL(WINAPI*)(EvtH)>(GetProcAddress(wevt, "EvtClose"));
    if (!pQuery || !pNext || !pRender || !pClose) {
        FreeLibrary(wevt);
        return;
    }

    // EventID 1 от Microsoft-Windows-Kernel-General (ChangeReason = 1 = пользователь сменил часы!)
    EvtH hRes = pQuery(nullptr, L"System",
                       L"*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=1]]",
                       0x1 | 0x200);
    if (hRes) {
        EvtH evs[5] = {};
        DWORD got = 0;
        if (pNext(hRes, 5, evs, 1500, 0, &got)) {
            for (DWORD i = 0; i < got; ++i) {
                DWORD used = 0, props = 0;
                pRender(nullptr, evs[i], 1, 0, nullptr, &used, &props);
                if (used > 0 && used < 65536) {
                    std::wstring xml(used / sizeof(wchar_t) + 1, L'\0');
                    if (pRender(nullptr, evs[i], 1, used, &xml[0], &used, &props)) {
                        // Фильтруем только ручную смену времени (<Data Name='ChangeReason'>1</Data>)
                        if (xml.find(L"ChangeReason'>1<") != std::wstring::npos) {
                            std::string timeStr;
                            size_t tPos = xml.find(L"SystemTime='");
                            if (tPos != std::wstring::npos) {
                                tPos += 12;
                                size_t tEnd = xml.find(L'\'', tPos);
                                if (tEnd != std::wstring::npos) {
                                    timeStr = WideToUtf8(xml.substr(tPos, std::min<size_t>(19, tEnd - tPos)));
                                    std::replace(timeStr.begin(), timeStr.end(), 'T', ' ');
                                }
                            }
                            TamperFinding tf;
                            tf.sourceLabel = L"Часы";
                            tf.itemName = L"EventID 1";
                            tf.timestamp = timeStr;
                            tf.riskLevel = 1;
                            tf.reason = "Обнаружена ручная смена системного времени (" + timeStr + " UTC)";
                            res.tamperFindings.push_back(std::move(tf));
                        }
                    }
                }
                pClose(evs[i]);
            }
        }
        pClose(hRes);
    }
    FreeLibrary(wevt);
}

// 9. Свежие неподписанные .dll/.exe за последние 24 часа в типичных местах инжекта
void ScanFreshUnsignedBinaries(ExtraForensicsResult& res) {
    std::wstring localApp = GetEnvVar(L"LOCALAPPDATA");
    const std::vector<std::wstring> roots = {
        L"C:\\ProgramData",
        L"C:\\Users\\Public",
        localApp.empty() ? L"" : (localApp + L"\\Temp"),
        localApp.empty() ? L"" : (localApp + L"\\Programs")
    };

    std::error_code ec;
    for (const auto& root : roots) {
        if (root.empty() || !DirectoryExists(root)) continue;
        size_t visited = 0;
        fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
        fs::recursive_directory_iterator end;
        while (it != end && visited < 4000) {
            ++visited;
            const auto& entry = *it;
            if (it.depth() >= 2) it.disable_recursion_pending();
            if (!entry.is_regular_file(ec)) {
                ec.clear();
                it.increment(ec);
                ec.clear();
                continue;
            }
            std::wstring ext = ToLower(entry.path().extension().wstring());
            const bool isBinExt = (ext == L".dll" || ext == L".exe" || ext == L".asi" || ext == L".flt" ||
                                   ext == L".pyd" || ext == L".sys" || ext == L".scr" || ext == L".jar");
            const bool isScrExt = (ext == L".ahk" || ext == L".ah2" || ext == L".au3" || ext == L".py" ||
                                   ext == L".pyw" || ext == L".js" || ext == L".ps1" || ext == L".ct");
            if (!isBinExt && !isScrExt) {
                it.increment(ec);
                ec.clear();
                continue;
            }
            WIN32_FILE_ATTRIBUTE_DATA fad = {};
            if (!GetFileAttributesExW(entry.path().c_str(), GetFileExInfoStandard, &fad)) {
                it.increment(ec);
                ec.clear();
                continue;
            }
            uint64_t wt = FtToU64(fad.ftLastWriteTime);
            int64_t mins = MinsSinceFt(wt);
            if (mins < 0 || mins > 1440) { // старше 24 ч пропускаем
                it.increment(ec);
                ec.clear();
                continue;
            }
            ++res.freshFilesChecked;
            std::wstring fullPath = NormalizePath(entry.path().wstring());
            if (isBinExt && ext != L".jar") {
                SignatureInfo sig = VerifyFileSignature(fullPath);
                if (sig.IsValid()) {
                    it.increment(ec);
                    ec.clear();
                    continue;
                }
            }
            std::wstring name = entry.path().filename().wstring();
            CheatMatchResult m = MatchCheatIndicators(entry.path().stem().wstring());
            NonLuaArtifactInfo rt = InspectNonLuaArtifact(fullPath, isScrExt);
            // Для свежих скриптов без чит-совпадений не шумим на случайные файлы в Temp
            if (isScrExt && !m.HasAny() && !rt.hasCheatApiCombo) {
                it.increment(ec);
                ec.clear();
                continue;
            }
            int risk = (m.HasStrongCheat() || rt.isHighConfidence) ? 2 :
                       (rt.hasCheatApiCombo || mins <= 30) ? 1 : 0;

            ForensicFinding ff;
            ff.sourceLabel = L"Свежий";
            ff.itemName = name;
            ff.path = fullPath;
            ff.timestamp = FormatFileTimeUtc(wt);
            ff.riskLevel = risk;
            std::ostringstream reason;
            reason << "Свежий неподписанный файл (" << mins << " мин назад)";
            std::string tags = rt.FormatTags();
            if (!tags.empty()) reason << " · [" << tags << "]";
            if (rt.hasCheatApiCombo) reason << " · маркеры: " << rt.traitSummary;
            if (m.HasAny()) reason << " · " << m.FormatSummary();
            ff.reason = reason.str();
            res.launchFindings.push_back(std::move(ff));

            it.increment(ec);
            ec.clear();
        }
        ec.clear();
    }
}

// 10. Проверка наличия / даты изменения Amcache.hve
void CheckAmcacheMeta(ExtraForensicsResult& res) {
    std::wstring path = GetWinDir() + L"\\AppCompat\\Programs\\Amcache.hve";
    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) {
        return;
    }
    int64_t mins = MinsSinceFt(FtToU64(fad.ftLastWriteTime));
    if (mins >= 0 && mins <= 30) {
        ForensicFinding ff;
        ff.sourceLabel = L"Amcache";
        ff.itemName = L"Amcache.hve";
        ff.path = path;
        ff.timestamp = FormatFileTimeUtc(FtToU64(fad.ftLastWriteTime));
        ff.riskLevel = 0;
        ff.reason = "Amcache.hve обновлялся " + std::to_string(mins) + " мин назад (выполнялись новые программы)";
        res.launchFindings.push_back(std::move(ff));
    }
}

} // namespace

ExtraForensicsResult ScanExtendedForensics(bool includeUsn) {
    ExtraForensicsResult res;
    ScanPcaLogs(res);
    ScanPowerShellHistory(res);
    ScanRunMruAndTypedPaths(res);
    ScanJumpLists(res);
    ScanDnsCache(res);
    if (includeUsn) {
        ScanUsnJournal(res);
    }
    CheckHostsFile(res);
    CheckClockChanges(res);
    ScanFreshUnsignedBinaries(res);
    CheckAmcacheMeta(res);
    return res;
}

bool IsLocalTimestampWithinMinutes(const std::string& timestamp, int minutes) {
    // Ожидаем формат "YYYY-MM-DD HH:MM:SS"
    if (timestamp.size() < 16 || timestamp[4] != '-' || timestamp[7] != '-') {
        return false;
    }
    SYSTEMTIME st = {};
    st.wYear = static_cast<WORD>(std::atoi(timestamp.substr(0, 4).c_str()));
    st.wMonth = static_cast<WORD>(std::atoi(timestamp.substr(5, 2).c_str()));
    st.wDay = static_cast<WORD>(std::atoi(timestamp.substr(8, 2).c_str()));
    st.wHour = static_cast<WORD>(std::atoi(timestamp.substr(11, 2).c_str()));
    st.wMinute = static_cast<WORD>(std::atoi(timestamp.substr(14, 2).c_str()));
    if (timestamp.size() >= 19) {
        st.wSecond = static_cast<WORD>(std::atoi(timestamp.substr(17, 2).c_str()));
    }
    if (st.wYear < 2000 || st.wYear > 2100) return false;

    FILETIME localFt = {}, utcFt = {}, nowFt = {};
    if (!SystemTimeToFileTime(&st, &localFt) || !LocalFileTimeToFileTime(&localFt, &utcFt)) {
        return false;
    }
    GetSystemTimeAsFileTime(&nowFt);
    uint64_t ev = FtToU64(utcFt);
    uint64_t now = FtToU64(nowFt);
    if (ev > now) return false;
    uint64_t diffMins = (now - ev) / 600000000ULL;
    return diffMins <= static_cast<uint64_t>(minutes);
}

} // namespace gmc
