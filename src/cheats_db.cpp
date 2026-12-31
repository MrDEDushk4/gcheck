#include "cheats_db.hpp"

#include <windows.h>
#include <shlobj.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <stack>
#include <unordered_set>

namespace gmc {

namespace {

namespace fs = std::filesystem;

// =========================================================================
// Встроенная база (из предоставленной таблицы проверки на читы)
// =========================================================================

// Специфичные названия читов (высокая точность)
const std::vector<const wchar_t*> kCheatNamesStrong = {
    L"gmod esp",
    L"gmloader",
    L"execcrack",
    L"exechack",
    L"bzhop",
    L"memoriam",
    L"aoshax",
    L"bigpackets",
    L"ignitecheat",
    L"lua menu",
    L"hehe_crasher",
    L"gmod-sdk",
    L"exloader",
    L"fenixmulti",
    L"dedpacman",
    L"visuals reborn",
    L"friendly executor",
    L"propware",
    L"citizenhack",
    L"eohack",
    L"scripthook",
    L"chieftain",
    L"stylhack",
    L"gmod cheat",
    L"aqueline",
    L"mayrrx64",
    L"mayrxx",
    L"metamorphosis",
    L"zepamgmod",
    L"nightware"
};

// Короткие/неоднозначные алиасы читов (строго по границам слова!)
const std::vector<const wchar_t*> kCheatNamesShort = {
    L"exec",
    L"aos",
    L"ignite",
    L"zxc",
    L"reborn",
    L"citizen",
    L"royal",
    L"fatal",
    L"cff"
};

// Выраженные чит-ключевые слова (по границам слова)
const std::vector<const wchar_t*> kKeywordsStrong = {
    L"cheat",
    L"exploit",
    L"hvh",
    L"injector",
    L"inject",
    L"rage",
    L"legit",
    L"h4x",
    L"hax",
    L"urbanichka",
    L"pavetro",
    L"vetrov",
    L"чит",
    L"аим",
    L"вх",
    L"рейдж",
    L"инжект",
    L"инжектор",
    L"есп",
    L"урбаничка",
    L"crasher",
    L"bhop",
    L"бхоп",
    L"крашер",
    // Универсальные термины читов на других языках (C#, Python, C++, Rust, Go, AHK, AutoIt, JS)
    L"aimbot",
    L"triggerbot",
    L"colorbot",
    L"pixelbot",
    L"spinbot",
    L"wallhack",
    L"speedhack",
    L"bunnyhop",
    L"norecoil",
    L"silentaim",
    L"autostrafe",
    L"fakelag",
    L"antiaim",
    L"radarhack",
    L"chams",
    L"aimassist",
    L"softaim",
    L"pymem",
    L"vamemory",
    L"memoryjs",
    L"cheatengine",
    L"аимбот",
    L"триггербот",
    L"валлхак",
    L"спидхак",
    L"банихоп",
    L"норекоил",
    L"антиаим",
    L"колорбот",
    L"пиксельбот",
    L"чамсы",
    L"радархак"
};

// Общие/широкие ключевые слова (по границам слова; сами по себе не дают HIGH)
const std::vector<const wchar_t*> kKeywordsGeneric = {
    L"loader",
    L"gmod",
    L"garry",
    L"hack",
    L"aim",
    L"wall",
    L"hook",
    L"lua",
    L"multi",
    L"script",
    L"esp",
    L"soft",
    L"urba",
    L"launcher",
    L"pavel",
    L"гмод",
    L"wh",
    L"луа",
    L"урба",
    L"mod",
    L"мод",
    L"скрипт",
    L"sdk",
    L"database"
};

struct DomainEntry {
    const char* domain;
    bool isGeneralSite;
};

// Домены (дубликаты blast.hk и extremecheats.me объединены)
const std::vector<DomainEntry> kCheatDomains = {
    { "yougame.biz",      false },
    { "ignitecheat.xyz",  false },
    { "brokencore.club",  false },
    { "exechack.cc",      false },
    { "playground.ru",    true  }, // Общий игровой портал, не только читы
    { "blast.hk",         false },
    { "unknowncheats.me", false },
    { "exloader.net",     false },
    { "hackyshack.net",   false },
    { "extremecheats.me", false },
    { "ezcheats.ru",      false },
    { "chieftain.cc",     false }
};

bool IsWordChar(wchar_t ch) {
    if ((ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z')) {
        return true;
    }
    // Кириллица (А-Я, а-я, Ё, ё)
    if ((ch >= 0x0400 && ch <= 0x04FF)) {
        return true;
    }
    return false;
}

bool ContainsWordBoundary(const std::wstring& lowerText, const wchar_t* term) {
    const size_t termLen = wcslen(term);
    if (termLen == 0 || termLen > lowerText.size()) {
        return false;
    }
    size_t pos = 0;
    while ((pos = lowerText.find(term, pos)) != std::wstring::npos) {
        const bool leftOk = (pos == 0) || !IsWordChar(lowerText[pos - 1]);
        const size_t endPos = pos + termLen;
        const bool rightOk = (endPos >= lowerText.size()) || !IsWordChar(lowerText[endPos]);
        if (leftOk && rightOk) {
            return true;
        }
        pos += 1;
    }
    return false;
}

std::wstring QueryProcessImagePath(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return {};
    }
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD size = static_cast<DWORD>(std::size(buf));
    std::wstring path;
    if (QueryFullProcessImageNameW(process, 0, buf, &size)) {
        path = NormalizePath(std::wstring(buf, size));
    }
    CloseHandle(process);
    return path;
}

std::wstring GetWindowsDirLower() {
    wchar_t buf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(buf, MAX_PATH);
    return ToLower(NormalizePath(len > 0 ? buf : L"C:\\Windows"));
}

std::wstring GetKnownFolderDir(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    std::wstring out;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, nullptr, &raw)) && raw) {
        out = NormalizePath(raw);
        CoTaskMemFree(raw);
    }
    return out;
}

std::wstring GetTempDirNormalized() {
    wchar_t buf[MAX_PATH * 2] = {};
    DWORD len = GetTempPathW(static_cast<DWORD>(std::size(buf)), buf);
    if (len == 0) {
        return {};
    }
    return NormalizePath(buf);
}

std::wstring GetEnvDir(const wchar_t* name) {
    wchar_t buf[MAX_PATH * 2] = {};
    DWORD len = GetEnvironmentVariableW(name, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0 || len >= std::size(buf)) {
        return {};
    }
    return NormalizePath(buf);
}

bool IsScriptExtension(const std::wstring& extLower) {
    return extLower == L".lua" || extLower == L".luac" || extLower == L".ljbc" ||
           extLower == L".py" || extLower == L".pyw" || extLower == L".pyc" ||
           extLower == L".ahk" || extLower == L".ah2" ||
           extLower == L".au3" || extLower == L".a3x" ||
           extLower == L".js" || extLower == L".mjs" || extLower == L".cjs" ||
           extLower == L".ts" || extLower == L".jse" ||
           extLower == L".ps1" || extLower == L".psm1" || extLower == L".psd1" ||
           extLower == L".bat" || extLower == L".cmd" ||
           extLower == L".vbs" || extLower == L".vbe" || extLower == L".hta" ||
           extLower == L".cs" || extLower == L".ct";
}

bool IsNativeBinaryExt(const std::wstring& extLower) {
    return extLower == L".dll" || extLower == L".exe" || extLower == L".asi" ||
           extLower == L".flt" || extLower == L".pyd" || extLower == L".sys" ||
           extLower == L".scr" || extLower == L".com";
}

bool IsTargetUserExtension(const std::wstring& extLower, bool& outIsHighValueExt) {
    if (extLower == L".dll" || extLower == L".asi" || extLower == L".flt" ||
        extLower == L".pyd" || extLower == L".sys" ||
        extLower == L".lua" || extLower == L".luac" || extLower == L".ljbc" ||
        extLower == L".ct") {
        outIsHighValueExt = true;
        return true;
    }
    if (extLower == L".exe" || extLower == L".scr" || extLower == L".com" || extLower == L".msi" ||
        extLower == L".jar" || extLower == L".zip" || extLower == L".rar" || extLower == L".7z" ||
        extLower == L".cfg" || IsScriptExtension(extLower)) {
        outIsHighValueExt = false;
        return true;
    }
    return false;
}

bool IsScriptInterpreterProcess(const std::wstring& exeNameLower) {
    if (exeNameLower == L"python.exe" || exeNameLower == L"pythonw.exe" || exeNameLower == L"py.exe" ||
        exeNameLower == L"node.exe" || exeNameLower == L"java.exe" || exeNameLower == L"javaw.exe" ||
        exeNameLower == L"powershell.exe" || exeNameLower == L"pwsh.exe" ||
        exeNameLower == L"wscript.exe" || exeNameLower == L"cscript.exe" ||
        exeNameLower == L"mshta.exe" || exeNameLower == L"dotnet.exe") {
        return true;
    }
    if (exeNameLower.rfind(L"autohotkey", 0) == 0 ||
        exeNameLower.rfind(L"autoit3", 0) == 0 ||
        exeNameLower.rfind(L"cheatengine", 0) == 0) {
        return true;
    }
    return false;
}

std::string ExtractUrlHostLower(const std::string& url) {
    size_t schemePos = url.find("://");
    size_t start = (schemePos != std::string::npos) ? (schemePos + 3) : 0;
    size_t end = url.find_first_of("/:?#", start);
    std::string authority = (end != std::string::npos) ? url.substr(start, end - start) : url.substr(start);
    size_t atPos = authority.rfind('@');
    if (atPos != std::string::npos) {
        authority = authority.substr(atPos + 1);
    }
    size_t portPos = authority.find(':');
    if (portPos != std::string::npos) {
        authority = authority.substr(0, portPos);
    }
    return ToLowerAscii(authority);
}

const DomainEntry* MatchDomainHost(const std::string& url) {
    std::string host = ExtractUrlHostLower(url);
    if (host.empty()) {
        return nullptr;
    }
    for (const auto& entry : kCheatDomains) {
        std::string dom(entry.domain);
        if (host == dom) {
            return &entry;
        }
        if (host.size() > dom.size() + 1) {
            size_t suffixPos = host.size() - dom.size();
            if (host[suffixPos - 1] == '.' && host.compare(suffixPos, dom.size(), dom) == 0) {
                return &entry;
            }
        }
    }
    return nullptr;
}

std::string FormatFileTimeToString(FILETIME ft) {
    FILETIME localFt = {};
    SYSTEMTIME st = {};
    if (!FileTimeToLocalFileTime(&ft, &localFt) || !FileTimeToSystemTime(&localFt, &st)) {
        return {};
    }
    if (st.wYear < 2000 || st.wYear > 2100) {
        return {};
    }
    char buf[32] = {};
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::string FormatChromiumTime(int64_t chromeMicros) {
    if (chromeMicros <= 0) {
        return {};
    }
    // Chromium хранит микросекунды с 1601-01-01 UTC -> FILETIME (100-нс интервалы)
    uint64_t ticks = static_cast<uint64_t>(chromeMicros) * 10ULL;
    FILETIME ft = {};
    ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>((ticks >> 32) & 0xFFFFFFFFULL);
    return FormatFileTimeToString(ft);
}

std::string FormatUnixMicrosTime(int64_t unixMicros) {
    if (unixMicros <= 0) {
        return {};
    }
    constexpr uint64_t kEpochDiffTicks = 116444736000000000ULL;
    uint64_t ticks = kEpochDiffTicks + static_cast<uint64_t>(unixMicros) * 10ULL;
    FILETIME ft = {};
    ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>((ticks >> 32) & 0xFFFFFFFFULL);
    return FormatFileTimeToString(ft);
}

bool CopyFileSharedRead(const std::wstring& srcPath, const std::wstring& dstPath) {
    HANDLE src = CreateFileW(
        srcPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr
    );
    if (src == INVALID_HANDLE_VALUE) {
        return false;
    }

    HANDLE dst = CreateFileW(
        dstPath.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_TEMPORARY,
        nullptr
    );
    if (dst == INVALID_HANDLE_VALUE) {
        CloseHandle(src);
        return false;
    }

    std::vector<unsigned char> buffer(64 * 1024);
    bool ok = true;
    for (;;) {
        DWORD readBytes = 0;
        if (!ReadFile(src, buffer.data(), static_cast<DWORD>(buffer.size()), &readBytes, nullptr)) {
            ok = false;
            break;
        }
        if (readBytes == 0) {
            break;
        }
        DWORD written = 0;
        if (!WriteFile(dst, buffer.data(), readBytes, &written, nullptr) || written != readBytes) {
            ok = false;
            break;
        }
    }

    CloseHandle(dst);
    CloseHandle(src);
    if (!ok) {
        DeleteFileW(dstPath.c_str());
    }
    return ok;
}

// Динамическая обёртка над системной winsqlite3.dll (Windows 10/11)
struct WinSqliteApi {
    using sqlite3 = void;
    using sqlite3_stmt = void;
    using OpenV2Fn = int(__stdcall*)(const char*, sqlite3**, int, const char*);
    using CloseV2Fn = int(__stdcall*)(sqlite3*);
    using PrepareV2Fn = int(__stdcall*)(sqlite3*, const char*, int, sqlite3_stmt**, const char**);
    using StepFn = int(__stdcall*)(sqlite3_stmt*);
    using FinalizeFn = int(__stdcall*)(sqlite3_stmt*);
    using ColTextFn = const unsigned char*(__stdcall*)(sqlite3_stmt*, int);
    using ColInt64Fn = int64_t(__stdcall*)(sqlite3_stmt*, int);

    HMODULE dll = nullptr;
    OpenV2Fn open_v2 = nullptr;
    CloseV2Fn close_v2 = nullptr;
    PrepareV2Fn prepare_v2 = nullptr;
    StepFn step = nullptr;
    FinalizeFn finalize = nullptr;
    ColTextFn column_text = nullptr;
    ColInt64Fn column_int64 = nullptr;
    bool loaded = false;

    static constexpr int kOpenReadOnly = 0x00000001;
    static constexpr int kSqlOk = 0;
    static constexpr int kSqlRow = 100;

    bool Init() {
        dll = LoadLibraryW(L"winsqlite3.dll");
        if (!dll) {
            return false;
        }
        open_v2 = reinterpret_cast<OpenV2Fn>(GetProcAddress(dll, "sqlite3_open_v2"));
        close_v2 = reinterpret_cast<CloseV2Fn>(GetProcAddress(dll, "sqlite3_close_v2"));
        prepare_v2 = reinterpret_cast<PrepareV2Fn>(GetProcAddress(dll, "sqlite3_prepare_v2"));
        step = reinterpret_cast<StepFn>(GetProcAddress(dll, "sqlite3_step"));
        finalize = reinterpret_cast<FinalizeFn>(GetProcAddress(dll, "sqlite3_finalize"));
        column_text = reinterpret_cast<ColTextFn>(GetProcAddress(dll, "sqlite3_column_text"));
        column_int64 = reinterpret_cast<ColInt64Fn>(GetProcAddress(dll, "sqlite3_column_int64"));
        loaded = open_v2 && close_v2 && prepare_v2 && step && finalize && column_text && column_int64;
        if (!loaded) {
            FreeLibrary(dll);
            dll = nullptr;
        }
        return loaded;
    }

    ~WinSqliteApi() {
        if (dll) {
            FreeLibrary(dll);
        }
    }
};

struct AggregatedHit {
    std::wstring browserName;
    std::wstring profileName;
    std::string domain;
    bool isGeneralSite = false;
    int64_t latestRawTime = 0;
    std::string lastVisitStr;
    std::string sampleUrl;
    size_t count = 0;
};

void RecordBrowserUrl(
    std::map<std::string, AggregatedHit>& agg,
    const std::wstring& browserName,
    const std::wstring& profileName,
    const std::string& url,
    int64_t rawTime,
    bool isFirefoxTime
) {
    const DomainEntry* dom = MatchDomainHost(url);
    if (!dom) {
        return;
    }
    std::string key = WideToUtf8(browserName) + "|" + WideToUtf8(profileName) + "|" + dom->domain;
    auto& item = agg[key];
    if (item.count == 0) {
        item.browserName = browserName;
        item.profileName = profileName;
        item.domain = dom->domain;
        item.isGeneralSite = dom->isGeneralSite;
    }
    ++item.count;
    if (rawTime >= item.latestRawTime) {
        item.latestRawTime = rawTime;
        item.sampleUrl = url.size() > 180 ? (url.substr(0, 180) + "...") : url;
        item.lastVisitStr = isFirefoxTime ? FormatUnixMicrosTime(rawTime) : FormatChromiumTime(rawTime);
    }
}

void ScanDbViaRawBytes(
    const std::wstring& tempDbPath,
    const std::wstring& browserName,
    const std::wstring& profileName,
    std::map<std::string, AggregatedHit>& agg
) {
    std::ifstream file(tempDbPath, std::ios::binary);
    if (!file.is_open()) {
        return;
    }
    std::string data;
    std::vector<char> chunk(128 * 1024);
    std::string tail;
    while (file.read(chunk.data(), static_cast<std::streamsize>(chunk.size())) || file.gcount() > 0) {
        size_t n = static_cast<size_t>(file.gcount());
        data = tail;
        data.append(chunk.data(), n);
        std::string lower = ToLowerAscii(data);
        for (const auto& entry : kCheatDomains) {
            std::string dom(entry.domain);
            size_t pos = 0;
            while ((pos = lower.find(dom, pos)) != std::string::npos) {
                bool leftOk = (pos == 0) || !(std::isalnum(static_cast<unsigned char>(lower[pos - 1])) || lower[pos - 1] == '-');
                size_t endPos = pos + dom.size();
                bool rightOk = (endPos >= lower.size()) || !(std::isalnum(static_cast<unsigned char>(lower[endPos])) || lower[endPos] == '-');
                if (leftOk && rightOk) {
                    std::string key = WideToUtf8(browserName) + "|" + WideToUtf8(profileName) + "|" + dom;
                    auto& item = agg[key];
                    if (item.count == 0) {
                        item.browserName = browserName;
                        item.profileName = profileName;
                        item.domain = dom;
                        item.isGeneralSite = entry.isGeneralSite;
                        item.sampleUrl = dom;
                    }
                    ++item.count;
                    break;
                }
                pos += 1;
            }
        }
        tail = data.size() > 64 ? data.substr(data.size() - 64) : data;
    }
}

void ScanSingleHistoryDb(
    WinSqliteApi& sqlite,
    const std::wstring& dbPath,
    const std::wstring& browserName,
    const std::wstring& profileName,
    bool isFirefox,
    size_t tempCounter,
    std::map<std::string, AggregatedHit>& agg,
    std::vector<BrowserDownloadFinding>& outDownloads,
    std::vector<std::string>& warnings
) {
    if (!FileExists(dbPath)) {
        return;
    }

    std::wstring tempDir = GetTempDirNormalized();
    if (tempDir.empty()) {
        return;
    }
    std::wstring tempDb = tempDir + L"\\gmc_tmp_hist_" + std::to_wstring(GetCurrentProcessId()) +
                          L"_" + std::to_wstring(tempCounter) + L".db";
    std::wstring tempWal = tempDb + L"-wal";
    std::wstring tempShm = tempDb + L"-shm";

    struct TempCleanup {
        std::wstring a, b, c;
        ~TempCleanup() {
            if (!a.empty()) DeleteFileW(a.c_str());
            if (!b.empty()) DeleteFileW(b.c_str());
            if (!c.empty()) DeleteFileW(c.c_str());
        }
    } cleanup{ tempDb, tempWal, tempShm };

    if (!CopyFileSharedRead(dbPath, tempDb)) {
        warnings.push_back("Не удалось прочитать историю " + WideToUtf8(browserName) + " (" + WideToUtf8(profileName) + ")");
        return;
    }
    // Если есть свежий WAL-журнал (открытый браузер), копируем и его
    if (FileExists(dbPath + L"-wal")) {
        CopyFileSharedRead(dbPath + L"-wal", tempWal);
    }

    if (!sqlite.loaded) {
        ScanDbViaRawBytes(tempDb, browserName, profileName, agg);
        return;
    }

    WinSqliteApi::sqlite3* db = nullptr;
    std::string tempDbUtf8 = WideToUtf8(tempDb);
    if (sqlite.open_v2(tempDbUtf8.c_str(), &db, WinSqliteApi::kOpenReadOnly, nullptr) != WinSqliteApi::kSqlOk || !db) {
        if (db) sqlite.close_v2(db);
        ScanDbViaRawBytes(tempDb, browserName, profileName, agg);
        return;
    }

    const char* query = isFirefox
        ? "SELECT url, COALESCE(last_visit_date, 0) FROM moz_places"
        : "SELECT url, COALESCE(last_visit_time, 0) FROM urls";

    WinSqliteApi::sqlite3_stmt* stmt = nullptr;
    if (sqlite.prepare_v2(db, query, -1, &stmt, nullptr) == WinSqliteApi::kSqlOk && stmt) {
        while (sqlite.step(stmt) == WinSqliteApi::kSqlRow) {
            const unsigned char* rawUrl = sqlite.column_text(stmt, 0);
            if (!rawUrl) {
                continue;
            }
            int64_t visitTime = sqlite.column_int64(stmt, 1);
            RecordBrowserUrl(agg, browserName, profileName, reinterpret_cast<const char*>(rawUrl), visitTime, isFirefox);
        }
        sqlite.finalize(stmt);
    }

    // Таблица downloads в Chromium (показывает скачанные файлы, даже если их переименовали или удалили)
    if (!isFirefox) {
        // Проверка на очистку истории (если в профиле <= 5 URL)
        WinSqliteApi::sqlite3_stmt* cntStmt = nullptr;
        if (sqlite.prepare_v2(db, "SELECT COUNT(*) FROM urls", -1, &cntStmt, nullptr) == WinSqliteApi::kSqlOk && cntStmt) {
            if (sqlite.step(cntStmt) == WinSqliteApi::kSqlRow) {
                int64_t urlCount = sqlite.column_int64(cntStmt, 0);
                if (urlCount <= 5) {
                    warnings.push_back("Подозрительно мало записей истории в " + WideToUtf8(browserName) +
                                       " / " + WideToUtf8(profileName) + " (" + std::to_string(urlCount) +
                                       ") — возможна очистка перед проверкой.");
                }
            }
            sqlite.finalize(cntStmt);
        }

        const char* dlQuery =
            "SELECT COALESCE(target_path, ''), COALESCE(tab_url, ''), COALESCE(start_time, 0), COALESCE(current_path, '') FROM downloads";
        WinSqliteApi::sqlite3_stmt* dlStmt = nullptr;
        if (sqlite.prepare_v2(db, dlQuery, -1, &dlStmt, nullptr) == WinSqliteApi::kSqlOk && dlStmt) {
            while (sqlite.step(dlStmt) == WinSqliteApi::kSqlRow) {
                const unsigned char* rawTarget = sqlite.column_text(dlStmt, 0);
                const unsigned char* rawTabUrl = sqlite.column_text(dlStmt, 1);
                int64_t startTime = sqlite.column_int64(dlStmt, 2);
                const unsigned char* rawCurrent = sqlite.column_text(dlStmt, 3);

                std::string targetUtf8 = rawTarget ? reinterpret_cast<const char*>(rawTarget) : "";
                if (targetUtf8.empty() && rawCurrent) {
                    targetUtf8 = reinterpret_cast<const char*>(rawCurrent);
                }
                std::string tabUrl = rawTabUrl ? reinterpret_cast<const char*>(rawTabUrl) : "";

                std::wstring targetPath = NormalizePath(Utf8ToWide(targetUtf8));
                std::wstring fileName = !targetPath.empty() ? fs::path(targetPath).filename().wstring() : L"";
                std::wstring stem = !fileName.empty() ? fs::path(fileName).stem().wstring() : L"";
                std::wstring ext = !fileName.empty() ? ToLower(fs::path(fileName).extension().wstring()) : L"";

                const DomainEntry* dom = MatchDomainHost(tabUrl);
                CheatMatchResult m = MatchCheatIndicators(stem);

                bool isSuspExt = (ext == L".dll" || ext == L".exe" || ext == L".asi" || ext == L".flt" ||
                                  ext == L".pyd" || ext == L".sys" || ext == L".scr" || ext == L".msi" ||
                                  ext == L".jar" || ext == L".zip" || ext == L".rar" || ext == L".7z" ||
                                  IsScriptExtension(ext));

                bool interesting = (dom != nullptr) ||
                                   m.HasStrongCheat() ||
                                   !m.strongKeywords.empty() ||
                                   !m.shortNames.empty() ||
                                   m.genericKeywords.size() >= 2;
                if (!interesting) {
                    continue;
                }
                // На общем сайте (playground.ru) пропускаем безобидные картинки/не-архивы без чит-слов
                if (dom && dom->isGeneralSite && !isSuspExt && !m.HasStrongSignal()) {
                    continue;
                }

                bool deleted = !targetPath.empty() && !FileExists(targetPath);
                int risk = 0;
                if (m.HasStrongCheat() || (dom && !dom->isGeneralSite && isSuspExt)) {
                    risk = 2; // HIGH
                } else if ((dom && !dom->isGeneralSite) || !m.strongKeywords.empty() || !m.shortNames.empty()) {
                    risk = (deleted && !m.strongKeywords.empty() && isSuspExt) ? 2 : 1; // WARN/HIGH
                } else {
                    risk = (deleted && isSuspExt && m.genericKeywords.size() >= 2) ? 1 : 0; // INFO/WARN
                }

                BrowserDownloadFinding df;
                df.browserName = browserName;
                df.profileName = profileName;
                df.targetPath = targetPath;
                df.fileName = fileName.empty() ? Utf8ToWide(tabUrl) : fileName;
                df.tabUrl = tabUrl.size() > 180 ? (tabUrl.substr(0, 180) + "...") : tabUrl;
                if (dom) {
                    df.matchedDomain = dom->domain;
                    df.isGeneralSite = dom->isGeneralSite;
                }
                df.startTime = FormatChromiumTime(startTime);
                df.fileDeleted = deleted;
                df.riskLevel = risk;

                std::ostringstream reason;
                reason << "Скачанный файл (" << WideToUtf8(browserName) << ")";
                if (dom) {
                    reason << " с " << dom->domain;
                }
                if (deleted) {
                    reason << " · УДАЛЁН С ДИСКА";
                }
                if (m.HasAny()) {
                    reason << " · " << m.FormatSummary();
                }
                df.reason = reason.str();
                outDownloads.push_back(std::move(df));
            }
            sqlite.finalize(dlStmt);
        }
    }

    // Firefox downloads (moz_annos: downloads/destinationFileURI)
    if (isFirefox) {
        const char* ffDlQuery =
            "SELECT COALESCE(a.content, ''), COALESCE(p.url, ''), COALESCE(a.dateAdded, 0) "
            "FROM moz_annos a "
            "JOIN moz_places p ON a.place_id = p.id "
            "JOIN moz_anno_attributes t ON a.anno_attribute_id = t.id "
            "WHERE t.name = 'downloads/destinationFileURI'";
        WinSqliteApi::sqlite3_stmt* ffStmt = nullptr;
        if (sqlite.prepare_v2(db, ffDlQuery, -1, &ffStmt, nullptr) == WinSqliteApi::kSqlOk && ffStmt) {
            while (sqlite.step(ffStmt) == WinSqliteApi::kSqlRow) {
                const unsigned char* rawUri = sqlite.column_text(ffStmt, 0);
                const unsigned char* rawUrl = sqlite.column_text(ffStmt, 1);
                int64_t dateAdded = sqlite.column_int64(ffStmt, 2);
                std::string uri = rawUri ? reinterpret_cast<const char*>(rawUri) : "";
                std::string tabUrl = rawUrl ? reinterpret_cast<const char*>(rawUrl) : "";
                if (uri.rfind("file:///", 0) == 0) uri = uri.substr(8);
                std::wstring targetPath = NormalizePath(Utf8ToWide(uri));
                std::wstring fileName = fs::path(targetPath).filename().wstring();
                std::wstring stem = fs::path(fileName).stem().wstring();
                const DomainEntry* dom = MatchDomainHost(tabUrl);
                CheatMatchResult m = MatchCheatIndicators(stem);
                if (!dom && !m.HasStrongCheat() && m.strongKeywords.empty() && m.shortNames.empty() && m.genericKeywords.size() < 2) {
                    continue;
                }
                bool deleted = !targetPath.empty() && !FileExists(targetPath);
                BrowserDownloadFinding df;
                df.browserName = browserName;
                df.profileName = profileName;
                df.targetPath = targetPath;
                df.fileName = fileName;
                df.tabUrl = tabUrl.size() > 180 ? (tabUrl.substr(0, 180) + "...") : tabUrl;
                if (dom) {
                    df.matchedDomain = dom->domain;
                    df.isGeneralSite = dom->isGeneralSite;
                }
                df.startTime = FormatUnixMicrosTime(dateAdded);
                df.fileDeleted = deleted;
                df.riskLevel = (m.HasStrongCheat() || (dom && !dom->isGeneralSite)) ? 2 : 1;
                df.reason = "Загрузка (" + WideToUtf8(browserName) + ")" +
                            (dom ? (" с " + std::string(dom->domain)) : "") +
                            (deleted ? " · УДАЛЁН С ДИСКА" : "") +
                            (m.HasAny() ? (" · " + m.FormatSummary()) : "");
                outDownloads.push_back(std::move(df));
            }
            sqlite.finalize(ffStmt);
        }
    }

    sqlite.close_v2(db);
}

} // namespace

std::string CheatMatchResult::FormatSummary() const {
    std::ostringstream oss;
    bool first = true;
    auto appendList = [&](const char* label, const std::vector<std::wstring>& items) {
        if (items.empty()) return;
        if (!first) oss << "; ";
        first = false;
        oss << label << ": ";
        for (size_t i = 0; i < items.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << WideToUtf8(items[i]);
        }
    };
    appendList("чит", strongNames);
    appendList("алиас", shortNames);
    appendList("маркер", strongKeywords);
    appendList("слова", genericKeywords);
    return oss.str();
}

CheatMatchResult MatchCheatIndicators(const std::wstring& text) {
    CheatMatchResult res;
    if (text.empty()) {
        return res;
    }
    std::wstring lower = ToLower(text);

    for (const wchar_t* name : kCheatNamesStrong) {
        if (lower.find(name) != std::wstring::npos) {
            res.strongNames.emplace_back(name);
        }
    }
    for (const wchar_t* alias : kCheatNamesShort) {
        if (ContainsWordBoundary(lower, alias)) {
            res.shortNames.emplace_back(alias);
        }
    }
    for (const wchar_t* kw : kKeywordsStrong) {
        if (ContainsWordBoundary(lower, kw)) {
            res.strongKeywords.emplace_back(kw);
        }
    }
    for (const wchar_t* kw : kKeywordsGeneric) {
        if (ContainsWordBoundary(lower, kw)) {
            res.genericKeywords.emplace_back(kw);
        }
    }
    return res;
}

std::string MatchCleanerOrSpoofer(const std::wstring& text) {
    if (text.empty()) return {};
    static const std::vector<const wchar_t*> kTools = {
        L"ccleaner", L"bleachbit", L"privazer", L"wisediskcleaner", L"wise disk cleaner",
        L"journaltrace", L"emptyrecyclebin", L"fileshredder", L"sdelete", L"eraser",
        L"usbdeview", L"regscanner", L"steam id changer", L"steamid changer",
        L"spoofer", L"volumeid", L"macchanger", L"mac changer",
        L"extreme injector", L"xenos", L"processhacker", L"systeminformer", L"cheatengine",
        L"cheat engine", L"hwid"
    };
    std::wstring lower = ToLower(text);
    for (const wchar_t* t : kTools) {
        if (lower.find(t) != std::wstring::npos) {
            return WideToUtf8(t);
        }
    }
    return {};
}

std::string FindCheatDomainInText(const std::string& textLower) {
    for (const auto& entry : kCheatDomains) {
        if (entry.isGeneralSite) continue; // не шумим по playground.ru в DNS/логах
        std::string dom(entry.domain);
        size_t pos = 0;
        while ((pos = textLower.find(dom, pos)) != std::string::npos) {
            bool leftOk = (pos == 0) || !(std::isalnum(static_cast<unsigned char>(textLower[pos - 1])) || textLower[pos - 1] == '-');
            size_t endPos = pos + dom.size();
            bool rightOk = (endPos >= textLower.size()) || !(std::isalnum(static_cast<unsigned char>(textLower[endPos])) || textLower[endPos] == '-');
            if (leftOk && rightOk) {
                return dom;
            }
            pos += 1;
        }
    }
    return {};
}

std::vector<ProcessCheatFinding> ScanRunningProcessesForCheats(
    uint32_t selfPid,
    const std::vector<uint32_t>& excludePids
) {
    std::vector<ProcessCheatFinding> results;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return results;
    }

    std::unordered_set<uint32_t> skipSet(excludePids.begin(), excludePids.end());
    skipSet.insert(selfPid);

    std::wstring winDirLower = GetWindowsDirLower();

    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
        do {
            if (skipSet.count(entry.th32ProcessID) > 0) {
                continue;
            }

            std::wstring exePath = QueryProcessImagePath(entry.th32ProcessID);
            std::wstring exeName = !exePath.empty() ? fs::path(exePath).filename().wstring() : std::wstring(entry.szExeFile);
            std::wstring exeNameLower = ToLower(exeName);
            std::wstring targetText = !exePath.empty() ? exePath : exeName;

            // Пропускаем собственные системные процессы Windows (кроме точного имени чита или командной строки интерпретатора)
            bool inWindowsDir = !exePath.empty() && StartsWithInsensitive(exePath, winDirLower + L"\\");
            const bool isInterpreter = IsScriptInterpreterProcess(exeNameLower);

            CheatMatchResult m = MatchCheatIndicators(targetText);
            std::string cleanerHit = MatchCleanerOrSpoofer(targetText);
            std::string cmdNote;
            bool matchedViaCmd = false;

            if (isInterpreter) {
                std::wstring cmdLine = ReadRemoteProcessCommandLine(entry.th32ProcessID);
                if (!cmdLine.empty()) {
                    CheatMatchResult cm = MatchCheatIndicators(cmdLine);
                    std::string cc = MatchCleanerOrSpoofer(cmdLine);
                    if (cm.HasStrongSignal() || !cc.empty()) {
                        matchedViaCmd = true;
                        m.strongNames.insert(m.strongNames.end(), cm.strongNames.begin(), cm.strongNames.end());
                        m.shortNames.insert(m.shortNames.end(), cm.shortNames.begin(), cm.shortNames.end());
                        m.strongKeywords.insert(m.strongKeywords.end(), cm.strongKeywords.begin(), cm.strongKeywords.end());
                        m.genericKeywords.insert(m.genericKeywords.end(), cm.genericKeywords.begin(), cm.genericKeywords.end());
                        if (cleanerHit.empty()) cleanerHit = cc;
                        std::string utfCmd = WideToUtf8(cmdLine);
                        cmdNote = utfCmd.size() > 140 ? (utfCmd.substr(0, 140) + "...") : utfCmd;
                    }
                }
            }

            if (!m.HasStrongSignal() && cleanerHit.empty()) {
                continue;
            }
            if (inWindowsDir && !m.HasStrongCheat() && !matchedViaCmd) {
                continue;
            }

            SignatureInfo sig;
            if (!exePath.empty()) {
                sig = VerifyFileSignature(exePath);
            }

            // Для подписанных программ не спамим на короткие алиасы/обычные ключевые слова (кроме интерпретаторов с подозрительным аргументом)
            if (sig.IsValid() && !m.HasStrongCheat() && !matchedViaCmd && cleanerHit.empty()) {
                continue;
            }

            ProcessCheatFinding f;
            f.pid = entry.th32ProcessID;
            f.exeName = exeName;
            f.exePath = exePath;
            f.signature = sig;
            if (!exePath.empty()) {
                f.sha256 = ComputeFileSha256(exePath);
            }

            std::string rtTag;
            if (!exePath.empty() && !sig.IsValid()) {
                NonLuaArtifactInfo rt = InspectNonLuaArtifact(exePath, false);
                rtTag = rt.FormatTags();
                if (rt.hasCheatApiCombo && rt.isHighConfidence) {
                    f.isHigh = true;
                }
            }

            f.matches = std::move(m);
            if (f.matches.HasStrongCheat() || f.isHigh) {
                f.isHigh = true;
                f.reason = matchedViaCmd
                    ? ("Интерпретатор запущен с чит-скриптом/аргументом (" + f.matches.FormatSummary() + ")")
                    : ("Запущенный процесс совпадает с известным читом (" + f.matches.FormatSummary() + ")");
            } else {
                f.isWarn = true;
                if (matchedViaCmd) {
                    f.reason = "Подозрительный запуск через интерпретатор (" + f.matches.FormatSummary() + ")";
                } else if (!cleanerHit.empty()) {
                    f.reason = "Запущена утилита очистки/спуфер/инжектор («" + cleanerHit + "»)";
                } else {
                    f.reason = "Подозрительный процесс (" + f.matches.FormatSummary() + ")";
                }
            }
            if (!rtTag.empty()) f.reason += " · [" + rtTag + "]";
            if (!cmdNote.empty()) f.reason += " · cmd: " + cmdNote;
            results.push_back(std::move(f));
        } while (Process32NextW(snap, &entry));
    }

    CloseHandle(snap);

    std::sort(results.begin(), results.end(), [](const ProcessCheatFinding& a, const ProcessCheatFinding& b) {
        if (a.isHigh != b.isHigh) return a.isHigh > b.isHigh;
        return ToLower(a.exeName) < ToLower(b.exeName);
    });

    return results;
}

std::vector<UserFileFinding> ScanUserFoldersForCheats(const std::wstring& checkerExeDir) {
    std::vector<UserFileFinding> findings;

    struct ScanRoot {
        std::wstring label;
        std::wstring path;
    };

    std::vector<ScanRoot> roots;
    auto addRoot = [&](const std::wstring& label, const std::wstring& p) {
        if (p.empty() || !DirectoryExists(p)) return;
        std::wstring lower = ToLower(p);
        for (const auto& existing : roots) {
            if (ToLower(existing.path) == lower) return;
        }
        roots.push_back({ label, p });
    };

    addRoot(L"Загрузки", GetKnownFolderDir(FOLDERID_Downloads));
    addRoot(L"Рабочий стол", GetKnownFolderDir(FOLDERID_Desktop));
    addRoot(L"Temp", GetTempDirNormalized());

    std::wstring checkerDirLower = ToLower(NormalizePath(checkerExeDir));
    std::error_code ec;
    constexpr int kMaxDepth = 3;
    constexpr size_t kMaxVisitedPerRoot = 15000;

    for (const auto& root : roots) {
        size_t visited = 0;
        size_t deepInspected = 0;
        constexpr size_t kMaxDeepInspectPerRoot = 250;
        fs::recursive_directory_iterator it(
            root.path,
            fs::directory_options::skip_permission_denied,
            ec
        );
        fs::recursive_directory_iterator end;

        while (it != end && visited < kMaxVisitedPerRoot) {
            ++visited;
            const auto& entry = *it;

            std::wstring fullPath = NormalizePath(entry.path().wstring());
            std::wstring name = entry.path().filename().wstring();
            std::wstring nameLower = ToLower(name);

            // Пропускаем папку самого чекера и наши временные копии истории
            if ((!checkerDirLower.empty() && StartsWithInsensitive(fullPath, checkerDirLower + L"\\")) ||
                (!checkerDirLower.empty() && ToLower(fullPath) == checkerDirLower) ||
                nameLower.rfind(L"gmc_tmp_hist_", 0) == 0) {
                if (entry.is_directory(ec)) {
                    it.disable_recursion_pending();
                }
                it.increment(ec);
                continue;
            }

            if (it.depth() >= kMaxDepth) {
                it.disable_recursion_pending();
            }

            if (entry.is_directory(ec)) {
                // Проверяем имя без расширения, чтобы расширение .lua само по себе не срабатывало на слово "lua"
            std::wstring stem = entry.path().stem().wstring();
            CheatMatchResult m = MatchCheatIndicators(stem);
                if (m.HasStrongCheat()) {
                    UserFileFinding f;
                    f.name = name;
                    f.path = fullPath;
                    f.folderLabel = root.label;
                    f.isDirectory = true;
                    f.matches = std::move(m);
                    f.riskLevel = 2; // HIGH
                    f.reason = "Папка совпадает с названием чита (" + f.matches.FormatSummary() + ")";
                    findings.push_back(std::move(f));
                }
                it.increment(ec);
                continue;
            }

            if (!entry.is_regular_file(ec)) {
                it.increment(ec);
                continue;
            }

            std::wstring ext = ToLower(entry.path().extension().wstring());

            // Проверка маскировки: файл .txt/.png/.jpg/.ahk/.py/.js/.lua/.jar/.ct и др., внутри которого PE-заголовок MZ/PE!
            bool isDisguiseExt = (ext == L".txt" || ext == L".png" || ext == L".jpg" || ext == L".jpeg" ||
                                  ext == L".webp" || ext == L".bmp" || ext == L".mp3" || ext == L".wav" ||
                                  ext == L".dat" || ext == L".cfg" || ext == L".log" || ext == L".ini" ||
                                  ext == L".bin" || ext == L".json" || ext == L".xml" ||
                                  ext == L".lua" || ext == L".py" || ext == L".pyw" || ext == L".ahk" ||
                                  ext == L".ah2" || ext == L".au3" || ext == L".js" || ext == L".ts" ||
                                  ext == L".jar" || ext == L".ct");
            if (isDisguiseExt && FileStartsWithPeMagic(fullPath)) {
                UserFileFinding df;
                df.name = name;
                df.path = fullPath;
                df.folderLabel = root.label;
                df.isDirectory = false;
                df.sha256 = ComputeFileSha256(fullPath);
                df.riskLevel = 2; // HIGH
                df.reason = "МАСКИРОВКА: расширение " + WideToUtf8(ext) + ", но внутри исполняемый PE-файл (MZ/PE)!";
                findings.push_back(std::move(df));
                it.increment(ec);
                continue;
            }

            bool isHighValueExt = false;
            if (!IsTargetUserExtension(ext, isHighValueExt)) {
                it.increment(ec);
                continue;
            }

            const bool isNativeBin = IsNativeBinaryExt(ext);
            const bool isScript = IsScriptExtension(ext) && ext != L".lua";

            // Проверяем имя без расширения, чтобы расширение .lua само по себе не срабатывало на слово "lua"
            std::wstring stem = entry.path().stem().wstring();
            CheatMatchResult m = MatchCheatIndicators(stem);
            std::string cleanerHit = MatchCleanerOrSpoofer(stem);

            // Проверка PE VersionInfo (OriginalFilename / PDB) для неподписанных бинарников (ловит переименованные читы!)
            std::string peMetaHint;
            SignatureInfo sig;
            bool sigChecked = false;
            if (!m.HasStrongCheat() && isNativeBin) {
                sig = VerifyFileSignature(fullPath);
                sigChecked = true;
                if (!sig.IsValid()) {
                    PeMetadata meta = ReadPeMetadata(fullPath);
                    std::wstring combined = meta.originalFilename + L" " + meta.internalName + L" " + meta.productName + L" " + meta.pdbPath;
                    CheatMatchResult mm = MatchCheatIndicators(combined);
                    if (mm.HasStrongCheat()) {
                        m.strongNames.insert(m.strongNames.end(), mm.strongNames.begin(), mm.strongNames.end());
                        peMetaHint = " [метаданные PE: " + WideToUtf8(meta.originalFilename.empty() ? meta.pdbPath : meta.originalFilename) + "]";
                    }
                    if (cleanerHit.empty()) {
                        cleanerHit = MatchCleanerOrSpoofer(combined);
                    }
                }
            }

            // Глубокий анализ содержимого для не-Lua читов (C#/.NET, PyInstaller/Nuitka, AHK, AutoIt, Go, Rust, Nim, Node, Java, PowerShell, .ct)
            NonLuaArtifactInfo rtInfo;
            const bool shouldInspectContent = (isNativeBin && (!sigChecked || !sig.IsValid())) || isScript || (ext == L".jar");
            if (shouldInspectContent && (m.HasAny() || !cleanerHit.empty() || deepInspected < kMaxDeepInspectPerRoot)) {
                if (!m.HasAny() && cleanerHit.empty()) ++deepInspected;
                rtInfo = InspectNonLuaArtifact(fullPath, isScript);
            }

            if (!m.HasAny() && cleanerHit.empty() && !rtInfo.hasCheatApiCombo) {
                it.increment(ec);
                continue;
            }

            int risk = -1;
            if (m.HasStrongCheat() || (rtInfo.hasCheatApiCombo && rtInfo.isHighConfidence)) {
                risk = 2; // HIGH
            } else if (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleanerHit.empty() || rtInfo.hasCheatApiCombo) {
                risk = 1; // WARN
            } else if (isHighValueExt || m.genericKeywords.size() >= 2) {
                risk = 0; // INFO
            }

            if (risk < 0) {
                it.increment(ec);
                continue;
            }

            if (!sigChecked && isNativeBin) {
                sig = VerifyFileSignature(fullPath);
            }
            if (sig.IsValid() && risk < 2 && cleanerHit.empty() && !rtInfo.hasCheatApiCombo) {
                it.increment(ec);
                continue;
            }

            UserFileFinding f;
            f.name = name;
            f.path = fullPath;
            f.folderLabel = root.label;
            f.isDirectory = false;
            f.signature = sig;
            if (risk >= 1 || isHighValueExt) {
                f.sha256 = ComputeFileSha256(fullPath);
            }
            f.matches = std::move(m);
            f.riskLevel = risk;
            std::string rtTag = rtInfo.FormatTags();
            std::string tagSuffix = rtTag.empty() ? "" : (" [" + rtTag + "]");
            if (rtInfo.hasCheatApiCombo && !f.matches.HasStrongCheat()) {
                f.reason = "Обнаружены признаки не-Lua чита" + tagSuffix + ": " + rtInfo.traitSummary + peMetaHint;
            } else if (risk == 2) {
                f.reason = "Файл совпадает с известным читом (" + f.matches.FormatSummary() + ")" + tagSuffix + peMetaHint;
            } else if (!cleanerHit.empty()) {
                f.reason = "Утилита очистки/спуфер/инжектор («" + cleanerHit + "») в " + WideToUtf8(root.label) + tagSuffix;
            } else if (risk == 1) {
                f.reason = "Подозрительное имя файла в " + WideToUtf8(root.label) + " (" + f.matches.FormatSummary() + ")" + tagSuffix + peMetaHint;
            } else {
                f.reason = "Совпадение по общим словам (" + f.matches.FormatSummary() + ")" + tagSuffix;
            }
            findings.push_back(std::move(f));

            it.increment(ec);
        }
    }

    std::sort(findings.begin(), findings.end(), [](const UserFileFinding& a, const UserFileFinding& b) {
        if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
        return ToLower(a.path) < ToLower(b.path);
    });

    return findings;
}

namespace {

std::vector<std::wstring> EnumerateLocalDrives() {
    std::vector<std::wstring> drives;
    wchar_t buf[512] = {};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(buf)) - 1, buf);
    if (len == 0) {
        return drives;
    }
    for (const wchar_t* p = buf; *p != L'\0'; p += wcslen(p) + 1) {
        UINT dtype = GetDriveTypeW(p);
        if (dtype == DRIVE_FIXED || dtype == DRIVE_REMOVABLE) {
            drives.emplace_back(p); // например "C:\\", "D:\\"
        }
    }
    return drives;
}

bool ShouldSkipDirectoryOnFullScan(
    const std::wstring& fullPathLower,
    const std::wstring& nameLower,
    const std::wstring& winDirLower,
    const std::wstring& checkerDirLower,
    const std::wstring& gameRootLower
) {
    if (!checkerDirLower.empty() &&
        (fullPathLower == checkerDirLower ||
         fullPathLower.rfind(checkerDirLower + L"\\", 0) == 0)) {
        return true;
    }
    if (!gameRootLower.empty() &&
        (fullPathLower == gameRootLower ||
         fullPathLower.rfind(gameRootLower + L"\\", 0) == 0)) {
        return true;
    }
    if (!winDirLower.empty() &&
        (fullPathLower == winDirLower ||
         fullPathLower.rfind(winDirLower + L"\\", 0) == 0)) {
        return true;
    }

    // Системные и кэш-каталоги, дающие огромный объём шума и тормоза
    static const std::unordered_set<std::wstring> kSkipNames = {
        L"$recycle.bin",
        L"system volume information",
        L"recovery",
        L"perflogs",
        L"windowsapps",
        L"node_modules",
        L".git",
        L"__pycache__",
        L"winsxs",
        L"shadercache",
        L"code cache",
        L"gpucache",
        L"service worker",
        L"package cache",
        L"windows.old"
    };
    if (kSkipNames.find(nameLower) != kSkipNames.end()) {
        return true;
    }

    // Не сканируем огромную папку Steam workshop/downloading и кэш браузеров
    if (fullPathLower.find(L"\\steamapps\\downloading") != std::wstring::npos ||
        fullPathLower.find(L"\\steamapps\\shadercache") != std::wstring::npos ||
        fullPathLower.find(L"\\programdata\\microsoft\\") != std::wstring::npos ||
        fullPathLower.find(L"\\programdata\\package cache") != std::wstring::npos) {
        return true;
    }
    return false;
}

} // namespace

DriveScanResult ScanAllDrivesForCheats(
    const std::wstring& checkerExeDir,
    const std::wstring& gameRoot,
    std::atomic<bool>* cancelFlag,
    const std::function<void(const std::wstring&)>& onProgress
) {
    DriveScanResult res;
    res.drivesScanned = EnumerateLocalDrives();

    const std::wstring winDirLower = GetWindowsDirLower();
    const std::wstring checkerDirLower = ToLower(NormalizePath(checkerExeDir));
    const std::wstring gameRootLower = ToLower(NormalizePath(gameRoot));

    constexpr int kMaxDepth = 7;
    constexpr size_t kMaxEntriesPerDrive = 250000;
    auto lastNotify = std::chrono::steady_clock::now();

    std::error_code ec;

    for (const auto& drive : res.drivesScanned) {
        if (cancelFlag && cancelFlag->load()) {
            res.canceled = true;
            break;
        }

        std::wstring driveLabel = L"Диск " + drive;
        if (driveLabel.size() > 6 && driveLabel.back() == L'\\') {
            driveLabel.pop_back();
        }
        if (onProgress) {
            onProgress(L"Диски · сканирование " + drive + L"...");
        }

        size_t visitedOnDrive = 0;
        bool hitLimit = false;

        struct DirNode {
            std::wstring path;
            int depth;
        };
        std::vector<DirNode> stack;
        stack.push_back({ NormalizePath(drive), 0 });

        while (!stack.empty()) {
            if (cancelFlag && cancelFlag->load()) {
                res.canceled = true;
                break;
            }
            if (visitedOnDrive >= kMaxEntriesPerDrive) {
                hitLimit = true;
                break;
            }

            DirNode cur = std::move(stack.back());
            stack.pop_back();

            std::wstring pattern = cur.path;
            if (!pattern.empty() && pattern.back() != L'\\') pattern.push_back(L'\\');
            pattern.push_back(L'*');

            WIN32_FIND_DATAW fd = {};
            HANDLE hFind = FindFirstFileExW(
                pattern.c_str(),
                FindExInfoBasic,
                &fd,
                FindExSearchNameMatch,
                nullptr,
                FIND_FIRST_EX_LARGE_FETCH
            );
            if (hFind == INVALID_HANDLE_VALUE) {
                continue;
            }

            do {
                if (cancelFlag && cancelFlag->load()) {
                    res.canceled = true;
                    break;
                }
                if (visitedOnDrive >= kMaxEntriesPerDrive) {
                    hitLimit = true;
                    break;
                }

                const wchar_t* cName = fd.cFileName;
                if (cName[0] == L'.' && (cName[1] == L'\0' || (cName[1] == L'.' && cName[2] == L'\0'))) {
                    continue;
                }

                ++visitedOnDrive;
                ++res.entriesVisited;

                if ((visitedOnDrive & 0x7FF) == 0 && onProgress) {
                    auto now = std::chrono::steady_clock::now();
                    if (std::chrono::duration_cast<std::chrono::milliseconds>(now - lastNotify).count() >= 140) {
                        lastNotify = now;
                        onProgress(L"Диски · " + drive + L" · проверено " +
                                   std::to_wstring(res.entriesVisited) +
                                   L" · найдено " + std::to_wstring(res.findings.size()));
                    }
                }

                std::wstring name(cName);
                std::wstring nameLower = ToLower(name);
                if (nameLower.rfind(L"gmc_tmp_hist_", 0) == 0) {
                    continue;
                }

                std::wstring fullPath = cur.path;
                if (!fullPath.empty() && fullPath.back() != L'\\') fullPath.push_back(L'\\');
                fullPath += name;

                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                        continue;
                    }
                    std::wstring fullPathLower = ToLower(fullPath);
                    if (ShouldSkipDirectoryOnFullScan(fullPathLower, nameLower, winDirLower, checkerDirLower, gameRootLower)) {
                        continue;
                    }

                    CheatMatchResult m = MatchCheatIndicators(name);
                    if (m.HasStrongCheat()) {
                        UserFileFinding f;
                        f.name = name;
                        f.path = fullPath;
                        f.folderLabel = driveLabel;
                        f.isDirectory = true;
                        f.matches = std::move(m);
                        f.riskLevel = 2;
                        f.reason = "Папка совпадает с названием чита (" + f.matches.FormatSummary() + ")";
                        res.findings.push_back(std::move(f));
                    }

                    if (cur.depth < kMaxDepth) {
                        stack.push_back({ std::move(fullPath), cur.depth + 1 });
                    }
                    continue;
                }

                size_t dotPos = name.rfind(L'.');
                if (dotPos == std::wstring::npos || dotPos == 0) {
                    continue;
                }
                std::wstring ext = ToLower(name.substr(dotPos));
                bool isHighValueExt = false;
                if (!IsTargetUserExtension(ext, isHighValueExt)) {
                    continue;
                }

                std::wstring stem = name.substr(0, dotPos);
                CheatMatchResult m = MatchCheatIndicators(stem);
                std::string cleanerHit = MatchCleanerOrSpoofer(stem);
                if (!m.HasAny() && cleanerHit.empty()) {
                    continue;
                }

                int risk = -1;
                const bool isBin = IsNativeBinaryExt(ext) || ext == L".jar";
                if (m.HasStrongCheat()) {
                    risk = 2;
                } else if (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleanerHit.empty()) {
                    risk = 1;
                } else if (m.genericKeywords.size() >= 2) {
                    risk = isBin ? 1 : 0;
                }
                if (risk < 0) {
                    continue;
                }

                SignatureInfo sig;
                if (IsNativeBinaryExt(ext)) {
                    sig = VerifyFileSignature(fullPath);
                    if (sig.IsValid() && risk < 2 && cleanerHit.empty()) {
                        continue;
                    }
                }

                // Определение языка / упаковщика только для уже сработавших файлов (без нагрузки на обход дисков)
                std::string tagSuffix;
                std::string apiHint;
                const bool isScr = IsScriptExtension(ext) && ext != L".lua";
                if ((IsNativeBinaryExt(ext) && !sig.IsValid()) || isScr || ext == L".jar") {
                    NonLuaArtifactInfo rt = InspectNonLuaArtifact(fullPath, isScr);
                    std::string rtTag = rt.FormatTags();
                    if (!rtTag.empty()) tagSuffix = " [" + rtTag + "]";
                    if (rt.hasCheatApiCombo) {
                        if (rt.isHighConfidence) risk = 2;
                        apiHint = " · маркеры: " + rt.traitSummary;
                    }
                }

                UserFileFinding f;
                f.name = name;
                f.path = fullPath;
                f.folderLabel = driveLabel;
                f.isDirectory = false;
                f.signature = sig;
                if (risk >= 1 || isHighValueExt) {
                    f.sha256 = ComputeFileSha256(fullPath);
                }
                f.matches = std::move(m);
                f.riskLevel = risk;
                if (risk == 2) {
                    f.reason = "Файл совпадает с известным читом (" + f.matches.FormatSummary() + ")" + tagSuffix + apiHint;
                } else if (!cleanerHit.empty()) {
                    f.reason = "Утилита очистки/спуфер/инжектор («" + cleanerHit + "») на " + WideToUtf8(driveLabel) + tagSuffix + apiHint;
                } else if (risk == 1) {
                    f.reason = "Подозрительный файл на " + WideToUtf8(driveLabel) + " (" + f.matches.FormatSummary() + ")" + tagSuffix + apiHint;
                } else {
                    f.reason = "Совпадение по 2+ словам (" + f.matches.FormatSummary() + ")" + tagSuffix + apiHint;
                }
                res.findings.push_back(std::move(f));
            } while (FindNextFileW(hFind, &fd));

            FindClose(hFind);
        }

        if (hitLimit) {
            res.warnings.push_back("На диске " + WideToUtf8(drive) + " достигнут лимит " +
                                   std::to_string(kMaxEntriesPerDrive) + " элементов (глубина до " +
                                   std::to_string(kMaxDepth) + ").");
        }
        if (res.canceled) {
            break;
        }
    }

    std::sort(res.findings.begin(), res.findings.end(), [](const UserFileFinding& a, const UserFileFinding& b) {
        if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
        return ToLower(a.path) < ToLower(b.path);
    });

    return res;
}

BrowserScanResult ScanBrowserHistoryForCheatDomains() {
    BrowserScanResult res;
    WinSqliteApi sqlite;
    res.usedSqlite = sqlite.Init();

    std::wstring localApp = GetEnvDir(L"LOCALAPPDATA");
    std::wstring roamingApp = GetEnvDir(L"APPDATA");

    std::map<std::string, AggregatedHit> agg;
    size_t tempCounter = 0;
    std::error_code ec;

    auto scanChromiumRoot = [&](const std::wstring& browserName, const std::wstring& userDataDir, bool directProfile) {
        if (userDataDir.empty() || !DirectoryExists(userDataDir)) {
            return;
        }
        if (directProfile) {
            std::wstring db = userDataDir + L"\\History";
            if (FileExists(db)) {
                ++res.profilesScanned;
                ScanSingleHistoryDb(sqlite, db, browserName, L"Default", false, ++tempCounter, agg, res.downloads, res.warnings);
            }
            return;
        }
        for (const auto& entry : fs::directory_iterator(userDataDir, fs::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_directory(ec)) continue;
            std::wstring profile = entry.path().filename().wstring();
            std::wstring pLower = ToLower(profile);
            if (pLower != L"default" && pLower.rfind(L"profile ", 0) != 0 && pLower != L"guest profile") {
                continue;
            }
            std::wstring db = entry.path().wstring() + L"\\History";
            if (FileExists(db)) {
                ++res.profilesScanned;
                ScanSingleHistoryDb(sqlite, db, browserName, profile, false, ++tempCounter, agg, res.downloads, res.warnings);
            }
        }
    };

    auto scanFirefoxRoot = [&](const std::wstring& browserName, const std::wstring& profilesDir) {
        if (profilesDir.empty() || !DirectoryExists(profilesDir)) {
            return;
        }
        for (const auto& entry : fs::directory_iterator(profilesDir, fs::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_directory(ec)) continue;
            std::wstring profile = entry.path().filename().wstring();
            std::wstring db = entry.path().wstring() + L"\\places.sqlite";
            if (FileExists(db)) {
                ++res.profilesScanned;
                ScanSingleHistoryDb(sqlite, db, browserName, profile, true, ++tempCounter, agg, res.downloads, res.warnings);
            }
        }
    };

    if (!localApp.empty()) {
        scanChromiumRoot(L"Chrome", localApp + L"\\Google\\Chrome\\User Data", false);
        scanChromiumRoot(L"Edge", localApp + L"\\Microsoft\\Edge\\User Data", false);
        scanChromiumRoot(L"Brave", localApp + L"\\BraveSoftware\\Brave-Browser\\User Data", false);
        scanChromiumRoot(L"Yandex Browser", localApp + L"\\Yandex\\YandexBrowser\\User Data", false);
        scanChromiumRoot(L"Vivaldi", localApp + L"\\Vivaldi\\User Data", false);
    }
    if (!roamingApp.empty()) {
        scanChromiumRoot(L"Opera", roamingApp + L"\\Opera Software\\Opera Stable", true);
        scanChromiumRoot(L"Opera GX", roamingApp + L"\\Opera Software\\Opera GX Stable", true);
        scanFirefoxRoot(L"Firefox", roamingApp + L"\\Mozilla\\Firefox\\Profiles");
        scanFirefoxRoot(L"LibreWolf", roamingApp + L"\\LibreWolf\\Profiles");
    }

    res.findings.reserve(agg.size());
    for (auto& kv : agg) {
        const auto& a = kv.second;
        BrowserCheatFinding f;
        f.browserName = a.browserName;
        f.profileName = a.profileName;
        f.matchedDomain = a.domain;
        f.isGeneralSite = a.isGeneralSite;
        f.lastVisit = a.lastVisitStr;
        f.sampleUrl = a.sampleUrl;
        f.visitCount = a.count;
        res.findings.push_back(std::move(f));
    }

    std::sort(res.findings.begin(), res.findings.end(), [](const BrowserCheatFinding& a, const BrowserCheatFinding& b) {
        if (a.isGeneralSite != b.isGeneralSite) return !a.isGeneralSite;
        if (a.lastVisit != b.lastVisit) return a.lastVisit > b.lastVisit;
        return a.matchedDomain < b.matchedDomain;
    });

    std::sort(res.downloads.begin(), res.downloads.end(), [](const BrowserDownloadFinding& a, const BrowserDownloadFinding& b) {
        if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
        return a.startTime > b.startTime;
    });

    return res;
}

size_t GetEmbeddedCheatNamesCount() {
    return kCheatNamesStrong.size() + kCheatNamesShort.size();
}

size_t GetEmbeddedDomainsCount() {
    return kCheatDomains.size();
}

size_t GetEmbeddedKeywordsCount() {
    return kKeywordsStrong.size() + kKeywordsGeneric.size();
}

} // namespace gmc
