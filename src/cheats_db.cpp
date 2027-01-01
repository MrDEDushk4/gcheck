#include "cheats_db.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <deque>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace gmc {

namespace {

namespace fs = std::filesystem;

// =========================================================================
// Встроенная база (из предоставленной таблицы проверки на читы)
// =========================================================================

// Специфичные названия читов (высокая точность, строго по границам слова)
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
    L"stylhack",
    L"gmod cheat",
    L"aqueline",
    L"mayrrx64",
    L"mayrxx",
    L"zepamgmod",
    L"nightware"
};

// Короткие/неоднозначные алиасы читов (строго по границам слова, только WARN)
const std::vector<const wchar_t*> kCheatNamesShort = {
    L"aos",
    L"ignite",
    L"zxc",
    L"cff"
};

// Выраженные чит-ключевые слова (по границам слова)
const std::vector<const wchar_t*> kKeywordsStrong = {
    L"cheat",
    L"exploit",
    L"hvh",
    L"injector",
    L"inject",
    L"legit",
    L"h4x",
    L"hax",
    L"urbanichka",
    L"pavetro",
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
    L"cheat engine",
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

// Общие/контекстные слова (строго Info-уровень, сами по себе не дают WARN/HIGH)
const std::vector<const wchar_t*> kKeywordsGeneric = {
    L"loader",
    L"gmod",
    L"garry",
    L"hack",
    L"aim",
    L"wall",
    L"hook",
    L"lua",
    L"lua menu",
    L"script",
    L"esp",
    L"urba",
    L"гмод",
    L"wh",
    L"луа",
    L"урба",
    L"скрипт",
    L"sdk",
    L"scripthook",
    L"chieftain",
    L"metamorphosis",
    L"rage",
    L"citizen",
    L"reborn",
    L"fatal",
    L"royal",
    L"exec"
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
    if (ch >= 0x0400 && ch <= 0x04FF) {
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

bool IsAsciiOnly(const std::wstring& s) {
    for (wchar_t ch : s) {
        if (ch < 0x20 || ch > 0x7E) {
            return false;
        }
    }
    return true;
}

bool IsDomainLeftBoundary(const std::string& s, size_t pos) {
    if (pos == 0) {
        return true;
    }
    const unsigned char prev = static_cast<unsigned char>(s[pos - 1]);
    return !(std::isalnum(prev) || prev == '-');
}

bool IsDomainRightBoundary(const std::string& s, size_t endPos) {
    if (endPos >= s.size()) {
        return true;
    }
    const unsigned char next = static_cast<unsigned char>(s[endPos]);
    // Отклоняем точку сразу после TLD, чтобы exechack.cc.example.com не давал ложное срабатывание
    if (std::isalnum(next) || next == '-' || next == '_' || next == '.') {
        return false;
    }
    return true;
}

bool IsSignedLegitimateAdminTool(const std::string& cleanerHit, const SignatureInfo& sig) {
    if (cleanerHit.empty() || !sig.IsValid()) {
        return false;
    }
    auto matchAny = [&](std::initializer_list<const wchar_t*> publishers) {
        for (const wchar_t* pub : publishers) {
            if (IsSignerMatchingPublisher(sig.signerName, pub)) {
                return true;
            }
        }
        return false;
    };

    if (cleanerHit == "ccleaner") {
        return matchAny({ L"piriform", L"gen digital", L"avast" });
    }
    if (cleanerHit == "bleachbit") {
        return matchAny({ L"bleachbit", L"andrew ziem" });
    }
    if (cleanerHit == "systeminformer") {
        return matchAny({ L"winsider seminars", L"system informer" });
    }
    if (cleanerHit == "processhacker") {
        return matchAny({ L"wj32", L"wen jia liu", L"winsider seminars" });
    }
    if (cleanerHit == "usbdeview") {
        return matchAny({ L"nir sofer", L"nirsoft" });
    }
    if (cleanerHit == "sdelete") {
        return matchAny({ L"microsoft" });
    }
    return false;
}

std::wstring QueryProcessImagePath(DWORD pid) {
    UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) {
        return {};
    }
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD size = static_cast<DWORD>(std::size(buf));
    std::wstring path;
    if (QueryFullProcessImageNameW(process.Get(), 0, buf, &size)) {
        path = NormalizePath(std::wstring(buf, size));
    }
    return path;
}

std::wstring GetWindowsDirLower() {
    wchar_t buf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(buf, static_cast<UINT>(std::size(buf)));
    if (len == 0 || len >= std::size(buf)) {
        return L"c:\\windows";
    }
    return ToLower(NormalizePath(std::wstring(buf, len)));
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
    if (len == 0 || len >= std::size(buf)) {
        return {};
    }
    return NormalizePath(std::wstring(buf, len));
}

std::wstring GetEnvDir(const wchar_t* name) {
    wchar_t buf[MAX_PATH * 2] = {};
    DWORD len = GetEnvironmentVariableW(name, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0 || len >= std::size(buf)) {
        return {};
    }
    return NormalizePath(std::wstring(buf, len));
}

std::wstring StripUserProfilePrefix(const std::wstring& path, const std::wstring& userProfileDir) {
    if (path.empty()) {
        return {};
    }
    if (!userProfileDir.empty()) {
        std::wstring prefix = userProfileDir;
        if (prefix.back() != L'\\') {
            prefix.push_back(L'\\');
        }
        if (StartsWithInsensitive(path, prefix)) {
            return path.substr(prefix.size());
        }
        if (ToLower(path) == ToLower(userProfileDir)) {
            return {};
        }
    }
    // Фолбэк для любых профилей X:\Users\<имя>\...
    if (path.size() > 9 && path[1] == L':' && path[2] == L'\\') {
        constexpr const wchar_t* kUsersSeg = L"users\\";
        if (_wcsnicmp(path.c_str() + 3, kUsersSeg, 6) == 0) {
            size_t nextSlash = path.find(L'\\', 9);
            if (nextSlash != std::wstring::npos && nextSlash + 1 < path.size()) {
                return path.substr(nextSlash + 1);
            }
        }
    }
    return path;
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

bool IsDisguiseCandidateExt(const std::wstring& extLower) {
    return extLower == L".png" || extLower == L".jpg" || extLower == L".jpeg" ||
           extLower == L".gif" || extLower == L".pdf" || extLower == L".txt" ||
           extLower == L".dat" || extLower == L".bin" || extLower == L".tmp" ||
           extLower == L".bak" || extLower == L".cfg" || extLower == L".log" ||
           extLower == L".zip" || extLower == L".rar" || extLower == L".7z" ||
           extLower == L".webp" || extLower == L".bmp" || extLower == L".mp3" ||
           extLower == L".wav" || extLower == L".ini" || extLower == L".json" ||
           extLower == L".xml" || extLower == L".lua" || extLower == L".py" ||
           extLower == L".pyw" || extLower == L".ahk" || extLower == L".ah2" ||
           extLower == L".au3" || extLower == L".js" || extLower == L".ts" ||
           extLower == L".jar" || extLower == L".ct";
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

bool IsSuspiciousDownloadExtension(const std::wstring& extLower) {
    return extLower == L".dll" || extLower == L".exe" || extLower == L".asi" ||
           extLower == L".flt" || extLower == L".pyd" || extLower == L".sys" ||
           extLower == L".scr" || extLower == L".com" || extLower == L".msi" ||
           extLower == L".jar" || extLower == L".zip" || extLower == L".rar" ||
           extLower == L".7z" || IsScriptExtension(extLower);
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

std::string FormatUserFileReason(
    const CheatMatchResult& matches,
    const std::string& cleanerHit,
    const NonLuaArtifactInfo& rtInfo,
    const std::string& peMetaHint,
    const std::wstring& locationLabel,
    int risk,
    bool signedLegitAdminTool
) {
    std::string rtTag = rtInfo.FormatTags();
    std::string tagSuffix = rtTag.empty() ? "" : (" [" + rtTag + "]");
    std::vector<std::string> parts;
    bool includedCleaner = false;

    if (matches.HasStrongCheat()) {
        parts.push_back("Файл совпадает с известным читом (" + matches.FormatSummary() + ")");
        if (rtInfo.hasCheatApiCombo && !rtInfo.traitSummary.empty()) {
            parts.push_back("маркеры: " + rtInfo.traitSummary);
        }
    } else if (rtInfo.hasCheatApiCombo) {
        parts.push_back("Обнаружены признаки не-Lua чита: " + rtInfo.traitSummary);
        if (matches.HasAny()) {
            parts.push_back("совпадения: " + matches.FormatSummary());
        }
    } else if (signedLegitAdminTool) {
        parts.push_back("Подписанная системная утилита («" + cleanerHit + "») в " + WideToUtf8(locationLabel));
        includedCleaner = true;
        if (matches.HasAny()) {
            parts.push_back(matches.FormatSummary());
        }
    } else if (!cleanerHit.empty()) {
        parts.push_back("Утилита очистки/спуфер/инжектор («" + cleanerHit + "») в " + WideToUtf8(locationLabel));
        includedCleaner = true;
        if (matches.HasAny()) {
            parts.push_back(matches.FormatSummary());
        }
    } else if (risk >= 1) {
        parts.push_back("Подозрительное имя файла в " + WideToUtf8(locationLabel) + " (" + matches.FormatSummary() + ")");
    } else {
        parts.push_back("Совпадение по общим словам (" + matches.FormatSummary() + ")");
    }

    if (!cleanerHit.empty() && !includedCleaner) {
        parts.push_back(
            signedLegitAdminTool
                ? ("системная утилита: «" + cleanerHit + "»")
                : ("утилита: «" + cleanerHit + "»")
        );
    }

    std::ostringstream oss;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) oss << " · ";
        oss << parts[i];
    }
    oss << tagSuffix << peMetaHint;
    return oss.str();
}

int HexDigitValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string PercentDecodeUtf8(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%' && i + 2 < input.size()) {
            int hi = HexDigitValue(input[i + 1]);
            int lo = HexDigitValue(input[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(input[i]);
    }
    return out;
}

std::wstring DecodeFileUriToPath(const std::string& uri) {
    std::string pathPart = uri;
    if (_strnicmp(pathPart.c_str(), "file://localhost/", 17) == 0) {
        pathPart = pathPart.substr(17);
    } else if (_strnicmp(pathPart.c_str(), "file://///", 10) == 0) {
        pathPart = "\\\\" + pathPart.substr(10);
    } else if (_strnicmp(pathPart.c_str(), "file:///", 8) == 0) {
        pathPart = pathPart.substr(8);
    } else if (_strnicmp(pathPart.c_str(), "file://", 7) == 0) {
        pathPart = "\\\\" + pathPart.substr(7);
    }
    std::string decoded = PercentDecodeUtf8(pathPart);
    std::replace(decoded.begin(), decoded.end(), '/', '\\');
    return NormalizePath(Utf8ToWide(decoded));
}

std::string ExtractUrlHostLower(const std::string& url) {
    size_t start = 0;
    while (start < url.size() && std::isspace(static_cast<unsigned char>(url[start]))) {
        ++start;
    }
    size_t schemePos = url.find("://", start);
    if (schemePos != std::string::npos) {
        start = schemePos + 3;
    }
    // Учитываем '\' как разделитель authority (защита от URL-спуфинга http://evil.com\...)
    size_t end = url.find_first_of("/\\:?#", start);
    std::string authority = (end != std::string::npos) ? url.substr(start, end - start) : url.substr(start);
    size_t atPos = authority.rfind('@');
    if (atPos != std::string::npos) {
        authority = authority.substr(atPos + 1);
    }
    if (!authority.empty() && authority.front() == '[') {
        size_t closeBracket = authority.find(']');
        if (closeBracket != std::string::npos) {
            authority = authority.substr(0, closeBracket + 1);
        }
    } else {
        size_t portPos = authority.find(':');
        if (portPos != std::string::npos) {
            authority = authority.substr(0, portPos);
        }
    }
    while (!authority.empty() && authority.back() == '.') {
        authority.pop_back();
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

std::string FormatValidatedLocalTicks(uint64_t ticks) {
    std::string s = FormatFileTimeLocal(ticks);
    if (s.size() < 4) {
        return {};
    }
    int year = 0;
    for (int i = 0; i < 4; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return {};
        }
        year = year * 10 + (s[i] - '0');
    }
    if (year < 2000 || year > 2100) {
        return {};
    }
    return s;
}

std::string FormatChromiumTime(int64_t chromeMicros) {
    if (chromeMicros <= 0) {
        return {};
    }
    const uint64_t micros = static_cast<uint64_t>(chromeMicros);
    if (micros > std::numeric_limits<uint64_t>::max() / 10ULL) {
        return {};
    }
    // Chromium хранит микросекунды с 1601-01-01 UTC -> FILETIME (100-нс интервалы)
    return FormatValidatedLocalTicks(micros * 10ULL);
}

std::string FormatUnixMicrosTime(int64_t unixMicros) {
    if (unixMicros <= 0) {
        return {};
    }
    constexpr uint64_t kEpochDiffTicks = 116444736000000000ULL;
    const uint64_t micros = static_cast<uint64_t>(unixMicros);
    if (micros > (std::numeric_limits<uint64_t>::max() - kEpochDiffTicks) / 10ULL) {
        return {};
    }
    return FormatValidatedLocalTicks(kEpochDiffTicks + micros * 10ULL);
}

std::wstring GenerateRandomHex(size_t numBytes) {
    std::vector<unsigned char> rnd(numBytes, 0);
    if (BCryptGenRandom(nullptr, rnd.data(), static_cast<ULONG>(rnd.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        // Фолбэк на монотонные часы + PID/TID при отказе CNG
        uint64_t seed = static_cast<uint64_t>(GetCurrentProcessId()) ^
                        (static_cast<uint64_t>(GetCurrentThreadId()) << 16) ^
                        static_cast<uint64_t>(GetTickCount64() * 0x9E3779B97F4A7C15ULL);
        for (size_t i = 0; i < rnd.size(); ++i) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            rnd[i] = static_cast<unsigned char>((seed >> 32) & 0xFF);
        }
    }
    static constexpr wchar_t kHex[] = L"0123456789abcdef";
    std::wstring out;
    out.reserve(numBytes * 2);
    for (unsigned char b : rnd) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

bool CopyFileSharedReadNew(const std::wstring& srcPath, const std::wstring& dstPath, DWORD* outError = nullptr) {
    UniqueHandle src(CreateFileW(
        srcPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr
    ));
    if (!src) {
        if (outError) *outError = GetLastError();
        return false;
    }

    UniqueHandle dst(CreateFileW(
        dstPath.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY,
        nullptr
    ));
    if (!dst) {
        if (outError) *outError = GetLastError();
        return false;
    }

    std::vector<unsigned char> buffer(64 * 1024);
    bool ok = true;
    for (;;) {
        DWORD readBytes = 0;
        if (!ReadFile(src.Get(), buffer.data(), static_cast<DWORD>(buffer.size()), &readBytes, nullptr)) {
            if (outError) *outError = GetLastError();
            ok = false;
            break;
        }
        if (readBytes == 0) {
            break;
        }
        DWORD written = 0;
        if (!WriteFile(dst.Get(), buffer.data(), readBytes, &written, nullptr) || written != readBytes) {
            if (outError) *outError = GetLastError();
            ok = false;
            break;
        }
    }

    dst.Reset();
    src.Reset();
    if (!ok) {
        DeleteFileW(dstPath.c_str());
    }
    return ok;
}

uint64_t GetFileSizeBytes(const std::wstring& path) {
    std::error_code ec;
    auto sz = fs::file_size(path, ec);
    if (ec) {
        return 0;
    }
    return static_cast<uint64_t>(sz);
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
    using ErrMsgFn = const char*(__stdcall*)(sqlite3*);

    ScopedLibrary dll;
    OpenV2Fn open_v2 = nullptr;
    CloseV2Fn close_v2 = nullptr;
    PrepareV2Fn prepare_v2 = nullptr;
    StepFn step = nullptr;
    FinalizeFn finalize = nullptr;
    ColTextFn column_text = nullptr;
    ColInt64Fn column_int64 = nullptr;
    ErrMsgFn errmsg = nullptr;
    bool loaded = false;

    static constexpr int kOpenReadOnly = 0x00000001;
    static constexpr int kSqlOk = 0;
    static constexpr int kSqlRow = 100;
    static constexpr int kSqlDone = 101;

    WinSqliteApi() = default;
    ~WinSqliteApi() = default;
    WinSqliteApi(const WinSqliteApi&) = delete;
    WinSqliteApi& operator=(const WinSqliteApi&) = delete;
    WinSqliteApi(WinSqliteApi&&) = default;
    WinSqliteApi& operator=(WinSqliteApi&&) = default;

    bool Init() {
        dll.Reset(LoadSystemDll(L"winsqlite3.dll"));
        if (!dll) {
            return false;
        }
        open_v2 = reinterpret_cast<OpenV2Fn>(GetProcAddress(dll.Get(), "sqlite3_open_v2"));
        close_v2 = reinterpret_cast<CloseV2Fn>(GetProcAddress(dll.Get(), "sqlite3_close_v2"));
        prepare_v2 = reinterpret_cast<PrepareV2Fn>(GetProcAddress(dll.Get(), "sqlite3_prepare_v2"));
        step = reinterpret_cast<StepFn>(GetProcAddress(dll.Get(), "sqlite3_step"));
        finalize = reinterpret_cast<FinalizeFn>(GetProcAddress(dll.Get(), "sqlite3_finalize"));
        column_text = reinterpret_cast<ColTextFn>(GetProcAddress(dll.Get(), "sqlite3_column_text"));
        column_int64 = reinterpret_cast<ColInt64Fn>(GetProcAddress(dll.Get(), "sqlite3_column_int64"));
        errmsg = reinterpret_cast<ErrMsgFn>(GetProcAddress(dll.Get(), "sqlite3_errmsg"));
        loaded = open_v2 && close_v2 && prepare_v2 && step && finalize && column_text && column_int64;
        if (!loaded) {
            dll.Reset();
        }
        return loaded;
    }

    std::string LastErrorText(sqlite3* db) const {
        if (!errmsg || !db) return {};
        const char* msg = errmsg(db);
        return msg ? std::string(msg) : std::string{};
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
    const std::wstring& filePath,
    const std::wstring& browserName,
    const std::wstring& profileName,
    std::map<std::string, AggregatedHit>& agg
) {
    if (filePath.empty() || !FileExists(filePath)) {
        return;
    }
    std::ifstream file(filePath, std::ios::binary);
    if (!file.is_open()) {
        return;
    }

    size_t maxDomLen = 0;
    for (const auto& entry : kCheatDomains) {
        maxDomLen = std::max(maxDomLen, std::strlen(entry.domain));
    }
    const size_t tailKeep = std::max<size_t>(maxDomLen + 4, 64);

    std::string data;
    std::vector<char> chunk(128 * 1024);
    std::string tail;
    while (file.read(chunk.data(), static_cast<std::streamsize>(chunk.size())) || file.gcount() > 0) {
        const size_t n = static_cast<size_t>(file.gcount());
        const bool isLastChunk = (n < chunk.size()) || (file.peek() == std::char_traits<char>::eof());
        const size_t tailLen = tail.size();
        data = tail;
        data.append(chunk.data(), n);
        std::string lower = ToLowerAscii(data);
        for (const auto& entry : kCheatDomains) {
            std::string dom(entry.domain);
            size_t pos = 0;
            while ((pos = lower.find(dom, pos)) != std::string::npos) {
                const size_t endPos = pos + dom.size();
                // endPos < tailLen: уже проверено в прошлом чанке;
                // endPos == data.size() при !isLastChunk: откладываем до следующего чанка для проверки правой границы
                if (endPos >= tailLen &&
                    (isLastChunk || endPos < data.size()) &&
                    IsDomainLeftBoundary(lower, pos) &&
                    IsDomainRightBoundary(lower, endPos)) {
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
                }
                pos += dom.size();
            }
        }
        tail = data.size() > tailKeep ? data.substr(data.size() - tailKeep) : data;
    }
}

void EvaluateAndAppendDownload(
    const std::wstring& browserName,
    const std::wstring& profileName,
    const std::wstring& targetPath,
    const std::string& displayUrl,
    const std::vector<std::string>& allCandidateUrls,
    const std::string& formattedTime,
    std::vector<BrowserDownloadFinding>& outDownloads
) {
    std::wstring fileName = !targetPath.empty() ? fs::path(targetPath).filename().wstring() : L"";
    std::wstring stem = !fileName.empty() ? fs::path(fileName).stem().wstring() : L"";
    std::wstring ext = !fileName.empty() ? ToLower(fs::path(fileName).extension().wstring()) : L"";

    const DomainEntry* dom = nullptr;
    std::string matchedUrl = displayUrl;
    for (const auto& candidate : allCandidateUrls) {
        if (candidate.empty()) continue;
        const DomainEntry* d = MatchDomainHost(candidate);
        if (d) {
            if (!dom || (dom->isGeneralSite && !d->isGeneralSite)) {
                dom = d;
                matchedUrl = candidate;
            }
            if (!dom->isGeneralSite) {
                break;
            }
        }
    }

    CheatMatchResult m = MatchCheatIndicators(stem);
    std::string cleanerHit = MatchCleanerOrSpoofer(stem);
    const bool isSuspExt = IsSuspiciousDownloadExtension(ext);

    const bool interesting = (dom != nullptr) ||
                             m.HasStrongCheat() ||
                             !m.strongKeywords.empty() ||
                             !m.shortNames.empty() ||
                             !cleanerHit.empty() ||
                             m.genericKeywords.size() >= 2;
    if (!interesting) {
        return;
    }
    // На общем сайте (playground.ru) пропускаем безобидные не-исполняемые файлы без чит-сигналов
    if (dom && dom->isGeneralSite && !isSuspExt && !m.HasStrongSignal() && cleanerHit.empty()) {
        return;
    }

    const bool deleted = !targetPath.empty() && !FileExists(targetPath);
    bool signedLegitAdmin = false;
    if (!cleanerHit.empty() && !deleted && IsNativeBinaryExt(ext)) {
        SignatureInfo sig = VerifyFileSignature(targetPath);
        signedLegitAdmin = IsSignedLegitimateAdminTool(cleanerHit, sig);
    }

    int risk = 0;
    if (m.HasStrongCheat() || (dom && !dom->isGeneralSite && isSuspExt)) {
        risk = 2; // HIGH
    } else if ((dom && !dom->isGeneralSite) || !m.strongKeywords.empty() || !m.shortNames.empty()) {
        risk = (deleted && !m.strongKeywords.empty() && isSuspExt) ? 2 : 1;
    } else if (!cleanerHit.empty()) {
        risk = signedLegitAdmin ? 0 : 1;
    } else {
        risk = 0; // общие слова остаются на уровне Info
    }

    BrowserDownloadFinding df;
    df.browserName = browserName;
    df.profileName = profileName;
    df.targetPath = targetPath;
    df.fileName = fileName.empty() ? Utf8ToWide(matchedUrl) : fileName;
    df.tabUrl = matchedUrl.size() > 180 ? (matchedUrl.substr(0, 180) + "...") : matchedUrl;
    if (dom) {
        df.matchedDomain = dom->domain;
        df.isGeneralSite = dom->isGeneralSite;
    }
    df.startTime = formattedTime;
    df.fileDeleted = deleted;
    df.riskLevel = risk;

    std::ostringstream reason;
    reason << "Загрузка (" << WideToUtf8(browserName) << ")";
    if (dom) {
        reason << " с " << dom->domain;
    }
    if (!cleanerHit.empty()) {
        reason << (signedLegitAdmin ? " · системная утилита («" : " · утилита/спуфер/инжектор («")
               << cleanerHit << "»)";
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

bool HasOtherProfileArtifacts(const std::wstring& profileDir, bool isFirefox) {
    if (isFirefox) {
        return GetFileSizeBytes(profileDir + L"\\cookies.sqlite") > 32 * 1024 ||
               FileExists(profileDir + L"\\logins.json") ||
               GetFileSizeBytes(profileDir + L"\\favicons.sqlite") > 64 * 1024;
    }
    return GetFileSizeBytes(profileDir + L"\\Cookies") > 16 * 1024 ||
           GetFileSizeBytes(profileDir + L"\\Network\\Cookies") > 16 * 1024 ||
           FileExists(profileDir + L"\\Bookmarks") ||
           GetFileSizeBytes(profileDir + L"\\Login Data") > 16 * 1024;
}

void ScanSingleHistoryDb(
    WinSqliteApi& sqlite,
    const std::wstring& dbPath,
    const std::wstring& browserName,
    const std::wstring& profileName,
    bool isFirefox,
    std::map<std::string, AggregatedHit>& agg,
    std::vector<BrowserDownloadFinding>& outDownloads,
    std::vector<std::string>& warnings,
    std::vector<std::string>& clearedProfiles
) {
    if (!FileExists(dbPath)) {
        return;
    }

    std::wstring tempDir = GetTempDirNormalized();
    if (tempDir.empty()) {
        warnings.push_back("Не удалось определить папку Temp для копирования истории " +
                           WideToUtf8(browserName) + " (" + WideToUtf8(profileName) + ").");
        return;
    }

    std::wstring tempDb;
    bool copied = false;
    DWORD copyErr = 0;
    for (int attempt = 0; attempt < 8; ++attempt) {
        std::wstring candidate = tempDir + L"\\gmc_tmp_hist_" + GenerateRandomHex(16) + L".db";
        copyErr = 0;
        if (CopyFileSharedReadNew(dbPath, candidate, &copyErr)) {
            tempDb = std::move(candidate);
            copied = true;
            break;
        }
        if (copyErr != ERROR_FILE_EXISTS && copyErr != ERROR_ALREADY_EXISTS) {
            break;
        }
    }
    if (!copied) {
        warnings.push_back("Не удалось скопировать историю " + WideToUtf8(browserName) + " (" +
                           WideToUtf8(profileName) + "), код " + std::to_string(copyErr));
        return;
    }

    std::wstring tempWal = tempDb + L"-wal";
    std::wstring tempShm = tempDb + L"-shm";
    std::wstring tempJournal = tempDb + L"-journal";

    auto cleanupGuard = MakeScopeExit([&]() {
        DeleteFileW(tempDb.c_str());
        DeleteFileW(tempWal.c_str());
        DeleteFileW(tempShm.c_str());
        DeleteFileW(tempJournal.c_str());
    });

    bool hasWalCopy = false;
    if (FileExists(dbPath + L"-wal")) {
        DWORD walErr = 0;
        if (CopyFileSharedReadNew(dbPath + L"-wal", tempWal, &walErr)) {
            hasWalCopy = true;
        } else {
            warnings.push_back("Не удалось скопировать WAL-журнал " + WideToUtf8(browserName) + " (" +
                               WideToUtf8(profileName) + "), код " + std::to_string(walErr));
        }
    }

    bool hasJournalCopy = false;
    if (FileExists(dbPath + L"-journal")) {
        DWORD jErr = 0;
        if (CopyFileSharedReadNew(dbPath + L"-journal", tempJournal, &jErr)) {
            hasJournalCopy = true;
        } else {
            warnings.push_back("Не удалось скопировать journal-файл " + WideToUtf8(browserName) + " (" +
                               WideToUtf8(profileName) + "), код " + std::to_string(jErr));
        }
    }

    auto runRawFallback = [&]() {
        ScanDbViaRawBytes(tempDb, browserName, profileName, agg);
        if (hasWalCopy) {
            ScanDbViaRawBytes(tempWal, browserName, profileName, agg);
        }
        if (hasJournalCopy) {
            ScanDbViaRawBytes(tempJournal, browserName, profileName, agg);
        }
    };

    if (!sqlite.loaded) {
        runRawFallback();
        return;
    }

    WinSqliteApi::sqlite3* db = nullptr;
    std::string tempDbUtf8 = WideToUtf8(tempDb);
    int openRc = sqlite.open_v2(tempDbUtf8.c_str(), &db, WinSqliteApi::kOpenReadOnly, nullptr);
    if (openRc != WinSqliteApi::kSqlOk || !db) {
        std::string errText = sqlite.LastErrorText(db);
        if (db) sqlite.close_v2(db);
        warnings.push_back("SQLite не открыл историю " + WideToUtf8(browserName) + " (" +
                           WideToUtf8(profileName) + "): код " + std::to_string(openRc) +
                           (errText.empty() ? "" : (" (" + errText + ")")) + " — использован raw-поиск.");
        runRawFallback();
        return;
    }
    auto dbGuard = MakeScopeExit([&]() {
        sqlite.close_v2(db);
    });

    const std::wstring profileDir = fs::path(dbPath).parent_path().wstring();
    const std::wstring profileLower = ToLower(profileName);
    const uint64_t dbSizeBytes = GetFileSizeBytes(dbPath);
    const char* query = isFirefox
        ? "SELECT url, COALESCE(last_visit_date, 0) FROM moz_places"
        : "SELECT url, COALESCE(last_visit_time, 0) FROM urls";

    WinSqliteApi::sqlite3_stmt* stmt = nullptr;
    int prepRc = sqlite.prepare_v2(db, query, -1, &stmt, nullptr);
    if (prepRc == WinSqliteApi::kSqlOk && stmt) {
        int stepRc = WinSqliteApi::kSqlDone;
        while ((stepRc = sqlite.step(stmt)) == WinSqliteApi::kSqlRow) {
            const unsigned char* rawUrl = sqlite.column_text(stmt, 0);
            if (!rawUrl) {
                continue;
            }
            int64_t visitTime = sqlite.column_int64(stmt, 1);
            RecordBrowserUrl(agg, browserName, profileName, reinterpret_cast<const char*>(rawUrl), visitTime, isFirefox);
        }
        if (stepRc != WinSqliteApi::kSqlDone) {
            warnings.push_back("Ошибка чтения истории " + WideToUtf8(browserName) + " (" +
                               WideToUtf8(profileName) + "): " + sqlite.LastErrorText(db) + " — дополнено raw-поиском.");
            runRawFallback();
        }
        sqlite.finalize(stmt);
    } else {
        warnings.push_back("Не удалось подготовить запрос истории " + WideToUtf8(browserName) + " (" +
                           WideToUtf8(profileName) + "): " + sqlite.LastErrorText(db) + " — использован raw-поиск.");
        runRawFallback();
    }

    // Проверка на возможную очистку истории (контекстная: не шумим на пустые новые/системные профили)
    const bool skipClearedCheck = (!isFirefox && (profileLower == L"system profile" || profileLower == L"guest profile"));
    if (!skipClearedCheck) {
        const char* cntQuery = isFirefox ? "SELECT COUNT(*) FROM moz_places" : "SELECT COUNT(*) FROM urls";
        WinSqliteApi::sqlite3_stmt* cntStmt = nullptr;
        if (sqlite.prepare_v2(db, cntQuery, -1, &cntStmt, nullptr) == WinSqliteApi::kSqlOk && cntStmt) {
            if (sqlite.step(cntStmt) == WinSqliteApi::kSqlRow) {
                int64_t urlCount = sqlite.column_int64(cntStmt, 0);
                bool hasBookmarks = false;
                if (isFirefox) {
                    WinSqliteApi::sqlite3_stmt* bmStmt = nullptr;
                    if (sqlite.prepare_v2(db, "SELECT COUNT(*) FROM moz_bookmarks WHERE type = 1", -1, &bmStmt, nullptr) == WinSqliteApi::kSqlOk && bmStmt) {
                        if (sqlite.step(bmStmt) == WinSqliteApi::kSqlRow) {
                            hasBookmarks = sqlite.column_int64(bmStmt, 0) > 0;
                        }
                        sqlite.finalize(bmStmt);
                    }
                }
                const bool contextual = (dbSizeBytes > 64 * 1024) || hasBookmarks || HasOtherProfileArtifacts(profileDir, isFirefox);
                if (urlCount <= 5 && contextual) {
                    std::string label = WideToUtf8(browserName) + " / " + WideToUtf8(profileName) +
                                        " (" + std::to_string(urlCount) + ")";
                    clearedProfiles.push_back(label);
                    warnings.push_back("Подозрительно мало записей истории в " + label +
                                       " при наличии артефактов профиля/размера БД — возможна очистка перед проверкой.");
                }
            }
            sqlite.finalize(cntStmt);
        }
    }

    // Загрузки Chromium + downloads_url_chains
    if (!isFirefox) {
        std::unordered_map<int64_t, std::vector<std::string>> urlChains;
        WinSqliteApi::sqlite3_stmt* chainStmt = nullptr;
        if (sqlite.prepare_v2(db, "SELECT id, COALESCE(url, '') FROM downloads_url_chains", -1, &chainStmt, nullptr) == WinSqliteApi::kSqlOk && chainStmt) {
            while (sqlite.step(chainStmt) == WinSqliteApi::kSqlRow) {
                int64_t dlId = sqlite.column_int64(chainStmt, 0);
                const unsigned char* rawUrl = sqlite.column_text(chainStmt, 1);
                if (rawUrl && *rawUrl) {
                    urlChains[dlId].emplace_back(reinterpret_cast<const char*>(rawUrl));
                }
            }
            sqlite.finalize(chainStmt);
        }

        const char* dlQuery =
            "SELECT id, COALESCE(target_path, ''), COALESCE(tab_url, ''), COALESCE(start_time, 0), COALESCE(current_path, '') FROM downloads";
        WinSqliteApi::sqlite3_stmt* dlStmt = nullptr;
        if (sqlite.prepare_v2(db, dlQuery, -1, &dlStmt, nullptr) == WinSqliteApi::kSqlOk && dlStmt) {
            int stepRc = WinSqliteApi::kSqlDone;
            while ((stepRc = sqlite.step(dlStmt)) == WinSqliteApi::kSqlRow) {
                int64_t dlId = sqlite.column_int64(dlStmt, 0);
                const unsigned char* rawTarget = sqlite.column_text(dlStmt, 1);
                const unsigned char* rawTabUrl = sqlite.column_text(dlStmt, 2);
                int64_t startTime = sqlite.column_int64(dlStmt, 3);
                const unsigned char* rawCurrent = sqlite.column_text(dlStmt, 4);

                std::string targetUtf8 = rawTarget ? reinterpret_cast<const char*>(rawTarget) : "";
                if (targetUtf8.empty() && rawCurrent) {
                    targetUtf8 = reinterpret_cast<const char*>(rawCurrent);
                }
                std::string tabUrl = rawTabUrl ? reinterpret_cast<const char*>(rawTabUrl) : "";

                std::vector<std::string> candidateUrls;
                candidateUrls.push_back(tabUrl);
                auto itChain = urlChains.find(dlId);
                if (itChain != urlChains.end()) {
                    for (const auto& u : itChain->second) {
                        candidateUrls.push_back(u);
                    }
                }

                std::wstring targetPath = targetUtf8.empty() ? L"" : NormalizePath(Utf8ToWide(targetUtf8));
                EvaluateAndAppendDownload(
                    browserName,
                    profileName,
                    targetPath,
                    tabUrl,
                    candidateUrls,
                    FormatChromiumTime(startTime),
                    outDownloads
                );
            }
            if (stepRc != WinSqliteApi::kSqlDone) {
                warnings.push_back("Ошибка чтения загрузок " + WideToUtf8(browserName) + " (" +
                                   WideToUtf8(profileName) + "): " + sqlite.LastErrorText(db));
            }
            sqlite.finalize(dlStmt);
        }
    }

    // Загрузки Firefox (moz_annos: downloads/destinationFileURI) с percent-декодированием file:/// URI
    if (isFirefox) {
        const char* ffDlQuery =
            "SELECT COALESCE(a.content, ''), COALESCE(p.url, ''), COALESCE(a.dateAdded, 0) "
            "FROM moz_annos a "
            "JOIN moz_places p ON a.place_id = p.id "
            "JOIN moz_anno_attributes t ON a.anno_attribute_id = t.id "
            "WHERE t.name = 'downloads/destinationFileURI'";
        WinSqliteApi::sqlite3_stmt* ffStmt = nullptr;
        if (sqlite.prepare_v2(db, ffDlQuery, -1, &ffStmt, nullptr) == WinSqliteApi::kSqlOk && ffStmt) {
            int stepRc = WinSqliteApi::kSqlDone;
            while ((stepRc = sqlite.step(ffStmt)) == WinSqliteApi::kSqlRow) {
                const unsigned char* rawUri = sqlite.column_text(ffStmt, 0);
                const unsigned char* rawUrl = sqlite.column_text(ffStmt, 1);
                int64_t dateAdded = sqlite.column_int64(ffStmt, 2);

                std::string uri = rawUri ? reinterpret_cast<const char*>(rawUri) : "";
                std::string tabUrl = rawUrl ? reinterpret_cast<const char*>(rawUrl) : "";
                std::wstring targetPath = uri.empty() ? L"" : DecodeFileUriToPath(uri);

                EvaluateAndAppendDownload(
                    browserName,
                    profileName,
                    targetPath,
                    tabUrl,
                    { tabUrl },
                    FormatUnixMicrosTime(dateAdded),
                    outDownloads
                );
            }
            if (stepRc != WinSqliteApi::kSqlDone) {
                warnings.push_back("Ошибка чтения загрузок " + WideToUtf8(browserName) + " (" +
                                   WideToUtf8(profileName) + "): " + sqlite.LastErrorText(db));
            }
            sqlite.finalize(ffStmt);
        }
    }
}

} // namespace

void CheatMatchResult::Deduplicate() {
    auto dedup = [](std::vector<std::wstring>& vec) {
        std::unordered_set<std::wstring> seen;
        std::vector<std::wstring> out;
        out.reserve(vec.size());
        for (auto& s : vec) {
            std::wstring key = ToLower(s);
            if (seen.insert(std::move(key)).second) {
                out.push_back(std::move(s));
            }
        }
        vec.swap(out);
    };
    dedup(strongNames);
    dedup(shortNames);
    dedup(strongKeywords);
    dedup(genericKeywords);
}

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

std::vector<std::string> GetStrongMemoryCheatStrings() {
    std::vector<std::string> out;
    std::unordered_set<std::string> seen;
    auto add = [&](const std::string& raw) {
        std::string low = ToLowerAscii(raw);
        if (low.size() >= 5 && seen.insert(low).second) {
            out.push_back(std::move(low));
        }
    };

    for (const wchar_t* name : kCheatNamesStrong) {
        std::wstring ws(name);
        if (ws == L"gmod esp" || ws == L"gmod cheat" || ws == L"gmod-sdk") {
            continue;
        }
        if (IsAsciiOnly(ws)) {
            add(WideToUtf8(ws));
        }
    }
    for (const auto& dom : kCheatDomains) {
        if (!dom.isGeneralSite) {
            add(dom.domain);
        }
    }
    // Высокоточные маркеры не-Lua читов и оффсетов (без шумных imgui.net / memory.dll / aimbot / wallhack)
    static const char* const kExtraMemMarkers[] = {
        "pymem", "vamemory", "memoryjs",
        "dwlocalplayer", "dwentitylist",
        "triggerbot", "colorbot", "pixelbot",
        "silentaim", "norecoil", "antiaim", "spinbot"
    };
    for (const char* marker : kExtraMemMarkers) {
        add(marker);
    }
    return out;
}

CheatMatchResult MatchCheatIndicators(const std::wstring& text) {
    CheatMatchResult res;
    if (text.empty()) {
        return res;
    }
    std::wstring lower = ToLower(text);

    for (const wchar_t* name : kCheatNamesStrong) {
        if (ContainsWordBoundary(lower, name)) {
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
        if (!ContainsWordBoundary(lower, kw)) {
            continue;
        }
        // Не дублируем общее слово, если оно уже входит в сработавшее точное имя чита (например visuals reborn -> reborn)
        bool coveredByStrong = false;
        for (const auto& sn : res.strongNames) {
            if (ContainsWordBoundary(sn, kw)) {
                coveredByStrong = true;
                break;
            }
        }
        if (!coveredByStrong) {
            res.genericKeywords.emplace_back(kw);
        }
    }
    res.Deduplicate();
    return res;
}

std::string MatchCleanerOrSpoofer(const std::wstring& text) {
    if (text.empty()) return {};
    static const std::vector<const wchar_t*> kTools = {
        L"ccleaner", L"bleachbit", L"privazer", L"wisediskcleaner", L"wise disk cleaner",
        L"journaltrace", L"emptyrecyclebin", L"fileshredder", L"sdelete",
        L"usbdeview", L"regscanner", L"steam id changer", L"steamid changer",
        L"spoofer", L"volumeid", L"macchanger", L"mac changer",
        L"extreme injector", L"xenos", L"processhacker", L"systeminformer", L"hwid"
    };
    std::wstring lower = ToLower(text);
    for (const wchar_t* t : kTools) {
        if (ContainsWordBoundary(lower, t)) {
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
            const size_t endPos = pos + dom.size();
            if (IsDomainLeftBoundary(textLower, pos) && IsDomainRightBoundary(textLower, endPos)) {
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
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) {
        return results;
    }

    std::unordered_set<uint32_t> skipSet(excludePids.begin(), excludePids.end());
    skipSet.insert(selfPid);

    const std::wstring winDirLower = GetWindowsDirLower();
    const std::wstring userProfileDir = GetKnownFolderDir(FOLDERID_Profile);

    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap.Get(), &entry)) {
        do {
            if (skipSet.count(entry.th32ProcessID) > 0) {
                continue;
            }

            std::wstring exePath = QueryProcessImagePath(entry.th32ProcessID);
            std::wstring exeName = !exePath.empty() ? fs::path(exePath).filename().wstring() : std::wstring(entry.szExeFile);
            std::wstring exeNameLower = ToLower(exeName);

            // Сопоставляем только по имени файла и относительному пути без %USERPROFILE% / C:\Users\<имя>
            std::wstring relPath = !exePath.empty() ? StripUserProfilePrefix(exePath, userProfileDir) : exeName;
            std::wstring matchTarget = !relPath.empty() ? relPath : exeName;

            const bool inWindowsDir = !exePath.empty() && StartsWithInsensitive(exePath, winDirLower + L"\\");
            const bool isInterpreter = IsScriptInterpreterProcess(exeNameLower);

            CheatMatchResult m = MatchCheatIndicators(matchTarget);
            std::string cleanerHit = MatchCleanerOrSpoofer(matchTarget);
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
                        m.Deduplicate();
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

            // Для подписанных программ не спамим на короткие алиасы/обычные ключевые слова
            if (sig.IsValid() && !m.HasStrongCheat() && !matchedViaCmd && cleanerHit.empty()) {
                continue;
            }

            const bool signedLegitAdmin = IsSignedLegitimateAdminTool(cleanerHit, sig);

            ProcessCheatFinding f;
            f.pid = entry.th32ProcessID;
            f.exeName = exeName;
            f.exePath = exePath;
            f.signature = sig;
            if (!exePath.empty()) {
                f.sha256 = ComputeFileSha256(exePath);
            }

            std::string rtTag;
            std::string rtSummary;
            bool rtHigh = false;
            if (!exePath.empty() && !sig.IsValid()) {
                NonLuaArtifactInfo rt = InspectNonLuaArtifact(exePath, false);
                rtTag = rt.FormatTags();
                if (rt.hasCheatApiCombo) {
                    rtSummary = rt.traitSummary;
                    if (rt.isHighConfidence) {
                        rtHigh = true;
                    }
                }
            }

            m.Deduplicate();
            f.matches = std::move(m);
            if (f.matches.HasStrongCheat() || rtHigh) {
                f.isHigh = true;
                if (f.matches.HasStrongCheat()) {
                    f.reason = matchedViaCmd
                        ? ("Интерпретатор запущен с чит-скриптом/аргументом (" + f.matches.FormatSummary() + ")")
                        : ("Запущенный процесс совпадает с известным читом (" + f.matches.FormatSummary() + ")");
                    if (!rtSummary.empty()) f.reason += " · маркеры: " + rtSummary;
                } else {
                    f.reason = "Обнаружены признаки не-Lua чита: " + rtSummary;
                    if (f.matches.HasAny()) f.reason += " · " + f.matches.FormatSummary();
                }
                if (!cleanerHit.empty()) {
                    f.reason += " · утилита: «" + cleanerHit + "»";
                }
            } else if (signedLegitAdmin && !matchedViaCmd && f.matches.strongKeywords.empty() && f.matches.shortNames.empty()) {
                // Подписанная системная/админ-утилита — Info-уровень вместо WARN
                f.isHigh = false;
                f.isWarn = false;
                f.reason = "Подписанная системная утилита («" + cleanerHit + "»)";
                if (f.matches.HasAny()) f.reason += " · " + f.matches.FormatSummary();
            } else {
                f.isWarn = true;
                if (matchedViaCmd) {
                    f.reason = "Подозрительный запуск через интерпретатор";
                    if (f.matches.HasAny()) f.reason += " (" + f.matches.FormatSummary() + ")";
                    if (!cleanerHit.empty()) f.reason += " · утилита: «" + cleanerHit + "»";
                } else if (!cleanerHit.empty()) {
                    f.reason = (signedLegitAdmin ? "Подписанная системная утилита («" : "Запущена утилита очистки/спуфер/инжектор («")
                               + cleanerHit + (signedLegitAdmin ? "»)" : "»)");
                    if (f.matches.HasAny()) f.reason += " · " + f.matches.FormatSummary();
                } else {
                    f.reason = "Подозрительный процесс (" + f.matches.FormatSummary() + ")";
                }
                if (!rtSummary.empty()) f.reason += " · маркеры: " + rtSummary;
            }
            if (!rtTag.empty()) f.reason += " · [" + rtTag + "]";
            if (!cmdNote.empty()) f.reason += " · cmd: " + cmdNote;
            results.push_back(std::move(f));
        } while (Process32NextW(snap.Get(), &entry));
    }

    std::sort(results.begin(), results.end(), [](const ProcessCheatFinding& a, const ProcessCheatFinding& b) {
        if (a.isHigh != b.isHigh) return a.isHigh > b.isHigh;
        if (a.isWarn != b.isWarn) return a.isWarn > b.isWarn;
        return ToLower(a.exeName) < ToLower(b.exeName);
    });

    return results;
}

std::vector<UserFileFinding> ScanUserFoldersForCheats(
    const std::wstring& checkerExeDir,
    std::vector<std::string>* outWarnings
) {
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

    const std::wstring checkerDirLower = ToLower(NormalizePath(checkerExeDir));
    constexpr int kMaxDepth = 3;
    constexpr size_t kMaxVisitedPerRoot = 15000;
    constexpr size_t kMaxDeepInspectPerRoot = 250;

    for (const auto& root : roots) {
        size_t visited = 0;
        size_t deepInspected = 0;
        size_t ioErrors = 0;
        bool hitVisitedCap = false;
        bool hitDepthCap = false;
        bool hitDeepCap = false;

        std::error_code ec;
        fs::recursive_directory_iterator it(
            root.path,
            fs::directory_options::skip_permission_denied,
            ec
        );
        if (ec) {
            if (outWarnings) {
                outWarnings->push_back("Не удалось открыть «" + WideToUtf8(root.label) + "»: " + ec.message());
            }
            ec.clear();
            continue;
        }
        fs::recursive_directory_iterator end;

        auto advance = [&]() {
            ec.clear();
            it.increment(ec);
            if (ec) {
                ++ioErrors;
                ec.clear();
            }
        };

        while (it != end) {
            if (visited >= kMaxVisitedPerRoot) {
                hitVisitedCap = true;
                break;
            }
            ++visited;
            const auto& entry = *it;

            std::wstring fullPath = NormalizePath(entry.path().wstring());
            std::wstring name = entry.path().filename().wstring();
            std::wstring nameLower = ToLower(name);

            ec.clear();
            const bool isDir = entry.is_directory(ec);
            if (ec) {
                ++ioErrors;
                ec.clear();
                advance();
                continue;
            }

            // Пропускаем папку самого чекера и наши временные копии истории
            if ((!checkerDirLower.empty() && StartsWithInsensitive(fullPath, checkerDirLower + L"\\")) ||
                (!checkerDirLower.empty() && ToLower(fullPath) == checkerDirLower) ||
                nameLower.rfind(L"gmc_tmp_hist_", 0) == 0) {
                if (isDir) {
                    it.disable_recursion_pending();
                }
                advance();
                continue;
            }

            if (it.depth() >= kMaxDepth) {
                if (isDir) {
                    hitDepthCap = true;
                }
                it.disable_recursion_pending();
            }

            if (isDir) {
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
                advance();
                continue;
            }

            ec.clear();
            const bool isReg = entry.is_regular_file(ec);
            if (ec || !isReg) {
                if (ec) {
                    ++ioErrors;
                    ec.clear();
                }
                advance();
                continue;
            }

            std::wstring ext = ToLower(entry.path().extension().wstring());

            // Проверка маскировки: файл с не-исполняемым расширением, внутри которого PE-заголовок MZ/PE
            if (IsDisguiseCandidateExt(ext) && FileStartsWithPeMagic(fullPath)) {
                UserFileFinding df;
                df.name = name;
                df.path = fullPath;
                df.folderLabel = root.label;
                df.isDirectory = false;
                df.sha256 = ComputeFileSha256(fullPath);
                df.riskLevel = 2; // HIGH
                df.reason = "МАСКИРОВКА: расширение " + WideToUtf8(ext) + ", но внутри исполняемый PE-файл (MZ/PE)!";
                findings.push_back(std::move(df));
                advance();
                continue;
            }

            bool isHighValueExt = false;
            if (!IsTargetUserExtension(ext, isHighValueExt)) {
                advance();
                continue;
            }

            const bool isNativeBin = IsNativeBinaryExt(ext);
            const bool isScript = IsScriptExtension(ext) && ext != L".lua";

            std::wstring stem = entry.path().stem().wstring();
            CheatMatchResult m = MatchCheatIndicators(stem);
            std::string cleanerHit = MatchCleanerOrSpoofer(stem);

            // Проверка PE VersionInfo (OriginalFilename / PDB) для неподписанных бинарников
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
                        m.Deduplicate();
                        peMetaHint = " [метаданные PE: " + WideToUtf8(meta.originalFilename.empty() ? meta.pdbPath : meta.originalFilename) + "]";
                    }
                    if (cleanerHit.empty()) {
                        cleanerHit = MatchCleanerOrSpoofer(combined);
                    }
                }
            }

            // Глубокий анализ содержимого для не-Lua читов
            NonLuaArtifactInfo rtInfo;
            const bool shouldInspectContent = (isNativeBin && (!sigChecked || !sig.IsValid())) || isScript || (ext == L".jar");
            if (shouldInspectContent) {
                if (m.HasAny() || !cleanerHit.empty()) {
                    rtInfo = InspectNonLuaArtifact(fullPath, isScript);
                } else if (deepInspected < kMaxDeepInspectPerRoot) {
                    ++deepInspected;
                    rtInfo = InspectNonLuaArtifact(fullPath, isScript);
                } else {
                    hitDeepCap = true;
                }
            }

            if (!m.HasAny() && cleanerHit.empty() && !rtInfo.hasCheatApiCombo) {
                advance();
                continue;
            }

            if (!sigChecked && isNativeBin) {
                sig = VerifyFileSignature(fullPath);
                sigChecked = true;
            }
            const bool signedLegitAdmin = IsSignedLegitimateAdminTool(cleanerHit, sig);

            int risk = -1;
            if (m.HasStrongCheat() || (rtInfo.hasCheatApiCombo && rtInfo.isHighConfidence)) {
                risk = 2; // HIGH
            } else if (!m.strongKeywords.empty() || !m.shortNames.empty() || rtInfo.hasCheatApiCombo) {
                risk = 1; // WARN
            } else if (!cleanerHit.empty()) {
                risk = signedLegitAdmin ? 0 : 1;
            } else if (isHighValueExt || m.genericKeywords.size() >= 2) {
                risk = 0; // INFO (общие слова остаются контекстными)
            }

            if (risk < 0) {
                advance();
                continue;
            }
            if (sig.IsValid() && risk < 2 && cleanerHit.empty() && !rtInfo.hasCheatApiCombo) {
                advance();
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
            m.Deduplicate();
            f.matches = std::move(m);
            f.riskLevel = risk;
            f.reason = FormatUserFileReason(f.matches, cleanerHit, rtInfo, peMetaHint, root.label, risk, signedLegitAdmin);
            findings.push_back(std::move(f));

            advance();
        }

        if (outWarnings) {
            const std::string labelUtf8 = WideToUtf8(root.label);
            if (hitVisitedCap) {
                outWarnings->push_back("В «" + labelUtf8 + "» достигнут лимит " +
                                       std::to_string(kMaxVisitedPerRoot) + " элементов — часть файлов не проверена.");
            }
            if (hitDepthCap) {
                outWarnings->push_back("В «" + labelUtf8 + "» достигнута максимальная глубина вложенности (" +
                                       std::to_string(kMaxDepth) + ").");
            }
            if (hitDeepCap) {
                outWarnings->push_back("В «" + labelUtf8 + "» достигнут лимит глубокого анализа содержимого (" +
                                       std::to_string(kMaxDeepInspectPerRoot) + " файлов).");
            }
            if (ioErrors > 0) {
                outWarnings->push_back("В «" + labelUtf8 + "» пропущено недоступных записей: " +
                                       std::to_string(ioErrors) + ".");
            }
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
    if (len == 0 || len >= std::size(buf) - 1) {
        return drives;
    }
    for (const wchar_t* p = buf; *p != L'\0'; p += wcslen(p) + 1) {
        UINT dtype = GetDriveTypeW(p);
        if (dtype == DRIVE_FIXED || dtype == DRIVE_REMOVABLE || dtype == DRIVE_RAMDISK) {
            drives.emplace_back(p); // например "C:\\", "D:\\"
        }
    }
    return drives;
}

bool HasCanonicalDrivePrefix(const std::wstring& fullPathLower, const wchar_t* suffixAfterColonSlash) {
    if (fullPathLower.size() < 3 || fullPathLower[1] != L':' || fullPathLower[2] != L'\\') {
        return false;
    }
    const size_t suffixLen = wcslen(suffixAfterColonSlash);
    if (fullPathLower.size() < 3 + suffixLen) {
        return false;
    }
    if (fullPathLower.compare(3, suffixLen, suffixAfterColonSlash) != 0) {
        return false;
    }
    const size_t endPos = 3 + suffixLen;
    return endPos == fullPathLower.size() || fullPathLower[endPos] == L'\\';
}

bool IsPathEqualOrUnder(const std::wstring& pathLower, const std::wstring& rootLower) {
    if (rootLower.empty()) return false;
    return pathLower == rootLower ||
           (pathLower.size() > rootLower.size() &&
            pathLower[rootLower.size()] == L'\\' &&
            pathLower.compare(0, rootLower.size(), rootLower) == 0);
}

bool ShouldSkipDirectoryOnFullScan(
    const std::wstring& fullPathLower,
    const std::wstring& nameLower,
    const std::wstring& winDirLower,
    const std::wstring& checkerDirLower,
    const std::wstring& gameRootLower,
    const std::wstring& localAppDataLower,
    const std::wstring& roamingAppDataLower,
    const std::wstring& programDataLower
) {
    if (IsPathEqualOrUnder(fullPathLower, checkerDirLower) ||
        IsPathEqualOrUnder(fullPathLower, gameRootLower) ||
        IsPathEqualOrUnder(fullPathLower, winDirLower)) {
        return true;
    }

    // Защищённые/служебные каталоги ОС (по каноническому префиксу корня диска)
    static const wchar_t* const kOsPrefixes[] = {
        L"$recycle.bin",
        L"system volume information",
        L"recovery",
        L"perflogs",
        L"windows.old",
        L"windows\\winsxs",
        L"windows\\installer",
        L"windows\\softwaredistribution",
        L"program files\\windowsapps"
    };
    for (const wchar_t* pref : kOsPrefixes) {
        if (HasCanonicalDrivePrefix(fullPathLower, pref)) {
            return true;
        }
    }

    const bool inAppData = IsPathEqualOrUnder(fullPathLower, localAppDataLower) ||
                           IsPathEqualOrUnder(fullPathLower, roamingAppDataLower) ||
                           fullPathLower.find(L"\\appdata\\") != std::wstring::npos;
    const bool inProgramData = IsPathEqualOrUnder(fullPathLower, programDataLower) ||
                               fullPathLower.find(L"\\programdata\\") != std::wstring::npos;
    const bool inSteamCache = fullPathLower.find(L"\\steamapps\\downloading") != std::wstring::npos ||
                              fullPathLower.find(L"\\steamapps\\shadercache") != std::wstring::npos ||
                              fullPathLower.find(L"\\steam\\") != std::wstring::npos;

    if (fullPathLower.find(L"\\steamapps\\downloading") != std::wstring::npos ||
        fullPathLower.find(L"\\steamapps\\shadercache") != std::wstring::npos ||
        fullPathLower.find(L"\\programdata\\microsoft\\") != std::wstring::npos ||
        fullPathLower.find(L"\\programdata\\package cache") != std::wstring::npos) {
        return true;
    }

    // Общие кэш/dev-имена пропускаем ТОЛЬКО внутри AppData/ProgramData/Steam, чтобы не терять D:\.git или C:\Tools\node_modules
    if (inAppData || inProgramData || inSteamCache) {
        static const std::unordered_set<std::wstring> kCacheNames = {
            L"node_modules",
            L".git",
            L"__pycache__",
            L"code cache",
            L"gpucache",
            L"service worker",
            L"package cache",
            L"shadercache"
        };
        if (kCacheNames.find(nameLower) != kCacheNames.end()) {
            return true;
        }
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
    const std::wstring localAppDataLower = ToLower(GetEnvDir(L"LOCALAPPDATA"));
    const std::wstring roamingAppDataLower = ToLower(GetEnvDir(L"APPDATA"));
    const std::wstring programDataLower = ToLower(GetEnvDir(L"PROGRAMDATA"));

    constexpr int kMaxDepth = 7;
    constexpr size_t kMaxEntriesPerDrive = 250000;
    constexpr size_t kMaxPeMagicChecksPerDrive = 4000;
    constexpr uint64_t kMaxDisguiseCheckBytes = 20ULL * 1024ULL * 1024ULL;
    auto lastNotify = std::chrono::steady_clock::now();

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
        size_t peMagicChecked = 0;
        bool hitLimit = false;
        bool hitDepthLimit = false;

        struct DirNode {
            std::wstring path;
            int depth;
        };
        // BFS: сначала обходим верхние пользовательские каталоги на всех дисках
        std::deque<DirNode> queue;
        queue.push_back({ NormalizePath(drive), 0 });

        while (!queue.empty()) {
            if (cancelFlag && cancelFlag->load()) {
                res.canceled = true;
                break;
            }
            if (visitedOnDrive >= kMaxEntriesPerDrive) {
                hitLimit = true;
                break;
            }

            DirNode cur = std::move(queue.front());
            queue.pop_front();

            const std::wstring curLower = ToLower(cur.path);
            const bool inProgramFiles = HasCanonicalDrivePrefix(curLower, L"program files") ||
                                        HasCanonicalDrivePrefix(curLower, L"program files (x86)");

            std::wstring pattern = cur.path;
            if (!pattern.empty() && pattern.back() != L'\\') pattern.push_back(L'\\');
            pattern.push_back(L'*');

            WIN32_FIND_DATAW fd = {};
            UniqueFindHandle hFind(FindFirstFileExW(
                pattern.c_str(),
                FindExInfoBasic,
                &fd,
                FindExSearchNameMatch,
                nullptr,
                FIND_FIRST_EX_LARGE_FETCH
            ));
            if (!hFind) {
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
                    if (ShouldSkipDirectoryOnFullScan(
                            fullPathLower, nameLower, winDirLower, checkerDirLower, gameRootLower,
                            localAppDataLower, roamingAppDataLower, programDataLower)) {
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
                        queue.push_back({ std::move(fullPath), cur.depth + 1 });
                    } else {
                        hitDepthLimit = true;
                    }
                    continue;
                }

                size_t dotPos = name.rfind(L'.');
                if (dotPos == std::wstring::npos || dotPos == 0) {
                    continue;
                }
                std::wstring ext = ToLower(name.substr(dotPos));
                std::wstring stem = name.substr(0, dotPos);
                const uint64_t fileSize = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) |
                                          static_cast<uint64_t>(fd.nFileSizeLow);

                bool isHighValueExt = false;
                const bool isTargetExt = IsTargetUserExtension(ext, isHighValueExt);
                const bool isDisguiseExt = IsDisguiseCandidateExt(ext);

                CheatMatchResult m;
                std::string cleanerHit;
                bool indicatorsEvaluated = false;
                auto ensureIndicators = [&]() {
                    if (!indicatorsEvaluated) {
                        indicatorsEvaluated = true;
                        m = MatchCheatIndicators(stem);
                        cleanerHit = MatchCleanerOrSpoofer(stem);
                    }
                };

                // Проверка маскировки PE под не-исполняемое расширение для небольших/подозрительных файлов
                if (isDisguiseExt && fileSize >= 512 && fileSize <= kMaxDisguiseCheckBytes) {
                    ensureIndicators();
                    const bool hasNameHint = m.HasAny() || !cleanerHit.empty();
                    const bool checkByArea = !inProgramFiles && peMagicChecked < kMaxPeMagicChecksPerDrive;
                    if (hasNameHint || checkByArea) {
                        if (!hasNameHint) {
                            ++peMagicChecked;
                        }
                        if (FileStartsWithPeMagic(fullPath)) {
                            UserFileFinding df;
                            df.name = name;
                            df.path = fullPath;
                            df.folderLabel = driveLabel;
                            df.isDirectory = false;
                            df.sha256 = ComputeFileSha256(fullPath);
                            df.matches = std::move(m);
                            df.riskLevel = 2;
                            df.reason = "МАСКИРОВКА: расширение " + WideToUtf8(ext) +
                                        ", но внутри исполняемый PE-файл (MZ/PE)!";
                            if (df.matches.HasAny()) {
                                df.reason += " · " + df.matches.FormatSummary();
                            }
                            if (!cleanerHit.empty()) {
                                df.reason += " · утилита: «" + cleanerHit + "»";
                            }
                            res.findings.push_back(std::move(df));
                            continue;
                        }
                    }
                }

                if (!isTargetExt) {
                    continue;
                }

                ensureIndicators();
                const bool isNativeBin = IsNativeBinaryExt(ext);
                if (!m.HasAny() && cleanerHit.empty()) {
                    continue;
                }

                // Для совпавших неподписанных EXE/DLL читаем PE VersionInfo / PDB
                SignatureInfo sig;
                bool sigChecked = false;
                std::string peMetaHint;
                if (isNativeBin) {
                    sig = VerifyFileSignature(fullPath);
                    sigChecked = true;
                    if (!sig.IsValid() && !m.HasStrongCheat()) {
                        PeMetadata meta = ReadPeMetadata(fullPath);
                        std::wstring combined = meta.originalFilename + L" " + meta.internalName + L" " +
                                                meta.productName + L" " + meta.pdbPath;
                        CheatMatchResult mm = MatchCheatIndicators(combined);
                        if (mm.HasStrongCheat()) {
                            m.strongNames.insert(m.strongNames.end(), mm.strongNames.begin(), mm.strongNames.end());
                            m.Deduplicate();
                            peMetaHint = " [метаданные PE: " + WideToUtf8(meta.originalFilename.empty() ? meta.pdbPath : meta.originalFilename) + "]";
                        }
                        if (cleanerHit.empty()) {
                            cleanerHit = MatchCleanerOrSpoofer(combined);
                        }
                    }
                }

                const bool signedLegitAdmin = IsSignedLegitimateAdminTool(cleanerHit, sig);

                int risk = -1;
                if (m.HasStrongCheat()) {
                    risk = 2;
                } else if (!m.strongKeywords.empty() || !m.shortNames.empty()) {
                    risk = 1;
                } else if (!cleanerHit.empty()) {
                    risk = signedLegitAdmin ? 0 : 1;
                } else if (m.genericKeywords.size() >= 2) {
                    risk = 0; // общие слова остаются строго Info-уровнем
                }
                if (risk < 0) {
                    continue;
                }

                if (sigChecked && sig.IsValid() && risk < 2 && cleanerHit.empty()) {
                    continue;
                }

                NonLuaArtifactInfo rtInfo;
                const bool isScr = IsScriptExtension(ext) && ext != L".lua";
                if ((isNativeBin && !sig.IsValid()) || isScr || ext == L".jar") {
                    rtInfo = InspectNonLuaArtifact(fullPath, isScr);
                    if (rtInfo.hasCheatApiCombo) {
                        if (rtInfo.isHighConfidence) {
                            risk = 2;
                        } else if (risk < 1) {
                            risk = 1;
                        }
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
                m.Deduplicate();
                f.matches = std::move(m);
                f.riskLevel = risk;
                f.reason = FormatUserFileReason(f.matches, cleanerHit, rtInfo, peMetaHint, driveLabel, risk, signedLegitAdmin);
                res.findings.push_back(std::move(f));
            } while (FindNextFileW(hFind.Get(), &fd));
        }

        if (hitLimit || hitDepthLimit) {
            res.truncated = true;
        }
        if (hitLimit) {
            res.warnings.push_back("На диске " + WideToUtf8(drive) + " достигнут лимит " +
                                   std::to_string(kMaxEntriesPerDrive) + " элементов — сканирование диска усечено.");
        }
        if (hitDepthLimit) {
            res.warnings.push_back("На диске " + WideToUtf8(drive) + " достигнута максимальная глубина " +
                                   std::to_string(kMaxDepth) + " — более глубокие каталоги не обходились.");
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

    auto scanChromiumRoot = [&](const std::wstring& browserName, const std::wstring& userDataDir, bool directProfile) {
        if (userDataDir.empty() || !DirectoryExists(userDataDir)) {
            return;
        }
        if (directProfile) {
            std::wstring db = userDataDir + L"\\History";
            if (FileExists(db)) {
                ++res.profilesScanned;
                ScanSingleHistoryDb(sqlite, db, browserName, L"Default", false, agg, res.downloads, res.warnings, res.clearedProfiles);
            }
            return;
        }
        std::error_code ec;
        fs::directory_iterator it(userDataDir, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            ec.clear();
            return;
        }
        fs::directory_iterator end;
        for (; it != end; ec.clear(), it.increment(ec)) {
            if (ec) {
                ec.clear();
                continue;
            }
            ec.clear();
            if (!it->is_directory(ec) || ec) {
                ec.clear();
                continue;
            }
            std::wstring profile = it->path().filename().wstring();
            std::wstring db = it->path().wstring() + L"\\History";
            // Сканируем любой подкаталог с файлом History (Default, Profile N, Guest Profile, System Profile и др.)
            if (FileExists(db)) {
                ++res.profilesScanned;
                ScanSingleHistoryDb(sqlite, db, browserName, profile, false, agg, res.downloads, res.warnings, res.clearedProfiles);
            }
        }
    };

    auto scanFirefoxRoot = [&](const std::wstring& browserName, const std::wstring& profilesDir) {
        if (profilesDir.empty() || !DirectoryExists(profilesDir)) {
            return;
        }
        std::error_code ec;
        fs::directory_iterator it(profilesDir, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            ec.clear();
            return;
        }
        fs::directory_iterator end;
        for (; it != end; ec.clear(), it.increment(ec)) {
            if (ec) {
                ec.clear();
                continue;
            }
            ec.clear();
            if (!it->is_directory(ec) || ec) {
                ec.clear();
                continue;
            }
            std::wstring profile = it->path().filename().wstring();
            std::wstring db = it->path().wstring() + L"\\places.sqlite";
            if (FileExists(db)) {
                ++res.profilesScanned;
                ScanSingleHistoryDb(sqlite, db, browserName, profile, true, agg, res.downloads, res.warnings, res.clearedProfiles);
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
