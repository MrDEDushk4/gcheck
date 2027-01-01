#include "utils.hpp"
#include "embedded_baselines.hpp"
#include "repo_config.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace gmc {

namespace {

namespace fs = std::filesystem;

bool g_colorsEnabled = false;

std::string BytesToHex(const unsigned char* data, size_t size) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.resize(size * 2);
    for (size_t i = 0; i < size; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0xF];
        out[i * 2 + 1] = kHex[data[i] & 0xF];
    }
    return out;
}

std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        --end;
    }
    return s.substr(start, end - start);
}

void StripUtf8Bom(std::string& line) {
    if (line.size() >= 3 &&
        static_cast<unsigned char>(line[0]) == 0xEF &&
        static_cast<unsigned char>(line[1]) == 0xBB &&
        static_cast<unsigned char>(line[2]) == 0xBF) {
        line.erase(0, 3);
    }
}

bool IsHex64(const std::string& s) {
    if (s.size() != 64) {
        return false;
    }
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) {
            return false;
        }
    }
    return true;
}

std::wstring UnescapeVdfPath(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size() && raw[i + 1] == '\\') {
            out.push_back('\\');
            ++i;
        } else {
            out.push_back(raw[i]);
        }
    }
    return NormalizePath(Utf8ToWide(out));
}

bool ExtractVdfKeyValue(const std::string& line, const std::string& key, std::string& outValue) {
    std::string token = "\"" + key + "\"";
    size_t keyPos = line.find(token);
    if (keyPos == std::string::npos) {
        return false;
    }
    size_t firstQuote = line.find('"', keyPos + token.size());
    if (firstQuote == std::string::npos) {
        return false;
    }
    size_t secondQuote = line.find('"', firstQuote + 1);
    if (secondQuote == std::string::npos) {
        return false;
    }
    outValue = line.substr(firstQuote + 1, secondQuote - firstQuote - 1);
    return true;
}

std::string NormalizeBranchName(const std::string& raw) {
    std::string lower = ToLowerAscii(TrimAscii(raw));
    if (lower.empty() || lower == "none" || lower == "default") {
        return "public";
    }
    if (lower == "chromium" || lower == "x64") {
        return "x86-64";
    }
    return lower;
}

} // namespace

std::string WideToUtf8(const std::wstring& wstr) {
    if (wstr.empty()) {
        return {};
    }
    int sizeNeeded = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), static_cast<int>(wstr.size()), nullptr, 0, nullptr, nullptr);
    if (sizeNeeded <= 0) {
        return {};
    }
    std::string result(sizeNeeded, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), static_cast<int>(wstr.size()), &result[0], sizeNeeded, nullptr, nullptr);
    return result;
}

std::wstring Utf8ToWide(const std::string& str) {
    if (str.empty()) {
        return {};
    }
    int sizeNeeded = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), static_cast<int>(str.size()), nullptr, 0);
    if (sizeNeeded <= 0) {
        return {};
    }
    std::wstring result(sizeNeeded, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), static_cast<int>(str.size()), &result[0], sizeNeeded);
    return result;
}

std::wstring ToLower(std::wstring s) {
    if (!s.empty()) {
        CharLowerBuffW(&s[0], static_cast<DWORD>(s.size()));
    }
    return s;
}

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::wstring NormalizePath(const std::wstring& path) {
    std::wstring out = path;
    if (out.rfind(L"\\\\?\\", 0) == 0) {
        out = out.substr(4);
    }
    std::replace(out.begin(), out.end(), L'/', L'\\');
    while (out.size() > 3 && out.back() == L'\\') {
        out.pop_back();
    }
    return out;
}

std::wstring MakeRelativePath(const std::wstring& gameRoot, const std::wstring& fullPath) {
    std::wstring normRoot = NormalizePath(gameRoot);
    std::wstring normFull = NormalizePath(fullPath);
    if (normRoot.empty()) {
        return normFull;
    }
    std::wstring prefix = normRoot + L"\\";
    if (StartsWithInsensitive(normFull, prefix)) {
        return normFull.substr(prefix.size());
    }
    return normFull;
}

bool StartsWithInsensitive(const std::wstring& value, const std::wstring& prefix) {
    if (prefix.size() > value.size()) {
        return false;
    }
    return ToLower(value.substr(0, prefix.size())) == ToLower(prefix);
}

bool ContainsInsensitive(const std::wstring& value, const std::wstring& needle) {
    if (needle.empty()) {
        return true;
    }
    return ToLower(value).find(ToLower(needle)) != std::wstring::npos;
}

std::string ComputeFileSha256(const std::wstring& filePath) {
    HANDLE file = CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr
    );
    if (file == INVALID_HANDLE_VALUE) {
        return {};
    }

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string hexResult;

    DWORD objectSize = 0;
    DWORD dataSize = 0;
    DWORD hashSize = 0;
    std::vector<unsigned char> hashObject;
    std::vector<unsigned char> hashValue;
    std::vector<unsigned char> buffer(64 * 1024);

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        goto cleanup;
    }
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize), sizeof(DWORD), &dataSize, 0) != 0) {
        goto cleanup;
    }
    if (BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize), sizeof(DWORD), &dataSize, 0) != 0) {
        goto cleanup;
    }

    hashObject.resize(objectSize);
    hashValue.resize(hashSize);

    if (BCryptCreateHash(alg, &hash, hashObject.data(), objectSize, nullptr, 0, 0) != 0) {
        goto cleanup;
    }

    for (;;) {
        DWORD bytesRead = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &bytesRead, nullptr)) {
            goto cleanup;
        }
        if (bytesRead == 0) {
            break;
        }
        if (BCryptHashData(hash, buffer.data(), bytesRead, 0) != 0) {
            goto cleanup;
        }
    }

    if (BCryptFinishHash(hash, hashValue.data(), hashSize, 0) == 0) {
        hexResult = BytesToHex(hashValue.data(), hashValue.size());
    }

cleanup:
    if (hash) {
        BCryptDestroyHash(hash);
    }
    if (alg) {
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    CloseHandle(file);
    return hexResult;
}

bool FileExists(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool DirectoryExists(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::wstring GetExecutableDirectory() {
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0) {
        return {};
    }
    return NormalizePath(fs::path(buf).parent_path().wstring());
}

void EnableConsoleColors() {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD mode = 0;
    if (GetConsoleMode(out, &mode)) {
        g_colorsEnabled = (SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0);
    }
}

void PrintColored(Color color, const std::string& text) {
    if (!g_colorsEnabled || color == Color::Default) {
        std::fwrite(text.data(), 1, text.size(), stdout);
        return;
    }

    const char* code = "\x1b[0m";
    switch (color) {
        case Color::Green:   code = "\x1b[92m"; break;
        case Color::Yellow:  code = "\x1b[93m"; break;
        case Color::Red:     code = "\x1b[91m"; break;
        case Color::Cyan:    code = "\x1b[96m"; break;
        case Color::Gray:    code = "\x1b[90m"; break;
        case Color::Magenta: code = "\x1b[95m"; break;
        default:             code = "\x1b[0m";  break;
    }

    std::fwrite(code, 1, std::strlen(code), stdout);
    std::fwrite(text.data(), 1, text.size(), stdout);
    std::fwrite("\x1b[0m", 1, 4, stdout);
}

std::wstring DetectSteamPath() {
    wchar_t buf[MAX_PATH * 2] = {};
    DWORD size = sizeof(buf);
    DWORD type = 0;

    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath", RRF_RT_REG_SZ, &type, buf, &size) == ERROR_SUCCESS) {
        std::wstring path = NormalizePath(buf);
        if (DirectoryExists(path)) {
            return path;
        }
    }

    size = sizeof(buf);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Valve\\Steam", L"InstallPath", RRF_RT_REG_SZ, &type, buf, &size) == ERROR_SUCCESS) {
        std::wstring path = NormalizePath(buf);
        if (DirectoryExists(path)) {
            return path;
        }
    }

    const std::vector<std::wstring> fallbacks = {
        L"C:\\Program Files (x86)\\Steam",
        L"D:\\Steam",
        L"E:\\Steam"
    };
    for (const auto& candidate : fallbacks) {
        if (DirectoryExists(candidate)) {
            return candidate;
        }
    }
    return {};
}

std::wstring DetectGmodInstallPath(const std::wstring& steamPath) {
    if (steamPath.empty()) {
        return {};
    }

    std::vector<std::wstring> libraries;
    libraries.push_back(steamPath);

    std::wstring vdfPath = steamPath + L"\\steamapps\\libraryfolders.vdf";
    std::ifstream file(vdfPath);
    if (file.is_open()) {
        std::string line;
        while (std::getline(file, line)) {
            std::string rawPath;
            if (ExtractVdfKeyValue(line, "path", rawPath)) {
                std::wstring libPath = UnescapeVdfPath(rawPath);
                if (!libPath.empty()) {
                    libraries.push_back(libPath);
                }
            }
        }
    }

    for (const auto& lib : libraries) {
        std::wstring candidate = lib + L"\\steamapps\\common\\GarrysMod";
        bool hasGmodContent = DirectoryExists(candidate + L"\\garrysmod") &&
                              (DirectoryExists(candidate + L"\\bin") ||
                               FileExists(candidate + L"\\gmod.exe") ||
                               FileExists(candidate + L"\\hl2.exe") ||
                               FileExists(candidate + L"\\bin\\win64\\gmod.exe"));
        if (hasGmodContent) {
            return NormalizePath(candidate);
        }
    }

    return {};
}

GmodBranchInfo DetectGmodBranch(const std::wstring& gameRoot) {
    GmodBranchInfo info;
    if (gameRoot.empty()) {
        return info;
    }

    info.hasWin64 = FileExists(gameRoot + L"\\bin\\win64\\gmod.exe");

    // 1. Читаем garrysmod\steam.inf (PatchVersion)
    {
        std::ifstream steamInf(gameRoot + L"\\garrysmod\\steam.inf");
        if (steamInf.is_open()) {
            std::string line;
            while (std::getline(steamInf, line)) {
                std::string trimmed = TrimAscii(line);
                if (trimmed.rfind("PatchVersion=", 0) == 0) {
                    info.patchVersion = TrimAscii(trimmed.substr(13));
                    break;
                }
            }
        }
    }

    // 2. Читаем garrysmod\garrysmod.ver (дата сборки и ветка на 3-й строке)
    std::string verFileBranch;
    {
        std::ifstream verFile(gameRoot + L"\\garrysmod\\garrysmod.ver");
        if (verFile.is_open()) {
            std::string line1, line2, line3;
            std::getline(verFile, line1);
            std::getline(verFile, line2);
            std::getline(verFile, line3);
            info.verDate = TrimAscii(line1);
            verFileBranch = TrimAscii(line3);
        }
    }

    // 3. Читаем Steam appmanifest_4000.acf (buildid и BetaKey)
    bool foundManifest = false;
    std::string mountedBetaKey;
    std::string userBetaKey;
    {
        fs::path rootPath(gameRoot);
        // Обычная структура: <SteamLibrary>\steamapps\common\GarrysMod
        fs::path manifestPath = rootPath.parent_path().parent_path() / L"appmanifest_4000.acf";
        std::ifstream acf(manifestPath);
        if (acf.is_open()) {
            foundManifest = true;
            std::string section;
            std::string prevLine;
            int braceDepth = 0;
            std::string line;
            while (std::getline(acf, line)) {
                std::string trimmed = TrimAscii(line);
                if (trimmed == "{") {
                    ++braceDepth;
                    if (braceDepth == 2) {
                        if (prevLine == "\"MountedConfig\"") section = "MountedConfig";
                        else if (prevLine == "\"UserConfig\"") section = "UserConfig";
                        else section.clear();
                    }
                    prevLine = trimmed;
                    continue;
                }
                if (trimmed == "}") {
                    if (braceDepth == 2) {
                        section.clear();
                    }
                    if (braceDepth > 0) --braceDepth;
                    prevLine = trimmed;
                    continue;
                }

                std::string value;
                if (braceDepth == 1 && ExtractVdfKeyValue(trimmed, "buildid", value)) {
                    info.buildId = value;
                } else if (section == "MountedConfig" && ExtractVdfKeyValue(trimmed, "BetaKey", value)) {
                    mountedBetaKey = value;
                } else if (section == "UserConfig" && ExtractVdfKeyValue(trimmed, "BetaKey", value)) {
                    userBetaKey = value;
                }
                prevLine = trimmed;
            }
        }
    }

    if (foundManifest) {
        if (!mountedBetaKey.empty()) {
            info.branch = NormalizeBranchName(mountedBetaKey);
        } else if (!userBetaKey.empty()) {
            info.branch = NormalizeBranchName(userBetaKey);
        } else {
            // Если appmanifest_4000.acf найден, но BetaKey отсутствует/пустой — это ветка public.
            // (В garrysmod.ver на public бывает записано "prerelease", поэтому здесь ему не доверяем.)
            info.branch = "public";
        }
        info.source = "appmanifest_4000.acf";
    } else if (!verFileBranch.empty()) {
        info.branch = NormalizeBranchName(verFileBranch);
        info.source = "garrysmod.ver";
    } else if (info.hasWin64) {
        info.branch = "x86-64";
        info.source = "autodetect (bin\\win64)";
    } else {
        info.branch = "public";
        info.source = "autodetect";
    }

    return info;
}

std::string FormatBranchLabel(const GmodBranchInfo& info) {
    std::ostringstream oss;
    oss << info.branch;
    if (info.branch == "public") {
        oss << " (стандартная)";
    } else if (info.branch == "x86-64") {
        oss << " (Chromium 64-bit)";
    }
    if (!info.buildId.empty()) {
        oss << " | buildid: " << info.buildId;
    }
    if (!info.patchVersion.empty()) {
        oss << " | PatchVersion: " << info.patchVersion;
    }
    return oss.str();
}

bool Whitelist::IsWhitelisted(const std::wstring& normalizedPath, const std::string& sha256Lower) const {
    if (!sha256Lower.empty()) {
        for (const auto& h : sha256Hashes) {
            if (h == sha256Lower) {
                return true;
            }
        }
    }
    std::wstring lowerPath = ToLower(normalizedPath);
    for (const auto& p : paths) {
        if (p == lowerPath) {
            return true;
        }
    }
    return false;
}

Whitelist LoadWhitelist(const std::wstring& filePath, bool& loaded) {
    Whitelist wl;
    loaded = false;

    std::ifstream file(filePath);
    if (!file.is_open()) {
        return wl;
    }

    loaded = true;
    std::string line;
    bool firstLine = true;
    while (std::getline(file, line)) {
        if (firstLine) {
            StripUtf8Bom(line);
            firstLine = false;
        }

        std::string trimmed = TrimAscii(line);
        if (trimmed.empty() || trimmed[0] == '#') {
            continue;
        }

        if (IsHex64(trimmed)) {
            wl.sha256Hashes.push_back(ToLowerAscii(trimmed));
        } else {
            wl.paths.push_back(ToLower(NormalizePath(Utf8ToWide(trimmed))));
        }
    }
    return wl;
}

BaselineMatch BranchBaseline::Check(const std::wstring& relPath, const std::string& sha256Lower) const {
    if (!loaded || relPath.empty()) {
        return BaselineMatch::NotInBaseline;
    }
    std::wstring key = ToLower(NormalizePath(relPath));
    auto it = relPathToHash.find(key);
    if (it == relPathToHash.end()) {
        return BaselineMatch::NotInBaseline;
    }
    if (!sha256Lower.empty() && ToLowerAscii(sha256Lower) == it->second) {
        return BaselineMatch::Match;
    }
    return BaselineMatch::Mismatch;
}

namespace {

BranchBaseline ParseBaselineStream(std::istream& stream, const std::wstring& sourceLabel, bool isEmbedded) {
    BranchBaseline bl;
    bl.loaded = true;
    bl.embedded = isEmbedded;
    bl.sourcePath = sourceLabel;

    std::string line;
    bool firstLine = true;
    while (std::getline(stream, line)) {
        if (firstLine) {
            StripUtf8Bom(line);
            firstLine = false;
        }
        std::string trimmed = TrimAscii(line);
        if (trimmed.empty()) {
            continue;
        }
        if (trimmed[0] == '#') {
            if (trimmed.rfind("# branch=", 0) == 0) {
                bl.branch = TrimAscii(trimmed.substr(9));
            } else if (trimmed.rfind("# buildid=", 0) == 0) {
                bl.buildId = TrimAscii(trimmed.substr(10));
            }
            continue;
        }

        size_t sep = trimmed.find_first_of(" \t");
        if (sep == std::string::npos) {
            continue;
        }
        std::string hash = trimmed.substr(0, sep);
        std::string relUtf8 = TrimAscii(trimmed.substr(sep + 1));
        if (!IsHex64(hash) || relUtf8.empty()) {
            continue;
        }

        std::wstring relKey = ToLower(NormalizePath(Utf8ToWide(relUtf8)));
        bl.relPathToHash[relKey] = ToLowerAscii(hash);
    }

    return bl;
}

DWORD RvaToFileOffsetHelper(DWORD rva, const IMAGE_SECTION_HEADER* secs, WORD numSecs) {
    for (WORD i = 0; i < numSecs; ++i) {
        DWORD va = secs[i].VirtualAddress;
        DWORD size = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (rva >= va && rva < va + size) {
            DWORD delta = rva - va;
            if (delta < secs[i].SizeOfRawData) {
                return secs[i].PointerToRawData + delta;
            }
            return 0;
        }
    }
    return 0;
}

std::wstring QueryVersionString(const void* verData, const wchar_t* langCodePage, const wchar_t* key) {
    wchar_t subBlock[128] = {};
    swprintf_s(subBlock, L"\\StringFileInfo\\%s\\%s", langCodePage, key);
    wchar_t* val = nullptr;
    UINT len = 0;
    if (VerQueryValueW(verData, subBlock, reinterpret_cast<LPVOID*>(&val), &len) && val && len > 0) {
        std::wstring out(val, len);
        while (!out.empty() && out.back() == L'\0') out.pop_back();
        return out;
    }
    return {};
}

} // namespace

BranchBaseline LoadBranchBaseline(const std::wstring& filePath) {
    std::ifstream file(filePath);
    if (!file.is_open()) {
        return BranchBaseline{};
    }
    return ParseBaselineStream(file, filePath, false);
}

BranchBaseline LoadEmbeddedBranchBaseline(const std::string& branch) {
    const char* raw = GetEmbeddedBaselineText(branch);
    if (!raw) {
        return BranchBaseline{};
    }
    std::istringstream iss(raw);
    return ParseBaselineStream(iss, L"[вшита] " + Utf8ToWide(branch), true);
}

BranchBaseline FetchBranchBaselineFromGithub(
    const std::wstring& repoUrl,
    const std::wstring& gitBranch,
    const std::string& gmodBranch,
    std::string& outError
) {
    outError.clear();
    std::wstring rawUrl = BuildGithubRawBaselineUrl(repoUrl, gitBranch, gmodBranch);
    if (rawUrl.empty()) {
        outError = "Некорректный URL GitHub-репозитория (ожидается https://github.com/<user>/<repo>).";
        return BranchBaseline{};
    }

    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    if (!WinHttpCrackUrl(rawUrl.c_str(), 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS) {
        outError = "Не удалось разобрать HTTPS URL базы GitHub.";
        return BranchBaseline{};
    }

    HINTERNET hSession = WinHttpOpen(L"gcheck/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        outError = "WinHttpOpen failed.";
        return BranchBaseline{};
    }
    WinHttpSetTimeouts(hSession, 4000, 4000, 4000, 5000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    HINTERNET hRequest = hConnect ? WinHttpOpenRequest(hConnect, L"GET", path, nullptr,
                                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                       WINHTTP_FLAG_SECURE) : nullptr;
    std::string body;
    DWORD statusCode = 0;
    if (hRequest && WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                       WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD sz = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &sz, WINHTTP_NO_HEADER_INDEX);
        if (statusCode == 200) {
            constexpr size_t kMaxBaselineBytes = 512 * 1024;
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0 && body.size() < kMaxBaselineBytes) {
                size_t toRead = std::min<size_t>(avail, kMaxBaselineBytes - body.size());
                std::string chunk(toRead, '\0');
                DWORD got = 0;
                if (!WinHttpReadData(hRequest, &chunk[0], static_cast<DWORD>(toRead), &got) || got == 0) break;
                chunk.resize(got);
                body += chunk;
            }
        } else {
            outError = "GitHub вернул HTTP " + std::to_string(statusCode) + " для " + gmodBranch + ".txt";
        }
    } else {
        outError = "Не удалось загрузить базу с GitHub (офлайн или таймаут).";
    }

    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    if (statusCode != 200 || body.empty()) {
        return BranchBaseline{};
    }

    std::istringstream iss(body);
    BranchBaseline bl = ParseBaselineStream(iss, L"[GitHub] " + Utf8ToWide(gmodBranch), false);
    if (bl.relPathToHash.empty()) {
        outError = "Файл базы на GitHub не содержит валидных SHA-256 записей.";
        return BranchBaseline{};
    }
    bl.fromGithub = true;
    return bl;
}

BranchBaseline LoadBestBranchBaseline(
    const std::string& branch,
    std::string& outError
) {
    outError.clear();
    // Строго фиксированный GitHub-репозиторий (без переопределения URL и без загрузки локальных файлов базы).
    const std::wstring fixedRepo(kGithubRepoUrl);
    if (!fixedRepo.empty()) {
        return FetchBranchBaselineFromGithub(fixedRepo, kGithubGitBranch, branch, outError);
    }
    // Пока URL в src/repo_config.hpp не задан при сборке — используем только вшитую в .exe базу.
    BranchBaseline emb = LoadEmbeddedBranchBaseline(branch);
    if (emb.loaded) {
        return emb;
    }
    outError = "Эталонная база для ветки [" + branch + "] отсутствует (URL GitHub не задан при сборке).";
    return BranchBaseline{};
}

namespace {

std::string NormalizeVersionTag(std::string v) {
    v = TrimAscii(v);
    if (!v.empty() && (v[0] == 'v' || v[0] == 'V')) {
        v.erase(0, 1);
    }
    return TrimAscii(v);
}

bool ExtractJsonStringField(const std::string& json, const std::string& key, std::string& outVal) {
    outVal.clear();
    std::string token = "\"" + key + "\"";
    size_t pos = json.find(token);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + token.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) ++pos;
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    std::string val;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '"') {
            outVal = std::move(val);
            return true;
        }
        if (c == '\\' && pos < json.size()) {
            char esc = json[pos++];
            if (esc == '"' || esc == '\\' || esc == '/') val.push_back(esc);
            else if (esc == 'n') val.push_back('\n');
            else if (esc == 'r') val.push_back('\r');
            else if (esc == 't') val.push_back('\t');
            else val.push_back(esc);
        } else {
            val.push_back(c);
        }
    }
    return false;
}

} // namespace

UpdateCheckResult CheckForGithubUpdate(const std::string& currentVersion) {
    UpdateCheckResult res;
    res.localVersion = NormalizeVersionTag(currentVersion.empty() ? std::string(kAppVersionAscii) : currentVersion);
    std::wstring apiUrl = BuildGithubLatestReleaseApiUrl(kGithubRepoUrl);
    if (apiUrl.empty()) {
        res.error = "GitHub URL не задан.";
        return res;
    }

    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    if (!WinHttpCrackUrl(apiUrl.c_str(), 0, 0, &uc) || uc.nScheme != INTERNET_SCHEME_HTTPS) {
        res.error = "Некорректный API URL GitHub.";
        return res;
    }

    std::wstring ua = L"gcheck/" + Utf8ToWide(res.localVersion);
    HINTERNET hSession = WinHttpOpen(ua.c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        res.error = "WinHttpOpen failed.";
        return res;
    }
    WinHttpSetTimeouts(hSession, 3000, 3000, 4000, 4000);

    HINTERNET hConnect = WinHttpConnect(hSession, host, uc.nPort, 0);
    HINTERNET hRequest = hConnect ? WinHttpOpenRequest(hConnect, L"GET", path, nullptr,
                                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                       WINHTTP_FLAG_SECURE) : nullptr;
    const wchar_t* hdr = L"Accept: application/vnd.github+json\r\n";
    DWORD statusCode = 0;
    std::string body;
    if (hRequest &&
        WinHttpSendRequest(hRequest, hdr, static_cast<DWORD>(-1),
                           WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr)) {
        DWORD sz = sizeof(statusCode);
        WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &sz, WINHTTP_NO_HEADER_INDEX);
        if (statusCode == 200) {
            constexpr size_t kMaxJson = 128 * 1024;
            DWORD avail = 0;
            while (WinHttpQueryDataAvailable(hRequest, &avail) && avail > 0 && body.size() < kMaxJson) {
                size_t toRead = std::min<size_t>(avail, kMaxJson - body.size());
                std::string chunk(toRead, '\0');
                DWORD got = 0;
                if (!WinHttpReadData(hRequest, &chunk[0], static_cast<DWORD>(toRead), &got) || got == 0) break;
                chunk.resize(got);
                body += chunk;
            }
        } else {
            res.error = "GitHub HTTP " + std::to_string(statusCode);
        }
    } else {
        res.error = "офлайн или таймаут";
    }

    if (hRequest) WinHttpCloseHandle(hRequest);
    if (hConnect) WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);

    if (statusCode != 200 || body.empty()) return res;

    std::string tagRaw;
    if (!ExtractJsonStringField(body, "tag_name", tagRaw)) {
        res.error = "В ответе GitHub отсутствует tag_name.";
        return res;
    }
    res.remoteVersion = NormalizeVersionTag(tagRaw);
    if (res.remoteVersion.empty()) {
        res.error = "Пустой tag_name на GitHub.";
        return res;
    }

    std::string htmlUrl;
    if (ExtractJsonStringField(body, "html_url", htmlUrl) && htmlUrl.rfind("https://github.com/", 0) == 0) {
        res.releaseUrl = std::move(htmlUrl);
    } else {
        res.releaseUrl = WideToUtf8(BuildGithubReleasesPageUrl(kGithubRepoUrl));
    }

    res.checked = true;
    res.updateAvailable = (res.remoteVersion != res.localVersion);
    return res;
}

std::string ComputeBufferSha256(const void* data, size_t size) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string hexResult;
    DWORD objectSize = 0, dataSize = 0, hashSize = 0;
    std::vector<unsigned char> hashObject, hashValue;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) goto cleanup;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize), sizeof(DWORD), &dataSize, 0) != 0) goto cleanup;
    if (BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize), sizeof(DWORD), &dataSize, 0) != 0) goto cleanup;
    hashObject.resize(objectSize);
    hashValue.resize(hashSize);
    if (BCryptCreateHash(alg, &hash, hashObject.data(), objectSize, nullptr, 0, 0) != 0) goto cleanup;
    if (size > 0 && data) {
        if (BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<void*>(data)), static_cast<ULONG>(size), 0) != 0) goto cleanup;
    }
    if (BCryptFinishHash(hash, hashValue.data(), hashSize, 0) == 0) {
        hexResult = BytesToHex(hashValue.data(), hashValue.size());
    }
cleanup:
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return hexResult;
}

std::string ComputeSelfExeSha256() {
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD len = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0) return {};
    return ComputeFileSha256(std::wstring(buf, len));
}

bool FileStartsWithPeMagic(const std::wstring& filePath) {
    HANDLE h = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    unsigned char buf[1024] = {};
    DWORD readBytes = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf), &readBytes, nullptr);
    CloseHandle(h);
    if (!ok || readBytes < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > readBytes) {
        return false;
    }
    DWORD ntSig = *reinterpret_cast<const DWORD*>(buf + dos->e_lfanew);
    return ntSig == IMAGE_NT_SIGNATURE;
}

PeMetadata ReadPeMetadata(const std::wstring& filePath) {
    PeMetadata meta;
    if (!FileExists(filePath)) return meta;

    // 1. VersionInfo (OriginalFilename, InternalName, ProductName, FileDescription)
    DWORD dummy = 0;
    DWORD verSize = GetFileVersionInfoSizeW(filePath.c_str(), &dummy);
    if (verSize > 0 && verSize < 2 * 1024 * 1024) {
        std::vector<BYTE> verBuf(verSize);
        if (GetFileVersionInfoW(filePath.c_str(), 0, verSize, verBuf.data())) {
            struct LangCp { WORD lang; WORD cp; };
            LangCp* trans = nullptr;
            UINT transBytes = 0;
            wchar_t lcp[32] = L"040904b0";
            if (VerQueryValueW(verBuf.data(), L"\\VarFileInfo\\Translation",
                               reinterpret_cast<LPVOID*>(&trans), &transBytes) &&
                trans && transBytes >= sizeof(LangCp)) {
                swprintf_s(lcp, L"%04x%04x", trans[0].lang, trans[0].cp);
            }
            meta.originalFilename = QueryVersionString(verBuf.data(), lcp, L"OriginalFilename");
            meta.internalName = QueryVersionString(verBuf.data(), lcp, L"InternalName");
            meta.productName = QueryVersionString(verBuf.data(), lcp, L"ProductName");
            meta.fileDescription = QueryVersionString(verBuf.data(), lcp, L"FileDescription");
            if (meta.originalFilename.empty()) meta.originalFilename = QueryVersionString(verBuf.data(), L"040904e4", L"OriginalFilename");
            if (meta.originalFilename.empty()) meta.originalFilename = QueryVersionString(verBuf.data(), L"041904b0", L"OriginalFilename");
        }
    }

    // 2. Debug Directory -> CodeView RSDS PDB path
    HANDLE h = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return meta;
    LARGE_INTEGER fsize = {};
    if (!GetFileSizeEx(h, &fsize) || fsize.QuadPart < 0x100 || fsize.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return meta;
    }

    // Читаем только заголовки (первые 8 КБ) и потом нужный кусок debug directory
    std::vector<BYTE> hdr(std::min<size_t>(static_cast<size_t>(fsize.QuadPart), 8192));
    DWORD readBytes = 0;
    if (!ReadFile(h, hdr.data(), static_cast<DWORD>(hdr.size()), &readBytes, nullptr) ||
        readBytes < sizeof(IMAGE_DOS_HEADER)) {
        CloseHandle(h);
        return meta;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > readBytes) {
        CloseHandle(h);
        return meta;
    }
    DWORD ntOff = static_cast<DWORD>(dos->e_lfanew);
    if (*reinterpret_cast<const DWORD*>(hdr.data() + ntOff) != IMAGE_NT_SIGNATURE) {
        CloseHandle(h);
        return meta;
    }

    const auto* fh = reinterpret_cast<const IMAGE_FILE_HEADER*>(hdr.data() + ntOff + sizeof(DWORD));
    DWORD optOff = ntOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (optOff + fh->SizeOfOptionalHeader + fh->NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > readBytes) {
        meta.isValidPe = true;
        CloseHandle(h);
        return meta;
    }

    meta.isValidPe = true;
    WORD optMagic = *reinterpret_cast<const WORD*>(hdr.data() + optOff);
    IMAGE_DATA_DIRECTORY dbgDir = {};
    if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && fh->SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER64)) {
        dbgDir = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(hdr.data() + optOff)->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && fh->SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER32)) {
        dbgDir = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(hdr.data() + optOff)->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    }

    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(hdr.data() + optOff + fh->SizeOfOptionalHeader);
    if (dbgDir.VirtualAddress != 0 && dbgDir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY) && dbgDir.Size <= 4096) {
        DWORD dbgOff = RvaToFileOffsetHelper(dbgDir.VirtualAddress, secs, fh->NumberOfSections);
        if (dbgOff > 0 && dbgOff + dbgDir.Size <= static_cast<DWORD>(fsize.QuadPart)) {
            std::vector<BYTE> dbgBuf(dbgDir.Size);
            LARGE_INTEGER pos = {};
            pos.QuadPart = dbgOff;
            if (SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) &&
                ReadFile(h, dbgBuf.data(), dbgDir.Size, &readBytes, nullptr) &&
                readBytes >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
                size_t count = readBytes / sizeof(IMAGE_DEBUG_DIRECTORY);
                const auto* dirs = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(dbgBuf.data());
                for (size_t i = 0; i < count; ++i) {
                    if (dirs[i].Type == IMAGE_DEBUG_TYPE_CODEVIEW &&
                        dirs[i].SizeOfData >= 24 && dirs[i].SizeOfData <= 1024 &&
                        dirs[i].PointerToRawData > 0 &&
                        dirs[i].PointerToRawData + dirs[i].SizeOfData <= static_cast<DWORD>(fsize.QuadPart)) {
                        std::vector<BYTE> cv(dirs[i].SizeOfData);
                        pos.QuadPart = dirs[i].PointerToRawData;
                        if (SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) &&
                            ReadFile(h, cv.data(), dirs[i].SizeOfData, &readBytes, nullptr) &&
                            readBytes >= 25 && std::memcmp(cv.data(), "RSDS", 4) == 0) {
                            const char* pdb = reinterpret_cast<const char*>(cv.data() + 24);
                            size_t maxLen = readBytes - 24;
                            size_t slen = strnlen(pdb, maxLen);
                            meta.pdbPath = Utf8ToWide(std::string(pdb, slen));
                            break;
                        }
                    }
                }
            }
        }
    }

    CloseHandle(h);
    return meta;
}

std::wstring ReadRemoteProcessCommandLine(uint32_t pid) {
    struct PROCESS_BASIC_INFO_MINI {
        PVOID Reserved1;
        PVOID PebBaseAddress;
        PVOID Reserved2[2];
        ULONG_PTR UniqueProcessId;
        PVOID Reserved3;
    };
    struct UNICODE_STR_64 {
        USHORT Length;
        USHORT MaximumLength;
        ULONG Padding;
        ULONGLONG Buffer;
    };
    struct UNICODE_STR_32 {
        USHORT Length;
        USHORT MaximumLength;
        DWORD Buffer;
    };
    using NtQueryInfoProcFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!proc) return {};

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQIP = ntdll ? reinterpret_cast<NtQueryInfoProcFn>(GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;
    if (!pNtQIP) {
        CloseHandle(proc);
        return {};
    }

    BOOL isWow64 = FALSE;
    IsWow64Process(proc, &isWow64);
    SIZE_T readBytes = 0;
    std::wstring cmd;

    if (isWow64) {
        ULONG_PTR peb32 = 0;
        if (pNtQIP(proc, 26 /*ProcessWow64Information*/, &peb32, sizeof(peb32), nullptr) == 0 && peb32 != 0) {
            DWORD procParams32 = 0;
            if (ReadProcessMemory(proc, reinterpret_cast<const BYTE*>(peb32) + 0x10,
                                  &procParams32, sizeof(procParams32), &readBytes) && procParams32 != 0) {
                UNICODE_STR_32 cmdUs = {};
                if (ReadProcessMemory(proc, reinterpret_cast<const BYTE*>(static_cast<uintptr_t>(procParams32)) + 0x40,
                                      &cmdUs, sizeof(cmdUs), &readBytes) &&
                    cmdUs.Length > 0 && cmdUs.Length <= 4096 && cmdUs.Buffer != 0) {
                    cmd.resize(cmdUs.Length / sizeof(wchar_t), L'\0');
                    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(cmdUs.Buffer)),
                                           &cmd[0], cmdUs.Length, &readBytes)) {
                        cmd.clear();
                    }
                }
            }
        }
    } else {
        PROCESS_BASIC_INFO_MINI pbi = {};
        if (pNtQIP(proc, 0 /*ProcessBasicInformation*/, &pbi, sizeof(pbi), nullptr) == 0 && pbi.PebBaseAddress != nullptr) {
            ULONGLONG procParams = 0;
            if (ReadProcessMemory(proc, reinterpret_cast<const BYTE*>(pbi.PebBaseAddress) + 0x20,
                                  &procParams, sizeof(procParams), &readBytes) && procParams != 0) {
                UNICODE_STR_64 cmdUs = {};
                if (ReadProcessMemory(proc, reinterpret_cast<const BYTE*>(procParams) + 0x70,
                                      &cmdUs, sizeof(cmdUs), &readBytes) &&
                    cmdUs.Length > 0 && cmdUs.Length <= 4096 && cmdUs.Buffer != 0) {
                    cmd.resize(cmdUs.Length / sizeof(wchar_t), L'\0');
                    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(cmdUs.Buffer),
                                           &cmd[0], cmdUs.Length, &readBytes)) {
                        cmd.clear();
                    }
                }
            }
        }
    }

    CloseHandle(proc);
    return cmd;
}

std::string NonLuaArtifactInfo::FormatTags() const {
    if (runtimeTag.empty() && packerTag.empty()) return {};
    if (!runtimeTag.empty() && !packerTag.empty()) return runtimeTag + " / " + packerTag;
    return !runtimeTag.empty() ? runtimeTag : packerTag;
}

namespace {

bool ContainsAsciiOrUtf16Lower(const std::string& lowerBuf, const char* needle) {
    const size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > lowerBuf.size()) return false;
    if (lowerBuf.find(needle) != std::string::npos) return true;
    // Поиск UTF-16LE строки без лишних аллокаций (ловит строки внутри .NET #US heap и PowerShell/AHK)
    if (nlen * 2 > lowerBuf.size()) return false;
    std::string u16;
    u16.reserve(nlen * 2);
    for (size_t i = 0; i < nlen; ++i) {
        u16.push_back(needle[i]);
        u16.push_back('\0');
    }
    return lowerBuf.find(u16) != std::string::npos;
}

std::string LowerAsciiBytes(const BYTE* data, size_t len) {
    std::string out;
    out.resize(len);
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = data[i];
        out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c);
    }
    return out;
}

void AppendUniqueHit(std::vector<std::string>& list, const char* label) {
    for (const auto& existing : list) {
        if (existing == label) return;
    }
    list.emplace_back(label);
}

std::string JoinStrings(const std::vector<std::string>& items, size_t maxItems) {
    std::string out;
    size_t n = std::min(items.size(), maxItems);
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) out += ", ";
        out += items[i];
    }
    return out;
}

std::string GetSelfExePathLowerCached() {
    static std::string cached = []() {
        wchar_t buf[MAX_PATH * 4] = {};
        DWORD len = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
        return len > 0 ? ToLowerAscii(WideToUtf8(NormalizePath(std::wstring(buf, len)))) : std::string{};
    }();
    return cached;
}

} // namespace

NonLuaArtifactInfo InspectNonLuaArtifact(const std::wstring& filePath, bool isScriptFile) {
    NonLuaArtifactInfo info;
    if (filePath.empty()) return info;

    std::wstring norm = NormalizePath(filePath);
    if (ToLowerAscii(WideToUtf8(norm)) == GetSelfExePathLowerCached()) {
        return info;
    }

    fs::path p(norm);
    std::wstring ext = ToLower(p.extension().wstring());

    HANDLE h = CreateFileW(norm.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return info;

    LARGE_INTEGER fsizeLi = {};
    if (!GetFileSizeEx(h, &fsizeLi) || fsizeLi.QuadPart <= 0) {
        CloseHandle(h);
        return info;
    }
    const uint64_t fsize = static_cast<uint64_t>(fsizeLi.QuadPart);
    if (!isScriptFile && fsize > 80ULL * 1024ULL * 1024ULL) {
        CloseHandle(h);
        return info;
    }

    auto readChunk = [&](uint64_t offset, size_t maxLen) -> std::string {
        if (offset >= fsize) return {};
        size_t toRead = static_cast<size_t>(std::min<uint64_t>(maxLen, fsize - offset));
        std::vector<BYTE> raw(toRead);
        LARGE_INTEGER pos = {};
        pos.QuadPart = static_cast<LONGLONG>(offset);
        DWORD got = 0;
        if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) ||
            !ReadFile(h, raw.data(), static_cast<DWORD>(toRead), &got, nullptr) || got == 0) {
            return {};
        }
        return LowerAsciiBytes(raw.data(), got);
    };

    std::string combinedLower;
    if (isScriptFile) {
        if (ext == L".py" || ext == L".pyw" || ext == L".pyc") info.runtimeTag = "Python";
        else if (ext == L".ahk" || ext == L".ah2") info.runtimeTag = "AutoHotkey";
        else if (ext == L".au3" || ext == L".a3x") info.runtimeTag = "AutoIt";
        else if (ext == L".js" || ext == L".mjs" || ext == L".cjs" || ext == L".ts" || ext == L".jse") info.runtimeTag = "JS/TS";
        else if (ext == L".ps1" || ext == L".psm1" || ext == L".psd1") info.runtimeTag = "PowerShell";
        else if (ext == L".cs") info.runtimeTag = "C#";
        else if (ext == L".ct") info.runtimeTag = "CheatEngine Table";
        else if (ext == L".luac" || ext == L".ljbc") info.runtimeTag = "LuaJIT Bytecode";
        else if (ext == L".bat" || ext == L".cmd") info.runtimeTag = "Batch";
        else if (ext == L".vbs" || ext == L".vbe" || ext == L".hta") info.runtimeTag = "VBS/HTA";

        combinedLower = readChunk(0, 256 * 1024);
    } else if (ext == L".jar") {
        info.runtimeTag = "Java/JVM";
        combinedLower = readChunk(0, 512 * 1024);
        if (fsize > 512 * 1024) {
            uint64_t tailOff = fsize > 256 * 1024 ? (fsize - 256 * 1024) : 0;
            combinedLower += "\n" + readChunk(tailOff, 256 * 1024);
        }
    } else {
        // PE-заголовки + секции (определение .NET, упаковщиков UPX/VMP/Themida)
        std::string hdr = readChunk(0, 8192);
        if (hdr.size() >= sizeof(IMAGE_DOS_HEADER)) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr.data());
            if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) <= hdr.size()) {
                DWORD ntOff = static_cast<DWORD>(dos->e_lfanew);
                if (*reinterpret_cast<const DWORD*>(hdr.data() + ntOff) == IMAGE_NT_SIGNATURE) {
                    const auto* fh = reinterpret_cast<const IMAGE_FILE_HEADER*>(hdr.data() + ntOff + sizeof(DWORD));
                    DWORD optOff = ntOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
                    if (optOff + fh->SizeOfOptionalHeader <= hdr.size()) {
                        WORD magic = *reinterpret_cast<const WORD*>(hdr.data() + optOff);
                        if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && fh->SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER64)) {
                            const auto* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(hdr.data() + optOff);
                            if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
                                opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0) {
                                info.runtimeTag = "C#/.NET";
                            }
                        } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC && fh->SizeOfOptionalHeader >= sizeof(IMAGE_OPTIONAL_HEADER32)) {
                            const auto* opt = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(hdr.data() + optOff);
                            if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
                                opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0) {
                                info.runtimeTag = "C#/.NET";
                            }
                        }

                        DWORD secOff = optOff + fh->SizeOfOptionalHeader;
                        for (WORD i = 0; i < fh->NumberOfSections && secOff + (i + 1) * sizeof(IMAGE_SECTION_HEADER) <= hdr.size(); ++i) {
                            const auto* sec = reinterpret_cast<const IMAGE_SECTION_HEADER*>(hdr.data() + secOff + i * sizeof(IMAGE_SECTION_HEADER));
                            std::string sname(reinterpret_cast<const char*>(sec->Name), strnlen(reinterpret_cast<const char*>(sec->Name), 8));
                            sname = ToLowerAscii(sname);
                            if (sname == "upx0" || sname == "upx1") info.packerTag = "UPX";
                            else if (sname == ".vmp0" || sname == ".vmp1") info.packerTag = "VMProtect";
                            else if (sname == ".themida" || sname == ".winlic") info.packerTag = "Themida";
                            else if (sname == ".enigma1" || sname == ".enigma2") info.packerTag = "Enigma";
                        }
                    }
                }
            }
        }

        combinedLower = readChunk(0, 512 * 1024);
        if (fsize > 1024 * 1024) {
            combinedLower += "\n" + readChunk(fsize / 2, 512 * 1024);
        }
        if (fsize > 512 * 1024) {
            uint64_t tailOff = fsize > 512 * 1024 ? (fsize - 512 * 1024) : 0;
            combinedLower += "\n" + readChunk(tailOff, 512 * 1024);
        }

        // Определение языка / компилятора / упаковщика по содержимому
        if (info.runtimeTag.empty()) {
            if (combinedLower.find("mei\x0c\x0b\x0a\x0b\x0e") != std::string::npos ||
                combinedLower.find("pyz-00.pyz") != std::string::npos ||
                combinedLower.find("pyi-runtime-tmpdir") != std::string::npos ||
                combinedLower.find("_meipass") != std::string::npos) {
                info.runtimeTag = "PyInstaller/Python";
            } else if (combinedLower.find("__nuitka_version__") != std::string::npos ||
                       combinedLower.find("nuitka_onefile_parent") != std::string::npos) {
                info.runtimeTag = "Nuitka/Python";
            } else if (combinedLower.find(">autohotkey script<") != std::string::npos ||
                       ContainsAsciiOrUtf16Lower(combinedLower, "autohotkey.exe") ||
                       combinedLower.find("ahk_h") != std::string::npos) {
                info.runtimeTag = "AutoHotkey";
            } else if (combinedLower.find("au3!ea06") != std::string::npos ||
                       ContainsAsciiOrUtf16Lower(combinedLower, "autoit3")) {
                info.runtimeTag = "AutoIt";
            } else if (combinedLower.find("pkg_execpath") != std::string::npos ||
                       combinedLower.find("nexe~~sentinel") != std::string::npos) {
                info.runtimeTag = "Node.js (pkg/nexe)";
            } else if (combinedLower.find("electron.asar") != std::string::npos) {
                info.runtimeTag = "Electron/JS";
            } else if (combinedLower.find("go buildinfo:") != std::string::npos ||
                       combinedLower.find("runtime.goexit") != std::string::npos) {
                info.runtimeTag = "Go";
            } else if (combinedLower.find("/rustc/") != std::string::npos ||
                       combinedLower.find("rust_begin_unwind") != std::string::npos) {
                info.runtimeTag = "Rust";
            } else if (combinedLower.find("stdlib_system.nim") != std::string::npos ||
                       combinedLower.find("nimbase") != std::string::npos) {
                info.runtimeTag = "Nim";
            } else if (ext == L".pyd") {
                info.runtimeTag = "Python (.pyd)";
            }
        }
        if (info.packerTag.empty()) {
            if (combinedLower.find("confuserex") != std::string::npos) info.packerTag = "ConfuserEx";
            else if (combinedLower.find("smartassembly") != std::string::npos) info.packerTag = "SmartAssembly";
            else if (combinedLower.find("costura.fody") != std::string::npos) info.packerTag = "Costura.Fody";
        }
    }

    CloseHandle(h);
    if (combinedLower.empty()) return info;

    // 1. Цель: Garry's Mod / Source Engine
    std::vector<std::string> targets;
    static const char* kGameTargets[] = {
        "gmod.exe", "hl2.exe", "garry's mod", "garrysmod", "lua_shared.dll",
        "dwlocalplayer", "dwentitylist", "viewmatrix"
    };
    for (const char* t : kGameTargets) {
        if (ContainsAsciiOrUtf16Lower(combinedLower, t)) AppendUniqueHit(targets, t);
    }
    const bool hasClient = ContainsAsciiOrUtf16Lower(combinedLower, "client.dll");
    const bool hasEngine = ContainsAsciiOrUtf16Lower(combinedLower, "engine.dll");
    if (hasClient && hasEngine) {
        AppendUniqueHit(targets, "client.dll+engine.dll");
    }

    // 2. API памяти, инжекта, ввода и оверлеев (C#, Python, Rust, Go, AHK, AutoIt, Node, C++)
    std::vector<std::string> apis;
    static const char* kCheatApis[] = {
        "readprocessmemory", "writeprocessmemory", "openprocess", "virtualallocex",
        "createremotethread", "ntwritevirtualmemory", "loadlibrarya", "loadlibraryw",
        "pymem", "memory.dll", "vamemory", "memoryjs", "ffi-napi", "robotjs",
        "imgui.net", "cimgui", "sharpdx", "sendinput", "mouse_event", "keybd_event",
        "pixelsearch", "imagesearch", "dxcam", "ultralytics", "yolov", "onnxruntime",
        "getasynckeystate", "dllcall"
    };
    for (const char* a : kCheatApis) {
        if (ContainsAsciiOrUtf16Lower(combinedLower, a)) AppendUniqueHit(apis, a);
    }

    // 3. Явные чит-маркеры и известные имена внутри скрипта/бинарника
    std::vector<std::string> terms;
    static const char* kCheatTerms[] = {
        "exechack", "ignitecheat", "gmloader", "exloader", "aoshax",
        "memoriam", "chieftain", "fenixmulti", "propware", "citizenhack",
        "zepamgmod", "nightware", "metamorphosis", "hehe_crasher",
        "aimbot", "triggerbot", "colorbot", "pixelbot", "wallhack",
        "silentaim", "spinbot", "autostrafe", "bunnyhop", "norecoil",
        "fakelag", "antiaim", "speedhack", "radarhack", "chams"
    };
    for (const char* ct : kCheatTerms) {
        if (ContainsAsciiOrUtf16Lower(combinedLower, ct)) AppendUniqueHit(terms, ct);
    }

    const bool hasStrongCheatLib =
        ContainsAsciiOrUtf16Lower(combinedLower, "pymem") ||
        ContainsAsciiOrUtf16Lower(combinedLower, "memory.dll") ||
        ContainsAsciiOrUtf16Lower(combinedLower, "vamemory") ||
        ContainsAsciiOrUtf16Lower(combinedLower, "memoryjs") ||
        ContainsAsciiOrUtf16Lower(combinedLower, "imgui.net") ||
        ContainsAsciiOrUtf16Lower(combinedLower, "dwlocalplayer") ||
        ContainsAsciiOrUtf16Lower(combinedLower, "dwentitylist");

    // Cheat Engine table (.ct)
    if (ext == L".ct" && ContainsAsciiOrUtf16Lower(combinedLower, "<cheatentry>") && !targets.empty()) {
        info.hasCheatApiCombo = true;
        info.isHighConfidence = true;
        info.traitSummary = "CheatEngine table: " + JoinStrings(targets, 3);
        return info;
    }

    // Комбо 1: конкретная цель GMod/Source + (2+ API или спец-чит библиотека или явный чит-термин)
    if (!targets.empty() && (apis.size() >= 2 || hasStrongCheatLib || !terms.empty())) {
        info.hasCheatApiCombo = true;
        info.isHighConfidence = (hasStrongCheatLib || !terms.empty() || apis.size() >= 3);
        std::vector<std::string> summary = targets;
        summary.insert(summary.end(), terms.begin(), terms.end());
        summary.insert(summary.end(), apis.begin(), apis.end());
        info.traitSummary = JoinStrings(summary, 5);
        return info;
    }

    // Комбо 2 (только для скриптов .ahk/.au3/.py/.js/.ps1/.cs/.bat/.vbs/.hta): явный чит-термин + API/игровой контекст
    if (isScriptFile && !terms.empty() && (!apis.empty() || combinedLower.find("bhop") != std::string::npos)) {
        info.hasCheatApiCombo = true;
        info.isHighConfidence = (apis.size() >= 2 || terms.size() >= 2);
        std::vector<std::string> summary = terms;
        summary.insert(summary.end(), apis.begin(), apis.end());
        info.traitSummary = JoinStrings(summary, 5);
        return info;
    }

    return info;
}

bool SaveBranchBaseline(
    const std::wstring& filePath,
    const GmodBranchInfo& branchInfo,
    const std::vector<BaselineEntry>& entries,
    std::string& outError
) {
    outError.clear();
    fs::path outPath(filePath);
    std::error_code ec;
    if (outPath.has_parent_path()) {
        fs::create_directories(outPath.parent_path(), ec);
        if (ec) {
            outError = "Не удалось создать папку: " + WideToUtf8(outPath.parent_path().wstring());
            return false;
        }
    }

    std::ofstream out(filePath, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        outError = "Не удалось открыть файл для записи: " + WideToUtf8(filePath);
        return false;
    }

    std::ostringstream oss;
    oss << "# Эталонная база SHA-256 для GMod DLL Checker\n";
    oss << "# branch=" << branchInfo.branch << "\n";
    if (!branchInfo.buildId.empty()) {
        oss << "# buildid=" << branchInfo.buildId << "\n";
    }
    if (!branchInfo.patchVersion.empty()) {
        oss << "# patchVersion=" << branchInfo.patchVersion << "\n";
    }
    oss << "# created=" << GetTimestamp() << "\n";
    oss << "# Формат: <SHA-256>  <относительный путь от папки GarrysMod>\n";

    for (const auto& e : entries) {
        if (e.sha256.empty() || e.relPath.empty()) {
            continue;
        }
        oss << ToLowerAscii(e.sha256) << "  " << WideToUtf8(NormalizePath(e.relPath)) << "\n";
    }

    const std::string data = oss.str();
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    if (!out.good()) {
        outError = "Ошибка записи в файл: " + WideToUtf8(filePath);
        return false;
    }
    return true;
}

std::wstring ConvertNtDevicePathToDosPath(const std::wstring& ntPath) {
    if (ntPath.empty()) {
        return {};
    }
    wchar_t drivesBuf[512] = {};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drivesBuf)) - 1, drivesBuf);
    if (len == 0) {
        return ntPath;
    }
    for (const wchar_t* drive = drivesBuf; *drive != L'\0'; drive += wcslen(drive) + 1) {
        wchar_t driveName[3] = { drive[0], L':', L'\0' };
        wchar_t deviceName[MAX_PATH * 2] = {};
        if (QueryDosDeviceW(driveName, deviceName, static_cast<DWORD>(std::size(deviceName))) > 0) {
            std::wstring dev(deviceName);
            if (StartsWithInsensitive(ntPath, dev + L"\\")) {
                return std::wstring(driveName) + ntPath.substr(dev.size());
            }
        }
    }
    return ntPath;
}

std::string FormatFileTimeUtc(uint64_t fileTimeTicks) {
    if (fileTimeTicks == 0) {
        return {};
    }
    FILETIME ft = {};
    ft.dwLowDateTime = static_cast<DWORD>(fileTimeTicks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>((fileTimeTicks >> 32) & 0xFFFFFFFFULL);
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

std::string FormatUnixSeconds(int64_t unixSec) {
    if (unixSec <= 0) {
        return {};
    }
    constexpr uint64_t kEpochDiffTicks = 116444736000000000ULL;
    return FormatFileTimeUtc(kEpochDiffTicks + static_cast<uint64_t>(unixSec) * 10000000ULL);
}

std::string GetTimestamp() {
    SYSTEMTIME st = {};
    GetLocalTime(&st);
    char buf[32] = {};
    std::snprintf(
        buf,
        sizeof(buf),
        "%04u-%02u-%02u %02u:%02u:%02u",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond
    );
    return buf;
}

} // namespace gmc
