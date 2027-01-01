#include "utils.hpp"
#include "baseline_pubkey.hpp"
#include "embedded_baselines.hpp"
#include "repo_config.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace gmc {

namespace {

namespace fs = std::filesystem;

bool g_colorsEnabled = false;
std::atomic<uint64_t> g_tempCounter{0};

class UniqueHInternet {
public:
    UniqueHInternet() = default;
    explicit UniqueHInternet(HINTERNET h) : h_(h) {}
    ~UniqueHInternet() { Reset(); }

    UniqueHInternet(const UniqueHInternet&) = delete;
    UniqueHInternet& operator=(const UniqueHInternet&) = delete;

    UniqueHInternet(UniqueHInternet&& other) noexcept : h_(other.Release()) {}
    UniqueHInternet& operator=(UniqueHInternet&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    HINTERNET Get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }

    HINTERNET Release() {
        HINTERNET tmp = h_;
        h_ = nullptr;
        return tmp;
    }

    void Reset(HINTERNET h = nullptr) {
        if (h_ != nullptr) {
            WinHttpCloseHandle(h_);
        }
        h_ = h;
    }

private:
    HINTERNET h_ = nullptr;
};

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

bool IsAsciiAlpha(wchar_t ch) {
    return (ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z');
}

bool IsAsciiAlnum(unsigned char ch) {
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9');
}

bool IsBidiCodePoint(uint32_t cp) {
    return cp == 0x061C ||
           cp == 0x200E || cp == 0x200F ||
           (cp >= 0x202A && cp <= 0x202E) ||
           (cp >= 0x2066 && cp <= 0x2069);
}

bool IsLineSepCodePoint(uint32_t cp) {
    return cp == 0x2028 || cp == 0x2029;
}

bool IsC1ControlCodePoint(uint32_t cp) {
    return cp >= 0x0080 && cp <= 0x009F;
}

// Пропуск ANSI escape-последовательности, начиная с позиции сразу после '\x1b'
size_t SkipAnsiEscapeAfterEsc(const std::string& s, size_t pos) {
    if (pos >= s.size()) {
        return pos;
    }
    const unsigned char next = static_cast<unsigned char>(s[pos]);
    if (next == '[') {
        // CSI: \x1b [ [0-?]* [ -/]* [@-~]
        size_t i = pos + 1;
        const size_t limit = std::min(s.size(), pos + 64);
        while (i < limit) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (c >= 0x40 && c <= 0x7E) {
                return i + 1;
            }
            if (c < 0x20 || c > 0x3F) {
                return pos;
            }
            ++i;
        }
        return i;
    }
    if (next == ']') {
        // OSC: \x1b ] ... (\x07 | \x1b\\)
        size_t i = pos + 1;
        const size_t limit = std::min(s.size(), pos + 256);
        while (i < limit) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (c == 0x07) {
                return i + 1;
            }
            if (c == 0x1B && i + 1 < s.size() && s[i + 1] == '\\') {
                return i + 2;
            }
            ++i;
        }
        return i;
    }
    return pos;
}

size_t SkipAnsiEscapeAfterEscW(const std::wstring& s, size_t pos) {
    if (pos >= s.size()) {
        return pos;
    }
    const wchar_t next = s[pos];
    if (next == L'[') {
        size_t i = pos + 1;
        const size_t limit = std::min(s.size(), pos + 64);
        while (i < limit) {
            const wchar_t c = s[i];
            if (c >= 0x40 && c <= 0x7E) {
                return i + 1;
            }
            if (c < 0x20 || c > 0x3F) {
                return pos;
            }
            ++i;
        }
        return i;
    }
    if (next == L']') {
        size_t i = pos + 1;
        const size_t limit = std::min(s.size(), pos + 256);
        while (i < limit) {
            const wchar_t c = s[i];
            if (c == 0x07) {
                return i + 1;
            }
            if (c == 0x1B && i + 1 < s.size() && s[i + 1] == L'\\') {
                return i + 2;
            }
            ++i;
        }
        return i;
    }
    return pos;
}

std::string StripBidiAndControlImpl(const std::string& s, bool allowNewline, bool allowTab, bool replaceNewlineWithSpace) {
    std::string out;
    out.reserve(s.size());
    bool lastWasReplacedSpace = false;
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c0 = static_cast<unsigned char>(s[i]);
        if (c0 < 0x80) {
            if (c0 == '\x1B') {
                i = SkipAnsiEscapeAfterEsc(s, i + 1);
                continue;
            }
            if (c0 == '\n' || c0 == '\r') {
                if (allowNewline && c0 == '\n') {
                    out.push_back('\n');
                    lastWasReplacedSpace = false;
                } else if (replaceNewlineWithSpace && !lastWasReplacedSpace) {
                    out.push_back(' ');
                    lastWasReplacedSpace = true;
                }
                ++i;
                continue;
            }
            if (c0 == '\t') {
                if (allowTab) {
                    out.push_back('\t');
                    lastWasReplacedSpace = false;
                } else if (replaceNewlineWithSpace && !lastWasReplacedSpace) {
                    out.push_back(' ');
                    lastWasReplacedSpace = true;
                }
                ++i;
                continue;
            }
            if (c0 < 0x20 || c0 == 0x7F) {
                ++i;
                continue;
            }
            out.push_back(static_cast<char>(c0));
            lastWasReplacedSpace = (c0 == ' ');
            ++i;
            continue;
        }

        // 2-byte UTF-8: U+0080..U+07FF
        if ((c0 & 0xE0) == 0xC0 && i + 1 < s.size()) {
            const unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
            if ((c1 & 0xC0) == 0x80) {
                const uint32_t cp = ((static_cast<uint32_t>(c0 & 0x1F)) << 6) |
                                    static_cast<uint32_t>(c1 & 0x3F);
                if (IsC1ControlCodePoint(cp) || IsBidiCodePoint(cp)) {
                    i += 2;
                    continue;
                }
                out.push_back(static_cast<char>(c0));
                out.push_back(static_cast<char>(c1));
                lastWasReplacedSpace = false;
                i += 2;
                continue;
            }
        }

        // 3-byte UTF-8: U+0800..U+FFFF
        if ((c0 & 0xF0) == 0xE0 && i + 2 < s.size()) {
            const unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
            const unsigned char c2 = static_cast<unsigned char>(s[i + 2]);
            if ((c1 & 0xC0) == 0x80 && (c2 & 0xC0) == 0x80) {
                const uint32_t cp = ((static_cast<uint32_t>(c0 & 0x0F)) << 12) |
                                    ((static_cast<uint32_t>(c1 & 0x3F)) << 6) |
                                    static_cast<uint32_t>(c2 & 0x3F);
                if (IsBidiCodePoint(cp)) {
                    i += 3;
                    continue;
                }
                if (IsLineSepCodePoint(cp)) {
                    if (allowNewline) {
                        out.push_back('\n');
                        lastWasReplacedSpace = false;
                    } else if (replaceNewlineWithSpace && !lastWasReplacedSpace) {
                        out.push_back(' ');
                        lastWasReplacedSpace = true;
                    }
                    i += 3;
                    continue;
                }
                out.push_back(static_cast<char>(c0));
                out.push_back(static_cast<char>(c1));
                out.push_back(static_cast<char>(c2));
                lastWasReplacedSpace = false;
                i += 3;
                continue;
            }
        }

        out.push_back(static_cast<char>(c0));
        lastWasReplacedSpace = false;
        ++i;
    }
    return out;
}

bool HasControlOrBidiUtf8(const std::string& s, bool allowTab = false, bool allowCr = false) {
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c0 = static_cast<unsigned char>(s[i]);
        if (c0 < 0x80) {
            if (c0 == '\t' && allowTab) { ++i; continue; }
            if (c0 == '\r' && allowCr) { ++i; continue; }
            if (c0 < 0x20 || c0 == 0x7F) {
                return true;
            }
            ++i;
            continue;
        }
        if ((c0 & 0xE0) == 0xC0 && i + 1 < s.size()) {
            const unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
            if ((c1 & 0xC0) == 0x80) {
                const uint32_t cp = ((static_cast<uint32_t>(c0 & 0x1F)) << 6) |
                                    static_cast<uint32_t>(c1 & 0x3F);
                if (IsC1ControlCodePoint(cp) || IsBidiCodePoint(cp)) {
                    return true;
                }
                i += 2;
                continue;
            }
        }
        if ((c0 & 0xF0) == 0xE0 && i + 2 < s.size()) {
            const unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
            const unsigned char c2 = static_cast<unsigned char>(s[i + 2]);
            if ((c1 & 0xC0) == 0x80 && (c2 & 0xC0) == 0x80) {
                const uint32_t cp = ((static_cast<uint32_t>(c0 & 0x0F)) << 12) |
                                    ((static_cast<uint32_t>(c1 & 0x3F)) << 6) |
                                    static_cast<uint32_t>(c2 & 0x3F);
                if (IsBidiCodePoint(cp) || IsLineSepCodePoint(cp)) {
                    return true;
                }
                i += 3;
                continue;
            }
        }
        ++i;
    }
    return false;
}

bool ParseQuotedVdfToken(const std::string& line, size_t& pos, std::string& out) {
    out.clear();
    if (pos >= line.size() || line[pos] != '"') {
        return false;
    }
    ++pos;
    while (pos < line.size()) {
        char c = line[pos++];
        if (c == '"') {
            return true;
        }
        if (c == '\\' && pos < line.size()) {
            char next = line[pos++];
            if (next == '\\' || next == '"') {
                out.push_back(next);
            } else {
                out.push_back('\\');
                out.push_back(next);
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool ExtractVdfKeyValue(const std::string& line, const std::string& key, std::string& outValue) {
    outValue.clear();
    size_t pos = 0;
    while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t' || line[pos] == '\r' || line[pos] == '\n')) {
        ++pos;
    }
    if (pos >= line.size() || line[pos] != '"') {
        return false;
    }
    std::string parsedKey;
    if (!ParseQuotedVdfToken(line, pos, parsedKey)) {
        return false;
    }
    if (ToLowerAscii(parsedKey) != ToLowerAscii(key)) {
        return false;
    }
    const size_t wsStart = pos;
    while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) {
        ++pos;
    }
    if (pos == wsStart || pos >= line.size() || line[pos] != '"') {
        return false;
    }
    std::string parsedVal;
    if (!ParseQuotedVdfToken(line, pos, parsedVal)) {
        return false;
    }
    while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t' || line[pos] == '\r' || line[pos] == '\n')) {
        ++pos;
    }
    if (pos < line.size() && !(pos + 1 < line.size() && line[pos] == '/' && line[pos + 1] == '/')) {
        return false;
    }
    outValue = std::move(parsedVal);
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

std::string FormatWin32Error(DWORD err) {
    wchar_t* msgBuf = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD len = FormatMessageW(flags, nullptr, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                               reinterpret_cast<LPWSTR>(&msgBuf), 0, nullptr);
    auto freeBuf = MakeScopeExit([&]() {
        if (msgBuf) LocalFree(msgBuf);
    });
    if (len > 0 && msgBuf) {
        std::string text = TrimAscii(SanitizeSingleLine(WideToUtf8(std::wstring(msgBuf, len))));
        if (!text.empty()) {
            return "Win32 " + std::to_string(err) + ": " + text;
        }
    }
    return "Win32 error " + std::to_string(err);
}

std::string FormatNtStatusError(LONG status) {
    char buf[32] = {};
    std::snprintf(buf, sizeof(buf), "NTSTATUS 0x%08lX", static_cast<unsigned long>(status));
    return buf;
}

std::wstring GetModuleFileNameDynamic(HMODULE module) {
    size_t cap = 512;
    while (cap <= 32768) {
        std::wstring buf(cap, L'\0');
        SetLastError(ERROR_SUCCESS);
        DWORD len = GetModuleFileNameW(module, &buf[0], static_cast<DWORD>(cap));
        if (len == 0) {
            return {};
        }
        if (len < cap && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            buf.resize(len);
            return buf;
        }
        cap *= 2;
    }
    return {};
}

std::wstring GetFullPathNameDynamic(const std::wstring& path) {
    if (path.empty()) {
        return {};
    }
    DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (needed == 0 || needed > 32768) {
        return {};
    }
    std::wstring buf(needed, L'\0');
    DWORD written = GetFullPathNameW(path.c_str(), needed, &buf[0], nullptr);
    if (written == 0 || written >= needed) {
        return {};
    }
    buf.resize(written);
    return buf;
}

std::wstring ToExtendedPathIfNeeded(const std::wstring& normPath) {
    if (normPath.size() < 248 || normPath.rfind(L"\\\\?\\", 0) == 0 || normPath.rfind(L"\\\\.\\", 0) == 0) {
        return normPath;
    }
    if (normPath.size() >= 3 && IsAsciiAlpha(normPath[0]) && normPath[1] == L':' && normPath[2] == L'\\') {
        return L"\\\\?\\" + normPath;
    }
    if (normPath.rfind(L"\\\\", 0) == 0) {
        return L"\\\\?\\UNC\\" + normPath.substr(2);
    }
    return normPath;
}

struct SplitPathParts {
    std::wstring root;
    bool isRooted = false;
    bool isUnc = false;
    bool isDevice = false;
    std::vector<std::wstring> segments;
};

SplitPathParts SplitNormalizedPath(const std::wstring& normPath) {
    SplitPathParts parts;
    std::wstring p = normPath;
    if (p.empty()) {
        return parts;
    }
    if (p.rfind(L"\\\\.\\", 0) == 0) {
        parts.root = p;
        parts.isRooted = true;
        parts.isDevice = true;
        return parts;
    }
    size_t pos = 0;
    if (p.size() >= 2 && p[0] == L'\\' && p[1] == L'\\') {
        parts.isRooted = true;
        parts.isUnc = true;
        pos = 2;
        while (pos < p.size() && p[pos] == L'\\') ++pos;
        size_t srvEnd = p.find(L'\\', pos);
        if (srvEnd == std::wstring::npos) {
            parts.root = L"\\\\" + p.substr(pos);
            return parts;
        }
        std::wstring server = p.substr(pos, srvEnd - pos);
        pos = srvEnd + 1;
        while (pos < p.size() && p[pos] == L'\\') ++pos;
        size_t shrEnd = p.find(L'\\', pos);
        if (shrEnd == std::wstring::npos) {
            std::wstring share = p.substr(pos);
            parts.root = share.empty() ? (L"\\\\" + server) : (L"\\\\" + server + L"\\" + share);
            return parts;
        }
        std::wstring share = p.substr(pos, shrEnd - pos);
        parts.root = L"\\\\" + server + L"\\" + share;
        pos = shrEnd + 1;
    } else if (p.size() >= 2 && IsAsciiAlpha(p[0]) && p[1] == L':') {
        if (p.size() >= 3 && p[2] == L'\\') {
            parts.root = p.substr(0, 3);
            parts.isRooted = true;
            pos = 3;
        } else {
            parts.root = p.substr(0, 2);
            pos = 2;
        }
    } else if (p[0] == L'\\') {
        parts.root = L"\\";
        parts.isRooted = true;
        pos = 1;
    }

    while (pos < p.size()) {
        while (pos < p.size() && p[pos] == L'\\') ++pos;
        if (pos >= p.size()) break;
        size_t end = p.find(L'\\', pos);
        if (end == std::wstring::npos) end = p.size();
        parts.segments.push_back(p.substr(pos, end - pos));
        pos = end;
    }
    return parts;
}

std::wstring GetWindowsDirNormalized() {
    size_t cap = MAX_PATH;
    while (cap <= 32768) {
        std::wstring buf(cap, L'\0');
        UINT len = GetWindowsDirectoryW(&buf[0], static_cast<UINT>(cap));
        if (len == 0) return {};
        if (len < cap) {
            buf.resize(len);
            return NormalizePath(buf);
        }
        cap = static_cast<size_t>(len) + 1;
    }
    return {};
}

std::wstring GetSystemDirNormalized() {
    size_t cap = MAX_PATH;
    while (cap <= 32768) {
        std::wstring buf(cap, L'\0');
        UINT len = GetSystemDirectoryW(&buf[0], static_cast<UINT>(cap));
        if (len == 0) return {};
        if (len < cap) {
            buf.resize(len);
            return NormalizePath(buf);
        }
        cap = static_cast<size_t>(len) + 1;
    }
    return {};
}

bool IsInsideDirOrEqual(const std::wstring& path, const std::wstring& dir) {
    if (path.empty() || dir.empty()) return false;
    std::wstring normP = NormalizePath(path);
    std::wstring normD = NormalizePath(dir);
    if (ToLower(normP) == ToLower(normD)) return true;
    std::wstring prefix = normD;
    if (!prefix.empty() && prefix.back() != L'\\') prefix.push_back(L'\\');
    return StartsWithInsensitive(normP, prefix);
}

bool IsInsideSystemDir(const std::wstring& path) {
    const std::wstring winDir = GetWindowsDirNormalized();
    const std::wstring sysDir = GetSystemDirNormalized();
    if (IsInsideDirOrEqual(path, winDir) || IsInsideDirOrEqual(path, sysDir)) {
        return true;
    }
    fs::path p(path);
    std::wstring parent = p.parent_path().wstring();
    if (!parent.empty()) {
        std::wstring canonParent = CanonicalizePath(parent);
        if (!canonParent.empty() &&
            (IsInsideDirOrEqual(canonParent, winDir) || IsInsideDirOrEqual(canonParent, sysDir))) {
            return true;
        }
    }
    return false;
}

bool WriteAllBytes(HANDLE h, const void* data, size_t size, std::string& outError) {
    if (size == 0) {
        return true;
    }
    const unsigned char* ptr = static_cast<const unsigned char*>(data);
    size_t totalWritten = 0;
    while (totalWritten < size) {
        const size_t remaining = size - totalWritten;
        const DWORD toWrite = static_cast<DWORD>(std::min<size_t>(remaining, 16ULL * 1024ULL * 1024ULL));
        DWORD written = 0;
        if (!WriteFile(h, ptr + totalWritten, toWrite, &written, nullptr) || written == 0) {
            outError = "Ошибка записи в файл (" + FormatWin32Error(GetLastError()) + ").";
            return false;
        }
        totalWritten += written;
    }
    return totalWritten == size;
}

bool ReadRangeFromFile(HANDLE h, uint64_t fileSize, uint64_t offset, size_t maxLen, std::vector<BYTE>& out) {
    out.clear();
    if (offset >= fileSize || maxLen == 0) {
        return false;
    }
    const size_t toRead = static_cast<size_t>(std::min<uint64_t>(maxLen, fileSize - offset));
    LARGE_INTEGER pos = {};
    pos.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN)) {
        return false;
    }
    out.resize(toRead);
    size_t totalGot = 0;
    while (totalGot < toRead) {
        const DWORD chunkReq = static_cast<DWORD>(std::min<size_t>(toRead - totalGot, 16ULL * 1024ULL * 1024ULL));
        DWORD got = 0;
        if (!ReadFile(h, out.data() + totalGot, chunkReq, &got, nullptr)) {
            out.clear();
            return false;
        }
        if (got == 0) {
            break;
        }
        totalGot += got;
    }
    out.resize(totalGot);
    return totalGot > 0;
}

template <typename T>
bool ReadPod(const std::vector<BYTE>& buf, uint64_t offset, T& out) {
    if (offset > buf.size() || sizeof(T) > buf.size() - static_cast<size_t>(offset)) {
        return false;
    }
    std::memcpy(&out, buf.data() + static_cast<size_t>(offset), sizeof(T));
    return true;
}

} // namespace

void HardenDllSearchOrder() {
    SetDllDirectoryW(L"");
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!kernel32) {
        return;
    }
    using SetDefaultDllDirsFn = BOOL(WINAPI*)(DWORD);
    auto pSetDefaultDllDirs = reinterpret_cast<SetDefaultDllDirsFn>(
        GetProcAddress(kernel32, "SetDefaultDllDirectories")
    );
    if (pSetDefaultDllDirs) {
        pSetDefaultDllDirs(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

std::string WideToUtf8(const std::wstring& wstr) {
    if (wstr.empty()) {
        return {};
    }
    if (wstr.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return {};
    }
    const int srcLen = static_cast<int>(wstr.size());
    DWORD flags = WC_ERR_INVALID_CHARS;
    int sizeNeeded = WideCharToMultiByte(CP_UTF8, flags, wstr.data(), srcLen, nullptr, 0, nullptr, nullptr);
    if (sizeNeeded <= 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION) {
        flags = 0;
        sizeNeeded = WideCharToMultiByte(CP_UTF8, flags, wstr.data(), srcLen, nullptr, 0, nullptr, nullptr);
    }
    if (sizeNeeded <= 0) {
        return {};
    }
    std::string result(static_cast<size_t>(sizeNeeded), '\0');
    int written = WideCharToMultiByte(CP_UTF8, flags, wstr.data(), srcLen, &result[0], sizeNeeded, nullptr, nullptr);
    if (written <= 0) {
        return {};
    }
    result.resize(static_cast<size_t>(written));
    return result;
}

std::wstring Utf8ToWide(const std::string& str) {
    if (str.empty()) {
        return {};
    }
    if (str.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return {};
    }
    const int srcLen = static_cast<int>(str.size());
    DWORD flags = MB_ERR_INVALID_CHARS;
    int sizeNeeded = MultiByteToWideChar(CP_UTF8, flags, str.data(), srcLen, nullptr, 0);
    if (sizeNeeded <= 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION) {
        flags = 0;
        sizeNeeded = MultiByteToWideChar(CP_UTF8, flags, str.data(), srcLen, nullptr, 0);
    }
    if (sizeNeeded <= 0) {
        return {};
    }
    std::wstring result(static_cast<size_t>(sizeNeeded), L'\0');
    int written = MultiByteToWideChar(CP_UTF8, flags, str.data(), srcLen, &result[0], sizeNeeded);
    if (written <= 0) {
        return {};
    }
    result.resize(static_cast<size_t>(written));
    return result;
}

std::wstring ToLower(std::wstring s) {
    if (s.empty()) {
        return s;
    }
    if (s.size() <= static_cast<size_t>(std::numeric_limits<int>::max())) {
        const int srcLen = static_cast<int>(s.size());
        std::wstring out(s.size(), L'\0');
        int mapped = LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, s.data(), srcLen, &out[0], srcLen);
        if (mapped > 0) {
            out.resize(static_cast<size_t>(mapped));
            return out;
        }
        if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
            int needed = LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, s.data(), srcLen, nullptr, 0);
            if (needed > 0) {
                out.resize(static_cast<size_t>(needed));
                mapped = LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE, s.data(), srcLen, &out[0], needed);
                if (mapped > 0) {
                    out.resize(static_cast<size_t>(mapped));
                    return out;
                }
            }
        }
    }
    for (wchar_t& ch : s) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
    }
    return s;
}

std::string ToLowerAscii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c);
    });
    return s;
}

std::wstring NormalizePath(const std::wstring& path) {
    if (path.empty()) {
        return {};
    }
    std::wstring out = path;
    std::replace(out.begin(), out.end(), L'/', L'\\');

    // Обработка \\?\UNC\server\share и \\?\...
    if (out.size() >= 8 &&
        out[0] == L'\\' && out[1] == L'\\' && out[2] == L'?' && out[3] == L'\\' &&
        (out[4] == L'U' || out[4] == L'u') &&
        (out[5] == L'N' || out[5] == L'n') &&
        (out[6] == L'C' || out[6] == L'c') &&
        out[7] == L'\\') {
        out = L"\\\\" + out.substr(8);
    } else if (out.rfind(L"\\\\?\\", 0) == 0) {
        out = out.substr(4);
    }

    SplitPathParts parts = SplitNormalizedPath(out);
    if (parts.isDevice) {
        return parts.root;
    }

    std::vector<std::wstring> clean;
    clean.reserve(parts.segments.size());
    for (std::wstring seg : parts.segments) {
        if (seg.empty() || seg == L".") {
            continue;
        }
        if (seg == L"..") {
            if (!clean.empty() && clean.back() != L"..") {
                clean.pop_back();
            } else if (!parts.isRooted) {
                clean.push_back(L"..");
            }
            continue;
        }
        // Удаляем хвостовые пробелы и точки у сегментов (семантика Win32 пути)
        while (!seg.empty() && (seg.back() == L' ' || seg.back() == L'.')) {
            seg.pop_back();
        }
        if (seg.empty()) {
            continue;
        }
        clean.push_back(std::move(seg));
    }

    std::wstring result = parts.root;
    if (parts.isUnc && !clean.empty() && !result.empty() && result.back() != L'\\') {
        result.push_back(L'\\');
    }
    for (size_t i = 0; i < clean.size(); ++i) {
        if (i > 0 && !result.empty() && result.back() != L'\\') {
            result.push_back(L'\\');
        }
        result += clean[i];
    }
    return result;
}

std::wstring CanonicalizePath(const std::wstring& path) {
    if (path.empty()) {
        return {};
    }
    std::wstring norm = NormalizePath(path);
    if (norm.empty()) {
        return {};
    }
    SplitPathParts parts = SplitNormalizedPath(norm);
    if (!parts.isRooted) {
        std::wstring full = GetFullPathNameDynamic(norm);
        if (!full.empty()) {
            norm = NormalizePath(full);
        }
    }

    auto tryFinalPath = [](const std::wstring& candidate) -> std::wstring {
        const std::wstring openPath = ToExtendedPathIfNeeded(candidate);
        UniqueHandle h(CreateFileW(
            openPath.c_str(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            nullptr
        ));
        if (!h) {
            return {};
        }
        DWORD needed = GetFinalPathNameByHandleW(h.Get(), nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (needed == 0 || needed > 32768) {
            return {};
        }
        std::wstring buf(needed, L'\0');
        DWORD written = GetFinalPathNameByHandleW(h.Get(), &buf[0], needed, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (written == 0 || written >= needed) {
            return {};
        }
        buf.resize(written);
        return NormalizePath(buf);
    };

    std::wstring direct = tryFinalPath(norm);
    if (!direct.empty()) {
        return direct;
    }

    // Если конечный файл ещё не существует — канонизируем ближайшего существующего родителя
    fs::path cur(norm);
    std::vector<std::wstring> tail;
    for (int depth = 0; depth < 64; ++depth) {
        std::wstring leaf = cur.filename().wstring();
        fs::path parent = cur.parent_path();
        if (parent.empty() || parent == cur) {
            break;
        }
        if (!leaf.empty()) {
            tail.push_back(leaf);
        }
        std::wstring resolvedParent = tryFinalPath(parent.wstring());
        if (!resolvedParent.empty()) {
            std::wstring rebuilt = resolvedParent;
            for (auto it = tail.rbegin(); it != tail.rend(); ++it) {
                if (!rebuilt.empty() && rebuilt.back() != L'\\') {
                    rebuilt.push_back(L'\\');
                }
                rebuilt += *it;
            }
            return NormalizePath(rebuilt);
        }
        cur = parent;
    }
    return norm;
}

bool HasReparsePoint(const std::wstring& path) {
    if (path.empty()) {
        return false;
    }
    std::wstring norm = NormalizePath(path);
    if (norm.empty()) {
        return false;
    }
    SplitPathParts parts = SplitNormalizedPath(norm);
    if (!parts.isRooted) {
        std::wstring full = GetFullPathNameDynamic(norm);
        if (!full.empty()) {
            norm = NormalizePath(full);
            parts = SplitNormalizedPath(norm);
        }
    }
    if (parts.isDevice) {
        return false;
    }

    auto checkAttrs = [](const std::wstring& p) -> bool {
        const std::wstring query = ToExtendedPathIfNeeded(p);
        DWORD attrs = GetFileAttributesW(query.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    };

    std::wstring cur = parts.root;
    if (!cur.empty() && checkAttrs(cur)) {
        return true;
    }
    for (const auto& seg : parts.segments) {
        if (!cur.empty() && cur.back() != L'\\') {
            cur.push_back(L'\\');
        }
        cur += seg;
        if (checkAttrs(cur)) {
            return true;
        }
    }
    return false;
}

std::wstring MakeRelativePath(const std::wstring& gameRoot, const std::wstring& fullPath) {
    std::wstring normRoot = NormalizePath(gameRoot);
    std::wstring normFull = NormalizePath(fullPath);
    if (normRoot.empty()) {
        return normFull;
    }
    std::wstring prefix = normRoot;
    if (prefix.back() != L'\\') {
        prefix.push_back(L'\\');
    }
    if (StartsWithInsensitive(normFull, prefix)) {
        return normFull.substr(prefix.size());
    }
    return normFull;
}

std::string SanitizeSingleLine(const std::string& s) {
    return StripBidiAndControlImpl(s, /*allowNewline=*/false, /*allowTab=*/false, /*replaceNewlineWithSpace=*/true);
}

std::wstring SanitizeSingleLineW(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size());
    bool lastWasReplacedSpace = false;
    size_t i = 0;
    while (i < s.size()) {
        const wchar_t c = s[i];
        if (c == 0x1B) {
            i = SkipAnsiEscapeAfterEscW(s, i + 1);
            continue;
        }
        if (c == L'\r' || c == L'\n' || c == L'\t' || IsLineSepCodePoint(static_cast<uint32_t>(c))) {
            if (!lastWasReplacedSpace) {
                out.push_back(L' ');
                lastWasReplacedSpace = true;
            }
            ++i;
            continue;
        }
        const uint32_t cp = static_cast<uint32_t>(c);
        if (cp < 0x20 || cp == 0x7F || IsC1ControlCodePoint(cp) || IsBidiCodePoint(cp)) {
            ++i;
            continue;
        }
        out.push_back(c);
        lastWasReplacedSpace = (c == L' ');
        ++i;
    }
    return out;
}

std::string StripBidiAndControl(const std::string& s) {
    return StripBidiAndControlImpl(s, /*allowNewline=*/false, /*allowTab=*/false, /*replaceNewlineWithSpace=*/false);
}

std::string TruncateUtf8Safe(const std::string& s, size_t maxBytes) {
    if (s.size() <= maxBytes) {
        return s;
    }
    size_t cut = maxBytes;
    while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0) == 0x80) {
        --cut;
    }
    return s.substr(0, cut);
}

std::string RedactSensitiveText(const std::string& s) {
    if (s.empty()) {
        return s;
    }
    auto startsWithCI = [&](size_t pos, const char* lit, size_t litLen) -> bool {
        if (pos + litLen > s.size()) return false;
        for (size_t k = 0; k < litLen; ++k) {
            unsigned char a = static_cast<unsigned char>(s[pos + k]);
            unsigned char b = static_cast<unsigned char>(lit[k]);
            if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + 32);
            if (a != b) return false;
        }
        return true;
    };
    auto isBoundaryBefore = [&](size_t pos) -> bool {
        if (pos == 0) return true;
        unsigned char prev = static_cast<unsigned char>(s[pos - 1]);
        return !IsAsciiAlnum(prev) && prev != '_';
    };
    auto isUrlEnd = [](unsigned char c) -> bool {
        return c <= 0x20 || c == '"' || c == '\'' || c == '<' || c == '>' ||
               c == ')' || c == ']' || c == ',' || c == ';';
    };
    auto isValEnd = [](unsigned char c) -> bool {
        return c <= 0x20 || c == '&' || c == '#' || c == ';' || c == ',' ||
               c == '"' || c == '\'' || c == ')' || c == ']';
    };

    static const char* kCliFlags[] = {
        "+rcon_password", "+sv_password", "+password"
    };
    static const char* kKvKeys[] = {
        "rcon_password=", "access_token=", "api_key=", "apikey=",
        "password=", "secret=", "token=", "auth=", "key=", "pass="
    };

    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        // 1. URL: аккуратно скрываем ?query и #fragment
        if (isBoundaryBefore(i) && (startsWithCI(i, "https://", 8) || startsWithCI(i, "http://", 7))) {
            size_t urlEnd = i;
            while (urlEnd < s.size() && !isUrlEnd(static_cast<unsigned char>(s[urlEnd]))) {
                ++urlEnd;
            }
            size_t qPos = std::string::npos;
            size_t fPos = std::string::npos;
            for (size_t k = i; k < urlEnd; ++k) {
                if (s[k] == '?' && qPos == std::string::npos) qPos = k;
                if (s[k] == '#' && fPos == std::string::npos) fPos = k;
            }
            if (qPos != std::string::npos && fPos != std::string::npos && qPos < fPos) {
                out.append(s, i, qPos - i);
                out += (fPos > qPos + 1) ? "?[REDACTED]" : "?";
                out += (urlEnd > fPos + 1) ? "#[REDACTED]" : "#";
            } else if (qPos != std::string::npos) {
                out.append(s, i, qPos - i);
                out += (urlEnd > qPos + 1) ? "?[REDACTED]" : "?";
            } else if (fPos != std::string::npos) {
                out.append(s, i, fPos - i);
                out += (urlEnd > fPos + 1) ? "#[REDACTED]" : "#";
            } else {
                out.append(s, i, urlEnd - i);
            }
            i = urlEnd;
            continue;
        }

        // 2. Source/GMod CLI-аргументы (+password, +rcon_password, +sv_password)
        bool matched = false;
        if (s[i] == '+' && isBoundaryBefore(i)) {
            for (const char* flag : kCliFlags) {
                const size_t flen = std::strlen(flag);
                if (startsWithCI(i, flag, flen)) {
                    size_t after = i + flen;
                    if (after < s.size() && (s[after] == ' ' || s[after] == '\t' || s[after] == '=')) {
                        out.append(s, i, flen);
                        while (after < s.size() && (s[after] == ' ' || s[after] == '\t' || s[after] == '=')) {
                            out.push_back(s[after]);
                            ++after;
                        }
                        if (after < s.size() && (s[after] == '"' || s[after] == '\'')) {
                            const char q = s[after++];
                            out.push_back(q);
                            while (after < s.size() && s[after] != q) {
                                if (s[after] == '\\' && after + 1 < s.size()) after += 2;
                                else ++after;
                            }
                            out += "[REDACTED]";
                            if (after < s.size() && s[after] == q) {
                                out.push_back(q);
                                ++after;
                            }
                        } else {
                            size_t valStart = after;
                            while (after < s.size() && static_cast<unsigned char>(s[after]) > 0x20) {
                                ++after;
                            }
                            if (after > valStart) {
                                out += "[REDACTED]";
                            }
                        }
                        i = after;
                        matched = true;
                        break;
                    }
                }
            }
            if (matched) continue;
        }

        // 3. Пары ключ=значение (token=, auth=, key=, pass=, ...)
        if (isBoundaryBefore(i)) {
            for (const char* kv : kKvKeys) {
                const size_t klen = std::strlen(kv);
                if (startsWithCI(i, kv, klen)) {
                    size_t after = i + klen;
                    out.append(s, i, klen);
                    if (after < s.size() && (s[after] == '"' || s[after] == '\'')) {
                        const char q = s[after++];
                        out.push_back(q);
                        while (after < s.size() && s[after] != q) {
                            if (s[after] == '\\' && after + 1 < s.size()) after += 2;
                            else ++after;
                        }
                        out += "[REDACTED]";
                        if (after < s.size() && s[after] == q) {
                            out.push_back(q);
                            ++after;
                        }
                    } else {
                        size_t valStart = after;
                        while (after < s.size() && !isValEnd(static_cast<unsigned char>(s[after]))) {
                            ++after;
                        }
                        if (after > valStart) {
                            out += "[REDACTED]";
                        }
                    }
                    i = after;
                    matched = true;
                    break;
                }
            }
            if (matched) continue;
        }

        out.push_back(s[i]);
        ++i;
    }
    return out;
}

bool WriteFileSafe(const std::wstring& filePath, const void* data, size_t size, bool allowOverwrite, std::string& outError) {
    outError.clear();
    if (filePath.empty()) {
        outError = "Пустой путь для записи файла.";
        return false;
    }
    if (size > 0 && !data) {
        outError = "Передан пустой указатель на данные.";
        return false;
    }
    for (wchar_t ch : filePath) {
        if (static_cast<unsigned int>(ch) < 0x20 || ch == 0x7F) {
            outError = "Путь файла содержит недопустимые управляющие символы.";
            return false;
        }
    }

    std::wstring full = GetFullPathNameDynamic(NormalizePath(filePath));
    std::wstring norm = NormalizePath(full.empty() ? filePath : full);
    if (norm.empty()) {
        outError = "Некорректный путь для записи файла.";
        return false;
    }
    if (IsInsideSystemDir(norm)) {
        outError = "Запись в системную папку Windows/System32 запрещена.";
        return false;
    }
    if (HasReparsePoint(norm)) {
        outError = "Запись запрещена: путь содержит символическую ссылку или точку соединения (reparse point).";
        return false;
    }

    const std::wstring extTarget = ToExtendedPathIfNeeded(norm);
    if (!allowOverwrite) {
        UniqueHandle h(CreateFileW(
            extTarget.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        ));
        if (!h) {
            outError = "Не удалось создать файл (" + FormatWin32Error(GetLastError()) + ").";
            return false;
        }
        BY_HANDLE_FILE_INFORMATION bhfi = {};
        if (GetFileType(h.Get()) != FILE_TYPE_DISK ||
            !GetFileInformationByHandle(h.Get(), &bhfi) ||
            (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            h.Reset();
            DeleteFileW(extTarget.c_str());
            outError = "Запись запрещена: целевой объект не является обычным дисковым файлом.";
            return false;
        }
        if (!WriteAllBytes(h.Get(), data, size, outError) || !FlushFileBuffers(h.Get())) {
            if (outError.empty()) {
                outError = "Ошибка сброса буферов на диск (" + FormatWin32Error(GetLastError()) + ").";
            }
            h.Reset();
            DeleteFileW(extTarget.c_str());
            return false;
        }
        return true;
    }

    // Если файл уже существует — убеждаемся, что это обычный дисковый файл, не reparse point и не папка
    {
        UniqueHandle probe(CreateFileW(
            extTarget.c_str(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        ));
        if (probe) {
            BY_HANDLE_FILE_INFORMATION bhfi = {};
            if (GetFileType(probe.Get()) != FILE_TYPE_DISK ||
                !GetFileInformationByHandle(probe.Get(), &bhfi) ||
                (bhfi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
                outError = "Запись запрещена: существующий путь является ссылкой, папкой или не-дисковым устройством.";
                return false;
            }
        } else {
            const DWORD err = GetLastError();
            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
                outError = "Нет доступа к целевому файлу (" + FormatWin32Error(err) + ").";
                return false;
            }
        }
    }

    // Создаём уникальный временный файл рядом с целью для атомарной замены
    std::wstring tmpPath;
    UniqueHandle tmp;
    DWORD lastCreateErr = ERROR_FILE_EXISTS;
    for (int attempt = 0; attempt < 8; ++attempt) {
        unsigned char rnd[8] = {};
        if (BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            const uint64_t fallback = GetTickCount64() ^ (static_cast<uint64_t>(GetCurrentProcessId()) << 32) ^
                                      (++g_tempCounter * 0x9E3779B97F4A7C15ULL);
            std::memcpy(rnd, &fallback, sizeof(rnd));
        }
        std::wstring suffix = Utf8ToWide(BytesToHex(rnd, sizeof(rnd)));
        tmpPath = norm + L"." + suffix + L".tmp";
        std::wstring extTmp = ToExtendedPathIfNeeded(tmpPath);
        tmp.Reset(CreateFileW(
            extTmp.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr
        ));
        if (tmp) {
            break;
        }
        lastCreateErr = GetLastError();
        if (lastCreateErr != ERROR_FILE_EXISTS) {
            break;
        }
    }
    if (!tmp) {
        outError = "Не удалось создать временный файл (" + FormatWin32Error(lastCreateErr) + ").";
        return false;
    }

    const std::wstring extTmp = ToExtendedPathIfNeeded(tmpPath);
    auto removeTmp = MakeScopeExit([&]() {
        tmp.Reset();
        DeleteFileW(extTmp.c_str());
    });

    BY_HANDLE_FILE_INFORMATION tmpInfo = {};
    if (GetFileType(tmp.Get()) != FILE_TYPE_DISK ||
        !GetFileInformationByHandle(tmp.Get(), &tmpInfo) ||
        (tmpInfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        outError = "Ошибка безопасности при создании временного файла.";
        return false;
    }
    if (!WriteAllBytes(tmp.Get(), data, size, outError)) {
        return false;
    }
    if (!FlushFileBuffers(tmp.Get())) {
        outError = "Ошибка сброса буферов на диск (" + FormatWin32Error(GetLastError()) + ").";
        return false;
    }
    tmp.Reset();

    if (HasReparsePoint(norm)) {
        outError = "Запись прервана: целевой путь изменился на reparse point.";
        return false;
    }
    if (!MoveFileExW(extTmp.c_str(), extTarget.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        outError = "Не удалось атомарно заменить файл (" + FormatWin32Error(GetLastError()) + ").";
        return false;
    }
    removeTmp.Dismiss();
    return true;
}

bool IsSafeExternalHttpsUrl(const std::string& url, const std::wstring& requiredHost, const std::wstring& requiredPathPrefix) {
    if (url.empty() || url.size() > 2048) {
        return false;
    }
    std::wstring wurl;
    wurl.reserve(url.size());
    for (char raw : url) {
        const unsigned char c = static_cast<unsigned char>(raw);
        if (c < 0x21 || c > 0x7E || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\' || c == '`') {
            return false;
        }
        wurl.push_back(static_cast<wchar_t>(c));
    }
    if (!StartsWithInsensitive(wurl, L"https://")) {
        return false;
    }

    // Блокируем userinfo (user:pass@host) до первого '/', '?' или '#'
    const size_t authEnd = wurl.find_first_of(L"/?#", 8);
    const size_t atPos = wurl.find(L'@', 8);
    if (atPos != std::wstring::npos && (authEnd == std::wstring::npos || atPos < authEnd)) {
        return false;
    }

    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t user[64] = {};
    wchar_t pass[64] = {};
    wchar_t path[2048] = {};
    wchar_t extra[2048] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUserName = user;
    uc.dwUserNameLength = static_cast<DWORD>(std::size(user));
    uc.lpszPassword = pass;
    uc.dwPasswordLength = static_cast<DWORD>(std::size(pass));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    uc.lpszExtraInfo = extra;
    uc.dwExtraInfoLength = static_cast<DWORD>(std::size(extra));

    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) {
        return false;
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTPS || uc.nPort != INTERNET_DEFAULT_HTTPS_PORT) {
        return false;
    }
    if (uc.dwUserNameLength != 0 || uc.dwPasswordLength != 0 || uc.dwHostNameLength == 0) {
        return false;
    }

    const std::wstring hostLower = ToLower(std::wstring(host, uc.dwHostNameLength));
    if (hostLower.find(L'.') == std::wstring::npos ||
        hostLower.front() == L'.' || hostLower.back() == L'.' ||
        hostLower.front() == L'-' || hostLower.back() == L'-' ||
        hostLower.find(L"..") != std::wstring::npos ||
        hostLower == L"localhost" ||
        StartsWithInsensitive(hostLower, L"[")) {
        return false;
    }
    for (wchar_t ch : hostLower) {
        const bool ok = (ch >= L'a' && ch <= L'z') || (ch >= L'0' && ch <= L'9') || ch == L'.' || ch == L'-';
        if (!ok) {
            return false;
        }
    }

    if (!requiredHost.empty() && hostLower != ToLower(requiredHost)) {
        return false;
    }
    if (!requiredPathPrefix.empty()) {
        std::wstring urlPath(path, uc.dwUrlPathLength);
        if (urlPath.empty()) {
            urlPath = L"/";
        }
        std::wstring pathLower = ToLower(urlPath);
        if (pathLower.find(L"\\") != std::wstring::npos ||
            pathLower.find(L"/..") != std::wstring::npos ||
            pathLower.find(L"../") != std::wstring::npos ||
            pathLower.find(L"%2e") != std::wstring::npos ||
            pathLower.find(L"%5c") != std::wstring::npos) {
            return false;
        }
        if (!StartsWithInsensitive(urlPath, requiredPathPrefix)) {
            return false;
        }
    }
    return true;
}

bool IsValidBaselineRelPath(const std::wstring& relPath) {
    if (relPath.empty() || relPath.size() > 512) {
        return false;
    }
    if (relPath.front() == L' ' || relPath.front() == L'\t' ||
        relPath.back() == L' ' || relPath.back() == L'\t') {
        return false;
    }
    if (relPath.front() == L'\\' || relPath.front() == L'/') {
        return false;
    }
    for (wchar_t ch : relPath) {
        const uint32_t cp = static_cast<uint32_t>(ch);
        if (cp < 0x20 || cp == 0x7F || IsC1ControlCodePoint(cp) || IsBidiCodePoint(cp) || IsLineSepCodePoint(cp)) {
            return false;
        }
        if (ch == L':' || ch == L'<' || ch == L'>' || ch == L'"' || ch == L'|' || ch == L'?' || ch == L'*') {
            return false;
        }
    }

    size_t pos = 0;
    while (pos <= relPath.size()) {
        size_t sep = relPath.find_first_of(L"\\/", pos);
        const size_t end = (sep == std::wstring::npos) ? relPath.size() : sep;
        std::wstring seg = relPath.substr(pos, end - pos);
        if (seg.empty() || seg == L"." || seg == L"..") {
            return false;
        }
        if (seg.back() == L' ' || seg.back() == L'.') {
            return false;
        }
        size_t dot = seg.find(L'.');
        std::wstring baseUpper = seg.substr(0, dot);
        for (wchar_t& ch : baseUpper) {
            if (ch >= L'a' && ch <= L'z') ch = static_cast<wchar_t>(ch - L'a' + L'A');
        }
        if (baseUpper == L"CON" || baseUpper == L"PRN" || baseUpper == L"AUX" || baseUpper == L"NUL") {
            return false;
        }
        if (baseUpper.size() == 4 &&
            (baseUpper.rfind(L"COM", 0) == 0 || baseUpper.rfind(L"LPT", 0) == 0) &&
            baseUpper[3] >= L'1' && baseUpper[3] <= L'9') {
            return false;
        }
        if (sep == std::wstring::npos) {
            break;
        }
        pos = sep + 1;
    }
    return true;
}

bool StartsWithInsensitive(const std::wstring& value, const std::wstring& prefix) {
    if (prefix.size() > value.size()) {
        return false;
    }
    if (prefix.empty()) {
        return true;
    }
    if (prefix.size() <= static_cast<size_t>(std::numeric_limits<int>::max())) {
        const int len = static_cast<int>(prefix.size());
        return CompareStringOrdinal(value.data(), len, prefix.data(), len, TRUE) == CSTR_EQUAL;
    }
    return ToLower(value.substr(0, prefix.size())) == ToLower(prefix);
}

bool ContainsInsensitive(const std::wstring& value, const std::wstring& needle) {
    if (needle.empty()) {
        return true;
    }
    return ToLower(value).find(ToLower(needle)) != std::wstring::npos;
}

std::string ComputeFileSha256(const std::wstring& filePath, std::string* outError) {
    if (outError) {
        outError->clear();
    }
    const std::wstring openPath = ToExtendedPathIfNeeded(NormalizePath(filePath));
    UniqueHandle file(CreateFileW(
        openPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr
    ));
    if (!file) {
        if (outError) {
            *outError = "Не удалось открыть файл (" + FormatWin32Error(GetLastError()) + ").";
        }
        return {};
    }
    if (GetFileType(file.Get()) != FILE_TYPE_DISK) {
        if (outError) {
            *outError = "Файл не является обычным дисковым файлом (неподдерживаемый тип устройства).";
        }
        return {};
    }

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    auto cleanup = MakeScopeExit([&]() {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    });

    NTSTATUS status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (status != 0) {
        if (outError) *outError = "BCryptOpenAlgorithmProvider: " + FormatNtStatusError(status);
        return {};
    }

    DWORD objectSize = 0;
    DWORD dataSize = 0;
    DWORD hashSize = 0;
    status = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize), sizeof(DWORD), &dataSize, 0);
    if (status != 0 || objectSize == 0) {
        if (outError) *outError = "BCryptGetProperty(OBJECT_LENGTH): " + FormatNtStatusError(status);
        return {};
    }
    status = BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize), sizeof(DWORD), &dataSize, 0);
    if (status != 0 || hashSize == 0) {
        if (outError) *outError = "BCryptGetProperty(HASH_LENGTH): " + FormatNtStatusError(status);
        return {};
    }

    std::vector<unsigned char> hashObject(objectSize);
    std::vector<unsigned char> hashValue(hashSize);
    std::vector<unsigned char> buffer(64 * 1024);

    status = BCryptCreateHash(alg, &hash, hashObject.data(), objectSize, nullptr, 0, 0);
    if (status != 0) {
        if (outError) *outError = "BCryptCreateHash: " + FormatNtStatusError(status);
        return {};
    }

    for (;;) {
        DWORD bytesRead = 0;
        if (!ReadFile(file.Get(), buffer.data(), static_cast<DWORD>(buffer.size()), &bytesRead, nullptr)) {
            if (outError) *outError = "Ошибка чтения файла (" + FormatWin32Error(GetLastError()) + ").";
            return {};
        }
        if (bytesRead == 0) {
            break;
        }
        status = BCryptHashData(hash, buffer.data(), bytesRead, 0);
        if (status != 0) {
            if (outError) *outError = "BCryptHashData: " + FormatNtStatusError(status);
            return {};
        }
    }

    status = BCryptFinishHash(hash, hashValue.data(), hashSize, 0);
    if (status != 0) {
        if (outError) *outError = "BCryptFinishHash: " + FormatNtStatusError(status);
        return {};
    }
    return BytesToHex(hashValue.data(), hashValue.size());
}

bool FileExists(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attrs = GetFileAttributesW(ToExtendedPathIfNeeded(NormalizePath(path)).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool DirectoryExists(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attrs = GetFileAttributesW(ToExtendedPathIfNeeded(NormalizePath(path)).c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

std::wstring GetExecutableDirectory() {
    std::wstring exePath = GetModuleFileNameDynamic(nullptr);
    if (exePath.empty()) {
        return {};
    }
    return NormalizePath(fs::path(exePath).parent_path().wstring());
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
    const std::string safe = StripBidiAndControlImpl(text, /*allowNewline=*/true, /*allowTab=*/true, /*replaceNewlineWithSpace=*/false);
    if (safe.empty()) {
        return;
    }
    if (!g_colorsEnabled || color == Color::Default) {
        std::fwrite(safe.data(), 1, safe.size(), stdout);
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
    std::fwrite(safe.data(), 1, safe.size(), stdout);
    std::fwrite("\x1b[0m", 1, 4, stdout);
}

std::vector<std::wstring> DetectAllSteamPaths() {
    std::vector<std::wstring> results;
    std::unordered_set<std::wstring> seen;

    auto addCandidate = [&](const std::wstring& raw) {
        std::wstring path = NormalizePath(raw);
        if (path.empty() || !DirectoryExists(path)) {
            return;
        }
        std::wstring key = ToLower(path);
        if (seen.insert(key).second) {
            results.push_back(std::move(path));
        }
    };

    auto readRegPath = [&](HKEY root, const wchar_t* subKey, const wchar_t* valueName) {
        DWORD sizeBytes = 0;
        DWORD type = 0;
        LSTATUS st = RegGetValueW(root, subKey, valueName, RRF_RT_REG_SZ, &type, nullptr, &sizeBytes);
        if (st != ERROR_SUCCESS || sizeBytes < sizeof(wchar_t) || sizeBytes > 65536) {
            return;
        }
        std::vector<BYTE> buf(sizeBytes + sizeof(wchar_t), 0);
        st = RegGetValueW(root, subKey, valueName, RRF_RT_REG_SZ, &type, buf.data(), &sizeBytes);
        if (st != ERROR_SUCCESS) {
            return;
        }
        const wchar_t* wstr = reinterpret_cast<const wchar_t*>(buf.data());
        size_t maxChars = buf.size() / sizeof(wchar_t);
        size_t len = wcsnlen(wstr, maxChars);
        if (len > 0) {
            addCandidate(std::wstring(wstr, len));
        }
    };

    // Приоритет: HKLM (системная установка), затем HKCU
    readRegPath(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Valve\\Steam", L"InstallPath");
    readRegPath(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Valve\\Steam", L"InstallPath");
    readRegPath(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath");

    const std::vector<std::wstring> fallbacks = {
        L"C:\\Program Files (x86)\\Steam",
        L"D:\\Steam",
        L"E:\\Steam"
    };
    for (const auto& candidate : fallbacks) {
        addCandidate(candidate);
    }
    return results;
}

std::wstring DetectSteamPath() {
    auto all = DetectAllSteamPaths();
    return all.empty() ? std::wstring{} : all.front();
}

std::wstring DetectGmodInstallPath(const std::wstring& steamPath) {
    if (steamPath.empty()) {
        return {};
    }

    std::vector<std::wstring> libraries;
    std::unordered_set<std::wstring> seen;
    auto addLib = [&](const std::wstring& raw) {
        std::wstring norm = NormalizePath(raw);
        if (norm.empty()) return;
        if (seen.insert(ToLower(norm)).second) {
            libraries.push_back(std::move(norm));
        }
    };
    addLib(steamPath);

    std::wstring vdfPath = NormalizePath(steamPath) + L"\\steamapps\\libraryfolders.vdf";
    std::ifstream file(vdfPath, std::ios::binary);
    if (file.is_open()) {
        std::string line;
        while (std::getline(file, line)) {
            std::string rawPath;
            if (ExtractVdfKeyValue(line, "path", rawPath)) {
                addLib(Utf8ToWide(rawPath));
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
        std::ifstream steamInf(gameRoot + L"\\garrysmod\\steam.inf", std::ios::binary);
        if (steamInf.is_open()) {
            std::string line;
            while (std::getline(steamInf, line)) {
                std::string trimmed = TrimAscii(line);
                if (trimmed.rfind("PatchVersion=", 0) == 0) {
                    info.patchVersion = SanitizeSingleLine(TrimAscii(trimmed.substr(13)));
                    break;
                }
            }
        }
    }

    // 2. Читаем garrysmod\garrysmod.ver (дата сборки и ветка на 3-й строке)
    std::string verFileBranch;
    {
        std::ifstream verFile(gameRoot + L"\\garrysmod\\garrysmod.ver", std::ios::binary);
        if (verFile.is_open()) {
            std::string line1, line2, line3;
            std::getline(verFile, line1);
            std::getline(verFile, line2);
            std::getline(verFile, line3);
            info.verDate = SanitizeSingleLine(TrimAscii(line1));
            verFileBranch = SanitizeSingleLine(TrimAscii(line3));
        }
    }

    // 3. Читаем Steam appmanifest_4000.acf (buildid и BetaKey)
    bool foundManifest = false;
    std::string mountedBetaKey;
    std::string userBetaKey;
    {
        fs::path rootPath(gameRoot);
        fs::path manifestPath = rootPath.parent_path().parent_path() / L"appmanifest_4000.acf";
        std::ifstream acf(manifestPath, std::ios::binary);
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
                        std::string prevLower = ToLowerAscii(prevLine);
                        if (prevLower == "\"mountedconfig\"") section = "MountedConfig";
                        else if (prevLower == "\"userconfig\"") section = "UserConfig";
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
                    info.buildId = SanitizeSingleLine(value);
                } else if (section == "MountedConfig" && ExtractVdfKeyValue(trimmed, "BetaKey", value)) {
                    mountedBetaKey = SanitizeSingleLine(value);
                } else if (section == "UserConfig" && ExtractVdfKeyValue(trimmed, "BetaKey", value)) {
                    userBetaKey = SanitizeSingleLine(value);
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

bool Whitelist::IsWhitelisted(const std::wstring& normalizedPath, const std::string& sha256Lower, bool* outByPathOnly) const {
    if (outByPathOnly) {
        *outByPathOnly = false;
    }
    const std::string hLower = ToLowerAscii(sha256Lower);
    if (!hLower.empty()) {
        for (const auto& h : sha256Hashes) {
            if (h == hLower) {
                return true;
            }
        }
    }
    const std::wstring lowerPath = ToLower(NormalizePath(normalizedPath));
    if (!hLower.empty() && !lowerPath.empty()) {
        for (const auto& pair : hashPathPairs) {
            if (pair.sha256 == hLower && pair.path == lowerPath) {
                return true;
            }
        }
    }
    if (!lowerPath.empty()) {
        for (const auto& p : paths) {
            if (p == lowerPath) {
                if (outByPathOnly) {
                    *outByPathOnly = true;
                }
                return true;
            }
        }
    }
    return false;
}

Whitelist LoadWhitelist(const std::wstring& filePath, bool& loaded) {
    Whitelist wl;
    loaded = false;
    wl.sourcePath = NormalizePath(filePath);
    if (wl.sourcePath.empty()) {
        return wl;
    }

    std::string hashErr;
    wl.fileSha256 = ComputeFileSha256(wl.sourcePath, &hashErr);
    if (wl.fileSha256.empty()) {
        if (!hashErr.empty() && FileExists(wl.sourcePath)) {
            wl.warnings.push_back("Не удалось вычислить SHA-256 белого списка: " + hashErr);
        }
        return wl;
    }

    std::ifstream file(wl.sourcePath, std::ios::binary);
    if (!file.is_open()) {
        return wl;
    }

    constexpr size_t kMaxLines = 50000;
    std::string line;
    bool firstLine = true;
    size_t lineCount = 0;
    size_t pathOnlyCount = 0;
    while (std::getline(file, line)) {
        if (++lineCount > kMaxLines) {
            wl.warnings.push_back("Превышен лимит строк в белом списке (50000); оставшиеся записи пропущены.");
            break;
        }
        if (firstLine) {
            StripUtf8Bom(line);
            firstLine = false;
        }
        if (HasControlOrBidiUtf8(line, /*allowTab=*/true, /*allowCr=*/true)) {
            wl.warnings.push_back("Строка " + std::to_string(lineCount) + " белого списка содержит управляющие/bidi-символы и пропущена.");
            continue;
        }

        std::string trimmed = TrimAscii(line);
        if (trimmed.empty() || trimmed[0] == '#') {
            continue;
        }

        if (IsHex64(trimmed)) {
            wl.sha256Hashes.push_back(ToLowerAscii(trimmed));
            continue;
        }

        const size_t pipePos = trimmed.find('|');
        if (pipePos != std::string::npos) {
            std::string left = TrimAscii(trimmed.substr(0, pipePos));
            std::string right = TrimAscii(trimmed.substr(pipePos + 1));
            if (IsHex64(left)) {
                if (right.empty()) {
                    wl.warnings.push_back("Строка " + std::to_string(lineCount) + " белого списка: пустой путь после '|', запись пропущена.");
                    continue;
                }
                wl.hashPathPairs.push_back(WhitelistPair{
                    ToLowerAscii(left),
                    ToLower(NormalizePath(Utf8ToWide(right)))
                });
                continue;
            }
        }

        wl.paths.push_back(ToLower(NormalizePath(Utf8ToWide(trimmed))));
        ++pathOnlyCount;
    }

    if (file.bad()) {
        wl.warnings.push_back("Ошибка чтения файла белого списка.");
        wl.sha256Hashes.clear();
        wl.hashPathPairs.clear();
        wl.paths.clear();
        return wl;
    }

    if (pathOnlyCount > 0) {
        wl.warnings.push_back(
            "В белом списке обнаружено записей только по пути (без SHA-256): " +
            std::to_string(pathOnlyCount) +
            ". Рекомендуется использовать формат <sha256> или <sha256>|<путь>."
        );
    }

    loaded = true;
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

BranchBaseline ParseBaselineStream(
    std::istream& stream,
    const std::wstring& sourceLabel,
    bool isEmbedded,
    const std::string& expectedBranch = "",
    std::string* outError = nullptr
) {
    if (outError) {
        outError->clear();
    }
    BranchBaseline bl;
    bl.embedded = isEmbedded;
    bl.sourcePath = sourceLabel;

    constexpr size_t kMaxBaselineReadBytes = 1024 * 1024;
    std::string raw;
    std::string buf(16384, '\0');
    bool truncated = false;
    while (stream) {
        stream.read(&buf[0], static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = stream.gcount();
        if (got > 0) {
            if (raw.size() + static_cast<size_t>(got) > kMaxBaselineReadBytes) {
                truncated = true;
                break;
            }
            raw.append(buf.data(), static_cast<size_t>(got));
        }
    }
    if (stream.bad()) {
        if (outError) *outError = "Ошибка чтения файла эталонной базы.";
        bl.warnings.push_back("Ошибка чтения потока эталонной базы.");
        return bl;
    }
    if (truncated) {
        if (outError) *outError = "Эталонная база превышает допустимый размер (1 МБ).";
        bl.warnings.push_back("Эталонная база превышает лимит 1 МБ.");
        return bl;
    }
    if (raw.empty()) {
        if (outError) *outError = "Файл эталонной базы пуст.";
        return bl;
    }

    bl.sha256 = ComputeBufferSha256(raw.data(), raw.size());

    std::istringstream iss(raw);
    std::string line;
    bool firstLine = true;
    size_t lineNo = 0;
    while (std::getline(iss, line)) {
        ++lineNo;
        if (firstLine) {
            StripUtf8Bom(line);
            firstLine = false;
        }
        if (HasControlOrBidiUtf8(line, /*allowTab=*/true, /*allowCr=*/true)) {
            bl.warnings.push_back("Строка " + std::to_string(lineNo) + " baseline содержит управляющие/bidi-символы и пропущена.");
            continue;
        }
        std::string trimmed = TrimAscii(line);
        if (trimmed.empty()) {
            continue;
        }
        if (trimmed[0] == '#') {
            if (trimmed.rfind("# branch=", 0) == 0) {
                bl.branch = SanitizeSingleLine(TrimAscii(trimmed.substr(9)));
            } else if (trimmed.rfind("# buildid=", 0) == 0) {
                bl.buildId = SanitizeSingleLine(TrimAscii(trimmed.substr(10)));
            } else if (ToLowerAscii(trimmed.substr(0, std::min<size_t>(trimmed.size(), 15))) == "# patchversion=") {
                bl.patchVersion = SanitizeSingleLine(TrimAscii(trimmed.substr(15)));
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
            bl.warnings.push_back("Строка " + std::to_string(lineNo) + " baseline имеет некорректный формат и пропущена.");
            continue;
        }

        std::wstring relWide = Utf8ToWide(relUtf8);
        if (!IsValidBaselineRelPath(relWide)) {
            bl.warnings.push_back("Строка " + std::to_string(lineNo) + " baseline: недопустимый путь '" +
                                  SanitizeSingleLine(TruncateUtf8Safe(relUtf8, 120)) + "'.");
            continue;
        }

        std::wstring relKey = ToLower(NormalizePath(relWide));
        auto it = bl.relPathToHash.find(relKey);
        if (it != bl.relPathToHash.end()) {
            bl.warnings.push_back("Дубликат пути в baseline (оставлена первая запись): " +
                                  SanitizeSingleLine(TruncateUtf8Safe(relUtf8, 120)));
            continue;
        }
        bl.relPathToHash.emplace(std::move(relKey), ToLowerAscii(hash));
    }

    if (!expectedBranch.empty() && !bl.branch.empty()) {
        if (NormalizeBranchName(bl.branch) != NormalizeBranchName(expectedBranch)) {
            const std::string msg = "Ветка в заголовке baseline (" + SanitizeSingleLine(bl.branch) +
                                    ") не совпадает с запрошенной (" + SanitizeSingleLine(expectedBranch) + ").";
            bl.warnings.push_back(msg);
            if (outError) *outError = msg;
            bl.relPathToHash.clear();
            bl.loaded = false;
            return bl;
        }
    }

    if (bl.relPathToHash.empty()) {
        if (outError) *outError = "Файл эталонной базы не содержит валидных SHA-256 записей.";
        bl.loaded = false;
        return bl;
    }

    bl.loaded = true;
    return bl;
}

struct HttpResponse {
    bool ok = false;
    DWORD statusCode = 0;
    std::string body;
    std::string error;
};

HttpResponse HttpGetHttpsStrict(
    const std::wstring& url,
    const std::wstring& userAgent,
    const wchar_t* extraHeaders,
    DWORD connectTimeoutMs,
    DWORD sendRecvTimeoutMs,
    size_t maxBytes
) {
    HttpResponse resp;
    if (!IsSafeExternalHttpsUrl(WideToUtf8(url))) {
        resp.error = "Некорректный или небезопасный HTTPS URL.";
        return resp;
    }

    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[2048] = {};
    wchar_t extra[2048] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    uc.lpszExtraInfo = extra;
    uc.dwExtraInfoLength = static_cast<DWORD>(std::size(extra));
    if (!WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &uc) ||
        uc.nScheme != INTERNET_SCHEME_HTTPS || uc.nPort != INTERNET_DEFAULT_HTTPS_PORT ||
        uc.dwHostNameLength == 0 || uc.dwUserNameLength != 0 || uc.dwPasswordLength != 0) {
        resp.error = "Не удалось разобрать HTTPS URL.";
        return resp;
    }

    std::wstring reqPath(path, uc.dwUrlPathLength);
    if (uc.dwExtraInfoLength > 0) {
        reqPath.append(extra, uc.dwExtraInfoLength);
    }
    if (reqPath.empty()) {
        reqPath = L"/";
    }

    UniqueHInternet hSession(WinHttpOpen(
        userAgent.c_str(),
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0
    ));
    if (!hSession) {
        resp.error = "WinHttpOpen failed (" + FormatWin32Error(GetLastError()) + ").";
        return resp;
    }
    if (!WinHttpSetTimeouts(
            hSession.Get(),
            static_cast<int>(connectTimeoutMs),
            static_cast<int>(connectTimeoutMs),
            static_cast<int>(sendRecvTimeoutMs),
            static_cast<int>(sendRecvTimeoutMs))) {
        resp.error = "WinHttpSetTimeouts failed (" + FormatWin32Error(GetLastError()) + ").";
        return resp;
    }

    UniqueHInternet hConnect(WinHttpConnect(hSession.Get(), host, uc.nPort, 0));
    if (!hConnect) {
        resp.error = "WinHttpConnect failed (" + FormatWin32Error(GetLastError()) + ").";
        return resp;
    }

    UniqueHInternet hRequest(WinHttpOpenRequest(
        hConnect.Get(),
        L"GET",
        reqPath.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE
    ));
    if (!hRequest) {
        resp.error = "WinHttpOpenRequest failed (" + FormatWin32Error(GetLastError()) + ").";
        return resp;
    }

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(hRequest.Get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy))) {
        resp.error = "Не удалось отключить HTTP-редиректы (" + FormatWin32Error(GetLastError()) + ").";
        return resp;
    }
    DWORD disableFeatures = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    if (!WinHttpSetOption(hRequest.Get(), WINHTTP_OPTION_DISABLE_FEATURE, &disableFeatures, sizeof(disableFeatures))) {
        resp.error = "Не удалось отключить cookies/auth в WinHTTP (" + FormatWin32Error(GetLastError()) + ").";
        return resp;
    }
    DWORD enableFeatures = WINHTTP_ENABLE_SSL_REVOCATION;
    if (!WinHttpSetOption(hRequest.Get(), WINHTTP_OPTION_ENABLE_FEATURE, &enableFeatures, sizeof(enableFeatures))) {
        resp.error = "Не удалось включить проверку отзыва TLS-сертификата (" + FormatWin32Error(GetLastError()) + ").";
        return resp;
    }

    const DWORD hdrLen = extraHeaders ? static_cast<DWORD>(-1) : 0;
    if (!WinHttpSendRequest(hRequest.Get(), extraHeaders ? extraHeaders : WINHTTP_NO_ADDITIONAL_HEADERS,
                            hdrLen, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hRequest.Get(), nullptr)) {
        resp.error = "Не удалось выполнить HTTPS-запрос (офлайн или таймаут).";
        return resp;
    }

    DWORD sz = sizeof(resp.statusCode);
    if (!WinHttpQueryHeaders(hRequest.Get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &resp.statusCode, &sz, WINHTTP_NO_HEADER_INDEX)) {
        resp.error = "Не удалось прочитать код ответа HTTP.";
        return resp;
    }
    if (resp.statusCode != 200) {
        resp.error = "HTTP " + std::to_string(resp.statusCode);
        return resp;
    }

    // Проверяем заголовок Content-Length, если он присутствует
    bool hasContentLength = false;
    uint64_t contentLength = 0;
    wchar_t clBuf[64] = {};
    DWORD clBytes = sizeof(clBuf);
    if (WinHttpQueryHeaders(hRequest.Get(), WINHTTP_QUERY_CONTENT_LENGTH,
                            WINHTTP_HEADER_NAME_BY_INDEX, clBuf, &clBytes, WINHTTP_NO_HEADER_INDEX)) {
        std::wstring clStr(clBuf, wcsnlen(clBuf, std::size(clBuf)));
        if (!clStr.empty()) {
            uint64_t parsed = 0;
            bool validNum = true;
            for (wchar_t ch : clStr) {
                if (ch < L'0' || ch > L'9') {
                    validNum = false;
                    break;
                }
                const uint64_t digit = static_cast<uint64_t>(ch - L'0');
                if (parsed > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
                    validNum = false;
                    break;
                }
                parsed = parsed * 10ULL + digit;
            }
            if (validNum) {
                hasContentLength = true;
                contentLength = parsed;
                if (contentLength > maxBytes) {
                    resp.error = "Ответ сервера превышает допустимый лимит размера.";
                    return resp;
                }
            }
        }
    }

    bool readFailed = false;
    bool truncated = false;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest.Get(), &avail)) {
            readFailed = true;
            break;
        }
        if (avail == 0) {
            break;
        }
        if (resp.body.size() >= maxBytes) {
            truncated = true;
            break;
        }
        const size_t remaining = maxBytes - resp.body.size();
        const size_t toRead = std::min<size_t>(avail, std::min<size_t>(remaining, 65536));
        std::string chunk(toRead, '\0');
        DWORD got = 0;
        if (!WinHttpReadData(hRequest.Get(), &chunk[0], static_cast<DWORD>(toRead), &got)) {
            readFailed = true;
            break;
        }
        if (got == 0) {
            break;
        }
        chunk.resize(got);
        resp.body += chunk;
    }

    if (readFailed) {
        resp.body.clear();
        resp.error = "Ошибка чтения ответа сервера (WinHTTP).";
        return resp;
    }
    if (truncated) {
        resp.body.clear();
        resp.error = "Ответ сервера превысил допустимый лимит размера.";
        return resp;
    }
    if (hasContentLength && resp.body.size() != contentLength) {
        resp.body.clear();
        resp.error = "Получен неполный ответ сервера (несовпадение Content-Length).";
        return resp;
    }

    resp.ok = true;
    return resp;
}

bool RvaToFileOffsetHelper(DWORD rva, const std::vector<IMAGE_SECTION_HEADER>& secs, uint64_t fileSize, uint64_t& outOffset) {
    const uint64_t rva64 = rva;
    for (const auto& sec : secs) {
        const uint64_t va = sec.VirtualAddress;
        const uint64_t size = std::max<uint64_t>(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (size == 0) {
            continue;
        }
        if (rva64 >= va && (rva64 - va) < size) {
            const uint64_t delta = rva64 - va;
            if (delta < sec.SizeOfRawData) {
                const uint64_t rawPtr = sec.PointerToRawData;
                if (rawPtr <= fileSize && delta < fileSize - rawPtr) {
                    outOffset = rawPtr + delta;
                    return true;
                }
            }
            return false;
        }
    }
    return false;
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
    std::ifstream file(filePath, std::ios::binary);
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
    return ParseBaselineStream(iss, L"[вшита] " + Utf8ToWide(branch), true, branch);
}

bool VerifyBaselineSignature(
    const std::string& rawBaselineBytes,
    const std::string& sigHex,
    std::string& outError
) {
    outError.clear();
    if (!kBaselineSigningPubKeyEnabled) {
        outError = "Публичный ключ проверки подписи baseline не настроен.";
        return false;
    }

    std::string trimmed = TrimAscii(sigHex);
    if (trimmed.size() != 128) {
        outError = "Некорректная длина подписи baseline (ожидается 128 hex-символов).";
        return false;
    }

    auto hexNibble = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') return ch - '0';
        if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
        if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
        return -1;
    };

    uint8_t sigBytes[64] = {};
    for (size_t i = 0; i < 64; ++i) {
        int hi = hexNibble(trimmed[i * 2]);
        int lo = hexNibble(trimmed[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            outError = "Подпись baseline содержит недопустимые символы.";
            return false;
        }
        sigBytes[i] = static_cast<uint8_t>((hi << 4) | lo);
    }

    // Вычисляем SHA-256 дайджест сырых байт baseline
    BCRYPT_ALG_HANDLE hHashAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    auto hashAlgGuard = MakeScopeExit([&]() {
        if (hHash) BCryptDestroyHash(hHash);
        if (hHashAlg) BCryptCloseAlgorithmProvider(hHashAlg, 0);
    });

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hHashAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        outError = "Не удалось открыть CNG SHA-256 для проверки подписи baseline.";
        return false;
    }
    DWORD hashObjSize = 0;
    DWORD cbRes = 0;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(hHashAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjSize), sizeof(hashObjSize), &cbRes, 0)) || hashObjSize == 0) {
        outError = "Не удалось получить размер объекта хэша CNG.";
        return false;
    }
    std::vector<UCHAR> hashObj(hashObjSize);
    if (!BCRYPT_SUCCESS(BCryptCreateHash(hHashAlg, &hHash, hashObj.data(), hashObjSize, nullptr, 0, 0))) {
        outError = "Не удалось создать объект хэша CNG.";
        return false;
    }
    size_t offset = 0;
    while (offset < rawBaselineBytes.size()) {
        ULONG chunk = static_cast<ULONG>(std::min<size_t>(rawBaselineBytes.size() - offset, 64u * 1024u * 1024u));
        if (!BCRYPT_SUCCESS(BCryptHashData(hHash, reinterpret_cast<PUCHAR>(const_cast<char*>(rawBaselineBytes.data() + offset)), chunk, 0))) {
            outError = "Ошибка хэширования данных baseline.";
            return false;
        }
        offset += chunk;
    }
    UCHAR digest[32] = {};
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hHash, digest, sizeof(digest), 0))) {
        outError = "Ошибка финализации SHA-256 для baseline.";
        return false;
    }

    // Импортируем встроенный публичный ключ ECDSA P-256 (BCRYPT_ECCKEY_BLOB + 32B X + 32B Y)
    BCRYPT_ALG_HANDLE hSignAlg = nullptr;
    BCRYPT_KEY_HANDLE hPubKey = nullptr;
    auto signGuard = MakeScopeExit([&]() {
        if (hPubKey) BCryptDestroyKey(hPubKey);
        if (hSignAlg) BCryptCloseAlgorithmProvider(hSignAlg, 0);
    });

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hSignAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0))) {
        outError = "Не удалось открыть CNG ECDSA_P256.";
        return false;
    }

    uint8_t keyBlob[sizeof(BCRYPT_ECCKEY_BLOB) + 64] = {};
    BCRYPT_ECCKEY_BLOB hdr = {};
    hdr.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr.cbKey = 32;
    std::memcpy(keyBlob, &hdr, sizeof(hdr));
    std::memcpy(keyBlob + sizeof(hdr), kBaselineSigningPubKeyXY.data(), 64);

    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(hSignAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hPubKey, keyBlob, static_cast<ULONG>(sizeof(keyBlob)), 0))) {
        outError = "Не удалось импортировать встроенный публичный ключ baseline.";
        return false;
    }

    NTSTATUS verifyStatus = BCryptVerifySignature(
        hPubKey,
        nullptr,
        digest,
        sizeof(digest),
        sigBytes,
        sizeof(sigBytes),
        0
    );
    if (!BCRYPT_SUCCESS(verifyStatus)) {
        outError = "Подпись baseline не прошла проверку ECDSA P-256.";
        return false;
    }
    return true;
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

    constexpr size_t kMaxBaselineBytes = 512 * 1024;
    const std::wstring ua = L"gcheck/" + std::wstring(kAppVersion);
    HttpResponse resp = HttpGetHttpsStrict(rawUrl, ua, nullptr, 4000, 5000, kMaxBaselineBytes);
    if (!resp.ok) {
        if (resp.statusCode != 0 && resp.statusCode != 200) {
            outError = "GitHub вернул HTTP " + std::to_string(resp.statusCode) + " для " + gmodBranch + ".txt";
        } else {
            outError = resp.error.empty() ? "Не удалось загрузить базу с GitHub (офлайн или таймаут)." : resp.error;
        }
        return BranchBaseline{};
    }
    if (resp.body.empty()) {
        outError = "Пустой ответ от GitHub для " + gmodBranch + ".txt";
        return BranchBaseline{};
    }

    bool sigVerified = false;
    if (kBaselineSigningPubKeyEnabled) {
        constexpr size_t kMaxSigBytes = 1024;
        HttpResponse sigResp = HttpGetHttpsStrict(rawUrl + L".sig", ua, nullptr, 4000, 5000, kMaxSigBytes);
        if (!sigResp.ok) {
            outError = (sigResp.statusCode != 0 && sigResp.statusCode != 200)
                ? ("Отсутствует файл подписи " + gmodBranch + ".txt.sig (HTTP " + std::to_string(sigResp.statusCode) + ").")
                : ("Не удалось загрузить подпись baseline: " + sigResp.error);
            return BranchBaseline{};
        }
        std::string sigErr;
        if (!VerifyBaselineSignature(resp.body, sigResp.body, sigErr)) {
            outError = "Отклонён неподтверждённый baseline [" + gmodBranch + "]: " + sigErr;
            return BranchBaseline{};
        }
        sigVerified = true;
    }

    std::istringstream iss(resp.body);
    std::string parseErr;
    BranchBaseline bl = ParseBaselineStream(iss, L"[GitHub] " + Utf8ToWide(gmodBranch), false, gmodBranch, &parseErr);
    if (!bl.loaded) {
        outError = parseErr.empty() ? "Файл базы на GitHub не содержит валидных SHA-256 записей." : parseErr;
        return BranchBaseline{};
    }
    bl.fromGithub = true;
    if (!sigVerified) {
        bl.warnings.push_back(
            "Криптоподпись baseline не настроена (kBaselineSigningPubKeyEnabled=false в src/baseline_pubkey.hpp) — доверяется HTTPS-источник GitHub."
        );
    }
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

struct SemVer {
    std::vector<uint64_t> nums;
    bool isPrerelease = false;
    bool valid = false;
};

SemVer ParseSemVer(const std::string& raw) {
    SemVer v;
    std::string s = NormalizeVersionTag(raw);
    if (s.empty()) {
        return v;
    }
    // Отбрасываем build metadata (+...)
    const size_t plusPos = s.find('+');
    if (plusPos != std::string::npos) {
        s.resize(plusPos);
    }
    const size_t dashPos = s.find('-');
    if (dashPos != std::string::npos) {
        v.isPrerelease = true;
        s.resize(dashPos);
    }
    if (s.empty()) {
        return v;
    }

    size_t pos = 0;
    while (pos <= s.size()) {
        const size_t dot = s.find('.', pos);
        const size_t end = (dot == std::string::npos) ? s.size() : dot;
        const std::string part = s.substr(pos, end - pos);
        if (part.empty()) {
            return SemVer{};
        }
        uint64_t num = 0;
        for (char ch : part) {
            if (ch < '0' || ch > '9') {
                return SemVer{};
            }
            const uint64_t d = static_cast<uint64_t>(ch - '0');
            if (num > (std::numeric_limits<uint64_t>::max() - d) / 10ULL) {
                return SemVer{};
            }
            num = num * 10ULL + d;
        }
        v.nums.push_back(num);
        if (v.nums.size() > 8) {
            return SemVer{};
        }
        if (dot == std::string::npos) {
            break;
        }
        pos = dot + 1;
    }
    v.valid = !v.nums.empty();
    return v;
}

bool IsRemoteVersionNewer(const SemVer& remote, const SemVer& local) {
    const size_t count = std::max(remote.nums.size(), local.nums.size());
    for (size_t i = 0; i < count; ++i) {
        const uint64_t r = (i < remote.nums.size()) ? remote.nums[i] : 0;
        const uint64_t l = (i < local.nums.size()) ? local.nums[i] : 0;
        if (r != l) {
            return r > l;
        }
    }
    if (local.isPrerelease && !remote.isPrerelease) {
        return true;
    }
    return false;
}

void SkipJsonWs(const std::string& json, size_t& pos) {
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) {
        ++pos;
    }
}

bool ParseHex4(const std::string& s, size_t pos, uint16_t& out) {
    if (pos + 4 > s.size()) {
        return false;
    }
    uint16_t val = 0;
    for (size_t i = 0; i < 4; ++i) {
        const char c = s[pos + i];
        uint16_t digit = 0;
        if (c >= '0' && c <= '9') digit = static_cast<uint16_t>(c - '0');
        else if (c >= 'a' && c <= 'f') digit = static_cast<uint16_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') digit = static_cast<uint16_t>(c - 'A' + 10);
        else return false;
        val = static_cast<uint16_t>((val << 4) | digit);
    }
    out = val;
    return true;
}

void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool ParseJsonString(const std::string& json, size_t& pos, std::string& outVal) {
    outVal.clear();
    if (pos >= json.size() || json[pos] != '"') {
        return false;
    }
    ++pos;
    while (pos < json.size()) {
        const unsigned char c = static_cast<unsigned char>(json[pos++]);
        if (c == '"') {
            return true;
        }
        if (c < 0x20) {
            return false;
        }
        if (c == '\\') {
            if (pos >= json.size()) {
                return false;
            }
            const char esc = json[pos++];
            switch (esc) {
                case '"':  outVal.push_back('"'); break;
                case '\\': outVal.push_back('\\'); break;
                case '/':  outVal.push_back('/'); break;
                case 'b':  outVal.push_back('\b'); break;
                case 'f':  outVal.push_back('\f'); break;
                case 'n':  outVal.push_back('\n'); break;
                case 'r':  outVal.push_back('\r'); break;
                case 't':  outVal.push_back('\t'); break;
                case 'u': {
                    uint16_t u1 = 0;
                    if (!ParseHex4(json, pos, u1)) {
                        return false;
                    }
                    pos += 4;
                    if (u1 >= 0xD800 && u1 <= 0xDBFF) {
                        if (pos + 2 > json.size() || json[pos] != '\\' || json[pos + 1] != 'u') {
                            return false;
                        }
                        uint16_t u2 = 0;
                        if (!ParseHex4(json, pos + 2, u2) || u2 < 0xDC00 || u2 > 0xDFFF) {
                            return false;
                        }
                        pos += 6;
                        const uint32_t cp = 0x10000U +
                                            ((static_cast<uint32_t>(u1 - 0xD800U)) << 10) +
                                            static_cast<uint32_t>(u2 - 0xDC00U);
                        AppendUtf8CodePoint(outVal, cp);
                    } else if (u1 >= 0xDC00 && u1 <= 0xDFFF) {
                        return false;
                    } else {
                        AppendUtf8CodePoint(outVal, u1);
                    }
                    break;
                }
                default:
                    return false;
            }
        } else {
            outVal.push_back(static_cast<char>(c));
        }
    }
    return false;
}

bool SkipJsonValue(const std::string& json, size_t& pos, int depth) {
    if (depth > 64) {
        return false;
    }
    SkipJsonWs(json, pos);
    if (pos >= json.size()) {
        return false;
    }
    const char c = json[pos];
    if (c == '"') {
        std::string ignored;
        return ParseJsonString(json, pos, ignored);
    }
    if (c == '{') {
        ++pos;
        SkipJsonWs(json, pos);
        if (pos < json.size() && json[pos] == '}') {
            ++pos;
            return true;
        }
        for (;;) {
            SkipJsonWs(json, pos);
            std::string ignoredKey;
            if (!ParseJsonString(json, pos, ignoredKey)) {
                return false;
            }
            SkipJsonWs(json, pos);
            if (pos >= json.size() || json[pos] != ':') {
                return false;
            }
            ++pos;
            if (!SkipJsonValue(json, pos, depth + 1)) {
                return false;
            }
            SkipJsonWs(json, pos);
            if (pos >= json.size()) return false;
            if (json[pos] == ',') {
                ++pos;
                continue;
            }
            if (json[pos] == '}') {
                ++pos;
                return true;
            }
            return false;
        }
    }
    if (c == '[') {
        ++pos;
        SkipJsonWs(json, pos);
        if (pos < json.size() && json[pos] == ']') {
            ++pos;
            return true;
        }
        for (;;) {
            if (!SkipJsonValue(json, pos, depth + 1)) {
                return false;
            }
            SkipJsonWs(json, pos);
            if (pos >= json.size()) return false;
            if (json[pos] == ',') {
                ++pos;
                continue;
            }
            if (json[pos] == ']') {
                ++pos;
                return true;
            }
            return false;
        }
    }
    if (json.compare(pos, 4, "true") == 0) {
        pos += 4;
        return true;
    }
    if (json.compare(pos, 5, "false") == 0) {
        pos += 5;
        return true;
    }
    if (json.compare(pos, 4, "null") == 0) {
        pos += 4;
        return true;
    }
    // Число
    if (c == '-' || (c >= '0' && c <= '9')) {
        size_t start = pos;
        if (json[pos] == '-') ++pos;
        if (pos >= json.size() || json[pos] < '0' || json[pos] > '9') return false;
        while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') ++pos;
        if (pos < json.size() && json[pos] == '.') {
            ++pos;
            if (pos >= json.size() || json[pos] < '0' || json[pos] > '9') return false;
            while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') ++pos;
        }
        if (pos < json.size() && (json[pos] == 'e' || json[pos] == 'E')) {
            ++pos;
            if (pos < json.size() && (json[pos] == '+' || json[pos] == '-')) ++pos;
            if (pos >= json.size() || json[pos] < '0' || json[pos] > '9') return false;
            while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') ++pos;
        }
        return pos > start;
    }
    return false;
}

bool ExtractJsonStringField(const std::string& json, const std::string& targetKey, std::string& outVal) {
    outVal.clear();
    size_t pos = 0;
    SkipJsonWs(json, pos);
    if (pos >= json.size() || json[pos] != '{') {
        return false;
    }
    ++pos;
    SkipJsonWs(json, pos);
    if (pos < json.size() && json[pos] == '}') {
        return false;
    }

    for (;;) {
        SkipJsonWs(json, pos);
        std::string key;
        if (!ParseJsonString(json, pos, key)) {
            return false;
        }
        SkipJsonWs(json, pos);
        if (pos >= json.size() || json[pos] != ':') {
            return false;
        }
        ++pos;
        SkipJsonWs(json, pos);
        if (key == targetKey) {
            if (pos < json.size() && json[pos] == '"') {
                return ParseJsonString(json, pos, outVal);
            }
            return false;
        }
        if (!SkipJsonValue(json, pos, 1)) {
            return false;
        }
        SkipJsonWs(json, pos);
        if (pos >= json.size()) {
            return false;
        }
        if (json[pos] == ',') {
            ++pos;
            continue;
        }
        if (json[pos] == '}') {
            return false;
        }
        return false;
    }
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

    constexpr size_t kMaxJsonBytes = 128 * 1024;
    const std::wstring ua = L"gcheck/" + Utf8ToWide(res.localVersion);
    const wchar_t* hdr = L"Accept: application/vnd.github+json\r\n";
    HttpResponse resp = HttpGetHttpsStrict(apiUrl, ua, hdr, 3000, 4000, kMaxJsonBytes);
    if (!resp.ok) {
        if (resp.statusCode != 0 && resp.statusCode != 200) {
            res.error = "GitHub HTTP " + std::to_string(resp.statusCode);
        } else {
            res.error = resp.error.empty() ? "офлайн или таймаут" : resp.error;
        }
        return res;
    }
    if (resp.body.empty()) {
        res.error = "Пустой ответ от GitHub API.";
        return res;
    }

    std::string tagRaw;
    if (!ExtractJsonStringField(resp.body, "tag_name", tagRaw)) {
        res.error = "В ответе GitHub отсутствует tag_name.";
        return res;
    }
    res.remoteVersion = SanitizeSingleLine(NormalizeVersionTag(tagRaw));
    if (res.remoteVersion.empty()) {
        res.error = "Пустой tag_name на GitHub.";
        return res;
    }

    const SemVer remoteSv = ParseSemVer(res.remoteVersion);
    const SemVer localSv = ParseSemVer(res.localVersion);
    if (!remoteSv.valid || !localSv.valid) {
        res.error = "Некорректный формат версии (semver) для сравнения.";
        return res;
    }

    std::string htmlUrl;
    if (ExtractJsonStringField(resp.body, "html_url", htmlUrl) &&
        IsAllowedGithubReleaseUrl(htmlUrl, kGithubRepoUrl)) {
        res.releaseUrl = std::move(htmlUrl);
    } else {
        res.releaseUrl = WideToUtf8(BuildGithubReleasesPageUrl(kGithubRepoUrl));
    }

    res.checked = true;
    res.updateAvailable = IsRemoteVersionNewer(remoteSv, localSv);
    return res;
}

std::string ComputeBufferSha256(const void* data, size_t size) {
    if (size > 0 && !data) {
        return {};
    }

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    auto cleanup = MakeScopeExit([&]() {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    });

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return {};
    }
    DWORD objectSize = 0;
    DWORD dataSize = 0;
    DWORD hashSize = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectSize), sizeof(DWORD), &dataSize, 0) != 0 ||
        objectSize == 0) {
        return {};
    }
    if (BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashSize), sizeof(DWORD), &dataSize, 0) != 0 ||
        hashSize == 0) {
        return {};
    }

    std::vector<unsigned char> hashObject(objectSize);
    std::vector<unsigned char> hashValue(hashSize);
    if (BCryptCreateHash(alg, &hash, hashObject.data(), objectSize, nullptr, 0, 0) != 0) {
        return {};
    }

    const unsigned char* ptr = static_cast<const unsigned char*>(data);
    size_t remaining = size;
    constexpr size_t kChunkMax = 64ULL * 1024ULL * 1024ULL;
    while (remaining > 0) {
        const ULONG chunk = static_cast<ULONG>(std::min<size_t>(
            remaining,
            std::min<size_t>(kChunkMax, static_cast<size_t>(std::numeric_limits<ULONG>::max()))
        ));
        if (BCryptHashData(hash, const_cast<PUCHAR>(ptr), chunk, 0) != 0) {
            return {};
        }
        ptr += chunk;
        remaining -= chunk;
    }

    if (BCryptFinishHash(hash, hashValue.data(), hashSize, 0) != 0) {
        return {};
    }
    return BytesToHex(hashValue.data(), hashValue.size());
}

std::string ComputeSelfExeSha256() {
    std::wstring exePath = GetModuleFileNameDynamic(nullptr);
    if (exePath.empty()) {
        return {};
    }
    return ComputeFileSha256(exePath);
}

bool FileStartsWithPeMagic(const std::wstring& filePath) {
    UniqueHandle h(CreateFileW(
        ToExtendedPathIfNeeded(NormalizePath(filePath)).c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    ));
    if (!h || GetFileType(h.Get()) != FILE_TYPE_DISK) {
        return false;
    }
    std::vector<BYTE> buf(1024);
    DWORD readBytes = 0;
    if (!ReadFile(h.Get(), buf.data(), static_cast<DWORD>(buf.size()), &readBytes, nullptr)) {
        return false;
    }
    buf.resize(readBytes);
    IMAGE_DOS_HEADER dos = {};
    if (!ReadPod(buf, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    const uint64_t ntOff = static_cast<uint64_t>(dos.e_lfanew);
    DWORD ntSig = 0;
    IMAGE_FILE_HEADER fh = {};
    if (!ReadPod(buf, ntOff, ntSig) || ntSig != IMAGE_NT_SIGNATURE) {
        return false;
    }
    return ReadPod(buf, ntOff + sizeof(DWORD), fh);
}

PeMetadata ReadPeMetadata(const std::wstring& filePath) {
    PeMetadata meta;
    if (!FileExists(filePath)) {
        return meta;
    }

    // 1. VersionInfo (OriginalFilename, InternalName, ProductName, FileDescription)
    DWORD dummy = 0;
    DWORD verSize = GetFileVersionInfoSizeW(filePath.c_str(), &dummy);
    if (verSize > 0 && verSize < 2 * 1024 * 1024) {
        std::vector<BYTE> verBuf(verSize);
        if (GetFileVersionInfoW(filePath.c_str(), 0, verSize, verBuf.data())) {
            struct LangCp { WORD lang; WORD cp; };
            void* transPtr = nullptr;
            UINT transBytes = 0;
            wchar_t lcp[32] = L"040904b0";
            if (VerQueryValueW(verBuf.data(), L"\\VarFileInfo\\Translation", &transPtr, &transBytes) &&
                transPtr && transBytes >= sizeof(LangCp)) {
                LangCp trans = {};
                std::memcpy(&trans, transPtr, sizeof(trans));
                swprintf_s(lcp, L"%04x%04x", trans.lang, trans.cp);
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
    UniqueHandle h(CreateFileW(
        ToExtendedPathIfNeeded(NormalizePath(filePath)).c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    ));
    if (!h || GetFileType(h.Get()) != FILE_TYPE_DISK) {
        return meta;
    }

    LARGE_INTEGER fsizeLi = {};
    if (!GetFileSizeEx(h.Get(), &fsizeLi) || fsizeLi.QuadPart < 0x100 || fsizeLi.QuadPart > 64LL * 1024LL * 1024LL) {
        return meta;
    }
    const uint64_t fsize = static_cast<uint64_t>(fsizeLi.QuadPart);

    std::vector<BYTE> hdr;
    if (!ReadRangeFromFile(h.Get(), fsize, 0, 16384, hdr)) {
        return meta;
    }

    IMAGE_DOS_HEADER dos = {};
    if (!ReadPod(hdr, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
        return meta;
    }
    const uint64_t ntOff = static_cast<uint64_t>(dos.e_lfanew);
    DWORD ntSig = 0;
    if (!ReadPod(hdr, ntOff, ntSig) || ntSig != IMAGE_NT_SIGNATURE) {
        return meta;
    }
    IMAGE_FILE_HEADER fh = {};
    if (!ReadPod(hdr, ntOff + sizeof(DWORD), fh)) {
        return meta;
    }
    const uint64_t optOff = ntOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (fh.SizeOfOptionalHeader < sizeof(WORD) || optOff > hdr.size() || fh.SizeOfOptionalHeader > hdr.size() - optOff) {
        meta.isValidPe = true;
        return meta;
    }

    meta.isValidPe = true;
    const uint64_t optEnd = optOff + fh.SizeOfOptionalHeader;
    WORD optMagic = 0;
    if (!ReadPod(hdr, optOff, optMagic)) {
        return meta;
    }

    IMAGE_DATA_DIRECTORY dbgDir = {};
    if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        const uint64_t numRvaOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER64, NumberOfRvaAndSizes);
        DWORD numRva = 0;
        if (fh.SizeOfOptionalHeader >= offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) &&
            ReadPod(hdr, numRvaOff, numRva) && numRva > IMAGE_DIRECTORY_ENTRY_DEBUG) {
            const uint64_t entryOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) +
                                      static_cast<uint64_t>(IMAGE_DIRECTORY_ENTRY_DEBUG) * sizeof(IMAGE_DATA_DIRECTORY);
            if (entryOff <= optEnd && sizeof(IMAGE_DATA_DIRECTORY) <= optEnd - entryOff) {
                ReadPod(hdr, entryOff, dbgDir);
            }
        }
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        const uint64_t numRvaOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER32, NumberOfRvaAndSizes);
        DWORD numRva = 0;
        if (fh.SizeOfOptionalHeader >= offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) &&
            ReadPod(hdr, numRvaOff, numRva) && numRva > IMAGE_DIRECTORY_ENTRY_DEBUG) {
            const uint64_t entryOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) +
                                      static_cast<uint64_t>(IMAGE_DIRECTORY_ENTRY_DEBUG) * sizeof(IMAGE_DATA_DIRECTORY);
            if (entryOff <= optEnd && sizeof(IMAGE_DATA_DIRECTORY) <= optEnd - entryOff) {
                ReadPod(hdr, entryOff, dbgDir);
            }
        }
    }

    const uint64_t secOff = optEnd;
    const uint64_t secTableBytes = static_cast<uint64_t>(fh.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    if (fh.NumberOfSections == 0 || secOff > hdr.size() || secTableBytes > hdr.size() - secOff) {
        return meta;
    }

    std::vector<IMAGE_SECTION_HEADER> secs(fh.NumberOfSections);
    std::memcpy(secs.data(), hdr.data() + static_cast<size_t>(secOff), static_cast<size_t>(secTableBytes));

    if (dbgDir.VirtualAddress != 0 && dbgDir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY) && dbgDir.Size <= 4096) {
        uint64_t dbgOff = 0;
        if (RvaToFileOffsetHelper(dbgDir.VirtualAddress, secs, fsize, dbgOff) &&
            dbgOff > 0 && dbgOff <= fsize && static_cast<uint64_t>(dbgDir.Size) <= fsize - dbgOff) {
            std::vector<BYTE> dbgBuf;
            if (ReadRangeFromFile(h.Get(), fsize, dbgOff, dbgDir.Size, dbgBuf) &&
                dbgBuf.size() >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
                const size_t count = dbgBuf.size() / sizeof(IMAGE_DEBUG_DIRECTORY);
                for (size_t i = 0; i < count; ++i) {
                    IMAGE_DEBUG_DIRECTORY dir = {};
                    if (!ReadPod(dbgBuf, static_cast<uint64_t>(i) * sizeof(IMAGE_DEBUG_DIRECTORY), dir)) {
                        break;
                    }
                    if (dir.Type == IMAGE_DEBUG_TYPE_CODEVIEW &&
                        dir.SizeOfData >= 25 && dir.SizeOfData <= 1024 &&
                        dir.PointerToRawData > 0 &&
                        static_cast<uint64_t>(dir.PointerToRawData) <= fsize &&
                        static_cast<uint64_t>(dir.SizeOfData) <= fsize - static_cast<uint64_t>(dir.PointerToRawData)) {
                        std::vector<BYTE> cv;
                        if (ReadRangeFromFile(h.Get(), fsize, dir.PointerToRawData, dir.SizeOfData, cv) &&
                            cv.size() >= 25 && std::memcmp(cv.data(), "RSDS", 4) == 0) {
                            const char* pdb = reinterpret_cast<const char*>(cv.data() + 24);
                            const size_t maxLen = cv.size() - 24;
                            const size_t slen = strnlen(pdb, maxLen);
                            meta.pdbPath = Utf8ToWide(std::string(pdb, slen));
                            break;
                        }
                    }
                }
            }
        }
    }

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
    struct UNICODE_STR_NATIVE {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR Buffer;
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
    static_assert(sizeof(UNICODE_STR_32) == 8, "UNICODE_STR_32 layout mismatch");
    static_assert(sizeof(UNICODE_STR_64) == 16, "UNICODE_STR_64 layout mismatch");

    using NtQueryInfoProcFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    constexpr ULONG kProcessBasicInformation = 0;
    constexpr ULONG kProcessWow64Information = 26;
    constexpr ULONG kProcessCommandLineInformation = 60;
    constexpr USHORT kMaxCmdBytes = 65534;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQIP = ntdll ? reinterpret_cast<NtQueryInfoProcFn>(GetProcAddress(ntdll, "NtQueryInformationProcess")) : nullptr;
    if (!pNtQIP) {
        return {};
    }

    // 1. Предпочтительный способ (Windows 8.1+): ProcessCommandLineInformation (60) без PROCESS_VM_READ
    {
        UniqueHandle procLimited(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
        if (procLimited) {
            ULONG needed = 0;
            LONG st = pNtQIP(procLimited.Get(), kProcessCommandLineInformation, nullptr, 0, &needed);
            const LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004L);
            const LONG kStatusBufferTooSmall = static_cast<LONG>(0xC0000023L);
            const LONG kStatusBufferOverflow = static_cast<LONG>(0x80000005L);
            if ((st == kStatusInfoLengthMismatch || st == kStatusBufferTooSmall || st == kStatusBufferOverflow) &&
                needed >= sizeof(UNICODE_STR_NATIVE) &&
                needed <= static_cast<ULONG>(kMaxCmdBytes) + static_cast<ULONG>(sizeof(UNICODE_STR_NATIVE)) + 64U) {
                std::vector<BYTE> buf(needed);
                ULONG retLen = 0;
                st = pNtQIP(procLimited.Get(), kProcessCommandLineInformation, buf.data(), static_cast<ULONG>(buf.size()), &retLen);
                if (st == 0 && retLen >= sizeof(UNICODE_STR_NATIVE) && retLen <= buf.size()) {
                    UNICODE_STR_NATIVE us = {};
                    std::memcpy(&us, buf.data(), sizeof(us));
                    if (us.Buffer != nullptr &&
                        us.Length >= sizeof(wchar_t) &&
                        (us.Length % sizeof(wchar_t)) == 0 &&
                        us.Length <= kMaxCmdBytes) {
                        const uintptr_t baseAddr = reinterpret_cast<uintptr_t>(buf.data());
                        const uintptr_t endAddr = baseAddr + static_cast<uintptr_t>(retLen);
                        const uintptr_t strAddr = reinterpret_cast<uintptr_t>(us.Buffer);
                        if (strAddr >= baseAddr && strAddr <= endAddr && us.Length <= endAddr - strAddr) {
                            std::wstring cmd(us.Length / sizeof(wchar_t), L'\0');
                            std::memcpy(&cmd[0], us.Buffer, us.Length);
                            while (!cmd.empty() && cmd.back() == L'\0') cmd.pop_back();
                            return cmd;
                        }
                    }
                }
            }
        }
    }

    // 2. Фолбэк через чтение PEB удалённого процесса
    UniqueHandle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!proc) {
        return {};
    }

    BOOL isWow64 = FALSE;
    if (!IsWow64Process(proc.Get(), &isWow64)) {
        return {};
    }

    SIZE_T readBytes = 0;
    std::wstring cmd;

    if (isWow64) {
        ULONG_PTR peb32 = 0;
        if (pNtQIP(proc.Get(), kProcessWow64Information, &peb32, sizeof(peb32), nullptr) == 0 && peb32 != 0) {
            DWORD procParams32 = 0;
            if (ReadProcessMemory(proc.Get(), reinterpret_cast<const BYTE*>(peb32) + 0x10,
                                  &procParams32, sizeof(procParams32), &readBytes) &&
                readBytes == sizeof(procParams32) && procParams32 != 0) {
                UNICODE_STR_32 cmdUs = {};
                if (ReadProcessMemory(proc.Get(), reinterpret_cast<const BYTE*>(static_cast<uintptr_t>(procParams32)) + 0x40,
                                      &cmdUs, sizeof(cmdUs), &readBytes) &&
                    readBytes == sizeof(cmdUs) &&
                    cmdUs.Length >= sizeof(wchar_t) &&
                    (cmdUs.Length % sizeof(wchar_t)) == 0 &&
                    cmdUs.Length <= kMaxCmdBytes &&
                    cmdUs.Buffer != 0) {
                    cmd.resize(cmdUs.Length / sizeof(wchar_t), L'\0');
                    if (!ReadProcessMemory(proc.Get(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(cmdUs.Buffer)),
                                           &cmd[0], cmdUs.Length, &readBytes) ||
                        readBytes != cmdUs.Length) {
                        cmd.clear();
                    }
                }
            }
        }
    } else {
        PROCESS_BASIC_INFO_MINI pbi = {};
        if (pNtQIP(proc.Get(), kProcessBasicInformation, &pbi, sizeof(pbi), nullptr) == 0 && pbi.PebBaseAddress != nullptr) {
#ifdef _WIN64
            ULONGLONG procParams = 0;
            if (ReadProcessMemory(proc.Get(), reinterpret_cast<const BYTE*>(pbi.PebBaseAddress) + 0x20,
                                  &procParams, sizeof(procParams), &readBytes) &&
                readBytes == sizeof(procParams) && procParams != 0) {
                UNICODE_STR_64 cmdUs = {};
                if (ReadProcessMemory(proc.Get(), reinterpret_cast<const BYTE*>(static_cast<uintptr_t>(procParams)) + 0x70,
                                      &cmdUs, sizeof(cmdUs), &readBytes) &&
                    readBytes == sizeof(cmdUs) &&
                    cmdUs.Length >= sizeof(wchar_t) &&
                    (cmdUs.Length % sizeof(wchar_t)) == 0 &&
                    cmdUs.Length <= kMaxCmdBytes &&
                    cmdUs.Buffer != 0) {
                    cmd.resize(cmdUs.Length / sizeof(wchar_t), L'\0');
                    if (!ReadProcessMemory(proc.Get(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(cmdUs.Buffer)),
                                           &cmd[0], cmdUs.Length, &readBytes) ||
                        readBytes != cmdUs.Length) {
                        cmd.clear();
                    }
                }
            }
#else
            DWORD procParams32 = 0;
            if (ReadProcessMemory(proc.Get(), reinterpret_cast<const BYTE*>(pbi.PebBaseAddress) + 0x10,
                                  &procParams32, sizeof(procParams32), &readBytes) &&
                readBytes == sizeof(procParams32) && procParams32 != 0) {
                UNICODE_STR_32 cmdUs = {};
                if (ReadProcessMemory(proc.Get(), reinterpret_cast<const BYTE*>(static_cast<uintptr_t>(procParams32)) + 0x40,
                                      &cmdUs, sizeof(cmdUs), &readBytes) &&
                    readBytes == sizeof(cmdUs) &&
                    cmdUs.Length >= sizeof(wchar_t) &&
                    (cmdUs.Length % sizeof(wchar_t)) == 0 &&
                    cmdUs.Length <= kMaxCmdBytes &&
                    cmdUs.Buffer != 0) {
                    cmd.resize(cmdUs.Length / sizeof(wchar_t), L'\0');
                    if (!ReadProcessMemory(proc.Get(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(cmdUs.Buffer)),
                                           &cmd[0], cmdUs.Length, &readBytes) ||
                        readBytes != cmdUs.Length) {
                        cmd.clear();
                    }
                }
            }
#endif
        }
    }

    while (!cmd.empty() && cmd.back() == L'\0') {
        cmd.pop_back();
    }
    return cmd;
}

std::string NonLuaArtifactInfo::FormatTags() const {
    if (runtimeTag.empty() && packerTag.empty()) return {};
    if (!runtimeTag.empty() && !packerTag.empty()) return runtimeTag + " / " + packerTag;
    return !runtimeTag.empty() ? runtimeTag : packerTag;
}

namespace {

bool ContainsAsciiOrUtf16Lower(const std::string& lowerBuf, const char* needle) {
    const size_t nlen = std::strlen(needle);
    if (nlen == 0 || nlen > lowerBuf.size()) return false;
    if (lowerBuf.find(needle) != std::string::npos) return true;
    // Поиск UTF-16LE строки (ловит строки внутри .NET #US heap и PowerShell/AHK)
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
        std::wstring exePath = GetModuleFileNameDynamic(nullptr);
        return !exePath.empty() ? ToLowerAscii(WideToUtf8(NormalizePath(exePath))) : std::string{};
    }();
    return cached;
}

std::string FormatPartialScanNote(uint64_t scannedBytes, uint64_t totalBytes) {
    char buf[96] = {};
    const double scannedMb = static_cast<double>(scannedBytes) / (1024.0 * 1024.0);
    const double totalMb = static_cast<double>(totalBytes) / (1024.0 * 1024.0);
    std::snprintf(buf, sizeof(buf), "частичное сканирование: %.1f/%.1f МБ", scannedMb, totalMb);
    return buf;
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

    UniqueHandle h(CreateFileW(
        ToExtendedPathIfNeeded(norm).c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    ));
    if (!h || GetFileType(h.Get()) != FILE_TYPE_DISK) {
        return info;
    }

    LARGE_INTEGER fsizeLi = {};
    if (!GetFileSizeEx(h.Get(), &fsizeLi) || fsizeLi.QuadPart <= 0) {
        return info;
    }
    const uint64_t fsize = static_cast<uint64_t>(fsizeLi.QuadPart);
    if (!isScriptFile && fsize > 80ULL * 1024ULL * 1024ULL) {
        info.traitSummary = FormatPartialScanNote(0, fsize) + " (превышен лимит 80 МБ)";
        return info;
    }

    auto readChunkRaw = [&](uint64_t offset, size_t maxLen) -> std::vector<BYTE> {
        std::vector<BYTE> raw;
        ReadRangeFromFile(h.Get(), fsize, offset, maxLen, raw);
        return raw;
    };

    auto readChunkLower = [&](uint64_t offset, size_t maxLen, uint64_t& scannedAccum) -> std::string {
        std::vector<BYTE> raw = readChunkRaw(offset, maxLen);
        scannedAccum += raw.size();
        return raw.empty() ? std::string{} : LowerAsciiBytes(raw.data(), raw.size());
    };

    uint64_t scannedBytes = 0;
    bool partialScan = false;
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

        constexpr size_t kMaxScriptScan = 1024 * 1024;
        if (fsize <= kMaxScriptScan) {
            combinedLower = readChunkLower(0, kMaxScriptScan, scannedBytes);
        } else {
            partialScan = true;
            combinedLower = readChunkLower(0, 768 * 1024, scannedBytes);
            combinedLower += "\n" + readChunkLower(fsize - 256 * 1024, 256 * 1024, scannedBytes);
        }
    } else if (ext == L".jar") {
        info.runtimeTag = "Java/JVM";
        constexpr size_t kMaxJarScan = 2 * 1024 * 1024;
        if (fsize <= kMaxJarScan) {
            combinedLower = readChunkLower(0, kMaxJarScan, scannedBytes);
        } else {
            partialScan = true;
            combinedLower = readChunkLower(0, 1024 * 1024, scannedBytes);
            combinedLower += "\n" + readChunkLower(fsize / 2 - 256 * 1024, 512 * 1024, scannedBytes);
            combinedLower += "\n" + readChunkLower(fsize - 512 * 1024, 512 * 1024, scannedBytes);
        }
    } else {
        // PE-заголовки + секции читаем из СЫРЫХ байтов (до приведения к нижнему регистру!)
        std::vector<BYTE> hdr = readChunkRaw(0, 16384);
        IMAGE_DOS_HEADER dos = {};
        if (ReadPod(hdr, 0, dos) &&
            dos.e_magic == IMAGE_DOS_SIGNATURE &&
            dos.e_lfanew >= static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
            const uint64_t ntOff = static_cast<uint64_t>(dos.e_lfanew);
            DWORD ntSig = 0;
            IMAGE_FILE_HEADER fh = {};
            if (ReadPod(hdr, ntOff, ntSig) &&
                ntSig == IMAGE_NT_SIGNATURE &&
                ReadPod(hdr, ntOff + sizeof(DWORD), fh) &&
                fh.SizeOfOptionalHeader >= sizeof(WORD)) {
                const uint64_t optOff = ntOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
                if (optOff <= hdr.size() && fh.SizeOfOptionalHeader <= hdr.size() - optOff) {
                    const uint64_t optEnd = optOff + fh.SizeOfOptionalHeader;
                    WORD magic = 0;
                    if (ReadPod(hdr, optOff, magic)) {
                        if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
                            fh.SizeOfOptionalHeader >= offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)) {
                            DWORD numRva = 0;
                            if (ReadPod(hdr, optOff + offsetof(IMAGE_OPTIONAL_HEADER64, NumberOfRvaAndSizes), numRva) &&
                                numRva > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
                                const uint64_t comOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) +
                                                        static_cast<uint64_t>(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) * sizeof(IMAGE_DATA_DIRECTORY);
                                IMAGE_DATA_DIRECTORY comDir = {};
                                if (comOff <= optEnd && sizeof(IMAGE_DATA_DIRECTORY) <= optEnd - comOff &&
                                    ReadPod(hdr, comOff, comDir) && comDir.VirtualAddress != 0) {
                                    info.runtimeTag = "C#/.NET";
                                }
                            }
                        } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
                                   fh.SizeOfOptionalHeader >= offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory)) {
                            DWORD numRva = 0;
                            if (ReadPod(hdr, optOff + offsetof(IMAGE_OPTIONAL_HEADER32, NumberOfRvaAndSizes), numRva) &&
                                numRva > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
                                const uint64_t comOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) +
                                                        static_cast<uint64_t>(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) * sizeof(IMAGE_DATA_DIRECTORY);
                                IMAGE_DATA_DIRECTORY comDir = {};
                                if (comOff <= optEnd && sizeof(IMAGE_DATA_DIRECTORY) <= optEnd - comOff &&
                                    ReadPod(hdr, comOff, comDir) && comDir.VirtualAddress != 0) {
                                    info.runtimeTag = "C#/.NET";
                                }
                            }
                        }
                    }

                    const uint64_t secOff = optEnd;
                    for (WORD i = 0; i < fh.NumberOfSections; ++i) {
                        const uint64_t curSecOff = secOff + static_cast<uint64_t>(i) * sizeof(IMAGE_SECTION_HEADER);
                        IMAGE_SECTION_HEADER sec = {};
                        if (!ReadPod(hdr, curSecOff, sec)) {
                            break;
                        }
                        const char* rawName = reinterpret_cast<const char*>(sec.Name);
                        std::string sname = ToLowerAscii(std::string(rawName, strnlen(rawName, 8)));
                        if (sname == "upx0" || sname == "upx1") info.packerTag = "UPX";
                        else if (sname == ".vmp0" || sname == ".vmp1") info.packerTag = "VMProtect";
                        else if (sname == ".themida" || sname == ".winlic") info.packerTag = "Themida";
                        else if (sname == ".enigma1" || sname == ".enigma2") info.packerTag = "Enigma";
                    }
                }
            }
        }

        // Сканируем содержимое до 4 МБ (непрерывно для файлов <= 4 МБ, либо 4 перекрывающихся среза для крупных)
        constexpr size_t kMaxBinScan = 4 * 1024 * 1024;
        if (fsize <= kMaxBinScan) {
            combinedLower = readChunkLower(0, kMaxBinScan, scannedBytes);
        } else {
            partialScan = true;
            constexpr size_t kSlice = 1024 * 1024;
            const uint64_t off1 = fsize / 3 > 4096 ? fsize / 3 - 4096 : fsize / 3;
            const uint64_t off2 = (fsize * 2) / 3 > 4096 ? (fsize * 2) / 3 - 4096 : (fsize * 2) / 3;
            const uint64_t offTail = fsize > kSlice ? fsize - kSlice : 0;
            combinedLower = readChunkLower(0, kSlice, scannedBytes);
            combinedLower += "\n" + readChunkLower(off1, kSlice, scannedBytes);
            combinedLower += "\n" + readChunkLower(off2, kSlice, scannedBytes);
            combinedLower += "\n" + readChunkLower(offTail, kSlice, scannedBytes);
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

    h.Reset();
    if (combinedLower.empty()) {
        return info;
    }

    const std::string partialSuffix = partialScan ? FormatPartialScanNote(scannedBytes, fsize) : std::string{};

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

    // 2. API памяти, инжекта, ввода и оверлеев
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
        if (!partialSuffix.empty()) info.traitSummary += " (" + partialSuffix + ")";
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
        if (!partialSuffix.empty()) info.traitSummary += " (" + partialSuffix + ")";
        return info;
    }

    // Комбо 2 (только для скриптов): явный чит-термин + API/игровой контекст
    if (isScriptFile && !terms.empty() && (!apis.empty() || combinedLower.find("bhop") != std::string::npos)) {
        info.hasCheatApiCombo = true;
        info.isHighConfidence = (apis.size() >= 2 || terms.size() >= 2);
        std::vector<std::string> summary = terms;
        summary.insert(summary.end(), apis.begin(), apis.end());
        info.traitSummary = JoinStrings(summary, 5);
        if (!partialSuffix.empty()) info.traitSummary += " (" + partialSuffix + ")";
        return info;
    }

    if (!partialSuffix.empty()) {
        info.traitSummary = partialSuffix;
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
    if (filePath.empty()) {
        outError = "Пустой путь для сохранения базы.";
        return false;
    }
    if (!IsValidGmodBranchAscii(branchInfo.branch) ||
        HasControlOrBidiUtf8(branchInfo.branch) ||
        HasControlOrBidiUtf8(branchInfo.buildId) ||
        HasControlOrBidiUtf8(branchInfo.patchVersion)) {
        outError = "Заголовок baseline содержит недопустимые символы или некорректное имя ветки.";
        return false;
    }

    std::wstring normFile = NormalizePath(filePath);
    if (IsInsideSystemDir(normFile)) {
        outError = "Сохранение baseline в системную папку Windows/System32 запрещено.";
        return false;
    }
    if (HasReparsePoint(normFile)) {
        outError = "Сохранение baseline запрещено: путь содержит reparse point.";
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

    std::unordered_set<std::wstring> seenPaths;
    size_t writtenEntries = 0;
    for (const auto& e : entries) {
        if (e.sha256.empty() && e.relPath.empty()) {
            continue;
        }
        if (!IsHex64(e.sha256)) {
            outError = "Некорректный SHA-256 в записи baseline.";
            return false;
        }
        if (!IsValidBaselineRelPath(e.relPath)) {
            outError = "Недопустимый относительный путь в записи baseline: " +
                       SanitizeSingleLine(TruncateUtf8Safe(WideToUtf8(e.relPath), 120));
            return false;
        }
        std::wstring normRel = NormalizePath(e.relPath);
        if (!seenPaths.insert(ToLower(normRel)).second) {
            outError = "Обнаружен дубликат пути в записях baseline: " +
                       SanitizeSingleLine(TruncateUtf8Safe(WideToUtf8(normRel), 120));
            return false;
        }
        oss << ToLowerAscii(e.sha256) << "  " << WideToUtf8(normRel) << "\n";
        ++writtenEntries;
    }

    if (writtenEntries == 0) {
        outError = "Список записей baseline пуст.";
        return false;
    }

    fs::path outPath(normFile);
    if (outPath.has_parent_path()) {
        std::error_code ec;
        fs::create_directories(outPath.parent_path(), ec);
        if (ec) {
            outError = "Не удалось создать папку: " + WideToUtf8(outPath.parent_path().wstring());
            return false;
        }
    }

    const std::string data = oss.str();
    return WriteFileSafe(normFile, data.data(), data.size(), /*allowOverwrite=*/true, outError);
}

std::wstring ConvertNtDevicePathToDosPath(const std::wstring& ntPath) {
    if (ntPath.empty()) {
        return {};
    }
    if (StartsWithInsensitive(ntPath, L"\\Device\\Mup\\")) {
        std::wstring rest = ntPath.substr(12);
        if (!rest.empty() && rest[0] == L';') {
            // Формат \Device\Mup\;LanmanRedirector\;X:000000\server\share\...
            size_t s1 = rest.find(L'\\');
            if (s1 != std::wstring::npos && s1 + 1 < rest.size() && rest[s1 + 1] == L';') {
                size_t s2 = rest.find(L'\\', s1 + 1);
                if (s2 != std::wstring::npos && s2 + 1 < rest.size()) {
                    return L"\\\\" + rest.substr(s2 + 1);
                }
            }
        }
        return L"\\\\" + rest;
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

std::string FormatFileTimeLocal(uint64_t fileTimeTicks) {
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

std::string FormatFileTimeUtc(uint64_t fileTimeTicks) {
    if (fileTimeTicks == 0) {
        return {};
    }
    FILETIME ft = {};
    ft.dwLowDateTime = static_cast<DWORD>(fileTimeTicks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>((fileTimeTicks >> 32) & 0xFFFFFFFFULL);
    SYSTEMTIME st = {};
    if (!FileTimeToSystemTime(&ft, &st)) {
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
    constexpr uint64_t kTicksPerSecond = 10000000ULL;
    const uint64_t sec = static_cast<uint64_t>(unixSec);
    if (sec > (std::numeric_limits<uint64_t>::max() - kEpochDiffTicks) / kTicksPerSecond) {
        return {};
    }
    return FormatFileTimeLocal(kEpochDiffTicks + sec * kTicksPerSecond);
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
