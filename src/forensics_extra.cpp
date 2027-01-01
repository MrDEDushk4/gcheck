#include "forensics_extra.hpp"
#include "cheats_db.hpp"
#include "signature.hpp"
#include "utils.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <winioctl.h>

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>
#include <vector>

namespace gmc {

namespace {

namespace fs = std::filesystem;

constexpr uint64_t kTicksPerMinute = 600000000ULL;
constexpr uint64_t kTicksPerSecond = 10000000ULL;
constexpr uint64_t kMinSaneFileTime = 125911584000000000ULL; // 2000-01-01 00:00:00 UTC
constexpr uint64_t kMaxSaneFileTime = 157469184000000000ULL; // 2100-01-01 00:00:00 UTC

uint64_t FtToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

uint64_t NowUtcFtU64() {
    FILETIME nowFt = {};
    GetSystemTimeAsFileTime(&nowFt);
    return FtToU64(nowFt);
}

int64_t MinsSinceFt(uint64_t ftTicks) {
    uint64_t now = NowUtcFtU64();
    if (ftTicks == 0 || ftTicks > now) return -1;
    return static_cast<int64_t>((now - ftTicks) / kTicksPerMinute);
}

bool IsAsciiDigitW(wchar_t c) {
    return c >= L'0' && c <= L'9';
}

bool IsAsciiDigitA(char c) {
    return c >= '0' && c <= '9';
}

bool IsDriveLetterW(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

std::wstring GetWinDir() {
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

bool StrongArtifactHit(const CheatMatchResult& m) {
    return m.HasStrongCheat() || !m.strongKeywords.empty() || !m.shortNames.empty() || m.genericKeywords.size() >= 2;
}

bool IsBinaryExt(const std::wstring& ext) {
    return ext == L".dll" || ext == L".exe" || ext == L".asi" || ext == L".flt" ||
           ext == L".pyd" || ext == L".sys" || ext == L".scr" || ext == L".jar";
}

bool IsScriptExt(const std::wstring& ext) {
    return ext == L".ahk" || ext == L".ah2" || ext == L".au3" || ext == L".a3x" ||
           ext == L".py" || ext == L".pyw" || ext == L".pyc" ||
           ext == L".js" || ext == L".mjs" || ext == L".ts" || ext == L".ps1" ||
           ext == L".bat" || ext == L".cmd" || ext == L".vbs" || ext == L".hta" ||
           ext == L".lua" || ext == L".luac" || ext == L".ljbc" || ext == L".ct";
}

bool IsArchiveExt(const std::wstring& ext) {
    return ext == L".zip" || ext == L".rar" || ext == L".7z";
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
    if (!SystemTimeToFileTime(&st, &ft)) return false;
    uint64_t ticks = FtToU64(ft);
    if (tzOffsetTicks > 0) {
        if (ticks < static_cast<uint64_t>(tzOffsetTicks)) return false;
        ticks -= static_cast<uint64_t>(tzOffsetTicks);
    } else if (tzOffsetTicks < 0) {
        ticks += static_cast<uint64_t>(-tzOffsetTicks);
    }
    if (ticks < kMinSaneFileTime || ticks > kMaxSaneFileTime) return false;
    outTicks = ticks;
    return true;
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

std::wstring ExtractEventDataField(const std::wstring& xml, const std::wstring& fieldName) {
    size_t pos = 0;
    while ((pos = xml.find(L"<Data", pos)) != std::wstring::npos) {
        size_t afterTag = pos + 5;
        if (afterTag >= xml.size() || (iswspace(xml[afterTag]) == 0 && xml[afterTag] != L'>')) {
            pos = afterTag;
            continue;
        }
        size_t gt = xml.find(L'>', afterTag);
        if (gt == std::wstring::npos) return {};
        std::wstring openTag = xml.substr(pos, gt - pos + 1);
        std::wstring nameVal = ExtractXmlAttribute(openTag, L"Name");
        if (nameVal == fieldName) {
            if (gt > 0 && xml[gt - 1] == L'/') return {};
            size_t closePos = xml.find(L"</Data>", gt + 1);
            if (closePos == std::wstring::npos) return {};
            return UnescapeXmlBasic(xml.substr(gt + 1, closePos - (gt + 1)));
        }
        pos = gt + 1;
    }
    return {};
}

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

    EvtHandle hRes = pQuery(
        nullptr,
        L"System",
        L"*[System[((Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12) or (Provider[@Name='EventLog'] and EventID=6005))]]",
        0x1 | 0x200
    );
    if (!hRes) return false;
    auto closeRes = MakeScopeExit([pClose, hRes]() { pClose(hRes); });

    EvtHandle ev = nullptr;
    DWORD returned = 0;
    if (!pNext(hRes, 1, &ev, 1500, 0, &returned) || returned == 0 || !ev) return false;
    auto closeEv = MakeScopeExit([pClose, ev]() { pClose(ev); });

    DWORD used = 0, props = 0;
    pRender(nullptr, ev, 1, 0, nullptr, &used, &props);
    if (used == 0 || used >= 65536) return false;

    std::wstring xml(used / sizeof(wchar_t) + 1, L'\0');
    if (!pRender(nullptr, ev, 1, used, &xml[0], &used, &props)) return false;
    return ParseIsoUtcToFileTime(ExtractXmlAttribute(xml, L"SystemTime"), outBootTicks);
}

std::wstring DecodeBytesAutoToWide(const std::vector<BYTE>& raw) {
    if (raw.empty()) return {};

    // UTF-16LE BOM
    if (raw.size() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        size_t chars = (raw.size() - 2) / sizeof(wchar_t);
        std::wstring out(chars, L'\0');
        if (chars > 0) std::memcpy(&out[0], raw.data() + 2, chars * sizeof(wchar_t));
        return out;
    }

    // Эвристика UTF-16LE без BOM (например, PcaGeneralDb0/1.txt в Win11 22H2+)
    if (raw.size() >= 4) {
        size_t samplePairs = std::min<size_t>(raw.size() / 2, 256);
        size_t oddZeros = 0;
        size_t evenZeros = 0;
        for (size_t i = 0; i < samplePairs; ++i) {
            if (raw[i * 2] == 0) ++evenZeros;
            if (raw[i * 2 + 1] == 0) ++oddZeros;
        }
        if (oddZeros >= (samplePairs * 3) / 4 && evenZeros < samplePairs / 4) {
            size_t chars = raw.size() / sizeof(wchar_t);
            std::wstring out(chars, L'\0');
            if (chars > 0) std::memcpy(&out[0], raw.data(), chars * sizeof(wchar_t));
            return out;
        }
    }

    size_t offset = 0;
    if (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        offset = 3;
        int needed = MultiByteToWideChar(CP_UTF8, 0,
                                         reinterpret_cast<const char*>(raw.data() + offset),
                                         static_cast<int>(raw.size() - offset), nullptr, 0);
        if (needed <= 0) return {};
        std::wstring out(static_cast<size_t>(needed), L'\0');
        MultiByteToWideChar(CP_UTF8, 0,
                            reinterpret_cast<const char*>(raw.data() + offset),
                            static_cast<int>(raw.size() - offset), &out[0], needed);
        return out;
    }

    // Сначала проверяем строгую валидность UTF-8, затем откатываемся к CP_ACP
    int utf8Len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                      reinterpret_cast<const char*>(raw.data()),
                                      static_cast<int>(raw.size()), nullptr, 0);
    if (utf8Len > 0) {
        std::wstring out(static_cast<size_t>(utf8Len), L'\0');
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                            reinterpret_cast<const char*>(raw.data()),
                            static_cast<int>(raw.size()), &out[0], utf8Len);
        return out;
    }

    int acpLen = MultiByteToWideChar(CP_ACP, 0,
                                     reinterpret_cast<const char*>(raw.data()),
                                     static_cast<int>(raw.size()), nullptr, 0);
    if (acpLen <= 0) return {};
    std::wstring out(static_cast<size_t>(acpLen), L'\0');
    MultiByteToWideChar(CP_ACP, 0,
                        reinterpret_cast<const char*>(raw.data()),
                        static_cast<int>(raw.size()), &out[0], acpLen);
    return out;
}

bool HostMatchesDomainSuffix(const std::string& host, const char* suffix) {
    size_t slen = std::strlen(suffix);
    if (host.size() == slen) return host == suffix;
    if (host.size() > slen) {
        return host.compare(host.size() - slen, slen, suffix) == 0 &&
               host[host.size() - slen - 1] == '.';
    }
    return false;
}

// 1. PCA Logs (Windows 11 22H2+): C:\Windows\appcompat\pca\PcaAppLaunchDic.txt, PcaGeneralDb0.txt, PcaGeneralDb1.txt
void ScanPcaLogs(ExtraForensicsResult& res) {
    std::wstring pcaDir = GetWinDir() + L"\\appcompat\\pca";
    if (!DirectoryExists(pcaDir)) return;

    const wchar_t* files[] = { L"PcaAppLaunchDic.txt", L"PcaGeneralDb0.txt", L"PcaGeneralDb1.txt" };
    constexpr LONGLONG kMaxPcaBytes = 16LL * 1024 * 1024;

    for (const wchar_t* fname : files) {
        std::wstring fullPath = pcaDir + L"\\" + fname;
        UniqueHandle hFile(CreateFileW(fullPath.c_str(), GENERIC_READ,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!hFile) {
            DWORD err = GetLastError();
            if (err == ERROR_ACCESS_DENIED) {
                res.warnings.push_back("PCA-лог требует прав администратора: " + WideToUtf8(fname));
            } else if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
                res.warnings.push_back("Не удалось открыть PCA-лог " + WideToUtf8(fname) +
                                       " (код " + std::to_string(err) + ").");
            }
            continue;
        }

        LARGE_INTEGER fileSize = {};
        if (!GetFileSizeEx(hFile.Get(), &fileSize)) continue;

        if (fileSize.QuadPart == 0) {
            FILETIME lastWrite = {};
            uint64_t wt = 0;
            if (GetFileTime(hFile.Get(), nullptr, nullptr, &lastWrite)) {
                wt = FtToU64(lastWrite);
            }
            std::string ts = FormatFileTimeLocal(wt);
            bool recent = IsFileTimeWithinMinutes(wt, 7 * 24 * 60);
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

        bool truncated = false;
        DWORD toRead = 0;
        if (fileSize.QuadPart > kMaxPcaBytes) {
            truncated = true;
            LARGE_INTEGER seekPos = {};
            seekPos.QuadPart = fileSize.QuadPart - kMaxPcaBytes;
            if (!SetFilePointerEx(hFile.Get(), seekPos, nullptr, FILE_BEGIN)) continue;
            toRead = static_cast<DWORD>(kMaxPcaBytes);
        } else {
            toRead = static_cast<DWORD>(fileSize.QuadPart);
        }

        std::vector<BYTE> raw(toRead);
        DWORD readBytes = 0;
        if (!ReadFile(hFile.Get(), raw.data(), toRead, &readBytes, nullptr) || readBytes == 0) {
            continue;
        }
        raw.resize(readBytes);
        if (truncated) {
            res.warnings.push_back("PCA-лог " + WideToUtf8(fname) + " усечён (прочитаны последние 16 МБ).");
        }

        std::wstring decoded = DecodeBytesAutoToWide(raw);
        if (decoded.empty()) continue;

        size_t pos = 0;
        if (truncated) {
            size_t firstNl = decoded.find(L'\n');
            if (firstNl != std::wstring::npos) pos = firstNl + 1;
        }

        while (pos < decoded.size()) {
            size_t nl = decoded.find(L'\n', pos);
            size_t lineEnd = (nl == std::wstring::npos) ? decoded.size() : nl;
            std::wstring line = decoded.substr(pos, lineEnd - pos);
            pos = (nl == std::wstring::npos) ? decoded.size() : (nl + 1);

            while (!line.empty() && (line.back() == L'\r' || line.back() == L'\0')) line.pop_back();
            if (line.empty()) continue;

            // Формат PcaAppLaunchDic.txt: <Path>|<timestamp>
            // Формат PcaGeneralDb*.txt: <timestamp>|<event>|...|<Path>|...
            size_t pipe = line.find(L'|');
            if (pipe == std::wstring::npos) continue;

            ++res.pcaEntriesChecked;
            std::wstring pathCandidate;
            std::wstring tsWide;

            std::wstring left = line.substr(0, pipe);
            std::wstring right = line.substr(pipe + 1);
            if (left.size() >= 3 && IsDriveLetterW(left[0]) && left[1] == L':' && left[2] == L'\\') {
                pathCandidate = NormalizePath(left);
                size_t rStart = right.find_first_not_of(L" \t");
                if (rStart != std::wstring::npos) {
                    tsWide = right.substr(rStart, 19);
                }
            } else {
                size_t pStart = 0;
                while ((pStart = line.find(L":\\", pStart)) != std::wstring::npos) {
                    if (pStart >= 1 && IsDriveLetterW(line[pStart - 1]) &&
                        (pStart == 1 || line[pStart - 2] == L'|' || iswspace(line[pStart - 2]) != 0)) {
                        size_t endPipe = line.find(L'|', pStart);
                        std::wstring seg = (endPipe != std::wstring::npos)
                            ? line.substr(pStart - 1, endPipe - (pStart - 1))
                            : line.substr(pStart - 1);
                        pathCandidate = NormalizePath(seg);
                        break;
                    }
                    pStart += 2;
                }
                size_t lStart = left.find_first_not_of(L" \t");
                if (lStart != std::wstring::npos) {
                    tsWide = left.substr(lStart, 19);
                }
            }

            while (!tsWide.empty() && (tsWide.front() == L' ' || tsWide.front() == L'\t')) tsWide.erase(tsWide.begin());
            while (!tsWide.empty() && (tsWide.back() == L'\r' || tsWide.back() == L'\n' || tsWide.back() == L' ' || tsWide.back() == L'\t')) tsWide.pop_back();
            if (pathCandidate.empty()) continue;

            std::string tsStr;
            uint64_t parsedUtc = 0;
            if (ParseIsoUtcToFileTime(tsWide, parsedUtc)) {
                tsStr = FormatFileTimeLocal(parsedUtc);
            } else {
                tsStr = SanitizeSingleLine(WideToUtf8(tsWide));
            }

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
    std::wstring appData = GetKnownFolderPathSafe(FOLDERID_RoamingAppData);
    if (appData.empty()) return;
    std::wstring histPath = appData + L"\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";

    UniqueHandle hFile(CreateFileW(histPath.c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!hFile) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            res.warnings.push_back("История PowerShell недоступна (ERROR_ACCESS_DENIED).");
        }
        return;
    }

    LARGE_INTEGER fileSize = {};
    if (!GetFileSizeEx(hFile.Get(), &fileSize) || fileSize.QuadPart <= 0) return;

    constexpr LONGLONG kMaxReadBytes = 2LL * 1024 * 1024;
    bool truncated = false;
    DWORD toRead = 0;
    if (fileSize.QuadPart > kMaxReadBytes) {
        truncated = true;
        LARGE_INTEGER seekPos = {};
        seekPos.QuadPart = fileSize.QuadPart - kMaxReadBytes;
        if (!SetFilePointerEx(hFile.Get(), seekPos, nullptr, FILE_BEGIN)) return;
        toRead = static_cast<DWORD>(kMaxReadBytes);
    } else {
        toRead = static_cast<DWORD>(fileSize.QuadPart);
    }

    std::string content(toRead, '\0');
    DWORD readBytes = 0;
    if (!ReadFile(hFile.Get(), &content[0], toRead, &readBytes, nullptr) || readBytes == 0) return;
    content.resize(readBytes);

    if (truncated) {
        size_t firstNl = content.find('\n');
        if (firstNl != std::string::npos) content.erase(0, firstNl + 1);
        res.warnings.push_back("История PowerShell усечена (прочитаны последние 2 МБ).");
    }

    std::vector<std::string> lines;
    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
    }

    static const std::vector<std::string> kSuspPs = {
        "wevtutil cl", "clear-eventlog", "usn deletejournal", "clear-recyclebin",
        "disable-realtimemonitoring", "disablerealtimemonitoring", "add-mppreference",
        "set-mppreference", "exclusionpath", "sysmain", "pcasvc", "eventlog",
        "invoke-webrequest", "iwr ", "irm ", "iex ", "curl ", "wget ",
        "downloadfile", "downloadstring", "prefetch"
    };

    std::unordered_set<std::string> seenCmds;
    std::vector<ForensicFinding> kept;
    constexpr size_t kMaxReported = 25;

    // Сканируем от самых новых строк к старым
    for (size_t idx = lines.size(); idx > 0; --idx) {
        const std::string& curLine = lines[idx - 1];
        if (curLine.empty()) continue;
        ++res.psLinesChecked;

        std::string lower = ToLowerAscii(curLine);
        if (!seenCmds.insert(lower).second) continue;

        std::wstring wline = Utf8ToWide(curLine);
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
                    const bool isHighKw = (kw.find("wevtutil") != std::string::npos ||
                                           kw.find("clear-eventlog") != std::string::npos ||
                                           kw.find("usn deletejournal") != std::string::npos ||
                                           kw.find("exclusionpath") != std::string::npos ||
                                           kw.find("disable-realtimemonitoring") != std::string::npos ||
                                           kw.find("disablerealtimemonitoring") != std::string::npos ||
                                           kw.find("clear-recyclebin") != std::string::npos ||
                                           kw.find("prefetch") != std::string::npos);
                    risk = isHighKw ? 2 : 1;
                    matched = kw;
                    break;
                }
            }
        }

        if (matched.empty()) continue;

        ForensicFinding ff;
        ff.sourceLabel = L"PowerShell";
        ff.itemName = L"PSReadLine:" + std::to_wstring(idx);
        ff.path = histPath;
        ff.riskLevel = risk;
        std::string safeCmd = TruncateUtf8Safe(SanitizeSingleLine(curLine), 140);
        ff.reason = "Команда (" + matched + "): " + safeCmd;

        if (kept.size() < kMaxReported) {
            kept.push_back(std::move(ff));
        } else {
            // Приоритет: сохраняем risk=2 вместо risk=1; внутри одного уровня оставляем более новые
            size_t worstIdx = kept.size();
            for (size_t k = 0; k < kept.size(); ++k) {
                if (kept[k].riskLevel < risk) {
                    worstIdx = k;
                    break;
                }
            }
            if (worstIdx < kept.size()) {
                kept[worstIdx] = std::move(ff);
            }
        }
    }

    for (auto& ff : kept) {
        res.launchFindings.push_back(std::move(ff));
    }
}

// 3. RunMRU (Win+R) и TypedPaths (адресная строка Проводника)
void ScanRunMruAndTypedPaths(ExtraForensicsResult& res) {
    auto scanKey = [&](const wchar_t* subKey, const wchar_t* label, bool isRunMru) {
        ScopedRegKey key;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, subKey, 0, KEY_READ, key.Put()) != ERROR_SUCCESS) return;
        for (DWORD i = 0;; ++i) {
            wchar_t valName[128] = {};
            DWORD vnLen = static_cast<DWORD>(std::size(valName));
            DWORD type = 0;
            wchar_t valData[1024] = {};
            DWORD vdBytes = sizeof(valData) - sizeof(wchar_t);
            LONG r = RegEnumValueW(key.Get(), i, valName, &vnLen, nullptr, &type,
                                   reinterpret_cast<BYTE*>(valData), &vdBytes);
            if (r == ERROR_NO_MORE_ITEMS) break;
            if (r == ERROR_MORE_DATA) continue;
            if (r != ERROR_SUCCESS || type != REG_SZ) continue;
            if (ToLower(std::wstring(valName, vnLen)) == L"mrulist") continue;

            std::wstring text(valData, vdBytes / sizeof(wchar_t));
            size_t nulPos = text.find(L'\0');
            if (nulPos != std::wstring::npos) text.resize(nulPos);
            if (isRunMru && text.size() >= 2 && text.compare(text.size() - 2, 2, L"\\1") == 0) {
                text.erase(text.size() - 2);
            }
            if (text.empty()) continue;
            ++res.runMruChecked;

            std::wstring lower = ToLower(text);
            CheatMatchResult m = MatchCheatIndicators(text);
            std::string cleaner = MatchCleanerOrSpoofer(text);
            std::string dom = FindCheatDomainInText(ToLowerAscii(WideToUtf8(text)));
            bool isSuspCmd = (lower.find(L"prefetch") != std::wstring::npos ||
                              lower.find(L"wevtutil") != std::wstring::npos ||
                              lower.find(L"fsutil") != std::wstring::npos ||
                              lower.find(L"eventvwr") != std::wstring::npos);

            if (!StrongArtifactHit(m) && cleaner.empty() && dom.empty() && !isSuspCmd) continue;

            int risk = (m.HasStrongCheat() || !dom.empty()) ? 2 : 1;
            ForensicFinding ff;
            ff.sourceLabel = label;
            ff.itemName = SanitizeSingleLineW(text.size() > 64 ? text.substr(0, 64) : text);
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
    };

    scanKey(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", L"RunMRU", true);
    scanKey(L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", L"TypedPaths", false);
}

// 4. JumpLists (AutomaticDestinations / CustomDestinations) — единая база читов/доменов/утилит
void ScanJumpLists(ExtraForensicsResult& res) {
    std::wstring appData = GetKnownFolderPathSafe(FOLDERID_RoamingAppData);
    if (appData.empty()) return;

    struct JlFile {
        fs::path path;
        uint64_t lastWrite = 0;
        uint64_t fileSize = 0;
    };
    std::vector<JlFile> allFiles;

    const wchar_t* dirs[] = {
        L"\\Microsoft\\Windows\\Recent\\AutomaticDestinations",
        L"\\Microsoft\\Windows\\Recent\\CustomDestinations"
    };
    std::error_code ec;
    for (const wchar_t* rel : dirs) {
        std::wstring dir = appData + rel;
        if (!DirectoryExists(dir)) continue;

        for (const auto& entry : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_regular_file(ec)) {
                ec.clear();
                continue;
            }
            WIN32_FILE_ATTRIBUTE_DATA fad = {};
            if (!GetFileAttributesExW(entry.path().c_str(), GetFileExInfoStandard, &fad)) continue;
            uint64_t sz = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
            allFiles.push_back({ entry.path(), FtToU64(fad.ftLastWriteTime), sz });
        }
        ec.clear();
    }

    std::sort(allFiles.begin(), allFiles.end(), [](const JlFile& a, const JlFile& b) {
        return a.lastWrite > b.lastWrite;
    });

    constexpr size_t kMaxJumpListFiles = 60;
    constexpr uint64_t kMaxJumpListBytes = 8ULL * 1024 * 1024;
    if (allFiles.size() > kMaxJumpListFiles) {
        res.warnings.push_back("JumpLists усечены: проверены 60 самых свежих файлов из " +
                               std::to_string(allFiles.size()) + ".");
        allFiles.resize(kMaxJumpListFiles);
    }

    auto extractPrintableRuns = [](const std::vector<BYTE>& buf, std::unordered_set<std::wstring>& outRuns) {
        // 1) Непрерывные ASCII-строки (с сохранением границ между бинарными структурами)
        std::wstring cur;
        auto flushRun = [&]() {
            if (cur.size() >= 4) {
                outRuns.insert(ToLower(cur));
            }
            cur.clear();
        };
        for (BYTE c : buf) {
            if (c >= 32 && c < 127) {
                cur.push_back(static_cast<wchar_t>(c));
                if (cur.size() > 512) flushRun();
            } else {
                flushRun();
            }
        }
        flushRun();

        // 2) Непрерывные UTF-16LE строки (проверяем обе чётности смещения внутри OLE/LNK)
        for (size_t parity = 0; parity < 2; ++parity) {
            cur.clear();
            for (size_t i = parity; i + 1 < buf.size(); i += 2) {
                wchar_t wc = static_cast<wchar_t>(static_cast<uint16_t>(buf[i]) |
                                                  (static_cast<uint16_t>(buf[i + 1]) << 8));
                bool printable = (wc >= 32 && wc < 127) ||
                                 (wc >= 0x0410 && wc <= 0x044F) ||
                                 wc == 0x0401 || wc == 0x0451;
                if (printable) {
                    cur.push_back(wc);
                    if (cur.size() > 512) flushRun();
                } else {
                    flushRun();
                }
            }
            flushRun();
        }
    };

    std::vector<ForensicFinding> kept;
    constexpr size_t kMaxFindings = 25;

    size_t skippedOversize = 0;
    for (const auto& jf : allFiles) {
        if (jf.fileSize == 0) continue;
        if (jf.fileSize > kMaxJumpListBytes) {
            ++skippedOversize;
            continue;
        }
        std::ifstream f(jf.path, std::ios::binary);
        if (!f.is_open()) continue;

        std::vector<BYTE> buf(static_cast<size_t>(jf.fileSize));
        if (!f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(jf.fileSize))) {
            continue;
        }
        ++res.jumpListsChecked;

        std::unordered_set<std::wstring> runs;
        extractPrintableRuns(buf, runs);

        int bestRisk = -1;
        std::wstring bestItem;
        std::string bestReason;

        for (const auto& run : runs) {
            CheatMatchResult m = MatchCheatIndicators(run);
            std::string cleaner = MatchCleanerOrSpoofer(run);
            std::string dom = FindCheatDomainInText(ToLowerAscii(WideToUtf8(run)));

            if (!StrongArtifactHit(m) && cleaner.empty() && dom.empty()) continue;

            int risk = (m.HasStrongCheat() || !dom.empty()) ? 2 :
                       (!m.strongKeywords.empty() || !m.shortNames.empty() || !cleaner.empty()) ? 1 : 0;

            if (risk > bestRisk) {
                bestRisk = risk;
                std::wstring disp = SanitizeSingleLineW(run.size() > 96 ? run.substr(0, 96) : run);
                bestItem = !dom.empty() ? Utf8ToWide(dom) : disp;

                std::ostringstream reason;
                reason << "В JumpList найден след";
                if (!dom.empty()) reason << " · домен: " << dom;
                if (!cleaner.empty()) reason << " · утилита: " << cleaner;
                if (m.HasAny()) reason << " · " << m.FormatSummary();
                reason << " · фрагмент: «" << TruncateUtf8Safe(SanitizeSingleLine(WideToUtf8(disp)), 100) << "»";
                bestReason = reason.str();
            }
        }

        if (bestRisk >= 0) {
            ForensicFinding ff;
            ff.sourceLabel = L"JumpList";
            ff.itemName = bestItem;
            ff.path = NormalizePath(jf.path.wstring());
            ff.timestamp = FormatFileTimeLocal(jf.lastWrite);
            ff.riskLevel = bestRisk;
            ff.reason = bestReason;

            if (kept.size() < kMaxFindings) {
                kept.push_back(std::move(ff));
            } else {
                size_t worstIdx = kept.size();
                for (size_t k = 0; k < kept.size(); ++k) {
                    if (kept[k].riskLevel < bestRisk) {
                        worstIdx = k;
                        break;
                    }
                }
                if (worstIdx < kept.size()) kept[worstIdx] = std::move(ff);
            }
        }
    }

    if (skippedOversize > 0) {
        res.warnings.push_back("JumpLists: пропущено файлов >8 МБ: " + std::to_string(skippedOversize) + ".");
    }
    for (auto& ff : kept) {
        res.launchFindings.push_back(std::move(ff));
    }
}

// 5. DNS-кэш Windows (динамическая загрузка системной dnsapi.dll)
void ScanDnsCache(ExtraForensicsResult& res) {
    // Примечание: DnsGetCacheDataTable — недокументированный внутренний API dnsapi.dll;
    // раскладка узла стабильна на Windows Vista–11, однако освобождение узлов защищено MakeScopeExit.
    struct DNS_CACHE_ENTRY_LOCAL {
        DNS_CACHE_ENTRY_LOCAL* pNext;
        PWSTR pszName;
        WORD wType;
        WORD wDataLength;
        DWORD dwFlags;
    };

    ScopedLibrary dns(LoadSystemDll(L"dnsapi.dll"));
    if (!dns) {
        res.warnings.push_back("Не удалось загрузить системную библиотеку dnsapi.dll для проверки DNS-кэша.");
        return;
    }

    using DnsGetCacheFn = BOOL(WINAPI*)(DNS_CACHE_ENTRY_LOCAL**);
    using DnsFreeFn = void(WINAPI*)(PVOID, int);
    auto pGet = reinterpret_cast<DnsGetCacheFn>(GetProcAddress(dns.Get(), "DnsGetCacheDataTable"));
    auto pFree = reinterpret_cast<DnsFreeFn>(GetProcAddress(dns.Get(), "DnsFree"));

    if (!pGet || !pFree) {
        res.warnings.push_back("API DnsGetCacheDataTable/DnsFree недоступен в dnsapi.dll.");
        return;
    }

    DNS_CACHE_ENTRY_LOCAL* head = nullptr;
    SetLastError(ERROR_SUCCESS);
    if (!pGet(&head)) {
        DWORD err = GetLastError();
        if (err != ERROR_SUCCESS && err != ERROR_NO_MORE_ITEMS && err != ERROR_FILE_NOT_FOUND) {
            res.warnings.push_back("Не удалось прочитать DNS-кэш Windows (код " + std::to_string(err) + ").");
        }
        return;
    }
    if (!head) return;

    DNS_CACHE_ENTRY_LOCAL* pending = head;
    auto freeRemaining = MakeScopeExit([pFree, &pending]() {
        while (pending != nullptr) {
            auto* next = pending->pNext;
            if (pending->pszName) pFree(pending->pszName, 0);
            pFree(pending, 0);
            pending = next;
        }
    });

    std::unordered_set<std::string> seen;
    while (pending != nullptr) {
        DNS_CACHE_ENTRY_LOCAL* cur = pending;
        pending = cur->pNext;
        auto freeCur = MakeScopeExit([pFree, cur]() {
            if (cur->pszName) pFree(cur->pszName, 0);
            pFree(cur, 0);
        });

        if (!cur->pszName) continue;
        ++res.dnsEntriesChecked;
        std::wstring wHost(cur->pszName);
        std::string host = ToLowerAscii(WideToUtf8(wHost));
        std::string dom = FindCheatDomainInText(host);
        if (!dom.empty() && seen.insert(host).second) {
            ForensicFinding ff;
            ff.sourceLabel = L"DNS";
            ff.itemName = SanitizeSingleLineW(wHost);
            ff.path = wHost;
            ff.riskLevel = 2;
            ff.reason = "В DNS-кэше Windows найден домен читов (" + dom + ")";
            res.launchFindings.push_back(std::move(ff));
        }
    }
}

// 6. NTFS USN Journal (read-only проверка удалений/переименований и сброса журнала)
void ScanUsnJournal(ExtraForensicsResult& res) {
    wchar_t drivesBuf[512] = {};
    DWORD len = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drivesBuf)) - 1, drivesBuf);
    if (len == 0) return;

    std::wstring winDir = GetWinDir();
    wchar_t osDriveLetter = (!winDir.empty() && IsDriveLetterW(winDir[0]))
        ? static_cast<wchar_t>(towupper(winDir[0]))
        : L'C';

    uint64_t bootTicks = 0;
    bool bootFromEventLog = TryQueryLatestBootTimeUtc(bootTicks);
    const uint64_t nowTicks = NowUtcFtU64();
    if (!bootFromEventLog) {
        uint64_t upTicks = GetTickCount64() * 10000ULL;
        bootTicks = (nowTicks > upTicks) ? (nowTicks - upTicks) : 0;
    }
    uint64_t realUptimeSec = (bootTicks > 0 && nowTicks > bootTicks)
        ? ((nowTicks - bootTicks) / kTicksPerSecond)
        : 0;

    bool deniedAny = false;
    std::vector<BYTE> outBuf(256 * 1024);

    for (const wchar_t* d = drivesBuf; *d != L'\0'; d += wcslen(d) + 1) {
        if (GetDriveTypeW(d) != DRIVE_FIXED) continue;

        wchar_t fsName[64] = {};
        if (!GetVolumeInformationW(d, nullptr, 0, nullptr, nullptr, nullptr,
                                   fsName, static_cast<DWORD>(std::size(fsName))) ||
            _wcsicmp(fsName, L"NTFS") != 0) {
            continue;
        }

        std::wstring volPath = L"\\\\.\\" + std::wstring(1, d[0]) + L":";
        UniqueHandle hVol(CreateFileW(volPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      nullptr, OPEN_EXISTING, 0, nullptr));
        if (!hVol) {
            if (GetLastError() == ERROR_ACCESS_DENIED) deniedAny = true;
            continue;
        }

        USN_JOURNAL_DATA_V0 jd = {};
        DWORD bytesRet = 0;
        if (!DeviceIoControl(hVol.Get(), FSCTL_QUERY_USN_JOURNAL, nullptr, 0, &jd, sizeof(jd), &bytesRet, nullptr)) {
            DWORD err = GetLastError();
            if (err == ERROR_JOURNAL_NOT_ACTIVE || err == ERROR_JOURNAL_DELETE_IN_PROGRESS) {
                bool isOsDrive = (static_cast<wchar_t>(towupper(d[0])) == osDriveLetter);
                TamperFinding tf;
                tf.sourceLabel = L"USN";
                tf.itemName = d;
                tf.path = volPath;
                tf.riskLevel = isOsDrive ? 2 : 1;
                tf.reason = isOsDrive
                    ? ("USN Journal отключён или удалён на системном томе " + WideToUtf8(d))
                    : ("USN Journal отключён или удалён на несистемном томе " + WideToUtf8(d) +
                       " (само по себе не доказывает очистку)");
                res.tamperFindings.push_back(std::move(tf));
            }
            continue;
        }

        // Читаем последние ~64 МБ журнала (без знакового переполнения)
        constexpr USN kWindowBytes = 64LL * 1024 * 1024;
        USN approxStart = (jd.NextUsn > kWindowBytes) ? (jd.NextUsn - kWindowBytes) : 0;
        if (approxStart < jd.FirstUsn) approxStart = jd.FirstUsn;

        READ_USN_JOURNAL_DATA_V0 rd = {};
        rd.StartUsn = approxStart;
        rd.ReasonMask = USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME |
                        USN_REASON_RENAME_NEW_NAME | USN_REASON_FILE_CREATE;
        rd.ReturnOnlyOnClose = FALSE;
        rd.Timeout = 0;
        rd.BytesToWaitFor = 0;
        rd.UsnJournalID = jd.UsnJournalID;

        size_t recordsOnDrive = 0;
        bool checkedFirstTime = false;
        constexpr size_t kMaxRecordsPerDrive = 250000;
        constexpr size_t kMaxHitsPerDrive = 25;
        std::vector<ForensicFinding> driveHits;

        while (recordsOnDrive < kMaxRecordsPerDrive) {
            if (!DeviceIoControl(hVol.Get(), FSCTL_READ_USN_JOURNAL, &rd, sizeof(rd),
                                 outBuf.data(), static_cast<DWORD>(outBuf.size()), &bytesRet, nullptr) ||
                bytesRet <= sizeof(USN)) {
                break;
            }
            USN nextUsn = 0;
            std::memcpy(&nextUsn, outBuf.data(), sizeof(nextUsn));
            DWORD offset = sizeof(USN);

            while (offset < bytesRet && recordsOnDrive < kMaxRecordsPerDrive) {
                if (bytesRet - offset < 8) break;
                DWORD recLen = 0;
                WORD majorVer = 0;
                std::memcpy(&recLen, outBuf.data() + offset, sizeof(recLen));
                std::memcpy(&majorVer, outBuf.data() + offset + 4, sizeof(majorVer));
                if (recLen < 8 || (recLen & 7) != 0 || recLen > bytesRet - offset) break;

                if (majorVer != 2 || recLen < sizeof(USN_RECORD_V2)) {
                    offset += recLen;
                    continue;
                }

                const auto* rec = reinterpret_cast<const USN_RECORD_V2*>(outBuf.data() + offset);
                offset += recLen;

                if (rec->FileNameOffset < offsetof(USN_RECORD_V2, FileName) ||
                    rec->FileNameOffset > rec->RecordLength ||
                    rec->FileNameLength > rec->RecordLength - rec->FileNameOffset ||
                    (rec->FileNameLength & 1) != 0) {
                    continue;
                }

                ++recordsOnDrive;
                ++res.usnRecordsChecked;

                if (!checkedFirstTime) {
                    checkedFirstTime = true;
                    uint64_t ts = (rec->TimeStamp.QuadPart > 0) ? static_cast<uint64_t>(rec->TimeStamp.QuadPart) : 0;
                    int64_t minsAgo = MinsSinceFt(ts);
                    if (approxStart == jd.FirstUsn && minsAgo >= 0 && minsAgo <= 30 && realUptimeSec > 1800) {
                        TamperFinding tf;
                        tf.sourceLabel = L"USN";
                        tf.itemName = d;
                        tf.timestamp = FormatFileTimeLocal(ts);
                        tf.riskLevel = 2;
                        tf.reason = "USN Journal очень свежий (" + std::to_string(minsAgo) +
                                    " мин назад при большем времени работы ОС" +
                                    (bootFromEventLog ? "" : ", ориентир по GetTickCount64") +
                                    ") — возможна очистка журнала!";
                        res.tamperFindings.push_back(std::move(tf));
                    }
                }

                if (rec->FileNameLength == 0) continue;
                std::wstring fname(
                    reinterpret_cast<const wchar_t*>(reinterpret_cast<const BYTE*>(rec) + rec->FileNameOffset),
                    rec->FileNameLength / sizeof(wchar_t)
                );
                size_t dot = fname.rfind(L'.');
                if (dot == std::wstring::npos) continue;
                std::wstring ext = ToLower(fname.substr(dot));
                if (!IsBinaryExt(ext) && !IsScriptExt(ext) && !IsArchiveExt(ext)) {
                    continue;
                }

                std::wstring stem = fname.substr(0, dot);
                CheatMatchResult m = MatchCheatIndicators(stem);
                std::string cleaner = MatchCleanerOrSpoofer(stem);
                if (!StrongArtifactHit(m) && cleaner.empty()) continue;

                bool isDel = (rec->Reason & USN_REASON_FILE_DELETE) != 0;
                bool isRenOld = (rec->Reason & USN_REASON_RENAME_OLD_NAME) != 0;
                bool isRenNew = (rec->Reason & USN_REASON_RENAME_NEW_NAME) != 0;
                std::string action = isDel ? "УДАЛЁН" :
                                     (isRenOld && isRenNew) ? "ПЕРЕИМЕНОВАН" :
                                     isRenOld ? "ПЕРЕИМЕНОВАН (старое имя)" :
                                     isRenNew ? "ПЕРЕИМЕНОВАН (новое имя)" : "СОЗДАН";
                uint64_t recTicks = (rec->TimeStamp.QuadPart > 0) ? static_cast<uint64_t>(rec->TimeStamp.QuadPart) : 0;
                std::string ts = FormatFileTimeLocal(recTicks);

                int risk = m.HasStrongCheat() ? 2 : (isDel || isRenOld || isRenNew || !cleaner.empty()) ? 2 : 1;
                ForensicFinding ff;
                ff.sourceLabel = L"USN";
                ff.itemName = SanitizeSingleLineW(fname);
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

                if (driveHits.size() < kMaxHitsPerDrive) {
                    driveHits.push_back(std::move(ff));
                } else {
                    // Вытесняем наименее критичную (при равном риске — самую старую) запись, чтобы сохранить свежие и опасные
                    size_t worstIdx = 0;
                    for (size_t k = 1; k < driveHits.size(); ++k) {
                        if (driveHits[k].riskLevel < driveHits[worstIdx].riskLevel ||
                            (driveHits[k].riskLevel == driveHits[worstIdx].riskLevel &&
                             driveHits[k].timestamp < driveHits[worstIdx].timestamp)) {
                            worstIdx = k;
                        }
                    }
                    if (ff.riskLevel > driveHits[worstIdx].riskLevel ||
                        (ff.riskLevel == driveHits[worstIdx].riskLevel &&
                         ff.timestamp >= driveHits[worstIdx].timestamp)) {
                        driveHits[worstIdx] = std::move(ff);
                    }
                }
            }

            if (nextUsn <= rd.StartUsn) break;
            rd.StartUsn = nextUsn;
        }

        if (recordsOnDrive >= kMaxRecordsPerDrive && rd.StartUsn < jd.NextUsn) {
            res.warnings.push_back("USN Journal на " + WideToUtf8(d) +
                                   " усечён (проверено " + std::to_string(recordsOnDrive) +
                                   " записей; часть новых событий могла не войти).");
        }

        for (auto& ff : driveHits) {
            res.launchFindings.push_back(std::move(ff));
        }
    }

    if (deniedAny && res.usnRecordsChecked == 0) {
        res.warnings.push_back("USN Journal требует прав администратора.");
    }
}

// 7. Проверка файла hosts (с учётом Tcpip\Parameters\DataBasePath)
void CheckHostsFile(ExtraForensicsResult& res) {
    std::wstring etcDir = GetWinDir() + L"\\System32\\drivers\\etc";
    {
        ScopedRegKey key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                          0, KEY_READ | KEY_WOW64_64KEY, key.Put()) == ERROR_SUCCESS) {
            wchar_t rawPath[MAX_PATH * 2] = {};
            DWORD type = 0;
            DWORD bytes = sizeof(rawPath) - sizeof(wchar_t);
            if (RegQueryValueExW(key.Get(), L"DataBasePath", nullptr, &type,
                                 reinterpret_cast<LPBYTE>(rawPath), &bytes) == ERROR_SUCCESS &&
                (type == REG_EXPAND_SZ || type == REG_SZ)) {
                wchar_t expanded[MAX_PATH * 2] = {};
                DWORD expLen = ExpandEnvironmentStringsW(rawPath, expanded, static_cast<DWORD>(std::size(expanded)));
                if (expLen > 0 && expLen < std::size(expanded)) {
                    etcDir = NormalizePath(expanded);
                }
            }
        }
    }

    std::wstring hostsPath = etcDir + L"\\hosts";
    std::ifstream file(fs::path(hostsPath), std::ios::binary);
    if (!file.is_open()) return;

    file.seekg(0, std::ios::end);
    std::streamoff sz = file.tellg();
    constexpr std::streamoff kMaxHostsBytes = 2 * 1024 * 1024;
    if (sz <= 0) return;
    if (sz > kMaxHostsBytes) {
        res.warnings.push_back("Файл hosts слишком велик (>2 МБ); проверены первые 2 МБ.");
        sz = kMaxHostsBytes;
    }
    file.seekg(0, std::ios::beg);

    std::string content(static_cast<size_t>(sz), '\0');
    if (!file.read(&content[0], sz)) return;

    static const char* const kGameDomains[] = {
        "steampowered.com", "steamcommunity.com", "steamstatic.com",
        "steamserver.net", "steamcontent.com", "steamgames.com",
        "valvesoftware.com", "facepunch.com", "facepunchstudios.com",
        "garrysmod.com", "garrysmod.org", "gmod.com"
    };

    std::istringstream iss(content);
    std::string line;
    size_t lineNo = 0;
    while (std::getline(iss, line)) {
        ++lineNo;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t hashPos = line.find('#');
        std::string active = (hashPos != std::string::npos) ? line.substr(0, hashPos) : line;

        std::istringstream ls(active);
        std::string ipToken;
        if (!(ls >> ipToken)) continue;

        std::string hostToken;
        while (ls >> hostToken) {
            std::string lowerHost = ToLowerAscii(hostToken);
            while (!lowerHost.empty() && lowerHost.back() == '.') lowerHost.pop_back();
            if (lowerHost.empty()) continue;

            std::string dom = FindCheatDomainInText(lowerHost);
            bool matchesGame = false;
            if (dom.empty()) {
                for (const char* gd : kGameDomains) {
                    if (HostMatchesDomainSuffix(lowerHost, gd)) {
                        matchesGame = true;
                        break;
                    }
                }
            }
            if (!dom.empty() || matchesGame) {
                TamperFinding tf;
                tf.sourceLabel = L"Hosts";
                tf.itemName = L"hosts:" + std::to_wstring(lineNo);
                tf.path = hostsPath;
                tf.riskLevel = !dom.empty() ? 2 : 1;
                tf.reason = "Подозрительная запись в hosts: " +
                            TruncateUtf8Safe(SanitizeSingleLine(active), 140);
                res.tamperFindings.push_back(std::move(tf));
                break;
            }
        }
    }
}

// 8. Проверка ручной смены системного времени (Kernel-General EventID 1, ChangeReason = 1)
void CheckClockChanges(ExtraForensicsResult& res) {
    ScopedLibrary wevt(LoadSystemDll(L"wevtapi.dll"));
    if (!wevt) {
        res.warnings.push_back("Не удалось загрузить системную библиотеку wevtapi.dll для проверки смены времени.");
        return;
    }

    using EvtH = HANDLE;
    using EvtQueryFn = EvtH(WINAPI*)(EvtH, LPCWSTR, LPCWSTR, DWORD);
    using EvtNextFn = BOOL(WINAPI*)(EvtH, DWORD, EvtH*, DWORD, DWORD, PDWORD);
    using EvtRenderFn = BOOL(WINAPI*)(EvtH, EvtH, DWORD, DWORD, PVOID, PDWORD, PDWORD);
    using EvtCloseFn = BOOL(WINAPI*)(EvtH);

    auto pQuery = reinterpret_cast<EvtQueryFn>(GetProcAddress(wevt.Get(), "EvtQuery"));
    auto pNext = reinterpret_cast<EvtNextFn>(GetProcAddress(wevt.Get(), "EvtNext"));
    auto pRender = reinterpret_cast<EvtRenderFn>(GetProcAddress(wevt.Get(), "EvtRender"));
    auto pClose = reinterpret_cast<EvtCloseFn>(GetProcAddress(wevt.Get(), "EvtClose"));
    if (!pQuery || !pNext || !pRender || !pClose) {
        res.warnings.push_back("Функции wevtapi.dll недоступны для проверки смены времени.");
        return;
    }

    EvtH hRes = pQuery(
        nullptr,
        L"System",
        L"*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=1] and EventData[Data[@Name='ChangeReason']='1']]",
        0x1 | 0x200
    );
    if (!hRes) {
        if (GetLastError() == ERROR_ACCESS_DENIED) {
            res.warnings.push_back("Журнал System (смена времени) требует прав администратора.");
        }
        return;
    }
    auto closeRes = MakeScopeExit([pClose, hRes]() { pClose(hRes); });

    EvtH evs[20] = {};
    DWORD got = 0;
    if (!pNext(hRes, 20, evs, 2000, 0, &got)) return;
    const DWORD count = std::min<DWORD>(got, 20);
    auto closeEvs = MakeScopeExit([pClose, &evs, count]() {
        for (DWORD i = 0; i < count; ++i) {
            if (evs[i]) pClose(evs[i]);
        }
    });

    const uint64_t nowTicks = NowUtcFtU64();

    for (DWORD i = 0; i < count; ++i) {
        if (!evs[i]) continue;
        DWORD used = 0, props = 0;
        pRender(nullptr, evs[i], 1, 0, nullptr, &used, &props);
        if (used == 0 || used >= 65536) continue;

        std::wstring xml(used / sizeof(wchar_t) + 1, L'\0');
        if (!pRender(nullptr, evs[i], 1, used, &xml[0], &used, &props)) continue;

        std::wstring sysTimeAttr = ExtractXmlAttribute(xml, L"SystemTime");
        std::wstring oldTimeRaw = ExtractEventDataField(xml, L"OldTime");
        std::wstring newTimeRaw = ExtractEventDataField(xml, L"NewTime");
        std::wstring procName = ExtractEventDataField(xml, L"ProcessName");

        uint64_t evTicks = 0, oldTicks = 0, newTicks = 0;
        bool evParsed = ParseIsoUtcToFileTime(sysTimeAttr, evTicks);
        std::string timeStr = evParsed ? FormatFileTimeLocal(evTicks) : "";
        std::string oldStr = ParseIsoUtcToFileTime(oldTimeRaw, oldTicks) ? FormatFileTimeLocal(oldTicks) : "";
        std::string newStr = ParseIsoUtcToFileTime(newTimeRaw, newTicks) ? FormatFileTimeLocal(newTicks) : "";

        int risk = 1;
        if (evParsed && evTicks <= nowTicks) {
            uint64_t minsAgo = (nowTicks - evTicks) / kTicksPerMinute;
            if (minsAgo <= 60) risk = 2;
            else if (minsAgo <= 7ULL * 1440ULL) risk = 1;
            else risk = 0;
        } else if (evParsed && evTicks > nowTicks + 5ULL * kTicksPerMinute) {
            risk = 2;
        }

        std::ostringstream reason;
        reason << "Ручная смена системного времени";
        if (!oldStr.empty() && !newStr.empty()) {
            reason << " (" << oldStr << " -> " << newStr << ")";
        } else if (!timeStr.empty()) {
            reason << " (" << timeStr << ")";
        }
        if (!procName.empty()) {
            reason << " · процесс: " << SanitizeSingleLine(WideToUtf8(procName));
        }

        TamperFinding tf;
        tf.sourceLabel = L"Часы";
        tf.itemName = L"EventID 1";
        tf.path = procName;
        tf.timestamp = timeStr;
        tf.riskLevel = risk;
        tf.reason = reason.str();
        res.tamperFindings.push_back(std::move(tf));
    }
}

// 9. Свежие неподписанные бинарники/скрипты за последние 24 часа в типичных местах инжекта
void ScanFreshUnsignedBinaries(ExtraForensicsResult& res) {
    std::wstring programData = GetKnownFolderPathSafe(FOLDERID_ProgramData);
    std::wstring publicDir = GetKnownFolderPathSafe(FOLDERID_Public);
    std::wstring localApp = GetKnownFolderPathSafe(FOLDERID_LocalAppData);

    const std::vector<std::wstring> roots = {
        programData,
        publicDir,
        localApp.empty() ? L"" : (localApp + L"\\Temp"),
        localApp.empty() ? L"" : (localApp + L"\\Programs")
    };

    const uint64_t nowTicks = NowUtcFtU64();
    std::error_code ec;
    bool depthLimitHit = false;

    for (const auto& root : roots) {
        if (root.empty() || !DirectoryExists(root)) continue;
        size_t visited = 0;
        fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
        fs::recursive_directory_iterator end;
        while (it != end && visited < 4000) {
            ++visited;
            const auto& entry = *it;
            if (it.depth() >= 2) {
                if (entry.is_directory(ec)) {
                    depthLimitHit = true;
                }
                ec.clear();
                it.disable_recursion_pending();
            }
            if (!entry.is_regular_file(ec)) {
                ec.clear();
                it.increment(ec);
                ec.clear();
                continue;
            }
            std::wstring ext = ToLower(entry.path().extension().wstring());
            const bool isBinExt = IsBinaryExt(ext);
            const bool isScrExt = IsScriptExt(ext);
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
            uint64_t ct = FtToU64(fad.ftCreationTime);
            uint64_t newest = std::max(wt, ct);
            bool isFuture = (newest > nowTicks + 5ULL * kTicksPerMinute);
            int64_t mins = isFuture ? 0 : MinsSinceFt(newest);

            if (!isFuture && (mins < 0 || mins > 1440)) {
                it.increment(ec);
                ec.clear();
                continue;
            }
            bool createdMuchLater = (ct > wt && (ct - wt) > 24ULL * 60ULL * kTicksPerMinute);

            ++res.freshFilesChecked;
            std::wstring fullPath = NormalizePath(entry.path().wstring());
            if (isBinExt && ext != L".jar") {
                SignatureInfo sig = VerifyFileSignature(fullPath, false); // только кэш, без сетевых задержек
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
                       (rt.hasCheatApiCombo || isFuture || mins <= 30) ? 1 : 0;

            ForensicFinding ff;
            ff.sourceLabel = L"Свежий";
            ff.itemName = name;
            ff.path = fullPath;
            ff.timestamp = FormatFileTimeLocal(newest);
            ff.riskLevel = risk;
            std::ostringstream reason;
            if (isFuture) {
                reason << "Неподписанный файл с временем в будущем (возможен перевод часов)";
            } else {
                reason << "Свежий неподписанный файл (" << mins << " мин назад)";
            }
            if (createdMuchLater) {
                reason << " · время создания позже изменения >24ч (копирование или timestomp)";
            }
            std::string tags = rt.FormatTags();
            if (!tags.empty()) reason << " · [" << tags << "]";
            if (rt.hasCheatApiCombo) reason << " · маркеры: " << rt.traitSummary;
            if (m.HasAny()) reason << " · " << m.FormatSummary();
            ff.reason = reason.str();
            res.launchFindings.push_back(std::move(ff));

            it.increment(ec);
            ec.clear();
        }
        if (visited >= 4000) {
            res.warnings.push_back("Проверка свежих файлов в " + WideToUtf8(root) +
                                   " усечена (лимит 4000 объектов).");
        }
        ec.clear();
    }

    if (depthLimitHit) {
        res.warnings.push_back("Проверка свежих файлов ограничена глубиной 2 уровня вложенности.");
    }
}

// 10. Проверка наличия / даты изменения Amcache.hve и .LOG1/.LOG2
void CheckAmcacheMeta(ExtraForensicsResult& res) {
    std::wstring basePath = GetWinDir() + L"\\AppCompat\\Programs\\Amcache.hve";
    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    if (!GetFileAttributesExW(basePath.c_str(), GetFileExInfoStandard, &fad)) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            res.warnings.push_back("Amcache.hve требует прав администратора.");
        } else if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            res.warnings.push_back("Amcache.hve не найден (возможно удалён или отключён сбор).");
        }
        return;
    }

    uint64_t newestTicks = FtToU64(fad.ftLastWriteTime);
    std::wstring newestName = L"Amcache.hve";
    std::wstring newestPath = basePath;

    for (const wchar_t* suffix : { L".LOG1", L".LOG2" }) {
        std::wstring logPath = basePath + suffix;
        WIN32_FILE_ATTRIBUTE_DATA logFad = {};
        if (GetFileAttributesExW(logPath.c_str(), GetFileExInfoStandard, &logFad)) {
            uint64_t lt = FtToU64(logFad.ftLastWriteTime);
            if (lt > newestTicks) {
                newestTicks = lt;
                newestName = std::wstring(L"Amcache.hve") + suffix;
                newestPath = logPath;
            }
        }
    }

    int64_t mins = MinsSinceFt(newestTicks);
    if (mins >= 0 && mins <= 30) {
        ForensicFinding ff;
        ff.sourceLabel = L"Amcache";
        ff.itemName = newestName;
        ff.path = newestPath;
        ff.timestamp = FormatFileTimeLocal(newestTicks);
        ff.riskLevel = 0;
        ff.reason = WideToUtf8(newestName) + " обновлялся " + std::to_string(mins) +
                    " мин назад (выполнялись новые программы)";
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

    std::sort(res.launchFindings.begin(), res.launchFindings.end(),
              [](const ForensicFinding& a, const ForensicFinding& b) {
                  if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
                  if (a.timestamp != b.timestamp) return a.timestamp > b.timestamp;
                  return ToLower(a.itemName) < ToLower(b.itemName);
              });

    std::sort(res.tamperFindings.begin(), res.tamperFindings.end(),
              [](const TamperFinding& a, const TamperFinding& b) {
                  if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
                  if (a.timestamp != b.timestamp) return a.timestamp > b.timestamp;
                  return ToLower(a.itemName) < ToLower(b.itemName);
              });
    return res;
}

bool IsFileTimeWithinMinutes(uint64_t fileTimeTicks, int minutes) {
    if (minutes < 0 || fileTimeTicks == 0) {
        return false;
    }
    uint64_t now = NowUtcFtU64();
    if (fileTimeTicks > now) {
        return false;
    }
    uint64_t diffMins = (now - fileTimeTicks) / kTicksPerMinute;
    return diffMins <= static_cast<uint64_t>(minutes);
}

bool IsLocalTimestampWithinMinutes(const std::string& timestamp, int minutes) {
    if (minutes < 0) {
        return false;
    }
    // Строгий формат "YYYY-MM-DD HH:MM:SS"
    if (timestamp.size() != 19 ||
        timestamp[4] != '-' || timestamp[7] != '-' ||
        timestamp[10] != ' ' || timestamp[13] != ':' || timestamp[16] != ':') {
        return false;
    }
    for (size_t idx : { 0u, 1u, 2u, 3u, 5u, 6u, 8u, 9u, 11u, 12u, 14u, 15u, 17u, 18u }) {
        if (!IsAsciiDigitA(timestamp[idx])) return false;
    }

    auto parse2 = [&](size_t p) -> WORD {
        return static_cast<WORD>((timestamp[p] - '0') * 10 + (timestamp[p + 1] - '0'));
    };
    SYSTEMTIME localSt = {};
    localSt.wYear = static_cast<WORD>((timestamp[0] - '0') * 1000 +
                                      (timestamp[1] - '0') * 100 +
                                      (timestamp[2] - '0') * 10 +
                                      (timestamp[3] - '0'));
    localSt.wMonth = parse2(5);
    localSt.wDay = parse2(8);
    localSt.wHour = parse2(11);
    localSt.wMinute = parse2(14);
    localSt.wSecond = parse2(17);

    if (localSt.wYear < 2000 || localSt.wYear > 2100 ||
        localSt.wMonth < 1 || localSt.wMonth > 12 ||
        localSt.wDay < 1 || localSt.wDay > 31 ||
        localSt.wHour > 23 || localSt.wMinute > 59 || localSt.wSecond > 59) {
        return false;
    }

    // Используем TzSpecificLocalTimeToSystemTime для корректного учёта исторического DST
    SYSTEMTIME utcSt = {};
    FILETIME utcFt = {};
    if (!TzSpecificLocalTimeToSystemTime(nullptr, &localSt, &utcSt) ||
        !SystemTimeToFileTime(&utcSt, &utcFt)) {
        return false;
    }
    return IsFileTimeWithinMinutes(FtToU64(utcFt), minutes);
}

} // namespace gmc
