#include "memory_adv.hpp"
#include "cheats_db.hpp"
#include "signature.hpp"
#include "utils.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace gmc {

namespace {

namespace fs = std::filesystem;

constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004L);
constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr ULONG kThreadQuerySetWin32StartAddress = 9;

#pragma pack(push, 8)
struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
};
#pragma pack(pop)

using NtQueryInfoThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtQuerySystemInfoFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);

std::string FormatHex(uintptr_t v) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << v;
    return oss.str();
}

std::string FormatWin32Error(DWORD err) {
    wchar_t* msgBuf = nullptr;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    DWORD len = FormatMessageW(flags, nullptr, err, 0, reinterpret_cast<LPWSTR>(&msgBuf), 0, nullptr);
    std::string text;
    if (len > 0 && msgBuf) {
        std::wstring ws(msgBuf, len);
        while (!ws.empty() && (ws.back() == L'\r' || ws.back() == L'\n' || ws.back() == L' ' || ws.back() == L'\t')) {
            ws.pop_back();
        }
        text = WideToUtf8(ws);
    }
    if (msgBuf) {
        LocalFree(msgBuf);
    }
    if (text.empty()) {
        return "код " + std::to_string(err);
    }
    return "код " + std::to_string(err) + " (" + text + ")";
}

void EnableSeDebugPrivilege(AdvMemScanResult& res) {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &rawToken)) {
        res.warnings.push_back("Не удалось открыть токен процесса для SeDebugPrivilege: " + FormatWin32Error(GetLastError()));
        return;
    }
    UniqueHandle token(rawToken);

    LUID luid = {};
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        res.warnings.push_back("LookupPrivilegeValueW(SeDebugPrivilege) не удался: " + FormatWin32Error(GetLastError()));
        return;
    }

    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    SetLastError(ERROR_SUCCESS);
    if (!AdjustTokenPrivileges(token.Get(), FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        res.warnings.push_back("Не удалось включить SeDebugPrivilege: " + FormatWin32Error(GetLastError()));
        return;
    }
    DWORD err = GetLastError();
    if (err == ERROR_NOT_ALL_ASSIGNED) {
        res.warnings.push_back("Привилегия SeDebugPrivilege не выдана — часть потоков/хендлов может быть недоступна.");
    }
}

bool IsTargetProcess64Bit(HANDLE proc, bool& outIs64) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    auto pIsWow64Process2 = k32 ? reinterpret_cast<IsWow64Process2Fn>(GetProcAddress(k32, "IsWow64Process2")) : nullptr;
    if (pIsWow64Process2) {
        USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
        USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
        if (pIsWow64Process2(proc, &processMachine, &nativeMachine)) {
            if (processMachine == IMAGE_FILE_MACHINE_UNKNOWN) {
                outIs64 = (nativeMachine == IMAGE_FILE_MACHINE_AMD64 || nativeMachine == IMAGE_FILE_MACHINE_ARM64);
            } else {
                outIs64 = (processMachine == IMAGE_FILE_MACHINE_AMD64 || processMachine == IMAGE_FILE_MACHINE_ARM64);
            }
            return true;
        }
    }

    BOOL isWow64 = FALSE;
    if (!IsWow64Process(proc, &isWow64)) {
        return false;
    }
    SYSTEM_INFO sys = {};
    GetNativeSystemInfo(&sys);
    const bool osIs64 = (sys.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ||
                         sys.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64);
    outIs64 = osIs64 && !isWow64;
    return true;
}

void CheckProcessBitnessMismatch(HANDLE proc, AdvMemScanResult& res, bool& outTargetIs64) {
    constexpr bool kSelfIs64 = (sizeof(void*) == 8);
    outTargetIs64 = kSelfIs64;
    bool targetIs64 = kSelfIs64;
    if (!IsTargetProcess64Bit(proc, targetIs64)) {
        res.warnings.push_back("Не удалось определить разрядность gmod.exe: " + FormatWin32Error(GetLastError()));
        return;
    }
    outTargetIs64 = targetIs64;
    if (targetIs64 != kSelfIs64) {
        res.warnings.push_back(
            std::string("Несовпадение разрядности: чекер ") +
            (kSelfIs64 ? "x64" : "x86") +
            ", процесс gmod.exe " +
            (targetIs64 ? "x64" : "x86") +
            " — часть модулей/хуков может читаться неполно."
        );
    }
}

template <typename T>
bool ReadPod(const std::vector<BYTE>& buf, size_t offset, T& out) {
    if (offset > buf.size() || sizeof(T) > buf.size() - offset) {
        return false;
    }
    std::memcpy(&out, buf.data() + offset, sizeof(T));
    return true;
}

std::wstring QueryProcPathLimited(DWORD pid) {
    UniqueHandle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!h) {
        return {};
    }
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD sz = static_cast<DWORD>(std::size(buf));
    std::wstring path;
    if (QueryFullProcessImageNameW(h.Get(), 0, buf, &sz)) {
        path = NormalizePath(std::wstring(buf, sz));
    }
    return path;
}

std::wstring QueryMappedDosPath(HANDLE proc, LPVOID addr) {
    wchar_t pathBuf[MAX_PATH * 4] = {};
    DWORD mLen = GetMappedFileNameW(proc, addr, pathBuf, static_cast<DWORD>(std::size(pathBuf)));
    if (mLen == 0 || mLen >= std::size(pathBuf)) {
        return {};
    }
    return NormalizePath(ConvertNtDevicePathToDosPath(std::wstring(pathBuf, mLen)));
}

bool IsKnownTrustedOverlayOrTool(const std::wstring& exePath, const SignatureInfo& sig) {
    if (!sig.IsValid()) {
        return false;
    }
    static const wchar_t* const kTrustedPublishers[] = {
        L"microsoft",
        L"valve",
        L"nvidia",
        L"advanced micro devices",
        L"intel",
        L"discord",
        L"kaspersky",
        L"eset",
        L"avast",
        L"bitdefender",
        L"malwarebytes",
        L"obs project",
        L"micro-star",
        L"rivatuner",
        L"unwinder"
    };
    for (const wchar_t* pub : kTrustedPublishers) {
        if (IsSignerMatchingPublisher(sig.signerName, pub)) {
            return true;
        }
    }

    std::wstring lowerName = ToLower(fs::path(exePath).filename().wstring());
    // Для системных бинарников требуем валидного доверенного издателя (уже проверено выше),
    // исключения оставляем только для подписанных утилит без корпоративного CN типа RTSS/Afterburner
    static const std::unordered_set<std::wstring> kTrustedUtilityExes = {
        L"rtss.exe", L"rtsshooksloader64.exe", L"rtsshooksloader.exe",
        L"rtsshooks64.dll", L"rtsshooks.dll", L"msiafterburner.exe"
    };
    return kTrustedUtilityExes.find(lowerName) != kTrustedUtilityExes.end();
}

bool IsExecProtect(DWORD protect) {
    if ((protect & PAGE_GUARD) || (protect & PAGE_NOACCESS)) return false;
    DWORD base = protect & 0xFF;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

bool IsResourceOnlyExt(const std::wstring& extLower) {
    return extLower == L".mui" || extLower == L".nls" ||
           extLower == L".ttf" || extLower == L".otf" || extLower == L".ttc" || extLower == L".fon" ||
           extLower == L".res" || extLower == L".cat" || extLower == L".pri" || extLower == L".winmd";
}

bool SnapshotToolhelpModuleBases(uint32_t pid, std::unordered_set<uintptr_t>& outBases, DWORD* outError = nullptr) {
    outBases.clear();
    UniqueHandle snap;
    DWORD lastErr = ERROR_SUCCESS;
    for (int i = 0; i < 5; ++i) {
        HANDLE h = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (h != INVALID_HANDLE_VALUE) {
            snap.Reset(h);
            break;
        }
        lastErr = GetLastError();
        if (lastErr != ERROR_BAD_LENGTH && lastErr != ERROR_PARTIAL_COPY) {
            break;
        }
        Sleep(40);
    }
    if (!snap) {
        if (outError) *outError = lastErr;
        return false;
    }

    MODULEENTRY32W me = {};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap.Get(), &me)) {
        do {
            outBases.insert(reinterpret_cast<uintptr_t>(me.modBaseAddr));
        } while (Module32NextW(snap.Get(), &me));
    }
    if (outError) *outError = ERROR_SUCCESS;
    return !outBases.empty();
}

void CheckThreadStartAddresses(HANDLE proc, uint32_t gmodPid, AdvMemScanResult& res) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQueryThread = ntdll ? reinterpret_cast<NtQueryInfoThreadFn>(GetProcAddress(ntdll, "NtQueryInformationThread")) : nullptr;
    if (!pNtQueryThread) {
        res.warnings.push_back("NtQueryInformationThread недоступна — проверка стартовых адресов потоков пропущена.");
        return;
    }

    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!snap) {
        res.warnings.push_back("Не удалось получить снимок потоков: " + FormatWin32Error(GetLastError()));
        return;
    }

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);
    if (Thread32First(snap.Get(), &te)) {
        do {
            if (te.th32OwnerProcessID != gmodPid) continue;
            UniqueHandle th(OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID));
            if (!th) {
                th.Reset(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID));
            }
            if (!th) continue;

            PVOID startAddr = nullptr;
            LONG st = pNtQueryThread(th.Get(), kThreadQuerySetWin32StartAddress, &startAddr, sizeof(startAddr), nullptr);

            FILETIME ftCreate = {}, ftExit = {}, ftKernel = {}, ftUser = {};
            std::string createdStr;
            if (GetThreadTimes(th.Get(), &ftCreate, &ftExit, &ftKernel, &ftUser)) {
                uint64_t ticks = (static_cast<uint64_t>(ftCreate.dwHighDateTime) << 32) |
                                 static_cast<uint64_t>(ftCreate.dwLowDateTime);
                createdStr = FormatFileTimeLocal(ticks);
            }

            if (st != 0 || !startAddr) continue;

            ++res.threadsChecked;
            MEMORY_BASIC_INFORMATION mbi = {};
            if (VirtualQueryEx(proc, startAddr, &mbi, sizeof(mbi)) == 0) continue;

            if (mbi.State == MEM_COMMIT && IsExecProtect(mbi.Protect) &&
                (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)) {
                AdvMemFinding f;
                f.sourceLabel = L"Thread";
                f.itemName = L"TID " + std::to_wstring(te.th32ThreadID);
                f.address = reinterpret_cast<uintptr_t>(startAddr);
                f.ownerPid = gmodPid;

                if (mbi.Type == MEM_PRIVATE) {
                    f.riskLevel = 2;
                    f.reason = "Поток стартует из приватной исполняемой памяти " + FormatHex(f.address) +
                               " (признак manual map даже без заголовка MZ/PE)";
                } else {
                    std::wstring mappedPath = QueryMappedDosPath(proc, mbi.AllocationBase);
                    f.path = mappedPath;
                    if (mappedPath.empty()) {
                        f.riskLevel = 2;
                        f.reason = "Поток стартует из безымянной MEM_MAPPED исполняемой памяти " + FormatHex(f.address);
                    } else {
                        SignatureInfo sig = VerifyFileSignature(mappedPath);
                        f.riskLevel = IsKnownTrustedOverlayOrTool(mappedPath, sig) ? 0 : (sig.IsValid() ? 1 : 2);
                        f.reason = "Поток стартует из MEM_MAPPED региона " + FormatHex(f.address) +
                                   " (" + WideToUtf8(fs::path(mappedPath).filename().wstring()) + " · " +
                                   SignatureStatusToString(sig) + ")";
                    }
                }
                if (!createdStr.empty()) {
                    f.reason += " · создан: " + createdStr;
                }
                res.findings.push_back(std::move(f));
            }
        } while (Thread32Next(snap.Get(), &te));
    }
}

inline unsigned char AsciiLowerByte(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + 32) : c;
}

bool FindAsciiCI(const char* buf, size_t len, const std::string& needleLower, size_t startAt, size_t& outPos) {
    const size_t n = needleLower.size();
    if (n == 0 || n > len || startAt > len - n) {
        return false;
    }
    const unsigned char first = static_cast<unsigned char>(needleLower[0]);
    const size_t limit = len - n;
    for (size_t i = startAt; i <= limit; ++i) {
        if (AsciiLowerByte(static_cast<unsigned char>(buf[i])) != first) {
            continue;
        }
        bool match = true;
        for (size_t j = 1; j < n; ++j) {
            if (AsciiLowerByte(static_cast<unsigned char>(buf[i + j])) != static_cast<unsigned char>(needleLower[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            outPos = i;
            return true;
        }
    }
    return false;
}

bool FindUtf16LeAsciiCI(const char* buf, size_t len, const std::string& needleLower, size_t startAt, size_t& outPos) {
    const size_t n = needleLower.size();
    const size_t byteLen = n * 2;
    if (n == 0 || byteLen > len || startAt > len - byteLen) {
        return false;
    }
    const unsigned char first = static_cast<unsigned char>(needleLower[0]);
    const size_t limit = len - byteLen;
    for (size_t i = startAt; i <= limit; ++i) {
        if (buf[i + 1] != 0 || AsciiLowerByte(static_cast<unsigned char>(buf[i])) != first) {
            continue;
        }
        bool match = true;
        for (size_t j = 1; j < n; ++j) {
            if (buf[i + j * 2 + 1] != 0 ||
                AsciiLowerByte(static_cast<unsigned char>(buf[i + j * 2])) != static_cast<unsigned char>(needleLower[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            outPos = i;
            return true;
        }
    }
    return false;
}

void CheckUnlinkedImageModulesAndStrings(
    HANDLE proc,
    uint32_t gmodPid,
    const std::unordered_set<uintptr_t>& initialKnownBases,
    AdvMemScanResult& res
) {
    const std::vector<std::string> cheatStrings = GetStrongMemoryCheatStrings();
    size_t maxSigLen = 0;
    for (const auto& s : cheatStrings) {
        maxSigLen = std::max(maxSigLen, s.size());
    }
    const size_t chunkOverlap = std::max<size_t>(maxSigLen * 2 + 4, 128);

    if (initialKnownBases.empty()) {
        res.warnings.push_back("Список модулей Toolhelp32 пуст — проверка скрытых MEM_IMAGE модулей пропущена.");
    }

    SYSTEM_INFO sys = {};
    GetNativeSystemInfo(&sys);
    uintptr_t addr = reinterpret_cast<uintptr_t>(sys.lpMinimumApplicationAddress);
    uintptr_t maxAddr = reinterpret_cast<uintptr_t>(sys.lpMaximumApplicationAddress);

    struct ExecRegion {
        uintptr_t base = 0;
        size_t size = 0;
        bool isPrivate = false;
        bool isRwx = false;
    };

    std::unordered_set<uintptr_t> seenAllocBases;
    std::vector<uintptr_t> unlinkedCandidates;
    std::vector<ExecRegion> execRegions;

    while (addr < maxAddr) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) break;

        uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        uintptr_t allocBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        size_t regionSize = mbi.RegionSize;

        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && allocBase != 0 &&
            seenAllocBases.insert(allocBase).second) {
            ++res.unlinkedChecked;
            if (!initialKnownBases.empty() && initialKnownBases.count(allocBase) == 0) {
                unlinkedCandidates.push_back(allocBase);
            }
        }

        if (mbi.State == MEM_COMMIT && IsExecProtect(mbi.Protect) &&
            (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) &&
            regionSize >= 4096) {
            const DWORD baseProt = mbi.Protect & 0xFF;
            ExecRegion er;
            er.base = base;
            er.size = regionSize;
            er.isPrivate = (mbi.Type == MEM_PRIVATE);
            er.isRwx = (baseProt == PAGE_EXECUTE_READWRITE || baseProt == PAGE_EXECUTE_WRITECOPY);
            execRegions.push_back(er);
        }

        uintptr_t next = base + regionSize;
        if (next <= addr) break;
        addr = next;
    }

    // Повторный снимок Toolhelp32 перед репортом unlinked MEM_IMAGE (устраняем гонку загрузки DLL)
    if (!unlinkedCandidates.empty()) {
        std::unordered_set<uintptr_t> refreshedBases;
        DWORD refreshErr = ERROR_SUCCESS;
        const bool haveRefresh = SnapshotToolhelpModuleBases(gmodPid, refreshedBases, &refreshErr);
        if (!haveRefresh && refreshErr != ERROR_SUCCESS) {
            res.warnings.push_back("Повторный снимок Toolhelp32 не удался: " + FormatWin32Error(refreshErr));
        }
        for (uintptr_t allocBase : unlinkedCandidates) {
            if (haveRefresh && refreshedBases.count(allocBase) > 0) {
                continue;
            }
            std::wstring dosPath = QueryMappedDosPath(proc, reinterpret_cast<LPVOID>(allocBase));
            std::wstring ext = dosPath.empty() ? L"" : ToLower(fs::path(dosPath).extension().wstring());
            if (!ext.empty() && IsResourceOnlyExt(ext)) {
                continue;
            }
            AdvMemFinding f;
            f.sourceLabel = L"Unlinked";
            f.itemName = dosPath.empty() ? L"Скрытый MEM_IMAGE" : fs::path(dosPath).filename().wstring();
            f.path = dosPath;
            f.address = allocBase;
            f.ownerPid = gmodPid;
            f.riskLevel = 2;
            f.reason = "Модуль MEM_IMAGE отсутствует в списке PEB/Toolhelp32 (база " + FormatHex(allocBase) + ")";
            res.findings.push_back(std::move(f));
        }
    }

    // Приоритет: MEM_PRIVATE + RWX -> MEM_PRIVATE exec -> MEM_MAPPED + RWX -> MEM_MAPPED exec
    std::sort(execRegions.begin(), execRegions.end(), [](const ExecRegion& a, const ExecRegion& b) {
        if (a.isPrivate != b.isPrivate) return a.isPrivate > b.isPrivate;
        if (a.isRwx != b.isRwx) return a.isRwx > b.isRwx;
        return a.size < b.size;
    });

    constexpr size_t kMaxRegions = 200;
    constexpr size_t kChunkSize = 2 * 1024 * 1024;
    constexpr size_t kTotalByteBudget = 96 * 1024 * 1024;
    constexpr size_t kMaxHitsPerRegion = 5;
    constexpr size_t kMaxTotalHits = 25;

    std::vector<char> chunkBuf(kChunkSize + chunkOverlap);
    std::vector<char> tailBuf;
    size_t totalBytesScanned = 0;
    size_t totalHits = 0;
    bool hitRegionCap = execRegions.size() > kMaxRegions;
    bool hitBudgetCap = false;
    bool hitTotalHitsCap = false;

    const size_t regionsToScan = std::min(execRegions.size(), kMaxRegions);
    for (size_t r = 0; r < regionsToScan; ++r) {
        if (totalBytesScanned >= kTotalByteBudget) {
            hitBudgetCap = true;
            break;
        }
        if (totalHits >= kMaxTotalHits) {
            hitTotalHitsCap = true;
            break;
        }

        const auto& er = execRegions[r];
        ++res.stringsRegionsScanned;
        tailBuf.clear();
        std::unordered_set<size_t> hitSigsInRegion;
        size_t regionHits = 0;
        size_t offset = 0;

        while (offset < er.size && totalBytesScanned < kTotalByteBudget &&
               regionHits < kMaxHitsPerRegion && totalHits < kMaxTotalHits) {
            const size_t remainRegion = er.size - offset;
            const size_t remainBudget = kTotalByteBudget - totalBytesScanned;
            const size_t toRead = std::min({ remainRegion, remainBudget, kChunkSize });

            const size_t tailLen = tailBuf.size();
            if (tailLen > 0) {
                std::memcpy(chunkBuf.data(), tailBuf.data(), tailLen);
            }

            SIZE_T bytesRead = 0;
            if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(er.base + offset),
                                   chunkBuf.data() + tailLen, toRead, &bytesRead) || bytesRead == 0) {
                break;
            }

            totalBytesScanned += bytesRead;
            const size_t totalLen = tailLen + bytesRead;

            for (size_t si = 0; si < cheatStrings.size() && regionHits < kMaxHitsPerRegion && totalHits < kMaxTotalHits; ++si) {
                if (hitSigsInRegion.count(si) > 0) {
                    continue;
                }
                const auto& sig = cheatStrings[si];
                size_t matchPos = 0;
                bool matched = false;
                bool isUtf16 = false;

                size_t searchFrom = 0;
                while (FindAsciiCI(chunkBuf.data(), totalLen, sig, searchFrom, matchPos)) {
                    if (matchPos + sig.size() > tailLen) {
                        matched = true;
                        break;
                    }
                    searchFrom = matchPos + 1;
                }

                if (!matched) {
                    searchFrom = 0;
                    while (FindUtf16LeAsciiCI(chunkBuf.data(), totalLen, sig, searchFrom, matchPos)) {
                        if (matchPos + sig.size() * 2 > tailLen) {
                            matched = true;
                            isUtf16 = true;
                            break;
                        }
                        searchFrom = matchPos + 1;
                    }
                }

                if (matched) {
                    hitSigsInRegion.insert(si);
                    ++regionHits;
                    ++totalHits;

                    uintptr_t hitAddr = er.base + (offset - tailLen) + matchPos;
                    AdvMemFinding f;
                    f.sourceLabel = L"Strings";
                    f.itemName = Utf8ToWide(sig);
                    f.address = hitAddr;
                    f.ownerPid = gmodPid;
                    f.riskLevel = er.isPrivate ? 2 : 1;
                    f.reason = std::string("В ") +
                               (er.isPrivate ? "приватной" : "MEM_MAPPED") +
                               " исполняемой памяти найден чит-маркер «" + sig + "» (" +
                               (isUtf16 ? "UTF-16LE" : "ASCII") + ", " + FormatHex(hitAddr) + ")";
                    res.findings.push_back(std::move(f));
                }
            }

            const size_t keep = std::min(chunkOverlap, totalLen);
            tailBuf.assign(chunkBuf.data() + (totalLen - keep), chunkBuf.data() + totalLen);
            offset += bytesRead;
        }

        if (totalBytesScanned >= kTotalByteBudget && offset < er.size) {
            hitBudgetCap = true;
        }
    }

    if (hitRegionCap) {
        res.warnings.push_back("Найдено исполняемых MEM_PRIVATE/MEM_MAPPED регионов больше лимита (" +
                               std::to_string(execRegions.size()) + " > " + std::to_string(kMaxRegions) + ").");
    }
    if (hitBudgetCap) {
        res.warnings.push_back("Достигнут бюджет сканирования памяти (96 МБ) — часть регионов проверена частично.");
    }
    if (hitTotalHitsCap) {
        res.warnings.push_back("Достигнут лимит строковых находок в памяти (" + std::to_string(kMaxTotalHits) + ").");
    }
}

void CheckExternalHandles(uint32_t gmodPid, uint32_t selfPid, AdvMemScanResult& res) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQuerySys = ntdll ? reinterpret_cast<NtQuerySystemInfoFn>(GetProcAddress(ntdll, "NtQuerySystemInformation")) : nullptr;
    if (!pNtQuerySys) {
        res.warnings.push_back("NtQuerySystemInformation недоступна — проверка внешних хендлов пропущена.");
        return;
    }

    UniqueHandle probe(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, gmodPid));
    if (!probe) {
        res.warnings.push_back("Не удалось открыть probe-хендл на gmod.exe: " + FormatWin32Error(GetLastError()));
        return;
    }

    std::vector<BYTE> buffer(4 * 1024 * 1024);
    ULONG needed = 0;
    LONG st = kStatusInfoLengthMismatch;
    for (int attempt = 0; attempt < 6; ++attempt) {
        needed = 0;
        st = pNtQuerySys(kSystemExtendedHandleInformation, buffer.data(), static_cast<ULONG>(buffer.size()), &needed);
        if (st != kStatusInfoLengthMismatch) break;
        size_t newSize = std::max<size_t>(buffer.size() * 2, static_cast<size_t>(needed) + 1024 * 1024);
        if (newSize > 128 * 1024 * 1024) break;
        buffer.resize(newSize);
    }

    if (st != 0) {
        std::ostringstream oss;
        oss << "NtQuerySystemInformation(HandleTable) завершилась ошибкой NTSTATUS 0x"
            << std::uppercase << std::hex << static_cast<ULONG>(st);
        res.warnings.push_back(oss.str());
        return;
    }

    constexpr size_t kHeaderSize = offsetof(SYSTEM_HANDLE_INFORMATION_EX, Handles);
    if (buffer.size() < kHeaderSize) {
        res.warnings.push_back("Некорректный размер буфера SYSTEM_HANDLE_INFORMATION_EX.");
        return;
    }
    const size_t usableBytes = std::min<size_t>(
        buffer.size(),
        needed > 0 ? static_cast<size_t>(needed) : buffer.size()
    );
    if (usableBytes < kHeaderSize) {
        res.warnings.push_back("Усечённый ответ NtQuerySystemInformation(HandleTable).");
        return;
    }

    ULONG_PTR numHandles = 0;
    std::memcpy(&numHandles, buffer.data(), sizeof(numHandles));
    const size_t maxEntries = (usableBytes - kHeaderSize) / sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX);
    size_t safeCount = maxEntries;
    if (numHandles <= maxEntries) {
        safeCount = static_cast<size_t>(numHandles);
    } else {
        res.warnings.push_back("Таблица хендлов усечена буфером (" + std::to_string(numHandles) +
                               " > " + std::to_string(maxEntries) + ").");
    }

    PVOID targetObject = nullptr;
    USHORT processObjType = 0;
    const ULONG_PTR probeVal = reinterpret_cast<ULONG_PTR>(probe.Get());

    auto readEntry = [&](size_t idx) -> SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
        SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX e = {};
        std::memcpy(&e, buffer.data() + kHeaderSize + idx * sizeof(e), sizeof(e));
        return e;
    };

    for (size_t i = 0; i < safeCount; ++i) {
        const auto h = readEntry(i);
        if (h.UniqueProcessId == selfPid && h.HandleValue == probeVal) {
            targetObject = h.Object;
            processObjType = h.ObjectTypeIndex;
            break;
        }
    }
    probe.Reset();

    if (!targetObject) {
        res.warnings.push_back("Не удалось сопоставить объект процесса gmod.exe в таблице хендлов.");
        return;
    }

    constexpr ULONG kSuspiciousAccess =
        PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
        PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE;

    struct PidHandleAgg {
        ULONG combinedAccess = 0;
        size_t handleCount = 0;
    };
    std::map<uint32_t, PidHandleAgg> aggByPid;

    // Агрегируем права ВСЕХ хендлов от одного PID, чтобы слабый хендл не скрыл VM_WRITE / CREATE_THREAD
    for (size_t i = 0; i < safeCount; ++i) {
        const auto h = readEntry(i);
        if (h.ObjectTypeIndex != processObjType || h.Object != targetObject) continue;

        uint32_t ownerPid = static_cast<uint32_t>(h.UniqueProcessId);
        if (ownerPid == 0 || ownerPid == 4 || ownerPid == gmodPid || ownerPid == selfPid) continue;
        if ((h.GrantedAccess & kSuspiciousAccess) == 0) continue;

        auto& a = aggByPid[ownerPid];
        a.combinedAccess |= h.GrantedAccess;
        ++a.handleCount;
    }

    for (const auto& kv : aggByPid) {
        const uint32_t ownerPid = kv.first;
        const auto& a = kv.second;

        ++res.handlesChecked;
        std::wstring exePath = QueryProcPathLimited(ownerPid);
        if (exePath.empty()) continue;

        SignatureInfo sig = VerifyFileSignature(exePath);
        const bool trusted = IsKnownTrustedOverlayOrTool(exePath, sig);
        const bool hasWriteOrThread = (a.combinedAccess & (PROCESS_VM_WRITE | PROCESS_CREATE_THREAD)) != 0;
        const bool isDupOnly = (a.combinedAccess & (PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD)) == 0;

        // Известные подписанные процессы пропускаем ТОЛЬКО если у них нет прав записи/создания потока
        if (trusted && !hasWriteOrThread) {
            continue;
        }

        std::wstring name = fs::path(exePath).filename().wstring();
        std::ostringstream accessStr;
        if (a.combinedAccess & PROCESS_VM_READ) accessStr << "VM_READ ";
        if (a.combinedAccess & PROCESS_VM_WRITE) accessStr << "VM_WRITE ";
        if (a.combinedAccess & PROCESS_VM_OPERATION) accessStr << "VM_OP ";
        if (a.combinedAccess & PROCESS_CREATE_THREAD) accessStr << "CREATE_THREAD ";
        if (a.combinedAccess & PROCESS_DUP_HANDLE) accessStr << "DUP_HANDLE ";
        std::string accessTrim = accessStr.str();
        if (!accessTrim.empty() && accessTrim.back() == ' ') {
            accessTrim.pop_back();
        }

        AdvMemFinding f;
        f.sourceLabel = L"Handle";
        f.itemName = name + L" (PID " + std::to_wstring(ownerPid) + L")";
        f.path = exePath;
        f.ownerPid = ownerPid;

        std::string countNote = a.handleCount > 1 ? (" (хендлов: " + std::to_string(a.handleCount) + ")") : "";
        if (trusted && hasWriteOrThread) {
            f.riskLevel = 0; // Info: прозрачность без ложного HIGH на системные/оверлейные процессы
            f.reason = "Доверенный подписанный процесс держит повышенные права к gmod.exe [" + accessTrim + "]" +
                       countNote + " · " + SignatureStatusToString(sig);
        } else {
            f.riskLevel = sig.IsValid() ? (isDupOnly ? 0 : 1) : (isDupOnly ? 1 : 2);
            f.reason = "Внешний процесс держит доступ к памяти gmod.exe [" + accessTrim + "]" +
                       countNote + " · " + SignatureStatusToString(sig);
            if (!sig.IsValid()) {
                NonLuaArtifactInfo rt = InspectNonLuaArtifact(exePath, false);
                std::string tags = rt.FormatTags();
                if (!tags.empty()) f.reason += " · [" + tags + "]";
                if (rt.hasCheatApiCombo) {
                    f.riskLevel = 2;
                    f.reason += " · маркеры: " + rt.traitSummary;
                }
            }
        }
        res.findings.push_back(std::move(f));
    }
}

struct OverlayCtx {
    uint32_t gmodPid = 0;
    uint32_t selfPid = 0;
    HWND gmodHwnd = nullptr;
    RECT gmodRect = {};
    long long gmodArea = 0;
    std::unordered_set<HWND> windowsAboveGmod;
    std::unordered_set<DWORD> seenOverlayPids;
    AdvMemScanResult* res = nullptr;
};

BOOL CALLBACK EnumGmodWindowProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<OverlayCtx*>(lParam);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != ctx->gmodPid || !IsWindowVisible(hwnd) || IsIconic(hwnd)) {
        return TRUE;
    }
    const LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    if ((style & WS_CHILD) != 0) {
        return TRUE;
    }
    RECT r = {};
    if (GetWindowRect(hwnd, &r)) {
        const long long w = r.right - r.left;
        const long long h = r.bottom - r.top;
        if (w >= 320 && h >= 240) {
            const long long area = w * h;
            if (area > ctx->gmodArea) {
                ctx->gmodArea = area;
                ctx->gmodRect = r;
                ctx->gmodHwnd = hwnd;
            }
        }
    }
    return TRUE;
}

BOOL CALLBACK EnumOverlayProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<OverlayCtx*>(lParam);
    if (!IsWindowVisible(hwnd)) return TRUE;
    if (ctx->windowsAboveGmod.count(hwnd) == 0) return TRUE;

    LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    const bool isOverlay = (exStyle & WS_EX_TOPMOST) &&
                           (exStyle & WS_EX_LAYERED) &&
                           (exStyle & WS_EX_TRANSPARENT);
    if (!isOverlay) return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0 || pid == ctx->gmodPid || pid == ctx->selfPid) return TRUE;

    RECT r = {};
    if (!GetWindowRect(hwnd, &r)) return TRUE;
    int w = r.right - r.left;
    int h = r.bottom - r.top;
    if (w < 200 || h < 150) return TRUE;

    RECT inter = {};
    if (!IntersectRect(&inter, &r, &ctx->gmodRect)) return TRUE;
    if (!ctx->seenOverlayPids.insert(pid).second) return TRUE;

    ++ctx->res->overlaysChecked;
    std::wstring exePath = QueryProcPathLimited(pid);
    if (exePath.empty()) return TRUE;

    SignatureInfo sig = VerifyFileSignature(exePath);
    if (IsKnownTrustedOverlayOrTool(exePath, sig)) return TRUE;

    wchar_t title[256] = {};
    GetWindowTextW(hwnd, title, static_cast<int>(std::size(title)));

    AdvMemFinding f;
    f.sourceLabel = L"Overlay";
    f.itemName = fs::path(exePath).filename().wstring() + L" (PID " + std::to_wstring(pid) + L")";
    f.path = exePath;
    f.ownerPid = pid;
    f.riskLevel = sig.IsValid() ? 1 : 2;
    f.reason = "Прозрачное TOPMOST/click-through окно поверх gmod.exe (" +
               std::to_string(w) + "x" + std::to_string(h) + ") · " + SignatureStatusToString(sig);
    if (title[0] != L'\0') {
        f.reason += " · заголовок: " + WideToUtf8(title);
    }
    if (!sig.IsValid()) {
        NonLuaArtifactInfo rt = InspectNonLuaArtifact(exePath, false);
        std::string tags = rt.FormatTags();
        if (!tags.empty()) f.reason += " · [" + tags + "]";
        if (rt.hasCheatApiCombo) {
            f.riskLevel = 2;
            f.reason += " · маркеры: " + rt.traitSummary;
        }
    }
    ctx->res->findings.push_back(std::move(f));
    return TRUE;
}

void CheckTransparentOverlays(uint32_t gmodPid, uint32_t selfPid, AdvMemScanResult& res) {
    OverlayCtx ctx;
    ctx.gmodPid = gmodPid;
    ctx.selfPid = selfPid;
    ctx.res = &res;
    EnumWindows(EnumGmodWindowProc, reinterpret_cast<LPARAM>(&ctx));
    if (!ctx.gmodHwnd) return;

    // Собираем окна, реально расположенные ВЫШЕ окна gmod.exe в Z-order
    HWND cur = GetWindow(ctx.gmodHwnd, GW_HWNDPREV);
    for (int guard = 0; cur != nullptr && guard < 4096; ++guard) {
        ctx.windowsAboveGmod.insert(cur);
        cur = GetWindow(cur, GW_HWNDPREV);
    }
    if (ctx.windowsAboveGmod.empty()) return;

    EnumWindows(EnumOverlayProc, reinterpret_cast<LPARAM>(&ctx));
}

bool LooksLikeInlineHook(const BYTE* orig, const BYTE* live, size_t len) {
    if (len < 12 || std::memcmp(orig, live, 12) == 0) {
        return false;
    }
    if (live[0] == 0xE9 || live[0] == 0xEB || live[0] == 0xE8) return true;
    if (live[0] == 0xFF && live[1] == 0x25) return true;
    if (live[0] == 0x48 && live[1] == 0xB8 && live[10] == 0xFF && live[11] == 0xE0) return true;
    if (live[0] == 0x49 && live[1] == 0xBB && live[10] == 0x41 && live[11] == 0xFF && len >= 13 && live[12] == 0xE3) return true;
    if (live[0] == 0x68 && live[5] == 0xC3) return true;
    return false;
}

bool ResolveHookTarget(HANDLE proc, uintptr_t funcAddr, const BYTE* live, size_t len, bool is64Bit, uintptr_t& outTarget) {
    outTarget = 0;
    if (len < 6) return false;

    if (live[0] == 0xE9 || live[0] == 0xE8) {
        int32_t rel = 0;
        std::memcpy(&rel, live + 1, sizeof(rel));
        outTarget = static_cast<uintptr_t>(static_cast<int64_t>(funcAddr) + 5 + rel);
        return true;
    }
    if (live[0] == 0xEB) {
        int8_t rel = 0;
        std::memcpy(&rel, live + 1, sizeof(rel));
        outTarget = static_cast<uintptr_t>(static_cast<int64_t>(funcAddr) + 2 + rel);
        return true;
    }
    if (live[0] == 0xFF && live[1] == 0x25) {
        if (is64Bit) {
            int32_t disp = 0;
            std::memcpy(&disp, live + 2, sizeof(disp));
            uintptr_t slot = static_cast<uintptr_t>(static_cast<int64_t>(funcAddr) + 6 + disp);
            uint64_t target64 = 0;
            SIZE_T rb = 0;
            if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(slot), &target64, sizeof(target64), &rb) && rb == sizeof(target64)) {
                outTarget = static_cast<uintptr_t>(target64);
                return true;
            }
        } else {
            uint32_t slot = 0;
            std::memcpy(&slot, live + 2, sizeof(slot));
            uint32_t target32 = 0;
            SIZE_T rb = 0;
            if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(slot)), &target32, sizeof(target32), &rb) && rb == sizeof(target32)) {
                outTarget = static_cast<uintptr_t>(target32);
                return true;
            }
        }
        return false;
    }
    if (len >= 12 && live[0] == 0x48 && live[1] == 0xB8 && live[10] == 0xFF && live[11] == 0xE0) {
        uint64_t target64 = 0;
        std::memcpy(&target64, live + 2, sizeof(target64));
        outTarget = static_cast<uintptr_t>(target64);
        return true;
    }
    if (len >= 13 && live[0] == 0x49 && live[1] == 0xBB && live[10] == 0x41 && live[11] == 0xFF && live[12] == 0xE3) {
        uint64_t target64 = 0;
        std::memcpy(&target64, live + 2, sizeof(target64));
        outTarget = static_cast<uintptr_t>(target64);
        return true;
    }
    if (live[0] == 0x68 && live[5] == 0xC3) {
        uint32_t target32 = 0;
        std::memcpy(&target32, live + 1, sizeof(target32));
        outTarget = static_cast<uintptr_t>(target32);
        return true;
    }
    return false;
}

bool RvaToOff(DWORD rva, const std::vector<IMAGE_SECTION_HEADER>& secs, size_t diskSize, size_t& outOff) {
    const uint64_t rva64 = rva;
    for (const auto& sec : secs) {
        const uint64_t va = sec.VirtualAddress;
        const uint64_t sz = std::max<uint64_t>(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (rva64 >= va && rva64 - va < sz) {
            const uint64_t delta = rva64 - va;
            if (delta < sec.SizeOfRawData) {
                const uint64_t rawOff = static_cast<uint64_t>(sec.PointerToRawData) + delta;
                if (rawOff < diskSize) {
                    outOff = static_cast<size_t>(rawOff);
                    return true;
                }
            }
        }
    }
    return false;
}

void CheckExportInlineHooks(HANDLE proc, uint32_t gmodPid, bool targetIs64, AdvMemScanResult& res) {
    static const std::unordered_set<std::wstring> kTargetDlls = {
        L"client.dll", L"engine.dll", L"lua_shared.dll",
        L"vguimatsurface.dll", L"materialsystem.dll", L"shaderapidx9.dll",
        L"tier0.dll", L"d3d9.dll", L"dxgi.dll", L"ws2_32.dll", L"user32.dll"
    };

    std::vector<HMODULE> mods(512);
    DWORD cbNeeded = 0;
    if (!EnumProcessModulesEx(proc, mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &cbNeeded, LIST_MODULES_ALL)) {
        res.warnings.push_back("EnumProcessModulesEx не удался: " + FormatWin32Error(GetLastError()));
        return;
    }
    constexpr size_t kMaxModules = 4096;
    if (cbNeeded > mods.size() * sizeof(HMODULE)) {
        size_t want = std::min<size_t>(cbNeeded / sizeof(HMODULE) + 16, kMaxModules);
        mods.resize(want);
        cbNeeded = 0;
        if (!EnumProcessModulesEx(proc, mods.data(), static_cast<DWORD>(mods.size() * sizeof(HMODULE)), &cbNeeded, LIST_MODULES_ALL)) {
            res.warnings.push_back("Повторный EnumProcessModulesEx не удался: " + FormatWin32Error(GetLastError()));
            return;
        }
    }
    if (cbNeeded > mods.size() * sizeof(HMODULE)) {
        res.warnings.push_back("Список модулей gmod.exe усечён лимитом " + std::to_string(kMaxModules) + " при проверке хуков.");
    }
    const size_t count = std::min<size_t>(cbNeeded / sizeof(HMODULE), mods.size());

    std::unordered_map<std::wstring, SignatureInfo> sigCache;
    auto getCachedSig = [&](const std::wstring& path) -> const SignatureInfo& {
        auto it = sigCache.find(path);
        if (it == sigCache.end()) {
            it = sigCache.emplace(path, VerifyFileSignature(path)).first;
        }
        return it->second;
    };

    for (size_t i = 0; i < count; ++i) {
        std::wstring dosPath = QueryMappedDosPath(proc, mods[i]);
        if (dosPath.empty()) continue;
        std::wstring dllLower = ToLower(fs::path(dosPath).filename().wstring());
        if (kTargetDlls.find(dllLower) == kTargetDlls.end()) continue;

        std::ifstream file(dosPath, std::ios::binary);
        if (!file.is_open()) continue;
        file.seekg(0, std::ios::end);
        std::streamoff fsize = file.tellg();
        constexpr std::streamoff kMaxDllBytes = 64LL * 1024LL * 1024LL;
        if (fsize < 0x200) continue;
        if (fsize > kMaxDllBytes) {
            res.warnings.push_back("Проверка хуков пропущена для " + WideToUtf8(fs::path(dosPath).filename().wstring()) +
                                   " (размер > 64 МБ).");
            continue;
        }
        file.seekg(0, std::ios::beg);
        std::vector<BYTE> disk(static_cast<size_t>(fsize));
        if (!file.read(reinterpret_cast<char*>(disk.data()), fsize)) continue;

        IMAGE_DOS_HEADER dos = {};
        if (!ReadPod(disk, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
            dos.e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
            continue;
        }
        const size_t ntOff = static_cast<size_t>(dos.e_lfanew);
        DWORD ntSig = 0;
        if (!ReadPod(disk, ntOff, ntSig) || ntSig != IMAGE_NT_SIGNATURE) {
            continue;
        }
        if (ntOff > disk.size() - 4) continue;
        IMAGE_FILE_HEADER fh = {};
        if (!ReadPod(disk, ntOff + 4, fh)) continue;
        const size_t optOff = ntOff + 4 + sizeof(IMAGE_FILE_HEADER);
        if (optOff > disk.size() || fh.SizeOfOptionalHeader > disk.size() - optOff) {
            continue;
        }

        WORD magic = 0;
        if (!ReadPod(disk, optOff, magic)) continue;

        IMAGE_DATA_DIRECTORY expDir = {};
        bool peIs64 = targetIs64;
        if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            // 4 (PE\0\0) + 20 (FILE_HEADER) + 240 (OPTIONAL_HEADER64) = 0x108
            if (fh.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64) ||
                sizeof(IMAGE_OPTIONAL_HEADER64) > disk.size() - optOff ||
                ntOff > disk.size() - 0x108) {
                continue;
            }
            IMAGE_OPTIONAL_HEADER64 opt64 = {};
            if (!ReadPod(disk, optOff, opt64) || opt64.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
                continue;
            }
            expDir = opt64.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            peIs64 = true;
        } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            if (fh.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32) ||
                sizeof(IMAGE_OPTIONAL_HEADER32) > disk.size() - optOff) {
                continue;
            }
            IMAGE_OPTIONAL_HEADER32 opt32 = {};
            if (!ReadPod(disk, optOff, opt32) || opt32.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
                continue;
            }
            expDir = opt32.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            peIs64 = false;
        } else {
            continue;
        }
        if (expDir.VirtualAddress == 0) continue;

        const uint64_t expEnd = static_cast<uint64_t>(expDir.VirtualAddress) + static_cast<uint64_t>(expDir.Size);
        if (expEnd > 0xFFFFFFFFULL) continue;

        const size_t secsOff = optOff + fh.SizeOfOptionalHeader;
        const uint64_t secsBytes = static_cast<uint64_t>(fh.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
        if (secsOff > disk.size() || secsBytes > disk.size() - secsOff) {
            continue;
        }
        std::vector<IMAGE_SECTION_HEADER> secs(fh.NumberOfSections);
        if (fh.NumberOfSections > 0) {
            std::memcpy(secs.data(), disk.data() + secsOff, static_cast<size_t>(secsBytes));
        }

        size_t expOff = 0;
        if (!RvaToOff(expDir.VirtualAddress, secs, disk.size(), expOff)) continue;
        IMAGE_EXPORT_DIRECTORY exp = {};
        if (!ReadPod(disk, expOff, exp)) continue;

        size_t funcsOff = 0;
        size_t namesOff = 0;
        size_t ordsOff = 0;
        if (!RvaToOff(exp.AddressOfFunctions, secs, disk.size(), funcsOff) ||
            !RvaToOff(exp.AddressOfNames, secs, disk.size(), namesOff) ||
            !RvaToOff(exp.AddressOfNameOrdinals, secs, disk.size(), ordsOff)) {
            continue;
        }

        const size_t maxNamesByFile = (disk.size() - namesOff) / sizeof(DWORD);
        const size_t maxOrdsByFile = (disk.size() - ordsOff) / sizeof(WORD);
        const size_t maxFuncsByFile = (disk.size() - funcsOff) / sizeof(DWORD);
        const size_t maxCheck = std::min({ static_cast<size_t>(exp.NumberOfNames), size_t{1000}, maxNamesByFile, maxOrdsByFile });
        const uintptr_t baseAddr = reinterpret_cast<uintptr_t>(mods[i]);
        size_t moduleHooks = 0;

        for (size_t k = 0; k < maxCheck && moduleHooks < 12; ++k) {
            DWORD nameRva = 0;
            WORD ordIdx = 0;
            if (!ReadPod(disk, namesOff + k * sizeof(DWORD), nameRva) ||
                !ReadPod(disk, ordsOff + k * sizeof(WORD), ordIdx)) {
                break;
            }
            if (ordIdx >= exp.NumberOfFunctions || ordIdx >= maxFuncsByFile) continue;

            DWORD funcRva = 0;
            if (!ReadPod(disk, funcsOff + static_cast<size_t>(ordIdx) * sizeof(DWORD), funcRva)) continue;
            if (funcRva == 0) continue;
            if (static_cast<uint64_t>(funcRva) >= expDir.VirtualAddress && static_cast<uint64_t>(funcRva) < expEnd) {
                continue; // forwarder
            }

            size_t funcOff = 0;
            if (!RvaToOff(funcRva, secs, disk.size(), funcOff) || 12 > disk.size() - funcOff) continue;

            BYTE live[13] = {};
            SIZE_T readBytes = 0;
            const uintptr_t funcAddr = baseAddr + funcRva;
            if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(funcAddr), live, sizeof(live), &readBytes) ||
                readBytes < 12) {
                continue;
            }

            ++res.hooksChecked;
            if (!LooksLikeInlineHook(disk.data() + funcOff, live, readBytes)) continue;

            size_t nOff = 0;
            std::string fnName;
            if (RvaToOff(nameRva, secs, disk.size(), nOff)) {
                const char* raw = reinterpret_cast<const char*>(disk.data() + nOff);
                fnName.assign(raw, strnlen(raw, disk.size() - nOff));
            } else {
                fnName = FormatHex(funcRva);
            }

            uintptr_t targetAddr = 0;
            const bool resolved = ResolveHookTarget(proc, funcAddr, live, readBytes, peIs64, targetAddr);
            int risk = 1;
            std::string targetDesc;

            if (resolved && targetAddr != 0) {
                MEMORY_BASIC_INFORMATION tmbi = {};
                if (VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(targetAddr), &tmbi, sizeof(tmbi)) != 0 &&
                    tmbi.State == MEM_COMMIT) {
                    if (tmbi.Type == MEM_PRIVATE) {
                        risk = 2;
                        targetDesc = "переход в несвязанную приватную память (MEM_PRIVATE) " + FormatHex(targetAddr);
                    } else if (tmbi.Type == MEM_IMAGE || tmbi.Type == MEM_MAPPED) {
                        std::wstring targetPath = QueryMappedDosPath(proc, tmbi.AllocationBase);
                        if (!targetPath.empty()) {
                            const SignatureInfo& targetSig = getCachedSig(targetPath);
                            std::string targetName = WideToUtf8(fs::path(targetPath).filename().wstring());
                            if (ToLower(targetPath) == ToLower(dosPath)) {
                                risk = 1;
                                targetDesc = "цель внутри " + targetName + " (" + FormatHex(targetAddr) + ")";
                            } else if (IsKnownTrustedOverlayOrTool(targetPath, targetSig)) {
                                risk = 0;
                                targetDesc = "цель: доверенный оверлей/модуль " + targetName + " · " + SignatureStatusToString(targetSig);
                            } else if (targetSig.IsValid()) {
                                risk = 1;
                                targetDesc = "цель: " + targetName + " · " + SignatureStatusToString(targetSig);
                            } else {
                                risk = 2;
                                targetDesc = "цель: НЕПОДПИСАННЫЙ модуль " + targetName + " · " + SignatureStatusToString(targetSig);
                            }
                        } else {
                            risk = (tmbi.Type == MEM_MAPPED) ? 2 : 1;
                            targetDesc = "цель в безымянном " + std::string(tmbi.Type == MEM_MAPPED ? "MEM_MAPPED" : "MEM_IMAGE") +
                                         " " + FormatHex(targetAddr);
                        }
                    }
                } else {
                    targetDesc = "цель: " + FormatHex(targetAddr);
                }
            }

            ++moduleHooks;
            AdvMemFinding f;
            f.sourceLabel = L"Hook";
            f.itemName = fs::path(dosPath).filename().wstring() + L"!" + Utf8ToWide(fnName);
            f.path = dosPath;
            f.address = funcAddr;
            f.ownerPid = gmodPid;
            f.riskLevel = risk;
            f.reason = "Обнаружен inline-хук (изменён пролог функции)";
            if (!targetDesc.empty()) {
                f.reason += " · " + targetDesc;
            } else {
                f.reason += " (на d3d9/dxgi/user32 часто от оверлеев Steam/Discord/NVIDIA)";
            }
            res.findings.push_back(std::move(f));
        }
    }
}

} // namespace

AdvMemScanResult ScanAdvancedProcessMemory(uint32_t gmodPid, uint32_t selfPid) {
    AdvMemScanResult res;
    EnableSeDebugPrivilege(res);

    UniqueHandle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, gmodPid));
    if (!proc) {
        res.warnings.push_back("Расширенный анализ памяти PID " + std::to_string(gmodPid) +
                               " недоступен: " + FormatWin32Error(GetLastError()));
        CheckExternalHandles(gmodPid, selfPid, res);
        CheckTransparentOverlays(gmodPid, selfPid, res);
        std::sort(res.findings.begin(), res.findings.end(), [](const AdvMemFinding& a, const AdvMemFinding& b) {
            if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
            return ToLower(a.itemName) < ToLower(b.itemName);
        });
        return res;
    }

    bool targetIs64 = (sizeof(void*) == 8);
    CheckProcessBitnessMismatch(proc.Get(), res, targetIs64);

    std::unordered_set<uintptr_t> knownBases;
    DWORD snapErr = ERROR_SUCCESS;
    if (!SnapshotToolhelpModuleBases(gmodPid, knownBases, &snapErr)) {
        res.warnings.push_back("SnapshotToolhelpModuleBases не удался: " + FormatWin32Error(snapErr));
    }

    CheckThreadStartAddresses(proc.Get(), gmodPid, res);
    CheckUnlinkedImageModulesAndStrings(proc.Get(), gmodPid, knownBases, res);
    CheckExportInlineHooks(proc.Get(), gmodPid, targetIs64, res);
    proc.Reset();

    CheckExternalHandles(gmodPid, selfPid, res);
    CheckTransparentOverlays(gmodPid, selfPid, res);

    std::sort(res.findings.begin(), res.findings.end(), [](const AdvMemFinding& a, const AdvMemFinding& b) {
        if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
        return ToLower(a.itemName) < ToLower(b.itemName);
    });
    return res;
}

std::vector<AdvMemFinding> VerifySteamAndDiscordProcesses() {
    std::vector<AdvMemFinding> findings;
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) {
        return findings;
    }

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap.Get(), &pe)) {
        do {
            std::wstring nameLower = ToLower(pe.szExeFile);
            const bool isSteam = (nameLower == L"steam.exe");
            const bool isDiscord = (nameLower == L"discord.exe");
            if (!isSteam && !isDiscord) continue;

            std::wstring path = QueryProcPathLimited(pe.th32ProcessID);
            if (path.empty()) continue;

            SignatureInfo sig = VerifyFileSignature(path);
            const bool okVendor = sig.IsValid() &&
                                  ((isSteam && IsSignerMatchingPublisher(sig.signerName, L"valve")) ||
                                   (isDiscord && IsSignerMatchingPublisher(sig.signerName, L"discord")));
            if (!okVendor) {
                AdvMemFinding f;
                f.sourceLabel = L"Подмена";
                f.itemName = std::wstring(pe.szExeFile) + L" (PID " + std::to_wstring(pe.th32ProcessID) + L")";
                f.path = path;
                f.ownerPid = pe.th32ProcessID;
                f.riskLevel = 2;
                f.reason = "Процесс маскируется под Steam/Discord без подлинной подписи · " + SignatureStatusToString(sig);
                findings.push_back(std::move(f));
            }
        } while (Process32NextW(snap.Get(), &pe));
    }
    return findings;
}

} // namespace gmc
