#include "memory_adv.hpp"
#include "signature.hpp"
#include "utils.hpp"

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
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

std::string FormatHex(uintptr_t v) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << v;
    return oss.str();
}

std::wstring QueryProcPathLimited(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return {};
    wchar_t buf[MAX_PATH * 4] = {};
    DWORD sz = static_cast<DWORD>(std::size(buf));
    std::wstring path;
    if (QueryFullProcessImageNameW(h, 0, buf, &sz)) {
        path = NormalizePath(std::wstring(buf, sz));
    }
    CloseHandle(h);
    return path;
}

bool IsKnownTrustedOverlayOrTool(const std::wstring& exePath, const SignatureInfo& sig) {
    if (!sig.IsValid()) {
        return false;
    }
    std::wstring lowerName = ToLower(fs::path(exePath).filename().wstring());
    static const std::unordered_set<std::wstring> kTrustedExes = {
        L"csrss.exe", L"lsass.exe", L"services.exe", L"svchost.exe", L"wininit.exe",
        L"msmpeng.exe", L"nissrv.exe", L"securityhealthservice.exe",
        L"steam.exe", L"gameoverlayui.exe", L"steamwebhelper.exe", L"steamservice.exe",
        L"discord.exe", L"discordptb.exe", L"discordcanary.exe",
        L"nvcontainer.exe", L"nvidia overlay.exe", L"nvidia share.exe", L"geforce experience.exe",
        L"radeonsoftware.exe", L"amddvr.exe", L"amdrsserv.exe",
        L"rtss.exe", L"rtsshooksloader64.exe", L"rtsshooksloader.exe", L"msiafterburner.exe",
        L"obs64.exe", L"obs32.exe", L"gamebar.exe", L"gamebarpresencewriter.exe",
        L"explorer.exe", L"dwm.exe", L"audiodg.exe", L"searchhost.exe",
        L"gmod.exe", L"hl2.exe", L"ctfmon.exe", L"conhost.exe", L"textinputhost.exe"
    };
    if (kTrustedExes.find(lowerName) != kTrustedExes.end()) {
        return true;
    }
    std::wstring signerLower = ToLower(sig.signerName);
    if (signerLower.find(L"microsoft") != std::wstring::npos ||
        signerLower.find(L"valve") != std::wstring::npos ||
        signerLower.find(L"nvidia") != std::wstring::npos ||
        signerLower.find(L"advanced micro devices") != std::wstring::npos ||
        signerLower.find(L"intel") != std::wstring::npos ||
        signerLower.find(L"discord") != std::wstring::npos ||
        signerLower.find(L"kaspersky") != std::wstring::npos ||
        signerLower.find(L"eset") != std::wstring::npos ||
        signerLower.find(L"avast") != std::wstring::npos ||
        signerLower.find(L"bitdefender") != std::wstring::npos ||
        signerLower.find(L"malwarebytes") != std::wstring::npos ||
        signerLower.find(L"obs project") != std::wstring::npos ||
        signerLower.find(L"windhawk") != std::wstring::npos) {
        return true;
    }
    return false;
}

bool IsExecProtect(DWORD protect) {
    if ((protect & PAGE_GUARD) || (protect & PAGE_NOACCESS)) return false;
    DWORD base = protect & 0xFF;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

std::unordered_set<uintptr_t> SnapshotToolhelpModuleBases(uint32_t pid) {
    std::unordered_set<uintptr_t> bases;
    HANDLE snap = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 4; ++i) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(40);
    }
    if (snap == INVALID_HANDLE_VALUE) return bases;

    MODULEENTRY32W me = {};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            bases.insert(reinterpret_cast<uintptr_t>(me.modBaseAddr));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return bases;
}

void CheckThreadStartAddresses(HANDLE proc, uint32_t gmodPid, AdvMemScanResult& res) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQueryThread = ntdll ? reinterpret_cast<NtQueryInfoThreadFn>(GetProcAddress(ntdll, "NtQueryInformationThread")) : nullptr;
    if (!pNtQueryThread) return;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != gmodPid) continue;
            HANDLE th = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
            if (!th) continue;

            PVOID startAddr = nullptr;
            LONG st = pNtQueryThread(th, kThreadQuerySetWin32StartAddress, &startAddr, sizeof(startAddr), nullptr);
            CloseHandle(th);
            if (st != 0 || !startAddr) continue;

            ++res.threadsChecked;
            MEMORY_BASIC_INFORMATION mbi = {};
            if (VirtualQueryEx(proc, startAddr, &mbi, sizeof(mbi)) == 0) continue;

            if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && IsExecProtect(mbi.Protect)) {
                AdvMemFinding f;
                f.sourceLabel = L"Thread";
                f.itemName = L"TID " + std::to_wstring(te.th32ThreadID);
                f.address = reinterpret_cast<uintptr_t>(startAddr);
                f.ownerPid = gmodPid;
                f.riskLevel = 2;
                f.reason = "Поток стартует из приватной памяти " + FormatHex(f.address) +
                           " (признак manual map даже без заголовка MZ/PE)";
                res.findings.push_back(std::move(f));
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
}

void CheckUnlinkedImageModulesAndStrings(
    HANDLE proc,
    uint32_t gmodPid,
    const std::unordered_set<uintptr_t>& knownBases,
    AdvMemScanResult& res
) {
    static const std::vector<std::string> kStrongCheatStrings = {
        "exechack", "ignitecheat", "gmloader", "exloader", "aoshax",
        "memoriam", "chieftain", "fenixmulti", "propware", "citizenhack",
        "zepamgmod", "nightware", "metamorphosis", "hehe_crasher",
        "execcrack", "friendly executor", "visuals reborn",
        "yougame.biz", "brokencore.club", "unknowncheats.me",
        "exechack.cc", "ignitecheat.xyz", "extremecheats.me",
        "ezcheats.ru", "chieftain.cc",
        // Не-Lua читы и внешние библиотеки/оффсеты
        "pymem", "vamemory", "imgui.net", "memory.dll",
        "dwlocalplayer", "dwentitylist", "aimbot", "triggerbot",
        "colorbot", "pixelbot", "wallhack", "silentaim", "bunnyhop", "autostrafe"
    };

    SYSTEM_INFO sys = {};
    GetNativeSystemInfo(&sys);
    uintptr_t addr = reinterpret_cast<uintptr_t>(sys.lpMinimumApplicationAddress);
    uintptr_t maxAddr = reinterpret_cast<uintptr_t>(sys.lpMaximumApplicationAddress);

    std::unordered_set<uintptr_t> seenAllocBases;
    std::vector<char> memBuf;
    size_t stringHitsReported = 0;

    while (addr < maxAddr) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQueryEx(proc, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) break;

        uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        uintptr_t allocBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        size_t regionSize = mbi.RegionSize;

        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && allocBase != 0 &&
            seenAllocBases.insert(allocBase).second) {
            ++res.unlinkedChecked;
            if (!knownBases.empty() && knownBases.count(allocBase) == 0) {
                wchar_t pathBuf[MAX_PATH * 4] = {};
                DWORD mLen = GetMappedFileNameW(proc, reinterpret_cast<LPVOID>(allocBase), pathBuf, static_cast<DWORD>(std::size(pathBuf)));
                std::wstring dosPath = (mLen > 0) ? NormalizePath(ConvertNtDevicePathToDosPath(std::wstring(pathBuf, mLen))) : L"";
                // Игнорируем случайные языковые/ресурсные маппинги без расширения .dll/.asi/.flt
                std::wstring ext = ToLower(fs::path(dosPath).extension().wstring());
                if (ext == L".dll" || ext == L".asi" || ext == L".flt" || dosPath.empty()) {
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
        }

        // Поиск строковых сигнатур читов внутри исполняемой приватной памяти (ограничение 2 МБ на регион)
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && IsExecProtect(mbi.Protect) &&
            regionSize >= 4096 && stringHitsReported < 10 && res.stringsRegionsScanned < 80) {
            ++res.stringsRegionsScanned;
            size_t toRead = std::min<size_t>(regionSize, 2 * 1024 * 1024);
            memBuf.resize(toRead);
            SIZE_T bytesRead = 0;
            if (ReadProcessMemory(proc, mbi.BaseAddress, memBuf.data(), toRead, &bytesRead) && bytesRead > 64) {
                std::string asciiLower;
                asciiLower.reserve(bytesRead);
                for (size_t i = 0; i < bytesRead; ++i) {
                    unsigned char c = static_cast<unsigned char>(memBuf[i]);
                    asciiLower.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : static_cast<char>(c));
                }
                for (const auto& sig : kStrongCheatStrings) {
                    if (asciiLower.find(sig) != std::string::npos) {
                        ++stringHitsReported;
                        AdvMemFinding f;
                        f.sourceLabel = L"Strings";
                        f.itemName = Utf8ToWide(sig);
                        f.address = base;
                        f.ownerPid = gmodPid;
                        f.riskLevel = 2;
                        f.reason = "В приватной исполняемой памяти найден чит-маркер «" + sig + "» (" + FormatHex(base) + ")";
                        res.findings.push_back(std::move(f));
                        break;
                    }
                }
            }
        }

        uintptr_t next = base + regionSize;
        if (next <= addr) break;
        addr = next;
    }
}

void CheckExternalHandles(uint32_t gmodPid, uint32_t selfPid, AdvMemScanResult& res) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto pNtQuerySys = ntdll ? reinterpret_cast<NtQuerySystemInfoFn>(GetProcAddress(ntdll, "NtQuerySystemInformation")) : nullptr;
    if (!pNtQuerySys) return;

    HANDLE probe = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, gmodPid);
    if (!probe) return;

    std::vector<BYTE> buffer(4 * 1024 * 1024);
    ULONG needed = 0;
    LONG st = kStatusInfoLengthMismatch;
    for (int attempt = 0; attempt < 5; ++attempt) {
        st = pNtQuerySys(kSystemExtendedHandleInformation, buffer.data(), static_cast<ULONG>(buffer.size()), &needed);
        if (st != kStatusInfoLengthMismatch) break;
        size_t newSize = std::max<size_t>(buffer.size() * 2, static_cast<size_t>(needed) + 1024 * 1024);
        if (newSize > 128 * 1024 * 1024) break;
        buffer.resize(newSize);
    }

    if (st != 0) {
        CloseHandle(probe);
        return;
    }

    const auto* info = reinterpret_cast<const SYSTEM_HANDLE_INFORMATION_EX*>(buffer.data());
    PVOID targetObject = nullptr;
    USHORT processObjType = 0;
    ULONG_PTR probeVal = reinterpret_cast<ULONG_PTR>(probe);

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        if (h.UniqueProcessId == selfPid && h.HandleValue == probeVal) {
            targetObject = h.Object;
            processObjType = h.ObjectTypeIndex;
            break;
        }
    }
    CloseHandle(probe);

    if (!targetObject) return;

    constexpr ULONG kSuspiciousAccess = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD;
    std::unordered_set<uint32_t> reportedPids;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& h = info->Handles[i];
        if (h.ObjectTypeIndex != processObjType || h.Object != targetObject) continue;

        uint32_t ownerPid = static_cast<uint32_t>(h.UniqueProcessId);
        if (ownerPid == 0 || ownerPid == 4 || ownerPid == gmodPid || ownerPid == selfPid) continue;
        if ((h.GrantedAccess & kSuspiciousAccess) == 0) continue;
        if (!reportedPids.insert(ownerPid).second) continue;

        ++res.handlesChecked;
        std::wstring exePath = QueryProcPathLimited(ownerPid);
        if (exePath.empty()) continue;

        SignatureInfo sig = VerifyFileSignature(exePath);
        if (IsKnownTrustedOverlayOrTool(exePath, sig)) continue;

        std::wstring name = fs::path(exePath).filename().wstring();
        std::ostringstream accessStr;
        if (h.GrantedAccess & PROCESS_VM_READ) accessStr << "VM_READ ";
        if (h.GrantedAccess & PROCESS_VM_WRITE) accessStr << "VM_WRITE ";
        if (h.GrantedAccess & PROCESS_VM_OPERATION) accessStr << "VM_OP ";
        if (h.GrantedAccess & PROCESS_CREATE_THREAD) accessStr << "CREATE_THREAD ";

        AdvMemFinding f;
        f.sourceLabel = L"Handle";
        f.itemName = name + L" (PID " + std::to_wstring(ownerPid) + L")";
        f.path = exePath;
        f.ownerPid = ownerPid;
        f.riskLevel = sig.IsValid() ? 1 : 2;
        f.reason = "Внешний процесс держит доступ к памяти gmod.exe [" + accessStr.str() + "] · " + SignatureStatusToString(sig);
        if (!sig.IsValid()) {
            NonLuaArtifactInfo rt = InspectNonLuaArtifact(exePath, false);
            std::string tags = rt.FormatTags();
            if (!tags.empty()) f.reason += " · [" + tags + "]";
            if (rt.hasCheatApiCombo) {
                f.riskLevel = 2;
                f.reason += " · маркеры: " + rt.traitSummary;
            }
        }
        res.findings.push_back(std::move(f));
    }
}

struct OverlayCtx {
    uint32_t gmodPid = 0;
    uint32_t selfPid = 0;
    RECT gmodRect = {};
    bool hasGmodRect = false;
    AdvMemScanResult* res = nullptr;
};

BOOL CALLBACK EnumGmodWindowProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<OverlayCtx*>(lParam);
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == ctx->gmodPid && IsWindowVisible(hwnd)) {
        RECT r = {};
        if (GetWindowRect(hwnd, &r) && (r.right - r.left) >= 320 && (r.bottom - r.top) >= 240) {
            ctx->gmodRect = r;
            ctx->hasGmodRect = true;
            return FALSE;
        }
    }
    return TRUE;
}

BOOL CALLBACK EnumOverlayProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<OverlayCtx*>(lParam);
    if (!IsWindowVisible(hwnd)) return TRUE;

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
    if (!ctx.hasGmodRect) return;
    EnumWindows(EnumOverlayProc, reinterpret_cast<LPARAM>(&ctx));
}

bool LooksLikeInlineHook(const BYTE* orig, const BYTE* live, size_t len) {
    if (len < 6 || std::memcmp(orig, live, std::min<size_t>(len, 12)) == 0) {
        return false;
    }
    if (live[0] == 0xE9 || live[0] == 0xEB) return true;
    if (live[0] == 0xFF && live[1] == 0x25) return true;
    if (live[0] == 0x48 && live[1] == 0xB8 && len >= 12 && live[10] == 0xFF && live[11] == 0xE0) return true;
    return false;
}

DWORD RvaToOff(DWORD rva, const IMAGE_SECTION_HEADER* secs, WORD numSecs) {
    for (WORD i = 0; i < numSecs; ++i) {
        DWORD va = secs[i].VirtualAddress;
        DWORD sz = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
        if (rva >= va && rva < va + sz) {
            DWORD d = rva - va;
            if (d < secs[i].SizeOfRawData) return secs[i].PointerToRawData + d;
        }
    }
    return 0;
}

void CheckExportInlineHooks(HANDLE proc, uint32_t gmodPid, AdvMemScanResult& res) {
    static const std::unordered_set<std::wstring> kTargetDlls = {
        L"client.dll", L"engine.dll", L"lua_shared.dll", L"d3d9.dll", L"dxgi.dll"
    };

    HMODULE hMods[512] = {};
    DWORD cbNeeded = 0;
    if (!EnumProcessModulesEx(proc, hMods, sizeof(hMods), &cbNeeded, LIST_MODULES_ALL)) {
        return;
    }
    size_t count = std::min<size_t>(cbNeeded / sizeof(HMODULE), std::size(hMods));

    for (size_t i = 0; i < count; ++i) {
        wchar_t pathBuf[MAX_PATH * 4] = {};
        DWORD mLen = GetMappedFileNameW(proc, hMods[i], pathBuf, static_cast<DWORD>(std::size(pathBuf)));
        if (mLen == 0) continue;
        std::wstring dosPath = NormalizePath(ConvertNtDevicePathToDosPath(std::wstring(pathBuf, mLen)));
        std::wstring dllLower = ToLower(fs::path(dosPath).filename().wstring());
        if (kTargetDlls.find(dllLower) == kTargetDlls.end()) continue;

        std::ifstream file(dosPath, std::ios::binary);
        if (!file.is_open()) continue;
        file.seekg(0, std::ios::end);
        std::streamoff fsize = file.tellg();
        if (fsize < 0x200 || fsize > 48 * 1024 * 1024) continue;
        file.seekg(0, std::ios::beg);
        std::vector<BYTE> disk(static_cast<size_t>(fsize));
        if (!file.read(reinterpret_cast<char*>(disk.data()), fsize)) continue;

        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(disk.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
            static_cast<size_t>(dos->e_lfanew) + 0x100 > disk.size()) continue;
        DWORD ntOff = static_cast<DWORD>(dos->e_lfanew);
        const auto* fh = reinterpret_cast<const IMAGE_FILE_HEADER*>(disk.data() + ntOff + 4);
        DWORD optOff = ntOff + 4 + sizeof(IMAGE_FILE_HEADER);
        WORD magic = *reinterpret_cast<const WORD*>(disk.data() + optOff);

        IMAGE_DATA_DIRECTORY expDir = {};
        if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            expDir = reinterpret_cast<const IMAGE_OPTIONAL_HEADER64*>(disk.data() + optOff)->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            expDir = reinterpret_cast<const IMAGE_OPTIONAL_HEADER32*>(disk.data() + optOff)->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        } else {
            continue;
        }
        if (expDir.VirtualAddress == 0) continue;

        const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(disk.data() + optOff + fh->SizeOfOptionalHeader);
        DWORD expOff = RvaToOff(expDir.VirtualAddress, secs, fh->NumberOfSections);
        if (expOff == 0 || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > disk.size()) continue;

        const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(disk.data() + expOff);
        DWORD funcsOff = RvaToOff(exp->AddressOfFunctions, secs, fh->NumberOfSections);
        DWORD namesOff = RvaToOff(exp->AddressOfNames, secs, fh->NumberOfSections);
        DWORD ordsOff = RvaToOff(exp->AddressOfNameOrdinals, secs, fh->NumberOfSections);
        if (!funcsOff || !namesOff || !ordsOff) continue;

        size_t maxCheck = std::min<size_t>(exp->NumberOfNames, 250);
        uintptr_t baseAddr = reinterpret_cast<uintptr_t>(hMods[i]);
        size_t moduleHooks = 0;

        for (size_t k = 0; k < maxCheck && moduleHooks < 6; ++k) {
            if (namesOff + (k + 1) * 4 > disk.size() || ordsOff + (k + 1) * 2 > disk.size()) break;
            DWORD nameRva = *reinterpret_cast<const DWORD*>(disk.data() + namesOff + k * 4);
            WORD ordIdx = *reinterpret_cast<const WORD*>(disk.data() + ordsOff + k * 2);
            if (ordIdx >= exp->NumberOfFunctions || funcsOff + (ordIdx + 1) * 4 > disk.size()) continue;
            DWORD funcRva = *reinterpret_cast<const DWORD*>(disk.data() + funcsOff + ordIdx * 4);
            if (funcRva >= expDir.VirtualAddress && funcRva < expDir.VirtualAddress + expDir.Size) continue; // forwarder

            DWORD funcOff = RvaToOff(funcRva, secs, fh->NumberOfSections);
            if (funcOff == 0 || funcOff + 12 > disk.size()) continue;

            BYTE live[12] = {};
            SIZE_T readBytes = 0;
            if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(baseAddr + funcRva), live, sizeof(live), &readBytes) ||
                readBytes < 12) continue;

            ++res.hooksChecked;
            if (!LooksLikeInlineHook(disk.data() + funcOff, live, 12)) continue;

            DWORD nOff = RvaToOff(nameRva, secs, fh->NumberOfSections);
            std::string fnName = (nOff > 0 && nOff < disk.size())
                ? std::string(reinterpret_cast<const char*>(disk.data() + nOff), strnlen(reinterpret_cast<const char*>(disk.data() + nOff), disk.size() - nOff))
                : FormatHex(funcRva);

            ++moduleHooks;
            AdvMemFinding f;
            f.sourceLabel = L"Hook";
            f.itemName = fs::path(dosPath).filename().wstring() + L"!" + Utf8ToWide(fnName);
            f.path = dosPath;
            f.address = baseAddr + funcRva;
            f.ownerPid = gmodPid;
            f.riskLevel = 1; // WARN (оверлеи Steam/Discord/NVIDIA тоже ставят хуки на d3d9/dxgi!)
            f.reason = "Обнаружен inline-хук (изменён пролог функции; на d3d9/dxgi часто от оверлеев Steam/Discord/NVIDIA)";
            res.findings.push_back(std::move(f));
        }
    }
}

} // namespace

AdvMemScanResult ScanAdvancedProcessMemory(uint32_t gmodPid, uint32_t selfPid) {
    AdvMemScanResult res;

    HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, gmodPid);
    if (!proc) {
        res.warnings.push_back("Расширенный анализ памяти PID " + std::to_string(gmodPid) +
                               " недоступен (код " + std::to_string(GetLastError()) + ", нужны права админа).");
        CheckExternalHandles(gmodPid, selfPid, res);
        CheckTransparentOverlays(gmodPid, selfPid, res);
        return res;
    }

    auto knownBases = SnapshotToolhelpModuleBases(gmodPid);
    CheckThreadStartAddresses(proc, gmodPid, res);
    CheckUnlinkedImageModulesAndStrings(proc, gmodPid, knownBases, res);
    CheckExportInlineHooks(proc, gmodPid, res);
    CloseHandle(proc);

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
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return findings;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            std::wstring nameLower = ToLower(pe.szExeFile);
            bool isSteam = (nameLower == L"steam.exe");
            bool isDiscord = (nameLower == L"discord.exe");
            if (!isSteam && !isDiscord) continue;

            std::wstring path = QueryProcPathLimited(pe.th32ProcessID);
            if (path.empty()) continue;

            SignatureInfo sig = VerifyFileSignature(path);
            std::wstring signerLower = ToLower(sig.signerName);
            bool okVendor = sig.IsValid() &&
                            ((isSteam && signerLower.find(L"valve") != std::wstring::npos) ||
                             (isDiscord && signerLower.find(L"discord") != std::wstring::npos));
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
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return findings;
}

} // namespace gmc
