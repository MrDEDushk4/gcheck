#include "scanner.hpp"
#include "cheats_db.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <algorithm>
#include <filesystem>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace gmc {

namespace {

namespace fs = std::filesystem;

constexpr int kMaxBinScanDepth = 4;
constexpr size_t kMaxPeFindings = 256;
constexpr size_t kMaxMemoryRegions = 200000;

void PushWarning(std::vector<std::string>* outWarnings, const std::string& msg) {
    if (outWarnings) {
        outWarnings->push_back(msg);
    }
}

bool HasBinaryExtension(const std::wstring& extLower) {
    return extLower == L".dll" || extLower == L".asi" || extLower == L".flt" ||
           extLower == L".pyd" || extLower == L".mix" || extLower == L".m3d" ||
           extLower == L".ocx";
}

bool IsReparsePointEntry(const fs::path& p, std::error_code& ec) {
    ec.clear();
    fs::file_status st = fs::symlink_status(p, ec);
    if (!ec && fs::is_symlink(st)) {
        return true;
    }
    ec.clear();
    DWORD attrs = GetFileAttributesW(p.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool IsKnownDriverVendorSigner(const std::wstring& signerName) {
    static const wchar_t* const kVendors[] = {
        L"nvidia",
        L"amd",
        L"intel",
        L"realtek",
        L"qualcomm",
        L"broadcom",
        L"creative",
        L"dolby",
        L"nahimic",
        L"c-media",
        L"via technologies",
        L"conexant",
        L"elantech",
        L"synaptics",
        L"wacom"
    };
    for (const wchar_t* v : kVendors) {
        if (IsSignerMatchingPublisher(signerName, v)) {
            return true;
        }
    }
    return false;
}

void AnnotateWithCheatIndicators(RiskLevel& risk, std::string& reason, const std::wstring& pathOrName, bool isTrustedOrOk) {
    if (isTrustedOrOk) {
        return;
    }
    CheatMatchResult m = MatchCheatIndicators(pathOrName);
    if (!m.HasAny()) {
        return;
    }
    if (m.HasStrongCheat() && risk != RiskLevel::High) {
        risk = RiskLevel::High;
        reason = "Совпадает с известным читом! " + reason + " | " + m.FormatSummary();
        return;
    }
    reason += " | Совпадения по базе: " + m.FormatSummary();
}

void AnnotateWithPeAndRuntime(RiskLevel& risk, std::string& reason, const std::wstring& filePath) {
    PeMetadata peMeta = ReadPeMetadata(filePath);
    if (peMeta.isValidPe) {
        std::wstring combined = peMeta.originalFilename + L" " + peMeta.internalName + L" " +
                                peMeta.productName + L" " + peMeta.pdbPath;
        CheatMatchResult mm = MatchCheatIndicators(combined);
        if (mm.HasStrongCheat()) {
            risk = RiskLevel::High;
            reason += " | PE-метаданные: " + mm.FormatSummary();
            if (!peMeta.originalFilename.empty()) {
                reason += " (orig: " + WideToUtf8(peMeta.originalFilename) + ")";
            }
        } else if (!peMeta.pdbPath.empty()) {
            CheatMatchResult pdbMatch = MatchCheatIndicators(peMeta.pdbPath);
            if (pdbMatch.HasStrongSignal()) {
                risk = RiskLevel::High;
                reason += " | PDB: " + WideToUtf8(peMeta.pdbPath) + " (" + pdbMatch.FormatSummary() + ")";
            }
        }
    }

    NonLuaArtifactInfo rt = InspectNonLuaArtifact(filePath, false);
    std::string tags = rt.FormatTags();
    if (!tags.empty()) {
        reason += " | [" + tags + "]";
    }
    if (rt.hasCheatApiCombo) {
        risk = RiskLevel::High;
        reason += " | Чит-признаки: " + rt.traitSummary;
    }
}

void AnnotateAlternateDataStreams(const std::wstring& filePath, RiskLevel& risk, std::string& reason) {
    WIN32_FIND_STREAM_DATA streamData = {};
    UniqueFindHandle hFind(FindFirstStreamW(filePath.c_str(), FindStreamInfoStandard, &streamData, 0));
    if (!hFind) {
        return;
    }

    size_t adsFound = 0;
    do {
        std::wstring streamName(streamData.cStreamName);
        std::wstring streamLower = ToLower(streamName);
        if (streamLower == L"::$data" || streamLower.empty()) {
            continue;
        }
        ++adsFound;
        if (static_cast<int>(risk) < static_cast<int>(RiskLevel::Warn)) {
            risk = RiskLevel::Warn;
        }
        if (adsFound <= 5) {
            reason += " | Альтернативный поток NTFS (ADS): " + SanitizeSingleLine(WideToUtf8(streamName));
        }
    } while (FindNextStreamW(hFind.Get(), &streamData));

    if (adsFound > 5) {
        reason += " | ... и ещё " + std::to_string(adsFound - 5) + " ADS";
    }
}

std::string DetectForeignLanguageRuntime(const std::wstring& modNameLower) {
    if (modNameLower == L"mscoree.dll" || modNameLower == L"clr.dll" || modNameLower == L"coreclr.dll" ||
        modNameLower == L"mscorwks.dll" || modNameLower == L"clrjit.dll" || modNameLower == L"hostfxr.dll" ||
        modNameLower == L"hostpolicy.dll") {
        return ".NET/CLR (C#/VB.NET)";
    }
    if (modNameLower == L"python27.dll" ||
        (modNameLower.rfind(L"python3", 0) == 0 && modNameLower.size() > 7 &&
         (modNameLower.rfind(L".dll") == modNameLower.size() - 4))) {
        return "Python";
    }
    if (modNameLower.size() > 4 && modNameLower.rfind(L".pyd") == modNameLower.size() - 4) {
        return "Python (.pyd)";
    }
    if (modNameLower == L"jvm.dll") {
        return "Java/JVM";
    }
    if (modNameLower == L"mono.dll" || (modNameLower.rfind(L"mono-", 0) == 0 && modNameLower.size() > 5)) {
        return "Mono (.NET)";
    }
    if (modNameLower == L"node.dll") {
        return "Node.js/Electron";
    }
    if (modNameLower == L"autohotkey.dll") {
        return "AutoHotkey";
    }
    if (modNameLower.rfind(L"msvcrt-ruby", 0) == 0) {
        return "Ruby";
    }
    if (modNameLower.rfind(L"perl5", 0) == 0 && modNameLower.size() > 5) {
        return "Perl";
    }
    if (modNameLower == L"lua51.dll" || modNameLower == L"lua52.dll" ||
        modNameLower == L"lua53.dll" || modNameLower == L"lua54.dll") {
        return "Внешний Lua runtime";
    }
    return {};
}

// Получает настоящий UTF-16 путь к модулю без потерь ANSI-кодовой страницы (ACP).
// Toolhelp32 (Module32FirstW/NextW) на Windows с ACP=1252 превращает кириллицу в "???".
std::wstring ResolveTrueModulePath(HANDLE procHandle, HMODULE baseAddr, const wchar_t* toolhelpFallback) {
    if (procHandle) {
        // 1. Путь прямо из объекта секции ядра (честный UTF-16, защита от подмены PEB->Ldr)
        for (size_t cap = MAX_PATH * 4; cap <= 32768; cap *= 2) {
            std::wstring buf(cap, L'\0');
            DWORD mappedLen = GetMappedFileNameW(procHandle, baseAddr, &buf[0], static_cast<DWORD>(buf.size()));
            if (mappedLen == 0) {
                break;
            }
            if (mappedLen < buf.size() - 1) {
                std::wstring ntPath(buf.data(), mappedLen);
                std::wstring dosPath = ConvertNtDevicePathToDosPath(ntPath);
                if (!dosPath.empty() && dosPath.rfind(L"\\Device\\", 0) != 0) {
                    return CanonicalizePath(dosPath);
                }
                break;
            }
        }

        // 2. Запасной вариант: честный UTF-16 путь из PEB->Ldr через GetModuleFileNameExW
        for (size_t cap = MAX_PATH * 4; cap <= 32768; cap *= 2) {
            std::wstring buf(cap, L'\0');
            DWORD exLen = GetModuleFileNameExW(procHandle, baseAddr, &buf[0], static_cast<DWORD>(buf.size()));
            if (exLen == 0) {
                break;
            }
            if (exLen < buf.size() - 1) {
                return CanonicalizePath(std::wstring(buf.data(), exLen));
            }
        }
    }
    return toolhelpFallback ? CanonicalizePath(toolhelpFallback) : L"";
}

std::wstring QueryProcessImagePath(DWORD pid) {
    UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) {
        return {};
    }
    for (size_t cap = MAX_PATH * 4; cap <= 32768; cap *= 2) {
        std::wstring buffer(cap, L'\0');
        DWORD size = static_cast<DWORD>(buffer.size());
        if (QueryFullProcessImageNameW(process.Get(), 0, &buffer[0], &size)) {
            return CanonicalizePath(std::wstring(buffer.data(), size));
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            break;
        }
    }
    return {};
}

bool CheckIsWow64(DWORD pid) {
    UniqueHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!process) {
        return false;
    }
    BOOL isWow64 = FALSE;
    IsWow64Process(process.Get(), &isWow64);
    return isWow64 != FALSE;
}

std::wstring InferGameRootFromExe(const std::wstring& exePath) {
    if (exePath.empty()) {
        return {};
    }
    fs::path p(exePath);
    fs::path dir = p.parent_path();

    // Поднимаемся вверх на пару уровней (gmod.exe может лежать в корне или в bin\win64)
    for (int i = 0; i < 4 && !dir.empty(); ++i) {
        std::wstring candidate = NormalizePath(dir.wstring());
        if (DirectoryExists(candidate + L"\\garrysmod") &&
            FileExists(candidate + L"\\garrysmod\\gameinfo.txt")) {
            return candidate;
        }
        if (dir == dir.parent_path()) {
            break;
        }
        dir = dir.parent_path();
    }
    return {};
}

std::wstring GetWindowsDirNormalized() {
    UINT needed = GetWindowsDirectoryW(nullptr, 0);
    if (needed > 0 && needed < 32768) {
        std::wstring buf(static_cast<size_t>(needed) + 1, L'\0');
        UINT len = GetWindowsDirectoryW(&buf[0], static_cast<UINT>(buf.size()));
        if (len > 0 && len < buf.size()) {
            return NormalizePath(std::wstring(buf.data(), len));
        }
    }
    return L"C:\\Windows";
}

LocationCategory ClassifyPath(
    const std::wstring& path,
    const std::wstring& gameRoot,
    const std::wstring& steamPath,
    const std::wstring& windowsDir
) {
    if (!gameRoot.empty()) {
        std::wstring luaBin = gameRoot + L"\\garrysmod\\lua\\bin\\";
        if (StartsWithInsensitive(path, luaBin)) {
            return LocationCategory::GameLuaBin;
        }
        if (StartsWithInsensitive(path, gameRoot + L"\\")) {
            return LocationCategory::GameDir;
        }
    }

    if (!windowsDir.empty() && StartsWithInsensitive(path, windowsDir + L"\\")) {
        std::wstring relWin = L"\\" + ToLower(path.substr(windowsDir.size() + 1));

        // Записываемые пользователем/сервисами подпапки внутри Windows считаются небезопасными
        static const wchar_t* const kWritableWinPrefixes[] = {
            L"\\temp\\",
            L"\\tasks\\",
            L"\\tracing\\",
            L"\\registration\\",
            L"\\spool\\drivers\\color\\",
            L"\\system32\\tasks\\",
            L"\\syswow64\\tasks\\",
            L"\\system32\\tracing\\",
            L"\\syswow64\\tracing\\",
            L"\\system32\\spool\\drivers\\color\\",
            L"\\syswow64\\spool\\drivers\\color\\",
            L"\\system32\\com\\dmp\\",
            L"\\debug\\"
        };
        for (const wchar_t* writable : kWritableWinPrefixes) {
            if (StartsWithInsensitive(relWin, writable)) {
                return LocationCategory::UserWritable;
            }
        }

        static const wchar_t* const kProtectedWinPrefixes[] = {
            L"\\system32\\",
            L"\\syswow64\\",
            L"\\winsxs\\",
            L"\\sysnative\\",
            L"\\systemapps\\",
            L"\\microsoft.net\\",
            L"\\assembly\\",
            L"\\fonts\\"
        };
        for (const wchar_t* protectedDir : kProtectedWinPrefixes) {
            if (StartsWithInsensitive(relWin, protectedDir)) {
                return LocationCategory::SystemDir;
            }
        }
    }

    if (!steamPath.empty() && StartsWithInsensitive(path, steamPath + L"\\")) {
        std::wstring relSteam = L"\\" + ToLower(path.substr(steamPath.size() + 1));
        static const wchar_t* const kWritableSteamPrefixes[] = {
            L"\\steamapps\\workshop\\",
            L"\\steamapps\\downloading\\",
            L"\\steamapps\\temp\\",
            L"\\steamapps\\shadercache\\",
            L"\\userdata\\",
            L"\\logs\\",
            L"\\dumps\\",
            L"\\temp\\",
            L"\\package\\"
        };
        for (const wchar_t* writable : kWritableSteamPrefixes) {
            if (StartsWithInsensitive(relSteam, writable)) {
                return LocationCategory::UserWritable;
            }
        }
        return LocationCategory::SteamDir;
    }

    static const std::vector<std::wstring> kSuspiciousMarkers = {
        L"\\temp\\",
        L"\\downloads\\",
        L"\\desktop\\",
        L"\\documents\\",
        L"\\onedrive\\",
        L"\\appdata\\",
        L"\\programdata\\",
        L"\\users\\public\\",
        L"\\$recycle.bin\\"
    };
    for (const auto& marker : kSuspiciousMarkers) {
        if (ContainsInsensitive(path, marker)) {
            return LocationCategory::UserWritable;
        }
    }

    return LocationCategory::External;
}

bool IsExecutableProtect(DWORD protect) {
    if ((protect & PAGE_GUARD) != 0 || (protect & PAGE_NOACCESS) != 0) {
        return false;
    }
    DWORD base = protect & 0xFF;
    return base == PAGE_EXECUTE ||
           base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE ||
           base == PAGE_EXECUTE_WRITECOPY;
}

void ApplyPathOnlyWhitelistPolicy(
    RiskLevel& risk,
    std::string& reason,
    bool byPathOnly,
    BaselineMatch baselineMatch,
    const SignatureInfo& sig,
    const std::string& branch
) {
    if (byPathOnly && baselineMatch == BaselineMatch::Mismatch) {
        risk = RiskLevel::Warn;
        reason = "Белый список только по пути НЕ перекрывает несовпадение SHA-256 с эталоном ветки [" +
                 branch + "] (возможна подмена файла)";
        return;
    }
    if (byPathOnly && sig.status == SignatureStatus::Untrusted) {
        risk = RiskLevel::Warn;
        reason = "Белый список только по пути НЕ перекрывает недоверенную или повреждённую подпись";
        return;
    }
    if (byPathOnly && sig.status == SignatureStatus::ReadError) {
        risk = RiskLevel::Warn;
        reason = "Белый список только по пути НЕ перекрывает ошибку чтения файла";
        return;
    }
    risk = RiskLevel::Ok;
    reason = byPathOnly ? "В белом списке (только по пути)" : "В белом списке";
}

void EvaluateModuleRisk(
    ModuleFinding& m,
    bool whitelistedByPathOnly,
    const std::wstring& gameRoot,
    const BranchBaseline& baseline,
    const GmodBranchInfo& branchInfo
) {
    if (m.whitelisted) {
        ApplyPathOnlyWhitelistPolicy(
            m.risk, m.reason, whitelistedByPathOnly, m.baselineMatch, m.signature, branchInfo.branch
        );
        return;
    }

    if (m.category == LocationCategory::GameLuaBin) {
        m.risk = RiskLevel::High;
        m.reason = "Сторонний бинарный Lua-модуль в garrysmod\\lua\\bin";
        return;
    }

    // Сверка с эталонной базой ветки для файлов внутри папки игры (приоритетнее подписи)
    if (m.category == LocationCategory::GameDir && baseline.loaded) {
        if (m.baselineMatch == BaselineMatch::Mismatch) {
            m.risk = RiskLevel::High;
            m.reason = "ХЭШ НЕ СОВПАДАЕТ с эталоном ветки [" + branchInfo.branch + "] (подмена файла или обновление игры)";
            return;
        }
        if (m.baselineMatch == BaselineMatch::Match) {
            m.risk = RiskLevel::Ok;
            m.reason = "Подтверждён эталонным SHA-256 ветки [" + branchInfo.branch + "]";
            return;
        }
    }

    if (m.signature.status == SignatureStatus::ReadError) {
        m.risk = RiskLevel::High;
        m.reason = "Не удалось открыть файл на диске (возможно, удалён после инжекта)";
        return;
    }

    if (m.signature.status == SignatureStatus::Untrusted) {
        m.risk = RiskLevel::High;
        m.reason = "Повреждённая или недоверенная цифровая подпись";
        return;
    }

    switch (m.category) {
        case LocationCategory::SystemDir:
            if (m.signature.IsValid()) {
                if (IsSignerMatchingPublisher(m.signature.signerName, L"microsoft")) {
                    m.risk = RiskLevel::Ok;
                    m.reason = "Системная DLL Windows (Microsoft)";
                } else if (m.signature.status == SignatureStatus::ValidCatalog &&
                           m.signature.signerName == L"Windows Catalog") {
                    m.risk = RiskLevel::Info;
                    m.reason = "Подписана через каталог Windows (издатель не извлечён)";
                } else if (ContainsInsensitive(m.path, L"\\driverstore\\") &&
                           IsKnownDriverVendorSigner(m.signature.signerName)) {
                    m.risk = RiskLevel::Info;
                    m.reason = "Подписанная DLL драйвера в DriverStore (не Microsoft)";
                } else if (IsKnownDriverVendorSigner(m.signature.signerName)) {
                    m.risk = RiskLevel::Info;
                    m.reason = "Подписанная DLL драйвера/оборудования в папке Windows (не Microsoft)";
                } else {
                    m.risk = RiskLevel::Warn;
                    m.reason = "Неожиданный издатель подписанной DLL в папке Windows (не Microsoft)";
                }
            } else {
                m.risk = RiskLevel::High;
                m.reason = "DLL без подписи в системной папке Windows";
            }
            return;

        case LocationCategory::SteamDir:
            if (m.signature.IsValid()) {
                m.risk = RiskLevel::Ok;
                m.reason = "Подписанный модуль Steam";
            } else {
                m.risk = RiskLevel::Warn;
                m.reason = "Модуль без подписи в папке Steam";
            }
            return;

        case LocationCategory::GameDir: {
            if (m.signature.IsValid()) {
                if (baseline.loaded && m.baselineMatch == BaselineMatch::NotInBaseline) {
                    m.risk = RiskLevel::Warn;
                    m.reason = "Подписанный модуль в папке игры, но отсутствует в базе ветки [" + branchInfo.branch + "]";
                } else {
                    m.risk = RiskLevel::Ok;
                    m.reason = "Подписанный модуль в папке игры";
                }
                return;
            }
            std::wstring relLower = ToLower(MakeRelativePath(gameRoot, m.path));
            if (IsKnownVanillaUnsignedGmodDll(relLower, branchInfo.branch)) {
                if (baseline.loaded) {
                    m.risk = RiskLevel::Warn;
                    m.reason = "Штатное имя, но файл отсутствует в базе ветки [" + branchInfo.branch + "]";
                } else {
                    m.risk = RiskLevel::Info;
                    m.reason = "Известная штатная DLL GMod без подписи (для сверки SHA-256 используйте --gen-baseline)";
                }
            } else if (baseline.loaded) {
                m.risk = RiskLevel::High;
                m.reason = "Неизвестная DLL без подписи, отсутствует в базе ветки [" + branchInfo.branch + "]";
            } else {
                m.risk = RiskLevel::Warn;
                m.reason = "DLL без подписи в папке игры (может быть подменой)";
            }
            return;
        }

        case LocationCategory::UserWritable:
            if (m.signature.IsValid()) {
                m.risk = RiskLevel::Warn;
                m.reason = "Подписанная DLL из пользовательской/временной папки";
            } else {
                m.risk = RiskLevel::High;
                m.reason = "DLL без подписи из временной/пользовательской папки (типично для инжекта)";
            }
            return;

        case LocationCategory::External:
        default:
            if (m.signature.IsValid()) {
                m.risk = RiskLevel::Info;
                m.reason = "Сторонняя подписанная DLL (часто оверлей/драйвер/антивирус)";
            } else {
                m.risk = RiskLevel::High;
                m.reason = "Сторонняя DLL без цифровой подписи вне папки игры";
            }
            return;
    }
}

bool HasPeHeaderInBuffer(const unsigned char* buf, size_t size, bool& outIs64Bit) {
    if (size < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    if (dos->e_lfanew <= 0) {
        return false;
    }
    const size_t lfanew = static_cast<size_t>(dos->e_lfanew);
    constexpr size_t kNtMinSize = sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (size < kNtMinSize || lfanew > size - kNtMinSize) {
        return false;
    }
    DWORD ntSig = *reinterpret_cast<const DWORD*>(buf + lfanew);
    if (ntSig != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto* fileHeader = reinterpret_cast<const IMAGE_FILE_HEADER*>(buf + lfanew + sizeof(DWORD));
    outIs64Bit = (fileHeader->Machine == IMAGE_FILE_MACHINE_AMD64);
    return fileHeader->Machine == IMAGE_FILE_MACHINE_AMD64 || fileHeader->Machine == IMAGE_FILE_MACHINE_I386;
}

std::string FormatLastError(DWORD err) {
    std::ostringstream oss;
    oss << "код ошибки Windows " << err;

    LPWSTR msgBuf = nullptr;
    DWORD msgLen = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        err,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPWSTR>(&msgBuf),
        0,
        nullptr
    );
    auto freeBuf = MakeScopeExit([&]() {
        if (msgBuf) {
            LocalFree(msgBuf);
        }
    });

    if (msgLen > 0 && msgBuf) {
        std::wstring msg(msgBuf, msgLen);
        while (!msg.empty() && (msg.back() == L'\r' || msg.back() == L'\n' || msg.back() == L' ')) {
            msg.pop_back();
        }
        if (!msg.empty()) {
            oss << " (" << SanitizeSingleLine(WideToUtf8(msg)) << ")";
        }
    }

    if (err == ERROR_ACCESS_DENIED) {
        oss << " — попробуйте запустить от имени администратора";
    }
    return oss.str();
}

} // namespace

bool IsKnownVanillaUnsignedGmodDll(const std::wstring& relPathLower, const std::string& branch) {
    // Известные штатные библиотеки Garry's Mod без встроенной подписи Authenticode.
    // ВНИМАНИЕ: совпадение имени НЕ считается доказательством подлинности (уровень INFO, не OK) —
    // для точной защиты от подмены используется SHA-256 эталонной базы ветки!
    static const std::unordered_set<std::wstring> kCommonRelPaths = {
        // bin\ (32-bit / общие)
        L"bin\\chrome_elf.dll",
        L"bin\\gameanalytics.dll",
        L"bin\\icudt42.dll",
        L"bin\\libcef.dll",
        L"bin\\libegl.dll",
        L"bin\\libglesv2.dll",
        L"bin\\libsasl.dll",
        L"bin\\msvcr71.dll",
        L"bin\\sdl2.dll",
        L"bin\\vphysics.dll",
        L"bin\\widevinecdmadapter.dll",
        // bin\win64\ (общие)
        L"bin\\win64\\chrome_elf.dll",
        L"bin\\win64\\gameanalytics.dll",
        L"bin\\win64\\hlmvplusplus.dll",
        L"bin\\win64\\libcef.dll",
        L"bin\\win64\\libegl.dll",
        L"bin\\win64\\libglesv2.dll",
        L"bin\\win64\\sdl2.dll",
        L"bin\\win64\\vphysics.dll",
        // Файлы внутри garrysmod\bin
        L"garrysmod\\bin\\holly.dll",
        L"garrysmod\\bin\\holly_ogg.dll",
        L"garrysmod\\bin\\holly_webm.dll"
    };

    if (kCommonRelPaths.find(relPathLower) != kCommonRelPaths.end()) {
        return true;
    }

    const std::string b = ToLowerAscii(branch);

    // Legacy Awesomium (public / prerelease)
    if (b.empty() || b == "public" || b == "prerelease") {
        static const std::unordered_set<std::wstring> kAwesomiumPaths = {
            L"bin\\awesomium.dll",
            L"bin\\icudt.dll",
            L"bin\\avcodec-53.dll",
            L"bin\\avformat-53.dll",
            L"bin\\avutil-51.dll"
        };
        if (kAwesomiumPaths.find(relPathLower) != kAwesomiumPaths.end()) {
            return true;
        }
    }

    // holly* в bin\win64\ (x86-64)
    if (b.empty() || b == "x86-64") {
        static const std::unordered_set<std::wstring> kWin64HollyPaths = {
            L"bin\\win64\\holly.dll",
            L"bin\\win64\\holly_ogg.dll",
            L"bin\\win64\\holly_webm.dll"
        };
        if (kWin64HollyPaths.find(relPathLower) != kWin64HollyPaths.end()) {
            return true;
        }
    }

    // holly* в garrysmod\bin\win64\ (dev)
    if (b.empty() || b == "dev") {
        static const std::unordered_set<std::wstring> kDevGmWin64HollyPaths = {
            L"garrysmod\\bin\\win64\\holly.dll",
            L"garrysmod\\bin\\win64\\holly_ogg.dll",
            L"garrysmod\\bin\\win64\\holly_webm.dll"
        };
        if (kDevGmWin64HollyPaths.find(relPathLower) != kDevGmWin64HollyPaths.end()) {
            return true;
        }
    }

    return false;
}

std::vector<ProcessInfo> FindGmodProcesses(uint32_t explicitPid) {
    std::vector<ProcessInfo> results;

    if (explicitPid != 0) {
        ProcessInfo info;
        info.pid = explicitPid;
        info.exePath = QueryProcessImagePath(explicitPid);
        if (!info.exePath.empty()) {
            info.exeName = fs::path(info.exePath).filename().wstring();
            info.gameRoot = InferGameRootFromExe(info.exePath);
        } else {
            info.exeName = L"(PID " + std::to_wstring(explicitPid) + L")";
        }
        info.isWow64 = CheckIsWow64(explicitPid);
        results.push_back(info);
        return results;
    }

    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) {
        return results;
    }

    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap.Get(), &entry)) {
        do {
            std::wstring nameLower = ToLower(entry.szExeFile);
            bool isGmodName = (nameLower == L"gmod.exe");
            bool isHl2Name = (nameLower == L"hl2.exe");
            if (!isGmodName && !isHl2Name) {
                continue;
            }

            std::wstring exePath = QueryProcessImagePath(entry.th32ProcessID);
            if (isHl2Name) {
                // Отличаем старый Garry's Mod (hl2.exe) от HL2 / CS:S по пути
                if (exePath.empty() ||
                    (!ContainsInsensitive(exePath, L"garrysmod") &&
                     !ContainsInsensitive(exePath, L"garry's mod"))) {
                    continue;
                }
            }

            ProcessInfo info;
            info.pid = entry.th32ProcessID;
            info.exeName = entry.szExeFile;
            info.exePath = exePath;
            info.gameRoot = InferGameRootFromExe(exePath);
            info.isWow64 = CheckIsWow64(entry.th32ProcessID);
            results.push_back(info);
        } while (Process32NextW(snap.Get(), &entry));
    }

    return results;
}

std::vector<ModuleFinding> ScanProcessModules(
    const ProcessInfo& proc,
    const std::wstring& steamPath,
    const Whitelist& whitelist,
    const BranchBaseline& baseline,
    const GmodBranchInfo& branchInfo,
    std::string& outError
) {
    std::vector<ModuleFinding> findings;
    outError.clear();

    UniqueHandle snap;
    DWORD lastErr = 0;

    // Рекомендация Microsoft: повторять вызов при ERROR_BAD_LENGTH
    for (int attempt = 0; attempt < 5; ++attempt) {
        snap.Reset(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, proc.pid));
        if (snap) {
            break;
        }
        lastErr = GetLastError();
        if (lastErr != ERROR_BAD_LENGTH) {
            break;
        }
        Sleep(50);
    }

    if (!snap) {
        outError = "Не удалось получить список модулей: " + FormatLastError(lastErr);
        return findings;
    }

    std::wstring windowsDir = GetWindowsDirNormalized();
    std::wstring primaryExeLower = proc.exePath.empty() ? L"" : ToLower(CanonicalizePath(proc.exePath));

    // Открываем процесс для получения честных UTF-16 путей (в обход ANSI-ограничения Toolhelp32)
    UniqueHandle procHandle(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, proc.pid));
    if (!procHandle) {
        procHandle.Reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, proc.pid));
    }

    std::unordered_set<std::wstring> seenModules;
    bool firstModule = true;
    bool skippedPrimaryExe = false;

    MODULEENTRY32W mod = {};
    mod.dwSize = sizeof(mod);
    if (Module32FirstW(snap.Get(), &mod)) {
        do {
            ModuleFinding item;
            item.baseAddress = reinterpret_cast<uintptr_t>(mod.modBaseAddr);
            item.size = mod.modBaseSize;
            item.path = ResolveTrueModulePath(procHandle.Get(), reinterpret_cast<HMODULE>(mod.modBaseAddr), mod.szExePath);
            item.name = fs::path(item.path).filename().wstring();
            if (item.name.empty()) {
                item.name = mod.szModule;
            }

            std::wstring pathLower = ToLower(item.path);
            std::wstring ext = ToLower(fs::path(item.path).extension().wstring());

            // Пропускаем только основной исполняемый файл процесса (а не любой загруженный .exe)
            bool isPrimaryExe = false;
            if (!skippedPrimaryExe) {
                if (!primaryExeLower.empty() && pathLower == primaryExeLower) {
                    isPrimaryExe = true;
                } else if (firstModule && ext == L".exe") {
                    isPrimaryExe = true;
                }
            }
            firstModule = false;
            if (isPrimaryExe) {
                skippedPrimaryExe = true;
                continue;
            }

            std::wostringstream keyStream;
            keyStream << std::hex << item.baseAddress << L'|' << pathLower;
            if (!seenModules.insert(keyStream.str()).second) {
                continue;
            }

            item.category = ClassifyPath(item.path, proc.gameRoot, steamPath, windowsDir);
            item.signature = VerifyFileSignature(item.path);

            // Считаем SHA-256 для всех файлов вне Windows System (и неподписанных системных)
            bool needHash = (item.category != LocationCategory::SystemDir) || !item.signature.IsValid();
            if (needHash) {
                item.sha256 = ComputeFileSha256(item.path);
            }

            if (item.category == LocationCategory::GameDir && baseline.loaded) {
                std::wstring relPath = MakeRelativePath(proc.gameRoot, item.path);
                item.baselineMatch = baseline.Check(relPath, item.sha256);
            }

            bool whitelistedByPathOnly = false;
            item.whitelisted = whitelist.IsWhitelisted(item.path, item.sha256, &whitelistedByPathOnly);
            EvaluateModuleRisk(item, whitelistedByPathOnly, proc.gameRoot, baseline, branchInfo);

            // Детект чужих языковых runtime внутри процесса GMod (C#/.NET, Python, JVM, Mono, Node, AHK, Ruby, Perl, внешний Lua)
            if (!(item.whitelisted && item.risk == RiskLevel::Ok)) {
                std::string foreignRt = DetectForeignLanguageRuntime(ToLower(item.name));
                if (!foreignRt.empty()) {
                    bool isUnsignedOrExternal = (!item.signature.IsValid() || item.category != LocationCategory::SystemDir);
                    if (isUnsignedOrExternal && item.risk != RiskLevel::High) {
                        item.risk = (ext == L".pyd" || !item.signature.IsValid()) ? RiskLevel::High : RiskLevel::Warn;
                    } else if (item.risk == RiskLevel::Ok || item.risk == RiskLevel::Info) {
                        item.risk = RiskLevel::Warn;
                    }
                    item.reason = "Сторонний runtime [" + foreignRt + "] внутри " +
                                  SanitizeSingleLine(WideToUtf8(proc.exeName.empty() ? L"процесса" : proc.exeName)) +
                                  " (возможен чит не на Lua) | " + item.reason;
                }
            }

            // Для подписанных DLL в GameDir, не подтверждённых эталоном, всё равно проверяем чит-индикаторы
            bool skipCheatIndicators = (item.risk == RiskLevel::Ok) &&
                !(item.category == LocationCategory::GameDir &&
                  item.baselineMatch != BaselineMatch::Match &&
                  !item.whitelisted);
            AnnotateWithCheatIndicators(item.risk, item.reason, item.path, skipCheatIndicators);

            // Для неподписанных сторонних DLL проверяем PE-метаданные (OriginalFilename / PDB) и признаки языка/чит-API
            if (item.risk != RiskLevel::Ok && !item.signature.IsValid() && item.category != LocationCategory::SystemDir) {
                AnnotateWithPeAndRuntime(item.risk, item.reason, item.path);
            }

            findings.push_back(std::move(item));
        } while (Module32NextW(snap.Get(), &mod));
    }

    std::sort(findings.begin(), findings.end(), [](const ModuleFinding& a, const ModuleFinding& b) {
        if (a.risk != b.risk) {
            return static_cast<int>(a.risk) > static_cast<int>(b.risk);
        }
        return ToLower(a.path) < ToLower(b.path);
    });

    return findings;
}

std::vector<DiskFinding> ScanGameDirectories(
    const std::wstring& gameRoot,
    const Whitelist& whitelist,
    const BranchBaseline& baseline,
    const GmodBranchInfo& branchInfo,
    std::vector<std::string>* outWarnings
) {
    std::vector<DiskFinding> findings;
    if (gameRoot.empty() || !DirectoryExists(gameRoot)) {
        return findings;
    }

    struct TargetDir {
        std::wstring relPath;
        bool isLuaBin;
    };

    // Подпапки win64 указываем раньше родительских, чтобы у файлов сохранялся точный relativeGroup
    const std::vector<TargetDir> targets = {
        { L"garrysmod\\lua\\bin", true },
        { L"bin\\win64", false },
        { L"bin", false },
        { L"garrysmod\\bin\\win64", false },
        { L"garrysmod\\bin", false }
    };

    std::unordered_set<std::wstring> seenFiles;

    for (const auto& t : targets) {
        fs::path fullDir = fs::path(gameRoot) / t.relPath;
        std::error_code ec;
        if (!fs::exists(fullDir, ec)) {
            if (ec) {
                PushWarning(outWarnings, "Ошибка доступа к " + WideToUtf8(fullDir.wstring()) + ": " + ec.message());
            }
            continue;
        }
        if (IsReparsePointEntry(fullDir, ec)) {
            PushWarning(outWarnings, "Обнаружена ссылка/reparse point на папку (пропущено): " + WideToUtf8(fullDir.wstring()));
            continue;
        }
        if (!fs::is_directory(fullDir, ec)) {
            continue;
        }

        fs::recursive_directory_iterator it(fullDir, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            PushWarning(outWarnings, "Не удалось открыть каталог " + WideToUtf8(fullDir.wstring()) + ": " + ec.message());
            continue;
        }
        fs::recursive_directory_iterator end;

        while (it != end) {
            if (it.depth() >= kMaxBinScanDepth) {
                it.disable_recursion_pending();
            }

            const fs::path entryPath = it->path();
            std::error_code entryEc;
            if (IsReparsePointEntry(entryPath, entryEc)) {
                PushWarning(outWarnings, "Обнаружена ссылка/reparse point (пропущено): " + WideToUtf8(entryPath.wstring()));
                it.disable_recursion_pending();
                entryEc.clear();
                it.increment(ec);
                if (ec) {
                    PushWarning(outWarnings, "Ошибка обхода " + WideToUtf8(t.relPath) + ": " + ec.message());
                    ec.clear();
                }
                continue;
            }

            bool isFile = it->is_regular_file(entryEc);
            if (entryEc) {
                PushWarning(outWarnings, "Ошибка чтения записи " + WideToUtf8(entryPath.wstring()) + ": " + entryEc.message());
                entryEc.clear();
            }

            if (isFile) {
                std::wstring fullPath = CanonicalizePath(entryPath.wstring());
                std::wstring key = ToLower(fullPath);
                std::wstring ext = ToLower(entryPath.extension().wstring());
                bool knownExt = HasBinaryExtension(ext);
                bool disguisedPe = false;

                if (!knownExt && t.isLuaBin) {
                    disguisedPe = FileStartsWithPeMagic(fullPath);
                }

                if ((knownExt || disguisedPe) && seenFiles.insert(key).second) {
                    DiskFinding df;
                    df.path = fullPath;
                    df.relPath = MakeRelativePath(gameRoot, fullPath);
                    df.relativeGroup = t.relPath;
                    df.signature = VerifyFileSignature(fullPath);
                    df.sha256 = ComputeFileSha256(fullPath);

                    bool byPathOnly = false;
                    df.whitelisted = whitelist.IsWhitelisted(fullPath, df.sha256, &byPathOnly);

                    if (!t.isLuaBin && baseline.loaded) {
                        df.baselineMatch = baseline.Check(df.relPath, df.sha256);
                    }

                    if (df.whitelisted) {
                        ApplyPathOnlyWhitelistPolicy(
                            df.risk, df.reason, byPathOnly, df.baselineMatch, df.signature, branchInfo.branch
                        );
                    } else if (t.isLuaBin) {
                        df.risk = RiskLevel::High;
                        df.reason = disguisedPe
                            ? "PE-бинарник с нестандартным расширением в garrysmod\\lua\\bin"
                            : "Бинарный модуль в garrysmod\\lua\\bin (не входит в чистую игру)";
                    } else if (baseline.loaded && df.baselineMatch == BaselineMatch::Mismatch) {
                        df.risk = RiskLevel::High;
                        df.reason = "ХЭШ НЕ СОВПАДАЕТ с эталоном ветки [" + branchInfo.branch + "] (подмена файла или обновление игры)";
                    } else if (baseline.loaded && df.baselineMatch == BaselineMatch::Match) {
                        df.risk = RiskLevel::Ok;
                        df.reason = "Подтверждён эталонным SHA-256 ветки [" + branchInfo.branch + "]";
                    } else if (df.signature.status == SignatureStatus::ReadError) {
                        df.risk = RiskLevel::High;
                        df.reason = "Не удалось открыть файл для проверки";
                    } else if (df.signature.status == SignatureStatus::Untrusted) {
                        df.risk = RiskLevel::High;
                        df.reason = "Недоверенная цифровая подпись в папке bin";
                    } else if (df.signature.IsValid()) {
                        if (baseline.loaded && df.baselineMatch == BaselineMatch::NotInBaseline) {
                            df.risk = RiskLevel::Warn;
                            df.reason = "Подписанный файл в папке bin, но отсутствует в эталонной базе ветки [" + branchInfo.branch + "]";
                        } else {
                            df.risk = RiskLevel::Ok;
                            df.reason = "Подписанный файл в папке bin";
                        }
                    } else {
                        std::wstring relLower = ToLower(df.relPath);
                        if (IsKnownVanillaUnsignedGmodDll(relLower, branchInfo.branch)) {
                            if (baseline.loaded) {
                                df.risk = RiskLevel::Warn;
                                df.reason = "Штатное имя, но файл отсутствует в эталонной базе ветки [" + branchInfo.branch + "]";
                            } else {
                                df.risk = RiskLevel::Info;
                                df.reason = "Известная штатная DLL GMod без подписи (для сверки SHA-256: --gen-baseline)";
                            }
                        } else if (baseline.loaded) {
                            df.risk = RiskLevel::High;
                            df.reason = "Неизвестный файл без подписи, отсутствует в эталонной базе ветки [" + branchInfo.branch + "]";
                        } else {
                            df.risk = RiskLevel::Warn;
                            df.reason = "Неизвестный файл без подписи в папке bin (проверить на подмену/инжект)";
                        }
                    }

                    bool skipCheatIndicators = (df.risk == RiskLevel::Ok) &&
                        !(!t.isLuaBin && df.baselineMatch != BaselineMatch::Match && !df.whitelisted);
                    AnnotateWithCheatIndicators(df.risk, df.reason, df.path, skipCheatIndicators);

                    // Проверка PE-метаданных и признаков не-Lua / чит-API для неподписанных или недоверенных файлов
                    if (df.risk != RiskLevel::Ok && !df.signature.IsValid()) {
                        AnnotateWithPeAndRuntime(df.risk, df.reason, df.path);
                    }

                    // Проверка альтернативных потоков данных NTFS (ADS)
                    AnnotateAlternateDataStreams(df.path, df.risk, df.reason);

                    findings.push_back(std::move(df));
                }
            }

            it.increment(ec);
            if (ec) {
                PushWarning(outWarnings, "Ошибка обхода " + WideToUtf8(t.relPath) + ": " + ec.message());
                ec.clear();
            }
        }
    }

    std::sort(findings.begin(), findings.end(), [](const DiskFinding& a, const DiskFinding& b) {
        if (a.risk != b.risk) {
            return static_cast<int>(a.risk) > static_cast<int>(b.risk);
        }
        return ToLower(a.path) < ToLower(b.path);
    });

    return findings;
}

std::vector<BaselineEntry> CollectBaselineEntries(
    const std::wstring& gameRoot,
    size_t& outLuaBinCount,
    std::vector<std::string>* outWarnings,
    size_t* outFailedCount
) {
    std::vector<BaselineEntry> entries;
    outLuaBinCount = 0;
    if (outFailedCount) {
        *outFailedCount = 0;
    }

    if (gameRoot.empty() || !DirectoryExists(gameRoot)) {
        return entries;
    }

    // Считаем файлы в garrysmod\lua\bin, но НИКОГДА не включаем их в эталон
    fs::path luaBinDir = fs::path(gameRoot) / L"garrysmod\\lua\\bin";
    std::error_code ec;
    if (fs::exists(luaBinDir, ec) && !IsReparsePointEntry(luaBinDir, ec) && fs::is_directory(luaBinDir, ec)) {
        fs::recursive_directory_iterator it(luaBinDir, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            PushWarning(outWarnings, "Не удалось открыть garrysmod\\lua\\bin: " + ec.message());
            ec.clear();
        } else {
            fs::recursive_directory_iterator end;
            while (it != end) {
                if (it.depth() >= kMaxBinScanDepth) {
                    it.disable_recursion_pending();
                }
                std::error_code entryEc;
                if (IsReparsePointEntry(it->path(), entryEc)) {
                    PushWarning(outWarnings, "Reparse point в garrysmod\\lua\\bin пропущен: " + WideToUtf8(it->path().wstring()));
                    it.disable_recursion_pending();
                } else if (it->is_regular_file(entryEc)) {
                    std::wstring ext = ToLower(it->path().extension().wstring());
                    if (HasBinaryExtension(ext)) {
                        ++outLuaBinCount;
                    }
                }
                it.increment(ec);
                if (ec) {
                    PushWarning(outWarnings, "Ошибка обхода garrysmod\\lua\\bin: " + ec.message());
                    ec.clear();
                }
            }
        }
    }

    const std::vector<std::wstring> dirs = {
        L"bin\\win64",
        L"bin",
        L"garrysmod\\bin\\win64",
        L"garrysmod\\bin"
    };
    std::unordered_set<std::wstring> seenFiles;

    for (const auto& relDir : dirs) {
        fs::path fullDir = fs::path(gameRoot) / relDir;
        ec.clear();
        if (!fs::exists(fullDir, ec)) {
            if (ec) {
                PushWarning(outWarnings, "Ошибка доступа к " + WideToUtf8(fullDir.wstring()) + ": " + ec.message());
            }
            continue;
        }
        if (IsReparsePointEntry(fullDir, ec)) {
            PushWarning(outWarnings, "Reparse point пропущен при сборе эталона: " + WideToUtf8(fullDir.wstring()));
            continue;
        }
        if (!fs::is_directory(fullDir, ec)) {
            continue;
        }

        fs::recursive_directory_iterator it(fullDir, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            PushWarning(outWarnings, "Не удалось открыть " + WideToUtf8(fullDir.wstring()) + ": " + ec.message());
            continue;
        }
        fs::recursive_directory_iterator end;

        while (it != end) {
            if (it.depth() >= kMaxBinScanDepth) {
                it.disable_recursion_pending();
            }

            const fs::path entryPath = it->path();
            std::error_code entryEc;
            if (IsReparsePointEntry(entryPath, entryEc)) {
                PushWarning(outWarnings, "Reparse point пропущен при сборе эталона: " + WideToUtf8(entryPath.wstring()));
                it.disable_recursion_pending();
            } else if (it->is_regular_file(entryEc)) {
                std::wstring ext = ToLower(entryPath.extension().wstring());
                if (HasBinaryExtension(ext)) {
                    std::wstring fullPath = CanonicalizePath(entryPath.wstring());
                    if (seenFiles.insert(ToLower(fullPath)).second) {
                        std::string hashErr;
                        std::string hash = ComputeFileSha256(fullPath, &hashErr);
                        if (!hash.empty()) {
                            entries.push_back({ hash, MakeRelativePath(gameRoot, fullPath) });
                        } else {
                            if (outFailedCount) {
                                ++(*outFailedCount);
                            }
                            PushWarning(outWarnings,
                                "Не удалось вычислить SHA-256 для " + WideToUtf8(fullPath) +
                                (hashErr.empty() ? "" : (": " + hashErr)));
                        }
                    }
                }
            } else if (entryEc) {
                PushWarning(outWarnings, "Ошибка чтения записи " + WideToUtf8(entryPath.wstring()) + ": " + entryEc.message());
            }

            it.increment(ec);
            if (ec) {
                PushWarning(outWarnings, "Ошибка обхода " + WideToUtf8(relDir) + ": " + ec.message());
                ec.clear();
            }
        }
    }

    std::sort(entries.begin(), entries.end(), [](const BaselineEntry& a, const BaselineEntry& b) {
        return ToLower(a.relPath) < ToLower(b.relPath);
    });

    return entries;
}

MemoryScanResult ScanPrivateExecutableMemory(uint32_t pid) {
    MemoryScanResult res;

    UniqueHandle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!process) {
        res.error = "Не удалось открыть процесс для сканирования памяти: " + FormatLastError(GetLastError());
        return res;
    }

    res.performed = true;

    SYSTEM_INFO sysInfo = {};
    GetNativeSystemInfo(&sysInfo);

    uintptr_t addr = reinterpret_cast<uintptr_t>(sysInfo.lpMinimumApplicationAddress);
    const uintptr_t maxAddr = reinterpret_cast<uintptr_t>(sysInfo.lpMaximumApplicationAddress);

    std::vector<unsigned char> headerBuf(0x1000);
    size_t regionsVisited = 0;

    while (addr < maxAddr) {
        if (regionsVisited >= kMaxMemoryRegions || res.peHeaders.size() >= kMaxPeFindings) {
            res.truncated = true;
            res.warnings.push_back("Сканирование исполняемой памяти остановлено по лимиту безопасности");
            break;
        }
        ++regionsVisited;

        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQueryEx(process.Get(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) {
            DWORD err = GetLastError();
            if (err != ERROR_INVALID_PARAMETER) {
                std::ostringstream oss;
                oss << "VirtualQueryEx завершился с ошибкой по адресу 0x" << std::hex << addr
                    << std::dec << ": " << FormatLastError(err);
                res.warnings.push_back(oss.str());
            }
            break;
        }

        const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const size_t regionSize = mbi.RegionSize;

        if (mbi.State == MEM_COMMIT &&
            (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) &&
            IsExecutableProtect(mbi.Protect)) {
            ++res.totalPrivateExecRegions;

            size_t toRead = std::min<size_t>(regionSize, headerBuf.size());
            SIZE_T bytesRead = 0;
            if (toRead >= sizeof(IMAGE_DOS_HEADER) &&
                ReadProcessMemory(process.Get(), mbi.BaseAddress, headerBuf.data(), toRead, &bytesRead) &&
                bytesRead >= sizeof(IMAGE_DOS_HEADER)) {
                bool is64Bit = false;
                if (HasPeHeaderInBuffer(headerBuf.data(), bytesRead, is64Bit)) {
                    MemoryPeFinding pe;
                    pe.baseAddress = base;
                    pe.regionSize = regionSize;
                    pe.protect = mbi.Protect;
                    pe.is64BitPe = is64Bit;
                    res.peHeaders.push_back(pe);
                }
            }
        }

        if (regionSize == 0 || base > std::numeric_limits<uintptr_t>::max() - regionSize) {
            break;
        }
        uintptr_t nextAddr = base + regionSize;
        if (nextAddr <= addr) {
            break;
        }
        addr = nextAddr;
    }

    return res;
}

std::string RiskLevelToString(RiskLevel level) {
    switch (level) {
        case RiskLevel::Ok:   return "OK";
        case RiskLevel::Info: return "INFO";
        case RiskLevel::Warn: return "WARN";
        case RiskLevel::High: return "HIGH";
        default:              return "?";
    }
}

std::string LocationCategoryToString(LocationCategory cat) {
    switch (cat) {
        case LocationCategory::GameDir:      return "Папка игры";
        case LocationCategory::GameLuaBin:   return "garrysmod\\lua\\bin";
        case LocationCategory::SteamDir:     return "Папка Steam";
        case LocationCategory::SystemDir:    return "Windows System";
        case LocationCategory::UserWritable: return "Пользовательская/Temp";
        case LocationCategory::External:     return "Внешняя папка";
        default:                             return "Неизвестно";
    }
}

} // namespace gmc
