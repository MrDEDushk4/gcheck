#include "scanner.hpp"
#include "cheats_db.hpp"

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>

#include <algorithm>
#include <filesystem>
#include <sstream>
#include <unordered_set>

namespace gmc {

namespace {

namespace fs = std::filesystem;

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
        wchar_t buf[MAX_PATH * 4] = {};

        // 1. Путь прямо из объекта секции ядра (честный UTF-16, защита от подмены PEB->Ldr)
        DWORD mappedLen = GetMappedFileNameW(procHandle, baseAddr, buf, static_cast<DWORD>(std::size(buf)));
        if (mappedLen > 0) {
            std::wstring ntPath(buf, mappedLen);
            std::wstring dosPath = ConvertNtDevicePathToDosPath(ntPath);
            if (!dosPath.empty() && dosPath.rfind(L"\\Device\\", 0) != 0) {
                return NormalizePath(dosPath);
            }
        }

        // 2. Запасной вариант: честный UTF-16 путь из PEB->Ldr через GetModuleFileNameExW
        DWORD exLen = GetModuleFileNameExW(procHandle, baseAddr, buf, static_cast<DWORD>(std::size(buf)));
        if (exLen > 0) {
            return NormalizePath(std::wstring(buf, exLen));
        }
    }
    return toolhelpFallback ? NormalizePath(toolhelpFallback) : L"";
}

std::wstring QueryProcessImagePath(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return {};
    }
    wchar_t buffer[MAX_PATH * 4] = {};
    DWORD size = static_cast<DWORD>(std::size(buffer));
    std::wstring path;
    if (QueryFullProcessImageNameW(process, 0, buffer, &size)) {
        path = NormalizePath(buffer);
    }
    CloseHandle(process);
    return path;
}

bool CheckIsWow64(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) {
        return false;
    }
    BOOL isWow64 = FALSE;
    IsWow64Process(process, &isWow64);
    CloseHandle(process);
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
        if (DirectoryExists(candidate + L"\\garrysmod")) {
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
    wchar_t buf[MAX_PATH] = {};
    UINT len = GetWindowsDirectoryW(buf, MAX_PATH);
    if (len == 0) {
        return L"C:\\Windows";
    }
    return NormalizePath(buf);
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

    if (!windowsDir.empty()) {
        if (StartsWithInsensitive(path, windowsDir + L"\\")) {
            return LocationCategory::SystemDir;
        }
    }

    if (!steamPath.empty() && StartsWithInsensitive(path, steamPath + L"\\")) {
        return LocationCategory::SteamDir;
    }

    static const std::vector<std::wstring> kSuspiciousMarkers = {
        L"\\temp\\",
        L"\\downloads\\",
        L"\\desktop\\",
        L"\\appdata\\",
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
    if (protect & PAGE_GUARD || protect & PAGE_NOACCESS) {
        return false;
    }
    DWORD base = protect & 0xFF;
    return base == PAGE_EXECUTE ||
           base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE ||
           base == PAGE_EXECUTE_WRITECOPY;
}

void EvaluateModuleRisk(
    ModuleFinding& m,
    const std::wstring& gameRoot,
    const BranchBaseline& baseline,
    const GmodBranchInfo& branchInfo
) {
    if (m.whitelisted) {
        m.risk = RiskLevel::Ok;
        m.reason = "В белом списке";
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
                m.risk = RiskLevel::Ok;
                m.reason = "Системная DLL Windows";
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
                m.risk = RiskLevel::Ok;
                m.reason = "Подписанный модуль в папке игры";
                return;
            }
            std::wstring relLower = ToLower(MakeRelativePath(gameRoot, m.path));
            if (IsKnownVanillaUnsignedGmodDll(relLower)) {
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
    if (dos->e_lfanew <= 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > size) {
        return false;
    }
    DWORD ntSig = *reinterpret_cast<const DWORD*>(buf + dos->e_lfanew);
    if (ntSig != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto* fileHeader = reinterpret_cast<const IMAGE_FILE_HEADER*>(buf + dos->e_lfanew + sizeof(DWORD));
    outIs64Bit = (fileHeader->Machine == IMAGE_FILE_MACHINE_AMD64);
    return fileHeader->Machine == IMAGE_FILE_MACHINE_AMD64 || fileHeader->Machine == IMAGE_FILE_MACHINE_I386;
}

std::string FormatLastError(DWORD err) {
    std::ostringstream oss;
    oss << "код ошибки Windows " << err;
    if (err == ERROR_ACCESS_DENIED) {
        oss << " (отказано в доступе — попробуйте запустить от имени администратора)";
    }
    return oss.str();
}

} // namespace

bool IsKnownVanillaUnsignedGmodDll(const std::wstring& relPathLower) {
    // Известные штатные библиотеки Garry's Mod без встроенной подписи Authenticode
    // для всех веток (public, dev, prerelease, x86-64 / Chromium).
    // ВНИМАНИЕ: совпадение имени НЕ считается доказательством подлинности (уровень INFO, не OK) —
    // для точной защиты от подмены используется SHA-256 эталонной базы ветки!
    static const std::unordered_set<std::wstring> kKnownRelPaths = {
        // bin\ (32-bit / public / dev / prerelease / x86-64)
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
        // Legacy Awesomium (старые/публичные сборки)
        L"bin\\awesomium.dll",
        L"bin\\icudt.dll",
        L"bin\\avcodec-53.dll",
        L"bin\\avformat-53.dll",
        L"bin\\avutil-51.dll",
        // bin\win64\ (x86-64 / Chromium)
        L"bin\\win64\\chrome_elf.dll",
        L"bin\\win64\\gameanalytics.dll",
        L"bin\\win64\\hlmvplusplus.dll",
        L"bin\\win64\\holly.dll",
        L"bin\\win64\\holly_ogg.dll",
        L"bin\\win64\\holly_webm.dll",
        L"bin\\win64\\libcef.dll",
        L"bin\\win64\\libegl.dll",
        L"bin\\win64\\libglesv2.dll",
        L"bin\\win64\\sdl2.dll",
        L"bin\\win64\\vphysics.dll",
        // garrysmod\bin\ и garrysmod\bin\win64\ (public / prerelease / dev)
        L"garrysmod\\bin\\holly.dll",
        L"garrysmod\\bin\\holly_ogg.dll",
        L"garrysmod\\bin\\holly_webm.dll",
        L"garrysmod\\bin\\win64\\holly.dll",
        L"garrysmod\\bin\\win64\\holly_ogg.dll",
        L"garrysmod\\bin\\win64\\holly_webm.dll"
    };
    return kKnownRelPaths.find(relPathLower) != kKnownRelPaths.end();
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

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return results;
    }

    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap, &entry)) {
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
        } while (Process32NextW(snap, &entry));
    }

    CloseHandle(snap);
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

    HANDLE snap = INVALID_HANDLE_VALUE;
    DWORD lastErr = 0;

    // Рекомендация Microsoft: повторять вызов при ERROR_BAD_LENGTH
    for (int attempt = 0; attempt < 5; ++attempt) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, proc.pid);
        if (snap != INVALID_HANDLE_VALUE) {
            break;
        }
        lastErr = GetLastError();
        if (lastErr != ERROR_BAD_LENGTH) {
            break;
        }
        Sleep(50);
    }

    if (snap == INVALID_HANDLE_VALUE) {
        outError = "Не удалось получить список модулей: " + FormatLastError(lastErr);
        return findings;
    }

    std::wstring windowsDir = GetWindowsDirNormalized();

    // Открываем процесс для получения честных UTF-16 путей (в обход ANSI-ограничения Toolhelp32)
    HANDLE procHandle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, proc.pid);
    if (!procHandle) {
        procHandle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, proc.pid);
    }

    MODULEENTRY32W mod = {};
    mod.dwSize = sizeof(mod);
    if (Module32FirstW(snap, &mod)) {
        do {
            ModuleFinding item;
            item.baseAddress = reinterpret_cast<uintptr_t>(mod.modBaseAddr);
            item.size = mod.modBaseSize;
            item.path = ResolveTrueModulePath(procHandle, reinterpret_cast<HMODULE>(mod.modBaseAddr), mod.szExePath);
            item.name = fs::path(item.path).filename().wstring();
            if (item.name.empty()) {
                item.name = mod.szModule;
            }

            std::wstring ext = ToLower(fs::path(item.path).extension().wstring());
            if (ext == L".exe") {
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

            item.whitelisted = whitelist.IsWhitelisted(item.path, item.sha256);
            EvaluateModuleRisk(item, proc.gameRoot, baseline, branchInfo);

            // Детект чужих языковых runtime внутри процесса GMod (C#/.NET, Python, JVM, Mono, Node, AHK, Ruby, Perl, внешний Lua)
            if (!item.whitelisted) {
                std::string foreignRt = DetectForeignLanguageRuntime(ToLower(item.name));
                if (!foreignRt.empty()) {
                    bool isUnsignedOrExternal = (!item.signature.IsValid() || item.category != LocationCategory::SystemDir);
                    if (isUnsignedOrExternal && item.risk != RiskLevel::High) {
                        item.risk = (ext == L".pyd" || !item.signature.IsValid()) ? RiskLevel::High : RiskLevel::Warn;
                    } else if (item.risk == RiskLevel::Ok || item.risk == RiskLevel::Info) {
                        item.risk = RiskLevel::Warn;
                    }
                    item.reason = "Сторонний runtime [" + foreignRt + "] внутри gmod.exe (возможен чит не на Lua) | " + item.reason;
                }
            }

            AnnotateWithCheatIndicators(item.risk, item.reason, item.path, item.risk == RiskLevel::Ok);
            // Для неподписанных сторонних DLL проверяем также внутренние PE-метаданные (OriginalFilename / PDB) и признаки языка/чит-API
            if (item.risk != RiskLevel::Ok && !item.signature.IsValid() && item.category != LocationCategory::SystemDir) {
                PeMetadata peMeta = ReadPeMetadata(item.path);
                if (peMeta.isValidPe) {
                    std::wstring combined = peMeta.originalFilename + L" " + peMeta.internalName + L" " +
                                            peMeta.productName + L" " + peMeta.pdbPath;
                    CheatMatchResult mm = MatchCheatIndicators(combined);
                    if (mm.HasStrongCheat()) {
                        item.risk = RiskLevel::High;
                        item.reason += " | PE-метаданные: " + mm.FormatSummary();
                        if (!peMeta.originalFilename.empty()) {
                            item.reason += " (orig: " + WideToUtf8(peMeta.originalFilename) + ")";
                        }
                    } else if (!peMeta.pdbPath.empty() && MatchCheatIndicators(peMeta.pdbPath).HasStrongSignal()) {
                        item.reason += " | PDB: " + WideToUtf8(peMeta.pdbPath);
                    }
                }
                NonLuaArtifactInfo rt = InspectNonLuaArtifact(item.path, false);
                std::string tags = rt.FormatTags();
                if (!tags.empty()) item.reason += " | [" + tags + "]";
                if (rt.hasCheatApiCombo) {
                    item.risk = RiskLevel::High;
                    item.reason += " | Чит-признаки: " + rt.traitSummary;
                }
            }
            findings.push_back(std::move(item));
        } while (Module32NextW(snap, &mod));
    }

    if (procHandle) {
        CloseHandle(procHandle);
    }
    CloseHandle(snap);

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
    const GmodBranchInfo& branchInfo
) {
    std::vector<DiskFinding> findings;
    if (gameRoot.empty() || !DirectoryExists(gameRoot)) {
        return findings;
    }

    struct TargetDir {
        std::wstring relPath;
        bool isLuaBin;
        bool recursive;
    };

    const std::vector<TargetDir> targets = {
        { L"garrysmod\\lua\\bin", true, true },
        { L"bin", false, false },
        { L"bin\\win64", false, false },
        { L"garrysmod\\bin", false, false },
        { L"garrysmod\\bin\\win64", false, false }
    };

    for (const auto& t : targets) {
        fs::path fullDir = fs::path(gameRoot) / t.relPath;
        std::error_code ec;
        if (!fs::exists(fullDir, ec) || !fs::is_directory(fullDir, ec)) {
            continue;
        }

        auto processEntry = [&](const fs::directory_entry& entry) {
            if (!entry.is_regular_file(ec)) {
                return;
            }
            std::wstring ext = ToLower(entry.path().extension().wstring());
            if (ext != L".dll" && ext != L".asi" && ext != L".flt" && ext != L".pyd") {
                return;
            }

            std::wstring fullPath = NormalizePath(entry.path().wstring());
            DiskFinding df;
            df.path = fullPath;
            df.relPath = MakeRelativePath(gameRoot, fullPath);
            df.relativeGroup = t.relPath;
            df.signature = VerifyFileSignature(fullPath);
            df.sha256 = ComputeFileSha256(fullPath);
            df.whitelisted = whitelist.IsWhitelisted(fullPath, df.sha256);

            if (!t.isLuaBin && baseline.loaded) {
                df.baselineMatch = baseline.Check(df.relPath, df.sha256);
            }

            if (df.whitelisted) {
                df.risk = RiskLevel::Ok;
                df.reason = "В белом списке";
            } else if (t.isLuaBin) {
                df.risk = RiskLevel::High;
                df.reason = "Бинарный модуль в garrysmod\\lua\\bin (не входит в чистую игру)";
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
                df.risk = RiskLevel::Ok;
                df.reason = "Подписанный файл в папке bin";
            } else {
                std::wstring relLower = ToLower(df.relPath);
                if (IsKnownVanillaUnsignedGmodDll(relLower)) {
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

            AnnotateWithCheatIndicators(df.risk, df.reason, df.path, df.risk == RiskLevel::Ok);
            findings.push_back(std::move(df));
        };

        if (t.recursive) {
            for (const auto& entry : fs::recursive_directory_iterator(fullDir, fs::directory_options::skip_permission_denied, ec)) {
                processEntry(entry);
            }
        } else {
            for (const auto& entry : fs::directory_iterator(fullDir, fs::directory_options::skip_permission_denied, ec)) {
                processEntry(entry);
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
    size_t& outLuaBinCount
) {
    std::vector<BaselineEntry> entries;
    outLuaBinCount = 0;

    if (gameRoot.empty() || !DirectoryExists(gameRoot)) {
        return entries;
    }

    std::error_code ec;

    // Считаем файлы в garrysmod\lua\bin, но НИКОГДА не включаем их в эталон
    fs::path luaBinDir = fs::path(gameRoot) / L"garrysmod\\lua\\bin";
    if (fs::exists(luaBinDir, ec) && fs::is_directory(luaBinDir, ec)) {
        for (const auto& entry : fs::recursive_directory_iterator(luaBinDir, fs::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_regular_file(ec)) {
                continue;
            }
            std::wstring ext = ToLower(entry.path().extension().wstring());
            if (ext == L".dll" || ext == L".asi" || ext == L".flt") {
                ++outLuaBinCount;
            }
        }
    }

    const std::vector<std::wstring> dirs = {
        L"bin",
        L"bin\\win64",
        L"garrysmod\\bin",
        L"garrysmod\\bin\\win64"
    };
    for (const auto& relDir : dirs) {
        fs::path fullDir = fs::path(gameRoot) / relDir;
        if (!fs::exists(fullDir, ec) || !fs::is_directory(fullDir, ec)) {
            continue;
        }
        for (const auto& entry : fs::directory_iterator(fullDir, fs::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_regular_file(ec)) {
                continue;
            }
            std::wstring ext = ToLower(entry.path().extension().wstring());
            if (ext != L".dll" && ext != L".asi" && ext != L".flt") {
                continue;
            }
            std::wstring fullPath = NormalizePath(entry.path().wstring());
            std::string hash = ComputeFileSha256(fullPath);
            if (!hash.empty()) {
                entries.push_back({ hash, MakeRelativePath(gameRoot, fullPath) });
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

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process) {
        res.error = "Не удалось открыть процесс для сканирования памяти: " + FormatLastError(GetLastError());
        return res;
    }

    res.performed = true;

    SYSTEM_INFO sysInfo = {};
    GetNativeSystemInfo(&sysInfo);

    uintptr_t addr = reinterpret_cast<uintptr_t>(sysInfo.lpMinimumApplicationAddress);
    uintptr_t maxAddr = reinterpret_cast<uintptr_t>(sysInfo.lpMaximumApplicationAddress);

    std::vector<unsigned char> headerBuf(0x1000);

    while (addr < maxAddr) {
        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) {
            break;
        }

        uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        size_t regionSize = mbi.RegionSize;

        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && IsExecutableProtect(mbi.Protect)) {
            ++res.totalPrivateExecRegions;

            size_t toRead = std::min<size_t>(regionSize, headerBuf.size());
            SIZE_T bytesRead = 0;
            if (toRead >= sizeof(IMAGE_DOS_HEADER) &&
                ReadProcessMemory(process, mbi.BaseAddress, headerBuf.data(), toRead, &bytesRead) &&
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

        uintptr_t nextAddr = base + regionSize;
        if (nextAddr <= addr) {
            break;
        }
        addr = nextAddr;
    }

    CloseHandle(process);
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
