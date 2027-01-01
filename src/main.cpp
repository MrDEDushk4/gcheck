#include "scanner.hpp"
#include "cheats_db.hpp"
#include "forensics.hpp"
#include "forensics_extra.hpp"
#include "gmod_checks.hpp"
#include "memory_adv.hpp"
#include "repo_config.hpp"
#include "utils.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

struct Options {
    uint32_t pid = 0;
    std::wstring gamePath;
    std::wstring whitelistPath;
    std::wstring baselinePath;
    std::string branchOverride;
    std::string sessionCode;
    std::wstring outputPath;
    bool showAll = false;
    bool skipMemoryScan = false;
    bool skipMemoryAdv = false;
    bool skipProcScan = false;
    bool skipUserDirs = false;
    bool skipDrives = false;
    bool skipBrowser = false;
    bool skipForensics = false;
    bool skipTamper = false;
    bool skipUsn = false;
    bool skipGmodDeep = false;
    bool skipTimeline = false;
    bool skipSteamAccounts = false;
    bool genBaseline = false;
    bool showHelp = false;
};

gmc::Color ColorForRisk(gmc::RiskLevel level) {
    switch (level) {
        case gmc::RiskLevel::Ok:   return gmc::Color::Green;
        case gmc::RiskLevel::Info: return gmc::Color::Cyan;
        case gmc::RiskLevel::Warn: return gmc::Color::Yellow;
        case gmc::RiskLevel::High: return gmc::Color::Red;
        default:                   return gmc::Color::Default;
    }
}

std::string FormatHexAddr(uintptr_t addr) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << addr;
    return oss.str();
}

std::string FormatProtect(uint32_t protect) {
    switch (protect & 0xFF) {
        case PAGE_EXECUTE:           return "PAGE_EXECUTE";
        case PAGE_EXECUTE_READ:      return "PAGE_EXECUTE_READ";
        case PAGE_EXECUTE_READWRITE: return "PAGE_EXECUTE_READWRITE";
        case PAGE_EXECUTE_WRITECOPY: return "PAGE_EXECUTE_WRITECOPY";
        default: {
            std::ostringstream oss;
            oss << "0x" << std::hex << protect;
            return oss.str();
        }
    }
}

void EmitLine(std::ostringstream& report, gmc::Color color, const std::string& text) {
    gmc::PrintColored(color, text + "\n");
    report << text << "\n";
}

void PrintHelp() {
    std::string help =
        "gcheck — проверка Garry's Mod на сторонние DLL и читы\n"
        "Поддерживает все ветки Steam: public, dev, prerelease, x86-64 (Chromium)\n\n"
        "Использование:\n"
        "  gmod_dll_checker.exe [параметры]\n\n"
        "Параметры:\n"
        "  --gen-baseline      Сохранить эталонную базу SHA-256 для текущей ветки GMod\n"
        "                      в baselines\\<ветка>.txt (для публикации в GitHub-репозитории)\n"
        "  --branch <имя>      Задать ветку вручную (public, dev, prerelease, x86-64)\n"
        "  --pid <id>          Проверить конкретный процесс по PID\n"
        "  --path <папка>      Указать путь к папке Garry's Mod (для проверки диска)\n"
        "  --whitelist <файл>  Путь к белому списку (по умолчанию: whitelist.txt рядом с .exe)\n"
        "  --out <файл>        Сохранить текстовый отчёт в файл (UTF-8)\n"
        "  --code <строка>     Код сессии (nonce) для привязки контрольной суммы отчёта\n"
        "  --all               Показывать также все проверенные (OK) модули\n"
        "  --no-mem            Пропустить эвристическую проверку памяти процесса\n"
        "  --no-memory-adv     Пропустить потоки, unlinked DLL, хендлы, оверлеи, хуки и строки\n"
        "  --no-gmod-deep      Пропустить глубокую проверку GMod (прокси-DLL, data, cfg, lua, логи)\n"
        "  --no-procs          Пропустить поиск процессов-инжекторов и проверку Steam/Discord\n"
        "  --no-user-dirs      Пропустить проверку Загрузок / Рабочего стола / Temp\n"
        "  --no-drives         Пропустить полную проверку остальных дисков\n"
        "  --no-browser        Пропустить проверку истории и загрузок браузеров\n"
        "  --no-forensics      Пропустить BAM, Prefetch, PCA, PSReadLine, RunMRU, JumpLists, DNS и др.\n"
        "  --no-tamper         Пропустить анти-очистку (службы, EventLog, hosts, смена времени, USB)\n"
        "  --no-usn            Пропустить чтение NTFS USN Journal\n"
        "  --no-timeline       Пропустить сводку «Таймлайн (последние 30 минут)»\n"
        "  --no-steam-accounts Пропустить поиск твинков (loginusers.vdf)\n"
        "  --no-extra          Отключить все дополнительные проверки\n"
        "  --help, -h          Показать эту справку\n";
    gmc::PrintColored(gmc::Color::Cyan, help);
}

bool ParseArgs(int argc, wchar_t* argv[], Options& opts, std::string& error) {
    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h" || arg == L"/?") {
            opts.showHelp = true;
            return true;
        } else if (arg == L"--all") {
            opts.showAll = true;
        } else if (arg == L"--no-mem") {
            opts.skipMemoryScan = true;
        } else if (arg == L"--no-memory-adv") {
            opts.skipMemoryAdv = true;
        } else if (arg == L"--no-gmod-deep") {
            opts.skipGmodDeep = true;
        } else if (arg == L"--no-procs") {
            opts.skipProcScan = true;
        } else if (arg == L"--no-user-dirs") {
            opts.skipUserDirs = true;
        } else if (arg == L"--no-drives") {
            opts.skipDrives = true;
        } else if (arg == L"--no-browser") {
            opts.skipBrowser = true;
        } else if (arg == L"--no-forensics") {
            opts.skipForensics = true;
        } else if (arg == L"--no-tamper") {
            opts.skipTamper = true;
        } else if (arg == L"--no-usn") {
            opts.skipUsn = true;
        } else if (arg == L"--no-timeline") {
            opts.skipTimeline = true;
        } else if (arg == L"--no-steam-accounts") {
            opts.skipSteamAccounts = true;
        } else if (arg == L"--no-extra") {
            opts.skipMemoryAdv = true;
            opts.skipGmodDeep = true;
            opts.skipProcScan = true;
            opts.skipUserDirs = true;
            opts.skipDrives = true;
            opts.skipBrowser = true;
            opts.skipForensics = true;
            opts.skipTamper = true;
            opts.skipUsn = true;
            opts.skipTimeline = true;
            opts.skipSteamAccounts = true;
        } else if (arg == L"--gen-baseline") {
            opts.genBaseline = true;
        } else if (arg == L"--pid") {
            if (i + 1 >= argc) {
                error = "Для параметра --pid нужно указать число.";
                return false;
            }
            wchar_t* endPtr = nullptr;
            unsigned long val = std::wcstoul(argv[++i], &endPtr, 10);
            if (!endPtr || *endPtr != L'\0' || val == 0) {
                error = "Некорректное значение PID.";
                return false;
            }
            opts.pid = static_cast<uint32_t>(val);
        } else if (arg == L"--path") {
            if (i + 1 >= argc) {
                error = "Для параметра --path нужно указать папку.";
                return false;
            }
            opts.gamePath = gmc::NormalizePath(argv[++i]);
        } else if (arg == L"--whitelist") {
            if (i + 1 >= argc) {
                error = "Для параметра --whitelist нужно указать путь к файлу.";
                return false;
            }
            opts.whitelistPath = argv[++i];
        } else if (arg == L"--baseline") {
            if (i + 1 >= argc) {
                error = "Для параметра --baseline нужно указать путь к файлу.";
                return false;
            }
            opts.baselinePath = argv[++i];
        } else if (arg == L"--branch") {
            if (i + 1 >= argc) {
                error = "Для параметра --branch нужно указать имя ветки.";
                return false;
            }
            opts.branchOverride = gmc::ToLowerAscii(gmc::WideToUtf8(argv[++i]));
        } else if (arg == L"--code") {
            if (i + 1 >= argc) {
                error = "Для параметра --code нужно указать код сессии.";
                return false;
            }
            opts.sessionCode = gmc::WideToUtf8(argv[++i]);
        } else if (arg == L"--out") {
            if (i + 1 >= argc) {
                error = "Для параметра --out нужно указать путь к файлу.";
                return false;
            }
            opts.outputPath = argv[++i];
        } else {
            error = "Неизвестный параметр: " + gmc::WideToUtf8(arg);
            return false;
        }
    }
    return true;
}

bool IsLaunchedInOwnConsole() {
    DWORD pids[2] = {};
    DWORD count = GetConsoleProcessList(pids, 2);
    return count == 1;
}

std::wstring DefaultBaselineFilePath(const std::wstring& exeDir, const std::string& branch) {
    std::wstring safeBranch = gmc::Utf8ToWide(branch);
    for (wchar_t& ch : safeBranch) {
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' || ch == L'?' ||
            ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') {
            ch = L'_';
        }
    }
    return exeDir + L"\\baselines\\" + safeBranch + L".txt";
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    gmc::EnableConsoleColors();

    Options opts;
    std::string parseError;
    if (!ParseArgs(argc, argv, opts, parseError)) {
        gmc::PrintColored(gmc::Color::Red, "Ошибка: " + parseError + "\n");
        PrintHelp();
        return 1;
    }

    if (opts.showHelp) {
        PrintHelp();
        return 0;
    }

    if (!opts.genBaseline && !opts.baselinePath.empty()) {
        gmc::PrintColored(gmc::Color::Red,
            "Ошибка: подмена базы через --baseline отключена. Базы DLL загружаются только с GitHub "
            "(src\\repo_config.hpp) или из встроенных ресурсов .exe.\n");
        return 1;
    }

    std::wstring exeDir = gmc::GetExecutableDirectory();
    std::wstring steamPath = gmc::DetectSteamPath();

    // Режим генерации эталонной базы SHA-256 для текущей ветки GMod
    if (opts.genBaseline) {
        std::wstring targetRoot = opts.gamePath;
        if (targetRoot.empty()) {
            targetRoot = gmc::DetectGmodInstallPath(steamPath);
        }
        if (targetRoot.empty() || !gmc::DirectoryExists(targetRoot)) {
            gmc::PrintColored(gmc::Color::Red,
                "Не удалось найти папку Garry's Mod. Укажите её вручную: --path \"C:\\...\\GarrysMod\"\n");
            return 1;
        }

        gmc::GmodBranchInfo branchInfo = gmc::DetectGmodBranch(targetRoot);
        if (!opts.branchOverride.empty()) {
            branchInfo.branch = opts.branchOverride;
        }

        gmc::PrintColored(gmc::Color::Cyan, "========================================================\n");
        gmc::PrintColored(gmc::Color::Cyan, "  Генерация эталонной базы SHA-256\n");
        gmc::PrintColored(gmc::Color::Cyan, "========================================================\n");
        gmc::PrintColored(gmc::Color::Default, "Папка игры: " + gmc::WideToUtf8(targetRoot) + "\n");
        gmc::PrintColored(gmc::Color::Default, "Ветка: " + gmc::FormatBranchLabel(branchInfo) + "\n");

        size_t luaBinCount = 0;
        auto entries = gmc::CollectBaselineEntries(targetRoot, luaBinCount);
        if (entries.empty()) {
            gmc::PrintColored(gmc::Color::Red, "В папках bin / bin\\win64 / garrysmod\\bin не найдено DLL-файлов.\n");
            return 1;
        }

        std::wstring outFile = opts.baselinePath.empty()
            ? DefaultBaselineFilePath(exeDir, branchInfo.branch)
            : opts.baselinePath;

        std::string saveError;
        if (!gmc::SaveBranchBaseline(outFile, branchInfo, entries, saveError)) {
            gmc::PrintColored(gmc::Color::Red, "Ошибка: " + saveError + "\n");
            return 1;
        }

        gmc::PrintColored(gmc::Color::Green,
            "Сохранено файлов: " + std::to_string(entries.size()) + "\n" +
            "Файл базы: " + gmc::WideToUtf8(outFile) + "\n");
        if (luaBinCount > 0) {
            gmc::PrintColored(gmc::Color::Yellow,
                "Внимание: найдено файлов в garrysmod\\lua\\bin: " + std::to_string(luaBinCount) +
                " — они НЕ включены в эталонную базу!\n");
        }
        gmc::PrintColored(gmc::Color::Gray,
            "Совет: создавайте базу только сразу после проверки целостности файлов в Steam.\n");
        return 0;
    }

    std::ostringstream report;
    EmitLine(report, gmc::Color::Cyan, "========================================================");
    EmitLine(report, gmc::Color::Cyan, "  gcheck v" + std::string(gmc::kAppVersionAscii) + "  |  " + gmc::GetTimestamp());
    EmitLine(report, gmc::Color::Cyan, "========================================================");
    {
        auto upd = gmc::CheckForGithubUpdate();
        if (upd.checked && upd.updateAvailable) {
            EmitLine(report, gmc::Color::Yellow,
                     "[!] Вышла новая версия gcheck: v" + upd.remoteVersion +
                     " (ваша версия: v" + upd.localVersion + ") -> " + upd.releaseUrl);
        }
    }
    const bool isAdmin = gmc::IsProcessElevated();
    const uint64_t uptimeSec = gmc::GetSystemUptimeSeconds();
    const std::string selfSha256 = gmc::ComputeSelfExeSha256();
    EmitLine(report, (isAdmin && uptimeSec >= 900) ? gmc::Color::Gray : gmc::Color::Yellow,
             "Права администратора: " + std::string(isAdmin ? "ДА" : "НЕТ (BAM/Prefetch/USN могут быть недоступны)") +
             " | Аптайм системы: " + gmc::FormatSystemUptime() +
             (uptimeSec < 900 ? " [НЕДАВНЯЯ ПЕРЕЗАГРУЗКА!]" : ""));
    if (!selfSha256.empty()) {
        EmitLine(report, gmc::Color::Gray, "gcheck SHA-256: " + selfSha256);
    }
    if (!opts.sessionCode.empty()) {
        EmitLine(report, gmc::Color::Cyan, "Код сессии: " + opts.sessionCode);
    }

    // Загрузка белого списка (сначала по флагу, иначе рядом с .exe, иначе из текущей папки)
    std::wstring wlPath = opts.whitelistPath;
    if (wlPath.empty()) {
        std::wstring besideExe = exeDir + L"\\whitelist.txt";
        wlPath = gmc::FileExists(besideExe) ? besideExe : L"whitelist.txt";
    }
    bool wlLoaded = false;
    gmc::Whitelist whitelist = gmc::LoadWhitelist(wlPath, wlLoaded);
    if (wlLoaded) {
        std::ostringstream oss;
        oss << "Белый список: " << gmc::WideToUtf8(wlPath)
            << " (хэшей: " << whitelist.sha256Hashes.size()
            << ", путей: " << whitelist.paths.size() << ")";
        EmitLine(report, gmc::Color::Gray, oss.str());
    } else {
        EmitLine(report, gmc::Color::Gray, "Белый список не найден (опционально: whitelist.txt).");
    }

    if (!steamPath.empty()) {
        EmitLine(report, gmc::Color::Gray, "Steam: " + gmc::WideToUtf8(steamPath));
    }

    // Поиск процесса игры
    auto procs = gmc::FindGmodProcesses(opts.pid);
    std::wstring diskScanRoot = opts.gamePath;
    if (diskScanRoot.empty()) {
        for (const auto& proc : procs) {
            if (!proc.gameRoot.empty()) {
                diskScanRoot = proc.gameRoot;
                break;
            }
        }
    }
    if (diskScanRoot.empty()) {
        diskScanRoot = gmc::DetectGmodInstallPath(steamPath);
    }

    // Определение ветки Garry's Mod и загрузка эталонной базы SHA-256
    gmc::GmodBranchInfo branchInfo = gmc::DetectGmodBranch(diskScanRoot);
    if (!opts.branchOverride.empty()) {
        branchInfo.branch = opts.branchOverride;
        branchInfo.source = "--branch";
    }

    if (!diskScanRoot.empty() && gmc::DirectoryExists(diskScanRoot)) {
        EmitLine(report, gmc::Color::Default,
                 "Ветка GMod: " + gmc::FormatBranchLabel(branchInfo) +
                 " (источник: " + branchInfo.source + ")");
    }

    std::string baselineError;
    gmc::BranchBaseline baseline = gmc::LoadBestBranchBaseline(branchInfo.branch, baselineError);
    if (baseline.loaded) {
        std::ostringstream blMsg;
        blMsg << "Эталонная база: " << gmc::WideToUtf8(baseline.sourcePath)
              << " (файлов: " << baseline.relPathToHash.size();
        if (!baseline.buildId.empty()) {
            blMsg << ", buildid базы: " << baseline.buildId;
        }
        blMsg << ")";
        EmitLine(report, gmc::Color::Green, blMsg.str());

        if (!baseline.buildId.empty() && !branchInfo.buildId.empty() &&
            baseline.buildId != branchInfo.buildId) {
            EmitLine(report, gmc::Color::Yellow,
                     "Внимание: buildid установленной игры (" + branchInfo.buildId +
                     ") отличается от buildid базы (" + baseline.buildId +
                     "). Если игра обновлялась, обновите базу в GitHub-репозитории.");
        }
    } else {
        EmitLine(report, gmc::Color::Red,
                 "Эталонная база для ветки [" + branchInfo.branch + "] не загружена" +
                 (baselineError.empty() ? "." : (": " + baselineError)));
    }

    size_t totalHigh = 0;
    size_t totalWarn = 0;
    size_t totalInfo = 0;
    size_t totalOk = 0;

    struct TimelineEntry {
        std::string timestamp;
        gmc::RiskLevel risk = gmc::RiskLevel::Info;
        std::string source;
        std::string text;
    };
    std::vector<TimelineEntry> timeline;
    auto pushTimeline = [&](const std::string& ts, gmc::RiskLevel risk, const std::string& source, const std::string& text) {
        if (!opts.skipTimeline && !ts.empty() && gmc::IsLocalTimestampWithinMinutes(ts, 30)) {
            timeline.push_back({ ts, risk, source, text });
        }
    };

    if (procs.empty()) {
        EmitLine(report, gmc::Color::Yellow, "\nЗапущенный процесс Garry's Mod (gmod.exe / hl2.exe) не найден.");
    } else {
        for (const auto& proc : procs) {
            EmitLine(report, gmc::Color::Cyan, "\n--------------------------------------------------------");
            std::ostringstream header;
            header << "Процесс: " << gmc::WideToUtf8(proc.exeName)
                   << " (PID: " << proc.pid
                   << ", архитектура: " << (proc.isWow64 ? "x86 / 32-bit" : "x64 / 64-bit") << ")";
            EmitLine(report, gmc::Color::Default, header.str());
            if (!proc.exePath.empty()) {
                EmitLine(report, gmc::Color::Gray, "Путь: " + gmc::WideToUtf8(proc.exePath));
            }
            if (!proc.gameRoot.empty()) {
                EmitLine(report, gmc::Color::Gray, "Папка игры: " + gmc::WideToUtf8(proc.gameRoot));
            }

            // 1. Сканирование загруженных DLL
            EmitLine(report, gmc::Color::Cyan, "\n[1] Загруженные модули (DLL)");
            std::string modError;
            auto modules = gmc::ScanProcessModules(proc, steamPath, whitelist, baseline, branchInfo, modError);
            if (!modError.empty()) {
                EmitLine(report, gmc::Color::Red, "  Ошибка: " + modError);
            } else {
                size_t pHigh = 0, pWarn = 0, pInfo = 0, pOk = 0;
                for (const auto& m : modules) {
                    switch (m.risk) {
                        case gmc::RiskLevel::High: ++pHigh; break;
                        case gmc::RiskLevel::Warn: ++pWarn; break;
                        case gmc::RiskLevel::Info: ++pInfo; break;
                        case gmc::RiskLevel::Ok:   ++pOk;   break;
                    }
                }
                totalHigh += pHigh;
                totalWarn += pWarn;
                totalInfo += pInfo;
                totalOk += pOk;

                std::ostringstream stats;
                stats << "  Всего модулей: " << modules.size()
                      << " | HIGH: " << pHigh
                      << " | WARN: " << pWarn
                      << " | INFO: " << pInfo
                      << " | OK: " << pOk;
                EmitLine(report, gmc::Color::Default, stats.str());

                size_t shown = 0;
                for (const auto& m : modules) {
                    if (!opts.showAll && m.risk == gmc::RiskLevel::Ok) {
                        continue;
                    }
                    ++shown;
                    std::ostringstream line;
                    line << "  [" << gmc::RiskLevelToString(m.risk) << "] "
                         << gmc::WideToUtf8(m.name)
                         << " — " << m.reason;
                    EmitLine(report, ColorForRisk(m.risk), line.str());
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(m.path));
                    EmitLine(report, gmc::Color::Gray, "      Категория: " + gmc::LocationCategoryToString(m.category) +
                                                       " | Подпись: " + gmc::SignatureStatusToString(m.signature));
                    if (!m.sha256.empty()) {
                        EmitLine(report, gmc::Color::Gray, "      SHA-256: " + m.sha256);
                    }
                }

                if (shown == 0) {
                    EmitLine(report, gmc::Color::Green, "  Подозрительных или сторонних модулей не найдено.");
                }
            }

            // 2. Эвристический поиск manual-map PE-заголовков в приватной исполняемой памяти
            if (!opts.skipMemoryScan) {
                EmitLine(report, gmc::Color::Cyan, "\n[2] Проверка памяти на скрытые PE-образы (manual map)");
                auto memRes = gmc::ScanPrivateExecutableMemory(proc.pid);
                if (!memRes.performed) {
                    EmitLine(report, gmc::Color::Red, "  Ошибка: " + memRes.error);
                } else {
                    std::ostringstream memInfo;
                    memInfo << "  Приватных исполняемых регионов (JIT/V8/LuaJIT тоже их создаёт): "
                            << memRes.totalPrivateExecRegions;
                    EmitLine(report, gmc::Color::Gray, memInfo.str());

                    if (memRes.peHeaders.empty()) {
                        EmitLine(report, gmc::Color::Green, "  Скрытых PE-заголовков (MZ/PE) в приватной памяти не обнаружено.");
                    } else {
                        totalHigh += memRes.peHeaders.size();
                        for (const auto& pe : memRes.peHeaders) {
                            std::ostringstream peLine;
                            peLine << "  [HIGH] Обнаружен PE-заголовок в приватной памяти: "
                                   << FormatHexAddr(pe.baseAddress)
                                   << " (размер: " << pe.regionSize << " байт"
                                   << ", " << (pe.is64BitPe ? "PE64" : "PE32")
                                   << ", " << FormatProtect(pe.protect) << ")";
                            EmitLine(report, gmc::Color::Red, peLine.str());
                        }
                    }
                }
            }

            // 2b. Продвинутый анализ памяти, потоков, хендлов, оверлеев и хуков
            if (!opts.skipMemoryAdv) {
                EmitLine(report, gmc::Color::Cyan, "\n[2b] Потоки, unlinked DLL, внешние хендлы, оверлеи, inline-хуки и строки");
                auto adv = gmc::ScanAdvancedProcessMemory(proc.pid, GetCurrentProcessId());
                EmitLine(report, gmc::Color::Gray,
                         "  Потоков: " + std::to_string(adv.threadsChecked) +
                         " | Unlinked: " + std::to_string(adv.unlinkedChecked) +
                         " | Хендлов: " + std::to_string(adv.handlesChecked) +
                         " | Оверлеев: " + std::to_string(adv.overlaysChecked) +
                         " | Хуков: " + std::to_string(adv.hooksChecked) +
                         " | Регионов строк: " + std::to_string(adv.stringsRegionsScanned));
                for (const auto& w : adv.warnings) {
                    EmitLine(report, gmc::Color::Yellow, "  [!] " + w);
                }
                if (adv.findings.empty()) {
                    EmitLine(report, gmc::Color::Green, "  Аномалий потоков, хендлов, оверлеев и хуков не обнаружено.");
                } else {
                    for (const auto& f : adv.findings) {
                        gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                           (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                        if (r == gmc::RiskLevel::High) ++totalHigh;
                        else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                        else ++totalInfo;
                        std::ostringstream line;
                        line << "  [" << gmc::RiskLevelToString(r) << "] [" << gmc::WideToUtf8(f.sourceLabel) << "] "
                             << gmc::WideToUtf8(f.itemName) << " — " << f.reason;
                        EmitLine(report, ColorForRisk(r), line.str());
                        if (!f.path.empty()) {
                            EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(f.path));
                        }
                        if (f.address != 0) {
                            EmitLine(report, gmc::Color::Gray, "      Адрес: " + FormatHexAddr(f.address));
                        }
                    }
                }
            }
        }
    }

    // 3. Проверка папок Garry's Mod на диске
    EmitLine(report, gmc::Color::Cyan, "\n[3] Проверка папок игры на диске (garrysmod\\lua\\bin, bin, bin\\win64, garrysmod\\bin, garrysmod\\bin\\win64)");
    if (diskScanRoot.empty() || !gmc::DirectoryExists(diskScanRoot)) {
        EmitLine(report, gmc::Color::Yellow, "  Папка Garry's Mod не определена. Можно указать вручную: --path \"C:\\...\\GarrysMod\"");
    } else {
        EmitLine(report, gmc::Color::Gray, "  Проверяется: " + gmc::WideToUtf8(diskScanRoot));
        auto diskItems = gmc::ScanGameDirectories(diskScanRoot, whitelist, baseline, branchInfo);

        size_t dHigh = 0, dWarn = 0, dInfo = 0, dOk = 0;
        for (const auto& item : diskItems) {
            switch (item.risk) {
                case gmc::RiskLevel::High: ++dHigh; break;
                case gmc::RiskLevel::Warn: ++dWarn; break;
                case gmc::RiskLevel::Info: ++dInfo; break;
                case gmc::RiskLevel::Ok:   ++dOk;   break;
            }
        }
        totalHigh += dHigh;
        totalWarn += dWarn;
        totalInfo += dInfo;
        totalOk += dOk;

        std::ostringstream dStats;
        dStats << "  Найдено файлов: " << diskItems.size()
               << " | HIGH: " << dHigh
               << " | WARN: " << dWarn
               << " | INFO: " << dInfo
               << " | OK: " << dOk;
        EmitLine(report, gmc::Color::Default, dStats.str());

        size_t shown = 0;
        for (const auto& item : diskItems) {
            if (!opts.showAll && item.risk == gmc::RiskLevel::Ok) {
                continue;
            }
            ++shown;
            EmitLine(report, ColorForRisk(item.risk),
                     "  [" + gmc::RiskLevelToString(item.risk) + "] " + item.reason);
            EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(item.path));
            EmitLine(report, gmc::Color::Gray, "      Подпись: " + gmc::SignatureStatusToString(item.signature));
            if (!item.sha256.empty()) {
                EmitLine(report, gmc::Color::Gray, "      SHA-256: " + item.sha256);
            }
        }
        if (shown == 0) {
            EmitLine(report, gmc::Color::Green, "  Подозрительных файлов в проверенных папках не найдено.");
        }
    }

    // 3b. Глубокая проверка Garry's Mod
    if (!opts.skipGmodDeep && !diskScanRoot.empty() && gmc::DirectoryExists(diskScanRoot)) {
        EmitLine(report, gmc::Color::Cyan, "\n[3b] Глубокая проверка Garry's Mod (прокси-DLL, data, cfg, lua, логи, cmdline)");
        std::vector<uint32_t> gmodPids;
        for (const auto& p : procs) gmodPids.push_back(p.pid);
        auto deep = gmc::ScanGmodDeepArtifacts(diskScanRoot, gmodPids);
        for (const auto& cl : deep.cmdLines) {
            EmitLine(report, gmc::Color::Gray, "  CmdLine: " + cl);
        }
        if (deep.findings.empty()) {
            EmitLine(report, gmc::Color::Green, "  Подозрительных прокси-DLL, конфигов, скриптов и логов GMod не найдено.");
        } else {
            for (const auto& f : deep.findings) {
                gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                   (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                if (r == gmc::RiskLevel::High) ++totalHigh;
                else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                else ++totalInfo;
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] [" + gmc::WideToUtf8(f.sourceLabel) + "] " +
                         gmc::WideToUtf8(f.itemName) + " — " + f.reason);
                if (!f.path.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(f.path));
                }
                if (!f.sha256.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      SHA-256: " + f.sha256);
                }
            }
        }
    }

    // 4. Проверка запущенных процессов по встроенной базе читов + подмена Steam/Discord
    if (!opts.skipProcScan) {
        EmitLine(report, gmc::Color::Cyan, "\n[4] Запущенные процессы (база читов и проверка подлинности Steam/Discord)");
        std::vector<uint32_t> gmodPids;
        for (const auto& p : procs) gmodPids.push_back(p.pid);
        auto procHits = gmc::ScanRunningProcessesForCheats(GetCurrentProcessId(), gmodPids);
        auto sdHits = gmc::VerifySteamAndDiscordProcesses();
        if (procHits.empty() && sdHits.empty()) {
            EmitLine(report, gmc::Color::Green, "  Подозрительных процессов по встроенной базе не найдено.");
        } else {
            for (const auto& hit : procHits) {
                gmc::RiskLevel r = hit.isHigh ? gmc::RiskLevel::High : gmc::RiskLevel::Warn;
                if (r == gmc::RiskLevel::High) ++totalHigh; else ++totalWarn;
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] " + gmc::WideToUtf8(hit.exeName) +
                         " (PID: " + std::to_string(hit.pid) + ") — " + hit.reason);
                if (!hit.exePath.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(hit.exePath));
                    EmitLine(report, gmc::Color::Gray, "      Подпись: " + gmc::SignatureStatusToString(hit.signature));
                }
                if (!hit.sha256.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      SHA-256: " + hit.sha256);
                }
            }
            for (const auto& f : sdHits) {
                gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                   (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                if (r == gmc::RiskLevel::High) ++totalHigh;
                else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                else ++totalInfo;
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] [" + gmc::WideToUtf8(f.sourceLabel) + "] " +
                         gmc::WideToUtf8(f.itemName) + " — " + f.reason);
                if (!f.path.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(f.path));
                }
            }
        }
    }

    // 5. Проверка папок Загрузки / Рабочий стол / Temp
    if (!opts.skipUserDirs) {
        EmitLine(report, gmc::Color::Cyan, "\n[5] Папки пользователя (Загрузки, Рабочий стол, Temp)");
        auto userHits = gmc::ScanUserFoldersForCheats(exeDir);
        if (userHits.empty()) {
            EmitLine(report, gmc::Color::Green, "  Совпадений по базе читов в папках пользователя не найдено.");
        } else {
            for (const auto& hit : userHits) {
                gmc::RiskLevel r = gmc::RiskLevel::Info;
                if (hit.riskLevel >= 2) { r = gmc::RiskLevel::High; ++totalHigh; }
                else if (hit.riskLevel == 1) { r = gmc::RiskLevel::Warn; ++totalWarn; }
                else { ++totalInfo; }
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] " + gmc::WideToUtf8(hit.name) +
                         " (" + gmc::WideToUtf8(hit.folderLabel) + ") — " + hit.reason);
                EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(hit.path));
                if (!hit.isDirectory && !hit.sha256.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      SHA-256: " + hit.sha256);
                }
            }
        }
    }

    // 6. Проверка истории браузеров по доменам сайтов с читами
    if (!opts.skipBrowser) {
        EmitLine(report, gmc::Color::Cyan, "\n[6] История браузеров (только домены из встроенного списка)");
        auto br = gmc::ScanBrowserHistoryForCheatDomains();
        EmitLine(report, gmc::Color::Gray,
                 "  Проверено профилей: " + std::to_string(br.profilesScanned) +
                 " (SQLite: " + (br.usedSqlite ? "winsqlite3.dll" : "резервный поиск") + ")");
        for (const auto& w : br.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + w);
        }
        if (br.findings.empty() && br.downloads.empty()) {
            EmitLine(report, gmc::Color::Green, "  Посещений доменов и подозрительных загрузок из списка не найдено.");
        } else {
            for (const auto& hit : br.findings) {
                gmc::RiskLevel r = hit.isGeneralSite ? gmc::RiskLevel::Info : gmc::RiskLevel::Warn;
                if (r == gmc::RiskLevel::Warn) ++totalWarn; else ++totalInfo;
                std::ostringstream line;
                line << "  [" << gmc::RiskLevelToString(r) << "] "
                     << hit.matchedDomain
                     << " (" << gmc::WideToUtf8(hit.browserName) << " / " << gmc::WideToUtf8(hit.profileName)
                     << ", визитов: " << hit.visitCount;
                if (!hit.lastVisit.empty()) line << ", посл.: " << hit.lastVisit;
                line << ")";
                if (hit.isGeneralSite) line << " — общий игровой сайт";
                EmitLine(report, ColorForRisk(r), line.str());
                if (!hit.sampleUrl.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      URL: " + hit.sampleUrl);
                }
                pushTimeline(hit.lastVisit, r, "Браузер", hit.matchedDomain + " (" + gmc::WideToUtf8(hit.browserName) + ")");
            }
            for (const auto& dl : br.downloads) {
                gmc::RiskLevel r = (dl.riskLevel >= 2) ? gmc::RiskLevel::High :
                                   (dl.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                if (r == gmc::RiskLevel::High) ++totalHigh;
                else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                else ++totalInfo;
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] Загрузка: " + gmc::WideToUtf8(dl.fileName) +
                         " — " + dl.reason +
                         (dl.startTime.empty() ? "" : (" (" + dl.startTime + ")")));
                if (!dl.targetPath.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(dl.targetPath));
                }
                if (!dl.tabUrl.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      URL: " + dl.tabUrl);
                }
                pushTimeline(dl.startTime, r, "Загрузка", gmc::WideToUtf8(dl.fileName) + " — " + dl.reason);
            }
        }
    }

    // 7. Полная проверка всех локальных и съёмных дисков
    if (!opts.skipDrives) {
        EmitLine(report, gmc::Color::Cyan, "\n[7] Проверка всех дисков (база читов и маркеров)");
        auto drv = gmc::ScanAllDrivesForCheats(exeDir, diskScanRoot);
        std::ostringstream dInfo;
        dInfo << "  Проверенные диски: ";
        for (size_t i = 0; i < drv.drivesScanned.size(); ++i) {
            if (i > 0) dInfo << ", ";
            dInfo << gmc::WideToUtf8(drv.drivesScanned[i]);
        }
        dInfo << " | просмотрено объектов: " << drv.entriesVisited;
        EmitLine(report, gmc::Color::Gray, dInfo.str());
        for (const auto& w : drv.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + w);
        }
        if (drv.findings.empty()) {
            EmitLine(report, gmc::Color::Green, "  Совпадений по базе читов на дисках не найдено.");
        } else {
            for (const auto& hit : drv.findings) {
                gmc::RiskLevel r = gmc::RiskLevel::Info;
                if (hit.riskLevel >= 2) { r = gmc::RiskLevel::High; ++totalHigh; }
                else if (hit.riskLevel == 1) { r = gmc::RiskLevel::Warn; ++totalWarn; }
                else { ++totalInfo; }
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] " + gmc::WideToUtf8(hit.name) +
                         " (" + gmc::WideToUtf8(hit.folderLabel) + ") — " + hit.reason);
                EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(hit.path));
                if (!hit.isDirectory && !hit.sha256.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      SHA-256: " + hit.sha256);
                }
            }
        }
    }

    // Расширенная криминалистика (кэшируем, чтобы не читать USN/PCA дважды)
    gmc::ExtraForensicsResult extraFx;
    bool extraFxLoaded = false;
    auto ensureExtraFx = [&]() -> const gmc::ExtraForensicsResult& {
        if (!extraFxLoaded) {
            extraFx = gmc::ScanExtendedForensics(!opts.skipUsn);
            extraFxLoaded = true;
        }
        return extraFx;
    };

    // 8. Следы запуска и удаления
    if (!opts.skipForensics) {
        EmitLine(report, gmc::Color::Cyan, "\n[8] Следы запуска и удаления (BAM, Prefetch, PCA, PSReadLine, RunMRU, JumpLists, DNS, USN, Свежие, Amcache)");
        auto fx = gmc::ScanDeletedCheatArtifacts();
        const auto& ex = ensureExtraFx();
        EmitLine(report, gmc::Color::Gray,
                 "  BAM: " + std::to_string(fx.bamEntriesChecked) +
                 " | Prefetch: " + std::to_string(fx.prefetchCount) +
                 " | UserAssist: " + std::to_string(fx.userAssistChecked) +
                 " | MuiCache: " + std::to_string(fx.muiCacheChecked) +
                 " | Store: " + std::to_string(fx.compatStoreChecked) +
                 " | Recent: " + std::to_string(fx.recentChecked));
        EmitLine(report, gmc::Color::Gray,
                 "  PCA: " + std::to_string(ex.pcaEntriesChecked) +
                 " | PS: " + std::to_string(ex.psLinesChecked) +
                 " | RunMRU: " + std::to_string(ex.runMruChecked) +
                 " | JumpLists: " + std::to_string(ex.jumpListsChecked) +
                 " | DNS: " + std::to_string(ex.dnsEntriesChecked) +
                 " | USN: " + std::to_string(ex.usnRecordsChecked) +
                 " | Свежие: " + std::to_string(ex.freshFilesChecked));
        for (const auto& w : fx.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + w);
        }
        for (const auto& w : ex.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + w);
        }
        auto printForensicHit = [&](const gmc::ForensicFinding& hit) {
            gmc::RiskLevel r = (hit.riskLevel >= 2) ? gmc::RiskLevel::High :
                               (hit.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
            if (r == gmc::RiskLevel::High) ++totalHigh;
            else if (r == gmc::RiskLevel::Warn) ++totalWarn;
            else ++totalInfo;
            std::string src = gmc::WideToUtf8(hit.sourceLabel);
            std::string item = gmc::WideToUtf8(hit.itemName);
            std::string tsSuffix = (!hit.timestamp.empty() && hit.reason.find(hit.timestamp) == std::string::npos)
                ? (" (" + hit.timestamp + ")") : "";
            EmitLine(report, ColorForRisk(r),
                     "  [" + gmc::RiskLevelToString(r) + "] [" + src + "] " +
                     item + " — " + hit.reason + tsSuffix);
            if (!hit.path.empty()) {
                EmitLine(report, gmc::Color::Gray, "      Путь: " + gmc::WideToUtf8(hit.path));
            }
            pushTimeline(hit.timestamp, r, src, item + " — " + hit.reason);
        };
        if (fx.findings.empty() && ex.launchFindings.empty()) {
            EmitLine(report, gmc::Color::Green, "  Подозрительных следов запуска/удаления не найдено.");
        } else {
            for (const auto& hit : fx.findings) printForensicHit(hit);
            for (const auto& hit : ex.launchFindings) printForensicHit(hit);
        }
    }

    // 9. Анти-очистка и система
    if (!opts.skipTamper) {
        EmitLine(report, gmc::Color::Cyan, "\n[9] Анти-очистка и система (Службы, EventLog 104/1102, hosts, EventID 1, Корзина, USB, Defender, USN Reset)");
        auto tm = gmc::ScanSystemAntiTamper();
        const auto& ex = ensureExtraFx();
        EmitLine(report, gmc::Color::Gray,
                 "  Служб проверено: " + std::to_string(tm.servicesChecked) +
                 " | Очисток журналов: " + std::to_string(tm.eventClearsFound) +
                 " | USB записей: " + std::to_string(tm.usbDevicesFound) +
                 " | Исключений Defender: " + std::to_string(tm.defenderExclusionsFound));
        for (const auto& w : tm.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + w);
        }
        if (opts.skipForensics) {
            for (const auto& w : ex.warnings) {
                EmitLine(report, gmc::Color::Yellow, "  [!] " + w);
            }
        }
        auto printTamperHit = [&](const gmc::TamperFinding& hit) {
            gmc::RiskLevel r = (hit.riskLevel >= 2) ? gmc::RiskLevel::High :
                               (hit.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
            if (r == gmc::RiskLevel::High) ++totalHigh;
            else if (r == gmc::RiskLevel::Warn) ++totalWarn;
            else ++totalInfo;
            std::string src = gmc::WideToUtf8(hit.sourceLabel);
            std::string item = gmc::WideToUtf8(hit.itemName);
            std::string tsSuffix = (!hit.timestamp.empty() && hit.reason.find(hit.timestamp) == std::string::npos)
                ? (" (" + hit.timestamp + ")") : "";
            EmitLine(report, ColorForRisk(r),
                     "  [" + gmc::RiskLevelToString(r) + "] [" + src + "] " +
                     item + " — " + hit.reason + tsSuffix);
            if (!hit.path.empty()) {
                EmitLine(report, gmc::Color::Gray, "      " + gmc::WideToUtf8(hit.path));
            }
            pushTimeline(hit.timestamp, r, src, item + " — " + hit.reason);
        };
        if (tm.findings.empty() && ex.tamperFindings.empty()) {
            EmitLine(report, gmc::Color::Green, "  Признаков очистки/отключения служб не обнаружено.");
        } else {
            for (const auto& hit : tm.findings) printTamperHit(hit);
            for (const auto& hit : ex.tamperFindings) printTamperHit(hit);
        }
    }

    // 10. Аккаунты Steam (твинки)
    if (!opts.skipSteamAccounts) {
        EmitLine(report, gmc::Color::Cyan, "\n[10] Аккаунты Steam на этом ПК (config\\loginusers.vdf)");
        auto accs = gmc::ScanSteamAccounts(steamPath);
        if (accs.empty()) {
            EmitLine(report, gmc::Color::Gray, "  Записей в loginusers.vdf не найдено.");
        } else {
            EmitLine(report, gmc::Color::Default, "  Найдено аккаунтов: " + std::to_string(accs.size()));
            for (const auto& a : accs) {
                ++totalInfo;
                std::ostringstream line;
                line << "  [INFO] " << a.steamId64
                     << " | " << a.personaName
                     << " (login: " << a.accountName << ")";
                if (a.mostRecent) line << " [текущий]";
                if (!a.lastLogin.empty()) line << " | вход: " << a.lastLogin;
                EmitLine(report, gmc::Color::Cyan, line.str());
                pushTimeline(a.lastLogin, gmc::RiskLevel::Info, "Steam", a.steamId64 + " (" + a.personaName + ")");
            }
        }
    }

    // 11. Таймлайн (последние 30 минут)
    if (!opts.skipTimeline) {
        EmitLine(report, gmc::Color::Cyan, "\n[11] Таймлайн (последние 30 минут)");
        if (timeline.empty()) {
            EmitLine(report, gmc::Color::Green, "  Событий за последние 30 минут не зафиксировано.");
        } else {
            std::stable_sort(timeline.begin(), timeline.end(), [](const TimelineEntry& a, const TimelineEntry& b) {
                return a.timestamp > b.timestamp;
            });
            for (const auto& te : timeline) {
                EmitLine(report, ColorForRisk(te.risk),
                         "  " + te.timestamp + "  [" + gmc::RiskLevelToString(te.risk) + "] [" + te.source + "] " + te.text);
            }
        }
    }

    // Итог
    EmitLine(report, gmc::Color::Cyan, "\n========================================================");
    std::ostringstream summary;
    summary << "ИТОГО: HIGH=" << totalHigh
            << " | WARN=" << totalWarn
            << " | INFO=" << totalInfo
            << " | OK=" << totalOk;
    gmc::Color summaryColor = gmc::Color::Green;
    if (totalHigh > 0) summaryColor = gmc::Color::Red;
    else if (totalWarn > 0) summaryColor = gmc::Color::Yellow;
    else if (totalInfo > 0) summaryColor = gmc::Color::Cyan;
    EmitLine(report, summaryColor, summary.str());

    if (totalHigh > 0) {
        EmitLine(report, gmc::Color::Red, "Есть элементы высокого риска — проверьте пути, подписи и SHA-256 вручную.");
    } else if (totalWarn > 0) {
        EmitLine(report, gmc::Color::Yellow, "Критических находок нет, но есть файлы с предупреждением (WARN).");
    } else if (totalInfo > 0) {
        EmitLine(report, gmc::Color::Cyan, "Подозрительных DLL не найдено (есть информационные записи INFO).");
    } else {
        EmitLine(report, gmc::Color::Green, "Подозрительных DLL не обнаружено.");
    }

    const std::string bodyForHash = opts.sessionCode + "\n" + selfSha256 + "\n" + report.str();
    const std::string reportChecksum = gmc::ComputeBufferSha256(bodyForHash.data(), bodyForHash.size());
    if (!reportChecksum.empty()) {
        EmitLine(report, gmc::Color::Gray, "Контрольная сумма отчёта (SHA-256): " + reportChecksum);
    }

    if (!opts.outputPath.empty()) {
        std::ofstream out(opts.outputPath, std::ios::binary);
        if (out.is_open()) {
            const std::string content = report.str();
            const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
            out.write(reinterpret_cast<const char*>(bom), sizeof(bom));
            out.write(content.data(), static_cast<std::streamsize>(content.size()));
            gmc::PrintColored(gmc::Color::Gray, "Отчёт сохранён: " + gmc::WideToUtf8(opts.outputPath) + "\n");
        } else {
            gmc::PrintColored(gmc::Color::Red, "Не удалось сохранить отчёт: " + gmc::WideToUtf8(opts.outputPath) + "\n");
        }
    }

    if (IsLaunchedInOwnConsole()) {
        gmc::PrintColored(gmc::Color::Gray, "\nНажмите Enter для выхода...");
        std::string dummy;
        std::getline(std::cin, dummy);
    }

    return (totalHigh > 0) ? 2 : 0;
}
