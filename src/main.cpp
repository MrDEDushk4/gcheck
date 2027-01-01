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
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cwchar>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_set>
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
    bool offline = false;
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

std::string CleanField(const std::string& text) {
    return gmc::SanitizeSingleLine(text);
}

std::string CleanSensitiveField(const std::string& text) {
    return gmc::SanitizeSingleLine(gmc::RedactSensitiveText(text));
}

std::string CleanWide(const std::wstring& text) {
    return gmc::SanitizeSingleLine(gmc::WideToUtf8(text));
}

std::string MaskAccountName(const std::string& raw) {
    if (raw.empty()) {
        return {};
    }
    std::wstring ws = gmc::SanitizeSingleLineW(gmc::Utf8ToWide(raw));
    if (ws.empty()) {
        return "***";
    }
    if (ws.size() <= 2) {
        return "***";
    }
    if (ws.size() <= 4) {
        return gmc::WideToUtf8(ws.substr(0, 1)) + "***";
    }
    return gmc::WideToUtf8(ws.substr(0, 2)) + "***" + gmc::WideToUtf8(ws.substr(ws.size() - 1));
}

std::string FormatHexAddr(uintptr_t addr) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << addr;
    return oss.str();
}

std::string FormatProtect(uint32_t protect) {
    std::string out;
    switch (protect & 0xFFu) {
        case PAGE_NOACCESS:          out = "PAGE_NOACCESS"; break;
        case PAGE_READONLY:          out = "PAGE_READONLY"; break;
        case PAGE_READWRITE:         out = "PAGE_READWRITE"; break;
        case PAGE_WRITECOPY:         out = "PAGE_WRITECOPY"; break;
        case PAGE_EXECUTE:           out = "PAGE_EXECUTE"; break;
        case PAGE_EXECUTE_READ:      out = "PAGE_EXECUTE_READ"; break;
        case PAGE_EXECUTE_READWRITE: out = "PAGE_EXECUTE_READWRITE"; break;
        case PAGE_EXECUTE_WRITECOPY: out = "PAGE_EXECUTE_WRITECOPY"; break;
        default: {
            std::ostringstream oss;
            oss << "0x" << std::uppercase << std::hex << (protect & 0xFFu);
            out = oss.str();
            break;
        }
    }
    if ((protect & PAGE_GUARD) != 0) {
        out += "|PAGE_GUARD";
    }
    if ((protect & PAGE_NOCACHE) != 0) {
        out += "|PAGE_NOCACHE";
    }
    if ((protect & PAGE_WRITECOMBINE) != 0) {
        out += "|PAGE_WRITECOMBINE";
    }
    return out;
}

std::string JoinStrings(const std::vector<std::string>& items, const std::string& sep) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            out += sep;
        }
        out += items[i];
    }
    return out;
}

void AppendLengthPrefixed(std::string& dst, const std::string& key, const std::string& value) {
    dst += key;
    dst.push_back('=');
    dst += std::to_string(value.size());
    dst.push_back(':');
    dst += value;
    dst.push_back('\n');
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
        "  gcheck (gmod_dll_checker.exe) [параметры]\n\n"
        "Параметры:\n"
        "  --gen-baseline      Сохранить эталонную базу SHA-256 для текущей ветки GMod\n"
        "                      в baselines\\<ветка>.txt (для публикации в GitHub-репозитории)\n"
        "  --baseline <файл>   Путь к выходному файлу базы (только совместно с --gen-baseline)\n"
        "  --branch <имя>      Задать ветку вручную (public, dev, prerelease, x86-64)\n"
        "  --pid <id>          Проверить конкретный процесс по PID (только цифры, 1..4294967295)\n"
        "  --path <папка>      Указать путь к папке Garry's Mod (для проверки диска)\n"
        "  --whitelist <файл>  Явный путь к белому списку (по умолчанию: только whitelist.txt рядом с .exe)\n"
        "  --out <файл>        Сохранить текстовый отчёт в файл (UTF-8, безопасная запись без симлинков)\n"
        "  --code <строка>     Код сессии (nonce) для привязки контрольной суммы отчёта\n"
        "  --offline           Не обращаться к GitHub (пропускает проверку обновлений и загрузку базы)\n"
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
        "  --help, -h          Показать эту справку\n\n"
        "Коды выхода:\n"
        "  0  Полная проверка завершена, HIGH и WARN не обнаружены\n"
        "  1  Обнаружены элементы высокого риска (HIGH)\n"
        "  2  Обнаружены предупреждения (WARN), HIGH отсутствуют\n"
        "  3  Неполная проверка / ограничения (пропущенные разделы, --offline, нет прав/процесса/базы,\n"
        "     предупреждения сканирования, усечение или ошибки чтения/записи)\n\n"
        "Примечание: любые флаги --no-* и --offline помечают отчёт как\n"
        "«НЕПОЛНАЯ ПРОВЕРКА / ОГРАНИЧЕНИЯ» и фиксируются в контрольной сумме отчёта.\n";
    gmc::PrintColored(gmc::Color::Cyan, help);
}

bool ParseStrictPid(const wchar_t* raw, uint32_t& outPid) {
    outPid = 0;
    if (!raw || *raw == L'\0') {
        return false;
    }
    for (const wchar_t* p = raw; *p != L'\0'; ++p) {
        if (*p < L'0' || *p > L'9') {
            return false;
        }
    }
    errno = 0;
    wchar_t* endPtr = nullptr;
    unsigned long long val = std::wcstoull(raw, &endPtr, 10);
    if (errno == ERANGE || !endPtr || *endPtr != L'\0' || val == 0 || val > UINT32_MAX) {
        return false;
    }
    outPid = static_cast<uint32_t>(val);
    return true;
}

bool ParseArgs(int argc, wchar_t* argv[], Options& opts, std::string& error) {
    std::unordered_set<std::wstring> seenFlags;
    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--help" || arg == L"-h" || arg == L"/?") {
            opts.showHelp = true;
            return true;
        }

        if (!seenFlags.insert(arg).second) {
            error = "Повторный параметр: " + CleanWide(arg);
            return false;
        }

        if (arg == L"--all") {
            opts.showAll = true;
        } else if (arg == L"--offline") {
            opts.offline = true;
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
            if (!ParseStrictPid(argv[++i], opts.pid)) {
                error = "Некорректное значение PID (ожидаются только цифры в диапазоне 1..4294967295).";
                return false;
            }
        } else if (arg == L"--path") {
            if (i + 1 >= argc) {
                error = "Для параметра --path нужно указать папку.";
                return false;
            }
            opts.gamePath = gmc::NormalizePath(argv[++i]);
            if (opts.gamePath.empty()) {
                error = "Параметр --path не может быть пустым.";
                return false;
            }
        } else if (arg == L"--whitelist") {
            if (i + 1 >= argc) {
                error = "Для параметра --whitelist нужно указать путь к файлу.";
                return false;
            }
            opts.whitelistPath = argv[++i];
            if (opts.whitelistPath.empty()) {
                error = "Параметр --whitelist не может быть пустым.";
                return false;
            }
        } else if (arg == L"--baseline") {
            if (i + 1 >= argc) {
                error = "Для параметра --baseline нужно указать путь к файлу.";
                return false;
            }
            opts.baselinePath = argv[++i];
            if (opts.baselinePath.empty()) {
                error = "Параметр --baseline не может быть пустым.";
                return false;
            }
        } else if (arg == L"--branch") {
            if (i + 1 >= argc) {
                error = "Для параметра --branch нужно указать имя ветки.";
                return false;
            }
            opts.branchOverride = gmc::ToLowerAscii(gmc::WideToUtf8(argv[++i]));
            if (!gmc::IsValidGmodBranchAscii(opts.branchOverride)) {
                error = "Некорректное имя ветки для --branch (разрешены латиница, цифры, '-', '_', '.').";
                return false;
            }
        } else if (arg == L"--code") {
            if (i + 1 >= argc) {
                error = "Для параметра --code нужно указать код сессии.";
                return false;
            }
            opts.sessionCode = gmc::WideToUtf8(argv[++i]);
            if (opts.sessionCode.empty()) {
                error = "Параметр --code не может быть пустым.";
                return false;
            }
        } else if (arg == L"--out") {
            if (i + 1 >= argc) {
                error = "Для параметра --out нужно указать путь к файлу.";
                return false;
            }
            opts.outputPath = argv[++i];
            if (opts.outputPath.empty()) {
                error = "Параметр --out не может быть пустым.";
                return false;
            }
        } else {
            error = "Неизвестный параметр: " + CleanWide(arg);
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

bool IsReservedWindowsDeviceName(const std::string& nameAscii) {
    size_t dot = nameAscii.find('.');
    std::string stem = gmc::ToLowerAscii(dot == std::string::npos ? nameAscii : nameAscii.substr(0, dot));
    static const char* kReserved[] = {
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"
    };
    for (const char* r : kReserved) {
        if (stem == r) {
            return true;
        }
    }
    return false;
}

std::wstring DefaultBaselineFilePath(const std::wstring& exeDir, const std::string& branch) {
    if (exeDir.empty() || !gmc::IsValidGmodBranchAscii(branch) || IsReservedWindowsDeviceName(branch)) {
        return {};
    }
    std::wstring safeBranch;
    safeBranch.reserve(branch.size());
    for (char raw : branch) {
        safeBranch.push_back(static_cast<wchar_t>(static_cast<unsigned char>(raw)));
    }
    return exeDir + L"\\baselines\\" + safeBranch + L".txt";
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    gmc::HardenDllSearchOrder();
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
            branchInfo.source = "--branch";
        }
        if (!gmc::IsValidGmodBranchAscii(branchInfo.branch) || IsReservedWindowsDeviceName(branchInfo.branch)) {
            gmc::PrintColored(gmc::Color::Red,
                "Ошибка: недопустимое имя ветки для имени файла базы: " + CleanField(branchInfo.branch) + "\n");
            return 1;
        }

        gmc::PrintColored(gmc::Color::Cyan, "========================================================\n");
        gmc::PrintColored(gmc::Color::Cyan, "  Генерация эталонной базы SHA-256\n");
        gmc::PrintColored(gmc::Color::Cyan, "========================================================\n");
        gmc::PrintColored(gmc::Color::Default, "Папка игры: " + CleanWide(targetRoot) + "\n");
        gmc::PrintColored(gmc::Color::Default, "Ветка: " + CleanField(gmc::FormatBranchLabel(branchInfo)) + "\n");

        size_t luaBinCount = 0;
        size_t failedCount = 0;
        std::vector<std::string> collectWarnings;
        auto entries = gmc::CollectBaselineEntries(targetRoot, luaBinCount, &collectWarnings, &failedCount);
        for (const auto& w : collectWarnings) {
            gmc::PrintColored(gmc::Color::Yellow, "[!] " + CleanField(w) + "\n");
        }
        if (failedCount > 0) {
            gmc::PrintColored(gmc::Color::Red,
                "Ошибка: не удалось прочитать или вычислить SHA-256 для файлов: " +
                std::to_string(failedCount) + ". Генерация неполной базы отменена.\n");
            return 1;
        }
        if (entries.empty()) {
            gmc::PrintColored(gmc::Color::Red, "В папках bin / bin\\win64 / garrysmod\\bin не найдено DLL-файлов.\n");
            return 1;
        }

        std::wstring outFile = opts.baselinePath.empty()
            ? DefaultBaselineFilePath(exeDir, branchInfo.branch)
            : opts.baselinePath;
        if (outFile.empty()) {
            gmc::PrintColored(gmc::Color::Red,
                "Ошибка: не удалось сформировать безопасный путь для файла базы.\n");
            return 1;
        }

        std::string saveError;
        if (!gmc::SaveBranchBaseline(outFile, branchInfo, entries, saveError)) {
            gmc::PrintColored(gmc::Color::Red, "Ошибка: " + CleanField(saveError) + "\n");
            return 1;
        }

        gmc::PrintColored(gmc::Color::Green,
            "Сохранено файлов: " + std::to_string(entries.size()) + "\n" +
            "Файл базы: " + CleanWide(outFile) + "\n");
        if (luaBinCount > 0) {
            gmc::PrintColored(gmc::Color::Yellow,
                "Внимание: найдено файлов в garrysmod\\lua\\bin: " + std::to_string(luaBinCount) +
                " — они НЕ включены в эталонную базу!\n");
        }
        gmc::PrintColored(gmc::Color::Gray,
            "Совет: создавайте базу только сразу после проверки целостности файлов в Steam.\n");
        return 0;
    }

    bool incomplete = false;
    bool hadErrors = false;
    std::vector<std::string> skippedSections;
    std::vector<std::string> scanWarnings;
    std::vector<std::string> activeOverrides;
    size_t suppressedWhitelistCount = 0;

    auto recordWarning = [&](const std::string& msg, bool isError = false) {
        incomplete = true;
        if (isError) {
            hadErrors = true;
        }
        scanWarnings.push_back(CleanSensitiveField(msg));
    };

    if (opts.pid != 0) {
        activeOverrides.push_back("--pid=" + std::to_string(opts.pid));
    }
    if (!opts.gamePath.empty()) {
        activeOverrides.push_back("--path=" + CleanWide(opts.gamePath));
    }
    if (!opts.branchOverride.empty()) {
        activeOverrides.push_back("--branch=" + opts.branchOverride);
    }
    if (!opts.whitelistPath.empty()) {
        activeOverrides.push_back("--whitelist=" + CleanWide(opts.whitelistPath));
    }
    if (opts.offline) {
        activeOverrides.push_back("--offline");
        skippedSections.push_back("--offline (обновления и загрузка базы GitHub отключены)");
        incomplete = true;
    }
    if (opts.skipMemoryScan) {
        skippedSections.push_back("--no-mem ([2] память manual map)");
        incomplete = true;
    }
    if (opts.skipMemoryAdv) {
        skippedSections.push_back("--no-memory-adv ([2b] потоки, unlinked, хендлы, оверлеи, хуки, строки)");
        incomplete = true;
    }
    if (opts.skipGmodDeep) {
        skippedSections.push_back("--no-gmod-deep ([3b] глубокая проверка GMod)");
        incomplete = true;
    }
    if (opts.skipProcScan) {
        skippedSections.push_back("--no-procs ([4] процессы-инжекторы и Steam/Discord)");
        incomplete = true;
    }
    if (opts.skipUserDirs) {
        skippedSections.push_back("--no-user-dirs ([5] папки пользователя)");
        incomplete = true;
    }
    if (opts.skipDrives) {
        skippedSections.push_back("--no-drives ([7] проверка всех дисков)");
        incomplete = true;
    }
    if (opts.skipBrowser) {
        skippedSections.push_back("--no-browser ([6] история и загрузки браузеров)");
        incomplete = true;
    }
    if (opts.skipForensics) {
        skippedSections.push_back("--no-forensics ([8] следы запуска и удаления)");
        incomplete = true;
    }
    if (opts.skipTamper) {
        skippedSections.push_back("--no-tamper ([9] анти-очистка и система)");
        incomplete = true;
    }
    if (opts.skipUsn) {
        skippedSections.push_back("--no-usn (NTFS USN Journal)");
        incomplete = true;
    }
    if (opts.skipTimeline) {
        skippedSections.push_back("--no-timeline ([11] таймлайн 30 минут)");
        incomplete = true;
    }
    if (opts.skipSteamAccounts) {
        skippedSections.push_back("--no-steam-accounts ([10] аккаунты Steam)");
        incomplete = true;
    }

    std::ostringstream report;
    EmitLine(report, gmc::Color::Cyan, "========================================================");
    EmitLine(report, gmc::Color::Cyan, "  gcheck v" + std::string(gmc::kAppVersionAscii) + "  |  " + gmc::GetTimestamp());
    EmitLine(report, gmc::Color::Cyan, "========================================================");

    if (opts.offline) {
        EmitLine(report, gmc::Color::Yellow, "[SKIPPED] Проверка обновлений GitHub отключена (--offline).");
    } else {
        auto upd = gmc::CheckForGithubUpdate();
        if (upd.checked && upd.updateAvailable) {
            EmitLine(report, gmc::Color::Yellow,
                     "[!] Вышла новая версия gcheck: v" + CleanField(upd.remoteVersion) +
                     " (ваша версия: v" + CleanField(upd.localVersion) + ") -> " + CleanField(upd.releaseUrl));
        } else if (!upd.checked && !upd.error.empty()) {
            EmitLine(report, gmc::Color::Gray,
                     "[!] Не удалось проверить обновления gcheck: " + CleanField(upd.error));
        }
    }

    const bool isAdmin = gmc::IsProcessElevated();
    const uint64_t uptimeSec = gmc::GetSystemUptimeSeconds();
    const std::string selfSha256 = gmc::ComputeSelfExeSha256();
    EmitLine(report, (isAdmin && uptimeSec >= 900) ? gmc::Color::Gray : gmc::Color::Yellow,
             "Права администратора: " + std::string(isAdmin ? "ДА" : "НЕТ (BAM/Prefetch/USN и память могут быть недоступны)") +
             " | Аптайм системы: " + gmc::FormatSystemUptime() +
             (uptimeSec < 900 ? " [НЕДАВНЯЯ ПЕРЕЗАГРУЗКА!]" : ""));
    if (!isAdmin) {
        recordWarning("Запуск без прав администратора");
    }
    if (!selfSha256.empty()) {
        EmitLine(report, gmc::Color::Gray, "gcheck SHA-256: " + selfSha256);
    } else {
        EmitLine(report, gmc::Color::Red, "[!] ВНИМАНИЕ: не удалось вычислить SHA-256 самого исполняемого файла gcheck!");
        recordWarning("Не удалось вычислить SHA-256 самого gcheck", true);
    }
    if (!opts.sessionCode.empty()) {
        EmitLine(report, gmc::Color::Cyan, "Код сессии: " + CleanField(opts.sessionCode));
    }
    EmitLine(report, gmc::Color::Gray,
             "Приватность: пароли (+password/+rcon_password), токены, query-параметры URL и логины Steam по умолчанию маскируются.");

    if (!activeOverrides.empty()) {
        EmitLine(report, gmc::Color::Yellow,
                 "Переопределения параметров запуска: " + JoinStrings(activeOverrides, "; "));
    }
    if (!skippedSections.empty()) {
        EmitLine(report, gmc::Color::Yellow,
                 "Пропущенные проверки / ограничения флагов (" + std::to_string(skippedSections.size()) + "): " +
                 JoinStrings(skippedSections, "; "));
    }

    // Загрузка белого списка (только явный --whitelist или whitelist.txt рядом с .exe; без fallback на CWD)
    const bool explicitWhitelist = !opts.whitelistPath.empty();
    std::wstring wlPath;
    if (explicitWhitelist) {
        wlPath = opts.whitelistPath;
    } else if (!exeDir.empty()) {
        std::wstring besideExe = exeDir + L"\\whitelist.txt";
        if (gmc::FileExists(besideExe)) {
            wlPath = besideExe;
        }
    }

    bool wlLoaded = false;
    gmc::Whitelist whitelist;
    std::string activeWhitelistPathUtf8;
    if (!wlPath.empty()) {
        whitelist = gmc::LoadWhitelist(wlPath, wlLoaded);
        if (!wlLoaded) {
            if (explicitWhitelist) {
                gmc::PrintColored(gmc::Color::Red,
                    "Ошибка: не удалось открыть указанный белый список (--whitelist): " + CleanWide(wlPath) + "\n");
                return 1;
            }
            EmitLine(report, gmc::Color::Yellow,
                     "[!] Белый список рядом с .exe найден, но не открыт: " + CleanWide(wlPath));
            recordWarning("Не удалось открыть whitelist.txt рядом с .exe", true);
        } else {
            activeWhitelistPathUtf8 = CleanWide(whitelist.sourcePath.empty() ? wlPath : whitelist.sourcePath);
            std::ostringstream oss;
            oss << "Белый список: " << activeWhitelistPathUtf8
                << " (SHA-256 файла: " << (whitelist.fileSha256.empty() ? "не вычислен" : whitelist.fileSha256)
                << ", хэшей: " << whitelist.sha256Hashes.size()
                << ", пар хэш+путь: " << whitelist.hashPathPairs.size()
                << ", записей только по пути: " << whitelist.paths.size() << ")";
            EmitLine(report, whitelist.warnings.empty() ? gmc::Color::Gray : gmc::Color::Yellow, oss.str());
            if (whitelist.fileSha256.empty()) {
                recordWarning("Не удалось вычислить SHA-256 файла белого списка", true);
            }
            for (const auto& w : whitelist.warnings) {
                EmitLine(report, gmc::Color::Yellow, "  [!] Белый список: " + CleanField(w));
                recordWarning("Белый список: " + w);
            }
        }
    } else {
        EmitLine(report, gmc::Color::Gray, "Белый список не используется (опционально: whitelist.txt рядом с .exe).");
    }

    if (!steamPath.empty()) {
        EmitLine(report, gmc::Color::Gray, "Steam: " + CleanWide(steamPath));
    }

    // Поиск процессов игры
    auto procs = gmc::FindGmodProcesses(opts.pid);
    if (opts.pid != 0 && procs.empty()) {
        EmitLine(report, gmc::Color::Red,
                 "[!] Запрошенный процесс --pid " + std::to_string(opts.pid) +
                 " не найден, завершился или недоступен.");
        recordWarning("Процесс по --pid не найден или недоступен", true);
    }

    // Сбор уникальных папок игры (--path + все gameRoot запущенных процессов GMod)
    std::vector<std::wstring> diskRoots;
    std::unordered_set<std::wstring> seenRootsLower;
    auto addDiskRoot = [&](const std::wstring& root) {
        std::wstring norm = gmc::NormalizePath(root);
        if (norm.empty()) {
            return;
        }
        std::wstring key = gmc::ToLower(norm);
        if (seenRootsLower.insert(key).second) {
            diskRoots.push_back(std::move(norm));
        }
    };

    if (!opts.gamePath.empty()) {
        addDiskRoot(opts.gamePath);
        const std::wstring normOverrideLower = gmc::ToLower(gmc::NormalizePath(opts.gamePath));
        for (const auto& proc : procs) {
            if (!proc.gameRoot.empty()) {
                const std::wstring normProcRootLower = gmc::ToLower(gmc::NormalizePath(proc.gameRoot));
                if (normProcRootLower != normOverrideLower) {
                    const std::string msg =
                        "Указанный --path (" + CleanWide(opts.gamePath) +
                        ") отличается от папки игры запущенного процесса PID " + std::to_string(proc.pid) +
                        " (" + CleanWide(proc.gameRoot) + "). Будут проверены обе папки.";
                    EmitLine(report, gmc::Color::Yellow, "[!] " + msg);
                    recordWarning(msg);
                }
            }
        }
    }

    for (const auto& proc : procs) {
        if (!proc.gameRoot.empty()) {
            addDiskRoot(proc.gameRoot);
        }
    }

    if (diskRoots.empty()) {
        std::wstring detected = gmc::DetectGmodInstallPath(steamPath);
        if (!detected.empty()) {
            addDiskRoot(detected);
        }
    }

    const std::wstring diskScanRoot = diskRoots.empty() ? std::wstring{} : diskRoots.front();
    if (diskRoots.size() > 1) {
        EmitLine(report, gmc::Color::Yellow,
                 "Обнаружено несколько уникальных папок Garry's Mod: " + std::to_string(diskRoots.size()) +
                 " — проверка диска выполнится для всех.");
    }

    // Определение ветки Garry's Mod и загрузка эталонной базы SHA-256
    gmc::GmodBranchInfo branchInfo = gmc::DetectGmodBranch(diskScanRoot);
    if (!opts.branchOverride.empty()) {
        branchInfo.branch = opts.branchOverride;
        branchInfo.source = "--branch";
    }

    if (!diskScanRoot.empty() && gmc::DirectoryExists(diskScanRoot)) {
        EmitLine(report, gmc::Color::Default,
                 "Ветка GMod: " + CleanField(gmc::FormatBranchLabel(branchInfo)) +
                 " (источник: " + CleanField(branchInfo.source) + ")");
    } else if (!opts.branchOverride.empty()) {
        EmitLine(report, gmc::Color::Yellow,
                 "Ветка GMod: " + CleanField(branchInfo.branch) +
                 " (источник: --branch; папка игры не найдена)");
    } else {
        EmitLine(report, gmc::Color::Yellow,
                 "Ветка GMod не определена (папка игры не найдена), используется ветка по умолчанию: " +
                 CleanField(branchInfo.branch));
    }

    gmc::BranchBaseline baseline;
    std::string baselineError;
    if (opts.offline) {
        EmitLine(report, gmc::Color::Yellow,
                 "[SKIPPED] Загрузка эталонной базы SHA-256 с GitHub отключена (--offline).");
        recordWarning("Эталонная база не загружена (--offline)", true);
    } else {
        baseline = gmc::LoadBestBranchBaseline(branchInfo.branch, baselineError);
        if (baseline.loaded) {
            std::ostringstream blMsg;
            blMsg << "Эталонная база: " << CleanWide(baseline.sourcePath)
                  << " (файлов: " << baseline.relPathToHash.size();
            if (!baseline.buildId.empty()) {
                blMsg << ", buildid базы: " << CleanField(baseline.buildId);
            }
            if (!baseline.sha256.empty()) {
                blMsg << ", SHA-256: " << CleanField(baseline.sha256);
            }
            blMsg << ")";
            EmitLine(report, gmc::Color::Green, blMsg.str());

            for (const auto& w : baseline.warnings) {
                EmitLine(report, gmc::Color::Yellow, "  [!] База: " + CleanField(w));
                recordWarning("Эталонная база: " + w);
            }

            if (!baseline.buildId.empty() && !branchInfo.buildId.empty() &&
                baseline.buildId != branchInfo.buildId) {
                const std::string msg =
                    "buildid установленной игры (" + CleanField(branchInfo.buildId) +
                    ") отличается от buildid базы (" + CleanField(baseline.buildId) +
                    "). Если игра обновлялась, обновите базу в GitHub-репозитории.";
                EmitLine(report, gmc::Color::Yellow, "Внимание: " + msg);
                recordWarning(msg);
            }
        } else {
            const std::string msg =
                "Эталонная база для ветки [" + CleanField(branchInfo.branch) + "] не загружена" +
                (baselineError.empty() ? "." : (": " + CleanField(baselineError)));
            EmitLine(report, gmc::Color::Red, msg);
            recordWarning(msg, true);
        }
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
            timeline.push_back({ CleanField(ts), risk, CleanField(source), CleanSensitiveField(text) });
        }
    };

    if (procs.empty()) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [1] Загруженные модули (DLL), [2] Память, [2b] Расширенная память — "
                 "запущенный процесс Garry's Mod (gmod.exe / hl2.exe) не найден.");
        recordWarning("Запущенный процесс Garry's Mod не найден");
    } else {
        for (const auto& proc : procs) {
            EmitLine(report, gmc::Color::Cyan, "\n--------------------------------------------------------");
            std::ostringstream header;
            header << "Процесс: " << CleanWide(proc.exeName)
                   << " (PID: " << proc.pid
                   << ", архитектура: " << (proc.isWow64 ? "x86 / 32-bit" : "x64 / 64-bit") << ")";
            EmitLine(report, gmc::Color::Default, header.str());
            if (!proc.exePath.empty()) {
                EmitLine(report, gmc::Color::Gray, "Путь: " + CleanWide(proc.exePath));
            }
            if (!proc.gameRoot.empty()) {
                EmitLine(report, gmc::Color::Gray, "Папка игры: " + CleanWide(proc.gameRoot));
            }

            // 1. Сканирование загруженных DLL
            EmitLine(report, gmc::Color::Cyan, "\n[1] Загруженные модули (DLL)");
            std::string modError;
            auto modules = gmc::ScanProcessModules(proc, steamPath, whitelist, baseline, branchInfo, modError);
            if (!modError.empty()) {
                EmitLine(report, gmc::Color::Red, "  Ошибка: " + CleanField(modError));
                recordWarning("Ошибка чтения модулей PID " + std::to_string(proc.pid) + ": " + modError, true);
            } else {
                size_t pHigh = 0, pWarn = 0, pInfo = 0, pOk = 0;
                for (const auto& m : modules) {
                    if (m.whitelisted) {
                        ++suppressedWhitelistCount;
                    }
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
                         << CleanWide(m.name)
                         << " — " << CleanSensitiveField(m.reason);
                    EmitLine(report, ColorForRisk(m.risk), line.str());
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(m.path));
                    EmitLine(report, gmc::Color::Gray, "      Категория: " + gmc::LocationCategoryToString(m.category) +
                                                       " | Подпись: " + CleanField(gmc::SignatureStatusToString(m.signature)));
                    if (!m.sha256.empty()) {
                        EmitLine(report, gmc::Color::Gray, "      SHA-256: " + CleanField(m.sha256));
                    }
                }

                if (shown == 0) {
                    EmitLine(report, gmc::Color::Green, "  Подозрительных или сторонних модулей не найдено.");
                }
            }

            // 2. Эвристический поиск manual-map PE-заголовков в приватной исполняемой памяти
            if (opts.skipMemoryScan) {
                EmitLine(report, gmc::Color::Yellow,
                         "\n[SKIPPED] [2] Проверка памяти на скрытые PE-образы (manual map) отключена (--no-mem).");
            } else {
                EmitLine(report, gmc::Color::Cyan, "\n[2] Проверка памяти на скрытые PE-образы (manual map)");
                auto memRes = gmc::ScanPrivateExecutableMemory(proc.pid);
                if (!memRes.performed) {
                    EmitLine(report, gmc::Color::Red, "  Ошибка: " + CleanField(memRes.error));
                    recordWarning("Ошибка сканирования памяти PID " + std::to_string(proc.pid) + ": " + memRes.error, true);
                } else {
                    std::ostringstream memInfo;
                    memInfo << "  Приватных исполняемых регионов (JIT/V8/LuaJIT тоже их создаёт): "
                            << memRes.totalPrivateExecRegions;
                    EmitLine(report, gmc::Color::Gray, memInfo.str());

                    if (memRes.truncated) {
                        const std::string msg = "Сканирование памяти PID " + std::to_string(proc.pid) +
                                                " усечено (достигнут лимит регионов/объёма).";
                        EmitLine(report, gmc::Color::Yellow, "  [!] " + msg);
                        recordWarning(msg);
                    }
                    for (const auto& w : memRes.warnings) {
                        EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
                        recordWarning("Память PID " + std::to_string(proc.pid) + ": " + w);
                    }

                    if (memRes.peHeaders.empty()) {
                        EmitLine(report, memRes.truncated ? gmc::Color::Yellow : gmc::Color::Green,
                                 memRes.truncated
                                     ? "  В просмотренной части памяти скрытых PE-заголовков не обнаружено."
                                     : "  Скрытых PE-заголовков (MZ/PE) в приватной памяти не обнаружено.");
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
            if (opts.skipMemoryAdv) {
                EmitLine(report, gmc::Color::Yellow,
                         "\n[SKIPPED] [2b] Потоки, unlinked DLL, внешние хендлы, оверлеи, inline-хуки и строки отключены (--no-memory-adv).");
            } else {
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
                    EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
                    recordWarning("Расширенная память PID " + std::to_string(proc.pid) + ": " + w);
                }
                if (adv.findings.empty()) {
                    EmitLine(report, adv.warnings.empty() ? gmc::Color::Green : gmc::Color::Yellow,
                             "  Аномалий потоков, хендлов, оверлеев и хуков не обнаружено.");
                } else {
                    for (const auto& f : adv.findings) {
                        gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                           (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                        if (r == gmc::RiskLevel::High) ++totalHigh;
                        else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                        else ++totalInfo;
                        std::ostringstream line;
                        line << "  [" << gmc::RiskLevelToString(r) << "] [" << CleanWide(f.sourceLabel) << "] "
                             << CleanWide(f.itemName) << " — " << CleanSensitiveField(f.reason);
                        EmitLine(report, ColorForRisk(r), line.str());
                        if (!f.path.empty()) {
                            EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(f.path));
                        }
                        if (f.address != 0) {
                            EmitLine(report, gmc::Color::Gray, "      Адрес: " + FormatHexAddr(f.address));
                        }
                    }
                }
            }
        }
    }

    // 3. Проверка папок Garry's Mod на диске (для всех уникальных папок)
    EmitLine(report, gmc::Color::Cyan, "\n[3] Проверка папок игры на диске (garrysmod\\lua\\bin, bin, bin\\win64, garrysmod\\bin, garrysmod\\bin\\win64)");
    if (diskRoots.empty()) {
        EmitLine(report, gmc::Color::Yellow,
                 "  [SKIPPED] Папка Garry's Mod не определена. Можно указать вручную: --path \"C:\\...\\GarrysMod\"");
        recordWarning("Папка Garry's Mod не определена");
    } else {
        for (const auto& root : diskRoots) {
            if (!gmc::DirectoryExists(root)) {
                const std::string msg = "Папка игры не существует или недоступна: " + CleanWide(root);
                EmitLine(report, gmc::Color::Yellow, "  [SKIPPED] " + msg);
                recordWarning(msg, true);
                continue;
            }

            gmc::GmodBranchInfo rootBranch = (diskRoots.size() == 1) ? branchInfo : gmc::DetectGmodBranch(root);
            if (!opts.branchOverride.empty()) {
                rootBranch.branch = opts.branchOverride;
                rootBranch.source = "--branch";
            }

            gmc::BranchBaseline rootBaseline;
            const gmc::BranchBaseline* activeBaseline = &baseline;
            if (rootBranch.branch != branchInfo.branch) {
                if (!opts.offline) {
                    std::string extraBlErr;
                    rootBaseline = gmc::LoadBestBranchBaseline(rootBranch.branch, extraBlErr);
                    if (rootBaseline.loaded) {
                        activeBaseline = &rootBaseline;
                        for (const auto& w : rootBaseline.warnings) {
                            EmitLine(report, gmc::Color::Yellow, "  [!] База [" + CleanField(rootBranch.branch) + "]: " + CleanField(w));
                            recordWarning("Эталонная база [" + rootBranch.branch + "]: " + w);
                        }
                    } else {
                        const std::string msg = "Не загружена база для дополнительной ветки [" + CleanField(rootBranch.branch) + "]" +
                                                (extraBlErr.empty() ? "." : (": " + CleanField(extraBlErr)));
                        EmitLine(report, gmc::Color::Red, "  [!] " + msg);
                        recordWarning(msg, true);
                        activeBaseline = &rootBaseline;
                    }
                } else {
                    recordWarning("Нет базы для дополнительной ветки [" + rootBranch.branch + "] (--offline)", true);
                    activeBaseline = &rootBaseline;
                }
            }

            EmitLine(report, gmc::Color::Gray,
                     "  Проверяется: " + CleanWide(root) + " (ветка: " + CleanField(rootBranch.branch) + ")");
            std::vector<std::string> diskWarnings;
            auto diskItems = gmc::ScanGameDirectories(root, whitelist, *activeBaseline, rootBranch, &diskWarnings);
            for (const auto& w : diskWarnings) {
                EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
                recordWarning("Папки игры: " + w);
            }

            size_t dHigh = 0, dWarn = 0, dInfo = 0, dOk = 0;
            for (const auto& item : diskItems) {
                if (item.whitelisted) {
                    ++suppressedWhitelistCount;
                }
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
                         "  [" + gmc::RiskLevelToString(item.risk) + "] " + CleanSensitiveField(item.reason));
                EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(item.path));
                EmitLine(report, gmc::Color::Gray, "      Подпись: " + CleanField(gmc::SignatureStatusToString(item.signature)));
                if (!item.sha256.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      SHA-256: " + CleanField(item.sha256));
                }
            }
            if (shown == 0) {
                EmitLine(report, diskWarnings.empty() ? gmc::Color::Green : gmc::Color::Yellow,
                         "  Подозрительных файлов в проверенных папках не найдено.");
            }
        }
    }

    // 3b. Глубокая проверка Garry's Mod
    if (opts.skipGmodDeep) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [3b] Глубокая проверка Garry's Mod отключена (--no-gmod-deep).");
    } else if (diskRoots.empty()) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [3b] Глубокая проверка Garry's Mod — папка игры не определена.");
    } else {
        EmitLine(report, gmc::Color::Cyan, "\n[3b] Глубокая проверка Garry's Mod (прокси-DLL, data, cfg, lua, логи, cmdline)");
        std::vector<uint32_t> allGmodPids;
        for (const auto& p : procs) {
            allGmodPids.push_back(p.pid);
        }
        bool anyRootChecked = false;
        for (const auto& root : diskRoots) {
            if (!gmc::DirectoryExists(root)) {
                continue;
            }
            anyRootChecked = true;
            std::vector<uint32_t> targetPids;
            if (diskRoots.size() == 1) {
                targetPids = allGmodPids;
            } else {
                const std::wstring rootKey = gmc::ToLower(gmc::NormalizePath(root));
                for (const auto& p : procs) {
                    if (!p.gameRoot.empty() && gmc::ToLower(gmc::NormalizePath(p.gameRoot)) == rootKey) {
                        targetPids.push_back(p.pid);
                    }
                }
            }
            if (diskRoots.size() > 1) {
                EmitLine(report, gmc::Color::Gray, "  Проверяется: " + CleanWide(root));
            }
            auto deep = gmc::ScanGmodDeepArtifacts(root, targetPids);
            for (const auto& w : deep.warnings) {
                EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
                recordWarning("Глубокая проверка GMod: " + w);
            }
            for (const auto& cl : deep.cmdLines) {
                EmitLine(report, gmc::Color::Gray, "  CmdLine: " + CleanSensitiveField(cl));
            }
            if (deep.findings.empty()) {
                EmitLine(report, deep.warnings.empty() ? gmc::Color::Green : gmc::Color::Yellow,
                         "  Подозрительных прокси-DLL, конфигов, скриптов и логов GMod не найдено.");
            } else {
                for (const auto& f : deep.findings) {
                    gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                       (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                    if (r == gmc::RiskLevel::High) ++totalHigh;
                    else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                    else ++totalInfo;
                    EmitLine(report, ColorForRisk(r),
                             "  [" + gmc::RiskLevelToString(r) + "] [" + CleanWide(f.sourceLabel) + "] " +
                             CleanWide(f.itemName) + " — " + CleanSensitiveField(f.reason));
                    if (!f.path.empty()) {
                        EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(f.path));
                    }
                    if (!f.sha256.empty()) {
                        EmitLine(report, gmc::Color::Gray, "      SHA-256: " + CleanField(f.sha256));
                    }
                }
            }
        }
        if (!anyRootChecked) {
            EmitLine(report, gmc::Color::Yellow, "  [SKIPPED] Ни одна из указанных папок Garry's Mod недоступна.");
        }
    }

    // 4. Проверка запущенных процессов по встроенной базе читов + подмена Steam/Discord
    if (opts.skipProcScan) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [4] Поиск процессов-инжекторов и проверка подлинности Steam/Discord отключены (--no-procs).");
    } else {
        EmitLine(report, gmc::Color::Cyan, "\n[4] Запущенные процессы (база читов и проверка подлинности Steam/Discord)");
        std::vector<uint32_t> gmodPids;
        for (const auto& p : procs) {
            gmodPids.push_back(p.pid);
        }
        auto procHits = gmc::ScanRunningProcessesForCheats(GetCurrentProcessId(), gmodPids);
        auto sdHits = gmc::VerifySteamAndDiscordProcesses();
        EmitLine(report, sdHits.empty() ? gmc::Color::Gray : gmc::Color::Yellow,
                 "  Проверка подлинности Steam/Discord: " +
                 (sdHits.empty() ? std::string("аномалий не обнаружено.") : ("найдено записей: " + std::to_string(sdHits.size()))));
        if (procHits.empty() && sdHits.empty()) {
            EmitLine(report, gmc::Color::Green, "  Подозрительных процессов по встроенной базе не найдено.");
        } else {
            for (const auto& hit : procHits) {
                gmc::RiskLevel r = hit.isHigh ? gmc::RiskLevel::High :
                                   (hit.isWarn ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info);
                if (r == gmc::RiskLevel::High) ++totalHigh;
                else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                else ++totalInfo;
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] " + CleanWide(hit.exeName) +
                         " (PID: " + std::to_string(hit.pid) + ") — " + CleanSensitiveField(hit.reason));
                if (!hit.exePath.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(hit.exePath));
                    EmitLine(report, gmc::Color::Gray, "      Подпись: " + CleanField(gmc::SignatureStatusToString(hit.signature)));
                }
                if (!hit.sha256.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      SHA-256: " + CleanField(hit.sha256));
                }
            }
            for (const auto& f : sdHits) {
                gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                   (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                if (r == gmc::RiskLevel::High) ++totalHigh;
                else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                else ++totalInfo;
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] [Steam/Discord: " + CleanWide(f.sourceLabel) + "] " +
                         CleanWide(f.itemName) + " — " + CleanSensitiveField(f.reason));
                if (!f.path.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(f.path));
                }
            }
        }
    }

    // 5. Проверка папок Загрузки / Рабочий стол / Temp
    if (opts.skipUserDirs) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [5] Проверка папок пользователя отключена (--no-user-dirs).");
    } else {
        EmitLine(report, gmc::Color::Cyan, "\n[5] Папки пользователя (Загрузки, Рабочий стол, Temp)");
        std::vector<std::string> userWarnings;
        auto userHits = gmc::ScanUserFoldersForCheats(exeDir, &userWarnings);
        for (const auto& w : userWarnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
            recordWarning("Папки пользователя: " + w);
        }
        if (userHits.empty()) {
            EmitLine(report, userWarnings.empty() ? gmc::Color::Green : gmc::Color::Yellow,
                     "  Совпадений по базе читов в папках пользователя не найдено.");
        } else {
            for (const auto& hit : userHits) {
                gmc::RiskLevel r = gmc::RiskLevel::Info;
                if (hit.riskLevel >= 2) { r = gmc::RiskLevel::High; ++totalHigh; }
                else if (hit.riskLevel == 1) { r = gmc::RiskLevel::Warn; ++totalWarn; }
                else { ++totalInfo; }
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] " + CleanWide(hit.name) +
                         " (" + CleanWide(hit.folderLabel) + ") — " + CleanSensitiveField(hit.reason));
                EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(hit.path));
                if (!hit.isDirectory && !hit.sha256.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      SHA-256: " + CleanField(hit.sha256));
                }
            }
        }
    }

    // 6. Проверка истории браузеров по доменам сайтов с читами
    if (opts.skipBrowser) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [6] Проверка истории и загрузок браузеров отключена (--no-browser).");
    } else {
        EmitLine(report, gmc::Color::Cyan, "\n[6] История браузеров (только домены из встроенного списка)");
        auto br = gmc::ScanBrowserHistoryForCheatDomains();
        EmitLine(report, gmc::Color::Gray,
                 "  Проверено профилей: " + std::to_string(br.profilesScanned) +
                 " (SQLite: " + (br.usedSqlite ? "winsqlite3.dll" : "резервный поиск") + ")");
        for (const auto& w : br.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
            recordWarning("Браузеры: " + w);
        }
        for (const auto& cp : br.clearedProfiles) {
            ++totalWarn;
            EmitLine(report, gmc::Color::Yellow,
                     "  [WARN] Возможна очистка истории браузера (мало записей): " + CleanField(cp));
        }
        if (br.findings.empty() && br.downloads.empty() && br.clearedProfiles.empty()) {
            EmitLine(report, br.warnings.empty() ? gmc::Color::Green : gmc::Color::Yellow,
                     "  Посещений доменов и подозрительных загрузок из списка не найдено.");
        } else {
            for (const auto& hit : br.findings) {
                gmc::RiskLevel r = hit.isGeneralSite ? gmc::RiskLevel::Info : gmc::RiskLevel::Warn;
                if (r == gmc::RiskLevel::Warn) ++totalWarn; else ++totalInfo;
                std::ostringstream line;
                line << "  [" << gmc::RiskLevelToString(r) << "] "
                     << CleanField(hit.matchedDomain)
                     << " (" << CleanWide(hit.browserName) << " / " << CleanWide(hit.profileName)
                     << ", визитов: " << hit.visitCount;
                if (!hit.lastVisit.empty()) line << ", посл.: " << CleanField(hit.lastVisit);
                line << ")";
                if (hit.isGeneralSite) line << " — общий игровой сайт";
                EmitLine(report, ColorForRisk(r), line.str());
                if (!hit.sampleUrl.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      URL: " + CleanSensitiveField(hit.sampleUrl));
                }
                pushTimeline(hit.lastVisit, r, "Браузер", hit.matchedDomain + " (" + CleanWide(hit.browserName) + ")");
            }
            for (const auto& dl : br.downloads) {
                gmc::RiskLevel r = (dl.riskLevel >= 2) ? gmc::RiskLevel::High :
                                   (dl.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                if (r == gmc::RiskLevel::High) ++totalHigh;
                else if (r == gmc::RiskLevel::Warn) ++totalWarn;
                else ++totalInfo;
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] Загрузка: " + CleanWide(dl.fileName) +
                         " — " + CleanSensitiveField(dl.reason) +
                         (dl.startTime.empty() ? "" : (" (" + CleanField(dl.startTime) + ")")));
                if (!dl.targetPath.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(dl.targetPath));
                }
                if (!dl.tabUrl.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      URL: " + CleanSensitiveField(dl.tabUrl));
                }
                pushTimeline(dl.startTime, r, "Загрузка", CleanWide(dl.fileName) + " — " + dl.reason);
            }
        }
    }

    // Расширенная криминалистика (запускаем ДО тяжёлого обхода всех дисков [7], чтобы снизить шум в USN Journal)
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
    if (opts.skipForensics) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [8] Следы запуска и удаления отключены (--no-forensics).");
    } else {
        EmitLine(report, gmc::Color::Cyan, "\n[8] Следы запуска и удаления (BAM, Prefetch, PCA, PSReadLine, RunMRU, JumpLists, DNS, USN, Свежие, Amcache)");
        if (opts.skipUsn) {
            EmitLine(report, gmc::Color::Yellow, "  [SKIPPED] Чтение NTFS USN Journal отключено (--no-usn).");
        }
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
            EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
            recordWarning("Криминалистика: " + w);
        }
        for (const auto& w : ex.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
            recordWarning("Расширенная криминалистика: " + w);
        }
        auto printForensicHit = [&](const gmc::ForensicFinding& hit) {
            gmc::RiskLevel r = (hit.riskLevel >= 2) ? gmc::RiskLevel::High :
                               (hit.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
            if (r == gmc::RiskLevel::High) ++totalHigh;
            else if (r == gmc::RiskLevel::Warn) ++totalWarn;
            else ++totalInfo;
            std::string src = CleanWide(hit.sourceLabel);
            std::string item = CleanSensitiveField(gmc::WideToUtf8(hit.itemName));
            std::string reason = CleanSensitiveField(hit.reason);
            std::string ts = CleanField(hit.timestamp);
            std::string tsSuffix = (!ts.empty() && reason.find(ts) == std::string::npos)
                ? (" (" + ts + ")") : "";
            EmitLine(report, ColorForRisk(r),
                     "  [" + gmc::RiskLevelToString(r) + "] [" + src + "] " +
                     item + " — " + reason + tsSuffix);
            if (!hit.path.empty()) {
                EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanSensitiveField(gmc::WideToUtf8(hit.path)));
            }
            pushTimeline(ts, r, src, item + " — " + reason);
        };
        if (fx.findings.empty() && ex.launchFindings.empty()) {
            EmitLine(report, (fx.warnings.empty() && ex.warnings.empty()) ? gmc::Color::Green : gmc::Color::Yellow,
                     "  Подозрительных следов запуска/удаления не найдено.");
        } else {
            for (const auto& hit : fx.findings) printForensicHit(hit);
            for (const auto& hit : ex.launchFindings) printForensicHit(hit);
        }
    }

    // 9. Анти-очистка и система
    if (opts.skipTamper) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [9] Анти-очистка и система отключены (--no-tamper).");
    } else {
        EmitLine(report, gmc::Color::Cyan, "\n[9] Анти-очистка и система (Службы, EventLog 104/1102, hosts, EventID 1, Корзина, USB, Defender, USN Reset)");
        if (opts.skipForensics && opts.skipUsn) {
            EmitLine(report, gmc::Color::Yellow, "  [SKIPPED] Проверка сброса NTFS USN Journal отключена (--no-usn).");
        }
        auto tm = gmc::ScanSystemAntiTamper();
        const auto& ex = ensureExtraFx();
        EmitLine(report, gmc::Color::Gray,
                 "  Служб проверено: " + std::to_string(tm.servicesChecked) +
                 " | Очисток журналов: " + std::to_string(tm.eventClearsFound) +
                 " | USB записей: " + std::to_string(tm.usbDevicesFound) +
                 " | Исключений Defender: " + std::to_string(tm.defenderExclusionsFound));
        for (const auto& w : tm.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
            recordWarning("Анти-очистка: " + w);
        }
        if (opts.skipForensics) {
            for (const auto& w : ex.warnings) {
                EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
                recordWarning("Расширенная криминалистика: " + w);
            }
        }
        auto printTamperHit = [&](const gmc::TamperFinding& hit) {
            gmc::RiskLevel r = (hit.riskLevel >= 2) ? gmc::RiskLevel::High :
                               (hit.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
            if (r == gmc::RiskLevel::High) ++totalHigh;
            else if (r == gmc::RiskLevel::Warn) ++totalWarn;
            else ++totalInfo;
            std::string src = CleanWide(hit.sourceLabel);
            std::string item = CleanSensitiveField(gmc::WideToUtf8(hit.itemName));
            std::string reason = CleanSensitiveField(hit.reason);
            std::string ts = CleanField(hit.timestamp);
            std::string tsSuffix = (!ts.empty() && reason.find(ts) == std::string::npos)
                ? (" (" + ts + ")") : "";
            EmitLine(report, ColorForRisk(r),
                     "  [" + gmc::RiskLevelToString(r) + "] [" + src + "] " +
                     item + " — " + reason + tsSuffix);
            if (!hit.path.empty()) {
                EmitLine(report, gmc::Color::Gray, "      " + CleanSensitiveField(gmc::WideToUtf8(hit.path)));
            }
            pushTimeline(ts, r, src, item + " — " + reason);
        };
        if (tm.findings.empty() && ex.tamperFindings.empty()) {
            EmitLine(report, (tm.warnings.empty() && (!opts.skipForensics || ex.warnings.empty())) ? gmc::Color::Green : gmc::Color::Yellow,
                     "  Признаков очистки/отключения служб не обнаружено.");
        } else {
            for (const auto& hit : tm.findings) printTamperHit(hit);
            for (const auto& hit : ex.tamperFindings) printTamperHit(hit);
        }
    }

    // 7. Полная проверка всех локальных и съёмных дисков (после [8]/[9] ради снижения шума USN)
    if (opts.skipDrives) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [7] Полная проверка всех дисков отключена (--no-drives).");
    } else {
        EmitLine(report, gmc::Color::Cyan, "\n[7] Проверка всех дисков (база читов и маркеров; выполняется после [8]/[9] для снижения шума USN)");
        auto drv = gmc::ScanAllDrivesForCheats(exeDir, diskScanRoot);
        std::ostringstream dInfo;
        dInfo << "  Проверенные диски: ";
        for (size_t i = 0; i < drv.drivesScanned.size(); ++i) {
            if (i > 0) dInfo << ", ";
            dInfo << CleanWide(drv.drivesScanned[i]);
        }
        dInfo << " | просмотрено объектов: " << drv.entriesVisited;
        EmitLine(report, gmc::Color::Gray, dInfo.str());
        if (drv.truncated) {
            const std::string msg = "Полный обход дисков усечён (достигнут лимит объектов или времени).";
            EmitLine(report, gmc::Color::Yellow, "  [!] " + msg);
            recordWarning(msg);
        }
        for (const auto& w : drv.warnings) {
            EmitLine(report, gmc::Color::Yellow, "  [!] " + CleanField(w));
            recordWarning("Проверка дисков: " + w);
        }
        if (drv.findings.empty()) {
            EmitLine(report, (drv.warnings.empty() && !drv.truncated) ? gmc::Color::Green : gmc::Color::Yellow,
                     drv.truncated
                         ? "  В просмотренной части дисков совпадений по базе читов не найдено."
                         : "  Совпадений по базе читов на дисках не найдено.");
        } else {
            for (const auto& hit : drv.findings) {
                gmc::RiskLevel r = gmc::RiskLevel::Info;
                if (hit.riskLevel >= 2) { r = gmc::RiskLevel::High; ++totalHigh; }
                else if (hit.riskLevel == 1) { r = gmc::RiskLevel::Warn; ++totalWarn; }
                else { ++totalInfo; }
                EmitLine(report, ColorForRisk(r),
                         "  [" + gmc::RiskLevelToString(r) + "] " + CleanWide(hit.name) +
                         " (" + CleanWide(hit.folderLabel) + ") — " + CleanSensitiveField(hit.reason));
                EmitLine(report, gmc::Color::Gray, "      Путь: " + CleanWide(hit.path));
                if (!hit.isDirectory && !hit.sha256.empty()) {
                    EmitLine(report, gmc::Color::Gray, "      SHA-256: " + CleanField(hit.sha256));
                }
            }
        }
    }

    // 10. Аккаунты Steam (твинки)
    if (opts.skipSteamAccounts) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [10] Проверка аккаунтов Steam отключена (--no-steam-accounts).");
    } else {
        EmitLine(report, gmc::Color::Cyan, "\n[10] Аккаунты Steam на этом ПК (config\\loginusers.vdf)");
        auto accs = gmc::ScanSteamAccounts(steamPath);
        if (accs.empty()) {
            EmitLine(report, gmc::Color::Gray, "  Записей в loginusers.vdf не найдено.");
        } else {
            EmitLine(report, gmc::Color::Default, "  Найдено аккаунтов: " + std::to_string(accs.size()));
            for (const auto& a : accs) {
                ++totalInfo;
                std::ostringstream line;
                line << "  [INFO] " << CleanField(a.steamId64)
                     << " | " << CleanField(a.personaName)
                     << " (login: " << MaskAccountName(a.accountName) << ")";
                if (a.mostRecent) line << " [текущий]";
                if (!a.lastLogin.empty()) line << " | вход: " << CleanField(a.lastLogin);
                EmitLine(report, gmc::Color::Cyan, line.str());
                pushTimeline(a.lastLogin, gmc::RiskLevel::Info, "Steam", a.steamId64 + " (" + a.personaName + ")");
            }
        }
    }

    // 11. Таймлайн (последние 30 минут)
    if (opts.skipTimeline) {
        EmitLine(report, gmc::Color::Yellow,
                 "\n[SKIPPED] [11] Таймлайн (последние 30 минут) отключён (--no-timeline).");
    } else {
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
    const bool isIncomplete = incomplete || hadErrors;
    EmitLine(report, gmc::Color::Cyan, "\n========================================================");
    std::ostringstream summary;
    summary << "ИТОГО: HIGH=" << totalHigh
            << " | WARN=" << totalWarn
            << " | INFO=" << totalInfo
            << " | OK=" << totalOk
            << " | WL_SUPPRESSED=" << suppressedWhitelistCount;
    gmc::Color summaryColor = gmc::Color::Green;
    if (totalHigh > 0) summaryColor = gmc::Color::Red;
    else if (totalWarn > 0 || isIncomplete) summaryColor = gmc::Color::Yellow;
    else if (totalInfo > 0) summaryColor = gmc::Color::Cyan;
    EmitLine(report, summaryColor, summary.str());

    if (wlLoaded) {
        EmitLine(report, whitelist.warnings.empty() ? gmc::Color::Gray : gmc::Color::Yellow,
                 "Активный белый список: " + activeWhitelistPathUtf8 +
                 " | SHA-256: " + (whitelist.fileSha256.empty() ? "не вычислен" : whitelist.fileSha256) +
                 " | предупреждений: " + std::to_string(whitelist.warnings.size()) +
                 " | подавлено записей: " + std::to_string(suppressedWhitelistCount));
    }
    if (isIncomplete) {
        EmitLine(report, gmc::Color::Yellow,
                 "Ограничения проверки: пропущенных разделов/флагов=" + std::to_string(skippedSections.size()) +
                 " | предупреждений/ошибок сканирования=" + std::to_string(scanWarnings.size()));
    }

    if (totalHigh > 0) {
        EmitLine(report, gmc::Color::Red, "Есть элементы высокого риска — проверьте пути, подписи и SHA-256 вручную.");
        if (isIncomplete) {
            EmitLine(report, gmc::Color::Yellow,
                     "НЕПОЛНАЯ ПРОВЕРКА / ОГРАНИЧЕНИЯ — часть разделов была пропущена или завершилась с предупреждениями/ошибками.");
        }
    } else if (totalWarn > 0) {
        EmitLine(report, gmc::Color::Yellow, "Критических находок нет, но есть элементы с предупреждением (WARN).");
        if (isIncomplete) {
            EmitLine(report, gmc::Color::Yellow,
                     "НЕПОЛНАЯ ПРОВЕРКА / ОГРАНИЧЕНИЯ — часть разделов была пропущена или завершилась с предупреждениями/ошибками.");
        }
    } else if (isIncomplete) {
        EmitLine(report, gmc::Color::Yellow,
                 "НЕПОЛНАЯ ПРОВЕРКА / ОГРАНИЧЕНИЯ — зелёный вердикт недоступен (пропущены проверки, нет прав/процесса/базы или были предупреждения/ошибки).");
    } else if (totalInfo > 0) {
        EmitLine(report, gmc::Color::Cyan, "Подозрительных DLL не обнаружено (полная проверка; есть информационные записи INFO).");
    } else {
        EmitLine(report, gmc::Color::Green, "Подозрительных DLL не обнаружено (полная проверка завершена без ограничений).");
    }

    std::string bodyForHash;
    AppendLengthPrefixed(bodyForHash, "version", gmc::kAppVersionAscii);
    AppendLengthPrefixed(bodyForHash, "sessionCode", opts.sessionCode);
    AppendLengthPrefixed(bodyForHash, "selfSha256", selfSha256);
    AppendLengthPrefixed(bodyForHash, "isAdmin", isAdmin ? "1" : "0");
    AppendLengthPrefixed(bodyForHash, "incomplete", isIncomplete ? "1" : "0");
    AppendLengthPrefixed(bodyForHash, "overridesCount", std::to_string(activeOverrides.size()));
    for (size_t i = 0; i < activeOverrides.size(); ++i) {
        AppendLengthPrefixed(bodyForHash, "override[" + std::to_string(i) + "]", activeOverrides[i]);
    }
    AppendLengthPrefixed(bodyForHash, "skippedCount", std::to_string(skippedSections.size()));
    for (size_t i = 0; i < skippedSections.size(); ++i) {
        AppendLengthPrefixed(bodyForHash, "skipped[" + std::to_string(i) + "]", skippedSections[i]);
    }
    AppendLengthPrefixed(bodyForHash, "warningsCount", std::to_string(scanWarnings.size()));
    for (size_t i = 0; i < scanWarnings.size(); ++i) {
        AppendLengthPrefixed(bodyForHash, "warning[" + std::to_string(i) + "]", scanWarnings[i]);
    }
    AppendLengthPrefixed(bodyForHash, "whitelistLoaded", wlLoaded ? "1" : "0");
    AppendLengthPrefixed(bodyForHash, "whitelistPath", activeWhitelistPathUtf8);
    AppendLengthPrefixed(bodyForHash, "whitelistSha256", whitelist.fileSha256);
    AppendLengthPrefixed(bodyForHash, "whitelistWarningsCount", std::to_string(whitelist.warnings.size()));
    for (size_t i = 0; i < whitelist.warnings.size(); ++i) {
        AppendLengthPrefixed(bodyForHash, "whitelistWarning[" + std::to_string(i) + "]", whitelist.warnings[i]);
    }
    AppendLengthPrefixed(bodyForHash, "whitelistSuppressed", std::to_string(suppressedWhitelistCount));
    AppendLengthPrefixed(bodyForHash, "baselineLoaded", baseline.loaded ? "1" : "0");
    AppendLengthPrefixed(bodyForHash, "baselineBranch", branchInfo.branch);
    AppendLengthPrefixed(bodyForHash, "baselineSha256", baseline.sha256);
    AppendLengthPrefixed(bodyForHash, "reportBody", report.str());

    const std::string reportChecksum = gmc::ComputeBufferSha256(bodyForHash.data(), bodyForHash.size());
    if (!reportChecksum.empty()) {
        EmitLine(report, gmc::Color::Gray, "Контрольная сумма отчёта (SHA-256): " + reportChecksum);
        EmitLine(report, gmc::Color::Gray,
                 "Примечание: локальный SHA-256 без ключа выявляет только случайные правки. "
                 "Без внешней сверки с доверенным selfSha256 и кодом сессии (nonce) он не защищает от подмены или пересборки на ПК администратора.");
    } else {
        hadErrors = true;
        incomplete = true;
        EmitLine(report, gmc::Color::Red, "[!] Не удалось вычислить контрольную сумму отчёта (SHA-256).");
    }

    if (!opts.outputPath.empty()) {
        const std::string reportUtf8 = report.str();
        std::string content;
        const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
        content.reserve(sizeof(bom) + reportUtf8.size());
        content.append(reinterpret_cast<const char*>(bom), sizeof(bom));
        content += reportUtf8;

        std::string writeError;
        if (gmc::WriteFileSafe(opts.outputPath, content.data(), content.size(), true, writeError)) {
            gmc::PrintColored(gmc::Color::Gray, "Отчёт сохранён: " + CleanWide(opts.outputPath) + "\n");
        } else {
            hadErrors = true;
            incomplete = true;
            gmc::PrintColored(gmc::Color::Red,
                "Не удалось сохранить отчёт: " + CleanWide(opts.outputPath) +
                (writeError.empty() ? "" : (" — " + CleanField(writeError))) + "\n");
        }
    }

    int exitCode = 0;
    if (totalHigh > 0) {
        exitCode = 1;
    } else if (totalWarn > 0) {
        exitCode = 2;
    } else if (incomplete || hadErrors) {
        exitCode = 3;
    }

    if (IsLaunchedInOwnConsole()) {
        gmc::PrintColored(gmc::Color::Gray, "\nНажмите Enter для выхода...");
        std::string dummy;
        std::getline(std::cin, dummy);
    }

    return exitCode;
}
