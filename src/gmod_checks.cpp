#include "gmod_checks.hpp"
#include "cheats_db.hpp"
#include "signature.hpp"
#include "utils.hpp"

#include <windows.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace gmc {

namespace {

namespace fs = std::filesystem;

void ScanRootProxyDlls(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(gameRoot, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) {
            ec.clear();
            continue;
        }
        std::wstring ext = ToLower(entry.path().extension().wstring());
        if (ext != L".dll" && ext != L".asi" && ext != L".flt" && ext != L".pyd") continue;

        std::wstring fullPath = NormalizePath(entry.path().wstring());
        std::wstring name = entry.path().filename().wstring();
        SignatureInfo sig = VerifyFileSignature(fullPath);
        std::string hash = ComputeFileSha256(fullPath);

        GmodDeepFinding f;
        f.sourceLabel = L"RootDLL";
        f.itemName = name;
        f.path = fullPath;
        f.sha256 = hash;
        f.riskLevel = sig.IsValid() ? 1 : 2;
        f.reason = "Сторонняя DLL/модуль в корне папки Garry's Mod (возможный DLL hijacking / proxy) · " +
                   SignatureStatusToString(sig);
        if (!sig.IsValid()) {
            NonLuaArtifactInfo rt = InspectNonLuaArtifact(fullPath, false);
            std::string tags = rt.FormatTags();
            if (!tags.empty()) f.reason += " · [" + tags + "]";
            if (rt.hasCheatApiCombo) f.reason += " · " + rt.traitSummary;
        }
        res.findings.push_back(std::move(f));
    }
}

void ScanDataFolder(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    fs::path dataDir = fs::path(gameRoot) / L"garrysmod\\data";
    std::error_code ec;
    if (!fs::exists(dataDir, ec) || !fs::is_directory(dataDir, ec)) return;

    size_t visited = 0;
    fs::recursive_directory_iterator it(dataDir, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;

    while (it != end && visited < 5000) {
        ++visited;
        const auto& entry = *it;
        if (it.depth() >= 3) it.disable_recursion_pending();

        std::wstring name = entry.path().filename().wstring();
        std::wstring stem = entry.path().stem().wstring();
        std::wstring ext = ToLower(entry.path().extension().wstring());
        std::wstring fullPath = NormalizePath(entry.path().wstring());
        bool isDir = entry.is_directory(ec);
        ec.clear();
        if (!isDir && (ext == L".png" || ext == L".jpg" || ext == L".jpeg" || ext == L".vtf" ||
                       ext == L".vmt" || ext == L".wav" || ext == L".mp3" || ext == L".ogg" ||
                       ext == L".webp" || ext == L".gif" || ext == L".bmp")) {
            it.increment(ec);
            ec.clear();
            continue;
        }
        CheatMatchResult m = MatchCheatIndicators(isDir ? name : stem);

        if (m.HasStrongCheat() || !m.strongKeywords.empty()) {
            GmodDeepFinding f;
            f.sourceLabel = L"Data";
            f.itemName = name;
            f.path = fullPath;
            f.riskLevel = m.HasStrongCheat() ? 2 : 1;
            f.reason = std::string(isDir ? "Папка" : "Конфиг/файл") +
                       " в garrysmod\\data совпадает с базой читов · " + m.FormatSummary();
            res.findings.push_back(std::move(f));
        }

        it.increment(ec);
        ec.clear();
    }
}

void ScanConfigFiles(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    const std::vector<std::wstring> cfgs = {
        L"garrysmod\\cfg\\autoexec.cfg",
        L"garrysmod\\cfg\\config.cfg"
    };

    const std::vector<std::string> kSuspCmds = {
        "lua_openscript_cl",
        "lua_run_cl",
        "sv_allowcslua",
        "mat_wireframe",
        "r_drawothermodels",
        "exechack",
        "ignitecheat",
        "gmloader",
        "aoshax",
        "memoriam",
        "propware",
        "chieftain"
    };

    for (const auto& rel : cfgs) {
        std::wstring fullPath = NormalizePath((fs::path(gameRoot) / rel).wstring());
        std::ifstream file(fullPath);
        if (!file.is_open()) continue;

        std::string line;
        size_t lineNo = 0;
        size_t hits = 0;
        while (std::getline(file, line) && hits < 10) {
            ++lineNo;
            std::string lower = ToLowerAscii(line);
            for (const auto& needle : kSuspCmds) {
                if (lower.find(needle) != std::string::npos) {
                    ++hits;
                    GmodDeepFinding f;
                    f.sourceLabel = L"Config";
                    f.itemName = fs::path(fullPath).filename().wstring() + L":" + std::to_wstring(lineNo);
                    f.path = fullPath;
                    f.riskLevel = (needle == "lua_openscript_cl" || needle == "lua_run_cl" || needle == "sv_allowcslua") ? 2 : 1;
                    f.reason = "Подозрительная строка (" + needle + "): " + (line.size() > 120 ? line.substr(0, 120) : line);
                    res.findings.push_back(std::move(f));
                    break;
                }
            }
        }
    }
}

void ScanLuaSuspiciousDirs(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    const std::vector<std::wstring> dirs = {
        L"garrysmod\\lua\\autorun\\client",
        L"garrysmod\\lua\\includes\\modules"
    };
    std::error_code ec;
    for (const auto& rel : dirs) {
        fs::path fullDir = fs::path(gameRoot) / rel;
        if (!fs::exists(fullDir, ec) || !fs::is_directory(fullDir, ec)) continue;

        for (const auto& entry : fs::directory_iterator(fullDir, fs::directory_options::skip_permission_denied, ec)) {
            if (!entry.is_regular_file(ec)) {
                ec.clear();
                continue;
            }
            std::wstring name = entry.path().filename().wstring();
            std::wstring stem = entry.path().stem().wstring();
            std::wstring fullPath = NormalizePath(entry.path().wstring());
            CheatMatchResult m = MatchCheatIndicators(stem);

            if (m.HasStrongCheat() || !m.strongKeywords.empty() || !m.shortNames.empty()) {
                GmodDeepFinding f;
                f.sourceLabel = L"Lua";
                f.itemName = name;
                f.path = fullPath;
                f.sha256 = ComputeFileSha256(fullPath);
                f.riskLevel = m.HasStrongCheat() ? 2 : 1;
                f.reason = "Подозрительный скрипт в " + WideToUtf8(rel) + " · " + m.FormatSummary();
                res.findings.push_back(std::move(f));
            }
        }
    }
}

void ScanGameLogs(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    const std::vector<std::wstring> logs = {
        L"garrysmod\\console.log",
        L"chromium.log"
    };
    const std::vector<std::string> kMarkers = {
        "lua_openscript_cl",
        "exechack", "ignitecheat", "gmloader", "exloader",
        "aoshax", "memoriam", "chieftain", "fenixmulti",
        "propware", "citizenhack", "zepamgmod", "nightware",
        "yougame.biz", "brokencore.club", "unknowncheats.me"
    };

    for (const auto& rel : logs) {
        std::wstring fullPath = NormalizePath((fs::path(gameRoot) / rel).wstring());
        std::ifstream file(fullPath, std::ios::binary);
        if (!file.is_open()) continue;

        file.seekg(0, std::ios::end);
        std::streamoff size = file.tellg();
        if (size <= 0) continue;
        std::streamoff readLen = std::min<std::streamoff>(size, 2 * 1024 * 1024);
        file.seekg(size - readLen, std::ios::beg);

        std::string buf(static_cast<size_t>(readLen), '\0');
        file.read(&buf[0], readLen);
        std::string lower = ToLowerAscii(buf);

        size_t hits = 0;
        for (const auto& mk : kMarkers) {
            if (lower.find(mk) != std::string::npos && hits < 8) {
                ++hits;
                GmodDeepFinding f;
                f.sourceLabel = L"Log";
                f.itemName = fs::path(fullPath).filename().wstring();
                f.path = fullPath;
                f.riskLevel = (mk == "lua_openscript_cl") ? 1 : 2;
                f.reason = "В логе игры найден маркер «" + mk + "»";
                res.findings.push_back(std::move(f));
            }
        }
    }
}

} // namespace

GmodDeepScanResult ScanGmodDeepArtifacts(
    const std::wstring& gameRoot,
    const std::vector<uint32_t>& gmodPids
) {
    GmodDeepScanResult res;

    if (!gameRoot.empty() && DirectoryExists(gameRoot)) {
        ScanRootProxyDlls(gameRoot, res);
        ScanDataFolder(gameRoot, res);
        ScanConfigFiles(gameRoot, res);
        ScanLuaSuspiciousDirs(gameRoot, res);
        ScanGameLogs(gameRoot, res);
    }

    // Проверка аргументов командной строки запущенного gmod.exe
    for (uint32_t pid : gmodPids) {
        std::wstring cmd = ReadRemoteProcessCommandLine(pid);
        if (cmd.empty()) continue;
        res.cmdLines.push_back("PID " + std::to_string(pid) + ": " + WideToUtf8(cmd));

        std::wstring lower = ToLower(cmd);
        if (lower.find(L"-insecure") != std::wstring::npos) {
            GmodDeepFinding f;
            f.sourceLabel = L"CmdLine";
            f.itemName = L"gmod.exe (PID " + std::to_wstring(pid) + L")";
            f.riskLevel = 1;
            f.reason = "Игра запущена с флагом -insecure (отключение VAC)";
            res.findings.push_back(std::move(f));
        }
        if (lower.find(L"-condebug") != std::wstring::npos) {
            GmodDeepFinding f;
            f.sourceLabel = L"CmdLine";
            f.itemName = L"gmod.exe (PID " + std::to_wstring(pid) + L")";
            f.riskLevel = 0;
            f.reason = "Включено логирование консоли (-condebug -> console.log)";
            res.findings.push_back(std::move(f));
        }
    }

    std::sort(res.findings.begin(), res.findings.end(), [](const GmodDeepFinding& a, const GmodDeepFinding& b) {
        if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
        return ToLower(a.itemName) < ToLower(b.itemName);
    });
    return res;
}

} // namespace gmc
