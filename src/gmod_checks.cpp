#include "gmod_checks.hpp"
#include "cheats_db.hpp"
#include "signature.hpp"
#include "utils.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <shellapi.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <unordered_set>

namespace gmc {

namespace {

namespace fs = std::filesystem;

constexpr size_t kMaxDataVisited = 5000;
constexpr size_t kMaxLuaVisited = 5000;
constexpr size_t kMaxConfigFileBytes = 2 * 1024 * 1024;
constexpr size_t kMaxConfigHitsPerFile = 25;
constexpr size_t kMaxConfigQueue = 32;
constexpr size_t kMaxLogHitsPerFile = 12;
constexpr int kMaxLuaDepth = 2;

bool IsReparsePointPath(const fs::path& p, std::error_code& ec) {
    ec.clear();
    fs::file_status st = fs::symlink_status(p, ec);
    if (!ec && fs::is_symlink(st)) {
        return true;
    }
    ec.clear();
    DWORD attrs = GetFileAttributesW(p.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::string TrimAscii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string DecodeConfigBytesToUtf8(const std::string& raw) {
    if (raw.size() >= 2 &&
        static_cast<unsigned char>(raw[0]) == 0xFF &&
        static_cast<unsigned char>(raw[1]) == 0xFE) {
        size_t chars = (raw.size() - 2) / 2;
        std::wstring ws;
        ws.reserve(chars);
        for (size_t i = 0; i < chars; ++i) {
            uint16_t lo = static_cast<unsigned char>(raw[2 + i * 2]);
            uint16_t hi = static_cast<unsigned char>(raw[3 + i * 2]);
            ws.push_back(static_cast<wchar_t>(lo | (hi << 8)));
        }
        return WideToUtf8(ws);
    }
    if (raw.size() >= 2 &&
        static_cast<unsigned char>(raw[0]) == 0xFE &&
        static_cast<unsigned char>(raw[1]) == 0xFF) {
        size_t chars = (raw.size() - 2) / 2;
        std::wstring ws;
        ws.reserve(chars);
        for (size_t i = 0; i < chars; ++i) {
            uint16_t hi = static_cast<unsigned char>(raw[2 + i * 2]);
            uint16_t lo = static_cast<unsigned char>(raw[3 + i * 2]);
            ws.push_back(static_cast<wchar_t>(lo | (hi << 8)));
        }
        return WideToUtf8(ws);
    }
    if (raw.size() >= 3 &&
        static_cast<unsigned char>(raw[0]) == 0xEF &&
        static_cast<unsigned char>(raw[1]) == 0xBB &&
        static_cast<unsigned char>(raw[2]) == 0xBF) {
        return raw.substr(3);
    }
    return raw;
}

std::string StripInlineCommentOutsideQuotes(const std::string& line) {
    bool inQuotes = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '"' && (i == 0 || line[i - 1] != '\\')) {
            inQuotes = !inQuotes;
        } else if (!inQuotes && c == '/' && i + 1 < line.size() && line[i + 1] == '/') {
            return line.substr(0, i);
        }
    }
    return line;
}

std::vector<std::string> SplitCommandsBySemicolon(const std::string& line) {
    std::vector<std::string> parts;
    std::string cur;
    bool inQuotes = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '"') {
            inQuotes = !inQuotes;
            cur.push_back(c);
        } else if (!inQuotes && c == ';') {
            std::string trimmed = TrimAscii(cur);
            if (!trimmed.empty()) {
                parts.push_back(std::move(trimmed));
            }
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    std::string trimmed = TrimAscii(cur);
    if (!trimmed.empty()) {
        parts.push_back(std::move(trimmed));
    }
    return parts;
}

std::vector<std::string> TokenizeConsoleCommand(const std::string& cmd) {
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < cmd.size()) {
        while (i < cmd.size() && std::isspace(static_cast<unsigned char>(cmd[i]))) {
            ++i;
        }
        if (i >= cmd.size()) break;

        std::string tok;
        if (cmd[i] == '"') {
            ++i;
            while (i < cmd.size() && cmd[i] != '"') {
                tok.push_back(cmd[i++]);
            }
            if (i < cmd.size() && cmd[i] == '"') ++i;
        } else {
            while (i < cmd.size() && !std::isspace(static_cast<unsigned char>(cmd[i]))) {
                tok.push_back(cmd[i++]);
            }
        }
        tokens.push_back(std::move(tok));
    }
    return tokens;
}

bool TryParseDoubleValue(const std::string& s, double& outVal) {
    std::string trimmed = TrimAscii(s);
    if (trimmed.empty()) return false;
    char* endPtr = nullptr;
    double d = std::strtod(trimmed.c_str(), &endPtr);
    if (endPtr == trimmed.c_str() || *endPtr != '\0') {
        return false;
    }
    outVal = d;
    return true;
}

bool IsSafeExecCfgRef(const std::wstring& ref) {
    if (ref.empty()) return false;
    if (ref.find(L':') != std::wstring::npos) return false;
    if (ref.front() == L'\\' || ref.front() == L'/') return false;
    if (ref.find(L"..") != std::wstring::npos) return false;
    for (wchar_t ch : ref) {
        if (ch < 0x20 || ch == 0x7F) return false;
    }
    return true;
}

std::wstring QueryProcessExeBaseName(uint32_t pid) {
    UniqueHandle hProc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!hProc) {
        return {};
    }
    for (size_t cap = MAX_PATH * 4; cap <= 32768; cap *= 2) {
        std::wstring buf(cap, L'\0');
        DWORD len = static_cast<DWORD>(buf.size());
        if (QueryFullProcessImageNameW(hProc.Get(), 0, &buf[0], &len)) {
            return fs::path(std::wstring(buf.data(), len)).filename().wstring();
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            break;
        }
    }
    return {};
}

std::vector<std::wstring> FallbackSplitCommandLine(const std::wstring& cmd) {
    std::vector<std::wstring> args;
    size_t i = 0;
    while (i < cmd.size()) {
        while (i < cmd.size() && (cmd[i] == L' ' || cmd[i] == L'\t')) {
            ++i;
        }
        if (i >= cmd.size()) break;

        std::wstring tok;
        bool inQuotes = false;
        while (i < cmd.size()) {
            wchar_t c = cmd[i];
            if (c == L'"') {
                inQuotes = !inQuotes;
                ++i;
            } else if (!inQuotes && (c == L' ' || c == L'\t')) {
                break;
            } else {
                tok.push_back(c);
                ++i;
            }
        }
        args.push_back(std::move(tok));
    }
    return args;
}

void ScanRootProxyDlls(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    fs::path rootPath(gameRoot);
    std::error_code ec;
    fs::directory_iterator it(rootPath, fs::directory_options::skip_permission_denied, ec);
    if (ec) {
        res.warnings.push_back("Не удалось прочитать корневую папку игры: " + ec.message());
        return;
    }
    fs::directory_iterator end;

    while (it != end) {
        const fs::path entryPath = it->path();
        std::error_code entryEc;
        bool isReparse = IsReparsePointPath(entryPath, entryEc);
        bool isFile = it->is_regular_file(entryEc);
        if (entryEc) {
            res.warnings.push_back("Ошибка проверки файла в корне игры " + WideToUtf8(entryPath.wstring()) + ": " + entryEc.message());
            entryEc.clear();
        }

        if (isFile || isReparse) {
            std::wstring ext = ToLower(entryPath.extension().wstring());
            if (ext == L".dll" || ext == L".asi" || ext == L".flt" || ext == L".pyd" ||
                ext == L".mix" || ext == L".m3d" || ext == L".ocx") {
                std::wstring fullPath = NormalizePath(entryPath.wstring());
                std::wstring name = entryPath.filename().wstring();
                SignatureInfo sig = VerifyFileSignature(fullPath);
                std::string hash = isFile ? ComputeFileSha256(fullPath) : "";

                GmodDeepFinding f;
                f.sourceLabel = L"RootDLL";
                f.itemName = name;
                f.path = fullPath;
                f.sha256 = hash;
                f.riskLevel = sig.IsValid() ? 1 : 2;
                f.reason = "Сторонняя DLL/модуль в корне папки Garry's Mod (возможный DLL hijacking / proxy) · " +
                           SignatureStatusToString(sig);

                if (isReparse) {
                    f.riskLevel = 2;
                    f.reason += " · Является символической ссылкой / reparse point";
                    res.warnings.push_back("Обнаружен symlink/reparse point в корне игры: " + WideToUtf8(fullPath));
                } else if (sig.IsValid()) {
                    bool isValveOrMs = IsSignerMatchingPublisher(sig.signerName, L"valve") ||
                                       IsSignerMatchingPublisher(sig.signerName, L"microsoft");
                    if (!isValveOrMs) {
                        f.riskLevel = std::max(f.riskLevel, 1);
                        f.reason += " · Издатель не Valve/Microsoft";
                    }
                }

                if (!sig.IsValid() && isFile) {
                    PeMetadata pe = ReadPeMetadata(fullPath);
                    if (pe.isValidPe && !pe.pdbPath.empty()) {
                        CheatMatchResult pdbM = MatchCheatIndicators(pe.pdbPath);
                        if (pdbM.HasStrongSignal()) {
                            f.riskLevel = 2;
                            f.reason += " · PDB: " + SanitizeSingleLine(WideToUtf8(pe.pdbPath));
                        }
                    }
                    NonLuaArtifactInfo rt = InspectNonLuaArtifact(fullPath, false);
                    std::string tags = rt.FormatTags();
                    if (!tags.empty()) f.reason += " · [" + tags + "]";
                    if (rt.hasCheatApiCombo) f.reason += " · " + rt.traitSummary;
                }
                res.findings.push_back(std::move(f));
            }
        }

        it.increment(ec);
        if (ec) {
            res.warnings.push_back("Ошибка обхода корня игры: " + ec.message());
            ec.clear();
        }
    }
}

void ScanDataFolder(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    fs::path dataDir = fs::path(gameRoot) / L"garrysmod\\data";
    std::error_code ec;
    if (!fs::exists(dataDir, ec)) {
        if (ec) {
            res.warnings.push_back("Ошибка доступа к garrysmod\\data: " + ec.message());
        }
        return;
    }
    if (IsReparsePointPath(dataDir, ec)) {
        res.warnings.push_back("Папка garrysmod\\data является reparse point (пропущено)");
        return;
    }
    if (!fs::is_directory(dataDir, ec)) return;

    size_t visited = 0;
    fs::recursive_directory_iterator it(dataDir, fs::directory_options::skip_permission_denied, ec);
    if (ec) {
        res.warnings.push_back("Не удалось открыть garrysmod\\data: " + ec.message());
        return;
    }
    fs::recursive_directory_iterator end;

    while (it != end) {
        if (visited >= kMaxDataVisited) {
            res.warnings.push_back("Сканирование garrysmod\\data ограничено лимитом 5000 записей (часть файлов пропущена)");
            break;
        }
        ++visited;

        const fs::path entryPath = it->path();
        if (it.depth() >= 3) {
            it.disable_recursion_pending();
        }

        std::error_code entryEc;
        if (IsReparsePointPath(entryPath, entryEc)) {
            res.warnings.push_back("Reparse point в garrysmod\\data пропущен: " + WideToUtf8(entryPath.wstring()));
            it.disable_recursion_pending();
            it.increment(ec);
            if (ec) {
                res.warnings.push_back("Ошибка обхода garrysmod\\data: " + ec.message());
                ec.clear();
            }
            continue;
        }

        std::wstring name = entryPath.filename().wstring();
        std::wstring stem = entryPath.stem().wstring();
        std::wstring ext = ToLower(entryPath.extension().wstring());
        std::wstring fullPath = NormalizePath(entryPath.wstring());
        bool isDir = it->is_directory(entryEc);
        if (entryEc) {
            res.warnings.push_back("Ошибка чтения записи в garrysmod\\data (" + WideToUtf8(entryPath.wstring()) + "): " + entryEc.message());
            entryEc.clear();
        }

        bool isMedia = !isDir && (ext == L".png" || ext == L".jpg" || ext == L".jpeg" || ext == L".vtf" ||
                                  ext == L".vmt" || ext == L".wav" || ext == L".mp3" || ext == L".ogg" ||
                                  ext == L".webp" || ext == L".gif" || ext == L".bmp");
        if (!isMedia) {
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
        }

        it.increment(ec);
        if (ec) {
            res.warnings.push_back("Ошибка обхода garrysmod\\data: " + ec.message());
            ec.clear();
        }
    }
}

void InspectConfigCommand(
    const std::string& cmdText,
    const std::wstring& fullPath,
    size_t lineNo,
    bool allowExecFollow,
    const std::wstring& cfgRootNorm,
    std::deque<std::wstring>& queue,
    std::unordered_set<std::wstring>& visitedFiles,
    size_t& hits,
    GmodDeepScanResult& res
) {
    static const std::vector<std::string> kCheatBrandMarkers = {
        "exechack", "ignitecheat", "gmloader", "aoshax",
        "memoriam", "propware", "chieftain"
    };

    std::vector<std::string> subCmds = SplitCommandsBySemicolon(cmdText);
    for (const auto& sub : subCmds) {
        if (hits >= kMaxConfigHitsPerFile) {
            return;
        }
        std::vector<std::string> tokens = TokenizeConsoleCommand(sub);
        if (tokens.empty()) continue;

        std::string head = ToLowerAscii(tokens[0]);

        // Разворачиваем содержимое bind/alias (третий аргумент)
        if (head == "bind" && tokens.size() >= 3) {
            InspectConfigCommand(tokens[2], fullPath, lineNo, false, cfgRootNorm, queue, visitedFiles, hits, res);
            continue;
        }
        if (head == "alias" && tokens.size() >= 3) {
            InspectConfigCommand(tokens[2], fullPath, lineNo, false, cfgRootNorm, queue, visitedFiles, hits, res);
            continue;
        }

        // Следуем за exec <file.cfg> внутри garrysmod\cfg
        if (allowExecFollow && head == "exec" && tokens.size() >= 2) {
            std::wstring refW = Utf8ToWide(tokens[1]);
            std::replace(refW.begin(), refW.end(), L'/', L'\\');
            if (IsSafeExecCfgRef(refW)) {
                fs::path candidate = fs::path(cfgRootNorm) / refW;
                if (candidate.extension().empty()) {
                    candidate += L".cfg";
                }
                std::wstring normCand = NormalizePath(candidate.wstring());
                if (StartsWithInsensitive(normCand, cfgRootNorm + L"\\")) {
                    std::wstring relCand = L"garrysmod\\cfg\\" + normCand.substr(cfgRootNorm.size() + 1);
                    std::wstring relKey = ToLower(relCand);
                    if (visitedFiles.size() < kMaxConfigQueue && visitedFiles.insert(relKey).second) {
                        queue.push_back(relCand);
                    }
                }
            }
        }

        bool flagged = false;
        int risk = 1;
        std::string label;

        if (head == "lua_openscript_cl" || head == "lua_run_cl") {
            flagged = true;
            risk = 2;
            label = head;
        } else if (head == "sv_allowcslua" && tokens.size() >= 2) {
            double val = 0.0;
            if (TryParseDoubleValue(tokens[1], val) && val != 0.0) {
                flagged = true;
                risk = 2;
                label = "sv_allowcslua " + tokens[1];
            }
        } else if (head == "mat_wireframe" && tokens.size() >= 2) {
            double val = 0.0;
            if (TryParseDoubleValue(tokens[1], val) && val != 0.0) {
                flagged = true;
                risk = 1;
                label = "mat_wireframe " + tokens[1];
            }
        } else if (head == "r_drawothermodels" && tokens.size() >= 2) {
            double val = 0.0;
            if (TryParseDoubleValue(tokens[1], val) && val != 0.0 && val != 1.0) {
                flagged = true;
                risk = 1;
                label = "r_drawothermodels " + tokens[1];
            }
        } else {
            std::string subLower = ToLowerAscii(sub);
            for (const auto& brand : kCheatBrandMarkers) {
                if (subLower.find(brand) != std::string::npos) {
                    flagged = true;
                    risk = 1;
                    label = brand;
                    break;
                }
            }
        }

        if (flagged) {
            ++hits;
            GmodDeepFinding f;
            f.sourceLabel = L"Config";
            f.itemName = fs::path(fullPath).filename().wstring() + L":" + std::to_wstring(lineNo);
            f.path = fullPath;
            f.riskLevel = risk;
            f.reason = "Подозрительная команда (" + SanitizeSingleLine(label) + "): " +
                       TruncateUtf8Safe(SanitizeSingleLine(sub), 120);
            res.findings.push_back(std::move(f));
        }
    }
}

void ScanConfigFiles(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    const std::vector<std::wstring> initialFiles = {
        L"garrysmod\\cfg\\autoexec.cfg",
        L"garrysmod\\cfg\\config.cfg",
        L"garrysmod\\cfg\\valve.rc",
        L"garrysmod\\cfg\\mount.cfg",
        L"garrysmod\\gameinfo.txt"
    };

    const std::wstring cfgRootNorm = NormalizePath((fs::path(gameRoot) / L"garrysmod\\cfg").wstring());
    std::deque<std::wstring> queue;
    std::unordered_set<std::wstring> visited;

    for (const auto& rel : initialFiles) {
        if (visited.insert(ToLower(rel)).second) {
            queue.push_back(rel);
        }
    }

    while (!queue.empty()) {
        std::wstring rel = std::move(queue.front());
        queue.pop_front();

        fs::path fullFsPath = fs::path(gameRoot) / rel;
        std::wstring fullPath = NormalizePath(fullFsPath.wstring());
        std::error_code ec;
        if (!fs::exists(fullFsPath, ec) || !fs::is_regular_file(fullFsPath, ec)) {
            continue;
        }
        if (IsReparsePointPath(fullFsPath, ec)) {
            res.warnings.push_back("Конфиг является reparse point (пропущен): " + WideToUtf8(fullPath));
            continue;
        }

        uintmax_t fileSize = fs::file_size(fullFsPath, ec);
        if (ec) {
            res.warnings.push_back("Не удалось определить размер " + WideToUtf8(rel) + ": " + ec.message());
            continue;
        }
        if (fileSize > kMaxConfigFileBytes) {
            res.warnings.push_back("Файл " + WideToUtf8(rel) + " превышает лимит 2 МБ (пропущен)");
            continue;
        }
        if (fileSize == 0) {
            continue;
        }

        std::ifstream file(fullFsPath, std::ios::binary);
        if (!file.is_open()) {
            res.warnings.push_back("Не удалось открыть файл конфигурации: " + WideToUtf8(rel));
            continue;
        }

        std::string raw(static_cast<size_t>(fileSize), '\0');
        file.read(&raw[0], static_cast<std::streamsize>(fileSize));
        std::streamsize got = file.gcount();
        if (got <= 0) {
            if (file.bad()) {
                res.warnings.push_back("Ошибка чтения файла конфигурации: " + WideToUtf8(rel));
            }
            continue;
        }
        raw.resize(static_cast<size_t>(got));

        std::string text = DecodeConfigBytesToUtf8(raw);
        std::wstring ext = ToLower(fullFsPath.extension().wstring());
        std::wstring fnameLower = ToLower(fullFsPath.filename().wstring());
        bool allowExecFollow = (ext == L".cfg" || fnameLower == L"valve.rc");

        size_t lineNo = 0;
        size_t hits = 0;
        bool truncated = false;
        size_t pos = 0;
        while (pos < text.size()) {
            if (hits >= kMaxConfigHitsPerFile) {
                truncated = true;
                break;
            }
            size_t nl = text.find('\n', pos);
            std::string line = (nl == std::string::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
            pos = (nl == std::string::npos) ? text.size() : (nl + 1);
            if (!line.empty() && line.back() == '\r') {
                line.pop_back();
            }
            ++lineNo;

            std::string trimmed = TrimAscii(line);
            if (trimmed.empty() || trimmed.rfind("//", 0) == 0) {
                continue;
            }
            std::string cleaned = TrimAscii(StripInlineCommentOutsideQuotes(trimmed));
            if (cleaned.empty()) {
                continue;
            }

            InspectConfigCommand(cleaned, fullPath, lineNo, allowExecFollow, cfgRootNorm, queue, visited, hits, res);
        }

        if (truncated) {
            res.warnings.push_back("Файл " + WideToUtf8(rel) + ": превышен лимит находок (25), показаны первые 25");
        }
    }
}

void ScanLuaSuspiciousDirs(const std::wstring& gameRoot, GmodDeepScanResult& res) {
    const std::vector<std::wstring> dirs = {
        L"garrysmod\\lua\\autorun",
        L"garrysmod\\lua\\includes\\modules",
        L"garrysmod\\lua\\menu"
    };

    size_t visited = 0;
    for (const auto& rel : dirs) {
        fs::path fullDir = fs::path(gameRoot) / rel;
        std::error_code ec;
        if (!fs::exists(fullDir, ec)) {
            if (ec) {
                res.warnings.push_back("Ошибка доступа к " + WideToUtf8(rel) + ": " + ec.message());
            }
            continue;
        }
        if (IsReparsePointPath(fullDir, ec)) {
            res.warnings.push_back("Папка " + WideToUtf8(rel) + " является reparse point (пропущено)");
            continue;
        }
        if (!fs::is_directory(fullDir, ec)) continue;

        fs::recursive_directory_iterator it(fullDir, fs::directory_options::skip_permission_denied, ec);
        if (ec) {
            res.warnings.push_back("Не удалось открыть " + WideToUtf8(rel) + ": " + ec.message());
            continue;
        }
        fs::recursive_directory_iterator end;

        while (it != end) {
            if (visited >= kMaxLuaVisited) {
                res.warnings.push_back("Сканирование garrysmod\\lua ограничено лимитом 5000 записей (часть файлов пропущена)");
                return;
            }
            ++visited;

            if (it.depth() >= kMaxLuaDepth) {
                it.disable_recursion_pending();
            }

            const fs::path entryPath = it->path();
            std::error_code entryEc;
            if (IsReparsePointPath(entryPath, entryEc)) {
                res.warnings.push_back("Reparse point в " + WideToUtf8(rel) + " пропущен: " + WideToUtf8(entryPath.wstring()));
                it.disable_recursion_pending();
            } else if (it->is_regular_file(entryEc)) {
                std::wstring name = entryPath.filename().wstring();
                std::wstring stem = entryPath.stem().wstring();
                std::wstring fullPath = NormalizePath(entryPath.wstring());
                CheatMatchResult m = MatchCheatIndicators(stem);

                if (m.HasStrongCheat() || !m.strongKeywords.empty() || !m.shortNames.empty()) {
                    std::wstring relFile = MakeRelativePath(gameRoot, fullPath);
                    GmodDeepFinding f;
                    f.sourceLabel = L"Lua";
                    f.itemName = name;
                    f.path = fullPath;
                    f.sha256 = ComputeFileSha256(fullPath);
                    f.riskLevel = m.HasStrongCheat() ? 2 : 1;
                    f.reason = "Подозрительный скрипт (" + WideToUtf8(relFile) + ") · " + m.FormatSummary();
                    res.findings.push_back(std::move(f));
                }
            } else if (entryEc) {
                res.warnings.push_back("Ошибка чтения записи в " + WideToUtf8(rel) + ": " + entryEc.message());
            }

            it.increment(ec);
            if (ec) {
                res.warnings.push_back("Ошибка обхода " + WideToUtf8(rel) + ": " + ec.message());
                ec.clear();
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
        "require(",
        "exechack", "ignitecheat", "gmloader", "exloader",
        "aoshax", "memoriam", "chieftain", "fenixmulti",
        "propware", "citizenhack", "zepamgmod", "nightware",
        "yougame.biz", "brokencore.club", "unknowncheats.me"
    };

    for (const auto& rel : logs) {
        fs::path fullFsPath = fs::path(gameRoot) / rel;
        std::wstring fullPath = NormalizePath(fullFsPath.wstring());
        std::error_code ec;
        if (!fs::exists(fullFsPath, ec) || !fs::is_regular_file(fullFsPath, ec)) {
            continue;
        }
        if (IsReparsePointPath(fullFsPath, ec)) {
            res.warnings.push_back("Лог является reparse point (пропущен): " + WideToUtf8(rel));
            continue;
        }

        std::ifstream file(fullFsPath, std::ios::binary);
        if (!file.is_open()) {
            res.warnings.push_back("Не удалось открыть лог игры: " + WideToUtf8(rel));
            continue;
        }

        file.seekg(0, std::ios::end);
        std::streamoff size = file.tellg();
        if (!file || size <= 0) {
            if (file.bad()) {
                res.warnings.push_back("Ошибка определения размера лога: " + WideToUtf8(rel));
            }
            continue;
        }

        const std::streamoff readLen = std::min<std::streamoff>(size, 2 * 1024 * 1024);
        const std::streamoff startOffset = (size > readLen) ? (size - readLen) : 0;
        file.clear();
        file.seekg(startOffset, std::ios::beg);
        if (!file) {
            res.warnings.push_back("Не удалось выполнить seekg (возможно, файл изменился/уменьшился): " + WideToUtf8(rel));
            continue;
        }

        std::string buf(static_cast<size_t>(readLen), '\0');
        file.read(&buf[0], readLen);
        std::streamsize got = file.gcount();
        if (got <= 0) {
            if (file.bad() || (!file.eof() && file.fail())) {
                res.warnings.push_back("Ошибка чтения лога игры: " + WideToUtf8(rel));
            }
            continue;
        }
        if (file.bad()) {
            res.warnings.push_back("Частичная ошибка чтения лога игры: " + WideToUtf8(rel));
        }
        buf.resize(static_cast<size_t>(got));

        std::string lower = ToLowerAscii(buf);
        size_t hits = 0;
        bool truncated = false;
        for (const auto& mk : kMarkers) {
            size_t foundPos = lower.find(mk);
            if (foundPos == std::string::npos) {
                continue;
            }
            if (hits >= kMaxLogHitsPerFile) {
                truncated = true;
                break;
            }
            ++hits;

            // Извлекаем безопасный фрагмент строки вокруг совпадения
            size_t lineStart = lower.rfind('\n', foundPos);
            lineStart = (lineStart == std::string::npos) ? 0 : (lineStart + 1);
            size_t lineEnd = lower.find('\n', foundPos);
            if (lineEnd == std::string::npos) lineEnd = buf.size();
            std::string snippet = buf.substr(lineStart, lineEnd - lineStart);
            snippet = TruncateUtf8Safe(SanitizeSingleLine(TrimAscii(snippet)), 120);

            GmodDeepFinding f;
            f.sourceLabel = L"Log";
            f.itemName = fullFsPath.filename().wstring();
            f.path = fullPath;
            f.riskLevel = (mk == "lua_openscript_cl" || mk == "require(") ? 1 : 2;
            f.reason = "В логе игры найден маркер «" + mk + "»";
            if (!snippet.empty()) {
                f.reason += ": " + snippet;
            }
            res.findings.push_back(std::move(f));
        }

        if (truncated) {
            res.warnings.push_back("В логе " + WideToUtf8(rel) + " превышен лимит находок (" +
                                   std::to_string(kMaxLogHitsPerFile) + "), часть маркеров пропущена");
        }
    }
}

void ScanCommandLines(const std::vector<uint32_t>& gmodPids, GmodDeepScanResult& res) {
    for (uint32_t pid : gmodPids) {
        std::wstring cmd = ReadRemoteProcessCommandLine(pid);
        if (cmd.empty()) {
            res.warnings.push_back("Не удалось прочитать командную строку процесса PID " + std::to_string(pid));
            continue;
        }
        res.cmdLines.push_back("PID " + std::to_string(pid) + ": " + SanitizeSingleLine(WideToUtf8(cmd)));

        std::vector<std::wstring> args;
        int argc = 0;
        LPWSTR* argv = CommandLineToArgvW(cmd.c_str(), &argc);
        auto freeArgv = MakeScopeExit([&]() {
            if (argv) {
                LocalFree(argv);
            }
        });

        if (argv && argc > 0) {
            args.reserve(static_cast<size_t>(argc));
            for (int i = 0; i < argc; ++i) {
                args.emplace_back(argv[i] ? argv[i] : L"");
            }
        } else {
            res.warnings.push_back("CommandLineToArgvW не сработал для PID " + std::to_string(pid) + ", использован резервный разбор");
            args = FallbackSplitCommandLine(cmd);
        }

        std::wstring exeBase;
        size_t startIdx = 1;
        if (!args.empty() && !args[0].empty() && args[0][0] != L'-') {
            exeBase = fs::path(args[0]).filename().wstring();
        } else {
            startIdx = 0;
        }
        if (exeBase.empty()) {
            exeBase = QueryProcessExeBaseName(pid);
        }
        if (exeBase.empty()) {
            exeBase = L"pid-" + std::to_wstring(pid);
        }
        const std::wstring itemLabel = exeBase + L" (PID " + std::to_wstring(pid) + L")";

        for (size_t i = startIdx; i < args.size(); ++i) {
            std::wstring arg = ToLower(args[i]);
            if (arg == L"-insecure") {
                GmodDeepFinding f;
                f.sourceLabel = L"CmdLine";
                f.itemName = itemLabel;
                f.riskLevel = 1;
                f.reason = "Игра запущена с флагом -insecure (отключение VAC)";
                res.findings.push_back(std::move(f));
            } else if (arg == L"-condebug") {
                GmodDeepFinding f;
                f.sourceLabel = L"CmdLine";
                f.itemName = itemLabel;
                f.riskLevel = 0;
                f.reason = "Включено логирование консоли (-condebug -> console.log)";
                res.findings.push_back(std::move(f));
            } else if (arg == L"-conlogfile") {
                std::string target = (i + 1 < args.size())
                    ? TruncateUtf8Safe(SanitizeSingleLine(WideToUtf8(args[i + 1])), 120)
                    : "";
                GmodDeepFinding f;
                f.sourceLabel = L"CmdLine";
                f.itemName = itemLabel;
                f.riskLevel = 0;
                f.reason = target.empty()
                    ? "Указан флаг -conlogfile без имени файла"
                    : ("Задан нестандартный файл лога консоли (-conlogfile " + target + ")");
                res.findings.push_back(std::move(f));
                if (i + 1 < args.size()) ++i;
            } else if (arg == L"-game") {
                if (i + 1 < args.size()) {
                    std::wstring gameVal = ToLower(args[i + 1]);
                    if (gameVal != L"garrysmod") {
                        GmodDeepFinding f;
                        f.sourceLabel = L"CmdLine";
                        f.itemName = itemLabel;
                        f.riskLevel = 1;
                        f.reason = "Игра запущена с нестандартным -game \"" +
                                   TruncateUtf8Safe(SanitizeSingleLine(WideToUtf8(args[i + 1])), 120) + "\"";
                        res.findings.push_back(std::move(f));
                    }
                    ++i;
                } else {
                    GmodDeepFinding f;
                    f.sourceLabel = L"CmdLine";
                    f.itemName = itemLabel;
                    f.riskLevel = 1;
                    f.reason = "Указан флаг -game без значения";
                    res.findings.push_back(std::move(f));
                }
            } else if (arg == L"-allowdebug") {
                GmodDeepFinding f;
                f.sourceLabel = L"CmdLine";
                f.itemName = itemLabel;
                f.riskLevel = 1;
                f.reason = "Игра запущена с флагом -allowdebug (режим отладки движка)";
                res.findings.push_back(std::move(f));
            } else if (arg == L"-tools") {
                GmodDeepFinding f;
                f.sourceLabel = L"CmdLine";
                f.itemName = itemLabel;
                f.riskLevel = 1;
                f.reason = "Игра запущена с флагом -tools (режим инструментов Source)";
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

    ScanCommandLines(gmodPids, res);

    std::sort(res.findings.begin(), res.findings.end(), [](const GmodDeepFinding& a, const GmodDeepFinding& b) {
        if (a.riskLevel != b.riskLevel) return a.riskLevel > b.riskLevel;
        return ToLower(a.itemName) < ToLower(b.itemName);
    });
    return res;
}

} // namespace gmc
