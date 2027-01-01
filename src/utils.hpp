#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace gmc {

enum class Color {
    Default,
    Green,
    Yellow,
    Red,
    Cyan,
    Gray,
    Magenta
};

// Конвертация строк между UTF-16 (WinAPI) и UTF-8 (консоль/отчёты)
std::string WideToUtf8(const std::wstring& wstr);
std::wstring Utf8ToWide(const std::string& str);

// Приведение к нижнему регистру (UTF-16 / ASCII)
std::wstring ToLower(std::wstring s);
std::string ToLowerAscii(std::string s);

// Инициализация защиты порядка загрузки DLL (SetDllDirectoryW(L"") + LOAD_LIBRARY_SEARCH_SYSTEM32)
void HardenDllSearchOrder();

// Нормализация пути (убирает \\?\, обрабатывает \\?\UNC\, убирает . / .. и дублирующиеся \)
std::wstring NormalizePath(const std::wstring& path);

// Канонизация пути на диске (с попыткой разрешения ссылок/short-names через GetFinalPathNameByHandleW)
std::wstring CanonicalizePath(const std::wstring& path);

// Проверка, является ли путь или любой из существующих компонентов reparse point (симлинк / junction)
bool HasReparsePoint(const std::wstring& path);

// Вычисление относительного пути внутри папки игры (например: bin\win64\SDL2.dll)
std::wstring MakeRelativePath(const std::wstring& gameRoot, const std::wstring& fullPath);

// Безопасная очистка недоверенных строк для консоли/отчётов (удаляет управляющие и bidi-символы, \x1b, \r, \n)
std::string SanitizeSingleLine(const std::string& s);
std::wstring SanitizeSingleLineW(const std::wstring& s);
std::string StripBidiAndControl(const std::string& s);
std::string TruncateUtf8Safe(const std::string& s, size_t maxBytes);
std::string RedactSensitiveText(const std::string& s);

// Безопасная запись файла (отказ для reparse points и не-дисковых устройств, атомарная замена, проверка записи)
bool WriteFileSafe(const std::wstring& filePath, const void* data, size_t size, bool allowOverwrite, std::string& outError);

// Проверка внешнего HTTPS-URL (опционально с обязательным хостом и префиксом пути)
bool IsSafeExternalHttpsUrl(const std::string& url, const std::wstring& requiredHost = L"", const std::wstring& requiredPathPrefix = L"");

// Проверка допустимости относительного пути в baseline (без .., drive letter, ADS, управляющих символов)
bool IsValidBaselineRelPath(const std::wstring& relPath);

// Проверка префикса без учёта регистра
bool StartsWithInsensitive(const std::wstring& value, const std::wstring& prefix);

// Проверка наличия подстроки без учёта регистра
bool ContainsInsensitive(const std::wstring& value, const std::wstring& needle);

// SHA-256 хэш файла (через Windows CNG / bcrypt). Возвращает hex в нижнем регистре или пустую строку при ошибке.
std::string ComputeFileSha256(const std::wstring& filePath, std::string* outError = nullptr);

// Проверка существования файла или папки
bool FileExists(const std::wstring& path);
bool DirectoryExists(const std::wstring& path);

// Папка, в которой лежит запущенный .exe чекера
std::wstring GetExecutableDirectory();

// Цветной вывод в консоль Windows
void PrintColored(Color color, const std::string& text);
void EnableConsoleColors();

// Попытка определить путь к Steam из реестра Windows (HKLM / HKCU)
std::wstring DetectSteamPath();
std::vector<std::wstring> DetectAllSteamPaths();

// Попытка найти папку Garry's Mod через Steam libraryfolders.vdf
std::wstring DetectGmodInstallPath(const std::wstring& steamPath);

// Информация о версии/ветке установленного Garry's Mod (public / dev / prerelease / x86-64)
struct GmodBranchInfo {
    std::string branch = "public";
    std::string buildId;
    std::string patchVersion;
    std::string verDate;
    std::string source;
    bool hasWin64 = false;
};

GmodBranchInfo DetectGmodBranch(const std::wstring& gameRoot);
std::string FormatBranchLabel(const GmodBranchInfo& info);

// Загрузка белого списка (SHA-256, <sha256>|<path>, или устаревшие записи только по пути; # — комментарии)
struct WhitelistPair {
    std::string sha256;
    std::wstring path;
};

struct Whitelist {
    std::vector<std::string> sha256Hashes;
    std::vector<WhitelistPair> hashPathPairs;
    std::vector<std::wstring> paths;
    std::wstring sourcePath;
    std::string fileSha256;
    std::vector<std::string> warnings;

    bool IsEmpty() const {
        return sha256Hashes.empty() && hashPathPairs.empty() && paths.empty();
    }
    bool IsWhitelisted(const std::wstring& normalizedPath, const std::string& sha256Lower, bool* outByPathOnly = nullptr) const;
};

Whitelist LoadWhitelist(const std::wstring& filePath, bool& loaded);

// База эталонных SHA-256 хэшей для конкретной ветки GMod (baselines/<branch>.txt)
struct BaselineEntry {
    std::string sha256;
    std::wstring relPath;
};

enum class BaselineMatch {
    NotInBaseline, // Путь отсутствует в эталонной базе
    Match,         // Относительный путь и SHA-256 полностью совпали
    Mismatch       // Относительный путь есть в базе, но SHA-256 ДРУГОЙ (подмена или обновление игры!)
};

struct BranchBaseline {
    bool loaded = false;
    bool embedded = false;
    bool fromGithub = false;
    std::wstring sourcePath;
    std::string branch;
    std::string buildId;
    std::string patchVersion;
    std::string sha256;
    std::vector<std::string> warnings;
    std::unordered_map<std::wstring, std::string> relPathToHash;

    BaselineMatch Check(const std::wstring& relPath, const std::string& sha256Lower) const;
};

BranchBaseline LoadBranchBaseline(const std::wstring& filePath);
BranchBaseline LoadEmbeddedBranchBaseline(const std::string& branch);
BranchBaseline FetchBranchBaselineFromGithub(
    const std::wstring& repoUrl,
    const std::wstring& gitBranch,
    const std::string& gmodBranch,
    std::string& outError
);
// Проверка ECDSA P-256 подписи (128 hex-символов, IEEE P1363 raw r||s) над сырыми байтами baseline
bool VerifyBaselineSignature(
    const std::string& rawBaselineBytes,
    const std::string& sigHex,
    std::string& outError
);
BranchBaseline LoadBestBranchBaseline(
    const std::string& branch,
    std::string& outError
);

// Проверка наличия новой версии на GitHub (GET /repos/<owner>/<repo>/releases/latest)
struct UpdateCheckResult {
    bool checked = false;
    bool updateAvailable = false;
    std::string localVersion;
    std::string remoteVersion;
    std::string releaseUrl;
    std::string error;
};

UpdateCheckResult CheckForGithubUpdate(const std::string& currentVersion = "");

// SHA-256 произвольного буфера и самого запущенного .exe (самоконтроль целостности)
std::string ComputeBufferSha256(const void* data, size_t size);
std::string ComputeSelfExeSha256();

// Метаданные PE (VersionInfo + Debug PDB path) и проверка маскировки под чужое расширение
struct PeMetadata {
    bool isValidPe = false;
    std::wstring originalFilename;
    std::wstring internalName;
    std::wstring productName;
    std::wstring fileDescription;
    std::wstring pdbPath;
};

PeMetadata ReadPeMetadata(const std::wstring& filePath);
bool FileStartsWithPeMagic(const std::wstring& filePath);

// Чтение командной строки запущенного процесса (x64 и x86/WOW64 через PEB)
std::wstring ReadRemoteProcessCommandLine(uint32_t pid);

// Анализ не-Lua артефактов (C#/.NET, PyInstaller/Nuitka, AutoHotkey, AutoIt, Go, Rust, Nim, Node/Electron, Java, упаковщики и чит-API связки)
struct NonLuaArtifactInfo {
    std::string runtimeTag;       // например: "C#/.NET", "PyInstaller/Python", "AutoHotkey", "Go", "Rust"
    std::string packerTag;        // например: "UPX", "VMProtect", "Themida", "ConfuserEx"
    bool hasCheatApiCombo = false;
    bool isHighConfidence = false;
    std::string traitSummary;

    std::string FormatTags() const;
};

NonLuaArtifactInfo InspectNonLuaArtifact(const std::wstring& filePath, bool isScriptFile);
bool SaveBranchBaseline(
    const std::wstring& filePath,
    const GmodBranchInfo& branchInfo,
    const std::vector<BaselineEntry>& entries,
    std::string& outError
);

// Конвертация NT-пути (\Device\HarddiskVolumeX\...) в DOS-путь (D:\...)
std::wstring ConvertNtDevicePathToDosPath(const std::wstring& ntPath);

// Получение текущей даты/времени в формате ГГГГ-ММ-ДД ЧЧ:ММ:СС
std::string GetTimestamp();

// Конвертация Windows FILETIME (UTC) в локальную строку ГГГГ-ММ-ДД ЧЧ:ММ:СС
std::string FormatFileTimeLocal(uint64_t fileTimeTicks);

// Конвертация Windows FILETIME (UTC) в реальную UTC-строку ГГГГ-ММ-ДД ЧЧ:ММ:СС
std::string FormatFileTimeUtc(uint64_t fileTimeTicks);

// Конвертация Unix time (секунды) в локальную строку ГГГГ-ММ-ДД ЧЧ:ММ:СС
std::string FormatUnixSeconds(int64_t unixSec);

} // namespace gmc
