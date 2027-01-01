#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

#include "cheats_db.hpp"
#include "forensics.hpp"
#include "forensics_extra.hpp"
#include "gmod_checks.hpp"
#include "launcher_ui.hpp"
#include "memory_adv.hpp"
#include "qr_report.hpp"
#include "repo_config.hpp"
#include "scanner.hpp"
#include "utils.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

namespace fs = std::filesystem;

constexpr const wchar_t* kMainClassName = L"GCheckMainWindow";
constexpr const wchar_t* kSummaryClassName = L"GCheckSummaryView";
constexpr const wchar_t* kQrPanelClassName = L"GCheckQrPanel";
constexpr const wchar_t* kQrZoomClassName = L"GCheckQrZoomWnd";

constexpr UINT WM_APP_PROGRESS = WM_APP + 1;
constexpr UINT WM_APP_ENV_DONE = WM_APP + 2;
constexpr UINT WM_APP_CHECK_DONE = WM_APP + 3;
constexpr UINT WM_APP_QR_SHORTENED = WM_APP + 5;
constexpr UINT_PTR kQrDebounceTimerId = 10;

std::atomic<uint64_t> g_tmpCounter{ 0 };

// Строгая монохромная графитовая палитра в стиле Figma gcheck / Process Hacker (без синего неона и SaaS-карточек)
constexpr COLORREF kColBg        = RGB(43, 43, 43);   // #2B2B2B
constexpr COLORREF kColBar       = RGB(32, 32, 32);   // #202020 (верхняя панель)
constexpr COLORREF kColTabBar    = RGB(38, 38, 38);   // #262626 (полоса вкладок)
constexpr COLORREF kColSurface   = RGB(29, 29, 29);   // #1D1D1D (таблица и инспектор)
constexpr COLORREF kColRowHover  = RGB(52, 52, 52);   // #343434
constexpr COLORREF kColRule      = RGB(64, 64, 64);   // #404040 (1px разделители)
constexpr COLORREF kColRuleHi    = RGB(104, 104, 104);
constexpr COLORREF kColBtn       = RGB(46, 46, 46);   // #2E2E2E
constexpr COLORREF kColBtnHover  = RGB(64, 64, 64);
constexpr COLORREF kColPrimary   = RGB(238, 238, 238);// #EEEEEE (белая плоская кнопка)
constexpr COLORREF kColPrimaryH  = RGB(255, 255, 255);
constexpr COLORREF kColPrimaryFg = RGB(22, 22, 22);
constexpr COLORREF kColText      = RGB(235, 235, 235);
constexpr COLORREF kColMuted     = RGB(162, 162, 162);
constexpr COLORREF kColDim       = RGB(112, 112, 112);
constexpr COLORREF kColHigh      = RGB(232, 92, 92);  // сдержанный красный
constexpr COLORREF kColHighBg    = RGB(52, 31, 31);
constexpr COLORREF kColWarn      = RGB(222, 174, 72); // сдержанный янтарь
constexpr COLORREF kColWarnBg    = RGB(48, 40, 25);
constexpr COLORREF kColInfo      = RGB(180, 190, 204);// нейтральный сланец
constexpr COLORREF kColOk        = RGB(104, 186, 122);// приглушённый зелёный
constexpr COLORREF kColSelectBg  = RGB(70, 70, 70);

enum class CheckKind {
    All,
    GameMem,
    GameDisk,
    CheatProcs,
    FilesAndDrives,
    Forensics,
    AntiTamper,
    Browser,
    SteamAccounts
};

enum class NavTab : int {
    Summary = 0,
    AllFindings,
    Timeline,
    GameMem,
    GameDisk,
    CheatProcs,
    FilesAndDrives,
    Forensics,
    AntiTamper,
    Browser,
    SteamAccounts,
    Count
};

enum FilterMode : int {
    FILTER_IMPORTANT = 0,
    FILTER_HIGH = 1,
    FILTER_WARN = 2,
    FILTER_ALL = 3
};

enum ControlId : int {
    ID_TAB_BASE = 100, // 100..110

    ID_BTN_FULL_SCAN = 200,
    ID_BTN_TAB_SCAN = 201,
    ID_BTN_ADMIN = 202,
    ID_BTN_REPORT = 203,
    ID_BTN_FOLDER = 205,

    ID_FLT_IMPORTANT = 210,
    ID_FLT_HIGH = 211,
    ID_FLT_WARN = 212,
    ID_FLT_ALL = 213,

    ID_EDIT_SEARCH = 220,
    ID_EDIT_CODE = 221,
    ID_PROGRESS = 222,
    ID_LISTVIEW = 223,
    ID_DETAILS = 224,
    ID_BTN_QR_HTML = 230,
    ID_BTN_QR_COPY = 231,
    ID_BTN_QR_ZOOM = 232,
    ID_BTN_QR_MODE = 233,

    ID_MENU_OPEN_LOC = 301,
    ID_MENU_COPY_PATH = 302,
    ID_MENU_COPY_URL = 303,
    ID_MENU_COPY_HASH = 304,
    ID_MENU_WHITELIST = 305
};

enum class BtnStyle {
    Primary,
    Flat,
    Amber,
    Tab,
    Filter
};

struct ResultRow {
    CheckKind source = CheckKind::GameMem;
    gmc::RiskLevel risk = gmc::RiskLevel::Info;
    std::wstring riskText;
    std::wstring section;
    std::wstring itemName;
    std::wstring sortKeyLower;
    std::wstring reasonText;
    std::wstring path;
    std::string sha256;
    std::string url;
    std::string timestamp;
    std::wstring detailsText;
    bool hasFile = false;
};

struct EnvInfo {
    std::wstring steamPath;
    std::wstring gameRoot;
    gmc::GmodBranchInfo branchInfo;
    bool baselineLoaded = false;
    bool baselineEmbedded = false;
    bool baselineFromGithub = false;
    std::wstring baselinePath;
    size_t baselineCount = 0;
    std::string baselineBuildId;
    std::string baselineError;
    bool whitelistLoaded = false;
    bool whitelistActive = false;
    size_t whitelistEntriesCount = 0;
    std::wstring whitelistPath;
    std::string whitelistSha256;
    std::vector<std::string> whitelistWarnings;
    gmc::Whitelist whitelist;
    std::vector<gmc::ProcessInfo> procs;
};

struct EnvTaskResult {
    uint64_t seq = 0;
    uint64_t folderSeq = 0;
    bool fromFolderPick = false;
    EnvInfo env;
    std::string error;
};

struct CheckTaskResult {
    CheckKind kind = CheckKind::All;
    uint32_t enabledMask = gmc::SCAN_SEC_ALL;
    uint32_t actualCompletedMask = 0;
    bool canceled = false;
    bool hadNoTarget = false;
    bool baselineLoaded = false;
    bool whitelistActive = false;
    size_t whitelistSuppressed = 0;
    std::string whitelistSha256;
    std::wstring whitelistPath;
    std::string frozenUptime;
    EnvInfo env;
    std::vector<ResultRow> rows;
    std::vector<std::string> errors;
    std::vector<std::string> errorsByKind[9];
    std::vector<std::string> skippedSections;
    double elapsedSec = 0.0;
    std::string timestamp;
};

struct CatStats {
    bool ran = false;
    size_t high = 0;
    size_t warn = 0;
    size_t info = 0;
    size_t ok = 0;
    size_t total() const { return high + warn + info + ok; }
};

struct AppState {
    HWND hwnd = nullptr;
    HWND summaryView = nullptr;
    HWND qrPanel = nullptr;
    HWND btnQrHtml = nullptr;
    HWND btnQrCopy = nullptr;
    HWND btnQrZoom = nullptr;
    HWND btnQrMode = nullptr;
    RECT rcQrDraw = {};
    bool qrUseClicker = false;  // по умолчанию офлайн прямой QR (отправка во внешний сервис только с явного согласия!)
    bool qrShortening = false;
    bool qrPendingRerun = false;
    std::atomic<uint64_t> qrGenSeq{ 0 };
    std::shared_ptr<std::atomic<bool>> qrAlive = std::make_shared<std::atomic<bool>>(true);
    std::shared_ptr<std::atomic<bool>> qrWorkerDone = std::make_shared<std::atomic<bool>>(true);
    std::thread qrWorker;

    HWND tabBtns[static_cast<int>(NavTab::Count)] = {};

    HWND btnFullScan = nullptr;
    HWND btnTabScan = nullptr;
    HWND btnAdmin = nullptr;
    HWND btnReport = nullptr;
    HWND btnFolder = nullptr;

    HWND fltBtns[4] = {};
    HWND editSearch = nullptr;
    HWND editCode = nullptr;
    HWND progress = nullptr;
    HWND listView = nullptr;
    HWND details = nullptr;

    HFONT fontBrandG = nullptr;
    HFONT fontBrandC = nullptr;
    HFONT fontUi = nullptr;
    HFONT fontUiBold = nullptr;
    HFONT fontTitle = nullptr;
    HFONT fontSmall = nullptr;
    HFONT fontMono = nullptr;
    HIMAGELIST rowSpacerImg = nullptr;

    HBRUSH brBg = nullptr;
    HBRUSH brBar = nullptr;
    HBRUSH brTabBar = nullptr;
    HBRUSH brSurface = nullptr;

    UINT dpi = 96;
    std::wstring exeDir;
    std::wstring customGamePath;
    std::string selfSha256;
    gmc::QrReportBundle qrBundle;
    int qrPanelW = 0;
    gmc::LauncherSettings launcherSettings;
    bool autoStartPending = false;

    bool isAdmin = false;
    bool busy = false;
    bool envBusy = false;
    bool hasRunAny = false;
    std::atomic<bool> cancelRequested{ false };
    std::atomic<bool> shuttingDown{ false };
    std::thread worker;
    std::thread envWorker;
    uint64_t envSeq = 0;
    std::atomic<uint64_t> folderSeq{ 0 };

    NavTab activeTab = NavTab::Summary;
    FilterMode filterMode = FILTER_IMPORTANT;
    std::wstring searchQuery;
    std::wstring baseStatusText = L"Ожидание запуска";
    std::wstring statusText = L"Ожидание запуска";
    std::string lastTimestamp;
    std::string frozenUptime;
    size_t lastWarningsCount = 0;
    bool lastCanceled = false;
    bool lastHadNoTarget = false;
    bool lastBaselineLoaded = false;
    bool lastWhitelistActive = false;
    size_t lastWhitelistSuppressed = 0;
    std::string lastWhitelistSha256;
    std::wstring lastWhitelistPath;
    uint32_t lastActualCompletedMask = 0;
    std::vector<std::string> lastErrors;
    std::vector<std::string> errorsByKind[9];
    std::vector<std::string> lastSkippedSections;

    EnvInfo env;
    std::vector<ResultRow> allRows;
    std::vector<size_t> visibleIndices;
    bool ranKinds[9] = {};
    size_t countHigh = 0, countWarn = 0, countInfo = 0, countOk = 0;

    std::unordered_map<HWND, bool> btnHover;
    std::unordered_map<HWND, BtnStyle> btnStyles;
    int hoveredRow = -1;
    RECT summaryRows[8] = {};
    NavTab summaryTargets[8] = {
        NavTab::GameMem,
        NavTab::GameDisk,
        NavTab::CheatProcs,
        NavTab::FilesAndDrives,
        NavTab::Forensics,
        NavTab::AntiTamper,
        NavTab::Browser,
        NavTab::SteamAccounts
    };

    RECT rcSearchBox = {};
    RECT rcCodeBox = {};
    RECT rcListBox = {};
    RECT rcDetailBox = {};
    int topBarH = 50;
    int tabBarH = 34;
    int statusBarH = 26;
};

AppState* GetApp(HWND hwnd) {
    return reinterpret_cast<AppState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
}

int Scale(const AppState* app, int px) {
    return MulDiv(px, static_cast<int>(app ? app->dpi : 96), 96);
}

int KindIndex(CheckKind k) {
    return static_cast<int>(k);
}

CheckKind TabToCheckKind(NavTab t) {
    switch (t) {
        case NavTab::GameMem:        return CheckKind::GameMem;
        case NavTab::GameDisk:       return CheckKind::GameDisk;
        case NavTab::CheatProcs:     return CheckKind::CheatProcs;
        case NavTab::FilesAndDrives: return CheckKind::FilesAndDrives;
        case NavTab::Forensics:      return CheckKind::Forensics;
        case NavTab::AntiTamper:     return CheckKind::AntiTamper;
        case NavTab::Browser:        return CheckKind::Browser;
        case NavTab::SteamAccounts:  return CheckKind::SteamAccounts;
        default:                     return CheckKind::All;
    }
}

const wchar_t* NavTabShortTitle(NavTab t) {
    switch (t) {
        case NavTab::Summary:        return L"Сводка";
        case NavTab::AllFindings:    return L"Все";
        case NavTab::Timeline:       return L"30 мин";
        case NavTab::GameMem:        return L"Память";
        case NavTab::GameDisk:       return L"Диск игры";
        case NavTab::CheatProcs:     return L"Процессы";
        case NavTab::FilesAndDrives: return L"Диски ПК";
        case NavTab::Forensics:      return L"Следы";
        case NavTab::AntiTamper:     return L"Система";
        case NavTab::Browser:        return L"Браузер";
        case NavTab::SteamAccounts:  return L"Steam";
        default:                     return L"";
    }
}

void EnableDpiAwareness() {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        using Fn = BOOL(WINAPI*)(DPI_AWARENESS_CONTEXT);
        auto fn = reinterpret_cast<Fn>(GetProcAddress(user32, "SetProcessDpiAwarenessContext"));
        if (fn && fn(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2)) return;
    }
    SetProcessDPIAware();
}

UINT QueryWindowDpi(HWND hwnd) {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        using Fn = UINT(WINAPI*)(HWND);
        auto fn = reinterpret_cast<Fn>(GetProcAddress(user32, "GetDpiForWindow"));
        if (fn && hwnd) {
            UINT d = fn(hwnd);
            if (d > 0) return d;
        }
    }
    HDC hdc = GetDC(hwnd);
    UINT d = hdc ? static_cast<UINT>(GetDeviceCaps(hdc, LOGPIXELSX)) : 96;
    if (hdc) ReleaseDC(hwnd, hdc);
    return d > 0 ? d : 96;
}

void TryEnableDarkTitleBar(HWND hwnd) {
    gmc::ScopedLibrary dwm(gmc::LoadSystemDll(L"dwmapi.dll"));
    if (!dwm) return;
    using Fn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
    auto fn = reinterpret_cast<Fn>(GetProcAddress(dwm.Get(), "DwmSetWindowAttribute"));
    if (fn) {
        BOOL dark = TRUE;
        if (FAILED(fn(hwnd, 20, &dark, sizeof(dark)))) {
            fn(hwnd, 19, &dark, sizeof(dark));
        }
        COLORREF caption = kColBar;
        COLORREF text = kColText;
        fn(hwnd, 35, &caption, sizeof(caption));
        fn(hwnd, 36, &text, sizeof(text));
    }
}

void TryApplyDarkScrollbar(HWND hwnd) {
    gmc::ScopedLibrary ux(gmc::LoadSystemDll(L"uxtheme.dll"));
    if (!ux) return;
    using Fn = HRESULT(WINAPI*)(HWND, LPCWSTR, LPCWSTR);
    auto fn = reinterpret_cast<Fn>(GetProcAddress(ux.Get(), "SetWindowTheme"));
    if (fn) fn(hwnd, L"DarkMode_Explorer", nullptr);
}

HFONT CreateScaledFont(UINT dpi, int pointSize, int weight, const wchar_t* face) {
    int height = -MulDiv(pointSize, static_cast<int>(dpi), 72);
    return CreateFontW(height, 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, face);
}

void RecreateResources(AppState* app) {
    if (app->fontBrandG) DeleteObject(app->fontBrandG);
    if (app->fontBrandC) DeleteObject(app->fontBrandC);
    if (app->fontUi) DeleteObject(app->fontUi);
    if (app->fontUiBold) DeleteObject(app->fontUiBold);
    if (app->fontTitle) DeleteObject(app->fontTitle);
    if (app->fontSmall) DeleteObject(app->fontSmall);
    if (app->fontMono) DeleteObject(app->fontMono);

    app->fontBrandG = CreateScaledFont(app->dpi, 18, FW_BOLD, L"Arial");
    app->fontBrandC = CreateScaledFont(app->dpi, 11, FW_BOLD, L"Arial");
    app->fontUi = CreateScaledFont(app->dpi, 9, FW_NORMAL, L"Segoe UI");
    app->fontUiBold = CreateScaledFont(app->dpi, 9, FW_SEMIBOLD, L"Segoe UI");
    app->fontTitle = CreateScaledFont(app->dpi, 13, FW_SEMIBOLD, L"Segoe UI");
    app->fontSmall = CreateScaledFont(app->dpi, 8, FW_NORMAL, L"Segoe UI");
    app->fontMono = CreateScaledFont(app->dpi, 9, FW_NORMAL, L"Consolas");

    HIMAGELIST newImg = ImageList_Create(1, Scale(app, 23), ILC_COLOR32, 1, 1);
    if (app->listView) ListView_SetImageList(app->listView, newImg, LVSIL_SMALL);
    if (app->rowSpacerImg) ImageList_Destroy(app->rowSpacerImg);
    app->rowSpacerImg = newImg;
}

std::wstring ResolveWhitelistPath(const std::wstring& exeDir) {
    if (exeDir.empty()) return {};
    return gmc::NormalizePath(exeDir + L"\\whitelist.txt");
}

std::string SanitizeAndRedactUtf8(const std::string& s) {
    return gmc::SanitizeSingleLine(gmc::RedactSensitiveText(s));
}

const char* SectionShortNameByBit(int bit) {
    switch (bit) {
        case 0: return "Память и DLL";
        case 1: return "Диск игры";
        case 2: return "Процессы";
        case 3: return "Диски и файлы";
        case 4: return "Следы запуска";
        case 5: return "Анти-очистка";
        case 6: return "Браузер";
        case 7: return "Аккаунты Steam";
        default: return "Неизвестно";
    }
}

void RebuildAppMetaFromRanKinds(AppState* app) {
    app->lastActualCompletedMask = 0;
    app->lastSkippedSections.clear();
    for (int i = 0; i < 8; ++i) {
        if (app->ranKinds[i + 1]) {
            app->lastActualCompletedMask |= (1u << i);
        } else {
            app->lastSkippedSections.push_back(SectionShortNameByBit(i));
        }
    }
    app->lastErrors.clear();
    for (int i = 0; i < 9; ++i) {
        for (const auto& e : app->errorsByKind[i]) {
            app->lastErrors.push_back(e);
        }
    }
    app->lastWarningsCount = app->lastErrors.size();
}

void AddResultError(CheckTaskResult* res, CheckKind section, const std::string& msg) {
    std::string clean = SanitizeAndRedactUtf8(msg);
    if (clean.empty()) return;
    res->errors.push_back(clean);
    res->errorsByKind[KindIndex(section)].push_back(std::move(clean));
}

struct VerdictInfo {
    std::wstring labelRu;
    std::string labelEn;
    COLORREF color;
    const char* hexColor;
    bool incomplete;
};

VerdictInfo ComputeVerdict(const AppState* app) {
    VerdictInfo v = { L"ОЖИДАНИЕ ЗАПУСКА", "PENDING", kColMuted, "#A2A2A2", true };
    if (!app || !app->hasRunAny) return v;

    const bool fullRan = (app->lastActualCompletedMask & gmc::SCAN_SEC_ALL) == gmc::SCAN_SEC_ALL;
    const bool incomplete = app->lastCanceled ||
                            !fullRan ||
                            !app->isAdmin ||
                            !app->lastBaselineLoaded ||
                            !app->lastErrors.empty() ||
                            app->lastHadNoTarget;
    v.incomplete = incomplete;

    if (app->lastCanceled) {
        v.labelRu = L"ОТМЕНЕНО";
        v.labelEn = "CANCELED";
        if (app->countHigh > 0) {
            v.labelRu += L" (HIGH: " + std::to_wstring(app->countHigh) + L")";
            v.labelEn += " (HIGH: " + std::to_string(app->countHigh) + ")";
            v.color = kColHigh;
            v.hexColor = "#E85C5C";
        } else {
            v.color = kColWarn;
            v.hexColor = "#DEAE48";
        }
        return v;
    }

    if (app->countHigh > 0) {
        v.labelRu = incomplete ? L"ОБНАРУЖЕНЫ СИГНАЛЫ HIGH (НЕПОЛНАЯ)" : L"ОБНАРУЖЕНЫ СИГНАЛЫ HIGH";
        v.labelEn = incomplete ? "HIGH DETECTED (INCOMPLETE)" : "HIGH DETECTED";
        v.color = kColHigh;
        v.hexColor = "#E85C5C";
        return v;
    }

    if (app->countWarn > 0) {
        v.labelRu = incomplete ? L"ЕСТЬ ПРЕДУПРЕЖДЕНИЯ WARN (НЕПОЛНАЯ)" : L"ЕСТЬ ПРЕДУПРЕЖДЕНИЯ WARN";
        v.labelEn = incomplete ? "WARNINGS FOUND (INCOMPLETE)" : "WARNINGS FOUND";
        v.color = kColWarn;
        v.hexColor = "#DEAE48";
        return v;
    }

    if (incomplete) {
        v.labelRu = L"НЕПОЛНАЯ ПРОВЕРКА";
        v.labelEn = "INCOMPLETE";
        v.color = kColWarn;
        v.hexColor = "#DEAE48";
        return v;
    }

    v.labelRu = L"ЧИСТО — НАРУШЕНИЙ НЕ ОБНАРУЖЕНО";
    v.labelEn = "CLEAN";
    v.color = kColOk;
    v.hexColor = "#68BA7A";
    return v;
}

std::wstring ComposeStatusWithQr(const AppState* app, const std::wstring& qrSuffix) {
    if (!app) return qrSuffix;
    if (app->baseStatusText.empty()) return qrSuffix;
    if (qrSuffix.empty()) return app->baseStatusText;
    return app->baseStatusText + L"  |  " + qrSuffix;
}

bool IsValidSha256HexLower(const std::string& s) {
    if (s.size() != 64) return false;
    for (char raw : s) {
        unsigned char c = static_cast<unsigned char>(raw);
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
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

std::string HtmlEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
            case '&':  out += "&amp;";  break;
            case '<':  out += "&lt;";   break;
            case '>':  out += "&gt;";   break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::wstring GetEditText(HWND edit) {
    int len = GetWindowTextLengthW(edit);
    if (len <= 0) return {};
    std::wstring s(len, L'\0');
    GetWindowTextW(edit, &s[0], len + 1);
    return s;
}

void PostProgress(HWND hwnd, const std::wstring& text) {
    if (!IsWindow(hwnd)) return;
    auto* copy = new std::wstring(text);
    if (!PostMessageW(hwnd, WM_APP_PROGRESS, 0, reinterpret_cast<LPARAM>(copy))) {
        delete copy;
    }
}

void CopyToClipboardText(HWND hwnd, const std::wstring& text) {
    if (!OpenClipboard(hwnd)) return;
    EmptyClipboard();
    size_t bytes = (text.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void* ptr = GlobalLock(mem);
        if (ptr) {
            std::memcpy(ptr, text.c_str(), bytes);
            GlobalUnlock(mem);
            if (!SetClipboardData(CF_UNICODETEXT, mem)) {
                GlobalFree(mem);
            }
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

std::wstring PickFolderDialog(HWND owner, const std::wstring& initialDir) {
    std::wstring result;
    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    IFileOpenDialog* dialog = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog)))) {
        DWORD opts = 0;
        if (SUCCEEDED(dialog->GetOptions(&opts))) {
            dialog->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
        }
        dialog->SetTitle(L"Выберите корневую папку Garry's Mod");
        if (!initialDir.empty() && gmc::DirectoryExists(initialDir)) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(SHCreateItemFromParsingName(initialDir.c_str(), nullptr, IID_PPV_ARGS(&item)))) {
                dialog->SetFolder(item);
                item->Release();
            }
        }
        if (SUCCEEDED(dialog->Show(owner))) {
            IShellItem* sel = nullptr;
            if (SUCCEEDED(dialog->GetResult(&sel))) {
                PWSTR path = nullptr;
                if (SUCCEEDED(sel->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    result = gmc::NormalizePath(path);
                    CoTaskMemFree(path);
                }
                sel->Release();
            }
        }
        dialog->Release();
    }
    if (SUCCEEDED(hrCo)) CoUninitialize();
    return result;
}

EnvInfo GatherEnvInfo(
    const std::wstring& exeDir,
    const std::wstring& customGamePath,
    gmc::BranchBaseline* outBaseline = nullptr
) {
    EnvInfo env;
    env.steamPath = gmc::DetectSteamPath();
    env.procs = gmc::FindGmodProcesses(0);

    if (!customGamePath.empty() && gmc::DirectoryExists(customGamePath)) {
        env.gameRoot = gmc::NormalizePath(customGamePath);
    } else {
        for (const auto& p : env.procs) {
            if (!p.gameRoot.empty()) {
                env.gameRoot = p.gameRoot;
                break;
            }
        }
        if (env.gameRoot.empty()) {
            env.gameRoot = gmc::DetectGmodInstallPath(env.steamPath);
        }
    }

    env.branchInfo = gmc::DetectGmodBranch(env.gameRoot);
    gmc::BranchBaseline bl = gmc::LoadBestBranchBaseline(env.branchInfo.branch, env.baselineError);
    env.baselineLoaded = bl.loaded;
    env.baselineEmbedded = bl.embedded;
    env.baselineFromGithub = bl.fromGithub;
    env.baselinePath = bl.sourcePath;
    env.baselineCount = bl.relPathToHash.size();
    env.baselineBuildId = bl.buildId;
    if (outBaseline) *outBaseline = std::move(bl);

    env.whitelistPath = ResolveWhitelistPath(exeDir);
    if (!env.whitelistPath.empty()) {
        env.whitelist = gmc::LoadWhitelist(env.whitelistPath, env.whitelistLoaded);
        if (!env.whitelist.sourcePath.empty()) env.whitelistPath = env.whitelist.sourcePath;
        env.whitelistActive = env.whitelistLoaded && !env.whitelist.IsEmpty();
        env.whitelistSha256 = env.whitelist.fileSha256;
        env.whitelistWarnings = env.whitelist.warnings;
        env.whitelistEntriesCount = env.whitelist.sha256Hashes.size() +
                                    env.whitelist.hashPathPairs.size() +
                                    env.whitelist.paths.size();
    }
    return env;
}

CatStats GetStatsForTab(const AppState* app, NavTab tab) {
    CatStats s;
    if (tab == NavTab::AllFindings) {
        s.ran = app->hasRunAny;
        s.high = app->countHigh;
        s.warn = app->countWarn;
        s.info = app->countInfo;
        s.ok = app->countOk;
        return s;
    }
    if (tab == NavTab::Timeline) {
        s.ran = app->hasRunAny;
        for (const auto& r : app->allRows) {
            if (r.timestamp.empty() || !gmc::IsLocalTimestampWithinMinutes(r.timestamp, 30)) continue;
            switch (r.risk) {
                case gmc::RiskLevel::High: ++s.high; break;
                case gmc::RiskLevel::Warn: ++s.warn; break;
                case gmc::RiskLevel::Info: ++s.info; break;
                case gmc::RiskLevel::Ok:   ++s.ok;   break;
            }
        }
        return s;
    }
    CheckKind k = TabToCheckKind(tab);
    s.ran = app->ranKinds[KindIndex(k)];
    for (const auto& r : app->allRows) {
        if (r.source != k) continue;
        switch (r.risk) {
            case gmc::RiskLevel::High: ++s.high; break;
            case gmc::RiskLevel::Warn: ++s.warn; break;
            case gmc::RiskLevel::Info: ++s.info; break;
            case gmc::RiskLevel::Ok:   ++s.ok;   break;
        }
    }
    return s;
}

std::unique_ptr<CheckTaskResult> ExecuteCheckTask(
    HWND notifyHwnd,
    std::atomic<bool>& cancelFlag,
    std::atomic<bool>& shuttingDown,
    CheckKind kind,
    uint32_t enabledMask,
    std::wstring exeDir,
    std::wstring customGamePath
) {
    auto shouldStop = [&]() { return shuttingDown.load() || cancelFlag.load(); };
    auto t0 = std::chrono::steady_clock::now();
    auto res = std::make_unique<CheckTaskResult>();
    res->kind = kind;
    res->enabledMask = (kind == CheckKind::All) ? enabledMask : (1u << (KindIndex(kind) - 1));
    res->timestamp = gmc::GetTimestamp();
    gmc::BranchBaseline baseline;
    res->env = GatherEnvInfo(exeDir, customGamePath, &baseline);
    res->baselineLoaded = res->env.baselineLoaded;
    res->whitelistActive = res->env.whitelistActive;
    res->whitelistPath = res->env.whitelistPath;
    res->whitelistSha256 = res->env.whitelistSha256;

    const gmc::Whitelist& whitelist = res->env.whitelist;
    for (const auto& w : res->env.whitelistWarnings) {
        AddResultError(res.get(), CheckKind::All, "Whitelist: " + w);
    }
    if (!res->env.baselineError.empty()) {
        AddResultError(res.get(), CheckKind::All, res->env.baselineError);
    }

    const bool doGameMem  = (kind == CheckKind::GameMem)        || (kind == CheckKind::All && (enabledMask & gmc::SCAN_SEC_GAME_MEM) != 0);
    const bool doDisk     = (kind == CheckKind::GameDisk)       || (kind == CheckKind::All && (enabledMask & gmc::SCAN_SEC_GAME_DISK) != 0);
    const bool doProcs    = (kind == CheckKind::CheatProcs)     || (kind == CheckKind::All && (enabledMask & gmc::SCAN_SEC_PROCS) != 0);
    const bool doFiles    = (kind == CheckKind::FilesAndDrives) || (kind == CheckKind::All && (enabledMask & gmc::SCAN_SEC_FILES) != 0);
    const bool doForensic = (kind == CheckKind::Forensics)      || (kind == CheckKind::All && (enabledMask & gmc::SCAN_SEC_FORENSICS) != 0);
    const bool doTamper   = (kind == CheckKind::AntiTamper)     || (kind == CheckKind::All && (enabledMask & gmc::SCAN_SEC_TAMPER) != 0);
    const bool doBrowser  = (kind == CheckKind::Browser)        || (kind == CheckKind::All && (enabledMask & gmc::SCAN_SEC_BROWSER) != 0);
    const bool doSteam    = (kind == CheckKind::SteamAccounts)  || (kind == CheckKind::All && (enabledMask & gmc::SCAN_SEC_STEAM) != 0);

    if ((doGameMem || doDisk) && !res->env.baselineLoaded && res->env.baselineError.empty()) {
        AddResultError(res.get(), CheckKind::All, "Эталонная база SHA-256 не загружена — проверка целостности файлов ограничена.");
    }

    auto finishRowSortKey = [](ResultRow& row) {
        row.sortKeyLower = gmc::ToLower(row.itemName);
    };

    if (shouldStop()) {
        res->canceled = true;
    }

    // 1. DLL и память
    if (doGameMem && !shouldStop()) {
        if (res->env.procs.empty()) {
            res->hadNoTarget = true;
            AddResultError(res.get(), CheckKind::GameMem, "Процесс Garry's Mod не запущен — проверка DLL и памяти пропущена.");
        } else {
            bool memSecOk = true;
            for (const auto& proc : res->env.procs) {
                if (shouldStop()) { res->canceled = true; memSecOk = false; break; }
                PostProgress(notifyHwnd, L"DLL · " + proc.exeName + L" (PID " + std::to_wstring(proc.pid) + L")");
                std::string err;
                auto mods = gmc::ScanProcessModules(proc, res->env.steamPath, whitelist, baseline, res->env.branchInfo, err);
                if (!err.empty()) {
                    memSecOk = false;
                    AddResultError(res.get(), CheckKind::GameMem, "DLL PID " + std::to_string(proc.pid) + ": " + err);
                } else {
                    for (const auto& m : mods) {
                        if (m.whitelisted) ++res->whitelistSuppressed;
                        ResultRow row;
                        row.source = CheckKind::GameMem;
                        row.risk = m.risk;
                        row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(m.risk));
                        row.section = L"DLL:" + std::to_wstring(proc.pid);
                        row.itemName = m.name;
                        row.reasonText = gmc::Utf8ToWide(m.reason);
                        row.path = m.path;
                        row.sha256 = m.sha256;
                        row.hasFile = !m.path.empty() && gmc::FileExists(m.path);
                        finishRowSortKey(row);

                        std::ostringstream det;
                        det << "Статус: " << gmc::RiskLevelToString(m.risk) << " | " << gmc::WideToUtf8(proc.exeName)
                            << " (PID " << proc.pid << ")\r\n"
                            << "Путь: " << gmc::WideToUtf8(m.path) << "\r\n"
                            << "Подпись: " << gmc::SignatureStatusToString(m.signature)
                            << " | " << gmc::LocationCategoryToString(m.category) << "\r\n";
                        if (!m.sha256.empty()) det << "SHA-256: " << m.sha256 << "\r\n";
                        det << m.reason;
                        row.detailsText = gmc::Utf8ToWide(det.str());
                        res->rows.push_back(std::move(row));
                    }
                }

                if (shouldStop()) { res->canceled = true; memSecOk = false; break; }
                PostProgress(notifyHwnd, L"Память · " + proc.exeName + L" (PID " + std::to_wstring(proc.pid) + L")");
                auto mem = gmc::ScanPrivateExecutableMemory(proc.pid);
                for (const auto& w : mem.warnings) {
                    AddResultError(res.get(), CheckKind::GameMem, "Память PID " + std::to_string(proc.pid) + ": " + w);
                }
                if (!mem.performed) {
                    memSecOk = false;
                    AddResultError(res.get(), CheckKind::GameMem,
                                   "Память PID " + std::to_string(proc.pid) + ": " +
                                   (mem.error.empty() ? "сканирование не выполнено" : mem.error));
                } else {
                    if (mem.truncated) {
                        memSecOk = false;
                        AddResultError(res.get(), CheckKind::GameMem,
                                       "Память PID " + std::to_string(proc.pid) + ": сканирование усечено (достигнут лимит регионов).");
                    }
                    for (const auto& pe : mem.peHeaders) {
                        ResultRow row;
                        row.source = CheckKind::GameMem;
                        row.risk = gmc::RiskLevel::High;
                        row.riskText = L"HIGH";
                        row.section = L"MemPE:" + std::to_wstring(proc.pid);
                        row.itemName = gmc::Utf8ToWide(FormatHexAddr(pe.baseAddress));
                        row.reasonText = L"Скрытый PE-заголовок (manual map)";
                        row.hasFile = false;
                        finishRowSortKey(row);

                        std::ostringstream det;
                        det << "Статус: HIGH | Приватная исполняемая память\r\n"
                            << "Процесс: " << gmc::WideToUtf8(proc.exeName) << " (PID " << proc.pid << ")\r\n"
                            << "Адрес: " << FormatHexAddr(pe.baseAddress) << " | Размер: " << pe.regionSize << " байт"
                            << " | " << (pe.is64BitPe ? "PE64" : "PE32")
                            << " | " << FormatProtect(pe.protect) << "\r\n"
                            << "Обнаружен заголовок MZ/PE вне файлов на диске.";
                        row.detailsText = gmc::Utf8ToWide(det.str());
                        res->rows.push_back(std::move(row));
                    }
                }

                if (shouldStop()) { res->canceled = true; memSecOk = false; break; }
                PostProgress(notifyHwnd, L"Потоки/хуки/оверлеи · PID " + std::to_wstring(proc.pid));
                auto adv = gmc::ScanAdvancedProcessMemory(proc.pid, GetCurrentProcessId());
                for (const auto& w : adv.warnings) {
                    AddResultError(res.get(), CheckKind::GameMem, "AdvMem PID " + std::to_string(proc.pid) + ": " + w);
                }
                for (const auto& f : adv.findings) {
                    gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                       (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                    ResultRow row;
                    row.source = CheckKind::GameMem;
                    row.risk = r;
                    row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
                    row.section = f.sourceLabel;
                    row.itemName = f.itemName;
                    row.reasonText = gmc::Utf8ToWide(f.reason);
                    row.path = !f.path.empty() ? f.path : (f.address ? gmc::Utf8ToWide(FormatHexAddr(f.address)) : L"");
                    row.hasFile = !f.path.empty() && (gmc::FileExists(f.path) || gmc::DirectoryExists(f.path));
                    finishRowSortKey(row);

                    std::ostringstream det;
                    det << "Статус: " << gmc::RiskLevelToString(r) << " | " << gmc::WideToUtf8(f.sourceLabel)
                        << " | " << gmc::WideToUtf8(proc.exeName) << " (PID " << proc.pid << ")\r\n"
                        << "Объект: " << gmc::WideToUtf8(f.itemName) << "\r\n";
                    if (!f.path.empty()) det << "Путь: " << gmc::WideToUtf8(f.path) << "\r\n";
                    if (f.address != 0) det << "Адрес: " << FormatHexAddr(f.address) << "\r\n";
                    if (f.ownerPid != 0) det << "PID владельца: " << f.ownerPid << "\r\n";
                    det << f.reason;
                    row.detailsText = gmc::Utf8ToWide(det.str());
                    res->rows.push_back(std::move(row));
                }
            }
            if (memSecOk && !shouldStop()) {
                res->actualCompletedMask |= gmc::SCAN_SEC_GAME_MEM;
            }
        }
    }

    // 2. Диск игры + глубокая проверка GMod
    if (doDisk && !shouldStop()) {
        PostProgress(notifyHwnd, L"Диск игры · bin / lua\\bin / data / cfg / логи");
        if (res->env.gameRoot.empty() || !gmc::DirectoryExists(res->env.gameRoot)) {
            res->hadNoTarget = true;
            AddResultError(res.get(), CheckKind::GameDisk, "Папка Garry's Mod не найдена — проверка диска игры пропущена.");
        } else {
            std::vector<std::string> diskWarnings;
            auto items = gmc::ScanGameDirectories(res->env.gameRoot, whitelist, baseline, res->env.branchInfo, &diskWarnings);
            for (const auto& w : diskWarnings) {
                AddResultError(res.get(), CheckKind::GameDisk, "Диск игры: " + w);
            }
            for (const auto& item : items) {
                if (item.whitelisted) ++res->whitelistSuppressed;
                ResultRow row;
                row.source = CheckKind::GameDisk;
                row.risk = item.risk;
                row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(item.risk));
                row.section = L"Диск игры";
                row.itemName = item.relPath.empty() ? fs::path(item.path).filename().wstring() : item.relPath;
                row.reasonText = gmc::Utf8ToWide(item.reason);
                row.path = item.path;
                row.sha256 = item.sha256;
                row.hasFile = !item.path.empty() && gmc::FileExists(item.path);
                finishRowSortKey(row);

                std::ostringstream det;
                det << "Статус: " << gmc::RiskLevelToString(item.risk) << " | " << gmc::WideToUtf8(item.relativeGroup) << "\r\n"
                    << "Путь: " << gmc::WideToUtf8(item.path) << "\r\n"
                    << "Подпись: " << gmc::SignatureStatusToString(item.signature) << "\r\n";
                if (!item.sha256.empty()) det << "SHA-256: " << item.sha256 << "\r\n";
                det << item.reason;
                row.detailsText = gmc::Utf8ToWide(det.str());
                res->rows.push_back(std::move(row));
            }

            if (!shouldStop()) {
                std::vector<uint32_t> gmodPids;
                for (const auto& p : res->env.procs) gmodPids.push_back(p.pid);
                auto deep = gmc::ScanGmodDeepArtifacts(res->env.gameRoot, gmodPids);
                for (const auto& w : deep.warnings) {
                    AddResultError(res.get(), CheckKind::GameDisk, "GModDeep: " + w);
                }
                for (const auto& f : deep.findings) {
                    gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                       (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                    ResultRow row;
                    row.source = CheckKind::GameDisk;
                    row.risk = r;
                    row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
                    row.section = f.sourceLabel;
                    row.itemName = f.itemName;
                    row.reasonText = gmc::Utf8ToWide(f.reason);
                    row.path = f.path;
                    row.sha256 = f.sha256;
                    row.hasFile = !f.path.empty() && (gmc::FileExists(f.path) || gmc::DirectoryExists(f.path));
                    finishRowSortKey(row);

                    std::ostringstream det;
                    det << "Статус: " << gmc::RiskLevelToString(r) << " | " << gmc::WideToUtf8(f.sourceLabel) << "\r\n"
                        << "Объект: " << gmc::WideToUtf8(f.itemName) << "\r\n";
                    if (!f.path.empty()) det << "Путь: " << gmc::WideToUtf8(f.path) << "\r\n";
                    if (!f.sha256.empty()) det << "SHA-256: " << f.sha256 << "\r\n";
                    det << f.reason;
                    row.detailsText = gmc::Utf8ToWide(det.str());
                    res->rows.push_back(std::move(row));
                }
                if (!shouldStop()) {
                    res->actualCompletedMask |= gmc::SCAN_SEC_GAME_DISK;
                } else {
                    res->canceled = true;
                }
            } else {
                res->canceled = true;
            }
        }
    }

    // 3. Процессы + проверка подписей Steam / Discord
    if (doProcs && !shouldStop()) {
        PostProgress(notifyHwnd, L"Процессы · база читов и интерпретаторы");
        std::vector<uint32_t> skip;
        for (const auto& p : res->env.procs) skip.push_back(p.pid);
        auto hits = gmc::ScanRunningProcessesForCheats(GetCurrentProcessId(), skip);
        for (const auto& h : hits) {
            gmc::RiskLevel r = h.isHigh ? gmc::RiskLevel::High :
                               (h.isWarn ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info);
            ResultRow row;
            row.source = CheckKind::CheatProcs;
            row.risk = r;
            row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
            row.section = L"Процесс";
            row.itemName = h.exeName + L" (" + std::to_wstring(h.pid) + L")";
            row.reasonText = gmc::Utf8ToWide(h.reason);
            row.path = h.exePath;
            row.sha256 = h.sha256;
            row.hasFile = !h.exePath.empty() && gmc::FileExists(h.exePath);
            finishRowSortKey(row);

            std::ostringstream det;
            det << "Статус: " << gmc::RiskLevelToString(r) << " | PID " << h.pid << "\r\n"
                << "Путь: " << (h.exePath.empty() ? "(недоступен)" : gmc::WideToUtf8(h.exePath)) << "\r\n";
            if (!h.exePath.empty()) det << "Подпись: " << gmc::SignatureStatusToString(h.signature) << "\r\n";
            if (!h.sha256.empty()) det << "SHA-256: " << h.sha256 << "\r\n";
            det << h.reason;
            row.detailsText = gmc::Utf8ToWide(det.str());
            res->rows.push_back(std::move(row));
        }

        if (!shouldStop()) {
            PostProgress(notifyHwnd, L"Проверка подписей Steam / Discord");
            for (const auto& f : gmc::VerifySteamAndDiscordProcesses()) {
                gmc::RiskLevel r = (f.riskLevel >= 2) ? gmc::RiskLevel::High :
                                   (f.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
                ResultRow row;
                row.source = CheckKind::CheatProcs;
                row.risk = r;
                row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
                row.section = f.sourceLabel;
                row.itemName = f.itemName;
                row.reasonText = gmc::Utf8ToWide(f.reason);
                row.path = f.path;
                row.hasFile = !f.path.empty() && gmc::FileExists(f.path);
                finishRowSortKey(row);

                std::ostringstream det;
                det << "Статус: " << gmc::RiskLevelToString(r) << " | " << gmc::WideToUtf8(f.sourceLabel) << "\r\n"
                    << "Объект: " << gmc::WideToUtf8(f.itemName) << "\r\n";
                if (!f.path.empty()) det << "Путь: " << gmc::WideToUtf8(f.path) << "\r\n";
                det << f.reason;
                row.detailsText = gmc::Utf8ToWide(det.str());
                res->rows.push_back(std::move(row));
            }
            if (!shouldStop()) {
                res->actualCompletedMask |= gmc::SCAN_SEC_PROCS;
            } else {
                res->canceled = true;
            }
        } else {
            res->canceled = true;
        }
    }

    // Расширенная криминалистика (запускается ДО тяжёлого обхода дисков, чтобы минимизировать шум в USN)
    gmc::ExtraForensicsResult extraFx;
    bool extraFxLoaded = false;
    auto ensureExtraFx = [&](CheckKind errOwner) -> const gmc::ExtraForensicsResult& {
        if (!extraFxLoaded) {
            PostProgress(notifyHwnd, L"PCA / PowerShell / RunMRU / JumpLists / DNS / USN");
            extraFx = gmc::ScanExtendedForensics(true);
            for (const auto& w : extraFx.warnings) {
                AddResultError(res.get(), errOwner, w);
            }
            extraFxLoaded = true;
        }
        return extraFx;
    };

    // 4. Следы запуска и удаления
    if (doForensic && !shouldStop()) {
        PostProgress(notifyHwnd, L"BAM / Prefetch / UserAssist / MuiCache / Recent");
        auto fx = gmc::ScanDeletedCheatArtifacts();
        for (const auto& w : fx.warnings) AddResultError(res.get(), CheckKind::Forensics, w);
        auto pushFx = [&](const gmc::ForensicFinding& h) {
            gmc::RiskLevel r = (h.riskLevel >= 2) ? gmc::RiskLevel::High :
                               (h.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
            ResultRow row;
            row.source = CheckKind::Forensics;
            row.risk = r;
            row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
            row.section = h.sourceLabel;
            row.itemName = h.itemName;
            row.reasonText = gmc::Utf8ToWide(h.reason);
            row.path = h.path;
            row.timestamp = h.timestamp;
            row.hasFile = !h.path.empty() && !h.fileDeleted && (gmc::FileExists(h.path) || gmc::DirectoryExists(h.path));
            finishRowSortKey(row);

            std::ostringstream det;
            det << "Статус: " << gmc::RiskLevelToString(r) << " | " << gmc::WideToUtf8(h.sourceLabel)
                << (h.fileDeleted ? " [УДАЛЁН]" : "") << "\r\n"
                << "Объект: " << gmc::WideToUtf8(h.itemName) << "\r\n"
                << "Путь: " << gmc::WideToUtf8(h.path) << "\r\n";
            if (!h.timestamp.empty()) det << "Время: " << h.timestamp << "\r\n";
            det << h.reason;
            row.detailsText = gmc::Utf8ToWide(det.str());
            res->rows.push_back(std::move(row));
        };
        for (const auto& h : fx.findings) pushFx(h);
        if (!shouldStop()) {
            const auto& ex = ensureExtraFx(CheckKind::Forensics);
            for (const auto& h : ex.launchFindings) pushFx(h);
            if (!shouldStop()) {
                res->actualCompletedMask |= gmc::SCAN_SEC_FORENSICS;
            } else {
                res->canceled = true;
            }
        } else {
            res->canceled = true;
        }
    }

    // 5. Анти-очистка и система
    if (doTamper && !shouldStop()) {
        PostProgress(notifyHwnd, L"Службы / EventLog / hosts / Корзина / USB / Defender");
        auto tm = gmc::ScanSystemAntiTamper();
        for (const auto& w : tm.warnings) AddResultError(res.get(), CheckKind::AntiTamper, w);
        auto pushTm = [&](const gmc::TamperFinding& h) {
            gmc::RiskLevel r = (h.riskLevel >= 2) ? gmc::RiskLevel::High :
                               (h.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
            ResultRow row;
            row.source = CheckKind::AntiTamper;
            row.risk = r;
            row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
            row.section = h.sourceLabel;
            row.itemName = h.itemName;
            row.reasonText = gmc::Utf8ToWide(h.reason);
            row.path = h.path;
            row.timestamp = h.timestamp;
            row.hasFile = !h.path.empty() && (gmc::DirectoryExists(h.path) || gmc::FileExists(h.path));
            finishRowSortKey(row);

            std::ostringstream det;
            det << "Статус: " << gmc::RiskLevelToString(r) << " | " << gmc::WideToUtf8(h.sourceLabel) << "\r\n"
                << "Объект: " << gmc::WideToUtf8(h.itemName) << "\r\n";
            if (!h.path.empty()) det << "Деталь/путь: " << gmc::WideToUtf8(h.path) << "\r\n";
            if (!h.timestamp.empty()) det << "Время: " << h.timestamp << "\r\n";
            det << h.reason;
            row.detailsText = gmc::Utf8ToWide(det.str());
            res->rows.push_back(std::move(row));
        };
        for (const auto& h : tm.findings) pushTm(h);
        if (!shouldStop()) {
            const auto& ex = ensureExtraFx(CheckKind::AntiTamper);
            for (const auto& h : ex.tamperFindings) pushTm(h);
            if (!shouldStop()) {
                res->actualCompletedMask |= gmc::SCAN_SEC_TAMPER;
            } else {
                res->canceled = true;
            }
        } else {
            res->canceled = true;
        }
    }

    // 6. Файлы пользователя + все диски (после криминалистики / USN)
    if (doFiles && !shouldStop()) {
        std::unordered_set<std::wstring> seen;
        auto pushUserHit = [&](const gmc::UserFileFinding& h) {
            std::wstring key = gmc::ToLower(h.path);
            if (seen.count(key) > 0) return;
            seen.insert(key);

            gmc::RiskLevel r = (h.riskLevel >= 2) ? gmc::RiskLevel::High :
                               (h.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
            ResultRow row;
            row.source = CheckKind::FilesAndDrives;
            row.risk = r;
            row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
            row.section = h.folderLabel;
            row.itemName = h.name;
            row.reasonText = gmc::Utf8ToWide(h.reason);
            row.path = h.path;
            row.sha256 = h.sha256;
            row.hasFile = !h.path.empty() && (gmc::FileExists(h.path) || gmc::DirectoryExists(h.path));
            finishRowSortKey(row);

            std::ostringstream det;
            det << "Статус: " << gmc::RiskLevelToString(r) << " | " << gmc::WideToUtf8(h.folderLabel) << "\r\n"
                << "Путь: " << gmc::WideToUtf8(h.path) << "\r\n";
            if (!h.isDirectory) det << "Подпись: " << gmc::SignatureStatusToString(h.signature) << "\r\n";
            if (!h.sha256.empty()) det << "SHA-256: " << h.sha256 << "\r\n";
            det << h.reason;
            row.detailsText = gmc::Utf8ToWide(det.str());
            res->rows.push_back(std::move(row));
        };

        PostProgress(notifyHwnd, L"Загрузки / Рабочий стол / Temp");
        std::vector<std::string> userWarnings;
        for (const auto& h : gmc::ScanUserFoldersForCheats(exeDir, &userWarnings)) pushUserHit(h);
        for (const auto& w : userWarnings) AddResultError(res.get(), CheckKind::FilesAndDrives, w);

        if (!shouldStop()) {
            auto progressCb = [notifyHwnd](const std::wstring& msg) { PostProgress(notifyHwnd, msg); };
            auto drv = gmc::ScanAllDrivesForCheats(exeDir, res->env.gameRoot, &cancelFlag, progressCb);
            for (const auto& w : drv.warnings) AddResultError(res.get(), CheckKind::FilesAndDrives, w);
            if (drv.truncated) {
                AddResultError(res.get(), CheckKind::FilesAndDrives, "Сканирование дисков усечено (достигнут лимит обхода).");
            }
            if (drv.canceled || shouldStop()) {
                res->canceled = true;
                AddResultError(res.get(), CheckKind::FilesAndDrives, "Сканирование дисков остановлено.");
            } else if (!drv.truncated) {
                res->actualCompletedMask |= gmc::SCAN_SEC_FILES;
            }
            for (const auto& h : drv.findings) pushUserHit(h);
        } else {
            res->canceled = true;
        }
    }

    // 7. Браузер
    if (doBrowser && !shouldStop()) {
        PostProgress(notifyHwnd, L"Браузер · история и загрузки");
        auto br = gmc::ScanBrowserHistoryForCheatDomains();
        for (const auto& w : br.warnings) AddResultError(res.get(), CheckKind::Browser, w);
        for (const auto& cp : br.clearedProfiles) {
            AddResultError(res.get(), CheckKind::Browser, "Браузер — профиль с признаками очистки/малым числом записей: " + cp);
        }
        for (const auto& h : br.findings) {
            gmc::RiskLevel r = h.isGeneralSite ? gmc::RiskLevel::Info : gmc::RiskLevel::Warn;
            ResultRow row;
            row.source = CheckKind::Browser;
            row.risk = r;
            row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
            row.section = L"История";
            row.itemName = gmc::Utf8ToWide(h.matchedDomain);
            std::ostringstream reason;
            reason << (h.isGeneralSite ? "Общий сайт" : "Сайт читов") << " | " << gmc::WideToUtf8(h.browserName)
                   << " | визитов: " << h.visitCount;
            if (!h.lastVisit.empty()) reason << " | " << h.lastVisit;
            row.reasonText = gmc::Utf8ToWide(reason.str());
            row.path = gmc::Utf8ToWide(gmc::RedactSensitiveText(h.sampleUrl));
            row.url = gmc::RedactSensitiveText(h.sampleUrl);
            row.timestamp = h.lastVisit;
            row.hasFile = false;
            finishRowSortKey(row);

            std::ostringstream det;
            det << "Статус: " << gmc::RiskLevelToString(r) << " | " << gmc::WideToUtf8(h.browserName)
                << " / " << gmc::WideToUtf8(h.profileName) << "\r\n"
                << "Домен: " << h.matchedDomain << " | Визитов: " << h.visitCount;
            if (!h.lastVisit.empty()) det << " | Посл.: " << h.lastVisit;
            det << "\r\nURL: " << row.url;
            row.detailsText = gmc::Utf8ToWide(det.str());
            res->rows.push_back(std::move(row));
        }
        for (const auto& dl : br.downloads) {
            gmc::RiskLevel r = (dl.riskLevel >= 2) ? gmc::RiskLevel::High :
                               (dl.riskLevel == 1) ? gmc::RiskLevel::Warn : gmc::RiskLevel::Info;
            ResultRow row;
            row.source = CheckKind::Browser;
            row.risk = r;
            row.riskText = gmc::Utf8ToWide(gmc::RiskLevelToString(r));
            row.section = L"Загрузка";
            row.itemName = dl.fileName;
            row.reasonText = gmc::Utf8ToWide(dl.reason + (dl.startTime.empty() ? "" : (" | " + dl.startTime)));
            std::string safeTabUrl = gmc::RedactSensitiveText(dl.tabUrl);
            row.path = !dl.targetPath.empty() ? dl.targetPath : gmc::Utf8ToWide(safeTabUrl);
            row.url = safeTabUrl;
            row.timestamp = dl.startTime;
            row.hasFile = !dl.targetPath.empty() && !dl.fileDeleted && gmc::FileExists(dl.targetPath);
            finishRowSortKey(row);

            std::ostringstream det;
            det << "Статус: " << gmc::RiskLevelToString(r) << " | Загрузка ("
                << gmc::WideToUtf8(dl.browserName) << " / " << gmc::WideToUtf8(dl.profileName) << ")"
                << (dl.fileDeleted ? " [УДАЛЁН]" : "") << "\r\n"
                << "Файл: " << gmc::WideToUtf8(dl.fileName) << "\r\n";
            if (!dl.targetPath.empty()) det << "Путь: " << gmc::WideToUtf8(dl.targetPath) << "\r\n";
            if (!dl.startTime.empty()) det << "Время: " << dl.startTime << "\r\n";
            if (!safeTabUrl.empty()) det << "Откуда: " << safeTabUrl << "\r\n";
            det << dl.reason;
            row.detailsText = gmc::Utf8ToWide(det.str());
            res->rows.push_back(std::move(row));
        }
        if (!shouldStop()) {
            res->actualCompletedMask |= gmc::SCAN_SEC_BROWSER;
        } else {
            res->canceled = true;
        }
    }

    // 8. Аккаунты Steam
    if (doSteam && !shouldStop()) {
        PostProgress(notifyHwnd, L"Steam · loginusers.vdf");
        if (res->env.steamPath.empty()) {
            res->hadNoTarget = true;
            AddResultError(res.get(), CheckKind::SteamAccounts, "Путь к Steam не найден — проверка аккаунтов пропущена.");
        } else {
            for (const auto& a : gmc::ScanSteamAccounts(res->env.steamPath)) {
                ResultRow row;
                row.source = CheckKind::SteamAccounts;
                row.risk = gmc::RiskLevel::Info;
                row.riskText = L"INFO";
                row.section = L"Steam";
                row.itemName = gmc::Utf8ToWide(a.steamId64);
                std::ostringstream reason;
                reason << a.personaName << " | login: " << a.accountName;
                if (a.mostRecent) reason << " | текущий";
                if (!a.lastLogin.empty()) reason << " | вход: " << a.lastLogin;
                row.reasonText = gmc::Utf8ToWide(reason.str());
                row.url = "https://steamcommunity.com/profiles/" + a.steamId64;
                row.path = gmc::Utf8ToWide(row.url);
                row.timestamp = a.lastLogin;
                row.hasFile = false;
                finishRowSortKey(row);

                std::ostringstream det;
                det << "SteamID64: " << a.steamId64 << "\r\n"
                    << "Ник: " << a.personaName << " | Логин: " << a.accountName
                    << (a.mostRecent ? " [активный]" : "") << "\r\n";
                if (!a.lastLogin.empty()) det << "Последний вход: " << a.lastLogin << "\r\n";
                det << "Профиль: " << row.url;
                row.detailsText = gmc::Utf8ToWide(det.str());
                res->rows.push_back(std::move(row));
            }
            if (!shouldStop()) {
                res->actualCompletedMask |= gmc::SCAN_SEC_STEAM;
            } else {
                res->canceled = true;
            }
        }
    }

    if (shouldStop()) res->canceled = true;
    for (int i = 0; i < 8; ++i) {
        if ((res->actualCompletedMask & (1u << i)) == 0) {
            res->skippedSections.push_back(SectionShortNameByBit(i));
        }
    }
    res->frozenUptime = gmc::FormatSystemUptime();
    auto t1 = std::chrono::steady_clock::now();
    res->elapsedSec = std::chrono::duration<double>(t1 - t0).count();
    return res;
}

void RecalcTotals(AppState* app) {
    app->countHigh = app->countWarn = app->countInfo = app->countOk = 0;
    for (const auto& r : app->allRows) {
        switch (r.risk) {
            case gmc::RiskLevel::High: ++app->countHigh; break;
            case gmc::RiskLevel::Warn: ++app->countWarn; break;
            case gmc::RiskLevel::Info: ++app->countInfo; break;
            case gmc::RiskLevel::Ok:   ++app->countOk;   break;
        }
    }
}

void RefreshTabsAndSummary(AppState* app) {
    for (HWND b : app->tabBtns) {
        if (b) InvalidateRect(b, nullptr, FALSE);
    }
    if (app->summaryView) InvalidateRect(app->summaryView, nullptr, FALSE);
}

void RefreshFilterBtns(AppState* app) {
    for (HWND b : app->fltBtns) {
        if (b) InvalidateRect(b, nullptr, FALSE);
    }
}

void PopulateListView(AppState* app) {
    SendMessageW(app->listView, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(app->listView);
    app->visibleIndices.clear();

    if (app->activeTab == NavTab::Summary) {
        SendMessageW(app->listView, WM_SETREDRAW, TRUE, 0);
        return;
    }

    std::wstring qLower = gmc::ToLower(app->searchQuery);
    const bool isTimeline = (app->activeTab == NavTab::Timeline);
    CheckKind tabKind = TabToCheckKind(app->activeTab);
    bool filterByKind = (app->activeTab != NavTab::AllFindings && !isTimeline);

    std::vector<size_t> candidates;
    candidates.reserve(app->allRows.size());
    for (size_t i = 0; i < app->allRows.size(); ++i) {
        const auto& r = app->allRows[i];
        if (isTimeline && (r.timestamp.empty() || !gmc::IsLocalTimestampWithinMinutes(r.timestamp, 30))) continue;
        if (filterByKind && r.source != tabKind) continue;

        bool passRisk = false;
        switch (app->filterMode) {
            case FILTER_IMPORTANT: passRisk = (r.risk != gmc::RiskLevel::Ok); break;
            case FILTER_HIGH:      passRisk = (r.risk == gmc::RiskLevel::High); break;
            case FILTER_WARN:      passRisk = (r.risk == gmc::RiskLevel::High || r.risk == gmc::RiskLevel::Warn); break;
            case FILTER_ALL:       passRisk = true; break;
        }
        if ((app->activeTab == NavTab::SteamAccounts || isTimeline) && app->filterMode == FILTER_IMPORTANT) {
            passRisk = true;
        }
        if (!passRisk) continue;

        if (!qLower.empty()) {
            bool match = gmc::ContainsInsensitive(r.itemName, qLower) ||
                         gmc::ContainsInsensitive(r.reasonText, qLower) ||
                         gmc::ContainsInsensitive(r.path, qLower) ||
                         gmc::ContainsInsensitive(r.section, qLower);
            if (!match) continue;
        }
        candidates.push_back(i);
    }

    if (isTimeline) {
        std::stable_sort(candidates.begin(), candidates.end(), [&](size_t a, size_t b) {
            return app->allRows[a].timestamp > app->allRows[b].timestamp;
        });
    }

    for (size_t i : candidates) {
        const auto& r = app->allRows[i];
        int idx = static_cast<int>(app->visibleIndices.size());
        app->visibleIndices.push_back(i);

        std::wstring reasonShown = isTimeline && !r.timestamp.empty()
            ? (gmc::Utf8ToWide(r.timestamp) + L"  " + r.reasonText)
            : r.reasonText;

        LVITEMW lvi = {};
        lvi.mask = LVIF_TEXT | LVIF_PARAM;
        lvi.iItem = idx;
        lvi.iSubItem = 0;
        lvi.pszText = const_cast<LPWSTR>(r.riskText.c_str());
        lvi.lParam = static_cast<LPARAM>(i);
        ListView_InsertItem(app->listView, &lvi);

        ListView_SetItemText(app->listView, idx, 1, const_cast<LPWSTR>(r.section.c_str()));
        ListView_SetItemText(app->listView, idx, 2, const_cast<LPWSTR>(r.itemName.c_str()));
        ListView_SetItemText(app->listView, idx, 3, const_cast<LPWSTR>(reasonShown.c_str()));
        ListView_SetItemText(app->listView, idx, 4, const_cast<LPWSTR>(r.path.c_str()));
    }

    SendMessageW(app->listView, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(app->listView, nullptr, TRUE);

    if (app->visibleIndices.empty()) {
        if (isTimeline && !app->hasRunAny) {
            SetWindowTextW(app->details, L"Нажмите «ПРОВЕРКА», чтобы собрать таймлайн за последние 30 минут.");
        } else if (isTimeline) {
            std::wstring msg = L"За последние 30 минут событий с меткой времени не зафиксировано.";
            if (!app->lastSkippedSections.empty()) {
                msg += L"\r\nНе завершены / пропущены разделы: ";
                for (size_t i = 0; i < app->lastSkippedSections.size(); ++i) {
                    if (i > 0) msg += L", ";
                    msg += gmc::Utf8ToWide(app->lastSkippedSections[i]);
                }
            }
            SetWindowTextW(app->details, msg.c_str());
        } else if (filterByKind && !app->ranKinds[KindIndex(tabKind)]) {
            SetWindowTextW(app->details, L"Раздел ещё не проверялся. Нажмите «РАЗДЕЛ» или «ПРОВЕРКА».");
        } else if (!app->hasRunAny) {
            SetWindowTextW(app->details, L"Нажмите «ПРОВЕРКА» для запуска сканирования.");
        } else {
            SetWindowTextW(app->details, L"По выбранному фильтру записей нет.");
        }
    }
}

void UpdateViewVisibility(AppState* app) {
    bool isSummary = (app->activeTab == NavTab::Summary);
    ShowWindow(app->summaryView, isSummary ? SW_SHOW : SW_HIDE);
    ShowWindow(app->editCode, isSummary ? SW_SHOW : SW_HIDE);
    ShowWindow(app->editSearch, isSummary ? SW_HIDE : SW_SHOW);
    for (HWND b : app->fltBtns) ShowWindow(b, isSummary ? SW_HIDE : SW_SHOW);
    ShowWindow(app->listView, isSummary ? SW_HIDE : SW_SHOW);
    ShowWindow(app->details, isSummary ? SW_HIDE : SW_SHOW);

    bool canRunTab = (!isSummary && app->activeTab != NavTab::AllFindings && app->activeTab != NavTab::Timeline);
    ShowWindow(app->btnTabScan, canRunTab ? SW_SHOW : SW_HIDE);
    if (canRunTab) EnableWindow(app->btnTabScan, !app->busy);

    PopulateListView(app);
    RefreshTabsAndSummary(app);
    RefreshFilterBtns(app);
    InvalidateRect(app->hwnd, nullptr, FALSE);
}

void SetBusy(AppState* app, bool busy) {
    app->busy = busy;
    EnableWindow(app->btnTabScan, !busy && app->activeTab != NavTab::Summary &&
                 app->activeTab != NavTab::AllFindings && app->activeTab != NavTab::Timeline);
    EnableWindow(app->btnFolder, !busy && !app->envBusy);
    EnableWindow(app->btnReport, !busy && app->hasRunAny);

    SetWindowTextW(app->btnFullScan, busy ? L"СТОП" : L"ПРОВЕРКА");
    InvalidateRect(app->btnFullScan, nullptr, FALSE);

    if (busy) {
        ShowWindow(app->progress, SW_SHOW);
        SendMessageW(app->progress, PBM_SETMARQUEE, TRUE, 22);
    } else {
        SendMessageW(app->progress, PBM_SETMARQUEE, FALSE, 0);
        ShowWindow(app->progress, SW_HIDE);
    }
    InvalidateRect(app->hwnd, nullptr, FALSE);
}

void StartEnvRefresh(AppState* app, const std::wstring& customPath, bool fromFolderPick) {
    if (!app || app->envBusy) return;
    if (app->envWorker.joinable()) app->envWorker.join();

    uint64_t seq = ++app->envSeq;
    uint64_t fseq = app->folderSeq.load();
    HWND hwnd = app->hwnd;
    std::wstring exeDir = app->exeDir;
    app->envBusy = true;
    if (app->btnFolder) EnableWindow(app->btnFolder, FALSE);

    app->envWorker = std::thread([hwnd, seq, fseq, fromFolderPick, exeDir, customPath]() {
        auto out = std::make_unique<EnvTaskResult>();
        out->seq = seq;
        out->folderSeq = fseq;
        out->fromFolderPick = fromFolderPick;
        try {
            out->env = GatherEnvInfo(exeDir, customPath);
        } catch (const std::exception& e) {
            out->error = e.what();
        } catch (...) {
            out->error = "Внутренняя ошибка при чтении окружения.";
        }
        if (PostMessageW(hwnd, WM_APP_ENV_DONE, 0, reinterpret_cast<LPARAM>(out.get()))) {
            out.release();
        }
    });
}

void StartCheck(AppState* app, CheckKind kind, uint32_t sectionMask = gmc::SCAN_SEC_ALL) {
    if (app->busy) return;
    if (app->worker.joinable()) app->worker.join();
    ++app->envSeq; // не позволяем запоздавшему startup env перезаписать свежий результат

    app->cancelRequested.store(false);
    app->baseStatusText = (kind == CheckKind::All)
        ? ((sectionMask == gmc::SCAN_SEC_ALL) ? L"Выполняется полная проверка..." : L"Выполняется выборочная проверка...")
        : L"Проверка раздела...";
    app->statusText = app->baseStatusText;
    SetBusy(app, true);

    HWND hwnd = app->hwnd;
    std::wstring exeDir = app->exeDir;
    std::wstring customPath = app->customGamePath;
    auto& cancelFlag = app->cancelRequested;
    auto& shuttingDown = app->shuttingDown;

    app->worker = std::thread([hwnd, &cancelFlag, &shuttingDown, kind, sectionMask, exeDir, customPath]() {
        std::unique_ptr<CheckTaskResult> res;
        try {
            res = ExecuteCheckTask(hwnd, cancelFlag, shuttingDown, kind, sectionMask, exeDir, customPath);
        } catch (...) {
            res = std::make_unique<CheckTaskResult>();
            res->kind = kind;
            res->enabledMask = (kind == CheckKind::All) ? sectionMask : (1u << (KindIndex(kind) - 1));
            res->canceled = true;
            res->timestamp = gmc::GetTimestamp();
            res->frozenUptime = gmc::FormatSystemUptime();
            AddResultError(res.get(), CheckKind::All, "Внутреннее исключение при выполнении проверки.");
        }
        if (PostMessageW(hwnd, WM_APP_CHECK_DONE, 0, reinterpret_cast<LPARAM>(res.get()))) {
            res.release();
        }
    });
}

void RelaunchAsAdmin(AppState* app) {
    if (!app) return;
    if (app->busy || app->envBusy) {
        MessageBoxW(app->hwnd, L"Дождитесь завершения или остановите текущую операцию перед перезапуском от имени администратора.",
                    L"gcheck", MB_ICONINFORMATION | MB_OK);
        return;
    }
    wchar_t exePath[MAX_PATH * 4] = {};
    DWORD n = GetModuleFileNameW(nullptr, exePath, static_cast<DWORD>(std::size(exePath)));
    if (n == 0 || n >= static_cast<DWORD>(std::size(exePath))) {
        MessageBoxW(app->hwnd, L"Не удалось определить путь к исполняемому файлу.", L"gcheck", MB_ICONERROR | MB_OK);
        return;
    }
    HINSTANCE r = ShellExecuteW(app->hwnd, L"runas", exePath, nullptr, app->exeDir.c_str(), SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(r) > 32) {
        PostMessageW(app->hwnd, WM_CLOSE, 0, 0);
    }
}

std::string TrimAsciiSpaces(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) s.pop_back();
    return s;
}

std::string BaselineSourceLabel(const EnvInfo& env) {
    return env.baselineLoaded
        ? (env.baselineFromGithub ? "GitHub" : "вшита")
        : (!env.baselineError.empty() ? "ошибка GitHub" : "нет");
}

std::string BuildHtmlReportBody(const AppState* app, const std::string& sessionCode, bool includeOkRows) {
    std::ostringstream outStr;
    const std::string blLabel = BaselineSourceLabel(app->env);
    const std::string uptimeStr = app->frozenUptime.empty() ? gmc::FormatSystemUptime() : app->frozenUptime;
    const std::string safeCode = SanitizeAndRedactUtf8(sessionCode);
    const VerdictInfo v = ComputeVerdict(app);

    outStr << "<!DOCTYPE html><html lang=\"ru\"><head><meta charset=\"utf-8\">"
           << "<title>gcheck report</title>"
           << "<style>body{background:#2b2b2b;color:#ebebeb;font-family:'Segoe UI',Consolas,sans-serif;margin:20px;font-size:13px}"
           << ".hdr{background:#202020;border:1px solid #404040;padding:14px 18px;margin-bottom:14px}"
           << ".brand{font-family:Arial,sans-serif;font-weight:700;font-size:20px;letter-spacing:-0.5px}"
           << ".v{font-family:Consolas,monospace;font-size:14px;font-weight:700;color:" << v.hexColor << ";margin-left:14px}"
           << ".meta{color:#a2a2a2;font-family:Consolas,monospace;font-size:12px;margin-top:6px;word-break:break-word}"
           << ".warnbox{background:#302819;border:1px solid #deae48;color:#f0d799;padding:10px 14px;margin-bottom:14px;font-family:Consolas,monospace;font-size:12px}"
           << ".warnbox ul{margin:6px 0 0 18px;padding:0}"
           << "table{width:100%;border-collapse:collapse;background:#1d1d1d;border:1px solid #404040;font-size:12.5px}"
           << "th{text-align:left;background:#262626;color:#c8c8c8;padding:8px 10px;border-bottom:1px solid #404040;font-weight:600}"
           << "td{padding:6px 10px;border-bottom:1px solid #303030;vertical-align:top;word-break:break-word}"
           << ".rH{color:#e85c5c;font-weight:700}.rW{color:#deae48;font-weight:700}.rI{color:#b4becc}.rO{color:#68ba7a}"
           << ".mono{font-family:Consolas,monospace;font-size:11.5px;color:#a2a2a2}.ftr{margin-top:10px;color:#a2a2a2;font-family:Consolas,monospace;font-size:11.5px}</style></head><body>"
           << "<div class=\"hdr\"><span class=\"brand\">gcheck</span><span class=\"v\">" << HtmlEscape(v.labelEn)
           << " [H:" << app->countHigh << " W:" << app->countWarn << " I:" << app->countInfo << " OK:" << app->countOk << "]</span>"
           << "<div class=\"meta\">" << HtmlEscape(gmc::SanitizeSingleLine(app->lastTimestamp))
           << " | " << HtmlEscape(gmc::SanitizeSingleLine(gmc::FormatBranchLabel(app->env.branchInfo)))
           << " | база: " << HtmlEscape(blLabel) << " (загружена: " << (app->lastBaselineLoaded ? "да" : "нет") << ")"
           << " | аптайм: " << HtmlEscape(gmc::SanitizeSingleLine(uptimeStr))
           << " | admin: " << (app->isAdmin ? "да" : "нет");
    if (!safeCode.empty()) outStr << " | код: " << HtmlEscape(safeCode);
    outStr << "</div>";
    if (!app->selfSha256.empty()) {
        outStr << "<div class=\"meta\">gcheck SHA-256: " << HtmlEscape(gmc::SanitizeSingleLine(app->selfSha256)) << "</div>";
    }
    outStr << "<div class=\"meta\">Белый список: " << (app->lastWhitelistActive ? "активен" : "не активен")
           << " | подавлено записей: " << app->lastWhitelistSuppressed;
    if (!app->lastWhitelistPath.empty()) {
        outStr << " | файл: " << HtmlEscape(gmc::SanitizeSingleLine(gmc::WideToUtf8(app->lastWhitelistPath)));
    }
    if (!app->lastWhitelistSha256.empty()) {
        outStr << " | SHA-256: " << HtmlEscape(gmc::SanitizeSingleLine(app->lastWhitelistSha256));
    }
    outStr << "</div>";

    std::string completedList;
    for (int i = 0; i < 8; ++i) {
        if (app->ranKinds[i + 1]) {
            if (!completedList.empty()) completedList += ", ";
            completedList += SectionShortNameByBit(i);
        }
    }
    outStr << "<div class=\"meta\">Завершённые разделы: " << HtmlEscape(completedList.empty() ? "нет" : completedList);
    if (!app->lastSkippedSections.empty()) {
        std::string skippedList;
        for (size_t i = 0; i < app->lastSkippedSections.size(); ++i) {
            if (i > 0) skippedList += ", ";
            skippedList += app->lastSkippedSections[i];
        }
        outStr << " | Пропущены / не завершены: " << HtmlEscape(skippedList);
    }
    outStr << "</div></div>";

    if (!app->lastErrors.empty()) {
        outStr << "<div class=\"warnbox\"><strong>Ограничения / предупреждения / ошибки ("
               << app->lastErrors.size() << "):</strong><ul>";
        for (const auto& e : app->lastErrors) {
            outStr << "<li>" << HtmlEscape(SanitizeAndRedactUtf8(e)) << "</li>";
        }
        outStr << "</ul></div>";
    }

    outStr << "<table><thead><tr><th>Статус</th><th>Раздел</th><th>Объект</th><th>Описание</th><th>Путь / URL / SHA-256</th></tr></thead><tbody>";

    for (const auto& r : app->allRows) {
        if (r.risk == gmc::RiskLevel::Ok && !includeOkRows) continue;
        const char* cls = (r.risk == gmc::RiskLevel::High) ? "rH" :
                          (r.risk == gmc::RiskLevel::Warn) ? "rW" :
                          (r.risk == gmc::RiskLevel::Info) ? "rI" : "rO";
        outStr << "<tr><td class=\"" << cls << "\">" << HtmlEscape(gmc::SanitizeSingleLine(gmc::WideToUtf8(r.riskText)))
               << "</td><td>" << HtmlEscape(SanitizeAndRedactUtf8(gmc::WideToUtf8(r.section)))
               << "</td><td>" << HtmlEscape(SanitizeAndRedactUtf8(gmc::WideToUtf8(r.itemName)))
               << "</td><td>" << HtmlEscape(SanitizeAndRedactUtf8(gmc::WideToUtf8(r.reasonText)));
        if (!r.timestamp.empty()) outStr << "<br><span class=\"mono\">" << HtmlEscape(gmc::SanitizeSingleLine(r.timestamp)) << "</span>";
        outStr << "</td><td class=\"mono\">" << HtmlEscape(SanitizeAndRedactUtf8(gmc::WideToUtf8(r.path)));
        if (!r.sha256.empty()) outStr << "<br>SHA-256: " << HtmlEscape(gmc::SanitizeSingleLine(r.sha256));
        outStr << "</td></tr>";
    }
    outStr << "</tbody></table>";
    return outStr.str();
}

std::string ComputeCanonicalReportSha256(const AppState* app, const std::string& sessionCode) {
    const std::string safeCode = SanitizeAndRedactUtf8(sessionCode);
    const std::string canonicalBody = BuildHtmlReportBody(app, safeCode, false);
    const std::string bodyHashIn = safeCode + "\n" + app->selfSha256 + "\n" + canonicalBody;
    return gmc::ComputeBufferSha256(bodyHashIn.data(), bodyHashIn.size());
}

std::string BuildHtmlReportContent(const AppState* app, const std::string& sessionCode, bool includeOkRows, std::string* outChecksum = nullptr) {
    const std::string safeCode = SanitizeAndRedactUtf8(sessionCode);
    const std::string canonicalBody = BuildHtmlReportBody(app, safeCode, false);
    const std::string bodyHashIn = safeCode + "\n" + app->selfSha256 + "\n" + canonicalBody;
    const std::string checksum = gmc::ComputeBufferSha256(bodyHashIn.data(), bodyHashIn.size());
    if (outChecksum) *outChecksum = checksum;

    std::string html = includeOkRows ? BuildHtmlReportBody(app, safeCode, true) : canonicalBody;
    if (!checksum.empty()) {
        html += "<div class=\"ftr\">SHA-256 отчёта (канонический, без OK-строк): " + HtmlEscape(checksum) +
                "<br>Примечание: локальный SHA-256 без ключа обнаруживает только случайные изменения и не защищает от преднамеренной пересборки.</div>";
    }
    html += "</body></html>";
    return html;
}

struct QrShortenResult {
    uint64_t seq = 0;
    bool ok = false;
    std::string shortUrl;
    std::string service;
    std::string fullUrl;
    std::string error;
    uint32_t truncFlags = gmc::QR_TRUNC_NONE;
    size_t droppedHigh = 0;
    size_t droppedWarn = 0;
    size_t droppedInfo = 0;
    size_t includedRows = 0;
    size_t totalRows = 0;
    size_t jsonBytes = 0;
    size_t deflatedBytes = 0;
    gmc::QrCode qr;
};

void RebuildQrReport(AppState* app, bool allowClicker = true) {
    if (!app || !app->hasRunAny) return;
    uint64_t seq = ++app->qrGenSeq;
    app->qrShortening = false;

    std::string sessionCode = SanitizeAndRedactUtf8(TrimAsciiSpaces(gmc::WideToUtf8(GetEditText(app->editCode))));
    std::string checksum = ComputeCanonicalReportSha256(app, sessionCode);
    VerdictInfo v = ComputeVerdict(app);

    gmc::QrReportInput in;
    in.baseViewerUrl = gmc::WideToUtf8(gmc::BuildGithubPagesQrUrl(gmc::kGithubRepoUrl));
    in.timestamp = app->lastTimestamp;
    in.branch = app->env.branchInfo.branch;
    in.buildId = app->env.branchInfo.buildId;
    in.baselineSource = BaselineSourceLabel(app->env);
    in.uptime = app->frozenUptime.empty() ? gmc::FormatSystemUptime() : app->frozenUptime;
    in.isAdmin = app->isAdmin;
    in.baselineLoaded = app->lastBaselineLoaded;
    in.incomplete = v.incomplete;
    in.whitelistActive = app->lastWhitelistActive;
    in.whitelistSuppressed = app->lastWhitelistSuppressed;
    in.skippedSections = app->lastSkippedSections;
    in.nonce = sessionCode;
    in.selfSha256 = app->selfSha256;
    in.reportSha256 = checksum;
    in.countHigh = app->countHigh;
    in.countWarn = app->countWarn;
    in.countInfo = app->countInfo;
    in.countOk = app->countOk;
    in.compactMode = true;
    for (const auto& r : app->allRows) {
        if (r.risk == gmc::RiskLevel::Ok) continue;
        gmc::QrReportRow qr;
        qr.risk = (r.risk == gmc::RiskLevel::High) ? 2 : (r.risk == gmc::RiskLevel::Warn ? 1 : 0);
        qr.section = SanitizeAndRedactUtf8(gmc::WideToUtf8(r.section));
        qr.itemName = SanitizeAndRedactUtf8(gmc::WideToUtf8(r.itemName));
        qr.reason = SanitizeAndRedactUtf8(gmc::WideToUtf8(r.reasonText));
        qr.path = SanitizeAndRedactUtf8(gmc::WideToUtf8(r.path));
        qr.sha256 = gmc::SanitizeSingleLine(r.sha256);
        in.rows.push_back(std::move(qr));
    }

    // 1. Всегда мгновенно собираем прямой компактный QR (офлайн / резерв)
    app->qrBundle = gmc::BuildQrReportBundle(in);

    // 2. Собираем полную ссылку (для копирования / кликера по явному выбору пользователя)
    size_t fullInc = 0, fullJb = 0, fullDb = 0;
    uint32_t fullTruncFlags = gmc::QR_TRUNC_NONE;
    size_t fullDropH = 0, fullDropW = 0, fullDropI = 0;
    std::string fullUrl = gmc::BuildFullReportUrl(
        in, gmc::kShortenerTinyMaxBytes, fullInc, fullJb, fullDb,
        &fullTruncFlags, &fullDropH, &fullDropW, &fullDropI
    );
    app->qrBundle.fullUrl = fullUrl;

    if (allowClicker && app->qrUseClicker && !fullUrl.empty()) {
        if (app->qrWorker.joinable()) {
            if (app->qrWorkerDone && app->qrWorkerDone->load()) {
                app->qrWorker.join();
            } else {
                // Не плодим неограниченное число фоновых потоков — поставим один повтор в очередь
                app->qrPendingRerun = true;
                app->qrShortening = true;
                if (app->qrPanel) InvalidateRect(app->qrPanel, nullptr, FALSE);
                return;
            }
        }
        app->qrPendingRerun = false;
        app->qrShortening = true;
        if (!app->qrWorkerDone) app->qrWorkerDone = std::make_shared<std::atomic<bool>>(true);
        app->qrWorkerDone->store(false);
        HWND hwnd = app->hwnd;
        size_t totalRows = in.rows.size();
        auto alive = app->qrAlive;
        auto doneFlag = app->qrWorkerDone;
        app->qrWorker = std::thread([hwnd, alive, doneFlag, seq, fullUrl, fullInc, totalRows, fullJb, fullDb,
                                     fullTruncFlags, fullDropH, fullDropW, fullDropI]() {
            auto markDone = gmc::MakeScopeExit([doneFlag]() { doneFlag->store(true); });
            auto res = std::make_unique<QrShortenResult>();
            res->seq = seq;
            res->fullUrl = fullUrl;
            res->includedRows = fullInc;
            res->totalRows = totalRows;
            res->jsonBytes = fullJb;
            res->deflatedBytes = fullDb;
            res->truncFlags = fullTruncFlags;
            res->droppedHigh = fullDropH;
            res->droppedWarn = fullDropW;
            res->droppedInfo = fullDropI;
            try {
                if (gmc::ShortenUrlViaClickers(fullUrl, res->shortUrl, res->service, res->error)) {
                    res->ok = gmc::EncodeQrCode(res->shortUrl, res->qr, true);
                    if (!res->ok) res->error = "ошибка кодирования QR";
                }
            } catch (...) {
                res->ok = false;
                res->error = "внутренняя ошибка кликера";
            }
            if (!alive->load()) return;
            if (PostMessageW(hwnd, WM_APP_QR_SHORTENED, 0, reinterpret_cast<LPARAM>(res.get()))) {
                res.release();
            }
        });
    } else if (!app->qrUseClicker) {
        app->qrPendingRerun = false;
    }

    if (app->qrPanel) InvalidateRect(app->qrPanel, nullptr, FALSE);
}

std::wstring GenerateTempReportPath() {
    wchar_t tmpDir[MAX_PATH * 2] = {};
    DWORD n = GetTempPathW(static_cast<DWORD>(std::size(tmpDir)), tmpDir);
    if (n == 0 || n >= static_cast<DWORD>(std::size(tmpDir))) return {};
    unsigned char rnd[12] = {};
    if (BCryptGenRandom(nullptr, rnd, static_cast<ULONG>(sizeof(rnd)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        uint64_t t = GetTickCount64() ^ (static_cast<uint64_t>(GetCurrentProcessId()) << 32) ^ (++g_tmpCounter);
        std::memcpy(rnd, &t, sizeof(t));
        uint32_t c = static_cast<uint32_t>(GetCurrentThreadId());
        std::memcpy(rnd + 8, &c, sizeof(c));
    }
    static const wchar_t kHex[] = L"0123456789abcdef";
    std::wstring name = L"gcheck_report_";
    name.reserve(name.size() + sizeof(rnd) * 2 + 5);
    for (unsigned char b : rnd) {
        name.push_back(kHex[(b >> 4) & 0xF]);
        name.push_back(kHex[b & 0xF]);
    }
    name += L".html";
    return std::wstring(tmpDir, n) + name;
}

void OpenFullHtmlReport(AppState* app) {
    if (!app || !app->hasRunAny) return;
    std::string sessionCode = SanitizeAndRedactUtf8(TrimAsciiSpaces(gmc::WideToUtf8(GetEditText(app->editCode))));
    std::string html = BuildHtmlReportContent(app, sessionCode, app->filterMode == FILTER_ALL);

    std::wstring path;
    std::string writeErr;
    bool written = false;
    for (int attempt = 0; attempt < 5; ++attempt) {
        path = GenerateTempReportPath();
        if (path.empty()) {
            writeErr = "Не удалось получить путь к временной папке.";
            break;
        }
        if (gmc::WriteFileSafe(path, html.data(), html.size(), false, writeErr)) {
            written = true;
            break;
        }
    }
    if (!written) {
        std::wstring msg = L"Не удалось создать временный HTML-отчёт.\n\n" + gmc::Utf8ToWide(gmc::SanitizeSingleLine(writeErr));
        MessageBoxW(app->hwnd, msg.c_str(), L"gcheck — HTML-отчёт", MB_ICONERROR | MB_OK);
        return;
    }

    HINSTANCE rc = ShellExecuteW(app->hwnd, L"open", path.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(rc) <= 32) {
        std::wstring msg = L"Отчёт сохранён, но не удалось автоматически открыть браузер.\nПуть: " + path;
        MessageBoxW(app->hwnd, msg.c_str(), L"gcheck — HTML-отчёт", MB_ICONWARNING | MB_OK);
        app->statusText = ComposeStatusWithQr(app, L"браузер не открылся");
        InvalidateRect(app->hwnd, nullptr, FALSE);
        return;
    }
    app->statusText = ComposeStatusWithQr(app, L"открыт HTML-отчёт");
    InvalidateRect(app->hwnd, nullptr, FALSE);
}

void SaveReport(AppState* app) {
    if (!app->hasRunAny) return;
    wchar_t fileBuf[MAX_PATH * 2] = L"gcheck_report.html";
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = app->hwnd;
    ofn.lpstrFilter = L"HTML-отчёт (*.html)\0*.html\0Текстовый отчёт (*.txt)\0*.txt\0Все файлы (*.*)\0*.*\0";
    ofn.lpstrFile = fileBuf;
    ofn.nMaxFile = static_cast<DWORD>(std::size(fileBuf));
    ofn.lpstrDefExt = L"html";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return;

    std::wstring outPath(fileBuf);
    bool asHtml = (gmc::ToLower(fs::path(outPath).extension().wstring()) == L".html" ||
                   gmc::ToLower(fs::path(outPath).extension().wstring()) == L".htm");

    std::string sessionCode = SanitizeAndRedactUtf8(TrimAsciiSpaces(gmc::WideToUtf8(GetEditText(app->editCode))));
    std::string payload;
    if (asHtml) {
        payload = BuildHtmlReportContent(app, sessionCode, app->filterMode == FILTER_ALL);
    } else {
        std::ostringstream outStr;
        const std::string blLabel = BaselineSourceLabel(app->env);
        const std::string uptimeStr = app->frozenUptime.empty() ? gmc::FormatSystemUptime() : app->frozenUptime;
        const VerdictInfo v = ComputeVerdict(app);
        outStr << "gcheck report | " << v.labelEn << " | " << gmc::SanitizeSingleLine(app->lastTimestamp) << "\r\n"
               << "Ветка: " << gmc::SanitizeSingleLine(gmc::FormatBranchLabel(app->env.branchInfo))
               << " | База: " << blLabel << " (загружена: " << (app->lastBaselineLoaded ? "да" : "нет") << ")"
               << " | Аптайм: " << gmc::SanitizeSingleLine(uptimeStr)
               << " | Admin: " << (app->isAdmin ? "да" : "нет") << "\r\n";
        if (!app->selfSha256.empty()) outStr << "gcheck SHA-256: " << gmc::SanitizeSingleLine(app->selfSha256) << "\r\n";
        if (!sessionCode.empty()) outStr << "Код сессии: " << sessionCode << "\r\n";
        outStr << "Белый список: " << (app->lastWhitelistActive ? "активен" : "не активен")
               << " | подавлено: " << app->lastWhitelistSuppressed;
        if (!app->lastWhitelistPath.empty()) {
            outStr << " | файл: " << gmc::SanitizeSingleLine(gmc::WideToUtf8(app->lastWhitelistPath));
        }
        if (!app->lastWhitelistSha256.empty()) {
            outStr << " | SHA-256: " << gmc::SanitizeSingleLine(app->lastWhitelistSha256);
        }
        outStr << "\r\n";
        if (!app->lastSkippedSections.empty()) {
            outStr << "Пропущенные / незавершённые разделы: ";
            for (size_t i = 0; i < app->lastSkippedSections.size(); ++i) {
                if (i > 0) outStr << ", ";
                outStr << app->lastSkippedSections[i];
            }
            outStr << "\r\n";
        }
        outStr << "ИТОГО: HIGH=" << app->countHigh << " | WARN=" << app->countWarn
               << " | INFO=" << app->countInfo << " | OK=" << app->countOk << "\r\n";
        if (!app->lastErrors.empty()) {
            outStr << "\r\nОГРАНИЧЕНИЯ / ПРЕДУПРЕЖДЕНИЯ / ОШИБКИ (" << app->lastErrors.size() << "):\r\n";
            for (const auto& e : app->lastErrors) {
                outStr << "  - " << SanitizeAndRedactUtf8(e) << "\r\n";
            }
        }
        outStr << "\r\n";
        for (const auto& r : app->allRows) {
            if (r.risk == gmc::RiskLevel::Ok && app->filterMode != FILTER_ALL) continue;
            outStr << "[" << gmc::SanitizeSingleLine(gmc::WideToUtf8(r.riskText)) << "] ["
                   << SanitizeAndRedactUtf8(gmc::WideToUtf8(r.section)) << "] "
                   << SanitizeAndRedactUtf8(gmc::WideToUtf8(r.itemName)) << " — "
                   << SanitizeAndRedactUtf8(gmc::WideToUtf8(r.reasonText));
            if (!r.timestamp.empty()) outStr << " (" << gmc::SanitizeSingleLine(r.timestamp) << ")";
            outStr << "\r\n";
            if (!r.path.empty()) outStr << "    " << SanitizeAndRedactUtf8(gmc::WideToUtf8(r.path)) << "\r\n";
            if (!r.sha256.empty()) outStr << "    SHA-256: " << gmc::SanitizeSingleLine(r.sha256) << "\r\n";
        }
        const std::string checksum = ComputeCanonicalReportSha256(app, sessionCode);
        if (!checksum.empty()) {
            outStr << "\r\nSHA-256 отчёта (канонический, без OK-строк): " << checksum << "\r\n"
                   << "Примечание: локальный SHA-256 без ключа обнаруживает только случайные изменения и не защищает от преднамеренной пересборки.\r\n";
        }
        const std::string textBody = outStr.str();
        payload.reserve(3 + textBody.size());
        payload.push_back(static_cast<char>(0xEF));
        payload.push_back(static_cast<char>(0xBB));
        payload.push_back(static_cast<char>(0xBF));
        payload.append(textBody);
    }

    std::string writeErr;
    if (!gmc::WriteFileSafe(outPath, payload.data(), payload.size(), true, writeErr)) {
        std::wstring msg = L"Не удалось сохранить отчёт.\n\n" + gmc::Utf8ToWide(gmc::SanitizeSingleLine(writeErr));
        MessageBoxW(app->hwnd, msg.c_str(), L"gcheck", MB_ICONERROR | MB_OK);
        return;
    }
    app->statusText = L"Сохранено: " + fs::path(outPath).filename().wstring();
    InvalidateRect(app->hwnd, nullptr, FALSE);
}

const ResultRow* GetSelectedRow(const AppState* app) {
    int sel = ListView_GetNextItem(app->listView, -1, LVNI_SELECTED);
    if (sel < 0 || static_cast<size_t>(sel) >= app->visibleIndices.size()) return nullptr;
    size_t idx = app->visibleIndices[static_cast<size_t>(sel)];
    return idx < app->allRows.size() ? &app->allRows[idx] : nullptr;
}

void OpenFileLocation(HWND owner, const ResultRow* row) {
    if (!row || !row->hasFile || row->path.empty()) return;
    if (!gmc::FileExists(row->path) && !gmc::DirectoryExists(row->path)) {
        MessageBoxW(owner, L"Файл или папка больше не существует.", L"gcheck", MB_ICONINFORMATION | MB_OK);
        return;
    }
    HRESULT hrCo = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    PIDLIST_ABSOLUTE pidl = ILCreateFromPathW(row->path.c_str());
    if (pidl) {
        HRESULT hr = SHOpenFolderAndSelectItems(pidl, 0, nullptr, 0);
        ILFree(pidl);
        if (FAILED(hr)) {
            MessageBoxW(owner, L"Не удалось выделить объект в Проводнике.", L"gcheck", MB_ICONWARNING | MB_OK);
        }
    } else {
        MessageBoxW(owner, L"Не удалось определить расположение объекта.", L"gcheck", MB_ICONWARNING | MB_OK);
    }
    if (SUCCEEDED(hrCo)) CoUninitialize();
}

void AddSelectedToWhitelist(AppState* app, const ResultRow* row) {
    if (!app || !row || row->sha256.empty()) return;
    std::wstring wlFile = ResolveWhitelistPath(app->exeDir);
    if (wlFile.empty()) {
        MessageBoxW(app->hwnd, L"Не удалось определить путь к whitelist.txt.", L"gcheck — Белый список", MB_ICONERROR | MB_OK);
        return;
    }

    std::string cleanHash = gmc::ToLowerAscii(gmc::SanitizeSingleLine(row->sha256));
    if (!IsValidSha256HexLower(cleanHash)) {
        MessageBoxW(app->hwnd, L"Некорректный SHA-256 хэш — запись отклонена.", L"gcheck — Белый список", MB_ICONERROR | MB_OK);
        return;
    }

    std::string cleanName = gmc::SanitizeSingleLine(gmc::WideToUtf8(row->itemName));
    std::string cleanPath = gmc::SanitizeSingleLine(gmc::WideToUtf8(row->path));
    // Заменяем '|' в пути, чтобы не нарушать формат <sha256>|<path>
    std::replace(cleanPath.begin(), cleanPath.end(), '|', '_');
    std::string ruleLine = (!cleanPath.empty() && row->hasFile) ? (cleanHash + "|" + cleanPath) : cleanHash;

    std::wstring q;
    UINT flags = MB_YESNO;
    if (row->risk == gmc::RiskLevel::High) {
        q = L"ВНИМАНИЕ: этот объект отмечен уровнем риска HIGH!\n\n"
            L"Вы действительно хотите добавить его в whitelist.txt?\n\n";
        flags |= MB_ICONWARNING | MB_DEFBUTTON2;
    } else {
        q = L"Добавить запись в whitelist.txt?\n\n";
        flags |= MB_ICONQUESTION;
    }
    q += gmc::Utf8ToWide(cleanName) + L"\n" + gmc::Utf8ToWide(ruleLine);
    if (MessageBoxW(app->hwnd, q.c_str(), L"gcheck — Белый список", flags) != IDYES) return;

    if (gmc::HasReparsePoint(wlFile)) {
        MessageBoxW(app->hwnd, L"Путь к whitelist.txt содержит символическую ссылку / junction — запись запрещена.",
                    L"gcheck — Белый список", MB_ICONERROR | MB_OK);
        return;
    }

    std::string existing;
    bool existed = gmc::FileExists(wlFile);
    if (existed) {
        std::ifstream in(wlFile, std::ios::binary);
        if (!in.is_open()) {
            MessageBoxW(app->hwnd, L"Не удалось прочитать существующий whitelist.txt.",
                        L"gcheck — Белый список", MB_ICONERROR | MB_OK);
            return;
        }
        in.seekg(0, std::ios::end);
        std::streamoff sz = in.tellg();
        if (sz < 0 || sz > 2 * 1024 * 1024) {
            MessageBoxW(app->hwnd, L"Не удалось определить размер whitelist.txt или файл превышает 2 МБ.",
                        L"gcheck — Белый список", MB_ICONWARNING | MB_OK);
            return;
        }
        in.seekg(0, std::ios::beg);
        if (sz > 0) {
            existing.resize(static_cast<size_t>(sz));
            if (!in.read(&existing[0], sz)) {
                MessageBoxW(app->hwnd, L"Ошибка чтения существующего whitelist.txt.",
                            L"gcheck — Белый список", MB_ICONERROR | MB_OK);
                return;
            }
        }

        // Проверка дубликатов (с учётом регистра)
        std::string targetLower = gmc::ToLowerAscii(ruleLine);
        std::istringstream iss(existing);
        std::string line;
        while (std::getline(iss, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
            size_t start = 0;
            while (start < line.size() && (line[start] == ' ' || line[start] == '\t')) ++start;
            std::string trimmed = gmc::ToLowerAscii(line.substr(start));
            if (trimmed == targetLower || trimmed == cleanHash) {
                MessageBoxW(app->hwnd, L"Эта запись уже присутствует в whitelist.txt.",
                            L"gcheck — Белый список", MB_ICONINFORMATION | MB_OK);
                return;
            }
        }
    }

    std::string newContent;
    if (!existed || existing.empty()) {
        newContent = "# gcheck whitelist\r\n";
    } else {
        newContent = existing;
        if (newContent.back() != '\n') newContent += "\r\n";
    }
    newContent += "# " + cleanName + "\r\n" + ruleLine + "\r\n";

    std::string writeErr;
    if (!gmc::WriteFileSafe(wlFile, newContent.data(), newContent.size(), true, writeErr)) {
        std::wstring msg = L"Не удалось записать whitelist.txt.\n\n" + gmc::Utf8ToWide(gmc::SanitizeSingleLine(writeErr));
        MessageBoxW(app->hwnd, msg.c_str(), L"gcheck — Белый список", MB_ICONERROR | MB_OK);
        return;
    }

    bool wlLoaded = false;
    app->env.whitelist = gmc::LoadWhitelist(wlFile, wlLoaded);
    app->env.whitelistLoaded = wlLoaded;
    app->env.whitelistPath = wlFile;
    app->env.whitelistActive = wlLoaded && !app->env.whitelist.IsEmpty();
    app->env.whitelistSha256 = app->env.whitelist.fileSha256;
    app->env.whitelistWarnings = app->env.whitelist.warnings;
    app->env.whitelistEntriesCount = app->env.whitelist.sha256Hashes.size() +
                                     app->env.whitelist.hashPathPairs.size() +
                                     app->env.whitelist.paths.size();
    app->statusText = L"Добавлено в whitelist.txt (применится при следующей проверке)";
    InvalidateRect(app->hwnd, nullptr, FALSE);
}

LRESULT CALLBACK ButtonHoverProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam, UINT_PTR uIdSubclass, DWORD_PTR refData) {
    auto* app = reinterpret_cast<AppState*>(refData);
    if (msg == WM_MOUSEMOVE) {
        if (app && !app->btnHover[hwnd]) {
            app->btnHover[hwnd] = true;
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
    } else if (msg == WM_MOUSELEAVE) {
        if (app && app->btnHover[hwnd]) {
            app->btnHover[hwnd] = false;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
    } else if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(hwnd, ButtonHoverProc, uIdSubclass);
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

LRESULT CALLBACK ListViewSubclassProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam, UINT_PTR uIdSubclass, DWORD_PTR) {
    if (msg == WM_NOTIFY) {
        auto* hdr = reinterpret_cast<NMHDR*>(lParam);
        HWND lvHdr = ListView_GetHeader(hwnd);
        if (hdr->hwndFrom == lvHdr && hdr->code == NM_CUSTOMDRAW) {
            auto* cd = reinterpret_cast<NMCUSTOMDRAW*>(lParam);
            if (cd->dwDrawStage == CDDS_PREPAINT) {
                RECT rc = {};
                GetClientRect(lvHdr, &rc);
                HBRUSH br = CreateSolidBrush(kColTabBar);
                FillRect(cd->hdc, &rc, br);
                DeleteObject(br);
                return CDRF_NOTIFYITEMDRAW;
            }
            if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
                RECT rc = cd->rc;
                HBRUSH br = CreateSolidBrush(kColTabBar);
                FillRect(cd->hdc, &rc, br);
                DeleteObject(br);

                HPEN pen = CreatePen(PS_SOLID, 1, kColRule);
                HGDIOBJ oldPen = SelectObject(cd->hdc, pen);
                MoveToEx(cd->hdc, rc.left, rc.bottom - 1, nullptr);
                LineTo(cd->hdc, rc.right, rc.bottom - 1);
                MoveToEx(cd->hdc, rc.right - 1, rc.top + 3, nullptr);
                LineTo(cd->hdc, rc.right - 1, rc.bottom - 3);
                SelectObject(cd->hdc, oldPen);
                DeleteObject(pen);

                wchar_t text[128] = {};
                HDITEMW hdi = {};
                hdi.mask = HDI_TEXT;
                hdi.pszText = text;
                hdi.cchTextMax = static_cast<int>(std::size(text));
                Header_GetItem(lvHdr, static_cast<int>(cd->dwItemSpec), &hdi);

                SetBkMode(cd->hdc, TRANSPARENT);
                SetTextColor(cd->hdc, kColMuted);
                rc.left += 8;
                DrawTextW(cd->hdc, text, -1, &rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                return CDRF_SKIPDEFAULT;
            }
        }
    } else if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(hwnd, ListViewSubclassProc, uIdSubclass);
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

void DrawFlatBox(HDC hdc, RECT rc, COLORREF bg, COLORREF border) {
    HBRUSH br = CreateSolidBrush(bg);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ oldBr = SelectObject(hdc, br);
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    Rectangle(hdc, rc.left, rc.top, rc.right, rc.bottom);
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(br);
    DeleteObject(pen);
}

void DrawCustomButton(AppState* app, const DRAWITEMSTRUCT* dis) {
    HWND btn = dis->hwndItem;
    HDC hdc = dis->hDC;
    RECT rc = dis->rcItem;
    int id = static_cast<int>(dis->CtlID);

    BtnStyle style = app->btnStyles[btn];
    bool hover = app->btnHover[btn];
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;

    wchar_t label[64] = {};
    GetWindowTextW(btn, label, static_cast<int>(std::size(label)));
    SetBkMode(hdc, TRANSPARENT);

    if (style == BtnStyle::Tab) {
        NavTab tab = static_cast<NavTab>(id - ID_TAB_BASE);
        bool active = (app->activeTab == tab);
        FillRect(hdc, &rc, app->brTabBar);
        if (hover && !active) {
            HBRUSH hb = CreateSolidBrush(RGB(47, 47, 47));
            FillRect(hdc, &rc, hb);
            DeleteObject(hb);
        }

        // Тонкая нижняя граница полосы вкладок; у активной вкладки — чёткая белая линия 2px
        HBRUSH lineBr = CreateSolidBrush(active ? RGB(240, 240, 240) : kColRule);
        RECT rcLine = { rc.left, rc.bottom - (active ? Scale(app, 2) : 1), rc.right, rc.bottom };
        FillRect(hdc, &rcLine, lineBr);
        DeleteObject(lineBr);

        std::wstring text = label;
        COLORREF fg = active ? RGB(255, 255, 255) : (hover ? kColText : kColMuted);
        if (tab != NavTab::Summary) {
            CatStats st = GetStatsForTab(app, tab);
            size_t badge = (tab == NavTab::SteamAccounts) ? st.total() : (st.high + st.warn);
            if (badge > 0) {
                text += L" " + std::to_wstring(badge);
                if (!active) fg = (st.high > 0) ? kColHigh : ((st.warn > 0) ? kColWarn : kColInfo);
            }
        }
        SelectObject(hdc, active ? app->fontUiBold : app->fontUi);
        SetTextColor(hdc, fg);
        DrawTextW(hdc, text.c_str(), -1, const_cast<RECT*>(&rc), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        return;
    }

    if (style == BtnStyle::Primary) {
        COLORREF bg = app->busy ? (hover ? RGB(214, 72, 72) : RGB(186, 56, 56))
                                : (hover ? kColPrimaryH : kColPrimary);
        COLORREF fg = app->busy ? RGB(255, 255, 255) : kColPrimaryFg;
        DrawFlatBox(hdc, rc, bg, bg);
        SelectObject(hdc, app->fontUiBold);
        SetTextColor(hdc, fg);
        DrawTextW(hdc, label, -1, const_cast<RECT*>(&rc), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        return;
    }

    if (style == BtnStyle::Amber) {
        DrawFlatBox(hdc, rc, hover ? RGB(68, 54, 30) : RGB(48, 39, 24), kColWarn);
        SelectObject(hdc, app->fontUiBold);
        SetTextColor(hdc, kColWarn);
        DrawTextW(hdc, label, -1, const_cast<RECT*>(&rc), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        return;
    }

    if (style == BtnStyle::Filter) {
        bool active = (id == ID_FLT_IMPORTANT && app->filterMode == FILTER_IMPORTANT) ||
                      (id == ID_FLT_HIGH && app->filterMode == FILTER_HIGH) ||
                      (id == ID_FLT_WARN && app->filterMode == FILTER_WARN) ||
                      (id == ID_FLT_ALL && app->filterMode == FILTER_ALL);
        COLORREF bg = active ? RGB(230, 230, 230) : (hover ? kColBtnHover : kColSurface);
        COLORREF bd = active ? RGB(230, 230, 230) : (hover ? kColRuleHi : kColRule);
        COLORREF fg = active ? RGB(24, 24, 24) : (hover ? kColText : kColMuted);
        DrawFlatBox(hdc, rc, bg, bd);
        SelectObject(hdc, active ? app->fontUiBold : app->fontSmall);
        SetTextColor(hdc, fg);
        DrawTextW(hdc, label, -1, const_cast<RECT*>(&rc), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        return;
    }

    // BtnStyle::Flat
    COLORREF bg = disabled ? kColBar : (hover ? kColBtnHover : kColBtn);
    COLORREF bd = disabled ? kColRule : (hover ? kColRuleHi : kColRule);
    COLORREF fg = disabled ? kColDim : (hover ? RGB(255, 255, 255) : kColText);
    DrawFlatBox(hdc, rc, bg, bd);
    SelectObject(hdc, app->fontUi);
    SetTextColor(hdc, fg);
    DrawTextW(hdc, label, -1, const_cast<RECT*>(&rc), DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

// Отрисовка идеально чёткого QR-кода (целочисленные пиксели без размытия)
void DrawQrMatrixCrisp(HDC dc, const gmc::QrCode& qr, int areaX, int areaY, int areaW, int areaH, RECT* outBox = nullptr) {
    if (!qr.IsValid()) return;
    constexpr int kQuiet = 4;
    int totalMods = qr.size + kQuiet * 2;
    int avail = std::max(60, std::min(areaW, areaH));
    int modPx = std::max(1, avail / totalMods);
    int boxSz = modPx * totalMods;
    int ox = areaX + (areaW - boxSz) / 2;
    int oy = areaY + (areaH - boxSz) / 2;
    if (outBox) *outBox = { ox, oy, ox + boxSz, oy + boxSz };

    RECT rWhite = { ox, oy, ox + boxSz, oy + boxSz };
    HBRUSH whiteBr = CreateSolidBrush(RGB(255, 255, 255));
    FillRect(dc, &rWhite, whiteBr);
    DeleteObject(whiteBr);

    HBRUSH blackBr = CreateSolidBrush(RGB(0, 0, 0));
    for (int y = 0; y < qr.size; ++y) {
        int runStart = -1;
        for (int x = 0; x <= qr.size; ++x) {
            bool dark = (x < qr.size) && qr.Get(x, y);
            if (dark && runStart < 0) {
                runStart = x;
            } else if (!dark && runStart >= 0) {
                RECT mr = {
                    ox + (runStart + kQuiet) * modPx,
                    oy + (y + kQuiet) * modPx,
                    ox + (x + kQuiet) * modPx,
                    oy + (y + kQuiet + 1) * modPx
                };
                FillRect(dc, &mr, blackBr);
                runStart = -1;
            }
        }
    }
    DeleteObject(blackBr);
}

// Модальное окно увеличенного QR-кода для удобного сканирования через демку Discord
LRESULT CALLBACK QrZoomWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* app = reinterpret_cast<AppState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_CREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
        return 0;
    }
    if (msg == WM_ERASEBKGND) return 1;
    if (msg == WM_PAINT && app) {
        PAINTSTRUCT ps = {};
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc = {};
        GetClientRect(hwnd, &rc);
        FillRect(dc, &rc, app->brBar);
        SetBkMode(dc, TRANSPARENT);
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;
        if (app->qrBundle.ok && app->qrBundle.qr.IsValid()) {
            DrawQrMatrixCrisp(dc, app->qrBundle.qr, Scale(app, 20), Scale(app, 18),
                              w - Scale(app, 40), h - Scale(app, 78));
            std::wostringstream info;
            info << L"v" << app->qrBundle.qr.version << static_cast<wchar_t>(app->qrBundle.qr.eccLevel)
                 << L"  |  " << (app->qrBundle.isShortened ? gmc::Utf8ToWide(app->qrBundle.url) : L"прямой QR")
                 << L"  |  " << app->qrBundle.includedRows << L"/" << app->qrBundle.totalRows
                 << (app->qrBundle.truncated ? L" стр. (усечён)" : L" стр.")
                 << L"  |  Esc — закрыть";
            RECT rInfo = { Scale(app, 12), h - Scale(app, 48), w - Scale(app, 12), h - Scale(app, 14) };
            SelectObject(dc, app->fontMono);
            SetTextColor(dc, kColMuted);
            DrawTextW(dc, info.str().c_str(), -1, &rInfo, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    if (msg == WM_LBUTTONUP || (msg == WM_KEYDOWN && (wParam == VK_ESCAPE || wParam == VK_RETURN))) {
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void ShowQrZoomModal(AppState* app) {
    if (!app || !app->qrBundle.ok || !app->qrBundle.qr.IsValid()) return;
    int w = Scale(app, 560);
    int h = Scale(app, 610);
    RECT pr = {};
    GetWindowRect(app->hwnd, &pr);
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;
    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, kQrZoomClassName, L"QR-отчёт — gcheck",
                               WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               x, y, w, h, app->hwnd, nullptr, GetModuleHandleW(nullptr), app);
    if (!dlg) return;
    TryEnableDarkTitleBar(dlg);
    EnableWindow(app->hwnd, FALSE);
    MSG msg = {};
    BOOL gm = 0;
    while (IsWindow(dlg) && (gm = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (gm == 0) {
        if (IsWindow(dlg)) DestroyWindow(dlg);
        PostQuitMessage(static_cast<int>(msg.wParam));
    }
    EnableWindow(app->hwnd, TRUE);
    SetForegroundWindow(app->hwnd);
}

// =========================================================================
// Постоянная правая панель с QR-кодом HTML-отчёта (видима на ВСЕХ вкладках)
// =========================================================================
LRESULT CALLBACK QrPanelWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* app = reinterpret_cast<AppState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_ERASEBKGND) return 1;

    if (msg == WM_DRAWITEM && app) {
        auto* dis = reinterpret_cast<DRAWITEMSTRUCT*>(lParam);
        if (dis->CtlType == ODT_BUTTON) {
            DrawCustomButton(app, dis);
            return TRUE;
        }
    }
    if (msg == WM_COMMAND && app) {
        return SendMessageW(app->hwnd, WM_COMMAND, wParam, lParam);
    }
    if (msg == WM_SETCURSOR && app && LOWORD(lParam) == HTCLIENT) {
        POINT pt = {};
        GetCursorPos(&pt);
        ScreenToClient(hwnd, &pt);
        if (PtInRect(&app->rcQrDraw, pt)) {
            SetCursor(LoadCursorW(nullptr, IDC_HAND));
            return TRUE;
        }
    }
    if (msg == WM_LBUTTONUP && app) {
        POINT pt = { static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
        if (PtInRect(&app->rcQrDraw, pt)) {
            ShowQrZoomModal(app);
            return 0;
        }
    }
    if (msg == WM_SIZE && app) {
        int w = LOWORD(lParam);
        int h = HIWORD(lParam);
        int pad = Scale(app, 12);
        int bH = Scale(app, 28);
        int gap = Scale(app, 6);
        int row2Y = h - pad - bH;
        int row1Y = row2Y - gap - bH;
        int bw = std::max(Scale(app, 60), (w - pad * 2 - gap) / 2);
        int bw2 = std::max(Scale(app, 60), w - pad * 2 - bw - gap);
        if (app->btnQrZoom) MoveWindow(app->btnQrZoom, pad, row1Y, bw, bH, TRUE);
        if (app->btnQrMode) MoveWindow(app->btnQrMode, pad + bw + gap, row1Y, bw2, bH, TRUE);
        if (app->btnQrHtml) MoveWindow(app->btnQrHtml, pad, row2Y, bw, bH, TRUE);
        if (app->btnQrCopy) MoveWindow(app->btnQrCopy, pad + bw + gap, row2Y, bw2, bH, TRUE);
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    if (msg == WM_PAINT && app) {
        PAINTSTRUCT ps = {};
        HDC screenDc = BeginPaint(hwnd, &ps);
        RECT rc = {};
        GetClientRect(hwnd, &rc);
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;

        HDC dc = CreateCompatibleDC(screenDc);
        HBITMAP bmp = CreateCompatibleBitmap(screenDc, std::max(1, w), std::max(1, h));
        HGDIOBJ oldBmp = SelectObject(dc, bmp);
        FillRect(dc, &rc, app->brBar);

        // Левый разделитель 1px
        HBRUSH sepBr = CreateSolidBrush(kColRule);
        RECT rcSep = { 0, 0, 1, h };
        FillRect(dc, &rcSep, sepBr);
        DeleteObject(sepBr);

        SetBkMode(dc, TRANSPARENT);
        int pad = Scale(app, 12);

        RECT rTitle = { pad, Scale(app, 10), w - pad - Scale(app, 58), Scale(app, 30) };
        SelectObject(dc, app->fontUiBold);
        SetTextColor(dc, kColText);
        DrawTextW(dc, L"QR-ОТЧЁТ", -1, &rTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        app->rcQrDraw = {};
        if (app->qrBundle.ok && app->qrBundle.qr.IsValid()) {
            const auto& qr = app->qrBundle.qr;
            std::wstring verTxt = L"v" + std::to_wstring(qr.version) + static_cast<wchar_t>(qr.eccLevel);
            RECT rVer = { w - pad - Scale(app, 58), Scale(app, 10), w - pad, Scale(app, 30) };
            SelectObject(dc, app->fontMono);
            SetTextColor(dc, kColMuted);
            DrawTextW(dc, verTxt.c_str(), -1, &rVer, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

            // Максимально крупный и чёткий QR (для демки Discord; клик по коду увеличивает ещё сильнее!)
            int qrTop = Scale(app, 36);
            int availW = w - pad * 2;
            int availH = h - qrTop - Scale(app, 152);
            DrawQrMatrixCrisp(dc, qr, pad, qrTop, availW, availH, &app->rcQrDraw);

            int infoY = app->rcQrDraw.bottom + Scale(app, 10);
            std::wostringstream s1;
            s1 << L"H:" << app->countHigh << L"  W:" << app->countWarn << L"  I:" << app->countInfo;
            RECT rCounts = { pad, infoY, w - pad, infoY + Scale(app, 18) };
            SelectObject(dc, app->fontMono);
            SetTextColor(dc, app->countHigh > 0 ? kColHigh : (app->countWarn > 0 ? kColWarn : kColOk));
            DrawTextW(dc, s1.str().c_str(), -1, &rCounts, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            std::wostringstream s2;
            if (app->qrShortening) {
                s2 << L"Сокращение (clck.ru / tinyurl)...";
            } else if (app->qrBundle.isShortened) {
                s2 << gmc::Utf8ToWide(app->qrBundle.shortService)
                   << L" · " << app->qrBundle.includedRows << L"/" << app->qrBundle.totalRows
                   << (app->qrBundle.truncated ? L" стр. (усечён)" : L" стр. (полный)");
            } else if (!app->qrBundle.shortenError.empty() && app->qrUseClicker) {
                s2 << L"Прямой резерв · " << app->qrBundle.includedRows << L"/" << app->qrBundle.totalRows
                   << (app->qrBundle.truncated ? L" стр. (усечён)" : L" стр.");
            } else {
                s2 << L"Прямой · " << app->qrBundle.includedRows << L"/" << app->qrBundle.totalRows
                   << (app->qrBundle.truncated ? L" стр. (усечён, " : L" стр. (")
                   << app->qrBundle.url.size() << L" б)";
            }
            RECT rFit = { pad, infoY + Scale(app, 18), w - pad, infoY + Scale(app, 36) };
            SelectObject(dc, app->fontSmall);
            SetTextColor(dc, (app->qrBundle.isShortened && !app->qrBundle.truncated) ? kColOk
                           : ((app->qrBundle.truncated || app->qrBundle.includedRows < app->qrBundle.totalRows) ? kColWarn : kColMuted));
            DrawTextW(dc, s2.str().c_str(), -1, &rFit, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            RECT rHint = { pad, infoY + Scale(app, 36), w - pad, infoY + Scale(app, 54) };
            SetTextColor(dc, app->qrBundle.isShortened ? kColText : kColDim);
            std::wstring hintTxt = app->qrBundle.isShortened
                ? gmc::Utf8ToWide(app->qrBundle.url)
                : L"Клик по QR — открыть крупно на демке";
            DrawTextW(dc, hintTxt.c_str(), -1, &rHint, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        } else {
            RECT rEmpty = { pad, Scale(app, 60), w - pad, h - Scale(app, 80) };
            SelectObject(dc, app->fontSmall);
            SetTextColor(dc, kColMuted);
            DrawTextW(dc, L"Не удалось сформировать QR-код", -1, &rEmpty, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
        }

        BitBlt(screenDc, 0, 0, w, h, dc, 0, 0, SRCCOPY);
        SelectObject(dc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(dc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// =========================================================================
// Плоская строгая таблица «Сводка» (вместо SaaS-карточек 2x3)
// =========================================================================
LRESULT CALLBACK SummaryWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* app = reinterpret_cast<AppState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_ERASEBKGND) return 1;

    if (msg == WM_MOUSEMOVE && app) {
        POINT pt = { static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
        int found = -1;
        for (int i = 0; i < 8; ++i) {
            if (PtInRect(&app->summaryRows[i], pt)) { found = i; break; }
        }
        if (found != app->hoveredRow) {
            app->hoveredRow = found;
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_MOUSELEAVE && app) {
        if (app->hoveredRow != -1) {
            app->hoveredRow = -1;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    }
    if (msg == WM_LBUTTONDOWN && app) {
        POINT pt = { static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
        for (int i = 0; i < 8; ++i) {
            if (PtInRect(&app->summaryRows[i], pt)) {
                app->activeTab = app->summaryTargets[i];
                RECT rc = {};
                GetClientRect(app->hwnd, &rc);
                SendMessageW(app->hwnd, WM_SIZE, SIZE_RESTORED, MAKELPARAM(rc.right - rc.left, rc.bottom - rc.top));
                UpdateViewVisibility(app);
                return 0;
            }
        }
    }
    if (msg == WM_PAINT && app) {
        PAINTSTRUCT ps = {};
        HDC screenDc = BeginPaint(hwnd, &ps);
        RECT rc = {};
        GetClientRect(hwnd, &rc);
        int w = rc.right - rc.left;
        int h = rc.bottom - rc.top;

        HDC dc = CreateCompatibleDC(screenDc);
        HBITMAP bmp = CreateCompatibleBitmap(screenDc, std::max(1, w), std::max(1, h));
        HGDIOBJ oldBmp = SelectObject(dc, bmp);
        FillRect(dc, &rc, app->brBg);
        SetBkMode(dc, TRANSPARENT);

        const int pad = Scale(app, 18);
        int innerW = std::max(300, w - pad * 2);

        // 1. Верхняя сводная строка состояния (плоский реестр без скруглений)
        RECT rLedger = { pad, pad, pad + innerW, pad + Scale(app, 64) };
        DrawFlatBox(dc, rLedger, kColSurface, kColRule);

        std::wstring verdict = L"ОЖИДАНИЕ ЗАПУСКА";
        COLORREF vCol = kColMuted;
        if (app->busy) {
            verdict = app->statusText;
            vCol = kColText;
        } else if (app->hasRunAny) {
            VerdictInfo v = ComputeVerdict(app);
            verdict = v.labelRu;
            vCol = v.color;
        }

        RECT rVerd = { rLedger.left + Scale(app, 16), rLedger.top + Scale(app, 10), rLedger.right - Scale(app, 280), rLedger.top + Scale(app, 36) };
        SelectObject(dc, app->fontTitle);
        SetTextColor(dc, vCol);
        DrawTextW(dc, verdict.c_str(), -1, &rVerd, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        std::wostringstream cntLine;
        cntLine << L"HIGH: " << app->countHigh << L"    WARN: " << app->countWarn
                << L"    INFO: " << app->countInfo << L"    OK: " << app->countOk;
        if (!app->selfSha256.empty()) cntLine << L"    SHA: " << gmc::Utf8ToWide(app->selfSha256.substr(0, 12));
        if (!app->lastErrors.empty()) cntLine << L"    ОШ./ОГР.: " << app->lastErrors.size();
        RECT rCnt = { rLedger.left + Scale(app, 16), rLedger.top + Scale(app, 36), rLedger.right - Scale(app, 240), rLedger.bottom - Scale(app, 8) };
        SelectObject(dc, app->fontMono);
        SetTextColor(dc, kColMuted);
        DrawTextW(dc, cntLine.str().c_str(), -1, &rCnt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        // Правый блок в реестре — подпись над editCode
        RECT rCodeLbl = { rLedger.right - Scale(app, 206), rLedger.top + Scale(app, 9), rLedger.right - Scale(app, 16), rLedger.top + Scale(app, 25) };
        SelectObject(dc, app->fontSmall);
        SetTextColor(dc, kColMuted);
        DrawTextW(dc, L"Код сессии (nonce):", -1, &rCodeLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

        // 2. Таблица 8 разделов диагностики (чёткие 1px разделители, кликабельные строки)
        struct RowMeta {
            const wchar_t* name;
            const wchar_t* desc;
            NavTab tab;
        };
        const RowMeta rows[8] = {
            { L"Память и DLL",   L"Загруженные модули, чужие runtime, manual map, потоки, хуки, оверлеи",               NavTab::GameMem },
            { L"Диск игры",      L"bin, bin\\win64, garrysmod\\bin, lua\\bin, прокси-DLL, data, cfg, логи, CmdLine",     NavTab::GameDisk },
            { L"Процессы",       L"Запущенные лоадеры, инжекторы, клинеры, интерпретаторы, проверка Steam / Discord",   NavTab::CheatProcs },
            { L"Диски и файлы",  L"Загрузки, Рабочий стол, Temp, все диски, не-Lua анализ, маскировка MZ/PE",            NavTab::FilesAndDrives },
            { L"Следы запуска",  L"BAM, Prefetch, PCA, PSReadLine, UserAssist, MuiCache, RunMRU, JumpLists, DNS, USN",   NavTab::Forensics },
            { L"Анти-очистка",   L"Службы, EventLog 104/1102, hosts, смена времени, Корзина, USB, Defender, USN Reset",  NavTab::AntiTamper },
            { L"Браузер",        L"История доменов, таблица downloads (Chromium / Firefox), проверка очистки",           NavTab::Browser },
            { L"Аккаунты Steam", L"SteamID64, логины, ники и последний вход из config\\loginusers.vdf",                  NavTab::SteamAccounts }
        };

        int ty = rLedger.bottom + Scale(app, 14);
        int hdrH = Scale(app, 28);
        RECT rTblHdr = { pad, ty, pad + innerW, ty + hdrH };
        DrawFlatBox(dc, rTblHdr, kColTabBar, kColRule);

        SelectObject(dc, app->fontSmall);
        SetTextColor(dc, kColMuted);
        RECT rh1 = { rTblHdr.left + Scale(app, 28), rTblHdr.top, rTblHdr.left + Scale(app, 180), rTblHdr.bottom };
        RECT rh2 = { rTblHdr.left + Scale(app, 190), rTblHdr.top, rTblHdr.right - Scale(app, 175), rTblHdr.bottom };
        RECT rh3 = { rTblHdr.right - Scale(app, 165), rTblHdr.top, rTblHdr.right - Scale(app, 14), rTblHdr.bottom };
        DrawTextW(dc, L"РАЗДЕЛ", -1, &rh1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(dc, L"ОБЪЁМ ПРОВЕРКИ", -1, &rh2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(dc, L"РЕЗУЛЬТАТ", -1, &rh3, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

        int ry = rTblHdr.bottom;
        int rowH = Scale(app, 38);
        if (ry + rowH * 8 + Scale(app, 54) > h) {
            rowH = std::max(Scale(app, 28), (h - ry - Scale(app, 54)) / 8);
        }

        HPEN rulePen = CreatePen(PS_SOLID, 1, kColRule);
        HGDIOBJ oldPen = SelectObject(dc, rulePen);

        for (int i = 0; i < 8; ++i) {
            RECT rRow = { pad, ry, pad + innerW, ry + rowH };
            app->summaryRows[i] = rRow;

            bool hov = (app->hoveredRow == i);
            HBRUSH rBr = CreateSolidBrush(hov ? kColRowHover : kColSurface);
            FillRect(dc, &rRow, rBr);
            DeleteObject(rBr);

            // Боковые и нижняя 1px границы
            MoveToEx(dc, rRow.left, rRow.top, nullptr);
            LineTo(dc, rRow.left, rRow.bottom);
            MoveToEx(dc, rRow.right - 1, rRow.top, nullptr);
            LineTo(dc, rRow.right - 1, rRow.bottom);
            MoveToEx(dc, rRow.left, rRow.bottom - 1, nullptr);
            LineTo(dc, rRow.right, rRow.bottom - 1);

            CatStats st = GetStatsForTab(app, rows[i].tab);
            COLORREF dotCol = kColDim;
            std::wstring resText = app->hasRunAny ? L"ПРОПУЩЕНО" : L"—";
            COLORREF resCol = app->hasRunAny ? kColWarn : kColDim;
            if (st.ran) {
                if (rows[i].tab == NavTab::SteamAccounts) {
                    dotCol = kColInfo;
                    resCol = kColInfo;
                    resText = std::to_wstring(st.total()) + L" акк.";
                } else if (st.high > 0) {
                    dotCol = kColHigh;
                    resCol = kColHigh;
                    resText = L"HIGH: " + std::to_wstring(st.high);
                    if (st.warn > 0) resText += L"  WARN: " + std::to_wstring(st.warn);
                } else if (st.warn > 0) {
                    dotCol = kColWarn;
                    resCol = kColWarn;
                    resText = L"WARN: " + std::to_wstring(st.warn);
                } else if (st.info > 0) {
                    dotCol = kColInfo;
                    resCol = kColInfo;
                    resText = L"INFO: " + std::to_wstring(st.info);
                } else {
                    dotCol = kColOk;
                    resCol = kColOk;
                    resText = L"ЧИСТО";
                }
            } else if (app->hasRunAny) {
                dotCol = kColWarn;
            }

            // Квадратный индикатор 7x7 слева
            int sq = Scale(app, 7);
            int cy = (rRow.top + rRow.bottom) / 2;
            RECT rDot = { rRow.left + Scale(app, 12), cy - sq / 2, rRow.left + Scale(app, 12) + sq, cy - sq / 2 + sq };
            HBRUSH dBr = CreateSolidBrush(dotCol);
            FillRect(dc, &rDot, dBr);
            DeleteObject(dBr);

            RECT rName = { rRow.left + Scale(app, 28), rRow.top, rRow.left + Scale(app, 182), rRow.bottom };
            SelectObject(dc, app->fontUiBold);
            SetTextColor(dc, kColText);
            DrawTextW(dc, rows[i].name, -1, &rName, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            RECT rDesc = { rRow.left + Scale(app, 190), rRow.top, rRow.right - Scale(app, 175), rRow.bottom };
            SelectObject(dc, app->fontSmall);
            SetTextColor(dc, kColMuted);
            DrawTextW(dc, rows[i].desc, -1, &rDesc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

            RECT rRes = { rRow.right - Scale(app, 165), rRow.top, rRow.right - Scale(app, 14), rRow.bottom };
            SelectObject(dc, app->fontMono);
            SetTextColor(dc, resCol);
            DrawTextW(dc, resText.c_str(), -1, &rRes, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);

            ry += rowH;
        }
        SelectObject(dc, oldPen);
        DeleteObject(rulePen);

        // 3. Строки предупреждения об аптайме / правах / белом списке / ошибках внизу
        if (ry + Scale(app, 26) <= h) {
            std::wstring note;
            COLORREF noteCol = kColMuted;
            if (gmc::GetSystemUptimeSeconds() < 900) {
                note = L"Недавняя перезагрузка: " + gmc::Utf8ToWide(gmc::FormatSystemUptime()) + L"  |  ";
                noteCol = kColWarn;
            }
            note += app->isAdmin
                ? L"Администратор  |  "
                : L"Без прав админа (часть проверок ограничена)  |  ";
            if (app->hasRunAny ? app->lastWhitelistActive : app->env.whitelistActive) {
                std::string wlSha = app->hasRunAny ? app->lastWhitelistSha256 : app->env.whitelistSha256;
                note += L"Белый список: активен";
                if (app->hasRunAny) note += L" (подавлено: " + std::to_wstring(app->lastWhitelistSuppressed) + L")";
                if (!wlSha.empty()) note += L" SHA:" + gmc::Utf8ToWide(wlSha.substr(0, 8));
                if (noteCol == kColMuted) noteCol = kColWarn;
            } else {
                note += L"Белый список: не активен";
            }
            RECT rNote = { pad, ry + Scale(app, 6), pad + innerW, ry + Scale(app, 24) };
            SelectObject(dc, app->fontSmall);
            SetTextColor(dc, noteCol);
            DrawTextW(dc, note.c_str(), -1, &rNote, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
        if (ry + Scale(app, 44) <= h && (!app->lastErrors.empty() || !app->env.whitelistWarnings.empty())) {
            std::wstring warnLine;
            if (!app->lastErrors.empty()) {
                warnLine = L"Ограничения/ошибки (" + std::to_wstring(app->lastErrors.size()) + L"): "
                         + gmc::Utf8ToWide(SanitizeAndRedactUtf8(app->lastErrors.front()));
            } else {
                warnLine = L"Предупреждение whitelist (" + std::to_wstring(app->env.whitelistWarnings.size()) + L"): "
                         + gmc::Utf8ToWide(SanitizeAndRedactUtf8(app->env.whitelistWarnings.front()));
            }
            RECT rWarn = { pad, ry + Scale(app, 24), pad + innerW, ry + Scale(app, 42) };
            SelectObject(dc, app->fontSmall);
            SetTextColor(dc, kColWarn);
            DrawTextW(dc, warnLine.c_str(), -1, &rWarn, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }

        BitBlt(screenDc, 0, 0, w, h, dc, 0, 0, SRCCOPY);
        SelectObject(dc, oldBmp);
        DeleteObject(bmp);
        DeleteDC(dc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

HWND MakeBtn(AppState* app, HWND parent, HINSTANCE hInst, int id, const wchar_t* text, BtnStyle style) {
    HWND b = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                             0, 0, 0, 0, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
    app->btnStyles[b] = style;
    app->btnHover[b] = false;
    SetWindowSubclass(b, ButtonHoverProc, 1, reinterpret_cast<DWORD_PTR>(app));
    return b;
}

void LayoutControls(AppState* app, int width, int height) {
    app->topBarH = Scale(app, 50);
    app->tabBarH = Scale(app, 34);
    app->statusBarH = Scale(app, 26);

    const int pad = Scale(app, 14);
    const int bH = Scale(app, 28);
    const int bY = (app->topBarH - bH) / 2;

    // Правый блок кнопок в верхней панели
    int rx = width - pad;
    int wFolder = Scale(app, 64);
    MoveWindow(app->btnFolder, rx - wFolder, bY, wFolder, bH, TRUE); rx -= (wFolder + Scale(app, 6));

    int wRep = Scale(app, 64);
    MoveWindow(app->btnReport, rx - wRep, bY, wRep, bH, TRUE); rx -= (wRep + Scale(app, 6));

    if (!app->isAdmin) {
        int wAdm = Scale(app, 68);
        MoveWindow(app->btnAdmin, rx - wAdm, bY, wAdm, bH, TRUE); rx -= (wAdm + Scale(app, 6));
    }

    int wTabRun = Scale(app, 70);
    MoveWindow(app->btnTabScan, rx - wTabRun, bY, wTabRun, bH, TRUE);
    if (app->activeTab != NavTab::Summary && app->activeTab != NavTab::AllFindings && app->activeTab != NavTab::Timeline) {
        rx -= (wTabRun + Scale(app, 6));
    }

    int wFull = Scale(app, 92);
    MoveWindow(app->btnFullScan, rx - wFull, bY, wFull, bH, TRUE);

    // Полоса горизонтальных вкладок
    int tx = 0;
    int tabCount = static_cast<int>(NavTab::Count);
    int tabW = std::max(Scale(app, 68), std::min(Scale(app, 108), width / tabCount));
    for (int i = 0; i < tabCount; ++i) {
        int cw = (i == tabCount - 1) ? std::max(tabW, width - tx) : tabW;
        MoveWindow(app->tabBtns[i], tx, app->topBarH, cw, app->tabBarH, TRUE);
        tx += cw;
    }

    // Полоса прогресса (2px прямо под вкладками)
    int contentY = app->topBarH + app->tabBarH;
    MoveWindow(app->progress, 0, contentY, width, Scale(app, 2), TRUE);

    int contentH = std::max(120, height - contentY - app->statusBarH);

    // Постоянная правая панель с QR-кодом HTML-отчёта (после завершения проверки НЕ скрывается ни на одной вкладке!)
    bool showQr = app->hasRunAny && app->qrBundle.ok && app->qrBundle.qr.IsValid();
    app->qrPanelW = showQr ? Scale(app, 312) : 0;
    int mainW = std::max(Scale(app, 420), width - app->qrPanelW);
    if (app->qrPanel) {
        if (showQr) {
            MoveWindow(app->qrPanel, mainW, contentY, width - mainW, contentH, TRUE);
            ShowWindow(app->qrPanel, SW_SHOW);
        } else {
            ShowWindow(app->qrPanel, SW_HIDE);
        }
    }

    // Сводка
    MoveWindow(app->summaryView, 0, contentY, mainW, contentH, TRUE);
    int ledgerRight = mainW - Scale(app, 18);
    app->rcCodeBox = { ledgerRight - Scale(app, 206), contentY + Scale(app, 42), ledgerRight - Scale(app, 14), contentY + Scale(app, 68) };
    MoveWindow(app->editCode, app->rcCodeBox.left + Scale(app, 6), app->rcCodeBox.top + Scale(app, 4),
               (app->rcCodeBox.right - app->rcCodeBox.left) - Scale(app, 12), Scale(app, 18), TRUE);

    // Таблица + Инспектор (edge-to-edge)
    int tbH = Scale(app, 36);
    int innerPad = Scale(app, 10);
    int fx = mainW - innerPad;
    const int fWidths[4] = { Scale(app, 48), Scale(app, 60), Scale(app, 52), Scale(app, 66) };
    const int fOrder[4] = { 3, 2, 1, 0 };
    for (int k = 0; k < 4; ++k) {
        int fi = fOrder[k];
        fx -= fWidths[k];
        MoveWindow(app->fltBtns[fi], fx, contentY + Scale(app, 5), fWidths[k], Scale(app, 26), TRUE);
        fx -= Scale(app, 4);
    }
    app->rcSearchBox = { innerPad, contentY + Scale(app, 5), std::max(innerPad + Scale(app, 160), fx - Scale(app, 8)), contentY + Scale(app, 31) };
    MoveWindow(app->editSearch, app->rcSearchBox.left + Scale(app, 8), app->rcSearchBox.top + Scale(app, 4),
               (app->rcSearchBox.right - app->rcSearchBox.left) - Scale(app, 16), Scale(app, 18), TRUE);

    int y = contentY + tbH;
    int detH = Scale(app, 88);
    int listH = std::max(Scale(app, 120), height - app->statusBarH - detH - y);
    app->rcListBox = { 0, y, mainW, y + listH };
    MoveWindow(app->listView, 0, y, mainW, listH, TRUE);

    int fixedCols = Scale(app, 60 + 96 + 195 + 260);
    ListView_SetColumnWidth(app->listView, 4, std::max(Scale(app, 140), mainW - fixedCols - Scale(app, 22)));

    int dy = y + listH;
    app->rcDetailBox = { 0, dy, mainW, dy + detH };
    MoveWindow(app->details, Scale(app, 10), dy + Scale(app, 6), std::max(100, mainW - Scale(app, 20)), detH - Scale(app, 12), TRUE);
}

void RescaleListColumns(AppState* app) {
    if (!app || !app->listView) return;
    ListView_SetColumnWidth(app->listView, 0, Scale(app, 60));
    ListView_SetColumnWidth(app->listView, 1, Scale(app, 96));
    ListView_SetColumnWidth(app->listView, 2, Scale(app, 195));
    ListView_SetColumnWidth(app->listView, 3, Scale(app, 260));
}

void CreateListColumns(AppState* app) {
    struct Col { const wchar_t* title; int w; };
    const Col cols[] = {
        { L"Статус",   Scale(app, 60) },
        { L"Источник", Scale(app, 96) },
        { L"Объект",   Scale(app, 195) },
        { L"Описание", Scale(app, 260) },
        { L"Путь / URL", Scale(app, 260) }
    };
    for (int i = 0; i < 5; ++i) {
        LVCOLUMNW c = {};
        c.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        c.pszText = const_cast<LPWSTR>(cols[i].title);
        c.cx = cols[i].w;
        c.iSubItem = i;
        ListView_InsertColumn(app->listView, i, &c);
    }
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    AppState* app = GetApp(hwnd);

    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            app = static_cast<AppState*>(cs->lpCreateParams);
            app->hwnd = hwnd;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));

            app->dpi = QueryWindowDpi(hwnd);
            app->exeDir = gmc::GetExecutableDirectory();
            app->isAdmin = gmc::IsProcessElevated();
            app->selfSha256 = gmc::ComputeSelfExeSha256();

            app->brBg = CreateSolidBrush(kColBg);
            app->brBar = CreateSolidBrush(kColBar);
            app->brTabBar = CreateSolidBrush(kColTabBar);
            app->brSurface = CreateSolidBrush(kColSurface);

            TryEnableDarkTitleBar(hwnd);
            RecreateResources(app);

            HINSTANCE hInst = cs->hInstance;
            for (int i = 0; i < static_cast<int>(NavTab::Count); ++i) {
                app->tabBtns[i] = MakeBtn(app, hwnd, hInst, ID_TAB_BASE + i, NavTabShortTitle(static_cast<NavTab>(i)), BtnStyle::Tab);
            }

            app->btnFullScan = MakeBtn(app, hwnd, hInst, ID_BTN_FULL_SCAN, L"ПРОВЕРКА", BtnStyle::Primary);
            app->btnTabScan  = MakeBtn(app, hwnd, hInst, ID_BTN_TAB_SCAN,  L"РАЗДЕЛ",   BtnStyle::Flat);
            app->btnAdmin    = MakeBtn(app, hwnd, hInst, ID_BTN_ADMIN,     L"АДМИН",    BtnStyle::Amber);
            if (app->isAdmin) ShowWindow(app->btnAdmin, SW_HIDE);

            app->btnReport   = MakeBtn(app, hwnd, hInst, ID_BTN_REPORT,   L"ОТЧЁТ", BtnStyle::Flat);
            app->btnFolder   = MakeBtn(app, hwnd, hInst, ID_BTN_FOLDER,   L"ПАПКА", BtnStyle::Flat);
            EnableWindow(app->btnReport, FALSE);

            app->fltBtns[0] = MakeBtn(app, hwnd, hInst, ID_FLT_IMPORTANT, L"Важное", BtnStyle::Filter);
            app->fltBtns[1] = MakeBtn(app, hwnd, hInst, ID_FLT_HIGH,      L"HIGH",   BtnStyle::Filter);
            app->fltBtns[2] = MakeBtn(app, hwnd, hInst, ID_FLT_WARN,      L"WARN+",  BtnStyle::Filter);
            app->fltBtns[3] = MakeBtn(app, hwnd, hInst, ID_FLT_ALL,       L"Все",    BtnStyle::Filter);

            app->editSearch = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_AUTOHSCROLL,
                                              0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(ID_EDIT_SEARCH), hInst, nullptr);
            SendMessageW(app->editSearch, WM_SETFONT, reinterpret_cast<WPARAM>(app->fontUi), TRUE);
            SendMessageW(app->editSearch, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(L"Фильтр по имени, пути, SteamID, домену..."));

            app->summaryView = CreateWindowExW(0, kSummaryClassName, L"", WS_CHILD | WS_VISIBLE,
                                               0, 0, 0, 0, hwnd, nullptr, hInst, nullptr);
            SetWindowLongPtrW(app->summaryView, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));

            app->editCode = CreateWindowExW(0, L"EDIT", app->launcherSettings.sessionCode.c_str(),
                                            WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                            0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(ID_EDIT_CODE), hInst, nullptr);
            SendMessageW(app->editCode, WM_SETFONT, reinterpret_cast<WPARAM>(app->fontMono), TRUE);
            SendMessageW(app->editCode, EM_SETLIMITTEXT, 48, 0);
            SendMessageW(app->editCode, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(L"A7K9-2B"));

            app->progress = CreateWindowExW(0, PROGRESS_CLASSW, nullptr, WS_CHILD | PBS_MARQUEE,
                                            0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(ID_PROGRESS), hInst, nullptr);
            SendMessageW(app->progress, PBM_SETBARCOLOR, 0, RGB(230, 230, 230));
            SendMessageW(app->progress, PBM_SETBKCOLOR, 0, kColTabBar);

            app->listView = CreateWindowExW(0, WC_LISTVIEWW, L"",
                                            WS_CHILD | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER | LVS_SHAREIMAGELISTS,
                                            0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(ID_LISTVIEW), hInst, nullptr);
            ListView_SetExtendedListViewStyle(app->listView, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES | LVS_EX_LABELTIP);
            ListView_SetBkColor(app->listView, kColSurface);
            ListView_SetTextBkColor(app->listView, kColSurface);
            ListView_SetTextColor(app->listView, kColText);
            ListView_SetImageList(app->listView, app->rowSpacerImg, LVSIL_SMALL);
            SendMessageW(app->listView, WM_SETFONT, reinterpret_cast<WPARAM>(app->fontUi), TRUE);
            TryApplyDarkScrollbar(app->listView);
            SetWindowSubclass(app->listView, ListViewSubclassProc, 1, 0);
            CreateListColumns(app);

            app->details = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                                           0, 0, 0, 0, hwnd, reinterpret_cast<HMENU>(ID_DETAILS), hInst, nullptr);
            SendMessageW(app->details, WM_SETFONT, reinterpret_cast<WPARAM>(app->fontMono), TRUE);
            TryApplyDarkScrollbar(app->details);

            app->qrPanel = CreateWindowExW(0, kQrPanelClassName, L"", WS_CHILD,
                                           0, 0, 0, 0, hwnd, nullptr, hInst, nullptr);
            SetWindowLongPtrW(app->qrPanel, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
            app->btnQrZoom = MakeBtn(app, app->qrPanel, hInst, ID_BTN_QR_ZOOM, L"КРУПНО",   BtnStyle::Flat);
            app->btnQrMode = MakeBtn(app, app->qrPanel, hInst, ID_BTN_QR_MODE,
                                     app->qrUseClicker ? L"КЛИКЕР" : L"ПРЯМОЙ", BtnStyle::Flat);
            app->btnQrHtml = MakeBtn(app, app->qrPanel, hInst, ID_BTN_QR_HTML, L"HTML",     BtnStyle::Primary);
            app->btnQrCopy = MakeBtn(app, app->qrPanel, hInst, ID_BTN_QR_COPY, L"КОП. URL", BtnStyle::Flat);

            RECT rc = {};
            GetClientRect(hwnd, &rc);
            LayoutControls(app, rc.right - rc.left, rc.bottom - rc.top);
            UpdateViewVisibility(app);

            if (app->autoStartPending) {
                app->autoStartPending = false;
                StartCheck(app, CheckKind::All, app->launcherSettings.selectedMask);
            } else {
                StartEnvRefresh(app, L"", false);
            }
            return 0;
        }

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT ps = {};
            HDC hdc = BeginPaint(hwnd, &ps);
            if (app) {
                RECT rc = {};
                GetClientRect(hwnd, &rc);
                int w = rc.right - rc.left;
                int h = rc.bottom - rc.top;

                FillRect(hdc, &rc, app->brBg);

                // Верхняя панель
                RECT rBar = { 0, 0, w, app->topBarH };
                FillRect(hdc, &rBar, app->brBar);

                // Полоса вкладок
                RECT rTabBg = { 0, app->topBarH, w, app->topBarH + app->tabBarH };
                FillRect(hdc, &rTabBg, app->brTabBar);

                // Нижняя строка состояния
                RECT rSb = { 0, h - app->statusBarH, w, h };
                FillRect(hdc, &rSb, app->brBar);

                HPEN pen = CreatePen(PS_SOLID, 1, kColRule);
                HGDIOBJ oldPen = SelectObject(hdc, pen);
                MoveToEx(hdc, 0, app->topBarH - 1, nullptr); LineTo(hdc, w, app->topBarH - 1);
                MoveToEx(hdc, 0, rSb.top, nullptr); LineTo(hdc, w, rSb.top);
                if (app->activeTab != NavTab::Summary) {
                    MoveToEx(hdc, 0, app->rcDetailBox.top, nullptr); LineTo(hdc, w - app->qrPanelW, app->rcDetailBox.top);
                }
                SelectObject(hdc, oldPen);
                DeleteObject(pen);

                SetBkMode(hdc, TRANSPARENT);

                // Логотип gcheck слева в стиле макета Figma
                SelectObject(hdc, app->fontBrandG);
                SetTextColor(hdc, RGB(255, 255, 255));
                RECT rG = { Scale(app, 14), Scale(app, 6), Scale(app, 36), app->topBarH - Scale(app, 4) };
                DrawTextW(hdc, L"g", -1, &rG, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                SelectObject(hdc, app->fontBrandC);
                RECT rC = { Scale(app, 31), Scale(app, 18), Scale(app, 96), app->topBarH - Scale(app, 6) };
                DrawTextW(hdc, L"check", -1, &rC, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                // Метаданные справа от логотипа
                int metaRight = w - Scale(app, 360);
                if (metaRight > Scale(app, 110)) {
                    std::wstring meta;
                    if (!app->env.gameRoot.empty()) {
                        meta = gmc::Utf8ToWide(app->env.branchInfo.branch);
                        if (!app->env.branchInfo.buildId.empty()) meta += L"  " + gmc::Utf8ToWide(app->env.branchInfo.buildId);
                        meta += app->env.baselineLoaded
                            ? (app->env.baselineFromGithub ? L"  [база:GitHub]" : L"  [база:вшита]")
                            : (!app->env.baselineError.empty() ? L"  [ошибка GitHub]" : L"  [без базы]");
                    } else {
                        meta = L"GMod не найден";
                    }
                    if (app->env.procs.empty()) {
                        meta += L"  |  оффлайн";
                    } else {
                        std::wstring procLabel = app->env.procs.front().exeName;
                        for (size_t i = 1; i < app->env.procs.size(); ++i) {
                            if (_wcsicmp(app->env.procs[i].exeName.c_str(), procLabel.c_str()) != 0) {
                                procLabel = L"GMod";
                                break;
                            }
                        }
                        meta += L"  |  " + procLabel + L" (" + std::to_wstring(app->env.procs.size()) + L")";
                    }
                    meta += app->isAdmin ? L"  |  ADMIN" : L"  |  USER";

                    RECT rMeta = { Scale(app, 96), 0, metaRight, app->topBarH };
                    SelectObject(hdc, app->fontMono);
                    SetTextColor(hdc, kColMuted);
                    DrawTextW(hdc, meta.c_str(), -1, &rMeta, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                }

                // Рамка поля ввода (Поиск или Код сессии)
                if (app->activeTab == NavTab::Summary) {
                    DrawFlatBox(hdc, app->rcCodeBox, kColBar, kColRule);
                } else {
                    DrawFlatBox(hdc, app->rcSearchBox, kColSurface, kColRule);
                }

                // Нижняя строка состояния
                RECT rSt = { Scale(app, 12), rSb.top, w - Scale(app, 160), rSb.bottom };
                SelectObject(hdc, app->fontMono);
                SetTextColor(hdc, kColMuted);
                DrawTextW(hdc, app->statusText.c_str(), -1, &rSt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

                std::wstring upTxt = L"uptime: " + gmc::Utf8ToWide(gmc::FormatSystemUptime());
                RECT rUp = { w - Scale(app, 154), rSb.top, w - Scale(app, 12), rSb.bottom };
                DrawTextW(hdc, upTxt.c_str(), -1, &rUp, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_DRAWITEM: {
            if (app) {
                auto* dis = reinterpret_cast<DRAWITEMSTRUCT*>(lParam);
                if (dis->CtlType == ODT_BUTTON) {
                    DrawCustomButton(app, dis);
                    return TRUE;
                }
            }
            break;
        }

        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORSTATIC: {
            if (app) {
                HDC hdc = reinterpret_cast<HDC>(wParam);
                HWND ctrl = reinterpret_cast<HWND>(lParam);
                if (ctrl == app->editCode) {
                    SetBkColor(hdc, kColBar);
                    SetTextColor(hdc, kColText);
                    return reinterpret_cast<LRESULT>(app->brBar);
                }
                SetBkColor(hdc, kColSurface);
                SetTextColor(hdc, kColText);
                return reinterpret_cast<LRESULT>(app->brSurface);
            }
            break;
        }

        case WM_GETMINMAXINFO: {
            if (app) {
                auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
                mmi->ptMinTrackSize.x = Scale(app, 1080);
                mmi->ptMinTrackSize.y = Scale(app, 620);
            }
            return 0;
        }

        case WM_SIZE: {
            if (app && wParam != SIZE_MINIMIZED) {
                LayoutControls(app, LOWORD(lParam), HIWORD(lParam));
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }

        case WM_DPICHANGED: {
            if (app) {
                app->dpi = HIWORD(wParam);
                RecreateResources(app);
                SendMessageW(app->listView, WM_SETFONT, reinterpret_cast<WPARAM>(app->fontUi), TRUE);
                SendMessageW(app->details, WM_SETFONT, reinterpret_cast<WPARAM>(app->fontMono), TRUE);
                SendMessageW(app->editSearch, WM_SETFONT, reinterpret_cast<WPARAM>(app->fontUi), TRUE);
                SendMessageW(app->editCode, WM_SETFONT, reinterpret_cast<WPARAM>(app->fontMono), TRUE);
                RescaleListColumns(app);
                auto* s = reinterpret_cast<RECT*>(lParam);
                SetWindowPos(hwnd, nullptr, s->left, s->top, s->right - s->left, s->bottom - s->top, SWP_NOZORDER | SWP_NOACTIVATE);
                InvalidateRect(hwnd, nullptr, TRUE);
            }
            return 0;
        }

        case WM_TIMER: {
            if (app && wParam == kQrDebounceTimerId) {
                KillTimer(hwnd, kQrDebounceTimerId);
                if (app->hasRunAny && app->qrUseClicker) {
                    RebuildQrReport(app, true);
                }
                return 0;
            }
            break;
        }

        case WM_COMMAND: {
            if (!app) break;
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);

            if (id >= ID_TAB_BASE && id < ID_TAB_BASE + static_cast<int>(NavTab::Count)) {
                app->activeTab = static_cast<NavTab>(id - ID_TAB_BASE);
                RECT rc = {};
                GetClientRect(hwnd, &rc);
                LayoutControls(app, rc.right - rc.left, rc.bottom - rc.top);
                UpdateViewVisibility(app);
                return 0;
            }

            if (id == ID_EDIT_SEARCH && code == EN_CHANGE) {
                app->searchQuery = GetEditText(app->editSearch);
                PopulateListView(app);
                return 0;
            }

            if (id == ID_EDIT_CODE && code == EN_CHANGE) {
                if (app->hasRunAny) {
                    RebuildQrReport(app, false);
                    if (app->qrUseClicker) {
                        SetTimer(hwnd, kQrDebounceTimerId, 600, nullptr);
                    }
                }
                return 0;
            }

            switch (id) {
                case ID_BTN_FULL_SCAN:
                    if (app->busy) {
                        app->cancelRequested.store(true);
                        app->statusText = L"Остановка...";
                        InvalidateRect(hwnd, nullptr, FALSE);
                    } else {
                        StartCheck(app, CheckKind::All, app->launcherSettings.selectedMask);
                    }
                    break;
                case ID_BTN_TAB_SCAN:
                    if (app->activeTab != NavTab::Summary && app->activeTab != NavTab::AllFindings && app->activeTab != NavTab::Timeline) {
                        StartCheck(app, TabToCheckKind(app->activeTab));
                    }
                    break;
                case ID_BTN_ADMIN:    RelaunchAsAdmin(app); break;
                case ID_BTN_REPORT:   SaveReport(app); break;
                case ID_BTN_QR_HTML:  OpenFullHtmlReport(app); break;
                case ID_BTN_QR_ZOOM:  ShowQrZoomModal(app); break;
                case ID_BTN_QR_MODE:
                    if (!app->qrUseClicker) {
                        const wchar_t* consentMsg =
                            L"Включить режим «КЛИКЕР»?\n\n"
                            L"ВНИМАНИЕ: полный НЕЗАШИФРОВАННЫЙ отчёт (пути к файлам, URL, сведения Steam, "
                            L"SHA-256 хэши и код сессии) будет отправлен POST-запросом во внешний сервис "
                            L"clck.ru (или tinyurl.com при резерве) для получения короткой ссылки.\n\n"
                            L"Продолжить?";
                        if (MessageBoxW(hwnd, consentMsg, L"gcheck — Передача отчёта во внешний сервис",
                                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
                            break;
                        }
                        app->qrUseClicker = true;
                    } else {
                        KillTimer(hwnd, kQrDebounceTimerId);
                        app->qrUseClicker = false;
                        app->qrPendingRerun = false;
                    }
                    SetWindowTextW(app->btnQrMode, app->qrUseClicker ? L"КЛИКЕР" : L"ПРЯМОЙ");
                    InvalidateRect(app->btnQrMode, nullptr, FALSE);
                    RebuildQrReport(app, true);
                    {
                        RECT rc = {};
                        GetClientRect(hwnd, &rc);
                        LayoutControls(app, rc.right - rc.left, rc.bottom - rc.top);
                    }
                    break;
                case ID_BTN_QR_COPY:
                    if (app->qrBundle.ok && !app->qrBundle.url.empty()) {
                        CopyToClipboardText(hwnd, gmc::Utf8ToWide(app->qrBundle.url));
                        app->statusText = ComposeStatusWithQr(app, L"URL скопирован");
                        InvalidateRect(hwnd, nullptr, FALSE);
                    }
                    break;
                case ID_BTN_FOLDER: {
                    if (app->busy || app->envBusy) break;
                    std::wstring chosen = PickFolderDialog(hwnd, !app->customGamePath.empty() ? app->customGamePath : app->env.gameRoot);
                    if (!chosen.empty()) {
                        app->customGamePath = chosen;
                        app->folderSeq.fetch_add(1);
                        app->ranKinds[KindIndex(CheckKind::GameDisk)] = false;
                        app->errorsByKind[KindIndex(CheckKind::GameDisk)].clear();
                        app->allRows.erase(std::remove_if(app->allRows.begin(), app->allRows.end(), [](const ResultRow& r) {
                            return r.source == CheckKind::GameDisk;
                        }), app->allRows.end());
                        RecalcTotals(app);
                        if (app->hasRunAny) {
                            RebuildAppMetaFromRanKinds(app);
                            RebuildQrReport(app, false);
                        }
                        app->statusText = L"Папка игры изменена — обновление данных...";
                        StartEnvRefresh(app, app->customGamePath, true);
                        UpdateViewVisibility(app);
                        InvalidateRect(hwnd, nullptr, FALSE);
                    }
                    break;
                }

                case ID_FLT_IMPORTANT: app->filterMode = FILTER_IMPORTANT; RefreshFilterBtns(app); PopulateListView(app); break;
                case ID_FLT_HIGH:      app->filterMode = FILTER_HIGH;      RefreshFilterBtns(app); PopulateListView(app); break;
                case ID_FLT_WARN:      app->filterMode = FILTER_WARN;      RefreshFilterBtns(app); PopulateListView(app); break;
                case ID_FLT_ALL:       app->filterMode = FILTER_ALL;       RefreshFilterBtns(app); PopulateListView(app); break;

                case ID_MENU_OPEN_LOC:  OpenFileLocation(hwnd, GetSelectedRow(app)); break;
                case ID_MENU_COPY_PATH: {
                    const ResultRow* r = GetSelectedRow(app);
                    if (r && !r->path.empty()) CopyToClipboardText(hwnd, r->path);
                    break;
                }
                case ID_MENU_COPY_URL: {
                    const ResultRow* r = GetSelectedRow(app);
                    if (r && !r->url.empty()) CopyToClipboardText(hwnd, gmc::Utf8ToWide(r->url));
                    break;
                }
                case ID_MENU_COPY_HASH: {
                    const ResultRow* r = GetSelectedRow(app);
                    if (r && !r->sha256.empty()) CopyToClipboardText(hwnd, gmc::Utf8ToWide(r->sha256));
                    break;
                }
                case ID_MENU_WHITELIST: AddSelectedToWhitelist(app, GetSelectedRow(app)); break;
            }
            return 0;
        }

        case WM_NOTIFY: {
            if (!app) break;
            auto* hdr = reinterpret_cast<NMHDR*>(lParam);
            if (hdr->hwndFrom == app->listView) {
                if (hdr->code == LVN_ITEMCHANGED) {
                    const ResultRow* row = GetSelectedRow(app);
                    if (row) SetWindowTextW(app->details, row->detailsText.c_str());
                } else if (hdr->code == NM_DBLCLK) {
                    OpenFileLocation(hwnd, GetSelectedRow(app));
                } else if (hdr->code == NM_RCLICK) {
                    const ResultRow* row = GetSelectedRow(app);
                    if (row) {
                        HMENU menu = CreatePopupMenu();
                        UINT fileFlags = row->hasFile ? MF_STRING : (MF_STRING | MF_GRAYED);
                        UINT hashFlags = !row->sha256.empty() ? MF_STRING : (MF_STRING | MF_GRAYED);
                        AppendMenuW(menu, fileFlags, ID_MENU_OPEN_LOC, L"Открыть в Проводнике");
                        AppendMenuW(menu, fileFlags, ID_MENU_COPY_PATH, L"Копировать путь");
                        if (!row->url.empty()) AppendMenuW(menu, MF_STRING, ID_MENU_COPY_URL, L"Копировать URL");
                        AppendMenuW(menu, hashFlags, ID_MENU_COPY_HASH, L"Копировать SHA-256");
                        AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                        AppendMenuW(menu, hashFlags, ID_MENU_WHITELIST, L"В белый список (SHA-256)");
                        POINT pt = {};
                        GetCursorPos(&pt);
                        TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
                        DestroyMenu(menu);
                    }
                } else if (hdr->code == NM_CUSTOMDRAW) {
                    auto* cd = reinterpret_cast<NMLVCUSTOMDRAW*>(lParam);
                    if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                    if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) return CDRF_NOTIFYSUBITEMDRAW;
                    if (cd->nmcd.dwDrawStage == (CDDS_ITEMPREPAINT | CDDS_SUBITEM)) {
                        size_t pos = static_cast<size_t>(cd->nmcd.dwItemSpec);
                        if (pos < app->visibleIndices.size()) {
                            size_t rowIdx = app->visibleIndices[pos];
                            if (rowIdx < app->allRows.size()) {
                                const auto& row = app->allRows[rowIdx];
                                bool sel = (ListView_GetItemState(app->listView, static_cast<int>(pos), LVIS_SELECTED) & LVIS_SELECTED) != 0;
                                if (sel) {
                                    cd->clrTextBk = kColSelectBg;
                                    cd->clrText = RGB(255, 255, 255);
                                } else {
                                    cd->clrTextBk = (row.risk == gmc::RiskLevel::High) ? kColHighBg :
                                                    (row.risk == gmc::RiskLevel::Warn) ? kColWarnBg : kColSurface;
                                    if (cd->iSubItem == 0) {
                                        cd->clrText = (row.risk == gmc::RiskLevel::High) ? kColHigh :
                                                      (row.risk == gmc::RiskLevel::Warn) ? kColWarn :
                                                      (row.risk == gmc::RiskLevel::Info) ? kColInfo : kColOk;
                                    } else if (cd->iSubItem == 1 || cd->iSubItem == 4) {
                                        cd->clrText = kColMuted;
                                    } else {
                                        cd->clrText = kColText;
                                    }
                                }
                            }
                        }
                        return CDRF_NEWFONT;
                    }
                }
            }
            break;
        }

        case WM_APP_PROGRESS: {
            std::unique_ptr<std::wstring> txt(reinterpret_cast<std::wstring*>(lParam));
            if (app && txt) {
                app->statusText = *txt;
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }

        case WM_APP_ENV_DONE: {
            std::unique_ptr<EnvTaskResult> info(reinterpret_cast<EnvTaskResult*>(lParam));
            if (!app) return 0;
            if (app->envWorker.joinable()) app->envWorker.join();
            app->envBusy = false;
            if (app->btnFolder) EnableWindow(app->btnFolder, !app->busy);
            if (info && info->seq == app->envSeq && info->folderSeq == app->folderSeq.load() && !app->busy) {
                if (!info->error.empty()) {
                    app->statusText = L"Ошибка чтения окружения: " + gmc::Utf8ToWide(SanitizeAndRedactUtf8(info->error));
                } else {
                    app->env = std::move(info->env);
                    if (info->fromFolderPick) {
                        app->statusText = L"Папка игры обновлена";
                    }
                }
            }
            if (app->summaryView) InvalidateRect(app->summaryView, nullptr, FALSE);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        case WM_APP_CHECK_DONE: {
            std::unique_ptr<CheckTaskResult> res(reinterpret_cast<CheckTaskResult*>(lParam));
            if (!app) return 0;
            if (app->worker.joinable()) app->worker.join();

            if (res) {
                app->env = std::move(res->env);
                app->lastTimestamp = res->timestamp;
                app->frozenUptime = res->frozenUptime.empty() ? gmc::FormatSystemUptime() : res->frozenUptime;
                app->lastCanceled = res->canceled;
                app->lastHadNoTarget = res->hadNoTarget;
                app->lastBaselineLoaded = res->baselineLoaded;
                app->lastWhitelistActive = res->whitelistActive;
                app->lastWhitelistSuppressed = res->whitelistSuppressed;
                app->lastWhitelistSha256 = res->whitelistSha256;
                app->lastWhitelistPath = res->whitelistPath;
                app->hasRunAny = true;

                if (res->kind == CheckKind::All) {
                    app->allRows = std::move(res->rows);
                    app->errorsByKind[0] = std::move(res->errorsByKind[0]);
                    for (int i = 1; i < 9; ++i) {
                        app->ranKinds[i] = (res->actualCompletedMask & (1u << (i - 1))) != 0;
                        app->errorsByKind[i] = std::move(res->errorsByKind[i]);
                    }
                } else {
                    int kIdx = KindIndex(res->kind);
                    app->ranKinds[kIdx] = (res->actualCompletedMask & (1u << (kIdx - 1))) != 0;
                    app->errorsByKind[0] = std::move(res->errorsByKind[0]);
                    app->errorsByKind[kIdx] = std::move(res->errorsByKind[kIdx]);
                    app->allRows.erase(std::remove_if(app->allRows.begin(), app->allRows.end(), [&](const ResultRow& r) {
                        return r.source == res->kind;
                    }), app->allRows.end());
                    app->allRows.insert(app->allRows.end(),
                                        std::make_move_iterator(res->rows.begin()),
                                        std::make_move_iterator(res->rows.end()));
                }

                for (auto& r : app->allRows) {
                    if (r.sortKeyLower.empty() && !r.itemName.empty()) {
                        r.sortKeyLower = gmc::ToLower(r.itemName);
                    }
                }
                std::stable_sort(app->allRows.begin(), app->allRows.end(), [](const ResultRow& a, const ResultRow& b) {
                    if (a.risk != b.risk) return static_cast<int>(a.risk) > static_cast<int>(b.risk);
                    return a.sortKeyLower < b.sortKeyLower;
                });

                RecalcTotals(app);
                RebuildAppMetaFromRanKinds(app);
                RebuildQrReport(app, true);

                VerdictInfo v = ComputeVerdict(app);
                std::wostringstream ss;
                if (res->canceled) {
                    ss << L"Отменено за " << std::fixed << std::setprecision(1) << res->elapsedSec << L" с";
                } else if (v.incomplete && app->countHigh == 0 && app->countWarn == 0) {
                    ss << L"Неполная проверка за " << std::fixed << std::setprecision(1) << res->elapsedSec << L" с";
                } else {
                    ss << L"Готово за " << std::fixed << std::setprecision(1) << res->elapsedSec << L" с";
                }
                if (!app->lastErrors.empty()) ss << L"  |  ограничений/ошибок: " << app->lastErrors.size();
                if (!app->lastSkippedSections.empty()) ss << L"  |  пропущено: " << app->lastSkippedSections.size();
                app->baseStatusText = ss.str();
                app->statusText = app->baseStatusText;
            }

            SetBusy(app, false);
            {
                RECT rc = {};
                GetClientRect(hwnd, &rc);
                LayoutControls(app, rc.right - rc.left, rc.bottom - rc.top);
            }
            UpdateViewVisibility(app);
            return 0;
        }

        case WM_APP_QR_SHORTENED: {
            std::unique_ptr<QrShortenResult> res(reinterpret_cast<QrShortenResult*>(lParam));
            if (!app) return 0;
            if (app->qrWorker.joinable()) app->qrWorker.join();

            if (app->qrPendingRerun && app->qrUseClicker && !app->shuttingDown.load()) {
                app->qrPendingRerun = false;
                RebuildQrReport(app, true);
                return 0;
            }
            if (!res || res->seq != app->qrGenSeq.load()) return 0;
            app->qrShortening = false;
            std::wstring qrNote;
            if (res->ok && res->qr.IsValid()) {
                app->qrBundle.ok = true;
                app->qrBundle.url = res->shortUrl;
                app->qrBundle.fullUrl = res->fullUrl;
                app->qrBundle.shortService = res->service;
                app->qrBundle.isShortened = true;
                app->qrBundle.shortenError.clear();
                app->qrBundle.qr = std::move(res->qr);
                app->qrBundle.includedRows = res->includedRows;
                app->qrBundle.totalRows = res->totalRows;
                app->qrBundle.jsonBytes = res->jsonBytes;
                app->qrBundle.deflatedBytes = res->deflatedBytes;
                app->qrBundle.truncFlags = res->truncFlags;
                app->qrBundle.truncated = (res->truncFlags != gmc::QR_TRUNC_NONE) || (res->includedRows < res->totalRows);
                app->qrBundle.pathsDropped = (res->truncFlags & gmc::QR_TRUNC_PATHS) != 0;
                app->qrBundle.droppedHigh = res->droppedHigh;
                app->qrBundle.droppedWarn = res->droppedWarn;
                app->qrBundle.droppedInfo = res->droppedInfo;
                qrNote = (app->qrBundle.truncated ? L"QR кликер (усечён): " : L"QR кликер: ") + gmc::Utf8ToWide(res->shortUrl);
            } else {
                app->qrBundle.shortenError = res->error;
                qrNote = L"кликер недоступен — прямой QR";
            }
            app->statusText = ComposeStatusWithQr(app, qrNote);
            {
                RECT rc = {};
                GetClientRect(hwnd, &rc);
                LayoutControls(app, rc.right - rc.left, rc.bottom - rc.top);
            }
            if (app->qrPanel) InvalidateRect(app->qrPanel, nullptr, FALSE);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        case WM_DESTROY: {
            if (app) {
                KillTimer(hwnd, kQrDebounceTimerId);
                if (app->qrAlive) app->qrAlive->store(false);
                app->shuttingDown.store(true);
                app->cancelRequested.store(true);
                if (app->worker.joinable()) app->worker.join();
                if (app->envWorker.joinable()) app->envWorker.join();
                if (app->qrWorker.joinable()) app->qrWorker.join();

                MSG drain = {};
                while (PeekMessageW(&drain, nullptr, WM_APP_PROGRESS, WM_APP_PROGRESS, PM_REMOVE)) {
                    std::unique_ptr<std::wstring> p(reinterpret_cast<std::wstring*>(drain.lParam));
                }
                while (PeekMessageW(&drain, nullptr, WM_APP_ENV_DONE, WM_APP_ENV_DONE, PM_REMOVE)) {
                    std::unique_ptr<EnvTaskResult> p(reinterpret_cast<EnvTaskResult*>(drain.lParam));
                }
                while (PeekMessageW(&drain, nullptr, WM_APP_CHECK_DONE, WM_APP_CHECK_DONE, PM_REMOVE)) {
                    std::unique_ptr<CheckTaskResult> p(reinterpret_cast<CheckTaskResult*>(drain.lParam));
                }
                while (PeekMessageW(&drain, nullptr, WM_APP_QR_SHORTENED, WM_APP_QR_SHORTENED, PM_REMOVE)) {
                    std::unique_ptr<QrShortenResult> p(reinterpret_cast<QrShortenResult*>(drain.lParam));
                }

                if (app->listView && IsWindow(app->listView)) {
                    ListView_SetImageList(app->listView, nullptr, LVSIL_SMALL);
                }
                if (app->fontBrandG) DeleteObject(app->fontBrandG);
                if (app->fontBrandC) DeleteObject(app->fontBrandC);
                if (app->fontUi) DeleteObject(app->fontUi);
                if (app->fontUiBold) DeleteObject(app->fontUiBold);
                if (app->fontTitle) DeleteObject(app->fontTitle);
                if (app->fontSmall) DeleteObject(app->fontSmall);
                if (app->fontMono) DeleteObject(app->fontMono);
                if (app->rowSpacerImg) ImageList_Destroy(app->rowSpacerImg);
                if (app->brBg) DeleteObject(app->brBg);
                if (app->brBar) DeleteObject(app->brBar);
                if (app->brTabBar) DeleteObject(app->brTabBar);
                if (app->brSurface) DeleteObject(app->brSurface);
            }
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    gmc::HardenDllSearchOrder();
    EnableDpiAwareness();

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSEXW sumCls = {};
    sumCls.cbSize = sizeof(sumCls);
    sumCls.style = CS_HREDRAW | CS_VREDRAW;
    sumCls.lpfnWndProc = SummaryWndProc;
    sumCls.hInstance = hInstance;
    sumCls.hCursor = LoadCursorW(nullptr, IDC_HAND);
    sumCls.lpszClassName = kSummaryClassName;
    RegisterClassExW(&sumCls);

    WNDCLASSEXW qrCls = {};
    qrCls.cbSize = sizeof(qrCls);
    qrCls.style = CS_HREDRAW | CS_VREDRAW;
    qrCls.lpfnWndProc = QrPanelWndProc;
    qrCls.hInstance = hInstance;
    qrCls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    qrCls.lpszClassName = kQrPanelClassName;
    RegisterClassExW(&qrCls);

    WNDCLASSEXW zoomCls = {};
    zoomCls.cbSize = sizeof(zoomCls);
    zoomCls.style = CS_HREDRAW | CS_VREDRAW;
    zoomCls.lpfnWndProc = QrZoomWndProc;
    zoomCls.hInstance = hInstance;
    zoomCls.hCursor = LoadCursorW(nullptr, IDC_HAND);
    zoomCls.lpszClassName = kQrZoomClassName;
    RegisterClassExW(&zoomCls);

    WNDCLASSEXW mainCls = {};
    mainCls.cbSize = sizeof(mainCls);
    mainCls.style = CS_HREDRAW | CS_VREDRAW;
    mainCls.lpfnWndProc = MainWndProc;
    mainCls.hInstance = hInstance;
    mainCls.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    mainCls.hIcon = LoadIconW(nullptr, IDI_SHIELD);
    mainCls.hIconSm = LoadIconW(nullptr, IDI_SHIELD);
    mainCls.hbrBackground = nullptr;
    mainCls.lpszClassName = kMainClassName;
    RegisterClassExW(&mainCls);

    AppState app;
    app.exeDir = gmc::GetExecutableDirectory();
    if (gmc::ShowFigmaLauncher(hInstance, app.exeDir, app.launcherSettings)) {
        app.autoStartPending = true;
    } else {
        return 0;
    }

    UINT sysDpi = 96;
    HDC dc = GetDC(nullptr);
    if (dc) { sysDpi = static_cast<UINT>(GetDeviceCaps(dc, LOGPIXELSX)); ReleaseDC(nullptr, dc); }

    std::wstring title = std::wstring(L"gcheck v") + gmc::kAppVersion;
    HWND hwnd = CreateWindowExW(
        0, kMainClassName, title.c_str(),
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT,
        MulDiv(1240, static_cast<int>(sysDpi), 96),
        MulDiv(680, static_cast<int>(sysDpi), 96),
        nullptr, nullptr, hInstance, &app
    );
    if (!hwnd) return 1;

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}
