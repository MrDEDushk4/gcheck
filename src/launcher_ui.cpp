#include "launcher_ui.hpp"
#include "repo_config.hpp"
#include "resource.h"
#include "utils.hpp"
#include "win_raii.hpp"

#include <objidl.h>
#include <commctrl.h>
#include <mmsystem.h>
#include <shellapi.h>
#include <shlwapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#ifndef min
#define min(a, b) (((a) < (b)) ? (a) : (b))
#define GMC_UNDEF_MIN
#endif
#ifndef max
#define max(a, b) (((a) > (b)) ? (a) : (b))
#define GMC_UNDEF_MAX
#endif
#include <gdiplus.h>
#ifdef GMC_UNDEF_MIN
#undef min
#undef GMC_UNDEF_MIN
#endif
#ifdef GMC_UNDEF_MAX
#undef max
#undef GMC_UNDEF_MAX
#endif

namespace gmc {

namespace {

constexpr const wchar_t* kLauncherClass = L"GCheckFigmaLauncherWnd";
constexpr const wchar_t* kSettingsClass = L"GCheckSettingsWnd";

constexpr int kBaseW = 712;
constexpr int kBaseH = 512;
constexpr int kCornerR = 15;
constexpr UINT_PTR kAnimTimerId = 1;
constexpr UINT kAnimTickMs = 10; // высокая частота тиков с timeBeginPeriod(1) для плавных 60+ FPS
constexpr UINT WM_APP_UPDATE_INFO = WM_APP + 6;

// Палитра тёмного окна настроек (весь текст строго светлый / белый)
constexpr COLORREF kSetBg      = RGB(34, 34, 34);
constexpr COLORREF kSetCard    = RGB(43, 43, 43);
constexpr COLORREF kSetInput   = RGB(26, 26, 26);
constexpr COLORREF kSetBorder  = RGB(68, 68, 68);
constexpr COLORREF kSetAccent  = RGB(236, 236, 236);
constexpr COLORREF kSetAccentH = RGB(255, 255, 255);
constexpr COLORREF kSetWhite   = RGB(246, 246, 246);
constexpr COLORREF kSetLight   = RGB(220, 220, 220);
constexpr COLORREF kSetMuted   = RGB(166, 166, 166);

enum class HoverZone {
    None,
    Start,
    Info,
    Settings,
    Minimize,
    Close
};

enum SettingsCtrlId : int {
    ID_SET_FULL = 1001,
    ID_SET_PARTIAL = 1002,
    ID_SET_CHK_BASE = 1010, // 1010..1017
    ID_SET_CODE = 1020,
    ID_SET_OK = 1030,
    ID_SET_CANCEL = 1031
};

float Clamp01(float v) {
    if (v < 0.0f) return 0.0f;
    if (v > 1.0f) return 1.0f;
    return v;
}

float EaseOutCubic(float t) {
    t = Clamp01(t);
    float u = 1.0f - t;
    return 1.0f - u * u * u;
}

float EaseInOutCubic(float t) {
    t = Clamp01(t);
    if (t < 0.5f) {
        return 4.0f * t * t * t;
    }
    float u = -2.0f * t + 2.0f;
    return 1.0f - (u * u * u) * 0.5f;
}

BYTE AlphaByte(int baseAlpha, float factor) {
    int a = static_cast<int>(std::lround(static_cast<float>(baseAlpha) * Clamp01(factor)));
    return static_cast<BYTE>(std::clamp(a, 0, 255));
}

Gdiplus::Color LerpColor(Gdiplus::Color a, Gdiplus::Color b, float t, float alphaFactor = 1.0f) {
    t = Clamp01(t);
    auto lerp = [&](BYTE x, BYTE y) -> BYTE {
        return static_cast<BYTE>(std::lround(x + (y - x) * t));
    };
    BYTE al = AlphaByte(lerp(a.GetA(), b.GetA()), alphaFactor);
    return Gdiplus::Color(al, lerp(a.GetR(), b.GetR()), lerp(a.GetG(), b.GetG()), lerp(a.GetB(), b.GetB()));
}

struct LauncherState {
    HWND hwnd = nullptr;
    HINSTANCE hInst = nullptr;
    std::wstring exeDir;
    LauncherSettings* settings = nullptr;
    bool startRequested = false;
    bool closed = false;
    std::shared_ptr<std::atomic<bool>> alive = std::make_shared<std::atomic<bool>>(true);
    std::thread updateWorker;

    float scale = 1.0f;
    HoverZone hover = HoverZone::None;
    bool trackingLeave = false;
    bool timerRunning = false;

    // Временная шкала анимаций
    std::chrono::steady_clock::time_point animStart;
    std::chrono::steady_clock::time_point lastTick;
    float introElapsed = 0.0f;

    // Плавные значения наведения (0..1)
    float hStart = 0.0f;
    float hInfo = 0.0f;
    float hGear = 0.0f;
    float hMin = 0.0f;
    float hClose = 0.0f;

    IStream* garryStream = nullptr;
    Gdiplus::Image* garryImg = nullptr;
    Gdiplus::Bitmap* garryScaled = nullptr; // предмасштабированный 306x306 кэш для плавных 60+ FPS
    Gdiplus::PrivateFontCollection* privFonts = nullptr;
    std::wstring russoFamilyName = L"Arial";
    bool hasRusso = false;

    Gdiplus::GraphicsPath* pathInfo = nullptr;
    Gdiplus::GraphicsPath* pathStart = nullptr;
    HDC layerDc = nullptr;
    HBITMAP layerBmp = nullptr;
    HGDIOBJ layerOldBmp = nullptr;
    int layerW = 0;
    int layerH = 0;
};

struct SettingsDialogState {
    LauncherSettings temp;
    bool accepted = false;
    bool done = false;
    UINT dpi = 96;

    bool fullScan = true;
    bool secChecked[8] = {};

    HWND btnFull = nullptr;
    HWND btnPartial = nullptr;
    HWND btnSecs[8] = {};
    HWND editCode = nullptr;
    HWND btnOk = nullptr;
    HWND btnCancel = nullptr;

    std::unordered_map<HWND, bool> btnHover;

    HFONT fontUi = nullptr;
    HFONT fontBold = nullptr;
    HFONT fontTitle = nullptr;
    HFONT fontSmall = nullptr;
    HBRUSH brBg = nullptr;
    HBRUSH brCard = nullptr;
    HBRUSH brInput = nullptr;
};

float QueryDpiScale(HWND hwnd) {
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        using Fn = UINT(WINAPI*)(HWND);
        auto fn = reinterpret_cast<Fn>(GetProcAddress(user32, "GetDpiForWindow"));
        if (fn && hwnd) {
            UINT d = fn(hwnd);
            if (d > 0) return static_cast<float>(d) / 96.0f;
        }
    }
    HDC hdc = GetDC(hwnd);
    UINT d = hdc ? static_cast<UINT>(GetDeviceCaps(hdc, LOGPIXELSX)) : 96;
    if (hdc) ReleaseDC(hwnd, hdc);
    return (d > 0 ? static_cast<float>(d) : 96.0f) / 96.0f;
}

void BuildPanelPaths(LauncherState* st) {
    delete st->pathInfo;
    delete st->pathStart;

    // Точная геометрия из Figma panel_info.svg (смещение y=277)
    st->pathInfo = new Gdiplus::GraphicsPath();
    st->pathInfo->AddLine(0.0f, 277.0f, 286.0f, 435.0f);
    st->pathInfo->AddLine(286.0f, 435.0f, 66.5f, 512.0f);
    st->pathInfo->AddLine(66.5f, 512.0f, 15.0f, 512.0f);
    st->pathInfo->AddArc(0.0f, 482.0f, 30.0f, 30.0f, 90.0f, 90.0f);
    st->pathInfo->CloseFigure();

    // Точная геометрия из Figma panel_start.svg (смещение x=66.5, y=285.5)
    st->pathStart = new Gdiplus::GraphicsPath();
    st->pathStart->AddLine(66.5f, 512.0f, 712.0f, 285.5f);
    st->pathStart->AddLine(712.0f, 285.5f, 712.0f, 497.0f);
    st->pathStart->AddArc(682.0f, 482.0f, 30.0f, 30.0f, 0.0f, 90.0f);
    st->pathStart->CloseFigure();
}

void LoadEmbeddedAssets(LauncherState* st) {
    HRSRC hPng = FindResourceW(st->hInst, MAKEINTRESOURCEW(IDR_GARRY_PNG), RT_RCDATA);
    if (hPng) {
        HGLOBAL hMem = LoadResource(st->hInst, hPng);
        DWORD sz = SizeofResource(st->hInst, hPng);
        void* ptr = hMem ? LockResource(hMem) : nullptr;
        if (ptr && sz > 0) {
            st->garryStream = SHCreateMemStream(static_cast<const BYTE*>(ptr), static_cast<UINT>(sz));
            if (st->garryStream) {
                st->garryImg = Gdiplus::Image::FromStream(st->garryStream);
                if (!st->garryImg || st->garryImg->GetLastStatus() != Gdiplus::Ok) {
                    delete st->garryImg;
                    st->garryImg = nullptr;
                } else {
                    // Предмасштабируем один раз под реальный DPI, чтобы не делать 1024x1024 bicubic каждый кадр
                    int dstSz = std::max(1, static_cast<int>(std::lround(306.0f * st->scale)));
                    st->garryScaled = new Gdiplus::Bitmap(dstSz, dstSz, PixelFormat32bppPARGB);
                    if (!st->garryScaled || st->garryScaled->GetLastStatus() != Gdiplus::Ok) {
                        delete st->garryScaled;
                        st->garryScaled = nullptr;
                    } else {
                        Gdiplus::Graphics sg(st->garryScaled);
                        sg.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
                        sg.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
                        sg.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
                        sg.DrawImage(st->garryImg, Gdiplus::Rect(0, 0, dstSz, dstSz));
                    }
                }
            }
        }
    }

    HRSRC hTtf = FindResourceW(st->hInst, MAKEINTRESOURCEW(IDR_RUSSO_TTF), RT_RCDATA);
    if (hTtf) {
        HGLOBAL hMem = LoadResource(st->hInst, hTtf);
        DWORD sz = SizeofResource(st->hInst, hTtf);
        void* ptr = hMem ? LockResource(hMem) : nullptr;
        if (ptr && sz > 0) {
            st->privFonts = new Gdiplus::PrivateFontCollection();
            if (st->privFonts->AddMemoryFont(ptr, static_cast<INT>(sz)) == Gdiplus::Ok &&
                st->privFonts->GetFamilyCount() > 0) {
                Gdiplus::FontFamily fam;
                INT found = 0;
                st->privFonts->GetFamilies(1, &fam, &found);
                if (found > 0) {
                    wchar_t name[LF_FACESIZE] = {};
                    if (fam.GetFamilyName(name) == Gdiplus::Ok && name[0] != L'\0') {
                        st->russoFamilyName = name;
                        st->hasRusso = true;
                    }
                }
            }
        }
    }
}

void CleanupLauncherAssets(LauncherState* st) {
    if (st->layerDc) {
        if (st->layerOldBmp) SelectObject(st->layerDc, st->layerOldBmp);
        if (st->layerBmp) DeleteObject(st->layerBmp);
        DeleteDC(st->layerDc);
        st->layerDc = nullptr;
        st->layerBmp = nullptr;
        st->layerOldBmp = nullptr;
        st->layerW = 0;
        st->layerH = 0;
    }
    delete st->pathInfo;
    st->pathInfo = nullptr;
    delete st->pathStart;
    st->pathStart = nullptr;
    delete st->garryScaled;
    st->garryScaled = nullptr;
    delete st->garryImg;
    st->garryImg = nullptr;
    if (st->garryStream) {
        st->garryStream->Release();
        st->garryStream = nullptr;
    }
    delete st->privFonts;
    st->privFonts = nullptr;
}

void EnsureAnimTimer(LauncherState* st) {
    if (!st->timerRunning && st->hwnd) {
        if (SetTimer(st->hwnd, kAnimTimerId, kAnimTickMs, nullptr) != 0) {
            timeBeginPeriod(1);
            st->lastTick = std::chrono::steady_clock::now();
            st->timerRunning = true;
        }
    }
}

void StopAnimTimer(LauncherState* st) {
    if (st->timerRunning) {
        if (st->hwnd) KillTimer(st->hwnd, kAnimTimerId);
        timeEndPeriod(1);
        st->timerRunning = false;
    }
}

bool StepApproach(float& cur, float target, float dt, float speed) {
    float diff = target - cur;
    if (std::fabs(diff) <= 0.004f) {
        cur = target;
        return false;
    }
    float step = 1.0f - std::exp(-speed * dt);
    cur += diff * step;
    if (std::fabs(target - cur) <= 0.004f) cur = target;
    return true;
}

Gdiplus::Font* MakeRussoFont(const LauncherState* st, float pxSize) {
    if (st->hasRusso && st->privFonts) {
        Gdiplus::FontFamily fam(st->russoFamilyName.c_str(), st->privFonts);
        if (fam.GetLastStatus() == Gdiplus::Ok) {
            return new Gdiplus::Font(&fam, pxSize, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
        }
    }
    Gdiplus::FontFamily fallback(L"Arial");
    return new Gdiplus::Font(&fallback, pxSize, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
}

// Мягкая многослойная тень (по аналогии с Figma drop-shadow blur 4, offset y=4)
void DrawSoftShadowText(
    Gdiplus::Graphics& g,
    const wchar_t* text,
    const Gdiplus::Font* font,
    Gdiplus::PointF pos,
    const Gdiplus::StringFormat* sf,
    float alpha,
    float shadowScale = 1.0f
) {
    const struct Pass { float dx; float dy; int a; } passes[] = {
        { -1.5f, 3.0f, 18 },
        {  1.5f, 3.0f, 18 },
        {  0.0f, 2.0f, 26 },
        {  0.0f, 4.5f, 36 },
        {  0.0f, 6.0f, 20 }
    };
    for (const auto& p : passes) {
        Gdiplus::SolidBrush sb(Gdiplus::Color(AlphaByte(p.a, alpha), 0, 0, 0));
        g.DrawString(text, -1, font, Gdiplus::PointF(pos.X + p.dx * shadowScale, pos.Y + p.dy * shadowScale), sf, &sb);
    }

    Gdiplus::SolidBrush wb(Gdiplus::Color(AlphaByte(255, alpha), 255, 255, 255));
    g.DrawString(text, -1, font, pos, sf, &wb);
}

void DrawGearIcon(Gdiplus::Graphics& g, float cx, float cy, float outerR, float alpha) {
    Gdiplus::GraphicsPath gear;
    constexpr int kTeeth = 8;
    const float innerR = outerR * 0.78f;
    const float pi = 3.1415926535f;
    const float step = (2.0f * pi) / static_cast<float>(kTeeth);

    std::vector<Gdiplus::PointF> pts;
    pts.reserve(kTeeth * 4);
    for (int i = 0; i < kTeeth; ++i) {
        float a0 = i * step;
        float a1 = a0 + step * 0.19f;
        float a2 = a0 + step * 0.31f;
        float a3 = a0 + step * 0.61f;
        float a4 = a0 + step * 0.73f;
        pts.emplace_back(cx + std::cos(a1) * innerR, cy + std::sin(a1) * innerR);
        pts.emplace_back(cx + std::cos(a2) * outerR, cy + std::sin(a2) * outerR);
        pts.emplace_back(cx + std::cos(a3) * outerR, cy + std::sin(a3) * outerR);
        pts.emplace_back(cx + std::cos(a4) * innerR, cy + std::sin(a4) * innerR);
    }
    gear.AddPolygon(pts.data(), static_cast<INT>(pts.size()));
    gear.SetFillMode(Gdiplus::FillModeAlternate);
    float holeR = outerR * 0.34f;
    gear.AddEllipse(cx - holeR, cy - holeR, holeR * 2.0f, holeR * 2.0f);

    // Мягкая тень под шестерёнкой
    Gdiplus::Matrix m;
    m.Translate(0.0f, 3.0f);
    gear.Transform(&m);
    Gdiplus::SolidBrush shBr(Gdiplus::Color(AlphaByte(65, alpha), 0, 0, 0));
    g.FillPath(&shBr, &gear);
    m.Reset();
    m.Translate(0.0f, -3.0f);
    gear.Transform(&m);

    Gdiplus::SolidBrush br(Gdiplus::Color(AlphaByte(245, alpha), 255, 255, 255));
    g.FillPath(&br, &gear);
}

void DrawInfoIcon(Gdiplus::Graphics& g, float cx, float cy, float size, float alpha) {
    const float r = size * 0.44f;
    auto drawOne = [&](Gdiplus::Pen& p, float oy) {
        g.DrawEllipse(&p, cx - r, cy - r + oy, r * 2.0f, r * 2.0f);
        float dotY = cy - r * 0.46f + oy;
        g.DrawLine(&p, cx - 0.1f, dotY, cx + 0.1f, dotY);
        float topY = cy - r * 0.12f + oy;
        float botY = cy + r * 0.42f + oy;
        g.DrawLine(&p, cx - r * 0.18f, topY, cx, topY);
        g.DrawLine(&p, cx, topY, cx, botY);
        g.DrawLine(&p, cx - r * 0.22f, botY, cx + r * 0.22f, botY);
    };

    Gdiplus::Pen sh1(Gdiplus::Color(AlphaByte(28, alpha), 0, 0, 0), size * 0.12f);
    Gdiplus::Pen sh2(Gdiplus::Color(AlphaByte(55, alpha), 0, 0, 0), size * 0.082f);
    for (auto* p : { &sh1, &sh2 }) {
        p->SetLineCap(Gdiplus::LineCapRound, Gdiplus::LineCapRound, Gdiplus::DashCapRound);
        p->SetLineJoin(Gdiplus::LineJoinRound);
    }
    drawOne(sh1, 4.5f);
    drawOne(sh2, 3.0f);

    Gdiplus::Pen wPen(Gdiplus::Color(AlphaByte(255, alpha), 255, 255, 255), size * 0.082f);
    wPen.SetLineCap(Gdiplus::LineCapRound, Gdiplus::LineCapRound, Gdiplus::DashCapRound);
    wPen.SetLineJoin(Gdiplus::LineJoinRound);
    drawOne(wPen, 0.0f);
}

void DrawMagnifierIcon(Gdiplus::Graphics& g, float x, float y, float size, float alpha) {
    const float r = size * 0.31f;
    const float cx = x + size * 0.60f;
    const float cy = y + size * 0.39f;

    auto drawOne = [&](Gdiplus::Pen& p, float oy) {
        g.DrawEllipse(&p, cx - r, cy - r + oy, r * 2.0f, r * 2.0f);
        float dx = r * 0.72f;
        g.DrawLine(&p, cx - dx, cy + dx + oy, x + size * 0.10f, y + size * 0.90f + oy);
        Gdiplus::Color pCol;
        p.GetColor(&pCol);
        Gdiplus::Pen thin(pCol, size * 0.06f);
        thin.SetLineCap(Gdiplus::LineCapRound, Gdiplus::LineCapRound, Gdiplus::DashCapRound);
        g.DrawArc(&thin, cx - r * 0.68f, cy - r * 0.68f + oy, r * 1.36f, r * 1.36f, 20.0f, 110.0f);
    };

    Gdiplus::Pen sh1(Gdiplus::Color(AlphaByte(28, alpha), 0, 0, 0), size * 0.16f);
    Gdiplus::Pen sh2(Gdiplus::Color(AlphaByte(55, alpha), 0, 0, 0), size * 0.11f);
    for (auto* p : { &sh1, &sh2 }) {
        p->SetLineCap(Gdiplus::LineCapRound, Gdiplus::LineCapRound, Gdiplus::DashCapRound);
    }
    drawOne(sh1, 4.0f);
    drawOne(sh2, 2.8f);

    Gdiplus::Pen wPen(Gdiplus::Color(AlphaByte(255, alpha), 255, 255, 255), size * 0.11f);
    wPen.SetLineCap(Gdiplus::LineCapRound, Gdiplus::LineCapRound, Gdiplus::DashCapRound);
    drawOne(wPen, 0.0f);
}

// Одна чистая сглаженная грань по внутренней нормали (без свечения, градиентов и ступенчатых полос)
void DrawPanelEdgeLine(
    Gdiplus::Graphics& g,
    float x1, float y1, float x2, float y2,
    float nx, float ny,
    float panelAlpha,
    float hoverAmt
) {
    Gdiplus::Color edgeCol = LerpColor(
        Gdiplus::Color(80, 140, 140, 140),
        Gdiplus::Color(150, 210, 210, 210),
        hoverAmt,
        panelAlpha
    );
    Gdiplus::Pen edgePen(edgeCol, 1.15f);
    edgePen.SetStartCap(Gdiplus::LineCapRound);
    edgePen.SetEndCap(Gdiplus::LineCapRound);
    g.DrawLine(&edgePen, x1 + nx * 0.65f, y1 + ny * 0.65f, x2 + nx * 0.65f, y2 + ny * 0.65f);
}

void DrawImageWithAlpha(Gdiplus::Graphics& g, Gdiplus::Image* img, Gdiplus::RectF dst, float alpha) {
    if (!img || alpha <= 0.005f) return;
    if (alpha >= 0.995f) {
        g.DrawImage(img, dst);
        return;
    }
    Gdiplus::ColorMatrix cm = {
        { { 1.0f, 0.0f, 0.0f, 0.0f, 0.0f },
          { 0.0f, 1.0f, 0.0f, 0.0f, 0.0f },
          { 0.0f, 0.0f, 1.0f, 0.0f, 0.0f },
          { 0.0f, 0.0f, 0.0f, alpha, 0.0f },
          { 0.0f, 0.0f, 0.0f, 0.0f, 1.0f } }
    };
    Gdiplus::ImageAttributes attr;
    attr.SetColorMatrix(&cm, Gdiplus::ColorMatrixFlagsDefault, Gdiplus::ColorAdjustTypeBitmap);
    g.DrawImage(img, dst, 0.0f, 0.0f,
                static_cast<float>(img->GetWidth()), static_cast<float>(img->GetHeight()),
                Gdiplus::UnitPixel, &attr);
}

HoverZone HitTestLauncher(const LauncherState* st, int mx, int my) {
    float bx = static_cast<float>(mx) / st->scale;
    float by = static_cast<float>(my) / st->scale;

    if (bx >= 672.0f && bx <= 708.0f && by >= 0.0f && by <= 34.0f) return HoverZone::Close;
    if (bx >= 644.0f && bx < 672.0f && by >= 0.0f && by <= 34.0f) return HoverZone::Minimize;
    if (bx >= 4.0f && bx <= 54.0f && by >= 4.0f && by <= 52.0f) return HoverZone::Settings;

    if (st->pathStart && st->pathStart->IsVisible(bx, by)) return HoverZone::Start;
    if (st->pathInfo && st->pathInfo->IsVisible(bx, by)) return HoverZone::Info;
    return HoverZone::None;
}

void RenderLayeredFrame(LauncherState* st) {
    if (!st || !st->hwnd || st->layerW <= 0 || st->layerH <= 0) return;

    // 0.00..0.55с — «g check» проявляется по центру
    // 0.55..1.35с — «g check» плавно (ease-in-out cubic) поднимается вверх
    // 0.88..1.48с — проявляется портрет Гарри Ньюмана (+ "НЕ ДЛЯ S&BOX")
    // 0.95..1.58с — выезжают и проявляются диагональные кнопки и верхние иконки
    const float t = st->introElapsed;
    const float logoAlpha = EaseOutCubic(t / 0.55f);
    const float logoLift = EaseInOutCubic((t - 0.55f) / 0.80f);
    const float logoOffsetY = 185.0f * (1.0f - logoLift);

    const float portraitAlpha = EaseOutCubic((t - 0.88f) / 0.60f);
    const float portraitShiftY = 22.0f * (1.0f - portraitAlpha);

    const float uiAlpha = EaseOutCubic((t - 0.95f) / 0.60f);
    const float infoSlideX = -32.0f * (1.0f - uiAlpha);
    const float infoSlideY = 24.0f * (1.0f - uiAlpha);
    const float startSlideX = 36.0f * (1.0f - uiAlpha);
    const float startSlideY = 24.0f * (1.0f - uiAlpha);

    if (!st->layerDc) {
        HDC screenDc = GetDC(nullptr);
        st->layerDc = CreateCompatibleDC(screenDc);
        BITMAPINFO bmi = {};
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = st->layerW;
        bmi.bmiHeader.biHeight = -st->layerH; // top-down
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void* bits = nullptr;
        st->layerBmp = CreateDIBSection(st->layerDc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
        st->layerOldBmp = st->layerBmp ? SelectObject(st->layerDc, st->layerBmp) : nullptr;
        ReleaseDC(nullptr, screenDc);
    }
    if (!st->layerBmp) return;

    {
        Gdiplus::Graphics g(st->layerDc);
        // Максимальное сглаживание по всем углам, диагоналям, иконкам и повёрнутому тексту
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
        g.SetCompositingQuality(Gdiplus::CompositingQualityHighQuality);
        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAlias);

        // Полностью прозрачный фон за пределами скруглённых углов (настоящее alpha-сглаживание!)
        g.Clear(Gdiplus::Color(0, 0, 0, 0));
        g.ScaleTransform(st->scale, st->scale);

        // Фон скруглённого окна #3C3C3C (отступ 0.5px, чтобы сглаженная обводка не обрезалась)
        Gdiplus::GraphicsPath bgPath;
        float w = static_cast<float>(kBaseW);
        float h = static_cast<float>(kBaseH);
        float d = static_cast<float>(kCornerR * 2);
        bgPath.AddArc(0.5f, 0.5f, d, d, 180.0f, 90.0f);
        bgPath.AddArc(w - d - 0.5f, 0.5f, d, d, 270.0f, 90.0f);
        bgPath.AddArc(w - d - 0.5f, h - d - 0.5f, d, d, 0.0f, 90.0f);
        bgPath.AddArc(0.5f, h - d - 0.5f, d, d, 90.0f, 90.0f);
        bgPath.CloseFigure();

        Gdiplus::SolidBrush bgBrush(Gdiplus::Color(255, 60, 60, 60));
        g.FillPath(&bgBrush, &bgPath);
        g.SetClip(&bgPath);

        // Чистый сплошной фон #3C3C3C (без 8-битной полосатой виньетки, как в Figma)

        // 1. Портрет Гарри Ньюмана (плавное появление после подъёма логотипа)
        if (portraitAlpha > 0.005f) {
            Gdiplus::Image* drawImg = st->garryScaled ? static_cast<Gdiplus::Image*>(st->garryScaled) : st->garryImg;
            if (drawImg) {
                Gdiplus::RectF pRect(203.0f, 138.0f + portraitShiftY, 306.0f, 306.0f);
                DrawImageWithAlpha(g, drawImg, pRect, portraitAlpha);
            }

            // Подпись «НЕ ДЛЯ S&BOX»
            Gdiplus::GraphicsState gs = g.Save();
            g.TranslateTransform(264.0f, 382.0f + portraitShiftY);
            g.RotateTransform(-15.21f);
            Gdiplus::StringFormat sf(Gdiplus::StringFormat::GenericTypographic());
            sf.SetAlignment(Gdiplus::StringAlignmentNear);
            sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);

            Gdiplus::Font* fRusso = MakeRussoFont(st, 10.5f);
            Gdiplus::FontFamily arial(L"Arial");
            Gdiplus::Font fArial(&arial, 10.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);

            Gdiplus::RectF r1, r2;
            g.MeasureString(L"НЕ ДЛЯ", -1, fRusso, Gdiplus::PointF(0, 0), &sf, &r1);
            g.MeasureString(L"S&BOX", -1, &fArial, Gdiplus::PointF(0, 0), &sf, &r2);
            const float spaceGap = 4.2f;
            float totalW = r1.Width + spaceGap + r2.Width;
            DrawSoftShadowText(g, L"НЕ ДЛЯ", fRusso, Gdiplus::PointF(-totalW * 0.5f, 0.0f), &sf, portraitAlpha, 0.55f);
            DrawSoftShadowText(g, L"S&BOX", &fArial, Gdiplus::PointF(-totalW * 0.5f + r1.Width + spaceGap, 0.0f), &sf, portraitAlpha, 0.55f);
            delete fRusso;
            g.Restore(gs);
        }

        // 2. Левая диагональная панель «ИНФОРМАЦИЯ» (#282828, БЕЗ внешней тени)
        if (uiAlpha > 0.005f && st->pathInfo) {
            Gdiplus::GraphicsState panelGs = g.Save();
            g.TranslateTransform(infoSlideX, infoSlideY);

            Gdiplus::Color infoCol = LerpColor(
                Gdiplus::Color(255, 40, 40, 40),
                Gdiplus::Color(255, 56, 56, 56),
                st->hInfo, uiAlpha
            );
            Gdiplus::SolidBrush infoBr(infoCol);
            g.FillPath(&infoBr, st->pathInfo);

            // Единичная внутренняя нормаль для (0,277)->(286,435) — без градиентных полос и свечения
            DrawPanelEdgeLine(g, 0.0f, 277.0f, 286.0f, 435.0f, -0.4835f, 0.8753f, uiAlpha, st->hInfo);

            Gdiplus::GraphicsState gs = g.Save();
            g.TranslateTransform(95.0f, 412.0f);
            g.RotateTransform(29.0f);

            Gdiplus::Font* fInfo = MakeRussoFont(st, 22.0f);
            Gdiplus::StringFormat sf(Gdiplus::StringFormat::GenericTypographic());
            sf.SetAlignment(Gdiplus::StringAlignmentCenter);
            sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
            DrawSoftShadowText(g, L"ИНФОРМАЦИЯ", fInfo, Gdiplus::PointF(0.0f, -31.0f), &sf, uiAlpha, 1.0f);
            delete fInfo;

            DrawInfoIcon(g, 0.0f, 18.0f, 62.0f, uiAlpha);
            g.Restore(gs);
            g.Restore(panelGs);
        }

        // 3. Правая диагональная панель «НАЧАТЬ ПРОВЕРКУ» (#333333, БЕЗ внешней тени и полосатого свечения)
        if (uiAlpha > 0.005f && st->pathStart) {
            Gdiplus::GraphicsState panelGs = g.Save();
            g.TranslateTransform(startSlideX, startSlideY);

            Gdiplus::Color startCol = LerpColor(
                Gdiplus::Color(255, 51, 51, 51),
                Gdiplus::Color(255, 68, 68, 68),
                st->hStart, uiAlpha
            );
            Gdiplus::SolidBrush startBr(startCol);
            g.FillPath(&startBr, st->pathStart);

            // Единичная внутренняя нормаль для (66.5,512)->(712,285.5) — без градиентных полос и свечения
            DrawPanelEdgeLine(g, 66.5f, 512.0f, 712.0f, 285.5f, 0.3311f, 0.9436f, uiAlpha, st->hStart);

            Gdiplus::GraphicsState gs = g.Save();
            g.TranslateTransform(506.0f, 421.0f);
            g.RotateTransform(-19.0f);

            Gdiplus::Font* fStart = MakeRussoFont(st, 31.0f);
            Gdiplus::StringFormat sf(Gdiplus::StringFormat::GenericTypographic());
            sf.SetAlignment(Gdiplus::StringAlignmentNear);
            sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);

            Gdiplus::RectF rTxt;
            g.MeasureString(L"НАЧАТЬ ПРОВЕРКУ", -1, fStart, Gdiplus::PointF(0, 0), &sf, &rTxt);
            float iconSz = 31.0f;
            float gap = 8.0f;
            float totalW = rTxt.Width + gap + iconSz;
            float startX = -totalW * 0.5f;

            DrawSoftShadowText(g, L"НАЧАТЬ ПРОВЕРКУ", fStart, Gdiplus::PointF(startX, 0.0f), &sf, uiAlpha, 1.0f);
            delete fStart;

            DrawMagnifierIcon(g, startX + rTxt.Width + gap, -iconSz * 0.5f + 1.0f, iconSz, uiAlpha);
            g.Restore(gs);
            g.Restore(panelGs);
        }

        // 4. Логотип «g check» (сначала плавно появляется в центре, затем ease-in-out поднимается вверх)
        if (logoAlpha > 0.005f) {
            Gdiplus::FontFamily arial(L"Arial");
            Gdiplus::Font fG(&arial, 130.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
            Gdiplus::Font fCheck(&arial, 64.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
            Gdiplus::StringFormat sf(Gdiplus::StringFormat::GenericTypographic());
            sf.SetAlignment(Gdiplus::StringAlignmentNear);
            sf.SetLineAlignment(Gdiplus::StringAlignmentNear);

            DrawSoftShadowText(g, L"g", &fG, Gdiplus::PointF(228.0f, -6.0f + logoOffsetY), &sf, logoAlpha, 1.15f);
            DrawSoftShadowText(g, L"check", &fCheck, Gdiplus::PointF(302.0f, 63.0f + logoOffsetY), &sf, logoAlpha, 1.1f);
        }

        // 5. Иконки верхней панели (шестерёнка, −, ×) и бейдж режима
        if (uiAlpha > 0.005f) {
            if (st->settings && !st->settings->fullScan) {
                Gdiplus::Font* fMode = MakeRussoFont(st, 9.5f);
                Gdiplus::StringFormat sf;
                DrawSoftShadowText(g, L"ВЫБОРОЧНО", fMode, Gdiplus::PointF(54.0f, 20.0f), &sf, uiAlpha * 0.85f, 0.5f);
                delete fMode;
            }

            if (st->hGear > 0.01f) {
                Gdiplus::SolidBrush hBr(Gdiplus::Color(AlphaByte(52, uiAlpha * st->hGear), 255, 255, 255));
                g.FillEllipse(&hBr, 6.0f, 4.0f, 46.0f, 46.0f);
            }
            DrawGearIcon(g, 29.0f, 27.0f, 16.0f, uiAlpha);

            if (st->hMin > 0.01f) {
                Gdiplus::SolidBrush hBr(Gdiplus::Color(AlphaByte(52, uiAlpha * st->hMin), 255, 255, 255));
                g.FillEllipse(&hBr, 648.0f, 4.0f, 26.0f, 26.0f);
            }
            if (st->hClose > 0.01f) {
                Gdiplus::SolidBrush hBr(Gdiplus::Color(AlphaByte(190, uiAlpha * st->hClose), 220, 56, 56));
                g.FillEllipse(&hBr, 674.0f, 4.0f, 26.0f, 26.0f);
            }
            Gdiplus::Pen winPen(Gdiplus::Color(AlphaByte(255, uiAlpha), 255, 255, 255), 2.0f);
            winPen.SetStartCap(Gdiplus::LineCapRound);
            winPen.SetEndCap(Gdiplus::LineCapRound);
            g.DrawLine(&winPen, 656.0f, 17.0f, 666.5f, 17.0f);
            g.DrawLine(&winPen, 681.5f, 11.5f, 692.5f, 22.5f);
            g.DrawLine(&winPen, 692.5f, 11.5f, 681.5f, 22.5f);
        }

        // Тонкая сглаженная обводка по краю окна
        g.ResetClip();
        Gdiplus::Pen borderPen(Gdiplus::Color(55, 255, 255, 255), 1.0f);
        g.DrawPath(&borderPen, &bgPath);
    }

    SIZE szWnd = { st->layerW, st->layerH };
    POINT ptSrc = { 0, 0 };
    BLENDFUNCTION bf = {};
    bf.BlendOp = AC_SRC_OVER;
    bf.SourceConstantAlpha = 255;
    bf.AlphaFormat = AC_SRC_ALPHA;
    HDC screenDc = GetDC(nullptr);
    UpdateLayeredWindow(st->hwnd, screenDc, nullptr, &szWnd, st->layerDc, &ptSrc, 0, &bf, ULW_ALPHA);
    ReleaseDC(nullptr, screenDc);
}

// =========================================================================
// Тёмное окно настроек с полностью БЕЛЫМ текстом (owner-draw радио/чекбоксы/кнопки)
// =========================================================================

std::wstring GetWndTextW(HWND h) {
    int len = GetWindowTextLengthW(h);
    if (len <= 0) return {};
    std::wstring s(len, L'\0');
    GetWindowTextW(h, &s[0], len + 1);
    return s;
}

void DrawRoundRectGdi(HDC hdc, RECT rc, COLORREF fill, COLORREF border, int radius) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ oldBr = SelectObject(hdc, br);
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(br);
    DeleteObject(pen);
}

int SScale(const SettingsDialogState* ds, int px) {
    return MulDiv(px, static_cast<int>(ds ? ds->dpi : 96), 96);
}

float SFScale(const SettingsDialogState* ds) {
    return static_cast<float>(ds ? ds->dpi : 96) / 96.0f;
}

LRESULT CALLBACK SetBtnHoverProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam, UINT_PTR uIdSubclass, DWORD_PTR refData) {
    auto* ds = reinterpret_cast<SettingsDialogState*>(refData);
    if (msg == WM_MOUSEMOVE) {
        if (ds && !ds->btnHover[hwnd]) {
            ds->btnHover[hwnd] = true;
            TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
            TrackMouseEvent(&tme);
            InvalidateRect(hwnd, nullptr, FALSE);
        }
    } else if (msg == WM_MOUSELEAVE) {
        if (ds && ds->btnHover[hwnd]) {
            ds->btnHover[hwnd] = false;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
    } else if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(hwnd, SetBtnHoverProc, uIdSubclass);
    }
    return DefSubclassProc(hwnd, msg, wParam, lParam);
}

HWND MakeOwnerBtn(SettingsDialogState* ds, HWND parent, HINSTANCE hInst, int id, const wchar_t* text, int x, int y, int w, int h) {
    HWND b = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                             x, y, w, h, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), hInst, nullptr);
    ds->btnHover[b] = false;
    SetWindowSubclass(b, SetBtnHoverProc, 1, reinterpret_cast<DWORD_PTR>(ds));
    return b;
}

void DrawSettingsOwnerItem(SettingsDialogState* ds, const DRAWITEMSTRUCT* dis) {
    HWND ctrl = dis->hwndItem;
    HDC hdc = dis->hDC;
    RECT rc = dis->rcItem;
    int id = static_cast<int>(dis->CtlID);
    bool hover = ds->btnHover[ctrl];

    wchar_t text[192] = {};
    GetWindowTextW(ctrl, text, static_cast<int>(std::size(text)));
    SetBkMode(hdc, TRANSPARENT);

    const float fs = SFScale(ds);
    // 1. Кнопки «Сохранить» / «Отмена» (сглаженный GDI+ контур)
    if (id == ID_SET_OK || id == ID_SET_CANCEL) {
        FillRect(hdc, &rc, ds->brBg);
        Gdiplus::Graphics g(hdc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

        float x = static_cast<float>(rc.left) + 0.5f;
        float y = static_cast<float>(rc.top) + 0.5f;
        float rw = static_cast<float>(rc.right - rc.left) - 1.5f;
        float rh = static_cast<float>(rc.bottom - rc.top) - 1.5f;
        float d = 10.0f * fs;
        Gdiplus::GraphicsPath p;
        p.AddArc(x, y, d, d, 180.0f, 90.0f);
        p.AddArc(x + rw - d, y, d, d, 270.0f, 90.0f);
        p.AddArc(x + rw - d, y + rh - d, d, d, 0.0f, 90.0f);
        p.AddArc(x, y + rh - d, d, d, 90.0f, 90.0f);
        p.CloseFigure();

        COLORREF fillC = (id == ID_SET_OK)
            ? (hover ? kSetAccentH : kSetAccent)
            : (hover ? RGB(52, 57, 70) : kSetCard);
        COLORREF borderC = (id == ID_SET_OK) ? fillC : (hover ? RGB(118, 128, 152) : kSetBorder);
        Gdiplus::SolidBrush fb(Gdiplus::Color(255, GetRValue(fillC), GetGValue(fillC), GetBValue(fillC)));
        Gdiplus::Pen bp(Gdiplus::Color(255, GetRValue(borderC), GetGValue(borderC), GetBValue(borderC)), 1.0f);
        g.FillPath(&fb, &p);
        g.DrawPath(&bp, &p);

        SelectObject(hdc, id == ID_SET_OK ? ds->fontBold : ds->fontUi);
        SetTextColor(hdc, id == ID_SET_OK ? RGB(22, 22, 22) : kSetWhite);
        DrawTextW(hdc, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        return;
    }

    // 2. Радиокнопки режима (сглаженный GDI+ круг)
    if (id == ID_SET_FULL || id == ID_SET_PARTIAL) {
        FillRect(hdc, &rc, ds->brCard);
        bool checked = (id == ID_SET_FULL) ? ds->fullScan : !ds->fullScan;
        Gdiplus::Graphics g(hdc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

        if (hover) {
            Gdiplus::SolidBrush hb(Gdiplus::Color(255, 48, 52, 62));
            g.FillRectangle(&hb, static_cast<INT>(rc.left), static_cast<INT>(rc.top),
                            static_cast<INT>(rc.right - rc.left), static_cast<INT>(rc.bottom - rc.top));
        }

        float cy = static_cast<float>(rc.top + rc.bottom) * 0.5f;
        float cx = static_cast<float>(rc.left) + 15.0f * fs;
        float r = 7.0f * fs;
        Gdiplus::SolidBrush ob(checked ? Gdiplus::Color(255, 36, 36, 36) : Gdiplus::Color(255, 26, 26, 26));
        Gdiplus::Pen op(checked ? Gdiplus::Color(255, 240, 240, 240) : Gdiplus::Color(255, 160, 160, 160), (checked ? 1.8f : 1.2f) * fs);
        g.FillEllipse(&ob, cx - r, cy - r, r * 2.0f, r * 2.0f);
        g.DrawEllipse(&op, cx - r, cy - r, r * 2.0f, r * 2.0f);

        if (checked) {
            float dr = 3.6f * fs;
            Gdiplus::SolidBrush db(Gdiplus::Color(255, 240, 240, 240));
            g.FillEllipse(&db, cx - dr, cy - dr, dr * 2.0f, dr * 2.0f);
        }

        SelectObject(hdc, ds->fontBold);
        SetTextColor(hdc, kSetWhite);
        RECT rt = { rc.left + SScale(ds, 32), rc.top, rc.right - SScale(ds, 6), rc.bottom };
        DrawTextW(hdc, text, -1, &rt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        return;
    }

    // 3. Чекбоксы разделов (сглаженные GDI+ углы и галочка)
    if (id < ID_SET_CHK_BASE || id >= ID_SET_CHK_BASE + 8) return;
    bool checked = ds->secChecked[id - ID_SET_CHK_BASE];
    bool dimmed = ds->fullScan;

    FillRect(hdc, &rc, ds->brCard);
    Gdiplus::Graphics g(hdc);
    g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);

    if (hover) {
        Gdiplus::SolidBrush hb(Gdiplus::Color(255, 48, 52, 62));
        g.FillRectangle(&hb, static_cast<INT>(rc.left), static_cast<INT>(rc.top),
                        static_cast<INT>(rc.right - rc.left), static_cast<INT>(rc.bottom - rc.top));
    }

    float bx = static_cast<float>(rc.left) + 6.5f * fs;
    float bs = 15.0f * fs;
    float by = static_cast<float>(rc.top + rc.bottom) * 0.5f - bs * 0.5f;
    float cr = 5.0f * fs;
    Gdiplus::GraphicsPath bp;
    bp.AddArc(bx, by, cr, cr, 180.0f, 90.0f);
    bp.AddArc(bx + bs - cr, by, cr, cr, 270.0f, 90.0f);
    bp.AddArc(bx + bs - cr, by + bs - cr, cr, cr, 0.0f, 90.0f);
    bp.AddArc(bx, by + bs - cr, cr, cr, 90.0f, 90.0f);
    bp.CloseFigure();

    Gdiplus::Color fCol = checked
        ? (dimmed ? Gdiplus::Color(255, 130, 130, 130) : Gdiplus::Color(255, 238, 238, 238))
        : Gdiplus::Color(255, 26, 26, 26);
    Gdiplus::Color bCol = checked ? fCol : (dimmed ? Gdiplus::Color(255, 108, 108, 108) : Gdiplus::Color(255, 164, 164, 164));
    Gdiplus::SolidBrush fb(fCol);
    Gdiplus::Pen borderP(bCol, 1.2f * fs);
    g.FillPath(&fb, &bp);
    g.DrawPath(&borderP, &bp);

    if (checked) {
        Gdiplus::Pen cp(Gdiplus::Color(255, 24, 24, 24), 1.9f * fs);
        cp.SetLineCap(Gdiplus::LineCapRound, Gdiplus::LineCapRound, Gdiplus::DashCapRound);
        cp.SetLineJoin(Gdiplus::LineJoinRound);
        Gdiplus::PointF pts[3] = {
            { bx + 3.4f * fs, by + 7.8f * fs },
            { bx + 6.4f * fs, by + 10.9f * fs },
            { bx + 11.8f * fs, by + 4.4f * fs }
        };
        g.DrawLines(&cp, pts, 3);
    }

    SelectObject(hdc, ds->fontUi);
    SetTextColor(hdc, dimmed ? kSetMuted : kSetWhite);
    RECT rt = { rc.left + SScale(ds, 32), rc.top, rc.right - SScale(ds, 6), rc.bottom };
    DrawTextW(hdc, text, -1, &rt, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

LRESULT CALLBACK SettingsWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* ds = reinterpret_cast<SettingsDialogState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            ds = static_cast<SettingsDialogState*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(ds));
            ds->dpi = static_cast<UINT>(std::max(96L, std::lround(QueryDpiScale(hwnd) * 96.0f)));

            HINSTANCE hInst = cs->hInstance;
            ds->brBg = CreateSolidBrush(kSetBg);
            ds->brCard = CreateSolidBrush(kSetCard);
            ds->brInput = CreateSolidBrush(kSetInput);
            ds->fontTitle = CreateFontW(-SScale(ds, 18), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            ds->fontBold = CreateFontW(-SScale(ds, 13), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            ds->fontUi = CreateFontW(-SScale(ds, 13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            ds->fontSmall = CreateFontW(-SScale(ds, 12), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

            ds->fullScan = ds->temp.fullScan;
            for (int i = 0; i < 8; ++i) {
                ds->secChecked[i] = (ds->temp.selectedMask & (1u << i)) != 0;
            }

            ds->btnFull = MakeOwnerBtn(ds, hwnd, hInst, ID_SET_FULL,
                                       L"Полная проверка (по умолчанию — все разделы)",
                                       SScale(ds, 28), SScale(ds, 60), SScale(ds, 424), SScale(ds, 28));
            ds->btnPartial = MakeOwnerBtn(ds, hwnd, hInst, ID_SET_PARTIAL,
                                          L"Выборочная проверка (укажите разделы):",
                                          SScale(ds, 28), SScale(ds, 90), SScale(ds, 424), SScale(ds, 28));

            const wchar_t* secLabels[8] = {
                L"DLL и память (manual map, потоки, хуки, оверлеи)",
                L"Диск игры (bin, lua\\bin, прокси-DLL, data, cfg, логи)",
                L"Запущенные процессы и проверка Steam / Discord",
                L"Файлы пользователя и все диски (не-Lua, маскировка)",
                L"Следы запуска (BAM, Prefetch, PCA, PS, JumpLists, USN)",
                L"Анти-очистка (службы, EventLog, hosts, часы, Корзина)",
                L"Браузер (история доменов и загрузки)",
                L"Аккаунты Steam (loginusers.vdf)"
            };
            for (int i = 0; i < 8; ++i) {
                ds->btnSecs[i] = MakeOwnerBtn(ds, hwnd, hInst, ID_SET_CHK_BASE + i,
                                              secLabels[i],
                                              SScale(ds, 42), SScale(ds, 122 + i * 24), SScale(ds, 410), SScale(ds, 22));
            }

            ds->editCode = CreateWindowExW(0, L"EDIT", ds->temp.sessionCode.c_str(),
                                           WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                           SScale(ds, 28), SScale(ds, 362), SScale(ds, 424), SScale(ds, 20),
                                           hwnd, reinterpret_cast<HMENU>(ID_SET_CODE), hInst, nullptr);
            SendMessageW(ds->editCode, WM_SETFONT, reinterpret_cast<WPARAM>(ds->fontUi), TRUE);
            SendMessageW(ds->editCode, EM_SETLIMITTEXT, 48, 0);
            SendMessageW(ds->editCode, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(L"Например: A7K9-2B"));

            ds->btnOk = MakeOwnerBtn(ds, hwnd, hInst, ID_SET_OK, L"Сохранить",
                                     SScale(ds, 256), SScale(ds, 424), SScale(ds, 102), SScale(ds, 32));
            ds->btnCancel = MakeOwnerBtn(ds, hwnd, hInst, ID_SET_CANCEL, L"Отмена",
                                         SScale(ds, 366), SScale(ds, 424), SScale(ds, 96), SScale(ds, 32));
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps = {};
            HDC hdc = BeginPaint(hwnd, &ps);
            if (ds) {
                RECT rc = {};
                GetClientRect(hwnd, &rc);
                FillRect(hdc, &rc, ds->brBg);
                SetBkMode(hdc, TRANSPARENT);

                RECT rTitle = { SScale(ds, 20), SScale(ds, 14), SScale(ds, 460), SScale(ds, 44) };
                SelectObject(hdc, ds->fontTitle);
                SetTextColor(hdc, kSetWhite);
                DrawTextW(hdc, L"Настройки проверки gcheck", -1, &rTitle, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                // Карточка режимов и разделов
                RECT rCard = { SScale(ds, 18), SScale(ds, 50), SScale(ds, 462), SScale(ds, 326) };
                DrawRoundRectGdi(hdc, rCard, kSetCard, kSetBorder, SScale(ds, 10));

                // Подписи полей (строго белые)
                SelectObject(hdc, ds->fontSmall);
                SetTextColor(hdc, kSetLight);
                RECT rCodeLbl = { SScale(ds, 20), SScale(ds, 338), SScale(ds, 460), SScale(ds, 356) };
                DrawTextW(hdc, L"Код сессии (nonce, для привязки SHA-256 отчёта):", -1, &rCodeLbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
                RECT rCodeBox = { SScale(ds, 20), SScale(ds, 357), SScale(ds, 462), SScale(ds, 387) };
                DrawRoundRectGdi(hdc, rCodeBox, kSetInput, kSetBorder, SScale(ds, 6));

                SetTextColor(hdc, kSetMuted);
                RECT rLockNote = { SScale(ds, 20), SScale(ds, 394), SScale(ds, 462), SScale(ds, 412) };
                DrawTextW(hdc, L"Базы DLL и кнопка «ИНФОРМАЦИЯ» зафиксированы (GitHub).", -1, &rLockNote, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_DRAWITEM: {
            if (ds) {
                auto* dis = reinterpret_cast<DRAWITEMSTRUCT*>(lParam);
                if (dis->CtlType == ODT_BUTTON) {
                    DrawSettingsOwnerItem(ds, dis);
                    return TRUE;
                }
            }
            break;
        }
        case WM_CTLCOLOREDIT: {
            if (ds) {
                HDC hdc = reinterpret_cast<HDC>(wParam);
                SetBkColor(hdc, kSetInput);
                SetTextColor(hdc, kSetWhite);
                return reinterpret_cast<LRESULT>(ds->brInput);
            }
            break;
        }
        case WM_COMMAND: {
            if (!ds) break;
            int id = LOWORD(wParam);
            if (id == ID_SET_FULL) {
                ds->fullScan = true;
                InvalidateRect(ds->btnFull, nullptr, FALSE);
                InvalidateRect(ds->btnPartial, nullptr, FALSE);
                for (HWND b : ds->btnSecs) InvalidateRect(b, nullptr, FALSE);
                return 0;
            }
            if (id == ID_SET_PARTIAL) {
                ds->fullScan = false;
                InvalidateRect(ds->btnFull, nullptr, FALSE);
                InvalidateRect(ds->btnPartial, nullptr, FALSE);
                for (HWND b : ds->btnSecs) InvalidateRect(b, nullptr, FALSE);
                return 0;
            }
            if (id >= ID_SET_CHK_BASE && id < ID_SET_CHK_BASE + 8) {
                int idx = id - ID_SET_CHK_BASE;
                // Если пользователь кликает по разделу при «Полная», автоматически переключаем на «Выборочная»
                if (ds->fullScan) {
                    ds->fullScan = false;
                    InvalidateRect(ds->btnFull, nullptr, FALSE);
                    InvalidateRect(ds->btnPartial, nullptr, FALSE);
                    for (HWND b : ds->btnSecs) InvalidateRect(b, nullptr, FALSE);
                }
                ds->secChecked[idx] = !ds->secChecked[idx];
                InvalidateRect(ds->btnSecs[idx], nullptr, FALSE);
                return 0;
            }
            if (id == ID_SET_OK) {
                uint32_t mask = 0;
                for (int i = 0; i < 8; ++i) {
                    if (ds->secChecked[i]) mask |= (1u << i);
                }
                if (!ds->fullScan && mask == 0) {
                    MessageBoxW(hwnd, L"Выберите хотя бы один раздел или переключитесь на полную проверку.",
                                L"Настройки", MB_ICONWARNING | MB_OK);
                    return 0;
                }
                ds->temp.fullScan = ds->fullScan;
                ds->temp.selectedMask = ds->fullScan ? SCAN_SEC_ALL : mask;
                ds->temp.sessionCode = GetWndTextW(ds->editCode);
                ds->accepted = true;
                ds->done = true;
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == ID_SET_CANCEL) {
                ds->done = true;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            if (ds) ds->done = true;
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            if (ds) {
                if (ds->fontUi) DeleteObject(ds->fontUi);
                if (ds->fontBold) DeleteObject(ds->fontBold);
                if (ds->fontTitle) DeleteObject(ds->fontTitle);
                if (ds->fontSmall) DeleteObject(ds->fontSmall);
                if (ds->brBg) DeleteObject(ds->brBg);
                if (ds->brCard) DeleteObject(ds->brCard);
                if (ds->brInput) DeleteObject(ds->brInput);
            }
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void OpenSettingsModal(HWND owner, HINSTANCE hInst, LauncherSettings& ioSettings) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = SettingsWndProc;
        wc.hInstance = hInst;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.lpszClassName = kSettingsClass;
        RegisterClassExW(&wc);
        registered = true;
    }

    SettingsDialogState ds;
    ds.temp = ioSettings;

    RECT pr = {};
    GetWindowRect(owner, &pr);
    float ownerScale = QueryDpiScale(owner);
    UINT ownerDpi = static_cast<UINT>(std::max(96L, std::lround(ownerScale * 96.0f)));
    int w = MulDiv(496, static_cast<int>(ownerDpi), 96);
    int h = MulDiv(510, static_cast<int>(ownerDpi), 96);
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;

    HWND dlg = CreateWindowExW(WS_EX_DLGMODALFRAME, kSettingsClass, L"Настройки — gcheck",
                               WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               x, y, w, h, owner, nullptr, hInst, &ds);
    if (!dlg) return;

    // Тёмный заголовок окна Windows 10/11
    ScopedLibrary dwm(LoadSystemDll(L"dwmapi.dll"));
    if (dwm) {
        using Fn = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
        auto fn = reinterpret_cast<Fn>(GetProcAddress(dwm.Get(), "DwmSetWindowAttribute"));
        if (fn) {
            BOOL dark = TRUE;
            if (FAILED(fn(dlg, 20, &dark, sizeof(dark)))) fn(dlg, 19, &dark, sizeof(dark));
            COLORREF cap = kSetBg;
            COLORREF txt = kSetWhite;
            fn(dlg, 35, &cap, sizeof(cap));
            fn(dlg, 36, &txt, sizeof(txt));
        }
    }

    EnableWindow(owner, FALSE);
    MSG msg = {};
    BOOL gm = 0;
    while (!ds.done && (gm = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
        if (!IsDialogMessageW(dlg, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    if (gm == 0) {
        if (IsWindow(dlg)) DestroyWindow(dlg);
        PostQuitMessage(static_cast<int>(msg.wParam));
    }
    EnableWindow(owner, TRUE);
    SetForegroundWindow(owner);

    if (ds.accepted) {
        ioSettings = ds.temp;
    }
}

LRESULT CALLBACK LauncherWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* st = reinterpret_cast<LauncherState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            st = static_cast<LauncherState*>(cs->lpCreateParams);
            st->hwnd = hwnd;
            st->hInst = cs->hInstance;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(st));
            st->scale = QueryDpiScale(hwnd);

            int w = static_cast<int>(std::lround(kBaseW * st->scale));
            int h = static_cast<int>(std::lround(kBaseH * st->scale));
            st->layerW = w;
            st->layerH = h;
            int sx = (GetSystemMetrics(SM_CXSCREEN) - w) / 2;
            int sy = (GetSystemMetrics(SM_CYSCREEN) - h) / 2;
            SetWindowPos(hwnd, nullptr, sx, sy, w, h, SWP_NOZORDER);

            BuildPanelPaths(st);
            LoadEmbeddedAssets(st);

            st->animStart = std::chrono::steady_clock::now();
            st->lastTick = st->animStart;
            st->introElapsed = 0.0f;
            RenderLayeredFrame(st);
            EnsureAnimTimer(st);

            // Асинхронная проверка новой версии на GitHub (не блокирует анимацию и запуск)
            auto alive = st->alive;
            st->updateWorker = std::thread([hwnd, alive]() {
                try {
                    auto upd = std::make_unique<UpdateCheckResult>(CheckForGithubUpdate());
                    if (!alive->load()) return;
                    if (PostMessageW(hwnd, WM_APP_UPDATE_INFO, 0, reinterpret_cast<LPARAM>(upd.get()))) {
                        upd.release();
                    }
                } catch (...) {
                }
            });
            return 0;
        }
        case WM_APP_UPDATE_INFO: {
            std::unique_ptr<UpdateCheckResult> upd(reinterpret_cast<UpdateCheckResult*>(lParam));
            if (st && st->alive->load() && upd && upd->checked && upd->updateAvailable &&
                IsAllowedGithubReleaseUrl(upd->releaseUrl)) {
                std::wstring msgText =
                    L"Вышла новая версия gcheck!\n\n"
                    L"Ваша версия: v" + Utf8ToWide(SanitizeSingleLine(upd->localVersion)) + L"\n"
                    L"На GitHub: v" + Utf8ToWide(SanitizeSingleLine(upd->remoteVersion)) + L"\n\n"
                    L"Открыть страницу релизов для скачивания?";
                if (MessageBoxW(hwnd, msgText.c_str(), L"gcheck — Доступно обновление", MB_YESNO | MB_ICONINFORMATION) == IDYES) {
                    std::wstring urlW = Utf8ToWide(upd->releaseUrl);
                    HINSTANCE rc = ShellExecuteW(hwnd, L"open", urlW.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                    if (reinterpret_cast<INT_PTR>(rc) <= 32) {
                        MessageBoxW(hwnd, L"Не удалось открыть браузер со страницей релизов.",
                                    L"gcheck — Обновление", MB_ICONWARNING | MB_OK);
                    }
                }
            }
            return 0;
        }
        case WM_TIMER: {
            if (st && wParam == kAnimTimerId) {
                auto now = std::chrono::steady_clock::now();
                float dt = std::chrono::duration<float>(now - st->lastTick).count();
                dt = std::clamp(dt, 0.001f, 0.05f);
                st->lastTick = now;
                st->introElapsed = std::chrono::duration<float>(now - st->animStart).count();

                bool animActive = (st->introElapsed < 1.65f);
                animActive |= StepApproach(st->hStart, st->hover == HoverZone::Start ? 1.0f : 0.0f, dt, 9.0f);
                animActive |= StepApproach(st->hInfo,  st->hover == HoverZone::Info ? 1.0f : 0.0f,  dt, 9.0f);
                animActive |= StepApproach(st->hGear,  st->hover == HoverZone::Settings ? 1.0f : 0.0f, dt, 11.0f);
                animActive |= StepApproach(st->hMin,   st->hover == HoverZone::Minimize ? 1.0f : 0.0f, dt, 11.0f);
                animActive |= StepApproach(st->hClose, st->hover == HoverZone::Close ? 1.0f : 0.0f, dt, 11.0f);

                RenderLayeredFrame(st);
                if (!animActive) {
                    StopAnimTimer(st);
                }
                return 0;
            }
            break;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps = {};
            BeginPaint(hwnd, &ps);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_NCHITTEST: {
            if (st) {
                POINT pt = { static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)) };
                ScreenToClient(hwnd, &pt);
                if (HitTestLauncher(st, pt.x, pt.y) == HoverZone::None) {
                    return HTCAPTION;
                }
                return HTCLIENT;
            }
            break;
        }
        case WM_SETCURSOR: {
            if (st && LOWORD(lParam) == HTCLIENT) {
                POINT pt = {};
                GetCursorPos(&pt);
                ScreenToClient(hwnd, &pt);
                HoverZone hz = HitTestLauncher(st, pt.x, pt.y);
                SetCursor(LoadCursorW(nullptr, hz != HoverZone::None ? IDC_HAND : IDC_ARROW));
                return TRUE;
            }
            break;
        }
        case WM_MOUSEMOVE: {
            if (st) {
                if (!st->trackingLeave) {
                    TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
                    TrackMouseEvent(&tme);
                    st->trackingLeave = true;
                }
                HoverZone hz = HitTestLauncher(st, static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)));
                if (hz != st->hover) {
                    st->hover = hz;
                    EnsureAnimTimer(st);
                }
            }
            return 0;
        }
        case WM_MOUSELEAVE: {
            if (st) {
                st->trackingLeave = false;
                if (st->hover != HoverZone::None) {
                    st->hover = HoverZone::None;
                    EnsureAnimTimer(st);
                }
            }
            return 0;
        }
        case WM_LBUTTONUP: {
            if (st) {
                HoverZone hz = HitTestLauncher(st, static_cast<short>(LOWORD(lParam)), static_cast<short>(HIWORD(lParam)));
                if (hz == HoverZone::Close) {
                    st->closed = true;
                    DestroyWindow(hwnd);
                } else if (hz == HoverZone::Minimize) {
                    ShowWindow(hwnd, SW_MINIMIZE);
                } else if (hz == HoverZone::Settings && st->settings) {
                    OpenSettingsModal(hwnd, st->hInst, *st->settings);
                    RenderLayeredFrame(st);
                } else if (hz == HoverZone::Info) {
                    OpenProjectInfoReadme(hwnd, st->exeDir);
                } else if (hz == HoverZone::Start) {
                    st->startRequested = true;
                    DestroyWindow(hwnd);
                }
            }
            return 0;
        }
        case WM_KEYDOWN: {
            if (st && wParam == VK_ESCAPE) {
                st->closed = true;
                DestroyWindow(hwnd);
            } else if (st && wParam == VK_RETURN) {
                st->startRequested = true;
                DestroyWindow(hwnd);
            }
            return 0;
        }
        case WM_DESTROY:
            if (st) {
                if (st->alive) st->alive->store(false);
                StopAnimTimer(st);
                CleanupLauncherAssets(st);
                if (!st->startRequested) st->closed = true;
            }
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

void OpenProjectInfoReadme(HWND owner, const std::wstring& exeDir) {
    const std::wstring effectiveRepo(kGithubRepoUrl);
    if (!effectiveRepo.empty()) {
        std::wstring url = BuildGithubReadmeUrl(effectiveRepo, kGithubGitBranch);
        std::wstring ghOwner, ghRepo;
        bool valid = !url.empty() &&
                     ParseGithubOwnerRepo(effectiveRepo, ghOwner, ghRepo) &&
                     IsSafeExternalHttpsUrl(WideToUtf8(url), L"github.com", L"/" + ghOwner + L"/" + ghRepo + L"/blob/");
        if (valid) {
            HINSTANCE rc = ShellExecuteW(owner, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            if (reinterpret_cast<INT_PTR>(rc) <= 32) {
                MessageBoxW(owner, L"Не удалось открыть README.md в браузере.",
                            L"gcheck — Информация", MB_ICONWARNING | MB_OK);
            }
            return;
        }
        MessageBoxW(
            owner,
            L"Вшитый URL GitHub-репозитория в src\\repo_config.hpp некорректен.",
            L"gcheck — Информация",
            MB_ICONWARNING | MB_OK
        );
        return;
    }

    if (!exeDir.empty()) {
        std::wstring localReadme = exeDir + L"\\README.md";
        if (FileExists(localReadme) && !HasReparsePoint(localReadme)) {
            HINSTANCE rc = ShellExecuteW(owner, L"open", localReadme.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            if (reinterpret_cast<INT_PTR>(rc) <= 32) {
                MessageBoxW(owner, L"Не удалось открыть локальный README.md.",
                            L"gcheck — Информация", MB_ICONWARNING | MB_OK);
            }
            return;
        }
    }

    MessageBoxW(
        owner,
        L"URL GitHub-репозитория ещё не задан при сборке.\n\n"
        L"Укажите его в файле src\\repo_config.hpp (переменная kGithubRepoUrl) "
        L"и пересоберите проект, чтобы кнопка «ИНФОРМАЦИЯ» открывала README.md на GitHub.",
        L"gcheck — Информация",
        MB_ICONINFORMATION | MB_OK
    );
}

bool ShowFigmaLauncher(HINSTANCE hInstance, const std::wstring& exeDir, LauncherSettings& ioSettings) {
    ULONG_PTR gdipToken = 0;
    Gdiplus::GdiplusStartupInput gdipIn;
    if (Gdiplus::GdiplusStartup(&gdipToken, &gdipIn, nullptr) != Gdiplus::Ok) {
        MessageBoxW(nullptr, L"Не удалось инициализировать GDI+ для стартового окна.",
                    L"gcheck", MB_ICONERROR | MB_OK);
        return false;
    }

    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc = {};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = LauncherWndProc;
        wc.hInstance = hInstance;
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hIcon = LoadIconW(nullptr, IDI_SHIELD);
        wc.hIconSm = LoadIconW(nullptr, IDI_SHIELD);
        wc.lpszClassName = kLauncherClass;
        RegisterClassExW(&wc);
        registered = true;
    }

    LauncherState st;
    st.exeDir = exeDir;
    st.settings = &ioSettings;

    HWND hwnd = CreateWindowExW(
        WS_EX_LAYERED, kLauncherClass, L"gcheck",
        WS_POPUP | WS_VISIBLE | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, kBaseW, kBaseH,
        nullptr, nullptr, hInstance, &st
    );
    if (!hwnd) {
        Gdiplus::GdiplusShutdown(gdipToken);
        MessageBoxW(nullptr, L"Не удалось создать стартовое окно gcheck.",
                    L"gcheck", MB_ICONERROR | MB_OK);
        return false;
    }

    MSG msg = {};
    BOOL gm = 0;
    while (!st.startRequested && !st.closed && (gm = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (st.alive) st.alive->store(false);
    if (gm == 0) {
        if (IsWindow(hwnd)) DestroyWindow(hwnd);
        PostQuitMessage(static_cast<int>(msg.wParam));
    }
    if (st.updateWorker.joinable()) {
        st.updateWorker.join();
    }
    MSG drain = {};
    while (PeekMessageW(&drain, nullptr, WM_APP_UPDATE_INFO, WM_APP_UPDATE_INFO, PM_REMOVE)) {
        std::unique_ptr<UpdateCheckResult> leaked(reinterpret_cast<UpdateCheckResult*>(drain.lParam));
    }

    Gdiplus::GdiplusShutdown(gdipToken);
    return st.startRequested;
}

} // namespace gmc
