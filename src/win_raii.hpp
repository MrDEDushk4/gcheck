#pragma once

#include <windows.h>

#include <string>
#include <utility>

namespace gmc {

// RAII-обёртка над HANDLE (закрывает только валидные хэндлы != nullptr && != INVALID_HANDLE_VALUE)
class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : h_(h) {}
    ~UniqueHandle() { Reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : h_(other.Release()) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    HANDLE Get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }

    HANDLE Release() {
        HANDLE tmp = h_;
        h_ = INVALID_HANDLE_VALUE;
        return tmp;
    }

    void Reset(HANDLE h = INVALID_HANDLE_VALUE) {
        if (h_ != nullptr && h_ != INVALID_HANDLE_VALUE) {
            CloseHandle(h_);
        }
        h_ = h;
    }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
};

// RAII-обёртка над FindFirstFile/FindNextFile хэндлом
class UniqueFindHandle {
public:
    UniqueFindHandle() = default;
    explicit UniqueFindHandle(HANDLE h) : h_(h) {}
    ~UniqueFindHandle() { Reset(); }

    UniqueFindHandle(const UniqueFindHandle&) = delete;
    UniqueFindHandle& operator=(const UniqueFindHandle&) = delete;

    UniqueFindHandle(UniqueFindHandle&& other) noexcept : h_(other.Release()) {}
    UniqueFindHandle& operator=(UniqueFindHandle&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    HANDLE Get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }

    HANDLE Release() {
        HANDLE tmp = h_;
        h_ = INVALID_HANDLE_VALUE;
        return tmp;
    }

    void Reset(HANDLE h = INVALID_HANDLE_VALUE) {
        if (h_ != nullptr && h_ != INVALID_HANDLE_VALUE) {
            FindClose(h_);
        }
        h_ = h;
    }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
};

// RAII-обёртка над HKEY
class ScopedRegKey {
public:
    ScopedRegKey() = default;
    explicit ScopedRegKey(HKEY k) : k_(k) {}
    ~ScopedRegKey() { Reset(); }

    ScopedRegKey(const ScopedRegKey&) = delete;
    ScopedRegKey& operator=(const ScopedRegKey&) = delete;

    ScopedRegKey(ScopedRegKey&& other) noexcept : k_(other.Release()) {}
    ScopedRegKey& operator=(ScopedRegKey&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    HKEY Get() const { return k_; }
    HKEY* Put() {
        Reset();
        return &k_;
    }
    explicit operator bool() const { return k_ != nullptr; }

    HKEY Release() {
        HKEY tmp = k_;
        k_ = nullptr;
        return tmp;
    }

    void Reset(HKEY k = nullptr) {
        if (k_ != nullptr) {
            RegCloseKey(k_);
        }
        k_ = k;
    }

private:
    HKEY k_ = nullptr;
};

// RAII-обёртка над SC_HANDLE
class UniqueScHandle {
public:
    UniqueScHandle() = default;
    explicit UniqueScHandle(SC_HANDLE h) : h_(h) {}
    ~UniqueScHandle() { Reset(); }

    UniqueScHandle(const UniqueScHandle&) = delete;
    UniqueScHandle& operator=(const UniqueScHandle&) = delete;

    UniqueScHandle(UniqueScHandle&& other) noexcept : h_(other.Release()) {}
    UniqueScHandle& operator=(UniqueScHandle&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    SC_HANDLE Get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }

    SC_HANDLE Release() {
        SC_HANDLE tmp = h_;
        h_ = nullptr;
        return tmp;
    }

    void Reset(SC_HANDLE h = nullptr) {
        if (h_ != nullptr) {
            CloseServiceHandle(h_);
        }
        h_ = h;
    }

private:
    SC_HANDLE h_ = nullptr;
};

// RAII-обёртка над HMODULE (FreeLibrary при разрушении)
class ScopedLibrary {
public:
    ScopedLibrary() = default;
    explicit ScopedLibrary(HMODULE m) : m_(m) {}
    ~ScopedLibrary() { Reset(); }

    ScopedLibrary(const ScopedLibrary&) = delete;
    ScopedLibrary& operator=(const ScopedLibrary&) = delete;

    ScopedLibrary(ScopedLibrary&& other) noexcept : m_(other.Release()) {}
    ScopedLibrary& operator=(ScopedLibrary&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    HMODULE Get() const { return m_; }
    explicit operator bool() const { return m_ != nullptr; }

    HMODULE Release() {
        HMODULE tmp = m_;
        m_ = nullptr;
        return tmp;
    }

    void Reset(HMODULE m = nullptr) {
        if (m_ != nullptr) {
            FreeLibrary(m_);
        }
        m_ = m;
    }

private:
    HMODULE m_ = nullptr;
};

// Безопасная загрузка системной DLL исключительно из System32 (защита от DLL search-order hijacking)
inline HMODULE LoadSystemDll(const wchar_t* dllFileName) {
    if (!dllFileName || !*dllFileName) return nullptr;
    // Запрещаем любые разделители путей в имени системной библиотеки
    for (const wchar_t* p = dllFileName; *p; ++p) {
        if (*p == L'\\' || *p == L'/' || *p == L':') return nullptr;
    }
    HMODULE h = LoadLibraryExW(dllFileName, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (h) return h;

    // Фолбэк для старых систем без KB2533623: явный полный путь к System32
    wchar_t sysDir[MAX_PATH] = {};
    UINT len = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return nullptr;
    std::wstring full(sysDir, len);
    if (!full.empty() && full.back() != L'\\') full.push_back(L'\\');
    full += dllFileName;
    return LoadLibraryExW(full.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
}

// Универсальный scope-guard для произвольного cleanup (например EvtClose / DnsFree)
template <typename Fn>
class ScopeExit {
public:
    explicit ScopeExit(Fn fn) : fn_(std::move(fn)) {}
    ~ScopeExit() {
        if (active_) fn_();
    }
    ScopeExit(const ScopeExit&) = delete;
    ScopeExit& operator=(const ScopeExit&) = delete;
    void Dismiss() { active_ = false; }

private:
    Fn fn_;
    bool active_ = true;
};

template <typename Fn>
ScopeExit<Fn> MakeScopeExit(Fn fn) {
    return ScopeExit<Fn>(std::move(fn));
}

} // namespace gmc
