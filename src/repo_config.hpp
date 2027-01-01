#pragma once

#include <string>

namespace gmc {

// =========================================================================
// Конфигурация GitHub-репозитория для README.md и эталонных баз (baselines/*.txt)
// Единственный источник для кнопки «ИНФОРМАЦИЯ» и DLL-баз (изменить в настройках нельзя).
// Укажите здесь URL своего репозитория (например: L"https://github.com/USERNAME/REPO")
// и пересоберите проект. Пока строка пуста:
//  - кнопка «ИНФОРМАЦИЯ» откроет локальный README.md рядом с .exe (если найден);
//  - базы веток берутся из встроенных в .exe (src/embedded_baselines.hpp).
// Когда URL задан, базы загружаются СТРОГО с GitHub (без подмены локальными файлами).
// =========================================================================
inline constexpr const wchar_t* kAppVersion = L"1.1.0";
inline constexpr const char* kAppVersionAscii = "1.1.0";
inline constexpr const wchar_t* kGithubRepoUrl = L"https://github.com/MrDEDushk4/gcheck";
inline constexpr const wchar_t* kGithubGitBranch = L"main";

inline std::wstring BuildGithubReadmeUrl(const std::wstring& repoUrl = kGithubRepoUrl,
                                         const std::wstring& gitBranch = kGithubGitBranch) {
    if (repoUrl.empty()) return {};
    std::wstring base = repoUrl;
    while (!base.empty() && base.back() == L'/') base.pop_back();
    if (base.size() > 4 && base.substr(base.size() - 4) == L".git") {
        base.resize(base.size() - 4);
    }
    return base + L"/blob/" + gitBranch + L"/README.md";
}

inline std::wstring BuildGithubRawBaselineUrl(const std::wstring& repoUrl,
                                              const std::wstring& gitBranch,
                                              const std::string& gmodBranch) {
    if (repoUrl.empty()) return {};
    std::wstring base = repoUrl;
    while (!base.empty() && base.back() == L'/') base.pop_back();
    if (base.size() > 4 && base.substr(base.size() - 4) == L".git") {
        base.resize(base.size() - 4);
    }
    // Преобразуем https://github.com/<owner>/<repo> -> https://raw.githubusercontent.com/<owner>/<repo>/<branch>/baselines/<gmodBranch>.txt
    const std::wstring prefix = L"https://github.com/";
    if (base.rfind(prefix, 0) != 0) return {};
    std::wstring slug = base.substr(prefix.size());
    std::wstring wGmodBranch(gmodBranch.begin(), gmodBranch.end());
    for (wchar_t& ch : wGmodBranch) {
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' || ch == L'?' ||
            ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') {
            ch = L'_';
        }
    }
    return L"https://raw.githubusercontent.com/" + slug + L"/" + gitBranch + L"/baselines/" + wGmodBranch + L".txt";
}

inline std::wstring BuildGithubPagesQrUrl(const std::wstring& repoUrl = kGithubRepoUrl) {
    if (repoUrl.empty()) return {};
    std::wstring base = repoUrl;
    while (!base.empty() && base.back() == L'/') base.pop_back();
    if (base.size() > 4 && base.substr(base.size() - 4) == L".git") {
        base.resize(base.size() - 4);
    }
    const std::wstring prefix = L"https://github.com/";
    if (base.rfind(prefix, 0) != 0) return {};
    std::wstring slug = base.substr(prefix.size());
    size_t slash = slug.find(L'/');
    if (slash == std::wstring::npos || slash == 0 || slash + 1 >= slug.size()) return {};
    std::wstring owner = slug.substr(0, slash);
    std::wstring repo = slug.substr(slash + 1);
    for (wchar_t& ch : owner) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    return L"https://" + owner + L".github.io/" + repo + L"/r.html";
}

inline std::wstring BuildGithubLatestReleaseApiUrl(const std::wstring& repoUrl = kGithubRepoUrl) {
    if (repoUrl.empty()) return {};
    std::wstring base = repoUrl;
    while (!base.empty() && base.back() == L'/') base.pop_back();
    if (base.size() > 4 && base.substr(base.size() - 4) == L".git") {
        base.resize(base.size() - 4);
    }
    const std::wstring prefix = L"https://github.com/";
    if (base.rfind(prefix, 0) != 0) return {};
    std::wstring slug = base.substr(prefix.size());
    if (slug.find(L'/') == std::wstring::npos) return {};
    return L"https://api.github.com/repos/" + slug + L"/releases/latest";
}

inline std::wstring BuildGithubReleasesPageUrl(const std::wstring& repoUrl = kGithubRepoUrl) {
    if (repoUrl.empty()) return {};
    std::wstring base = repoUrl;
    while (!base.empty() && base.back() == L'/') base.pop_back();
    if (base.size() > 4 && base.substr(base.size() - 4) == L".git") {
        base.resize(base.size() - 4);
    }
    return base + L"/releases/latest";
}

} // namespace gmc
