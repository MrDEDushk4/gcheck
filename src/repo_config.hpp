#pragma once

#include <string>

namespace gmc {

// =========================================================================
// Конфигурация GitHub-репозитория для README.md и эталонных баз (baselines/*.txt)
// ВНИМАНИЕ: встроенные/загружаемые из ветки main baseline-файлы не имеют
// встроенной асимметричной подписи — для полной защиты supply chain рекомендуется
// перейти на релизные теги и проверку подписи Ed25519/Authenticode манифеста.
// =========================================================================
inline constexpr const wchar_t* kAppVersion = L"1.1.0";
inline constexpr const char* kAppVersionAscii = "1.1.0";
inline constexpr const wchar_t* kGithubRepoUrl = L"https://github.com/MrDEDushk4/gcheck";
inline constexpr const wchar_t* kGithubGitBranch = L"main";

// Централизованные конечные точки сокращателей ссылок (используются только при явном выборе пользователем)
inline constexpr const wchar_t* kShortenerClckHost = L"clck.ru";
inline constexpr const wchar_t* kShortenerClckPath = L"/--";
inline constexpr const char* kShortenerClckPrefix = "https://clck.ru/";
inline constexpr size_t kShortenerClckMaxBytes = 3800;

inline constexpr const wchar_t* kShortenerTinyHost = L"tinyurl.com";
inline constexpr const wchar_t* kShortenerTinyPath = L"/api-create.php";
inline constexpr const char* kShortenerTinyPrefix = "https://tinyurl.com/";
inline constexpr size_t kShortenerTinyMaxBytes = 15000;

inline bool IsValidGithubOwnerSegment(const std::wstring& s) {
    if (s.empty() || s.size() > 39) return false;
    if (s.front() == L'-' || s.back() == L'-') return false;
    for (wchar_t ch : s) {
        bool ok = (ch >= L'a' && ch <= L'z') ||
                  (ch >= L'A' && ch <= L'Z') ||
                  (ch >= L'0' && ch <= L'9') ||
                  ch == L'-';
        if (!ok) return false;
    }
    return true;
}

inline bool IsValidGithubRepoSegment(const std::wstring& s) {
    if (s.empty() || s.size() > 100) return false;
    if (s == L"." || s == L"..") return false;
    if (s.find(L"..") != std::wstring::npos) return false;
    for (wchar_t ch : s) {
        bool ok = (ch >= L'a' && ch <= L'z') ||
                  (ch >= L'A' && ch <= L'Z') ||
                  (ch >= L'0' && ch <= L'9') ||
                  ch == L'-' || ch == L'_' || ch == L'.';
        if (!ok) return false;
    }
    return true;
}

inline bool IsValidGitRefSegment(const std::wstring& s) {
    if (s.empty() || s.size() > 128) return false;
    if (s.front() == L'/' || s.back() == L'/' || s.front() == L'.' || s.back() == L'.') return false;
    if (s.find(L"..") != std::wstring::npos || s.find(L"//") != std::wstring::npos) return false;
    for (wchar_t ch : s) {
        bool ok = (ch >= L'a' && ch <= L'z') ||
                  (ch >= L'A' && ch <= L'Z') ||
                  (ch >= L'0' && ch <= L'9') ||
                  ch == L'-' || ch == L'_' || ch == L'.' || ch == L'/';
        if (!ok) return false;
    }
    return true;
}

inline bool IsValidGmodBranchAscii(const std::string& branch) {
    if (branch.empty() || branch.size() > 64) return false;
    if (branch.front() == '.' || branch.front() == '-') return false;
    if (branch.find("..") != std::string::npos) return false;
    for (char raw : branch) {
        unsigned char ch = static_cast<unsigned char>(raw);
        bool ok = (ch >= 'a' && ch <= 'z') ||
                  (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') ||
                  ch == '-' || ch == '_' || ch == '.';
        if (!ok) return false;
    }
    return true;
}

inline bool ParseGithubOwnerRepo(const std::wstring& repoUrl, std::wstring& outOwner, std::wstring& outRepo) {
    outOwner.clear();
    outRepo.clear();
    if (repoUrl.empty()) return false;
    std::wstring base = repoUrl;
    while (!base.empty() && base.back() == L'/') base.pop_back();
    if (base.size() > 4 && base.substr(base.size() - 4) == L".git") {
        base.resize(base.size() - 4);
    }
    const std::wstring prefix = L"https://github.com/";
    if (base.rfind(prefix, 0) != 0) return false;
    std::wstring slug = base.substr(prefix.size());
    size_t slash = slug.find(L'/');
    if (slash == std::wstring::npos || slug.find(L'/', slash + 1) != std::wstring::npos) return false;
    std::wstring owner = slug.substr(0, slash);
    std::wstring repo = slug.substr(slash + 1);
    if (!IsValidGithubOwnerSegment(owner) || !IsValidGithubRepoSegment(repo)) return false;
    outOwner = std::move(owner);
    outRepo = std::move(repo);
    return true;
}

inline std::wstring BuildGithubReadmeUrl(const std::wstring& repoUrl = kGithubRepoUrl,
                                         const std::wstring& gitBranch = kGithubGitBranch) {
    std::wstring owner, repo;
    if (!ParseGithubOwnerRepo(repoUrl, owner, repo)) return {};
    if (!IsValidGitRefSegment(gitBranch)) return {};
    return L"https://github.com/" + owner + L"/" + repo + L"/blob/" + gitBranch + L"/README.md";
}

inline std::wstring BuildGithubRawBaselineUrl(const std::wstring& repoUrl,
                                              const std::wstring& gitBranch,
                                              const std::string& gmodBranch) {
    std::wstring owner, repo;
    if (!ParseGithubOwnerRepo(repoUrl, owner, repo)) return {};
    if (!IsValidGitRefSegment(gitBranch)) return {};
    if (!IsValidGmodBranchAscii(gmodBranch)) return {};
    std::wstring wGmodBranch;
    wGmodBranch.reserve(gmodBranch.size());
    for (char ch : gmodBranch) {
        wGmodBranch.push_back(static_cast<wchar_t>(static_cast<unsigned char>(ch)));
    }
    return L"https://raw.githubusercontent.com/" + owner + L"/" + repo + L"/" +
           gitBranch + L"/baselines/" + wGmodBranch + L".txt";
}

inline std::wstring BuildGithubPagesQrUrl(const std::wstring& repoUrl = kGithubRepoUrl) {
    std::wstring owner, repo;
    if (!ParseGithubOwnerRepo(repoUrl, owner, repo)) return {};
    for (wchar_t& ch : owner) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    return L"https://" + owner + L".github.io/" + repo + L"/r.html";
}

inline std::wstring BuildGithubLatestReleaseApiUrl(const std::wstring& repoUrl = kGithubRepoUrl) {
    std::wstring owner, repo;
    if (!ParseGithubOwnerRepo(repoUrl, owner, repo)) return {};
    return L"https://api.github.com/repos/" + owner + L"/" + repo + L"/releases/latest";
}

inline std::wstring BuildGithubReleasesPageUrl(const std::wstring& repoUrl = kGithubRepoUrl) {
    std::wstring owner, repo;
    if (!ParseGithubOwnerRepo(repoUrl, owner, repo)) return {};
    return L"https://github.com/" + owner + L"/" + repo + L"/releases/latest";
}

inline bool IsAllowedGithubReleaseUrl(const std::string& url, const std::wstring& repoUrl = kGithubRepoUrl) {
    std::wstring owner, repo;
    if (!ParseGithubOwnerRepo(repoUrl, owner, repo)) return false;
    std::wstring expectedPrefix = L"https://github.com/" + owner + L"/" + repo + L"/releases/";
    std::wstring lowerExpected = expectedPrefix;
    for (wchar_t& ch : lowerExpected) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    if (url.empty() || url.size() > 512) return false;
    std::wstring wurl;
    wurl.reserve(url.size());
    for (char raw : url) {
        unsigned char c = static_cast<unsigned char>(raw);
        if (c < 0x21 || c > 0x7E || c == '"' || c == '<' || c == '>' || c == '\\') return false;
        wurl.push_back(static_cast<wchar_t>(c));
    }
    std::wstring lowerUrl = wurl;
    for (wchar_t& ch : lowerUrl) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
    }
    if (lowerUrl.rfind(lowerExpected, 0) != 0) return false;
    return true;
}

} // namespace gmc
