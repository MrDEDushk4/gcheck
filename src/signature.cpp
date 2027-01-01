#include "signature.hpp"
#include "utils.hpp"
#include "win_raii.hpp"

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <cwctype>
#include <iomanip>
#include <sstream>
#include <vector>

namespace gmc {

namespace {

constexpr int kMaxCatalogIterations = 256;
constexpr DWORD kMaxCatalogHashBytes = 256;

using FnCryptCATAdminAcquireContext2 = BOOL(WINAPI*)(
    HCATADMIN* phCatAdmin,
    const GUID* pgSubsystem,
    PCWSTR pwszHashAlgorithm,
    PCCERT_STRONG_SIGN_PARA pStrongHashPolicy,
    DWORD dwFlags
);

using FnCryptCATAdminCalcHashFromFileHandle2 = BOOL(WINAPI*)(
    HCATADMIN hCatAdmin,
    HANDLE hFile,
    DWORD* pcbHash,
    BYTE* pbHash,
    DWORD dwFlags
);

bool MatchesWin32OrHr(LONG status, DWORD err) {
    return status == static_cast<LONG>(err) || status == HRESULT_FROM_WIN32(err);
}

bool IsRevocationUnavailableError(LONG status) {
    return status == static_cast<LONG>(CRYPT_E_NO_REVOCATION_CHECK) ||
           status == static_cast<LONG>(CRYPT_E_REVOCATION_OFFLINE);
}

bool IsReadErrorCode(LONG status) {
    return status == static_cast<LONG>(CRYPT_E_FILE_ERROR) ||
           MatchesWin32OrHr(status, ERROR_FILE_NOT_FOUND) ||
           MatchesWin32OrHr(status, ERROR_PATH_NOT_FOUND) ||
           MatchesWin32OrHr(status, ERROR_INVALID_NAME) ||
           MatchesWin32OrHr(status, ERROR_ACCESS_DENIED) ||
           MatchesWin32OrHr(status, ERROR_SHARING_VIOLATION) ||
           MatchesWin32OrHr(status, ERROR_LOCK_VIOLATION) ||
           MatchesWin32OrHr(status, ERROR_INVALID_DRIVE);
}

std::wstring TrimWide(const std::wstring& input) {
    size_t start = 0;
    while (start < input.size() && std::iswspace(input[start])) {
        ++start;
    }
    size_t end = input.size();
    while (end > start && std::iswspace(input[end - 1])) {
        --end;
    }
    return input.substr(start, end - start);
}

bool StartsWithTokenBoundary(const std::wstring& text, const std::wstring& prefix) {
    if (text.size() < prefix.size()) {
        return false;
    }
    if (text.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    if (text.size() == prefix.size()) {
        return true;
    }
    return !std::iswalnum(text[prefix.size()]);
}

std::wstring ExtractSignerNameFromFile(const std::wstring& filePath) {
    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    DWORD encoding = 0;
    DWORD contentType = 0;
    DWORD formatType = 0;

    BOOL ok = CryptQueryObject(
        CERT_QUERY_OBJECT_FILE,
        filePath.c_str(),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY,
        0,
        &encoding,
        &contentType,
        &formatType,
        &store,
        &msg,
        nullptr
    );

    auto cleanupStore = MakeScopeExit([&]() {
        if (store) {
            CertCloseStore(store, 0);
        }
    });
    auto cleanupMsg = MakeScopeExit([&]() {
        if (msg) {
            CryptMsgClose(msg);
        }
    });

    if (!ok || !store || !msg) {
        return {};
    }

    std::wstring signer;
    DWORD signerInfoSize = 0;
    if (!CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize) ||
        signerInfoSize < sizeof(CMSG_SIGNER_INFO)) {
        return {};
    }

    std::vector<BYTE> buffer(signerInfoSize);
    DWORD actualSize = signerInfoSize;
    if (!CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, buffer.data(), &actualSize) ||
        actualSize < sizeof(CMSG_SIGNER_INFO)) {
        return {};
    }

    const auto* info = reinterpret_cast<const CMSG_SIGNER_INFO*>(buffer.data());
    CERT_INFO certInfo = {};
    certInfo.Issuer = info->Issuer;
    certInfo.SerialNumber = info->SerialNumber;

    PCCERT_CONTEXT certCtx = CertFindCertificateInStore(
        store,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0,
        CERT_FIND_SUBJECT_CERT,
        &certInfo,
        nullptr
    );
    auto cleanupCert = MakeScopeExit([&]() {
        if (certCtx) {
            CertFreeCertificateContext(certCtx);
        }
    });

    if (certCtx) {
        DWORD nameLen = CertGetNameStringW(certCtx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
        if (nameLen > 1) {
            std::vector<wchar_t> nameBuf(nameLen, L'\0');
            DWORD written = CertGetNameStringW(
                certCtx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nameBuf.data(), nameLen
            );
            if (written > 1 && written <= nameLen) {
                signer.assign(nameBuf.data(), written - 1);
            }
        }
    }

    return signer;
}

LONG RunWinVerifyTrustOnce(WINTRUST_DATA& trustData) {
    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG status = WinVerifyTrust(nullptr, &policyGuid, &trustData);

    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policyGuid, &trustData);
    return status;
}

LONG RunWinVerifyTrustWithRevocation(
    WINTRUST_DATA& trustData,
    bool allowOnlineRevocation,
    bool& outRevocationChecked
) {
    const DWORD onlineFlag = allowOnlineRevocation ? 0u : static_cast<DWORD>(WTD_CACHE_ONLY_URL_RETRIEVAL);

    trustData.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    trustData.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | onlineFlag | WTD_LIFETIME_SIGNING_FLAG;

    LONG status = RunWinVerifyTrustOnce(trustData);
    if (status == ERROR_SUCCESS) {
        outRevocationChecked = true;
        return status;
    }

    if (IsRevocationUnavailableError(status)) {
        // В офлайн/cache-only режиме (или если у УЦ нет точки проверки отзыва) не помечаем валидный файл как Untrusted
        trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
        trustData.dwProvFlags = onlineFlag | WTD_LIFETIME_SIGNING_FLAG;
        outRevocationChecked = false;
        return RunWinVerifyTrustOnce(trustData);
    }

    outRevocationChecked = (status != TRUST_E_NOSIGNATURE && !IsReadErrorCode(status));
    return status;
}

LONG VerifyEmbedded(const std::wstring& filePath, bool allowOnlineRevocation, bool& outRevocationChecked) {
    WINTRUST_FILE_INFO fileInfo = {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = filePath.c_str();

    WINTRUST_DATA trustData = {};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;

    return RunWinVerifyTrustWithRevocation(trustData, allowOnlineRevocation, outRevocationChecked);
}

enum class CatalogAttemptResult {
    Verified,
    Untrusted,
    NotFound
};

CatalogAttemptResult TryCatalogWithContext(
    HANDLE file,
    const std::wstring& filePath,
    HCATADMIN catAdmin,
    FnCryptCATAdminCalcHashFromFileHandle2 calcHash2,
    bool allowOnlineRevocation,
    std::wstring& outSigner,
    bool& outRevocationChecked,
    LONG& outTrustError
) {
    LARGE_INTEGER zero = {};
    SetFilePointerEx(file, zero, nullptr, FILE_BEGIN);

    DWORD hashSize = 0;
    if (calcHash2) {
        calcHash2(catAdmin, file, &hashSize, nullptr, 0);
    } else {
        CryptCATAdminCalcHashFromFileHandle(file, &hashSize, nullptr, 0);
    }

    if (hashSize == 0 || hashSize > kMaxCatalogHashBytes) {
        return CatalogAttemptResult::NotFound;
    }

    std::vector<BYTE> hash(hashSize);
    SetFilePointerEx(file, zero, nullptr, FILE_BEGIN);
    BOOL hashed = calcHash2
        ? calcHash2(catAdmin, file, &hashSize, hash.data(), 0)
        : CryptCATAdminCalcHashFromFileHandle(file, &hashSize, hash.data(), 0);
    if (!hashed || hashSize == 0 || hashSize > hash.size()) {
        return CatalogAttemptResult::NotFound;
    }
    hash.resize(hashSize);

    // Формируем member tag (hex в верхнем регистре)
    std::wostringstream tagStream;
    tagStream << std::uppercase << std::hex << std::setfill(L'0');
    for (BYTE b : hash) {
        tagStream << std::setw(2) << static_cast<int>(b);
    }
    std::wstring memberTag = tagStream.str();

    bool verified = false;
    bool sawUntrusted = false;
    bool untrustedRevChecked = false;
    LONG lastUntrustedError = ERROR_SUCCESS;

    HCATINFO catInfo = nullptr;
    auto cleanupCatInfo = MakeScopeExit([&]() {
        if (catInfo) {
            CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
            catInfo = nullptr;
        }
    });

    int iter = 0;
    while (iter < kMaxCatalogIterations) {
        // При передаче &catInfo WinAPI освобождает предыдущий контекст и переходит к следующему
        HCATINFO nextCat = CryptCATAdminEnumCatalogFromHash(
            catAdmin,
            hash.data(),
            hashSize,
            0,
            catInfo ? &catInfo : nullptr
        );
        if (!nextCat) {
            catInfo = nullptr;
            break;
        }
        catInfo = nextCat;
        ++iter;

        CATALOG_INFO info = {};
        info.cbStruct = sizeof(info);
        if (!CryptCATCatalogInfoFromContext(catInfo, &info, 0)) {
            continue;
        }

        WINTRUST_CATALOG_INFO wtCat = {};
        wtCat.cbStruct = sizeof(wtCat);
        wtCat.pcwszCatalogFilePath = info.wszCatalogFile;
        wtCat.pcwszMemberFilePath = filePath.c_str();
        wtCat.pcwszMemberTag = memberTag.c_str();
        wtCat.hMemberFile = file;
        wtCat.pbCalculatedFileHash = hash.data();
        wtCat.cbCalculatedFileHash = hashSize;

        WINTRUST_DATA trustData = {};
        trustData.cbStruct = sizeof(trustData);
        trustData.dwUIChoice = WTD_UI_NONE;
        trustData.dwUnionChoice = WTD_CHOICE_CATALOG;
        trustData.pCatalog = &wtCat;

        bool revChecked = false;
        LONG status = RunWinVerifyTrustWithRevocation(trustData, allowOnlineRevocation, revChecked);

        if (status == ERROR_SUCCESS) {
            verified = true;
            outRevocationChecked = revChecked;
            outTrustError = ERROR_SUCCESS;
            outSigner = ExtractSignerNameFromFile(info.wszCatalogFile);
            if (outSigner.empty()) {
                outSigner = L"Windows Catalog";
            }
            break;
        }

        if (!IsReadErrorCode(status) && status != TRUST_E_NOSIGNATURE) {
            sawUntrusted = true;
            untrustedRevChecked = revChecked;
            lastUntrustedError = status;
        }
    }

    if (verified) {
        return CatalogAttemptResult::Verified;
    }
    if (sawUntrusted) {
        outRevocationChecked = untrustedRevChecked;
        outTrustError = lastUntrustedError;
        return CatalogAttemptResult::Untrusted;
    }
    return CatalogAttemptResult::NotFound;
}

enum class CatalogVerifyOutcome {
    Verified,
    Untrusted,
    NotFound,
    OpenFailed
};

CatalogVerifyOutcome VerifyViaCatalog(
    const std::wstring& filePath,
    bool allowOnlineRevocation,
    std::wstring& outSigner,
    bool& outRevocationChecked,
    bool& outIsSha256Catalog,
    LONG& outError
) {
    outIsSha256Catalog = false;
    outRevocationChecked = false;

    UniqueHandle file(CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    ));
    if (!file) {
        DWORD firstErr = GetLastError();
        if (firstErr == ERROR_SHARING_VIOLATION || firstErr == ERROR_LOCK_VIOLATION) {
            file.Reset(CreateFileW(
                filePath.c_str(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                nullptr
            ));
        }
        if (!file) {
            outError = static_cast<LONG>(GetLastError());
            return CatalogVerifyOutcome::OpenFailed;
        }
    }

    // 1. Приоритет — SHA-256 каталог через CryptCATAdminAcquireContext2 (Windows 8+)
    ScopedLibrary wintrustLib(LoadSystemDll(L"wintrust.dll"));
    FnCryptCATAdminAcquireContext2 acquire2 = nullptr;
    FnCryptCATAdminCalcHashFromFileHandle2 calcHash2 = nullptr;
    if (wintrustLib) {
        acquire2 = reinterpret_cast<FnCryptCATAdminAcquireContext2>(
            GetProcAddress(wintrustLib.Get(), "CryptCATAdminAcquireContext2"));
        calcHash2 = reinterpret_cast<FnCryptCATAdminCalcHashFromFileHandle2>(
            GetProcAddress(wintrustLib.Get(), "CryptCATAdminCalcHashFromFileHandle2"));
    }

    bool sawUntrusted = false;
    bool untrustedRevChecked = false;
    LONG untrustedError = ERROR_SUCCESS;

    if (acquire2 && calcHash2) {
        HCATADMIN catAdmin256 = nullptr;
        if (acquire2(&catAdmin256, nullptr, BCRYPT_SHA256_ALGORITHM, nullptr, 0) && catAdmin256) {
            auto release256 = MakeScopeExit([&]() {
                CryptCATAdminReleaseContext(catAdmin256, 0);
            });
            LONG attemptErr = ERROR_SUCCESS;
            bool attemptRev = false;
            CatalogAttemptResult r = TryCatalogWithContext(
                file.Get(), filePath, catAdmin256, calcHash2,
                allowOnlineRevocation, outSigner, attemptRev, attemptErr
            );
            if (r == CatalogAttemptResult::Verified) {
                outIsSha256Catalog = true;
                outRevocationChecked = attemptRev;
                outError = ERROR_SUCCESS;
                return CatalogVerifyOutcome::Verified;
            }
            if (r == CatalogAttemptResult::Untrusted) {
                sawUntrusted = true;
                untrustedRevChecked = attemptRev;
                untrustedError = attemptErr;
            }
        }
    }

    // 2. Фолбэк для старых SHA-1 каталогов или систем без AcquireContext2
    HCATADMIN catAdmin = nullptr;
    if (CryptCATAdminAcquireContext(&catAdmin, nullptr, 0) && catAdmin) {
        auto releaseLegacy = MakeScopeExit([&]() {
            CryptCATAdminReleaseContext(catAdmin, 0);
        });
        LONG attemptErr = ERROR_SUCCESS;
        bool attemptRev = false;
        CatalogAttemptResult r = TryCatalogWithContext(
            file.Get(), filePath, catAdmin, nullptr,
            allowOnlineRevocation, outSigner, attemptRev, attemptErr
        );
        if (r == CatalogAttemptResult::Verified) {
            outIsSha256Catalog = false;
            outRevocationChecked = attemptRev;
            outError = ERROR_SUCCESS;
            return CatalogVerifyOutcome::Verified;
        }
        if (r == CatalogAttemptResult::Untrusted && !sawUntrusted) {
            sawUntrusted = true;
            untrustedRevChecked = attemptRev;
            untrustedError = attemptErr;
        }
    }

    if (sawUntrusted) {
        outRevocationChecked = untrustedRevChecked;
        outError = untrustedError;
        return CatalogVerifyOutcome::Untrusted;
    }

    return CatalogVerifyOutcome::NotFound;
}

} // namespace

SignatureInfo VerifyFileSignature(const std::wstring& filePath, bool allowOnlineRevocation) {
    SignatureInfo result;
    DWORD attrs = GetFileAttributesW(filePath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        result.status = SignatureStatus::ReadError;
        result.trustError = static_cast<LONG>(GetLastError());
        return result;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        result.status = SignatureStatus::ReadError;
        result.trustError = ERROR_ACCESS_DENIED;
        return result;
    }

    bool embeddedRevChecked = false;
    LONG embeddedStatus = VerifyEmbedded(filePath, allowOnlineRevocation, embeddedRevChecked);
    result.trustError = embeddedStatus;
    result.revocationChecked = embeddedRevChecked;

    if (embeddedStatus == ERROR_SUCCESS) {
        result.status = SignatureStatus::ValidEmbedded;
        result.signerName = ExtractSignerNameFromFile(filePath);
        return result;
    }

    if (embeddedStatus == TRUST_E_NOSIGNATURE) {
        // Системные файлы Windows часто подписаны не внутри PE, а через каталог (.cat)
        LONG catError = ERROR_SUCCESS;
        bool catRevChecked = false;
        bool catSha256 = false;
        CatalogVerifyOutcome catOutcome = VerifyViaCatalog(
            filePath, allowOnlineRevocation, result.signerName, catRevChecked, catSha256, catError
        );
        if (catOutcome == CatalogVerifyOutcome::Verified) {
            result.status = SignatureStatus::ValidCatalog;
            result.trustError = ERROR_SUCCESS;
            result.revocationChecked = catRevChecked;
            result.isSha256Catalog = catSha256;
            return result;
        }
        if (catOutcome == CatalogVerifyOutcome::OpenFailed) {
            result.status = SignatureStatus::ReadError;
            result.trustError = catError;
            result.revocationChecked = false;
            return result;
        }
        if (catOutcome == CatalogVerifyOutcome::Untrusted) {
            result.status = SignatureStatus::Untrusted;
            result.trustError = catError;
            result.revocationChecked = catRevChecked;
            result.isSha256Catalog = catSha256;
            return result;
        }
        result.status = SignatureStatus::Unsigned;
        result.revocationChecked = false;
        return result;
    }

    if (IsReadErrorCode(embeddedStatus)) {
        result.status = SignatureStatus::ReadError;
        result.revocationChecked = false;
        return result;
    }

    result.status = SignatureStatus::Untrusted;
    result.signerName = ExtractSignerNameFromFile(filePath);
    return result;
}

bool IsSignerMatchingPublisher(const std::wstring& signerName, const std::wstring& publisherLower) {
    std::wstring signer = ToLower(TrimWide(signerName));
    std::wstring pub = ToLower(TrimWide(publisherLower));
    if (signer.empty() || pub.empty()) {
        return false;
    }

    // Убираем кавычки и префикс DN "cn=" при наличии
    if (signer.size() >= 2 && signer.front() == L'"' && signer.back() == L'"') {
        signer = TrimWide(signer.substr(1, signer.size() - 2));
    }
    if (signer.rfind(L"cn=", 0) == 0) {
        signer = TrimWide(signer.substr(3));
        if (signer.size() >= 2 && signer.front() == L'"' && signer.back() == L'"') {
            signer = TrimWide(signer.substr(1, signer.size() - 2));
        }
    }
    if (signer.empty()) {
        return false;
    }

    if (StartsWithTokenBoundary(signer, pub)) {
        return true;
    }
    if (pub == L"amd" && StartsWithTokenBoundary(signer, L"advanced micro devices")) {
        return true;
    }
    return false;
}

std::string SignatureStatusToString(const SignatureInfo& info) {
    std::string signer = info.signerName.empty() ? "" : (" (" + WideToUtf8(info.signerName) + ")");
    switch (info.status) {
        case SignatureStatus::ValidEmbedded:
            return "Подписан" + signer;
        case SignatureStatus::ValidCatalog:
            return std::string("Подписан через каталог ") +
                   (info.isSha256Catalog ? "[SHA-256]" : "[SHA-1]") + signer;
        case SignatureStatus::Untrusted:
            return "НЕДОВЕРЕННАЯ подпись" + signer;
        case SignatureStatus::ReadError:
            return "Не удалось открыть файл";
        case SignatureStatus::Unsigned:
        default:
            return "Без подписи";
    }
}

} // namespace gmc
