#include "signature.hpp"
#include "utils.hpp"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>

#include <iomanip>
#include <sstream>
#include <vector>

namespace gmc {

namespace {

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
    if (!ok || !store || !msg) {
        if (store) CertCloseStore(store, 0);
        if (msg) CryptMsgClose(msg);
        return {};
    }

    std::wstring signer;
    DWORD signerInfoSize = 0;
    if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize) && signerInfoSize > 0) {
        std::vector<BYTE> buffer(signerInfoSize);
        if (CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, buffer.data(), &signerInfoSize)) {
            auto* info = reinterpret_cast<PCMSG_SIGNER_INFO>(buffer.data());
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
            if (certCtx) {
                DWORD nameLen = CertGetNameStringW(certCtx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
                if (nameLen > 1) {
                    signer.resize(nameLen - 1);
                    CertGetNameStringW(certCtx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, &signer[0], nameLen);
                }
                CertFreeCertificateContext(certCtx);
            }
        }
    }

    CertCloseStore(store, 0);
    CryptMsgClose(msg);
    return signer;
}

LONG VerifyEmbedded(const std::wstring& filePath) {
    WINTRUST_FILE_INFO fileInfo = {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = filePath.c_str();

    WINTRUST_DATA trustData = {};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE; // Не тормозим проверкой CRL/OCSP по сети
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policyGuid, &trustData);

    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policyGuid, &trustData);
    return status;
}

bool VerifyViaCatalog(const std::wstring& filePath, std::wstring& outSigner) {
    HANDLE file = CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    HCATADMIN catAdmin = nullptr;
    if (!CryptCATAdminAcquireContext(&catAdmin, nullptr, 0)) {
        CloseHandle(file);
        return false;
    }

    DWORD hashSize = 0;
    CryptCATAdminCalcHashFromFileHandle(file, &hashSize, nullptr, 0);
    if (hashSize == 0) {
        CryptCATAdminReleaseContext(catAdmin, 0);
        CloseHandle(file);
        return false;
    }

    std::vector<BYTE> hash(hashSize);
    if (!CryptCATAdminCalcHashFromFileHandle(file, &hashSize, hash.data(), 0)) {
        CryptCATAdminReleaseContext(catAdmin, 0);
        CloseHandle(file);
        return false;
    }

    // Формируем member tag (hex)
    std::wostringstream tagStream;
    tagStream << std::uppercase << std::hex << std::setfill(L'0');
    for (BYTE b : hash) {
        tagStream << std::setw(2) << static_cast<int>(b);
    }
    std::wstring memberTag = tagStream.str();

    bool verified = false;
    HCATINFO catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, hash.data(), hashSize, 0, nullptr);
    while (catInfo) {
        CATALOG_INFO info = {};
        info.cbStruct = sizeof(info);
        if (CryptCATCatalogInfoFromContext(catInfo, &info, 0)) {
            WINTRUST_CATALOG_INFO wtCat = {};
            wtCat.cbStruct = sizeof(wtCat);
            wtCat.pcwszCatalogFilePath = info.wszCatalogFile;
            wtCat.pcwszMemberFilePath = filePath.c_str();
            wtCat.pcwszMemberTag = memberTag.c_str();
            wtCat.pbCalculatedFileHash = hash.data();
            wtCat.cbCalculatedFileHash = hashSize;

            WINTRUST_DATA trustData = {};
            trustData.cbStruct = sizeof(trustData);
            trustData.dwUIChoice = WTD_UI_NONE;
            trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
            trustData.dwUnionChoice = WTD_CHOICE_CATALOG;
            trustData.pCatalog = &wtCat;
            trustData.dwStateAction = WTD_STATEACTION_VERIFY;
            trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;

            GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            LONG status = WinVerifyTrust(nullptr, &policyGuid, &trustData);

            trustData.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(nullptr, &policyGuid, &trustData);

            if (status == ERROR_SUCCESS) {
                verified = true;
                outSigner = ExtractSignerNameFromFile(info.wszCatalogFile);
                if (outSigner.empty()) {
                    outSigner = L"Windows Catalog";
                }
                CryptCATAdminReleaseCatalogContext(catAdmin, catInfo, 0);
                break;
            }
        }
        catInfo = CryptCATAdminEnumCatalogFromHash(catAdmin, hash.data(), hashSize, 0, nullptr);
    }

    CryptCATAdminReleaseContext(catAdmin, 0);
    CloseHandle(file);
    return verified;
}

} // namespace

SignatureInfo VerifyFileSignature(const std::wstring& filePath) {
    SignatureInfo result;
    if (!FileExists(filePath)) {
        result.status = SignatureStatus::ReadError;
        result.trustError = GetLastError();
        return result;
    }

    LONG embeddedStatus = VerifyEmbedded(filePath);
    result.trustError = embeddedStatus;

    if (embeddedStatus == ERROR_SUCCESS) {
        result.status = SignatureStatus::ValidEmbedded;
        result.signerName = ExtractSignerNameFromFile(filePath);
        return result;
    }

    if (embeddedStatus == TRUST_E_NOSIGNATURE) {
        // Системные файлы Windows часто подписаны не внутри PE, а через каталог (.cat)
        if (VerifyViaCatalog(filePath, result.signerName)) {
            result.status = SignatureStatus::ValidCatalog;
            result.trustError = ERROR_SUCCESS;
            return result;
        }
        result.status = SignatureStatus::Unsigned;
        return result;
    }

    if (embeddedStatus == static_cast<LONG>(CRYPT_E_FILE_ERROR) ||
        embeddedStatus == ERROR_FILE_NOT_FOUND ||
        embeddedStatus == ERROR_PATH_NOT_FOUND ||
        embeddedStatus == ERROR_INVALID_NAME) {
        result.status = SignatureStatus::ReadError;
        return result;
    }

    result.status = SignatureStatus::Untrusted;
    result.signerName = ExtractSignerNameFromFile(filePath);
    return result;
}

std::string SignatureStatusToString(const SignatureInfo& info) {
    std::string signer = info.signerName.empty() ? "" : (" (" + WideToUtf8(info.signerName) + ")");
    switch (info.status) {
        case SignatureStatus::ValidEmbedded:
            return "Подписан" + signer;
        case SignatureStatus::ValidCatalog:
            return "Подписан через каталог" + signer;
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
