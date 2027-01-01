#pragma once

#include <string>

namespace gmc {

enum class SignatureStatus {
    ValidEmbedded, // Валидная встроенная Authenticode-подпись
    ValidCatalog,  // Валидная подпись через системный каталог Windows (.cat)
    Untrusted,     // Подпись есть, но не прошла проверку доверия / повреждена / отозвана
    Unsigned,      // Цифровая подпись отсутствует
    ReadError      // Не удалось открыть файл (например, удалён после инжекта или нет доступа)
};

struct SignatureInfo {
    SignatureStatus status = SignatureStatus::Unsigned;
    std::wstring signerName;
    long trustError = 0;
    bool revocationChecked = false;
    bool isSha256Catalog = false;

    bool IsValid() const {
        return status == SignatureStatus::ValidEmbedded || status == SignatureStatus::ValidCatalog;
    }
};

// Проверяет цифровую подпись файла (встроенную Authenticode и через каталог Windows)
SignatureInfo VerifyFileSignature(const std::wstring& filePath, bool allowOnlineRevocation = false);

// Проверка, соответствует ли издатель ожидаемому имени (точное/границы слов без слепого substring)
bool IsSignerMatchingPublisher(const std::wstring& signerName, const std::wstring& publisherLower);

// Читаемое описание статуса подписи (на русском)
std::string SignatureStatusToString(const SignatureInfo& info);

} // namespace gmc
