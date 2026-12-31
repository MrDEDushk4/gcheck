#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace gmc {

struct QrCode {
    int version = 0;       // 1..40
    int size = 0;          // 17 + 4 * version
    char eccLevel = 'M';   // 'M' (15%) или 'L' (7%)
    std::vector<uint8_t> modules; // size * size, 1 = тёмный, 0 = светлый

    bool IsValid() const { return version >= 1 && size > 0 && modules.size() == static_cast<size_t>(size * size); }
    bool Get(int x, int y) const { return modules[static_cast<size_t>(y * size + x)] != 0; }
};

struct QrReportRow {
    int risk = 0; // 2 = HIGH, 1 = WARN, 0 = INFO
    std::string section;
    std::string itemName;
    std::string reason;
    std::string path;
};

struct QrReportInput {
    std::string baseViewerUrl; // например https://mrdedushk4.github.io/gcheck/r.html
    std::string timestamp;
    std::string branch;
    std::string buildId;
    std::string baselineSource;
    std::string uptime;
    bool isAdmin = false;
    std::string nonce;
    std::string selfSha256;
    std::string reportSha256;
    size_t countHigh = 0;
    size_t countWarn = 0;
    size_t countInfo = 0;
    size_t countOk = 0;
    bool compactMode = true; // true = мало квадратиков для демки Discord (<= v16M); false = макс. строк (<= v30L)
    std::vector<QrReportRow> rows; // предварительно отсортированы HIGH -> WARN -> INFO
};

struct QrReportBundle {
    bool ok = false;
    std::string url;
    QrCode qr;
    size_t includedRows = 0;
    size_t totalRows = 0;
    size_t jsonBytes = 0;
    size_t deflatedBytes = 0;
};

// RFC 1951 deflate-raw (совместим с браузерным DecompressionStream('deflate-raw') и zlib -15)
std::vector<uint8_t> DeflateRaw(const std::vector<uint8_t>& input);

// URL-safe Base64 без padding '='
std::string Base64UrlEncode(const std::vector<uint8_t>& data);

// Кодирование произвольной строки (byte mode) в QR Code (ISO/IEC 18004, Versions 1..40)
bool EncodeQrCode(const std::string& bytes, QrCode& outQr, bool preferMediumEcc = true);

// Сборка сжатого JSON-отчёта в URL вида <baseViewerUrl>#<base64url(deflate_raw(json))> и QR-матрицы
QrReportBundle BuildQrReportBundle(const QrReportInput& input);

} // namespace gmc
